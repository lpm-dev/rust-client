mod latest_metadata;
mod metadata_projection;

use super::deps::*;
use super::edge::*;
use super::fused::*;
use super::manifest::*;
use super::peer::*;
use super::policy::*;
use super::prelude::*;
use super::state::*;
use super::tree_policy::{
    TreeManifestProvider, TreeStatusCache, preferred_tree_compatible_version,
};
use super::types::*;
use super::version::*;
use crate::policy::{TrustPolicyMode, parse_npm_time_unix};
use crate::provider::{CachedDistInfo, CachedPackageInfo};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

struct ScopedEnvVars {
    originals: Vec<(&'static str, Option<String>)>,
    _lock: std::sync::MutexGuard<'static, ()>,
}

impl ScopedEnvVars {
    fn set(vars: &[(&'static str, &'static str)]) -> Self {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let guard = LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let originals = vars
            .iter()
            .map(|(key, _)| (*key, std::env::var(key).ok()))
            .collect();
        // SAFETY: the module-local lock serializes mutations of these
        // test-scoped environment variables.
        unsafe {
            for (key, value) in vars {
                std::env::set_var(key, value);
            }
        }
        Self {
            originals,
            _lock: guard,
        }
    }
}

impl Drop for ScopedEnvVars {
    fn drop(&mut self) {
        // SAFETY: see `ScopedEnvVars::set`.
        unsafe {
            for (key, value) in &self.originals {
                match value {
                    Some(value) => std::env::set_var(key, value),
                    None => std::env::remove_var(key),
                }
            }
        }
    }
}

/// Build a minimal npm-packument JSON shape for wiremock-based
/// resolver tests. Mirrors `walker::tests::metadata_json` so the
/// fixture shape stays identical across resolver-arm tests.
fn metadata_json(name: &str, deps: &[(&str, &str)]) -> serde_json::Value {
    metadata_json_version(name, "1.0.0", deps)
}

fn metadata_json_version(name: &str, version: &str, deps: &[(&str, &str)]) -> serde_json::Value {
    let deps_obj: serde_json::Map<String, serde_json::Value> = deps
        .iter()
        .map(|(n, r)| (n.to_string(), serde_json::Value::String(r.to_string())))
        .collect();
    let mut versions = serde_json::Map::new();
    versions.insert(
        version.to_string(),
        serde_json::json!({
            "name": name,
            "version": version,
            "dist": {
                "tarball": "https://example.com/pkg.tgz",
                "integrity": "sha512-test"
            },
            "dependencies": deps_obj
        }),
    );
    let mut time = serde_json::Map::new();
    time.insert(
        version.to_string(),
        serde_json::Value::String("2025-01-01T00:00:00.000Z".to_string()),
    );
    serde_json::json!({
        "name": name,
        "dist-tags": { "latest": version },
        "versions": versions,
        "time": time
    })
}

fn version_document_json(name: &str, version: &str, deps: &[(&str, &str)]) -> serde_json::Value {
    let dependencies: serde_json::Map<String, serde_json::Value> = deps
        .iter()
        .map(|(name, range)| {
            (
                name.to_string(),
                serde_json::Value::String(range.to_string()),
            )
        })
        .collect();
    serde_json::json!({
        "name": name,
        "version": version,
        "dist": {
            "tarball": format!("https://example.invalid/{name}-{version}.tgz"),
            "integrity": format!("sha512-{name}-{version}")
        },
        "dependencies": dependencies
    })
}

/// Build a minimal CachedPackageInfo for a synthesized npm package.
/// `versions` are passed already in descending order to mirror
/// `parse_metadata_to_cache_info`'s contract.
fn mk_info(versions: &[&str], deps_of_latest: &[(&str, &str)]) -> CachedPackageInfo {
    let mut manifests: Vec<crate::provider::ManifestVersion> = versions
        .iter()
        .map(|version| crate::provider::ManifestVersion {
            version: NpmVersion::parse(version).unwrap(),
            dependencies: Vec::new(),
            peer_dependencies: Vec::new(),
            node_engine: None,
            platform: None,
            dist: CachedDistInfo {
                tarball_url: Some(format!("https://example.invalid/{version}.tgz")),
                integrity: Some(format!("sha512-fake-{version}")),
                ..CachedDistInfo::default()
            },
        })
        .collect();
    if let Some(latest) = manifests.first_mut() {
        latest.dependencies = deps_of_latest
            .iter()
            .map(|(name, range)| crate::provider::ManifestDependency {
                name: (*name).to_owned(),
                range: (*range).to_owned(),
                alias: None,
                optional: false,
                bundled: false,
            })
            .collect();
    }
    CachedPackageInfo::from_manifest_versions(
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

fn edge_for_range(name: &str, range: &str) -> Edge {
    Edge {
        parent: 0,
        local_name: name.to_string(),
        canonical: CanonicalKey::npm(name),
        range: NpmRange::parse(range).expect("valid range"),
        behavior: DepBehavior {
            peer: false,
            optional: false,
            from_local_override: false,
        },
    }
}

#[test]
fn partial_worker_cache_refetches_for_uncovered_overlapping_range() {
    let mut info = mk_info(&["4.1.2"], &[]);
    info.versions_complete = false;
    info.covered_ranges.insert("^4.0.0".to_string());

    assert!(info.needs_metadata_for_range(&edge_for_range("shared", "*").range));
}

#[test]
fn partial_worker_cache_serves_worker_covered_range() {
    let mut info = mk_info(&["4.1.2"], &[]);
    info.versions_complete = false;
    info.covered_ranges.insert("^4.0.0".to_string());

    assert!(!info.needs_metadata_for_range(&edge_for_range("shared", "^4.0.0").range));
}

#[test]
fn workspace_cache_probes_the_registry_before_using_a_satisfying_local_version() {
    let mut info = mk_info(&["2.0.0"], &[]);
    info.versions_complete = false;
    info.workspace_versions
        .insert(NpmVersion::parse("2.0.0").expect("valid workspace version"));

    assert!(info.needs_metadata_for_range(&NpmRange::parse("^2.0.0").expect("valid range")));
}

#[test]
fn workspace_cache_requests_registry_metadata_for_a_nonmatching_range() {
    let mut info = mk_info(&["2.0.0"], &[]);
    info.versions_complete = false;
    info.workspace_versions
        .insert(NpmVersion::parse("2.0.0").expect("valid workspace version"));

    assert!(info.needs_metadata_for_range(&NpmRange::parse("^1.0.0").expect("valid range")));
}

#[test]
fn registry_not_found_activates_the_workspace_cache_as_authoritative() {
    let shared_cache: SharedCache = Arc::new(dashmap::DashMap::new());
    let canonical = CanonicalKey::npm("workspace-fallback");
    let mut workspace = mk_info(&["2.0.0"], &[]);
    workspace.versions_complete = false;
    workspace
        .workspace_versions
        .insert(NpmVersion::parse("2.0.0").expect("valid workspace version"));
    shared_cache.insert(canonical.clone(), Arc::new(workspace));

    let fallback = activate_workspace_fallback(&shared_cache, &canonical)
        .expect("workspace metadata should be available as a fallback");

    assert!(fallback.versions_complete);
    assert!(!fallback.needs_metadata_for_range(&NpmRange::parse("^2.0.0").unwrap()));
}

#[test]
fn successful_registry_metadata_replaces_same_version_workspace_metadata() {
    let shared_cache: SharedCache = Arc::new(dashmap::DashMap::new());
    let canonical = CanonicalKey::npm("source-boundary");
    let mut workspace = mk_info(&["1.0.0"], &[("local-child", "1.0.0")]);
    workspace.versions_complete = false;
    workspace
        .workspace_versions
        .insert(NpmVersion::parse("1.0.0").expect("valid workspace version"));
    shared_cache.insert(canonical.clone(), Arc::new(workspace));

    let registry = mk_info(&["1.0.0"], &[("registry-child", "1.0.0")]);
    let selected =
        insert_or_merge_cached_package_info(&shared_cache, canonical, Arc::new(registry));

    assert!(selected.workspace_versions.is_empty());
    assert!(selected.dependency("1.0.0", "registry-child").is_some());
    assert!(selected.dependency("1.0.0", "local-child").is_none());
}

#[test]
fn merging_partial_versions_drops_package_level_completeness() {
    let shared_cache: SharedCache = Arc::new(dashmap::DashMap::new());
    let canonical = CanonicalKey::npm("merge-me");

    let mut full = mk_info(&["2.0.0"], &[]);
    full.trust_metadata_complete = true;
    insert_or_merge_cached_package_info(&shared_cache, canonical.clone(), Arc::new(full));

    let mut partial = mk_info(&["3.0.0"], &[]);
    partial.versions_complete = false;
    partial.covered_ranges.insert("^3.0.0".to_string());
    let merged = insert_or_merge_cached_package_info(&shared_cache, canonical, Arc::new(partial));

    assert!(!merged.versions_complete);
    assert!(!merged.trust_metadata_complete);
    assert!(merged.covered_ranges.contains("^3.0.0"));
    assert!(
        merged
            .versions
            .iter()
            .any(|version| version.to_string() == "2.0.0")
    );
    assert!(
        merged
            .versions
            .iter()
            .any(|version| version.to_string() == "3.0.0")
    );
}

#[test]
fn complete_base_metadata_does_not_discard_existing_policy_hydration() {
    let shared_cache: SharedCache = Arc::new(dashmap::DashMap::new());
    let canonical = CanonicalKey::npm("policy-hydrated");
    let mut hydrated = mk_info(&["1.0.0"], &[]);
    hydrated.trust_metadata_complete = true;
    set_published_at(&mut hydrated, "1.0.0", "2026-07-20T17:38:38.286Z");
    insert_or_merge_cached_package_info(&shared_cache, canonical.clone(), Arc::new(hydrated));

    let base = mk_info(&["1.0.0"], &[]);
    let merged = insert_or_merge_cached_package_info(&shared_cache, canonical, Arc::new(base));

    assert_eq!(
        merged.published_at("1.0.0"),
        Some("2026-07-20T17:38:38.286Z")
    );
    assert!(merged.trust_metadata_complete);
}

#[test]
fn merging_cached_metadata_regular_dependency_shadows_same_named_peer_requirement() {
    let shared_cache: SharedCache = Arc::new(dashmap::DashMap::new());
    let canonical = CanonicalKey::npm("dual-role-dependency");
    let regular = mk_info(&["1.0.0"], &[("zod", "^4.3.6")]);
    insert_or_merge_cached_package_info(&shared_cache, canonical.clone(), Arc::new(regular));

    let mut peer_fragment = mk_info_with_peers(&["1.0.0"], &[], &[("zod", "^4.0.0")], &[]);
    peer_fragment.versions_complete = false;
    let merged =
        insert_or_merge_cached_package_info(&shared_cache, canonical, Arc::new(peer_fragment));

    assert!(
        merged.peer_dependency("1.0.0", "zod").is_none(),
        "a partial metadata merge must preserve regular-dependency precedence"
    );
}

#[test]
fn reinserting_identical_cached_metadata_reuses_the_existing_arc() {
    let shared_cache: SharedCache = Arc::new(dashmap::DashMap::new());
    let canonical = CanonicalKey::npm("same-metadata");
    let info = Arc::new(mk_info(&["1.0.0"], &[]));
    shared_cache.insert(canonical.clone(), Arc::clone(&info));

    let reinserted =
        insert_or_merge_cached_package_info(&shared_cache, canonical, Arc::clone(&info));

    assert!(Arc::ptr_eq(&reinserted, &info));
}

#[test]
fn parse_fetched_metadata_omits_speculation_when_disabled() {
    let metadata = serde_json::from_value(metadata_json("spec-skip", &[("left-pad", "^1.0.0")]))
        .expect("fixture metadata should parse");

    let fetched = parse_fetched_metadata(metadata, false, false);

    assert!(fetched.speculation.is_none());
    assert_eq!(fetched.info.versions.len(), 1);
    assert!(
        fetched
            .shared_fact
            .as_ref()
            .is_some_and(|fact| Arc::ptr_eq(fact, &fetched.info))
    );
}

#[test]
fn full_policy_metadata_is_not_published_as_a_shared_base_fact() {
    let metadata = serde_json::from_value(metadata_json("policy-full", &[]))
        .expect("fixture metadata should parse");

    let fetched = parse_full_fetched_metadata(metadata, false, false);

    assert!(fetched.shared_fact.is_none());
}

#[test]
fn importer_policy_hydration_does_not_mutate_the_shared_base_fact() {
    let importer_cache: SharedCache = Arc::new(dashmap::DashMap::new());
    let shared_facts: SharedCache = Arc::new(dashmap::DashMap::new());
    let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
    let canonical = CanonicalKey::npm("policy-isolated");
    let base = Arc::new(mk_info(&["1.0.0"], &[]));
    publish_direct_base_fact(
        Some(&shared_facts),
        &route_table,
        &canonical,
        Some(Arc::clone(&base)),
    );

    let importer =
        cached_manifest_from_importer_or_facts(&importer_cache, Some(&shared_facts), &canonical)
            .expect("the importer should read the shared base fact");
    assert!(Arc::ptr_eq(&importer, &base));

    let mut hydrated = (*importer).clone();
    set_published_at(&mut hydrated, "1.0.0", "2025-01-01T00:00:00.000Z");
    importer_cache.insert(canonical.clone(), Arc::new(hydrated));

    assert!(
        shared_facts
            .get(&canonical)
            .is_some_and(|fact| fact.published_at("1.0.0").is_none())
    );
}

#[test]
fn parse_fetched_metadata_preserves_speculation_when_enabled() {
    let metadata = serde_json::from_value(metadata_json("spec-keep", &[("left-pad", "^1.0.0")]))
        .expect("fixture metadata should parse");

    let fetched = parse_fetched_metadata(metadata, true, false);

    let speculation = fetched
        .speculation
        .expect("speculation should be built when requested");
    assert_eq!(
        speculation
            .info
            .dependency("1.0.0", "left-pad")
            .map(|dependency| dependency.range),
        Some("^1.0.0")
    );
}

fn picked(p: VersionPick) -> NpmVersion {
    match p {
        VersionPick::Picked(v) => v,
        VersionPick::NoSatisfying => panic!("expected Picked, got NoSatisfying"),
        VersionPick::BlockedByReleaseAge { version, .. } => {
            panic!("expected Picked, got release-age block for {version}")
        }
        VersionPick::BlockedByBeforeCutoff { version, .. } => {
            panic!("expected Picked, got --before block for {version}")
        }
        VersionPick::BlockedByTrustPolicy { version, reason } => {
            panic!("expected Picked, got trust-policy block for {version}: {reason}")
        }
        VersionPick::BlockedByFirewall(failure) => {
            panic!("expected Picked, got firewall block: {failure}")
        }
        VersionPick::MissingLockedVersion { version } => {
            panic!("expected Picked, got missing locked version: {version}")
        }
    }
}

#[test]
fn find_best_version_picks_newest_match() {
    let info = mk_info(&["4.17.21", "4.17.20", "3.10.1", "3.0.0"], &[]);
    let range = NpmRange::parse("^4.0.0").unwrap();
    assert_eq!(
        picked(find_best_version(&info, &range)).to_string(),
        "4.17.21"
    );
}

#[test]
fn find_best_version_prefers_satisfying_latest_dist_tag() {
    let mut info = mk_info(&["1.0.0-next.28", "1.0.0-next.25"], &[]);
    info.latest_version = Some(NpmVersion::parse("1.0.0-next.25").unwrap());
    let range = NpmRange::parse("^1.0.0-next.25").unwrap();

    assert_eq!(
        picked(find_best_version(&info, &range)).to_string(),
        "1.0.0-next.25"
    );
}

#[test]
fn find_best_version_returns_no_satisfying_when_unsatisfied() {
    let info = mk_info(&["4.17.21", "3.10.1"], &[]);
    let range = NpmRange::parse("^5.0.0").unwrap();
    assert!(matches!(
        find_best_version(&info, &range),
        VersionPick::NoSatisfying
    ));
}

#[test]
fn find_best_version_handles_exact_pin() {
    let info = mk_info(&["4.17.21", "4.17.20", "3.10.1"], &[]);
    let range = NpmRange::parse("4.17.20").unwrap();
    assert_eq!(
        picked(find_best_version(&info, &range)).to_string(),
        "4.17.20"
    );
}

fn set_published_at(info: &mut CachedPackageInfo, version: &str, published_at: &str) {
    assert!(info.update_manifest_version(version, |manifest| {
        manifest.dist.published_at = Some(published_at.to_string());
        manifest.dist.published_at_unix = parse_npm_time_unix(published_at);
    }));
}

fn set_trust_evidence(
    info: &mut CachedPackageInfo,
    version: &str,
    evidence: crate::policy::TrustEvidence,
) {
    assert!(info.update_manifest_version(version, |manifest| {
        manifest.dist.trust_evidence = Some(evidence);
    }));
}

#[test]
fn find_best_version_skips_too_fresh_latest_when_release_age_is_active() {
    let mut info = mk_info(&["1.1.0", "1.0.0"], &[]);
    set_published_at(&mut info, "1.1.0", "2025-01-03T00:00:00.000Z");
    set_published_at(&mut info, "1.0.0", "2025-01-01T00:00:00.000Z");
    let policy = ResolverPolicy::with_cutoff_unix(86_400, 1_735_776_000, Default::default());
    let range = NpmRange::parse("^1.0.0").unwrap();

    assert_eq!(
        picked(find_best_version_with_policy(
            &CanonicalKey::npm("release-age-target"),
            &info,
            &range,
            &policy,
        ))
        .to_string(),
        "1.0.0"
    );
}

#[test]
fn find_best_version_latest_fallback_never_exceeds_dist_tag_target() {
    let mut info = mk_info(&["4.0.0", "3.1.0", "3.0.0"], &[]);
    info.latest_version = Some(NpmVersion::parse("3.1.0").unwrap());
    set_published_at(&mut info, "4.0.0", "2025-01-01T00:00:00.000Z");
    set_published_at(&mut info, "3.1.0", "2025-01-03T00:00:00.000Z");
    set_published_at(&mut info, "3.0.0", "2025-01-01T00:00:00.000Z");
    let policy = ResolverPolicy::with_cutoff_unix(86_400, 1_735_776_000, Default::default());
    let range = NpmRange::parse("latest").unwrap();

    assert_eq!(
        picked(find_best_version_with_policy(
            &CanonicalKey::npm("release-age-target"),
            &info,
            &range,
            &policy,
        ))
        .to_string(),
        "3.0.0"
    );
}

#[test]
fn find_best_version_release_age_exclude_allows_latest_for_canonical_package() {
    let mut info = mk_info(&["1.1.0", "1.0.0"], &[]);
    set_published_at(&mut info, "1.1.0", "2025-01-03T00:00:00.000Z");
    set_published_at(&mut info, "1.0.0", "2025-01-01T00:00:00.000Z");
    let policy = ResolverPolicy::with_cutoff_unix_and_release_age_excludes(
        86_400,
        1_735_776_000,
        Default::default(),
        [CanonicalKey::npm("release-age-target")],
    );
    let range = NpmRange::parse("^1.0.0").unwrap();

    assert_eq!(
        picked(find_best_version_with_policy(
            &CanonicalKey::npm("release-age-target"),
            &info,
            &range,
            &policy,
        ))
        .to_string(),
        "1.1.0"
    );
}

#[test]
fn find_best_version_preferred_versions_pins_locked_and_collapses_compatible_duplicates() {
    let mut info = mk_info(&["4.17.22", "4.17.21", "4.17.20"], &[]);
    info.latest_version = Some(NpmVersion::parse("4.17.22").unwrap());
    let canonical = CanonicalKey::npm("lodash");

    let mut preferred = crate::PreferredVersionMap::new();
    preferred.insert(
        canonical.clone(),
        vec![
            NpmVersion::parse("4.17.21").unwrap(),
            NpmVersion::parse("4.17.20").unwrap(),
        ],
    );
    let policy = ResolverPolicy::default()
        .with_preferred_versions(Arc::new(crate::PreferredVersionSet::new(preferred)));

    assert_eq!(
        picked(find_best_version_with_policy(
            &canonical,
            &info,
            &NpmRange::parse("^4.17.0").unwrap(),
            &policy,
        ))
        .to_string(),
        "4.17.21",
        "compatible duplicates should collapse to highest locked version without jumping to 4.17.22"
    );
    assert_eq!(
        picked(find_best_version_with_policy(
            &canonical,
            &info,
            &NpmRange::parse("4.17.20").unwrap(),
            &policy,
        ))
        .to_string(),
        "4.17.20",
        "exact pin incompatible with 4.17.21 should select locked 4.17.20"
    );
    assert_eq!(
        picked(find_best_version_with_policy(
            &canonical,
            &info,
            &NpmRange::parse("^4.17.22").unwrap(),
            &policy,
        ))
        .to_string(),
        "4.17.22",
        "range unsatisfied by locked versions should fall back to registry versions"
    );
}

#[test]
fn enforced_locked_versions_set_scopes_enforcement_per_package_and_per_version() {
    let info_v1_missing = mk_info(&["1.1.0"], &[]);
    let info_v2_missing = mk_info(&["1.0.0", "2.1.0"], &[]);
    let range_v1 = NpmRange::parse("^1.0.0").unwrap();
    let range_v2 = NpmRange::parse("^2.0.0").unwrap();
    let corp = CanonicalKey::npm("@corp/pkg");
    let public = CanonicalKey::npm("public-pkg");
    let partial = CanonicalKey::npm("partial-pkg");

    let mut preferred = crate::PreferredVersionMap::new();
    preferred.insert(corp.clone(), vec![NpmVersion::parse("1.0.0").unwrap()]);
    preferred.insert(public.clone(), vec![NpmVersion::parse("1.0.0").unwrap()]);
    preferred.insert(
        partial.clone(),
        vec![
            NpmVersion::parse("2.0.0").unwrap(),
            NpmVersion::parse("1.0.0").unwrap(),
        ],
    );

    let mut enforced = crate::PreferredVersionMap::new();
    enforced.insert(public.clone(), vec![NpmVersion::parse("1.0.0").unwrap()]);
    enforced.insert(partial.clone(), vec![NpmVersion::parse("1.0.0").unwrap()]);

    let policy = ResolverPolicy::default()
        .with_preferred_versions(Arc::new(crate::PreferredVersionSet::new(preferred)))
        .with_enforced_locked_versions(true)
        .with_enforced_locked_versions_set(Arc::new(crate::PreferredVersionSet::new(enforced)));

    assert!(
        super::version::missing_enforced_locked_version_for_direct(
            &corp,
            &info_v1_missing,
            &range_v1,
            &policy,
            true,
        )
        .is_none(),
        "cross-mirror package absent from enforced set must allow fallback"
    );
    assert_eq!(
        super::version::missing_enforced_locked_version_for_direct(
            &public,
            &info_v1_missing,
            &range_v1,
            &policy,
            true,
        )
        .map(ToString::to_string),
        Some("1.0.0".to_string()),
        "exact-registry package must continue refusing silent fallback when locked version is missing"
    );
    assert!(
        super::version::missing_enforced_locked_version_for_direct(
            &partial,
            &info_v2_missing,
            &range_v2,
            &policy,
            true,
        )
        .is_none(),
        "unmigrated cross-mirror major 2.0.0 of a partially-migrated package must allow fallback to 2.1.0"
    );
    assert_eq!(
        super::version::missing_enforced_locked_version_for_direct(
            &partial,
            &info_v1_missing,
            &range_v1,
            &policy,
            true,
        )
        .map(ToString::to_string),
        Some("1.0.0".to_string()),
        "migrated exact-registry major 1.0.0 of the same package must remain strictly enforced"
    );
}

#[test]
fn enforced_locked_check_walks_preferred_order_for_patches_and_cross_mirror() {
    let range = NpmRange::parse("^1.0.0").unwrap();
    let pkg = CanonicalKey::npm("patched-pkg");
    let unrelated = CanonicalKey::npm("@corp/other");

    // Simulate patched 1.1.0 prioritized ahead of exact 1.2.0 in `preferred`,
    // alongside an unrelated cross-mirror entry that activates `enforced_locked_versions_set`.
    let mut preferred = crate::PreferredVersionMap::new();
    preferred.insert(
        pkg.clone(),
        vec![
            NpmVersion::parse("1.1.0").unwrap(),
            NpmVersion::parse("1.2.0").unwrap(),
        ],
    );
    preferred.insert(unrelated, vec![NpmVersion::parse("1.0.0").unwrap()]);

    // `enforced` preserves descending exact order (not patch-reordered).
    let mut enforced = crate::PreferredVersionMap::new();
    enforced.insert(
        pkg.clone(),
        vec![
            NpmVersion::parse("1.2.0").unwrap(),
            NpmVersion::parse("1.1.0").unwrap(),
        ],
    );

    let policy = ResolverPolicy::default()
        .with_preferred_versions(Arc::new(crate::PreferredVersionSet::new(preferred)))
        .with_enforced_locked_versions(true)
        .with_enforced_locked_versions_set(Arc::new(crate::PreferredVersionSet::new(enforced)));

    // Case 1: Patched 1.1.0 is missing while 1.2.0 is present -> must refuse with 1.1.0
    // instead of silently unpatching to 1.2.0.
    let info_only_1_2 = mk_info(&["1.2.0"], &[]);
    assert_eq!(
        super::version::missing_enforced_locked_version_for_direct(
            &pkg,
            &info_only_1_2,
            &range,
            &policy,
            true,
        )
        .map(ToString::to_string),
        Some("1.1.0".to_string()),
        "missing prioritized patched exact version 1.1.0 must be refused even when 1.2.0 exists"
    );

    // Case 2: Patched 1.1.0 is present while unpatched 1.2.0 is missing -> must allow
    // picking 1.1.0 instead of failing due to missing 1.2.0.
    let info_only_1_1 = mk_info(&["1.1.0"], &[]);
    assert!(
        super::version::missing_enforced_locked_version_for_direct(
            &pkg,
            &info_only_1_1,
            &range,
            &policy,
            true,
        )
        .is_none(),
        "available prioritized patched version 1.1.0 must not fail because lower-priority 1.2.0 is missing"
    );
    assert_eq!(
        picked(super::version::find_best_version_with_policy_for_edge(
            &pkg,
            &info_only_1_1,
            &range,
            &policy,
            true,
        ))
        .to_string(),
        "1.1.0"
    );

    // Case 3: Available higher-priority cross-mirror version 1.3.0 satisfies range even when
    // lower-priority exact version 1.0.0 is missing -> must allow picking 1.3.0.
    let mut mixed_pref = crate::PreferredVersionMap::new();
    mixed_pref.insert(
        pkg.clone(),
        vec![
            NpmVersion::parse("1.3.0").unwrap(),
            NpmVersion::parse("1.0.0").unwrap(),
        ],
    );
    let mut mixed_enforced = crate::PreferredVersionMap::new();
    mixed_enforced.insert(pkg.clone(), vec![NpmVersion::parse("1.0.0").unwrap()]);
    let mixed_policy = ResolverPolicy::default()
        .with_preferred_versions(Arc::new(crate::PreferredVersionSet::new(mixed_pref)))
        .with_enforced_locked_versions(true)
        .with_enforced_locked_versions_set(Arc::new(crate::PreferredVersionSet::new(
            mixed_enforced,
        )));
    let info_only_1_3 = mk_info(&["1.3.0"], &[]);
    assert!(
        super::version::missing_enforced_locked_version_for_direct(
            &pkg,
            &info_only_1_3,
            &range,
            &mixed_policy,
            true,
        )
        .is_none(),
        "available higher-priority cross-mirror version 1.3.0 must be picked even when exact 1.0.0 is absent"
    );
    assert_eq!(
        picked(super::version::find_best_version_with_policy_for_edge(
            &pkg,
            &info_only_1_3,
            &range,
            &mixed_policy,
            true,
        ))
        .to_string(),
        "1.3.0"
    );
}

#[test]
fn enforced_locked_check_does_not_short_circuit_on_policy_blocked_soft_version() {
    let make_timed_info = |specs: &[(&str, &str, i64)]| {
        let versions = specs
            .iter()
            .map(
                |(ver, published_at, published_at_unix)| crate::ManifestVersion {
                    version: NpmVersion::parse(ver).unwrap(),
                    dependencies: Vec::new(),
                    peer_dependencies: Vec::new(),
                    node_engine: None,
                    platform: None,
                    dist: CachedDistInfo {
                        published_at: Some((*published_at).to_string()),
                        published_at_unix: Some(*published_at_unix),
                        ..CachedDistInfo::default()
                    },
                },
            )
            .collect();
        CachedPackageInfo::from_manifest_versions(
            None,
            true,
            true,
            HashSet::new(),
            HashSet::new(),
            true,
            specs.first().map(|(v, _, _)| NpmVersion::parse(v).unwrap()),
            versions,
        )
    };

    let pkg = CanonicalKey::npm("aged-mixed");
    let mut preferred = crate::PreferredVersionMap::new();
    preferred.insert(
        pkg.clone(),
        vec![
            NpmVersion::parse("1.3.0").unwrap(),
            NpmVersion::parse("1.0.0").unwrap(),
        ],
    );
    let mut enforced = crate::PreferredVersionMap::new();
    enforced.insert(pkg.clone(), vec![NpmVersion::parse("1.0.0").unwrap()]);

    // Cutoff at 2025-10-15T00:00:00Z; 1.3.0 published after cutoff (blocked by release age),
    // 1.2.0 and 0.9.0 published well before cutoff (mature).
    let cutoff_unix = 1_760_486_400;
    let policy = ResolverPolicy::with_cutoff_unix(86_400, cutoff_unix, Default::default())
        .with_preferred_versions(Arc::new(crate::PreferredVersionSet::new(preferred)))
        .with_enforced_locked_versions(true)
        .with_enforced_locked_versions_set(Arc::new(crate::PreferredVersionSet::new(enforced)));

    // Range ^1.0.0 with registry [1.3.0 (too new), 1.2.0 (mature)]:
    // soft 1.3.0 is blocked by release age so we must keep walking and refuse missing enforced 1.0.0.
    let info_caret = make_timed_info(&[
        ("1.3.0", "2026-12-26T00:00:00.000Z", 1_798_243_200),
        ("1.2.0", "2025-01-01T00:00:00.000Z", 1_735_689_600),
    ]);
    let range_caret = NpmRange::parse("^1.0.0").unwrap();
    assert!(
        matches!(
            super::version::find_best_version_with_policy_for_edge(
                &pkg,
                &info_caret,
                &range_caret,
                &policy,
                true,
            ),
            super::version::VersionPick::MissingLockedVersion { ref version }
                if version.to_string() == "1.0.0"
        ),
        "policy-blocked soft 1.3.0 must not bypass missing enforced 1.0.0 for ^1.0.0"
    );

    // Range >=0.9.0 with registry [1.3.0 (too new), 0.9.0 (mature)]:
    // must refuse missing enforced 1.0.0 instead of silently downgrading to 0.9.0.
    let info_downgrade = make_timed_info(&[
        ("1.3.0", "2026-12-26T00:00:00.000Z", 1_798_243_200),
        ("0.9.0", "2025-01-01T00:00:00.000Z", 1_735_689_600),
    ]);
    let range_ge = NpmRange::parse(">=0.9.0").unwrap();
    assert!(
        matches!(
            super::version::find_best_version_with_policy_for_edge(
                &pkg,
                &info_downgrade,
                &range_ge,
                &policy,
                true,
            ),
            super::version::VersionPick::MissingLockedVersion { ref version }
                if version.to_string() == "1.0.0"
        ),
        "policy-blocked soft 1.3.0 must not allow silent downgrade to 0.9.0 when enforced 1.0.0 is missing"
    );
}

#[test]
fn find_best_version_lowest_direct_picks_lowest_for_direct_and_highest_for_transitive() {
    let mut info = mk_info(&["1.5.0", "1.2.0", "1.0.0"], &[]);
    info.latest_version = Some(NpmVersion::parse("1.5.0").unwrap());
    let policy =
        ResolverPolicy::default().with_resolution_mode(crate::ResolutionMode::LowestDirect);
    let range = NpmRange::parse("^1.0.0").unwrap();
    let canonical = CanonicalKey::npm("demo");

    assert_eq!(
        picked(super::version::find_best_version_with_policy_for_edge(
            &canonical, &info, &range, &policy, true,
        ))
        .to_string(),
        "1.0.0"
    );
    assert_eq!(
        picked(super::version::find_best_version_with_policy_for_edge(
            &canonical, &info, &range, &policy, false,
        ))
        .to_string(),
        "1.5.0"
    );
}

#[test]
fn find_best_version_preferred_versions_still_enforces_release_age_policy() {
    let mut info = mk_info(&["1.2.0", "1.1.0", "1.0.0"], &[]);
    set_published_at(&mut info, "1.2.0", "2025-01-03T00:00:00.000Z");
    set_published_at(&mut info, "1.1.0", "2025-01-01T00:00:00.000Z");
    set_published_at(&mut info, "1.0.0", "2024-06-01T00:00:00.000Z");
    let canonical = CanonicalKey::npm("aged-dedupe");

    let mut preferred = crate::PreferredVersionMap::new();
    preferred.insert(
        canonical.clone(),
        vec![
            NpmVersion::parse("1.2.0").unwrap(),
            NpmVersion::parse("1.0.0").unwrap(),
        ],
    );
    let policy = ResolverPolicy::with_cutoff_unix(86_400, 1_735_776_000, Default::default())
        .with_preferred_versions(Arc::new(crate::PreferredVersionSet::new(preferred)));

    assert_eq!(
        picked(find_best_version_with_policy(
            &canonical,
            &info,
            &NpmRange::parse("^1.0.0").unwrap(),
            &policy,
        ))
        .to_string(),
        "1.0.0",
        "blocked preferred version 1.2.0 should fall through to eligible preferred version 1.0.0"
    );
}

#[test]
fn find_best_version_prefers_non_deprecated_version_in_range_and_falls_back_when_all_deprecated() {
    let mut info = mk_info(&["1.1.0", "1.0.0"], &[]);
    info.latest_version = Some(NpmVersion::parse("1.1.0").unwrap());
    info.preferred_latest = Some(NpmVersion::parse("1.1.0").unwrap());
    info.mark_version_deprecated_for_test(&NpmVersion::parse("1.1.0").unwrap());

    let canonical = CanonicalKey::npm("dep-pref");
    let caret = NpmRange::parse("^1.0.0").unwrap();
    assert!(
        !info.preferred_latest_satisfies(&caret),
        "preferred_latest_satisfies must reject a deprecated latest for range queries"
    );
    assert_eq!(
        picked(find_best_version(&info, &caret)).to_string(),
        "1.0.0",
        "range resolution must skip deprecated 1.1.0 in favor of non-deprecated 1.0.0"
    );
    assert_eq!(
        picked(find_best_version(&info, &NpmRange::parse("1.1.0").unwrap())).to_string(),
        "1.1.0",
        "explicit exact pin must still pick deprecated 1.1.0"
    );
    assert_eq!(
        picked(find_best_version(
            &info,
            &NpmRange::parse("^1.1.0").unwrap()
        ))
        .to_string(),
        "1.1.0",
        "range matching only deprecated versions must still fall back to 1.1.0"
    );

    let mut preferred = crate::PreferredVersionMap::new();
    preferred.insert(canonical.clone(), vec![NpmVersion::parse("1.1.0").unwrap()]);
    let policy = ResolverPolicy::default()
        .with_preferred_versions(Arc::new(crate::PreferredVersionSet::new(preferred)));
    assert_eq!(
        picked(find_best_version_with_policy(
            &canonical, &info, &caret, &policy
        ))
        .to_string(),
        "1.1.0",
        "locked preferred version 1.1.0 must remain pinned even if deprecated"
    );
}

#[test]
fn find_best_version_lowest_direct_honors_explicit_dist_tag_and_ignores_implicit_latest() {
    let mut info = mk_info(&["2.0.0", "1.5.0", "1.0.0"], &[]);
    info.latest_version = Some(NpmVersion::parse("1.5.0").unwrap());
    let policy =
        ResolverPolicy::default().with_resolution_mode(crate::ResolutionMode::LowestDirect);
    let canonical = CanonicalKey::npm("demo");

    // Range `^1.0.0` ignores `latest_version = 1.5.0` and picks lowest matching `1.0.0`.
    let caret = NpmRange::parse("^1.0.0").unwrap();
    assert_eq!(
        picked(super::version::find_best_version_with_policy_for_edge(
            &canonical, &info, &caret, &policy, true,
        ))
        .to_string(),
        "1.0.0"
    );

    // Explicit dist-tag `latest` still resolves `latest_version = 1.5.0`.
    let latest_tag = NpmRange::parse("latest").unwrap();
    assert_eq!(
        picked(super::version::find_best_version_with_policy_for_edge(
            &canonical,
            &info,
            &latest_tag,
            &policy,
            true,
        ))
        .to_string(),
        "1.5.0"
    );
}

#[test]
fn find_best_version_lowest_direct_respects_release_age_and_skips_blocked_lowest() {
    let mut info = mk_info(&["1.2.0", "1.1.0", "1.0.0"], &[]);
    set_published_at(&mut info, "1.0.0", "2025-01-03T00:00:00.000Z");
    set_published_at(&mut info, "1.1.0", "2025-01-01T00:00:00.000Z");
    set_published_at(&mut info, "1.2.0", "2025-01-01T00:00:00.000Z");
    let policy = ResolverPolicy::with_cutoff_unix(86_400, 1_735_776_000, Default::default())
        .with_resolution_mode(crate::ResolutionMode::LowestDirect);
    let range = NpmRange::parse("^1.0.0").unwrap();

    // 1.0.0 is too new (2025-01-03 > 2025-01-02 cutoff), so lowest-direct picks 1.1.0 (not 1.2.0).
    assert_eq!(
        picked(super::version::find_best_version_with_policy_for_edge(
            &CanonicalKey::npm("demo"),
            &info,
            &range,
            &policy,
            true,
        ))
        .to_string(),
        "1.1.0"
    );
}

#[test]
fn find_best_version_dist_tag_keeps_locked_version_only_for_direct_pin_when_enforced() {
    let info = runtime_packument(serde_json::json!({
        "latest": "2.0.0",
        "next": "2.0.0",
        "legacy": "1.0.0"
    }));

    let canonical = CanonicalKey::npm("runtime");
    let mut shared_map = crate::PreferredVersionMap::default();
    shared_map.insert(canonical.clone(), vec![NpmVersion::parse("1.5.0").unwrap()]);
    let shared = Arc::new(crate::PreferredVersionSet::new(shared_map));

    let mut direct_map = crate::DirectPinMap::default();
    direct_map.insert("runtime".to_string(), NpmVersion::parse("1.5.0").unwrap());
    let direct = Arc::new(crate::DirectPinSet::new(direct_map));

    let latest = NpmRange::parse("latest").unwrap();
    let next = NpmRange::parse_registry_spec("next").unwrap();
    let union_range = NpmRange::parse_registry_spec(">=2.0.0 || legacy").unwrap();

    // Shared preferred_versions alone must NEVER hijack dist-tags even when locked versions are enforced.
    let shared_only_enforced = ResolverPolicy::default()
        .with_preferred_versions(Arc::clone(&shared))
        .with_enforced_locked_versions(true);
    assert_eq!(
        picked(super::version::find_best_version_with_policy_for_edge(
            &canonical,
            &info,
            &latest,
            &shared_only_enforced,
            true,
        ))
        .to_string(),
        "2.0.0"
    );
    assert_eq!(
        picked(super::version::find_best_version_with_policy_for_edge(
            &canonical,
            &info,
            &next,
            &shared_only_enforced,
            true,
        ))
        .to_string(),
        "2.0.0"
    );

    // Without enforced locked versions (e.g. --update), dist-tag resolves to newest tag target.
    let relaxed = ResolverPolicy::default()
        .with_preferred_versions(Arc::clone(&shared))
        .with_direct_preferred_versions(Arc::clone(&direct));
    assert_eq!(
        picked(super::version::find_best_version_with_policy_for_edge(
            &canonical, &info, &latest, &relaxed, true,
        ))
        .to_string(),
        "2.0.0"
    );

    // With explicit direct pin and enforced locked versions, pure dist-tags keep 1.5.0 for direct edges...
    let enforced = ResolverPolicy::default()
        .with_preferred_versions(shared)
        .with_direct_preferred_versions(direct)
        .with_enforced_locked_versions(true);
    assert_eq!(
        picked(super::version::find_best_version_with_policy_for_edge(
            &canonical, &info, &latest, &enforced, true,
        ))
        .to_string(),
        "1.5.0"
    );
    assert_eq!(
        picked(super::version::find_best_version_with_policy_for_edge(
            &canonical, &info, &next, &enforced, true,
        ))
        .to_string(),
        "1.5.0"
    );
    // ...but NEVER hijack semver-or-tag union ranges (`>=2.0.0 || legacy`) or non-direct edges.
    assert_eq!(
        picked(super::version::find_best_version_with_policy_for_edge(
            &canonical,
            &info,
            &union_range,
            &enforced,
            true,
        ))
        .to_string(),
        "2.0.0"
    );
    assert_eq!(
        picked(super::version::find_best_version_with_policy_for_edge(
            &canonical, &info, &latest, &enforced, false,
        ))
        .to_string(),
        "2.0.0"
    );
}

#[test]
fn find_best_version_prefers_direct_pin_over_higher_shared_locked_version_and_preserves_aliases() {
    let info = mk_info(
        &["4.17.21", "4.17.20", "3.10.1", "2.1.3", "2.1.2", "2.1.1"],
        &[],
    );
    let canonical = CanonicalKey::npm("lodash");
    let mut shared_map = crate::PreferredVersionMap::default();
    shared_map.insert(
        canonical.clone(),
        vec![
            NpmVersion::parse("4.17.21").unwrap(),
            NpmVersion::parse("4.17.20").unwrap(),
            NpmVersion::parse("3.10.1").unwrap(),
        ],
    );
    let mut direct_map = crate::DirectPinMap::default();
    direct_map.insert("lodash".to_string(), NpmVersion::parse("4.17.20").unwrap());
    direct_map.insert(
        "lodash-v3".to_string(),
        NpmVersion::parse("3.10.1").unwrap(),
    );

    let policy = ResolverPolicy::default()
        .with_preferred_versions(Arc::new(crate::PreferredVersionSet::new(shared_map)))
        .with_direct_preferred_versions(Arc::new(crate::DirectPinSet::new(direct_map)))
        .with_enforced_locked_versions(true);

    let v4_range = NpmRange::parse("^4.17.0").unwrap();
    let v3_range = NpmRange::parse("^3.10.0").unwrap();
    assert_eq!(
        picked(
            super::version::find_best_version_with_policy_for_direct_edge(
                &canonical, "lodash", &info, &v4_range, &policy, true,
            )
        )
        .to_string(),
        "4.17.20"
    );
    assert_eq!(
        picked(
            super::version::find_best_version_with_policy_for_direct_edge(
                &canonical,
                "lodash-v3",
                &info,
                &v3_range,
                &policy,
                true,
            )
        )
        .to_string(),
        "3.10.1"
    );
    assert_eq!(
        picked(
            super::version::find_best_version_with_policy_for_direct_edge(
                &canonical, "lodash", &info, &v4_range, &policy, false,
            )
        )
        .to_string(),
        "4.17.21"
    );
}

#[test]
fn range_resolves_against_uses_edge_local_name_for_aliased_direct_pin() {
    let info = mk_info(&["4.17.20", "3.10.0"], &[]);
    let canonical = CanonicalKey::npm("lodash");
    let mut direct_map = crate::DirectPinMap::default();
    direct_map.insert("lodash".to_string(), NpmVersion::parse("4.17.20").unwrap());
    direct_map.insert(
        "lodash-v3".to_string(),
        NpmVersion::parse("3.10.1").unwrap(),
    );
    let policy = ResolverPolicy::default()
        .with_direct_preferred_versions(Arc::new(crate::DirectPinSet::new(direct_map)))
        .with_enforced_locked_versions(true);
    let edge = super::types::Edge {
        parent: 0,
        local_name: "lodash-v3".to_string(),
        canonical,
        range: NpmRange::parse("^3.10.0").unwrap(),
        behavior: super::types::DepBehavior::default(),
    };

    assert!(
        !super::manifest::range_resolves_against(&info, &edge, &policy, true),
        "missing aliased direct pin 3.10.1 must force manifest revalidation instead of downgrading to 3.10.0"
    );
    assert!(
        super::manifest::range_resolves_against(&info, &edge, &policy, false),
        "non-direct edge must not apply direct pin"
    );
}

#[test]
fn adjust_root_worker_specs_preserves_distinct_direct_pins_for_shared_target_and_range() {
    let mut direct_map = crate::DirectPinMap::default();
    direct_map.insert("lodash".to_string(), NpmVersion::parse("4.17.20").unwrap());
    direct_map.insert(
        "lodash-other".to_string(),
        NpmVersion::parse("4.17.21").unwrap(),
    );
    let policy = ResolverPolicy::default()
        .with_direct_preferred_versions(Arc::new(crate::DirectPinSet::new(direct_map)))
        .with_enforced_locked_versions(true);
    let root_deps = HashMap::from([
        ("lodash".to_string(), "^4.17.0".to_string()),
        ("lodash-other".to_string(), "npm:lodash@^4.17.0".to_string()),
    ]);
    let mut specs = vec![("lodash".to_string(), "^4.17.0".to_string())];

    super::fused::adjust_root_worker_specs_for_preferred_versions(&mut specs, &root_deps, &policy);

    assert!(
        specs.contains(&("lodash".to_string(), "4.17.20".to_string())),
        "specs must include direct pin 4.17.20: {specs:?}"
    );
    assert!(
        specs.contains(&("lodash".to_string(), "4.17.21".to_string())),
        "specs must also include aliased direct pin 4.17.21: {specs:?}"
    );
}

#[test]
fn adjust_root_worker_specs_preserves_range_when_sibling_alias_is_unpinned() {
    let mut direct_map = crate::DirectPinMap::default();
    direct_map.insert(
        "foo-pinned".to_string(),
        NpmVersion::parse("1.5.0").unwrap(),
    );
    let policy = ResolverPolicy::default()
        .with_direct_preferred_versions(Arc::new(crate::DirectPinSet::new(direct_map)))
        .with_enforced_locked_versions(true);
    let root_deps = HashMap::from([
        ("foo-pinned".to_string(), "npm:foo@latest".to_string()),
        ("foo-unpinned".to_string(), "npm:foo@latest".to_string()),
    ]);
    let mut specs = vec![("foo".to_string(), "latest".to_string())];

    super::fused::adjust_root_worker_specs_for_preferred_versions(&mut specs, &root_deps, &policy);

    assert!(
        specs.contains(&("foo".to_string(), "latest".to_string())),
        "unpinned alias sharing `(foo, latest)` must preserve original `latest` spec: {specs:?}"
    );
    assert!(
        specs.contains(&("foo".to_string(), "1.5.0".to_string())),
        "pinned alias must still append its exact direct pin `1.5.0`: {specs:?}"
    );
}

#[test]
fn adjust_root_worker_specs_falls_back_to_preferred_when_unpinned_sibling_has_no_matching_direct_pin()
 {
    let mut direct_map = crate::DirectPinMap::default();
    direct_map.insert(
        "foo-stale-pin".to_string(),
        NpmVersion::parse("1.0.0").unwrap(),
    );
    let mut preferred_map = crate::PreferredVersionMap::new();
    preferred_map.insert(
        CanonicalKey::from_dep_name("foo"),
        vec![NpmVersion::parse("2.3.4").unwrap()],
    );
    let policy = ResolverPolicy::default()
        .with_preferred_versions(Arc::new(crate::PreferredVersionSet::new(preferred_map)))
        .with_direct_preferred_versions(Arc::new(crate::DirectPinSet::new(direct_map)));
    let root_deps = HashMap::from([
        ("foo-stale-pin".to_string(), "npm:foo@^2.0.0".to_string()),
        ("foo-unpinned".to_string(), "npm:foo@^2.0.0".to_string()),
    ]);
    let mut specs = vec![("foo".to_string(), "^2.0.0".to_string())];

    super::fused::adjust_root_worker_specs_for_preferred_versions(&mut specs, &root_deps, &policy);

    assert_eq!(
        specs,
        vec![("foo".to_string(), "2.3.4".to_string())],
        "when has_unpinned has no matching direct pin, fallback to preferred_versions_for must still apply"
    );
}

struct CountingTreeProvider {
    manifests: AHashMap<CanonicalKey, Arc<CachedPackageInfo>>,
    cached: Mutex<AHashSet<CanonicalKey>>,
    ensure_calls: AtomicUsize,
}

impl TreeManifestProvider for CountingTreeProvider {
    fn cached_manifest(&self, canonical: &CanonicalKey) -> Option<Arc<CachedPackageInfo>> {
        self.cached
            .lock()
            .expect("cached manifests mutex poisoned")
            .contains(canonical)
            .then(|| self.manifests.get(canonical).cloned())
            .flatten()
    }

    fn ensure_manifest<'a>(
        &'a self,
        canonical: &'a CanonicalKey,
    ) -> Pin<Box<dyn Future<Output = Result<Arc<CachedPackageInfo>, ResolveError>> + Send + 'a>>
    {
        self.ensure_calls.fetch_add(1, Ordering::Relaxed);
        let result = self
            .manifests
            .get(canonical)
            .cloned()
            .ok_or_else(|| ResolveError::Internal(format!("missing manifest for {canonical}")));
        Box::pin(async move {
            let info = result?;
            self.cached
                .lock()
                .expect("cached manifests mutex poisoned")
                .insert(canonical.clone());
            Ok(info)
        })
    }
}

#[tokio::test(flavor = "current_thread")]
async fn preferred_tree_compatible_version_reuses_cached_subtree_status_for_trust_policy() {
    let parent = CanonicalKey::npm("parent");
    let child = CanonicalKey::npm("child");
    let parent_info = mk_info(&["1.0.0"], &[("child", "^1.0.0")]);
    let child_info = Arc::new(mk_info(&["1.0.0"], &[]));
    let edge = Edge {
        parent: 0,
        local_name: "parent".to_string(),
        canonical: parent.clone(),
        range: NpmRange::parse("^1.0.0").unwrap(),
        behavior: DepBehavior {
            peer: false,
            optional: false,
            from_local_override: false,
        },
    };
    let policy = ResolverPolicy::new(0, TrustPolicyMode::NoDowngrade);
    let provider = CountingTreeProvider {
        manifests: AHashMap::from_iter([(child, child_info)]),
        cached: Mutex::new(AHashSet::new()),
        ensure_calls: AtomicUsize::new(0),
    };
    let mut cache = TreeStatusCache::default();

    let first =
        preferred_tree_compatible_version(&edge, &parent_info, &policy, &provider, &mut cache)
            .await;
    let second =
        preferred_tree_compatible_version(&edge, &parent_info, &policy, &provider, &mut cache)
            .await;

    assert_eq!(first, Some(NpmVersion::parse("1.0.0").unwrap()));
    assert_eq!(second, Some(NpmVersion::parse("1.0.0").unwrap()));
    assert_eq!(provider.ensure_calls.load(Ordering::Relaxed), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn preferred_tree_compatible_version_skips_subtree_walk_for_scoped_release_age() {
    let parent = CanonicalKey::npm("parent");
    let child = CanonicalKey::npm("child");
    let parent_info = mk_info(&["1.0.0"], &[("child", "^1.0.0")]);
    let child_info = Arc::new(mk_info(&["1.0.0"], &[]));
    let edge = Edge {
        parent: 0,
        local_name: "parent".to_string(),
        canonical: parent.clone(),
        range: NpmRange::parse("^1.0.0").unwrap(),
        behavior: DepBehavior {
            peer: false,
            optional: false,
            from_local_override: false,
        },
    };
    let policy = ResolverPolicy::with_cutoff_unix_and_release_age_packages(
        86_400,
        1_735_776_000,
        Default::default(),
        [parent],
    );
    let provider = CountingTreeProvider {
        manifests: AHashMap::from_iter([(child, child_info)]),
        cached: Mutex::new(AHashSet::new()),
        ensure_calls: AtomicUsize::new(0),
    };
    let mut cache = TreeStatusCache::default();

    let preferred =
        preferred_tree_compatible_version(&edge, &parent_info, &policy, &provider, &mut cache)
            .await;

    assert!(preferred.is_none());
    assert_eq!(provider.ensure_calls.load(Ordering::Relaxed), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn preferred_tree_compatible_version_skips_subtree_walk_for_transitive_edges() {
    let parent = CanonicalKey::npm("parent");
    let child = CanonicalKey::npm("child");
    let parent_info = mk_info(&["1.0.0"], &[("child", "^1.0.0")]);
    let child_info = Arc::new(mk_info(&["1.0.0"], &[]));
    let edge = Edge {
        parent: 1,
        local_name: "parent".to_string(),
        canonical: parent,
        range: NpmRange::parse("^1.0.0").unwrap(),
        behavior: DepBehavior {
            peer: false,
            optional: false,
            from_local_override: false,
        },
    };
    let policy = ResolverPolicy::with_cutoff_unix(86_400, 1_735_776_000, Default::default());
    let provider = CountingTreeProvider {
        manifests: AHashMap::from_iter([(child, child_info)]),
        cached: Mutex::new(AHashSet::new()),
        ensure_calls: AtomicUsize::new(0),
    };
    let mut cache = TreeStatusCache::default();

    let preferred =
        preferred_tree_compatible_version(&edge, &parent_info, &policy, &provider, &mut cache)
            .await;

    assert!(preferred.is_none());
    assert_eq!(provider.ensure_calls.load(Ordering::Relaxed), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn preferred_tree_compatible_version_uses_bounded_release_age_lookahead() {
    let parent = CanonicalKey::npm("parent");
    let child = CanonicalKey::npm("child");
    let mut parent_info = mk_info(&["1.1.0", "1.0.0"], &[("child", "^2.0.0")]);
    assert!(parent_info.update_manifest_version("1.0.0", |manifest| {
        manifest.dependencies = vec![crate::provider::ManifestDependency {
            name: "child".to_string(),
            range: "^1.0.0".to_string(),
            alias: None,
            optional: false,
            bundled: false,
        }];
    }));
    set_published_at(&mut parent_info, "1.1.0", "2025-01-01T00:00:00.000Z");
    set_published_at(&mut parent_info, "1.0.0", "2025-01-01T00:00:00.000Z");
    let mut child_info = mk_info(&["2.0.0", "1.0.0"], &[]);
    set_published_at(&mut child_info, "2.0.0", "2025-01-03T00:00:00.000Z");
    set_published_at(&mut child_info, "1.0.0", "2025-01-01T00:00:00.000Z");
    let edge = Edge {
        parent: 0,
        local_name: "parent".to_string(),
        canonical: parent.clone(),
        range: NpmRange::parse("^1.0.0").unwrap(),
        behavior: DepBehavior {
            peer: false,
            optional: false,
            from_local_override: false,
        },
    };
    let policy = ResolverPolicy::with_cutoff_unix(86_400, 1_735_776_000, TrustPolicyMode::Off);
    let provider = CountingTreeProvider {
        manifests: AHashMap::from_iter([(child, Arc::new(child_info))]),
        cached: Mutex::new(AHashSet::new()),
        ensure_calls: AtomicUsize::new(0),
    };
    let mut cache = TreeStatusCache::default();

    let preferred =
        preferred_tree_compatible_version(&edge, &parent_info, &policy, &provider, &mut cache)
            .await;

    assert_eq!(preferred, Some(NpmVersion::parse("1.0.0").unwrap()));
    assert_eq!(provider.ensure_calls.load(Ordering::Relaxed), 1);
    assert_eq!(cache.release_age_lookahead_fetches(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn fetch_metadata_refetches_full_packument_when_release_age_needs_publish_time() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().expect("cache temp dir");
    let client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(Some(tmp.path().to_path_buf()));

    let abbreviated = serde_json::json!({
        "name": "release-age-fixture",
        "modified": "2025-01-03T00:00:00.000Z",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "release-age-fixture",
                "version": "1.0.0",
                "dist": {
                    "tarball": "https://example.invalid/release-age-fixture.tgz",
                    "integrity": "sha512-release-age"
                },
                "dependencies": {}
            }
        }
    });
    let full = serde_json::json!({
        "name": "release-age-fixture",
        "modified": "2025-01-03T00:00:00.000Z",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "release-age-fixture",
                "version": "1.0.0",
                "dist": {
                    "tarball": "https://example.invalid/release-age-fixture.tgz",
                    "integrity": "sha512-release-age"
                },
                "dependencies": {}
            }
        },
        "time": {
            "1.0.0": "2025-01-01T00:00:00.000Z"
        }
    });

    Mock::given(method("GET"))
        .and(path("/release-age-fixture"))
        .and(header("Accept", "application/vnd.npm.install-v1+json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(abbreviated))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/release-age-fixture"))
        .and(header("Accept", "application/json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(full))
        .expect(1)
        .mount(&server)
        .await;

    let route_table = RouteTable::from_mode_only(RouteMode::Direct);
    let canonical = CanonicalKey::npm("release-age-fixture");
    let policy = ResolverPolicy::with_cutoff_unix(86_400, 1_735_776_000, Default::default());

    let fetched = fetch_metadata_for_resolver(&client, &route_table, &canonical, &policy, false)
        .await
        .expect("policy fetch should escalate to full metadata");

    assert_eq!(
        fetched.info.published_at("1.0.0"),
        Some("2025-01-01T00:00:00.000Z")
    );
}

#[tokio::test(flavor = "current_thread")]
async fn fetch_metadata_skips_release_times_when_package_modified_before_cutoff() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().expect("cache temp dir");
    let client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(Some(tmp.path().to_path_buf()));

    let abbreviated = serde_json::json!({
        "name": "old-release-age-fixture",
        "modified": "2025-01-01T00:00:00.000Z",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "old-release-age-fixture",
                "version": "1.0.0",
                "dist": {
                    "tarball": "https://example.invalid/old-release-age-fixture.tgz",
                    "integrity": "sha512-release-age"
                },
                "dependencies": {}
            }
        }
    });

    Mock::given(method("GET"))
        .and(path("/old-release-age-fixture"))
        .and(header("Accept", "application/vnd.npm.install-v1+json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(abbreviated))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/old-release-age-fixture"))
        .and(header("Accept", "application/json"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let route_table = RouteTable::from_mode_only(RouteMode::Direct);
    let canonical = CanonicalKey::npm("old-release-age-fixture");
    let policy = ResolverPolicy::with_cutoff_unix(86_400, 1_735_776_000, Default::default());

    let fetched = fetch_metadata_for_resolver(&client, &route_table, &canonical, &policy, false)
        .await
        .expect("old modified timestamp should satisfy release-age without full metadata");

    assert_eq!(fetched.info.published_at("1.0.0"), None);
}

#[tokio::test(flavor = "current_thread")]
async fn fetch_metadata_skips_release_times_for_unlisted_release_age_package_scope() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().expect("cache temp dir");
    let client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(Some(tmp.path().to_path_buf()));

    let abbreviated = serde_json::json!({
        "name": "transitive-release-age-fixture",
        "modified": "2025-01-03T00:00:00.000Z",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "transitive-release-age-fixture",
                "version": "1.0.0",
                "dist": {
                    "tarball": "https://example.invalid/transitive-release-age-fixture.tgz",
                    "integrity": "sha512-release-age"
                },
                "dependencies": {}
            }
        }
    });

    Mock::given(method("GET"))
        .and(path("/transitive-release-age-fixture"))
        .and(header("Accept", "application/vnd.npm.install-v1+json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(abbreviated))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/transitive-release-age-fixture"))
        .and(header("Accept", "application/json"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let route_table = RouteTable::from_mode_only(RouteMode::Direct);
    let canonical = CanonicalKey::npm("transitive-release-age-fixture");
    let policy = ResolverPolicy::with_cutoff_unix_and_release_age_packages(
        86_400,
        1_735_776_000,
        Default::default(),
        [CanonicalKey::npm("direct-release-age-fixture")],
    );

    fetch_metadata_for_resolver(&client, &route_table, &canonical, &policy, false)
        .await
        .expect("unlisted transitive package should not fetch release-time metadata");
}

#[tokio::test(flavor = "current_thread")]
async fn fetch_metadata_merges_release_times_without_rehydrating_versions() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().expect("cache temp dir");
    let client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(Some(tmp.path().to_path_buf()));

    let abbreviated = serde_json::json!({
        "name": "release-time-merge-fixture",
        "modified": "2025-01-03T00:00:00.000Z",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "release-time-merge-fixture",
                "version": "1.0.0",
                "dist": {
                    "tarball": "https://example.invalid/release-time-merge-fixture.tgz",
                    "integrity": "sha512-release-time"
                },
                "dependencies": { "child": "^2.0.0" }
            }
        }
    });
    let release_times_only = serde_json::json!({
        "name": "release-time-merge-fixture",
        "time": {
            "1.0.0": "2025-01-01T00:00:00.000Z"
        }
    });

    Mock::given(method("GET"))
        .and(path("/release-time-merge-fixture"))
        .and(header("Accept", "application/vnd.npm.install-v1+json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(abbreviated))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/release-time-merge-fixture"))
        .and(header("Accept", "application/json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(release_times_only))
        .expect(1)
        .mount(&server)
        .await;

    let route_table = RouteTable::from_mode_only(RouteMode::Direct);
    let canonical = CanonicalKey::npm("release-time-merge-fixture");
    let policy = ResolverPolicy::with_cutoff_unix(86_400, 1_735_776_000, Default::default());

    let fetched = fetch_metadata_for_resolver(&client, &route_table, &canonical, &policy, false)
        .await
        .expect("policy fetch should merge release times into abbreviated metadata");

    assert_eq!(
        fetched
            .info
            .dependency("1.0.0", "child")
            .map(|dependency| dependency.range),
        Some("^2.0.0")
    );
    assert_eq!(
        fetched.info.published_at("1.0.0"),
        Some("2025-01-01T00:00:00.000Z")
    );
}

#[tokio::test(flavor = "current_thread")]
async fn fetch_metadata_uses_direct_full_when_worker_full_omits_release_time() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let proxy_server = MockServer::start().await;
    let npm_server = MockServer::start().await;
    let tmp = tempfile::tempdir().expect("cache temp dir");
    let client = RegistryClient::new()
        .with_base_url(proxy_server.uri())
        .with_npm_registry_url(npm_server.uri())
        .with_cache_dir(Some(tmp.path().to_path_buf()));

    let worker_missing_time = serde_json::json!({
        "name": "release-age-worker-fixture",
        "modified": "2025-01-03T00:00:00.000Z",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "release-age-worker-fixture",
                "version": "1.0.0",
                "dist": {
                    "tarball": "https://example.invalid/release-age-worker-fixture.tgz",
                    "integrity": "sha512-release-age"
                },
                "dependencies": {}
            }
        }
    });
    let direct_full = serde_json::json!({
        "name": "release-age-worker-fixture",
        "modified": "2025-01-03T00:00:00.000Z",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "release-age-worker-fixture",
                "version": "1.0.0",
                "dist": {
                    "tarball": "https://example.invalid/release-age-worker-fixture.tgz",
                    "integrity": "sha512-release-age"
                },
                "dependencies": {}
            }
        },
        "time": {
            "1.0.0": "2025-01-01T00:00:00.000Z"
        }
    });

    let worker_requests = Arc::new(AtomicUsize::new(0));
    let worker_requests_for_responder = Arc::clone(&worker_requests);
    Mock::given(method("GET"))
        .and(path("/api/registry/release-age-worker-fixture"))
        .respond_with(move |request: &wiremock::Request| {
            let attempt = worker_requests_for_responder.fetch_add(1, Ordering::SeqCst);
            if attempt == 0 {
                assert_ne!(
                    request
                        .headers
                        .get("accept")
                        .and_then(|value| value.to_str().ok()),
                    Some("application/json")
                );
            } else {
                assert_eq!(
                    request
                        .headers
                        .get("accept")
                        .and_then(|value| value.to_str().ok()),
                    Some("application/json")
                );
            }
            ResponseTemplate::new(200).set_body_json(worker_missing_time.clone())
        })
        .expect(2)
        .mount(&proxy_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/release-age-worker-fixture"))
        .and(header("Accept", "application/json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(direct_full))
        .expect(1)
        .mount(&npm_server)
        .await;

    let route_table = RouteTable::from_mode_only(RouteMode::Proxy);
    let canonical = CanonicalKey::npm("release-age-worker-fixture");
    let policy = ResolverPolicy::with_cutoff_unix(86_400, 1_735_776_000, Default::default());

    let fetched = fetch_metadata_for_resolver(&client, &route_table, &canonical, &policy, false)
        .await
        .expect("policy fetch should recover direct full metadata when Worker omits time");

    assert_eq!(worker_requests.load(Ordering::SeqCst), 2);
    assert_eq!(
        fetched.info.published_at("1.0.0"),
        Some("2025-01-01T00:00:00.000Z")
    );
}

#[test]
fn find_best_version_ignores_platform_when_selecting_version() {
    // Platform filtering happens after resolution so lockfiles stay
    // portable. The newest semver-satisfying version wins even when
    // it is incompatible with the current host.
    let mut info = mk_info(&["1.0.0"], &[]);
    assert!(info.update_manifest_version("1.0.0", |manifest| {
        manifest.platform = Some(crate::provider::PlatformMeta {
            os: vec![
                "!darwin".to_string(),
                "!linux".to_string(),
                "!win32".to_string(),
                "!freebsd".to_string(),
                "!openbsd".to_string(),
                "!netbsd".to_string(),
                "!aix".to_string(),
                "!sunos".to_string(),
                "!android".to_string(),
            ],
            cpu: vec![],
            libc: vec![],
        });
    }));
    let range = NpmRange::parse("^1.0.0").unwrap();
    assert_eq!(
        picked(find_best_version(&info, &range)).to_string(),
        "1.0.0"
    );
}

#[test]
fn find_best_version_skips_trust_downgrade_when_older_candidate_satisfies_range() {
    let mut info = mk_info(&["1.1.0", "1.0.0"], &[]);
    set_published_at(&mut info, "1.0.0", "2025-01-01T00:00:00.000Z");
    set_trust_evidence(
        &mut info,
        "1.0.0",
        crate::policy::TrustEvidence::TrustedPublisher,
    );
    set_published_at(&mut info, "1.1.0", "2025-01-02T00:00:00.000Z");
    let policy = ResolverPolicy::new(0, crate::policy::TrustPolicyMode::NoDowngrade);
    let range = NpmRange::parse("^1.0.0").unwrap();

    assert_eq!(
        picked(find_best_version_with_policy(
            &CanonicalKey::Root,
            &info,
            &range,
            &policy
        ))
        .to_string(),
        "1.0.0"
    );
}

#[test]
fn find_best_version_blocks_exact_trust_downgrade() {
    let mut info = mk_info(&["1.1.0", "1.0.0"], &[]);
    set_published_at(&mut info, "1.0.0", "2025-01-01T00:00:00.000Z");
    set_trust_evidence(
        &mut info,
        "1.0.0",
        crate::policy::TrustEvidence::TrustedPublisher,
    );
    set_published_at(&mut info, "1.1.0", "2025-01-02T00:00:00.000Z");
    let policy = ResolverPolicy::new(0, crate::policy::TrustPolicyMode::NoDowngrade);
    let range = NpmRange::parse("1.1.0").unwrap();

    assert!(matches!(
        find_best_version_with_policy(&CanonicalKey::Root, &info, &range, &policy),
        VersionPick::BlockedByTrustPolicy { .. }
    ));
}

#[test]
fn find_best_version_unprofiled_does_not_record_policy_checks() {
    let mut info = mk_info(&["1.1.0", "1.0.0"], &[]);
    set_published_at(&mut info, "1.0.0", "2025-01-01T00:00:00.000Z");
    set_trust_evidence(
        &mut info,
        "1.0.0",
        crate::policy::TrustEvidence::TrustedPublisher,
    );
    set_published_at(&mut info, "1.1.0", "2025-01-02T00:00:00.000Z");
    let policy = ResolverPolicy::new(0, crate::policy::TrustPolicyMode::NoDowngrade);
    let range = NpmRange::parse("1.1.0").unwrap();

    let before = crate::profile::thread_policy_check_count();
    assert!(matches!(
        find_best_version_with_policy_unprofiled(&CanonicalKey::Root, &info, &range, &policy),
        VersionPick::BlockedByTrustPolicy { .. }
    ));
    assert_eq!(crate::profile::thread_policy_check_count(), before);

    assert!(matches!(
        find_best_version_with_policy(&CanonicalKey::Root, &info, &range, &policy),
        VersionPick::BlockedByTrustPolicy { .. }
    ));
    assert!(crate::profile::thread_policy_check_count() > before);
}

#[test]
fn seed_root_edges_orders_deterministically() {
    let mut deps = HashMap::new();
    deps.insert("zebra".to_string(), "^1.0.0".to_string());
    deps.insert("alpha".to_string(), "^1.0.0".to_string());
    deps.insert("middle".to_string(), "^1.0.0".to_string());
    let mut state = ResolveState::new(deps, OverrideSet::empty());
    state.seed_root_edges().unwrap();
    let order: Vec<&str> = state
        .task_queue
        .iter()
        .map(|e| e.local_name.as_str())
        .collect();
    assert_eq!(order, vec!["alpha", "middle", "zebra"]);
}

#[test]
fn seed_root_edges_rewrites_npm_alias_root_dep() {
    // Root dep declared as `"local": "npm:target@range"` must
    // (a) emit an Edge whose canonical is keyed on the TARGET (`lodash`),
    // not the alias (`lodash-cjs`), so metadata fetch hits the right
    // package; (b) parse the inner range (`^4.17.21`); (c) preserve the
    // alias as `local_name` so the install pipeline knows which
    // `node_modules/<alias>/` slot to build; (d) record `local → target`
    // in `root_aliases` for
    // ResolveResult downstream consumption. Mirrors
    // `resolve_with_prefetch_handles_root_npm_alias`'s
    // contract on the legacy-pubgrub arm.
    let mut deps = HashMap::new();
    deps.insert("lodash-cjs".to_string(), "npm:lodash@^4.17.21".to_string());
    // A non-aliased sibling proves the alias-vs-non-alias branch
    // both work in one seeding pass.
    deps.insert("rxjs".to_string(), "^7.8.0".to_string());
    let mut state = ResolveState::new(deps, OverrideSet::empty());
    state.seed_root_edges().unwrap();

    // root_aliases is populated only for the aliased entry.
    assert_eq!(state.root_aliases.len(), 1);
    assert_eq!(
        state.root_aliases.get("lodash-cjs"),
        Some(&"lodash".to_string())
    );

    // Edges keyed on canonical = target for the alias, canonical =
    // alias-key (== package name) for the non-alias.
    let edges_by_local: HashMap<&str, &Edge> = state
        .task_queue
        .iter()
        .map(|e| (e.local_name.as_str(), e))
        .collect();
    assert_eq!(edges_by_local.len(), 2);

    let alias_edge = edges_by_local["lodash-cjs"];
    assert_eq!(
        alias_edge.canonical,
        CanonicalKey::from_dep_name("lodash"),
        "alias canonical must be the TARGET, not the local key"
    );
    assert_eq!(
        alias_edge.local_name, "lodash-cjs",
        "local_name preserves the alias key for the install pipeline"
    );
    // Inner range must parse as a normal semver range. `^4.17.21`
    // satisfies 4.17.21 and not 5.0.0.
    let v_4_17_21 = NpmVersion::new(4, 17, 21);
    let v_5_0_0 = NpmVersion::new(5, 0, 0);
    assert!(alias_edge.range.satisfies(&v_4_17_21));
    assert!(!alias_edge.range.satisfies(&v_5_0_0));

    let plain_edge = edges_by_local["rxjs"];
    assert_eq!(
        plain_edge.canonical,
        CanonicalKey::from_dep_name("rxjs"),
        "non-alias canonical equals the dep name"
    );
}

#[test]
fn seed_root_edges_seeds_root_node() {
    let mut deps = HashMap::new();
    deps.insert("only".to_string(), "^1.0.0".to_string());
    let mut state = ResolveState::new(deps, OverrideSet::empty());
    state.seed_root_edges().unwrap();
    assert_eq!(state.nodes.len(), 1);
    assert!(matches!(state.nodes[0].canonical, CanonicalKey::Root));
    assert_eq!(state.task_queue.len(), 1);
    assert_eq!(state.task_queue[0].parent, 0);
}

#[test]
fn process_edge_reuses_node_when_edges_select_the_same_version() {
    // Both compatible ranges naturally select 4.17.21, so their exact
    // selected package identity is shared by both parent edges.
    let info = mk_info(&["4.17.21"], &[]);
    let mut deps = HashMap::new();
    deps.insert("lodash".to_string(), "^4.0.0".to_string());
    let mut state = ResolveState::new(deps, OverrideSet::empty());
    state.seed_root_edges().unwrap();

    // Add a second parent (simulate a transitive that also needs lodash)
    state.nodes.push(ResolvedNodeBuilder {
        canonical: CanonicalKey::npm("react"),
        version: NpmVersion::parse("18.0.0").unwrap(),
        optional: false,
        self_platform_compatible: true,
        host_materializable: true,
        deferred_selected_event: None,
        children: Vec::new(),
    });
    state.resolved.insert(
        CanonicalKey::npm("react"),
        vec![(NpmVersion::parse("18.0.0").unwrap(), 1)],
    );
    state.task_queue.push_back(Edge {
        parent: 1,
        local_name: "lodash".to_string(),
        canonical: CanonicalKey::npm("lodash"),
        range: NpmRange::parse("^4.10.0").unwrap(),
        behavior: DepBehavior {
            peer: false,
            optional: false,
            from_local_override: false,
        },
    });

    while let Some(edge) = state.task_queue.pop_front() {
        process_edge(&edge, &info, &mut state).unwrap();
    }

    // One lodash node (root + react + lodash = 3 nodes total).
    assert_eq!(state.nodes.len(), 3);
    let lodash_entries = &state.resolved[&CanonicalKey::npm("lodash")];
    assert_eq!(lodash_entries.len(), 1);
    let (_, lodash_id) = lodash_entries[0];

    // Both root and react have an edge to that single lodash node.
    assert!(
        state.nodes[0]
            .children
            .iter()
            .any(|(_, id)| *id == lodash_id)
    );
    assert!(
        state.nodes[1]
            .children
            .iter()
            .any(|(_, id)| *id == lodash_id)
    );
}

#[test]
fn transitive_edge_prefers_a_satisfying_root_selection_over_its_newer_natural_target() {
    let info = mk_info(&["1.1.0", "1.0.0"], &[]);
    let mut state = ResolveState::new(
        HashMap::from([("shared".to_string(), "1.0.0".to_string())]),
        OverrideSet::empty(),
    );
    state.seed_root_edges().unwrap();
    let root_edge = state.task_queue.pop_front().unwrap();
    process_edge(&root_edge, &info, &mut state).unwrap();
    let root_shared_id = state.nodes[0].children[0].1;
    let parent_id = push_node(&mut state, CanonicalKey::npm("range-parent"), "1.0.0");
    let transitive = Edge {
        parent: parent_id,
        local_name: "shared".to_string(),
        canonical: CanonicalKey::npm("shared"),
        range: NpmRange::parse("^1.0.0").unwrap(),
        behavior: DepBehavior {
            peer: false,
            optional: false,
            from_local_override: false,
        },
    };

    process_edge(&transitive, &info, &mut state).unwrap();

    assert_eq!(
        state.nodes[parent_id as usize].children[0].1,
        root_shared_id
    );
    assert_eq!(state.resolved[&CanonicalKey::npm("shared")].len(), 1);
    assert_eq!(state.work_stats.edge_reuse_range_count, 1);
}

#[test]
fn unchanged_override_selection_does_not_reuse_a_different_satisfying_root_version() {
    let info = mk_info(&["1.1.0", "1.0.0"], &[]);
    let mut state = ResolveState::new(
        HashMap::from([("shared".to_string(), "1.1.0".to_string())]),
        OverrideSet::empty(),
    );
    state.seed_root_edges().unwrap();
    let root_edge = state.task_queue.pop_front().unwrap();
    process_edge(&root_edge, &info, &mut state).unwrap();
    let root_shared_id = state.nodes[0].children[0].1;

    state.overrides = override_set("shared", "1.0.0");
    let parent_id = push_node(&mut state, CanonicalKey::npm("range-parent"), "1.0.0");
    let transitive = Edge {
        parent: parent_id,
        local_name: "shared".to_string(),
        canonical: CanonicalKey::npm("shared"),
        range: NpmRange::parse("^1.0.0").unwrap(),
        behavior: DepBehavior {
            peer: false,
            optional: false,
            from_local_override: false,
        },
    };

    process_edge_with_preferred(
        &transitive,
        &info,
        Some(NpmVersion::parse("1.0.0").unwrap()),
        &mut state,
    )
    .unwrap();

    let selected_id = state.nodes[parent_id as usize].children[0].1;
    assert_ne!(selected_id, root_shared_id);
    assert_eq!(
        state.nodes[selected_id as usize].version.to_string(),
        "1.0.0"
    );
    assert_eq!(state.resolved[&CanonicalKey::npm("shared")].len(), 2);
    assert!(state.overrides.take_hits().is_empty());
}

fn overlapping_range_targets(broad_first: bool) -> (String, String) {
    let info = mk_info(&["2.0.3", "1.0.1"], &[]);
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let narrow_parent = push_node(&mut state, CanonicalKey::npm("narrow-parent"), "1.0.0");
    let broad_parent = push_node(&mut state, CanonicalKey::npm("broad-parent"), "1.0.0");
    let narrow = Edge {
        parent: narrow_parent,
        local_name: "shared".to_string(),
        canonical: CanonicalKey::npm("shared"),
        range: NpmRange::parse("^1.0.0").unwrap(),
        behavior: DepBehavior {
            peer: false,
            optional: false,
            from_local_override: false,
        },
    };
    let broad = Edge {
        parent: broad_parent,
        local_name: "shared".to_string(),
        canonical: CanonicalKey::npm("shared"),
        range: NpmRange::parse("1 - 2").unwrap(),
        behavior: DepBehavior {
            peer: false,
            optional: false,
            from_local_override: false,
        },
    };
    let edges = if broad_first {
        [broad, narrow]
    } else {
        [narrow, broad]
    };
    for edge in edges {
        process_edge(&edge, &info, &mut state).unwrap();
    }
    let selected = |parent: NodeId| {
        let child = state.nodes[parent as usize].children[0].1;
        state.nodes[child as usize].version.to_string()
    };
    (selected(narrow_parent), selected(broad_parent))
}

#[test]
fn process_edge_overlapping_range_targets_are_independent_of_edge_order() {
    let narrow_first = overlapping_range_targets(false);
    let broad_first = overlapping_range_targets(true);

    assert_eq!(narrow_first, broad_first);
    assert_eq!(narrow_first, ("1.0.1".to_string(), "2.0.3".to_string()));
}

#[test]
fn process_edge_records_work_stats_for_allocation_and_reuse() {
    let info = mk_info(&["4.17.21"], &[]);
    let mut deps = HashMap::new();
    deps.insert("lodash".to_string(), "^4.0.0".to_string());
    let mut state = ResolveState::new(deps, OverrideSet::empty());
    state.seed_root_edges().unwrap();

    let root_edge = state.task_queue.pop_front().unwrap();
    process_edge(&root_edge, &info, &mut state).unwrap();

    state.nodes.push(ResolvedNodeBuilder {
        canonical: CanonicalKey::npm("react"),
        version: NpmVersion::parse("18.0.0").unwrap(),
        optional: false,
        self_platform_compatible: true,
        host_materializable: true,
        deferred_selected_event: None,
        children: Vec::new(),
    });
    state.resolved.insert(
        CanonicalKey::npm("react"),
        vec![(NpmVersion::parse("18.0.0").unwrap(), 1)],
    );
    let reuse_edge = Edge {
        parent: 1,
        local_name: "lodash".to_string(),
        canonical: CanonicalKey::npm("lodash"),
        range: NpmRange::parse("^4.10.0").unwrap(),
        behavior: DepBehavior {
            peer: false,
            optional: false,
            from_local_override: false,
        },
    };
    process_edge(&reuse_edge, &info, &mut state).unwrap();

    assert_eq!(state.work_stats.edge_process_count, 2);
    assert_eq!(state.work_stats.node_allocated_count, 1);
    assert_eq!(state.work_stats.edge_reuse_count, 1);
    assert_eq!(state.work_stats.edge_reuse_range_count, 0);
    assert_eq!(state.work_stats.edge_reuse_exact_count, 1);
}

#[test]
fn process_edge_counts_rescued_override_attempt() {
    let info = mk_info(&["4.17.21"], &[]);
    let mut deps = HashMap::new();
    deps.insert("lodash".to_string(), "^99.0.0".to_string());
    let mut state = ResolveState::new(deps, override_set("lodash", "4.17.21"));
    state.seed_root_edges().unwrap();

    let root_edge = state.task_queue.pop_front().unwrap();
    let result = process_edge(&root_edge, &info, &mut state);

    assert!(result.is_ok());
    assert_eq!(state.work_stats.edge_process_count, 1);
    assert_eq!(state.work_stats.node_allocated_count, 1);
    assert_eq!(state.work_stats.edge_reuse_count, 0);
}

#[test]
fn selected_package_cardinality_counts_duplicate_canonicals() {
    let packages = vec![
        ResolvedPackage::from_parts(
            lpm_common::ResolutionNodeId::UNASSIGNED,
            ResolverPackage::Npm {
                name: "debug".to_string(),
                context: None,
            },
            NpmVersion::parse("2.6.9").unwrap(),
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
        ),
        ResolvedPackage::from_parts(
            lpm_common::ResolutionNodeId::UNASSIGNED,
            ResolverPackage::Npm {
                name: "debug".to_string(),
                context: None,
            },
            NpmVersion::parse("4.4.3").unwrap(),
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
        ),
        ResolvedPackage::from_parts(
            lpm_common::ResolutionNodeId::UNASSIGNED,
            ResolverPackage::Npm {
                name: "ms".to_string(),
                context: None,
            },
            NpmVersion::parse("2.1.3").unwrap(),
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
        ),
    ];

    assert_eq!(selected_package_cardinality(&packages), (3, 2, 1));
}

#[test]
fn process_edge_emits_selected_package_event_only_for_new_nodes() {
    let info = mk_info(&["4.17.21"], &[]);
    let mut deps = HashMap::new();
    deps.insert("lodash".to_string(), "^4.0.0".to_string());
    let mut state = ResolveState::new(deps, OverrideSet::empty());
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    state.set_selected_package_tx(Some(tx));
    state.seed_root_edges().unwrap();

    let root_edge = state.task_queue.pop_front().unwrap();
    process_edge(&root_edge, &info, &mut state).unwrap();

    let event = rx.try_recv().expect("new node should emit selection event");
    assert_eq!(event.name, "lodash");
    assert_eq!(event.version, "4.17.21");
    assert_eq!(
        event.tarball_url.as_deref(),
        Some("https://example.invalid/4.17.21.tgz")
    );
    assert_eq!(event.integrity.as_deref(), Some("sha512-fake-4.17.21"));

    state.nodes.push(ResolvedNodeBuilder {
        canonical: CanonicalKey::npm("react"),
        version: NpmVersion::parse("18.0.0").unwrap(),
        optional: false,
        self_platform_compatible: true,
        host_materializable: true,
        deferred_selected_event: None,
        children: Vec::new(),
    });
    state.resolved.insert(
        CanonicalKey::npm("react"),
        vec![(NpmVersion::parse("18.0.0").unwrap(), 1)],
    );
    let reuse_edge = Edge {
        parent: 1,
        local_name: "lodash".to_string(),
        canonical: CanonicalKey::npm("lodash"),
        range: NpmRange::parse("^4.10.0").unwrap(),
        behavior: DepBehavior {
            peer: false,
            optional: false,
            from_local_override: false,
        },
    };
    process_edge(&reuse_edge, &info, &mut state).unwrap();

    assert!(matches!(
        rx.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
}

#[test]
fn process_edge_allocates_second_version_on_incompatible_range() {
    // Two parents wanting INCOMPATIBLE ranges of the same canonical
    // (^4.0.0 picks 4.17.21; ^3.0.0 cannot reuse 4.17.21 → must
    // allocate a new node for 3.10.1). Both versions live in the
    // resolved tree as distinct nodes.
    // This is the case the PubGrub split-retry workaround was
    // grafted on for; greedy handles it natively.
    let info = mk_info(&["4.17.21", "4.0.0", "3.10.1", "3.0.0"], &[]);
    let mut deps = HashMap::new();
    deps.insert("lodash".to_string(), "^4.0.0".to_string());
    let mut state = ResolveState::new(deps, OverrideSet::empty());
    state.seed_root_edges().unwrap();

    // Second parent wants ^3 — incompatible with the first parent's ^4.
    state.nodes.push(ResolvedNodeBuilder {
        canonical: CanonicalKey::npm("legacy-shim"),
        version: NpmVersion::parse("1.0.0").unwrap(),
        optional: false,
        self_platform_compatible: true,
        host_materializable: true,
        deferred_selected_event: None,
        children: Vec::new(),
    });
    state.resolved.insert(
        CanonicalKey::npm("legacy-shim"),
        vec![(NpmVersion::parse("1.0.0").unwrap(), 1)],
    );
    state.task_queue.push_back(Edge {
        parent: 1,
        local_name: "lodash".to_string(),
        canonical: CanonicalKey::npm("lodash"),
        range: NpmRange::parse("^3.0.0").unwrap(),
        behavior: DepBehavior {
            peer: false,
            optional: false,
            from_local_override: false,
        },
    });

    while let Some(edge) = state.task_queue.pop_front() {
        process_edge(&edge, &info, &mut state).unwrap();
    }

    // root + legacy-shim + lodash@4.17.21 + lodash@3.10.1 = 4 nodes
    assert_eq!(state.nodes.len(), 4);

    // Two lodash entries with different versions
    let lodash_entries = &state.resolved[&CanonicalKey::npm("lodash")];
    assert_eq!(lodash_entries.len(), 2);
    let mut versions: Vec<String> = lodash_entries.iter().map(|(v, _)| v.to_string()).collect();
    versions.sort();
    assert_eq!(versions, vec!["3.10.1", "4.17.21"]);

    // Root's edge points at the ^4.0.0-satisfying node (4.17.21)
    let root_lodash_id = state.nodes[0]
        .children
        .iter()
        .find(|(name, _)| name == "lodash")
        .map(|(_, id)| *id)
        .unwrap();
    assert_eq!(
        state.nodes[root_lodash_id as usize].version.to_string(),
        "4.17.21"
    );

    // legacy-shim's edge points at the ^3.0.0-satisfying node (3.10.1)
    let shim_lodash_id = state.nodes[1]
        .children
        .iter()
        .find(|(name, _)| name == "lodash")
        .map(|(_, id)| *id)
        .unwrap();
    assert_eq!(
        state.nodes[shim_lodash_id as usize].version.to_string(),
        "3.10.1"
    );
}

// ── Override application on the greedy arm ─────────────────────
//
// Tests pin the contract: user-declared `lpm.overrides` /
// `package.json > overrides` take effect on the default resolver
// path. Exercises three semantic surfaces of `OverrideSet::find_match`:
//   - Name selectors (apply to every resolution of a canonical)
//   - Path selectors (apply only via a specific parent)
//   - Targets outside a consumer range (force the override target)

/// Helper: build an OverrideSet from a single `lpm.overrides`
/// entry. Path-selector tests use a separate path-key form via
/// the same parser.
fn override_set(key: &str, target: &str) -> OverrideSet {
    let mut lpm = HashMap::new();
    lpm.insert(key.to_string(), target.to_string());
    OverrideSet::parse(&lpm, &HashMap::new(), &HashMap::new()).expect("test override should parse")
}

#[test]
fn apply_override_target_greedy_rejects_release_age_blocked_target() {
    let canonical = CanonicalKey::npm("release-age-override-target");
    let mut info = mk_info(&["2.0.0", "1.0.0"], &[]);
    set_published_at(&mut info, "2.0.0", "2025-01-03T00:00:00.000Z");
    set_published_at(&mut info, "1.0.0", "2025-01-01T00:00:00.000Z");
    let policy = ResolverPolicy::with_cutoff_unix(86_400, 1_735_776_000, Default::default());
    let target = OverrideTarget::PinnedVersion {
        raw: "2.0.0".to_string(),
        version: NpmVersion::parse("2.0.0").unwrap(),
    };

    assert!(apply_override_target_greedy(&canonical, &info, &target, &policy).is_none());
}

#[test]
fn process_edge_applies_name_selector_override() {
    // `lpm.overrides: { "lodash": "3.10.1" }` — every lodash
    // resolution is forced to 3.10.1, even when the consumer's
    // range nominally satisfies 4.17.21. Mirrors
    // `LpmDependencyProvider::choose_version` semantics.
    let info = mk_info(&["4.17.21", "4.0.0", "3.10.1", "3.0.0"], &[]);
    let mut deps = HashMap::new();
    deps.insert("lodash".to_string(), "^3.0.0 || ^4.0.0".to_string());
    let mut state = ResolveState::new(deps, override_set("lodash", "3.10.1"));
    state.seed_root_edges().unwrap();
    while let Some(edge) = state.task_queue.pop_front() {
        process_edge(&edge, &info, &mut state).unwrap();
    }

    let lodash_entries = &state.resolved[&CanonicalKey::npm("lodash")];
    assert_eq!(lodash_entries.len(), 1, "single forced version");
    assert_eq!(lodash_entries[0].0.to_string(), "3.10.1");

    let hits = state.overrides.take_hits();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].package, "lodash");
    assert_eq!(hits[0].from_version.as_deref(), Some("4.17.21"));
    assert_eq!(hits[0].to_version, "3.10.1");
    assert_eq!(hits[0].via_parent, None, "Name selector — no parent ctx");
}

#[test]
fn process_edge_range_target_replaces_consumer_range() {
    // The override range replaces the consumer range, then selects the
    // newest published version that satisfies the override.
    let info = mk_info(&["4.17.21", "3.10.1", "3.0.0"], &[]);
    let mut deps = HashMap::new();
    deps.insert("lodash".to_string(), "^4.0.0".to_string());
    let mut state = ResolveState::new(deps, override_set("lodash", "^3.0.0"));
    state.seed_root_edges().unwrap();
    while let Some(edge) = state.task_queue.pop_front() {
        process_edge(&edge, &info, &mut state).unwrap();
    }

    let lodash_entries = &state.resolved[&CanonicalKey::npm("lodash")];
    assert_eq!(lodash_entries.len(), 1);
    assert_eq!(
        lodash_entries[0].0.to_string(),
        "3.10.1",
        "newest version in the override's 3.x range"
    );
}

#[test]
fn process_edge_pinned_override_replaces_consumer_range() {
    let info = mk_info(&["4.17.21", "3.10.1"], &[]);
    let mut deps = HashMap::new();
    deps.insert("lodash".to_string(), "^4.0.0".to_string());
    let mut state = ResolveState::new(deps, override_set("lodash", "3.10.1"));
    state.seed_root_edges().unwrap();
    while let Some(edge) = state.task_queue.pop_front() {
        process_edge(&edge, &info, &mut state).unwrap();
    }

    let lodash_entries = &state.resolved[&CanonicalKey::npm("lodash")];
    assert_eq!(lodash_entries.len(), 1);
    assert_eq!(
        lodash_entries[0].0.to_string(),
        "3.10.1",
        "the pinned override replaces the consumer's declared range"
    );
    let hits = state.overrides.take_hits();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].from_version.as_deref(), Some("4.17.21"));
    assert_eq!(hits[0].to_version, "3.10.1");
}

#[test]
fn process_edge_unpublished_override_target_falls_back_to_natural_version() {
    let info = mk_info(&["4.17.21"], &[]);
    let mut state = ResolveState::new(
        HashMap::from([("lodash".to_string(), "^4.0.0".to_string())]),
        override_set("lodash", "99.0.0"),
    );
    state.seed_root_edges().unwrap();

    let edge = state.task_queue.pop_front().unwrap();
    process_edge(&edge, &info, &mut state).unwrap();

    assert_eq!(
        state.resolved[&CanonicalKey::npm("lodash")][0]
            .0
            .to_string(),
        "4.17.21"
    );
    assert!(state.overrides.take_hits().is_empty());
}

#[test]
fn process_edge_path_selector_splits_two_parents() {
    // `lpm.overrides: { "react>lodash": "3.10.1" }` — only the
    // edge originating from `react` is forced; the root-level
    // `lodash` edge keeps its natural pick. Two distinct lodash
    // nodes coexist in the resolved tree (split-by-context).
    //
    // split_targets gate: this test enqueues the override-bearing
    // edge BEFORE the natural edge, so the
    // override allocates `lodash@3.10.1` first; the subsequent
    // root edge must NOT silently inherit that forced version
    // via range-satisfies dedupe (3.10.1 satisfies `>=3.0.0`).
    // The regression was a path-selector override leaking into every
    // sibling of `react`. `OverrideSet::split_targets` (containing
    // "lodash") forces exact-match dedupe on every slow-path edge, so
    // the root edge allocates the natural 4.17.21 in its own node.
    let info = mk_info(&["4.17.21", "3.10.1"], &[]);
    let mut deps = HashMap::new();
    deps.insert("lodash".to_string(), ">=3.0.0".to_string());
    let mut state = ResolveState::new(deps, override_set("react>lodash", "3.10.1"));

    // Hand-seed both parents WITHOUT calling `seed_root_edges()`,
    // which would push the root>lodash edge first. Reverse order
    // (react edge enqueued before root edge) is what surfaces the
    // override-leak regression.
    state.nodes.push(ResolvedNodeBuilder {
        canonical: CanonicalKey::Root,
        version: NpmVersion::new(0, 0, 0),
        optional: false,
        self_platform_compatible: true,
        host_materializable: true,
        deferred_selected_event: None,
        children: Vec::new(),
    });
    state
        .resolved
        .insert(CanonicalKey::Root, vec![(NpmVersion::new(0, 0, 0), 0)]);
    state.nodes.push(ResolvedNodeBuilder {
        canonical: CanonicalKey::npm("react"),
        version: NpmVersion::parse("18.0.0").unwrap(),
        optional: false,
        self_platform_compatible: true,
        host_materializable: true,
        deferred_selected_event: None,
        children: Vec::new(),
    });
    state.resolved.insert(
        CanonicalKey::npm("react"),
        vec![(NpmVersion::parse("18.0.0").unwrap(), 1)],
    );

    // React edge first — applies override, allocates lodash@3.10.1.
    state.task_queue.push_back(Edge {
        parent: 1,
        local_name: "lodash".to_string(),
        canonical: CanonicalKey::npm("lodash"),
        range: NpmRange::parse(">=3.0.0").unwrap(),
        behavior: DepBehavior {
            peer: false,
            optional: false,
            from_local_override: false,
        },
    });
    // Root edge second — must allocate natural 4.17.21, NOT reuse
    // the forced 3.10.1 the react edge just allocated.
    state.task_queue.push_back(Edge {
        parent: 0,
        local_name: "lodash".to_string(),
        canonical: CanonicalKey::npm("lodash"),
        range: NpmRange::parse(">=3.0.0").unwrap(),
        behavior: DepBehavior {
            peer: false,
            optional: false,
            from_local_override: false,
        },
    });

    while let Some(edge) = state.task_queue.pop_front() {
        process_edge(&edge, &info, &mut state).unwrap();
    }

    let lodash_entries = &state.resolved[&CanonicalKey::npm("lodash")];
    let mut versions: Vec<String> = lodash_entries.iter().map(|(v, _)| v.to_string()).collect();
    versions.sort();
    assert_eq!(
        versions,
        vec!["3.10.1", "4.17.21"],
        "path-selector override splits lodash into two versions \
         regardless of edge processing order"
    );

    // The root edge resolved to natural (4.17.21).
    let root_lodash_id = state.nodes[0]
        .children
        .iter()
        .find(|(name, _)| name == "lodash")
        .map(|(_, id)| *id)
        .unwrap();
    assert_eq!(
        state.nodes[root_lodash_id as usize].version.to_string(),
        "4.17.21",
        "root edge must resolve to natural pick (not leaked from earlier-allocated forced node)"
    );

    // The react edge resolved to the override (3.10.1).
    let react_lodash_id = state.nodes[1]
        .children
        .iter()
        .find(|(name, _)| name == "lodash")
        .map(|(_, id)| *id)
        .unwrap();
    assert_eq!(
        state.nodes[react_lodash_id as usize].version.to_string(),
        "3.10.1"
    );

    let hits = state.overrides.take_hits();
    assert_eq!(hits.len(), 1, "only the path-selector edge records a hit");
    assert_eq!(hits[0].via_parent.as_deref(), Some("react"));
    assert_eq!(hits[0].to_version, "3.10.1");
}

#[test]
fn process_edge_path_selector_does_not_leak_to_sibling_parent() {
    // Regression test: two transitive parents pull the same
    // canonical: `react > lodash` (path-selector matched) and
    // `redux > lodash` (NOT matched). The override edge processes
    // first, allocating `lodash@3.10.1`. Without the
    // `split_targets` gate, the redux edge's range-satisfies dedupe
    // would find 3.10.1 satisfying `>=3.0.0` and silently reuse —
    // leaking the path-selector override into a parent the user
    // didn't select. With the gate, redux gets the natural pick
    // (4.17.21) in its own node.
    let info = mk_info(&["4.17.21", "3.10.1"], &[]);
    // No root-level lodash edge — the leak is parent-to-parent
    // among transitive deps, not parent-to-root.
    let deps = HashMap::new();
    let mut state = ResolveState::new(deps, override_set("react>lodash", "3.10.1"));

    // Root pseudo-node + two parents.
    state.nodes.push(ResolvedNodeBuilder {
        canonical: CanonicalKey::Root,
        version: NpmVersion::new(0, 0, 0),
        optional: false,
        self_platform_compatible: true,
        host_materializable: true,
        deferred_selected_event: None,
        children: Vec::new(),
    });
    state
        .resolved
        .insert(CanonicalKey::Root, vec![(NpmVersion::new(0, 0, 0), 0)]);
    state.nodes.push(ResolvedNodeBuilder {
        canonical: CanonicalKey::npm("react"),
        version: NpmVersion::parse("18.0.0").unwrap(),
        optional: false,
        self_platform_compatible: true,
        host_materializable: true,
        deferred_selected_event: None,
        children: Vec::new(),
    });
    state.resolved.insert(
        CanonicalKey::npm("react"),
        vec![(NpmVersion::parse("18.0.0").unwrap(), 1)],
    );
    state.nodes.push(ResolvedNodeBuilder {
        canonical: CanonicalKey::npm("redux"),
        version: NpmVersion::parse("4.0.0").unwrap(),
        optional: false,
        self_platform_compatible: true,
        host_materializable: true,
        deferred_selected_event: None,
        children: Vec::new(),
    });
    state.resolved.insert(
        CanonicalKey::npm("redux"),
        vec![(NpmVersion::parse("4.0.0").unwrap(), 2)],
    );

    // React's lodash edge first (path-selector match, override applies).
    state.task_queue.push_back(Edge {
        parent: 1,
        local_name: "lodash".to_string(),
        canonical: CanonicalKey::npm("lodash"),
        range: NpmRange::parse(">=3.0.0").unwrap(),
        behavior: DepBehavior {
            peer: false,
            optional: false,
            from_local_override: false,
        },
    });
    // Redux's lodash edge second (no path-selector match, must
    // allocate natural — must NOT reuse react's forced 3.10.1).
    state.task_queue.push_back(Edge {
        parent: 2,
        local_name: "lodash".to_string(),
        canonical: CanonicalKey::npm("lodash"),
        range: NpmRange::parse(">=3.0.0").unwrap(),
        behavior: DepBehavior {
            peer: false,
            optional: false,
            from_local_override: false,
        },
    });

    while let Some(edge) = state.task_queue.pop_front() {
        process_edge(&edge, &info, &mut state).unwrap();
    }

    let react_lodash_id = state.nodes[1]
        .children
        .iter()
        .find(|(name, _)| name == "lodash")
        .map(|(_, id)| *id)
        .unwrap();
    let redux_lodash_id = state.nodes[2]
        .children
        .iter()
        .find(|(name, _)| name == "lodash")
        .map(|(_, id)| *id)
        .unwrap();

    assert_eq!(
        state.nodes[react_lodash_id as usize].version.to_string(),
        "3.10.1",
        "react > lodash applies the path-selector override"
    );
    assert_eq!(
        state.nodes[redux_lodash_id as usize].version.to_string(),
        "4.17.21",
        "redux > lodash does NOT inherit react's forced version (split_targets gate)"
    );
    assert_ne!(
        react_lodash_id, redux_lodash_id,
        "the two parents resolve to distinct lodash nodes"
    );
}

// ── bundleDependencies skip ───────────────────────────────────

#[test]
fn enqueue_child_deps_skips_bundled_names() {
    // Parent declares `bundleDependencies: ["lodash"]` AND
    // `dependencies: { lodash: "^4", react: "^18" }`. The
    // resolver must NOT enqueue `lodash` as a separate edge —
    // it's vendored inside the parent's tarball — but must still
    // enqueue `react`.
    let mut info = mk_info(&["1.0.0"], &[("lodash", "^4.0.0"), ("react", "^18.0.0")]);
    assert!(info.update_manifest_version("1.0.0", |manifest| {
        manifest
            .dependencies
            .iter_mut()
            .find(|dependency| dependency.name == "lodash")
            .expect("lodash fixture dependency")
            .bundled = true;
    }));

    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    state.nodes.push(ResolvedNodeBuilder {
        canonical: CanonicalKey::npm("parent"),
        version: NpmVersion::parse("1.0.0").unwrap(),
        optional: false,
        self_platform_compatible: true,
        host_materializable: true,
        deferred_selected_event: None,
        children: Vec::new(),
    });
    enqueue_child_deps(
        0,
        &CanonicalKey::npm("parent"),
        &NpmVersion::parse("1.0.0").unwrap(),
        &info,
        &mut state,
    )
    .unwrap();

    let queued: Vec<&str> = state
        .task_queue
        .iter()
        .map(|e| e.local_name.as_str())
        .collect();
    assert_eq!(
        queued,
        vec!["react"],
        "lodash skipped (bundled); react enqueued"
    );
}

#[test]
fn enqueue_child_deps_no_bundled_names_unchanged() {
    // Sanity baseline: with no bundleDependencies, every dep
    // gets enqueued (the no-bundling fast path is byte-identical
    // to the unbundled fast path).
    let info = mk_info(&["1.0.0"], &[("lodash", "^4.0.0"), ("react", "^18.0.0")]);
    // No bundled_dep_names entry for 1.0.0.

    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    state.nodes.push(ResolvedNodeBuilder {
        canonical: CanonicalKey::npm("parent"),
        version: NpmVersion::parse("1.0.0").unwrap(),
        optional: false,
        self_platform_compatible: true,
        host_materializable: true,
        deferred_selected_event: None,
        children: Vec::new(),
    });
    enqueue_child_deps(
        0,
        &CanonicalKey::npm("parent"),
        &NpmVersion::parse("1.0.0").unwrap(),
        &info,
        &mut state,
    )
    .unwrap();

    let mut queued: Vec<&str> = state
        .task_queue
        .iter()
        .map(|e| e.local_name.as_str())
        .collect();
    queued.sort();
    assert_eq!(queued, vec!["lodash", "react"]);
}

#[test]
fn enqueue_child_deps_omits_optional_dependencies_when_disabled() {
    let mut info = mk_info(
        &["1.0.0"],
        &[("required-child", "^1.0.0"), ("optional-child", "^2.0.0")],
    );
    assert!(info.update_manifest_version("1.0.0", |manifest| {
        manifest
            .dependencies
            .iter_mut()
            .find(|dependency| dependency.name == "optional-child")
            .expect("optional-child fixture dependency")
            .optional = true;
    }));

    let mut state = ResolveState::new_with_options(HashMap::new(), OverrideSet::empty(), false);
    state.nodes.push(ResolvedNodeBuilder {
        canonical: CanonicalKey::npm("parent"),
        version: NpmVersion::parse("1.0.0").unwrap(),
        optional: false,
        self_platform_compatible: true,
        host_materializable: true,
        deferred_selected_event: None,
        children: Vec::new(),
    });
    enqueue_child_deps(
        0,
        &CanonicalKey::npm("parent"),
        &NpmVersion::parse("1.0.0").unwrap(),
        &info,
        &mut state,
    )
    .unwrap();

    let queued: Vec<&str> = state
        .task_queue
        .iter()
        .map(|edge| edge.local_name.as_str())
        .collect();
    assert_eq!(queued, vec!["required-child"]);
}

// ── workspace: defense-in-depth at resolver entry ────────────

#[test]
fn seed_root_edges_rejects_workspace_specifier() {
    // A `workspace:*` root dep means lpm-workspace's upstream
    // rewrite step missed this entry — the resolver must surface
    // a specific error pointing at the real cause, not propagate
    // an opaque semver-parse failure from `NpmRange::parse`.
    let mut deps = HashMap::new();
    deps.insert("internal-pkg".to_string(), "workspace:*".to_string());
    let mut state = ResolveState::new(deps, OverrideSet::empty());
    let err = state.seed_root_edges().unwrap_err();
    match err {
        ResolveError::Internal(msg) => {
            assert!(
                msg.contains("workspace:") && msg.contains("lpm-workspace"),
                "error must point at the workspace-rewrite layer: {msg}"
            );
        }
        other => panic!("expected Internal error, got {other:?}"),
    }
}

#[test]
fn enqueue_child_deps_rejects_required_workspace_specifier() {
    let info = mk_info(
        &["1.0.0"],
        &[("workspace-leak", "workspace:^1"), ("plain-dep", "^2.0.0")],
    );

    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    state.nodes.push(ResolvedNodeBuilder {
        canonical: CanonicalKey::npm("parent"),
        version: NpmVersion::parse("1.0.0").unwrap(),
        optional: false,
        self_platform_compatible: true,
        host_materializable: true,
        deferred_selected_event: None,
        children: Vec::new(),
    });
    let error = enqueue_child_deps(
        0,
        &CanonicalKey::npm("parent"),
        &NpmVersion::parse("1.0.0").unwrap(),
        &info,
        &mut state,
    )
    .expect_err("required workspace dependency must fail");

    assert!(error.to_string().contains("workspace-leak"));
}

#[test]
fn enqueue_child_deps_skips_workspace_edge_for_selected_workspace_version() {
    let mut info = mk_info(
        &["1.0.0"],
        &[
            ("registry-child", "^2.0.0"),
            ("workspace-child", "workspace:*"),
        ],
    );
    info.workspace_versions
        .insert(NpmVersion::parse("1.0.0").unwrap());
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    state.nodes.push(ResolvedNodeBuilder {
        canonical: CanonicalKey::npm("workspace-parent"),
        version: NpmVersion::parse("1.0.0").unwrap(),
        optional: false,
        self_platform_compatible: true,
        host_materializable: true,
        deferred_selected_event: None,
        children: Vec::new(),
    });

    enqueue_child_deps(
        0,
        &CanonicalKey::npm("workspace-parent"),
        &NpmVersion::parse("1.0.0").unwrap(),
        &info,
        &mut state,
    )
    .unwrap();

    assert_eq!(state.task_queue.len(), 1);
    assert_eq!(state.task_queue[0].local_name, "registry-child");
}

#[test]
fn enqueue_child_deps_rejects_workspace_edge_for_unmarked_selected_version() {
    let mut info = mk_info(&["2.0.0"], &[("workspace-child", "workspace:*")]);
    info.workspace_versions
        .insert(NpmVersion::parse("1.0.0").unwrap());
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    state.nodes.push(ResolvedNodeBuilder {
        canonical: CanonicalKey::npm("registry-parent"),
        version: NpmVersion::parse("2.0.0").unwrap(),
        optional: false,
        self_platform_compatible: true,
        host_materializable: true,
        deferred_selected_event: None,
        children: Vec::new(),
    });

    let error = enqueue_child_deps(
        0,
        &CanonicalKey::npm("registry-parent"),
        &NpmVersion::parse("2.0.0").unwrap(),
        &info,
        &mut state,
    )
    .expect_err("workspace marker for another version must not exempt registry metadata");

    assert!(error.to_string().contains("workspace-child"));
}

#[test]
fn enqueue_child_deps_rejects_invalid_required_range() {
    let info = mk_info(&[("1.0.0")], &[("malformed-child", "~X0^.00")]);
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    state.nodes.push(ResolvedNodeBuilder {
        canonical: CanonicalKey::npm("parent"),
        version: NpmVersion::parse("1.0.0").unwrap(),
        optional: false,
        self_platform_compatible: true,
        host_materializable: true,
        deferred_selected_event: None,
        children: Vec::new(),
    });

    let error = enqueue_child_deps(
        0,
        &CanonicalKey::npm("parent"),
        &NpmVersion::parse("1.0.0").unwrap(),
        &info,
        &mut state,
    )
    .expect_err("invalid required range must fail");

    let message = error.to_string();
    assert!(message.contains("parent@1.0.0"));
    assert!(message.contains("malformed-child"));
    assert!(message.contains("~X0^.00"));
}

#[test]
fn is_workspace_specifier_detects_the_prefix() {
    assert!(is_workspace_specifier("workspace:*"));
    assert!(is_workspace_specifier("workspace:^1.0.0"));
    assert!(is_workspace_specifier("  workspace:~"));
    assert!(!is_workspace_specifier("^1.0.0"));
    assert!(!is_workspace_specifier("npm:foo@^1"));
    assert!(!is_workspace_specifier(""));
    // The match is on the literal prefix; `workspaces:` (typo)
    // should NOT trigger so the caller's normal range-parse
    // failure surfaces the real issue.
    assert!(!is_workspace_specifier("workspaces:*"));
}

// ── Eager-peer collection tests ───────────────────────────────
//
// Peer-collection contract:
//   1. Every `peerDependencies` entry on the (canonical, version)
//      under enqueue produces ONE `PeerRequirement` on
//      `state.peer_requirements`.
//   2. Peers are NEVER pushed to `state.task_queue` and NEVER
//      added to the consumer's `n.children`.
//   3. Defenses (workspace, invalid range, alias rewrite) match
//      the regular-deps loop semantically.
//   4. `optional_peer_names` flag propagates onto the
//      requirement's `optional` field.
//
// The peer-drain pass then reads `state.peer_requirements` and
// synthesizes root-scoped ambient install edges through the fused
// dispatcher, consuming well-formed requirements produced here.

/// Build a `CachedPackageInfo` with peer_deps + optional_peer_names
/// populated for a single version. Mirrors `mk_info`'s shape.
fn mk_info_with_peers(
    versions: &[&str],
    deps_of_latest: &[(&str, &str)],
    peers_of_latest: &[(&str, &str)],
    optional_peers_of_latest: &[&str],
) -> CachedPackageInfo {
    let mut info = mk_info(versions, deps_of_latest);
    let Some(latest) = versions.first() else {
        return info;
    };
    let optional_peers = optional_peers_of_latest
        .iter()
        .copied()
        .collect::<HashSet<_>>();
    assert!(info.update_manifest_version(latest, |manifest| {
        manifest.peer_dependencies = peers_of_latest
            .iter()
            .map(|(name, range)| crate::provider::ManifestPeerDependency {
                name: (*name).to_owned(),
                range: (*range).to_owned(),
                alias: None,
                optional: optional_peers.contains(name),
            })
            .collect();
    }));
    info
}

/// Drive `enqueue_child_deps` against a freshly-allocated parent
/// node and return the mutated state for assertion. Encapsulates
/// the ResolveState scaffolding that every peer-collection test needs.
fn enqueue_for_parent(parent_canonical: CanonicalKey, info: &CachedPackageInfo) -> ResolveState {
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    state.nodes.push(ResolvedNodeBuilder {
        canonical: parent_canonical.clone(),
        version: NpmVersion::parse("1.0.0").unwrap(),
        optional: false,
        self_platform_compatible: true,
        host_materializable: true,
        deferred_selected_event: None,
        children: Vec::new(),
    });
    enqueue_child_deps(
        0,
        &parent_canonical,
        &NpmVersion::parse("1.0.0").unwrap(),
        info,
        &mut state,
    )
    .unwrap();
    state
}

#[test]
fn peer_collection_records_one_requirement_per_peer() {
    // Parent declares `peerDependencies: { react: "^18.0.0" }`.
    // After `enqueue_child_deps`, exactly one PeerRequirement
    // should be on the worklist — keyed on the consumer node id,
    // canonical "react", and parsed range "^18.0.0".
    let info = mk_info_with_peers(&["1.0.0"], &[], &[("react", "^18.0.0")], &[]);
    let state = enqueue_for_parent(CanonicalKey::npm("parent"), &info);

    assert_eq!(
        state.peer_requirements.len(),
        1,
        "exactly one peer requirement should be recorded"
    );
    let req = &state.peer_requirements[0];
    assert_eq!(req.consumer, 0, "consumer id is the parent node");
    assert_eq!(req.peer_name, "react");
    assert_eq!(req.canonical, CanonicalKey::npm("react"));
    assert!(
        req.range.satisfies(&NpmVersion::parse("18.2.0").unwrap()),
        "range parsed correctly (18.2.0 satisfies ^18.0.0)"
    );
    assert!(!req.optional, "optional flag defaults to false");
}

#[test]
fn peer_collection_runs_when_sparse_cache_omits_empty_dependency_entry() {
    let info = mk_info_with_peers(&["1.0.0"], &[], &[("react", "^18.0.0")], &[]);

    let state = enqueue_for_parent(CanonicalKey::npm("parent"), &info);

    assert_eq!(state.task_queue.len(), 0);
    assert_eq!(state.peer_requirements.len(), 1);
    assert_eq!(state.peer_requirements[0].peer_name, "react");
}

#[test]
fn peer_collection_does_not_push_to_task_queue() {
    // Peers go on `peer_requirements`, NOT `task_queue`. If a
    // future regression switches the push site, this test fires.
    let info = mk_info_with_peers(
        &["1.0.0"],
        &[("regular-dep", "^1.0.0")],
        &[("peer-dep", "^2.0.0")],
        &[],
    );
    let state = enqueue_for_parent(CanonicalKey::npm("parent"), &info);

    let queued: Vec<&str> = state
        .task_queue
        .iter()
        .map(|e| e.local_name.as_str())
        .collect();
    assert_eq!(
        queued,
        vec!["regular-dep"],
        "task_queue gets ONLY regular deps; peers must not leak in"
    );
    assert_eq!(state.peer_requirements.len(), 1);
    assert_eq!(state.peer_requirements[0].peer_name, "peer-dep");
}

#[test]
fn peer_collection_regular_dependency_shadows_same_named_peer_requirement() {
    let info = mk_info_with_peers(&["1.0.0"], &[("zod", "^4.3.6")], &[("zod", "^4.0.0")], &[]);
    let state = enqueue_for_parent(CanonicalKey::npm("parent"), &info);

    assert_eq!(state.task_queue.len(), 1);
    assert_eq!(state.task_queue[0].local_name, "zod");
    assert!(
        state.peer_requirements.is_empty(),
        "a regular dependency must not also create peer context for the same local name"
    );
}

#[test]
fn peer_collection_does_not_mutate_consumer_children() {
    // **Contract assertion.** The consumer node's `children` list
    // must not gain a peer entry. If a future change accidentally
    // pushes a peer onto `n.children`, the v2 graph-key derivation
    // would silently fold the peer into the dependency portion of
    // the key, breaking peer-divergent link-entry isolation.
    let info = mk_info_with_peers(&["1.0.0"], &[], &[("react", "^18.0.0")], &[]);
    let state = enqueue_for_parent(CanonicalKey::npm("parent"), &info);

    assert!(
        state.nodes[0].children.is_empty(),
        "consumer.children must remain empty when only peers are declared \
         (peer collection must not write to children)"
    );
    assert_eq!(state.peer_requirements.len(), 1);
}

#[test]
fn peer_collection_optional_flag_propagated() {
    // `peerDependenciesMeta.optional: true` lands in
    // `info.optional_peer_names`. The collector copies the flag
    // onto the requirement so the peer-drain step can skip
    // ambient-install synthesis for opted-out peers.
    let info = mk_info_with_peers(
        &["1.0.0"],
        &[],
        &[("react", "^18.0.0"), ("redux", "^4.0.0")],
        &["react"], // react is optional, redux is required
    );
    let state = enqueue_for_parent(CanonicalKey::npm("parent"), &info);

    assert_eq!(state.peer_requirements.len(), 2);
    let mut by_name: HashMap<&str, &PeerRequirement> = HashMap::new();
    for req in &state.peer_requirements {
        by_name.insert(req.peer_name.as_str(), req);
    }
    assert!(
        by_name["react"].optional,
        "react is in optional_peer_names → optional=true"
    );
    assert!(
        !by_name["redux"].optional,
        "redux is NOT in optional_peer_names → optional=false"
    );
}

#[test]
fn peer_collection_alias_aware() {
    // npm permits a peer to be declared via alias —
    // `"my-react": "npm:react@^18"` is equivalent to
    // `peerDependencies: { react: "^18" }` re-keyed under
    // `my-react`. The collector must record the canonical as
    // `react` (registry identity) so the peer-drain fetches the right
    // manifest, while preserving the local `peer_name = "my-react"`
    // for the eventual `ResolvedPackage.peers` edge label.
    let mut info = mk_info_with_peers(&["1.0.0"], &[], &[("my-react", "^18.0.0")], &[]);
    assert!(info.update_manifest_version("1.0.0", |manifest| {
        manifest
            .peer_dependencies
            .first_mut()
            .expect("peer alias fixture")
            .alias = Some("react".to_string());
    }));

    let state = enqueue_for_parent(CanonicalKey::npm("parent"), &info);
    assert_eq!(state.peer_requirements.len(), 1);
    let req = &state.peer_requirements[0];
    assert_eq!(req.peer_name, "my-react", "local name preserved");
    assert_eq!(
        req.canonical,
        CanonicalKey::npm("react"),
        "canonical resolved through alias to the registry target"
    );
}

#[test]
fn peer_collection_rejects_required_workspace_specifier() {
    let info = mk_info_with_peers(
        &["1.0.0"],
        &[],
        &[("legit-peer", "^1.0.0"), ("internal-peer", "workspace:*")],
        &[],
    );
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    state.nodes.push(ResolvedNodeBuilder {
        canonical: CanonicalKey::npm("parent"),
        version: NpmVersion::parse("1.0.0").unwrap(),
        optional: false,
        self_platform_compatible: true,
        host_materializable: true,
        deferred_selected_event: None,
        children: Vec::new(),
    });
    let error = enqueue_child_deps(
        0,
        &CanonicalKey::npm("parent"),
        &NpmVersion::parse("1.0.0").unwrap(),
        &info,
        &mut state,
    )
    .expect_err("required workspace peer must fail");
    assert!(error.to_string().contains("internal-peer"));
}

#[test]
fn peer_collection_skips_workspace_peer_for_selected_workspace_version() {
    let mut info = mk_info_with_peers(
        &["1.0.0"],
        &[],
        &[
            ("registry-peer", "^1.0.0"),
            ("workspace-peer", "workspace:*"),
        ],
        &[],
    );
    info.workspace_versions
        .insert(NpmVersion::parse("1.0.0").unwrap());
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    state.nodes.push(ResolvedNodeBuilder {
        canonical: CanonicalKey::npm("workspace-parent"),
        version: NpmVersion::parse("1.0.0").unwrap(),
        optional: false,
        self_platform_compatible: true,
        host_materializable: true,
        deferred_selected_event: None,
        children: Vec::new(),
    });

    enqueue_child_deps(
        0,
        &CanonicalKey::npm("workspace-parent"),
        &NpmVersion::parse("1.0.0").unwrap(),
        &info,
        &mut state,
    )
    .unwrap();

    assert_eq!(state.peer_requirements.len(), 1);
    assert_eq!(state.peer_requirements[0].peer_name, "registry-peer");
}

#[test]
fn peer_collection_rejects_invalid_required_range() {
    let info = mk_info_with_peers(
        &["1.0.0"],
        &[],
        &[("good-peer", "^1.0.0"), ("bad-peer", "~X0^.00")],
        &[],
    );
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    state.nodes.push(ResolvedNodeBuilder {
        canonical: CanonicalKey::npm("parent"),
        version: NpmVersion::parse("1.0.0").unwrap(),
        optional: false,
        self_platform_compatible: true,
        host_materializable: true,
        deferred_selected_event: None,
        children: Vec::new(),
    });
    let error = enqueue_child_deps(
        0,
        &CanonicalKey::npm("parent"),
        &NpmVersion::parse("1.0.0").unwrap(),
        &info,
        &mut state,
    )
    .expect_err("invalid required peer range must fail");
    assert!(error.to_string().contains("bad-peer"));
}

#[test]
fn peer_collection_skips_invalid_optional_range() {
    let info = mk_info_with_peers(&["1.0.0"], &[], &[("bad-peer", "~X0^.00")], &["bad-peer"]);
    let state = enqueue_for_parent(CanonicalKey::npm("parent"), &info);
    assert!(state.peer_requirements.is_empty());
}

#[test]
fn peer_collection_deterministic_order() {
    // The collector sorts peer entries alphabetically before
    // pushing — same contract as the regular-deps loop. Without
    // this, HashMap iteration order would leak into
    // `peer_requirements`'s order, producing non-reproducible
    // lockfile output when the peer-drain drives ambient-install
    // edge ordering off the worklist.
    let info = mk_info_with_peers(
        &["1.0.0"],
        &[],
        // Insertion order is intentionally the WORST possible
        // for a stable sort: reverse-alphabetic.
        &[("zoo", "^1.0.0"), ("middle", "^1.0.0"), ("alpha", "^1.0.0")],
        &[],
    );
    let state = enqueue_for_parent(CanonicalKey::npm("parent"), &info);
    let names: Vec<&str> = state
        .peer_requirements
        .iter()
        .map(|r| r.peer_name.as_str())
        .collect();
    assert_eq!(
        names,
        vec!["alpha", "middle", "zoo"],
        "peer requirements sorted alphabetically for determinism"
    );
}

#[test]
fn peer_collection_no_peer_deps_is_empty_worklist() {
    // Hot path / sanity baseline: a package with NO peer
    // declarations produces an empty worklist. This test guards
    // against an accidental regression where peer collection becomes
    // noisy (e.g., a stray `entry().or_insert_with` populating
    // empty entries).
    let info = mk_info(&["1.0.0"], &[("regular", "^1.0.0")]);
    let state = enqueue_for_parent(CanonicalKey::npm("parent"), &info);
    assert!(state.peer_requirements.is_empty());
    assert_eq!(state.task_queue.len(), 1, "regular dep enqueued normally");
}

// ── Eager peer auto-install drain tests ──────────────────────
//
// `drain_peer_requirements_one_pass` contract:
//   1. Pure classify-and-synthesize pass: reads `state.resolved`
//      and `state.peer_requirements`, fetches manifests for
//      unmet canonicals via the supplied closure, and returns
//      ambient root-scoped Edges for the caller to drain.
//   2. Satisfied groups (some node in `state.resolved` already
//      threads every range) are SKIPPED — no synthesis, the
//      existing `into_resolved_packages` peer-derivation handles
//      output.
//   3. All-optional groups are SKIPPED regardless of
//      `auto_install_peers`.
//   4. With `auto_install_peers = false`, ALL groups are
//      skipped — warn-only behavior.
//   5. Required-but-unsatisfiable groups (no version threads
//      every range) raise `ResolveError::PeerConflict`.
//   6. Synthesized Edges are root-scoped (`parent = 0`), behave
//      as regular required deps, and pin the canonical to the
//      exact chosen version.
//
// These tests drive the helper directly with a hand-built
// closure that returns pre-canned manifests. End-to-end
// integration through the dispatcher is exercised by the
// resolve-tier tests in `resolve::tests`.

/// Stand-in for an `Arc<CachedPackageInfo>` returned by the
/// fetch closure. Tests pre-populate a name → info map and the
/// closure looks up by canonical name.
fn mk_info_arc(versions: &[&str], deps_of_latest: &[(&str, &str)]) -> Arc<CachedPackageInfo> {
    Arc::new(mk_info(versions, deps_of_latest))
}

/// Build a minimal `state.peer_requirements` entry. The
/// `consumer` is encoded as a plain `NodeId` — tests pre-create
/// the consumer node so `state.nodes[consumer]` resolves for
/// `PeerConflict` error rendering.
fn mk_peer_req(
    consumer: NodeId,
    peer_name: &str,
    canonical: CanonicalKey,
    range: &str,
    optional: bool,
) -> PeerRequirement {
    PeerRequirement {
        consumer,
        peer_name: peer_name.to_string(),
        canonical,
        range: NpmRange::parse(range).unwrap(),
        optional,
        range_overridden: false,
        from_local_override: false,
    }
}

#[test]
fn peer_resolution_cache_key_uses_canonical_and_sorted_parent_peer_context() {
    let legacy_req = mk_peer_req(1, "react", CanonicalKey::npm("react"), "^17.0.0", false);
    let modern_req = mk_peer_req(2, "react", CanonicalKey::npm("react"), "^18.0.0", false);

    let canonical = CanonicalKey::npm("react");
    let forward = peer_resolution_cache_key(&canonical, &[&legacy_req, &modern_req]);
    let reversed = peer_resolution_cache_key(&canonical, &[&modern_req, &legacy_req]);
    assert_eq!(
        forward, reversed,
        "parent peer context hash must be order-insensitive"
    );

    let other_range_req = mk_peer_req(2, "react", CanonicalKey::npm("react"), "^19.0.0", false);
    let other_range = peer_resolution_cache_key(&canonical, &[&legacy_req, &other_range_req]);
    assert_ne!(
        forward, other_range,
        "different parent peer context must miss the cache"
    );

    let other_canonical =
        peer_resolution_cache_key(&CanonicalKey::npm("preact"), &[&legacy_req, &modern_req]);
    assert_ne!(
        forward, other_canonical,
        "same parent context for a different peer canonical must miss the cache"
    );
}

/// Pre-allocate a consumer node and return its NodeId. Mirrors
/// what `process_edge` would produce after consuming a regular
/// dep edge for the consumer.
fn push_node(state: &mut ResolveState, canonical: CanonicalKey, version: &str) -> NodeId {
    let id = state.nodes.len() as NodeId;
    state.nodes.push(ResolvedNodeBuilder {
        canonical: canonical.clone(),
        version: NpmVersion::parse(version).unwrap(),
        optional: false,
        self_platform_compatible: true,
        host_materializable: true,
        deferred_selected_event: None,
        children: Vec::new(),
    });
    state
        .resolved
        .entry(canonical)
        .or_default()
        .push((NpmVersion::parse(version).unwrap(), id));
    id
}

#[test]
fn process_edge_reuses_existing_node_for_the_natural_target_version() {
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let shared = CanonicalKey::npm("shared");
    let older = push_node(&mut state, shared.clone(), "1.2.0");
    let newer = push_node(&mut state, shared.clone(), "1.9.0");

    state.resolved.insert(
        shared.clone(),
        vec![
            (NpmVersion::parse("1.2.0").unwrap(), older),
            (NpmVersion::parse("1.9.0").unwrap(), newer),
        ],
    );

    let edge = Edge {
        parent: 0,
        local_name: "shared".to_string(),
        canonical: shared,
        range: NpmRange::parse("^1.0.0").unwrap(),
        behavior: DepBehavior {
            peer: false,
            optional: false,
            from_local_override: false,
        },
    };
    let info = mk_info(&["1.9.0", "1.2.0"], &[]);

    process_edge(&edge, &info, &mut state).unwrap();

    assert_eq!(
        state.nodes[0].children,
        vec![("shared".to_string(), newer)],
        "reuse must target the edge's natural selection"
    );
}

#[test]
fn root_edge_allocates_best_version_when_only_lower_existing_version_satisfies_range() {
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let shared = CanonicalKey::npm("shared");
    push_node(&mut state, shared.clone(), "1.2.0");

    let edge = Edge {
        parent: 0,
        local_name: "shared".to_string(),
        canonical: shared.clone(),
        range: NpmRange::parse("^1.0.0").unwrap(),
        behavior: DepBehavior {
            peer: false,
            optional: false,
            from_local_override: false,
        },
    };
    let info = mk_info(&["1.9.0", "1.2.0"], &[]);

    process_edge(&edge, &info, &mut state).unwrap();

    let root_shared_id = state.nodes[0]
        .children
        .iter()
        .find(|(name, _)| name == "shared")
        .map(|(_, id)| *id)
        .unwrap();
    assert_eq!(
        state.nodes[root_shared_id as usize].version.to_string(),
        "1.9.0",
        "root dependency edges must pick their natural best version, not a lower transitive version that already satisfies the range"
    );
    let mut versions: Vec<String> = state.resolved[&shared]
        .iter()
        .map(|(version, _)| version.to_string())
        .collect();
    versions.sort();
    assert_eq!(versions, vec!["1.2.0", "1.9.0"]);
}

#[test]
fn into_resolved_packages_binds_peer_by_consumer_range() {
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let plugin_id = push_node(&mut state, CanonicalKey::npm("plugin"), "1.0.0");
    let react_17_id = push_node(&mut state, CanonicalKey::npm("react"), "17.0.2");
    push_node(&mut state, CanonicalKey::npm("react"), "18.2.0");
    state.record_exact_peer_binding(plugin_id, "react".to_string(), react_17_id);

    let mut cache = HashMap::new();
    cache.insert(
        CanonicalKey::npm("plugin"),
        Arc::new(mk_info_with_peers(
            &["1.0.0"],
            &[],
            &[("react", "^17.0.0")],
            &[],
        )),
    );
    cache.insert(
        CanonicalKey::npm("react"),
        mk_info_arc(&["18.2.0", "17.0.2"], &[]),
    );

    let resolved = state.into_resolved_packages(&cache, &HashMap::new());
    let plugin = resolved
        .iter()
        .find(|pkg| pkg.package.canonical_name() == "plugin")
        .expect("plugin package present");
    assert_eq!(
        plugin.peers.as_ref(),
        &[lpm_common::PeerEdge::registry("react", "react", "17.0.2")],
        "greedy finalization should preserve the peer selected for this exact consumer"
    );
    assert_eq!(
        plugin.peer_targets.get("react"),
        Some(&lpm_common::ResolutionNodeId::new(react_17_id)),
    );
}

#[test]
fn into_resolved_packages_recomputes_required_reachability_from_the_final_graph() {
    let mut state = ResolveState::new(
        HashMap::from([("required-parent".to_string(), "1.0.0".to_string())]),
        OverrideSet::empty(),
    );
    state.seed_root_edges().expect("seed required root");
    state.nodes.push(ResolvedNodeBuilder {
        canonical: CanonicalKey::npm("required-parent"),
        version: NpmVersion::parse("1.0.0").expect("valid parent version"),
        optional: false,
        self_platform_compatible: true,
        host_materializable: true,
        deferred_selected_event: None,
        children: vec![("required-child".to_string(), 2)],
    });
    state.nodes.push(ResolvedNodeBuilder {
        canonical: CanonicalKey::npm("required-child"),
        version: NpmVersion::parse("1.0.0").expect("valid child version"),
        optional: true,
        self_platform_compatible: true,
        host_materializable: true,
        deferred_selected_event: None,
        children: Vec::new(),
    });
    state.nodes[0].children = vec![("required-parent".to_string(), 1)];
    let cache = HashMap::from([
        (
            CanonicalKey::npm("required-parent"),
            Arc::new(mk_info(&["1.0.0"], &[("required-child", "1.0.0")])),
        ),
        (
            CanonicalKey::npm("required-child"),
            Arc::new(mk_info(&["1.0.0"], &[])),
        ),
    ]);

    let packages = state.into_resolved_packages(&cache, &HashMap::new());
    let child = packages
        .iter()
        .find(|package| package.package.canonical_name() == "required-child")
        .expect("required child should be resolved");

    assert!(!child.optional);
}

#[tokio::test]
async fn peer_drain_satisfied_by_existing_skips_synthesis() {
    // The peer's canonical already has a node in the resolved
    // tree (e.g., react was a regular root dep) at a version
    // satisfying every consumer's range. The drain pass must
    // detect this and skip synthesis entirely — no fetch, no
    // ambient install.
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    let _root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let _react = push_node(&mut state, CanonicalKey::npm("react"), "18.2.0");
    let consumer = push_node(&mut state, CanonicalKey::npm("react-redux"), "9.0.0");

    state.peer_requirements.push(mk_peer_req(
        consumer,
        "react",
        CanonicalKey::npm("react"),
        "^18.0.0",
        false,
    ));

    let synth = drain_peer_requirements_one_pass(
        &mut state,
        true,
        // Closure must NOT be called — satisfied-by-existing
        // should short-circuit before any fetch.
        |canonical: CanonicalKey| async move {
            panic!("fetch closure called for already-satisfied peer {canonical}")
        },
    )
    .await
    .unwrap();
    assert!(
        synth.is_empty(),
        "no ambient install when peer is satisfied"
    );
    assert!(state.peer_requirements.is_empty(), "worklist drained");
}

#[tokio::test]
async fn peer_drain_synthesizes_ambient_for_missing_peer() {
    // The peer's canonical is NOT in the tree. With
    // `auto_install_peers = true`, the drain pass fetches the
    // manifest, picks the newest version satisfying the
    // consumer's range, and synthesizes a root-scoped Edge
    // pinning that version.
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    let _root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let consumer = push_node(&mut state, CanonicalKey::npm("react-redux"), "9.0.0");

    state.peer_requirements.push(mk_peer_req(
        consumer,
        "react",
        CanonicalKey::npm("react"),
        "^18.0.0",
        false,
    ));

    let info_arc = mk_info_arc(&["19.0.0", "18.2.0", "18.0.0", "17.0.2"], &[]);
    let synth = drain_peer_requirements_one_pass(&mut state, true, |canonical: CanonicalKey| {
        let info = info_arc.clone();
        async move {
            assert_eq!(canonical, CanonicalKey::npm("react"));
            Ok(info)
        }
    })
    .await
    .unwrap();

    assert_eq!(synth.len(), 1, "exactly one ambient install");
    let edge = &synth[0];
    assert_eq!(edge.parent, 0, "ambient install is root-scoped");
    assert_eq!(edge.canonical, CanonicalKey::npm("react"));
    assert_eq!(edge.local_name, "react");
    assert!(
        edge.range.satisfies(&NpmVersion::parse("18.2.0").unwrap()),
        "exact-pin range satisfies the chosen version"
    );
    assert!(
        !edge.range.satisfies(&NpmVersion::parse("19.0.0").unwrap()),
        "exact-pin range does NOT satisfy a sibling version"
    );
    assert!(
        !edge.behavior.peer && !edge.behavior.optional,
        "ambient install behaves as a required regular dep"
    );
}

#[tokio::test]
async fn peer_drain_skips_a_too_new_version_when_release_age_is_active() {
    let policy = ResolverPolicy::with_cutoff_unix(86_400, 1_735_776_000, Default::default());
    let mut state = ResolveState::new_with_options_and_policy(
        HashMap::new(),
        OverrideSet::empty(),
        true,
        policy,
    );
    push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let consumer = push_node(&mut state, CanonicalKey::npm("peer-consumer"), "1.0.0");
    state.peer_requirements.push(mk_peer_req(
        consumer,
        "peer-host",
        CanonicalKey::npm("peer-host"),
        "^1.0.0",
        false,
    ));
    let mut info = mk_info(&["1.1.0", "1.0.0"], &[]);
    set_published_at(&mut info, "1.1.0", "2025-01-03T00:00:00.000Z");
    set_published_at(&mut info, "1.0.0", "2025-01-01T00:00:00.000Z");
    let info = Arc::new(info);

    let synthesized = drain_peer_requirements_one_pass(&mut state, true, |_canonical| {
        let info = Arc::clone(&info);
        async move { Ok(info) }
    })
    .await
    .expect("an older policy-compliant peer version should be selected");

    assert_eq!(synthesized.len(), 1);
    assert!(
        synthesized[0]
            .range
            .satisfies(&NpmVersion::parse("1.0.0").unwrap())
    );
    assert!(
        !synthesized[0]
            .range
            .satisfies(&NpmVersion::parse("1.1.0").unwrap())
    );
}

#[tokio::test]
async fn peer_drain_latest_never_selects_above_the_dist_tag_target() {
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let consumer = push_node(&mut state, CanonicalKey::npm("peer-consumer"), "1.0.0");
    state.peer_requirements.push(mk_peer_req(
        consumer,
        "peer-host",
        CanonicalKey::npm("peer-host"),
        "latest",
        false,
    ));
    let mut info = mk_info(&["4.0.0", "3.1.0", "3.0.0"], &[]);
    info.latest_version = Some(NpmVersion::parse("3.1.0").unwrap());
    let info = Arc::new(info);

    let synthesized = drain_peer_requirements_one_pass(&mut state, true, |_canonical| {
        let info = Arc::clone(&info);
        async move { Ok(info) }
    })
    .await
    .expect("the latest peer tag should synthesize an ambient provider");

    assert_eq!(synthesized.len(), 1);
    assert!(
        synthesized[0]
            .range
            .satisfies(&NpmVersion::parse("3.1.0").unwrap())
    );
    assert!(
        !synthesized[0]
            .range
            .satisfies(&NpmVersion::parse("4.0.0").unwrap())
    );
}

#[tokio::test]
async fn peer_drain_latest_does_not_bind_an_existing_version_above_the_dist_tag() {
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    push_node(&mut state, CanonicalKey::Root, "0.0.0");
    push_node(&mut state, CanonicalKey::npm("peer-host"), "4.0.0");
    let consumer = push_node(&mut state, CanonicalKey::npm("peer-consumer"), "1.0.0");
    state.peer_requirements.push(mk_peer_req(
        consumer,
        "peer-host",
        CanonicalKey::npm("peer-host"),
        "latest",
        false,
    ));
    let mut info = mk_info(&["4.0.0", "3.1.0"], &[]);
    info.latest_version = Some(NpmVersion::parse("3.1.0").unwrap());
    let info = Arc::new(info);

    let synthesized = drain_peer_requirements_one_pass(&mut state, true, |_canonical| {
        let info = Arc::clone(&info);
        async move { Ok(info) }
    })
    .await
    .expect("latest must synthesize the dist-tag target instead of binding 4.0.0");

    assert_eq!(synthesized.len(), 1);
    assert!(
        synthesized[0]
            .range
            .satisfies(&NpmVersion::parse("3.1.0").unwrap())
    );
}

#[tokio::test]
async fn peer_drain_reuses_resolution_for_same_parent_peer_context_regardless_order() {
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    let _root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let legacy = push_node(&mut state, CanonicalKey::npm("legacy"), "1.0.0");
    let modern = push_node(&mut state, CanonicalKey::npm("modern"), "2.0.0");

    let legacy_req = mk_peer_req(
        legacy,
        "react",
        CanonicalKey::npm("react"),
        "^17.0.0",
        false,
    );
    let modern_req = mk_peer_req(
        modern,
        "react",
        CanonicalKey::npm("react"),
        "^18.0.0",
        false,
    );
    state.peer_requirements.push(legacy_req.clone());
    state.peer_requirements.push(modern_req.clone());

    let info_arc = mk_info_arc(&["18.2.0", "17.0.2"], &[]);
    let fetch_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

    let first = drain_peer_requirements_one_pass(&mut state, true, |_canonical| {
        let info = info_arc.clone();
        let fetch_count = fetch_count.clone();
        async move {
            fetch_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(info)
        }
    })
    .await
    .unwrap();
    assert_eq!(first.len(), 1);

    state.peer_requirements.push(modern_req);
    state.peer_requirements.push(legacy_req);

    let second = drain_peer_requirements_one_pass(&mut state, true, |_canonical| {
        let info = info_arc.clone();
        let fetch_count = fetch_count.clone();
        async move {
            fetch_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(info)
        }
    })
    .await
    .unwrap();
    assert_eq!(second.len(), 1);
    assert_eq!(
        fetch_count.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "same peer canonical + same parent peer context should reuse the cached decision"
    );
}

#[tokio::test]
async fn peer_drain_telemetry_distinguishes_repeated_cached_and_satisfied_work() {
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    let _root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let _react = push_node(&mut state, CanonicalKey::npm("react"), "18.2.0");
    let react_consumer = push_node(&mut state, CanonicalKey::npm("react-user"), "1.0.0");
    let vue_consumer = push_node(&mut state, CanonicalKey::npm("vue-user"), "1.0.0");
    let optional_consumer = push_node(&mut state, CanonicalKey::npm("optional-user"), "1.0.0");
    state.peer_requirements.push(mk_peer_req(
        react_consumer,
        "react",
        CanonicalKey::npm("react"),
        "^18.0.0",
        false,
    ));
    let vue_requirement = mk_peer_req(
        vue_consumer,
        "vue",
        CanonicalKey::npm("vue"),
        "^3.0.0",
        false,
    );
    state.peer_requirements.push(vue_requirement.clone());
    state.peer_requirements.push(mk_peer_req(
        optional_consumer,
        "optional-peer",
        CanonicalKey::npm("optional-peer"),
        "^1.0.0",
        true,
    ));

    let vue_info = mk_info_arc(&["3.5.0"], &[]);
    let first = drain_peer_requirements_one_pass(&mut state, true, |canonical| {
        let vue_info = vue_info.clone();
        async move {
            assert_eq!(canonical, CanonicalKey::npm("vue"));
            Ok(vue_info)
        }
    })
    .await
    .expect("first peer drain should resolve the missing required peer");
    assert_eq!(first.len(), 1);

    state.peer_requirements.push(vue_requirement);
    let second = drain_peer_requirements_one_pass(&mut state, true, |canonical| async move {
        panic!("cached peer decision should not refetch {canonical}")
    })
    .await
    .expect("second peer drain should reuse the cached decision");
    assert_eq!(second.len(), 1);

    let snapshot = state.peer_work_stats.snapshot();
    assert_eq!(
        (
            snapshot.non_empty_pass_count,
            snapshot.requirement_count,
            snapshot.unique_requirement_count,
            snapshot.group_count,
            snapshot.already_satisfied_group_count,
            snapshot.classified_group_count,
            snapshot.skipped_opt_out_group_count,
            snapshot.resolution_cache_hit_count,
            snapshot.resolution_cache_miss_count,
            snapshot.manifest_lookup_count,
            snapshot.synthesized_edge_count,
        ),
        (2, 4, 3, 4, 1, 3, 1, 1, 1, 1, 2)
    );
}

#[tokio::test]
async fn required_peer_binding_promotes_an_existing_optional_provider() {
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let provider = push_node(&mut state, CanonicalKey::npm("peer-host"), "1.0.0");
    state.nodes[provider as usize].optional = true;
    let consumer = push_node(&mut state, CanonicalKey::npm("peer-consumer"), "1.0.0");
    state.peer_requirements.push(mk_peer_req(
        consumer,
        "peer-host",
        CanonicalKey::npm("peer-host"),
        "^1.0.0",
        false,
    ));

    let synthesized = drain_peer_requirements_one_pass(&mut state, true, |canonical| async move {
        panic!("existing peer provider must not fetch {canonical}")
    })
    .await
    .expect("bind existing peer provider");

    assert!(synthesized.is_empty());
    assert!(!state.nodes[provider as usize].optional);
}

#[tokio::test]
async fn peer_drain_binds_a_peer_the_project_declares_even_out_of_range() {
    let mut state = ResolveState::new(
        HashMap::from([("react".to_string(), "19.1.4".to_string())]),
        OverrideSet::empty(),
    );
    let root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let declared = push_node(&mut state, CanonicalKey::npm("react"), "19.1.4");
    state.nodes[root as usize]
        .children
        .push(("react".to_string(), declared));
    let consumer = push_node(&mut state, CanonicalKey::npm("react-dom"), "19.3.1");
    state.peer_requirements.push(mk_peer_req(
        consumer,
        "react",
        CanonicalKey::npm("react"),
        "^19.3.1",
        false,
    ));

    let synthesized = drain_peer_requirements_one_pass(&mut state, true, |canonical| async move {
        panic!("the declared provider must not fetch {canonical}")
    })
    .await
    .expect("bind the declared provider");

    assert!(synthesized.is_empty(), "no second react is installed");
    assert_eq!(
        state.peer_bindings[&consumer].get("react"),
        Some(&declared),
        "the consumer uses the project's react"
    );
    assert!(
        state.peer_conflicts.is_empty(),
        "the unmet-peer check reports the mismatch; a conflict report would repeat it and isolate the install"
    );
}

/// A project declaring `react@19.1.4` whose dependency peers on `react`
/// at `range`.
fn state_with_declared_react(
    range: &str,
    overrides: OverrideSet,
) -> (ResolveState, NodeId, NodeId) {
    let mut state = ResolveState::new(
        HashMap::from([("react".to_string(), "19.1.4".to_string())]),
        overrides,
    );
    let root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let declared = push_node(&mut state, CanonicalKey::npm("react"), "19.1.4");
    state.nodes[root as usize]
        .children
        .push(("react".to_string(), declared));
    let consumer = push_node(&mut state, CanonicalKey::npm("react-dom"), "19.1.4");
    state.peer_requirements.push(mk_peer_req(
        consumer,
        "react",
        CanonicalKey::npm("react"),
        range,
        false,
    ));
    (state, declared, consumer)
}

async fn drain_with_info(state: &mut ResolveState, info: Arc<CachedPackageInfo>) -> Vec<Edge> {
    drain_peer_requirements_one_pass(state, true, |_canonical| {
        let info = info.clone();
        async move { Ok(info) }
    })
    .await
    .expect("drain the peers")
}

#[tokio::test]
async fn peer_drain_never_reuses_a_provider_the_platform_skips() {
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let skipped = push_node(&mut state, CanonicalKey::npm("native"), "1.0.0");
    state.nodes[skipped as usize].optional = true;
    state.nodes[skipped as usize].self_platform_compatible = false;
    let consumer = push_node(&mut state, CanonicalKey::npm("plugin"), "1.0.0");
    state.peer_requirements.push(mk_peer_req(
        consumer,
        "native",
        CanonicalKey::npm("native"),
        "^1.0.0",
        false,
    ));

    let synthesized = drain_with_info(&mut state, mk_info_arc(&["1.1.0", "1.0.0"], &[])).await;

    assert_ne!(
        state
            .peer_bindings
            .get(&consumer)
            .and_then(|bindings| bindings.get("native")),
        Some(&skipped),
        "a provider the host skips can't serve the peer"
    );
    assert_eq!(synthesized.len(), 1);
    assert_eq!(synthesized[0].range.raw(), "1.1.0");
}

#[tokio::test]
async fn peer_drain_installs_a_peer_whose_aliased_peer_accepts_the_projects_alias() {
    let mut state = ResolveState::new(
        HashMap::from([("my-rx".to_string(), "npm:rx@1.0.0".to_string())]),
        OverrideSet::empty(),
    );
    state
        .root_aliases
        .insert("my-rx".to_string(), "rx".to_string());
    let root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let declared = push_node(&mut state, CanonicalKey::npm("rx"), "1.0.0");
    state.nodes[root as usize]
        .children
        .push(("my-rx".to_string(), declared));
    let consumer = push_node(&mut state, CanonicalKey::npm("dom-host"), "1.0.0");
    state.peer_requirements.push(mk_peer_req(
        consumer,
        "dom",
        CanonicalKey::npm("dom"),
        "*",
        false,
    ));
    let manifest = |version: &str, range: &str| crate::provider::ManifestVersion {
        version: NpmVersion::parse(version).unwrap(),
        dependencies: Vec::new(),
        peer_dependencies: vec![crate::provider::ManifestPeerDependency {
            name: "my-rx".to_owned(),
            range: range.to_owned(),
            alias: Some("rx".to_owned()),
            optional: false,
        }],
        node_engine: None,
        platform: None,
        dist: CachedDistInfo {
            tarball_url: Some(format!("https://example.invalid/dom-{version}.tgz")),
            integrity: Some(format!("sha512-dom-{version}")),
            ..CachedDistInfo::default()
        },
    };
    let dom = Arc::new(CachedPackageInfo::from_manifest_versions(
        None,
        true,
        true,
        HashSet::new(),
        HashSet::new(),
        true,
        Some(NpmVersion::parse("2.0.0").unwrap()),
        vec![manifest("2.0.0", "^2.0.0"), manifest("1.0.0", "^1.0.0")],
    ));

    let synthesized = drain_with_info(&mut state, dom).await;

    assert_eq!(synthesized.len(), 1);
    assert_eq!(
        synthesized[0].range.raw(),
        "1.0.0",
        "dom@1.0.0's my-rx peer accepts the rx@1.0.0 the project declares as my-rx"
    );
}

#[tokio::test]
async fn peer_drain_leaves_an_optional_consumer_to_the_installed_peer_when_the_required_one_is_overridden()
 {
    let (mut state, declared, required) =
        state_with_declared_react("*", override_set("react-dom>react", "19.3.1"));
    let optional = push_node(&mut state, CanonicalKey::npm("optional-host"), "1.0.0");
    state.peer_requirements.push(mk_peer_req(
        optional,
        "react",
        CanonicalKey::npm("react"),
        "^19.3.0",
        true,
    ));

    let synthesized = drain_with_info(&mut state, mk_info_arc(&["19.3.1", "19.1.4"], &[])).await;

    assert_eq!(synthesized.len(), 1);
    assert_eq!(synthesized[0].range.raw(), "19.3.1");
    for consumer in [required, optional] {
        assert_ne!(
            state
                .peer_bindings
                .get(&consumer)
                .and_then(|bindings| bindings.get("react")),
            Some(&declared),
            "no consumer is held to the project's react when none binds to it as required"
        );
    }
}

#[tokio::test]
async fn peer_drain_installs_the_version_a_scoped_peer_override_pins_over_the_projects_own() {
    let (mut state, declared, consumer) =
        state_with_declared_react("^19.0.0", override_set("react-dom>react", "19.2.0"));

    let synthesized = drain_with_info(
        &mut state,
        mk_info_arc(&["19.3.1", "19.2.0", "19.1.4"], &[]),
    )
    .await;

    assert_eq!(synthesized.len(), 1, "the override's react is installed");
    assert_eq!(synthesized[0].range.raw(), "19.2.0");
    assert_ne!(
        state
            .peer_bindings
            .get(&consumer)
            .and_then(|bindings| bindings.get("react")),
        Some(&declared),
        "the override decides the consumer's react, not the project's declaration"
    );
}

#[tokio::test]
async fn peer_drain_never_binds_a_peer_to_an_optional_root_the_platform_skips() {
    let mut state = ResolveState::new(
        HashMap::from([("native".to_string(), "1.0.0".to_string())]),
        OverrideSet::empty(),
    );
    let root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let declared = push_node(&mut state, CanonicalKey::npm("native"), "1.0.0");
    state.nodes[declared as usize].optional = true;
    state.nodes[declared as usize].self_platform_compatible = false;
    state.nodes[root as usize]
        .children
        .push(("native".to_string(), declared));
    let consumer = push_node(&mut state, CanonicalKey::npm("plugin"), "1.0.0");
    state.peer_requirements.push(mk_peer_req(
        consumer,
        "native",
        CanonicalKey::npm("native"),
        "^2.0.0",
        false,
    ));

    let synthesized = drain_with_info(&mut state, mk_info_arc(&["2.0.0", "1.0.0"], &[])).await;

    assert_eq!(
        synthesized.len(),
        1,
        "the skipped optional root installs nothing, so the peer is installed"
    );
    assert_eq!(synthesized[0].range.raw(), "2.0.0");
}

#[tokio::test]
async fn peer_drain_binds_an_aliased_peer_to_the_projects_alias_of_the_same_package() {
    let mut state = ResolveState::new(
        HashMap::from([("my-rx".to_string(), "npm:rx@1.0.0".to_string())]),
        OverrideSet::empty(),
    );
    state
        .root_aliases
        .insert("my-rx".to_string(), "rx".to_string());
    let root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let declared = push_node(&mut state, CanonicalKey::npm("rx"), "1.0.0");
    state.nodes[root as usize]
        .children
        .push(("my-rx".to_string(), declared));
    let consumer = push_node(&mut state, CanonicalKey::npm("plugin"), "1.0.0");
    state.peer_requirements.push(mk_peer_req(
        consumer,
        "my-rx",
        CanonicalKey::npm("rx"),
        "^2.0.0",
        false,
    ));

    let synthesized = drain_peer_requirements_one_pass(&mut state, true, |canonical| async move {
        panic!("the declared alias must not fetch {canonical}")
    })
    .await
    .expect("bind the declared alias");

    assert!(synthesized.is_empty(), "no second rx is installed");
    assert_eq!(state.peer_bindings[&consumer].get("my-rx"), Some(&declared));
}

#[tokio::test]
async fn peer_drain_never_takes_a_root_alias_of_another_package_for_the_peer() {
    let mut state = ResolveState::new(
        HashMap::from([("react".to_string(), "npm:preact-compat@1.0.0".to_string())]),
        OverrideSet::empty(),
    );
    state
        .root_aliases
        .insert("react".to_string(), "preact-compat".to_string());
    let root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let compat = push_node(&mut state, CanonicalKey::npm("preact-compat"), "1.0.0");
    state.nodes[root as usize]
        .children
        .push(("react".to_string(), compat));
    let first = push_node(&mut state, CanonicalKey::npm("first"), "1.0.0");
    state.peer_requirements.push(mk_peer_req(
        first,
        "react",
        CanonicalKey::npm("react"),
        "^19.0.0",
        false,
    ));
    let react = mk_info_arc(&["19.3.1", "18.3.1"], &[]);

    let synthesized = drain_with_info(&mut state, react.clone()).await;
    assert_eq!(synthesized.len(), 1);
    assert_eq!(synthesized[0].range.raw(), "19.3.1");

    // The main loop installs the ambient react as a root child.
    let ambient = push_node(&mut state, CanonicalKey::npm("react"), "19.3.1");
    state.nodes[root as usize]
        .children
        .push(("react".to_string(), ambient));
    let second = push_node(&mut state, CanonicalKey::npm("second"), "1.0.0");
    state.peer_requirements.push(mk_peer_req(
        second,
        "react",
        CanonicalKey::npm("react"),
        "^18.0.0",
        false,
    ));
    let synthesized = drain_with_info(&mut state, react).await;

    assert_eq!(
        declared_roots(&state).get("react").map(|r| r.node),
        Some(compat),
        "an auto-installed react must not replace the project's preact-compat alias declaration"
    );
    assert!(
        synthesized.is_empty(),
        "an established ambient react singleton must not synthesize a second major silently"
    );
    assert_eq!(
        state
            .peer_bindings
            .get(&second)
            .and_then(|bindings| bindings.get("react")),
        Some(&ambient),
        "conflicting consumer reuses the established ambient singleton"
    );
    assert!(
        state
            .peer_conflicts
            .iter()
            .any(|c| c.canonical == "react" && c.chosen_version == "19.3.1"),
        "reusing an incompatible ambient singleton must emit a PeerConflictReport"
    );
}

#[tokio::test]
async fn peer_drain_counts_a_candidates_optional_peers_on_what_the_project_declares() {
    let (synthesized, _) =
        drain_react_dom_for_a_project_declaring_react(mk_info_with_peer_manifests(
            &[
                ("19.3.1", &[("react", "^19.3.1", true)]),
                ("19.1.4", &[("react", "^19.1.4", true)]),
            ],
            Some("19.3.1"),
        ))
        .await;

    assert_eq!(synthesized.len(), 1);
    assert_eq!(synthesized[0].range.raw(), "19.1.4");
}

#[tokio::test]
async fn peer_drain_never_counts_a_dist_tag_peer_range_as_accepting_the_projects_version() {
    let (synthesized, _) = drain_react_dom_at_range_for_a_project_declaring_react(
        ">=19.0.0",
        mk_info_with_version_peers(&[
            ("20.0.0", &[("react", "canary")]),
            ("19.1.4", &[("react", "^19.1.4")]),
        ]),
    )
    .await;

    assert_eq!(synthesized.len(), 1);
    assert_eq!(synthesized[0].range.raw(), "19.1.4");
}

#[tokio::test]
async fn peer_drain_puts_the_projects_versions_before_an_optional_consumers_range() {
    let mut state = ResolveState::new(
        HashMap::from([("react".to_string(), "19.1.4".to_string())]),
        OverrideSet::empty(),
    );
    let root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let react = push_node(&mut state, CanonicalKey::npm("react"), "19.1.4");
    state.nodes[root as usize]
        .children
        .push(("react".to_string(), react));
    let required = push_node(&mut state, CanonicalKey::npm("required-consumer"), "1.0.0");
    let optional = push_node(&mut state, CanonicalKey::npm("optional-consumer"), "1.0.0");
    state.peer_requirements.push(mk_peer_req(
        required,
        "react-dom",
        CanonicalKey::npm("react-dom"),
        "^19.0.0",
        false,
    ));
    state.peer_requirements.push(mk_peer_req(
        optional,
        "react-dom",
        CanonicalKey::npm("react-dom"),
        "^19.3.0",
        true,
    ));

    let synthesized = drain_with_info(
        &mut state,
        mk_info_with_version_peers(&[
            ("19.3.1", &[("react", "^19.3.1")]),
            ("19.1.4", &[("react", "^19.1.4")]),
        ]),
    )
    .await;

    assert_eq!(synthesized.len(), 1);
    assert_eq!(
        synthesized[0].range.raw(),
        "19.1.4",
        "react-dom works with the project's react; the optional consumer's range comes second"
    );
}

async fn drain_react_dom_peer_with_workspace_specs(specs: &[&str]) -> Vec<Edge> {
    drain_react_peer_with_workspace_specs_over(&["19.3.1", "19.1.4", "18.3.1"], specs).await
}

async fn drain_react_peer_with_workspace_specs_over(
    versions: &[&str],
    specs: &[&str],
) -> Vec<Edge> {
    let mut state = ResolveState::new_with_root_dependencies_and_policy(
        crate::resolve::RootDependencies::required(HashMap::new()).with_workspace_specs(Some(
            Arc::new(crate::resolve::WorkspaceSpecs::from_specs(
                specs.iter().map(|spec| ("react", *spec)),
            )),
        )),
        OverrideSet::empty(),
        true,
        ResolverPolicy::default(),
    );
    push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let consumer = push_node(&mut state, CanonicalKey::npm("react-dom"), "19.1.4");
    state.peer_requirements.push(mk_peer_req(
        consumer,
        "react",
        CanonicalKey::npm("react"),
        "^19.0.0",
        false,
    ));
    let info = mk_info_arc(versions, &[]);
    drain_peer_requirements_one_pass(&mut state, true, |_canonical| {
        let info = info.clone();
        async move { Ok(info) }
    })
    .await
    .expect("install the peer")
}

#[tokio::test]
async fn peer_drain_installs_a_peer_at_a_version_the_workspace_declares() {
    let synthesized = drain_react_dom_peer_with_workspace_specs(&["19.1.4", "^18.0.0"]).await;
    assert_eq!(synthesized.len(), 1);
    assert_eq!(synthesized[0].range.raw(), "19.1.4");
}

#[tokio::test]
async fn peer_drain_installs_the_version_most_of_the_workspace_specs_accept() {
    let synthesized = drain_react_dom_peer_with_workspace_specs(&["^19.0.0", "19.1.4"]).await;
    assert_eq!(synthesized.len(), 1);
    assert_eq!(synthesized[0].range.raw(), "19.1.4");
}

#[tokio::test]
async fn peer_drain_installs_a_version_a_workspace_package_resolves_to() {
    // Each spec resolves to its own version; 19.1.4 satisfies both specs
    // but neither member uses it.
    let synthesized = drain_react_peer_with_workspace_specs_over(
        &["19.3.1", "19.2.0", "19.1.4"],
        &["19.3.1 || 19.1.4", "19.2.0 || 19.1.4"],
    )
    .await;
    assert_eq!(synthesized.len(), 1);
    assert_eq!(synthesized[0].range.raw(), "19.3.1");
}

/// A workspace union whose importers declare `rx` at `declared`, one
/// synthetic root each, and a dependency that peers on `rx@^1.0.0`.
fn union_state_declaring_rx(declared: &[&str]) -> (ResolveState, NodeId) {
    let mut roots = HashMap::new();
    let mut by_root = HashMap::new();
    for (importer, version) in declared.iter().enumerate() {
        let synthetic = format!("lpm-workspace-root-{importer}-0");
        roots.insert(synthetic.clone(), format!("npm:rx@{version}"));
        by_root.insert(synthetic, (importer, "rx".to_string()));
    }
    let mut dependencies = crate::resolve::RootDependencies::required(roots);
    dependencies.union_declarations = Some(crate::resolve::UnionDeclarations {
        by_root,
        importer_count: declared.len(),
    });
    let mut state = ResolveState::new_with_root_dependencies_and_policy(
        dependencies,
        OverrideSet::empty(),
        true,
        ResolverPolicy::default(),
    );
    let root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let mut nodes: HashMap<&str, NodeId> = HashMap::new();
    for (importer, version) in declared.iter().enumerate() {
        let synthetic = format!("lpm-workspace-root-{importer}-0");
        state
            .root_aliases
            .insert(synthetic.clone(), "rx".to_string());
        let node = *nodes
            .entry(version)
            .or_insert_with(|| push_node(&mut state, CanonicalKey::npm("rx"), version));
        state.nodes[root as usize].children.push((synthetic, node));
    }
    let consumer = push_node(&mut state, CanonicalKey::npm("plugin"), "1.0.0");
    state.peer_requirements.push(mk_peer_req(
        consumer,
        "rx",
        CanonicalKey::npm("rx"),
        "^1.0.0",
        false,
    ));
    (state, consumer)
}

#[tokio::test]
async fn peer_drain_binds_a_peer_every_importer_declares_out_of_range_in_a_workspace_union() {
    let (mut state, consumer) = union_state_declaring_rx(&["2.0.0", "2.0.0"]);

    let synthesized = drain_peer_requirements_one_pass(&mut state, true, |canonical| async move {
        panic!("the importers' rx must not fetch {canonical}")
    })
    .await
    .expect("bind the importers' rx");

    assert!(
        synthesized.is_empty(),
        "the union installs no rx@1 that no importer would use"
    );
    let bound = state.peer_bindings[&consumer]["rx"];
    assert_eq!(state.nodes[bound as usize].version.to_string(), "2.0.0");
}

#[tokio::test]
async fn peer_drain_installs_a_peer_the_importers_declare_at_different_versions_in_a_workspace_union()
 {
    let (mut state, _) = union_state_declaring_rx(&["2.0.0", "3.0.0"]);

    let synthesized =
        drain_with_info(&mut state, mk_info_arc(&["3.0.0", "2.0.0", "1.0.0"], &[])).await;

    assert_eq!(synthesized.len(), 1);
    assert_eq!(synthesized[0].range.raw(), "1.0.0");
}

async fn drain_runtime_peer_with_workspace_spec(
    spec: &str,
    runtime: Arc<CachedPackageInfo>,
) -> Vec<Edge> {
    let mut state = ResolveState::new_with_root_dependencies_and_policy(
        crate::resolve::RootDependencies::required(HashMap::new()).with_workspace_specs(Some(
            Arc::new(crate::resolve::WorkspaceSpecs::from_specs([(
                "runtime", spec,
            )])),
        )),
        OverrideSet::empty(),
        true,
        ResolverPolicy::default(),
    );
    push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let consumer = push_node(&mut state, CanonicalKey::npm("consumer"), "1.0.0");
    state.peer_requirements.push(mk_peer_req(
        consumer,
        "runtime",
        CanonicalKey::npm("runtime"),
        ">=1.0.0",
        false,
    ));
    drain_with_info(&mut state, runtime).await
}

fn runtime_packument(dist_tags: serde_json::Value) -> Arc<CachedPackageInfo> {
    let version = |version: &str| {
        serde_json::json!({
            "name": "runtime",
            "version": version,
            "dist": {
                "tarball": format!("https://example.invalid/runtime-{version}.tgz"),
                "integrity": format!("sha512-runtime-{version}")
            }
        })
    };
    let metadata = serde_json::from_value(serde_json::json!({
        "name": "runtime",
        "dist-tags": dist_tags,
        "versions": {
            "1.0.0": version("1.0.0"),
            "1.5.0": version("1.5.0"),
            "1.9.0": version("1.9.0"),
            "2.0.0": version("2.0.0")
        }
    }))
    .expect("runtime metadata fixture");
    Arc::new(parse_metadata_to_cache_info(&metadata))
}

#[tokio::test]
async fn peer_drain_takes_the_latest_tag_among_the_versions_a_workspace_spec_accepts() {
    let synthesized = drain_runtime_peer_with_workspace_spec(
        "*",
        runtime_packument(serde_json::json!({ "latest": "1.9.0" })),
    )
    .await;
    assert_eq!(synthesized.len(), 1);
    assert_eq!(synthesized[0].range.raw(), "1.9.0");
}

#[tokio::test]
async fn peer_drain_installs_the_version_a_workspace_dist_tag_names() {
    let synthesized = drain_runtime_peer_with_workspace_spec(
        "next",
        runtime_packument(serde_json::json!({ "latest": "2.0.0", "next": "1.5.0" })),
    )
    .await;
    assert_eq!(synthesized.len(), 1);
    assert_eq!(synthesized[0].range.raw(), "1.5.0");
}

#[tokio::test]
async fn peer_drain_installs_the_newest_peer_when_no_workspace_spec_fits() {
    let synthesized = drain_react_dom_peer_with_workspace_specs(&["^18.0.0"]).await;
    assert_eq!(synthesized.len(), 1);
    assert_eq!(synthesized[0].range.raw(), "19.3.1");
}

fn mk_info_with_version_peers(versions: &[(&str, &[(&str, &str)])]) -> Arc<CachedPackageInfo> {
    let with_required = versions
        .iter()
        .map(|(version, peers)| {
            (
                *version,
                peers
                    .iter()
                    .map(|(name, range)| (*name, *range, false))
                    .collect::<Vec<_>>(),
            )
        })
        .collect::<Vec<_>>();
    let borrowed = with_required
        .iter()
        .map(|(version, peers)| (*version, peers.as_slice()))
        .collect::<Vec<_>>();
    mk_info_with_peer_manifests(&borrowed, versions.first().map(|(version, _)| *version))
}

/// A peer as `(name, range, optional)`.
type PeerFixture<'a> = (&'a str, &'a str, bool);

/// Versions newest first, each with its peers.
fn mk_info_with_peer_manifests(
    versions: &[(&str, &[PeerFixture<'_>])],
    latest: Option<&str>,
) -> Arc<CachedPackageInfo> {
    let manifests = versions
        .iter()
        .map(|(version, peers)| crate::provider::ManifestVersion {
            version: NpmVersion::parse(version).unwrap(),
            dependencies: Vec::new(),
            peer_dependencies: peers
                .iter()
                .map(
                    |(name, range, optional)| crate::provider::ManifestPeerDependency {
                        name: (*name).to_owned(),
                        range: (*range).to_owned(),
                        alias: None,
                        optional: *optional,
                    },
                )
                .collect(),
            node_engine: None,
            platform: None,
            dist: CachedDistInfo {
                tarball_url: Some(format!("https://example.invalid/{version}.tgz")),
                integrity: Some(format!("sha512-fake-{version}")),
                ..CachedDistInfo::default()
            },
        })
        .collect::<Vec<_>>();
    Arc::new(CachedPackageInfo::from_manifest_versions(
        None,
        true,
        true,
        HashSet::new(),
        HashSet::new(),
        true,
        latest.map(|latest| NpmVersion::parse(latest).unwrap()),
        manifests,
    ))
}

#[tokio::test]
async fn resolved_peer_edges_record_whether_the_consumer_declares_them_optional() {
    let cache: SharedCache = Arc::new(dashmap::DashMap::new());
    cache.insert(
        CanonicalKey::npm("consumer"),
        mk_info_with_peer_manifests(
            &[("1.0.0", &[("runtime", "*", true), ("host", "*", false)])],
            Some("1.0.0"),
        ),
    );
    cache.insert(CanonicalKey::npm("runtime"), mk_info_arc(&["1.0.0"], &[]));
    cache.insert(CanonicalKey::npm("host"), mk_info_arc(&["1.0.0"], &[]));

    let result = resolve_greedy_fused_with_cache_options_and_policy(
        Arc::new(RegistryClient::new().with_cache_dir(None)),
        HashMap::from([
            ("consumer".to_string(), "1.0.0".to_string()),
            ("runtime".to_string(), "1.0.0".to_string()),
            ("host".to_string(), "1.0.0".to_string()),
        ]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        cache,
        true,
        true,
        ResolverPolicy::default(),
    )
    .await
    .expect("the project resolves");

    let consumer = result
        .packages
        .iter()
        .find(|package| package.package.canonical_name() == "consumer")
        .expect("consumer resolves");
    assert_eq!(
        consumer
            .peers
            .iter()
            .map(|peer| (peer.local_name.as_str(), peer.optional))
            .collect::<Vec<_>>(),
        vec![("host", false), ("runtime", true)]
    );
}

/// The project declares `react@19.1.4`; `testing-library` peers on
/// `react-dom`, whose newest version needs `react@^19.3.1`.
async fn drain_react_dom_for_a_project_declaring_react(
    react_dom: Arc<CachedPackageInfo>,
) -> (Vec<Edge>, ResolveState) {
    drain_react_dom_at_range_for_a_project_declaring_react("^19.0.0", react_dom).await
}

async fn drain_react_dom_at_range_for_a_project_declaring_react(
    range: &str,
    react_dom: Arc<CachedPackageInfo>,
) -> (Vec<Edge>, ResolveState) {
    let mut state = ResolveState::new(
        HashMap::from([("react".to_string(), "19.1.4".to_string())]),
        OverrideSet::empty(),
    );
    let root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let react = push_node(&mut state, CanonicalKey::npm("react"), "19.1.4");
    state.nodes[root as usize]
        .children
        .push(("react".to_string(), react));
    let consumer = push_node(&mut state, CanonicalKey::npm("testing-library"), "1.0.0");
    state.peer_requirements.push(mk_peer_req(
        consumer,
        "react-dom",
        CanonicalKey::npm("react-dom"),
        range,
        false,
    ));
    let synthesized = drain_peer_requirements_one_pass(&mut state, true, |_canonical| {
        let info = react_dom.clone();
        async move { Ok(info) }
    })
    .await
    .expect("install react-dom");
    (synthesized, state)
}

#[tokio::test]
async fn peer_drain_installs_the_newest_peer_that_works_with_what_the_project_declares() {
    let (synthesized, state) =
        drain_react_dom_for_a_project_declaring_react(mk_info_with_version_peers(&[
            ("19.3.1", &[("react", "^19.3.1")]),
            ("19.1.4", &[("react", "^19.1.4")]),
            ("19.0.0", &[("react", "^19.0.0")]),
        ]))
        .await;

    assert_eq!(synthesized.len(), 1);
    assert_eq!(synthesized[0].range.raw(), "19.1.4");
    assert!(state.peer_conflicts.is_empty());
}

#[tokio::test]
async fn peer_drain_installs_the_newest_peer_when_none_works_with_what_the_project_declares() {
    let (synthesized, _) =
        drain_react_dom_for_a_project_declaring_react(mk_info_with_version_peers(&[
            ("19.3.1", &[("react", "^19.3.1")]),
            ("19.2.0", &[("react", "^19.2.0")]),
        ]))
        .await;

    assert_eq!(synthesized.len(), 1);
    assert_eq!(synthesized[0].range.raw(), "19.3.1");
}

#[tokio::test]
async fn peer_drain_installs_a_peer_the_project_doesnt_declare() {
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let transitive = push_node(&mut state, CanonicalKey::npm("react"), "19.1.4");
    let consumer = push_node(&mut state, CanonicalKey::npm("react-dom"), "19.3.1");
    state.peer_requirements.push(mk_peer_req(
        consumer,
        "react",
        CanonicalKey::npm("react"),
        "^19.3.1",
        false,
    ));
    let info = mk_info_arc(&["19.3.1", "19.1.4"], &[]);

    let synthesized = drain_peer_requirements_one_pass(&mut state, true, |_canonical| {
        let info = info.clone();
        async move { Ok(info) }
    })
    .await
    .expect("install the peer");

    assert_eq!(
        synthesized.len(),
        1,
        "react the project doesn't declare is auto-installed"
    );
    assert_eq!(synthesized[0].range.raw(), "19.3.1");
    assert!(state.peer_conflicts.is_empty());
    assert_eq!(
        state.nodes[transitive as usize].version.to_string(),
        "19.1.4"
    );
}

#[tokio::test]
async fn peer_drain_cached_best_effort_reports_current_unsatisfied_consumers() {
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    let _root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let first_legacy = push_node(&mut state, CanonicalKey::npm("legacy-one"), "1.0.0");
    let first_modern = push_node(&mut state, CanonicalKey::npm("modern-one"), "2.0.0");

    state.peer_requirements.push(mk_peer_req(
        first_legacy,
        "react",
        CanonicalKey::npm("react"),
        "^17.0.0",
        false,
    ));
    state.peer_requirements.push(mk_peer_req(
        first_modern,
        "react",
        CanonicalKey::npm("react"),
        "^18.0.0",
        false,
    ));

    let info_arc = mk_info_arc(&["18.2.0", "17.0.2"], &[]);
    let fetch_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let first = drain_peer_requirements_one_pass(&mut state, true, |_canonical| {
        let info = info_arc.clone();
        let fetch_count = fetch_count.clone();
        async move {
            fetch_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(info)
        }
    })
    .await
    .unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(state.peer_conflicts.len(), 1);
    assert_eq!(
        state.peer_conflicts[0].unsatisfied_consumers,
        vec![("legacy-one".to_string(), "^17.0.0".to_string())]
    );

    state.peer_conflicts.clear();
    let second_legacy = push_node(&mut state, CanonicalKey::npm("legacy-two"), "1.0.0");
    let second_modern = push_node(&mut state, CanonicalKey::npm("modern-two"), "2.0.0");
    state.peer_requirements.push(mk_peer_req(
        second_modern,
        "react",
        CanonicalKey::npm("react"),
        "^18.0.0",
        false,
    ));
    state.peer_requirements.push(mk_peer_req(
        second_legacy,
        "react",
        CanonicalKey::npm("react"),
        "^17.0.0",
        false,
    ));

    let second =
        drain_peer_requirements_one_pass(&mut state, true, |canonical: CanonicalKey| async move {
            panic!("cached best-effort resolution should not refetch {canonical}")
        })
        .await
        .unwrap();
    assert_eq!(second.len(), 1);
    assert_eq!(fetch_count.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(state.peer_conflicts.len(), 1);
    assert_eq!(state.peer_conflicts[0].canonical, "react");
    assert_eq!(state.peer_conflicts[0].chosen_version, "18.2.0");
    assert_eq!(
        state.peer_conflicts[0].unsatisfied_consumers,
        vec![("legacy-two".to_string(), "^17.0.0".to_string())],
        "cached best-effort decisions must render warnings from the current consumers"
    );
}

#[tokio::test]
async fn peer_drain_cached_resolution_does_not_override_existing_satisfaction() {
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    let _root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let consumer = push_node(&mut state, CanonicalKey::npm("react-redux"), "9.0.0");
    let req = mk_peer_req(
        consumer,
        "react",
        CanonicalKey::npm("react"),
        "^18.0.0",
        false,
    );

    state.peer_requirements.push(req.clone());
    let info_arc = mk_info_arc(&["18.2.0"], &[]);
    let first = drain_peer_requirements_one_pass(&mut state, true, |_canonical| {
        let info = info_arc.clone();
        async move { Ok(info) }
    })
    .await
    .unwrap();
    assert_eq!(first.len(), 1);

    let _react = push_node(&mut state, CanonicalKey::npm("react"), "18.2.0");
    state.peer_requirements.push(req);

    let second =
        drain_peer_requirements_one_pass(&mut state, true, |canonical: CanonicalKey| async move {
            panic!("cache hit must not run before existing satisfaction for {canonical}")
        })
        .await
        .unwrap();
    assert!(
        second.is_empty(),
        "live resolved tree satisfaction wins over a cached synthesize decision"
    );
}

#[tokio::test]
async fn peer_drain_picks_newest_satisfying_all_consumer_ranges() {
    // Two consumers declare the SAME peer at compatible-but-
    // distinct ranges. The drain must pick a version satisfying
    // BOTH ranges (intersection semantic), not just the first
    // consumer's range.
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    let _root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let consumer_a = push_node(&mut state, CanonicalKey::npm("pkg-a"), "1.0.0");
    let consumer_b = push_node(&mut state, CanonicalKey::npm("pkg-b"), "1.0.0");

    // Consumer A wants `>=18.0.0`, Consumer B wants `<19.0.0`.
    // Intersection: `>=18.0.0 <19.0.0`. Newest available: 18.2.0.
    state.peer_requirements.push(mk_peer_req(
        consumer_a,
        "react",
        CanonicalKey::npm("react"),
        ">=18.0.0",
        false,
    ));
    state.peer_requirements.push(mk_peer_req(
        consumer_b,
        "react",
        CanonicalKey::npm("react"),
        "<19.0.0",
        false,
    ));

    let info_arc = mk_info_arc(&["19.0.0", "18.2.0", "17.0.2"], &[]);
    let synth = drain_peer_requirements_one_pass(&mut state, true, |_canonical| {
        let info = info_arc.clone();
        async move { Ok(info) }
    })
    .await
    .unwrap();

    assert_eq!(synth.len(), 1, "one ambient install for the joined group");
    assert!(
        synth[0]
            .range
            .satisfies(&NpmVersion::parse("18.2.0").unwrap()),
        "chose newest version satisfying both consumer ranges"
    );
    assert!(
        !synth[0]
            .range
            .satisfies(&NpmVersion::parse("19.0.0").unwrap()),
        "did NOT pick the newest overall (19.0.0 violates consumer B's <19.0.0)"
    );
}

#[tokio::test]
async fn peer_drain_best_effort_synthesizes_for_incompatible_required_ranges() {
    // Two required consumers declare incompatible ranges (`^17` vs
    // `^18`). No version satisfies both. Previously this raised
    // `PeerConflict` and broke real-world installs (nestjs's transitive
    // ajv-keywords chain). Now: pick the version satisfying the most
    // consumers, ambient-install it, and record the unsatisfied ones in
    // `state.peer_conflicts` for the install pipeline to warn about.
    // Mirrors hoisted peer-resolution behavior.
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    let _root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let consumer_a = push_node(&mut state, CanonicalKey::npm("legacy-pkg"), "1.0.0");
    let consumer_b = push_node(&mut state, CanonicalKey::npm("modern-pkg"), "2.0.0");

    state.peer_requirements.push(mk_peer_req(
        consumer_a,
        "react",
        CanonicalKey::npm("react"),
        "^17.0.0",
        false,
    ));
    state.peer_requirements.push(mk_peer_req(
        consumer_b,
        "react",
        CanonicalKey::npm("react"),
        "^18.0.0",
        false,
    ));

    let info_arc = mk_info_arc(&["18.2.0", "17.0.2"], &[]);
    let synth = drain_peer_requirements_one_pass(&mut state, true, |_canonical| {
        let info = info_arc.clone();
        async move { Ok(info) }
    })
    .await
    .expect("best-effort synthesis must NOT raise PeerConflict");

    assert_eq!(
        synth.len(),
        1,
        "exactly one ambient install — the chosen peer version"
    );
    // Tied hit count (each version satisfies one consumer).
    // Newest-first walk picks 18.2.0 first; the tiebreak favors
    // it over 17.0.2.
    assert!(
        synth[0]
            .range
            .satisfies(&NpmVersion::parse("18.2.0").unwrap()),
        "newest tied-hit version wins (18.2.0 satisfies modern-pkg)"
    );

    // Conflict report must record the unsatisfied required
    // consumer (legacy-pkg wants ^17 but we picked 18.2.0).
    assert_eq!(
        state.peer_conflicts.len(),
        1,
        "one conflict report for the react peer group"
    );
    let report = &state.peer_conflicts[0];
    assert_eq!(report.canonical, "react");
    assert_eq!(report.chosen_version, "18.2.0");
    assert_eq!(report.unsatisfied_consumers.len(), 1);
    assert_eq!(report.unsatisfied_consumers[0].0, "legacy-pkg");
    assert_eq!(report.unsatisfied_consumers[0].1, "^17.0.0");
}

#[tokio::test]
async fn peer_drain_best_effort_skips_a_trust_downgrade_candidate() {
    let policy = ResolverPolicy::new(0, TrustPolicyMode::NoDowngrade);
    let mut state = ResolveState::new_with_options_and_policy(
        HashMap::new(),
        OverrideSet::empty(),
        true,
        policy,
    );
    let _root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let modern_a = push_node(&mut state, CanonicalKey::npm("modern-a"), "1.0.0");
    let modern_b = push_node(&mut state, CanonicalKey::npm("modern-b"), "1.0.0");
    let legacy = push_node(&mut state, CanonicalKey::npm("legacy"), "1.0.0");

    for (consumer, range) in [
        (modern_a, "^2.0.0"),
        (modern_b, "^2.0.0"),
        (legacy, "^1.0.0"),
    ] {
        state.peer_requirements.push(mk_peer_req(
            consumer,
            "peer",
            CanonicalKey::npm("peer"),
            range,
            false,
        ));
    }

    let mut info = mk_info(&["2.0.0", "1.0.0"], &[]);
    set_published_at(&mut info, "1.0.0", "2025-01-01T00:00:00.000Z");
    set_trust_evidence(
        &mut info,
        "1.0.0",
        crate::policy::TrustEvidence::TrustedPublisher,
    );
    set_published_at(&mut info, "2.0.0", "2025-01-02T00:00:00.000Z");
    let info = Arc::new(info);

    let synthesized = drain_peer_requirements_one_pass(&mut state, true, |_canonical| {
        let info = Arc::clone(&info);
        async move { Ok(info) }
    })
    .await
    .expect("an allowed best-effort peer candidate remains available");

    assert_eq!(synthesized.len(), 1);
    assert!(
        synthesized[0]
            .range
            .satisfies(&NpmVersion::parse("1.0.0").unwrap()),
        "trust-policy no-downgrade must reject the untrusted majority candidate"
    );
    assert_eq!(state.peer_conflicts[0].chosen_version, "1.0.0");
}

#[test]
fn best_effort_consumer_counts_exclude_optional_requirements() {
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    let _root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let legacy = push_node(&mut state, CanonicalKey::npm("legacy"), "1.0.0");
    let modern = push_node(&mut state, CanonicalKey::npm("modern"), "1.0.0");
    let optional_a = push_node(&mut state, CanonicalKey::npm("optional-a"), "1.0.0");
    let optional_b = push_node(&mut state, CanonicalKey::npm("optional-b"), "1.0.0");

    for (consumer, range, optional) in [
        (legacy, "^17.0.0", false),
        (modern, "^18.0.0", false),
        (optional_a, "^18.0.0", true),
        (optional_b, "^99.0.0", true),
    ] {
        state.peer_requirements.push(mk_peer_req(
            consumer,
            "react",
            CanonicalKey::npm("react"),
            range,
            optional,
        ));
    }

    let requirements = state.peer_requirements.iter().collect::<Vec<_>>();
    let chosen = NpmVersion::parse("18.2.0").unwrap();

    assert_eq!(
        required_peer_consumer_counts(&requirements, &chosen),
        (1, 2)
    );
}

#[tokio::test]
async fn peer_drain_hard_errors_when_no_required_consumer_satisfiable() {
    // Terminal case: no platform-compatible version satisfies any required
    // consumer's range (required consumer wants ^99, but only 18 + 17 are
    // published). Hard error survives because there's no version to
    // "best-effort" pick that helps anyone.
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    let _root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let consumer = push_node(&mut state, CanonicalKey::npm("future-pkg"), "1.0.0");

    state.peer_requirements.push(mk_peer_req(
        consumer,
        "react",
        CanonicalKey::npm("react"),
        "^99.0.0",
        false,
    ));

    let info_arc = mk_info_arc(&["18.2.0", "17.0.2"], &[]);
    let result = drain_peer_requirements_one_pass(&mut state, true, |_canonical| {
        let info = info_arc.clone();
        async move { Ok(info) }
    })
    .await;

    match result {
        Err(ResolveError::PeerConflict {
            canonical,
            requirements,
        }) => {
            assert_eq!(canonical, "react");
            assert_eq!(requirements.len(), 1);
            assert_eq!(requirements[0].0, "future-pkg");
            assert_eq!(requirements[0].1, "^99.0.0");
        }
        other => {
            panic!("expected PeerConflict for unsatisfiable required range, got {other:?}")
        }
    }
}

#[tokio::test]
async fn peer_drain_warns_and_reuses_existing_provider_when_required_range_matches_no_published_version()
 {
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    let _root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let server = push_node(&mut state, CanonicalKey::npm("@trpc/server"), "11.30.3");
    let client = push_node(&mut state, CanonicalKey::npm("@trpc/client"), "11.30.4");

    state.peer_requirements.push(mk_peer_req(
        client,
        "@trpc/server",
        CanonicalKey::npm("@trpc/server"),
        "11.30.4",
        false,
    ));

    let info_arc = mk_info_arc(&["11.30.3", "11.30.2"], &[]);
    let synthesized = drain_peer_requirements_one_pass(&mut state, true, |_canonical| {
        let info = info_arc.clone();
        async move { Ok(info) }
    })
    .await
    .expect("existing provider should produce a peer conflict warning rather than a hard abort");

    assert!(synthesized.is_empty());
    assert_eq!(
        state
            .peer_bindings
            .get(&client)
            .and_then(|bindings| bindings.get("@trpc/server")),
        Some(&server)
    );
    assert_eq!(state.peer_conflicts.len(), 1);
    assert_eq!(state.peer_conflicts[0].canonical, "@trpc/server");
    assert_eq!(state.peer_conflicts[0].chosen_version, "11.30.3");
}

#[tokio::test]
async fn peer_drain_best_effort_picks_version_satisfying_most_consumers() {
    // Three required consumers; two want ^18, one wants ^17.
    // Best-effort picks 18.2.0 (satisfies 2 of 3) over 17.x
    // (satisfies 1 of 3). The unsatisfied consumer is recorded.
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    let _root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let c_modern_a = push_node(&mut state, CanonicalKey::npm("modern-a"), "1.0.0");
    let c_modern_b = push_node(&mut state, CanonicalKey::npm("modern-b"), "1.0.0");
    let c_legacy = push_node(&mut state, CanonicalKey::npm("legacy"), "1.0.0");

    for (consumer, range) in [
        (c_modern_a, "^18.0.0"),
        (c_modern_b, "^18.0.0"),
        (c_legacy, "^17.0.0"),
    ] {
        state.peer_requirements.push(mk_peer_req(
            consumer,
            "react",
            CanonicalKey::npm("react"),
            range,
            false,
        ));
    }

    let info_arc = mk_info_arc(&["18.2.0", "17.0.2"], &[]);
    let synth = drain_peer_requirements_one_pass(&mut state, true, |_canonical| {
        let info = info_arc.clone();
        async move { Ok(info) }
    })
    .await
    .expect("majority-satisfiable conflict should NOT hard-error");

    assert_eq!(synth.len(), 1);
    assert!(
        synth[0]
            .range
            .satisfies(&NpmVersion::parse("18.2.0").unwrap()),
        "majority pick is the newest version satisfying the most consumers"
    );
    assert_eq!(state.peer_conflicts.len(), 1);
    let report = &state.peer_conflicts[0];
    assert_eq!(report.chosen_version, "18.2.0");
    assert_eq!(report.unsatisfied_consumers.len(), 1);
    assert_eq!(report.unsatisfied_consumers[0].0, "legacy");
}

#[tokio::test]
async fn peer_drain_does_not_conflict_when_all_consumers_optional() {
    // All consumers in a conflicted group are optional → skip
    // silently rather than raising PeerConflict. Mirrors npm
    // v7+'s behavior for `peerDependenciesMeta.optional = true`.
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    let _root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let consumer_a = push_node(&mut state, CanonicalKey::npm("opt-a"), "1.0.0");
    let consumer_b = push_node(&mut state, CanonicalKey::npm("opt-b"), "2.0.0");

    state.peer_requirements.push(mk_peer_req(
        consumer_a,
        "react",
        CanonicalKey::npm("react"),
        "^17.0.0",
        true, // optional
    ));
    state.peer_requirements.push(mk_peer_req(
        consumer_b,
        "react",
        CanonicalKey::npm("react"),
        "^18.0.0",
        true, // optional
    ));

    let synth = drain_peer_requirements_one_pass(
        &mut state,
        true,
        // Closure must NOT be called — all-optional groups skip
        // before reaching the manifest fetch.
        |canonical: CanonicalKey| async move {
            panic!("fetch called for all-optional peer {canonical}")
        },
    )
    .await
    .unwrap();
    assert!(synth.is_empty(), "all-optional group is skipped silently");
}

#[tokio::test]
async fn peer_drain_respects_auto_install_peers_false_opt_out() {
    // When `auto_install_peers = false`, even a missing required
    // peer is NOT auto-installed; the drain returns no
    // synthesized edges. The post-resolve `check_unmet_peers`
    // pass surfaces the missing peer as a `PeerWarning` later.
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    let _root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let consumer = push_node(&mut state, CanonicalKey::npm("react-redux"), "9.0.0");

    state.peer_requirements.push(mk_peer_req(
        consumer,
        "react",
        CanonicalKey::npm("react"),
        "^18.0.0",
        false,
    ));

    let synth = drain_peer_requirements_one_pass(
        &mut state,
        false, // opt-out
        // Closure must NOT be called — opt-out skips before fetch.
        |canonical: CanonicalKey| async move {
            panic!("fetch called under auto_install_peers=false for {canonical}")
        },
    )
    .await
    .unwrap();
    assert!(synth.is_empty(), "no synthesis under opt-out");
}

#[tokio::test]
async fn peer_drain_unrelated_override_does_not_lookup_opted_out_peer_manifest() {
    let mut state = ResolveState::new(HashMap::new(), override_set("unrelated-package", "2.0.0"));
    let _root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let consumer = push_node(&mut state, CanonicalKey::npm("react-redux"), "9.0.0");
    state.peer_requirements.push(mk_peer_req(
        consumer,
        "react",
        CanonicalKey::npm("react"),
        "^18.0.0",
        false,
    ));

    let synthesized =
        drain_peer_requirements_one_pass(&mut state, false, |canonical: CanonicalKey| async move {
            panic!("unrelated override must not trigger a manifest lookup for {canonical}")
        })
        .await
        .expect("peer auto-install opt-out should finish without synthesis");

    assert!(synthesized.is_empty());
}

#[tokio::test]
async fn peer_drain_skips_optional_when_required_sibling_satisfied() {
    // Mixed group: one required + one optional consumer for the
    // same canonical, with overlapping ranges. The required
    // consumer drives synthesis; the optional consumer's range
    // ALSO must be honored (intersection across BOTH). If the
    // version satisfies both, we synthesize. This guards against
    // a regression where "any optional in group" silently bypassed
    // the required consumer's needs.
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    let _root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let consumer_req = push_node(&mut state, CanonicalKey::npm("required-pkg"), "1.0.0");
    let consumer_opt = push_node(&mut state, CanonicalKey::npm("optional-pkg"), "1.0.0");

    // Both want react^18, one is optional. Intersection is `^18`,
    // newest available is 18.2.0 → synthesize.
    state.peer_requirements.push(mk_peer_req(
        consumer_req,
        "react",
        CanonicalKey::npm("react"),
        "^18.0.0",
        false,
    ));
    state.peer_requirements.push(mk_peer_req(
        consumer_opt,
        "react",
        CanonicalKey::npm("react"),
        "^18.2.0",
        true, // optional
    ));

    let info_arc = mk_info_arc(&["19.0.0", "18.2.0", "18.0.0"], &[]);
    let synth = drain_peer_requirements_one_pass(&mut state, true, |_canonical| {
        let info = info_arc.clone();
        async move { Ok(info) }
    })
    .await
    .unwrap();
    assert_eq!(synth.len(), 1);
    assert!(
        synth[0]
            .range
            .satisfies(&NpmVersion::parse("18.2.0").unwrap()),
        "chose 18.2.0 (newest satisfying both ^18.0.0 and ^18.2.0)"
    );
}

#[tokio::test]
async fn peer_drain_never_synthesizes_ambient_peer_for_root_package_itself() {
    let root_deps = crate::resolve::RootDependencies::required(HashMap::from([(
        "@hono/node-server".to_string(),
        "^1.0.0".to_string(),
    )]))
    .with_root_package("hono", NpmVersion::parse("5.0.3").unwrap());
    let mut state = ResolveState::new_with_root_dependencies_and_policy(
        root_deps,
        OverrideSet::empty(),
        true,
        ResolverPolicy::default(),
    );
    let _root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let consumer = push_node(&mut state, CanonicalKey::npm("@hono/node-server"), "1.14.0");
    state.peer_requirements.push(mk_peer_req(
        consumer,
        "hono",
        CanonicalKey::npm("hono"),
        "^5.0.0",
        false,
    ));

    let fetched = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let fetched_cb = fetched.clone();
    let synth = drain_peer_requirements_one_pass(&mut state, true, move |_canonical| {
        fetched_cb.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        async move { Ok(mk_info_arc(&["5.0.3"], &[])) }
    })
    .await
    .unwrap();
    assert!(
        synth.is_empty(),
        "root package hono@5.0.3 must satisfy peer hono without ambient synthesis: {synth:?}"
    );
    assert_eq!(
        fetched.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "peer drain must not fetch registry packument for root self-peer"
    );
}

#[tokio::test]
async fn peer_drain_does_not_modify_consumer_children() {
    // The drain pass MUST NOT add the synthesized peer to the
    // consumer's `children` list. Children is dependency-only;
    // the consumer's `peers` list is derived from the metadata
    // cache by `into_resolved_packages` AFTER the resolved tree
    // is final. If synthesis ever wrote to `consumer.children`,
    // the v2 graph-key derivation would silently fold the peer
    // into the dependency portion, breaking peer-divergent
    // link-entry isolation.
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    let _root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let consumer = push_node(&mut state, CanonicalKey::npm("react-redux"), "9.0.0");

    state.peer_requirements.push(mk_peer_req(
        consumer,
        "react",
        CanonicalKey::npm("react"),
        "^18.0.0",
        false,
    ));

    let info_arc = mk_info_arc(&["18.2.0"], &[]);
    let synth = drain_peer_requirements_one_pass(&mut state, true, |_canonical| {
        let info = info_arc.clone();
        async move { Ok(info) }
    })
    .await
    .unwrap();
    assert_eq!(synth.len(), 1);
    assert!(
        state.nodes[consumer as usize].children.is_empty(),
        "consumer.children must remain empty — peers are NOT routed as children"
    );
}

#[tokio::test]
async fn peer_drain_clears_peer_requirements_each_pass() {
    // After one pass, `state.peer_requirements` is empty so the
    // next pass starts fresh. Required because synthesized
    // ambient installs may themselves declare peers (transitive
    // chains), and the caller's outer fixed-point loop relies on
    // each pass starting with whatever the previous pass left
    // behind via `enqueue_child_deps`.
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    let _root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let consumer = push_node(&mut state, CanonicalKey::npm("a"), "1.0.0");
    state.peer_requirements.push(mk_peer_req(
        consumer,
        "react",
        CanonicalKey::npm("react"),
        "^18.0.0",
        false,
    ));

    let info_arc = mk_info_arc(&["18.2.0"], &[]);
    drain_peer_requirements_one_pass(&mut state, true, |_| {
        let info = info_arc.clone();
        async move { Ok(info) }
    })
    .await
    .unwrap();
    assert!(
        state.peer_requirements.is_empty(),
        "drain consumes the worklist regardless of synthesis outcome"
    );
}

#[tokio::test]
async fn peer_drain_recording_records_ambient_peer_installs() {
    // The install pipeline derives top-level `node_modules/<name>/`
    // symlinks from `pkg.dependencies` ∪
    // `ResolveResult.ambient_peer_installs`. If the drain helper
    // synthesizes an Edge but DOESN'T record the canonical onto
    // `state.ambient_peer_installs`, the package extracts into the
    // v2 store but never gets a project-side symlink. This test
    // pins the behavior so a future refactor can't silently drop
    // the recording.
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    let _root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let consumer = push_node(&mut state, CanonicalKey::npm("react-redux"), "9.2.0");
    state.peer_requirements.push(mk_peer_req(
        consumer,
        "react",
        CanonicalKey::npm("react"),
        "^18.0.0",
        false,
    ));

    let info_arc = mk_info_arc(&["18.2.0"], &[]);
    let synth = drain_peer_requirements_one_pass(&mut state, true, |_| {
        let info = info_arc.clone();
        async move { Ok(info) }
    })
    .await
    .unwrap();

    assert_eq!(synth.len(), 1, "ambient edge synthesized");
    assert_eq!(
        state.ambient_peer_installs,
        vec!["react".to_string()],
        "the canonical of every synthesized ambient install must be \
         recorded on `state.ambient_peer_installs`; the install \
         pipeline reads this set to surface the package at \
         top-level node_modules/"
    );
}

#[tokio::test]
async fn peer_drain_recording_does_not_record_satisfied_or_skipped_groups() {
    // The recording must be tight: only ACTUALLY-synthesized
    // groups land in `ambient_peer_installs`. Satisfied-by-
    // existing groups don't (no install was synthesized).
    // All-optional groups don't (no install was synthesized).
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    let _root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    // Already-satisfied: react is in the tree at 18.2.0.
    let _react = push_node(&mut state, CanonicalKey::npm("react"), "18.2.0");
    let consumer1 = push_node(&mut state, CanonicalKey::npm("react-redux"), "9.2.0");
    // All-optional consumer: optional peer on @types/react.
    let consumer2 = push_node(&mut state, CanonicalKey::npm("opt-pkg"), "1.0.0");

    state.peer_requirements.push(mk_peer_req(
        consumer1,
        "react",
        CanonicalKey::npm("react"),
        "^18.0.0",
        false,
    ));
    state.peer_requirements.push(mk_peer_req(
        consumer2,
        "@types/react",
        CanonicalKey::npm("@types/react"),
        "^18.0.0",
        true, // optional
    ));

    let synth = drain_peer_requirements_one_pass(
        &mut state,
        true,
        // Closure must NOT be called — both groups short-circuit
        // before fetch (one satisfied, one all-optional).
        |canonical: CanonicalKey| async move { panic!("unexpected fetch for {canonical}") },
    )
    .await
    .unwrap();

    assert!(synth.is_empty(), "neither group should synthesize");
    assert!(
        state.ambient_peer_installs.is_empty(),
        "ambient_peer_installs records ONLY synthesized groups"
    );
}

// ── Speculative peer-manifest prefetch picker tests ───────────
//
// Peer prefetch makes manifest fetches concurrent with the regular
// dep walk by selecting prefetch candidates at the top of every
// main-loop iteration and dispatching them through the existing
// metadata_jobs JoinSet. The picker is a pure function: it reads
// `state` plus the dispatcher's `shared_cache` + `inflight` set
// and returns the canonicals that should be fetched. These tests
// pin the four predicate gates (all-optional, satisfied-by-
// existing, already-cached, in-flight) and the deterministic
// ordering contract.

/// Empty cache + inflight for tests that don't exercise either.
fn empty_cache() -> dashmap::DashMap<CanonicalKey, Arc<CachedPackageInfo>> {
    dashmap::DashMap::new()
}
fn empty_inflight() -> AHashSet<CanonicalKey> {
    AHashSet::new()
}

#[test]
fn peer_prefetch_picker_returns_unsatisfied_required_peer() {
    // Baseline: a single required peer with no node in the
    // resolved tree, no cache hit, no in-flight dispatch. Must
    // be picked.
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    let _root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let consumer = push_node(&mut state, CanonicalKey::npm("react-redux"), "9.0.0");
    state.peer_requirements.push(mk_peer_req(
        consumer,
        "react",
        CanonicalKey::npm("react"),
        "^18.0.0",
        false,
    ));

    let picks = pick_peer_prefetch_candidates(&state, &empty_cache(), &empty_inflight());
    assert_eq!(picks, vec![CanonicalKey::npm("react")]);
}

#[test]
fn peer_prefetch_picker_skips_satisfied_by_existing() {
    // The peer's canonical is in the resolved tree at a version
    // satisfying the consumer's range. No prefetch — the drain
    // pass will see this group as already-satisfied.
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    let _root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let _react = push_node(&mut state, CanonicalKey::npm("react"), "18.2.0");
    let consumer = push_node(&mut state, CanonicalKey::npm("react-redux"), "9.0.0");
    state.peer_requirements.push(mk_peer_req(
        consumer,
        "react",
        CanonicalKey::npm("react"),
        "^18.0.0",
        false,
    ));

    let picks = pick_peer_prefetch_candidates(&state, &empty_cache(), &empty_inflight());
    assert!(
        picks.is_empty(),
        "satisfied-by-existing groups must NOT trigger a prefetch"
    );
}

#[test]
fn peer_prefetch_picker_skips_all_optional_groups() {
    // A group of consumers all marked `peerDependenciesMeta.optional`.
    // Optional-only groups never auto-install, so prefetching
    // is wasted bandwidth.
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    let _root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let consumer1 = push_node(&mut state, CanonicalKey::npm("opt-a"), "1.0.0");
    let consumer2 = push_node(&mut state, CanonicalKey::npm("opt-b"), "1.0.0");
    for consumer in [consumer1, consumer2] {
        state.peer_requirements.push(mk_peer_req(
            consumer,
            "react",
            CanonicalKey::npm("react"),
            "^18.0.0",
            true, // optional
        ));
    }

    let picks = pick_peer_prefetch_candidates(&state, &empty_cache(), &empty_inflight());
    assert!(picks.is_empty(), "all-optional group must skip prefetch");
}

#[test]
fn peer_prefetch_picker_picks_when_at_least_one_consumer_is_required() {
    // Mixed group: one optional + one required. Prefetch fires
    // because the required consumer drives auto-install.
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    let _root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let consumer_req = push_node(&mut state, CanonicalKey::npm("required-pkg"), "1.0.0");
    let consumer_opt = push_node(&mut state, CanonicalKey::npm("optional-pkg"), "1.0.0");
    state.peer_requirements.push(mk_peer_req(
        consumer_req,
        "react",
        CanonicalKey::npm("react"),
        "^18.0.0",
        false,
    ));
    state.peer_requirements.push(mk_peer_req(
        consumer_opt,
        "react",
        CanonicalKey::npm("react"),
        "^18.0.0",
        true,
    ));

    let picks = pick_peer_prefetch_candidates(&state, &empty_cache(), &empty_inflight());
    assert_eq!(picks, vec![CanonicalKey::npm("react")]);
}

#[test]
fn peer_prefetch_picker_skips_canonicals_already_cached() {
    // Sibling regular-dep walk already pulled the peer's manifest
    // into the shared cache. The drain pass will hit the fast
    // path; no need to dispatch a prefetch.
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    let _root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let consumer = push_node(&mut state, CanonicalKey::npm("react-redux"), "9.0.0");
    state.peer_requirements.push(mk_peer_req(
        consumer,
        "react",
        CanonicalKey::npm("react"),
        "^18.0.0",
        false,
    ));

    let cache = empty_cache();
    cache.insert(CanonicalKey::npm("react"), mk_info_arc(&["18.2.0"], &[]));

    let picks = pick_peer_prefetch_candidates(&state, &cache, &empty_inflight());
    assert!(
        picks.is_empty(),
        "cached canonical must not be re-dispatched"
    );
}

#[test]
fn peer_prefetch_picker_skips_canonicals_already_in_flight() {
    // A sibling cache-miss already dispatched a fetch for the canonical.
    // The dispatcher's inflight guard would dedup a redundant spawn
    // anyway; skipping at the picker level saves the spawn allocation.
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    let _root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let consumer = push_node(&mut state, CanonicalKey::npm("react-redux"), "9.0.0");
    state.peer_requirements.push(mk_peer_req(
        consumer,
        "react",
        CanonicalKey::npm("react"),
        "^18.0.0",
        false,
    ));

    let mut inflight = empty_inflight();
    inflight.insert(CanonicalKey::npm("react"));

    let picks = pick_peer_prefetch_candidates(&state, &empty_cache(), &inflight);
    assert!(
        picks.is_empty(),
        "in-flight canonical must not be re-dispatched"
    );
}

#[test]
fn peer_prefetch_picker_returns_alphabetic_order() {
    // Multiple unmet peers in pathological insertion order. The
    // picker must return them sorted alphabetically — the same
    // determinism contract as the regular `enqueue_child_deps`
    // sort. Without it, lockfile output across runs would shift
    // based on HashMap iteration.
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    let _root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let consumer = push_node(&mut state, CanonicalKey::npm("multi-peer"), "1.0.0");
    for (name, range) in [("zoo", "^1.0.0"), ("alpha", "^1.0.0"), ("middle", "^1.0.0")] {
        state.peer_requirements.push(mk_peer_req(
            consumer,
            name,
            CanonicalKey::npm(name),
            range,
            false,
        ));
    }

    let picks = pick_peer_prefetch_candidates(&state, &empty_cache(), &empty_inflight());
    let names: Vec<String> = picks.iter().map(|c| c.to_string()).collect();
    assert_eq!(names, vec!["alpha", "middle", "zoo"]);
}

#[test]
fn peer_prefetch_picker_dedups_same_canonical_across_multiple_consumers() {
    // Two consumers both peer the same canonical. The picker
    // groups by canonical first, so we should get exactly ONE
    // entry for that canonical (not two).
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    let _root = push_node(&mut state, CanonicalKey::Root, "0.0.0");
    let consumer_a = push_node(&mut state, CanonicalKey::npm("pkg-a"), "1.0.0");
    let consumer_b = push_node(&mut state, CanonicalKey::npm("pkg-b"), "1.0.0");
    for consumer in [consumer_a, consumer_b] {
        state.peer_requirements.push(mk_peer_req(
            consumer,
            "react",
            CanonicalKey::npm("react"),
            "^18.0.0",
            false,
        ));
    }

    let picks = pick_peer_prefetch_candidates(&state, &empty_cache(), &empty_inflight());
    assert_eq!(
        picks,
        vec![CanonicalKey::npm("react")],
        "shared canonical produces ONE prefetch — the dispatcher \
         handles N consumers via dedupe-on-canonical"
    );
}

#[test]
fn peer_prefetch_picker_empty_when_peer_requirements_empty() {
    // Hot-path baseline: no peers declared → empty result.
    let state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    let picks = pick_peer_prefetch_candidates(&state, &empty_cache(), &empty_inflight());
    assert!(picks.is_empty());
}

#[test]
fn process_edge_without_overrides_selects_natural_version() {
    let info = mk_info(&["4.17.21", "4.0.0"], &[]);
    let mut deps = HashMap::new();
    deps.insert("lodash".to_string(), "^4.0.0".to_string());
    let mut state = ResolveState::new(deps, OverrideSet::empty());
    state.seed_root_edges().unwrap();
    while let Some(edge) = state.task_queue.pop_front() {
        process_edge(&edge, &info, &mut state).unwrap();
    }
    let lodash_entries = &state.resolved[&CanonicalKey::npm("lodash")];
    assert_eq!(lodash_entries.len(), 1);
    assert_eq!(lodash_entries[0].0.to_string(), "4.17.21");
    assert!(state.overrides.take_hits().is_empty());
}

#[test]
fn handle_no_version_optional_skips() {
    let info = mk_info(&["1.0.0"], &[]);
    let edge = Edge {
        parent: 0,
        local_name: "x".to_string(),
        canonical: CanonicalKey::npm("x"),
        range: NpmRange::parse("^99.0.0").unwrap(),
        behavior: DepBehavior {
            peer: false,
            optional: true,
            from_local_override: false,
        },
    };
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    assert!(handle_no_version(&edge, &info, false, &mut state).is_ok());
    assert_eq!(state.platform_skipped, 0);
}

#[test]
fn handle_no_version_optional_platform_filtered_increments_counter() {
    let info = mk_info(&["1.0.0"], &[]);
    let edge = Edge {
        parent: 0,
        local_name: "x".to_string(),
        canonical: CanonicalKey::npm("x"),
        range: NpmRange::parse("^1.0.0").unwrap(),
        behavior: DepBehavior {
            peer: false,
            optional: true,
            from_local_override: false,
        },
    };
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    assert!(handle_no_version(&edge, &info, true, &mut state).is_ok());
    assert_eq!(state.platform_skipped, 1);
}

#[test]
fn handle_no_version_required_errors() {
    let info = mk_info(&["1.0.0"], &[]);
    let edge = Edge {
        parent: 0,
        local_name: "x".to_string(),
        canonical: CanonicalKey::npm("x"),
        range: NpmRange::parse("^99.0.0").unwrap(),
        behavior: DepBehavior {
            peer: false,
            optional: false,
            from_local_override: false,
        },
    };
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    match handle_no_version(&edge, &info, false, &mut state) {
        Err(ResolveError::Resolution(context)) => {
            assert_eq!(context.package, "x");
            assert_eq!(context.requested, "^99.0.0");
            assert_eq!(context.required_by.as_deref(), None);
            assert_eq!(context.kind, ResolutionFailureKind::NoMatchingVersion);
            assert_eq!(context.available_versions, Some(1));
            assert_eq!(context.newest_version.as_deref(), Some("1.0.0"));
        }
        other => panic!("expected structured resolution failure, got {other:?}"),
    }
}

// ── Fusion termination invariants ───────────────────────────────
//
// The loop's correctness pivots on the termination
// invariant: queue empty + jobs empty ⇒ parked empty. These tests
// poke the three corners that could break it: zero-edge case,
// error-on-fetch case, and required-error propagation.
// Success-path termination is covered by real-install smoke tests.

/// Empty deps map: the loop must terminate after seed_root_edges
/// (zero edges queued, zero fetches dispatched, parked empty by
/// construction). This is the trivial baseline for the
/// termination invariant.
#[tokio::test(flavor = "current_thread")]
async fn fusion_terminates_on_empty_deps() {
    let client = Arc::new(lpm_registry::RegistryClient::new().with_base_url("http://127.0.0.1:9"));
    let result = resolve_greedy_fused(
        client,
        HashMap::new(),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Proxy),
        8,
        None,
        true, // tests default to auto-install on
    )
    .await
    .expect("empty deps must resolve to empty result");
    assert!(result.packages.is_empty());
    assert_eq!(result.stage_timing.dispatcher_rpc_count, 0);
    assert_eq!(result.stage_timing.dispatcher_inflight_high_water, 0);
    assert_eq!(result.stage_timing.parked_max_depth, 0);
}

pub(super) async fn reject_selected_histories(server: &wiremock::MockServer) {
    use wiremock::matchers::{header, method, path_regex};
    wiremock::Mock::given(method("GET"))
        .and(path_regex(r"^/[^/]+$"))
        .and(header("accept", "application/json"))
        .respond_with(wiremock::ResponseTemplate::new(404))
        .with_priority(1)
        .mount(server)
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_exact_npm_range_fetches_only_the_version_document() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/exact-root/1.2.3"))
        .and(header("accept", "application/json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "exact-root",
            "version": "1.2.3",
            "dist": {
                "tarball": "https://example.invalid/exact-root-1.2.3.tgz",
                "integrity": "sha512-exact-root"
            },
            "dependencies": {}
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = Arc::new(
        RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(None),
    );
    let result = resolve_greedy_fused(
        client,
        HashMap::from([("exact-root".to_string(), "1.2.3".to_string())]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        true,
    )
    .await
    .expect("an exact npm range should resolve from its version document");

    assert_eq!(result.packages.len(), 1);
    assert_eq!(result.packages[0].version.to_string(), "1.2.3");
    server.verify().await;
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_broad_npm_range_keeps_using_the_packument() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/broad-root"))
        .and(header("accept", "application/vnd.npm.install-v1+json"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(metadata_json_version(
                "broad-root",
                "1.2.3",
                &[],
            )),
        )
        .expect(1)
        .mount(&server)
        .await;

    let client = Arc::new(
        RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(None),
    );
    let result = resolve_greedy_fused(
        client,
        HashMap::from([("broad-root".to_string(), "^1.0.0".to_string())]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        true,
    )
    .await
    .expect("a broad npm range should continue to resolve from a packument");

    assert_eq!(result.packages[0].version.to_string(), "1.2.3");
    server.verify().await;
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_invalid_exact_version_document_falls_back_to_the_packument() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    reject_selected_histories(&server).await;
    Mock::given(method("GET"))
        .and(path("/fallback-root/1.2.3"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "wrong-package",
            "version": "1.2.3",
            "dist": {
                "tarball": "https://example.invalid/wrong-package-1.2.3.tgz",
                "integrity": "sha512-wrong-package"
            }
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/fallback-root"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(metadata_json_version(
                "fallback-root",
                "1.2.3",
                &[],
            )),
        )
        .expect(1)
        .mount(&server)
        .await;

    let client = Arc::new(
        RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(None),
    );
    let result = resolve_greedy_fused(
        client,
        HashMap::from([("fallback-root".to_string(), "1.2.3".to_string())]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        true,
    )
    .await
    .expect("an invalid exact version document should fall back to the packument");

    assert_eq!(result.packages[0].version.to_string(), "1.2.3");
    server.verify().await;
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_exact_prerelease_fetches_the_prerelease_version_document() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/prerelease-root/2.0.0-beta.3"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(version_document_json(
                "prerelease-root",
                "2.0.0-beta.3",
                &[],
            )),
        )
        .expect(1)
        .mount(&server)
        .await;

    let result = resolve_greedy_fused(
        Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        ),
        HashMap::from([("prerelease-root".to_string(), "2.0.0-beta.3".to_string())]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        true,
    )
    .await
    .expect("an exact prerelease should resolve from its version document");

    assert_eq!(result.packages[0].version.to_string(), "2.0.0-beta.3");
    server.verify().await;
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_exact_npm_alias_fetches_the_target_version_document() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/alias-target/1.2.3"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(version_document_json(
                "alias-target",
                "1.2.3",
                &[],
            )),
        )
        .expect(1)
        .mount(&server)
        .await;

    let result = resolve_greedy_fused(
        Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        ),
        HashMap::from([(
            "local-alias".to_string(),
            "npm:alias-target@1.2.3".to_string(),
        )]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        true,
    )
    .await
    .expect("an exact npm alias should resolve from the target version document");

    assert_eq!(
        result.root_aliases.get("local-alias").map(String::as_str),
        Some("alias-target")
    );
    assert_eq!(result.packages[0].version.to_string(), "1.2.3");
    server.verify().await;
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_exact_document_without_distribution_falls_back_to_the_packument() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    reject_selected_histories(&server).await;
    Mock::given(method("GET"))
        .and(path("/missing-dist/1.2.3"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "missing-dist",
            "version": "1.2.3",
            "dependencies": {}
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/missing-dist"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(metadata_json_version(
                "missing-dist",
                "1.2.3",
                &[],
            )),
        )
        .expect(1)
        .mount(&server)
        .await;

    let result = resolve_greedy_fused(
        Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        ),
        HashMap::from([("missing-dist".to_string(), "1.2.3".to_string())]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        true,
    )
    .await
    .expect("an incomplete version document should fall back to the packument");

    assert_eq!(result.packages[0].version.to_string(), "1.2.3");
    server.verify().await;
}

/// `name`'s full packument reduced to its `time` map listing `times`, served
/// the way npm serves suffix reads: `206` with the whole (short) document for
/// a ranged request when `ranges` is true, `200` otherwise.
fn full_packument_time_map(
    name: &str,
    times: &[(&str, &str)],
    ranges: bool,
) -> impl Fn(&wiremock::Request) -> wiremock::ResponseTemplate + Send + Sync + 'static {
    let mut time = serde_json::Map::new();
    time.insert("created".into(), "2024-12-31T00:00:00.000Z".into());
    let modified = times
        .iter()
        .map(|(_, published)| *published)
        .max()
        .unwrap_or("2024-12-31T00:00:00.000Z");
    time.insert("modified".into(), modified.into());
    for (version, published) in times {
        time.insert((*version).into(), (*published).into());
    }
    let body = serde_json::to_vec(&serde_json::json!({ "name": name, "time": time })).unwrap();
    move |request: &wiremock::Request| {
        let total = body.len();
        if ranges && request.headers.contains_key("range") {
            wiremock::ResponseTemplate::new(206)
                .insert_header("content-range", format!("bytes 0-{}/{total}", total - 1))
                .set_body_raw(body.clone(), "application/json")
        } else {
            wiremock::ResponseTemplate::new(200).set_body_raw(body.clone(), "application/json")
        }
    }
}

/// Mount the version document of `name@pinned`, `name`'s full packument
/// answering with `time`, and its abbreviated packument listing `versions`
/// with `modified`, expected `abbreviated_requests` times.
async fn mount_release_age_exact_routes(
    server: &wiremock::MockServer,
    name: &str,
    pinned: &str,
    time: impl Fn(&wiremock::Request) -> wiremock::ResponseTemplate + Send + Sync + 'static,
    (versions, modified): (&[&str], &str),
    abbreviated_requests: u64,
) {
    use wiremock::Mock;
    use wiremock::matchers::{header, method, path};

    Mock::given(method("GET"))
        .and(path(format!("/{name}/{pinned}")))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(version_document_json(
                name,
                pinned,
                &[],
            )),
        )
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/{name}")))
        .and(header("accept", "application/json"))
        .respond_with(time)
        .mount(server)
        .await;
    let listed: serde_json::Map<String, serde_json::Value> = versions
        .iter()
        .map(|version| {
            (
                (*version).to_owned(),
                version_document_json(name, version, &[]),
            )
        })
        .collect();
    Mock::given(method("GET"))
        .and(path(format!("/{name}")))
        .and(header("accept", "application/vnd.npm.install-v1+json"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": name,
                "modified": modified,
                "dist-tags": { "latest": versions.last().copied().unwrap_or(pinned) },
                "versions": listed,
            })),
        )
        .expect(abbreviated_requests)
        .mount(server)
        .await;
}

/// Resolve `name@pinned` under a one-day release age with a cutoff of
/// 2025-06-14T14:13:20Z.
async fn resolve_exact_pin_under_one_day_release_age(
    client: impl Into<Arc<RegistryClient>>,
    name: &str,
    pinned: &str,
) -> Result<String, ResolveError> {
    resolve_greedy_fused_with_cache_options_and_policy(
        client.into(),
        HashMap::from([(name.to_string(), pinned.to_string())]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        Arc::new(dashmap::DashMap::new()),
        true,
        true,
        ResolverPolicy::with_cutoff_unix(86_400, 1_750_000_000, TrustPolicyMode::Off),
    )
    .await
    .map(|result| result.packages[0].version.to_string())
}

fn uncached_client(server: &wiremock::MockServer) -> RegistryClient {
    RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(None)
}

async fn full_packument_reads(server: &wiremock::MockServer, name: &str) -> Vec<bool> {
    let wanted = format!("/{name}");
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|request| {
            request.url.path() == wanted
                && request
                    .headers
                    .get("accept")
                    .is_some_and(|accept| accept == "application/json")
        })
        .map(|request| request.headers.contains_key("range"))
        .collect()
}

fn assert_release_age_blocked(result: Result<String, ResolveError>, name: &str) {
    match result {
        Err(ResolveError::Resolution(context)) => {
            assert_eq!(context.package, name);
            assert_eq!(context.kind, ResolutionFailureKind::PolicyBlocked);
        }
        other => panic!("expected a release-age block for {name}, got {other:?}"),
    }
}

#[tokio::test(flavor = "current_thread")]
async fn exact_pin_under_release_age_reads_its_version_document_and_listed_release_time_only() {
    let server = wiremock::MockServer::start().await;
    mount_release_age_exact_routes(
        &server,
        "aged-pin",
        "1.2.3",
        full_packument_time_map("aged-pin", &[("1.2.3", "2025-01-01T00:00:00.000Z")], true),
        (&["1.2.3"], "2025-01-01T00:00:00.000Z"),
        0,
    )
    .await;

    let resolved =
        resolve_exact_pin_under_one_day_release_age(uncached_client(&server), "aged-pin", "1.2.3")
            .await
            .expect("a pin released before the cutoff resolves");

    assert_eq!(resolved, "1.2.3");
    assert_eq!(
        full_packument_reads(&server, "aged-pin").await,
        [true],
        "the release time comes from one suffix read of the full packument"
    );
    server.verify().await;
}

#[tokio::test(flavor = "current_thread")]
async fn exact_pin_a_workspace_union_only_loads_times_for_proves_its_age_from_one_suffix_read() {
    let server = wiremock::MockServer::start().await;
    mount_release_age_exact_routes(
        &server,
        "member-pin",
        "1.2.3",
        full_packument_time_map("member-pin", &[("1.2.3", "2025-01-01T00:00:00.000Z")], true),
        (&["1.2.3"], "2025-01-01T00:00:00.000Z"),
        0,
    )
    .await;
    // A direct dependency of a member under the default direct scope: the
    // union enforces no age on it, but loads its time for the member's check.
    let member = ResolverPolicy::with_cutoff_unix_and_release_age_packages(
        86_400,
        1_750_000_000,
        TrustPolicyMode::Off,
        [CanonicalKey::npm("member-pin")],
    );
    let union = member.for_workspace_union([&member]);

    let resolved = resolve_greedy_fused_with_cache_options_and_policy(
        Arc::new(uncached_client(&server)),
        HashMap::from([("member-pin".to_string(), "1.2.3".to_string())]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        Arc::new(dashmap::DashMap::new()),
        true,
        true,
        union,
    )
    .await
    .expect("the pin resolves");

    assert_eq!(resolved.packages[0].version.to_string(), "1.2.3");
    assert_eq!(
        full_packument_reads(&server, "member-pin").await,
        [true],
        "the union loads the pin's time from one suffix read, not the whole history"
    );
    server.verify().await;
}

#[tokio::test(flavor = "current_thread")]
async fn exact_pin_under_release_age_is_blocked_when_its_listed_release_time_is_inside_the_window()
{
    let server = wiremock::MockServer::start().await;
    mount_release_age_exact_routes(
        &server,
        "young-pin",
        "1.2.3",
        full_packument_time_map("young-pin", &[("1.2.3", "2025-06-30T00:00:00.000Z")], true),
        (&["1.2.3"], "2025-06-30T00:00:00.000Z"),
        0,
    )
    .await;

    assert_release_age_blocked(
        resolve_exact_pin_under_one_day_release_age(uncached_client(&server), "young-pin", "1.2.3")
            .await,
        "young-pin",
    );
    server.verify().await;
}

#[tokio::test(flavor = "current_thread")]
async fn exact_pin_under_release_age_reads_the_packument_when_no_time_map_lists_it() {
    let server = wiremock::MockServer::start().await;
    mount_release_age_exact_routes(
        &server,
        "unlisted-pin",
        "1.2.3",
        full_packument_time_map(
            "unlisted-pin",
            &[("1.2.2", "2025-01-01T00:00:00.000Z")],
            true,
        ),
        (&["1.2.2", "1.2.3"], "2025-01-01T00:00:00.000Z"),
        1,
    )
    .await;

    let resolved = resolve_exact_pin_under_one_day_release_age(
        uncached_client(&server),
        "unlisted-pin",
        "1.2.3",
    )
    .await
    .expect("the packument decides a pin no time map lists");

    assert_eq!(resolved, "1.2.3");
    server.verify().await;
}

#[tokio::test(flavor = "current_thread")]
async fn exact_pin_under_release_age_reads_the_whole_time_map_when_the_registry_ignores_ranges() {
    let server = wiremock::MockServer::start().await;
    mount_release_age_exact_routes(
        &server,
        "no-range-pin",
        "1.2.3",
        full_packument_time_map(
            "no-range-pin",
            &[("1.2.3", "2025-01-01T00:00:00.000Z")],
            false,
        ),
        (&["1.2.3"], "2025-01-01T00:00:00.000Z"),
        0,
    )
    .await;

    let resolved = resolve_exact_pin_under_one_day_release_age(
        uncached_client(&server),
        "no-range-pin",
        "1.2.3",
    )
    .await
    .expect("the whole document lists the pin's release time");

    assert_eq!(resolved, "1.2.3");
    assert_eq!(full_packument_reads(&server, "no-range-pin").await, [true]);
    server.verify().await;
}

#[tokio::test(flavor = "current_thread")]
async fn credentialed_npm_exact_pin_under_release_age_reads_its_packument_with_the_token() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, ResponseTemplate};

    let server = wiremock::MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/token-pin"))
        .and(header("accept", "application/vnd.npm.install-v1+json"))
        .and(header("authorization", "Bearer npm-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "token-pin",
            "modified": "2025-01-01T00:00:00.000Z",
            "dist-tags": { "latest": "1.2.3" },
            "versions": { "1.2.3": version_document_json("token-pin", "1.2.3", &[]) }
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/token-pin"))
        .and(header("accept", "application/json"))
        .respond_with(full_packument_time_map(
            "token-pin",
            &[("1.2.3", "2025-01-01T00:00:00.000Z")],
            true,
        ))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/token-pin/1.2.3"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(version_document_json(
                "token-pin",
                "1.2.3",
                &[],
            )),
        )
        .expect(0)
        .mount(&server)
        .await;
    let origin = server.uri();
    let host = origin.trim_start_matches("http://");
    let npmrc = lpm_registry::NpmrcConfig::parse(
        &format!("registry={origin}/\n//{host}/:_authToken=npm-token\n"),
        "test",
        &|_| None,
    );

    let resolved = resolve_greedy_fused_with_cache_options_and_policy(
        Arc::new(uncached_client(&server)),
        HashMap::from([("token-pin".to_string(), "1.2.3".to_string())]),
        OverrideSet::empty(),
        RouteTable::new(RouteMode::Direct, npmrc).expect("valid npm registry route"),
        8,
        None,
        Arc::new(dashmap::DashMap::new()),
        true,
        true,
        ResolverPolicy::with_cutoff_unix(86_400, 1_750_000_000, TrustPolicyMode::Off),
    )
    .await
    .expect("the credentialed packument decides the pin");

    assert_eq!(resolved.packages[0].version.to_string(), "1.2.3");
    server.verify().await;
}

#[tokio::test(flavor = "current_thread")]
async fn unproven_exact_pins_of_one_package_share_one_history_fetch_and_keep_each_libc() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    for (parent, dep_ver) in [("pin-a", "1.0.0"), ("pin-b", "2.0.0")] {
        Mock::given(method("GET"))
            .and(path(format!("/{parent}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": parent,
                "modified": "2020-01-01T00:00:00.000Z",
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": {
                        "name": parent,
                        "version": "1.0.0",
                        "optionalDependencies": { "unlisted-native": dep_ver },
                        "dist": {
                            "tarball": format!("https://example.invalid/{parent}-1.0.0.tgz"),
                            "integrity": "sha512-parent"
                        }
                    }
                }
            })))
            .mount(&server)
            .await;
    }
    // No full packument answers, so no `time` map proves either pin and both
    // read the package's history.
    Mock::given(method("GET"))
        .and(path("/unlisted-native"))
        .and(header("accept", "application/vnd.npm.install-v1+json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "unlisted-native",
            "modified": "2020-01-01T00:00:00.000Z",
            "dist-tags": { "latest": "2.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "unlisted-native", "version": "1.0.0",
                    "os": ["linux"], "cpu": ["x64"],
                    "dist": { "tarball": "https://example.invalid/un-1.tgz", "integrity": "sha512-1" }
                },
                "2.0.0": {
                    "name": "unlisted-native", "version": "2.0.0",
                    "os": ["linux"], "cpu": ["x64"],
                    "dist": { "tarball": "https://example.invalid/un-2.tgz", "integrity": "sha512-2" }
                }
            }
        })))
        .expect(1)
        .mount(&server)
        .await;
    for (version, libc) in [("1.0.0", "glibc"), ("2.0.0", "musl")] {
        Mock::given(method("GET"))
            .and(path(format!("/unlisted-native/{version}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "unlisted-native", "version": version,
                "os": ["linux"], "cpu": ["x64"], "libc": [libc],
                "dist": {
                    "tarball": format!("https://example.invalid/un-{version}.tgz"),
                    "integrity": "sha512-x"
                }
            })))
            .mount(&server)
            .await;
    }

    let result = resolve_greedy_fused_with_cache_options_policy_and_selected_events(
        Arc::new(uncached_client(&server)),
        HashMap::from([
            ("pin-a".to_string(), "^1.0.0".to_string()),
            ("pin-b".to_string(), "^1.0.0".to_string()),
        ]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        Arc::new(dashmap::DashMap::new()),
        true,
        true,
        ResolverPolicy::with_cutoff_unix(7 * 86_400, 1_900_000_000, TrustPolicyMode::Off),
        None,
    )
    .await
    .expect("unproven pins resolve from the shared history");

    let info = result
        .cache
        .get(&CanonicalKey::npm("unlisted-native"))
        .expect("unlisted-native cached");
    assert_eq!(
        info.platform("1.0.0").unwrap().libc,
        vec!["glibc".to_string()]
    );
    assert_eq!(
        info.platform("2.0.0").unwrap().libc,
        vec!["musl".to_string()]
    );
    server.verify().await;
}

#[tokio::test(flavor = "current_thread")]
async fn exact_pin_release_time_lookup_waits_for_a_policy_permit() {
    let server = wiremock::MockServer::start().await;
    mount_release_age_exact_routes(
        &server,
        "permit-pin",
        "1.2.3",
        full_packument_time_map("permit-pin", &[("1.2.3", "2025-01-01T00:00:00.000Z")], true),
        (&["1.2.3"], "2025-01-01T00:00:00.000Z"),
        0,
    )
    .await;
    let client = uncached_client(&server);
    let routes = RouteTable::from_mode_only(RouteMode::Direct);
    let canonical = CanonicalKey::npm("permit-pin");
    let policy = ResolverPolicy::with_cutoff_unix(86_400, 1_750_000_000, TrustPolicyMode::Off);
    let policy_permits = Arc::new(tokio::sync::Semaphore::new(1));
    let held = Arc::clone(&policy_permits).acquire_owned().await.unwrap();

    let fetch = try_fetch_exact_metadata_for_resolver(
        &client,
        &routes,
        &canonical,
        "1.2.3",
        &policy,
        ExactLaneOptions {
            include_speculation: false,
            trace_metadata_fetches: false,
            policy_semaphore: Some(&policy_permits),
        },
    );
    tokio::pin!(fetch);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(300), &mut fetch)
            .await
            .is_err(),
        "the release-time read waits for a policy permit"
    );
    assert!(
        full_packument_reads(&server, "permit-pin").await.is_empty(),
        "no full packument is read without a policy permit"
    );

    drop(held);
    assert!(matches!(fetch.await, ExactMetadataFetchOutcome::Hit(_)));
    assert_eq!(full_packument_reads(&server, "permit-pin").await, [true]);
}

#[tokio::test(flavor = "current_thread")]
async fn release_age_blocks_an_exact_pin_published_after_a_cached_release_time_map() {
    let server = wiremock::MockServer::start().await;
    let cache = tempfile::tempdir().unwrap();
    let cached_client = || {
        RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(Some(cache.path().to_path_buf()))
    };
    mount_release_age_exact_routes(
        &server,
        "republished",
        "1.2.3",
        full_packument_time_map(
            "republished",
            &[("1.2.3", "2025-01-01T00:00:00.000Z")],
            true,
        ),
        (&["1.2.3"], "2025-01-01T00:00:00.000Z"),
        0,
    )
    .await;
    let first = Arc::new(cached_client());
    let first_resolved =
        resolve_exact_pin_under_one_day_release_age(Arc::clone(&first), "republished", "1.2.3")
            .await;
    assert_eq!(first_resolved.unwrap(), "1.2.3");
    first.flush_pending_cache_writes().await;

    // 1.2.4 is published inside the window while that map is still fresh.
    server.reset().await;
    mount_release_age_exact_routes(
        &server,
        "republished",
        "1.2.4",
        full_packument_time_map(
            "republished",
            &[
                ("1.2.3", "2025-01-01T00:00:00.000Z"),
                ("1.2.4", "2025-06-30T00:00:00.000Z"),
            ],
            true,
        ),
        (&["1.2.3", "1.2.4"], "2025-06-30T00:00:00.000Z"),
        1,
    )
    .await;

    assert_release_age_blocked(
        resolve_exact_pin_under_one_day_release_age(cached_client(), "republished", "1.2.4").await,
        "republished",
    );
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_broad_range_after_an_exact_document_refetches_the_packument() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    reject_selected_histories(&server).await;
    Mock::given(method("GET"))
        .and(path("/shared-range/1.0.0"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(version_document_json(
                "shared-range",
                "1.0.0",
                &[],
            )),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/shared-range"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "shared-range",
            "dist-tags": { "latest": "2.0.0" },
            "versions": {
                "1.0.0": version_document_json("shared-range", "1.0.0", &[]),
                "2.0.0": version_document_json("shared-range", "2.0.0", &[])
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let result = resolve_greedy_fused(
        Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        ),
        HashMap::from([
            ("a-exact".to_string(), "npm:shared-range@1.0.0".to_string()),
            ("z-broad".to_string(), "npm:shared-range@^2.0.0".to_string()),
        ]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        true,
    )
    .await
    .expect("an uncovered broad range should refetch complete metadata");

    let versions: HashSet<_> = result
        .packages
        .iter()
        .map(|package| package.version.to_string())
        .collect();
    assert_eq!(
        versions,
        HashSet::from(["1.0.0".to_string(), "2.0.0".to_string()])
    );
    server.verify().await;
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_exact_versions_share_one_packument_when_version_endpoints_are_missing() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    reject_selected_histories(&server).await;
    for version in ["1.0.0", "2.0.0"] {
        Mock::given(method("GET"))
            .and(path(format!("/shared-fallback/{version}")))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/shared-fallback"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Cache-Control", "no-store")
                .set_body_json(serde_json::json!({
                    "name": "shared-fallback",
                    "versions": {
                        "1.0.0": version_document_json("shared-fallback", "1.0.0", &[]),
                        "2.0.0": version_document_json("shared-fallback", "2.0.0", &[])
                    }
                })),
        )
        .expect(1)
        .mount(&server)
        .await;

    let result = resolve_greedy_fused(
        Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        ),
        HashMap::from([
            ("one".to_string(), "npm:shared-fallback@1.0.0".to_string()),
            ("two".to_string(), "npm:shared-fallback@2.0.0".to_string()),
        ]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        2,
        None,
        true,
    )
    .await
    .unwrap();
    assert_eq!(result.packages.len(), 2);
    server.verify().await;
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_multiple_exact_versions_merge_without_fetching_a_packument() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    for version in ["1.0.0", "2.0.0"] {
        Mock::given(method("GET"))
            .and(path(format!("/shared-exact/{version}")))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(version_document_json(
                    "shared-exact",
                    version,
                    &[],
                )),
            )
            .expect(1)
            .mount(&server)
            .await;
    }

    let result = resolve_greedy_fused(
        Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        ),
        HashMap::from([
            ("a-one".to_string(), "npm:shared-exact@1.0.0".to_string()),
            ("z-two".to_string(), "npm:shared-exact@2.0.0".to_string()),
        ]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        true,
    )
    .await
    .expect("multiple exact versions should merge as partial metadata");

    let versions: HashSet<_> = result
        .packages
        .iter()
        .map(|package| package.version.to_string())
        .collect();
    assert_eq!(
        versions,
        HashSet::from(["1.0.0".to_string(), "2.0.0".to_string()])
    );
    assert!(!result.cache[&CanonicalKey::npm("shared-exact")].versions_complete);
    server.verify().await;
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_custom_registry_exact_range_keeps_using_the_packument() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/custom-exact/1.2.3"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/custom-exact"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(metadata_json_version(
                "custom-exact",
                "1.2.3",
                &[],
            )),
        )
        .expect(1)
        .mount(&server)
        .await;
    let npmrc =
        lpm_registry::NpmrcConfig::parse(&format!("registry={}\n", server.uri()), "test", &|_| {
            None
        });

    let result = resolve_greedy_fused(
        Arc::new(RegistryClient::new().with_cache_dir(None)),
        HashMap::from([("custom-exact".to_string(), "1.2.3".to_string())]),
        OverrideSet::empty(),
        RouteTable::new(RouteMode::Direct, npmrc).expect("valid custom registry"),
        8,
        None,
        true,
    )
    .await
    .expect("custom registry exact ranges should keep the existing path");

    assert_eq!(result.packages[0].version.to_string(), "1.2.3");
    server.verify().await;
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_inflight_high_water_never_exceeds_metadata_fanout() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const PACKAGE_COUNT: usize = 6;
    const FANOUT: usize = 2;

    let server = MockServer::start().await;
    let mut deps = HashMap::with_capacity(PACKAGE_COUNT);
    for index in 0..PACKAGE_COUNT {
        let name = format!("fanout-{index}");
        Mock::given(method("GET"))
            .and(path(format!("/{name}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(std::time::Duration::from_millis(50))
                    .set_body_json(metadata_json(&name, &[])),
            )
            .expect(1)
            .mount(&server)
            .await;
        deps.insert(name, "^1.0.0".to_string());
    }

    let client = Arc::new(
        RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(None),
    );
    let result = resolve_greedy_fused(
        client,
        deps,
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        FANOUT,
        None,
        true,
    )
    .await
    .expect("direct metadata fanout fixture should resolve");

    assert!(
        result.stage_timing.dispatcher_inflight_high_water <= FANOUT as u64,
        "active metadata fetch high-water {} exceeded configured fanout {FANOUT}",
        result.stage_timing.dispatcher_inflight_high_water,
    );
    assert_eq!(
        result.stage_timing.dispatcher_configured_fanout,
        FANOUT as u64
    );
    assert_eq!(result.stage_timing.dispatcher_exact_document_fanout, 8);
    assert_eq!(result.stage_timing.dispatcher_inflight_high_water, 2);
    assert_eq!(
        result.stage_timing.dispatcher_pending_high_water,
        PACKAGE_COUNT as u64
    );
    assert_eq!(
        result.stage_timing.dispatcher_semaphore_wait_count,
        (PACKAGE_COUNT - FANOUT) as u64
    );
    assert!(result.stage_timing.dispatcher_semaphore_wait_ns > 0);
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_exact_documents_use_the_wider_bounded_fanout() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const PACKAGE_COUNT: usize = 6;
    const PACKUMENT_FANOUT: usize = 2;

    let server = MockServer::start().await;
    let mut deps = HashMap::with_capacity(PACKAGE_COUNT);
    for index in 0..PACKAGE_COUNT {
        let name = format!("exact-fanout-{index}");
        Mock::given(method("GET"))
            .and(path(format!("/{name}/1.0.0")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(std::time::Duration::from_millis(50))
                    .set_body_json(version_document_json(&name, "1.0.0", &[])),
            )
            .expect(1)
            .mount(&server)
            .await;
        deps.insert(name, "1.0.0".to_string());
    }

    let result = resolve_greedy_fused(
        Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        ),
        deps,
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        PACKUMENT_FANOUT,
        None,
        true,
    )
    .await
    .expect("exact version documents should resolve through the wider lane");

    assert_eq!(result.stage_timing.dispatcher_configured_fanout, 2);
    assert_eq!(result.stage_timing.dispatcher_exact_document_fanout, 8);
    assert_eq!(
        result.stage_timing.dispatcher_inflight_high_water,
        PACKAGE_COUNT as u64
    );
    assert_eq!(result.stage_timing.dispatcher_semaphore_wait_count, 0);
    server.verify().await;
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_prefetches_children_while_blocked_behind_slow_earlier_manifest() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let started_at = std::time::Instant::now();
    let child_request_elapsed_ms = Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX));

    Mock::given(method("GET"))
        .and(path("/a-slow"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(std::time::Duration::from_millis(200))
                .set_body_json(metadata_json("a-slow", &[])),
        )
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/b-fast"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(metadata_json("b-fast", &[("c-child", "^1.0.0")])),
        )
        .expect(1)
        .mount(&server)
        .await;

    let child_elapsed_hook = Arc::clone(&child_request_elapsed_ms);
    Mock::given(method("GET"))
        .and(path("/c-child"))
        .respond_with(move |_: &wiremock::Request| {
            child_elapsed_hook.store(
                started_at.elapsed().as_millis() as u64,
                std::sync::atomic::Ordering::SeqCst,
            );
            ResponseTemplate::new(200).set_body_json(metadata_json("c-child", &[]))
        })
        .expect(1)
        .mount(&server)
        .await;

    let client = Arc::new(
        RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(None),
    );
    let result = resolve_greedy_fused(
        client,
        HashMap::from([
            ("a-slow".to_string(), "^1.0.0".to_string()),
            ("b-fast".to_string(), "^1.0.0".to_string()),
        ]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        true,
    )
    .await
    .expect("blocked manifest child prefetch should resolve cleanly");

    let child_ms = child_request_elapsed_ms.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        child_ms < 150,
        "c-child should be prefetched while b-fast is blocked behind 200ms a-slow (observed at {child_ms}ms)"
    );
    let mut names: Vec<String> = result
        .packages
        .iter()
        .map(|p| p.package.to_string())
        .collect();
    names.sort();
    assert_eq!(names, vec!["a-slow", "b-fast", "c-child"]);
    server.verify().await;
}

#[tokio::test(flavor = "current_thread")]
async fn exact_version_linux_platform_hydration_uses_version_doc_under_release_age() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/linux-native"))
        .and(header("accept", "application/vnd.npm.install-v1+json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "linux-native",
            "modified": "2020-01-01T00:00:00.000Z",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "linux-native",
                    "version": "1.0.0",
                    "os": ["linux"],
                    "cpu": ["x64"],
                    "dist": {
                        "tarball": "https://example.invalid/linux-native-1.0.0.tgz",
                        "integrity": "sha512-linux-native"
                    }
                }
            }
        })))
        .expect(0)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/linux-native/1.0.0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "linux-native",
            "version": "1.0.0",
            "os": ["linux"],
            "cpu": ["x64"],
            "libc": ["glibc"],
            "dist": {
                "tarball": "https://example.invalid/linux-native-1.0.0.tgz",
                "integrity": "sha512-linux-native"
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    // The full packument is read only for the pin's release time, by suffix.
    Mock::given(method("GET"))
        .and(path("/linux-native"))
        .and(header("accept", "application/json"))
        .respond_with(full_packument_time_map(
            "linux-native",
            &[("1.0.0", "2020-01-01T00:00:00.000Z")],
            true,
        ))
        .mount(&server)
        .await;

    let client = Arc::new(
        RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(None),
    );
    let policy =
        ResolverPolicy::with_cutoff_unix(7 * 86_400, 1_900_000_000, crate::TrustPolicyMode::Off);
    let shared_cache: SharedCache = Arc::new(dashmap::DashMap::new());
    let result = resolve_greedy_fused_with_cache_options_policy_and_selected_events(
        client,
        HashMap::from([("linux-native".to_string(), "1.0.0".to_string())]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        shared_cache,
        true,
        true,
        policy,
        None,
    )
    .await
    .expect("exact version Linux platform package should hydrate libc via version doc");

    let info = result
        .cache
        .get(&CanonicalKey::npm("linux-native"))
        .expect("linux-native cached");
    assert_eq!(
        info.platform("1.0.0").expect("platform metadata").libc,
        vec!["glibc".to_string()]
    );
    assert_eq!(full_packument_reads(&server, "linux-native").await, [true]);
    server.verify().await;
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_hydrates_multiple_exact_platform_versions_concurrently() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    // Parent A depends on native@1.0.0, Parent B depends on native@2.0.0,
    // Parent C depends on native@3.0.0. All three exact-version docs have a
    // 120ms delay; hydrating them concurrently keeps total time well under 300ms
    // and preserves libc for every version.
    for (parent, dep_ver) in [
        ("parent-a", "1.0.0"),
        ("parent-b", "2.0.0"),
        ("parent-c", "3.0.0"),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/{parent}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": parent,
                "modified": "2020-01-01T00:00:00.000Z",
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": {
                        "name": parent,
                        "version": "1.0.0",
                        "optionalDependencies": { "linux-multi": dep_ver },
                        "dist": {
                            "tarball": format!("https://example.invalid/{parent}-1.0.0.tgz"),
                            "integrity": "sha512-parent"
                        }
                    }
                }
            })))
            .expect(1)
            .mount(&server)
            .await;
    }

    Mock::given(method("GET"))
        .and(path("/linux-multi"))
        .and(header("accept", "application/vnd.npm.install-v1+json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "linux-multi",
            "modified": "2020-01-01T00:00:00.000Z",
            "dist-tags": { "latest": "3.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "linux-multi", "version": "1.0.0",
                    "os": ["linux"], "cpu": ["x64"],
                    "dist": { "tarball": "https://example.invalid/lm-1.tgz", "integrity": "sha512-1" }
                },
                "2.0.0": {
                    "name": "linux-multi", "version": "2.0.0",
                    "os": ["linux"], "cpu": ["x64"],
                    "dist": { "tarball": "https://example.invalid/lm-2.tgz", "integrity": "sha512-2" }
                },
                "3.0.0": {
                    "name": "linux-multi", "version": "3.0.0",
                    "os": ["linux"], "cpu": ["x64"],
                    "dist": { "tarball": "https://example.invalid/lm-3.tgz", "integrity": "sha512-3" }
                }
            }
        })))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/linux-multi"))
        .and(header("accept", "application/json"))
        .respond_with(full_packument_time_map(
            "linux-multi",
            &[
                ("1.0.0", "2020-01-01T00:00:00.000Z"),
                ("2.0.0", "2020-01-01T00:00:00.000Z"),
                ("3.0.0", "2020-01-01T00:00:00.000Z"),
            ],
            true,
        ))
        .mount(&server)
        .await;

    for (ver, libc) in [("1.0.0", "glibc"), ("2.0.0", "musl"), ("3.0.0", "glibc")] {
        Mock::given(method("GET"))
            .and(path(format!("/linux-multi/{ver}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(std::time::Duration::from_millis(120))
                    .set_body_json(serde_json::json!({
                        "name": "linux-multi", "version": ver,
                        "os": ["linux"], "cpu": ["x64"], "libc": [libc],
                        "dist": { "tarball": format!("https://example.invalid/lm-{ver}.tgz"), "integrity": "sha512-x" }
                    })),
            )
            .expect(1)
            .mount(&server)
            .await;
    }

    let client = Arc::new(
        RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(None),
    );
    let policy =
        ResolverPolicy::with_cutoff_unix(7 * 86_400, 1_900_000_000, crate::TrustPolicyMode::Off);
    let shared_cache: SharedCache = Arc::new(dashmap::DashMap::new());
    let started = std::time::Instant::now();
    let result = resolve_greedy_fused_with_cache_options_policy_and_selected_events(
        client,
        HashMap::from([
            ("parent-a".to_string(), "^1.0.0".to_string()),
            ("parent-b".to_string(), "^1.0.0".to_string()),
            ("parent-c".to_string(), "^1.0.0".to_string()),
        ]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        shared_cache,
        true,
        true,
        policy,
        None,
    )
    .await
    .expect("concurrent exact platform hydrations should resolve");
    let elapsed_ms = started.elapsed().as_millis();
    assert!(
        elapsed_ms < 320,
        "three 120ms exact-version hydrations should overlap concurrently (took {elapsed_ms}ms)"
    );
    let info = result
        .cache
        .get(&CanonicalKey::npm("linux-multi"))
        .expect("linux-multi cached");
    assert_eq!(
        info.platform("1.0.0").unwrap().libc,
        vec!["glibc".to_string()]
    );
    assert_eq!(
        info.platform("2.0.0").unwrap().libc,
        vec!["musl".to_string()]
    );
    assert_eq!(
        info.platform("3.0.0").unwrap().libc,
        vec!["glibc".to_string()]
    );
    server.verify().await;
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_trace_attributes_edge_expansion_and_graph_finalization() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let _timing_guard = crate::metadata_fetch_detail_test_lock().lock().await;
    let _env = ScopedEnvVars::set(&[("LPM_TIMING_DETAIL", "trace")]);
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/timed-root"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(std::time::Duration::from_millis(5))
                .set_body_json(metadata_json("timed-root", &[])),
        )
        .expect(1)
        .mount(&server)
        .await;

    let client = Arc::new(
        RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(None),
    );
    let result = resolve_greedy_fused(
        client,
        HashMap::from_iter([("timed-root".to_string(), "^1.0.0".to_string())]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        true,
    )
    .await
    .expect("trace timing fixture should resolve");

    assert!(result.stage_timing.edge_expansion_ns > 0);
    assert!(result.stage_timing.graph_finalization_ns > 0);
    assert!(result.stage_timing.manifest_wait_ns >= 1_000_000);
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_reuses_direct_base_facts_across_importer_local_caches() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/shared-package"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(metadata_json("shared-package", &[])),
        )
        .expect(1)
        .mount(&server)
        .await;

    let client = Arc::new(
        RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(None),
    );
    let route_table = RouteTable::from_mode_only(RouteMode::Direct);
    let shared_facts: SharedCache = Arc::new(dashmap::DashMap::new());
    let dependencies = crate::RootDependencies::required(HashMap::from([(
        "shared-package".to_string(),
        "^1.0.0".to_string(),
    )]));
    let resolve = || {
        resolve_greedy_fused_with_cache_options_policy_and_selected_events_roots(
            Arc::clone(&client),
            dependencies.clone(),
            OverrideSet::empty(),
            route_table.clone(),
            8,
            None,
            Arc::new(dashmap::DashMap::new()),
            true,
            true,
            ResolverPolicy::default(),
            None,
            Some(Arc::clone(&shared_facts)),
            None,
        )
    };

    let first = resolve().await.expect("first importer should resolve");
    let second = resolve().await.expect("second importer should resolve");

    let identities = |result: &ResolveResult| {
        result
            .packages
            .iter()
            .map(|package| {
                (
                    package.package.canonical_name(),
                    package.version.to_string(),
                    package.dependencies.clone(),
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(identities(&first), identities(&second));
    assert!(shared_facts.contains_key(&CanonicalKey::npm("shared-package")));
}

async fn resolve_overlapping_range_with_parent_delay(
    exact_parent_delay_ms: u64,
    range_parent_delay_ms: u64,
) -> String {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    reject_selected_histories(&server).await;
    for (name, dependency_range, delay_ms) in [
        ("exact-parent", "1.0.0", exact_parent_delay_ms),
        ("range-parent", "^1.0.0", range_parent_delay_ms),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/{name}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(std::time::Duration::from_millis(delay_ms))
                    .set_body_json(metadata_json(name, &[("shared-child", dependency_range)])),
            )
            .expect(1)
            .mount(&server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/shared-child"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "shared-child",
            "dist-tags": { "latest": "1.1.0" },
            "versions": {
                "1.0.0": {
                    "name": "shared-child",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": "https://example.invalid/shared-child-1.0.0.tgz",
                        "integrity": "sha512-shared-100"
                    }
                },
                "1.1.0": {
                    "name": "shared-child",
                    "version": "1.1.0",
                    "dist": {
                        "tarball": "https://example.invalid/shared-child-1.1.0.tgz",
                        "integrity": "sha512-shared-110"
                    }
                }
            },
            "time": {
                "1.0.0": "2025-01-01T00:00:00.000Z",
                "1.1.0": "2025-01-02T00:00:00.000Z"
            }
        })))
        // When the range parent answers first its preferred-history read keeps
        // only the versions it needs, so the exact pin reads the packument again.
        .expect(if exact_parent_delay_ms <= range_parent_delay_ms {
            1..=1
        } else {
            1..=2
        })
        .mount(&server)
        .await;

    let client = Arc::new(
        RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(None),
    );
    let dependencies = HashMap::from([
        ("exact-parent".to_string(), "^1.0.0".to_string()),
        ("range-parent".to_string(), "^1.0.0".to_string()),
    ]);
    let result = resolve_greedy_fused(
        client,
        dependencies,
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        true,
    )
    .await
    .expect("overlapping range fixture should resolve");

    result
        .packages
        .iter()
        .find(|package| package.package.canonical_name() == "range-parent")
        .and_then(|package| {
            package
                .dependencies
                .iter()
                .find(|(name, _)| name == "shared-child")
        })
        .map(|(_, version)| version.clone())
        .expect("range parent should retain its shared-child edge")
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_fetches_distinct_exact_versions_concurrently() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let registry_url = format!("http://{}", listener.local_addr().unwrap());
    let release = Arc::new(tokio::sync::Notify::new());
    let gate = Arc::clone(&release);
    let (requested_tx, mut requested_rx) = tokio::sync::mpsc::channel(4);
    let server = tokio::spawn(async move {
        let mut requests = tokio::task::JoinSet::new();
        for _ in 0..2 {
            let (mut socket, _) = listener.accept().await.unwrap();
            let gate = Arc::clone(&gate);
            let tx = requested_tx.clone();
            requests.spawn(async move {
                let mut request = Vec::new();
                loop {
                    let byte = socket.read_u8().await.unwrap();
                    request.push(byte);
                    if request.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                let request = String::from_utf8(request).unwrap();
                let path = request.split_whitespace().nth(1).unwrap();
                if path == "/shared-exact" {
                    socket
                        .write_all(
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await
                        .unwrap();
                    return;
                }
                let version = path.strip_prefix("/shared-exact/").unwrap().to_owned();
                tx.send(version.clone()).await.unwrap();
                if version == "1.0.0" {
                    gate.notified().await;
                }
                let body = serde_json::json!({
                    "name": "shared-exact", "version": version,
                    "dist": {"tarball": format!("https://example.invalid/shared-{version}.tgz"), "integrity": "sha512-shared"}
                }).to_string();
                let response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                socket.write_all(response.as_bytes()).await.unwrap();
            });
        }
        while let Some(result) = requests.join_next().await {
            result.unwrap();
        }
    });
    let resolver = tokio::spawn(resolve_greedy_fused(
        Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(registry_url)
                .with_cache_dir(None),
        ),
        HashMap::from([
            ("a-first".to_string(), "npm:shared-exact@1.0.0".to_string()),
            ("b-second".to_string(), "npm:shared-exact@2.0.0".to_string()),
            (
                "c-duplicate".to_string(),
                "npm:shared-exact@2.0.0".to_string(),
            ),
        ]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        2,
        None,
        true,
    ));
    let first = requested_rx.recv().await.unwrap();
    let second = tokio::time::timeout(Duration::from_secs(1), requested_rx.recv()).await;
    release.notify_one();
    let result = resolver.await.unwrap().unwrap();
    server.await.unwrap();

    assert!(
        second.is_ok(),
        "a second exact version must start while the first response is gated"
    );
    let requested: std::collections::BTreeSet<_> = [first, second.unwrap().unwrap()].into();
    assert_eq!(requested, ["1.0.0".to_string(), "2.0.0".to_string()].into());
    assert_eq!(
        result.packages.len(),
        2,
        "aliases must share identical versions"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_dispatches_ready_tarball_metadata_before_earlier_slow_metadata() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    for (name, delay) in [("a-slow", 200), ("b-ready", 0)] {
        Mock::given(method("GET"))
            .and(path(format!("/{name}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(metadata_json(name, &[]))
                    .set_delay(Duration::from_millis(delay)),
            )
            .expect(1)
            .mount(&server)
            .await;
    }
    let (tx, mut rx) = tokio::sync::mpsc::channel(4);
    let result = resolve_greedy_fused(
        Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        ),
        HashMap::from([
            ("a-slow".to_string(), "*".to_string()),
            ("b-ready".to_string(), "*".to_string()),
        ]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        2,
        Some(tx),
        true,
    )
    .await
    .unwrap();

    assert_eq!(rx.recv().await.unwrap().0, "b-ready");
    assert_eq!(rx.recv().await.unwrap().0, "a-slow");
    assert!(
        rx.recv().await.is_none(),
        "committing metadata must not repeat speculation"
    );
    assert_eq!(result.packages.len(), 2);
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_overlapping_range_selection_is_independent_of_metadata_arrival_order() {
    let exact_first = resolve_overlapping_range_with_parent_delay(0, 100).await;
    let range_first = resolve_overlapping_range_with_parent_delay(100, 0).await;

    assert_eq!(exact_first, "1.1.0");
    assert_eq!(
        exact_first, range_first,
        "metadata response order must not change the selected dependency graph"
    );
}

async fn resolve_direct_and_transitive_overlap_with_seeded_cache(
    seed_parent: bool,
    seed_shared: bool,
) -> String {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let parent_metadata = metadata_json("range-parent", &[("shared-child", "*")]);
    let shared_metadata = serde_json::json!({
        "name": "shared-child",
        "dist-tags": { "latest": "1.1.0" },
        "versions": {
            "1.0.0": {
                "name": "shared-child",
                "version": "1.0.0",
                "dist": {
                    "tarball": "https://example.invalid/shared-child-1.0.0.tgz",
                    "integrity": "sha512-shared-100"
                }
            },
            "1.1.0": {
                "name": "shared-child",
                "version": "1.1.0",
                "dist": {
                    "tarball": "https://example.invalid/shared-child-1.1.0.tgz",
                    "integrity": "sha512-shared-110"
                }
            }
        }
    });
    Mock::given(method("GET"))
        .and(path("/range-parent"))
        .respond_with(ResponseTemplate::new(200).set_body_json(parent_metadata.clone()))
        .expect(u64::from(!seed_parent))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/shared-child/1.0.0"))
        .and(header("accept", "application/json"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(shared_metadata["versions"]["1.0.0"].clone()),
        )
        .expect(u64::from(!seed_shared))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/shared-child"))
        .and(header("accept", "application/vnd.npm.install-v1+json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(shared_metadata.clone()))
        .expect(u64::from(!seed_shared))
        .mount(&server)
        .await;

    let shared_cache: SharedCache = Arc::new(dashmap::DashMap::new());
    if seed_parent {
        let metadata = serde_json::from_value(parent_metadata).expect("parent metadata fixture");
        shared_cache.insert(
            CanonicalKey::npm("range-parent"),
            Arc::new(parse_metadata_to_cache_info(&metadata)),
        );
    }
    if seed_shared {
        let metadata = serde_json::from_value(shared_metadata).expect("shared metadata fixture");
        shared_cache.insert(
            CanonicalKey::npm("shared-child"),
            Arc::new(parse_metadata_to_cache_info(&metadata)),
        );
    }

    let result = resolve_greedy_fused_with_cache_options(
        Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        ),
        HashMap::from([
            ("range-parent".to_string(), "*".to_string()),
            ("shared-child".to_string(), "1.0.0".to_string()),
        ]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        shared_cache,
        true,
        true,
    )
    .await
    .expect("direct and transitive overlap fixture should resolve");

    result
        .packages
        .iter()
        .find(|package| package.package.canonical_name() == "range-parent")
        .and_then(|package| {
            package
                .dependencies
                .iter()
                .find(|(name, _)| name == "shared-child")
        })
        .map(|(_, version)| version.clone())
        .expect("range parent should retain its shared-child edge")
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_overlapping_range_selection_is_independent_of_shared_cache_warmth() {
    let cold = resolve_direct_and_transitive_overlap_with_seeded_cache(false, false).await;
    let parent_warm = resolve_direct_and_transitive_overlap_with_seeded_cache(true, false).await;
    let shared_warm = resolve_direct_and_transitive_overlap_with_seeded_cache(false, true).await;
    let fully_warm = resolve_direct_and_transitive_overlap_with_seeded_cache(true, true).await;

    assert_eq!(cold, "1.0.0");
    assert_eq!(
        [parent_warm, shared_warm, fully_warm],
        [cold.clone(), cold.clone(), cold],
        "shared-cache warmth must not change the selected dependency graph"
    );
}

#[derive(Debug, PartialEq, Eq)]
struct CacheWarmOverlapResult {
    required_parent_child: String,
    optional_parent_child: String,
    shared_versions: Vec<(String, bool)>,
}

#[derive(Clone, Copy)]
enum CacheWarmFixtureSeed {
    Cold,
    /// Cold, with the required root answering late, so the optional
    /// parent's edge reaches the shared child before the required chain's.
    ColdOptionalFirst,
    RequiredChain,
    Complete,
}

async fn resolve_deep_required_and_shallow_optional_overlap(
    seed: CacheWarmFixtureSeed,
) -> CacheWarmOverlapResult {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    reject_selected_histories(&server).await;
    let required_parent = metadata_json("a-required-parent", &[("middle", "*")]);
    let optional_parent = metadata_json("b-optional-parent", &[("shared-child", "^1.1.1")]);
    let middle = metadata_json("middle", &[("shared-child", "~1.1.1")]);
    let shared_child = serde_json::json!({
        "name": "shared-child",
        "dist-tags": { "latest": "1.3.0" },
        "versions": {
            "1.1.1": {
                "name": "shared-child",
                "version": "1.1.1",
                "dist": {
                    "tarball": "https://example.invalid/shared-child-1.1.1.tgz",
                    "integrity": "sha512-shared-111"
                }
            },
            "1.3.0": {
                "name": "shared-child",
                "version": "1.3.0",
                "dist": {
                    "tarball": "https://example.invalid/shared-child-1.3.0.tgz",
                    "integrity": "sha512-shared-130"
                }
            }
        }
    });
    let required_chain_seeded = matches!(
        seed,
        CacheWarmFixtureSeed::RequiredChain | CacheWarmFixtureSeed::Complete
    );
    let fully_seeded = matches!(seed, CacheWarmFixtureSeed::Complete);
    for (name, metadata, seeded) in [
        (
            "a-required-parent",
            required_parent.clone(),
            required_chain_seeded,
        ),
        ("b-optional-parent", optional_parent.clone(), fully_seeded),
        ("middle", middle.clone(), required_chain_seeded),
        ("shared-child", shared_child.clone(), fully_seeded),
    ] {
        // A fetch for a range keeps the versions in it. The required chain's
        // ~1.1.1 keeps 1.1.1 alone, so the optional parent's ^1.1.1 fetches
        // again; ^1.1.1 first keeps both. Until the shared child is cached,
        // whichever edge reaches it first decides, and that's the scheduler's
        // to say.
        let requests: wiremock::Times = if name == "shared-child" && !fully_seeded {
            (1..=2).into()
        } else {
            u64::from(!seeded).into()
        };
        let mut response = ResponseTemplate::new(200).set_body_json(metadata);
        if name == "a-required-parent" && matches!(seed, CacheWarmFixtureSeed::ColdOptionalFirst) {
            response = response.set_delay(std::time::Duration::from_millis(300));
        }
        Mock::given(method("GET"))
            .and(path(format!("/{name}")))
            .respond_with(response)
            .expect(requests)
            .mount(&server)
            .await;
    }

    let shared_cache: SharedCache = Arc::new(dashmap::DashMap::new());
    if required_chain_seeded {
        for (name, metadata) in [("a-required-parent", required_parent), ("middle", middle)] {
            let metadata = serde_json::from_value(metadata).expect("seeded metadata fixture");
            shared_cache.insert(
                CanonicalKey::npm(name),
                Arc::new(parse_metadata_to_cache_info(&metadata)),
            );
        }
    }
    if fully_seeded {
        for (name, metadata) in [
            ("b-optional-parent", optional_parent),
            ("shared-child", shared_child),
        ] {
            let metadata = serde_json::from_value(metadata).expect("seeded metadata fixture");
            shared_cache.insert(
                CanonicalKey::npm(name),
                Arc::new(parse_metadata_to_cache_info(&metadata)),
            );
        }
    }

    let roots = crate::resolve::RootDependencies::with_optional_names(
        HashMap::from([
            ("a-required-parent".to_string(), "*".to_string()),
            ("b-optional-parent".to_string(), "*".to_string()),
        ]),
        HashSet::from(["b-optional-parent".to_string()]),
    );
    let result = resolve_greedy_fused_with_cache_options_and_policy_roots(
        Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        ),
        roots,
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        shared_cache,
        true,
        true,
        ResolverPolicy::default(),
    )
    .await
    .expect("deep required and shallow optional overlap should resolve");

    let dependency_version = |parent: &str, child: &str| {
        result
            .packages
            .iter()
            .find(|package| package.package.canonical_name() == parent)
            .and_then(|package| package.dependencies.iter().find(|(name, _)| name == child))
            .map_or_else(
                || panic!("{parent} should retain its {child} edge"),
                |(_, version)| version.clone(),
            )
    };
    let mut shared_versions: Vec<_> = result
        .packages
        .iter()
        .filter(|package| package.package.canonical_name() == "shared-child")
        .map(|package| (package.version.to_string(), package.optional))
        .collect();
    shared_versions.sort_unstable();

    CacheWarmOverlapResult {
        required_parent_child: dependency_version("middle", "shared-child"),
        optional_parent_child: dependency_version("b-optional-parent", "shared-child"),
        shared_versions,
    }
}

/// The deep overlap resolved cold, cold with the optional edge first, with
/// the required chain seeded, and fully seeded.
async fn resolve_deep_overlap_every_way() -> [CacheWarmOverlapResult; 4] {
    [
        resolve_deep_required_and_shallow_optional_overlap(CacheWarmFixtureSeed::Cold).await,
        resolve_deep_required_and_shallow_optional_overlap(CacheWarmFixtureSeed::ColdOptionalFirst)
            .await,
        resolve_deep_required_and_shallow_optional_overlap(CacheWarmFixtureSeed::RequiredChain)
            .await,
        resolve_deep_required_and_shallow_optional_overlap(CacheWarmFixtureSeed::Complete).await,
    ]
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_deep_overlap_selection_is_independent_of_shared_cache_warmth() {
    let [cold, others @ ..] = resolve_deep_overlap_every_way().await;
    let selection = |run: &CacheWarmOverlapResult| {
        (
            run.required_parent_child.clone(),
            run.optional_parent_child.clone(),
        )
    };

    assert_eq!(
        others.each_ref().map(selection),
        [selection(&cold), selection(&cold), selection(&cold)],
        "neither shared-cache warmth nor which edge reaches the shared child first may change overlapping transitive selections"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_required_reachability_is_independent_of_shared_cache_warmth() {
    let [cold, others @ ..] = resolve_deep_overlap_every_way().await;

    assert_eq!(
        others.map(|run| run.shared_versions),
        [
            cold.shared_versions.clone(),
            cold.shared_versions.clone(),
            cold.shared_versions,
        ],
        "neither shared-cache warmth nor which edge reaches the shared child first may change required versus optional reachability"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_strict_release_age_selection_is_independent_of_persistent_cache_warmth() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let mut parent_abbreviated = metadata_json("range-parent", &[("shared-child", "*")]);
    let parent_object = parent_abbreviated
        .as_object_mut()
        .expect("parent metadata object");
    parent_object.remove("time");
    parent_object.insert(
        "modified".to_string(),
        serde_json::Value::String("2026-07-31T12:00:00.000Z".to_string()),
    );
    let shared_abbreviated = serde_json::json!({
        "name": "shared-child",
        "modified": "2026-07-31T12:00:00.000Z",
        "dist-tags": { "latest": "1.1.0" },
        "versions": {
            "1.0.0": {
                "name": "shared-child",
                "version": "1.0.0",
                "dist": {
                    "tarball": "https://example.invalid/shared-child-1.0.0.tgz",
                    "integrity": "sha512-shared-100"
                }
            },
            "1.1.0": {
                "name": "shared-child",
                "version": "1.1.0",
                "dist": {
                    "tarball": "https://example.invalid/shared-child-1.1.0.tgz",
                    "integrity": "sha512-shared-110"
                }
            }
        }
    });
    for (name, abbreviated, release_times) in [
        (
            "range-parent",
            parent_abbreviated,
            serde_json::json!({
                "name": "range-parent",
                "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
            }),
        ),
        (
            "shared-child",
            shared_abbreviated,
            serde_json::json!({
                "name": "shared-child",
                "time": {
                    "1.0.0": "2025-01-01T00:00:00.000Z",
                    "1.1.0": "2025-02-01T00:00:00.000Z"
                }
            }),
        ),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/{name}")))
            .and(header("Accept", "application/vnd.npm.install-v1+json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(abbreviated))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/{name}")))
            .and(header("Accept", "application/json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(release_times))
            .expect(1)
            .mount(&server)
            .await;
    }

    let cache_dir = tempfile::tempdir().expect("metadata cache temp dir");
    let client = Arc::new(
        RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(Some(cache_dir.path().to_path_buf())),
    );
    let route_table = RouteTable::from_mode_only(RouteMode::Direct);
    let policy = ResolverPolicy::with_cutoff_unix(86_400, 1_775_001_600, Default::default());
    let resolve = |dependencies| {
        resolve_greedy_fused_with_cache_options_and_policy(
            Arc::clone(&client),
            dependencies,
            OverrideSet::empty(),
            route_table.clone(),
            8,
            None,
            Arc::new(dashmap::DashMap::new()),
            true,
            true,
            policy.clone(),
        )
    };

    resolve(HashMap::from([(
        "shared-child".to_string(),
        "*".to_string(),
    )]))
    .await
    .expect("member pre-resolution should warm shared metadata");
    client.flush_pending_cache_writes().await;

    let partially_warm = resolve(HashMap::from([
        ("range-parent".to_string(), "*".to_string()),
        ("shared-child".to_string(), "1.0.0".to_string()),
    ]))
    .await
    .expect("partially warm root should resolve");
    client.flush_pending_cache_writes().await;
    let fully_warm = resolve(HashMap::from([
        ("range-parent".to_string(), "*".to_string()),
        ("shared-child".to_string(), "1.0.0".to_string()),
    ]))
    .await
    .expect("fully warm root should resolve");

    let selected_child = |result: &ResolveResult| {
        result
            .packages
            .iter()
            .find(|package| package.package.canonical_name() == "range-parent")
            .and_then(|package| {
                package
                    .dependencies
                    .iter()
                    .find(|(name, _)| name == "shared-child")
            })
            .map(|(_, version)| version.clone())
            .expect("range parent should retain its shared-child edge")
    };
    let partially_warm_child = selected_child(&partially_warm);
    let fully_warm_child = selected_child(&fully_warm);
    assert_eq!(partially_warm_child, "1.0.0");
    assert_eq!(
        partially_warm_child, fully_warm_child,
        "persistent metadata cache warmth must not change strict-policy selection"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_auto_installs_peer_when_sparse_cache_omits_empty_dependency_entry() {
    let shared_cache: SharedCache = Arc::new(dashmap::DashMap::new());

    let peer_host = mk_info_with_peers(&["1.0.0"], &[], &[("ghost-peer", "^1.0.0")], &[]);
    shared_cache.insert(CanonicalKey::npm("peer-host"), Arc::new(peer_host));
    shared_cache.insert(
        CanonicalKey::npm("ghost-peer"),
        Arc::new(mk_info(&["1.0.0"], &[])),
    );

    let mut deps = HashMap::new();
    deps.insert("peer-host".to_string(), "^1.0.0".to_string());

    let client = Arc::new(lpm_registry::RegistryClient::new().with_base_url("http://127.0.0.1:9"));
    let result = resolve_greedy_fused_with_cache(
        client,
        deps,
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        shared_cache,
        true,
    )
    .await
    .expect("cache-only peer auto-install resolve should succeed");

    let names: HashSet<String> = result
        .packages
        .iter()
        .map(|pkg| pkg.package.canonical_name())
        .collect();
    assert!(names.contains("peer-host"));
    assert!(names.contains("ghost-peer"));
    assert_eq!(result.ambient_peer_installs, vec!["ghost-peer"]);
}

/// Single optional dep with a client that fails every fetch.
/// `propagate_fetch_error` must drop the edge silently (Optional
/// → skip), the parked map must drain to empty, and the loop must
/// terminate with a successful empty result.
#[tokio::test(flavor = "current_thread")]
async fn fusion_terminates_on_optional_fetch_failure() {
    let client = Arc::new(lpm_registry::RegistryClient::new().with_base_url("http://127.0.0.1:9"));
    // Synthesize state with a single optional-marked edge, then
    // run resolve_greedy_fused via the public dependencies map.
    // We can't directly mark a root dep as optional through the
    // public API, but the propagate_fetch_error logic is
    // exercised identically when handle_no_version returns Ok
    // for an optional. So instead we drive via the propagate
    // helper directly + assert it returns Ok.
    let edge = Edge {
        parent: 0,
        local_name: "x".to_string(),
        canonical: CanonicalKey::npm("x"),
        range: NpmRange::parse("^1.0.0").unwrap(),
        behavior: DepBehavior {
            peer: false,
            optional: true,
            from_local_override: false,
        },
    };
    let err = ResolveError::DependencyFetch {
        package: "x".to_string(),
        version: "*".to_string(),
        detail: "connection refused".to_string(),
    };
    let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
    assert!(propagate_fetch_error(&edge, &err, &mut state).is_ok());

    // And the full-loop variant: zero deps means zero parked
    // edges means termination is unconditional. Reusing the
    // empty-deps test infrastructure to assert the loop exits
    // even when the fetch primitive is broken.
    let result = resolve_greedy_fused(
        client,
        HashMap::new(),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Proxy),
        8,
        None,
        true, // tests default to auto-install on
    )
    .await;
    assert!(result.is_ok());
}

/// Root-level `@lpm.dev/*` deps are pre-batched in one round trip
/// before the main fetch loop. This test asserts:
///   1. The pre-batch HTTP call hits exactly once for any number
///      of root lpm.dev names (not once per name).
///   2. Pre-batched results land in `shared_cache` so the main
///      loop's cache-hit fast path picks them up — no per-package
///      `fetch_metadata_raw` RPCs fire.
///   3. `dispatcher_rpc_count` reflects the batch as a single RPC.
#[tokio::test(flavor = "current_thread")]
async fn fusion_pre_batches_lpm_dev_root_deps() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    // Two root-level lpm.dev packages. The pre-batch must hit
    // POST /api/registry/batch-metadata exactly once and bundle
    // both names; subsequent main-loop `fetch_metadata_raw` calls
    // for these MUST NOT fire (cache pre-populated).
    let lpm_a_meta = metadata_json("@lpm.dev/owner.foo", &[]);
    let lpm_b_meta = metadata_json("@lpm.dev/owner.bar", &[]);
    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("content-type", "application/json")
                .set_body_json(serde_json::json!({
                    "packages": {
                        "@lpm.dev/owner.foo": lpm_a_meta,
                        "@lpm.dev/owner.bar": lpm_b_meta,
                    }
                })),
        )
        // `expect(1)` is the load-bearing assertion — if pre-batch
        // were skipped and the main loop fell back to per-package
        // dispatch, this mock would either receive >1 hits (one
        // per package) or zero (the per-package endpoint is
        // GET /api/registry/<name>, not POST) and the test would
        // fail. Either failure mode catches a regression.
        .expect(1)
        .mount(&server)
        .await;
    // Per-package GET endpoints are NOT mounted. If the pre-batch
    // succeeded, the main loop hits the cache and never calls
    // GET. If pre-batch fails or is skipped, the main loop tries
    // GET /api/registry/@lpm.dev/owner.foo and wiremock returns
    // 404 — we assert the resolver succeeds, so 404s here would
    // surface as a hard-fail.

    let client = Arc::new(
        RegistryClient::new()
            .with_base_url(server.uri())
            .with_cache_dir(None),
    );

    let mut deps = HashMap::new();
    deps.insert("@lpm.dev/owner.foo".into(), "^1.0.0".into());
    deps.insert("@lpm.dev/owner.bar".into(), "^1.0.0".into());

    let result = resolve_greedy_fused(
        client,
        deps,
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Proxy),
        8,
        None,
        true, // tests default to auto-install on
    )
    .await
    .expect("pre-batched lpm.dev resolve should succeed");

    // Both lpm.dev packages resolved.
    assert_eq!(result.packages.len(), 2);
    let names: std::collections::HashSet<_> = result
        .packages
        .iter()
        .map(|p| p.package.canonical_name())
        .collect();
    assert!(names.contains("@lpm.dev/owner.foo"));
    assert!(names.contains("@lpm.dev/owner.bar"));

    // Exactly 1 dispatcher RPC counted — the batch. No per-package
    // RPCs fired (those would each tick the counter).
    assert_eq!(
        result.stage_timing.dispatcher_rpc_count, 1,
        "batch counts as 1 RPC; per-package dispatch would tick once per name (would be 2)"
    );
}

/// Root-level npm deps routed through the LPM Worker should use the
/// same deep batch endpoint as lpm.dev packages. One metadata RPC can
/// hydrate all routed root manifests, while direct mode and npmrc custom
/// registries stay off the Worker.
#[tokio::test(flavor = "current_thread")]
async fn fusion_pre_batches_worker_routed_npm_root_deps() {
    use wiremock::matchers::{body_string_contains, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let npm_a_meta = metadata_json("proxy-root-a", &[]);
    let npm_b_meta = metadata_json("proxy-root-b", &[]);

    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .and(body_string_contains("\"proxy-root-a\""))
        .and(body_string_contains("\"proxy-root-b\""))
        .and(body_string_contains("\"deep\":true"))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("content-type", "application/json")
                .set_body_json(serde_json::json!({
                    "packages": {
                        "proxy-root-a": npm_a_meta,
                        "proxy-root-b": npm_b_meta,
                    }
                })),
        )
        .expect(1)
        .mount(&server)
        .await;

    let client = Arc::new(
        RegistryClient::new()
            .with_base_url(server.uri())
            .with_cache_dir(None),
    );

    let mut deps = HashMap::new();
    deps.insert("proxy-root-a".into(), "^1.0.0".into());
    deps.insert("proxy-root-b".into(), "^1.0.0".into());

    let result = resolve_greedy_fused(
        client,
        deps,
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Proxy),
        8,
        None,
        true,
    )
    .await
    .expect("Worker-routed npm roots should resolve from one metadata batch");

    let names: std::collections::HashSet<_> = result
        .packages
        .iter()
        .map(|p| p.package.canonical_name())
        .collect();
    assert!(names.contains("proxy-root-a"));
    assert!(names.contains("proxy-root-b"));
    assert_eq!(
        result.stage_timing.dispatcher_rpc_count, 1,
        "Worker-routed npm root metadata should batch into one dispatcher RPC"
    );
    assert_eq!(
        result.stage_timing.dispatcher_pending_high_water, 2,
        "both Worker-routed root metadata requests should count as pending"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_streaming_worker_batch_emits_selected_root_before_tail_metadata_finishes() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::{Duration, sleep, timeout};

    let _env = ScopedEnvVars::set(&[
        ("LPM_WORKER_RANGE_AWARE_BATCH", "1"),
        ("LPM_WORKER_STREAMING_BATCH", "1"),
    ]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = vec![0u8; 8192];
        let _ = stream.read(&mut request).await.unwrap();

        let root_line = serde_json::json!({
            "name": "proxy-stream-root",
            "metadata": metadata_json("proxy-stream-root", &[("proxy-stream-tail", "^1.0.0")]),
        })
        .to_string()
            + "\n";
        let tail_line = serde_json::json!({
            "name": "proxy-stream-tail",
            "metadata": metadata_json("proxy-stream-tail", &[]),
        })
        .to_string()
            + "\n";

        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let root_header = format!("{:X}\r\n", root_line.len());
        stream.write_all(root_header.as_bytes()).await.unwrap();
        stream.write_all(root_line.as_bytes()).await.unwrap();
        stream.write_all(b"\r\n").await.unwrap();
        stream.flush().await.unwrap();

        sleep(Duration::from_millis(900)).await;

        let tail_header = format!("{:X}\r\n", tail_line.len());
        stream.write_all(tail_header.as_bytes()).await.unwrap();
        stream.write_all(tail_line.as_bytes()).await.unwrap();
        stream.write_all(b"\r\n0\r\n\r\n").await.unwrap();
        stream.flush().await.unwrap();
    });

    let client = Arc::new(
        RegistryClient::new()
            .with_base_url(format!("http://{address}"))
            .with_cache_dir(None),
    );
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    let mut deps = HashMap::new();
    deps.insert("proxy-stream-root".into(), "^1.0.0".into());
    let resolver = resolve_greedy_fused_with_cache_options_policy_and_selected_events(
        client,
        deps,
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Proxy),
        8,
        None,
        Arc::new(dashmap::DashMap::new()),
        true,
        true,
        ResolverPolicy::default(),
        Some(tx),
    );
    tokio::pin!(resolver);

    let event = timeout(Duration::from_millis(500), async {
        tokio::select! {
            event = rx.recv() => {
                event.expect("selected-package channel should remain open")
            }
            _ = &mut resolver => {
                panic!("resolver finished before root selected-package event");
            }
        }
    })
    .await
    .expect("root selection should arrive before delayed tail metadata");
    assert_eq!(event.name, "proxy-stream-root");
    assert_eq!(event.version, "1.0.0");

    let result = resolver.await.expect("streaming resolve should succeed");
    let names: std::collections::HashSet<_> = result
        .packages
        .iter()
        .map(|p| p.package.canonical_name())
        .collect();
    assert!(names.contains("proxy-stream-root"));
    assert!(names.contains("proxy-stream-tail"));
    assert_eq!(result.stage_timing.dispatcher_rpc_count, 1);

    server.await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_streaming_worker_batch_waits_when_partial_cache_misses_edge_range() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::{Duration, sleep};

    let _env = ScopedEnvVars::set(&[
        ("LPM_WORKER_RANGE_AWARE_BATCH", "1"),
        ("LPM_WORKER_STREAMING_BATCH", "1"),
    ]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = vec![0u8; 8192];
        let _ = stream.read(&mut request).await.unwrap();

        let lines = [
            serde_json::json!({
                "name": "proxy-partial-root",
                "metadata": metadata_json("proxy-partial-root", &[
                    ("aaa-first", "^1.0.0"),
                    ("zzz-second", "^1.0.0"),
                ]),
            })
            .to_string()
                + "\n",
            serde_json::json!({
                "name": "aaa-first",
                "metadata": metadata_json("aaa-first", &[("chalk", "^5.0.0")]),
            })
            .to_string()
                + "\n",
            serde_json::json!({
                "name": "chalk",
                "metadata": metadata_json_version("chalk", "5.6.2", &[]),
            })
            .to_string()
                + "\n",
            serde_json::json!({
                "name": "zzz-second",
                "metadata": metadata_json("zzz-second", &[("chalk", "^4.0.0")]),
            })
            .to_string()
                + "\n",
            serde_json::json!({
                "name": "chalk",
                "metadata": metadata_json_version("chalk", "4.1.2", &[]),
            })
            .to_string()
                + "\n",
        ];

        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        for (index, line) in lines.iter().enumerate() {
            if index == lines.len() - 1 {
                sleep(Duration::from_millis(100)).await;
            }
            let header = format!("{:X}\r\n", line.len());
            stream.write_all(header.as_bytes()).await.unwrap();
            stream.write_all(line.as_bytes()).await.unwrap();
            stream.write_all(b"\r\n").await.unwrap();
            stream.flush().await.unwrap();
        }
        stream.write_all(b"0\r\n\r\n").await.unwrap();
        stream.flush().await.unwrap();
    });

    let client = Arc::new(
        RegistryClient::new()
            .with_base_url(format!("http://{address}"))
            .with_cache_dir(None),
    );
    let mut deps = HashMap::new();
    deps.insert("proxy-partial-root".into(), "^1.0.0".into());

    let result = resolve_greedy_fused_with_cache_options_policy_and_selected_events(
        client,
        deps,
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Proxy),
        8,
        None,
        Arc::new(dashmap::DashMap::new()),
        true,
        true,
        ResolverPolicy::default(),
        None,
    )
    .await
    .expect("partial streamed metadata should wait for a satisfying later entry");

    let chalk_versions: std::collections::HashSet<_> = result
        .packages
        .iter()
        .filter(|package| package.package.canonical_name() == "chalk")
        .map(|package| package.version.to_string())
        .collect();
    assert!(chalk_versions.contains("5.6.2"));
    assert!(chalk_versions.contains("4.1.2"));
    for version in ["5.6.2", "4.1.2"] {
        let package = result
            .packages
            .iter()
            .find(|package| {
                package.package.canonical_name() == "chalk"
                    && package.version.to_string() == version
            })
            .expect("chalk version should be resolved");
        assert!(
            package.tarball_url.is_some(),
            "chalk@{version} should keep tarball URL after merging partial metadata"
        );
        assert!(
            package.integrity.is_some(),
            "chalk@{version} should keep integrity after merging partial metadata"
        );
    }
    assert_eq!(result.stage_timing.dispatcher_rpc_count, 1);

    server.await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_streaming_worker_batch_refetches_full_metadata_for_late_peer_range() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let _env = ScopedEnvVars::set(&[
        ("LPM_WORKER_RANGE_AWARE_BATCH", "1"),
        ("LPM_WORKER_STREAMING_BATCH", "1"),
    ]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let mut root_meta = metadata_json(
        "proxy-peer-root",
        &[("shared-peer-v5", "npm:shared-peer@^5.0.0")],
    );
    root_meta["versions"]["1.0.0"]["peerDependencies"] =
        serde_json::json!({ "shared-peer": "^4.0.0" });
    let streamed_shared = metadata_json_version("shared-peer", "5.0.0", &[]);
    let mut full_shared = metadata_json_version("shared-peer", "5.0.0", &[]);
    let shared_v4 = metadata_json_version("shared-peer", "4.0.0", &[]);
    full_shared["versions"]["4.0.0"] = shared_v4["versions"]["4.0.0"].clone();
    full_shared["time"]["4.0.0"] = shared_v4["time"]["4.0.0"].clone();
    let body = [
        serde_json::json!({
            "name": "proxy-peer-root",
            "metadata": root_meta,
        })
        .to_string(),
        serde_json::json!({
            "name": "shared-peer",
            "metadata": streamed_shared,
        })
        .to_string(),
    ]
    .join("\n")
        + "\n";
    let full_shared_body = full_shared.to_string();
    let server = tokio::spawn(async move {
        for request_index in 0..2 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = vec![0u8; 8192];
            let read = stream.read(&mut request).await.unwrap();
            let request = String::from_utf8_lossy(&request[..read]);
            if request_index == 0 {
                assert!(request.starts_with("POST /api/registry/batch-metadata "));
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                    )
                    .await
                    .unwrap();
                let header = format!("{:X}\r\n", body.len());
                stream.write_all(header.as_bytes()).await.unwrap();
                stream.write_all(body.as_bytes()).await.unwrap();
                stream.write_all(b"\r\n0\r\n\r\n").await.unwrap();
                stream.flush().await.unwrap();
            } else {
                assert!(request.starts_with("GET /api/registry/shared-peer "));
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    full_shared_body.len(),
                    full_shared_body
                );
                stream.write_all(response.as_bytes()).await.unwrap();
                stream.flush().await.unwrap();
            }
        }
    });

    let client = Arc::new(
        RegistryClient::new()
            .with_base_url(format!("http://{address}"))
            .with_cache_dir(None),
    );
    let mut deps = HashMap::new();
    deps.insert("proxy-peer-root".into(), "^1.0.0".into());

    let result = resolve_greedy_fused_with_cache_options_policy_and_selected_events(
        client,
        deps,
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Proxy),
        8,
        None,
        Arc::new(dashmap::DashMap::new()),
        true,
        true,
        ResolverPolicy::default(),
        None,
    )
    .await
    .expect(
        "late peer range should refetch full metadata instead of trusting a pruned cache entry",
    );

    let shared_versions: std::collections::HashSet<_> = result
        .packages
        .iter()
        .filter(|package| package.package.canonical_name() == "shared-peer")
        .map(|package| package.version.to_string())
        .collect();
    assert!(shared_versions.contains("5.0.0"));
    assert!(shared_versions.contains("4.0.0"));
    assert_eq!(result.stage_timing.dispatcher_rpc_count, 2);

    server.await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_streaming_worker_batch_streams_follow_up_tail_batch() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::{Duration, sleep, timeout};

    let _env = ScopedEnvVars::set(&[
        ("LPM_WORKER_RANGE_AWARE_BATCH", "1"),
        ("LPM_WORKER_STREAMING_BATCH", "1"),
    ]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        for request_index in 0..2 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = vec![0u8; 8192];
            let _ = stream.read(&mut request).await.unwrap();

            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();

            if request_index == 0 {
                let root_line = serde_json::json!({
                    "name": "proxy-tail-stream-root",
                    "metadata": metadata_json("proxy-tail-stream-root", &[
                        ("proxy-tail-stream-a", "^1.0.0"),
                        ("proxy-tail-stream-b", "^1.0.0"),
                    ]),
                })
                .to_string()
                    + "\n";
                let header = format!("{:X}\r\n", root_line.len());
                stream.write_all(header.as_bytes()).await.unwrap();
                stream.write_all(root_line.as_bytes()).await.unwrap();
                stream.write_all(b"\r\n0\r\n\r\n").await.unwrap();
                stream.flush().await.unwrap();
                continue;
            }

            let tail_a = serde_json::json!({
                "name": "proxy-tail-stream-a",
                "metadata": metadata_json("proxy-tail-stream-a", &[]),
            })
            .to_string()
                + "\n";
            let tail_b = serde_json::json!({
                "name": "proxy-tail-stream-b",
                "metadata": metadata_json("proxy-tail-stream-b", &[]),
            })
            .to_string()
                + "\n";

            let tail_a_header = format!("{:X}\r\n", tail_a.len());
            stream.write_all(tail_a_header.as_bytes()).await.unwrap();
            stream.write_all(tail_a.as_bytes()).await.unwrap();
            stream.write_all(b"\r\n").await.unwrap();
            stream.flush().await.unwrap();

            sleep(Duration::from_millis(900)).await;

            let tail_b_header = format!("{:X}\r\n", tail_b.len());
            stream.write_all(tail_b_header.as_bytes()).await.unwrap();
            stream.write_all(tail_b.as_bytes()).await.unwrap();
            stream.write_all(b"\r\n0\r\n\r\n").await.unwrap();
            stream.flush().await.unwrap();
        }
    });

    let client = Arc::new(
        RegistryClient::new()
            .with_base_url(format!("http://{address}"))
            .with_cache_dir(None),
    );
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    let mut deps = HashMap::new();
    deps.insert("proxy-tail-stream-root".into(), "^1.0.0".into());
    let resolver = resolve_greedy_fused_with_cache_options_policy_and_selected_events(
        client,
        deps,
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Proxy),
        8,
        None,
        Arc::new(dashmap::DashMap::new()),
        true,
        true,
        ResolverPolicy::default(),
        Some(tx),
    );
    tokio::pin!(resolver);

    let tail_event = timeout(Duration::from_millis(700), async {
        loop {
            tokio::select! {
                event = rx.recv() => {
                    let event = event.expect("selected-package channel should remain open");
                    if event.name == "proxy-tail-stream-a" {
                        break event;
                    }
                }
                _ = &mut resolver => {
                    panic!("resolver finished before streamed tail selected-package event");
                }
            }
        }
    })
    .await
    .expect("tail selection should arrive before delayed second tail metadata");
    assert_eq!(tail_event.version, "1.0.0");

    let result = resolver
        .await
        .expect("follow-up tail stream resolve should succeed");
    let names: std::collections::HashSet<_> = result
        .packages
        .iter()
        .map(|package| package.package.canonical_name())
        .collect();
    assert!(names.contains("proxy-tail-stream-root"));
    assert!(names.contains("proxy-tail-stream-a"));
    assert!(names.contains("proxy-tail-stream-b"));
    assert_eq!(result.stage_timing.dispatcher_rpc_count, 2);
    assert_eq!(
        result.stage_timing.dispatcher_pending_high_water, 2,
        "both requests in the streaming Worker tail batch should count as pending"
    );

    server.await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_batches_worker_routed_tail_misses_after_root_batch() {
    use wiremock::matchers::{body_string_contains, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let proxy_server = MockServer::start().await;
    let npm_server = MockServer::start().await;
    let root_meta = metadata_json(
        "proxy-root-with-tail",
        &[("proxy-tail-a", "^1.0.0"), ("proxy-tail-b", "^1.0.0")],
    );
    let tail_a_meta = metadata_json("proxy-tail-a", &[]);
    let tail_b_meta = metadata_json("proxy-tail-b", &[]);

    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .and(body_string_contains("\"proxy-root-with-tail\""))
        .and(body_string_contains("\"deep\":true"))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("content-type", "application/json")
                .set_body_json(serde_json::json!({
                    "packages": {
                        "proxy-root-with-tail": root_meta,
                    }
                })),
        )
        .expect(1)
        .mount(&proxy_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .and(body_string_contains("\"proxy-tail-a\""))
        .and(body_string_contains("\"proxy-tail-b\""))
        .and(body_string_contains("\"deep\":true"))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("content-type", "application/json")
                .set_body_json(serde_json::json!({
                    "packages": {
                        "proxy-tail-a": tail_a_meta,
                        "proxy-tail-b": tail_b_meta,
                    }
                })),
        )
        .expect(1)
        .mount(&proxy_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/registry/proxy-tail-a"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&proxy_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/registry/proxy-tail-b"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&proxy_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/proxy-tail-a"))
        .and(header("accept", "application/vnd.npm.install-v1+json"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&npm_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/proxy-tail-b"))
        .and(header("accept", "application/vnd.npm.install-v1+json"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&npm_server)
        .await;

    let client = Arc::new(
        RegistryClient::new()
            .with_base_url(proxy_server.uri())
            .with_npm_registry_url(npm_server.uri())
            .with_cache_dir(None),
    );

    let mut deps = HashMap::new();
    deps.insert("proxy-root-with-tail".into(), "^1.0.0".into());

    let result = resolve_greedy_fused(
        client,
        deps,
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Proxy),
        8,
        None,
        true,
    )
    .await
    .expect("Worker-routed tail misses should resolve from one follow-up batch");

    let names: std::collections::HashSet<_> = result
        .packages
        .iter()
        .map(|p| p.package.canonical_name())
        .collect();
    assert!(names.contains("proxy-root-with-tail"));
    assert!(names.contains("proxy-tail-a"));
    assert!(names.contains("proxy-tail-b"));
    assert_eq!(
        result.stage_timing.dispatcher_rpc_count, 2,
        "root batch plus one tail batch should replace two per-package tail fetches"
    );
    assert_eq!(
        result.stage_timing.dispatcher_pending_high_water, 2,
        "both requests in the synchronous Worker tail batch should count as pending"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_batches_worker_routed_tree_policy_prefetch_misses() {
    use wiremock::matchers::{body_string_contains, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let proxy_server = MockServer::start().await;
    let npm_server = MockServer::start().await;
    let root_meta = metadata_json("proxy-policy-root", &[("proxy-policy-parent", "^1.0.0")]);
    let parent_meta = metadata_json(
        "proxy-policy-parent",
        &[
            ("proxy-policy-tail-a", "^1.0.0"),
            ("proxy-policy-tail-b", "^1.0.0"),
        ],
    );
    let tail_a_meta = metadata_json("proxy-policy-tail-a", &[]);
    let tail_b_meta = metadata_json("proxy-policy-tail-b", &[]);

    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .and(body_string_contains("\"proxy-policy-root\""))
        .and(body_string_contains("\"deep\":true"))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("content-type", "application/json")
                .set_body_json(serde_json::json!({
                    "packages": {
                        "proxy-policy-root": root_meta,
                        "proxy-policy-parent": parent_meta,
                    }
                })),
        )
        .expect(1)
        .mount(&proxy_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .and(body_string_contains("\"proxy-policy-tail-a\""))
        .and(body_string_contains("\"proxy-policy-tail-b\""))
        .and(body_string_contains("\"deep\":true"))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("content-type", "application/json")
                .set_body_json(serde_json::json!({
                    "packages": {
                        "proxy-policy-tail-a": tail_a_meta,
                        "proxy-policy-tail-b": tail_b_meta,
                    }
                })),
        )
        .expect(1)
        .mount(&proxy_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/registry/proxy-policy-tail-a"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&proxy_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/registry/proxy-policy-tail-b"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&proxy_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/proxy-policy-tail-a"))
        .and(header("accept", "application/vnd.npm.install-v1+json"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&npm_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/proxy-policy-tail-b"))
        .and(header("accept", "application/vnd.npm.install-v1+json"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&npm_server)
        .await;

    let client = Arc::new(
        RegistryClient::new()
            .with_base_url(proxy_server.uri())
            .with_npm_registry_url(npm_server.uri())
            .with_cache_dir(None),
    );

    let mut deps = HashMap::new();
    deps.insert("proxy-policy-root".into(), "^1.0.0".into());
    let shared_cache: SharedCache = Arc::new(dashmap::DashMap::new());
    let policy = ResolverPolicy::with_cutoff_unix(86_400, 1_735_776_000, Default::default());

    let result = resolve_greedy_fused_with_cache_options_and_policy(
        client,
        deps,
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Proxy),
        8,
        None,
        shared_cache,
        true,
        true,
        policy,
    )
    .await
    .expect("release-age tree prefetch should batch Worker-routed missing children");

    let names: std::collections::HashSet<_> = result
        .packages
        .iter()
        .map(|p| p.package.canonical_name())
        .collect();
    assert!(names.contains("proxy-policy-root"));
    assert!(names.contains("proxy-policy-parent"));
    assert!(names.contains("proxy-policy-tail-a"));
    assert!(names.contains("proxy-policy-tail-b"));
    assert_eq!(
        result.stage_timing.dispatcher_rpc_count, 2,
        "root batch plus one release-age tree prefetch batch should avoid per-package tail fetches"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_direct_mode_does_not_batch_npm_root_deps() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let lpm_server = MockServer::start().await;
    let npm_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "packages": {}
        })))
        .expect(0)
        .mount(&lpm_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/direct-root"))
        .and(header("accept", "application/vnd.npm.install-v1+json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(metadata_json("direct-root", &[])))
        .expect(1)
        .mount(&npm_server)
        .await;

    let client = Arc::new(
        RegistryClient::new()
            .with_base_url(lpm_server.uri())
            .with_npm_registry_url(npm_server.uri())
            .with_cache_dir(None),
    );

    let mut deps = HashMap::new();
    deps.insert("direct-root".into(), "^1.0.0".into());

    let result = resolve_greedy_fused(
        client,
        deps,
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        true,
    )
    .await
    .expect("direct npm roots should resolve from the npm registry");

    assert_eq!(result.packages.len(), 1);
    assert_eq!(result.packages[0].package.canonical_name(), "direct-root");
}

#[tokio::test(flavor = "current_thread")]
async fn trace_metadata_fetch_records_direct_npm_timing_attribution() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let _timing_guard = crate::metadata_fetch_detail_test_lock().lock().await;
    lpm_registry::timing::reset_metadata_detail();

    let npm_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/direct-trace"))
        .and(header("accept", "application/vnd.npm.install-v1+json"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(std::time::Duration::from_millis(5))
                .set_body_json(metadata_json("direct-trace", &[])),
        )
        .expect(1)
        .mount(&npm_server)
        .await;

    let client = RegistryClient::new()
        .with_npm_registry_url(npm_server.uri())
        .with_cache_dir(None);
    let route_table = RouteTable::from_mode_only(RouteMode::Direct);
    let canonical = CanonicalKey::npm("direct-trace");

    let fetched = fetch_metadata_for_resolver_with_trace_detail(
        &client,
        &route_table,
        &canonical,
        &ResolverPolicy::default(),
        false,
        true,
    )
    .await
    .expect("direct npm metadata fetch should succeed");

    assert_eq!(fetched.info.versions.len(), 1);
    let snapshot = lpm_registry::timing::snapshot_metadata_fetch_detail();
    assert_eq!(snapshot.calls, 1);
    assert_eq!(snapshot.route_npm_direct_count, 1);
    assert!(
        snapshot.attribution.raw_fetch_sum_ms > 0,
        "delayed direct fetch should populate raw fetch timing; got {snapshot:#?}"
    );
    let row = snapshot
        .top_slow_packages
        .by_total
        .first()
        .unwrap_or_else(|| {
            panic!("delayed direct fetch should rank a slow row; got {snapshot:#?}")
        });
    assert_eq!(row.package, "direct-trace");
    assert_eq!(row.route, "npm_direct");
    assert!(row.body_bytes > 0);
    assert_eq!(row.version_count, 1);

    lpm_registry::timing::reset_metadata_detail();
}

#[tokio::test(flavor = "current_thread")]
async fn trace_metadata_fetch_records_cached_release_time_policy_followup() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let _timing_guard = crate::metadata_fetch_detail_test_lock().lock().await;
    lpm_registry::timing::reset_metadata_detail();

    let npm_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/cached-policy-trace"))
        .and(header("accept", "application/json"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(std::time::Duration::from_millis(5))
                .set_body_json(metadata_json("cached-policy-trace", &[])),
        )
        .expect(1)
        .mount(&npm_server)
        .await;

    let client = RegistryClient::new()
        .with_npm_registry_url(npm_server.uri())
        .with_cache_dir(None);
    let route_table = RouteTable::from_mode_only(RouteMode::Direct);
    let canonical = CanonicalKey::npm("cached-policy-trace");
    let shared_cache: SharedCache = Arc::new(dashmap::DashMap::new());
    let mut cached_info = mk_info(&["1.0.0"], &[]);
    cached_info.modified = Some("2025-01-03T00:00:00.000Z".to_string());
    cached_info.modified_unix = parse_npm_time_unix("2025-01-03T00:00:00.000Z");
    let policy = ResolverPolicy::with_cutoff_unix(86_400, 1_735_776_000, TrustPolicyMode::Off);

    let hydrated = ensure_policy_metadata_for_cached_manifest(
        &canonical,
        Arc::new(cached_info),
        &client,
        &route_table,
        &shared_cache,
        &policy,
        true,
    )
    .await
    .expect("cached release-age policy follow-up should hydrate publish times");

    assert_eq!(
        hydrated.published_at("1.0.0"),
        Some("2025-01-01T00:00:00.000Z")
    );
    let snapshot = lpm_registry::timing::snapshot_metadata_fetch_detail();
    assert_eq!(snapshot.calls, 1);
    assert_eq!(snapshot.route_npm_direct_count, 1);
    assert!(
        snapshot.attribution.policy_release_time_sum_ms > 0,
        "delayed policy fetch should populate release-time attribution; got {snapshot:#?}"
    );
    let row = snapshot
        .top_slow_packages
        .by_policy_release_time
        .first()
        .unwrap_or_else(|| {
            panic!("delayed policy fetch should rank a release-time row; got {snapshot:#?}")
        });
    assert_eq!(row.package, "cached-policy-trace");
    assert_eq!(row.route, "npm_direct");
    assert_eq!(row.version_count, 1);

    lpm_registry::timing::reset_metadata_detail();
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_falls_back_to_direct_npm_when_worker_batch_denies_access() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let proxy_server = MockServer::start().await;
    let npm_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
            "error": "upstream_proxy_entitlement_required",
            "message": "upstream proxy access required"
        })))
        .expect(1)
        .mount(&proxy_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/registry/proxy-access-fallback"))
        .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
            "error": "upstream_proxy_entitlement_required",
            "message": "upstream proxy access required"
        })))
        .expect(1)
        .mount(&proxy_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/proxy-access-fallback"))
        .and(header("accept", "application/vnd.npm.install-v1+json"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(metadata_json("proxy-access-fallback", &[])),
        )
        .expect(1)
        .mount(&npm_server)
        .await;

    let client = Arc::new(
        RegistryClient::new()
            .with_base_url(proxy_server.uri())
            .with_npm_registry_url(npm_server.uri())
            .with_cache_dir(None),
    );

    let mut deps = HashMap::new();
    deps.insert("proxy-access-fallback".into(), "^1.0.0".into());

    let result = resolve_greedy_fused(
        client,
        deps,
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Proxy),
        8,
        None,
        true,
    )
    .await
    .expect("Worker access denial should fall back to direct npm metadata");

    assert_eq!(result.packages.len(), 1);
    assert_eq!(
        result.packages[0].package.canonical_name(),
        "proxy-access-fallback"
    );
    assert_eq!(
        result.stage_timing.dispatcher_rpc_count, 1,
        "failed proxy batch is not a resolved-data RPC; direct fallback fetch is"
    );
}

/// Pre-batch fallback: when the batch endpoint errors, the main
/// loop must still resolve via per-package `fetch_metadata_raw`.
/// This test pins the failure-mode contract: batch error →
/// graceful fall-through, no hang, no propagated error.
#[tokio::test(flavor = "current_thread")]
async fn fusion_falls_through_on_lpm_dev_batch_failure() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    // Batch endpoint returns 500 — pre-batch must log and
    // fall through.
    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    // Per-package GET endpoint serves the lpm.dev metadata as a
    // fallback. Path matches the GET /api/registry/<scoped> shape
    // `get_package_metadata` calls.
    let lpm_meta = metadata_json("@lpm.dev/owner.foo", &[]);
    Mock::given(method("GET"))
        .and(path("/api/registry/@lpm.dev/owner.foo"))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("content-type", "application/json")
                .set_body_json(lpm_meta),
        )
        .expect(1)
        .mount(&server)
        .await;

    let client = Arc::new(
        RegistryClient::new()
            .with_base_url(server.uri())
            .with_cache_dir(None),
    );

    let mut deps = HashMap::new();
    deps.insert("@lpm.dev/owner.foo".into(), "^1.0.0".into());

    let result = resolve_greedy_fused(
        client,
        deps,
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Proxy),
        8,
        None,
        true, // tests default to auto-install on
    )
    .await
    .expect(
        "batch failure must fall through to per-package dispatch — \
         resolve still succeeds",
    );

    assert_eq!(result.packages.len(), 1);
    // 1 dispatcher RPC — the per-package fallback. The failed
    // batch attempt does NOT increment dispatcher_rpc_count
    // (we only count successful batches; failures are
    // observability noise, not real RPCs that resolved data).
    assert_eq!(result.stage_timing.dispatcher_rpc_count, 1);
}

/// Required dep with a client that fails: the resolver must
/// propagate `ResolveError::DependencyFetch` (not hang waiting
/// for the fetch, not panic on a debug_assert). Drives the full
/// dispatcher loop so the parked-edge resume-on-error path is
/// exercised end-to-end.
#[tokio::test(flavor = "current_thread")]
async fn fusion_propagates_required_fetch_failure() {
    // Use a port that's filtered (TEST-NET-1, RFC 5737, .254 host
    // is reserved). reqwest will time out on connect after the
    // configured timeout — but since we point at 127.0.0.1:9
    // (discard, kernel rejects), it errors immediately instead.
    let client = Arc::new(lpm_registry::RegistryClient::new().with_base_url("http://127.0.0.1:9"));
    let mut deps = HashMap::new();
    deps.insert("nonexistent-pkg".to_string(), "^1.0.0".to_string());
    let result = resolve_greedy_fused(
        client,
        deps,
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct), // npm-direct route — discard port (9) errors immediately
        8,
        None,
        true, // tests default to auto-install on
    )
    .await;
    // Either the fetch errors or NoSolution; both are acceptable
    // termination outcomes that prove the dispatcher exits the
    // loop. The critical invariant is "no hang" — the test would
    // hit tokio's default test timeout if termination broke.
    match result {
        Err(
            ResolveError::Resolution(_)
            | ResolveError::DependencyFetch { .. }
            | ResolveError::NoSolution(_),
        ) => {}
        Err(other) => panic!("unexpected error variant: {other:?}"),
        Ok(_) => panic!("required dep with broken client must fail, not succeed"),
    }
}

async fn resolve_exact_root_with_override_and_partial_cache(seed_cache: bool) -> ResolveResult {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/override-root/2.0.0"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(version_document_json(
                "override-root",
                "2.0.0",
                &[],
            )),
        )
        .expect(0)
        .mount(&server)
        .await;
    let mut history = metadata_json_version("override-root", "2.0.0", &[]);
    history["versions"]["1.0.0"] = version_document_json("override-root", "1.0.0", &[]);
    Mock::given(method("GET"))
        .and(path("/override-root"))
        .respond_with(ResponseTemplate::new(200).set_body_json(history))
        .expect(1)
        .mount(&server)
        .await;
    let cache: SharedCache = Arc::default();
    if seed_cache {
        let mut partial = crate::provider::parse_owned_partial_metadata_to_cache_info(
            serde_json::from_value(metadata_json_version("override-root", "2.0.0", &[])).unwrap(),
        );
        partial.latest_version = None;
        cache.insert(CanonicalKey::npm("override-root"), Arc::new(partial));
    }
    resolve_greedy_fused_with_cache_options_and_policy(
        Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        ),
        HashMap::from([("override-root".into(), "2.0.0".into())]),
        override_set("override-root", "1.0.0"),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        cache,
        true,
        true,
        ResolverPolicy::default(),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn exact_metadata_requests_preserve_override_targets_outside_the_requested_version() {
    let result = resolve_exact_root_with_override_and_partial_cache(false).await;
    assert_eq!(result.packages[0].version.to_string(), "1.0.0");
    assert_eq!(result.applied_overrides.len(), 1);
}

#[tokio::test]
async fn partial_exact_cache_hydrates_history_before_selecting_an_override() {
    let result = resolve_exact_root_with_override_and_partial_cache(true).await;
    assert_eq!(result.packages[0].version.to_string(), "1.0.0");
    assert_eq!(result.applied_overrides.len(), 1);
}

#[tokio::test]
async fn exact_alias_metadata_hydrates_history_for_an_older_required_peer() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    reject_selected_histories(&server).await;
    let mut consumer = version_document_json("consumer", "1.0.0", &[]);
    consumer["peerDependencies"] = serde_json::json!({"shared": "^1"});
    for (endpoint, document) in [
        ("/consumer/1.0.0", consumer),
        (
            "/shared/2.0.0",
            version_document_json("shared", "2.0.0", &[]),
        ),
    ] {
        Mock::given(method("GET"))
            .and(path(endpoint))
            .respond_with(ResponseTemplate::new(200).set_body_json(document))
            .expect(1)
            .mount(&server)
            .await;
    }
    let mut history = metadata_json_version("shared", "2.0.0", &[]);
    history["versions"]["1.0.0"] = version_document_json("shared", "1.0.0", &[]);
    Mock::given(method("GET"))
        .and(path("/shared"))
        .respond_with(ResponseTemplate::new(200).set_body_json(history))
        .expect(1)
        .mount(&server)
        .await;
    let result = resolve_greedy_fused_with_cache_options_and_policy(
        Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        ),
        HashMap::from([
            ("pinned".into(), "npm:shared@2.0.0".into()),
            ("consumer".into(), "1.0.0".into()),
        ]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        Arc::default(),
        true,
        true,
        ResolverPolicy::default(),
    )
    .await
    .expect("the complete history contains the required older peer");
    let versions: std::collections::BTreeSet<_> = result
        .packages
        .iter()
        .filter(|package| package.package.canonical_name() == "shared")
        .map(|package| package.version.to_string())
        .collect();
    assert_eq!(
        versions,
        std::collections::BTreeSet::from(["1.0.0".into(), "2.0.0".into()])
    );
}

async fn resolve_peer_from_seeded_workspace(
    registry_status: u16,
) -> Result<crate::ResolveResult, ResolveError> {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let mut consumer = version_document_json("consumer", "1.0.0", &[]);
    consumer["peerDependencies"] = serde_json::json!({"local-peer": "^1"});
    Mock::given(method("GET"))
        .and(path("/consumer/1.0.0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(consumer))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/local-peer"))
        .respond_with(
            ResponseTemplate::new(registry_status).set_body_json(metadata_json_version(
                "local-peer",
                "1.1.0",
                &[],
            )),
        )
        .expect(1)
        .mount(&server)
        .await;
    let cache: SharedCache = Arc::default();
    let mut workspace = mk_info(&["1.0.0"], &[]);
    workspace.versions_complete = false;
    workspace
        .workspace_versions
        .insert(NpmVersion::parse("1.0.0").unwrap());
    cache.insert(CanonicalKey::npm("local-peer"), Arc::new(workspace));
    resolve_greedy_fused_with_cache_options_and_policy(
        Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        ),
        HashMap::from([("consumer".into(), "1.0.0".into())]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        cache,
        true,
        true,
        ResolverPolicy::default(),
    )
    .await
}

#[tokio::test]
async fn peer_history_hydration_uses_workspace_fallback_when_the_registry_returns_not_found() {
    let result = resolve_peer_from_seeded_workspace(404).await.unwrap();
    assert!(
        result
            .packages
            .iter()
            .any(|package| package.package.canonical_name() == "local-peer"
                && package.version.to_string() == "1.0.0")
    );
}

#[tokio::test]
async fn peer_history_hydration_prefers_published_metadata_over_workspace_facts() {
    let result = resolve_peer_from_seeded_workspace(200).await.unwrap();
    assert!(
        result
            .packages
            .iter()
            .any(|package| package.package.canonical_name() == "local-peer"
                && package.version.to_string() == "1.1.0")
    );
}

#[tokio::test]
async fn peer_history_hydration_does_not_hide_registry_access_errors_with_workspace_facts() {
    assert!(resolve_peer_from_seeded_workspace(403).await.is_err());
}

#[tokio::test]
async fn fusion_preferred_latest_covers_distinct_matching_ranges_without_history() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    let child = serde_json::json!({"name":"a-child","dist-tags":{"latest":"1.1.0"},"versions":{
        "1.0.0":{"name":"a-child","version":"1.0.0"},
        "1.1.0":{"name":"a-child","version":"1.1.0"},
        "1.2.0":{"name":"a-child","version":"1.2.0"}
    }});
    for (name, body) in [
        ("a-child", child),
        (
            "z-parent",
            metadata_json("z-parent", &[("a-child", ">=1.0.0")]),
        ),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/{name}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .expect(1)
            .mount(&server)
            .await;
    }
    let result = resolve_greedy_fused(
        Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        ),
        HashMap::from([
            ("a-child".to_owned(), "^1.0.0".to_owned()),
            ("z-parent".to_owned(), "*".to_owned()),
        ]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        true,
    )
    .await
    .unwrap();
    let child = result
        .packages
        .iter()
        .find(|p| p.package.canonical_name() == "a-child")
        .unwrap();
    assert_eq!(child.version.to_string(), "1.1.0");
    assert_eq!(result.packages.len(), 2);
    server.verify().await;
}

#[tokio::test]
async fn fusion_preferred_history_is_completed_when_an_importer_enables_release_age() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    let history = serde_json::json!({
        "name":"shared", "modified":"2025-01-03T00:00:00Z",
        "dist-tags":{"latest":"1.1.0"},
        "versions":{
            "1.0.0":{"name":"shared","version":"1.0.0"},
            "1.1.0":{"name":"shared","version":"1.1.0"}
        },
        "time":{"1.0.0":"2025-01-01T00:00:00Z","1.1.0":"2025-01-03T00:00:00Z"}
    });
    let mut latest = history["versions"]["1.1.0"].clone();
    latest["dist"] = serde_json::json!({
        "tarball": format!("{}/shared.tgz", server.uri()),
        "integrity": format!("sha512-{}==", "A".repeat(86)),
    });
    Mock::given(method("GET"))
        .and(path("/shared/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_json(latest))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/shared"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(std::time::Duration::from_millis(120))
                .set_body_json(history),
        )
        .mount(&server)
        .await;
    let client = Arc::new(
        RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(None),
    );
    let cache: SharedCache = Arc::new(dashmap::DashMap::new());
    for (policy, expected) in [
        (ResolverPolicy::default(), "1.1.0"),
        (
            ResolverPolicy::with_cutoff_unix(86_400, 1_735_776_000, Default::default()),
            "1.0.0",
        ),
    ] {
        let result = resolve_greedy_fused_with_cache_options_and_policy(
            Arc::clone(&client),
            HashMap::from([("shared".to_owned(), "*".to_owned())]),
            OverrideSet::empty(),
            RouteTable::from_mode_only(RouteMode::Direct),
            8,
            None,
            Arc::clone(&cache),
            true,
            true,
            policy,
        )
        .await
        .expect("each importer must consider every version allowed by its policy");
        assert_eq!(result.packages[0].version.to_string(), expected);
    }
    assert!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .any(|r| r.url.path() == "/shared")
    );
    server.verify().await;
}

#[tokio::test(flavor = "current_thread")]
async fn trace_metadata_keeps_failed_exact_attempts_before_packument_recovery() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let _timing_guard = crate::metadata_fetch_detail_test_lock().lock().await;
    lpm_registry::timing::reset_metadata_detail();
    let server = MockServer::start().await;
    let broken_exact = b"{broken version";
    let complete = serde_json::to_vec(&metadata_json("failed-exact-trace", &[])).unwrap();
    Mock::given(method("GET"))
        .and(path("/failed-exact-trace"))
        .and(header("accept", "application/json"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/failed-exact-trace/1.0.0"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(broken_exact.to_vec()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/failed-exact-trace"))
        .and(header("accept", "application/vnd.npm.install-v1+json"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(complete.clone()))
        .expect(1)
        .mount(&server)
        .await;
    let client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(None);
    let routes = RouteTable::from_mode_only(RouteMode::Direct);
    let canonical = CanonicalKey::npm("failed-exact-trace");
    let policy = ResolverPolicy::default();
    assert!(matches!(
        try_fetch_exact_metadata_for_resolver(
            &client,
            &routes,
            &canonical,
            "1.0.0",
            &policy,
            ExactLaneOptions {
                include_speculation: false,
                trace_metadata_fetches: true,
                policy_semaphore: None,
            },
        )
        .await,
        ExactMetadataFetchOutcome::Fallback
    ));
    let fetched = fetch_metadata_for_resolver_with_trace_detail(
        &client, &routes, &canonical, &policy, false, true,
    )
    .await
    .unwrap();
    assert_eq!(fetched.info.versions.len(), 1);
    let snapshot = lpm_registry::timing::snapshot_metadata_fetch_detail();
    assert_eq!(
        snapshot.calls, 2,
        "failed exact version lookup and successful packument must each be recorded"
    );
    assert_eq!(
        snapshot.body_bytes_sum as usize,
        broken_exact.len() + complete.len()
    );
    assert_eq!(snapshot.route_npm_direct_count, 1);
    lpm_registry::timing::reset_metadata_detail();
}

#[tokio::test(flavor = "current_thread")]
async fn cold_exact_pin_fetches_version_document_without_full_history() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/pinned-direct"))
        .and(header("accept", "application/json"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/pinned-direct/2.3.4"))
        .and(header("accept", "application/json"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(version_document_json(
                "pinned-direct",
                "2.3.4",
                &[],
            )),
        )
        .expect(1)
        .mount(&server)
        .await;

    let client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(None);
    let routes = RouteTable::from_mode_only(RouteMode::Direct);
    let canonical = CanonicalKey::npm("pinned-direct");
    let outcome = try_fetch_exact_metadata_for_resolver(
        &client,
        &routes,
        &canonical,
        "2.3.4",
        &ResolverPolicy::default(),
        ExactLaneOptions {
            include_speculation: false,
            trace_metadata_fetches: false,
            policy_semaphore: None,
        },
    )
    .await;
    let ExactMetadataFetchOutcome::Hit(fetched) = outcome else {
        panic!("cold exact pin must hit the exact version document directly");
    };
    assert_eq!(fetched.info.versions.len(), 1);
    assert_eq!(fetched.info.versions[0].to_string(), "2.3.4");
    server.verify().await;
}

#[tokio::test(flavor = "current_thread")]
async fn unrelated_override_keeps_preferred_latest_fast_path_for_other_packages() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let mut latest = version_document_json("unrelated-pkg", "1.5.0", &[]);
    latest["dist"]["integrity"] = serde_json::json!(format!("sha512-{}==", "A".repeat(86)));
    Mock::given(method("GET"))
        .and(path("/unrelated-pkg/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_json(latest))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/unrelated-pkg"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(150))
                .set_body_json(metadata_json("unrelated-pkg", &[])),
        )
        .mount(&server)
        .await;

    let overrides = OverrideSet::parse(
        &HashMap::new(),
        &HashMap::from([("some-other-pkg".to_string(), "9.9.9".to_string())]),
        &HashMap::new(),
    )
    .expect("parse unrelated override");

    let result = resolve_greedy_fused(
        Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        ),
        HashMap::from([("unrelated-pkg".to_string(), "^1.0.0".to_string())]),
        overrides,
        RouteTable::from_mode_only(RouteMode::Direct),
        4,
        None,
        true,
    )
    .await
    .expect("resolve with unrelated override");

    assert_eq!(result.packages.len(), 1);
    assert_eq!(result.packages[0].version.to_string(), "1.5.0");
    assert!(
        !result.cache[&CanonicalKey::npm("unrelated-pkg")].versions_complete,
        "unrelated override must not disable preferred latest resolution"
    );
    server.verify().await;
}

#[tokio::test(flavor = "current_thread")]
async fn fetch_metadata_persists_hydrated_release_times_into_manifest_projection() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().expect("cache temp dir");
    let client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(Some(tmp.path().to_path_buf()));

    let abbreviated = serde_json::json!({
        "name": "proj-release-age",
        "modified": "2025-01-03T00:00:00.000Z",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "proj-release-age",
                "version": "1.0.0",
                "dist": {
                    "tarball": "https://example.invalid/proj-release-age.tgz",
                    "integrity": "sha512-proj-release-age"
                },
                "dependencies": {}
            }
        }
    });
    let full = serde_json::json!({
        "name": "proj-release-age",
        "modified": "2025-01-03T00:00:00.000Z",
        "versions": {
            "1.0.0": {
                "name": "proj-release-age",
                "version": "1.0.0"
            }
        },
        "time": {
            "modified": "2025-01-03T00:00:00.000Z",
            "1.0.0": "2025-01-01T00:00:00.000Z"
        }
    });

    Mock::given(method("GET"))
        .and(path("/proj-release-age"))
        .and(header("Accept", "application/vnd.npm.install-v1+json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(abbreviated))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/proj-release-age"))
        .and(header("Accept", "application/json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(full))
        .expect(1)
        .mount(&server)
        .await;

    let route_table = RouteTable::from_mode_only(RouteMode::Direct);
    let canonical = CanonicalKey::npm("proj-release-age");
    let policy = ResolverPolicy::with_cutoff_unix(86_400, 1_735_776_000, Default::default());

    let (first, first_timings) =
        fetch_metadata_for_resolver_with_timings(&client, &route_table, &canonical, &policy, false)
            .await
            .expect("first fetch should hydrate release times");
    assert!(!first_timings.projection_hit);
    assert!(first.info.release_metadata_complete);
    assert_eq!(
        first.info.published_at("1.0.0"),
        Some("2025-01-01T00:00:00.000Z")
    );
    client.flush_pending_cache_writes().await;

    // A fresh client reading the same disk cache should hit ManifestProjection
    // directly with pre-hydrated release times and zero HTTP calls.
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/proj-release-age"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let second_client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(Some(tmp.path().to_path_buf()));
    let (second, second_timings) = fetch_metadata_for_resolver_with_timings(
        &second_client,
        &route_table,
        &canonical,
        &policy,
        false,
    )
    .await
    .expect("warm cache should answer directly from ManifestProjection");
    assert!(second_timings.cache_hit);
    assert!(second_timings.projection_hit);
    assert_eq!(second_timings.policy_release_time_ms, 0);
    assert!(second.info.release_metadata_complete);
    assert_eq!(
        second.info.published_at("1.0.0"),
        Some("2025-01-01T00:00:00.000Z")
    );
}

#[test]
fn process_edge_defers_selected_event_under_incompatible_optional_and_promotes_on_diamond() {
    let foreign_os = if cfg!(target_os = "macos") {
        "linux"
    } else {
        "darwin"
    };
    let foreign_meta: lpm_registry::PackageMetadata = serde_json::from_value(serde_json::json!({
        "name": "foreign-opt",
        "versions": {
            "1.0.0": {
                "name": "foreign-opt",
                "version": "1.0.0",
                "os": [foreign_os],
                "dependencies": {
                    "shared-child": "^1.0.0",
                    "orphan-child": "^1.0.0"
                },
                "dist": {
                    "tarball": "https://example.invalid/foreign-opt-1.0.0.tgz",
                    "integrity": "sha512-foreign"
                }
            }
        }
    }))
    .unwrap();
    let foreign_info = crate::provider::parse_metadata_to_cache_info(&foreign_meta);
    let shared_info = mk_info(&["1.0.0"], &[]);
    let orphan_info = mk_info(&["1.0.0"], &[]);
    let compat_info = mk_info(&["1.0.0"], &[]);

    let mut state = ResolveState::new_with_root_dependencies_and_policy(
        crate::resolve::RootDependencies::with_optional_names(
            HashMap::from([
                ("foreign-opt".to_string(), "^1.0.0".to_string()),
                ("compat-parent".to_string(), "^1.0.0".to_string()),
            ]),
            HashSet::from(["foreign-opt".to_string()]),
        ),
        OverrideSet::empty(),
        true,
        ResolverPolicy::default(),
    );
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    state.set_selected_package_tx(Some(tx));
    state.seed_root_edges().unwrap();

    // Resolve foreign-opt (optional, incompatible os) -> must NOT emit selected event.
    let foreign_edge = Edge {
        parent: 0,
        local_name: "foreign-opt".to_string(),
        canonical: CanonicalKey::npm("foreign-opt"),
        range: NpmRange::parse("^1.0.0").unwrap(),
        behavior: DepBehavior {
            peer: false,
            optional: true,
            from_local_override: false,
        },
    };
    process_edge(&foreign_edge, &foreign_info, &mut state).unwrap();
    let foreign_id = state.resolved[&CanonicalKey::npm("foreign-opt")][0].1;
    assert!(!state.nodes[foreign_id as usize].host_materializable);

    // Resolve shared-child and orphan-child under foreign-opt -> events must be deferred.
    for (name, info) in [
        ("shared-child", &shared_info),
        ("orphan-child", &orphan_info),
    ] {
        let edge = Edge {
            parent: foreign_id,
            local_name: name.to_string(),
            canonical: CanonicalKey::npm(name),
            range: NpmRange::parse("^1.0.0").unwrap(),
            behavior: DepBehavior {
                peer: false,
                optional: false,
                from_local_override: false,
            },
        };
        process_edge(&edge, info, &mut state).unwrap();
    }
    assert!(
        rx.try_recv().is_err(),
        "foreign-platform optional and its descendants must not emit prefetch events"
    );

    // Now resolve compat-parent (compatible) -> emits compat-parent, then adds a diamond
    // edge to shared-child -> promotes shared-child and emits its deferred event, while
    // orphan-child stays unmaterializable and un-emitted.
    let compat_edge = Edge {
        parent: 0,
        local_name: "compat-parent".to_string(),
        canonical: CanonicalKey::npm("compat-parent"),
        range: NpmRange::parse("^1.0.0").unwrap(),
        behavior: DepBehavior {
            peer: false,
            optional: false,
            from_local_override: false,
        },
    };
    process_edge(&compat_edge, &compat_info, &mut state).unwrap();
    let compat_id = state.resolved[&CanonicalKey::npm("compat-parent")][0].1;

    let diamond_edge = Edge {
        parent: compat_id,
        local_name: "shared-child".to_string(),
        canonical: CanonicalKey::npm("shared-child"),
        range: NpmRange::parse("^1.0.0").unwrap(),
        behavior: DepBehavior {
            peer: false,
            optional: false,
            from_local_override: false,
        },
    };
    process_edge(&diamond_edge, &shared_info, &mut state).unwrap();

    let mut emitted = Vec::new();
    while let Ok(event) = rx.try_recv() {
        emitted.push(event.name);
    }
    assert_eq!(emitted, vec!["compat-parent", "shared-child"]);
    let orphan_id = state.resolved[&CanonicalKey::npm("orphan-child")][0].1;
    assert!(!state.nodes[orphan_id as usize].host_materializable);
}

#[tokio::test]
async fn exact_metadata_fast_path_reports_a_firewall_refusal_instead_of_falling_back() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
            "error": "blocked_by_lpm_firewall",
            "package": "blocked-exact@1.0.0",
            "verdict": "malicious",
            "reason": "the registry policy refused this download"
        })))
        .mount(&server)
        .await;
    let client = RegistryClient::new()
        .with_base_url(server.uri())
        .with_npm_registry_url(server.uri())
        .with_cache_dir(None);
    let routes = RouteTable::from_mode_only(RouteMode::Direct);

    let outcome = try_fetch_exact_metadata_for_resolver(
        &client,
        &routes,
        &CanonicalKey::npm("blocked-exact"),
        "1.0.0",
        &ResolverPolicy::default(),
        ExactLaneOptions {
            include_speculation: false,
            trace_metadata_fetches: false,
            policy_semaphore: None,
        },
    )
    .await;

    assert!(matches!(
        outcome,
        ExactMetadataFetchOutcome::Refused(ResolveError::Registry {
            failure: crate::RegistryFetchFailure::FirewallBlocked(_),
            ..
        })
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_reports_an_exact_document_firewall_refusal_without_the_packument() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    reject_selected_histories(&server).await;
    Mock::given(method("GET"))
        .and(path("/blocked-exact/1.0.0"))
        .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
            "error": "blocked_by_lpm_firewall",
            "package": "blocked-exact@1.0.0",
            "verdict": "malicious",
            "reason": "the registry policy refused this download"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/blocked-exact"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(metadata_json_version(
                "blocked-exact",
                "1.0.0",
                &[],
            )),
        )
        .with_priority(5)
        .expect(0)
        .mount(&server)
        .await;

    let result = resolve_greedy_fused(
        Arc::new(
            RegistryClient::new()
                .with_base_url(server.uri())
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        ),
        HashMap::from([("blocked-exact".to_string(), "1.0.0".to_string())]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        true,
    )
    .await;

    assert!(matches!(
        result,
        Err(ResolveError::Registry {
            failure: crate::RegistryFetchFailure::FirewallBlocked(_),
            ..
        })
    ));
    server.verify().await;
    let requests: Vec<(String, String)> = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|request| {
            (
                request.url.path().to_string(),
                request
                    .headers
                    .get("accept")
                    .and_then(|accept| accept.to_str().ok())
                    .unwrap_or_default()
                    .to_string(),
            )
        })
        .collect();
    let json = "application/json".to_string();
    assert_eq!(requests, [("/blocked-exact/1.0.0".to_string(), json)]);
}

#[tokio::test(flavor = "current_thread")]
async fn fusion_fetches_the_packument_for_a_range_that_waited_on_a_refused_exact_version() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let packument = |name: &str, latest: &str, versions: serde_json::Value| {
        let time: serde_json::Map<String, serde_json::Value> = versions
            .as_object()
            .unwrap()
            .keys()
            .map(|version| {
                (
                    version.clone(),
                    serde_json::json!("2025-01-01T00:00:00.000Z"),
                )
            })
            .collect();
        serde_json::json!({
            "name": name,
            "dist-tags": { "latest": latest },
            "versions": versions,
            "time": time
        })
    };
    let manifest = |name: &str, version: &str, field: &str, deps: serde_json::Value| {
        serde_json::json!({
            "name": name,
            "version": version,
            field: deps,
            "dist": {
                "tarball": format!("https://example.invalid/{name}-{version}.tgz"),
                "integrity": "sha512-test"
            }
        })
    };

    let server = MockServer::start().await;
    reject_selected_histories(&server).await;
    Mock::given(method("GET"))
        .and(path("/pinner"))
        .respond_with(ResponseTemplate::new(200).set_body_json(packument(
            "pinner",
            "1.0.0",
            serde_json::json!({
                "1.0.0": manifest("pinner", "1.0.0", "optionalDependencies", serde_json::json!({ "shared": "1.0.0" }))
            }),
        )))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/ranger"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(packument(
                    "ranger",
                    "1.0.0",
                    serde_json::json!({
                        "1.0.0": manifest("ranger", "1.0.0", "dependencies", serde_json::json!({ "shared": "^1.0.0" }))
                    }),
                ))
                .set_delay(std::time::Duration::from_millis(150)),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/shared/1.0.0"))
        .respond_with(
            ResponseTemplate::new(403)
                .set_body_json(serde_json::json!({
                    "error": "blocked_by_lpm_firewall",
                    "package": "shared@1.0.0",
                    "verdict": "malicious",
                    "reason": "the registry policy refused this download"
                }))
                .set_delay(std::time::Duration::from_millis(500)),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/shared"))
        .respond_with(ResponseTemplate::new(200).set_body_json(packument(
            "shared",
            "1.0.1",
            serde_json::json!({
                "1.0.0": manifest("shared", "1.0.0", "dependencies", serde_json::json!({})),
                "1.0.1": manifest("shared", "1.0.1", "dependencies", serde_json::json!({}))
            }),
        )))
        .with_priority(5)
        .expect(1..)
        .mount(&server)
        .await;

    let result = resolve_greedy_fused(
        Arc::new(
            RegistryClient::new()
                .with_base_url(server.uri())
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        ),
        HashMap::from([
            ("pinner".to_string(), "^1.0.0".to_string()),
            ("ranger".to_string(), "^1.0.0".to_string()),
        ]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        true,
    )
    .await
    .expect("the range should resolve from the packument");

    let shared: Vec<String> = result
        .packages
        .iter()
        .filter(|package| package.package.canonical_name() == "shared")
        .map(|package| package.version.to_string())
        .collect();
    assert_eq!(shared, ["1.0.1"]);
    server.verify().await;
}

#[tokio::test(flavor = "current_thread")]
async fn shared_cache_persists_firewall_refusal_across_passes_for_ranges_and_exact_pins() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let packument = serde_json::json!({
        "name": "shared",
        "dist-tags": { "latest": "1.0.1" },
        "versions": {
            "1.0.0": {
                "name": "shared",
                "version": "1.0.0",
                "dependencies": {},
                "dist": {
                    "tarball": "https://example.invalid/shared-1.0.0.tgz",
                    "integrity": "sha512-100"
                }
            },
            "1.0.1": {
                "name": "shared",
                "version": "1.0.1",
                "dependencies": {},
                "dist": {
                    "tarball": "https://example.invalid/shared-1.0.1.tgz",
                    "integrity": "sha512-101"
                }
            }
        },
        "time": {
            "1.0.0": "2025-01-01T00:00:00.000Z",
            "1.0.1": "2025-01-02T00:00:00.000Z"
        }
    });

    let server = MockServer::start().await;
    reject_selected_histories(&server).await;
    Mock::given(method("GET"))
        .and(path("/shared/1.0.0"))
        .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
            "error": "blocked_by_lpm_firewall",
            "package": "shared@1.0.0",
            "verdict": "malicious",
            "reason": "the registry policy refused this download"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/shared"))
        .respond_with(ResponseTemplate::new(200).set_body_json(packument))
        .with_priority(5)
        .expect(1)
        .mount(&server)
        .await;

    let client = Arc::new(
        RegistryClient::new()
            .with_base_url(server.uri())
            .with_npm_registry_url(server.uri())
            .with_cache_dir(None),
    );
    let shared_cache: SharedCache = Arc::new(dashmap::DashMap::new());
    let policy = ResolverPolicy::default().with_preferred_versions(Arc::new(
        crate::PreferredVersionSet::new(AHashMap::from([(
            CanonicalKey::npm("shared"),
            vec![NpmVersion::new(1, 0, 0)],
        )])),
    ));

    let pass1 = resolve_greedy_fused_with_cache_options_and_policy(
        Arc::clone(&client),
        HashMap::from([("shared".to_string(), "^1.0.0".to_string())]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        Arc::clone(&shared_cache),
        true,
        true,
        policy.clone(),
    )
    .await
    .expect("pass 1 should skip refused preferred 1.0.0 and resolve 1.0.1");
    assert_eq!(pass1.packages[0].version.to_string(), "1.0.1");

    // Second pass over the same shared_cache with the same preferred lockfile
    // must remember that 1.0.0 was firewall-refused without re-picking it.
    let pass2 = resolve_greedy_fused_with_cache_options_and_policy(
        Arc::clone(&client),
        HashMap::from([("shared".to_string(), "^1.0.0".to_string())]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        Arc::clone(&shared_cache),
        true,
        true,
        policy,
    )
    .await
    .expect("pass 2 over shared_cache must still skip refused 1.0.0");
    assert_eq!(pass2.packages[0].version.to_string(), "1.0.1");

    // A later pass with an explicit exact pin for the refused version must
    // propagate the stored firewall error instead of selecting 1.0.0 from cache.
    let pass3 = resolve_greedy_fused_with_cache_options_and_policy(
        client,
        HashMap::from([("shared".to_string(), "1.0.0".to_string())]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        shared_cache,
        true,
        true,
        ResolverPolicy::default(),
    )
    .await;
    assert!(
        matches!(
            pass3,
            Err(ResolveError::Registry {
                failure: crate::RegistryFetchFailure::FirewallBlocked(_),
                ..
            })
        ),
        "exact pin in follow-up pass must propagate FirewallBlocked, got: {:?}",
        pass3.err()
    );
    server.verify().await;
}

#[tokio::test(flavor = "current_thread")]
async fn coalesced_exact_pin_on_refused_preferred_fetch_propagates_firewall_error() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let packument = |name: &str, latest: &str, versions: serde_json::Value| {
        let time: serde_json::Map<String, serde_json::Value> = versions
            .as_object()
            .unwrap()
            .keys()
            .map(|version| {
                (
                    version.clone(),
                    serde_json::json!("2025-01-01T00:00:00.000Z"),
                )
            })
            .collect();
        serde_json::json!({
            "name": name,
            "dist-tags": { "latest": latest },
            "versions": versions,
            "time": time
        })
    };
    let manifest = |name: &str, version: &str, deps: serde_json::Value| {
        serde_json::json!({
            "name": name,
            "version": version,
            "dependencies": deps,
            "dist": {
                "tarball": format!("https://example.invalid/{name}-{version}.tgz"),
                "integrity": "sha512-test"
            }
        })
    };

    let server = MockServer::start().await;
    reject_selected_histories(&server).await;
    // `ranger` resolves immediately and starts the preferred-only exact fetch `/shared/1.0.0`.
    Mock::given(method("GET"))
        .and(path("/ranger"))
        .respond_with(ResponseTemplate::new(200).set_body_json(packument(
            "ranger",
            "1.0.0",
            serde_json::json!({
                "1.0.0": manifest("ranger", "1.0.0", serde_json::json!({ "shared": "^1.0.0" }))
            }),
        )))
        .mount(&server)
        .await;
    // `pinner` arrives while `/shared/1.0.0` is in flight so its explicit exact
    // pin coalesces onto the preferred-only fetch.
    Mock::given(method("GET"))
        .and(path("/pinner"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(packument(
                    "pinner",
                    "1.0.0",
                    serde_json::json!({
                        "1.0.0": manifest("pinner", "1.0.0", serde_json::json!({ "shared": "1.0.0" }))
                    }),
                ))
                .set_delay(std::time::Duration::from_millis(120)),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/shared/1.0.0"))
        .respond_with(
            ResponseTemplate::new(403)
                .set_body_json(serde_json::json!({
                    "error": "blocked_by_lpm_firewall",
                    "package": "shared@1.0.0",
                    "verdict": "malicious",
                    "reason": "the registry policy refused this download"
                }))
                .set_delay(std::time::Duration::from_millis(350)),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/shared"))
        .respond_with(ResponseTemplate::new(200).set_body_json(packument(
            "shared",
            "1.0.1",
            serde_json::json!({
                "1.0.0": manifest("shared", "1.0.0", serde_json::json!({})),
                "1.0.1": manifest("shared", "1.0.1", serde_json::json!({}))
            }),
        )))
        .with_priority(5)
        .mount(&server)
        .await;

    let policy = ResolverPolicy::default().with_preferred_versions(Arc::new(
        crate::PreferredVersionSet::new(AHashMap::from([(
            CanonicalKey::npm("shared"),
            vec![NpmVersion::new(1, 0, 0)],
        )])),
    ));
    let result = resolve_greedy_fused_with_cache_options_and_policy(
        Arc::new(
            RegistryClient::new()
                .with_base_url(server.uri())
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        ),
        HashMap::from([
            ("ranger".to_string(), "^1.0.0".to_string()),
            ("pinner".to_string(), "^1.0.0".to_string()),
        ]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        Arc::new(dashmap::DashMap::new()),
        true,
        true,
        policy,
    )
    .await;

    assert!(
        matches!(
            result,
            Err(ResolveError::Registry {
                failure: crate::RegistryFetchFailure::FirewallBlocked(_),
                ..
            })
        ),
        "coalesced explicit exact pin must propagate FirewallBlocked instead of selecting 1.0.0, got: {:?}",
        result.err()
    );
    server.verify().await;
}

#[tokio::test(flavor = "current_thread")]
async fn range_matching_only_firewall_refused_version_surfaces_firewall_error() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    reject_selected_histories(&server).await;
    Mock::given(method("GET"))
        .and(path("/only-blocked/1.0.0"))
        .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
            "error": "blocked_by_lpm_firewall",
            "package": "only-blocked@1.0.0",
            "verdict": "malicious",
            "reason": "the registry policy refused this download"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/only-blocked"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "only-blocked",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "only-blocked",
                    "version": "1.0.0",
                    "dependencies": {},
                    "dist": {
                        "tarball": "https://example.invalid/only-blocked-1.0.0.tgz",
                        "integrity": "sha512-only"
                    }
                }
            },
            "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
        })))
        .with_priority(5)
        .expect(1)
        .mount(&server)
        .await;

    let policy = ResolverPolicy::default().with_preferred_versions(Arc::new(
        crate::PreferredVersionSet::new(AHashMap::from([(
            CanonicalKey::npm("only-blocked"),
            vec![NpmVersion::new(1, 0, 0)],
        )])),
    ));
    let result = resolve_greedy_fused_with_cache_options_and_policy(
        Arc::new(
            RegistryClient::new()
                .with_base_url(server.uri())
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        ),
        HashMap::from([("only-blocked".to_string(), "^1.0.0".to_string())]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        Arc::new(dashmap::DashMap::new()),
        true,
        true,
        policy,
    )
    .await;

    assert!(
        matches!(
            result,
            Err(ResolveError::Registry {
                failure: crate::RegistryFetchFailure::FirewallBlocked(_),
                ..
            })
        ),
        "range with only firewall-refused candidate must surface FirewallBlocked instead of NoVersionFound, got: {:?}",
        result.err()
    );
    server.verify().await;
}

#[test]
fn override_and_peer_selectors_filter_firewall_refused_versions() {
    let mut info = mk_info(&["1.0.1", "1.0.0"], &[]);
    info.latest_version = Some(NpmVersion::new(1, 0, 0));
    let failure = crate::RegistryFetchFailure::FirewallBlocked(Box::new(
        lpm_common::NpmFirewallBlockedErrorContext::registry(
            lpm_common::NpmFirewallBlockedPackage {
                name: "shared".to_string(),
                version: Some("1.0.0".to_string()),
                verdict: "malicious".to_string(),
                reason: "the registry policy refused this download".to_string(),
                decision_id: None,
                match_source: None,
                policy_group: None,
                summary: None,
                report_url: None,
                block_class: None,
                bypassable: false,
            },
        ),
    ));
    info.record_refused_exact_version(NpmVersion::new(1, 0, 0), failure);

    let canonical = CanonicalKey::npm("shared");
    let policy = ResolverPolicy::default();

    // Override range targeting ^1.0.0 skips refused 1.0.0 and picks 1.0.1.
    let empty = HashMap::new();
    let overrides = OverrideSet::parse(
        &HashMap::from([("shared".to_string(), "^1.0.0".to_string())]),
        &empty,
        &empty,
    )
    .unwrap();
    let entry = overrides
        .find_match_with_parent_version("shared", Some(&NpmVersion::new(1, 0, 1)), None, None)
        .expect("override should match");
    let forced = crate::provider::select_override_target_for_edge(
        &canonical,
        &info,
        &entry.target,
        &policy,
        false,
    )
    .expect("override range should pick non-refused 1.0.1");
    assert_eq!(forced, NpmVersion::new(1, 0, 1));

    // Override pinned to refused 1.0.0 reports FirewallBlocked.
    let pin_overrides = OverrideSet::parse(
        &HashMap::from([("shared".to_string(), "1.0.0".to_string())]),
        &empty,
        &empty,
    )
    .unwrap();
    let pin_entry = pin_overrides
        .find_match_with_parent_version("shared", Some(&NpmVersion::new(1, 0, 1)), None, None)
        .expect("pin override should match");
    let pin_res = crate::provider::select_override_target_for_edge(
        &canonical,
        &info,
        &pin_entry.target,
        &policy,
        false,
    );
    assert!(matches!(
        pin_res,
        Err(crate::provider::OverrideTargetRejection::FirewallBlocked(_))
    ));
}

/// Make every file under `root` two hours past its expiry, as a cache left
/// by an install that morning is: metadata cache entries keep their expiry in
/// their mtime.
fn expire_metadata_cache(root: &std::path::Path) {
    let expired = std::fs::FileTimes::new()
        .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 3600));
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                dirs.push(path);
            } else {
                std::fs::File::options()
                    .write(true)
                    .open(&path)
                    .and_then(|file| file.set_times(expired))
                    .unwrap();
            }
        }
    }
}

/// A packument with one version, 1.0.0, published at the start of 2025 and
/// depending on `deps`.
fn single_version_packument(name: &str, deps: &[(&str, &str)]) -> serde_json::Value {
    serde_json::json!({
        "name": name,
        "modified": "2025-01-01T00:00:00.000Z",
        "dist-tags": { "latest": "1.0.0" },
        "versions": { "1.0.0": version_document_json(name, "1.0.0", deps) },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
    })
}

/// A packument with one version, 1.0.0, depending on `deps`, without the
/// `time` map some registries leave out.
fn single_version_packument_without_times(name: &str, deps: &[(&str, &str)]) -> serde_json::Value {
    serde_json::json!({
        "name": name,
        "dist-tags": { "latest": "1.0.0" },
        "versions": { "1.0.0": version_document_json(name, "1.0.0", deps) }
    })
}

async fn mount_packument(
    server: &wiremock::MockServer,
    name: &str,
    document: &serde_json::Value,
    etag: &str,
) {
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path(format!("/{name}")))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .insert_header("etag", etag)
                .insert_header("cache-control", "public, max-age=300")
                .set_body_json(document),
        )
        .mount(server)
        .await;
}

/// Answer `name`'s revalidation with 304 after `delay`, noting when it arrived.
async fn mount_not_modified(
    server: &wiremock::MockServer,
    name: &'static str,
    etag: &'static str,
    delay: std::time::Duration,
    arrivals: &Arc<std::sync::Mutex<Vec<(&'static str, std::time::Instant)>>>,
) {
    let arrivals = Arc::clone(arrivals);
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path(format!("/{name}")))
        .respond_with(move |_: &wiremock::Request| {
            arrivals
                .lock()
                .unwrap()
                .push((name, std::time::Instant::now()));
            wiremock::ResponseTemplate::new(304)
                .insert_header("etag", etag)
                .insert_header("cache-control", "public, max-age=300")
                .set_delay(delay)
        })
        .mount(server)
        .await;
}

/// Resolve `root@^1.0.0` against `server` with `cache` as the metadata cache,
/// returning `name@version` rows sorted.
async fn resolve_with_cache(
    server: &wiremock::MockServer,
    cache: &std::path::Path,
    root: &str,
) -> Vec<String> {
    resolve_with_cache_and_fanout(server, cache, root, 8).await
}

async fn resolve_with_cache_and_fanout(
    server: &wiremock::MockServer,
    cache: &std::path::Path,
    root: &str,
    npm_fanout: usize,
) -> Vec<String> {
    resolve_with_cache_options(
        server,
        cache,
        root,
        npm_fanout,
        OverrideSet::empty(),
        ResolverPolicy::default(),
    )
    .await
}

async fn resolve_with_cache_options(
    server: &wiremock::MockServer,
    cache: &std::path::Path,
    root: &str,
    npm_fanout: usize,
    overrides: OverrideSet,
    policy: ResolverPolicy,
) -> Vec<String> {
    let client = Arc::new(
        RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(Some(cache.to_path_buf())),
    );
    let result = resolve_greedy_fused_with_cache_options_and_policy(
        Arc::clone(&client),
        HashMap::from([(root.to_string(), "^1.0.0".to_string())]),
        overrides,
        RouteTable::from_mode_only(RouteMode::Direct),
        npm_fanout,
        None,
        Arc::new(dashmap::DashMap::new()),
        true,
        true,
        policy,
    )
    .await
    .expect("the tree resolves");
    client.flush_pending_cache_writes().await;
    let mut resolved: Vec<String> = result
        .packages
        .iter()
        .map(|package| format!("{}@{}", package.package, package.version))
        .collect();
    resolved.sort();
    resolved
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_cache_revalidates_the_whole_dependency_chain_before_its_root_answers() {
    let server = wiremock::MockServer::start().await;
    let cache = tempfile::tempdir().unwrap();
    type ChainLink = (
        &'static str,
        &'static str,
        &'static [(&'static str, &'static str)],
    );
    let chain: [ChainLink; 3] = [
        ("chain-root", "\"root-1\"", &[("chain-middle", "^1.0.0")]),
        ("chain-middle", "\"middle-1\"", &[("chain-leaf", "^1.0.0")]),
        ("chain-leaf", "\"leaf-1\"", &[]),
    ];
    for (name, etag, deps) in chain {
        mount_packument(&server, name, &single_version_packument(name, deps), etag).await;
    }
    let cold = resolve_with_cache(&server, cache.path(), "chain-root").await;
    expire_metadata_cache(cache.path());

    // Each answer waits long enough that a request made only after its
    // parent's answer would arrive visibly later.
    server.reset().await;
    let arrivals = Arc::default();
    let held = std::time::Duration::from_millis(800);
    mount_not_modified(&server, "chain-root", "\"root-1\"", held, &arrivals).await;
    mount_not_modified(&server, "chain-middle", "\"middle-1\"", held, &arrivals).await;
    mount_not_modified(
        &server,
        "chain-leaf",
        "\"leaf-1\"",
        std::time::Duration::ZERO,
        &arrivals,
    )
    .await;
    let stale = resolve_with_cache(&server, cache.path(), "chain-root").await;

    assert_eq!(
        stale, cold,
        "revalidating a stale cache resolves the same tree"
    );
    let arrivals = arrivals.lock().unwrap().clone();
    let first = |name: &str| {
        arrivals
            .iter()
            .find(|(arrived, _)| *arrived == name)
            .map_or_else(
                || panic!("{name} was revalidated: {arrivals:?}"),
                |(_, at)| *at,
            )
    };
    for name in ["chain-middle", "chain-leaf"] {
        let after_root = first(name).saturating_duration_since(first("chain-root"));
        assert!(
            after_root < std::time::Duration::from_millis(400),
            "{name}'s revalidation goes out before the root answers (after {after_root:?})"
        );
    }
    let requests = server.received_requests().await.unwrap();
    for (name, etag, _) in chain {
        let validators: Vec<_> = requests
            .iter()
            .filter(|request| request.url.path() == format!("/{name}"))
            .map(|request| {
                request
                    .headers
                    .get("if-none-match")
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned)
            })
            .collect();
        assert_eq!(
            validators,
            [Some(etag.to_owned())],
            "{name} is revalidated once, with its validator"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_cache_resolution_follows_a_changed_packument_not_its_expired_copy() {
    let server = wiremock::MockServer::start().await;
    let cache = tempfile::tempdir().unwrap();
    for (name, deps) in [
        ("changing-root", &[("old-child", "^1.0.0")][..]),
        ("old-child", &[][..]),
        ("new-child", &[][..]),
    ] {
        mount_packument(
            &server,
            name,
            &single_version_packument(name, deps),
            "\"v1\"",
        )
        .await;
    }
    assert_eq!(
        resolve_with_cache(&server, cache.path(), "changing-root").await,
        ["changing-root@1.0.0", "old-child@1.0.0"]
    );
    expire_metadata_cache(cache.path());

    // The root now depends on another package; its expired copy still names
    // the old one.
    server.reset().await;
    mount_packument(
        &server,
        "changing-root",
        &single_version_packument("changing-root", &[("new-child", "^1.0.0")]),
        "\"v2\"",
    )
    .await;
    for name in ["old-child", "new-child"] {
        mount_packument(
            &server,
            name,
            &single_version_packument(name, &[]),
            "\"v1\"",
        )
        .await;
    }

    assert_eq!(
        resolve_with_cache(&server, cache.path(), "changing-root").await,
        ["changing-root@1.0.0", "new-child@1.0.0"],
        "only answers that arrived decide the tree"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_cache_wave_runs_beside_demand_without_taking_its_packument_permits() {
    const LEAVES: [&str; 4] = ["wave-leaf-a", "wave-leaf-b", "wave-leaf-c", "wave-leaf-d"];
    let server = wiremock::MockServer::start().await;
    let cache = tempfile::tempdir().unwrap();
    let root_deps: Vec<(&str, &str)> = LEAVES.iter().map(|leaf| (*leaf, "^1.0.0")).collect();
    mount_packument(
        &server,
        "wave-root",
        &single_version_packument("wave-root", &root_deps),
        "\"root-1\"",
    )
    .await;
    for leaf in LEAVES {
        mount_packument(
            &server,
            leaf,
            &single_version_packument(leaf, &[]),
            "\"leaf-1\"",
        )
        .await;
    }
    let cold = resolve_with_cache_and_fanout(&server, cache.path(), "wave-root", 1).await;
    expire_metadata_cache(cache.path());

    // One packument permit, held by the root's revalidation for 800 ms.
    server.reset().await;
    let arrivals = Arc::default();
    mount_not_modified(
        &server,
        "wave-root",
        "\"root-1\"",
        std::time::Duration::from_millis(800),
        &arrivals,
    )
    .await;
    for leaf in LEAVES {
        mount_not_modified(
            &server,
            leaf,
            "\"leaf-1\"",
            std::time::Duration::ZERO,
            &arrivals,
        )
        .await;
    }
    let stale = resolve_with_cache_and_fanout(&server, cache.path(), "wave-root", 1).await;

    assert_eq!(stale, cold);
    let arrivals = arrivals.lock().unwrap().clone();
    let root_arrival = arrivals
        .iter()
        .find(|(name, _)| *name == "wave-root")
        .map(|(_, at)| *at)
        .expect("the root is revalidated");
    for leaf in LEAVES {
        let leaf_arrival = arrivals.iter().find(|(name, _)| *name == leaf).map_or_else(
            || panic!("{leaf} was revalidated: {arrivals:?}"),
            |(_, at)| *at,
        );
        let after_root = leaf_arrival.saturating_duration_since(root_arrival);
        assert!(
            after_root < std::time::Duration::from_millis(400),
            "{leaf} is revalidated while the root holds the only packument permit (after {after_root:?})"
        );
    }
}

/// Answer `name` the way npm does after `delay`: 304 to a request carrying
/// `etag`, the document otherwise, noting when each request arrived.
async fn mount_revalidated(
    server: &wiremock::MockServer,
    name: &'static str,
    document: serde_json::Value,
    etag: &'static str,
    delay: std::time::Duration,
    arrivals: &Arc<std::sync::Mutex<Vec<(&'static str, std::time::Instant)>>>,
) {
    let arrivals = Arc::clone(arrivals);
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path(format!("/{name}")))
        .respond_with(move |request: &wiremock::Request| {
            arrivals
                .lock()
                .unwrap()
                .push((name, std::time::Instant::now()));
            let revalidated = request
                .headers
                .get("if-none-match")
                .and_then(|value| value.to_str().ok())
                == Some(etag);
            let answer = if revalidated {
                wiremock::ResponseTemplate::new(304)
            } else {
                wiremock::ResponseTemplate::new(200).set_body_json(&document)
            };
            answer
                .insert_header("etag", etag)
                .insert_header("cache-control", "public, max-age=300")
                .set_delay(delay)
        })
        .mount(server)
        .await;
}

/// Cache a two-package chain with a cold resolve, expire it, and answer the
/// root's revalidation 800 ms late, so a dependency requested only after the
/// root's answer arrives visibly later than one the stale-cache wave started.
async fn stale_pair_with_held_root(
    server: &wiremock::MockServer,
    cache: &std::path::Path,
    root: &'static str,
    child: &'static str,
) -> Arc<std::sync::Mutex<Vec<(&'static str, std::time::Instant)>>> {
    mount_packument(
        server,
        root,
        &single_version_packument(root, &[(child, "^1.0.0")]),
        "\"root-1\"",
    )
    .await;
    mount_packument(
        server,
        child,
        &single_version_packument(child, &[]),
        "\"child-1\"",
    )
    .await;
    resolve_with_cache(server, cache, root).await;
    expire_metadata_cache(cache);
    server.reset().await;
    let arrivals = Arc::default();
    mount_revalidated(
        server,
        root,
        single_version_packument(root, &[(child, "^1.0.0")]),
        "\"root-1\"",
        std::time::Duration::from_millis(800),
        &arrivals,
    )
    .await;
    arrivals
}

fn first_arrival(
    arrivals: &Arc<std::sync::Mutex<Vec<(&'static str, std::time::Instant)>>>,
    name: &str,
) -> std::time::Instant {
    let arrivals = arrivals.lock().unwrap();
    arrivals
        .iter()
        .find(|(arrived, _)| *arrived == name)
        .map_or_else(
            || panic!("{name} was requested: {arrivals:?}"),
            |(_, at)| *at,
        )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_cache_wave_failure_leaves_demand_to_fetch_on_its_own() {
    let server = wiremock::MockServer::start().await;
    let cache = tempfile::tempdir().unwrap();
    let arrivals =
        stale_pair_with_held_root(&server, cache.path(), "failing-root", "failing-child").await;
    // The wave's revalidation of the child fails; demand's own succeeds.
    let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = Arc::clone(&attempts);
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/failing-child"))
        .respond_with(move |_: &wiremock::Request| {
            if seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                wiremock::ResponseTemplate::new(404)
            } else {
                wiremock::ResponseTemplate::new(304)
                    .insert_header("etag", "\"child-1\"")
                    .insert_header("cache-control", "public, max-age=300")
            }
        })
        .mount(&server)
        .await;

    let resolved = resolve_with_cache(&server, cache.path(), "failing-root").await;

    assert_eq!(resolved, ["failing-child@1.0.0", "failing-root@1.0.0"]);
    assert!(attempts.load(std::sync::atomic::Ordering::SeqCst) >= 2);
    drop(arrivals);
}

fn now_unix() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// Make the registry's last validation of every cached entry two hours old.
fn validated_two_hours_ago(cache: &std::path::Path) {
    lpm_registry::set_metadata_cache_validation_time(
        cache,
        std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 3600),
    );
}

/// A release age of `secs` whose cutoff is `secs` before now, as a command
/// starting now would have.
fn release_age_ending_now(secs: u64) -> ResolverPolicy {
    ResolverPolicy::with_cutoff_unix(secs, now_unix() - secs as i64, TrustPolicyMode::Off)
}

/// Resolve `root` (depending on `child` with `range`) under `policy` so the
/// cache holds what that policy reads, expire the cache two hours ago, and
/// leave the registry serving `root` and `child_now` (the child's document as
/// it stands now).
async fn cache_pair_under_policy_then_expire(
    server: &wiremock::MockServer,
    cache: &std::path::Path,
    (root, child, range): (&str, &str, &str),
    policy: &ResolverPolicy,
    child_now: Option<serde_json::Value>,
) {
    let root_document = single_version_packument(root, &[(child, range)]);
    let child_document = single_version_packument(child, &[]);
    mount_packument(server, root, &root_document, "\"root-1\"").await;
    mount_packument(server, child, &child_document, "\"child-1\"").await;
    resolve_with_cache_options(server, cache, root, 8, OverrideSet::empty(), policy.clone()).await;
    validated_two_hours_ago(cache);
    server.reset().await;
    mount_packument(server, root, &root_document, "\"root-1\"").await;
    let (child_document, child_etag) =
        child_now.map_or((child_document, "\"child-1\""), |now| (now, "\"child-2\""));
    mount_packument(server, child, &child_document, child_etag).await;
}

/// `name` with 1.0.0 published in 2025 and 1.1.0 published at `published_at`,
/// `latest` on 1.1.0, and `modified` at the later publication.
fn packument_with_a_second_release(name: &str, published_at: &str) -> serde_json::Value {
    serde_json::json!({
        "name": name,
        "modified": published_at,
        "dist-tags": { "latest": "1.1.0" },
        "versions": {
            "1.0.0": version_document_json(name, "1.0.0", &[]),
            "1.1.0": version_document_json(name, "1.1.0", &[])
        },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z", "1.1.0": published_at }
    })
}

async fn packument_requests(server: &wiremock::MockServer, name: &str) -> usize {
    let path = format!("/{name}");
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|request| request.url.path() == path)
        .count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn release_age_resolves_from_a_cache_the_registry_validated_within_its_window_without_requests()
 {
    let server = wiremock::MockServer::start().await;
    let cache = tempfile::tempdir().unwrap();
    let policy = release_age_ending_now(86_400);
    cache_pair_under_policy_then_expire(
        &server,
        cache.path(),
        ("window-root", "window-child", "^1.0.0"),
        &policy,
        None,
    )
    .await;

    let resolved = resolve_with_cache_options(
        &server,
        cache.path(),
        "window-root",
        8,
        OverrideSet::empty(),
        policy,
    )
    .await;

    assert_eq!(resolved, ["window-child@1.0.0", "window-root@1.0.0"]);
    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "a version missing from documents validated two hours ago would be inside a one-day release age"
    );
}

/// Resolve `root@range` from `server` under a one-day release age with the
/// given cutoff, failing the test if resolution doesn't end.
async fn resolve_under_release_age_with_deadline(
    server: &wiremock::MockServer,
    root: &str,
    range: &str,
    cutoff_unix: i64,
) -> Result<Vec<String>, ResolveError> {
    let client = Arc::new(
        RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(None),
    );
    let resolution = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        resolve_greedy_fused_with_cache_options_and_policy(
            client,
            HashMap::from([(root.to_string(), range.to_string())]),
            OverrideSet::empty(),
            RouteTable::from_mode_only(RouteMode::Direct),
            8,
            None,
            Arc::new(dashmap::DashMap::new()),
            true,
            true,
            ResolverPolicy::with_cutoff_unix(86_400, cutoff_unix, TrustPolicyMode::Off),
        ),
    )
    .await
    .expect("resolution ends");
    resolution.map(|result| {
        let mut resolved: Vec<String> = result
            .packages
            .iter()
            .map(|package| format!("{}@{}", package.package, package.version))
            .collect();
        resolved.sort();
        resolved
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn release_age_resolution_ends_when_the_registry_lists_no_release_times() {
    let server = wiremock::MockServer::start().await;
    mount_packument(
        &server,
        "timeless-root",
        &single_version_packument_without_times("timeless-root", &[("timeless-child", "^1.0.0")]),
        "\"r\"",
    )
    .await;
    mount_packument(
        &server,
        "timeless-child",
        &single_version_packument_without_times("timeless-child", &[]),
        "\"c\"",
    )
    .await;

    let resolved =
        resolve_under_release_age_with_deadline(&server, "timeless-root", "^1.0.0", 1_900_000_000)
            .await
            .expect("versions without publish times follow the missing-time rule");

    assert_eq!(resolved, ["timeless-child@1.0.0", "timeless-root@1.0.0"]);
    let requests = server.received_requests().await.unwrap().len();
    assert!(
        requests <= 8,
        "each package's release times are asked for once, not in a loop ({requests} requests)"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn release_age_revalidates_a_cache_the_registry_validated_before_its_window() {
    let server = wiremock::MockServer::start().await;
    let cache = tempfile::tempdir().unwrap();
    let policy = release_age_ending_now(3_600);
    cache_pair_under_policy_then_expire(
        &server,
        cache.path(),
        ("hour-root", "hour-child", "^1.0.0"),
        &policy,
        None,
    )
    .await;

    resolve_with_cache_options(
        &server,
        cache.path(),
        "hour-root",
        8,
        OverrideSet::empty(),
        policy,
    )
    .await;

    assert_eq!(packument_requests(&server, "hour-root").await, 1);
    assert_eq!(packument_requests(&server, "hour-child").await, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_release_age_keeps_transitive_packages_on_the_registry_lifetime() {
    let server = wiremock::MockServer::start().await;
    let cache = tempfile::tempdir().unwrap();
    let policy = ResolverPolicy::with_cutoff_unix_and_release_age_packages(
        86_400,
        now_unix() - 86_400,
        TrustPolicyMode::Off,
        [CanonicalKey::npm("scoped-root")],
    );
    cache_pair_under_policy_then_expire(
        &server,
        cache.path(),
        ("scoped-root", "scoped-child", "^1.0.0"),
        &policy,
        None,
    )
    .await;

    resolve_with_cache_options(
        &server,
        cache.path(),
        "scoped-root",
        8,
        OverrideSet::empty(),
        policy,
    )
    .await;

    assert_eq!(packument_requests(&server, "scoped-root").await, 0);
    assert_eq!(
        packument_requests(&server, "scoped-child").await,
        1,
        "the release age doesn't cover a transitive package, so neither does its window"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dist_tag_never_resolves_against_a_document_the_release_age_window_kept() {
    let server = wiremock::MockServer::start().await;
    let cache = tempfile::tempdir().unwrap();
    let policy = release_age_ending_now(86_400);
    cache_pair_under_policy_then_expire(
        &server,
        cache.path(),
        ("tagging-root", "tagged-child", "latest"),
        &policy,
        Some(packument_with_a_second_release(
            "tagged-child",
            "2025-02-01T00:00:00.000Z",
        )),
    )
    .await;

    let resolved = resolve_with_cache_options(
        &server,
        cache.path(),
        "tagging-root",
        8,
        OverrideSet::empty(),
        policy,
    )
    .await;

    assert_eq!(
        resolved,
        ["tagged-child@1.1.0", "tagging-root@1.0.0"],
        "dist-tags move without any version aging, so `latest` follows the registry"
    );
    assert_eq!(packument_requests(&server, "tagging-root").await, 0);
    assert_eq!(packument_requests(&server, "tagged-child").await, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_named_by_dist_tag_never_resolves_against_a_document_the_release_age_window_kept() {
    let server = wiremock::MockServer::start().await;
    let cache = tempfile::tempdir().unwrap();
    let policy = release_age_ending_now(86_400);
    let mut host = single_version_packument("peer-host", &[]);
    host["versions"]["1.0.0"]["peerDependencies"] = serde_json::json!({ "tagged-peer": "latest" });
    mount_packument(&server, "peer-host", &host, "\"host-1\"").await;
    mount_packument(
        &server,
        "tagged-peer",
        &single_version_packument("tagged-peer", &[]),
        "\"peer-1\"",
    )
    .await;
    resolve_with_cache_options(
        &server,
        cache.path(),
        "peer-host",
        8,
        OverrideSet::empty(),
        policy.clone(),
    )
    .await;
    validated_two_hours_ago(cache.path());
    server.reset().await;
    mount_packument(&server, "peer-host", &host, "\"host-1\"").await;
    mount_packument(
        &server,
        "tagged-peer",
        &packument_with_a_second_release("tagged-peer", "2025-02-01T00:00:00.000Z"),
        "\"peer-2\"",
    )
    .await;

    let resolved = resolve_with_cache_options(
        &server,
        cache.path(),
        "peer-host",
        8,
        OverrideSet::empty(),
        policy,
    )
    .await;

    assert_eq!(resolved, ["peer-host@1.0.0", "tagged-peer@1.1.0"]);
    assert_eq!(packument_requests(&server, "peer-host").await, 0);
    assert_eq!(packument_requests(&server, "tagged-peer").await, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_kept_document_picks_what_a_fresh_one_would_when_a_release_is_inside_the_age() {
    const CUTOFF: i64 = 1_748_736_000;
    let policy = ResolverPolicy::with_cutoff_unix(86_400, CUTOFF, TrustPolicyMode::Off);
    let child_now = packument_with_a_second_release("young-child", "2025-07-01T00:00:00.000Z");
    let server = wiremock::MockServer::start().await;
    let cache = tempfile::tempdir().unwrap();
    cache_pair_under_policy_then_expire(
        &server,
        cache.path(),
        ("young-root", "young-child", "^1.0.0"),
        &policy,
        Some(child_now.clone()),
    )
    .await;

    let kept = resolve_with_cache_options(
        &server,
        cache.path(),
        "young-root",
        8,
        OverrideSet::empty(),
        policy.clone(),
    )
    .await;
    assert!(server.received_requests().await.unwrap().is_empty());

    let fresh_server = wiremock::MockServer::start().await;
    mount_packument(
        &fresh_server,
        "young-root",
        &single_version_packument("young-root", &[("young-child", "^1.0.0")]),
        "\"root-1\"",
    )
    .await;
    mount_packument(&fresh_server, "young-child", &child_now, "\"child-2\"").await;
    let fresh_cache = tempfile::tempdir().unwrap();
    let fresh = resolve_with_cache_options(
        &fresh_server,
        fresh_cache.path(),
        "young-root",
        8,
        OverrideSet::empty(),
        policy,
    )
    .await;

    assert_eq!(kept, fresh, "1.1.0 is inside the release age either way");
    assert_eq!(kept, ["young-child@1.0.0", "young-root@1.0.0"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_latest_move_reaches_a_kept_document_only_once_its_window_ends() {
    let policy = release_age_ending_now(86_400);
    let root = single_version_packument("rollback-root", &[("rollback-child", "^1.0.0")]);
    let before = packument_with_a_second_release("rollback-child", "2025-02-01T00:00:00.000Z");
    let mut rolled_back = before.clone();
    rolled_back["dist-tags"]["latest"] = serde_json::json!("1.0.0");
    let mut picks = Vec::with_capacity(2);
    for validated_ago in [2 * 3600, 2 * 24 * 3600] {
        let server = wiremock::MockServer::start().await;
        let cache = tempfile::tempdir().unwrap();
        mount_packument(&server, "rollback-root", &root, "\"root-1\"").await;
        mount_packument(&server, "rollback-child", &before, "\"child-1\"").await;
        resolve_with_cache_options(
            &server,
            cache.path(),
            "rollback-root",
            8,
            OverrideSet::empty(),
            policy.clone(),
        )
        .await;
        lpm_registry::set_metadata_cache_validation_time(
            cache.path(),
            std::time::SystemTime::now() - std::time::Duration::from_secs(validated_ago),
        );
        server.reset().await;
        mount_packument(&server, "rollback-root", &root, "\"root-1\"").await;
        mount_packument(&server, "rollback-child", &rolled_back, "\"child-2\"").await;
        picks.push(
            resolve_with_cache_options(
                &server,
                cache.path(),
                "rollback-root",
                8,
                OverrideSet::empty(),
                policy.clone(),
            )
            .await,
        );
    }

    assert_eq!(
        picks,
        [
            ["rollback-child@1.1.0", "rollback-root@1.0.0"],
            ["rollback-child@1.0.0", "rollback-root@1.0.0"],
        ],
        "within its window a kept document still prefers the `latest` it recorded"
    );
}

/// Serve `document` the way registry.npmjs.org does: the abbreviated
/// document carries no `time`, the full one does.
async fn mount_npm_documents(server: &wiremock::MockServer, document: &serde_json::Value) {
    let name = document["name"].as_str().unwrap();
    let mut abbreviated = document.clone();
    abbreviated.as_object_mut().unwrap().remove("time");
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path(format!("/{name}")))
        .and(wiremock::matchers::header(
            "accept",
            "application/vnd.npm.install-v1+json",
        ))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .insert_header("cache-control", "public, max-age=300")
                .set_body_json(abbreviated),
        )
        .mount(server)
        .await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path(format!("/{name}")))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .insert_header("cache-control", "public, max-age=300")
                .set_body_json(document),
        )
        .mount(server)
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_kept_document_dates_its_versions_from_the_expired_release_times_of_the_same_revision() {
    const CUTOFF: i64 = 1_748_736_000;
    let policy = ResolverPolicy::with_cutoff_unix(86_400, CUTOFF, TrustPolicyMode::Off);
    let server = wiremock::MockServer::start().await;
    let cache = tempfile::tempdir().unwrap();
    mount_npm_documents(
        &server,
        &packument_with_a_second_release("dated-root", "2025-07-01T00:00:00.000Z"),
    )
    .await;
    let cold = resolve_with_cache_options(
        &server,
        cache.path(),
        "dated-root",
        8,
        OverrideSet::empty(),
        policy.clone(),
    )
    .await;
    assert!(
        packument_requests(&server, "dated-root").await > 1,
        "the abbreviated document carries no publish times, so the cold resolve reads them"
    );
    validated_two_hours_ago(cache.path());
    server.reset().await;

    let kept = resolve_with_cache_options(
        &server,
        cache.path(),
        "dated-root",
        8,
        OverrideSet::empty(),
        policy,
    )
    .await;

    assert_eq!(cold, ["dated-root@1.0.0"]);
    assert_eq!(kept, cold, "1.1.0 stays inside the release age");
    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "release times recorded for the kept document's revision answer without a request"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_cache_wave_leaves_release_age_packages_to_demand() {
    let server = wiremock::MockServer::start().await;
    let cache = tempfile::tempdir().unwrap();
    let arrivals =
        stale_pair_with_held_root(&server, cache.path(), "aged-root", "aged-child").await;
    mount_revalidated(
        &server,
        "aged-child",
        single_version_packument("aged-child", &[]),
        "\"child-1\"",
        std::time::Duration::ZERO,
        &arrivals,
    )
    .await;

    resolve_with_cache_options(
        &server,
        cache.path(),
        "aged-root",
        8,
        OverrideSet::empty(),
        ResolverPolicy::with_cutoff_unix(86_400, 1_900_000_000, TrustPolicyMode::Off),
    )
    .await;

    let after_root = first_arrival(&arrivals, "aged-child")
        .saturating_duration_since(first_arrival(&arrivals, "aged-root"));
    assert!(
        after_root >= std::time::Duration::from_millis(600),
        "a release-age package is revalidated by demand, with its policy permits (after {after_root:?})"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_cache_wave_leaves_overridden_packages_to_demand() {
    let server = wiremock::MockServer::start().await;
    let cache = tempfile::tempdir().unwrap();
    let arrivals =
        stale_pair_with_held_root(&server, cache.path(), "overriding-root", "overridden-child")
            .await;
    mount_revalidated(
        &server,
        "overridden-child",
        single_version_packument("overridden-child", &[]),
        "\"child-1\"",
        std::time::Duration::ZERO,
        &arrivals,
    )
    .await;

    resolve_with_cache_options(
        &server,
        cache.path(),
        "overriding-root",
        8,
        override_set("overridden-child", "1.0.0"),
        ResolverPolicy::default(),
    )
    .await;

    let after_root = first_arrival(&arrivals, "overridden-child")
        .saturating_duration_since(first_arrival(&arrivals, "overriding-root"));
    assert!(
        after_root >= std::time::Duration::from_millis(600),
        "an override decides what demand asks for, so the wave leaves it alone (after {after_root:?})"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn release_age_blocks_a_version_missing_from_a_time_map_older_than_its_packument() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, ResponseTemplate};

    let server = wiremock::MockServer::start().await;
    // The packument lists 2.0.0, published after the copy of the full
    // document that answers the release-time read.
    Mock::given(method("GET"))
        .and(path("/racing-pkg"))
        .and(header("accept", "application/vnd.npm.install-v1+json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "racing-pkg",
            "modified": "2025-06-30T00:00:00.000Z",
            "dist-tags": { "latest": "2.0.0" },
            "versions": {
                "1.0.0": version_document_json("racing-pkg", "1.0.0", &[]),
                "2.0.0": version_document_json("racing-pkg", "2.0.0", &[])
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/racing-pkg"))
        .and(header("accept", "application/json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "racing-pkg",
            "versions": {
                "1.0.0": version_document_json("racing-pkg", "1.0.0", &[])
            },
            "time": {
                "modified": "2025-01-01T00:00:00.000Z",
                "1.0.0": "2025-01-01T00:00:00.000Z"
            }
        })))
        .mount(&server)
        .await;

    // Cutoff 2025-03-01: after the time map, before the packument changed.
    let resolved =
        resolve_under_release_age_with_deadline(&server, "racing-pkg", ">=1.0.0", 1_740_787_200)
            .await
            .expect("the older version resolves");

    assert_eq!(
        resolved,
        ["racing-pkg@1.0.0"],
        "a version the older time map can't date is too new, not merely undated"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn release_age_blocks_a_version_missing_from_a_time_map_when_the_packument_carries_no_modified()
 {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, ResponseTemplate};

    let server = wiremock::MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/undated-mirror"))
        .and(header("accept", "application/vnd.npm.install-v1+json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "undated-mirror",
            "dist-tags": { "latest": "2.0.0" },
            "versions": {
                "1.0.0": version_document_json("undated-mirror", "1.0.0", &[]),
                "2.0.0": version_document_json("undated-mirror", "2.0.0", &[])
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/undated-mirror"))
        .and(header("accept", "application/json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "undated-mirror",
            "versions": {
                "1.0.0": version_document_json("undated-mirror", "1.0.0", &[])
            },
            "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
        })))
        .mount(&server)
        .await;

    let resolved = resolve_under_release_age_with_deadline(
        &server,
        "undated-mirror",
        ">=1.0.0",
        1_900_000_000,
    )
    .await
    .expect("the dated version resolves");

    assert_eq!(
        resolved,
        ["undated-mirror@1.0.0"],
        "with no modified to compare, a version the map can't date is still too new"
    );
}

#[test]
fn metadata_commits_in_arrival_order_unless_a_policy_judges_whole_subtrees() {
    let default_policy = ResolverPolicy::default();
    assert!(commit_in_arrival_order_with(&default_policy, None));
    assert!(commit_in_arrival_order_with(
        &default_policy,
        Some("arrival")
    ));
    assert!(!commit_in_arrival_order_with(
        &default_policy,
        Some("request")
    ));

    let release_age_everywhere = ResolverPolicy::new(86_400, TrustPolicyMode::Off);
    assert!(!commit_in_arrival_order_with(&release_age_everywhere, None));

    let release_age_for_listed_packages =
        ResolverPolicy::new_with_release_age_excludes_and_packages(
            86_400,
            TrustPolicyMode::Off,
            std::iter::empty(),
            [CanonicalKey::npm("listed")],
        );
    assert!(commit_in_arrival_order_with(
        &release_age_for_listed_packages,
        None
    ));

    let no_downgrade = ResolverPolicy::new(0, TrustPolicyMode::NoDowngrade);
    assert!(!commit_in_arrival_order_with(&no_downgrade, None));
}

/// A registry that answers every package document after a delay drawn from
/// `seed`, so each seed changes the order metadata answers arrive in.
struct SeededDelayRegistry {
    seed: u64,
    packuments: HashMap<String, serde_json::Value>,
    /// Older documents answered on a package's first read only, as a cache
    /// that predates a release would.
    first_reads: HashMap<String, serde_json::Value>,
    served: Mutex<std::collections::HashSet<String>>,
}

impl SeededDelayRegistry {
    fn delay_for(&self, path: &str, accept: &str) -> Duration {
        let mut hash = self.seed ^ 0xcbf2_9ce4_8422_2325;
        for byte in path.bytes().chain(accept.bytes()) {
            hash = (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
        }
        hash = (hash ^ (hash >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        hash = (hash ^ (hash >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        Duration::from_millis((hash ^ (hash >> 31)) % 30)
    }
}

impl wiremock::Respond for SeededDelayRegistry {
    fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
        let path = request.url.path();
        let accept = request
            .headers
            .get("accept")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        let delay = self.delay_for(path, accept);
        let not_found = wiremock::ResponseTemplate::new(404).set_delay(delay);
        let mut segments = path.trim_start_matches('/').splitn(2, '/');
        let name = segments.next().unwrap_or_default();
        let first_read = self.first_reads.get(name).filter(|_| {
            self.served
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(format!("{name}\0{accept}"))
        });
        let Some(packument) = first_read.or_else(|| self.packuments.get(name)) else {
            return not_found;
        };
        let body = match segments.next() {
            None => packument.clone(),
            Some(selector) => {
                let version = packument["dist-tags"]
                    .get(selector)
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(selector);
                match packument["versions"].get(version) {
                    Some(document) => document.clone(),
                    None => return not_found,
                }
            }
        };
        wiremock::ResponseTemplate::new(200)
            .set_delay(delay)
            .set_body_json(body)
    }
}

fn seeded_packument(
    name: &str,
    latest: &str,
    versions: &[(&str, serde_json::Value)],
) -> serde_json::Value {
    let mut documents = serde_json::Map::new();
    let mut times = serde_json::Map::new();
    for (index, (version, fields)) in versions.iter().enumerate() {
        let mut document = serde_json::json!({
            "name": name,
            "version": version,
            "dist": {
                "tarball": format!("https://example.invalid/{name}-{version}.tgz"),
                "integrity": format!("sha512-{name}-{version}")
            }
        });
        if let (Some(document), Some(fields)) = (document.as_object_mut(), fields.as_object()) {
            document.extend(fields.clone());
        }
        documents.insert((*version).to_string(), document);
        times.insert(
            (*version).to_string(),
            serde_json::Value::String(format!("2025-01-{:02}T00:00:00.000Z", index + 1)),
        );
    }
    serde_json::json!({
        "name": name,
        "dist-tags": { "latest": latest },
        "versions": documents,
        "time": times
    })
}

/// Duplicate versions, a root-declared package reached transitively at a
/// compatible and an incompatible range, exact pins next to ranges, an
/// optional dependency, auto-installed peers, a peer met by one of two
/// versions in the graph, a peer conflict whose unsatisfied consumers come
/// from different parents, an override hitting two natural versions under
/// different parents and another hit by two parents at the same version, a
/// document that gains versions after its first read, an alias, an optional
/// dependency no platform here can install, and a package reached through
/// both an optional and a required path.
fn order_sensitive_registry() -> HashMap<String, serde_json::Value> {
    use serde_json::json;
    let deep_y_any = json!({ "dependencies": { "deep-y": "^1.0.0" } });
    [
        seeded_packument(
            "app-a",
            "1.0.0",
            &[(
                "1.0.0",
                json!({
                    "dependencies": {
                        "shared-util": "^1.0.0",
                        "left-pad": "1.0.0",
                        "deep-x": "^2.0.0",
                        "react": "^18.0.0",
                        "plugin-p": "^1.0.0",
                        "plugin-q2": "^1.0.0",
                        "plugin-z": "^1.0.0",
                        "pinned-z": "1.0.0",
                        "gaining": "^1.0.0",
                        "tied": "^1.0.0"
                    },
                    "optionalDependencies": {
                        "native-opt": "^1.0.0",
                        "aix-only": "^1.0.0",
                        "both-paths": "^1.0.0"
                    }
                }),
            )],
        ),
        seeded_packument(
            "app-b",
            "1.2.0",
            &[
                ("1.0.0", json!({})),
                (
                    "1.2.0",
                    json!({
                        "dependencies": {
                            "left-pad": "^1.0.0",
                            "shared-util": "^1.2.0",
                            "deep-x": "~2.0.0",
                            "plugin-p2": "^1.0.0",
                            "plugin-q": "^1.0.0",
                            "pinned-z": "^2.0.0",
                            "gaining": "^2.0.0",
                            "aliased-pad": "npm:left-pad@^1.0.0",
                            "both-paths": "^1.0.0",
                            "tied": "^1.0.0"
                        },
                        "peerDependencies": { "react": "^18.0.0", "react-dom": "^18.0.0" }
                    }),
                ),
            ],
        ),
        seeded_packument(
            "shared-util",
            "1.2.0",
            &[
                ("1.0.0", deep_y_any.clone()),
                ("1.1.0", deep_y_any.clone()),
                ("1.1.5", deep_y_any.clone()),
                ("1.2.0", json!({ "dependencies": { "deep-y": "~1.2.0" } })),
            ],
        ),
        seeded_packument(
            "deep-x",
            "2.1.0",
            &[
                ("2.0.0", json!({ "dependencies": { "deep-y": "1.0.0" } })),
                ("2.1.0", deep_y_any),
            ],
        ),
        seeded_packument(
            "deep-y",
            "1.4.0",
            &[
                ("1.0.0", json!({})),
                ("1.2.0", json!({})),
                ("1.4.0", json!({})),
            ],
        ),
        seeded_packument(
            "left-pad",
            "1.3.0",
            &[("1.0.0", json!({})), ("1.3.0", json!({}))],
        ),
        seeded_packument(
            "react",
            "19.0.0",
            &[
                ("18.2.0", json!({})),
                ("18.3.1", json!({})),
                ("19.0.0", json!({})),
            ],
        ),
        seeded_packument(
            "react-dom",
            "19.0.0",
            &[
                (
                    "18.3.1",
                    json!({ "peerDependencies": { "react": "^18.3.1" } }),
                ),
                (
                    "19.0.0",
                    json!({ "peerDependencies": { "react": "^19.0.0" } }),
                ),
            ],
        ),
        seeded_packument(
            "plugin-p",
            "1.0.0",
            &[(
                "1.0.0",
                json!({ "peerDependencies": { "styled": "^5.0.0" } }),
            )],
        ),
        seeded_packument(
            "plugin-p2",
            "1.0.0",
            &[(
                "1.0.0",
                json!({ "peerDependencies": { "styled": "~5.3.0" } }),
            )],
        ),
        seeded_packument(
            "plugin-q",
            "1.0.0",
            &[(
                "1.0.0",
                json!({ "peerDependencies": { "styled": "^6.0.0" } }),
            )],
        ),
        seeded_packument(
            "plugin-q2",
            "1.0.0",
            &[(
                "1.0.0",
                json!({ "peerDependencies": { "styled": "~6.1.0" } }),
            )],
        ),
        seeded_packument(
            "pinned-z",
            "2.1.0",
            &[
                ("1.0.0", json!({})),
                ("1.5.0", json!({})),
                ("2.0.0", json!({})),
                ("2.1.0", json!({})),
            ],
        ),
        seeded_packument(
            "plugin-z",
            "1.0.0",
            &[(
                "1.0.0",
                json!({ "peerDependencies": { "deep-x": "^2.0.0" } }),
            )],
        ),
        seeded_packument(
            "styled",
            "6.1.0",
            &[("5.3.0", json!({})), ("6.1.0", json!({}))],
        ),
        seeded_packument(
            "gaining",
            "2.0.0",
            &[
                ("1.0.0", json!({})),
                ("1.1.0", json!({})),
                ("2.0.0", json!({})),
            ],
        ),
        seeded_packument("aix-only", "1.0.0", &[("1.0.0", json!({ "os": ["aix"] }))]),
        seeded_packument(
            "both-paths",
            "1.0.0",
            &[("1.0.0", json!({ "dependencies": { "deep-y": "^1.0.0" } }))],
        ),
        seeded_packument(
            "tied",
            "1.0.0",
            &[("1.0.0", json!({})), ("3.0.0", json!({}))],
        ),
        seeded_packument(
            "native-opt",
            "1.0.0",
            &[("1.0.0", json!({ "dependencies": { "deep-y": "^1.2.0" } }))],
        ),
    ]
    .into_iter()
    .map(|packument| {
        let name = packument["name"]
            .as_str()
            .expect("fixture packument has a name")
            .to_string();
        (name, packument)
    })
    .collect()
}

async fn resolve_order_sensitive_graph(
    seed: u64,
    arrival_order: bool,
    dependencies: &[(&str, &str)],
) -> Result<ResolveResult, ResolveError> {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(SeededDelayRegistry {
            seed,
            packuments: order_sensitive_registry(),
            first_reads: HashMap::from([(
                "gaining".to_string(),
                seeded_packument("gaining", "1.0.0", &[("1.0.0", serde_json::json!({}))]),
            )]),
            served: Mutex::new(std::collections::HashSet::new()),
        })
        .mount(&server)
        .await;
    resolve_fused_pass(
        Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        ),
        crate::resolve::RootDependencies::required(
            dependencies
                .iter()
                .map(|(name, range)| ((*name).to_string(), (*range).to_string()))
                .collect(),
        ),
        OverrideSet::parse(
            &HashMap::from([
                ("pinned-z".to_string(), "1.5.0".to_string()),
                ("tied".to_string(), "3.0.0".to_string()),
            ]),
            &HashMap::new(),
            &HashMap::new(),
        )
        .expect("fixture overrides parse"),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        Arc::new(dashmap::DashMap::new()),
        true,
        true,
        ResolverPolicy::default(),
        None,
        None,
        None,
        &mut PassMemory::default(),
        arrival_order,
    )
    .await
}

/// Everything about a resolution a lockfile or an install reads, keyed by
/// package identity rather than by resolver-local node ids.
fn resolved_graph_snapshot(result: &ResolveResult) -> Vec<String> {
    let identities: HashMap<lpm_common::ResolutionNodeId, String> = result
        .packages
        .iter()
        .map(|package| {
            (
                package.resolution_id,
                format!("{}@{}", package.package.canonical_name(), package.version),
            )
        })
        .collect();
    let targets = |edges: &HashMap<String, lpm_common::ResolutionNodeId>| {
        let mut named: Vec<String> = edges
            .iter()
            .map(|(local, id)| format!("{local}->{}", identities[id]))
            .collect();
        named.sort();
        named
    };
    let mut snapshot: Vec<String> = result
        .packages
        .iter()
        .map(|package| {
            let mut optional_dependencies: Vec<&String> =
                package.optional_dependencies.iter().collect();
            optional_dependencies.sort();
            let peers: Vec<String> = package
                .peers
                .iter()
                .map(|peer| format!("{peer:?}"))
                .collect();
            format!(
                "{}@{} optional={} dependencies={:?} targets={:?} peers={peers:?} peer_targets={:?} optional_dependencies={optional_dependencies:?}",
                package.package.canonical_name(),
                package.version,
                package.optional,
                package.dependencies,
                targets(&package.dependency_targets),
                targets(&package.peer_targets),
            )
        })
        .collect();
    snapshot.push(format!("ambient={:?}", result.ambient_peer_installs));
    snapshot.push(format!("conflicts={:?}", result.peer_conflicts));
    snapshot.push(format!("overrides={:?}", result.applied_overrides));
    let mut roots: Vec<String> = result
        .root_resolutions
        .iter()
        .map(|(name, resolution)| {
            format!(
                "root {name}->{} package={} version={}",
                identities[&resolution.target], resolution.package, resolution.version
            )
        })
        .collect();
    roots.sort();
    snapshot.extend(roots);
    snapshot
}

const ORDER_SENSITIVE_ROOTS: &[(&str, &str)] = &[
    ("app-a", "^1.0.0"),
    ("app-b", "^1.0.0"),
    ("react", "^18.0.0"),
    ("shared-util", "~1.1.0"),
];

#[tokio::test(flavor = "current_thread")]
async fn arrival_order_commit_builds_the_request_order_graph_under_seeded_response_timings() {
    let request_order = resolve_order_sensitive_graph(0, false, ORDER_SENSITIVE_ROOTS)
        .await
        .expect("order-sensitive fixture resolves in request order");
    let expected = resolved_graph_snapshot(&request_order);
    let packages: Vec<String> = request_order
        .packages
        .iter()
        .map(|package| format!("{}@{}", package.package.canonical_name(), package.version))
        .collect();
    for duplicated in [
        "left-pad@1.0.0",
        "left-pad@1.3.0",
        "deep-x@2.0.0",
        "deep-x@2.1.0",
    ] {
        assert!(
            packages.iter().any(|package| package == duplicated),
            "fixture must keep {duplicated} beside its other version: {packages:?}"
        );
    }
    assert!(
        packages
            .iter()
            .any(|package| package == "shared-util@1.1.5")
    );
    assert!(
        packages
            .iter()
            .any(|package| package == "shared-util@1.2.0")
    );
    assert!(packages.iter().any(|package| package == "native-opt@1.0.0"));
    assert!(
        request_order
            .ambient_peer_installs
            .iter()
            .any(|name| name == "react-dom"),
        "fixture must auto-install a peer: {:?}",
        request_order.ambient_peer_installs
    );
    assert!(
        request_order
            .peer_conflicts
            .iter()
            .any(|conflict| conflict.unsatisfied_consumers.len() >= 2),
        "fixture must report a styled peer conflict with consumers from both apps: {:?}",
        request_order.peer_conflicts
    );
    let overridden_from: std::collections::BTreeSet<_> = request_order
        .applied_overrides
        .iter()
        .map(|hit| hit.from_version.clone())
        .collect();
    assert!(
        overridden_from.len() >= 2,
        "fixture's override must hit more than one natural version: {:?}",
        request_order.applied_overrides
    );

    for duplicated in ["gaining@1.0.0", "gaining@2.0.0"] {
        assert!(
            packages.iter().any(|package| package == duplicated),
            "^1 keeps the first document's {duplicated}: {packages:?}"
        );
    }
    assert!(packages.iter().any(|package| package == "tied@3.0.0"));

    for seed in 1..5 {
        let request_order = resolve_order_sensitive_graph(seed, false, ORDER_SENSITIVE_ROOTS)
            .await
            .unwrap_or_else(|error| panic!("seed {seed} failed in request order: {error}"));
        assert_eq!(
            resolved_graph_snapshot(&request_order),
            expected,
            "seed {seed}: request order changed the resolved graph"
        );
    }
    for seed in 0..24 {
        let arrival = resolve_order_sensitive_graph(seed, true, ORDER_SENSITIVE_ROOTS)
            .await
            .unwrap_or_else(|error| panic!("seed {seed} failed in arrival order: {error}"));
        assert_eq!(
            resolved_graph_snapshot(&arrival),
            expected,
            "seed {seed}: arrival-order commit changed the resolved graph"
        );
    }
}

async fn selection_order_with_a_slow_first_root(arrival_order: bool) -> Vec<String> {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    for (name, dependencies, delay_ms) in [
        ("a-slow", &[][..], 1000),
        ("b-ready", &[("c-child", "^1.0.0")][..], 0),
        ("c-child", &[][..], 0),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/{name}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(metadata_json(name, dependencies))
                    .set_delay(Duration::from_millis(delay_ms)),
            )
            .mount(&server)
            .await;
    }
    let (selected_tx, mut selected_rx) = tokio::sync::mpsc::channel(16);
    resolve_fused_pass(
        Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        ),
        crate::resolve::RootDependencies::required(HashMap::from([
            ("a-slow".to_string(), "^1.0.0".to_string()),
            ("b-ready".to_string(), "^1.0.0".to_string()),
        ])),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        Arc::new(dashmap::DashMap::new()),
        true,
        true,
        ResolverPolicy::default(),
        Some(selected_tx),
        None,
        None,
        &mut PassMemory::default(),
        arrival_order,
    )
    .await
    .expect("slow-first fixture resolves");
    let mut selected = Vec::new();
    while let Ok(event) = selected_rx.try_recv() {
        selected.push(event.name);
    }
    selected
}

#[tokio::test(flavor = "current_thread")]
async fn arrival_order_selects_a_ready_subtree_before_an_earlier_slow_answer() {
    assert_eq!(
        selection_order_with_a_slow_first_root(true).await,
        ["b-ready", "c-child", "a-slow"],
        "arrival order must select b-ready and its child while a-slow is still answering"
    );
    assert_eq!(
        selection_order_with_a_slow_first_root(false)
            .await
            .first()
            .map(String::as_str),
        Some("a-slow"),
        "request order holds every later answer behind a-slow"
    );
}

/// The failure reported and the packages announced when two root ranges
/// can't be met, with their answers delayed as given, beside a root that
/// answers at once and comes first in request order.
async fn failure_with_root_delays(
    fine_delay_ms: u64,
    first_failure_delay_ms: u64,
    second_failure_delay_ms: u64,
) -> (String, Vec<String>) {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    for (name, delay_ms) in [
        ("a-fine", fine_delay_ms),
        ("b-unsatisfiable", first_failure_delay_ms),
        ("c-unsatisfiable", second_failure_delay_ms),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/{name}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(metadata_json(name, &[]))
                    .set_delay(Duration::from_millis(delay_ms)),
            )
            .mount(&server)
            .await;
    }
    let (selected_tx, mut selected_rx) = tokio::sync::mpsc::channel(16);
    let failure = resolve_greedy_fused_with_cache_options_policy_and_selected_events(
        Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        ),
        HashMap::from([
            ("a-fine".to_string(), "^1.0.0".to_string()),
            ("b-unsatisfiable".to_string(), "^9.0.0".to_string()),
            ("c-unsatisfiable".to_string(), "^9.0.0".to_string()),
        ]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        Arc::new(dashmap::DashMap::new()),
        true,
        true,
        ResolverPolicy::default(),
        Some(selected_tx),
    )
    .await
    .err()
    .expect("no version satisfies either failing root range")
    .to_string();
    let mut selected = Vec::new();
    while let Ok(event) = selected_rx.try_recv() {
        selected.push(event.name);
    }
    (failure, selected)
}

#[tokio::test(flavor = "current_thread")]
async fn a_failed_resolution_reports_the_failure_request_order_reaches_first_whichever_answers_first()
 {
    let (first_answers_first, first_announced) = failure_with_root_delays(0, 50, 600).await;
    let (second_answers_first, second_announced) = failure_with_root_delays(0, 600, 50).await;

    assert!(
        first_answers_first.contains("b-unsatisfiable"),
        "request order reaches b-unsatisfiable first: {first_answers_first}"
    );
    assert_eq!(
        second_answers_first, first_answers_first,
        "the reported failure must not depend on which answer arrived first"
    );
    for announced in [first_announced, second_announced] {
        assert_eq!(
            announced,
            ["a-fine"],
            "the request-order rerun must not announce a selection again"
        );
    }
    let (fine_answers_last, never_announced) = failure_with_root_delays(600, 0, 50).await;
    assert_eq!(fine_answers_last, first_answers_first);
    assert!(
        never_announced.is_empty(),
        "a-fine answered after the first pass failed, and the rerun announces nothing: \
         {never_announced:?}"
    );
}

/// The failure reported when `a-unsatisfiable` has no matching version and
/// `b-missing` doesn't exist, with each answer delayed as given, and how many
/// times `b-missing` was requested.
async fn mixed_failure_with_root_delays(
    unsatisfiable_delay_ms: u64,
    missing_delay_ms: u64,
) -> (String, usize) {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/a-unsatisfiable"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(metadata_json("a-unsatisfiable", &[]))
                .set_delay(Duration::from_millis(unsatisfiable_delay_ms)),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/b-missing"))
        .respond_with(ResponseTemplate::new(404).set_delay(Duration::from_millis(missing_delay_ms)))
        .mount(&server)
        .await;
    let failure = resolve_greedy_fused(
        Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        ),
        HashMap::from([
            ("a-unsatisfiable".to_string(), "^9.0.0".to_string()),
            ("b-missing".to_string(), "^1.0.0".to_string()),
        ]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        true,
    )
    .await
    .err()
    .expect("neither root resolves")
    .to_string();
    let missing_requests = server
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|request| request.url.path() == "/b-missing")
        .count();
    (failure, missing_requests)
}

#[tokio::test(flavor = "current_thread")]
async fn the_request_order_rerun_replays_a_missing_package_instead_of_asking_again() {
    for (unsatisfiable_delay_ms, missing_delay_ms) in [(600, 0), (0, 600)] {
        let (failure, missing_requests) =
            mixed_failure_with_root_delays(unsatisfiable_delay_ms, missing_delay_ms).await;
        assert!(
            failure.contains("a-unsatisfiable") || failure.contains("b-missing"),
            "{failure}"
        );
        assert!(
            missing_requests <= 1,
            "unsatisfiable_delay={unsatisfiable_delay_ms}: the rerun replays the 404 instead of \
             asking again: {missing_requests} requests"
        );
    }
}

#[test]
fn a_request_order_rerun_never_turns_a_failed_resolution_into_a_graph() {
    let arrival = || ResolveError::NoSolution("arrival order".to_string());
    let request_order = ResolveError::NoSolution("request order".to_string());

    assert!(matches!(
        failure_after_request_order_rerun(arrival(), Ok::<(), _>(()), true),
        ResolveError::NoSolution(reported) if reported == "arrival order"
    ));
    assert!(matches!(
        failure_after_request_order_rerun(arrival(), Err::<(), _>(request_order.clone()), true),
        ResolveError::NoSolution(reported) if reported == "request order"
    ));
    assert!(
        matches!(
            failure_after_request_order_rerun(arrival(), Err::<(), _>(request_order), false),
            ResolveError::NoSolution(reported) if reported == "arrival order"
        ),
        "a rerun that met a failure the first pass hadn't doesn't replace its failure"
    );
    assert!(matches!(
        failure_after_request_order_rerun(
            arrival(),
            Err::<(), _>(ResolveError::Cancelled("interrupted".to_string())),
            true
        ),
        ResolveError::NoSolution(reported) if reported == "arrival order"
    ));
}

#[test]
fn failures_that_can_follow_arrival_order_rerun_and_transient_or_fixed_point_ones_return_at_once() {
    let http = |status| ResolveError::Registry {
        package: "pkg".to_string(),
        edge: None,
        failure: crate::RegistryFetchFailure::Http(Box::new(lpm_common::RegistryHttpError {
            status,
            registry: "https://registry.npmjs.org".to_string(),
            registry_kind: lpm_common::RegistryKind::Npm,
            code: None,
            message: String::new(),
            message_from_registry: false,
            body_kind: lpm_common::RegistryBodyKind::Empty,
            request_id: None,
            retry_after_secs: None,
            notice: None,
            subject: None,
            note: None,
        })),
    };
    let registry = |failure| ResolveError::Registry {
        package: "pkg".to_string(),
        edge: None,
        failure,
    };

    let resolution = |kind| {
        ResolveError::Resolution(Box::new(ResolutionErrorContext {
            package: "pkg".to_string(),
            requested: "^1.0.0".to_string(),
            dependency: "pkg".to_string(),
            required_by: None,
            kind,
            reason: String::new(),
            available_versions: None,
            newest_version: None,
            derivation: None,
        }))
    };

    for rerun in [
        resolution(ResolutionFailureKind::NoMatchingVersion),
        resolution(ResolutionFailureKind::PolicyBlocked),
        ResolveError::NoSolution("conflict".to_string()),
        ResolveError::DependencyFetch {
            package: "pkg".to_string(),
            version: "1.0.0".to_string(),
            detail: "invalid range".to_string(),
        },
        ResolveError::PackageNotFound {
            package: "pkg".to_string(),
            detail: String::new(),
        },
        resolution(ResolutionFailureKind::FetchFailed),
        http(403),
        http(404),
    ] {
        assert!(rerun_failure_in_request_order(&rerun), "{rerun:?}");
    }
    for immediate in [
        ResolveError::PeerConflict {
            canonical: "peer".to_string(),
            requirements: Vec::new(),
        },
        ResolveError::Cancelled("interrupted".to_string()),
        ResolveError::Internal("bug".to_string()),
        http(408),
        http(429),
        http(503),
        registry(crate::RegistryFetchFailure::Network("reset".to_string())),
        registry(crate::RegistryFetchFailure::AuthRequired),
        registry(crate::RegistryFetchFailure::CiReadExchangeFailed(
            "token audience mismatch".to_string(),
        )),
        registry(crate::RegistryFetchFailure::RateLimited {
            retry_after_secs: 1,
        }),
    ] {
        assert!(!rerun_failure_in_request_order(&immediate), "{immediate:?}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_failed_resolution_refreshes_a_missing_range_once_across_its_request_order_rerun() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/stale-range"))
        .respond_with(ResponseTemplate::new(200).set_body_json(metadata_json("stale-range", &[])))
        // The first read, then one refresh past the cache for the missing range.
        .expect(2)
        .mount(&server)
        .await;

    let failure = resolve_greedy_fused(
        Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        ),
        HashMap::from([("stale-range".to_string(), "^2.0.0".to_string())]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        true,
    )
    .await
    .err()
    .expect("no published version satisfies ^2.0.0");

    assert!(
        rerun_failure_in_request_order(&failure),
        "a missing range is decided from arrived metadata: {failure:?}"
    );
}

/// `a-optional-parent` lists `shared` under optionalDependencies and
/// `b-required-parent` under dependencies; `shared` depends on `missing`,
/// which the registry doesn't have. Resolves with the given commit order and
/// with `a-optional-parent` answering after `delay_optional_ms`.
async fn resolve_shared_dependency_reached_optionally_first(
    arrival_order: bool,
    delay_optional_ms: u64,
    with_required_parent: bool,
) -> Result<ResolveResult, ResolveError> {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let manifests = [
        (
            "a-optional-parent",
            serde_json::json!({ "optionalDependencies": { "shared": "1.0.0" } }),
            delay_optional_ms,
        ),
        (
            "b-required-parent",
            serde_json::json!({ "dependencies": { "shared": "1.0.0" } }),
            0,
        ),
        (
            "shared",
            serde_json::json!({ "dependencies": { "missing": "^1.0.0" } }),
            0,
        ),
    ];
    for (name, fields, delay_ms) in manifests {
        let packument = seeded_packument(name, "1.0.0", &[("1.0.0", fields)]);
        Mock::given(method("GET"))
            .and(path(format!("/{name}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(packument.clone())
                    .set_delay(Duration::from_millis(delay_ms)),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/{name}/1.0.0")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(packument["versions"]["1.0.0"].clone())
                    .set_delay(Duration::from_millis(delay_ms)),
            )
            .mount(&server)
            .await;
    }
    resolve_fused_pass(
        Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        ),
        crate::resolve::RootDependencies::required(
            std::iter::once("a-optional-parent")
                .chain(with_required_parent.then_some("b-required-parent"))
                .map(|name| (name.to_string(), "^1.0.0".to_string()))
                .collect(),
        ),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        Arc::new(dashmap::DashMap::new()),
        true,
        true,
        ResolverPolicy::default(),
        None,
        None,
        None,
        &mut PassMemory::default(),
        arrival_order,
    )
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn a_required_package_reached_through_an_optional_parent_first_still_needs_its_dependencies()
{
    for (arrival_order, delay_optional_ms) in [(false, 0), (true, 0), (true, 150)] {
        let failure = resolve_shared_dependency_reached_optionally_first(
            arrival_order,
            delay_optional_ms,
            true,
        )
        .await
        .err()
        .unwrap_or_else(|| {
            panic!(
                "arrival_order={arrival_order} delay={delay_optional_ms}: `shared` is required \
                 through b-required-parent, so its missing dependency must fail the resolution"
            )
        });
        assert!(
            failure.to_string().contains("missing"),
            "arrival_order={arrival_order} delay={delay_optional_ms}: {failure}"
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn an_optional_subtree_that_stays_optional_still_tolerates_a_missing_dependency() {
    for arrival_order in [false, true] {
        let result = resolve_shared_dependency_reached_optionally_first(arrival_order, 0, false)
            .await
            .unwrap_or_else(|error| {
                panic!("arrival_order={arrival_order}: nothing requires `shared`: {error}")
            });
        let shared = result
            .packages
            .iter()
            .find(|package| package.package.canonical_name() == "shared")
            .expect("the optional subtree still resolves `shared`");
        assert!(shared.optional, "`shared` stays optional");
        assert!(
            !result
                .packages
                .iter()
                .any(|package| package.package.canonical_name() == "missing")
        );
    }
}

/// Answers `x` with only 1.0.0 the first time and with 1.0.0, 1.1.0 and
/// 2.0.0 after, as a cached document and the registry's current one would.
struct DocumentThatGainsVersions {
    requests: AtomicUsize,
}

impl wiremock::Respond for DocumentThatGainsVersions {
    fn respond(&self, _request: &wiremock::Request) -> wiremock::ResponseTemplate {
        let versions: &[&str] = if self.requests.fetch_add(1, Ordering::SeqCst) == 0 {
            &["1.0.0"]
        } else {
            &["1.0.0", "1.1.0", "2.0.0"]
        };
        let latest = versions.last().copied().unwrap_or("1.0.0");
        let versions: Vec<(&str, serde_json::Value)> = versions
            .iter()
            .map(|version| (*version, serde_json::json!({})))
            .collect();
        wiremock::ResponseTemplate::new(200).set_body_json(seeded_packument("x", latest, &versions))
    }
}

async fn versions_of_x_after_a_refresh(
    arrival_order: bool,
    p1_delay_ms: u64,
    p2_delay_ms: u64,
) -> Vec<(String, String)> {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/x"))
        .respond_with(DocumentThatGainsVersions {
            requests: AtomicUsize::new(0),
        })
        .mount(&server)
        .await;
    for (name, range, delay_ms) in [("p1", "^1.0.0", p1_delay_ms), ("p2", "^2.0.0", p2_delay_ms)] {
        Mock::given(method("GET"))
            .and(path(format!("/{name}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(metadata_json(name, &[("x", range)]))
                    .set_delay(Duration::from_millis(delay_ms)),
            )
            .mount(&server)
            .await;
    }
    let result = resolve_fused_pass(
        Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(None),
        ),
        crate::resolve::RootDependencies::required(HashMap::from([
            ("p1".to_string(), "^1.0.0".to_string()),
            ("p2".to_string(), "^1.0.0".to_string()),
        ])),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        Arc::new(dashmap::DashMap::new()),
        true,
        true,
        ResolverPolicy::default(),
        None,
        None,
        None,
        &mut PassMemory::default(),
        arrival_order,
    )
    .await
    .expect("both ranges resolve once x is refreshed");
    let mut edges: Vec<(String, String)> = result
        .packages
        .iter()
        .filter(|package| matches!(package.package.canonical_name().as_str(), "p1" | "p2"))
        .flat_map(|package| {
            package
                .dependencies
                .iter()
                .map(|(_, version)| (package.package.canonical_name(), version.clone()))
                .collect::<Vec<_>>()
        })
        .collect();
    edges.sort();
    edges
}

#[tokio::test(flavor = "current_thread")]
async fn a_refresh_for_one_range_never_changes_the_version_another_range_already_had() {
    let expected = vec![
        ("p1".to_string(), "1.0.0".to_string()),
        ("p2".to_string(), "2.0.0".to_string()),
    ];
    for arrival_order in [false, true] {
        for (p1_delay_ms, p2_delay_ms) in [(0, 150), (150, 0)] {
            assert_eq!(
                versions_of_x_after_a_refresh(arrival_order, p1_delay_ms, p2_delay_ms).await,
                expected,
                "arrival_order={arrival_order} p1_delay={p1_delay_ms} p2_delay={p2_delay_ms}: \
                 ^1 resolves against the document it was satisfied by, whoever triggered the refresh"
            );
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn required_promotion_reaches_dependencies_queued_through_an_optional_parent() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    for arrival_order in [false, true] {
        let server = MockServer::start().await;
        let manifests = [
            (
                "a-optional-parent",
                serde_json::json!({ "optionalDependencies": { "shared": "1.0.0" } }),
                0,
            ),
            (
                "b-required-parent",
                serde_json::json!({ "dependencies": { "shared": "1.0.0" } }),
                300,
            ),
            (
                "shared",
                serde_json::json!({ "dependencies": { "middle": "^1.0.0" } }),
                0,
            ),
            (
                "middle",
                serde_json::json!({ "dependencies": { "missing": "^1.0.0" } }),
                0,
            ),
        ];
        for (name, fields, delay_ms) in manifests {
            Mock::given(method("GET"))
                .and(path(format!("/{name}")))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(seeded_packument(name, "1.0.0", &[("1.0.0", fields)]))
                        .set_delay(Duration::from_millis(delay_ms)),
                )
                .mount(&server)
                .await;
        }
        let failure = resolve_fused_pass(
            Arc::new(
                RegistryClient::new()
                    .with_npm_registry_url(server.uri())
                    .with_cache_dir(None),
            ),
            crate::resolve::RootDependencies::required(HashMap::from([
                ("a-optional-parent".to_string(), "^1.0.0".to_string()),
                ("b-required-parent".to_string(), "^1.0.0".to_string()),
            ])),
            OverrideSet::empty(),
            RouteTable::from_mode_only(RouteMode::Direct),
            8,
            None,
            Arc::new(dashmap::DashMap::new()),
            true,
            true,
            ResolverPolicy::default(),
            None,
            None,
            None,
            &mut PassMemory::default(),
            arrival_order,
        )
        .await
        .err()
        .unwrap_or_else(|| {
            panic!(
                "arrival_order={arrival_order}: `middle` is required through `shared`, so its \
                 missing dependency must fail the resolution"
            )
        });
        assert!(failure.to_string().contains("missing"), "{failure}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn non_strict_release_age_prefers_mature_version_and_falls_back_to_immature_when_needed() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    reject_selected_histories(&server).await;
    Mock::given(method("GET"))
        .and(path("/fresh-only"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "fresh-only",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": version_document_json("fresh-only", "1.0.0", &[])
            },
            "time": {
                "1.0.0": "2026-12-26T00:00:00.000Z"
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/mixed-age"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "mixed-age",
            "dist-tags": { "latest": "1.1.0" },
            "versions": {
                "1.0.0": version_document_json("mixed-age", "1.0.0", &[]),
                "1.1.0": version_document_json("mixed-age", "1.1.0", &[])
            },
            "time": {
                "1.0.0": "2025-01-01T00:00:00.000Z",
                "1.1.0": "2026-12-26T00:00:00.000Z"
            }
        })))
        .mount(&server)
        .await;

    let client = Arc::new(
        RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(None),
    );
    let cutoff_unix = 1_760_000_000; // between 2025-01-01 and 2026-12-26
    let strict_policy = ResolverPolicy::with_cutoff_unix(86_400, cutoff_unix, Default::default());
    let non_strict_policy = strict_policy.clone().with_release_age_strict(false);

    // Strict mode refuses `fresh-only` because its only matching version is immature.
    let strict_err = resolve_greedy_fused_with_cache_options_and_policy(
        Arc::clone(&client),
        HashMap::from([("fresh-only".to_string(), "^1.0.0".to_string())]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        4,
        None,
        Arc::new(dashmap::DashMap::new()),
        true,
        true,
        strict_policy,
    )
    .await
    .err()
    .expect("strict release age must refuse immature-only package");
    assert!(
        strict_err.to_string().contains("fresh-only")
            && (strict_err.to_string().contains("release")
                || strict_err.to_string().contains("cooldown")
                || strict_err.to_string().contains("age")
                || strict_err.to_string().contains("recent")),
        "expected release-age refusal, got: {strict_err}"
    );

    // Non-strict mode still prefers mature 1.0.0 for `mixed-age` AND falls back to immature
    // 1.0.0 for `fresh-only` instead of aborting.
    let non_strict = resolve_greedy_fused_with_cache_options_and_policy(
        Arc::clone(&client),
        HashMap::from([
            ("fresh-only".to_string(), "^1.0.0".to_string()),
            ("mixed-age".to_string(), "^1.0.0".to_string()),
        ]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        4,
        None,
        Arc::new(dashmap::DashMap::new()),
        true,
        true,
        non_strict_policy,
    )
    .await
    .expect("non-strict release age must fall back when no mature version exists");

    let by_name: HashMap<String, String> = non_strict
        .packages
        .iter()
        .map(|p| (p.package.canonical_name(), p.version.to_string()))
        .collect();
    assert_eq!(by_name.get("fresh-only").map(String::as_str), Some("1.0.0"));
    assert_eq!(
        by_name.get("mixed-age").map(String::as_str),
        Some("1.0.0"),
        "non-strict mode must still prefer mature versions when one satisfies the range"
    );
}

#[tokio::test]
async fn peer_drain_binds_out_of_range_optional_peer_to_installed_root_provider() {
    let (mut state, declared, _required) = state_with_declared_react("*", OverrideSet::empty());
    state.peer_requirements.clear();
    let optional = push_node(&mut state, CanonicalKey::npm("optional-host"), "1.0.0");
    state.peer_requirements.push(mk_peer_req(
        optional,
        "react",
        CanonicalKey::npm("react"),
        "^18.0.0",
        true,
    ));

    let synthesized = drain_with_info(&mut state, mk_info_arc(&["19.1.4", "18.3.1"], &[])).await;
    assert!(
        synthesized.is_empty(),
        "an out-of-range optional peer must not synthesize a second copy"
    );
    assert_eq!(
        state
            .peer_bindings
            .get(&optional)
            .and_then(|bindings| bindings.get("react")),
        Some(&declared),
        "an out-of-range optional peer must bind to the installed root provider"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn unconditional_and_alias_local_overrides_resolve_for_published_and_unpublished_packages() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    reject_selected_histories(&server).await;

    // `ms` IS published on the registry at 1.0.0 (does not satisfy ^2.0.0),
    // while `unpub-pkg` and `custom-alias` are unpublished (404 on registry).
    Mock::given(method("GET"))
        .and(path("/ms"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "ms",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": version_document_json("ms", "1.0.0", &[])
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/unpub-pkg"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/old-ms"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/custom-alias"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;

    let make_local_wrapper = |version_str: &str, unconditional: bool| {
        let ver = NpmVersion::parse(version_str).unwrap();
        let local_info = CachedPackageInfo::from_manifest_versions(
            Some("1970-01-01T00:00:00.000Z".to_string()),
            true,
            false,
            HashSet::new(),
            HashSet::from([ver.clone()]),
            true,
            None,
            vec![crate::provider::ManifestVersion {
                version: ver,
                dependencies: Vec::new(),
                peer_dependencies: Vec::new(),
                node_engine: None,
                platform: None,
                dist: Default::default(),
            }],
        );
        let mut wrapper = CachedPackageInfo::empty();
        wrapper.versions_complete = unconditional;
        wrapper.trust_metadata_complete = unconditional;
        wrapper.release_metadata_complete = unconditional;
        wrapper.platform_metadata_complete = unconditional;
        wrapper.local_override_manifests = Some(Arc::new(local_info));
        Arc::new(wrapper)
    };

    let overrides = OverrideSet::parse(
        &HashMap::from([
            ("ms".to_string(), "local-override:2.1.98".to_string()),
            ("unpub-pkg".to_string(), "local-override:1.0.0".to_string()),
            (
                "old-ms".to_string(),
                "npm:custom-alias@local-override:3.0.0".to_string(),
            ),
        ]),
        &HashMap::new(),
        &HashMap::new(),
    )
    .expect("local-override targets parse");

    let shared_cache: SharedCache = Arc::new(dashmap::DashMap::new());
    shared_cache.insert(CanonicalKey::npm("ms"), make_local_wrapper("2.1.98", true));
    shared_cache.insert(
        CanonicalKey::npm("unpub-pkg"),
        make_local_wrapper("1.0.0", true),
    );
    shared_cache.insert(
        CanonicalKey::npm("custom-alias"),
        make_local_wrapper("3.0.0", false),
    );

    let client = Arc::new(
        RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(None),
    );
    let result = resolve_greedy_fused_with_cache_options_and_policy(
        client,
        HashMap::from([
            ("ms".to_string(), "^2.0.0".to_string()),
            ("unpub-pkg".to_string(), "^1.0.0".to_string()),
            ("old-ms".to_string(), "^1.0.0".to_string()),
        ]),
        overrides,
        RouteTable::from_mode_only(RouteMode::Direct),
        4,
        None,
        shared_cache,
        true,
        true,
        ResolverPolicy::default(),
    )
    .await
    .expect("published, unpublished, and aliased local overrides must all resolve");

    let by_name: HashMap<String, &crate::ResolvedPackage> = result
        .packages
        .iter()
        .map(|p| (p.package.canonical_name(), p))
        .collect();
    assert_eq!(by_name["ms"].version.to_string(), "2.1.98");
    assert!(
        result
            .local_override_nodes
            .contains(&by_name["ms"].resolution_id)
    );
    assert_eq!(by_name["unpub-pkg"].version.to_string(), "1.0.0");
    assert!(
        result
            .local_override_nodes
            .contains(&by_name["unpub-pkg"].resolution_id)
    );
    assert_eq!(by_name["custom-alias"].version.to_string(), "3.0.0");
    assert!(
        result
            .local_override_nodes
            .contains(&by_name["custom-alias"].resolution_id)
    );
    assert_eq!(
        result.root_aliases.get("old-ms").map(String::as_str),
        Some("custom-alias")
    );
}

#[tokio::test(flavor = "current_thread")]
async fn workspace_override_resolves_workspace_member_instead_of_same_version_scoped_local_override()
 {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    reject_selected_histories(&server).await;

    for (name, deps) in [
        ("debug", &[("ms", "^1.0.0")][..]),
        ("other", &[("ms", "^1.0.0")][..]),
        ("ws-only-dep", &[][..]),
        ("shim-only-dep", &[][..]),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/{name}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": name,
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": version_document_json(name, "1.0.0", deps)
                }
            })))
            .mount(&server)
            .await;
    }

    let ver = NpmVersion::parse("1.0.0").unwrap();
    let ws_ms = CachedPackageInfo::from_manifest_versions(
        Some("1970-01-01T00:00:00.000Z".to_string()),
        true,
        true,
        HashSet::new(),
        HashSet::from([ver.clone()]),
        true,
        None,
        vec![crate::provider::ManifestVersion {
            version: ver.clone(),
            dependencies: vec![crate::provider::ManifestDependency {
                name: "ws-only-dep".to_string(),
                range: "^1.0.0".to_string(),
                alias: None,
                optional: false,
                bundled: false,
            }],
            peer_dependencies: Vec::new(),
            node_engine: None,
            platform: None,
            dist: Default::default(),
        }],
    );
    let local_ms = CachedPackageInfo::from_manifest_versions(
        Some("1970-01-01T00:00:00.000Z".to_string()),
        true,
        false,
        HashSet::new(),
        HashSet::from([ver.clone()]),
        true,
        None,
        vec![crate::provider::ManifestVersion {
            version: ver,
            dependencies: vec![crate::provider::ManifestDependency {
                name: "shim-only-dep".to_string(),
                range: "^1.0.0".to_string(),
                alias: None,
                optional: false,
                bundled: false,
            }],
            peer_dependencies: Vec::new(),
            node_engine: None,
            platform: None,
            dist: Default::default(),
        }],
    );
    let mut combined_ms = ws_ms;
    combined_ms.preserve_workspace_versions = true;
    combined_ms.local_override_manifests = Some(Arc::new(local_ms));

    let shared_cache: SharedCache = Arc::new(dashmap::DashMap::new());
    shared_cache.insert(CanonicalKey::npm("ms"), Arc::new(combined_ms));

    let overrides = OverrideSet::parse(
        &HashMap::from([
            ("debug>ms".to_string(), "local-override:1.0.0".to_string()),
            ("other>ms".to_string(), "workspace:1.0.0".to_string()),
        ]),
        &HashMap::new(),
        &HashMap::new(),
    )
    .expect("both workspace and local-override rules parse");

    let client = Arc::new(
        RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(None),
    );
    let result = resolve_greedy_fused_with_cache_options_and_policy(
        client,
        HashMap::from([
            ("debug".to_string(), "^1.0.0".to_string()),
            ("other".to_string(), "^1.0.0".to_string()),
        ]),
        overrides,
        RouteTable::from_mode_only(RouteMode::Direct),
        4,
        None,
        shared_cache,
        true,
        true,
        ResolverPolicy::default(),
    )
    .await
    .expect("workspace member and same-version local shim must coexist cleanly");

    let by_id: HashMap<lpm_common::ResolutionNodeId, &crate::ResolvedPackage> = result
        .packages
        .iter()
        .map(|p| (p.resolution_id, p))
        .collect();
    let debug = result
        .packages
        .iter()
        .find(|p| p.package.canonical_name() == "debug")
        .unwrap();
    let other = result
        .packages
        .iter()
        .find(|p| p.package.canonical_name() == "other")
        .unwrap();
    let debug_ms_id = debug.dependency_targets["ms"];
    let other_ms_id = other.dependency_targets["ms"];

    assert_ne!(
        debug_ms_id, other_ms_id,
        "scoped local override and workspace member at 1.0.0 must be distinct nodes"
    );
    assert!(
        result.local_override_nodes.contains(&debug_ms_id),
        "debug>ms must resolve to local override node"
    );
    assert!(
        !result.local_override_nodes.contains(&other_ms_id),
        "other>ms: workspace:* must resolve to the workspace member, NOT the local shim"
    );
    assert!(
        by_id[&debug_ms_id]
            .dependencies
            .iter()
            .any(|(name, _)| name == "shim-only-dep")
    );
    assert!(
        by_id[&other_ms_id]
            .dependencies
            .iter()
            .any(|(name, _)| name == "ws-only-dep")
    );
}

#[tokio::test(flavor = "current_thread")]
async fn scoped_local_peer_override_resolves_locally_without_leaking_to_unrelated_peer() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    reject_selected_histories(&server).await;

    Mock::given(method("GET"))
        .and(path("/host-a"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "host-a",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "host-a",
                    "version": "1.0.0",
                    "peerDependencies": { "ms": "^2.0.0" }
                }
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/host-b"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "host-b",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "host-b",
                    "version": "1.0.0",
                    "peerDependencies": { "ms": "^2.0.0" }
                }
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/ms"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "ms",
            "dist-tags": { "latest": "2.1.3" },
            "versions": {
                "2.1.3": version_document_json("ms", "2.1.3", &[])
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/shim-peer-dep"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "shim-peer-dep",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": version_document_json("shim-peer-dep", "1.0.0", &[])
            }
        })))
        .mount(&server)
        .await;

    let local_ver = NpmVersion::parse("2.1.98").unwrap();
    let local_info = CachedPackageInfo::from_manifest_versions(
        Some("1970-01-01T00:00:00.000Z".to_string()),
        true,
        false,
        HashSet::new(),
        HashSet::from([local_ver.clone()]),
        true,
        None,
        vec![crate::provider::ManifestVersion {
            version: local_ver,
            dependencies: vec![crate::provider::ManifestDependency {
                name: "shim-peer-dep".to_string(),
                range: "^1.0.0".to_string(),
                alias: None,
                optional: false,
                bundled: false,
            }],
            peer_dependencies: Vec::new(),
            node_engine: None,
            platform: None,
            dist: Default::default(),
        }],
    );
    let mut wrapper = CachedPackageInfo::empty();
    wrapper.versions_complete = false;
    wrapper.local_override_manifests = Some(Arc::new(local_info));
    let shared_cache: SharedCache = Arc::new(dashmap::DashMap::new());
    shared_cache.insert(CanonicalKey::npm("ms"), Arc::new(wrapper));

    let overrides = OverrideSet::parse(
        &HashMap::from([("host-a>ms".to_string(), "local-override:2.1.98".to_string())]),
        &HashMap::new(),
        &HashMap::new(),
    )
    .expect("scoped peer local override parses");

    let client = Arc::new(
        RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(None),
    );
    let result = resolve_greedy_fused_with_cache_options_and_policy(
        client,
        HashMap::from([
            ("host-a".to_string(), "^1.0.0".to_string()),
            ("host-b".to_string(), "^1.0.0".to_string()),
        ]),
        overrides,
        RouteTable::from_mode_only(RouteMode::Direct),
        4,
        None,
        shared_cache,
        true,
        true,
        ResolverPolicy::default(),
    )
    .await
    .expect("overridden peer resolves locally while unrelated peer resolves from registry");

    let by_id: HashMap<lpm_common::ResolutionNodeId, &crate::ResolvedPackage> = result
        .packages
        .iter()
        .map(|p| (p.resolution_id, p))
        .collect();
    let host_a = result
        .packages
        .iter()
        .find(|p| p.package.canonical_name() == "host-a")
        .unwrap();
    let host_b = result
        .packages
        .iter()
        .find(|p| p.package.canonical_name() == "host-b")
        .unwrap();
    let host_a_ms = host_a.peer_targets["ms"];
    let host_b_ms = host_b.peer_targets["ms"];

    assert_eq!(by_id[&host_a_ms].version.to_string(), "2.1.98");
    assert!(
        result.local_override_nodes.contains(&host_a_ms),
        "host-a>ms peer must resolve to the local override node"
    );
    assert!(
        by_id[&host_a_ms]
            .dependencies
            .iter()
            .any(|(name, _)| name == "shim-peer-dep")
    );
    assert_eq!(
        by_id[&host_b_ms].version.to_string(),
        "2.1.3",
        "unrelated peer host-b must resolve from registry and NOT pick up host-a's scoped local override"
    );
    assert!(
        !result.local_override_nodes.contains(&host_b_ms),
        "unrelated peer host-b must not bind to a local_override_node"
    );
}

type PeerTestVersionSpec<'a> = (
    &'a str,
    &'a [(&'a str, &'a str)],
    &'a [(&'a str, &'a str, bool)],
);

fn peer_test_manifest(versions: &[PeerTestVersionSpec<'_>]) -> Arc<CachedPackageInfo> {
    let mut parsed_versions = Vec::with_capacity(versions.len());
    for &(ver, deps, peers) in versions {
        let dependencies = deps
            .iter()
            .map(|&(name, range)| {
                let (alias, effective_range) = match crate::ranges::parse_npm_alias(range) {
                    Some(a) => (Some(a.target), a.range),
                    None => (None, range.to_string()),
                };
                crate::provider::ManifestDependency {
                    name: name.to_string(),
                    range: effective_range,
                    alias,
                    optional: false,
                    bundled: false,
                }
            })
            .collect();
        let peer_dependencies = peers
            .iter()
            .map(|&(name, range, optional)| {
                let (alias, effective_range) = match crate::ranges::parse_npm_alias(range) {
                    Some(a) => (Some(a.target), a.range),
                    None => (None, range.to_string()),
                };
                crate::provider::ManifestPeerDependency {
                    name: name.to_string(),
                    range: effective_range,
                    alias,
                    optional,
                }
            })
            .collect();
        parsed_versions.push(crate::provider::ManifestVersion {
            version: NpmVersion::parse(ver).unwrap(),
            dependencies,
            peer_dependencies,
            node_engine: None,
            platform: None,
            dist: Default::default(),
        });
    }
    Arc::new(CachedPackageInfo::from_manifest_versions(
        None,
        true,
        true,
        HashSet::new(),
        HashSet::new(),
        false,
        None,
        parsed_versions,
    ))
}

async fn resolve_cached_graph(
    roots: &[(&str, &str)],
    packages: &[(&str, Arc<CachedPackageInfo>)],
) -> ResolveResult {
    let shared_cache: SharedCache = Arc::new(dashmap::DashMap::new());
    for (name, info) in packages {
        shared_cache.insert(CanonicalKey::npm(name), Arc::clone(info));
    }
    let root_map: HashMap<String, String> = roots
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    let client = Arc::new(RegistryClient::new().with_cache_dir(None));
    resolve_greedy_fused_with_cache_options_and_policy(
        client,
        root_map,
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        4,
        None,
        shared_cache,
        true,
        true,
        ResolverPolicy::default(),
    )
    .await
    .expect("cached graph resolves")
}

#[tokio::test(flavor = "current_thread")]
async fn peer_binds_to_project_declared_copy_over_newer_unrelated_copy_in_tree() {
    let result = resolve_cached_graph(
        &[
            ("react", "^18.0.0"),
            ("hooks", "1.0.0"),
            ("widget", "1.0.0"),
        ],
        &[
            (
                "react",
                peer_test_manifest(&[("18.3.1", &[], &[]), ("19.1.0", &[], &[])]),
            ),
            (
                "hooks",
                peer_test_manifest(&[("1.0.0", &[], &[("react", ">=18", false)])]),
            ),
            (
                "widget",
                peer_test_manifest(&[("1.0.0", &[("react", "^19.0.0")], &[])]),
            ),
        ],
    )
    .await;

    let by_id: HashMap<_, _> = result
        .packages
        .iter()
        .map(|p| (p.resolution_id, p))
        .collect();
    let hooks = result
        .packages
        .iter()
        .find(|p| p.package.canonical_name() == "hooks")
        .unwrap();
    let bound = by_id[&hooks.peer_targets["react"]];
    assert_eq!(
        bound.version.to_string(),
        "18.3.1",
        "direct dependency peer must bind to project's react@18.3.1 instead of widget's react@19.1.0"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn peer_binds_to_nearest_ancestor_copy_over_root_copy_and_splits_shared_consumer() {
    // bundle brings react@18.3.1, root brings react@19.1.0, and BOTH root and bundle depend on hooks.
    let result = resolve_cached_graph(
        &[
            ("react", "^19.0.0"),
            ("hooks", "1.0.0"),
            ("bundle", "1.0.0"),
        ],
        &[
            (
                "react",
                peer_test_manifest(&[("18.3.1", &[], &[]), ("19.1.0", &[], &[])]),
            ),
            (
                "hooks",
                peer_test_manifest(&[("1.0.0", &[], &[("react", ">=18", false)])]),
            ),
            (
                "bundle",
                peer_test_manifest(&[("1.0.0", &[("react", "^18.0.0"), ("hooks", "1.0.0")], &[])]),
            ),
        ],
    )
    .await;

    let by_id: HashMap<_, _> = result
        .packages
        .iter()
        .map(|p| (p.resolution_id, p))
        .collect();
    let root_hooks = by_id[&result.root_resolutions["hooks"].target];
    let bundle = by_id[&result.root_resolutions["bundle"].target];
    let bundle_hooks = by_id[&bundle.dependency_targets["hooks"]];

    assert_eq!(
        by_id[&root_hooks.peer_targets["react"]].version.to_string(),
        "19.1.0",
        "root's hooks must bind to root's react@19.1.0"
    );
    assert_eq!(
        by_id[&bundle_hooks.peer_targets["react"]]
            .version
            .to_string(),
        "18.3.1",
        "bundle's hooks must bind to bundle's nearest-ancestor react@18.3.1"
    );
    assert_ne!(
        root_hooks.resolution_id, bundle_hooks.resolution_id,
        "shared consumer reached under conflicting ancestor peer contexts must split into distinct nodes"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn optional_peer_rebinds_when_provider_enters_graph_via_later_ambient_peer_pass() {
    let result = resolve_cached_graph(
        &[("ts-jest", "29.4.16")],
        &[
            (
                "ts-jest",
                peer_test_manifest(&[(
                    "29.4.16",
                    &[],
                    &[
                        ("jest", "^29.0.0 || ^30.0.0", false),
                        ("jest-util", "^29.0.0 || ^30.0.0", true),
                    ],
                )]),
            ),
            (
                "jest",
                peer_test_manifest(&[("30.5.2", &[("jest-util", "^30.5.1")], &[])]),
            ),
            ("jest-util", peer_test_manifest(&[("30.5.1", &[], &[])])),
        ],
    )
    .await;

    let by_id: HashMap<_, _> = result
        .packages
        .iter()
        .map(|p| (p.resolution_id, p))
        .collect();
    let ts_jest = result
        .packages
        .iter()
        .find(|p| p.package.canonical_name() == "ts-jest")
        .unwrap();
    let bound = ts_jest
        .peer_targets
        .get("jest-util")
        .map(|id| by_id[id].version.to_string());
    assert_eq!(
        bound.as_deref(),
        Some("30.5.1"),
        "optional peer jest-util must re-bind once jest brings jest-util@30.5.1 into the graph"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn aliased_optional_peer_does_not_bind_to_incompatible_version() {
    let result = resolve_cached_graph(
        &[("ts-estree", "8.79.0")],
        &[
            (
                "ts-estree",
                peer_test_manifest(&[(
                    "8.79.0",
                    &[],
                    &[
                        ("typescript", ">=4.8.4 <6.1.0", false),
                        ("@typescript/native", "npm:typescript@>=7.1.2 <7.2.0", true),
                    ],
                )]),
            ),
            ("typescript", peer_test_manifest(&[("6.0.3", &[], &[])])),
        ],
    )
    .await;

    let estree = result
        .packages
        .iter()
        .find(|p| p.package.canonical_name() == "ts-estree")
        .unwrap();
    assert!(
        estree.peer_targets.contains_key("typescript"),
        "required peer typescript must bind"
    );
    assert!(
        !estree.peer_targets.contains_key("@typescript/native"),
        "aliased optional peer @typescript/native must NOT bind to incompatible typescript@6.0.3"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn auto_installed_interdependent_peers_align_on_single_major_even_in_reverse_alpha_order() {
    // a-dom (sorts BEFORE z-core) requires z-core@^18 or ^19 matching its own major.
    // consumer-pin constrains z-core to ^18.0.0.
    // Resolution must defer a-dom until z-core resolves to 18.3.1, then pick a-dom@18.3.1!
    let result = resolve_cached_graph(
        &[("host-pkg", "1.0.0")],
        &[
            (
                "host-pkg",
                peer_test_manifest(&[(
                    "1.0.0",
                    &[("pin-18", "1.0.0")],
                    &[("a-dom", ">=18.0.0", false), ("z-core", ">=18.0.0", false)],
                )]),
            ),
            (
                "pin-18",
                peer_test_manifest(&[("1.0.0", &[], &[("z-core", "^17.0.0 || ^18.0.0", false)])]),
            ),
            (
                "z-core",
                peer_test_manifest(&[("18.3.1", &[], &[]), ("19.3.1", &[], &[])]),
            ),
            (
                "a-dom",
                peer_test_manifest(&[
                    ("18.3.1", &[], &[("z-core", "^18.3.1", false)]),
                    ("19.3.1", &[], &[("z-core", "^19.3.1", false)]),
                ]),
            ),
        ],
    )
    .await;

    let z_versions: Vec<String> = result
        .packages
        .iter()
        .filter(|p| p.package.canonical_name() == "z-core")
        .map(|p| p.version.to_string())
        .collect();
    assert_eq!(
        z_versions,
        vec!["18.3.1"],
        "auto-installed interdependent peers must converge on a single z-core major"
    );
    let a_dom = result
        .packages
        .iter()
        .find(|p| p.package.canonical_name() == "a-dom")
        .unwrap();
    assert_eq!(
        a_dom.version.to_string(),
        "18.3.1",
        "a-dom must defer until z-core resolves and pick compatible 18.3.1"
    );
    assert!(
        result.peer_conflicts.is_empty(),
        "conflict-free solution must emit zero peer conflicts: {:?}",
        result.peer_conflicts
    );
}

#[tokio::test(flavor = "current_thread")]
async fn conflicting_auto_installed_peer_majors_across_passes_keep_singleton_and_report_conflict() {
    // Pass 1: host-a requires peer core@^7.0.0 (installs core@7.2.0) and requires peer plugin-v8@^8.0.0.
    // Pass 2: plugin-v8@8.1.0 requires peer core@^8.0.0.
    // Must NOT silently install core@8.0.0; must keep single core@7.2.0 and emit a PeerConflictReport.
    let result = resolve_cached_graph(
        &[("host-a", "1.0.0")],
        &[
            (
                "host-a",
                peer_test_manifest(&[(
                    "1.0.0",
                    &[],
                    &[
                        ("core-peer", "^7.0.0", false),
                        ("plugin-v8", "^8.0.0", false),
                    ],
                )]),
            ),
            (
                "plugin-v8",
                peer_test_manifest(&[("8.1.0", &[], &[("core-peer", "^8.0.0", false)])]),
            ),
            (
                "core-peer",
                peer_test_manifest(&[("7.2.0", &[], &[]), ("8.0.0", &[], &[])]),
            ),
        ],
    )
    .await;

    let core_versions: Vec<String> = result
        .packages
        .iter()
        .filter(|p| p.package.canonical_name() == "core-peer")
        .map(|p| p.version.to_string())
        .collect();
    assert_eq!(
        core_versions,
        vec!["7.2.0"],
        "conflicting auto-installed peer majors must keep a single singleton instance"
    );
    assert!(
        result
            .peer_conflicts
            .iter()
            .any(|c| c.canonical == "core-peer" && c.chosen_version == "7.2.0"),
        "conflicting auto-installed peer major must emit a PeerConflictReport: {:?}",
        result.peer_conflicts
    );
}

#[tokio::test(flavor = "current_thread")]
async fn context_splitting_propagates_through_transitive_peer_providers() {
    let result = resolve_cached_graph(
        &[
            ("react", "19.1.0"),
            ("emotion-react", "11.0.0"),
            ("emotion-styled", "11.0.0"),
            ("legacy-bundle", "1.0.0"),
        ],
        &[
            (
                "react",
                peer_test_manifest(&[("18.3.1", &[], &[]), ("19.1.0", &[], &[])]),
            ),
            (
                "emotion-react",
                peer_test_manifest(&[("11.0.0", &[], &[("react", ">=18", false)])]),
            ),
            (
                "emotion-styled",
                peer_test_manifest(&[(
                    "11.0.0",
                    &[],
                    &[
                        ("emotion-react", "^11.0.0", false),
                        ("react", ">=18", false),
                    ],
                )]),
            ),
            (
                "legacy-bundle",
                peer_test_manifest(&[(
                    "1.0.0",
                    &[
                        ("react", "18.3.1"),
                        ("emotion-react", "11.0.0"),
                        ("emotion-styled", "11.0.0"),
                    ],
                    &[],
                )]),
            ),
        ],
    )
    .await;

    let by_id: HashMap<_, _> = result
        .packages
        .iter()
        .map(|p| (p.resolution_id, p))
        .collect();
    let root_styled = by_id[&result.root_resolutions["emotion-styled"].target];
    let root_er = by_id[&root_styled.peer_targets["emotion-react"]];
    let root_react = by_id[&root_er.peer_targets["react"]];
    assert_eq!(
        root_react.version.to_string(),
        "19.1.0",
        "root emotion-styled must bind to the emotion-react instance paired with react@19.1.0"
    );

    let bundle = by_id[&result.root_resolutions["legacy-bundle"].target];
    let bundle_styled = by_id[&bundle.dependency_targets["emotion-styled"]];
    let bundle_er = by_id[&bundle_styled.peer_targets["emotion-react"]];
    let bundle_react = by_id[&bundle_er.peer_targets["react"]];
    assert_eq!(
        bundle_react.version.to_string(),
        "18.3.1",
        "legacy-bundle emotion-styled must bind to the specialized emotion-react paired with react@18.3.1"
    );
    assert_ne!(
        root_er.resolution_id, bundle_er.resolution_id,
        "emotion-react must split into distinct instances per react peer context"
    );
    assert_ne!(
        root_styled.resolution_id, bundle_styled.resolution_id,
        "emotion-styled must split into distinct instances per emotion-react peer context"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn context_splitting_keeps_compatible_grandparent_when_nearer_parent_is_incompatible() {
    let result = resolve_cached_graph(
        &[
            ("react", "18.3.1"),
            ("mid", "1.0.0"),
            ("branch-v19", "1.0.0"),
        ],
        &[
            (
                "react",
                peer_test_manifest(&[("18.3.1", &[], &[]), ("19.1.0", &[], &[])]),
            ),
            (
                "leaf",
                peer_test_manifest(&[("1.0.0", &[], &[("react", "^18.0.0", false)])]),
            ),
            (
                "mid",
                peer_test_manifest(&[("1.0.0", &[("react", "19.1.0"), ("leaf", "1.0.0")], &[])]),
            ),
            (
                "branch-v19",
                peer_test_manifest(&[("1.0.0", &[("react", "19.1.0"), ("hooks", "1.0.0")], &[])]),
            ),
            (
                "hooks",
                peer_test_manifest(&[("1.0.0", &[], &[("react", ">=18", false)])]),
            ),
        ],
    )
    .await;

    let by_id: HashMap<_, _> = result
        .packages
        .iter()
        .map(|p| (p.resolution_id, p))
        .collect();
    let mid = by_id[&result.root_resolutions["mid"].target];
    let leaf = by_id[&mid.dependency_targets["leaf"]];
    let bound_react = by_id[&leaf.peer_targets["react"]];
    assert_eq!(
        bound_react.version.to_string(),
        "18.3.1",
        "incompatible nearer parent react@19.1.0 must not shadow compatible grandparent react@18.3.1"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn context_splitting_clears_absent_optional_peer_and_deduplicates_identical_clones() {
    // Part A: branch-a provides opt-lib@1 (compatible with consumer's optional ^1 peer),
    // branch-b provides opt-lib@2 (incompatible). branch-b's consumer must NOT inherit
    // branch-a's opt-lib@1 binding.
    let result_a = resolve_cached_graph(
        &[("branch-a", "1.0.0"), ("branch-b", "1.0.0")],
        &[
            (
                "opt-lib",
                peer_test_manifest(&[("1.0.0", &[], &[]), ("2.0.0", &[], &[])]),
            ),
            (
                "consumer",
                peer_test_manifest(&[("1.0.0", &[], &[("opt-lib", "^1.0.0", true)])]),
            ),
            (
                "branch-a",
                peer_test_manifest(&[(
                    "1.0.0",
                    &[("opt-lib", "1.0.0"), ("consumer", "1.0.0")],
                    &[],
                )]),
            ),
            (
                "branch-b",
                peer_test_manifest(&[(
                    "1.0.0",
                    &[("opt-lib", "2.0.0"), ("consumer", "1.0.0")],
                    &[],
                )]),
            ),
        ],
    )
    .await;

    let by_id_a: HashMap<_, _> = result_a
        .packages
        .iter()
        .map(|p| (p.resolution_id, p))
        .collect();
    let branch_a = by_id_a[&result_a.root_resolutions["branch-a"].target];
    let branch_b = by_id_a[&result_a.root_resolutions["branch-b"].target];
    let consumer_a = by_id_a[&branch_a.dependency_targets["consumer"]];
    let consumer_b = by_id_a[&branch_b.dependency_targets["consumer"]];
    assert!(
        consumer_a.peer_targets.contains_key("opt-lib"),
        "branch-a consumer must bind compatible opt-lib@1.0.0"
    );
    assert!(
        !consumer_b.peer_targets.contains_key("opt-lib"),
        "branch-b consumer must not inherit branch-a's optional opt-lib@1.0.0 binding"
    );

    // Part B: two branches with different irrelevant contexts both resolve shared-leaf to peer-lib@1.
    // Identical clones must be deduplicated to a single package row.
    let result_b = resolve_cached_graph(
        &[
            ("peer-lib", "1.0.0"),
            ("branch-1", "1.0.0"),
            ("branch-2", "1.0.0"),
        ],
        &[
            (
                "peer-lib",
                peer_test_manifest(&[("1.0.0", &[], &[]), ("2.0.0", &[], &[])]),
            ),
            (
                "shared-leaf",
                peer_test_manifest(&[("1.0.0", &[], &[("peer-lib", "^1.0.0", false)])]),
            ),
            (
                "branch-1",
                peer_test_manifest(&[("1.0.0", &[("shared-leaf", "1.0.0")], &[])]),
            ),
            (
                "branch-2",
                peer_test_manifest(&[(
                    "1.0.0",
                    &[("peer-lib", "2.0.0"), ("shared-leaf", "1.0.0")],
                    &[],
                )]),
            ),
        ],
    )
    .await;
    let shared_count = result_b
        .packages
        .iter()
        .filter(|p| p.package.canonical_name() == "shared-leaf")
        .count();
    assert_eq!(
        shared_count, 1,
        "clones that resolve to identical final peer bindings and children must be deduplicated"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn existing_private_transitive_copies_satisfy_distinct_peer_majors_without_false_conflict() {
    // Two transitive dependencies already bring peer-core@1.0.0 and peer-core@2.0.0.
    // Unrelated peer consumers requiring ^1 and ^2 should bind to the already-present
    // compatible copies rather than letting one private copy hijack an ambient singleton
    // and report a false PeerConflictReport.
    let result = resolve_cached_graph(
        &[
            ("holder-v1", "1.0.0"),
            ("holder-v2", "1.0.0"),
            ("peer-user-v1", "1.0.0"),
            ("peer-user-v2", "1.0.0"),
        ],
        &[
            (
                "peer-core",
                peer_test_manifest(&[("1.0.0", &[], &[]), ("2.0.0", &[], &[])]),
            ),
            (
                "holder-v1",
                peer_test_manifest(&[("1.0.0", &[("peer-core", "1.0.0")], &[])]),
            ),
            (
                "holder-v2",
                peer_test_manifest(&[("1.0.0", &[("peer-core", "2.0.0")], &[])]),
            ),
            (
                "peer-user-v1",
                peer_test_manifest(&[("1.0.0", &[], &[("peer-core", "^1.0.0", false)])]),
            ),
            (
                "peer-user-v2",
                peer_test_manifest(&[("1.0.0", &[], &[("peer-core", "^2.0.0", false)])]),
            ),
        ],
    )
    .await;

    let by_id: HashMap<_, _> = result
        .packages
        .iter()
        .map(|p| (p.resolution_id, p))
        .collect();
    let u1 = by_id[&result.root_resolutions["peer-user-v1"].target];
    let u2 = by_id[&result.root_resolutions["peer-user-v2"].target];
    assert_eq!(
        by_id[&u1.peer_targets["peer-core"]].version.to_string(),
        "1.0.0"
    );
    assert_eq!(
        by_id[&u2.peer_targets["peer-core"]].version.to_string(),
        "2.0.0"
    );
    assert!(
        result.peer_conflicts.is_empty(),
        "existing compatible copies must not emit a false PeerConflictReport: {:?}",
        result.peer_conflicts
    );
}

#[tokio::test(flavor = "current_thread")]
async fn overridden_peer_requirement_bypasses_established_ambient_singleton() {
    let shared_cache: SharedCache = Arc::new(dashmap::DashMap::new());
    shared_cache.insert(
        CanonicalKey::npm("core-peer"),
        peer_test_manifest(&[("1.0.0", &[], &[]), ("2.0.0", &[], &[])]),
    );
    shared_cache.insert(
        CanonicalKey::npm("host"),
        peer_test_manifest(&[(
            "1.0.0",
            &[],
            &[("core-peer", "^1.0.0", false), ("plugin", "^1.0.0", false)],
        )]),
    );
    shared_cache.insert(
        CanonicalKey::npm("plugin"),
        peer_test_manifest(&[("1.0.0", &[], &[("core-peer", "^1.0.0", false)])]),
    );

    let overrides = OverrideSet::parse(
        &HashMap::from([("plugin>core-peer".to_string(), "2.0.0".to_string())]),
        &HashMap::new(),
        &HashMap::new(),
    )
    .unwrap();
    let root_map = HashMap::from([("host".to_string(), "1.0.0".to_string())]);
    let client = Arc::new(RegistryClient::new().with_cache_dir(None));
    let result = resolve_greedy_fused_with_cache_options_and_policy(
        client,
        root_map,
        overrides,
        RouteTable::from_mode_only(RouteMode::Direct),
        16,
        None,
        shared_cache,
        true,
        true,
        ResolverPolicy::default(),
    )
    .await
    .expect("resolve with peer override");

    let by_id: HashMap<_, _> = result
        .packages
        .iter()
        .map(|p| (p.resolution_id, p))
        .collect();
    let plugin = result
        .packages
        .iter()
        .find(|p| p.package.canonical_name() == "plugin")
        .unwrap();
    let plugin_core = by_id[&plugin.peer_targets["core-peer"]];
    assert_eq!(
        plugin_core.version.to_string(),
        "2.0.0",
        "overridden peer requirement must bypass established ambient singleton 1.0.0"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn aliased_own_required_peer_links_under_local_name_and_stays_required() {
    let shared_cache: SharedCache = Arc::new(dashmap::DashMap::new());
    shared_cache.insert(
        CanonicalKey::from_dep_name("react"),
        peer_test_manifest(&[("18.3.1", &[], &[])]),
    );
    shared_cache.insert(
        CanonicalKey::from_dep_name("helper"),
        peer_test_manifest(&[("1.0.0", &[("react", "18.3.1")], &[])]),
    );

    let roots = crate::RootDependencies::required(HashMap::from([(
        "helper".to_string(),
        "1.0.0".to_string(),
    )]))
    .with_own_peers(std::collections::BTreeMap::from([(
        "my-react".to_string(),
        vec!["npm:react@^18.0.0".to_string()],
    )]));
    let client = Arc::new(RegistryClient::new().with_cache_dir(None));
    let result = resolve_greedy_fused_with_cache_options_and_policy_roots(
        client,
        roots,
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        16,
        None,
        shared_cache,
        true,
        true,
        ResolverPolicy::default(),
    )
    .await
    .expect("resolve with aliased own required peer");

    assert!(
        result.root_resolutions.contains_key("my-react"),
        "aliased own required peer must link at root under requested local name: {:?}",
        result.root_resolutions
    );
    assert_eq!(
        result.root_aliases.get("my-react").map(String::as_str),
        Some("react"),
        "aliased own required peer must record root alias mapping"
    );
    assert!(
        result.ambient_peer_installs.iter().any(|n| n == "my-react"),
        "aliased own required peer must be recorded in ambient_peer_installs"
    );
    let react_pkg = result
        .packages
        .iter()
        .find(|p| p.package.canonical_name() == "react")
        .unwrap();
    assert!(
        !react_pkg.optional,
        "own required peer must remain non-optional"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn context_splitting_handles_deep_chain_without_stack_overflow() {
    // 3,000-node chain shared under react@18 and react@19 must not overflow
    // a 2 MB thread stack.
    let handle = std::thread::Builder::new()
        .name("deep-peer-chain".to_string())
        .stack_size(2 * 1024 * 1024)
        .spawn(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                const DEPTH: usize = 3000;
                let shared_cache: SharedCache = Arc::new(dashmap::DashMap::new());
                shared_cache.insert(
                    CanonicalKey::from_dep_name("react"),
                    peer_test_manifest(&[("18.3.1", &[], &[]), ("19.1.0", &[], &[])]),
                );
                shared_cache.insert(
                    CanonicalKey::from_dep_name("branch-18"),
                    peer_test_manifest(&[(
                        "1.0.0",
                        &[("react", "18.3.1"), ("chain-0", "1.0.0")],
                        &[],
                    )]),
                );
                shared_cache.insert(
                    CanonicalKey::from_dep_name("branch-19"),
                    peer_test_manifest(&[(
                        "1.0.0",
                        &[("react", "19.1.0"), ("chain-0", "1.0.0")],
                        &[],
                    )]),
                );
                for i in 0..DEPTH {
                    let name = format!("chain-{i}");
                    if i + 1 < DEPTH {
                        let next = format!("chain-{}", i + 1);
                        shared_cache.insert(
                            CanonicalKey::from_dep_name(&name),
                            peer_test_manifest(&[("1.0.0", &[(next.as_str(), "1.0.0")], &[])]),
                        );
                    } else {
                        shared_cache.insert(
                            CanonicalKey::from_dep_name(&name),
                            peer_test_manifest(&[("1.0.0", &[], &[("react", ">=18", false)])]),
                        );
                    }
                }
                let root_map = HashMap::from([
                    ("branch-18".to_string(), "1.0.0".to_string()),
                    ("branch-19".to_string(), "1.0.0".to_string()),
                ]);
                let client = Arc::new(RegistryClient::new().with_cache_dir(None));
                let result = resolve_greedy_fused_with_cache_options_and_policy(
                    client,
                    root_map,
                    OverrideSet::empty(),
                    RouteTable::from_mode_only(RouteMode::Direct),
                    16,
                    None,
                    shared_cache,
                    true,
                    true,
                    ResolverPolicy::default(),
                )
                .await
                .expect("3000-depth chain must resolve without stack overflow");

                let by_id: HashMap<_, _> = result
                    .packages
                    .iter()
                    .map(|p| (p.resolution_id, p))
                    .collect();
                let walk_leaf = |branch_name: &str| -> String {
                    let mut cur = by_id[&result.root_resolutions[branch_name].target];
                    for i in 0..DEPTH {
                        let key = format!("chain-{i}");
                        cur = by_id[&cur.dependency_targets[&key]];
                    }
                    by_id[&cur.peer_targets["react"]].version.to_string()
                };
                assert_eq!(walk_leaf("branch-18"), "18.3.1");
                assert_eq!(walk_leaf("branch-19"), "19.1.0");
            });
        })
        .expect("spawn bounded-stack thread");
    handle.join().expect("deep chain test thread panicked");
}

#[tokio::test(flavor = "current_thread")]
async fn context_splitting_preserves_compatible_original_required_and_optional_peers_with_unrelated_second_major()
 {
    // Part A: required peer `plugin-a(rx ^17)` bound to `holder17`'s rx@17.0.2
    // must NOT be overwritten by an incompatible ambient rx@18.0.0 synthesized
    // for `plugin-h -> helper(rx ^18)`.
    let result_req = resolve_cached_graph(
        &[
            ("holder17", "1.0.0"),
            ("plugin-a", "1.0.0"),
            ("plugin-h", "1.0.0"),
        ],
        &[
            (
                "rx",
                peer_test_manifest(&[("17.0.2", &[], &[]), ("18.0.0", &[], &[])]),
            ),
            (
                "holder17",
                peer_test_manifest(&[("1.0.0", &[("rx", "17.0.2")], &[])]),
            ),
            (
                "plugin-a",
                peer_test_manifest(&[("1.0.0", &[], &[("rx", "^17.0.0", false)])]),
            ),
            (
                "plugin-h",
                peer_test_manifest(&[("1.0.0", &[("helper", "1.0.0")], &[])]),
            ),
            (
                "helper",
                peer_test_manifest(&[("1.0.0", &[], &[("rx", "^18.0.0", false)])]),
            ),
        ],
    )
    .await;
    let by_id_req: HashMap<_, _> = result_req
        .packages
        .iter()
        .map(|p| (p.resolution_id, p))
        .collect();
    let plugin_a = by_id_req[&result_req.root_resolutions["plugin-a"].target];
    assert_eq!(
        by_id_req[&plugin_a.peer_targets["rx"]].version.to_string(),
        "17.0.2",
        "compatible original required peer rx@17.0.2 must not be overwritten by incompatible ambient rx@18.0.0"
    );

    // Part B: optional peer `tool(rx ^17)` stays bound to `17.0.2` even when
    // an unrelated `holder18` adds `rx@18.0.0` to the tree.
    let result_opt = resolve_cached_graph(
        &[
            ("holder17", "1.0.0"),
            ("holder18", "1.0.0"),
            ("tool", "1.0.0"),
        ],
        &[
            (
                "rx",
                peer_test_manifest(&[("17.0.2", &[], &[]), ("18.0.0", &[], &[])]),
            ),
            (
                "holder17",
                peer_test_manifest(&[("1.0.0", &[("rx", "17.0.2")], &[])]),
            ),
            (
                "holder18",
                peer_test_manifest(&[("1.0.0", &[("rx", "18.0.0")], &[])]),
            ),
            (
                "tool",
                peer_test_manifest(&[("1.0.0", &[], &[("rx", "^17.0.0", true)])]),
            ),
        ],
    )
    .await;
    let by_id_opt: HashMap<_, _> = result_opt
        .packages
        .iter()
        .map(|p| (p.resolution_id, p))
        .collect();
    let tool = by_id_opt[&result_opt.root_resolutions["tool"].target];
    assert_eq!(
        by_id_opt[&tool.peer_targets["rx"]].version.to_string(),
        "17.0.2",
        "unshadowed optional peer tool(rx ^17) must stay bound to 17.0.2 when holder18 adds 18.0.0"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn context_splitting_specializes_four_deep_sibling_chain_mutual_peer_cycles_and_self_context()
{
    // Part A: 4-deep sibling chain `leaf -> a -> b -> c -> react` specializes completely.
    let result_chain = resolve_cached_graph(
        &[
            ("react", "19.1.0"),
            ("a", "1.0.0"),
            ("b", "1.0.0"),
            ("c", "1.0.0"),
            ("leaf", "1.0.0"),
            ("legacy", "1.0.0"),
        ],
        &[
            (
                "react",
                peer_test_manifest(&[("18.3.1", &[], &[]), ("19.1.0", &[], &[])]),
            ),
            (
                "c",
                peer_test_manifest(&[("1.0.0", &[], &[("react", ">=18", false)])]),
            ),
            (
                "b",
                peer_test_manifest(&[(
                    "1.0.0",
                    &[],
                    &[("c", "^1.0.0", false), ("react", ">=18", false)],
                )]),
            ),
            (
                "a",
                peer_test_manifest(&[(
                    "1.0.0",
                    &[],
                    &[("b", "^1.0.0", false), ("react", ">=18", false)],
                )]),
            ),
            (
                "leaf",
                peer_test_manifest(&[("1.0.0", &[], &[("a", "^1.0.0", false)])]),
            ),
            (
                "legacy",
                peer_test_manifest(&[(
                    "1.0.0",
                    &[
                        ("react", "18.3.1"),
                        ("a", "1.0.0"),
                        ("b", "1.0.0"),
                        ("c", "1.0.0"),
                        ("leaf", "1.0.0"),
                    ],
                    &[],
                )]),
            ),
        ],
    )
    .await;
    let by_id_chain: HashMap<_, _> = result_chain
        .packages
        .iter()
        .map(|p| (p.resolution_id, p))
        .collect();
    let root_leaf = by_id_chain[&result_chain.root_resolutions["leaf"].target];
    let root_a = by_id_chain[&root_leaf.peer_targets["a"]];
    let root_b = by_id_chain[&root_a.peer_targets["b"]];
    let root_c = by_id_chain[&root_b.peer_targets["c"]];
    assert_eq!(
        by_id_chain[&root_c.peer_targets["react"]]
            .version
            .to_string(),
        "19.1.0"
    );
    let legacy = by_id_chain[&result_chain.root_resolutions["legacy"].target];
    let leg_leaf = by_id_chain[&legacy.dependency_targets["leaf"]];
    let leg_a = by_id_chain[&leg_leaf.peer_targets["a"]];
    let leg_b = by_id_chain[&leg_a.peer_targets["b"]];
    let leg_c = by_id_chain[&leg_b.peer_targets["c"]];
    assert_eq!(
        by_id_chain[&leg_c.peer_targets["react"]]
            .version
            .to_string(),
        "18.3.1",
        "4-deep sibling peer chain must propagate specialized React 18 context end-to-end"
    );

    // Part B: Mutually peering siblings `a <-> b` on React 18 & React 19 must
    // converge to 2 consistent pairs (not 3 mismatched copies), and every
    // package must be reachable from root_resolutions.
    let result_cycle = resolve_cached_graph(
        &[
            ("react", "19.1.0"),
            ("a", "1.0.0"),
            ("b", "1.0.0"),
            ("legacy", "1.0.0"),
        ],
        &[
            (
                "react",
                peer_test_manifest(&[("18.3.1", &[], &[]), ("19.1.0", &[], &[])]),
            ),
            (
                "a",
                peer_test_manifest(&[(
                    "1.0.0",
                    &[],
                    &[("react", ">=18", false), ("b", "^1.0.0", false)],
                )]),
            ),
            (
                "b",
                peer_test_manifest(&[(
                    "1.0.0",
                    &[],
                    &[("react", ">=18", false), ("a", "^1.0.0", false)],
                )]),
            ),
            (
                "legacy",
                peer_test_manifest(&[(
                    "1.0.0",
                    &[("react", "18.3.1"), ("a", "1.0.0"), ("b", "1.0.0")],
                    &[],
                )]),
            ),
        ],
    )
    .await;
    let a_count = result_cycle
        .packages
        .iter()
        .filter(|p| p.package.canonical_name() == "a")
        .count();
    let b_count = result_cycle
        .packages
        .iter()
        .filter(|p| p.package.canonical_name() == "b")
        .count();
    assert_eq!(
        a_count, 2,
        "mutual peer cycle must produce exactly 2 `a` instances"
    );
    assert_eq!(
        b_count, 2,
        "mutual peer cycle must produce exactly 2 `b` instances"
    );
    let by_id_cyc: HashMap<_, _> = result_cycle
        .packages
        .iter()
        .map(|p| (p.resolution_id, p))
        .collect();
    let root_a = by_id_cyc[&result_cycle.root_resolutions["a"].target];
    let root_b = by_id_cyc[&result_cycle.root_resolutions["b"].target];
    assert_eq!(root_a.peer_targets["b"], root_b.resolution_id);
    assert_eq!(root_b.peer_targets["a"], root_a.resolution_id);
    assert_eq!(
        by_id_cyc[&root_a.peer_targets["react"]].version.to_string(),
        "19.1.0"
    );
    let legacy_cyc = by_id_cyc[&result_cycle.root_resolutions["legacy"].target];
    let leg_a = by_id_cyc[&legacy_cyc.dependency_targets["a"]];
    let leg_b = by_id_cyc[&legacy_cyc.dependency_targets["b"]];
    assert_eq!(leg_a.peer_targets["b"], leg_b.resolution_id);
    assert_eq!(leg_b.peer_targets["a"], leg_a.resolution_id);
    assert_eq!(
        by_id_cyc[&leg_a.peer_targets["react"]].version.to_string(),
        "18.3.1"
    );
    // Verify reachability of every single package in `result_cycle.packages`.
    let mut reachable = HashSet::new();
    let mut q: std::collections::VecDeque<_> = result_cycle
        .root_resolutions
        .values()
        .map(|r| r.target)
        .collect();
    while let Some(id) = q.pop_front() {
        if reachable.insert(id) {
            let pkg = by_id_cyc[&id];
            for &t in pkg
                .dependency_targets
                .values()
                .chain(pkg.peer_targets.values())
            {
                q.push_back(t);
            }
        }
    }
    assert_eq!(
        reachable.len(),
        result_cycle.packages.len(),
        "no unreachable original or clone nodes may survive compaction"
    );

    // Part C: A cloned provider places ITSELF in its own children's context
    // (`webpack -> terser-plugin` where `webpack` peers on `react` and
    // `terser-plugin` peers on `webpack`).
    let result_self = resolve_cached_graph(
        &[
            ("react", "19.1.0"),
            ("webpack", "5.0.0"),
            ("legacy", "1.0.0"),
        ],
        &[
            (
                "react",
                peer_test_manifest(&[("18.3.1", &[], &[]), ("19.1.0", &[], &[])]),
            ),
            (
                "webpack",
                peer_test_manifest(&[(
                    "5.0.0",
                    &[("terser-plugin", "1.0.0")],
                    &[("react", ">=18", false)],
                )]),
            ),
            (
                "terser-plugin",
                peer_test_manifest(&[("1.0.0", &[], &[("webpack", "^5.0.0", false)])]),
            ),
            (
                "legacy",
                peer_test_manifest(&[("1.0.0", &[("react", "18.3.1"), ("webpack", "5.0.0")], &[])]),
            ),
        ],
    )
    .await;
    let by_id_self: HashMap<_, _> = result_self
        .packages
        .iter()
        .map(|p| (p.resolution_id, p))
        .collect();
    let root_wp = by_id_self[&result_self.root_resolutions["webpack"].target];
    let root_terser = by_id_self[&root_wp.dependency_targets["terser-plugin"]];
    assert_eq!(
        root_terser.peer_targets["webpack"], root_wp.resolution_id,
        "root terser-plugin must bind to root webpack instance"
    );
    let leg_wp = by_id_self
        [&by_id_self[&result_self.root_resolutions["legacy"].target].dependency_targets["webpack"]];
    let leg_terser = by_id_self[&leg_wp.dependency_targets["terser-plugin"]];
    assert_ne!(root_wp.resolution_id, leg_wp.resolution_id);
    assert_eq!(
        leg_terser.peer_targets["webpack"], leg_wp.resolution_id,
        "cloned webpack's child terser-plugin must bind to the cloned webpack instance"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn scoped_peer_override_resolves_target_without_prior_ambient_provider() {
    let shared_cache: SharedCache = Arc::new(dashmap::DashMap::new());
    shared_cache.insert(
        CanonicalKey::from_dep_name("core-peer"),
        peer_test_manifest(&[("1.0.0", &[], &[]), ("2.0.0", &[], &[])]),
    );
    shared_cache.insert(
        CanonicalKey::from_dep_name("consumer-a"),
        peer_test_manifest(&[("1.0.0", &[], &[("core-peer", "^2.0.0", false)])]),
    );
    shared_cache.insert(
        CanonicalKey::from_dep_name("consumer-b"),
        peer_test_manifest(&[("1.0.0", &[], &[("core-peer", "^2.0.0", false)])]),
    );
    shared_cache.insert(
        CanonicalKey::from_dep_name("plugin"),
        peer_test_manifest(&[("1.0.0", &[], &[("core-peer", "^2.0.0", false)])]),
    );

    let overrides = OverrideSet::parse(
        &HashMap::from([("plugin>core-peer".to_string(), "1.0.0".to_string())]),
        &HashMap::new(),
        &HashMap::new(),
    )
    .unwrap();
    let root_map = HashMap::from([
        ("consumer-a".to_string(), "1.0.0".to_string()),
        ("consumer-b".to_string(), "1.0.0".to_string()),
        ("plugin".to_string(), "1.0.0".to_string()),
    ]);
    let client = Arc::new(RegistryClient::new().with_cache_dir(None));
    let result = resolve_greedy_fused_with_cache_options_and_policy(
        client,
        root_map,
        overrides,
        RouteTable::from_mode_only(RouteMode::Direct),
        16,
        None,
        shared_cache,
        true,
        true,
        ResolverPolicy::default(),
    )
    .await
    .expect("resolve scoped peer override with no prior ambient provider");

    let by_id: HashMap<_, _> = result
        .packages
        .iter()
        .map(|p| (p.resolution_id, p))
        .collect();
    let consumer_a = by_id[&result.root_resolutions["consumer-a"].target];
    let consumer_b = by_id[&result.root_resolutions["consumer-b"].target];
    let plugin = by_id[&result.root_resolutions["plugin"].target];
    assert_eq!(
        by_id[&consumer_a.peer_targets["core-peer"]]
            .version
            .to_string(),
        "2.0.0"
    );
    assert_eq!(
        by_id[&consumer_b.peer_targets["core-peer"]]
            .version
            .to_string(),
        "2.0.0"
    );
    assert_eq!(
        by_id[&plugin.peer_targets["core-peer"]].version.to_string(),
        "1.0.0",
        "scoped override plugin>core-peer=1.0.0 must resolve 1.0.0 even when no prior ambient provider existed"
    );
    assert_eq!(
        result.root_resolutions["core-peer"].version, "2.0.0",
        "scoped override subgroup must not overwrite the normal root resolution for core-peer"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn own_required_peer_respects_auto_install_false_shares_with_downstream_and_keeps_alias_single_root()
 {
    // Part A: With auto_install_peers = false, a private transitive copy
    // `helper -> react@18.3.1` must NOT be promoted to root for own peer `react`.
    let cache_a: SharedCache = Arc::new(dashmap::DashMap::new());
    cache_a.insert(
        CanonicalKey::from_dep_name("react"),
        peer_test_manifest(&[("18.3.1", &[], &[])]),
    );
    cache_a.insert(
        CanonicalKey::from_dep_name("helper"),
        peer_test_manifest(&[("1.0.0", &[("react", "18.3.1")], &[])]),
    );
    let roots_a = crate::RootDependencies::required(HashMap::from([(
        "helper".to_string(),
        "1.0.0".to_string(),
    )]))
    .with_own_peers(std::collections::BTreeMap::from([(
        "react".to_string(),
        vec!["^18.0.0".to_string()],
    )]));
    let client = Arc::new(RegistryClient::new().with_cache_dir(None));
    let res_a = resolve_greedy_fused_with_cache_options_and_policy_roots(
        Arc::clone(&client),
        roots_a,
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        16,
        None,
        cache_a,
        false,
        true,
        ResolverPolicy::default(),
    )
    .await
    .expect("resolve with auto_install_peers=false");
    assert!(
        !res_a.root_resolutions.contains_key("react"),
        "auto_install_peers=false must not promote private transitive react to root: {:?}",
        res_a.root_resolutions
    );
    assert!(
        !res_a.ambient_peer_installs.iter().any(|n| n == "react"),
        "auto_install_peers=false must not record react in ambient_peer_installs"
    );

    // Part B: With auto_install_peers = true, project's own required peer
    // `react@^18` (18.3.1) is shared by downstream auto-installed peer
    // `plugin-n -> helper-n(react@>=18)` instead of pulling a second 19.1.0.
    let cache_b: SharedCache = Arc::new(dashmap::DashMap::new());
    cache_b.insert(
        CanonicalKey::from_dep_name("react"),
        peer_test_manifest(&[("18.3.1", &[], &[]), ("19.1.0", &[], &[])]),
    );
    cache_b.insert(
        CanonicalKey::from_dep_name("plugin-n"),
        peer_test_manifest(&[("1.0.0", &[], &[("helper-n", "^1.0.0", false)])]),
    );
    cache_b.insert(
        CanonicalKey::from_dep_name("helper-n"),
        peer_test_manifest(&[("1.0.0", &[], &[("react", ">=18", false)])]),
    );
    let roots_b = crate::RootDependencies::required(HashMap::from([(
        "plugin-n".to_string(),
        "1.0.0".to_string(),
    )]))
    .with_own_peers(std::collections::BTreeMap::from([(
        "react".to_string(),
        vec!["^18.0.0".to_string()],
    )]));
    let res_b = resolve_greedy_fused_with_cache_options_and_policy_roots(
        Arc::clone(&client),
        roots_b,
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        16,
        None,
        cache_b,
        true,
        true,
        ResolverPolicy::default(),
    )
    .await
    .expect("resolve own peer shared with downstream auto-installed peer");
    let react_versions: Vec<String> = res_b
        .packages
        .iter()
        .filter(|p| p.package.canonical_name() == "react")
        .map(|p| p.version.to_string())
        .collect();
    assert_eq!(
        react_versions,
        vec!["18.3.1"],
        "downstream auto-installed peer must share project's own required react@18.3.1"
    );

    // Part C: Freshly synthesized aliased own required peer `"my-react": "npm:react@^18"`
    // links ONLY `my-react` at root (not an undeclared `react`) and records `root_aliases`.
    let cache_c: SharedCache = Arc::new(dashmap::DashMap::new());
    cache_c.insert(
        CanonicalKey::from_dep_name("react"),
        peer_test_manifest(&[("18.3.1", &[], &[])]),
    );
    let roots_c = crate::RootDependencies::required(HashMap::new()).with_own_peers(
        std::collections::BTreeMap::from([(
            "my-react".to_string(),
            vec!["npm:react@^18.0.0".to_string()],
        )]),
    );
    let res_c = resolve_greedy_fused_with_cache_options_and_policy_roots(
        client,
        roots_c,
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        16,
        None,
        cache_c,
        true,
        true,
        ResolverPolicy::default(),
    )
    .await
    .expect("resolve freshly synthesized aliased own peer");
    assert!(res_c.root_resolutions.contains_key("my-react"));
    assert!(
        !res_c.root_resolutions.contains_key("react"),
        "aliased own peer must not also link undeclared canonical `react` at root: {:?}",
        res_c.root_resolutions
    );
    assert_eq!(
        res_c.root_aliases.get("my-react").map(String::as_str),
        Some("react")
    );
}

#[tokio::test(flavor = "current_thread")]
async fn dependency_cycles_with_peer_consumers_do_not_explode_clones() {
    // Part A: `a -> b -> {a, c}` where `c` peers on `a`, plus another version of `a`.
    let res_a = resolve_cached_graph(
        &[("cyc-a", "1.0.0"), ("other", "1.0.0")],
        &[
            (
                "cyc-a",
                peer_test_manifest(&[("1.0.0", &[("cyc-b", "1.0.0")], &[]), ("2.0.0", &[], &[])]),
            ),
            (
                "cyc-b",
                peer_test_manifest(&[("1.0.0", &[("cyc-a", "1.0.0"), ("cyc-c", "1.0.0")], &[])]),
            ),
            (
                "cyc-c",
                peer_test_manifest(&[("1.0.0", &[], &[("cyc-a", ">=1.0.0", false)])]),
            ),
            (
                "other",
                peer_test_manifest(&[("1.0.0", &[("cyc-a", "2.0.0"), ("cyc-c", "1.0.0")], &[])]),
            ),
        ],
    )
    .await;
    assert!(
        res_a.packages.len() <= 10,
        "cyclic dependency graph must not explode clones (got {} packages)",
        res_a.packages.len()
    );
    assert!(
        res_a.peer_conflicts.is_empty(),
        "cyclic dependency graph must not hit clone cap: {:?}",
        res_a.peer_conflicts
    );
    let by_id_a: HashMap<_, _> = res_a
        .packages
        .iter()
        .map(|p| (p.resolution_id, p))
        .collect();
    let root_a = by_id_a[&res_a.root_resolutions["cyc-a"].target];
    let root_b = by_id_a[&root_a.dependency_targets["cyc-b"]];
    let root_c = by_id_a[&root_b.dependency_targets["cyc-c"]];
    assert_eq!(
        by_id_a[&root_c.peer_targets["cyc-a"]].version.to_string(),
        "1.0.0"
    );
    let other_pkg = by_id_a[&res_a.root_resolutions["other"].target];
    let other_c = by_id_a[&other_pkg.dependency_targets["cyc-c"]];
    assert_eq!(
        by_id_a[&other_c.peer_targets["cyc-a"]].version.to_string(),
        "2.0.0"
    );

    // Part B: 2-node dependency cycle `cfg -> rt -> cfg` + `rt -> res` where `res`
    // peers on BOTH `cfg` and `rt`, alongside a second branch with `cfg@2.0.0` + `rt@2.0.0`.
    let res_b = resolve_cached_graph(
        &[("cfg", "1.0.0"), ("alt-branch", "1.0.0")],
        &[
            (
                "cfg",
                peer_test_manifest(&[("1.0.0", &[("rt", "1.0.0")], &[]), ("2.0.0", &[], &[])]),
            ),
            (
                "rt",
                peer_test_manifest(&[
                    ("1.0.0", &[("cfg", "1.0.0"), ("res", "1.0.0")], &[]),
                    ("2.0.0", &[("res", "1.0.0")], &[]),
                ]),
            ),
            (
                "res",
                peer_test_manifest(&[(
                    "1.0.0",
                    &[],
                    &[("cfg", ">=1.0.0", false), ("rt", ">=1.0.0", false)],
                )]),
            ),
            (
                "alt-branch",
                peer_test_manifest(&[("1.0.0", &[("cfg", "2.0.0"), ("rt", "2.0.0")], &[])]),
            ),
        ],
    )
    .await;
    assert!(
        res_b.packages.len() <= 10,
        "2-node cycle cfg -> rt -> cfg must stay compact (got {} packages)",
        res_b.packages.len()
    );
    assert!(
        res_b.peer_conflicts.is_empty(),
        "2-node cycle must not hit clone cap: {:?}",
        res_b.peer_conflicts
    );
    let by_id_b: HashMap<_, _> = res_b
        .packages
        .iter()
        .map(|p| (p.resolution_id, p))
        .collect();
    let cfg1 = by_id_b[&res_b.root_resolutions["cfg"].target];
    let rt1 = by_id_b[&cfg1.dependency_targets["rt"]];
    let res1 = by_id_b[&rt1.dependency_targets["res"]];
    assert_eq!(
        by_id_b[&res1.peer_targets["cfg"]].version.to_string(),
        "1.0.0"
    );
    assert_eq!(
        by_id_b[&res1.peer_targets["rt"]].version.to_string(),
        "1.0.0"
    );
    let alt = by_id_b[&res_b.root_resolutions["alt-branch"].target];
    let rt2 = by_id_b[&alt.dependency_targets["rt"]];
    let res2 = by_id_b[&rt2.dependency_targets["res"]];
    assert_eq!(
        by_id_b[&res2.peer_targets["cfg"]].version.to_string(),
        "2.0.0"
    );
    assert_eq!(
        by_id_b[&res2.peer_targets["rt"]].version.to_string(),
        "2.0.0"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn asymmetric_mutual_peer_scc_and_identical_cyclic_or_diamond_clones_converge() {
    // Part A: Asymmetric mutual peer SCC (`a` peers on `react` + `b`, `b` peers ONLY on `a`).
    // Both `a` and `b` must split cleanly between root (`react@19`) and `legacy` (`react@18`).
    let res_asym = resolve_cached_graph(
        &[
            ("react", "19.1.0"),
            ("peer-a", "1.0.0"),
            ("peer-b", "1.0.0"),
            ("legacy", "1.0.0"),
        ],
        &[
            (
                "react",
                peer_test_manifest(&[("18.3.1", &[], &[]), ("19.1.0", &[], &[])]),
            ),
            (
                "peer-a",
                peer_test_manifest(&[(
                    "1.0.0",
                    &[],
                    &[("react", ">=18", false), ("peer-b", "^1.0.0", false)],
                )]),
            ),
            (
                "peer-b",
                peer_test_manifest(&[("1.0.0", &[], &[("peer-a", "^1.0.0", false)])]),
            ),
            (
                "legacy",
                peer_test_manifest(&[(
                    "1.0.0",
                    &[
                        ("react", "18.3.1"),
                        ("peer-a", "1.0.0"),
                        ("peer-b", "1.0.0"),
                    ],
                    &[],
                )]),
            ),
        ],
    )
    .await;
    let by_id_asym: HashMap<_, _> = res_asym
        .packages
        .iter()
        .map(|p| (p.resolution_id, p))
        .collect();
    let root_a = by_id_asym[&res_asym.root_resolutions["peer-a"].target];
    let root_b = by_id_asym[&res_asym.root_resolutions["peer-b"].target];
    let legacy = by_id_asym[&res_asym.root_resolutions["legacy"].target];
    let leg_a = by_id_asym[&legacy.dependency_targets["peer-a"]];
    let leg_b = by_id_asym[&legacy.dependency_targets["peer-b"]];
    assert_eq!(
        by_id_asym[&root_a.peer_targets["react"]]
            .version
            .to_string(),
        "19.1.0"
    );
    assert_eq!(root_b.peer_targets["peer-a"], root_a.resolution_id);
    assert_eq!(
        by_id_asym[&leg_a.peer_targets["react"]].version.to_string(),
        "18.3.1"
    );
    assert_eq!(
        leg_b.peer_targets["peer-a"], leg_a.resolution_id,
        "asymmetric peer-b in legacy must bind to legacy's peer-a (react@18), not root's peer-a"
    );
    assert_eq!(leg_a.peer_targets["peer-b"], leg_b.resolution_id);

    // Part B: Two separate branches with identical mutual peer cycles on `react@19.1.0`
    // must merge via bisimulation to ONE copy of `peer-a` and ONE copy of `peer-b` for 19.1.0.
    let res_cyc_merge = resolve_cached_graph(
        &[
            ("branch-1", "1.0.0"),
            ("branch-2", "1.0.0"),
            ("legacy", "1.0.0"),
        ],
        &[
            (
                "react",
                peer_test_manifest(&[("18.3.1", &[], &[]), ("19.1.0", &[], &[])]),
            ),
            (
                "peer-a",
                peer_test_manifest(&[(
                    "1.0.0",
                    &[],
                    &[("react", ">=18", false), ("peer-b", "^1.0.0", false)],
                )]),
            ),
            (
                "peer-b",
                peer_test_manifest(&[(
                    "1.0.0",
                    &[],
                    &[("react", ">=18", false), ("peer-a", "^1.0.0", false)],
                )]),
            ),
            (
                "branch-1",
                peer_test_manifest(&[(
                    "1.0.0",
                    &[
                        ("react", "19.1.0"),
                        ("peer-a", "1.0.0"),
                        ("peer-b", "1.0.0"),
                    ],
                    &[],
                )]),
            ),
            (
                "branch-2",
                peer_test_manifest(&[(
                    "1.0.0",
                    &[
                        ("react", "19.1.0"),
                        ("peer-a", "1.0.0"),
                        ("peer-b", "1.0.0"),
                    ],
                    &[],
                )]),
            ),
            (
                "legacy",
                peer_test_manifest(&[(
                    "1.0.0",
                    &[
                        ("react", "18.3.1"),
                        ("peer-a", "1.0.0"),
                        ("peer-b", "1.0.0"),
                    ],
                    &[],
                )]),
            ),
        ],
    )
    .await;
    let a_count = res_cyc_merge
        .packages
        .iter()
        .filter(|p| p.package.canonical_name() == "peer-a")
        .count();
    let b_count = res_cyc_merge
        .packages
        .iter()
        .filter(|p| p.package.canonical_name() == "peer-b")
        .count();
    assert_eq!(
        a_count, 2,
        "identical cyclic peer-a copies on react@19 must collapse to 1 (+1 for react@18)"
    );
    assert_eq!(
        b_count, 2,
        "identical cyclic peer-b copies on react@19 must collapse to 1 (+1 for react@18)"
    );

    // Part C: Diamond `legacy -> {react@18, webpack, other -> webpack}` (`webpack -> terser-plugin`)
    // alongside root `react@19` + `webpack`: legacy's two paths to `webpack` must collapse to 1 copy.
    let res_diamond = resolve_cached_graph(
        &[
            ("react", "19.1.0"),
            ("webpack", "5.0.0"),
            ("legacy", "1.0.0"),
        ],
        &[
            (
                "react",
                peer_test_manifest(&[("18.3.1", &[], &[]), ("19.1.0", &[], &[])]),
            ),
            (
                "webpack",
                peer_test_manifest(&[(
                    "5.0.0",
                    &[("terser-plugin", "1.0.0")],
                    &[("react", ">=18", false)],
                )]),
            ),
            (
                "terser-plugin",
                peer_test_manifest(&[("1.0.0", &[], &[("webpack", "^5.0.0", false)])]),
            ),
            (
                "other",
                peer_test_manifest(&[("1.0.0", &[("webpack", "5.0.0")], &[])]),
            ),
            (
                "legacy",
                peer_test_manifest(&[(
                    "1.0.0",
                    &[
                        ("react", "18.3.1"),
                        ("webpack", "5.0.0"),
                        ("other", "1.0.0"),
                    ],
                    &[],
                )]),
            ),
        ],
    )
    .await;
    let wp_count = res_diamond
        .packages
        .iter()
        .filter(|p| p.package.canonical_name() == "webpack")
        .count();
    let terser_count = res_diamond
        .packages
        .iter()
        .filter(|p| p.package.canonical_name() == "terser-plugin")
        .count();
    assert_eq!(
        wp_count, 2,
        "diamond legacy -> webpack & other -> webpack must collapse to 1 legacy webpack (+1 root)"
    );
    assert_eq!(
        terser_count, 2,
        "diamond terser-plugin must collapse to 1 legacy copy (+1 root)"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn root_self_provides_peer_yields_to_nearer_ancestor_during_context_split() {
    let shared_cache: SharedCache = Arc::new(dashmap::DashMap::new());
    shared_cache.insert(
        CanonicalKey::from_dep_name("host-lib"),
        peer_test_manifest(&[("1.0.0", &[], &[]), ("2.0.0", &[], &[])]),
    );
    shared_cache.insert(
        CanonicalKey::from_dep_name("consumer"),
        peer_test_manifest(&[("1.0.0", &[], &[("host-lib", ">=1.0.0", false)])]),
    );
    shared_cache.insert(
        CanonicalKey::from_dep_name("wrapper-v1"),
        peer_test_manifest(&[(
            "1.0.0",
            &[("host-lib", "1.0.0"), ("consumer", "1.0.0")],
            &[],
        )]),
    );
    shared_cache.insert(
        CanonicalKey::from_dep_name("wrapper-v2"),
        peer_test_manifest(&[(
            "1.0.0",
            &[("host-lib", "2.0.0"), ("consumer", "1.0.0")],
            &[],
        )]),
    );
    let roots = crate::RootDependencies::required(HashMap::from([
        ("consumer".to_string(), "1.0.0".to_string()),
        ("wrapper-v1".to_string(), "1.0.0".to_string()),
        ("wrapper-v2".to_string(), "1.0.0".to_string()),
    ]))
    .with_root_package("host-lib", NpmVersion::parse("1.0.0").unwrap());
    let client = Arc::new(RegistryClient::new().with_cache_dir(None));
    let result = resolve_greedy_fused_with_cache_options_and_policy_roots(
        client,
        roots,
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        16,
        None,
        shared_cache,
        true,
        true,
        ResolverPolicy::default(),
    )
    .await
    .expect("resolve with root self-providing peer and nearer ancestor provider");

    let by_id: HashMap<_, _> = result
        .packages
        .iter()
        .map(|p| (p.resolution_id, p))
        .collect();
    let w2 = by_id[&result.root_resolutions["wrapper-v2"].target];
    let w2_consumer = by_id[&w2.dependency_targets["consumer"]];
    assert_eq!(
        w2_consumer
            .peer_targets
            .get("host-lib")
            .map(|id| by_id[id].version.to_string())
            .as_deref(),
        Some("2.0.0"),
        "nearer ancestor host-lib@2.0.0 must take precedence over root self-provided host-lib@1.0.0"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn all_overridden_distinct_scoped_overrides_and_aliased_own_peer_and_optional_ambient_guard()
{
    let client = Arc::new(RegistryClient::new().with_cache_dir(None));

    // Part A: All consumers of `core-peer` are overridden to two distinct ranges
    // (`c1`/`c2` -> `2.0.0`, `plugin` -> `1.0.0`) with no normal required consumer.
    let cache_a: SharedCache = Arc::new(dashmap::DashMap::new());
    cache_a.insert(
        CanonicalKey::from_dep_name("core-peer"),
        peer_test_manifest(&[("1.0.0", &[], &[]), ("2.0.0", &[], &[])]),
    );
    cache_a.insert(
        CanonicalKey::from_dep_name("c1"),
        peer_test_manifest(&[("1.0.0", &[], &[("core-peer", "*", false)])]),
    );
    cache_a.insert(
        CanonicalKey::from_dep_name("c2"),
        peer_test_manifest(&[("1.0.0", &[], &[("core-peer", "*", false)])]),
    );
    cache_a.insert(
        CanonicalKey::from_dep_name("plugin"),
        peer_test_manifest(&[("1.0.0", &[], &[("core-peer", "*", false)])]),
    );
    let overrides_a = OverrideSet::parse(
        &HashMap::from([
            ("c1>core-peer".to_string(), "2.0.0".to_string()),
            ("c2>core-peer".to_string(), "2.0.0".to_string()),
            ("plugin>core-peer".to_string(), "1.0.0".to_string()),
        ]),
        &HashMap::new(),
        &HashMap::new(),
    )
    .unwrap();
    let res_a = resolve_greedy_fused_with_cache_options_and_policy(
        Arc::clone(&client),
        HashMap::from([
            ("c1".to_string(), "1.0.0".to_string()),
            ("c2".to_string(), "1.0.0".to_string()),
            ("plugin".to_string(), "1.0.0".to_string()),
        ]),
        overrides_a,
        RouteTable::from_mode_only(RouteMode::Direct),
        16,
        None,
        cache_a,
        true,
        true,
        ResolverPolicy::default(),
    )
    .await
    .expect("resolve all-overridden distinct scoped overrides");
    let by_id_a: HashMap<_, _> = res_a
        .packages
        .iter()
        .map(|p| (p.resolution_id, p))
        .collect();
    assert_eq!(
        by_id_a[&by_id_a[&res_a.root_resolutions["c1"].target].peer_targets["core-peer"]]
            .version
            .to_string(),
        "2.0.0"
    );
    assert_eq!(
        by_id_a[&by_id_a[&res_a.root_resolutions["c2"].target].peer_targets["core-peer"]]
            .version
            .to_string(),
        "2.0.0"
    );
    assert_eq!(
        by_id_a[&by_id_a[&res_a.root_resolutions["plugin"].target].peer_targets["core-peer"]]
            .version
            .to_string(),
        "1.0.0"
    );
    assert!(res_a.peer_conflicts.is_empty());

    // Part B: Aliased own required peer `"my-react": "npm:react@^18"` must NOT
    // populate canonical `ambient_peer_providers` / `provided_peers` for `react`,
    // so a downstream peer consumer needing `react@^19` gets `19.1.0` cleanly.
    let cache_b: SharedCache = Arc::new(dashmap::DashMap::new());
    cache_b.insert(
        CanonicalKey::from_dep_name("react"),
        peer_test_manifest(&[("18.3.1", &[], &[]), ("19.1.0", &[], &[])]),
    );
    cache_b.insert(
        CanonicalKey::from_dep_name("wrapper"),
        peer_test_manifest(&[("1.0.0", &[], &[("modern-plugin", "^1.0.0", false)])]),
    );
    cache_b.insert(
        CanonicalKey::from_dep_name("modern-plugin"),
        peer_test_manifest(&[("1.0.0", &[], &[("react", "^19.0.0", false)])]),
    );
    let roots_b = crate::RootDependencies::required(HashMap::from([(
        "wrapper".to_string(),
        "1.0.0".to_string(),
    )]))
    .with_own_peers(std::collections::BTreeMap::from([(
        "my-react".to_string(),
        vec!["npm:react@^18.0.0".to_string()],
    )]));
    let res_b = resolve_greedy_fused_with_cache_options_and_policy_roots(
        Arc::clone(&client),
        roots_b,
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        16,
        None,
        cache_b,
        true,
        true,
        ResolverPolicy::default(),
    )
    .await
    .expect("resolve aliased own peer alongside downstream canonical react@^19");
    assert_eq!(res_b.root_resolutions["my-react"].version, "18.3.1");
    assert_eq!(res_b.root_resolutions["react"].version, "19.1.0");
    assert!(
        res_b.peer_conflicts.is_empty(),
        "aliased own peer my-react must not pollute canonical react ambient provider: {:?}",
        res_b.peer_conflicts
    );

    // Part C: Optional-only peer group with an established ambient singleton binds
    // via the ambient singleton guard cleanly without bypassing it vacuously.
    let cache_c: SharedCache = Arc::new(dashmap::DashMap::new());
    cache_c.insert(
        CanonicalKey::from_dep_name("core-peer"),
        peer_test_manifest(&[("1.0.0", &[], &[]), ("2.0.0", &[], &[])]),
    );
    cache_c.insert(
        CanonicalKey::from_dep_name("starter"),
        peer_test_manifest(&[(
            "1.0.0",
            &[],
            &[("core-peer", "^1.0.0", false), ("later", "^1.0.0", false)],
        )]),
    );
    cache_c.insert(
        CanonicalKey::from_dep_name("later"),
        peer_test_manifest(&[("1.0.0", &[], &[("core-peer", "^1.0.0", true)])]),
    );
    let res_c = resolve_greedy_fused_with_cache_options_and_policy(
        client,
        HashMap::from([("starter".to_string(), "1.0.0".to_string())]),
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        16,
        None,
        cache_c,
        true,
        true,
        ResolverPolicy::default(),
    )
    .await
    .expect("resolve optional-only peer group after ambient singleton");
    let by_id_c: HashMap<_, _> = res_c
        .packages
        .iter()
        .map(|p| (p.resolution_id, p))
        .collect();
    let later = res_c
        .packages
        .iter()
        .find(|p| p.package.canonical_name() == "later")
        .unwrap();
    assert_eq!(
        by_id_c[&later.peer_targets["core-peer"]]
            .version
            .to_string(),
        "1.0.0"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn nested_provider_context_replaces_outer_clone_and_external_cycle_provider_terminates() {
    // Part A: `root(react@18) -> host17(react@17, react-dom, mid(react@18, react-dom, consumer(peer: react-dom)))`.
    // `mid`'s own `react-dom` (specialized back to react@18) must replace `host17`'s
    // cloned `react-dom` (react@17) in `mid`'s child context so `consumer` gets react@18.
    let res_a = resolve_cached_graph(
        &[("react", "18.3.1"), ("host17", "1.0.0")],
        &[
            (
                "react",
                peer_test_manifest(&[("17.0.2", &[], &[]), ("18.3.1", &[], &[])]),
            ),
            (
                "react-dom",
                peer_test_manifest(&[("1.0.0", &[], &[("react", ">=17", false)])]),
            ),
            (
                "consumer",
                peer_test_manifest(&[("1.0.0", &[], &[("react-dom", "^1.0.0", false)])]),
            ),
            (
                "mid",
                peer_test_manifest(&[(
                    "1.0.0",
                    &[
                        ("react", "18.3.1"),
                        ("react-dom", "1.0.0"),
                        ("consumer", "1.0.0"),
                    ],
                    &[],
                )]),
            ),
            (
                "host17",
                peer_test_manifest(&[(
                    "1.0.0",
                    &[
                        ("react", "17.0.2"),
                        ("react-dom", "1.0.0"),
                        ("mid", "1.0.0"),
                    ],
                    &[],
                )]),
            ),
        ],
    )
    .await;
    let by_id_a: HashMap<_, _> = res_a
        .packages
        .iter()
        .map(|p| (p.resolution_id, p))
        .collect();
    let host17 = by_id_a[&res_a.root_resolutions["host17"].target];
    let host17_rdom = by_id_a[&host17.dependency_targets["react-dom"]];
    let mid = by_id_a[&host17.dependency_targets["mid"]];
    let mid_rdom = by_id_a[&mid.dependency_targets["react-dom"]];
    let mid_consumer = by_id_a[&mid.dependency_targets["consumer"]];
    assert_eq!(
        by_id_a[&host17_rdom.peer_targets["react"]]
            .version
            .to_string(),
        "17.0.2"
    );
    assert_eq!(
        by_id_a[&mid_rdom.peer_targets["react"]].version.to_string(),
        "18.3.1"
    );
    assert_eq!(
        mid_consumer.peer_targets["react-dom"], mid_rdom.resolution_id,
        "consumer under mid must bind to mid's react-dom (react@18), not host17's outer clone"
    );

    // Part B: Nested mutual peer pair `peer-a` (`react >=17`, `peer-b`) & `peer-b` (`peer-a`)
    // under `host17(react@17) -> mid(react@18)`.
    let res_b = resolve_cached_graph(
        &[("react", "18.3.1"), ("host17", "1.0.0")],
        &[
            (
                "react",
                peer_test_manifest(&[("17.0.2", &[], &[]), ("18.3.1", &[], &[])]),
            ),
            (
                "peer-a",
                peer_test_manifest(&[(
                    "1.0.0",
                    &[],
                    &[("react", ">=17", false), ("peer-b", "^1.0.0", false)],
                )]),
            ),
            (
                "peer-b",
                peer_test_manifest(&[("1.0.0", &[], &[("peer-a", "^1.0.0", false)])]),
            ),
            (
                "mid",
                peer_test_manifest(&[(
                    "1.0.0",
                    &[
                        ("react", "18.3.1"),
                        ("peer-a", "1.0.0"),
                        ("peer-b", "1.0.0"),
                    ],
                    &[],
                )]),
            ),
            (
                "host17",
                peer_test_manifest(&[(
                    "1.0.0",
                    &[
                        ("react", "17.0.2"),
                        ("peer-a", "1.0.0"),
                        ("peer-b", "1.0.0"),
                        ("mid", "1.0.0"),
                    ],
                    &[],
                )]),
            ),
        ],
    )
    .await;
    let by_id_b: HashMap<_, _> = res_b
        .packages
        .iter()
        .map(|p| (p.resolution_id, p))
        .collect();
    let b_host17 = by_id_b[&res_b.root_resolutions["host17"].target];
    let b_mid = by_id_b[&b_host17.dependency_targets["mid"]];
    let b_mid_a = by_id_b[&b_mid.dependency_targets["peer-a"]];
    let b_mid_b = by_id_b[&b_mid.dependency_targets["peer-b"]];
    assert_eq!(
        by_id_b[&b_mid_a.peer_targets["react"]].version.to_string(),
        "18.3.1"
    );
    assert_eq!(
        b_mid_b.peer_targets["peer-a"], b_mid_a.resolution_id,
        "mid's peer-b must bind to mid's peer-a (react@18)"
    );
    assert_eq!(b_mid_a.peer_targets["peer-b"], b_mid_b.resolution_id);

    // Part C: 3-level nesting `root(react@19) -> outer(react@18, redux) -> inner(react@17, redux, toolkit)`.
    let res_c = resolve_cached_graph(
        &[("react", "19.1.0"), ("outer", "1.0.0")],
        &[
            (
                "react",
                peer_test_manifest(&[
                    ("17.0.2", &[], &[]),
                    ("18.3.1", &[], &[]),
                    ("19.1.0", &[], &[]),
                ]),
            ),
            (
                "redux",
                peer_test_manifest(&[("1.0.0", &[], &[("react", ">=17", false)])]),
            ),
            (
                "toolkit",
                peer_test_manifest(&[("1.0.0", &[], &[("redux", "^1.0.0", false)])]),
            ),
            (
                "inner",
                peer_test_manifest(&[(
                    "1.0.0",
                    &[
                        ("react", "17.0.2"),
                        ("redux", "1.0.0"),
                        ("toolkit", "1.0.0"),
                    ],
                    &[],
                )]),
            ),
            (
                "outer",
                peer_test_manifest(&[(
                    "1.0.0",
                    &[("react", "18.3.1"), ("redux", "1.0.0"), ("inner", "1.0.0")],
                    &[],
                )]),
            ),
        ],
    )
    .await;
    let by_id_c: HashMap<_, _> = res_c
        .packages
        .iter()
        .map(|p| (p.resolution_id, p))
        .collect();
    let outer = by_id_c[&res_c.root_resolutions["outer"].target];
    let inner = by_id_c[&outer.dependency_targets["inner"]];
    let inner_redux = by_id_c[&inner.dependency_targets["redux"]];
    let inner_toolkit = by_id_c[&inner.dependency_targets["toolkit"]];
    assert_eq!(
        by_id_c[&inner_redux.peer_targets["react"]]
            .version
            .to_string(),
        "17.0.2"
    );
    assert_eq!(
        inner_toolkit.peer_targets["redux"], inner_redux.resolution_id,
        "inner's toolkit must bind to inner's redux (react@17), not outer's redux (react@18)"
    );

    // Part D: Dependency cycle `cyc-a -> {cyc-b, cyc-c}`, `cyc-b -> cyc-a` where
    // `cyc-c` is outside the SCC (`cyc-b` peers `cyc-c`, `cyc-c` peers `cyc-a`),
    // alongside another version `cyc-a@2.0.0`. Must terminate cleanly with zero clone-cap conflict.
    let res_d = resolve_cached_graph(
        &[("cyc-a", "1.0.0"), ("other", "1.0.0")],
        &[
            (
                "cyc-a",
                peer_test_manifest(&[
                    ("1.0.0", &[("cyc-b", "1.0.0"), ("cyc-c", "1.0.0")], &[]),
                    ("2.0.0", &[("cyc-c", "1.0.0")], &[]),
                ]),
            ),
            (
                "cyc-b",
                peer_test_manifest(&[(
                    "1.0.0",
                    &[("cyc-a", "1.0.0")],
                    &[("cyc-c", "^1.0.0", false)],
                )]),
            ),
            (
                "cyc-c",
                peer_test_manifest(&[("1.0.0", &[], &[("cyc-a", ">=1.0.0", false)])]),
            ),
            (
                "other",
                peer_test_manifest(&[("1.0.0", &[("cyc-a", "2.0.0")], &[])]),
            ),
        ],
    )
    .await;
    assert!(
        res_d.packages.len() <= 12,
        "cycle with external peered child must terminate cleanly without clone explosion (got {} packages)",
        res_d.packages.len()
    );
    assert!(
        res_d.peer_conflicts.is_empty(),
        "cycle with external peered child must not hit clone cap: {:?}",
        res_d.peer_conflicts
    );
    let by_id_d: HashMap<_, _> = res_d
        .packages
        .iter()
        .map(|p| (p.resolution_id, p))
        .collect();
    let d_a1 = by_id_d[&res_d.root_resolutions["cyc-a"].target];
    let d_b1 = by_id_d[&d_a1.dependency_targets["cyc-b"]];
    let d_c1 = by_id_d[&d_a1.dependency_targets["cyc-c"]];
    assert_eq!(
        by_id_d[&d_c1.peer_targets["cyc-a"]].version.to_string(),
        "1.0.0"
    );
    assert_eq!(d_b1.peer_targets["cyc-c"], d_c1.resolution_id);
}

#[tokio::test(flavor = "current_thread")]
async fn mixed_aliased_own_peer_and_cross_pass_scoped_override_root_ownership() {
    let client = Arc::new(RegistryClient::new().with_cache_dir(None));

    // Part A: Own aliased required peer `"my-react": "npm:react@^18"` alongside a
    // direct plugin requiring canonical `react@^19` in the SAME peer-drain pass.
    let cache_a: SharedCache = Arc::new(dashmap::DashMap::new());
    cache_a.insert(
        CanonicalKey::from_dep_name("react"),
        peer_test_manifest(&[("18.3.1", &[], &[]), ("19.1.0", &[], &[])]),
    );
    cache_a.insert(
        CanonicalKey::from_dep_name("modern-plugin"),
        peer_test_manifest(&[("1.0.0", &[], &[("react", "^19.0.0", false)])]),
    );
    let roots_a = crate::RootDependencies::required(HashMap::from([(
        "modern-plugin".to_string(),
        "1.0.0".to_string(),
    )]))
    .with_own_peers(std::collections::BTreeMap::from([(
        "my-react".to_string(),
        vec!["npm:react@^18.0.0".to_string()],
    )]));
    let res_a = resolve_greedy_fused_with_cache_options_and_policy_roots(
        Arc::clone(&client),
        roots_a,
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        16,
        None,
        cache_a,
        true,
        true,
        ResolverPolicy::default(),
    )
    .await
    .expect("resolve mixed aliased own peer and direct canonical peer consumer");
    let by_id_a: HashMap<_, _> = res_a
        .packages
        .iter()
        .map(|p| (p.resolution_id, p))
        .collect();
    assert_eq!(res_a.root_resolutions["my-react"].version, "18.3.1");
    assert_eq!(res_a.root_resolutions["react"].version, "19.1.0");
    assert_eq!(
        res_a.root_aliases.get("my-react").map(String::as_str),
        Some("react")
    );
    let plugin_a = by_id_a[&res_a.root_resolutions["modern-plugin"].target];
    assert_eq!(
        by_id_a[&plugin_a.peer_targets["react"]].version.to_string(),
        "19.1.0"
    );
    assert!(
        res_a.peer_conflicts.is_empty(),
        "aliased own peer must not conflict with canonical react peer consumer: {:?}",
        res_a.peer_conflicts
    );

    // Part B: Cross-pass scoped override root reclamation — Pass 1 resolves
    // `starter>core-peer = 1.0.0`; Pass 2 discovers `later` with normal required
    // peer `core-peer@^2.0.0`. Normal 2.0.0 must reclaim root slot `core-peer`.
    let cache_b: SharedCache = Arc::new(dashmap::DashMap::new());
    cache_b.insert(
        CanonicalKey::from_dep_name("core-peer"),
        peer_test_manifest(&[("1.0.0", &[], &[]), ("2.0.0", &[], &[])]),
    );
    cache_b.insert(
        CanonicalKey::from_dep_name("starter"),
        peer_test_manifest(&[(
            "1.0.0",
            &[],
            &[("core-peer", "^2.0.0", false), ("later", "^1.0.0", false)],
        )]),
    );
    cache_b.insert(
        CanonicalKey::from_dep_name("later"),
        peer_test_manifest(&[("1.0.0", &[], &[("core-peer", "^2.0.0", false)])]),
    );
    let overrides_b = OverrideSet::parse(
        &HashMap::from([("starter>core-peer".to_string(), "1.0.0".to_string())]),
        &HashMap::new(),
        &HashMap::new(),
    )
    .unwrap();
    let res_b = resolve_greedy_fused_with_cache_options_and_policy(
        Arc::clone(&client),
        HashMap::from([("starter".to_string(), "1.0.0".to_string())]),
        overrides_b,
        RouteTable::from_mode_only(RouteMode::Direct),
        16,
        None,
        cache_b,
        true,
        true,
        ResolverPolicy::default(),
    )
    .await
    .expect("resolve cross-pass scoped override followed by normal peer consumer");
    let by_id_b: HashMap<_, _> = res_b
        .packages
        .iter()
        .map(|p| (p.resolution_id, p))
        .collect();
    let starter_b = by_id_b[&res_b.root_resolutions["starter"].target];
    let later_b = res_b
        .packages
        .iter()
        .find(|p| p.package.canonical_name() == "later")
        .unwrap();
    assert_eq!(
        by_id_b[&starter_b.peer_targets["core-peer"]]
            .version
            .to_string(),
        "1.0.0"
    );
    assert_eq!(
        by_id_b[&later_b.peer_targets["core-peer"]]
            .version
            .to_string(),
        "2.0.0"
    );
    assert_eq!(
        res_b.root_resolutions["core-peer"].version, "2.0.0",
        "normal peer provider arriving in a later pass must reclaim the public root slot from an earlier scoped override"
    );
    assert!(res_b.peer_conflicts.is_empty());

    // Part C: Cross-pass second scoped override (`starter>core-peer = 1.0.0` in pass 1,
    // `later>core-peer = 2.0.0` in pass 2) keeps pass 1's root slot cleanly without
    // claiming a second public root entry.
    let cache_c: SharedCache = Arc::new(dashmap::DashMap::new());
    cache_c.insert(
        CanonicalKey::from_dep_name("core-peer"),
        peer_test_manifest(&[("1.0.0", &[], &[]), ("2.0.0", &[], &[])]),
    );
    cache_c.insert(
        CanonicalKey::from_dep_name("starter"),
        peer_test_manifest(&[(
            "1.0.0",
            &[],
            &[("core-peer", "*", false), ("later", "^1.0.0", false)],
        )]),
    );
    cache_c.insert(
        CanonicalKey::from_dep_name("later"),
        peer_test_manifest(&[("1.0.0", &[], &[("core-peer", "*", false)])]),
    );
    let overrides_c = OverrideSet::parse(
        &HashMap::from([
            ("starter>core-peer".to_string(), "1.0.0".to_string()),
            ("later>core-peer".to_string(), "2.0.0".to_string()),
        ]),
        &HashMap::new(),
        &HashMap::new(),
    )
    .unwrap();
    let res_c = resolve_greedy_fused_with_cache_options_and_policy(
        client,
        HashMap::from([("starter".to_string(), "1.0.0".to_string())]),
        overrides_c,
        RouteTable::from_mode_only(RouteMode::Direct),
        16,
        None,
        cache_c,
        true,
        true,
        ResolverPolicy::default(),
    )
    .await
    .expect("resolve cross-pass distinct scoped overrides");
    let by_id_c: HashMap<_, _> = res_c
        .packages
        .iter()
        .map(|p| (p.resolution_id, p))
        .collect();
    let starter_c = by_id_c[&res_c.root_resolutions["starter"].target];
    let later_c = res_c
        .packages
        .iter()
        .find(|p| p.package.canonical_name() == "later")
        .unwrap();
    assert_eq!(
        by_id_c[&starter_c.peer_targets["core-peer"]]
            .version
            .to_string(),
        "1.0.0"
    );
    assert_eq!(
        by_id_c[&later_c.peer_targets["core-peer"]]
            .version
            .to_string(),
        "2.0.0"
    );
    assert_eq!(res_c.root_resolutions["core-peer"].version, "1.0.0");
    assert!(res_c.peer_conflicts.is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn cycle_independent_provider_clone_stays_isolated_across_hosts_through_cyclic_scc() {
    // Two hosts provide different React-specialized clones of `provider`
    // (`react@18` vs `react@17`), and both reach `mid(react@17) -> cyc-a <-> cyc-b -> provider`,
    // where `cyc-a` peers on `provider`, `cyc-b` depends on `provider`, and `provider`
    // peers ONLY on `react` (independent of `{cyc-a, cyc-b}`).
    // Cyclic-SCC normalization must NOT normalize `provider`, so `host18`'s `cyc-a`
    // still receives `provider(react@18)` while `host17`'s `cyc-a` receives `provider(react@17)`.
    let result = resolve_cached_graph(
        &[("host18", "1.0.0"), ("host17", "1.0.0")],
        &[
            (
                "react",
                peer_test_manifest(&[("17.0.2", &[], &[]), ("18.3.1", &[], &[])]),
            ),
            (
                "provider",
                peer_test_manifest(&[("1.0.0", &[], &[("react", ">=17", false)])]),
            ),
            (
                "cyc-a",
                peer_test_manifest(&[(
                    "1.0.0",
                    &[("cyc-b", "1.0.0")],
                    &[("provider", "^1.0.0", false)],
                )]),
            ),
            (
                "cyc-b",
                peer_test_manifest(&[("1.0.0", &[("cyc-a", "1.0.0"), ("provider", "1.0.0")], &[])]),
            ),
            (
                "mid",
                peer_test_manifest(&[("1.0.0", &[("react", "17.0.2"), ("cyc-a", "1.0.0")], &[])]),
            ),
            (
                "host18",
                peer_test_manifest(&[(
                    "1.0.0",
                    &[("react", "18.3.1"), ("provider", "1.0.0"), ("mid", "1.0.0")],
                    &[],
                )]),
            ),
            (
                "host17",
                peer_test_manifest(&[(
                    "1.0.0",
                    &[("react", "17.0.2"), ("provider", "1.0.0"), ("mid", "1.0.0")],
                    &[],
                )]),
            ),
        ],
    )
    .await;

    assert!(
        result.peer_conflicts.is_empty(),
        "must not hit clone cap: {:?}",
        result.peer_conflicts
    );
    let by_id: HashMap<_, _> = result
        .packages
        .iter()
        .map(|p| (p.resolution_id, p))
        .collect();
    let host18 = by_id[&result.root_resolutions["host18"].target];
    let host18_mid = by_id[&host18.dependency_targets["mid"]];
    let host18_a = by_id[&host18_mid.dependency_targets["cyc-a"]];
    let host18_provider = by_id[&host18_a.peer_targets["provider"]];
    assert_eq!(
        by_id[&host18_provider.peer_targets["react"]]
            .version
            .to_string(),
        "18.3.1",
        "host18's cyc-a must bind to host18's provider(react@18), not collapse with host17's provider(react@17)"
    );

    let host17 = by_id[&result.root_resolutions["host17"].target];
    let host17_mid = by_id[&host17.dependency_targets["mid"]];
    let host17_a = by_id[&host17_mid.dependency_targets["cyc-a"]];
    let host17_provider = by_id[&host17_a.peer_targets["provider"]];
    assert_eq!(
        by_id[&host17_provider.peer_targets["react"]]
            .version
            .to_string(),
        "17.0.2",
        "host17's cyc-a must bind to host17's provider(react@17)"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn local_override_scoped_peer_root_slot_is_demoted_by_later_normal_registry_peer() {
    let client = Arc::new(RegistryClient::new().with_cache_dir(None));
    let local_ver = NpmVersion::parse("1.0.0").unwrap();
    let local_info = CachedPackageInfo::from_manifest_versions(
        Some("1970-01-01T00:00:00.000Z".to_string()),
        true,
        false,
        HashSet::new(),
        HashSet::from([local_ver.clone()]),
        true,
        None,
        vec![crate::provider::ManifestVersion {
            version: local_ver,
            dependencies: Vec::new(),
            peer_dependencies: Vec::new(),
            node_engine: None,
            platform: None,
            dist: Default::default(),
        }],
    );
    let mut core_manifest = (*peer_test_manifest(&[("2.0.0", &[], &[])])).clone();
    core_manifest.local_override_manifests = Some(Arc::new(local_info));

    let cache: SharedCache = Arc::new(dashmap::DashMap::new());
    cache.insert(
        CanonicalKey::from_dep_name("core-peer"),
        Arc::new(core_manifest),
    );
    cache.insert(
        CanonicalKey::from_dep_name("starter"),
        peer_test_manifest(&[(
            "1.0.0",
            &[],
            &[("core-peer", "^2.0.0", false), ("later", "^1.0.0", false)],
        )]),
    );
    cache.insert(
        CanonicalKey::from_dep_name("later"),
        peer_test_manifest(&[("1.0.0", &[], &[("core-peer", "^2.0.0", false)])]),
    );

    let overrides = OverrideSet::parse(
        &HashMap::from([(
            "starter>core-peer".to_string(),
            "local-override:1.0.0".to_string(),
        )]),
        &HashMap::new(),
        &HashMap::new(),
    )
    .unwrap();
    let result = resolve_greedy_fused_with_cache_options_and_policy(
        client,
        HashMap::from([("starter".to_string(), "1.0.0".to_string())]),
        overrides,
        RouteTable::from_mode_only(RouteMode::Direct),
        16,
        None,
        cache,
        true,
        true,
        ResolverPolicy::default(),
    )
    .await
    .expect("resolve local-override scoped peer followed by normal registry peer");

    let by_id: HashMap<_, _> = result
        .packages
        .iter()
        .map(|p| (p.resolution_id, p))
        .collect();
    let starter = by_id[&result.root_resolutions["starter"].target];
    let later = result
        .packages
        .iter()
        .find(|p| p.package.canonical_name() == "later")
        .unwrap();
    let starter_core_id = starter.peer_targets["core-peer"];
    let later_core_id = later.peer_targets["core-peer"];
    assert_eq!(by_id[&starter_core_id].version.to_string(), "1.0.0");
    assert!(
        result.local_override_nodes.contains(&starter_core_id),
        "starter's core-peer must be the local override node"
    );
    assert_eq!(by_id[&later_core_id].version.to_string(), "2.0.0");
    assert!(
        !result.local_override_nodes.contains(&later_core_id),
        "later's core-peer must be the registry node"
    );
    assert_eq!(
        result.root_resolutions["core-peer"].version, "2.0.0",
        "normal registry peer arriving in a later pass must demote and replace a local-override scoped peer root slot"
    );
    assert!(
        !result
            .local_override_nodes
            .contains(&result.root_resolutions["core-peer"].target),
        "public root resolution for core-peer must point to the normal registry node"
    );
    assert!(result.peer_conflicts.is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn aliased_own_peer_alongside_deferring_canonical_peer_synthesizes_once() {
    // Root has aliased own required peer `"my-dom": "npm:rx-dom@^18.0.0"`,
    // direct `plugin-a` requiring canonical `rx-dom@^19.0.0`, and direct
    // `plugin-b` requiring `z-core@^19.0.0`. Because `"rx-dom" < "z-core"`,
    // `rx-dom` is popped FIRST while `z-core` is still in `in_queue`, so
    // `rx-dom`'s canonical subgroup returns `DeferToLaterInPass`. The aliased
    // own peer `my-dom` must be synthesized exactly once and never duplicated.
    let client = Arc::new(RegistryClient::new().with_cache_dir(None));
    let z_core_manifest = peer_test_manifest(&[("18.3.1", &[], &[]), ("19.1.0", &[], &[])]);
    let rx_dom_manifest = peer_test_manifest(&[
        ("18.3.1", &[], &[("z-core", "^18.0.0", false)]),
        ("19.1.0", &[], &[("z-core", "^19.0.0", false)]),
    ]);

    // Direct single-pass drain assertion: verify `drain_peer_requirements_one_pass`
    // emits exactly ONE synthesized edge for `my-dom` even when canonical `rx-dom`
    // defers behind `z-core` in the same pass.
    let mut state = super::state::ResolveState::new(HashMap::new(), OverrideSet::empty());
    state.nodes.push(super::state::ResolvedNodeBuilder {
        canonical: CanonicalKey::Root,
        version: NpmVersion::new(0, 0, 0),
        optional: false,
        self_platform_compatible: true,
        host_materializable: true,
        deferred_selected_event: None,
        children: Vec::new(),
    });
    state.nodes.push(super::state::ResolvedNodeBuilder {
        canonical: CanonicalKey::from_dep_name("plugin-a"),
        version: NpmVersion::new(1, 0, 0),
        optional: false,
        self_platform_compatible: true,
        host_materializable: true,
        deferred_selected_event: None,
        children: Vec::new(),
    });
    state.nodes.push(super::state::ResolvedNodeBuilder {
        canonical: CanonicalKey::from_dep_name("plugin-b"),
        version: NpmVersion::new(1, 0, 0),
        optional: false,
        self_platform_compatible: true,
        host_materializable: true,
        deferred_selected_event: None,
        children: Vec::new(),
    });
    state.peer_requirements.push(super::types::PeerRequirement {
        consumer: 0,
        peer_name: "my-dom".to_string(),
        canonical: CanonicalKey::from_dep_name("rx-dom"),
        range: NpmRange::parse_registry_spec("^18.0.0").unwrap(),
        optional: false,
        range_overridden: false,
        from_local_override: false,
    });
    state.peer_requirements.push(super::types::PeerRequirement {
        consumer: 1,
        peer_name: "rx-dom".to_string(),
        canonical: CanonicalKey::from_dep_name("rx-dom"),
        range: NpmRange::parse_registry_spec("^19.0.0").unwrap(),
        optional: false,
        range_overridden: false,
        from_local_override: false,
    });
    state.peer_requirements.push(super::types::PeerRequirement {
        consumer: 2,
        peer_name: "z-core".to_string(),
        canonical: CanonicalKey::from_dep_name("z-core"),
        range: NpmRange::parse_registry_spec("^19.0.0").unwrap(),
        optional: false,
        range_overridden: false,
        from_local_override: false,
    });
    let z_core_for_fetch = Arc::clone(&z_core_manifest);
    let rx_dom_for_fetch = Arc::clone(&rx_dom_manifest);
    let synthesized = super::peer::drain_peer_requirements_one_pass(
        &mut state,
        true,
        move |canonical: CanonicalKey| {
            let z = Arc::clone(&z_core_for_fetch);
            let d = Arc::clone(&rx_dom_for_fetch);
            async move {
                match canonical.as_canonical_cow().as_ref() {
                    "z-core" => Ok(z),
                    "rx-dom" => Ok(d),
                    other => panic!("unexpected peer fetch: {other}"),
                }
            }
        },
    )
    .await
    .expect("drain peer requirements one pass");
    assert_eq!(
        synthesized
            .iter()
            .filter(|e| e.local_name == "my-dom")
            .count(),
        1,
        "aliased own peer my-dom must be synthesized exactly once when canonical rx-dom defers: {synthesized:?}"
    );
    assert_eq!(
        synthesized
            .iter()
            .filter(|e| e.local_name == "rx-dom")
            .count(),
        1,
        "canonical rx-dom must be synthesized once after deferral: {synthesized:?}"
    );

    // End-to-end fused resolution assertion.
    let cache: SharedCache = Arc::new(dashmap::DashMap::new());
    cache.insert(CanonicalKey::from_dep_name("z-core"), z_core_manifest);
    cache.insert(CanonicalKey::from_dep_name("rx-dom"), rx_dom_manifest);
    cache.insert(
        CanonicalKey::from_dep_name("plugin-a"),
        peer_test_manifest(&[("1.0.0", &[], &[("rx-dom", "^19.0.0", false)])]),
    );
    cache.insert(
        CanonicalKey::from_dep_name("plugin-b"),
        peer_test_manifest(&[("1.0.0", &[], &[("z-core", "^19.0.0", false)])]),
    );

    let roots = crate::RootDependencies::required(HashMap::from([
        ("plugin-a".to_string(), "1.0.0".to_string()),
        ("plugin-b".to_string(), "1.0.0".to_string()),
    ]))
    .with_own_peers(std::collections::BTreeMap::from([(
        "my-dom".to_string(),
        vec!["npm:rx-dom@^18.0.0".to_string()],
    )]));

    let result = resolve_greedy_fused_with_cache_options_and_policy_roots(
        client,
        roots,
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        16,
        None,
        cache,
        true,
        true,
        ResolverPolicy::default(),
    )
    .await
    .expect("resolve aliased own peer alongside deferring canonical peer");

    assert_eq!(result.root_resolutions["my-dom"].version, "18.3.1");
    assert_eq!(result.root_resolutions["rx-dom"].version, "19.1.0");
    assert_eq!(result.root_resolutions["z-core"].version, "19.1.0");
    assert_eq!(
        result
            .ambient_peer_installs
            .iter()
            .filter(|n| n.as_str() == "my-dom")
            .count(),
        1,
        "aliased own peer my-dom must be recorded exactly once in ambient_peer_installs"
    );
    let dom_18_count = result
        .packages
        .iter()
        .filter(|p| p.package.canonical_name() == "rx-dom" && p.version.to_string() == "18.3.1")
        .count();
    assert_eq!(
        dom_18_count, 1,
        "aliased own peer rx-dom@18.3.1 must not be synthesized twice when canonical rx-dom defers"
    );
}

#[tokio::test]
async fn transitive_pure_dist_tag_without_edge_pin_resolves_live_tag_instead_of_unrelated_locked_version()
 {
    let client = Arc::new(RegistryClient::new());
    let cache: SharedCache = Arc::new(dashmap::DashMap::new());
    cache.insert(
        CanonicalKey::from_dep_name("@apollo/react-hooks"),
        peer_test_manifest(&[("4.0.0", &[("@apollo/client", "latest")], &[])]),
    );
    cache.insert(
        CanonicalKey::from_dep_name("@apollo/client"),
        peer_test_manifest(&[("3.11.8", &[], &[]), ("4.3.12", &[], &[])]),
    );

    let locked = Arc::new(crate::PreferredVersionSet::new(AHashMap::from([(
        CanonicalKey::from_dep_name("@apollo/client"),
        vec![NpmVersion::parse("3.11.8").unwrap()],
    )])));
    let policy = ResolverPolicy::default()
        .with_preferred_versions(Arc::clone(&locked))
        .with_enforced_locked_versions(true)
        .with_enforced_locked_versions_set(locked);

    let roots = crate::RootDependencies::required(HashMap::from([(
        "@apollo/react-hooks".to_string(),
        "4.0.0".to_string(),
    )]));

    let result = resolve_greedy_fused_with_cache_options_and_policy_roots(
        client,
        roots,
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        cache,
        true,
        true,
        policy,
    )
    .await
    .expect("resolve unpinned transitive dist-tag");

    let apollo_client = result
        .packages
        .iter()
        .find(|p| p.package.canonical_name() == "@apollo/client")
        .expect("@apollo/client must be resolved");
    assert_eq!(
        apollo_client.version.to_string(),
        "4.3.12",
        "unpinned transitive dist-tag must resolve live latest instead of inheriting an unrelated locked version"
    );
}

#[tokio::test]
async fn transitive_pure_dist_tag_keeps_parent_edge_pin_even_when_root_declares_newer_version() {
    let client = Arc::new(RegistryClient::new());
    let cache: SharedCache = Arc::new(dashmap::DashMap::new());
    cache.insert(
        CanonicalKey::from_dep_name("@apollo/react-hooks"),
        peer_test_manifest(&[("4.0.0", &[("@apollo/client", "latest")], &[])]),
    );
    cache.insert(
        CanonicalKey::from_dep_name("@apollo/client"),
        peer_test_manifest(&[
            ("3.11.8", &[], &[]),
            ("4.0.0", &[], &[]),
            ("4.3.12", &[], &[]),
        ]),
    );

    let preferred = Arc::new(crate::PreferredVersionSet::new(AHashMap::from([(
        CanonicalKey::from_dep_name("@apollo/client"),
        vec![
            NpmVersion::parse("4.3.12").unwrap(),
            NpmVersion::parse("3.11.8").unwrap(),
        ],
    )])));
    let edge_pins = Arc::new(crate::EdgePinSet::new(AHashMap::from([(
        (
            CanonicalKey::from_dep_name("@apollo/react-hooks"),
            NpmVersion::parse("4.0.0").unwrap(),
            "@apollo/client".to_string(),
        ),
        vec![NpmVersion::parse("3.11.8").unwrap()],
    )])));
    let policy = ResolverPolicy::default()
        .with_preferred_versions(Arc::clone(&preferred))
        .with_edge_preferred_versions(edge_pins)
        .with_enforced_locked_versions(true)
        .with_enforced_locked_versions_set(preferred);

    let roots = crate::RootDependencies::required(HashMap::from([
        ("@apollo/react-hooks".to_string(), "4.0.0".to_string()),
        ("@apollo/client".to_string(), "^4.0.0".to_string()),
    ]));

    let result = resolve_greedy_fused_with_cache_options_and_policy_roots(
        client,
        roots,
        OverrideSet::empty(),
        RouteTable::from_mode_only(RouteMode::Direct),
        8,
        None,
        cache,
        true,
        true,
        policy,
    )
    .await
    .expect("resolve transitive dist-tag with competing root dependency");

    let hooks = result
        .packages
        .iter()
        .find(|p| p.package.canonical_name() == "@apollo/react-hooks")
        .expect("@apollo/react-hooks must be resolved");
    assert!(
        hooks
            .dependencies
            .iter()
            .any(|(dep, ver)| dep == "@apollo/client" && ver == "3.11.8"),
        "parent edge pin for transitive dist-tag must survive a competing root version; got {:?}",
        hooks.dependencies
    );
}

#[test]
fn transitive_pure_dist_tag_fails_closed_when_enforced_edge_pin_is_missing() {
    let canonical = CanonicalKey::from_dep_name("@apollo/client");
    let parent_canonical = CanonicalKey::from_dep_name("@apollo/react-hooks");
    let parent_version = NpmVersion::parse("4.0.0").unwrap();
    let info = peer_test_manifest(&[("4.3.12", &[], &[])]);
    let range = NpmRange::parse("latest").unwrap();

    let missing_v = NpmVersion::parse("3.11.8").unwrap();
    let locked = Arc::new(crate::PreferredVersionSet::new(AHashMap::from([(
        canonical.clone(),
        vec![missing_v.clone()],
    )])));
    let edge_pins = Arc::new(crate::EdgePinSet::new(AHashMap::from([(
        (
            parent_canonical.clone(),
            parent_version.clone(),
            "@apollo/client".to_string(),
        ),
        vec![missing_v.clone()],
    )])));
    let policy = ResolverPolicy::default()
        .with_preferred_versions(Arc::clone(&locked))
        .with_edge_preferred_versions(edge_pins)
        .with_enforced_locked_versions(true)
        .with_enforced_locked_versions_set(locked);

    let pick = super::version::find_best_version_with_policy_for_parent_edge(
        &canonical,
        "@apollo/client",
        Some((&parent_canonical, &parent_version, &[])),
        &info,
        &range,
        &policy,
        false,
    );
    assert!(
        matches!(pick, super::version::VersionPick::MissingLockedVersion { version } if version == missing_v),
        "missing enforced parent edge pin for transitive pure dist-tag must fail closed"
    );
}

#[test]
fn transitive_pure_dist_tag_moves_to_live_tag_when_locked_versions_not_enforced() {
    let canonical = CanonicalKey::from_dep_name("@apollo/client");
    let parent_canonical = CanonicalKey::from_dep_name("@apollo/react-hooks");
    let parent_version = NpmVersion::parse("4.0.0").unwrap();
    let info = peer_test_manifest(&[("3.11.8", &[], &[]), ("4.3.12", &[], &[])]);
    let range = NpmRange::parse("latest").unwrap();

    let locked = Arc::new(crate::PreferredVersionSet::new(AHashMap::from([(
        canonical.clone(),
        vec![NpmVersion::parse("3.11.8").unwrap()],
    )])));
    let policy = ResolverPolicy::default().with_preferred_versions(locked);

    let pick = super::version::find_best_version_with_policy_for_parent_edge(
        &canonical,
        "@apollo/client",
        Some((&parent_canonical, &parent_version, &[])),
        &info,
        &range,
        &policy,
        false,
    );
    assert!(
        matches!(pick, super::version::VersionPick::Picked(v) if v.to_string() == "4.3.12"),
        "when locked versions are not enforced (--update), transitive dist-tag must move to latest"
    );
}

#[test]
fn direct_unpinned_pure_dist_tag_does_not_inherit_unrelated_preferred_version() {
    let canonical = CanonicalKey::from_dep_name("@apollo/client");
    let info = peer_test_manifest(&[("3.11.8", &[], &[]), ("4.3.12", &[], &[])]);
    let range = NpmRange::parse("latest").unwrap();

    let locked = Arc::new(crate::PreferredVersionSet::new(AHashMap::from([(
        canonical.clone(),
        vec![NpmVersion::parse("3.11.8").unwrap()],
    )])));
    let policy = ResolverPolicy::default()
        .with_preferred_versions(Arc::clone(&locked))
        .with_enforced_locked_versions(true)
        .with_enforced_locked_versions_set(locked);

    let pick = super::version::find_best_version_with_policy_for_direct_edge(
        &canonical,
        "@apollo/client",
        &info,
        &range,
        &policy,
        true,
    );
    assert!(
        matches!(pick, super::version::VersionPick::Picked(v) if v.to_string() == "4.3.12"),
        "newly added direct pure dist-tag without a direct pin must resolve live latest"
    );
}

#[test]
fn transitive_tag_pin_ignores_edge_when_alias_override_changes_target_canonical_name() {
    let old_canonical = CanonicalKey::from_dep_name("foo");
    let new_canonical = CanonicalKey::from_dep_name("bar");
    let parent_canonical = CanonicalKey::from_dep_name("parent");
    let parent_version = NpmVersion::parse("1.0.0").unwrap();
    let info = peer_test_manifest(&[("1.0.0", &[], &[]), ("2.0.0", &[], &[])]);
    let range = NpmRange::parse("latest").unwrap();

    let old_v = NpmVersion::parse("1.0.0").unwrap();
    let locked = Arc::new(crate::PreferredVersionSet::new(AHashMap::from([(
        old_canonical.clone(),
        vec![old_v.clone()],
    )])));
    let edge_pins = Arc::new(crate::EdgePinSet::with_targets(
        AHashMap::from([(
            (
                parent_canonical.clone(),
                parent_version.clone(),
                "foo".to_string(),
            ),
            vec![old_v],
        )]),
        AHashMap::from([(
            (
                parent_canonical.clone(),
                parent_version.clone(),
                "foo".to_string(),
            ),
            old_canonical,
        )]),
    ));
    let policy = ResolverPolicy::default()
        .with_preferred_versions(Arc::clone(&locked))
        .with_edge_preferred_versions(edge_pins)
        .with_enforced_locked_versions(true)
        .with_enforced_locked_versions_set(locked);

    let pick = super::version::find_best_version_with_policy_for_parent_edge(
        &new_canonical,
        "foo",
        Some((&parent_canonical, &parent_version, &[])),
        &info,
        &range,
        &policy,
        false,
    );
    assert!(
        matches!(pick, super::version::VersionPick::Picked(v) if v.to_string() == "2.0.0"),
        "transitive tag pin targeting `foo` must not apply after alias override switches canonical target to `bar`"
    );
}

#[test]
fn transitive_tag_pin_is_skipped_when_package_extensions_extends_that_edge() {
    let canonical = CanonicalKey::from_dep_name("dep");
    let parent_canonical = CanonicalKey::from_dep_name("parent");
    let parent_version = NpmVersion::parse("1.0.0").unwrap();
    let info = peer_test_manifest(&[("1.0.0", &[], &[]), ("2.0.0", &[], &[])]);
    let range = NpmRange::parse("latest").unwrap();

    let locked_v = NpmVersion::parse("1.0.0").unwrap();
    let locked = Arc::new(crate::PreferredVersionSet::new(AHashMap::from([(
        canonical.clone(),
        vec![locked_v.clone()],
    )])));
    let edge_pins = Arc::new(crate::EdgePinSet::new(AHashMap::from([(
        (
            parent_canonical.clone(),
            parent_version.clone(),
            "dep".to_string(),
        ),
        vec![locked_v],
    )])));
    let extensions = Arc::new(
        crate::PackageExtensionSet::compile(&std::collections::BTreeMap::from([(
            "parent@1.0.0".to_string(),
            crate::PackageExtensionInput {
                dependencies: std::collections::BTreeMap::from([(
                    "dep".to_string(),
                    "latest".to_string(),
                )]),
                ..Default::default()
            },
        )]))
        .unwrap(),
    );
    let policy = ResolverPolicy::default()
        .with_preferred_versions(Arc::clone(&locked))
        .with_edge_preferred_versions(edge_pins)
        .with_package_extensions(extensions)
        .with_enforced_locked_versions(true)
        .with_enforced_locked_versions_set(locked);

    let pick = super::version::find_best_version_with_policy_for_parent_edge(
        &canonical,
        "dep",
        Some((&parent_canonical, &parent_version, &[])),
        &info,
        &range,
        &policy,
        false,
    );
    assert!(
        matches!(pick, super::version::VersionPick::Picked(v) if v.to_string() == "2.0.0"),
        "packageExtensions changing a transitive dependency to `latest` must not stay pinned to an older locked version"
    );
}

#[test]
fn missing_enforced_locked_version_for_edge_reports_missing_transitive_tag_pin_for_exact_recovery()
{
    let canonical = CanonicalKey::from_dep_name("lagging");
    let parent_canonical = CanonicalKey::from_dep_name("parent");
    let parent_version = NpmVersion::parse("1.0.0").unwrap();
    let info = peer_test_manifest(&[("2.0.0", &[], &[])]);
    let range = NpmRange::parse("latest").unwrap();

    let locked_v = NpmVersion::parse("1.2.0").unwrap();
    let locked = Arc::new(crate::PreferredVersionSet::new(AHashMap::from([(
        canonical.clone(),
        vec![locked_v.clone()],
    )])));
    let edge_pins = Arc::new(crate::EdgePinSet::new(AHashMap::from([(
        (
            parent_canonical.clone(),
            parent_version.clone(),
            "lagging".to_string(),
        ),
        vec![locked_v.clone()],
    )])));
    let policy = ResolverPolicy::default()
        .with_preferred_versions(Arc::clone(&locked))
        .with_edge_preferred_versions(edge_pins)
        .with_enforced_locked_versions(true)
        .with_enforced_locked_versions_set(locked);

    let missing = super::version::missing_enforced_locked_version_for_edge(
        &canonical,
        Some("lagging"),
        Some((&parent_canonical, &parent_version, &[])),
        &info,
        &range,
        &policy,
        false,
    );
    assert_eq!(
        missing,
        Some(&locked_v),
        "exact-version recovery must see missing enforced transitive dist-tag pin"
    );
}

#[test]
fn edge_pin_set_separates_distinct_alias_targets_and_hashes_target_in_fingerprint() {
    let parent = CanonicalKey::from_dep_name("host");
    let parent_v = NpmVersion::parse("1.0.0").unwrap();
    let target_a = CanonicalKey::from_dep_name("target-a");
    let target_b = CanonicalKey::from_dep_name("target-b");
    let v1 = NpmVersion::parse("1.0.0").unwrap();
    let v2 = NpmVersion::parse("2.0.0").unwrap();

    let combined = crate::EdgePinSet::from_targeted(AHashMap::from([
        (
            (
                parent.clone(),
                parent_v.clone(),
                "dep".to_string(),
                target_a.clone(),
            ),
            vec![v1.clone()],
        ),
        (
            (
                parent.clone(),
                parent_v.clone(),
                "dep".to_string(),
                target_b.clone(),
            ),
            vec![v2.clone()],
        ),
    ]));
    assert_eq!(
        combined.get_for_target(&parent, &parent_v, "dep", &target_a),
        Some(&[v1.clone()][..])
    );
    assert_eq!(
        combined.get_for_target(&parent, &parent_v, "dep", &target_b),
        Some(&[v2][..])
    );

    let only_a = crate::EdgePinSet::from_targeted(AHashMap::from([(
        (
            parent.clone(),
            parent_v.clone(),
            "dep".to_string(),
            target_a,
        ),
        vec![v1.clone()],
    )]));
    let only_b = crate::EdgePinSet::from_targeted(AHashMap::from([(
        (parent, parent_v, "dep".to_string(), target_b),
        vec![v1],
    )]));
    assert_ne!(
        only_a.fingerprint(),
        only_b.fingerprint(),
        "EdgePinSet fingerprint must incorporate the canonical target name"
    );
}

#[test]
fn alias_override_changing_to_dist_tag_does_not_stay_pinned_or_reuse_stale_root() {
    let parent_c = CanonicalKey::from_dep_name("parent");
    let parent_v = NpmVersion::parse("1.0.0").unwrap();
    let bar_c = CanonicalKey::from_dep_name("bar");
    let bar_v1 = NpmVersion::parse("1.0.0").unwrap();

    let mut manifests = AHashMap::new();
    manifests.insert(
        parent_c.clone(),
        Arc::new(peer_test_manifest(&[("1.0.0", &[("foo", "^1.0.0")], &[])])),
    );
    manifests.insert(
        CanonicalKey::from_dep_name("foo"),
        Arc::new(peer_test_manifest(&[("1.0.0", &[], &[])])),
    );
    manifests.insert(
        bar_c.clone(),
        Arc::new(peer_test_manifest(&[
            ("1.0.0", &[], &[]),
            ("2.0.0", &[], &[]),
        ])),
    );

    let locked = Arc::new(crate::PreferredVersionSet::new(AHashMap::from([(
        bar_c.clone(),
        vec![bar_v1.clone()],
    )])));
    let raw_edge_pins = crate::EdgePinSet::from_targeted(AHashMap::from([(
        (parent_c.clone(), parent_v, "foo".to_string(), bar_c.clone()),
        vec![bar_v1],
    )]));
    let locked_overrides = crate::OverrideSet::parse(
        &HashMap::from([("parent>foo".to_string(), "npm:bar@^1.0.0".to_string())]),
        &HashMap::new(),
        &HashMap::new(),
    )
    .unwrap();
    let mut overrides_map = HashMap::new();
    overrides_map.insert("parent>foo".to_string(), "npm:bar@latest".to_string());
    let overrides =
        crate::OverrideSet::parse(&overrides_map, &HashMap::new(), &HashMap::new()).unwrap();
    let policy = ResolverPolicy::default()
        .with_preferred_versions(Arc::clone(&locked))
        .with_enforced_locked_versions(true)
        .with_enforced_locked_versions_set(locked)
        .with_edge_preferred_versions(Arc::new(
            raw_edge_pins.with_override_diff(&locked_overrides, &overrides),
        ));

    // Competing direct `bar@1.0.0` at root must not hijack the redirected `parent>foo` edge.
    let mut root_deps = HashMap::new();
    root_deps.insert("bar".to_string(), "1.0.0".to_string());
    root_deps.insert("parent".to_string(), "1.0.0".to_string());
    let mut state = ResolveState::new_with_options_and_policy(root_deps, overrides, false, policy);
    state.seed_root_edges().unwrap();
    while let Some(edge) = state.task_queue.pop_front() {
        let info = Arc::clone(manifests.get(&edge.canonical).unwrap());
        super::edge::process_edge(&edge, &info, &mut state).unwrap();
    }

    let parent_id = state.resolved.get(&parent_c).unwrap()[0].1;
    let foo_child_id = state.nodes[parent_id as usize]
        .children
        .iter()
        .find(|(name, _)| name == "foo")
        .map(|(_, id)| *id)
        .expect("parent must have a resolved `foo` child edge");
    let foo_child = &state.nodes[foo_child_id as usize];
    assert_eq!(foo_child.canonical, bar_c);
    assert_eq!(
        foo_child.version.to_string(),
        "2.0.0",
        "changed alias override to `npm:bar@latest` must resolve live `latest` instead of sticking to locked or root `bar@1.0.0`"
    );
}

#[test]
fn per_entry_override_diff_drops_removed_and_changed_pins_while_keeping_unchanged_alias_and_semver_root_reuse()
 {
    let parent_c = CanonicalKey::from_dep_name("parent");
    let other_parent_c = CanonicalKey::from_dep_name("other");
    let parent_v = NpmVersion::parse("1.0.0").unwrap();
    let foo_c = CanonicalKey::from_dep_name("foo");
    let bar_c = CanonicalKey::from_dep_name("bar");
    let baz_c = CanonicalKey::from_dep_name("baz");
    let qux_c = CanonicalKey::from_dep_name("qux");
    let v1 = NpmVersion::parse("1.0.0").unwrap();
    let v125 = NpmVersion::parse("1.2.5").unwrap();
    let v15 = NpmVersion::parse("1.5.0").unwrap();
    let v16 = NpmVersion::parse("1.6.0").unwrap();

    // 1. Selector precedence + removed override + aliased dep (`local: npm:foo`) + chained alias (`chain -> bar -> baz`).
    let pins = crate::EdgePinSet::from_targeted(AHashMap::from([
        (
            (
                parent_c.clone(),
                parent_v.clone(),
                "removed".to_string(),
                foo_c.clone(),
            ),
            vec![v1.clone()],
        ),
        (
            (
                parent_c.clone(),
                parent_v.clone(),
                "kept".to_string(),
                qux_c.clone(),
            ),
            vec![v15.clone()],
        ),
        (
            (
                other_parent_c.clone(),
                parent_v.clone(),
                "kept".to_string(),
                foo_c.clone(),
            ),
            vec![v1.clone()],
        ),
        (
            (
                parent_c.clone(),
                parent_v.clone(),
                "local".to_string(),
                bar_c.clone(),
            ),
            vec![v1.clone()],
        ),
        (
            (
                parent_c.clone(),
                parent_v.clone(),
                "chain".to_string(),
                baz_c.clone(),
            ),
            vec![v1.clone()],
        ),
        (
            (
                other_parent_c.clone(),
                parent_v.clone(),
                "bar".to_string(),
                bar_c.clone(),
            ),
            vec![v1],
        ),
    ]));
    let locked_overrides = crate::OverrideSet::parse(
        &HashMap::from([
            ("parent>removed".to_string(), "1.0.0".to_string()),
            ("kept".to_string(), "1.0.0".to_string()),
            ("parent>kept".to_string(), "npm:qux@latest".to_string()),
            ("parent>foo".to_string(), "npm:bar@1.0.0".to_string()),
            ("chain".to_string(), "npm:bar@^1.0.0".to_string()),
            ("bar".to_string(), "npm:baz@^1.0.0".to_string()),
        ]),
        &HashMap::new(),
        &HashMap::new(),
    )
    .unwrap();
    let current_overrides = crate::OverrideSet::parse(
        &HashMap::from([
            ("kept".to_string(), "2.0.0".to_string()),
            ("parent>kept".to_string(), "npm:qux@latest".to_string()),
            ("parent>foo".to_string(), "npm:bar@latest".to_string()),
            ("chain".to_string(), "npm:bar@^1.0.0".to_string()),
            ("bar".to_string(), "npm:baz@latest".to_string()),
        ]),
        &HashMap::new(),
        &HashMap::new(),
    )
    .unwrap();
    let diffed = pins.with_override_diff(&locked_overrides, &current_overrides);
    assert_ne!(
        pins.fingerprint(),
        diffed.fingerprint(),
        "attaching an override diff must update the EdgePinSet fingerprint"
    );
    let removed_c = CanonicalKey::from_dep_name("removed");
    let kept_c = CanonicalKey::from_dep_name("kept");
    let chain_c = CanonicalKey::from_dep_name("chain");
    assert!(
        diffed
            .get_for_edge(
                &parent_c,
                &parent_v,
                "removed",
                &[(removed_c, None)],
                &foo_c
            )
            .is_none(),
        "removed override edge pin must be invalidated"
    );
    assert_eq!(
        diffed.get_for_edge(
            &parent_c,
            &parent_v,
            "kept",
            &[(kept_c.clone(), None)],
            &qux_c
        ),
        Some(&[v15][..]),
        "unchanged higher-priority `parent>kept` override must survive editing bare `kept`"
    );
    assert!(
        diffed
            .get_for_edge(
                &other_parent_c,
                &parent_v,
                "kept",
                &[(kept_c, None)],
                &foo_c
            )
            .is_none(),
        "edge governed by edited bare `kept` must be invalidated"
    );
    assert!(
        diffed
            .get_for_edge(
                &parent_c,
                &parent_v,
                "local",
                &[(foo_c.clone(), None)],
                &bar_c
            )
            .is_none(),
        "aliased manifest dep (`local: npm:foo`) must drop pin when `parent>foo -> npm:bar` changes"
    );
    assert!(
        diffed
            .get_for_edge(
                &parent_c,
                &parent_v,
                "chain",
                &[(chain_c, None), (bar_c.clone(), None)],
                &baz_c
            )
            .is_none(),
        "chained alias (`chain -> bar -> baz`) must drop pin when `bar -> npm:baz` changes"
    );

    // 1b. Ordinary unaliased `other -> bar` pin must survive adding/changing/removing `foo -> npm:bar`.
    let plain_bar_pins = crate::EdgePinSet::from_targeted(AHashMap::from([(
        (
            other_parent_c.clone(),
            parent_v.clone(),
            "bar".to_string(),
            bar_c.clone(),
        ),
        vec![v125.clone()],
    )]));
    let empty_ov =
        crate::OverrideSet::parse(&HashMap::new(), &HashMap::new(), &HashMap::new()).unwrap();
    let alias_to_bar = crate::OverrideSet::parse(
        &HashMap::from([("foo".to_string(), "npm:bar@latest".to_string())]),
        &HashMap::new(),
        &HashMap::new(),
    )
    .unwrap();
    let alias_to_bar_v1 = crate::OverrideSet::parse(
        &HashMap::from([("foo".to_string(), "npm:bar@1.0.0".to_string())]),
        &HashMap::new(),
        &HashMap::new(),
    )
    .unwrap();
    for (before, after) in [
        (&empty_ov, &alias_to_bar),
        (&alias_to_bar_v1, &alias_to_bar),
        (&alias_to_bar, &empty_ov),
    ] {
        assert_eq!(
            plain_bar_pins
                .with_override_diff(before, after)
                .get_for_edge(&other_parent_c, &parent_v, "bar", &[], &bar_c)
                .map(|s| s.to_vec()),
            Some(vec![v125.clone()]),
            "ordinary `other -> bar` pin must survive adding, editing, or removing unrelated alias `foo -> npm:bar`"
        );
    }

    // 1c. Swapping conditional rules across source tiers (`lpm.overrides` vs `overrides`) changes winner.
    let swapped_locked = crate::OverrideSet::parse(
        &HashMap::from([("foo@^1.0.0".to_string(), "npm:bar@1.0.0".to_string())]),
        &HashMap::from([("foo@1.2.3".to_string(), "npm:bar@latest".to_string())]),
        &HashMap::new(),
    )
    .unwrap();
    let swapped_current = crate::OverrideSet::parse(
        &HashMap::from([("foo@1.2.3".to_string(), "npm:bar@latest".to_string())]),
        &HashMap::from([("foo@^1.0.0".to_string(), "npm:bar@1.0.0".to_string())]),
        &HashMap::new(),
    )
    .unwrap();
    assert!(
        crate::OverrideSet::canonical_override_changed_between(
            &swapped_locked,
            &swapped_current,
            "foo",
            None,
            "parent",
            &parent_v,
        ),
        "swapping conditional override source priorities between lpm.overrides and overrides must invalidate edge pin"
    );

    // 1d. Unconditional parent-range rank change vs leaf-range conditional rule changes winner.
    let rank_locked = crate::OverrideSet::parse(
        &HashMap::from([
            ("parent@1>foo".to_string(), "npm:bar@1.0.0".to_string()),
            (
                "parent>foo@^1.0.0".to_string(),
                "npm:bar@latest".to_string(),
            ),
        ]),
        &HashMap::new(),
        &HashMap::new(),
    )
    .unwrap();
    let rank_current = crate::OverrideSet::parse(
        &HashMap::from([
            ("parent>foo".to_string(), "npm:bar@1.0.0".to_string()),
            (
                "parent>foo@^1.0.0".to_string(),
                "npm:bar@latest".to_string(),
            ),
        ]),
        &HashMap::new(),
        &HashMap::new(),
    )
    .unwrap();
    assert!(
        crate::OverrideSet::canonical_override_changed_between(
            &rank_locked,
            &rank_current,
            "foo",
            None,
            "parent",
            &parent_v,
        ),
        "relaxing `parent@1>foo` to `parent>foo` beside `parent>foo@^1.0.0` changes winner and must invalidate pin"
    );

    // 1e. End-to-end resolver: self-named manifest alias (`bar: npm:foo@^1`) drops stale pin when
    // `parent>foo` changes `npm:bar@1.0.0 -> npm:bar@latest`, while sibling unchanged alias
    // (`kept_alias: ^1` under `parent>kept_alias: npm:bar@latest`) preserves its pin when unrelated
    // `parent>baz: npm:bar@^1` changes.
    let mut e2e_manifests = AHashMap::new();
    e2e_manifests.insert(
        parent_c.clone(),
        Arc::new(peer_test_manifest(&[(
            "1.0.0",
            &[("bar", "npm:foo@^1.0.0"), ("kept_alias", "^1.0.0")],
            &[],
        )])),
    );
    e2e_manifests.insert(
        foo_c.clone(),
        Arc::new(peer_test_manifest(&[("1.0.0", &[], &[])])),
    );
    e2e_manifests.insert(
        CanonicalKey::from_dep_name("kept_alias"),
        Arc::new(peer_test_manifest(&[("1.0.0", &[], &[])])),
    );
    e2e_manifests.insert(
        bar_c.clone(),
        Arc::new(peer_test_manifest(&[
            ("1.0.0", &[], &[]),
            ("2.0.0", &[], &[]),
        ])),
    );
    let e2e_v1 = NpmVersion::parse("1.0.0").unwrap();
    let e2e_locked_ov = crate::OverrideSet::parse(
        &HashMap::from([
            ("parent>foo".to_string(), "npm:bar@1.0.0".to_string()),
            (
                "parent>kept_alias".to_string(),
                "npm:bar@latest".to_string(),
            ),
            ("parent>baz".to_string(), "npm:bar@1.0.0".to_string()),
        ]),
        &HashMap::new(),
        &HashMap::new(),
    )
    .unwrap();
    let e2e_current_ov = crate::OverrideSet::parse(
        &HashMap::from([
            ("parent>foo".to_string(), "npm:bar@latest".to_string()),
            (
                "parent>kept_alias".to_string(),
                "npm:bar@latest".to_string(),
            ),
            ("parent>baz".to_string(), "npm:bar@^1.0.0".to_string()),
        ]),
        &HashMap::new(),
        &HashMap::new(),
    )
    .unwrap();
    let e2e_locked = Arc::new(crate::PreferredVersionSet::new(AHashMap::from([(
        bar_c.clone(),
        vec![e2e_v1.clone()],
    )])));
    let e2e_edge_pins = Arc::new(
        crate::EdgePinSet::from_targeted(AHashMap::from([
            (
                (
                    parent_c.clone(),
                    parent_v.clone(),
                    "bar".to_string(),
                    bar_c.clone(),
                ),
                vec![e2e_v1.clone()],
            ),
            (
                (
                    parent_c.clone(),
                    parent_v,
                    "kept_alias".to_string(),
                    bar_c.clone(),
                ),
                vec![e2e_v1],
            ),
        ]))
        .with_override_diff(&e2e_locked_ov, &e2e_current_ov),
    );
    let e2e_policy = ResolverPolicy::default()
        .with_preferred_versions(Arc::clone(&e2e_locked))
        .with_edge_preferred_versions(e2e_edge_pins)
        .with_enforced_locked_versions(true)
        .with_enforced_locked_versions_set(e2e_locked);
    let mut e2e_state = ResolveState::new_with_options_and_policy(
        HashMap::from([("parent".to_string(), "1.0.0".to_string())]),
        e2e_current_ov,
        false,
        e2e_policy,
    );
    e2e_state.seed_root_edges().unwrap();
    while let Some(edge) = e2e_state.task_queue.pop_front() {
        let info = Arc::clone(e2e_manifests.get(&edge.canonical).unwrap());
        super::edge::process_edge(&edge, &info, &mut e2e_state).unwrap();
    }
    let e2e_parent_id = e2e_state.resolved.get(&parent_c).unwrap()[0].1;
    let e2e_bar_id = e2e_state.nodes[e2e_parent_id as usize]
        .children
        .iter()
        .find(|(name, _)| name == "bar")
        .map(|(_, id)| *id)
        .unwrap();
    assert_eq!(
        e2e_state.nodes[e2e_bar_id as usize].version.to_string(),
        "2.0.0",
        "aliased `bar: npm:foo@^1` must drop stale `bar@1.0.0` pin when `parent>foo` changes to `npm:bar@latest`"
    );
    let e2e_kept_id = e2e_state.nodes[e2e_parent_id as usize]
        .children
        .iter()
        .find(|(name, _)| name == "kept_alias")
        .map(|(_, id)| *id)
        .unwrap();
    assert_eq!(
        e2e_state.nodes[e2e_kept_id as usize].version.to_string(),
        "1.0.0",
        "unchanged sibling alias `parent>kept_alias: npm:bar@latest` must keep its pin when unrelated `parent>baz` changes"
    );

    // 1f. End-to-end conditional branch isolation: with `parent>foo@^1: npm:bar@latest`
    // and `parent>foo@^2: npm:baz@latest`, editing only `parent>baz` must NOT drop the
    // unchanged `bar` pin on an edge whose natural version matches `^1`.
    let mut cond_manifests = AHashMap::new();
    cond_manifests.insert(
        parent_c.clone(),
        Arc::new(peer_test_manifest(&[("1.0.0", &[("foo", "^1.0.0")], &[])])),
    );
    cond_manifests.insert(
        foo_c.clone(),
        Arc::new(peer_test_manifest(&[("1.0.0", &[], &[])])),
    );
    cond_manifests.insert(
        bar_c.clone(),
        Arc::new(peer_test_manifest(&[
            ("1.0.0", &[], &[]),
            ("2.0.0", &[], &[]),
        ])),
    );
    let cond_v1 = NpmVersion::parse("1.0.0").unwrap();
    let cond_locked_ov = crate::OverrideSet::parse(
        &HashMap::from([
            (
                "parent>foo@^1.0.0".to_string(),
                "npm:bar@latest".to_string(),
            ),
            (
                "parent>foo@^2.0.0".to_string(),
                "npm:baz@latest".to_string(),
            ),
            ("parent>baz".to_string(), "1.0.0".to_string()),
        ]),
        &HashMap::new(),
        &HashMap::new(),
    )
    .unwrap();
    let cond_current_ov = crate::OverrideSet::parse(
        &HashMap::from([
            (
                "parent>foo@^1.0.0".to_string(),
                "npm:bar@latest".to_string(),
            ),
            (
                "parent>foo@^2.0.0".to_string(),
                "npm:qux@latest".to_string(),
            ),
            ("parent>baz".to_string(), "2.0.0".to_string()),
        ]),
        &HashMap::new(),
        &HashMap::new(),
    )
    .unwrap();
    let cond_locked = Arc::new(crate::PreferredVersionSet::new(AHashMap::from([(
        bar_c.clone(),
        vec![cond_v1.clone()],
    )])));
    let cond_edge_pins = Arc::new(
        crate::EdgePinSet::from_targeted(AHashMap::from([(
            (
                parent_c.clone(),
                NpmVersion::parse("1.0.0").unwrap(),
                "foo".to_string(),
                bar_c.clone(),
            ),
            vec![cond_v1],
        )]))
        .with_override_diff(&cond_locked_ov, &cond_current_ov),
    );
    let cond_policy = ResolverPolicy::default()
        .with_preferred_versions(Arc::clone(&cond_locked))
        .with_edge_preferred_versions(cond_edge_pins)
        .with_enforced_locked_versions(true)
        .with_enforced_locked_versions_set(cond_locked);
    let mut cond_state = ResolveState::new_with_options_and_policy(
        HashMap::from([("parent".to_string(), "1.0.0".to_string())]),
        cond_current_ov,
        false,
        cond_policy,
    );
    cond_state.seed_root_edges().unwrap();
    while let Some(edge) = cond_state.task_queue.pop_front() {
        let info = Arc::clone(cond_manifests.get(&edge.canonical).unwrap());
        super::edge::process_edge(&edge, &info, &mut cond_state).unwrap();
    }
    let cond_parent_id = cond_state.resolved.get(&parent_c).unwrap()[0].1;
    let cond_foo_id = cond_state.nodes[cond_parent_id as usize]
        .children
        .iter()
        .find(|(name, _)| name == "foo")
        .map(|(_, id)| *id)
        .unwrap();
    assert_eq!(
        cond_state.nodes[cond_foo_id as usize].version.to_string(),
        "1.0.0",
        "editing an unreached conditional alias branch (`parent>baz`) must not drop the unchanged `bar` pin"
    );

    // 1g. Re-entering a canonical name at a second natural version (`foo@1 -> baz@1 -> foo@2 -> bar`):
    // editing `parent>foo@^2` from `npm:bar@1.0.0` to `npm:bar@latest` must drop the stale `bar@1.0.0` pin.
    let mut reentry_manifests = AHashMap::new();
    reentry_manifests.insert(
        parent_c.clone(),
        Arc::new(peer_test_manifest(&[("1.0.0", &[("foo", "^1.0.0")], &[])])),
    );
    reentry_manifests.insert(
        foo_c.clone(),
        Arc::new(peer_test_manifest(&[
            ("1.0.0", &[], &[]),
            ("2.0.0", &[], &[]),
        ])),
    );
    reentry_manifests.insert(baz_c, Arc::new(peer_test_manifest(&[("1.0.0", &[], &[])])));
    reentry_manifests.insert(
        bar_c.clone(),
        Arc::new(peer_test_manifest(&[
            ("1.0.0", &[], &[]),
            ("2.0.0", &[], &[]),
        ])),
    );
    let reentry_v1 = NpmVersion::parse("1.0.0").unwrap();
    let reentry_locked_ov = crate::OverrideSet::parse(
        &HashMap::from([
            ("parent>foo@^1.0.0".to_string(), "npm:baz@1.0.0".to_string()),
            ("parent>baz@^1.0.0".to_string(), "npm:foo@2.0.0".to_string()),
            ("parent>foo@^2.0.0".to_string(), "npm:bar@1.0.0".to_string()),
        ]),
        &HashMap::new(),
        &HashMap::new(),
    )
    .unwrap();
    let reentry_current_ov = crate::OverrideSet::parse(
        &HashMap::from([
            ("parent>foo@^1.0.0".to_string(), "npm:baz@1.0.0".to_string()),
            ("parent>baz@^1.0.0".to_string(), "npm:foo@2.0.0".to_string()),
            (
                "parent>foo@^2.0.0".to_string(),
                "npm:bar@latest".to_string(),
            ),
        ]),
        &HashMap::new(),
        &HashMap::new(),
    )
    .unwrap();
    let reentry_locked = Arc::new(crate::PreferredVersionSet::new(AHashMap::from([(
        bar_c.clone(),
        vec![reentry_v1.clone()],
    )])));
    let reentry_edge_pins = Arc::new(
        crate::EdgePinSet::from_targeted(AHashMap::from([(
            (
                parent_c.clone(),
                NpmVersion::parse("1.0.0").unwrap(),
                "foo".to_string(),
                bar_c.clone(),
            ),
            vec![reentry_v1],
        )]))
        .with_override_diff(&reentry_locked_ov, &reentry_current_ov),
    );
    let reentry_policy = ResolverPolicy::default()
        .with_preferred_versions(Arc::clone(&reentry_locked))
        .with_edge_preferred_versions(reentry_edge_pins)
        .with_enforced_locked_versions(true)
        .with_enforced_locked_versions_set(reentry_locked);
    let mut reentry_state = ResolveState::new_with_options_and_policy(
        HashMap::from([("parent".to_string(), "1.0.0".to_string())]),
        reentry_current_ov,
        false,
        reentry_policy,
    );
    reentry_state.seed_root_edges().unwrap();
    while let Some(edge) = reentry_state.task_queue.pop_front() {
        let info = Arc::clone(reentry_manifests.get(&edge.canonical).unwrap());
        super::edge::process_edge(&edge, &info, &mut reentry_state).unwrap();
    }
    let reentry_parent_id = reentry_state.resolved.get(&parent_c).unwrap()[0].1;
    let reentry_foo_id = reentry_state.nodes[reentry_parent_id as usize]
        .children
        .iter()
        .find(|(name, _)| name == "foo")
        .map(|(_, id)| *id)
        .unwrap();
    assert_eq!(
        reentry_state.nodes[reentry_foo_id as usize]
            .version
            .to_string(),
        "2.0.0",
        "re-entering `foo` at `2.0.0` after `foo@1 -> baz@1 -> foo@2 -> bar` must record both natural versions and drop stale `bar@1.0.0` pin"
    );

    // 2. Semver alias override (`npm:bar@^1.0.0`) still reuses a compatible root `bar@1.2.5`.
    let mut manifests = AHashMap::new();
    manifests.insert(
        parent_c.clone(),
        Arc::new(peer_test_manifest(&[("1.0.0", &[("foo", "^1.0.0")], &[])])),
    );
    manifests.insert(foo_c, Arc::new(peer_test_manifest(&[("1.0.0", &[], &[])])));
    manifests.insert(
        bar_c.clone(),
        Arc::new(peer_test_manifest(&[
            ("1.2.5", &[], &[]),
            ("1.6.0", &[], &[]),
        ])),
    );
    let overrides = crate::OverrideSet::parse(
        &HashMap::from([("parent>foo".to_string(), "npm:bar@^1.0.0".to_string())]),
        &HashMap::new(),
        &HashMap::new(),
    )
    .unwrap();
    let mut root_deps = HashMap::new();
    root_deps.insert("bar".to_string(), "~1.2.0".to_string());
    root_deps.insert("parent".to_string(), "1.0.0".to_string());
    let mut state = ResolveState::new_with_options_and_policy(
        root_deps,
        overrides,
        false,
        ResolverPolicy::default(),
    );
    state.seed_root_edges().unwrap();
    while let Some(edge) = state.task_queue.pop_front() {
        let info = Arc::clone(manifests.get(&edge.canonical).unwrap());
        super::edge::process_edge(&edge, &info, &mut state).unwrap();
    }
    let parent_id = state.resolved.get(&parent_c).unwrap()[0].1;
    let foo_child_id = state.nodes[parent_id as usize]
        .children
        .iter()
        .find(|(name, _)| name == "foo")
        .map(|(_, id)| *id)
        .unwrap();
    assert_eq!(
        state.nodes[foo_child_id as usize].version, v125,
        "semver alias override must reuse compatible root `bar@1.2.5` instead of duplicating `bar@1.6.0`"
    );
    assert_eq!(
        state.resolved.get(&bar_c).map(Vec::len),
        Some(1),
        "compatible root reuse must avoid installing a second `bar` (v16={v16})"
    );
}

#[test]
fn unchanged_alias_override_keeps_locked_transitive_edge_pin() {
    let parent_c = CanonicalKey::from_dep_name("parent");
    let parent_v = NpmVersion::parse("1.0.0").unwrap();
    let bar_c = CanonicalKey::from_dep_name("bar");
    let bar_v1 = NpmVersion::parse("1.0.0").unwrap();
    let bar_v15 = NpmVersion::parse("1.5.0").unwrap();
    let bar_v16 = NpmVersion::parse("1.6.0").unwrap();

    let mut manifests = AHashMap::new();
    manifests.insert(
        parent_c.clone(),
        Arc::new(peer_test_manifest(&[(
            "1.0.0",
            &[("foo", "^1.0.0"), ("baz", "^1.0.0")],
            &[],
        )])),
    );
    manifests.insert(
        CanonicalKey::from_dep_name("foo"),
        Arc::new(peer_test_manifest(&[("1.0.0", &[], &[])])),
    );
    manifests.insert(
        CanonicalKey::from_dep_name("baz"),
        Arc::new(peer_test_manifest(&[("1.0.0", &[], &[])])),
    );
    manifests.insert(
        bar_c.clone(),
        Arc::new(peer_test_manifest(&[
            ("1.0.0", &[], &[]),
            ("1.5.0", &[], &[]),
            ("1.6.0", &[], &[]),
            ("2.0.0", &[], &[]),
        ])),
    );

    let locked = Arc::new(crate::PreferredVersionSet::new(AHashMap::from([(
        bar_c.clone(),
        vec![bar_v16, bar_v15.clone(), bar_v1.clone()],
    )])));
    let edge_pins = Arc::new(crate::EdgePinSet::from_targeted(AHashMap::from([
        (
            (
                parent_c.clone(),
                parent_v.clone(),
                "foo".to_string(),
                bar_c.clone(),
            ),
            vec![bar_v1],
        ),
        (
            (parent_c.clone(), parent_v, "baz".to_string(), bar_c),
            vec![bar_v15],
        ),
    ])));
    let policy = ResolverPolicy::default()
        .with_preferred_versions(Arc::clone(&locked))
        .with_edge_preferred_versions(edge_pins)
        .with_enforced_locked_versions(true)
        .with_enforced_locked_versions_set(locked);

    let mut overrides_map = HashMap::new();
    overrides_map.insert("parent>foo".to_string(), "npm:bar@latest".to_string());
    overrides_map.insert("parent>baz".to_string(), "npm:bar@^1.0.0".to_string());
    let overrides =
        crate::OverrideSet::parse(&overrides_map, &HashMap::new(), &HashMap::new()).unwrap();

    let mut root_deps = HashMap::new();
    root_deps.insert("parent".to_string(), "1.0.0".to_string());
    let mut state = ResolveState::new_with_options_and_policy(root_deps, overrides, false, policy);
    state.seed_root_edges().unwrap();
    while let Some(edge) = state.task_queue.pop_front() {
        let info = Arc::clone(manifests.get(&edge.canonical).unwrap());
        super::edge::process_edge(&edge, &info, &mut state).unwrap();
    }

    let parent_id = state.resolved.get(&parent_c).unwrap()[0].1;
    let child_ver = |local: &str| {
        let id = state.nodes[parent_id as usize]
            .children
            .iter()
            .find(|(name, _)| name == local)
            .map(|(_, id)| *id)
            .unwrap();
        state.nodes[id as usize].version.to_string()
    };
    assert_eq!(
        child_ver("foo"),
        "1.0.0",
        "unchanged alias dist-tag override must preserve its locked edge pin"
    );
    assert_eq!(
        child_ver("baz"),
        "1.5.0",
        "unchanged alias semver override must preserve its locked edge pin over another parent's 1.6.0"
    );
}
