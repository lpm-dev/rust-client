use super::ExperimentalMetadataFetchTimings;
use super::metrics::{metrics_incr_cache_wait, metrics_incr_escape_hatch, metrics_incr_timeout};
use super::prelude::*;
use super::state::{MetadataEdgeMissLatest, PendingRootConstraints, ResolveState};
use super::types::Edge;

fn parse_arc_metadata_to_cache_info(
    metadata: Arc<lpm_registry::PackageMetadata>,
    versions_complete: bool,
) -> CachedPackageInfo {
    match Arc::try_unwrap(metadata) {
        Ok(owned) if versions_complete => parse_owned_metadata_to_cache_info(owned),
        Ok(owned) => parse_owned_partial_metadata_to_cache_info(owned),
        Err(shared) if versions_complete => parse_metadata_to_cache_info(&shared),
        Err(shared) => parse_partial_metadata_to_cache_info(&shared),
    }
}

/// Fast cache hit, then short-lived per-canonical wait, then escape-hatch
/// direct fetch. Mirrors `LpmDependencyProvider::ensure_cached` but yields an
/// owned `Arc<CachedPackageInfo>` instead of a `RefCell` borrow.
#[allow(clippy::too_many_arguments)] // mirrors provider::ensure_cached's plumbing surface
pub(super) async fn ensure_manifest(
    canonical: &CanonicalKey,
    client: Arc<RegistryClient>,
    route_table: &RouteTable,
    shared_cache: &SharedCache,
    notify_map: &NotifyMap,
    walker_done: &WalkerDone,
    fetch_wait_timeout: Duration,
    metrics: &StreamingBfsMetrics,
    policy: &ResolverPolicy,
    trace_metadata_fetches: bool,
) -> Result<Arc<CachedPackageInfo>, ResolveError> {
    // Fast path. Cache values are Arc-wrapped, so the clone here is a
    // refcount bump rather than a deep clone of the 7-HashMap struct.
    // This is the load-bearing fix for the resolver wall — previously the
    // greedy resolver cloned popular packuments per edge, burning ~5 sec
    // per cold install.
    let cached = shared_cache
        .get(canonical)
        .map(|entry| entry.value().clone())
        .filter(|info| info.versions_complete || !info.versions.is_empty());
    if let Some(info) = cached {
        return ensure_policy_metadata_for_cached_manifest(
            canonical,
            info,
            &client,
            route_table,
            shared_cache,
            policy,
            trace_metadata_fetches,
        )
        .await;
    }

    // Wait-loop (only when walker is attached and timeout > 0).
    if !fetch_wait_timeout.is_zero() && !walker_done.load(Ordering::Acquire) {
        metrics_incr_cache_wait(metrics);
        let notify = notify_map
            .entry(canonical.clone())
            .or_insert_with(|| Arc::new(Notify::new()))
            .value()
            .clone();
        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        // Re-check: walker may have inserted between the fast-path miss
        // and now.
        let cached = shared_cache
            .get(canonical)
            .map(|entry| entry.value().clone())
            .filter(|info| info.versions_complete || !info.versions.is_empty());
        if let Some(info) = cached {
            return ensure_policy_metadata_for_cached_manifest(
                canonical,
                info,
                &client,
                route_table,
                shared_cache,
                policy,
                trace_metadata_fetches,
            )
            .await;
        }
        // Walker may have flipped done — if so, fetch directly without
        // burning the timeout. Matches `LpmDependencyProvider::ensure_cached`'s
        // walker_done short-circuit path.
        if !walker_done.load(Ordering::Acquire) {
            match tokio::time::timeout(fetch_wait_timeout, notified).await {
                Ok(()) => {
                    let cached = shared_cache
                        .get(canonical)
                        .map(|entry| entry.value().clone())
                        .filter(|info| info.versions_complete || !info.versions.is_empty());
                    if let Some(info) = cached {
                        return ensure_policy_metadata_for_cached_manifest(
                            canonical,
                            info,
                            &client,
                            route_table,
                            shared_cache,
                            policy,
                            trace_metadata_fetches,
                        )
                        .await;
                    }
                }
                Err(_) => {
                    metrics_incr_timeout(metrics);
                }
            }
        }
    }

    // Escape hatch: direct fetch.
    metrics_incr_escape_hatch(metrics);
    let info_arc = direct_fetch(
        &client,
        route_table,
        canonical,
        policy,
        trace_metadata_fetches,
    )
    .await?;
    let info_arc = insert_or_merge_cached_package_info(shared_cache, canonical.clone(), info_arc);
    if let Some(n) = notify_map.get(canonical) {
        n.notify_waiters();
    }
    Ok(info_arc)
}

async fn direct_fetch(
    client: &RegistryClient,
    route_table: &RouteTable,
    canonical: &CanonicalKey,
    policy: &ResolverPolicy,
    trace_metadata_fetches: bool,
) -> Result<Arc<CachedPackageInfo>, ResolveError> {
    let fetched = fetch_metadata_for_resolver_with_trace_detail(
        client,
        route_table,
        canonical,
        policy,
        false,
        trace_metadata_fetches,
    )
    .await?;
    Ok(fetched.info)
}

#[derive(Clone)]
pub(super) struct FetchedMetadata {
    pub(super) speculation: Option<SpeculativePackageMetadata>,
    pub(super) info: Arc<CachedPackageInfo>,
    pub(super) shared_fact: Option<Arc<CachedPackageInfo>>,
    pub(super) latest_version: Option<NpmVersion>,
    pub(super) refused_exact_version: Option<(NpmVersion, crate::RegistryFetchFailure)>,
}

pub(super) type FetchResult = Result<FetchedMetadata, ResolveError>;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct MetadataFetchKey {
    pub(super) canonical: CanonicalKey,
    pub(super) exact_version: Option<String>,
}

impl MetadataFetchKey {
    pub(super) fn packument(canonical: CanonicalKey) -> Self {
        Self {
            canonical,
            exact_version: None,
        }
    }

    pub(super) fn for_request(
        canonical: CanonicalKey,
        exact_version: Option<String>,
        client: &RegistryClient,
        route_table: &RouteTable,
        policy: &ResolverPolicy,
    ) -> Self {
        let exact_version = exact_version
            .filter(|_| exact_document_lane_eligible(client, route_table, &canonical, policy));
        Self {
            canonical,
            exact_version,
        }
    }
}

pub(super) fn parse_cached_metadata_for_resolver(
    metadata: &lpm_registry::PackageMetadata,
    canonical: &CanonicalKey,
    policy: &ResolverPolicy,
    include_speculation: bool,
) -> Option<FetchedMetadata> {
    let base_fact = Arc::new(parse_metadata_to_cache_info(metadata));
    if base_fact.needs_supplemental_metadata(canonical, policy) {
        return None;
    }
    let mut fetched = fetched_metadata_from_arc(
        None,
        metadata.dist_tags.clone(),
        Arc::clone(&base_fact),
        include_speculation,
    );
    fetched.shared_fact = Some(base_fact);
    Some(fetched)
}

pub(super) async fn fetch_metadata_for_resolver(
    client: &RegistryClient,
    route_table: &RouteTable,
    canonical: &CanonicalKey,
    policy: &ResolverPolicy,
    include_speculation: bool,
) -> Result<FetchedMetadata, ResolveError> {
    fetch_metadata_for_resolver_inner(
        client,
        route_table,
        canonical,
        policy,
        include_speculation,
        false,
        None,
        None,
        None,
    )
    .await
    .map(|(fetched, _)| fetched)
}

pub(super) async fn fetch_metadata_for_resolver_with_timings(
    client: &RegistryClient,
    route_table: &RouteTable,
    canonical: &CanonicalKey,
    policy: &ResolverPolicy,
    include_speculation: bool,
) -> Result<(FetchedMetadata, ExperimentalMetadataFetchTimings), ResolveError> {
    fetch_metadata_for_resolver_inner(
        client,
        route_table,
        canonical,
        policy,
        include_speculation,
        true,
        None,
        None,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn fetch_metadata_for_resolver_with_permit(
    client: &RegistryClient,
    route_table: &RouteTable,
    canonical: &CanonicalKey,
    policy: &ResolverPolicy,
    include_speculation: bool,
    trace_metadata_fetches: bool,
    abbreviated_permit: tokio::sync::OwnedSemaphorePermit,
    policy_semaphore: &Arc<tokio::sync::Semaphore>,
) -> Result<FetchedMetadata, ResolveError> {
    fetch_metadata_for_resolver_with_permit_and_exact(
        client,
        route_table,
        canonical,
        policy,
        include_speculation,
        trace_metadata_fetches,
        abbreviated_permit,
        policy_semaphore,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn fetch_metadata_for_resolver_with_permit_and_exact(
    client: &RegistryClient,
    route_table: &RouteTable,
    canonical: &CanonicalKey,
    policy: &ResolverPolicy,
    include_speculation: bool,
    trace_metadata_fetches: bool,
    abbreviated_permit: tokio::sync::OwnedSemaphorePermit,
    policy_semaphore: &Arc<tokio::sync::Semaphore>,
    exact_version: Option<&str>,
) -> Result<FetchedMetadata, ResolveError> {
    let (fetched, timings) = fetch_metadata_for_resolver_inner(
        client,
        route_table,
        canonical,
        policy,
        include_speculation,
        trace_metadata_fetches,
        Some(abbreviated_permit),
        Some(policy_semaphore),
        exact_version,
    )
    .await?;
    if trace_metadata_fetches {
        lpm_registry::timing::record_metadata_fetch_detail(metadata_fetch_detail_record(timings));
    }
    Ok(fetched)
}

#[allow(clippy::too_many_arguments)]
async fn fetch_metadata_for_resolver_inner(
    client: &RegistryClient,
    route_table: &RouteTable,
    canonical: &CanonicalKey,
    policy: &ResolverPolicy,
    include_speculation: bool,
    capture_timings: bool,
    mut abbreviated_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    policy_semaphore: Option<&Arc<tokio::sync::Semaphore>>,
    exact_version: Option<&str>,
) -> Result<(FetchedMetadata, ExperimentalMetadataFetchTimings), ResolveError> {
    let total_start = capture_timings.then(Instant::now);
    let mut timings = ExperimentalMetadataFetchTimings {
        package: if capture_timings {
            canonical.to_string()
        } else {
            String::new()
        },
        ..ExperimentalMetadataFetchTimings::default()
    };

    let npm_route = match canonical {
        CanonicalKey::Npm { name } => Some((name.as_str(), route_table.route_for_package(name))),
        _ => None,
    };
    let public_npm = npm_route.as_ref().and_then(|(name, route)| {
        client
            .public_npm_access(route)
            .map(|access| (*name, access))
    });

    if matches!(canonical, CanonicalKey::Npm { .. })
        && policy.trust_policy_applies_to_package(canonical)
        && policy.trust_policy_ignore_after_cutoff_unix().is_none()
    {
        drop(abbreviated_permit.take());
        let _policy_permit = match policy_semaphore {
            Some(sem) => Arc::clone(sem).acquire_owned().await.ok(),
            None => None,
        };
        let policy_start = capture_timings.then(Instant::now);
        let mut fetched = fetch_full_metadata_for_policy(
            client,
            route_table,
            canonical,
            policy,
            include_speculation,
            capture_timings,
            false,
        )
        .await?;
        fetched.shared_fact = Some(Arc::clone(&fetched.info));
        if let Some(start) = policy_start {
            timings.policy_full_metadata_ms = start.elapsed().as_millis();
            timings.route = route_label_for_canonical(route_table, canonical);
            timings.version_count = fetched.info.versions.len() as u64;
        }
        if let Some(start) = total_start {
            timings.total_ms = start.elapsed().as_millis();
        }
        return Ok((fetched, timings));
    }

    let (mut info, dist_tags, latest_version, version_count, projection_hit, projection_slot) =
        if let Some((name, access)) = public_npm {
            let raw_start = capture_timings.then(Instant::now);
            let freshness = policy.cached_metadata_window(canonical).map_or(
                lpm_registry::MetadataFreshness::Registry,
                lpm_registry::MetadataFreshness::ValidatedWithin,
            );
            let resolved = client
                .get_npm_metadata_direct_resolution_with_timings::<ManifestProjection>(
                    name, access, freshness,
                )
                .await
                .map_err(|error| metadata_fetch_error(canonical, error))?;
            let expired_within_window = resolved.expired_within_window;
            if let Some(start) = raw_start {
                timings.raw_fetch_ms = start.elapsed().as_millis();
                timings.route = "npm_direct";
                timings.cache_hit = resolved.timings.cache_hit;
                timings.not_modified = resolved.timings.not_modified;
                timings.cache_read_ms = resolved.timings.cache_read_ms;
                timings.validator_read_ms = resolved.timings.validator_read_ms;
                timings.http_ms = resolved.timings.http_ms;
                timings.body_read_ms = resolved.timings.body_read_ms;
                timings.json_decode_ms = resolved.timings.json_decode_ms;
                timings.cache_after_304_ms = resolved.timings.cache_after_304_ms;
                timings.cache_write_dispatch_ms = resolved.timings.cache_write_dispatch_ms;
                timings.body_bytes = resolved.timings.body_bytes;
            }
            let parse_start = capture_timings.then(Instant::now);
            let (info, dist_tags, version_count, projection_hit) = match resolved.metadata {
                lpm_registry::ResolutionMetadata::Projected(projection) => (
                    projection.info,
                    projection.dist_tags,
                    projection.version_count,
                    true,
                ),
                lpm_registry::ResolutionMetadata::Document { metadata, .. } => {
                    let version_count = metadata.versions.len() as u64;
                    let dist_tags = metadata.dist_tags.clone();
                    let info = parse_arc_metadata_to_cache_info(metadata, true);
                    (info, dist_tags, version_count, false)
                }
            };
            if let Some(start) = parse_start {
                timings.cache_info_parse_ms = start.elapsed().as_millis();
                timings.version_count = version_count;
                timings.projection_hit = projection_hit;
            }
            let mut info = info;
            info.expired_within_release_age_window = expired_within_window;
            let latest_version = capture_timings
                .then(|| info.latest_version.clone())
                .flatten();
            (
                info,
                dist_tags,
                latest_version,
                version_count,
                projection_hit,
                resolved.projection_slot,
            )
        } else {
            let raw_start = capture_timings.then(Instant::now);
            let (metadata, latest_version) = if capture_timings {
                let raw = fetch_metadata_raw_with_timings(client, route_table, canonical).await?;
                if let Some(start) = raw_start {
                    timings.raw_fetch_ms = start.elapsed().as_millis();
                }
                timings.route = raw.route;
                timings.version_count = raw.metadata.versions.len() as u64;
                let latest_version = latest_version_from_metadata(&raw.metadata);
                if let Some(registry) = raw.registry_timings {
                    timings.cache_hit = registry.cache_hit;
                    timings.not_modified = registry.not_modified;
                    timings.cache_read_ms = registry.cache_read_ms;
                    timings.validator_read_ms = registry.validator_read_ms;
                    timings.http_ms = registry.http_ms;
                    timings.body_read_ms = registry.body_read_ms;
                    timings.json_decode_ms = registry.json_decode_ms;
                    timings.cache_after_304_ms = registry.cache_after_304_ms;
                    timings.cache_write_dispatch_ms = registry.cache_write_dispatch_ms;
                    timings.body_bytes = registry.body_bytes;
                }
                (raw.metadata, latest_version)
            } else {
                let metadata = fetch_metadata_raw(client, route_table, canonical).await?;
                (metadata, None)
            };
            let version_count = metadata.versions.len() as u64;
            let dist_tags = metadata.dist_tags.clone();
            let parse_start = capture_timings.then(Instant::now);
            let info = parse_owned_metadata_to_cache_info(metadata);
            if let Some(start) = parse_start {
                timings.cache_info_parse_ms = start.elapsed().as_millis();
            }
            (info, dist_tags, latest_version, version_count, false, None)
        };

    if info.needs_trust_metadata(canonical, policy) {
        drop(abbreviated_permit.take());
        let _policy_permit = match policy_semaphore {
            Some(sem) => Arc::clone(sem).acquire_owned().await.ok(),
            None => None,
        };
        let base_fact = Arc::new(info);
        let policy_start = capture_timings.then(Instant::now);
        let mut fetched = fetch_full_metadata_for_policy(
            client,
            route_table,
            canonical,
            policy,
            include_speculation,
            capture_timings,
            false,
        )
        .await?;
        share_manifest_core_with_base(&mut fetched, &base_fact);
        fetched.shared_fact = Some(base_fact);
        if let Some(start) = policy_start {
            timings.policy_full_metadata_ms = start.elapsed().as_millis();
        }
        if let Some(start) = total_start {
            timings.total_ms = start.elapsed().as_millis();
        }
        return Ok((fetched, timings));
    }

    let needs_release_time = info.needs_release_time_metadata(canonical, policy);
    let exact_platform_target = exact_version.and_then(|version| {
        if info.needs_platform_metadata_for_version(version) {
            public_npm.map(|(name, access)| (name, access, version))
        } else {
            None
        }
    });
    let needs_platform = match exact_version {
        Some(version) => info.needs_platform_metadata_for_version(version),
        None => info.needs_platform_metadata(),
    };
    let needs_full_platform = needs_platform && exact_platform_target.is_none();
    let mut hydrated = false;

    if needs_release_time || needs_platform {
        // Release the abbreviated packument lane before waiting on policy/platform
        // hydration so other packages can start RTT 1 immediately.
        drop(abbreviated_permit.take());
        let _policy_permit = match policy_semaphore {
            Some(sem) => Arc::clone(sem).acquire_owned().await.ok(),
            None => None,
        };
        if needs_release_time && let Some((name, access, version)) = exact_platform_target {
            let policy_start = capture_timings.then(Instant::now);
            let (release_result, exact_platform) = tokio::join!(
                fetch_release_times_raw_for_policy(
                    client,
                    route_table,
                    canonical,
                    &info,
                    true,
                    capture_timings,
                ),
                fetch_exact_version_platform_doc(client, name, version, access),
            );
            let (release_times, detail) = release_result?;
            merge_release_times_into_cache_info(&mut info, &release_times);
            if let Some(detail) = detail {
                timings.policy_release_time_fetch_ms = detail.total_ms;
                timings.policy_release_time_fetch = Some(detail.timings);
                timings.policy_release_time_version_count = detail.version_count;
            }
            if let Some(start) = policy_start {
                timings.policy_release_time_ms = start.elapsed().as_millis();
            }
            if let Some((os, cpu, libc)) = exact_platform {
                info.merge_exact_version_platform(version, &os, &cpu, &libc);
            } else if info.needs_platform_metadata_for_version(version) {
                fetch_platform_metadata(client, route_table, canonical, &mut info, capture_timings)
                    .await?;
            }
            hydrated = true;
        } else {
            if needs_release_time {
                let policy_start = capture_timings.then(Instant::now);
                if let Some(detail) = fetch_release_times_for_policy(
                    client,
                    route_table,
                    canonical,
                    &mut info,
                    !needs_full_platform,
                    capture_timings,
                )
                .await?
                {
                    timings.policy_release_time_fetch_ms = detail.total_ms;
                    timings.policy_release_time_fetch = Some(detail.timings);
                    timings.policy_release_time_version_count = detail.version_count;
                }
                if let Some(start) = policy_start {
                    timings.policy_release_time_ms = start.elapsed().as_millis();
                }
                hydrated = true;
            }
            if let Some((name, access, version)) = exact_platform_target {
                if info.needs_platform_metadata_for_version(version) {
                    if let Some((os, cpu, libc)) =
                        fetch_exact_version_platform_doc(client, name, version, access).await
                    {
                        info.merge_exact_version_platform(version, &os, &cpu, &libc);
                    } else {
                        fetch_platform_metadata(
                            client,
                            route_table,
                            canonical,
                            &mut info,
                            capture_timings,
                        )
                        .await?;
                    }
                    hydrated = true;
                }
            } else if needs_full_platform && info.needs_platform_metadata() {
                fetch_platform_metadata(client, route_table, canonical, &mut info, capture_timings)
                    .await?;
                hydrated = true;
            }
        }
    }

    let info = Arc::new(info);
    if let Some(slot) = projection_slot
        && (!projection_hit || hydrated)
    {
        let proj_info = Arc::clone(&info);
        let proj_dist_tags = dist_tags.clone();
        client.store_metadata_projection_deferred(slot, move || {
            Some(ManifestProjection::encode(
                &proj_info,
                &proj_dist_tags,
                version_count,
            ))
        });
    }

    let mut fetched =
        fetched_metadata_from_arc(latest_version, dist_tags, info, include_speculation);
    fetched.shared_fact = Some(Arc::clone(&fetched.info));
    if let Some(start) = total_start {
        timings.total_ms = start.elapsed().as_millis();
    }
    Ok((fetched, timings))
}

pub(super) async fn fetch_preferred_metadata_for_resolver(
    client: &RegistryClient,
    route_table: &RouteTable,
    canonical: &CanonicalKey,
    policy: &ResolverPolicy,
    include_speculation: bool,
    trace_metadata_fetches: bool,
    range: NpmRange,
) -> FetchResult {
    let route = match canonical {
        CanonicalKey::Npm { name } => Some((name, route_table.route_for_package(name))),
        _ => None,
    };
    let Some((name, access)) = route
        .as_ref()
        .and_then(|(name, route)| Some((*name, client.public_npm_access(route)?)))
    else {
        return fetch_metadata_for_resolver_with_trace_detail(
            client,
            route_table,
            canonical,
            policy,
            include_speculation,
            trace_metadata_fetches,
        )
        .await;
    };
    let started = Instant::now();
    let candidate_range = range.clone();
    let range_raw = range.dist_tag().is_none().then(|| range.raw());
    let range_allows_prerelease = candidate_range.raw().contains('-')
        || candidate_range.is_fallback()
        || candidate_range
            .exact_version_ref()
            .is_some_and(NpmVersion::is_prerelease);
    let projection_query = if range.dist_tag().is_none()
        && !policy.time_cutoff_applies_to_package(canonical)
        && !policy.trust_policy_applies_to_package(canonical)
        && !policy.has_preferred_versions()
    {
        crate::provider::ProjectionQuery::Range {
            range: range.clone(),
            prefer_lowest: false,
        }
    } else {
        crate::provider::ProjectionQuery::Full
    };
    let preferred = client
        .get_npm_preferred_resolution_for_range_with_query_and_timings::<ManifestProjection, _>(
            name,
            access,
            range_raw,
            projection_query,
            move |version| {
                if !range_allows_prerelease
                    && version
                        .split_once('+')
                        .map_or(version, |(core, _)| core)
                        .contains('-')
                {
                    return false;
                }
                NpmVersion::parse(version).is_ok_and(|version| candidate_range.satisfies(&version))
            },
        )
        .await
        .map_err(|error| metadata_fetch_error(canonical, error))?;
    let versions_complete = preferred.versions_complete;
    let raw_fetch_ms = started.elapsed().as_millis();
    let parse_start = Instant::now();
    let (projection, projection_slot, projection_hit) = match preferred.metadata {
        lpm_registry::ResolutionMetadata::Projected(projection) => (projection, None, true),
        lpm_registry::ResolutionMetadata::Document {
            metadata,
            projection,
        } => {
            let version_count = metadata.versions.len() as u64;
            let dist_tags = metadata.dist_tags.clone();
            let info = parse_arc_metadata_to_cache_info(metadata, versions_complete);
            (
                ManifestProjection {
                    info,
                    dist_tags,
                    version_count,
                },
                projection,
                false,
            )
        }
    };
    let ManifestProjection {
        mut info,
        dist_tags,
        version_count,
    } = projection;
    let latest_version = info.latest_version.clone();
    info.platform_metadata_complete |= preferred.platform_metadata_complete;
    let parse_ms = parse_start.elapsed().as_millis();
    let registry_timings = preferred.timings;
    if info.needs_platform_metadata() {
        fetch_platform_metadata(
            client,
            route_table,
            canonical,
            &mut info,
            trace_metadata_fetches,
        )
        .await?;
    }
    if !versions_complete {
        if info.latest_version.as_ref().is_some_and(|latest| {
            info.contains_version(latest) && !info.is_version_deprecated(latest)
        }) {
            info.preferred_latest = info.latest_version.clone();
        }
        if range.dist_tag().is_none()
            && info
                .versions
                .iter()
                .any(|v| range.satisfies(v) && !info.is_version_deprecated(v))
        {
            info.covered_ranges.insert(range.raw().to_owned());
        }
    }
    let info = Arc::new(info);
    if let Some(slot) = projection_slot {
        let proj_info = Arc::clone(&info);
        let proj_dist_tags = dist_tags.clone();
        client.store_metadata_projection_deferred(slot, move || {
            Some(ManifestProjection::encode(
                &proj_info,
                &proj_dist_tags,
                version_count,
            ))
        });
    }
    let mut fetched =
        fetched_metadata_from_arc(latest_version, dist_tags, info, include_speculation);
    fetched.shared_fact = Some(Arc::clone(&fetched.info));
    if trace_metadata_fetches {
        lpm_registry::timing::record_metadata_fetch_detail(
            lpm_registry::timing::MetadataFetchDetailRecord {
                package: name.clone(),
                route: "npm_direct",
                total_ms: started.elapsed().as_millis(),
                raw_fetch_ms,
                cache_read_ms: registry_timings.cache_read_ms,
                validator_read_ms: registry_timings.validator_read_ms,
                http_ms: registry_timings.http_ms,
                body_read_ms: registry_timings.body_read_ms,
                json_decode_ms: registry_timings.json_decode_ms,
                cache_after_304_ms: registry_timings.cache_after_304_ms,
                cache_write_dispatch_ms: registry_timings.cache_write_dispatch_ms,
                cache_info_parse_ms: parse_ms,
                body_bytes: registry_timings.body_bytes,
                version_count,
                cache_hit: registry_timings.cache_hit,
                not_modified: registry_timings.not_modified,
                projection_hit,
                ..Default::default()
            },
        );
    }
    Ok(fetched)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn fetch_preferred_prefetch_metadata_for_resolver(
    client: &RegistryClient,
    route_table: &RouteTable,
    canonical: &CanonicalKey,
    policy: &ResolverPolicy,
    include_speculation: bool,
    trace_metadata_fetches: bool,
    permit: tokio::sync::OwnedSemaphorePermit,
    policy_semaphore: &Arc<tokio::sync::Semaphore>,
    range: NpmRange,
) -> Result<FetchedMetadata, ResolveError> {
    let route = match canonical {
        CanonicalKey::Npm { name } => Some((name, route_table.route_for_package(name))),
        _ => None,
    };
    let public_npm = route
        .as_ref()
        .and_then(|(name, route)| Some((*name, client.public_npm_access(route)?)));
    if let Some((name, access)) = public_npm {
        let candidate_range = range.clone();
        let range_raw = range.dist_tag().is_none().then(|| range.raw());
        if let Some(preferred) = client
            .try_get_npm_latest_resolution_for_range_with_timings::<ManifestProjection, _>(
                name,
                access,
                range_raw,
                move |version| {
                    NpmVersion::parse(version)
                        .is_ok_and(|version| candidate_range.satisfies(&version))
                },
            )
            .await
            .map_err(|error| metadata_fetch_error(canonical, error))?
        {
            drop(permit);
            let versions_complete = preferred.versions_complete;
            let (projection, projection_slot) = match preferred.metadata {
                lpm_registry::ResolutionMetadata::Projected(projection) => (projection, None),
                lpm_registry::ResolutionMetadata::Document {
                    metadata,
                    projection,
                } => {
                    let version_count = metadata.versions.len() as u64;
                    let dist_tags = metadata.dist_tags.clone();
                    let info = parse_arc_metadata_to_cache_info(metadata, versions_complete);
                    (
                        ManifestProjection {
                            info,
                            dist_tags,
                            version_count,
                        },
                        projection,
                    )
                }
            };
            let ManifestProjection {
                mut info,
                dist_tags,
                version_count,
            } = projection;
            let latest_version = info.latest_version.clone();
            info.platform_metadata_complete |= preferred.platform_metadata_complete;
            if info.needs_platform_metadata() {
                let _policy_permit = Arc::clone(policy_semaphore).acquire_owned().await.ok();
                fetch_platform_metadata(
                    client,
                    route_table,
                    canonical,
                    &mut info,
                    trace_metadata_fetches,
                )
                .await?;
            }
            if !versions_complete {
                if info.latest_version.as_ref().is_some_and(|latest| {
                    info.contains_version(latest) && !info.is_version_deprecated(latest)
                }) {
                    info.preferred_latest = info.latest_version.clone();
                }
                if range.dist_tag().is_none()
                    && info
                        .versions
                        .iter()
                        .any(|v| range.satisfies(v) && !info.is_version_deprecated(v))
                {
                    info.covered_ranges.insert(range.raw().to_owned());
                }
            }
            let info = Arc::new(info);
            if let Some(slot) = projection_slot {
                let proj_info = Arc::clone(&info);
                let proj_dist_tags = dist_tags.clone();
                client.store_metadata_projection_deferred(slot, move || {
                    Some(ManifestProjection::encode(
                        &proj_info,
                        &proj_dist_tags,
                        version_count,
                    ))
                });
            }
            let mut fetched =
                fetched_metadata_from_arc(latest_version, dist_tags, info, include_speculation);
            fetched.shared_fact = Some(Arc::clone(&fetched.info));
            return Ok(fetched);
        }
    }

    fetch_metadata_for_resolver_with_permit_and_exact(
        client,
        route_table,
        canonical,
        policy,
        include_speculation,
        trace_metadata_fetches,
        permit,
        policy_semaphore,
        None,
    )
    .await
}

/// What a package's expired cache entry says about it, read once per
/// resolution and asked again for each range the package appears with.
pub(super) enum StaleSeedView {
    History(Arc<CachedPackageInfo>),
    Latest(Arc<lpm_registry::VersionMetadata>),
}

/// The expired cache entry of `canonical`, or None when nothing expired is
/// cached: a fresh entry answers its own fetch at once.
pub(super) async fn read_stale_seed_view(
    client: &RegistryClient,
    canonical: &CanonicalKey,
) -> Option<StaleSeedView> {
    let CanonicalKey::Npm { name } = canonical else {
        return None;
    };
    let view = client
        .npm_stale_resolver_view::<ManifestProjection>(
            name,
            lpm_registry::PublicNpmAccess::ANONYMOUS,
        )
        .await?;
    lpm_registry::timing::record_stale_revalidation_expired_view();
    Some(match view {
        lpm_registry::StaleResolverView::History {
            metadata,
            versions_complete,
        } => {
            let mut info = match metadata {
                lpm_registry::ResolutionMetadata::Projected(projection) => projection.info,
                lpm_registry::ResolutionMetadata::Document { metadata, .. } => {
                    parse_arc_metadata_to_cache_info(metadata, versions_complete)
                }
            };
            if !versions_complete
                && info.latest_version.as_ref().is_some_and(|latest| {
                    info.contains_version(latest) && !info.is_version_deprecated(latest)
                })
            {
                info.preferred_latest = info.latest_version.clone();
            }
            StaleSeedView::History(Arc::new(info))
        }
        lpm_registry::StaleResolverView::Latest(manifest) => {
            StaleSeedView::Latest(Arc::from(manifest))
        }
    })
}

/// The registry dependencies `view` says a resolution of `canonical` for
/// `range` will ask for next: those of the version the resolver would pick
/// from it. The pick is a guess used only to start requests early; nothing
/// from it is committed.
pub(super) fn stale_seed_dependencies(
    view: &StaleSeedView,
    canonical: &CanonicalKey,
    range: &NpmRange,
    policy: &ResolverPolicy,
    is_direct: bool,
) -> Vec<(CanonicalKey, NpmRange)> {
    let mut dependencies = Vec::new();
    match view {
        StaleSeedView::History(info) => {
            let picked = match super::version::find_best_version_with_policy_unprofiled_for_edge(
                canonical, info, range, policy, is_direct,
            ) {
                super::version::VersionPick::Picked(version) => Some(version),
                // A version that only lacks release times to prove its age is
                // still the likeliest pick.
                _ => match super::version::find_best_version_with_policy_unprofiled_for_edge(
                    canonical,
                    info,
                    range,
                    &ResolverPolicy::default().with_resolution_mode(policy.resolution_mode()),
                    is_direct,
                ) {
                    super::version::VersionPick::Picked(version) => Some(version),
                    _ => None,
                },
            };
            let Some(version) = picked else {
                return dependencies;
            };
            for dependency in crate::effective_deps::effective_dependencies(info, &version)
                .into_iter()
                .flatten()
            {
                if dependency.bundled
                    || dependency.optional
                    || super::version::is_workspace_specifier(dependency.range)
                {
                    continue;
                }
                if let Ok(child_range) = NpmRange::parse_registry_spec(dependency.range) {
                    dependencies.push((
                        crate::effective_deps::effective_dependency_canonical_key(&dependency),
                        child_range,
                    ));
                }
            }
        }
        StaleSeedView::Latest(manifest) => {
            if !NpmVersion::parse(&manifest.version).is_ok_and(|version| range.satisfies(&version))
            {
                return dependencies;
            }
            for (child, spec) in &manifest.dependencies {
                if manifest
                    .bundle_dependencies
                    .iter()
                    .any(|bundled| bundled == child)
                    || manifest.optional_dependencies.contains_key(child)
                    || super::version::is_workspace_specifier(spec)
                {
                    continue;
                }
                if let Ok(child_range) = NpmRange::parse_registry_spec(spec) {
                    let target = crate::ranges::parse_npm_alias(spec)
                        .map_or_else(|| child.clone(), |alias| alias.target);
                    dependencies.push((CanonicalKey::from_dep_name(&target), child_range));
                }
            }
        }
    }
    dependencies
}

pub(super) async fn fetch_exact_metadata_for_resolver_with_timings(
    client: &RegistryClient,
    route_table: &RouteTable,
    canonical: &CanonicalKey,
    version: &str,
    policy: &ResolverPolicy,
    include_speculation: bool,
) -> Result<(FetchedMetadata, ExperimentalMetadataFetchTimings), ResolveError> {
    match fetch_exact_metadata_with_source(
        client,
        route_table,
        canonical,
        version,
        policy,
        ExactMetadataFetchOptions {
            include_speculation,
            prefer_history: false,
            trace_metadata_fetches: false,
            policy_semaphore: None,
        },
    )
    .await?
    {
        ExactFetched::Metadata(fetched, timings) => Ok((fetched, timings)),
        ExactFetched::ReleaseAgeUnproven => {
            fetch_metadata_for_resolver_inner(
                client,
                route_table,
                canonical,
                policy,
                include_speculation,
                true,
                None,
                None,
                Some(version),
            )
            .await
        }
    }
}

/// What an exact-version fetch produced.
#[expect(
    clippy::large_enum_variant,
    reason = "matched as soon as it is returned; boxing would add one allocation per exact pin"
)]
enum ExactFetched {
    Metadata(FetchedMetadata, ExperimentalMetadataFetchTimings),
    /// The policy needs the pin's release time and no `time` map listing the
    /// pinned version was found; read the history as without the version
    /// document.
    ReleaseAgeUnproven,
}

struct ExactMetadataFetchOptions<'a> {
    include_speculation: bool,
    prefer_history: bool,
    trace_metadata_fetches: bool,
    policy_semaphore: Option<&'a Arc<tokio::sync::Semaphore>>,
}

/// How a metadata scheduler runs one exact-version fetch.
pub(super) struct ExactLaneOptions<'a> {
    pub(super) include_speculation: bool,
    pub(super) trace_metadata_fetches: bool,
    /// Held while the fetch reads the pin's release time, which is a whole
    /// packument when the registry ignores ranges.
    pub(super) policy_semaphore: Option<&'a Arc<tokio::sync::Semaphore>>,
}

async fn fetch_exact_metadata_with_source(
    client: &RegistryClient,
    route_table: &RouteTable,
    canonical: &CanonicalKey,
    version: &str,
    policy: &ResolverPolicy,
    options: ExactMetadataFetchOptions<'_>,
) -> Result<ExactFetched, ResolveError> {
    let ExactMetadataFetchOptions {
        include_speculation,
        prefer_history,
        trace_metadata_fetches,
        policy_semaphore,
    } = options;
    let route = match canonical {
        CanonicalKey::Npm { name } => Some((name, route_table.route_for_package(name))),
        _ => None,
    };
    let Some((name, access)) = route
        .as_ref()
        .and_then(|(name, route)| Some((*name, client.public_npm_access(route)?)))
    else {
        return fetch_metadata_for_resolver_with_timings(
            client,
            route_table,
            canonical,
            policy,
            include_speculation,
        )
        .await
        .map(|(fetched, timings)| ExactFetched::Metadata(fetched, timings));
    };

    let total_start = Instant::now();
    let mut timings = ExperimentalMetadataFetchTimings {
        package: canonical.to_string(),
        route: "npm_direct_version_doc",
        ..ExperimentalMetadataFetchTimings::default()
    };
    // Times are read wherever they're needed, including for a workspace
    // union's per-member check, which the union itself doesn't enforce.
    let release_times_needed = policy.release_times_needed_for_package(canonical);
    // The anonymous `time` map can't vouch for a version seen with credentials.
    if release_times_needed && !access.is_anonymous() {
        return Ok(ExactFetched::ReleaseAgeUnproven);
    }
    // Fast path: when no release-time check is needed, query the fresh
    // `<exact-version>.projection` first and fall back to
    // `<abbreviated>.projection` via O(log V) `pread`, skipping any blocking
    // probe when neither cache entry exists.
    if !release_times_needed
        && !policy.trust_policy_applies_to_package(canonical)
        && let Ok(parsed_version) = NpmVersion::parse(version)
        && let Some((projection, _is_partial, _from_exact_doc)) = client
            .read_exact_version_projected_if_fresh::<ManifestProjection>(
                name,
                version,
                access,
                crate::provider::ProjectionQuery::Exact {
                    version: parsed_version.clone(),
                },
            )
            .await
        && projection.info.version_view(version).is_some()
        && !projection.info.needs_platform_metadata_for_version(version)
    {
        let ManifestProjection {
            info,
            dist_tags,
            version_count,
        } = projection;
        let latest_version = info.latest_version.clone();
        let info = Arc::new(info);
        let mut fetched =
            fetched_metadata_from_arc(latest_version, dist_tags, info, include_speculation);
        fetched.shared_fact = Some(Arc::clone(&fetched.info));
        timings.cache_hit = true;
        timings.projection_hit = true;
        timings.version_count = version_count;
        timings.total_ms = total_start.elapsed().as_millis();
        return Ok(ExactFetched::Metadata(fetched, timings));
    }
    let raw_start = Instant::now();
    let version_document = async {
        let fetched = if prefer_history {
            client
                .get_npm_version_from_history_attempt(name, version, access)
                .await
                .map(|raw| (raw, None))
        } else {
            client
                .get_npm_version_metadata_direct_with_projection_attempt::<ManifestProjection>(
                    name, version, access,
                )
                .await
        };
        (fetched, raw_start.elapsed())
    };
    // A version document carries no publication time, so under the release-age
    // policy it stands only beside a `time` map that lists this version. When
    // none does, the history is read as without the version document, so that
    // fetch is dropped unawaited.
    let ((raw, raw_fetch_elapsed), release_times) = if release_times_needed {
        tokio::pin!(version_document);
        let listing = async {
            let _policy_permit = match policy_semaphore {
                Some(semaphore) => Arc::clone(semaphore).acquire_owned().await.ok(),
                None => None,
            };
            client
                .npm_release_times_listing_version(name, version)
                .await
        };
        tokio::pin!(listing);
        let mut document = None;
        let release_times = loop {
            tokio::select! {
                fetched = &mut version_document, if document.is_none() => document = Some(fetched),
                listing = &mut listing => break listing,
            }
        };
        let Some(release_times) = release_times else {
            return Ok(ExactFetched::ReleaseAgeUnproven);
        };
        let document = match document {
            Some(document) => document,
            None => version_document.await,
        };
        (document, Some(release_times))
    } else {
        (version_document.await, None)
    };
    let (raw, projection_slot) = raw.map_err(|failure| {
        if trace_metadata_fetches {
            let failed = failure.timings;
            lpm_registry::timing::record_metadata_fetch_detail(
                lpm_registry::timing::MetadataFetchDetailRecord {
                    package: name.clone(),
                    route: "npm_direct_version_doc",
                    total_ms: total_start.elapsed().as_millis(),
                    raw_fetch_ms: raw_fetch_elapsed.as_millis(),
                    cache_read_ms: failed.cache_read_ms,
                    validator_read_ms: failed.validator_read_ms,
                    http_ms: failed.http_ms,
                    body_read_ms: failed.body_read_ms,
                    json_decode_ms: failed.json_decode_ms,
                    cache_after_304_ms: failed.cache_after_304_ms,
                    cache_write_dispatch_ms: failed.cache_write_dispatch_ms,
                    body_bytes: failed.body_bytes,
                    ..Default::default()
                },
            );
        }
        registry_fetch_error_for(canonical, version, failure.error)
    })?;
    if raw.timings.selected_from_history {
        timings.route = "npm_direct_selected_history";
    }
    timings.raw_fetch_ms = raw_fetch_elapsed.as_millis();
    timings.version_count = raw.metadata.versions.len() as u64;
    timings.cache_hit = raw.timings.cache_hit;
    timings.not_modified = raw.timings.not_modified;
    timings.cache_read_ms = raw.timings.cache_read_ms;
    timings.validator_read_ms = raw.timings.validator_read_ms;
    timings.http_ms = raw.timings.http_ms;
    timings.body_read_ms = raw.timings.body_read_ms;
    timings.json_decode_ms = raw.timings.json_decode_ms;
    timings.cache_after_304_ms = raw.timings.cache_after_304_ms;
    timings.cache_write_dispatch_ms = raw.timings.cache_write_dispatch_ms;
    timings.body_bytes = raw.timings.body_bytes;

    let parse_start = Instant::now();
    let version_count = raw.metadata.versions.len() as u64;
    let has_release_times = release_times.is_some();
    let dist_tags = raw.metadata.dist_tags.clone();
    let mut info = parse_owned_partial_metadata_to_cache_info(raw.metadata);
    info.platform_metadata_complete = true;
    info.covered_ranges.insert(version.to_string());
    info.covered_ranges.insert(format!("={version}"));
    if let Some(release_times) = release_times {
        merge_release_times_into_cache_info(&mut info, &release_times);
    }
    timings.cache_info_parse_ms = parse_start.elapsed().as_millis();
    if info.needs_supplemental_metadata(canonical, policy) {
        if release_times_needed {
            return Ok(ExactFetched::ReleaseAgeUnproven);
        }
        let policy_start = Instant::now();
        let fetched = fetch_metadata_for_resolver(
            client,
            route_table,
            canonical,
            policy,
            include_speculation,
        )
        .await?;
        timings.policy_full_metadata_ms = policy_start.elapsed().as_millis();
        timings.total_ms = total_start.elapsed().as_millis();
        return Ok(ExactFetched::Metadata(fetched, timings));
    }

    let info = Arc::new(info);
    if !has_release_times && let Some(slot) = projection_slot {
        let proj_info = Arc::clone(&info);
        let proj_dist_tags = dist_tags.clone();
        client.store_metadata_projection_deferred(slot, move || {
            Some(ManifestProjection::encode(
                &proj_info,
                &proj_dist_tags,
                version_count,
            ))
        });
    }
    let mut fetched = fetched_metadata_from_arc(None, dist_tags, info, include_speculation);
    fetched.shared_fact = Some(Arc::clone(&fetched.info));
    timings.total_ms = total_start.elapsed().as_millis();
    Ok(ExactFetched::Metadata(fetched, timings))
}

/// Whether `canonical` is read from the public npm registry, anonymously or
/// with the credential `.npmrc` scopes to it.
pub(super) fn reads_public_npm(
    client: &RegistryClient,
    route_table: &RouteTable,
    canonical: &CanonicalKey,
) -> bool {
    let CanonicalKey::Npm { name } = canonical else {
        return false;
    };
    client
        .public_npm_access(&route_table.route_for_package(name))
        .is_some()
}

pub(super) fn exact_metadata_fast_path_eligible(
    client: &RegistryClient,
    route_table: &RouteTable,
    canonical: &CanonicalKey,
    policy: &ResolverPolicy,
) -> bool {
    !policy.trust_policy_applies_to_package(canonical)
        && !policy.release_times_needed_for_package(canonical)
        && reads_public_npm(client, route_table, canonical)
}

/// Whether an exact pin of `canonical` may start from its version document.
/// Beyond [`exact_metadata_fast_path_eligible`], this includes anonymous public
/// npm packages whose release times the policy needs: their exact fetch also
/// reads the version's release time from a `time` map that lists it
/// ([`RegistryClient::npm_release_times_listing_version`]), and reads the whole
/// history when none does.
pub(super) fn exact_document_lane_eligible(
    client: &RegistryClient,
    route_table: &RouteTable,
    canonical: &CanonicalKey,
    policy: &ResolverPolicy,
) -> bool {
    if policy.trust_policy_applies_to_package(canonical) {
        return false;
    }
    let CanonicalKey::Npm { name } = canonical else {
        return false;
    };
    client
        .public_npm_access(&route_table.route_for_package(name))
        .is_some_and(|access| {
            access.is_anonymous() || !policy.release_times_needed_for_package(canonical)
        })
}

pub(super) enum ExactMetadataFetchOutcome {
    Hit(FetchedMetadata),
    Fallback,
    /// The policy needs the pin's release time and no `time` map listing the
    /// pinned version was found: fetch the history with the exact version as a hint,
    /// under the metadata and policy permits, as for a package without the
    /// version document.
    ReleaseAgeUnproven,
    /// LPM Firewall refused the version; the packument would only be refused
    /// or name nothing better, so the refusal is the answer.
    Refused(ResolveError),
}

pub(super) async fn try_fetch_exact_metadata_for_resolver(
    client: &RegistryClient,
    route_table: &RouteTable,
    canonical: &CanonicalKey,
    version: &str,
    policy: &ResolverPolicy,
    options: ExactLaneOptions<'_>,
) -> ExactMetadataFetchOutcome {
    let ExactLaneOptions {
        include_speculation,
        trace_metadata_fetches,
        policy_semaphore,
    } = options;
    lpm_registry::timing::record_exact_document_attempt();
    match fetch_exact_metadata_with_source(
        client,
        route_table,
        canonical,
        version,
        policy,
        ExactMetadataFetchOptions {
            include_speculation,
            prefer_history: false,
            trace_metadata_fetches,
            policy_semaphore,
        },
    )
    .await
    {
        Ok(ExactFetched::ReleaseAgeUnproven) => {
            return ExactMetadataFetchOutcome::ReleaseAgeUnproven;
        }
        Ok(ExactFetched::Metadata(fetched, timings)) => {
            let exact_candidate_is_installable = fetched.info.versions_complete
                || (fetched.info.tarball_url(version).is_some()
                    && fetched.info.integrity(version).is_some());
            if trace_metadata_fetches {
                lpm_registry::timing::record_metadata_fetch_detail(metadata_fetch_detail_record(
                    timings,
                ));
            }
            if exact_candidate_is_installable {
                lpm_registry::timing::record_exact_document_hit();
                return ExactMetadataFetchOutcome::Hit(fetched);
            }
            lpm_registry::timing::record_exact_document_fallback(
                lpm_registry::timing::ExactDocumentFallbackReason::IncompleteDistribution,
            );
            tracing::debug!(
                "npm version document for {canonical}@{version} omitted install distribution fields; falling back to the packument"
            );
        }
        Err(
            error @ ResolveError::Registry {
                failure: crate::RegistryFetchFailure::FirewallBlocked(_),
                ..
            },
        ) => return ExactMetadataFetchOutcome::Refused(error),
        Err(error) => {
            lpm_registry::timing::record_exact_document_fallback(
                lpm_registry::timing::ExactDocumentFallbackReason::FetchError,
            );
            tracing::debug!(
                "npm version document fetch for {canonical}@{version} failed: {error}; falling back to the packument"
            );
        }
    }
    ExactMetadataFetchOutcome::Fallback
}

pub(super) async fn fetch_metadata_for_resolver_with_trace_detail(
    client: &RegistryClient,
    route_table: &RouteTable,
    canonical: &CanonicalKey,
    policy: &ResolverPolicy,
    include_speculation: bool,
    trace_metadata_fetches: bool,
) -> Result<FetchedMetadata, ResolveError> {
    if !trace_metadata_fetches {
        return fetch_metadata_for_resolver(
            client,
            route_table,
            canonical,
            policy,
            include_speculation,
        )
        .await;
    }

    let (fetched, timings) = fetch_metadata_for_resolver_with_timings(
        client,
        route_table,
        canonical,
        policy,
        include_speculation,
    )
    .await?;
    lpm_registry::timing::record_metadata_fetch_detail(metadata_fetch_detail_record(timings));
    Ok(fetched)
}

fn metadata_fetch_detail_record(
    timings: ExperimentalMetadataFetchTimings,
) -> lpm_registry::timing::MetadataFetchDetailRecord {
    lpm_registry::timing::MetadataFetchDetailRecord {
        package: timings.package,
        route: timings.route,
        total_ms: timings.total_ms,
        raw_fetch_ms: timings.raw_fetch_ms,
        cache_read_ms: timings.cache_read_ms,
        validator_read_ms: timings.validator_read_ms,
        http_ms: timings.http_ms,
        body_read_ms: timings.body_read_ms,
        json_decode_ms: timings.json_decode_ms,
        cache_after_304_ms: timings.cache_after_304_ms,
        cache_write_dispatch_ms: timings.cache_write_dispatch_ms,
        cache_info_parse_ms: timings.cache_info_parse_ms,
        policy_release_time_ms: timings.policy_release_time_ms,
        policy_release_time_fetch_ms: timings.policy_release_time_fetch_ms,
        policy_release_time_cache_read_ms: timings
            .policy_release_time_fetch
            .map_or(0, |fetch| fetch.cache_read_ms),
        policy_release_time_validator_read_ms: timings
            .policy_release_time_fetch
            .map_or(0, |fetch| fetch.validator_read_ms),
        policy_release_time_http_ms: timings
            .policy_release_time_fetch
            .map_or(0, |fetch| fetch.http_ms),
        policy_release_time_body_read_ms: timings
            .policy_release_time_fetch
            .map_or(0, |fetch| fetch.body_read_ms),
        policy_release_time_json_decode_ms: timings
            .policy_release_time_fetch
            .map_or(0, |fetch| fetch.json_decode_ms),
        policy_release_time_cache_after_304_ms: timings
            .policy_release_time_fetch
            .map_or(0, |fetch| fetch.cache_after_304_ms),
        policy_release_time_cache_write_dispatch_ms: timings
            .policy_release_time_fetch
            .map_or(0, |fetch| fetch.cache_write_dispatch_ms),
        policy_release_time_body_bytes: timings
            .policy_release_time_fetch
            .map_or(0, |fetch| fetch.body_bytes),
        policy_release_time_version_count: timings.policy_release_time_version_count,
        policy_release_time_cache_hit: timings
            .policy_release_time_fetch
            .is_some_and(|fetch| fetch.cache_hit),
        policy_release_time_not_modified: timings
            .policy_release_time_fetch
            .is_some_and(|fetch| fetch.not_modified),
        policy_full_metadata_ms: timings.policy_full_metadata_ms,
        body_bytes: timings.body_bytes,
        version_count: timings.version_count,
        cache_hit: timings.cache_hit,
        not_modified: timings.not_modified,
        projection_hit: timings.projection_hit,
    }
}

pub(super) fn parse_fetched_metadata(
    metadata: lpm_registry::PackageMetadata,
    include_speculation: bool,
    include_latest_version: bool,
) -> FetchedMetadata {
    parse_fetched_metadata_with_cache_completeness(
        metadata,
        include_speculation,
        include_latest_version,
        true,
        std::iter::empty(),
    )
}

pub(super) fn parse_borrowed_fetched_metadata(
    metadata: &lpm_registry::PackageMetadata,
    include_speculation: bool,
    include_latest_version: bool,
) -> FetchedMetadata {
    let latest_version = include_latest_version
        .then(|| latest_version_from_metadata(metadata))
        .flatten();
    let info = Arc::new(parse_metadata_to_cache_info(metadata));
    let speculation = include_speculation.then(|| {
        SpeculativePackageMetadata::from_dist_tags_and_info(
            metadata.dist_tags.clone(),
            info.clone(),
        )
    });
    FetchedMetadata {
        speculation,
        shared_fact: Some(Arc::clone(&info)),
        info,
        latest_version,
        refused_exact_version: None,
    }
}

pub(super) fn parse_partial_fetched_metadata(
    metadata: lpm_registry::PackageMetadata,
    include_speculation: bool,
    include_latest_version: bool,
    covered_ranges: impl IntoIterator<Item = String>,
) -> FetchedMetadata {
    parse_fetched_metadata_with_cache_completeness(
        metadata,
        include_speculation,
        include_latest_version,
        false,
        covered_ranges,
    )
}

fn parse_fetched_metadata_with_cache_completeness(
    metadata: lpm_registry::PackageMetadata,
    include_speculation: bool,
    include_latest_version: bool,
    versions_complete: bool,
    covered_ranges: impl IntoIterator<Item = String>,
) -> FetchedMetadata {
    let latest_version = include_latest_version
        .then(|| latest_version_from_metadata(&metadata))
        .flatten();
    let dist_tags = metadata.dist_tags.clone();
    let mut info = if versions_complete {
        parse_owned_metadata_to_cache_info(metadata)
    } else {
        parse_owned_partial_metadata_to_cache_info(metadata)
    };
    info.covered_ranges.extend(covered_ranges);
    let info = Arc::new(info);
    let speculation = include_speculation
        .then(|| SpeculativePackageMetadata::from_dist_tags_and_info(dist_tags, info.clone()));
    FetchedMetadata {
        speculation,
        shared_fact: Some(Arc::clone(&info)),
        info,
        latest_version,
        refused_exact_version: None,
    }
}

pub(super) fn parse_full_fetched_metadata_arc(
    metadata: Arc<lpm_registry::PackageMetadata>,
    include_speculation: bool,
    include_latest_version: bool,
) -> FetchedMetadata {
    let latest_version = include_latest_version
        .then(|| latest_version_from_metadata(&metadata))
        .flatten();
    let dist_tags = metadata.dist_tags.clone();
    let info = match Arc::try_unwrap(metadata) {
        Ok(owned) => parse_owned_full_metadata_to_cache_info(owned),
        Err(shared) => crate::provider::parse_full_metadata_to_cache_info(&shared),
    };
    fetched_metadata_from_info(latest_version, dist_tags, info, include_speculation)
}

#[cfg(test)]
pub(super) fn parse_full_fetched_metadata(
    metadata: lpm_registry::PackageMetadata,
    include_speculation: bool,
    include_latest_version: bool,
) -> FetchedMetadata {
    parse_full_fetched_metadata_arc(
        Arc::new(metadata),
        include_speculation,
        include_latest_version,
    )
}

fn fetched_metadata_from_info(
    latest_version: Option<NpmVersion>,
    dist_tags: HashMap<String, String>,
    info: CachedPackageInfo,
    include_speculation: bool,
) -> FetchedMetadata {
    let info = Arc::new(info);
    fetched_metadata_from_arc(latest_version, dist_tags, info, include_speculation)
}

pub(super) fn fetched_metadata_from_arc(
    latest_version: Option<NpmVersion>,
    dist_tags: HashMap<String, String>,
    info: Arc<CachedPackageInfo>,
    include_speculation: bool,
) -> FetchedMetadata {
    let speculation = include_speculation
        .then(|| SpeculativePackageMetadata::from_dist_tags_and_info(dist_tags, info.clone()));
    FetchedMetadata {
        speculation,
        info,
        shared_fact: None,
        latest_version,
        refused_exact_version: None,
    }
}

fn share_manifest_core_with_base(fetched: &mut FetchedMetadata, base: &Arc<CachedPackageInfo>) {
    let mut info = (*fetched.info).clone();
    if !info.share_manifest_core_from_if_equivalent(base) {
        return;
    }
    let info = Arc::new(info);
    fetched.info = Arc::clone(&info);
    if let Some(speculation) = &mut fetched.speculation {
        speculation.info = info;
    }
}

fn latest_version_from_metadata(metadata: &lpm_registry::PackageMetadata) -> Option<NpmVersion> {
    metadata
        .latest_version_tag()
        .and_then(|version| NpmVersion::parse(version).ok())
}

/// Packages one resolution fetched again because a range found no version in
/// their document, with the documents they had before, and the refreshes
/// that failed.
#[derive(Default)]
pub(crate) struct MissingRangeRefreshes {
    refreshed: AHashSet<CanonicalKey>,
    /// Exact-version metadata merges already attempted for `(canonical, version)`,
    /// tracked independently of packument refreshes so multiple locked majors
    /// of one package each receive a bounded exact-version fallback.
    exact_fallback_tried: AHashSet<(CanonicalKey, NpmVersion)>,
    documents_before: AHashMap<CanonicalKey, Arc<CachedPackageInfo>>,
    /// Failed full-packument refreshes in the current pass, with how many were tried.
    failed: AHashMap<CanonicalKey, (u8, ResolveError)>,
    /// Failed full-packument refreshes from earlier passes, answered again instead of retried.
    replayed: AHashMap<CanonicalKey, ResolveError>,
    /// Failed exact-version metadata fetches in the current pass, keyed by
    /// `(canonical, version)` so a failure on one locked version never poisons
    /// a different locked major of the same package.
    exact_failed: AHashMap<(CanonicalKey, NpmVersion), (u8, ResolveError)>,
    /// Failed exact-version metadata fetches from earlier passes, replayed instead of retried.
    exact_replayed: AHashMap<(CanonicalKey, NpmVersion), ResolveError>,
    /// Refresh failures the current pass met that no earlier pass had.
    pub(crate) new_failures: usize,
}

/// Refresh attempts one pass makes for a package, so a required edge can try
/// again after an optional one's refresh failed, but no more.
const MAX_REFRESH_ATTEMPTS_PER_PASS: u8 = 2;

impl MissingRangeRefreshes {
    /// Starts a later pass: failures so far are replayed, not retried.
    pub(crate) fn begin_pass(&mut self) {
        self.replayed.extend(
            self.failed
                .drain()
                .map(|(canonical, (_, error))| (canonical, error)),
        );
        self.exact_replayed.extend(
            self.exact_failed
                .drain()
                .map(|(key, (_, error))| (key, error)),
        );
        self.new_failures = 0;
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn refresh_missing_range(
    edge: &Edge,
    info: Arc<CachedPackageInfo>,
    state: &ResolveState,
    client: &RegistryClient,
    route_table: &RouteTable,
    shared_cache: &SharedCache,
    policy: &ResolverPolicy,
    refreshes: &mut MissingRangeRefreshes,
) -> Result<Arc<CachedPackageInfo>, ResolveError> {
    if info.local_override_manifests.is_some()
        && super::edge::edge_resolves_to_local_override(edge, &info, state)
    {
        return Ok(info);
    }
    let is_direct = super::edge::is_direct_manifest_edge(edge, state);
    let parent = (!is_direct && edge.parent != 0).then(|| {
        let node = &state.nodes[edge.parent as usize];
        (
            &node.canonical,
            &node.version,
            state.edge_canonical_hops_for(edge),
        )
    });
    // A range the earlier document already answers keeps resolving against
    // it, so another edge's refresh never changes this edge's version, in
    // whichever order the edges arrive.
    if let Some(before) = refreshes.documents_before.get(&edge.canonical)
        && range_resolves_against_for_parent(before, edge, parent, policy, is_direct)
    {
        return Ok(Arc::clone(before));
    }
    if !info.workspace_versions.is_empty()
        || range_resolves_against_for_parent(&info, edge, parent, policy, is_direct)
    {
        return Ok(info);
    }
    let info = if refreshes.refreshed.contains(&edge.canonical) {
        info
    } else {
        if let Some(error) = refreshes.replayed.get(&edge.canonical) {
            return Err(error.clone());
        }
        if let Some((attempts, error)) = refreshes.failed.get(&edge.canonical)
            && *attempts >= MAX_REFRESH_ATTEMPTS_PER_PASS
        {
            return Err(error.clone());
        }
        match revalidate_manifest(&edge.canonical, client, route_table, shared_cache, policy).await
        {
            Ok(fresh) => {
                refreshes.failed.remove(&edge.canonical);
                refreshes.refreshed.insert(edge.canonical.clone());
                refreshes
                    .documents_before
                    .insert(edge.canonical.clone(), info);
                fresh
            }
            Err(error) => {
                let entry = refreshes
                    .failed
                    .entry(edge.canonical.clone())
                    .or_insert_with(|| (0, error.clone()));
                if entry.0 == 0 {
                    refreshes.new_failures += 1;
                }
                entry.0 += 1;
                entry.1 = error.clone();
                return Err(error);
            }
        }
    };
    // If the refreshed packument listing still omits an enforced locked
    // version (e.g. a lagging mirror listing), attempt a bounded exact-version
    // document fetch keyed by `(canonical, version)` so persistent failures on
    // one locked major never poison a different locked major of the same package.
    if let Some(missing_ver) = super::version::missing_enforced_locked_version_for_edge(
        &edge.canonical,
        Some(&edge.local_name),
        parent,
        &info,
        &edge.range,
        policy,
        is_direct,
    ) {
        let exact_key = (edge.canonical.clone(), missing_ver.clone());
        if let Some(error) = refreshes.exact_replayed.get(&exact_key) {
            return Err(error.clone());
        }
        if let Some((attempts, error)) = refreshes.exact_failed.get(&exact_key)
            && *attempts >= MAX_REFRESH_ATTEMPTS_PER_PASS
        {
            return Err(error.clone());
        }
        if refreshes.exact_fallback_tried.insert(exact_key.clone()) {
            match try_merge_exact_locked_version(
                &edge.canonical,
                missing_ver,
                info,
                client,
                route_table,
                shared_cache,
                policy,
            )
            .await
            {
                Ok(merged) => {
                    refreshes.exact_failed.remove(&exact_key);
                    return Ok(merged);
                }
                Err(error) => {
                    refreshes.exact_fallback_tried.remove(&exact_key);
                    let entry = refreshes
                        .exact_failed
                        .entry(exact_key)
                        .or_insert_with(|| (0, error.clone()));
                    if entry.0 == 0 {
                        refreshes.new_failures += 1;
                    }
                    entry.0 += 1;
                    entry.1 = error.clone();
                    return Err(error);
                }
            }
        }
    }
    Ok(info)
}

/// Whether `edge`'s range finds a version in `info` without fetching it
/// again. Dist-tags move without any version's age changing, so a tag never
/// resolves against a document the release-age window kept past its registry
/// lifetime. Likewise, an enforced locked version absent from `info` requires
/// revalidation so stale cache or mirror listings cannot trigger a silent
/// downgrade.
#[cfg(test)]
pub(super) fn range_resolves_against(
    info: &CachedPackageInfo,
    edge: &Edge,
    policy: &ResolverPolicy,
    is_direct: bool,
) -> bool {
    range_resolves_against_for_parent(info, edge, None, policy, is_direct)
}

fn range_resolves_against_for_parent(
    info: &CachedPackageInfo,
    edge: &Edge,
    parent: Option<(
        &CanonicalKey,
        &NpmVersion,
        &[crate::policy::EdgeCanonicalHop],
    )>,
    policy: &ResolverPolicy,
    is_direct: bool,
) -> bool {
    if edge
        .range
        .exact_version_ref()
        .is_some_and(|version| info.is_version_refused(version))
    {
        return true;
    }
    if super::version::missing_enforced_locked_version_for_edge(
        &edge.canonical,
        Some(&edge.local_name),
        parent,
        info,
        &edge.range,
        policy,
        is_direct,
    )
    .is_some()
    {
        return false;
    }
    if !is_direct
        && super::version::is_pure_dist_tag(&edge.range)
        && let Some((parent_canonical, parent_version, prior_hops)) = parent
        && policy.allows_transitive_tag_pin(parent_canonical, parent_version, &edge.local_name)
        && !info.needs_release_time_metadata(&edge.canonical, policy)
        && !info.needs_trust_metadata(&edge.canonical, policy)
        && let Some(edge_pins) = policy.edge_pins_for_edge(
            parent_canonical,
            parent_version,
            &edge.local_name,
            prior_hops,
            &edge.canonical,
        )
        && edge_pins.iter().any(|v| {
            info.contains_version(v)
                && !info.is_version_refused(v)
                && (!policy.time_cutoff_applies_to_package(&edge.canonical)
                    || matches!(
                        release_age_status_for_version_unprofiled(&edge.canonical, info, v, policy),
                        ReleaseTimeStatus::Allowed
                    ))
                && (info.trust_is_empty()
                    || !policy.trust_policy_applies_to_package(&edge.canonical)
                    || trust_downgrade_violation_unprofiled(&edge.canonical, info, v, policy)
                        .is_none())
        })
    {
        return true;
    }
    let tag_on_expired_document =
        info.expired_within_release_age_window && edge.range.dist_tag().is_some();
    !tag_on_expired_document
        && super::version::versions_by_npm_preference(info, &edge.range)
            .next()
            .is_some()
}

/// Fetch `canonical` from the registry again, past any release-age window,
/// and replace the importer's copy with the answer.
async fn revalidate_manifest(
    canonical: &CanonicalKey,
    client: &RegistryClient,
    route_table: &RouteTable,
    shared_cache: &SharedCache,
    policy: &ResolverPolicy,
) -> Result<Arc<CachedPackageInfo>, ResolveError> {
    let metadata = crate::provider::revalidate_metadata(client, route_table, canonical)
        .await
        .map_err(|error| metadata_fetch_error(canonical, error))?;
    let fresh = crate::provider::replace_preserving_local_overrides(
        shared_cache,
        canonical.clone(),
        Arc::new(parse_owned_metadata_to_cache_info(metadata)),
    );
    ensure_policy_metadata_for_cached_manifest_inner(
        canonical,
        fresh,
        client,
        route_table,
        shared_cache,
        policy,
        lpm_registry::timing::metadata_fetch_detail_enabled(),
        None,
        true,
    )
    .await
}

async fn try_merge_exact_locked_version(
    canonical: &CanonicalKey,
    missing_ver: &NpmVersion,
    fresh: Arc<CachedPackageInfo>,
    client: &RegistryClient,
    route_table: &RouteTable,
    shared_cache: &SharedCache,
    policy: &ResolverPolicy,
) -> Result<Arc<CachedPackageInfo>, ResolveError> {
    let CanonicalKey::Npm { name } = canonical else {
        return Ok(fresh);
    };
    let exact_meta = match client
        .get_npm_version_metadata_routed(
            name,
            &missing_ver.to_string(),
            route_table.route_for_package(name),
        )
        .await
    {
        Ok(meta) => meta,
        Err(error) if error.is_not_found() => return Ok(fresh),
        Err(error) => return Err(metadata_fetch_error(canonical, error)),
    };
    let mut exact_info = parse_owned_metadata_to_cache_info(exact_meta);
    exact_info.versions_complete = false;
    let recovered_snapshot = Arc::new(exact_info.clone());
    exact_info.recovered_exact_manifests = Some(recovered_snapshot);
    let merged = crate::provider::insert_or_merge_cached_package_info(
        shared_cache,
        canonical.clone(),
        Arc::new(exact_info),
    );
    ensure_policy_metadata_for_cached_manifest_inner(
        canonical,
        merged,
        client,
        route_table,
        shared_cache,
        policy,
        lpm_registry::timing::metadata_fetch_detail_enabled(),
        None,
        true,
    )
    .await
}

/// `fetched` as peer requirements on `canonical` can use it: a document the
/// release-age window kept is fetched again when one of them names a
/// dist-tag, since tags move without any version aging.
#[allow(clippy::too_many_arguments)]
pub(super) async fn peer_manifest_with_current_tags(
    canonical: &CanonicalKey,
    fetched: Result<Arc<CachedPackageInfo>, ResolveError>,
    requirements_name_a_tag: bool,
    required_ranges: &[NpmRange],
    revalidated_peers: &parking_lot::Mutex<AHashSet<CanonicalKey>>,
    peer_exact_fallback_tried: &parking_lot::Mutex<AHashSet<(CanonicalKey, NpmVersion)>>,
    client: &RegistryClient,
    route_table: &RouteTable,
    shared_cache: &SharedCache,
    policy: &ResolverPolicy,
) -> Result<Arc<CachedPackageInfo>, ResolveError> {
    let info = match fetched {
        Ok(info) => info,
        Err(error) => return Err(error),
    };
    if requirements_name_a_tag && info.expired_within_release_age_window {
        return revalidate_manifest(canonical, client, route_table, shared_cache, policy).await;
    }
    let has_missing_enforced_locked_peer = info.workspace_versions.is_empty()
        && required_ranges.iter().any(|range| {
            super::version::missing_enforced_locked_version(canonical, &info, range, policy)
                .is_some()
        });
    if has_missing_enforced_locked_peer {
        let mut base = if revalidated_peers.lock().insert(canonical.clone()) {
            revalidate_manifest(canonical, client, route_table, shared_cache, policy).await?
        } else {
            info
        };
        let mut missing_versions: Vec<NpmVersion> = Vec::new();
        for range in required_ranges {
            if let Some(ver) =
                super::version::missing_enforced_locked_version(canonical, &base, range, policy)
                && !missing_versions.contains(ver)
            {
                missing_versions.push(ver.clone());
            }
        }
        for still_missing in missing_versions {
            if peer_exact_fallback_tried
                .lock()
                .insert((canonical.clone(), still_missing.clone()))
            {
                base = try_merge_exact_locked_version(
                    canonical,
                    &still_missing,
                    base,
                    client,
                    route_table,
                    shared_cache,
                    policy,
                )
                .await?;
            }
        }
        return Ok(base);
    }
    let missing_required_under_prefer_offline = client.prefer_offline()
        && info.workspace_versions.is_empty()
        && required_ranges.iter().any(|range| {
            super::version::versions_by_npm_preference(&info, range)
                .next()
                .is_none()
        });
    if missing_required_under_prefer_offline && revalidated_peers.lock().insert(canonical.clone()) {
        // Best-effort refresh for stale cached peer manifests: if the registry
        // is unreachable or rejects the refresh, fall back to the cached
        // document so `--prefer-offline` never fails where default mode succeeds.
        return match revalidate_manifest(canonical, client, route_table, shared_cache, policy).await
        {
            Ok(refreshed) => Ok(refreshed),
            Err(_) => Ok(info),
        };
    }
    Ok(info)
}

pub(super) async fn ensure_policy_metadata_for_cached_manifest(
    canonical: &CanonicalKey,
    info: Arc<CachedPackageInfo>,
    client: &RegistryClient,
    route_table: &RouteTable,
    shared_cache: &SharedCache,
    policy: &ResolverPolicy,
    trace_metadata_fetches: bool,
) -> Result<Arc<CachedPackageInfo>, ResolveError> {
    ensure_policy_metadata_for_cached_manifest_for_edge(
        canonical,
        info,
        client,
        route_table,
        shared_cache,
        policy,
        trace_metadata_fetches,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn hydrate_cached_manifest_for_edge(
    canonical: &CanonicalKey,
    info: Arc<CachedPackageInfo>,
    client: &RegistryClient,
    route_table: &RouteTable,
    policy: &ResolverPolicy,
    trace_metadata_fetches: bool,
    exact_version: Option<&str>,
    include_speculation: bool,
) -> FetchResult {
    hydrate_cached_manifest_for_edge_inner(
        canonical,
        info,
        client,
        route_table,
        policy,
        trace_metadata_fetches,
        exact_version,
        include_speculation,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn hydrate_cached_manifest_for_edge_inner(
    canonical: &CanonicalKey,
    info: Arc<CachedPackageInfo>,
    client: &RegistryClient,
    route_table: &RouteTable,
    policy: &ResolverPolicy,
    trace_metadata_fetches: bool,
    exact_version: Option<&str>,
    include_speculation: bool,
    revalidate_full_metadata: bool,
) -> FetchResult {
    let exact_npm_version = exact_version.and_then(|version| NpmVersion::parse(version).ok());
    let needs_trust =
        info.needs_trust_metadata_for_version(canonical, exact_npm_version.as_ref(), policy);
    let needs_release_time = info.needs_release_time_metadata(canonical, policy);
    let needs_platform = match exact_version {
        Some(version) => info.needs_platform_metadata_for_version(version),
        None => info.needs_platform_metadata(),
    };
    if (!needs_trust && !needs_release_time && !needs_platform)
        || !matches!(canonical, CanonicalKey::Npm { .. })
    {
        return Ok(FetchedMetadata {
            speculation: None,
            latest_version: info.latest_version.clone(),
            info,
            shared_fact: None,
            refused_exact_version: None,
        });
    }
    if !needs_trust && !(revalidate_full_metadata && client.prefer_offline()) {
        let mut merged = (*info).clone();
        let supplemental_start = trace_metadata_fetches.then(Instant::now);
        let npm_route = match canonical {
            CanonicalKey::Npm { name } => {
                Some((name.as_str(), route_table.route_for_package(name)))
            }
            _ => None,
        };
        let public_npm = npm_route.as_ref().and_then(|(name, route)| {
            client
                .public_npm_access(route)
                .map(|access| (*name, access))
        });
        let exact_platform_target = exact_version.and_then(|version| {
            if merged.needs_platform_metadata_for_version(version) {
                public_npm.map(|(name, access)| (name, access, version))
            } else {
                None
            }
        });
        let needs_full_platform = needs_platform && exact_platform_target.is_none();
        let (detail, policy_release_time_ms) =
            if needs_release_time && let Some((name, access, version)) = exact_platform_target {
                let release_time_start = trace_metadata_fetches.then(Instant::now);
                let (release_result, exact_platform) = tokio::join!(
                    fetch_release_times_raw_for_policy(
                        client,
                        route_table,
                        canonical,
                        &merged,
                        true,
                        trace_metadata_fetches,
                    ),
                    fetch_exact_version_platform_doc(client, name, version, access),
                );
                let (release_times, detail) = release_result?;
                merge_release_times_into_cache_info(&mut merged, &release_times);
                if let Some((os, cpu, libc)) = exact_platform {
                    merged.merge_exact_version_platform(version, &os, &cpu, &libc);
                } else if merged.needs_platform_metadata_for_version(version) {
                    fetch_platform_metadata(
                        client,
                        route_table,
                        canonical,
                        &mut merged,
                        trace_metadata_fetches,
                    )
                    .await?;
                }
                (
                    detail,
                    release_time_start.map_or(0, |start| start.elapsed().as_millis()),
                )
            } else {
                let (detail, policy_release_time_ms) = if needs_release_time {
                    let release_time_start = trace_metadata_fetches.then(Instant::now);
                    let detail = fetch_release_times_for_policy(
                        client,
                        route_table,
                        canonical,
                        &mut merged,
                        !needs_full_platform,
                        trace_metadata_fetches,
                    )
                    .await?;
                    (
                        detail,
                        release_time_start.map_or(0, |start| start.elapsed().as_millis()),
                    )
                } else {
                    (None, 0)
                };
                if let Some((name, access, version)) = exact_platform_target {
                    if merged.needs_platform_metadata_for_version(version) {
                        if let Some((os, cpu, libc)) =
                            fetch_exact_version_platform_doc(client, name, version, access).await
                        {
                            merged.merge_exact_version_platform(version, &os, &cpu, &libc);
                        } else {
                            fetch_platform_metadata(
                                client,
                                route_table,
                                canonical,
                                &mut merged,
                                trace_metadata_fetches,
                            )
                            .await?;
                        }
                    }
                } else if needs_full_platform && merged.needs_platform_metadata() {
                    fetch_platform_metadata(
                        client,
                        route_table,
                        canonical,
                        &mut merged,
                        trace_metadata_fetches,
                    )
                    .await?;
                }
                (detail, policy_release_time_ms)
            };
        if let Some(start) = supplemental_start {
            let elapsed = start.elapsed().as_millis();
            lpm_registry::timing::record_metadata_fetch_detail(
                cached_policy_metadata_fetch_detail_record(
                    canonical,
                    route_table,
                    elapsed,
                    policy_release_time_ms,
                    0,
                    merged.versions.len() as u64,
                    detail,
                ),
            );
        }
        let dist_tags = if include_speculation {
            merged
                .dist_tags()
                .iter()
                .map(|(tag, version)| (tag.clone(), version.to_string()))
                .collect::<HashMap<_, _>>()
        } else {
            HashMap::new()
        };
        let latest_version = merged.latest_version.clone();
        return Ok(fetched_metadata_from_info(
            latest_version,
            dist_tags,
            merged,
            include_speculation,
        ));
    }
    let policy_start = trace_metadata_fetches.then(Instant::now);
    let mut fetched = fetch_full_metadata_for_policy(
        client,
        route_table,
        canonical,
        policy,
        include_speculation,
        false,
        revalidate_full_metadata,
    )
    .await?;
    share_manifest_core_with_base(&mut fetched, &info);
    if let Some(local_overrides) = info.local_override_manifests.as_ref()
        && fetched.info.local_override_manifests.is_none()
    {
        let mut merged_info = (*fetched.info).clone();
        merged_info.local_override_manifests = Some(Arc::clone(local_overrides));
        let merged_info = Arc::new(merged_info);
        fetched.info = Arc::clone(&merged_info);
        if let Some(speculation) = &mut fetched.speculation {
            speculation.info = merged_info;
        }
    }
    if let Some(start) = policy_start {
        let elapsed = start.elapsed().as_millis();
        lpm_registry::timing::record_metadata_fetch_detail(
            cached_policy_metadata_fetch_detail_record(
                canonical,
                route_table,
                elapsed,
                0,
                elapsed,
                fetched.info.versions.len() as u64,
                None,
            ),
        );
    }
    Ok(fetched)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn ensure_policy_metadata_for_cached_manifest_for_edge(
    canonical: &CanonicalKey,
    info: Arc<CachedPackageInfo>,
    client: &RegistryClient,
    route_table: &RouteTable,
    shared_cache: &SharedCache,
    policy: &ResolverPolicy,
    trace_metadata_fetches: bool,
    exact_version: Option<&str>,
) -> Result<Arc<CachedPackageInfo>, ResolveError> {
    ensure_policy_metadata_for_cached_manifest_inner(
        canonical,
        info,
        client,
        route_table,
        shared_cache,
        policy,
        trace_metadata_fetches,
        exact_version,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn ensure_policy_metadata_for_cached_manifest_inner(
    canonical: &CanonicalKey,
    info: Arc<CachedPackageInfo>,
    client: &RegistryClient,
    route_table: &RouteTable,
    shared_cache: &SharedCache,
    policy: &ResolverPolicy,
    trace_metadata_fetches: bool,
    exact_version: Option<&str>,
    revalidate_full_metadata: bool,
) -> Result<Arc<CachedPackageInfo>, ResolveError> {
    let exact_npm_version = exact_version.and_then(|version| NpmVersion::parse(version).ok());
    let needs_trust =
        info.needs_trust_metadata_for_version(canonical, exact_npm_version.as_ref(), policy);
    let needs_release_time = info.needs_release_time_metadata(canonical, policy);
    let needs_platform = match exact_version {
        Some(version) => info.needs_platform_metadata_for_version(version),
        None => info.needs_platform_metadata(),
    };
    if (!needs_trust && !needs_release_time && !needs_platform)
        || !matches!(canonical, CanonicalKey::Npm { .. })
    {
        return Ok(info);
    }
    let fetched = hydrate_cached_manifest_for_edge_inner(
        canonical,
        info,
        client,
        route_table,
        policy,
        trace_metadata_fetches,
        exact_version,
        false,
        revalidate_full_metadata,
    )
    .await?;
    let merged = crate::provider::replace_preserving_local_overrides(
        shared_cache,
        canonical.clone(),
        fetched.info,
    );
    Ok(merged)
}

fn cached_policy_metadata_fetch_detail_record(
    canonical: &CanonicalKey,
    route_table: &RouteTable,
    total_ms: u128,
    policy_release_time_ms: u128,
    policy_full_metadata_ms: u128,
    version_count: u64,
    release_time_detail: Option<ReleaseTimeFetchDetail>,
) -> lpm_registry::timing::MetadataFetchDetailRecord {
    let release_time_fetch = release_time_detail.as_ref().map(|detail| detail.timings);
    lpm_registry::timing::MetadataFetchDetailRecord {
        package: canonical.to_string(),
        route: route_label_for_canonical(route_table, canonical),
        total_ms,
        policy_release_time_ms,
        policy_release_time_fetch_ms: release_time_detail
            .as_ref()
            .map_or(0, |detail| detail.total_ms),
        policy_release_time_cache_read_ms: release_time_fetch
            .map_or(0, |fetch| fetch.cache_read_ms),
        policy_release_time_validator_read_ms: release_time_fetch
            .map_or(0, |fetch| fetch.validator_read_ms),
        policy_release_time_http_ms: release_time_fetch.map_or(0, |fetch| fetch.http_ms),
        policy_release_time_body_read_ms: release_time_fetch.map_or(0, |fetch| fetch.body_read_ms),
        policy_release_time_json_decode_ms: release_time_fetch
            .map_or(0, |fetch| fetch.json_decode_ms),
        policy_release_time_cache_after_304_ms: release_time_fetch
            .map_or(0, |fetch| fetch.cache_after_304_ms),
        policy_release_time_cache_write_dispatch_ms: release_time_fetch
            .map_or(0, |fetch| fetch.cache_write_dispatch_ms),
        policy_release_time_body_bytes: release_time_fetch.map_or(0, |fetch| fetch.body_bytes),
        policy_release_time_version_count: release_time_detail
            .as_ref()
            .map_or(0, |detail| detail.version_count),
        policy_release_time_cache_hit: release_time_fetch.is_some_and(|fetch| fetch.cache_hit),
        policy_release_time_not_modified: release_time_fetch
            .is_some_and(|fetch| fetch.not_modified),
        policy_full_metadata_ms,
        version_count,
        ..lpm_registry::timing::MetadataFetchDetailRecord::default()
    }
}

fn route_label_for_canonical(route_table: &RouteTable, canonical: &CanonicalKey) -> &'static str {
    match canonical {
        CanonicalKey::Root => "unknown",
        CanonicalKey::Lpm { .. } => "lpm",
        CanonicalKey::Npm { name } => match route_table.route_for_package(name) {
            UpstreamRoute::NpmDirect => "npm_direct",
            UpstreamRoute::LpmWorker => "lpm_worker",
            UpstreamRoute::Custom { .. } => "custom",
        },
    }
}

async fn fetch_exact_version_platform_doc(
    client: &RegistryClient,
    name: &str,
    version: &str,
    access: lpm_registry::PublicNpmAccess<'_>,
) -> Option<(Vec<String>, Vec<String>, Vec<String>)> {
    let raw = client
        .get_npm_version_metadata_direct_attempt(name, version, access)
        .await
        .ok()?;
    let meta = raw.metadata.versions.get(version)?;
    Some((meta.os.clone(), meta.cpu.clone(), meta.libc.clone()))
}

async fn fetch_release_times_raw_for_policy(
    client: &RegistryClient,
    route_table: &RouteTable,
    canonical: &CanonicalKey,
    info: &CachedPackageInfo,
    allow_suffix_range: bool,
    capture_timings: bool,
) -> Result<
    (
        Arc<lpm_registry::ReleaseTimeMetadata>,
        Option<ReleaseTimeFetchDetail>,
    ),
    ResolveError,
> {
    let CanonicalKey::Npm { name } = canonical else {
        return Ok((Arc::new(lpm_registry::ReleaseTimeMetadata::default()), None));
    };
    let route = route_table.route_for_package(name);
    let expected_modified = info.modified.as_deref();
    let version_strs = if allow_suffix_range && expected_modified.is_some() {
        info.version_strs()
    } else {
        Vec::new()
    };
    let suffix_hint = allow_suffix_range.then_some(()).and_then(|()| {
        expected_modified.map(|expected_modified| lpm_registry::ReleaseTimeSuffixHint {
            expected_modified,
            known_versions: &version_strs,
        })
    });
    if capture_timings {
        let start = Instant::now();
        let timed = client
            .get_npm_release_times_routed_full_with_timings_and_hint(
                name,
                route,
                expected_modified,
                suffix_hint,
            )
            .await
            .map_err(|error| registry_fetch_error(canonical, error))?;
        let detail = ReleaseTimeFetchDetail {
            total_ms: start.elapsed().as_millis(),
            timings: timed.timings,
            version_count: timed.metadata.time.len() as u64,
        };
        Ok((timed.metadata, Some(detail)))
    } else {
        let release_times = client
            .get_npm_release_times_routed_full_with_hint(
                name,
                route,
                expected_modified,
                suffix_hint,
            )
            .await
            .map_err(|error| registry_fetch_error(canonical, error))?;
        Ok((release_times, None))
    }
}

async fn fetch_release_times_for_policy(
    client: &RegistryClient,
    route_table: &RouteTable,
    canonical: &CanonicalKey,
    info: &mut CachedPackageInfo,
    allow_suffix_range: bool,
    capture_timings: bool,
) -> Result<Option<ReleaseTimeFetchDetail>, ResolveError> {
    if !matches!(canonical, CanonicalKey::Npm { .. }) {
        return Ok(None);
    }
    let (release_times, detail) = fetch_release_times_raw_for_policy(
        client,
        route_table,
        canonical,
        info,
        allow_suffix_range,
        capture_timings,
    )
    .await?;
    merge_release_times_into_cache_info(info, &release_times);
    Ok(detail)
}

async fn fetch_platform_metadata(
    client: &RegistryClient,
    route_table: &RouteTable,
    canonical: &CanonicalKey,
    info: &mut CachedPackageInfo,
    capture_timings: bool,
) -> Result<Option<ReleaseTimeFetchDetail>, ResolveError> {
    let CanonicalKey::Npm { name } = canonical else {
        return Ok(None);
    };
    let route = route_table.route_for_package(name);
    let detail = fetch_platform_metadata_from_route(
        client,
        canonical,
        name,
        route.clone(),
        info,
        capture_timings,
    )
    .await?;
    if !info.needs_platform_metadata() {
        return Ok(detail);
    }
    if matches!(route, UpstreamRoute::LpmWorker) {
        let direct_detail = fetch_platform_metadata_from_route(
            client,
            canonical,
            name,
            UpstreamRoute::NpmDirect,
            info,
            capture_timings,
        )
        .await?;
        if !info.needs_platform_metadata() {
            return Ok(direct_detail.or(detail));
        }
    }
    Err(ResolveError::DependencyFetch {
        package: canonical.to_string(),
        version: "*".to_string(),
        detail: "full registry metadata omitted the versions map required to recover platform restrictions"
            .to_string(),
    })
}

async fn fetch_platform_metadata_from_route(
    client: &RegistryClient,
    canonical: &CanonicalKey,
    name: &str,
    route: UpstreamRoute,
    info: &mut CachedPackageInfo,
    capture_timings: bool,
) -> Result<Option<ReleaseTimeFetchDetail>, ResolveError> {
    let fetch = async {
        if capture_timings {
            let start = Instant::now();
            let timed = client
                .get_npm_platform_metadata_routed_full_with_timings(
                    name,
                    route,
                    info.modified.as_deref(),
                )
                .await
                .map_err(|error| registry_fetch_error(canonical, error))?;
            let detail = ReleaseTimeFetchDetail {
                total_ms: start.elapsed().as_millis(),
                timings: timed.timings,
                version_count: timed
                    .metadata
                    .versions
                    .as_ref()
                    .map_or(0, |versions| versions.len() as u64),
            };
            merge_release_times_into_cache_info(info, &timed.metadata);
            Ok(Some(detail))
        } else {
            let metadata = client
                .get_npm_platform_metadata_routed_full(name, route, info.modified.as_deref())
                .await
                .map_err(|error| registry_fetch_error(canonical, error))?;
            merge_release_times_into_cache_info(info, &metadata);
            Ok(None)
        }
    };
    lpm_registry::timing::with_metadata_purpose(
        lpm_registry::timing::MetadataPurpose::PlatformHydration,
        fetch,
    )
    .await
}

#[derive(Clone, Copy)]
struct ReleaseTimeFetchDetail {
    total_ms: u128,
    timings: lpm_registry::PackageMetadataFetchTimings,
    version_count: u64,
}

async fn fetch_full_metadata_for_policy(
    client: &RegistryClient,
    route_table: &RouteTable,
    canonical: &CanonicalKey,
    policy: &ResolverPolicy,
    include_speculation: bool,
    include_latest_version: bool,
    revalidate: bool,
) -> Result<FetchedMetadata, ResolveError> {
    let full = fetch_full_metadata_raw_arc(client, route_table, canonical, revalidate).await?;
    let fetched =
        parse_full_fetched_metadata_arc(full, include_speculation, include_latest_version);
    if !fetched.info.needs_supplemental_metadata(canonical, policy) {
        return Ok(fetched);
    }

    let CanonicalKey::Npm { name } = canonical else {
        return Ok(fetched);
    };
    if !matches!(
        route_table.route_for_package(name),
        UpstreamRoute::LpmWorker
    ) {
        return Ok(fetched);
    }

    tracing::debug!(
        "Worker full metadata for {name} omitted policy fields; falling back to direct npm full metadata"
    );
    let direct_full = client
        .refetch_npm_metadata_direct_full_for_resolver_anonymous(name)
        .await
        .map_err(|error| registry_fetch_error(canonical, error))?;
    Ok(parse_full_fetched_metadata_arc(
        direct_full,
        include_speculation,
        include_latest_version,
    ))
}

pub(super) struct MetadataFetchCompletion<'a> {
    pub(super) shared_cache: &'a SharedCache,
    pub(super) shared_fact_cache: Option<&'a SharedCache>,
    pub(super) route_table: &'a RouteTable,
    pub(super) client: &'a RegistryClient,
    pub(super) counted_metadata_edge_misses: Option<&'a mut AHashSet<MetadataFetchKey>>,
    pub(super) trace_metadata_fetches: bool,
    pub(super) spec_tx: Option<&'a tokio::sync::mpsc::Sender<(String, SpeculativePackageMetadata)>>,
    pub(super) tarball_dispatched_count: &'a mut u64,
    pub(super) parked: &'a mut AHashMap<MetadataFetchKey, Vec<Edge>>,
    pub(super) state: &'a mut ResolveState,
    pub(super) pending_root_constraints: &'a mut PendingRootConstraints,
}

pub(super) fn cached_manifest_from_importer_or_facts(
    importer_cache: &SharedCache,
    shared_fact_cache: Option<&SharedCache>,
    canonical: &CanonicalKey,
) -> Option<Arc<CachedPackageInfo>> {
    if let Some(info) = importer_cache
        .get(canonical)
        .map(|entry| Arc::clone(entry.value()))
    {
        return Some(info);
    }

    let fact = shared_fact_cache?
        .get(canonical)
        .map(|entry| Arc::clone(entry.value()))?;
    Some(insert_or_merge_cached_package_info(
        importer_cache,
        canonical.clone(),
        fact,
    ))
}

pub(super) fn publish_direct_base_fact(
    shared_fact_cache: Option<&SharedCache>,
    route_table: &RouteTable,
    canonical: &CanonicalKey,
    fact: Option<Arc<CachedPackageInfo>>,
) {
    let (Some(shared_fact_cache), Some(fact), CanonicalKey::Npm { name }) =
        (shared_fact_cache, fact, canonical)
    else {
        return;
    };
    // Another importer's policy may not grant the window this fact was
    // accepted under.
    if fact.expired_within_release_age_window {
        return;
    }
    if !matches!(
        route_table.route_for_package(name),
        UpstreamRoute::NpmDirect
    ) {
        return;
    }
    insert_or_merge_cached_package_info(shared_fact_cache, canonical.clone(), fact);
}

pub(super) fn complete_metadata_fetch(
    request: MetadataFetchKey,
    result: FetchResult,
    completion: &mut MetadataFetchCompletion<'_>,
) -> Result<bool, ResolveError> {
    let count_latest_for_miss = match completion.counted_metadata_edge_misses.as_mut() {
        Some(misses) => misses.remove(&request),
        None => false,
    };
    let canonical = request.canonical.clone();
    match result {
        Ok(fetched) => {
            let FetchedMetadata {
                speculation,
                mut info,
                mut shared_fact,
                latest_version,
                refused_exact_version,
            } = fetched;
            if let Some((version, failure)) = refused_exact_version {
                Arc::make_mut(&mut info)
                    .record_refused_exact_version(version.clone(), failure.clone());
                if let Some(fact) = shared_fact.as_mut() {
                    Arc::make_mut(fact).record_refused_exact_version(version, failure);
                }
            }
            publish_direct_base_fact(
                completion.shared_fact_cache,
                completion.route_table,
                &canonical,
                shared_fact,
            );
            if let (Some(tx), Some(speculation)) = (completion.spec_tx, speculation)
                && tx.try_send((canonical.to_string(), speculation)).is_ok()
            {
                *completion.tarball_dispatched_count += 1;
            }
            let info = insert_or_merge_cached_package_info(
                completion.shared_cache,
                canonical.clone(),
                info,
            );
            if let Some(mut edges) = completion.parked.remove(&request) {
                if count_latest_for_miss && let Some(edge) = edges.first() {
                    completion
                        .state
                        .work_stats
                        .record_metadata_edge_miss_latest(MetadataEdgeMissLatest {
                            canonical: &canonical,
                            range: &edge.range,
                            info: &info,
                            latest_version: latest_version.as_ref(),
                            public_npm: reads_public_npm(
                                completion.client,
                                completion.route_table,
                                &canonical,
                            ),
                            policy: &completion.state.policy,
                            compare_policy_pick: completion.trace_metadata_fetches,
                        });
                }
                edges.sort_by(|a, b| {
                    (a.parent, a.local_name.as_str()).cmp(&(b.parent, b.local_name.as_str()))
                });
                for e in edges {
                    completion.state.task_queue.push_back(e);
                }
            }
            Ok(true)
        }
        Err(error)
            if matches!(error, ResolveError::PackageNotFound { .. })
                && activate_workspace_fallback(completion.shared_cache, &canonical).is_some() =>
        {
            if let Some(mut edges) = completion.parked.remove(&request) {
                edges.sort_by(|left, right| {
                    (left.parent, left.local_name.as_str())
                        .cmp(&(right.parent, right.local_name.as_str()))
                });
                for edge in edges {
                    completion.state.task_queue.push_back(edge);
                }
            }
            Ok(true)
        }
        Err(error) => {
            let refused = match (&request.exact_version, &error) {
                (
                    Some(version),
                    ResolveError::Registry {
                        failure: failure @ crate::RegistryFetchFailure::FirewallBlocked(_),
                        ..
                    },
                ) => Some((version.as_str(), failure)),
                _ => None,
            };
            if let Some((version, failure)) = refused
                && let Ok(parsed) = NpmVersion::parse(version)
            {
                crate::provider::record_refused_exact_version_in_cache(
                    completion.shared_cache,
                    &canonical,
                    parsed.clone(),
                    failure.clone(),
                );
                if let (Some(shared_fact_cache), CanonicalKey::Npm { name }) =
                    (completion.shared_fact_cache, &canonical)
                    && matches!(
                        completion.route_table.route_for_package(name),
                        UpstreamRoute::NpmDirect
                    )
                {
                    crate::provider::record_refused_exact_version_in_cache(
                        shared_fact_cache,
                        &canonical,
                        parsed,
                        failure.clone(),
                    );
                }
            }
            if let Some(edges) = completion.parked.remove(&request) {
                // A firewall refusal of one exact version answers only the
                // edges that pin it; a range that waited on the same request
                // fetches the packument instead.
                let refused_version = refused.map(|(version, _)| version);
                let mut waiting_ranges = Vec::new();
                for edge in edges {
                    if let Some(version) = refused_version
                        && edge
                            .range
                            .exact_version()
                            .is_none_or(|pinned| pinned.to_string() != version)
                    {
                        waiting_ranges.push(edge);
                        continue;
                    }
                    propagate_fetch_error(&edge, &error, completion.state)?;
                    completion
                        .pending_root_constraints
                        .complete_root_edge(&edge, &mut completion.state.task_queue);
                }
                waiting_ranges.sort_by(|left, right| {
                    (left.parent, left.local_name.as_str())
                        .cmp(&(right.parent, right.local_name.as_str()))
                });
                completion.state.task_queue.extend(waiting_ranges);
            }
            Ok(false)
        }
    }
}

/// Raw-metadata fetch, factored out so the fused resolver can cache the
/// parsed [`CachedPackageInfo`] form and derive the slim speculation hint.
///
/// Both NPM routes go through the abbreviated packument endpoint
/// (`application/vnd.npm.install-v1+json`), so wire-byte savings already
/// apply.
async fn fetch_metadata_raw(
    client: &RegistryClient,
    route_table: &RouteTable,
    canonical: &CanonicalKey,
) -> Result<lpm_registry::PackageMetadata, ResolveError> {
    match canonical {
        CanonicalKey::Root => Err(ResolveError::Internal(
            "fetch_metadata_raw called for root".to_string(),
        )),
        CanonicalKey::Lpm { owner, name } => {
            let pkg_name = lpm_common::PackageName::parse(&format!("@lpm.dev/{owner}.{name}"))
                .map_err(|e| ResolveError::Internal(e.to_string()))?;
            client
                .get_package_metadata(&pkg_name)
                .await
                .map_err(|error| metadata_fetch_error(canonical, error))
        }
        CanonicalKey::Npm { name } => {
            let route = route_table.route_for_package(name);
            match route {
                UpstreamRoute::LpmWorker => client.get_npm_package_metadata(name).await,
                UpstreamRoute::NpmDirect => client.get_npm_metadata_direct(name).await,
                UpstreamRoute::Custom { target, auth } => {
                    // `.npmrc`-declared custom registry. Auth (if any)
                    // is origin-scoped and re-verified inside
                    // `get_npm_metadata_from` before the Authorization
                    // header is attached.
                    client
                        .get_npm_metadata_from(&target.base_url, name, auth.as_deref())
                        .await
                }
            }
            .map_err(|error| metadata_fetch_error(canonical, error))
        }
    }
}

fn metadata_fetch_error(canonical: &CanonicalKey, error: lpm_common::LpmError) -> ResolveError {
    if error.is_not_found() {
        return ResolveError::PackageNotFound {
            package: canonical.to_string(),
            detail: match error {
                lpm_common::LpmError::NotFound(detail) => detail,
                other => other.to_string(),
            },
        };
    }
    registry_fetch_error(canonical, error)
}

/// A fetch for a package whose metadata the resolver already holds: a
/// registry refusal, such as an LPM Firewall block, keeps its kind.
pub(super) fn registry_fetch_error(
    canonical: &CanonicalKey,
    error: lpm_common::LpmError,
) -> ResolveError {
    registry_fetch_error_for(canonical, "*", error)
}

/// [`registry_fetch_error`] for a fetch of one `version`.
fn registry_fetch_error_for(
    canonical: &CanonicalKey,
    version: &str,
    error: lpm_common::LpmError,
) -> ResolveError {
    if let Some(failure) = crate::RegistryFetchFailure::from_lpm_error(&error) {
        return ResolveError::Registry {
            package: canonical.to_string(),
            edge: None,
            failure,
        };
    }
    ResolveError::DependencyFetch {
        package: canonical.to_string(),
        version: version.to_string(),
        detail: error.to_string(),
    }
}

struct RawMetadataWithTimings {
    metadata: lpm_registry::PackageMetadata,
    route: &'static str,
    registry_timings: Option<lpm_registry::PackageMetadataFetchTimings>,
}

async fn fetch_metadata_raw_with_timings(
    client: &RegistryClient,
    route_table: &RouteTable,
    canonical: &CanonicalKey,
) -> Result<RawMetadataWithTimings, ResolveError> {
    match canonical {
        CanonicalKey::Root => Err(ResolveError::Internal(
            "fetch_metadata_raw called for root".to_string(),
        )),
        CanonicalKey::Lpm { owner, name } => {
            let pkg_name = lpm_common::PackageName::parse(&format!("@lpm.dev/{owner}.{name}"))
                .map_err(|e| ResolveError::Internal(e.to_string()))?;
            client
                .get_package_metadata(&pkg_name)
                .await
                .map(|metadata| RawMetadataWithTimings {
                    metadata,
                    route: "lpm",
                    registry_timings: None,
                })
                .map_err(|error| metadata_fetch_error(canonical, error))
        }
        CanonicalKey::Npm { name } => {
            let route = route_table.route_for_package(name);
            match route {
                UpstreamRoute::NpmDirect => client
                    .get_npm_metadata_direct_with_timings(name)
                    .await
                    .map(|timed| RawMetadataWithTimings {
                        metadata: timed.metadata,
                        route: "npm_direct",
                        registry_timings: Some(timed.timings),
                    }),
                UpstreamRoute::LpmWorker => {
                    client.get_npm_package_metadata(name).await.map(|metadata| {
                        RawMetadataWithTimings {
                            metadata,
                            route: "lpm_worker",
                            registry_timings: None,
                        }
                    })
                }
                UpstreamRoute::Custom { target, auth } => client
                    .get_npm_metadata_from(&target.base_url, name, auth.as_deref())
                    .await
                    .map(|metadata| RawMetadataWithTimings {
                        metadata,
                        route: "custom",
                        registry_timings: None,
                    }),
            }
            .map_err(|error| metadata_fetch_error(canonical, error))
        }
    }
}

async fn fetch_full_metadata_raw_arc(
    client: &RegistryClient,
    route_table: &RouteTable,
    canonical: &CanonicalKey,
    revalidate: bool,
) -> Result<Arc<lpm_registry::PackageMetadata>, ResolveError> {
    match canonical {
        CanonicalKey::Root => Err(ResolveError::Internal(
            "fetch_full_metadata_raw called for root".to_string(),
        )),
        CanonicalKey::Lpm { owner, name } => {
            let pkg_name = lpm_common::PackageName::parse(&format!("@lpm.dev/{owner}.{name}"))
                .map_err(|e| ResolveError::Internal(e.to_string()))?;
            if revalidate {
                client
                    .revalidate_package_metadata_with_timings(&pkg_name)
                    .await
                    .map(|result| Arc::new(result.metadata))
                    .map_err(|error| metadata_fetch_error(canonical, error))
            } else {
                client
                    .get_package_metadata(&pkg_name)
                    .await
                    .map(Arc::new)
                    .map_err(|error| metadata_fetch_error(canonical, error))
            }
        }
        CanonicalKey::Npm { name } => {
            let route = route_table.route_for_package(name);
            if revalidate {
                client
                    .revalidate_npm_metadata_routed_full_for_resolver(name, route)
                    .await
                    .map_err(|error| metadata_fetch_error(canonical, error))
            } else {
                client
                    .get_npm_metadata_routed_full_for_resolver(name, route)
                    .await
                    .map_err(|error| metadata_fetch_error(canonical, error))
            }
        }
    }
}

/// Apply optional/peer/required behavior to an edge whose manifest fetch
/// failed. Required fetch failures keep the failed dependency edge attached
/// so CLI diagnostics can name the requester.
///
/// - Optional → skip silently. The platform_skipped counter is
///   irrelevant here (we never reached platform filtering — the
///   manifest itself never landed), so it stays unchanged.
/// - Peer → skip with debug log; the post-resolve `check_unmet_peers`
///   pass surfaces unmet peers separately.
/// - Required → propagate as a structured resolver failure with the
///   underlying fetch detail.
pub(super) fn propagate_fetch_error(
    edge: &Edge,
    err: &ResolveError,
    state: &mut ResolveState,
) -> Result<(), ResolveError> {
    if matches!(err, ResolveError::PackageNotFound { .. }) && state.overrides.has_removals() {
        let canonical = edge.canonical.as_canonical_cow();
        if edge.parent != 0 {
            let parent = state.nodes[edge.parent as usize]
                .canonical
                .as_canonical_cow();
            let parent_version = &state.nodes[edge.parent as usize].version;
            if let Some(entry) = state.overrides.find_match_with_parent_version(
                &canonical,
                None,
                Some(&parent),
                Some(parent_version),
            ) && entry.target.is_remove()
            {
                let hit = OverrideHit::removed(entry, canonical.into_owned(), None, Some(&parent))
                    .with_parent_version(Some(parent_version));
                state.overrides.record_hit(hit);
                return Ok(());
            }
        } else if let Some(parents) = state.promoted_source_parents.get(&edge.local_name)
            && let Some((entry, hit_parent)) =
                super::edge::match_promoted_override(&state.overrides, &canonical, None, parents)
            && entry.target.is_remove()
        {
            if parents.is_empty() {
                let hit = OverrideHit::removed(entry, canonical.into_owned(), None, hit_parent);
                state.overrides.record_hit(hit);
            } else {
                for (p_name, p_ver) in parents {
                    if let Some(p_entry) = state.overrides.find_match_with_parent_version(
                        &canonical,
                        None,
                        Some(p_name.as_str()),
                        p_ver.as_ref(),
                    ) && p_entry.target.is_remove()
                    {
                        let hit = OverrideHit::removed(
                            p_entry,
                            canonical.as_ref().to_owned(),
                            None,
                            Some(p_name.as_str()),
                        )
                        .with_parent_version(p_ver.as_ref());
                        state.overrides.record_hit(hit);
                    }
                }
            }
            return Ok(());
        } else if state.undeclared_root_names.contains(&edge.local_name)
            && let Some(entry) = state
                .overrides
                .find_match_with_parent_version(&canonical, None, None, None)
            && entry.target.is_remove()
        {
            let hit = OverrideHit::removed(entry, canonical.into_owned(), None, None)
                .with_root_slot((edge.parent == 0).then_some(edge.local_name.as_str()));
            state.overrides.record_hit(hit);
            return Ok(());
        }
    }
    if super::edge::edge_is_optional_in_context(edge, state) {
        tracing::debug!(
            "optional dep {} fetch failed; skipping: {err}",
            edge.canonical,
        );
        if !edge.behavior.optional && !edge.behavior.peer {
            let error = fetch_failure_error(edge, err, state);
            state.defer_optional_failure(edge.parent, edge.local_name.clone(), error);
        }
        return Ok(());
    }
    if edge.behavior.peer {
        tracing::debug!(
            "peer dep {} fetch failed; not eagerly installed: {err}",
            edge.canonical,
        );
        return Ok(());
    }
    Err(fetch_failure_error(edge, err, state))
}

/// The failure a required `edge` raises when its fetch failed with `err`.
fn fetch_failure_error(edge: &Edge, err: &ResolveError, state: &ResolveState) -> ResolveError {
    // A registry's refusal isn't about the dependency's range: it keeps its
    // kind, so the user is told to sign in, wait, or what the registry said,
    // and names the edge that needed the fetch. A network failure keeps
    // `network`, which a CI job retries on.
    if let ResolveError::Registry {
        package, failure, ..
    } = err
    {
        let context = state.edge_resolution_context(
            edge,
            ResolutionFailureKind::FetchFailed,
            String::new(),
            None,
            None,
        );
        return ResolveError::dependency_metadata_failure(
            package.clone(),
            crate::resolve::dependency_edge_name(
                &context.package,
                &context.requested,
                context.required_by.as_deref(),
            ),
            failure.clone(),
        );
    }
    let detail = match err {
        ResolveError::DependencyFetch { detail, .. }
        | ResolveError::PackageNotFound { detail, .. } => detail.clone(),
        ResolveError::Resolution(context) => context.reason.clone(),
        other => other.to_string(),
    };
    ResolveError::Resolution(Box::new(state.edge_resolution_context(
        edge,
        ResolutionFailureKind::FetchFailed,
        detail,
        None,
        None,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_document_the_release_age_window_kept_is_never_shared_with_other_importers() {
        let shared_fact_cache: SharedCache = Arc::new(dashmap::DashMap::new());
        let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
        let mut kept = CachedPackageInfo::empty();
        kept.expired_within_release_age_window = true;

        publish_direct_base_fact(
            Some(&shared_fact_cache),
            &route_table,
            &CanonicalKey::npm("kept"),
            Some(Arc::new(kept)),
        );
        publish_direct_base_fact(
            Some(&shared_fact_cache),
            &route_table,
            &CanonicalKey::npm("current"),
            Some(Arc::new(CachedPackageInfo::empty())),
        );

        assert!(!shared_fact_cache.contains_key(&CanonicalKey::npm("kept")));
        assert!(shared_fact_cache.contains_key(&CanonicalKey::npm("current")));
    }

    fn firewall_block() -> lpm_common::LpmError {
        lpm_common::LpmError::NpmFirewallBlocked(Box::new(
            lpm_common::NpmFirewallBlockedErrorContext::registry(
                lpm_common::NpmFirewallBlockedPackage {
                    name: "foldrun".to_string(),
                    version: Some("32.8.2".to_string()),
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
        ))
    }

    #[test]
    fn a_firewall_block_on_a_metadata_fetch_keeps_its_typed_error() {
        let canonical = CanonicalKey::from_dep_name("foldrun");

        let ResolveError::Registry {
            package, failure, ..
        } = metadata_fetch_error(&canonical, firewall_block())
        else {
            panic!("a firewall block must stay a registry refusal");
        };

        assert!(matches!(
            failure.into_lpm_error(&package, None),
            lpm_common::LpmError::NpmFirewallBlocked(blocked)
                if blocked.packages[0].coordinate() == "foldrun@32.8.2"
        ));
    }

    #[test]
    fn a_firewall_block_on_a_version_fetch_keeps_its_typed_error() {
        let canonical = CanonicalKey::from_dep_name("foldrun");

        assert!(matches!(
            registry_fetch_error_for(&canonical, "32.8.2", firewall_block()),
            ResolveError::Registry {
                failure: crate::RegistryFetchFailure::FirewallBlocked(_),
                ..
            }
        ));
        assert!(matches!(
            registry_fetch_error_for(
                &canonical,
                "32.8.2",
                lpm_common::LpmError::Registry("packument has no versions".into())
            ),
            ResolveError::DependencyFetch { version, .. } if version == "32.8.2"
        ));
    }

    #[test]
    fn a_required_transitive_fetch_failure_names_its_edge_under_its_own_code() {
        let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
        for (canonical, version) in [
            (CanonicalKey::Root, "0.0.0"),
            (CanonicalKey::npm("ui-kit"), "2.1.0"),
        ] {
            state.nodes.push(super::super::state::ResolvedNodeBuilder {
                canonical,
                version: NpmVersion::parse(version).unwrap(),
                optional: false,
                self_platform_compatible: true,
                host_materializable: true,
                deferred_selected_event: None,
                children: Vec::new(),
            });
        }
        let edge = Edge {
            parent: 1,
            local_name: "react-dom".to_string(),
            canonical: CanonicalKey::npm("react-dom"),
            range: NpmRange::parse("^18").unwrap(),
            behavior: super::super::types::DepBehavior {
                peer: false,
                optional: false,
                from_local_override: false,
            },
        };
        let unauthorized =
            lpm_common::LpmError::RegistryHttp(Box::new(lpm_common::RegistryHttpError {
                status: 401,
                registry: "https://registry.npmjs.org".into(),
                registry_kind: lpm_common::RegistryKind::Npm,
                code: None,
                message: "registry.npmjs.org answered HTTP 401 Unauthorized without saying why."
                    .into(),
                message_from_registry: false,
                body_kind: lpm_common::RegistryBodyKind::Empty,
                request_id: None,
                retry_after_secs: None,
                notice: None,
                subject: None,
                note: None,
            }));
        for (cause, code, shown) in [
            (
                lpm_common::LpmError::Network("connection reset".into()),
                "network",
                "network error: react-dom@^18 (required by ui-kit@2.1.0): connection reset",
            ),
            (
                unauthorized,
                "auth_required",
                "react-dom: registry.npmjs.org answered HTTP 401 Unauthorized without saying \
                 why; needed for react-dom@^18 (required by ui-kit@2.1.0)",
            ),
        ] {
            let fetch_error = metadata_fetch_error(&CanonicalKey::npm("react-dom"), cause);

            let ResolveError::Registry {
                package,
                edge: needed_for,
                failure,
            } = propagate_fetch_error(&edge, &fetch_error, &mut state).unwrap_err()
            else {
                panic!("a fetch failure stays a registry fetch failure");
            };

            assert_eq!(package, "react-dom");
            let error = failure.into_lpm_error(&package, needed_for.as_deref());
            assert_eq!(error.error_code(), code, "{error}");
            assert_eq!(error.to_string(), shown);
        }
    }

    #[test]
    fn a_network_failure_on_a_metadata_fetch_stays_a_network_error_naming_the_package() {
        let canonical = CanonicalKey::from_dep_name("foldrun");

        let ResolveError::Registry {
            package,
            edge: None,
            failure,
        } = metadata_fetch_error(
            &canonical,
            lpm_common::LpmError::Network("connection reset".into()),
        )
        else {
            panic!("a network failure must not become a dependency fetch failure");
        };

        let error = failure.into_lpm_error(&package, None);
        assert_eq!(error.error_code(), "network", "{error}");
        assert!(error.to_string().contains("foldrun"), "{error}");
        assert!(error.to_string().contains("connection reset"), "{error}");
    }
}
