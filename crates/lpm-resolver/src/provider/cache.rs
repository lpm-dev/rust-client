use super::prelude::*;
use super::types::{CachedAvailableVersions, CachedRange, PubGrubSolution};

pub fn insert_or_merge_cached_package_info(
    shared_cache: &SharedCache,
    canonical: CanonicalKey,
    incoming: Arc<CachedPackageInfo>,
) -> Arc<CachedPackageInfo> {
    match shared_cache.entry(canonical) {
        dashmap::mapref::entry::Entry::Vacant(entry) => {
            entry.insert(Arc::clone(&incoming));
            incoming
        }
        dashmap::mapref::entry::Entry::Occupied(mut entry) => {
            let existing = Arc::clone(entry.get());
            if Arc::ptr_eq(&existing, &incoming) {
                return existing;
            }

            let merged_recovered = merge_recovered_manifests(
                existing.recovered_exact_manifests.as_ref(),
                incoming.recovered_exact_manifests.as_ref(),
            );
            if incoming.workspace_versions.is_empty()
                && !existing.workspace_versions.is_empty()
                && !existing.preserve_workspace_versions
                && existing.local_override_manifests.is_none()
                && incoming.local_override_manifests.is_none()
            {
                let stored = if existing.has_refused_exact_versions() || merged_recovered.is_some()
                {
                    let mut merged = (*incoming).clone();
                    merged.merge_refused_exact_versions_from(&existing);
                    Arc::new(preserve_recovered_exact_manifests(
                        merged,
                        merged_recovered.as_ref(),
                    ))
                } else {
                    Arc::clone(&incoming)
                };
                entry.insert(Arc::clone(&stored));
                return stored;
            }

            if incoming.versions_complete
                && !existing.versions_complete
                && existing.workspace_versions.is_empty()
                && existing.local_override_manifests.is_none()
                && incoming.local_override_manifests.is_none()
            {
                let stored = if existing.has_refused_exact_versions() || merged_recovered.is_some()
                {
                    let mut merged = (*incoming).clone();
                    merged.merge_refused_exact_versions_from(&existing);
                    Arc::new(preserve_recovered_exact_manifests(
                        merged,
                        merged_recovered.as_ref(),
                    ))
                } else {
                    Arc::clone(&incoming)
                };
                entry.insert(Arc::clone(&stored));
                return stored;
            }

            let merged = Arc::new(merge_cached_package_info(&existing, &incoming));
            entry.insert(Arc::clone(&merged));
            merged
        }
    }
}

pub(crate) fn record_refused_exact_version_in_cache(
    shared_cache: &SharedCache,
    canonical: &CanonicalKey,
    version: NpmVersion,
    failure: crate::RegistryFetchFailure,
) {
    let mut stub = CachedPackageInfo::empty();
    stub.versions_complete = false;
    stub.record_refused_exact_version(version, failure);
    insert_or_merge_cached_package_info(shared_cache, canonical.clone(), Arc::new(stub));
}

pub(crate) fn replace_preserving_local_overrides(
    shared_cache: &SharedCache,
    canonical: CanonicalKey,
    incoming: Arc<CachedPackageInfo>,
) -> Arc<CachedPackageInfo> {
    match shared_cache.entry(canonical) {
        dashmap::mapref::entry::Entry::Vacant(entry) => {
            entry.insert(Arc::clone(&incoming));
            incoming
        }
        dashmap::mapref::entry::Entry::Occupied(mut entry) => {
            let existing = entry.get();
            let needs_refused = existing.has_refused_exact_versions();
            let merged_recovered = merge_recovered_manifests(
                existing.recovered_exact_manifests.as_ref(),
                incoming.recovered_exact_manifests.as_ref(),
            );
            let preserved = match (
                existing.local_override_manifests.as_ref(),
                incoming.local_override_manifests.as_ref(),
            ) {
                (Some(ex), None) => {
                    let mut cloned = (*incoming).clone();
                    cloned.local_override_manifests = Some(Arc::clone(ex));
                    if needs_refused {
                        cloned.merge_refused_exact_versions_from(existing);
                    }
                    Arc::new(preserve_recovered_exact_manifests(
                        cloned,
                        merged_recovered.as_ref(),
                    ))
                }
                (Some(ex), Some(inc)) if !Arc::ptr_eq(ex, inc) => {
                    let mut cloned = (*incoming).clone();
                    cloned.local_override_manifests =
                        Some(Arc::new(merge_cached_package_info(ex, inc)));
                    if needs_refused {
                        cloned.merge_refused_exact_versions_from(existing);
                    }
                    Arc::new(preserve_recovered_exact_manifests(
                        cloned,
                        merged_recovered.as_ref(),
                    ))
                }
                _ if needs_refused || merged_recovered.is_some() => {
                    let mut cloned = (*incoming).clone();
                    if needs_refused {
                        cloned.merge_refused_exact_versions_from(existing);
                    }
                    Arc::new(preserve_recovered_exact_manifests(
                        cloned,
                        merged_recovered.as_ref(),
                    ))
                }
                _ => incoming,
            };
            entry.insert(Arc::clone(&preserved));
            preserved
        }
    }
}

pub(crate) fn activate_workspace_fallback(
    shared_cache: &SharedCache,
    canonical: &CanonicalKey,
) -> Option<Arc<CachedPackageInfo>> {
    let existing = shared_cache
        .get(canonical)
        .map(|entry| Arc::clone(entry.value()))?;
    if existing.workspace_versions.is_empty() && existing.local_override_manifests.is_none() {
        return None;
    }

    let mut fallback = (*existing).clone();
    fallback.versions_complete = true;
    if fallback.versions.is_empty() {
        fallback.trust_metadata_complete = true;
        fallback.release_metadata_complete = true;
        fallback.platform_metadata_complete = true;
    }
    let fallback = Arc::new(fallback);
    shared_cache.insert(canonical.clone(), fallback.clone());
    Some(fallback)
}

/// A current, complete version list taking what a list the release-age
/// window kept knows about the versions they share. The kept list's tags,
/// `latest` and `modified` are older and never replace the current ones, and
/// a version only the kept list has was unpublished since.
fn current_list_with_kept_overlays(
    current: &CachedPackageInfo,
    kept: &CachedPackageInfo,
) -> CachedPackageInfo {
    let mut merged = current.clone();
    let kept_adds_versions = kept.versions.iter().any(|version| {
        current
            .versions
            .binary_search_by(|candidate| version.cmp(candidate))
            .is_err()
    });
    if !kept_adds_versions {
        let diff = current.analyze_subset_merge(kept);
        if !diff.core_changed
            && (diff.release_changed || diff.platform_changed || diff.trust_changed)
        {
            merged.merge_overlays_from(kept, diff);
        }
    }
    merged.has_any_version_release_time =
        merged.has_any_version_release_time() || kept.has_any_version_release_time();
    merged.merge_refused_exact_versions_from(kept);
    merged
}

/// A merge can still lack recently published versions unless one side is a
/// complete version list the registry vouches for now.
fn merged_expired_within_release_age_window(
    existing: &CachedPackageInfo,
    incoming: &CachedPackageInfo,
) -> bool {
    let current_and_complete = |info: &CachedPackageInfo| {
        !info.expired_within_release_age_window && info.versions_complete
    };
    (existing.expired_within_release_age_window || incoming.expired_within_release_age_window)
        && !current_and_complete(existing)
        && !current_and_complete(incoming)
}

fn merge_recovered_manifests(
    existing: Option<&Arc<CachedPackageInfo>>,
    incoming: Option<&Arc<CachedPackageInfo>>,
) -> Option<Arc<CachedPackageInfo>> {
    match (existing, incoming) {
        (Some(ex), Some(inc)) if Arc::ptr_eq(ex, inc) => Some(Arc::clone(ex)),
        (Some(ex), Some(inc)) => Some(Arc::new(merge_cached_package_info(ex, inc))),
        (Some(ex), None) => Some(Arc::clone(ex)),
        (None, Some(inc)) => Some(Arc::clone(inc)),
        (None, None) => None,
    }
}

fn preserve_recovered_exact_manifests(
    mut target: CachedPackageInfo,
    recovered: Option<&Arc<CachedPackageInfo>>,
) -> CachedPackageInfo {
    let Some(recovered) = recovered else {
        return target;
    };
    let any_missing = recovered
        .versions
        .iter()
        .any(|version| !target.contains_version(version));
    if any_missing {
        let was_complete = target.versions_complete;
        let mut merged = merge_cached_package_info(&target, recovered);
        merged.versions_complete = was_complete;
        merged.recovered_exact_manifests = Some(Arc::clone(recovered));
        merged
    } else {
        target.recovered_exact_manifests = Some(Arc::clone(recovered));
        target
    }
}

pub(crate) fn merge_cached_package_info(
    existing: &CachedPackageInfo,
    incoming: &CachedPackageInfo,
) -> CachedPackageInfo {
    let merged_local_overrides = match (
        existing.local_override_manifests.as_ref(),
        incoming.local_override_manifests.as_ref(),
    ) {
        (Some(ex), Some(inc)) => Some(Arc::new(merge_cached_package_info(ex, inc))),
        (Some(ex), None) => Some(Arc::clone(ex)),
        (None, Some(inc)) => Some(Arc::clone(inc)),
        (None, None) => None,
    };
    let merged_recovered = merge_recovered_manifests(
        existing.recovered_exact_manifests.as_ref(),
        incoming.recovered_exact_manifests.as_ref(),
    );
    if incoming.expired_within_release_age_window
        && !existing.expired_within_release_age_window
        && existing.versions_complete
    {
        let mut merged = current_list_with_kept_overlays(existing, incoming);
        merged.local_override_manifests = merged_local_overrides;
        return preserve_recovered_exact_manifests(merged, merged_recovered.as_ref());
    }
    if existing.expired_within_release_age_window
        && !incoming.expired_within_release_age_window
        && incoming.versions_complete
        && existing.workspace_versions.is_empty()
    {
        let mut merged = current_list_with_kept_overlays(incoming, existing);
        merged.local_override_manifests = merged_local_overrides;
        return preserve_recovered_exact_manifests(merged, merged_recovered.as_ref());
    }
    let latest_version_hint = if incoming.latest_version.is_some() {
        incoming.latest_version_hint.clone()
    } else {
        existing.latest_version_hint.clone()
    };
    let mut covered_ranges = existing.covered_ranges.clone();
    covered_ranges.extend(incoming.covered_ranges.iter().cloned());
    let mut workspace_versions = existing.workspace_versions.clone();
    workspace_versions.extend(incoming.workspace_versions.iter().cloned());
    let mut platform_hydrated_versions = existing.platform_hydrated_versions.clone();
    platform_hydrated_versions.extend(incoming.platform_hydrated_versions.iter().cloned());

    let incoming_adds_versions = incoming.versions.iter().any(|version| {
        existing
            .versions
            .binary_search_by(|candidate| version.cmp(candidate))
            .is_err()
    });
    let existing_adds_versions = existing.versions.iter().any(|version| {
        incoming
            .versions
            .binary_search_by(|candidate| version.cmp(candidate))
            .is_err()
    });
    let versions_complete =
        incoming.versions_complete || (existing.versions_complete && !incoming_adds_versions);
    let trust_metadata_complete = (existing.trust_metadata_complete
        && (incoming.trust_metadata_complete || !incoming_adds_versions))
        || (incoming.trust_metadata_complete && !existing_adds_versions);
    let platform_metadata_complete = (existing.platform_metadata_complete
        && (incoming.platform_metadata_complete || !incoming_adds_versions))
        || (incoming.platform_metadata_complete && !existing_adds_versions);
    let release_metadata_complete = (existing.release_metadata_complete
        && (incoming.release_metadata_complete || !incoming_adds_versions))
        || (incoming.release_metadata_complete && !existing_adds_versions);

    if !incoming_adds_versions {
        let diff = existing.analyze_subset_merge(incoming);
        if !diff.core_changed {
            let mut merged = existing.clone();
            if let Some(value) = incoming.modified.as_ref()
                && existing.modified.as_ref() != Some(value)
            {
                merged.modified = Some(value.clone());
                merged.modified_unix = incoming.modified_unix;
            }
            if let Some(value) = incoming.latest_version.as_ref()
                && existing.latest_version.as_ref() != Some(value)
            {
                merged.latest_version = Some(value.clone());
            }
            if !incoming
                .dist_tags()
                .iter()
                .all(|(tag, version)| existing.dist_tags().get(tag) == Some(version))
            {
                let mut dist_tags = existing.dist_tags().clone();
                dist_tags.extend(
                    incoming
                        .dist_tags()
                        .iter()
                        .map(|(tag, version)| (tag.clone(), version.clone())),
                );
                merged.set_dist_tags(dist_tags);
            }
            if diff.release_changed || diff.platform_changed || diff.trust_changed {
                merged.merge_overlays_from(incoming, diff);
            }
            merged.covered_ranges = covered_ranges;
            merged.workspace_versions = workspace_versions;
            merged.preserve_workspace_versions =
                existing.preserve_workspace_versions || incoming.preserve_workspace_versions;
            merged.has_stable_version = existing.has_stable_version || incoming.has_stable_version;
            merged.versions_complete = versions_complete;
            merged.trust_metadata_complete = trust_metadata_complete;
            merged.platform_metadata_complete = platform_metadata_complete;
            merged.platform_hydrated_versions = platform_hydrated_versions;
            merged.release_metadata_complete =
                release_metadata_complete || merged.has_complete_release_records();
            merged.has_any_version_release_time = existing.has_any_version_release_time()
                || incoming.has_any_version_release_time()
                || merged.has_any_version_release_time();
            merged.release_times_predate_packument =
                merged_release_times_predate_packument(existing, incoming);
            merged.latest_version_hint = latest_version_hint;
            merged.preferred_latest = merged_preferred_latest(existing, incoming, &merged);
            merged.expired_within_release_age_window =
                merged_expired_within_release_age_window(existing, incoming);
            merged.merge_refused_exact_versions_from(incoming);
            merged.local_override_manifests = merged_local_overrides;
            merged.recovered_exact_manifests = merged_recovered;
            return merged;
        }
    }

    let modified = incoming
        .modified
        .clone()
        .or_else(|| existing.modified.clone());
    let latest_version = incoming
        .latest_version
        .clone()
        .or_else(|| existing.latest_version.clone());
    let mut dist_tags = existing.dist_tags().clone();
    dist_tags.extend(
        incoming
            .dist_tags()
            .iter()
            .map(|(tag, version)| (tag.clone(), version.clone())),
    );
    let max_versions = existing.versions.len() + incoming.versions.len();
    let mut builder = CachedPackageInfo::builder(
        modified,
        trust_metadata_complete,
        versions_complete,
        covered_ranges,
        workspace_versions,
        platform_metadata_complete,
        latest_version,
        max_versions,
    );
    builder.set_dist_tags(dist_tags);
    let mut ex_idx = 0usize;
    let mut inc_idx = 0usize;
    let ex_len = existing.versions.len();
    let inc_len = incoming.versions.len();
    while ex_idx < ex_len || inc_idx < inc_len {
        match (
            existing.versions.get(ex_idx),
            incoming.versions.get(inc_idx),
        ) {
            (Some(ex_v), Some(inc_v)) => match ex_v.cmp(inc_v) {
                std::cmp::Ordering::Greater => {
                    builder.push_merged_from_cache(Some((existing, ex_idx)), None, false);
                    ex_idx += 1;
                }
                std::cmp::Ordering::Less => {
                    builder.push_merged_from_cache(None, Some((incoming, inc_idx)), false);
                    inc_idx += 1;
                }
                std::cmp::Ordering::Equal => {
                    let preserve_existing = existing.workspace_versions.contains(ex_v);
                    builder.push_merged_from_cache(
                        Some((existing, ex_idx)),
                        Some((incoming, inc_idx)),
                        preserve_existing,
                    );
                    ex_idx += 1;
                    inc_idx += 1;
                }
            },
            (Some(_), None) => {
                builder.push_merged_from_cache(Some((existing, ex_idx)), None, false);
                ex_idx += 1;
            }
            (None, Some(_)) => {
                builder.push_merged_from_cache(None, Some((incoming, inc_idx)), false);
                inc_idx += 1;
            }
            (None, None) => break,
        }
    }
    let mut merged = builder.finish();
    merged.preserve_workspace_versions =
        existing.preserve_workspace_versions || incoming.preserve_workspace_versions;
    merged.platform_hydrated_versions = platform_hydrated_versions;
    merged.release_metadata_complete |= release_metadata_complete;
    merged.has_any_version_release_time = existing.has_any_version_release_time()
        || incoming.has_any_version_release_time()
        || merged.has_any_version_release_time();
    merged.release_times_predate_packument =
        merged_release_times_predate_packument(existing, incoming);
    merged.latest_version_hint = latest_version_hint;
    merged.preferred_latest = merged_preferred_latest(existing, incoming, &merged);
    merged.expired_within_release_age_window =
        merged_expired_within_release_age_window(existing, incoming);
    merged.merge_refused_exact_versions_from(existing);
    merged.merge_refused_exact_versions_from(incoming);
    merged.local_override_manifests = merged_local_overrides;
    merged.recovered_exact_manifests = merged_recovered;
    merged
}

/// Whether undated versions of a merged entry were published after its
/// release-time map. The newer release data decides: complete release
/// metadata arriving without the mark clears an older one.
fn merged_release_times_predate_packument(
    existing: &CachedPackageInfo,
    incoming: &CachedPackageInfo,
) -> bool {
    incoming.release_times_predate_packument
        || (existing.release_times_predate_packument && !incoming.release_metadata_complete)
}

fn merged_preferred_latest(
    existing: &CachedPackageInfo,
    incoming: &CachedPackageInfo,
    merged: &CachedPackageInfo,
) -> Option<NpmVersion> {
    if !merged.workspace_versions.is_empty() || merged.versions_complete {
        return None;
    }
    incoming
        .preferred_latest
        .as_ref()
        .or(existing.preferred_latest.as_ref())
        .filter(|latest| Some(*latest) == merged.latest_version.as_ref())
        .cloned()
}

impl StreamingBfsMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cache_waits(&self) -> u64 {
        self.cache_waits.load(Ordering::Relaxed)
    }

    pub fn cache_wait_timeouts(&self) -> u64 {
        self.cache_wait_timeouts.load(Ordering::Relaxed)
    }

    pub fn escape_hatch_fetches(&self) -> u64 {
        self.escape_hatch_fetches.load(Ordering::Relaxed)
    }

    pub fn cache_wait_walker_done_shortcuts(&self) -> u64 {
        self.cache_wait_walker_done_shortcuts
            .load(Ordering::Relaxed)
    }

    pub(super) fn incr_cache_wait(&self) {
        self.cache_waits.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn incr_cache_wait_timeout(&self) {
        self.cache_wait_timeouts.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn incr_escape_hatch_fetch(&self) {
        self.escape_hatch_fetches.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn incr_cache_wait_walker_done_shortcut(&self) {
        self.cache_wait_walker_done_shortcuts
            .fetch_add(1, Ordering::Relaxed);
    }
}

impl LpmDependencyProvider {
    /// Ensure package metadata is cached. Fetches from registry on miss.
    ///
    /// 1. **Canonicalize first.** `ResolverPackage` carries a `context`
    ///    field in its `Hash + Eq` (split-retry identities); the cache is
    ///    keyed by [`CanonicalKey`] which strips that context. Every cache
    ///    interaction MUST go through canonicalization or split retries
    ///    silently miss walker-inserted entries and fall through to
    ///    escape-hatch fetches — a silent perf cliff rather than a
    ///    correctness bug. Do not change the order of operations here.
    ///
    /// 2. **Fast path:** cache hit → return immediately.
    ///
    /// 3. **Wait-loop** (only when `fetch_wait_timeout > 0`): pin the
    ///    key's per-canonical [`Notify`] subscription with
    ///    `Notified::enable()` so any subsequent `notify_waiters()` is
    ///    captured even before the first poll, then re-check the cache
    ///    *and* the [`WalkerDone`] flag under that subscription. If the
    ///    walker has finished without inserting this key (newest-only
    ///    expansion gap, broadcast notify fired before we got here, etc.)
    ///    we increment `cache_wait_walker_done_shortcuts` and break to
    ///    step 4 in microseconds. Otherwise `block_on(timeout(notified))`;
    ///    each wake re-runs the loop's checks. On timeout, fall to step 4.
    ///
    /// 4. **Escape-hatch fetch:** direct fetch via
    ///    [`Self::direct_fetch_and_cache`], which honors the same
    ///    `route_for_package` policy the walker uses. LPM packages stay
    ///    on the Worker; npm packages go direct in
    ///    [`RouteMode::Direct`], proxy in [`RouteMode::Proxy`].
    ///
    /// Callers with no walker attached get `fetch_wait_timeout ==
    /// Duration::ZERO`, so step 3 falls immediately through to step 4 —
    /// behavior indistinguishable from today's fetch-on-miss path.
    pub(super) fn ensure_cached(&self, package: &ResolverPackage) -> Result<(), ProviderError> {
        if package.is_root() {
            return Ok(());
        }
        let key = CanonicalKey::from(package);
        // Fast path (step 2).
        if self.cache.contains_key(&key) {
            return self.ensure_policy_metadata(package, &key);
        }

        let _span = tracing::debug_span!("ensure_cached", pkg = %package).entered();
        let _prof = crate::profile::ensure_cached::start();

        // Wait-loop (step 3). Only active when a walker is attached and
        // the caller has set a non-zero fetch_wait_timeout; otherwise
        // the loop's first iteration falls straight to step 4.
        if !self.fetch_wait_timeout.is_zero() {
            // Count every PubGrub callback that hit the wait-loop on a
            // cache miss — healthy cold-install has cache_waits ≈ total_packages
            // (every miss served by the walker's insert, no fetches).
            self.metrics.incr_cache_wait();
            let notify = self
                .notify_map
                .entry(key.clone())
                .or_insert_with(|| Arc::new(Notify::new()))
                .clone();
            let start = Instant::now();
            loop {
                // Pin + enable the Notified BEFORE re-checking cache and
                // walker_done. `enable()` commits the subscription
                // synchronously, so any `notify_waiters()` issued *after*
                // this point is guaranteed to wake this future even if
                // we never re-poll. That defense is what makes the
                // walker-done broadcast race-free: walker stores the
                // flag (Release) then iterates `notify_map` calling
                // `notify_waiters()` on every entry. Either we observe
                // the flag in the check below, or we observe the wake.
                let mut notified = Box::pin(notify.notified());
                notified.as_mut().enable();
                if self.cache.contains_key(&key) {
                    return self.ensure_policy_metadata(package, &key);
                }
                if self.walker_done.load(Ordering::Acquire) {
                    // Walker has terminated and confirmed this key was
                    // never inserted. No point burning the rest of the
                    // timeout — the wait-loop's optimistic "walker will
                    // get there" assumption no longer holds.
                    self.metrics.incr_cache_wait_walker_done_shortcut();
                    break; // escape to step 4
                }
                let remaining = self.fetch_wait_timeout.saturating_sub(start.elapsed());
                if remaining.is_zero() {
                    self.metrics.incr_cache_wait_timeout();
                    break; // escape to step 4
                }
                match self
                    .rt
                    .block_on(async { tokio::time::timeout(remaining, notified).await })
                {
                    Ok(_) => continue, // walker inserted our key OR shut down; recheck
                    Err(_) => {
                        self.metrics.incr_cache_wait_timeout();
                        break; // timed out; escape to step 4
                    }
                }
            }
        }

        // Escape-hatch fetch (step 4).
        self.direct_fetch_and_cache(package)
    }

    pub(super) fn ensure_cached_for_range(
        &self,
        package: &ResolverPackage,
        range: &NpmRange,
    ) -> Result<(), ProviderError> {
        if package.is_root() {
            return Ok(());
        }
        let key = CanonicalKey::from(package);
        let needs_registry_metadata = self
            .cache
            .get(&key)
            .is_some_and(|info| info.needs_metadata_for_range(range));
        if needs_registry_metadata {
            self.direct_fetch_and_cache(package)?;
        } else {
            self.ensure_cached(package)?;
        }
        let is_local_override_only = |info: &CachedPackageInfo| {
            info.local_override_manifests.is_some()
                && ((info.versions.is_empty() && info.versions_complete)
                    || self
                        .overrides
                        .unconditional_local_override(&package.canonical_name())
                        .is_some_and(|version| info.has_local_override_version(version)))
        };
        let missing = self.cache.get(&key).is_some_and(|info| {
            !is_local_override_only(&info)
                && info.workspace_versions.is_empty()
                && !info
                    .versions
                    .iter()
                    .any(|version| info.range_satisfies(range, version))
        });
        let missing_locked = self.cache.get(&key).and_then(|info| {
            if is_local_override_only(&info) {
                return None;
            }
            crate::greedy::missing_enforced_locked_version(&key, &info, range, &self.policy)
                .cloned()
        });
        if (missing || missing_locked.is_some())
            && self.refreshed_metadata.lock().insert(key.clone())
        {
            let metadata = self
                .rt
                .block_on(super::fetch::revalidate_metadata(
                    &self.client,
                    &self.route_table,
                    &key,
                ))
                .map_err(|error| classify_registry_error(&key.to_string(), error))?;
            replace_preserving_local_overrides(
                &self.cache,
                key.clone(),
                Arc::new(parse_owned_metadata_to_cache_info(metadata)),
            );
            self.available_versions_cache
                .lock()
                .retain(|package, _| CanonicalKey::from(package) != key);
            self.ensure_policy_metadata(package, &key)?;
        }
        let still_missing_locked = self.cache.get(&key).and_then(|info| {
            if is_local_override_only(&info) {
                return None;
            }
            crate::greedy::missing_enforced_locked_version(&key, &info, range, &self.policy)
                .cloned()
        });
        if let Some(locked_ver) = still_missing_locked {
            if let CanonicalKey::Npm { name } = &key
                && self
                    .exact_locked_fallback_tried
                    .lock()
                    .insert((key.clone(), locked_ver.clone()))
            {
                match self
                    .rt
                    .block_on(self.client.get_npm_version_metadata_routed(
                        name,
                        &locked_ver.to_string(),
                        self.route_table.route_for_package(name),
                    )) {
                    Ok(exact_meta) => {
                        let mut exact_info = parse_owned_metadata_to_cache_info(exact_meta);
                        exact_info.versions_complete = false;
                        let recovered_snapshot = Arc::new(exact_info.clone());
                        exact_info.recovered_exact_manifests = Some(recovered_snapshot);
                        let _ = super::insert_or_merge_cached_package_info(
                            &self.cache,
                            key.clone(),
                            Arc::new(exact_info),
                        );
                        self.available_versions_cache
                            .lock()
                            .retain(|package, _| CanonicalKey::from(package) != key);
                        self.ensure_policy_metadata(package, &key)?;
                    }
                    Err(error) if error.is_not_found() => {}
                    Err(error) => {
                        return Err(classify_registry_error(&key.to_string(), error));
                    }
                }
            }
            if let Some(final_missing) = self.cache.get(&key).and_then(|info| {
                if is_local_override_only(&info) {
                    return None;
                }
                crate::greedy::missing_enforced_locked_version(&key, &info, range, &self.policy)
                    .cloned()
            }) {
                return Err(ProviderError::Registry(format!(
                    "locked version {final_missing} of {key} (matching {range}) is not available \
                     from the registry; refusing to silently downgrade. Run `lpm upgrade` or \
                     `lpm install {key} --force` to re-resolve without the lockfile pin."
                )));
            }
        }
        Ok(())
    }

    fn ensure_policy_metadata(
        &self,
        package: &ResolverPackage,
        key: &CanonicalKey,
    ) -> Result<(), ProviderError> {
        self.ensure_policy_metadata_with_trace(
            package,
            key,
            lpm_registry::timing::metadata_fetch_detail_enabled(),
        )
    }

    pub(super) fn ensure_policy_metadata_with_trace(
        &self,
        package: &ResolverPackage,
        key: &CanonicalKey,
        trace_metadata_fetches: bool,
    ) -> Result<(), ProviderError> {
        let needs_upgrade = self
            .cache
            .get(key)
            .is_some_and(|info| info.needs_supplemental_metadata(key, &self.policy));
        if !needs_upgrade {
            return Ok(());
        }
        let ResolverPackage::Npm { name, .. } = package else {
            return Ok(());
        };
        let route = self.route_table.route_for_package(name);
        let policy_start = trace_metadata_fetches.then(Instant::now);
        let info = self
            .cache
            .get(key)
            .map(|info| (**info).clone())
            .ok_or_else(|| ProviderError::Registry(format!("npm:{name}: metadata cache miss")))?;
        let fetched_full_policy_metadata = info.needs_trust_metadata(key, &self.policy);
        let mut info = if fetched_full_policy_metadata {
            self.fetch_full_policy_info(name, route.clone(), key)?
        } else {
            info
        };
        let mut release_time_detail = None;
        let release_time_start = trace_metadata_fetches.then(Instant::now);
        if info.needs_release_time_metadata(key, &self.policy) {
            release_time_detail =
                Some(self.fetch_release_time_policy_info(name, route.clone(), key, &mut info)?);
        }
        if info.needs_platform_metadata() {
            self.fetch_platform_info(name, route.clone(), key, &mut info)?;
        }
        if let Some(start) = policy_start {
            let elapsed = start.elapsed().as_millis();
            let mut record = lpm_registry::timing::MetadataFetchDetailRecord {
                package: key.to_string(),
                route: match route {
                    UpstreamRoute::NpmDirect => "npm_direct",
                    UpstreamRoute::LpmWorker => "lpm_worker",
                    UpstreamRoute::Custom { .. } => "custom",
                },
                total_ms: elapsed,
                policy_release_time_ms: release_time_start
                    .filter(|_| release_time_detail.is_some())
                    .map_or(0, |start| start.elapsed().as_millis()),
                policy_full_metadata_ms: if fetched_full_policy_metadata {
                    elapsed
                } else {
                    0
                },
                version_count: info.versions.len() as u64,
                ..lpm_registry::timing::MetadataFetchDetailRecord::default()
            };
            if let Some(detail) = &release_time_detail {
                detail.apply_to(&mut record);
            }
            lpm_registry::timing::record_metadata_fetch_detail(record);
        }
        self.insert_and_notify(key.clone(), info);
        Ok(())
    }

    /// Insert a freshly-parsed `CachedPackageInfo` and fire any waiters on
    /// its canonical key. Ordering is load-bearing: insert → notify. Do NOT
    /// reorder — notifying before inserting races the provider's re-check
    /// and causes spurious wait-loop iterations.
    pub(super) fn insert_and_notify(&self, key: CanonicalKey, info: CachedPackageInfo) {
        insert_or_merge_cached_package_info(&self.cache, key.clone(), Arc::new(info));
        self.available_versions_cache
            .lock()
            .retain(|package, _| CanonicalKey::from(package) != key);
        if let Some(n) = self.notify_map.get(&key) {
            n.notify_waiters();
        }
    }

    /// Get the list of versions for a package. Platform compatibility is
    /// applied after resolution so lockfiles stay portable across hosts.
    ///
    /// Canonicalizes before cache lookup — split-retry identities of the
    /// same canonical package share one cache entry.
    pub(super) fn available_versions(&self, package: &ResolverPackage) -> Arc<[NpmVersion]> {
        let _span = tracing::debug_span!("available_versions", pkg = %package).entered();
        let _prof = crate::profile::available_versions::start();
        let key = CanonicalKey::from(package);
        let Some(info) = self.cache.get(&key) else {
            return Arc::from([]);
        };
        let info = info.value();
        if let Some(cached) = self.available_versions_cache.lock().get(package)
            && Arc::ptr_eq(&cached.metadata, info)
        {
            return Arc::clone(&cached.versions);
        }

        let versions =
            if !self.policy.has_time_cutoff() && !self.policy.trust_policy().is_no_downgrade() {
                Arc::clone(&info.versions)
            } else {
                Arc::from(
                    info.versions
                        .iter()
                        .filter(|version| {
                            version_allowed_by_policy(&key, info, version, &self.policy)
                                || super::policy::version_allowed_by_policy_non_strict_fallback(
                                    &key,
                                    info,
                                    version,
                                    &self.policy,
                                )
                        })
                        .cloned()
                        .collect::<Vec<_>>(),
                )
            };
        self.available_versions_cache.lock().insert(
            package.clone(),
            CachedAvailableVersions {
                metadata: Arc::clone(info),
                versions: Arc::clone(&versions),
            },
        );
        versions
    }

    pub(super) fn range_has_selectable_version(
        &self,
        package: &ResolverPackage,
        range: &Ranges<NpmVersion>,
        available: &[NpmVersion],
    ) -> bool {
        if available.iter().any(|version| range.contains(version)) {
            return true;
        }
        range
            .as_singleton()
            .is_some_and(|singleton| self.has_local_override_selection(package, singleton))
    }

    /// Reuse a conversion only while its available versions and tag are unchanged.
    pub(super) fn to_pubgrub_ranges_cached(
        &self,
        pkg: &ResolverPackage,
        npm_range: &NpmRange,
        available: &Arc<[NpmVersion]>,
    ) -> Ranges<NpmVersion> {
        use super::types::{RangeCacheKey, RangeCacheKeyRef};

        let raw_range = npm_range.raw();
        let tagged_version = npm_range.dist_tag().and_then(|tag| {
            let canonical = CanonicalKey::from(pkg);
            self.cache
                .get(&canonical)
                .and_then(|info| info.dist_tag_version(tag).cloned())
        });
        let lookup = (pkg, raw_range);
        if let Some(cached) = self
            .range_cache
            .lock()
            .get(&lookup as &dyn RangeCacheKeyRef)
            && Arc::ptr_eq(&cached.available, available)
            && cached.tagged_version == tagged_version
        {
            return cached.range.clone();
        }
        let computed =
            npm_range.to_pubgrub_ranges_with_dist_tag(available, tagged_version.as_ref());
        self.range_cache.lock().insert(
            RangeCacheKey {
                pkg: pkg.clone(),
                raw: raw_range.to_string(),
            },
            CachedRange {
                available: Arc::clone(available),
                tagged_version,
                range: computed.clone(),
            },
        );
        computed
    }

    /// Extract the override hits AND the metadata cache in one shot. The
    /// two-stage `take_override_hits()` / `into_cache()` API is also
    /// available for callers that need only one of the two. Surfaces skipped
    /// dependency candidates, root aliases, and root deps so the resolver can
    /// validate the final selected graph without separate borrows.
    // Keep this tuple at the extraction boundary: the single caller
    // destructures it immediately, and a one-use struct would not clarify
    // ownership.
    #[allow(clippy::type_complexity)]
    pub fn into_parts(
        self,
        solution: &PubGrubSolution,
    ) -> (
        HashMap<CanonicalKey, Arc<CachedPackageInfo>>,
        Vec<OverrideHit>,
        Vec<SkippedDependency>,
        HashMap<String, String>,
        RootDependencies,
    ) {
        let hits = self.selected_override_hits(solution);
        let mut skipped_dependencies: Vec<_> = self
            .skipped_dependencies
            .into_inner()
            .into_values()
            .collect();
        skipped_dependencies.sort_by_cached_key(|skipped| {
            (
                skipped.parent.to_string(),
                skipped.parent_version.clone(),
                skipped.local_name.clone(),
            )
        });
        let root_aliases = self.root_aliases.into_inner();
        let root_dependencies = self.root_dependencies;
        // Surface Arc<CachedPackageInfo> directly — deep-cloning each
        // entry's seven nested HashMaps moved ~7 MB per cold resolve on
        // `bench/fixture-large` (hidden inside `pubgrub_ms`). Arc::clone is
        // a refcount bump.
        let cache: HashMap<CanonicalKey, Arc<CachedPackageInfo>> = match Arc::try_unwrap(self.cache)
        {
            Ok(dm) => dm.into_iter().collect(),
            Err(arc) => arc
                .iter()
                .map(|e| (e.key().clone(), Arc::clone(e.value())))
                .collect(),
        };
        (
            cache,
            hits,
            skipped_dependencies,
            root_aliases,
            root_dependencies,
        )
    }
}

#[cfg(test)]
mod merge_tests {
    use super::*;

    fn history() -> lpm_registry::PackageMetadata {
        serde_json::from_value(serde_json::json!({
            "name": "shared",
            "dist-tags": {"latest": "3.0.0"},
            "versions": {
                "1.0.0": {"name": "shared", "version": "1.0.0"},
                "2.0.0": {"name": "shared", "version": "2.0.0", "dependencies": {"child": "^1"},
                    "dist": {"tarball": "https://example.invalid/old.tgz", "integrity": "sha512-old"}},
                "3.0.0": {"name": "shared", "version": "3.0.0"}
            }
        })).unwrap()
    }

    #[test]
    fn equivalent_partial_and_full_snapshots_keep_the_shared_version_history() {
        let full = parse_owned_metadata_to_cache_info(history());
        let mut partial_raw = history();
        partial_raw.versions.retain(|version, _| version == "2.0.0");
        partial_raw.dist_tags.clear();
        let mut partial = parse_owned_partial_metadata_to_cache_info(partial_raw);
        partial.covered_ranges.insert("2.0.0".into());

        let merged_partial = merge_cached_package_info(&full, &partial);
        assert!(Arc::ptr_eq(&full.versions, &merged_partial.versions));
        assert!(merged_partial.covered_ranges.contains("2.0.0"));
        let merged_full = merge_cached_package_info(&merged_partial, &full);
        assert!(Arc::ptr_eq(&full.versions, &merged_full.versions));
        assert_eq!(
            merged_full.manifest_versions_owned(),
            full.manifest_versions_owned()
        );
    }

    #[test]
    fn partial_snapshots_preserve_changed_dependencies_distribution_and_platform() {
        let full = parse_owned_metadata_to_cache_info(history());
        let partial_raw = serde_json::from_value(serde_json::json!({
            "name": "shared", "versions": {"2.0.0": {
                "name": "shared", "version": "2.0.0", "dependencies": {"child": "^2"},
                "os": ["linux"], "cpu": ["x64"], "libc": ["musl"],
                "dist": {"tarball": "https://example.invalid/new.tgz", "integrity": "sha512-new"}
            }}
        }))
        .unwrap();
        let partial = parse_owned_partial_metadata_to_cache_info(partial_raw);
        let merged = merge_cached_package_info(&full, &partial);

        assert_eq!(
            merged.tarball_url("2.0.0"),
            Some("https://example.invalid/new.tgz")
        );
        assert_eq!(merged.integrity("2.0.0"), Some("sha512-new"));
        assert_eq!(merged.dependency("2.0.0", "child").unwrap().range, "^2");
        assert_eq!(merged.platform("2.0.0").unwrap().libc, ["musl"]);
        assert_eq!(merged.versions.len(), 3);
    }

    #[test]
    fn equivalent_manifests_preserve_updated_coverage_and_provenance_flags() {
        let full = parse_owned_metadata_to_cache_info(history());
        let mut incoming = full.clone();
        incoming.versions_complete = false;
        incoming.platform_metadata_complete = true;
        incoming.trust_metadata_complete = true;
        incoming.covered_ranges.insert("^2".into());

        let merged = merge_cached_package_info(&full, &incoming);

        assert!(Arc::ptr_eq(&full.versions, &merged.versions));
        assert!(merged.versions_complete);
        assert!(merged.platform_metadata_complete);
        assert!(merged.trust_metadata_complete);
        assert!(merged.covered_ranges.contains("^2"));
    }

    #[test]
    fn later_snapshots_preserve_updated_tags_and_release_times() {
        let full = parse_owned_metadata_to_cache_info(history());
        let mut incoming_raw = history();
        incoming_raw.modified = Some("2026-01-02T00:00:00Z".into());
        incoming_raw.dist_tags.insert("beta".into(), "2.0.0".into());
        incoming_raw
            .time
            .insert("2.0.0".into(), "2026-01-01T00:00:00Z".into());
        let incoming = parse_owned_partial_metadata_to_cache_info(incoming_raw);

        let merged = merge_cached_package_info(&full, &incoming);

        assert_eq!(merged.modified.as_deref(), Some("2026-01-02T00:00:00Z"));
        assert_eq!(
            merged.dist_tag_version("beta").unwrap().to_string(),
            "2.0.0"
        );
        assert_eq!(merged.published_at("2.0.0"), Some("2026-01-01T00:00:00Z"));
    }
}

#[cfg(test)]
mod preferred_provenance_tests {
    use super::*;
    use crate::provider::manifest_core::ManifestVersion;

    fn partial(latest: &str) -> CachedPackageInfo {
        let metadata = serde_json::from_value(serde_json::json!({
            "name":"pkg", "dist-tags":{"latest":latest}, "versions":{
                "1.0.0":{"name":"pkg","version":"1.0.0"},
                "2.0.0":{"name":"pkg","version":"2.0.0"}
            }
        }))
        .unwrap();
        super::super::parse::parse_owned_partial_metadata_to_cache_info(metadata)
    }

    fn complete_history(versions: &[&str]) -> CachedPackageInfo {
        let latest = versions.last().expect("at least one version");
        let versions: serde_json::Map<_, _> = versions
            .iter()
            .map(|version| {
                (
                    (*version).to_string(),
                    serde_json::json!({ "name": "pkg", "version": version }),
                )
            })
            .collect();
        let metadata = serde_json::from_value(serde_json::json!({
            "name": "pkg", "dist-tags": { "latest": latest }, "versions": versions
        }))
        .unwrap();
        super::super::parse::parse_owned_metadata_to_cache_info(metadata)
    }

    #[test]
    fn a_current_list_arriving_after_a_kept_one_drops_what_the_registry_removed_since() {
        let mut kept = complete_history(&["0.9.0", "1.0.0"]);
        let mut tags = kept.dist_tags().clone();
        tags.insert("next".to_string(), NpmVersion::parse("0.9.0").unwrap());
        kept.set_dist_tags(tags);
        kept.expired_within_release_age_window = true;
        let current = complete_history(&["1.0.0", "2.0.0"]);

        let merged = merge_cached_package_info(&kept, &current);

        assert!(!merged.expired_within_release_age_window);
        assert!(
            !merged
                .versions
                .contains(&NpmVersion::parse("0.9.0").unwrap()),
            "0.9.0 was unpublished since the kept list"
        );
        assert_eq!(
            merged.dist_tags().get("next"),
            None,
            "the `next` tag was deleted since"
        );
    }

    #[test]
    fn a_merge_keeps_the_release_age_window_mark_until_a_current_complete_list_joins() {
        let mut kept = complete_history(&["1.0.0"]);
        kept.expired_within_release_age_window = true;
        let current = complete_history(&["1.0.0", "2.0.0"]);
        let mut current_partial = partial("2.0.0");
        current_partial.versions_complete = false;
        let two = NpmVersion::parse("2.0.0").unwrap();

        for merged in [
            merge_cached_package_info(&kept, &current),
            merge_cached_package_info(&current, &kept),
        ] {
            assert!(!merged.expired_within_release_age_window);
            assert_eq!(merged.latest_version.as_ref(), Some(&two));
            assert_eq!(merged.dist_tags().get("latest"), Some(&two));
        }
        assert!(
            merge_cached_package_info(&kept, &current_partial).expired_within_release_age_window,
            "a partial list can't vouch for versions outside what it covers"
        );
        assert!(merge_cached_package_info(&kept, &kept.clone()).expired_within_release_age_window);
    }

    #[test]
    fn equivalent_cache_facts_update_latest_hint_authority() {
        let advertised = partial("2.0.0");
        let mut synthesized = advertised.clone();
        synthesized.latest_version_hint = None;
        let merged = merge_cached_package_info(&advertised, &synthesized);
        assert!(Arc::ptr_eq(&advertised.versions, &merged.versions));
        assert!(merged.latest_version_hint.is_none());
        let restored = merge_cached_package_info(&synthesized, &advertised);
        assert_eq!(restored.latest_version_hint, advertised.latest_version_hint);
    }

    #[test]
    fn rebuilt_cache_facts_take_hint_from_the_selected_latest_source() {
        let advertised = partial("1.0.0");
        let mut synthesized = partial("2.0.0");
        synthesized.latest_version_hint = None;
        let merged = merge_cached_package_info(&advertised, &synthesized);
        assert_eq!(merged.latest_version, synthesized.latest_version);
        assert!(merged.latest_version_hint.is_none());
        let mut exact = partial("1.0.0");
        exact.latest_version = None;
        exact.latest_version_hint = None;
        exact.modified = Some("2026-01-01T00:00:00Z".into());
        let merged = merge_cached_package_info(&advertised, &exact);
        assert_eq!(merged.latest_version_hint, advertised.latest_version_hint);
    }

    #[test]
    fn shared_manifest_cores_and_reconstruction_keep_latest_hints() {
        let mut advertised = partial("1.0.0");
        let mut synthesized = advertised.clone();
        synthesized.latest_version_hint = None;
        assert!(advertised.share_manifest_core_from_if_equivalent(&synthesized));
        assert_eq!(
            advertised.latest_version_hint,
            Some(NpmVersion::parse("1.0.0").unwrap())
        );
        assert!(
            synthesized.update_manifest_version("1.0.0", |manifest| manifest.node_engine =
                Some(">=22".into()))
        );
        assert!(synthesized.latest_version_hint.is_none());
        assert!(
            advertised.update_manifest_version("1.0.0", |manifest| manifest.node_engine =
                Some(">=22".into()))
        );
        assert_eq!(
            advertised.latest_version_hint,
            Some(NpmVersion::parse("1.0.0").unwrap())
        );
    }

    #[test]
    fn generic_partial_metadata_has_no_preferred_provenance() {
        let info = partial("1.0.0");
        assert!(info.preferred_latest.is_none());
        assert!(info.needs_metadata_for_range(&NpmRange::parse("*").unwrap()));
    }

    #[test]
    fn preferred_range_proof_rejects_unknown_tags_stale_identity_and_workspace_data() {
        let range = NpmRange::parse("^1").unwrap();
        let mut info = partial("1.0.0");
        assert!(!info.preferred_latest_satisfies(&range));
        info.preferred_latest = info.latest_version.clone();
        assert!(info.preferred_latest_satisfies(&range));
        assert!(info.needs_metadata_for_range(&range));
        assert!(!info.preferred_latest_satisfies(&NpmRange::parse("^2").unwrap()));
        assert!(!info.preferred_latest_satisfies(&NpmRange::parse_registry_spec("beta").unwrap()));
        let mut workspace = info.clone();
        workspace
            .workspace_versions
            .insert(NpmVersion::parse("1.0.0").unwrap());
        assert!(!workspace.preferred_latest_satisfies(&range));
        let mut stale = info.clone();
        stale.latest_version = Some(NpmVersion::parse("2.0.0").unwrap());
        assert!(!stale.preferred_latest_satisfies(&range));
        info.versions = Arc::from([NpmVersion::parse("2.0.0").unwrap()]);
        assert!(!info.preferred_latest_satisfies(&range));
    }

    #[test]
    fn merge_preserves_preferred_provenance_only_for_the_current_registry_latest() {
        let mut original = partial("1.0.0");
        original.preferred_latest = original.latest_version.clone();
        let unchanged = merge_cached_package_info(&original, &partial("1.0.0"));
        assert_eq!(unchanged.preferred_latest, original.preferred_latest);
        let changed = merge_cached_package_info(&original, &partial("2.0.0"));
        assert!(changed.preferred_latest.is_none());
        let mut workspace = partial("1.0.0");
        workspace
            .workspace_versions
            .insert(NpmVersion::parse("1.0.0").unwrap());
        assert!(
            merge_cached_package_info(&original, &workspace)
                .preferred_latest
                .is_none()
        );
    }

    #[test]
    fn complete_release_metadata_without_the_mark_clears_an_older_stale_map_mark() {
        let versions = || {
            vec![
                manifest_with_time("1.0.0", Some("2025-01-01T00:00:00.000Z")),
                manifest_with_time("2.0.0", None),
            ]
        };
        let mut stale = CachedPackageInfo::from_manifest_versions(
            None,
            false,
            true,
            HashSet::new(),
            HashSet::new(),
            true,
            None,
            versions(),
        );
        stale.release_times_predate_packument = true;
        let mut current = CachedPackageInfo::from_manifest_versions(
            None,
            false,
            true,
            HashSet::new(),
            HashSet::new(),
            true,
            None,
            versions(),
        );
        current.release_metadata_complete = true;

        assert!(!merge_cached_package_info(&stale, &current).release_times_predate_packument);
        assert!(merge_cached_package_info(&current, &stale).release_times_predate_packument);
    }

    #[test]
    fn subset_overlay_merge_marks_release_metadata_complete_when_combined_times_cover_all_versions()
    {
        let existing = CachedPackageInfo::from_manifest_versions(
            None,
            false,
            true,
            HashSet::new(),
            HashSet::new(),
            true,
            None,
            vec![
                manifest_with_time("1.0.0", Some("2025-01-01T00:00:00.000Z")),
                manifest_with_time("2.0.0", None),
                manifest_with_time("3.0.0", None),
            ],
        );
        assert!(!existing.release_metadata_complete);

        let incoming = CachedPackageInfo::from_manifest_versions(
            None,
            false,
            false,
            HashSet::new(),
            HashSet::new(),
            true,
            None,
            vec![
                manifest_with_time("2.0.0", Some("2025-02-01T00:00:00.000Z")),
                manifest_with_time("3.0.0", Some("2025-03-01T00:00:00.000Z")),
            ],
        );
        let merged = merge_cached_package_info(&existing, &incoming);
        assert!(
            merged.release_metadata_complete,
            "subset overlay merge covering every version's timestamp must set release_metadata_complete"
        );
    }

    fn manifest_with_time(version: &str, published_at: Option<&str>) -> ManifestVersion {
        ManifestVersion {
            version: NpmVersion::parse(version).unwrap(),
            dependencies: Vec::new(),
            peer_dependencies: Vec::new(),
            node_engine: None,
            platform: None,
            dist: CachedDistInfo {
                published_at: published_at.map(str::to_string),
                published_at_unix: published_at.and_then(parse_npm_time_unix),
                ..CachedDistInfo::default()
            },
        }
    }

    #[test]
    fn borrowed_and_owned_metadata_parsers_normalize_noncanonical_version_keys_identically() {
        let mut versions = HashMap::new();
        versions.insert(
            "v1.2.3".to_string(),
            lpm_registry::VersionMetadata {
                name: "norm-pkg".to_string(),
                version: "v1.2.3".to_string(),
                dependencies: HashMap::from([("dep-a".to_string(), "^1.0.0".to_string())]),
                os: vec!["linux".to_string()],
                dist: Some(lpm_registry::DistInfo {
                    tarball: Some(
                        "https://registry.npmjs.org/norm-pkg/-/norm-pkg-1.2.3.tgz".into(),
                    ),
                    integrity: Some("sha512-norm".into()),
                    signatures: Some(vec![lpm_registry::RegistrySignature {
                        keyid: Some("SHA256:key".into()),
                        sig: Some("sig-bytes".into()),
                    }]),
                    ..lpm_registry::DistInfo::default()
                }),
                ..lpm_registry::VersionMetadata::default()
            },
        );
        let metadata = lpm_registry::PackageMetadata {
            name: "norm-pkg".to_string(),
            description: None,
            license: None,
            homepage: None,
            modified: None,
            dist_tags: HashMap::from([("latest".to_string(), "1.2.3".to_string())]),
            versions,
            time: HashMap::from([("v1.2.3".to_string(), "2025-01-01T00:00:00.000Z".to_string())]),
            downloads: None,
            distribution_mode: None,
            package_type: None,
            latest_version: None,
            latest_hint: Default::default(),
            ecosystem: None,
        };

        let borrowed = crate::provider::parse_metadata_to_cache_info(&metadata);
        let owned = crate::provider::parse_owned_metadata_to_cache_info(metadata);

        assert_eq!(borrowed.tarball_url("1.2.3"), owned.tarball_url("1.2.3"));
        assert!(borrowed.tarball_url("1.2.3").is_some());
        assert_eq!(borrowed.integrity("1.2.3"), owned.integrity("1.2.3"));
        assert_eq!(
            borrowed.platform("1.2.3").map(|p| p.os),
            owned.platform("1.2.3").map(|p| p.os)
        );
        assert_eq!(
            borrowed.dependencies("1.2.3").map(|deps| deps
                .map(|d| (d.name.to_string(), d.range.to_string()))
                .collect::<Vec<_>>()),
            owned.dependencies("1.2.3").map(|deps| deps
                .map(|d| (d.name.to_string(), d.range.to_string()))
                .collect::<Vec<_>>())
        );
        assert_eq!(
            borrowed.signatures("1.2.3").len(),
            owned.signatures("1.2.3").len()
        );
    }

    #[test]
    fn replace_preserving_local_overrides_keeps_seeded_local_manifests_across_revalidation() {
        let cache: SharedCache = Arc::new(DashMap::new());
        let key = CanonicalKey::npm("ms");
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
                version: local_ver.clone(),
                dependencies: Vec::new(),
                peer_dependencies: Vec::new(),
                node_engine: None,
                platform: None,
                dist: CachedDistInfo::default(),
            }],
        );
        let mut seeded = CachedPackageInfo::empty();
        seeded.local_override_manifests = Some(Arc::new(local_info));
        cache.insert(key.clone(), Arc::new(seeded));

        let fresh = Arc::new(complete_history(&["2.0.0", "2.1.3"]));
        let replaced = replace_preserving_local_overrides(&cache, key.clone(), fresh);

        assert!(replaced.has_local_override_version(&local_ver));
        assert!(replaced.contains_version(&NpmVersion::parse("2.1.3").unwrap()));
        assert!(
            cache
                .get(&key)
                .expect("entry present")
                .has_local_override_version(&local_ver)
        );
    }
}
