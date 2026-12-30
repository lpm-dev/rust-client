use super::edge::process_edge_with_preferred;
use super::manifest::{ensure_manifest, propagate_fetch_error};
use super::peer::{drain_peer_requirements_one_pass, rebind_deferred_optional_peers};
use super::peer_scope::split_peer_context_nodes;
use super::prelude::*;
use super::state::{ResolveState, selected_package_cardinality};
use super::tree_policy::{TreeManifestProvider, preferred_tree_compatible_version_for_edge};

struct WalkerTreeProvider<'a> {
    client: &'a Arc<RegistryClient>,
    route_table: &'a RouteTable,
    shared_cache: &'a SharedCache,
    notify_map: &'a NotifyMap,
    walker_done: &'a WalkerDone,
    fetch_wait_timeout: Duration,
    metrics: &'a StreamingBfsMetrics,
    policy: &'a ResolverPolicy,
    extension_overlay: &'a crate::package_extensions::ExtendedManifestOverlay,
    trace_metadata_fetches: bool,
}

impl TreeManifestProvider for WalkerTreeProvider<'_> {
    fn cached_manifest(&self, canonical: &CanonicalKey) -> Option<Arc<CachedPackageInfo>> {
        self.shared_cache.get(canonical).map(|entry| {
            self.extension_overlay
                .apply(canonical, entry.value().clone())
        })
    }

    fn ensure_manifest<'a>(
        &'a self,
        canonical: &'a CanonicalKey,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<Arc<CachedPackageInfo>, ResolveError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            let info = ensure_manifest(
                canonical,
                self.client.clone(),
                self.route_table,
                self.shared_cache,
                self.notify_map,
                self.walker_done,
                self.fetch_wait_timeout,
                self.metrics,
                self.policy,
                self.trace_metadata_fetches,
            )
            .await?;
            Ok(self.extension_overlay.apply(canonical, info))
        })
    }
}

/// Entry point — same signature shape as
/// [`crate::resolve::resolve_with_shared_cache`] so the dispatch in
/// [`crate::resolve`] can swap implementations behind a feature flag.
///
/// **`auto_install_peers`** — `true` to enable eager peer auto-install:
/// any non-optional `peerDependency` not already satisfied by the resolved
/// tree gets promoted to an ambient root-scoped install.
/// `false` falls back to warn-only behavior (the post-resolve
/// [`crate::check_unmet_peers`] pass surfaces missing peers as
/// `PeerWarning`s, no auto-install). The lpm beta default is `true`
/// — install.rs reads `package.json > lpm > autoInstallPeers` /
/// `~/.lpm/config.toml > auto-install-peers` to derive the value at
/// the call site.
#[allow(clippy::too_many_arguments)] // mirrors resolve_with_shared_cache for drop-in dispatch
#[allow(dead_code)]
pub fn resolve_greedy(
    client: Arc<RegistryClient>,
    dependencies: HashMap<String, String>,
    overrides: OverrideSet,
    shared_cache: SharedCache,
    notify_map: NotifyMap,
    walker_done: WalkerDone,
    fetch_wait_timeout: Duration,
    route_table: RouteTable,
    metrics: StreamingBfsMetrics,
    auto_install_peers: bool,
) -> lpm_common::BoxFuture<'static, Result<ResolveResult, ResolveError>> {
    Box::pin(async move {
        resolve_greedy_with_options(
            client,
            dependencies,
            overrides,
            shared_cache,
            notify_map,
            walker_done,
            fetch_wait_timeout,
            route_table,
            metrics,
            auto_install_peers,
            true,
        )
        .await
    })
}

#[allow(clippy::too_many_arguments)]
pub fn resolve_greedy_with_options(
    client: Arc<RegistryClient>,
    dependencies: HashMap<String, String>,
    overrides: OverrideSet,
    shared_cache: SharedCache,
    notify_map: NotifyMap,
    walker_done: WalkerDone,
    fetch_wait_timeout: Duration,
    route_table: RouteTable,
    metrics: StreamingBfsMetrics,
    auto_install_peers: bool,
    include_optional_dependencies: bool,
) -> lpm_common::BoxFuture<'static, Result<ResolveResult, ResolveError>> {
    Box::pin(async move {
        resolve_greedy_with_options_and_policy(
            client,
            dependencies,
            overrides,
            shared_cache,
            notify_map,
            walker_done,
            fetch_wait_timeout,
            route_table,
            metrics,
            auto_install_peers,
            include_optional_dependencies,
            ResolverPolicy::default(),
        )
        .await
    })
}

#[allow(clippy::too_many_arguments)]
pub fn resolve_greedy_with_options_and_policy(
    client: Arc<RegistryClient>,
    dependencies: HashMap<String, String>,
    overrides: OverrideSet,
    shared_cache: SharedCache,
    notify_map: NotifyMap,
    walker_done: WalkerDone,
    fetch_wait_timeout: Duration,
    route_table: RouteTable,
    metrics: StreamingBfsMetrics,
    auto_install_peers: bool,
    include_optional_dependencies: bool,
    policy: ResolverPolicy,
) -> lpm_common::BoxFuture<'static, Result<ResolveResult, ResolveError>> {
    Box::pin(async move {
        resolve_greedy_with_root_dependencies_options_and_policy(
            client,
            crate::resolve::RootDependencies::required(dependencies),
            overrides,
            shared_cache,
            notify_map,
            walker_done,
            fetch_wait_timeout,
            route_table,
            metrics,
            auto_install_peers,
            include_optional_dependencies,
            policy,
        )
        .await
    })
}

#[allow(clippy::too_many_arguments)]
#[tracing::instrument(
    skip_all,
    name = "resolve_greedy",
    level = "debug",
    fields(n_deps = root_dependencies.dependencies.len())
)]
pub fn resolve_greedy_with_root_dependencies_options_and_policy(
    client: Arc<RegistryClient>,
    root_dependencies: crate::resolve::RootDependencies,
    overrides: OverrideSet,
    shared_cache: SharedCache,
    notify_map: NotifyMap,
    walker_done: WalkerDone,
    fetch_wait_timeout: Duration,
    route_table: RouteTable,
    metrics: StreamingBfsMetrics,
    auto_install_peers: bool,
    include_optional_dependencies: bool,
    policy: ResolverPolicy,
) -> lpm_common::BoxFuture<'static, Result<ResolveResult, ResolveError>> {
    Box::pin(async move {
        let pass_start = Instant::now();

        // Reset profiling accumulators. We measure greedy work in `pubgrub_ms`
        // for schema parity even though no PubGrub call happens here; the
        // field semantically means "resolver wall-clock".
        crate::profile::reset_all();
        lpm_registry::timing::reset();
        let trace_metadata_fetches = lpm_registry::timing::metadata_fetch_detail_enabled();

        let mut state = ResolveState::new_with_root_dependencies_and_policy(
            root_dependencies,
            overrides,
            include_optional_dependencies,
            policy.clone(),
        );
        let extension_overlay = Arc::new(crate::package_extensions::ExtendedManifestOverlay::new(
            policy.package_extensions().cloned(),
        ));
        state.seed_root_edges()?;
        let tree_provider = WalkerTreeProvider {
            client: &client,
            route_table: &route_table,
            shared_cache: &shared_cache,
            notify_map: &notify_map,
            walker_done: &walker_done,
            fetch_wait_timeout,
            metrics: &metrics,
            policy: &policy,
            extension_overlay: &extension_overlay,
            trace_metadata_fetches,
        };

        // ── Main task_queue + peer-drain fixed-point loop ──────────────
        //
        // Each iteration drains the task_queue, then runs ONE peer-drain
        // pass that may synthesize ambient root-scoped install edges; if
        // any were synthesized, we re-enter the task_queue drain to
        // process them (and their children, which may themselves declare
        // peers — caught by the next iteration). Termination: both
        // task_queue and peer_requirements empty after a single pass.
        let mut tree_status_cache = super::tree_policy::TreeStatusCache::default();
        let mut refreshed_metadata = super::manifest::MissingRangeRefreshes::default();
        loop {
            // Inner: drain task_queue exactly as before.
            while let Some(edge) = state.task_queue.pop_front() {
                let info = match ensure_manifest(
                    &edge.canonical,
                    client.clone(),
                    &route_table,
                    &shared_cache,
                    &notify_map,
                    &walker_done,
                    fetch_wait_timeout,
                    &metrics,
                    &policy,
                    trace_metadata_fetches,
                )
                .await
                {
                    Ok(info) => info,
                    Err(err) => {
                        propagate_fetch_error(&edge, &err, &mut state)?;
                        continue;
                    }
                };
                let info = match super::manifest::refresh_missing_range(
                    &edge,
                    info,
                    &state,
                    &client,
                    &route_table,
                    &shared_cache,
                    &policy,
                    &mut refreshed_metadata,
                )
                .await
                {
                    Ok(info) => info,
                    Err(error) => {
                        super::manifest::propagate_fetch_error(&edge, &error, &mut state)?;
                        continue;
                    }
                };
                let info = extension_overlay.apply(&edge.canonical, info);
                let preferred = if policy.release_age_checks_all_packages()
                    || policy.requires_trust_history()
                {
                    let prefer_lowest = super::edge::edge_prefers_lowest(&edge, &state);
                    preferred_tree_compatible_version_for_edge(
                        &edge,
                        &info,
                        &policy,
                        &tree_provider,
                        &mut tree_status_cache,
                        prefer_lowest,
                    )
                    .await
                } else {
                    None
                };
                process_edge_with_preferred(&edge, &info, preferred, &mut state)?;
                state.flush_selected_packages().await;
            }

            // Outer: peer-drain pass. Skips synthesis when
            // `auto_install_peers` is false (still drains the worklist
            // so the resolver doesn't busy-loop on a non-empty Vec).
            let client_drain = client.clone();
            let route_table_drain = route_table.clone();
            let shared_cache_drain = shared_cache.clone();
            let notify_map_drain = notify_map.clone();
            let walker_done_drain = walker_done.clone();
            let metrics_drain = metrics.clone();
            let policy_drain = policy.clone();
            let extension_overlay_drain = Arc::clone(&extension_overlay);
            let synthesized = drain_peer_requirements_one_pass(
                &mut state,
                auto_install_peers,
                move |canonical: CanonicalKey| {
                    let client = client_drain.clone();
                    let route_table = route_table_drain.clone();
                    let shared_cache = shared_cache_drain.clone();
                    let notify_map = notify_map_drain.clone();
                    let walker_done = walker_done_drain.clone();
                    let metrics = metrics_drain.clone();
                    let policy = policy_drain.clone();
                    let extension_overlay = Arc::clone(&extension_overlay_drain);
                    async move {
                        let info = ensure_manifest(
                            &canonical,
                            client,
                            &route_table,
                            &shared_cache,
                            &notify_map,
                            &walker_done,
                            fetch_wait_timeout,
                            &metrics,
                            &policy,
                            trace_metadata_fetches,
                        )
                        .await?;
                        Ok(extension_overlay.apply(&canonical, info))
                    }
                },
            )
            .await?;

            if synthesized.is_empty() && state.peer_requirements.is_empty() {
                // No new ambient installs, no requeued peers, and task_queue is empty.
                break;
            }

            // Push synthesized ambient edges; the next iteration's inner
            // drain processes them via the regular `process_edge` path.
            for edge in synthesized {
                state.task_queue.push_back(edge);
            }
        }

        let resolver_ms = pass_start.elapsed().as_millis() as u64;

        // Build the public result. Cache the in-memory CachedPackageInfo from
        // shared_cache for the downstream `check_unmet_peers` pass and the
        // install pipeline's tarball-url lookup (matching the format_solution
        // contract in `format_solution`).
        // Surface `Arc<CachedPackageInfo>` directly — materializing
        // `HashMap<_, CachedPackageInfo>` by deep-cloning each entry causes
        // significant allocator churn (seven nested HashMaps per package).
        // The Arc::clone here is a refcount bump.
        let cache: HashMap<CanonicalKey, Arc<CachedPackageInfo>> = shared_cache
            .iter()
            .map(|entry| {
                let key = entry.key().clone();
                let info = extension_overlay.apply(&key, Arc::clone(entry.value()));
                (key, info)
            })
            .collect();

        if let Some(error) = state.take_required_deferred_failure() {
            return Err(error);
        }
        rebind_deferred_optional_peers(&mut state, &cache);
        if state.union_declarations.is_none() {
            split_peer_context_nodes(&mut state, &cache);
        }
        // Snapshot the platform-skipped counter before `into_resolved_packages`
        // consumes the state.
        let platform_skipped = state.platform_skipped;
        let root_aliases = std::mem::take(&mut state.root_aliases);
        let root_resolutions = state.root_resolutions();
        // Drain ambient peer installs and dedup+sort. Same canonical
        // can be synthesized once per fixed-point iteration (a transitive
        // peer chain), so dedup before exposing.
        let mut ambient_peer_installs = std::mem::take(&mut state.ambient_peer_installs);
        ambient_peer_installs.sort();
        ambient_peer_installs.dedup();
        let removed_peers = std::mem::take(&mut state.removed_peers);
        // Drain peer-conflict reports. Sort by canonical for deterministic
        // install-side warning order. Empty in the common case (no transitive
        // peer-version conflicts).
        let mut peer_conflicts = std::mem::take(&mut state.peer_conflicts);
        peer_conflicts.sort_by(|a, b| a.canonical.cmp(&b.canonical));
        // Drain the override apply trace before `state` is moved by
        // `into_resolved_packages`. `take_hits` sorts deterministically by
        // (package, raw_key), matching the pubgrub arm's contract for
        // `applied_overrides` ordering on `--json` output.
        let mut applied_overrides = state.overrides.take_hits();
        let override_warnings = state.overrides.take_warnings();
        let local_override_nodes: HashSet<lpm_common::ResolutionNodeId> = state
            .local_override_nodes
            .iter()
            .copied()
            .map(lpm_common::ResolutionNodeId::new)
            .collect();
        let work_stats = state.work_stats;
        let peer_timing = state.peer_work_stats.snapshot();
        let packages = state.into_resolved_packages(&cache, &root_aliases);
        if applied_overrides.iter().any(|hit| hit.to_version != "-") {
            let installed_names: HashSet<std::borrow::Cow<'_, str>> = packages
                .iter()
                .map(|package| package.package.as_canonical_cow())
                .collect();
            applied_overrides.retain(|hit| {
                if hit.to_version == "-" {
                    true
                } else if let Some(alias) = crate::ranges::parse_npm_alias(&hit.to_version) {
                    installed_names.contains(alias.target.as_str())
                } else {
                    installed_names.contains(hit.package.as_str())
                }
            });
        }
        let (
            selected_package_count,
            selected_unique_canonical_count,
            selected_duplicate_canonical_count,
        ) = selected_package_cardinality(&packages);

        let snap = lpm_registry::timing::snapshot();
        let policy_snap = crate::profile::policy_summary();
        Ok(ResolveResult {
        packages,
        cache: Arc::new(cache),
        applied_overrides,
        override_warnings,
        platform_skipped,
        // Root aliases: populated during seed_root_edges when a root dep
        // declares `npm:target@range`. Empty when no root dep uses alias syntax.
        root_aliases,
        root_resolutions,
        local_override_nodes,
        ambient_peer_installs,
        removed_peers,
        peer_conflicts,
        stage_timing: StageTiming {
            followup_rpc_ms: snap.metadata_rpc.as_millis() as u64,
            followup_rpc_count: snap.metadata_rpc_count,
            parse_ndjson_ms: snap.parse_ndjson.as_millis() as u64,
            pubgrub_ms: resolver_ms,
            walker_rpc_count: snap.walker_rpc_count,
            escape_hatch_rpc_count: snap.escape_hatch_rpc_count,
            work_edge_process_count: work_stats.edge_process_count,
            work_edge_reuse_count: work_stats.edge_reuse_count,
            work_edge_reuse_range_count: work_stats.edge_reuse_range_count,
            work_edge_reuse_exact_count: work_stats.edge_reuse_exact_count,
            work_node_allocated_count: work_stats.node_allocated_count,
            work_child_edge_enqueued_count: work_stats.child_edge_enqueued_count,
            work_peer_requirement_count: work_stats.peer_requirement_count,
            peer: peer_timing,
            work_metadata_edge_miss_count: work_stats.metadata_edge_miss_count,
            work_metadata_edge_miss_direct_count: work_stats.metadata_edge_miss_direct_count,
            work_metadata_edge_miss_latest_known_count: work_stats
                .metadata_edge_miss_latest_known_count,
            work_metadata_edge_miss_latest_known_direct_count: work_stats
                .metadata_edge_miss_latest_known_direct_count,
            work_metadata_edge_miss_latest_satisfies_count: work_stats
                .metadata_edge_miss_latest_satisfies_count,
            work_metadata_edge_miss_latest_satisfies_direct_count: work_stats
                .metadata_edge_miss_latest_satisfies_direct_count,
            work_metadata_edge_miss_latest_matches_pick_count: work_stats
                .metadata_edge_miss_latest_matches_pick_count,
            work_metadata_edge_miss_latest_matches_pick_direct_count: work_stats
                .metadata_edge_miss_latest_matches_pick_direct_count,
            work_metadata_edge_miss_version_doc_policy_eligible_count: work_stats
                .metadata_edge_miss_version_doc_policy_eligible_count,
            work_metadata_edge_miss_version_doc_policy_eligible_direct_count: work_stats
                .metadata_edge_miss_version_doc_policy_eligible_direct_count,
            work_metadata_edge_miss_latest_matches_pick_version_doc_policy_eligible_count:
                work_stats.metadata_edge_miss_latest_matches_pick_version_doc_policy_eligible_count,
            work_metadata_edge_miss_latest_matches_pick_version_doc_policy_eligible_direct_count:
                work_stats
                    .metadata_edge_miss_latest_matches_pick_version_doc_policy_eligible_direct_count,
            work_metadata_edge_miss_exact_count: work_stats.metadata_edge_miss_exact_count,
            work_metadata_edge_miss_star_count: work_stats.metadata_edge_miss_star_count,
            work_metadata_edge_miss_caret_count: work_stats.metadata_edge_miss_caret_count,
            work_metadata_edge_miss_tilde_count: work_stats.metadata_edge_miss_tilde_count,
            work_metadata_edge_miss_comparator_count: work_stats
                .metadata_edge_miss_comparator_count,
            work_metadata_edge_miss_complex_count: work_stats.metadata_edge_miss_complex_count,
            work_metadata_edge_miss_other_count: work_stats.metadata_edge_miss_other_count,
            selected_package_count,
            selected_unique_canonical_count,
            selected_duplicate_canonical_count,
            policy_release_age_ms: policy_snap.release_age.elapsed.as_millis() as u64,
            policy_release_age_checked_count: policy_snap.release_age.checked_count,
            policy_release_age_rejected_count: policy_snap.release_age.rejected_count,
            policy_release_age_missing_count: policy_snap.release_age.missing_count,
            policy_trust_ms: policy_snap.trust_policy.elapsed.as_millis() as u64,
            policy_trust_checked_count: policy_snap.trust_policy.checked_count,
            policy_trust_rejected_count: policy_snap.trust_policy.rejected_count,
            // Dispatcher counters: zero on the walker arm.
            // Populated by `resolve_greedy_fused` when `LPM_GREEDY_FUSION=1`.
            ..StageTiming::default()
        },
    })
    })
}
