use super::super::*;

pub(in crate::install) struct OnlineResolutionPhaseInput<'a> {
    pub(in crate::install) start: Instant,
    pub(in crate::install) lockfile_result: Option<LockfileFastPath>,
    pub(in crate::install) arc_client: Arc<RegistryClient>,
    pub(in crate::install) install_accounting: ManagedInstallAccounting,
    pub(in crate::install) route_table: RouteTable,
    pub(in crate::install) project_dir: &'a Path,
    pub(in crate::install) lockfile_path: &'a Path,
    pub(in crate::install) current_importer_snapshot: &'a lpm_lockfile::ImporterSnapshot,
    pub(in crate::install) catalog_resolutions: &'a [lpm_workspace::CatalogProtocolResolution],
    pub(in crate::install) dependency_catalog_resolution_count: usize,
    pub(in crate::install) overrides_changed: bool,
    pub(in crate::install) workspace_root_provider_state_changed: bool,
    pub(in crate::install) deps: &'a mut HashMap<String, String>,
    pub(in crate::install) pkg: &'a lpm_workspace::PackageJson,
    pub(in crate::install) requested_add_count: Option<usize>,
    pub(in crate::install) json_output: bool,
    pub(in crate::install) requested_v2_mode: bool,
    pub(in crate::install) v2_workspace_root_pre_resolve: &'a V2WorkspaceRootPreResolveResult,
    pub(in crate::install) promoted_workspace_registry_roots: &'a HashSet<String>,
    pub(in crate::install) workspace_member_deps: &'a mut Vec<WorkspaceMemberLink>,
    pub(in crate::install) all_workspace_members: &'a [WorkspaceMemberLink],
    pub(in crate::install) local_override_targets: &'a [LocalOverrideTarget],
    pub(in crate::install) store: PackageStore,
    pub(in crate::install) store_v2_handle: Option<Arc<lpm_store::v2::Store>>,
    pub(in crate::install) fetch_semaphore: Arc<Semaphore>,
    pub(in crate::install) fetch_extract_limiter: FetchExtractLimiter,
    pub(in crate::install) v2_streaming_lane: Arc<V2StreamingLane>,
    pub(in crate::install) fetch_coord: Arc<FetchCoordinator>,
    pub(in crate::install) gate_stats: Arc<GateStats>,
    pub(in crate::install) npm_firewall_mode: crate::npm_firewall_config::NpmFirewallMode,
    pub(in crate::install) npm_firewall_lookup_mode: NpmFirewallLookupMode,
    pub(in crate::install) npm_firewall_policy_profile:
        lpm_registry::client::NpmFirewallPolicyProfile,
    pub(in crate::install) npm_firewall_bypass: crate::firewall_bypass::FirewallBypassRules,
    pub(in crate::install) npm_firewall_chunk_size: usize,
    /// Where the streaming firewall check keeps each version a rule lifts
    /// once it releases it to download.
    pub(in crate::install) npm_firewall_released_bypasses: Arc<ReleasedFirewallBypasses>,
    pub(in crate::install) socket_firewall: super::super::socket_firewall::SocketFirewall,
    /// The integrities a lockfile recorded, which resolved packages and
    /// tarball/Git dependencies are held to before extraction.
    pub(in crate::install) locked_integrities: Option<&'a LockedIntegrities>,
    /// Already-parsed lockfile from pre-install validation, used lazily to
    /// build `Recorded` integrity pins only when lockfile replay misses.
    pub(in crate::install) validated_lockfile: Option<&'a lpm_lockfile::Lockfile>,
    /// Whether tarballs wait for the checks that run after resolution, as
    /// policy extensions and a migrated lockfile's recorded integrities
    /// require, rather than downloading while it runs.
    pub(in crate::install) tarball_prefetch_held: bool,
    pub(in crate::install) force: bool,
    pub(in crate::install) bypass_lockfile_reuse: bool,
    pub(in crate::install) pin_unchanged_locked_roots: bool,
    pub(in crate::install) is_update: bool,
    pub(in crate::install) skip_tarball_prefetch: bool,
    pub(in crate::install) offline: bool,
    pub(in crate::install) omit_policy: InstallOmitPolicy,
    pub(in crate::install) root_optional_dependency_names: &'a HashSet<String>,
    pub(in crate::install) production_dependency_names: &'a HashSet<String>,
    /// The project's own workspace peers linked to their members.
    pub(in crate::install) own_peer_links: &'a [WorkspaceMemberLink],
    /// Unshadowed required registry `peerDependencies` declared by the project itself.
    pub(in crate::install) own_required_registry_peers: &'a HashMap<String, String>,
    pub(in crate::install) pubgrub_opt_out: bool,
    pub(in crate::install) auto_install_peers: bool,
    pub(in crate::install) resolver_policy: lpm_resolver::ResolverPolicy,
    pub(in crate::install) resolver_min_age_secs: u64,
    pub(in crate::install) override_set: OverrideSet,
    pub(in crate::install) strict_peer_dependencies: bool,
    pub(in crate::install) peer_conflict_auto_isolation_allowed: bool,
    pub(in crate::install) configured_linker_mode: lpm_linker::LinkerMode,
    pub(in crate::install) auto_isolated_peer_conflicts: bool,
    pub(in crate::install) linker_mode: lpm_linker::LinkerMode,
    pub(in crate::install) strict_integrity: bool,
    pub(in crate::install) verify_registry_signatures: bool,
    pub(in crate::install) streaming_fetch: bool,
    pub(in crate::install) needs_packages_for_lockfile: bool,
    pub(in crate::install) has_patches: bool,
    pub(in crate::install) dependency_engine_policy:
        Arc<crate::engine_check::DependencyEnginePolicy>,
}

pub(in crate::install) struct OnlineResolutionPhaseResult {
    pub(in crate::install) packages: Vec<InstallPackage>,
    pub(in crate::install) packages_for_lockfile: Option<Vec<InstallPackage>>,
    pub(in crate::install) resolve_ms: u128,
    pub(in crate::install) used_lockfile: bool,
    pub(in crate::install) platform_skipped: usize,
    pub(in crate::install) latest_versions: HashMap<String, String>,
    pub(in crate::install) applied_overrides: Vec<OverrideHit>,
    pub(in crate::install) peer_conflicts: Vec<lpm_resolver::PeerConflictReport>,
    pub(in crate::install) peer_warnings: Vec<PeerWarning>,
    pub(in crate::install) workspace_root_peer_providers_fingerprint: Option<String>,
    pub(in crate::install) ambient_peer_installs_for_lockfile: Vec<String>,
    pub(in crate::install) removed_peers_for_lockfile:
        std::collections::BTreeMap<lpm_common::PackageInstanceId, Vec<String>>,
    pub(in crate::install) spec_tracker: SpeculativeKeyTracker,
    pub(in crate::install) speculation_join: Option<SpeculationJoin>,
    pub(in crate::install) fetch_overlap_join: Option<FetchOverlapJoin>,
    pub(in crate::install) npm_firewall_preflight_join: Option<NpmFirewallPreflightJoin>,
    /// The Socket.dev firewall the selected versions streamed through, when
    /// they did.
    pub(in crate::install) socket_firewall_gate: Option<super::super::socket_firewall::SocketGate>,
    pub(in crate::install) post_firewall_fetch_overlap_allowed: bool,
    pub(in crate::install) resolved_with: &'static str,
    pub(in crate::install) streaming_metrics: lpm_resolver::StreamingBfsMetrics,
    pub(in crate::install) initial_batch_ms: u128,
    pub(in crate::install) resolver_stage_timing: lpm_resolver::StageTiming,
    pub(in crate::install) fast_path_lockfile: Option<Arc<lpm_lockfile::Lockfile>>,
    pub(in crate::install) lockfile_peer_context_authoritative: bool,
    pub(in crate::install) obsolete_binary_lockfile: bool,
    pub(in crate::install) verified_local_archives: HashMap<PathBuf, (u64, std::time::SystemTime)>,
    pub(in crate::install) fresh_non_registry_materialized: HashSet<String>,
    pub(in crate::install) wf_setup_ms: u128,
    pub(in crate::install) wf_resolve_end_ms: u128,
    pub(in crate::install) auto_isolated_peer_conflicts: bool,
    pub(in crate::install) linker_mode: lpm_linker::LinkerMode,
    /// Must finish before the install changes the project.
    pub(in crate::install) deferred_engine_check: Option<DeferredEngineCheck>,
    /// Scoped RAII handle when this install started a link-preclone session.
    pub(in crate::install) link_preclone_guard: Option<lpm_store::v2::LinkPrecloneSessionGuard>,
    /// Lazily constructed recorded integrity pins when replay missed.
    pub(in crate::install) lazy_locked_integrities: Option<Arc<LockedIntegrities>>,
    /// Store-miss empty-deps remote tarball keys from lockfile replay.
    pub(in crate::install) unverified_empty_deps_remote_tarballs: HashSet<String>,
}

/// A resolution and the workspace union release it keeps alive. Fields drop
/// in declaration order, so on every path the result, and with it this
/// importer's hold on the union's metadata, goes before the release whose
/// last drop trims the allocator.
struct HeldResolution {
    result: lpm_resolver::ResolveResult,
    _union_release: Option<Arc<workspace_resolution::UnionMetadataRelease>>,
}

pub(in crate::install) async fn run_online_resolution_phase(
    input: OnlineResolutionPhaseInput<'_>,
) -> Result<OnlineResolutionPhaseResult, LpmError> {
    let OnlineResolutionPhaseInput {
        start,
        lockfile_result,
        arc_client,
        install_accounting,
        route_table,
        project_dir,
        lockfile_path,
        current_importer_snapshot,
        catalog_resolutions,
        dependency_catalog_resolution_count,
        overrides_changed,
        workspace_root_provider_state_changed,
        deps,
        pkg,
        requested_add_count,
        json_output,
        requested_v2_mode,
        v2_workspace_root_pre_resolve,
        promoted_workspace_registry_roots,
        workspace_member_deps,
        all_workspace_members,
        local_override_targets,
        store,
        store_v2_handle,
        fetch_semaphore,
        fetch_extract_limiter,
        v2_streaming_lane,
        fetch_coord,
        gate_stats,
        npm_firewall_mode,
        npm_firewall_lookup_mode,
        npm_firewall_policy_profile,
        npm_firewall_bypass,
        npm_firewall_chunk_size,
        npm_firewall_released_bypasses,
        socket_firewall,
        locked_integrities,
        validated_lockfile,
        tarball_prefetch_held,
        force,
        bypass_lockfile_reuse,
        pin_unchanged_locked_roots,
        is_update,
        skip_tarball_prefetch,
        offline,
        omit_policy,
        root_optional_dependency_names,
        production_dependency_names,
        own_peer_links,
        own_required_registry_peers,
        pubgrub_opt_out,
        auto_install_peers,
        resolver_policy,
        resolver_min_age_secs,
        override_set,
        strict_peer_dependencies,
        peer_conflict_auto_isolation_allowed,
        configured_linker_mode,
        auto_isolated_peer_conflicts,
        linker_mode,
        strict_integrity,
        verify_registry_signatures,
        streaming_fetch,
        needs_packages_for_lockfile,
        has_patches,
        dependency_engine_policy,
    } = input;

    // Start probing `node --version` eagerly on lockfile replays that carry
    // host-platform-compatible optional engine-constrained packages so the
    // version is ready before `dependency_engine_check_timing` when `node`
    // responds quickly, while skipping the probe under `--omit=optional` or
    // when only foreign-platform optional packages declare `engines.node`.
    let eager_node_probe = lockfile_result
        .as_ref()
        .filter(|lockfile| {
            should_eagerly_probe_node_runtime(
                &lockfile.packages,
                omit_policy.optional,
                dependency_engine_policy.as_ref(),
            )
        })
        .map(|_| {
            let policy = Arc::clone(&dependency_engine_policy);
            tokio::task::spawn_blocking(move || {
                let _ = policy.resolved_node_runtime_fingerprint();
            })
        });

    // Workspace and `link:` dependencies install nothing from a registry, so
    // an install of only those asks for no verdicts.
    if lockfile_result.is_none()
        && deps.values().any(|raw| {
            !matches!(
                lpm_resolver::Specifier::parse(raw),
                Ok(lpm_resolver::Specifier::Workspace(_) | lpm_resolver::Specifier::Link { .. })
            )
        })
    {
        warm_npm_firewall_connection(&arc_client, npm_firewall_mode, offline);
    }

    let direct_registry_root_names: HashSet<String> = deps
        .iter()
        .filter(|(name, raw)| {
            !promoted_workspace_registry_roots.contains(name.as_str())
                && matches!(
                    lpm_resolver::Specifier::parse(raw),
                    Ok(lpm_resolver::Specifier::SemverRange(_)
                        | lpm_resolver::Specifier::NpmAlias { .. })
                )
        })
        .map(|(name, _)| name.clone())
        .collect();

    // Build `Recorded` locked integrities lazily only on replay miss (and not
    // under `--force`, which explicitly refreshes recorded pins; migrated
    // lockfiles stay enforced via `locked_integrities`).
    let lazy_locked_integrities =
        if !force && lockfile_result.is_none() && locked_integrities.is_none() {
            if let Some(ws_pins) =
                super::super::workspace_lockfile::lazy_recorded_locked_integrities()?
            {
                Some(ws_pins)
            } else if let Some(lockfile) = validated_lockfile {
                LockedIntegrities::from_recorded_lockfile(lockfile)?
            } else {
                None
            }
        } else {
            None
        };
    let effective_locked_integrities = locked_integrities.or(lazy_locked_integrities.as_deref());
    let needs_packages_for_lockfile =
        needs_packages_for_lockfile || effective_locked_integrities.is_some();

    let NonRegistryPreResolveResult {
        install_pkgs: tarball_url_install_pkgs,
        source_deps: mut non_registry_source_deps,
        additional_workspace_links,
        mut optional_registry_roots,
        resolved_git_sources,
        fresh_non_registry_materialized,
        socket_precheck,
    } = if lockfile_result.is_some() {
        NonRegistryPreResolveResult {
            install_pkgs: Vec::new(),
            source_deps: HashMap::new(),
            additional_workspace_links: Vec::new(),
            optional_registry_roots: v2_workspace_root_pre_resolve
                .optional_registry_roots
                .clone(),
            resolved_git_sources: HashMap::new(),
            fresh_non_registry_materialized: HashSet::new(),
            socket_precheck: None,
        }
    } else {
        if bypass_lockfile_reuse
            && pin_unchanged_locked_roots
            && let Some(pinned) = pin_unchanged_locked_roots_from_lockfile(lockfile_path, deps)
        {
            *deps = pinned;
        } else if should_pin_unchanged_locked_git_roots(force, is_update)
            && let Some(pinned) = pin_unchanged_locked_git_roots_from_lockfile(lockfile_path, deps)
        {
            *deps = pinned;
        }
        let changed_manifest_tarballs =
            super::super::locked_integrity::changed_manifest_tarball_urls(
                deps,
                validated_lockfile,
                effective_locked_integrities,
            );
        pre_resolve_non_registry_deps_with_optional_registry_roots(
            &arc_client,
            &store,
            store_v2_handle.as_deref(),
            project_dir,
            deps,
            json_output,
            strict_integrity,
            all_workspace_members,
            &v2_workspace_root_pre_resolve.optional_registry_roots,
            &v2_workspace_root_pre_resolve.promoted_git_root_names,
            auto_install_peers,
            resolver_policy.block_exotic_subdeps(),
            effective_locked_integrities,
            &changed_manifest_tarballs,
            &TarballFirewalls {
                npm: Some(NpmFirewallPrecheck {
                    mode: npm_firewall_mode,
                    lookup_mode: npm_firewall_lookup_mode,
                    policy_profile: npm_firewall_policy_profile,
                    bypass: &npm_firewall_bypass,
                    client: &arc_client,
                    force,
                    released_bypasses: &npm_firewall_released_bypasses,
                }),
                socket: &socket_firewall,
            },
        )
        .await?
    };
    let mut bound_v2_source_deps = (!resolved_git_sources.is_empty()).then(|| {
        let mut source_deps = v2_workspace_root_pre_resolve.source_deps.clone();
        bind_resolved_git_source_dependencies(&mut source_deps, &resolved_git_sources);
        source_deps
    });

    merge_workspace_member_links(
        workspace_member_deps,
        additional_workspace_links.into_iter().chain(
            v2_workspace_root_pre_resolve
                .additional_workspace_links
                .iter()
                .cloned(),
        ),
    );
    if omit_policy.optional {
        filter_optional_workspace_member_links(workspace_member_deps);
    }
    enforce_required_workspace_member_engines(
        workspace_member_deps,
        dependency_engine_policy.as_ref(),
    )?;

    let spec_tracker = SpeculativeKeyTracker::new(TimingDetailMode::from_env());
    let fetch_coord: Arc<FetchCoordinator> = fetch_coord;
    let mut speculation_join: Option<SpeculationJoin> = None;
    let mut fetch_overlap_join: Option<FetchOverlapJoin> = None;
    let mut link_preclone_guard: Option<lpm_store::v2::LinkPrecloneSessionGuard> = None;
    let mut npm_firewall_preflight_join: Option<NpmFirewallPreflightJoin> = None;
    let mut socket_firewall_gate: Option<super::super::socket_firewall::SocketGate> = None;
    // Nothing downloads ahead of the Socket.dev firewall: speculation and the
    // paths below that can't stream through its gate wait for it instead.
    let socket_active = socket_firewall.is_active();
    let mut post_firewall_fetch_overlap_allowed = false;
    let mut resolved_with: &'static str = "greedy-fusion";
    let streaming_metrics = lpm_resolver::StreamingBfsMetrics::new();
    let mut initial_batch_ms: u128 = 0;
    let mut resolver_stage_timing = lpm_resolver::StageTiming::default();
    let mut fast_path_lockfile: Option<Arc<lpm_lockfile::Lockfile>> = None;
    let mut unverified_empty_deps_remote_tarballs: HashSet<String> = HashSet::new();
    let mut lockfile_peer_context_authoritative = false;
    let mut obsolete_binary_lockfile = false;
    let mut verified_local_archives = HashMap::new();
    let wf_setup_ms = start.elapsed().as_millis();
    let mut applied_overrides: Vec<OverrideHit> = Vec::new();
    let mut peer_conflicts: Vec<lpm_resolver::PeerConflictReport> = Vec::new();
    let mut peer_warnings: Vec<PeerWarning> = Vec::new();
    // The packages the resolver produced, by `install_pkg_key`: the only
    // providers its peer warnings can name.
    let mut resolver_providers: HashSet<String> = HashSet::new();
    let mut ambient_peer_installs_for_lockfile: Vec<String>;
    let mut removed_peers_for_lockfile =
        std::collections::BTreeMap::<lpm_common::PackageInstanceId, Vec<String>>::new();
    let mut auto_isolated_peer_conflicts = auto_isolated_peer_conflicts;
    let mut linker_mode = linker_mode;
    let resolve_ahead = workspace_resolution::active();
    let mut synthetic_override_roots: HashSet<String> = HashSet::new();
    let mut v2_resolve_cache: Option<
        Arc<HashMap<lpm_resolver::CanonicalKey, Arc<lpm_resolver::CachedPackageInfo>>>,
    > = None;

    let (mut packages, resolve_ms, used_lockfile, mut platform_skipped, latest_versions) =
        match lockfile_result {
            Some(fast_path) => {
                if !json_output {
                    output::info_line(crate::install_ui::terminal_line!(
                        "Using lockfile ({} packages)",
                        install_ui::bold(&fast_path.packages.len().to_string())
                    ));
                }
                lockfile_peer_context_authoritative = fast_path.lockfile.metadata.lockfile_version
                    >= MIN_LOCKFILE_VERSION_WITH_AUTHORITATIVE_PEER_STATE;
                ambient_peer_installs_for_lockfile =
                    fast_path.lockfile.ambient_peer_installs.clone();
                removed_peers_for_lockfile = fast_path.lockfile.removed_peers.clone();
                fast_path_lockfile = Some(fast_path.lockfile);
                unverified_empty_deps_remote_tarballs =
                    fast_path.unverified_empty_deps_remote_tarballs;
                obsolete_binary_lockfile = fast_path.obsolete_binary_lockfile;
                verified_local_archives = fast_path.verified_local_archives;
                (fast_path.packages, 0u128, true, 0usize, HashMap::new())
            }
            None => {
                debug_assert!(
                    registry_resolver_roots_are_eligible(deps),
                    "non-registry dependency reached the resolver-root boundary"
                );
                let mut constrained_deps = root_versions::constrain(project_dir, deps)?;
                let speculation_enabled = !(resolve_ahead
                    || force
                    || skip_tarball_prefetch
                    || omit_policy.optional
                    || npm_firewall_mode.disables_tarball_prefetch()
                    || tarball_prefetch_held
                    || socket_active);
                let speculation_deps: HashMap<String, String> = if speculation_enabled {
                    constrained_deps
                        .iter()
                        .filter(|(name, _)| {
                            (!omit_policy.dev || production_dependency_names.contains(*name))
                                && (!omit_policy.optional
                                    || !root_optional_dependency_names.contains(*name))
                        })
                        .map(|(name, range)| (name.clone(), range.clone()))
                        .collect()
                } else {
                    HashMap::new()
                };
                let resolve_start = Instant::now();
                let fusion_disabled = std::env::var("LPM_GREEDY_FUSION").as_deref() == Ok("0");
                let fusion_enabled_local = !pubgrub_opt_out && !fusion_disabled;

                resolved_with = if pubgrub_opt_out {
                    "pubgrub"
                } else if fusion_disabled {
                    "greedy"
                } else {
                    "greedy-fusion"
                };

                let incremental_attempt = if fusion_enabled_local && !bypass_lockfile_reuse {
                    let fetch_overlap_allowed_local = !skip_tarball_prefetch
                        && fetch_overlap_enabled(
                            fusion_enabled_local,
                            force,
                            omit_policy.dev || omit_policy.optional,
                        );
                    let preflight_disables_tarball_prefetch = npm_firewall_mode
                        .disables_tarball_prefetch()
                        || tarball_prefetch_held
                        || socket_active;
                    let fetch_overlap_downloads_during_resolve = fetch_overlap_allowed_local
                        && !resolve_ahead
                        && !preflight_disables_tarball_prefetch;
                    let incremental_npm_fanout = positive_usize_env_or_default(
                        "LPM_NPM_FANOUT",
                        default_fusion_npm_fanout(
                            fetch_overlap_downloads_during_resolve,
                            resolver_min_age_secs,
                        ),
                    );
                    Some(
                        super::incremental::try_incremental_resolution(
                            super::incremental::IncrementalResolutionInput {
                                lockfile_path,
                                current_importer_snapshot,
                                catalog_resolutions,
                                dependency_catalog_resolution_count,
                                constrained_deps: &constrained_deps,
                                optional_registry_roots: &optional_registry_roots,
                                own_required_registry_peers,
                                pkg,
                                arc_client: &arc_client,
                                route_table: &route_table,
                                gate_stats: &gate_stats,
                                store_v2_handle: store_v2_handle.as_ref(),
                                override_set: &override_set,
                                overrides_changed,
                                workspace_root_provider_state_changed,
                                force,
                                verify_registry_signatures,
                                auto_install_peers,
                                strict_peer_dependencies,
                                resolver_min_age_secs,
                                resolver_policy: &resolver_policy,
                                npm_fanout: incremental_npm_fanout,
                                locked_integrities: effective_locked_integrities,
                                tarball_url_install_pkgs: &tarball_url_install_pkgs,
                                v2_workspace_root_pre_resolve,
                                non_registry_source_deps: &non_registry_source_deps,
                                promoted_workspace_registry_roots,
                                workspace_member_deps,
                            },
                        )
                        .await?,
                    )
                } else {
                    None
                };

                match incremental_attempt {
                    Some(super::incremental::IncrementalResolutionAttempt::Hit(outcome)) => {
                        let fetch_overlap_allowed_local = !skip_tarball_prefetch
                            && fetch_overlap_enabled(
                                fusion_enabled_local,
                                force,
                                omit_policy.dev || omit_policy.optional,
                            );
                        if fetch_overlap_allowed_local
                            && (npm_firewall_mode.disables_tarball_prefetch()
                                || tarball_prefetch_held
                                || socket_active
                                || resolve_ahead)
                        {
                            post_firewall_fetch_overlap_allowed = true;
                        }
                        let ms = resolve_start.elapsed().as_millis();
                        resolver_stage_timing = outcome.resolver_stage_timing;
                        ambient_peer_installs_for_lockfile = outcome.ambient_peer_installs;
                        peer_warnings = outcome.peer_warnings;
                        resolver_providers = outcome.resolver_providers;
                        (
                            outcome.packages,
                            ms,
                            false,
                            outcome.platform_skipped,
                            outcome.latest_versions,
                        )
                    }
                    other => {
                        let reused_delta_cache = match other {
                            Some(super::incremental::IncrementalResolutionAttempt::Fallback {
                                reused_cache,
                            }) => reused_cache,
                            _ => None,
                        };
                        let workspace_specs = if auto_install_peers {
                            workspace_dependency_specs(project_dir)
                        } else {
                            None
                        };
                        let mut promoted_source_parents: HashMap<
                            String,
                            Vec<(String, Option<lpm_resolver::NpmVersion>)>,
                        > = HashMap::new();
                        let has_source_parents = !tarball_url_install_pkgs.is_empty()
                            || !v2_workspace_root_pre_resolve.install_pkgs.is_empty();
                        if has_source_parents && !override_set.is_empty() {
                            let source_pkg_by_source: HashMap<
                                String,
                                (String, Option<lpm_resolver::NpmVersion>),
                            > = tarball_url_install_pkgs
                                .iter()
                                .chain(v2_workspace_root_pre_resolve.install_pkgs.iter())
                                .map(|p| {
                                    (
                                        p.source.clone(),
                                        (
                                            p.name.clone(),
                                            lpm_resolver::NpmVersion::parse(&p.version).ok(),
                                        ),
                                    )
                                })
                                .collect();
                            if !override_set.split_targets().is_empty() {
                                let mut source_dep_consumers: HashMap<String, usize> =
                                    HashMap::new();
                                let mut source_peer_consumers: HashMap<String, usize> =
                                    HashMap::new();
                                let v2_source_deps_ref = bound_v2_source_deps
                                    .as_ref()
                                    .unwrap_or(&v2_workspace_root_pre_resolve.source_deps);
                                for sdep in non_registry_source_deps
                                    .values()
                                    .chain(v2_source_deps_ref.values())
                                    .flatten()
                                {
                                    if matches!(sdep.kind, DepKind::Registry)
                                        && sdep
                                            .registry_root
                                            .as_deref()
                                            .is_none_or(|k| k.starts_with(LPM_LOCAL_ROOT_PREFIX))
                                        && sdep.auto_install
                                    {
                                        match sdep.role {
                                            SourceDepRole::Dependency => {
                                                *source_dep_consumers
                                                    .entry(sdep.local_name.clone())
                                                    .or_insert(0) += 1;
                                            }
                                            SourceDepRole::Peer => {
                                                *source_peer_consumers
                                                    .entry(sdep.local_name.clone())
                                                    .or_insert(0) += 1;
                                            }
                                        }
                                    }
                                }
                                let mut split_shared_names: HashSet<String> = HashSet::new();
                                let mut split_source_map = |source_map: &mut HashMap<
                                    String,
                                    Vec<SourceDep>,
                                >| {
                                    let mut sorted_sources: Vec<String> =
                                        source_map.keys().cloned().collect();
                                    sorted_sources.sort();
                                    for source in &sorted_sources {
                                        let Some((parent_name, parent_ver)) =
                                            source_pkg_by_source.get(source)
                                        else {
                                            continue;
                                        };
                                        if let Some(sdeps) = source_map.get_mut(source) {
                                            for sdep in sdeps.iter_mut() {
                                                let existing_local_root = sdep
                                                    .registry_root
                                                    .as_deref()
                                                    .filter(|k| {
                                                        k.starts_with(LPM_LOCAL_ROOT_PREFIX)
                                                    })
                                                    .map(str::to_string);
                                                if !matches!(sdep.kind, DepKind::Registry)
                                                    || !matches!(
                                                        sdep.role,
                                                        SourceDepRole::Dependency
                                                    )
                                                    || (sdep.registry_root.is_some()
                                                        && existing_local_root.is_none())
                                                {
                                                    continue;
                                                }
                                                let alias = lpm_resolver::ranges::parse_npm_alias(
                                                    &sdep.raw_spec,
                                                );
                                                let target_name = alias
                                                    .as_ref()
                                                    .map_or(sdep.local_name.as_str(), |a| {
                                                        a.target.as_str()
                                                    });
                                                if !override_set
                                                    .split_targets()
                                                    .contains(target_name)
                                                {
                                                    continue;
                                                }
                                                let parent_matches_path_override =
                                                    override_set.entries().any(|entry| {
                                                        matches!(
                                                            &entry.selector,
                                                            lpm_resolver::OverrideSelector::Path {
                                                                parent,
                                                                parent_range,
                                                                name,
                                                                ..
                                                            } if name == target_name
                                                                && parent == parent_name
                                                                && parent_range.as_ref().is_none_or(
                                                                    |pr| {
                                                                        parent_ver
                                                                            .as_ref()
                                                                            .is_some_and(|pv| {
                                                                                pr.satisfies(pv)
                                                                            })
                                                                    }
                                                                )
                                                        )
                                                    });
                                                if !parent_matches_path_override {
                                                    if let Some(local_key) = existing_local_root
                                                        && alias.is_none()
                                                        && direct_registry_root_names
                                                            .contains(&sdep.local_name)
                                                        && (sdep.raw_spec.trim() == "*"
                                                            || deps
                                                                .get(&sdep.local_name)
                                                                .map(String::as_str)
                                                                == Some(sdep.raw_spec.as_str()))
                                                    {
                                                        deps.remove(&local_key);
                                                        constrained_deps.remove(&local_key);
                                                        sdep.registry_root = None;
                                                    }
                                                    continue;
                                                }
                                                if let Some(local_key) = existing_local_root {
                                                    split_shared_names
                                                        .insert(sdep.local_name.clone());
                                                    synthetic_override_roots.insert(local_key);
                                                    continue;
                                                }
                                                let has_other_dep_consumer =
                                                    direct_registry_root_names
                                                        .contains(&sdep.local_name)
                                                        || source_dep_consumers
                                                            .get(&sdep.local_name)
                                                            .copied()
                                                            .unwrap_or(0)
                                                            > 1;
                                                let has_peer_consumer = source_peer_consumers
                                                    .get(&sdep.local_name)
                                                    .copied()
                                                    .unwrap_or(0)
                                                    > 0;
                                                if !(has_other_dep_consumer || has_peer_consumer) {
                                                    continue;
                                                }
                                                use sha2::{Digest, Sha256};
                                                let digest = Sha256::digest(
                                                    format!(
                                                        "{source}\0{}\0{}",
                                                        sdep.local_name, sdep.raw_spec
                                                    )
                                                    .as_bytes(),
                                                );
                                                let base = format!(
                                                    "{}{}",
                                                    LPM_SOURCE_OVERRIDE_ROOT_PREFIX,
                                                    hex::encode(digest)
                                                );
                                                let mut key = base.clone();
                                                let mut suffix = 0usize;
                                                while constrained_deps.contains_key(&key) {
                                                    suffix += 1;
                                                    key = format!("{base}-{suffix}");
                                                }
                                                let request = if alias.is_some() {
                                                    sdep.raw_spec.clone()
                                                } else {
                                                    format!(
                                                        "npm:{}@{}",
                                                        sdep.local_name, sdep.raw_spec
                                                    )
                                                };
                                                deps.insert(key.clone(), request.clone());
                                                constrained_deps.insert(key.clone(), request);
                                                split_shared_names.insert(sdep.local_name.clone());
                                                synthetic_override_roots.insert(key.clone());
                                                sdep.registry_root = Some(key);
                                            }
                                        }
                                    }
                                };
                                if !non_registry_source_deps.is_empty() {
                                    split_source_map(&mut non_registry_source_deps);
                                }
                                let v2_source_deps_for_check = bound_v2_source_deps
                                    .as_ref()
                                    .unwrap_or(&v2_workspace_root_pre_resolve.source_deps);
                                let v2_has_split_candidate =
                                    v2_source_deps_for_check.values().flatten().any(|sdep| {
                                        if !matches!(sdep.kind, DepKind::Registry)
                                            || !matches!(sdep.role, SourceDepRole::Dependency)
                                            || sdep.registry_root.as_deref().is_some_and(|k| {
                                                !k.starts_with(LPM_LOCAL_ROOT_PREFIX)
                                            })
                                        {
                                            return false;
                                        }
                                        let alias =
                                            lpm_resolver::ranges::parse_npm_alias(&sdep.raw_spec);
                                        let target_name =
                                            alias.as_ref().map_or(sdep.local_name.as_str(), |a| {
                                                a.target.as_str()
                                            });
                                        override_set.split_targets().contains(target_name)
                                    });
                                if v2_has_split_candidate {
                                    let v2_map = bound_v2_source_deps.get_or_insert_with(|| {
                                        v2_workspace_root_pre_resolve.source_deps.clone()
                                    });
                                    split_source_map(v2_map);
                                }
                                if !split_shared_names.is_empty() {
                                    let v2_source_deps_ref = bound_v2_source_deps
                                        .as_ref()
                                        .unwrap_or(&v2_workspace_root_pre_resolve.source_deps);
                                    let mut sorted_v2_sources: Vec<&String> =
                                        v2_source_deps_ref.keys().collect();
                                    sorted_v2_sources.sort();
                                    let mut sorted_non_reg_sources: Vec<&String> =
                                        non_registry_source_deps.keys().collect();
                                    sorted_non_reg_sources.sort();
                                    for shared_name in split_shared_names {
                                        if direct_registry_root_names.contains(&shared_name) {
                                            continue;
                                        }
                                        let mut has_surviving_local_root_dep = false;
                                        let mut surviving_dep_spec: Option<String> = None;
                                        let mut surviving_peer_spec: Option<String> = None;
                                        let mut scan_surviving = |sdeps: &[SourceDep]| {
                                            for sdep in sdeps {
                                                if sdep.local_name == shared_name
                                                    && matches!(sdep.kind, DepKind::Registry)
                                                    && sdep.auto_install
                                                {
                                                    if let Some(root_key) =
                                                        sdep.registry_root.as_deref()
                                                    {
                                                        if matches!(
                                                            sdep.role,
                                                            SourceDepRole::Dependency
                                                        ) && !sdep.optional
                                                            && !synthetic_override_roots
                                                                .contains(root_key)
                                                            && constrained_deps
                                                                .contains_key(root_key)
                                                        {
                                                            has_surviving_local_root_dep = true;
                                                        }
                                                    } else {
                                                        match sdep.role {
                                                            SourceDepRole::Dependency
                                                                if surviving_dep_spec.is_none() =>
                                                            {
                                                                surviving_dep_spec =
                                                                    Some(sdep.raw_spec.clone());
                                                            }
                                                            SourceDepRole::Peer
                                                                if surviving_peer_spec
                                                                    .is_none() =>
                                                            {
                                                                surviving_peer_spec =
                                                                    Some(sdep.raw_spec.clone());
                                                            }
                                                            _ => {}
                                                        }
                                                    }
                                                }
                                            }
                                        };
                                        for source in &sorted_v2_sources {
                                            if let Some(sdeps) = v2_source_deps_ref.get(*source) {
                                                scan_surviving(sdeps);
                                            }
                                        }
                                        for source in &sorted_non_reg_sources {
                                            if let Some(sdeps) =
                                                non_registry_source_deps.get(*source)
                                            {
                                                scan_surviving(sdeps);
                                            }
                                        }
                                        let surviving_spec = if surviving_dep_spec.is_some() {
                                            surviving_dep_spec
                                        } else if has_surviving_local_root_dep {
                                            None
                                        } else {
                                            surviving_peer_spec
                                        };
                                        if let Some(surviving_spec) = surviving_spec {
                                            deps.insert(
                                                shared_name.clone(),
                                                surviving_spec.clone(),
                                            );
                                            let mut single = HashMap::with_capacity(1);
                                            single.insert(shared_name.clone(), surviving_spec);
                                            let constrained =
                                                root_versions::constrain(project_dir, &single)?;
                                            if let Some(spec) = constrained.get(&shared_name) {
                                                constrained_deps
                                                    .insert(shared_name.clone(), spec.clone());
                                            }
                                        } else {
                                            deps.remove(&shared_name);
                                            constrained_deps.remove(&shared_name);
                                        }
                                    }
                                    let mut combined_optionality = registry_root_optionality(
                                        &v2_workspace_root_pre_resolve.install_pkgs,
                                        v2_source_deps_ref,
                                    );
                                    let non_reg_optionality = registry_root_optionality(
                                        &tarball_url_install_pkgs,
                                        &non_registry_source_deps,
                                    );
                                    combined_optionality
                                        .required
                                        .extend(non_reg_optionality.required);
                                    combined_optionality
                                        .optional
                                        .extend(non_reg_optionality.optional);
                                    optional_registry_roots = merge_optional_registry_roots(
                                        &direct_registry_root_names,
                                        root_optional_dependency_names,
                                        combined_optionality,
                                    );
                                    optional_registry_roots
                                        .retain(|name| constrained_deps.contains_key(name));
                                }
                            }
                            let v2_source_deps_ref = bound_v2_source_deps
                                .as_ref()
                                .unwrap_or(&v2_workspace_root_pre_resolve.source_deps);
                            for (source, sdeps) in non_registry_source_deps
                                .iter()
                                .chain(v2_source_deps_ref.iter())
                            {
                                if let Some((parent_name, parent_ver)) =
                                    source_pkg_by_source.get(source.as_str())
                                {
                                    for sdep in sdeps {
                                        if !matches!(sdep.kind, DepKind::Registry)
                                            || !sdep.auto_install
                                        {
                                            continue;
                                        }
                                        let dep_key = sdep
                                            .registry_root
                                            .as_deref()
                                            .unwrap_or(&sdep.local_name);
                                        if !direct_registry_root_names.contains(dep_key)
                                            && constrained_deps.contains_key(dep_key)
                                        {
                                            promoted_source_parents
                                                .entry(dep_key.to_string())
                                                .or_default()
                                                .push((parent_name.clone(), parent_ver.clone()));
                                        }
                                    }
                                }
                            }
                            for name in constrained_deps.keys() {
                                if !direct_registry_root_names.contains(name)
                                    && (promoted_workspace_registry_roots.contains(name)
                                        || synthetic_override_roots.contains(name))
                                {
                                    promoted_source_parents.entry(name.clone()).or_default();
                                }
                            }
                        }
                        for parents in promoted_source_parents.values_mut() {
                            parents.sort();
                            parents.dedup();
                        }
                        let promoted_non_direct_names: HashSet<String> = if resolver_policy
                            .resolution_mode()
                            == lpm_resolver::ResolutionMode::LowestDirect
                        {
                            constrained_deps
                                .keys()
                                .filter(|name| !direct_registry_root_names.contains(name.as_str()))
                                .cloned()
                                .collect()
                        } else {
                            HashSet::new()
                        };
                        let root_package_identity = pkg.name.as_deref().and_then(|name| {
                            let uniquely_seeded_workspace_member = all_workspace_members
                                .iter()
                                .filter(|m| m.name == name)
                                .count()
                                == 1;
                            if uniquely_seeded_workspace_member {
                                return None;
                            }
                            let ver = pkg.version.as_deref().unwrap_or("0.0.0");
                            lpm_resolver::NpmVersion::parse(ver)
                                .ok()
                                .map(|parsed| (name.to_string(), parsed))
                        });
                        let mut external_peer_providers: HashSet<String> = HashSet::new();
                        for (peer_name, raw_spec) in &pkg.peer_dependencies {
                            external_peer_providers.insert(peer_name.clone());
                            if let Ok(lpm_resolver::Specifier::NpmAlias { target, .. }) =
                                lpm_resolver::Specifier::parse(raw_spec)
                            {
                                external_peer_providers.insert(target);
                            }
                        }
                        for sdeps in non_registry_source_deps.values().chain(
                            bound_v2_source_deps
                                .as_ref()
                                .unwrap_or(&v2_workspace_root_pre_resolve.source_deps)
                                .values(),
                        ) {
                            for sdep in sdeps {
                                if sdep.role == SourceDepRole::Peer {
                                    external_peer_providers.insert(sdep.local_name.clone());
                                    if let Ok(lpm_resolver::Specifier::NpmAlias {
                                        target, ..
                                    }) = lpm_resolver::Specifier::parse(&sdep.raw_spec)
                                    {
                                        external_peer_providers.insert(target);
                                    }
                                }
                            }
                        }
                        let active_v2_source_deps = bound_v2_source_deps
                            .as_ref()
                            .unwrap_or(&v2_workspace_root_pre_resolve.source_deps);
                        let mut undeclared_names = promoted_workspace_registry_roots.clone();
                        for sdeps in non_registry_source_deps
                            .values()
                            .chain(active_v2_source_deps.values())
                        {
                            for sdep in sdeps {
                                if let Some(root_key) = &sdep.registry_root {
                                    undeclared_names.insert(root_key.clone());
                                }
                            }
                        }
                        for key in &synthetic_override_roots {
                            undeclared_names.insert(key.clone());
                        }
                        let mut own_peers: std::collections::BTreeMap<String, Vec<String>> =
                            std::collections::BTreeMap::new();
                        for (peer_name, spec) in own_required_registry_peers {
                            own_peers
                                .entry(peer_name.clone())
                                .or_default()
                                .push(spec.clone());
                        }
                        let mut sorted_source_deps: Vec<(&str, &[SourceDep])> =
                            non_registry_source_deps
                                .iter()
                                .chain(active_v2_source_deps.iter())
                                .map(|(source, sdeps)| (source.as_str(), sdeps.as_slice()))
                                .collect();
                        sorted_source_deps.sort_by_key(|(source, _)| *source);
                        let mut non_overridden_source_dep_names: HashSet<&str> = HashSet::new();
                        for (_, sdeps) in &sorted_source_deps {
                            for sdep in *sdeps {
                                if matches!(sdep.kind, DepKind::Registry)
                                    && matches!(sdep.role, SourceDepRole::Dependency)
                                    && !sdep.optional
                                    && sdep.auto_install
                                    && sdep.registry_root.as_deref().is_some_and(|key| {
                                        !synthetic_override_roots.contains(key)
                                            && constrained_deps.contains_key(key)
                                    })
                                {
                                    non_overridden_source_dep_names
                                        .insert(sdep.local_name.as_str());
                                }
                            }
                        }
                        for (_, sdeps) in sorted_source_deps {
                            for sdep in sdeps {
                                if matches!(sdep.kind, DepKind::Registry)
                                    && matches!(sdep.role, SourceDepRole::Peer)
                                    && !sdep.optional
                                    && !constrained_deps.contains_key(&sdep.local_name)
                                    && !non_overridden_source_dep_names
                                        .contains(sdep.local_name.as_str())
                                {
                                    let ranges =
                                        own_peers.entry(sdep.local_name.clone()).or_default();
                                    if !ranges.contains(&sdep.raw_spec) {
                                        ranges.push(sdep.raw_spec.clone());
                                    }
                                }
                            }
                        }
                        let mut resolver_root_dependencies =
                            lpm_resolver::RootDependencies::with_optional_names(
                                constrained_deps,
                                optional_registry_roots,
                            )
                            .with_workspace_specs(workspace_specs)
                            .with_undeclared_names(undeclared_names)
                            .with_promoted_source_parents(promoted_source_parents)
                            .with_promoted_non_direct_names(promoted_non_direct_names)
                            .with_external_peer_providers(external_peer_providers)
                            .with_own_peers(own_peers);
                        if let Some((ref name, ref version)) = root_package_identity {
                            resolver_root_dependencies = resolver_root_dependencies
                                .with_root_package(name.clone(), version.clone());
                        }

                        let (resolve_res, initial_batch_ms_measured, union_release): (
                            Result<lpm_resolver::ResolveResult, LpmError>,
                            u128,
                            Option<Arc<workspace_resolution::UnionMetadataRelease>>,
                        ) = if fusion_enabled_local {
                            let fetch_overlap_allowed_local = !skip_tarball_prefetch
                                && fetch_overlap_enabled(
                                    fusion_enabled_local,
                                    force,
                                    omit_policy.dev || omit_policy.optional,
                                );
                            let preflight_disables_tarball_prefetch = npm_firewall_mode
                                .disables_tarball_prefetch()
                                || tarball_prefetch_held;
                            let fetch_overlap_downloads_during_resolve = fetch_overlap_allowed_local
                                && !resolve_ahead
                                && !preflight_disables_tarball_prefetch;
                            if preflight_disables_tarball_prefetch && fetch_overlap_allowed_local {
                                post_firewall_fetch_overlap_allowed = true;
                            }
                            if resolve_ahead && fetch_overlap_allowed_local {
                                post_firewall_fetch_overlap_allowed = true;
                            }
                            let npm_fanout = positive_usize_env_or_default(
                                "LPM_NPM_FANOUT",
                                default_fusion_npm_fanout(
                                    fetch_overlap_downloads_during_resolve,
                                    resolver_min_age_secs,
                                ),
                            );
                            let speculation_permits = positive_usize_env_or_default(
                                ENV_FUSION_SPECULATION_PERMITS,
                                DEFAULT_FUSION_SPECULATION_PERMITS,
                            );

                            let workspace_members_index = (!all_workspace_members.is_empty())
                                .then(|| {
                                    crate::workspace_discovery_cache::active_workspace(project_dir)
                                        .and_then(|ws| workspace_member_index(Some(&ws)).ok())
                                        .filter(|index| {
                                            std::ptr::eq(
                                                index.members().as_ptr(),
                                                all_workspace_members.as_ptr(),
                                            ) && index.members().len()
                                                == all_workspace_members.len()
                                        })
                                })
                                .flatten();
                            let defer_union_cache = workspace_resolution::union_active()
                                && reused_delta_cache.is_none()
                                && (all_workspace_members.is_empty()
                                    || workspace_members_index.is_some());
                            let shared_cache: Option<lpm_resolver::SharedCache> =
                                if defer_union_cache {
                                    None
                                } else {
                                    let cache = reused_delta_cache
                                        .unwrap_or_else(|| Arc::new(dashmap::DashMap::new()));
                                    if let Some(index) = workspace_members_index.as_ref() {
                                        index.seed_resolver_cache(&cache, &override_set);
                                    } else {
                                        seed_workspace_resolver_cache(
                                            &cache,
                                            all_workspace_members,
                                            &override_set,
                                        );
                                    }
                                    if !local_override_targets.is_empty() {
                                        seed_local_override_targets_into_cache(
                                            &cache,
                                            local_override_targets,
                                            &override_set,
                                        );
                                    }
                                    Some(cache)
                                };
                            let (spec_tx, spawned_speculation) = if speculation_enabled {
                                let (spec_tx, spec_rx) = tokio::sync::mpsc::channel::<(
                                    String,
                                    SpeculativePackageMetadata,
                                )>(512);
                                let (dispatcher_handle, dispatcher_counters) =
                                    spawn_speculation_dispatcher(
                                        spec_rx,
                                        arc_client.clone(),
                                        route_table.clone(),
                                        store.clone(),
                                        fetch_semaphore.clone(),
                                        Some(Arc::new(Semaphore::new(speculation_permits))),
                                        fetch_coord.clone(),
                                        speculation_deps,
                                        override_set.clone(),
                                        resolver_policy.clone(),
                                        dependency_engine_policy.clone(),
                                        streaming_fetch.then(|| v2_streaming_lane.clone()),
                                        spec_tracker.clone(),
                                        store_v2_handle.clone(),
                                        fetch_extract_limiter.clone(),
                                        install_accounting,
                                    );
                                (
                                    Some(spec_tx),
                                    Some((dispatcher_handle, dispatcher_counters)),
                                )
                            } else {
                                (None, None)
                            };
                            let selected_package_fetch_overlap_allowed =
                                fetch_overlap_allowed_local && !tarball_prefetch_held;
                            let serialize_fetch_after_workspace_firewall =
                                resolve_ahead && npm_firewall_mode.disables_tarball_prefetch();
                            // Stops the Socket.dev gate once nothing more downloads:
                            // LPM Firewall's check blocked, or resolution failed.
                            let socket_gate_stop =
                                socket_active.then(tokio_util::sync::CancellationToken::new);
                            let selected_package_tx = if selected_package_fetch_overlap_allowed {
                                if serialize_fetch_after_workspace_firewall {
                                    None
                                } else if npm_firewall_mode.disables_tarball_prefetch()
                                    && !resolve_ahead
                                {
                                    let (selected_tx, selected_rx) =
                                        selected_package_channel(&fetch_semaphore);
                                    let (fetch_tx, fetch_rx) =
                                        selected_package_channel(&fetch_semaphore);
                                    fetch_overlap_join = Some(spawn_fetch_overlap_dispatcher(
                                        fetch_rx,
                                        arc_client.clone(),
                                        route_table.clone(),
                                        store.clone(),
                                        store_v2_handle.clone(),
                                        fetch_semaphore.clone(),
                                        fetch_coord.clone(),
                                        project_dir.to_path_buf(),
                                        gate_stats.clone(),
                                        fetch_extract_limiter.clone(),
                                        install_accounting,
                                        dependency_engine_policy.clone(),
                                        omit_policy.optional,
                                        streaming_fetch,
                                        streaming_fetch.then(|| v2_streaming_lane.clone()),
                                        1,
                                    ));
                                    // LPM Firewall's chunks stream during resolution;
                                    // the Socket.dev gate sits behind them, so its wait
                                    // for one request never delays LPM Firewall's.
                                    let fetch_tx = if socket_active {
                                        let (gated_tx, gated_rx) =
                                            selected_package_channel(&fetch_semaphore);
                                        socket_firewall_gate =
                                            Some(super::super::socket_firewall::spawn_gate(
                                                socket_firewall.clone(),
                                                gated_rx,
                                                fetch_tx,
                                                super::super::socket_firewall::GateContext {
                                                    route_table: route_table.clone(),
                                                    client: arc_client.clone(),
                                                    offline,
                                                    upstream_blocked: socket_gate_stop.clone(),
                                                },
                                                socket_precheck.as_ref(),
                                            ));
                                        gated_tx
                                    } else {
                                        fetch_tx
                                    };
                                    npm_firewall_preflight_join =
                                        Some(spawn_chunked_npm_firewall_preflight(
                                            selected_rx,
                                            fetch_tx,
                                            arc_client.clone(),
                                            NpmFirewallChunkedPreflightConfig {
                                                route_table: route_table.clone(),
                                                mode: npm_firewall_mode,
                                                lookup_mode: npm_firewall_lookup_mode,
                                                policy_profile: npm_firewall_policy_profile,
                                                bypass: npm_firewall_bypass.clone(),
                                                offline,
                                                chunk_size: npm_firewall_chunk_size,
                                                released_bypasses: npm_firewall_released_bypasses
                                                    .clone(),
                                                stopped: socket_gate_stop.clone(),
                                                pre_resolved: npm_firewall_packages(
                                                    &tarball_url_install_pkgs,
                                                    &route_table,
                                                    arc_client.as_ref(),
                                                    npm_firewall_lookup_mode,
                                                ),
                                            },
                                        ));
                                    Some(selected_tx)
                                } else if socket_active
                                    && workspace_resolution::fetch_overlap_hub_available(
                                        &route_table,
                                    )
                                {
                                    None
                                } else if let Some(hub) =
                                    workspace_resolution::fetch_overlap_hub_for_route(&route_table)
                                {
                                    let (tx, rx) = selected_package_channel(&fetch_semaphore);
                                    fetch_overlap_join =
                                        Some(spawn_workspace_fetch_overlap_dispatcher(
                                            hub,
                                            rx,
                                            arc_client.clone(),
                                            route_table.clone(),
                                            store.clone(),
                                            store_v2_handle.clone(),
                                            fetch_semaphore.clone(),
                                            fetch_coord.clone(),
                                            project_dir.to_path_buf(),
                                            gate_stats.clone(),
                                            fetch_extract_limiter.clone(),
                                            install_accounting,
                                            dependency_engine_policy.clone(),
                                            omit_policy.optional,
                                            streaming_fetch,
                                        ));
                                    Some(tx)
                                } else if resolve_ahead {
                                    None
                                } else {
                                    let (tx, rx) = selected_package_channel(&fetch_semaphore);
                                    let rx = if socket_active {
                                        let (gated_tx, gated_rx) =
                                            selected_package_channel(&fetch_semaphore);
                                        socket_firewall_gate =
                                            Some(super::super::socket_firewall::spawn_gate(
                                                socket_firewall.clone(),
                                                rx,
                                                gated_tx,
                                                super::super::socket_firewall::GateContext {
                                                    route_table: route_table.clone(),
                                                    client: arc_client.clone(),
                                                    offline,
                                                    upstream_blocked: socket_gate_stop.clone(),
                                                },
                                                socket_precheck.as_ref(),
                                            ));
                                        gated_rx
                                    } else {
                                        rx
                                    };
                                    fetch_overlap_join = Some(spawn_fetch_overlap_dispatcher(
                                        rx,
                                        arc_client.clone(),
                                        route_table.clone(),
                                        store.clone(),
                                        store_v2_handle.clone(),
                                        fetch_semaphore.clone(),
                                        fetch_coord.clone(),
                                        project_dir.to_path_buf(),
                                        gate_stats.clone(),
                                        fetch_extract_limiter.clone(),
                                        install_accounting,
                                        dependency_engine_policy.clone(),
                                        omit_policy.optional,
                                        streaming_fetch,
                                        streaming_fetch.then(|| v2_streaming_lane.clone()),
                                        fetch_overlap_min_selected(),
                                    ));
                                    Some(tx)
                                }
                            } else {
                                None
                            };
                            // Objects fetched while resolution runs are stored long
                            // before their link entries; copying them now keeps that
                            // copy out of the link phase.
                            if fetch_overlap_join.is_some()
                                && let Some(store) = store_v2_handle.as_ref()
                            {
                                match store.start_link_preclones_session() {
                                    Ok(guard) => link_preclone_guard = guard,
                                    Err(error) => {
                                        tracing::debug!(
                                            "link entry preclones unavailable: {error}"
                                        );
                                    }
                                }
                            }
                            // The selected versions' channel stays open until the
                            // outcome is known, and a failed resolution stops the
                            // gate before it closes: the guard drops first.
                            let held_selected_tx =
                                socket_gate_stop.as_ref().and(selected_package_tx.clone());
                            let resolution_failed = socket_gate_stop
                                .clone()
                                .map(tokio_util::sync::CancellationToken::drop_guard);
                            if socket_active
                                && socket_firewall_gate.is_none()
                                && fetch_overlap_allowed_local
                            {
                                post_firewall_fetch_overlap_allowed = true;
                            }
                            let union_result = workspace_resolution::resolve_workspace_union(
                                workspace_resolution::WorkspaceUnionRequest {
                                    project_dir: project_dir.to_path_buf(),
                                    omit_policy_is_default: omit_policy.is_default(),
                                    has_patches,
                                    dependency_engine_policy: Arc::clone(&dependency_engine_policy),
                                    client: arc_client.clone(),
                                    root_dependencies: resolver_root_dependencies.clone(),
                                    overrides: override_set.clone(),
                                    route_table: route_table.clone(),
                                    npm_fanout,
                                    shared_cache: shared_cache.clone(),
                                    workspace_members: workspace_members_index.clone(),
                                    local_override_targets: local_override_targets.to_vec(),
                                    auto_install_peers,
                                    include_optional_dependencies: true,
                                    policy: resolver_policy.clone(),
                                    selected_package_tx: selected_package_tx.clone(),
                                    target_platform:
                                        lpm_common::platform::TargetPlatform::effective(),
                                },
                            )
                            .await?;
                            let union_release;
                            let res = match union_result {
                                workspace_resolution::WorkspaceUnionResolution::Projected(
                                    projection,
                                ) => {
                                    drop(selected_package_tx);
                                    union_release = projection.release;
                                    Ok(*projection.result)
                                }
                                workspace_resolution::WorkspaceUnionResolution::Isolated {
                                    timing: union_timing,
                                    release,
                                } => {
                                    union_release = release;
                                    let _isolated_permit = if workspace_resolution::union_active() {
                                        workspace_resolution::acquire_isolated_resolution_permit()
                                            .await
                                    } else {
                                        None
                                    };
                                    let shared_cache = shared_cache.unwrap_or_else(|| {
                                        let cache = Arc::new(dashmap::DashMap::new());
                                        if let Some(index) = workspace_members_index.as_ref() {
                                            index.seed_resolver_cache(&cache, &override_set);
                                        } else {
                                            seed_workspace_resolver_cache(
                                                &cache,
                                                all_workspace_members,
                                                &override_set,
                                            );
                                        }
                                        if !local_override_targets.is_empty() {
                                            seed_local_override_targets_into_cache(
                                                &cache,
                                                local_override_targets,
                                                &override_set,
                                            );
                                        }
                                        cache
                                    });
                                    lpm_resolver::resolve_greedy_fused_with_cache_options_policy_and_selected_events_roots(
                            arc_client.clone(),
                            resolver_root_dependencies.clone(),
                            override_set.clone(),
                            route_table.clone(),
                            npm_fanout,
                            spec_tx,
                            shared_cache,
                            auto_install_peers,
                            true,
                            resolver_policy.clone(),
                            selected_package_tx,
                            workspace_resolution::resolver_fact_cache_for_importer(&route_table),
                            workspace_resolution::resolver_metadata_concurrency_for_importer(
                                &route_table,
                                npm_fanout,
                            ),
                        )
                        .await
                        .map(|mut result| {
                            if let Some(union_timing) = union_timing {
                                result.stage_timing.workspace_union = union_timing;
                            }
                            result
                        })
                        .map_err(crate::resolver_error::resolver_error_to_lpm)
                                }
                            };

                            if let Some((dispatcher_handle, dispatcher_counters)) =
                                spawned_speculation
                            {
                                speculation_join = Some(SpeculationJoin {
                                    producer: None,
                                    dispatcher: dispatcher_handle,
                                    dispatched: dispatcher_counters.dispatched,
                                    completed: dispatcher_counters.completed,
                                    task_ms_sum: dispatcher_counters.task_ms_sum,
                                    transitive_dispatched: dispatcher_counters
                                        .transitive_dispatched,
                                    max_depth_reached: dispatcher_counters.max_depth_reached,
                                    no_version_match: dispatcher_counters.no_version_match,
                                    unresolved_parked: dispatcher_counters.unresolved_parked,
                                    failed: dispatcher_counters.failed,
                                    skipped_no_permit: dispatcher_counters.skipped_no_permit,
                                    skipped_auth: dispatcher_counters.skipped_auth,
                                });
                            }
                            match resolution_failed {
                                Some(guard) if res.is_ok() => drop(guard.disarm()),
                                guard => drop(guard),
                            }
                            drop(held_selected_tx);
                            (res, 0u128, union_release)
                        } else {
                            let dep_names: Vec<String> = deps
                                .iter()
                                .map(|(name, range)| {
                                    lpm_resolver::ranges::parse_npm_alias(range)
                                        .map_or_else(|| name.clone(), |alias| alias.target)
                                })
                                .collect::<BTreeSet<_>>()
                                .into_iter()
                                .collect();
                            use lpm_resolver::{BfsWalker, NotifyMap, SharedCache, WalkerDone};
                            let shared_cache: SharedCache = Arc::new(dashmap::DashMap::new());
                            seed_workspace_resolver_cache(
                                &shared_cache,
                                all_workspace_members,
                                &override_set,
                            );
                            if !local_override_targets.is_empty() {
                                seed_local_override_targets_into_cache(
                                    &shared_cache,
                                    local_override_targets,
                                    &override_set,
                                );
                            }
                            let notify_map: NotifyMap = Arc::new(dashmap::DashMap::new());
                            let walker_done: WalkerDone =
                                Arc::new(std::sync::atomic::AtomicBool::new(false));
                            let (spec_tx, spec_rx) = tokio::sync::mpsc::channel::<(
                                String,
                                SpeculativePackageMetadata,
                            )>(512);
                            let (roots_ready_tx, roots_ready_rx) =
                                tokio::sync::oneshot::channel::<()>();

                            let batch_start = Instant::now();
                            let walker_handle = if dep_names.is_empty() {
                                let _ = roots_ready_tx.send(());
                                walker_done.store(true, std::sync::atomic::Ordering::Release);
                                tokio::spawn(async { Ok(lpm_resolver::WalkerSummary::default()) })
                            } else {
                                let mut walker = BfsWalker::new(
                                    arc_client.clone(),
                                    shared_cache.clone(),
                                    notify_map.clone(),
                                    walker_done.clone(),
                                    spec_tx,
                                    roots_ready_tx,
                                    dep_names.clone(),
                                    route_table.clone(),
                                );
                                if override_set.has_removals() {
                                    walker = walker.with_overrides(Arc::new(override_set.clone()));
                                }
                                tokio::spawn(walker.run())
                            };

                            let walker_handle =
                                tokio_util::task::AbortOnDropHandle::new(walker_handle);

                            let (dispatcher_handle, dispatcher_counters) =
                                spawn_speculation_dispatcher(
                                    spec_rx,
                                    arc_client.clone(),
                                    route_table.clone(),
                                    store.clone(),
                                    fetch_semaphore.clone(),
                                    None,
                                    fetch_coord.clone(),
                                    if speculation_enabled {
                                        speculation_deps
                                    } else {
                                        HashMap::new()
                                    },
                                    if speculation_enabled {
                                        override_set.clone()
                                    } else {
                                        OverrideSet::empty()
                                    },
                                    resolver_policy.clone(),
                                    dependency_engine_policy.clone(),
                                    streaming_fetch.then(|| v2_streaming_lane.clone()),
                                    spec_tracker.clone(),
                                    store_v2_handle.clone(),
                                    fetch_extract_limiter.clone(),
                                    install_accounting,
                                );

                            let resolve_client = arc_client.clone();
                            let resolve_root_dependencies = resolver_root_dependencies.clone();
                            let resolve_overrides = override_set.clone();
                            let shared_cache_for_resolve = shared_cache.clone();
                            let notify_map_for_resolve = notify_map.clone();
                            let walker_done_for_resolve = walker_done.clone();
                            let streaming_metrics_for_resolve = streaming_metrics.clone();
                            let (resolve_res_legacy, batch_ms): (
                                Result<lpm_resolver::ResolveResult, LpmError>,
                                u128,
                            ) = async {
                                let _ = roots_ready_rx.await;
                                let roots_ready_at = batch_start.elapsed().as_millis();
                                let w2_resolve_start = Instant::now();
                                let result =
                            lpm_resolver::resolve_with_shared_cache_options_and_policy_roots(
                                resolve_client,
                                resolve_root_dependencies,
                                resolve_overrides,
                                shared_cache_for_resolve,
                                notify_map_for_resolve,
                                walker_done_for_resolve,
                                std::time::Duration::from_secs(5),
                                route_table.clone(),
                                streaming_metrics_for_resolve,
                                auto_install_peers,
                                true,
                                resolver_policy.clone(),
                            )
                            .await
                            .map_err(crate::resolver_error::resolver_error_to_lpm);
                                tracing::debug!(
                                    "perf.w2_resolve_after_roots ms={}",
                                    w2_resolve_start.elapsed().as_millis()
                                );
                                (result, roots_ready_at)
                            }
                            .await;

                            speculation_join = Some(SpeculationJoin {
                                producer: Some(walker_handle),
                                dispatcher: dispatcher_handle,
                                dispatched: dispatcher_counters.dispatched,
                                completed: dispatcher_counters.completed,
                                task_ms_sum: dispatcher_counters.task_ms_sum,
                                transitive_dispatched: dispatcher_counters.transitive_dispatched,
                                max_depth_reached: dispatcher_counters.max_depth_reached,
                                no_version_match: dispatcher_counters.no_version_match,
                                unresolved_parked: dispatcher_counters.unresolved_parked,
                                failed: dispatcher_counters.failed,
                                skipped_no_permit: dispatcher_counters.skipped_no_permit,
                                skipped_auth: dispatcher_counters.skipped_auth,
                            });

                            (resolve_res_legacy, batch_ms, None)
                        };
                        initial_batch_ms = initial_batch_ms_measured;

                        let mut held_resolution = HeldResolution {
                            result: resolve_res?,
                            _union_release: union_release,
                        };
                        if held_resolution._union_release.is_none()
                            && omit_policy.is_default()
                            && !resolver_policy.has_time_cutoff()
                            && !resolver_policy.requires_trust_history()
                            && !resolver_policy.has_package_extensions()
                            && override_set.is_empty()
                            && pkg
                                .lpm
                                .as_ref()
                                .is_none_or(|l| l.patched_dependencies.is_empty())
                            && let Some(ws_root) = workspace_lockfile::active_workspace_root()
                                .or_else(|| {
                                    lockfile_path
                                        .parent()
                                        .filter(|p| {
                                            !lpm_workspace::is_same_directory(p, project_dir)
                                        })
                                        .map(Path::to_path_buf)
                                })
                            && !crate::linker_config::resolve_effective_strict_hoist_for_project(
                                project_dir,
                            )
                            && super::super::setup::resolve_dedupe_peer_dependents_for_project(
                                project_dir,
                            )
                        {
                            workspace_resolution::dedupe_single_importer_against_locked_siblings(
                                &mut held_resolution.result,
                                &ws_root,
                                project_dir,
                                &route_table,
                                arc_client.as_ref(),
                            );
                        }
                        let resolve_result = &mut held_resolution.result;
                        let ms = resolve_start.elapsed().as_millis();

                        let peer_rules_cfg = pkg.lpm.as_ref().map(|l| &l.peer_dependency_rules);
                        let compiled_peer_rules = match peer_rules_cfg {
                            Some(r) => CompiledPeerRules::compile(
                                &r.ignore_missing,
                                &r.allowed_versions,
                                &r.allow_any,
                            )
                            .map_err(|e| {
                                LpmError::PackageJson(format!(
                                    "invalid lpm.peerDependencyRules: {e}"
                                ))
                            })?,
                            None => CompiledPeerRules::default(),
                        };
                        peer_warnings =
                            lpm_resolver::check_unmet_peers_with_removed_peers_and_root_package(
                                &resolve_result.packages,
                                &resolve_result.cache,
                                &compiled_peer_rules,
                                &resolve_result.removed_peers,
                                root_package_identity
                                    .as_ref()
                                    .map(|(name, version)| (name.as_str(), version)),
                            );
                        applied_overrides = resolve_result.applied_overrides.clone();
                        for warning in &resolve_result.override_warnings {
                            let message = format!(
                                "override `{}` could not select target `{}` for {}: {}",
                                warning.raw_key, warning.target, warning.package, warning.reason,
                            );
                            if json_output {
                                super::super::report_capture::push_structured_warning(
                                    serde_json::json!({
                                        "code": "override_not_applied",
                                        "override_key": warning.raw_key,
                                        "package": warning.package,
                                        "target": warning.target,
                                        "reason": warning.reason,
                                        "message": message,
                                    }),
                                );
                            } else if super::super::workspace_resolution::should_emit_human_override_warning(&message) {
                                output::warn(&message);
                            }
                        }
                        if resolver_policy.has_package_extensions() {
                            let mut seen_ext_warnings = HashSet::new();
                            for resolved_pkg in &resolve_result.packages {
                                let pkg_name = resolved_pkg.package.canonical_name();
                                let canonical_key =
                                    lpm_resolver::CanonicalKey::from_dep_name(&pkg_name);
                                let Some(info) = resolve_result.cache.get(&canonical_key) else {
                                    continue;
                                };
                                let warnings =
                                    info.package_extension_warnings(&resolved_pkg.version);
                                if warnings.is_empty() {
                                    continue;
                                }
                                let pkg_ver = resolved_pkg.version.to_string();
                                for warning in warnings {
                                    if !seen_ext_warnings.insert(warning.to_owned()) {
                                        continue;
                                    }
                                    super::super::report_capture::push_structured_warning(
                                        serde_json::json!({
                                            "code": "package_extension_conflict",
                                            "package": pkg_name,
                                            "version": pkg_ver,
                                            "message": warning,
                                        }),
                                    );
                                    if !json_output {
                                        output::warn(warning);
                                    }
                                }
                            }
                        }
                        peer_conflicts = resolve_result.peer_conflicts.clone();

                        let platform_skipped = resolve_result.platform_skipped;
                        resolver_stage_timing = resolve_result.stage_timing;
                        ambient_peer_installs_for_lockfile =
                            resolve_result.ambient_peer_installs.clone();

                        let removed_peer_resolution_ids: Vec<_> =
                            if resolve_result.removed_peers.is_empty() {
                                Vec::new()
                            } else {
                                resolve_result
                                    .packages
                                    .iter()
                                    .map(|resolved| resolved.resolution_id)
                                    .collect()
                            };
                        let resolved_packages = std::mem::take(&mut resolve_result.packages);
                        let mut packages =
                            resolved_to_install_packages_with_workspace_members_owned(
                                resolved_packages,
                                deps,
                                &resolve_result.root_aliases,
                                &resolve_result.root_resolutions,
                                &resolve_result.ambient_peer_installs,
                                &resolve_result.cache,
                                RegistrySourceContext::new(&route_table, arc_client.as_ref()),
                                all_workspace_members,
                                local_override_targets,
                                &resolve_result.local_override_nodes,
                                project_dir,
                            )?;
                        if !resolve_result.removed_peers.is_empty() {
                            let instance_by_res_id: HashMap<_, _> = removed_peer_resolution_ids
                                .into_iter()
                                .zip(packages.iter())
                                .filter_map(|(res_id, install_pkg)| {
                                    install_pkg.instance_id.map(|id| (res_id, id))
                                })
                                .collect();
                            for (res_id, peer_name) in &resolve_result.removed_peers {
                                if let Some(&instance_id) = instance_by_res_id.get(res_id) {
                                    removed_peers_for_lockfile
                                        .entry(instance_id)
                                        .or_default()
                                        .push(peer_name.clone());
                                }
                            }
                            for peers in removed_peers_for_lockfile.values_mut() {
                                peers.sort();
                                peers.dedup();
                            }
                        }
                        if !peer_warnings.is_empty() {
                            resolver_providers.extend(packages.iter().map(install_pkg_key));
                        }
                        if !resolver_policy.has_package_extensions() {
                            super::incremental::record_resolved_manifest_summaries(
                                arc_client.as_ref(),
                                &route_table,
                                &packages,
                                &resolve_result.cache,
                            );
                        }
                        let latest = build_latest_versions(&resolve_result.cache);
                        packages.extend(tarball_url_install_pkgs.iter().cloned());
                        let mut local_source_peer_warnings = Vec::new();
                        apply_post_resolve_directory_link_fixup_with_overrides_and_peer_warnings(
                            &mut packages,
                            &non_registry_source_deps,
                            (!override_set.is_empty()).then_some(&override_set),
                            &applied_overrides,
                            (!synthetic_override_roots.is_empty())
                                .then_some(&synthetic_override_roots),
                            Some(&mut local_source_peer_warnings),
                        )?;
                        for warning in local_source_peer_warnings {
                            if compiled_peer_rules.ignore_missing_matches(&warning.peer) {
                                continue;
                            }
                            let duplicate = peer_warnings.iter().any(|existing| {
                                existing.package == warning.package
                                    && existing.version == warning.version
                                    && existing.peer == warning.peer
                                    && existing.target == warning.target
                                    && existing.required_range == warning.required_range
                                    && existing.resolved_version == warning.resolved_version
                            });
                            if !duplicate {
                                peer_warnings.push(warning);
                            }
                        }
                        apply_local_folder_sibling_peer_scope(
                            &mut packages,
                            &non_registry_source_deps,
                            Some(&resolve_result.cache),
                        );
                        let resolved_cache_len = resolve_result.cache.len();
                        if requested_v2_mode
                            && !v2_workspace_root_pre_resolve.install_pkgs.is_empty()
                        {
                            v2_resolve_cache = Some(Arc::clone(&resolve_result.cache));
                        }
                        drop(held_resolution);
                        if v2_resolve_cache.is_none() && resolved_cache_len >= 128 {
                            workspace_resolution::trim_allocator_now();
                        }
                        (packages, ms, false, platform_skipped, latest)
                    }
                }
            }
        };
    let wf_resolve_end_ms = start.elapsed().as_millis();

    if requested_v2_mode && !v2_workspace_root_pre_resolve.install_pkgs.is_empty() {
        let v2_source_deps = bound_v2_source_deps
            .as_ref()
            .unwrap_or(&v2_workspace_root_pre_resolve.source_deps);
        let filtered_v2_source_deps = if used_lockfile {
            filter_v2_source_deps_for_locked_replay(
                &packages,
                v2_source_deps,
                override_set.has_removals(),
            )
        } else {
            None
        };
        packages.extend(v2_workspace_root_pre_resolve.install_pkgs.iter().cloned());
        dedupe_install_packages_by_identity(&mut packages)?;
        let mut v2_local_peer_warnings = Vec::new();
        apply_post_resolve_directory_link_fixup_with_overrides_and_peer_warnings(
            &mut packages,
            filtered_v2_source_deps.as_ref().unwrap_or(v2_source_deps),
            (!override_set.is_empty()).then_some(&override_set),
            &applied_overrides,
            (!synthetic_override_roots.is_empty()).then_some(&synthetic_override_roots),
            Some(&mut v2_local_peer_warnings),
        )?;
        if !v2_local_peer_warnings.is_empty() {
            let compiled_peer_rules = match pkg.lpm.as_ref().map(|l| &l.peer_dependency_rules) {
                Some(r) => {
                    CompiledPeerRules::compile(&r.ignore_missing, &r.allowed_versions, &r.allow_any)
                        .map_err(|e| {
                            LpmError::PackageJson(format!("invalid lpm.peerDependencyRules: {e}"))
                        })?
                }
                None => CompiledPeerRules::default(),
            };
            for warning in v2_local_peer_warnings {
                if compiled_peer_rules.ignore_missing_matches(&warning.peer) {
                    continue;
                }
                let duplicate = peer_warnings.iter().any(|existing| {
                    existing.package == warning.package
                        && existing.version == warning.version
                        && existing.peer == warning.peer
                        && existing.target == warning.target
                        && existing.required_range == warning.required_range
                        && existing.resolved_version == warning.resolved_version
                });
                if !duplicate {
                    peer_warnings.push(warning);
                }
            }
        }
        let v2_cache = v2_resolve_cache.take();
        let v2_cache_len = v2_cache.as_ref().map_or(0, |cache| cache.len());
        if !used_lockfile {
            apply_local_folder_sibling_peer_scope(
                &mut packages,
                filtered_v2_source_deps.as_ref().unwrap_or(v2_source_deps),
                v2_cache.as_deref(),
            );
        }
        drop(v2_cache);
        if v2_cache_len >= 128 {
            workspace_resolution::trim_allocator_now();
        }
    }
    strip_internal_source_override_roots(&mut packages, &synthetic_override_roots);
    if requested_v2_mode && !used_lockfile && !promoted_workspace_registry_roots.is_empty() {
        // Workspace-member registry dependencies were promoted into `deps` so the
        // resolver resolves them and `apply_post_resolve_directory_link_fixup` wires
        // the member wrappers. Strip those transitive names from project root links
        // so cold installs match lockfile replay and never leak undeclared deps into
        // the consumer's top-level `node_modules/`.
        // A promoted name keeps its root only on the package a dependency's
        // automatic peer of that name resolved to; a member's own copy under
        // the same name is the member's.
        let ambient_roots: HashSet<&str> = ambient_peer_installs_for_lockfile
            .iter()
            .map(String::as_str)
            .collect();
        let ambient_providers: HashSet<(&str, lpm_common::PackageInstanceId)> = packages
            .iter()
            .flat_map(|package| {
                package.peers.iter().filter_map(|peer| {
                    ambient_roots
                        .get(peer.target_name.as_str())
                        .zip(package.peer_targets.get(&peer.local_name))
                        .map(|(name, target)| (*name, *target))
                })
            })
            .collect();
        for package in &mut packages {
            let instance_id = package.instance_id;
            if let Some(names) = &mut package.root_link_names {
                names.retain(|name| {
                    !promoted_workspace_registry_roots.contains(name.as_str())
                        || instance_id.is_some_and(|instance_id| {
                            ambient_providers.contains(&(name.as_str(), instance_id))
                        })
                });
                if names.is_empty() {
                    package.root_link_names = None;
                    package.is_direct = false;
                }
            }
        }
    }
    dedupe_install_packages_by_identity(&mut packages)?;
    // A workspace member a package reaches is linked to its directory, where
    // its own install provides its dependencies. A replayed graph is already
    // left so, unless the workspace's own packages joined it.
    if !used_lockfile
        || (requested_v2_mode && !v2_workspace_root_pre_resolve.install_pkgs.is_empty())
    {
        let linked_member_dirs = workspace::linked_member_dirs_for_packages(project_dir, &packages);
        leave_linked_members_bare(
            &mut packages,
            project_dir,
            &linked_member_dirs,
            &mut LinkedManifestCache::default(),
            &HashSet::new(),
        );
    }

    let declared_dependencies: HashSet<&str> = pkg
        .dependencies
        .keys()
        .chain(pkg.dev_dependencies.keys())
        .chain(pkg.optional_dependencies.keys())
        .chain(
            v2_workspace_root_pre_resolve
                .install_pkgs
                .iter()
                .flat_map(|package| package.root_link_names.iter().flatten()),
        )
        .map(String::as_str)
        .collect();
    let workspace_root_peer_providers_fingerprint =
        workspace_resolution::reconcile_root_peer_providers(
            project_dir,
            &mut packages,
            workspace_resolution::MemberPeerIssues {
                warnings: &mut peer_warnings,
                conflicts: &mut peer_conflicts,
                declared: &declared_dependencies,
            },
            omit_policy,
            root_optional_dependency_names,
            production_dependency_names,
        )
        .await?;
    let root_required_peers: HashSet<&str> = pkg
        .peer_dependencies
        .keys()
        .filter(|name| {
            !pkg.peer_dependencies_meta
                .get(name.as_str())
                .is_some_and(|meta| meta.optional)
        })
        .map(String::as_str)
        .collect();
    let member_links: HashSet<&str> = own_peer_links
        .iter()
        .map(|peer| peer.link_name.as_str())
        .collect();
    workspace_resolution::reconcile_ambient_peer_roots(
        &mut packages,
        &mut ambient_peer_installs_for_lockfile,
        &declared_dependencies,
        &root_required_peers,
        &member_links,
    )?;
    // Copy-on-filter: only clone `packages` for lockfile persistence right
    // before a filter can actually drop a row.
    let retain_unfiltered_for_lockfile = !used_lockfile || needs_packages_for_lockfile;
    let mut packages_for_lockfile: Option<Vec<InstallPackage>> = None;
    if !omit_policy.is_default() {
        if retain_unfiltered_for_lockfile && packages_for_lockfile.is_none() {
            packages_for_lockfile = Some(packages.clone());
        }
        filter_omitted_packages(
            &mut packages,
            omit_policy,
            OmittedRoots {
                production: production_dependency_names,
                optional: root_optional_dependency_names,
            },
            &ambient_peer_installs_for_lockfile,
        );
    }
    if !requested_v2_mode {
        if retain_unfiltered_for_lockfile
            && packages_for_lockfile.is_none()
            && packages.iter().any(|p| p.optional && p.is_link_source())
        {
            packages_for_lockfile = Some(packages.clone());
        }
        leave_out_missing_optional_link_folders(&mut packages, project_dir)?;
    }
    if used_lockfile && store_v2_handle.is_none() {
        let mut replayed = replayed_root_symlink_member_links(
            project_dir,
            &packages,
            all_workspace_members,
            auto_install_peers,
            resolver_policy.block_exotic_subdeps(),
        )?;
        if omit_policy.optional {
            filter_optional_workspace_member_links(&mut replayed);
        }
        enforce_required_workspace_member_engines(
            &mut replayed,
            dependency_engine_policy.as_ref(),
        )?;
        merge_workspace_member_links(workspace_member_deps, replayed);
    }
    if strict_integrity && !used_lockfile {
        enforce_registry_integrity_policy(&packages, true, json_output)?;
    }
    if retain_unfiltered_for_lockfile
        && packages_for_lockfile.is_none()
        && has_incompatible_platform_package(&packages)
    {
        packages_for_lockfile = Some(packages.clone());
    }
    platform_skipped += filter_platform_packages_for_install_with_force(
        &mut packages,
        &ambient_peer_installs_for_lockfile,
        resolver_policy.skip_incompatible_platform(),
        json_output,
    )?;
    if let Some(mut probe) = eager_node_probe
        && dependency_engine_policy.skips_optional_mismatches()
        && packages
            .iter()
            .any(|package| package.optional && package.node_engine.is_some())
    {
        // Fast local `node --version` probes settle within a few milliseconds
        // so the full package set enters fetch overlap together, while slow
        // version-manager shims stay bounded and retain `AfterNodeProbe`
        // download overlap for independent packages.
        const EAGER_NODE_PROBE_WAIT: std::time::Duration = std::time::Duration::from_millis(15);
        let _ = tokio::time::timeout(EAGER_NODE_PROBE_WAIT, &mut probe).await;
    }
    let engine_check_timing =
        dependency_engine_check_timing(&packages, &dependency_engine_policy, requested_v2_mode);
    if engine_check_timing == EngineCheckTiming::AfterNodeProbe
        && used_lockfile
        && fetch_overlap_join.is_none()
        && !workspace_resolution::active()
        && lockfile_fetch_overlap_enabled(force)
        && !npm_firewall_mode.disables_tarball_prefetch()
        && !tarball_prefetch_held
        && !socket_active
        && !packages
            .iter()
            .any(|p| p.integrity.is_none() && install_package_is_registry_source(p))
        && !store_v2_handle
            .as_deref()
            .is_some_and(|store_v2| top_registry_packages_present_in_store_v2(&packages, store_v2))
    {
        // Only registry packages reachable without passing through an optional
        // engine-constrained ancestor download while Node is probed.
        let unconstrained =
            engine_independent_registry_packages(&packages, &ambient_peer_installs_for_lockfile);
        fetch_overlap_join = Some(spawn_fetch_overlap_for_packages(
            unconstrained,
            arc_client.clone(),
            route_table.clone(),
            store.clone(),
            store_v2_handle.clone(),
            fetch_semaphore.clone(),
            fetch_coord.clone(),
            project_dir.to_path_buf(),
            gate_stats.clone(),
            fetch_extract_limiter.clone(),
            install_accounting,
            streaming_fetch,
            ArtifactSelection::from_lockfile_state(
                used_lockfile,
                super::super::workspace_lockfile::active_lockfile_path(project_dir).exists(),
            ),
            streaming_fetch.then(|| v2_streaming_lane.clone()),
            Some(&packages),
        ));
    }
    if retain_unfiltered_for_lockfile
        && packages_for_lockfile.is_none()
        && packages
            .iter()
            .any(|p| p.optional && p.node_engine.is_some())
    {
        packages_for_lockfile = Some(packages.clone());
    }
    let deferred_engine_check = filter_or_defer_dependency_engine_packages_for_install(
        &mut packages,
        &dependency_engine_policy,
        engine_check_timing,
        &ambient_peer_installs_for_lockfile,
    )?;
    let root_identity = Some((
        pkg.name.as_deref().unwrap_or("<root>"),
        pkg.version.as_deref().unwrap_or("0.0.0"),
    ));
    retain_peer_issues_for_packages_with_root(
        &mut peer_warnings,
        &mut peer_conflicts,
        &packages,
        &resolver_providers,
        root_identity,
    );
    if !own_required_registry_peers.is_empty() {
        let compiled_peer_rules = match pkg.lpm.as_ref().map(|l| &l.peer_dependency_rules) {
            Some(r) => {
                CompiledPeerRules::compile(&r.ignore_missing, &r.allowed_versions, &r.allow_any)
                    .map_err(|e| {
                        LpmError::PackageJson(format!("invalid lpm.peerDependencyRules: {e}"))
                    })?
            }
            None => CompiledPeerRules::default(),
        };
        let own_warnings = check_own_required_peers_for_install(
            pkg,
            own_required_registry_peers,
            &packages,
            &compiled_peer_rules,
        );
        for warning in own_warnings {
            let duplicate = peer_warnings.iter().any(|existing| {
                existing.package == warning.package
                    && existing.version == warning.version
                    && existing.peer == warning.peer
                    && existing.target == warning.target
                    && existing.required_range == warning.required_range
                    && existing.resolved_version == warning.resolved_version
            });
            if !duplicate {
                peer_warnings.push(warning);
            }
        }
    }

    if !used_lockfile && peer_conflict_auto_isolation_allowed {
        auto_isolated_peer_conflicts = !peer_conflicts.is_empty();
        linker_mode = if auto_isolated_peer_conflicts {
            if lpm_store::StoreVersion::from_env() == lpm_store::StoreVersion::V1 {
                lpm_linker::LinkerMode::Isolated
            } else {
                lpm_linker::LinkerMode::Linked
            }
        } else {
            configured_linker_mode
        };
    }

    if !strict_integrity && !used_lockfile {
        enforce_registry_integrity_policy(&packages, false, json_output)?;
    }
    if !json_output {
        let reported_install_count = requested_add_count.unwrap_or(packages.len());
        let lpm_checks = npm_firewall_mode.is_enabled()
            && npm_firewall_has_packages(
                &packages,
                &route_table,
                arc_client.as_ref(),
                npm_firewall_lookup_mode,
            );
        let socket_checks = socket_firewall.is_on()
            && (lpm_checks
                || super::super::socket_firewall::checks_any(
                    &packages,
                    &route_table,
                    arc_client.as_ref(),
                ));
        let install_message = install_ui::TerminalLine::new("Installing ")
            .bold(&reported_install_count.to_string())
            .text(" ")
            .text(install_ui::packages_word(reported_install_count));
        install_ui::phase_line(install_ui::with_firewall_badge(
            install_message,
            install_ui::ActiveFirewalls {
                lpm: lpm_checks,
                socket: socket_checks && socket_firewall.is_active(),
            },
        ));
        if socket_checks {
            socket_firewall.announce(json_output);
        }
        for report in &peer_conflicts {
            let unsatisfied_str = report
                .unsatisfied_consumers
                .iter()
                .map(|(consumer, range)| {
                    format!(
                        "{} wants {}",
                        lpm_common::sanitize_terminal_inline(consumer),
                        lpm_common::sanitize_terminal_inline(range)
                    )
                })
                .collect::<Vec<_>>()
                .join("; ");
            output::warn_line(crate::install_ui::terminal_line!(
                "peer {} pinned to {} but {} unsatisfied consumer(s): {}",
                install_ui::bold(&report.canonical),
                &report.chosen_version,
                report.unsatisfied_consumers.len(),
                unsatisfied_str,
            ));
        }
        for warning in &peer_warnings {
            output::warn(&format!(
                "peer dep: {}",
                lpm_common::sanitize_terminal_inline(&warning.to_string())
            ));
        }
    }
    if strict_peer_dependencies
        && let Some(error) = strict_peer_dependency_error(&peer_warnings, &peer_conflicts)
    {
        return Err(error);
    }

    Ok(OnlineResolutionPhaseResult {
        packages,
        packages_for_lockfile,
        resolve_ms,
        used_lockfile,
        platform_skipped,
        latest_versions,
        applied_overrides,
        peer_conflicts,
        peer_warnings,
        workspace_root_peer_providers_fingerprint,
        ambient_peer_installs_for_lockfile,
        removed_peers_for_lockfile,
        spec_tracker,
        speculation_join,
        fetch_overlap_join,
        npm_firewall_preflight_join,
        socket_firewall_gate: super::super::socket_firewall::SocketGate::with_precheck(
            socket_firewall_gate,
            &socket_firewall,
            socket_precheck,
        ),
        post_firewall_fetch_overlap_allowed,
        resolved_with,
        streaming_metrics,
        initial_batch_ms,
        resolver_stage_timing,
        fast_path_lockfile,
        lockfile_peer_context_authoritative,
        obsolete_binary_lockfile,
        verified_local_archives,
        fresh_non_registry_materialized,
        wf_setup_ms,
        wf_resolve_end_ms,
        auto_isolated_peer_conflicts,
        linker_mode,
        deferred_engine_check,
        link_preclone_guard,
        lazy_locked_integrities,
        unverified_empty_deps_remote_tarballs,
    })
}

fn top_registry_packages_present_in_store_v2(
    packages: &[InstallPackage],
    store_v2: &lpm_store::v2::Store,
) -> bool {
    const TOP_PROBE_LIMIT: usize = 3;
    const SPREAD_PROBE_LIMIT: usize = 5;
    let mut top: [Option<&InstallPackage>; TOP_PROBE_LIMIT] = [None; TOP_PROBE_LIMIT];
    let mut top_len = 0usize;
    let mut eligible: Vec<&InstallPackage> = Vec::new();
    let mut saw_unprobed_registry = false;
    for package in packages {
        if !matches!(
            package.source_kind(),
            Ok(lpm_lockfile::Source::Registry { .. })
        ) {
            continue;
        }
        if package.integrity.as_deref().is_none_or(str::is_empty) {
            saw_unprobed_registry = true;
            continue;
        }
        eligible.push(package);
        if top[..top_len].iter().flatten().any(|existing| {
            existing.name == package.name
                && existing.version == package.version
                && existing.source == package.source
                && existing.integrity == package.integrity
        }) {
            continue;
        }
        if top_len < TOP_PROBE_LIMIT {
            top[top_len] = Some(package);
            top_len += 1;
            top[..top_len].sort_by(|left, right| {
                super::fetch_schedule_order(
                    left.expect("filled top slot"),
                    right.expect("filled top slot"),
                )
            });
        } else if let Some(worst) = top[TOP_PROBE_LIMIT - 1]
            && super::fetch_schedule_order(package, worst) == std::cmp::Ordering::Less
        {
            top[TOP_PROBE_LIMIT - 1] = Some(package);
            top.sort_by(|left, right| {
                super::fetch_schedule_order(
                    left.expect("filled top slot"),
                    right.expect("filled top slot"),
                )
            });
        }
    }
    if top_len == 0 {
        return !saw_unprobed_registry;
    }
    let is_present = |package: &InstallPackage| {
        package.integrity.as_deref().is_some_and(|integrity| {
            let checked = store_v2.checked_pin(&package.name, &package.version, integrity);
            store_v2.has_object_or_adopted_for_package(
                checked.as_deref().unwrap_or(integrity),
                &package.name,
                &package.version,
            )
        })
    };
    if !top[..top_len].iter().flatten().all(|pkg| is_present(pkg)) {
        return false;
    }
    if eligible.len() > TOP_PROBE_LIMIT {
        let step = (eligible.len() / SPREAD_PROBE_LIMIT).max(1);
        for pkg in eligible.iter().step_by(step).take(SPREAD_PROBE_LIMIT) {
            if !is_present(pkg) {
                return false;
            }
        }
    }
    true
}

fn pin_unchanged_locked_roots_from_lockfile(
    lockfile_path: &Path,
    deps: &HashMap<String, String>,
) -> Option<HashMap<String, String>> {
    workspace_lockfile::with_existing_projection_packages(lockfile_path, |prior, prior_packages| {
        pin_unchanged_locked_roots_in_projection(prior, prior_packages, deps, false)
    })
    .flatten()
}

pub(in crate::install) fn should_pin_unchanged_locked_git_roots(
    force: bool,
    is_update: bool,
) -> bool {
    !force && !is_update
}

pub(in crate::install) fn pin_unchanged_locked_git_roots_from_lockfile(
    lockfile_path: &Path,
    deps: &HashMap<String, String>,
) -> Option<HashMap<String, String>> {
    if !deps.values().any(|spec| {
        matches!(
            lpm_resolver::Specifier::parse(spec),
            Ok(lpm_resolver::Specifier::Git { .. })
        )
    }) {
        return None;
    }
    workspace_lockfile::with_existing_projection_packages(lockfile_path, |prior, prior_packages| {
        pin_unchanged_locked_roots_in_projection(prior, prior_packages, deps, true)
    })
    .flatten()
}

fn pin_unchanged_locked_roots_in_projection(
    prior: &lpm_lockfile::Lockfile,
    prior_packages: &[&lpm_lockfile::LockedPackage],
    deps: &HashMap<String, String>,
    git_only: bool,
) -> Option<HashMap<String, String>> {
    let importer = prior.importers.get(".")?;
    let mut pinned: Option<HashMap<String, String>> = None;

    for (local_name, raw_spec) in deps {
        let declared = importer
            .dependencies
            .get(local_name)
            .or_else(|| importer.dev_dependencies.get(local_name))
            .or_else(|| importer.optional_dependencies.get(local_name));
        if declared.map(String::as_str) != Some(raw_spec.as_str()) {
            continue;
        }
        let replacement = match lpm_resolver::Specifier::parse(raw_spec) {
            Ok(lpm_resolver::Specifier::Git { url, refspec }) => {
                locked_root_package_for_name(prior, prior_packages, local_name).and_then(|pkg| {
                    let source = pkg.source.as_deref()?;
                    if super::super::lockfile::locked_github_source_matches_request(
                        source,
                        &url,
                        refspec.as_deref(),
                    ) {
                        Some(source.to_string())
                    } else if !url.starts_with("git+https://github.com/") {
                        let (locked_url, commit) = source.rsplit_once('#')?;
                        let explicit_sha_matches = refspec.as_deref().is_none_or(|r| {
                            r.len() != 40
                                || !r.bytes().all(|b| b.is_ascii_hexdigit())
                                || commit.eq_ignore_ascii_case(r)
                        });
                        if locked_url == url
                            && commit.len() == 40
                            && commit.bytes().all(|b| b.is_ascii_hexdigit())
                            && explicit_sha_matches
                        {
                            Some(format!("{locked_url}#{commit}"))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                })
            }
            _ if git_only => None,
            Ok(lpm_resolver::Specifier::Tarball {
                url,
                integrity: None,
            }) => locked_root_package_for_name(prior, prior_packages, local_name).and_then(|pkg| {
                let source_url = pkg.source.as_deref()?.strip_prefix("tarball+")?;
                let sri = pkg.integrity.as_deref()?;
                (source_url == url && !sri.is_empty()).then(|| format!("{url}#{sri}"))
            }),
            Ok(lpm_resolver::Specifier::SemverRange(_)) => {
                pin_unchanged_dist_tag_root(prior, prior_packages, local_name, None, raw_spec)
            }
            Ok(lpm_resolver::Specifier::NpmAlias { target, range }) => pin_unchanged_dist_tag_root(
                prior,
                prior_packages,
                local_name,
                Some(&target),
                &range,
            ),
            _ => None,
        };
        if let Some(replacement) = replacement {
            pinned
                .get_or_insert_with(|| deps.clone())
                .insert(local_name.clone(), replacement);
        }
    }
    pinned
}

fn pin_unchanged_dist_tag_root(
    prior: &lpm_lockfile::Lockfile,
    prior_packages: &[&lpm_lockfile::LockedPackage],
    local_name: &str,
    alias_target: Option<&str>,
    range_str: &str,
) -> Option<String> {
    let parsed = lpm_resolver::NpmRange::parse_registry_spec(range_str).ok()?;
    parsed.dist_tag()?;
    let locked = locked_root_package_for_name(prior, prior_packages, local_name)?;
    let expected_name = alias_target.unwrap_or(local_name);
    if locked.name != expected_name
        || !locked
            .source
            .as_deref()
            .is_none_or(|s| s.starts_with("registry+"))
    {
        return None;
    }
    lpm_resolver::NpmVersion::parse(&locked.version).ok()?;
    Some(match alias_target {
        Some(target) => format!("npm:{target}@{}", locked.version),
        None => locked.version.clone(),
    })
}

fn locked_root_package_for_name<'a>(
    lockfile: &lpm_lockfile::Lockfile,
    packages: &[&'a lpm_lockfile::LockedPackage],
    local_name: &str,
) -> Option<&'a lpm_lockfile::LockedPackage> {
    let root = lockfile.root_resolutions.get(local_name)?;
    packages.iter().copied().find(|pkg| {
        pkg.name == root.package
            && pkg.version == root.version
            && (root.instance_id.is_none() || pkg.instance_id == root.instance_id)
    })
}

fn should_eagerly_probe_node_runtime(
    packages: &[InstallPackage],
    omit_optional: bool,
    policy: &crate::engine_check::DependencyEnginePolicy,
) -> bool {
    !omit_optional
        && !policy.node_resolution_is_ready()
        && policy.skips_optional_mismatches()
        && packages.iter().any(|package| {
            package.optional
                && package.node_engine.is_some()
                && package_platform_compatible(package)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_registry_package(name: &str, version: &str, integrity: Option<&str>) -> InstallPackage {
        InstallPackage {
            instance_id: Some(lpm_common::PackageInstanceId::derive(
                name,
                version,
                "registry+https://registry.npmjs.org",
                name,
            )),
            name: name.to_string(),
            version: version.to_string(),
            source: "registry+https://registry.npmjs.org".to_string(),
            dependencies: Vec::new(),
            dependency_targets: HashMap::new(),
            aliases: HashMap::new(),
            optional_dependencies: None,
            is_direct: false,
            root_link_names: None,
            is_lpm: false,
            optional: false,
            integrity: integrity.map(str::to_string),
            unpacked_size: None,
            manifest_fingerprint: None,
            registry_signatures: Vec::new(),
            registry_published_at: None,
            registry_publish_time_old_by_modified: false,
            packument_modified: None,
            tarball_url: None,
            metadata_checked_for_tarball: false,
            peers: Vec::new(),
            peer_targets: HashMap::new(),
            platform: None,
            node_engine: None,
        }
    }

    #[test]
    fn online_warm_probe_deduplicates_peer_instances_and_rejects_missing_integrity() {
        let build_mini_tgz = |name: &str, version: &str| {
            let manifest = format!(r#"{{"name":"{name}","version":"{version}"}}"#);
            let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            let mut archive = tar::Builder::new(encoder);
            let mut header = tar::Header::new_gnu();
            header.set_size(manifest.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            archive
                .append_data(&mut header, "package/package.json", manifest.as_bytes())
                .unwrap();
            archive.into_inner().unwrap().finish().unwrap()
        };
        let lpm_dir = tempfile::tempdir().unwrap();
        let lpm_root = lpm_common::LpmRoot::from_dir(lpm_dir.path());
        let store_v2 = lpm_store::v2::Store::from_lpm_root(&lpm_root);
        let tgz_a = build_mini_tgz("a", "1.0.0");
        let tgz_b = build_mini_tgz("b", "1.0.0");
        let (_, sri_a, _) = store_v2.extract_object_from_bytes(&tgz_a, None).unwrap();
        let sri_b = lpm_common::integrity::Integrity::from_bytes(
            lpm_common::integrity::HashAlgorithm::Sha512,
            &tgz_b,
        )
        .to_string();

        // Missing integrity on all registry packages must not be treated as warm.
        let missing_integrity = vec![test_registry_package("a", "1.0.0", None)];
        assert!(!top_registry_packages_present_in_store_v2(
            &missing_integrity,
            &store_v2
        ));

        // Three peer-duplicated instances of cached pkg-a must not hide uncached pkg-b.
        let mut dup_a1 = test_registry_package("a", "1.0.0", Some(&sri_a));
        dup_a1.is_direct = true;
        let mut dup_a2 = dup_a1.clone();
        dup_a2.instance_id = Some(lpm_common::PackageInstanceId::derive(
            "a",
            "1.0.0",
            "registry+https://registry.npmjs.org",
            "ctx-2",
        ));
        let mut dup_a3 = dup_a1.clone();
        dup_a3.instance_id = Some(lpm_common::PackageInstanceId::derive(
            "a",
            "1.0.0",
            "registry+https://registry.npmjs.org",
            "ctx-3",
        ));
        let missing_b = test_registry_package("b", "1.0.0", Some(&sri_b));
        assert!(!top_registry_packages_present_in_store_v2(
            &[dup_a1.clone(), dup_a2.clone(), dup_a3.clone(), missing_b],
            &store_v2
        ));

        // When every probed package exists with matching identity in store_v2, the probe reports warm.
        let (_, sri_b_stored, _) = store_v2.extract_object_from_bytes(&tgz_b, None).unwrap();
        assert_eq!(sri_b_stored, sri_b);
        let present_b = test_registry_package("b", "1.0.0", Some(&sri_b));
        assert!(top_registry_packages_present_in_store_v2(
            &[dup_a1, dup_a2, dup_a3, present_b],
            &store_v2
        ));
    }

    #[test]
    fn pin_unchanged_locked_roots_handles_git_tarball_dist_tags_and_aliases() {
        let mut prior = lpm_lockfile::Lockfile::default();
        let mut importer = lpm_lockfile::ImporterSnapshot::default();
        importer
            .dependencies
            .insert("gh-dep".to_string(), "github:acme/widget#main".to_string());
        importer.dependencies.insert(
            "tgz-dep".to_string(),
            "https://example.com/pkg.tgz".to_string(),
        );
        importer
            .dependencies
            .insert("tag-dep".to_string(), "legacy".to_string());
        importer
            .dependencies
            .insert("alias-tag".to_string(), "npm:tag-dep@beta".to_string());
        importer
            .dependencies
            .insert("range-dep".to_string(), "^1.0.0".to_string());
        prior.importers.insert(".".to_string(), importer);

        let sha = "0123456789abcdef0123456789abcdef01234567";
        let gh_pkg = lpm_lockfile::LockedPackage {
            name: "gh-dep".to_string(),
            version: "1.0.0".to_string(),
            source: Some(format!("git+https://github.com/acme/widget.git#{sha}")),
            ..Default::default()
        };
        let tgz_pkg = lpm_lockfile::LockedPackage {
            name: "tgz-dep".to_string(),
            version: "1.0.0".to_string(),
            source: Some("tarball+https://example.com/pkg.tgz".to_string()),
            integrity: Some("sha512-abc123".to_string()),
            ..Default::default()
        };
        let tag_v1 = lpm_lockfile::LockedPackage {
            name: "tag-dep".to_string(),
            version: "1.0.0".to_string(),
            source: Some("registry+https://registry.npmjs.org".to_string()),
            ..Default::default()
        };
        let tag_v2 = lpm_lockfile::LockedPackage {
            name: "tag-dep".to_string(),
            version: "2.0.0-beta.1".to_string(),
            source: Some("registry+https://registry.npmjs.org".to_string()),
            ..Default::default()
        };
        let range_pkg = lpm_lockfile::LockedPackage {
            name: "range-dep".to_string(),
            version: "1.0.0".to_string(),
            source: Some("registry+https://registry.npmjs.org".to_string()),
            ..Default::default()
        };
        prior.root_resolutions.insert(
            "gh-dep".to_string(),
            lpm_lockfile::LockedRootResolution {
                package: "gh-dep".to_string(),
                version: "1.0.0".to_string(),
                instance_id: None,
                source: None,
            },
        );
        prior.root_resolutions.insert(
            "tgz-dep".to_string(),
            lpm_lockfile::LockedRootResolution {
                package: "tgz-dep".to_string(),
                version: "1.0.0".to_string(),
                instance_id: None,
                source: None,
            },
        );
        prior.root_resolutions.insert(
            "tag-dep".to_string(),
            lpm_lockfile::LockedRootResolution {
                package: "tag-dep".to_string(),
                version: "1.0.0".to_string(),
                instance_id: None,
                source: None,
            },
        );
        prior.root_resolutions.insert(
            "alias-tag".to_string(),
            lpm_lockfile::LockedRootResolution {
                package: "tag-dep".to_string(),
                version: "2.0.0-beta.1".to_string(),
                instance_id: None,
                source: None,
            },
        );
        prior.root_resolutions.insert(
            "range-dep".to_string(),
            lpm_lockfile::LockedRootResolution {
                package: "range-dep".to_string(),
                version: "1.0.0".to_string(),
                instance_id: None,
                source: None,
            },
        );

        let packages = vec![&gh_pkg, &tgz_pkg, &tag_v1, &tag_v2, &range_pkg];
        let deps = HashMap::from_iter([
            ("gh-dep".to_string(), "github:acme/widget#main".to_string()),
            (
                "tgz-dep".to_string(),
                "https://example.com/pkg.tgz".to_string(),
            ),
            ("tag-dep".to_string(), "legacy".to_string()),
            ("alias-tag".to_string(), "npm:tag-dep@beta".to_string()),
            ("range-dep".to_string(), "^1.0.0".to_string()),
        ]);

        let pinned = pin_unchanged_locked_roots_in_projection(&prior, &packages, &deps, false)
            .expect("unchanged git, tarball, and dist-tag roots must pin");
        assert_eq!(
            pinned.get("gh-dep").map(String::as_str),
            Some(format!("git+https://github.com/acme/widget.git#{sha}").as_str())
        );
        assert_eq!(
            pinned.get("tgz-dep").map(String::as_str),
            Some("https://example.com/pkg.tgz#sha512-abc123")
        );
        assert_eq!(pinned.get("tag-dep").map(String::as_str), Some("1.0.0"));
        assert_eq!(
            pinned.get("alias-tag").map(String::as_str),
            Some("npm:tag-dep@2.0.0-beta.1")
        );
        assert_eq!(
            pinned.get("range-dep").map(String::as_str),
            Some("^1.0.0"),
            "normal semver ranges must stay unpinned so dedupe can collapse them"
        );

        let git_only_pinned =
            pin_unchanged_locked_roots_in_projection(&prior, &packages, &deps, true)
                .expect("git-only mode must still pin unchanged git branch deps");
        assert_eq!(
            git_only_pinned.get("gh-dep").map(String::as_str),
            Some(format!("git+https://github.com/acme/widget.git#{sha}").as_str())
        );
        assert_eq!(
            git_only_pinned.get("tag-dep").map(String::as_str),
            Some("legacy")
        );

        // An explicit GitHub commit SHA that differs from the stale lockfile must NOT be overridden.
        let other_sha = "fedcba9876543210fedcba9876543210fedcba98";
        let mut stale_prior = prior.clone();
        stale_prior
            .importers
            .get_mut(".")
            .unwrap()
            .dependencies
            .insert(
                "gh-dep".to_string(),
                format!("git+https://github.com/acme/widget.git#{other_sha}"),
            );
        let stale_deps = HashMap::from_iter([(
            "gh-dep".to_string(),
            format!("git+https://github.com/acme/widget.git#{other_sha}"),
        )]);
        assert!(
            pin_unchanged_locked_roots_in_projection(&stale_prior, &packages, &stale_deps, false)
                .is_none(),
            "stale lockfile commit must not override a mismatched explicit GitHub SHA"
        );

        // `lpm update` sets `is_update = true`, allowing floating Git branch/tag dependencies
        // to advance, while `lpm dedupe --strategy highest` (`is_update = false`) preserves
        // unchanged locked Git commits.
        assert!(should_pin_unchanged_locked_git_roots(false, false));
        assert!(!should_pin_unchanged_locked_git_roots(false, true));
        assert!(!should_pin_unchanged_locked_git_roots(true, false));
        assert!(!should_pin_unchanged_locked_git_roots(true, true));

        // When no dependency is a Git specifier, git-only pinning returns None immediately
        // without opening the lockfile.
        let non_git_deps = HashMap::from_iter([("ms".to_string(), "^2.1.3".to_string())]);
        assert!(
            pin_unchanged_locked_git_roots_from_lockfile(
                Path::new("/nonexistent/path/lpm.lock"),
                &non_git_deps,
            )
            .is_none()
        );
    }

    #[test]
    fn eager_node_probe_skips_omitted_and_foreign_platform_optional_packages() {
        let bin_dir = tempfile::tempdir().unwrap();
        let policy = crate::engine_check::DependencyEnginePolicy::for_test_recorded_node(
            bin_dir.path(),
            "20.11.0",
        );
        let base_pkg = |name: &str, os: Option<Vec<&str>>| InstallPackage {
            instance_id: None,
            name: name.to_string(),
            version: "1.0.0".to_string(),
            source: "registry+https://registry.npmjs.org".to_string(),
            dependencies: Vec::new(),
            dependency_targets: HashMap::new(),
            aliases: HashMap::new(),
            optional_dependencies: None,
            root_link_names: None,
            is_direct: false,
            is_lpm: false,
            peers: Vec::new(),
            peer_targets: HashMap::new(),
            integrity: Some("sha512-test".to_string()),
            unpacked_size: None,
            registry_signatures: Vec::new(),
            registry_published_at: None,
            registry_publish_time_old_by_modified: false,
            packument_modified: None,
            platform: os.map(|values| lpm_resolver::PlatformMeta {
                os: values.into_iter().map(str::to_string).collect(),
                cpu: Vec::new(),
                libc: Vec::new(),
            }),
            node_engine: Some(">=18".to_string()),
            optional: true,
            tarball_url: Some(format!(
                "https://registry.npmjs.org/{name}/-/{name}-1.0.0.tgz"
            )),
            metadata_checked_for_tarball: true,
            manifest_fingerprint: None,
        };

        let foreign_pkg = base_pkg("foreign-native", Some(vec!["plan9"]));
        assert!(
            !should_eagerly_probe_node_runtime(&[foreign_pkg], false, &policy),
            "foreign-platform optional package must not launch eager node probe"
        );

        let compatible_pkg = base_pkg("host-native", None);
        assert!(
            !should_eagerly_probe_node_runtime(
                std::slice::from_ref(&compatible_pkg),
                true,
                &policy
            ),
            "omit_optional installs must not launch eager node probe"
        );
        assert!(
            should_eagerly_probe_node_runtime(&[compatible_pkg], false, &policy),
            "host-platform optional engine-constrained package should launch eager node probe"
        );
    }
}
