use super::prelude::*;
use super::state::ResolveState;
use super::types::{DepBehavior, Edge, NodeId, PeerRequirement};
use super::version::is_workspace_specifier;
use crate::effective_deps::{
    effective_dependencies, effective_dependency_canonical_key, effective_peer_canonical_key,
    effective_peer_dependencies,
};

/// Read one version's contiguous dependency records and push child edges.
pub(super) fn enqueue_child_deps(
    parent_id: NodeId,
    parent_canonical: &CanonicalKey,
    version: &NpmVersion,
    info: &CachedPackageInfo,
    state: &mut ResolveState,
) -> Result<(), ResolveError> {
    if let Some(conflict) = info.package_extension_conflict(version) {
        return Err(ResolveError::PackageExtensionConflict {
            package: parent_canonical.to_string(),
            version: version.to_string(),
            detail: conflict.to_owned(),
        });
    }
    let selected_from_workspace = info.workspace_versions.contains(version)
        || state.local_override_nodes.contains(&parent_id);

    if let Some(dependencies) = effective_dependencies(info, version) {
        for dependency in dependencies {
            let local_name = dependency.name;
            let range_str = dependency.range;
            // Bundled deps are vendored inside the parent's tarball
            // (`node_modules/<bundled>/` extracted alongside the parent's
            // own files). Skip enqueueing them as separate edges so the
            // resolver doesn't fetch a registry copy that the linker
            // might shadow over the bundled one. The extractor preserves
            // the in-tarball subtree implicitly; the resolver's job is
            // just to NOT introduce a redundant registry fetch.
            if dependency.bundled {
                tracing::debug!(
                    "skipping bundled dep {} of {}@{} — provided by parent's tarball",
                    local_name,
                    parent_canonical,
                    version,
                );
                continue;
            }

            let mut canonical = effective_dependency_canonical_key(&dependency);
            let optional = state.nodes[parent_id as usize].optional || dependency.optional;
            if optional && !state.include_optional_dependencies {
                tracing::debug!(
                    "skipping optional dep {} of {}@{} by install option",
                    local_name,
                    parent_canonical,
                    version,
                );
                continue;
            }

            if is_workspace_specifier(range_str) && selected_from_workspace {
                continue;
            }

            if state.overrides.has_removals() {
                let child_name = canonical.as_canonical_cow();
                if state.overrides.may_match_package(&child_name) {
                    let parent_name = parent_canonical.as_canonical_cow();
                    if let Some(entry) = state.overrides.find_unconditional_removal(
                        &child_name,
                        Some(&parent_name),
                        Some(version),
                    ) {
                        let hit = OverrideHit::removed(
                            entry,
                            child_name.into_owned(),
                            None,
                            Some(&parent_name),
                        )
                        .with_parent_version(Some(version));
                        state.overrides.record_hit(hit);
                        continue;
                    }
                }
            }

            let original_canonical = canonical.clone();
            if original_canonical.as_canonical_cow().as_ref() != local_name {
                state.record_edge_canonical_hop(
                    parent_id,
                    local_name,
                    original_canonical.clone(),
                    None,
                );
            }

            let range_str_owned: String;
            let range_str = if state.overrides.has_aliases() {
                let child_name = canonical.as_canonical_cow();
                if state.overrides.may_match_package(&child_name)
                    && let Some(entry) = state.overrides.find_unconditional_alias(
                        &child_name,
                        Some(parent_canonical.as_canonical_cow().as_ref()),
                        Some(version),
                    )
                    && let Some((alias_pkg, alias_target)) = entry.target.as_alias()
                {
                    let parent_name = parent_canonical.as_canonical_cow();
                    let hit = OverrideHit::aliased(
                        entry,
                        child_name.into_owned(),
                        None,
                        Some(&parent_name),
                    )
                    .with_parent_version(Some(version));
                    state.overrides.record_hit(hit);
                    let hops = state
                        .edge_canonical_hops
                        .entry(parent_id)
                        .or_default()
                        .entry(local_name.to_owned())
                        .or_default();
                    if !hops.iter().any(|(c, _)| c == &original_canonical) {
                        hops.push((original_canonical, None));
                    }
                    state
                        .alias_override_edges
                        .entry(parent_id)
                        .or_default()
                        .insert(local_name.to_owned());
                    canonical = CanonicalKey::from_dep_name(alias_pkg);
                    range_str_owned = match alias_target.as_workspace_or_local_version() {
                        Some(ver) => {
                            if alias_target.is_local_version() {
                                state
                                    .local_override_alias_edges
                                    .insert((parent_id, local_name.to_owned()));
                            }
                            ver.to_string()
                        }
                        None => alias_target.raw().to_string(),
                    };
                    range_str_owned.as_str()
                } else {
                    range_str
                }
            } else {
                range_str
            };

            // Registry-published packages should
            // never declare `workspace:` deps (npm rejects at publish
            // time), but a malformed cache entry or a future regression
            // could land one here. Skip with a specific log line rather
            // than the generic "invalid range" branch so the diagnosis
            // points at the actual cause.
            if is_workspace_specifier(range_str) {
                let ver_str = version.to_string();
                let detail = format!(
                    "invalid range for {local_name}@{range_str}: registry-published packages \
                     cannot declare workspace dependencies"
                );
                let error = ResolveError::DependencyFetch {
                    package: parent_canonical.to_string(),
                    version: ver_str.clone(),
                    detail: detail.clone(),
                };
                if optional {
                    tracing::warn!(
                        "optional dependency {local_name}@{range_str} from \
                         {parent_canonical}@{ver_str} is invalid: {detail}"
                    );
                    if !dependency.optional {
                        state.defer_optional_failure(parent_id, local_name.to_string(), error);
                    }
                    continue;
                }
                return Err(error);
            }

            let range = match state.parse_registry_spec_cached(range_str) {
                Ok(r) => r,
                Err(e) => {
                    let ver_str = version.to_string();
                    let parent_name = parent_canonical.to_string();
                    let child_name = canonical.to_string();
                    let exotic_kind = (!selected_from_workspace)
                        .then(|| crate::specifier::exotic_subdep_kind(range_str))
                        .flatten();
                    if exotic_kind.is_some()
                        && let Some(entry) = state
                            .overrides
                            .find_match_with_parent_version(
                                &child_name,
                                None,
                                Some(&parent_name),
                                Some(version),
                            )
                            .cloned()
                    {
                        if entry.target.is_remove() {
                            let hit =
                                OverrideHit::removed(&entry, child_name, None, Some(&parent_name))
                                    .with_parent_version(Some(version));
                            state.overrides.record_hit(hit);
                            continue;
                        }
                        if let Ok(override_range) =
                            NpmRange::parse_registry_spec(entry.target.raw())
                        {
                            state
                                .rescued_exotic_overrides
                                .entry(parent_id)
                                .or_default()
                                .push((local_name.to_owned(), entry));
                            override_range
                        } else if let Some(exotic_kind) =
                            exotic_kind.filter(|_| state.policy.block_exotic_subdeps())
                        {
                            let shown = crate::spec_without_url_secrets(range_str);
                            if optional {
                                tracing::warn!(
                                    "optional exotic {exotic_kind} dependency {local_name}@{shown} \
                                     from {parent_canonical}@{ver_str} skipped"
                                );
                            }
                            let error =
                                ResolveError::Resolution(Box::new(ResolutionErrorContext {
                                    package: child_name,
                                    requested: shown.into_owned(),
                                    dependency: local_name.to_owned(),
                                    required_by: Some(format!("{parent_canonical}@{ver_str}")),
                                    kind: ResolutionFailureKind::PolicyBlocked,
                                    reason: format!(
                                        "exotic {exotic_kind} subdependency blocked by \
                                     block-exotic-subdeps; override it to a registry version via \
                                     lpm.overrides"
                                    ),
                                    available_versions: None,
                                    newest_version: None,
                                    derivation: None,
                                }));
                            if optional {
                                if !dependency.optional {
                                    state.defer_optional_failure(
                                        parent_id,
                                        local_name.to_string(),
                                        error,
                                    );
                                }
                                continue;
                            }
                            return Err(error);
                        } else {
                            let shown = crate::spec_without_url_secrets(range_str);
                            let detail = format!("invalid range for {local_name}@{shown}: {e}");
                            if optional {
                                tracing::warn!(
                                    "optional dependency {local_name}@{shown} from \
                                     {parent_canonical}@{ver_str} is invalid: {e}"
                                );
                                continue;
                            }
                            return Err(ResolveError::DependencyFetch {
                                package: parent_canonical.to_string(),
                                version: ver_str,
                                detail,
                            });
                        }
                    } else if let Some(exotic_kind) =
                        exotic_kind.filter(|_| state.policy.block_exotic_subdeps())
                    {
                        let shown = crate::spec_without_url_secrets(range_str);
                        if optional {
                            tracing::warn!(
                                "optional exotic {exotic_kind} dependency {local_name}@{shown} \
                                 from {parent_canonical}@{ver_str} skipped"
                            );
                        }
                        let error = ResolveError::Resolution(Box::new(ResolutionErrorContext {
                            package: child_name,
                            requested: shown.into_owned(),
                            dependency: local_name.to_owned(),
                            required_by: Some(format!("{parent_canonical}@{ver_str}")),
                            kind: ResolutionFailureKind::PolicyBlocked,
                            reason: format!(
                                "exotic {exotic_kind} subdependency blocked by \
                                 block-exotic-subdeps; override it to a registry version via \
                                 lpm.overrides"
                            ),
                            available_versions: None,
                            newest_version: None,
                            derivation: None,
                        }));
                        if optional {
                            if !dependency.optional {
                                state.defer_optional_failure(
                                    parent_id,
                                    local_name.to_string(),
                                    error,
                                );
                            }
                            continue;
                        }
                        return Err(error);
                    } else {
                        let shown = crate::spec_without_url_secrets(range_str);
                        let detail = format!("invalid range for {local_name}@{shown}: {e}");
                        if optional {
                            tracing::warn!(
                                "optional dependency {local_name}@{shown} from \
                                 {parent_canonical}@{ver_str} is invalid: {e}"
                            );
                            continue;
                        }
                        return Err(ResolveError::DependencyFetch {
                            package: parent_canonical.to_string(),
                            version: ver_str,
                            detail,
                        });
                    }
                }
            };

            state.task_queue.push_back(Edge {
                parent: parent_id,
                local_name: local_name.to_owned(),
                canonical,
                range,
                behavior: DepBehavior {
                    peer: false,
                    optional: dependency.optional,
                    from_local_override: false,
                },
            });
            state.work_stats.child_edge_enqueued_count =
                state.work_stats.child_edge_enqueued_count.saturating_add(1);
        }
    }

    // Capture `peerDependencies` entries that are not shadowed by a regular
    // dependency on the same local name. Peers are NOT pushed onto
    // `state.task_queue` because they must NOT become `n.children` edges —
    // see the [`PeerRequirement`] doc + the v2 graph-key rationale on
    // `state.peer_requirements`.
    //
    // Same alias / workspace / range-parse defenses as the regular-deps
    // loop above; bundled-deps gate doesn't apply to peers (npm forbids
    // peerBundle interactions; no real package ships both).
    if let Some(peers) = effective_peer_dependencies(info, version) {
        for peer in peers {
            let peer_name = peer.name;
            let peer_range_str = peer.range;

            if is_workspace_specifier(peer_range_str) && selected_from_workspace {
                continue;
            }

            // Alias-aware canonical lookup. Mirrors the regular-deps
            // loop: a `"peer-local": "npm:target@range"` declaration
            // (rare on peers, but legal) keys the requirement on
            // `target` so the resolver consults the correct manifest.
            let mut canonical = effective_peer_canonical_key(&peer);
            if state.overrides.has_removals() {
                let peer_canonical_name = canonical.as_canonical_cow();
                if state.overrides.may_match_package(&peer_canonical_name) {
                    let parent_name = parent_canonical.as_canonical_cow();
                    if let Some(entry) = state.overrides.find_unconditional_removal(
                        &peer_canonical_name,
                        Some(&parent_name),
                        Some(version),
                    ) {
                        let hit = OverrideHit::removed(
                            entry,
                            peer_canonical_name.into_owned(),
                            None,
                            Some(&parent_name),
                        )
                        .with_parent_version(Some(version));
                        state.overrides.record_hit(hit);
                        state.removed_peers.insert((
                            lpm_common::ResolutionNodeId::new(parent_id),
                            peer_name.to_owned(),
                        ));
                        continue;
                    }
                }
            }

            let peer_range_owned: String;
            let mut peer_range_overridden = false;
            let mut peer_from_local_override = false;
            let peer_range_str = if state.overrides.has_aliases() {
                let peer_name_key = canonical.as_canonical_cow();
                if state.overrides.may_match_package(&peer_name_key)
                    && let Some(entry) = state.overrides.find_unconditional_alias(
                        &peer_name_key,
                        Some(parent_canonical.as_canonical_cow().as_ref()),
                        Some(version),
                    )
                    && let Some((alias_pkg, alias_target)) = entry.target.as_alias()
                {
                    let parent_name = parent_canonical.as_canonical_cow();
                    let hit = OverrideHit::aliased(
                        entry,
                        peer_name_key.into_owned(),
                        None,
                        Some(&parent_name),
                    )
                    .with_parent_version(Some(version));
                    state.overrides.record_hit(hit);
                    canonical = CanonicalKey::from_dep_name(alias_pkg);
                    peer_range_overridden = true;
                    peer_from_local_override = alias_target.is_local_version();
                    peer_range_owned = match alias_target.as_workspace_or_local_version() {
                        Some(ver) => ver.to_string(),
                        None => alias_target.raw().to_string(),
                    };
                    peer_range_owned.as_str()
                } else {
                    peer_range_str
                }
            } else {
                peer_range_str
            };

            // `workspace:` peers from a registry-published package
            // shouldn't exist (npm rejects them at publish time).
            // Skip with a specific log rather than letting
            // `NpmRange::parse` emit an opaque error.
            if is_workspace_specifier(peer_range_str) {
                let ver_str = version.to_string();
                tracing::warn!(
                    "ignoring `workspace:` peer dep '{}' from {}@{} → {} \
                     (workspace: must be resolved upstream by lpm-workspace; \
                     a registry-published package should not declare it)",
                    peer_range_str,
                    parent_canonical,
                    ver_str,
                    peer_name,
                );
                if peer.optional {
                    continue;
                }
                return Err(ResolveError::DependencyFetch {
                    package: parent_canonical.to_string(),
                    version: ver_str,
                    detail: format!(
                        "invalid peer range for {peer_name}@{peer_range_str}: registry-published packages cannot declare workspace peers"
                    ),
                });
            }

            let range = match state.parse_registry_spec_cached(peer_range_str) {
                Ok(r) => r,
                Err(e) => {
                    let ver_str = version.to_string();
                    if peer.optional {
                        tracing::warn!(
                            "invalid peer range '{}' on {}@{} → {}: {e}",
                            crate::spec_without_url_secrets(peer_range_str),
                            parent_canonical,
                            ver_str,
                            peer_name,
                        );
                        continue;
                    }
                    if state.policy.block_exotic_subdeps()
                        && !selected_from_workspace
                        && let Some(exotic_kind) =
                            crate::specifier::exotic_subdep_kind(peer_range_str)
                    {
                        let shown = crate::spec_without_url_secrets(peer_range_str);
                        return Err(ResolveError::Resolution(Box::new(ResolutionErrorContext {
                            package: canonical.to_string(),
                            requested: shown.into_owned(),
                            dependency: peer_name.to_owned(),
                            required_by: Some(format!("{parent_canonical}@{ver_str}")),
                            kind: ResolutionFailureKind::PolicyBlocked,
                            reason: format!(
                                "exotic {exotic_kind} peer subdependency blocked by \
                                 block-exotic-subdeps; update or replace the requiring package"
                            ),
                            available_versions: None,
                            newest_version: None,
                            derivation: None,
                        })));
                    }
                    let shown = crate::spec_without_url_secrets(peer_range_str);
                    return Err(ResolveError::DependencyFetch {
                        package: parent_canonical.to_string(),
                        version: ver_str,
                        detail: format!("invalid peer range for {peer_name}@{shown}: {e}"),
                    });
                }
            };

            state.peer_requirements.push(PeerRequirement {
                consumer: parent_id,
                peer_name: peer_name.to_owned(),
                canonical,
                range,
                optional: peer.optional,
                range_overridden: peer_range_overridden,
                from_local_override: peer_from_local_override,
            });
            state.work_stats.peer_requirement_count =
                state.work_stats.peer_requirement_count.saturating_add(1);
        }
    }
    Ok(())
}
