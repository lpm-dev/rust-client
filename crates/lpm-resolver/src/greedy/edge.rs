use super::deps::enqueue_child_deps;
use super::policy::{PolicyBlock, handle_no_version, handle_policy_blocked};
use super::prelude::*;
use super::state::{ResolveState, ResolvedNodeBuilder};
use super::types::{Edge, NodeId};
use super::version::{VersionPick, find_best_version_with_policy_for_parent_edge};

#[inline]
pub(super) fn is_direct_manifest_edge(edge: &Edge, state: &ResolveState) -> bool {
    edge.parent == 0
        && !state.promoted_non_direct_names.contains(&edge.local_name)
        && !state.promoted_source_parents.contains_key(&edge.local_name)
        && !state.undeclared_root_names.contains(&edge.local_name)
        && !state
            .synthesized_ambient_peer_roots
            .contains(&edge.local_name)
}

#[inline]
pub(super) fn edge_prefers_lowest(edge: &Edge, state: &ResolveState) -> bool {
    state.policy.resolution_mode() == crate::policy::ResolutionMode::LowestDirect
        && is_direct_manifest_edge(edge, state)
}

/// Select or reuse an exact package identity, applying overrides before a
/// missing natural candidate can fail or omit the edge.
#[cfg(test)]
pub(super) fn process_edge(
    edge: &Edge,
    info: &CachedPackageInfo,
    state: &mut ResolveState,
) -> Result<(), ResolveError> {
    process_edge_with_preferred(edge, info, None, state)
}

pub(super) fn match_promoted_override<'a>(
    overrides: &'a OverrideSet,
    canonical_name: &str,
    natural: Option<&NpmVersion>,
    parents: &'a [(String, Option<NpmVersion>)],
) -> Option<(&'a crate::overrides::OverrideEntry, Option<&'a str>)> {
    if parents.is_empty() {
        return overrides
            .find_match_with_parent_version(canonical_name, natural, None, None)
            .map(|entry| (entry, None));
    }
    let mut all_removed = true;
    let mut best_removed: Option<((bool, u8, u8), &'a crate::overrides::OverrideEntry, &'a str)> =
        None;
    let mut best_non_removed: Option<(
        (bool, u8, u8),
        &'a crate::overrides::OverrideEntry,
        &'a str,
    )> = None;
    for (parent_name, parent_version) in parents {
        match overrides.find_match_with_parent_version(
            canonical_name,
            natural,
            Some(parent_name.as_str()),
            parent_version.as_ref(),
        ) {
            Some(entry) if entry.target.is_remove() => {
                let key = entry.precedence_key();
                if best_removed.is_none_or(|(best_key, _, _)| key > best_key) {
                    best_removed = Some((key, entry, parent_name.as_str()));
                }
            }
            Some(entry) => {
                all_removed = false;
                let key = entry.precedence_key();
                if best_non_removed.is_none_or(|(best_key, _, _)| key > best_key) {
                    best_non_removed = Some((key, entry, parent_name.as_str()));
                }
            }
            None => {
                all_removed = false;
            }
        }
    }
    if all_removed {
        best_removed.map(|(_, entry, parent)| (entry, Some(parent)))
    } else {
        best_non_removed.map(|(_, entry, parent)| (entry, Some(parent)))
    }
}

pub(super) fn edge_resolves_to_local_override(
    edge: &Edge,
    info: &CachedPackageInfo,
    state: &ResolveState,
) -> bool {
    if info.local_override_manifests.is_none() {
        return false;
    }
    if edge.behavior.from_local_override
        && edge
            .range
            .exact_version_ref()
            .is_some_and(|version| info.has_local_override_version(version))
    {
        return true;
    }
    if !state.local_override_alias_edges.is_empty()
        && state
            .local_override_alias_edges
            .contains(&(edge.parent, edge.local_name.clone()))
        && edge
            .range
            .exact_version_ref()
            .is_some_and(|version| info.has_local_override_version(version))
    {
        return true;
    }
    if !state.rescued_exotic_overrides.is_empty()
        && state
            .rescued_exotic_overrides
            .get(&edge.parent)
            .is_some_and(|entries| {
                entries.iter().any(|(local, entry)| {
                    local.as_str() == edge.local_name.as_str()
                        && entry
                            .target
                            .as_local_version()
                            .is_some_and(|version| info.has_local_override_version(version))
                })
            })
    {
        return true;
    }
    if !state.overrides.has_local_targets() {
        return false;
    }
    let canonical = edge.canonical.as_canonical_cow();
    if !state.overrides.may_match_package(&canonical) {
        return false;
    }
    let promoted_parents = (edge.parent == 0)
        .then(|| state.promoted_source_parents.get(&edge.local_name))
        .flatten();
    if let Some(parents) = promoted_parents {
        if parents.is_empty() {
            return state
                .overrides
                .find_unconditional_local_override(&canonical, None, None)
                .and_then(|entry| entry.target.as_local_version())
                .is_some_and(|version| info.has_local_override_version(version));
        }
        return parents.iter().all(|(parent_name, parent_version)| {
            state
                .overrides
                .find_unconditional_local_override(
                    &canonical,
                    Some(parent_name.as_str()),
                    parent_version.as_ref(),
                )
                .and_then(|entry| entry.target.as_local_version())
                .is_some_and(|version| info.has_local_override_version(version))
        });
    }
    let parent = (edge.parent != 0).then(|| {
        state.nodes[edge.parent as usize]
            .canonical
            .as_canonical_cow()
    });
    let parent_version = (edge.parent != 0).then(|| &state.nodes[edge.parent as usize].version);
    state
        .overrides
        .find_unconditional_local_override(&canonical, parent.as_deref(), parent_version)
        .and_then(|entry| entry.target.as_local_version())
        .is_some_and(|version| info.has_local_override_version(version))
}

pub(super) fn process_edge_with_preferred(
    edge: &Edge,
    info: &CachedPackageInfo,
    preferred: Option<NpmVersion>,
    state: &mut ResolveState,
) -> Result<(), ResolveError> {
    state.work_stats.edge_process_count = state.work_stats.edge_process_count.saturating_add(1);
    let is_local_override_alias = !state.local_override_alias_edges.is_empty()
        && state
            .local_override_alias_edges
            .remove(&(edge.parent, edge.local_name.clone()));
    if (is_local_override_alias || edge.behavior.from_local_override)
        && let Some(exact) = edge.range.exact_version_ref()
        && info.has_local_override_version(exact)
    {
        return process_edge_inner(edge, info, Some((exact.clone(), true, None, true)), state);
    }
    if state.overrides.is_empty()
        || (edge.parent == 0
            && state
                .synthesized_ambient_peer_roots
                .contains(&edge.local_name))
    {
        return process_edge_inner(
            edge,
            info,
            preferred.map(|version| (version, false, None, false)),
            state,
        );
    }

    let canonical = edge.canonical.as_canonical_cow();
    let rescued_entry = if !state.rescued_exotic_overrides.is_empty() {
        let mut found = None;
        let remove_parent =
            if let Some(entries) = state.rescued_exotic_overrides.get_mut(&edge.parent) {
                if let Some(pos) = entries
                    .iter()
                    .position(|(local, _)| local.as_str() == edge.local_name.as_str())
                {
                    found = Some(entries.swap_remove(pos).1);
                }
                entries.is_empty()
            } else {
                false
            };
        if remove_parent {
            state.rescued_exotic_overrides.remove(&edge.parent);
        }
        found
    } else {
        None
    };
    if let Some(entry) = rescued_entry {
        let parent = (edge.parent != 0).then(|| {
            state.nodes[edge.parent as usize]
                .canonical
                .as_canonical_cow()
        });
        let parent_version = (edge.parent != 0).then(|| &state.nodes[edge.parent as usize].version);
        let prefer_lowest = edge_prefers_lowest(edge, state);
        match select_override_target_for_edge(
            &edge.canonical,
            info,
            &entry.target,
            &state.policy,
            prefer_lowest,
        ) {
            Ok(forced) => {
                let from_local_override = entry.target.is_local_version();
                let hit = OverrideHit::changed_selection(
                    &entry,
                    canonical.into_owned(),
                    None,
                    &forced,
                    parent.as_deref(),
                )
                .map(|h| {
                    h.with_parent_version(parent_version)
                        .with_root_slot((edge.parent == 0).then_some(edge.local_name.as_str()))
                });
                return process_edge_inner(
                    edge,
                    info,
                    Some((forced, true, hit, from_local_override)),
                    state,
                );
            }
            Err(rejection) => {
                let target = crate::spec_without_url_secrets(entry.target.raw()).into_owned();
                let reason = rejection.to_string();
                tracing::warn!(
                    "override {} could not select target {} for {}: {}",
                    entry.raw_key,
                    target,
                    canonical,
                    reason,
                );
                state
                    .overrides
                    .record_warning(crate::overrides::OverrideWarning {
                        raw_key: entry.raw_key.clone(),
                        source: entry.source,
                        package: canonical.as_ref().to_owned(),
                        target,
                        reason,
                        via_root_slots: (edge.parent == 0)
                            .then(|| edge.local_name.clone())
                            .into_iter()
                            .collect(),
                        parent_resolution_ids: (edge.parent != 0)
                            .then(|| lpm_common::ResolutionNodeId::new(edge.parent))
                            .into_iter()
                            .collect(),
                    });
                return match rejection {
                    crate::provider::OverrideTargetRejection::ReleaseAge {
                        remaining_secs,
                        minimum_secs,
                    } => {
                        let version = info
                            .versions
                            .iter()
                            .find(|v| info.range_satisfies(&edge.range, v))
                            .cloned()
                            .unwrap_or_else(|| NpmVersion::new(0, 0, 0));
                        handle_policy_blocked(
                            edge,
                            PolicyBlock::ReleaseAge {
                                version,
                                remaining_secs,
                                minimum_secs,
                            },
                            state,
                        )
                    }
                    crate::provider::OverrideTargetRejection::MissingReleaseTime
                    | crate::provider::OverrideTargetRejection::NewerThanKeptDocument
                    | crate::provider::OverrideTargetRejection::BeforeCutoff { .. }
                    | crate::provider::OverrideTargetRejection::BeforeMissingTime { .. } => {
                        if edge_is_optional_in_context(edge, state) {
                            return Ok(());
                        }
                        let shown_target = crate::spec_without_url_secrets(entry.target.raw());
                        let required_by = state.nodes.get(edge.parent as usize).and_then(|node| {
                            (!matches!(node.canonical, CanonicalKey::Root))
                                .then(|| format!("{}@{}", node.canonical, node.version))
                        });
                        Err(ResolveError::Resolution(Box::new(ResolutionErrorContext {
                            package: canonical.into_owned(),
                            requested: shown_target.into_owned(),
                            dependency: edge.local_name.clone(),
                            required_by,
                            kind: ResolutionFailureKind::PolicyBlocked,
                            reason: format!(
                                "override {} could not select target {}: {rejection}",
                                entry.raw_key,
                                crate::spec_without_url_secrets(entry.target.raw()),
                            ),
                            available_versions: None,
                            newest_version: None,
                            derivation: None,
                        })))
                    }
                    crate::provider::OverrideTargetRejection::TrustPolicy(reason) => {
                        let version = info
                            .versions
                            .iter()
                            .find(|v| info.range_satisfies(&edge.range, v))
                            .cloned()
                            .unwrap_or_else(|| NpmVersion::new(0, 0, 0));
                        handle_policy_blocked(
                            edge,
                            PolicyBlock::TrustPolicy { version, reason },
                            state,
                        )
                    }
                    crate::provider::OverrideTargetRejection::FirewallBlocked(failure) => {
                        let error = ResolveError::Registry {
                            package: edge.canonical.to_string(),
                            edge: None,
                            failure: *failure,
                        };
                        super::manifest::propagate_fetch_error(edge, &error, state)
                    }
                    crate::provider::OverrideTargetRejection::PlatformIncompatible => {
                        handle_no_version(edge, info, true, state)
                    }
                    crate::provider::OverrideTargetRejection::NotPublished => {
                        handle_no_version(edge, info, false, state)
                    }
                };
            }
        }
    }
    if !state.overrides.may_match_package(canonical.as_ref()) {
        return process_edge_inner(
            edge,
            info,
            preferred.map(|version| (version, false, None, false)),
            state,
        );
    }

    let parent = (edge.parent != 0).then(|| {
        state.nodes[edge.parent as usize]
            .canonical
            .as_canonical_cow()
    });
    let parent_version = (edge.parent != 0).then(|| &state.nodes[edge.parent as usize].version);
    let natural_pick = preferred.map_or_else(
        || {
            let is_direct = is_direct_manifest_edge(edge, state);
            let parent_ctx = (edge.parent != 0).then(|| {
                let node = &state.nodes[edge.parent as usize];
                (
                    &node.canonical,
                    &node.version,
                    state.edge_canonical_hops_for(edge),
                )
            });
            find_best_version_with_policy_for_parent_edge(
                &edge.canonical,
                &edge.local_name,
                parent_ctx,
                info,
                &edge.range,
                &state.policy,
                is_direct,
            )
        },
        VersionPick::Picked,
    );
    let natural = match &natural_pick {
        VersionPick::Picked(version) => Some(version),
        _ => None,
    };
    let promoted_parents = (edge.parent == 0)
        .then(|| state.promoted_source_parents.get(&edge.local_name))
        .flatten();
    let matched = if let Some(parents) = promoted_parents {
        match_promoted_override(&state.overrides, &canonical, natural, parents)
    } else {
        state
            .overrides
            .find_match_with_parent_version(&canonical, natural, parent.as_deref(), parent_version)
            .map(|entry| (entry, parent.as_deref()))
    };
    if let Some((entry, hit_parent)) = matched {
        if entry.target.is_remove() {
            if edge.parent == 0
                && promoted_parents.is_none()
                && !state.undeclared_root_names.contains(&edge.local_name)
            {
                return Err(ResolveError::Resolution(Box::new(
                    state.edge_resolution_context(
                        edge,
                        ResolutionFailureKind::PolicyBlocked,
                        format!(
                            "cannot remove direct dependency `{}` via override `{}` (`\"-\"`); remove it from package.json instead",
                            edge.local_name, entry.raw_key,
                        ),
                        None,
                        None,
                    ),
                )));
            }
            let hit =
                OverrideHit::removed(entry, canonical.as_ref().to_owned(), natural, hit_parent)
                    .with_parent_version(parent_version);
            state.overrides.record_hit(hit);
            if let Some(parents) = promoted_parents {
                for (parent_name, pver) in parents {
                    if let Some(parent_entry) = state.overrides.find_match_with_parent_version(
                        &canonical,
                        natural,
                        Some(parent_name.as_str()),
                        pver.as_ref(),
                    ) && parent_entry.target.is_remove()
                    {
                        let parent_hit = OverrideHit::removed(
                            parent_entry,
                            canonical.as_ref().to_owned(),
                            natural,
                            Some(parent_name.as_str()),
                        )
                        .with_parent_version(pver.as_ref());
                        state.overrides.record_hit(parent_hit);
                    }
                }
            }
            return Ok(());
        }
        if let Some((alias_pkg, alias_target)) = entry.target.as_alias()
            && canonical.as_ref() != alias_pkg
            && let Ok(redirect_range) = alias_target.redirect_range()
        {
            const MAX_ALIAS_REDIRECT_HOPS: u8 = 8;
            let counts = state
                .alias_redirect_counts
                .get_or_insert_with(|| Box::new(AHashMap::new()));
            let hops = counts
                .entry((edge.parent, edge.local_name.clone()))
                .or_insert(0);
            *hops = hops.saturating_add(1);
            if *hops > MAX_ALIAS_REDIRECT_HOPS {
                return Err(ResolveError::VersionChoice {
                    package: canonical.as_ref().to_owned(),
                    detail: format!(
                        "cyclic alias override detected while redirecting '{}' to '{alias_pkg}' (via {})",
                        canonical.as_ref(),
                        entry.raw_key
                    ),
                });
            }
            let hit =
                OverrideHit::aliased(entry, canonical.as_ref().to_owned(), natural, hit_parent)
                    .with_parent_version(parent_version)
                    .with_root_slot((edge.parent == 0).then_some(edge.local_name.as_str()));
            state.overrides.record_hit(hit);
            if edge.parent == 0 {
                if alias_pkg != edge.local_name {
                    state
                        .root_aliases
                        .insert(edge.local_name.clone(), alias_pkg.to_string());
                } else {
                    state.root_aliases.remove(&edge.local_name);
                }
            }
            let hop_entry = (edge.canonical.clone(), natural.cloned());
            let hops = state
                .edge_canonical_hops
                .entry(edge.parent)
                .or_default()
                .entry(edge.local_name.clone())
                .or_default();
            if let Some(slot) = hops
                .iter_mut()
                .find(|(c, nat)| c == &hop_entry.0 && nat.is_none())
            {
                slot.1 = hop_entry.1;
            } else if !hops.contains(&hop_entry) {
                hops.push(hop_entry);
            }
            let mut redirected = edge.clone();
            redirected.canonical = CanonicalKey::from_dep_name(alias_pkg);
            redirected.range = redirect_range;
            state
                .alias_override_edges
                .entry(edge.parent)
                .or_default()
                .insert(edge.local_name.clone());
            if alias_target.is_local_version() {
                state
                    .local_override_alias_edges
                    .insert((edge.parent, edge.local_name.clone()));
            }
            state.task_queue.push_back(redirected);
            return Ok(());
        }
        let prefer_lowest = edge_prefers_lowest(edge, state);
        match select_override_target_for_edge(
            &edge.canonical,
            info,
            &entry.target,
            &state.policy,
            prefer_lowest,
        ) {
            Ok(forced) => {
                let from_local_override = entry.target.is_local_version();
                if let Some(parents) = promoted_parents {
                    for (parent_name, pver) in parents {
                        if let Some(parent_entry) = state.overrides.find_match_with_parent_version(
                            &canonical,
                            natural,
                            Some(parent_name.as_str()),
                            pver.as_ref(),
                        ) && !parent_entry.target.is_remove()
                            && parent_entry.target.semantically_eq(&entry.target)
                            && let Some(parent_hit) = OverrideHit::changed_selection(
                                parent_entry,
                                canonical.as_ref().to_owned(),
                                natural,
                                &forced,
                                Some(parent_name.as_str()),
                            )
                        {
                            state
                                .overrides
                                .record_hit(parent_hit.with_parent_version(pver.as_ref()));
                        }
                    }
                }
                let hit = OverrideHit::changed_selection(
                    entry,
                    canonical.into_owned(),
                    natural,
                    &forced,
                    hit_parent,
                )
                .map(|h| {
                    h.with_parent_version(parent_version)
                        .with_root_slot((edge.parent == 0).then_some(edge.local_name.as_str()))
                });
                return process_edge_inner(
                    edge,
                    info,
                    Some((forced, true, hit, from_local_override)),
                    state,
                );
            }
            Err(crate::provider::OverrideTargetRejection::FirewallBlocked(failure)) => {
                let error = ResolveError::Registry {
                    package: edge.canonical.to_string(),
                    edge: None,
                    failure: *failure,
                };
                return super::manifest::propagate_fetch_error(edge, &error, state);
            }
            Err(rejection) => {
                if entry.target.is_workspace_or_local_version() {
                    let kind = if entry.target.is_local_version() {
                        "local"
                    } else {
                        "workspace"
                    };
                    return Err(ResolveError::VersionChoice {
                        package: canonical.into_owned(),
                        detail: format!(
                            "{kind} override `{}` -> `{}` could not select {kind} package: {}",
                            entry.raw_key,
                            entry.target.raw(),
                            rejection,
                        ),
                    });
                }
                let target = crate::spec_without_url_secrets(entry.target.raw()).into_owned();
                let reason = rejection.to_string();
                tracing::warn!(
                    "override {} could not select target {} for {}: {}",
                    entry.raw_key,
                    target,
                    canonical,
                    reason,
                );
                state
                    .overrides
                    .record_warning(crate::overrides::OverrideWarning {
                        raw_key: entry.raw_key.clone(),
                        source: entry.source,
                        package: canonical.as_ref().to_owned(),
                        target,
                        reason,
                        via_root_slots: (edge.parent == 0)
                            .then(|| edge.local_name.clone())
                            .into_iter()
                            .collect(),
                        parent_resolution_ids: (edge.parent != 0)
                            .then(|| lpm_common::ResolutionNodeId::new(edge.parent))
                            .into_iter()
                            .collect(),
                    });
            }
        }
    }
    match natural_pick {
        VersionPick::Picked(version) => {
            process_edge_inner(edge, info, Some((version, false, None, false)), state)
        }
        VersionPick::NoSatisfying => handle_no_version(edge, info, false, state),
        VersionPick::BlockedByReleaseAge {
            version,
            remaining_secs,
            minimum_secs,
        } => handle_policy_blocked(
            edge,
            PolicyBlock::ReleaseAge {
                version,
                remaining_secs,
                minimum_secs,
            },
            state,
        ),
        VersionPick::BlockedByBeforeCutoff {
            version,
            published_unix,
        } => {
            let published_at = published_unix.map(|secs| {
                info.published_at_unix_and_raw_for(&version)
                    .1
                    .and_then(crate::policy::parse_npm_time_nanos)
                    .map_or_else(
                        || crate::policy::format_before_cutoff_rfc3339(secs),
                        crate::policy::format_before_cutoff_nanos_rfc3339,
                    )
            });
            handle_policy_blocked(
                edge,
                PolicyBlock::BeforeCutoff {
                    version,
                    before_cutoff_nanos: state.policy.before_cutoff_nanos().unwrap_or_default(),
                    published_at,
                },
                state,
            )
        }
        VersionPick::BlockedByTrustPolicy { version, reason } => {
            handle_policy_blocked(edge, PolicyBlock::TrustPolicy { version, reason }, state)
        }
        VersionPick::BlockedByFirewall(failure) => {
            let error = ResolveError::Registry {
                package: edge.canonical.to_string(),
                edge: None,
                failure: *failure,
            };
            super::manifest::propagate_fetch_error(edge, &error, state)
        }
        VersionPick::MissingLockedVersion { version } => Err(
            super::policy::missing_locked_version_error(edge, info, &version, state),
        ),
    }
}

/// Whether `edge` is optional as the graph stands now: its manifest marks it
/// optional, or its parent is still optional.
pub(super) fn edge_is_optional_in_context(edge: &Edge, state: &ResolveState) -> bool {
    edge.behavior.optional
        || state
            .nodes
            .get(edge.parent as usize)
            .is_some_and(|parent| parent.optional)
}

pub(super) fn mark_node_required_closure(state: &mut ResolveState, node_id: NodeId) {
    if !state.nodes[node_id as usize].optional {
        return;
    }
    let mut pending = Vec::with_capacity(64);
    pending.push(node_id);
    while let Some(current_id) = pending.pop() {
        let node = &mut state.nodes[current_id as usize];
        if !node.optional {
            continue;
        }
        node.optional = false;
        let optional_edges = &state.optional_edges;
        pending.extend(
            node.children
                .iter()
                .filter(|(_, child_id)| !optional_edges.contains(&(current_id, *child_id)))
                .map(|(_, child_id)| *child_id),
        );
    }
}

pub(super) fn promote_host_materializable_closure(state: &mut ResolveState, node_id: NodeId) {
    let start = &mut state.nodes[node_id as usize];
    if start.host_materializable || !start.self_platform_compatible {
        return;
    }
    start.host_materializable = true;
    let mut pending = Vec::with_capacity(32);
    pending.push(node_id);
    while let Some(current_id) = pending.pop() {
        let deferred = {
            let node = &mut state.nodes[current_id as usize];
            node.deferred_selected_event.take().map(|mut event| {
                event.optional = node.optional;
                *event
            })
        };
        if let Some(event) = deferred {
            state.send_selected_event(event);
        }
        let child_len = state.nodes[current_id as usize].children.len();
        for idx in 0..child_len {
            let child_id = state.nodes[current_id as usize].children[idx].1;
            let child = &mut state.nodes[child_id as usize];
            if !child.host_materializable && child.self_platform_compatible {
                child.host_materializable = true;
                pending.push(child_id);
            }
        }
    }
}

fn newest_satisfying_root_node(
    state: &ResolveState,
    edge: &Edge,
    info: &CachedPackageInfo,
) -> Option<NodeId> {
    let ids = state.declared_root_nodes.get(&edge.canonical)?;
    ids.iter()
        .filter_map(|&id| {
            if state.local_override_nodes.contains(&id) {
                return None;
            }
            let node = state.nodes.get(id as usize)?;
            info.range_satisfies(&edge.range, &node.version)
                .then_some((&node.version, id))
        })
        .max_by(|(left, _), (right, _)| left.cmp(right))
        .map(|(_, id)| id)
}

/// Compatible transitive edges prefer a manifest-root version unless an
/// override requires exact identity.
fn process_edge_inner(
    edge: &Edge,
    info: &CachedPackageInfo,
    selected: Option<(NpmVersion, bool, Option<OverrideHit>, bool)>,
    state: &mut ResolveState,
) -> Result<(), ResolveError> {
    let is_root_edge = edge.parent == 0;

    let preselected = selected.is_some();
    let (target_version, override_selected, override_hit, from_local_override) = match selected {
        Some(selection) => selection,
        None => {
            let is_direct = is_direct_manifest_edge(edge, state);
            let parent_ctx = (edge.parent != 0).then(|| {
                let node = &state.nodes[edge.parent as usize];
                (
                    &node.canonical,
                    &node.version,
                    state.edge_canonical_hops_for(edge),
                )
            });
            let version = match find_best_version_with_policy_for_parent_edge(
                &edge.canonical,
                &edge.local_name,
                parent_ctx,
                info,
                &edge.range,
                &state.policy,
                is_direct,
            ) {
                VersionPick::Picked(v) => v,
                VersionPick::NoSatisfying => {
                    return handle_no_version(edge, info, false, state);
                }
                VersionPick::BlockedByReleaseAge {
                    version,
                    remaining_secs,
                    minimum_secs,
                } => {
                    return handle_policy_blocked(
                        edge,
                        PolicyBlock::ReleaseAge {
                            version,
                            remaining_secs,
                            minimum_secs,
                        },
                        state,
                    );
                }
                VersionPick::BlockedByBeforeCutoff {
                    version,
                    published_unix,
                } => {
                    let published_at = published_unix.map(|secs| {
                        info.published_at_unix_and_raw_for(&version)
                            .1
                            .and_then(crate::policy::parse_npm_time_nanos)
                            .map_or_else(
                                || crate::policy::format_before_cutoff_rfc3339(secs),
                                crate::policy::format_before_cutoff_nanos_rfc3339,
                            )
                    });
                    return handle_policy_blocked(
                        edge,
                        PolicyBlock::BeforeCutoff {
                            version,
                            before_cutoff_nanos: state
                                .policy
                                .before_cutoff_nanos()
                                .unwrap_or_default(),
                            published_at,
                        },
                        state,
                    );
                }
                VersionPick::BlockedByTrustPolicy { version, reason } => {
                    return handle_policy_blocked(
                        edge,
                        PolicyBlock::TrustPolicy { version, reason },
                        state,
                    );
                }
                VersionPick::BlockedByFirewall(failure) => {
                    let error = ResolveError::Registry {
                        package: edge.canonical.to_string(),
                        edge: None,
                        failure: *failure,
                    };
                    return super::manifest::propagate_fetch_error(edge, &error, state);
                }
                VersionPick::MissingLockedVersion { version } => {
                    return Err(super::policy::missing_locked_version_error(
                        edge, info, &version, state,
                    ));
                }
            };
            (version, false, None, false)
        }
    };

    if preselected && !from_local_override {
        if let Some(failure) = info.refused_exact_version_failure(&target_version) {
            let error = ResolveError::Registry {
                package: edge.canonical.to_string(),
                edge: None,
                failure: failure.clone(),
            };
            return super::manifest::propagate_fetch_error(edge, &error, state);
        }
        match release_age_status_for_version(&edge.canonical, info, &target_version, &state.policy)
        {
            ReleaseTimeStatus::Allowed => {}
            ReleaseTimeStatus::Missing if !state.policy.release_age_strict() => {}
            ReleaseTimeStatus::TooNew { .. } if !state.policy.release_age_strict() => {}
            ReleaseTimeStatus::Missing => {
                return handle_policy_blocked(
                    edge,
                    PolicyBlock::ReleaseAge {
                        version: target_version,
                        remaining_secs: state.policy.minimum_release_age_secs(),
                        minimum_secs: state.policy.minimum_release_age_secs(),
                    },
                    state,
                );
            }
            ReleaseTimeStatus::TooNew { remaining_secs } => {
                return handle_policy_blocked(
                    edge,
                    PolicyBlock::ReleaseAge {
                        version: target_version,
                        remaining_secs,
                        minimum_secs: state.policy.minimum_release_age_secs(),
                    },
                    state,
                );
            }
            ReleaseTimeStatus::BeforeMissingTime => {
                return handle_policy_blocked(
                    edge,
                    PolicyBlock::BeforeCutoff {
                        version: target_version,
                        before_cutoff_nanos: state.policy.before_cutoff_nanos().unwrap_or_default(),
                        published_at: None,
                    },
                    state,
                );
            }
            ReleaseTimeStatus::AfterBefore { published_unix } => {
                let published_at = info
                    .published_at_unix_and_raw_for(&target_version)
                    .1
                    .and_then(crate::policy::parse_npm_time_nanos)
                    .map_or_else(
                        || crate::policy::format_before_cutoff_rfc3339(published_unix),
                        crate::policy::format_before_cutoff_nanos_rfc3339,
                    );
                return handle_policy_blocked(
                    edge,
                    PolicyBlock::BeforeCutoff {
                        version: target_version,
                        before_cutoff_nanos: state.policy.before_cutoff_nanos().unwrap_or_default(),
                        published_at: Some(published_at),
                    },
                    state,
                );
            }
        }
        if state.policy.trust_policy().is_no_downgrade()
            && let Some(reason) =
                trust_downgrade_violation(&edge.canonical, info, &target_version, &state.policy)
        {
            return handle_policy_blocked(
                edge,
                PolicyBlock::TrustPolicy {
                    version: target_version,
                    reason,
                },
                state,
            );
        }
    }

    let split_gate = !state.overrides.split_targets().is_empty()
        && state
            .overrides
            .split_targets()
            .contains(edge.canonical.as_canonical_cow().as_ref());
    let is_undeclared_root = is_root_edge && state.undeclared_root_names.contains(&edge.local_name);
    let parent_node = &state.nodes[edge.parent as usize];
    let edge_pin_matched = !is_root_edge
        && (edge.range.dist_tag().is_none()
            || (super::version::is_pure_dist_tag(&edge.range)
                && state.policy.allows_transitive_tag_pin(
                    &parent_node.canonical,
                    &parent_node.version,
                    &edge.local_name,
                )))
        && state
            .policy
            .edge_pins_for_edge(
                &parent_node.canonical,
                &parent_node.version,
                &edge.local_name,
                state.edge_canonical_hops_for(edge),
                &edge.canonical,
            )
            .is_some_and(|pins| pins.contains(&target_version));
    let must_exact_match = (is_root_edge && !is_undeclared_root)
        || override_selected
        || (state.is_alias_override_edge(edge) && super::version::is_pure_dist_tag(&edge.range))
        || split_gate
        || edge_pin_matched;
    let root_id = if must_exact_match {
        None
    } else {
        newest_satisfying_root_node(state, edge, info)
    };
    let existing_id = root_id.or_else(|| {
        state.resolved.get(&edge.canonical).and_then(|nodes| {
            nodes
                .iter()
                .find(|(version, id)| {
                    version == &target_version
                        && state.local_override_nodes.contains(id) == from_local_override
                })
                .map(|(_, id)| *id)
        })
    });

    let parent_materializable = state.nodes[edge.parent as usize].host_materializable
        && !(is_root_edge
            && state
                .non_materializable_ambient_roots
                .contains(&edge.local_name));
    let child_id = match existing_id {
        Some(id) => {
            if !edge_is_optional_in_context(edge, state) {
                mark_node_required_closure(state, id);
            }
            if parent_materializable {
                promote_host_materializable_closure(state, id);
            }
            state.work_stats.edge_reuse_count = state.work_stats.edge_reuse_count.saturating_add(1);
            if state.nodes[id as usize].version == target_version {
                state.work_stats.edge_reuse_exact_count =
                    state.work_stats.edge_reuse_exact_count.saturating_add(1);
            } else {
                state.work_stats.edge_reuse_range_count =
                    state.work_stats.edge_reuse_range_count.saturating_add(1);
            }
            id
        }
        None => {
            let dep_info = if from_local_override {
                info.local_override_info().unwrap_or(info)
            } else {
                info
            };
            let new_id = state.nodes.len() as NodeId;
            let incoming_optional = edge_is_optional_in_context(edge, state);
            let self_platform_compatible = !dep_info.has_platform_metadata()
                || dep_info.platform_is_compatible_for(&target_version) != Some(false);
            let host_materializable = parent_materializable && self_platform_compatible;
            let deferred_selected_event = (!host_materializable
                && !from_local_override
                && self_platform_compatible
                && state.has_selected_package_tx())
            .then(|| {
                Box::new(ResolveState::build_selected_package_event(
                    &edge.canonical,
                    &target_version,
                    info,
                    incoming_optional,
                ))
            });
            state.work_stats.node_allocated_count =
                state.work_stats.node_allocated_count.saturating_add(1);
            state.nodes.push(ResolvedNodeBuilder {
                canonical: edge.canonical.clone(),
                version: target_version.clone(),
                optional: incoming_optional,
                self_platform_compatible,
                host_materializable,
                deferred_selected_event,
                children: Vec::new(),
            });
            if from_local_override {
                state.local_override_nodes.insert(new_id);
            }
            state
                .resolved
                .entry(edge.canonical.clone())
                .or_default()
                .push((target_version.clone(), new_id));

            let key = (
                edge.canonical.clone(),
                target_version.clone(),
                from_local_override,
            );
            if !state.children_enqueued.contains(&key) {
                state.children_enqueued.insert(key);
                enqueue_child_deps(new_id, &edge.canonical, &target_version, dep_info, state)?;
            }
            if host_materializable && !from_local_override {
                state.emit_selected_package(
                    &edge.canonical,
                    &target_version,
                    info,
                    incoming_optional,
                );
            }
            new_id
        }
    };

    // Record override AFTER node allocation so we never trace an
    // override that didn't actually take effect.
    if let Some(hit) = override_hit {
        state.overrides.record_hit(hit);
    }

    // Only an edge its manifest marks optional stops required promotion; one
    // optional through its parent becomes required with that parent.
    if !edge.behavior.optional {
        state.optional_edges.remove(&(edge.parent, child_id));
    } else {
        let had_existing_edge = if is_root_edge {
            state.root_children_set.contains(&child_id)
        } else {
            state.nodes[edge.parent as usize]
                .children
                .iter()
                .any(|(_, existing)| *existing == child_id)
        };
        if !had_existing_edge {
            state.optional_edges.insert((edge.parent, child_id));
        }
    }
    state.nodes[edge.parent as usize]
        .children
        .push((edge.local_name.clone(), child_id));
    state.record_parent_edge(edge.parent, child_id);
    if is_root_edge {
        state.root_children_set.insert(child_id);
        if state.root_deps.contains_key(&edge.local_name)
            && !state.undeclared_root_names.contains(&edge.local_name)
        {
            let ids = state
                .declared_root_nodes
                .entry(edge.canonical.clone())
                .or_default();
            if !ids.contains(&child_id) {
                ids.push(child_id);
            }
        }
        state.resolve_pending_peer_bindings(
            &edge.canonical,
            &target_version,
            from_local_override,
            child_id,
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEEP_PROMOTION_CHILD: &str = "LPM_TEST_DEEP_REQUIRED_PROMOTION_CHILD";

    #[test]
    fn required_promotion_handles_deep_optional_chain_without_stack_growth() {
        if std::env::var_os(DEEP_PROMOTION_CHILD).is_some() {
            let depth = 100_000usize;
            let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
            state.nodes.reserve(depth);
            for index in 0..depth {
                let children = (index + 1 < depth)
                    .then(|| ("child".to_string(), (index + 1) as NodeId))
                    .into_iter()
                    .collect();
                state.nodes.push(ResolvedNodeBuilder {
                    canonical: CanonicalKey::Root,
                    version: NpmVersion::new(0, 0, 0),
                    optional: true,
                    self_platform_compatible: true,
                    host_materializable: true,
                    deferred_selected_event: None,
                    children,
                });
            }

            mark_node_required_closure(&mut state, 0);

            assert!(state.nodes.iter().all(|node| !node.optional));
            return;
        }

        let status =
            std::process::Command::new(std::env::current_exe().expect("current test binary"))
                .args([
                    "--exact",
                    "greedy::edge::tests::required_promotion_handles_deep_optional_chain_without_stack_growth",
                    "--nocapture",
                ])
                .env(DEEP_PROMOTION_CHILD, "1")
                .status()
                .expect("run deep-promotion child process");
        assert!(
            status.success(),
            "deep required promotion aborted: {status}"
        );
    }

    #[test]
    fn required_promotion_does_not_cross_optional_edges() {
        let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
        // Node 0: shared, Node 1: optional child of shared, Node 2: regular child of shared
        state.nodes.push(ResolvedNodeBuilder {
            canonical: CanonicalKey::from_dep_name("shared"),
            version: NpmVersion::new(1, 0, 0),
            optional: true,
            self_platform_compatible: true,
            host_materializable: false,
            deferred_selected_event: None,
            children: vec![("opt-child".into(), 1), ("reg-child".into(), 2)],
        });
        state.nodes.push(ResolvedNodeBuilder {
            canonical: CanonicalKey::from_dep_name("opt-child"),
            version: NpmVersion::new(1, 0, 0),
            optional: true,
            self_platform_compatible: true,
            host_materializable: false,
            deferred_selected_event: None,
            children: Vec::new(),
        });
        state.nodes.push(ResolvedNodeBuilder {
            canonical: CanonicalKey::from_dep_name("reg-child"),
            version: NpmVersion::new(1, 0, 0),
            optional: true,
            self_platform_compatible: true,
            host_materializable: false,
            deferred_selected_event: None,
            children: Vec::new(),
        });
        state.optional_edges.insert((0, 1));

        mark_node_required_closure(&mut state, 0);

        assert!(!state.nodes[0].optional, "shared becomes required");
        assert!(
            !state.nodes[2].optional,
            "regular child of shared becomes required"
        );
        assert!(
            state.nodes[1].optional,
            "optional child of shared must remain optional"
        );
    }

    #[test]
    fn selected_events_preserve_emission_order_when_channel_has_backlog() {
        let mut state = ResolveState::new(HashMap::new(), OverrideSet::empty());
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        state.set_selected_package_tx(Some(tx));
        let make_event = |name: &str| crate::SelectedPackageEvent {
            name: name.to_string(),
            version: "1.0.0".to_string(),
            is_lpm: false,
            tarball_url: None,
            integrity: None,
            unpacked_size: None,
            platform: None,
            node_engine: None,
            optional: false,
        };

        state.send_selected_event(make_event("first"));
        state.send_selected_event(make_event("second"));
        // Drain "first" so the channel has space while "second" is still queued.
        assert_eq!(rx.try_recv().unwrap().name, "first");
        state.send_selected_event(make_event("third"));

        // "third" must queue behind "second", not overtake it.
        assert!(
            rx.try_recv().is_err(),
            "third must not overtake backlogged second"
        );
        assert_eq!(state.pending_selected_packages.len(), 2);
        assert_eq!(state.pending_selected_packages[0].name, "second");
        assert_eq!(state.pending_selected_packages[1].name, "third");
    }
}
