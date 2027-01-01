use super::prelude::*;

/// Outcome of `find_best_version`. Distinguishes "no version exists
/// satisfying the range" from "a satisfying version exists but the
/// current platform isn't compatible" so callers can increment
/// `platform_skipped` precisely.
pub(super) enum VersionPick {
    /// A satisfying version was found.
    Picked(NpmVersion),
    /// No version satisfies the range.
    NoSatisfying,
    /// A satisfying version exists but is blocked by release-age.
    BlockedByReleaseAge {
        version: NpmVersion,
        remaining_secs: u64,
        minimum_secs: u64,
    },
    /// A satisfying version exists but is blocked by `--before`.
    BlockedByBeforeCutoff {
        version: NpmVersion,
        published_unix: Option<i64>,
    },
    /// The selected candidate would reduce publisher/provenance trust.
    BlockedByTrustPolicy { version: NpmVersion, reason: String },
    /// Every matching candidate was refused by the registry firewall.
    BlockedByFirewall(Box<crate::RegistryFetchFailure>),
    /// An enforced compatible locked version is absent from registry metadata
    /// even after revalidation, so resolution must fail rather than downgrade.
    MissingLockedVersion { version: NpmVersion },
}

const _: () = assert!(std::mem::size_of::<VersionPick>() <= 64);

/// Returns the highest compatible, non-firewall-refused locked version that is
/// missing from `info` when `policy.enforces_locked_versions()` is enabled.
pub(crate) fn missing_enforced_locked_version<'a>(
    canonical: &CanonicalKey,
    info: &CachedPackageInfo,
    range: &NpmRange,
    policy: &'a ResolverPolicy,
) -> Option<&'a NpmVersion> {
    missing_enforced_locked_version_for_direct(canonical, info, range, policy, false)
}

#[inline]
pub(super) fn is_pure_dist_tag(range: &NpmRange) -> bool {
    range.dist_tag().is_some() && !range.is_dist_tag_union_with_semver()
}

#[inline]
pub(super) fn transitive_pin_matches_raw(
    range: &NpmRange,
    version: &NpmVersion,
    policy: &ResolverPolicy,
) -> bool {
    if is_pure_dist_tag(range) {
        policy.enforces_locked_versions()
    } else if range.dist_tag().is_some() {
        false
    } else {
        range.satisfies(version)
    }
}

#[inline]
fn transitive_pin_matches(
    info: &CachedPackageInfo,
    range: &NpmRange,
    version: &NpmVersion,
    policy: &ResolverPolicy,
) -> bool {
    if is_pure_dist_tag(range) {
        policy.enforces_locked_versions()
    } else if range.dist_tag().is_some() {
        false
    } else {
        info.range_satisfies(range, version)
    }
}

#[inline]
fn direct_pin_matches_raw(range: &NpmRange, version: &NpmVersion, policy: &ResolverPolicy) -> bool {
    if is_pure_dist_tag(range) {
        policy.enforces_locked_versions()
    } else {
        range.satisfies(version)
    }
}

#[inline]
fn direct_pin_matches(
    info: &CachedPackageInfo,
    range: &NpmRange,
    version: &NpmVersion,
    policy: &ResolverPolicy,
) -> bool {
    if is_pure_dist_tag(range) {
        policy.enforces_locked_versions()
    } else {
        info.range_satisfies(range, version)
    }
}

/// Returns the preferred (highest, or lowest under `LowestDirect` for direct
/// edges) compatible, non-firewall-refused locked version that is missing from
/// `info` when `policy.enforces_locked_versions()` is enabled.
pub(super) fn missing_enforced_locked_version_for_direct<'a>(
    canonical: &CanonicalKey,
    info: &CachedPackageInfo,
    range: &NpmRange,
    policy: &'a ResolverPolicy,
    is_direct: bool,
) -> Option<&'a NpmVersion> {
    missing_enforced_locked_version_for_direct_named(
        canonical, None, info, range, policy, is_direct,
    )
}

pub(super) fn missing_enforced_locked_version_for_direct_named<'a>(
    canonical: &CanonicalKey,
    local_name: Option<&str>,
    info: &CachedPackageInfo,
    range: &NpmRange,
    policy: &'a ResolverPolicy,
    is_direct: bool,
) -> Option<&'a NpmVersion> {
    missing_enforced_locked_version_for_edge(
        canonical, local_name, None, info, range, policy, is_direct,
    )
}

pub(super) fn missing_enforced_locked_version_for_edge<'a>(
    canonical: &CanonicalKey,
    local_name: Option<&str>,
    parent: Option<(
        &CanonicalKey,
        &NpmVersion,
        &[crate::policy::EdgeCanonicalHop],
    )>,
    info: &CachedPackageInfo,
    range: &NpmRange,
    policy: &'a ResolverPolicy,
    is_direct: bool,
) -> Option<&'a NpmVersion> {
    if !policy.enforces_locked_versions() || !info.workspace_versions.is_empty() {
        return None;
    }
    if is_direct
        && let Some(pin) = policy.direct_pin_for_edge(local_name, canonical)
        && direct_pin_matches_raw(range, pin, policy)
        && !info.is_version_refused(pin)
    {
        if info.contains_version(pin) {
            return None;
        }
        return policy
            .is_locked_version_enforced(canonical, pin)
            .then_some(pin);
    }
    let allow_edge_pin_tag = !is_direct
        && is_pure_dist_tag(range)
        && parent.is_some_and(|(parent_canonical, parent_version, _)| {
            local_name.is_some_and(|dep_name| {
                policy.allows_transitive_tag_pin(parent_canonical, parent_version, dep_name)
            })
        });
    if range.dist_tag().is_some() && !allow_edge_pin_tag {
        return None;
    }
    let check_time_cutoff = policy.time_cutoff_applies_to_package(canonical);
    let check_trust = !info.trust_is_empty() && policy.trust_policy_applies_to_package(canonical);
    let check = |version: &'a NpmVersion, allow_tag: bool| -> Option<Option<&'a NpmVersion>> {
        let matches = if allow_tag {
            true
        } else {
            range.satisfies(version)
        };
        if !matches || info.is_version_refused(version) {
            return None;
        }
        if info.contains_version(version) {
            let policy_allowed = (!check_time_cutoff
                || matches!(
                    release_age_status_for_version_unprofiled(canonical, info, version, policy),
                    ReleaseTimeStatus::Allowed
                ))
                && (!check_trust
                    || trust_downgrade_violation_unprofiled(canonical, info, version, policy)
                        .is_none());
            return policy_allowed.then_some(None);
        }
        policy
            .is_locked_version_enforced(canonical, version)
            .then_some(Some(version))
    };
    if !is_direct
        && let Some((parent_canonical, parent_version, prior_hops)) = parent
        && let Some(dep_name) = local_name
        && let Some(edge_pins) = policy.edge_pins_for_edge(
            parent_canonical,
            parent_version,
            dep_name,
            prior_hops,
            canonical,
        )
        && let Some(outcome) = edge_pins.iter().find_map(|v| check(v, allow_edge_pin_tag))
    {
        return outcome;
    }
    if range.dist_tag().is_some() {
        return None;
    }
    let prefer_lowest =
        is_direct && policy.resolution_mode() == crate::policy::ResolutionMode::LowestDirect;
    let preferred = policy.preferred_versions_for(canonical)?;
    if prefer_lowest {
        preferred
            .iter()
            .rev()
            .find_map(|v| check(v, false))
            .flatten()
    } else {
        preferred.iter().find_map(|v| check(v, false)).flatten()
    }
}

/// Detect a leaked `workspace:` specifier before [`NpmRange::parse`] gets
/// to it. The implementation lives in [`crate::ranges::is_workspace_specifier`]
/// so both resolver arms consult the same predicate; this thin re-export
/// keeps the local callsite readable.
pub(super) fn is_workspace_specifier(range_str: &str) -> bool {
    crate::ranges::is_workspace_specifier(range_str)
}

/// Greedy first-match version pick. Iterates `info.versions` (sorted
/// descending by semver in
/// [`crate::provider::parse_metadata_to_cache_info`]) and returns the
/// first version satisfying the range. Platform compatibility is applied
/// after resolution so lockfiles remain portable across hosts.
#[cfg(test)]
pub(super) fn find_best_version(info: &CachedPackageInfo, range: &NpmRange) -> VersionPick {
    find_best_version_with_policy(&CanonicalKey::Root, info, range, &ResolverPolicy::default())
}

pub(super) fn find_best_version_with_policy(
    canonical: &CanonicalKey,
    info: &CachedPackageInfo,
    range: &NpmRange,
    policy: &ResolverPolicy,
) -> VersionPick {
    find_best_version_with_policy_impl(canonical, None, None, info, range, policy, false, true)
}

pub(super) fn find_best_version_with_policy_for_edge(
    canonical: &CanonicalKey,
    info: &CachedPackageInfo,
    range: &NpmRange,
    policy: &ResolverPolicy,
    is_direct: bool,
) -> VersionPick {
    find_best_version_with_policy_impl(canonical, None, None, info, range, policy, is_direct, true)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn find_best_version_with_policy_for_direct_edge(
    canonical: &CanonicalKey,
    local_name: &str,
    info: &CachedPackageInfo,
    range: &NpmRange,
    policy: &ResolverPolicy,
    is_direct: bool,
) -> VersionPick {
    find_best_version_with_policy_impl(
        canonical,
        Some(local_name),
        None,
        info,
        range,
        policy,
        is_direct,
        true,
    )
}

pub(super) fn find_best_version_with_policy_for_parent_edge(
    canonical: &CanonicalKey,
    local_name: &str,
    parent: Option<(
        &CanonicalKey,
        &NpmVersion,
        &[crate::policy::EdgeCanonicalHop],
    )>,
    info: &CachedPackageInfo,
    range: &NpmRange,
    policy: &ResolverPolicy,
    is_direct: bool,
) -> VersionPick {
    find_best_version_with_policy_impl(
        canonical,
        Some(local_name),
        parent,
        info,
        range,
        policy,
        is_direct,
        true,
    )
}

pub(super) fn find_best_version_with_policy_unprofiled(
    canonical: &CanonicalKey,
    info: &CachedPackageInfo,
    range: &NpmRange,
    policy: &ResolverPolicy,
) -> VersionPick {
    find_best_version_with_policy_impl(canonical, None, None, info, range, policy, false, false)
}

pub(super) fn find_best_version_with_policy_unprofiled_for_edge(
    canonical: &CanonicalKey,
    info: &CachedPackageInfo,
    range: &NpmRange,
    policy: &ResolverPolicy,
    is_direct: bool,
) -> VersionPick {
    find_best_version_with_policy_impl(canonical, None, None, info, range, policy, is_direct, false)
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn find_best_version_with_policy_impl(
    canonical: &CanonicalKey,
    local_name: Option<&str>,
    parent: Option<(
        &CanonicalKey,
        &NpmVersion,
        &[crate::policy::EdgeCanonicalHop],
    )>,
    info: &CachedPackageInfo,
    range: &NpmRange,
    policy: &ResolverPolicy,
    is_direct: bool,
    record_policy_profile: bool,
) -> VersionPick {
    if let Some(exact) = range.exact_version_ref()
        && let Some(failure) = info.refused_exact_version_failure(exact)
    {
        return VersionPick::BlockedByFirewall(Box::new(failure.clone()));
    }
    let prefer_lowest = is_direct
        && policy.resolution_mode() == crate::policy::ResolutionMode::LowestDirect
        && range.dist_tag().is_none();
    if !policy.has_preferred_versions() {
        return if prefer_lowest {
            select_version_from_candidates(
                canonical,
                info,
                range,
                policy,
                record_policy_profile,
                versions_by_lowest_preference(info, range),
            )
        } else {
            select_version_from_candidates(
                canonical,
                info,
                range,
                policy,
                record_policy_profile,
                versions_by_npm_preference(info, range),
            )
        };
    }
    if let Some(missing) = missing_enforced_locked_version_for_edge(
        canonical, local_name, parent, info, range, policy, is_direct,
    ) {
        return VersionPick::MissingLockedVersion {
            version: missing.clone(),
        };
    }
    if prefer_lowest {
        select_version_from_candidates(
            canonical,
            info,
            range,
            policy,
            record_policy_profile,
            versions_by_policy_lowest_preference_for_edge_named(
                canonical, local_name, parent, info, range, policy, is_direct,
            ),
        )
    } else {
        select_version_from_candidates(
            canonical,
            info,
            range,
            policy,
            record_policy_profile,
            versions_by_policy_preference_for_edge_named(
                canonical, local_name, parent, info, range, policy, is_direct,
            ),
        )
    }
}

#[inline]
fn select_version_from_candidates<'a>(
    canonical: &CanonicalKey,
    info: &CachedPackageInfo,
    range: &NpmRange,
    policy: &ResolverPolicy,
    record_policy_profile: bool,
    candidates: impl Iterator<Item = &'a NpmVersion>,
) -> VersionPick {
    let mut first_policy_block: Option<VersionPick> = None;
    let mut first_firewall_block: Option<&crate::RegistryFetchFailure> = None;
    let mut first_immature_fallback: Option<NpmVersion> = None;
    let check_time_cutoff = policy.time_cutoff_applies_to_package(canonical);
    let check_trust = !info.trust_is_empty() && policy.trust_policy_applies_to_package(canonical);
    let allow_immature_fallback = !policy.release_age_strict();
    for v in candidates {
        if let Some(failure) = info.refused_exact_version_failure(v) {
            if first_firewall_block.is_none() {
                first_firewall_block = Some(failure);
            }
            continue;
        }
        let mut immature_candidate = false;
        if check_time_cutoff {
            let release_age_status = if record_policy_profile {
                release_age_status_for_version(canonical, info, v, policy)
            } else {
                release_age_status_for_version_unprofiled(canonical, info, v, policy)
            };
            match release_age_status {
                ReleaseTimeStatus::Allowed => {}
                ReleaseTimeStatus::Missing => {
                    if allow_immature_fallback {
                        immature_candidate = true;
                    } else {
                        return VersionPick::BlockedByReleaseAge {
                            version: v.clone(),
                            remaining_secs: policy.minimum_release_age_secs(),
                            minimum_secs: policy.minimum_release_age_secs(),
                        };
                    }
                }
                ReleaseTimeStatus::TooNew { remaining_secs } => {
                    if allow_immature_fallback {
                        immature_candidate = true;
                    } else {
                        if first_policy_block.is_none() {
                            first_policy_block = Some(VersionPick::BlockedByReleaseAge {
                                version: v.clone(),
                                remaining_secs,
                                minimum_secs: policy.minimum_release_age_secs(),
                            });
                        }
                        continue;
                    }
                }
                ReleaseTimeStatus::BeforeMissingTime => {
                    if first_policy_block.is_none() {
                        first_policy_block = Some(VersionPick::BlockedByBeforeCutoff {
                            version: v.clone(),
                            published_unix: None,
                        });
                    }
                    continue;
                }
                ReleaseTimeStatus::AfterBefore { published_unix } => {
                    if first_policy_block.is_none() {
                        first_policy_block = Some(VersionPick::BlockedByBeforeCutoff {
                            version: v.clone(),
                            published_unix: Some(published_unix),
                        });
                    }
                    continue;
                }
            }
        }
        if check_trust
            && let Some(reason) = if record_policy_profile {
                trust_downgrade_violation(canonical, info, v, policy)
            } else {
                trust_downgrade_violation_unprofiled(canonical, info, v, policy)
            }
        {
            if first_policy_block.is_none() {
                first_policy_block = Some(VersionPick::BlockedByTrustPolicy {
                    version: v.clone(),
                    reason,
                });
            }
            continue;
        }
        if immature_candidate {
            if first_immature_fallback.is_none() {
                first_immature_fallback = Some(v.clone());
            }
            continue;
        }
        return VersionPick::Picked(v.clone());
    }
    if let Some(fallback) = first_immature_fallback {
        return VersionPick::Picked(fallback);
    }
    if let Some(policy_block) = first_policy_block {
        return policy_block;
    }
    if let Some(failure) = first_firewall_block {
        return VersionPick::BlockedByFirewall(Box::new(failure.clone()));
    }
    if let Some(refused) = info.refused_exact_versions.as_deref()
        && let Some((_, failure)) = refused
            .iter()
            .rev()
            .find(|(version, _)| info.range_satisfies(range, version))
    {
        return VersionPick::BlockedByFirewall(Box::new(failure.clone()));
    }
    VersionPick::NoSatisfying
}

pub(super) fn versions_by_policy_preference<'a>(
    canonical: &CanonicalKey,
    info: &'a CachedPackageInfo,
    range: &'a NpmRange,
    policy: &'a ResolverPolicy,
) -> impl Iterator<Item = &'a NpmVersion> {
    versions_by_policy_preference_for_edge(canonical, info, range, policy, false)
}

pub(super) fn versions_by_policy_preference_for_edge<'a>(
    canonical: &CanonicalKey,
    info: &'a CachedPackageInfo,
    range: &'a NpmRange,
    policy: &'a ResolverPolicy,
    is_direct: bool,
) -> impl Iterator<Item = &'a NpmVersion> {
    versions_by_policy_preference_for_edge_named(
        canonical, None, None, info, range, policy, is_direct,
    )
}

fn versions_by_policy_preference_for_edge_named<'a>(
    canonical: &CanonicalKey,
    local_name: Option<&str>,
    parent: Option<(
        &CanonicalKey,
        &NpmVersion,
        &[crate::policy::EdgeCanonicalHop],
    )>,
    info: &'a CachedPackageInfo,
    range: &'a NpmRange,
    policy: &'a ResolverPolicy,
    is_direct: bool,
) -> impl Iterator<Item = &'a NpmVersion> {
    let direct_pin = is_direct
        .then(|| policy.direct_pin_for_edge(local_name, canonical))
        .flatten()
        .filter(|version| {
            info.contains_version(version) && direct_pin_matches(info, range, version, policy)
        });
    let allow_transitive_tag = !is_direct
        && is_pure_dist_tag(range)
        && parent.is_some_and(|(parent_canonical, parent_version, _)| {
            local_name.is_some_and(|dep_name| {
                policy.allows_transitive_tag_pin(parent_canonical, parent_version, dep_name)
            })
        });
    let edge_pins = (!is_direct && (range.dist_tag().is_none() || allow_transitive_tag))
        .then(|| {
            let (parent_canonical, parent_version, prior_hops) = parent?;
            let dep_name = local_name?;
            policy.edge_pins_for_edge(
                parent_canonical,
                parent_version,
                dep_name,
                prior_hops,
                canonical,
            )
        })
        .flatten();
    let edge_pin_iter = edge_pins.into_iter().flatten().filter(move |version| {
        direct_pin != Some(*version)
            && info.contains_version(version)
            && transitive_pin_matches(info, range, version, policy)
    });
    let preferred_locked = range
        .dist_tag()
        .is_none()
        .then(|| policy.preferred_versions_for(canonical))
        .flatten();
    let preferred_iter = preferred_locked
        .into_iter()
        .flatten()
        .filter(move |version| {
            direct_pin != Some(*version)
                && !edge_pins.is_some_and(|list| list.contains(*version))
                && info.contains_version(version)
                && info.range_satisfies(range, version)
        });
    direct_pin
        .into_iter()
        .chain(edge_pin_iter)
        .chain(preferred_iter)
        .chain(
            versions_by_npm_preference(info, range).filter(move |version| {
                direct_pin != Some(*version)
                    && !edge_pins.is_some_and(|list| list.contains(*version))
                    && !preferred_locked.is_some_and(|list| list.contains(*version))
            }),
        )
}

pub(super) fn versions_by_policy_lowest_preference<'a>(
    canonical: &CanonicalKey,
    info: &'a CachedPackageInfo,
    range: &'a NpmRange,
    policy: &'a ResolverPolicy,
) -> impl Iterator<Item = &'a NpmVersion> {
    versions_by_policy_lowest_preference_for_edge_named(
        canonical, None, None, info, range, policy, false,
    )
}

fn versions_by_policy_lowest_preference_for_edge_named<'a>(
    canonical: &CanonicalKey,
    local_name: Option<&str>,
    parent: Option<(
        &CanonicalKey,
        &NpmVersion,
        &[crate::policy::EdgeCanonicalHop],
    )>,
    info: &'a CachedPackageInfo,
    range: &'a NpmRange,
    policy: &'a ResolverPolicy,
    is_direct: bool,
) -> impl Iterator<Item = &'a NpmVersion> {
    let direct_pin = is_direct
        .then(|| policy.direct_pin_for_edge(local_name, canonical))
        .flatten()
        .filter(|version| {
            info.contains_version(version) && direct_pin_matches(info, range, version, policy)
        });
    let allow_transitive_tag = !is_direct
        && is_pure_dist_tag(range)
        && parent.is_some_and(|(parent_canonical, parent_version, _)| {
            local_name.is_some_and(|dep_name| {
                policy.allows_transitive_tag_pin(parent_canonical, parent_version, dep_name)
            })
        });
    let edge_pins = (!is_direct && (range.dist_tag().is_none() || allow_transitive_tag))
        .then(|| {
            let (parent_canonical, parent_version, prior_hops) = parent?;
            let dep_name = local_name?;
            policy.edge_pins_for_edge(
                parent_canonical,
                parent_version,
                dep_name,
                prior_hops,
                canonical,
            )
        })
        .flatten();
    let edge_pin_iter = edge_pins.into_iter().flatten().filter(move |version| {
        direct_pin != Some(*version)
            && info.contains_version(version)
            && transitive_pin_matches(info, range, version, policy)
    });
    let preferred_locked = range
        .dist_tag()
        .is_none()
        .then(|| policy.preferred_versions_for(canonical))
        .flatten();
    let preferred_iter = preferred_locked
        .into_iter()
        .flat_map(|list| list.iter().rev())
        .filter(move |version| {
            direct_pin != Some(*version)
                && !edge_pins.is_some_and(|list| list.contains(*version))
                && info.contains_version(version)
                && info.range_satisfies(range, version)
        });
    direct_pin
        .into_iter()
        .chain(edge_pin_iter)
        .chain(preferred_iter)
        .chain(
            versions_by_lowest_preference(info, range).filter(move |version| {
                direct_pin != Some(*version)
                    && !edge_pins.is_some_and(|list| list.contains(*version))
                    && !preferred_locked.is_some_and(|list| list.contains(*version))
            }),
        )
}

#[inline]
pub(super) fn versions_by_npm_preference<'a>(
    info: &'a CachedPackageInfo,
    range: &'a NpmRange,
) -> impl Iterator<Item = &'a NpmVersion> {
    let tagged_version = range.dist_tag().and_then(|tag| info.dist_tag_version(tag));
    // For semver-or-tag unions (e.g. `>=3.0.0 || >=4.0.0 || insiders`), prefer
    // the latest stable semver match over the dist-tag build.
    let preferred_version = if range.dist_tag().is_some() && !range.is_dist_tag_union_with_semver()
    {
        tagged_version.or(info.latest_version.as_ref())
    } else {
        info.latest_version.as_ref()
    }
    .filter(|version| info.contains_version(version) && info.range_satisfies(range, version));
    let mut tail = range.narrow_descending_with_dist_tag(&info.versions, tagged_version);
    if range.is_latest_tag()
        && let Some(latest) = tagged_version
    {
        let start = tail.partition_point(|version| version > latest);
        tail = &tail[start..];
    }
    let prefer_non_deprecated = info.has_deprecated_versions()
        && range.exact_version_ref().is_none()
        && range.dist_tag().is_none();
    let base_first = preferred_version
        .into_iter()
        .chain(tail.iter().filter(move |version| {
            preferred_version != Some(*version) && info.range_satisfies(range, version)
        }))
        .filter(move |version| !prefer_non_deprecated || !info.is_version_deprecated(version));
    let deprecated_fallback = prefer_non_deprecated
        .then(move || {
            preferred_version
                .into_iter()
                .chain(tail.iter().filter(move |version| {
                    preferred_version != Some(*version) && info.range_satisfies(range, version)
                }))
                .filter(move |version| info.is_version_deprecated(version))
        })
        .into_iter()
        .flatten();
    base_first.chain(deprecated_fallback)
}

#[inline]
pub(super) fn versions_by_lowest_preference<'a>(
    info: &'a CachedPackageInfo,
    range: &'a NpmRange,
) -> impl Iterator<Item = &'a NpmVersion> {
    let prefer_non_deprecated = info.has_deprecated_versions()
        && range.exact_version_ref().is_none()
        && range.dist_tag().is_none();
    let non_deprecated = info.versions.iter().rev().filter(move |version| {
        info.range_satisfies(range, version)
            && (!prefer_non_deprecated || !info.is_version_deprecated(version))
    });
    let deprecated_fallback = prefer_non_deprecated
        .then(move || {
            info.versions.iter().rev().filter(move |version| {
                info.range_satisfies(range, version) && info.is_version_deprecated(version)
            })
        })
        .into_iter()
        .flatten();
    non_deprecated.chain(deprecated_fallback)
}
