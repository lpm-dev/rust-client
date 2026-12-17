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
    /// The selected candidate would reduce publisher/provenance trust.
    BlockedByTrustPolicy { version: NpmVersion, reason: String },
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
    find_best_version_with_policy_impl(canonical, info, range, policy, true)
}

pub(super) fn find_best_version_with_policy_unprofiled(
    canonical: &CanonicalKey,
    info: &CachedPackageInfo,
    range: &NpmRange,
    policy: &ResolverPolicy,
) -> VersionPick {
    find_best_version_with_policy_impl(canonical, info, range, policy, false)
}

fn find_best_version_with_policy_impl(
    canonical: &CanonicalKey,
    info: &CachedPackageInfo,
    range: &NpmRange,
    policy: &ResolverPolicy,
    record_policy_profile: bool,
) -> VersionPick {
    if !policy.has_preferred_versions() {
        return select_version_from_candidates(
            canonical,
            info,
            policy,
            record_policy_profile,
            versions_by_npm_preference(info, range),
        );
    }
    select_version_from_candidates(
        canonical,
        info,
        policy,
        record_policy_profile,
        versions_by_policy_preference(canonical, info, range, policy),
    )
}

fn select_version_from_candidates<'a>(
    canonical: &CanonicalKey,
    info: &CachedPackageInfo,
    policy: &ResolverPolicy,
    record_policy_profile: bool,
    candidates: impl Iterator<Item = &'a NpmVersion>,
) -> VersionPick {
    let mut first_policy_block: Option<VersionPick> = None;
    let check_trust = !info.trust_is_empty() && policy.trust_policy_applies_to_package(canonical);
    for v in candidates {
        let release_age_status = if record_policy_profile {
            release_age_status_for_version(canonical, info, v, policy)
        } else {
            release_age_status_for_version_unprofiled(canonical, info, v, policy)
        };
        match release_age_status {
            ReleaseTimeStatus::Allowed => {}
            ReleaseTimeStatus::Missing => {
                return VersionPick::BlockedByReleaseAge {
                    version: v.clone(),
                    remaining_secs: policy.minimum_release_age_secs(),
                    minimum_secs: policy.minimum_release_age_secs(),
                };
            }
            ReleaseTimeStatus::TooNew { remaining_secs } => {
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
        return VersionPick::Picked(v.clone());
    }
    first_policy_block.unwrap_or(VersionPick::NoSatisfying)
}

pub(super) fn versions_by_policy_preference<'a>(
    canonical: &CanonicalKey,
    info: &'a CachedPackageInfo,
    range: &'a NpmRange,
    policy: &'a ResolverPolicy,
) -> impl Iterator<Item = &'a NpmVersion> {
    let is_dist_tag = range.dist_tag().is_some();
    let allow_preferred = !is_dist_tag || policy.prefer_locked_dist_tags();
    let preferred_locked = allow_preferred
        .then(|| policy.preferred_versions_for(canonical))
        .flatten();
    let preferred_iter = preferred_locked
        .into_iter()
        .flatten()
        .filter(move |version| {
            info.contains_version(version) && (is_dist_tag || info.range_satisfies(range, version))
        });
    preferred_iter.chain(
        versions_by_npm_preference(info, range)
            .filter(move |version| !preferred_locked.is_some_and(|list| list.contains(*version))),
    )
}

pub(super) fn versions_by_npm_preference<'a>(
    info: &'a CachedPackageInfo,
    range: &'a NpmRange,
) -> impl Iterator<Item = &'a NpmVersion> {
    let preferred_version = range.dist_tag().map_or_else(
        || info.latest_version.as_ref(),
        |_| info.tagged_version_for_range(range),
    );
    let preferred_version =
        preferred_version.filter(|version| info.range_satisfies(range, version));
    preferred_version
        .into_iter()
        .chain(info.versions.iter().filter(move |version| {
            preferred_version != Some(*version) && info.range_satisfies(range, version)
        }))
}
