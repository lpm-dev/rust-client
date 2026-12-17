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
    find_best_version_with_policy_impl(canonical, info, range, policy, false, true)
}

pub(super) fn find_best_version_with_policy_for_edge(
    canonical: &CanonicalKey,
    info: &CachedPackageInfo,
    range: &NpmRange,
    policy: &ResolverPolicy,
    is_direct: bool,
) -> VersionPick {
    find_best_version_with_policy_impl(canonical, info, range, policy, is_direct, true)
}

pub(super) fn find_best_version_with_policy_unprofiled(
    canonical: &CanonicalKey,
    info: &CachedPackageInfo,
    range: &NpmRange,
    policy: &ResolverPolicy,
) -> VersionPick {
    find_best_version_with_policy_impl(canonical, info, range, policy, false, false)
}

fn find_best_version_with_policy_impl(
    canonical: &CanonicalKey,
    info: &CachedPackageInfo,
    range: &NpmRange,
    policy: &ResolverPolicy,
    is_direct: bool,
    record_policy_profile: bool,
) -> VersionPick {
    let mut first_policy_block: Option<VersionPick> = None;
    let check_trust = !info.trust_is_empty() && policy.trust_policy_applies_to_package(canonical);
    let prefer_lowest =
        is_direct && policy.resolution_mode() == crate::policy::ResolutionMode::LowestDirect;
    for v in versions_by_policy_preference(info, range, prefer_lowest) {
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

enum CandidateOrderIter<'a> {
    Descending(std::slice::Iter<'a, NpmVersion>),
    Ascending(std::iter::Rev<std::slice::Iter<'a, NpmVersion>>),
}

impl<'a> Iterator for CandidateOrderIter<'a> {
    type Item = &'a NpmVersion;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Descending(iter) => iter.next(),
            Self::Ascending(iter) => iter.next(),
        }
    }
}

pub(super) fn versions_by_npm_preference<'a>(
    info: &'a CachedPackageInfo,
    range: &'a NpmRange,
) -> impl Iterator<Item = &'a NpmVersion> {
    versions_by_policy_preference(info, range, false)
}

pub(super) fn versions_by_policy_preference<'a>(
    info: &'a CachedPackageInfo,
    range: &'a NpmRange,
    prefer_lowest: bool,
) -> impl Iterator<Item = &'a NpmVersion> {
    let prefer_lowest = prefer_lowest && range.dist_tag().is_none();
    let preferred_version = if prefer_lowest {
        None
    } else {
        range.dist_tag().map_or_else(
            || info.latest_version.as_ref(),
            |_| info.tagged_version_for_range(range),
        )
    };
    let preferred_version =
        preferred_version.filter(|version| info.range_satisfies(range, version));
    let ordered = if prefer_lowest {
        CandidateOrderIter::Ascending(info.versions.iter().rev())
    } else {
        CandidateOrderIter::Descending(info.versions.iter())
    };
    preferred_version
        .into_iter()
        .chain(ordered.filter(move |version| {
            preferred_version != Some(*version) && info.range_satisfies(range, version)
        }))
}
