use super::prelude::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OverrideTargetRejection {
    NotPublished,
    /// Missing from a document the release-age window kept; anything
    /// published since it was validated is still inside the release age.
    NewerThanKeptDocument,
    ReleaseAge {
        remaining_secs: u64,
        minimum_secs: u64,
    },
    MissingReleaseTime,
    BeforeCutoff {
        before_cutoff_nanos: i128,
        published_at: Option<String>,
    },
    BeforeMissingTime {
        before_cutoff_nanos: i128,
    },
    TrustPolicy(String),
    FirewallBlocked(Box<crate::RegistryFetchFailure>),
    PlatformIncompatible,
}

impl std::fmt::Display for OverrideTargetRejection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotPublished => formatter.write_str("no published version matches the target"),
            Self::NewerThanKeptDocument => formatter.write_str(
                "no version in the cached package document matches the target; any version published since would still be within minimumReleaseAge",
            ),
            Self::ReleaseAge {
                remaining_secs,
                minimum_secs,
            } => write!(
                formatter,
                "blocked by minimumReleaseAge; {remaining_secs}s remaining (minimumReleaseAge={minimum_secs}s)"
            ),
            Self::MissingReleaseTime => formatter.write_str(
                "blocked because strict minimumReleaseAge policy requires publish-time metadata",
            ),
            Self::BeforeCutoff {
                before_cutoff_nanos,
                published_at,
            } => {
                let cutoff = crate::policy::format_before_cutoff_nanos_rfc3339(*before_cutoff_nanos);
                match published_at {
                    Some(ts) => write!(
                        formatter,
                        "blocked by --before {cutoff} (published at {ts})"
                    ),
                    None => write!(formatter, "blocked by --before {cutoff}"),
                }
            }
            Self::BeforeMissingTime {
                before_cutoff_nanos,
            } => write!(
                formatter,
                "blocked by --before {}: registry metadata is missing publish timestamp",
                crate::policy::format_before_cutoff_nanos_rfc3339(*before_cutoff_nanos)
            ),
            Self::TrustPolicy(reason) => {
                write!(formatter, "blocked by trust-policy no-downgrade: {reason}")
            }
            Self::FirewallBlocked(failure) => write!(formatter, "{failure}"),
            Self::PlatformIncompatible => {
                formatter.write_str("incompatible with the current OS/CPU/libc")
            }
        }
    }
}

pub(crate) fn release_age_status_for_version(
    package: &CanonicalKey,
    info: &CachedPackageInfo,
    version: &NpmVersion,
    policy: &ResolverPolicy,
) -> ReleaseTimeStatus {
    if !policy.time_cutoff_applies_to_package(package) {
        return ReleaseTimeStatus::Allowed;
    }
    let start = std::time::Instant::now();
    let status = release_age_status_for_version_unprofiled(package, info, version, policy);
    crate::profile::record_release_age_check(
        start.elapsed(),
        !matches!(status, ReleaseTimeStatus::Allowed),
        matches!(
            status,
            ReleaseTimeStatus::Missing | ReleaseTimeStatus::BeforeMissingTime
        ),
    );
    status
}

pub(crate) fn release_age_status_for_version_unprofiled(
    package: &CanonicalKey,
    info: &CachedPackageInfo,
    version: &NpmVersion,
    policy: &ResolverPolicy,
) -> ReleaseTimeStatus {
    let release_age_applies = policy.release_age_applies_to_package(package)
        && !policy.release_age_version_excluded(package, version);
    if policy.before_cutoff_nanos().is_none() && !release_age_applies {
        return ReleaseTimeStatus::Allowed;
    }
    let (published_unix, published_raw) = info.published_at_unix_and_raw_for(version);
    if published_unix.is_none()
        && !info.has_any_version_release_time()
        && policy.before_cutoff_nanos().is_none()
        && policy.metadata_modified_before_or_at_cutoff_for_package(
            package,
            info.modified.as_deref(),
            info.modified_unix,
        )
    {
        return ReleaseTimeStatus::Allowed;
    }
    // Published after the registry's time map was made: treat it as just
    // published under minimumReleaseAge, or missing time under --before.
    if published_unix.is_none() && info.release_times_predate_packument {
        if policy.before_cutoff_nanos().is_some() {
            return ReleaseTimeStatus::BeforeMissingTime;
        }
        // Published no later than the packument's last change, so it clears
        // the release age no later than that change does.
        let remaining_secs = info
            .modified_unix
            .zip(policy.release_age_cutoff_unix())
            .map_or(policy.minimum_release_age_secs(), |(modified, cutoff)| {
                u64::try_from(modified.saturating_sub(cutoff)).unwrap_or(0)
            });
        if remaining_secs > 0 {
            return ReleaseTimeStatus::TooNew { remaining_secs };
        }
    }
    policy.release_time_status_with_cached_and_raw(
        published_unix,
        published_raw,
        release_age_applies,
    )
}

pub(crate) fn trust_downgrade_violation(
    package: &CanonicalKey,
    info: &CachedPackageInfo,
    version: &NpmVersion,
    policy: &ResolverPolicy,
) -> Option<String> {
    let start = std::time::Instant::now();
    let violation = trust_downgrade_violation_unprofiled(package, info, version, policy);
    crate::profile::record_trust_policy_check(start.elapsed(), violation.is_some());
    violation
}

pub(crate) fn trust_downgrade_violation_unprofiled(
    package: &CanonicalKey,
    info: &CachedPackageInfo,
    version: &NpmVersion,
    policy: &ResolverPolicy,
) -> Option<String> {
    if !policy.trust_policy().is_no_downgrade()
        || info.trust_is_empty()
        || policy.trust_policy_version_excluded(package, version)
    {
        return None;
    }
    let published_unix = info.published_at_unix_for(version)?;
    if policy
        .trust_policy_ignore_after_cutoff_unix()
        .is_some_and(|cutoff| published_unix <= cutoff)
    {
        return None;
    }
    let current_evidence = info.trust_evidence_for(version);
    if current_evidence == Some(TrustEvidence::StagedPublish) {
        return None;
    }

    let timeline = info.trust_timeline();
    let (earliest_staged, earliest_trusted) = if version.is_prerelease() {
        (timeline.earliest_staged_any, timeline.earliest_trusted_any)
    } else {
        (
            timeline.earliest_staged_stable,
            timeline.earliest_trusted_stable,
        )
    };
    let strongest_prior = if earliest_staged.is_some_and(|ts| ts < published_unix) {
        Some(TrustEvidence::StagedPublish)
    } else if earliest_trusted.is_some_and(|ts| ts < published_unix) {
        Some(TrustEvidence::TrustedPublisher)
    } else {
        None
    };

    let prior = strongest_prior?;
    if current_evidence.is_some_and(|current| current >= prior) {
        return None;
    }
    let current_label = current_evidence.map_or("no trust evidence", TrustEvidence::label);
    Some(format!(
        "{version} has {current_label}; an earlier published version had {}",
        prior.label()
    ))
}

pub(crate) fn version_allowed_by_policy(
    package: &CanonicalKey,
    info: &CachedPackageInfo,
    version: &NpmVersion,
    policy: &ResolverPolicy,
) -> bool {
    matches!(
        release_age_status_for_version(package, info, version, policy),
        ReleaseTimeStatus::Allowed
    ) && (!policy.trust_policy().is_no_downgrade()
        || trust_downgrade_violation(package, info, version, policy).is_none())
}

pub(crate) fn version_allowed_by_policy_non_strict_fallback(
    package: &CanonicalKey,
    info: &CachedPackageInfo,
    version: &NpmVersion,
    policy: &ResolverPolicy,
) -> bool {
    if policy.release_age_strict() {
        return false;
    }
    matches!(
        release_age_status_for_version(package, info, version, policy),
        ReleaseTimeStatus::Allowed | ReleaseTimeStatus::TooNew { .. } | ReleaseTimeStatus::Missing
    ) && (!policy.trust_policy().is_no_downgrade()
        || trust_downgrade_violation(package, info, version, policy).is_none())
}

pub(crate) fn select_override_target(
    package: &CanonicalKey,
    info: &CachedPackageInfo,
    target: &OverrideTarget,
    policy: &ResolverPolicy,
) -> Result<NpmVersion, OverrideTargetRejection> {
    select_override_target_for_edge(package, info, target, policy, false)
}

pub(crate) fn select_override_target_for_edge(
    package: &CanonicalKey,
    info: &CachedPackageInfo,
    target: &OverrideTarget,
    policy: &ResolverPolicy,
    prefer_lowest: bool,
) -> Result<NpmVersion, OverrideTargetRejection> {
    let candidate_rejection = |version: &NpmVersion, relax_release_age: bool| {
        if let Some(failure) = info.refused_exact_version_failure(version) {
            return Some(OverrideTargetRejection::FirewallBlocked(Box::new(
                failure.clone(),
            )));
        }
        match release_age_status_for_version(package, info, version, policy) {
            ReleaseTimeStatus::Allowed => {}
            ReleaseTimeStatus::TooNew { .. } | ReleaseTimeStatus::Missing
                if relax_release_age && !policy.release_age_strict() => {}
            ReleaseTimeStatus::TooNew { remaining_secs } => {
                return Some(OverrideTargetRejection::ReleaseAge {
                    remaining_secs,
                    minimum_secs: policy.minimum_release_age_secs(),
                });
            }
            ReleaseTimeStatus::Missing => {
                return Some(OverrideTargetRejection::MissingReleaseTime);
            }
            ReleaseTimeStatus::AfterBefore { published_unix } => {
                let published_at = info
                    .published_at_unix_and_raw_for(version)
                    .1
                    .and_then(crate::policy::parse_npm_time_nanos)
                    .map_or_else(
                        || crate::policy::format_before_cutoff_rfc3339(published_unix),
                        crate::policy::format_before_cutoff_nanos_rfc3339,
                    );
                return Some(OverrideTargetRejection::BeforeCutoff {
                    before_cutoff_nanos: policy.before_cutoff_nanos().unwrap_or_default(),
                    published_at: Some(published_at),
                });
            }
            ReleaseTimeStatus::BeforeMissingTime => {
                return Some(OverrideTargetRejection::BeforeMissingTime {
                    before_cutoff_nanos: policy.before_cutoff_nanos().unwrap_or_default(),
                });
            }
        }
        if policy.trust_policy().is_no_downgrade()
            && let Some(reason) = trust_downgrade_violation(package, info, version, policy)
        {
            return Some(OverrideTargetRejection::TrustPolicy(reason));
        }
        if !policy.skip_incompatible_platform()
            && info.has_platform_metadata()
            && info
                .platform_is_compatible_for(version)
                .is_some_and(|compatible| !compatible)
        {
            return Some(OverrideTargetRejection::PlatformIncompatible);
        }
        None
    };

    let unmatched = if info.expired_within_release_age_window {
        OverrideTargetRejection::NewerThanKeptDocument
    } else {
        OverrideTargetRejection::NotPublished
    };
    match target {
        OverrideTarget::PinnedVersion { version, .. } => {
            if let Some(failure) = info.refused_exact_version_failure(version) {
                return Err(OverrideTargetRejection::FirewallBlocked(Box::new(
                    failure.clone(),
                )));
            }
            if !info.contains_version(version) {
                return Err(unmatched);
            }
            if let Some(rejection) = candidate_rejection(version, true) {
                return Err(rejection);
            }
            Ok(version.clone())
        }
        OverrideTarget::Range {
            range: target_range,
            ..
        } => {
            let tagged_version = info.tagged_version_for_range(target_range.inner());
            let mut first_rejection = None;
            let preferred_locked = target_range
                .inner()
                .dist_tag()
                .is_none()
                .then(|| policy.preferred_versions_for(package))
                .flatten();
            let pick_lowest = prefer_lowest && target_range.inner().dist_tag().is_none();
            let passes: &[bool] = if policy.release_age_strict() {
                &[false]
            } else {
                &[false, true]
            };
            for &relax_release_age in passes {
                if let Some(preferred) = preferred_locked {
                    let iter: Box<dyn Iterator<Item = &NpmVersion>> = if pick_lowest {
                        Box::new(preferred.iter().rev())
                    } else {
                        Box::new(preferred.iter())
                    };
                    for version in iter {
                        if !info.contains_version(version) {
                            continue;
                        }
                        if !target_range.satisfies_with_dist_tag(version, tagged_version)
                            && (!version.is_prerelease()
                                || target_range.has_strict()
                                || !info.range_satisfies(target_range.inner(), version))
                        {
                            continue;
                        }
                        if let Some(rejection) = candidate_rejection(version, relax_release_age) {
                            first_rejection.get_or_insert(rejection);
                            continue;
                        }
                        return Ok(version.clone());
                    }
                }
                if pick_lowest {
                    for version in info.versions.iter().rev() {
                        if preferred_locked.is_some_and(|list| list.contains(version)) {
                            continue;
                        }
                        if !target_range.satisfies_with_dist_tag(version, tagged_version)
                            && (!version.is_prerelease()
                                || target_range.has_strict()
                                || !info.range_satisfies(target_range.inner(), version))
                        {
                            continue;
                        }
                        if let Some(rejection) = candidate_rejection(version, relax_release_age) {
                            first_rejection.get_or_insert(rejection);
                            continue;
                        }
                        return Ok(version.clone());
                    }
                } else {
                    for version in info.versions.iter() {
                        if preferred_locked.is_some_and(|list| list.contains(version)) {
                            continue;
                        }
                        if !target_range.satisfies_with_dist_tag(version, tagged_version)
                            && (!version.is_prerelease()
                                || target_range.has_strict()
                                || !info.range_satisfies(target_range.inner(), version))
                        {
                            continue;
                        }
                        if let Some(rejection) = candidate_rejection(version, relax_release_age) {
                            first_rejection.get_or_insert(rejection);
                            continue;
                        }
                        return Ok(version.clone());
                    }
                }
            }
            Err(first_rejection.unwrap_or(unmatched))
        }
        OverrideTarget::WorkspaceVersion { version, .. } => {
            if !info.contains_version(version) || !info.workspace_versions.contains(version) {
                return Err(unmatched);
            }
            if !policy.skip_incompatible_platform()
                && info.has_platform_metadata()
                && info
                    .platform_is_compatible_for(version)
                    .is_some_and(|compatible| !compatible)
            {
                return Err(OverrideTargetRejection::PlatformIncompatible);
            }
            Ok(version.clone())
        }
        OverrideTarget::LocalVersion { version, .. } => {
            let Some(local_info) = info.local_override_manifests.as_deref().filter(|lo| {
                lo.contains_version(version) && lo.workspace_versions.contains(version)
            }) else {
                return Err(unmatched);
            };
            if !policy.skip_incompatible_platform()
                && local_info.has_platform_metadata()
                && local_info
                    .platform_is_compatible_for(version)
                    .is_some_and(|compatible| !compatible)
            {
                return Err(OverrideTargetRejection::PlatformIncompatible);
            }
            Ok(version.clone())
        }
        OverrideTarget::Remove => Err(unmatched),
        OverrideTarget::Alias { target, .. } => {
            select_override_target_for_edge(package, info, target, policy, prefer_lowest)
        }
    }
}
