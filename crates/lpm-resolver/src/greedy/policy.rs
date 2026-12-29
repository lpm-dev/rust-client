use super::prelude::*;
use super::state::ResolveState;
use super::types::Edge;

/// Apply an [`OverrideTarget`] against this canonical's cached versions to
/// produce a final forced version. Mirrors
/// [`crate::provider::LpmDependencyProvider::apply_override_target`]'s
/// pubgrub-arm semantics:
///
/// - `PinnedVersion` selects the exact published version.
/// - `Range` selects the newest published version in the override range.
///
/// Resolver security and platform policies still apply. The dependency's
/// declared range does not: replacing that range is the purpose of an
/// override.
pub(super) fn apply_override_target_greedy(
    canonical: &CanonicalKey,
    info: &CachedPackageInfo,
    target: &OverrideTarget,
    policy: &ResolverPolicy,
) -> Option<NpmVersion> {
    select_override_target(canonical, info, target, policy).ok()
}

pub(super) enum PolicyBlock {
    ReleaseAge {
        version: NpmVersion,
        remaining_secs: u64,
        minimum_secs: u64,
    },
    BeforeCutoff {
        version: NpmVersion,
        before_cutoff_nanos: i128,
        published_at: Option<String>,
    },
    TrustPolicy {
        version: NpmVersion,
        reason: String,
    },
}

pub(super) fn handle_policy_blocked(
    edge: &Edge,
    block: PolicyBlock,
    state: &mut ResolveState,
) -> Result<(), ResolveError> {
    if super::edge::edge_is_optional_in_context(edge, state) {
        tracing::debug!(
            "optional dep {} skipped by resolver policy (range={})",
            edge.canonical,
            edge.range,
        );
        if !edge.behavior.optional {
            let error = policy_blocked_error(edge, block, state);
            state.defer_optional_failure(edge.parent, edge.local_name.clone(), error);
        }
        return Ok(());
    }
    Err(policy_blocked_error(edge, block, state))
}

/// The failure a required `edge` raises when the policy blocks it.
fn policy_blocked_error(edge: &Edge, block: PolicyBlock, state: &ResolveState) -> ResolveError {
    let detail = match block {
        PolicyBlock::ReleaseAge {
            version,
            remaining_secs,
            minimum_secs,
        } => format!(
            "{version} published too recently for minimumReleaseAge; {remaining_secs}s remaining (minimumReleaseAge={minimum_secs}s)"
        ),
        PolicyBlock::BeforeCutoff {
            version,
            before_cutoff_nanos,
            published_at,
        } => {
            let cutoff = crate::policy::format_before_cutoff_nanos_rfc3339(before_cutoff_nanos);
            match published_at {
                Some(published) => {
                    format!("{version} blocked by --before {cutoff} (published at {published})")
                }
                None => format!(
                    "{version} blocked by --before {cutoff}: registry metadata is missing publish timestamp"
                ),
            }
        }
        PolicyBlock::TrustPolicy { version, reason } => {
            format!("{version} blocked by trust-policy no-downgrade: {reason}")
        }
    };
    ResolveError::Resolution(Box::new(state.edge_resolution_context(
        edge,
        ResolutionFailureKind::PolicyBlocked,
        detail,
        None,
        None,
    )))
}

pub(super) fn handle_no_version(
    edge: &Edge,
    info: &CachedPackageInfo,
    platform_filtered: bool,
    state: &mut ResolveState,
) -> Result<(), ResolveError> {
    if super::edge::edge_is_optional_in_context(edge, state) {
        // Optional dep with no satisfying or platform-compatible
        // version: skip silently.
        if platform_filtered {
            state.platform_skipped += 1;
        }
        if !edge.behavior.optional && !edge.behavior.peer {
            let error = no_version_error(edge, info, platform_filtered, state);
            state.defer_optional_failure(edge.parent, edge.local_name.clone(), error);
        }
        tracing::debug!(
            "optional dep {} skipped (range={}, platform_filtered={})",
            edge.canonical,
            edge.range,
            platform_filtered
        );
        return Ok(());
    }
    if edge.behavior.peer {
        // Peer deps are handled by the peer-drain pass or by the
        // post-resolve `check_unmet_peers` warning path if they stay
        // unresolved.
        tracing::debug!(
            "peer dep {} (range {}) not eagerly installed by miss handler",
            edge.canonical,
            edge.range,
        );
        return Ok(());
    }
    Err(no_version_error(edge, info, platform_filtered, state))
}

/// The failure a required `edge` raises when no version fits.
fn no_version_error(
    edge: &Edge,
    info: &CachedPackageInfo,
    platform_filtered: bool,
    state: &ResolveState,
) -> ResolveError {
    let available_versions = Some(info.versions.len());
    let newest_version = info.versions.first().map(ToString::to_string);
    let (kind, detail) = if platform_filtered {
        (
            ResolutionFailureKind::PlatformIncompatible,
            format!(
                "published versions matching {} are incompatible with this OS/CPU (pass --force to skip incompatible required platform packages)",
                edge.range
            ),
        )
    } else {
        (
            ResolutionFailureKind::NoMatchingVersion,
            format!("no published version satisfies {}", edge.range),
        )
    };
    ResolveError::Resolution(Box::new(state.edge_resolution_context(
        edge,
        kind,
        detail,
        available_versions,
        newest_version,
    )))
}

pub(super) fn missing_locked_version_error(
    edge: &Edge,
    info: &CachedPackageInfo,
    version: &NpmVersion,
    state: &ResolveState,
) -> ResolveError {
    let available_versions = Some(info.versions.len());
    let newest_version = info.versions.first().map(ToString::to_string);
    let detail = format!(
        "locked version {version} of {} (matching {}) is not available from the registry; \
         refusing to silently downgrade. Run `lpm upgrade` or `lpm install {} --force` to \
         re-resolve without the lockfile pin.",
        edge.canonical, edge.range, edge.canonical,
    );
    ResolveError::Resolution(Box::new(state.edge_resolution_context(
        edge,
        ResolutionFailureKind::NoMatchingVersion,
        detail,
        available_versions,
        newest_version,
    )))
}

pub(super) fn missing_locked_peer_version_error(
    canonical: &CanonicalKey,
    range: &NpmRange,
    info: &CachedPackageInfo,
    version: &NpmVersion,
    required_by: String,
) -> ResolveError {
    let detail = format!(
        "locked version {version} of {canonical} (matching {range}) is not available from the \
         registry; refusing to silently downgrade. Run `lpm upgrade` or `lpm install {canonical} \
         --force` to re-resolve without the lockfile pin."
    );
    ResolveError::Resolution(Box::new(lpm_common::ResolutionErrorContext {
        package: canonical.to_string(),
        requested: range.to_string(),
        dependency: canonical.to_string(),
        required_by: Some(required_by),
        kind: ResolutionFailureKind::NoMatchingVersion,
        reason: detail,
        available_versions: Some(info.versions.len()),
        newest_version: info.versions.first().map(ToString::to_string),
        derivation: None,
    }))
}
