use lpm_common::{LpmError, ResolutionErrorContext, ResolutionFailureKind};
use lpm_registry::PackageMetadata;
use lpm_resolver::{CanonicalKey, ReleaseTimeStatus, ResolverPolicy, TrustPolicyMode};
use lpm_semver::{Version, VersionReq};
use std::path::Path;

#[derive(Debug, Clone, Copy)]
pub enum ReleaseTimeMetadataSource<'a> {
    NpmDirect,
    WorkerOnly,
    Routed(&'a lpm_registry::UpstreamRoute),
}

pub fn resolver_policy_for_project(
    project_dir: &Path,
    min_release_age_override: Option<u64>,
    allow_new: bool,
    json_output: bool,
) -> Result<ResolverPolicy, LpmError> {
    resolver_policy_for_project_with_excludes_and_before(
        project_dir,
        min_release_age_override,
        &[],
        allow_new,
        None,
        json_output,
    )
}

pub fn resolver_policy_for_project_with_excludes_and_before(
    project_dir: &Path,
    min_release_age_override: Option<u64>,
    min_release_age_exclude: &[String],
    allow_new: bool,
    before_cutoff_nanos: Option<i128>,
    json_output: bool,
) -> Result<ResolverPolicy, LpmError> {
    let effective_before =
        crate::before_config::resolve_effective_before_cutoff_nanos(before_cutoff_nanos)?;
    let config = crate::release_age_config::ReleaseAgeResolver::resolve_config(
        project_dir,
        min_release_age_override,
        min_release_age_exclude,
        json_output,
    )?;
    let minimum_release_age_secs = if allow_new {
        0
    } else {
        config.minimum_release_age_secs
    };
    let excludes = crate::release_age_config::parse_release_age_exclusions(
        "resolved minimum-release-age exclusions",
        &config.minimum_release_age_exclude,
    )?;
    Ok(ResolverPolicy::new_with_release_age_excludes(
        minimum_release_age_secs,
        TrustPolicyMode::Off,
        excludes,
    )
    .with_before_cutoff_nanos(effective_before))
}

/// Read-only, non-prompting, silent release-age policy lookup for sync fast
/// paths. Returns `Ok(None)` whenever project, workspace, global, or package
/// manager settings require full policy authorization, unlock auditing, or
/// user-facing warnings so callers fall back without duplicate side effects.
pub fn peek_resolver_policy_without_approval(
    project_dir: &Path,
) -> Result<Option<ResolverPolicy>, LpmError> {
    let effective_before = crate::before_config::resolve_effective_before_cutoff_nanos(None)?;
    let global = lpm_cli_config::GlobalConfig::load_checked()?;
    let effective_authorized =
        crate::security_approval::load_effective_authorized_posture_readonly()?;
    let Some(config) = crate::release_age_config::ReleaseAgeResolver::peek_config_without_approval(
        &effective_authorized,
        &global,
        project_dir,
    )?
    else {
        return Ok(None);
    };
    let excludes = crate::release_age_config::parse_release_age_exclusions(
        "resolved minimum-release-age exclusions",
        &config.minimum_release_age_exclude,
    )?;
    Ok(Some(
        ResolverPolicy::new_with_release_age_excludes(
            config.minimum_release_age_secs,
            TrustPolicyMode::Off,
            excludes,
        )
        .with_before_cutoff_nanos(effective_before),
    ))
}

#[cfg(test)]
pub fn latest_allowed_version(
    metadata: &PackageMetadata,
    policy: &ResolverPolicy,
) -> Option<String> {
    let canonical = CanonicalKey::from_dep_name(&metadata.name);
    let latest_tag = metadata.latest_version_tag();
    let latest = latest_tag.and_then(|version| Version::parse(version).ok());
    if let Some(latest_tag) = latest_tag
        && latest.is_some()
        && metadata.versions.contains_key(latest_tag)
        && version_allowed_by_policy(&canonical, metadata, latest_tag, policy)
    {
        return Some(latest_tag.to_string());
    }

    let mut versions = parse_versions(metadata);
    versions.sort();
    let prefer_stable = latest.as_ref().is_none_or(|v| !v.is_prerelease());
    let find_allowed = |require_stable: bool| {
        versions
            .iter()
            .rev()
            .filter(|version| {
                (!require_stable || !version.is_prerelease())
                    && latest.as_ref().is_none_or(|latest| *version <= latest)
            })
            .map(ToString::to_string)
            .find(|version| version_allowed_by_policy(&canonical, metadata, version, policy))
    };
    if prefer_stable {
        find_allowed(true).or_else(|| find_allowed(false))
    } else {
        find_allowed(false)
    }
}

pub fn latest_allowed_version_or_policy_error(
    metadata: &PackageMetadata,
    policy: &ResolverPolicy,
) -> Result<String, LpmError> {
    if let Some(latest) = metadata.latest_version_tag()
        && Version::parse(latest).is_ok()
        && metadata.versions.contains_key(latest)
        && version_allowed_by_policy(
            &CanonicalKey::from_dep_name(&metadata.name),
            metadata,
            latest,
            policy,
        )
    {
        return Ok(latest.to_string());
    }
    Ok(allowed_version_index(metadata, policy)?.latest)
}

pub struct AllowedVersionIndex {
    pub latest: String,
    pub versions: Vec<Version>,
}

pub struct AllowedVersionLookup {
    pub latest: String,
    versions: Option<Vec<Version>>,
}

impl AllowedVersionLookup {
    pub fn for_specs(
        metadata: &PackageMetadata,
        policy: &ResolverPolicy,
        need_version_list: bool,
    ) -> Result<Self, LpmError> {
        if !need_version_list && let Some(latest) = direct_latest_allowed(metadata, policy) {
            return Ok(Self {
                latest: latest.to_string(),
                versions: None,
            });
        }
        let index = allowed_version_index(metadata, policy)?;
        Ok(Self {
            latest: index.latest,
            versions: Some(index.versions),
        })
    }

    pub fn versions(&self) -> &[Version] {
        self.versions.as_deref().unwrap_or(&[])
    }

    pub fn resolve_spec(
        &self,
        metadata: &PackageMetadata,
        spec: &str,
        policy: &ResolverPolicy,
    ) -> Result<String, LpmError> {
        if let Some(result) = resolve_direct_tag_or_exact(metadata, spec, policy) {
            return result;
        }
        match self.versions.as_deref() {
            Some(versions) => resolve_range_against_versions(metadata, spec, versions, policy),
            None => resolve_range_with_policy(metadata, spec, policy),
        }
    }
}

impl AllowedVersionIndex {
    pub fn resolve_spec(
        &self,
        metadata: &PackageMetadata,
        spec: &str,
        policy: &ResolverPolicy,
    ) -> Result<String, LpmError> {
        if let Some(result) = resolve_direct_tag_or_exact(metadata, spec, policy) {
            return result;
        }
        resolve_range_against_versions(metadata, spec, &self.versions, policy)
    }
}

fn direct_latest_allowed<'a>(
    metadata: &'a PackageMetadata,
    policy: &ResolverPolicy,
) -> Option<&'a str> {
    let latest = metadata.latest_version_tag()?;
    if !metadata.versions.contains_key(latest) || Version::parse(latest).is_err() {
        return None;
    }
    let canonical = CanonicalKey::from_dep_name(&metadata.name);
    version_allowed_by_policy(&canonical, metadata, latest, policy).then_some(latest)
}

fn resolve_direct_tag_or_exact(
    metadata: &PackageMetadata,
    spec: &str,
    policy: &ResolverPolicy,
) -> Option<Result<String, LpmError>> {
    let canonical = CanonicalKey::from_dep_name(&metadata.name);
    if let Some(version) = metadata.dist_tags.get(spec) {
        return Some(
            if metadata.versions.contains_key(version)
                && version_allowed_by_policy(&canonical, metadata, version, policy)
            {
                Ok(version.clone())
            } else if !metadata.versions.contains_key(version) {
                Err(LpmError::Registry(format!(
                    "registry tag '{spec}' for '{}' points to missing version '{version}'",
                    metadata.name
                )))
            } else {
                Err(policy_blocked_error(
                    &canonical, metadata, spec, version, policy,
                ))
            },
        );
    }

    if metadata.versions.contains_key(spec) {
        return Some(
            if version_allowed_by_policy(&canonical, metadata, spec, policy) {
                Ok(spec.to_string())
            } else {
                Err(policy_blocked_error(
                    &canonical, metadata, spec, spec, policy,
                ))
            },
        );
    }

    None
}

fn resolve_range_with_policy(
    metadata: &PackageMetadata,
    spec: &str,
    policy: &ResolverPolicy,
) -> Result<String, LpmError> {
    let canonical = CanonicalKey::from_dep_name(&metadata.name);
    let allowed = AllowedVersions::collect(metadata, &canonical, policy)?;
    resolve_range_against_versions(metadata, spec, &allowed.versions, policy)
}

/// The newest version in `allowed` that satisfies `spec`. When none does but
/// a published version would, the policy blocked the request rather than no
/// version matching it.
fn resolve_range_against_versions(
    metadata: &PackageMetadata,
    spec: &str,
    allowed: &[Version],
    policy: &ResolverPolicy,
) -> Result<String, LpmError> {
    let req = VersionReq::parse(spec).map_err(|e| {
        LpmError::InvalidVersionRange(format!("could not parse version token '{spec}': {e}"))
    })?;
    let is_deprecated = |version: &Version| {
        metadata
            .versions
            .get(&version.to_string())
            .is_some_and(lpm_registry::VersionMetadata::is_deprecated)
    };
    let select_matching = |allow_deprecated: bool| {
        let matches = |version: &&Version| {
            req.matches(version) && (allow_deprecated || !is_deprecated(version))
        };
        if policy.resolution_mode() == lpm_resolver::ResolutionMode::LowestDirect {
            allowed.iter().find(matches)
        } else {
            allowed.iter().rev().find(matches)
        }
    };
    let matched = select_matching(false).or_else(|| select_matching(true));
    if let Some(version) = matched {
        return Ok(version.to_string());
    }
    if let Some(blocked) = newest_published_version(metadata, |version| req.matches(version)) {
        return Err(policy_blocked_error(
            &CanonicalKey::from_dep_name(&metadata.name),
            metadata,
            spec,
            blocked,
            policy,
        ));
    }

    let mut available = parse_versions(metadata);
    available.sort();
    let reason = format!(
        "no version of '{}' satisfies '{}'. Available: {}",
        metadata.name,
        spec,
        available
            .iter()
            .rev()
            .take(5)
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    );
    Err(resolution_error(
        metadata,
        spec,
        ResolutionFailureKind::NoMatchingVersion,
        reason,
        Some(&available),
    ))
}

fn resolution_error(
    metadata: &PackageMetadata,
    requested: &str,
    kind: ResolutionFailureKind,
    reason: String,
    sorted_available: Option<&[Version]>,
) -> LpmError {
    LpmError::Resolution(Box::new(ResolutionErrorContext {
        package: metadata.name.clone(),
        requested: requested.to_string(),
        dependency: metadata.name.clone(),
        required_by: None,
        kind,
        reason,
        available_versions: sorted_available.map(<[Version]>::len),
        newest_version: sorted_available
            .and_then(<[Version]>::last)
            .map(ToString::to_string),
        derivation: None,
    }))
}

/// The versions a release-age policy allows, oldest first, and the version
/// a well-formed `latest` tag points to.
struct AllowedVersions {
    versions: Vec<Version>,
    tagged_latest: Option<Version>,
}

impl AllowedVersions {
    fn collect(
        metadata: &PackageMetadata,
        canonical: &CanonicalKey,
        policy: &ResolverPolicy,
    ) -> Result<Self, LpmError> {
        let tagged_latest = if let Some(latest) = metadata.latest_version_tag() {
            if !metadata.versions.contains_key(latest) {
                return Err(LpmError::Registry(format!(
                    "registry tag 'latest' for '{}' points to missing version '{latest}'",
                    metadata.name
                )));
            }
            Some(Version::parse(latest).map_err(|error| {
                LpmError::Registry(format!(
                    "registry tag 'latest' for '{}' contains invalid version '{latest}': {error}",
                    metadata.name
                ))
            })?)
        } else {
            None
        };

        let check_policy = policy.time_cutoff_applies_to_package(canonical)
            && !(policy.before_cutoff_nanos().is_none()
                && metadata.time.is_empty()
                && !policy
                    .metadata_may_need_release_times(canonical, metadata.modified.as_deref()));
        let mut versions = Vec::with_capacity(metadata.versions.len());
        for version in metadata.versions.keys() {
            let Ok(parsed) = Version::parse(version) else {
                continue;
            };
            if !check_policy || version_allowed_by_policy(canonical, metadata, version, policy) {
                versions.push(parsed);
            }
        }
        versions.sort();
        Ok(Self {
            versions,
            tagged_latest,
        })
    }
}

/// Every version the policy allows, and the newest of them a bare request
/// may install, which never passes the `latest` tag. When the policy allows
/// none, the error names the version a bare request would otherwise get,
/// with `latest` as the request.
pub fn allowed_version_index(
    metadata: &PackageMetadata,
    policy: &ResolverPolicy,
) -> Result<AllowedVersionIndex, LpmError> {
    let canonical = CanonicalKey::from_dep_name(&metadata.name);
    let AllowedVersions {
        versions,
        tagged_latest,
    } = AllowedVersions::collect(metadata, &canonical, policy)?;

    let latest = metadata
        .latest_version_tag()
        .filter(|version| version_allowed_by_policy(&canonical, metadata, version, policy))
        .map(str::to_string)
        .or_else(|| {
            let prefer_stable = tagged_latest.as_ref().is_none_or(|v| !v.is_prerelease());
            let is_deprecated = |version: &Version| {
                metadata
                    .versions
                    .get(&version.to_string())
                    .is_some_and(lpm_registry::VersionMetadata::is_deprecated)
            };
            let find_below_latest = |require_stable: bool, allow_deprecated: bool| {
                versions
                    .iter()
                    .rev()
                    .find(|version| {
                        (!require_stable || !version.is_prerelease())
                            && (allow_deprecated || !is_deprecated(version))
                            && tagged_latest
                                .as_ref()
                                .is_none_or(|latest| *version <= latest)
                    })
                    .map(ToString::to_string)
            };
            if prefer_stable {
                find_below_latest(true, false)
                    .or_else(|| find_below_latest(true, true))
                    .or_else(|| find_below_latest(false, false))
                    .or_else(|| find_below_latest(false, true))
            } else {
                find_below_latest(false, false).or_else(|| find_below_latest(false, true))
            }
        });
    if let Some(latest) = latest {
        return Ok(AllowedVersionIndex { latest, versions });
    }

    let Some(candidate) = metadata
        .latest_version_tag()
        .or_else(|| newest_published_version(metadata, |_| true))
    else {
        return Err(LpmError::Registry(format!(
            "registry returned no parseable versions for '{}'",
            metadata.name
        )));
    };
    Err(policy_blocked_error(
        &canonical, metadata, "latest", candidate, policy,
    ))
}

/// The newest published version `accepts` takes, spelled as the metadata
/// keys it, so its publish time can be looked up.
fn newest_published_version(
    metadata: &PackageMetadata,
    accepts: impl Fn(&Version) -> bool,
) -> Option<&str> {
    metadata
        .versions
        .keys()
        .filter_map(|key| {
            Version::parse(key)
                .ok()
                .filter(|version| accepts(version))
                .map(|version| (version, key.as_str()))
        })
        .max_by(|(left, _), (right, _)| left.cmp(right))
        .map(|(_, key)| key)
}

pub fn hydrate_release_times_if_needed<'fut>(
    client: &'fut lpm_registry::RegistryClient,
    metadata: &'fut mut PackageMetadata,
    policy: &'fut ResolverPolicy,
    source: ReleaseTimeMetadataSource<'fut>,
) -> lpm_common::BoxFuture<'fut, Result<(), LpmError>> {
    Box::pin(async move {
        let canonical = CanonicalKey::from_dep_name(&metadata.name);
        if !policy.metadata_may_need_release_times(&canonical, metadata.modified.as_deref()) {
            return Ok(());
        }
        let missing_release_times = metadata
            .versions
            .keys()
            .any(|version| !metadata.time.contains_key(version));
        if !missing_release_times {
            return Ok(());
        }

        let expected_modified = metadata.modified.as_deref();
        let known_versions: Vec<&str> = metadata.versions.keys().map(String::as_str).collect();
        let suffix_hint =
            expected_modified.map(|expected_modified| lpm_registry::ReleaseTimeSuffixHint {
                expected_modified,
                known_versions: &known_versions,
            });
        let release_times = match source {
            ReleaseTimeMetadataSource::NpmDirect => {
                client
                    .get_npm_release_times_routed_full_with_hint(
                        &metadata.name,
                        lpm_registry::UpstreamRoute::NpmDirect,
                        expected_modified,
                        suffix_hint,
                    )
                    .await?
            }
            ReleaseTimeMetadataSource::Routed(route) => {
                client
                    .get_npm_release_times_routed_full_with_hint(
                        &metadata.name,
                        route.clone(),
                        expected_modified,
                        suffix_hint,
                    )
                    .await?
            }
            ReleaseTimeMetadataSource::WorkerOnly => std::sync::Arc::new(
                client
                    .get_npm_release_times_proxy_only(&metadata.name)
                    .await?,
            ),
        };
        metadata.time.extend(
            release_times
                .time
                .iter()
                .map(|(k, v)| (k.clone(), v.clone())),
        );
        Ok(())
    })
}

/// Skip full release-time hydration when `latest` and every requested spec
/// resolve directly to known versions whose publish times are already present
/// in `metadata.time` (and `latest` is already allowed, so no fallback across
/// older versions can occur).
pub fn hydrate_release_times_for_specs_if_needed<'fut>(
    client: &'fut lpm_registry::RegistryClient,
    metadata: &'fut mut PackageMetadata,
    policy: &'fut ResolverPolicy,
    source: ReleaseTimeMetadataSource<'fut>,
    specs: &'fut [&'fut str],
    need_version_list: bool,
) -> lpm_common::BoxFuture<'fut, Result<(), LpmError>> {
    Box::pin(async move {
        let canonical = CanonicalKey::from_dep_name(&metadata.name);
        if !policy.metadata_may_need_release_times(&canonical, metadata.modified.as_deref()) {
            return Ok(());
        }
        if !need_version_list
            && direct_latest_allowed(metadata, policy).is_some()
            && all_specs_covered_by_existing_times(metadata, specs)
        {
            return Ok(());
        }
        hydrate_release_times_if_needed(client, metadata, policy, source).await
    })
}

fn all_specs_covered_by_existing_times(metadata: &PackageMetadata, specs: &[&str]) -> bool {
    specs.iter().all(|spec| {
        if let Some(version) = metadata.dist_tags.get(*spec) {
            !metadata.versions.contains_key(version) || metadata.time.contains_key(version)
        } else {
            metadata.versions.contains_key(*spec) && metadata.time.contains_key(*spec)
        }
    })
}

pub fn resolve_version_spec_with_policy(
    metadata: &PackageMetadata,
    spec: &str,
    policy: &ResolverPolicy,
) -> Result<String, LpmError> {
    if let Some(result) = resolve_direct_tag_or_exact(metadata, spec, policy) {
        return result;
    }
    resolve_range_with_policy(metadata, spec, policy)
}

fn parse_versions(metadata: &PackageMetadata) -> Vec<Version> {
    metadata
        .versions
        .keys()
        .filter_map(|version| Version::parse(version).ok())
        .collect()
}

fn version_allowed_by_policy(
    canonical: &CanonicalKey,
    metadata: &PackageMetadata,
    version: &str,
    policy: &ResolverPolicy,
) -> bool {
    if !policy.time_cutoff_applies_to_package(canonical) {
        return true;
    }
    let Ok(parsed_version) = lpm_resolver::NpmVersion::parse(version) else {
        return false;
    };
    let published_at = metadata.time.get(version).map(String::as_str);
    if published_at.is_none()
        && policy.before_cutoff_nanos().is_none()
        && !policy.metadata_may_need_release_times(canonical, metadata.modified.as_deref())
    {
        return true;
    }
    matches!(
        policy.release_time_status_for_package_version(canonical, &parsed_version, published_at),
        ReleaseTimeStatus::Allowed
    )
}

fn policy_blocked_error(
    canonical: &CanonicalKey,
    metadata: &PackageMetadata,
    requested: &str,
    version: &str,
    policy: &ResolverPolicy,
) -> LpmError {
    let status = lpm_resolver::NpmVersion::parse(version).map_or_else(
        |_| {
            policy.release_time_status_for_package(
                canonical,
                metadata.time.get(version).map(String::as_str),
            )
        },
        |parsed_version| {
            policy.release_time_status_for_package_version(
                canonical,
                &parsed_version,
                metadata.time.get(version).map(String::as_str),
            )
        },
    );
    let detail = match status {
        ReleaseTimeStatus::Allowed => "allowed by policy".to_string(),
        ReleaseTimeStatus::Missing => format!(
            "missing publish time for minimumReleaseAge={}s",
            policy.minimum_release_age_secs()
        ),
        ReleaseTimeStatus::TooNew { remaining_secs } => format!(
            "published too recently for minimumReleaseAge; {remaining_secs}s remaining (minimumReleaseAge={}s)",
            policy.minimum_release_age_secs()
        ),
        ReleaseTimeStatus::BeforeMissingTime => format!(
            "missing publish time for --before {}",
            lpm_resolver::format_before_cutoff_nanos_rfc3339(
                policy.before_cutoff_nanos().unwrap_or_default()
            )
        ),
        ReleaseTimeStatus::AfterBefore { published_unix } => {
            let published_str = metadata
                .time
                .get(version)
                .and_then(|raw| lpm_resolver::parse_npm_time_nanos(raw))
                .map_or_else(
                    || lpm_resolver::format_before_cutoff_rfc3339(published_unix),
                    lpm_resolver::format_before_cutoff_nanos_rfc3339,
                );
            format!(
                "published at {published_str} after --before {}",
                lpm_resolver::format_before_cutoff_nanos_rfc3339(
                    policy.before_cutoff_nanos().unwrap_or_default()
                )
            )
        }
    };
    resolution_error(
        metadata,
        requested,
        ResolutionFailureKind::PolicyBlocked,
        format!("{}@{version} is blocked: {detail}", metadata.name),
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latest_allowed_version_fallback_never_exceeds_dist_tag_target() {
        let metadata: PackageMetadata = serde_json::from_value(serde_json::json!({
            "name": "rolled-back-latest",
            "dist-tags": { "latest": "3.1.0" },
            "versions": {
                "3.0.0": { "name": "rolled-back-latest", "version": "3.0.0" },
                "3.1.0": { "name": "rolled-back-latest", "version": "3.1.0" },
                "4.0.0": { "name": "rolled-back-latest", "version": "4.0.0" }
            },
            "time": {
                "3.0.0": "2025-01-01T00:00:00.000Z",
                "3.1.0": "9999-01-01T00:00:00.000Z",
                "4.0.0": "2025-01-01T00:00:00.000Z"
            }
        }))
        .unwrap();
        let policy = ResolverPolicy::new(86_400, TrustPolicyMode::Off);

        assert_eq!(
            latest_allowed_version(&metadata, &policy),
            Some("3.0.0".to_string())
        );
    }

    #[test]
    fn latest_allowed_version_rejects_a_dangling_latest_tag() {
        let metadata: PackageMetadata = serde_json::from_value(serde_json::json!({
            "name": "dangling-latest",
            "dist-tags": { "latest": "2.0.0" },
            "versions": {
                "1.0.0": { "name": "dangling-latest", "version": "1.0.0" }
            }
        }))
        .unwrap();

        assert_eq!(
            latest_allowed_version(&metadata, &ResolverPolicy::default()),
            Some("1.0.0".to_string())
        );
    }

    #[test]
    fn allowed_version_index_rejects_metadata_without_parseable_versions() {
        let metadata: PackageMetadata = serde_json::from_value(serde_json::json!({
            "name": "invalid-versions",
            "versions": {
                "not-semver": { "name": "invalid-versions", "version": "not-semver" }
            }
        }))
        .unwrap();

        let error = match allowed_version_index(&metadata, &ResolverPolicy::default()) {
            Ok(_) => panic!("metadata without a semantic version must fail"),
            Err(error) => error,
        };

        assert!(error.to_string().contains("no parseable versions"));
    }

    #[test]
    fn allowed_version_lookup_skips_version_sort_for_direct_exact_and_tag_lookups() {
        let metadata: PackageMetadata = serde_json::from_value(serde_json::json!({
            "name": "fast-lookup",
            "dist-tags": { "latest": "2.0.0", "next": "3.0.0-rc.1" },
            "versions": {
                "1.0.0": { "name": "fast-lookup", "version": "1.0.0" },
                "2.0.0": { "name": "fast-lookup", "version": "2.0.0" },
                "3.0.0-rc.1": { "name": "fast-lookup", "version": "3.0.0-rc.1" }
            },
            "time": {
                "2.0.0": "2025-01-01T00:00:00.000Z",
                "3.0.0-rc.1": "2025-01-01T00:00:00.000Z"
            }
        }))
        .unwrap();
        let policy = ResolverPolicy::new(86_400, TrustPolicyMode::Off);

        let lookup = AllowedVersionLookup::for_specs(&metadata, &policy, false).unwrap();
        assert_eq!(lookup.latest, "2.0.0");
        assert!(lookup.versions().is_empty());
        assert_eq!(
            lookup.resolve_spec(&metadata, "next", &policy).unwrap(),
            "3.0.0-rc.1"
        );
        assert_eq!(
            lookup.resolve_spec(&metadata, "2.0.0", &policy).unwrap(),
            "2.0.0"
        );
    }

    #[test]
    fn allowed_version_lookup_falls_back_when_latest_is_blocked_by_release_age() {
        let metadata: PackageMetadata = serde_json::from_value(serde_json::json!({
            "name": "blocked-latest",
            "dist-tags": { "latest": "2.0.0" },
            "versions": {
                "1.0.0": { "name": "blocked-latest", "version": "1.0.0" },
                "2.0.0": { "name": "blocked-latest", "version": "2.0.0" }
            },
            "time": {
                "1.0.0": "2025-01-01T00:00:00.000Z",
                "2.0.0": "9999-01-01T00:00:00.000Z"
            }
        }))
        .unwrap();
        let policy = ResolverPolicy::new(86_400, TrustPolicyMode::Off);

        let lookup = AllowedVersionLookup::for_specs(&metadata, &policy, false).unwrap();
        assert_eq!(lookup.latest, "1.0.0");
        assert_eq!(lookup.versions().len(), 1);
    }

    fn old_and_fresh_metadata() -> PackageMetadata {
        serde_json::from_value(serde_json::json!({
            "name": "cooldown",
            "dist-tags": { "latest": "2.0.0", "next": "9.9.9" },
            "versions": {
                "1.0.0": { "name": "cooldown", "version": "1.0.0" },
                "2.0.0": { "name": "cooldown", "version": "2.0.0" }
            },
            "time": {
                "1.0.0": "2025-01-01T00:00:00.000Z",
                "2.0.0": "9999-01-01T00:00:00.000Z",
                "9.9.9": "9999-01-01T00:00:00.000Z"
            }
        }))
        .unwrap()
    }

    fn every_version_fresh_metadata() -> PackageMetadata {
        serde_json::from_value(serde_json::json!({
            "name": "all-fresh",
            "dist-tags": { "latest": "2.0.0" },
            "versions": {
                "1.0.0": { "name": "all-fresh", "version": "1.0.0" },
                "2.0.0": { "name": "all-fresh", "version": "2.0.0" }
            },
            "time": {
                "1.0.0": "9999-01-01T00:00:00.000Z",
                "2.0.0": "9999-01-01T00:00:00.000Z"
            }
        }))
        .unwrap()
    }

    fn day_cooldown() -> ResolverPolicy {
        ResolverPolicy::new(86_400, TrustPolicyMode::Off)
    }

    fn resolution_context(result: Result<String, LpmError>) -> ResolutionErrorContext {
        match result {
            Err(LpmError::Resolution(context)) => *context,
            other => panic!("expected a resolution failure, got {other:?}"),
        }
    }

    #[test]
    fn a_range_only_cooldown_blocked_versions_satisfy_is_policy_blocked_for_the_requested_range() {
        let metadata = old_and_fresh_metadata();
        let policy = day_cooldown();
        let lookup = AllowedVersionLookup::for_specs(&metadata, &policy, true).unwrap();

        for context in [
            resolution_context(resolve_version_spec_with_policy(&metadata, "^2", &policy)),
            resolution_context(lookup.resolve_spec(&metadata, "^2", &policy)),
        ] {
            assert_eq!(context.kind, ResolutionFailureKind::PolicyBlocked);
            assert_eq!(context.requested, "^2");
            assert!(
                context.reason.starts_with("cooldown@2.0.0 is blocked"),
                "{}",
                context.reason
            );
        }
    }

    #[test]
    fn a_range_no_published_version_satisfies_stays_no_matching_version() {
        let metadata = old_and_fresh_metadata();
        let policy = day_cooldown();
        let lookup = AllowedVersionLookup::for_specs(&metadata, &policy, true).unwrap();

        for context in [
            resolution_context(resolve_version_spec_with_policy(&metadata, "^9", &policy)),
            resolution_context(lookup.resolve_spec(&metadata, "^9", &policy)),
        ] {
            assert_eq!(context.kind, ResolutionFailureKind::NoMatchingVersion);
            assert_eq!(context.requested, "^9");
            assert_eq!(context.available_versions, Some(2));
        }
    }

    #[test]
    fn a_range_with_every_version_blocked_names_the_newest_version_it_matches() {
        let metadata = every_version_fresh_metadata();
        let policy = day_cooldown();

        let blocked =
            resolution_context(resolve_version_spec_with_policy(&metadata, "^1", &policy));
        assert_eq!(blocked.kind, ResolutionFailureKind::PolicyBlocked);
        assert_eq!(blocked.requested, "^1");
        assert!(
            blocked.reason.starts_with("all-fresh@1.0.0 is blocked"),
            "{}",
            blocked.reason
        );

        let missing =
            resolution_context(resolve_version_spec_with_policy(&metadata, "^9", &policy));
        assert_eq!(missing.kind, ResolutionFailureKind::NoMatchingVersion);
    }

    #[test]
    fn a_bare_request_with_every_version_blocked_reports_latest_as_requested() {
        let metadata = every_version_fresh_metadata();

        let context = resolution_context(latest_allowed_version_or_policy_error(
            &metadata,
            &day_cooldown(),
        ));

        assert_eq!(context.kind, ResolutionFailureKind::PolicyBlocked);
        assert_eq!(context.requested, "latest");
        assert!(
            context.reason.starts_with("all-fresh@2.0.0 is blocked"),
            "{}",
            context.reason
        );
    }

    #[test]
    fn an_explicit_dist_tag_pointing_to_an_unpublished_version_is_a_registry_error() {
        let error =
            resolve_version_spec_with_policy(&old_and_fresh_metadata(), "next", &day_cooldown())
                .unwrap_err();

        assert_eq!(error.error_code(), "registry", "{error}");
        assert!(
            error
                .to_string()
                .contains("registry tag 'next' for 'cooldown' points to missing version '9.9.9'"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn candidate_hydration_skips_network_when_direct_targets_already_have_times() {
        let client = lpm_registry::RegistryClient::new()
            .with_base_url("http://127.0.0.1:9")
            .with_npm_registry_url("http://127.0.0.1:9");
        let mut metadata: PackageMetadata = serde_json::from_value(serde_json::json!({
            "name": "partial-times",
            "modified": "9999-01-01T00:00:00.000Z",
            "dist-tags": { "latest": "2.0.0" },
            "versions": {
                "1.0.0": { "name": "partial-times", "version": "1.0.0" },
                "2.0.0": { "name": "partial-times", "version": "2.0.0" }
            },
            "time": {
                "2.0.0": "2025-01-01T00:00:00.000Z"
            }
        }))
        .unwrap();
        let policy = ResolverPolicy::new(86_400, TrustPolicyMode::Off);

        hydrate_release_times_for_specs_if_needed(
            &client,
            &mut metadata,
            &policy,
            ReleaseTimeMetadataSource::NpmDirect,
            &["latest", "2.0.0"],
            false,
        )
        .await
        .expect("direct specs with existing times must not trigger network hydration");
    }

    #[test]
    fn bare_before_fallback_prefers_stable_release_over_newer_prerelease_below_blocked_latest() {
        let metadata: PackageMetadata = serde_json::from_value(serde_json::json!({
            "name": "stable-fallback",
            "dist-tags": { "latest": "2.0.0" },
            "versions": {
                "1.9.0": { "name": "stable-fallback", "version": "1.9.0" },
                "2.0.0-rc.1": { "name": "stable-fallback", "version": "2.0.0-rc.1" },
                "2.0.0": { "name": "stable-fallback", "version": "2.0.0" }
            },
            "time": {
                "1.9.0": "2025-01-01T00:00:00.000Z",
                "2.0.0-rc.1": "2025-06-01T00:00:00.000Z",
                "2.0.0": "2026-06-01T00:00:00.000Z"
            }
        }))
        .unwrap();
        let cutoff = lpm_resolver::parse_before_cutoff_nanos("2026-01-01").unwrap();
        let policy = ResolverPolicy::default().with_before_cutoff_nanos(Some(cutoff));

        assert_eq!(
            latest_allowed_version(&metadata, &policy).as_deref(),
            Some("1.9.0")
        );
        assert_eq!(
            latest_allowed_version_or_policy_error(&metadata, &policy).unwrap(),
            "1.9.0"
        );
    }

    #[test]
    fn range_selection_prefers_non_deprecated_over_higher_deprecated_version() {
        let metadata: PackageMetadata = serde_json::from_value(serde_json::json!({
            "name": "tool",
            "dist-tags": { "latest": "1.9.0" },
            "versions": {
                "1.5.0": { "name": "tool", "version": "1.5.0" },
                "1.9.0": { "name": "tool", "version": "1.9.0", "deprecated": "broken release" }
            }
        }))
        .unwrap();
        let policy = ResolverPolicy::default();

        assert_eq!(
            resolve_version_spec_with_policy(&metadata, "^1.0.0", &policy).unwrap(),
            "1.5.0"
        );
        assert_eq!(
            resolve_version_spec_with_policy(&metadata, "1.9.0", &policy).unwrap(),
            "1.9.0",
            "explicit exact deprecated version must still resolve"
        );
        assert_eq!(
            resolve_version_spec_with_policy(&metadata, "latest", &policy).unwrap(),
            "1.9.0",
            "explicit dist-tag must still resolve"
        );
    }

    #[test]
    fn range_selection_falls_back_to_deprecated_when_all_matches_are_deprecated() {
        let metadata: PackageMetadata = serde_json::from_value(serde_json::json!({
            "name": "old-tool",
            "dist-tags": { "latest": "1.2.0" },
            "versions": {
                "1.0.0": { "name": "old-tool", "version": "1.0.0", "deprecated": "old" },
                "1.2.0": { "name": "old-tool", "version": "1.2.0", "deprecated": "also old" }
            }
        }))
        .unwrap();
        let policy = ResolverPolicy::default();

        assert_eq!(
            resolve_version_spec_with_policy(&metadata, "^1.0.0", &policy).unwrap(),
            "1.2.0"
        );
    }

    #[test]
    fn lowest_direct_range_selection_prefers_non_deprecated_lowest_version() {
        let metadata: PackageMetadata = serde_json::from_value(serde_json::json!({
            "name": "tool",
            "dist-tags": { "latest": "1.5.0" },
            "versions": {
                "1.0.0": { "name": "tool", "version": "1.0.0", "deprecated": "withdrawn" },
                "1.2.0": { "name": "tool", "version": "1.2.0" },
                "1.5.0": { "name": "tool", "version": "1.5.0" }
            }
        }))
        .unwrap();
        let policy = ResolverPolicy::default()
            .with_resolution_mode(lpm_resolver::ResolutionMode::LowestDirect);

        assert_eq!(
            resolve_version_spec_with_policy(&metadata, "^1.0.0", &policy).unwrap(),
            "1.2.0"
        );
    }

    #[test]
    fn bare_before_fallback_prefers_deprecated_stable_over_prerelease() {
        let metadata: PackageMetadata = serde_json::from_value(serde_json::json!({
            "name": "stable-over-pre",
            "dist-tags": { "latest": "2.0.0" },
            "versions": {
                "1.9.0": {
                    "name": "stable-over-pre",
                    "version": "1.9.0",
                    "deprecated": "superseded by 2.0.0"
                },
                "2.0.0-rc.1": { "name": "stable-over-pre", "version": "2.0.0-rc.1" },
                "2.0.0": { "name": "stable-over-pre", "version": "2.0.0" }
            },
            "time": {
                "1.9.0": "2025-01-01T00:00:00.000Z",
                "2.0.0-rc.1": "2025-06-01T00:00:00.000Z",
                "2.0.0": "2026-06-01T00:00:00.000Z"
            }
        }))
        .unwrap();
        let cutoff = lpm_resolver::parse_before_cutoff_nanos("2026-01-01").unwrap();
        let policy = ResolverPolicy::default().with_before_cutoff_nanos(Some(cutoff));

        assert_eq!(
            latest_allowed_version_or_policy_error(&metadata, &policy).unwrap(),
            "1.9.0"
        );
    }
}
