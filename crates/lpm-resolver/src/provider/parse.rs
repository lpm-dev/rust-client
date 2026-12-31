use super::prelude::*;

/// Shared metadata → CachedPackageInfo parser.
///
/// Extracts versions, deps, peer_deps, optional_deps, platform, and dist
/// from a `PackageMetadata` response. Shared by `ensure_cached` (provider
/// escape-hatch fetches) and the walker (`BfsWalker::commit_manifest`).
///
/// **Prerelease handling.** All versions, including prereleases, are kept
/// in the cache. The range matcher (`NpmRange::satisfies` in lpm-semver)
/// implements correct npm prerelease semantics — prereleases only match
/// ranges that explicitly include a prerelease on the same
/// major.minor.patch tuple, so a non-prerelease range like `^1.0.0`
/// correctly skips `1.0.0-beta.27` even when both are in the cache.
/// Previously, prereleases were unconditionally stripped for npm packages,
/// which broke any dep that declared an explicit prerelease range (e.g.
/// `@rolldown/pluginutils@^1.0.0-beta.27`, `gensync@^1.0.0-beta.2`) —
/// the cache had zero candidates and the resolver returned
/// `no version satisfies range (versions available: 1)`.
pub(crate) fn parse_metadata_to_cache_info(
    metadata: &lpm_registry::PackageMetadata,
) -> CachedPackageInfo {
    parse_metadata_to_cache_info_inner(metadata, false, true, false)
}

pub(crate) fn parse_partial_metadata_to_cache_info(
    metadata: &lpm_registry::PackageMetadata,
) -> CachedPackageInfo {
    parse_metadata_to_cache_info_inner(metadata, false, false, false)
}

pub(crate) fn parse_owned_metadata_to_cache_info(
    metadata: lpm_registry::PackageMetadata,
) -> CachedPackageInfo {
    parse_owned_metadata_to_cache_info_inner(metadata, false, true, false)
}

pub(crate) fn parse_owned_partial_metadata_to_cache_info(
    metadata: lpm_registry::PackageMetadata,
) -> CachedPackageInfo {
    parse_owned_metadata_to_cache_info_inner(metadata, false, false, false)
}

pub(crate) fn parse_full_metadata_to_cache_info(
    metadata: &lpm_registry::PackageMetadata,
) -> CachedPackageInfo {
    parse_metadata_to_cache_info_inner(metadata, true, true, true)
}

pub(crate) fn parse_owned_full_metadata_to_cache_info(
    metadata: lpm_registry::PackageMetadata,
) -> CachedPackageInfo {
    parse_owned_metadata_to_cache_info_inner(metadata, true, true, true)
}

pub(crate) fn merge_release_times_into_cache_info(
    info: &mut CachedPackageInfo,
    release_times: &lpm_registry::ReleaseTimeMetadata,
) {
    info.merge_release_times(release_times);
}

fn parse_metadata_to_cache_info_inner(
    metadata: &lpm_registry::PackageMetadata,
    trust_metadata_complete: bool,
    versions_complete: bool,
    platform_metadata_complete: bool,
) -> CachedPackageInfo {
    let latest_version_hint = metadata
        .latest_version_hint()
        .and_then(|version| NpmVersion::parse(version).ok());
    let latest_version = metadata
        .latest_version_tag()
        .and_then(|version| NpmVersion::parse(version).ok());
    let dist_tags = metadata
        .dist_tags
        .iter()
        .filter_map(|(tag, version)| {
            NpmVersion::parse(version)
                .ok()
                .map(|version| (tag.clone(), version))
        })
        .collect();
    let mut builder = CachedPackageInfo::builder(
        metadata.modified.clone(),
        trust_metadata_complete,
        versions_complete,
        HashSet::new(),
        HashSet::new(),
        platform_metadata_complete,
        latest_version,
        metadata.versions.len(),
    );
    builder.set_dist_tags(dist_tags);
    builder.set_has_any_version_release_time(
        metadata
            .time
            .keys()
            .any(|key| key != "created" && key != "modified"),
    );

    let mut canonical_stack = [0u8; 64];
    for (ver_str, ver_meta) in &metadata.versions {
        if !is_valid_version_string(ver_str) {
            tracing::warn!("skipping invalid version string: {ver_str:?}");
            continue;
        }
        let Ok(version) = NpmVersion::parse(ver_str) else {
            continue;
        };
        let integrity = ver_meta.integrity_or_shasum();
        let published_at = metadata.time.get(ver_str).cloned();
        let published_at_unix = published_at.as_deref().and_then(parse_npm_time_unix);
        let platform =
            (!ver_meta.os.is_empty() || !ver_meta.cpu.is_empty() || !ver_meta.libc.is_empty())
                .then(|| PlatformMeta {
                    os: ver_meta.os.clone(),
                    cpu: ver_meta.cpu.clone(),
                    libc: ver_meta.libc.clone(),
                });
        let mut canonical_owned = None;
        let canonical_version_str: &str = {
            use std::io::Write as _;
            let mut cursor = std::io::Cursor::new(&mut canonical_stack[..]);
            if write!(cursor, "{version}").is_ok() {
                let len = cursor.position() as usize;
                std::str::from_utf8(&canonical_stack[..len]).expect("version formatting is ASCII")
            } else {
                canonical_owned.insert(version.to_string()).as_str()
            }
        };
        builder.push_version_metadata(
            version,
            canonical_version_str,
            ver_meta,
            integrity.as_deref(),
            published_at,
            published_at_unix,
            platform,
            detect_trust_evidence(ver_meta),
        );
    }

    let mut info = builder.finish();
    info.latest_version_hint = latest_version_hint;
    info
}

fn parse_owned_metadata_to_cache_info_inner(
    metadata: lpm_registry::PackageMetadata,
    trust_metadata_complete: bool,
    versions_complete: bool,
    platform_metadata_complete: bool,
) -> CachedPackageInfo {
    let latest_version_hint = metadata
        .latest_version_hint()
        .and_then(|version| NpmVersion::parse(version).ok());
    let latest_version = metadata
        .latest_version_tag()
        .and_then(|version| NpmVersion::parse(version).ok());
    let lpm_registry::PackageMetadata {
        modified,
        dist_tags,
        versions,
        mut time,
        ..
    } = metadata;
    let dist_tags = dist_tags
        .into_iter()
        .filter_map(|(tag, version)| {
            NpmVersion::parse(&version)
                .ok()
                .map(|version| (tag, version))
        })
        .collect();
    let mut builder = CachedPackageInfo::builder(
        modified,
        trust_metadata_complete,
        versions_complete,
        HashSet::new(),
        HashSet::new(),
        platform_metadata_complete,
        latest_version,
        versions.len(),
    );
    builder.set_dist_tags(dist_tags);
    builder.set_has_any_version_release_time(
        time.keys().any(|key| key != "created" && key != "modified"),
    );

    let mut canonical_stack = [0u8; 64];
    for (ver_str, mut ver_meta) in versions {
        if !is_valid_version_string(&ver_str) {
            tracing::warn!("skipping invalid version string: {ver_str:?}");
            continue;
        }
        let Ok(version) = NpmVersion::parse(&ver_str) else {
            continue;
        };
        let platform =
            (!ver_meta.os.is_empty() || !ver_meta.cpu.is_empty() || !ver_meta.libc.is_empty())
                .then(|| PlatformMeta {
                    os: std::mem::take(&mut ver_meta.os),
                    cpu: std::mem::take(&mut ver_meta.cpu),
                    libc: std::mem::take(&mut ver_meta.libc),
                });
        let integrity = ver_meta.integrity_or_shasum();
        let published_at = time.remove(&ver_str);
        let published_at_unix = published_at.as_deref().and_then(parse_npm_time_unix);
        let mut canonical_owned = None;
        let canonical_version_str: &str = {
            use std::io::Write as _;
            let mut cursor = std::io::Cursor::new(&mut canonical_stack[..]);
            if write!(cursor, "{version}").is_ok() {
                let len = cursor.position() as usize;
                std::str::from_utf8(&canonical_stack[..len]).expect("version formatting is ASCII")
            } else {
                canonical_owned.insert(version.to_string()).as_str()
            }
        };
        builder.push_version_metadata(
            version,
            canonical_version_str,
            &ver_meta,
            integrity.as_deref(),
            published_at,
            published_at_unix,
            platform,
            detect_trust_evidence(&ver_meta),
        );
    }

    let mut info = builder.finish();
    info.latest_version_hint = latest_version_hint;
    info
}

fn detect_trust_evidence(ver_meta: &lpm_registry::VersionMetadata) -> Option<TrustEvidence> {
    if ver_meta
        .npm_user
        .as_deref()
        .is_some_and(lpm_registry::NpmUserMetadata::has_approver)
    {
        return Some(TrustEvidence::StagedPublish);
    }
    if ver_meta
        .npm_user
        .as_deref()
        .is_some_and(lpm_registry::NpmUserMetadata::has_trusted_publisher)
    {
        return Some(TrustEvidence::TrustedPublisher);
    }
    None
}

/// Validate a dependency name from registry metadata.
/// Rejects path traversal, null bytes, excessive length, and invalid formats.
///
/// `pub(crate)` so the peer-rules selector parser in `resolve::peers` can
/// reuse the same npm-name validity gate without duplicating the
/// scope / unscoped logic.
pub(crate) fn is_valid_dep_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 256 {
        return false;
    }
    if name.contains('\0') || name.contains("..") {
        return false;
    }
    // Scoped packages: @scope/name
    if name.starts_with('@') {
        let Some(slash_pos) = name.find('/') else {
            return false;
        };
        let scope = &name[1..slash_pos]; // strip the leading '@'
        let pkg = &name[slash_pos + 1..];
        return !scope.is_empty() && !pkg.is_empty() && !pkg.contains('/') && !pkg.contains('\\');
    }
    // Unscoped: no path separators
    !name.contains('/') && !name.contains('\\')
}

/// Validate a version string from registry metadata.
/// Must contain only semver-compatible characters.
pub(super) fn is_valid_version_string(v: &str) -> bool {
    if v.is_empty() || v.len() > 256 {
        return false;
    }
    v.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
}
