//! Shared zero-allocation accessors for a resolved version's effective
//! dependencies and peer dependencies.
//!
//! Centralizes manifest edge reads behind one seam so downstream graph
//! overlays (`packageExtensions`, transitive removal overrides) apply
//! consistently across edge expansion, policy lookahead, speculative
//! prefetch, and PubGrub fallback without duplicating lookup logic.

use crate::npm_version::NpmVersion;
use crate::package::CanonicalKey;
use crate::provider::{
    CachedPackageInfo, ManifestDependencyIter, ManifestDependencyRef, ManifestPeerDependencyIter,
    ManifestPeerDependencyRef,
};

/// Return an iterator over the effective regular/optional/bundled dependency
/// declarations of `version` in `info` without formatting `version`.
#[inline]
pub(crate) fn effective_dependencies<'a>(
    info: &'a CachedPackageInfo,
    version: &NpmVersion,
) -> Option<ManifestDependencyIter<'a>> {
    info.dependencies_of(version)
}

/// Return an iterator over the effective `peerDependencies` declarations of
/// `version` in `info` without formatting `version`.
#[inline]
pub(crate) fn effective_peer_dependencies<'a>(
    info: &'a CachedPackageInfo,
    version: &NpmVersion,
) -> Option<ManifestPeerDependencyIter<'a>> {
    info.peer_dependencies_of(version)
}

/// Resolve the registry [`CanonicalKey`] targeted by a dependency declaration
/// (honoring `npm:` alias targets).
#[inline]
pub(crate) fn effective_dependency_canonical_key(dep: &ManifestDependencyRef<'_>) -> CanonicalKey {
    CanonicalKey::from_dep_name(dep.alias.unwrap_or(dep.name))
}

/// Resolve the registry [`CanonicalKey`] targeted by a peer dependency
/// declaration (honoring `npm:` alias targets).
#[inline]
pub(crate) fn effective_peer_canonical_key(peer: &ManifestPeerDependencyRef<'_>) -> CanonicalKey {
    CanonicalKey::from_dep_name(peer.alias.unwrap_or(peer.name))
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use crate::provider::{
        CachedDistInfo, ManifestDependency, ManifestPeerDependency, ManifestVersion,
    };

    fn sample_info() -> CachedPackageInfo {
        let versions = vec![
            ManifestVersion {
                version: NpmVersion::new(2, 0, 0),
                dependencies: vec![
                    ManifestDependency {
                        name: "alpha".to_string(),
                        range: "^1.0.0".to_string(),
                        alias: None,
                        optional: false,
                        bundled: false,
                    },
                    ManifestDependency {
                        name: "local-beta".to_string(),
                        range: "^2.1.0".to_string(),
                        alias: Some("@scope/beta".to_string()),
                        optional: true,
                        bundled: false,
                    },
                    ManifestDependency {
                        name: "vendored".to_string(),
                        range: "1.0.0".to_string(),
                        alias: None,
                        optional: false,
                        bundled: true,
                    },
                ],
                peer_dependencies: vec![
                    ManifestPeerDependency {
                        name: "react".to_string(),
                        range: "^18.0.0".to_string(),
                        alias: None,
                        optional: false,
                    },
                    ManifestPeerDependency {
                        name: "peer-alias".to_string(),
                        range: "^3.0.0".to_string(),
                        alias: Some("@org/target".to_string()),
                        optional: true,
                    },
                ],
                node_engine: None,
                platform: None,
                dist: CachedDistInfo::default(),
            },
            ManifestVersion {
                version: NpmVersion::new(1, 0, 0),
                dependencies: Vec::new(),
                peer_dependencies: Vec::new(),
                node_engine: None,
                platform: None,
                dist: CachedDistInfo::default(),
            },
        ];
        CachedPackageInfo::from_manifest_versions(
            None,
            true,
            true,
            HashSet::new(),
            HashSet::new(),
            true,
            Some(NpmVersion::new(2, 0, 0)),
            versions,
        )
    }

    #[test]
    fn effective_dependencies_matches_string_lookup_and_resolves_alias_canonical_keys() {
        let info = sample_info();
        let v2 = NpmVersion::new(2, 0, 0);
        let v1 = NpmVersion::new(1, 0, 0);
        let v3 = NpmVersion::new(3, 0, 0);

        let via_effective: Vec<_> = effective_dependencies(&info, &v2)
            .expect("v2 present")
            .collect();
        let via_string: Vec<_> = info.dependencies("2.0.0").expect("v2 present").collect();
        assert_eq!(via_effective.len(), via_string.len());
        for (a, b) in via_effective.iter().zip(via_string.iter()) {
            assert_eq!(a.name, b.name);
            assert_eq!(a.range, b.range);
            assert_eq!(a.alias, b.alias);
            assert_eq!(a.optional, b.optional);
            assert_eq!(a.bundled, b.bundled);
        }

        let canonicals: Vec<_> = via_effective
            .iter()
            .map(effective_dependency_canonical_key)
            .collect();
        assert!(canonicals.contains(&CanonicalKey::from_dep_name("alpha")));
        assert!(canonicals.contains(&CanonicalKey::from_dep_name("@scope/beta")));
        assert!(canonicals.contains(&CanonicalKey::from_dep_name("vendored")));

        assert_eq!(effective_dependencies(&info, &v1).unwrap().len(), 0);
        assert!(effective_dependencies(&info, &v3).is_none());
    }

    #[test]
    fn effective_peer_dependencies_matches_string_lookup_and_resolves_alias_canonical_keys() {
        let info = sample_info();
        let v2 = NpmVersion::new(2, 0, 0);
        let v3 = NpmVersion::new(3, 0, 0);

        let via_effective: Vec<_> = effective_peer_dependencies(&info, &v2)
            .expect("v2 present")
            .collect();
        let via_string: Vec<_> = info
            .peer_dependencies("2.0.0")
            .expect("v2 present")
            .collect();
        assert_eq!(via_effective.len(), via_string.len());
        for (a, b) in via_effective.iter().zip(via_string.iter()) {
            assert_eq!(a.name, b.name);
            assert_eq!(a.range, b.range);
            assert_eq!(a.alias, b.alias);
            assert_eq!(a.optional, b.optional);
        }

        let canonicals: Vec<_> = via_effective
            .iter()
            .map(effective_peer_canonical_key)
            .collect();
        assert!(canonicals.contains(&CanonicalKey::from_dep_name("react")));
        assert!(canonicals.contains(&CanonicalKey::from_dep_name("@org/target")));
        assert!(effective_peer_dependencies(&info, &v3).is_none());
    }
}
