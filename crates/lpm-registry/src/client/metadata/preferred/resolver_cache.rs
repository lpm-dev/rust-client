use crate::types::{PackageMetadata, VersionMetadata};
use serde::Deserialize;
use serde::de::{MapAccess, Visitor};
use std::collections::HashMap;

#[derive(Deserialize)]
#[serde(transparent)]
pub(in crate::client::metadata) struct ResolverMetadata(
    #[serde(with = "ResolverMetadataWire")] pub(in crate::client::metadata) PackageMetadata,
);

/// Full-packument resolver deserializer that skips fields the resolver never
/// reads (`devDependencies`, `readme`, `description`, `scripts`, etc.) across
/// every historical version while retaining all version graph, platform,
/// release-time, and trust-policy (`_npmUser`, `dist.attestations`,
/// `dist.signatures`) fields.
#[derive(Deserialize)]
#[serde(transparent)]
pub(in crate::client::metadata) struct ResolverFullMetadata(
    #[serde(with = "ResolverFullMetadataWire")] pub(in crate::client::metadata) PackageMetadata,
);

#[derive(Deserialize)]
#[serde(transparent)]
pub(super) struct ResolverVersion(
    #[serde(deserialize_with = "crate::types::deserialize_version_without_dev_dependencies")]
    pub(super) VersionMetadata,
);

#[derive(Deserialize)]
#[serde(transparent)]
struct ResolverFullVersion(
    #[serde(deserialize_with = "crate::types::deserialize_version_for_full_resolver")]
    VersionMetadata,
);

pub(super) fn deserialize_versions_str(
    raw: &str,
) -> Result<HashMap<String, VersionMetadata>, serde_json::Error> {
    let mut deserializer = serde_json::Deserializer::from_str(raw);
    let versions = deserialize_versions(&mut deserializer)?;
    deserializer.end()?;
    Ok(versions)
}

#[derive(Deserialize)]
#[serde(remote = "PackageMetadata")]
struct ResolverMetadataWire {
    pub name: String,

    #[serde(default)]
    pub description: Option<String>,

    #[serde(default)]
    pub modified: Option<String>,

    #[serde(default, rename = "dist-tags")]
    pub dist_tags: HashMap<String, String>,

    #[serde(default, deserialize_with = "deserialize_versions")]
    pub versions: HashMap<String, VersionMetadata>,

    #[serde(default)]
    pub time: HashMap<String, String>,

    #[serde(default)]
    pub downloads: Option<u64>,

    #[serde(default, rename = "distributionMode")]
    pub distribution_mode: Option<String>,

    #[serde(default, rename = "packageType")]
    pub package_type: Option<String>,

    #[serde(default, rename = "latestVersion")]
    pub latest_version: Option<String>,

    #[serde(skip)]
    pub latest_hint: crate::LatestVersionHint,

    #[serde(default)]
    pub ecosystem: Option<String>,

    #[serde(default, deserialize_with = "deserialize_ignored_opt")]
    pub license: Option<String>,

    #[serde(default, deserialize_with = "deserialize_ignored_opt")]
    pub homepage: Option<String>,
}

fn deserialize_versions<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<HashMap<String, VersionMetadata>, D::Error> {
    struct Versions;
    impl<'de> Visitor<'de> for Versions {
        type Value = HashMap<String, VersionMetadata>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("cached package versions")
        }

        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut versions = HashMap::with_capacity(map.size_hint().unwrap_or(0).min(4096));
            while let Some((version, metadata)) = map.next_entry::<String, ResolverVersion>()? {
                versions.insert(version, metadata.0);
            }
            Ok(versions)
        }
    }
    deserializer.deserialize_map(Versions)
}

#[derive(Deserialize)]
#[serde(remote = "PackageMetadata")]
struct ResolverFullMetadataWire {
    pub name: String,

    #[serde(default, deserialize_with = "deserialize_ignored_opt")]
    pub description: Option<String>,

    #[serde(default)]
    pub modified: Option<String>,

    #[serde(default, rename = "dist-tags")]
    pub dist_tags: HashMap<String, String>,

    #[serde(default, deserialize_with = "deserialize_full_resolver_versions")]
    pub versions: HashMap<String, VersionMetadata>,

    #[serde(default)]
    pub time: HashMap<String, String>,

    #[serde(default, deserialize_with = "deserialize_ignored_opt")]
    pub downloads: Option<u64>,

    #[serde(default, rename = "distributionMode")]
    pub distribution_mode: Option<String>,

    #[serde(default, rename = "packageType")]
    pub package_type: Option<String>,

    #[serde(default, rename = "latestVersion")]
    pub latest_version: Option<String>,

    #[serde(skip)]
    pub latest_hint: crate::LatestVersionHint,

    #[serde(default)]
    pub ecosystem: Option<String>,

    #[serde(default, deserialize_with = "deserialize_ignored_opt")]
    pub license: Option<String>,

    #[serde(default, deserialize_with = "deserialize_ignored_opt")]
    pub homepage: Option<String>,
}

fn deserialize_ignored_opt<'de, D: serde::Deserializer<'de>, T>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    serde::de::IgnoredAny::deserialize(deserializer)?;
    Ok(None)
}

fn deserialize_full_resolver_versions<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<HashMap<String, VersionMetadata>, D::Error> {
    struct Versions;
    impl<'de> Visitor<'de> for Versions {
        type Value = HashMap<String, VersionMetadata>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("full resolver package versions")
        }

        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut versions = HashMap::with_capacity(map.size_hint().unwrap_or(0).min(4096));
            while let Some((version, metadata)) = map.next_entry::<String, ResolverFullVersion>()? {
                versions.insert(version, metadata.0);
            }
            Ok(versions)
        }
    }
    deserializer.deserialize_map(Versions)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cached_metadata_hints_use_only_advertised_latest_values() {
        for (authority, expected) in [
            (
                serde_json::json!({"dist-tags":{"latest":"2.0.0"}}),
                Some("2.0.0"),
            ),
            (
                serde_json::json!({"latestVersion":"2.0.0-beta.1"}),
                Some("2.0.0-beta.1"),
            ),
            (serde_json::json!({}), None),
        ] {
            let mut document = serde_json::json!({
                "name":"pkg", "versions":{"3.0.0":{"name":"pkg","version":"3.0.0"}}
            });
            document
                .as_object_mut()
                .unwrap()
                .extend(authority.as_object().unwrap().clone());
            let raw: PackageMetadata = serde_json::from_value(document).unwrap();
            let bytes = rmp_serde::to_vec_named(&raw).unwrap();
            let projected: ResolverMetadata =
                rmp_serde::from_read(std::io::Cursor::new(bytes)).unwrap();
            assert_eq!(projected.0.latest_version_hint(), expected);
        }
    }

    #[test]
    fn resolver_cache_projection_omits_only_development_dependencies() {
        let original: PackageMetadata = serde_json::from_str(r#"{
            "name": "pkg", "description": "description", "modified": "2025-01-01",
            "dist-tags": {"latest": "1.0.0"}, "time": {"1.0.0": "2024-01-01"},
            "downloads": 23, "distributionMode": "public", "packageType": "npm",
            "latestVersion": "1.0.0", "ecosystem": "npm",
            "versions": {"1.0.0": {
                "name": "pkg", "version": "1.0.0", "publicationStatus": "published",
                "description": "version description", "deprecated": "legacy",
                "dependencies": {"runtime": "^1.0.0"}, "devDependencies": {"compiler": "^2.0.0"},
                "optionalDependencies": {"native": "~3.0.0"}, "peerDependencies": {"peer": "*"},
                "peerDependenciesMeta": {"peer": {"optional": true}}, "bundleDependencies": ["runtime"],
                "engines": {"node": ">=20", "npm": ">=10"}, "os": ["linux", "!darwin"],
                "cpu": ["arm64"], "libc": ["musl"], "readme": "readme",
                "scripts": {"install": "node build.js"}, "hasInstallScript": true,
                "lpmConfig": {"key": "value"}, "_ecosystem": "npm", "_qualityScore": 87,
                "_lifecycleScripts": {"postinstall": "node post.js"},
                "dist": {"tarball": "https://example.test/pkg.tgz", "integrity": "sha512-AA==", "unpackedSize": 42,
                    "signatures": [{"keyid": "key", "sig": "signed"}],
                    "attestations": {"url": "https://example.test/provenance", "provenance": {"predicateType": "slsa"}}},
                "_behavioralTags": {"network": true, "childProcess": true},
                "_securityFindings": [{"severity": "high", "description": "finding", "file": "index.js"}],
                "_vulnerabilities": [{"id": "example", "summary": "summary", "severity": "low", "aliases": ["alias"]}],
                "_npmUser": {"trustedPublisher": {"id": "github"}, "approver": "reviewer"}
            }}
        }"#).unwrap();
        let mut expected = original.clone();
        for version in expected.versions.values_mut() {
            version.dev_dependencies.clear();
        }
        let bytes = rmp_serde::to_vec_named(&original).unwrap();
        let projected: ResolverMetadata =
            rmp_serde::from_read(std::io::Cursor::new(&bytes)).unwrap();
        assert_eq!(
            serde_json::to_value(projected.0).unwrap(),
            serde_json::to_value(expected).unwrap()
        );
        let full: PackageMetadata = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(
            full.versions["1.0.0"].dev_dependencies["compiler"],
            "^2.0.0"
        );
    }

    #[test]
    fn resolver_cache_keeps_bundle_precedence_and_tolerant_platform_normalization() {
        for fields in [
            r#""bundleDependencies":false,"bundledDependencies":["runtime"]"#,
            r#""bundleDependencies":null,"bundledDependencies":["runtime"]"#,
            r#""bundledDependencies":["runtime"]"#,
        ] {
            let body = format!(
                r#"{{"name":"pkg","versions":{{"1.0.0":{{"name":"pkg","version":"1.0.0",{fields},"engines":["node"],"os":"linux","cpu":"arm64","libc":"musl","peerDependenciesMeta":{{"peer":{{"optional":true}}}}}}}}}}"#
            );
            let full: PackageMetadata = serde_json::from_str(&body).unwrap();
            let projected: ResolverMetadata = serde_json::from_str(&body).unwrap();
            assert_eq!(
                serde_json::to_value(full).unwrap(),
                serde_json::to_value(projected.0).unwrap()
            );
        }
    }

    #[test]
    fn resolver_cache_rejects_missing_manifest_identity() {
        for fields in [r#""name":"pkg""#, r#""version":"1.0.0""#] {
            let body = format!(r#"{{"name":"pkg","versions":{{"1.0.0":{{{fields}}}}}}}"#);
            assert!(serde_json::from_str::<ResolverMetadata>(&body).is_err());
        }
    }

    #[test]
    fn resolver_full_metadata_omits_bulk_fields_while_preserving_trust_and_policy_signals() {
        let body = r#"{
            "name": "pkg",
            "description": {"malformed": "ignored"},
            "downloads": "not-a-number-ignored",
            "dist-tags": {"latest": "1.0.0"},
            "time": {"1.0.0": "2026-01-01T00:00:00.000Z"},
            "versions": {
                "1.0.0": {
                    "name": "pkg",
                    "version": "1.0.0",
                    "description": {"malformed": true},
                    "readme": 12345,
                    "deprecated": "use 2.0.0",
                    "dependencies": {"dep-a": "^1.0.0"},
                    "devDependencies": {"huge-dev": "^9.0.0"},
                    "peerDependencies": {"peer-a": "^1.0.0"},
                    "peerDependenciesMeta": {"peer-a": {"optional": true}},
                    "bundleDependencies": ["dep-a"],
                    "engines": {"node": ">=20"},
                    "scripts": {"test": 999, "install": "node build.js"},
                    "hasInstallScript": true,
                    "lpmConfig": {"key": "value"},
                    "_lifecycleScripts": {"postinstall": "node post.js"},
                    "_behavioralTags": {"network": true},
                    "_testOnlyTags": {"network": true},
                    "_securityFindings": [{"severity": "high"}],
                    "os": ["linux"],
                    "cpu": ["arm64"],
                    "libc": ["musl"],
                    "dist": {
                        "tarball": "https://example.test/pkg-1.0.0.tgz",
                        "integrity": "sha512-AA==",
                        "signatures": [{"keyid": "SHA256:abc", "sig": "sig-bytes"}],
                        "attestations": {"url": "https://example.test/att.json", "provenance": {"predicateType": "https://slsa.dev/provenance/v1"}}
                    },
                    "_npmUser": {"trustedPublisher": {"id": "github"}}
                }
            }
        }"#;
        let parsed: ResolverFullMetadata = serde_json::from_str(body).unwrap();
        let pkg = parsed.0;
        assert!(pkg.description.is_none());
        assert!(pkg.downloads.is_none());
        assert_eq!(pkg.time["1.0.0"], "2026-01-01T00:00:00.000Z");
        let v = &pkg.versions["1.0.0"];
        assert!(v.dev_dependencies.is_empty());
        assert!(v.readme.is_none());
        assert!(v.description.is_none());
        assert!(v.scripts.is_none());
        assert!(v.lpm_config.is_none());
        assert!(v.lifecycle_scripts.is_none());
        assert!(v.behavioral_tags.is_none());
        assert!(v.test_only_tags.is_none());
        assert!(v.security_findings.is_none());
        assert_eq!(v.dependencies["dep-a"], "^1.0.0");
        assert_eq!(v.peer_dependencies["peer-a"], "^1.0.0");
        assert!(v.peer_dependencies_meta["peer-a"].optional);
        assert_eq!(v.bundle_dependencies, vec!["dep-a"]);
        assert_eq!(v.engines["node"], ">=20");
        assert_eq!(v.has_install_script, Some(true));
        assert!(v.deprecated.is_some());
        assert_eq!(v.os, vec!["linux"]);
        assert_eq!(v.cpu, vec!["arm64"]);
        assert_eq!(v.libc, vec!["musl"]);
        assert!(v.npm_user.is_some());
        let dist = v.dist.as_ref().unwrap();
        assert_eq!(dist.signatures.as_ref().unwrap().len(), 1);
        assert!(dist.attestations.is_some());
    }
}
