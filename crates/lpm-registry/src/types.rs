//! Response types for the LPM registry API.
//!
//! Strongly typed structs matching the JSON responses from every endpoint.

mod version_metadata;

pub(crate) use version_metadata::{
    deserialize_version_for_full_resolver, deserialize_version_without_dev_dependencies,
};

use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::HashMap;

/// Per-peer metadata as declared in a package's
/// `peerDependenciesMeta` map. The npm spec is open-ended; today
/// the resolver consumes only the `optional` flag (R5). Unknown
/// keys round-trip via `serde`'s default `deny_unknown_fields = false`
/// so a future flag added by the npm spec doesn't break parsing.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PeerDependencyMeta {
    /// True when the peer is marked optional. Missing optional peers
    /// produce no `unmet peer` warning in [`check_unmet_peers`];
    /// optional peers that ARE present but at the wrong version still
    /// warn (the user opted into having a peer — just at an
    /// incompatible version).
    #[serde(default)]
    pub optional: bool,
}

// ─── Package Metadata ──────────────────────────────────────────────

/// Hint authority for in-memory range-batch summaries.
#[derive(Debug, Clone, Default)]
pub enum LatestVersionHint {
    #[default]
    FromMetadata,
    Merged(Option<String>),
}

/// Full package metadata returned by GET /api/registry/@lpm.dev/owner.pkg
///
/// npm-compatible format with LPM extensions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageMetadata {
    pub name: String,

    #[serde(default)]
    pub description: Option<String>,

    /// npm abbreviated metadata exposes this package-level timestamp
    /// even when it omits per-version `time`. It is an upper bound on
    /// every version publish time and lets clients avoid a full-packument
    /// fetch when the package has not changed since a release-age cutoff.
    #[serde(default)]
    pub modified: Option<String>,

    #[serde(default, rename = "dist-tags")]
    pub dist_tags: HashMap<String, String>,

    #[serde(default)]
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

    // Merged summaries are never cached; serialization would discard this provenance.
    #[serde(skip)]
    pub latest_hint: LatestVersionHint,

    #[serde(default)]
    pub ecosystem: Option<String>,

    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "version_metadata::deserialize_optional_license"
    )]
    pub license: Option<String>,

    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "version_metadata::deserialize_optional_string_lenient"
    )]
    pub homepage: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(try_from = "version_metadata::VersionMetadataWire")]
pub struct VersionMetadata {
    pub name: String,
    pub version: String,

    #[serde(
        default,
        rename = "publicationStatus",
        skip_serializing_if = "Option::is_none"
    )]
    pub publication_status: Option<String>,

    #[serde(default)]
    pub description: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deprecated: Option<serde_json::Value>,

    #[serde(default)]
    pub dependencies: HashMap<String, String>,

    #[serde(default, rename = "devDependencies")]
    pub dev_dependencies: HashMap<String, String>,

    #[serde(default, rename = "peerDependencies")]
    pub peer_dependencies: HashMap<String, String>,

    /// `peerDependenciesMeta` flags from package.json. The npm spec
    /// defines a per-peer metadata bag; only the `optional: true` flag
    /// is read today. Empty when the manifest declares no metadata.
    /// Consumers gate the unmet-peer warning on
    /// `peer_dependencies_meta[name].optional`.
    #[serde(
        default,
        rename = "peerDependenciesMeta",
        deserialize_with = "deserialize_peer_dependencies_meta"
    )]
    pub peer_dependencies_meta: HashMap<String, PeerDependencyMeta>,

    /// Names this version vendors inside its published tarball's
    /// `node_modules/` dir. npm's spec accepts both `bundleDependencies`
    /// and `bundledDependencies` spellings. When both occur, the canonical
    /// `bundleDependencies` field takes precedence. Consumers skip these names —
    /// they're already provided by the parent's tarball.
    #[serde(rename = "bundleDependencies")]
    pub bundle_dependencies: Vec<String>,

    #[serde(default, rename = "optionalDependencies")]
    pub optional_dependencies: HashMap<String, String>,

    /// Runtime compatibility constraints declared by this version. Historical
    /// npm packuments that list runtime names without ranges are ignored.
    #[serde(default, deserialize_with = "deserialize_engine_constraints")]
    pub engines: HashMap<String, String>,

    /// Platform restrictions: `"darwin"` or `["darwin", "linux", "win32"]`.
    #[serde(default, deserialize_with = "deserialize_string_or_string_list")]
    pub os: Vec<String>,

    /// CPU restrictions: `"x64"` or `["x64", "arm64"]`.
    #[serde(default, deserialize_with = "deserialize_string_or_string_list")]
    pub cpu: Vec<String>,

    /// Linux libc flavor restrictions: `"glibc"`, `["glibc"]`, `["musl"]`, or
    /// exclusion form like ["!glibc"]. Documented at
    /// <https://docs.npmjs.com/cli/v9/configuring-npm/package-json#libc>.
    /// Native modules (sharp, esbuild, `@next/swc-*`) ship distinct
    /// binaries per libc; the resolver's platform filter consumes this
    /// field alongside `os`/`cpu`.
    #[serde(default, deserialize_with = "deserialize_string_or_string_list")]
    pub libc: Vec<String>,

    #[serde(default)]
    pub dist: Option<DistInfo>,

    #[serde(default)]
    pub readme: Option<String>,

    #[serde(default, rename = "lpmConfig")]
    pub lpm_config: Option<serde_json::Value>,

    #[serde(default, rename = "_ecosystem")]
    pub ecosystem: Option<String>,

    #[serde(default, rename = "_swiftMeta")]
    pub swift_meta: Option<Box<SwiftMeta>>,

    #[serde(default, rename = "_npmUser")]
    pub npm_user: Option<Box<NpmUserMetadata>>,

    // Security metadata for post-install warnings
    #[serde(default, rename = "_behavioralTags")]
    pub behavioral_tags: Option<BehavioralTags>,

    /// Keys of `behavioral_tags` that only the package's test files showed,
    /// sorted. The tags stay set; this says where the registry found them.
    #[serde(
        default,
        rename = "_testOnlyTags",
        skip_serializing_if = "Option::is_none"
    )]
    pub test_only_tags: Option<Vec<String>>,

    #[serde(default, rename = "_lifecycleScripts")]
    pub lifecycle_scripts: Option<HashMap<String, String>>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scripts: Option<HashMap<String, String>>,

    #[serde(
        default,
        rename = "hasInstallScript",
        skip_serializing_if = "Option::is_none"
    )]
    pub has_install_script: Option<bool>,

    #[serde(default, rename = "_securityFindings")]
    pub security_findings: Option<Vec<SecurityFinding>>,

    #[serde(default, rename = "_qualityScore")]
    pub quality_score: Option<u32>,

    #[serde(default, flatten, skip_serializing_if = "Option::is_none")]
    pub display: Option<Box<VersionDisplayMetadata>>,
}

/// Display-only metadata fields boxed on [`VersionMetadata`] so resolver and
/// install hot paths do not pay per-version struct bloat for fields only read
/// by inspection commands such as `lpm info`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct VersionDisplayMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,

    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub bin: HashMap<String, String>,
}

impl VersionMetadata {
    pub fn license(&self) -> Option<&str> {
        self.display.as_deref().and_then(|d| d.license.as_deref())
    }

    pub fn homepage(&self) -> Option<&str> {
        self.display.as_deref().and_then(|d| d.homepage.as_deref())
    }

    pub fn bin_entries(&self) -> Option<&HashMap<String, String>> {
        self.display
            .as_deref()
            .map(|d| &d.bin)
            .filter(|bin| !bin.is_empty())
    }
}

/// Static behavioral analysis tags — what the package code does.
///
/// 22 server-provided tags in three groups. The client analyzer also derives
/// confidence-only signals that are not part of this registry payload:
///
/// - Source (10): eval, childProcess, shell, network, filesystem, crypto,
///   dynamicRequire, nativeBindings, environmentVars, webSocket
/// - Supply chain (7): obfuscated, highEntropyStrings, minified, telemetry,
///   urlStrings, trivial, protestware
/// - Manifest (6): gitDependency, httpDependency, wildcardDependency,
///   copyleftLicense, noLicense, customLicense
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BehavioralTags {
    // ── Source code tags (10) ──────────────────���─────────────────
    #[serde(default)]
    pub eval: bool,
    #[serde(default, rename = "childProcess")]
    pub child_process: bool,
    #[serde(default)]
    pub shell: bool,
    #[serde(default)]
    pub network: bool,
    #[serde(default)]
    pub filesystem: bool,
    #[serde(default)]
    pub crypto: bool,
    #[serde(default, rename = "dynamicRequire")]
    pub dynamic_require: bool,
    #[serde(default, rename = "nativeBindings")]
    pub native_bindings: bool,
    #[serde(default, rename = "environmentVars")]
    pub environment_vars: bool,
    #[serde(default, rename = "webSocket")]
    pub web_socket: bool,

    // ── Supply chain tags (7) ────────────────────────────────��──
    #[serde(default)]
    pub obfuscated: bool,
    #[serde(default, rename = "highEntropyStrings")]
    pub high_entropy_strings: bool,
    #[serde(default)]
    pub minified: bool,
    #[serde(default)]
    pub telemetry: bool,
    #[serde(default, rename = "urlStrings")]
    pub url_strings: bool,
    #[serde(default)]
    pub trivial: bool,
    #[serde(default)]
    pub protestware: bool,

    // ── Manifest tags (5) ───────────────────────────────────────
    #[serde(default, rename = "gitDependency")]
    pub git_dependency: bool,
    #[serde(default, rename = "httpDependency")]
    pub http_dependency: bool,
    #[serde(default, rename = "wildcardDependency")]
    pub wildcard_dependency: bool,
    #[serde(default, rename = "copyleftLicense")]
    pub copyleft_license: bool,
    #[serde(default, rename = "noLicense")]
    pub no_license: bool,
    #[serde(default, rename = "customLicense")]
    pub custom_license: bool,
}

impl BehavioralTags {
    /// The canonical, camelCase tag name of every field that is
    /// currently `true`, sorted lexicographically.
    ///
    /// Ordered input for `lpm_security::triage::hash_behavioral_tag_set`.
    /// Names use the same spelling as the registry wire protocol so the
    /// hash is portable across any tooling that speaks the registry schema.
    ///
    /// Returns `Vec<&'static str>` (not `Vec<String>`) to keep allocation
    /// cost at the small-Vec-of-pointers level. Static strings mirror the
    /// `#[serde(rename)]` attributes above and the server-side
    /// `behavioral-tags.js` definition.
    pub fn active_tag_names(&self) -> Vec<&'static str> {
        let mut active: Vec<&'static str> = Vec::new();
        // Source tags (10)
        if self.eval {
            active.push("eval");
        }
        if self.child_process {
            active.push("childProcess");
        }
        if self.shell {
            active.push("shell");
        }
        if self.network {
            active.push("network");
        }
        if self.filesystem {
            active.push("filesystem");
        }
        if self.crypto {
            active.push("crypto");
        }
        if self.dynamic_require {
            active.push("dynamicRequire");
        }
        if self.native_bindings {
            active.push("nativeBindings");
        }
        if self.environment_vars {
            active.push("environmentVars");
        }
        if self.web_socket {
            active.push("webSocket");
        }
        // Supply chain tags (7)
        if self.obfuscated {
            active.push("obfuscated");
        }
        if self.high_entropy_strings {
            active.push("highEntropyStrings");
        }
        if self.minified {
            active.push("minified");
        }
        if self.telemetry {
            active.push("telemetry");
        }
        if self.url_strings {
            active.push("urlStrings");
        }
        if self.trivial {
            active.push("trivial");
        }
        if self.protestware {
            active.push("protestware");
        }
        // Manifest tags (6)
        if self.git_dependency {
            active.push("gitDependency");
        }
        if self.http_dependency {
            active.push("httpDependency");
        }
        if self.wildcard_dependency {
            active.push("wildcardDependency");
        }
        if self.copyleft_license {
            active.push("copyleftLicense");
        }
        if self.no_license {
            active.push("noLicense");
        }
        if self.custom_license {
            active.push("customLicense");
        }
        // Sort so downstream hashing is order-stable regardless of
        // struct-field declaration order or future additions.
        active.sort();
        active
    }
}

/// AI-detected security finding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityFinding {
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub file: Option<String>,
}

mod swift;
pub use swift::*;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DistInfo {
    #[serde(default)]
    pub tarball: Option<String>,

    #[serde(default)]
    pub integrity: Option<String>,

    #[serde(default)]
    pub shasum: Option<String>,

    #[serde(
        default,
        rename = "unpackedSize",
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_nonzero_u64"
    )]
    pub unpacked_size: Option<std::num::NonZeroU64>,

    /// Per-key detached package signatures (npm's package-signing surface).
    /// Empty/missing when the registry does not sign packages. Registry
    /// servers that do not publish this field continue to round-trip
    /// through serde-default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signatures: Option<Vec<RegistrySignature>>,

    /// Sigstore attestation pointer. Present on npm packages published
    /// via GitHub Actions with Trusted Publishing. `None` indicates
    /// "no attestation" — a distinct signal when compared against a
    /// prior-approved version that had one ("provenance dropped" branch).
    ///
    /// The LPM registry does not expose this field today.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestations: Option<AttestationRef>,
}

fn deserialize_optional_nonzero_u64<'de, D>(
    deserializer: D,
) -> Result<Option<std::num::NonZeroU64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct OptionalNonZeroU64Visitor;

    impl<'de> serde::de::Visitor<'de> for OptionalNonZeroU64Visitor {
        type Value = Option<std::num::NonZeroU64>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("an optional positive integer or ignored JSON value")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2>(self, deserializer: D2) -> Result<Self::Value, D2::Error>
        where
            D2: serde::Deserializer<'de>,
        {
            deserializer.deserialize_any(self)
        }

        fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
            Ok(std::num::NonZeroU64::new(value))
        }

        fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
            Ok(u64::try_from(value)
                .ok()
                .and_then(std::num::NonZeroU64::new))
        }

        fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_str<E>(self, _value: &str) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_bytes<E>(self, _value: &[u8]) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::SeqAccess<'de>,
        {
            while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
            Ok(None)
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::MapAccess<'de>,
        {
            while map
                .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                .is_some()
            {}
            Ok(None)
        }
    }

    deserializer.deserialize_any(OptionalNonZeroU64Visitor)
}

impl DistInfo {
    /// Move the strongest available integrity value out of this distribution record.
    pub fn take_integrity_or_shasum(&mut self) -> Option<String> {
        self.integrity
            .take()
            .or_else(|| self.shasum.as_deref().and_then(shasum_to_sha1_sri))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NpmUserMetadata {
    #[serde(default, rename = "trustedPublisher")]
    pub trusted_publisher: Option<serde_json::Value>,
    #[serde(default)]
    pub approver: Option<serde_json::Value>,
}

impl NpmUserMetadata {
    pub fn has_trusted_publisher(&self) -> bool {
        json_signal_is_present(self.trusted_publisher.as_ref())
    }

    pub fn has_approver(&self) -> bool {
        json_signal_is_present(self.approver.as_ref())
    }
}

fn json_signal_is_present(value: Option<&serde_json::Value>) -> bool {
    match value {
        Some(serde_json::Value::Null) | None => false,
        Some(serde_json::Value::Bool(false)) => false,
        Some(_) => true,
    }
}

/// Per-key detached signature over the tarball integrity hash, as
/// served by npm's package-metadata `dist.signatures` array.
///
/// Fields are `Option<String>` for maximum serde tolerance: a partial
/// signature payload (e.g., a registry that emits `keyid` without
/// `sig` during a rollout) does not fail deserialization. Consumers
/// should check both fields are `Some` before trusting the entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegistrySignature {
    /// npm's published public-key fingerprint, typically
    /// `"SHA256:<base64>"`.
    #[serde(default)]
    pub keyid: Option<String>,
    /// Detached ECDSA signature (base64) over the signing input.
    #[serde(default)]
    pub sig: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegistrySigningKey {
    #[serde(default)]
    pub expires: Option<String>,
    pub keyid: String,
    pub keytype: String,
    pub scheme: String,
    pub key: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistrySignatureVerification {
    NoSignatures,
    Verified { count: usize },
}

/// Pointer to a Sigstore attestation bundle for this version, plus
/// the pre-parsed provenance summary that npm inlines in the metadata
/// response.
///
/// `provenance` is kept as `serde_json::Value` because its schema
/// (SLSA predicateType + subject array) is consumed only by the
/// attestation fetcher, which can type-parse on demand. The `url`
/// pointer is the actionable field for drift detection — the fetcher
/// GETs it to retrieve the full attestation bundle and extract the
/// cert SAN.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AttestationRef {
    /// Registry-relative URL to the full attestation bundle
    /// (e.g., `https://registry.npmjs.org/-/npm/v1/attestations/axios@1.14.0`).
    #[serde(default)]
    pub url: Option<String>,
    /// Inline pre-parsed provenance summary. npm includes a JSON
    /// object with `predicateType` and (optionally) the raw SLSA
    /// statement. Kept untyped here; the attestation fetcher types
    /// the subset it consumes on demand.
    #[serde(default)]
    pub provenance: Option<serde_json::Value>,
}

impl PackageMetadata {
    pub fn latest_version_hint(&self) -> Option<&str> {
        match &self.latest_hint {
            LatestVersionHint::FromMetadata => self.latest_version_tag(),
            LatestVersionHint::Merged(hint) => hint.as_deref(),
        }
    }

    pub fn latest_version_tag(&self) -> Option<&str> {
        self.dist_tags
            .get("latest")
            .map(|s| s.as_str())
            .or(self.latest_version.as_deref())
    }

    pub fn version(&self, version: &str) -> Option<&VersionMetadata> {
        self.versions.get(version)
    }

    pub fn latest(&self) -> Option<&VersionMetadata> {
        self.latest_version_tag().and_then(|v| self.versions.get(v))
    }

    pub fn version_list(&self) -> Vec<&str> {
        self.versions.keys().map(|s| s.as_str()).collect()
    }

    /// Returns true if this is a Swift ecosystem package.
    pub fn is_swift(&self) -> bool {
        self.ecosystem.as_deref() == Some("swift")
    }

    /// Resolve a user-supplied version spec to a concrete version present
    /// in `versions`.
    ///
    /// Three-tier resolution:
    /// 1. **Dist-tag** — if `spec` matches a key in `dist_tags`
    ///    (e.g., `latest`, `next`, `beta`, `canary`), return the tagged
    ///    version.
    /// 2. **Exact match** — if `versions` contains `spec` verbatim,
    ///    return it.
    /// 3. **Semver range** — parse `spec` as a `VersionReq` and return
    ///    the highest version in `versions` that satisfies it.
    ///
    /// Errors, the same on the install, update and global paths:
    ///
    /// - parse failure → `LpmError::InvalidVersionRange("could not parse version token '{spec}': {e}")`
    /// - empty parseable set → `LpmError::Registry("registry returned no parseable versions for '{name}'")`
    /// - no satisfying version → `LpmError::Resolution` of kind `NoMatchingVersion`, its
    ///   reason `"no version of '{name}' satisfies '{spec}'. Available: {top-5-desc}"`
    pub fn resolve_version_spec(&self, spec: &str) -> Result<String, lpm_common::LpmError> {
        self.resolve_version_spec_with_preference(spec, false)
    }

    /// Resolve a user-supplied version spec for standalone lookup commands
    /// (`lpm info`, `lpm download`). Unknown dist-tags and unmatched ranges
    /// return `NotFound` errors with available tags or versions rather than
    /// dependency-tree resolution advice.
    pub fn resolve_version_spec_for_lookup(
        &self,
        spec: &str,
        command_name: &str,
    ) -> Result<String, lpm_common::LpmError> {
        if let Some(v) = self.dist_tags.get(spec) {
            return Ok(v.clone());
        }
        if self.versions.contains_key(spec) {
            return Ok(spec.to_string());
        }
        if looks_like_dist_tag(spec) && lpm_semver::VersionReq::parse(spec).is_err() {
            let mut tags: Vec<&str> = self.dist_tags.keys().map(String::as_str).collect();
            tags.sort_unstable();
            let detail = if tags.is_empty() {
                format!(
                    "unknown dist-tag '{spec}' for '{}' (no dist-tags are published)",
                    self.name
                )
            } else {
                format!(
                    "unknown dist-tag '{spec}' for '{}'. Available dist-tags: {}",
                    self.name,
                    tags.join(", ")
                )
            };
            return Err(lpm_common::LpmError::NotFound(detail));
        }
        match self.resolve_version_spec_with_preference(spec, false) {
            Ok(version) => Ok(version),
            Err(lpm_common::LpmError::Resolution(context))
                if context.kind == lpm_common::ResolutionFailureKind::NoMatchingVersion =>
            {
                let next_step = if command_name == "info" {
                    format!(
                        "Run `lpm info {}` without a version to see published versions.",
                        self.name
                    )
                } else {
                    format!("Run `lpm info {}` to see published versions.", self.name)
                };
                Err(lpm_common::LpmError::NotFound(format!(
                    "{}. {next_step}",
                    context.reason
                )))
            }
            Err(other) => Err(other),
        }
    }

    pub fn resolve_version_spec_with_preference(
        &self,
        spec: &str,
        prefer_lowest: bool,
    ) -> Result<String, lpm_common::LpmError> {
        // Tier 1: dist-tag fast path.
        if let Some(v) = self.dist_tags.get(spec) {
            return Ok(v.clone());
        }
        // Tier 2: exact-version match.
        if self.versions.contains_key(spec) {
            return Ok(spec.to_string());
        }
        // Tier 3: parse + semver selection.
        let req = lpm_semver::VersionReq::parse(spec).map_err(|e| {
            lpm_common::LpmError::InvalidVersionRange(format!(
                "could not parse version token '{spec}': {e}"
            ))
        })?;
        let mut versions: Vec<(String, lpm_semver::Version)> = self
            .versions
            .keys()
            .filter_map(|s| lpm_semver::Version::parse(s).ok().map(|v| (s.clone(), v)))
            .collect();
        if versions.is_empty() {
            return Err(lpm_common::LpmError::Registry(format!(
                "registry returned no parseable versions for '{}'",
                self.name
            )));
        }

        let is_deprecated = |raw: &str| {
            self.versions
                .get(raw)
                .is_some_and(|meta| meta.deprecation_message().is_some())
        };

        let matching: Vec<&(String, lpm_semver::Version)> =
            versions.iter().filter(|(_, v)| req.matches(v)).collect();

        let selected: Option<String> = if matching.is_empty() {
            // Wildcard specs on all-prerelease packages fall back to dist-tags.latest,
            // matching `lpm install` and npm behavior.
            if matches!(spec.trim(), "*" | "x" | "X") {
                self.latest_version_tag()
                    .filter(|tag| self.versions.contains_key(*tag))
                    .map(str::to_string)
            } else {
                None
            }
        } else if prefer_lowest {
            matching
                .iter()
                .filter(|(raw, _)| !is_deprecated(raw))
                .min_by(|(_, a), (_, b)| a.cmp(b))
                .or_else(|| matching.iter().min_by(|(_, a), (_, b)| a.cmp(b)))
                .map(|(raw, _)| raw.clone())
        } else {
            let has_non_deprecated = matching.iter().any(|(raw, _)| !is_deprecated(raw));
            let latest_in_range = self
                .latest_version_tag()
                .filter(|tag| self.versions.contains_key(*tag))
                .and_then(|tag| {
                    lpm_semver::Version::parse(tag)
                        .ok()
                        .filter(|v| req.matches(v))
                        .map(|_| tag)
                });
            if let Some(latest_tag) = latest_in_range
                && (!is_deprecated(latest_tag) || !has_non_deprecated)
            {
                Some(latest_tag.to_string())
            } else if has_non_deprecated {
                let non_deprecated_refs: Vec<&lpm_semver::Version> = matching
                    .iter()
                    .filter(|(raw, _)| !is_deprecated(raw))
                    .map(|(_, v)| v)
                    .collect();
                lpm_semver::max_satisfying(&non_deprecated_refs, &req).and_then(|best| {
                    matching
                        .iter()
                        .find(|(raw, v)| v == best && !is_deprecated(raw))
                        .map(|(raw, _)| raw.clone())
                })
            } else {
                let all_refs: Vec<&lpm_semver::Version> = matching.iter().map(|(_, v)| v).collect();
                lpm_semver::max_satisfying(&all_refs, &req).and_then(|best| {
                    matching
                        .iter()
                        .find(|(_, v)| v == best)
                        .map(|(raw, _)| raw.clone())
                })
            }
        };

        match selected {
            Some(v) => Ok(v),
            None => {
                versions.sort_by(|(_, a), (_, b)| a.cmp(b));
                let newest_stable = self
                    .latest_version_tag()
                    .filter(|tag| self.versions.contains_key(*tag))
                    .map(str::to_string)
                    .or_else(|| {
                        versions
                            .iter()
                            .rev()
                            .find(|(_, v)| !v.is_prerelease())
                            .map(|(raw, _)| raw.clone())
                    })
                    .or_else(|| versions.last().map(|(raw, _)| raw.clone()));
                let reason = format!(
                    "no version of '{}' satisfies '{}'. Available: {}",
                    self.name,
                    spec,
                    versions
                        .iter()
                        .rev()
                        .take(5)
                        .map(|(raw, _)| raw.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                Err(lpm_common::LpmError::Resolution(Box::new(
                    lpm_common::ResolutionErrorContext {
                        package: self.name.clone(),
                        requested: spec.to_string(),
                        dependency: self.name.clone(),
                        required_by: None,
                        kind: lpm_common::ResolutionFailureKind::NoMatchingVersion,
                        reason,
                        available_versions: Some(versions.len()),
                        newest_version: newest_stable,
                        derivation: None,
                    },
                )))
            }
        }
    }
}

fn looks_like_dist_tag(spec: &str) -> bool {
    let mut bytes = spec.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    if matches!(first, b'v' | b'V') && bytes.clone().next().is_some_and(|b| b.is_ascii_digit()) {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

impl VersionMetadata {
    pub fn tarball_url(&self) -> Option<&str> {
        self.dist.as_ref()?.tarball.as_deref()
    }

    /// Whether the registry marks this version deprecated (a non-empty string
    /// or `true`; `false`, `null`, and empty strings are treated as active).
    #[inline]
    pub fn is_deprecated(&self) -> bool {
        match self.deprecated.as_ref() {
            Some(serde_json::Value::String(s)) => !s.trim().is_empty(),
            Some(serde_json::Value::Bool(b)) => *b,
            _ => false,
        }
    }

    /// Returns the deprecation reason if the registry marks this version deprecated.
    #[inline]
    pub fn deprecation_message(&self) -> Option<&str> {
        match self.deprecated.as_ref() {
            Some(serde_json::Value::String(s)) => {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed);
                }
            }
            Some(serde_json::Value::Bool(true)) => return Some("deprecated"),
            _ => {}
        }
        if self
            .publication_status
            .as_deref()
            .is_some_and(|status| status.eq_ignore_ascii_case("deprecated"))
        {
            return Some("deprecated");
        }
        None
    }

    /// Whether this record may be a Linux native build whose `libc` an
    /// abbreviated packument dropped; see
    /// [`lpm_common::platform::libc_restriction_may_be_missing`].
    #[inline]
    pub fn libc_restriction_may_be_missing(&self) -> bool {
        lpm_common::platform::libc_restriction_may_be_missing(
            self.os.iter().map(String::as_str),
            !self.cpu.is_empty(),
            !self.libc.is_empty(),
        )
    }

    pub fn integrity(&self) -> Option<&str> {
        self.dist.as_ref()?.integrity.as_deref()
    }

    pub fn integrity_or_shasum(&self) -> Option<Cow<'_, str>> {
        let dist = self.dist.as_ref()?;
        if let Some(integrity) = dist.integrity.as_deref() {
            return Some(Cow::Borrowed(integrity));
        }
        dist.shasum
            .as_deref()
            .and_then(shasum_to_sha1_sri)
            .map(Cow::Owned)
    }

    /// Returns the first library product name from Swift metadata.
    pub fn swift_product_name(&self) -> Option<&str> {
        self.swift_library_product()
            .map(|product| product.name.as_str())
    }

    pub fn swift_library_product(&self) -> Option<&SwiftProduct> {
        self.swift_meta.as_ref()?.products.iter().find(|product| {
            let Some(product_type) = product.product_type.as_ref() else {
                return false;
            };
            !product.targets.is_empty()
                && (product_type.as_str() == Some("library")
                    || product_type
                        .as_object()
                        .is_some_and(|object| object.contains_key("library")))
        })
    }

    /// Whether the registry found the behavioral tag `key` only in test
    /// files the package doesn't run, as `_testOnlyTags` lists it.
    pub fn tag_is_tests_only(&self, key: &str) -> bool {
        self.test_only_tags
            .as_deref()
            .is_some_and(|tags| tags.iter().any(|tag| tag == key))
    }

    /// Returns true if this version has any security concerns. A dangerous
    /// tag only the package's tests showed isn't one.
    pub fn has_security_issues(&self) -> bool {
        let has_findings = self
            .security_findings
            .as_ref()
            .is_some_and(|f| !f.is_empty());
        let has_dangerous_tags = self.behavioral_tags.as_ref().is_some_and(|t| {
            [
                (t.eval, "eval"),
                (t.child_process, "childProcess"),
                (t.shell, "shell"),
                (t.dynamic_require, "dynamicRequire"),
                (t.obfuscated, "obfuscated"),
                (t.protestware, "protestware"),
                (t.high_entropy_strings, "highEntropyStrings"),
            ]
            .into_iter()
            .any(|(present, key)| present && !self.tag_is_tests_only(key))
        });
        has_findings || has_dangerous_tags || !self.install_script_phases().is_empty()
    }

    /// The lifecycle scripts the registry reports for this version, by
    /// name and sorted: the ones it lists, or, when it only flags the
    /// version as having an install script, the install phases its
    /// manifest names. A version flagged without any is one whose
    /// `binding.gyp` implies the native build, which runs as `install`.
    pub fn install_script_phases(&self) -> Vec<&str> {
        const INSTALL_PHASES: [&str; 3] = ["preinstall", "install", "postinstall"];
        let mut phases: Vec<&str> = match &self.lifecycle_scripts {
            Some(listed) if !listed.is_empty() => listed.keys().map(String::as_str).collect(),
            _ if self.has_install_script == Some(true) => {
                let named: Vec<&str> = INSTALL_PHASES
                    .into_iter()
                    .filter(|phase| {
                        self.scripts
                            .as_ref()
                            .and_then(|scripts| scripts.get(*phase))
                            .is_some_and(|body| !body.trim().is_empty())
                    })
                    .collect();
                if named.is_empty() {
                    vec!["install"]
                } else {
                    named
                }
            }
            _ => Vec::new(),
        };
        phases.sort_unstable();
        phases
    }

    /// Returns the ecosystem, checking both _ecosystem and lpmConfig.ecosystem.
    pub fn effective_ecosystem(&self) -> &str {
        if let Some(eco) = &self.ecosystem {
            return eco.as_str();
        }
        if let Some(config) = &self.lpm_config
            && let Some(eco) = config.get("ecosystem").and_then(|v| v.as_str())
        {
            return eco;
        }
        "js"
    }
}

fn shasum_to_sha1_sri(shasum: &str) -> Option<String> {
    use base64::Engine;

    if shasum.len() != 40 {
        return None;
    }
    let bytes = hex::decode(shasum).ok()?;
    if bytes.len() != 20 {
        return None;
    }
    let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
    Some(format!("sha1-{b64}"))
}

pub fn verify_registry_signatures(
    name: &str,
    version: &str,
    integrity: &str,
    signatures: &[RegistrySignature],
    keys: &[RegistrySigningKey],
    published_at: Option<&str>,
) -> Result<RegistrySignatureVerification, lpm_common::LpmError> {
    if signatures.is_empty() {
        return Ok(RegistrySignatureVerification::NoSignatures);
    }

    let message = format!("{name}@{version}:{integrity}");
    let mut verified = 0usize;
    for signature in signatures {
        let keyid = signature.keyid.as_deref().ok_or_else(|| {
            lpm_common::LpmError::Registry(format!(
                "{name}@{version} has a registry signature without keyid"
            ))
        })?;
        let sig = signature.sig.as_deref().ok_or_else(|| {
            lpm_common::LpmError::Registry(format!(
                "{name}@{version} has a registry signature without sig"
            ))
        })?;
        let key = keys.iter().find(|key| key.keyid == keyid).ok_or_else(|| {
            lpm_common::LpmError::Registry(format!(
                "{name}@{version} has a registry signature with keyid {keyid} but no matching public key"
            ))
        })?;
        verify_registry_signature_key_supported(name, version, key)?;
        verify_registry_signature_key_not_expired(name, version, key, published_at)?;
        verify_registry_signature_bytes(name, version, key, sig, message.as_bytes())?;
        verified += 1;
    }

    Ok(RegistrySignatureVerification::Verified { count: verified })
}

fn verify_registry_signature_key_supported(
    name: &str,
    version: &str,
    key: &RegistrySigningKey,
) -> Result<(), lpm_common::LpmError> {
    if key.keytype == "ecdsa-sha2-nistp256" && key.scheme == "ecdsa-sha2-nistp256" {
        Ok(())
    } else {
        Err(lpm_common::LpmError::Registry(format!(
            "{name}@{version} registry signature key {} uses unsupported keytype/scheme {}/{}",
            key.keyid, key.keytype, key.scheme
        )))
    }
}

fn verify_registry_signature_key_not_expired(
    name: &str,
    version: &str,
    key: &RegistrySigningKey,
    published_at: Option<&str>,
) -> Result<(), lpm_common::LpmError> {
    let Some(expires) = key.expires.as_deref() else {
        return Ok(());
    };
    let published_at = published_at.ok_or_else(|| {
        lpm_common::LpmError::Registry(format!(
            "{name}@{version} is missing publish timestamp required to validate registry signature key expiry"
        ))
    })?;
    let expires_time = parse_registry_signature_time(expires).ok_or_else(|| {
        lpm_common::LpmError::Registry(format!(
            "{name}@{version} registry signature key {} has invalid expires timestamp {expires}",
            key.keyid
        ))
    })?;
    let published_time = parse_registry_signature_time(published_at).ok_or_else(|| {
        lpm_common::LpmError::Registry(format!(
            "{name}@{version} has invalid publish timestamp {published_at}"
        ))
    })?;
    if published_time < expires_time {
        Ok(())
    } else {
        Err(lpm_common::LpmError::Registry(format!(
            "{name}@{version} registry signature key {} expired at {expires} before publish time {published_at}",
            key.keyid
        )))
    }
}

fn parse_registry_signature_time(input: &str) -> Option<time::OffsetDateTime> {
    time::OffsetDateTime::parse(input, &time::format_description::well_known::Rfc3339).ok()
}

fn verify_registry_signature_bytes(
    name: &str,
    version: &str,
    key: &RegistrySigningKey,
    sig: &str,
    message: &[u8],
) -> Result<(), lpm_common::LpmError> {
    use base64::Engine;
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::{Signature, VerifyingKey};
    use p256::pkcs8::DecodePublicKey;

    let key_b64 = if key.key.bytes().any(|byte| byte.is_ascii_whitespace()) {
        Cow::Owned(
            key.key
                .bytes()
                .filter(|byte| !byte.is_ascii_whitespace())
                .map(char::from)
                .collect::<String>(),
        )
    } else {
        Cow::Borrowed(key.key.as_str())
    };
    let key_der = base64::engine::general_purpose::STANDARD
        .decode(key_b64.as_bytes())
        .map_err(|e| {
            lpm_common::LpmError::Registry(format!(
                "{name}@{version} registry signature key {} is not valid base64: {e}",
                key.keyid
            ))
        })?;
    let verifying_key = VerifyingKey::from_public_key_der(&key_der).map_err(|e| {
        lpm_common::LpmError::Registry(format!(
            "{name}@{version} registry signature key {} is not a valid P-256 public key: {e}",
            key.keyid
        ))
    })?;
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(sig)
        .map_err(|e| {
            lpm_common::LpmError::Registry(format!(
                "{name}@{version} registry signature for key {} is not valid base64: {e}",
                key.keyid
            ))
        })?;
    let signature = Signature::from_der(&sig_bytes).map_err(|e| {
        lpm_common::LpmError::Registry(format!(
            "{name}@{version} registry signature for key {} is not DER ECDSA: {e}",
            key.keyid
        ))
    })?;
    verifying_key.verify(message, &signature).map_err(|_| {
        lpm_common::LpmError::Registry(format!(
            "{name}@{version} has an invalid registry signature for keyid {}",
            key.keyid
        ))
    })
}

// ─── Search ────────────────────────────────────────────────────────

/// GET /api/search/packages
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchResponse {
    pub packages: Vec<SearchPackage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchPackage {
    #[serde(default)]
    pub id: Option<String>,

    pub name: String,

    #[serde(default)]
    pub owner: Option<String>,

    #[serde(default)]
    pub description: Option<String>,

    #[serde(default, rename = "distributionMode")]
    pub distribution_mode: Option<String>,

    #[serde(default, rename = "downloadCount")]
    pub download_count: Option<u64>,

    #[serde(default, rename = "latestVersion")]
    pub latest_version: Option<String>,

    #[serde(default, alias = "_ecosystem", skip_serializing)]
    pub ecosystem: Option<String>,

    #[serde(
        default,
        rename = "_qualityScore",
        alias = "qualityScore",
        alias = "quality_score",
        skip_serializing
    )]
    pub quality_score: Option<u32>,

    #[serde(default)]
    pub category: Option<String>,

    #[serde(default, rename = "avatarUrl")]
    pub avatar_url: Option<String>,

    #[serde(default, rename = "isOrg")]
    pub is_org: Option<bool>,

    #[serde(default)]
    pub archived: Option<bool>,
}

/// GET /api/search/owners
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OwnerSearchResponse {
    pub owners: Vec<SearchOwner>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchOwner {
    #[serde(default)]
    pub id: Option<String>,

    pub username: String,

    #[serde(default)]
    pub name: Option<String>,

    #[serde(default, rename = "avatarUrl")]
    pub avatar_url: Option<String>,

    #[serde(default, rename = "type")]
    pub owner_type: Option<String>,
}

/// GET /api/registry/check-name
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckNameResponse {
    pub name: String,
    pub available: bool,

    #[serde(default, rename = "ownerExists")]
    pub owner_exists: Option<bool>,

    #[serde(default, rename = "ownerType")]
    pub owner_type: Option<String>,
}

// ─── npm accounts ──────────────────────────────────────────────────

/// POST /api/registry/-/npm-verification/token
///
/// The token an account publishes to npm to prove it owns an npm account,
/// and the username it waits for, with the npm accounts that can claim it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NpmVerificationToken {
    pub token: String,
    /// When the token was issued; the proof's version is `1.0.<its seconds>`
    /// on the website and in the CLI alike.
    #[serde(default)]
    pub issued_at: Option<String>,
    pub expires_at: String,
    /// The proof package's name under the npm user's scope: `lpm-verify`.
    pub package_name: String,
    /// The `package.json` field that carries the token.
    pub field: String,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub npm_username: Option<String>,
    #[serde(default)]
    pub pending_username: Option<String>,
    #[serde(default)]
    pub pending_username_npm_accounts: Vec<String>,
}

/// POST /api/registry/-/npm-verification/verify
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NpmVerificationResult {
    pub npm_username: String,
    #[serde(default)]
    pub username: Option<String>,
    /// The username the account waited for and now has.
    #[serde(default)]
    pub claimed: Option<String>,
    /// The username the account waited for, which something else held first.
    #[serde(default)]
    pub taken: Option<String>,
    /// The username the account waits for, which this npm account can't claim.
    #[serde(default)]
    pub unclaimable: Option<String>,
    /// The username the account waited for, which it can no longer take
    /// because it published under its current one.
    #[serde(default)]
    pub locked: Option<String>,
    /// The name held for the proved npm account, when the account doesn't
    /// have it and no other account, organization or tunnel does.
    #[serde(default)]
    pub held_name: Option<NpmHeldName>,
}

/// A name LPM.dev holds for an npm account.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NpmHeldName {
    pub name: String,
    /// The account published under its username, so only another account
    /// that proves the npm account can take the name.
    #[serde(default)]
    pub username_locked: bool,
}

// ─── Auth ──────────────────────────────────────────────────────────

/// GET /api/registry/-/whoami
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WhoamiResponse {
    #[serde(default)]
    pub username: Option<String>,

    #[serde(default, rename = "profile_username")]
    pub profile_username: Option<String>,

    #[serde(default)]
    pub email: Option<String>,

    #[serde(default, rename = "mfa_enabled")]
    pub mfa_enabled: Option<bool>,

    /// The account has a passkey, which counts as its second factor. The
    /// terminal can't confirm it, so a publish is approved in the browser.
    #[serde(default, rename = "passkey_enabled")]
    pub passkey_enabled: Option<bool>,

    #[serde(default)]
    pub organizations: Vec<WhoamiOrg>,

    #[serde(default, rename = "organizations_next_cursor")]
    pub organizations_next_cursor: Option<String>,

    #[serde(default, rename = "available_scopes")]
    pub available_scopes: Vec<String>,

    #[serde(default, rename = "plan_tier")]
    pub plan_tier: Option<String>,

    #[serde(default, rename = "has_pool_access")]
    pub has_pool_access: Option<bool>,

    #[serde(default)]
    pub usage: Option<WhoamiUsage>,

    #[serde(default)]
    pub limits: Option<WhoamiLimits>,

    /// What publishing does with storage past the plan's limit: `billed`,
    /// `paused` while billing isn't active, or `blocked`. A Registry that
    /// predates it sends none.
    #[serde(default, rename = "storage_overage")]
    pub storage_overage: Option<String>,

    /// Whether storage already past the plan's limit is billed meanwhile,
    /// as it is while a subscription is past due, and not while it's paused
    /// or ended. A Registry that predates it sends none.
    #[serde(default, rename = "storage_excess_billed")]
    pub storage_excess_billed: Option<bool>,
}

/// GET /api/registry/-/package/publish-preflight
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishPreflightResponse {
    pub success: bool,
    pub name: String,
    pub version: String,
    #[serde(rename = "packageExists")]
    pub package_exists: bool,
}

/// What the publish preflight says of a publish of a given size.
#[derive(Debug, Clone)]
pub enum PublishPreflightVerdict {
    /// The Registry would take the publish.
    Accepted(PublishPreflightResponse),
    /// The Registry refuses it: its HTTP status, its `code` where it gives
    /// one that repeats none of the request's credentials, its message, or
    /// `HTTP <status>` where its body has none, its body, the wait a 429 or
    /// 503's `Retry-After` asks in seconds, its request id and
    /// `npm-notice`. The message, request id and notice are fit to show:
    /// one bounded line without the request's credentials or any URL's
    /// userinfo and query. The body keeps its lines and loses the same.
    Refused {
        status: u16,
        code: Option<String>,
        error: String,
        body: String,
        retry_after_secs: Option<u64>,
        request_id: Option<String>,
        notice: Option<String>,
        /// The registry that refused it.
        registry: String,
        /// The body as it came and what the request carried, which the
        /// error the refusal is reads.
        answer: crate::RefusedAnswer,
    },
}

/// POST /api/registry/-/package/uploads: where a publish's tarball goes
/// before the publish names it by `id`.
#[derive(Clone, Deserialize)]
pub struct PublishUpload {
    pub id: String,
    /// A presigned URL that takes one write of the tarball. It authorizes
    /// that write, so it's left out of `Debug`.
    #[serde(rename = "uploadUrl")]
    pub upload_url: String,
    /// The headers the upload sends, as they are.
    #[serde(rename = "uploadHeaders")]
    pub upload_headers: std::collections::BTreeMap<String, String>,
    #[serde(rename = "expiresAt")]
    pub expires_at: String,
    /// The Registry has the tarball from an earlier try of the same publish
    /// already, so it needn't be sent again.
    #[serde(default)]
    pub stored: bool,
}

impl std::fmt::Debug for PublishUpload {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PublishUpload")
            .field("id", &self.id)
            .field("upload_url", &"<redacted>")
            .field("upload_headers", &self.upload_headers)
            .field("expires_at", &self.expires_at)
            .field("stored", &self.stored)
            .finish()
    }
}

/// GET /api/registry/-/package/publication-status
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicationStatusResponse {
    pub name: String,
    pub version: String,
    pub status: String,
    #[serde(default, rename = "reviewStatus")]
    pub review_status: Option<String>,
    #[serde(default, rename = "currentLatestVersion")]
    pub current_latest_version: Option<String>,
    /// Why a version that passed its review isn't available yet. A hold
    /// this client can't read is left out rather than failing the poll.
    #[serde(default, deserialize_with = "deserialize_lenient_object")]
    pub hold: Option<PublicationHold>,
    /// Where the Registry's Swift job is with a Swift release it's preparing
    /// or rejected. Other releases have none, and one this client can't read
    /// is left out rather than failing the poll.
    #[serde(default, deserialize_with = "deserialize_lenient_object")]
    pub swift: Option<SwiftReleaseState>,
}

/// Why the Registry holds a version that passed its publication review.
/// Each field this client can't read is left out on its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicationHold {
    #[serde(default, deserialize_with = "deserialize_lenient_string")]
    pub reason: Option<String>,
    /// The hold and what the package's owner can do about it.
    #[serde(default, deserialize_with = "deserialize_lenient_string")]
    pub message: Option<String>,
    /// Only a new version gets past the hold: no check of this one can
    /// clear it.
    #[serde(
        default,
        rename = "final",
        deserialize_with = "deserialize_lenient_bool"
    )]
    pub is_final: bool,
}

/// What the Registry's Swift job has made of a Swift release: one it's
/// still preparing, or one it rejected. `status` and `code` are kept as the
/// Registry sends them, so values this client doesn't know still reach
/// `--json`. One without a string `status` can't be read at all; each other
/// field this client can't read is left out on its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwiftReleaseState {
    /// `pending` while the job prepares the release, `rejected` once it
    /// refused it.
    pub status: String,
    /// Why the job rejected the release, such as `invalid_manifest`.
    #[serde(default, deserialize_with = "deserialize_lenient_string")]
    pub code: Option<String>,
    /// What the job found: for a rejection, possibly Swift compiler output
    /// over several lines.
    #[serde(default, deserialize_with = "deserialize_lenient_string")]
    pub message: Option<String>,
    /// What the publisher can do about a rejection.
    #[serde(default, deserialize_with = "deserialize_lenient_string")]
    pub remedy: Option<String>,
}

impl SwiftReleaseState {
    /// The job refused the release. It was never served, so the Registry
    /// takes a publish of the same version again, which replaces it.
    #[inline]
    pub fn is_rejected(&self) -> bool {
        self.status == "rejected"
    }

    /// The job is still preparing the release, which may yet be published
    /// or rejected.
    #[inline]
    pub fn is_pending(&self) -> bool {
        self.status == "pending"
    }
}

/// A JSON object read as `T`, or nothing for one that can't be. Anything
/// but an object is nothing too: serde would otherwise read a struct from
/// an array by position.
fn deserialize_lenient_object<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(value
        .filter(serde_json::Value::is_object)
        .and_then(|value| serde_json::from_value(value).ok()))
}

fn deserialize_lenient_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(value.and_then(|value| match value {
        serde_json::Value::String(value) => Some(value),
        _ => None,
    }))
}

fn deserialize_lenient_bool<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(value.and_then(|value| value.as_bool()).unwrap_or(false))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WhoamiUsage {
    #[serde(default, rename = "storage_bytes")]
    pub storage_bytes: u64,

    /// The storage the plan's limit counts: on the free plan, all but that
    /// of packages whose sales exempt them. A Registry that predates it
    /// sends none.
    #[serde(default, rename = "counted_storage_bytes")]
    pub counted_storage_bytes: Option<u64>,

    #[serde(default, rename = "private_packages")]
    pub private_packages: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WhoamiLimits {
    #[serde(default, rename = "storageBytes")]
    pub storage_bytes: Option<u64>,

    #[serde(default, rename = "privatePackages")]
    pub private_packages: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WhoamiOrg {
    pub slug: String,

    #[serde(default)]
    pub name: Option<String>,

    #[serde(default)]
    pub role: Option<String>,

    #[serde(default, rename = "require_2fa")]
    pub require_2fa: Option<bool>,
}

/// GET /api/registry/cli/check
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenCheckResponse {
    pub valid: bool,

    #[serde(default)]
    pub scopes: Vec<String>,

    #[serde(default)]
    pub user: Option<String>,

    #[serde(default)]
    pub error: Option<String>,
}

// ─── Intelligence ──────────────────────────────────────────────────

/// GET /api/registry/quality
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QualityResponse {
    pub name: String,

    #[serde(default)]
    pub available: Option<bool>,

    #[serde(default)]
    pub message: Option<String>,

    #[serde(default)]
    pub categories: Option<serde_json::Value>,

    #[serde(default, alias = "publishedAt")]
    pub published_at: Option<String>,

    #[serde(default)]
    pub score: Option<u32>,

    #[serde(default, rename = "maxScore")]
    pub max_score: Option<u32>,

    #[serde(default)]
    pub tier: Option<String>,

    #[serde(default)]
    pub ecosystem: Option<String>,

    /// `complete`; `pending` while a check's evidence is still being
    /// gathered; or `unavailable` when the registry couldn't analyze the
    /// release's archive, which `unavailable_reason` explains. Only a
    /// complete report has a score and category totals. Registries before
    /// the four-bar score send none.
    #[serde(default)]
    pub status: Option<String>,

    #[serde(default, rename = "unavailableReason")]
    pub unavailable_reason: Option<String>,

    #[serde(default, rename = "rulesVersion")]
    pub rules_version: Option<u32>,

    #[serde(default)]
    pub checks: Vec<QualityCheck>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QualityCheck {
    pub id: String,

    #[serde(default)]
    pub category: Option<String>,

    #[serde(default)]
    pub label: Option<String>,

    #[serde(default)]
    pub passed: Option<bool>,

    /// `passed`, `partial`, `failed` or `pending`.
    #[serde(default)]
    pub status: Option<String>,

    #[serde(default)]
    pub points: Option<u32>,

    #[serde(default, rename = "maxPoints", alias = "max_points")]
    pub max_points: Option<u32>,

    #[serde(default)]
    pub detail: Option<String>,
}

/// GET /api/registry/skills
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillsResponse {
    pub name: String,

    #[serde(default)]
    pub version: Option<String>,

    #[serde(default)]
    pub available: Option<bool>,

    #[serde(default, rename = "skillsCount")]
    pub skills_count: Option<u32>,

    #[serde(default, rename = "skillsStatus")]
    pub skills_status: Option<String>,

    #[serde(default)]
    pub skills: Vec<Skill>,

    /// The `skills/<name>/` directories of this version that review
    /// approved, each by the digest of its files. Absent from registries
    /// that don't review skill directories.
    #[serde(default, rename = "skillDirectories")]
    pub skill_directories: Vec<SkillDirectory>,
}

/// A reviewed `skills/<name>/` directory: its name and the
/// `lpm_skill::skill_files_digest` of the files review approved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillDirectory {
    pub name: String,
    pub digest: String,

    /// What review found when it served the directory with a warning, as
    /// [`Skill::warning`] says.
    #[serde(default)]
    pub warning: Option<Vec<SkillReviewIssue>>,
}

/// One risk LPM.dev review found in a skill it served with a warning. The
/// text is the review's, so it is untrusted for display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillReviewIssue {
    pub severity: String,

    #[serde(default)]
    pub category: Option<String>,

    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Skill {
    pub name: String,

    #[serde(default)]
    pub description: Option<String>,

    #[serde(default)]
    pub version: Option<String>,

    #[serde(default)]
    pub globs: Vec<String>,

    #[serde(default)]
    pub content: Option<String>,

    #[serde(default, rename = "rawContent")]
    pub raw_content: Option<String>,

    #[serde(default, rename = "sizeBytes")]
    pub size_bytes: Option<u64>,

    /// `None` when review approved the skill outright; the risks it found
    /// when it served the skill with a warning, which may name none.
    #[serde(default)]
    pub warning: Option<Vec<SkillReviewIssue>>,
}

/// GET /api/registry/api-docs
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiDocsResponse {
    pub name: String,

    #[serde(default)]
    pub version: Option<String>,

    #[serde(default)]
    pub available: Option<bool>,

    #[serde(default, rename = "docsStatus")]
    pub docs_status: Option<String>,

    #[serde(default, rename = "apiDocs")]
    pub api_docs: Option<serde_json::Value>,
}

/// GET /api/registry/llm-context
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmContextResponse {
    pub name: String,

    #[serde(default)]
    pub version: Option<String>,

    #[serde(default)]
    pub available: Option<bool>,

    #[serde(default, rename = "llmContextStatus")]
    pub llm_context_status: Option<String>,

    #[serde(default, rename = "llmContext")]
    pub llm_context: Option<serde_json::Value>,
}

// ─── Revenue ───────────────────────────────────────────────────────

/// GET /api/registry/pool/stats
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolStatsResponse {
    #[serde(default, rename = "billingPeriod")]
    pub billing_period: Option<String>,

    #[serde(
        default,
        rename = "totalWeightedDownloads",
        deserialize_with = "deserialize_pool_weight"
    )]
    pub total_weighted_downloads: Option<serde_json::Number>,

    #[serde(default, rename = "estimatedEarningsCents")]
    pub estimated_earnings_cents: Option<u64>,

    #[serde(default)]
    pub packages: Vec<PoolPackageStat>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolPackageStat {
    pub name: String,

    #[serde(default)]
    pub owner: Option<String>,

    #[serde(default, rename = "packageName")]
    pub package_name: Option<String>,

    #[serde(default, rename = "installCount")]
    pub install_count: Option<u64>,

    #[serde(
        default,
        rename = "weightedDownloads",
        deserialize_with = "deserialize_pool_weight"
    )]
    pub weighted_downloads: Option<serde_json::Number>,

    #[serde(default, rename = "sharePercentage")]
    pub share_percentage: Option<f64>,

    #[serde(default, rename = "estimatedEarningsCents")]
    pub estimated_earnings_cents: Option<u64>,
}

fn deserialize_pool_weight<'de, D>(deserializer: D) -> Result<Option<serde_json::Number>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<serde_json::Number>::deserialize(deserializer)?;
    if value
        .as_ref()
        .and_then(serde_json::Number::as_f64)
        .is_some_and(|value| value < 0.0)
    {
        return Err(serde::de::Error::custom("Pool weight must be non-negative"));
    }
    Ok(value)
}

/// GET /api/registry/marketplace/earnings
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarketplaceEarningsResponse {
    #[serde(default, rename = "totalSales")]
    pub total_sales: Option<u64>,

    #[serde(default, rename = "grossRevenueCents")]
    pub gross_revenue_cents: Option<u64>,

    #[serde(default, rename = "platformFeesCents")]
    pub platform_fees_cents: Option<u64>,

    #[serde(default, rename = "netRevenueCents")]
    pub net_revenue_cents: Option<u64>,
}

/// Parse npm's `bundleDependencies` / `bundledDependencies` value against the
/// package's regular `dependencies` names.
///
/// npm manifests accept:
/// - `["foo", "bar"]` — explicit bundled dependency names (non-string entries
///   in dirty legacy packuments such as `[true]` are ignored)
/// - `true` — bundle every entry in `dependencies` (not `optionalDependencies`
///   or `devDependencies`)
/// - `{"foo": true, ...}` — legacy object form treated as its keys
/// - `false`, `null`, or other unexpected shapes — empty list (never fails the
///   whole packument)
pub fn parse_bundle_dependencies_value<'a>(
    raw: &serde_json::Value,
    dependencies: impl IntoIterator<Item = &'a str>,
) -> Vec<String> {
    match raw {
        serde_json::Value::Bool(true) => {
            let mut names: Vec<String> = dependencies.into_iter().map(str::to_owned).collect();
            names.sort_unstable();
            names.dedup();
            names
        }
        serde_json::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                if let Some(name) = item.as_str() {
                    out.push(name.to_owned());
                }
            }
            out.sort_unstable();
            out.dedup();
            out
        }
        serde_json::Value::Object(map) => {
            let mut names: Vec<String> = map.keys().cloned().collect();
            names.sort_unstable();
            names
        }
        serde_json::Value::Null
        | serde_json::Value::Bool(false)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_) => Vec::new(),
    }
}

fn deserialize_peer_dependencies_meta<'de, D>(
    deserializer: D,
) -> Result<HashMap<String, PeerDependencyMeta>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    let Some(serde_json::Value::Object(entries)) = value else {
        return Ok(HashMap::new());
    };

    let mut out = HashMap::with_capacity(entries.len());
    for (name, value) in entries {
        match value {
            serde_json::Value::Object(mut fields) => {
                let optional = fields
                    .remove("optional")
                    .and_then(|value| value.as_bool())
                    .unwrap_or(false);
                out.insert(name, PeerDependencyMeta { optional });
            }
            serde_json::Value::Bool(_) => {
                out.insert(name, PeerDependencyMeta { optional: false });
            }
            serde_json::Value::Null => {}
            _ => {}
        }
    }

    Ok(out)
}

fn deserialize_engine_constraints<'de, D>(
    deserializer: D,
) -> Result<HashMap<String, String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::{self, IgnoredAny, MapAccess, SeqAccess, Visitor};
    use std::fmt;

    struct EngineConstraintsVisitor;

    impl<'de> Visitor<'de> for EngineConstraintsVisitor {
        type Value = HashMap<String, String>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an engine-to-version-range map or a legacy runtime-name list")
        }

        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(HashMap::new())
        }

        fn visit_bool<E: de::Error>(self, _value: bool) -> Result<Self::Value, E> {
            Ok(HashMap::new())
        }

        fn visit_i64<E: de::Error>(self, _value: i64) -> Result<Self::Value, E> {
            Ok(HashMap::new())
        }

        fn visit_u64<E: de::Error>(self, _value: u64) -> Result<Self::Value, E> {
            Ok(HashMap::new())
        }

        fn visit_f64<E: de::Error>(self, _value: f64) -> Result<Self::Value, E> {
            Ok(HashMap::new())
        }

        fn visit_str<E: de::Error>(self, _value: &str) -> Result<Self::Value, E> {
            Ok(HashMap::new())
        }

        fn visit_string<E: de::Error>(self, _value: String) -> Result<Self::Value, E> {
            Ok(HashMap::new())
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            Ok(HashMap::new())
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut constraints = HashMap::with_capacity(map.size_hint().unwrap_or(0));
            while let Some((name, value)) = map.next_entry::<String, serde_json::Value>()? {
                if let serde_json::Value::String(range) = value {
                    constraints.insert(name, range);
                }
            }
            Ok(constraints)
        }
    }

    deserializer.deserialize_any(EngineConstraintsVisitor)
}

pub(crate) fn deserialize_string_or_string_list<'de, D>(
    deserializer: D,
) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::{self, Visitor};
    use std::fmt;

    struct StringListVisitor;

    impl<'de> Visitor<'de> for StringListVisitor {
        type Value = Vec<String>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a string, a list of strings, or null")
        }

        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }

        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }

        fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
            Ok(vec![value.to_string()])
        }

        fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
            Ok(vec![value])
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: de::SeqAccess<'de>,
        {
            let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0));
            while let Some(value) = seq.next_element::<serde_json::Value>()? {
                if let Some(s) = value.as_str() {
                    out.push(s.to_string());
                }
            }
            Ok(out)
        }
    }

    deserializer.deserialize_any(StringListVisitor)
}

// ─── Minimal metadata views ─────────────────────────────────────────────────

/// Platform fields retained from a version entry in a full npm packument.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, Default)]
pub struct ReleaseTimeVersionMetadata {
    /// Operating-system restrictions declared by the package version.
    #[serde(
        default,
        deserialize_with = "deserialize_string_or_string_list",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub os: Vec<String>,
    /// CPU restrictions declared by the package version.
    #[serde(
        default,
        deserialize_with = "deserialize_string_or_string_list",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub cpu: Vec<String>,
    /// Linux libc restrictions declared by the package version.
    #[serde(
        default,
        deserialize_with = "deserialize_string_or_string_list",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub libc: Vec<String>,
}

impl ReleaseTimeVersionMetadata {
    fn is_empty(&self) -> bool {
        self.os.is_empty() && self.cpu.is_empty() && self.libc.is_empty()
    }
}

fn deserialize_release_time_platform_versions<'de, D>(
    deserializer: D,
) -> Result<Option<HashMap<String, ReleaseTimeVersionMetadata>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::{MapAccess, Visitor};
    use std::fmt;

    struct PlatformVersionsVisitor;

    impl<'de> Visitor<'de> for PlatformVersionsVisitor {
        type Value = HashMap<String, ReleaseTimeVersionMetadata>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("an npm versions map")
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut versions = HashMap::new();
            while let Some((version, metadata)) =
                map.next_entry::<String, ReleaseTimeVersionMetadata>()?
            {
                if !metadata.is_empty() {
                    versions.insert(version, metadata);
                }
            }
            Ok(versions)
        }
    }

    struct OptionalPlatformVersionsVisitor;

    impl<'de> Visitor<'de> for OptionalPlatformVersionsVisitor {
        type Value = Option<HashMap<String, ReleaseTimeVersionMetadata>>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("an npm versions map or null")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(None)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(None)
        }

        fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            deserializer
                .deserialize_map(PlatformVersionsVisitor)
                .map(Some)
        }
    }

    deserializer.deserialize_option(OptionalPlatformVersionsVisitor)
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, Default)]
pub struct ReleaseTimeMetadata {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub time: HashMap<String, String>,
    /// Sparse per-version platform metadata from full npm packuments.
    /// `Some(empty)` records that a full `versions` map was present but
    /// contained no platform restrictions; `None` identifies a time-only
    /// response that cannot prove platform metadata completeness.
    #[serde(
        default,
        deserialize_with = "deserialize_release_time_platform_versions",
        skip_serializing_if = "Option::is_none"
    )]
    pub versions: Option<HashMap<String, ReleaseTimeVersionMetadata>>,
}

impl ReleaseTimeMetadata {
    pub fn matches_package(&self, expected: &str) -> bool {
        self.name.as_deref().is_none_or(|name| name == expected)
    }

    pub(crate) fn from_full_package_metadata(metadata: PackageMetadata) -> Self {
        let versions = metadata
            .versions
            .into_iter()
            .filter_map(|(version, metadata)| {
                let platform = ReleaseTimeVersionMetadata {
                    os: metadata.os,
                    cpu: metadata.cpu,
                    libc: metadata.libc,
                };
                (!platform.is_empty()).then_some((version, platform))
            })
            .collect();
        Self {
            name: Some(metadata.name),
            time: metadata.time,
            versions: Some(versions),
        }
    }
}

/// Package metadata deserialized from the registry cache using only the fields
/// required for install-time blocked-set capture: `time` (for `published_at`)
/// and `versions[v]._behavioralTags` (for the static tier fingerprint).
///
/// Using this instead of [`PackageMetadata`] on cache hits eliminates ~90% of
/// the rmp_serde string allocations that arise from deserializing all version
/// fields (deps, devDeps, readme, etc.) for packages that are already cached.
#[derive(serde::Deserialize, Default)]
pub struct BlockedSetPackageMeta {
    #[serde(default)]
    pub time: HashMap<String, String>,
    #[serde(default)]
    pub versions: HashMap<String, BlockedSetVersionMeta>,
}

/// Per-version artifact identity and behavioral tags for blocked-set review.
/// Other version metadata is skipped during deserialization.
#[derive(Clone, serde::Serialize, serde::Deserialize, Default)]
pub struct BlockedSetVersionMeta {
    #[serde(default)]
    pub dist: Option<BlockedSetDist>,
    #[serde(default, rename = "_behavioralTags")]
    pub behavioral_tags: Option<BehavioralTags>,
}

/// Distribution identity retained by the lightweight blocked-set metadata reader.
#[derive(Clone, serde::Serialize, serde::Deserialize, Default)]
pub struct BlockedSetDist {
    #[serde(default)]
    pub integrity: Option<String>,
    #[serde(default)]
    pub shasum: Option<String>,
}

impl BlockedSetDist {
    pub fn integrity_or_shasum(&self) -> Option<std::borrow::Cow<'_, str>> {
        self.integrity
            .as_deref()
            .map(std::borrow::Cow::Borrowed)
            .or_else(|| {
                self.shasum
                    .as_deref()
                    .and_then(shasum_to_sha1_sri)
                    .map(std::borrow::Cow::Owned)
            })
    }
}

impl From<DistInfo> for BlockedSetDist {
    fn from(dist: DistInfo) -> Self {
        Self {
            integrity: dist.integrity,
            shasum: dist.shasum,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_rejected_swift_job_state_is_a_rejection() {
        let state = |status: &str| SwiftReleaseState {
            status: status.into(),
            code: None,
            message: None,
            remedy: None,
        };

        assert!(state("rejected").is_rejected());
        assert!(!state("pending").is_rejected());
        assert!(!state("Rejected").is_rejected());
        assert!(!state("a_future_status").is_rejected());
    }

    #[test]
    fn only_a_pending_swift_job_state_is_still_preparing() {
        let state = |status: &str| SwiftReleaseState {
            status: status.into(),
            code: None,
            message: None,
            remedy: None,
        };

        assert!(state("pending").is_pending());
        assert!(!state("rejected").is_pending());
        assert!(!state("a_future_status").is_pending());
    }

    #[test]
    fn behavioral_tags_read_custom_license_and_default_it_when_absent() {
        let custom: BehavioralTags =
            serde_json::from_str(r#"{"customLicense":true,"network":true}"#).unwrap();
        assert!(custom.custom_license);
        assert!(!custom.no_license);
        assert_eq!(custom.active_tag_names(), ["customLicense", "network"]);

        let older: BehavioralTags = serde_json::from_str(r#"{"noLicense":true}"#).unwrap();
        assert!(!older.custom_license);
        assert_eq!(older.active_tag_names(), ["noLicense"]);
    }

    #[test]
    fn version_metadata_reads_test_only_tags_and_keeps_them_through_the_cache() {
        let metadata: VersionMetadata = serde_json::from_str(
            r#"{"name":"kit","version":"1.0.0","_behavioralTags":{"childProcess":true},"_testOnlyTags":["childProcess"]}"#,
        )
        .unwrap();
        assert_eq!(
            metadata.test_only_tags.as_deref(),
            Some(["childProcess".to_string()].as_slice())
        );
        let cached: VersionMetadata =
            rmp_serde::from_slice(&rmp_serde::to_vec_named(&metadata).unwrap()).unwrap();
        assert_eq!(cached.test_only_tags, metadata.test_only_tags);

        let older: VersionMetadata =
            serde_json::from_str(r#"{"name":"kit","version":"1.0.0"}"#).unwrap();
        assert_eq!(older.test_only_tags, None);
    }

    #[test]
    fn a_dangerous_tag_found_only_in_tests_is_not_a_security_issue() {
        let tests_only: VersionMetadata = serde_json::from_str(
            r#"{"name":"kit","version":"1.0.0","_behavioralTags":{"childProcess":true,"network":true},"_testOnlyTags":["childProcess"]}"#,
        )
        .unwrap();
        assert!(tests_only.tag_is_tests_only("childProcess"));
        assert!(!tests_only.tag_is_tests_only("network"));
        assert!(!tests_only.has_security_issues());

        let ran: VersionMetadata = serde_json::from_str(
            r#"{"name":"kit","version":"1.0.0","_behavioralTags":{"childProcess":true}}"#,
        )
        .unwrap();
        assert!(ran.has_security_issues());
    }

    #[test]
    fn a_registry_advisory_from_older_metadata_is_ignored() {
        let cached: VersionMetadata = serde_json::from_str(
            r#"{"name":"kit","version":"1.0.0","_vulnerabilities":[{"id":"GHSA-old","severity":"critical"}]}"#,
        )
        .unwrap();

        assert!(!cached.has_security_issues());
        assert!(
            !serde_json::to_string(&cached)
                .unwrap()
                .contains("_vulnerabilities")
        );
    }

    #[test]
    fn absent_ecosystem_metadata_uses_only_two_pointers_per_version() {
        let metadata = VersionMetadata::default();
        assert_eq!(
            std::mem::size_of_val(&metadata.swift_meta) + std::mem::size_of_val(&metadata.npm_user),
            2 * std::mem::size_of::<usize>(),
            "absent metadata must not embed large payloads in every historical version; version size: {}",
            std::mem::size_of::<VersionMetadata>()
        );
    }

    #[test]
    fn ecosystem_and_publisher_metadata_roundtrip_through_json_and_named_messagepack() {
        let input = serde_json::json!({
            "name": "mixed-metadata",
            "version": "1.0.0",
            "_swiftMeta": {
                "products": [{"name": "Kit", "type": "library", "targets": ["Core"]}],
                "platforms": [{"platformName": "macos", "version": "13.0"}],
                "requiredCapabilities": ["network"],
                "manifestSet": {
                    "schemaVersion": 1,
                    "manifests": [{"filename": "Package.swift", "toolsVersion": "5.9"}]
                }
            },
            "_npmUser": {"trustedPublisher": {"id": "publisher"}, "approver": true}
        });
        let metadata: VersionMetadata = serde_json::from_value(input.clone()).unwrap();
        let encoded = rmp_serde::to_vec_named(&metadata).unwrap();
        let restored: VersionMetadata = rmp_serde::from_slice(&encoded).unwrap();
        let output = serde_json::to_value(&restored).unwrap();

        assert_eq!(output["_npmUser"], input["_npmUser"]);
        assert_eq!(
            output["_swiftMeta"]["products"],
            input["_swiftMeta"]["products"]
        );
        assert_eq!(
            output["_swiftMeta"]["platforms"],
            input["_swiftMeta"]["platforms"]
        );
        assert_eq!(
            output["_swiftMeta"]["requiredCapabilities"],
            input["_swiftMeta"]["requiredCapabilities"]
        );
        let swift = restored.swift_meta.as_ref().unwrap();
        assert_eq!(
            swift.manifest_set.as_ref().unwrap().manifests[0].tools_version,
            "5.9"
        );
        let publisher = restored.npm_user.as_ref().unwrap();
        assert!(publisher.has_trusted_publisher());
        assert!(publisher.has_approver());
        assert_eq!(restored.swift_library_product().unwrap().name, "Kit");
    }

    #[test]
    fn blocked_set_projection_preserves_distribution_identity_in_json_and_cache() {
        for dist in [
            serde_json::json!({"integrity":"sha512-artifact"}),
            serde_json::json!({"shasum":"0123456789abcdef0123456789abcdef01234567"}),
        ] {
            let source = serde_json::json!({"name":"addon","time":{"1.0.0":"2020-01-01T00:00:00Z"},"versions":{"1.0.0":{"name":"addon","version":"1.0.0","dist":dist}}});
            let full: PackageMetadata = serde_json::from_value(source.clone()).unwrap();
            let cached = rmp_serde::to_vec_named(&full).unwrap();
            let json: BlockedSetPackageMeta = serde_json::from_value(source).unwrap();
            let cache: BlockedSetPackageMeta = rmp_serde::from_slice(&cached).unwrap();
            let expected = full.versions["1.0.0"]
                .dist
                .clone()
                .unwrap()
                .take_integrity_or_shasum()
                .unwrap();
            for projected in [json, cache] {
                assert_eq!(
                    projected.versions["1.0.0"]
                        .dist
                        .as_ref()
                        .unwrap()
                        .integrity_or_shasum()
                        .as_deref(),
                    Some(expected.as_str())
                );
            }
        }
    }

    #[test]
    fn version_metadata_reads_deprecation_without_adding_absent_null_fields() {
        let deprecated: VersionMetadata = serde_json::from_value(serde_json::json!({
            "name": "legacy",
            "version": "1.0.0",
            "deprecated": "use replacement"
        }))
        .unwrap();
        assert_eq!(
            deprecated
                .deprecated
                .as_ref()
                .and_then(|value| value.as_str()),
            Some("use replacement")
        );

        let current = VersionMetadata {
            name: "current".to_string(),
            version: "2.0.0".to_string(),
            ..Default::default()
        };
        let serialized = serde_json::to_value(current).unwrap();
        assert!(serialized.get("deprecated").is_none());
    }

    #[test]
    fn swift_library_product_skips_non_importable_and_non_library_products() {
        let metadata: VersionMetadata = serde_json::from_value(serde_json::json!({
            "name": "swift-package",
            "version": "1.0.0",
            "_swiftMeta": {
                "products": [
                    {"name": "Tool", "type": "executable", "targets": ["Tool"]},
                    {"name": "EmptyLibrary", "type": "library", "targets": []},
                    {"name": "ConsumerKit", "type": {"library": ["automatic"]}, "targets": ["ConsumerCore"]}
                ]
            }
        }))
        .unwrap();

        let product = metadata
            .swift_library_product()
            .expect("an importable library product must be selected");
        assert_eq!(product.name, "ConsumerKit");
        assert_eq!(product.targets, ["ConsumerCore"]);
    }

    #[test]
    fn swift_library_product_rejects_missing_or_empty_library_metadata() {
        let metadata: VersionMetadata = serde_json::from_value(serde_json::json!({
            "name": "swift-package",
            "version": "1.0.0",
            "_swiftMeta": {
                "products": [
                    {"name": "Untyped", "targets": ["Untyped"]},
                    {"name": "EmptyLibrary", "type": "library", "targets": []}
                ]
            }
        }))
        .unwrap();

        assert!(metadata.swift_library_product().is_none());
    }

    // ── DistInfo round-trip with + without provenance fields ──────

    /// Legacy `DistInfo` response shape (registries that don't publish
    /// provenance, incl. LPM today) must round-trip unchanged when the
    /// new `signatures` / `attestations` fields are absent — both on
    /// deserialization (via `serde(default)`) and on re-serialization
    /// (via `skip_serializing_if = "Option::is_none"`).
    #[test]
    fn dist_info_legacy_shape_roundtrips_without_provenance_fields() {
        let legacy = r#"{
            "tarball": "https://example.com/pkg-1.0.0.tgz",
            "integrity": "sha512-abc",
            "shasum": "deadbeef"
        }"#;
        let parsed: DistInfo = serde_json::from_str(legacy).unwrap();
        assert_eq!(
            parsed.tarball.as_deref(),
            Some("https://example.com/pkg-1.0.0.tgz")
        );
        assert_eq!(parsed.integrity.as_deref(), Some("sha512-abc"));
        assert_eq!(parsed.shasum.as_deref(), Some("deadbeef"));
        assert!(parsed.unpacked_size.is_none());
        assert!(parsed.signatures.is_none());
        assert!(parsed.attestations.is_none());

        // Re-serialize and assert the new fields do NOT leak in as
        // `null` keys — the wire is cleaner without them.
        let reserialized = serde_json::to_string(&parsed).unwrap();
        assert!(
            !reserialized.contains("signatures"),
            "legacy DistInfo must not emit a `signatures` key when None; got {reserialized}"
        );
        assert!(
            !reserialized.contains("attestations"),
            "legacy DistInfo must not emit an `attestations` key when None; got {reserialized}"
        );
        assert!(!reserialized.contains("unpackedSize"));
    }

    #[test]
    fn dist_info_accepts_only_positive_integer_unpacked_sizes() {
        let parsed: DistInfo = serde_json::from_value(serde_json::json!({
            "unpackedSize": 184_624_992_u64
        }))
        .unwrap();
        assert_eq!(
            parsed.unpacked_size.map(std::num::NonZeroU64::get),
            Some(184_624_992)
        );

        for invalid in [
            serde_json::Value::Null,
            serde_json::json!(0),
            serde_json::json!(-1),
            serde_json::json!(1.5),
            serde_json::json!("184624992"),
        ] {
            let parsed: DistInfo = serde_json::from_value(serde_json::json!({
                "unpackedSize": invalid
            }))
            .unwrap();
            assert!(parsed.unpacked_size.is_none());
        }
    }

    #[test]
    fn version_integrity_uses_sha1_sri_from_dist_shasum_when_integrity_missing() {
        let meta = VersionMetadata {
            name: "legacy".to_string(),
            version: "1.0.0".to_string(),
            dist: Some(DistInfo {
                tarball: Some("https://example.com/legacy-1.0.0.tgz".to_string()),
                integrity: None,
                shasum: Some("da39a3ee5e6b4b0d3255bfef95601890afd80709".to_string()),
                unpacked_size: None,
                signatures: None,
                attestations: None,
            }),
            ..VersionMetadata::default()
        };

        assert_eq!(
            meta.integrity_or_shasum().as_deref(),
            Some("sha1-2jmj7l5rSw0yVb/vlWAYkK/YBwk=")
        );
    }

    #[test]
    fn package_metadata_accepts_single_string_platform_fields_from_npm_packument() {
        let json = r#"{
            "name": "@utoo/utoo-darwin-x64",
            "dist-tags": {
                "latest": "1.0.32"
            },
            "versions": {
                "1.0.32": {
                    "name": "@utoo/utoo-darwin-x64",
                    "version": "1.0.32",
                    "os": "darwin",
                    "cpu": "x64",
                    "libc": null,
                    "dist": {
                        "tarball": "https://registry.npmjs.org/@utoo/utoo-darwin-x64/-/utoo-darwin-x64-1.0.32.tgz",
                        "integrity": "sha512-3+sAQb+kpqsjLiRFS8dpQYjc8yvqjh0AcQ1qmog5l2/INIEE0FF0p+g0crqeEBmUNQ+rmg8j2reu9/h1uOdrjA=="
                    }
                }
            }
        }"#;

        let metadata: PackageMetadata =
            serde_json::from_str(json).expect("real npm packument shape should parse");
        let version = metadata
            .version("1.0.32")
            .expect("metadata should include the requested version");

        assert_eq!(
            version.os.iter().map(String::as_str).collect::<Vec<_>>(),
            ["darwin"]
        );
        assert_eq!(
            version.cpu.iter().map(String::as_str).collect::<Vec<_>>(),
            ["x64"]
        );
        assert!(version.libc.is_empty());
    }

    #[test]
    fn package_metadata_accepts_single_string_libc_field_from_npm_packument() {
        let json = r#"{
            "name": "native-linux",
            "dist-tags": {
                "latest": "1.0.0"
            },
            "versions": {
                "1.0.0": {
                    "name": "native-linux",
                    "version": "1.0.0",
                    "os": ["linux"],
                    "cpu": ["x64"],
                    "libc": "glibc"
                }
            }
        }"#;

        let metadata: PackageMetadata =
            serde_json::from_str(json).expect("single-string libc should parse");
        let version = metadata
            .version("1.0.0")
            .expect("metadata should include the requested version");

        assert_eq!(
            version.libc.iter().map(String::as_str).collect::<Vec<_>>(),
            ["glibc"]
        );
    }

    #[test]
    fn release_time_metadata_preserves_platform_fields_from_full_packument() {
        let metadata: ReleaseTimeMetadata = serde_json::from_value(serde_json::json!({
            "name": "native-linux",
            "time": { "1.0.0": "2025-01-01T00:00:00.000Z" },
            "versions": {
                "1.0.0": {
                    "os": "linux",
                    "cpu": ["arm64"],
                    "libc": "glibc",
                    "dependencies": { "ignored": "1.0.0" }
                },
                "2.0.0": {
                    "dependencies": { "ignored": "2.0.0" }
                }
            }
        }))
        .expect("full npm metadata should parse through the compact release-time view");

        let projected = serde_json::to_value(metadata).expect("serialize compact metadata");
        assert_eq!(
            projected["versions"],
            serde_json::json!({
                "1.0.0": {
                    "os": ["linux"],
                    "cpu": ["arm64"],
                    "libc": ["glibc"]
                }
            }),
            "the compact release-time representation should retain only platform-bearing versions"
        );
    }

    #[test]
    fn release_time_metadata_distinguishes_time_only_from_full_empty_versions() {
        let time_only: ReleaseTimeMetadata = serde_json::from_value(serde_json::json!({
            "name": "portable-package",
            "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
        }))
        .expect("time-only metadata should parse");
        let full: ReleaseTimeMetadata = serde_json::from_value(serde_json::json!({
            "name": "portable-package",
            "time": { "1.0.0": "2025-01-01T00:00:00.000Z" },
            "versions": { "1.0.0": { "dependencies": { "ignored": "1.0.0" } } }
        }))
        .expect("full metadata should parse");

        assert!(time_only.versions.is_none());
        assert_eq!(full.versions.as_ref().map(HashMap::len), Some(0));
    }

    #[test]
    fn package_metadata_ignores_legacy_engine_name_arrays_and_preserves_node_ranges() {
        let json = r#"{
            "name": "lodash",
            "dist-tags": {
                "latest": "4.17.21"
            },
            "versions": {
                "0.1.0": {
                    "name": "lodash",
                    "version": "0.1.0",
                    "engines": ["node", "rhino"]
                },
                "4.17.21": {
                    "name": "lodash",
                    "version": "4.17.21",
                    "engines": {
                        "node": ">=0.10.0"
                    }
                }
            }
        }"#;

        let metadata: PackageMetadata =
            serde_json::from_str(json).expect("historical npm engines arrays should parse");
        let legacy = metadata
            .version("0.1.0")
            .expect("metadata should include the historical version");
        let current = metadata
            .version("4.17.21")
            .expect("metadata should include the current version");

        assert!(legacy.engines.is_empty());
        assert_eq!(
            current.engines.get("node").map(String::as_str),
            Some(">=0.10.0")
        );
    }

    #[test]
    fn package_metadata_ignores_null_platform_entries_from_historical_npm_packument() {
        let json = r#"{
            "name": "@todoctor/win32-x64",
            "dist-tags": {
                "latest": "1.4.2"
            },
            "versions": {
                "1.3.2": {
                    "name": "@todoctor/win32-x64",
                    "version": "1.3.2",
                    "os": [null],
                    "cpu": ["x64"]
                },
                "1.4.2": {
                    "name": "@todoctor/win32-x64",
                    "version": "1.4.2",
                    "os": ["win32"],
                    "cpu": ["x64"]
                }
            }
        }"#;

        let metadata: PackageMetadata =
            serde_json::from_str(json).expect("historical null platform entries should parse");
        let dirty = metadata
            .version("1.3.2")
            .expect("metadata should include dirty historical version");
        let current = metadata
            .version("1.4.2")
            .expect("metadata should include current version");

        assert!(dirty.os.is_empty());
        assert_eq!(
            current.os.iter().map(String::as_str).collect::<Vec<_>>(),
            ["win32"]
        );
    }

    #[test]
    fn package_metadata_accepts_boolean_peer_dependencies_meta_entries_from_npm_packument() {
        let json = r#"{
            "name": "errorreporter",
            "dist-tags": {
                "latest": "1.0.347"
            },
            "versions": {
                "1.0.234": {
                    "name": "errorreporter",
                    "version": "1.0.234",
                    "peerDependencies": {
                        "ua-parser-js": "^1.0.2"
                    },
                    "peerDependenciesMeta": {
                        "ua-parser-js": true,
                        "ignored-null": null,
                        "ignored-string": "yes"
                    }
                },
                "1.0.347": {
                    "name": "errorreporter",
                    "version": "1.0.347",
                    "peerDependencies": {
                        "@babel/runtime": "^7.12.5",
                        "ua-parser-js": "^1.0.2"
                    },
                    "peerDependenciesMeta": {
                        "@babel/runtime": {
                            "optional": true
                        },
                        "ua-parser-js": {
                            "optional": true
                        }
                    }
                }
            }
        }"#;

        let metadata: PackageMetadata =
            serde_json::from_str(json).expect("dirty npm packument should parse");
        let dirty = metadata
            .version("1.0.234")
            .expect("metadata should include dirty historical version");
        assert_eq!(
            dirty
                .peer_dependencies_meta
                .get("ua-parser-js")
                .map(|meta| meta.optional),
            Some(false)
        );
        assert!(!dirty.peer_dependencies_meta.contains_key("ignored-null"));
        assert!(!dirty.peer_dependencies_meta.contains_key("ignored-string"));

        let requested = metadata
            .version("1.0.347")
            .expect("metadata should include requested version");
        assert_eq!(
            requested
                .peer_dependencies_meta
                .get("@babel/runtime")
                .map(|meta| meta.optional),
            Some(true)
        );
        assert_eq!(
            requested
                .peer_dependencies_meta
                .get("ua-parser-js")
                .map(|meta| meta.optional),
            Some(true)
        );
    }

    #[test]
    fn a_version_the_registry_only_flags_as_scripted_has_an_install_script() {
        let flagged = VersionMetadata {
            has_install_script: Some(true),
            ..Default::default()
        };
        assert!(flagged.has_security_issues());
        assert_eq!(flagged.install_script_phases(), ["install"]);

        let named = VersionMetadata {
            has_install_script: Some(true),
            scripts: Some(HashMap::from([
                ("postinstall".into(), "node setup.js".into()),
                ("test".into(), "node test.js".into()),
            ])),
            ..Default::default()
        };
        assert_eq!(named.install_script_phases(), ["postinstall"]);

        let listed = VersionMetadata {
            lifecycle_scripts: Some(HashMap::from([
                ("preinstall".into(), "node a.js".into()),
                ("install".into(), "node b.js".into()),
            ])),
            ..Default::default()
        };
        assert_eq!(listed.install_script_phases(), ["install", "preinstall"]);
        assert!(
            VersionMetadata::default()
                .install_script_phases()
                .is_empty()
        );
    }

    #[test]
    fn bundle_alias_and_existing_positional_messagepack_remain_readable() {
        let alias: VersionMetadata = serde_json::from_str(
            r#"{"name":"pkg","version":"1.0.0","bundledDependencies":["vendored"]}"#,
        )
        .unwrap();
        assert_eq!(alias.bundle_dependencies, vec!["vendored"]);
        let original = VersionMetadata {
            publication_status: Some("published".into()),
            deprecated: Some(serde_json::json!("old")),
            scripts: Some(HashMap::from([("install".into(), "node build.js".into())])),
            has_install_script: Some(true),
            test_only_tags: Some(vec!["childProcess".into()]),
            optional_dependencies: HashMap::from([("native".into(), "^1".into())]),
            os: vec!["darwin".into()],
            ..alias
        };
        let decoded: VersionMetadata =
            rmp_serde::from_slice(&rmp_serde::to_vec(&original).unwrap()).unwrap();
        assert_eq!(
            serde_json::to_value(decoded).unwrap(),
            serde_json::to_value(original).unwrap()
        );
    }

    #[test]
    fn bundle_dependencies_boolean_true_expands_regular_dependencies_only() {
        for field in ["bundleDependencies", "bundledDependencies"] {
            let document = format!(
                r#"{{
                    "name": "pkg",
                    "version": "1.0.0",
                    "dependencies": {{"b": "^1.0.0", "a": "^2.0.0"}},
                    "optionalDependencies": {{"opt": "^1.0.0"}},
                    "devDependencies": {{"dev": "^1.0.0"}},
                    "peerDependencies": {{"peer": "^1.0.0"}},
                    "{field}": true
                }}"#
            );
            let version: VersionMetadata = serde_json::from_str(&document).unwrap();
            assert_eq!(version.bundle_dependencies, vec!["a", "b"], "{document}");
            let packument = format!(r#"{{"name":"pkg","versions":{{"1.0.0":{document}}}}}"#);
            let full: PackageMetadata = serde_json::from_str(&packument).unwrap();
            assert_eq!(full.versions["1.0.0"].bundle_dependencies, vec!["a", "b"]);
            let cache: VersionMetadata =
                rmp_serde::from_slice(&rmp_serde::to_vec_named(&version).unwrap()).unwrap();
            assert_eq!(cache.bundle_dependencies, vec!["a", "b"]);
        }

        let canonical_false: VersionMetadata = serde_json::from_str(
            r#"{
                "name": "pkg",
                "version": "1.0.0",
                "dependencies": {"a": "^1.0.0"},
                "bundleDependencies": false,
                "bundledDependencies": true
            }"#,
        )
        .unwrap();
        assert!(canonical_false.bundle_dependencies.is_empty());
    }

    #[test]
    fn bundle_dependencies_object_and_unexpected_shapes_do_not_fail_packument() {
        let object_form: VersionMetadata = serde_json::from_str(
            r#"{
                "name": "pkg",
                "version": "1.0.0",
                "bundleDependencies": {"z-pkg": true, "a-pkg": "^1.0.0"}
            }"#,
        )
        .unwrap();
        assert_eq!(object_form.bundle_dependencies, vec!["a-pkg", "z-pkg"]);

        for raw in [r#""not-an-array""#, "42", "false", "null"] {
            let document =
                format!(r#"{{"name":"pkg","version":"1.0.0","bundleDependencies":{raw}}}"#);
            let version: VersionMetadata = serde_json::from_str(&document).unwrap();
            assert!(version.bundle_dependencies.is_empty(), "{document}");
        }
    }

    #[test]
    fn canonical_bundle_dependencies_take_precedence_over_alias_in_both_orders() {
        for (canonical, alias, expected) in [
            (r#"["primary"]"#, r#"["alias"]"#, vec!["primary"]),
            ("[]", r#"["alias"]"#, vec![]),
            ("null", r#"["alias"]"#, vec![]),
            ("false", r#"["alias"]"#, vec![]),
            (r#"["primary"]"#, r#"{"malformed":true}"#, vec!["primary"]),
        ] {
            for fields in [
                format!(r#""bundleDependencies":{canonical},"bundledDependencies":{alias}"#),
                format!(r#""bundledDependencies":{alias},"bundleDependencies":{canonical}"#),
            ] {
                let document = format!(r#"{{"name":"pkg","version":"1.0.0",{fields}}}"#);
                let version: VersionMetadata = serde_json::from_str(&document).unwrap();
                assert_eq!(version.bundle_dependencies, expected, "{document}");
                let packument = format!(r#"{{"name":"pkg","versions":{{"1.0.0":{document}}}}}"#);
                let full: PackageMetadata = serde_json::from_str(&packument).unwrap();
                assert_eq!(full.versions["1.0.0"].bundle_dependencies, expected);
                let cache: VersionMetadata =
                    rmp_serde::from_slice(&rmp_serde::to_vec_named(&version).unwrap()).unwrap();
                assert_eq!(cache.bundle_dependencies, expected);
            }
        }
    }

    #[test]
    fn package_metadata_ignores_legacy_boolean_bundle_dependency_entries() {
        let json = r#"{
            "name": "@lightdash/cli",
            "dist-tags": {
                "latest": "0.3168.0"
            },
            "versions": {
                "0.103.0-alpha.9": {
                    "name": "@lightdash/cli",
                    "version": "0.103.0-alpha.9",
                    "bundleDependencies": [true]
                },
                "0.273.0-rc1": {
                    "name": "@lightdash/cli",
                    "version": "0.273.0-rc1",
                    "config": {
                        "unsafe-perm": true
                    }
                },
                "0.3168.0": {
                    "name": "@lightdash/cli",
                    "version": "0.3168.0",
                    "bundleDependencies": ["@lightdash/common"],
                    "dist": {
                        "tarball": "https://registry.npmjs.org/@lightdash/cli/-/cli-0.3168.0.tgz",
                        "integrity": "sha512-example"
                    }
                }
            }
        }"#;

        let metadata: PackageMetadata =
            serde_json::from_str(json).expect("@lightdash/cli packument shape should parse");

        let legacy = metadata
            .version("0.103.0-alpha.9")
            .expect("metadata should include legacy version");
        assert!(legacy.bundle_dependencies.is_empty());
        let requested = metadata
            .version("0.3168.0")
            .expect("metadata should include requested version");
        assert_eq!(
            requested
                .bundle_dependencies
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["@lightdash/common"]
        );
    }

    /// npm wire shape: `dist.signatures` is an array of
    /// `{keyid, sig}` pairs; `dist.attestations` is an object with
    /// `url` and an inline `provenance` summary. Parse both fields
    /// round-trip through serde without type surgery.
    #[test]
    fn dist_info_npm_shape_roundtrips_with_provenance_fields() {
        let npm_wire = r#"{
            "tarball": "https://registry.npmjs.org/axios/-/axios-1.14.0.tgz",
            "integrity": "sha512-xxx",
            "shasum": "cafef00d",
            "signatures": [
                {"keyid": "SHA256:jl3bwswu80PjjokCgh0o2w5c2U4LhQAE57gj9cz1kzA", "sig": "MEUCIAbc..."}
            ],
            "attestations": {
                "url": "https://registry.npmjs.org/-/npm/v1/attestations/axios@1.14.0",
                "provenance": { "predicateType": "https://slsa.dev/provenance/v1" }
            }
        }"#;
        let parsed: DistInfo = serde_json::from_str(npm_wire).unwrap();

        let sigs = parsed.signatures.as_ref().expect("signatures parsed");
        assert_eq!(sigs.len(), 1);
        assert!(sigs[0].keyid.as_deref().unwrap().starts_with("SHA256:"));
        assert!(sigs[0].sig.as_deref().unwrap().starts_with("MEUCIAbc"));

        let att = parsed.attestations.as_ref().expect("attestations parsed");
        assert!(
            att.url
                .as_deref()
                .unwrap()
                .contains("/attestations/axios@1.14.0")
        );
        let provenance = att.provenance.as_ref().expect("provenance parsed");
        assert_eq!(
            provenance.get("predicateType").and_then(|v| v.as_str()),
            Some("https://slsa.dev/provenance/v1"),
            "inline provenance summary preserved as untyped JSON for the attestation fetcher to type-parse on demand",
        );

        // Full round-trip through serde.
        let reserialized = serde_json::to_string(&parsed).unwrap();
        let reparsed: DistInfo = serde_json::from_str(&reserialized).unwrap();
        assert_eq!(reparsed.signatures.as_ref().unwrap().len(), 1);
        assert!(reparsed.attestations.is_some());
    }

    /// A registry that ships an empty signatures array (between
    /// publishing a package and uploading its signature) must still
    /// round-trip — `Some(vec![])` is a distinct signal from `None`.
    #[test]
    fn dist_info_empty_signatures_array_preserves_distinction_from_absent() {
        let json = r#"{
            "tarball": "https://example.com/pkg-1.0.0.tgz",
            "signatures": []
        }"#;
        let parsed: DistInfo = serde_json::from_str(json).unwrap();
        assert_eq!(
            parsed.signatures.as_ref().map(|s| s.len()),
            Some(0),
            "empty array must deserialize as Some(vec![]), distinct from missing key"
        );
    }

    /// Partial signature payload — keyid without sig, or vice versa —
    /// must not fail deserialization. A registry could emit a stub
    /// during a rollout; consumers check both fields are `Some` before
    /// trusting an entry.
    #[test]
    fn registry_signature_tolerates_partial_payload() {
        let keyid_only = r#"{"keyid": "SHA256:abc"}"#;
        let parsed: RegistrySignature = serde_json::from_str(keyid_only).unwrap();
        assert_eq!(parsed.keyid.as_deref(), Some("SHA256:abc"));
        assert!(parsed.sig.is_none());

        let sig_only = r#"{"sig": "MEUCIAbc"}"#;
        let parsed: RegistrySignature = serde_json::from_str(sig_only).unwrap();
        assert!(parsed.keyid.is_none());
        assert_eq!(parsed.sig.as_deref(), Some("MEUCIAbc"));
    }

    #[test]
    fn registry_signature_verifier_accepts_valid_npm_ecdsa_signature() {
        use base64::Engine;
        use p256::ecdsa::signature::Signer;
        use p256::ecdsa::{Signature, SigningKey};
        use p256::pkcs8::{EncodePublicKey, LineEnding};

        let signing_key = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let verifying_key = signing_key.verifying_key();
        let pem = verifying_key.to_public_key_pem(LineEnding::LF).unwrap();
        let public_key_body = pem
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect::<String>();
        let message = "signed-pkg@1.0.0:sha512-test";
        let sig: Signature = signing_key.sign(message.as_bytes());
        let sig = base64::engine::general_purpose::STANDARD.encode(sig.to_der().as_bytes());

        let result = verify_registry_signatures(
            "signed-pkg",
            "1.0.0",
            "sha512-test",
            &[RegistrySignature {
                keyid: Some("SHA256:test".to_string()),
                sig: Some(sig),
            }],
            &[RegistrySigningKey {
                expires: None,
                keyid: "SHA256:test".to_string(),
                keytype: "ecdsa-sha2-nistp256".to_string(),
                scheme: "ecdsa-sha2-nistp256".to_string(),
                key: public_key_body,
            }],
            Some("2026-05-29T00:00:00.000Z"),
        )
        .unwrap();

        assert_eq!(result, RegistrySignatureVerification::Verified { count: 1 });
    }

    #[test]
    fn registry_signature_verifier_rejects_tampered_message() {
        use base64::Engine;
        use p256::ecdsa::signature::Signer;
        use p256::ecdsa::{Signature, SigningKey};
        use p256::pkcs8::{EncodePublicKey, LineEnding};

        let signing_key = SigningKey::from_slice(&[9u8; 32]).unwrap();
        let verifying_key = signing_key.verifying_key();
        let pem = verifying_key.to_public_key_pem(LineEnding::LF).unwrap();
        let public_key_body = pem
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect::<String>();
        let sig: Signature = signing_key.sign(b"signed-pkg@1.0.0:sha512-good");
        let sig = base64::engine::general_purpose::STANDARD.encode(sig.to_der().as_bytes());

        let err = verify_registry_signatures(
            "signed-pkg",
            "1.0.0",
            "sha512-tampered",
            &[RegistrySignature {
                keyid: Some("SHA256:test".to_string()),
                sig: Some(sig),
            }],
            &[RegistrySigningKey {
                expires: None,
                keyid: "SHA256:test".to_string(),
                keytype: "ecdsa-sha2-nistp256".to_string(),
                scheme: "ecdsa-sha2-nistp256".to_string(),
                key: public_key_body,
            }],
            Some("2026-05-29T00:00:00.000Z"),
        )
        .unwrap_err();

        assert!(err.to_string().contains("invalid registry signature"));
    }

    #[test]
    fn registry_signature_expiry_rejects_missing_publish_time() {
        let key = RegistrySigningKey {
            expires: Some("2025-01-29T00:00:00.000Z".to_string()),
            keyid: "SHA256:test".to_string(),
            keytype: "ecdsa-sha2-nistp256".to_string(),
            scheme: "ecdsa-sha2-nistp256".to_string(),
            key: String::new(),
        };

        let error = verify_registry_signature_key_not_expired("signed-pkg", "1.0.0", &key, None)
            .unwrap_err();

        assert!(error.to_string().contains("missing publish timestamp"));
    }

    /// `AttestationRef.provenance` is kept untyped so an unexpected
    /// schema extension (a new npm field, a custom predicate type)
    /// doesn't trip deserialization. The attestation fetcher
    /// type-parses the subset it actually consumes.
    #[test]
    fn attestation_ref_provenance_accepts_unknown_fields() {
        let json = r#"{
            "url": "https://registry.example.com/att",
            "provenance": {
                "predicateType": "https://custom.example/predicate/v2",
                "someFutureField": { "nested": true }
            }
        }"#;
        let parsed: AttestationRef = serde_json::from_str(json).unwrap();
        assert!(parsed.url.is_some());
        let prov = parsed.provenance.as_ref().unwrap();
        assert_eq!(
            prov.get("someFutureField")
                .and_then(|v| v.get("nested"))
                .and_then(|v| v.as_bool()),
            Some(true),
            "unknown fields must round-trip through the untyped serde_json::Value",
        );
    }

    // ── PackageMetadata::resolve_version_spec ──────────────────────

    fn metadata_for_resolver_tests() -> PackageMetadata {
        let json = r#"{
            "name": "fixture",
            "dist-tags": {
                "latest": "1.2.3",
                "beta": "2.0.0-beta.1",
                "canary": "3.0.0-canary.5"
            },
            "versions": {
                "1.0.0": { "name": "fixture", "version": "1.0.0" },
                "1.1.0": { "name": "fixture", "version": "1.1.0" },
                "1.2.3": { "name": "fixture", "version": "1.2.3" },
                "2.0.0-beta.1": { "name": "fixture", "version": "2.0.0-beta.1" },
                "3.0.0-canary.5": { "name": "fixture", "version": "3.0.0-canary.5" }
            }
        }"#;
        serde_json::from_str(json).expect("fixture metadata parses")
    }

    #[test]
    fn resolve_version_spec_dist_tag_beta() {
        let m = metadata_for_resolver_tests();
        assert_eq!(m.resolve_version_spec("beta").unwrap(), "2.0.0-beta.1");
    }

    #[test]
    fn resolve_version_spec_dist_tag_canary() {
        let m = metadata_for_resolver_tests();
        assert_eq!(m.resolve_version_spec("canary").unwrap(), "3.0.0-canary.5");
    }

    #[test]
    fn resolve_version_spec_dist_tag_latest() {
        let m = metadata_for_resolver_tests();
        assert_eq!(m.resolve_version_spec("latest").unwrap(), "1.2.3");
    }

    #[test]
    fn dist_unpacked_size_deserializes_positive_integers_and_ignores_invalid_values() {
        let cases = [
            (r#"{"unpackedSize": 4096}"#, std::num::NonZeroU64::new(4096)),
            (r#"{"unpackedSize": 0}"#, None),
            (r#"{"unpackedSize": null}"#, None),
            (r#"{"unpackedSize": -1}"#, None),
            (r#"{"unpackedSize": 12.5}"#, None),
            (r#"{"unpackedSize": "4096"}"#, None),
            (r#"{"unpackedSize": true}"#, None),
            (r#"{"unpackedSize": [1, 2]}"#, None),
            (r#"{"unpackedSize": {"nested": 1}}"#, None),
            (r#"{}"#, None),
        ];
        for (raw, expected) in cases {
            let parsed: DistInfo = serde_json::from_str(raw).expect(raw);
            assert_eq!(parsed.unpacked_size, expected, "{raw}");
        }
    }

    #[test]
    fn dist_unpacked_size_deserializes_from_messagepack_and_ignores_invalid_values() {
        let populated = DistInfo {
            tarball: Some("https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz".to_string()),
            shasum: None,
            integrity: Some("sha512-test".to_string()),
            unpacked_size: std::num::NonZeroU64::new(4096),
            signatures: None,
            attestations: None,
        };
        let encoded = rmp_serde::to_vec_named(&populated).unwrap();
        let decoded: DistInfo = rmp_serde::from_slice(&encoded).unwrap();
        assert_eq!(decoded.unpacked_size, std::num::NonZeroU64::new(4096));

        let empty = DistInfo {
            unpacked_size: None,
            ..populated
        };
        let encoded_empty = rmp_serde::to_vec_named(&empty).unwrap();
        let decoded_empty: DistInfo = rmp_serde::from_slice(&encoded_empty).unwrap();
        assert_eq!(decoded_empty.unpacked_size, None);

        let invalid_cases = [
            serde_json::json!({"unpackedSize": 0}),
            serde_json::json!({"unpackedSize": -5}),
            serde_json::json!({"unpackedSize": 12.5}),
            serde_json::json!({"unpackedSize": "4096"}),
            serde_json::json!({"unpackedSize": true}),
            serde_json::json!({"unpackedSize": [1, 2]}),
            serde_json::json!({"unpackedSize": {"nested": 1}}),
        ];
        for value in invalid_cases {
            let bytes = rmp_serde::to_vec_named(&value).unwrap();
            let parsed: DistInfo = rmp_serde::from_slice(&bytes).expect("messagepack decode");
            assert_eq!(parsed.unpacked_size, None, "{value}");
        }
    }

    #[test]
    fn resolve_version_spec_exact_version() {
        let m = metadata_for_resolver_tests();
        assert_eq!(m.resolve_version_spec("1.2.3").unwrap(), "1.2.3");
        assert_eq!(m.resolve_version_spec("1.0.0").unwrap(), "1.0.0");
    }

    #[test]
    fn resolve_version_spec_caret_range_picks_max_satisfying() {
        let m = metadata_for_resolver_tests();
        // ^1 → >=1.0.0 <2.0.0; max satisfying is 1.2.3
        assert_eq!(m.resolve_version_spec("^1").unwrap(), "1.2.3");
    }

    #[test]
    fn resolve_version_spec_tilde_range() {
        let m = metadata_for_resolver_tests();
        // ~1.0 → >=1.0.0 <1.1.0; only 1.0.0 satisfies
        assert_eq!(m.resolve_version_spec("~1.0").unwrap(), "1.0.0");
    }

    #[test]
    fn resolve_version_spec_with_no_satisfying_version_is_a_no_matching_version_resolution() {
        let m = metadata_for_resolver_tests();
        let err = m.resolve_version_spec("99.99.99").unwrap_err();
        match &err {
            lpm_common::LpmError::Resolution(context) => {
                assert_eq!(
                    context.kind,
                    lpm_common::ResolutionFailureKind::NoMatchingVersion
                );
                assert_eq!(context.package, "fixture");
                assert_eq!(context.requested, "99.99.99");
                assert!(
                    context
                        .reason
                        .contains("no version of 'fixture' satisfies '99.99.99'")
                );
                assert!(context.reason.contains("Available:"));
            }
            other => panic!("expected LpmError::Resolution, got {other:?}"),
        }
    }

    #[test]
    fn resolve_version_spec_with_an_unparseable_spec_is_an_invalid_version_range() {
        let m = metadata_for_resolver_tests();
        let err = m
            .resolve_version_spec("not-a-version-or-range")
            .unwrap_err();
        match &err {
            lpm_common::LpmError::InvalidVersionRange(msg) => {
                assert!(msg.contains("could not parse version token 'not-a-version-or-range'"));
            }
            other => panic!("expected LpmError::InvalidVersionRange, got {other:?}"),
        }
    }

    #[test]
    fn resolve_version_spec_without_parseable_versions_is_a_registry_error() {
        let json = r#"{
            "name": "empty",
            "dist-tags": {},
            "versions": {}
        }"#;
        let m: PackageMetadata = serde_json::from_str(json).unwrap();
        let err = m.resolve_version_spec("^1").unwrap_err();
        match &err {
            lpm_common::LpmError::Registry(msg) => {
                assert!(msg.contains("no parseable versions for 'empty'"));
            }
            other => panic!("expected LpmError::Registry, got {other:?}"),
        }
    }

    #[test]
    fn is_deprecated_ignores_publication_status_while_deprecation_message_reports_it() {
        let status_only: VersionMetadata = serde_json::from_str(
            r#"{
                "name": "demo",
                "version": "1.0.0",
                "publicationStatus": "deprecated"
            }"#,
        )
        .unwrap();
        assert!(
            !status_only.is_deprecated(),
            "is_deprecated must stay scoped to npm deprecated field so resolver behavior is unchanged"
        );
        assert_eq!(status_only.deprecation_message(), Some("deprecated"));

        let with_reason: VersionMetadata = serde_json::from_str(
            r#"{
                "name": "demo",
                "version": "1.0.0",
                "deprecated": "use v2 instead"
            }"#,
        )
        .unwrap();
        assert!(with_reason.is_deprecated());
        assert_eq!(with_reason.deprecation_message(), Some("use v2 instead"));
    }

    #[test]
    fn range_resolution_prefers_latest_when_in_range_and_skips_deprecated_versions() {
        let json = r#"{
            "name": "demo",
            "dist-tags": { "latest": "1.9.0", "next": "2.0.0-alpha.1" },
            "versions": {
                "1.8.0": { "name": "demo", "version": "1.8.0" },
                "1.9.0": { "name": "demo", "version": "1.9.0" },
                "1.10.0": { "name": "demo", "version": "1.10.0" },
                "1.11.0": { "name": "demo", "version": "1.11.0", "deprecated": "broken" }
            }
        }"#;
        let m: PackageMetadata = serde_json::from_str(json).unwrap();
        assert_eq!(m.resolve_version_spec("^1").unwrap(), "1.9.0");
        assert_eq!(m.resolve_version_spec(">=1.10.0").unwrap(), "1.10.0");
        assert_eq!(m.resolve_version_spec(">=1.11.0").unwrap(), "1.11.0");
    }

    #[test]
    fn range_resolution_wildcard_falls_back_to_latest_when_all_versions_are_prereleases() {
        let json = r#"{
            "name": "pre-only",
            "dist-tags": { "latest": "1.0.0-rc.2" },
            "versions": {
                "1.0.0-rc.1": { "name": "pre-only", "version": "1.0.0-rc.1" },
                "1.0.0-rc.2": { "name": "pre-only", "version": "1.0.0-rc.2" }
            }
        }"#;
        let m: PackageMetadata = serde_json::from_str(json).unwrap();
        assert_eq!(m.resolve_version_spec("*").unwrap(), "1.0.0-rc.2");
    }

    #[test]
    fn lookup_resolution_lists_available_dist_tags_and_avoids_dependency_tree_hint() {
        let m = metadata_for_resolver_tests();
        let unknown_tag = m
            .resolve_version_spec_for_lookup("nosuchtag", "info")
            .unwrap_err();
        assert_eq!(unknown_tag.error_code(), "not_found");
        let tag_msg = unknown_tag.to_string();
        assert!(tag_msg.contains("nosuchtag"), "{tag_msg}");
        assert!(tag_msg.contains("beta, canary, latest"), "{tag_msg}");

        let missing_ver = m
            .resolve_version_spec_for_lookup("99.0.0", "download")
            .unwrap_err();
        assert_eq!(missing_ver.error_code(), "not_found");
        assert!(
            !missing_ver
                .to_string()
                .contains("change the package that requires it")
        );
    }

    #[test]
    fn no_matching_version_newest_version_prefers_latest_or_stable_over_prerelease() {
        let m = metadata_for_resolver_tests();
        let err = m.resolve_version_spec("99.0.0").unwrap_err();
        let lpm_common::LpmError::Resolution(ctx) = err else {
            panic!("expected Resolution error");
        };
        assert_eq!(ctx.newest_version.as_deref(), Some("1.2.3"));
    }

    #[test]
    fn full_metadata_deserializes_license_homepage_bin_and_dev_dependencies() {
        let json = r#"{
            "name": "rich-pkg",
            "description": "Rich package",
            "license": { "type": "MIT" },
            "homepage": "https://example.dev/rich-pkg",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "rich-pkg",
                    "version": "1.0.0",
                    "license": "Apache-2.0",
                    "homepage": "https://example.dev/v1",
                    "bin": "./cli.js",
                    "devDependencies": { "vitest": "^3.0.0" }
                }
            }
        }"#;
        let m: PackageMetadata = serde_json::from_str(json).unwrap();
        assert_eq!(m.license.as_deref(), Some("MIT"));
        assert_eq!(m.homepage.as_deref(), Some("https://example.dev/rich-pkg"));
        let v = m.version("1.0.0").unwrap();
        assert_eq!(v.license(), Some("Apache-2.0"));
        assert_eq!(v.homepage(), Some("https://example.dev/v1"));
        assert_eq!(
            v.bin_entries()
                .and_then(|bin| bin.get("rich-pkg"))
                .map(String::as_str),
            Some("./cli.js")
        );
        assert_eq!(
            v.dev_dependencies.get("vitest").map(String::as_str),
            Some("^3.0.0")
        );

        let mut de = serde_json::Deserializer::from_str(
            r#"{
                "name": "rich-pkg",
                "version": "1.0.0",
                "license": "Apache-2.0",
                "homepage": "https://example.dev/v1",
                "bin": "./cli.js",
                "devDependencies": { "vitest": "^3.0.0" }
            }"#,
        );
        let resolver_v: VersionMetadata =
            deserialize_version_without_dev_dependencies(&mut de).unwrap();
        assert!(
            resolver_v.display.is_none(),
            "resolver version deserialization must skip display-only metadata"
        );
        assert!(resolver_v.dev_dependencies.is_empty());
    }

    #[test]
    fn version_metadata_display_fields_round_trip_flat_through_serde_json() {
        let raw = serde_json::json!({
            "name": "demo-cli",
            "version": "1.2.3",
            "description": "Demo package",
            "license": "Apache-2.0",
            "homepage": "https://demo.example.dev",
            "bin": { "demo": "./bin/demo.js" }
        });
        let parsed: VersionMetadata = serde_json::from_value(raw).unwrap();
        assert_eq!(parsed.license(), Some("Apache-2.0"));
        assert_eq!(parsed.homepage(), Some("https://demo.example.dev"));
        assert_eq!(
            parsed
                .bin_entries()
                .and_then(|b| b.get("demo"))
                .map(String::as_str),
            Some("./bin/demo.js")
        );

        let serialized = serde_json::to_value(&parsed).unwrap();
        assert!(
            serialized.get("display").is_none(),
            "VersionMetadata must serialize display fields flat without a nested `display` wrapper: {serialized:#}"
        );
        assert_eq!(serialized["license"], "Apache-2.0");
        assert_eq!(serialized["homepage"], "https://demo.example.dev");
        assert_eq!(serialized["bin"]["demo"], "./bin/demo.js");

        let round_tripped: VersionMetadata = serde_json::from_value(serialized).unwrap();
        assert_eq!(round_tripped.license(), Some("Apache-2.0"));
        assert_eq!(round_tripped.homepage(), Some("https://demo.example.dev"));
        assert_eq!(
            round_tripped
                .bin_entries()
                .and_then(|b| b.get("demo"))
                .map(String::as_str),
            Some("./bin/demo.js")
        );
    }
}
