use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use crate::npm_version::NpmVersion;
use crate::package::CanonicalKey;
use time::format_description::well_known::Rfc3339;
use time::{Date, Month, OffsetDateTime};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PackagePolicyExclusion {
    Package(CanonicalKey),
    Version {
        package: CanonicalKey,
        version: NpmVersion,
    },
    Scope(String),
}

pub type ReleaseAgeExclusion = PackagePolicyExclusion;
pub type TrustPolicyExclusion = PackagePolicyExclusion;

/// Direct-dependency version selection strategy for semver ranges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ResolutionMode {
    /// Select the highest satisfying version for all dependencies (default).
    #[default]
    Highest,
    /// Select the lowest satisfying version for direct dependencies while
    /// resolving transitive dependencies with `Highest`.
    LowestDirect,
}

impl ResolutionMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Highest => "highest",
            Self::LowestDirect => "lowest-direct",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("highest") {
            Ok(Self::Highest)
        } else if trimmed.eq_ignore_ascii_case("lowest-direct") {
            Ok(Self::LowestDirect)
        } else if trimmed.eq_ignore_ascii_case("time-based") {
            Err(
                "`resolution-mode = \"time-based\"` is not yet supported; use `highest` or `lowest-direct`"
                    .to_string(),
            )
        } else {
            Err(format!(
                "invalid resolution-mode `{trimmed}`: expected `highest` or `lowest-direct`"
            ))
        }
    }
}

impl std::fmt::Display for ResolutionMode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Debug, Default)]
struct PackagePolicyExclusionSet {
    packages: HashSet<CanonicalKey>,
    versions: HashMap<CanonicalKey, HashSet<NpmVersion>>,
    scopes: HashSet<String>,
    workspace_key: String,
}

impl PackagePolicyExclusionSet {
    fn from_iter(excludes: impl IntoIterator<Item = PackagePolicyExclusion>) -> Option<Arc<Self>> {
        let mut set = Self::default();
        let mut canonical_keys = Vec::new();
        for exclude in excludes {
            canonical_keys.push(exclude.to_string());
            match exclude {
                PackagePolicyExclusion::Package(package) => {
                    set.packages.insert(package);
                }
                PackagePolicyExclusion::Version { package, version } => {
                    set.versions.entry(package).or_default().insert(version);
                }
                PackagePolicyExclusion::Scope(prefix) => {
                    set.scopes.insert(prefix);
                }
            }
        }
        if canonical_keys.is_empty() {
            return None;
        }
        canonical_keys.sort();
        canonical_keys.dedup();
        set.workspace_key = canonical_keys.join("\0");
        Some(Arc::new(set))
    }

    #[inline]
    fn matches_package(&self, package: &CanonicalKey) -> bool {
        if self.packages.contains(package) {
            return true;
        }
        if self.scopes.is_empty() {
            return false;
        }
        match package {
            CanonicalKey::Npm { name } => name
                .starts_with('@')
                .then(|| name.find('/'))
                .flatten()
                .is_some_and(|slash| self.scopes.contains(&name[..=slash])),
            CanonicalKey::Lpm { .. } => self.scopes.contains("@lpm.dev/"),
            CanonicalKey::Root => false,
        }
    }

    #[inline]
    fn matches_version(&self, package: &CanonicalKey, version: &NpmVersion) -> bool {
        self.matches_package(package)
            || self
                .versions
                .get(package)
                .is_some_and(|versions| versions.contains(version))
    }
}

impl PackagePolicyExclusion {
    pub fn matches(&self, package: &CanonicalKey, version: Option<&NpmVersion>) -> bool {
        match self {
            Self::Package(excluded) => excluded == package,
            Self::Version {
                package: excluded,
                version: excluded_version,
            } => excluded == package && version == Some(excluded_version),
            Self::Scope(prefix) => match package {
                CanonicalKey::Npm { name } => name.starts_with(prefix),
                CanonicalKey::Lpm { .. } => prefix == "@lpm.dev/",
                CanonicalKey::Root => false,
            },
        }
    }
}

impl From<CanonicalKey> for PackagePolicyExclusion {
    fn from(package: CanonicalKey) -> Self {
        Self::Package(package)
    }
}

impl std::fmt::Display for PackagePolicyExclusion {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Package(package) => package.fmt(formatter),
            Self::Version { package, version } => write!(formatter, "{package}@{version}"),
            Self::Scope(prefix) => write!(formatter, "{prefix}*"),
        }
    }
}

impl std::str::FromStr for PackagePolicyExclusion {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match lpm_semver::parse_policy_exclusion_selector(raw)? {
            lpm_semver::PolicyExclusionSelector::Scope(scope) => {
                Ok(Self::Scope(format!("{scope}/")))
            }
            lpm_semver::PolicyExclusionSelector::Version { package, version } => {
                Ok(Self::Version {
                    package: CanonicalKey::from_dep_name(package),
                    version: NpmVersion::from_semver(version),
                })
            }
            lpm_semver::PolicyExclusionSelector::Package(package) => {
                Ok(Self::Package(CanonicalKey::from_dep_name(package)))
            }
        }
    }
}

pub use lpm_common::TrustPolicyMode;

/// The longest a cached package document may go without the registry
/// validating it and still answer under a release age.
pub const MAX_RELEASE_AGE_CACHE_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);

/// Room for the local clock to run ahead of the registry's, which dates the
/// releases the cutoff is compared with.
const RELEASE_AGE_CACHE_CLOCK_MARGIN: Duration = Duration::from_secs(5 * 60);

/// Ordered version preferences per package (for example locked versions sorted
/// descending with exact-pinned patched versions prioritized) used by
/// lockfile-guided deduplication.
pub type PreferredVersionMap = ahash::AHashMap<CanonicalKey, Vec<NpmVersion>>;

/// Pre-fingerprinted set of preferred package versions for `ResolverPolicy`.
///
/// Precomputes its workspace grouping digest once at construction so
/// `ResolverPolicy::workspace_resolution_key` borrows `&str` in O(1).
#[derive(Debug, Clone)]
pub struct PreferredVersionSet {
    versions: PreferredVersionMap,
    fingerprint: String,
}

impl PreferredVersionSet {
    pub fn new(versions: PreferredVersionMap) -> Self {
        use sha2::{Digest, Sha256};

        let mut entries: Vec<(String, &[NpmVersion])> = versions
            .iter()
            .map(|(canonical, list)| (canonical.to_string(), list.as_slice()))
            .collect();
        entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));

        let mut hasher = Sha256::new();
        for (name, list) in entries {
            hasher.update(name.as_bytes());
            hasher.update(b"=");
            for (idx, version) in list.iter().enumerate() {
                if idx > 0 {
                    hasher.update(b",");
                }
                hasher.update(version.to_string().as_bytes());
            }
            hasher.update(b"\0");
        }
        let digest = hasher.finalize();
        let mut fingerprint = String::with_capacity(digest.len() * 2);
        for byte in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut fingerprint, "{byte:02x}");
        }
        Self {
            versions,
            fingerprint,
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.versions.is_empty()
    }

    #[inline]
    pub fn get(&self, package: &CanonicalKey) -> Option<&[NpmVersion]> {
        self.versions.get(package).map(Vec::as_slice)
    }

    #[inline]
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Return a new set that prioritizes the specified `(canonical, version)`
    /// pairs ahead of other locked versions for this importer, or `None` when
    /// every matching version is already at the front (avoiding a map clone).
    pub fn with_prioritized_versions(
        &self,
        prioritized: &[(CanonicalKey, NpmVersion)],
    ) -> Option<Self> {
        let needs_reorder = prioritized.iter().any(|(canonical, target)| {
            self.versions
                .get(canonical)
                .and_then(|list| list.iter().position(|v| v == target))
                .is_some_and(|pos| pos > 0)
        });
        if !needs_reorder {
            return None;
        }
        let mut versions = self.versions.clone();
        for (canonical, target) in prioritized {
            if let Some(list) = versions.get_mut(canonical)
                && let Some(pos) = list.iter().position(|v| v == target)
                && pos > 0
            {
                let item = list.remove(pos);
                list.insert(0, item);
            }
        }
        Some(Self::new(versions))
    }

    /// Return a new set with `excluded` packages removed, or `None` when none
    /// of them are present (avoiding a map clone).
    pub fn without_packages(&self, excluded: &HashSet<CanonicalKey>) -> Option<Self> {
        if excluded.is_empty()
            || !excluded
                .iter()
                .any(|canonical| self.versions.contains_key(canonical))
        {
            return None;
        }
        let mut versions = self.versions.clone();
        for canonical in excluded {
            versions.remove(canonical);
        }
        Some(Self::new(versions))
    }
}

/// Direct per-importer version pins keyed by local dependency name (so
/// aliases targeting the same package keep independent pins).
pub type DirectPinMap = ahash::AHashMap<String, NpmVersion>;

/// Pre-fingerprinted set of direct per-importer pins for `ResolverPolicy`.
#[derive(Debug, Clone)]
pub struct DirectPinSet {
    pins: DirectPinMap,
    fingerprint: String,
}

impl DirectPinSet {
    pub fn new(pins: DirectPinMap) -> Self {
        use sha2::{Digest, Sha256};

        let mut entries: Vec<(&str, &NpmVersion)> =
            pins.iter().map(|(k, v)| (k.as_str(), v)).collect();
        entries.sort_unstable_by(|a, b| a.0.cmp(b.0));

        let mut hasher = Sha256::new();
        for (local_name, version) in entries {
            hasher.update(local_name.as_bytes());
            hasher.update(b"=");
            hasher.update(version.to_string().as_bytes());
            hasher.update(b"\0");
        }
        let digest = hasher.finalize();
        let mut fingerprint = String::with_capacity(digest.len() * 2);
        for byte in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut fingerprint, "{byte:02x}");
        }
        Self { pins, fingerprint }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.pins.is_empty()
    }

    #[inline]
    pub fn get(&self, local_name: &str) -> Option<&NpmVersion> {
        self.pins.get(local_name)
    }

    #[inline]
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
}

/// Per-edge lockfile version pins keyed by `(parent_canonical, parent_version, dep_local_name)`.
pub type EdgePinMap = ahash::AHashMap<(CanonicalKey, NpmVersion, String), Vec<NpmVersion>>;

/// Per-edge target canonical name keyed by `(parent_canonical, parent_version, dep_local_name)`.
pub type EdgePinTargetMap = ahash::AHashMap<(CanonicalKey, NpmVersion, String), CanonicalKey>;

/// Target-qualified per-edge pins keyed by
/// `(parent_canonical, parent_version, dep_local_name, target_canonical)`.
pub type EdgePinTargetedMap =
    ahash::AHashMap<(CanonicalKey, NpmVersion, String, CanonicalKey), Vec<NpmVersion>>;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct EdgePinKey {
    parent: CanonicalKey,
    parent_version: NpmVersion,
    local_name: String,
    target: CanonicalKey,
}

trait EdgePinLookup {
    fn parts(&self) -> (&CanonicalKey, &NpmVersion, &str, &CanonicalKey);
}

impl EdgePinLookup for EdgePinKey {
    #[inline]
    fn parts(&self) -> (&CanonicalKey, &NpmVersion, &str, &CanonicalKey) {
        (
            &self.parent,
            &self.parent_version,
            self.local_name.as_str(),
            &self.target,
        )
    }
}

impl EdgePinLookup for (&CanonicalKey, &NpmVersion, &str, &CanonicalKey) {
    #[inline]
    fn parts(&self) -> (&CanonicalKey, &NpmVersion, &str, &CanonicalKey) {
        (self.0, self.1, self.2, self.3)
    }
}

impl PartialEq for dyn EdgePinLookup + '_ {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.parts() == other.parts()
    }
}

impl Eq for dyn EdgePinLookup + '_ {}

impl std::hash::Hash for dyn EdgePinLookup + '_ {
    #[inline]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        let (parent, parent_version, local_name, target) = self.parts();
        parent.hash(state);
        parent_version.hash(state);
        local_name.hash(state);
        target.hash(state);
    }
}

impl<'a> std::borrow::Borrow<dyn EdgePinLookup + 'a> for EdgePinKey {
    #[inline]
    fn borrow(&self) -> &(dyn EdgePinLookup + 'a) {
        self
    }
}

/// A canonical package name traversed before reaching a transitive edge's
/// final target, paired with the natural version evaluated at that hop when
/// a conditional override was tested.
pub type EdgeCanonicalHop = (CanonicalKey, Option<NpmVersion>);

/// Pre-fingerprinted set of per-edge lockfile pins for `ResolverPolicy`.
///
/// Stored as a single flat hash map keyed by
/// `(parent, parent_version, local_name, target)` with borrowed-key lookup so
/// resolver edge queries perform one hash lookup with zero string allocations.
#[derive(Debug, Clone)]
pub struct EdgePinSet {
    pins: ahash::AHashMap<EdgePinKey, Vec<NpmVersion>>,
    override_diff: Option<Arc<(crate::OverrideSet, crate::OverrideSet)>>,
    fingerprint: String,
}

impl EdgePinSet {
    pub fn new(raw: EdgePinMap) -> Self {
        Self::with_targets(raw, ahash::AHashMap::new())
    }

    pub fn from_targeted(raw: EdgePinTargetedMap) -> Self {
        let mut pins: ahash::AHashMap<EdgePinKey, Vec<NpmVersion>> =
            ahash::AHashMap::with_capacity(raw.len());
        for ((parent, parent_version, local_name, target), mut versions) in raw {
            if versions.is_empty() {
                continue;
            }
            versions.sort_unstable_by(|a, b| b.cmp(a));
            versions.dedup();
            let key = EdgePinKey {
                parent,
                parent_version,
                local_name,
                target,
            };
            pins.insert(key, versions);
        }

        let fingerprint = Self::fingerprint_pins(&pins, None);
        Self {
            pins,
            override_diff: None,
            fingerprint,
        }
    }

    fn fingerprint_pins(
        pins: &ahash::AHashMap<EdgePinKey, Vec<NpmVersion>>,
        override_diff: Option<&(crate::OverrideSet, crate::OverrideSet)>,
    ) -> String {
        use sha2::{Digest, Sha256};

        let mut entries: Vec<(&EdgePinKey, &[NpmVersion])> =
            pins.iter().map(|(k, v)| (k, v.as_slice())).collect();
        entries.sort_unstable_by(|(a, _), (b, _)| {
            CanonicalKey::cmp_display(&a.parent, &b.parent)
                .then_with(|| a.parent_version.cmp(&b.parent_version))
                .then_with(|| a.local_name.cmp(&b.local_name))
                .then_with(|| CanonicalKey::cmp_display(&a.target, &b.target))
        });

        let mut hasher = Sha256::new();
        for (key, versions) in entries {
            hasher.update(key.parent.as_canonical_cow().as_bytes());
            hasher.update(b"@");
            hasher.update(key.parent_version.to_string().as_bytes());
            hasher.update(b"->");
            hasher.update(key.local_name.as_bytes());
            hasher.update(b"=>");
            hasher.update(key.target.as_canonical_cow().as_bytes());
            hasher.update(b"=");
            for version in versions {
                hasher.update(version.to_string().as_bytes());
                hasher.update(b",");
            }
            hasher.update(b"\0");
        }
        if let Some((locked, current)) = override_diff {
            hasher.update(b"override_diff:locked:");
            locked.update_hash(&mut hasher);
            hasher.update(b"override_diff:current:");
            current.update_hash(&mut hasher);
        }
        let digest = hasher.finalize();
        let mut fingerprint = String::with_capacity(digest.len() * 2);
        for byte in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut fingerprint, "{byte:02x}");
        }
        fingerprint
    }

    pub fn with_targets(
        raw: EdgePinMap,
        mut targets: ahash::AHashMap<(CanonicalKey, NpmVersion, String), CanonicalKey>,
    ) -> Self {
        let mut targeted = EdgePinTargetedMap::with_capacity(raw.len());
        for (triple, versions) in raw {
            if versions.is_empty() {
                continue;
            }
            let target = targets
                .remove(&triple)
                .unwrap_or_else(|| CanonicalKey::from_dep_name(&triple.2));
            let (parent, parent_version, local_name) = triple;
            targeted
                .entry((parent, parent_version, local_name, target))
                .or_default()
                .extend(versions);
        }
        Self::from_targeted(targeted)
    }

    /// Return a filtered copy omitting edges whose target package is in `excluded`.
    pub fn without_packages(
        &self,
        excluded: &std::collections::HashSet<CanonicalKey>,
    ) -> Option<Self> {
        if excluded.is_empty() {
            return (!self.pins.is_empty()).then(|| self.clone());
        }
        let mut pins = ahash::AHashMap::with_capacity(self.pins.len());
        for (key, versions) in &self.pins {
            if excluded.contains(&key.target) {
                continue;
            }
            pins.insert(key.clone(), versions.clone());
        }
        if pins.is_empty() {
            return None;
        }
        let fingerprint = Self::fingerprint_pins(&pins, self.override_diff.as_deref());
        Some(Self {
            pins,
            override_diff: self.override_diff.clone(),
            fingerprint,
        })
    }

    /// Return a copy that suppresses pins for edges whose governing override
    /// (resolved from the edge's declared pre-override canonical name) changed
    /// between `locked_overrides` and `current_overrides`.
    pub fn with_override_diff(
        &self,
        locked_overrides: &crate::OverrideSet,
        current_overrides: &crate::OverrideSet,
    ) -> Self {
        if locked_overrides.is_empty() && current_overrides.is_empty() {
            return self.clone();
        }
        let diff = Arc::new((locked_overrides.clone(), current_overrides.clone()));
        let fingerprint = Self::fingerprint_pins(&self.pins, Some(diff.as_ref()));
        Self {
            pins: self.pins.clone(),
            override_diff: Some(diff),
            fingerprint,
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.pins.is_empty()
    }

    #[inline]
    pub fn get(
        &self,
        parent: &CanonicalKey,
        parent_version: &NpmVersion,
        local_name: &str,
    ) -> Option<&[NpmVersion]> {
        let target = CanonicalKey::from_dep_name(local_name);
        self.get_for_edge(parent, parent_version, local_name, &[], &target)
    }

    #[inline]
    pub fn get_for_target(
        &self,
        parent: &CanonicalKey,
        parent_version: &NpmVersion,
        local_name: &str,
        target: &CanonicalKey,
    ) -> Option<&[NpmVersion]> {
        self.get_for_edge(parent, parent_version, local_name, &[], target)
    }

    #[inline]
    pub fn get_for_edge(
        &self,
        parent: &CanonicalKey,
        parent_version: &NpmVersion,
        local_name: &str,
        prior_hops: &[EdgeCanonicalHop],
        target: &CanonicalKey,
    ) -> Option<&[NpmVersion]> {
        if let Some(diff) = &self.override_diff {
            let parent_name = parent.as_canonical_cow();
            for (hop, natural_version) in prior_hops {
                let hop_name = hop.as_canonical_cow();
                if crate::OverrideSet::canonical_override_changed_between(
                    &diff.0,
                    &diff.1,
                    hop_name.as_ref(),
                    natural_version.as_ref(),
                    parent_name.as_ref(),
                    parent_version,
                ) {
                    return None;
                }
            }
            let target_name = target.as_canonical_cow();
            if crate::OverrideSet::canonical_override_changed_between(
                &diff.0,
                &diff.1,
                target_name.as_ref(),
                None,
                parent_name.as_ref(),
                parent_version,
            ) {
                return None;
            }
        }
        let lookup = (parent, parent_version, local_name, target);
        self.pins
            .get(&lookup as &dyn EdgePinLookup)
            .map(Vec::as_slice)
    }

    #[inline]
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
}

#[derive(Debug, Clone)]
pub struct ResolverPolicy {
    minimum_release_age_secs: u64,
    release_age_strict: bool,
    cutoff_unix: Option<i64>,
    before_cutoff_nanos: Option<i128>,
    before_cutoff_secs: Option<i64>,
    minimum_release_age_exclude: HashSet<ReleaseAgeExclusion>,
    minimum_release_age_packages: Option<HashSet<CanonicalKey>>,
    /// Versions the release age doesn't hold back, however new they are.
    release_age_kept_versions: Option<Arc<PreferredVersionSet>>,
    /// Packages whose release times the resolver loads although the release
    /// age doesn't apply to them, so a caller can judge their versions
    /// against another policy afterwards. Shared, since the resolver clones
    /// its policy for every metadata fetch.
    release_time_only_packages: Option<Arc<HashSet<CanonicalKey>>>,
    ignore_missing_release_time: bool,
    trust_policy: TrustPolicyMode,
    trust_policy_exclude: Option<Arc<PackagePolicyExclusionSet>>,
    trust_policy_ignore_after_secs: Option<u64>,
    trust_policy_ignore_after_cutoff_unix: Option<i64>,
    block_exotic_subdeps: bool,
    skip_incompatible_platform: bool,
    /// Whether [`Self::cached_metadata_window`] may grant a window.
    cached_metadata_reuse: bool,
    package_extensions: Option<Arc<crate::package_extensions::PackageExtensionSet>>,
    preferred_versions: Option<Arc<PreferredVersionSet>>,
    direct_preferred_versions: Option<Arc<DirectPinSet>>,
    edge_preferred_versions: Option<Arc<EdgePinSet>>,
    enforce_locked_versions: bool,
    enforced_locked_versions_set: Option<Arc<PreferredVersionSet>>,
    resolution_mode: ResolutionMode,
}

impl Default for ResolverPolicy {
    fn default() -> Self {
        Self {
            minimum_release_age_secs: 0,
            release_age_strict: true,
            cutoff_unix: None,
            before_cutoff_nanos: None,
            before_cutoff_secs: None,
            minimum_release_age_exclude: HashSet::new(),
            minimum_release_age_packages: None,
            release_age_kept_versions: None,
            release_time_only_packages: None,
            ignore_missing_release_time: true,
            trust_policy: TrustPolicyMode::Off,
            trust_policy_exclude: None,
            trust_policy_ignore_after_secs: None,
            trust_policy_ignore_after_cutoff_unix: None,
            block_exotic_subdeps: true,
            skip_incompatible_platform: false,
            cached_metadata_reuse: true,
            package_extensions: None,
            preferred_versions: None,
            direct_preferred_versions: None,
            edge_preferred_versions: None,
            enforce_locked_versions: false,
            enforced_locked_versions_set: None,
            resolution_mode: ResolutionMode::Highest,
        }
    }
}

impl ResolverPolicy {
    /// Stable grouping key for workspace importers that may share one
    /// resolver traversal without changing release-age or trust decisions.
    pub fn workspace_resolution_key(&self) -> String {
        let mut excludes = self
            .minimum_release_age_exclude
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        excludes.sort();
        let trust_excludes_key = if self.trust_policy.is_no_downgrade() {
            self.trust_policy_exclude
                .as_deref()
                .map_or("", |set| set.workspace_key.as_str())
        } else {
            ""
        };
        let release_age_scope = if self.cutoff_unix.is_none() {
            "disabled"
        } else if self.minimum_release_age_packages.is_none() {
            "all"
        } else {
            "direct"
        };
        let package_extensions_key = self.package_extensions_fingerprint().unwrap_or("");
        let preferred_versions_key = self.preferred_versions_fingerprint().unwrap_or("");
        let direct_preferred_versions_key =
            self.direct_preferred_versions_fingerprint().unwrap_or("");
        let edge_preferred_versions_key = self.edge_preferred_versions_fingerprint().unwrap_or("");
        let enforced_locked_key = self
            .enforced_locked_versions_set
            .as_deref()
            .map_or("", PreferredVersionSet::fingerprint);
        let kept_versions_key = self
            .release_age_kept_versions
            .as_deref()
            .map_or("", PreferredVersionSet::fingerprint);
        format!(
            "{}|{}|{:?}|{:?}|{:?}|{}|{}|{}|{}|{:?}|{}|{}|{}|{}|{}|{}|{}|{}|{kept_versions_key}",
            self.minimum_release_age_secs,
            self.release_age_strict,
            self.cutoff_unix,
            self.before_cutoff_nanos,
            self.trust_policy,
            self.ignore_missing_release_time,
            excludes.join("\0"),
            release_age_scope,
            trust_excludes_key,
            self.trust_policy_ignore_after_cutoff_unix,
            self.block_exotic_subdeps,
            package_extensions_key,
            preferred_versions_key,
            direct_preferred_versions_key,
            edge_preferred_versions_key,
            self.enforce_locked_versions,
            enforced_locked_key,
            self.resolution_mode.as_str(),
        )
    }

    /// The policy a workspace union resolves under, for the `importers` in it,
    /// which share this policy's grouping key.
    ///
    /// Under direct scope the release age applies to no package in the union:
    /// a package one importer depends on directly can be transitive in
    /// another, where its age doesn't count. The union still loads release
    /// times for every importer's direct dependencies, because each
    /// importer's picks are checked against its own policy afterwards and a
    /// pick without a release time would pass that check unseen.
    pub(crate) fn for_workspace_union<'a>(
        &self,
        importers: impl IntoIterator<Item = &'a ResolverPolicy>,
    ) -> Self {
        let mut policy = self.clone();
        if let Some(packages) = policy.minimum_release_age_packages.as_mut() {
            packages.clear();
            let release_time_only_packages: HashSet<CanonicalKey> = importers
                .into_iter()
                .filter_map(|importer| importer.minimum_release_age_packages.as_ref())
                .flatten()
                .cloned()
                .collect();
            policy.release_time_only_packages = (!release_time_only_packages.is_empty())
                .then(|| Arc::new(release_time_only_packages));
        }
        policy
    }

    pub fn new(minimum_release_age_secs: u64, trust_policy: TrustPolicyMode) -> Self {
        Self::new_with_release_age_excludes(
            minimum_release_age_secs,
            trust_policy,
            std::iter::empty::<ReleaseAgeExclusion>(),
        )
    }

    pub fn new_with_release_age_excludes(
        minimum_release_age_secs: u64,
        trust_policy: TrustPolicyMode,
        excludes: impl IntoIterator<Item = ReleaseAgeExclusion>,
    ) -> Self {
        Self::new_inner(minimum_release_age_secs, trust_policy, excludes, None, None)
    }

    /// Builds a release-age policy evaluated against an explicit command
    /// timestamp so multiple importer resolutions share one cutoff.
    pub fn new_with_release_age_excludes_at_unix(
        minimum_release_age_secs: u64,
        trust_policy: TrustPolicyMode,
        excludes: impl IntoIterator<Item = ReleaseAgeExclusion>,
        now_unix: i64,
    ) -> Self {
        Self::new_inner(
            minimum_release_age_secs,
            trust_policy,
            excludes,
            None,
            Some(now_unix),
        )
    }

    pub fn new_with_release_age_excludes_and_packages(
        minimum_release_age_secs: u64,
        trust_policy: TrustPolicyMode,
        excludes: impl IntoIterator<Item = ReleaseAgeExclusion>,
        packages: impl IntoIterator<Item = CanonicalKey>,
    ) -> Self {
        Self::new_inner(
            minimum_release_age_secs,
            trust_policy,
            excludes,
            Some(packages.into_iter().collect()),
            None,
        )
    }

    /// Builds a direct-scope release-age policy evaluated against one explicit
    /// command timestamp.
    pub fn new_with_release_age_excludes_and_packages_at_unix(
        minimum_release_age_secs: u64,
        trust_policy: TrustPolicyMode,
        excludes: impl IntoIterator<Item = ReleaseAgeExclusion>,
        packages: impl IntoIterator<Item = CanonicalKey>,
        now_unix: i64,
    ) -> Self {
        Self::new_inner(
            minimum_release_age_secs,
            trust_policy,
            excludes,
            Some(packages.into_iter().collect()),
            Some(now_unix),
        )
    }

    fn new_inner(
        minimum_release_age_secs: u64,
        trust_policy: TrustPolicyMode,
        excludes: impl IntoIterator<Item = ReleaseAgeExclusion>,
        packages: Option<HashSet<CanonicalKey>>,
        now_unix: Option<i64>,
    ) -> Self {
        let cutoff_unix = if minimum_release_age_secs == 0 {
            None
        } else {
            let now = now_unix.unwrap_or_else(|| OffsetDateTime::now_utc().unix_timestamp());
            let min_age_secs = i64::try_from(minimum_release_age_secs).unwrap_or(i64::MAX);
            Some(now.saturating_sub(min_age_secs))
        };
        Self {
            minimum_release_age_secs,
            cutoff_unix,
            before_cutoff_nanos: None,
            before_cutoff_secs: None,
            minimum_release_age_exclude: excludes.into_iter().collect(),
            minimum_release_age_packages: packages,
            release_age_kept_versions: None,
            release_time_only_packages: None,
            ignore_missing_release_time: true,
            release_age_strict: true,
            trust_policy,
            trust_policy_exclude: None,
            trust_policy_ignore_after_secs: None,
            trust_policy_ignore_after_cutoff_unix: None,
            block_exotic_subdeps: true,
            skip_incompatible_platform: false,
            cached_metadata_reuse: true,
            package_extensions: None,
            preferred_versions: None,
            direct_preferred_versions: None,
            edge_preferred_versions: None,
            enforce_locked_versions: false,
            enforced_locked_versions_set: None,
            resolution_mode: ResolutionMode::Highest,
        }
    }

    #[must_use]
    pub fn with_release_age_strict(mut self, strict: bool) -> Self {
        self.release_age_strict = strict;
        self
    }

    #[inline]
    pub const fn release_age_strict(&self) -> bool {
        self.release_age_strict
    }

    #[must_use]
    pub fn with_resolution_mode(mut self, mode: ResolutionMode) -> Self {
        self.resolution_mode = mode;
        self
    }

    #[inline]
    pub const fn resolution_mode(&self) -> ResolutionMode {
        self.resolution_mode
    }

    #[must_use]
    pub fn with_before_cutoff_nanos(mut self, before_cutoff_nanos: Option<i128>) -> Self {
        self.before_cutoff_nanos = before_cutoff_nanos;
        self.before_cutoff_secs =
            before_cutoff_nanos.map(|nanos| nanos.div_euclid(1_000_000_000) as i64);
        self
    }
    #[must_use]
    pub fn with_trust_policy_excludes(
        mut self,
        excludes: impl IntoIterator<Item = TrustPolicyExclusion>,
    ) -> Self {
        self.trust_policy_exclude = PackagePolicyExclusionSet::from_iter(excludes);
        self
    }

    #[must_use]
    pub fn with_trust_policy_ignore_after_secs(
        mut self,
        secs: Option<u64>,
        now_unix: Option<i64>,
    ) -> Self {
        let secs = secs.filter(|&value| value > 0);
        self.trust_policy_ignore_after_secs = secs;
        self.trust_policy_ignore_after_cutoff_unix = secs.map(|value| {
            let now = now_unix.unwrap_or_else(|| OffsetDateTime::now_utc().unix_timestamp());
            let age_secs = i64::try_from(value).unwrap_or(i64::MAX);
            now.saturating_sub(age_secs)
        });
        self
    }

    #[must_use]
    pub fn with_block_exotic_subdeps(mut self, block: bool) -> Self {
        self.block_exotic_subdeps = block;
        self
    }

    #[must_use]
    pub fn with_skip_incompatible_platform(mut self, skip: bool) -> Self {
        self.skip_incompatible_platform = skip;
        self
    }

    #[inline]
    pub fn skip_incompatible_platform(&self) -> bool {
        self.skip_incompatible_platform
    }

    #[must_use]
    pub fn with_package_extensions(
        mut self,
        extensions: Arc<crate::package_extensions::PackageExtensionSet>,
    ) -> Self {
        self.package_extensions = (!extensions.is_empty()).then_some(extensions);
        self
    }

    #[inline]
    pub fn has_package_extensions(&self) -> bool {
        self.package_extensions.is_some()
    }

    #[inline]
    pub fn package_extensions(
        &self,
    ) -> Option<&Arc<crate::package_extensions::PackageExtensionSet>> {
        self.package_extensions.as_ref()
    }

    #[inline]
    pub fn package_extensions_fingerprint(&self) -> Option<&str> {
        self.package_extensions
            .as_deref()
            .and_then(crate::package_extensions::PackageExtensionSet::fingerprint)
    }

    /// This policy with its release age holding none of `versions` back.
    #[must_use]
    pub fn with_release_age_kept_versions(mut self, versions: Arc<PreferredVersionSet>) -> Self {
        self.release_age_kept_versions = (!versions.is_empty()).then_some(versions);
        self
    }

    #[must_use]
    pub fn with_preferred_versions(mut self, versions: Arc<PreferredVersionSet>) -> Self {
        self.preferred_versions = (!versions.is_empty()).then_some(versions);
        self
    }

    #[must_use]
    pub fn with_direct_preferred_versions(mut self, versions: Arc<DirectPinSet>) -> Self {
        self.direct_preferred_versions = (!versions.is_empty()).then_some(versions);
        self
    }

    #[must_use]
    pub fn with_edge_preferred_versions(mut self, versions: Arc<EdgePinSet>) -> Self {
        self.edge_preferred_versions = (!versions.is_empty()).then_some(versions);
        self
    }

    #[must_use]
    pub fn with_enforced_locked_versions(mut self, enforce: bool) -> Self {
        self.enforce_locked_versions = enforce;
        self
    }

    /// Restrict mandatory locked-version enforcement to the exact `(package, version)`
    /// pairs in `versions`, while allowing any additional entries in `preferred_versions`
    /// (such as cross-mirror entries) to act as soft preferences.
    #[must_use]
    pub fn with_enforced_locked_versions_set(mut self, versions: Arc<PreferredVersionSet>) -> Self {
        self.enforced_locked_versions_set = Some(versions);
        self
    }

    #[inline]
    pub const fn enforces_locked_versions(&self) -> bool {
        self.enforce_locked_versions
    }

    #[inline]
    pub fn is_locked_version_enforced(&self, package: &CanonicalKey, version: &NpmVersion) -> bool {
        if !self.enforce_locked_versions {
            return false;
        }
        match self.enforced_locked_versions_set.as_deref() {
            Some(enforced) => enforced
                .get(package)
                .is_some_and(|versions| versions.contains(version)),
            None => true,
        }
    }

    #[inline]
    pub fn has_preferred_versions(&self) -> bool {
        self.preferred_versions.is_some()
            || self.direct_preferred_versions.is_some()
            || self.edge_preferred_versions.is_some()
    }

    #[inline]
    pub fn preferred_versions_fingerprint(&self) -> Option<&str> {
        self.preferred_versions
            .as_deref()
            .map(PreferredVersionSet::fingerprint)
    }

    #[inline]
    pub fn direct_preferred_versions_fingerprint(&self) -> Option<&str> {
        self.direct_preferred_versions
            .as_deref()
            .map(DirectPinSet::fingerprint)
    }

    #[inline]
    pub fn edge_preferred_versions_fingerprint(&self) -> Option<&str> {
        self.edge_preferred_versions
            .as_deref()
            .map(EdgePinSet::fingerprint)
    }

    #[inline]
    pub fn edge_pins_for(
        &self,
        parent: &CanonicalKey,
        parent_version: &NpmVersion,
        local_name: &str,
    ) -> Option<&[NpmVersion]> {
        self.edge_preferred_versions
            .as_deref()
            .and_then(|set| set.get(parent, parent_version, local_name))
    }

    #[inline]
    pub fn edge_pins_for_target(
        &self,
        parent: &CanonicalKey,
        parent_version: &NpmVersion,
        local_name: &str,
        target: &CanonicalKey,
    ) -> Option<&[NpmVersion]> {
        self.edge_preferred_versions
            .as_deref()
            .and_then(|set| set.get_for_target(parent, parent_version, local_name, target))
    }

    #[inline]
    pub fn edge_pins_for_edge(
        &self,
        parent: &CanonicalKey,
        parent_version: &NpmVersion,
        local_name: &str,
        prior_hops: &[EdgeCanonicalHop],
        target: &CanonicalKey,
    ) -> Option<&[NpmVersion]> {
        self.edge_preferred_versions.as_deref().and_then(|set| {
            set.get_for_edge(parent, parent_version, local_name, prior_hops, target)
        })
    }

    #[inline]
    pub(crate) fn allows_transitive_tag_pin(
        &self,
        parent: &CanonicalKey,
        parent_version: &NpmVersion,
        local_name: &str,
    ) -> bool {
        self.enforces_locked_versions()
            && !self
                .package_extensions
                .as_deref()
                .is_some_and(|ext| ext.extends_dependency(parent, parent_version, local_name))
    }

    #[inline]
    pub fn preferred_versions_for(&self, package: &CanonicalKey) -> Option<&[NpmVersion]> {
        self.preferred_versions
            .as_deref()
            .and_then(|set| set.get(package))
    }

    #[inline]
    pub fn direct_pin_for(&self, local_name: &str) -> Option<&NpmVersion> {
        self.direct_preferred_versions
            .as_deref()
            .and_then(|set| set.get(local_name))
    }

    #[inline]
    pub fn direct_pin_for_edge(
        &self,
        local_name: Option<&str>,
        canonical: &CanonicalKey,
    ) -> Option<&NpmVersion> {
        let set = self.direct_preferred_versions.as_deref()?;
        if let Some(name) = local_name {
            set.get(name)
        } else {
            set.get(canonical.as_canonical_cow().as_ref())
        }
    }

    #[cfg(test)]
    pub fn with_cutoff_unix(
        minimum_release_age_secs: u64,
        cutoff_unix: i64,
        trust_policy: TrustPolicyMode,
    ) -> Self {
        Self {
            minimum_release_age_secs,
            cutoff_unix: (minimum_release_age_secs > 0).then_some(cutoff_unix),
            before_cutoff_nanos: None,
            before_cutoff_secs: None,
            minimum_release_age_exclude: HashSet::new(),
            minimum_release_age_packages: None,
            release_age_kept_versions: None,
            release_time_only_packages: None,
            ignore_missing_release_time: true,
            release_age_strict: true,
            trust_policy,
            trust_policy_exclude: None,
            trust_policy_ignore_after_secs: None,
            trust_policy_ignore_after_cutoff_unix: None,
            block_exotic_subdeps: true,
            skip_incompatible_platform: false,
            cached_metadata_reuse: true,
            package_extensions: None,
            preferred_versions: None,
            direct_preferred_versions: None,
            edge_preferred_versions: None,
            enforce_locked_versions: false,
            enforced_locked_versions_set: None,
            resolution_mode: ResolutionMode::Highest,
        }
    }

    #[cfg(test)]
    pub fn with_cutoff_unix_and_release_age_packages(
        minimum_release_age_secs: u64,
        cutoff_unix: i64,
        trust_policy: TrustPolicyMode,
        packages: impl IntoIterator<Item = CanonicalKey>,
    ) -> Self {
        Self {
            minimum_release_age_secs,
            cutoff_unix: (minimum_release_age_secs > 0).then_some(cutoff_unix),
            before_cutoff_nanos: None,
            before_cutoff_secs: None,
            minimum_release_age_exclude: HashSet::new(),
            minimum_release_age_packages: Some(packages.into_iter().collect()),
            release_age_kept_versions: None,
            release_time_only_packages: None,
            ignore_missing_release_time: true,
            release_age_strict: true,
            trust_policy,
            trust_policy_exclude: None,
            trust_policy_ignore_after_secs: None,
            trust_policy_ignore_after_cutoff_unix: None,
            block_exotic_subdeps: true,
            skip_incompatible_platform: false,
            cached_metadata_reuse: true,
            package_extensions: None,
            preferred_versions: None,
            direct_preferred_versions: None,
            edge_preferred_versions: None,
            enforce_locked_versions: false,
            enforced_locked_versions_set: None,
            resolution_mode: ResolutionMode::Highest,
        }
    }

    #[cfg(test)]
    pub fn with_cutoff_unix_and_release_age_excludes(
        minimum_release_age_secs: u64,
        cutoff_unix: i64,
        trust_policy: TrustPolicyMode,
        excludes: impl IntoIterator<Item = CanonicalKey>,
    ) -> Self {
        Self {
            minimum_release_age_secs,
            cutoff_unix: (minimum_release_age_secs > 0).then_some(cutoff_unix),
            before_cutoff_nanos: None,
            before_cutoff_secs: None,
            minimum_release_age_exclude: excludes.into_iter().map(Into::into).collect(),
            minimum_release_age_packages: None,
            release_age_kept_versions: None,
            release_time_only_packages: None,
            ignore_missing_release_time: true,
            release_age_strict: true,
            trust_policy,
            trust_policy_exclude: None,
            trust_policy_ignore_after_secs: None,
            trust_policy_ignore_after_cutoff_unix: None,
            block_exotic_subdeps: true,
            skip_incompatible_platform: false,
            cached_metadata_reuse: true,
            package_extensions: None,
            preferred_versions: None,
            direct_preferred_versions: None,
            edge_preferred_versions: None,
            enforce_locked_versions: false,
            enforced_locked_versions_set: None,
            resolution_mode: ResolutionMode::Highest,
        }
    }

    #[inline]
    pub fn minimum_release_age_secs(&self) -> u64 {
        self.minimum_release_age_secs
    }

    #[inline]
    pub fn release_age_active(&self) -> bool {
        self.cutoff_unix.is_some()
    }

    #[inline]
    pub fn before_cutoff_nanos(&self) -> Option<i128> {
        self.before_cutoff_nanos
    }

    #[inline]
    pub fn has_time_cutoff(&self) -> bool {
        self.cutoff_unix.is_some() || self.before_cutoff_nanos.is_some()
    }

    #[inline]
    pub fn release_age_cutoff_unix(&self) -> Option<i64> {
        self.cutoff_unix
    }

    /// Publish-time cutoff for Worker batch trimming. When `--before` has a
    /// sub-second component, rounds up to the next whole second so the Worker
    /// never trims a version published within the cutoff's second; client-side
    /// filtering still enforces nanosecond precision. When `--before` is
    /// combined with exclusions or direct-only `minimumReleaseAge`, falls back
    /// to the `--before` bound so the Worker never trims an allowed version.
    #[inline]
    pub fn effective_global_time_cutoff_unix(&self) -> Option<i64> {
        let before_worker_unix = self.before_cutoff_nanos.map(|nanos| {
            let secs = nanos.div_euclid(1_000_000_000) as i64;
            if nanos.rem_euclid(1_000_000_000) > 0 {
                secs.saturating_add(1)
            } else {
                secs
            }
        });
        if !self.release_age_strict {
            return before_worker_unix;
        }
        match (before_worker_unix, self.cutoff_unix) {
            (Some(before), Some(release_age))
                if self.minimum_release_age_packages.is_none()
                    && self.minimum_release_age_exclude.is_empty()
                    && self.release_age_kept_versions.is_none() =>
            {
                Some(before.min(release_age))
            }
            (Some(before), _) => Some(before),
            (None, Some(_)) if self.release_age_kept_versions.is_some() => None,
            (None, Some(release_age)) => Some(release_age),
            (None, None) => None,
        }
    }

    #[inline]
    pub fn time_cutoff_applies_to_package(&self, package: &CanonicalKey) -> bool {
        self.before_cutoff_nanos.is_some() || self.release_age_applies_to_package(package)
    }

    #[inline]
    fn release_age_times_cutoff_for_package(&self, package: &CanonicalKey) -> Option<i64> {
        if self.release_age_applies_to_package(package)
            || (self.cutoff_unix.is_some()
                && self
                    .release_time_only_packages
                    .as_ref()
                    .is_some_and(|packages| packages.contains(package))
                && !self.release_age_excluded(package))
        {
            self.cutoff_unix
        } else {
            None
        }
    }

    #[inline]
    pub fn release_age_excluded(&self, package: &CanonicalKey) -> bool {
        self.minimum_release_age_exclude
            .iter()
            .any(|exclude| exclude.matches(package, None))
    }

    #[inline]
    pub fn release_age_version_excluded(
        &self,
        package: &CanonicalKey,
        version: &NpmVersion,
    ) -> bool {
        self.release_age_keeps(package, version)
            || self
                .minimum_release_age_exclude
                .iter()
                .any(|exclude| exclude.matches(package, Some(version)))
    }

    /// Whether `version` was named to [`Self::with_release_age_kept_versions`].
    #[inline]
    pub fn release_age_keeps(&self, package: &CanonicalKey, version: &NpmVersion) -> bool {
        self.release_age_kept_versions
            .as_deref()
            .and_then(|kept| kept.get(package))
            .is_some_and(|versions| versions.contains(version))
    }

    #[inline]
    pub fn release_age_applies_to_package(&self, package: &CanonicalKey) -> bool {
        self.cutoff_unix.is_some()
            && !self.release_age_excluded(package)
            && self
                .minimum_release_age_packages
                .as_ref()
                .is_none_or(|packages| packages.contains(package))
    }

    /// How long ago a cached document of `package` may show the registry
    /// for it to still answer: the time since the release-age cutoff less a
    /// clock margin, capped at [`MAX_RELEASE_AGE_CACHE_WINDOW`]. A version
    /// the document lacks was published after that, so after the cutoff, and
    /// would be refused anyway. A takedown, deprecation or `latest` move still
    /// takes up to the window to reach installs, which the cap bounds. `None`
    /// where the age doesn't apply, where a version exclusion could admit a
    /// version younger than it, or where no time is left past the margin.
    pub fn cached_metadata_window(&self, package: &CanonicalKey) -> Option<Duration> {
        if !self.cached_metadata_reuse
            || !self.release_age_strict
            || !self.release_age_applies_to_package(package)
        {
            return None;
        }
        let cutoff_unix = self.cutoff_unix?;
        let version_excluded = self.minimum_release_age_exclude.iter().any(|exclusion| {
            matches!(exclusion, ReleaseAgeExclusion::Version { package: excluded, .. } if excluded == package)
        });
        let is_kept = self
            .release_age_kept_versions
            .as_deref()
            .is_some_and(|kept| kept.get(package).is_some());
        if version_excluded || is_kept {
            return None;
        }
        let since_cutoff = OffsetDateTime::now_utc()
            .unix_timestamp()
            .checked_sub(cutoff_unix)
            .and_then(|seconds| u64::try_from(seconds).ok())?;
        Duration::from_secs(since_cutoff)
            .min(MAX_RELEASE_AGE_CACHE_WINDOW)
            .checked_sub(RELEASE_AGE_CACHE_CLOCK_MARGIN)
            .filter(|window| !window.is_zero())
    }

    /// This policy with cached documents answering only within the
    /// registry's own cache lifetime, for callers that can't refresh a kept
    /// document's dist-tags.
    #[must_use]
    pub fn without_cached_metadata_reuse(mut self) -> Self {
        self.cached_metadata_reuse = false;
        self
    }

    /// Whether the resolver loads `package`'s release times: wherever `--before`
    /// or `minimumReleaseAge` applies, and for the packages a caller judges
    /// afterwards.
    #[inline]
    pub fn release_times_needed_for_package(&self, package: &CanonicalKey) -> bool {
        self.before_cutoff_nanos.is_some()
            || self.release_age_applies_to_package(package)
            || (self.cutoff_unix.is_some()
                && self
                    .release_time_only_packages
                    .as_ref()
                    .is_some_and(|packages| packages.contains(package))
                && !self.release_age_excluded(package))
    }

    #[inline]
    pub fn release_age_checks_all_packages(&self) -> bool {
        self.before_cutoff_nanos.is_some()
            || (self.cutoff_unix.is_some() && self.minimum_release_age_packages.is_none())
    }

    /// Return true when abbreviated metadata can hide release times needed by
    /// `--before` or `minimumReleaseAge`.
    pub fn metadata_may_need_release_times(
        &self,
        package: &CanonicalKey,
        modified: Option<&str>,
    ) -> bool {
        if self.before_cutoff_nanos.is_some() {
            return true;
        }
        let Some(cutoff_unix) = self.release_age_times_cutoff_for_package(package) else {
            return false;
        };
        let Some(modified) = modified else {
            return true;
        };
        parse_npm_time_unix(modified).is_none_or(|modified_unix| modified_unix > cutoff_unix)
    }

    #[inline]
    pub fn trust_policy(&self) -> TrustPolicyMode {
        self.trust_policy
    }

    #[inline]
    pub fn requires_trust_history(&self) -> bool {
        self.trust_policy.is_no_downgrade()
    }

    #[inline]
    pub fn has_trust_policy_excludes(&self) -> bool {
        self.trust_policy_exclude.is_some()
    }

    #[inline]
    pub fn trust_policy_excluded(&self, package: &CanonicalKey) -> bool {
        self.trust_policy_exclude
            .as_deref()
            .is_some_and(|set| set.matches_package(package))
    }

    #[inline]
    pub fn trust_policy_version_excluded(
        &self,
        package: &CanonicalKey,
        version: &NpmVersion,
    ) -> bool {
        self.trust_policy_exclude
            .as_deref()
            .is_some_and(|set| set.matches_version(package, version))
    }

    #[inline]
    pub fn trust_policy_applies_to_package(&self, package: &CanonicalKey) -> bool {
        self.trust_policy.is_no_downgrade() && !self.trust_policy_excluded(package)
    }

    #[inline]
    pub fn trust_policy_applies_to_version(
        &self,
        package: &CanonicalKey,
        version: &NpmVersion,
    ) -> bool {
        self.trust_policy.is_no_downgrade() && !self.trust_policy_version_excluded(package, version)
    }

    pub fn trust_policy_applies_to_published_version(
        &self,
        package: &CanonicalKey,
        version: &NpmVersion,
        published_at: Option<&str>,
    ) -> bool {
        if !self.trust_policy_applies_to_version(package, version) {
            return false;
        }
        if let Some(cutoff) = self.trust_policy_ignore_after_cutoff_unix
            && published_at
                .and_then(parse_npm_time_unix)
                .is_some_and(|published_unix| published_unix <= cutoff)
        {
            return false;
        }
        true
    }

    #[inline]
    pub fn trust_policy_ignore_after_secs(&self) -> Option<u64> {
        self.trust_policy_ignore_after_secs
    }

    #[inline]
    pub fn trust_policy_ignore_after_cutoff_unix(&self) -> Option<i64> {
        self.trust_policy_ignore_after_cutoff_unix
    }

    pub fn trust_policy_ignore_after_exempts_timestamp(&self, published_at: Option<&str>) -> bool {
        let Some(cutoff) = self.trust_policy_ignore_after_cutoff_unix else {
            return false;
        };
        published_at
            .and_then(parse_npm_time_unix)
            .is_some_and(|published_unix| published_unix <= cutoff)
    }

    #[inline]
    pub fn block_exotic_subdeps(&self) -> bool {
        self.block_exotic_subdeps
    }

    pub fn release_time_status(&self, published_at: Option<&str>) -> ReleaseTimeStatus {
        if !self.has_time_cutoff() {
            return ReleaseTimeStatus::Allowed;
        }
        self.release_time_status_from_str(published_at, self.cutoff_unix.is_some())
    }

    pub fn release_time_status_for_package(
        &self,
        package: &CanonicalKey,
        published_at: Option<&str>,
    ) -> ReleaseTimeStatus {
        let release_age_applies = self.release_age_applies_to_package(package);
        if self.before_cutoff_nanos.is_none() && !release_age_applies {
            return ReleaseTimeStatus::Allowed;
        }
        self.release_time_status_from_str(published_at, release_age_applies)
    }

    pub fn release_time_status_for_package_version(
        &self,
        package: &CanonicalKey,
        version: &NpmVersion,
        published_at: Option<&str>,
    ) -> ReleaseTimeStatus {
        let release_age_applies = self.release_age_applies_to_package(package)
            && !self.release_age_version_excluded(package, version);
        if self.before_cutoff_nanos.is_none() && !release_age_applies {
            return ReleaseTimeStatus::Allowed;
        }
        self.release_time_status_from_str(published_at, release_age_applies)
    }

    /// Evaluates `--before` (at nanosecond precision on exact-second ties) and
    /// `minimumReleaseAge` from a cached Unix-second timestamp plus optional raw
    /// RFC 3339 string.
    pub fn release_time_status_with_cached_and_raw(
        &self,
        published_unix: Option<i64>,
        published_raw: Option<&str>,
        release_age_applies: bool,
    ) -> ReleaseTimeStatus {
        let release_age_cutoff = release_age_applies.then_some(self.cutoff_unix).flatten();
        match (self.before_cutoff_nanos, release_age_cutoff) {
            (None, None) => ReleaseTimeStatus::Allowed,
            (Some(before_nanos), release_age_cutoff) => {
                let Some(pub_secs) = published_unix else {
                    return ReleaseTimeStatus::BeforeMissingTime;
                };
                let cutoff_secs = self
                    .before_cutoff_secs
                    .unwrap_or_else(|| before_nanos.div_euclid(1_000_000_000) as i64);
                if pub_secs > cutoff_secs {
                    return ReleaseTimeStatus::AfterBefore {
                        published_unix: pub_secs,
                    };
                }
                if pub_secs == cutoff_secs {
                    let Some(pub_nanos) = published_raw.and_then(parse_npm_time_nanos) else {
                        return ReleaseTimeStatus::BeforeMissingTime;
                    };
                    if pub_nanos > before_nanos {
                        return ReleaseTimeStatus::AfterBefore {
                            published_unix: pub_secs,
                        };
                    }
                }
                if let Some(age_cutoff) = release_age_cutoff
                    && pub_secs > age_cutoff
                {
                    return ReleaseTimeStatus::TooNew {
                        remaining_secs: (pub_secs - age_cutoff) as u64,
                    };
                }
                ReleaseTimeStatus::Allowed
            }
            (None, Some(age_cutoff)) => {
                let Some(pub_secs) = published_unix else {
                    return if self.ignore_missing_release_time {
                        ReleaseTimeStatus::Allowed
                    } else {
                        ReleaseTimeStatus::Missing
                    };
                };
                if pub_secs <= age_cutoff {
                    ReleaseTimeStatus::Allowed
                } else {
                    ReleaseTimeStatus::TooNew {
                        remaining_secs: (pub_secs - age_cutoff) as u64,
                    }
                }
            }
        }
    }

    fn release_time_status_from_str(
        &self,
        published_at: Option<&str>,
        release_age_applies: bool,
    ) -> ReleaseTimeStatus {
        let release_age_cutoff = release_age_applies.then_some(self.cutoff_unix).flatten();
        match (self.before_cutoff_nanos, release_age_cutoff) {
            (None, None) => ReleaseTimeStatus::Allowed,
            (Some(before_nanos), release_age_cutoff) => {
                let Some(pub_nanos) = published_at.and_then(parse_npm_time_nanos) else {
                    return ReleaseTimeStatus::BeforeMissingTime;
                };
                let pub_secs = pub_nanos.div_euclid(1_000_000_000) as i64;
                if pub_nanos > before_nanos {
                    return ReleaseTimeStatus::AfterBefore {
                        published_unix: pub_secs,
                    };
                }
                if let Some(age_cutoff) = release_age_cutoff
                    && pub_secs > age_cutoff
                {
                    return ReleaseTimeStatus::TooNew {
                        remaining_secs: (pub_secs - age_cutoff) as u64,
                    };
                }
                ReleaseTimeStatus::Allowed
            }
            (None, Some(age_cutoff)) => {
                let Some(pub_secs) = published_at.and_then(parse_npm_time_unix) else {
                    return if self.ignore_missing_release_time {
                        ReleaseTimeStatus::Allowed
                    } else {
                        ReleaseTimeStatus::Missing
                    };
                };
                if pub_secs <= age_cutoff {
                    ReleaseTimeStatus::Allowed
                } else {
                    ReleaseTimeStatus::TooNew {
                        remaining_secs: (pub_secs - age_cutoff) as u64,
                    }
                }
            }
        }
    }

    pub(crate) fn metadata_modified_after_cutoff_for_package(
        &self,
        package: &CanonicalKey,
        modified: Option<&str>,
        modified_unix: Option<i64>,
    ) -> bool {
        if self.before_cutoff_nanos.is_some() {
            return true;
        }
        let Some(cutoff_unix) = self.release_age_times_cutoff_for_package(package) else {
            return false;
        };
        if modified.is_none() {
            return true;
        }
        modified_unix.is_none_or(|modified_unix| modified_unix > cutoff_unix)
    }

    pub fn metadata_modified_before_or_at_cutoff_for_package(
        &self,
        package: &CanonicalKey,
        modified: Option<&str>,
        modified_unix: Option<i64>,
    ) -> bool {
        if self.before_cutoff_nanos.is_some() {
            return false;
        }
        if !self.release_age_applies_to_package(package) {
            return false;
        }
        let Some(cutoff_unix) = self.cutoff_unix else {
            return false;
        };
        if modified.is_none() {
            return false;
        }
        modified_unix.is_some_and(|modified_unix| modified_unix <= cutoff_unix)
    }

    pub fn publish_time_evidence_for_cached(
        &self,
        info: &crate::CachedPackageInfo,
        version: &str,
    ) -> PublishTimeEvidence {
        if let Some(raw) = info.published_at(version)
            && parse_npm_time_unix(raw).is_some()
        {
            return PublishTimeEvidence::Timestamp(raw.to_owned());
        }
        if info.has_any_version_release_time() {
            return PublishTimeEvidence::MissingTimestamp;
        }
        if !info.release_times_predate_packument
            && self.before_cutoff_nanos.is_none()
            && let Some(cutoff_unix) = self.cutoff_unix
            && info.modified.is_some()
            && info
                .modified_unix
                .is_some_and(|modified_unix| modified_unix <= cutoff_unix)
        {
            return PublishTimeEvidence::OldEnoughByModified;
        }
        PublishTimeEvidence::MissingTimestamp
    }

    pub fn publish_time_evidence_from_release_times(
        &self,
        rt: &lpm_registry::ReleaseTimeMetadata,
        version: &str,
        expected_modified: Option<&str>,
    ) -> PublishTimeEvidence {
        if let Some(raw) = rt.time.get(version)
            && parse_npm_time_unix(raw).is_some()
        {
            return PublishTimeEvidence::Timestamp(raw.clone());
        }
        let has_per_version_times = rt
            .time
            .keys()
            .any(|key| key != "created" && key != "modified");
        if has_per_version_times {
            return PublishTimeEvidence::MissingTimestamp;
        }
        let Some(modified) = rt.time.get("modified").map(String::as_str) else {
            return PublishTimeEvidence::MissingTimestamp;
        };
        let Some(modified_unix) = parse_npm_time_unix(modified) else {
            return PublishTimeEvidence::MissingTimestamp;
        };
        if let Some(expected) = expected_modified {
            let Some(expected_unix) = parse_npm_time_unix(expected) else {
                return PublishTimeEvidence::MissingTimestamp;
            };
            if modified_unix < expected_unix {
                return PublishTimeEvidence::MissingTimestamp;
            }
        }
        if self.before_cutoff_nanos.is_none()
            && let Some(cutoff_unix) = self.cutoff_unix
            && modified_unix <= cutoff_unix
        {
            return PublishTimeEvidence::OldEnoughByModified;
        }
        PublishTimeEvidence::MissingTimestamp
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum PublishTimeEvidence {
    Timestamp(String),
    OldEnoughByModified,
    #[default]
    MissingTimestamp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseTimeStatus {
    Allowed,
    Missing,
    TooNew { remaining_secs: u64 },
    AfterBefore { published_unix: i64 },
    BeforeMissingTime,
}

const _: () = assert!(std::mem::size_of::<ReleaseTimeStatus>() <= 16);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TrustEvidence {
    TrustedPublisher,
    StagedPublish,
}

impl TrustEvidence {
    #[inline]
    pub fn label(self) -> &'static str {
        match self {
            Self::TrustedPublisher => "trusted publisher",
            Self::StagedPublish => "staged publish approval",
        }
    }
}

#[inline]
fn parse_2_digits(b0: u8, b1: u8) -> Option<u8> {
    if b0.is_ascii_digit() && b1.is_ascii_digit() {
        Some((b0 - b'0') * 10 + (b1 - b'0'))
    } else {
        None
    }
}

#[inline]
fn parse_4_digits(b: &[u8]) -> Option<i64> {
    let hi = i64::from(parse_2_digits(b[0], b[1])?);
    let lo = i64::from(parse_2_digits(b[2], b[3])?);
    Some(hi * 100 + lo)
}

#[inline]
fn days_from_civil(year: i64, month: u8, day: u8) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Fast path for UTC RFC 3339 timestamps (`YYYY-MM-DDTHH:MM:SS(.frac)?Z`),
/// falling back to `time`'s full RFC 3339 parser for offsets or exotic forms.
fn parse_utc_rfc3339_fast(input: &str) -> Option<i64> {
    let b = input.as_bytes();
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let tail = &b[19..];
    match tail {
        [b'Z'] => {}
        [b'.', frac @ .., b'Z']
            if !frac.is_empty() && frac.len() <= 9 && frac.iter().all(u8::is_ascii_digit) => {}
        _ => return None,
    }
    let year = parse_4_digits(&b[0..4])?;
    let month = parse_2_digits(b[5], b[6])?;
    let day = parse_2_digits(b[8], b[9])?;
    let hour = parse_2_digits(b[11], b[12])?;
    let minute = parse_2_digits(b[14], b[15])?;
    let second = parse_2_digits(b[17], b[18])?;
    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if day == 0 || day > max_day {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))
}

pub fn parse_npm_time_unix(input: &str) -> Option<i64> {
    if let Some(ts) = parse_utc_rfc3339_fast(input) {
        return Some(ts);
    }
    OffsetDateTime::parse(input, &Rfc3339)
        .ok()
        .map(|dt| dt.unix_timestamp())
}

pub fn parse_npm_time_nanos(input: &str) -> Option<i128> {
    OffsetDateTime::parse(input, &Rfc3339)
        .ok()
        .map(|dt| dt.unix_timestamp_nanos())
}

/// Parses a `--before` / `LPM_BEFORE` cutoff timestamp to exact UTC nanoseconds.
///
/// Accepts either a calendar date `YYYY-MM-DD` (interpreted as UTC start of day
/// `00:00:00Z`) or a full RFC 3339 timestamp with an explicit timezone offset
/// (`Z` or `±HH:MM`). Naive datetimes without a timezone offset are rejected.
pub fn parse_before_cutoff_nanos(input: &str) -> Result<i128, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(
            "empty --before timestamp; expected YYYY-MM-DD or RFC 3339 with timezone offset (e.g. 2026-01-01T00:00:00Z)"
                .to_string(),
        );
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() == 10 && bytes[4] == b'-' && bytes[7] == b'-' {
        if !bytes[..4].iter().all(u8::is_ascii_digit)
            || !bytes[5..7].iter().all(u8::is_ascii_digit)
            || !bytes[8..10].iter().all(u8::is_ascii_digit)
        {
            return Err(format!(
                "invalid --before date '{trimmed}'; expected YYYY-MM-DD or RFC 3339 with timezone offset"
            ));
        }
        let year: i32 = trimmed[0..4]
            .parse()
            .map_err(|_| format!("invalid year in --before date '{trimmed}'"))?;
        let month_num: u8 = trimmed[5..7]
            .parse()
            .map_err(|_| format!("invalid month in --before date '{trimmed}'"))?;
        let day: u8 = trimmed[8..10]
            .parse()
            .map_err(|_| format!("invalid day in --before date '{trimmed}'"))?;
        let month = Month::try_from(month_num)
            .map_err(|_| format!("invalid month in --before date '{trimmed}'"))?;
        let date = Date::from_calendar_date(year, month, day)
            .map_err(|_| format!("invalid calendar date in --before '{trimmed}'"))?;
        let dt = date
            .with_hms(0, 0, 0)
            .map_err(|_| format!("invalid time for --before date '{trimmed}'"))?
            .assume_utc();
        return Ok(dt.unix_timestamp_nanos());
    }
    if !trimmed.contains(['T', 't']) {
        return Err(format!(
            "invalid --before timestamp '{trimmed}'; expected YYYY-MM-DD or RFC 3339 with 'T' separator and timezone offset (e.g. 2026-01-01T00:00:00Z)"
        ));
    }
    OffsetDateTime::parse(trimmed, &Rfc3339)
        .map(|dt| dt.unix_timestamp_nanos())
        .map_err(|_| {
            format!(
                "invalid --before timestamp '{trimmed}'; expected YYYY-MM-DD or RFC 3339 with explicit timezone offset (e.g. 2026-01-01T00:00:00Z)"
            )
        })
}

/// Formats a Unix-second timestamp as a canonical UTC RFC 3339 string.
pub fn format_before_cutoff_rfc3339(unix: i64) -> String {
    OffsetDateTime::from_unix_timestamp(unix).map_or_else(
        |_| unix.to_string(),
        |dt| {
            format!(
                "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
                dt.year(),
                u8::from(dt.month()),
                dt.day(),
                dt.hour(),
                dt.minute(),
                dt.second()
            )
        },
    )
}

/// Formats a nanosecond UTC timestamp as a canonical RFC 3339 string, preserving
/// fractional seconds when non-zero.
pub fn format_before_cutoff_nanos_rfc3339(nanos: i128) -> String {
    OffsetDateTime::from_unix_timestamp_nanos(nanos).map_or_else(
        |_| nanos.to_string(),
        |dt| {
            let subsec = dt.nanosecond();
            if subsec == 0 {
                format!(
                    "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
                    dt.year(),
                    u8::from(dt.month()),
                    dt.day(),
                    dt.hour(),
                    dt.minute(),
                    dt.second()
                )
            } else {
                let frac_full = format!("{subsec:09}");
                let frac = frac_full.trim_end_matches('0');
                format!(
                    "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{frac}Z",
                    dt.year(),
                    u8::from(dt.month()),
                    dt.day(),
                    dt.hour(),
                    dt.minute(),
                    dt.second()
                )
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_release_age_reference_produces_a_stable_cutoff() {
        let policy = ResolverPolicy::new_with_release_age_excludes_at_unix(
            600,
            TrustPolicyMode::Off,
            [],
            2_000,
        );

        assert_eq!(policy.release_age_cutoff_unix(), Some(1_400));
    }

    #[test]
    fn explicit_direct_scope_reference_keeps_package_selection_importer_local() {
        let included = CanonicalKey::npm("included");
        let policy = ResolverPolicy::new_with_release_age_excludes_and_packages_at_unix(
            600,
            TrustPolicyMode::Off,
            [],
            [included.clone()],
            2_000,
        );

        assert!(policy.release_age_applies_to_package(&included));
        assert!(!policy.release_age_applies_to_package(&CanonicalKey::npm("transitive")));
    }

    fn direct_scope_importer(packages: &[&str]) -> ResolverPolicy {
        ResolverPolicy::new_with_release_age_excludes_and_packages_at_unix(
            600,
            TrustPolicyMode::Off,
            [ReleaseAgeExclusion::Package(CanonicalKey::npm("excluded"))],
            packages.iter().map(|name| CanonicalKey::npm(name)),
            2_000,
        )
    }

    #[test]
    fn workspace_union_under_direct_scope_enforces_no_age_but_loads_every_importers_direct_release_times()
     {
        let importers = [
            direct_scope_importer(&["first-direct", "excluded"]),
            direct_scope_importer(&["second-direct"]),
        ];
        let union = importers[0].for_workspace_union(&importers);

        for name in ["first-direct", "second-direct"] {
            let package = CanonicalKey::npm(name);
            assert!(!union.release_age_applies_to_package(&package), "{name}");
            assert!(union.release_times_needed_for_package(&package), "{name}");
        }
        for name in ["transitive", "excluded"] {
            assert!(
                !union.release_times_needed_for_package(&CanonicalKey::npm(name)),
                "{name}"
            );
        }
        assert_eq!(
            union.workspace_resolution_key(),
            importers[0].workspace_resolution_key()
        );
    }

    #[test]
    fn workspace_union_under_all_scope_keeps_enforcing_the_age_everywhere() {
        let importer = ResolverPolicy::new_with_release_age_excludes_at_unix(
            600,
            TrustPolicyMode::Off,
            [],
            2_000,
        );
        let union = importer.for_workspace_union(std::slice::from_ref(&importer));
        let package = CanonicalKey::npm("anything");

        assert!(union.release_age_applies_to_package(&package));
        assert!(union.release_times_needed_for_package(&package));
    }

    #[test]
    fn release_times_are_needed_only_where_the_age_applies_without_a_workspace_union() {
        let importer = direct_scope_importer(&["direct"]);

        assert!(importer.release_times_needed_for_package(&CanonicalKey::npm("direct")));
        assert!(!importer.release_times_needed_for_package(&CanonicalKey::npm("transitive")));
        assert!(
            !ResolverPolicy::default()
                .release_times_needed_for_package(&CanonicalKey::npm("direct"))
        );
    }

    #[test]
    fn cached_metadata_window_matches_the_release_age_up_to_a_day_where_the_age_applies() {
        let direct = CanonicalKey::npm("direct");
        let hour = ResolverPolicy::new_with_release_age_excludes_and_packages(
            3_600,
            TrustPolicyMode::Off,
            [],
            [direct.clone()],
        );
        let week =
            ResolverPolicy::new_with_release_age_excludes(7 * 86_400, TrustPolicyMode::Off, []);

        let hour_window = hour.cached_metadata_window(&direct).unwrap();
        assert!(
            (Duration::from_secs(3_290)..=Duration::from_secs(3_300)).contains(&hour_window),
            "{hour_window:?}"
        );
        assert_eq!(
            hour.cached_metadata_window(&CanonicalKey::npm("transitive")),
            None
        );
        assert_eq!(
            week.cached_metadata_window(&direct),
            Some(MAX_RELEASE_AGE_CACHE_WINDOW - RELEASE_AGE_CACHE_CLOCK_MARGIN)
        );
        assert_eq!(
            ResolverPolicy::default().cached_metadata_window(&direct),
            None
        );
        assert_eq!(
            week.without_cached_metadata_reuse()
                .cached_metadata_window(&direct),
            None
        );
        let minutes = ResolverPolicy::new_with_release_age_excludes(200, TrustPolicyMode::Off, []);
        assert_eq!(
            minutes.cached_metadata_window(&direct),
            None,
            "no room past the clock margin"
        );
    }

    #[test]
    fn cached_metadata_window_never_reaches_past_the_release_age_cutoff() {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let package = CanonicalKey::npm("pkg");
        let future_cutoff =
            ResolverPolicy::with_cutoff_unix(86_400, now + 60, TrustPolicyMode::Off);
        let recent_cutoff =
            ResolverPolicy::with_cutoff_unix(86_400, now - 1_800, TrustPolicyMode::Off);

        assert_eq!(future_cutoff.cached_metadata_window(&package), None);
        let window = recent_cutoff.cached_metadata_window(&package).unwrap();
        assert!(window <= Duration::from_secs(1_500), "{window:?}");
    }

    #[test]
    fn cached_metadata_window_is_off_for_a_package_an_exclusion_names() {
        let version_excluded: ReleaseAgeExclusion = "pinned@1.2.3".parse().unwrap();
        let policy = ResolverPolicy::new_with_release_age_excludes_at_unix(
            86_400,
            TrustPolicyMode::Off,
            [
                version_excluded,
                ReleaseAgeExclusion::Package(CanonicalKey::npm("excluded")),
            ],
            1_000_000,
        );

        assert_eq!(
            policy.cached_metadata_window(&CanonicalKey::npm("pinned")),
            None
        );
        assert_eq!(
            policy.cached_metadata_window(&CanonicalKey::npm("excluded")),
            None
        );
        assert!(
            policy
                .cached_metadata_window(&CanonicalKey::npm("other"))
                .is_some()
        );
    }

    #[test]
    fn exact_version_exclusion_matches_only_its_package_release() {
        let exclusion: ReleaseAgeExclusion = "@scope/pkg@1.2.3"
            .parse()
            .expect("valid exact-version exclusion");
        let package = CanonicalKey::npm("@scope/pkg");
        let selected = NpmVersion::parse("1.2.3").expect("valid selected version");
        let other = NpmVersion::parse("1.2.4").expect("valid other version");

        assert!(exclusion.matches(&package, Some(&selected)));
        assert!(!exclusion.matches(&package, Some(&other)));
    }

    #[test]
    fn scoped_wildcard_exclusion_matches_packages_only_inside_the_scope() {
        let exclusion: ReleaseAgeExclusion =
            "@scope/*".parse().expect("valid scoped wildcard exclusion");

        assert!(exclusion.matches(&CanonicalKey::npm("@scope/pkg"), None));
        assert!(!exclusion.matches(&CanonicalKey::npm("@other/pkg"), None));
    }

    #[test]
    fn version_exclusion_rejects_a_range_selector() {
        let error = "pkg@^1.2.3"
            .parse::<ReleaseAgeExclusion>()
            .expect_err("release-age exclusions must identify one exact release");

        assert!(error.contains("exact semantic version"), "got: {error}");
    }

    #[test]
    fn resolution_mode_parses_highest_and_lowest_direct_and_rejects_unsupported_values() {
        assert_eq!(ResolutionMode::default(), ResolutionMode::Highest);
        assert_eq!(
            ResolutionMode::parse_str("highest").unwrap(),
            ResolutionMode::Highest
        );
        assert_eq!(
            ResolutionMode::parse_str(" LOWEST-DIRECT ").unwrap(),
            ResolutionMode::LowestDirect
        );
        let time_based_err = ResolutionMode::parse_str("time-based").unwrap_err();
        assert!(time_based_err.contains("not yet supported"));
        assert!(ResolutionMode::parse_str("bogus").is_err());

        let highest_key = ResolverPolicy::default().workspace_resolution_key();
        let lowest_key = ResolverPolicy::default()
            .with_resolution_mode(ResolutionMode::LowestDirect)
            .workspace_resolution_key();
        assert_ne!(highest_key, lowest_key);
    }

    #[test]
    fn parse_before_cutoff_accepts_calendar_dates_and_rfc3339_and_rejects_naive_or_invalid() {
        let midnight = 1_767_225_600_i128 * 1_000_000_000;
        assert_eq!(parse_before_cutoff_nanos("2026-01-01").unwrap(), midnight);
        assert_eq!(
            parse_before_cutoff_nanos("2026-01-01T00:00:00Z").unwrap(),
            midnight
        );
        assert_eq!(
            parse_before_cutoff_nanos("2026-01-01T02:00:00+02:00").unwrap(),
            midnight
        );
        assert_eq!(
            parse_before_cutoff_nanos("2026-01-01T00:00:00.250Z").unwrap(),
            midnight + 250_000_000
        );
        assert_eq!(
            format_before_cutoff_nanos_rfc3339(midnight),
            "2026-01-01T00:00:00Z"
        );
        assert_eq!(
            format_before_cutoff_nanos_rfc3339(midnight + 250_000_000),
            "2026-01-01T00:00:00.25Z"
        );
        assert!(parse_before_cutoff_nanos("").is_err());
        assert!(parse_before_cutoff_nanos("2026-02-30").is_err());
        assert!(parse_before_cutoff_nanos("2026-01-01T12:00:00").is_err());
        assert!(parse_before_cutoff_nanos("2026-01-01 12:00:00Z").is_err());
        assert!(parse_before_cutoff_nanos("yesterday").is_err());
    }

    #[test]
    fn before_cutoff_applies_universally_enforces_subsecond_precision_and_composes_with_release_age()
     {
        let excluded = CanonicalKey::npm("excluded");
        let transitive = CanonicalKey::npm("transitive");
        let direct = CanonicalKey::npm("direct");
        let before = parse_before_cutoff_nanos("2026-01-01T00:00:00Z").unwrap();
        let before_secs = (before / 1_000_000_000) as i64;
        let release_age_ref = before_secs + 86_400;
        let policy = ResolverPolicy::new_with_release_age_excludes_and_packages_at_unix(
            3_600,
            TrustPolicyMode::Off,
            [ReleaseAgeExclusion::Package(excluded.clone())],
            [direct.clone()],
            release_age_ref,
        )
        .with_before_cutoff_nanos(Some(before));

        assert!(policy.release_times_needed_for_package(&excluded));
        assert!(policy.release_times_needed_for_package(&transitive));
        assert!(policy.release_age_checks_all_packages());

        assert_eq!(
            policy.release_time_status_for_package(&excluded, None),
            ReleaseTimeStatus::BeforeMissingTime
        );
        assert_eq!(
            policy.release_time_status_for_package(&transitive, Some("2026-01-01T00:00:00.001Z")),
            ReleaseTimeStatus::AfterBefore {
                published_unix: before_secs,
            }
        );
        assert_eq!(
            policy.release_time_status_for_package(&transitive, Some("2026-01-01T00:00:01Z")),
            ReleaseTimeStatus::AfterBefore {
                published_unix: before_secs + 1,
            }
        );
        assert_eq!(
            policy.release_time_status_for_package(&transitive, Some("2026-01-01T00:00:00.000Z")),
            ReleaseTimeStatus::Allowed
        );

        let stricter_age = ResolverPolicy::new_with_release_age_excludes_at_unix(
            86_400,
            TrustPolicyMode::Off,
            [],
            before_secs + 3_600,
        )
        .with_before_cutoff_nanos(Some(before));
        assert!(matches!(
            stricter_age.release_time_status_for_package(&direct, Some("2025-12-31T23:00:00Z")),
            ReleaseTimeStatus::TooNew { .. }
        ));
        assert_ne!(
            ResolverPolicy::default().workspace_resolution_key(),
            ResolverPolicy::default()
                .with_before_cutoff_nanos(Some(before))
                .workspace_resolution_key()
        );

        let subsec_before = parse_before_cutoff_nanos("2026-01-01T00:00:00.250Z").unwrap();
        let whole_policy = ResolverPolicy::default().with_before_cutoff_nanos(Some(before));
        let subsec_policy = ResolverPolicy::default().with_before_cutoff_nanos(Some(subsec_before));
        assert_eq!(
            whole_policy.effective_global_time_cutoff_unix(),
            Some(before_secs)
        );
        assert_eq!(
            subsec_policy.effective_global_time_cutoff_unix(),
            Some(before_secs + 1)
        );
    }

    #[test]
    fn fast_utc_timestamp_parser_matches_rfc3339_across_leap_years_and_offsets() {
        let cases = [
            "1970-01-01T00:00:00Z",
            "1970-01-01T00:00:00.000Z",
            "2000-02-29T23:59:59.999Z",
            "2024-02-29T12:34:56.123456789Z",
            "2026-12-17T04:50:12.5Z",
            "1900-02-28T00:00:00Z",
            "1900-02-29T00:00:00Z",
            "2023-02-29T00:00:00Z",
            "2100-02-29T00:00:00Z",
            "2024-06-15T10:20:30+02:00",
            "2024-06-15T10:20:30-05:30",
            "2024-06-15t10:20:30z",
            "2024-13-01T00:00:00Z",
            "2024-00-01T00:00:00Z",
            "2024-04-31T00:00:00Z",
            "2024-04-01T24:00:00Z",
            "not-a-timestamp",
        ];
        for input in cases {
            let expected = OffsetDateTime::parse(input, &Rfc3339)
                .ok()
                .map(|dt| dt.unix_timestamp());
            assert_eq!(
                parse_npm_time_unix(input),
                expected,
                "mismatch for timestamp {input:?}"
            );
        }
    }

    #[test]
    fn release_times_with_populated_versions_or_stale_modified_do_not_claim_old_enough_by_modified()
    {
        let policy = ResolverPolicy::new(86_400, TrustPolicyMode::Off);
        let populated_missing_version = lpm_registry::ReleaseTimeMetadata {
            name: Some("pkg".to_string()),
            time: std::collections::HashMap::from([
                (
                    "created".to_string(),
                    "2020-01-01T00:00:00.000Z".to_string(),
                ),
                (
                    "modified".to_string(),
                    "2024-01-01T00:00:00.000Z".to_string(),
                ),
                ("1.0.0".to_string(), "2024-01-01T00:00:00.000Z".to_string()),
            ]),
            versions: None,
        };
        assert_eq!(
            policy.publish_time_evidence_from_release_times(
                &populated_missing_version,
                "1.1.0",
                None
            ),
            PublishTimeEvidence::MissingTimestamp,
            "version omitted from a populated time map must remain MissingTimestamp"
        );
        assert_eq!(
            policy.publish_time_evidence_from_release_times(
                &populated_missing_version,
                "1.0.0",
                None
            ),
            PublishTimeEvidence::Timestamp("2024-01-01T00:00:00.000Z".to_string())
        );

        let modified_only = lpm_registry::ReleaseTimeMetadata {
            name: Some("pkg".to_string()),
            time: std::collections::HashMap::from([(
                "modified".to_string(),
                "2024-01-01T00:00:00.000Z".to_string(),
            )]),
            versions: None,
        };
        assert_eq!(
            policy.publish_time_evidence_from_release_times(
                &modified_only,
                "1.0.0",
                Some("2025-01-01T00:00:00.000Z")
            ),
            PublishTimeEvidence::MissingTimestamp,
            "stale release-time modified predating packument modified must remain MissingTimestamp"
        );
        assert_eq!(
            policy.publish_time_evidence_from_release_times(
                &modified_only,
                "1.0.0",
                Some("2024-01-01T00:00:00.000Z")
            ),
            PublishTimeEvidence::OldEnoughByModified
        );
        assert_eq!(
            policy.publish_time_evidence_from_release_times(
                &modified_only,
                "1.0.0",
                Some("not-a-timestamp")
            ),
            PublishTimeEvidence::MissingTimestamp,
            "unparseable expected_modified must fail closed"
        );
    }

    #[test]
    fn partial_cached_release_time_map_fails_closed_while_abbreviated_old_modified_passes() {
        let mut policy = ResolverPolicy::new(86_400, TrustPolicyMode::Off);
        policy.ignore_missing_release_time = false;
        let canonical = CanonicalKey::from_dep_name("partial-pkg");

        // Partial cached release-time map: old `modified`, `"1.0.0"` dated, `"2.0.0"` omitted,
        // even with `release_metadata_complete = false`.
        let partial_metadata: lpm_registry::PackageMetadata =
            serde_json::from_value(serde_json::json!({
                "name": "partial-pkg",
                "modified": "2024-01-01T00:00:00.000Z",
                "dist-tags": { "latest": "2.0.0" },
                "time": {
                    "modified": "2024-01-01T00:00:00.000Z",
                    "1.0.0": "2024-01-01T00:00:00.000Z"
                },
                "versions": {
                    "1.0.0": { "name": "partial-pkg", "version": "1.0.0" },
                    "2.0.0": { "name": "partial-pkg", "version": "2.0.0" }
                }
            }))
            .unwrap();
        let mut partial_info =
            crate::provider::parse_full_metadata_to_cache_info(&partial_metadata);
        partial_info.release_metadata_complete = false;
        assert!(partial_info.has_any_version_release_time());
        assert_eq!(
            policy.publish_time_evidence_for_cached(&partial_info, "2.0.0"),
            PublishTimeEvidence::MissingTimestamp,
            "omitted version in partial cached time map must remain MissingTimestamp"
        );
        assert_eq!(
            crate::provider::release_age_status_for_version_unprofiled(
                &canonical,
                &partial_info,
                &NpmVersion::parse("2.0.0").unwrap(),
                &policy,
            ),
            ReleaseTimeStatus::Missing,
            "resolver release-age status must agree and treat omitted version as Missing"
        );

        // Genuine abbreviated packument: no per-version dates, old `modified`.
        let abbr_metadata: lpm_registry::PackageMetadata =
            serde_json::from_value(serde_json::json!({
                "name": "partial-pkg",
                "modified": "2024-01-01T00:00:00.000Z",
                "dist-tags": { "latest": "2.0.0" },
                "versions": {
                    "2.0.0": { "name": "partial-pkg", "version": "2.0.0" }
                }
            }))
            .unwrap();
        let abbr_info = crate::provider::parse_full_metadata_to_cache_info(&abbr_metadata);
        assert!(!abbr_info.has_any_version_release_time());
        assert_eq!(
            policy.publish_time_evidence_for_cached(&abbr_info, "2.0.0"),
            PublishTimeEvidence::OldEnoughByModified
        );
        assert_eq!(
            crate::provider::release_age_status_for_version_unprofiled(
                &canonical,
                &abbr_info,
                &NpmVersion::parse("2.0.0").unwrap(),
                &policy,
            ),
            ReleaseTimeStatus::Allowed
        );

        let disjoint_time_metadata: lpm_registry::PackageMetadata =
            serde_json::from_value(serde_json::json!({
                "name": "partial-pkg",
                "modified": "2024-01-01T00:00:00.000Z",
                "dist-tags": { "latest": "2.0.0" },
                "time": {
                    "modified": "2024-01-01T00:00:00.000Z",
                    "1.0.0": "2024-01-01T00:00:00.000Z"
                },
                "versions": {
                    "2.0.0": { "name": "partial-pkg", "version": "2.0.0" }
                }
            }))
            .unwrap();
        let disjoint_info =
            crate::provider::parse_full_metadata_to_cache_info(&disjoint_time_metadata);
        assert!(
            disjoint_info.has_any_version_release_time(),
            "raw time entry for 1.0.0 must set has_any_version_release_time even when versions only lists 2.0.0"
        );
        assert_eq!(
            policy.publish_time_evidence_for_cached(&disjoint_info, "2.0.0"),
            PublishTimeEvidence::MissingTimestamp
        );

        let mut encoded = Vec::new();
        disjoint_info.encode_snapshot(&mut encoded);
        let decoded = crate::CachedPackageInfo::decode_snapshot(&encoded)
            .expect("projection decode must succeed");
        assert!(
            decoded.has_any_version_release_time(),
            "projection serialization must preserve has_any_version_release_time"
        );
        assert_eq!(
            policy.publish_time_evidence_for_cached(&decoded, "2.0.0"),
            PublishTimeEvidence::MissingTimestamp
        );

        let merged = crate::provider::merge_cached_package_info(&abbr_info, &disjoint_info);
        assert!(
            merged.has_any_version_release_time(),
            "cache merge must preserve has_any_version_release_time"
        );
        assert_eq!(
            policy.publish_time_evidence_for_cached(&merged, "2.0.0"),
            PublishTimeEvidence::MissingTimestamp
        );

        let mut kept_disjoint = disjoint_info.clone();
        kept_disjoint.expired_within_release_age_window = true;
        for merged_kept in [
            crate::provider::merge_cached_package_info(&abbr_info, &kept_disjoint),
            crate::provider::merge_cached_package_info(&kept_disjoint, &abbr_info),
        ] {
            assert!(
                merged_kept.has_any_version_release_time(),
                "current_list_with_kept_overlays must preserve has_any_version_release_time in both merge orders"
            );
            assert_eq!(
                policy.publish_time_evidence_for_cached(&merged_kept, "2.0.0"),
                PublishTimeEvidence::MissingTimestamp
            );
        }
    }
}
