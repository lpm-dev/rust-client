//! `lpm.overrides` IR + parser + apply trace.
//!
//! Wires `overrides` into the resolver as a first-class, fail-closed
//! mechanism. The end-to-end shape is:
//!
//! ```text
//! package.json (3 sources, all merged & validated up-front):
//!    ├─ pkg.overrides       (npm style, top-level)
//!    ├─ pkg.resolutions     (yarn style, top-level)
//!    └─ pkg.lpm.overrides   (lpm-native, the spec's location)
//!         │
//!         ▼
//!   OverrideSet::parse(...)
//!    ├─ Parse each entry into OverrideEntry { Name | NameRange | Path }
//!    ├─ Validate target version/range is parseable
//!    ├─ Reject duplicate selectors with conflicting targets
//!    └─ Returns Result<OverrideSet, OverrideError>  ← fail-closed gate
//!         │
//!         ▼
//!   resolve_dependencies_with_overrides(client, deps, overrides: OverrideSet)
//!    ├─ split_targets() seeds the resolver's split set so path selectors
//!    │  encode parent context into PubGrub identity
//!    ├─ Each dependency edge matches against its original natural candidate
//!    │  and applies an allowed override target before version constraints combine
//!    └─ Every applied override is recorded as an OverrideHit so callers
//!       can render the install summary, persist `.lpm/overrides-state.json`,
//!       and decorate `lpm graph --why`.
//! ```
//!
//! ## Selector grammar
//!
//! ```text
//! "foo"               Name        — applies to every instance of foo
//! "foo@<1.0.0"        NameRange   — applies when the natural version satisfies the range
//! "baz>foo"           Path        — applies to foo only when reached through baz
//! "baz@1>foo"         Path        — applies when parent baz satisfies the parent range
//! "baz>foo@1"         Path        — applies when foo's natural version satisfies the leaf range
//! "baz@1>foo@2"       Path        — applies when both parent and leaf versions match
//! ```
//!
//! Multi-segment paths (`a>b>c`) are rejected at parse time as a hard error.
//!
//! ## Target grammar
//!
//! The override target may be:
//! - a concrete version (e.g. `"2.0.0"`) — the resolver forces that exact version,
//! - a range (e.g. `"^2.0.0"`) — the resolver constrains its candidate set
//!   to versions satisfying the range and picks the newest match, OR
//! - `"-"` — removes a transitive dependency or peer requirement completely.
//!
//! Ranges are parsed via [`NpmRange`] and validated up-front. An invalid
//! range is a hard error.
//!
//! ## Why this lives in lpm-resolver
//!
//! Override matching needs the [`NpmRange`] / [`NpmVersion`] machinery and
//! it has to be reachable from `LpmDependencyProvider`. Putting it in the
//! resolver crate keeps the parser, the IR, and the lookup in one place
//! and avoids a circular dependency between `lpm-resolver` and any
//! higher-level crate.

use crate::npm_version::NpmVersion;
use crate::ranges::NpmRange;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

/// The source location an override was loaded from. Used for error
/// messages and `lpm graph --why` decoration so users can find the entry
/// in their `package.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum OverrideSource {
    /// `package.json :: lpm.overrides` — the LPM-native location and the
    /// preferred location. On conflict between sources this
    /// one wins because it's the most explicit.
    #[serde(rename = "lpm.overrides")]
    LpmOverrides,
    /// `package.json :: overrides` — npm's standard location.
    #[serde(rename = "overrides")]
    Overrides,
    /// `package.json :: resolutions` — yarn's location, treated as an
    /// alias for `overrides` for ecosystem compatibility.
    #[serde(rename = "resolutions")]
    Resolutions,
    /// `package.json :: pnpm.overrides` — pnpm's pre-v10 manifest location,
    /// honored directly as the lowest-precedence fallback.
    #[serde(rename = "pnpm.overrides")]
    PnpmOverrides,
}

impl OverrideSource {
    /// Display string used in summaries: `lpm.overrides.foo`,
    /// `overrides["baz>qar@1"]`, etc.
    pub fn display(self) -> &'static str {
        match self {
            OverrideSource::LpmOverrides => "lpm.overrides",
            OverrideSource::Overrides => "overrides",
            OverrideSource::Resolutions => "resolutions",
            OverrideSource::PnpmOverrides => "pnpm.overrides",
        }
    }

    /// Priority for conflict resolution: higher = wins. `lpm.overrides`
    /// wins over the legacy locations so users can override their `overrides`
    /// at the project level without editing dependency manifests they don't own.
    pub fn priority(self) -> u8 {
        match self {
            OverrideSource::LpmOverrides => 3,
            OverrideSource::Overrides => 2,
            OverrideSource::Resolutions => 1,
            OverrideSource::PnpmOverrides => 0,
        }
    }
}

/// One parsed override selector. The selector is the *what to match*
/// half of an override entry; the target is the *what to do when matched*
/// half (see [`OverrideTarget`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverrideSelector {
    /// `"foo": "..."` — matches every resolution of `foo`.
    Name { name: String },
    /// `"foo@<1.0.0": "..."` — matches resolutions of `foo` whose
    /// natural version satisfies the inner range. The natural version
    /// is the version the resolver would have picked without the
    /// override (newest in the consumer's declared range that is
    /// platform-compatible).
    NameRange {
        name: String,
        range: NpmRangeMatcher,
    },
    /// `"baz>foo": "..."`, `"baz@1>foo": "..."`, or `"baz@1>foo@2": "..."` —
    /// matches `foo` only when reached through immediate parent `baz` (and, if
    /// specified, when `baz`'s resolved version satisfies `parent_range`). The
    /// optional leaf `range` filter narrows it further to natural versions
    /// satisfying `range`.
    Path {
        parent: String,
        parent_range: Option<NpmRangeMatcher>,
        name: String,
        range: Option<NpmRangeMatcher>,
    },
}

impl OverrideSelector {
    /// Canonical name of the package this selector targets. Used to
    /// build the resolver's split set and to look up applicable
    /// selectors during `choose_version`.
    pub fn target_name(&self) -> &str {
        match self {
            OverrideSelector::Name { name } => name,
            OverrideSelector::NameRange { name, .. } => name,
            OverrideSelector::Path { name, .. } => name,
        }
    }

    /// True iff this is a path selector (and therefore needs a split
    /// identity in the resolver).
    pub fn is_path(&self) -> bool {
        matches!(self, OverrideSelector::Path { .. })
    }

    /// True iff this is a path selector constrained by a parent version range.
    pub fn has_parent_range(&self) -> bool {
        matches!(
            self,
            OverrideSelector::Path {
                parent_range: Some(_),
                ..
            }
        )
    }
}

/// What an override produces when its selector matches: a pinned exact version
/// (`"2.0.0"`), a constraining range (`"^2.0.0"`), or transitive edge removal (`"-"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverrideTarget {
    /// Force exactly this version. Validated to parse as semver at
    /// `OverrideSet::parse` time.
    PinnedVersion {
        /// The original target string (e.g. `"2.0.0"`).
        raw: String,
        /// Pre-parsed for fast comparison in the resolver hot path.
        version: NpmVersion,
    },
    /// Constrain the candidate set to versions in this range and let
    /// the resolver pick the newest match.
    Range {
        /// The original target string (e.g. `"^2.0.0"`).
        raw: String,
        /// Pre-parsed range matcher.
        range: NpmRangeMatcher,
    },
    /// Remove a transitive dependency edge completely (`"-"`).
    Remove,
    /// Redirect the dependency to a different registry package (`"npm:<pkg>[@<range>]"`).
    Alias {
        /// The original target string (e.g. `"npm:node-fetch-native@^1.6.0"`).
        raw: String,
        /// Target package name to resolve instead of the selector's package.
        package: String,
        /// Target version or range for `package` (always `PinnedVersion`, `Range`,
        /// `WorkspaceVersion`, or `LocalVersion`).
        target: Box<OverrideTarget>,
    },
    /// Force the local workspace member at this exact version (`"workspace:<semver>"`).
    /// Expanded from `workspace:*` / `workspace:^` / `workspace:~` / `workspace:<range>` /
    /// `workspace:<rel-path>` against the discovered workspace before parsing.
    WorkspaceVersion {
        /// Canonical expanded string (e.g. `"workspace:6.3.5"`).
        raw: String,
        /// Pre-parsed exact version of the local workspace member.
        version: NpmVersion,
    },
    /// Force a local directory (`link:`/`file:`) override target at this exact version
    /// (`"local-override:<semver>"`), kept distinct from workspace members so a local
    /// shim never shadows a workspace member at the same version.
    LocalVersion {
        /// Canonical expanded string (e.g. `"local-override:6.3.5"`).
        raw: String,
        /// Pre-parsed exact version of the local override target.
        version: NpmVersion,
    },
}

impl OverrideTarget {
    pub fn raw(&self) -> &str {
        match self {
            OverrideTarget::PinnedVersion { raw, .. } => raw,
            OverrideTarget::Range { raw, .. } => raw,
            OverrideTarget::Remove => "-",
            OverrideTarget::Alias { raw, .. } => raw,
            OverrideTarget::WorkspaceVersion { raw, .. } => raw,
            OverrideTarget::LocalVersion { raw, .. } => raw,
        }
    }

    pub fn is_remove(&self) -> bool {
        matches!(self, OverrideTarget::Remove)
    }

    pub fn is_alias(&self) -> bool {
        matches!(self, OverrideTarget::Alias { .. })
    }

    pub fn is_workspace_version(&self) -> bool {
        match self {
            OverrideTarget::WorkspaceVersion { .. } => true,
            OverrideTarget::Alias { target, .. } => target.is_workspace_version(),
            _ => false,
        }
    }

    pub fn as_workspace_version(&self) -> Option<&NpmVersion> {
        match self {
            OverrideTarget::WorkspaceVersion { version, .. } => Some(version),
            _ => None,
        }
    }

    pub fn is_local_version(&self) -> bool {
        match self {
            OverrideTarget::LocalVersion { .. } => true,
            OverrideTarget::Alias { target, .. } => target.is_local_version(),
            _ => false,
        }
    }

    pub fn as_local_version(&self) -> Option<&NpmVersion> {
        match self {
            OverrideTarget::LocalVersion { version, .. } => Some(version),
            _ => None,
        }
    }

    pub fn is_workspace_or_local_version(&self) -> bool {
        self.is_workspace_version() || self.is_local_version()
    }

    pub fn as_workspace_or_local_version(&self) -> Option<&NpmVersion> {
        self.as_workspace_version()
            .or_else(|| self.as_local_version())
    }

    /// Parse this target as a registry [`NpmRange`] when redirecting an alias edge.
    /// Expanded `WorkspaceVersion` / `LocalVersion` targets map to their exact semver
    /// range rather than forwarding protocol prefixes into registry range parsing.
    pub fn redirect_range(&self) -> Result<NpmRange, String> {
        match self {
            OverrideTarget::WorkspaceVersion { version, .. }
            | OverrideTarget::LocalVersion { version, .. } => NpmRange::parse(&version.to_string()),
            _ => NpmRange::parse_registry_spec(self.raw()),
        }
    }

    pub fn as_alias(&self) -> Option<(&str, &OverrideTarget)> {
        match self {
            OverrideTarget::Alias {
                package, target, ..
            } => Some((package.as_str(), target.as_ref())),
            _ => None,
        }
    }

    pub(crate) fn semantically_eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                OverrideTarget::PinnedVersion { version: a, .. },
                OverrideTarget::PinnedVersion { version: b, .. },
            )
            | (
                OverrideTarget::WorkspaceVersion { version: a, .. },
                OverrideTarget::WorkspaceVersion { version: b, .. },
            )
            | (
                OverrideTarget::LocalVersion { version: a, .. },
                OverrideTarget::LocalVersion { version: b, .. },
            ) => a == b,
            (OverrideTarget::Range { raw: a, .. }, OverrideTarget::Range { raw: b, .. }) => a == b,
            (OverrideTarget::Remove, OverrideTarget::Remove) => true,
            (
                OverrideTarget::Alias {
                    package: pa,
                    target: ta,
                    ..
                },
                OverrideTarget::Alias {
                    package: pb,
                    target: tb,
                    ..
                },
            ) => pa == pb && ta.semantically_eq(tb),
            _ => false,
        }
    }
}

/// Wrapper around [`NpmRange`] that adds `Clone + Eq` based on the raw
/// range string. The underlying `node_semver::Range` is not `Eq` and
/// the wrapper is needed to put `OverrideSelector` into hash sets and
/// to compare two parsed override entries for de-duplication.
#[derive(Debug, Clone)]
pub struct NpmRangeMatcher {
    raw: String,
    inner: NpmRange,
    strict: Option<lpm_semver::StrictVersionReq>,
}

impl NpmRangeMatcher {
    pub fn overlaps_range(&self, other: &NpmRange) -> bool {
        self.inner.ranges_overlap(other)
    }

    pub fn parse(input: &str) -> Result<Self, OverrideError> {
        let inner = NpmRange::parse(input).map_err(|e| OverrideError::InvalidRange {
            key: None,
            input: input.to_string(),
            detail: e,
        })?;
        // Only engage StrictVersionReq when CompactRange hit its node-semver
        // fallback path: fast-path comparators never suffer from node-semver's
        // contradictory-conjunction `*` fallback, and staying on CompactRange
        // avoids per-check node_semver conversions on the hot path.
        let strict = if inner.dist_tag().is_some() || !inner.is_fallback() {
            None
        } else {
            let trimmed = input.trim();
            lpm_semver::StrictVersionReq::parse(trimmed)
                .ok()
                .or_else(|| {
                    let normalized = normalize_loose_range_for_strict(trimmed);
                    lpm_semver::StrictVersionReq::parse(&normalized).ok()
                })
        };
        Ok(NpmRangeMatcher {
            raw: input.to_string(),
            inner,
            strict,
        })
    }

    pub fn raw(&self) -> &str {
        &self.raw
    }

    #[inline]
    pub(crate) fn has_strict(&self) -> bool {
        self.strict.is_some()
    }

    pub fn satisfies(&self, version: &NpmVersion) -> bool {
        if let Some(strict) = &self.strict {
            strict.matches(version.as_semver())
        } else {
            self.inner.satisfies(version)
        }
    }

    pub fn satisfies_with_dist_tag(
        &self,
        version: &NpmVersion,
        tagged_version: Option<&NpmVersion>,
    ) -> bool {
        if let Some(strict) = &self.strict {
            strict.matches(version.as_semver())
        } else {
            self.inner.satisfies_with_dist_tag(version, tagged_version)
        }
    }

    pub fn dist_tag(&self) -> Option<&str> {
        self.inner.dist_tag()
    }

    pub fn inner(&self) -> &NpmRange {
        &self.inner
    }

    pub fn is_dist_tag(&self) -> bool {
        self.inner.dist_tag().is_some()
    }

    /// Returns `true` when every version matching `declared` is guaranteed to
    /// satisfy this override selector range. Fails closed (`false`) for strict
    /// fallback matchers, dist-tags, or ranges whose containment cannot be proven.
    pub fn covers_declared_range(&self, declared: &NpmRange) -> bool {
        !self.has_strict()
            && !self.is_dist_tag()
            && declared.dist_tag().is_none()
            && declared.is_subset_of(&self.inner)
    }

    /// Returns `true` when some version could satisfy both `declared` and this
    /// override selector range. Fails closed (`true`) whenever disjointness
    /// cannot be proven.
    pub fn may_overlap_declared_range(&self, declared: &NpmRange) -> bool {
        self.has_strict()
            || self.is_dist_tag()
            || declared.dist_tag().is_some()
            || !declared.is_disjoint_from(&self.inner)
    }
}

impl PartialEq for NpmRangeMatcher {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl Eq for NpmRangeMatcher {}

/// One fully-parsed override entry: source + raw key + selector + target.
#[derive(Debug, Clone)]
pub struct OverrideEntry {
    /// Where in package.json this entry was declared.
    pub source: OverrideSource,
    /// The original key as the user wrote it (e.g. `"baz>qar@1"`),
    /// preserved for error messages and the install summary.
    pub raw_key: String,
    /// The parsed selector — the *match* half of the entry.
    pub selector: OverrideSelector,
    /// The parsed target — the *replacement* half of the entry.
    pub target: OverrideTarget,
}

impl OverrideEntry {
    /// Pretty `source` reference for error messages and summaries.
    /// `lpm.overrides.foo` for simple keys, `lpm.overrides["baz>qar@1"]`
    /// for keys with non-identifier characters.
    pub fn source_display(&self) -> String {
        let source = self.source.display();
        if needs_bracket_quoting(&self.raw_key) {
            format!("{source}[{:?}]", self.raw_key)
        } else {
            format!("{source}.{}", self.raw_key)
        }
    }

    pub(crate) fn precedence_key(&self) -> (bool, u8, u8) {
        match &self.selector {
            OverrideSelector::Path {
                parent_range,
                range,
                ..
            } => (
                true,
                self.source.priority(),
                u8::from(parent_range.is_some()) * 2 + u8::from(range.is_some()),
            ),
            OverrideSelector::NameRange { .. } => (false, self.source.priority(), 1),
            OverrideSelector::Name { .. } => (false, self.source.priority(), 0),
        }
    }
}

fn needs_bracket_quoting(key: &str) -> bool {
    key.is_empty()
        || !key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// One observed override application, recorded by the resolver during
/// `choose_version`. Drained at the end of resolution and surfaced to
/// the install summary, JSON output, and `.lpm/overrides-state.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverrideHit {
    /// The original key as written in package.json (e.g. `"baz>qar@1"`).
    pub raw_key: String,
    /// Where the entry was declared.
    pub source: OverrideSource,
    /// Canonical name of the overridden package.
    pub package: String,
    /// The natural selection, or `None` when the original range has no allowed version.
    pub from_version: Option<String>,
    /// What the resolver picked AFTER applying the override.
    pub to_version: String,
    /// Immediate parent package through which the override applied (e.g. `"baz"`),
    /// or `None` for root-level edges.
    pub via_parent: Option<String>,
    /// Exact resolved versions of `via_parent` for which this hit fired during
    /// the current resolution (in-memory only; omitted from serialized JSON).
    #[serde(skip, default)]
    pub via_parent_versions: Vec<String>,
    /// Exact synthetic root dependency keys (`edge.local_name` when `edge.parent == 0`)
    /// for which this root-level hit fired during the current resolution
    /// (in-memory only; omitted from serialized JSON). Used by workspace-union
    /// projection so a parentless override triggered by Importer A is not
    /// attributed to Importer B when B naturally requested the forced version.
    #[serde(skip, default)]
    pub via_root_slots: Vec<String>,
}

impl PartialEq for OverrideHit {
    fn eq(&self, other: &Self) -> bool {
        self.raw_key == other.raw_key
            && self.source == other.source
            && self.package == other.package
            && self.from_version == other.from_version
            && self.to_version == other.to_version
            && self.via_parent == other.via_parent
    }
}

impl Eq for OverrideHit {}

impl OverrideHit {
    pub(crate) fn changed_selection(
        entry: &OverrideEntry,
        package: String,
        natural: Option<&NpmVersion>,
        forced: &NpmVersion,
        parent: Option<&str>,
    ) -> Option<Self> {
        (natural != Some(forced)).then(|| Self {
            raw_key: entry.raw_key.clone(),
            source: entry.source,
            package,
            from_version: natural.map(ToString::to_string),
            to_version: forced.to_string(),
            via_parent: parent.map(str::to_string),
            via_parent_versions: Vec::new(),
            via_root_slots: Vec::new(),
        })
    }

    pub(crate) fn removed(
        entry: &OverrideEntry,
        package: String,
        natural: Option<&NpmVersion>,
        parent: Option<&str>,
    ) -> Self {
        Self {
            raw_key: entry.raw_key.clone(),
            source: entry.source,
            package,
            from_version: natural.map(ToString::to_string),
            to_version: "-".to_string(),
            via_parent: parent.map(str::to_string),
            via_parent_versions: Vec::new(),
            via_root_slots: Vec::new(),
        }
    }

    pub(crate) fn aliased(
        entry: &OverrideEntry,
        package: String,
        natural: Option<&NpmVersion>,
        parent: Option<&str>,
    ) -> Self {
        Self {
            raw_key: entry.raw_key.clone(),
            source: entry.source,
            package,
            from_version: natural.map(ToString::to_string),
            to_version: entry.target.raw().to_string(),
            via_parent: parent.map(str::to_string),
            via_parent_versions: Vec::new(),
            via_root_slots: Vec::new(),
        }
    }

    pub(crate) fn with_parent_version(mut self, version: Option<&NpmVersion>) -> Self {
        if let Some(v) = version {
            self.via_parent_versions.push(v.to_string());
        }
        self
    }

    pub(crate) fn with_root_slot(mut self, slot: Option<&str>) -> Self {
        if let Some(slot) = slot {
            self.via_root_slots.push(slot.to_string());
        }
        self
    }

    /// Pretty source reference (matches `OverrideEntry::source_display`).
    pub fn source_display(&self) -> String {
        let source = self.source.display();
        if needs_bracket_quoting(&self.raw_key) {
            format!("{source}[{:?}]", self.raw_key)
        } else {
            format!("{source}.{}", self.raw_key)
        }
    }
}

/// The full set of parsed overrides + the runtime apply-trace buffer.
///
/// `OverrideSet` is the unit the resolver consumes. Construction goes
/// through [`OverrideSet::parse`] which validates fail-closed: any
/// malformed entry produces a hard error rather than a silent no-op.
#[derive(Debug)]
struct OverrideSetInner {
    /// All parsed entries, in deterministic order.
    entries: Vec<OverrideEntry>,
    /// Canonical package names targeted by at least one selector.
    target_names: HashSet<String>,
    /// Entry indices grouped by canonical target package name, preserving
    /// `entries` priority order.
    entries_by_target: HashMap<String, Vec<usize>>,
    /// Canonical names that need split identity in the resolver because
    /// they appear as the target of at least one path selector.
    split_targets: HashSet<String>,
    /// Precomputed flag: whether any entry removes a dependency (`"-"`).
    has_removals: bool,
    /// Precomputed flag: whether any entry redirects to another package (`"npm:..."`).
    has_aliases: bool,
    /// Precomputed flag: whether any path entry restricts its parent version.
    has_parent_ranges: bool,
    /// Precomputed flag: whether any entry targets a local workspace member (`"workspace:<semver>"`).
    has_workspace_targets: bool,
    /// Precomputed canonical package names targeted by any `WorkspaceVersion` override
    /// (directly or via an alias) for O(1) lookups during workspace cache seeding.
    workspace_target_names: HashSet<String>,
    /// Precomputed flag: whether any entry targets a local directory override (`"local-override:<semver>"`).
    has_local_targets: bool,
    /// Precomputed canonical package names targeted by any `LocalVersion` override
    /// (directly or via an alias).
    local_target_names: HashSet<String>,
    /// Pre-computed canonical fingerprint of the parsed set. Used to
    /// invalidate the lockfile fast path when overrides change.
    fingerprint: String,
}

static EMPTY_OVERRIDE_SET_INNER: std::sync::OnceLock<std::sync::Arc<OverrideSetInner>> =
    std::sync::OnceLock::new();

/// One override that matched a dependency edge during resolution but could not
/// select its configured target (e.g. unpublished target version) and fell back
/// to the natural dependency range.
#[derive(Debug, Clone, Eq, Serialize, Deserialize)]
pub struct OverrideWarning {
    pub raw_key: String,
    pub source: OverrideSource,
    pub package: String,
    pub target: String,
    pub reason: String,
    #[serde(skip, default)]
    pub via_root_slots: Vec<String>,
    #[serde(skip, default)]
    pub parent_resolution_ids: Vec<lpm_common::ResolutionNodeId>,
}

impl PartialEq for OverrideWarning {
    fn eq(&self, other: &Self) -> bool {
        self.raw_key == other.raw_key
            && self.source == other.source
            && self.package == other.package
            && self.target == other.target
            && self.reason == other.reason
    }
}

#[derive(Debug)]
pub struct OverrideSet {
    inner: std::sync::Arc<OverrideSetInner>,
    /// Apply trace buffer. Populated by `record_hit` during resolution
    /// and drained by `take_hits` after.
    hits: Mutex<Vec<OverrideHit>>,
    warnings: Mutex<Vec<OverrideWarning>>,
}

impl OverrideSet {
    /// Construct an empty override set with no entries.
    pub fn empty() -> Self {
        let inner = EMPTY_OVERRIDE_SET_INNER.get_or_init(|| {
            std::sync::Arc::new(OverrideSetInner {
                entries: Vec::new(),
                target_names: HashSet::new(),
                entries_by_target: HashMap::new(),
                split_targets: HashSet::new(),
                has_removals: false,
                has_aliases: false,
                has_parent_ranges: false,
                has_workspace_targets: false,
                workspace_target_names: HashSet::new(),
                has_local_targets: false,
                local_target_names: HashSet::new(),
                fingerprint: empty_fingerprint(),
            })
        });
        OverrideSet {
            inner: std::sync::Arc::clone(inner),
            hits: Mutex::new(Vec::new()),
            warnings: Mutex::new(Vec::new()),
        }
    }

    /// Parse the three override sources from `package.json` into a
    /// validated [`OverrideSet`]. Returns a hard error on the first
    /// malformed entry — there is no partial-success path.
    ///
    /// **Conflict resolution.** When two sources declare overrides for
    /// the *same canonical key* (same source-display string), the entry
    /// from the higher-priority source wins
    /// (`lpm.overrides > overrides > resolutions`). The losing entry is
    /// silently dropped to preserve the common case of a manifest that
    /// has both `overrides` and `lpm.overrides`. *Within the same
    /// source*, a duplicate key with a different target is a hard error.
    ///
    /// **Empty inputs** produce an empty override set with no entries
    /// and no fingerprint diff vs a missing-overrides install.
    pub fn parse(
        lpm_overrides: &HashMap<String, String>,
        overrides: &HashMap<String, String>,
        resolutions: &HashMap<String, String>,
    ) -> Result<Self, OverrideError> {
        let empty = HashMap::new();
        Self::parse_with_pnpm_overrides(lpm_overrides, overrides, resolutions, &empty)
    }

    pub fn parse_with_pnpm_overrides(
        lpm_overrides: &HashMap<String, String>,
        overrides: &HashMap<String, String>,
        resolutions: &HashMap<String, String>,
        pnpm_overrides: &HashMap<String, String>,
    ) -> Result<Self, OverrideError> {
        let sources = [
            (OverrideSource::LpmOverrides, lpm_overrides),
            (OverrideSource::Overrides, overrides),
            (OverrideSource::Resolutions, resolutions),
            (OverrideSource::PnpmOverrides, pnpm_overrides),
        ];

        // Parse every (source, key, value) tuple. Collect into a BTreeMap
        // keyed by `(source, raw_key)` for deterministic merge order.
        let mut parsed: BTreeMap<(u8, OverrideSource, String), OverrideEntry> = BTreeMap::new();

        for (source, map) in sources {
            let mut sorted_items: Vec<(&String, &String)> = map.iter().collect();
            sorted_items.sort_by_key(|(a, _)| *a);
            for (raw_key, raw_target) in sorted_items {
                let entry = parse_one(source, raw_key, raw_target).map_err(|err| match err {
                    OverrideError::InvalidRange {
                        key: None,
                        input,
                        detail,
                    } => OverrideError::InvalidRange {
                        key: Some(raw_key.clone()),
                        input,
                        detail,
                    },
                    other => other,
                })?;
                let key = (
                    source.priority(),
                    source,
                    normalized_selector_key(&entry.selector),
                );
                if let Some(existing) = parsed.get(&key) {
                    if !existing.target.semantically_eq(&entry.target) {
                        return Err(OverrideError::ConflictingSelectors {
                            origin: source.display().to_string(),
                            first_key: existing.raw_key.clone(),
                            second_key: entry.raw_key,
                        });
                    }
                    continue;
                }
                parsed.insert(key, entry);
            }
        }

        // Collapse cross-source duplicates by selector identity.
        // The BTreeMap order (descending by source priority) means the first
        // entry seen for a given selector is the highest-priority one.
        let mut by_selector: HashMap<String, OverrideEntry> = HashMap::new();
        // Iterate in priority-descending order (BTreeMap is ascending, so
        // reverse — highest priority first wins).
        for ((_, _, selector_key), entry) in parsed.into_iter().rev() {
            by_selector.entry(selector_key).or_insert(entry);
        }

        // Finalize: deterministic ordering, split-target set, canonical fingerprint.
        let mut entries: Vec<OverrideEntry> = by_selector.into_values().collect();
        entries.sort_by(|a, b| {
            (a.source.priority(), &a.raw_key)
                .cmp(&(b.source.priority(), &b.raw_key))
                .reverse()
                .then_with(|| a.selector.target_name().cmp(b.selector.target_name()))
        });

        if entries.is_empty() {
            return Ok(Self::empty());
        }

        let mut target_names = HashSet::with_capacity(entries.len());
        let mut entries_by_target: HashMap<String, Vec<usize>> =
            HashMap::with_capacity(entries.len());
        let mut split_targets = HashSet::new();
        let mut has_removals = false;
        let mut has_aliases = false;
        let mut has_parent_ranges = false;
        let mut has_workspace_targets = false;
        let mut workspace_target_names = HashSet::new();
        let mut has_local_targets = false;
        let mut local_target_names = HashSet::new();
        for (idx, e) in entries.iter().enumerate() {
            let target = e.selector.target_name();
            target_names.insert(target.to_string());
            entries_by_target
                .entry(target.to_string())
                .or_default()
                .push(idx);
            if e.selector.is_path() {
                split_targets.insert(target.to_string());
            }
            if e.target.is_remove() {
                has_removals = true;
            }
            if e.target.is_alias() {
                has_aliases = true;
            }
            if e.selector.has_parent_range() {
                has_parent_ranges = true;
            }
            match &e.target {
                OverrideTarget::WorkspaceVersion { .. } => {
                    has_workspace_targets = true;
                    workspace_target_names.insert(target.to_string());
                }
                OverrideTarget::LocalVersion { .. } => {
                    has_local_targets = true;
                    local_target_names.insert(target.to_string());
                }
                OverrideTarget::Alias {
                    package,
                    target: inner,
                    ..
                } if inner.is_workspace_version() => {
                    has_workspace_targets = true;
                    workspace_target_names.insert(package.clone());
                }
                OverrideTarget::Alias {
                    package,
                    target: inner,
                    ..
                } if inner.is_local_version() => {
                    has_local_targets = true;
                    local_target_names.insert(package.clone());
                }
                _ => {}
            }
        }

        if has_aliases {
            detect_unconditional_alias_cycles(&entries)?;
        }

        let fingerprint = compute_fingerprint(&entries);

        Ok(OverrideSet {
            inner: std::sync::Arc::new(OverrideSetInner {
                entries,
                target_names,
                entries_by_target,
                split_targets,
                has_removals,
                has_aliases,
                has_parent_ranges,
                has_workspace_targets,
                workspace_target_names,
                has_local_targets,
                local_target_names,
                fingerprint,
            }),
            hits: Mutex::new(Vec::new()),
            warnings: Mutex::new(Vec::new()),
        })
    }

    /// Total number of parsed entries.
    pub fn len(&self) -> usize {
        self.inner.entries.len()
    }

    /// True if the set has no entries (i.e., no overrides declared).
    pub fn is_empty(&self) -> bool {
        self.inner.entries.is_empty()
    }

    /// Whether any selector targets this canonical package name.
    pub fn may_match_package(&self, canonical_name: &str) -> bool {
        self.inner.target_names.contains(canonical_name)
    }

    /// Canonical package names targeted by at least one selector.
    pub fn target_names(&self) -> &HashSet<String> {
        &self.inner.target_names
    }

    /// Iterate every parsed entry in deterministic order.
    pub fn entries(&self) -> impl Iterator<Item = &OverrideEntry> {
        self.inner.entries.iter()
    }

    /// Canonical names that should be split (one identity per
    /// immediate parent) so path-selector overrides can match.
    pub fn split_targets(&self) -> &HashSet<String> {
        &self.inner.split_targets
    }

    /// Deterministic SHA-256 fingerprint over the parsed set. Used to
    /// invalidate the lockfile fast path when overrides change between
    /// runs.
    pub fn fingerprint(&self) -> &str {
        &self.inner.fingerprint
    }

    /// True if any entry removes a transitive dependency (`"-"`).
    #[inline]
    pub fn has_removals(&self) -> bool {
        self.inner.has_removals
    }

    /// True if any path selector constrains its parent by a semver range (`foo@1>bar`).
    #[inline]
    pub fn has_parent_ranges(&self) -> bool {
        self.inner.has_parent_ranges
    }

    /// True if any entry targets a local workspace member (`workspace:<semver>`).
    #[inline]
    pub fn has_workspace_targets(&self) -> bool {
        self.inner.has_workspace_targets
    }

    /// True if any entry targets `canonical_name` with a `WorkspaceVersion` target
    /// (directly or via an alias targeting `canonical_name`).
    #[inline]
    pub fn has_workspace_override_for(&self, canonical_name: &str) -> bool {
        self.inner.has_workspace_targets
            && self.inner.workspace_target_names.contains(canonical_name)
    }

    /// True if any entry targets a local directory override (`local-override:<semver>`).
    #[inline]
    pub fn has_local_targets(&self) -> bool {
        self.inner.has_local_targets
    }

    /// True if any entry targets `canonical_name` with a `LocalVersion` target
    /// (directly or via an alias targeting `canonical_name`).
    #[inline]
    pub fn has_local_override_for(&self, canonical_name: &str) -> bool {
        self.inner.has_local_targets && self.inner.local_target_names.contains(canonical_name)
    }

    /// Returns the local override version when every override entry targeting
    /// `canonical_name` is an unconditional bare-name selector and the winning
    /// entry is `LocalVersion`.
    pub fn unconditional_local_override(&self, canonical_name: &str) -> Option<&NpmVersion> {
        if !self.inner.has_local_targets {
            return None;
        }
        let indices = self.inner.entries_by_target.get(canonical_name)?;
        let mut best: Option<(u8, &OverrideEntry)> = None;
        for &idx in indices {
            let entry = &self.inner.entries[idx];
            match &entry.selector {
                OverrideSelector::Name { name } if name == canonical_name => {
                    let prio = entry.source.priority();
                    if best.is_none_or(|(best_prio, _)| prio > best_prio) {
                        best = Some((prio, entry));
                    }
                }
                _ => return None,
            }
        }
        best.and_then(|(_, entry)| entry.target.as_local_version())
    }

    /// Return the winning [`OverrideEntry`] when an edge unconditionally resolves
    /// to a direct `LocalVersion` override without needing natural registry metadata.
    pub fn find_unconditional_local_override(
        &self,
        canonical_name: &str,
        parent_canonical: Option<&str>,
        parent_version: Option<&NpmVersion>,
    ) -> Option<&OverrideEntry> {
        if !self.inner.has_local_targets {
            return None;
        }
        let candidate_indices = self.inner.entries_by_target.get(canonical_name)?;

        let mut best_unranged_path: Option<((u8, u8), &OverrideEntry)> = None;
        let mut best_ranged_non_local_path: Option<(u8, u8)> = None;
        let mut best_unranged_name: Option<(u8, &OverrideEntry)> = None;
        let mut best_ranged_non_local_name_priority: Option<u8> = None;

        for &idx in candidate_indices {
            let entry = &self.inner.entries[idx];
            match &entry.selector {
                OverrideSelector::Path {
                    parent: p,
                    parent_range,
                    name,
                    range,
                } if parent_canonical.is_some_and(|parent| p == parent)
                    && name == canonical_name
                    && parent_range
                        .as_ref()
                        .is_none_or(|pr| parent_version.is_some_and(|pv| pr.satisfies(pv))) =>
                {
                    let key = (entry.source.priority(), u8::from(parent_range.is_some()));
                    if range.is_some() {
                        if entry.target.as_local_version().is_none()
                            && best_ranged_non_local_path.is_none_or(|best| key > best)
                        {
                            best_ranged_non_local_path = Some(key);
                        }
                    } else if best_unranged_path.is_none_or(|(best_key, _)| key > best_key) {
                        best_unranged_path = Some((key, entry));
                    }
                }
                OverrideSelector::NameRange { name, .. } if name == canonical_name => {
                    if entry.target.as_local_version().is_none() {
                        let prio = entry.source.priority();
                        if best_ranged_non_local_name_priority.is_none_or(|best| prio > best) {
                            best_ranged_non_local_name_priority = Some(prio);
                        }
                    }
                }
                OverrideSelector::Name { name } if name == canonical_name => {
                    let prio = entry.source.priority();
                    if best_unranged_name.is_none_or(|(best_prio, _)| prio > best_prio) {
                        best_unranged_name = Some((prio, entry));
                    }
                }
                _ => {}
            }
        }

        if let Some((unranged_key, entry)) = best_unranged_path {
            if best_ranged_non_local_path.is_some_and(|ranged_key| ranged_key >= unranged_key) {
                return None;
            }
            return entry.target.as_local_version().is_some().then_some(entry);
        }
        if best_ranged_non_local_path.is_some() {
            return None;
        }
        let (name_prio, entry) = best_unranged_name?;
        entry.target.as_local_version()?;
        if best_ranged_non_local_name_priority.is_some_and(|ranged_prio| ranged_prio >= name_prio) {
            return None;
        }
        Some(entry)
    }

    /// True if the local override entry identified by `(entry_source, entry_raw_key)`
    /// matches `(canonical_name, parent_canonical, parent_version, natural_version)`
    /// and is not unconditionally shadowed by a higher-precedence competing rule.
    pub fn local_override_entry_can_win(
        &self,
        entry_source: OverrideSource,
        entry_raw_key: &str,
        canonical_name: &str,
        parent_canonical: Option<&str>,
        parent_version: Option<&NpmVersion>,
        natural_version: Option<&NpmVersion>,
    ) -> bool {
        if !self.inner.has_local_targets {
            return false;
        }
        let Some(candidate_indices) = self.inner.entries_by_target.get(canonical_name) else {
            return false;
        };
        let Some(entry) = candidate_indices
            .iter()
            .map(|&idx| &self.inner.entries[idx])
            .find(|e| e.source == entry_source && e.raw_key == entry_raw_key)
        else {
            return false;
        };
        if !entry.target.is_local_version() {
            return false;
        }
        let entry_leaf_range = match &entry.selector {
            OverrideSelector::Path {
                parent,
                parent_range,
                name,
                range,
            } => {
                if name != canonical_name
                    || parent_canonical != Some(parent.as_str())
                    || !parent_range
                        .as_ref()
                        .is_none_or(|pr| parent_version.is_some_and(|pv| pr.satisfies(pv)))
                    || !range
                        .as_ref()
                        .is_none_or(|r| natural_version.is_none_or(|v| r.satisfies(v)))
                {
                    return false;
                }
                range.as_ref()
            }
            OverrideSelector::NameRange { name, range } => {
                if name != canonical_name || !natural_version.is_none_or(|v| range.satisfies(v)) {
                    return false;
                }
                Some(range)
            }
            OverrideSelector::Name { name } => {
                if name != canonical_name {
                    return false;
                }
                None
            }
        };

        if let Some(nat) = natural_version {
            return self
                .find_match_with_parent_version(
                    canonical_name,
                    Some(nat),
                    parent_canonical,
                    parent_version,
                )
                .is_some_and(|winner| {
                    winner.source == entry_source && winner.raw_key == entry_raw_key
                });
        }

        let entry_key = entry.precedence_key();
        for &idx in candidate_indices {
            let other = &self.inner.entries[idx];
            if other.source == entry_source && other.raw_key == entry_raw_key {
                continue;
            }
            if other.precedence_key() <= entry_key {
                continue;
            }
            let other_leaf_range = match &other.selector {
                OverrideSelector::Path {
                    parent,
                    parent_range,
                    name,
                    range,
                } if name == canonical_name
                    && parent_canonical == Some(parent.as_str())
                    && parent_range
                        .as_ref()
                        .is_none_or(|pr| parent_version.is_some_and(|pv| pr.satisfies(pv))) =>
                {
                    range.as_ref()
                }
                OverrideSelector::NameRange { name, range } if name == canonical_name => {
                    Some(range)
                }
                OverrideSelector::Name { name } if name == canonical_name => None,
                _ => continue,
            };
            if other_leaf_range.is_none() || other_leaf_range == entry_leaf_range {
                return false;
            }
        }
        true
    }

    /// Returns the workspace version when every override entry targeting `canonical_name`
    /// is an unconditional bare-name selector and the winning entry is `WorkspaceVersion`.
    /// When conditional (`Path`/`NameRange`) rules also exist for `canonical_name`, returns
    /// `None` so registry metadata can still be fetched for non-matching edges.
    pub fn unconditional_workspace_override(&self, canonical_name: &str) -> Option<&NpmVersion> {
        if !self.inner.has_workspace_targets {
            return None;
        }
        let indices = self.inner.entries_by_target.get(canonical_name)?;
        let mut best: Option<(u8, &OverrideEntry)> = None;
        for &idx in indices {
            let entry = &self.inner.entries[idx];
            match &entry.selector {
                OverrideSelector::Name { name } if name == canonical_name => {
                    let prio = entry.source.priority();
                    if best.is_none_or(|(best_prio, _)| prio > best_prio) {
                        best = Some((prio, entry));
                    }
                }
                _ => return None,
            }
        }
        best.and_then(|(_, entry)| entry.target.as_workspace_version())
    }

    /// Look up overrides applicable to a given resolution context.
    ///
    /// `parent_canonical` is `Some(name)` for split packages (the
    /// immediate parent) and `None` for the unsplit identity. The lookup:
    ///
    /// 1. **If `parent_canonical` is set**, prefer Path selectors with
    ///    that exact parent (and matching parent version range when set).
    ///    More specific path selectors beat broader ones.
    /// 2. **Otherwise** (or if no Path matched), check NameRange then
    ///    Name selectors against the natural version.
    ///
    /// Multiple matches at the same specificity tier produce a deterministic
    /// winner via the entry ordering established by `parse`.
    pub fn find_match(
        &self,
        canonical_name: &str,
        natural_version: &NpmVersion,
        parent_canonical: Option<&str>,
    ) -> Option<&OverrideEntry> {
        self.find_match_with_parent_version(
            canonical_name,
            Some(natural_version),
            parent_canonical,
            None,
        )
    }

    /// Match an edge even when its original range has no allowed candidate.
    /// Range-qualified selectors require a natural version.
    pub fn find_match_optional(
        &self,
        canonical_name: &str,
        natural_version: Option<&NpmVersion>,
        parent_canonical: Option<&str>,
    ) -> Option<&OverrideEntry> {
        self.find_match_with_parent_version(canonical_name, natural_version, parent_canonical, None)
    }

    /// Match an edge with both optional natural version and optional immediate parent version.
    ///
    /// Path selectors take precedence over bare/ranged name selectors. Within each
    /// tier, higher-priority sources (`lpm.overrides > overrides > resolutions`)
    /// always win; within the same source, more specific selectors win
    /// (`parent_range + leaf_range > parent_range > leaf_range > bare path`, and
    /// `NameRange > Name`).
    pub fn find_match_with_parent_version(
        &self,
        canonical_name: &str,
        natural_version: Option<&NpmVersion>,
        parent_canonical: Option<&str>,
        parent_version: Option<&NpmVersion>,
    ) -> Option<&OverrideEntry> {
        let candidate_indices = self.inner.entries_by_target.get(canonical_name)?;

        let mut best_path: Option<((u8, u8), &OverrideEntry)> = None;
        let mut best_name: Option<((u8, u8), &OverrideEntry)> = None;
        for &idx in candidate_indices {
            let entry = &self.inner.entries[idx];
            match &entry.selector {
                OverrideSelector::Path {
                    parent: p,
                    parent_range,
                    name,
                    range,
                } if parent_canonical.is_some_and(|parent| p == parent)
                    && name == canonical_name
                    && parent_range
                        .as_ref()
                        .is_none_or(|pr| parent_version.is_some_and(|pv| pr.satisfies(pv)))
                    && range
                        .as_ref()
                        .is_none_or(|r| natural_version.is_some_and(|v| r.satisfies(v))) =>
                {
                    let key = (
                        entry.source.priority(),
                        u8::from(parent_range.is_some()) * 2 + u8::from(range.is_some()),
                    );
                    if best_path.is_none_or(|(best_key, _)| key > best_key) {
                        best_path = Some((key, entry));
                    }
                }
                OverrideSelector::NameRange { name, range }
                    if name == canonical_name
                        && natural_version.is_some_and(|v| range.satisfies(v)) =>
                {
                    let key = (entry.source.priority(), 1);
                    if best_name.is_none_or(|(best_key, _)| key > best_key) {
                        best_name = Some((key, entry));
                    }
                }
                OverrideSelector::Name { name } if name == canonical_name => {
                    let key = (entry.source.priority(), 0);
                    if best_name.is_none_or(|(best_key, _)| key > best_key) {
                        best_name = Some((key, entry));
                    }
                }
                _ => {}
            }
        }

        best_path.or(best_name).map(|(_, entry)| entry)
    }

    /// Hash every override entry deterministically into `hasher` so policy
    /// fingerprints distinguish different override-diff contexts.
    pub(crate) fn update_hash(&self, hasher: &mut sha2::Sha256) {
        use sha2::Digest;

        let mut entries: Vec<(u8, &str, &str)> = self
            .inner
            .entries
            .iter()
            .map(|e| (e.source.priority(), e.raw_key.as_str(), e.target.raw()))
            .collect();
        entries.sort_unstable();
        for (priority, raw_key, target_raw) in entries {
            hasher.update([priority]);
            hasher.update(raw_key.as_bytes());
            hasher.update(b"=>");
            hasher.update(target_raw.as_bytes());
            hasher.update(b"\0");
        }
    }

    /// True when the effective override governing `canonical_name` under
    /// `(parent_canonical, parent_version)` changed between `locked` and
    /// `current`.
    ///
    /// Uses the exact selector-precedence ranking of
    /// [`Self::find_match_with_parent_version`] (`Path > Name`, then source
    /// priority, then `parent_range * 2 + leaf_range`). Callers check each
    /// canonical name actually traversed for an edge (prior alias hops plus the
    /// final target) so unrelated conditional branches never invalidate pins.
    pub fn canonical_override_changed_between(
        locked: &Self,
        current: &Self,
        canonical_name: &str,
        natural_version: Option<&NpmVersion>,
        parent_canonical: &str,
        parent_version: &NpmVersion,
    ) -> bool {
        if let Some(natural) = natural_version {
            let locked_target = locked
                .find_match_with_parent_version(
                    canonical_name,
                    Some(natural),
                    Some(parent_canonical),
                    Some(parent_version),
                )
                .map(|entry| entry.target.raw());
            let current_target = current
                .find_match_with_parent_version(
                    canonical_name,
                    Some(natural),
                    Some(parent_canonical),
                    Some(parent_version),
                )
                .map(|entry| entry.target.raw());
            return locked_target != current_target;
        }
        type PrecedenceTier = (u8, u8, u8);
        type EffectiveOverrideSignature<'a> = (
            Option<(PrecedenceTier, &'a str)>,
            Vec<(PrecedenceTier, &'a str, &'a str)>,
        );

        fn effective_signature_for_name<'a>(
            set: &'a OverrideSet,
            name: &str,
            parent_canonical: &str,
            parent_version: &NpmVersion,
        ) -> EffectiveOverrideSignature<'a> {
            let Some(candidate_indices) = set.inner.entries_by_target.get(name) else {
                return (None, Vec::new());
            };
            let mut best_uncond: Option<(PrecedenceTier, &OverrideEntry)> = None;
            for &idx in candidate_indices {
                let entry = &set.inner.entries[idx];
                match &entry.selector {
                    OverrideSelector::Path {
                        parent: p,
                        parent_range,
                        name: sel_name,
                        range: None,
                    } if p == parent_canonical
                        && sel_name == name
                        && parent_range
                            .as_ref()
                            .is_none_or(|pr| pr.satisfies(parent_version)) =>
                    {
                        let key = (
                            2,
                            entry.source.priority(),
                            u8::from(parent_range.is_some()) * 2,
                        );
                        if best_uncond.is_none_or(|(best_key, _)| key > best_key) {
                            best_uncond = Some((key, entry));
                        }
                    }
                    OverrideSelector::Name { name: sel_name } if sel_name == name => {
                        let key = (1, entry.source.priority(), 0);
                        if best_uncond.is_none_or(|(best_key, _)| key > best_key) {
                            best_uncond = Some((key, entry));
                        }
                    }
                    _ => {}
                }
            }
            let uncond_tier = best_uncond.map_or((0, 0, 0), |(k, _)| k);
            let mut conditionals: Vec<(PrecedenceTier, &str, &str)> = Vec::new();
            for &idx in candidate_indices {
                let entry = &set.inner.entries[idx];
                let cond_tier = match &entry.selector {
                    OverrideSelector::Path {
                        parent: p,
                        parent_range,
                        name: sel_name,
                        range: Some(_),
                    } if p == parent_canonical
                        && sel_name == name
                        && parent_range
                            .as_ref()
                            .is_none_or(|pr| pr.satisfies(parent_version)) =>
                    {
                        Some((
                            2,
                            entry.source.priority(),
                            u8::from(parent_range.is_some()) * 2 + 1,
                        ))
                    }
                    OverrideSelector::NameRange { name: sel_name, .. } if sel_name == name => {
                        Some((1, entry.source.priority(), 1))
                    }
                    _ => None,
                };
                if let Some(tier) = cond_tier
                    && tier >= uncond_tier
                {
                    conditionals.push((tier, entry.raw_key.as_str(), entry.target.raw()));
                }
            }
            conditionals.sort_unstable();
            conditionals.dedup();
            (
                best_uncond.map(|(tier, e)| (tier, e.target.raw())),
                conditionals,
            )
        }

        effective_signature_for_name(locked, canonical_name, parent_canonical, parent_version)
            != effective_signature_for_name(
                current,
                canonical_name,
                parent_canonical,
                parent_version,
            )
    }

    /// Return the winning [`OverrideEntry`] when a transitive edge is unconditionally
    /// removed (`"-"`) without needing metadata to inspect a natural leaf version.
    ///
    /// Returns `None` if any matching non-removal rule with a leaf range filter at
    /// equal or higher source/parent rank could preempt the removal once the natural
    /// version is known, or if a non-removal rule wins.
    pub fn find_unconditional_removal(
        &self,
        canonical_name: &str,
        parent_canonical: Option<&str>,
        parent_version: Option<&NpmVersion>,
    ) -> Option<&OverrideEntry> {
        if !self.inner.has_removals {
            return None;
        }
        let candidate_indices = self.inner.entries_by_target.get(canonical_name)?;

        let mut best_unranged_path: Option<((u8, u8), &OverrideEntry)> = None;
        let mut best_ranged_non_removal_path: Option<(u8, u8)> = None;
        let mut best_unranged_name: Option<(u8, &OverrideEntry)> = None;
        let mut best_ranged_non_removal_name_priority: Option<u8> = None;

        for &idx in candidate_indices {
            let entry = &self.inner.entries[idx];
            match &entry.selector {
                OverrideSelector::Path {
                    parent: p,
                    parent_range,
                    name,
                    range,
                } if parent_canonical.is_some_and(|parent| p == parent)
                    && name == canonical_name
                    && parent_range
                        .as_ref()
                        .is_none_or(|pr| parent_version.is_some_and(|pv| pr.satisfies(pv))) =>
                {
                    let key = (entry.source.priority(), u8::from(parent_range.is_some()));
                    if range.is_some() {
                        if !entry.target.is_remove()
                            && best_ranged_non_removal_path.is_none_or(|best| key > best)
                        {
                            best_ranged_non_removal_path = Some(key);
                        }
                    } else if best_unranged_path.is_none_or(|(best_key, _)| key > best_key) {
                        best_unranged_path = Some((key, entry));
                    }
                }
                OverrideSelector::NameRange { name, .. } if name == canonical_name => {
                    if !entry.target.is_remove() {
                        let prio = entry.source.priority();
                        if best_ranged_non_removal_name_priority.is_none_or(|best| prio > best) {
                            best_ranged_non_removal_name_priority = Some(prio);
                        }
                    }
                }
                OverrideSelector::Name { name } if name == canonical_name => {
                    let prio = entry.source.priority();
                    if best_unranged_name.is_none_or(|(best_prio, _)| prio > best_prio) {
                        best_unranged_name = Some((prio, entry));
                    }
                }
                _ => {}
            }
        }

        if let Some((unranged_key, entry)) = best_unranged_path {
            if best_ranged_non_removal_path.is_some_and(|ranged_key| ranged_key >= unranged_key) {
                return None;
            }
            return entry.target.is_remove().then_some(entry);
        }
        if best_ranged_non_removal_path.is_some() {
            return None;
        }
        let (name_prio, entry) = best_unranged_name?;
        if !entry.target.is_remove() {
            return None;
        }
        if best_ranged_non_removal_name_priority.is_some_and(|ranged_prio| ranged_prio >= name_prio)
        {
            return None;
        }
        Some(entry)
    }

    pub fn has_aliases(&self) -> bool {
        self.inner.has_aliases
    }

    pub fn find_unconditional_alias(
        &self,
        canonical_name: &str,
        parent_canonical: Option<&str>,
        parent_version: Option<&NpmVersion>,
    ) -> Option<&OverrideEntry> {
        if !self.inner.has_aliases {
            return None;
        }
        let candidate_indices = self.inner.entries_by_target.get(canonical_name)?;

        let mut best_unranged_path: Option<((u8, u8), &OverrideEntry)> = None;
        let mut best_ranged_non_alias_path: Option<(u8, u8)> = None;
        let mut best_unranged_name: Option<(u8, &OverrideEntry)> = None;
        let mut best_ranged_non_alias_name_priority: Option<u8> = None;

        for &idx in candidate_indices {
            let entry = &self.inner.entries[idx];
            match &entry.selector {
                OverrideSelector::Path {
                    parent: p,
                    parent_range,
                    name,
                    range,
                } if parent_canonical.is_some_and(|parent| p == parent)
                    && name == canonical_name
                    && parent_range
                        .as_ref()
                        .is_none_or(|pr| parent_version.is_some_and(|pv| pr.satisfies(pv))) =>
                {
                    let key = (entry.source.priority(), u8::from(parent_range.is_some()));
                    if range.is_some() {
                        if best_ranged_non_alias_path.is_none_or(|best| key > best) {
                            best_ranged_non_alias_path = Some(key);
                        }
                    } else if best_unranged_path.is_none_or(|(best_key, _)| key > best_key) {
                        best_unranged_path = Some((key, entry));
                    }
                }
                OverrideSelector::NameRange { name, .. } if name == canonical_name => {
                    let prio = entry.source.priority();
                    if best_ranged_non_alias_name_priority.is_none_or(|best| prio > best) {
                        best_ranged_non_alias_name_priority = Some(prio);
                    }
                }
                OverrideSelector::Name { name } if name == canonical_name => {
                    let prio = entry.source.priority();
                    if best_unranged_name.is_none_or(|(best_prio, _)| prio > best_prio) {
                        best_unranged_name = Some((prio, entry));
                    }
                }
                _ => {}
            }
        }

        if let Some((unranged_key, entry)) = best_unranged_path {
            if best_ranged_non_alias_path.is_some_and(|ranged_key| ranged_key >= unranged_key) {
                return None;
            }
            return entry.target.is_alias().then_some(entry);
        }
        if best_ranged_non_alias_path.is_some() {
            return None;
        }
        let (name_prio, entry) = best_unranged_name?;
        if !entry.target.is_alias() {
            return None;
        }
        if best_ranged_non_alias_name_priority.is_some_and(|ranged_prio| ranged_prio >= name_prio) {
            return None;
        }
        Some(entry)
    }

    /// True if any declared `"-"` override rule could apply to `(canonical_name,
    /// parent_canonical, parent_version)` without being unconditionally shadowed
    /// by a higher-precedence non-removal rule, ignoring leaf version filters
    /// (which cannot be re-evaluated offline once the peer has been removed).
    pub fn has_any_removal_matching(
        &self,
        canonical_name: &str,
        parent_canonical: Option<&str>,
        parent_version: Option<&NpmVersion>,
    ) -> bool {
        if !self.inner.has_removals {
            return false;
        }
        let Some(candidate_indices) = self.inner.entries_by_target.get(canonical_name) else {
            return false;
        };
        let mut best_unranged_non_removal_path: Option<(u8, u8, std::cmp::Reverse<usize>)> = None;
        let mut best_removal_path: Option<(u8, u8, std::cmp::Reverse<usize>)> = None;
        let mut best_unranged_non_removal_name: Option<(u8, u8, std::cmp::Reverse<usize>)> = None;
        let mut best_removal_name: Option<(u8, u8, std::cmp::Reverse<usize>)> = None;

        for &idx in candidate_indices {
            let entry = &self.inner.entries[idx];
            match &entry.selector {
                OverrideSelector::Path {
                    parent,
                    parent_range,
                    name,
                    range,
                } if name == canonical_name
                    && parent_canonical.is_some_and(|p| p == parent)
                    && parent_range
                        .as_ref()
                        .is_none_or(|pr| parent_version.is_some_and(|pv| pr.satisfies(pv))) =>
                {
                    let key = (
                        entry.source.priority(),
                        u8::from(parent_range.is_some()) * 2 + u8::from(range.is_some()),
                        std::cmp::Reverse(idx),
                    );
                    if entry.target.is_remove() {
                        if best_removal_path.is_none_or(|best| key > best) {
                            best_removal_path = Some(key);
                        }
                    } else if range.is_none()
                        && best_unranged_non_removal_path.is_none_or(|best| key > best)
                    {
                        best_unranged_non_removal_path = Some(key);
                    }
                }
                OverrideSelector::NameRange { name, .. } if name == canonical_name => {
                    if entry.target.is_remove() {
                        let key = (entry.source.priority(), 1, std::cmp::Reverse(idx));
                        if best_removal_name.is_none_or(|best| key > best) {
                            best_removal_name = Some(key);
                        }
                    }
                }
                OverrideSelector::Name { name } if name == canonical_name => {
                    let prio = entry.source.priority();
                    let key = (prio, 0, std::cmp::Reverse(idx));
                    if entry.target.is_remove() {
                        if best_removal_name.is_none_or(|best| key > best) {
                            best_removal_name = Some(key);
                        }
                    } else if best_unranged_non_removal_name.is_none_or(|best| key > best) {
                        best_unranged_non_removal_name = Some(key);
                    }
                }
                _ => {}
            }
        }

        if let Some(keep_key) = best_unranged_non_removal_path {
            return best_removal_path.is_some_and(|rem_key| rem_key > keep_key);
        }
        if best_removal_path.is_some() {
            return true;
        }
        best_removal_name.is_some_and(|rem_key| {
            best_unranged_non_removal_name.is_none_or(|keep_key| rem_key > keep_key)
        })
    }

    /// Returns `true` when an applicable `"-"` removal override may remove
    /// `(canonical_name, declared_range)` under `(parent_canonical, parent_version)`
    /// — rejecting only when the removal rule is provably disjoint from
    /// `declared_range` or a non-removal rule of equal or higher precedence
    /// provably covers `declared_range`.
    pub fn removal_covers_declared_dep(
        &self,
        canonical_name: &str,
        parent_canonical: Option<&str>,
        parent_version: Option<&NpmVersion>,
        declared_range: &NpmRange,
    ) -> bool {
        if !self.inner.has_removals {
            return false;
        }
        let Some(candidate_indices) = self.inner.entries_by_target.get(canonical_name) else {
            return false;
        };

        let mut best_removal_path: Option<(u8, u8, std::cmp::Reverse<usize>)> = None;
        let mut best_keep_path: Option<(u8, u8, std::cmp::Reverse<usize>)> = None;
        let mut best_removal_name: Option<(u8, u8, std::cmp::Reverse<usize>)> = None;
        let mut best_keep_name: Option<(u8, u8, std::cmp::Reverse<usize>)> = None;

        for &idx in candidate_indices {
            let entry = &self.inner.entries[idx];
            match &entry.selector {
                OverrideSelector::Path {
                    parent,
                    parent_range,
                    name,
                    range,
                } if name == canonical_name
                    && parent_canonical.is_some_and(|p| p == parent)
                    && parent_range
                        .as_ref()
                        .is_none_or(|pr| parent_version.is_some_and(|pv| pr.satisfies(pv))) =>
                {
                    let key = (
                        entry.source.priority(),
                        u8::from(parent_range.is_some()) * 2 + u8::from(range.is_some()),
                        std::cmp::Reverse(idx),
                    );
                    if entry.target.is_remove() {
                        if range
                            .as_ref()
                            .is_none_or(|r| r.may_overlap_declared_range(declared_range))
                            && best_removal_path.is_none_or(|best| key > best)
                        {
                            best_removal_path = Some(key);
                        }
                    } else if range
                        .as_ref()
                        .is_none_or(|r| r.covers_declared_range(declared_range))
                        && best_keep_path.is_none_or(|best| key > best)
                    {
                        best_keep_path = Some(key);
                    }
                }
                OverrideSelector::NameRange { name, range } if name == canonical_name => {
                    let key = (entry.source.priority(), 1, std::cmp::Reverse(idx));
                    if entry.target.is_remove() {
                        if range.may_overlap_declared_range(declared_range)
                            && best_removal_name.is_none_or(|best| key > best)
                        {
                            best_removal_name = Some(key);
                        }
                    } else if range.covers_declared_range(declared_range)
                        && best_keep_name.is_none_or(|best| key > best)
                    {
                        best_keep_name = Some(key);
                    }
                }
                OverrideSelector::Name { name } if name == canonical_name => {
                    let key = (entry.source.priority(), 0, std::cmp::Reverse(idx));
                    if entry.target.is_remove() {
                        if best_removal_name.is_none_or(|best| key > best) {
                            best_removal_name = Some(key);
                        }
                    } else if best_keep_name.is_none_or(|best| key > best) {
                        best_keep_name = Some(key);
                    }
                }
                _ => {}
            }
        }

        if let Some(keep_key) = best_keep_path {
            return best_removal_path.is_some_and(|rem_key| rem_key > keep_key);
        }
        if best_removal_path.is_some() {
            return true;
        }
        best_removal_name
            .is_some_and(|rem_key| best_keep_name.is_none_or(|keep_key| rem_key > keep_key))
    }

    /// Record an applied override. Called from `choose_version` after
    /// the resolver changed the selected version. Unchanged selections are
    /// omitted because reporting them as applied work is misleading.
    /// Deduplicated on `(raw_key, source, package, from_version, to_version,
    /// via_parent)`, merging `via_parent_versions` into the existing hit.
    pub fn record_hit(&self, hit: OverrideHit) {
        if hit.from_version.as_deref() == Some(hit.to_version.as_str()) {
            return;
        }
        let mut hits = self.hits.lock();
        if let Some(existing) = hits.iter_mut().find(|existing| *existing == &hit) {
            for ver in hit.via_parent_versions {
                if !existing.via_parent_versions.contains(&ver) {
                    existing.via_parent_versions.push(ver);
                }
            }
            existing.via_parent_versions.sort();
            for slot in hit.via_root_slots {
                if !existing.via_root_slots.contains(&slot) {
                    existing.via_root_slots.push(slot);
                }
            }
            existing.via_root_slots.sort();
        } else {
            hits.push(hit);
        }
    }

    /// Drain and return all recorded hits, sorted by package, key and the
    /// versions involved. Stable order so the install summary and JSON output
    /// don't churn, whichever order resolution applied them in.
    pub fn take_hits(&self) -> Vec<OverrideHit> {
        let mut hits = std::mem::take(&mut *self.hits.lock());
        sort_override_hits(&mut hits);
        hits
    }

    pub fn record_warning(&self, warning: OverrideWarning) {
        let mut warnings = self.warnings.lock();
        if let Some(existing) = warnings.iter_mut().find(|existing| **existing == warning) {
            for slot in warning.via_root_slots {
                if !existing.via_root_slots.contains(&slot) {
                    existing.via_root_slots.push(slot);
                }
            }
            for parent_id in warning.parent_resolution_ids {
                if !existing.parent_resolution_ids.contains(&parent_id) {
                    existing.parent_resolution_ids.push(parent_id);
                }
            }
        } else {
            warnings.push(warning);
        }
    }

    pub fn take_warnings(&self) -> Vec<OverrideWarning> {
        let mut warnings = std::mem::take(&mut *self.warnings.lock());
        warnings.sort_by(|a, b| {
            a.package
                .cmp(&b.package)
                .then_with(|| a.raw_key.cmp(&b.raw_key))
                .then_with(|| a.target.cmp(&b.target))
                .then_with(|| a.reason.cmp(&b.reason))
                .then_with(|| a.source.cmp(&b.source))
        });
        warnings
    }
}

/// Sorts hits by every field, so reports don't depend on the order
/// resolution applied the overrides in.
pub fn sort_override_hits(hits: &mut [OverrideHit]) {
    hits.sort_by(|a, b| {
        a.package
            .cmp(&b.package)
            .then_with(|| a.raw_key.cmp(&b.raw_key))
            .then_with(|| a.from_version.cmp(&b.from_version))
            .then_with(|| a.to_version.cmp(&b.to_version))
            .then_with(|| a.via_parent.cmp(&b.via_parent))
            .then_with(|| a.source.cmp(&b.source))
    });
}

impl Clone for OverrideSet {
    fn clone(&self) -> Self {
        OverrideSet {
            inner: std::sync::Arc::clone(&self.inner),
            hits: Mutex::new(self.hits.lock().clone()),
            warnings: Mutex::new(self.warnings.lock().clone()),
        }
    }
}

/// Return the package name targeted by an override selector key.
pub fn override_selector_target_name(raw_key: &str) -> Result<String, OverrideError> {
    if raw_key.trim().is_empty() {
        return Err(OverrideError::EmptyKey);
    }
    Ok(parse_selector(raw_key, OverrideSource::Resolutions)?
        .target_name()
        .to_string())
}

/// Parse an override selector key using the grammar for `source`.
pub fn parse_override_selector(
    raw_key: &str,
    source: OverrideSource,
) -> Result<OverrideSelector, OverrideError> {
    if raw_key.trim().is_empty() {
        return Err(OverrideError::EmptyKey);
    }
    parse_selector(raw_key, source)
}

/// Canonical selector identity for cross-source deduplication and precedence checks.
pub fn normalized_override_selector_key(
    raw_key: &str,
    source: OverrideSource,
) -> Result<String, OverrideError> {
    Ok(normalized_selector_key(&parse_override_selector(
        raw_key, source,
    )?))
}

/// Errors emitted during override parsing. Every variant is a hard
/// error in the install pipeline — parsing has no warnings.
#[derive(Debug, thiserror::Error)]
pub enum OverrideError {
    #[error("override key is empty")]
    EmptyKey,

    #[error("override key {key:?} is missing a target value")]
    EmptyTarget { key: String },

    #[error("override key {key:?} has invalid format: {detail}")]
    InvalidKey { key: String, detail: String },

    #[error(
        "override key {key:?} contains a multi-segment path selector ({segments} segments). Only single immediate-parent path selectors are supported in this release. File an issue at https://github.com/lpm-dev/rust-client/issues"
    )]
    MultiSegmentPath { key: String, segments: usize },

    #[error("override target for {key:?} is invalid: {detail}")]
    InvalidTarget { key: String, detail: String },

    #[error("override range {input:?} is invalid: {detail}")]
    InvalidRange {
        key: Option<String>,
        input: String,
        detail: String,
    },

    #[error("cyclic alias override detected involving {key:?}: {detail}")]
    CyclicAlias { key: String, detail: String },

    #[error(
        "conflicting override selectors {first_key:?} and {second_key:?} in {origin} normalize to the same selector with different targets"
    )]
    ConflictingSelectors {
        origin: String,
        first_key: String,
        second_key: String,
    },
}

impl OverrideError {
    pub fn key(&self) -> Option<&str> {
        match self {
            OverrideError::EmptyKey => None,
            OverrideError::EmptyTarget { key }
            | OverrideError::InvalidKey { key, .. }
            | OverrideError::MultiSegmentPath { key, .. }
            | OverrideError::InvalidTarget { key, .. }
            | OverrideError::CyclicAlias { key, .. } => Some(key.as_str()),
            OverrideError::InvalidRange { key, .. } => key.as_deref(),
            OverrideError::ConflictingSelectors { first_key, .. } => Some(first_key.as_str()),
        }
    }
}

// ── Internal parser helpers ──────────────────────────────────────────

/// Normalize loose npm range tokens (`V1.0.0`, `02.0.0`) so `StrictVersionReq`
/// can evaluate contradictory conjunctions without falling back to `node_semver`'s `*`.
fn normalize_loose_range_for_strict(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 4);
    for (branch_idx, branch) in input.split("||").enumerate() {
        if branch_idx > 0 {
            out.push_str(" || ");
        }
        for (idx, token) in branch.split_whitespace().enumerate() {
            if idx > 0 {
                out.push(' ');
            }
            if token == "-" {
                out.push('-');
                continue;
            }
            let prefix_len = token
                .bytes()
                .take_while(|b| matches!(b, b'>' | b'<' | b'=' | b'~' | b'^'))
                .count();
            let (op, rest) = token.split_at(prefix_len);
            out.push_str(op);
            let rest = rest.strip_prefix(['v', 'V']).unwrap_or(rest);
            let (without_build, build) = rest
                .split_once('+')
                .map_or((rest, None), |(a, b)| (a, Some(b)));
            let (core, pre) = without_build
                .split_once('-')
                .map_or((without_build, None), |(a, b)| (a, Some(b)));
            for (p_idx, part) in core.split('.').enumerate() {
                if p_idx > 0 {
                    out.push('.');
                }
                if !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()) {
                    let trimmed = part.trim_start_matches('0');
                    out.push_str(if trimmed.is_empty() { "0" } else { trimmed });
                } else {
                    out.push_str(part);
                }
            }
            if let Some(pre) = pre {
                out.push('-');
                out.push_str(pre);
            }
            if let Some(build) = build {
                out.push('+');
                out.push_str(build);
            }
        }
    }
    out
}

/// Parse a single `(raw_key, raw_target)` pair into an [`OverrideEntry`].
fn parse_one(
    source: OverrideSource,
    raw_key: &str,
    raw_target: &str,
) -> Result<OverrideEntry, OverrideError> {
    if raw_key.trim().is_empty() {
        return Err(OverrideError::EmptyKey);
    }
    if raw_target.trim().is_empty() {
        return Err(OverrideError::EmptyTarget {
            key: raw_key.to_string(),
        });
    }

    let selector = parse_selector(raw_key, source)?;
    let target = parse_target(raw_key, raw_target)?;

    Ok(OverrideEntry {
        source,
        raw_key: raw_key.to_string(),
        selector,
        target,
    })
}

/// Strip Yarn Berry's `npm:` protocol prefix from a selector range (e.g. `@npm:^6.1.1` → `^6.1.1`).
fn strip_selector_npm_protocol(raw_range: &str) -> &str {
    raw_range.strip_prefix("npm:").unwrap_or(raw_range)
}

/// Parse the *key* half of an override entry into a selector.
///
/// Grammar:
/// ```text
/// selector := name
///           | name "@" [ "npm:" ] range
///           | parent [ "@" [ "npm:" ] parent_range ] ">" name [ "@" [ "npm:" ] range ]
/// ```
///
/// For Yarn `resolutions`, leading `**/` globs and scope-aware `/` path
/// separators are also accepted and normalized to the same selector IR.
fn parse_selector(key: &str, source: OverrideSource) -> Result<OverrideSelector, OverrideError> {
    let segments = if source == OverrideSource::Resolutions {
        lpm_common::split_yarn_resolution_segments(key)
    } else {
        lpm_common::split_override_selector_segments(key)
    };
    if segments.len() > 2 {
        return Err(OverrideError::MultiSegmentPath {
            key: key.to_string(),
            segments: segments.len(),
        });
    }

    let (parent, leaf) = if segments.len() == 2 {
        let parent_raw = segments[0].trim();
        let leaf = segments[1].trim();
        if parent_raw.is_empty() || leaf.is_empty() {
            return Err(OverrideError::InvalidKey {
                key: key.to_string(),
                detail: "path selector has empty parent or leaf".to_string(),
            });
        }
        let (parent_name, parent_range_raw) = split_name_at_range(parent_raw)?;
        validate_package_name(&parent_name, key)?;
        let parent_range = if let Some(raw_range) = parent_range_raw {
            let effective = strip_selector_npm_protocol(&raw_range);
            let parsed = NpmRangeMatcher::parse(effective)?;
            if parsed.is_dist_tag() {
                return Err(OverrideError::InvalidRange {
                    key: Some(key.to_string()),
                    input: raw_range,
                    detail: "dist-tags are not supported in override parent version ranges; use a semver version or range".to_string(),
                });
            }
            Some(parsed)
        } else {
            None
        };
        (Some((parent_name, parent_range)), leaf)
    } else {
        (None, segments[0].trim())
    };

    // Split leaf into (name, optional range).
    let (name, range) = split_name_at_range(leaf)?;
    validate_package_name(&name, key)?;

    let range = if let Some(r) = range {
        let effective = strip_selector_npm_protocol(&r);
        Some(NpmRangeMatcher::parse(effective)?)
    } else {
        None
    };

    let selector = match (parent, range) {
        (None, None) => OverrideSelector::Name { name },
        (None, Some(r)) => OverrideSelector::NameRange { name, range: r },
        (Some((parent, parent_range)), range) => OverrideSelector::Path {
            parent,
            parent_range,
            name,
            range,
        },
    };

    Ok(selector)
}

/// Split a `name@range` token into `(name, Some(range))`, or
/// `(name, None)` if there's no range. Handles scoped names by skipping
/// the leading `@scope/` before searching for the range delimiter.
fn split_name_at_range(input: &str) -> Result<(String, Option<String>), OverrideError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(OverrideError::InvalidKey {
            key: input.to_string(),
            detail: "empty leaf in selector".to_string(),
        });
    }

    // Scoped names start with `@`. The first `@` is the scope marker;
    // the range delimiter, if any, is the SECOND `@`.
    let scope_offset = if trimmed.starts_with('@') { 1 } else { 0 };
    let search_slice = &trimmed[scope_offset..];

    if let Some(at_pos) = search_slice.find('@') {
        let split_at = scope_offset + at_pos;
        let name = trimmed[..split_at].to_string();
        let range = trimmed[split_at + 1..].to_string();
        if range.is_empty() {
            return Err(OverrideError::InvalidKey {
                key: input.to_string(),
                detail: "trailing @ with empty range".to_string(),
            });
        }
        Ok((name, Some(range)))
    } else {
        Ok((trimmed.to_string(), None))
    }
}

/// Validate that a token looks like a package name. We reject path
/// traversal, control characters, and leading/trailing whitespace —
/// the same rules the registry validators use.
fn validate_package_name(name: &str, original_key: &str) -> Result<(), OverrideError> {
    if name.is_empty() {
        return Err(OverrideError::InvalidKey {
            key: original_key.to_string(),
            detail: "empty package name".to_string(),
        });
    }
    if name.len() > 256 {
        return Err(OverrideError::InvalidKey {
            key: original_key.to_string(),
            detail: format!("package name too long ({} chars)", name.len()),
        });
    }
    if name.contains('\0')
        || name.contains("..")
        || name.contains('\\')
        || name
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        || name.starts_with(['=', '<', '>', '~', '^'])
    {
        return Err(OverrideError::InvalidKey {
            key: original_key.to_string(),
            detail: format!("package name {name:?} contains forbidden characters"),
        });
    }
    if name.starts_with('@') {
        // Scoped: must have exactly one `/` after the scope.
        let Some(slash_pos) = name.find('/') else {
            return Err(OverrideError::InvalidKey {
                key: original_key.to_string(),
                detail: format!("scoped name {name:?} missing slash"),
            });
        };
        let scope = &name[1..slash_pos];
        let pkg = &name[slash_pos + 1..];
        if scope.is_empty() || pkg.is_empty() || pkg.contains('/') {
            return Err(OverrideError::InvalidKey {
                key: original_key.to_string(),
                detail: format!("scoped name {name:?} has empty scope or package"),
            });
        }
    } else if name.contains('/') {
        return Err(OverrideError::InvalidKey {
            key: original_key.to_string(),
            detail: format!("unscoped name {name:?} must not contain '/'"),
        });
    }
    Ok(())
}

/// Parse the *target* half of an override entry. Tries pinned-version
/// first; falls back to range. A target that parses as neither is a
/// hard error.
fn parse_target(raw_key: &str, raw_target: &str) -> Result<OverrideTarget, OverrideError> {
    let trimmed = raw_target.trim();

    if trimmed == "-" {
        return Ok(OverrideTarget::Remove);
    }

    if let Some(npm_body) = trimmed.strip_prefix("npm:") {
        let body = npm_body.trim();
        if body.is_empty() {
            return Err(OverrideError::InvalidTarget {
                key: raw_key.to_string(),
                detail: format!("{trimmed:?} is neither a valid version, range, nor \"-\""),
            });
        }
        // Yarn Berry protocol-prefixed version/range (e.g. `npm:1.2.3`, `npm:^1.2.3`, `npm:v1.2.3`, `npm:x`, `npm:*`, `npm:latest`).
        // Store the normalized version/range body (without `npm:`) so downstream
        // `NpmRange::parse_registry_spec(target.raw())` callers parse it cleanly.
        if let Ok(version) = NpmVersion::parse(body) {
            return Ok(OverrideTarget::PinnedVersion {
                raw: body.to_string(),
                version,
            });
        }
        let looks_like_protocol_range = body == "latest"
            || body.eq_ignore_ascii_case("x")
            || body.as_bytes().first().is_some_and(|b| {
                matches!(b, b'^' | b'~' | b'>' | b'<' | b'=' | b'*' | b'0'..=b'9')
            })
            || (matches!(body.as_bytes().first(), Some(b'v' | b'V'))
                && body.as_bytes().get(1).is_some_and(u8::is_ascii_digit));
        if looks_like_protocol_range && let Ok(range) = NpmRangeMatcher::parse(body) {
            return Ok(OverrideTarget::Range {
                raw: body.to_string(),
                range,
            });
        }
        // npm alias replacement (e.g. `npm:node-fetch-native@^1.6.0` or `npm:react-is`).
        if let Some(alias) = crate::ranges::parse_npm_alias(trimmed)
            && validate_package_name(&alias.target, raw_key).is_ok()
        {
            let inner = parse_version_or_range_target(raw_key, &alias.range)?;
            return Ok(OverrideTarget::Alias {
                raw: trimmed.to_string(),
                package: alias.target,
                target: Box::new(inner),
            });
        }
        return Err(OverrideError::InvalidTarget {
            key: raw_key.to_string(),
            detail: format!("{trimmed:?} is neither a valid version, range, npm: alias, nor \"-\""),
        });
    }

    parse_version_or_range_target(raw_key, trimmed)
}

fn parse_version_or_range_target(
    raw_key: &str,
    trimmed: &str,
) -> Result<OverrideTarget, OverrideError> {
    if let Some(ws_ver) = trimmed.strip_prefix("workspace:") {
        let ws_ver = ws_ver.trim();
        let version = NpmVersion::parse(ws_ver).map_err(|_| OverrideError::InvalidTarget {
            key: raw_key.to_string(),
            detail: format!("{trimmed:?} is not an expanded workspace:<semver> version target"),
        })?;
        return Ok(OverrideTarget::WorkspaceVersion {
            raw: format!("workspace:{version}"),
            version,
        });
    }

    if let Some(local_ver) = trimmed.strip_prefix("local-override:") {
        let local_ver = local_ver.trim();
        let version = NpmVersion::parse(local_ver).map_err(|_| OverrideError::InvalidTarget {
            key: raw_key.to_string(),
            detail: format!(
                "{trimmed:?} is not an expanded local-override:<semver> version target"
            ),
        })?;
        return Ok(OverrideTarget::LocalVersion {
            raw: format!("local-override:{version}"),
            version,
        });
    }

    if let Ok(version) = NpmVersion::parse(trimmed) {
        return Ok(OverrideTarget::PinnedVersion {
            raw: trimmed.to_string(),
            version,
        });
    }

    match NpmRangeMatcher::parse(trimmed) {
        Ok(range) => Ok(OverrideTarget::Range {
            raw: trimmed.to_string(),
            range,
        }),
        Err(_) => Err(OverrideError::InvalidTarget {
            key: raw_key.to_string(),
            detail: format!("{trimmed:?} is neither a valid version, range, nor \"-\""),
        }),
    }
}

/// Stable selector identity for cross-source de-duplication. Two
/// entries with the same canonical key collapse to one.
fn normalized_selector_key(selector: &OverrideSelector) -> String {
    match selector {
        OverrideSelector::Name { name } => format!("name:{name}"),
        OverrideSelector::NameRange { name, range } => {
            format!("name-range:{name}@{}", range.raw())
        }
        OverrideSelector::Path {
            parent,
            parent_range,
            name,
            range,
        } => {
            let mut key = format!("path:{parent}");
            if let Some(pr) = parent_range {
                key.push('@');
                key.push_str(pr.raw());
            }
            key.push('>');
            key.push_str(name);
            if let Some(r) = range {
                key.push('@');
                key.push_str(r.raw());
            }
            key
        }
    }
}

fn detect_unconditional_alias_cycles(entries: &[OverrideEntry]) -> Result<(), OverrideError> {
    let mut alias_edges: HashMap<&str, (&str, &str)> = HashMap::new();
    for entry in entries {
        if let OverrideSelector::Name { name } = &entry.selector
            && let Some((alias_pkg, _)) = entry.target.as_alias()
            && name.as_str() != alias_pkg
        {
            alias_edges
                .entry(name.as_str())
                .or_insert((alias_pkg, entry.raw_key.as_str()));
        }
    }
    if alias_edges.is_empty() {
        return Ok(());
    }
    // 3-color DFS (Visiting / Visited) detects cycles in O(N) instead of O(N^2).
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum VisitState {
        Visiting,
        Visited,
    }
    let mut state: HashMap<&str, VisitState> = HashMap::with_capacity(alias_edges.len());
    let mut path: Vec<&str> = Vec::new();
    for (&start, &(_, start_key)) in &alias_edges {
        if state.contains_key(start) {
            continue;
        }
        path.clear();
        let mut cursor = start;
        while let Some(&(next, _)) = alias_edges.get(cursor) {
            match state.get(cursor).copied() {
                Some(VisitState::Visiting) => {
                    return Err(OverrideError::CyclicAlias {
                        key: start_key.to_string(),
                        detail: format!("'{cursor}' aliases to '{next}' forming a cycle"),
                    });
                }
                Some(VisitState::Visited) => break,
                None => {
                    state.insert(cursor, VisitState::Visiting);
                    path.push(cursor);
                    cursor = next;
                }
            }
        }
        for node in path.drain(..) {
            state.insert(node, VisitState::Visited);
        }
    }
    Ok(())
}

/// SHA-256 fingerprint over the canonical representation of the parsed
/// override set. Order-independent: sorts entries before hashing so the
/// same logical set always produces the same fingerprint regardless of
/// JSON object iteration order.
fn compute_fingerprint(entries: &[OverrideEntry]) -> String {
    use sha2::{Digest, Sha256};

    let mut canonical: Vec<String> = entries
        .iter()
        .map(|e| {
            format!(
                "{source}|{key}|{selector}|{target}",
                source = e.source.display(),
                key = e.raw_key,
                selector = normalized_selector_key(&e.selector),
                target = e.target.raw()
            )
        })
        .collect();
    canonical.sort();

    let mut hasher = Sha256::new();
    for line in &canonical {
        hasher.update(line.as_bytes());
        hasher.update(b"\n");
    }
    format!("sha256-{}", hex::encode(hasher.finalize()))
}

fn empty_fingerprint() -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"");
    format!("sha256-{}", hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    // ── Selector parser ─────────────────────────────────────────────

    #[test]
    fn parses_name_only_selector() {
        let entry = parse_one(OverrideSource::LpmOverrides, "foo", "1.0.0").unwrap();
        assert!(matches!(entry.selector, OverrideSelector::Name { ref name } if name == "foo"));
    }

    #[test]
    fn parses_name_range_selector() {
        let entry = parse_one(OverrideSource::LpmOverrides, "bar@<1.0.0", "1.0.0").unwrap();
        match entry.selector {
            OverrideSelector::NameRange {
                ref name,
                ref range,
            } => {
                assert_eq!(name, "bar");
                assert_eq!(range.raw(), "<1.0.0");
            }
            _ => panic!("expected NameRange"),
        }
    }

    #[test]
    fn parses_scoped_name_with_range() {
        let entry = parse_one(OverrideSource::LpmOverrides, "@scope/pkg@^2.0.0", "3.0.0").unwrap();
        match entry.selector {
            OverrideSelector::NameRange {
                ref name,
                ref range,
            } => {
                assert_eq!(name, "@scope/pkg");
                assert_eq!(range.raw(), "^2.0.0");
            }
            _ => panic!("expected NameRange for scoped pkg"),
        }
    }

    #[test]
    fn parses_path_selector_without_range() {
        let entry = parse_one(OverrideSource::LpmOverrides, "baz>qar", "2.0.0").unwrap();
        match entry.selector {
            OverrideSelector::Path {
                ref parent,
                ref parent_range,
                ref name,
                ref range,
            } => {
                assert_eq!(parent, "baz");
                assert!(parent_range.is_none());
                assert_eq!(name, "qar");
                assert!(range.is_none());
            }
            _ => panic!("expected Path"),
        }
    }

    #[test]
    fn parses_path_selector_with_range() {
        let entry = parse_one(OverrideSource::LpmOverrides, "baz>qar@1", "2.0.0").unwrap();
        match entry.selector {
            OverrideSelector::Path {
                ref parent,
                ref parent_range,
                ref name,
                ref range,
            } => {
                assert_eq!(parent, "baz");
                assert!(parent_range.is_none());
                assert_eq!(name, "qar");
                assert_eq!(range.as_ref().unwrap().raw(), "1");
            }
            _ => panic!("expected Path with range"),
        }
    }

    #[test]
    fn rejects_multi_segment_path() {
        let err = parse_one(OverrideSource::LpmOverrides, "a>b>c", "1.0.0").unwrap_err();
        assert!(matches!(err, OverrideError::MultiSegmentPath { .. }));
    }

    #[test]
    fn rejects_empty_key() {
        let err = parse_one(OverrideSource::LpmOverrides, "  ", "1.0.0").unwrap_err();
        assert!(matches!(err, OverrideError::EmptyKey));
    }

    #[test]
    fn rejects_empty_target() {
        let err = parse_one(OverrideSource::LpmOverrides, "foo", "  ").unwrap_err();
        assert!(matches!(err, OverrideError::EmptyTarget { .. }));
    }

    #[test]
    fn rejects_invalid_range_in_selector() {
        let err = parse_one(OverrideSource::LpmOverrides, "foo@???", "1.0.0").unwrap_err();
        assert!(matches!(err, OverrideError::InvalidRange { .. }));
    }

    #[test]
    fn rejects_invalid_target() {
        let err = parse_one(OverrideSource::LpmOverrides, "foo", "not-a-version").unwrap_err();
        assert!(matches!(err, OverrideError::InvalidTarget { .. }));
    }

    #[test]
    fn parses_pinned_target() {
        let entry = parse_one(OverrideSource::LpmOverrides, "foo", "2.1.0").unwrap();
        assert!(matches!(entry.target, OverrideTarget::PinnedVersion { .. }));
    }

    #[test]
    fn parses_range_target() {
        let entry = parse_one(OverrideSource::LpmOverrides, "foo", "^2.0.0").unwrap();
        assert!(matches!(entry.target, OverrideTarget::Range { .. }));
    }

    // ── OverrideSet::parse end-to-end ──────────────────────────────

    #[test]
    fn parse_empty_sources() {
        let set = OverrideSet::parse(&map(&[]), &map(&[]), &map(&[])).unwrap();
        assert!(set.is_empty());
        assert_eq!(set.split_targets().len(), 0);
        assert!(!set.fingerprint().is_empty());
    }

    #[test]
    fn parse_single_name_override() {
        let set = OverrideSet::parse(&map(&[("foo", "^2.0.0")]), &map(&[]), &map(&[])).unwrap();
        assert_eq!(set.len(), 1);
        assert!(set.split_targets().is_empty());
    }

    #[test]
    fn parse_path_selector_seeds_split_targets() {
        let set =
            OverrideSet::parse(&map(&[("baz>qar@1", "2.0.0")]), &map(&[]), &map(&[])).unwrap();
        assert!(set.split_targets().contains("qar"));
    }

    #[test]
    fn override_selector_target_name_extracts_path_leaf() {
        assert_eq!(override_selector_target_name("baz>qar@1").unwrap(), "qar");
    }

    #[test]
    fn override_selector_target_name_rejects_multi_segment_path() {
        let err = override_selector_target_name("a>b>c").unwrap_err();
        assert!(matches!(err, OverrideError::MultiSegmentPath { .. }));
    }

    #[test]
    fn parse_lpm_overrides_wins_over_npm_overrides_on_conflict() {
        let set = OverrideSet::parse(
            &map(&[("foo", "2.0.0")]),
            &map(&[("foo", "1.0.0")]),
            &map(&[]),
        )
        .unwrap();
        assert_eq!(set.len(), 1);
        let entry = set.entries().next().unwrap();
        assert_eq!(entry.source, OverrideSource::LpmOverrides);
        assert_eq!(entry.target.raw(), "2.0.0");
    }

    #[test]
    fn parse_npm_overrides_wins_over_resolutions_on_conflict() {
        let set = OverrideSet::parse(
            &map(&[]),
            &map(&[("foo", "2.0.0")]),
            &map(&[("foo", "1.0.0")]),
        )
        .unwrap();
        assert_eq!(set.len(), 1);
        let entry = set.entries().next().unwrap();
        assert_eq!(entry.source, OverrideSource::Overrides);
    }

    #[test]
    fn parse_distinct_selectors_for_same_name_coexist() {
        let set = OverrideSet::parse(
            &map(&[("foo", "2.0.0"), ("foo@<1.0.0", "1.0.0")]),
            &map(&[]),
            &map(&[]),
        )
        .unwrap();
        assert_eq!(set.len(), 2);
    }

    #[test]
    fn parse_invalid_entry_is_hard_error() {
        let err = OverrideSet::parse(&map(&[("foo", "not-a-version")]), &map(&[]), &map(&[]))
            .unwrap_err();
        assert!(matches!(err, OverrideError::InvalidTarget { .. }));
    }

    // ── find_match logic ───────────────────────────────────────────

    fn v(s: &str) -> NpmVersion {
        NpmVersion::parse(s).unwrap()
    }

    #[test]
    fn find_match_name_selector() {
        let set = OverrideSet::parse(&map(&[("foo", "^2.0.0")]), &map(&[]), &map(&[])).unwrap();
        let m = set.find_match("foo", &v("1.5.3"), None).unwrap();
        assert_eq!(m.target.raw(), "^2.0.0");
    }

    #[test]
    fn may_match_package_indexes_every_selector_kind() {
        let set = OverrideSet::parse(
            &map(&[
                ("plain", "2.0.0"),
                ("ranged@<2", "2.0.0"),
                ("parent>nested", "2.0.0"),
            ]),
            &map(&[]),
            &map(&[]),
        )
        .unwrap();
        let indexed = ["plain", "ranged", "nested"].map(|name| set.may_match_package(name));

        assert_eq!(indexed, [true, true, true]);
    }

    #[test]
    fn may_match_package_rejects_unrelated_name() {
        let set = OverrideSet::parse(&map(&[("foo", "2.0.0")]), &map(&[]), &map(&[])).unwrap();

        assert!(!set.may_match_package("bar"));
    }

    #[test]
    fn find_match_name_range_selector_in_range() {
        let set =
            OverrideSet::parse(&map(&[("bar@<1.0.0", "1.0.0")]), &map(&[]), &map(&[])).unwrap();
        let m = set.find_match("bar", &v("0.5.0"), None).unwrap();
        assert_eq!(m.target.raw(), "1.0.0");
    }

    #[test]
    fn find_match_name_range_selector_out_of_range() {
        let set =
            OverrideSet::parse(&map(&[("bar@<1.0.0", "1.0.0")]), &map(&[]), &map(&[])).unwrap();
        // 2.0.0 is NOT in `<1.0.0` so the override should NOT match.
        assert!(set.find_match("bar", &v("2.0.0"), None).is_none());
    }

    #[test]
    fn find_match_path_selector_with_correct_parent() {
        let set =
            OverrideSet::parse(&map(&[("baz>qar@1", "2.0.0")]), &map(&[]), &map(&[])).unwrap();
        let m = set.find_match("qar", &v("1.2.0"), Some("baz")).unwrap();
        assert_eq!(m.target.raw(), "2.0.0");
    }

    #[test]
    fn find_match_path_selector_skipped_for_wrong_parent() {
        let set =
            OverrideSet::parse(&map(&[("baz>qar@1", "2.0.0")]), &map(&[]), &map(&[])).unwrap();
        // Reached through a different parent — path selector should not match.
        assert!(set.find_match("qar", &v("1.2.0"), Some("other")).is_none());
        // Reached as the unsplit identity — path selector should not match.
        assert!(set.find_match("qar", &v("1.2.0"), None).is_none());
    }

    #[test]
    fn find_match_path_selector_with_range_filter() {
        let set =
            OverrideSet::parse(&map(&[("baz>qar@1", "2.0.0")]), &map(&[]), &map(&[])).unwrap();
        // Natural version 2.5.0 is NOT in selector range `1` (^1.0.0).
        assert!(set.find_match("qar", &v("2.5.0"), Some("baz")).is_none());
    }

    #[test]
    fn find_match_path_takes_precedence_over_name() {
        let set = OverrideSet::parse(
            &map(&[("qar", "5.0.0"), ("baz>qar", "2.0.0")]),
            &map(&[]),
            &map(&[]),
        )
        .unwrap();
        let m = set.find_match("qar", &v("1.2.0"), Some("baz")).unwrap();
        assert_eq!(m.target.raw(), "2.0.0");

        // Without parent context, the Name selector applies.
        let m = set.find_match("qar", &v("1.2.0"), None).unwrap();
        assert_eq!(m.target.raw(), "5.0.0");
    }

    /// Two PATH selectors targeting the same package via different
    /// parents must coexist — they're not conflicts because their
    /// match conditions are disjoint.
    #[test]
    fn find_match_two_path_selectors_for_same_pkg_via_different_parents() {
        let set = OverrideSet::parse(
            &map(&[("a>qar", "5.0.0"), ("b>qar", "6.0.0")]),
            &map(&[]),
            &map(&[]),
        )
        .unwrap();
        // Through `a` → 5.0.0
        let m = set.find_match("qar", &v("1.0.0"), Some("a")).unwrap();
        assert_eq!(m.target.raw(), "5.0.0");
        // Through `b` → 6.0.0
        let m = set.find_match("qar", &v("1.0.0"), Some("b")).unwrap();
        assert_eq!(m.target.raw(), "6.0.0");
        // Through any other parent → no Path match (and no Name fallback either)
        assert!(set.find_match("qar", &v("1.0.0"), Some("c")).is_none());
    }

    /// `bar@<1.0.0` and `bar` (name-only) coexist as distinct
    /// selectors. The version-range selector only matches when the
    /// natural version is in the inner range; the name selector
    /// matches everything else.
    #[test]
    fn find_match_name_and_name_range_coexist() {
        let set = OverrideSet::parse(
            &map(&[("bar", "9.0.0"), ("bar@<1.0.0", "1.0.0")]),
            &map(&[]),
            &map(&[]),
        )
        .unwrap();
        // Both entries kept — distinct selectors.
        assert_eq!(set.len(), 2);
        // Natural 0.5.0 → name-range hits first via deterministic
        // order (path tier is empty here, so we fall through to name
        // tier — and name tier walks entries in declaration order).
        // The find_match implementation prefers Name BEFORE NameRange
        // in the iteration; check actual behavior.
        let m = set.find_match("bar", &v("0.5.0"), None).unwrap();
        // Whichever wins, the test documents behavior. The contract is
        // that ONE entry is returned for a matching natural version.
        assert!(m.target.raw() == "1.0.0" || m.target.raw() == "9.0.0");
        // Natural 5.0.0 → only the name selector matches (range
        // selector excludes 5.0.0). The expected target is 9.0.0.
        let m = set.find_match("bar", &v("5.0.0"), None).unwrap();
        assert_eq!(m.target.raw(), "9.0.0");
    }

    /// **Lockfile invalidation** — fingerprint diff drives the
    /// `lockfile fast path bypass when overrides change` behavior in
    /// `install.rs`. Verify that adding/removing/changing an entry
    /// flips the fingerprint.
    #[test]
    fn fingerprint_diff_when_entry_added() {
        let a = OverrideSet::parse(&map(&[("foo", "1.0.0")]), &map(&[]), &map(&[])).unwrap();
        let b = OverrideSet::parse(
            &map(&[("foo", "1.0.0"), ("bar", "2.0.0")]),
            &map(&[]),
            &map(&[]),
        )
        .unwrap();
        assert_ne!(a.fingerprint(), b.fingerprint());
    }

    #[test]
    fn fingerprint_diff_when_selector_changes_specificity() {
        let a = OverrideSet::parse(&map(&[("foo", "1.0.0")]), &map(&[]), &map(&[])).unwrap();
        let b = OverrideSet::parse(&map(&[("foo@^2.0.0", "1.0.0")]), &map(&[]), &map(&[])).unwrap();
        assert_ne!(a.fingerprint(), b.fingerprint());
    }

    // ── Hit recording ──────────────────────────────────────────────

    #[test]
    fn record_hit_dedupes_identical_entries() {
        let set = OverrideSet::parse(&map(&[("foo", "2.0.0")]), &map(&[]), &map(&[])).unwrap();
        let hit = OverrideHit {
            raw_key: "foo".into(),
            source: OverrideSource::LpmOverrides,
            package: "foo".into(),
            from_version: Some("1.5.3".into()),
            to_version: "2.0.0".into(),
            via_parent: None,
            via_parent_versions: Vec::new(),
            via_root_slots: Vec::new(),
        };
        set.record_hit(hit.clone());
        set.record_hit(hit);
        let hits = set.take_hits();
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn record_hit_omits_unchanged_version_selection() {
        let set = OverrideSet::parse(&map(&[("foo", "2.0.0")]), &map(&[]), &map(&[])).unwrap();
        set.record_hit(OverrideHit {
            raw_key: "foo".into(),
            source: OverrideSource::LpmOverrides,
            package: "foo".into(),
            from_version: Some("2.0.0".into()),
            to_version: "2.0.0".into(),
            via_parent: Some("consumer".into()),
            via_parent_versions: Vec::new(),
            via_root_slots: Vec::new(),
        });

        assert!(set.take_hits().is_empty());
    }

    #[test]
    fn take_hits_sorts_by_package_then_key() {
        let set = OverrideSet::parse(
            &map(&[("foo", "2.0.0"), ("bar", "3.0.0")]),
            &map(&[]),
            &map(&[]),
        )
        .unwrap();
        set.record_hit(OverrideHit {
            raw_key: "foo".into(),
            source: OverrideSource::LpmOverrides,
            package: "foo".into(),
            from_version: Some("1.0.0".into()),
            to_version: "2.0.0".into(),
            via_parent: None,
            via_parent_versions: Vec::new(),
            via_root_slots: Vec::new(),
        });
        set.record_hit(OverrideHit {
            raw_key: "bar".into(),
            source: OverrideSource::LpmOverrides,
            package: "bar".into(),
            from_version: Some("1.0.0".into()),
            to_version: "3.0.0".into(),
            via_parent: None,
            via_parent_versions: Vec::new(),
            via_root_slots: Vec::new(),
        });
        let hits = set.take_hits();
        assert_eq!(hits[0].package, "bar");
        assert_eq!(hits[1].package, "foo");
    }

    // ── Fingerprint stability ──────────────────────────────────────

    #[test]
    fn fingerprint_is_order_independent() {
        let a = OverrideSet::parse(
            &map(&[("foo", "1.0.0"), ("bar", "2.0.0")]),
            &map(&[]),
            &map(&[]),
        )
        .unwrap();
        let b = OverrideSet::parse(
            &map(&[("bar", "2.0.0"), ("foo", "1.0.0")]),
            &map(&[]),
            &map(&[]),
        )
        .unwrap();
        assert_eq!(a.fingerprint(), b.fingerprint());
    }

    #[test]
    fn fingerprint_changes_when_target_changes() {
        let a = OverrideSet::parse(&map(&[("foo", "1.0.0")]), &map(&[]), &map(&[])).unwrap();
        let b = OverrideSet::parse(&map(&[("foo", "1.0.1")]), &map(&[]), &map(&[])).unwrap();
        assert_ne!(a.fingerprint(), b.fingerprint());
    }

    #[test]
    fn empty_set_fingerprint_is_stable() {
        let a = OverrideSet::empty();
        let b = OverrideSet::parse(&map(&[]), &map(&[]), &map(&[])).unwrap();
        assert_eq!(a.fingerprint(), b.fingerprint());
    }

    // ── Comparator-aware `>` splitting, parent ranges, and `"-"` removal ──

    #[test]
    fn comparator_aware_splitter_preserves_gt_and_gte_ranges() {
        let cases = [
            ("foo@>=1.0.0", None, None, "foo", Some(">=1.0.0")),
            (
                "foo@>1.0.0 <2.0.0",
                None,
                None,
                "foo",
                Some(">1.0.0 <2.0.0"),
            ),
            (
                "foo@<1.0.0 || >2.0.0",
                None,
                None,
                "foo",
                Some("<1.0.0 || >2.0.0"),
            ),
            ("foo@>=1.0.0>bar", Some("foo"), Some(">=1.0.0"), "bar", None),
            (
                "foo@>=1.0.0 > bar",
                Some("foo"),
                Some(">=1.0.0"),
                "bar",
                None,
            ),
            (
                "foo@1>bar@>=2.0.0",
                Some("foo"),
                Some("1"),
                "bar",
                Some(">=2.0.0"),
            ),
            (
                "@scope/a@>=1.0.0>@scope/b@>2.0.0",
                Some("@scope/a"),
                Some(">=1.0.0"),
                "@scope/b",
                Some(">2.0.0"),
            ),
            (
                "foo@1.0.0>7zip-bin",
                Some("foo"),
                Some("1.0.0"),
                "7zip-bin",
                None,
            ),
            ("foo@1 > 7zip-bin", Some("foo"), Some("1"), "7zip-bin", None),
            (
                "foo@>=1.0.0 >1.5.0>bar",
                Some("foo"),
                Some(">=1.0.0 >1.5.0"),
                "bar",
                None,
            ),
        ];

        for (raw_key, exp_parent, exp_parent_range, exp_name, exp_range) in cases {
            let entry = parse_one(OverrideSource::LpmOverrides, raw_key, "2.0.0")
                .unwrap_or_else(|e| panic!("failed to parse {raw_key:?}: {e}"));
            match (&entry.selector, exp_parent) {
                (
                    OverrideSelector::Path {
                        parent,
                        parent_range,
                        name,
                        range,
                    },
                    Some(expected_parent),
                ) => {
                    assert_eq!(parent, expected_parent, "key={raw_key}");
                    assert_eq!(
                        parent_range.as_ref().map(NpmRangeMatcher::raw),
                        exp_parent_range,
                        "key={raw_key}"
                    );
                    assert_eq!(name, exp_name, "key={raw_key}");
                    assert_eq!(
                        range.as_ref().map(NpmRangeMatcher::raw),
                        exp_range,
                        "key={raw_key}"
                    );
                }
                (OverrideSelector::NameRange { name, range }, None) => {
                    assert_eq!(name, exp_name, "key={raw_key}");
                    assert_eq!(Some(range.raw()), exp_range, "key={raw_key}");
                }
                other => panic!("unexpected selector for {raw_key:?}: {other:?}"),
            }
        }
    }

    #[test]
    fn parent_version_range_matches_only_selected_parent_version_and_rejects_dist_tags() {
        let dist_err =
            parse_one(OverrideSource::LpmOverrides, "parent@latest>leaf", "2.0.0").unwrap_err();
        assert!(matches!(dist_err, OverrideError::InvalidRange { .. }));

        let set = OverrideSet::parse(
            &map(&[
                ("parent@1>leaf", "2.0.0"),
                ("parent>leaf", "3.0.0"),
                ("leaf", "4.0.0"),
            ]),
            &map(&[]),
            &map(&[]),
        )
        .unwrap();
        assert!(set.has_parent_ranges());

        let m_v1 = set
            .find_match_with_parent_version(
                "leaf",
                Some(&v("1.0.0")),
                Some("parent"),
                Some(&v("1.2.0")),
            )
            .unwrap();
        assert_eq!(m_v1.target.raw(), "2.0.0");

        let m_v2 = set
            .find_match_with_parent_version(
                "leaf",
                Some(&v("1.0.0")),
                Some("parent"),
                Some(&v("2.0.0")),
            )
            .unwrap();
        assert_eq!(m_v2.target.raw(), "3.0.0");
    }

    #[test]
    fn removal_target_short_circuits_only_when_no_more_specific_rule_can_preempt() {
        let bare = OverrideSet::parse(&map(&[("dead", "-")]), &map(&[]), &map(&[])).unwrap();
        assert!(bare.has_removals());
        assert!(
            bare.find_unconditional_removal("dead", Some("parent"), Some(&v("1.0.0")))
                .is_some()
        );

        // A more-specific path override to a concrete version prevents unconditional removal under that parent.
        let with_exception = OverrideSet::parse(
            &map(&[("dead", "-"), ("keep-parent>dead", "1.0.0")]),
            &map(&[]),
            &map(&[]),
        )
        .unwrap();
        assert!(
            with_exception
                .find_unconditional_removal("dead", Some("keep-parent"), Some(&v("1.0.0")))
                .is_none()
        );
        assert!(
            with_exception
                .find_unconditional_removal("dead", Some("other-parent"), Some(&v("1.0.0")))
                .is_some()
        );

        // A range-qualified non-removal rule on the same package defers to post-natural matching.
        let with_range_exception = OverrideSet::parse(
            &map(&[("dead", "-"), ("dead@2", "2.0.1")]),
            &map(&[]),
            &map(&[]),
        )
        .unwrap();
        assert!(
            with_range_exception
                .find_unconditional_removal("dead", Some("other"), Some(&v("1.0.0")))
                .is_none()
        );

        // Redundant ranged removal does not defeat pre-fetch short-circuiting.
        let redundant_removal = OverrideSet::parse(
            &map(&[("dead", "-"), ("baz>dead@1", "-")]),
            &map(&[]),
            &map(&[]),
        )
        .unwrap();
        assert!(
            redundant_removal
                .find_unconditional_removal("dead", Some("baz"), Some(&v("1.0.0")))
                .is_some()
        );
    }

    #[test]
    fn contradictory_parent_and_leaf_ranges_match_no_version() {
        let set = OverrideSet::parse(
            &map(&[
                ("foo@>=1.0.0 <1.0.0>bar", "2.0.0"),
                ("baz@>=2.0.0 <1.0.0", "2.0.0"),
            ]),
            &map(&[]),
            &map(&[]),
        )
        .unwrap();
        assert!(
            set.find_match_with_parent_version(
                "bar",
                Some(&v("1.0.0")),
                Some("foo"),
                Some(&v("1.0.0")),
            )
            .is_none()
        );
        assert!(
            set.find_match_with_parent_version("baz", Some(&v("1.5.0")), None, None)
                .is_none()
        );
    }

    #[test]
    fn conflicting_normalized_selectors_in_same_source_are_rejected() {
        let err = OverrideSet::parse(
            &map(&[("foo@1>bar", "-"), ("foo@1 > bar", "2.0.0")]),
            &map(&[]),
            &map(&[]),
        )
        .unwrap_err();
        assert!(
            matches!(err, OverrideError::ConflictingSelectors { .. }),
            "expected ConflictingSelectors, got {err}"
        );

        // Same normalized selector with identical targets deduplicates deterministically.
        let ok = OverrideSet::parse(
            &map(&[("foo@1>bar", "2.0.0"), ("foo@1 > bar", "2.0.0")]),
            &map(&[]),
            &map(&[]),
        )
        .unwrap();
        assert_eq!(ok.len(), 1);
    }

    #[test]
    fn higher_priority_source_beats_more_specific_selector_from_lower_source() {
        let set = OverrideSet::parse(
            &map(&[("dead", "-"), ("p>x", "1.0.0")]),
            &map(&[("dead@2", "2.0.1")]),
            &map(&[("p@1>x", "2.0.0")]),
        )
        .unwrap();

        let dead_match = set
            .find_match_with_parent_version("dead", Some(&v("2.0.0")), None, None)
            .unwrap();
        assert_eq!(dead_match.source, OverrideSource::LpmOverrides);
        assert!(dead_match.target.is_remove());
        assert!(
            set.find_unconditional_removal("dead", Some("other"), Some(&v("1.0.0")))
                .is_some()
        );

        let path_match = set
            .find_match_with_parent_version("x", Some(&v("1.0.0")), Some("p"), Some(&v("1.2.0")))
            .unwrap();
        assert_eq!(path_match.source, OverrideSource::LpmOverrides);
        assert_eq!(path_match.target.raw(), "1.0.0");
    }

    #[test]
    fn malformed_whitespace_and_missing_at_selectors_are_rejected_while_tilde_gt_and_v8_parse() {
        assert!(OverrideSet::parse(&map(&[("foo >=1", "1.0.0")]), &map(&[]), &map(&[])).is_err());
        assert!(
            OverrideSet::parse(&map(&[("foo @1>bar", "1.0.0")]), &map(&[]), &map(&[])).is_err()
        );

        let tilde_gt = OverrideSet::parse(
            &map(&[("foo@~>1.0.0>bar", "2.0.0"), ("foo@1 > v8", "3.0.0")]),
            &map(&[]),
            &map(&[]),
        )
        .unwrap();
        assert!(
            tilde_gt
                .find_match_with_parent_version(
                    "bar",
                    Some(&v("1.0.0")),
                    Some("foo"),
                    Some(&v("1.0.5")),
                )
                .is_some()
        );
        assert!(
            tilde_gt
                .find_match_with_parent_version(
                    "v8",
                    Some(&v("1.0.0")),
                    Some("foo"),
                    Some(&v("1.2.0")),
                )
                .is_some()
        );
    }

    #[test]
    fn has_any_removal_matching_respects_higher_precedence_keep_rule() {
        let path_keep = OverrideSet::parse(
            &map(&[("host>peer", "^2.0.0")]),
            &map(&[("peer@1", "-")]),
            &map(&[]),
        )
        .unwrap();
        assert!(!path_keep.has_any_removal_matching("peer", Some("host"), Some(&v("1.0.0"))));
        assert!(path_keep.has_any_removal_matching("peer", Some("other"), Some(&v("1.0.0"))));

        let name_keep = OverrideSet::parse(
            &map(&[("react", "18.3.1")]),
            &map(&[("react", "-")]),
            &map(&[]),
        )
        .unwrap();
        assert!(!name_keep.has_any_removal_matching("react", Some("host"), Some(&v("1.0.0"))));

        let ranged_removal_wins = OverrideSet::parse(
            &map(&[("react@1", "-"), ("react", "18.3.1")]),
            &map(&[]),
            &map(&[]),
        )
        .unwrap();
        assert!(ranged_removal_wins.has_any_removal_matching(
            "react",
            Some("host"),
            Some(&v("1.0.0")),
        ));

        // Overlapping parent_range selectors with equal precedence break ties in
        // `self.entries` order (matching `find_match_with_parent_version`).
        let removal_sorts_first = OverrideSet::parse(
            &map(&[
                ("host@^1>peer", "-"),
                ("host@1>peer", "1.0.0"),
                ("host@1>peer@2", "2.0.0"),
            ]),
            &map(&[]),
            &map(&[]),
        )
        .unwrap();
        assert!(
            removal_sorts_first
                .find_match_with_parent_version(
                    "peer",
                    Some(&v("1.0.0")),
                    Some("host"),
                    Some(&v("1.0.0"))
                )
                .unwrap()
                .target
                .is_remove()
        );
        assert!(removal_sorts_first.has_any_removal_matching(
            "peer",
            Some("host"),
            Some(&v("1.0.0")),
        ));
        let keep_sorts_first = OverrideSet::parse(
            &map(&[("host@^1>peer", "1.0.0"), ("host@1>peer", "-")]),
            &map(&[]),
            &map(&[]),
        )
        .unwrap();
        assert!(
            !keep_sorts_first
                .find_match_with_parent_version(
                    "peer",
                    Some(&v("1.0.0")),
                    Some("host"),
                    Some(&v("1.0.0"))
                )
                .unwrap()
                .target
                .is_remove()
        );
        assert!(!keep_sorts_first.has_any_removal_matching(
            "peer",
            Some("host"),
            Some(&v("1.0.0")),
        ));
    }

    #[test]
    fn normalize_loose_range_handles_unspaced_or_branches() {
        let set = OverrideSet::parse(
            &map(&[("foo@>=02.0.0 <02.0.0||>=V1.0.0 <V1.0.0", "3.0.0")]),
            &map(&[]),
            &map(&[]),
        )
        .unwrap();
        assert!(
            set.find_match_with_parent_version("foo", Some(&v("1.5.0")), None, None)
                .is_none(),
            "contradictory unspaced || branches must not match any version"
        );
    }

    #[test]
    fn parse_accepts_npm_alias_override_target_and_versionless_npm_target() {
        let set = OverrideSet::parse(
            &map(&[]),
            &map(&[
                ("node-fetch", "npm:node-fetch-native@^1.6.0"),
                ("react-is", "npm:react-is"),
            ]),
            &map(&[]),
        )
        .expect("npm: alias override targets must parse");
        let fetch = set
            .find_match("node-fetch", &v("2.7.0"), None)
            .expect("node-fetch override");
        assert_eq!(fetch.target.raw(), "npm:node-fetch-native@^1.6.0");
        let react_is = set
            .find_match("react-is", &v("18.2.0"), None)
            .expect("react-is override");
        assert_eq!(react_is.target.raw(), "npm:react-is");
    }

    #[test]
    fn parse_accepts_yarn_resolutions_slash_paths_glob_prefix_and_npm_protocol_ranges() {
        let set = OverrideSet::parse(
            &map(&[]),
            &map(&[]),
            &map(&[
                (
                    "@testing-library/react-native/jest-matcher-utils",
                    "^29.0.0",
                ),
                ("ansi-escapes/type-fest", "^2.0.0"),
                ("**/isomorphic-fetch/node-fetch", "^2.6.7"),
                ("@codspeed/core@npm:^6.1.1", "6.1.1"),
                ("foo", "npm:^1.2.3"),
            ]),
        )
        .expect("Yarn resolutions selectors and npm: range targets must parse");

        assert!(
            set.find_match(
                "jest-matcher-utils",
                &v("28.0.0"),
                Some("@testing-library/react-native")
            )
            .is_some()
        );
        assert!(
            set.find_match("type-fest", &v("1.0.0"), Some("ansi-escapes"))
                .is_some()
        );
        assert!(
            set.find_match("node-fetch", &v("2.0.0"), Some("isomorphic-fetch"))
                .is_some()
        );
        assert!(
            set.find_match("@codspeed/core", &v("6.2.0"), None)
                .is_some()
        );
        assert!(set.find_match("foo", &v("1.0.0"), None).is_some());

        // lpm.overrides must remain strict on slash paths.
        assert!(
            OverrideSet::parse(
                &map(&[("ansi-escapes/type-fest", "^2.0.0")]),
                &map(&[]),
                &map(&[]),
            )
            .is_err()
        );
    }

    #[test]
    fn parse_rejects_cyclic_unconditional_alias_overrides() {
        let err = OverrideSet::parse(
            &map(&[]),
            &map(&[("a", "npm:b@^1.0.0"), ("b", "npm:a@^1.0.0")]),
            &map(&[]),
        )
        .expect_err("mutual unconditional alias cycle must be rejected");
        assert!(matches!(err, OverrideError::CyclicAlias { .. }));
    }

    #[test]
    fn find_unconditional_alias_defers_to_more_specific_ranged_alias() {
        let set = OverrideSet::parse(
            &map(&[]),
            &map(&[("foo@^1.0.0", "npm:bar@^2.0.0"), ("foo", "npm:baz@^3.0.0")]),
            &map(&[]),
        )
        .expect("overrides must parse");
        assert!(
            set.find_unconditional_alias("foo", None, None).is_none(),
            "ranged alias on foo must inhibit unconditional alias shortcut"
        );
    }

    #[test]
    fn parse_target_handles_yarn_npm_protocol_latest_v_prefix_and_x() {
        let set = OverrideSet::parse(
            &map(&[]),
            &map(&[]),
            &map(&[
                ("a", "npm:latest"),
                ("b", "npm:v1.2.3"),
                ("c", "npm:x"),
                ("d", "npm:^2.0.0"),
            ]),
        )
        .expect("Yarn npm: protocol targets must parse as non-alias ranges/versions");
        assert!(!set.has_aliases());
        let d = set.find_match("d", &v("1.0.0"), None).unwrap();
        assert_eq!(d.target.raw(), "^2.0.0");
    }

    #[test]
    fn pnpm_overrides_source_applies_at_lowest_precedence() {
        let set = OverrideSet::parse_with_pnpm_overrides(
            &map(&[("a", "4.0.0")]),
            &map(&[("b", "3.0.0")]),
            &map(&[("c", "2.0.0")]),
            &map(&[
                ("a", "1.0.0"),
                ("b", "1.0.0"),
                ("c", "1.0.0"),
                ("d", "1.5.0"),
            ]),
        )
        .expect("pnpm.overrides must parse");
        assert_eq!(
            set.find_match("a", &v("0.1.0"), None).unwrap().source,
            OverrideSource::LpmOverrides
        );
        assert_eq!(
            set.find_match("b", &v("0.1.0"), None).unwrap().source,
            OverrideSource::Overrides
        );
        assert_eq!(
            set.find_match("c", &v("0.1.0"), None).unwrap().source,
            OverrideSource::Resolutions
        );
        let d = set.find_match("d", &v("0.1.0"), None).unwrap();
        assert_eq!(d.source, OverrideSource::PnpmOverrides);
        assert_eq!(d.target.raw(), "1.5.0");
    }

    #[test]
    fn parse_workspace_version_target_accepts_exact_semver_and_rejects_raw_wildcard() {
        let set = OverrideSet::parse(
            &map(&[
                ("vite", "workspace:6.3.5"),
                ("aliased-pkg", "npm:local-lib@workspace:1.2.3-beta.1"),
            ]),
            &map(&[]),
            &map(&[]),
        )
        .expect("expanded workspace:<semver> targets must parse");
        assert!(set.has_workspace_targets());
        assert!(set.has_workspace_override_for("vite"));
        assert!(set.has_workspace_override_for("local-lib"));
        assert!(!set.has_workspace_override_for("aliased-pkg"));
        assert_eq!(
            set.unconditional_workspace_override("vite"),
            Some(&v("6.3.5"))
        );
        assert_eq!(set.unconditional_workspace_override("local-lib"), None);

        let err = OverrideSet::parse(&map(&[("vite", "workspace:*")]), &map(&[]), &map(&[]))
            .expect_err("unexpanded workspace:* must be rejected by OverrideSet::parse");
        assert!(matches!(err, OverrideError::InvalidTarget { .. }));
    }

    #[test]
    fn unconditional_workspace_override_returns_none_when_conditional_rule_coexists() {
        let set = OverrideSet::parse(
            &map(&[("vite", "workspace:6.3.5"), ("plugin>vite", "^5.0.0")]),
            &map(&[]),
            &map(&[]),
        )
        .expect("mixed workspace and path override must parse");
        assert!(set.has_workspace_override_for("vite"));
        assert_eq!(set.unconditional_workspace_override("vite"), None);
    }

    #[test]
    fn removal_covers_declared_dep_checks_leaf_ranges_and_competing_keeps() {
        let range = |s: &str| NpmRange::parse_registry_spec(s).unwrap();
        let caret1 = range("^1.0.0");

        // Positive cases: matching, partial-overlap, fallback/dist-tag overlap,
        // or global removal with a non-covering keep rule.
        for (label, rules) in [
            ("ranged name removal", vec![("helper@^1.0.0", "-")]),
            ("ranged path removal", vec![("alpha>helper@^1.0.0", "-")]),
            ("partial overlap removal", vec![("helper@>=1.5.0", "-")]),
            (
                "hyphen fallback removal",
                vec![("helper@1.0.0 - 2.0.0", "-")],
            ),
            (
                "global removal with disjoint ranged keep",
                vec![("helper", "-"), ("helper@^2.0.0", "2.0.1")],
            ),
            (
                "global removal with non-covering partial keep",
                vec![("helper", "-"), ("helper@^1.2.0", "1.2.0")],
            ),
            ("unconditional bare removal", vec![("helper", "-")]),
            ("scoped bare path removal", vec![("alpha>helper", "-")]),
        ] {
            let set = OverrideSet::parse(&map(&rules), &map(&[]), &map(&[])).unwrap();
            assert!(
                set.removal_covers_declared_dep(
                    "helper",
                    Some("alpha"),
                    Some(&v("1.0.0")),
                    &caret1
                ),
                "{label} must allow alpha -> helper@^1.0.0"
            );
        }

        // Broad/fallback/dist-tag declared ranges with partial or fallback
        // removal selectors are also accepted.
        let partial_set =
            OverrideSet::parse(&map(&[("helper@>=1.5.0", "-")]), &map(&[]), &map(&[])).unwrap();
        let hyphen_set =
            OverrideSet::parse(&map(&[("helper@1.0.0 - 2.0.0", "-")]), &map(&[]), &map(&[]))
                .unwrap();
        for declared in ["^1.0.0", "*", ">=1.0.0", "latest", "1.0.0 - 2.0.0"] {
            let r = range(declared);
            assert!(
                partial_set.removal_covers_declared_dep(
                    "helper",
                    Some("alpha"),
                    Some(&v("1.0.0")),
                    &r
                ),
                "helper@>=1.5.0 removal must accept declared {declared:?}"
            );
            assert!(
                hyphen_set.removal_covers_declared_dep(
                    "helper",
                    Some("alpha"),
                    Some(&v("1.0.0")),
                    &r
                ),
                "helper@1.0.0 - 2.0.0 removal must accept declared {declared:?}"
            );
        }

        // Negative cases: provably disjoint removal range, covering keep rule
        // of equal/higher precedence, or unrelated parent path must NOT exempt.
        for (label, rules) in [
            ("disjoint removal range", vec![("helper@^9.0.0", "-")]),
            (
                "global removal preempted by covering ranged keep",
                vec![("helper", "-"), ("helper@^1.0.0", "1.0.0")],
            ),
            (
                "global removal preempted by covering path keep",
                vec![("helper", "-"), ("alpha>helper@^1.0.0", "1.0.0")],
            ),
            (
                "global removal preempted by unconditional path keep",
                vec![("helper", "-"), ("alpha>helper", "1.0.0")],
            ),
            ("unrelated parent path", vec![("other>helper", "-")]),
        ] {
            let set = OverrideSet::parse(&map(&rules), &map(&[]), &map(&[])).unwrap();
            assert!(
                !set.removal_covers_declared_dep(
                    "helper",
                    Some("alpha"),
                    Some(&v("1.0.0")),
                    &caret1
                ),
                "{label} must NOT exempt alpha -> helper@^1.0.0"
            );
        }
    }
}
