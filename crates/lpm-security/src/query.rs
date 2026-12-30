//! CSS-like selector engine for querying the dependency tree.
//!
//! Parses selectors like `:eval`, `:network:shell`, `:eval,:network`,
//! `:not(:built)`, `#express`, `:root > :scripts`, `:critical`.
//!
//! ## Selector syntax
//!
//! - `:pseudo-class` — behavioral tag, state, or severity alias
//! - `#name` — exact package name match
//! - `:not(...)` — negation
//! - `:a:b` — AND (juxtaposition)
//! - `:a,:b` — OR (comma-separated union)
//! - `>` — direct dependency combinator
//! - `:root` — the project itself (package.json)
//!
//! ## Severity aliases
//!
//! - `:critical` includes obfuscation, protestware, and credential exfiltration
//! - `:high` = `:eval` OR `:child-process` OR `:shell` OR `:dynamic-require` OR `:scripts` OR `:vulnerable`
//! - `:medium` = `:network` OR `:git-dep` OR `:http-dep` OR `:wildcard-dep` OR `:no-license` OR `:native`
//! - `:info` = `:fs` OR `:crypto` OR `:env` OR `:ws` OR `:possible-obfuscation` OR `:high-entropy` OR `:telemetry` OR `:trivial` OR `:copyleft` OR `:custom-license` OR `:minified` OR `:url-strings`

use crate::behavioral::PackageAnalysis;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::Arc;

/// Maximum nesting depth allowed in a parsed selector expression.
pub const MAX_SELECTOR_DEPTH: usize = 32;

/// Maximum AST nodes allowed in a single parsed selector expression.
pub const MAX_SELECTOR_NODES: usize = 256;

/// Maximum byte length allowed for a single quoted or raw selector argument.
const MAX_SELECTOR_ARG_LEN: usize = 256;

/// Data and graph capabilities a selector requires to evaluate.
///
/// Consumers declare the capabilities they provide, and any selector requiring
/// an unprovided capability is rejected before evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct QueryCapabilities(u32);

impl QueryCapabilities {
    pub const EMPTY: Self = Self(0);
    pub const IDENTITY: Self = Self(1 << 0);
    pub const BEHAVIORAL: Self = Self(1 << 1);
    pub const SCRIPTS: Self = Self(1 << 2);
    pub const BUILT: Self = Self(1 << 3);
    pub const VULNERABILITIES: Self = Self(1 << 4);
    pub const DEPRECATIONS: Self = Self(1 << 5);
    pub const SKILLS: Self = Self(1 << 6);
    pub const SECURITY_VERDICT: Self = Self(1 << 7);
    pub const DEPENDENCY_GRAPH: Self = Self(1 << 8);
    pub const ROOT: Self = Self(1 << 9);
    pub const WORKSPACE_ROOT: Self = Self(1 << 10);
    pub const SCOPE: Self = Self(1 << 11);
    pub const ATTRIBUTES: Self = Self(1 << 12);
    pub const LOCKFILE_METADATA: Self = Self(1 << 13);
    pub const MANIFEST_METADATA: Self = Self(1 << 14);
    pub const TRUST: Self = Self(1 << 15);
    pub const DIFF: Self = Self(1 << 16);
    pub const INVENTORY: Self = Self(1 << 17);

    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[inline]
    pub const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// Result-count constraint for CI gates (`--expect` / `--assert-none`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpectConstraint {
    Eq(usize),
    Ne(usize),
    Gt(usize),
    Ge(usize),
    Lt(usize),
    Le(usize),
}

impl ExpectConstraint {
    /// Parse a comparison expression such as `0`, `=0`, `==0`, `!=0`, `>0`,
    /// `>=1`, `<5`, or `<=3`.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("expected a count comparison such as `0`, `>0`, or `<=3`".into());
        }

        let (op, rest) = if let Some(rest) = trimmed.strip_prefix("==") {
            ("==", rest)
        } else if let Some(rest) = trimmed.strip_prefix("!=") {
            ("!=", rest)
        } else if let Some(rest) = trimmed.strip_prefix(">=") {
            (">=", rest)
        } else if let Some(rest) = trimmed.strip_prefix("<=") {
            ("<=", rest)
        } else if let Some(rest) = trimmed.strip_prefix('=') {
            ("=", rest)
        } else if let Some(rest) = trimmed.strip_prefix('>') {
            (">", rest)
        } else if let Some(rest) = trimmed.strip_prefix('<') {
            ("<", rest)
        } else {
            ("", trimmed)
        };

        let digits = rest.trim();
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!(
                "invalid expectation `{raw}`: expected an operator (`=`, `!=`, `>`, `>=`, `<`, `<=`) followed by a non-negative integer"
            ));
        }
        let value = digits
            .parse::<usize>()
            .map_err(|_| format!("invalid expectation `{raw}`: count is out of range"))?;

        Ok(match op {
            "" | "=" | "==" => Self::Eq(value),
            "!=" => Self::Ne(value),
            ">" => Self::Gt(value),
            ">=" => Self::Ge(value),
            "<" => Self::Lt(value),
            "<=" => Self::Le(value),
            _ => unreachable!(),
        })
    }

    /// Whether the constraint is guaranteed to hold for every count in the
    /// possible interval `[matched, matched + undecided]`.
    #[inline]
    pub fn is_satisfied(self, matched: usize, undecided: usize) -> bool {
        let max = matched.checked_add(undecided);
        match self {
            Self::Eq(n) => undecided == 0 && matched == n,
            Self::Ne(n) => n < matched || max.is_some_and(|hi| n > hi),
            Self::Gt(n) => matched > n,
            Self::Ge(n) => matched >= n,
            Self::Lt(n) => max.is_some_and(|hi| hi < n),
            Self::Le(n) => max.is_some_and(|hi| hi <= n),
        }
    }
}

/// First unsupported selector construct reported by a capability allowlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsupportedSelector {
    PseudoClass(PseudoClass),
    Feature(&'static str),
}

impl UnsupportedSelector {
    pub fn display_name(self) -> &'static str {
        match self {
            Self::PseudoClass(class) => class.display_name(),
            Self::Feature(name) => name,
        }
    }
}

impl fmt::Display for ExpectConstraint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Eq(n) => write!(formatter, "{n}"),
            Self::Ne(n) => write!(formatter, "!={n}"),
            Self::Gt(n) => write!(formatter, ">{n}"),
            Self::Ge(n) => write!(formatter, ">={n}"),
            Self::Lt(n) => write!(formatter, "<{n}"),
            Self::Le(n) => write!(formatter, "<={n}"),
        }
    }
}

/// Package attribute target for `[attr ...]` selectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AttrName {
    Name,
    Version,
    License,
    Private,
}

impl AttrName {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "name" => Some(Self::Name),
            "version" => Some(Self::Version),
            "license" => Some(Self::License),
            "private" => Some(Self::Private),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Version => "version",
            Self::License => "license",
            Self::Private => "private",
        }
    }

    pub const fn capabilities(self) -> QueryCapabilities {
        match self {
            Self::Name | Self::Version => QueryCapabilities::ATTRIBUTES,
            Self::License | Self::Private => QueryCapabilities::MANIFEST_METADATA,
        }
    }
}

/// Comparison operator for `[attr ...]` selectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AttrOp {
    Exists,
    Eq,
    Prefix,
    Suffix,
    Contains,
}

impl AttrOp {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exists => "",
            Self::Eq => "=",
            Self::Prefix => "^=",
            Self::Suffix => "$=",
            Self::Contains => "*=",
        }
    }
}

/// A parsed `[attr]` or `[attr op value]` attribute selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttrSelector {
    pub name: AttrName,
    pub op: AttrOp,
    pub value: Option<String>,
}

impl AttrSelector {
    fn matches_str(&self, candidate: &str) -> bool {
        match (self.op, self.value.as_deref()) {
            (AttrOp::Exists, _) => !candidate.is_empty(),
            (AttrOp::Eq, Some(val)) => candidate == val,
            (AttrOp::Prefix, Some(val)) => candidate.starts_with(val),
            (AttrOp::Suffix, Some(val)) => candidate.ends_with(val),
            (AttrOp::Contains, Some(val)) => candidate.contains(val),
            (_, None) => false,
        }
    }
}

/// Lockfile package source classification for `:type(...)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SourceKind {
    Registry,
    Git,
    Tarball,
    File,
    Link,
    Workspace,
}

impl SourceKind {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "registry" => Some(Self::Registry),
            "git" => Some(Self::Git),
            "tarball" => Some(Self::Tarball),
            "file" | "directory" => Some(Self::File),
            "link" => Some(Self::Link),
            "workspace" => Some(Self::Workspace),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Registry => "registry",
            Self::Git => "git",
            Self::Tarball => "tarball",
            Self::File => "file",
            Self::Link => "link",
            Self::Workspace => "workspace",
        }
    }
}

/// Ordering operator for `:age(...)` and `:size(...)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CompareOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl CompareOp {
    fn parse_prefix(input: &str) -> Option<(Self, &str)> {
        if let Some(rest) = input.strip_prefix("==") {
            Some((Self::Eq, rest))
        } else if let Some(rest) = input.strip_prefix("!=") {
            Some((Self::Ne, rest))
        } else if let Some(rest) = input.strip_prefix("<=") {
            Some((Self::Le, rest))
        } else if let Some(rest) = input.strip_prefix(">=") {
            Some((Self::Ge, rest))
        } else if let Some(rest) = input.strip_prefix('=') {
            Some((Self::Eq, rest))
        } else if let Some(rest) = input.strip_prefix('<') {
            Some((Self::Lt, rest))
        } else if let Some(rest) = input.strip_prefix('>') {
            Some((Self::Gt, rest))
        } else {
            None
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Eq => "=",
            Self::Ne => "!=",
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
        }
    }

    #[inline]
    pub const fn matches_u64(self, actual: u64, threshold: u64) -> bool {
        match self {
            Self::Eq => actual == threshold,
            Self::Ne => actual != threshold,
            Self::Lt => actual < threshold,
            Self::Le => actual <= threshold,
            Self::Gt => actual > threshold,
            Self::Ge => actual >= threshold,
        }
    }
}

/// Time unit for `:age(...)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DurationUnit {
    Seconds,
    Minutes,
    Hours,
    Days,
    Weeks,
    Years,
}

impl DurationUnit {
    const fn multiplier_secs(self) -> u64 {
        match self {
            Self::Seconds => 1,
            Self::Minutes => 60,
            Self::Hours => 3_600,
            Self::Days => 86_400,
            Self::Weeks => 7 * 86_400,
            Self::Years => 365 * 86_400,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Seconds => "s",
            Self::Minutes => "m",
            Self::Hours => "h",
            Self::Days => "d",
            Self::Weeks => "w",
            Self::Years => "y",
        }
    }
}

/// Parsed duration comparison for `:age(...)`, e.g. `<7d` or `>=30d`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DurationComparison {
    pub op: CompareOp,
    pub amount: u64,
    pub unit: DurationUnit,
    pub secs: u64,
}

impl DurationComparison {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let (op, rest) = CompareOp::parse_prefix(trimmed).ok_or_else(|| {
            format!(
                "invalid age comparison '{raw}': expected an operator (<, <=, >, >=, =, !=) followed by a duration such as <7d or >=24h"
            )
        })?;
        let rest = rest.trim();
        let digit_end = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digit_end == 0 {
            return Err(format!(
                "invalid age duration '{raw}': expected a non-negative integer before the unit (s, m, h, d, w, y)"
            ));
        }
        let amount = rest[..digit_end]
            .parse::<u64>()
            .map_err(|_| format!("invalid age duration '{raw}': number is out of range"))?;
        let unit_str = rest[digit_end..].trim();
        let unit = match unit_str.to_ascii_lowercase().as_str() {
            "s" => DurationUnit::Seconds,
            "m" => DurationUnit::Minutes,
            "h" => DurationUnit::Hours,
            "d" => DurationUnit::Days,
            "w" => DurationUnit::Weeks,
            "y" => DurationUnit::Years,
            _ => {
                return Err(format!(
                    "invalid age unit '{unit_str}' in '{raw}': expected one of s, m, h, d, w, y"
                ));
            }
        };
        let secs = amount
            .checked_mul(unit.multiplier_secs())
            .ok_or_else(|| format!("age duration '{raw}' overflows supported range"))?;
        Ok(Self {
            op,
            amount,
            unit,
            secs,
        })
    }

    #[inline]
    pub const fn matches_secs(self, age_secs: u64) -> bool {
        self.op.matches_u64(age_secs, self.secs)
    }
}

/// Byte-size unit for `:size(...)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SizeUnit {
    Bytes,
    Kilobytes,
    Megabytes,
    Gigabytes,
}

impl SizeUnit {
    const fn multiplier_bytes(self) -> u64 {
        match self {
            Self::Bytes => 1,
            Self::Kilobytes => 1024,
            Self::Megabytes => 1024 * 1024,
            Self::Gigabytes => 1024 * 1024 * 1024,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bytes => "B",
            Self::Kilobytes => "KB",
            Self::Megabytes => "MB",
            Self::Gigabytes => "GB",
        }
    }
}

/// Parsed byte-size comparison for `:size(...)`, e.g. `>10MB` or `<=512KB`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SizeComparison {
    pub op: CompareOp,
    pub amount: u64,
    pub unit: SizeUnit,
    pub bytes: u64,
}

impl SizeComparison {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let (op, rest) = CompareOp::parse_prefix(trimmed).ok_or_else(|| {
            format!(
                "invalid size comparison '{raw}': expected an operator (<, <=, >, >=, =, !=) followed by a size such as >10MB or <=512KB"
            )
        })?;
        let rest = rest.trim();
        let digit_end = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digit_end == 0 {
            return Err(format!(
                "invalid size value '{raw}': expected a non-negative integer before the unit (B, KB, KiB, MB, MiB, GB, GiB)"
            ));
        }
        let amount = rest[..digit_end]
            .parse::<u64>()
            .map_err(|_| format!("invalid size value '{raw}': number is out of range"))?;
        let unit_str = rest[digit_end..].trim();
        let unit = match unit_str.to_ascii_lowercase().as_str() {
            "" | "b" => SizeUnit::Bytes,
            "k" | "kb" | "kib" => SizeUnit::Kilobytes,
            "m" | "mb" | "mib" => SizeUnit::Megabytes,
            "g" | "gb" | "gib" => SizeUnit::Gigabytes,
            _ => {
                return Err(format!(
                    "invalid size unit '{unit_str}' in '{raw}': expected one of B, KB, KiB, MB, MiB, GB, GiB"
                ));
            }
        };
        let bytes = amount
            .checked_mul(unit.multiplier_bytes())
            .ok_or_else(|| format!("size value '{raw}' overflows supported range"))?;
        Ok(Self {
            op,
            amount,
            unit,
            bytes,
        })
    }

    #[inline]
    pub const fn matches_bytes(self, actual_bytes: u64) -> bool {
        self.op.matches_u64(actual_bytes, self.bytes)
    }
}

/// Runtime engine target for `:engine(...)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EngineKind {
    Node,
}

impl EngineKind {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "node" => Some(Self::Node),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Node => "node",
        }
    }
}

/// Semantic lockfile diff field for `:changed(...)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DiffField {
    Version,
    Integrity,
    Provenance,
    Source,
    Patch,
    Dependencies,
}

impl DiffField {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "version" => Some(Self::Version),
            "integrity" => Some(Self::Integrity),
            "provenance" => Some(Self::Provenance),
            "source" => Some(Self::Source),
            "patch" => Some(Self::Patch),
            "dependencies" => Some(Self::Dependencies),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Version => "version",
            Self::Integrity => "integrity",
            Self::Provenance => "provenance",
            Self::Source => "source",
            Self::Patch => "patch",
            Self::Dependencies => "dependencies",
        }
    }
}

/// Pre-parsed strict semver range for `:semver(...)`.
#[derive(Debug, Clone)]
pub struct SemverSelector {
    raw: String,
    req: Arc<lpm_semver::StrictVersionReq>,
}

impl SemverSelector {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("empty semver range in :semver()".into());
        }
        let req = lpm_semver::StrictVersionReq::parse(trimmed)
            .map_err(|error| format!("invalid semver range '{trimmed}' in :semver(): {error}"))?;
        Ok(Self {
            raw: trimmed.to_owned(),
            req: Arc::new(req),
        })
    }

    pub fn raw(&self) -> &str {
        &self.raw
    }

    #[inline]
    pub fn matches(&self, version: &lpm_semver::Version) -> bool {
        self.req.matches(version)
    }
}

impl PartialEq for SemverSelector {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl Eq for SemverSelector {}

/// A parsed selector expression.
#[derive(Debug, Clone, PartialEq)]
pub enum Selector {
    /// Match a single pseudo-class (`:eval`, `:network`, etc.)
    PseudoClass(PseudoClass),
    /// Match a package by exact name (`#express`)
    Id(String),
    /// Match a package attribute (`[name^="@scope/"]`, `[license="MIT"]`, `[private=true]`)
    Attr(AttrSelector),
    /// Match package version against a semver range (`:semver("^4.17.0")`)
    Semver(SemverSelector),
    /// Match package source kind (`:type(git, tarball)`)
    SourceType(Vec<SourceKind>),
    /// Match declared script phase name (`:script(postinstall)`)
    Script(Vec<String>),
    /// Match verified provenance publisher glob (`:provenance("github:org/*")`)
    Provenance(Vec<String>),
    /// Match package publish age (`:age(<7d)`)
    Age(DurationComparison),
    /// Match package unpacked byte size (`:size(>10MB)`)
    Size(SizeComparison),
    /// Match platform restrictions (`:platform(linux, arm64)`)
    Platform(Vec<String>),
    /// Match compatibility with a runtime engine version (`:engine(node, "20.0.0")`).
    ///
    /// Packages that declare no `engines` constraint are treated as compatible
    /// (matching) so `:not(:engine(node, "20"))` selects only packages whose
    /// declared range excludes Node 20.
    Engine {
        engine: EngineKind,
        target: lpm_semver::Version,
    },
    /// Match URL domains extracted during local behavioral analysis (`:domain("*.evil.com")`)
    Domain(Vec<String>),
    /// Match behavioral tags observed exclusively in test files (`:test-only(eval)`)
    TestOnly(Vec<PseudoClass>),
    /// AND: all sub-selectors must match (`:eval:network`)
    And(Vec<Selector>),
    /// OR: any sub-selector must match (`:eval,:network`)
    Or(Vec<Selector>),
    /// Grouped OR: `:is(a, b, ...)`
    Is(Vec<Selector>),
    /// NOT: the sub-selector must NOT match (`:not(:eval)`)
    Not(Box<Selector>),
    /// Direct dependency combinator: `parent > child`
    DirectChild {
        parent: Box<Selector>,
        child: Box<Selector>,
    },
    /// Transitive descendant combinator: `ancestor >> descendant`
    Descendant {
        ancestor: Box<Selector>,
        descendant: Box<Selector>,
    },
    /// Direct child predicate: `:has(<sel>)` (matches packages with a direct child matching `<sel>`)
    Has(Box<Selector>),
    /// Transitive dependency predicate: `:depends-on(<sel>)` (matches packages transitively depending on `<sel>`)
    DependsOn(Box<Selector>),
    /// Semantic lockfile diff predicate: `:changed(integrity, provenance, ...)`
    Changed(Vec<DiffField>),
    /// Match one of the named Agent Skills (`:skill(a, b)`): the skill under
    /// evaluation when one is, otherwise any skill the package ships.
    Skill(Vec<String>),
}

impl Selector {
    /// All data and graph capabilities required to evaluate this selector.
    pub fn capabilities(&self) -> QueryCapabilities {
        match self {
            Self::PseudoClass(class) => class.capabilities(),
            Self::Id(_) => QueryCapabilities::IDENTITY,
            Self::Attr(attr) => attr.name.capabilities(),
            Self::Semver(_) => QueryCapabilities::ATTRIBUTES,
            Self::SourceType(_)
            | Self::Provenance(_)
            | Self::Age(_)
            | Self::Size(_)
            | Self::Platform(_)
            | Self::Engine { .. } => QueryCapabilities::LOCKFILE_METADATA,
            Self::Script(_) => QueryCapabilities::MANIFEST_METADATA,
            Self::Domain(_) | Self::TestOnly(_) => QueryCapabilities::BEHAVIORAL,
            Self::Changed(_) => QueryCapabilities::DIFF,
            Self::Skill(_) => QueryCapabilities::SKILLS,
            Self::And(parts) | Self::Or(parts) | Self::Is(parts) => {
                parts.iter().fold(QueryCapabilities::EMPTY, |acc, part| {
                    acc.union(part.capabilities())
                })
            }
            Self::Not(inner) => inner.capabilities(),
            Self::DirectChild { parent, child } => QueryCapabilities::DEPENDENCY_GRAPH
                .union(parent.capabilities())
                .union(child.capabilities()),
            Self::Descendant {
                ancestor,
                descendant,
            } => QueryCapabilities::DEPENDENCY_GRAPH
                .union(ancestor.capabilities())
                .union(descendant.capabilities()),
            Self::Has(inner) | Self::DependsOn(inner) => {
                QueryCapabilities::DEPENDENCY_GRAPH.union(inner.capabilities())
            }
        }
    }

    /// Return the first construct in DFS order whose required capabilities are
    /// not covered by `allowed`. Covers pseudo-classes as well as attributes,
    /// parameterized selectors, `#id`, and graph combinators so consumers fail
    /// closed on any missing capability.
    pub fn first_unsupported_capability(
        &self,
        allowed: QueryCapabilities,
    ) -> Option<UnsupportedSelector> {
        match self {
            Self::PseudoClass(class) => (!allowed.contains(class.capabilities()))
                .then_some(UnsupportedSelector::PseudoClass(*class)),
            Self::Id(_) => (!allowed.contains(QueryCapabilities::IDENTITY))
                .then_some(UnsupportedSelector::Feature("#id")),
            Self::Attr(attr) => {
                if allowed.contains(attr.name.capabilities()) {
                    None
                } else {
                    Some(UnsupportedSelector::Feature(match attr.name {
                        AttrName::Name => "[name]",
                        AttrName::Version => "[version]",
                        AttrName::License => "[license]",
                        AttrName::Private => "[private]",
                    }))
                }
            }
            Self::Semver(_) => (!allowed.contains(QueryCapabilities::ATTRIBUTES))
                .then_some(UnsupportedSelector::Feature(":semver()")),
            Self::SourceType(_) => (!allowed.contains(QueryCapabilities::LOCKFILE_METADATA))
                .then_some(UnsupportedSelector::Feature(":type()")),
            Self::Script(_) => (!allowed.contains(QueryCapabilities::MANIFEST_METADATA))
                .then_some(UnsupportedSelector::Feature(":script()")),
            Self::Provenance(_) => (!allowed.contains(QueryCapabilities::LOCKFILE_METADATA))
                .then_some(UnsupportedSelector::Feature(":provenance()")),
            Self::Age(_) => (!allowed.contains(QueryCapabilities::LOCKFILE_METADATA))
                .then_some(UnsupportedSelector::Feature(":age()")),
            Self::Size(_) => (!allowed.contains(QueryCapabilities::LOCKFILE_METADATA))
                .then_some(UnsupportedSelector::Feature(":size()")),
            Self::Platform(_) => (!allowed.contains(QueryCapabilities::LOCKFILE_METADATA))
                .then_some(UnsupportedSelector::Feature(":platform()")),
            Self::Engine { .. } => (!allowed.contains(QueryCapabilities::LOCKFILE_METADATA))
                .then_some(UnsupportedSelector::Feature(":engine()")),
            Self::Domain(_) => (!allowed.contains(QueryCapabilities::BEHAVIORAL))
                .then_some(UnsupportedSelector::Feature(":domain()")),
            Self::TestOnly(_) => (!allowed.contains(QueryCapabilities::BEHAVIORAL))
                .then_some(UnsupportedSelector::Feature(":test-only()")),
            Self::Changed(_) => (!allowed.contains(QueryCapabilities::DIFF))
                .then_some(UnsupportedSelector::Feature(":changed()")),
            Self::Skill(_) => (!allowed.contains(QueryCapabilities::SKILLS))
                .then_some(UnsupportedSelector::Feature(":skill()")),
            Self::And(parts) | Self::Or(parts) | Self::Is(parts) => parts
                .iter()
                .find_map(|part| part.first_unsupported_capability(allowed)),
            Self::Not(inner) => inner.first_unsupported_capability(allowed),
            Self::DirectChild { parent, child } => {
                if !allowed.contains(QueryCapabilities::DEPENDENCY_GRAPH) {
                    return Some(UnsupportedSelector::Feature(">"));
                }
                parent
                    .first_unsupported_capability(allowed)
                    .or_else(|| child.first_unsupported_capability(allowed))
            }
            Self::Descendant {
                ancestor,
                descendant,
            } => {
                if !allowed.contains(QueryCapabilities::DEPENDENCY_GRAPH) {
                    return Some(UnsupportedSelector::Feature(">>"));
                }
                ancestor
                    .first_unsupported_capability(allowed)
                    .or_else(|| descendant.first_unsupported_capability(allowed))
            }
            Self::Has(inner) => {
                if !allowed.contains(QueryCapabilities::DEPENDENCY_GRAPH) {
                    return Some(UnsupportedSelector::Feature(":has()"));
                }
                inner.first_unsupported_capability(allowed)
            }
            Self::DependsOn(inner) => {
                if !allowed.contains(QueryCapabilities::DEPENDENCY_GRAPH) {
                    return Some(UnsupportedSelector::Feature(":depends-on()"));
                }
                inner.first_unsupported_capability(allowed)
            }
        }
    }

    /// Return the first pseudo-class in DFS order whose capabilities are not
    /// covered by `allowed`. Prefer [`Self::first_unsupported_capability`] for
    /// full capability gating.
    pub fn first_unsupported_pseudo_class(
        &self,
        allowed: QueryCapabilities,
    ) -> Option<PseudoClass> {
        match self {
            Self::PseudoClass(class) => (!allowed.contains(class.capabilities())).then_some(*class),
            Self::Id(_)
            | Self::Attr(_)
            | Self::Semver(_)
            | Self::SourceType(_)
            | Self::Script(_)
            | Self::Provenance(_)
            | Self::Age(_)
            | Self::Size(_)
            | Self::Platform(_)
            | Self::Engine { .. }
            | Self::Domain(_)
            | Self::TestOnly(_)
            | Self::Changed(_)
            | Self::Skill(_) => None,
            Self::And(parts) | Self::Or(parts) | Self::Is(parts) => parts
                .iter()
                .find_map(|part| part.first_unsupported_pseudo_class(allowed)),
            Self::Not(inner) | Self::Has(inner) | Self::DependsOn(inner) => {
                inner.first_unsupported_pseudo_class(allowed)
            }
            Self::DirectChild { parent, child } => parent
                .first_unsupported_pseudo_class(allowed)
                .or_else(|| child.first_unsupported_pseudo_class(allowed)),
            Self::Descendant {
                ancestor,
                descendant,
            } => ancestor
                .first_unsupported_pseudo_class(allowed)
                .or_else(|| descendant.first_unsupported_pseudo_class(allowed)),
        }
    }

    /// Nesting depth of this AST (`0` for leaf atoms).
    pub fn depth(&self) -> usize {
        match self {
            Self::PseudoClass(_)
            | Self::Id(_)
            | Self::Attr(_)
            | Self::Semver(_)
            | Self::SourceType(_)
            | Self::Script(_)
            | Self::Provenance(_)
            | Self::Age(_)
            | Self::Size(_)
            | Self::Platform(_)
            | Self::Engine { .. }
            | Self::Domain(_)
            | Self::TestOnly(_)
            | Self::Changed(_)
            | Self::Skill(_) => 0,
            Self::And(parts) if parts.is_empty() => 0,
            Self::And(parts) | Self::Or(parts) => parts.iter().map(Self::depth).max().unwrap_or(0),
            Self::Is(parts) => 1 + parts.iter().map(Self::depth).max().unwrap_or(0),
            Self::Not(inner) | Self::Has(inner) | Self::DependsOn(inner) => 1 + inner.depth(),
            Self::DirectChild { parent, child } => 1 + parent.depth().max(child.depth()),
            Self::Descendant {
                ancestor,
                descendant,
            } => 1 + ancestor.depth().max(descendant.depth()),
        }
    }

    /// Return whether matching requires dependency or parent relationships.
    pub fn needs_dependency_graph(&self) -> bool {
        self.capabilities()
            .contains(QueryCapabilities::DEPENDENCY_GRAPH)
    }

    /// Return whether the selector refers to the owning workspace root.
    pub fn uses_workspace_root(&self) -> bool {
        self.capabilities()
            .contains(QueryCapabilities::WORKSPACE_ROOT)
    }

    /// Whether any pseudo-class in the selector, however nested, satisfies
    /// `predicate`.
    pub fn uses_pseudo_class(&self, predicate: impl Copy + Fn(PseudoClass) -> bool) -> bool {
        match self {
            Self::PseudoClass(class) => predicate(*class),
            Self::And(parts) | Self::Or(parts) | Self::Is(parts) => {
                parts.iter().any(|part| part.uses_pseudo_class(predicate))
            }
            Self::Not(inner) | Self::Has(inner) | Self::DependsOn(inner) => {
                inner.uses_pseudo_class(predicate)
            }
            Self::DirectChild { parent, child } => {
                parent.uses_pseudo_class(predicate) || child.uses_pseudo_class(predicate)
            }
            Self::Descendant {
                ancestor,
                descendant,
            } => ancestor.uses_pseudo_class(predicate) || descendant.uses_pseudo_class(predicate),
            Self::Id(_)
            | Self::Attr(_)
            | Self::Semver(_)
            | Self::SourceType(_)
            | Self::Script(_)
            | Self::Provenance(_)
            | Self::Age(_)
            | Self::Size(_)
            | Self::Platform(_)
            | Self::Engine { .. }
            | Self::Domain(_)
            | Self::TestOnly(_)
            | Self::Changed(_)
            | Self::Skill(_) => false,
        }
    }

    /// Return whether matching reads the skills a package ships.
    pub fn uses_skills(&self) -> bool {
        self.capabilities().contains(QueryCapabilities::SKILLS)
    }
}

fn write_quoted_selector_str(formatter: &mut fmt::Formatter<'_>, value: &str) -> fmt::Result {
    formatter.write_str("\"")?;
    for ch in value.chars() {
        match ch {
            '\\' => formatter.write_str("\\\\")?,
            '"' => formatter.write_str("\\\"")?,
            other => write!(formatter, "{other}")?,
        }
    }
    formatter.write_str("\"")
}

/// Writes the selector in canonical form, which parses back to an equal
/// selector: `,` and `>` get single spaces, `:skill()` names are joined by
/// `, `, and an empty conjunction is `*`.
impl fmt::Display for Selector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PseudoClass(class) => formatter.write_str(class.display_name()),
            Self::Id(id) => write!(formatter, "#{id}"),
            Self::Attr(attr) => {
                write!(formatter, "[{}", attr.name.as_str())?;
                if attr.op != AttrOp::Exists {
                    formatter.write_str(attr.op.as_str())?;
                    if let Some(value) = attr.value.as_deref() {
                        if attr.name == AttrName::Private {
                            formatter.write_str(value)?;
                        } else {
                            write_quoted_selector_str(formatter, value)?;
                        }
                    }
                }
                formatter.write_str("]")
            }
            Self::Semver(req) => {
                formatter.write_str(":semver(")?;
                write_quoted_selector_str(formatter, req.raw())?;
                formatter.write_str(")")
            }
            Self::SourceType(kinds) => {
                formatter.write_str(":type(")?;
                for (index, kind) in kinds.iter().enumerate() {
                    if index > 0 {
                        formatter.write_str(", ")?;
                    }
                    formatter.write_str(kind.as_str())?;
                }
                formatter.write_str(")")
            }
            Self::Script(phases) => {
                formatter.write_str(":script(")?;
                for (index, phase) in phases.iter().enumerate() {
                    if index > 0 {
                        formatter.write_str(", ")?;
                    }
                    formatter.write_str(phase)?;
                }
                formatter.write_str(")")
            }
            Self::Provenance(patterns) => {
                formatter.write_str(":provenance(")?;
                for (index, pattern) in patterns.iter().enumerate() {
                    if index > 0 {
                        formatter.write_str(", ")?;
                    }
                    write_quoted_selector_str(formatter, pattern)?;
                }
                formatter.write_str(")")
            }
            Self::Age(cmp) => write!(
                formatter,
                ":age({}{}{})",
                cmp.op.as_str(),
                cmp.amount,
                cmp.unit.as_str()
            ),
            Self::Size(cmp) => write!(
                formatter,
                ":size({}{}{})",
                cmp.op.as_str(),
                cmp.amount,
                cmp.unit.as_str()
            ),
            Self::Platform(tokens) => write!(formatter, ":platform({})", tokens.join(", ")),
            Self::Engine { engine, target } => {
                write!(formatter, ":engine({}, ", engine.as_str())?;
                write_quoted_selector_str(formatter, &target.to_string())?;
                formatter.write_str(")")
            }
            Self::Domain(patterns) => {
                formatter.write_str(":domain(")?;
                for (index, pattern) in patterns.iter().enumerate() {
                    if index > 0 {
                        formatter.write_str(", ")?;
                    }
                    write_quoted_selector_str(formatter, pattern)?;
                }
                formatter.write_str(")")
            }
            Self::TestOnly(tags) => {
                formatter.write_str(":test-only(")?;
                for (index, tag) in tags.iter().enumerate() {
                    if index > 0 {
                        formatter.write_str(", ")?;
                    }
                    formatter.write_str(tag.display_name().trim_start_matches(':'))?;
                }
                formatter.write_str(")")
            }
            Self::And(parts) if parts.is_empty() => formatter.write_str("*"),
            Self::And(parts) => parts
                .iter()
                .try_for_each(|part| write!(formatter, "{part}")),
            Self::Or(parts) => {
                for (index, part) in parts.iter().enumerate() {
                    if index > 0 {
                        formatter.write_str(", ")?;
                    }
                    write!(formatter, "{part}")?;
                }
                Ok(())
            }
            Self::Is(parts) => {
                formatter.write_str(":is(")?;
                for (index, part) in parts.iter().enumerate() {
                    if index > 0 {
                        formatter.write_str(", ")?;
                    }
                    write!(formatter, "{part}")?;
                }
                formatter.write_str(")")
            }
            Self::Not(inner) => write!(formatter, ":not({inner})"),
            Self::DirectChild { parent, child } => write!(formatter, "{parent} > {child}"),
            Self::Descendant {
                ancestor,
                descendant,
            } => write!(formatter, "{ancestor} >> {descendant}"),
            Self::Has(inner) => write!(formatter, ":has({inner})"),
            Self::DependsOn(inner) => write!(formatter, ":depends-on({inner})"),
            Self::Changed(fields) => {
                formatter.write_str(":changed(")?;
                for (index, field) in fields.iter().enumerate() {
                    if index > 0 {
                        formatter.write_str(", ")?;
                    }
                    formatter.write_str(field.as_str())?;
                }
                formatter.write_str(")")
            }
            Self::Skill(names) => write!(formatter, ":skill({})", names.join(", ")),
        }
    }
}

/// Group a behavioral tag belongs to. The behavioral tags split across three
/// groups: source-behavior tags (what the code does), supply-chain
/// tags (what the artifact looks like), and manifest tags (what
/// `package.json` declares).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TagGroup {
    /// Source-code behavior — what the package does at runtime.
    Source,
    /// Supply-chain / artifact-shape signals (obfuscation, minified, …).
    SupplyChain,
    /// `package.json` declarations (license, wildcard deps, …).
    Manifest,
}

impl fmt::Display for TagGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Source => write!(f, "source"),
            Self::SupplyChain => write!(f, "supply-chain"),
            Self::Manifest => write!(f, "manifest"),
        }
    }
}

/// One row of the behavioral-tag catalog — single source of truth for
/// the behavioral tags emitted by `lpm audit` / `lpm query`. Includes the CLI
/// token (e.g., `:eval`), the group it belongs to, the severity tier,
/// and a short user-facing description. The drift test in
/// `lpm-workflows` asserts the doc tables in `security-audit.mdx` and
/// `query.mdx` round-trip against this catalog exactly.
#[derive(Debug, Clone, Copy)]
pub struct BehavioralTagInfo {
    /// Typed selector used by query evaluation and other command surfaces.
    pub tag: PseudoClass,
    /// CLI token with leading colon (e.g., `:eval`).
    pub token: &'static str,
    /// Short label for summaries and audit results.
    pub label: &'static str,
    /// Group the tag belongs to.
    pub group: TagGroup,
    /// Severity tier shared by install, audit, and query.
    pub severity: Severity,
    /// Whether a normal install shows this tag.
    pub install_visibility: InstallVisibility,
    /// Short user-facing description ("Detects" / "Matches" prose).
    pub description: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallVisibility {
    Default,
    VerboseOnly,
}

impl InstallVisibility {
    pub fn is_visible(self, verbose: bool) -> bool {
        self == Self::Default || verbose
    }
}

const BEHAVIORAL_TAG_POLICIES: [BehavioralTagInfo; 28] = [
    BehavioralTagInfo {
        tag: PseudoClass::Eval,
        token: ":eval",
        label: "eval()",
        group: TagGroup::Source,
        severity: Severity::High,
        install_visibility: InstallVisibility::Default,
        description: "Use `eval`, `Function()`, or `vm.runInThisContext`",
    },
    BehavioralTagInfo {
        tag: PseudoClass::Network,
        token: ":network",
        label: "network access",
        group: TagGroup::Source,
        severity: Severity::Medium,
        install_visibility: InstallVisibility::Default,
        description: "Make outbound HTTP / WS connections",
    },
    BehavioralTagInfo {
        tag: PseudoClass::Fs,
        token: ":fs",
        label: "filesystem access",
        group: TagGroup::Source,
        severity: Severity::Info,
        install_visibility: InstallVisibility::VerboseOnly,
        description: "Use filesystem APIs",
    },
    BehavioralTagInfo {
        tag: PseudoClass::Shell,
        token: ":shell",
        label: "shell execution",
        group: TagGroup::Source,
        severity: Severity::High,
        install_visibility: InstallVisibility::Default,
        description: "Spawn shells (`spawn`, `exec`, `execSync`)",
    },
    BehavioralTagInfo {
        tag: PseudoClass::ChildProcess,
        token: ":child-process",
        label: "child processes",
        group: TagGroup::Source,
        severity: Severity::High,
        install_visibility: InstallVisibility::Default,
        description: "Use `child_process` (any form)",
    },
    BehavioralTagInfo {
        tag: PseudoClass::Native,
        token: ":native",
        label: "native bindings",
        group: TagGroup::Source,
        severity: Severity::Medium,
        install_visibility: InstallVisibility::Default,
        description: "Ship native addons (`.node`, `binding.gyp`) or load one with `process.dlopen`",
    },
    BehavioralTagInfo {
        tag: PseudoClass::Crypto,
        token: ":crypto",
        label: "cryptography",
        group: TagGroup::Source,
        severity: Severity::Info,
        install_visibility: InstallVisibility::VerboseOnly,
        description: "Use cryptographic primitives",
    },
    BehavioralTagInfo {
        tag: PseudoClass::DynamicRequire,
        token: ":dynamic-require",
        label: "dynamic require",
        group: TagGroup::Source,
        severity: Severity::High,
        install_visibility: InstallVisibility::Default,
        description: "Use dynamic `require()` (variable arg)",
    },
    BehavioralTagInfo {
        tag: PseudoClass::Env,
        token: ":env",
        label: "environment-variable access",
        group: TagGroup::Source,
        severity: Severity::Info,
        install_visibility: InstallVisibility::VerboseOnly,
        description: "Read `process.env`",
    },
    BehavioralTagInfo {
        tag: PseudoClass::Ws,
        token: ":ws",
        label: "WebSockets",
        group: TagGroup::Source,
        severity: Severity::Info,
        install_visibility: InstallVisibility::VerboseOnly,
        description: "Use WebSockets",
    },
    BehavioralTagInfo {
        tag: PseudoClass::Obfuscated,
        token: ":obfuscated",
        label: "obfuscated code",
        group: TagGroup::SupplyChain,
        severity: Severity::Critical,
        install_visibility: InstallVisibility::Default,
        description: "Show signs of code obfuscation",
    },
    BehavioralTagInfo {
        tag: PseudoClass::PossibleObfuscation,
        token: ":possible-obfuscation",
        label: "possible obfuscation",
        group: TagGroup::SupplyChain,
        severity: Severity::Info,
        install_visibility: InstallVisibility::VerboseOnly,
        description: "Show possible code obfuscation at moderate confidence",
    },
    BehavioralTagInfo {
        tag: PseudoClass::HighEntropy,
        token: ":high-entropy",
        label: "high-entropy strings",
        group: TagGroup::SupplyChain,
        severity: Severity::Info,
        install_visibility: InstallVisibility::VerboseOnly,
        description: "Contain high-entropy string blobs",
    },
    BehavioralTagInfo {
        tag: PseudoClass::Minified,
        token: ":minified",
        label: "minified code",
        group: TagGroup::SupplyChain,
        severity: Severity::Info,
        install_visibility: InstallVisibility::VerboseOnly,
        description: "Ship minified-only source",
    },
    BehavioralTagInfo {
        tag: PseudoClass::Telemetry,
        token: ":telemetry",
        label: "telemetry",
        group: TagGroup::SupplyChain,
        severity: Severity::Info,
        install_visibility: InstallVisibility::VerboseOnly,
        description: "Make telemetry / analytics calls",
    },
    BehavioralTagInfo {
        tag: PseudoClass::UrlStrings,
        token: ":url-strings",
        label: "URL literals",
        group: TagGroup::SupplyChain,
        severity: Severity::Info,
        install_visibility: InstallVisibility::VerboseOnly,
        description: "Contain URL string literals",
    },
    BehavioralTagInfo {
        tag: PseudoClass::Trivial,
        token: ":trivial",
        label: "trivial package",
        group: TagGroup::SupplyChain,
        severity: Severity::Info,
        install_visibility: InstallVisibility::VerboseOnly,
        description: "Tiny — measured by AST node count",
    },
    BehavioralTagInfo {
        tag: PseudoClass::Protestware,
        token: ":protestware",
        label: "protestware",
        group: TagGroup::SupplyChain,
        severity: Severity::Critical,
        install_visibility: InstallVisibility::Default,
        description: "Match a curated list of known protest-license / sabotage packages",
    },
    BehavioralTagInfo {
        tag: PseudoClass::CredentialExfiltration,
        token: ":credential-exfiltration",
        label: "credential exfiltration",
        group: TagGroup::SupplyChain,
        severity: Severity::Critical,
        install_visibility: InstallVisibility::Default,
        description: "Send credential-file contents, private-key material, or the complete process environment in a network payload",
    },
    BehavioralTagInfo {
        tag: PseudoClass::EncryptedExecution,
        token: ":encrypted-execution",
        label: "encrypted code execution",
        group: TagGroup::SupplyChain,
        severity: Severity::High,
        install_visibility: InstallVisibility::Default,
        description: "Decrypted bytes reach code evaluation or a file passed to a process launcher",
    },
    BehavioralTagInfo {
        tag: PseudoClass::DownloadedExecution,
        token: ":downloaded-execution",
        label: "downloaded code execution",
        group: TagGroup::SupplyChain,
        severity: Severity::High,
        install_visibility: InstallVisibility::Default,
        description: "A downloaded response reaches code evaluation or a file passed to a process launcher",
    },
    BehavioralTagInfo {
        tag: PseudoClass::DestructiveFilesystem,
        token: ":destructive-filesystem",
        label: "broad filesystem deletion",
        group: TagGroup::SupplyChain,
        severity: Severity::Critical,
        install_visibility: InstallVisibility::Default,
        description: "Recursively remove the home directory, a filesystem root, or current project contents",
    },
    BehavioralTagInfo {
        tag: PseudoClass::GitDep,
        token: ":git-dep",
        label: "git dependency",
        group: TagGroup::Manifest,
        severity: Severity::Medium,
        install_visibility: InstallVisibility::Default,
        description: "Declare a dependency with a git URL",
    },
    BehavioralTagInfo {
        tag: PseudoClass::HttpDep,
        token: ":http-dep",
        label: "HTTP dependency",
        group: TagGroup::Manifest,
        severity: Severity::Medium,
        install_visibility: InstallVisibility::Default,
        description: "Declare a dependency with an insecure HTTP URL",
    },
    BehavioralTagInfo {
        tag: PseudoClass::WildcardDep,
        token: ":wildcard-dep",
        label: "wildcard dependency",
        group: TagGroup::Manifest,
        severity: Severity::Medium,
        install_visibility: InstallVisibility::Default,
        description: "Declare a dependency with `*`, `latest`, or an empty version",
    },
    BehavioralTagInfo {
        tag: PseudoClass::Copyleft,
        token: ":copyleft",
        label: "copyleft license",
        group: TagGroup::Manifest,
        severity: Severity::Info,
        install_visibility: InstallVisibility::VerboseOnly,
        description: "Declare a license expression with a recognized copyleft license",
    },
    BehavioralTagInfo {
        tag: PseudoClass::NoLicense,
        token: ":no-license",
        label: "no license",
        group: TagGroup::Manifest,
        severity: Severity::Medium,
        install_visibility: InstallVisibility::Default,
        description: "Have no usable license declaration, except private packages",
    },
    BehavioralTagInfo {
        tag: PseudoClass::CustomLicense,
        token: ":custom-license",
        label: "custom license",
        group: TagGroup::Manifest,
        severity: Severity::Info,
        install_visibility: InstallVisibility::VerboseOnly,
        description: "Declare their own license terms with `SEE LICENSE IN <file>`, except private packages",
    },
];

/// The full behavioral-tag catalog, in display order. Length is the
/// authoritative tag count — every doc page that mentions "N tags"
/// should derive its number from this rather than hardcoding it.
pub fn behavioral_tag_catalog() -> Vec<BehavioralTagInfo> {
    BEHAVIORAL_TAG_POLICIES.to_vec()
}

pub fn behavioral_tag_policies() -> &'static [BehavioralTagInfo] {
    &BEHAVIORAL_TAG_POLICIES
}

/// All recognized pseudo-class selectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PseudoClass {
    // Source behavior selectors (10)
    Eval,
    Network,
    Fs,
    Shell,
    ChildProcess,
    Native,
    Crypto,
    DynamicRequire,
    Env,
    Ws,

    // Supply chain selectors
    Obfuscated,
    PossibleObfuscation,
    HighEntropy,
    Minified,
    Telemetry,
    UrlStrings,
    Trivial,
    Protestware,
    CredentialExfiltration,
    DestructiveFilesystem,
    DownloadedExecution,
    EncryptedExecution,

    // Manifest selectors (6)
    GitDep,
    HttpDep,
    WildcardDep,
    Copyleft,
    NoLicense,
    CustomLicense,

    // State & metadata selectors
    Scripts,
    Built,
    Vulnerable,
    Deprecated,
    Lpm,
    Npm,
    /// `:skills` — the package ships at least one Agent Skill directory.
    Skills,
    /// `:malware` — a security verdict calls this version malicious.
    /// Unknown, never false, when no verdict is available.
    Malware,

    // Dependency scope selectors
    Prod,
    Dev,
    Optional,
    Peer,
    Direct,
    Transitive,

    // Lockfile supply-chain & metadata selectors
    Patched,
    /// `:provenance` — `lpm.lock` records verified provenance evidence bound to
    /// the package's identity, integrity, and recorded digest. Absent entries
    /// mean the lockfile does not record verified provenance (not that the
    /// upstream registry lacks attestations).
    Provenance,
    /// `:signed` — the lockfile records registry signature metadata (`dist.signatures`)
    /// alongside an artifact integrity hash. Use `lpm audit --signatures` to
    /// verify signatures cryptographically against registry signing keys.
    Signed,
    Integrity,
    Platform,
    MultiVersion,
    MultiInstance,
    MultiSource,
    Trusted,
    Overridden,

    // Semantic lockfile diff selectors (require `--against`)
    Added,
    Changed,

    // Explicit inventory-state selectors (include absent/skipped rows)
    Missing,
    PlatformSkipped,

    // Severity aliases (expand to OR of constituent tags)
    Critical,
    High,
    Medium,
    Info,

    // Special
    Root,
    /// `:workspace-root` — the workspace root when in a monorepo.
    /// Distinct from `:root` in monorepos: `:root` is the invocation root
    /// (the `package.json` closest to where the command ran), while
    /// `:workspace-root` is the workspace container.
    WorkspaceRoot,
}

impl PseudoClass {
    /// Exhaustive classification of the capabilities required to evaluate this
    /// pseudo-class. Kept without a catch-all arm so every new variant must
    /// declare its data requirements explicitly.
    pub const fn capabilities(self) -> QueryCapabilities {
        match self {
            Self::Eval
            | Self::Network
            | Self::Fs
            | Self::Shell
            | Self::ChildProcess
            | Self::Native
            | Self::Crypto
            | Self::DynamicRequire
            | Self::Env
            | Self::Ws
            | Self::Obfuscated
            | Self::PossibleObfuscation
            | Self::HighEntropy
            | Self::Minified
            | Self::Telemetry
            | Self::UrlStrings
            | Self::Trivial
            | Self::Protestware
            | Self::CredentialExfiltration
            | Self::DestructiveFilesystem
            | Self::DownloadedExecution
            | Self::EncryptedExecution
            | Self::GitDep
            | Self::HttpDep
            | Self::WildcardDep
            | Self::Copyleft
            | Self::NoLicense
            | Self::CustomLicense
            | Self::Critical
            | Self::Medium
            | Self::Info => QueryCapabilities::BEHAVIORAL,
            Self::High => QueryCapabilities::BEHAVIORAL
                .union(QueryCapabilities::SCRIPTS)
                .union(QueryCapabilities::VULNERABILITIES),
            Self::Scripts => QueryCapabilities::SCRIPTS,
            Self::Built => QueryCapabilities::BUILT,
            Self::Vulnerable => QueryCapabilities::VULNERABILITIES,
            Self::Deprecated => QueryCapabilities::DEPRECATIONS,
            Self::Lpm | Self::Npm => QueryCapabilities::IDENTITY,
            Self::Skills => QueryCapabilities::SKILLS,
            Self::Malware => QueryCapabilities::SECURITY_VERDICT,
            Self::Prod
            | Self::Dev
            | Self::Optional
            | Self::Peer
            | Self::Direct
            | Self::Transitive => QueryCapabilities::SCOPE,
            Self::Patched
            | Self::Provenance
            | Self::Signed
            | Self::Integrity
            | Self::Platform
            | Self::MultiVersion
            | Self::MultiInstance
            | Self::MultiSource
            | Self::Overridden => QueryCapabilities::LOCKFILE_METADATA,
            Self::Trusted => QueryCapabilities::TRUST,
            Self::Added | Self::Changed => QueryCapabilities::DIFF,
            Self::Missing | Self::PlatformSkipped => QueryCapabilities::INVENTORY,
            Self::Root => QueryCapabilities::ROOT,
            Self::WorkspaceRoot => QueryCapabilities::WORKSPACE_ROOT,
        }
    }

    /// Whether only a security verdict decides this selector. `lpm query`
    /// fetches none and refuses such selectors; skills policies get a verdict
    /// from the configured security provider.
    #[inline]
    pub fn needs_security_verdict(self) -> bool {
        self.capabilities()
            .contains(QueryCapabilities::SECURITY_VERDICT)
    }

    /// Parse a pseudo-class name (without the leading colon).
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            // Source tags
            "eval" => Some(Self::Eval),
            "network" => Some(Self::Network),
            "fs" => Some(Self::Fs),
            "shell" => Some(Self::Shell),
            "child-process" => Some(Self::ChildProcess),
            "native" => Some(Self::Native),
            "crypto" => Some(Self::Crypto),
            "dynamic-require" => Some(Self::DynamicRequire),
            "env" => Some(Self::Env),
            "ws" => Some(Self::Ws),

            // Supply chain tags
            "obfuscated" => Some(Self::Obfuscated),
            "possible-obfuscation" => Some(Self::PossibleObfuscation),
            "high-entropy" => Some(Self::HighEntropy),
            "minified" => Some(Self::Minified),
            "telemetry" => Some(Self::Telemetry),
            "url-strings" => Some(Self::UrlStrings),
            "trivial" => Some(Self::Trivial),
            "protestware" => Some(Self::Protestware),
            "credential-exfiltration" => Some(Self::CredentialExfiltration),
            "destructive-filesystem" => Some(Self::DestructiveFilesystem),
            "downloaded-execution" => Some(Self::DownloadedExecution),
            "encrypted-execution" => Some(Self::EncryptedExecution),

            // Manifest tags
            "git-dep" => Some(Self::GitDep),
            "http-dep" => Some(Self::HttpDep),
            "wildcard-dep" => Some(Self::WildcardDep),
            "copyleft" => Some(Self::Copyleft),
            "no-license" => Some(Self::NoLicense),
            "custom-license" => Some(Self::CustomLicense),

            // State/metadata
            "scripts" => Some(Self::Scripts),
            "built" => Some(Self::Built),
            "vulnerable" => Some(Self::Vulnerable),
            "deprecated" => Some(Self::Deprecated),
            "lpm" => Some(Self::Lpm),
            "npm" => Some(Self::Npm),
            "skills" => Some(Self::Skills),
            "malware" => Some(Self::Malware),

            // Dependency scope
            "prod" => Some(Self::Prod),
            "dev" => Some(Self::Dev),
            "optional" => Some(Self::Optional),
            "peer" => Some(Self::Peer),
            "direct" => Some(Self::Direct),
            "transitive" => Some(Self::Transitive),

            // Lockfile supply-chain & metadata
            "patched" => Some(Self::Patched),
            "provenance" => Some(Self::Provenance),
            "signed" => Some(Self::Signed),
            "integrity" => Some(Self::Integrity),
            "platform" => Some(Self::Platform),
            "multi-version" => Some(Self::MultiVersion),
            "multi-instance" => Some(Self::MultiInstance),
            "multi-source" => Some(Self::MultiSource),
            "trusted" => Some(Self::Trusted),
            "overridden" => Some(Self::Overridden),
            "added" => Some(Self::Added),
            "changed" => Some(Self::Changed),
            "missing" => Some(Self::Missing),
            "platform-skipped" => Some(Self::PlatformSkipped),

            // Severity aliases
            "critical" => Some(Self::Critical),
            "high" => Some(Self::High),
            "medium" => Some(Self::Medium),
            "info" => Some(Self::Info),

            // Special
            "root" => Some(Self::Root),
            "workspace-root" => Some(Self::WorkspaceRoot),

            _ => None,
        }
    }

    /// Display name for this pseudo-class (with colon).
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Eval => ":eval",
            Self::Network => ":network",
            Self::Fs => ":fs",
            Self::Shell => ":shell",
            Self::ChildProcess => ":child-process",
            Self::Native => ":native",
            Self::Crypto => ":crypto",
            Self::DynamicRequire => ":dynamic-require",
            Self::Env => ":env",
            Self::Ws => ":ws",
            Self::Obfuscated => ":obfuscated",
            Self::PossibleObfuscation => ":possible-obfuscation",
            Self::HighEntropy => ":high-entropy",
            Self::Minified => ":minified",
            Self::Telemetry => ":telemetry",
            Self::UrlStrings => ":url-strings",
            Self::Trivial => ":trivial",
            Self::Protestware => ":protestware",
            Self::CredentialExfiltration => ":credential-exfiltration",
            Self::DestructiveFilesystem => ":destructive-filesystem",
            Self::DownloadedExecution => ":downloaded-execution",
            Self::EncryptedExecution => ":encrypted-execution",
            Self::GitDep => ":git-dep",
            Self::HttpDep => ":http-dep",
            Self::WildcardDep => ":wildcard-dep",
            Self::Copyleft => ":copyleft",
            Self::NoLicense => ":no-license",
            Self::CustomLicense => ":custom-license",
            Self::Scripts => ":scripts",
            Self::Built => ":built",
            Self::Vulnerable => ":vulnerable",
            Self::Deprecated => ":deprecated",
            Self::Lpm => ":lpm",
            Self::Npm => ":npm",
            Self::Skills => ":skills",
            Self::Malware => ":malware",
            Self::Prod => ":prod",
            Self::Dev => ":dev",
            Self::Optional => ":optional",
            Self::Peer => ":peer",
            Self::Direct => ":direct",
            Self::Transitive => ":transitive",
            Self::Patched => ":patched",
            Self::Provenance => ":provenance",
            Self::Signed => ":signed",
            Self::Integrity => ":integrity",
            Self::Platform => ":platform",
            Self::MultiVersion => ":multi-version",
            Self::MultiInstance => ":multi-instance",
            Self::MultiSource => ":multi-source",
            Self::Trusted => ":trusted",
            Self::Overridden => ":overridden",
            Self::Added => ":added",
            Self::Changed => ":changed",
            Self::Missing => ":missing",
            Self::PlatformSkipped => ":platform-skipped",
            Self::Critical => ":critical",
            Self::High => ":high",
            Self::Medium => ":medium",
            Self::Info => ":info",
            Self::Root => ":root",
            Self::WorkspaceRoot => ":workspace-root",
        }
    }

    /// All behavioral tag pseudo-classes (excludes state/severity/special).
    /// Length is intentionally not exposed as a public constant — every
    /// caller that wants to display "N tags" should derive it from
    /// `behavioral_tag_catalog().len()` so doc count prose can't drift.
    pub fn all_behavioral() -> &'static [PseudoClass] {
        &[
            Self::Eval,
            Self::Network,
            Self::Fs,
            Self::Shell,
            Self::ChildProcess,
            Self::Native,
            Self::Crypto,
            Self::DynamicRequire,
            Self::Env,
            Self::Ws,
            Self::Obfuscated,
            Self::PossibleObfuscation,
            Self::HighEntropy,
            Self::Minified,
            Self::Telemetry,
            Self::UrlStrings,
            Self::Trivial,
            Self::Protestware,
            Self::CredentialExfiltration,
            Self::DestructiveFilesystem,
            Self::DownloadedExecution,
            Self::EncryptedExecution,
            Self::GitDep,
            Self::HttpDep,
            Self::WildcardDep,
            Self::Copyleft,
            Self::NoLicense,
            Self::CustomLicense,
        ]
    }

    /// Whether this pseudo-class is one of the 28 behavioral analysis tags.
    #[inline]
    pub const fn is_behavioral_tag(self) -> bool {
        matches!(
            self,
            Self::Eval
                | Self::Network
                | Self::Fs
                | Self::Shell
                | Self::ChildProcess
                | Self::Native
                | Self::Crypto
                | Self::DynamicRequire
                | Self::Env
                | Self::Ws
                | Self::Obfuscated
                | Self::PossibleObfuscation
                | Self::HighEntropy
                | Self::Minified
                | Self::Telemetry
                | Self::UrlStrings
                | Self::Trivial
                | Self::Protestware
                | Self::CredentialExfiltration
                | Self::DestructiveFilesystem
                | Self::DownloadedExecution
                | Self::EncryptedExecution
                | Self::GitDep
                | Self::HttpDep
                | Self::WildcardDep
                | Self::Copyleft
                | Self::NoLicense
                | Self::CustomLicense
        )
    }

    pub fn behavioral_policy(self) -> Option<&'static BehavioralTagInfo> {
        BEHAVIORAL_TAG_POLICIES
            .iter()
            .find(|policy| policy.tag == self)
    }

    /// Tag group — `Source`, `SupplyChain`, or `Manifest` for the
    /// behavioral tags; `None` for state / severity / special selectors
    /// that aren't part of the behavioral analysis catalog.
    pub fn group(self) -> Option<TagGroup> {
        self.behavioral_policy().map(|policy| policy.group)
    }

    /// Short user-facing description ("Detects" prose). Returned for
    /// every behavioral pseudo-class; `None` for state / severity /
    /// special selectors. Doc tables MUST mirror these strings — the
    /// drift test in `lpm-workflows` enforces parity, so editing this
    /// catalog is the single source of truth.
    pub fn description(self) -> Option<&'static str> {
        self.behavioral_policy().map(|policy| policy.description)
    }

    /// Severity tier for this pseudo-class (for --count grouping).
    pub fn severity(self) -> Severity {
        if let Some(policy) = self.behavioral_policy() {
            return policy.severity;
        }
        match self {
            Self::Scripts | Self::Vulnerable => Severity::High,
            Self::Critical | Self::Malware => Severity::Critical,
            Self::High => Severity::High,
            Self::Medium | Self::Missing => Severity::Medium,
            Self::Info => Severity::Info,
            // State/special have no severity
            Self::Built
            | Self::Deprecated
            | Self::Lpm
            | Self::Npm
            | Self::Skills
            | Self::Prod
            | Self::Dev
            | Self::Optional
            | Self::Peer
            | Self::Direct
            | Self::Transitive
            | Self::Patched
            | Self::Provenance
            | Self::Signed
            | Self::Integrity
            | Self::Platform
            | Self::MultiVersion
            | Self::MultiInstance
            | Self::MultiSource
            | Self::Trusted
            | Self::Overridden
            | Self::Added
            | Self::Changed
            | Self::PlatformSkipped
            | Self::Root
            | Self::WorkspaceRoot => Severity::Info,
            _ => unreachable!("behavioral tags return from their shared policy"),
        }
    }

    /// The key a behavioral analysis and a registry name this tag by, as
    /// `testOnlyTags` and `_testOnlyTags` list it; `None` for selectors that
    /// aren't behavioral tags.
    pub fn tag_key(self) -> Option<&'static str> {
        Some(match self {
            Self::Eval => "eval",
            Self::Network => "network",
            Self::Fs => "filesystem",
            Self::Shell => "shell",
            Self::ChildProcess => "childProcess",
            Self::Native => "nativeBindings",
            Self::Crypto => "crypto",
            Self::DynamicRequire => "dynamicRequire",
            Self::Env => "environmentVars",
            Self::Ws => "webSocket",
            Self::Obfuscated => "obfuscated",
            Self::PossibleObfuscation => "possibleObfuscation",
            Self::HighEntropy => "highEntropyStrings",
            Self::Minified => "minified",
            Self::Telemetry => "telemetry",
            Self::UrlStrings => "urlStrings",
            Self::Trivial => "trivial",
            Self::Protestware => "protestware",
            Self::CredentialExfiltration => "credentialExfiltration",
            Self::DestructiveFilesystem => "destructiveFilesystem",
            Self::DownloadedExecution => "downloadedExecution",
            Self::EncryptedExecution => "encryptedExecution",
            Self::GitDep => "gitDependency",
            Self::HttpDep => "httpDependency",
            Self::WildcardDep => "wildcardDependency",
            Self::Copyleft => "copyleftLicense",
            Self::NoLicense => "noLicense",
            Self::CustomLicense => "customLicense",
            _ => return None,
        })
    }

    /// Whether only test files the package doesn't run showed this tag.
    pub fn tests_only_in_analysis(self, analysis: &PackageAnalysis) -> bool {
        self.tag_key()
            .is_some_and(|key| analysis.meta.test_only_tags.iter().any(|only| only == key))
    }

    pub fn matches_analysis(self, analysis: &PackageAnalysis) -> bool {
        match self {
            Self::Eval => analysis.source.eval,
            Self::Network => analysis.source.network,
            Self::Fs => analysis.source.filesystem,
            Self::Shell => analysis.source.shell,
            Self::ChildProcess => analysis.source.child_process,
            Self::Native => analysis.source.native_bindings,
            Self::Crypto => analysis.source.crypto,
            Self::DynamicRequire => analysis.source.dynamic_require,
            Self::Env => analysis.source.environment_vars,
            Self::Ws => analysis.source.web_socket,
            Self::Obfuscated => analysis.supply_chain.obfuscated,
            Self::PossibleObfuscation => analysis.supply_chain.possible_obfuscation,
            Self::HighEntropy => analysis.supply_chain.high_entropy_strings,
            Self::Minified => analysis.supply_chain.minified,
            Self::Telemetry => analysis.supply_chain.telemetry,
            Self::UrlStrings => analysis.supply_chain.url_strings,
            Self::Trivial => analysis.supply_chain.trivial,
            Self::Protestware => analysis.supply_chain.protestware,
            Self::CredentialExfiltration => analysis.supply_chain.credential_exfiltration,
            Self::DestructiveFilesystem => analysis.supply_chain.destructive_filesystem,
            Self::DownloadedExecution => analysis.supply_chain.downloaded_execution,
            Self::EncryptedExecution => analysis.supply_chain.encrypted_execution,
            Self::GitDep => analysis.manifest.git_dependency,
            Self::HttpDep => analysis.manifest.http_dependency,
            Self::WildcardDep => analysis.manifest.wildcard_dependency,
            Self::Copyleft => analysis.manifest.copyleft_license,
            Self::NoLicense => analysis.manifest.no_license,
            Self::CustomLicense => analysis.manifest.custom_license,
            _ => false,
        }
    }
}

/// Severity tier for grouping output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Info = 0,
    Medium = 1,
    High = 2,
    Critical = 3,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Critical => write!(f, "Critical"),
            Self::High => write!(f, "High"),
            Self::Medium => write!(f, "Medium"),
            Self::Info => write!(f, "Info"),
        }
    }
}

// ─── Parser ──────────────────────────────────────────────────────────────────

/// Token produced by the lexer.
#[derive(Debug, Clone, PartialEq)]
enum Token {
    /// `:pseudo-class` (name without colon)
    Colon(String),
    /// `#package-name`
    Hash(String),
    /// `,` (OR separator or argument separator)
    Comma,
    /// `>` (direct child combinator)
    Gt,
    /// `>>` (transitive descendant combinator)
    GtGt,
    /// Whitespace separating selectors (CSS-style descendant combinator)
    Space,
    /// `(` opening paren
    LParen,
    /// `)` closing paren
    RParen,
    /// `[` opening attribute bracket
    LBracket,
    /// `]` closing attribute bracket
    RBracket,
    /// Attribute comparison operator (`=`, `^=`, `$=`, `*=`)
    AttrOp(AttrOp),
    /// `*` wildcard (matches any package)
    Star,
    /// An attribute name inside `[...]`
    Ident(String),
    /// A quoted or unquoted argument value inside `[...]` or leaf `:fn(...)`
    Arg(String),
}

/// Whether `name` is a leaf parameterized pseudo-class whose parentheses hold
/// raw/quoted arguments rather than nested selectors.
fn is_raw_arg_pseudo(name: &str) -> bool {
    matches!(
        name,
        "skill"
            | "semver"
            | "type"
            | "script"
            | "provenance"
            | "age"
            | "size"
            | "platform"
            | "engine"
            | "domain"
            | "test-only"
            | "changed"
    )
}

/// Parse error with position info.
#[derive(Debug, Clone)]
pub struct ParseError {
    pub message: String,
    pub position: usize,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "parse error at position {}: {}",
            self.position, self.message
        )
    }
}

impl std::error::Error for ParseError {}

/// Scan a single- or double-quoted string literal starting at `byte_pos`.
fn scan_quoted_string(
    input: &str,
    byte_pos: &mut usize,
    char_pos: &mut usize,
) -> Result<String, ParseError> {
    let bytes = input.as_bytes();
    let quote = bytes[*byte_pos] as char;
    let start_char = *char_pos;
    *byte_pos += 1;
    *char_pos += 1;

    let mut value = String::new();
    while *byte_pos < bytes.len() {
        let ch = input[*byte_pos..].chars().next().unwrap();
        *byte_pos += ch.len_utf8();
        *char_pos += 1;
        if ch == quote {
            return Ok(value);
        }
        if matches!(ch, '\n' | '\r' | '\0') {
            return Err(ParseError {
                message: "invalid control character inside quoted string".into(),
                position: *char_pos - 1,
            });
        }
        if ch == '\\' {
            if *byte_pos >= bytes.len() {
                return Err(ParseError {
                    message: "unterminated escape sequence in quoted string".into(),
                    position: start_char,
                });
            }
            let escaped = input[*byte_pos..].chars().next().unwrap();
            *byte_pos += escaped.len_utf8();
            *char_pos += 1;
            match escaped {
                '\\' | '"' | '\'' => value.push(escaped),
                other => {
                    return Err(ParseError {
                        message: format!(
                            "unsupported escape sequence '\\{other}' in quoted string"
                        ),
                        position: *char_pos - 1,
                    });
                }
            }
        } else {
            value.push(ch);
        }
        if value.len() > MAX_SELECTOR_ARG_LEN {
            return Err(ParseError {
                message: format!(
                    "selector argument exceeds maximum length of {MAX_SELECTOR_ARG_LEN} bytes"
                ),
                position: start_char,
            });
        }
    }

    Err(ParseError {
        message: "unterminated quoted string in selector".into(),
        position: start_char,
    })
}

/// Tokenize a selector string into tokens without intermediate `Vec<char>` or
/// heap-allocated parenthesis stacks.
fn tokenize(input: &str) -> Result<Vec<(Token, usize)>, ParseError> {
    let mut tokens = Vec::new();
    let bytes = input.as_bytes();
    let mut byte_pos = 0usize;
    let mut char_pos = 0usize;
    let mut paren_depth: u32 = 0;
    let mut raw_arg_mask: u64 = 0;
    let max_tokens = MAX_SELECTOR_NODES * 4 + 16;

    while byte_pos < bytes.len() {
        let in_raw_args = paren_depth > 0 && (raw_arg_mask & (1u64 << (paren_depth - 1))) != 0;
        let current = input[byte_pos..].chars().next().unwrap();

        if in_raw_args {
            match current {
                ' ' | '\t' => {
                    byte_pos += 1;
                    char_pos += 1;
                }
                ',' => {
                    push_token(&mut tokens, Token::Comma, char_pos, max_tokens)?;
                    byte_pos += 1;
                    char_pos += 1;
                }
                ')' => {
                    paren_depth -= 1;
                    raw_arg_mask &= !(1u64 << paren_depth);
                    push_token(&mut tokens, Token::RParen, char_pos, max_tokens)?;
                    byte_pos += 1;
                    char_pos += 1;
                }
                '(' => {
                    return Err(ParseError {
                        message: "unexpected '(' inside selector arguments".into(),
                        position: char_pos,
                    });
                }
                '"' | '\'' => {
                    let start_char = char_pos;
                    let value = scan_quoted_string(input, &mut byte_pos, &mut char_pos)?;
                    while byte_pos < bytes.len() && matches!(bytes[byte_pos], b' ' | b'\t') {
                        byte_pos += 1;
                        char_pos += 1;
                    }
                    if byte_pos < bytes.len() && !matches!(bytes[byte_pos], b',' | b')') {
                        return Err(ParseError {
                            message: "expected ',' or ')' after quoted selector argument".into(),
                            position: char_pos,
                        });
                    }
                    push_token(&mut tokens, Token::Arg(value), start_char, max_tokens)?;
                }
                _ => {
                    let start_byte = byte_pos;
                    let start_char = char_pos;
                    while byte_pos < bytes.len() {
                        let ch = input[byte_pos..].chars().next().unwrap();
                        if matches!(ch, ',' | ')') {
                            break;
                        }
                        if matches!(ch, '(' | '"' | '\'' | '\n' | '\r' | '\0') {
                            return Err(ParseError {
                                message: format!(
                                    "unexpected character '{ch}' inside selector arguments"
                                ),
                                position: char_pos,
                            });
                        }
                        byte_pos += ch.len_utf8();
                        char_pos += 1;
                        if byte_pos - start_byte > MAX_SELECTOR_ARG_LEN {
                            return Err(ParseError {
                                message: format!(
                                    "selector argument exceeds maximum length of {MAX_SELECTOR_ARG_LEN} bytes"
                                ),
                                position: start_char,
                            });
                        }
                    }
                    let trimmed = input[start_byte..byte_pos].trim_end_matches([' ', '\t']);
                    push_token(
                        &mut tokens,
                        Token::Arg(trimmed.to_owned()),
                        start_char,
                        max_tokens,
                    )?;
                }
            }
            continue;
        }

        match current {
            ' ' | '\t' => {
                if matches!(
                    tokens.last(),
                    Some((
                        Token::Colon(_)
                            | Token::Hash(_)
                            | Token::Star
                            | Token::RBracket
                            | Token::RParen,
                        _
                    ))
                ) {
                    push_token(&mut tokens, Token::Space, char_pos, max_tokens)?;
                }
                byte_pos += 1;
                char_pos += 1;
            }
            ':' => {
                let start_char = char_pos;
                byte_pos += 1;
                char_pos += 1;
                let name_start = byte_pos;
                while byte_pos < bytes.len() {
                    let ch = input[byte_pos..].chars().next().unwrap();
                    if !(ch.is_alphanumeric() || ch == '-' || ch == '_') {
                        break;
                    }
                    byte_pos += ch.len_utf8();
                    char_pos += 1;
                }
                if byte_pos == name_start {
                    return Err(ParseError {
                        message: "expected pseudo-class name after ':'".into(),
                        position: start_char,
                    });
                }
                push_token(
                    &mut tokens,
                    Token::Colon(input[name_start..byte_pos].to_owned()),
                    start_char,
                    max_tokens,
                )?;
            }
            '#' => {
                let start_char = char_pos;
                byte_pos += 1;
                char_pos += 1;
                let name_start = byte_pos;
                while byte_pos < bytes.len() {
                    let ch = input[byte_pos..].chars().next().unwrap();
                    if !(ch.is_alphanumeric() || matches!(ch, '-' | '_' | '.' | '/' | '@' | '+')) {
                        break;
                    }
                    byte_pos += ch.len_utf8();
                    char_pos += 1;
                }
                if byte_pos == name_start {
                    return Err(ParseError {
                        message: "expected package name after '#'".into(),
                        position: start_char,
                    });
                }
                push_token(
                    &mut tokens,
                    Token::Hash(input[name_start..byte_pos].to_owned()),
                    start_char,
                    max_tokens,
                )?;
            }
            '[' => {
                push_token(&mut tokens, Token::LBracket, char_pos, max_tokens)?;
                byte_pos += 1;
                char_pos += 1;

                while byte_pos < bytes.len() && matches!(bytes[byte_pos], b' ' | b'\t') {
                    byte_pos += 1;
                    char_pos += 1;
                }
                let attr_start_byte = byte_pos;
                let attr_start_char = char_pos;
                while byte_pos < bytes.len() {
                    let ch = input[byte_pos..].chars().next().unwrap();
                    if !(ch.is_ascii_alphanumeric() || ch == '-' || ch == '_') {
                        break;
                    }
                    byte_pos += ch.len_utf8();
                    char_pos += 1;
                }
                if byte_pos == attr_start_byte {
                    return Err(ParseError {
                        message: "expected attribute name after '['".into(),
                        position: attr_start_char,
                    });
                }
                push_token(
                    &mut tokens,
                    Token::Ident(input[attr_start_byte..byte_pos].to_owned()),
                    attr_start_char,
                    max_tokens,
                )?;

                while byte_pos < bytes.len() && matches!(bytes[byte_pos], b' ' | b'\t') {
                    byte_pos += 1;
                    char_pos += 1;
                }
                if byte_pos >= bytes.len() {
                    return Err(ParseError {
                        message: "expected ']' to close attribute selector".into(),
                        position: char_pos,
                    });
                }
                if bytes[byte_pos] == b']' {
                    push_token(&mut tokens, Token::RBracket, char_pos, max_tokens)?;
                    byte_pos += 1;
                    char_pos += 1;
                    continue;
                }

                let op_pos = char_pos;
                let op = if input[byte_pos..].starts_with("^=") {
                    byte_pos += 2;
                    char_pos += 2;
                    AttrOp::Prefix
                } else if input[byte_pos..].starts_with("$=") {
                    byte_pos += 2;
                    char_pos += 2;
                    AttrOp::Suffix
                } else if input[byte_pos..].starts_with("*=") {
                    byte_pos += 2;
                    char_pos += 2;
                    AttrOp::Contains
                } else if bytes[byte_pos] == b'=' {
                    byte_pos += 1;
                    char_pos += 1;
                    AttrOp::Eq
                } else {
                    return Err(ParseError {
                        message: "expected attribute operator ('=', '^=', '$=', '*=') or ']'"
                            .into(),
                        position: op_pos,
                    });
                };
                push_token(&mut tokens, Token::AttrOp(op), op_pos, max_tokens)?;

                while byte_pos < bytes.len() && matches!(bytes[byte_pos], b' ' | b'\t') {
                    byte_pos += 1;
                    char_pos += 1;
                }
                if byte_pos >= bytes.len() {
                    return Err(ParseError {
                        message: "expected attribute value before end of input".into(),
                        position: char_pos,
                    });
                }
                let val_start_char = char_pos;
                let val = if matches!(bytes[byte_pos], b'"' | b'\'') {
                    scan_quoted_string(input, &mut byte_pos, &mut char_pos)?
                } else {
                    let val_start_byte = byte_pos;
                    while byte_pos < bytes.len() {
                        let ch = input[byte_pos..].chars().next().unwrap();
                        if matches!(ch, ' ' | '\t' | ']') {
                            break;
                        }
                        if matches!(ch, '[' | '"' | '\'' | '\n' | '\r' | '\0') {
                            return Err(ParseError {
                                message: format!(
                                    "unexpected character '{ch}' in attribute value; wrap special values in quotes"
                                ),
                                position: char_pos,
                            });
                        }
                        byte_pos += ch.len_utf8();
                        char_pos += 1;
                        if byte_pos - val_start_byte > MAX_SELECTOR_ARG_LEN {
                            return Err(ParseError {
                                message: format!(
                                    "attribute value exceeds maximum length of {MAX_SELECTOR_ARG_LEN} bytes"
                                ),
                                position: val_start_char,
                            });
                        }
                    }
                    if byte_pos == val_start_byte {
                        return Err(ParseError {
                            message: "expected attribute value after operator".into(),
                            position: val_start_char,
                        });
                    }
                    input[val_start_byte..byte_pos].to_owned()
                };
                push_token(&mut tokens, Token::Arg(val), val_start_char, max_tokens)?;

                while byte_pos < bytes.len() && matches!(bytes[byte_pos], b' ' | b'\t') {
                    byte_pos += 1;
                    char_pos += 1;
                }
                if byte_pos >= bytes.len() || bytes[byte_pos] != b']' {
                    return Err(ParseError {
                        message: "expected ']' to close attribute selector".into(),
                        position: char_pos,
                    });
                }
                push_token(&mut tokens, Token::RBracket, char_pos, max_tokens)?;
                byte_pos += 1;
                char_pos += 1;
            }
            ',' => {
                if matches!(tokens.last(), Some((Token::Space, _))) {
                    tokens.pop();
                }
                push_token(&mut tokens, Token::Comma, char_pos, max_tokens)?;
                byte_pos += 1;
                char_pos += 1;
            }
            '>' => {
                if matches!(tokens.last(), Some((Token::Space, _))) {
                    tokens.pop();
                }
                if bytes.get(byte_pos + 1) == Some(&b'>') {
                    push_token(&mut tokens, Token::GtGt, char_pos, max_tokens)?;
                    byte_pos += 2;
                    char_pos += 2;
                } else {
                    push_token(&mut tokens, Token::Gt, char_pos, max_tokens)?;
                    byte_pos += 1;
                    char_pos += 1;
                }
            }
            '(' => {
                if matches!(tokens.last(), Some((Token::Space, _))) {
                    tokens.pop();
                }
                const {
                    assert!(MAX_SELECTOR_DEPTH < 63);
                }
                let is_raw = matches!(
                    tokens.last(),
                    Some((Token::Colon(name), _)) if is_raw_arg_pseudo(name)
                );
                let max_paren_depth = if is_raw {
                    MAX_SELECTOR_DEPTH + 1
                } else {
                    MAX_SELECTOR_DEPTH
                };
                if paren_depth as usize >= max_paren_depth {
                    return Err(ParseError {
                        message: format!(
                            "selector exceeds maximum nesting depth of {MAX_SELECTOR_DEPTH}"
                        ),
                        position: char_pos,
                    });
                }
                if is_raw {
                    raw_arg_mask |= 1u64 << paren_depth;
                } else {
                    raw_arg_mask &= !(1u64 << paren_depth);
                }
                paren_depth += 1;
                push_token(&mut tokens, Token::LParen, char_pos, max_tokens)?;
                byte_pos += 1;
                char_pos += 1;
            }
            ')' => {
                if matches!(tokens.last(), Some((Token::Space, _))) {
                    tokens.pop();
                }
                if paren_depth > 0 {
                    paren_depth -= 1;
                    raw_arg_mask &= !(1u64 << paren_depth);
                }
                push_token(&mut tokens, Token::RParen, char_pos, max_tokens)?;
                byte_pos += 1;
                char_pos += 1;
            }
            '*' => {
                push_token(&mut tokens, Token::Star, char_pos, max_tokens)?;
                byte_pos += 1;
                char_pos += 1;
            }
            c => {
                return Err(ParseError {
                    message: format!("unexpected character '{c}'"),
                    position: char_pos,
                });
            }
        }
    }

    if matches!(tokens.last(), Some((Token::Space, _))) {
        tokens.pop();
    }

    Ok(tokens)
}

fn push_token(
    tokens: &mut Vec<(Token, usize)>,
    token: Token,
    position: usize,
    max_tokens: usize,
) -> Result<(), ParseError> {
    if tokens.len() >= max_tokens {
        return Err(ParseError {
            message: format!("selector exceeds maximum complexity of {MAX_SELECTOR_NODES} nodes"),
            position,
        });
    }
    tokens.push((token, position));
    Ok(())
}

fn is_valid_script_phase(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b':' | b'.'))
}

fn is_valid_platform_token(token: &str) -> bool {
    let body = token.strip_prefix('!').unwrap_or(token);
    !body.is_empty()
        && body.len() <= 32
        && body
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn parse_engine_version(raw: &str) -> Result<lpm_semver::Version, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty version in :engine()".into());
    }
    if let Ok(version) = lpm_semver::Version::parse(trimmed) {
        return Ok(version);
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() == 1 && parts[0].bytes().all(|b| b.is_ascii_digit()) {
        return lpm_semver::Version::parse(&format!("{trimmed}.0.0"))
            .map_err(|error| format!("invalid engine version '{trimmed}': {error}"));
    }
    if parts.len() == 2
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
    {
        return lpm_semver::Version::parse(&format!("{trimmed}.0"))
            .map_err(|error| format!("invalid engine version '{trimmed}': {error}"));
    }
    Err(format!(
        "invalid engine version '{trimmed}': expected a semver version such as \"20\", \"20.11\", or \"20.11.1\""
    ))
}

/// Whether `name` follows the Agent Skills naming rules: lowercase letters,
/// digits and single hyphens, neither first nor last, at most 64 bytes.
fn is_valid_skill_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('-')
        && !name.ends_with('-')
        && !name.contains("--")
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Recursive-descent parser for selector expressions.
struct Parser {
    tokens: std::iter::Peekable<std::vec::IntoIter<(Token, usize)>>,
    depth: usize,
    nodes: usize,
}

impl Parser {
    fn new(tokens: Vec<(Token, usize)>) -> Self {
        Self {
            tokens: tokens.into_iter().peekable(),
            depth: 0,
            nodes: 0,
        }
    }

    fn alloc_node(&mut self, position: usize) -> Result<(), ParseError> {
        self.nodes += 1;
        if self.nodes > MAX_SELECTOR_NODES {
            return Err(ParseError {
                message: format!(
                    "selector exceeds maximum complexity of {MAX_SELECTOR_NODES} nodes"
                ),
                position,
            });
        }
        Ok(())
    }

    fn enter_depth(&mut self, position: usize) -> Result<(), ParseError> {
        self.depth += 1;
        if self.depth > MAX_SELECTOR_DEPTH {
            return Err(ParseError {
                message: format!("selector exceeds maximum nesting depth of {MAX_SELECTOR_DEPTH}"),
                position,
            });
        }
        Ok(())
    }

    fn leave_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn peek(&mut self) -> Option<&Token> {
        self.tokens.peek().map(|(t, _)| t)
    }

    fn position(&mut self) -> usize {
        self.tokens.peek().map_or(0, |(_, p)| *p)
    }

    fn advance(&mut self) -> Option<(Token, usize)> {
        self.tokens.next()
    }

    fn expect(&mut self, expected: &Token) -> Result<(), ParseError> {
        match self.advance() {
            Some((ref t, _)) if t == expected => Ok(()),
            Some((t, pos)) => Err(ParseError {
                message: format!("expected {expected:?}, got {t:?}"),
                position: pos,
            }),
            None => Err(ParseError {
                message: format!("expected {expected:?}, got end of input"),
                position: self.position(),
            }),
        }
    }

    /// Parse the full expression: `or_expr`
    fn parse(&mut self) -> Result<Selector, ParseError> {
        let sel = self.parse_or()?;
        if let Some((t, pos)) = self.advance() {
            return Err(ParseError {
                message: format!("unexpected token {t:?}"),
                position: pos,
            });
        }
        if sel.depth() > MAX_SELECTOR_DEPTH {
            return Err(ParseError {
                message: format!("selector exceeds maximum nesting depth of {MAX_SELECTOR_DEPTH}"),
                position: 0,
            });
        }
        Ok(sel)
    }

    /// Parse a comma-separated list of child-combinator selectors.
    fn parse_selector_list(&mut self) -> Result<Vec<Selector>, ParseError> {
        let mut parts = vec![self.parse_child()?];

        while matches!(self.peek(), Some(Token::Comma)) {
            self.advance();
            parts.push(self.parse_child()?);
        }

        Ok(parts)
    }

    /// Parse OR expressions: `child_expr (',' child_expr)*`
    fn parse_or(&mut self) -> Result<Selector, ParseError> {
        let pos = self.position();
        let mut parts = self.parse_selector_list()?;

        if parts.len() == 1 {
            Ok(parts.pop().unwrap())
        } else {
            self.alloc_node(pos)?;
            Ok(Selector::Or(parts))
        }
    }

    /// Parse child/descendant combinators: `and_expr (('>' | '>>' | ' ') and_expr)*`
    fn parse_child(&mut self) -> Result<Selector, ParseError> {
        let mut left = self.parse_and()?;
        let mut chain_depth = 0usize;

        while matches!(self.peek(), Some(Token::Gt | Token::GtGt | Token::Space)) {
            let pos = self.position();
            let is_descendant = matches!(self.advance(), Some((Token::GtGt | Token::Space, _)));
            self.enter_depth(pos)?;
            chain_depth += 1;
            let right = match self.parse_and() {
                Ok(right) => right,
                Err(error) => {
                    for _ in 0..chain_depth {
                        self.leave_depth();
                    }
                    return Err(error);
                }
            };
            self.alloc_node(pos)?;
            left = if is_descendant {
                Selector::Descendant {
                    ancestor: Box::new(left),
                    descendant: Box::new(right),
                }
            } else {
                Selector::DirectChild {
                    parent: Box::new(left),
                    child: Box::new(right),
                }
            };
        }

        for _ in 0..chain_depth {
            self.leave_depth();
        }
        Ok(left)
    }

    /// Parse AND expressions: `atom+` (juxtaposition)
    fn parse_and(&mut self) -> Result<Selector, ParseError> {
        let pos = self.position();
        let mut parts = vec![self.parse_atom()?];

        while matches!(
            self.peek(),
            Some(Token::Colon(_) | Token::Hash(_) | Token::Star | Token::LBracket)
        ) {
            parts.push(self.parse_atom()?);
        }

        if parts.len() == 1 {
            Ok(parts.pop().unwrap())
        } else {
            self.alloc_node(pos)?;
            Ok(Selector::And(parts))
        }
    }

    /// Parse an atom: pseudo-class, id, `[attr...]`, parameterized pseudo-class,
    /// `:not()`, `:is()`, or `*`.
    fn parse_atom(&mut self) -> Result<Selector, ParseError> {
        match self.advance() {
            Some((Token::Colon(name), pos)) => {
                if name == "not" {
                    self.enter_depth(pos)?;
                    let parsed = (|| {
                        self.expect(&Token::LParen)?;
                        let inner = self.parse_or()?;
                        self.expect(&Token::RParen)?;
                        self.alloc_node(pos)?;
                        Ok(Selector::Not(Box::new(inner)))
                    })();
                    self.leave_depth();
                    return parsed;
                }
                if name == "is" {
                    self.enter_depth(pos)?;
                    let parsed = (|| {
                        self.expect(&Token::LParen)?;
                        let parts = self.parse_selector_list()?;
                        self.expect(&Token::RParen)?;
                        self.alloc_node(pos)?;
                        Ok(Selector::Is(parts))
                    })();
                    self.leave_depth();
                    return parsed;
                }
                if name == "has" {
                    self.enter_depth(pos)?;
                    let parsed = (|| {
                        self.expect(&Token::LParen)?;
                        let inner = self.parse_or()?;
                        self.expect(&Token::RParen)?;
                        self.alloc_node(pos)?;
                        Ok(Selector::Has(Box::new(inner)))
                    })();
                    self.leave_depth();
                    return parsed;
                }
                if name == "depends-on" {
                    self.enter_depth(pos)?;
                    let parsed = (|| {
                        self.expect(&Token::LParen)?;
                        let inner = self.parse_or()?;
                        self.expect(&Token::RParen)?;
                        self.alloc_node(pos)?;
                        Ok(Selector::DependsOn(Box::new(inner)))
                    })();
                    self.leave_depth();
                    return parsed;
                }
                if name == "changed" && matches!(self.peek(), Some(Token::LParen)) {
                    self.alloc_node(pos)?;
                    let args = self.parse_arg_list("changed")?;
                    let mut fields = Vec::with_capacity(args.len());
                    for (raw, arg_pos) in args {
                        let normalized = raw.trim().to_ascii_lowercase();
                        let field = DiffField::from_name(&normalized).ok_or_else(|| ParseError {
                            message: format!(
                                "unknown diff field '{raw}' in :changed(); expected one of version, integrity, provenance, source, patch, dependencies"
                            ),
                            position: arg_pos,
                        })?;
                        if !fields.contains(&field) {
                            fields.push(field);
                        }
                    }
                    return Ok(Selector::Changed(fields));
                }
                if name == "skill" {
                    self.alloc_node(pos)?;
                    return self.parse_skill_arguments();
                }
                if name == "semver" {
                    self.alloc_node(pos)?;
                    let (raw, arg_pos) = self.parse_single_arg("semver")?;
                    let req = SemverSelector::parse(&raw).map_err(|message| ParseError {
                        message,
                        position: arg_pos,
                    })?;
                    return Ok(Selector::Semver(req));
                }
                if name == "type" {
                    self.alloc_node(pos)?;
                    let args = self.parse_arg_list("type")?;
                    let mut kinds = Vec::with_capacity(args.len());
                    for (raw, arg_pos) in args {
                        let kind =
                            SourceKind::from_name(&raw.to_ascii_lowercase()).ok_or_else(|| {
                                ParseError {
                                    message: format!(
                                        "unknown source type '{raw}' in :type(); expected one of registry, git, tarball, file, link, workspace"
                                    ),
                                    position: arg_pos,
                                }
                            })?;
                        if !kinds.contains(&kind) {
                            kinds.push(kind);
                        }
                    }
                    return Ok(Selector::SourceType(kinds));
                }
                if name == "script" {
                    self.alloc_node(pos)?;
                    let args = self.parse_arg_list("script")?;
                    let mut phases = Vec::with_capacity(args.len());
                    for (raw, arg_pos) in args {
                        if !is_valid_script_phase(&raw) {
                            return Err(ParseError {
                                message: format!("invalid script phase '{raw}' in :script()"),
                                position: arg_pos,
                            });
                        }
                        if !phases.contains(&raw) {
                            phases.push(raw);
                        }
                    }
                    return Ok(Selector::Script(phases));
                }
                if name == "provenance" && matches!(self.peek(), Some(Token::LParen)) {
                    self.alloc_node(pos)?;
                    let args = self.parse_arg_list("provenance")?;
                    let mut patterns = Vec::with_capacity(args.len());
                    for (raw, arg_pos) in args {
                        let trimmed = raw.trim();
                        if trimmed.is_empty() {
                            return Err(ParseError {
                                message: "empty provenance pattern in :provenance()".into(),
                                position: arg_pos,
                            });
                        }
                        let owned = trimmed.to_owned();
                        if !patterns.contains(&owned) {
                            patterns.push(owned);
                        }
                    }
                    return Ok(Selector::Provenance(patterns));
                }
                if name == "age" {
                    self.alloc_node(pos)?;
                    let (raw, arg_pos) = self.parse_single_arg("age")?;
                    let cmp = DurationComparison::parse(&raw).map_err(|message| ParseError {
                        message,
                        position: arg_pos,
                    })?;
                    return Ok(Selector::Age(cmp));
                }
                if name == "size" {
                    self.alloc_node(pos)?;
                    let (raw, arg_pos) = self.parse_single_arg("size")?;
                    let cmp = SizeComparison::parse(&raw).map_err(|message| ParseError {
                        message,
                        position: arg_pos,
                    })?;
                    return Ok(Selector::Size(cmp));
                }
                if name == "platform" && matches!(self.peek(), Some(Token::LParen)) {
                    self.alloc_node(pos)?;
                    let args = self.parse_arg_list("platform")?;
                    let mut tokens = Vec::with_capacity(args.len());
                    for (raw, arg_pos) in args {
                        let normalized = raw.trim().to_ascii_lowercase();
                        if !is_valid_platform_token(&normalized) {
                            return Err(ParseError {
                                message: format!("invalid platform token '{raw}' in :platform()"),
                                position: arg_pos,
                            });
                        }
                        if !tokens.contains(&normalized) {
                            tokens.push(normalized);
                        }
                    }
                    return Ok(Selector::Platform(tokens));
                }
                if name == "engine" {
                    self.alloc_node(pos)?;
                    let args = self.parse_arg_list("engine")?;
                    if args.len() != 2 {
                        return Err(ParseError {
                            message: "expected two arguments in :engine(node, \"<version>\")"
                                .into(),
                            position: pos,
                        });
                    }
                    let (engine_raw, engine_pos) = &args[0];
                    let engine = EngineKind::from_name(&engine_raw.to_ascii_lowercase())
                        .ok_or_else(|| ParseError {
                            message: format!(
                                "unsupported engine '{engine_raw}' in :engine(); expected 'node'"
                            ),
                            position: *engine_pos,
                        })?;
                    let (version_raw, version_pos) = &args[1];
                    let target =
                        parse_engine_version(version_raw).map_err(|message| ParseError {
                            message,
                            position: *version_pos,
                        })?;
                    return Ok(Selector::Engine { engine, target });
                }
                if name == "domain" {
                    self.alloc_node(pos)?;
                    let args = self.parse_arg_list("domain")?;
                    let mut patterns = Vec::with_capacity(args.len());
                    for (raw, arg_pos) in args {
                        let normalized = raw.trim().to_ascii_lowercase();
                        if normalized.is_empty() {
                            return Err(ParseError {
                                message: "empty domain pattern in :domain()".into(),
                                position: arg_pos,
                            });
                        }
                        if !patterns.contains(&normalized) {
                            patterns.push(normalized);
                        }
                    }
                    return Ok(Selector::Domain(patterns));
                }
                if name == "test-only" {
                    self.alloc_node(pos)?;
                    let args = self.parse_arg_list("test-only")?;
                    let mut tags = Vec::with_capacity(args.len());
                    for (raw, arg_pos) in args {
                        let tag_name = raw.trim().strip_prefix(':').unwrap_or(raw.trim());
                        let tag = PseudoClass::from_name(tag_name)
                            .filter(|pc| pc.tag_key().is_some())
                            .ok_or_else(|| ParseError {
                                message: format!("'{raw}' is not a behavioral tag in :test-only()"),
                                position: arg_pos,
                            })?;
                        if !tags.contains(&tag) {
                            tags.push(tag);
                        }
                    }
                    return Ok(Selector::TestOnly(tags));
                }

                let pc = PseudoClass::from_name(&name).ok_or_else(|| ParseError {
                    message: format!("unknown pseudo-class ':{name}'"),
                    position: pos,
                })?;
                self.alloc_node(pos)?;
                Ok(Selector::PseudoClass(pc))
            }
            Some((Token::Hash(name), pos)) => {
                self.alloc_node(pos)?;
                Ok(Selector::Id(name))
            }
            Some((Token::LBracket, pos)) => {
                self.alloc_node(pos)?;
                self.parse_attr_selector(pos)
            }
            Some((Token::Star, pos)) => {
                self.alloc_node(pos)?;
                Ok(Selector::And(Vec::new()))
            }
            Some((token, pos)) => Err(ParseError {
                message: format!("unexpected token {token:?}"),
                position: pos,
            }),
            None => Err(ParseError {
                message: "unexpected end of input".into(),
                position: self.position(),
            }),
        }
    }

    /// Parse `[attr]` or `[attr op value]` after consuming `[`.
    fn parse_attr_selector(&mut self, open_pos: usize) -> Result<Selector, ParseError> {
        let (attr_name_raw, name_pos) = match self.advance() {
            Some((Token::Ident(name), pos)) => (name, pos),
            Some((token, pos)) => {
                return Err(ParseError {
                    message: format!("expected attribute name after '[', got {token:?}"),
                    position: pos,
                });
            }
            None => {
                return Err(ParseError {
                    message: "expected attribute name after '['".into(),
                    position: open_pos,
                });
            }
        };
        let name = AttrName::from_name(&attr_name_raw).ok_or_else(|| ParseError {
            message: format!(
                "unknown attribute '{attr_name_raw}'; expected one of name, version, license, private"
            ),
            position: name_pos,
        })?;

        match self.advance() {
            Some((Token::RBracket, _)) => Ok(Selector::Attr(AttrSelector {
                name,
                op: AttrOp::Exists,
                value: None,
            })),
            Some((Token::AttrOp(op), op_pos)) => {
                let (value, val_pos) = match self.advance() {
                    Some((Token::Arg(val), pos)) => (val, pos),
                    Some((token, pos)) => {
                        return Err(ParseError {
                            message: format!("expected attribute value, got {token:?}"),
                            position: pos,
                        });
                    }
                    None => {
                        return Err(ParseError {
                            message: "expected attribute value".into(),
                            position: op_pos,
                        });
                    }
                };
                self.expect(&Token::RBracket)?;
                if name == AttrName::Private {
                    if op != AttrOp::Eq {
                        return Err(ParseError {
                            message: "attribute 'private' only supports `[private]`, `[private=true]`, or `[private=false]`".into(),
                            position: op_pos,
                        });
                    }
                    if value != "true" && value != "false" {
                        return Err(ParseError {
                            message: format!(
                                "invalid boolean value '{value}' for attribute 'private'; expected 'true' or 'false'"
                            ),
                            position: val_pos,
                        });
                    }
                }
                Ok(Selector::Attr(AttrSelector {
                    name,
                    op,
                    value: Some(value),
                }))
            }
            Some((token, pos)) => Err(ParseError {
                message: format!("expected attribute operator or ']', got {token:?}"),
                position: pos,
            }),
            None => Err(ParseError {
                message: "expected ']' to close attribute selector".into(),
                position: self.position(),
            }),
        }
    }

    /// Parse `(arg)` after a single-argument parameterized pseudo-class.
    fn parse_single_arg(&mut self, pseudo_name: &str) -> Result<(String, usize), ParseError> {
        self.expect(&Token::LParen)?;
        let arg = match self.advance() {
            Some((Token::Arg(value), pos)) => {
                self.alloc_node(pos)?;
                (value, pos)
            }
            Some((token, pos)) => {
                return Err(ParseError {
                    message: format!("expected an argument in :{pseudo_name}(), got {token:?}"),
                    position: pos,
                });
            }
            None => {
                return Err(ParseError {
                    message: format!("expected an argument in :{pseudo_name}()"),
                    position: self.position(),
                });
            }
        };
        match self.advance() {
            Some((Token::RParen, _)) => Ok(arg),
            Some((token, pos)) => Err(ParseError {
                message: format!("expected ')' to close :{pseudo_name}(), got {token:?}"),
                position: pos,
            }),
            None => Err(ParseError {
                message: format!("expected ')' to close :{pseudo_name}()"),
                position: self.position(),
            }),
        }
    }

    /// Parse `(arg, arg...)` after a multi-argument parameterized pseudo-class.
    fn parse_arg_list(&mut self, pseudo_name: &str) -> Result<Vec<(String, usize)>, ParseError> {
        self.expect(&Token::LParen)?;
        let mut args = Vec::new();
        loop {
            match self.advance() {
                Some((Token::Arg(value), position)) => {
                    self.alloc_node(position)?;
                    args.push((value, position));
                }
                Some((token, position)) => {
                    return Err(ParseError {
                        message: format!("expected an argument in :{pseudo_name}(), got {token:?}"),
                        position,
                    });
                }
                None => {
                    return Err(ParseError {
                        message: format!("expected an argument in :{pseudo_name}()"),
                        position: self.position(),
                    });
                }
            }
            match self.advance() {
                Some((Token::Comma, _)) => {}
                Some((Token::RParen, _)) => return Ok(args),
                Some((token, position)) => {
                    return Err(ParseError {
                        message: format!("expected ',' or ')' in :{pseudo_name}(), got {token:?}"),
                        position,
                    });
                }
                None => {
                    return Err(ParseError {
                        message: format!("expected ')' to close :{pseudo_name}()"),
                        position: self.position(),
                    });
                }
            }
        }
    }

    /// Parse `(name, name...)` after `:skill`.
    fn parse_skill_arguments(&mut self) -> Result<Selector, ParseError> {
        self.expect(&Token::LParen)?;
        let mut names = Vec::new();
        loop {
            match self.advance() {
                Some((Token::Arg(name), position)) => {
                    self.alloc_node(position)?;
                    if !is_valid_skill_name(&name) {
                        return Err(ParseError {
                            message: format!(
                                "invalid skill name '{name}' in :skill(); use lowercase letters, digits and single hyphens"
                            ),
                            position,
                        });
                    }
                    if !names.contains(&name) {
                        names.push(name);
                    }
                }
                Some((token, position)) => {
                    return Err(ParseError {
                        message: format!("expected a skill name in :skill(), got {token:?}"),
                        position,
                    });
                }
                None => {
                    return Err(ParseError {
                        message: "expected a skill name in :skill()".into(),
                        position: self.position(),
                    });
                }
            }
            match self.advance() {
                Some((Token::Comma, _)) => {}
                Some((Token::RParen, _)) => return Ok(Selector::Skill(names)),
                Some((token, position)) => {
                    return Err(ParseError {
                        message: format!("expected ',' or ')' in :skill(), got {token:?}"),
                        position,
                    });
                }
                None => {
                    return Err(ParseError {
                        message: "expected ')' to close :skill()".into(),
                        position: self.position(),
                    });
                }
            }
        }
    }
}

/// Parse a selector string into a `Selector` AST.
pub fn parse_selector(input: &str) -> Result<Selector, ParseError> {
    let input = input.trim();
    if input.is_empty() {
        return Err(ParseError {
            message: "empty selector".into(),
            position: 0,
        });
    }

    let tokens = tokenize(input)?;
    if tokens.is_empty() {
        return Err(ParseError {
            message: "empty selector".into(),
            position: 0,
        });
    }

    let mut parser = Parser::new(tokens);
    parser.parse()
}

// ─── Matching ────────────────────────────────────────────────────────────────

/// Dependency-scope classification for one package in the active project graph.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PackageScopeFacts {
    pub is_prod: Option<bool>,
    pub is_dev: Option<bool>,
    pub is_optional: Option<bool>,
    pub is_peer: Option<bool>,
    pub is_direct: Option<bool>,
    pub is_transitive: Option<bool>,
}

/// Verified lockfile provenance summary for one package.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PackageProvenanceFact<'a> {
    pub present: bool,
    pub publisher: Option<&'a str>,
}

/// Platform restrictions (`os`, `cpu`, `libc`) recorded for one package.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PackagePlatformFacts<'a> {
    pub os: &'a [String],
    pub cpu: &'a [String],
    pub libc: &'a [String],
    /// True when an older lockfile may have lost `libc` metadata for a row
    /// that restricts `os` or `cpu` (pre-v14 `lpm.lock`), leaving negative
    /// `libc` checks undecided.
    pub libc_uncertain: bool,
}

/// Lockfile-native supply-chain and source facts for one package.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PackageLockfileFacts<'a> {
    pub source_kind: Option<SourceKind>,
    pub is_patched: Option<bool>,
    pub provenance: Option<PackageProvenanceFact<'a>>,
    pub is_signed: Option<bool>,
    pub has_integrity: Option<bool>,
    pub published_at_secs: Option<i64>,
    pub publish_time_unavailable_reason: Option<&'a str>,
    pub unpacked_size: Option<u64>,
    pub platform: Option<PackagePlatformFacts<'a>>,
    /// `None`: lockfile does not carry engine constraints; `Some(None)`: no
    /// restriction (matches any Node version); `Some(Some(range))`: semver range.
    pub node_engine: Option<Option<&'a str>>,
    pub is_multi_version: Option<bool>,
    pub is_multi_instance: Option<bool>,
    pub is_multi_source: Option<bool>,
    pub is_overridden: Option<bool>,
}

/// Semantic lockfile diff facts for one package compared against a baseline (`--against`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PackageDiffFacts {
    pub is_added: Option<bool>,
    pub any_changed: Option<bool>,
    pub version_changed: Option<bool>,
    pub integrity_changed: Option<bool>,
    pub provenance_changed: Option<bool>,
    pub source_changed: Option<bool>,
    pub patch_changed: Option<bool>,
    pub dependencies_changed: Option<bool>,
}

impl PackageDiffFacts {
    pub fn field_changed(&self, field: DiffField) -> Option<bool> {
        if self.is_added == Some(true) {
            return Some(false);
        }
        match field {
            DiffField::Version => self.version_changed,
            DiffField::Integrity => self.integrity_changed,
            DiffField::Provenance => self.provenance_changed,
            DiffField::Source => self.source_changed,
            DiffField::Patch => self.patch_changed,
            DiffField::Dependencies => self.dependencies_changed,
        }
    }

    pub fn changed_truth(&self) -> Truth {
        if self.is_added == Some(true) {
            return Truth::False;
        }
        if let Some(any) = self.any_changed {
            return Truth::from_bool(any);
        }
        let mut result = Truth::False;
        for field in [
            self.version_changed,
            self.integrity_changed,
            self.provenance_changed,
            self.source_changed,
            self.patch_changed,
            self.dependencies_changed,
        ] {
            result = result.or(field.map_or(Truth::Unknown, Truth::from_bool));
            if result == Truth::True {
                return Truth::True;
            }
        }
        result
    }
}

/// Installation-state inventory facts for one package (`:missing`, `:platform-skipped`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PackageInventoryFacts {
    pub is_missing: Option<bool>,
    pub is_platform_skipped: Option<bool>,
}

/// Package-manifest metadata read from the package's `package.json`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PackageManifestFacts<'a> {
    pub license_expression: Option<&'a str>,
    pub licenses: &'a [String],
    pub is_private: Option<bool>,
    pub script_phases: Option<&'a [String]>,
}

/// Context for matching a package against selectors.
///
/// Contains all the data needed to evaluate any selector against a single package.
#[derive(Default)]
pub struct PackageContext<'a> {
    /// Package name (e.g., "express" or "@lpm.dev/neo.highlight")
    pub name: &'a str,
    /// Package version
    pub version: &'a str,
    /// Instance path — unique key for this specific installation.
    /// For lockfile-based packages: `"node_modules/express"` or `"node_modules/a/node_modules/qs"`.
    /// For LPM store packages: lockfile key.
    /// When empty, falls back to name-based matching (backward compat).
    pub path: &'a str,
    /// Behavioral analysis (from .lpm-security.json)
    pub analysis: Option<&'a PackageAnalysis>,
    /// Whether the package has lifecycle scripts; `None` when not loaded.
    pub has_scripts: Option<bool>,
    /// Whether the package has been built (.lpm-built exists); `None` when not loaded.
    pub is_built: Option<bool>,
    /// Whether the package has known vulnerabilities; `None` when not loaded.
    pub is_vulnerable: Option<bool>,
    /// Whether the package is deprecated; `None` when not loaded.
    pub is_deprecated: Option<bool>,
    /// Whether this is the root project (not a dependency)
    pub is_root: bool,
    /// Whether this is a direct dependency of the workspace root
    /// (only meaningful in monorepos where `is_root` refers to
    /// the invocation workspace, not the workspace container).
    pub is_workspace_root_dep: bool,
    /// The names of the Agent Skill directories the package ships; `None`
    /// when they couldn't be listed, which leaves `:skills` and `:skill()`
    /// undecided for it.
    pub skills: Option<&'a [String]>,
    /// The one skill being evaluated, when a caller evaluates each skill
    /// separately; `:skill()` then tests this name instead of `skills`.
    pub skill: Option<&'a str>,
    /// Whether a security verdict calls this version malicious; `None` when
    /// no verdict is available.
    pub malware: Option<bool>,
    /// Dependency scope facts (`:prod`, `:dev`, `:optional`, `:peer`, `:direct`, `:transitive`).
    pub scope: Option<&'a PackageScopeFacts>,
    /// Lockfile supply-chain and source facts.
    pub lockfile: Option<&'a PackageLockfileFacts<'a>>,
    /// Package manifest facts (`[license]`, `[private]`, `:script()`).
    pub manifest: Option<&'a PackageManifestFacts<'a>>,
    /// Whether `package.json > lpm > trustedDependencies` trusts this package; `None` when not loaded or undecided.
    pub is_trusted: Option<bool>,
    /// Reference UTC timestamp (seconds since UNIX epoch) used for `:age(...)`.
    pub now_unix_secs: Option<i64>,
    /// Semantic lockfile diff facts (`:added`, `:changed`, `:changed(...)`).
    pub diff: Option<&'a PackageDiffFacts>,
    /// Installation-state inventory facts (`:missing`, `:platform-skipped`).
    pub inventory: Option<&'a PackageInventoryFacts>,
}

/// How the dependency graph is keyed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphKeyMode {
    /// Keys are package names (e.g., `"leftpad"`). Used by LPM lockfiles.
    Name,
    /// Keys are instance paths (e.g., `"node_modules/express"`). Used by npm/pnpm/yarn/bun.
    Path,
    /// Keys are exact LPM package-instance identities.
    Instance,
}

/// Dependency graph for evaluating `>` combinators.
///
/// Keys are instance paths (e.g., `"node_modules/express"`) when available,
/// falling back to package names for backward compatibility with `lpm.lock`.
pub struct DepGraph<'a> {
    /// How this graph is keyed — determines which `PackageContext` field
    /// is used for graph lookups in `matches()`.
    pub key_mode: GraphKeyMode,
    /// Map from package key to its direct dependency keys.
    pub children: HashMap<&'a str, Vec<&'a str>>,
    /// Map from package key to packages that directly depend on it.
    pub parents: HashMap<&'a str, Vec<&'a str>>,
    /// Keys of the root project's direct dependencies.
    pub root_deps: HashSet<&'a str>,
    /// Keys of packages whose direct-root-dependency status is ambiguous
    /// (for example, multiple instances of a root-declared name in a lockfile
    /// without hoisting paths). `:root >` evaluates to `Truth::Unknown` for them.
    pub uncertain_root_deps: HashSet<&'a str>,
    /// Keys of the workspace root's direct dependencies (monorepo only).
    /// Empty when not in a workspace or when workspace root == invocation root.
    pub workspace_root_deps: HashSet<&'a str>,
    /// Keys of packages whose workspace-root-dependency status is ambiguous.
    pub uncertain_workspace_root_deps: HashSet<&'a str>,
    /// Keys of packages whose install is uncertain: whether the project
    /// holds them is unknown, so an edge from one may not hold.
    pub uncertain_installs: HashSet<&'a str>,
}

/// A lightweight package reference for building dependency graphs.
/// Used by `DepGraph::from_instances()` to decouple the graph from
/// specific lockfile or discovery structs.
pub struct DepGraphEntry<'a> {
    /// Package name.
    pub name: &'a str,
    /// Package version.
    pub version: &'a str,
    /// Instance path (unique key, e.g., `"node_modules/express"`).
    pub path: &'a str,
    /// Direct dependencies: `(name, version)` pairs.
    pub dependencies: &'a [(String, String)],
}

impl<'a> DepGraph<'a> {
    /// Create an empty graph for selectors that do not inspect relationships.
    pub fn empty() -> Self {
        Self {
            key_mode: GraphKeyMode::Path,
            children: HashMap::new(),
            parents: HashMap::new(),
            root_deps: HashSet::new(),
            uncertain_root_deps: HashSet::new(),
            workspace_root_deps: HashSet::new(),
            uncertain_workspace_root_deps: HashSet::new(),
            uncertain_installs: HashSet::new(),
        }
    }

    /// Build a dependency graph from lockfile packages and root dependencies.
    ///
    /// Uses package name as the graph key (no instance support).
    /// Kept for backward compatibility with `lpm query` in LPM-managed projects.
    pub fn from_lockfile(
        packages: &'a [lpm_lockfile::LockedPackage],
        root_dep_names: &'a HashSet<String>,
    ) -> Self {
        let mut children: HashMap<&'a str, Vec<&'a str>> = HashMap::new();
        let mut parents: HashMap<&'a str, Vec<&'a str>> = HashMap::new();

        // Build a name→package lookup for resolving dep references
        let pkg_by_name: HashMap<&str, &lpm_lockfile::LockedPackage> =
            packages.iter().map(|p| (p.name.as_str(), p)).collect();

        for pkg in packages {
            let pkg_name = pkg.name.as_str();
            let deps: Vec<&str> = pkg
                .dependencies
                .iter()
                .filter_map(|dep_ref| {
                    // Format: "name@version" — extract the name
                    dep_ref.rfind('@').map(|at| &dep_ref[..at])
                })
                .filter(|dep_name| pkg_by_name.contains_key(dep_name))
                .collect();

            for dep_name in &deps {
                parents.entry(dep_name).or_default().push(pkg_name);
            }

            children.insert(pkg_name, deps);
        }

        let root_deps: HashSet<&str> = root_dep_names.iter().map(|s| s.as_str()).collect();

        Self {
            key_mode: GraphKeyMode::Name,
            children,
            parents,
            root_deps,
            uncertain_root_deps: HashSet::new(),
            workspace_root_deps: HashSet::new(),
            uncertain_workspace_root_deps: HashSet::new(),
            uncertain_installs: HashSet::new(),
        }
    }

    /// Build an exact-instance graph from a current LPM lockfile.
    pub fn from_lpm_instances(
        packages: &[lpm_lockfile::LockedPackage],
        package_keys: &[&'a str],
        root_resolutions: &lpm_lockfile::RootResolutions,
    ) -> Self {
        let key_by_instance: HashMap<_, _> = packages
            .iter()
            .zip(package_keys.iter().copied())
            .filter_map(|(package, key)| package.instance_id.map(|id| (id, key)))
            .collect();
        let needs_coordinate_fallback = packages.iter().any(|package| {
            package.instance_id.is_none()
                || !package.dependencies.is_empty() && package.dependency_targets.is_empty()
        }) || root_resolutions
            .values()
            .any(|resolution| resolution.instance_id.is_none());
        let mut keys_by_coords: HashMap<(&str, &str), Vec<&str>> = HashMap::new();
        if needs_coordinate_fallback {
            for (package, key) in packages.iter().zip(package_keys.iter().copied()) {
                keys_by_coords
                    .entry((&package.name, &package.version))
                    .or_default()
                    .push(key);
            }
        }

        let mut children = HashMap::with_capacity(packages.len());
        let mut parents: HashMap<&str, Vec<&str>> = HashMap::new();
        for (package, key) in packages.iter().zip(package_keys.iter().copied()) {
            let mut dependencies = if package.dependency_targets.is_empty() {
                package
                    .dependencies
                    .iter()
                    .filter_map(|dependency| {
                        let at = dependency.rfind('@')?;
                        keys_by_coords
                            .get(&(&dependency[..at], &dependency[at + 1..]))
                            .and_then(|keys| keys.first().copied())
                    })
                    .collect::<Vec<_>>()
            } else {
                package
                    .dependency_targets
                    .values()
                    .filter_map(|instance_id| key_by_instance.get(instance_id).copied())
                    .collect::<Vec<_>>()
            };
            dependencies.extend(
                package
                    .peer_targets
                    .values()
                    .filter_map(|id| key_by_instance.get(id).copied()),
            );
            dependencies.sort_unstable();
            dependencies.dedup();
            for dependency in &dependencies {
                parents.entry(dependency).or_default().push(key);
            }
            if !dependencies.is_empty() {
                children.insert(key, dependencies);
            }
        }

        let root_deps = root_resolutions
            .values()
            .filter_map(|resolution| {
                resolution
                    .instance_id
                    .and_then(|instance_id| key_by_instance.get(&instance_id).copied())
                    .or_else(|| {
                        keys_by_coords
                            .get(&(resolution.package.as_str(), resolution.version.as_str()))
                            .and_then(|keys| keys.first().copied())
                    })
            })
            .collect();

        Self {
            key_mode: GraphKeyMode::Instance,
            children,
            parents,
            root_deps,
            uncertain_root_deps: HashSet::new(),
            workspace_root_deps: HashSet::new(),
            uncertain_workspace_root_deps: HashSet::new(),
            uncertain_installs: HashSet::new(),
        }
    }

    /// Build an instance-based dependency graph from discovered packages.
    ///
    /// Uses `path` as the graph key (unique per instance). Resolves
    /// `(name, version)` dependency pairs to the correct path using
    /// npm-style walk-up resolution: for a package at `node_modules/a`,
    /// its dep `qs@1.0.0` resolves to `node_modules/a/node_modules/qs`
    /// first, then falls back to `node_modules/qs`.
    pub fn from_instances(entries: &[DepGraphEntry<'a>], root_dep_names: &HashSet<String>) -> Self {
        Self::from_instances_with_snapshot_keys(entries, &[], root_dep_names)
    }

    /// Build an instance-based dependency graph from discovered packages,
    /// optionally using lockfile snapshot keys (such as pnpm peer-qualified
    /// keys like `plugin@1.0.0(react@18.0.0)`) to resolve peer-qualified edges.
    pub fn from_instances_with_snapshot_keys(
        entries: &[DepGraphEntry<'a>],
        snapshot_keys: &[Option<&'a str>],
        root_dep_names: &HashSet<String>,
    ) -> Self {
        let mut nv_to_paths: HashMap<(&str, &str), Vec<&str>> = HashMap::new();

        for (index, entry) in entries.iter().enumerate() {
            nv_to_paths
                .entry((entry.name, entry.version))
                .or_default()
                .push(entry.path);
            if let Some(Some(snapshot_key)) = snapshot_keys.get(index)
                && let Some(qualified_ver) =
                    extract_snapshot_qualified_version(snapshot_key, entry.name)
                && qualified_ver != entry.version
            {
                nv_to_paths
                    .entry((entry.name, qualified_ver))
                    .or_default()
                    .push(entry.path);
            }
        }

        let has_snapshot_keys = snapshot_keys.iter().any(Option::is_some);
        let mut children: HashMap<&'a str, Vec<&'a str>> = HashMap::new();
        let mut parents: HashMap<&'a str, Vec<&'a str>> = HashMap::new();

        for entry in entries {
            let mut deps: Vec<&str> = Vec::new();
            for (dep_name, dep_ver) in entry.dependencies {
                let resolved_paths = nv_to_paths
                    .get(&(dep_name.as_str(), dep_ver.as_str()))
                    .or_else(|| {
                        let normalized =
                            extract_snapshot_qualified_version(dep_ver.as_str(), dep_name.as_str())
                                .unwrap_or(dep_ver.as_str());
                        if normalized != dep_ver.as_str()
                            && let Some(paths) = nv_to_paths.get(&(dep_name.as_str(), normalized))
                        {
                            return Some(paths);
                        }
                        if has_snapshot_keys {
                            // Do not guess an unrelated peer instance when exact snapshot keys
                            // were supplied and the requested peer-qualified target is absent.
                            return None;
                        }
                        let base_ver = normalized.split(['(', '_']).next().unwrap_or(normalized);
                        (base_ver != dep_ver.as_str())
                            .then(|| nv_to_paths.get(&(dep_name.as_str(), base_ver)))
                            .flatten()
                    });
                if let Some(paths) = resolved_paths {
                    let dep_path = resolve_closest_path(entry.path, dep_name, paths);
                    deps.push(dep_path);
                    parents.entry(dep_path).or_default().push(entry.path);
                }
            }
            children.insert(entry.path, deps);
        }

        // Root deps: only top-level instances (node_modules/<name>, not nested).
        // A package at node_modules/a/node_modules/qs is NOT a root dep even
        // if "qs" is in root_dep_names — only node_modules/qs is.
        let root_deps: HashSet<&str> = entries
            .iter()
            .filter(|entry| {
                top_level_node_modules_name(entry.path)
                    .is_some_and(|name| root_dep_names.contains(name))
            })
            .map(|e| e.path)
            .collect();

        Self {
            key_mode: GraphKeyMode::Path,
            children,
            parents,
            root_deps,
            uncertain_root_deps: HashSet::new(),
            workspace_root_deps: HashSet::new(),
            uncertain_workspace_root_deps: HashSet::new(),
            uncertain_installs: HashSet::new(),
        }
    }

    /// Replace the root project's direct dependencies.
    pub fn set_root_deps(&mut self, deps: HashSet<&'a str>) {
        self.root_deps = deps;
    }

    /// Set keys whose direct-root-dependency status is uncertain.
    pub fn set_uncertain_root_deps(&mut self, deps: HashSet<&'a str>) {
        self.uncertain_root_deps = deps;
    }

    /// Set workspace root dependencies (call after construction for monorepos).
    pub fn set_workspace_root_deps(&mut self, deps: HashSet<&'a str>) {
        self.workspace_root_deps = deps;
    }

    /// Set keys whose workspace-root-dependency status is uncertain.
    pub fn set_uncertain_workspace_root_deps(&mut self, deps: HashSet<&'a str>) {
        self.uncertain_workspace_root_deps = deps;
    }

    /// Sets the keys of packages whose install is uncertain.
    pub fn set_uncertain_installs(&mut self, keys: HashSet<&'a str>) {
        self.uncertain_installs = keys;
    }

    /// Get direct dependencies of a package (by key).
    pub fn direct_deps(&self, key: &str) -> &[&'a str] {
        self.children.get(key).map_or(&[], |v| v.as_slice())
    }
}

/// Resolve a dependency to the closest matching path using npm-style walk-up.
///
/// For a parent at `node_modules/a`, dep `qs` resolves to:
/// 1. `node_modules/a/node_modules/qs` (nested under parent) — preferred
/// 2. `node_modules/qs` (hoisted to root) — fallback
///
/// When only one candidate path exists, returns it directly.
fn resolve_closest_path<'a>(parent_path: &str, dep_name: &str, candidates: &[&'a str]) -> &'a str {
    if candidates.len() == 1 {
        return candidates[0];
    }

    // Build the nested path prefix: strip trailing package name from parent,
    // then append `node_modules/<dep_name>`.
    // e.g., parent="node_modules/a" → check "node_modules/a/node_modules/<dep>"
    let nested_prefix = format!("{parent_path}/node_modules/{dep_name}");

    // Prefer the exact nested match
    for &path in candidates {
        if path == nested_prefix {
            return path;
        }
    }

    // Walk up: try progressively shorter prefixes
    // e.g., parent="node_modules/a/node_modules/b"
    //   → try "node_modules/a/node_modules/<dep>"
    //   → try "node_modules/<dep>"
    let mut current = parent_path;
    while let Some(pos) = current.rfind("/node_modules/") {
        current = &current[..pos];
        let check = format!("{current}/node_modules/{dep_name}");
        for &path in candidates {
            if path == check {
                return path;
            }
        }
    }

    // Final fallback: top-level
    let top_level = format!("node_modules/{dep_name}");
    for &path in candidates {
        if path == top_level {
            return path;
        }
    }

    // No resolution found — return first candidate
    candidates[0]
}

fn extract_snapshot_qualified_version<'a>(snapshot_key: &'a str, name: &str) -> Option<&'a str> {
    let stripped = snapshot_key.strip_prefix('/').unwrap_or(snapshot_key);
    let rest = stripped.strip_prefix(name)?;
    rest.strip_prefix('@')
        .or_else(|| rest.strip_prefix('/'))
        .filter(|ver| !ver.is_empty())
}

fn top_level_node_modules_name(path: &str) -> Option<&str> {
    let name = path.strip_prefix("node_modules/")?;
    (!name.contains("node_modules/")).then_some(name)
}

/// Evaluate a selector against a package, considering the dependency graph
/// for `>` combinators.
///
/// The `all_packages` map should be keyed by the same key used in `DepGraph`:
/// - For instance-based graphs (`from_instances`): use `path` as key
/// - For name-based graphs (`from_lockfile`): use `name` as key
///
/// Returns `true` if the package matches the selector.
pub fn matches(
    selector: &Selector,
    pkg: &PackageContext<'_>,
    graph: &DepGraph<'_>,
    all_packages: &HashMap<&str, PackageContext<'_>>,
) -> bool {
    let graph_key = match graph.key_mode {
        GraphKeyMode::Name => pkg.name,
        GraphKeyMode::Path | GraphKeyMode::Instance => pkg.path,
    };
    matches_with_key(selector, pkg, graph_key, graph, all_packages)
}

/// Evaluate a selector with an explicitly supplied graph identity. A package
/// matches only when the selector is certainly true for it: a selector that
/// depends on data the package lacks doesn't match, even under `:not()`.
pub fn matches_with_key(
    selector: &Selector,
    pkg: &PackageContext<'_>,
    graph_key: &str,
    graph: &DepGraph<'_>,
    all_packages: &HashMap<&str, PackageContext<'_>>,
) -> bool {
    evaluate_with_key(selector, pkg, graph_key, graph, all_packages) == Truth::True
}

/// Whether a selector holds for a package, when the data to decide exists.
/// Ordered so that conjunction is the minimum and disjunction the maximum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Truth {
    False,
    /// The selector reads data the package lacks, such as a behavioral
    /// analysis or a security verdict.
    Unknown,
    True,
}

impl Truth {
    #[inline]
    fn from_bool(value: bool) -> Self {
        if value { Self::True } else { Self::False }
    }

    #[inline]
    fn negate(self) -> Self {
        match self {
            Self::False => Self::True,
            Self::Unknown => Self::Unknown,
            Self::True => Self::False,
        }
    }

    #[inline]
    fn and(self, other: Self) -> Self {
        self.min(other)
    }

    #[inline]
    fn or(self, other: Self) -> Self {
        self.max(other)
    }
}

/// Number of repeated traversal queries on a single `>>` or `:depends-on()`
/// sub-selector before switching from single-source BFS to a cached
/// whole-graph `O(V + E)` propagation table.
const GRAPH_TABLE_PROMOTION_THRESHOLD: usize = 16;

/// Memoization cache for graph evaluations and parsed engine ranges across a
/// fixed `(Selector, DepGraph, all_packages)` session. Binding `'sel` prevents
/// mutating or dropping the selector while its node addresses live in the cache.
pub struct EvalCache<'sel, 'a> {
    node_results: HashMap<(*const Selector, &'a str), Truth>,
    ancestor_stats: HashMap<*const Selector, (usize, usize)>,
    ancestor_tables: HashMap<*const Selector, HashMap<&'a str, Truth>>,
    depends_on_stats: HashMap<*const Selector, (usize, usize)>,
    depends_on_tables: HashMap<*const Selector, HashMap<&'a str, Truth>>,
    engine_ranges: HashMap<String, Option<lpm_semver::StrictVersionReq>>,
    _selector: std::marker::PhantomData<&'sel Selector>,
}

impl<'sel, 'a> Default for EvalCache<'sel, 'a> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'sel, 'a> EvalCache<'sel, 'a> {
    pub fn new() -> Self {
        Self {
            node_results: HashMap::new(),
            ancestor_stats: HashMap::new(),
            ancestor_tables: HashMap::new(),
            depends_on_stats: HashMap::new(),
            depends_on_tables: HashMap::new(),
            engine_ranges: HashMap::new(),
            _selector: std::marker::PhantomData,
        }
    }

    fn matches_engine_range(&mut self, range: &str, target: &lpm_semver::Version) -> Truth {
        if let Some(parsed) = self.engine_ranges.get(range) {
            return match parsed {
                Some(req) => Truth::from_bool(req.matches(target)),
                None => Truth::Unknown,
            };
        }
        let parsed = lpm_semver::StrictVersionReq::parse(range).ok();
        let truth = match parsed.as_ref() {
            Some(req) => Truth::from_bool(req.matches(target)),
            None => Truth::Unknown,
        };
        self.engine_ranges.insert(range.to_owned(), parsed);
        truth
    }
}

/// Evaluate a selector under three-valued logic: a selector that reads data
/// the package lacks is [`Truth::Unknown`], `:not()` keeps it unknown, a
/// conjunction is false if any part is false, and a disjunction is true if
/// any part is true.
pub fn evaluate_with_key<'a>(
    selector: &Selector,
    pkg: &PackageContext<'_>,
    graph_key: &str,
    graph: &DepGraph<'a>,
    all_packages: &HashMap<&'a str, PackageContext<'_>>,
) -> Truth {
    if selector.needs_dependency_graph() {
        let mut cache = EvalCache::new();
        evaluate_with_cache(selector, pkg, graph_key, graph, all_packages, &mut cache)
    } else {
        evaluate_inner(selector, pkg, graph_key, graph, all_packages, None)
    }
}

/// Evaluate a selector reusing `cache` for parent-node lookups against
/// `all_packages`.
pub fn evaluate_with_cache<'sel, 'a>(
    selector: &'sel Selector,
    pkg: &PackageContext<'_>,
    graph_key: &str,
    graph: &DepGraph<'a>,
    all_packages: &HashMap<&'a str, PackageContext<'_>>,
    cache: &mut EvalCache<'sel, 'a>,
) -> Truth {
    evaluate_inner(selector, pkg, graph_key, graph, all_packages, Some(cache))
}

fn evaluate_inner<'sel, 'a>(
    selector: &'sel Selector,
    pkg: &PackageContext<'_>,
    graph_key: &str,
    graph: &DepGraph<'a>,
    all_packages: &HashMap<&'a str, PackageContext<'_>>,
    mut cache: Option<&mut EvalCache<'sel, 'a>>,
) -> Truth {
    match selector {
        Selector::PseudoClass(pc) => evaluate_pseudo_class(*pc, pkg),
        Selector::Id(id) => Truth::from_bool(matches_id(id, pkg)),
        Selector::Attr(attr) => evaluate_attr(attr, pkg),
        Selector::Semver(req) => lpm_semver::Version::parse(pkg.version)
            .map_or(Truth::Unknown, |version| {
                Truth::from_bool(req.matches(&version))
            }),
        Selector::SourceType(kinds) => match pkg.lockfile.and_then(|lf| lf.source_kind) {
            Some(kind) => Truth::from_bool(kinds.contains(&kind)),
            None => Truth::Unknown,
        },
        Selector::Script(phases) => match pkg.manifest.and_then(|m| m.script_phases) {
            Some(declared) => Truth::from_bool(
                phases
                    .iter()
                    .any(|phase| declared.iter().any(|existing| existing == phase)),
            ),
            None => Truth::Unknown,
        },
        Selector::Provenance(patterns) => match pkg.lockfile.and_then(|lf| lf.provenance) {
            None => Truth::Unknown,
            Some(prov) if !prov.present => Truth::False,
            Some(prov) => match prov.publisher {
                Some(publisher) => Truth::from_bool(
                    patterns
                        .iter()
                        .any(|pattern| glob_match_ascii_ci(pattern, publisher)),
                ),
                None => Truth::Unknown,
            },
        },
        Selector::Age(cmp) => match (
            pkg.lockfile.and_then(|lf| lf.published_at_secs),
            pkg.now_unix_secs,
        ) {
            (Some(published_at), Some(now)) => {
                let age_secs = now.saturating_sub(published_at).max(0) as u64;
                Truth::from_bool(cmp.matches_secs(age_secs))
            }
            _ => Truth::Unknown,
        },
        Selector::Size(cmp) => match pkg.lockfile.and_then(|lf| lf.unpacked_size) {
            Some(bytes) => Truth::from_bool(cmp.matches_bytes(bytes)),
            None => Truth::Unknown,
        },
        Selector::Platform(tokens) => match pkg.lockfile.and_then(|lf| lf.platform) {
            Some(platform) => {
                let mut result = Truth::False;
                for token in tokens {
                    result = result.or(platform_matches_token(platform, token));
                    if result == Truth::True {
                        break;
                    }
                }
                result
            }
            None => Truth::Unknown,
        },
        Selector::Engine {
            engine: EngineKind::Node,
            target,
        } => match pkg.lockfile.and_then(|lf| lf.node_engine) {
            None => Truth::Unknown,
            Some(None) => Truth::True,
            Some(Some(range)) => match cache.as_deref_mut() {
                Some(cache) => cache.matches_engine_range(range, target),
                None => match lpm_semver::StrictVersionReq::parse(range) {
                    Ok(req) => Truth::from_bool(req.matches(target)),
                    Err(_) => Truth::Unknown,
                },
            },
        },
        Selector::Domain(patterns) => match pkg.analysis {
            None => Truth::Unknown,
            Some(analysis) => {
                if analysis.meta.url_domains.iter().any(|domain| {
                    patterns
                        .iter()
                        .any(|pattern| glob_match_ascii_ci(pattern, domain))
                }) {
                    Truth::True
                } else if analysis_is_complete(analysis) {
                    Truth::False
                } else {
                    Truth::Unknown
                }
            }
        },
        Selector::TestOnly(tags) => match pkg.analysis {
            None => Truth::Unknown,
            Some(analysis) => {
                if analysis_is_complete(analysis) {
                    Truth::from_bool(tags.iter().any(|tag| tag.tests_only_in_analysis(analysis)))
                } else if tags.iter().all(|tag| {
                    tag.matches_analysis(analysis) && !tag.tests_only_in_analysis(analysis)
                }) {
                    Truth::False
                } else {
                    Truth::Unknown
                }
            }
        },
        Selector::Skill(names) => match pkg.skill {
            Some(skill) => Truth::from_bool(names.iter().any(|name| name == skill)),
            None => pkg.skills.map_or(Truth::Unknown, |shipped| {
                Truth::from_bool(
                    shipped
                        .iter()
                        .any(|shipped| names.iter().any(|name| name == shipped)),
                )
            }),
        },
        Selector::And(parts) => {
            let mut result = Truth::True;
            for part in parts {
                result = result.and(evaluate_inner(
                    part,
                    pkg,
                    graph_key,
                    graph,
                    all_packages,
                    cache.as_deref_mut(),
                ));
                if result == Truth::False {
                    break;
                }
            }
            result
        }
        Selector::Or(parts) | Selector::Is(parts) => {
            let mut result = Truth::False;
            for part in parts {
                result = result.or(evaluate_inner(
                    part,
                    pkg,
                    graph_key,
                    graph,
                    all_packages,
                    cache.as_deref_mut(),
                ));
                if result == Truth::True {
                    break;
                }
            }
            result
        }
        Selector::Not(inner) => {
            evaluate_inner(inner, pkg, graph_key, graph, all_packages, cache).negate()
        }
        Selector::DirectChild { parent, child } => {
            let child_truth = evaluate_inner(
                child,
                pkg,
                graph_key,
                graph,
                all_packages,
                cache.as_deref_mut(),
            );
            if child_truth == Truth::False {
                return Truth::False;
            }
            let parent_truth = evaluate_parent(parent, graph_key, graph, all_packages, cache);
            child_truth.and(parent_truth)
        }
        Selector::Descendant {
            ancestor,
            descendant,
        } => {
            let desc_truth = evaluate_inner(
                descendant,
                pkg,
                graph_key,
                graph,
                all_packages,
                cache.as_deref_mut(),
            );
            if desc_truth == Truth::False {
                return Truth::False;
            }
            let ancestor_truth = evaluate_ancestor(ancestor, graph_key, graph, all_packages, cache);
            desc_truth.and(ancestor_truth)
        }
        Selector::Has(inner) => evaluate_has(inner, pkg, graph_key, graph, all_packages, cache),
        Selector::DependsOn(inner) => {
            evaluate_depends_on(inner, pkg, graph_key, graph, all_packages, cache)
        }
        Selector::Changed(fields) => match pkg.diff {
            None => Truth::Unknown,
            Some(diff) => {
                if diff.is_added == Some(true) {
                    return Truth::False;
                }
                let mut result = Truth::False;
                for &field in fields {
                    result = result.or(diff
                        .field_changed(field)
                        .map_or(Truth::Unknown, Truth::from_bool));
                    if result == Truth::True {
                        break;
                    }
                }
                result
            }
        },
    }
}

/// Whether `selector` is an unconditional wildcard (`*`, `**`, `:is(*)`, etc.).
fn is_unconditional_wildcard(selector: &Selector) -> bool {
    match selector {
        Selector::And(parts) => parts.iter().all(is_unconditional_wildcard),
        Selector::Or(parts) | Selector::Is(parts) => parts.iter().any(is_unconditional_wildcard),
        _ => false,
    }
}

/// Result of evaluating a parent selector against the virtual project/workspace
/// root. Distinguishes an explicit root anchor from an unconditional wildcard
/// so bare `*` or `:is(*)` never matches a virtual root while `:root:is(*)`
/// does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VirtualRootOutcome {
    NoMatch,
    UncertainAnchor,
    WildcardOnly,
    AnchoredMatch,
}

fn eval_virtual_root(
    selector: &Selector,
    graph_key: &str,
    graph: &DepGraph<'_>,
) -> VirtualRootOutcome {
    match selector {
        Selector::PseudoClass(PseudoClass::WorkspaceRoot) => {
            if graph.workspace_root_deps.contains(graph_key) {
                VirtualRootOutcome::AnchoredMatch
            } else if graph.uncertain_workspace_root_deps.contains(graph_key) {
                VirtualRootOutcome::UncertainAnchor
            } else {
                VirtualRootOutcome::NoMatch
            }
        }
        Selector::PseudoClass(PseudoClass::Root) => {
            if graph.root_deps.contains(graph_key) {
                VirtualRootOutcome::AnchoredMatch
            } else if graph.uncertain_root_deps.contains(graph_key) {
                VirtualRootOutcome::UncertainAnchor
            } else {
                VirtualRootOutcome::NoMatch
            }
        }
        Selector::Or(parts) | Selector::Is(parts) => {
            let mut saw_uncertain = false;
            let mut saw_wildcard = false;
            for part in parts {
                match eval_virtual_root(part, graph_key, graph) {
                    VirtualRootOutcome::AnchoredMatch => return VirtualRootOutcome::AnchoredMatch,
                    VirtualRootOutcome::UncertainAnchor => saw_uncertain = true,
                    VirtualRootOutcome::WildcardOnly => saw_wildcard = true,
                    VirtualRootOutcome::NoMatch => {}
                }
            }
            if saw_uncertain {
                VirtualRootOutcome::UncertainAnchor
            } else if saw_wildcard {
                VirtualRootOutcome::WildcardOnly
            } else {
                VirtualRootOutcome::NoMatch
            }
        }
        Selector::And(parts) => {
            let mut saw_anchor = false;
            let mut saw_uncertain = false;
            for part in parts {
                match eval_virtual_root(part, graph_key, graph) {
                    VirtualRootOutcome::NoMatch => return VirtualRootOutcome::NoMatch,
                    VirtualRootOutcome::UncertainAnchor => saw_uncertain = true,
                    VirtualRootOutcome::AnchoredMatch => saw_anchor = true,
                    VirtualRootOutcome::WildcardOnly => {}
                }
            }
            if saw_uncertain {
                VirtualRootOutcome::UncertainAnchor
            } else if saw_anchor {
                VirtualRootOutcome::AnchoredMatch
            } else {
                VirtualRootOutcome::WildcardOnly
            }
        }
        _ => VirtualRootOutcome::NoMatch,
    }
}

/// Whether `selector` can only ever match virtual root anchors (combined with
/// optional unconditional wildcards), so real package parents in
/// `graph.parents` cannot satisfy it.
fn is_pure_virtual_root(selector: &Selector) -> bool {
    match selector {
        Selector::PseudoClass(PseudoClass::Root | PseudoClass::WorkspaceRoot) => true,
        Selector::Or(parts) | Selector::Is(parts) => {
            !parts.is_empty() && parts.iter().all(is_pure_virtual_root)
        }
        Selector::And(parts) if !parts.is_empty() => {
            let mut has_root = false;
            for part in parts {
                if is_unconditional_wildcard(part) {
                    continue;
                }
                if !is_pure_virtual_root(part) {
                    return false;
                }
                has_root = true;
            }
            has_root
        }
        _ => false,
    }
}

#[inline]
fn install_certainty(graph: &DepGraph<'_>, key: &str) -> Truth {
    if graph.uncertain_installs.contains(key) {
        Truth::Unknown
    } else {
        Truth::True
    }
}

fn evaluate_node_cached<'sel, 'a>(
    selector: &'sel Selector,
    node_key: &'a str,
    graph: &DepGraph<'a>,
    all_packages: &HashMap<&'a str, PackageContext<'_>>,
    mut cache: Option<&mut EvalCache<'sel, 'a>>,
) -> Option<Truth> {
    let node_pkg = all_packages.get(node_key)?;
    let selector_ptr = selector as *const Selector;
    if let Some(cached) = cache
        .as_deref()
        .and_then(|c| c.node_results.get(&(selector_ptr, node_key)).copied())
    {
        return Some(cached);
    }
    let computed = evaluate_inner(
        selector,
        node_pkg,
        node_key,
        graph,
        all_packages,
        cache.as_deref_mut(),
    );
    if let Some(c) = cache {
        c.node_results.insert((selector_ptr, node_key), computed);
    }
    Some(computed)
}

fn evaluate_parent<'sel, 'a>(
    parent: &'sel Selector,
    graph_key: &str,
    graph: &DepGraph<'a>,
    all_packages: &HashMap<&'a str, PackageContext<'_>>,
    mut cache: Option<&mut EvalCache<'sel, 'a>>,
) -> Truth {
    let virtual_root = eval_virtual_root(parent, graph_key, graph);
    if virtual_root == VirtualRootOutcome::AnchoredMatch {
        return Truth::True;
    }
    if is_pure_virtual_root(parent) {
        return if virtual_root == VirtualRootOutcome::UncertainAnchor {
            Truth::Unknown
        } else {
            Truth::False
        };
    }

    let mut parent_truth = if virtual_root == VirtualRootOutcome::UncertainAnchor {
        Truth::Unknown
    } else {
        Truth::False
    };
    if let Some(parent_keys) = graph.parents.get(graph_key) {
        for &parent_key in parent_keys {
            if let Some(mut truth) = evaluate_node_cached(
                parent,
                parent_key,
                graph,
                all_packages,
                cache.as_deref_mut(),
            ) {
                truth = truth.and(install_certainty(graph, parent_key));
                parent_truth = parent_truth.or(truth);
                if parent_truth == Truth::True {
                    break;
                }
            }
        }
    }
    parent_truth
}

fn evaluate_ancestor<'sel, 'a>(
    ancestor: &'sel Selector,
    graph_key: &str,
    graph: &DepGraph<'a>,
    all_packages: &HashMap<&'a str, PackageContext<'_>>,
    mut cache: Option<&mut EvalCache<'sel, 'a>>,
) -> Truth {
    let selector_ptr = ancestor as *const Selector;
    if let Some(c) = cache.as_deref_mut() {
        if let Some(table) = c.ancestor_tables.get(&selector_ptr) {
            return table.get(graph_key).copied().unwrap_or(Truth::False);
        }
        let (calls, visited) = *c.ancestor_stats.entry(selector_ptr).or_insert((0, 0));
        let next_calls = calls + 1;
        c.ancestor_stats.insert(selector_ptr, (next_calls, visited));
        if next_calls >= GRAPH_TABLE_PROMOTION_THRESHOLD || visited >= all_packages.len().max(64) {
            let table = build_ancestor_table(ancestor, graph, all_packages, c);
            let answer = table.get(graph_key).copied().unwrap_or(Truth::False);
            c.ancestor_tables.insert(selector_ptr, table);
            return answer;
        }
    }

    let (truth, visited_this_call) = evaluate_ancestor_single(
        ancestor,
        graph_key,
        graph,
        all_packages,
        cache.as_deref_mut(),
    );
    if let Some(c) = cache {
        let entry = c.ancestor_stats.entry(selector_ptr).or_insert((0, 0));
        entry.1 = entry.1.saturating_add(visited_this_call);
    }
    truth
}

fn evaluate_ancestor_single<'sel, 'a>(
    ancestor: &'sel Selector,
    graph_key: &str,
    graph: &DepGraph<'a>,
    all_packages: &HashMap<&'a str, PackageContext<'_>>,
    mut cache: Option<&mut EvalCache<'sel, 'a>>,
) -> (Truth, usize) {
    let mut best = match eval_virtual_root(ancestor, graph_key, graph) {
        VirtualRootOutcome::AnchoredMatch => return (Truth::True, 0),
        VirtualRootOutcome::UncertainAnchor => Truth::Unknown,
        VirtualRootOutcome::NoMatch | VirtualRootOutcome::WildcardOnly => Truth::False,
    };

    let pure_virtual = is_pure_virtual_root(ancestor);
    let mut best_seen: HashMap<&'a str, Truth> = HashMap::new();
    let mut queue: VecDeque<(&'a str, Truth)> = VecDeque::new();
    let mut visited_count = 0usize;

    if let Some(parent_keys) = graph.parents.get(graph_key) {
        for &parent_key in parent_keys {
            let cert = install_certainty(graph, parent_key);
            if best_seen
                .get(parent_key)
                .copied()
                .is_none_or(|prev| prev < cert)
            {
                best_seen.insert(parent_key, cert);
                queue.push_back((parent_key, cert));
            }
        }
    }

    while let Some((node_key, path_cert)) = queue.pop_front() {
        if best_seen.get(node_key).copied() > Some(path_cert) {
            continue;
        }
        visited_count += 1;
        match eval_virtual_root(ancestor, node_key, graph) {
            VirtualRootOutcome::AnchoredMatch => best = best.or(path_cert),
            VirtualRootOutcome::UncertainAnchor => best = best.or(path_cert.and(Truth::Unknown)),
            VirtualRootOutcome::NoMatch | VirtualRootOutcome::WildcardOnly => {}
        }
        if !pure_virtual
            && let Some(node_truth) = evaluate_node_cached(
                ancestor,
                node_key,
                graph,
                all_packages,
                cache.as_deref_mut(),
            )
        {
            best = best.or(path_cert.and(node_truth));
        }
        if best == Truth::True {
            return (Truth::True, visited_count);
        }
        if let Some(grandparents) = graph.parents.get(node_key) {
            for &gp_key in grandparents {
                let next_cert = path_cert.and(install_certainty(graph, gp_key));
                if best_seen
                    .get(gp_key)
                    .copied()
                    .is_none_or(|prev| prev < next_cert)
                {
                    best_seen.insert(gp_key, next_cert);
                    queue.push_back((gp_key, next_cert));
                }
            }
        }
    }

    (best, visited_count)
}

fn build_ancestor_table<'sel, 'a>(
    ancestor: &'sel Selector,
    graph: &DepGraph<'a>,
    all_packages: &HashMap<&'a str, PackageContext<'_>>,
    cache: &mut EvalCache<'sel, 'a>,
) -> HashMap<&'a str, Truth> {
    let cap = all_packages.len();
    let mut result: HashMap<&'a str, Truth> = HashMap::with_capacity(cap);
    let mut queued_carry: HashMap<&'a str, Truth> = HashMap::with_capacity(cap);
    let mut queue: VecDeque<(&'a str, Truth)> = VecDeque::new();

    let mut enqueue_carry = |key: &'a str, carry: Truth| {
        if carry == Truth::False {
            return;
        }
        if queued_carry
            .get(key)
            .copied()
            .is_none_or(|prev| prev < carry)
        {
            queued_carry.insert(key, carry);
            queue.push_back((key, carry));
        }
    };

    for &root_child in graph
        .root_deps
        .iter()
        .chain(graph.uncertain_root_deps.iter())
        .chain(graph.workspace_root_deps.iter())
        .chain(graph.uncertain_workspace_root_deps.iter())
    {
        let vr = match eval_virtual_root(ancestor, root_child, graph) {
            VirtualRootOutcome::AnchoredMatch => Truth::True,
            VirtualRootOutcome::UncertainAnchor => Truth::Unknown,
            VirtualRootOutcome::NoMatch | VirtualRootOutcome::WildcardOnly => Truth::False,
        };
        if vr > Truth::False {
            result
                .entry(root_child)
                .and_modify(|prev| *prev = (*prev).or(vr))
                .or_insert(vr);
            enqueue_carry(root_child, vr.and(install_certainty(graph, root_child)));
        }
    }

    if !is_pure_virtual_root(ancestor) {
        for &node_key in all_packages.keys() {
            if let Some(truth) =
                evaluate_node_cached(ancestor, node_key, graph, all_packages, Some(cache))
                && truth > Truth::False
            {
                enqueue_carry(node_key, truth.and(install_certainty(graph, node_key)));
            }
        }
    }

    while let Some((node_key, carry)) = queue.pop_front() {
        if queued_carry.get(node_key).copied() > Some(carry) {
            continue;
        }
        if let Some(children) = graph.children.get(node_key) {
            for &child_key in children {
                result
                    .entry(child_key)
                    .and_modify(|prev| *prev = (*prev).or(carry))
                    .or_insert(carry);
                let next_carry = carry.and(install_certainty(graph, child_key));
                if queued_carry
                    .get(child_key)
                    .copied()
                    .is_none_or(|prev| prev < next_carry)
                {
                    queued_carry.insert(child_key, next_carry);
                    queue.push_back((child_key, next_carry));
                }
            }
        }
    }

    result
}

fn evaluate_has<'sel, 'a>(
    inner: &'sel Selector,
    pkg: &PackageContext<'_>,
    graph_key: &str,
    graph: &DepGraph<'a>,
    all_packages: &HashMap<&'a str, PackageContext<'_>>,
    mut cache: Option<&mut EvalCache<'sel, 'a>>,
) -> Truth {
    let mut best = Truth::False;
    if pkg.is_root {
        for &child_key in &graph.root_deps {
            if let Some(truth) =
                evaluate_node_cached(inner, child_key, graph, all_packages, cache.as_deref_mut())
            {
                best = best.or(truth.and(install_certainty(graph, child_key)));
                if best == Truth::True {
                    return Truth::True;
                }
            }
        }
        for &child_key in &graph.uncertain_root_deps {
            if let Some(truth) =
                evaluate_node_cached(inner, child_key, graph, all_packages, cache.as_deref_mut())
            {
                best = best.or(truth.and(Truth::Unknown));
            }
        }
        return best;
    }

    if let Some(child_keys) = graph.children.get(graph_key) {
        for &child_key in child_keys {
            if let Some(truth) =
                evaluate_node_cached(inner, child_key, graph, all_packages, cache.as_deref_mut())
            {
                best = best.or(truth.and(install_certainty(graph, child_key)));
                if best == Truth::True {
                    break;
                }
            }
        }
    }
    best
}

fn evaluate_depends_on<'sel, 'a>(
    inner: &'sel Selector,
    pkg: &PackageContext<'_>,
    graph_key: &str,
    graph: &DepGraph<'a>,
    all_packages: &HashMap<&'a str, PackageContext<'_>>,
    mut cache: Option<&mut EvalCache<'sel, 'a>>,
) -> Truth {
    let selector_ptr = inner as *const Selector;
    if !pkg.is_root
        && let Some(c) = cache.as_deref_mut()
    {
        if let Some(table) = c.depends_on_tables.get(&selector_ptr) {
            return table.get(graph_key).copied().unwrap_or(Truth::False);
        }
        let (calls, visited) = *c.depends_on_stats.entry(selector_ptr).or_insert((0, 0));
        let next_calls = calls + 1;
        c.depends_on_stats
            .insert(selector_ptr, (next_calls, visited));
        if next_calls >= GRAPH_TABLE_PROMOTION_THRESHOLD || visited >= all_packages.len().max(64) {
            let table = build_depends_on_table(inner, graph, all_packages, c);
            let answer = table.get(graph_key).copied().unwrap_or(Truth::False);
            c.depends_on_tables.insert(selector_ptr, table);
            return answer;
        }
    }

    let (truth, visited_this_call) = evaluate_depends_on_single(
        inner,
        pkg,
        graph_key,
        graph,
        all_packages,
        cache.as_deref_mut(),
    );
    if !pkg.is_root
        && let Some(c) = cache
    {
        let entry = c.depends_on_stats.entry(selector_ptr).or_insert((0, 0));
        entry.1 = entry.1.saturating_add(visited_this_call);
    }
    truth
}

fn evaluate_depends_on_single<'sel, 'a>(
    inner: &'sel Selector,
    pkg: &PackageContext<'_>,
    graph_key: &str,
    graph: &DepGraph<'a>,
    all_packages: &HashMap<&'a str, PackageContext<'_>>,
    mut cache: Option<&mut EvalCache<'sel, 'a>>,
) -> (Truth, usize) {
    let mut best = Truth::False;
    let mut best_seen: HashMap<&'a str, Truth> = HashMap::new();
    let mut queue: VecDeque<(&'a str, Truth)> = VecDeque::new();
    let mut visited_count = 0usize;

    if pkg.is_root {
        for &child_key in &graph.root_deps {
            let cert = install_certainty(graph, child_key);
            if best_seen
                .get(child_key)
                .copied()
                .is_none_or(|prev| prev < cert)
            {
                best_seen.insert(child_key, cert);
                queue.push_back((child_key, cert));
            }
        }
        for &child_key in &graph.uncertain_root_deps {
            if best_seen
                .get(child_key)
                .copied()
                .is_none_or(|prev| prev < Truth::Unknown)
            {
                best_seen.insert(child_key, Truth::Unknown);
                queue.push_back((child_key, Truth::Unknown));
            }
        }
    } else if let Some(child_keys) = graph.children.get(graph_key) {
        for &child_key in child_keys {
            let cert = install_certainty(graph, child_key);
            if best_seen
                .get(child_key)
                .copied()
                .is_none_or(|prev| prev < cert)
            {
                best_seen.insert(child_key, cert);
                queue.push_back((child_key, cert));
            }
        }
    }

    while let Some((node_key, path_cert)) = queue.pop_front() {
        if best_seen.get(node_key).copied() > Some(path_cert) {
            continue;
        }
        visited_count += 1;
        if let Some(node_truth) =
            evaluate_node_cached(inner, node_key, graph, all_packages, cache.as_deref_mut())
        {
            best = best.or(path_cert.and(node_truth));
            if best == Truth::True {
                return (Truth::True, visited_count);
            }
        }
        if let Some(next_children) = graph.children.get(node_key) {
            for &next_key in next_children {
                let next_cert = path_cert.and(install_certainty(graph, next_key));
                if best_seen
                    .get(next_key)
                    .copied()
                    .is_none_or(|prev| prev < next_cert)
                {
                    best_seen.insert(next_key, next_cert);
                    queue.push_back((next_key, next_cert));
                }
            }
        }
    }

    (best, visited_count)
}

fn build_depends_on_table<'sel, 'a>(
    inner: &'sel Selector,
    graph: &DepGraph<'a>,
    all_packages: &HashMap<&'a str, PackageContext<'_>>,
    cache: &mut EvalCache<'sel, 'a>,
) -> HashMap<&'a str, Truth> {
    let cap = all_packages.len();
    let mut result: HashMap<&'a str, Truth> = HashMap::with_capacity(cap);
    let mut queued_carry: HashMap<&'a str, Truth> = HashMap::with_capacity(cap);
    let mut queue: VecDeque<(&'a str, Truth)> = VecDeque::new();

    for &node_key in all_packages.keys() {
        if let Some(truth) = evaluate_node_cached(inner, node_key, graph, all_packages, Some(cache))
            && truth > Truth::False
        {
            let carry = truth.and(install_certainty(graph, node_key));
            if queued_carry
                .get(node_key)
                .copied()
                .is_none_or(|prev| prev < carry)
            {
                queued_carry.insert(node_key, carry);
                queue.push_back((node_key, carry));
            }
        }
    }

    while let Some((node_key, carry)) = queue.pop_front() {
        if queued_carry.get(node_key).copied() > Some(carry) {
            continue;
        }
        if let Some(parents) = graph.parents.get(node_key) {
            for &parent_key in parents {
                result
                    .entry(parent_key)
                    .and_modify(|prev| *prev = (*prev).or(carry))
                    .or_insert(carry);
                let next_carry = carry.and(install_certainty(graph, parent_key));
                if queued_carry
                    .get(parent_key)
                    .copied()
                    .is_none_or(|prev| prev < next_carry)
                {
                    queued_carry.insert(parent_key, next_carry);
                    queue.push_back((parent_key, next_carry));
                }
            }
        }
    }

    result
}

/// Match `#id` selector against a package.
///
/// Supports three forms:
/// - `#express` — matches all instances of package named "express"
/// - `#express@4.22.1` — matches only express at version 4.22.1
/// - `#@scope/name` — matches scoped package names
/// - `#@scope/name@1.0.0` — matches scoped package at specific version
fn matches_id(id: &str, pkg: &PackageContext<'_>) -> bool {
    // Check for version qualifier: find @ that separates name from version.
    // Scoped packages start with @, so we need to skip the leading @ and
    // any @ that's part of the scope (e.g., @lpm.dev/owner.pkg).
    let search_start = if id.starts_with('@') {
        // Scoped package: skip past the scope (find / first)
        id.find('/').map_or(1, |p| p + 1)
    } else {
        0
    };

    if let Some(at_pos) = id[search_start..].find('@') {
        let at_pos = search_start + at_pos;
        let name = &id[..at_pos];
        let version = &id[at_pos + 1..];
        pkg.name == name && pkg.version == version
    } else {
        // No version qualifier — match by name only (all instances)
        pkg.name == id
    }
}

/// Parse an RFC 3339 timestamp string into UTC seconds since the UNIX epoch.
pub fn parse_rfc3339_unix_secs(timestamp: &str) -> Option<i64> {
    time::OffsetDateTime::parse(
        timestamp.trim(),
        &time::format_description::well_known::Rfc3339,
    )
    .ok()
    .map(time::OffsetDateTime::unix_timestamp)
}

/// Linear-space ASCII case-insensitive glob matcher supporting `*` and `?`.
fn glob_match_ascii_ci(pattern: &str, text: &str) -> bool {
    let pat = pattern.as_bytes();
    let txt = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < txt.len() {
        if pi < pat.len() && pat[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if pi < pat.len() && (pat[pi] == b'?' || pat[pi].eq_ignore_ascii_case(&txt[ti])) {
            pi += 1;
            ti += 1;
        } else if let Some(saved_pi) = star_pi {
            pi = saved_pi + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

fn is_platform_restricted(entries: &[String]) -> bool {
    !entries.is_empty() && !(entries.len() == 1 && entries[0].eq_ignore_ascii_case("any"))
}

fn npm_platform_list_allows(entries: &[String], target: &str) -> bool {
    if !is_platform_restricted(entries) {
        return false;
    }
    let mut has_positive = false;
    let mut matched_positive = false;
    for entry in entries {
        if let Some(negated) = entry.strip_prefix('!') {
            if negated.eq_ignore_ascii_case(target) {
                return false;
            }
        } else {
            has_positive = true;
            if entry.eq_ignore_ascii_case(target) {
                matched_positive = true;
            }
        }
    }
    !has_positive || matched_positive
}

fn is_known_os_token(token: &str) -> bool {
    matches!(
        token,
        "linux"
            | "darwin"
            | "win32"
            | "freebsd"
            | "openbsd"
            | "netbsd"
            | "sunos"
            | "aix"
            | "android"
            | "cygwin"
            | "haiku"
    )
}

fn is_known_cpu_token(token: &str) -> bool {
    matches!(
        token,
        "x64"
            | "arm64"
            | "arm"
            | "ia32"
            | "ppc"
            | "ppc64"
            | "ppc64le"
            | "s390"
            | "s390x"
            | "riscv64"
            | "mips"
            | "mipsel"
            | "mips64el"
            | "loong64"
    )
}

fn is_known_libc_token(token: &str) -> bool {
    matches!(token, "glibc" | "musl")
}

fn platform_matches_token(platform: PackagePlatformFacts<'_>, token: &str) -> Truth {
    if let Some(negated) = token.strip_prefix('!') {
        if is_known_os_token(negated) {
            return Truth::from_bool(
                is_platform_restricted(platform.os)
                    && !npm_platform_list_allows(platform.os, negated),
            );
        }
        if is_known_cpu_token(negated) {
            return Truth::from_bool(
                is_platform_restricted(platform.cpu)
                    && !npm_platform_list_allows(platform.cpu, negated),
            );
        }
        if is_known_libc_token(negated) {
            if is_platform_restricted(platform.libc) {
                return Truth::from_bool(!npm_platform_list_allows(platform.libc, negated));
            }
            return if platform.libc_uncertain && platform.libc.is_empty() {
                Truth::Unknown
            } else {
                Truth::False
            };
        }
        let matched = platform.os.iter().any(|e| e.eq_ignore_ascii_case(token))
            || platform.cpu.iter().any(|e| e.eq_ignore_ascii_case(token))
            || platform.libc.iter().any(|e| e.eq_ignore_ascii_case(token));
        return if matched {
            Truth::True
        } else if platform.libc_uncertain && platform.libc.is_empty() {
            Truth::Unknown
        } else {
            Truth::False
        };
    }
    if is_known_os_token(token) {
        return Truth::from_bool(npm_platform_list_allows(platform.os, token));
    }
    if is_known_cpu_token(token) {
        return Truth::from_bool(npm_platform_list_allows(platform.cpu, token));
    }
    if is_known_libc_token(token) {
        return if npm_platform_list_allows(platform.libc, token) {
            Truth::True
        } else if platform.libc_uncertain {
            Truth::Unknown
        } else {
            Truth::False
        };
    }
    let matched = platform.os.iter().any(|e| e.eq_ignore_ascii_case(token))
        || platform.cpu.iter().any(|e| e.eq_ignore_ascii_case(token))
        || platform.libc.iter().any(|e| e.eq_ignore_ascii_case(token));
    if matched {
        Truth::True
    } else if platform.libc_uncertain && platform.libc.is_empty() {
        Truth::Unknown
    } else {
        Truth::False
    }
}

fn evaluate_attr(attr: &AttrSelector, pkg: &PackageContext<'_>) -> Truth {
    match attr.name {
        AttrName::Name => Truth::from_bool(attr.matches_str(pkg.name)),
        AttrName::Version => Truth::from_bool(attr.matches_str(pkg.version)),
        AttrName::License => {
            let Some(manifest) = pkg.manifest else {
                return Truth::Unknown;
            };
            let expr = manifest.license_expression.unwrap_or_default();
            if attr.op == AttrOp::Exists {
                return Truth::from_bool(!expr.is_empty() || !manifest.licenses.is_empty());
            }
            Truth::from_bool(
                (!expr.is_empty() && attr.matches_str(expr))
                    || manifest
                        .licenses
                        .iter()
                        .any(|license| attr.matches_str(license)),
            )
        }
        AttrName::Private => {
            let Some(is_private) = pkg.manifest.and_then(|m| m.is_private) else {
                return Truth::Unknown;
            };
            match (attr.op, attr.value.as_deref()) {
                (AttrOp::Exists, _) | (AttrOp::Eq, Some("true")) => Truth::from_bool(is_private),
                (AttrOp::Eq, Some("false")) => Truth::from_bool(!is_private),
                _ => Truth::False,
            }
        }
    }
}

/// Evaluate a pseudo-class against a package's data.
fn evaluate_pseudo_class(pc: PseudoClass, pkg: &PackageContext<'_>) -> Truth {
    if pc.is_behavioral_tag() {
        return tag_check(pkg, |analysis| pc.matches_analysis(analysis));
    }

    match pc {
        PseudoClass::Scripts => pkg.has_scripts.map_or(Truth::Unknown, Truth::from_bool),
        PseudoClass::Built => pkg.is_built.map_or(Truth::Unknown, Truth::from_bool),
        PseudoClass::Vulnerable => pkg.is_vulnerable.map_or(Truth::Unknown, Truth::from_bool),
        PseudoClass::Deprecated => pkg.is_deprecated.map_or(Truth::Unknown, Truth::from_bool),
        PseudoClass::Lpm => Truth::from_bool(pkg.name.starts_with("@lpm.dev/")),
        PseudoClass::Npm => Truth::from_bool(!pkg.name.starts_with("@lpm.dev/")),
        PseudoClass::Skills if pkg.skill.is_some() => Truth::True,
        PseudoClass::Skills => pkg.skills.map_or(Truth::Unknown, |skills| {
            Truth::from_bool(!skills.is_empty())
        }),
        PseudoClass::Malware => pkg.malware.map_or(Truth::Unknown, Truth::from_bool),
        PseudoClass::Prod => pkg
            .scope
            .and_then(|s| s.is_prod)
            .map_or(Truth::Unknown, Truth::from_bool),
        PseudoClass::Dev => pkg
            .scope
            .and_then(|s| s.is_dev)
            .map_or(Truth::Unknown, Truth::from_bool),
        PseudoClass::Optional => pkg
            .scope
            .and_then(|s| s.is_optional)
            .map_or(Truth::Unknown, Truth::from_bool),
        PseudoClass::Peer => pkg
            .scope
            .and_then(|s| s.is_peer)
            .map_or(Truth::Unknown, Truth::from_bool),
        PseudoClass::Direct => pkg
            .scope
            .and_then(|s| s.is_direct)
            .map_or(Truth::Unknown, Truth::from_bool),
        PseudoClass::Transitive => pkg
            .scope
            .and_then(|s| s.is_transitive)
            .map_or(Truth::Unknown, Truth::from_bool),
        PseudoClass::Patched => pkg
            .lockfile
            .and_then(|lf| lf.is_patched)
            .map_or(Truth::Unknown, Truth::from_bool),
        PseudoClass::Provenance => pkg
            .lockfile
            .and_then(|lf| lf.provenance)
            .map_or(Truth::Unknown, |prov| Truth::from_bool(prov.present)),
        PseudoClass::Signed => pkg
            .lockfile
            .and_then(|lf| lf.is_signed)
            .map_or(Truth::Unknown, Truth::from_bool),
        PseudoClass::Integrity => pkg
            .lockfile
            .and_then(|lf| lf.has_integrity)
            .map_or(Truth::Unknown, Truth::from_bool),
        PseudoClass::Platform => {
            pkg.lockfile
                .and_then(|lf| lf.platform)
                .map_or(Truth::Unknown, |platform| {
                    Truth::from_bool(
                        is_platform_restricted(platform.os)
                            || is_platform_restricted(platform.cpu)
                            || is_platform_restricted(platform.libc),
                    )
                })
        }
        PseudoClass::MultiVersion => pkg
            .lockfile
            .and_then(|lf| lf.is_multi_version)
            .map_or(Truth::Unknown, Truth::from_bool),
        PseudoClass::MultiInstance => pkg
            .lockfile
            .and_then(|lf| lf.is_multi_instance)
            .map_or(Truth::Unknown, Truth::from_bool),
        PseudoClass::MultiSource => pkg
            .lockfile
            .and_then(|lf| lf.is_multi_source)
            .map_or(Truth::Unknown, Truth::from_bool),
        PseudoClass::Overridden => pkg
            .lockfile
            .and_then(|lf| lf.is_overridden)
            .map_or(Truth::Unknown, Truth::from_bool),
        PseudoClass::Added => pkg
            .diff
            .and_then(|d| d.is_added)
            .map_or(Truth::Unknown, Truth::from_bool),
        PseudoClass::Changed => pkg
            .diff
            .map_or(Truth::Unknown, PackageDiffFacts::changed_truth),
        PseudoClass::Missing => pkg
            .inventory
            .and_then(|inv| inv.is_missing)
            .map_or(Truth::Unknown, Truth::from_bool),
        PseudoClass::PlatformSkipped => pkg
            .inventory
            .and_then(|inv| inv.is_platform_skipped)
            .map_or(Truth::Unknown, Truth::from_bool),
        PseudoClass::Trusted => pkg.is_trusted.map_or(Truth::Unknown, Truth::from_bool),
        PseudoClass::Root => Truth::from_bool(pkg.is_root),
        PseudoClass::WorkspaceRoot => Truth::from_bool(pkg.is_workspace_root_dep),

        PseudoClass::Critical => evaluate_behavioral_severity(pkg, Severity::Critical),
        PseudoClass::High => evaluate_behavioral_severity(pkg, Severity::High)
            .or(evaluate_pseudo_class(PseudoClass::Scripts, pkg))
            .or(evaluate_pseudo_class(PseudoClass::Vulnerable, pkg)),
        PseudoClass::Medium => evaluate_behavioral_severity(pkg, Severity::Medium),
        PseudoClass::Info => evaluate_behavioral_severity(pkg, Severity::Info),
        _ => unreachable!("behavioral tags return before state and severity matching"),
    }
}

fn evaluate_behavioral_severity(pkg: &PackageContext<'_>, severity: Severity) -> Truth {
    let mut result = Truth::False;
    for policy in behavioral_tag_policies()
        .iter()
        .filter(|policy| policy.severity == severity)
    {
        result = result.or(evaluate_pseudo_class(policy.tag, pkg));
        if result == Truth::True {
            break;
        }
    }
    result
}

/// Helper: check a behavioral tag from analysis data. A tag the analysis
/// found holds; one it didn't find is unknown when the analysis is missing
/// or didn't cover the whole package, as when a limit cut it short.
#[inline]
fn tag_check(pkg: &PackageContext<'_>, f: impl FnOnce(&PackageAnalysis) -> bool) -> Truth {
    match pkg.analysis {
        None => Truth::Unknown,
        Some(analysis) if f(analysis) => Truth::True,
        Some(analysis) if analysis_is_complete(analysis) => Truth::False,
        Some(_) => Truth::Unknown,
    }
}

/// Whether an analysis covered all of its package's sources.
fn analysis_is_complete(analysis: &PackageAnalysis) -> bool {
    !analysis.meta.limit_reached
        && !analysis.meta.input_incomplete
        && analysis.meta.unparsed_files == 0
}

// ─── Explainability & Root Paths ──────────────────────────────────────────────

/// Which virtual root anchors a shortest dependency path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootOrigin {
    Root,
    WorkspaceRoot,
}

impl RootOrigin {
    pub fn display_label(self) -> &'static str {
        match self {
            Self::Root => "root",
            Self::WorkspaceRoot => "workspace-root",
        }
    }
}

/// Precomputed shortest-path tree from confirmed virtual roots (`root` /
/// `workspace-root`) to every package reachable via confirmed edges in a
/// [`DepGraph`], built in `O(V + E)`. Uncertain roots and uncertain installs
/// are never traversed as intermediate hops, so an unverified edge never
/// displaces or masquerades as a confirmed path.
#[derive(Debug, Clone)]
pub struct RootPathTree<'a> {
    nodes: HashMap<&'a str, (Option<&'a str>, RootOrigin)>,
}

impl<'a> RootPathTree<'a> {
    pub fn build(graph: &DepGraph<'a>) -> Self {
        let cap = graph
            .children
            .len()
            .saturating_add(graph.root_deps.len())
            .saturating_add(graph.workspace_root_deps.len());
        let mut nodes: HashMap<&'a str, (Option<&'a str>, RootOrigin)> =
            HashMap::with_capacity(cap);
        let mut queue: VecDeque<(&'a str, RootOrigin)> = VecDeque::new();
        let mut scratch: Vec<&'a str> = Vec::new();

        let seed_confirmed = |keys: &HashSet<&'a str>,
                              origin: RootOrigin,
                              nodes: &mut HashMap<&'a str, (Option<&'a str>, RootOrigin)>,
                              queue: &mut VecDeque<(&'a str, RootOrigin)>,
                              scratch: &mut Vec<&'a str>| {
            scratch.clear();
            scratch.extend(keys.iter().copied());
            scratch.sort_unstable();
            for &key in scratch.iter() {
                if let std::collections::hash_map::Entry::Vacant(slot) = nodes.entry(key) {
                    slot.insert((None, origin));
                    if !graph.uncertain_installs.contains(key) {
                        queue.push_back((key, origin));
                    }
                }
            }
        };

        seed_confirmed(
            &graph.root_deps,
            RootOrigin::Root,
            &mut nodes,
            &mut queue,
            &mut scratch,
        );
        seed_confirmed(
            &graph.workspace_root_deps,
            RootOrigin::WorkspaceRoot,
            &mut nodes,
            &mut queue,
            &mut scratch,
        );

        while let Some((node, origin)) = queue.pop_front() {
            if let Some(children) = graph.children.get(node) {
                scratch.clear();
                for &child in children {
                    if !nodes.contains_key(child) {
                        scratch.push(child);
                    }
                }
                if scratch.len() > 1 {
                    scratch.sort_unstable();
                    scratch.dedup();
                }
                for &child in &scratch {
                    if let std::collections::hash_map::Entry::Vacant(slot) = nodes.entry(child) {
                        slot.insert((Some(node), origin));
                        if !graph.uncertain_installs.contains(child) {
                            queue.push_back((child, origin));
                        }
                    }
                }
            }
        }

        Self { nodes }
    }

    /// Return the shortest confirmed path from a virtual root to `target` as
    /// `(origin, [direct_dep, ..., target])`, or `None` if `target` has no
    /// confirmed path from any root.
    pub fn shortest_path(&self, target: &'a str) -> Option<(RootOrigin, Vec<&'a str>)> {
        let &(_, origin) = self.nodes.get(target)?;
        let max_len = self.nodes.len();
        let mut path = Vec::new();
        let mut current = Some(target);
        while let Some(node) = current {
            if path.len() >= max_len {
                break;
            }
            path.push(node);
            current = self.nodes.get(node).and_then(|&(parent, _)| parent);
        }
        path.reverse();
        Some((origin, path))
    }
}

/// Explanation of why a selector evaluated to `True`, `Unknown`, or `False`
/// for a specific package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectorExplanation {
    pub truth: Truth,
    pub matched_predicates: Vec<String>,
    pub matched_behavioral_tags: Vec<PseudoClass>,
    pub unknown_reasons: Vec<String>,
}

impl SelectorExplanation {
    fn push_predicate(&mut self, predicate: String) {
        if !self.matched_predicates.contains(&predicate) {
            self.matched_predicates.push(predicate);
        }
    }

    fn push_tag(&mut self, tag: PseudoClass) {
        if !self.matched_behavioral_tags.contains(&tag) {
            self.matched_behavioral_tags.push(tag);
        }
    }

    fn push_unknown(&mut self, reason: String) {
        if !self.unknown_reasons.contains(&reason) {
            self.unknown_reasons.push(reason);
        }
    }

    fn merge_matches(&mut self, other: SelectorExplanation) {
        for predicate in other.matched_predicates {
            self.push_predicate(predicate);
        }
        for tag in other.matched_behavioral_tags {
            self.push_tag(tag);
        }
    }

    fn merge_unknowns(&mut self, other: SelectorExplanation) {
        for reason in other.unknown_reasons {
            self.push_unknown(reason);
        }
    }
}

/// Evaluate a selector and produce a structured explanation of which
/// predicates matched or why evaluation remained `Truth::Unknown`.
pub fn explain_with_cache<'sel, 'a>(
    selector: &'sel Selector,
    pkg: &PackageContext<'_>,
    graph_key: &str,
    graph: &DepGraph<'a>,
    all_packages: &HashMap<&'a str, PackageContext<'_>>,
    cache: &mut EvalCache<'sel, 'a>,
) -> SelectorExplanation {
    let mut explanation = SelectorExplanation {
        truth: Truth::False,
        matched_predicates: Vec::new(),
        matched_behavioral_tags: Vec::new(),
        unknown_reasons: Vec::new(),
    };

    match selector {
        Selector::And(parts) => {
            if parts.is_empty() {
                explanation.truth = Truth::True;
                explanation.push_predicate("*".to_owned());
                return explanation;
            }
            let mut result = Truth::True;
            let mut sub = Vec::with_capacity(parts.len());
            for part in parts {
                let part_exp = explain_with_cache(part, pkg, graph_key, graph, all_packages, cache);
                result = result.and(part_exp.truth);
                sub.push(part_exp);
                if result == Truth::False {
                    break;
                }
            }
            explanation.truth = result;
            match result {
                Truth::True => {
                    for part_exp in sub {
                        explanation.merge_matches(part_exp);
                    }
                }
                Truth::Unknown => {
                    for part_exp in sub {
                        if part_exp.truth == Truth::Unknown {
                            explanation.merge_unknowns(part_exp);
                        }
                    }
                }
                Truth::False => {}
            }
        }
        Selector::Or(parts) | Selector::Is(parts) => {
            let mut result = Truth::False;
            let mut sub = Vec::with_capacity(parts.len());
            for part in parts {
                let part_exp = explain_with_cache(part, pkg, graph_key, graph, all_packages, cache);
                result = result.or(part_exp.truth);
                sub.push(part_exp);
            }
            explanation.truth = result;
            match result {
                Truth::True => {
                    for part_exp in sub {
                        if part_exp.truth == Truth::True {
                            explanation.merge_matches(part_exp);
                        }
                    }
                }
                Truth::Unknown => {
                    for part_exp in sub {
                        if part_exp.truth == Truth::Unknown {
                            explanation.merge_unknowns(part_exp);
                        }
                    }
                }
                Truth::False => {}
            }
        }
        Selector::Not(inner) => {
            let inner_truth =
                evaluate_with_cache(inner, pkg, graph_key, graph, all_packages, cache);
            explanation.truth = inner_truth.negate();
            match explanation.truth {
                Truth::True => explanation.push_predicate(selector.to_string()),
                Truth::Unknown => {
                    let inner_exp =
                        explain_with_cache(inner, pkg, graph_key, graph, all_packages, cache);
                    explanation.merge_unknowns(inner_exp);
                }
                Truth::False => {}
            }
        }
        Selector::DirectChild { parent, child } => {
            let child_exp = explain_with_cache(child, pkg, graph_key, graph, all_packages, cache);
            if child_exp.truth == Truth::False {
                explanation.truth = Truth::False;
                return explanation;
            }
            let parent_truth = evaluate_parent(parent, graph_key, graph, all_packages, Some(cache));
            explanation.truth = child_exp.truth.and(parent_truth);
            match explanation.truth {
                Truth::True => {
                    explanation.push_predicate(selector.to_string());
                    explanation.merge_matches(child_exp);
                }
                Truth::Unknown => {
                    if child_exp.truth == Truth::Unknown {
                        explanation.merge_unknowns(child_exp);
                    }
                    if parent_truth == Truth::Unknown {
                        explanation.push_unknown(format!(
                            "uncertain parent relationship for '{selector}'"
                        ));
                    }
                }
                Truth::False => {}
            }
        }
        Selector::Descendant {
            ancestor,
            descendant,
        } => {
            let desc_exp =
                explain_with_cache(descendant, pkg, graph_key, graph, all_packages, cache);
            if desc_exp.truth == Truth::False {
                explanation.truth = Truth::False;
                return explanation;
            }
            let ancestor_truth =
                evaluate_ancestor(ancestor, graph_key, graph, all_packages, Some(cache));
            explanation.truth = desc_exp.truth.and(ancestor_truth);
            match explanation.truth {
                Truth::True => {
                    explanation.push_predicate(selector.to_string());
                    explanation.merge_matches(desc_exp);
                }
                Truth::Unknown => {
                    if desc_exp.truth == Truth::Unknown {
                        explanation.merge_unknowns(desc_exp);
                    }
                    if ancestor_truth == Truth::Unknown {
                        explanation.push_unknown(format!(
                            "uncertain ancestor relationship for '{selector}'"
                        ));
                    }
                }
                Truth::False => {}
            }
        }
        Selector::Has(_) | Selector::DependsOn(_) => {
            let truth = evaluate_with_cache(selector, pkg, graph_key, graph, all_packages, cache);
            explanation.truth = truth;
            match truth {
                Truth::True => explanation.push_predicate(selector.to_string()),
                Truth::Unknown => {
                    explanation.push_unknown(format!("undecided dependency predicate '{selector}'"))
                }
                Truth::False => {}
            }
        }
        Selector::PseudoClass(pc)
            if matches!(
                pc,
                PseudoClass::Critical | PseudoClass::High | PseudoClass::Medium | PseudoClass::Info
            ) =>
        {
            let truth = evaluate_pseudo_class(*pc, pkg);
            explanation.truth = truth;
            let severity = pc.severity();
            match truth {
                Truth::True => {
                    explanation.push_predicate(selector.to_string());
                    for policy in behavioral_tag_policies()
                        .iter()
                        .filter(|policy| policy.severity == severity)
                    {
                        if evaluate_pseudo_class(policy.tag, pkg) == Truth::True {
                            explanation.push_predicate(policy.tag.display_name().to_owned());
                            explanation.push_tag(policy.tag);
                        }
                    }
                    if *pc == PseudoClass::High {
                        if evaluate_pseudo_class(PseudoClass::Scripts, pkg) == Truth::True {
                            explanation.push_predicate(":scripts".to_owned());
                        }
                        if evaluate_pseudo_class(PseudoClass::Vulnerable, pkg) == Truth::True {
                            explanation.push_predicate(":vulnerable".to_owned());
                        }
                    }
                }
                Truth::Unknown => {
                    explanation.push_unknown(unknown_reason_for_leaf(selector, pkg));
                }
                Truth::False => {}
            }
        }
        _ => {
            let truth = evaluate_with_cache(selector, pkg, graph_key, graph, all_packages, cache);
            explanation.truth = truth;
            match truth {
                Truth::True => {
                    explanation.push_predicate(selector.to_string());
                    if let Selector::PseudoClass(pc) = selector
                        && pc.is_behavioral_tag()
                    {
                        explanation.push_tag(*pc);
                    }
                    if let Selector::TestOnly(tags) = selector
                        && let Some(analysis) = pkg.analysis
                    {
                        for &tag in tags {
                            if tag.tests_only_in_analysis(analysis) {
                                explanation.push_tag(tag);
                            }
                        }
                    }
                }
                Truth::Unknown => {
                    explanation.push_unknown(unknown_reason_for_leaf(selector, pkg));
                }
                Truth::False => {}
            }
        }
    }

    explanation
}

fn unknown_reason_for_leaf(selector: &Selector, pkg: &PackageContext<'_>) -> String {
    match selector {
        Selector::PseudoClass(pc) if pc.is_behavioral_tag() => match pkg.analysis {
            None => format!("missing behavioral analysis for '{selector}'"),
            Some(_) => format!("incomplete behavioral analysis for '{selector}'"),
        },
        Selector::PseudoClass(
            PseudoClass::Critical | PseudoClass::High | PseudoClass::Medium | PseudoClass::Info,
        ) => match pkg.analysis {
            None => format!("missing behavioral analysis for '{selector}'"),
            Some(a) if !analysis_is_complete(a) => {
                format!("incomplete behavioral analysis for '{selector}'")
            }
            Some(_) => format!("missing state or security data for '{selector}'"),
        },
        Selector::Domain(_) | Selector::TestOnly(_) => match pkg.analysis {
            None => format!("missing behavioral analysis for '{selector}'"),
            Some(_) => format!("incomplete behavioral analysis for '{selector}'"),
        },
        Selector::PseudoClass(PseudoClass::Scripts | PseudoClass::Built) => {
            format!("package disk state unavailable for '{selector}'")
        }
        Selector::PseudoClass(PseudoClass::Vulnerable | PseudoClass::Deprecated) => {
            format!("registry/advisory data unavailable for '{selector}'")
        }
        Selector::PseudoClass(PseudoClass::Malware) => {
            "malware verdict unavailable for ':malware'".to_owned()
        }
        Selector::PseudoClass(PseudoClass::Skills) | Selector::Skill(_) => {
            format!("package skills directory unavailable for '{selector}'")
        }
        Selector::PseudoClass(
            PseudoClass::Prod
            | PseudoClass::Dev
            | PseudoClass::Optional
            | PseudoClass::Peer
            | PseudoClass::Direct
            | PseudoClass::Transitive,
        ) => format!("dependency scope unknown in lockfile for '{selector}'"),
        Selector::Age(_) => match pkg
            .lockfile
            .and_then(|lf| lf.publish_time_unavailable_reason)
        {
            Some(reason) => format!("{reason} for '{selector}'"),
            None => format!("publish timestamp not recorded in lockfile for '{selector}'"),
        },
        Selector::PseudoClass(
            PseudoClass::Patched
            | PseudoClass::Provenance
            | PseudoClass::Signed
            | PseudoClass::Integrity
            | PseudoClass::Platform
            | PseudoClass::MultiVersion
            | PseudoClass::MultiInstance
            | PseudoClass::MultiSource
            | PseudoClass::Overridden,
        )
        | Selector::SourceType(_)
        | Selector::Provenance(_)
        | Selector::Size(_)
        | Selector::Platform(_)
        | Selector::Engine { .. } => {
            format!("lockfile metadata unavailable for '{selector}'")
        }
        Selector::PseudoClass(PseudoClass::Trusted) => {
            "package trust state unavailable for ':trusted'".to_owned()
        }
        Selector::PseudoClass(PseudoClass::Added | PseudoClass::Changed) | Selector::Changed(_) => {
            format!("lockfile diff metadata unavailable for '{selector}'")
        }
        Selector::PseudoClass(PseudoClass::Missing | PseudoClass::PlatformSkipped) => {
            format!("installation inventory state unavailable for '{selector}'")
        }
        Selector::Attr(_) | Selector::Script(_) => {
            format!("package manifest unavailable for '{selector}'")
        }
        Selector::Semver(_) => format!("non-semver version '{}' for '{selector}'", pkg.version),
        _ => format!("undecided predicate '{selector}'"),
    }
}

// ─── Count Mode ──────────────────────────────────────────────────────────────

/// Tag count entry for `--count` output.
#[derive(Debug, Clone)]
pub struct TagCount {
    pub pseudo_class: PseudoClass,
    pub count: usize,
}

/// Count how many packages match each behavioral tag, grouped by severity.
pub fn count_all_tags(packages: &[PackageContext<'_>]) -> Vec<TagCount> {
    let mut counts = Vec::new();

    for &pc in PseudoClass::all_behavioral() {
        let count = packages
            .iter()
            .filter(|pkg| evaluate_pseudo_class(pc, pkg) == Truth::True)
            .count();
        counts.push(TagCount {
            pseudo_class: pc,
            count,
        });
    }

    // Also count state selectors
    let state_selectors = [PseudoClass::Scripts, PseudoClass::Vulnerable];
    for pc in state_selectors {
        let count = packages
            .iter()
            .filter(|pkg| evaluate_pseudo_class(pc, pkg) == Truth::True)
            .count();
        counts.push(TagCount {
            pseudo_class: pc,
            count,
        });
    }

    counts
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::behavioral::{
        AnalysisMeta, PackageAnalysis, manifest::ManifestTags, source::SourceTags,
        supply_chain::SupplyChainTags,
    };

    // ── Catalog sanity tests ────────────────────────────────────────

    #[test]
    fn behavioral_tag_catalog_has_an_entry_for_every_all_behavioral_member() {
        let catalog = behavioral_tag_catalog();
        let by_token: std::collections::HashMap<&str, &BehavioralTagInfo> =
            catalog.iter().map(|t| (t.token, t)).collect();
        for &pc in PseudoClass::all_behavioral() {
            let token = pc.display_name();
            assert!(
                by_token.contains_key(token),
                "behavioral catalog missing entry for {token}"
            );
        }
        assert_eq!(catalog.len(), PseudoClass::all_behavioral().len());
    }

    #[test]
    fn behavioral_tag_catalog_groups_partition_into_source_supply_manifest() {
        let catalog = behavioral_tag_catalog();
        let mut source = 0;
        let mut supply = 0;
        let mut manifest = 0;
        for tag in &catalog {
            match tag.group {
                TagGroup::Source => source += 1,
                TagGroup::SupplyChain => supply += 1,
                TagGroup::Manifest => manifest += 1,
            }
        }
        assert_eq!(
            source + supply + manifest,
            catalog.len(),
            "every catalog entry must have a group"
        );
        assert!(source >= 1, "at least one source-behavior tag must exist");
        assert!(supply >= 1, "at least one supply-chain tag must exist");
        assert!(manifest >= 1, "at least one manifest tag must exist");
    }

    #[test]
    fn behavioral_tag_descriptions_are_non_empty() {
        for &pc in PseudoClass::all_behavioral() {
            let desc = pc
                .description()
                .unwrap_or_else(|| panic!("{} must have a description", pc.display_name()));
            assert!(
                !desc.trim().is_empty(),
                "{}'s description must not be empty",
                pc.display_name()
            );
        }
    }

    #[test]
    fn behavioral_tag_tokens_round_trip_through_from_name() {
        for &pc in PseudoClass::all_behavioral() {
            let token = pc.display_name();
            let name = token.strip_prefix(':').expect("token must start with ':'");
            let parsed = PseudoClass::from_name(name)
                .unwrap_or_else(|| panic!("{token} must round-trip through from_name"));
            assert_eq!(parsed, pc, "{token} round-trip mismatch");
        }
    }

    #[test]
    fn behavioral_tag_policy_fields_are_complete_and_unique() {
        let mut tags = HashSet::new();
        let mut tokens = HashSet::new();
        let mut labels = HashSet::new();

        for policy in behavioral_tag_policies() {
            assert!(tags.insert(policy.tag), "duplicate tag: {}", policy.token);
            assert!(
                tokens.insert(policy.token),
                "duplicate token: {}",
                policy.token
            );
            assert!(
                labels.insert(policy.label),
                "duplicate label: {}",
                policy.label
            );
            assert_eq!(policy.token, policy.tag.display_name());
            assert!(
                !policy.label.trim().is_empty(),
                "empty label: {}",
                policy.token
            );
        }
    }

    #[test]
    fn install_visibility_hides_only_info_behavioral_tags_by_default() {
        for policy in behavioral_tag_policies() {
            let expected = if policy.severity == Severity::Info {
                InstallVisibility::VerboseOnly
            } else {
                InstallVisibility::Default
            };
            assert_eq!(policy.install_visibility, expected, "{}", policy.token);
        }
    }

    fn default_analysis() -> PackageAnalysis {
        PackageAnalysis {
            version: crate::behavioral::SCHEMA_VERSION,
            analyzed_at: String::new(),
            source: SourceTags::default(),
            supply_chain: SupplyChainTags::default(),
            manifest: ManifestTags::default(),
            meta: AnalysisMeta::default(),
        }
    }

    fn make_pkg<'a>(name: &'a str, analysis: Option<&'a PackageAnalysis>) -> PackageContext<'a> {
        PackageContext {
            name,
            version: "1.0.0",
            path: "",
            analysis,
            has_scripts: Some(false),
            is_built: Some(false),
            is_vulnerable: Some(false),
            is_deprecated: Some(false),
            is_root: false,
            is_workspace_root_dep: false,
            skills: Some(&[]),
            skill: None,
            malware: None,
            ..Default::default()
        }
    }

    fn empty_graph<'a>() -> DepGraph<'a> {
        DepGraph {
            key_mode: GraphKeyMode::Name,
            children: HashMap::new(),
            parents: HashMap::new(),
            root_deps: HashSet::new(),
            uncertain_root_deps: HashSet::new(),
            workspace_root_deps: HashSet::new(),
            uncertain_workspace_root_deps: HashSet::new(),
            uncertain_installs: HashSet::new(),
        }
    }

    #[test]
    fn a_tag_missing_from_an_incomplete_analysis_is_unknown_and_a_found_one_true() {
        let selector = parse_selector(":not(:eval)").unwrap();
        let graph = empty_graph();
        let complete = default_analysis();
        let mut limited = default_analysis();
        limited.meta.limit_reached = true;
        let mut unreadable = default_analysis();
        unreadable.meta.input_incomplete = true;
        let mut unparsed = default_analysis();
        unparsed.meta.unparsed_files = 1;
        let truth = |analysis: &PackageAnalysis| {
            evaluate_with_key(
                &selector,
                &make_pkg("tool", Some(analysis)),
                "tool",
                &graph,
                &HashMap::new(),
            )
        };
        assert_eq!(truth(&complete), Truth::True);
        for incomplete in [&limited, &unreadable, &unparsed] {
            assert_eq!(truth(incomplete), Truth::Unknown);
        }
        let mut found = default_analysis();
        found.meta.limit_reached = true;
        found.source.eval = true;
        assert_eq!(truth(&found), Truth::False);
    }

    // ─── Tokenizer tests ─────────────────────────────────────────────────

    #[test]
    fn tokenize_simple_pseudo() {
        let tokens = tokenize(":eval").unwrap();
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0].0, Token::Colon("eval".into()));
    }

    #[test]
    fn tokenize_and() {
        let tokens = tokenize(":eval:network").unwrap();
        assert_eq!(tokens.len(), 2);
        assert_eq!(tokens[0].0, Token::Colon("eval".into()));
        assert_eq!(tokens[1].0, Token::Colon("network".into()));
    }

    #[test]
    fn tokenize_or() {
        let tokens = tokenize(":eval,:network").unwrap();
        assert_eq!(tokens.len(), 3);
        assert_eq!(tokens[0].0, Token::Colon("eval".into()));
        assert_eq!(tokens[1].0, Token::Comma);
        assert_eq!(tokens[2].0, Token::Colon("network".into()));
    }

    #[test]
    fn tokenize_id() {
        let tokens = tokenize("#express").unwrap();
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0].0, Token::Hash("express".into()));
    }

    #[test]
    fn tokenize_scoped_id() {
        let tokens = tokenize("#@lpm.dev/neo.highlight").unwrap();
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0].0, Token::Hash("@lpm.dev/neo.highlight".into()));
    }

    #[test]
    fn tokenize_not() {
        let tokens = tokenize(":not(:built)").unwrap();
        assert_eq!(tokens.len(), 4);
        assert_eq!(tokens[0].0, Token::Colon("not".into()));
        assert_eq!(tokens[1].0, Token::LParen);
        assert_eq!(tokens[2].0, Token::Colon("built".into()));
        assert_eq!(tokens[3].0, Token::RParen);
    }

    #[test]
    fn tokenize_child_combinator() {
        let tokens = tokenize(":root > :scripts").unwrap();
        assert_eq!(tokens.len(), 3);
        assert_eq!(tokens[0].0, Token::Colon("root".into()));
        assert_eq!(tokens[1].0, Token::Gt);
        assert_eq!(tokens[2].0, Token::Colon("scripts".into()));
    }

    #[test]
    fn tokenize_star() {
        let tokens = tokenize("#express > *").unwrap();
        assert_eq!(tokens.len(), 3);
        assert_eq!(tokens[0].0, Token::Hash("express".into()));
        assert_eq!(tokens[1].0, Token::Gt);
        assert_eq!(tokens[2].0, Token::Star);
    }

    #[test]
    fn tokenize_error_empty_pseudo() {
        assert!(tokenize(":").is_err());
    }

    #[test]
    fn tokenize_error_empty_hash() {
        assert!(tokenize("#").is_err());
    }

    #[test]
    fn tokenize_error_unknown_char() {
        assert!(tokenize("?eval").is_err());
    }

    // ─── Parser tests ────────────────────────────────────────────────────

    #[test]
    fn parse_single_pseudo() {
        let sel = parse_selector(":eval").unwrap();
        assert_eq!(sel, Selector::PseudoClass(PseudoClass::Eval));
    }

    #[test]
    fn parse_and() {
        let sel = parse_selector(":eval:network").unwrap();
        assert_eq!(
            sel,
            Selector::And(vec![
                Selector::PseudoClass(PseudoClass::Eval),
                Selector::PseudoClass(PseudoClass::Network),
            ])
        );
    }

    #[test]
    fn parse_or() {
        let sel = parse_selector(":eval,:network").unwrap();
        assert_eq!(
            sel,
            Selector::Or(vec![
                Selector::PseudoClass(PseudoClass::Eval),
                Selector::PseudoClass(PseudoClass::Network),
            ])
        );
    }

    #[test]
    fn parse_not() {
        let sel = parse_selector(":not(:built)").unwrap();
        assert_eq!(
            sel,
            Selector::Not(Box::new(Selector::PseudoClass(PseudoClass::Built)))
        );
    }

    #[test]
    fn parse_complex_not() {
        let sel = parse_selector(":scripts:not(:built)").unwrap();
        assert_eq!(
            sel,
            Selector::And(vec![
                Selector::PseudoClass(PseudoClass::Scripts),
                Selector::Not(Box::new(Selector::PseudoClass(PseudoClass::Built))),
            ])
        );
    }

    #[test]
    fn parse_direct_child() {
        let sel = parse_selector(":root > :scripts").unwrap();
        assert_eq!(
            sel,
            Selector::DirectChild {
                parent: Box::new(Selector::PseudoClass(PseudoClass::Root)),
                child: Box::new(Selector::PseudoClass(PseudoClass::Scripts)),
            }
        );
    }

    #[test]
    fn parse_id() {
        let sel = parse_selector("#express").unwrap();
        assert_eq!(sel, Selector::Id("express".into()));
    }

    #[test]
    fn parse_id_child_wildcard() {
        let sel = parse_selector("#express > *").unwrap();
        assert_eq!(
            sel,
            Selector::DirectChild {
                parent: Box::new(Selector::Id("express".into())),
                child: Box::new(Selector::And(Vec::new())),
            }
        );
    }

    #[test]
    fn parse_severity_alias() {
        let sel = parse_selector(":critical").unwrap();
        assert_eq!(sel, Selector::PseudoClass(PseudoClass::Critical));
    }

    #[test]
    fn parse_unknown_pseudo_error() {
        assert!(parse_selector(":foobar").is_err());
    }

    #[test]
    fn parse_empty_error() {
        assert!(parse_selector("").is_err());
        assert!(parse_selector("   ").is_err());
    }

    #[test]
    fn parse_or_with_and() {
        // `:eval:network,:shell` = OR(AND(eval,network), shell)
        let sel = parse_selector(":eval:network,:shell").unwrap();
        assert_eq!(
            sel,
            Selector::Or(vec![
                Selector::And(vec![
                    Selector::PseudoClass(PseudoClass::Eval),
                    Selector::PseudoClass(PseudoClass::Network),
                ]),
                Selector::PseudoClass(PseudoClass::Shell),
            ])
        );
    }

    #[test]
    fn parse_not_with_or() {
        let sel = parse_selector(":not(:eval,:network)").unwrap();
        assert_eq!(
            sel,
            Selector::Not(Box::new(Selector::Or(vec![
                Selector::PseudoClass(PseudoClass::Eval),
                Selector::PseudoClass(PseudoClass::Network),
            ])))
        );
    }

    #[test]
    fn parse_chained_child() {
        // `:root > #express > :eval`
        let sel = parse_selector(":root > #express > :eval").unwrap();
        assert_eq!(
            sel,
            Selector::DirectChild {
                parent: Box::new(Selector::DirectChild {
                    parent: Box::new(Selector::PseudoClass(PseudoClass::Root)),
                    child: Box::new(Selector::Id("express".into())),
                }),
                child: Box::new(Selector::PseudoClass(PseudoClass::Eval)),
            }
        );
    }

    #[test]
    fn selector_planning_detects_only_required_graph_and_workspace_state() {
        let simple = parse_selector(":eval,:network").unwrap();
        let dependency = parse_selector(":root > :eval").unwrap();
        let workspace = parse_selector(":not(:workspace-root > :eval)").unwrap();

        assert!(!simple.needs_dependency_graph());
        assert!(dependency.needs_dependency_graph());
        assert!(!dependency.uses_workspace_root());
        assert!(workspace.needs_dependency_graph());
        assert!(workspace.uses_workspace_root());
    }

    // ─── Matching tests ──────────────────────────────────────────────────

    #[test]
    fn match_eval_tag() {
        let mut analysis = default_analysis();
        analysis.source.eval = true;
        let pkg = make_pkg("terser", Some(&analysis));
        let graph = empty_graph();
        let all = HashMap::new();

        let sel = parse_selector(":eval").unwrap();
        assert!(matches(&sel, &pkg, &graph, &all));

        let sel_fs = parse_selector(":fs").unwrap();
        assert!(!matches(&sel_fs, &pkg, &graph, &all));
    }

    #[test]
    fn match_and() {
        let mut analysis = default_analysis();
        analysis.source.eval = true;
        analysis.source.network = true;
        let pkg = make_pkg("bad-pkg", Some(&analysis));
        let graph = empty_graph();
        let all = HashMap::new();

        let sel = parse_selector(":eval:network").unwrap();
        assert!(matches(&sel, &pkg, &graph, &all));

        // Only one matches
        let mut analysis2 = default_analysis();
        analysis2.source.eval = true;
        let pkg2 = make_pkg("ok-pkg", Some(&analysis2));
        assert!(!matches(&sel, &pkg2, &graph, &all));
    }

    #[test]
    fn match_or() {
        let mut analysis = default_analysis();
        analysis.source.eval = true;
        let pkg = make_pkg("terser", Some(&analysis));
        let graph = empty_graph();
        let all = HashMap::new();

        let sel = parse_selector(":eval,:network").unwrap();
        assert!(matches(&sel, &pkg, &graph, &all));

        // Neither matches
        let analysis_clean = default_analysis();
        let pkg_clean = make_pkg("clean-pkg", Some(&analysis_clean));
        assert!(!matches(&sel, &pkg_clean, &graph, &all));
    }

    #[test]
    fn match_not() {
        let pkg = PackageContext {
            name: "pkg",
            version: "1.0.0",
            path: "",
            analysis: None,
            has_scripts: Some(true),
            is_built: Some(false),
            is_vulnerable: Some(false),
            is_deprecated: Some(false),
            is_root: false,
            is_workspace_root_dep: false,
            skills: Some(&[]),
            skill: None,
            malware: None,
            ..Default::default()
        };
        let graph = empty_graph();
        let all = HashMap::new();

        let sel = parse_selector(":scripts:not(:built)").unwrap();
        assert!(matches(&sel, &pkg, &graph, &all));

        let built_pkg = PackageContext {
            is_built: Some(true),
            ..pkg
        };
        assert!(!matches(&sel, &built_pkg, &graph, &all));
    }

    #[test]
    fn match_id() {
        let pkg = make_pkg("express", None);
        let graph = empty_graph();
        let all = HashMap::new();

        let sel = parse_selector("#express").unwrap();
        assert!(matches(&sel, &pkg, &graph, &all));

        let sel2 = parse_selector("#react").unwrap();
        assert!(!matches(&sel2, &pkg, &graph, &all));
    }

    #[test]
    fn match_lpm_npm() {
        let lpm_pkg = make_pkg("@lpm.dev/neo.highlight", None);
        let npm_pkg = make_pkg("express", None);
        let graph = empty_graph();
        let all = HashMap::new();

        let sel_lpm = parse_selector(":lpm").unwrap();
        assert!(matches(&sel_lpm, &lpm_pkg, &graph, &all));
        assert!(!matches(&sel_lpm, &npm_pkg, &graph, &all));

        let sel_npm = parse_selector(":npm").unwrap();
        assert!(matches(&sel_npm, &npm_pkg, &graph, &all));
        assert!(!matches(&sel_npm, &lpm_pkg, &graph, &all));
    }

    #[test]
    fn match_severity_alias() {
        let mut analysis = default_analysis();
        analysis.supply_chain.obfuscated = true;
        let pkg = make_pkg("bad-pkg", Some(&analysis));
        let graph = empty_graph();
        let all = HashMap::new();

        let sel = parse_selector(":critical").unwrap();
        assert!(matches(&sel, &pkg, &graph, &all));

        let sel_high = parse_selector(":high").unwrap();
        assert!(!matches(&sel_high, &pkg, &graph, &all));
    }

    #[test]
    fn high_entropy_signal_is_info_and_does_not_match_critical() {
        let mut analysis = default_analysis();
        analysis.supply_chain.high_entropy_strings = true;
        let pkg = make_pkg("encoded-assets", Some(&analysis));
        let graph = empty_graph();
        let all = HashMap::new();

        assert_eq!(PseudoClass::HighEntropy.severity(), Severity::Info);
        assert!(matches(
            &parse_selector(":info").unwrap(),
            &pkg,
            &graph,
            &all
        ));
        assert!(!matches(
            &parse_selector(":critical").unwrap(),
            &pkg,
            &graph,
            &all
        ));
    }

    #[test]
    fn possible_obfuscation_is_info_and_does_not_match_critical() {
        let mut analysis = default_analysis();
        analysis.supply_chain.possible_obfuscation = true;
        let pkg = make_pkg("compiled-output", Some(&analysis));
        let graph = empty_graph();
        let all = HashMap::new();

        assert_eq!(PseudoClass::PossibleObfuscation.severity(), Severity::Info);
        assert!(matches(
            &parse_selector(":possible-obfuscation").unwrap(),
            &pkg,
            &graph,
            &all
        ));
        assert!(matches(
            &parse_selector(":info").unwrap(),
            &pkg,
            &graph,
            &all
        ));
        assert!(!matches(
            &parse_selector(":critical").unwrap(),
            &pkg,
            &graph,
            &all
        ));
    }

    #[test]
    fn match_wildcard() {
        let pkg = make_pkg("anything", None);
        let graph = empty_graph();
        let all = HashMap::new();

        let sel = parse_selector("*").unwrap();
        assert!(matches(&sel, &pkg, &graph, &all));
    }

    #[test]
    fn match_root_child() {
        let pkg = PackageContext {
            name: "express",
            version: "4.18.2",
            path: "",
            analysis: None,
            has_scripts: Some(true),
            is_built: Some(false),
            is_vulnerable: Some(false),
            is_deprecated: Some(false),
            is_root: false,
            is_workspace_root_dep: false,
            skills: Some(&[]),
            skill: None,
            malware: None,
            ..Default::default()
        };

        let mut root_deps = HashSet::new();
        root_deps.insert("express");

        let graph = DepGraph {
            key_mode: GraphKeyMode::Name,
            children: HashMap::new(),
            parents: HashMap::new(),
            root_deps,
            uncertain_root_deps: HashSet::new(),
            workspace_root_deps: HashSet::new(),
            uncertain_workspace_root_deps: HashSet::new(),
            uncertain_installs: HashSet::new(),
        };
        let all = HashMap::new();

        let sel = parse_selector(":root > :scripts").unwrap();
        assert!(matches(&sel, &pkg, &graph, &all));

        // Non-root-dep should not match
        let other_pkg = PackageContext {
            name: "body-parser",
            has_scripts: Some(true),
            ..pkg
        };
        assert!(!matches(&sel, &other_pkg, &graph, &all));
    }

    #[test]
    fn match_parent_child() {
        let mut analysis = default_analysis();
        analysis.source.eval = true;
        let child_pkg = PackageContext {
            name: "acorn",
            version: "8.12.0",
            path: "",
            analysis: Some(&analysis),
            has_scripts: Some(false),
            is_built: Some(false),
            is_vulnerable: Some(false),
            is_deprecated: Some(false),
            is_root: false,
            is_workspace_root_dep: false,
            skills: Some(&[]),
            skill: None,
            malware: None,
            ..Default::default()
        };

        let parent_analysis = default_analysis();
        let parent_pkg = PackageContext {
            name: "terser",
            version: "5.31.0",
            path: "",
            analysis: Some(&parent_analysis),
            has_scripts: Some(false),
            is_built: Some(false),
            is_vulnerable: Some(false),
            is_deprecated: Some(false),
            is_root: false,
            is_workspace_root_dep: false,
            skills: Some(&[]),
            skill: None,
            malware: None,
            ..Default::default()
        };

        let mut parents = HashMap::new();
        parents.insert("acorn", vec!["terser"]);
        let mut children = HashMap::new();
        children.insert("terser", vec!["acorn"]);

        let graph = DepGraph {
            key_mode: GraphKeyMode::Name,
            children,
            parents,
            root_deps: HashSet::new(),
            uncertain_root_deps: HashSet::new(),
            workspace_root_deps: HashSet::new(),
            uncertain_workspace_root_deps: HashSet::new(),
            uncertain_installs: HashSet::new(),
        };

        let mut all = HashMap::new();
        all.insert("terser", parent_pkg);
        all.insert("acorn", child_pkg);

        let child_ref = all.get("acorn").unwrap();
        let sel = parse_selector("#terser > :eval").unwrap();
        assert!(matches(&sel, child_ref, &graph, &all));

        // acorn is not a direct child of a non-existent parent
        let sel2 = parse_selector("#react > :eval").unwrap();
        assert!(!matches(&sel2, child_ref, &graph, &all));
    }

    #[test]
    fn match_no_analysis() {
        let pkg = make_pkg("unknown", None);
        let graph = empty_graph();
        let all = HashMap::new();

        // All behavioral tags should return false when no analysis exists
        let sel = parse_selector(":eval").unwrap();
        assert!(!matches(&sel, &pkg, &graph, &all));
    }

    // ─── Count tests ─────────────────────────────────────────────────────

    #[test]
    fn count_tags() {
        let mut a1 = default_analysis();
        a1.source.eval = true;
        a1.source.network = true;

        let mut a2 = default_analysis();
        a2.source.eval = true;
        a2.source.filesystem = true;

        let pkgs = vec![make_pkg("pkg1", Some(&a1)), make_pkg("pkg2", Some(&a2))];

        let counts = count_all_tags(&pkgs);
        let eval_count = counts
            .iter()
            .find(|c| c.pseudo_class == PseudoClass::Eval)
            .unwrap();
        assert_eq!(eval_count.count, 2);

        let network_count = counts
            .iter()
            .find(|c| c.pseudo_class == PseudoClass::Network)
            .unwrap();
        assert_eq!(network_count.count, 1);

        let fs_count = counts
            .iter()
            .find(|c| c.pseudo_class == PseudoClass::Fs)
            .unwrap();
        assert_eq!(fs_count.count, 1);
    }

    // ─── PseudoClass exhaustiveness ──────────────────────────────────────

    #[test]
    fn all_pseudo_classes_parse() {
        let names = [
            "eval",
            "network",
            "fs",
            "shell",
            "child-process",
            "native",
            "crypto",
            "dynamic-require",
            "env",
            "ws",
            "obfuscated",
            "high-entropy",
            "minified",
            "telemetry",
            "url-strings",
            "trivial",
            "protestware",
            "git-dep",
            "http-dep",
            "wildcard-dep",
            "copyleft",
            "no-license",
            "custom-license",
            "scripts",
            "built",
            "vulnerable",
            "deprecated",
            "lpm",
            "npm",
            "critical",
            "high",
            "medium",
            "info",
            "root",
        ];
        for name in names {
            assert!(
                PseudoClass::from_name(name).is_some(),
                "PseudoClass::from_name({name:?}) should be Some"
            );
        }
    }

    #[test]
    fn all_pseudo_classes_have_display_names() {
        let names = [
            "eval",
            "network",
            "fs",
            "shell",
            "child-process",
            "native",
            "crypto",
            "dynamic-require",
            "env",
            "ws",
            "obfuscated",
            "high-entropy",
            "minified",
            "telemetry",
            "url-strings",
            "trivial",
            "protestware",
            "git-dep",
            "http-dep",
            "wildcard-dep",
            "copyleft",
            "no-license",
            "custom-license",
            "scripts",
            "built",
            "vulnerable",
            "deprecated",
            "lpm",
            "npm",
            "critical",
            "high",
            "medium",
            "info",
            "root",
        ];
        for name in names {
            let pc = PseudoClass::from_name(name).unwrap();
            let display = pc.display_name();
            assert!(
                display.starts_with(':'),
                "display name for {name} should start with ':', got {display}"
            );
        }
    }

    // ─── Fixture lockfile tests ──────────────────────────────────

    fn make_lockfile_packages() -> Vec<lpm_lockfile::LockedPackage> {
        vec![
            lpm_lockfile::LockedPackage {
                instance_id: None,
                dependency_targets: std::collections::BTreeMap::new(),
                peer_targets: std::collections::BTreeMap::new(),
                name: "express".into(),
                version: "4.18.2".into(),
                source: None,
                integrity: None,
                unpacked_size: None,
                manifest_fingerprint: None,
                registry_signatures: Vec::new(),
                registry_published_at: None,
                os: Vec::new(),
                cpu: Vec::new(),
                libc: Vec::new(),
                node_engine: None,
                optional: false,

                dependencies: vec!["body-parser@1.20.0".into(), "debug@4.3.4".into()],
                alias_dependencies: vec![],
                optional_dependencies: Vec::new(),
                peers: vec![],
                peer_edges: Vec::new(),
                tarball: None,
            },
            lpm_lockfile::LockedPackage {
                instance_id: None,
                dependency_targets: std::collections::BTreeMap::new(),
                peer_targets: std::collections::BTreeMap::new(),
                name: "body-parser".into(),
                version: "1.20.0".into(),
                source: None,
                integrity: None,
                unpacked_size: None,
                manifest_fingerprint: None,
                registry_signatures: Vec::new(),
                registry_published_at: None,
                os: Vec::new(),
                cpu: Vec::new(),
                libc: Vec::new(),
                node_engine: None,
                optional: false,

                dependencies: vec!["debug@4.3.4".into()],
                alias_dependencies: vec![],
                optional_dependencies: Vec::new(),
                peers: vec![],
                peer_edges: Vec::new(),
                tarball: None,
            },
            lpm_lockfile::LockedPackage {
                instance_id: None,
                dependency_targets: std::collections::BTreeMap::new(),
                peer_targets: std::collections::BTreeMap::new(),
                name: "debug".into(),
                version: "4.3.4".into(),
                source: None,
                integrity: None,
                unpacked_size: None,
                manifest_fingerprint: None,
                registry_signatures: Vec::new(),
                registry_published_at: None,
                os: Vec::new(),
                cpu: Vec::new(),
                libc: Vec::new(),
                node_engine: None,
                optional: false,

                dependencies: vec![],
                alias_dependencies: vec![],
                optional_dependencies: Vec::new(),
                peers: vec![],
                peer_edges: Vec::new(),
                tarball: None,
            },
            lpm_lockfile::LockedPackage {
                instance_id: None,
                dependency_targets: std::collections::BTreeMap::new(),
                peer_targets: std::collections::BTreeMap::new(),
                name: "@lpm.dev/neo.highlight".into(),
                version: "2.0.0".into(),
                source: None,
                integrity: None,
                unpacked_size: None,
                manifest_fingerprint: None,
                registry_signatures: Vec::new(),
                registry_published_at: None,
                os: Vec::new(),
                cpu: Vec::new(),
                libc: Vec::new(),
                node_engine: None,
                optional: false,

                dependencies: vec![],
                alias_dependencies: vec![],
                optional_dependencies: Vec::new(),
                peers: vec![],
                peer_edges: Vec::new(),
                tarball: None,
            },
        ]
    }

    #[test]
    fn fixture_lockfile_count_tags() {
        let mut a_express = default_analysis();
        a_express.source.eval = true;
        a_express.source.network = true;

        let mut a_body = default_analysis();
        a_body.source.filesystem = true;

        let a_debug = default_analysis();
        let a_lpm = default_analysis();

        let pkgs = vec![
            make_pkg("express", Some(&a_express)),
            make_pkg("body-parser", Some(&a_body)),
            make_pkg("debug", Some(&a_debug)),
            make_pkg("@lpm.dev/neo.highlight", Some(&a_lpm)),
        ];

        let counts = count_all_tags(&pkgs);

        let eval_count = counts
            .iter()
            .find(|c| c.pseudo_class == PseudoClass::Eval)
            .unwrap();
        assert_eq!(eval_count.count, 1, "only express has eval");

        let fs_count = counts
            .iter()
            .find(|c| c.pseudo_class == PseudoClass::Fs)
            .unwrap();
        assert_eq!(fs_count.count, 1, "only body-parser has fs");

        let network_count = counts
            .iter()
            .find(|c| c.pseudo_class == PseudoClass::Network)
            .unwrap();
        assert_eq!(network_count.count, 1, "only express has network");
    }

    #[test]
    fn fixture_lockfile_dep_graph() {
        let packages = make_lockfile_packages();
        let mut root_deps = HashSet::new();
        root_deps.insert("express".to_string());
        root_deps.insert("@lpm.dev/neo.highlight".to_string());

        let graph = DepGraph::from_lockfile(&packages, &root_deps);

        // express depends on body-parser and debug
        assert_eq!(graph.direct_deps("express").len(), 2);
        // body-parser depends on debug
        assert_eq!(graph.direct_deps("body-parser").len(), 1);
        // debug has no deps
        assert_eq!(graph.direct_deps("debug").len(), 0);
        // express and lpm are root deps
        assert!(graph.root_deps.contains("express"));
        assert!(graph.root_deps.contains("@lpm.dev/neo.highlight"));
        assert!(!graph.root_deps.contains("body-parser"));
    }

    #[test]
    fn fixture_root_child_only_matches_direct_deps() {
        let packages = make_lockfile_packages();
        let mut root_deps = HashSet::new();
        root_deps.insert("express".to_string());

        let graph = DepGraph::from_lockfile(&packages, &root_deps);

        let express_pkg = make_pkg("express", None);
        let body_parser_pkg = make_pkg("body-parser", None);
        let debug_pkg = make_pkg("debug", None);
        let all = HashMap::new();

        let sel = parse_selector(":root > *").unwrap();
        assert!(
            matches(&sel, &express_pkg, &graph, &all),
            "express is a root dep"
        );
        assert!(
            !matches(&sel, &body_parser_pkg, &graph, &all),
            "body-parser is NOT a root dep"
        );
        assert!(
            !matches(&sel, &debug_pkg, &graph, &all),
            "debug is NOT a root dep"
        );
    }

    #[test]
    fn fixture_lpm_vs_npm_filter() {
        let a = default_analysis();
        let pkgs = [
            make_pkg("express", Some(&a)),
            make_pkg("@lpm.dev/neo.highlight", Some(&a)),
        ];
        let graph = empty_graph();
        let all = HashMap::new();

        let sel_lpm = parse_selector(":lpm").unwrap();
        let sel_npm = parse_selector(":npm").unwrap();

        assert!(!matches(&sel_lpm, &pkgs[0], &graph, &all));
        assert!(matches(&sel_npm, &pkgs[0], &graph, &all));
        assert!(matches(&sel_lpm, &pkgs[1], &graph, &all));
        assert!(!matches(&sel_npm, &pkgs[1], &graph, &all));
    }

    // ─── Circular dependency edge case ───────────────────────────

    #[test]
    fn circular_dependency_no_infinite_loop() {
        // A depends on B, B depends on A (circular)
        let mut parents = HashMap::new();
        parents.insert("a", vec!["b"]);
        parents.insert("b", vec!["a"]);

        let mut children = HashMap::new();
        children.insert("a", vec!["b"]);
        children.insert("b", vec!["a"]);

        let graph = DepGraph {
            key_mode: GraphKeyMode::Name,
            children,
            parents,
            root_deps: HashSet::new(),
            uncertain_root_deps: HashSet::new(),
            workspace_root_deps: HashSet::new(),
            uncertain_workspace_root_deps: HashSet::new(),
            uncertain_installs: HashSet::new(),
        };

        let mut a_analysis = default_analysis();
        a_analysis.source.eval = true;
        let b_analysis = default_analysis();

        let pkg_a = PackageContext {
            name: "a",
            version: "1.0.0",
            path: "",
            analysis: Some(&a_analysis),
            has_scripts: Some(false),
            is_built: Some(false),
            is_vulnerable: Some(false),
            is_deprecated: Some(false),
            is_root: false,
            is_workspace_root_dep: false,
            skills: Some(&[]),
            skill: None,
            malware: None,
            ..Default::default()
        };

        let pkg_b = PackageContext {
            name: "b",
            version: "1.0.0",
            path: "",
            analysis: Some(&b_analysis),
            has_scripts: Some(false),
            is_built: Some(false),
            is_vulnerable: Some(false),
            is_deprecated: Some(false),
            is_root: false,
            is_workspace_root_dep: false,
            skills: Some(&[]),
            skill: None,
            malware: None,
            ..Default::default()
        };

        let mut all = HashMap::new();
        all.insert(
            "a",
            PackageContext {
                name: "a",
                version: "1.0.0",
                path: "",
                analysis: Some(&a_analysis),
                has_scripts: Some(false),
                is_built: Some(false),
                is_vulnerable: Some(false),
                is_deprecated: Some(false),
                is_root: false,
                is_workspace_root_dep: false,
                skills: Some(&[]),
                skill: None,
                malware: None,
                ..Default::default()
            },
        );
        all.insert(
            "b",
            PackageContext {
                name: "b",
                version: "1.0.0",
                path: "",
                analysis: Some(&b_analysis),
                has_scripts: Some(false),
                is_built: Some(false),
                is_vulnerable: Some(false),
                is_deprecated: Some(false),
                is_root: false,
                is_workspace_root_dep: false,
                skills: Some(&[]),
                skill: None,
                malware: None,
                ..Default::default()
            },
        );

        // The point: no infinite loop when evaluating combinators on cyclic graphs
        let sel = parse_selector("#a > :eval").unwrap();
        // b is a child of a, but b doesn't have eval → false
        assert!(!matches(&sel, &pkg_b, &graph, &all));
        // a IS a child of b (circular), and a has eval → check if parent (b) matches #a
        // b is NOT #a, so this should be false
        assert!(!matches(&sel, &pkg_a, &graph, &all));

        // #b > :eval — a is child of b, a has eval → true
        let sel2 = parse_selector("#b > :eval").unwrap();
        assert!(matches(&sel2, &pkg_a, &graph, &all));
    }

    // ─── 1000-package query performance ──────────────────────────

    #[test]
    fn query_1000_packages_performance() {
        let analyses: Vec<PackageAnalysis> = (0..1000)
            .map(|i| {
                let mut a = default_analysis();
                if i % 10 == 0 {
                    a.source.eval = true;
                }
                if i % 5 == 0 {
                    a.source.network = true;
                }
                if i % 20 == 0 {
                    a.source.filesystem = true;
                }
                a
            })
            .collect();

        let pkgs: Vec<PackageContext<'_>> = analyses
            .iter()
            .enumerate()
            .map(|(i, a)| PackageContext {
                name: Box::leak(format!("pkg-{i}").into_boxed_str()),
                version: "1.0.0",
                path: "",
                analysis: Some(a),
                has_scripts: Some(i % 50 == 0),
                is_built: Some(false),
                is_vulnerable: Some(false),
                is_deprecated: Some(false),
                is_root: false,
                is_workspace_root_dep: false,
                skills: Some(&[]),
                skill: None,
                malware: None,
                ..Default::default()
            })
            .collect();

        let graph = empty_graph();
        let all: HashMap<&str, PackageContext<'_>> = HashMap::new();

        let sel = parse_selector(":eval").unwrap();
        let start = std::time::Instant::now();

        let count = pkgs
            .iter()
            .filter(|pkg| super::matches(&sel, pkg, &graph, &all))
            .count();

        let elapsed = start.elapsed();
        assert_eq!(count, 100, "10% of 1000 packages have eval");
        assert!(
            elapsed.as_millis() < 2000,
            "query on 1000 packages must complete in < 2s, took {}ms",
            elapsed.as_millis()
        );
    }

    // ─── Instance-based matching tests ──────────────────────────────

    #[test]
    fn id_selector_matches_name_only() {
        let pkg = make_pkg("express", None);
        let graph = empty_graph();
        let all = HashMap::new();

        let sel = parse_selector("#express").unwrap();
        assert!(matches(&sel, &pkg, &graph, &all));

        let sel2 = parse_selector("#react").unwrap();
        assert!(!matches(&sel2, &pkg, &graph, &all));
    }

    #[test]
    fn id_selector_matches_name_at_version() {
        let mut pkg = make_pkg("qs", None);
        pkg.version = "6.14.0";

        let graph = empty_graph();
        let all = HashMap::new();

        // Exact match
        let sel = parse_selector("#qs@6.14.0").unwrap();
        assert!(matches(&sel, &pkg, &graph, &all));

        // Wrong version
        let sel2 = parse_selector("#qs@6.5.3").unwrap();
        assert!(!matches(&sel2, &pkg, &graph, &all));

        // Name-only still matches
        let sel3 = parse_selector("#qs").unwrap();
        assert!(matches(&sel3, &pkg, &graph, &all));
    }

    #[test]
    fn id_selector_scoped_package_with_version() {
        let mut pkg = make_pkg("@lpm.dev/neo.highlight", None);
        pkg.version = "2.0.0";

        let graph = empty_graph();
        let all = HashMap::new();

        let sel = parse_selector("#@lpm.dev/neo.highlight@2.0.0").unwrap();
        assert!(matches(&sel, &pkg, &graph, &all));

        let sel2 = parse_selector("#@lpm.dev/neo.highlight@1.0.0").unwrap();
        assert!(!matches(&sel2, &pkg, &graph, &all));

        let sel3 = parse_selector("#@lpm.dev/neo.highlight").unwrap();
        assert!(matches(&sel3, &pkg, &graph, &all));
    }

    #[test]
    fn dep_graph_from_instances() {
        let deps_express = vec![
            ("qs".to_string(), "6.14.0".to_string()),
            ("accepts".to_string(), "1.3.8".to_string()),
        ];
        let deps_empty: Vec<(String, String)> = vec![];

        let entries = vec![
            DepGraphEntry {
                name: "express",
                version: "4.22.1",
                path: "node_modules/express",
                dependencies: &deps_express,
            },
            DepGraphEntry {
                name: "qs",
                version: "6.14.0",
                path: "node_modules/qs",
                dependencies: &deps_empty,
            },
            DepGraphEntry {
                name: "accepts",
                version: "1.3.8",
                path: "node_modules/accepts",
                dependencies: &deps_empty,
            },
        ];

        let root_deps: HashSet<String> = ["express".to_string()].into_iter().collect();
        let graph = DepGraph::from_instances(&entries, &root_deps);

        // express should be a root dep
        assert!(graph.root_deps.contains("node_modules/express"));

        // express → [qs, accepts]
        let express_children = graph.direct_deps("node_modules/express");
        assert_eq!(express_children.len(), 2);
        assert!(express_children.contains(&"node_modules/qs"));
        assert!(express_children.contains(&"node_modules/accepts"));

        // qs parents should include express
        assert!(
            graph
                .parents
                .get("node_modules/qs")
                .unwrap()
                .contains(&"node_modules/express")
        );
    }

    #[test]
    fn instance_graph_child_combinator() {
        let mut eval_analysis = default_analysis();
        eval_analysis.source.eval = true;
        let clean_analysis = default_analysis();

        let deps_express = vec![("qs".to_string(), "6.14.0".to_string())];
        let deps_empty: Vec<(String, String)> = vec![];

        let entries = vec![
            DepGraphEntry {
                name: "express",
                version: "4.22.1",
                path: "node_modules/express",
                dependencies: &deps_express,
            },
            DepGraphEntry {
                name: "qs",
                version: "6.14.0",
                path: "node_modules/qs",
                dependencies: &deps_empty,
            },
        ];

        let root_deps: HashSet<String> = ["express".to_string()].into_iter().collect();
        let graph = DepGraph::from_instances(&entries, &root_deps);

        let qs_pkg = PackageContext {
            name: "qs",
            version: "6.14.0",
            path: "node_modules/qs",
            analysis: Some(&eval_analysis),
            has_scripts: Some(false),
            is_built: Some(false),
            is_vulnerable: Some(false),
            is_deprecated: Some(false),
            is_root: false,
            is_workspace_root_dep: false,
            skills: Some(&[]),
            skill: None,
            malware: None,
            ..Default::default()
        };

        let express_pkg = PackageContext {
            name: "express",
            version: "4.22.1",
            path: "node_modules/express",
            analysis: Some(&clean_analysis),
            has_scripts: Some(false),
            is_built: Some(false),
            is_vulnerable: Some(false),
            is_deprecated: Some(false),
            is_root: false,
            is_workspace_root_dep: false,
            skills: Some(&[]),
            skill: None,
            malware: None,
            ..Default::default()
        };

        let mut all: HashMap<&str, PackageContext<'_>> = HashMap::new();
        all.insert("node_modules/express", express_pkg);
        all.insert("node_modules/qs", qs_pkg);

        let qs_ref = all.get("node_modules/qs").unwrap();

        // #express > :eval — qs is child of express and has eval → true
        let sel = parse_selector("#express > :eval").unwrap();
        assert!(matches(&sel, qs_ref, &graph, &all));

        // :root > :eval — express is root dep but qs is not → false
        let sel2 = parse_selector(":root > :eval").unwrap();
        assert!(!matches(&sel2, qs_ref, &graph, &all));
    }

    #[test]
    fn dep_graph_resolves_closest_path_for_duplicate_instances() {
        // Bug: when qs@1.0.0 exists at both node_modules/qs and
        // node_modules/a/node_modules/qs, the graph should resolve
        // a's dependency on qs to the nested instance, not fan out to both.
        let deps_a = vec![("qs".to_string(), "1.0.0".to_string())];
        let deps_empty: Vec<(String, String)> = vec![];

        let entries = vec![
            DepGraphEntry {
                name: "a",
                version: "1.0.0",
                path: "node_modules/a",
                dependencies: &deps_a,
            },
            DepGraphEntry {
                name: "qs",
                version: "1.0.0",
                path: "node_modules/a/node_modules/qs",
                dependencies: &deps_empty,
            },
            DepGraphEntry {
                name: "qs",
                version: "1.0.0",
                path: "node_modules/qs",
                dependencies: &deps_empty,
            },
        ];

        let root_deps: HashSet<String> = ["a".to_string(), "qs".to_string()].into_iter().collect();
        let graph = DepGraph::from_instances(&entries, &root_deps);

        // a → qs should resolve to the NESTED instance only
        let a_children = graph.direct_deps("node_modules/a");
        assert_eq!(a_children.len(), 1);
        assert_eq!(
            a_children[0], "node_modules/a/node_modules/qs",
            "a should resolve qs to nested instance, not hoisted"
        );

        // The hoisted qs should NOT have a as parent
        let hoisted_parents = graph.parents.get("node_modules/qs");
        assert!(
            hoisted_parents.is_none() || !hoisted_parents.unwrap().contains(&"node_modules/a"),
            "hoisted qs should not have a as parent"
        );
    }

    #[test]
    fn root_deps_only_marks_top_level_instances() {
        // Bug: root_deps matched by name, so nested qs@1.0.0 at
        // node_modules/a/node_modules/qs was also marked as root dep.
        // Only node_modules/qs (top-level) should be a root dep.
        let deps_a = vec![("qs".to_string(), "1.0.0".to_string())];
        let deps_empty: Vec<(String, String)> = vec![];

        let entries = vec![
            DepGraphEntry {
                name: "a",
                version: "1.0.0",
                path: "node_modules/a",
                dependencies: &deps_a,
            },
            DepGraphEntry {
                name: "qs",
                version: "1.0.0",
                path: "node_modules/qs",
                dependencies: &deps_empty,
            },
            DepGraphEntry {
                name: "qs",
                version: "1.0.0",
                path: "node_modules/a/node_modules/qs",
                dependencies: &deps_empty,
            },
        ];

        let root_deps: HashSet<String> = ["a".to_string(), "qs".to_string()].into_iter().collect();
        let graph = DepGraph::from_instances(&entries, &root_deps);

        // Only top-level instances should be root deps
        assert!(
            graph.root_deps.contains("node_modules/a"),
            "a is a direct root dep"
        );
        assert!(
            graph.root_deps.contains("node_modules/qs"),
            "hoisted qs is a direct root dep"
        );
        assert!(
            !graph.root_deps.contains("node_modules/a/node_modules/qs"),
            "nested qs must NOT be a root dep"
        );
    }

    #[test]
    fn lpm_name_keyed_graph_works_with_nonempty_path() {
        // Regression: after PackageInventory refactor, LPM packages get
        // path="node_modules/leftpad" (non-empty), but the graph is keyed
        // by name. The matcher must use graph.key_mode to pick the right key.
        let packages = vec![
            lpm_lockfile::LockedPackage {
                instance_id: None,
                dependency_targets: std::collections::BTreeMap::new(),
                peer_targets: std::collections::BTreeMap::new(),
                name: "leftpad".to_string(),
                version: "1.0.0".to_string(),
                source: None,
                integrity: None,
                unpacked_size: None,
                manifest_fingerprint: None,
                registry_signatures: Vec::new(),
                registry_published_at: None,
                os: Vec::new(),
                cpu: Vec::new(),
                libc: Vec::new(),
                node_engine: None,
                optional: false,

                dependencies: vec!["qs@1.0.0".to_string()],
                alias_dependencies: vec![],
                optional_dependencies: Vec::new(),
                peers: vec![],
                peer_edges: Vec::new(),
                tarball: None,
            },
            lpm_lockfile::LockedPackage {
                instance_id: None,
                dependency_targets: std::collections::BTreeMap::new(),
                peer_targets: std::collections::BTreeMap::new(),
                name: "qs".to_string(),
                version: "1.0.0".to_string(),
                source: None,
                integrity: None,
                unpacked_size: None,
                manifest_fingerprint: None,
                registry_signatures: Vec::new(),
                registry_published_at: None,
                os: Vec::new(),
                cpu: Vec::new(),
                libc: Vec::new(),
                node_engine: None,
                optional: false,

                dependencies: vec![],
                alias_dependencies: vec![],
                optional_dependencies: Vec::new(),
                peers: vec![],
                peer_edges: Vec::new(),
                tarball: None,
            },
        ];
        let root_deps: HashSet<String> = ["leftpad".to_string()].into_iter().collect();
        let graph = DepGraph::from_lockfile(&packages, &root_deps);

        // Packages have non-empty paths (as they would after inventory refactor)
        let leftpad = PackageContext {
            name: "leftpad",
            version: "1.0.0",
            path: "node_modules/leftpad", // non-empty!
            analysis: None,
            has_scripts: Some(false),
            is_built: Some(false),
            is_vulnerable: Some(false),
            is_deprecated: Some(false),
            is_root: false,
            is_workspace_root_dep: false,
            skills: Some(&[]),
            skill: None,
            malware: None,
            ..Default::default()
        };
        let qs = PackageContext {
            name: "qs",
            version: "1.0.0",
            path: "node_modules/qs", // non-empty!
            analysis: None,
            has_scripts: Some(false),
            is_built: Some(false),
            is_vulnerable: Some(false),
            is_deprecated: Some(false),
            is_root: false,
            is_workspace_root_dep: false,
            skills: Some(&[]),
            skill: None,
            malware: None,
            ..Default::default()
        };

        // Graph is name-keyed, so all_packages must be name-keyed too
        let mut all = HashMap::new();
        all.insert("leftpad", PackageContext { ..leftpad });
        all.insert("qs", PackageContext { ..qs });

        let qs_ref = all.get("qs").unwrap();
        let leftpad_ref = all.get("leftpad").unwrap();

        // :root > #leftpad — leftpad is root dep
        let sel = parse_selector(":root > #leftpad").unwrap();
        assert!(
            matches(&sel, leftpad_ref, &graph, &all),
            ":root > #leftpad must match even with non-empty path"
        );

        // #leftpad > #qs — qs is child of leftpad
        let sel2 = parse_selector("#leftpad > #qs").unwrap();
        assert!(
            matches(&sel2, qs_ref, &graph, &all),
            "#leftpad > #qs must match even with non-empty path"
        );
    }

    #[test]
    fn lpm_instance_graph_keeps_same_coordinate_children_attached_to_exact_parents() {
        use std::collections::BTreeMap;

        let parent_a_id = lpm_common::PackageInstanceId::derive(
            "parent-a",
            "1.0.0",
            "registry+npm",
            "root/parent-a",
        );
        let parent_b_id = lpm_common::PackageInstanceId::derive(
            "parent-b",
            "1.0.0",
            "registry+npm",
            "root/parent-b",
        );
        let child_a_id = lpm_common::PackageInstanceId::derive(
            "shared",
            "1.0.0",
            "registry+npm",
            "parent-a/shared",
        );
        let child_b_id = lpm_common::PackageInstanceId::derive(
            "shared",
            "1.0.0",
            "registry+npm",
            "parent-b/shared",
        );
        let packages = vec![
            lpm_lockfile::LockedPackage {
                instance_id: Some(parent_a_id),
                name: "parent-a".into(),
                version: "1.0.0".into(),
                dependencies: vec!["shared@1.0.0".into()],
                dependency_targets: BTreeMap::from([("shared".into(), child_a_id)]),
                ..Default::default()
            },
            lpm_lockfile::LockedPackage {
                instance_id: Some(parent_b_id),
                name: "parent-b".into(),
                version: "1.0.0".into(),
                dependencies: vec!["shared@1.0.0".into()],
                dependency_targets: BTreeMap::from([("shared".into(), child_b_id)]),
                ..Default::default()
            },
            lpm_lockfile::LockedPackage {
                instance_id: Some(child_a_id),
                name: "shared".into(),
                version: "1.0.0".into(),
                ..Default::default()
            },
            lpm_lockfile::LockedPackage {
                instance_id: Some(child_b_id),
                name: "shared".into(),
                version: "1.0.0".into(),
                ..Default::default()
            },
        ];
        let keys = ["parent-a-key", "parent-b-key", "child-a-key", "child-b-key"];
        let roots = BTreeMap::from([
            (
                "parent-a".into(),
                lpm_lockfile::LockedRootResolution {
                    instance_id: Some(parent_a_id),
                    package: "parent-a".into(),
                    version: "1.0.0".into(),
                    source: None,
                },
            ),
            (
                "parent-b".into(),
                lpm_lockfile::LockedRootResolution {
                    instance_id: Some(parent_b_id),
                    package: "parent-b".into(),
                    version: "1.0.0".into(),
                    source: None,
                },
            ),
        ]);
        let graph = DepGraph::from_lpm_instances(&packages, &keys, &roots);
        let contexts = packages
            .iter()
            .map(|package| PackageContext {
                name: &package.name,
                version: &package.version,
                path: "",
                analysis: None,
                has_scripts: Some(false),
                is_built: Some(false),
                is_vulnerable: Some(false),
                is_deprecated: Some(false),
                is_root: false,
                is_workspace_root_dep: false,
                skills: Some(&[]),
                skill: None,
                malware: None,
                ..Default::default()
            })
            .collect::<Vec<_>>();
        let all = keys
            .iter()
            .copied()
            .zip(contexts.iter().map(|context| PackageContext { ..*context }))
            .collect::<HashMap<_, _>>();
        let selector = parse_selector("#parent-a > #shared").unwrap();

        assert!(matches_with_key(
            &selector,
            &contexts[2],
            keys[2],
            &graph,
            &all,
        ));
        assert!(!matches_with_key(
            &selector,
            &contexts[3],
            keys[3],
            &graph,
            &all,
        ));
    }

    // ─── Skills, verdicts and three-valued matching ─────────────────────

    fn evaluate(selector: &str, pkg: &PackageContext<'_>) -> Truth {
        let selector = parse_selector(selector).unwrap();
        evaluate_with_key(&selector, pkg, pkg.name, &empty_graph(), &HashMap::new())
    }

    #[test]
    fn skill_selectors_parse_names_and_reject_invalid_ones() {
        assert_eq!(
            parse_selector("#agent-browser:skill(agent-browser, core)").unwrap(),
            Selector::And(vec![
                Selector::Id("agent-browser".into()),
                Selector::Skill(vec!["agent-browser".into(), "core".into()]),
            ])
        );
        assert_eq!(
            parse_selector(":skill(a,a)").unwrap(),
            Selector::Skill(vec!["a".into()])
        );
        for invalid in [
            ":skill()",
            ":skill(Deploy)",
            ":skill(deploy--app)",
            ":skill(-deploy)",
            ":skill(deploy",
            ":skill(a b)",
            ":skill(#a)",
        ] {
            assert!(parse_selector(invalid).is_err(), "{invalid} was accepted");
        }
    }

    #[test]
    fn bare_words_outside_skill_arguments_stay_errors() {
        let error = parse_selector("eval").unwrap_err();
        assert!(error.message.contains("unexpected character"), "{error}");
        assert!(parse_selector(":not(eval)").is_err());
    }

    #[test]
    fn display_writes_a_canonical_selector_that_parses_back_equal() {
        for (input, canonical) in [
            ("#agent-browser", "#agent-browser"),
            ("#a:skill(x,y)", "#a:skill(x, y)"),
            (
                ":root>:skills:not(:malware)",
                ":root > :skills:not(:malware)",
            ),
            ("#a,#b@1.2.3", "#a, #b@1.2.3"),
            ("*", "*"),
            ("*:eval", "*:eval"),
            ("#@lpm.dev/acme.ui", "#@lpm.dev/acme.ui"),
            (":not(#a, #b)", ":not(#a, #b)"),
        ] {
            let parsed = parse_selector(input).unwrap();
            assert_eq!(parsed.to_string(), canonical, "{input}");
            assert_eq!(parse_selector(canonical).unwrap(), parsed, "{input}");
        }
    }

    #[test]
    fn a_negated_selector_over_missing_analysis_is_unknown_not_true() {
        let pkg = make_pkg("pkg", None);
        assert_eq!(evaluate(":eval", &pkg), Truth::Unknown);
        assert_eq!(evaluate(":not(:eval)", &pkg), Truth::Unknown);
        assert!(!matches_with_key(
            &parse_selector(":not(:eval)").unwrap(),
            &pkg,
            "pkg",
            &empty_graph(),
            &HashMap::new()
        ));
        assert_eq!(evaluate("#pkg, :eval", &pkg), Truth::True);
        assert_eq!(evaluate("#other:eval", &pkg), Truth::False);
        assert_eq!(evaluate("#pkg:not(:critical)", &pkg), Truth::Unknown);

        let analysis = default_analysis();
        let analyzed = make_pkg("pkg", Some(&analysis));
        assert_eq!(evaluate(":not(:eval)", &analyzed), Truth::True);
    }

    #[test]
    fn malware_is_unknown_without_a_verdict() {
        let mut pkg = make_pkg("pkg", None);
        assert_eq!(evaluate(":malware", &pkg), Truth::Unknown);
        assert_eq!(evaluate(":not(:malware)", &pkg), Truth::Unknown);
        pkg.malware = Some(false);
        assert_eq!(evaluate(":not(:malware)", &pkg), Truth::True);
        pkg.malware = Some(true);
        assert_eq!(evaluate(":not(:malware)", &pkg), Truth::False);
        assert_eq!(evaluate(":malware", &pkg), Truth::True);
    }

    #[test]
    fn skill_selectors_stay_undecided_for_a_package_whose_skills_could_not_be_listed() {
        let mut pkg = make_pkg("a", None);
        pkg.skills = None;

        assert_eq!(evaluate(":skills", &pkg), Truth::Unknown);
        assert_eq!(evaluate(":not(:skills)", &pkg), Truth::Unknown);
        assert_eq!(evaluate(":skill(x)", &pkg), Truth::Unknown);
        assert_eq!(evaluate("#a:skills", &pkg), Truth::Unknown);
        assert_eq!(evaluate("#b:skills", &pkg), Truth::False);

        pkg.skill = Some("x");
        assert_eq!(
            evaluate(":skill(x)", &pkg),
            Truth::True,
            "the skill being evaluated is known even when the rest aren't"
        );
        assert_eq!(
            evaluate(":skills", &pkg),
            Truth::True,
            "the skill being evaluated shows the package ships one"
        );
    }

    #[test]
    fn skill_selectors_test_the_candidate_skill_or_any_shipped_skill() {
        let shipped = vec!["x".to_string(), "y".to_string()];
        let mut a = make_pkg("a", None);
        a.skills = Some(&shipped);
        let mut b = make_pkg("b", None);
        b.skills = Some(&shipped);

        assert_eq!(evaluate(":skills", &a), Truth::True);
        assert_eq!(evaluate(":skill(y)", &a), Truth::True);
        assert_eq!(evaluate(":skill(z)", &a), Truth::False);
        assert_eq!(evaluate(":skills", &make_pkg("c", None)), Truth::False);

        let selector = "#a:skill(x), #b:skill(y)";
        for (pkg, skill, expected) in [
            (&a, "x", Truth::True),
            (&a, "y", Truth::False),
            (&b, "y", Truth::True),
            (&b, "x", Truth::False),
        ] {
            let mut candidate = make_pkg(pkg.name, None);
            candidate.skills = pkg.skills;
            candidate.skill = Some(skill);
            assert_eq!(
                evaluate(selector, &candidate),
                expected,
                "{}/{skill}",
                pkg.name
            );
        }
    }

    #[test]
    fn an_unknown_parent_makes_a_child_combinator_unknown() {
        let child = make_pkg("child", None);
        let mut graph = empty_graph();
        graph.parents.insert("child", vec!["parent"]);
        let mut all = HashMap::new();
        all.insert("parent", make_pkg("parent", None));

        let unknown = parse_selector(":eval > #child").unwrap();
        assert_eq!(
            evaluate_with_key(&unknown, &child, "child", &graph, &all),
            Truth::Unknown
        );
        let named = parse_selector("#parent > #child").unwrap();
        assert_eq!(
            evaluate_with_key(&named, &child, "child", &graph, &all),
            Truth::True
        );
        let wrong_child = parse_selector("#parent > #other").unwrap();
        assert_eq!(
            evaluate_with_key(&wrong_child, &child, "child", &graph, &all),
            Truth::False
        );
    }

    #[test]
    fn a_parent_whose_install_is_uncertain_decides_no_child_combinator_alone() {
        let child = make_pkg("child", None);
        let mut graph = empty_graph();
        graph.parents.insert("child", vec!["host", "other"]);
        graph.set_uncertain_installs(HashSet::from(["host"]));
        let mut all = HashMap::new();
        all.insert("host", make_pkg("host", None));
        all.insert("other", make_pkg("other", None));

        for (selector, expected) in [
            ("#host > #child", Truth::Unknown),
            (":not(#host > #child)", Truth::Unknown),
            ("#other > #child", Truth::True),
            ("#nobody > #child", Truth::False),
        ] {
            let parsed = parse_selector(selector).unwrap();
            assert_eq!(
                evaluate_with_key(&parsed, &child, "child", &graph, &all),
                expected,
                "{selector}"
            );
        }
    }

    #[test]
    fn uses_pseudo_class_finds_a_class_at_any_depth_and_never_in_names_or_skills() {
        let selector =
            parse_selector(":not(:eval), #express > :root:network, :skill(core)").unwrap();
        for class in [PseudoClass::Eval, PseudoClass::Network, PseudoClass::Root] {
            assert!(
                selector.uses_pseudo_class(|found| found == class),
                "{class:?}"
            );
        }
        assert!(!selector.uses_pseudo_class(|found| found == PseudoClass::Skills));
        assert!(!selector.uses_pseudo_class(PseudoClass::needs_security_verdict));
    }

    #[test]
    fn uses_skills_finds_skill_selectors_anywhere() {
        assert!(parse_selector("#a:skill(x)").unwrap().uses_skills());
        assert!(parse_selector(":root > :skills").unwrap().uses_skills());
        assert!(parse_selector(":not(:skill(x))").unwrap().uses_skills());
        assert!(parse_selector(":is(#a, :skill(x))").unwrap().uses_skills());
        assert!(!parse_selector("#a, :eval").unwrap().uses_skills());
    }

    #[test]
    fn unloaded_tristate_facts_evaluate_unknown_even_under_negation() {
        let mut pkg = make_pkg("pkg", None);
        pkg.has_scripts = None;
        pkg.is_built = None;
        pkg.is_vulnerable = None;
        pkg.is_deprecated = None;

        for selector in [
            ":scripts",
            ":not(:scripts)",
            ":built",
            ":not(:built)",
            ":vulnerable",
            ":not(:vulnerable)",
            ":deprecated",
            ":not(:deprecated)",
            ":high",
            ":not(:high)",
        ] {
            assert_eq!(evaluate(selector, &pkg), Truth::Unknown, "{selector}");
        }
    }

    #[test]
    fn is_selector_groups_alternatives_strictly_and_round_trips() {
        let parsed = parse_selector(":root > :is(:eval, :network):not(:built)").unwrap();
        assert_eq!(
            parsed.to_string(),
            ":root > :is(:eval, :network):not(:built)"
        );
        assert_eq!(parse_selector(&parsed.to_string()).unwrap(), parsed);

        let mut analysis = default_analysis();
        analysis.source.network = true;
        let pkg = make_pkg("net-pkg", Some(&analysis));
        let mut graph = empty_graph();
        graph.root_deps.insert("net-pkg");
        assert_eq!(
            evaluate_with_key(&parsed, &pkg, "net-pkg", &graph, &HashMap::new()),
            Truth::True
        );

        let parent_is = parse_selector(":is(:root, #host) > :network").unwrap();
        assert_eq!(
            evaluate_with_key(&parent_is, &pkg, "net-pkg", &graph, &HashMap::new()),
            Truth::True
        );

        for invalid in [
            ":is()",
            ":is(:unknown)",
            ":is(:eval, :unknown)",
            ":is(:eval",
        ] {
            assert!(parse_selector(invalid).is_err(), "{invalid} must fail");
        }
    }

    #[test]
    fn nested_raw_skill_arguments_restore_enclosing_selector_mode() {
        let parsed = parse_selector(":is(:not(:skill(core, qa)), :eval):network").unwrap();
        assert_eq!(
            parsed.to_string(),
            ":is(:not(:skill(core, qa)), :eval):network"
        );
        assert_eq!(parse_selector(&parsed.to_string()).unwrap(), parsed);
    }

    #[test]
    fn parser_rejects_excessive_nesting_depth_and_node_count() {
        let deep = format!(
            "{}:eval{}",
            ":not(".repeat(MAX_SELECTOR_DEPTH + 1),
            ")".repeat(MAX_SELECTOR_DEPTH + 1)
        );
        let depth_err = parse_selector(&deep).unwrap_err();
        assert!(
            depth_err.message.contains("maximum nesting depth"),
            "{depth_err}"
        );

        let wide = std::iter::repeat_n(":eval", MAX_SELECTOR_NODES + 1)
            .collect::<Vec<_>>()
            .join(",");
        let nodes_err = parse_selector(&wide).unwrap_err();
        assert!(
            nodes_err.message.contains("maximum complexity"),
            "{nodes_err}"
        );
    }

    #[test]
    fn capabilities_classify_selectors_and_report_first_unsupported_class() {
        let allowed = QueryCapabilities::IDENTITY
            .union(QueryCapabilities::BEHAVIORAL)
            .union(QueryCapabilities::DEPENDENCY_GRAPH)
            .union(QueryCapabilities::ROOT);
        let ok = parse_selector(":root > :is(:eval, #express)").unwrap();
        assert_eq!(ok.first_unsupported_pseudo_class(allowed), None);

        let bad = parse_selector(":root > :is(:eval, :scripts)").unwrap();
        assert_eq!(
            bad.first_unsupported_pseudo_class(allowed),
            Some(PseudoClass::Scripts)
        );

        let high = parse_selector(":high").unwrap();
        assert!(high.capabilities().contains(QueryCapabilities::BEHAVIORAL));
        assert!(high.capabilities().contains(QueryCapabilities::SCRIPTS));
        assert!(
            high.capabilities()
                .contains(QueryCapabilities::VULNERABILITIES)
        );
        assert_eq!(
            high.first_unsupported_pseudo_class(allowed),
            Some(PseudoClass::High)
        );
    }

    #[test]
    fn expect_constraint_parses_comparators_and_fails_closed_on_undecided_rows() {
        assert_eq!(
            ExpectConstraint::parse("0").unwrap(),
            ExpectConstraint::Eq(0)
        );
        assert_eq!(
            ExpectConstraint::parse("=2").unwrap(),
            ExpectConstraint::Eq(2)
        );
        assert_eq!(
            ExpectConstraint::parse("==2").unwrap(),
            ExpectConstraint::Eq(2)
        );
        assert_eq!(
            ExpectConstraint::parse("!=1").unwrap(),
            ExpectConstraint::Ne(1)
        );
        assert_eq!(
            ExpectConstraint::parse(">0").unwrap(),
            ExpectConstraint::Gt(0)
        );
        assert_eq!(
            ExpectConstraint::parse(">= 3").unwrap(),
            ExpectConstraint::Ge(3)
        );
        assert_eq!(
            ExpectConstraint::parse("<5").unwrap(),
            ExpectConstraint::Lt(5)
        );
        assert_eq!(
            ExpectConstraint::parse("<= 3").unwrap(),
            ExpectConstraint::Le(3)
        );
        for invalid in ["", "-1", ">=abc", "===1", "1..2", "foo"] {
            assert!(
                ExpectConstraint::parse(invalid).is_err(),
                "{invalid} must fail"
            );
        }

        assert!(ExpectConstraint::Eq(0).is_satisfied(0, 0));
        assert!(!ExpectConstraint::Eq(0).is_satisfied(0, 1));
        assert!(ExpectConstraint::Gt(0).is_satisfied(1, 5));
        assert!(!ExpectConstraint::Gt(0).is_satisfied(0, 5));
        assert!(ExpectConstraint::Le(3).is_satisfied(2, 1));
        assert!(!ExpectConstraint::Le(3).is_satisfied(2, 2));
        assert!(!ExpectConstraint::Ne(2).is_satisfied(1, 2));
        assert!(ExpectConstraint::Ne(2).is_satisfied(3, 1));
        assert!(!ExpectConstraint::Eq(usize::MAX).is_satisfied(usize::MAX, 1));
        assert!(!ExpectConstraint::Le(usize::MAX).is_satisfied(usize::MAX, 1));
        assert!(!ExpectConstraint::Lt(usize::MAX).is_satisfied(usize::MAX, 1));
        assert!(!ExpectConstraint::Ne(usize::MAX).is_satisfied(usize::MAX, 1));
    }

    #[test]
    fn parser_bounds_combined_ast_depth_and_skill_argument_count() {
        let combined = format!(
            "{}#a{}{}",
            ":is(".repeat(20),
            ")".repeat(20),
            " > *".repeat(20)
        );
        let err = parse_selector(&combined).unwrap_err();
        assert!(err.message.contains("maximum nesting depth"), "{err}");

        let many_skills = format!(
            ":skill({})",
            (0..=MAX_SELECTOR_NODES)
                .map(|i| format!("s{i}"))
                .collect::<Vec<_>>()
                .join(",")
        );
        let err = parse_selector(&many_skills).unwrap_err();
        assert!(err.message.contains("maximum complexity"), "{err}");
    }

    #[test]
    fn first_unsupported_capability_gates_skill_graph_and_id_nodes() {
        let no_skills = QueryCapabilities::IDENTITY.union(QueryCapabilities::BEHAVIORAL);
        assert_eq!(
            parse_selector(":skill(core)")
                .unwrap()
                .first_unsupported_capability(no_skills),
            Some(UnsupportedSelector::Feature(":skill()"))
        );
        assert_eq!(
            parse_selector("#a > #b")
                .unwrap()
                .first_unsupported_capability(no_skills),
            Some(UnsupportedSelector::Feature(">"))
        );
        assert_eq!(
            parse_selector("#a")
                .unwrap()
                .first_unsupported_capability(QueryCapabilities::BEHAVIORAL),
            Some(UnsupportedSelector::Feature("#id"))
        );
        assert_eq!(
            parse_selector("#a:scripts")
                .unwrap()
                .first_unsupported_pseudo_class(QueryCapabilities::EMPTY),
            Some(PseudoClass::Scripts)
        );
    }

    #[test]
    fn max_depth_selector_ending_in_skill_parses_consistently_with_eval() {
        let depth_eval = format!(
            "{}:eval{}",
            ":not(".repeat(MAX_SELECTOR_DEPTH),
            ")".repeat(MAX_SELECTOR_DEPTH)
        );
        let depth_skill = format!(
            "{}:skill(foo){}",
            ":not(".repeat(MAX_SELECTOR_DEPTH),
            ")".repeat(MAX_SELECTOR_DEPTH)
        );
        assert!(parse_selector(&depth_eval).is_ok());
        assert!(parse_selector(&depth_skill).is_ok());
    }

    #[test]
    fn compound_root_anchor_matches_direct_dep_without_matching_bare_wildcard() {
        let pkg = make_pkg("sample", None);
        let mut graph = empty_graph();
        graph.root_deps.insert("sample");

        for anchored in [":is(:root)* > #sample", ":root:is(*) > #sample"] {
            assert_eq!(
                evaluate_with_key(
                    &parse_selector(anchored).unwrap(),
                    &pkg,
                    "sample",
                    &graph,
                    &HashMap::new()
                ),
                Truth::True,
                "{anchored}"
            );
        }
        for unanchored in ["* > #sample", ":is(*) > #sample"] {
            assert_eq!(
                evaluate_with_key(
                    &parse_selector(unanchored).unwrap(),
                    &pkg,
                    "sample",
                    &graph,
                    &HashMap::new()
                ),
                Truth::False,
                "{unanchored}"
            );
        }
    }

    #[test]
    fn chained_parent_evaluation_memoizes_diamond_graphs_without_exponential_blowup() {
        let levels = 30usize;
        let names: Vec<String> = (0..=levels)
            .flat_map(|lvl| [format!("l{lvl}a"), format!("l{lvl}b")])
            .collect();
        let mut graph = empty_graph();
        let mut all = HashMap::new();
        for name in &names {
            all.insert(name.as_str(), make_pkg(name.as_str(), None));
        }
        for lvl in 1..=levels {
            let p1 = names[(lvl - 1) * 2].as_str();
            let p2 = names[(lvl - 1) * 2 + 1].as_str();
            let c1 = names[lvl * 2].as_str();
            let c2 = names[lvl * 2 + 1].as_str();
            graph.parents.insert(c1, vec![p1, p2]);
            graph.parents.insert(c2, vec![p1, p2]);
        }

        let selector = parse_selector(&format!("#absent{}", " > *".repeat(levels))).unwrap();
        let leaf = names[levels * 2].as_str();
        assert_eq!(
            evaluate_with_key(&selector, &all[leaf], leaf, &graph, &all),
            Truth::False
        );
    }

    #[test]
    fn metadata_and_supply_chain_selectors_round_trip_canonical_display() {
        let cases = [
            (r#"[name^="@scope/"]"#, r#"[name^="@scope/"]"#),
            (r#"[name$=-cli]"#, r#"[name$="-cli"]"#),
            (r#"[name*="core"]"#, r#"[name*="core"]"#),
            (r#"[version="1.2.3"]"#, r#"[version="1.2.3"]"#),
            ("[license]", "[license]"),
            (
                r#"[license="MIT OR Apache-2.0"]"#,
                r#"[license="MIT OR Apache-2.0"]"#,
            ),
            ("[private]", "[private]"),
            ("[private=true]", "[private=true]"),
            ("[private=false]", "[private=false]"),
            (r#":semver("^4.17.0")"#, r#":semver("^4.17.0")"#),
            (":semver(>=1.0.0 <2.0.0)", r#":semver(">=1.0.0 <2.0.0")"#),
            (":type(git, tarball, git)", ":type(git, tarball)"),
            (":type(directory)", ":type(file)"),
            (
                ":script(postinstall, build:prod)",
                ":script(postinstall, build:prod)",
            ),
            (":provenance", ":provenance"),
            (
                r#":provenance("github:org/*")"#,
                r#":provenance("github:org/*")"#,
            ),
            (
                ":signed:integrity:patched:trusted",
                ":signed:integrity:patched:trusted",
            ),
            (":prod:direct", ":prod:direct"),
            (
                ":dev:optional:peer:transitive",
                ":dev:optional:peer:transitive",
            ),
            (":age(<7d)", ":age(<7d)"),
            (":age(>=24H)", ":age(>=24h)"),
            (":size(>10mb)", ":size(>10MB)"),
            (":size(<=512k)", ":size(<=512KB)"),
            (":platform", ":platform"),
            (
                ":platform(Linux, ARM64, !win32)",
                ":platform(linux, arm64, !win32)",
            ),
            (r#":engine(node, "20")"#, r#":engine(node, "20.0.0")"#),
            (
                ":multi-version:multi-instance:multi-source",
                ":multi-version:multi-instance:multi-source",
            ),
            (
                r#":domain("*.Evil.com", api.github.com)"#,
                r#":domain("*.evil.com", "api.github.com")"#,
            ),
            (
                ":test-only(eval, child-process)",
                ":test-only(eval, child-process)",
            ),
        ];
        for (input, expected_display) in cases {
            let parsed =
                parse_selector(input).unwrap_or_else(|e| panic!("failed to parse `{input}`: {e}"));
            let rendered = parsed.to_string();
            assert_eq!(rendered, expected_display, "display mismatch for `{input}`");
            let reparsed = parse_selector(&rendered)
                .unwrap_or_else(|e| panic!("failed to reparse `{rendered}`: {e}"));
            assert_eq!(reparsed, parsed, "round-trip mismatch for `{input}`");
        }
    }

    #[test]
    fn metadata_and_supply_chain_parser_rejects_malformed_inputs() {
        for invalid in [
            "[]",
            "[unknown=foo]",
            "[name=]",
            "[name^=\"unterminated]",
            "[private^=tr]",
            "[private=yes]",
            ":semver()",
            ":semver(\"not-a-range\")",
            ":semver(\"1.0.0\", \"2.0.0\")",
            ":semver(\"1.0.0\" junk)",
            ":type()",
            ":type(unknown)",
            ":script()",
            ":script(bad name)",
            ":provenance()",
            ":provenance(\"\")",
            ":age()",
            ":age(7d)",
            ":age(<7q)",
            ":age(<9999999999999999999y)",
            ":size()",
            ":size(10MB)",
            ":size(>10TB)",
            ":size(>999999999999999999GB)",
            ":platform()",
            ":platform(bad platform)",
            ":engine(node)",
            ":engine(deno, \"1.0.0\")",
            ":engine(node, \"not-a-version\")",
            ":domain()",
            ":domain(\"\")",
            ":test-only()",
            ":test-only(scripts)",
            ":test-only(not-a-tag)",
        ] {
            assert!(
                parse_selector(invalid).is_err(),
                "expected parse error for `{invalid}`"
            );
        }
    }

    #[test]
    fn scope_attributes_and_lockfile_selectors_evaluate_three_valued_truth() {
        let graph = empty_graph();
        let all = HashMap::new();
        let eval = |sel: &str, pkg: &PackageContext<'_>| {
            evaluate_with_key(&parse_selector(sel).unwrap(), pkg, "", &graph, &all)
        };

        // Unloaded facts stay Unknown even under :not().
        let bare = PackageContext {
            name: "@scope/pkg-cli",
            version: "2.3.4",
            ..Default::default()
        };
        assert_eq!(
            eval(r#"[name^="@scope/"][name$="-cli"][name*="pkg"]"#, &bare),
            Truth::True
        );
        assert_eq!(eval(r#":semver("^2.0.0")"#, &bare), Truth::True);
        assert_eq!(eval(r#":semver("^3.0.0")"#, &bare), Truth::False);
        for unknown_sel in [
            ":prod",
            ":not(:prod)",
            ":dev",
            ":optional",
            ":peer",
            ":direct",
            ":transitive",
            ":patched",
            ":not(:patched)",
            ":provenance",
            r#":provenance("github:org/*")"#,
            ":signed",
            ":integrity",
            ":age(<7d)",
            ":size(>1KB)",
            ":platform",
            ":platform(linux)",
            r#":engine(node, "20")"#,
            ":multi-version",
            ":multi-instance",
            ":multi-source",
            ":trusted",
            ":not(:trusted)",
            "[license]",
            r#"[license="MIT"]"#,
            "[private=true]",
            ":script(postinstall)",
            r#":domain("*.example.com")"#,
            ":test-only(eval)",
        ] {
            assert_eq!(
                eval(unknown_sel, &bare),
                Truth::Unknown,
                "`{unknown_sel}` must be Unknown when data is unloaded"
            );
        }

        // Populated scope, lockfile, manifest, and trust facts.
        let scope = PackageScopeFacts {
            is_prod: Some(true),
            is_dev: Some(false),
            is_optional: Some(false),
            is_peer: Some(true),
            is_direct: Some(true),
            is_transitive: Some(false),
        };
        let os = vec!["!win32".to_string()];
        let cpu = vec!["arm64".to_string()];
        let libc = vec!["musl".to_string()];
        let lockfile = PackageLockfileFacts {
            source_kind: Some(SourceKind::Registry),
            is_patched: Some(true),
            provenance: Some(PackageProvenanceFact {
                present: true,
                publisher: Some("github:Acme/Toolkit"),
            }),
            is_signed: Some(true),
            has_integrity: Some(true),
            published_at_secs: Some(1_700_000_000),
            publish_time_unavailable_reason: None,
            unpacked_size: Some(2 * 1024 * 1024),
            platform: Some(PackagePlatformFacts {
                os: &os,
                cpu: &cpu,
                libc: &libc,
                libc_uncertain: false,
            }),
            node_engine: Some(Some(">=18.0.0")),
            is_multi_version: Some(true),
            is_multi_instance: Some(false),
            is_multi_source: Some(true),
            is_overridden: Some(false),
        };
        let licenses = vec!["MIT".to_string(), "Apache-2.0".to_string()];
        let phases = vec!["postinstall".to_string(), "build".to_string()];
        let manifest = PackageManifestFacts {
            license_expression: Some("(MIT OR Apache-2.0)"),
            licenses: &licenses,
            is_private: Some(true),
            script_phases: Some(&phases),
        };
        let rich = PackageContext {
            name: "@scope/pkg-cli",
            version: "2.3.4",
            scope: Some(&scope),
            lockfile: Some(&lockfile),
            manifest: Some(&manifest),
            is_trusted: Some(true),
            now_unix_secs: Some(1_700_000_000 + 3 * 86_400),
            ..Default::default()
        };

        assert_eq!(
            eval(":prod:direct:peer:not(:dev):not(:transitive)", &rich),
            Truth::True
        );
        assert_eq!(
            eval(":type(registry):patched:signed:integrity:trusted", &rich),
            Truth::True
        );
        assert_eq!(eval(":type(git, tarball)", &rich), Truth::False);
        assert_eq!(
            eval(r#":provenance:provenance("github:acme/*")"#, &rich),
            Truth::True
        );
        assert_eq!(
            eval(r#":provenance("github:other/*")"#, &rich),
            Truth::False
        );
        assert_eq!(eval(":age(<7d):age(>=2d)", &rich), Truth::True);
        assert_eq!(eval(":age(>7d)", &rich), Truth::False);
        assert_eq!(eval(":size(>=2MB):size(<3MB)", &rich), Truth::True);
        assert_eq!(
            eval(
                ":platform:platform(linux):platform(arm64):platform(musl)",
                &rich
            ),
            Truth::True
        );
        assert_eq!(eval(":platform(win32)", &rich), Truth::False);
        assert_eq!(eval(":platform(!win32)", &rich), Truth::True);
        assert_eq!(eval(r#":engine(node, "20")"#, &rich), Truth::True);
        assert_eq!(eval(r#":not(:engine(node, "16"))"#, &rich), Truth::True);
        assert_eq!(
            eval(":multi-version:not(:multi-instance):multi-source", &rich),
            Truth::True
        );
        assert_eq!(
            eval(
                r#"[license][license="MIT"][license*="Apache"][private=true]"#,
                &rich
            ),
            Truth::True
        );
        assert_eq!(eval("[private=false]", &rich), Truth::False);
        assert_eq!(eval(":script(postinstall)", &rich), Truth::True);
        assert_eq!(eval(":script(preinstall)", &rich), Truth::False);
    }

    #[test]
    fn contradictory_semver_and_engine_ranges_match_nothing() {
        let graph = empty_graph();
        let all = HashMap::new();
        let lockfile = PackageLockfileFacts {
            node_engine: Some(Some(">=22 <20")),
            ..Default::default()
        };
        let pkg = PackageContext {
            name: "sample",
            version: "22.12.0",
            lockfile: Some(&lockfile),
            ..Default::default()
        };
        assert_eq!(
            evaluate_with_key(
                &parse_selector(":semver(>=22 <20)").unwrap(),
                &pkg,
                "",
                &graph,
                &all,
            ),
            Truth::False
        );
        let mut cache = EvalCache::new();
        let engine_sel = parse_selector(r#":engine(node, "22")"#).unwrap();
        assert_eq!(
            evaluate_with_cache(&engine_sel, &pkg, "", &graph, &all, &mut cache),
            Truth::False
        );
    }

    #[test]
    fn provenance_without_publisher_and_uncertain_libc_stay_unknown() {
        let graph = empty_graph();
        let all = HashMap::new();
        let os = vec!["linux".to_string()];
        let lockfile = PackageLockfileFacts {
            provenance: Some(PackageProvenanceFact {
                present: true,
                publisher: None,
            }),
            platform: Some(PackagePlatformFacts {
                os: &os,
                cpu: &[],
                libc: &[],
                libc_uncertain: true,
            }),
            ..Default::default()
        };
        let pkg = PackageContext {
            name: "sample",
            version: "1.0.0",
            lockfile: Some(&lockfile),
            ..Default::default()
        };
        assert_eq!(
            evaluate_with_key(
                &parse_selector(":provenance").unwrap(),
                &pkg,
                "",
                &graph,
                &all
            ),
            Truth::True
        );
        for sel in [
            r#":provenance("github:acme/*")"#,
            r#":not(:provenance("github:acme/*"))"#,
            ":platform(musl)",
            ":not(:platform(musl))",
        ] {
            assert_eq!(
                evaluate_with_key(&parse_selector(sel).unwrap(), &pkg, "", &graph, &all),
                Truth::Unknown,
                "`{sel}` must be Unknown"
            );
        }
        assert_eq!(
            evaluate_with_key(
                &parse_selector(":platform(linux)").unwrap(),
                &pkg,
                "",
                &graph,
                &all
            ),
            Truth::True
        );
    }

    #[test]
    fn domain_and_test_only_selectors_preserve_three_valued_completeness_semantics() {
        let graph = empty_graph();
        let all = HashMap::new();
        let eval = |sel: &str, pkg: &PackageContext<'_>| {
            evaluate_with_key(&parse_selector(sel).unwrap(), pkg, "", &graph, &all)
        };

        let mut complete = default_analysis();
        complete.source.eval = true;
        complete.source.network = true;
        complete.meta.url_domains = vec!["api.github.com".into(), "cdn.evil.test".into()];
        complete.meta.test_only_tags = vec!["eval".into()];

        let pkg_complete = PackageContext {
            name: "sample",
            version: "1.0.0",
            analysis: Some(&complete),
            ..Default::default()
        };
        assert_eq!(
            eval(r#":domain("*.evil.test")"#, &pkg_complete),
            Truth::True
        );
        assert_eq!(
            eval(r#":domain("*.other.test")"#, &pkg_complete),
            Truth::False
        );
        assert_eq!(eval(":eval:test-only(eval)", &pkg_complete), Truth::True);
        assert_eq!(
            eval(":eval:not(:test-only(eval))", &pkg_complete),
            Truth::False
        );
        assert_eq!(
            eval(":network:not(:test-only(network))", &pkg_complete),
            Truth::True
        );

        // When analysis is incomplete, negative domain/test-only checks stay Unknown,
        // except a tag already confirmed outside tests is definitely not test-only.
        let mut incomplete = complete.clone();
        incomplete.meta.unparsed_files = 1;
        let pkg_incomplete = PackageContext {
            name: "sample",
            version: "1.0.0",
            analysis: Some(&incomplete),
            ..Default::default()
        };
        assert_eq!(
            eval(r#":domain("*.evil.test")"#, &pkg_incomplete),
            Truth::True
        );
        assert_eq!(
            eval(r#":domain("*.other.test")"#, &pkg_incomplete),
            Truth::Unknown
        );
        assert_eq!(eval(":test-only(eval)", &pkg_incomplete), Truth::Unknown);
        assert_eq!(eval(":test-only(network)", &pkg_incomplete), Truth::False);
    }

    #[test]
    fn skills_capability_allowlist_rejects_new_attribute_scope_lockfile_and_trust_selectors() {
        let skills_allowed = QueryCapabilities::IDENTITY
            .union(QueryCapabilities::BEHAVIORAL)
            .union(QueryCapabilities::SKILLS)
            .union(QueryCapabilities::SECURITY_VERDICT)
            .union(QueryCapabilities::DEPENDENCY_GRAPH)
            .union(QueryCapabilities::ROOT)
            .union(QueryCapabilities::WORKSPACE_ROOT);

        for rejected in [
            r#"[name^="foo"]"#,
            r#"[license="MIT"]"#,
            ":semver(\"^1.0.0\")",
            ":prod",
            ":dev",
            ":patched",
            ":provenance",
            ":trusted",
            ":script(postinstall)",
            ":age(<7d)",
            ":size(>1MB)",
        ] {
            let selector = parse_selector(rejected).unwrap();
            assert!(
                selector
                    .first_unsupported_capability(skills_allowed)
                    .is_some(),
                "`{rejected}` must be rejected by skills capability allowlist"
            );
        }
    }

    #[test]
    fn glob_matcher_backtracks_when_text_contains_literal_asterisk() {
        assert!(glob_match_ascii_ci("*x", "*yx"));
        assert!(glob_match_ascii_ci("a*b", "a*xxb"));
        assert!(!glob_match_ascii_ci("*x", "*yy"));
    }

    #[test]
    fn non_semver_package_version_returns_unknown_for_semver_and_its_negation() {
        let pkg = PackageContext {
            name: "local-pkg",
            version: "workspace:*",
            ..Default::default()
        };
        let empty_graph = DepGraph::empty();
        let empty_all = HashMap::new();
        let sel = parse_selector(r#":semver("^1.0.0")"#).unwrap();
        let neg = parse_selector(r#":not(:semver("^1.0.0"))"#).unwrap();
        assert_eq!(
            evaluate_with_key(&sel, &pkg, "", &empty_graph, &empty_all),
            Truth::Unknown
        );
        assert_eq!(
            evaluate_with_key(&neg, &pkg, "", &empty_graph, &empty_all),
            Truth::Unknown
        );
    }

    #[test]
    fn negated_platform_tokens_respect_libc_uncertainty_and_exclusion_semantics() {
        let linux_only = vec!["linux".to_string()];
        let uncertain_lf = PackageLockfileFacts {
            platform: Some(PackagePlatformFacts {
                os: &linux_only,
                cpu: &[],
                libc: &[],
                libc_uncertain: true,
            }),
            ..Default::default()
        };
        let pkg = PackageContext {
            name: "native-linux",
            version: "1.0.0",
            lockfile: Some(&uncertain_lf),
            ..Default::default()
        };
        let empty_graph = DepGraph::empty();
        let empty_all = HashMap::new();

        for selector in [
            ":platform(!musl)",
            ":not(:platform(!musl))",
            ":platform(!glibc)",
        ] {
            let parsed = parse_selector(selector).unwrap();
            assert_eq!(
                evaluate_with_key(&parsed, &pkg, "", &empty_graph, &empty_all),
                Truth::Unknown,
                "`{selector}` must stay Unknown when libc is uncertain"
            );
        }
        let not_win = parse_selector(":platform(!win32)").unwrap();
        assert_eq!(
            evaluate_with_key(&not_win, &pkg, "", &empty_graph, &empty_all),
            Truth::True
        );
        let not_linux = parse_selector(":platform(!linux)").unwrap();
        assert_eq!(
            evaluate_with_key(&not_linux, &pkg, "", &empty_graph, &empty_all),
            Truth::False
        );
    }

    #[test]
    fn pnpm_snapshot_keys_preserve_peer_qualified_edges_and_uncertain_root_deps_stay_unknown() {
        let consumer_deps = vec![("plugin".into(), "1.0.0(react@18.0.0)".into())];
        let entries = vec![
            DepGraphEntry {
                name: "consumer",
                version: "1.0.0",
                path: "node_modules/consumer",
                dependencies: &consumer_deps,
            },
            DepGraphEntry {
                name: "plugin",
                version: "1.0.0",
                path: "node_modules/plugin#1",
                dependencies: &[],
            },
            DepGraphEntry {
                name: "plugin",
                version: "1.0.0",
                path: "node_modules/plugin#2",
                dependencies: &[],
            },
        ];
        let snapshot_keys = vec![
            Some("consumer@1.0.0"),
            Some("plugin@1.0.0(react@18.0.0)"),
            Some("plugin@1.0.0(react@17.0.0)"),
        ];
        let root_names: HashSet<String> = ["consumer".into()].into_iter().collect();
        let mut graph =
            DepGraph::from_instances_with_snapshot_keys(&entries, &snapshot_keys, &root_names);
        graph.set_uncertain_root_deps(
            ["node_modules/plugin#1", "node_modules/plugin#2"]
                .into_iter()
                .collect(),
        );

        let mut all = HashMap::new();
        for entry in &entries {
            all.insert(
                entry.path,
                PackageContext {
                    name: entry.name,
                    version: entry.version,
                    path: entry.path,
                    ..Default::default()
                },
            );
        }

        let child_sel = parse_selector("#consumer > #plugin").unwrap();
        assert_eq!(
            evaluate_with_key(
                &child_sel,
                &all["node_modules/plugin#1"],
                "node_modules/plugin#1",
                &graph,
                &all,
            ),
            Truth::True
        );
        assert_eq!(
            evaluate_with_key(
                &child_sel,
                &all["node_modules/plugin#2"],
                "node_modules/plugin#2",
                &graph,
                &all,
            ),
            Truth::False
        );

        let root_sel = parse_selector(":root > #plugin").unwrap();
        let not_root_sel = parse_selector(":not(:root > #plugin)").unwrap();
        assert_eq!(
            evaluate_with_key(
                &root_sel,
                &all["node_modules/plugin#1"],
                "node_modules/plugin#1",
                &graph,
                &all,
            ),
            Truth::Unknown
        );
        assert_eq!(
            evaluate_with_key(
                &not_root_sel,
                &all["node_modules/plugin#1"],
                "node_modules/plugin#1",
                &graph,
                &all,
            ),
            Truth::Unknown
        );

        // Missing peer-qualified pnpm target must not fall back to an unrelated peer instance.
        let missing_peer_deps = vec![("plugin".into(), "1.0.0(react@19.0.0)".into())];
        let entries_missing = vec![
            DepGraphEntry {
                name: "consumer",
                version: "1.0.0",
                path: "node_modules/consumer",
                dependencies: &missing_peer_deps,
            },
            DepGraphEntry {
                name: "plugin",
                version: "1.0.0",
                path: "node_modules/plugin#1",
                dependencies: &[],
            },
        ];
        let snap_missing = vec![Some("consumer@1.0.0"), Some("plugin@1.0.0(react@18.0.0)")];
        let graph_missing = DepGraph::from_instances_with_snapshot_keys(
            &entries_missing,
            &snap_missing,
            &root_names,
        );
        assert!(
            graph_missing
                .direct_deps("node_modules/consumer")
                .is_empty()
        );

        // `os: ["any"]` is unrestricted for `:platform`, `:platform(linux)`, and `:platform(!linux)`.
        let any_os = vec!["any".to_string()];
        let any_lf = PackageLockfileFacts {
            platform: Some(PackagePlatformFacts {
                os: &any_os,
                cpu: &[],
                libc: &[],
                libc_uncertain: false,
            }),
            ..Default::default()
        };
        let any_pkg = PackageContext {
            name: "any-os-pkg",
            version: "1.0.0",
            lockfile: Some(&any_lf),
            ..Default::default()
        };
        let empty_graph = DepGraph::empty();
        let empty_all = HashMap::new();
        for selector in [":platform", ":platform(linux)", ":platform(!linux)"] {
            let parsed = parse_selector(selector).unwrap();
            assert_eq!(
                evaluate_with_key(&parsed, &any_pkg, "", &empty_graph, &empty_all),
                Truth::False,
                "`{selector}` must be False for unrestricted os: [\"any\"]"
            );
        }
    }

    #[test]
    fn descendant_has_and_depends_on_handle_cycles_diamonds_and_uncertain_edges() {
        // Graph: root -> a -> b -> c, b -> d -> c, and cycle c -> b (b <-> c).
        // Also root -> u (uncertain_installs) -> z.
        let deps_a = vec![("b".into(), "1.0.0".into())];
        let deps_b = vec![("c".into(), "1.0.0".into()), ("d".into(), "1.0.0".into())];
        let deps_c = vec![("b".into(), "1.0.0".into())];
        let deps_d = vec![("c".into(), "1.0.0".into())];
        let deps_u = vec![("z".into(), "1.0.0".into())];
        let entries = vec![
            DepGraphEntry {
                name: "a",
                version: "1.0.0",
                path: "node_modules/a",
                dependencies: &deps_a,
            },
            DepGraphEntry {
                name: "b",
                version: "1.0.0",
                path: "node_modules/b",
                dependencies: &deps_b,
            },
            DepGraphEntry {
                name: "c",
                version: "1.0.0",
                path: "node_modules/c",
                dependencies: &deps_c,
            },
            DepGraphEntry {
                name: "d",
                version: "1.0.0",
                path: "node_modules/d",
                dependencies: &deps_d,
            },
            DepGraphEntry {
                name: "u",
                version: "1.0.0",
                path: "node_modules/u",
                dependencies: &deps_u,
            },
            DepGraphEntry {
                name: "z",
                version: "1.0.0",
                path: "node_modules/z",
                dependencies: &[],
            },
        ];
        let roots: HashSet<String> = ["a".into(), "u".into()].into_iter().collect();
        let mut graph = DepGraph::from_instances(&entries, &roots);
        graph.set_uncertain_installs(["node_modules/u"].into_iter().collect());

        let eval_analysis = PackageAnalysis {
            version: 1,
            analyzed_at: "2026-01-01T00:00:00Z".into(),
            source: SourceTags {
                eval: true,
                ..Default::default()
            },
            supply_chain: SupplyChainTags::default(),
            manifest: ManifestTags::default(),
            meta: AnalysisMeta::default(),
        };
        let clean_analysis = PackageAnalysis {
            version: 1,
            analyzed_at: "2026-01-01T00:00:00Z".into(),
            source: SourceTags::default(),
            supply_chain: SupplyChainTags::default(),
            manifest: ManifestTags::default(),
            meta: AnalysisMeta::default(),
        };
        let all: HashMap<&str, PackageContext<'_>> = [
            (
                "node_modules/a",
                PackageContext {
                    name: "a",
                    version: "1.0.0",
                    path: "node_modules/a",
                    analysis: Some(&clean_analysis),
                    ..Default::default()
                },
            ),
            (
                "node_modules/b",
                PackageContext {
                    name: "b",
                    version: "1.0.0",
                    path: "node_modules/b",
                    analysis: Some(&clean_analysis),
                    ..Default::default()
                },
            ),
            (
                "node_modules/c",
                PackageContext {
                    name: "c",
                    version: "1.0.0",
                    path: "node_modules/c",
                    analysis: Some(&eval_analysis),
                    ..Default::default()
                },
            ),
            (
                "node_modules/d",
                PackageContext {
                    name: "d",
                    version: "1.0.0",
                    path: "node_modules/d",
                    analysis: Some(&clean_analysis),
                    ..Default::default()
                },
            ),
            (
                "node_modules/u",
                PackageContext {
                    name: "u",
                    version: "1.0.0",
                    path: "node_modules/u",
                    analysis: Some(&clean_analysis),
                    ..Default::default()
                },
            ),
            (
                "node_modules/z",
                PackageContext {
                    name: "z",
                    version: "1.0.0",
                    path: "node_modules/z",
                    analysis: Some(&eval_analysis),
                    ..Default::default()
                },
            ),
        ]
        .into_iter()
        .collect();

        // `>>` reaches `c` transitively from `a`, and does not infinite-loop on `b <-> c`.
        let desc = parse_selector("#a >> :eval").unwrap();
        assert_eq!(desc.to_string(), "#a >> :eval");
        assert_eq!(
            evaluate_with_key(
                &desc,
                &all["node_modules/c"],
                "node_modules/c",
                &graph,
                &all
            ),
            Truth::True
        );
        assert_eq!(
            evaluate_with_key(
                &desc,
                &all["node_modules/a"],
                "node_modules/a",
                &graph,
                &all
            ),
            Truth::False
        );

        // `:root >> :eval` is True for `c` (certain path root->a->b->c) and Unknown for `z` (uncertain parent `u`).
        let root_desc = parse_selector(":root >> :eval").unwrap();
        assert_eq!(
            evaluate_with_key(
                &root_desc,
                &all["node_modules/c"],
                "node_modules/c",
                &graph,
                &all
            ),
            Truth::True
        );
        assert_eq!(
            evaluate_with_key(
                &root_desc,
                &all["node_modules/z"],
                "node_modules/z",
                &graph,
                &all
            ),
            Truth::Unknown
        );

        // `:has(:eval)` matches direct parents `b`, `d`, `u`, but NOT `a` (2 hops away).
        let has_eval = parse_selector(":has(:eval)").unwrap();
        assert_eq!(has_eval.to_string(), ":has(:eval)");
        assert_eq!(
            evaluate_with_key(
                &has_eval,
                &all["node_modules/b"],
                "node_modules/b",
                &graph,
                &all
            ),
            Truth::True
        );
        assert_eq!(
            evaluate_with_key(
                &has_eval,
                &all["node_modules/d"],
                "node_modules/d",
                &graph,
                &all
            ),
            Truth::True
        );
        assert_eq!(
            evaluate_with_key(
                &has_eval,
                &all["node_modules/a"],
                "node_modules/a",
                &graph,
                &all
            ),
            Truth::False
        );

        // `:depends-on(:eval)` matches `a`, `b`, `d`, `u`, AND `c` (because of cycle `c -> b -> c`), NOT `z`.
        let dep_eval = parse_selector(":depends-on(:eval)").unwrap();
        assert_eq!(dep_eval.to_string(), ":depends-on(:eval)");
        for key in [
            "node_modules/a",
            "node_modules/b",
            "node_modules/c",
            "node_modules/d",
            "node_modules/u",
        ] {
            assert_eq!(
                evaluate_with_key(&dep_eval, &all[key], key, &graph, &all),
                Truth::True,
                "expected :depends-on(:eval) to be True for {key}"
            );
        }
        assert_eq!(
            evaluate_with_key(
                &dep_eval,
                &all["node_modules/z"],
                "node_modules/z",
                &graph,
                &all
            ),
            Truth::False
        );

        // RootPathTree computes deterministic shortest path `root -> a -> b -> c` (3 hops, not `a -> b -> d -> c`).
        let tree = RootPathTree::build(&graph);
        assert_eq!(
            tree.shortest_path("node_modules/c"),
            Some((
                RootOrigin::Root,
                vec!["node_modules/a", "node_modules/b", "node_modules/c"]
            ))
        );
    }

    #[test]
    fn graph_table_promotion_matches_single_source_bfs_across_chain() {
        // Chain of 24 packages (> GRAPH_TABLE_PROMOTION_THRESHOLD = 16) with an uncertain link
        // in the middle so both single-source BFS and promoted O(V+E) table are exercised.
        let count = 24usize;
        let names: Vec<String> = (0..count).map(|i| format!("pkg{i}")).collect();
        let paths: Vec<String> = (0..count).map(|i| format!("node_modules/pkg{i}")).collect();
        let deps: Vec<Vec<(String, String)>> = (0..count)
            .map(|i| {
                if i + 1 < count {
                    vec![(names[i + 1].clone(), "1.0.0".into())]
                } else {
                    Vec::new()
                }
            })
            .collect();
        let entries: Vec<DepGraphEntry<'_>> = (0..count)
            .map(|i| DepGraphEntry {
                name: &names[i],
                version: "1.0.0",
                path: &paths[i],
                dependencies: &deps[i],
            })
            .collect();
        let roots: HashSet<String> = ["pkg0".into()].into_iter().collect();
        let mut graph = DepGraph::from_instances(&entries, &roots);
        graph.set_uncertain_installs([paths[12].as_str()].into_iter().collect());

        let all: HashMap<&str, PackageContext<'_>> = (0..count)
            .map(|i| {
                (
                    paths[i].as_str(),
                    PackageContext {
                        name: &names[i],
                        version: "1.0.0",
                        path: &paths[i],
                        ..Default::default()
                    },
                )
            })
            .collect();

        let ancestor_sel = parse_selector("#pkg0 >> *").unwrap();
        let dep_sel = parse_selector(":depends-on(#pkg23)").unwrap();
        let mut cache = EvalCache::new();

        for (i, path) in paths.iter().enumerate() {
            let key = path.as_str();
            let cached_anc =
                evaluate_with_cache(&ancestor_sel, &all[key], key, &graph, &all, &mut cache);
            let fresh_anc = evaluate_with_key(&ancestor_sel, &all[key], key, &graph, &all);
            assert_eq!(cached_anc, fresh_anc, "ancestor mismatch at index {i}");

            let cached_dep =
                evaluate_with_cache(&dep_sel, &all[key], key, &graph, &all, &mut cache);
            let fresh_dep = evaluate_with_key(&dep_sel, &all[key], key, &graph, &all);
            assert_eq!(cached_dep, fresh_dep, "depends-on mismatch at index {i}");
        }
        // Verify exact uncertainty boundary:
        // For `#pkg0 >> *`: pkg1..=pkg12 are True (pkg12 itself isn't an ancestor of pkg12), pkg13..=pkg23 are Unknown.
        assert_eq!(
            evaluate_with_cache(
                &ancestor_sel,
                &all[paths[12].as_str()],
                &paths[12],
                &graph,
                &all,
                &mut cache
            ),
            Truth::True
        );
        assert_eq!(
            evaluate_with_cache(
                &ancestor_sel,
                &all[paths[13].as_str()],
                &paths[13],
                &graph,
                &all,
                &mut cache
            ),
            Truth::Unknown
        );
        // For `:depends-on(#pkg23)`: pkg12..=pkg22 are True, pkg0..=pkg11 are Unknown (go through pkg12).
        assert_eq!(
            evaluate_with_cache(
                &dep_sel,
                &all[paths[12].as_str()],
                &paths[12],
                &graph,
                &all,
                &mut cache
            ),
            Truth::True
        );
        assert_eq!(
            evaluate_with_cache(
                &dep_sel,
                &all[paths[11].as_str()],
                &paths[11],
                &graph,
                &all,
                &mut cache
            ),
            Truth::Unknown
        );
    }

    #[test]
    fn diff_inventory_and_overridden_selectors_parse_round_trip_and_respect_three_valued_logic() {
        for expr in [
            ":added",
            ":changed",
            ":changed(version, integrity, provenance)",
            ":changed(source, patch, dependencies)",
            ":overridden",
            ":missing",
            ":platform-skipped",
        ] {
            let parsed = parse_selector(expr).unwrap();
            let canonical = parsed.to_string();
            let reparsed = parse_selector(&canonical).unwrap();
            assert_eq!(parsed, reparsed, "canonical round-trip failed for {expr}");
        }

        assert!(
            parse_selector(":added")
                .unwrap()
                .capabilities()
                .contains(QueryCapabilities::DIFF)
        );
        assert!(
            parse_selector(":missing")
                .unwrap()
                .capabilities()
                .contains(QueryCapabilities::INVENTORY)
        );
        assert!(
            parse_selector(":platform-skipped")
                .unwrap()
                .capabilities()
                .contains(QueryCapabilities::INVENTORY)
        );
        assert!(
            parse_selector(":overridden")
                .unwrap()
                .capabilities()
                .contains(QueryCapabilities::LOCKFILE_METADATA)
        );

        let diff_added = PackageDiffFacts {
            is_added: Some(true),
            any_changed: Some(false),
            version_changed: Some(false),
            integrity_changed: Some(false),
            provenance_changed: None,
            source_changed: Some(false),
            patch_changed: None,
            dependencies_changed: Some(false),
        };
        let diff_changed = PackageDiffFacts {
            is_added: Some(false),
            any_changed: Some(true),
            version_changed: Some(false),
            integrity_changed: Some(true),
            provenance_changed: None,
            source_changed: Some(false),
            patch_changed: Some(false),
            dependencies_changed: Some(false),
        };
        let inv_missing = PackageInventoryFacts {
            is_missing: Some(true),
            is_platform_skipped: Some(false),
        };
        let lockfile_overridden = PackageLockfileFacts {
            is_overridden: Some(true),
            ..Default::default()
        };
        let pkg_added = PackageContext {
            name: "new-pkg",
            version: "1.0.0",
            diff: Some(&diff_added),
            inventory: Some(&inv_missing),
            lockfile: Some(&lockfile_overridden),
            ..Default::default()
        };
        let pkg_changed = PackageContext {
            name: "old-pkg",
            version: "1.0.0",
            diff: Some(&diff_changed),
            ..Default::default()
        };
        let empty_graph = DepGraph::empty();
        let empty_all = HashMap::new();

        assert_eq!(
            evaluate_with_key(
                &parse_selector(":added").unwrap(),
                &pkg_added,
                "",
                &empty_graph,
                &empty_all
            ),
            Truth::True
        );
        assert_eq!(
            evaluate_with_key(
                &parse_selector(":changed").unwrap(),
                &pkg_added,
                "",
                &empty_graph,
                &empty_all
            ),
            Truth::False
        );
        assert_eq!(
            evaluate_with_key(
                &parse_selector(":changed(provenance)").unwrap(),
                &pkg_added,
                "",
                &empty_graph,
                &empty_all
            ),
            Truth::False
        );
        assert_eq!(
            evaluate_with_key(
                &parse_selector(":changed").unwrap(),
                &pkg_changed,
                "",
                &empty_graph,
                &empty_all
            ),
            Truth::True
        );
        assert_eq!(
            evaluate_with_key(
                &parse_selector(":changed(integrity)").unwrap(),
                &pkg_changed,
                "",
                &empty_graph,
                &empty_all
            ),
            Truth::True
        );
        assert_eq!(
            evaluate_with_key(
                &parse_selector(":changed(provenance)").unwrap(),
                &pkg_changed,
                "",
                &empty_graph,
                &empty_all
            ),
            Truth::Unknown
        );
        assert_eq!(
            evaluate_with_key(
                &parse_selector(":overridden").unwrap(),
                &pkg_added,
                "",
                &empty_graph,
                &empty_all
            ),
            Truth::True
        );
        assert_eq!(
            evaluate_with_key(
                &parse_selector(":missing").unwrap(),
                &pkg_added,
                "",
                &empty_graph,
                &empty_all
            ),
            Truth::True
        );
        assert_eq!(
            evaluate_with_key(
                &parse_selector(":platform-skipped").unwrap(),
                &pkg_added,
                "",
                &empty_graph,
                &empty_all
            ),
            Truth::False
        );
        assert_eq!(
            evaluate_with_key(
                &parse_selector(":missing").unwrap(),
                &pkg_changed,
                "",
                &empty_graph,
                &empty_all
            ),
            Truth::Unknown
        );
    }

    #[test]
    fn explain_with_cache_reports_matched_predicates_behavioral_tags_and_unknown_reasons() {
        let eval_analysis = PackageAnalysis {
            version: 1,
            analyzed_at: "2026-01-01T00:00:00Z".into(),
            source: SourceTags {
                eval: true,
                ..Default::default()
            },
            supply_chain: SupplyChainTags::default(),
            manifest: ManifestTags::default(),
            meta: AnalysisMeta::default(),
        };
        let scope = PackageScopeFacts {
            is_prod: Some(true),
            ..Default::default()
        };
        let pkg = PackageContext {
            name: "risky",
            version: "1.0.0",
            analysis: Some(&eval_analysis),
            scope: Some(&scope),
            ..Default::default()
        };
        let graph = DepGraph::empty();
        let all = HashMap::new();
        let mut cache = EvalCache::new();

        let sel = parse_selector(":prod:high").unwrap();
        let exp = explain_with_cache(&sel, &pkg, "", &graph, &all, &mut cache);
        assert_eq!(exp.truth, Truth::True);
        assert!(exp.matched_predicates.contains(&":prod".to_owned()));
        assert!(exp.matched_predicates.contains(&":high".to_owned()));
        assert!(exp.matched_predicates.contains(&":eval".to_owned()));
        assert_eq!(exp.matched_behavioral_tags, vec![PseudoClass::Eval]);
        assert!(exp.unknown_reasons.is_empty());

        let unknown_sel = parse_selector(":provenance").unwrap();
        let unknown_exp = explain_with_cache(&unknown_sel, &pkg, "", &graph, &all, &mut cache);
        assert_eq!(unknown_exp.truth, Truth::Unknown);
        assert!(!unknown_exp.unknown_reasons.is_empty());
        assert!(unknown_exp.unknown_reasons[0].contains(":provenance"));
    }

    #[test]
    fn root_path_tree_prefers_confirmed_paths_over_uncertain_roots_and_installs() {
        // Confirmed path: root -> a -> b -> target (3 hops)
        // Uncertain direct root: uncertain_root_deps contains `target` (1 hop)
        // Uncertain intermediate: root -> u (uncertain_installs) -> target (2 hops)
        let deps_a = vec![("b".into(), "1.0.0".into())];
        let deps_b = vec![("target".into(), "1.0.0".into())];
        let deps_u = vec![("target".into(), "1.0.0".into())];
        let entries = vec![
            DepGraphEntry {
                name: "a",
                version: "1.0.0",
                path: "node_modules/a",
                dependencies: &deps_a,
            },
            DepGraphEntry {
                name: "b",
                version: "1.0.0",
                path: "node_modules/b",
                dependencies: &deps_b,
            },
            DepGraphEntry {
                name: "u",
                version: "1.0.0",
                path: "node_modules/u",
                dependencies: &deps_u,
            },
            DepGraphEntry {
                name: "target",
                version: "1.0.0",
                path: "node_modules/target",
                dependencies: &[],
            },
        ];
        let roots: HashSet<String> = ["a".into(), "u".into()].into_iter().collect();
        let mut graph = DepGraph::from_instances(&entries, &roots);
        graph.set_uncertain_root_deps(["node_modules/target"].into_iter().collect());
        graph.set_uncertain_installs(["node_modules/u"].into_iter().collect());

        let tree = RootPathTree::build(&graph);
        assert_eq!(
            tree.shortest_path("node_modules/target"),
            Some((
                RootOrigin::Root,
                vec!["node_modules/a", "node_modules/b", "node_modules/target"]
            ))
        );
    }

    #[test]
    fn space_combinator_parses_as_descendant_while_contiguous_atoms_remain_and() {
        let space_desc = parse_selector("#express #qs").unwrap();
        let explicit_desc = parse_selector("#express >> #qs").unwrap();
        assert_eq!(space_desc, explicit_desc);

        let root_desc = parse_selector(":root :eval").unwrap();
        assert_eq!(root_desc, parse_selector(":root >> :eval").unwrap());

        let child = parse_selector("#express > #qs").unwrap();
        assert!(matches!(child, Selector::DirectChild { .. }));
        assert_eq!(child, parse_selector("#express>#qs").unwrap());

        let and_sel = parse_selector("#express:eval[license=MIT]").unwrap();
        assert!(matches!(and_sel, Selector::And(_)));

        let nested = parse_selector(":has(#a #b), #c  #d").unwrap();
        assert_eq!(nested, parse_selector(":has(#a >> #b), #c >> #d").unwrap());
    }

    #[test]
    fn size_selector_accepts_binary_unit_names() {
        let kib = SizeComparison::parse(">=2KiB").unwrap();
        assert_eq!(kib.bytes, 2 * 1024);
        assert_eq!(kib.unit, SizeUnit::Kilobytes);

        let mib = SizeComparison::parse(">10MiB").unwrap();
        assert_eq!(mib.bytes, 10 * 1024 * 1024);
        assert_eq!(mib.unit, SizeUnit::Megabytes);

        let gib = SizeComparison::parse("<=1GiB").unwrap();
        assert_eq!(gib.bytes, 1024 * 1024 * 1024);
        assert_eq!(gib.unit, SizeUnit::Gigabytes);

        assert!(parse_selector(":size(>512KiB)").is_ok());
        assert!(parse_selector(":size(<=4MiB)").is_ok());
        assert!(parse_selector(":size(<1GiB)").is_ok());

        let err = SizeComparison::parse(">5TB").unwrap_err();
        assert!(
            err.contains("KiB") && err.contains("MiB") && err.contains("GiB"),
            "{err}"
        );
    }
}
