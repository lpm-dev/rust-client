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
use std::collections::{HashMap, HashSet};
use std::fmt;

/// Maximum nesting depth allowed in a parsed selector expression.
pub const MAX_SELECTOR_DEPTH: usize = 32;

/// Maximum AST nodes allowed in a single parsed selector expression.
pub const MAX_SELECTOR_NODES: usize = 256;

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

/// A parsed selector expression.
#[derive(Debug, Clone, PartialEq)]
pub enum Selector {
    /// Match a single pseudo-class (`:eval`, `:network`, etc.)
    PseudoClass(PseudoClass),
    /// Match a package by exact name (`#express`)
    Id(String),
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
        }
    }

    /// Return the first construct in DFS order whose required capabilities are
    /// not covered by `allowed`. Covers pseudo-classes as well as `:skill()`,
    /// `#id`, and `>` combinators so consumers fail closed on any missing
    /// capability.
    pub fn first_unsupported_capability(
        &self,
        allowed: QueryCapabilities,
    ) -> Option<UnsupportedSelector> {
        match self {
            Self::PseudoClass(class) => (!allowed.contains(class.capabilities()))
                .then_some(UnsupportedSelector::PseudoClass(*class)),
            Self::Id(_) => (!allowed.contains(QueryCapabilities::IDENTITY))
                .then_some(UnsupportedSelector::Feature("#id")),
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
            Self::Id(_) | Self::Skill(_) => None,
            Self::And(parts) | Self::Or(parts) | Self::Is(parts) => parts
                .iter()
                .find_map(|part| part.first_unsupported_pseudo_class(allowed)),
            Self::Not(inner) => inner.first_unsupported_pseudo_class(allowed),
            Self::DirectChild { parent, child } => parent
                .first_unsupported_pseudo_class(allowed)
                .or_else(|| child.first_unsupported_pseudo_class(allowed)),
        }
    }

    /// Nesting depth of this AST (`0` for leaf atoms).
    pub fn depth(&self) -> usize {
        match self {
            Self::PseudoClass(_) | Self::Id(_) | Self::Skill(_) => 0,
            Self::And(parts) if parts.is_empty() => 0,
            Self::And(parts) | Self::Or(parts) => parts.iter().map(Self::depth).max().unwrap_or(0),
            Self::Is(parts) => 1 + parts.iter().map(Self::depth).max().unwrap_or(0),
            Self::Not(inner) => 1 + inner.depth(),
            Self::DirectChild { parent, child } => 1 + parent.depth().max(child.depth()),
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
            Self::Not(inner) => inner.uses_pseudo_class(predicate),
            Self::DirectChild { parent, child } => {
                parent.uses_pseudo_class(predicate) || child.uses_pseudo_class(predicate)
            }
            Self::Id(_) | Self::Skill(_) => false,
        }
    }

    /// Return whether matching reads the skills a package ships.
    pub fn uses_skills(&self) -> bool {
        self.capabilities().contains(QueryCapabilities::SKILLS)
    }
}

/// Writes the selector in canonical form, which parses back to an equal
/// selector: `,` and `>` get single spaces, `:skill()` names are joined by
/// `, `, and an empty conjunction is `*`.
impl fmt::Display for Selector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PseudoClass(class) => formatter.write_str(class.display_name()),
            Self::Id(id) => write!(formatter, "#{id}"),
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
            Self::Medium => Severity::Medium,
            Self::Info => Severity::Info,
            // State/special have no severity
            Self::Built
            | Self::Deprecated
            | Self::Lpm
            | Self::Npm
            | Self::Skills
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
    /// `,` (OR separator)
    Comma,
    /// `>` (direct child combinator)
    Gt,
    /// `(` opening paren (inside :not)
    LParen,
    /// `)` closing paren
    RParen,
    /// `*` wildcard (matches any package)
    Star,
    /// A skill name inside `:skill(...)`
    Ident(String),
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

        if in_raw_args && is_skill_name_char(current) {
            let start_byte = byte_pos;
            let start_char = char_pos;
            while byte_pos < bytes.len() {
                let ch = input[byte_pos..].chars().next().unwrap();
                if !is_skill_name_char(ch) {
                    break;
                }
                byte_pos += ch.len_utf8();
                char_pos += 1;
            }
            push_token(
                &mut tokens,
                Token::Ident(input[start_byte..byte_pos].to_owned()),
                start_char,
                max_tokens,
            )?;
            continue;
        }

        match current {
            ' ' | '\t' => {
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
            ',' => {
                push_token(&mut tokens, Token::Comma, char_pos, max_tokens)?;
                byte_pos += 1;
                char_pos += 1;
            }
            '>' => {
                push_token(&mut tokens, Token::Gt, char_pos, max_tokens)?;
                byte_pos += 1;
                char_pos += 1;
            }
            '(' => {
                const {
                    assert!(MAX_SELECTOR_DEPTH < 63);
                }
                let is_raw = matches!(
                    tokens.last(),
                    Some((Token::Colon(name), _)) if name == "skill"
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

fn is_skill_name_char(character: char) -> bool {
    character.is_ascii_alphanumeric() || character == '-' || character == '_'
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

    /// Parse child combinator: `and_expr ('>' and_expr)*`
    fn parse_child(&mut self) -> Result<Selector, ParseError> {
        let mut left = self.parse_and()?;
        let mut chain_depth = 0usize;

        while matches!(self.peek(), Some(Token::Gt)) {
            let pos = self.position();
            self.advance();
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
            left = Selector::DirectChild {
                parent: Box::new(left),
                child: Box::new(right),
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
            Some(Token::Colon(_) | Token::Hash(_) | Token::Star)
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

    /// Parse an atom: pseudo-class, id, :not(), :is(), :skill(), or *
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
                if name == "skill" {
                    self.alloc_node(pos)?;
                    return self.parse_skill_arguments();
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

    /// Parse `(name, name...)` after `:skill`.
    fn parse_skill_arguments(&mut self) -> Result<Selector, ParseError> {
        self.expect(&Token::LParen)?;
        let mut names = Vec::new();
        loop {
            match self.advance() {
                Some((Token::Ident(name), position)) => {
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

/// Context for matching a package against selectors.
///
/// Contains all the data needed to evaluate any selector against a single package.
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
    /// Keys of the workspace root's direct dependencies (monorepo only).
    /// Empty when not in a workspace or when workspace root == invocation root.
    pub workspace_root_deps: HashSet<&'a str>,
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
            workspace_root_deps: HashSet::new(),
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
            workspace_root_deps: HashSet::new(),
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
            workspace_root_deps: HashSet::new(),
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
        // Build (name, version) → paths lookup.
        let mut nv_to_paths: HashMap<(&str, &str), Vec<&str>> = HashMap::new();

        for entry in entries {
            nv_to_paths
                .entry((entry.name, entry.version))
                .or_default()
                .push(entry.path);
        }

        let mut children: HashMap<&'a str, Vec<&'a str>> = HashMap::new();
        let mut parents: HashMap<&'a str, Vec<&'a str>> = HashMap::new();

        for entry in entries {
            let mut deps: Vec<&str> = Vec::new();
            for (dep_name, dep_ver) in entry.dependencies {
                if let Some(paths) = nv_to_paths.get(&(dep_name.as_str(), dep_ver.as_str())) {
                    // Resolve to the closest matching path (npm walk-up).
                    // A package at `node_modules/a` prefers
                    // `node_modules/a/node_modules/qs` over `node_modules/qs`.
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
            workspace_root_deps: HashSet::new(),
            uncertain_installs: HashSet::new(),
        }
    }

    /// Set workspace root dependencies (call after construction for monorepos).
    pub fn set_workspace_root_deps(&mut self, deps: HashSet<&'a str>) {
        self.workspace_root_deps = deps;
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

/// Memoization cache for parent evaluations across a fixed `(Selector, DepGraph,
/// all_packages)` session. Binding `'sel` prevents mutating or dropping the
/// selector while its node addresses live in the cache.
pub struct EvalCache<'sel, 'a> {
    parent_results: HashMap<(*const Selector, &'a str), Truth>,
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
            parent_results: HashMap::new(),
            _selector: std::marker::PhantomData,
        }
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
            } else {
                VirtualRootOutcome::NoMatch
            }
        }
        Selector::PseudoClass(PseudoClass::Root) => {
            if graph.root_deps.contains(graph_key) {
                VirtualRootOutcome::AnchoredMatch
            } else {
                VirtualRootOutcome::NoMatch
            }
        }
        Selector::Or(parts) | Selector::Is(parts) => {
            let mut saw_wildcard = false;
            for part in parts {
                match eval_virtual_root(part, graph_key, graph) {
                    VirtualRootOutcome::AnchoredMatch => return VirtualRootOutcome::AnchoredMatch,
                    VirtualRootOutcome::WildcardOnly => saw_wildcard = true,
                    VirtualRootOutcome::NoMatch => {}
                }
            }
            if saw_wildcard {
                VirtualRootOutcome::WildcardOnly
            } else {
                VirtualRootOutcome::NoMatch
            }
        }
        Selector::And(parts) => {
            let mut saw_anchor = false;
            for part in parts {
                match eval_virtual_root(part, graph_key, graph) {
                    VirtualRootOutcome::NoMatch => return VirtualRootOutcome::NoMatch,
                    VirtualRootOutcome::AnchoredMatch => saw_anchor = true,
                    VirtualRootOutcome::WildcardOnly => {}
                }
            }
            if saw_anchor {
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

fn evaluate_parent<'sel, 'a>(
    parent: &'sel Selector,
    graph_key: &str,
    graph: &DepGraph<'a>,
    all_packages: &HashMap<&'a str, PackageContext<'_>>,
    mut cache: Option<&mut EvalCache<'sel, 'a>>,
) -> Truth {
    if eval_virtual_root(parent, graph_key, graph) == VirtualRootOutcome::AnchoredMatch {
        return Truth::True;
    }
    if is_pure_virtual_root(parent) {
        return Truth::False;
    }

    let mut parent_truth = Truth::False;
    if let Some(parent_keys) = graph.parents.get(graph_key) {
        let selector_ptr = parent as *const Selector;
        for &parent_key in parent_keys {
            if let Some(parent_pkg) = all_packages.get(parent_key) {
                let mut truth = if let Some(cached) = cache
                    .as_deref()
                    .and_then(|c| c.parent_results.get(&(selector_ptr, parent_key)).copied())
                {
                    cached
                } else {
                    let computed = evaluate_inner(
                        parent,
                        parent_pkg,
                        parent_key,
                        graph,
                        all_packages,
                        cache.as_deref_mut(),
                    );
                    if let Some(c) = cache.as_deref_mut() {
                        c.parent_results
                            .insert((selector_ptr, parent_key), computed);
                    }
                    computed
                };
                if graph.uncertain_installs.contains(parent_key) {
                    truth = truth.and(Truth::Unknown);
                }
                parent_truth = parent_truth.or(truth);
                if parent_truth == Truth::True {
                    break;
                }
            }
        }
    }
    parent_truth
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

/// Evaluate a pseudo-class against a package's data.
fn evaluate_pseudo_class(pc: PseudoClass, pkg: &PackageContext<'_>) -> Truth {
    if pc.behavioral_policy().is_some() {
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
        }
    }

    fn empty_graph<'a>() -> DepGraph<'a> {
        DepGraph {
            key_mode: GraphKeyMode::Name,
            children: HashMap::new(),
            parents: HashMap::new(),
            root_deps: HashSet::new(),
            workspace_root_deps: HashSet::new(),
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
        };

        let mut root_deps = HashSet::new();
        root_deps.insert("express");

        let graph = DepGraph {
            key_mode: GraphKeyMode::Name,
            children: HashMap::new(),
            parents: HashMap::new(),
            root_deps,
            workspace_root_deps: HashSet::new(),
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
            workspace_root_deps: HashSet::new(),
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
            workspace_root_deps: HashSet::new(),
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
}
