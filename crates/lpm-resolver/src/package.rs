//! Package identity types for the resolver.
//!
//! PubGrub needs `P: Clone + Eq + Hash + Debug + Display`.
//!
//! Flat resolution uses simple package names.
//! Split retries add installation context so multi-version subtrees can coexist.

use std::fmt;

/// Package identity in the dependency resolver.
///
/// When `context` is None, this is a flat (shared) package — one version for everyone.
/// When `context` is Some, this is a split package — a specific version scoped to
/// the parent that required it. PubGrub treats these as separate packages.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum ResolverPackage {
    /// The root project being resolved.
    Root,

    /// An LPM package: `@lpm.dev/owner.name`
    Lpm {
        owner: String,
        name: String,
        /// If set, this is a split identity for multi-version resolution.
        /// Format: the parent's full Display identity (e.g. `"ajv"` for a
        /// flat parent or `"ajv[eslint]"` for an already-split parent).
        /// Using the full identity propagates splits downward so
        /// grandchildren of sibling splits stay distinct. See the provider
        /// split-retry logic for rationale.
        context: Option<String>,
    },

    /// An npm package: `react`, `@types/node`, etc.
    Npm {
        /// Full npm package name (may include scope).
        name: String,
        /// If set, this is a split identity for multi-version resolution.
        /// Format: the parent's full Display identity (e.g. `"ajv"` for a
        /// flat parent or `"ajv[eslint]"` for an already-split parent).
        /// Using the full identity propagates splits downward so
        /// grandchildren of sibling splits stay distinct. See the provider
        /// split-retry logic for rationale.
        context: Option<String>,
    },
}

impl ResolverPackage {
    /// Create an LPM package identifier.
    pub fn lpm(owner: &str, name: &str) -> Self {
        ResolverPackage::Lpm {
            owner: owner.to_string(),
            name: name.to_string(),
            context: None,
        }
    }

    /// Create an npm package identifier.
    pub fn npm(name: &str) -> Self {
        ResolverPackage::Npm {
            name: name.to_string(),
            context: None,
        }
    }

    /// Parse a dependency name from package.json into a ResolverPackage.
    ///
    /// `@lpm.dev/owner.name` → `Lpm { owner, name }`
    /// `react` or `@types/node` → `Npm { name }`
    pub fn from_dep_name(name: &str) -> Self {
        if let Some(rest) = name.strip_prefix("@lpm.dev/")
            && let Some(dot_pos) = rest.find('.')
        {
            return ResolverPackage::Lpm {
                owner: rest[..dot_pos].to_string(),
                name: rest[dot_pos + 1..].to_string(),
                context: None,
            };
        }
        ResolverPackage::Npm {
            name: name.to_string(),
            context: None,
        }
    }

    /// Keep independently named root aliases distinct in the PubGrub constraint map.
    pub(crate) fn from_root_dependency(local_name: &str, target: &str) -> Self {
        let package = Self::from_dep_name(target);
        if local_name == target {
            package
        } else {
            package.with_context(&format!("<root>:{local_name}"))
        }
    }

    /// Preserve alias slots within a parent, independently of conflict splitting.
    pub(crate) fn from_transitive_dependency(
        parent: &Self,
        parent_version: &crate::npm_version::NpmVersion,
        local_name: &str,
        target: &str,
        split: bool,
    ) -> Self {
        let package = Self::from_dep_name(target);
        if local_name != target {
            package.with_context(&format!(
                "{}@{parent_version}:alias:{local_name}",
                parent.canonical_name()
            ))
        } else if split {
            package.with_context(&parent.to_string())
        } else {
            package
        }
    }

    /// Create a context-scoped copy of this package for multi-version splitting.
    /// `ms` with context `"debug"` becomes a separate package from `ms` with context `"send"`.
    pub fn with_context(&self, ctx: &str) -> Self {
        match self {
            ResolverPackage::Root => ResolverPackage::Root,
            ResolverPackage::Lpm { owner, name, .. } => ResolverPackage::Lpm {
                owner: owner.clone(),
                name: name.clone(),
                context: Some(ctx.to_string()),
            },
            ResolverPackage::Npm { name, .. } => ResolverPackage::Npm {
                name: name.clone(),
                context: Some(ctx.to_string()),
            },
        }
    }

    /// Get the canonical package name (without context).
    pub fn canonical_name(&self) -> String {
        self.as_canonical_cow().into_owned()
    }

    /// Borrow the canonical package name without allocating for npm or root packages.
    pub fn as_canonical_cow(&self) -> std::borrow::Cow<'_, str> {
        match self {
            ResolverPackage::Root => std::borrow::Cow::Borrowed("<root>"),
            ResolverPackage::Lpm { owner, name, .. } => {
                std::borrow::Cow::Owned(format!("@lpm.dev/{owner}.{name}"))
            }
            ResolverPackage::Npm { name, .. } => std::borrow::Cow::Borrowed(name.as_str()),
        }
    }

    /// Get the split context, if this package was scoped for multi-version resolution.
    pub fn context(&self) -> Option<&str> {
        match self {
            ResolverPackage::Root => None,
            ResolverPackage::Lpm { context, .. } => context.as_deref(),
            ResolverPackage::Npm { context, .. } => context.as_deref(),
        }
    }

    /// Whether this is the root package.
    pub fn is_root(&self) -> bool {
        matches!(self, ResolverPackage::Root)
    }

    /// Whether this is an LPM package (fetched from LPM registry).
    pub fn is_lpm(&self) -> bool {
        matches!(self, ResolverPackage::Lpm { .. })
    }

    /// Whether this is an npm package (fetched from npm registry or upstream proxy).
    pub fn is_npm(&self) -> bool {
        matches!(self, ResolverPackage::Npm { .. })
    }

    /// Whether this is a context-split (duplicate) package.
    pub fn is_split(&self) -> bool {
        match self {
            ResolverPackage::Root => false,
            ResolverPackage::Lpm { context, .. } => context.is_some(),
            ResolverPackage::Npm { context, .. } => context.is_some(),
        }
    }

    /// Whether `name`, a dependency name, names this package: equivalent to
    /// `CanonicalKey::from(self).is_named(name)` without allocating.
    #[inline]
    pub(crate) fn is_named(&self, name: &str) -> bool {
        match self {
            ResolverPackage::Root => false,
            ResolverPackage::Lpm {
                owner,
                name: package,
                ..
            } => name
                .strip_prefix("@lpm.dev/")
                .and_then(|rest| rest.split_once('.'))
                .is_some_and(|(declared_owner, declared_name)| {
                    declared_owner == owner && declared_name == package
                }),
            ResolverPackage::Npm { name: package, .. } => {
                package == name
                    && !name
                        .strip_prefix("@lpm.dev/")
                        .is_some_and(|rest| rest.contains('.'))
            }
        }
    }

    /// Compare two packages by their `Display` representation without allocating.
    #[inline]
    pub(crate) fn cmp_display(&self, other: &Self) -> std::cmp::Ordering {
        match (self, other) {
            (
                ResolverPackage::Npm {
                    name: a,
                    context: None,
                },
                ResolverPackage::Npm {
                    name: b,
                    context: None,
                },
            ) => a.cmp(b),
            _ => cmp_str_segments(self.display_segments(), other.display_segments()),
        }
    }

    #[inline]
    fn display_segments(&self) -> [&str; 7] {
        match self {
            ResolverPackage::Root => ["<root>", "", "", "", "", "", ""],
            ResolverPackage::Lpm {
                owner,
                name,
                context: None,
            } => ["@lpm.dev/", owner.as_str(), ".", name.as_str(), "", "", ""],
            ResolverPackage::Lpm {
                owner,
                name,
                context: Some(ctx),
            } => [
                "@lpm.dev/",
                owner.as_str(),
                ".",
                name.as_str(),
                "[",
                ctx.as_str(),
                "]",
            ],
            ResolverPackage::Npm {
                name,
                context: None,
            } => [name.as_str(), "", "", "", "", "", ""],
            ResolverPackage::Npm {
                name,
                context: Some(ctx),
            } => [name.as_str(), "[", ctx.as_str(), "]", "", "", ""],
        }
    }
}

fn cmp_str_segments(a: [&str; 7], b: [&str; 7]) -> std::cmp::Ordering {
    let mut ai = 0usize;
    let mut ao = 0usize;
    let mut bi = 0usize;
    let mut bo = 0usize;
    loop {
        while ai < a.len() && ao == a[ai].len() {
            ai += 1;
            ao = 0;
        }
        while bi < b.len() && bo == b[bi].len() {
            bi += 1;
            bo = 0;
        }
        match (ai < a.len(), bi < b.len()) {
            (false, false) => return std::cmp::Ordering::Equal,
            (false, true) => return std::cmp::Ordering::Less,
            (true, false) => return std::cmp::Ordering::Greater,
            (true, true) => {
                let ra = &a[ai].as_bytes()[ao..];
                let rb = &b[bi].as_bytes()[bo..];
                let common = ra.len().min(rb.len());
                match ra[..common].cmp(&rb[..common]) {
                    std::cmp::Ordering::Equal => {
                        ao += common;
                        bo += common;
                    }
                    ord => return ord,
                }
            }
        }
    }
}

/// Canonical, context-free identity of a package.
///
/// Context-free identity of a package — the shared metadata cache key.
///
/// Unlike [`ResolverPackage`], `CanonicalKey` has NO `context` field, so
/// `lodash` and `lodash[foo]` (a split retry of the same canonical package)
/// map to the same `CanonicalKey`.
///
/// ## Why this exists
///
/// The streaming BFS walker discovers packages by parsing manifest
/// `dependencies` maps — it only ever sees canonical names, never split
/// identities. If the shared cache or notify map were keyed by
/// `ResolverPackage` directly, split retries (`ResolverPackage::with_context`)
/// would produce distinct `Hash + Eq` identities from the walker's canonical
/// inserts, causing silent notify-miss + escape-hatch fetches on exactly the
/// split paths the resolver is designed to preserve.
///
/// Provider code **MUST** canonicalize (`CanonicalKey::from(&pkg)`) before
/// any cache read, notify lookup, or insert. Do not revert this type to
/// include a context field without re-benching and extending the split-
/// subtree regression tests.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum CanonicalKey {
    /// The root project being resolved.
    Root,

    /// An LPM package: `@lpm.dev/owner.name`
    Lpm { owner: String, name: String },

    /// An npm package: `react`, `@types/node`, etc.
    Npm { name: String },
}

impl From<&ResolverPackage> for CanonicalKey {
    /// Strip split context from a `ResolverPackage` to produce its canonical
    /// cache key. This is the ONLY way to construct a `CanonicalKey` from a
    /// resolver-side identity, and is the boundary that enforces
    /// context-free cache keying.
    fn from(pkg: &ResolverPackage) -> Self {
        match pkg {
            ResolverPackage::Root => CanonicalKey::Root,
            ResolverPackage::Lpm { owner, name, .. } => CanonicalKey::Lpm {
                owner: owner.clone(),
                name: name.clone(),
            },
            ResolverPackage::Npm { name, .. } => CanonicalKey::Npm { name: name.clone() },
        }
    }
}

impl CanonicalKey {
    /// Construct an Lpm canonical key.
    pub fn lpm(owner: &str, name: &str) -> Self {
        CanonicalKey::Lpm {
            owner: owner.to_string(),
            name: name.to_string(),
        }
    }

    /// Construct an Npm canonical key.
    pub fn npm(name: &str) -> Self {
        CanonicalKey::Npm {
            name: name.to_string(),
        }
    }

    /// Parse a dependency-map name (`@lpm.dev/owner.name` or `react`) into
    /// a canonical key. Mirrors [`ResolverPackage::from_dep_name`] but
    /// returns the context-free form — used by the BFS walker when it
    /// discovers new dependencies from parsed manifests.
    pub fn from_dep_name(name: &str) -> Self {
        if let Some(rest) = name.strip_prefix("@lpm.dev/")
            && let Some(dot_pos) = rest.find('.')
        {
            return CanonicalKey::Lpm {
                owner: rest[..dot_pos].to_string(),
                name: rest[dot_pos + 1..].to_string(),
            };
        }
        CanonicalKey::Npm {
            name: name.to_string(),
        }
    }

    /// Borrow the canonical package name without allocating for npm packages.
    #[inline]
    pub fn as_canonical_cow(&self) -> std::borrow::Cow<'_, str> {
        match self {
            CanonicalKey::Root => std::borrow::Cow::Borrowed("root"),
            CanonicalKey::Npm { name } => std::borrow::Cow::Borrowed(name.as_str()),
            CanonicalKey::Lpm { owner, name } => {
                std::borrow::Cow::Owned(format!("@lpm.dev/{owner}.{name}"))
            }
        }
    }

    /// Whether `name`, a dependency name, names this package: the same test as
    /// `*self == CanonicalKey::from_dep_name(name)`, without allocating.
    #[inline]
    pub(crate) fn is_named(&self, name: &str) -> bool {
        match self {
            CanonicalKey::Root => false,
            CanonicalKey::Lpm {
                owner,
                name: package,
            } => name
                .strip_prefix("@lpm.dev/")
                .and_then(|rest| rest.split_once('.'))
                .is_some_and(|(declared_owner, declared_name)| {
                    declared_owner == owner && declared_name == package
                }),
            CanonicalKey::Npm { name: package } => {
                package == name
                    && !name
                        .strip_prefix("@lpm.dev/")
                        .is_some_and(|rest| rest.contains('.'))
            }
        }
    }

    /// Compare two canonical keys by their `Display` representation without allocating.
    #[inline]
    pub(crate) fn cmp_display(&self, other: &Self) -> std::cmp::Ordering {
        match (self, other) {
            (CanonicalKey::Npm { name: a }, CanonicalKey::Npm { name: b }) => a.cmp(b),
            _ => cmp_str_segments(self.display_segments(), other.display_segments()),
        }
    }

    #[inline]
    fn display_segments(&self) -> [&str; 7] {
        match self {
            CanonicalKey::Root => ["<root>", "", "", "", "", "", ""],
            CanonicalKey::Lpm { owner, name } => {
                ["@lpm.dev/", owner.as_str(), ".", name.as_str(), "", "", ""]
            }
            CanonicalKey::Npm { name } => [name.as_str(), "", "", "", "", "", ""],
        }
    }
}

impl fmt::Display for CanonicalKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CanonicalKey::Root => write!(f, "<root>"),
            CanonicalKey::Lpm { owner, name } => write!(f, "@lpm.dev/{owner}.{name}"),
            CanonicalKey::Npm { name } => write!(f, "{name}"),
        }
    }
}

impl fmt::Display for ResolverPackage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ResolverPackage::Root => write!(f, "<root>"),
            ResolverPackage::Lpm {
                owner,
                name,
                context: None,
            } => write!(f, "@lpm.dev/{owner}.{name}"),
            ResolverPackage::Lpm {
                owner,
                name,
                context: Some(ctx),
            } => write!(f, "@lpm.dev/{owner}.{name}[{ctx}]"),
            ResolverPackage::Npm {
                name,
                context: None,
            } => write!(f, "{name}"),
            ResolverPackage::Npm {
                name,
                context: Some(ctx),
            } => write!(f, "{name}[{ctx}]"),
        }
    }
}

// PubGrub's `Package` trait is auto-implemented for types satisfying
// Clone + Eq + Hash + Debug + Display — our ResolverPackage satisfies all of these.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_lpm_dep_name() {
        let pkg = ResolverPackage::from_dep_name("@lpm.dev/neo.highlight");
        assert!(pkg.is_lpm());
        assert_eq!(pkg.to_string(), "@lpm.dev/neo.highlight");
    }

    #[test]
    fn from_npm_dep_name() {
        let pkg = ResolverPackage::from_dep_name("react");
        assert!(pkg.is_npm());
        assert_eq!(pkg.to_string(), "react");
    }

    #[test]
    fn from_scoped_npm_dep_name() {
        let pkg = ResolverPackage::from_dep_name("@types/node");
        assert!(pkg.is_npm());
        assert_eq!(pkg.to_string(), "@types/node");
    }

    #[test]
    fn root_display() {
        assert_eq!(ResolverPackage::Root.to_string(), "<root>");
    }

    // --- CanonicalKey ---

    #[test]
    fn canonical_key_strips_context_from_npm() {
        let flat = ResolverPackage::npm("lodash");
        let split = flat.with_context("debug");
        // Sanity: the two ResolverPackages are distinct Hash+Eq identities.
        assert_ne!(flat, split);
        // But their CanonicalKeys collapse to the same identity.
        assert_eq!(CanonicalKey::from(&flat), CanonicalKey::from(&split));
    }

    #[test]
    fn canonical_key_strips_context_from_lpm() {
        let flat = ResolverPackage::lpm("acme", "util");
        let split = flat.with_context("parent");
        assert_eq!(CanonicalKey::from(&flat), CanonicalKey::from(&split));
    }

    #[test]
    fn canonical_key_preserves_npm_vs_lpm_domain() {
        // An Lpm and an Npm package with coincidentally-similar names must
        // remain distinct canonical keys — the enum variant IS the domain.
        let npm = ResolverPackage::npm("acme");
        let lpm = ResolverPackage::lpm("acme", "acme");
        assert_ne!(CanonicalKey::from(&npm), CanonicalKey::from(&lpm));
    }

    #[test]
    fn canonical_key_is_named_exactly_when_the_name_parses_to_it() {
        let names = [
            "react",
            "@types/node",
            "@lpm.dev/neo.highlight",
            "@lpm.dev/neo.other",
            "@lpm.dev/other.highlight",
            "@lpm.dev/nodot",
            "neo.highlight",
            "",
        ];
        for key_name in names {
            let key = CanonicalKey::from_dep_name(key_name);
            for name in names {
                assert_eq!(
                    key.is_named(name),
                    key == CanonicalKey::from_dep_name(name),
                    "{key:?} named {name:?}"
                );
            }
        }
        assert!(!CanonicalKey::Root.is_named("<root>"));
    }

    #[test]
    fn canonical_key_from_dep_name_matches_resolver_package_parse() {
        // The walker uses CanonicalKey::from_dep_name; the provider goes
        // through ResolverPackage::from_dep_name. Both must produce
        // matching canonical keys for the same input.
        for name in ["react", "@types/node", "@lpm.dev/neo.highlight", "lodash"] {
            let via_walker = CanonicalKey::from_dep_name(name);
            let via_provider = CanonicalKey::from(&ResolverPackage::from_dep_name(name));
            assert_eq!(
                via_walker, via_provider,
                "canonicalization diverged for {name}: walker={via_walker:?}, provider={via_provider:?}"
            );
        }
    }

    #[test]
    fn canonical_key_root_passthrough() {
        assert_eq!(
            CanonicalKey::from(&ResolverPackage::Root),
            CanonicalKey::Root
        );
        assert_eq!(CanonicalKey::Root.to_string(), "<root>");
    }

    #[test]
    fn canonical_key_display_has_no_context_suffix() {
        // Split ResolverPackage displays as `ms[send]`; its CanonicalKey
        // must display as plain `ms` — otherwise the key is implicitly
        // carrying context via its string form.
        let pkg = ResolverPackage::npm("ms").with_context("send");
        assert_eq!(pkg.to_string(), "ms[send]");
        assert_eq!(CanonicalKey::from(&pkg).to_string(), "ms");
    }

    #[test]
    fn canonical_key_scoped_npm_round_trip() {
        let key = CanonicalKey::from_dep_name("@types/node");
        assert_eq!(key, CanonicalKey::npm("@types/node"));
        assert_eq!(key.to_string(), "@types/node");
    }

    #[test]
    fn canonical_key_lpm_round_trip() {
        let key = CanonicalKey::from_dep_name("@lpm.dev/neo.highlight");
        assert_eq!(key, CanonicalKey::lpm("neo", "highlight"));
        assert_eq!(key.to_string(), "@lpm.dev/neo.highlight");
    }

    #[test]
    fn canonical_key_usable_as_hashmap_key() {
        use std::collections::HashMap;
        let mut map: HashMap<CanonicalKey, &'static str> = HashMap::new();
        map.insert(CanonicalKey::npm("lodash"), "flat");
        // A split-context ResolverPackage must hit the SAME entry via its canonical key.
        let split = ResolverPackage::npm("lodash").with_context("parent");
        assert_eq!(map.get(&CanonicalKey::from(&split)), Some(&"flat"));
    }

    #[test]
    fn cmp_display_matches_formatted_ordering_across_all_package_and_canonical_variants() {
        let packages = vec![
            ResolverPackage::Root,
            ResolverPackage::npm("a"),
            ResolverPackage::npm("a").with_context("b"),
            ResolverPackage::npm("a").with_context("b[c]"),
            ResolverPackage::npm("a-b"),
            ResolverPackage::npm("a["),
            ResolverPackage::npm("@a/b"),
            ResolverPackage::npm("@lpm.dev/a"),
            ResolverPackage::lpm("a", "b"),
            ResolverPackage::lpm("a", "b").with_context("c"),
            ResolverPackage::lpm("a", "bc"),
            ResolverPackage::lpm("ab", "c"),
            ResolverPackage::npm("@lpm.dev/a.b"),
            ResolverPackage::npm("@types/node"),
            ResolverPackage::npm("@types/node").with_context("ts"),
        ];
        for left in &packages {
            for right in &packages {
                assert_eq!(
                    left.cmp_display(right),
                    left.to_string().cmp(&right.to_string()),
                    "ResolverPackage::cmp_display diverged for {left} vs {right}"
                );
            }
        }

        let canonicals = vec![
            CanonicalKey::Root,
            CanonicalKey::npm("a"),
            CanonicalKey::npm("a-b"),
            CanonicalKey::npm("@a/b"),
            CanonicalKey::npm("@lpm.dev/a"),
            CanonicalKey::lpm("a", "b"),
            CanonicalKey::lpm("a", "bc"),
            CanonicalKey::lpm("ab", "c"),
            CanonicalKey::npm("@lpm.dev/a.b"),
            CanonicalKey::npm("@types/node"),
        ];
        for left in &canonicals {
            for right in &canonicals {
                assert_eq!(
                    left.cmp_display(right),
                    left.to_string().cmp(&right.to_string()),
                    "CanonicalKey::cmp_display diverged for {left} vs {right}"
                );
            }
        }
    }
}
