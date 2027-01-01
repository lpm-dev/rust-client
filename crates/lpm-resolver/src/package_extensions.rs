use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::{Arc, OnceLock};

use ahash::AHashMap;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};

use crate::npm_version::NpmVersion;
use crate::package::CanonicalKey;
use crate::provider::{CachedPackageInfo, ManifestCore};
use crate::ranges::{NpmRange, parse_npm_alias};
use crate::specifier::exotic_subdep_kind;

const PACKAGE_EXTENSIONS_FINGERPRINT_SCHEMA: &[u8] = b"lpm-package-extensions-v1\x00";

/// Input specification for one `packageExtensions` selector key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackageExtensionInput {
    pub dependencies: BTreeMap<String, String>,
    pub optional_dependencies: BTreeMap<String, String>,
    pub peer_dependencies: BTreeMap<String, String>,
    pub peer_dependencies_meta_optional: BTreeMap<String, bool>,
    pub keep_existing_on_conflict: bool,
    pub lenient_dependencies: BTreeSet<String>,
    pub lenient_peer_dependencies: BTreeSet<String>,
}

impl PackageExtensionInput {
    pub fn is_empty(&self) -> bool {
        self.dependencies.is_empty()
            && self.optional_dependencies.is_empty()
            && self.peer_dependencies.is_empty()
            && self.peer_dependencies_meta_optional.is_empty()
    }
}

/// Errors raised when compiling `packageExtensions` rules for dependency resolution.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PackageExtensionError {
    #[error("invalid packageExtensions selector `{selector}`: {detail}")]
    InvalidSelector { selector: String, detail: String },

    #[error("invalid version range `{range}` in packageExtensions selector `{selector}`: {detail}")]
    InvalidSelectorRange {
        selector: String,
        range: String,
        detail: String,
    },

    #[error(
        "invalid {section} range `{range}` for `{dependency}` in packageExtensions `{selector}`: {detail}"
    )]
    InvalidDependencyRange {
        selector: String,
        section: &'static str,
        dependency: String,
        range: String,
        detail: String,
    },

    #[error(
        "packageExtensions `{selector}` cannot add {kind} dependency `{dependency}` in {section}; only registry version ranges and npm: aliases are supported"
    )]
    ExoticSubdependency {
        selector: String,
        section: &'static str,
        dependency: String,
        kind: &'static str,
    },

    #[error(
        "packageExtensions `{selector}` declares `{dependency}` in both `dependencies` and `optionalDependencies`"
    )]
    DuplicateOptionality {
        selector: String,
        dependency: String,
    },

    #[error(
        "packageExtensions `{selector}` declares `{dependency}` in both `{section}` and `peerDependencies`"
    )]
    ConflictingDependencyAndPeer {
        selector: String,
        section: &'static str,
        dependency: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CompiledPackageExtensionDep {
    pub(crate) name: String,
    pub(crate) range: String,
    pub(crate) alias: Option<String>,
    pub(crate) optional: bool,
    pub(crate) keep_existing_on_conflict: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CompiledPackageExtensionPeer {
    pub(crate) name: String,
    pub(crate) range: String,
    pub(crate) alias: Option<String>,
    pub(crate) keep_existing_on_conflict: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct CompiledPackageExtensionRule {
    pub(crate) selector: String,
    pub(crate) range: Option<NpmRange>,
    pub(crate) dependencies: Vec<CompiledPackageExtensionDep>,
    pub(crate) peer_dependencies: Vec<CompiledPackageExtensionPeer>,
    pub(crate) peer_dependencies_meta_optional: BTreeMap<String, bool>,
}

impl CompiledPackageExtensionRule {
    #[inline]
    pub(crate) fn matches_version(&self, version: &NpmVersion) -> bool {
        self.range
            .as_ref()
            .is_none_or(|range| range.satisfies(version))
    }
}

/// Compiled, immutable set of `packageExtensions` rules indexed by target [`CanonicalKey`].
#[derive(Debug, Default)]
pub struct PackageExtensionSet {
    rules_by_package: AHashMap<CanonicalKey, Vec<CompiledPackageExtensionRule>>,
    fingerprint: Option<String>,
}

impl PackageExtensionSet {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn empty_arc() -> Arc<Self> {
        static EMPTY: OnceLock<Arc<PackageExtensionSet>> = OnceLock::new();
        Arc::clone(EMPTY.get_or_init(|| Arc::new(Self::empty())))
    }

    pub fn compile(
        entries: &BTreeMap<String, PackageExtensionInput>,
    ) -> Result<Self, PackageExtensionError> {
        let mut rules_by_package: AHashMap<CanonicalKey, Vec<CompiledPackageExtensionRule>> =
            AHashMap::new();
        let mut hasher = Sha256::new();
        hasher.update(PACKAGE_EXTENSIONS_FINGERPRINT_SCHEMA);
        let mut has_non_empty = false;

        for (selector, input) in entries {
            let (pkg_name, selector_range_str) =
                split_extension_selector(selector).map_err(|detail| {
                    PackageExtensionError::InvalidSelector {
                        selector: selector.clone(),
                        detail,
                    }
                })?;

            let selector_range = match selector_range_str {
                Some(raw_range) => {
                    let parsed = NpmRange::parse(raw_range).map_err(|detail| {
                        PackageExtensionError::InvalidSelectorRange {
                            selector: selector.clone(),
                            range: raw_range.to_owned(),
                            detail,
                        }
                    })?;
                    if parsed.dist_tag().is_some() {
                        return Err(PackageExtensionError::InvalidSelectorRange {
                            selector: selector.clone(),
                            range: raw_range.to_owned(),
                            detail: "dist-tags are not supported in packageExtensions selectors; use a semver version or range".to_owned(),
                        });
                    }
                    Some(parsed)
                }
                None => None,
            };

            for dep_name in input.dependencies.keys() {
                if input.optional_dependencies.contains_key(dep_name) {
                    return Err(PackageExtensionError::DuplicateOptionality {
                        selector: selector.clone(),
                        dependency: dep_name.clone(),
                    });
                }
                if input.peer_dependencies.contains_key(dep_name) {
                    return Err(PackageExtensionError::ConflictingDependencyAndPeer {
                        selector: selector.clone(),
                        section: "dependencies",
                        dependency: dep_name.clone(),
                    });
                }
            }
            for dep_name in input.optional_dependencies.keys() {
                if input.peer_dependencies.contains_key(dep_name) {
                    return Err(PackageExtensionError::ConflictingDependencyAndPeer {
                        selector: selector.clone(),
                        section: "optionalDependencies",
                        dependency: dep_name.clone(),
                    });
                }
            }

            let mut dependencies =
                Vec::with_capacity(input.dependencies.len() + input.optional_dependencies.len());
            for (dep_name, raw_range) in &input.dependencies {
                let mut compiled =
                    compile_dep(selector, "dependencies", dep_name, raw_range, false)?;
                compiled.keep_existing_on_conflict = input.keep_existing_on_conflict
                    || input.lenient_dependencies.contains(dep_name);
                dependencies.push(compiled);
            }
            for (dep_name, raw_range) in &input.optional_dependencies {
                let mut compiled =
                    compile_dep(selector, "optionalDependencies", dep_name, raw_range, true)?;
                compiled.keep_existing_on_conflict = input.keep_existing_on_conflict
                    || input.lenient_dependencies.contains(dep_name);
                dependencies.push(compiled);
            }

            let mut peer_dependencies = Vec::with_capacity(input.peer_dependencies.len());
            for (peer_name, raw_range) in &input.peer_dependencies {
                let compiled =
                    compile_dep(selector, "peerDependencies", peer_name, raw_range, false)?;
                peer_dependencies.push(CompiledPackageExtensionPeer {
                    name: compiled.name,
                    range: compiled.range,
                    alias: compiled.alias,
                    keep_existing_on_conflict: input.keep_existing_on_conflict
                        || input.lenient_peer_dependencies.contains(peer_name),
                });
            }

            for peer_name in input.peer_dependencies_meta_optional.keys() {
                if !is_valid_package_name(peer_name) {
                    return Err(PackageExtensionError::InvalidSelector {
                        selector: selector.clone(),
                        detail: format!(
                            "invalid package name `{peer_name}` in `peerDependenciesMeta`"
                        ),
                    });
                }
            }

            if input.is_empty() {
                continue;
            }

            has_non_empty = true;
            update_rule_hash(&mut hasher, selector, input);

            let canonical = CanonicalKey::from_dep_name(pkg_name);
            rules_by_package
                .entry(canonical)
                .or_default()
                .push(CompiledPackageExtensionRule {
                    selector: selector.clone(),
                    range: selector_range,
                    dependencies,
                    peer_dependencies,
                    peer_dependencies_meta_optional: input.peer_dependencies_meta_optional.clone(),
                });
        }

        for rules in rules_by_package.values_mut() {
            rules.sort_by(|left, right| left.selector.cmp(&right.selector));
        }

        let fingerprint =
            has_non_empty.then(|| format!("sha256-{}", hex::encode(hasher.finalize())));

        Ok(Self {
            rules_by_package,
            fingerprint,
        })
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.rules_by_package.is_empty()
    }

    #[inline]
    pub fn fingerprint(&self) -> Option<&str> {
        self.fingerprint.as_deref()
    }

    #[inline]
    pub fn has_rules_for(&self, canonical: &CanonicalKey) -> bool {
        self.rules_by_package.contains_key(canonical)
    }

    #[inline]
    pub(crate) fn rules_for(
        &self,
        canonical: &CanonicalKey,
    ) -> Option<&[CompiledPackageExtensionRule]> {
        self.rules_by_package.get(canonical).map(Vec::as_slice)
    }

    #[inline]
    pub(crate) fn extends_dependency(
        &self,
        parent: &CanonicalKey,
        parent_version: &NpmVersion,
        dep_name: &str,
    ) -> bool {
        self.rules_for(parent).is_some_and(|rules| {
            rules.iter().any(|rule| {
                rule.matches_version(parent_version)
                    && rule.dependencies.iter().any(|dep| dep.name == dep_name)
            })
        })
    }

    /// Overlay matching `peerDependencies` and `peerDependenciesMeta.optional` onto a
    /// raw registry package manifest so lockfile peer replay matches fresh resolution.
    pub fn apply_to_peer_manifest(
        &self,
        package: &CanonicalKey,
        version: &NpmVersion,
        requirements: &mut BTreeMap<String, String>,
        optional_meta: &mut BTreeMap<String, bool>,
    ) {
        let Some(rules) = self.rules_for(package) else {
            return;
        };
        let matched: Vec<&CompiledPackageExtensionRule> = rules
            .iter()
            .filter(|rule| rule.matches_version(version))
            .collect();
        if matched.is_empty() {
            return;
        }
        for rule in &matched {
            for ext_peer in &rule.peer_dependencies {
                if !requirements.contains_key(&ext_peer.name) {
                    requirements.insert(
                        ext_peer.name.clone(),
                        match ext_peer.alias.as_deref() {
                            Some(target) => format!("npm:{target}@{}", ext_peer.range),
                            None => ext_peer.range.clone(),
                        },
                    );
                    // Newly introduced peers default to required regardless of any
                    // orphan `peerDependenciesMeta` entry in the raw manifest.
                    optional_meta.insert(ext_peer.name.clone(), false);
                }
            }
        }
        for rule in &matched {
            for (peer_name, &optional) in &rule.peer_dependencies_meta_optional {
                if requirements.contains_key(peer_name) {
                    optional_meta.insert(peer_name.clone(), optional);
                }
            }
        }
    }
}

struct CachedExtendedCore {
    base_core: Arc<ManifestCore>,
    workspace_versions: HashSet<NpmVersion>,
    extended_core: Option<Arc<ManifestCore>>,
    last_base: Arc<CachedPackageInfo>,
    last_result: Arc<CachedPackageInfo>,
}

type ExtendedManifestCache = AHashMap<CanonicalKey, CachedExtendedCore>;

/// Resolution-local overlay that memoizes extended [`CachedPackageInfo`]
/// instances without mutating [`crate::SharedCache`] or retaining cached
/// manifests past resolution completion.
pub(crate) struct ExtendedManifestOverlay {
    rules: Option<Arc<PackageExtensionSet>>,
    cache: Mutex<ExtendedManifestCache>,
}

impl ExtendedManifestOverlay {
    pub(crate) fn new(rules: Option<Arc<PackageExtensionSet>>) -> Self {
        let active_rules = rules.filter(|set| !set.is_empty());
        Self {
            rules: active_rules,
            cache: Mutex::new(AHashMap::new()),
        }
    }

    #[inline]
    pub(crate) fn apply(
        &self,
        canonical: &CanonicalKey,
        base: Arc<CachedPackageInfo>,
    ) -> Arc<CachedPackageInfo> {
        let Some(rules_set) = self.rules.as_ref() else {
            return base;
        };
        let Some(pkg_rules) = rules_set.rules_for(canonical) else {
            return base;
        };

        let base_core = base.core_arc();
        {
            let mut guard = self.cache.lock();
            if let Some(entry) = guard.get_mut(canonical) {
                if Arc::ptr_eq(&entry.last_base, &base) {
                    return Arc::clone(&entry.last_result);
                }
                if Arc::ptr_eq(&entry.base_core, base_core)
                    && entry.workspace_versions == base.workspace_versions
                {
                    let result = match entry.extended_core.as_ref() {
                        Some(core) => Arc::new(base.with_core(Arc::clone(core))),
                        None => Arc::clone(&base),
                    };
                    entry.last_base = base;
                    entry.last_result = Arc::clone(&result);
                    return result;
                }
            }
        }

        let extended_core = base.build_extended_core(canonical, pkg_rules);
        let result = match extended_core.as_ref() {
            Some(core) => Arc::new(base.with_core(Arc::clone(core))),
            None => Arc::clone(&base),
        };

        let mut guard = self.cache.lock();
        guard.insert(
            canonical.clone(),
            CachedExtendedCore {
                base_core: Arc::clone(base_core),
                workspace_versions: base.workspace_versions.clone(),
                extended_core,
                last_base: base,
                last_result: Arc::clone(&result),
            },
        );
        result
    }
}

fn compile_dep(
    selector: &str,
    section: &'static str,
    dep_name: &str,
    raw_range: &str,
    optional: bool,
) -> Result<CompiledPackageExtensionDep, PackageExtensionError> {
    if !is_valid_package_name(dep_name) {
        return Err(PackageExtensionError::InvalidSelector {
            selector: selector.to_owned(),
            detail: format!("invalid package name `{dep_name}` in `{section}`"),
        });
    }
    if raw_range.is_empty() || raw_range.trim().is_empty() {
        return Err(PackageExtensionError::InvalidDependencyRange {
            selector: selector.to_owned(),
            section,
            dependency: dep_name.to_owned(),
            range: raw_range.to_owned(),
            detail: "version range must not be empty".to_owned(),
        });
    }
    if raw_range.trim() != raw_range {
        return Err(PackageExtensionError::InvalidDependencyRange {
            selector: selector.to_owned(),
            section,
            dependency: dep_name.to_owned(),
            range: raw_range.to_owned(),
            detail: "version range has surrounding whitespace".to_owned(),
        });
    }

    if let Some(alias) = parse_npm_alias(raw_range) {
        if !is_valid_package_name(&alias.target) {
            return Err(PackageExtensionError::InvalidDependencyRange {
                selector: selector.to_owned(),
                section,
                dependency: dep_name.to_owned(),
                range: raw_range.to_owned(),
                detail: format!("invalid npm alias target `{}`", alias.target),
            });
        }
        if let Some(kind) = exotic_subdep_kind(&alias.range) {
            return Err(PackageExtensionError::ExoticSubdependency {
                selector: selector.to_owned(),
                section,
                dependency: dep_name.to_owned(),
                kind,
            });
        }
        NpmRange::parse_registry_spec(&alias.range).map_err(|detail| {
            PackageExtensionError::InvalidDependencyRange {
                selector: selector.to_owned(),
                section,
                dependency: dep_name.to_owned(),
                range: raw_range.to_owned(),
                detail,
            }
        })?;
        return Ok(CompiledPackageExtensionDep {
            name: dep_name.to_owned(),
            range: alias.range,
            alias: Some(alias.target),
            optional,
            keep_existing_on_conflict: false,
        });
    }

    if let Some(kind) = exotic_subdep_kind(raw_range) {
        return Err(PackageExtensionError::ExoticSubdependency {
            selector: selector.to_owned(),
            section,
            dependency: dep_name.to_owned(),
            kind,
        });
    }

    NpmRange::parse_registry_spec(raw_range).map_err(|detail| {
        PackageExtensionError::InvalidDependencyRange {
            selector: selector.to_owned(),
            section,
            dependency: dep_name.to_owned(),
            range: raw_range.to_owned(),
            detail,
        }
    })?;

    Ok(CompiledPackageExtensionDep {
        name: dep_name.to_owned(),
        range: raw_range.to_owned(),
        alias: None,
        optional,
        keep_existing_on_conflict: false,
    })
}

fn split_extension_selector(raw: &str) -> Result<(&str, Option<&str>), String> {
    if raw.is_empty() {
        return Err("selector is empty".to_owned());
    }
    if raw.trim() != raw {
        return Err("selector has surrounding whitespace".to_owned());
    }
    if raw.contains('\0') {
        return Err("selector contains a NUL byte".to_owned());
    }
    if raw == "<root>" {
        return Err("the resolver root cannot be targeted".to_owned());
    }

    let (name, range) = if let Some(rest) = raw.strip_prefix('@') {
        let Some(slash) = rest.find('/') else {
            return Err("invalid scoped package name".to_owned());
        };
        let after_slash = &raw[1 + slash + 1..];
        if let Some(at_offset) = after_slash.find('@') {
            let split = 1 + slash + 1 + at_offset;
            (&raw[..split], Some(&raw[split + 1..]))
        } else {
            (raw, None)
        }
    } else if let Some(at_pos) = raw.find('@') {
        (&raw[..at_pos], Some(&raw[at_pos + 1..]))
    } else {
        (raw, None)
    };

    if name.contains('>') {
        return Err(
            "path syntax (`>`) is not supported; use `<package>` or `<package>@<range>`".to_owned(),
        );
    }
    if !is_valid_package_name(name) {
        return Err(format!("invalid package name `{name}`"));
    }
    if let Some(range) = range {
        if range.is_empty() || range.trim().is_empty() {
            return Err("empty version range after `@`".to_owned());
        }
        if range.trim() != range {
            return Err("version range has surrounding whitespace".to_owned());
        }
    }
    Ok((name, range))
}

fn is_valid_package_name(name: &str) -> bool {
    if name.is_empty()
        || name.len() > 256
        || name.trim() != name
        || name.chars().any(char::is_whitespace)
        || name.contains('\0')
        || name.contains("..")
        || name.contains('\\')
    {
        return false;
    }
    if let Some(rest) = name.strip_prefix('@') {
        let Some((scope, pkg)) = rest.split_once('/') else {
            return false;
        };
        !scope.is_empty()
            && !pkg.is_empty()
            && !scope.contains(['/', '@'])
            && !pkg.contains(['/', '@'])
    } else {
        !name.contains(['/', '@'])
    }
}

fn update_rule_hash(hasher: &mut Sha256, selector: &str, input: &PackageExtensionInput) {
    hash_str(hasher, selector);
    hash_str_map(hasher, &input.dependencies);
    hash_str_map(hasher, &input.optional_dependencies);
    hash_str_map(hasher, &input.peer_dependencies);
    hasher.update((input.peer_dependencies_meta_optional.len() as u64).to_le_bytes());
    for (peer, optional) in &input.peer_dependencies_meta_optional {
        hash_str(hasher, peer);
        hasher.update([u8::from(*optional)]);
    }
    if input.keep_existing_on_conflict {
        hasher.update(b"\x01keep_existing");
    } else if !input.lenient_dependencies.is_empty() || !input.lenient_peer_dependencies.is_empty()
    {
        hasher.update(b"\x02keep_existing_keys");
        hasher.update((input.lenient_dependencies.len() as u64).to_le_bytes());
        for dep in &input.lenient_dependencies {
            hash_str(hasher, dep);
        }
        hasher.update((input.lenient_peer_dependencies.len() as u64).to_le_bytes());
        for peer in &input.lenient_peer_dependencies {
            hash_str(hasher, peer);
        }
    }
}

fn hash_str_map(hasher: &mut Sha256, map: &BTreeMap<String, String>) {
    hasher.update((map.len() as u64).to_le_bytes());
    for (key, value) in map {
        hash_str(hasher, key);
        hash_str(hasher, value);
    }
}

fn hash_str(hasher: &mut Sha256, value: &str) {
    hasher.update((value.len() as u64).to_le_bytes());
    hasher.update(value.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::ResolverPolicy;
    use crate::provider::{
        CachedDistInfo, ManifestDependency, ManifestPeerDependency, ManifestVersion,
    };

    fn sample_info() -> Arc<CachedPackageInfo> {
        Arc::new(CachedPackageInfo::from_manifest_versions(
            None,
            false,
            true,
            HashSet::new(),
            HashSet::new(),
            false,
            Some(NpmVersion::new(2, 0, 0)),
            vec![
                ManifestVersion {
                    version: NpmVersion::new(1, 0, 0),
                    dependencies: vec![ManifestDependency {
                        name: "existing".to_owned(),
                        range: "^1.0.0".to_owned(),
                        alias: None,
                        optional: false,
                        bundled: false,
                    }],
                    peer_dependencies: vec![ManifestPeerDependency {
                        name: "react".to_owned(),
                        range: "^18.0.0".to_owned(),
                        alias: None,
                        optional: false,
                    }],
                    node_engine: None,
                    platform: None,
                    dist: CachedDistInfo::default(),
                },
                ManifestVersion {
                    version: NpmVersion::new(2, 0, 0),
                    dependencies: vec![],
                    peer_dependencies: vec![ManifestPeerDependency {
                        name: "react".to_owned(),
                        range: "^18.0.0".to_owned(),
                        alias: None,
                        optional: false,
                    }],
                    node_engine: None,
                    platform: None,
                    dist: CachedDistInfo::default(),
                },
            ],
        ))
    }

    #[test]
    fn package_extension_set_rejects_exotic_subdeps_dist_tags_empty_ranges_and_paths() {
        let exotic = BTreeMap::from([(
            "foo".to_owned(),
            PackageExtensionInput {
                dependencies: BTreeMap::from([(
                    "evil".to_owned(),
                    "git+https://github.com/example/evil.git".to_owned(),
                )]),
                ..Default::default()
            },
        )]);
        assert!(matches!(
            PackageExtensionSet::compile(&exotic),
            Err(PackageExtensionError::ExoticSubdependency { .. })
        ));

        let tarball = BTreeMap::from([(
            "foo".to_owned(),
            PackageExtensionInput {
                optional_dependencies: BTreeMap::from([(
                    "evil".to_owned(),
                    "https://example.com/evil.tgz".to_owned(),
                )]),
                ..Default::default()
            },
        )]);
        assert!(matches!(
            PackageExtensionSet::compile(&tarball),
            Err(PackageExtensionError::ExoticSubdependency { .. })
        ));

        let dist_tag_selector = BTreeMap::from([(
            "foo@latest".to_owned(),
            PackageExtensionInput {
                dependencies: BTreeMap::from([("bar".to_owned(), "^1.0.0".to_owned())]),
                ..Default::default()
            },
        )]);
        assert!(matches!(
            PackageExtensionSet::compile(&dist_tag_selector),
            Err(PackageExtensionError::InvalidSelectorRange { .. })
        ));

        let empty_range = BTreeMap::from([(
            "foo".to_owned(),
            PackageExtensionInput {
                dependencies: BTreeMap::from([("bar".to_owned(), String::new())]),
                ..Default::default()
            },
        )]);
        assert!(matches!(
            PackageExtensionSet::compile(&empty_range),
            Err(PackageExtensionError::InvalidDependencyRange { .. })
        ));

        let path_key = BTreeMap::from([(
            "parent>child".to_owned(),
            PackageExtensionInput {
                dependencies: BTreeMap::from([("bar".to_owned(), "^1.0.0".to_owned())]),
                ..Default::default()
            },
        )]);
        assert!(matches!(
            PackageExtensionSet::compile(&path_key),
            Err(PackageExtensionError::InvalidSelector { .. })
        ));
    }

    #[test]
    fn extended_manifest_overlay_adds_deps_and_peer_meta_without_mutating_base_cache() {
        let base = sample_info();
        let pkg = CanonicalKey::from_dep_name("foo");
        let rules = Arc::new(
            PackageExtensionSet::compile(&BTreeMap::from([(
                "foo@^2.0.0".to_owned(),
                PackageExtensionInput {
                    dependencies: BTreeMap::from([
                        ("added".to_owned(), "^3.0.0".to_owned()),
                        ("aliased".to_owned(), "npm:real-pkg@^4.0.0".to_owned()),
                    ]),
                    peer_dependencies: BTreeMap::from([(
                        "react-dom".to_owned(),
                        ">=18".to_owned(),
                    )]),
                    peer_dependencies_meta_optional: BTreeMap::from([
                        ("react".to_owned(), true),
                        ("react-dom".to_owned(), true),
                    ]),
                    ..Default::default()
                },
            )]))
            .unwrap(),
        );
        let overlay = ExtendedManifestOverlay::new(Some(rules));
        let extended = overlay.apply(&pkg, Arc::clone(&base));

        // Base cache entry must remain completely unmodified.
        assert!(
            base.dependencies_of(&NpmVersion::new(2, 0, 0))
                .unwrap()
                .next()
                .is_none()
        );
        let base_v2_peers: Vec<_> = base
            .peer_dependencies_of(&NpmVersion::new(2, 0, 0))
            .unwrap()
            .collect();
        assert_eq!(base_v2_peers.len(), 1);
        assert!(!base_v2_peers[0].optional);

        // Extended entry has added deps + aliased dep + optional peers on 2.0.0, untouched 1.0.0.
        let ext_v2_deps: Vec<_> = extended
            .dependencies_of(&NpmVersion::new(2, 0, 0))
            .unwrap()
            .collect();
        assert_eq!(ext_v2_deps.len(), 2);
        assert_eq!(ext_v2_deps[0].name, "added");
        assert_eq!(ext_v2_deps[0].range, "^3.0.0");
        assert_eq!(ext_v2_deps[1].name, "aliased");
        assert_eq!(ext_v2_deps[1].alias, Some("real-pkg"));
        assert_eq!(ext_v2_deps[1].range, "^4.0.0");

        let ext_v2_peers: Vec<_> = extended
            .peer_dependencies_of(&NpmVersion::new(2, 0, 0))
            .unwrap()
            .collect();
        assert_eq!(ext_v2_peers.len(), 2);
        assert!(ext_v2_peers.iter().all(|peer| peer.optional));

        let ext_v1_deps: Vec<_> = extended
            .dependencies_of(&NpmVersion::new(1, 0, 0))
            .unwrap()
            .collect();
        assert_eq!(ext_v1_deps.len(), 1);
        assert_eq!(ext_v1_deps[0].name, "existing");

        // Second apply on a cloned CachedPackageInfo sharing the same core hits cache without rebuild.
        let hydrated_clone = Arc::new((*base).clone());
        let extended_again = overlay.apply(&pkg, hydrated_clone);
        assert!(Arc::ptr_eq(extended.core_arc(), extended_again.core_arc()));
    }

    #[test]
    fn package_extension_overlap_warns_and_preserves_manifest_entries_both_directions() {
        let base = sample_info();
        let pkg = CanonicalKey::from_dep_name("foo");

        // Overlapping existing dep range on v1 skips additively with a warning; additive on v2.
        let rules = Arc::new(
            PackageExtensionSet::compile(&BTreeMap::from([(
                "foo".to_owned(),
                PackageExtensionInput {
                    dependencies: BTreeMap::from([("existing".to_owned(), "^2.0.0".to_owned())]),
                    ..Default::default()
                },
            )]))
            .unwrap(),
        );
        let overlay = ExtendedManifestOverlay::new(Some(rules));
        let extended = overlay.apply(&pkg, Arc::clone(&base));
        assert!(
            extended
                .package_extension_conflict(&NpmVersion::new(1, 0, 0))
                .is_none(),
            "overlapping manifest dep should warn and keep existing range rather than fail"
        );
        let v1_warnings = extended.package_extension_warnings(&NpmVersion::new(1, 0, 0));
        assert_eq!(v1_warnings.len(), 1);
        assert!(v1_warnings[0].contains("lpm.overrides"));
        assert!(
            extended
                .package_extension_warnings(&NpmVersion::new(2, 0, 0))
                .is_empty(),
            "v2 does not declare `existing` so adding it must succeed without warning"
        );

        // Overlapping an existing peer with a dependency skips additively with a warning.
        let peer_replace = Arc::new(
            PackageExtensionSet::compile(&BTreeMap::from([(
                "foo".to_owned(),
                PackageExtensionInput {
                    dependencies: BTreeMap::from([("react".to_owned(), "^18.0.0".to_owned())]),
                    ..Default::default()
                },
            )]))
            .unwrap(),
        );
        let extended_peer_replace =
            ExtendedManifestOverlay::new(Some(peer_replace)).apply(&pkg, Arc::clone(&base));
        assert!(
            extended_peer_replace
                .package_extension_conflict(&NpmVersion::new(2, 0, 0))
                .is_none()
        );
        let peer_warnings =
            extended_peer_replace.package_extension_warnings(&NpmVersion::new(2, 0, 0));
        assert_eq!(peer_warnings.len(), 1);
        assert!(peer_warnings[0].contains("lpm.overrides"));

        // Overlapping an existing dependency with a peer skips additively with a warning.
        let dep_to_peer = Arc::new(
            PackageExtensionSet::compile(&BTreeMap::from([(
                "foo".to_owned(),
                PackageExtensionInput {
                    peer_dependencies: BTreeMap::from([(
                        "existing".to_owned(),
                        "^1.0.0".to_owned(),
                    )]),
                    ..Default::default()
                },
            )]))
            .unwrap(),
        );
        let extended_dep_to_peer =
            ExtendedManifestOverlay::new(Some(dep_to_peer)).apply(&pkg, base);
        assert!(
            extended_dep_to_peer
                .package_extension_conflict(&NpmVersion::new(1, 0, 0))
                .is_none()
        );
        let dep_warnings =
            extended_dep_to_peer.package_extension_warnings(&NpmVersion::new(1, 0, 0));
        assert_eq!(dep_warnings.len(), 1);
        assert!(dep_warnings[0].contains("lpm.overrides"));
    }

    #[test]
    fn workspace_resolution_key_separates_distinct_package_extensions() {
        let base = ResolverPolicy::default();
        let ext_a = Arc::new(
            PackageExtensionSet::compile(&BTreeMap::from([(
                "foo".to_owned(),
                PackageExtensionInput {
                    dependencies: BTreeMap::from([("bar".to_owned(), "^1.0.0".to_owned())]),
                    ..Default::default()
                },
            )]))
            .unwrap(),
        );
        let ext_b = Arc::new(
            PackageExtensionSet::compile(&BTreeMap::from([(
                "foo".to_owned(),
                PackageExtensionInput {
                    dependencies: BTreeMap::from([("bar".to_owned(), "^2.0.0".to_owned())]),
                    ..Default::default()
                },
            )]))
            .unwrap(),
        );
        let policy_a = base.clone().with_package_extensions(ext_a);
        let policy_b = base.clone().with_package_extensions(ext_b);
        assert_ne!(
            base.workspace_resolution_key(),
            policy_a.workspace_resolution_key()
        );
        assert_ne!(
            policy_a.workspace_resolution_key(),
            policy_b.workspace_resolution_key()
        );
    }

    #[test]
    fn compile_rejects_same_package_in_dependencies_and_peer_dependencies() {
        let dep_and_peer = PackageExtensionSet::compile(&BTreeMap::from([(
            "foo".to_owned(),
            PackageExtensionInput {
                dependencies: BTreeMap::from([("react".to_owned(), "^18.0.0".to_owned())]),
                peer_dependencies: BTreeMap::from([("react".to_owned(), "^18.0.0".to_owned())]),
                ..Default::default()
            },
        )]));
        assert!(matches!(
            dep_and_peer,
            Err(PackageExtensionError::ConflictingDependencyAndPeer {
                section: "dependencies",
                ..
            })
        ));

        let opt_and_peer = PackageExtensionSet::compile(&BTreeMap::from([(
            "foo".to_owned(),
            PackageExtensionInput {
                optional_dependencies: BTreeMap::from([("react".to_owned(), "^18.0.0".to_owned())]),
                peer_dependencies: BTreeMap::from([("react".to_owned(), "^18.0.0".to_owned())]),
                ..Default::default()
            },
        )]));
        assert!(matches!(
            opt_and_peer,
            Err(PackageExtensionError::ConflictingDependencyAndPeer {
                section: "optionalDependencies",
                ..
            })
        ));
    }

    #[test]
    fn apply_to_peer_manifest_ignores_orphan_raw_optional_meta_for_new_extension_peer() {
        let rules = PackageExtensionSet::compile(&BTreeMap::from([(
            "foo".to_owned(),
            PackageExtensionInput {
                peer_dependencies: BTreeMap::from([("react".to_owned(), "^18.0.0".to_owned())]),
                ..Default::default()
            },
        )]))
        .unwrap();
        let pkg = CanonicalKey::from_dep_name("foo");
        let version = NpmVersion::new(1, 0, 0);
        let mut requirements = BTreeMap::new();
        let mut optional_meta = BTreeMap::from([("react".to_owned(), true)]);
        rules.apply_to_peer_manifest(&pkg, &version, &mut requirements, &mut optional_meta);
        assert_eq!(
            requirements.get("react").map(String::as_str),
            Some("^18.0.0")
        );
        assert_eq!(
            optional_meta.get("react").copied(),
            Some(false),
            "newly introduced extension peer must default to required despite orphan raw meta"
        );
    }

    #[test]
    fn overlay_reuses_cached_arc_for_identical_base_info() {
        let base = sample_info();
        let rules = Arc::new(
            PackageExtensionSet::compile(&BTreeMap::from([(
                "foo".to_owned(),
                PackageExtensionInput {
                    dependencies: BTreeMap::from([("bar".to_owned(), "^1.0.0".to_owned())]),
                    ..Default::default()
                },
            )]))
            .unwrap(),
        );
        let overlay = ExtendedManifestOverlay::new(Some(rules));
        let pkg = CanonicalKey::from_dep_name("foo");
        let first = overlay.apply(&pkg, Arc::clone(&base));
        let second = overlay.apply(&pkg, Arc::clone(&base));
        assert!(
            Arc::ptr_eq(&first, &second),
            "repeated overlay hits on the same base Arc must reuse the cached result Arc"
        );
    }

    #[test]
    fn keep_existing_on_conflict_preserves_manifest_entries_and_adds_missing_ones() {
        let base = sample_info();
        let pkg = CanonicalKey::from_dep_name("foo");
        let keep_rules = Arc::new(
            PackageExtensionSet::compile(&BTreeMap::from([(
                "foo".to_owned(),
                PackageExtensionInput {
                    dependencies: BTreeMap::from([
                        ("existing".to_owned(), "^9.0.0".to_owned()),
                        ("added".to_owned(), "^3.0.0".to_owned()),
                    ]),
                    peer_dependencies: BTreeMap::from([
                        ("react".to_owned(), "^19.0.0".to_owned()),
                        ("react-dom".to_owned(), "^18.0.0".to_owned()),
                    ]),
                    keep_existing_on_conflict: true,
                    ..Default::default()
                },
            )]))
            .unwrap(),
        );
        let strict_rules = PackageExtensionSet::compile(&BTreeMap::from([(
            "foo".to_owned(),
            PackageExtensionInput {
                dependencies: BTreeMap::from([
                    ("existing".to_owned(), "^9.0.0".to_owned()),
                    ("added".to_owned(), "^3.0.0".to_owned()),
                ]),
                peer_dependencies: BTreeMap::from([
                    ("react".to_owned(), "^19.0.0".to_owned()),
                    ("react-dom".to_owned(), "^18.0.0".to_owned()),
                ]),
                keep_existing_on_conflict: false,
                ..Default::default()
            },
        )]))
        .unwrap();
        assert_ne!(
            keep_rules.fingerprint(),
            strict_rules.fingerprint(),
            "keep_existing_on_conflict must produce a distinct lockfile fingerprint"
        );

        let overlay = ExtendedManifestOverlay::new(Some(keep_rules));
        let extended = overlay.apply(&pkg, Arc::clone(&base));
        assert!(
            extended
                .package_extension_conflict(&NpmVersion::new(1, 0, 0))
                .is_none(),
            "v1 must not conflict under keep_existing_on_conflict"
        );
        assert!(
            extended
                .package_extension_conflict(&NpmVersion::new(2, 0, 0))
                .is_none(),
            "v2 must not conflict under keep_existing_on_conflict"
        );

        let v1_deps: Vec<_> = extended
            .dependencies_of(&NpmVersion::new(1, 0, 0))
            .expect("v1 deps must exist")
            .collect();
        assert_eq!(v1_deps.len(), 2);
        assert_eq!(v1_deps[0].name, "added");
        assert_eq!(v1_deps[0].range, "^3.0.0");
        assert_eq!(v1_deps[1].name, "existing");
        assert_eq!(v1_deps[1].range, "^1.0.0");

        let v2_peers: Vec<_> = extended
            .peer_dependencies_of(&NpmVersion::new(2, 0, 0))
            .expect("v2 peers must exist")
            .collect();
        assert_eq!(v2_peers.len(), 2);
        assert_eq!(v2_peers[0].name, "react");
        assert_eq!(v2_peers[0].range, "^18.0.0");
        assert_eq!(v2_peers[1].name, "react-dom");
        assert_eq!(v2_peers[1].range, "^18.0.0");
    }

    #[test]
    fn keep_existing_on_conflict_still_rejects_conflicting_sibling_extension_rules() {
        let base = sample_info();
        let pkg = CanonicalKey::from_dep_name("foo");
        let rules = Arc::new(
            PackageExtensionSet::compile(&BTreeMap::from([
                (
                    "foo".to_owned(),
                    PackageExtensionInput {
                        dependencies: BTreeMap::from([("added".to_owned(), "^1.0.0".to_owned())]),
                        keep_existing_on_conflict: true,
                        ..Default::default()
                    },
                ),
                (
                    "foo@^1.0.0".to_owned(),
                    PackageExtensionInput {
                        dependencies: BTreeMap::from([("added".to_owned(), "^2.0.0".to_owned())]),
                        keep_existing_on_conflict: true,
                        ..Default::default()
                    },
                ),
            ]))
            .unwrap(),
        );
        let overlay = ExtendedManifestOverlay::new(Some(rules));
        let extended = overlay.apply(&pkg, Arc::clone(&base));
        assert!(
            extended
                .package_extension_conflict(&NpmVersion::new(1, 0, 0))
                .is_some(),
            "two conflicting extension rules must still fail closed"
        );
    }

    #[test]
    fn per_key_lenient_and_strict_extensions_coexist_on_same_selector() {
        let base = sample_info();
        let pkg = CanonicalKey::from_dep_name("foo");

        // Lenient `existing` (already declared on foo@1.0.0) + strict `added` (new) succeeds.
        let mixed_ok = Arc::new(
            PackageExtensionSet::compile(&BTreeMap::from([(
                "foo".to_owned(),
                PackageExtensionInput {
                    dependencies: BTreeMap::from([
                        ("existing".to_owned(), "^9.0.0".to_owned()),
                        ("added".to_owned(), "^3.0.0".to_owned()),
                    ]),
                    lenient_dependencies: BTreeSet::from(["existing".to_owned()]),
                    ..Default::default()
                },
            )]))
            .unwrap(),
        );
        let extended = ExtendedManifestOverlay::new(Some(mixed_ok)).apply(&pkg, Arc::clone(&base));
        assert!(
            extended
                .package_extension_conflict(&NpmVersion::new(1, 0, 0))
                .is_none(),
            "lenient `existing` combined with strict unrelated `added` must not conflict"
        );

        // Strict `existing` (not in lenient_dependencies) warns and preserves upstream `existing`
        // rather than failing with a hard conflict, while still adding `added`.
        let strict_overlap = Arc::new(
            PackageExtensionSet::compile(&BTreeMap::from([(
                "foo".to_owned(),
                PackageExtensionInput {
                    dependencies: BTreeMap::from([
                        ("existing".to_owned(), "^9.0.0".to_owned()),
                        ("added".to_owned(), "^3.0.0".to_owned()),
                    ]),
                    lenient_dependencies: BTreeSet::from(["added".to_owned()]),
                    ..Default::default()
                },
            )]))
            .unwrap(),
        );
        let extended_overlap =
            ExtendedManifestOverlay::new(Some(strict_overlap)).apply(&pkg, Arc::clone(&base));
        assert!(
            extended_overlap
                .package_extension_conflict(&NpmVersion::new(1, 0, 0))
                .is_none(),
            "strict key overlapping an already-declared upstream dependency should warn instead of conflicting"
        );
        let warnings = extended_overlap.package_extension_warnings(&NpmVersion::new(1, 0, 0));
        assert!(
            warnings.iter().any(|w| w.contains("existing")),
            "expected structured warning for skipped existing dependency, got: {warnings:?}"
        );
    }
}
