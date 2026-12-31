use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::LockfileError;
use crate::source::{Source, SourceParseError, SourceRef};

/// Three-tuple package identity for cross-source collision avoidance.
///
/// The legacy install pipeline coordinated state on `(name, version)`
/// keys (fetch locks, integrity map, fresh-URL writeback, root-link
/// reconstruction, lockfile sort + lookup). That was correct under
/// the registry-only invariant of "one registry per package name
/// within a single graph". Once a `Source::Tarball` package can land
/// in the same graph as a `Source::Registry` package with the same
/// `(name, version)` — e.g. a forked tarball whose package.json
/// claims an upstream name + version — the two-tuple key collapses
/// identity and makes the install attach state to the wrong package.
///
/// `source_id` is [`Source::source_id`] for parsed sources, or
/// the literal string `"unknown"` for malformed/missing sources
/// (the lockfile reader gate already rejects unparseable sources;
/// this fallback keeps the helper total).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PackageKey {
    pub name: String,
    pub version: String,
    pub source_id: String,
}

impl PackageKey {
    /// Build a key from raw fields. Use [`LockedPackage::package_key`]
    /// or callers' equivalent helpers when possible — they handle
    /// the source parsing.
    pub fn new(
        name: impl Into<String>,
        version: impl Into<String>,
        source_id: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            version: version.into(),
            source_id: source_id.into(),
        }
    }

    /// Sentinel source_id used when the `source` field is `None` or
    /// malformed. Matches no real `Source::source_id` output (which
    /// always has a `<prefix>-<hex>` shape), so it can't collide
    /// with a parsed source.
    pub const UNKNOWN_SOURCE_ID: &'static str = "unknown";

    pub fn lockfile_id(&self) -> String {
        let mut id =
            String::with_capacity(self.name.len() + self.version.len() + self.source_id.len() + 2);
        id.push_str(&self.name);
        id.push('@');
        id.push_str(&self.version);
        id.push('#');
        id.push_str(&self.source_id);
        id
    }
}

/// Current lockfile schema version.
///
/// **Version history:**
/// - **v1**: everything up through the peer-unaware schema. May or may
///   not contain `ambient-peer-installs` / per-package `peers`
///   depending on when the lockfile was written. The
///   `ambient-peer-installs` field defaults to empty when absent, which
///   is INDISTINGUISHABLE from "auto-install was off and there were no
///   ambient installs."
/// - **v2**: explicit signal that the writer was peer-schema-aware.
///   `ambient-peer-installs` field is authoritative — empty means
///   "no ambient installs," NOT "field absent." Per-package `peers`
///   is also authoritative for v2 lockfiles, enabling deterministic
///   graph-key reproduction across cold-and-warm installs.
/// - **v3**: per-package platform metadata (`os`, `cpu`, `libc`) and
///   optional-reachability state. Warm installs can replay host
///   filtering instead of reconstructing every locked package blindly.
/// - **v4**: per-package registry signature metadata
///   (`registry-signatures`, `registry-published-at`). Warm installs
///   can verify package signatures from the lockfile without
///   rehydrating package metadata.
/// - **v5**: importer snapshots and patch evidence. Frozen installs
///   compare the current manifest's graph-affecting dependency
///   declarations against importer snapshots before any resolve/write
///   path can run. Patch records bind `lpm.patchedDependencies` to
///   patch file SHA-256 digests so replayed installs can verify the
///   bytes they apply.
/// - **v6**: per-package `engines.node` constraints. Warm and frozen installs
///   can revalidate dependency compatibility when the effective Node.js
///   version or `engine-strict` setting changes.
/// - **v7**: artifact-bound Sigstore provenance evidence. Frozen installs can
///   replay a previously verified publisher identity without fetching the
///   attestation again.
/// - **v8**: exact root-link selections. Warm installs replay the resolver's
///   chosen direct and ambient root packages instead of inferring versions.
/// - **v9**: Git dependency sources are pinned to an exact commit.
/// - **v10**: recursive workspace installs use one root lockfile. Importers
///   carry graph projections into a content-addressed union package table.
/// - **v11**: mutable directory/link rows carry semantic manifest fingerprints.
/// - **v12**: peer edges preserve local, canonical, version, and source identity.
/// - **v13**: package rows, dependency edges, peer edges, and root selections
///   carry exact package-instance IDs. Multiple graph instances may share one
///   artifact identity without being collapsed.
/// - **v14**: a registry row that restricts `os` or `cpu`, can target Linux and
///   records no `libc` has been checked against the version's registry
///   document. Earlier writers could copy npm's abbreviated packument, which
///   drops `libc`, so such rows in older lockfiles are verified before use.
/// - **v16**: range/unversioned `patchedDependencies` with per-version
///   `applied.<ver>.original-integrity` bindings.
/// - **v17**: merge-friendly workspace lockfile layout: readable
///   `<name>@<version>#<32-hex>` content-addressed keys in `[workspace-packages]`
///   for alphabetical region separation and always-multiline `locked-packages`
///   arrays.
///
/// **Why this matters:** install.rs's lockfile fast path uses the
/// version to decide whether the absence of `ambient-peer-installs`
/// is meaningful. On v1 + `auto_install_peers = true`, the absence
/// could be a buggy-writer artifact, so the fast path is invalidated
/// and a fresh resolve runs (which writes a current lockfile, restoring
/// fast-path eligibility on subsequent installs).
pub const LOCKFILE_VERSION_WITH_DEPENDENCY_ENGINES: u32 = 6;
pub const LOCKFILE_VERSION_WITH_PROVENANCE: u32 = 7;
pub const LOCKFILE_VERSION_WITH_ROOT_RESOLUTIONS: u32 = 8;
pub const LOCKFILE_VERSION_WITH_GIT_RESOLUTIONS: u32 = 9;
pub const LOCKFILE_VERSION_WITH_WORKSPACE_PROJECTIONS: u32 = 10;
pub const LOCKFILE_VERSION_WITH_LOCAL_MANIFEST_FINGERPRINTS: u32 = 11;
pub const LOCKFILE_VERSION_WITH_STRUCTURED_PEERS: u32 = 12;
pub const LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES: u32 = 13;
pub const LOCKFILE_VERSION_WITH_VERIFIED_LIBC: u32 = 14;
/// The first version whose rows may flag an optional peer edge. A version 14
/// lockfile flags the edges of the rows resolved since it was last written
/// below 14; the rest count as required (see [`Lockfile::upgradable_version`]).
pub const LOCKFILE_VERSION_FLAGGING_OPTIONAL_PEER_EDGES: u32 = LOCKFILE_VERSION_WITH_VERIFIED_LIBC;
/// Every row flags its optional peer edges.
pub const LOCKFILE_VERSION_WITH_OPTIONAL_PEER_EDGES: u32 = 15;
/// The first version whose rows may list their optional dependency slots,
/// which a version 14 lockfile does for the rows resolved since it was last
/// written below 14.
pub const LOCKFILE_VERSION_FLAGGING_OPTIONAL_DEPENDENCY_EDGES: u32 =
    LOCKFILE_VERSION_WITH_VERIFIED_LIBC;
/// Every row lists its optional dependency slots, so a row without them has
/// none.
pub const LOCKFILE_VERSION_WITH_OPTIONAL_DEPENDENCY_EDGES: u32 = 15;
/// Range/unversioned `patchedDependencies` with per-version `applied.<ver>.original-integrity`
/// bindings and optional manifest-level `original-integrity`.
pub const LOCKFILE_VERSION_WITH_RANGE_PATCHES: u32 = 16;
/// Merge-friendly workspace lockfile layout: readable `<name>@<version>#<32-hex>`
/// content-addressed workspace package IDs and always-multiline `locked-packages`.
pub const LOCKFILE_VERSION_WITH_READABLE_WORKSPACE_IDS: u32 = 17;
pub const LOCKFILE_VERSION: u32 = LOCKFILE_VERSION_WITH_READABLE_WORKSPACE_IDS;

/// Default lockfile filename.
pub const LOCKFILE_NAME: &str = "lpm.lock";

/// Catalog resolutions used by this install, grouped by catalog name and package name.
pub type CatalogSnapshots = BTreeMap<String, BTreeMap<String, CatalogSnapshotEntry>>;

/// Importer snapshots keyed by importer path relative to the lockfile root.
pub type ImporterSnapshots = BTreeMap<String, ImporterSnapshot>;

type WorkspaceUnionRows = (
    BTreeMap<String, LockedPackage>,
    BTreeMap<String, ImporterSnapshot>,
);

/// Lockfile-recorded patch evidence keyed by `<package-name>@<version>`.
pub type LockfilePatches = BTreeMap<String, LockfilePatch>;

/// Exact root-link selections keyed by the project-side link name.
pub type RootResolutions = BTreeMap<String, LockedRootResolution>;

/// One exact package identity selected for a project root link.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct LockedRootResolution {
    /// Exact selected graph instance.
    #[serde(
        default,
        rename = "instance-id",
        skip_serializing_if = "Option::is_none"
    )]
    pub instance_id: Option<lpm_common::PackageInstanceId>,
    /// Canonical package name after npm-alias resolution.
    pub package: String,
    /// Exact selected package version.
    pub version: String,
    /// Package source identity used to disambiguate cross-source collisions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

/// Pinned managed runtime metadata stored in `lpm.lock` (`[runtimes.<kind>]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockfileRuntime {
    /// Resolved runtime version without a leading `v` (e.g., `"22.14.0"`).
    pub version: String,
    /// Verified archive SHA-256 checksums keyed by archive filename
    /// (e.g., `"node-v22.14.0-darwin-arm64.tar.gz" => "sha256-..."`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub checksums: BTreeMap<String, String>,
}

/// Top-level map of managed runtime pins keyed by runtime name (`"node"`, `"bun"`).
pub type LockfileRuntimes = BTreeMap<String, LockfileRuntime>;

/// Per-version baseline integrity recorded for a range or unversioned patch.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct LockfilePatchApplied {
    /// Original package SRI integrity recorded when the patch applied to this version.
    #[serde(rename = "original-integrity")]
    pub original_integrity: String,
}
/// One patch file bound to the package bytes it is allowed to modify.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct LockfilePatch {
    /// Patch file path relative to the project root.
    pub path: String,
    /// SHA-256 digest of the patch file contents, formatted as `sha256-<hex>`.
    pub sha256: String,
    /// Original package SRI integrity recorded when an exact-pin patch was authored.
    /// Omitted for range and unversioned patches, which bind per-version integrities
    /// in [`Self::applied`].
    #[serde(
        default,
        rename = "original-integrity",
        skip_serializing_if = "Option::is_none"
    )]
    pub original_integrity: Option<String>,
    /// Per-version baseline integrity records for range and unversioned patches,
    /// keyed by resolved package version.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub applied: BTreeMap<String, LockfilePatchApplied>,
}

/// The manifest state a frozen install compares against.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ImporterSnapshot {
    /// `package.json > dependencies`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dependencies: BTreeMap<String, String>,
    /// `package.json > devDependencies`.
    #[serde(
        default,
        rename = "dev-dependencies",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub dev_dependencies: BTreeMap<String, String>,
    /// `package.json > optionalDependencies`.
    #[serde(
        default,
        rename = "optional-dependencies",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub optional_dependencies: BTreeMap<String, String>,
    /// `package.json > peerDependencies`.
    #[serde(
        default,
        rename = "peer-dependencies",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub peer_dependencies: BTreeMap<String, String>,
    /// `package.json > lpm.overrides`, after any catalog protocol references are resolved.
    #[serde(
        default,
        rename = "lpm-overrides",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub lpm_overrides: BTreeMap<String, String>,
    /// Top-level npm-compatible `overrides`, after catalog protocol resolution.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub overrides: BTreeMap<String, String>,
    /// Yarn-compatible `resolutions`, after catalog protocol resolution.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub resolutions: BTreeMap<String, String>,
    /// `package.json > pnpm.overrides`, after catalog protocol resolution.
    #[serde(
        default,
        rename = "pnpm-overrides",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub pnpm_overrides: BTreeMap<String, String>,
    /// Centralized catalog declarations visible to this importer.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub catalogs: BTreeMap<String, BTreeMap<String, String>>,
    /// Fingerprint for `package.json > lpm.patchedDependencies`.
    #[serde(
        default,
        rename = "patches-fingerprint",
        skip_serializing_if = "Option::is_none"
    )]
    pub patches_fingerprint: Option<String>,
    /// Resolved `allowUnusedPatches` policy active for this importer.
    #[serde(
        default,
        rename = "allow-unused-patches",
        skip_serializing_if = "Option::is_none"
    )]
    pub allow_unused_patches: Option<bool>,
    /// Fingerprint for `package.json > lpm.peerDependencyRules`.
    #[serde(
        default,
        rename = "peer-dependency-rules-fingerprint",
        skip_serializing_if = "Option::is_none"
    )]
    pub peer_dependency_rules_fingerprint: Option<String>,
    /// Fingerprint for effective `packageExtensions` after workspace inheritance and catalog resolution.
    #[serde(
        default,
        rename = "package-extensions-fingerprint",
        skip_serializing_if = "Option::is_none"
    )]
    pub package_extensions_fingerprint: Option<String>,
    /// Non-default resolution mode used for this importer (omitted for default `highest`).
    #[serde(
        default,
        rename = "resolution-mode",
        skip_serializing_if = "Option::is_none"
    )]
    pub resolution_mode: Option<String>,
    /// Resolved `lpm.autoInstallPeers` value used for this graph.
    #[serde(
        default,
        rename = "auto-install-peers",
        skip_serializing_if = "Option::is_none"
    )]
    pub auto_install_peers: Option<bool>,
    /// Peer names marked `optional = true` in `package.json > peerDependenciesMeta`.
    #[serde(
        default,
        rename = "optional-peer-dependencies",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub optional_peer_dependencies: Vec<String>,
    /// Effective `dedupePeerDependents` / `dedupe-peer-dependents` value used for this graph.
    #[serde(
        default,
        rename = "dedupe-peer-dependents",
        skip_serializing_if = "Option::is_none"
    )]
    pub dedupe_peer_dependents: Option<bool>,
    /// Fingerprint of the workspace root's exact provider graph used to
    /// satisfy peers for this importer during a recursive install.
    #[serde(
        default,
        rename = "workspace-root-peer-providers-fingerprint",
        skip_serializing_if = "Option::is_none"
    )]
    pub workspace_root_peer_providers_fingerprint: Option<String>,
    /// Content-addressed package rows reachable from this importer in a
    /// workspace union lockfile.
    #[serde(
        default,
        rename = "locked-packages",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub locked_packages: Vec<String>,
    /// Importer-local npm alias links.
    #[serde(
        default,
        rename = "root-aliases",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub root_aliases: BTreeMap<String, String>,
    /// Importer-local exact root selections.
    #[serde(
        default,
        rename = "root-resolutions",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub root_resolutions: RootResolutions,
    /// Importer-local peer packages linked at its install root.
    #[serde(
        default,
        rename = "ambient-peer-installs",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub ambient_peer_installs: Vec<String>,
    /// Importer-local patch evidence.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub patches: LockfilePatches,
    /// Importer-local catalog resolutions.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub catalog_resolutions: CatalogSnapshots,
    /// Importer-local provenance evidence.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub provenance: BTreeMap<String, LockedProvenance>,
    /// Importer-local peer requirements removed by `"-"` overrides, keyed by
    /// consumer package instance ID.
    #[serde(
        default,
        rename = "removed-peers",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub removed_peers: BTreeMap<lpm_common::PackageInstanceId, Vec<String>>,
    /// Importer-local automatic isolated-linker decision.
    #[serde(
        default,
        rename = "auto-isolated-peer-conflicts",
        skip_serializing_if = "is_false"
    )]
    pub auto_isolated_peer_conflicts: bool,
    /// Importer-local marker indicating this importer was resolved with scoped
    /// peer resolution and isolated local `directory+` roots.
    #[serde(default, rename = "scoped-peers", skip_serializing_if = "is_false")]
    pub scoped_peers: bool,
}

impl ImporterSnapshot {
    pub fn without_projection(&self) -> Self {
        let Self {
            dependencies,
            dev_dependencies,
            optional_dependencies,
            peer_dependencies,
            lpm_overrides,
            overrides,
            resolutions,
            pnpm_overrides,
            catalogs,
            patches_fingerprint,
            allow_unused_patches,
            peer_dependency_rules_fingerprint,
            package_extensions_fingerprint,
            resolution_mode,
            auto_install_peers,
            optional_peer_dependencies,
            dedupe_peer_dependents,
            workspace_root_peer_providers_fingerprint,
            locked_packages: _,
            root_aliases: _,
            root_resolutions: _,
            ambient_peer_installs: _,
            patches: _,
            catalog_resolutions: _,
            provenance: _,
            removed_peers: _,
            auto_isolated_peer_conflicts: _,
            scoped_peers: _,
        } = self;
        Self {
            dependencies: dependencies.clone(),
            dev_dependencies: dev_dependencies.clone(),
            optional_dependencies: optional_dependencies.clone(),
            peer_dependencies: peer_dependencies.clone(),
            lpm_overrides: lpm_overrides.clone(),
            overrides: overrides.clone(),
            resolutions: resolutions.clone(),
            pnpm_overrides: pnpm_overrides.clone(),
            catalogs: catalogs.clone(),
            patches_fingerprint: patches_fingerprint.clone(),
            allow_unused_patches: *allow_unused_patches,
            peer_dependency_rules_fingerprint: peer_dependency_rules_fingerprint.clone(),
            package_extensions_fingerprint: package_extensions_fingerprint.clone(),
            resolution_mode: resolution_mode.clone(),
            auto_install_peers: *auto_install_peers,
            optional_peer_dependencies: optional_peer_dependencies.clone(),
            dedupe_peer_dependents: *dedupe_peer_dependents,
            workspace_root_peer_providers_fingerprint: workspace_root_peer_providers_fingerprint
                .clone(),
            locked_packages: Vec::new(),
            root_aliases: BTreeMap::new(),
            root_resolutions: RootResolutions::new(),
            ambient_peer_installs: Vec::new(),
            patches: LockfilePatches::new(),
            catalog_resolutions: CatalogSnapshots::new(),
            provenance: BTreeMap::new(),
            removed_peers: BTreeMap::new(),
            auto_isolated_peer_conflicts: false,
            scoped_peers: false,
        }
    }
}

fn locked_package_has_peer_or_local_directory_state(pkg: &LockedPackage) -> bool {
    !pkg.peers.is_empty()
        || !pkg.peer_edges.is_empty()
        || !pkg.peer_targets.is_empty()
        || pkg
            .source
            .as_deref()
            .is_some_and(|s| s.starts_with("directory+"))
}

pub(crate) fn validate_importer_path(importer: &str) -> Result<(), LockfileError> {
    if importer == "." {
        return Ok(());
    }
    if importer.is_empty()
        || importer.starts_with('/')
        || importer.ends_with('/')
        || importer.contains('\\')
        || importer
            .split('/')
            .any(|component| component.is_empty() || matches!(component, "." | ".."))
    {
        return Err(LockfileError::Deserialize(format!(
            "invalid workspace importer path {importer:?}"
        )));
    }
    Ok(())
}

fn hash_length_prefixed(hasher: &mut Sha256, value: &[u8]) {
    hasher.update((value.len() as u64).to_le_bytes());
    hasher.update(value);
}

fn hash_optional_string(hasher: &mut Sha256, value: Option<&str>) {
    match value {
        Some(value) => {
            hasher.update([1]);
            hash_length_prefixed(hasher, value.as_bytes());
        }
        None => hasher.update([0]),
    }
}

fn hash_strings(hasher: &mut Sha256, values: &[String]) {
    hasher.update((values.len() as u64).to_le_bytes());
    for value in values {
        hash_length_prefixed(hasher, value.as_bytes());
    }
}

fn valid_sha256_prefixed_hex(value: &str) -> bool {
    value.strip_prefix("sha256-").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    })
}

fn workspace_package_digest_for_version(
    package: &LockedPackage,
    lockfile_version: u32,
) -> [u8; 32] {
    #[cfg(test)]
    WORKSPACE_PACKAGE_ID_CALLS.with(|calls| calls.set(calls.get() + 1));
    let LockedPackage {
        instance_id,
        name,
        version,
        source,
        integrity,
        unpacked_size: _,
        manifest_fingerprint,
        registry_signatures,
        registry_published_at,
        os,
        cpu,
        libc,
        node_engine,
        optional,
        dependencies,
        dependency_targets,
        alias_dependencies,
        optional_dependencies,
        peers,
        peer_edges,
        peer_targets,
        tarball,
    } = package;
    let mut hasher = Sha256::new();
    if lockfile_version >= LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES {
        hasher.update(b"lpm-workspace-package-v3\0");
    } else if lockfile_version >= LOCKFILE_VERSION_WITH_LOCAL_MANIFEST_FINGERPRINTS {
        hasher.update(b"lpm-workspace-package-v2\0");
    } else {
        hasher.update(b"lpm-workspace-package-v1\0");
    }
    hash_length_prefixed(&mut hasher, name.as_bytes());
    hash_length_prefixed(&mut hasher, version.as_bytes());
    hash_optional_string(&mut hasher, source.as_deref());
    if lockfile_version >= LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES {
        match instance_id {
            Some(instance_id) => {
                hasher.update([1]);
                hasher.update(instance_id.as_bytes());
            }
            None => hasher.update([0]),
        }
    }
    hash_optional_string(&mut hasher, integrity.as_deref());
    if lockfile_version >= LOCKFILE_VERSION_WITH_LOCAL_MANIFEST_FINGERPRINTS {
        hash_optional_string(&mut hasher, manifest_fingerprint.as_deref());
    }
    hasher.update((registry_signatures.len() as u64).to_le_bytes());
    for signature in registry_signatures {
        hash_optional_string(&mut hasher, signature.keyid.as_deref());
        hash_optional_string(&mut hasher, signature.sig.as_deref());
    }
    hash_optional_string(&mut hasher, registry_published_at.as_deref());
    hash_strings(&mut hasher, os);
    hash_strings(&mut hasher, cpu);
    hash_strings(&mut hasher, libc);
    hash_optional_string(&mut hasher, node_engine.as_deref());
    if lockfile_version >= LOCKFILE_VERSION_FLAGGING_OPTIONAL_DEPENDENCY_EDGES
        && !optional_dependencies.is_empty()
    {
        // 2 and 3 mark a row that records optional dependency edges, so a
        // row without them keeps its version 14 address.
        hasher.update([2 + u8::from(*optional)]);
        hash_strings(&mut hasher, optional_dependencies);
    } else {
        hasher.update([u8::from(*optional)]);
    }
    hash_strings(&mut hasher, dependencies);
    if lockfile_version >= LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES {
        hasher.update((dependency_targets.len() as u64).to_le_bytes());
        for (local_name, target) in dependency_targets {
            hash_length_prefixed(&mut hasher, local_name.as_bytes());
            hasher.update(target.as_bytes());
        }
    }
    hasher.update((alias_dependencies.len() as u64).to_le_bytes());
    for alias in alias_dependencies {
        hash_length_prefixed(&mut hasher, alias[0].as_bytes());
        hash_length_prefixed(&mut hasher, alias[1].as_bytes());
    }
    hash_strings(&mut hasher, peers);
    if lockfile_version >= LOCKFILE_VERSION_WITH_STRUCTURED_PEERS {
        hasher.update((peer_edges.len() as u64).to_le_bytes());
        for peer in peer_edges {
            hash_length_prefixed(&mut hasher, peer.local_name.as_bytes());
            hash_length_prefixed(&mut hasher, peer.target_name.as_bytes());
            hash_length_prefixed(&mut hasher, peer.target_version.as_bytes());
            if peer.optional && lockfile_version >= LOCKFILE_VERSION_FLAGGING_OPTIONAL_PEER_EDGES {
                // Tags 2 and 3 mark an optional edge without and with a
                // wrapper, so a required edge keeps its version 14 address.
                match peer.target_wrapper_id.as_deref() {
                    Some(wrapper_id) => {
                        hasher.update([3]);
                        hash_length_prefixed(&mut hasher, wrapper_id.as_bytes());
                    }
                    None => hasher.update([2]),
                }
            } else {
                hash_optional_string(&mut hasher, peer.target_wrapper_id.as_deref());
            }
        }
    }
    if lockfile_version >= LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES {
        hasher.update((peer_targets.len() as u64).to_le_bytes());
        for (local_name, target) in peer_targets {
            hash_length_prefixed(&mut hasher, local_name.as_bytes());
            hasher.update(target.as_bytes());
        }
    }
    hash_optional_string(&mut hasher, tarball.as_deref());
    hasher.finalize().into()
}

pub(crate) fn workspace_package_id_for_version(
    package: &LockedPackage,
    lockfile_version: u32,
) -> String {
    let digest = workspace_package_digest_for_version(package, lockfile_version);
    if lockfile_version >= LOCKFILE_VERSION_WITH_READABLE_WORKSPACE_IDS {
        let mut hex_buf = [0u8; 32];
        hex::encode_to_slice(&digest[..16], &mut hex_buf)
            .expect("16-byte digest prefix encodes into 32 hex bytes");
        let mut id =
            String::with_capacity(package.name.len() + package.version.len() + hex_buf.len() + 2);
        id.push_str(&package.name);
        id.push('@');
        id.push_str(&package.version);
        id.push('#');
        id.push_str(std::str::from_utf8(&hex_buf).expect("hex output is ASCII"));
        return id;
    }
    let mut hex_buf = [0u8; 64];
    hex::encode_to_slice(digest, &mut hex_buf).expect("32-byte digest encodes into 64 hex bytes");
    let mut id = String::with_capacity(7 + hex_buf.len());
    id.push_str("sha256:");
    id.push_str(std::str::from_utf8(&hex_buf).expect("hex output is ASCII"));
    id
}

pub(crate) fn workspace_package_id_matches_for_version(
    package: &LockedPackage,
    lockfile_version: u32,
    expected: &str,
) -> bool {
    if lockfile_version >= LOCKFILE_VERSION_WITH_READABLE_WORKSPACE_IDS {
        let Some(rest) = expected.strip_prefix(&package.name) else {
            return false;
        };
        let Some(rest) = rest.strip_prefix('@') else {
            return false;
        };
        let Some(rest) = rest.strip_prefix(&package.version) else {
            return false;
        };
        let Some(expected_hex) = rest.strip_prefix('#') else {
            return false;
        };
        if expected_hex.len() != 32 {
            return false;
        }
        let digest = workspace_package_digest_for_version(package, lockfile_version);
        let mut hex_buf = [0u8; 32];
        hex::encode_to_slice(&digest[..16], &mut hex_buf)
            .expect("16-byte digest prefix encodes into 32 hex bytes");
        return expected_hex.as_bytes() == hex_buf;
    }
    let Some(expected_hex) = expected.strip_prefix("sha256:") else {
        return false;
    };
    if expected_hex.len() != 64 {
        return false;
    }
    let digest = workspace_package_digest_for_version(package, lockfile_version);
    let mut hex_buf = [0u8; 64];
    hex::encode_to_slice(digest, &mut hex_buf).expect("32-byte digest encodes into 64 hex bytes");
    expected_hex.as_bytes() == hex_buf
}

#[cfg(test)]
thread_local! {
    static WORKSPACE_PACKAGE_ID_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn reset_workspace_package_id_call_count() {
    WORKSPACE_PACKAGE_ID_CALLS.with(|calls| calls.set(0));
}

#[cfg(test)]
pub(crate) fn workspace_package_id_call_count() -> usize {
    WORKSPACE_PACKAGE_ID_CALLS.with(std::cell::Cell::get)
}

#[cfg(test)]
pub(crate) fn workspace_package_id_for_test(
    package: &LockedPackage,
    lockfile_version: u32,
) -> String {
    workspace_package_id_for_version(package, lockfile_version)
}

/// One lockfile-recorded catalog resolution.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct CatalogSnapshotEntry {
    /// Range/specifier stored in the catalog entry at resolve time.
    pub specifier: String,
    /// Concrete package version selected by the resolver.
    pub version: String,
    /// Consumer-side catalog protocol reference, e.g. `catalog:` or `catalog:testing`.
    pub reference: String,
}

/// One npm registry package signature persisted from a package's
/// `dist.signatures` metadata.
///
/// Fields are optional for serde tolerance, matching the registry wire
/// type. Signature verification treats partial entries as unusable.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash, Default)]
pub struct LockedRegistrySignature {
    #[serde(default)]
    pub keyid: Option<String>,
    #[serde(default)]
    pub sig: Option<String>,
}

pub use lpm_common::LockedProvenance;

/// The full lockfile structure.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Lockfile {
    pub metadata: LockfileMetadata,
    /// Manifest/importer snapshots used by frozen installs.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub importers: ImporterSnapshots,
    /// Patch files that change installed package bytes.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub patches: LockfilePatches,
    /// Catalog protocol resolutions used by direct dependencies in this lockfile.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub catalogs: CatalogSnapshots,
    /// Cryptographically verified provenance evidence, keyed by the
    /// package's `(name, version, source_id)` identity.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub provenance: BTreeMap<String, LockedProvenance>,
    /// Resolved packages, sorted by name for deterministic output.
    #[serde(default)]
    pub packages: Vec<LockedPackage>,
    /// Content-addressed union of workspace importer package rows.
    #[serde(
        default,
        rename = "workspace-packages",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub workspace_packages: BTreeMap<String, LockedPackage>,
    /// Root-level npm-alias edges preserved so warm installs can match
    /// the original `node_modules/<local>/` layout without re-resolving.
    /// Shape: `local_name → target_canonical_name`. Empty when no root
    /// dep uses `npm:<target>@<range>` syntax; skipped in serialized
    /// output when empty (backwards-compatible with older lockfiles).
    #[serde(
        default,
        rename = "root-aliases",
        skip_serializing_if = "std::collections::BTreeMap::is_empty"
    )]
    pub root_aliases: std::collections::BTreeMap<String, String>,
    /// Exact root-link selections captured from resolver output.
    #[serde(
        default,
        rename = "root-resolutions",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub root_resolutions: RootResolutions,
    /// Canonical names of packages the resolver auto-installed at root
    /// scope to satisfy unmet `peerDependencies` (eager peer
    /// auto-install).
    /// Persisted so the lockfile fast path on warm installs reproduces
    /// the same top-level `node_modules/<peer>/` symlinks the
    /// fresh-resolve install produced.
    ///
    /// **Why this is a separate top-level field, not folded into
    /// `packages` somehow:** `packages` is keyed on `(name, version,
    /// source_id)`. An ambient peer install IS already in `packages`
    /// (it was extracted into the v2 store and resolved like any
    /// other dep). What `packages` does NOT carry is the
    /// "this is a top-level link target even though it's not in
    /// `pkg.dependencies`" signal. That signal is symmetric with
    /// [`Self::root_aliases`] — it's project-side install-orchestration
    /// metadata, not per-package state. Hence sibling field.
    ///
    /// Empty + skipped from serialization on the common no-auto-
    /// install path (project's `pkg.dependencies` already covers all
    /// declared peers).
    #[serde(
        default,
        rename = "ambient-peer-installs",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub ambient_peer_installs: Vec<String>,
    /// Peer requirements removed by `"-"` overrides, keyed by consumer package
    /// instance ID. Persisted so offline and frozen peer replay honors
    /// range-qualified peer removals without re-resolving.
    #[serde(
        default,
        rename = "removed-peers",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub removed_peers: BTreeMap<lpm_common::PackageInstanceId, Vec<String>>,
    /// Pinned managed runtime versions and multi-platform archive SHA-256 checksums.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub runtimes: LockfileRuntimes,
}

/// A lockfile whose workspace package addresses and importer projections have
/// passed the complete reader-side validation gate.
///
/// The wrapper exposes immutable access and validation-preserving union
/// operations so trusted importer projections can avoid re-hashing package
/// rows that were already checked while loading the lockfile.
#[derive(Clone, Debug)]
pub struct ValidatedLockfile(pub(crate) Arc<Lockfile>);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LockfileMetadata {
    #[serde(rename = "lockfile-version")]
    pub lockfile_version: u32,
    /// Which resolver produced this lockfile.
    #[serde(default, rename = "resolved-with")]
    pub resolved_with: Option<String>,
    /// True when a default-hoisted install detected peer conflicts and
    /// materialized the project with the isolated linker instead.
    ///
    /// This is install-orchestration metadata, not resolver identity:
    /// warm installs need it before fresh resolution so they can keep
    /// using the peer-preserving layout while the manifest and lockfile
    /// are unchanged.
    #[serde(
        default,
        rename = "auto-isolated-peer-conflicts",
        skip_serializing_if = "is_false"
    )]
    pub auto_isolated_peer_conflicts: bool,
    /// True when this lockfile was resolved with scoped ancestor-first peer
    /// resolution and isolated local `file:`-folder synthetic roots.
    ///
    /// Written only when the lockfile contains peer edges, ambient peer
    /// installs, importer `peerDependencies`, or `directory+` sources so
    /// lockfiles without peer/local-folder state stay byte-identical.
    #[serde(default, rename = "scoped-peers", skip_serializing_if = "is_false")]
    pub scoped_peers: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// A single resolved package in the lockfile.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct LockedPackage {
    /// Exact identity of this row in the resolved graph.
    #[serde(
        default,
        rename = "instance-id",
        skip_serializing_if = "Option::is_none"
    )]
    pub instance_id: Option<lpm_common::PackageInstanceId>,
    /// Package name (e.g., `@lpm.dev/neo.highlight` or `react`).
    pub name: String,
    /// Exact resolved version.
    pub version: String,
    /// Source registry (e.g., `registry+https://lpm.dev` or `registry+https://registry.npmjs.org`).
    #[serde(default)]
    pub source: Option<String>,
    /// SRI integrity hash (sha512-...). Populated when registry provides it.
    #[serde(default)]
    pub integrity: Option<String>,
    /// Registry-reported unpacked byte count used as a fetch scheduling hint.
    #[serde(
        default,
        rename = "unpacked-size",
        skip_serializing_if = "Option::is_none"
    )]
    pub unpacked_size: Option<std::num::NonZeroU64>,
    /// Semantic manifest digest for mutable directory/link sources.
    #[serde(
        default,
        rename = "manifest-fingerprint",
        skip_serializing_if = "Option::is_none"
    )]
    pub manifest_fingerprint: Option<String>,
    /// Registry package signatures from npm-compatible `dist.signatures`.
    #[serde(
        default,
        rename = "registry-signatures",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub registry_signatures: Vec<LockedRegistrySignature>,
    /// Version publish timestamp used when checking registry signing-key expiry.
    #[serde(
        default,
        rename = "registry-published-at",
        skip_serializing_if = "Option::is_none"
    )]
    pub registry_published_at: Option<String>,
    /// OS restrictions from the package version's manifest.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub os: Vec<String>,
    /// CPU restrictions from the package version's manifest.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cpu: Vec<String>,
    /// libc restrictions from the package version's manifest.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub libc: Vec<String>,
    /// Node.js compatibility range from the package version's manifest.
    #[serde(
        default,
        rename = "node-engine",
        skip_serializing_if = "Option::is_none"
    )]
    pub node_engine: Option<String>,
    /// True when the package is only reachable through optional
    /// dependency edges.
    #[serde(default, skip_serializing_if = "is_false")]
    pub optional: bool,
    /// Direct dependencies of this package: `<local_name>@<version>`
    /// where `local_name` is what this package uses in its own
    /// `dependencies` map. For non-aliased deps the local name equals
    /// the dep's canonical registry name; for npm-alias edges the
    /// local name diverges from the target and the target is recorded
    /// in [`Self::alias_dependencies`] below.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<String>,
    /// Exact target instance for each dependency-local name.
    #[serde(
        default,
        rename = "dependency-targets",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub dependency_targets: BTreeMap<String, lpm_common::PackageInstanceId>,
    /// Npm-alias dep edges. Each entry is `[local_name,
    /// target_canonical_name]`. The matching `<local_name>@<version>`
    /// entry in `dependencies` keys the resolved version; this map
    /// keys the alias TARGET for lookup of the
    /// `.lpm/<target>@<version>/` store path. Empty and skipped from
    /// serialization for the common non-aliased case.
    #[serde(
        default,
        rename = "alias-dependencies",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub alias_dependencies: Vec<[String; 2]>,
    /// Local names of the dependency slots the package declares in
    /// `optionalDependencies`, sorted. Version 15 records them on every row;
    /// version 14 only on the rows resolved since, so an empty list there
    /// doesn't say whether a row has any. Older versions never record them.
    #[serde(
        default,
        rename = "optional-dependencies",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub optional_dependencies: Vec<String>,
    /// Resolved peer dependencies for this
    /// package. Each entry is `<peer_name>@<resolved_version>` (same
    /// format as [`Self::dependencies`]) and represents one entry
    /// from the package's `peerDependencies` map intersected with the
    /// install set's resolved versions.
    ///
    /// **Why this is load-bearing for warm-install correctness:** the
    /// v2 store's [`GraphKey`] derivation hashes peer pinning into
    /// the link-entry identity (`lpm-store::v2::graph_key.rs`). Two
    /// projects with the same dep tree but different peer ranges
    /// produce DISTINCT `links/<key>/` entries, and the v2 linker
    /// reproduces those keys deterministically per install. If the
    /// lockfile fast path forgets the peer pinning and reconstructs
    /// the package with empty peers, the warm install computes a
    /// different graph key than the cold install, materializes a
    /// fresh link entry, and silently breaks peer-isolation
    /// invariants (worse: a sibling project sharing the dep tree but
    /// not the peer pinning could now share the link entry).
    ///
    /// Sorted by peer name for deterministic lockfile output, then
    /// skipped from serialization for packages without peer
    /// dependencies (the common case — keeps older lockfiles
    /// byte-identical).
    ///
    /// [`GraphKey`]: <internal v2 store identity type — see lpm-store crate>
    #[serde(default, rename = "peers", skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<String>,
    /// Exact peer identities. Legacy `peers` entries remain readable for
    /// pre-v12 lockfiles; current writers use this field exclusively.
    #[serde(default, rename = "peer-edges", skip_serializing_if = "Vec::is_empty")]
    pub peer_edges: Vec<lpm_common::PeerEdge>,
    /// Exact target instance for each peer-local name.
    #[serde(
        default,
        rename = "peer-targets",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub peer_targets: BTreeMap<String, lpm_common::PackageInstanceId>,
    /// Tarball URL as returned by the registry at resolve time (e.g.,
    /// `https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz`).
    /// Populated by the writer from `InstallPackage.tarball_url`;
    /// consumed by `try_lockfile_fast_path` to skip the per-package
    /// metadata round-trip on warm installs (gated behind
    /// `evaluate_cached_url` for scheme/shape/origin safety).
    /// `None` on old lockfiles — callers fall back to on-demand lookup.
    ///
    /// **Disjointness with `Source::Tarball`:** this field is a
    /// *dist-URL hint cache* valid only for `Source::Registry`
    /// packages. For non-Registry sources (`Source::Tarball`,
    /// `Source::Git`, etc.) the URL is part of source identity (lives
    /// inside the source variant). Pairing a non-Registry source with
    /// this hint is rejected by [`Lockfile::from_toml`] — see
    /// [`LockedPackage::tarball_field_hint_is_consistent`] and
    /// [`LockfileError::InvalidTarballHint`].
    ///
    /// Writers record only a URL [`is_recordable_tarball_hint`] accepts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tarball: Option<String>,
}

/// Whether a lockfile may record `url` as a package's tarball hint. A URL
/// with a query, a fragment, or embedded userinfo isn't: signed URLs carry
/// expiring credentials in the query, and embedded userinfo would persist
/// secrets into version control.
#[inline]
pub fn is_recordable_tarball_hint(url: &str) -> bool {
    if url.bytes().any(|b| b < 0x20 || b == 0x7f) || url.contains(['?', '#']) {
        return false;
    }
    let Ok(parsed) = url::Url::parse(url) else {
        return false;
    };
    matches!(parsed.scheme(), "http" | "https")
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.query().is_none()
        && parsed.fragment().is_none()
}

impl LockedPackage {
    /// Parse the [`Self::source`] string into a typed [`Source`].
    ///
    /// Returns `None` when [`Self::source`] is `None`. Returns
    /// `Some(Err(_))` for malformed source strings — the legacy
    /// [`is_safe_source`] would also reject the same input.
    ///
    /// This is an *additive* accessor — the underlying `source: Option<String>`
    /// field is preserved for backwards compatibility; consumers
    /// migrate to typed access site-by-site.
    pub fn source_kind(&self) -> Option<Result<Source, SourceParseError>> {
        self.source.as_deref().map(Source::parse)
    }

    pub(crate) fn source_ref(&self) -> Option<Result<SourceRef<'_>, SourceParseError>> {
        self.source.as_deref().map(SourceRef::parse)
    }

    pub(crate) fn source_id_cow(&self) -> Cow<'static, str> {
        match self.source_ref() {
            Some(Ok(source)) => Cow::Owned(source.source_id()),
            _ => Cow::Borrowed(PackageKey::UNKNOWN_SOURCE_ID),
        }
    }

    /// Three-tuple identity for cross-source collision avoidance.
    /// See [`PackageKey`].
    ///
    /// The lockfile's bookkeeping (sort order, lookup, install
    /// pipeline coordination) keys on this triple to prevent a
    /// registry package and a tarball-URL package with the same
    /// `(name, version)` from clobbering each other's state.
    pub fn package_key(&self) -> PackageKey {
        #[cfg(test)]
        PACKAGE_KEY_CALLS.with(|calls| calls.set(calls.get() + 1));
        let source_id = self.source_id_cow().into_owned();
        PackageKey::new(self.name.clone(), self.version.clone(), source_id)
    }

    pub(crate) fn tarball_field_hint_is_consistent_with(
        &self,
        source: &Option<Result<SourceRef<'_>, SourceParseError>>,
    ) -> bool {
        let Some(hint) = self.tarball.as_deref() else {
            return true;
        };
        if hint.is_empty() {
            return true;
        }
        match source {
            None | Some(Err(_)) | Some(Ok(SourceRef::Registry(_))) => true,
            Some(Ok(_)) => false,
        }
    }

    /// Whether the `tarball` field-hint is consistent with the parsed
    /// source kind.
    ///
    /// The `tarball` field is a dist-URL hint populated when
    /// resolving a Registry package — it lets warm installs skip a
    /// metadata round-trip. For non-Registry sources the URL is
    /// already part of the source identity (e.g. `Source::Tarball
    /// { url }`); a `tarball` hint on those is ill-formed and likely
    /// a sign of conflation between the identity slot and the
    /// optimization slot.
    ///
    /// Returns `true` when consistent:
    /// - source is `None`, OR
    /// - source is `Source::Registry` (any hint is valid), OR
    /// - tarball is `None` / empty (no hint to conflict).
    ///
    /// Returns `false` only for the conflation case: a non-Registry
    /// source kind paired with a non-empty `tarball` hint.
    ///
    /// This is a documented invariant enforced at both writer and
    /// reader: invalid lockfile shapes drop to error, not silent
    /// acceptance (manifest-as-truth).
    pub fn tarball_field_hint_is_consistent(&self) -> bool {
        self.tarball_field_hint_is_consistent_with(&self.source_ref())
    }

    pub(crate) fn lpm_scope_origin_mismatch_with_source(
        &self,
        parsed: &Option<Result<SourceRef<'_>, SourceParseError>>,
    ) -> Option<String> {
        if !self.name.starts_with("@lpm.dev/") {
            return None;
        }
        let Some(Ok(SourceRef::Registry(url))) = parsed else {
            return None;
        };
        if is_lpm_origin(url) {
            None
        } else {
            Some(crate::safe_source_identity(
                self.source.as_deref().unwrap_or_default(),
            ))
        }
    }

    /// Returns a safe source identity if this is a `@lpm.dev/*`
    /// package pointing at a non-lpm.dev origin. Scoped names must always resolve
    /// through the LPM origin (or `http://localhost` for dev),
    /// regardless of what other registries the client is configured to
    /// talk to.
    pub fn lpm_scope_origin_mismatch(&self) -> Option<String> {
        self.lpm_scope_origin_mismatch_with_source(&self.source_ref())
    }

    pub(crate) fn git_metadata_error_with_source(
        &self,
        parsed: &Option<Result<SourceRef<'_>, SourceParseError>>,
    ) -> Option<&'static str> {
        match parsed {
            Some(Ok(SourceRef::Git(url))) => {
                if !is_safe_github_source(url) {
                    return Some("git source is not a pinned public GitHub repository");
                }
                if self.integrity.as_deref().is_none_or(str::is_empty) {
                    return Some("git source is missing archive integrity");
                }
                None
            }
            Some(Ok(_)) | None | Some(Err(_)) => None,
        }
    }

    pub fn git_metadata_error(&self) -> Option<&'static str> {
        self.git_metadata_error_with_source(&self.source_ref())
    }
}

#[cfg(test)]
thread_local! {
    static PACKAGE_KEY_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn reset_package_key_call_count() {
    PACKAGE_KEY_CALLS.with(|calls| calls.set(0));
}

#[cfg(test)]
pub(crate) fn package_key_call_count() -> usize {
    PACKAGE_KEY_CALLS.with(std::cell::Cell::get)
}

/// `https://lpm.dev` (+ subdomains) and `http://localhost` /
/// `127.0.0.1` for local dev. Strict so `https://lpm.dev.evil.com`
/// does NOT match.
fn is_lpm_origin(url_str: &str) -> bool {
    let Ok(parsed) = url::Url::parse(url_str) else {
        return false;
    };
    let scheme = parsed.scheme();
    let host = match parsed.host_str() {
        Some(h) => h.to_ascii_lowercase(),
        None => return false,
    };

    if scheme == "https" {
        return host == "lpm.dev" || host.ends_with(".lpm.dev");
    }
    if scheme == "http" {
        return host == "localhost" || host == "127.0.0.1";
    }
    false
}

/// Whether `name` is a package name LPM accepts in a lockfile: a single
/// path component or `@scope/name`, each a plain component on every
/// platform (no `.` or `..`, separators, drive colons, control characters,
/// trailing dots or spaces, or reserved Windows device names).
pub fn is_valid_package_name(name: &str) -> bool {
    validate_package_name(name).is_ok()
}

fn validate_package_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("name is empty".to_string());
    }
    if name.len() > 214 {
        return Err(format!("name is {} bytes; maximum is 214", name.len()));
    }
    if name.chars().any(|character| {
        character.is_control()
            || matches!(character, '\\' | '<' | '>' | ':' | '"' | '|' | '?' | '*')
    }) {
        return Err("name contains a control character or unsafe path character".to_string());
    }

    let mut components = name.split('/');
    if name.starts_with('@') {
        let scope = components.next().unwrap_or_default();
        let package = components.next().unwrap_or_default();
        if scope.len() == 1 || package.is_empty() || components.next().is_some() {
            return Err("scoped name must have exactly the form @scope/package".to_string());
        }
        validate_package_name_component(scope)?;
        validate_package_name_component(package)?;
    } else {
        if name.contains('/') {
            return Err("unscoped name must contain exactly one path component".to_string());
        }
        validate_package_name_component(name)?;
    }
    Ok(())
}

fn validate_package_name_component(component: &str) -> Result<(), String> {
    if component.is_empty() || matches!(component, "." | "..") {
        return Err("name contains an empty, `.` or `..` path component".to_string());
    }
    if component.ends_with([' ', '.']) {
        return Err("name component cannot end with a space or dot".to_string());
    }
    let device_stem = component
        .trim_start_matches('@')
        .split('.')
        .next()
        .unwrap_or_default()
        .as_bytes();
    let is_reserved = matches!(device_stem.len(), 3 | 4)
        && (device_stem.eq_ignore_ascii_case(b"CON")
            || device_stem.eq_ignore_ascii_case(b"PRN")
            || device_stem.eq_ignore_ascii_case(b"AUX")
            || device_stem.eq_ignore_ascii_case(b"NUL")
            || (device_stem.len() == 4
                && (device_stem[..3].eq_ignore_ascii_case(b"COM")
                    || device_stem[..3].eq_ignore_ascii_case(b"LPT"))
                && matches!(device_stem[3], b'1'..=b'9')));
    if is_reserved {
        return Err("name contains a reserved Windows path component".to_string());
    }
    Ok(())
}

/// Default resolver-name string baked into [`Lockfile::new`]. Matches
/// the current install default (greedy-fusion). Production write sites
/// should pass an explicit name via [`Lockfile::new_with_resolver`] —
/// this constant is the fallback for tests and library consumers that
/// don't care which resolver "produced" the in-memory lockfile.
pub const DEFAULT_RESOLVED_WITH: &str = "greedy-fusion";

impl Lockfile {
    /// Create a new empty lockfile, tagged with the default resolver
    /// name. Production install sites should call
    /// [`Lockfile::new_with_resolver`] instead so the on-disk
    /// `resolved-with` field reflects which engine actually ran
    /// (matters with `LPM_RESOLVER=pubgrub` or `LPM_GREEDY_FUSION=0`).
    pub fn new() -> Self {
        Self::new_with_resolver(DEFAULT_RESOLVED_WITH)
    }

    /// Create a new empty lockfile that records `resolver` as the
    /// engine that produced it. The dispatch at `install.rs` hands
    /// the actually-taken resolver arm name through here so the
    /// on-disk field reflects which engine ran.
    ///
    /// `resolver` is purely informational. Reading it has never been
    /// part of the lockfile contract; consumers must not branch on it.
    pub fn new_with_resolver(resolver: &str) -> Self {
        Lockfile {
            metadata: LockfileMetadata {
                lockfile_version: LOCKFILE_VERSION,
                resolved_with: Some(resolver.to_string()),
                auto_isolated_peer_conflicts: false,
                scoped_peers: false,
            },
            importers: ImporterSnapshots::new(),
            patches: LockfilePatches::new(),
            catalogs: CatalogSnapshots::new(),
            provenance: BTreeMap::new(),
            packages: Vec::new(),
            workspace_packages: BTreeMap::new(),
            root_aliases: BTreeMap::new(),
            root_resolutions: RootResolutions::new(),
            // Populated by `install.rs` from
            // `ResolveResult.ambient_peer_installs` on cold-resolve
            // lockfile writes; empty on warm/lockfile-fast-path
            // returns from `Lockfile::read_fast` until the writer
            // updates an existing lockfile.
            ambient_peer_installs: Vec::new(),
            removed_peers: BTreeMap::new(),
            runtimes: BTreeMap::new(),
        }
    }

    /// True when the lockfile records any peer bindings, ambient peer installs,
    /// importer `peerDependencies`, or local `directory+` packages across the
    /// supplied package rows.
    pub fn has_peer_or_local_directory_state_with_rows<'a>(
        &self,
        packages: impl IntoIterator<Item = &'a LockedPackage>,
    ) -> bool {
        !self.ambient_peer_installs.is_empty()
            || self.importers.values().any(|imp| {
                !imp.peer_dependencies.is_empty() || !imp.ambient_peer_installs.is_empty()
            })
            || packages
                .into_iter()
                .any(locked_package_has_peer_or_local_directory_state)
    }

    /// True when the lockfile records any peer bindings, ambient peer installs,
    /// importer `peerDependencies`, or local `directory+` packages.
    pub fn has_peer_or_local_directory_state(&self) -> bool {
        self.has_peer_or_local_directory_state_with_rows(
            self.packages.iter().chain(self.workspace_packages.values()),
        )
    }

    /// True when a specific workspace importer has any peer bindings, ambient
    /// peer installs, `peerDependencies`, or local `directory+` packages.
    pub fn importer_has_peer_or_local_directory_state(&self, importer: &str) -> bool {
        let Some(imp) = self.importers.get(importer) else {
            return false;
        };
        !imp.peer_dependencies.is_empty()
            || !imp.ambient_peer_installs.is_empty()
            || imp.locked_packages.iter().any(|id| {
                self.workspace_packages
                    .get(id)
                    .is_some_and(locked_package_has_peer_or_local_directory_state)
            })
    }

    /// Add a resolved package. Maintains sorted order by
    /// artifact identity and then exact instance ID. Distinct graph instances
    /// of one artifact occupy separate rows.
    pub fn add_package(&mut self, pkg: LockedPackage) {
        let source_id = pkg.source_id_cow();
        let instance_id = pkg.instance_id;
        match self.packages.binary_search_by(|p| {
            p.name
                .as_str()
                .cmp(pkg.name.as_str())
                .then_with(|| p.version.as_str().cmp(pkg.version.as_str()))
                .then_with(|| p.source_id_cow().as_ref().cmp(source_id.as_ref()))
                .then_with(|| p.instance_id.cmp(&instance_id))
        }) {
            Ok(pos) => self.packages[pos] = pkg,
            Err(pos) => self.packages.insert(pos, pkg),
        }
    }

    /// Replace all packages in one sorted, deduplicated pass, keeping the last
    /// entry on duplicate `(name, version, source_id, instance_id)` identities.
    pub fn set_packages(&mut self, packages: Vec<LockedPackage>) {
        if packages.is_empty() {
            self.packages.clear();
            return;
        }
        let mut keyed: Vec<(Cow<'static, str>, usize, LockedPackage)> = packages
            .into_iter()
            .enumerate()
            .map(|(index, pkg)| (pkg.source_id_cow(), index, pkg))
            .collect();
        keyed.sort_unstable_by(|(l_src, l_idx, l_pkg), (r_src, r_idx, r_pkg)| {
            l_pkg
                .name
                .as_str()
                .cmp(r_pkg.name.as_str())
                .then_with(|| l_pkg.version.as_str().cmp(r_pkg.version.as_str()))
                .then_with(|| l_src.as_ref().cmp(r_src.as_ref()))
                .then_with(|| l_pkg.instance_id.cmp(&r_pkg.instance_id))
                // Reverse insertion index so dedup keeps the last-written entry, matching add_package.
                .then_with(|| r_idx.cmp(l_idx))
        });
        keyed.dedup_by(|right, left| {
            left.2.name == right.2.name
                && left.2.version == right.2.version
                && left.0 == right.0
                && left.2.instance_id == right.2.instance_id
        });
        self.packages = keyed.into_iter().map(|(_, _, pkg)| pkg).collect();
    }

    /// Add one standalone importer graph to a workspace union lockfile.
    pub fn absorb_importer(
        &mut self,
        importer: &str,
        standalone: Lockfile,
    ) -> Result<(), LockfileError> {
        self.absorb_importer_with_peer_schemas(importer, standalone, PeerSchemas::UNKNOWN)
            .map(|_| ())
    }

    /// [`Self::absorb_importer`] for a union whose rows are already known
    /// not to use a peer schema, so the compatibility check skips scanning
    /// every row for it. Returns whether the union's rows moved to new
    /// addresses.
    fn absorb_importer_with_peer_schemas(
        &mut self,
        importer: &str,
        mut standalone: Lockfile,
        known_absent: PeerSchemas,
    ) -> Result<bool, LockfileError> {
        validate_importer_path(importer)?;
        let union_version = self
            .metadata
            .lockfile_version
            .min(standalone.metadata.lockfile_version)
            .clamp(
                LOCKFILE_VERSION_WITH_WORKSPACE_PROJECTIONS,
                LOCKFILE_VERSION,
            );
        let incoming = PeerSchemas::of(&standalone.packages);
        let mixes_incompatible_peer_schemas =
            if union_version >= LOCKFILE_VERSION_WITH_STRUCTURED_PEERS {
                incoming.legacy
                    || !known_absent.legacy
                        && PeerSchemas::union_has(self, |package| !package.peers.is_empty())
            } else {
                incoming.structured
                    || !known_absent.structured
                        && PeerSchemas::union_has(self, |package| !package.peer_edges.is_empty())
            };
        if mixes_incompatible_peer_schemas {
            return Err(LockfileError::Serialize(format!(
                "workspace importer {importer:?} cannot be combined without losing exact peer identity; fresh resolution is required"
            )));
        }
        if union_version < LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES {
            let mut artifact_identities = HashSet::with_capacity(standalone.packages.len());
            if let Some(package) = standalone
                .packages
                .iter()
                .find(|package| !artifact_identities.insert(package.package_key()))
            {
                return Err(LockfileError::Serialize(format!(
                    "workspace importer {importer:?} contains an ambiguous package identity {:?}",
                    package.package_key().lockfile_id()
                )));
            }
        }
        standalone.metadata.lockfile_version = union_version;
        for package in &mut standalone.packages {
            Self::downgrade_package_to_version(package, union_version);
        }
        let mut snapshot = standalone
            .importers
            .get(".")
            .cloned()
            .unwrap_or_default()
            .without_projection();
        snapshot.root_aliases = standalone.root_aliases;
        snapshot.root_resolutions = standalone.root_resolutions;
        snapshot.ambient_peer_installs = standalone.ambient_peer_installs;
        snapshot.patches = standalone.patches;
        snapshot.catalog_resolutions = standalone.catalogs;
        snapshot.provenance = standalone.provenance;
        snapshot.removed_peers = standalone.removed_peers;
        snapshot.auto_isolated_peer_conflicts = standalone.metadata.auto_isolated_peer_conflicts;
        snapshot.scoped_peers = standalone.metadata.scoped_peers;
        if importer == "." {
            self.runtimes = standalone.runtimes;
        }
        if union_version < LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES {
            for root in snapshot.root_resolutions.values_mut() {
                root.instance_id = None;
            }
        }

        let mut addressed_packages = Vec::with_capacity(standalone.packages.len());
        for package in standalone.packages {
            let key = package.package_key();
            let id = workspace_package_id_for_version(&package, union_version);
            addressed_packages.push((key, id, package));
        }
        addressed_packages.sort_unstable_by(
            |(left, _, left_package), (right, _, right_package)| {
                left.name
                    .cmp(&right.name)
                    .then_with(|| left.version.cmp(&right.version))
                    .then_with(|| left.source_id.cmp(&right.source_id))
                    .then_with(|| left_package.instance_id.cmp(&right_package.instance_id))
            },
        );
        addressed_packages.dedup_by(|right, left| right.1 == left.1);

        let readdressed = union_version < self.metadata.lockfile_version
            && self.readdresses_rows_at(union_version);
        if readdressed {
            let (mut workspace_packages, mut importers) =
                self.workspace_union_remapped_to_version(union_version)?;
            Self::insert_workspace_importer(
                &mut workspace_packages,
                &mut importers,
                importer,
                snapshot,
                addressed_packages,
            )?;
            self.workspace_packages = workspace_packages;
            self.importers = importers;
        } else {
            Self::insert_workspace_importer(
                &mut self.workspace_packages,
                &mut self.importers,
                importer,
                snapshot,
                addressed_packages,
            )?;
        }
        self.metadata.lockfile_version = union_version;
        self.metadata.scoped_peers = self.importers.values().any(|imp| imp.scoped_peers)
            && self.importers.iter().all(|(key, imp)| {
                imp.scoped_peers || !self.importer_has_peer_or_local_directory_state(key)
            });
        Ok(readdressed)
    }

    fn insert_workspace_importer(
        workspace_packages: &mut BTreeMap<String, LockedPackage>,
        importers: &mut BTreeMap<String, ImporterSnapshot>,
        importer: &str,
        mut snapshot: ImporterSnapshot,
        addressed_packages: Vec<(PackageKey, String, LockedPackage)>,
    ) -> Result<(), LockfileError> {
        for (_, id, package) in &addressed_packages {
            if let Some(existing) = workspace_packages.get(id)
                && existing != package
            {
                return Err(LockfileError::Serialize(format!(
                    "workspace package id collision for {id}"
                )));
            }
        }

        let mut ids = Vec::with_capacity(addressed_packages.len());
        for (_, id, package) in addressed_packages {
            if !workspace_packages.contains_key(&id) {
                workspace_packages.insert(id.clone(), package);
            }
            ids.push(id);
        }
        snapshot.locked_packages = ids;
        importers.insert(importer.to_string(), snapshot);
        Ok(())
    }

    fn workspace_union_remapped_to_version(
        &self,
        lockfile_version: u32,
    ) -> Result<WorkspaceUnionRows, LockfileError> {
        let mut remapped_ids = HashMap::with_capacity(self.workspace_packages.len());
        let mut downgraded = BTreeMap::new();
        for (old_id, existing_package) in &self.workspace_packages {
            let mut package = existing_package.clone();
            Self::downgrade_package_to_version(&mut package, lockfile_version);
            let new_id = workspace_package_id_for_version(&package, lockfile_version);
            if let Some(existing) = downgraded.get(&new_id)
                && existing != &package
            {
                return Err(LockfileError::Serialize(format!(
                    "workspace package id collision for {new_id}"
                )));
            }
            remapped_ids.insert(old_id.clone(), new_id.clone());
            downgraded.insert(new_id, package);
        }
        let mut remapped_importers = self.importers.clone();
        for snapshot in remapped_importers.values_mut() {
            let mut remapped_snapshot_ids = HashSet::with_capacity(snapshot.locked_packages.len());
            for id in &mut snapshot.locked_packages {
                *id = remapped_ids.get(id.as_str()).cloned().ok_or_else(|| {
                    LockfileError::Serialize(format!(
                        "workspace importer references missing package id {id:?}"
                    ))
                })?;
                if !remapped_snapshot_ids.insert(id.clone()) {
                    return Err(LockfileError::Serialize(
                        "workspace importer contains package instances that cannot be represented by the downgraded lockfile schema"
                            .to_string(),
                    ));
                }
            }
            if lockfile_version < LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES {
                for root in snapshot.root_resolutions.values_mut() {
                    root.instance_id = None;
                }
            }
        }
        Ok((downgraded, remapped_importers))
    }

    /// Label this lockfile with `lockfile_version`: rows drop what that
    /// version can't record, and workspace rows move to their addresses under
    /// it, with every importer that references them. A lockfile without exact
    /// package instances can't be raised to a version that requires them; that
    /// takes a fresh resolution.
    pub fn set_lockfile_version(&mut self, lockfile_version: u32) -> Result<(), LockfileError> {
        let current = self.metadata.lockfile_version;
        if lockfile_version == current {
            return Ok(());
        }
        if lockfile_version > LOCKFILE_VERSION
            || lockfile_version > current && current < LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES
        {
            return Err(LockfileError::Serialize(format!(
                "a version {current} lockfile can't be labelled version {lockfile_version} without a fresh resolution"
            )));
        }
        if self.readdresses_rows_at(lockfile_version) {
            let (workspace_packages, importers) =
                self.workspace_union_remapped_to_version(lockfile_version)?;
            self.workspace_packages = workspace_packages;
            self.importers = importers;
        }
        for package in &mut self.packages {
            Self::downgrade_package_to_version(package, lockfile_version);
        }
        if lockfile_version < LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES {
            for root in self.root_resolutions.values_mut() {
                root.instance_id = None;
            }
        }
        self.metadata.lockfile_version = lockfile_version;
        Ok(())
    }

    /// Whether moving the workspace rows to `lockfile_version` changes any
    /// row's address. Crossing version 17 switches between `sha256:<64-hex>`
    /// and `<name>@<version>#<32-hex>` addresses.
    fn readdresses_rows_at(&self, lockfile_version: u32) -> bool {
        let current = self.metadata.lockfile_version;
        !self.workspace_packages.is_empty()
            && ((current >= LOCKFILE_VERSION_WITH_READABLE_WORKSPACE_IDS)
                != (lockfile_version >= LOCKFILE_VERSION_WITH_READABLE_WORKSPACE_IDS)
                || lockfile_version < LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES
                || self.workspace_packages.values().any(|package| {
                    lockfile_version < LOCKFILE_VERSION_FLAGGING_OPTIONAL_DEPENDENCY_EDGES
                        && !package.optional_dependencies.is_empty()
                        || lockfile_version < LOCKFILE_VERSION_FLAGGING_OPTIONAL_PEER_EDGES
                            && package.peer_edges.iter().any(|edge| edge.optional)
                }))
    }

    /// The newest version this lockfile can be labelled without a fresh
    /// resolution. Rows written before version 14 never recorded which peer
    /// or dependency edges are optional, and a version 14 lockfile records
    /// them only for the rows resolved since, so rows with edges stay at 14
    /// until they are resolved again; a version 13 row whose `libc` this
    /// process hasn't verified keeps the lockfile at 13.
    pub fn upgradable_version(&self) -> u32 {
        self.upgradable_version_of(self.packages.iter().chain(self.workspace_packages.values()))
    }

    /// Label this lockfile with [`Self::upgradable_version`] when that is
    /// newer.
    pub fn upgrade_version(&mut self) -> Result<(), LockfileError> {
        let version = self.upgradable_version();
        if version > self.metadata.lockfile_version {
            self.set_lockfile_version(version)?;
        }
        Ok(())
    }

    /// [`Self::upgradable_version`] for a lockfile holding `rows`, such as an
    /// importer's rows in a workspace union this lockfile projects.
    pub fn upgradable_version_of<'a>(
        &self,
        mut rows: impl Iterator<Item = &'a LockedPackage> + Clone,
    ) -> u32 {
        let version = self.metadata.lockfile_version;
        if !(LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES..LOCKFILE_VERSION).contains(&version)
            || version < LOCKFILE_VERSION_WITH_VERIFIED_LIBC
                && !crate::libc_verification::rows_verified(rows.clone())
        {
            version
        } else if version < LOCKFILE_VERSION_WITH_OPTIONAL_PEER_EDGES
            && rows
                .any(|package| !package.peer_edges.is_empty() || !package.dependencies.is_empty())
        {
            LOCKFILE_VERSION_WITH_VERIFIED_LIBC
        } else {
            LOCKFILE_VERSION
        }
    }

    pub(crate) fn downgrade_package_to_version(package: &mut LockedPackage, lockfile_version: u32) {
        if lockfile_version < LOCKFILE_VERSION_FLAGGING_OPTIONAL_PEER_EDGES {
            for edge in &mut package.peer_edges {
                edge.optional = false;
            }
        }
        if lockfile_version < LOCKFILE_VERSION_FLAGGING_OPTIONAL_DEPENDENCY_EDGES {
            package.optional_dependencies.clear();
        }
        if lockfile_version < LOCKFILE_VERSION_WITH_LOCAL_MANIFEST_FINGERPRINTS {
            package.manifest_fingerprint = None;
        }
        if lockfile_version < LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES {
            package.instance_id = None;
            package.dependency_targets.clear();
            package.peer_targets.clear();
        }
    }

    /// Replace one importer projection and prune union rows no longer
    /// reachable from any importer.
    pub fn replace_importer(
        &mut self,
        importer: &str,
        standalone: Lockfile,
    ) -> Result<(), LockfileError> {
        let is_union = !self.workspace_packages.is_empty()
            || self.importers.keys().any(|key| key != ".")
            || importer != ".";
        if !is_union {
            *self = standalone;
            return Ok(());
        }

        let mut updated = self.clone();
        updated.replace_workspace_importers_in_place([(importer.to_string(), standalone)])?;
        if !updated.has_workspace_projections()
            && updated.patches.is_empty()
            && let Some(root_importer) = updated.importers.get(".")
            && !root_importer.patches.is_empty()
        {
            updated.patches = root_importer.patches.clone();
        }
        *self = updated;
        Ok(())
    }

    /// Replace importer projections one after another, pruning each row
    /// once no importer references it. Rows no importer referenced before
    /// the batch are pruned too.
    ///
    /// Reference counts are taken once for the batch: recomputing the
    /// referenced set after every replacement would cost importers² on
    /// a workspace-wide update.
    fn replace_workspace_importers_in_place(
        &mut self,
        replacements: impl IntoIterator<Item = (String, Lockfile)>,
    ) -> Result<(), LockfileError> {
        let mut references =
            WorkspacePackageReferences::count(&self.importers, self.workspace_packages.len());
        references.prune_unreferenced(&mut self.workspace_packages);
        // Rows leaving the union can't add a peer schema, so absence stays
        // known until an importer brings one in.
        let mut absent = PeerSchemas::absent_from_union(self);
        for (importer, standalone) in replacements {
            validate_importer_path(&importer)?;
            if let Some(previous) = self.importers.remove(&importer) {
                references.release(&previous.locked_packages, &mut self.workspace_packages);
            }
            let incoming = PeerSchemas::of(&standalone.packages);
            if !self.absorb_importer_with_peer_schemas(&importer, standalone, absent)? {
                references.retain(&self.importers[&importer].locked_packages);
                absent.legacy &= !incoming.legacy;
                absent.structured &= !incoming.structured;
            } else {
                // A schema change readdresses every union row.
                references = WorkspacePackageReferences::count(
                    &self.importers,
                    self.workspace_packages.len(),
                );
                absent = PeerSchemas::absent_from_union(self);
            }
        }
        Ok(())
    }

    /// Materialize the standalone lockfile view consumed by one importer.
    pub fn project_importer(&self, importer: &str) -> Result<Self, LockfileError> {
        self.project_importer_impl(importer, true)
    }

    /// Whether this lockfile keeps a workspace union with per-importer
    /// projections, rather than one standalone importer.
    pub fn has_workspace_projections(&self) -> bool {
        self.metadata.lockfile_version >= LOCKFILE_VERSION_WITH_WORKSPACE_PROJECTIONS
            && !(self.workspace_packages.is_empty() && self.importers.keys().all(|key| key == "."))
    }

    /// The root importer's view of a shared lockfile: projected from a
    /// workspace union without copying the union, or the standalone lockfile
    /// itself.
    pub(crate) fn root_importer_from_shared(shared: Arc<Self>) -> Result<Self, LockfileError> {
        if shared.has_workspace_projections() {
            shared.project_validated_root_importer()
        } else {
            Ok(Arc::unwrap_or_clone(shared))
        }
    }

    /// Project the root importer of a lockfile already validated on load,
    /// without checking its rows again.
    fn project_validated_root_importer(&self) -> Result<Self, LockfileError> {
        if self.importers.contains_key(".") {
            return self.project_validated_importer(".");
        }
        Ok(self.project_importer_metadata_from_snapshot(&ImporterSnapshot::default()))
    }

    pub(crate) fn project_validated_importer(&self, importer: &str) -> Result<Self, LockfileError> {
        self.project_importer_impl(importer, false)
    }

    fn project_importer_impl(
        &self,
        importer: &str,
        validate_package_addresses: bool,
    ) -> Result<Self, LockfileError> {
        if self.metadata.lockfile_version < LOCKFILE_VERSION_WITH_WORKSPACE_PROJECTIONS
            || self.workspace_packages.is_empty() && self.importers.keys().all(|key| key == ".")
        {
            if importer == "." {
                return Ok(self.clone());
            }
            return Err(LockfileError::Deserialize(format!(
                "lockfile has no workspace importer {importer:?}"
            )));
        }

        validate_importer_path(importer)?;
        let snapshot = self.importers.get(importer).ok_or_else(|| {
            LockfileError::Deserialize(format!("lockfile has no workspace importer {importer:?}"))
        })?;
        let mut projected = self.project_importer_metadata_from_snapshot(snapshot);

        let mut packages = Vec::with_capacity(snapshot.locked_packages.len());
        if !validate_package_addresses {
            for id in &snapshot.locked_packages {
                let package = self.workspace_packages.get(id).ok_or_else(|| {
                    LockfileError::Deserialize(format!(
                        "workspace importer {importer:?} references missing package id {id:?}"
                    ))
                })?;
                packages.push(package.clone());
            }
            projected.packages = packages;
            return Ok(projected);
        }

        let mut keyed_packages = Vec::with_capacity(snapshot.locked_packages.len());
        for id in &snapshot.locked_packages {
            let package = self.workspace_packages.get(id).ok_or_else(|| {
                LockfileError::Deserialize(format!(
                    "workspace importer {importer:?} references missing package id {id:?}"
                ))
            })?;
            if !workspace_package_id_matches_for_version(
                package,
                self.metadata.lockfile_version,
                id,
            ) {
                return Err(LockfileError::Deserialize(format!(
                    "workspace package {id:?} does not match its content address"
                )));
            }
            keyed_packages.push((package.package_key(), package.clone()));
        }
        keyed_packages.sort_unstable_by(|(left, left_package), (right, right_package)| {
            left.name
                .cmp(&right.name)
                .then_with(|| left.version.cmp(&right.version))
                .then_with(|| left.source_id.cmp(&right.source_id))
                .then_with(|| left_package.instance_id.cmp(&right_package.instance_id))
        });
        if self.metadata.lockfile_version < LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES
            && keyed_packages.windows(2).any(|pair| pair[0].0 == pair[1].0)
        {
            return Err(LockfileError::Deserialize(format!(
                "workspace importer {importer:?} contains an ambiguous package identity"
            )));
        }
        packages.extend(keyed_packages.into_iter().map(|(_, package)| package));
        projected.packages = packages;
        projected.validate_peer_edge_targets()?;
        if projected.metadata.lockfile_version >= LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES {
            projected.validate_instance_graph_in_packages(
                None,
                &projected.packages,
                &projected.root_resolutions,
                &projected.ambient_peer_installs,
                &projected.removed_peers,
                projected.importers.get("."),
                Some(projected.metadata.lockfile_version),
            )?;
        }
        Ok(projected)
    }

    fn project_validated_importer_metadata(&self, importer: &str) -> Result<Self, LockfileError> {
        if self.metadata.lockfile_version < LOCKFILE_VERSION_WITH_WORKSPACE_PROJECTIONS
            || self.workspace_packages.is_empty() && self.importers.keys().all(|key| key == ".")
        {
            if importer == "." {
                return Ok(self.without_packages());
            }
            return Err(LockfileError::Deserialize(format!(
                "lockfile has no workspace importer {importer:?}"
            )));
        }

        validate_importer_path(importer)?;
        let snapshot = self.importers.get(importer).ok_or_else(|| {
            LockfileError::Deserialize(format!("lockfile has no workspace importer {importer:?}"))
        })?;
        Ok(self.project_importer_metadata_from_snapshot(snapshot))
    }

    /// This lockfile without its package rows, copying none of them.
    fn without_packages(&self) -> Self {
        let Self {
            metadata,
            importers,
            patches,
            catalogs,
            provenance,
            packages: _,
            workspace_packages: _,
            root_aliases,
            root_resolutions,
            ambient_peer_installs,
            removed_peers,
            runtimes,
        } = self;
        Self {
            metadata: metadata.clone(),
            importers: importers.clone(),
            patches: patches.clone(),
            catalogs: catalogs.clone(),
            provenance: provenance.clone(),
            packages: Vec::new(),
            workspace_packages: BTreeMap::new(),
            root_aliases: root_aliases.clone(),
            root_resolutions: root_resolutions.clone(),
            ambient_peer_installs: ambient_peer_installs.clone(),
            removed_peers: removed_peers.clone(),
            runtimes: runtimes.clone(),
        }
    }

    fn project_importer_metadata_from_snapshot(&self, snapshot: &ImporterSnapshot) -> Self {
        let mut projected = Lockfile::new_with_resolver(
            self.metadata
                .resolved_with
                .as_deref()
                .unwrap_or(DEFAULT_RESOLVED_WITH),
        );
        projected.metadata.lockfile_version = self.metadata.lockfile_version;
        projected.metadata.auto_isolated_peer_conflicts = snapshot.auto_isolated_peer_conflicts;
        projected.metadata.scoped_peers = snapshot.scoped_peers;
        projected.runtimes = self.runtimes.clone();
        projected.root_aliases = snapshot.root_aliases.clone();
        projected.root_resolutions = snapshot.root_resolutions.clone();
        projected.ambient_peer_installs = snapshot.ambient_peer_installs.clone();
        projected.patches = snapshot.patches.clone();
        projected.catalogs = snapshot.catalog_resolutions.clone();
        projected.provenance = snapshot.provenance.clone();
        projected.removed_peers = snapshot.removed_peers.clone();
        projected
            .importers
            .insert(".".to_string(), snapshot.without_projection());
        projected
    }

    fn validated_importer_packages(
        &self,
        importer: &str,
    ) -> Result<Vec<&LockedPackage>, LockfileError> {
        if self.metadata.lockfile_version < LOCKFILE_VERSION_WITH_WORKSPACE_PROJECTIONS
            || self.workspace_packages.is_empty() && self.importers.keys().all(|key| key == ".")
        {
            if importer == "." {
                return Ok(self.packages.iter().collect());
            }
            return Err(LockfileError::Deserialize(format!(
                "lockfile has no workspace importer {importer:?}"
            )));
        }

        validate_importer_path(importer)?;
        let snapshot = self.importers.get(importer).ok_or_else(|| {
            LockfileError::Deserialize(format!("lockfile has no workspace importer {importer:?}"))
        })?;
        let mut packages = Vec::with_capacity(snapshot.locked_packages.len());
        for id in &snapshot.locked_packages {
            packages.push(self.workspace_packages.get(id).ok_or_else(|| {
                LockfileError::Deserialize(format!(
                    "workspace importer {importer:?} references missing package id {id:?}"
                ))
            })?);
        }
        Ok(packages)
    }

    pub(crate) fn validate_workspace_projections(&self) -> Result<(), LockfileError> {
        if self.metadata.lockfile_version < LOCKFILE_VERSION_WITH_WORKSPACE_PROJECTIONS {
            if !self.workspace_packages.is_empty() {
                return Err(LockfileError::Deserialize(format!(
                    "workspace package projections require lockfile version {}",
                    LOCKFILE_VERSION_WITH_WORKSPACE_PROJECTIONS
                )));
            }
            return Ok(());
        }

        let mut source_id_index: HashMap<&str, usize> = HashMap::new();
        let mut source_ids: Vec<Cow<'static, str>> =
            vec![Cow::Borrowed(PackageKey::UNKNOWN_SOURCE_ID)];
        let mut validated_packages: HashMap<&str, (usize, &LockedPackage, usize)> =
            HashMap::with_capacity(self.workspace_packages.len());
        let mut ordered_ids: Vec<&str> = Vec::with_capacity(self.workspace_packages.len());
        for (idx, (id, package)) in self.workspace_packages.iter().enumerate() {
            if !workspace_package_id_matches_for_version(
                package,
                self.metadata.lockfile_version,
                id,
            ) {
                return Err(LockfileError::Deserialize(format!(
                    "workspace package {id:?} does not match its content address"
                )));
            }
            let src_idx = match package.source.as_deref() {
                Some(raw_source) => {
                    if let Some(&existing) = source_id_index.get(raw_source) {
                        existing
                    } else {
                        let new_idx = source_ids.len();
                        source_ids.push(package.source_id_cow());
                        source_id_index.insert(raw_source, new_idx);
                        new_idx
                    }
                }
                None => 0,
            };
            ordered_ids.push(id.as_str());
            validated_packages.insert(id.as_str(), (idx, package, src_idx));
        }

        let mut referenced = vec![false; self.workspace_packages.len()];
        let mut importer_packages: Vec<&LockedPackage> = Vec::new();
        for (importer, snapshot) in &self.importers {
            validate_importer_path(importer)?;
            let mut previous: Option<(&str, &LockedPackage, &str)> = None;
            importer_packages.clear();
            importer_packages.reserve(snapshot.locked_packages.len());
            for id in &snapshot.locked_packages {
                let &(idx, package, src_idx) =
                    validated_packages.get(id.as_str()).ok_or_else(|| {
                        LockfileError::Deserialize(format!(
                            "workspace importer {importer:?} references missing package id {id:?}"
                        ))
                    })?;
                let source_id = source_ids[src_idx].as_ref();
                if let Some((previous_id, previous_pkg, previous_source_id)) = previous {
                    if previous_id == id {
                        return Err(LockfileError::Deserialize(format!(
                            "workspace importer {importer:?} contains duplicate package id {id:?}"
                        )));
                    }
                    let ordering = previous_pkg
                        .name
                        .cmp(&package.name)
                        .then_with(|| previous_pkg.version.cmp(&package.version))
                        .then_with(|| previous_source_id.cmp(source_id))
                        .then_with(|| previous_pkg.instance_id.cmp(&package.instance_id));
                    if ordering.is_eq()
                        || self.metadata.lockfile_version < LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES
                            && previous_pkg.name == package.name
                            && previous_pkg.version == package.version
                            && previous_source_id == source_id
                    {
                        return Err(LockfileError::Deserialize(format!(
                            "workspace importer {importer:?} contains an ambiguous package identity"
                        )));
                    }
                    if ordering.is_gt() {
                        return Err(LockfileError::Deserialize(format!(
                            "workspace importer {importer:?} package ids are not in package identity order"
                        )));
                    }
                }
                previous = Some((id.as_str(), package, source_id));
                referenced[idx] = true;
                importer_packages.push(package);
            }
            Self::validate_peer_edge_targets_in_packages(
                Some(importer),
                importer_packages.iter().copied(),
            )?;
            if self.metadata.lockfile_version >= LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES {
                self.validate_instance_graph_in_packages(
                    Some(importer),
                    &importer_packages,
                    &snapshot.root_resolutions,
                    &snapshot.ambient_peer_installs,
                    &snapshot.removed_peers,
                    Some(snapshot),
                    None,
                )?;
            }
            if !snapshot.provenance.is_empty() {
                Self::validate_provenance_for_packages(
                    &snapshot.provenance,
                    importer_packages.iter().copied(),
                )
                .map_err(LockfileError::Deserialize)?;
            }
        }
        if let Some((idx, _)) = referenced
            .iter()
            .enumerate()
            .find(|(_, is_referenced)| !**is_referenced)
        {
            let id = ordered_ids[idx];
            return Err(LockfileError::Deserialize(format!(
                "workspace package {id:?} is unreachable from every importer"
            )));
        }
        Ok(())
    }

    /// Package-shape invariants every loaded lockfile package must hold.
    pub fn validate_loaded_package(pkg: &LockedPackage) -> Result<(), LockfileError> {
        Self::validate_loaded_package_with_source(pkg, &pkg.source_ref())
    }

    pub(crate) fn validate_loaded_package_with_source(
        pkg: &LockedPackage,
        parsed_source: &Option<Result<SourceRef<'_>, SourceParseError>>,
    ) -> Result<(), LockfileError> {
        Self::validate_package_identity(pkg)?;
        let is_local_source = match parsed_source {
            Some(Err(error)) => {
                return Err(LockfileError::InvalidPackageField {
                    package: pkg.name.clone(),
                    field: "source",
                    reason: error.to_string(),
                });
            }
            Some(Ok(SourceRef::Tarball(_))) if pkg.integrity.is_none() => {
                return Err(LockfileError::MissingPackageIntegrity {
                    package: pkg.name.clone(),
                    source_kind: "tarball",
                });
            }
            Some(Ok(SourceRef::Git(_))) if pkg.integrity.is_none() => {
                return Err(LockfileError::MissingPackageIntegrity {
                    package: pkg.name.clone(),
                    source_kind: "Git",
                });
            }
            Some(Ok(SourceRef::Directory(_))) if pkg.integrity.is_some() => {
                return Err(LockfileError::UnexpectedPackageIntegrity {
                    package: pkg.name.clone(),
                    source_kind: "directory",
                });
            }
            Some(Ok(SourceRef::Link(_))) if pkg.integrity.is_some() => {
                return Err(LockfileError::UnexpectedPackageIntegrity {
                    package: pkg.name.clone(),
                    source_kind: "link",
                });
            }
            Some(Ok(SourceRef::Directory(_) | SourceRef::Link(_))) => {
                if let Some(fingerprint) = pkg.manifest_fingerprint.as_deref()
                    && !valid_sha256_prefixed_hex(fingerprint)
                {
                    return Err(LockfileError::Deserialize(format!(
                        "package {:?} has an invalid local manifest fingerprint",
                        pkg.name
                    )));
                }
                true
            }
            Some(Ok(_)) | None => false,
        };
        if pkg.manifest_fingerprint.is_some() && !is_local_source {
            return Err(LockfileError::Deserialize(format!(
                "package {:?} has a local manifest fingerprint on a non-local source",
                pkg.name
            )));
        }
        if let Some(source) = pkg.lpm_scope_origin_mismatch_with_source(parsed_source) {
            return Err(LockfileError::InvalidScopeOrigin {
                package: pkg.name.clone(),
                source_identity: source,
            });
        }
        if let Some(reason) = pkg.git_metadata_error_with_source(parsed_source) {
            return Err(LockfileError::Deserialize(format!(
                "package {:?} has invalid git metadata: {reason}",
                pkg.name
            )));
        }
        Ok(())
    }

    pub(crate) fn validate_package_schema_with_source_scratch<'a>(
        pkg: &'a LockedPackage,
        lockfile_version: u32,
        parsed_source: &Option<Result<SourceRef<'_>, SourceParseError>>,
        scratch: &mut SchemaValidationScratch<'a>,
    ) -> Result<(), LockfileError> {
        let local_source = matches!(
            parsed_source,
            Some(Ok(SourceRef::Directory(_) | SourceRef::Link(_)))
        );
        if lockfile_version >= LOCKFILE_VERSION_WITH_LOCAL_MANIFEST_FINGERPRINTS
            && local_source
            && pkg.manifest_fingerprint.is_none()
        {
            return Err(LockfileError::Deserialize(format!(
                "package {:?} is a mutable local source without a manifest fingerprint",
                pkg.name
            )));
        }
        if lockfile_version < LOCKFILE_VERSION_WITH_LOCAL_MANIFEST_FINGERPRINTS
            && pkg.manifest_fingerprint.is_some()
        {
            return Err(LockfileError::Deserialize(format!(
                "package {:?} uses local manifest fingerprint metadata before lockfile version {}",
                pkg.name, LOCKFILE_VERSION_WITH_LOCAL_MANIFEST_FINGERPRINTS
            )));
        }
        if lockfile_version >= LOCKFILE_VERSION_WITH_STRUCTURED_PEERS && !pkg.peers.is_empty() {
            return Err(LockfileError::Deserialize(format!(
                "package {:?} uses legacy peer metadata in lockfile version {}",
                pkg.name, LOCKFILE_VERSION_WITH_STRUCTURED_PEERS
            )));
        }
        if lockfile_version < LOCKFILE_VERSION_FLAGGING_OPTIONAL_DEPENDENCY_EDGES
            && !pkg.optional_dependencies.is_empty()
        {
            return Err(LockfileError::Deserialize(format!(
                "package {:?} has optional dependency edges before lockfile version {}",
                pkg.name, LOCKFILE_VERSION_FLAGGING_OPTIONAL_DEPENDENCY_EDGES
            )));
        }
        if lockfile_version < LOCKFILE_VERSION_FLAGGING_OPTIONAL_PEER_EDGES
            && pkg.peer_edges.iter().any(|edge| edge.optional)
        {
            return Err(LockfileError::Deserialize(format!(
                "package {:?} has an optional peer edge before lockfile version {}",
                pkg.name, LOCKFILE_VERSION_FLAGGING_OPTIONAL_PEER_EDGES
            )));
        }
        if lockfile_version < LOCKFILE_VERSION_WITH_STRUCTURED_PEERS && !pkg.peer_edges.is_empty() {
            return Err(LockfileError::Deserialize(format!(
                "package {:?} uses structured peer metadata before lockfile version {}",
                pkg.name, LOCKFILE_VERSION_WITH_STRUCTURED_PEERS
            )));
        }
        let exact_instance_schema = lockfile_version >= LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES;
        if exact_instance_schema && pkg.instance_id.is_none() {
            return Err(LockfileError::Deserialize(format!(
                "package {:?} is missing instance-id in lockfile version {}",
                pkg.name, LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES
            )));
        }
        if !exact_instance_schema
            && (pkg.instance_id.is_some()
                || !pkg.dependency_targets.is_empty()
                || !pkg.peer_targets.is_empty())
        {
            return Err(LockfileError::Deserialize(format!(
                "package {:?} uses exact instance metadata before lockfile version {}",
                pkg.name, LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES
            )));
        }
        scratch.dependency_slots.clear();
        if !pkg.dependencies.is_empty() {
            scratch.dependency_slots.reserve(pkg.dependencies.len());
            for dependency in &pkg.dependencies {
                let Some(at) = dependency.rfind('@') else {
                    return Err(LockfileError::Deserialize(format!(
                        "package {:?} has malformed dependency edge {:?}: missing exact version separator",
                        pkg.name, dependency
                    )));
                };
                let (local_name, version_with_separator) = dependency.split_at(at);
                let version = &version_with_separator[1..];
                if local_name.is_empty() || version.is_empty() {
                    return Err(LockfileError::Deserialize(format!(
                        "package {:?} has malformed dependency edge {:?}: local name and exact version are required",
                        pkg.name, dependency
                    )));
                }
                validate_package_name(local_name).map_err(|reason| {
                    LockfileError::Deserialize(format!(
                        "package {:?} has invalid dependency local name {:?}: {reason}",
                        pkg.name, local_name
                    ))
                })?;
                if !is_simple_semver_triple(version)
                    && let Err(error) = node_semver::Version::parse(version)
                    && !(exact_instance_schema && is_source_dependency_id(version))
                {
                    return Err(LockfileError::Deserialize(format!(
                        "package {:?} has invalid dependency exact version or source identity {:?}: {error}",
                        pkg.name, version
                    )));
                }
                if !scratch.dependency_slots.insert(local_name) {
                    return Err(LockfileError::Deserialize(format!(
                        "package {:?} contains duplicate dependency slot {:?}",
                        pkg.name, local_name
                    )));
                }
            }
        }
        if let Some(name) = pkg
            .optional_dependencies
            .iter()
            .find(|name| !scratch.dependency_slots.contains(name.as_str()))
        {
            return Err(LockfileError::Deserialize(format!(
                "package {:?} marks optional dependency {name:?}, which isn't one of its dependency slots",
                pkg.name
            )));
        }
        if !pkg
            .optional_dependencies
            .is_sorted_by(|left, right| left < right)
        {
            return Err(LockfileError::Deserialize(format!(
                "package {:?} lists its optional dependencies out of order or twice",
                pkg.name
            )));
        }
        if exact_instance_schema
            && (pkg.dependency_targets.len() != scratch.dependency_slots.len()
                || !pkg
                    .dependency_targets
                    .keys()
                    .all(|slot| scratch.dependency_slots.contains(slot.as_str())))
        {
            return Err(LockfileError::Deserialize(format!(
                "package {:?} dependency-target slots do not match dependency slots",
                pkg.name
            )));
        }
        if !pkg.alias_dependencies.is_empty() {
            scratch.alias_slots.clear();
            scratch.alias_slots.reserve(pkg.alias_dependencies.len());
            for [local_name, target_name] in &pkg.alias_dependencies {
                validate_package_name(local_name).map_err(|reason| {
                    LockfileError::Deserialize(format!(
                        "package {:?} has invalid alias local name {:?}: {reason}",
                        pkg.name, local_name
                    ))
                })?;
                validate_package_name(target_name).map_err(|reason| {
                    LockfileError::Deserialize(format!(
                        "package {:?} has invalid alias target name {:?}: {reason}",
                        pkg.name, target_name
                    ))
                })?;
                if !scratch.alias_slots.insert(local_name.as_str()) {
                    return Err(LockfileError::Deserialize(format!(
                        "package {:?} contains duplicate alias slot {:?}",
                        pkg.name, local_name
                    )));
                }
                if !scratch.dependency_slots.contains(local_name.as_str()) {
                    return Err(LockfileError::Deserialize(format!(
                        "package {:?} alias slot {:?} has no matching dependency edge",
                        pkg.name, local_name
                    )));
                }
            }
        }
        if pkg.peer_edges.is_empty() {
            if exact_instance_schema && !pkg.peer_targets.is_empty() {
                return Err(LockfileError::Deserialize(format!(
                    "package {:?} peer-target slots do not match peer slots",
                    pkg.name
                )));
            }
        } else {
            scratch.peer_slots.clear();
            scratch.peer_slots.reserve(pkg.peer_edges.len());
            for peer in &pkg.peer_edges {
                if peer.local_name.is_empty()
                    || peer.target_name.is_empty()
                    || peer.target_version.is_empty()
                {
                    return Err(LockfileError::Deserialize(format!(
                        "package {:?} has a structured peer edge with an empty identity field",
                        pkg.name
                    )));
                }
                validate_package_name(&peer.local_name).map_err(|reason| {
                    LockfileError::Deserialize(format!(
                        "package {:?} has invalid peer local name {:?}: {reason}",
                        pkg.name, peer.local_name
                    ))
                })?;
                Self::validate_package_name_and_version(&peer.target_name, &peer.target_version)?;
                if !scratch.peer_slots.insert(peer.local_name.as_str()) {
                    return Err(LockfileError::Deserialize(format!(
                        "package {:?} contains duplicate peer slot {:?}",
                        pkg.name, peer.local_name
                    )));
                }
                if scratch.dependency_slots.contains(peer.local_name.as_str()) {
                    return Err(LockfileError::Deserialize(format!(
                        "package {:?} uses local slot {:?} as both dependency and peer",
                        pkg.name, peer.local_name
                    )));
                }
            }
            if exact_instance_schema
                && (pkg.peer_targets.len() != scratch.peer_slots.len()
                    || !pkg
                        .peer_targets
                        .keys()
                        .all(|slot| scratch.peer_slots.contains(slot.as_str())))
            {
                return Err(LockfileError::Deserialize(format!(
                    "package {:?} peer-target slots do not match peer slots",
                    pkg.name
                )));
            }
        }
        Ok(())
    }

    pub(crate) fn validate_root_resolution_schema(
        root_resolutions: &RootResolutions,
        lockfile_version: u32,
    ) -> Result<(), LockfileError> {
        if lockfile_version < LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES
            && let Some(local_name) = root_resolutions
                .iter()
                .find_map(|(local_name, root)| root.instance_id.map(|_| local_name))
        {
            return Err(LockfileError::Deserialize(format!(
                "root resolution {local_name:?} uses instance-id metadata before lockfile version {}",
                LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES
            )));
        }
        Ok(())
    }

    pub(crate) fn validate_patch_schema(
        patches: &LockfilePatches,
        lockfile_version: u32,
    ) -> Result<(), String> {
        for (key, patch) in patches {
            if patch.original_integrity.as_deref() == Some("") {
                return Err(format!(
                    "patch {key:?} has an empty 'original-integrity'; omit the field instead"
                ));
            }
            for (version, applied) in &patch.applied {
                if applied.original_integrity.is_empty() {
                    return Err(format!(
                        "patch {key:?} applied version {version:?} has an empty 'original-integrity'"
                    ));
                }
            }
            if patch.original_integrity.is_some() && !patch.applied.is_empty() {
                return Err(format!(
                    "patch {key:?} cannot set both 'original-integrity' and 'applied' entries"
                ));
            }
            let is_exact_key = match key.rfind('@') {
                Some(idx) if idx > 0 => {
                    let spec = &key[idx + 1..];
                    node_semver::Version::parse(spec).is_ok_and(|parsed| parsed.to_string() == spec)
                }
                _ => false,
            };
            if is_exact_key {
                if patch.original_integrity.is_none() {
                    return Err(format!("exact patch {key:?} requires 'original-integrity'"));
                }
                if !patch.applied.is_empty() {
                    return Err(format!(
                        "exact patch {key:?} must not contain 'applied' entries"
                    ));
                }
            } else if patch.original_integrity.is_some() {
                return Err(format!(
                    "range or unversioned patch {key:?} must not set 'original-integrity'"
                ));
            }
            if lockfile_version < LOCKFILE_VERSION_WITH_STRUCTURED_PEERS
                && (patch.original_integrity.is_none() || !patch.applied.is_empty())
            {
                return Err(format!(
                    "patch {key:?} uses range-patch metadata before lockfile version {}",
                    LOCKFILE_VERSION_WITH_STRUCTURED_PEERS
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn validate_importer_patch_schema(
        snapshot: &ImporterSnapshot,
        lockfile_version: u32,
    ) -> Result<(), String> {
        if lockfile_version < LOCKFILE_VERSION_WITH_STRUCTURED_PEERS
            && snapshot.allow_unused_patches.is_some()
        {
            return Err(format!(
                "importer uses 'allow-unused-patches' before lockfile version {}",
                LOCKFILE_VERSION_WITH_STRUCTURED_PEERS
            ));
        }
        Self::validate_patch_schema(&snapshot.patches, lockfile_version)
    }

    pub fn validate_package_name_and_version(
        name: &str,
        version: &str,
    ) -> Result<(), LockfileError> {
        validate_package_name(name).map_err(|reason| LockfileError::InvalidPackageField {
            package: name.to_string(),
            field: "name",
            reason,
        })?;
        if !is_simple_semver_triple(version) {
            node_semver::Version::parse(version).map_err(|error| {
                LockfileError::InvalidPackageField {
                    package: name.to_string(),
                    field: "version",
                    reason: error.to_string(),
                }
            })?;
        }
        Ok(())
    }

    pub(crate) fn validate_package_identity(pkg: &LockedPackage) -> Result<(), LockfileError> {
        Self::validate_package_name_and_version(&pkg.name, &pkg.version)?;
        if let Some(integrity) = pkg.integrity.as_deref() {
            if integrity.is_empty() {
                return Err(LockfileError::InvalidPackageField {
                    package: pkg.name.clone(),
                    field: "integrity",
                    reason: "empty 'integrity' is invalid".to_string(),
                });
            }
            let mut digest_buf = [0u8; 64];
            if lpm_common::Integrity::decode_into(integrity, &mut digest_buf).is_none() {
                lpm_common::Sri::parse(integrity).map_err(|error| {
                    LockfileError::InvalidPackageField {
                        package: pkg.name.clone(),
                        field: "integrity",
                        reason: error.to_string(),
                    }
                })?;
            }
        }
        Ok(())
    }

    pub(crate) fn validate_standalone_package_order(
        packages: &[LockedPackage],
    ) -> Result<(), LockfileError> {
        let mut previous: Option<&LockedPackage> = None;
        for package in packages {
            if let Some(prev) = previous {
                let ordering = prev
                    .name
                    .cmp(&package.name)
                    .then_with(|| prev.version.cmp(&package.version))
                    .then_with(|| {
                        if prev.source == package.source {
                            std::cmp::Ordering::Equal
                        } else {
                            prev.source_id_cow().cmp(&package.source_id_cow())
                        }
                    })
                    .then_with(|| prev.instance_id.cmp(&package.instance_id));
                if ordering.is_eq() {
                    return Err(LockfileError::Deserialize(format!(
                        "duplicate package identity {:?}",
                        package.package_key().lockfile_id()
                    )));
                }
                if ordering.is_gt() {
                    return Err(LockfileError::Deserialize(
                        "standalone packages are not in package identity order".to_string(),
                    ));
                }
            }
            previous = Some(package);
        }
        Ok(())
    }

    pub(crate) fn validate_instance_graph(&self) -> Result<(), LockfileError> {
        if self.metadata.lockfile_version < LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES {
            return Ok(());
        }
        self.validate_instance_graph_in_packages(
            None,
            &self.packages,
            &self.root_resolutions,
            &self.ambient_peer_installs,
            &self.removed_peers,
            self.importers.get("."),
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_instance_graph_in_packages<P: std::borrow::Borrow<LockedPackage>>(
        &self,
        importer: Option<&str>,
        packages: &[P],
        root_resolutions: &RootResolutions,
        ambient_peer_installs: &[String],
        removed_peers: &BTreeMap<lpm_common::PackageInstanceId, Vec<String>>,
        importer_snapshot: Option<&ImporterSnapshot>,
        unvalidated_schema_version: Option<u32>,
    ) -> Result<(), LockfileError> {
        let importer_context = || {
            importer
                .map(|importer| format!(" in workspace importer {importer:?}"))
                .unwrap_or_default()
        };
        let mut by_instance: HashMap<lpm_common::PackageInstanceId, usize> =
            HashMap::with_capacity(packages.len());
        let mut schema_scratch =
            unvalidated_schema_version.map(|_| SchemaValidationScratch::default());
        for (idx, item) in packages.iter().enumerate() {
            let package = item.borrow();
            if let Some(lockfile_version) = unvalidated_schema_version {
                Self::validate_package_schema_with_source_scratch(
                    package,
                    lockfile_version,
                    &package.source_ref(),
                    schema_scratch
                        .as_mut()
                        .expect("scratch initialized when version is set"),
                )?;
            }
            let instance_id = package.instance_id.ok_or_else(|| {
                LockfileError::Deserialize(format!(
                    "package {:?}{} is missing instance-id",
                    package.name,
                    importer_context()
                ))
            })?;
            if by_instance.insert(instance_id, idx).is_some() {
                return Err(LockfileError::Deserialize(format!(
                    "duplicate package instance-id {instance_id}{}",
                    importer_context()
                )));
            }
        }
        for item in packages {
            let package = item.borrow();
            if !package.dependency_targets.is_empty() {
                let alias_map: Option<HashMap<&str, &str>> =
                    (!package.alias_dependencies.is_empty()).then(|| {
                        package
                            .alias_dependencies
                            .iter()
                            .map(|pair| (pair[0].as_str(), pair[1].as_str()))
                            .collect()
                    });
                let mut matched_targets = 0usize;
                for dependency in &package.dependencies {
                    let Some(at) = dependency.rfind('@') else {
                        continue;
                    };
                    let local_name = &dependency[..at];
                    let expected_version = &dependency[at + 1..];
                    let Some(target_id) = package.dependency_targets.get(local_name) else {
                        continue;
                    };
                    matched_targets += 1;
                    let &target_idx = by_instance.get(target_id).ok_or_else(|| {
                        LockfileError::Deserialize(format!(
                            "package {:?}{} dependency slot {:?} references missing instance {target_id}",
                            package.name,
                            importer_context(),
                            local_name
                        ))
                    })?;
                    let target = packages[target_idx].borrow();
                    let expected_name = alias_map
                        .as_ref()
                        .and_then(|map| map.get(local_name).copied())
                        .unwrap_or(local_name);
                    let expected_target_value = match target.source_ref() {
                        Some(Ok(SourceRef::Registry(_))) | None => {
                            Cow::Borrowed(target.version.as_str())
                        }
                        Some(Ok(source)) => Cow::Owned(source.source_id()),
                        Some(Err(_)) => continue,
                    };
                    if target.name != expected_name
                        || expected_target_value.as_ref() != expected_version
                    {
                        return Err(LockfileError::Deserialize(format!(
                            "package {:?}{} dependency slot {:?} metadata disagrees with target instance {target_id}",
                            package.name,
                            importer_context(),
                            local_name
                        )));
                    }
                }
                if matched_targets != package.dependency_targets.len() {
                    for local_name in package.dependency_targets.keys() {
                        let has_edge = package.dependencies.iter().any(|dependency| {
                            dependency
                                .rfind('@')
                                .is_some_and(|at| &dependency[..at] == local_name.as_str())
                        });
                        if !has_edge {
                            return Err(LockfileError::Deserialize(format!(
                                "package {:?}{} dependency target {:?} has no matching dependency edge",
                                package.name,
                                importer_context(),
                                local_name
                            )));
                        }
                    }
                }
            }
            for peer in &package.peer_edges {
                let target_id = package.peer_targets.get(&peer.local_name).ok_or_else(|| {
                    LockfileError::Deserialize(format!(
                        "package {:?}{} peer slot {:?} has no exact target",
                        package.name,
                        importer_context(),
                        peer.local_name
                    ))
                })?;
                let &target_idx = by_instance.get(target_id).ok_or_else(|| {
                    LockfileError::Deserialize(format!(
                        "package {:?}{} peer slot {:?} references missing instance {target_id}",
                        package.name,
                        importer_context(),
                        peer.local_name
                    ))
                })?;
                let target = packages[target_idx].borrow();
                let wrapper_id = match target.source_ref() {
                    Some(Ok(SourceRef::Registry(_))) | None => None,
                    Some(Ok(source)) => Some(source.source_id()),
                    Some(Err(_)) => continue,
                };
                if target.name != peer.target_name
                    || target.version != peer.target_version
                    || wrapper_id != peer.target_wrapper_id
                {
                    return Err(LockfileError::Deserialize(format!(
                        "package {:?}{} peer slot {:?} metadata disagrees with target instance {target_id}",
                        package.name,
                        importer_context(),
                        peer.local_name
                    )));
                }
            }
        }
        let has_declared_roots = importer_snapshot.is_some();
        let is_declared_root = |local_name: &str| {
            importer_snapshot.is_none_or(|snapshot| {
                snapshot.dependencies.contains_key(local_name)
                    || snapshot.dev_dependencies.contains_key(local_name)
                    || snapshot.optional_dependencies.contains_key(local_name)
            })
        };
        // An importer's own workspace peer installed from the store is a root
        // too, though no dependency declares it: only the member's own
        // directory under the member's name, so a peer name can't make any
        // other row reachable.
        let peer_roots = importer_snapshot.map(|snapshot| &snapshot.peer_dependencies);
        let is_own_workspace_peer = |local_name: &str, target: &LockedPackage| {
            target.name == local_name
                && peer_roots.is_some_and(|peers| peers.contains_key(local_name))
                && matches!(target.source_ref(), Some(Ok(SourceRef::Directory(_))))
        };
        if !ambient_peer_installs.is_empty() && !has_declared_roots {
            return Err(LockfileError::Deserialize(format!(
                "ambient peer roots{} require an importer snapshot",
                importer_context()
            )));
        }

        let is_own_required_peer = |local_name: &str| {
            importer_snapshot.is_some_and(|snapshot| {
                if snapshot.peer_dependencies.contains_key(local_name)
                    && !snapshot
                        .optional_peer_dependencies
                        .iter()
                        .any(|opt| opt == local_name)
                {
                    return true;
                }
                snapshot.peer_dependencies.iter().any(|(peer_key, spec)| {
                    if snapshot
                        .optional_peer_dependencies
                        .iter()
                        .any(|opt| opt == peer_key)
                    {
                        return false;
                    }
                    let effective_spec: &str = if let Some(catalog_tail) =
                        spec.strip_prefix("catalog:")
                    {
                        let cat_name = if catalog_tail.is_empty() {
                            "default"
                        } else {
                            catalog_tail
                        };
                        snapshot
                            .catalog_resolutions
                            .get(cat_name)
                            .and_then(|c| c.get(peer_key))
                            .or_else(|| self.catalogs.get(cat_name).and_then(|c| c.get(peer_key)))
                            .map_or(spec.as_str(), |entry| entry.specifier.as_str())
                    } else {
                        spec.as_str()
                    };
                    effective_spec.strip_prefix("npm:").is_some_and(|rest| {
                        let target = match rest.rfind('@') {
                            Some(pos) if pos > 0 => &rest[..pos],
                            _ => rest,
                        };
                        target == local_name
                    })
                })
            })
        };
        let track_peer_targets = !ambient_peer_installs.is_empty();
        let mut peer_targeted = if track_peer_targets {
            vec![false; packages.len()]
        } else {
            Vec::new()
        };
        let ambient_roots: Option<HashSet<&str>> = (!ambient_peer_installs.is_empty())
            .then(|| ambient_peer_installs.iter().map(String::as_str).collect());
        let mut pending: Vec<usize> = Vec::with_capacity(root_resolutions.len());
        for (local_name, root) in root_resolutions {
            let target_id = root.instance_id.ok_or_else(|| {
                LockfileError::Deserialize(format!(
                    "root resolution {local_name:?}{} is missing instance-id",
                    importer_context()
                ))
            })?;
            let &target_idx = by_instance.get(&target_id).ok_or_else(|| {
                LockfileError::Deserialize(format!(
                    "root resolution {local_name:?}{} references missing instance {target_id}",
                    importer_context()
                ))
            })?;
            let target = packages[target_idx].borrow();
            if target.name != root.package
                || target.version != root.version
                || target.source != root.source
            {
                return Err(LockfileError::Deserialize(format!(
                    "root resolution {local_name:?}{} metadata disagrees with target instance {target_id}",
                    importer_context()
                )));
            }
            let is_ambient = ambient_roots
                .as_ref()
                .is_some_and(|roots| roots.contains(local_name.as_str()));
            if is_ambient && is_own_required_peer(local_name) {
                pending.push(target_idx);
                if track_peer_targets {
                    peer_targeted[target_idx] = true;
                }
            } else if (is_declared_root(local_name) || is_own_workspace_peer(local_name, target))
                && !is_ambient
            {
                pending.push(target_idx);
            }
        }
        let mut reachable = vec![false; packages.len()];
        while let Some(idx) = pending.pop() {
            if reachable[idx] {
                continue;
            }
            reachable[idx] = true;
            let package = packages[idx].borrow();
            for target_id in package.dependency_targets.values() {
                if let Some(&target_idx) = by_instance.get(target_id)
                    && !reachable[target_idx]
                {
                    pending.push(target_idx);
                }
            }
            for target_id in package.peer_targets.values() {
                if let Some(&target_idx) = by_instance.get(target_id) {
                    if !reachable[target_idx] {
                        pending.push(target_idx);
                    }
                    if track_peer_targets {
                        peer_targeted[target_idx] = true;
                    }
                }
            }
        }
        if !ambient_peer_installs.is_empty() {
            let mut ambient_names = HashSet::with_capacity(ambient_peer_installs.len());
            for local_name in ambient_peer_installs {
                if !ambient_names.insert(local_name.as_str()) {
                    return Err(LockfileError::Deserialize(format!(
                        "duplicate ambient peer root {local_name:?}{}",
                        importer_context()
                    )));
                }
                if importer_snapshot.is_some_and(|snapshot| {
                    snapshot.dependencies.contains_key(local_name)
                        || snapshot.dev_dependencies.contains_key(local_name)
                }) && !importer_snapshot
                    .is_some_and(|snapshot| snapshot.optional_dependencies.contains_key(local_name))
                {
                    return Err(LockfileError::Deserialize(format!(
                        "ambient peer root {local_name:?}{} is already manifest-declared",
                        importer_context()
                    )));
                }
                let target_id = root_resolutions
                    .get(local_name)
                    .and_then(|root| root.instance_id)
                    .ok_or_else(|| {
                        LockfileError::Deserialize(format!(
                            "ambient peer root {local_name:?}{} has no exact root resolution",
                            importer_context()
                        ))
                    })?;
                let target_idx = by_instance.get(&target_id).copied();
                if !target_idx.is_some_and(|idx| reachable[idx]) {
                    return Err(LockfileError::Deserialize(format!(
                        "ambient peer root {local_name:?}{} is unreachable from manifest-declared dependencies",
                        importer_context()
                    )));
                }
                if !target_idx.is_some_and(|idx| peer_targeted[idx]) {
                    return Err(LockfileError::Deserialize(format!(
                        "ambient peer root {local_name:?}{} is no peer of a package manifest-declared dependencies reach",
                        importer_context()
                    )));
                }
            }
        }
        for (consumer_id, peer_names) in removed_peers {
            if !by_instance.contains_key(consumer_id) {
                return Err(LockfileError::Deserialize(format!(
                    "removed-peers entry for {consumer_id}{} references unknown package instance",
                    importer_context()
                )));
            }
            for peer_name in peer_names {
                if peer_name.is_empty() {
                    return Err(LockfileError::Deserialize(format!(
                        "removed-peers entry for {consumer_id}{} contains an empty peer name",
                        importer_context()
                    )));
                }
            }
        }
        if let Some((idx, _)) = reachable
            .iter()
            .enumerate()
            .find(|(_, is_reachable)| !**is_reachable)
        {
            return Err(LockfileError::Deserialize(format!(
                "package {:?}{} is unreachable from every exact root",
                packages[idx].borrow().name,
                importer_context()
            )));
        }
        Ok(())
    }

    pub(crate) fn validate_peer_edge_targets(&self) -> Result<(), LockfileError> {
        Self::validate_peer_edge_targets_in_packages(None, self.packages.iter())
    }

    fn validate_peer_edge_targets_in_packages<'a>(
        importer: Option<&str>,
        packages: impl Iterator<Item = &'a LockedPackage> + Clone,
    ) -> Result<(), LockfileError> {
        if !packages
            .clone()
            .any(|package| !package.peer_edges.is_empty())
        {
            return Ok(());
        }
        let mut targets: HashSet<(&str, &str, Option<Cow<'_, str>>)> =
            HashSet::with_capacity(packages.size_hint().0);
        for package in packages.clone() {
            let wrapper_id = match package.source_ref() {
                Some(Ok(SourceRef::Registry(_))) | None => None,
                Some(Ok(source)) => Some(Cow::Owned(source.source_id())),
                Some(Err(_)) => continue,
            };
            targets.insert((package.name.as_str(), package.version.as_str(), wrapper_id));
        }
        for package in packages {
            for peer in &package.peer_edges {
                let identity = (
                    peer.target_name.as_str(),
                    peer.target_version.as_str(),
                    peer.target_wrapper_id.as_deref().map(Cow::Borrowed),
                );
                if !targets.contains(&identity) {
                    let importer_context = importer
                        .map(|importer| format!(" in workspace importer {importer:?}"))
                        .unwrap_or_default();
                    return Err(LockfileError::Deserialize(format!(
                        "package {:?}{importer_context} peer slot {:?} references missing or source-mismatched target {}@{} wrapper_id={:?}",
                        package.name,
                        peer.local_name,
                        peer.target_name,
                        peer.target_version,
                        peer.target_wrapper_id,
                    )));
                }
            }
        }
        Ok(())
    }

    /// Look up a locked package by name. **Name-only — does NOT
    /// disambiguate cross-source collisions.** Returns the first
    /// match in sort order; under a `(name, version, source_id)`
    /// triple sort that's the lowest-source_id entry for the
    /// lowest-version with this name.
    ///
    /// Prefer [`Self::find_package_by_key`] for new code. This
    /// name-only method is retained for back-compat with callers
    /// (alias resolution etc.) where the name uniquely identifies a
    /// package; non-Registry source kinds landing in the same lockfile
    /// may shadow such lookups.
    pub fn find_package(&self, name: &str) -> Option<&LockedPackage> {
        self.packages
            .binary_search_by(|p| p.name.as_str().cmp(name))
            .ok()
            .map(|idx| &self.packages[idx])
    }

    /// Source-aware lookup keyed by the full `(name, version,
    /// source_id)` triple.
    /// Returns `Some(&LockedPackage)` only when the exact key
    /// matches; under cross-source collision (registry +
    /// tarball-URL with same `name@version`), returns the
    /// requested side, never an ambiguous shadow.
    pub fn find_package_by_key(&self, key: &PackageKey) -> Option<&LockedPackage> {
        self.packages
            .binary_search_by(|p| {
                p.name
                    .as_str()
                    .cmp(key.name.as_str())
                    .then_with(|| p.version.as_str().cmp(key.version.as_str()))
                    .then_with(|| p.source_id_cow().as_ref().cmp(key.source_id.as_str()))
            })
            .ok()
            .map(|idx| &self.packages[idx])
    }

    pub fn set_verified_provenance(
        &mut self,
        key: &PackageKey,
        evidence: LockedProvenance,
    ) -> Option<LockedProvenance> {
        self.provenance.insert(key.lockfile_id(), evidence)
    }

    pub fn verified_provenance(&self, key: &PackageKey) -> Option<&LockedProvenance> {
        self.provenance.get(&key.lockfile_id())
    }

    pub(crate) fn validate_provenance(&self) -> Result<(), String> {
        Self::validate_provenance_for_packages(&self.provenance, self.packages.iter())
    }

    fn validate_provenance_for_packages<'a>(
        provenance: &BTreeMap<String, LockedProvenance>,
        packages: impl Iterator<Item = &'a LockedPackage>,
    ) -> Result<(), String> {
        if provenance.is_empty() {
            return Ok(());
        }
        let mut packages_by_lockfile_id = HashMap::with_capacity(packages.size_hint().0);
        for package in packages {
            packages_by_lockfile_id.insert(package.package_key().lockfile_id(), package);
        }

        for (lockfile_id, evidence) in provenance {
            let Some(package) = packages_by_lockfile_id.get(lockfile_id) else {
                return Err(format!(
                    "provenance entry {lockfile_id:?} does not match any locked package"
                ));
            };
            if !evidence.snapshot.present {
                return Err(format!(
                    "provenance entry {lockfile_id:?} is marked absent; only verified evidence may be locked"
                ));
            }
            for (field, value) in [
                ("subject-name", evidence.subject_name.as_str()),
                ("subject-sha512", evidence.subject_sha512.as_str()),
                ("log-id", evidence.log_id.as_str()),
                ("bundle-sha256", evidence.bundle_sha256.as_str()),
            ] {
                if value.is_empty() {
                    return Err(format!(
                        "provenance entry {lockfile_id:?} has an empty required {field} field"
                    ));
                }
            }
            for (field, value) in [
                ("publisher", evidence.snapshot.publisher.as_deref()),
                ("workflow-path", evidence.snapshot.workflow_path.as_deref()),
                ("workflow-ref", evidence.snapshot.workflow_ref.as_deref()),
                (
                    "attestation-cert-sha256",
                    evidence.snapshot.attestation_cert_sha256.as_deref(),
                ),
            ] {
                if value == Some("") {
                    return Err(format!(
                        "provenance entry {lockfile_id:?} has an empty optional {field} field"
                    ));
                }
            }
            if evidence.subject_sha512.len() != 128
                || !evidence
                    .subject_sha512
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit())
            {
                return Err(format!(
                    "provenance entry {lockfile_id:?} has an invalid subject-sha512 digest"
                ));
            }
            if evidence.log_index < 0 {
                return Err(format!(
                    "provenance entry {lockfile_id:?} has an invalid log-index"
                ));
            }
            let Some(bundle_digest) = evidence.bundle_sha256.strip_prefix("sha256-") else {
                return Err(format!(
                    "provenance entry {lockfile_id:?} has an invalid bundle-sha256 digest"
                ));
            };
            if bundle_digest.len() != 64
                || !bundle_digest.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                return Err(format!(
                    "provenance entry {lockfile_id:?} has an invalid bundle-sha256 digest"
                ));
            }
            let expected_subject = lpm_common::npm_package_purl(&package.name, &package.version);
            if evidence.subject_name != expected_subject {
                return Err(format!(
                    "provenance entry {lockfile_id:?} is bound to subject {:?}, expected {expected_subject:?}",
                    evidence.subject_name
                ));
            }
            let integrity = package.integrity.as_deref().ok_or_else(|| {
                format!(
                    "provenance entry {lockfile_id:?} cannot be bound because the package has no integrity"
                )
            })?;
            let parsed_sri = lpm_common::Sri::parse(integrity).map_err(|error| {
                format!(
                    "provenance entry {lockfile_id:?} cannot be bound to invalid package integrity: {error}"
                )
            })?;
            let Some(parsed_integrity) = parsed_sri
                .single_canonical()
                .filter(|digest| digest.algorithm == lpm_common::integrity::HashAlgorithm::Sha512)
            else {
                return Err(format!(
                    "provenance entry {lockfile_id:?} requires sha512 package integrity"
                ));
            };
            if evidence.subject_sha512 != hex::encode(&parsed_integrity.hash) {
                return Err(format!(
                    "provenance entry {lockfile_id:?} subject-sha512 does not match the locked package integrity"
                ));
            }
        }
        Ok(())
    }
}

impl ValidatedLockfile {
    /// Create an empty validated lockfile with the default resolver marker.
    pub fn new() -> Self {
        Self(Arc::new(Lockfile::new()))
    }

    /// Create an empty validated lockfile with an explicit resolver marker.
    pub fn new_with_resolver(resolver: &str) -> Self {
        Self(Arc::new(Lockfile::new_with_resolver(resolver)))
    }

    /// Borrow the validated lockfile without permitting mutation.
    pub fn as_lockfile(&self) -> &Lockfile {
        &self.0
    }

    /// Cheaply clone the shared [`Arc`] handle to the validated lockfile.
    pub fn as_arc(&self) -> Arc<Lockfile> {
        Arc::clone(&self.0)
    }

    /// Add a validated standalone importer while preserving union invariants.
    pub fn absorb_importer(
        &mut self,
        importer: &str,
        standalone: Self,
    ) -> Result<(), LockfileError> {
        Arc::make_mut(&mut self.0).absorb_importer(importer, Arc::unwrap_or_clone(standalone.0))
    }

    /// [`Lockfile::upgrade_version`]: relabelling keeps every row valid.
    pub fn upgrade_version(&mut self) -> Result<(), LockfileError> {
        if self.0.upgradable_version() > self.0.metadata.lockfile_version {
            Arc::make_mut(&mut self.0).upgrade_version()?;
        }
        Ok(())
    }

    /// Materialize an importer after reusing validation performed at load time.
    pub fn project_importer(&self, importer: &str) -> Result<Lockfile, LockfileError> {
        self.0.project_validated_importer(importer)
    }

    /// Materialize the root importer view after reusing validation performed at load time.
    pub fn project_root_importer(&self) -> Result<Lockfile, LockfileError> {
        if self.0.has_workspace_projections() {
            self.0.project_validated_root_importer()
        } else {
            Ok(Lockfile::clone(&self.0))
        }
    }

    /// Materialize importer metadata without cloning its package rows.
    pub fn project_importer_metadata(&self, importer: &str) -> Result<Lockfile, LockfileError> {
        self.0.project_validated_importer_metadata(importer)
    }

    /// Whether `standalone` is exactly this workspace lockfile's projection of
    /// `importer`, compared row by row without copying the rows. Always false
    /// for a standalone layout, which a rebuilt union wouldn't keep as it is.
    pub fn projects_importer_as(&self, importer: &str, standalone: &Lockfile) -> bool {
        if !self.0.has_workspace_projections() {
            return false;
        }
        let Ok(packages) = self.0.validated_importer_packages(importer) else {
            return false;
        };
        if packages.len() != standalone.packages.len()
            || packages
                .iter()
                .zip(&standalone.packages)
                .any(|(current, staged)| *current != staged)
        {
            return false;
        }
        let Ok(projected) = self.0.project_validated_importer_metadata(importer) else {
            return false;
        };
        let Lockfile {
            metadata,
            importers,
            patches,
            catalogs,
            provenance,
            packages: _,
            workspace_packages,
            root_aliases,
            root_resolutions,
            ambient_peer_installs,
            removed_peers,
            runtimes,
        } = &projected;
        *metadata == standalone.metadata
            && *importers == standalone.importers
            && *patches == standalone.patches
            && *catalogs == standalone.catalogs
            && *provenance == standalone.provenance
            && *workspace_packages == standalone.workspace_packages
            && *root_aliases == standalone.root_aliases
            && *root_resolutions == standalone.root_resolutions
            && *ambient_peer_installs == standalone.ambient_peer_installs
            && *removed_peers == standalone.removed_peers
            && (importer != "." || *runtimes == standalone.runtimes)
    }

    /// Borrow validated package rows in standalone package identity order.
    pub fn importer_packages(&self, importer: &str) -> Result<Vec<&LockedPackage>, LockfileError> {
        self.0.validated_importer_packages(importer)
    }

    /// Serialize one validated importer projection directly to canonical TOML
    /// without cloning package rows or re-running load-boundary validation.
    pub fn project_importer_to_toml(&self, importer: &str) -> Result<String, LockfileError> {
        // When write-time libc normalization would modify any row in the union,
        // normalize and serialize only the selected importer so unrelated
        // importers never downgrade or alter each other's projections.
        if matches!(
            crate::libc_verification::lockfile_for_write(&self.0)?,
            std::borrow::Cow::Owned(_)
        ) {
            return self.project_importer(importer)?.to_toml();
        }
        if self.0.metadata.lockfile_version < LOCKFILE_VERSION_WITH_WORKSPACE_PROJECTIONS
            || self.0.workspace_packages.is_empty() && self.0.importers.keys().all(|key| key == ".")
        {
            if importer == "." {
                return Ok(crate::toml_writer::serialize_lockfile_to_toml(&self.0));
            }
            return Err(LockfileError::Deserialize(format!(
                "lockfile has no workspace importer {importer:?}"
            )));
        }

        validate_importer_path(importer)?;
        let snapshot = self.0.importers.get(importer).ok_or_else(|| {
            LockfileError::Deserialize(format!("lockfile has no workspace importer {importer:?}"))
        })?;
        let packages = self.0.validated_importer_packages(importer)?;
        let metadata = LockfileMetadata {
            lockfile_version: self.0.metadata.lockfile_version,
            resolved_with: Some(
                self.0
                    .metadata
                    .resolved_with
                    .clone()
                    .unwrap_or_else(|| DEFAULT_RESOLVED_WITH.to_string()),
            ),
            auto_isolated_peer_conflicts: snapshot.auto_isolated_peer_conflicts,
            scoped_peers: snapshot.scoped_peers,
        };
        Ok(crate::toml_writer::serialize_projected_importer_to_toml(
            &metadata,
            snapshot,
            &packages,
            &self.0.runtimes,
        ))
    }

    /// Stream one validated importer projection directly to `sink` in small
    /// chunks without allocating a full TOML string. Output is byte-for-byte
    /// identical to [`Self::project_importer_to_toml`].
    pub fn stream_projected_importer_toml<F: FnMut(&[u8])>(
        &self,
        importer: &str,
        mut sink: F,
    ) -> Result<(), LockfileError> {
        if matches!(
            crate::libc_verification::lockfile_for_write(&self.0)?,
            std::borrow::Cow::Owned(_)
        ) {
            let toml = self.project_importer(importer)?.to_toml()?;
            sink(toml.as_bytes());
            return Ok(());
        }
        if self.0.metadata.lockfile_version < LOCKFILE_VERSION_WITH_WORKSPACE_PROJECTIONS
            || self.0.workspace_packages.is_empty() && self.0.importers.keys().all(|key| key == ".")
        {
            if importer == "." {
                let toml = crate::toml_writer::serialize_lockfile_to_toml(&self.0);
                sink(toml.as_bytes());
                return Ok(());
            }
            return Err(LockfileError::Deserialize(format!(
                "lockfile has no workspace importer {importer:?}"
            )));
        }

        validate_importer_path(importer)?;
        let snapshot = self.0.importers.get(importer).ok_or_else(|| {
            LockfileError::Deserialize(format!("lockfile has no workspace importer {importer:?}"))
        })?;
        let packages = self.0.validated_importer_packages(importer)?;
        let metadata = LockfileMetadata {
            lockfile_version: self.0.metadata.lockfile_version,
            resolved_with: Some(
                self.0
                    .metadata
                    .resolved_with
                    .clone()
                    .unwrap_or_else(|| DEFAULT_RESOLVED_WITH.to_string()),
            ),
            auto_isolated_peer_conflicts: snapshot.auto_isolated_peer_conflicts,
            scoped_peers: snapshot.scoped_peers,
        };
        crate::toml_writer::serialize_projected_importer_to_sink(
            &metadata,
            snapshot,
            &packages,
            &self.0.runtimes,
            sink,
        );
        Ok(())
    }

    /// [`Self::update_workspace_importers`] at the newest version the result's
    /// rows allow without a fresh resolution. The rows of importers that keep
    /// their projection move to the version they allow before the
    /// replacements join at theirs, so the union stays older only while a
    /// row still needs it.
    pub fn upgrade_workspace_importers(
        &self,
        retained_importers: &BTreeSet<String>,
        replacements: BTreeMap<String, Lockfile>,
    ) -> Result<Lockfile, LockfileError> {
        let mut updated = Lockfile::clone(&self.0);
        updated
            .importers
            .retain(|importer, _| retained_importers.contains(importer));
        let kept_rows = updated
            .importers
            .iter()
            .filter(|(importer, _)| !replacements.contains_key(*importer))
            .flat_map(|(_, snapshot)| &snapshot.locked_packages)
            .filter_map(|id| updated.workspace_packages.get(id));
        let kept_version = updated.upgradable_version_of(kept_rows);
        let replacements = replacements
            .into_iter()
            .map(|(importer, mut standalone)| {
                standalone.upgrade_version()?;
                Ok((importer, standalone))
            })
            .collect::<Result<Vec<_>, LockfileError>>()?;
        // The union ends at the oldest version any of its rows needs, so it
        // moves up only that far.
        let version = replacements
            .iter()
            .map(|(_, standalone)| standalone.metadata.lockfile_version)
            .fold(kept_version, u32::min);
        if version > updated.metadata.lockfile_version {
            updated.set_lockfile_version(version)?;
        }
        updated.replace_workspace_importers_in_place(replacements)?;
        Ok(updated)
    }

    /// Reuse validated union rows while pruning removed importers and replacing changed ones.
    pub fn update_workspace_importers(
        &self,
        retained_importers: &BTreeSet<String>,
        replacements: BTreeMap<String, Lockfile>,
    ) -> Result<Lockfile, LockfileError> {
        let mut updated = Lockfile::clone(&self.0);
        updated
            .importers
            .retain(|importer, _| retained_importers.contains(importer));
        updated.replace_workspace_importers_in_place(replacements)?;
        Ok(updated)
    }
}

/// Which peer schemas a set of package rows uses, or, where a union's rows
/// are tracked, which ones they are known not to use.
#[derive(Clone, Copy)]
struct PeerSchemas {
    legacy: bool,
    structured: bool,
}

impl PeerSchemas {
    const UNKNOWN: Self = Self {
        legacy: false,
        structured: false,
    };

    fn of(packages: &[LockedPackage]) -> Self {
        Self {
            legacy: packages.iter().any(|package| !package.peers.is_empty()),
            structured: packages
                .iter()
                .any(|package| !package.peer_edges.is_empty()),
        }
    }

    fn absent_from_union(union: &Lockfile) -> Self {
        Self {
            legacy: !Self::union_has(union, |package| !package.peers.is_empty()),
            structured: !Self::union_has(union, |package| !package.peer_edges.is_empty()),
        }
    }

    fn union_has(union: &Lockfile, uses: impl Fn(&LockedPackage) -> bool) -> bool {
        #[cfg(test)]
        UNION_PEER_SCHEMA_SCANS.with(|scans| scans.set(scans.get() + 1));
        union
            .packages
            .iter()
            .chain(union.workspace_packages.values())
            .any(uses)
    }
}

/// How many importer snapshots reference each workspace package row.
struct WorkspacePackageReferences(HashMap<String, usize>);

impl WorkspacePackageReferences {
    fn count(importers: &BTreeMap<String, ImporterSnapshot>, rows: usize) -> Self {
        #[cfg(test)]
        WORKSPACE_REFERENCE_COUNTS.with(|counts| counts.set(counts.get() + 1));
        let mut references = HashMap::with_capacity(rows);
        for snapshot in importers.values() {
            for id in &snapshot.locked_packages {
                *references.entry(id.clone()).or_insert(0) += 1;
            }
        }
        Self(references)
    }

    fn prune_unreferenced(&self, workspace_packages: &mut BTreeMap<String, LockedPackage>) {
        workspace_packages.retain(|id, _| self.0.contains_key(id));
    }

    fn retain(&mut self, ids: &[String]) {
        for id in ids {
            *self.0.entry(id.clone()).or_insert(0) += 1;
        }
    }

    fn release(
        &mut self,
        ids: &[String],
        workspace_packages: &mut BTreeMap<String, LockedPackage>,
    ) {
        for id in ids {
            let Some(count) = self.0.get_mut(id) else {
                continue;
            };
            *count -= 1;
            if *count == 0 {
                self.0.remove(id);
                workspace_packages.remove(id);
            }
        }
    }
}

#[cfg(test)]
thread_local! {
    pub(crate) static WORKSPACE_REFERENCE_COUNTS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
    pub(crate) static UNION_PEER_SCHEMA_SCANS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

impl Default for ValidatedLockfile {
    fn default() -> Self {
        Self::new()
    }
}

impl Default for Lockfile {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Default)]
pub(crate) struct SchemaValidationScratch<'a> {
    dependency_slots: HashSet<&'a str>,
    alias_slots: HashSet<&'a str>,
    peer_slots: HashSet<&'a str>,
}

fn is_simple_semver_segment(bytes: &[u8]) -> bool {
    // Cap fast-path segments at 14 digits (< 10^14 < node_semver::MAX_SAFE_INTEGER)
    // so 15+-digit components defer to `node_semver::Version::parse`.
    match bytes {
        [] => false,
        [b'0'] => true,
        [first, rest @ ..] => {
            (b'1'..=b'9').contains(first) && rest.len() < 14 && rest.iter().all(u8::is_ascii_digit)
        }
    }
}

fn is_simple_semver_triple(value: &str) -> bool {
    let bytes = value.as_bytes();
    let Some(first_dot) = bytes.iter().position(|&b| b == b'.') else {
        return false;
    };
    let rest = &bytes[first_dot + 1..];
    let Some(second_dot) = rest.iter().position(|&b| b == b'.') else {
        return false;
    };
    is_simple_semver_segment(&bytes[..first_dot])
        && is_simple_semver_segment(&rest[..second_dot])
        && is_simple_semver_segment(&rest[second_dot + 1..])
}

fn is_source_dependency_id(value: &str) -> bool {
    matches!(value.as_bytes(), [b'f' | b'l' | b't' | b'g', b'-', hex @ ..]
        if hex.len() == 16
            && hex.iter().all(u8::is_ascii_hexdigit)
            && hex.iter().all(|byte| !byte.is_ascii_uppercase()))
}

/// Validate that a package source URL in the lockfile is safe.
///
/// Accepts HTTPS registries, localhost registries used for development,
/// and public GitHub repositories pinned to an exact lowercase commit.
/// Returns `false` for insecure or credential-bearing network sources.
pub fn is_safe_source(source: &str) -> bool {
    if let Some(raw_url) = source.strip_prefix("registry+") {
        let Ok(url) = url::Url::parse(raw_url) else {
            return false;
        };
        let Some(host) = url.host_str() else {
            return false;
        };
        if !url.username().is_empty() || url.password().is_some() {
            return false;
        }
        return url.scheme() == "https"
            || url.scheme() == "http" && lpm_common::is_loopback_host(host);
    }
    is_safe_github_source(source)
}

fn is_safe_github_source(source: &str) -> bool {
    let Some(raw_url) = source.strip_prefix("git+") else {
        return false;
    };
    let Ok(url) = url::Url::parse(raw_url) else {
        return false;
    };
    let Some(commit) = url.fragment() else {
        return false;
    };
    if commit.len() != 40
        || !commit.bytes().all(|byte| byte.is_ascii_hexdigit())
        || commit.bytes().any(|byte| byte.is_ascii_uppercase())
    {
        return false;
    }
    let mut segments = match url.path_segments() {
        Some(segments) => segments,
        None => return false,
    };
    let owner = segments.next();
    let repository = segments.next();
    url.scheme() == "https"
        && url.host_str() == Some("github.com")
        && url.port().is_none()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && owner.is_some_and(is_safe_github_component)
        && repository.is_some_and(|name| {
            name.strip_suffix(".git")
                .is_some_and(is_safe_github_component)
        })
        && segments.next().is_none()
}

fn is_safe_github_component(value: &str) -> bool {
    !value.is_empty()
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

#[cfg(test)]
mod tarball_hint_tests {
    use super::is_recordable_tarball_hint;

    #[test]
    fn tarball_hint_rejects_every_supported_authority_spelling_with_userinfo() {
        for bad in [
            "https://user:pass@cdn.example/pkg/-/pkg-1.0.0.tgz",
            "https://token@cdn.example/pkg/-/pkg-1.0.0.tgz",
            "https:user:pass@cdn.example/pkg/-/pkg-1.0.0.tgz",
            "https:\\user:pass@cdn.example/pkg/-/pkg-1.0.0.tgz",
            "https:/user@cdn.example/pkg/-/pkg-1.0.0.tgz",
            "https://cdn.example/pkg/-/pkg-1.0.0.tgz?sig=abc",
            "https://cdn.example/pkg/-/pkg-1.0.0.tgz#frag",
            "ftp://cdn.example/pkg/-/pkg-1.0.0.tgz",
        ] {
            assert!(
                !is_recordable_tarball_hint(bad),
                "expected tarball hint to be rejected: {bad}"
            );
        }
        assert!(is_recordable_tarball_hint(
            "https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.0.tgz"
        ));
    }

    #[test]
    fn four_byte_multibyte_package_names_validate_and_round_trip_without_panicking() {
        let source = "registry+https://registry.npmjs.org";
        let valid_integrity = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
        for name in ["éé", "abé", "aaé", "a日", "😀", "@abé/pkg", "@scope/éé"] {
            assert!(
                super::Lockfile::validate_package_name_and_version(name, "1.0.0").is_ok(),
                "expected multibyte package name {name:?} to validate cleanly without panicking"
            );
            let id = lpm_common::PackageInstanceId::derive(name, "1.0.0", source, "root");
            let mut lockfile = super::Lockfile::new();
            lockfile.add_package(super::LockedPackage {
                instance_id: Some(id),
                name: name.to_string(),
                version: "1.0.0".to_string(),
                source: Some(source.to_string()),
                integrity: Some(valid_integrity.to_string()),
                ..super::LockedPackage::default()
            });
            lockfile.root_resolutions.insert(
                name.to_string(),
                super::LockedRootResolution {
                    instance_id: Some(id),
                    package: name.to_string(),
                    version: "1.0.0".to_string(),
                    source: Some(source.to_string()),
                },
            );
            let toml = lockfile.to_toml().expect("serialize multibyte lockfile");
            let parsed = super::Lockfile::from_toml(&toml).expect("parse multibyte lockfile");
            assert_eq!(parsed.packages.len(), 1);
            assert_eq!(parsed.packages[0].name, name);
        }
        for reserved in ["CON", "con", "COM1", "com9", "LPT1", "@scope/COM1"] {
            assert!(
                super::Lockfile::validate_package_name_and_version(reserved, "1.0.0").is_err(),
                "expected reserved Windows device name {reserved:?} to be rejected"
            );
        }
    }

    #[test]
    fn exact_graph_validation_indexes_many_aliased_slots_and_rejects_mismatched_target_name() {
        let source = "registry+https://registry.npmjs.org";
        let valid_integrity = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
        let mut lockfile = super::Lockfile::new();
        let mut deps = Vec::new();
        let mut alias_deps = Vec::new();
        let mut dep_targets = std::collections::BTreeMap::new();
        let mut packages = Vec::new();

        for idx in 0..128 {
            let target_name = format!("real-pkg-{idx}");
            let local_name = format!("alias-pkg-{idx}");
            let id = lpm_common::PackageInstanceId::derive(
                &target_name,
                "1.0.0",
                source,
                &format!("root/{local_name}"),
            );
            deps.push(format!("{local_name}@1.0.0"));
            alias_deps.push([local_name.clone(), target_name.clone()]);
            dep_targets.insert(local_name, id);
            packages.push(super::LockedPackage {
                instance_id: Some(id),
                name: target_name,
                version: "1.0.0".to_string(),
                source: Some(source.to_string()),
                integrity: Some(valid_integrity.to_string()),
                ..super::LockedPackage::default()
            });
        }
        let parent_id = lpm_common::PackageInstanceId::derive("parent", "1.0.0", source, "root");
        packages.push(super::LockedPackage {
            instance_id: Some(parent_id),
            name: "parent".to_string(),
            version: "1.0.0".to_string(),
            source: Some(source.to_string()),
            integrity: Some(valid_integrity.to_string()),
            dependencies: deps,
            alias_dependencies: alias_deps,
            dependency_targets: dep_targets,
            ..super::LockedPackage::default()
        });
        lockfile.set_packages(packages);
        lockfile.root_resolutions.insert(
            "parent".to_string(),
            super::LockedRootResolution {
                instance_id: Some(parent_id),
                package: "parent".to_string(),
                version: "1.0.0".to_string(),
                source: Some(source.to_string()),
            },
        );
        let toml = lockfile.to_toml().expect("serialize alias-heavy lockfile");
        assert!(super::Lockfile::from_toml(&toml).is_ok());

        // Break one alias target name and ensure exact graph validation rejects it on write and load.
        let mut broken = super::Lockfile::from_toml(&toml).unwrap();
        let parent = broken
            .packages
            .iter_mut()
            .find(|pkg| pkg.name == "parent")
            .unwrap();
        parent.alias_dependencies[64][1] = "wrong-target".to_string();
        assert!(
            broken.to_toml().is_err(),
            "aliased slot whose target package name disagrees must be rejected on serialize"
        );
        let broken_toml = toml::to_string_pretty(&broken).expect("encode raw broken lockfile");
        assert!(
            super::Lockfile::from_toml(&broken_toml).is_err(),
            "aliased slot whose target package name disagrees must be rejected on parse"
        );
    }

    #[test]
    fn catalog_aliased_own_required_peer_passes_validation_and_scoped_peers_is_per_importer() {
        let valid_integrity = format!("sha512-{}", "A".repeat(86) + "==");
        let source = "registry+https://registry.npmjs.org";

        // 1. Standalone lockfile with a `catalog:` aliased own required peer must validate.
        let mut standalone = super::Lockfile::new();
        let react_id = lpm_common::PackageInstanceId::derive("react", "18.3.1", source, "root");
        standalone.set_packages(vec![super::LockedPackage {
            instance_id: Some(react_id),
            name: "react".to_string(),
            version: "18.3.1".to_string(),
            source: Some(source.to_string()),
            integrity: Some(valid_integrity),
            ..super::LockedPackage::default()
        }]);
        standalone.root_resolutions.insert(
            "react".to_string(),
            super::LockedRootResolution {
                instance_id: Some(react_id),
                package: "react".to_string(),
                version: "18.3.1".to_string(),
                source: Some(source.to_string()),
            },
        );
        standalone.ambient_peer_installs = vec!["react".to_string()];
        standalone.catalogs.insert(
            "default".to_string(),
            std::collections::BTreeMap::from([(
                "my-react".to_string(),
                super::CatalogSnapshotEntry {
                    specifier: "npm:react@^18.0.0".to_string(),
                    version: "18.3.1".to_string(),
                    reference: "catalog:".to_string(),
                },
            )]),
        );
        standalone.importers.insert(
            ".".to_string(),
            super::ImporterSnapshot {
                peer_dependencies: std::collections::BTreeMap::from([(
                    "my-react".to_string(),
                    "catalog:".to_string(),
                )]),
                ..super::ImporterSnapshot::default()
            },
        );
        standalone.metadata.scoped_peers = standalone.has_peer_or_local_directory_state();
        assert!(standalone.metadata.scoped_peers);
        let toml = standalone
            .to_toml()
            .expect("catalog-aliased own required peer must validate and serialize");
        assert!(super::Lockfile::from_toml(&toml).is_ok());

        // 2. Per-importer `scoped_peers` in a workspace union: refreshing member A must
        //    NOT mark untouched member B (or the workspace union metadata) as scoped_peers.
        let mut member_a = standalone.clone();
        member_a.metadata.scoped_peers = true;

        let mut member_b = standalone.clone();
        member_b.metadata.scoped_peers = false;

        let mut union = super::Lockfile::new();
        union.absorb_importer("packages/a", member_a).unwrap();
        union.absorb_importer("packages/b", member_b).unwrap();

        assert!(
            !union.metadata.scoped_peers,
            "union metadata.scoped_peers must stay false while packages/b still lacks scoped_peers"
        );
        assert!(
            union
                .project_importer("packages/a")
                .unwrap()
                .metadata
                .scoped_peers,
            "packages/a projection must preserve scoped_peers = true"
        );
        assert!(
            !union
                .project_importer("packages/b")
                .unwrap()
                .metadata
                .scoped_peers,
            "packages/b projection must remain scoped_peers = false until refreshed"
        );

        // Once packages/b is refreshed too, union metadata.scoped_peers becomes true.
        let mut member_b_refreshed = standalone;
        member_b_refreshed.metadata.scoped_peers = true;
        union
            .absorb_importer("packages/b", member_b_refreshed)
            .unwrap();
        assert!(
            union.metadata.scoped_peers,
            "union metadata.scoped_peers must become true once all peer-bearing importers are refreshed"
        );
    }
}
