//! v2 store graph-key derivation.
//!
//! A [`GraphKey`] identifies a unique materialization context for a
//! `(name, version)` pair. Two installations whose [`GraphKeyInputs`]
//! match are interchangeable — they can share the same on-disk wrapper
//! at `~/.lpm/store/v2/links/<graph-key>/`.
//!
//! # Inputs hashed (stable order)
//!
//! 1. Schema version tag (`v=6`)
//! 2. `name`
//! 3. `version`
//! 4. Platform tuple `(os, cpu, libc)` — libc empty on non-Linux
//! 5. Linker mode tag (`isolated` | `hoisted`)
//! 6. Sorted structured peer context, including local and canonical names,
//!    version, source identity, and wrapper identity
//! 7. Sorted dep edges: `local => target_name@target_version`
//!    joined by `,`
//! 8. Exact dependency targets: `local => PackageInstanceId`
//! 9. Sorted aliases: `local => canonical_target_name`
//!    joined by `,`
//! 10. Exact peer targets: `local => PackageInstanceId`
//! 11. Sorted root-link names joined by `,`
//! 12. Source-identity disambiguator (`wrapper_id`)
//! 13. Patch fingerprint — `Some("p-…")` for any package carrying a
//!     `lpm.patchedDependencies` entry, `None` otherwise. Folded in so
//!     a project applying a patch gets a distinct link entry: without
//!     it, v2's cross-project sharing of `<store>/v2/links/<key>/...`
//!     dirs would let project A's patched bytes leak into project B.
//! 14. The project's scope, for a package whose files belong to one
//!     project. See [`GraphKey::project_digest`].
//!
//! Those inputs hash to the package's own digest. The key is then the
//! hash of that digest and a closure digest: the source the package
//! was unpacked from and the key of every entry its links lead to. A
//! link entry holds the package's files and links to its dependencies'
//! entries, so two installs can share it only when all of those are
//! the same. See [`GraphKey::linked`].
//!
//! Each component is preceded by a labeled NUL-delimited prefix
//! (e.g. `name=\0...\0`) so cross-component byte boundaries are
//! unambiguous and adding a new component later doesn't collide with
//! existing inputs.
//!
//! # Output shape
//!
//! `<safe_name>@<version>+<short_hash>` where `<short_hash>` is the
//! first 8 hex chars of the BLAKE3 digest. Human-readable so directory
//! listings under `links/` are debuggable; collision-resistant because
//! the full 256-bit digest still uniquely identifies the inputs in the
//! sidecar metadata (see [`crate::v2::link_meta::LinkMeta::graph_key_digest_hex`]).

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};

use lpm_common::PackageInstanceId;

use crate::v2::platform::PlatformTuple;

/// Linker mode tag accepted by [`GraphKeyInputs`].
///
/// Virtual-store link entries under `v2/links/<key>/` always materialize the
/// same sibling-symlink wrapper layout regardless of whether the project root
/// uses isolated or hoisted symlinks, so both variants map to the canonical
/// `"hoisted"` store key (the default linker mode) and share on-disk entries
/// without invalidating existing hoisted stores.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinkerModeTag {
    /// pnpm-style isolated, sibling symlinks under `node_modules/`. Shares the
    /// identical virtual-store link entry layout with [`Self::Hoisted`].
    Isolated,
    /// npm-style hoisted layout (default).
    Hoisted,
}

const CANONICAL_STORE_LINKER_TAG: &[u8] = b"hoisted";

/// Compatibility input for a registry peer whose local and canonical names match.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PeerEntry {
    pub name: String,
    pub version: String,
}

/// Single dep edge: local name in the consumer → target package coords.
///
/// `local` matches the consumer's `package.json > dependencies` key
/// (which differs from the canonical name only for npm-aliased deps —
/// `"strip-ansi-cjs": "npm:strip-ansi@^6"` yields `local =
/// "strip-ansi-cjs"`, `target_name = "strip-ansi"`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DepEdge {
    /// Key from the consumer package's `dependencies` map.
    pub local: String,
    /// Canonical registry name of the target package.
    pub target_name: String,
    /// Exact resolved target version.
    pub target_version: String,
}

/// Identity inputs for one materialization of `(name, version)`.
///
/// Construct via [`GraphKeyInputs::new`], then optionally enrich with
/// `with_peers` / `with_deps` / `with_aliases` / `with_root_link_names`.
/// Hash with [`GraphKey::derive`].
#[derive(Debug, Clone)]
pub struct GraphKeyInputs {
    /// Canonical registry name of the package being materialized.
    pub name: String,
    /// Exact resolved version of the package being materialized.
    pub version: String,
    /// Host platform tuple. See [`PlatformTuple`].
    pub platform: PlatformTuple,
    /// Linker mode under which this wrapper would materialize.
    pub linker_mode: LinkerModeTag,
    /// Peer-context. Empty in hoisted mode (not part of the graph key).
    pub peers: Vec<lpm_common::PeerEdge>,
    /// Dep edges declared in this package's manifest.
    pub deps: Vec<DepEdge>,
    /// Exact provider instance for each dependency-local slot.
    pub dependency_targets: BTreeMap<String, PackageInstanceId>,
    /// npm-alias edges: `local_name → canonical_target_name`.
    /// Subset of [`Self::deps`]; an entry appears iff the dep is aliased
    /// (i.e., consumer's `local` differs from the dep's canonical
    /// registry name). Carried as a separate field rather than derived
    /// from `deps` so the linker contract — which today treats
    /// `LinkTarget.aliases` as identity-bearing alongside
    /// `LinkTarget.dependencies` — stays explicit in the key.
    pub aliases: BTreeMap<String, String>,
    /// Exact provider instance for each peer-local slot.
    pub peer_targets: BTreeMap<String, PackageInstanceId>,
    /// Root-link names this materialization would expose at the project
    /// root (corresponds to [`LinkTarget::root_link_names`]). `None`
    /// means "no override; inherit the linker's default behavior" —
    /// distinguishable from `Some(vec![])` which means "explicitly no
    /// root symlinks." Both are identity-bearing.
    ///
    /// [`LinkTarget::root_link_names`]: ../../../lpm-linker/src/lib.rs
    pub root_link_names: Option<Vec<String>>,
    /// Source-identity disambiguator. Mirrors `LinkTarget.wrapper_id`:
    /// - `None` for `Source::Registry` — registry is the only source
    ///   that doesn't share `(name, version)` namespace with others.
    /// - `Some(<source-id>)` for non-Registry sources (Tarball,
    ///   Directory, Link, Git).
    ///
    /// Folded in so `Source::Registry { foo@1.0.0 }` and
    /// `Source::Tarball { foo@1.0.0 from a custom URL }` produce
    /// distinct keys and never share `links/<key>/` materializations.
    pub wrapper_id: Option<String>,
    /// Patch identity. When the install pipeline detects a
    /// `lpm.patchedDependencies` entry for `(name, version)`, the
    /// caller threads `sha256(patch_bytes || originalIntegrity)`
    /// (truncated to 16 hex chars, prefixed `p-`) through here.
    /// Folded in so a patched install gets its own link directory
    /// and never shares bytes with an unpatched install of the same
    /// coords. `None` for unpatched packages.
    pub patch_fingerprint: Option<String>,
    /// Optional runtime ABI scope for isolating native/scriptable packages in
    /// workspaces whose members pin heterogeneous Node.js ABIs. `None` on
    /// single projects, uniform workspaces, and non-scriptable packages so
    /// their graph keys remain byte-for-byte unchanged.
    pub runtime_abi: Option<String>,
    /// Digest over the source of this package and the keys of the entries
    /// its dependency and peer links lead to. The name, version and source
    /// location of a package don't fix its bytes: a registry can serve
    /// others, and two projects can each hold a local package at the same
    /// relative path. An install computes it for every package at once;
    /// see [`GraphKey::linked`].
    pub closure: [u8; 32],
}

impl GraphKeyInputs {
    /// Minimal inputs: name + version + platform + linker mode. Use
    /// the `with_*` methods to fold in optional dimensions.
    pub fn new(
        name: impl Into<String>,
        version: impl Into<String>,
        platform: PlatformTuple,
        linker_mode: LinkerModeTag,
    ) -> Self {
        Self {
            name: name.into(),
            version: version.into(),
            platform,
            linker_mode,
            peers: Vec::new(),
            deps: Vec::new(),
            dependency_targets: BTreeMap::new(),
            aliases: BTreeMap::new(),
            peer_targets: BTreeMap::new(),
            root_link_names: None,
            wrapper_id: None,
            patch_fingerprint: None,
            runtime_abi: None,
            closure: [0; 32],
        }
    }

    /// Replace the optional runtime ABI disambiguator. `None` keeps the
    /// default shared graph key; `Some(...)` isolates scriptable/native
    /// packages across heterogeneous workspace Node ABIs.
    pub fn with_runtime_abi(mut self, runtime_abi: Option<String>) -> Self {
        self.runtime_abi = runtime_abi;
        self
    }

    /// Replace the closure digest.
    pub fn with_closure(mut self, closure: [u8; 32]) -> Self {
        self.closure = closure;
        self
    }

    /// Replace the source-identity disambiguator. `None` for registry
    /// packages; `Some(...)` for non-Registry sources.
    pub fn with_wrapper_id(mut self, wrapper_id: Option<String>) -> Self {
        self.wrapper_id = wrapper_id;
        self
    }

    /// Replace the patch fingerprint. `None` for unpatched packages;
    /// `Some("p-…")` when a `lpm.patchedDependencies` entry covers
    /// this `(name, version)`.
    pub fn with_patch_fingerprint(mut self, patch_fingerprint: Option<String>) -> Self {
        self.patch_fingerprint = patch_fingerprint;
        self
    }

    /// Replace the peer-context. Order doesn't matter (hashing sorts).
    pub fn with_peers(mut self, peers: impl IntoIterator<Item = PeerEntry>) -> Self {
        self.peers = peers
            .into_iter()
            .map(|peer| lpm_common::PeerEdge::registry(peer.name.clone(), peer.name, peer.version))
            .collect();
        self
    }

    /// Replace the peer context with fully structured identities.
    pub fn with_peer_edges(
        mut self,
        peers: impl IntoIterator<Item = lpm_common::PeerEdge>,
    ) -> Self {
        self.peers = peers.into_iter().collect();
        self
    }

    /// Replace the dep edges. Order doesn't matter (hashing sorts).
    pub fn with_deps(mut self, deps: impl IntoIterator<Item = DepEdge>) -> Self {
        self.deps = deps.into_iter().collect();
        self
    }

    /// Replace the exact dependency-provider map.
    pub fn with_dependency_targets<I, K>(mut self, targets: I) -> Self
    where
        I: IntoIterator<Item = (K, PackageInstanceId)>,
        K: Into<String>,
    {
        self.dependency_targets = targets
            .into_iter()
            .map(|(local, target)| (local.into(), target))
            .collect();
        self
    }

    /// Replace the alias map.
    pub fn with_aliases<I, K, V>(mut self, aliases: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        self.aliases = aliases
            .into_iter()
            .map(|(k, v)| (k.into(), v.into()))
            .collect();
        self
    }

    /// Replace the exact peer-provider map.
    pub fn with_peer_targets<I, K>(mut self, targets: I) -> Self
    where
        I: IntoIterator<Item = (K, PackageInstanceId)>,
        K: Into<String>,
    {
        self.peer_targets = targets
            .into_iter()
            .map(|(local, target)| (local.into(), target))
            .collect();
        self
    }

    /// Set the root-link-name override. Pass `None` to clear it.
    pub fn with_root_link_names(mut self, names: Option<Vec<String>>) -> Self {
        self.root_link_names = names;
        self
    }
}

/// Stable identity for one materialization context, derived from
/// [`GraphKeyInputs`] via BLAKE3.
///
/// The struct holds both the human-readable directory-name form
/// (`<safe>@<ver>+<short_hex>`) and the full 256-bit digest. Disk
/// layout uses [`Self::dir_name`]; the sidecar [`crate::v2::link_meta::LinkMeta`]
/// records [`Self::digest_hex`] so `lpm cache prune` can reconstruct
/// identity without re-hashing.
#[derive(Debug, Clone)]
pub struct GraphKey {
    name: String,
    version: String,
    digest: [u8; 32],
    /// Cached, pre-computed result of `<safe_name>@<version>+<short_hex>`.
    /// Computed once at construction; returned as `&str` by `dir_name()`.
    dir_name: String,
    unshared: bool,
}

impl PartialEq for GraphKey {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name && self.version == other.version && self.digest == other.digest
    }
}

impl Eq for GraphKey {}

impl std::hash::Hash for GraphKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.name.hash(state);
        self.version.hash(state);
        self.digest.hash(state);
    }
}

impl GraphKey {
    /// Schema version, hashed into every key. Bump if the input layout
    /// changes — older wrappers will produce different keys and naturally
    /// GC. An install records it as what the project was last linked with,
    /// since an entry written under another schema is not found again.
    pub const SCHEMA_VERSION: &'static str = "8";

    /// Length of the directory-name suffix in hex chars (8 = 32 bits of the
    /// BLAKE3 digest per `(name, version)` pair, keeping virtual-store
    /// relative symlinks under ext4's 59-byte inline fast-symlink ceiling
    /// while full 256-bit digests stay recorded in link metadata).
    pub const SHORT_HEX_LEN: usize = 8;
    /// Legacy short-hex suffix length from schema v7 and earlier, accepted when
    /// stripping suffixes from pre-existing project stores during upgrade/prune.
    pub const LEGACY_SHORT_HEX_LEN: usize = 16;

    /// Compute the graph key from a complete [`GraphKeyInputs`] struct.
    ///
    /// Peer pinning contributes to the key for every linker mode that
    /// materializes peer siblings inside the shared link entry. Without
    /// this, two installs with the same package/dependency graph but
    /// different peer versions could reuse one link entry and expose
    /// the wrong peer layout.
    pub fn derive(inputs: &GraphKeyInputs) -> Self {
        let mut hasher = schema_hasher();
        hasher.update(b"\0");

        write_field(&mut hasher, b"name", inputs.name.as_bytes());
        write_field(&mut hasher, b"version", inputs.version.as_bytes());

        let platform_str = format_platform(&inputs.platform);
        write_field(&mut hasher, b"platform", platform_str.as_bytes());

        write_field(&mut hasher, b"linker", CANONICAL_STORE_LINKER_TAG);

        let peers_str = format_peers(&inputs.peers);
        write_field(&mut hasher, b"peers", peers_str.as_bytes());

        let edges_str = format_deps(&inputs.deps);
        write_field(&mut hasher, b"edges", edges_str.as_bytes());

        write_exact_targets_btree(
            &mut hasher,
            b"dependency_targets",
            &inputs.dependency_targets,
        );

        let aliases_str = format_aliases(&inputs.aliases);
        write_field(&mut hasher, b"aliases", aliases_str.as_bytes());

        write_exact_targets_btree(&mut hasher, b"peer_targets", &inputs.peer_targets);

        let root_names_str = format_root_link_names(inputs.root_link_names.as_deref());
        write_field(&mut hasher, b"root_link_names", root_names_str.as_bytes());

        // Source-identity disambiguation. Empty for registry packages
        // (the default) so their hash matches the pre-wrapper_id shape.
        let wrapper_str = inputs.wrapper_id.as_deref().unwrap_or("");
        write_field(&mut hasher, b"wrapper_id", wrapper_str.as_bytes());

        // Patch identity. Empty when unpatched. Non-empty entries
        // carry `sha256(patch_bytes || originalIntegrity)` so two
        // semantically identical patches share one link entry, while
        // edits to the patch or the pinned baseline split into a fresh
        // entry.
        let patch_str = inputs.patch_fingerprint.as_deref().unwrap_or("");
        write_field(&mut hasher, b"patch_fingerprint", patch_str.as_bytes());

        let mut own = *hasher.finalize().as_bytes();
        if let Some(abi) = inputs.runtime_abi.as_deref() {
            own = Self::runtime_abi_digest(&own, abi);
        }

        Self::linked(&inputs.name, &inputs.version, &own, &inputs.closure)
    }

    /// The key of the entry for a package whose own inputs hash to `own`
    /// and whose source and links hash to `closure`.
    pub fn linked(name: &str, version: &str, own: &[u8; 32], closure: &[u8; 32]) -> Self {
        Self::from_recorded(name, version, Self::linked_digest(own, closure))
    }

    /// The digest [`Self::linked`] gives a key. An install needs it for a
    /// dependency's entry before it names the entries that link to it.
    pub fn linked_digest(own: &[u8; 32], closure: &[u8; 32]) -> [u8; 32] {
        let mut hasher = schema_hasher();
        hasher.update(b"\0linked\0");
        hasher.update(own);
        hasher.update(closure);
        *hasher.finalize().as_bytes()
    }

    /// The digest of a package's own inputs when its files belong to one
    /// project, which `scope` names. Every other package keeps the digest it
    /// has without a scope.
    pub fn project_digest(own: &[u8; 32], scope: &str) -> [u8; 32] {
        let mut hasher = schema_hasher();
        hasher.update(b"\0project\0");
        hasher.update(own);
        hasher.update(scope.as_bytes());
        *hasher.finalize().as_bytes()
    }

    /// Fold an optional runtime ABI scope into a package's own digest so
    /// scriptable/native packages in workspaces with heterogeneous Node ABIs
    /// materialize into distinct link entries without affecting uniform
    /// workspaces or pure-JS packages.
    pub fn runtime_abi_digest(own: &[u8; 32], runtime_abi: &str) -> [u8; 32] {
        let mut hasher = schema_hasher();
        hasher.update(b"\0runtime_abi\0");
        hasher.update(own);
        hasher.update(runtime_abi.as_bytes());
        *hasher.finalize().as_bytes()
    }

    /// Same semantics as [`Self::derive`] but takes raw component types
    /// directly — bypassing the [`GraphKeyInputs`] / [`DepEdge`] /
    /// [`PeerEntry`] intermediate structs and their string-clone overhead.
    ///
    /// Produces a byte-identical BLAKE3 digest to [`Self::derive`] for
    /// the same logical inputs (invariant enforced by the
    /// `derive_raw_matches_derive` unit test). Prefer this over
    /// `derive` in hot paths that already hold `&LinkTarget` data.
    ///
    /// `raw_deps` — `(local, resolved_version)` pairs from
    ///   `LinkTarget::dependencies`. `aliases` maps each `local` to
    ///   its canonical target name (identity if absent — no alias).
    /// `peers`    — `(canonical_name, resolved_version)` pairs from
    ///   `LinkTarget::peers`.
    #[allow(clippy::too_many_arguments)]
    pub fn derive_raw(
        name: &str,
        version: &str,
        platform: &PlatformTuple,
        linker_tag: LinkerModeTag,
        raw_deps: &[(String, String)],
        aliases: &HashMap<String, String>,
        peers: &[(String, String)],
        root_link_names: Option<&[String]>,
        wrapper_id: Option<&str>,
        patch_fingerprint: Option<&str>,
        closure: &[u8; 32],
    ) -> Self {
        let peer_edges = peers
            .iter()
            .map(|(name, version)| lpm_common::PeerEdge::registry(name, name, version))
            .collect::<Vec<_>>();
        Self::derive_raw_peer_edges(
            name,
            version,
            platform,
            linker_tag,
            raw_deps,
            aliases,
            &peer_edges,
            root_link_names,
            wrapper_id,
            patch_fingerprint,
            closure,
        )
    }

    /// Fully structured variant of [`Self::derive_raw`].
    #[allow(clippy::too_many_arguments)]
    pub fn derive_raw_peer_edges(
        name: &str,
        version: &str,
        platform: &PlatformTuple,
        linker_tag: LinkerModeTag,
        raw_deps: &[(String, String)],
        aliases: &HashMap<String, String>,
        peers: &[lpm_common::PeerEdge],
        root_link_names: Option<&[String]>,
        wrapper_id: Option<&str>,
        patch_fingerprint: Option<&str>,
        closure: &[u8; 32],
    ) -> Self {
        Self::derive_raw_exact_peer_edges(
            name,
            version,
            platform,
            linker_tag,
            raw_deps,
            &HashMap::new(),
            aliases,
            peers,
            &HashMap::new(),
            root_link_names,
            wrapper_id,
            patch_fingerprint,
            closure,
        )
    }

    /// Fully structured raw derivation with exact dependency and peer targets.
    #[allow(clippy::too_many_arguments)]
    pub fn derive_raw_exact_peer_edges(
        name: &str,
        version: &str,
        platform: &PlatformTuple,
        linker_tag: LinkerModeTag,
        raw_deps: &[(String, String)],
        dependency_targets: &HashMap<String, PackageInstanceId>,
        aliases: &HashMap<String, String>,
        peers: &[lpm_common::PeerEdge],
        peer_targets: &HashMap<String, PackageInstanceId>,
        root_link_names: Option<&[String]>,
        wrapper_id: Option<&str>,
        patch_fingerprint: Option<&str>,
        closure: &[u8; 32],
    ) -> Self {
        Self::linked(
            name,
            version,
            &Self::own_digest_raw(
                name,
                version,
                platform,
                linker_tag,
                raw_deps,
                dependency_targets,
                aliases,
                peers,
                peer_targets,
                root_link_names,
                wrapper_id,
                patch_fingerprint,
            ),
            closure,
        )
    }

    /// The digest of a package's own inputs: everything in its key but its
    /// source and what its links lead to.
    #[allow(clippy::too_many_arguments)]
    pub fn own_digest_raw(
        name: &str,
        version: &str,
        platform: &PlatformTuple,
        linker_tag: LinkerModeTag,
        raw_deps: &[(String, String)],
        dependency_targets: &HashMap<String, PackageInstanceId>,
        aliases: &HashMap<String, String>,
        peers: &[lpm_common::PeerEdge],
        peer_targets: &HashMap<String, PackageInstanceId>,
        root_link_names: Option<&[String]>,
        wrapper_id: Option<&str>,
        patch_fingerprint: Option<&str>,
    ) -> [u8; 32] {
        let borrowed_deps: Vec<(&str, &str)> = raw_deps
            .iter()
            .map(|(local, ver)| (local.as_str(), ver.as_str()))
            .collect();
        Self::own_digest_raw_borrowed(
            name,
            version,
            platform,
            linker_tag,
            &borrowed_deps,
            dependency_targets,
            aliases,
            peers,
            peer_targets,
            root_link_names,
            wrapper_id,
            patch_fingerprint,
        )
    }

    /// Borrowed-slice variant of [`Self::own_digest_raw`] that avoids cloning
    /// dependency `(local, value)` strings in hot linker loops.
    #[allow(clippy::too_many_arguments)]
    pub fn own_digest_raw_borrowed(
        name: &str,
        version: &str,
        platform: &PlatformTuple,
        _linker_tag: LinkerModeTag,
        raw_deps: &[(&str, &str)],
        dependency_targets: &HashMap<String, PackageInstanceId>,
        aliases: &HashMap<String, String>,
        peers: &[lpm_common::PeerEdge],
        peer_targets: &HashMap<String, PackageInstanceId>,
        root_link_names: Option<&[String]>,
        wrapper_id: Option<&str>,
        patch_fingerprint: Option<&str>,
    ) -> [u8; 32] {
        let mut hasher = schema_hasher();
        hasher.update(b"\0");

        write_field(&mut hasher, b"name", name.as_bytes());
        write_field(&mut hasher, b"version", version.as_bytes());

        write_platform_direct(&mut hasher, platform);
        write_field(&mut hasher, b"linker", CANONICAL_STORE_LINKER_TAG);

        write_peers_raw_direct(&mut hasher, peers);
        write_deps_raw_direct(&mut hasher, raw_deps, aliases);
        write_exact_targets_hash(&mut hasher, b"dependency_targets", dependency_targets);
        write_aliases_raw_direct(&mut hasher, aliases);
        write_exact_targets_hash(&mut hasher, b"peer_targets", peer_targets);

        let root_names_str = format_root_link_names(root_link_names);
        write_field(&mut hasher, b"root_link_names", root_names_str.as_bytes());

        let wrapper_str = wrapper_id.unwrap_or("");
        write_field(&mut hasher, b"wrapper_id", wrapper_str.as_bytes());

        let patch_str = patch_fingerprint.unwrap_or("");
        write_field(&mut hasher, b"patch_fingerprint", patch_str.as_bytes());

        *hasher.finalize().as_bytes()
    }

    /// Reconstruct a `GraphKey` from a previously-recorded digest. Used
    /// when reading a sidecar [`crate::v2::link_meta::LinkMeta`] back
    /// off disk: callers don't always have the original inputs but
    /// still need a `GraphKey` for path computations.
    pub fn from_recorded(
        name: impl Into<String>,
        version: impl Into<String>,
        digest: [u8; 32],
    ) -> Self {
        let name = name.into();
        let version = version.into();
        let dir_name = compute_dir_name(&name, &version, &digest);
        Self {
            name,
            version,
            digest,
            dir_name,
            unshared: false,
        }
    }

    /// Marks the key's entry as belonging to one project, whose tools may
    /// change and add files in it.
    pub fn into_unshared(mut self) -> Self {
        self.unshared = true;
        self
    }

    /// Whether the key's entry belongs to one project. A key read back from
    /// disk doesn't say; [`crate::v2::link_meta::LinkMeta::unshared`] does.
    #[inline]
    pub fn is_unshared(&self) -> bool {
        self.unshared
    }

    /// Canonical name component (matches the registry-canonical name).
    ///
    /// `#[inline]` so cross-crate hot-loop callers (linker, store-path
    /// helpers) skip the call indirection even without LTO.
    #[inline]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Exact version component.
    #[inline]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Full BLAKE3 digest (256 bits / 32 bytes).
    #[inline]
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    /// Lowercase-hex of the full digest. Used by the sidecar so prune
    /// can re-key without re-running [`Self::derive`].
    pub fn digest_hex(&self) -> String {
        hex::encode(self.digest)
    }

    /// First [`Self::SHORT_HEX_LEN`] hex chars of the digest.
    pub fn short_hex(&self) -> String {
        hex::encode(&self.digest[..Self::SHORT_HEX_LEN / 2])
    }

    /// Pre-compute the canonical `<safe_name>@<version>+<short_hex>` directory
    /// name from a validated 64-char lower-hex digest string.
    pub fn canonical_dir_name_from_hex(
        name: &str,
        version: &str,
        digest_hex: &str,
    ) -> Option<String> {
        Self::canonical_dir_name_with_len(name, version, digest_hex, Self::SHORT_HEX_LEN)
    }

    /// Pre-compute the legacy 16-hex `<safe_name>@<version>+<legacy_hex>`
    /// directory name written by schema v7 and earlier.
    pub fn canonical_legacy_dir_name_from_hex(
        name: &str,
        version: &str,
        digest_hex: &str,
    ) -> Option<String> {
        Self::canonical_dir_name_with_len(name, version, digest_hex, Self::LEGACY_SHORT_HEX_LEN)
    }

    fn canonical_dir_name_with_len(
        name: &str,
        version: &str,
        digest_hex: &str,
        hex_len: usize,
    ) -> Option<String> {
        if digest_hex.len() < hex_len || !digest_hex.is_ascii() {
            return None;
        }
        let safe_name: Cow<str> = if name.contains(['/', '\\']) {
            Cow::Owned(name.replace(['/', '\\'], "+"))
        } else {
            Cow::Borrowed(name)
        };
        Some(format!("{safe_name}@{version}+{}", &digest_hex[..hex_len]))
    }

    /// Returns `true` if `dir_name` matches either the current canonical 8-hex
    /// or legacy 16-hex directory name for `(name, version, digest_hex)` with
    /// zero heap allocations.
    pub fn matches_canonical_dir_name_from_hex(
        dir_name: &str,
        name: &str,
        version: &str,
        digest_hex: &str,
    ) -> bool {
        if !digest_hex.is_ascii() || digest_hex.len() < Self::SHORT_HEX_LEN {
            return false;
        }
        let dir_bytes = dir_name.as_bytes();
        let name_bytes = name.as_bytes();
        let ver_bytes = version.as_bytes();
        let prefix_len = name_bytes.len() + 1 + ver_bytes.len() + 1;
        if dir_bytes.len() <= prefix_len {
            return false;
        }
        for (&db, &nb) in dir_bytes[..name_bytes.len()].iter().zip(name_bytes.iter()) {
            let expected = if nb == b'/' || nb == b'\\' { b'+' } else { nb };
            if db != expected {
                return false;
            }
        }
        if dir_bytes[name_bytes.len()] != b'@' {
            return false;
        }
        let ver_start = name_bytes.len() + 1;
        let ver_end = ver_start + ver_bytes.len();
        if &dir_bytes[ver_start..ver_end] != ver_bytes || dir_bytes[ver_end] != b'+' {
            return false;
        }
        let suffix = &dir_bytes[ver_end + 1..];
        let digest_bytes = digest_hex.as_bytes();
        (suffix.len() == Self::SHORT_HEX_LEN && suffix == &digest_bytes[..Self::SHORT_HEX_LEN])
            || (suffix.len() == Self::LEGACY_SHORT_HEX_LEN
                && digest_bytes.len() >= Self::LEGACY_SHORT_HEX_LEN
                && suffix == &digest_bytes[..Self::LEGACY_SHORT_HEX_LEN])
    }

    /// Legacy 16-hex directory name (`<safe_name>@<version>+<16-hex>`) used to
    /// validate pre-existing store entries during upgrade and pruning.
    pub fn legacy_dir_name(&self) -> String {
        let safe_name = self.name.replace(['/', '\\'], "+");
        let legacy_hex = hex::encode(&self.digest[..Self::LEGACY_SHORT_HEX_LEN / 2]);
        format!("{safe_name}@{}+{legacy_hex}", self.version)
    }

    /// Filesystem-safe directory name under
    /// `~/.lpm/store/v2/links/<dir>/`. Format: `<safe_name>@<version>+<short_hex>`.
    /// `safe_name` replaces `/` and `\` with `+` so scoped packages
    /// (`@scope/pkg`) become a flat directory name (`@scope+pkg@1.2.3+...`).
    ///
    /// Returns a borrow of the pre-computed cached value — zero allocations.
    #[inline]
    pub fn dir_name(&self) -> &str {
        &self.dir_name
    }
}

fn write_exact_targets_btree(
    hasher: &mut blake3::Hasher,
    label: &[u8],
    targets: &BTreeMap<String, PackageInstanceId>,
) {
    hasher.update(label);
    hasher.update(b"=");
    for (index, (local, target)) in targets.iter().enumerate() {
        if index > 0 {
            hasher.update(b",");
        }
        hasher.update(local.as_bytes());
        hasher.update(b"=>");
        hasher.update(target.as_bytes());
    }
    hasher.update(b"\0");
}

fn write_exact_targets_hash(
    hasher: &mut blake3::Hasher,
    label: &[u8],
    targets: &HashMap<String, PackageInstanceId>,
) {
    hasher.update(label);
    hasher.update(b"=");
    let mut sorted = targets.iter().collect::<Vec<_>>();
    sorted.sort_unstable_by_key(|(left, _)| *left);
    for (index, (local, target)) in sorted.into_iter().enumerate() {
        if index > 0 {
            hasher.update(b",");
        }
        hasher.update(local.as_bytes());
        hasher.update(b"=>");
        hasher.update(target.as_bytes());
    }
    hasher.update(b"\0");
}

/// Pre-compute the filesystem-safe directory name for a GraphKey once at
/// construction.
fn compute_dir_name(name: &str, version: &str, digest: &[u8; 32]) -> String {
    // Avoid the replace() allocation for unscoped names (no '/' or '\').
    // Scoped names like "@scope/pkg" need replacement; bare names like "react" don't.
    let safe_name: Cow<str> = if name.contains(['/', '\\']) {
        Cow::Owned(name.replace(['/', '\\'], "+"))
    } else {
        Cow::Borrowed(name)
    };
    let short_hex = hex::encode(&digest[..GraphKey::SHORT_HEX_LEN / 2]);
    format!("{}@{}+{}", safe_name, version, short_hex)
}

fn schema_hasher() -> blake3::Hasher {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"v=");
    hasher.update(GraphKey::SCHEMA_VERSION.as_bytes());
    hasher
}

fn write_field(hasher: &mut blake3::Hasher, label: &[u8], value: &[u8]) {
    hasher.update(label);
    hasher.update(b"=");
    hasher.update(value);
    hasher.update(b"\0");
}

fn format_platform(p: &PlatformTuple) -> String {
    match &p.libc {
        Some(libc) => format!("{}/{}/{}", p.os, p.cpu, libc),
        None => format!("{}/{}/", p.os, p.cpu),
    }
}

fn format_peers(peers: &[lpm_common::PeerEdge]) -> String {
    if peers.is_empty() {
        return String::new();
    }
    let mut sorted: Vec<String> = peers
        .iter()
        .map(|p| {
            format!(
                "{}=>{}@{}#{}",
                p.local_name,
                p.target_name,
                p.target_version,
                p.target_wrapper_id.as_deref().unwrap_or("")
            )
        })
        .collect();
    sorted.sort();
    sorted.join(",")
}

fn format_deps(deps: &[DepEdge]) -> String {
    if deps.is_empty() {
        return String::new();
    }
    let mut sorted: Vec<String> = deps
        .iter()
        .map(|d| format!("{}=>{}@{}", d.local, d.target_name, d.target_version))
        .collect();
    sorted.sort();
    sorted.join(",")
}

fn format_aliases(aliases: &BTreeMap<String, String>) -> String {
    if aliases.is_empty() {
        return String::new();
    }
    aliases
        .iter()
        .map(|(local, canonical)| format!("{local}=>{canonical}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn format_root_link_names(names: Option<&[String]>) -> Cow<'static, str> {
    match names {
        // Distinguishable encoding: `None` (use linker default) vs
        // `Some(vec![])` (explicit empty) vs `Some(vec!["a","b"])`.
        // `None` hashes as the empty marker; `Some([])` hashes with
        // a sentinel prefix so the two states yield different keys.
        //
        // `Cow::Borrowed` for the constant cases avoids a heap allocation
        // per package (~40-50 packages in a typical install have None here).
        None => Cow::Borrowed(""),
        Some([]) => Cow::Borrowed("<explicit-empty>"),
        Some(list) => {
            let mut sorted: Vec<&str> = list.iter().map(String::as_str).collect();
            sorted.sort_unstable();
            Cow::Owned(sorted.join(","))
        }
    }
}

// ── Direct-write helpers for derive_raw ─────────────────────────────────────
// Stream bytes directly into the BLAKE3 hasher, eliminating the intermediate
// String allocations of the old format_*_raw → write_field pattern.
// Each function writes the full field (label + "=" + value + "\0").
// Sort order is byte-identical to sorted-string approach — verified by the
// derive_raw_matches_derive* parity tests.

fn write_platform_direct(hasher: &mut blake3::Hasher, p: &PlatformTuple) {
    hasher.update(b"platform=");
    hasher.update(p.os.as_bytes());
    hasher.update(b"/");
    hasher.update(p.cpu.as_bytes());
    hasher.update(b"/");
    if let Some(libc) = &p.libc {
        hasher.update(libc.as_bytes());
    }
    hasher.update(b"\0");
}

fn write_peers_raw_direct(hasher: &mut blake3::Hasher, peers: &[lpm_common::PeerEdge]) {
    hasher.update(b"peers=");
    if !peers.is_empty() {
        let mut sorted: Vec<&lpm_common::PeerEdge> = peers.iter().collect();
        sorted.sort_unstable_by(|a, b| {
            let a_wrap = a.target_wrapper_id.as_deref().unwrap_or("");
            let b_wrap = b.target_wrapper_id.as_deref().unwrap_or("");
            a.local_name
                .bytes()
                .chain(b"=>".iter().copied())
                .chain(a.target_name.bytes())
                .chain(std::iter::once(b'@'))
                .chain(a.target_version.bytes())
                .chain(std::iter::once(b'#'))
                .chain(a_wrap.bytes())
                .cmp(
                    b.local_name
                        .bytes()
                        .chain(b"=>".iter().copied())
                        .chain(b.target_name.bytes())
                        .chain(std::iter::once(b'@'))
                        .chain(b.target_version.bytes())
                        .chain(std::iter::once(b'#'))
                        .chain(b_wrap.bytes()),
                )
        });
        for (i, peer) in sorted.iter().enumerate() {
            if i > 0 {
                hasher.update(b",");
            }
            hasher.update(peer.local_name.as_bytes());
            hasher.update(b"=>");
            hasher.update(peer.target_name.as_bytes());
            hasher.update(b"@");
            hasher.update(peer.target_version.as_bytes());
            hasher.update(b"#");
            if let Some(wrapper) = peer.target_wrapper_id.as_deref() {
                hasher.update(wrapper.as_bytes());
            }
        }
    }
    hasher.update(b"\0");
}

fn write_deps_raw_direct(
    hasher: &mut blake3::Hasher,
    deps: &[(&str, &str)],
    aliases: &HashMap<String, String>,
) {
    hasher.update(b"edges=");
    if !deps.is_empty() {
        let mut sorted: Vec<(&str, &str, &str)> = deps
            .iter()
            .map(|&(local, ver)| {
                let canonical = aliases.get(local).map_or(local, String::as_str);
                (local, canonical, ver)
            })
            .collect();
        // Sort by "local=>canonical@ver" byte sequence to match the old string sort.
        sorted.sort_unstable_by(|(a_local, a_can, a_ver), (b_local, b_can, b_ver)| {
            a_local
                .bytes()
                .chain(b"=>".iter().copied())
                .chain(a_can.bytes())
                .chain(std::iter::once(b'@'))
                .chain(a_ver.bytes())
                .cmp(
                    b_local
                        .bytes()
                        .chain(b"=>".iter().copied())
                        .chain(b_can.bytes())
                        .chain(std::iter::once(b'@'))
                        .chain(b_ver.bytes()),
                )
        });
        for (i, (local, canonical, ver)) in sorted.iter().enumerate() {
            if i > 0 {
                hasher.update(b",");
            }
            hasher.update(local.as_bytes());
            hasher.update(b"=>");
            hasher.update(canonical.as_bytes());
            hasher.update(b"@");
            hasher.update(ver.as_bytes());
        }
    }
    hasher.update(b"\0");
}

fn write_aliases_raw_direct(hasher: &mut blake3::Hasher, aliases: &HashMap<String, String>) {
    hasher.update(b"aliases=");
    if !aliases.is_empty() {
        let mut sorted: Vec<(&str, &str)> = aliases
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        sorted.sort_unstable_by_key(|(k, _)| *k);
        for (i, (local, canonical)) in sorted.iter().enumerate() {
            if i > 0 {
                hasher.update(b",");
            }
            hasher.update(local.as_bytes());
            hasher.update(b"=>");
            hasher.update(canonical.as_bytes());
        }
    }
    hasher.update(b"\0");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn macos_arm64() -> PlatformTuple {
        PlatformTuple::new("darwin", "arm64", None)
    }

    fn linux_x64_glibc() -> PlatformTuple {
        PlatformTuple::new("linux", "x64", Some("glibc".into()))
    }

    fn linux_x64_musl() -> PlatformTuple {
        PlatformTuple::new("linux", "x64", Some("musl".into()))
    }

    fn base_inputs() -> GraphKeyInputs {
        GraphKeyInputs::new("react", "18.3.0", macos_arm64(), LinkerModeTag::Isolated)
    }

    #[test]
    fn determinism_same_inputs_same_key() {
        let a = GraphKey::derive(&base_inputs());
        let b = GraphKey::derive(&base_inputs());
        assert_eq!(a, b);
        assert_eq!(a.dir_name(), b.dir_name());
    }

    #[test]
    fn input_order_does_not_affect_key() {
        // Peer order shouldn't matter — same set of peers in different
        // order produces the same key.
        let p1 = PeerEntry {
            name: "react".into(),
            version: "18.3.0".into(),
        };
        let p2 = PeerEntry {
            name: "react-dom".into(),
            version: "18.3.0".into(),
        };
        let ordered = base_inputs().with_peers([p1.clone(), p2.clone()]);
        let reversed = base_inputs().with_peers([p2, p1]);
        assert_eq!(GraphKey::derive(&ordered), GraphKey::derive(&reversed));
    }

    #[test]
    fn dep_edge_order_does_not_affect_key() {
        let d1 = DepEdge {
            local: "scheduler".into(),
            target_name: "scheduler".into(),
            target_version: "0.23.0".into(),
        };
        let d2 = DepEdge {
            local: "loose-envify".into(),
            target_name: "loose-envify".into(),
            target_version: "1.4.0".into(),
        };
        let a = base_inputs().with_deps([d1.clone(), d2.clone()]);
        let b = base_inputs().with_deps([d2, d1]);
        assert_eq!(GraphKey::derive(&a), GraphKey::derive(&b));
    }

    #[test]
    fn exact_dependency_target_change_yields_different_key() {
        let first = PackageInstanceId::derive("scheduler", "0.23.0", "registry+npm", "first");
        let second = PackageInstanceId::derive("scheduler", "0.23.0", "registry+npm", "second");
        let edge = DepEdge {
            local: "scheduler".into(),
            target_name: "scheduler".into(),
            target_version: "0.23.0".into(),
        };
        let first_target = base_inputs()
            .with_deps([edge.clone()])
            .with_dependency_targets([("scheduler", first)]);
        let second_target = base_inputs()
            .with_deps([edge])
            .with_dependency_targets([("scheduler", second)]);

        assert_ne!(
            GraphKey::derive(&first_target),
            GraphKey::derive(&second_target)
        );
    }

    #[test]
    fn exact_peer_target_change_yields_different_key() {
        let first = PackageInstanceId::derive("react", "18.3.0", "registry+npm", "first");
        let second = PackageInstanceId::derive("react", "18.3.0", "registry+npm", "second");
        let peer = lpm_common::PeerEdge::registry("react", "react", "18.3.0");
        let first_target = base_inputs()
            .with_peer_edges([peer.clone()])
            .with_peer_targets([("react", first)]);
        let second_target = base_inputs()
            .with_peer_edges([peer])
            .with_peer_targets([("react", second)]);

        assert_ne!(
            GraphKey::derive(&first_target),
            GraphKey::derive(&second_target)
        );
    }

    #[test]
    fn different_libc_yields_different_key() {
        let glibc = GraphKeyInputs::new(
            "esbuild",
            "0.21.0",
            linux_x64_glibc(),
            LinkerModeTag::Isolated,
        );
        let musl = GraphKeyInputs::new(
            "esbuild",
            "0.21.0",
            linux_x64_musl(),
            LinkerModeTag::Isolated,
        );
        assert_ne!(GraphKey::derive(&glibc), GraphKey::derive(&musl));
    }

    #[test]
    fn isolated_and_hoisted_share_the_same_store_graph_key() {
        let isolated = GraphKey::derive(&base_inputs());
        let hoisted = {
            let mut i = base_inputs();
            i.linker_mode = LinkerModeTag::Hoisted;
            GraphKey::derive(&i)
        };
        assert_eq!(isolated, hoisted);
    }

    #[test]
    fn alias_change_yields_different_key() {
        // Aliases are identity-bearing even when the dep edges are
        // otherwise identical. A consumer that declares
        // `"strip-ansi-cjs": "npm:strip-ansi@^6"` materializes a
        // different wrapper than one that just declares `strip-ansi`.
        let no_alias = base_inputs();
        let with_alias = base_inputs().with_aliases([("strip-ansi-cjs", "strip-ansi")]);
        assert_ne!(GraphKey::derive(&no_alias), GraphKey::derive(&with_alias));
    }

    #[test]
    fn root_link_names_distinguishes_none_vs_empty_vs_set() {
        let none_inputs = base_inputs();
        let mut explicit_empty = base_inputs();
        explicit_empty.root_link_names = Some(vec![]);
        let mut named = base_inputs();
        named.root_link_names = Some(vec!["react".into()]);

        let k_none = GraphKey::derive(&none_inputs);
        let k_empty = GraphKey::derive(&explicit_empty);
        let k_named = GraphKey::derive(&named);

        assert_ne!(k_none, k_empty);
        assert_ne!(k_none, k_named);
        assert_ne!(k_empty, k_named);
    }

    #[test]
    fn name_or_version_change_yields_different_key() {
        let a = GraphKey::derive(&base_inputs());
        let mut other_name = base_inputs();
        other_name.name = "preact".into();
        let mut other_ver = base_inputs();
        other_ver.version = "18.3.1".into();
        assert_ne!(a, GraphKey::derive(&other_name));
        assert_ne!(a, GraphKey::derive(&other_ver));
    }

    #[test]
    fn dir_name_format_is_safe_for_scoped_packages() {
        let inputs = GraphKeyInputs::new(
            "@types/node",
            "20.10.0",
            macos_arm64(),
            LinkerModeTag::Isolated,
        );
        let key = GraphKey::derive(&inputs);
        let dir = key.dir_name();
        assert!(dir.starts_with("@types+node@20.10.0+"));
        assert!(!dir.contains('/'));
        assert!(!dir.contains('\\'));
    }

    #[test]
    fn short_hex_is_prefix_of_digest_hex() {
        let key = GraphKey::derive(&base_inputs());
        let full = key.digest_hex();
        let short = key.short_hex();
        assert_eq!(short.len(), GraphKey::SHORT_HEX_LEN);
        assert!(full.starts_with(&short));
    }

    #[test]
    fn from_recorded_round_trips_digest() {
        let key = GraphKey::derive(&base_inputs());
        let recreated = GraphKey::from_recorded(key.name(), key.version(), *key.digest());
        assert_eq!(key, recreated);
        assert_eq!(key.dir_name(), recreated.dir_name());
    }

    #[test]
    fn alias_with_same_logical_set_produces_same_key() {
        // BTreeMap construction order shouldn't matter — both inputs
        // describe the same alias set.
        let a = base_inputs().with_aliases([("foo", "bar"), ("baz", "qux")]);
        let b = base_inputs().with_aliases([("baz", "qux"), ("foo", "bar")]);
        assert_eq!(GraphKey::derive(&a), GraphKey::derive(&b));
    }

    // ── peer-divergent installs MUST produce distinct keys ──
    //
    // If two projects (or the same project across reinstalls) have
    // identical dep edges + linker mode + platform but differ in WHICH
    // version of a peer they pinned, they are semantically different
    // materializations: each consumer's runtime sees a different peer
    // instance. The v2 store's per-graph-key link entries MUST be
    // distinct so the copies of the consumer's bytes don't share state
    // across peer-divergent installs.
    //
    // Previously the resolver didn't auto-install peers, so the
    // distinction rarely surfaced — most peer-declared packages
    // either errored out or relied on the user to install a peer
    // version manually, and the consumer's GraphKey-input `peers` was
    // empty in either case. Auto-install is now the default, so
    // the same consumer (e.g., react-redux) can land with react@18 in
    // project A and react@19 in project B from the same lockfile-fast-
    // path entry. The link-entry isolation has to work.

    #[test]
    fn different_peer_versions_yield_different_keys() {
        // Same consumer, same dep edges, same linker mode, same
        // platform. Only the peer pin differs. Keys must diverge so
        // the link entries can't share bytes across peer-divergent
        // installs.
        let consumer_with_react_18 = base_inputs().with_peers([PeerEntry {
            name: "react".into(),
            version: "18.3.1".into(),
        }]);
        let consumer_with_react_19 = base_inputs().with_peers([PeerEntry {
            name: "react".into(),
            version: "19.0.0".into(),
        }]);
        assert_ne!(
            GraphKey::derive(&consumer_with_react_18),
            GraphKey::derive(&consumer_with_react_19),
            "peer-version divergence MUST split link entries — without this, \
             two projects pinning different react majors would share a \
             single materialization of the consumer's bytes and the virtual-store \
             store would silently corrupt cross-project peer isolation"
        );
    }

    #[test]
    fn different_peer_names_yield_different_keys() {
        // Two consumers with same dep edges but different peer SETS
        // (not just versions). E.g., one peers `react` only; the
        // other peers both `react` and `react-dom`. The keys must
        // distinguish these — the consumer's runtime context differs
        // by which peers are in scope.
        let only_react = base_inputs().with_peers([PeerEntry {
            name: "react".into(),
            version: "18.3.1".into(),
        }]);
        let react_and_dom = base_inputs().with_peers([
            PeerEntry {
                name: "react".into(),
                version: "18.3.1".into(),
            },
            PeerEntry {
                name: "react-dom".into(),
                version: "18.3.1".into(),
            },
        ]);
        assert_ne!(
            GraphKey::derive(&only_react),
            GraphKey::derive(&react_and_dom),
            "different peer sets must split link entries"
        );
    }

    #[test]
    fn every_structured_peer_identity_field_changes_the_key() {
        let base = lpm_common::PeerEdge::registry("react-slot", "react", "18.3.1");
        let base_key = GraphKey::derive(&base_inputs().with_peer_edges([base.clone()]));
        let variants = [
            lpm_common::PeerEdge {
                local_name: "other-slot".into(),
                ..base.clone()
            },
            lpm_common::PeerEdge {
                target_name: "preact-compat".into(),
                ..base.clone()
            },
            lpm_common::PeerEdge {
                target_version: "19.0.0".into(),
                ..base.clone()
            },
            lpm_common::PeerEdge {
                target_wrapper_id: Some("f-local-source".into()),
                ..base.clone()
            },
        ];
        for variant in variants {
            assert_ne!(
                base_key,
                GraphKey::derive(&base_inputs().with_peer_edges([variant]))
            );
        }
        assert_eq!(
            base_key,
            GraphKey::derive(&base_inputs().with_peer_edges([base.optional(true)])),
            "an optional peer links the same provider, so it shares the entry"
        );
    }

    // ── F1 — patch_fingerprint identity ─────────────────────────────
    //
    // **Load-bearing for cross-project patch isolation.** Two projects
    // with identical dep edges + linker mode + platform + peers
    // resolve to the same v2 link entry by design (the sharing
    // invariant unlocks the v2 install hot path). That sharing
    // means project A's mutation of `<store>/v2/links/<key>/...`
    // would propagate to project B via shared materialization. The
    // F1 fix folds patch identity into the key so a patched install
    // gets its own link entry and never collides with an unpatched
    // install (or a different-patch install) of the same coords.

    #[test]
    fn another_closure_yields_a_different_key() {
        assert_ne!(
            GraphKey::derive(&base_inputs().with_closure([1; 32])),
            GraphKey::derive(&base_inputs().with_closure([2; 32])),
        );
    }

    #[test]
    fn f1_patched_vs_unpatched_yields_different_keys() {
        let unpatched = base_inputs();
        let patched = base_inputs().with_patch_fingerprint(Some("p-deadbeefdeadbeef".into()));
        assert_ne!(
            GraphKey::derive(&unpatched),
            GraphKey::derive(&patched),
            "an installed-with-patch wrapper MUST be distinct from an \
             unpatched wrapper of the same coords — without this, \
             project A's patched bytes leak into project B via shared \
             virtual-store link materialization"
        );
    }

    #[test]
    fn f1_different_patch_fingerprints_yield_different_keys() {
        let patch_a = base_inputs().with_patch_fingerprint(Some("p-aaaaaaaaaaaaaaaa".into()));
        let patch_b = base_inputs().with_patch_fingerprint(Some("p-bbbbbbbbbbbbbbbb".into()));
        assert_ne!(
            GraphKey::derive(&patch_a),
            GraphKey::derive(&patch_b),
            "different patch contents (or different originalIntegrity \
             baselines) MUST split link entries"
        );
    }

    #[test]
    fn f1_same_patch_fingerprint_collides_for_sharing() {
        // Two projects applying the SAME patch with the SAME baseline
        // SHOULD share a single link entry — that's the whole point
        // of content-derived fingerprinting. Re-applying byte-identical
        // patches across projects is safe and expensive to duplicate.
        let p1 = base_inputs().with_patch_fingerprint(Some("p-1234567890abcdef".into()));
        let p2 = base_inputs().with_patch_fingerprint(Some("p-1234567890abcdef".into()));
        assert_eq!(GraphKey::derive(&p1), GraphKey::derive(&p2));
    }

    #[test]
    fn f1_unpatched_key_unchanged_by_field_addition() {
        // Defense-in-depth check: the empty-fingerprint default
        // hashes the same way the explicit `with_patch_fingerprint(None)`
        // call does. Together with the empty-string-on-None encoding
        // in `derive`, this preserves the pre-F1 hash for unpatched
        // registry packages so existing on-disk link entries stay
        // valid after the upgrade.
        let default = base_inputs();
        let explicit_none = base_inputs().with_patch_fingerprint(None);
        assert_eq!(GraphKey::derive(&default), GraphKey::derive(&explicit_none));
    }

    #[test]
    fn no_peers_vs_one_peer_yields_different_keys() {
        // Empty peer set vs single-peer set must differ. Important
        // because a consumer with no peer requirements at all
        // (post-R5 optional-peer skip → empty peers field) must NOT
        // collide with a consumer that has the same dep tree plus a
        // single resolved peer.
        let no_peers = base_inputs();
        let one_peer = base_inputs().with_peers([PeerEntry {
            name: "react".into(),
            version: "18.3.1".into(),
        }]);
        assert_ne!(
            GraphKey::derive(&no_peers),
            GraphKey::derive(&one_peer),
            "empty-peer-set must differ from non-empty-peer-set"
        );
    }

    // ── Parity: derive_raw must produce byte-identical keys to derive ─────────

    #[test]
    fn derive_raw_matches_derive_no_extras() {
        // Minimal inputs (no deps, no peers, no aliases).
        let inputs = base_inputs();
        let via_struct = GraphKey::derive(&inputs);
        let via_raw = GraphKey::derive_raw(
            "react",
            "18.3.0",
            &macos_arm64(),
            LinkerModeTag::Isolated,
            &[],
            &HashMap::new(),
            &[],
            None,
            None,
            None,
            &[0; 32],
        );
        assert_eq!(
            via_struct, via_raw,
            "derive_raw must match derive for zero-extra inputs"
        );
    }

    #[test]
    fn derive_raw_matches_derive_with_deps_and_peers() {
        // Full inputs: deps (including aliased), peers, root_link_names,
        // wrapper_id, patch_fingerprint.
        let aliases: HashMap<String, String> =
            [("strip-ansi-cjs".to_owned(), "strip-ansi".to_owned())]
                .into_iter()
                .collect();
        let platform = macos_arm64();

        // Build via GraphKeyInputs (existing API).
        let inputs = GraphKeyInputs::new("foo", "2.0.0", platform.clone(), LinkerModeTag::Isolated)
            .with_deps([
                DepEdge {
                    local: "debug".into(),
                    target_name: "debug".into(),
                    target_version: "4.3.4".into(),
                },
                DepEdge {
                    local: "strip-ansi-cjs".into(),
                    target_name: "strip-ansi".into(),
                    target_version: "6.0.1".into(),
                },
            ])
            .with_aliases([("strip-ansi-cjs".to_owned(), "strip-ansi".to_owned())])
            .with_peers([PeerEntry {
                name: "react".into(),
                version: "18.3.0".into(),
            }])
            .with_root_link_names(Some(vec!["foo".into()]))
            .with_wrapper_id(Some("tarball+https://example.com/foo.tgz".into()))
            .with_patch_fingerprint(Some("p-abc123".into()))
            .with_closure([7; 32]);
        let via_struct = GraphKey::derive(&inputs);

        // Build via derive_raw (optimised path).
        let raw_deps = vec![
            ("debug".to_owned(), "4.3.4".to_owned()),
            ("strip-ansi-cjs".to_owned(), "6.0.1".to_owned()),
        ];
        let peers = vec![("react".to_owned(), "18.3.0".to_owned())];
        let root_names = vec!["foo".to_owned()];
        let via_raw = GraphKey::derive_raw(
            "foo",
            "2.0.0",
            &platform,
            LinkerModeTag::Isolated,
            &raw_deps,
            &aliases,
            &peers,
            Some(&root_names),
            Some("tarball+https://example.com/foo.tgz"),
            Some("p-abc123"),
            &[7; 32],
        );
        assert_eq!(
            via_struct, via_raw,
            "derive_raw must produce identical key to derive for full inputs"
        );
    }

    #[test]
    fn derive_raw_peer_sort_prefix_name_matches_string_sort() {
        // "react-dom@v" sorts BEFORE "react@v" as a string ('-' 0x2D < '@' 0x40),
        // but a naive tuple sort ("react","v") vs ("react-dom","v") puts "react"
        // first because it's a shorter prefix.  write_peers_raw_direct MUST use
        // string sort (the custom byte-streaming comparator) so it stays
        // byte-identical to the format_peers / derive path.
        let platform = macos_arm64();
        let via_struct = GraphKey::derive(
            &GraphKeyInputs::new("pkg", "1.0.0", platform.clone(), LinkerModeTag::Isolated)
                .with_peers([
                    PeerEntry {
                        name: "react".into(),
                        version: "18.3.0".into(),
                    },
                    PeerEntry {
                        name: "react-dom".into(),
                        version: "18.3.0".into(),
                    },
                ]),
        );
        let raw_forward = GraphKey::derive_raw(
            "pkg",
            "1.0.0",
            &platform,
            LinkerModeTag::Isolated,
            &[],
            &HashMap::new(),
            &[
                ("react".to_owned(), "18.3.0".to_owned()),
                ("react-dom".to_owned(), "18.3.0".to_owned()),
            ],
            None,
            None,
            None,
            &[0; 32],
        );
        let raw_reverse = GraphKey::derive_raw(
            "pkg",
            "1.0.0",
            &platform,
            LinkerModeTag::Isolated,
            &[],
            &HashMap::new(),
            &[
                ("react-dom".to_owned(), "18.3.0".to_owned()),
                ("react".to_owned(), "18.3.0".to_owned()),
            ],
            None,
            None,
            None,
            &[0; 32],
        );
        assert_eq!(
            via_struct, raw_forward,
            "derive and derive_raw (forward) must match for prefix-named peers"
        );
        assert_eq!(
            raw_forward, raw_reverse,
            "derive_raw must be order-independent for prefix-named peers (react vs react-dom)"
        );
    }

    #[test]
    fn isolated_and_hoisted_share_canonical_hoisted_digest() {
        let platform = macos_arm64();
        let hoisted = GraphKey::derive(&GraphKeyInputs::new(
            "lodash",
            "4.17.21",
            platform.clone(),
            LinkerModeTag::Hoisted,
        ));
        let isolated = GraphKey::derive(&GraphKeyInputs::new(
            "lodash",
            "4.17.21",
            platform,
            LinkerModeTag::Isolated,
        ));
        assert_eq!(hoisted, isolated);

        // Pin exact canonical "hoisted" preimage so existing default hoisted stores remain warm.
        let mut expected = schema_hasher();
        expected.update(b"\0");
        write_field(&mut expected, b"name", b"lodash");
        write_field(&mut expected, b"version", b"4.17.21");
        write_field(&mut expected, b"platform", b"darwin/arm64/");
        write_field(&mut expected, b"linker", b"hoisted");
        write_field(&mut expected, b"peers", b"");
        write_field(&mut expected, b"edges", b"");
        write_exact_targets_btree(&mut expected, b"dependency_targets", &BTreeMap::new());
        write_field(&mut expected, b"aliases", b"");
        write_exact_targets_btree(&mut expected, b"peer_targets", &BTreeMap::new());
        write_field(&mut expected, b"root_link_names", b"");
        write_field(&mut expected, b"wrapper_id", b"");
        write_field(&mut expected, b"patch_fingerprint", b"");
        let expected_linked = GraphKey::linked_digest(expected.finalize().as_bytes(), &[0u8; 32]);
        assert_eq!(hoisted.digest(), &expected_linked);
    }

    #[test]
    fn runtime_abi_splits_graph_keys_only_when_present() {
        let platform = macos_arm64();
        let plain = GraphKey::derive(&GraphKeyInputs::new(
            "better-sqlite3",
            "12.4.1",
            platform.clone(),
            LinkerModeTag::Isolated,
        ));
        let explicit_none = GraphKey::derive(
            &GraphKeyInputs::new(
                "better-sqlite3",
                "12.4.1",
                platform.clone(),
                LinkerModeTag::Isolated,
            )
            .with_runtime_abi(None),
        );
        let node22 = GraphKey::derive(
            &GraphKeyInputs::new(
                "better-sqlite3",
                "12.4.1",
                platform.clone(),
                LinkerModeTag::Isolated,
            )
            .with_runtime_abi(Some("node-abi-127-arm64".into())),
        );
        let node24 = GraphKey::derive(
            &GraphKeyInputs::new(
                "better-sqlite3",
                "12.4.1",
                platform,
                LinkerModeTag::Isolated,
            )
            .with_runtime_abi(Some("node-abi-137-arm64".into())),
        );
        assert_eq!(plain, explicit_none);
        assert_ne!(plain, node22);
        assert_ne!(node22, node24);
    }
}
