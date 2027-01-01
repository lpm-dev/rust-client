use super::*;

/// disambiguates a `file:` target
/// after the pre-flight stat. Cached in [`pre_resolve_non_registry_deps`]
/// so the dispatch step doesn't re-stat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FileKindClassification {
    /// Regular file → local-tarball arm.
    Tarball,
    /// Directory → directory-dep arm.
    Directory,
}

/// the kind of a single
/// transitive dep declared inside a local source's `package.json`.
///
/// Used by [`pre_resolve_non_registry_deps`] to:
/// - Append registry deps to the consumer's `deps` map (so the
///   resolver — PubGrub or fusion — picks them up).
/// - Recursively pre-resolve `Directory`/`Link` deps into nested
///   wrappers under `.lpm/`.
/// - Drive the post-resolve fix-up of `InstallPackage.dependencies`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DepKind {
    /// Registry-style spec — `^1.2.3`, `npm:foo@^1`, `latest`,
    /// etc. Pubgrub/fusion handles it.
    Registry,
    /// `workspace:` protocol. v1/local-source installs resolve this
    /// through a project-root workspace symlink; v2 direct workspace
    /// installs promote it to a source-backed graph edge.
    Workspace,
    /// `file:` directory dep (the path is a directory). For -
    /// transitive purposes, file: tarballs are NOT included — they
    /// don't contribute to the wrapper-target resolution and
    /// they're already integrity-locked elsewhere.
    FileDir,
    /// `link:` dep (always a directory).
    Link,
    /// GitHub-hosted Git dependency. Immediate declarations use the
    /// non-registry source pipeline; workspace source graphs promote
    /// the spec into that same pipeline before registry resolution.
    Git,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SourceDepRole {
    Dependency,
    Peer,
}

/// a single dep entry from a
/// local source's `package.json`. Captured during pre-resolve so the
/// post-resolve fix-up can populate the parent
/// `InstallPackage.dependencies` field with resolved versions.
///
#[derive(Debug, Clone)]
pub(super) struct SourceDep {
    /// The dep KEY as it appears in the source's `package.json`.
    /// What `require(local_name)` from inside the source uses.
    pub(super) local_name: String,
    /// Raw spec string from the source's package.json
    /// (`"^1.2.3"`, `"file:./util"`, `"link:../foo"`, etc.).
    pub(super) raw_spec: String,
    /// Classification used to drive both the recursive pre-resolve
    /// and the post-resolve fix-up.
    pub(super) kind: DepKind,
    /// Whether the manifest declared this edge as a dependency or peer.
    pub(super) role: SourceDepRole,
    /// Whether the edge is optional: a dependency declared in
    /// `optionalDependencies`, or a peer `peerDependenciesMeta` marks
    /// optional.
    pub(super) optional: bool,
    /// Whether a missing registry target should be promoted into the
    /// workspace-wide resolver input. Optional peers remain observable
    /// for linking when the consumer already provides them, but must not
    /// cause an install on their own.
    pub(super) auto_install: bool,
    /// Exact `InstallPackage::source` string for a resolved
    /// directory/link target. Registry-style dependencies leave this
    /// empty and resolve through the registry package index.
    pub(super) target_source: Option<String>,
    /// Temporary resolver alias when an archive requires a different root version.
    pub(super) registry_root: Option<String>,
}

/// How a walk of local folders treats what it reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WorkspaceTransitiveMode {
    /// Store v1's walk of copied folders: a workspace member a folder
    /// reaches is linked at the project's root, where the folder's files,
    /// symlinked from where they live, find it.
    RootSymlinkOnly,
    /// The virtual store's walk of copied folders: a copy lives in the store,
    /// where no link at the project's root reaches it, so a workspace member
    /// it reaches is a package of the graph linked to the member's folder,
    /// whose own install provides its dependencies. A `link:` folder that
    /// doesn't exist yet is linked too.
    LinkedMember,
    /// The walk of workspace members the virtual store copies: a member
    /// they reach is copied too when the install copies it, and linked
    /// otherwise.
    SourceGraph,
}

impl WorkspaceTransitiveMode {
    /// Whether the walk links a `link:` folder that doesn't exist (yet), as
    /// pnpm does: the virtual store's link entry can point at it, while the
    /// store v1 linkers need its files.
    #[inline]
    fn links_missing_folders(self) -> bool {
        !matches!(self, Self::RootSymlinkOnly)
    }
}

/// What a project that links a `link:` folder relies on: the folder's
/// identity, engines, platform and bins, without the dependencies its own
/// install resolves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LinkedManifestSemantics {
    pub(super) name: String,
    pub(super) version: String,
    pub(super) node_engine: Option<String>,
    pub(super) platform: Option<lpm_resolver::PlatformMeta>,
    /// The same fingerprint as [`LocalManifestSemantics::linked_fingerprint`].
    pub(super) fingerprint: String,
}

/// The dependencies a linked folder's manifest declares, by name, which the
/// folder's own install provides.
pub(super) struct DeclaredDependencies<'a> {
    pub(super) required: Vec<&'a str>,
    pub(super) optional: Vec<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LocalManifestSemantics {
    pub(super) name: String,
    pub(super) version: String,
    pub(super) node_engine: Option<String>,
    pub(super) platform: Option<lpm_resolver::PlatformMeta>,
    pub(super) fingerprint: String,
    /// The fingerprint of the folder as a linked folder (a workspace member
    /// or a `link:` folder): what a project that links it relies on
    /// (identity, engines, platform, bins), without the dependencies the
    /// folder's own install resolves.
    pub(super) linked_fingerprint: String,
}

fn hash_local_manifest_field(hasher: &mut sha2::Sha256, value: &[u8]) {
    use sha2::Digest;
    hasher.update((value.len() as u64).to_le_bytes());
    hasher.update(value);
}

fn hash_local_manifest_optional_field(hasher: &mut sha2::Sha256, value: Option<&str>) {
    use sha2::Digest;
    match value {
        Some(value) => {
            hasher.update([1]);
            hash_local_manifest_field(hasher, value.as_bytes());
        }
        None => hasher.update([0]),
    }
}

fn normalize_local_platform_values(mut values: Vec<String>) -> Vec<String> {
    values.sort_unstable();
    values.dedup();
    values
}

/// The parsed manifest of a local folder and the identity fields both
/// fingerprints cover.
/// A local folder's manifest, read and parsed once: what both fingerprints
/// cover, and the document its dependencies are read from.
pub(super) struct LocalManifestIdentity {
    pkg_json: serde_json::Value,
    pub(super) name: String,
    pub(super) version: String,
    node_engine: Option<String>,
    os: Vec<String>,
    cpu: Vec<String>,
    libc: Vec<String>,
    bins: Vec<(String, String)>,
}

impl LocalManifestIdentity {
    fn platform(&self) -> Option<lpm_resolver::PlatformMeta> {
        (!self.os.is_empty() || !self.cpu.is_empty() || !self.libc.is_empty()).then(|| {
            lpm_resolver::PlatformMeta {
                os: self.os.clone(),
                cpu: self.cpu.clone(),
                libc: self.libc.clone(),
            }
        })
    }

    fn hash(&self, hasher: &mut sha2::Sha256) {
        use sha2::Digest;
        hash_local_manifest_field(hasher, self.name.as_bytes());
        hash_local_manifest_field(hasher, self.version.as_bytes());
        hash_local_manifest_optional_field(hasher, self.node_engine.as_deref());
        for values in [&self.os, &self.cpu, &self.libc] {
            hasher.update((values.len() as u64).to_le_bytes());
            for value in values {
                hash_local_manifest_field(hasher, value.as_bytes());
            }
        }
        hasher.update((self.bins.len() as u64).to_le_bytes());
        for (command, path) in &self.bins {
            hash_local_manifest_field(hasher, command.as_bytes());
            hash_local_manifest_field(hasher, path.as_bytes());
        }
    }

    pub(super) fn linked_fingerprint(&self) -> String {
        use sha2::Digest;
        let mut hasher = sha2::Sha256::new();
        hasher.update(b"lpm-linked-manifest-fingerprint-v1\0");
        self.hash(&mut hasher);
        format!("sha256-{}", hex::encode(hasher.finalize()))
    }
}

fn local_manifest_label(source_dir: &Path) -> String {
    format!("local source at {}", source_dir.display())
}

/// Parse the manifest text of the folder at `source_dir`; a manifest without
/// a `name` takes `fallback_name`, the name a `link:` dependency links the
/// folder under, as pnpm names it, and is an error without one.
fn parse_local_manifest_identity(
    source_dir: &Path,
    pkg_json_str: &str,
    fallback_name: Option<&str>,
) -> Result<LocalManifestIdentity, LpmError> {
    let source_label = local_manifest_label(source_dir);
    let pkg_json: serde_json::Value =
        serde_json::from_str(lpm_common::strip_utf8_bom_str(pkg_json_str)).map_err(|error| {
            LpmError::DependencySource(format!("invalid package.json in {source_label}: {error}"))
        })?;
    let manifest: lpm_workspace::PackageJson =
        serde_json::from_value(pkg_json.clone()).map_err(|error| {
            LpmError::DependencySource(format!(
                "invalid package.json fields in {source_label}: {error}"
            ))
        })?;
    let name = manifest
        .name
        .clone()
        .or_else(|| fallback_name.map(str::to_string))
        .ok_or_else(|| {
            LpmError::DependencySource(format!(
                "{source_label} has no `name` field in package.json"
            ))
        })?;
    let version = manifest.workspace_version().to_string();
    lpm_lockfile::Lockfile::validate_package_name_and_version(&name, &version).map_err(
        |error| {
            LpmError::DependencySource(format!(
                "{source_label} has invalid package identity: {error}"
            ))
        },
    )?;
    let mut bins = manifest
        .bin
        .as_ref()
        .map_or_else(Vec::new, |bin| bin.entries(&name));
    bins.sort_unstable();
    Ok(LocalManifestIdentity {
        node_engine: manifest.engines.get("node").cloned(),
        os: normalize_local_platform_values(manifest.os),
        cpu: normalize_local_platform_values(manifest.cpu),
        libc: normalize_local_platform_values(manifest.libc),
        pkg_json,
        name,
        version,
        bins,
    })
}

fn read_local_manifest_text(source_dir: &Path) -> Result<String, lpm_common::BoundedReadError> {
    lpm_common::read_text_file_capped(
        &source_dir.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )
}

fn manifest_read_error(source_dir: &Path, error: &lpm_common::BoundedReadError) -> LpmError {
    LpmError::Io(std::io::Error::new(
        error.kind(),
        format!(
            "failed to read package.json from {}: {error}",
            local_manifest_label(source_dir)
        ),
    ))
}

/// The manifest of the folder at `source_dir`, read once; `None` when the
/// folder holds no `package.json`. `fallback_name` names a manifest without
/// a `name` (see [`parse_local_manifest_identity`]).
pub(super) fn read_local_manifest_identity(
    source_dir: &Path,
    fallback_name: Option<&str>,
) -> Result<Option<LocalManifestIdentity>, LpmError> {
    match read_local_manifest_text(source_dir) {
        Ok(text) => parse_local_manifest_identity(source_dir, &text, fallback_name).map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(manifest_read_error(source_dir, &error)),
    }
}

impl LocalManifestIdentity {
    /// What a project that links the folder relies on.
    pub(super) fn linked(&self) -> LinkedManifestSemantics {
        LinkedManifestSemantics {
            name: self.name.clone(),
            version: self.version.clone(),
            node_engine: self.node_engine.clone(),
            platform: self.platform(),
            fingerprint: self.linked_fingerprint(),
        }
    }

    /// The dependencies the manifest declares, by name.
    pub(super) fn declared_dependencies(&self) -> DeclaredDependencies<'_> {
        let names = |field: &str| {
            self.pkg_json
                .get(field)
                .and_then(serde_json::Value::as_object)
                .map(|dependencies| dependencies.keys().map(String::as_str).collect())
                .unwrap_or_default()
        };
        DeclaredDependencies {
            required: names("dependencies"),
            optional: names("optionalDependencies"),
        }
    }

    /// The folder's full semantics, its dependencies read from the manifest
    /// of the folder at `source_dir`.
    pub(super) fn semantics(self, source_dir: &Path) -> Result<LocalManifestSemantics, LpmError> {
        use sha2::Digest;

        let mut dependency_specs = source_dep_specs_from_value(source_dir, &self.pkg_json)?;
        dependency_specs.sort_unstable_by(|left, right| {
            left.local_name
                .cmp(&right.local_name)
                .then_with(|| left.raw_spec.cmp(&right.raw_spec))
                .then_with(|| (left.kind as u8).cmp(&(right.kind as u8)))
                .then_with(|| (left.role as u8).cmp(&(right.role as u8)))
                .then_with(|| left.optional.cmp(&right.optional))
                .then_with(|| left.auto_install.cmp(&right.auto_install))
        });
        let linked_fingerprint = self.linked_fingerprint();

        let mut hasher = sha2::Sha256::new();
        hasher.update(b"lpm-local-manifest-fingerprint-v1\0");
        self.hash(&mut hasher);
        hasher.update((dependency_specs.len() as u64).to_le_bytes());
        for dependency in dependency_specs {
            hash_local_manifest_field(&mut hasher, dependency.local_name.as_bytes());
            hash_local_manifest_field(&mut hasher, dependency.raw_spec.as_bytes());
            hasher.update([match dependency.kind {
                DepKind::Registry => 0,
                DepKind::Workspace => 1,
                DepKind::FileDir => 2,
                DepKind::Link => 3,
                DepKind::Git => 4,
            }]);
            hasher.update([match dependency.role {
                SourceDepRole::Dependency => 0,
                SourceDepRole::Peer => 1,
            }]);
            hasher.update([u8::from(dependency.optional)]);
            hasher.update([u8::from(dependency.auto_install)]);
        }
        let fingerprint = format!("sha256-{}", hex::encode(hasher.finalize()));

        Ok(LocalManifestSemantics {
            platform: self.platform(),
            name: self.name,
            version: self.version,
            node_engine: self.node_engine,
            fingerprint,
            linked_fingerprint,
        })
    }
}

pub(super) fn read_local_manifest_semantics(
    source_dir: &Path,
) -> Result<LocalManifestSemantics, LpmError> {
    let pkg_json_str = read_local_manifest_text(source_dir)
        .map_err(|error| manifest_read_error(source_dir, &error))?;
    parse_local_manifest_identity(source_dir, &pkg_json_str, None)?.semantics(source_dir)
}

/// The manifest of the linked folder at `source_dir`, read without its
/// dependencies; `None` when the folder holds no `package.json`: such a
/// folder is linked as it is, as pnpm links it. `fallback_name` names a
/// manifest without a `name`.
pub(super) fn read_linked_manifest_semantics(
    source_dir: &Path,
    fallback_name: &str,
) -> Result<Option<LinkedManifestSemantics>, LpmError> {
    Ok(
        read_local_manifest_identity(source_dir, Some(fallback_name))?
            .map(|identity| identity.linked()),
    )
}

/// Whether the folder at `source_dir` still has the manifest a local
/// package `name@version` recorded with `expected`: a linked member's row
/// records its linked fingerprint, compared without reading the member's
/// dependencies, which its own install resolves; a copy's records its full
/// one. The two are domain-separated, so a row matches only the kind it was
/// recorded with.
pub(super) fn local_folder_manifest_matches(
    source_dir: &Path,
    name: &str,
    version: &str,
    expected: &str,
) -> Result<bool, LpmError> {
    let identity = match read_local_manifest_identity(source_dir, None)? {
        Some(identity) => identity,
        None => return read_local_manifest_semantics(source_dir).map(|_| false),
    };
    if identity.name != name || identity.version != version {
        return Ok(false);
    }
    if identity.linked_fingerprint() == expected {
        return Ok(true);
    }
    Ok(identity.semantics(source_dir)?.fingerprint == expected)
}

/// What a `link:` dependency's path names.
pub enum LinkFolder {
    /// An existing folder, canonical.
    Folder(PathBuf),
    /// Nothing yet: where the folder will be (see `link_folder_path`).
    Missing(PathBuf),
}

impl LinkFolder {
    /// The folder, or where it will be.
    #[inline]
    pub(super) fn path(&self) -> &Path {
        match self {
            Self::Folder(path) | Self::Missing(path) => path,
        }
    }

    #[inline]
    pub(super) fn into_path(self) -> PathBuf {
        match self {
            Self::Folder(path) | Self::Missing(path) => path,
        }
    }
}

/// The [`LinkFolder`] of the `link:` path `path`: an error for an existing
/// path that isn't a folder, or one that can't be read (a path through a
/// file, a symlink loop).
pub fn link_target(path: &Path) -> std::io::Result<LinkFolder> {
    match std::fs::metadata(path) {
        Ok(metadata) if metadata.is_dir() => {
            crate::workspace_discovery_cache::canonicalize_cached(path).map(LinkFolder::Folder)
        }
        Ok(metadata) if metadata.is_file() => Err(std::io::Error::new(
            std::io::ErrorKind::NotADirectory,
            "a regular file; use `file:` for a tarball, or for a folder to copy",
        )),
        Ok(_) => Err(std::io::Error::new(
            std::io::ErrorKind::NotADirectory,
            "not a directory",
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            missing_link_folder(link_folder_path(path))
        }
        Err(error) => Err(error),
    }
}

/// Enforce that a `workspace:<relative-path>` target belongs to an active
/// workspace and stays strictly inside its canonical workspace root.
pub(super) fn validate_workspace_relative_target(
    base_dir: &Path,
    local_name: &str,
    raw_spec: &str,
    rel_path: &str,
    resolved_target: &Path,
) -> Result<(), LpmError> {
    if rel_path.contains('\0')
        || rel_path.contains('\\')
        || Path::new(rel_path).components().any(|c| {
            matches!(
                c,
                std::path::Component::Prefix(_) | std::path::Component::RootDir
            )
        })
    {
        return Err(LpmError::InstallPolicy(format!(
            "dep '{local_name}' uses invalid workspace relative path '{raw_spec}'"
        )));
    }
    let workspace = crate::workspace_discovery_cache::discover_workspace(base_dir)
        .map_err(|e| LpmError::Workspace(e.to_string()))?
        .ok_or_else(|| {
            LpmError::Workspace(format!(
                "dep '{local_name}' uses '{raw_spec}', which requires a workspace"
            ))
        })?;
    let canonical_root = crate::workspace_discovery_cache::canonicalize_cached(&workspace.root)
        .unwrap_or_else(|_| workspace.root.clone());
    if !resolved_target.starts_with(&canonical_root) {
        return Err(LpmError::InstallPolicy(format!(
            "dep '{local_name}' uses '{raw_spec}' which resolves outside the workspace root ({})",
            canonical_root.display()
        )));
    }
    Ok(())
}

/// The [`LinkFolder`] of a `link:` path the file system doesn't find, at
/// `folder` (see [`link_folder_path`]): a folder yet to come, unless the
/// deepest part of it that exists is a file, which Windows reports as a
/// path not found and no folder can ever be below.
pub(super) fn missing_link_folder(folder: PathBuf) -> std::io::Result<LinkFolder> {
    let through_a_file = folder
        .ancestors()
        .skip(1)
        .find_map(|ancestor| std::fs::metadata(ancestor).ok())
        .is_some_and(|metadata| !metadata.is_dir());
    if through_a_file {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotADirectory,
            "a path through a file",
        ));
    }
    Ok(LinkFolder::Missing(folder))
}

/// Whether the `link:` path `path` still names what `package` records of
/// it: a folder that doesn't exist (yet) is linked as it is; one without a
/// `package.json` records the unnamed fingerprint; one with a manifest
/// records its identity and linked fingerprint, or the unnamed fingerprint
/// of a row locked before the manifest existed, which a replay reports.
pub(super) fn link_folder_still_matches(
    path: &Path,
    package: &InstallPackage,
) -> Result<bool, LpmError> {
    let recorded = package.manifest_fingerprint.as_deref();
    let unnamed = unnamed_link_fingerprint();
    let folder = match link_target(path) {
        Ok(LinkFolder::Folder(folder)) => folder,
        Ok(LinkFolder::Missing(_)) => return Ok(recorded.is_some()),
        Err(_) => return Ok(false),
    };
    Ok(
        match read_linked_manifest_semantics(&folder, &package.name)? {
            None => recorded == Some(unnamed.as_str()),
            Some(linked) => {
                recorded == Some(unnamed.as_str())
                    || (linked.name == package.name
                        && linked.version == package.version
                        && recorded == Some(linked.fingerprint.as_str()))
            }
        },
    )
}

/// return shape for
/// [`pre_resolve_non_registry_deps`].
///
/// Carries the immediate non-registry InstallPackages PLUS a
/// per-package side-band map of source-deps consumed by the
/// post-resolve fix-up at install.rs:2663+ (resolver-agnostic per
/// of the plan doc).
///
/// The `source_deps` map is keyed by the InstallPackage's `source`
/// field (e.g., `"directory+./packages/foo"`) — unique across the
/// entire pre-resolve output even when two paths produce the same
/// `name@version`. Registry InstallPackages are not in the map
/// (their dependencies are populated by the resolver).
///
/// The
/// `additional_workspace_links` field carries every workspace member
/// the pre_resolve pass discovered through overlap detection
/// (immediate file:/link: arms + transitive walker) OR through the
/// the invariant transitive `workspace:` arm. Pre-the invariant, those code paths
/// silently SKIPPED InstallPackage construction (relying on the
/// existing top-level extracted set via `link_workspace_members` to
/// plant the root symlink) — but the extracted set only contains
/// members the consumer's manifest explicitly referenced via
/// `workspace:*`. The regression reproduced two end-to-end breakages:
///
/// 1. Root depends on `foo` via `file:./packages/foo` and `foo` is a
///    workspace member: dedupe fired, install exited 0, but
///    `node_modules/foo` was missing.
/// 2. Root depends on `foo` via `workspace:*` and foo's manifest
///    declares `bar: workspace:*` (sibling member): install
///    succeeded, `node_modules/foo` existed, `node_modules/bar` did
///    NOT — runtime resolution of `bar` from inside foo fails.
///
/// Invariant fix: pre_resolve now collects every member it deduped or
/// matched into this field. The caller at the install-pipeline level
/// merges it into `workspace_member_deps` before passing to
/// `link_workspace_members`, dedup'd by `(name, realpath)`. Empty
/// for non-workspace projects.
#[derive(Debug)]
pub(super) struct NonRegistryPreResolveResult {
    pub(super) install_pkgs: Vec<InstallPackage>,
    /// `source_string → list of (local_name, raw_spec, kind)`. Used
    /// by [`apply_post_resolve_directory_link_fixup`] to fill in
    /// each directory/link InstallPackage's `dependencies` field.
    pub(super) source_deps: HashMap<String, Vec<SourceDep>>,
    /// Workspace members discovered through dedupe or the the invariant
    /// transitive `workspace:` arm. Each entry's `link_name` is the LOCAL
    /// name (the parent's dep key) so `link_workspace_members`
    /// creates `node_modules/<local>` rather than
    /// `node_modules/<canonical>` — matches consumer expectation
    /// when the local name aliases the workspace member.
    pub(super) additional_workspace_links: Vec<WorkspaceMemberLink>,
    pub(super) optional_registry_roots: HashSet<String>,
    pub(super) resolved_git_sources: HashMap<String, String>,
    /// Package keys (`install_pkg_key`) for remote tarball and GitHub packages
    /// freshly downloaded, verified, and extracted during pre-resolve so the
    /// fetch phase does not download them a second time under `--force`.
    pub(super) fresh_non_registry_materialized: HashSet<String>,
    /// What the Socket.dev firewall found about the npm versions remote
    /// tarball URLs name, checked before they downloaded.
    pub(super) socket_precheck: Option<super::socket_firewall::SocketPrecheck>,
}

#[derive(Debug, Default)]
pub(super) struct V2WorkspaceRootPreResolveResult {
    pub(super) install_pkgs: Vec<InstallPackage>,
    pub(super) source_deps: HashMap<String, Vec<SourceDep>>,
    pub(super) additional_workspace_links: Vec<WorkspaceMemberLink>,
    pub(super) optional_registry_roots: HashSet<String>,
    pub(super) promoted_git_root_names: HashSet<String>,
}

#[derive(Debug, Default)]
pub(super) struct LocalSourceExpansionResult {
    pub(super) source_deps: HashMap<String, Vec<SourceDep>>,
    pub(super) additional_workspace_links: Vec<WorkspaceMemberLink>,
    pub(super) promoted_git_root_names: HashSet<String>,
}

#[derive(Debug, Default)]
pub(super) struct RegistryRootOptionality {
    pub(super) optional: HashSet<String>,
    pub(super) required: HashSet<String>,
}

pub(super) struct InstallRoutingContext {
    pub(super) route_table: RouteTable,
    pub(super) eager_origins: Vec<lpm_registry::OriginKey>,
    pub(super) setup_route_table_ms: u128,
}

pub fn load_install_route_table(
    project_dir: &Path,
    client: &RegistryClient,
) -> Result<RouteTable, LpmError> {
    let mut route_table = lpm_registry::RouteTable::from_env_and_filesystem_with_lpm_registry(
        project_dir,
        Some(client.base_url()),
    )?;
    if let Some(overrides) = client.metadata_route_overrides() {
        route_table = route_table.with_package_route_overrides(overrides);
    }
    Ok(route_table)
}

/// Warns once per run, in every output mode, about `.npmrc` settings that
/// weaken an install's security, such as `strict-ssl=false`.
pub(super) fn warn_about_npmrc_security_settings(route_table: &RouteTable) {
    if let Some(tagged) = route_table.tls_overrides().strict_ssl.as_ref()
        && !tagged.value
        && crate::commands::registry_reads::first_npmrc_security_warning(
            &crate::commands::registry_reads::strict_ssl_warning_key(&tagged.source, tagged.line),
        )
    {
        output::warn(&format!(
            "strict-ssl=false in {}:{} — TLS certificate verification is \
             DISABLED for this install across ALL registries. This is a \
             security risk.",
            lpm_common::sanitize_terminal_inline(&tagged.source),
            tagged.line
        ));
    }
    for warning in route_table.npmrc_security_warnings() {
        if crate::commands::registry_reads::first_npmrc_security_warning(warning) {
            output::warn(&lpm_common::sanitize_terminal_inline(warning));
        }
    }
}

pub(super) fn prepare_install_routing_context(
    project_dir: &Path,
    deps: &HashMap<String, String>,
    client: &RegistryClient,
    pkg_name: &str,
    is_add_invocation: bool,
    json_output: bool,
    preloaded_route_table: Option<RouteTable>,
) -> Result<InstallRoutingContext, LpmError> {
    let setup_route_t = Instant::now();
    let route_table = match preloaded_route_table {
        Some(route_table) => route_table,
        None => load_install_route_table(project_dir, client)?,
    };
    let setup_route_table_ms = setup_route_t.elapsed().as_millis();

    if !json_output {
        let warnings = route_table.npmrc_warnings();
        if !warnings.is_empty() {
            static EMITTED_NPMRC_WARNINGS: std::sync::OnceLock<
                std::sync::Mutex<std::collections::HashSet<String>>,
            > = std::sync::OnceLock::new();
            let to_emit: Vec<&str> = {
                let mut seen = EMITTED_NPMRC_WARNINGS
                    .get_or_init(Default::default)
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                warnings
                    .iter()
                    .filter_map(|warning| {
                        if seen.contains(warning.as_str()) {
                            None
                        } else {
                            seen.insert(warning.clone());
                            Some(warning.as_str())
                        }
                    })
                    .collect()
            };
            for warning in to_emit {
                output::warn(&lpm_common::sanitize_terminal_inline(warning));
            }
        }
    }
    warn_about_npmrc_security_settings(&route_table);

    let top_level_specs = top_level_registry_specs(deps);
    let eager_origins = route_table.effective_registry_origins(
        &top_level_specs,
        client.base_url(),
        client.npm_registry_url(),
    );
    if !(deps.is_empty() && super::workspace::in_recursive_install()) {
        maybe_emit_install_resolving_phase(
            client,
            pkg_name,
            &eager_origins,
            is_add_invocation,
            json_output,
        );
    }

    Ok(InstallRoutingContext {
        route_table,
        eager_origins,
        setup_route_table_ms,
    })
}

fn top_level_registry_specs(deps: &HashMap<String, String>) -> Vec<String> {
    deps.iter()
        .filter_map(
            |(local_name, range)| match lpm_resolver::Specifier::parse(range) {
                Ok(lpm_resolver::Specifier::SemverRange(_)) => Some(local_name.clone()),
                Ok(lpm_resolver::Specifier::NpmAlias { target, .. }) => Some(target),
                _ => None,
            },
        )
        .collect()
}

fn maybe_emit_install_resolving_phase(
    client: &RegistryClient,
    pkg_name: &str,
    eager_origins: &[lpm_registry::OriginKey],
    is_add_invocation: bool,
    json_output: bool,
) {
    if json_output {
        return;
    }

    let hosts_label = if eager_origins.is_empty() {
        install_ui::short_registry_host(client.base_url())
    } else {
        eager_origins
            .iter()
            .map(|origin| {
                origin
                    .host_lower
                    .strip_prefix("registry.")
                    .unwrap_or(&origin.host_lower)
                    .to_owned()
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut line =
        install_ui::TerminalLine::new("Resolving dependencies from ").yellow(&hosts_label);
    if !is_add_invocation {
        line = line.text(" for ").bold(pkg_name);
    }
    install_ui::phase_line(line);
}

pub(super) fn configure_install_client_for_routing(
    client: &RegistryClient,
    route_table: &RouteTable,
    eager_origins: &[lpm_registry::OriginKey],
    json_output: bool,
) -> Result<RegistryClient, LpmError> {
    let owned_client = if workspace_resolution::active() {
        if route_table.supports_workspace_fetch_sharing() {
            client
                .clone_with_config()
                .with_npmrc_config(route_table.npmrc_config())
        } else if let Some(route_key) = route_table.workspace_resolution_key() {
            workspace_resolution::shared_route_client_for(
                client,
                route_key,
                route_table.tls_overrides(),
                eager_origins,
                route_table.npmrc_config(),
            )?
        } else {
            client
                .clone_with_config()
                .with_tls_overrides_for(route_table.tls_overrides(), eager_origins)?
                .without_metadata_memory_cache()
                .with_npmrc_config(route_table.npmrc_config())
        }
    } else {
        client
            .clone_with_config()
            .with_tls_overrides_for(route_table.tls_overrides(), eager_origins)?
            .with_npmrc_config(route_table.npmrc_config())
    };
    if !json_output && let Some(line) = owned_client.render_effective_tls_summary() {
        output::info(&lpm_common::sanitize_terminal_inline(&line));
    }
    Ok(owned_client)
}

pub(super) const MAX_LOCAL_TARBALL_BYTES: u64 = 500 * 1024 * 1024;
const NON_REGISTRY_PRE_RESOLVE_CONCURRENCY: usize = 8;

#[cfg(target_os = "windows")]
type CanonicalWorkspacePathKey = String;
#[cfg(not(target_os = "windows"))]
type CanonicalWorkspacePathKey = PathBuf;

#[inline]
fn canonical_workspace_path_key(path: &Path) -> CanonicalWorkspacePathKey {
    #[cfg(target_os = "windows")]
    {
        path.to_string_lossy().to_lowercase()
    }
    #[cfg(not(target_os = "windows"))]
    {
        path.to_path_buf()
    }
}

/// The local folders a walk made packages for, by canonical path, each with
/// its package's source. Links (`link+`) are kept apart from copies and
/// workspace members (`directory+`): a link and a copy of one folder are
/// different packages.
#[derive(Debug, Default)]
struct VisitedFolders {
    directories: HashMap<PathBuf, String>,
    links: HashMap<PathBuf, String>,
}

impl VisitedFolders {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            directories: HashMap::with_capacity(capacity),
            links: HashMap::new(),
        }
    }

    #[inline]
    fn of_kind(&mut self, link: bool) -> &mut HashMap<PathBuf, String> {
        if link {
            &mut self.links
        } else {
            &mut self.directories
        }
    }
}

struct WorkspaceOverlapIndex<'a> {
    members: &'a [WorkspaceMemberLink],
    by_canonical_path: HashMap<CanonicalWorkspacePathKey, &'a WorkspaceMemberLink>,
    by_name: HashMap<&'a str, Option<&'a WorkspaceMemberLink>>,
}

impl<'a> WorkspaceOverlapIndex<'a> {
    fn new(members: &'a [WorkspaceMemberLink]) -> Self {
        let mut by_canonical_path = HashMap::with_capacity(members.len());
        let mut by_name: HashMap<&'a str, Option<&'a WorkspaceMemberLink>> =
            HashMap::with_capacity(members.len());
        for member in members {
            by_name
                .entry(member.name.as_str())
                .and_modify(|slot| *slot = None)
                .or_insert(Some(member));
            if let Ok(member_realpath) =
                crate::workspace_discovery_cache::canonicalize_cached(member.resolution_dir())
            {
                by_canonical_path
                    .entry(canonical_workspace_path_key(&member_realpath))
                    .or_insert(member);
            }
        }
        Self {
            members,
            by_canonical_path,
            by_name,
        }
    }

    fn detect_overlap(
        &self,
        source_realpath: &Path,
        source_version: &str,
        dep_local_name: &str,
        dep_raw_path: &str,
    ) -> Result<WorkspaceOverlap<'a>, LpmError> {
        if self.by_canonical_path.is_empty() {
            return Ok(WorkspaceOverlap::NoOverlap);
        }
        let key = canonical_workspace_path_key(source_realpath);
        let Some(&member) = self.by_canonical_path.get(&key) else {
            return Ok(WorkspaceOverlap::NoOverlap);
        };
        if member.version != source_version {
            return Err(LpmError::Workspace(format!(
                "dep '{dep_local_name}' uses '{dep_raw_path}' which resolves to \
                 workspace member '{name}', but versions disagree (workspace \
                 member declares version='{ws_ver}'; source's package.json \
                 declares version='{src_ver}'). Re-run `lpm install` from the \
                 workspace root to sync, or update one of the package.json \
                 files so both agree.",
                name = member.name,
                ws_ver = member.version,
                src_ver = source_version,
            )));
        }
        Ok(WorkspaceOverlap::DedupeWith(member))
    }

    #[inline]
    fn get_by_name(&self, name: &str) -> Option<&'a WorkspaceMemberLink> {
        self.by_name.get(name).copied().flatten()
    }

    fn is_workspace_member(&self, source_realpath: &Path) -> bool {
        if self.by_canonical_path.is_empty() {
            return false;
        }
        #[cfg(target_os = "windows")]
        {
            self.by_canonical_path
                .contains_key(&canonical_workspace_path_key(source_realpath))
        }
        #[cfg(not(target_os = "windows"))]
        {
            self.by_canonical_path.contains_key(source_realpath)
        }
    }
}

struct DeferredBlockedGit {
    parent_source: String,
    local_name: String,
    raw_spec: String,
    shown: String,
    mode: WorkspaceTransitiveMode,
}

struct ExoticGitWalkState<'a> {
    block_exotic_subdeps: bool,
    root_declared_git_specs: &'a HashMap<String, Vec<String>>,
    member_declared_git_specs: HashMap<String, Vec<String>>,
    deferred_optional_blocked: Vec<DeferredBlockedGit>,
}

fn git_specs_match(a: &str, b: &str) -> bool {
    let (
        Ok(lpm_resolver::Specifier::Git {
            url: url_a,
            refspec: ref_a,
        }),
        Ok(lpm_resolver::Specifier::Git {
            url: url_b,
            refspec: ref_b,
        }),
    ) = (
        lpm_resolver::Specifier::parse(a),
        lpm_resolver::Specifier::parse(b),
    )
    else {
        return false;
    };
    if ref_a != ref_b {
        return false;
    }
    if url_a == url_b {
        return true;
    }
    matches!(
        (
            super::github_source::canonicalize_github_repository(&url_a),
            super::github_source::canonicalize_github_repository(&url_b),
        ),
        (Ok(repo_a), Ok(repo_b)) if repo_a == repo_b
    )
}

fn declared_git_match<'a>(
    declared_git_specs: &'a HashMap<String, Vec<String>>,
    local_name: &str,
    raw_spec: &str,
) -> Option<&'a str> {
    declared_git_specs.get(local_name).and_then(|specs| {
        specs
            .iter()
            .find(|declared| git_specs_match(raw_spec, declared))
            .map(String::as_str)
    })
}

fn blocked_exotic_git_error(
    local_name: &str,
    shown: &str,
    parent_source_string: &str,
    mode: WorkspaceTransitiveMode,
) -> LpmError {
    let reason = match mode {
        WorkspaceTransitiveMode::SourceGraph => {
            "exotic git subdependency blocked by block-exotic-subdeps; \
             declare it directly at the project root or disable via \
             `lpm config exotic-subdeps`"
        }
        WorkspaceTransitiveMode::LinkedMember | WorkspaceTransitiveMode::RootSymlinkOnly => {
            "exotic git subdependency blocked by block-exotic-subdeps; \
             declare it directly at the project root"
        }
    };
    LpmError::Resolution(Box::new(lpm_common::ResolutionErrorContext {
        package: local_name.to_string(),
        requested: shown.to_string(),
        dependency: local_name.to_string(),
        required_by: Some(parent_source_string.to_string()),
        kind: lpm_common::ResolutionFailureKind::PolicyBlocked,
        reason: reason.to_string(),
        available_versions: None,
        newest_version: None,
        derivation: None,
    }))
}

fn warn_skipped_optional_exotic_git(
    local_name: &str,
    shown: &str,
    parent_source_string: &str,
    json_output: bool,
) {
    tracing::warn!(
        "optional exotic git subdependency {:?} ({shown}) from {} skipped by block-exotic-subdeps",
        local_name,
        parent_source_string,
    );
    if !json_output {
        output::warn(&format!(
            "optional exotic git subdependency {:?} ({shown}) from {} skipped by block-exotic-subdeps",
            local_name, parent_source_string,
        ));
    }
}

fn collect_required_local_sources(
    install_pkgs: &[InstallPackage],
    source_deps: &HashMap<String, Vec<SourceDep>>,
) -> HashSet<String> {
    let mut required = HashSet::new();
    let mut queue = std::collections::VecDeque::new();
    for pkg in install_pkgs {
        if !pkg.optional && required.insert(pkg.source.clone()) {
            queue.push_back(pkg.source.clone());
        }
    }
    while let Some(source) = queue.pop_front() {
        let Some(specs) = source_deps.get(&source) else {
            continue;
        };
        for spec in specs {
            if spec.optional {
                continue;
            }
            if let Some(target) = &spec.target_source
                && required.insert(target.clone())
            {
                queue.push_back(target.clone());
            }
        }
    }
    required
}

#[allow(clippy::too_many_arguments)]
pub(super) fn expand_local_source_install_packages(
    project_dir: &Path,
    deps: &mut HashMap<String, String>,
    install_pkgs: &mut Vec<InstallPackage>,
    workspace_members: &[WorkspaceMemberLink],
    json_output: bool,
    workspace_transitives: WorkspaceTransitiveMode,
    auto_install_peers: bool,
    block_exotic_subdeps: bool,
) -> Result<LocalSourceExpansionResult, LpmError> {
    let empty_root_git = HashMap::new();
    expand_local_source_install_packages_with_root_git(
        project_dir,
        deps,
        install_pkgs,
        workspace_members,
        json_output,
        workspace_transitives,
        auto_install_peers,
        block_exotic_subdeps,
        &empty_root_git,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn expand_local_source_install_packages_with_root_git(
    project_dir: &Path,
    deps: &mut HashMap<String, String>,
    install_pkgs: &mut Vec<InstallPackage>,
    workspace_members: &[WorkspaceMemberLink],
    json_output: bool,
    workspace_transitives: WorkspaceTransitiveMode,
    auto_install_peers: bool,
    block_exotic_subdeps: bool,
    explicit_root_git_specs: &HashMap<String, Vec<String>>,
) -> Result<LocalSourceExpansionResult, LpmError> {
    let mut source_deps_out: HashMap<String, Vec<SourceDep>> = HashMap::new();
    let mut visited_realpaths = VisitedFolders::with_capacity(install_pkgs.len());
    // A `link:` folder's own dependencies come from its own `node_modules`,
    // so only copied folders are walked.
    let mut immediate_dir_link: Vec<(String, PathBuf, bool)> =
        Vec::with_capacity(install_pkgs.len());
    for p in &*install_pkgs {
        let (path, link) = match p.source_kind() {
            Ok(lpm_lockfile::Source::Directory { path }) => (path, false),
            Ok(lpm_lockfile::Source::Link { path }) => (path, true),
            _ => continue,
        };
        let abs = project_dir.join(&path);
        let realpath = if link {
            Some(link_folder_path(&abs))
        } else {
            abs.canonicalize().ok()
        };
        if let Some(rp) = realpath {
            visited_realpaths
                .of_kind(link)
                .entry(rp)
                .or_insert_with(|| p.source.clone());
        }
        if !link {
            immediate_dir_link.push((p.source.clone(), abs, p.optional));
        }
    }

    let mut node_modules_warned: std::collections::HashSet<PathBuf> =
        std::collections::HashSet::new();
    let mut additional_workspace_links: Vec<WorkspaceMemberLink> = Vec::new();
    let mut promoted_git_root_names = HashSet::new();
    if immediate_dir_link.is_empty() {
        return Ok(LocalSourceExpansionResult {
            source_deps: source_deps_out,
            additional_workspace_links,
            promoted_git_root_names,
        });
    }
    let mut root_declared_git_specs = explicit_root_git_specs.clone();
    for (local_name, raw_spec) in deps.iter() {
        if matches!(
            lpm_resolver::Specifier::parse(raw_spec),
            Ok(lpm_resolver::Specifier::Git { .. })
        ) {
            root_declared_git_specs
                .entry(local_name.clone())
                .or_default()
                .push(raw_spec.clone());
        }
    }
    let mut exotic_git = ExoticGitWalkState {
        block_exotic_subdeps,
        root_declared_git_specs: &root_declared_git_specs,
        member_declared_git_specs: HashMap::new(),
        deferred_optional_blocked: Vec::new(),
    };
    let workspace_index = WorkspaceOverlapIndex::new(workspace_members);
    let project_realpath = crate::workspace_discovery_cache::canonicalize_or_original(project_dir);
    for (parent_source_string, parent_abs, inherited_optional) in immediate_dir_link {
        let Ok(realpath) = parent_abs.canonicalize() else {
            continue;
        };
        recurse_local_source_deps_with_index(
            project_dir,
            &project_realpath,
            &realpath,
            &parent_source_string,
            deps,
            install_pkgs,
            &mut source_deps_out,
            &mut visited_realpaths,
            1,
            3,
            &workspace_index,
            json_output,
            &mut node_modules_warned,
            &mut additional_workspace_links,
            workspace_transitives,
            &mut promoted_git_root_names,
            inherited_optional,
            auto_install_peers,
            &mut exotic_git,
        )?;
    }
    if !exotic_git.deferred_optional_blocked.is_empty() {
        let required_sources = collect_required_local_sources(install_pkgs, &source_deps_out);
        for deferred in exotic_git.deferred_optional_blocked {
            if required_sources.contains(&deferred.parent_source) {
                return Err(blocked_exotic_git_error(
                    &deferred.local_name,
                    &deferred.shown,
                    &deferred.parent_source,
                    deferred.mode,
                ));
            }
            warn_skipped_optional_exotic_git(
                &deferred.local_name,
                &deferred.shown,
                &deferred.parent_source,
                json_output,
            );
            if let Some(specs) = source_deps_out.get_mut(&deferred.parent_source) {
                specs.retain(|spec| {
                    !(matches!(spec.kind, DepKind::Git)
                        && spec.local_name == deferred.local_name
                        && spec.raw_spec == deferred.raw_spec)
                });
            }
        }
    }

    Ok(LocalSourceExpansionResult {
        source_deps: source_deps_out,
        additional_workspace_links,
        promoted_git_root_names,
    })
}

/// The workspace members store v1 links at `project_dir`'s root for the
/// copied folders the project declares in the replayed graph `packages`:
/// the walk of those folders adds them (see
/// [`WorkspaceTransitiveMode::RootSymlinkOnly`]) and the lockfile records
/// none of them, so a replay walks the folders again for them.
pub(super) fn replayed_root_symlink_member_links(
    project_dir: &Path,
    packages: &[InstallPackage],
    workspace_members: &[WorkspaceMemberLink],
    auto_install_peers: bool,
    block_exotic_subdeps: bool,
) -> Result<Vec<WorkspaceMemberLink>, LpmError> {
    if workspace_members.is_empty() {
        return Ok(Vec::new());
    }
    let mut copied_roots: Vec<InstallPackage> = packages
        .iter()
        .filter(|package| package.is_direct && package.source.starts_with("directory+"))
        .cloned()
        .collect();
    if copied_roots.is_empty() {
        return Ok(Vec::new());
    }
    let mut deps = HashMap::new();
    // Quiet: the install that wrote the lockfile reported what the walk notes.
    let expansion = expand_local_source_install_packages(
        project_dir,
        &mut deps,
        &mut copied_roots,
        workspace_members,
        true,
        WorkspaceTransitiveMode::RootSymlinkOnly,
        auto_install_peers,
        block_exotic_subdeps,
    )?;
    Ok(expansion.additional_workspace_links)
}

/// The copied folders among the replayed graph `packages` (`directory+`
/// rows of folders that are no workspace member), relative to `base_dir`,
/// whose rows lack the edge to a workspace member of `workspace_members`
/// their manifest depends on or peers on: a lockfile written under store v1,
/// which links such a member at the project's root, records them so. The
/// virtual store links the member from the copy's own entry, so such a
/// lockfile can't be replayed there. `known_specs` holds the dependency
/// specs of folders already read, by canonical folder.
pub(super) fn copies_missing_member_edges(
    packages: &[InstallPackage],
    base_dir: &Path,
    workspace_members: &[WorkspaceMemberLink],
    known_specs: &HashMap<PathBuf, Vec<SourceDep>>,
) -> Vec<String> {
    if workspace_members.is_empty()
        || !packages
            .iter()
            .any(|package| package.source.starts_with("directory+"))
    {
        return Vec::new();
    }
    let index = WorkspaceOverlapIndex::new(workspace_members);
    let mut copies = Vec::new();
    for package in packages {
        let Some(path) = package.source.strip_prefix("directory+") else {
            continue;
        };
        let Ok(folder) = base_dir.join(path).canonicalize() else {
            continue;
        };
        if index
            .by_canonical_path
            .contains_key(&canonical_workspace_path_key(&folder))
        {
            continue;
        }
        let read;
        let specs = match known_specs.get(&folder) {
            Some(specs) => specs,
            None => {
                let Ok(specs) = read_source_dep_specs(&folder) else {
                    continue;
                };
                read = specs;
                &read
            }
        };
        let has_edge = |local_name: &str| {
            package
                .dependencies
                .iter()
                .any(|(name, _)| name == local_name)
                || package
                    .peers
                    .iter()
                    .any(|peer| peer.local_name == local_name)
        };
        let needs_member = |spec: &SourceDep| match spec.kind {
            DepKind::Workspace => {
                let target_name =
                    lpm_workspace::parse_workspace_protocol(&spec.local_name, &spec.raw_spec)
                        .map_or(spec.local_name.as_str(), |(target, _)| target);
                index.get_by_name(target_name).is_some_and(|member| {
                    lpm_workspace::validate_workspace_protocol_version(
                        target_name,
                        &spec.raw_spec,
                        &member.version,
                    )
                    .is_ok()
                })
            }
            DepKind::FileDir | DepKind::Link => {
                lpm_resolver::specifier::local_file_specifier_path(&spec.raw_spec)
                    .or_else(|| spec.raw_spec.strip_prefix("link:"))
                    .or_else(|| lpm_workspace::workspace_relative_path(&spec.raw_spec))
                    .and_then(|path| {
                        crate::workspace_discovery_cache::canonicalize_cached(&folder.join(path))
                            .ok()
                    })
                    .is_some_and(|target| {
                        index
                            .by_canonical_path
                            .contains_key(&canonical_workspace_path_key(&target))
                    })
            }
            DepKind::Registry | DepKind::Git => false,
        };
        if specs
            .iter()
            .any(|spec| needs_member(spec) && !has_edge(&spec.local_name))
        {
            copies.push(package.name.clone());
        }
    }
    copies.sort_unstable();
    copies.dedup();
    copies
}

/// The `link:` packages among `packages`, relative to `base_dir`, whose
/// folders don't exist (yet), by name, each with where its folder will be.
pub(super) fn missing_link_folders(
    packages: &[InstallPackage],
    base_dir: &Path,
) -> Vec<(String, PathBuf)> {
    packages
        .iter()
        .filter(|package| package.is_link_source())
        .filter_map(|package| {
            let path = package.local_folder_source_path()?;
            match link_target(&base_dir.join(path)) {
                Ok(LinkFolder::Missing(folder)) => Some((package.name.clone(), folder)),
                _ => None,
            }
        })
        .collect()
}

/// The error store v1 gives a replay whose `link:` folders `missing` don't
/// exist: its linkers link a folder's files.
pub(super) fn store_v1_missing_link_error(missing: &[(String, PathBuf)]) -> LpmError {
    let (name, folder) = &missing[0];
    LpmError::DependencySource(format!(
        "store v1 links a folder's files, so it can't link `link:` dependency '{}' before its folder {} exists; create the folder, or install with the default store",
        lpm_common::sanitize_terminal_inline(name),
        lpm_common::sanitize_terminal_inline(&folder.display().to_string()),
    ))
}

/// Leave out the optional `link:` packages among `packages`, relative to
/// `base_dir`, whose folders don't exist, as a store v1 resolve does: its
/// linkers link a folder's files. A required one is refused.
pub(super) fn leave_out_missing_optional_link_folders(
    packages: &mut Vec<InstallPackage>,
    base_dir: &Path,
) -> Result<(), LpmError> {
    let missing = packages
        .iter()
        .map(|package| {
            let path = package
                .local_folder_source_path()
                .filter(|_| package.is_link_source())?;
            match link_target(&base_dir.join(path)) {
                Ok(LinkFolder::Missing(folder)) => Some(folder),
                _ => None,
            }
        })
        .collect::<Vec<_>>();
    if missing.iter().all(Option::is_none) {
        return Ok(());
    }
    let required = packages
        .iter()
        .zip(&missing)
        .filter(|(package, _)| !package.optional)
        .filter_map(|(package, folder)| Some((package.name.clone(), folder.clone()?)))
        .collect::<Vec<_>>();
    if !required.is_empty() {
        return Err(store_v1_missing_link_error(&required));
    }
    let kept = missing.iter().map(Option::is_none).collect::<Vec<_>>();
    super::lockfile::retain_packages(packages, &kept);
    Ok(())
}

/// Say that the `link:` folders `missing` don't exist yet, once each.
pub(super) fn warn_missing_link_folders(missing: &[(String, PathBuf)], json_output: bool) {
    for (name, folder) in missing {
        warn_missing_link_folder(name, folder, json_output);
    }
}

/// The workspace members `members` link at `project_dir`'s root, as bare
/// packages from their folders: one per folder, under every name it is
/// linked by, optional when only `optionalDependencies` names it.
pub(super) fn workspace_member_root_packages(
    project_dir: &Path,
    members: &[WorkspaceMemberLink],
    root_optional_dependency_names: &HashSet<String>,
) -> Result<Vec<InstallPackage>, LpmError> {
    let mut install_pkgs: Vec<InstallPackage> = Vec::with_capacity(members.len());
    let mut package_by_source: HashMap<String, usize> = HashMap::with_capacity(members.len());
    for member in members {
        let source = workspace_member_source(project_dir, member.resolution_dir());
        if let Some(&index) = package_by_source.get(&source) {
            let root_link_names = install_pkgs[index].root_link_names.get_or_insert_default();
            if !root_link_names.contains(&member.link_name) {
                root_link_names.push(member.link_name.clone());
            }
            continue;
        }
        let semantics = read_local_manifest_semantics(member.resolution_dir())?;
        package_by_source.insert(source.clone(), install_pkgs.len());
        install_pkgs.push(InstallPackage {
            instance_id: None,
            dependency_targets: HashMap::new(),
            peer_targets: HashMap::new(),
            name: member.name.clone(),
            version: member.version.clone(),
            source,
            dependencies: Vec::new(),
            aliases: HashMap::new(),
            root_link_names: Some(vec![member.link_name.clone()]),
            is_direct: true,
            is_lpm: false,
            optional_dependencies: Some(Vec::new()),
            peers: Vec::new(),
            integrity: None,
            unpacked_size: None,
            registry_signatures: Vec::new(),
            registry_published_at: None,
            registry_publish_time_old_by_modified: false,
            packument_modified: None,
            platform: semantics.platform,
            node_engine: semantics.node_engine,
            optional: root_optional_dependency_names.contains(&member.link_name),
            tarball_url: None,
            metadata_checked_for_tarball: false,
            manifest_fingerprint: Some(semantics.fingerprint),
        });
    }
    mark_direct_root_optionality(&mut install_pkgs, root_optional_dependency_names);
    Ok(install_pkgs)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn pre_resolve_v2_direct_workspace_member_deps(
    project_dir: &Path,
    deps: &mut HashMap<String, String>,
    direct_workspace_member_deps: &[WorkspaceMemberLink],
    all_workspace_members: &[WorkspaceMemberLink],
    root_optional_dependency_names: &HashSet<String>,
    json_output: bool,
    auto_install_peers: bool,
    block_exotic_subdeps: bool,
) -> Result<V2WorkspaceRootPreResolveResult, LpmError> {
    if direct_workspace_member_deps.is_empty() {
        return Ok(V2WorkspaceRootPreResolveResult {
            optional_registry_roots: root_optional_dependency_names.clone(),
            ..V2WorkspaceRootPreResolveResult::default()
        });
    }

    let dependency_names_before_expansion: HashSet<String> = deps.keys().cloned().collect();
    let mut install_pkgs = workspace_member_root_packages(
        project_dir,
        direct_workspace_member_deps,
        root_optional_dependency_names,
    )?;

    let LocalSourceExpansionResult {
        source_deps,
        additional_workspace_links,
        promoted_git_root_names,
    } = expand_local_source_install_packages(
        project_dir,
        deps,
        &mut install_pkgs,
        all_workspace_members,
        json_output,
        WorkspaceTransitiveMode::SourceGraph,
        auto_install_peers,
        block_exotic_subdeps,
    )?;
    let optional_registry_roots = merge_optional_registry_roots(
        &dependency_names_before_expansion,
        root_optional_dependency_names,
        registry_root_optionality(&install_pkgs, &source_deps),
    );

    Ok(V2WorkspaceRootPreResolveResult {
        install_pkgs,
        source_deps,
        additional_workspace_links,
        optional_registry_roots,
        promoted_git_root_names,
    })
}

/// derive the canonical registry URL
/// for a package name from the active [`RouteTable`].
///
/// motivated keying [`lpm_lockfile::Source::source_id`]
/// by URL so the same `name@version` resolved from different
/// registries (npmjs.org vs Verdaccio vs an `.npmrc`-overridden
/// private mirror) gets distinct identity. Pre-this-fix, the install
/// pipeline produced source strings from a hardcoded
/// `is_lpm`-branched 2-value choice — so a `.npmrc`-rerouted package
/// still reported `registry+https://registry.npmjs.org` and the
/// granularity in the type system wasn't realized in practice.
///
/// Resolution order matches [`RouteTable::route_for_package`]:
/// - `@lpm.dev/*` → the active client's LPM registry URL
/// - npmrc-mapped (scope-mapped or default-registry) → `target.base_url`
/// - Otherwise → the active client's npm registry URL, including when
///   the LPM Worker is the selected transport proxy
pub fn registry_source_url_for(
    name: &str,
    route_table: &RouteTable,
    client: &RegistryClient,
) -> String {
    lpm_registry::registry_source_url_for(name, route_table, client)
}

/// `true` iff `project_dir` is on a legacy v1 project layout that must be
/// wiped before a v2 install can run cleanly.
///
/// Either signal is enough — a project running v1 isolated has
/// `<project>/.lpm/wrappers/`, hoisted has `<project>/.lpm/hoisted/`,
/// and a project mid-mode-switch may have both. Virtual stores have neither
/// (project node_modules holds only symlinks into the global store),
/// so the predicate also returns `false` on a clean v2 install (which
/// is what makes it idempotent on re-runs after migration).
///
/// Detection lives in this module rather than `lpm-linker`'s
/// `LayoutPaths` because migration is an install-pipeline concern —
/// the linker shouldn't know about lpm-rs upgrade lifecycle.
pub(super) fn needs_virtual_store_migration(project_dir: &Path) -> bool {
    project_dir.join(".lpm").join("wrappers").exists()
        || project_dir.join(".lpm").join("hoisted").exists()
}

/// migration sequence (design).
///
/// Wipe order matters for the install-state freshness gate:
/// 1. `<project>/.lpm/wrappers/` (legacy isolated wrapper root).
/// 2. `<project>/.lpm/hoisted/` (legacy hoisted state).
/// 3. `<project>/node_modules/` entirely, INCLUDING `.bin/`. Bin
///    shims regenerate from the post-migration install layout; a
///    stale `.bin/` would point at deleted wrapper paths and crash
///    every `npx <bin>` afterwards.
/// 4. `<project>/.lpm/install-hash` — the prior hash assumed v1
///    layout. Without removal, the freshness check would short-
///    circuit and skip the v2 install.
///
/// Each step is idempotent: a non-existent path is a no-op. A crash
/// mid-migration leaves a half-wiped project; the next install
/// re-runs the same wipes (no-ops) and re-attempts the v2 install.
///
/// `~/.lpm/store/v1/` is intentionally NOT wiped here — it may still
/// serve other projects on the same machine. `lpm store clean` is the
/// blunt-wipe escape hatch for users who want to discard it.
pub(super) fn migrate_v1_to_virtual_store(project_dir: &Path) -> std::io::Result<()> {
    let dot_lpm = project_dir.join(".lpm");
    for stale in [dot_lpm.join("wrappers"), dot_lpm.join("hoisted")] {
        if stale.exists() {
            std::fs::remove_dir_all(&stale)?;
        }
    }
    let self_name = lpm_common::read_text_file_capped(
        &project_dir.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )
    .ok()
    .and_then(|raw| {
        serde_json::from_str::<serde_json::Value>(lpm_common::strip_utf8_bom_str(&raw)).ok()
    })
    .and_then(|val| {
        let name = val.get("name")?.as_str()?.to_string();
        let declared = [
            "dependencies",
            "devDependencies",
            "optionalDependencies",
            "peerDependencies",
        ]
        .iter()
        .any(|field| {
            val.get(*field)
                .and_then(|m| m.as_object())
                .is_some_and(|m| m.contains_key(&name))
        });
        (!declared).then_some(name)
    });
    let nm = project_dir.join("node_modules");
    if let Ok(meta) = nm.symlink_metadata() {
        if lpm_common::is_symlink_or_junction(&meta) || !meta.is_dir() {
            lpm_common::symlink::remove_path_entry(&nm)?;
        } else {
            let mut preserved_self_dir = false;
            if let Ok(entries) = std::fs::read_dir(&nm) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    let name = entry.file_name();
                    let name_str = name.to_string_lossy();
                    let Ok(entry_meta) = path.symlink_metadata() else {
                        continue;
                    };
                    let is_real_dir =
                        entry_meta.is_dir() && !lpm_common::is_symlink_or_junction(&entry_meta);
                    if self_name.as_deref() == Some(name_str.as_ref()) && is_real_dir {
                        preserved_self_dir = true;
                        continue;
                    }
                    if name_str.starts_with('@')
                        && is_real_dir
                        && let Some((scope, pkg)) =
                            self_name.as_deref().and_then(|s| s.split_once('/'))
                        && scope == name_str.as_ref()
                    {
                        let mut kept_in_scope = false;
                        if let Ok(children) = std::fs::read_dir(&path) {
                            for child in children.flatten() {
                                let child_path = child.path();
                                let child_name = child.file_name();
                                let child_is_real_dir =
                                    child_path.symlink_metadata().is_ok_and(|m| {
                                        m.is_dir() && !lpm_common::is_symlink_or_junction(&m)
                                    });
                                if child_name.to_string_lossy() == pkg && child_is_real_dir {
                                    kept_in_scope = true;
                                    preserved_self_dir = true;
                                    continue;
                                }
                                lpm_common::symlink::remove_path_entry(&child_path)?;
                            }
                        }
                        if !kept_in_scope {
                            let _ = std::fs::remove_dir(&path);
                        }
                        continue;
                    }
                    lpm_common::symlink::remove_path_entry(&path)?;
                }
            }
            if !preserved_self_dir {
                std::fs::remove_dir_all(&nm)?;
            }
        }
    }
    let install_hash = dot_lpm.join("install-hash");
    if install_hash.exists() {
        std::fs::remove_file(&install_hash)?;
    }
    Ok(())
}

pub(super) fn apply_virtual_store_migration(
    project_dir: &Path,
    migration_needed: bool,
    store_version: lpm_store::StoreVersion,
    json_output: bool,
) -> Result<(), LpmError> {
    if !migration_needed {
        return Ok(());
    }
    if !json_output {
        output::info(&format!(
            "migrating to {store_version} store layout (one-time, ~5\u{2013}10s)"
        ));
    }
    migrate_v1_to_virtual_store(project_dir).map_err(|error| {
        LpmError::Io(std::io::Error::new(
            error.kind(),
            format!("v1→{store_version} migration failed: {error}"),
        ))
    })
}

/// pre-resolve
/// non-registry dependencies from the manifest before the PubGrub
/// resolver runs.
///
/// Supported source arms:
/// 1. **[`Specifier::Tarball`]** (remote HTTPS tarball URL): download the bytes (verifying integrity if declared
///    via SRI), extract into the integrity-keyed CAS path (skips on
///    fast-path hit — `store_tarball_at_cas_path`), read the
///    `package.json` to learn `(name, version)`, build an
///    [`InstallPackage`] with `source = "tarball+<url>"`.
/// 2. **[`Specifier::File`]** with `is_file()` target (local tarball):
///    read the bytes from disk (path resolved
///    against `project_dir`), compute SHA-256, extract into the
///    content-keyed local-tarball CAS path (skips on fast-path hit
///    — `store_local_tarball_at_cas_path`), read the `package.json`
///    to learn `(name, version)`, build an [`InstallPackage`] with
///    `source = "tarball+file:<path>"`.
///
/// Every supported non-registry entry is removed from `deps` before
/// registry resolution. Directory, link, and Git sources are also
/// represented as source-backed graph nodes.
///
/// Surfacing an actionable error at the manifest boundary is
/// preferable to letting the dep fall through to the resolver and
/// surface as an opaque "invalid semver range" from `node_semver`.
///
/// Current limitations:
/// - Remote tarball URLs remain graph leaves. Local archives include
///   registry dependencies from their embedded package manifest.
/// - Remote tarball URL entries require fresh resolution. Local archive
///   replay checks the declared path and locked content hash.
#[allow(clippy::too_many_arguments)]
#[cfg(test)]
pub(super) async fn pre_resolve_non_registry_deps(
    client: &Arc<RegistryClient>,
    store: &PackageStore,
    project_dir: &Path,
    deps: &mut HashMap<String, String>,
    json_output: bool,
    strict_integrity: bool, // slice of
    // workspace members extracted by `extract_workspace_protocol_deps`
    // before pre_resolve runs. Each member's `source_dir` is
    // realpath-compared against every directory/link dep's source
    // realpath to detect overlap. Empty slice for non-workspace
    // installs (the common case); the detection becomes a
    // no-op.
    workspace_members: &[WorkspaceMemberLink],
) -> Result<NonRegistryPreResolveResult, LpmError> {
    pre_resolve_non_registry_deps_with_optional_registry_roots(
        client,
        store,
        None,
        project_dir,
        deps,
        json_output,
        strict_integrity,
        workspace_members,
        &HashSet::new(),
        &HashSet::new(),
        true,
        true,
        None,
        &HashSet::new(),
        &TarballFirewalls::OFF,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn pre_resolve_non_registry_deps_with_optional_registry_roots(
    client: &Arc<RegistryClient>,
    store: &PackageStore,
    store_v2: Option<&lpm_store::v2::Store>,
    project_dir: &Path,
    deps: &mut HashMap<String, String>,
    json_output: bool,
    strict_integrity: bool,
    workspace_members: &[WorkspaceMemberLink],
    inherited_optional_registry_roots: &HashSet<String>,
    promoted_git_root_names: &HashSet<String>,
    auto_install_peers: bool,
    block_exotic_subdeps: bool,
    locked_integrities: Option<&super::LockedIntegrities>,
    changed_manifest_tarballs: &HashSet<String>,
    firewalls: &TarballFirewalls<'_>,
) -> Result<NonRegistryPreResolveResult, LpmError> {
    // Gate the manifest boundary for non-registry specifiers.
    //
    // Supported:
    // - Tarball-URL (`https://...`)
    // - File-tarball (`file:./foo.tgz` is_file())
    // - File-dir (`file:../packages/foo` is_dir())
    // - Link (`link:...`)
    // - Git (`git+...`, `github:...`)
    //
    // SemverRange / NpmAlias / Workspace flow through unchanged.
    //
    // The pre-flight loop pre-classifies `Specifier::File` via stat
    // (regular file → path; directory → path; missing/exotic →
    // typed error). The classification is cached in `file_kinds` so
    // the partition `retain` below dispatches without re-statting.
    let mut file_kinds: HashMap<String, FileKindClassification> = HashMap::new();
    let mut unavailable_optional_sources = Vec::new();
    for (local_name, raw) in deps.iter() {
        match lpm_resolver::Specifier::parse(raw) {
            // Surface manifest-boundary parser errors before the
            // resolver turns them into confusing range or fetch failures.
            // Other parse errors stay on the previously swallow path to
            // preserve behavior for malformed shapes that were previously
            // tolerated upstream.
            Err(
                err @ (lpm_resolver::SpecifierParseError::UnknownProtocol { .. }
                | lpm_resolver::SpecifierParseError::WindowsDriveLetterPath(_)
                | lpm_resolver::SpecifierParseError::HostShorthandEmptyBody(_)
                | lpm_resolver::SpecifierParseError::HostShorthandInvalidShape(_)
                | lpm_resolver::SpecifierParseError::JsrMissingScope
                | lpm_resolver::SpecifierParseError::InvalidJsrPackageName { .. }
                | lpm_resolver::SpecifierParseError::JsrMissingPackageName { .. }
                | lpm_resolver::SpecifierParseError::UnsupportedTildePath(_)),
            ) => {
                return Err(LpmError::PackageJson(format!(
                    "dep '{local_name}' in package.json has invalid spec '{}': {}",
                    lpm_resolver::spec_without_url_secrets(raw),
                    err.reason(),
                )));
            }
            // A range the resolver can't read is the manifest's error, not a
            // resolution's.
            Ok(
                lpm_resolver::Specifier::SemverRange(range)
                | lpm_resolver::Specifier::NpmAlias { range, .. },
            ) => {
                if let Err(detail) = lpm_resolver::ranges::NpmRange::parse_registry_spec(&range) {
                    return Err(LpmError::PackageJson(format!(
                        "dep '{local_name}' in package.json has an invalid version range: {detail}"
                    )));
                }
            }
            Ok(lpm_resolver::Specifier::Workspace(path))
                if lpm_workspace::workspace_relative_path(raw).is_some() =>
            {
                let abs_path = project_dir.join(&path);
                let target_res = link_target(&abs_path);
                let unavailable = match target_res {
                    Ok(LinkFolder::Folder(ref resolved)) => {
                        validate_workspace_relative_target(
                            project_dir,
                            local_name,
                            raw,
                            &path,
                            resolved,
                        )?;
                        None
                    }
                    Ok(LinkFolder::Missing(ref resolved)) if store_v2.is_some() => {
                        validate_workspace_relative_target(
                            project_dir,
                            local_name,
                            raw,
                            &path,
                            resolved,
                        )?;
                        None
                    }
                    Ok(LinkFolder::Missing(folder)) => {
                        validate_workspace_relative_target(
                            project_dir,
                            local_name,
                            raw,
                            &path,
                            &folder,
                        )?;
                        Some(store_v1_missing_link_error(&[(local_name.clone(), folder)]))
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotADirectory => {
                        return Err(link_target_error(local_name, &path, &abs_path, &error));
                    }
                    Err(error) => Some(LpmError::DependencySource(format!(
                        "dep '{local_name}' uses workspace: path specifier '{path}' but the \
                         resolved path ({}) is unreadable: {error}",
                        abs_path.display()
                    ))),
                };
                if let Some(err) = unavailable {
                    if inherited_optional_registry_roots.contains(local_name) {
                        unavailable_optional_sources.push(local_name.clone());
                        continue;
                    }
                    return Err(err);
                }
            }
            Err(_)
            | Ok(lpm_resolver::Specifier::Workspace(_))
            | Ok(lpm_resolver::Specifier::Tarball { .. }) => {}
            Ok(lpm_resolver::Specifier::Git { .. }) => {}
            Ok(lpm_resolver::Specifier::File { path }) => {
                // Disambiguate file: target via
                // stat. Result is cached in `file_kinds` for the
                // partition step below to avoid a second stat.
                let abs_path = project_dir.join(&path);
                match tokio::fs::metadata(&abs_path).await {
                    Ok(meta) if meta.is_file() => {
                        file_kinds.insert(local_name.clone(), FileKindClassification::Tarball);
                    }
                    Ok(meta) if meta.is_dir() => {
                        // () — directory dep is now
                        // SUPPORTED. Pass-through to the processing
                        // loop below.
                        file_kinds.insert(local_name.clone(), FileKindClassification::Directory);
                    }
                    Ok(_) => {
                        // Symlink-to-something-else / device file / etc.
                        return Err(LpmError::PackageJson(format!(
                            "dep '{local_name}' uses file: specifier '{path}' which \
                             resolves to neither a regular file nor a directory ({}). \
                             Expected a `.tgz` tarball or a directory containing \
                             package.json.",
                            abs_path.display()
                        )));
                    }
                    Err(e) => {
                        if inherited_optional_registry_roots.contains(local_name) {
                            tracing::warn!(
                                dependency = %local_name,
                                path = %abs_path.display(),
                                error = %e,
                                "skipping unavailable optional file dependency"
                            );
                            unavailable_optional_sources.push(local_name.clone());
                            continue;
                        }
                        return Err(LpmError::PackageJson(format!(
                            "dep '{local_name}' uses file: specifier '{path}' but the \
                             resolved path ({}) is unreadable: {e}",
                            abs_path.display()
                        )));
                    }
                }
            }
            Ok(lpm_resolver::Specifier::Link { path }) => {
                // A `link:` names a directory, judged as every other `link:`
                // is (see [`link_target`]); the processing below links it.
                let abs_path = project_dir.join(&path);
                let unavailable = match link_target(&abs_path) {
                    Ok(LinkFolder::Folder(_)) => None,
                    // The virtual store links a folder that isn't there yet,
                    // as pnpm does.
                    Ok(LinkFolder::Missing(_)) if store_v2.is_some() => None,
                    Ok(LinkFolder::Missing(folder)) => {
                        Some(store_v1_missing_link_error(&[(local_name.clone(), folder)]))
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotADirectory => {
                        return Err(link_target_error(local_name, &path, &abs_path, &error));
                    }
                    Err(error) => Some(LpmError::DependencySource(format!(
                        "dep '{local_name}' uses link: specifier '{path}' but the \
                         resolved path ({}) is unreadable: {error}",
                        link_folder_path(&abs_path).display()
                    ))),
                };
                if let Some(error) = unavailable {
                    if inherited_optional_registry_roots.contains(local_name) {
                        tracing::warn!(
                            dependency = %local_name,
                            path = %link_folder_path(&abs_path).display(),
                            error = %error,
                            "skipping unavailable optional link dependency"
                        );
                        unavailable_optional_sources.push(local_name.clone());
                        continue;
                    }
                    return Err(error);
                }
            }
        }
    }
    for local_name in unavailable_optional_sources {
        deps.remove(&local_name);
    }

    // Partition the manifest deps into the five non-registry arms.
    // Each arm has its own fetch/materialize site below; the resolver
    // only sees what's left in `deps`.
    let NonRegistryDependencySpecs {
        tarball_url_specs,
        file_tarball_specs,
        directory_specs,
        link_specs,
        git_specs,
    } = partition_non_registry_dependency_specs(deps, &file_kinds);

    let mut root_declared_git_specs: HashMap<String, Vec<String>> =
        HashMap::with_capacity(git_specs.len());
    for (local_name, raw, _, _) in &git_specs {
        root_declared_git_specs
            .entry(local_name.clone())
            .or_default()
            .push(raw.clone());
    }

    if tarball_url_specs.is_empty()
        && file_tarball_specs.is_empty()
        && directory_specs.is_empty()
        && link_specs.is_empty()
        && git_specs.is_empty()
    {
        return Ok(NonRegistryPreResolveResult {
            install_pkgs: Vec::new(),
            source_deps: HashMap::new(),
            additional_workspace_links: Vec::new(),
            optional_registry_roots: inherited_optional_registry_roots.clone(),
            resolved_git_sources: HashMap::new(),
            fresh_non_registry_materialized: HashSet::new(),
            socket_precheck: None,
        });
    }

    let mut install_pkgs = Vec::with_capacity(
        tarball_url_specs.len()
            + file_tarball_specs.len()
            + directory_specs.len()
            + link_specs.len()
            + git_specs.len(),
    );

    let mut additional_workspace_links: Vec<WorkspaceMemberLink> = Vec::new();
    let dependency_names_before_expansion: HashSet<String> = deps.keys().cloned().collect();
    let mut archive_source_deps: HashMap<String, Vec<SourceDep>> = HashMap::new();
    let mut resolved_git_sources = HashMap::with_capacity(git_specs.len());
    let mut fresh_non_registry_materialized =
        HashSet::with_capacity(git_specs.len() + tarball_url_specs.len());

    if !git_specs.is_empty() {
        use futures::stream::{self, StreamExt as _, TryStreamExt as _};

        struct NormalizedGitSpec {
            local_name: String,
            raw_spec: String,
            is_optional: bool,
            commit_key: (String, Option<String>),
        }

        struct CommitRequest {
            commit_key: (String, Option<String>),
            repository: github_source::GitHubRepository,
            normalized_ref: Option<String>,
        }

        let mut normalized_git_specs = Vec::with_capacity(git_specs.len());
        let mut unique_commit_requests: Vec<CommitRequest> = Vec::new();
        let mut seen_commit_keys: HashSet<(String, Option<String>)> =
            HashSet::with_capacity(git_specs.len());

        for (local_name, raw_spec, url, reference) in git_specs {
            let (repository, normalized_ref) =
                github_source::normalize_github_request(&url, reference.as_deref())?;
            let commit_key = (repository.canonical_source.clone(), normalized_ref.clone());
            if seen_commit_keys.insert(commit_key.clone()) {
                unique_commit_requests.push(CommitRequest {
                    commit_key: commit_key.clone(),
                    repository,
                    normalized_ref,
                });
            }
            let is_optional = inherited_optional_registry_roots.contains(&local_name);
            normalized_git_specs.push(NormalizedGitSpec {
                local_name,
                raw_spec,
                is_optional,
                commit_key,
            });
        }

        let resolved_commits: HashMap<
            (String, Option<String>),
            github_source::ResolvedGitHubSource,
        > = stream::iter(unique_commit_requests.into_iter().map(
            |CommitRequest {
                 commit_key,
                 repository,
                 normalized_ref,
             }| async move {
                let resolved = if let Some(cached) =
                    super::cli_sources::lookup_prefetched_github_commit(
                        &repository.canonical_source,
                        normalized_ref.as_deref(),
                    ) {
                    cached
                } else {
                    github_source::resolve_normalized_github_source(
                        &repository,
                        normalized_ref.as_deref(),
                    )
                    .await?
                };
                Ok::<_, LpmError>((commit_key, resolved))
            },
        ))
        .buffer_unordered(NON_REGISTRY_PRE_RESOLVE_CONCURRENCY)
        .try_collect()
        .await?;

        let mut unique_archives: Vec<(String, String, bool)> = Vec::new();
        let mut archive_index_by_source: HashMap<String, usize> =
            HashMap::with_capacity(resolved_commits.len());
        for spec in &normalized_git_specs {
            let resolved = &resolved_commits[&spec.commit_key];
            if let Some(&idx) = archive_index_by_source.get(&resolved.locked_source) {
                unique_archives[idx].2 |= !spec.is_optional;
            } else {
                archive_index_by_source
                    .insert(resolved.locked_source.clone(), unique_archives.len());
                unique_archives.push((
                    resolved.locked_source.clone(),
                    resolved.archive_url.clone(),
                    !spec.is_optional,
                ));
            }
        }

        let materialized_archives: HashMap<String, Result<(PathBuf, String), String>> =
            stream::iter(unique_archives.into_iter().map(
                |(locked_source, archive_url, has_required_consumer)| {
                    let store_v2 = store_v2.cloned();
                    let store = store.clone();
                    async move {
                        let downloaded = if let Some(cached) =
                            super::cli_sources::lookup_prefetched_github_archive(&archive_url)
                        {
                            cached
                        } else {
                            match download_github_archive_to_file(&archive_url, None).await {
                                Ok(downloaded) => Arc::new(downloaded),
                                Err(error) if !has_required_consumer => {
                                    return Ok::<_, LpmError>((
                                        locked_source,
                                        Err(error.to_string()),
                                    ));
                                }
                                Err(error) => return Err(error),
                            }
                        };
                        if let Some(locked) = locked_integrities {
                            locked.check_git_file(&locked_source, downloaded.file.path())?;
                        }
                        let extracted =
                            tokio::task::spawn_blocking(move || -> Result<_, LpmError> {
                                if let Some(store_v2) = store_v2 {
                                    let (_, integrity, _) = store_v2
                                        .extract_object_from_file_with_fresh_integrity(
                                            downloaded.file.path(),
                                            &downloaded.sha512_sri,
                                            Some(&downloaded.sri),
                                        )?;
                                    Ok((
                                        store_v2.paths().resolved_object_dir(&integrity)?,
                                        integrity,
                                    ))
                                } else {
                                    let package_dir = store.store_tarball_at_cas_path_from_file(
                                        &downloaded.sri,
                                        downloaded.file.path(),
                                    )?;
                                    Ok((package_dir, downloaded.sri.clone()))
                                }
                            })
                            .await
                            .map_err(|error| {
                                LpmError::Internal(format!("GitHub extract task panicked: {error}"))
                            })?
                            .map_err(|error| {
                                super::fetch::annotate_tarball_extraction_error(
                                    error,
                                    &locked_source,
                                    &archive_url,
                                    false,
                                )
                            })?;
                        Ok((locked_source, Ok(extracted)))
                    }
                },
            ))
            .buffer_unordered(NON_REGISTRY_PRE_RESOLVE_CONCURRENCY)
            .try_collect()
            .await?;

        let mut git_manifest_cache: HashMap<String, (ArchiveManifestMetadata, serde_json::Value)> =
            HashMap::with_capacity(materialized_archives.len());

        for spec in normalized_git_specs {
            let resolved = &resolved_commits[&spec.commit_key];
            let (package_dir, integrity) = match &materialized_archives[&resolved.locked_source] {
                Ok(materialized) => materialized,
                Err(error) => {
                    tracing::warn!(
                        dependency = %spec.local_name,
                        source = %resolved.locked_source,
                        error = %error,
                        "skipping unavailable optional GitHub dependency"
                    );
                    continue;
                }
            };
            if !git_manifest_cache.contains_key(&resolved.locked_source) {
                let parsed = read_archive_manifest_with_json(
                    package_dir,
                    &format!("GitHub dependency {}", resolved.locked_source),
                )?;
                git_manifest_cache.insert(resolved.locked_source.clone(), parsed);
            }
            let (
                ArchiveManifestMetadata {
                    name: real_name,
                    version: real_version,
                    node_engine,
                    platform,
                },
                pkg_json,
            ) = &git_manifest_cache[&resolved.locked_source];
            if spec.local_name != *real_name && !json_output {
                output::warn(&format!(
                    "dep '{}' resolves to package '{}' from GitHub; using the dependency key as the node_modules link name",
                    lpm_common::sanitize_terminal_inline(&spec.local_name),
                    lpm_common::sanitize_terminal_inline(real_name),
                ));
            }
            let platform_compatible = platform
                .as_ref()
                .is_none_or(lpm_resolver::is_platform_compatible);
            collect_archive_source_dependencies_from_value(
                package_dir,
                pkg_json,
                &resolved.locked_source,
                deps,
                &mut archive_source_deps,
                auto_install_peers && (!spec.is_optional || platform_compatible),
                spec.is_optional && !platform_compatible,
                &dependency_names_before_expansion,
            )?;
            resolved_git_sources.insert(spec.raw_spec, resolved.locked_source.clone());
            let promoted = promoted_git_root_names.contains(&spec.local_name);
            let pkg = InstallPackage {
                instance_id: None,
                dependency_targets: HashMap::new(),
                peer_targets: HashMap::new(),
                name: real_name.clone(),
                version: real_version.clone(),
                source: resolved.locked_source.clone(),
                dependencies: Vec::new(),
                aliases: HashMap::new(),
                root_link_names: Some(if promoted {
                    Vec::new()
                } else {
                    vec![spec.local_name]
                }),
                is_direct: !promoted,
                is_lpm: false,
                optional_dependencies: Some(Vec::new()),
                peers: Vec::new(),
                integrity: Some(integrity.clone()),
                unpacked_size: None,
                registry_signatures: Vec::new(),
                registry_published_at: None,
                registry_publish_time_old_by_modified: false,
                packument_modified: None,
                platform: platform.clone(),
                node_engine: node_engine.clone(),
                optional: spec.is_optional,
                tarball_url: Some(resolved.archive_url.clone()),
                metadata_checked_for_tarball: false,
                manifest_fingerprint: None,
            };
            fresh_non_registry_materialized.insert(install_pkg_key(&pkg));
            install_pkgs.push(pkg);
        }
    }

    // ── Arm 1: — remote tarball URLs ──────────────────────
    let mut socket_precheck = None;
    if !tarball_url_specs.is_empty() {
        use futures::stream::{self, StreamExt as _, TryStreamExt as _};

        enum TarballMaterializeOutcome {
            Ready {
                cas_path: PathBuf,
                integrity: String,
            },
            UnavailableOptional {
                reason: &'static str,
                error: String,
            },
        }

        struct PreparedTarballSpec {
            local_name: String,
            url: String,
            display_url: String,
            declared_integrity: Option<String>,
            is_optional: bool,
        }

        struct UniqueTarballRequest {
            key: (String, Option<String>),
            declared_integrity: Option<String>,
            has_required_consumer: bool,
            /// What an integrity mismatch names: the first dependency that
            /// declared the tarball, and its URL's origin.
            subject: String,
        }

        let mut prepared_tarballs = Vec::with_capacity(tarball_url_specs.len());
        let mut unique_tarballs: Vec<UniqueTarballRequest> = Vec::new();
        let mut tarball_idx_by_key: HashMap<(String, Option<String>), usize> =
            HashMap::with_capacity(tarball_url_specs.len());

        for (local_name, url, declared_integrity) in tarball_url_specs {
            let display_url = install_ui::safe_url_origin(&url);
            let is_optional = inherited_optional_registry_roots.contains(&local_name);
            let has_locked_record =
                locked_integrities.is_some_and(|locked| locked.has_tarball_record(&url));
            if strict_integrity && declared_integrity.is_none() && !has_locked_record {
                return Err(LpmError::InstallPolicy(format!(
                    "--strict-integrity: dep '{local_name}' uses tarball URL {display_url} without a \
                     declared SRI. Add `#sha512-...` (or `#sha256-...`) to the URL in your \
                     manifest, or remove --strict-integrity to allow trust-on-first-use."
                )));
            }
            if declared_integrity.is_none() && !has_locked_record {
                tracing::warn!(
                    target: "lpm_cli::install",
                    local_name = %local_name,
                    tarball_url = %display_url,
                    "tarball+URL dep without declared SRI — trusting whatever the server returns AND pinning the computed hash into lpm.lock (trust-on-first-use). Pin via `#sha512-...` on the URL, or pass `--strict-integrity` to refuse."
                );
                if !json_output {
                    let local_name = lpm_common::sanitize_terminal_inline(&local_name);
                    let url = lpm_common::sanitize_terminal_inline(&display_url);
                    output::warn(&format!(
                        "tarball+URL dep '{local_name}' has no declared SRI — pinning trust-on-first-use to {url}"
                    ));
                }
            }
            let key = (url.clone(), declared_integrity.clone());
            if let Some(&idx) = tarball_idx_by_key.get(&key) {
                unique_tarballs[idx].has_required_consumer |= !is_optional;
            } else {
                tarball_idx_by_key.insert(key.clone(), unique_tarballs.len());
                unique_tarballs.push(UniqueTarballRequest {
                    key,
                    declared_integrity: declared_integrity.clone(),
                    has_required_consumer: !is_optional,
                    subject: format!("{local_name}@{display_url}"),
                });
            }
            prepared_tarballs.push(PreparedTarballSpec {
                local_name,
                url,
                display_url,
                declared_integrity,
                is_optional,
            });
        }
        socket_precheck = firewalls
            .precheck(
                &prepared_tarballs
                    .iter()
                    .map(|spec| TarballDependency {
                        name: &spec.local_name,
                        url: &spec.url,
                        integrity: spec.declared_integrity.as_deref().or_else(|| {
                            locked_integrities
                                .and_then(|locked| locked.tarball_integrity_for_url(&spec.url))
                        }),
                    })
                    .collect::<Vec<_>>(),
                json_output,
            )
            .await?;

        let materialized_tarballs: HashMap<(String, Option<String>), TarballMaterializeOutcome> =
            stream::iter(unique_tarballs.into_iter().map(
                |UniqueTarballRequest {
                     key,
                     declared_integrity,
                     has_required_consumer,
                     subject,
                 }| {
                    let client = Arc::clone(client);
                    let store = store.clone();
                    let store_v2 = store_v2.cloned();
                    async move {
                        let url = &key.0;
                        let downloaded = if let Some(cached) =
                            super::cli_sources::lookup_prefetched_remote_tarball(
                                url,
                                declared_integrity.as_deref(),
                            ) {
                            cached
                        } else if !has_required_consumer {
                            match client.download_tarball_to_file_with_auth(url, None).await {
                                Ok(downloaded) => {
                                    if let Some(expected) = declared_integrity.as_deref()
                                        && downloaded.sri != expected
                                    {
                                        lpm_extractor::verify_integrity_file(
                                            downloaded.file.path(),
                                            expected,
                                        )
                                        .map_err(
                                            |error| error.with_integrity_subject(subject.as_str()),
                                        )?;
                                    }
                                    Arc::new(downloaded)
                                }
                                Err(error) => {
                                    return Ok::<_, LpmError>((
                                        key,
                                        TarballMaterializeOutcome::UnavailableOptional {
                                            reason: "unavailable",
                                            error: error.to_string(),
                                        },
                                    ));
                                }
                            }
                        } else {
                            Arc::new(match declared_integrity.as_deref() {
                                Some(expected) => client
                                    .download_tarball_to_file_with_auth_and_integrity(
                                        url, None, expected,
                                    )
                                    .await
                                    .map_err(|error| {
                                        error.with_integrity_subject(subject.as_str())
                                    })?,
                                None => {
                                    client.download_tarball_to_file_with_auth(url, None).await?
                                }
                            })
                        };
                        // Enforce recorded tarball pins unless the manifest's
                        // explicit `#sha…` fragment changed relative to the
                        // prior lockfile (an unchanged weak `#sha1-` fragment
                        // must continue to enforce the locked SHA-512 pin too).
                        if !changed_manifest_tarballs.contains(url)
                            && let Some(locked) = locked_integrities
                        {
                            locked.check_tarball_file(url, downloaded.file.path())?;
                        }
                        let extract_result =
                            tokio::task::spawn_blocking(move || -> Result<_, LpmError> {
                                if let Some(store_v2) = store_v2 {
                                    let (_, integrity, _) = store_v2
                                        .extract_object_from_file_with_fresh_integrity(
                                            downloaded.file.path(),
                                            &downloaded.sha512_sri,
                                            None,
                                        )?;
                                    Ok((
                                        store_v2.paths().resolved_object_dir(&integrity)?,
                                        integrity,
                                    ))
                                } else {
                                    let cas_path = store.store_tarball_at_cas_path_from_file(
                                        &downloaded.sri,
                                        downloaded.file.path(),
                                    )?;
                                    Ok((cas_path, downloaded.sri.clone()))
                                }
                            })
                            .await
                            .map_err(|error| {
                                LpmError::Internal(format!(
                                    "tarball extract task panicked: {error}"
                                ))
                            })?
                            .map_err(|error| {
                                super::fetch::annotate_tarball_extraction_error(
                                    error, &subject, url, false,
                                )
                            });
                        match extract_result {
                            Ok((cas_path, integrity)) => Ok((
                                key,
                                TarballMaterializeOutcome::Ready {
                                    cas_path,
                                    integrity,
                                },
                            )),
                            Err(error) if !has_required_consumer => Ok((
                                key,
                                TarballMaterializeOutcome::UnavailableOptional {
                                    reason: "unreadable",
                                    error: error.to_string(),
                                },
                            )),
                            Err(error) => Err(error),
                        }
                    }
                },
            ))
            .buffer_unordered(NON_REGISTRY_PRE_RESOLVE_CONCURRENCY)
            .try_collect()
            .await?;

        let mut tarball_manifest_cache: HashMap<
            PathBuf,
            (ArchiveManifestMetadata, serde_json::Value),
        > = HashMap::with_capacity(materialized_tarballs.len());

        for spec in prepared_tarballs {
            let key = (spec.url.clone(), spec.declared_integrity.clone());
            let (cas_path, computed_sri) = match &materialized_tarballs[&key] {
                TarballMaterializeOutcome::Ready {
                    cas_path,
                    integrity,
                } => (cas_path, integrity.clone()),
                TarballMaterializeOutcome::UnavailableOptional { reason, error } => {
                    tracing::warn!(
                        dependency = %spec.local_name,
                        tarball_url = %spec.display_url,
                        error = %error,
                        "skipping {reason} optional remote tarball dependency"
                    );
                    if !json_output {
                        output::warn(&format!(
                            "skipping {reason} optional tarball dependency '{}' ({}): {}",
                            lpm_common::sanitize_terminal_inline(&spec.local_name),
                            lpm_common::sanitize_terminal_inline(&spec.display_url),
                            lpm_common::sanitize_terminal_inline(error),
                        ));
                    }
                    continue;
                }
            };

            let (metadata, pkg_json) = if let Some(cached) = tarball_manifest_cache.get(cas_path) {
                cached.clone()
            } else {
                match read_archive_manifest_with_json(
                    cas_path,
                    &format!("tarball at {}", spec.display_url),
                ) {
                    Ok(loaded) => {
                        tarball_manifest_cache.insert(cas_path.clone(), loaded.clone());
                        loaded
                    }
                    Err(error) if spec.is_optional => {
                        tracing::warn!(
                            dependency = %spec.local_name,
                            tarball_url = %spec.display_url,
                            error = %error,
                            "skipping optional remote tarball dependency with unreadable manifest"
                        );
                        if !json_output {
                            output::warn(&format!(
                                "skipping optional tarball dependency '{}' ({}) with unreadable package.json: {}",
                                lpm_common::sanitize_terminal_inline(&spec.local_name),
                                lpm_common::sanitize_terminal_inline(&spec.display_url),
                                lpm_common::sanitize_terminal_inline(&error.to_string()),
                            ));
                        }
                        continue;
                    }
                    Err(error) => return Err(error),
                }
            };
            let ArchiveManifestMetadata {
                name: real_name,
                version: real_version,
                node_engine,
                platform,
            } = metadata;

            if spec.local_name != real_name && !json_output {
                let local_name = lpm_common::sanitize_terminal_inline(&spec.local_name);
                let real_name = lpm_common::sanitize_terminal_inline(&real_name);
                let url = lpm_common::sanitize_terminal_inline(&spec.display_url);
                output::warn(&format!(
                    "dep '{local_name}' resolves to package '{real_name}' from {url}; \
                     using local key as the link name in node_modules"
                ));
            }

            let source = format!("tarball+{}", spec.url);
            let platform_compatible = platform
                .as_ref()
                .is_none_or(lpm_resolver::is_platform_compatible);
            if let Err(error) = collect_archive_source_dependencies_from_value(
                cas_path,
                &pkg_json,
                &source,
                deps,
                &mut archive_source_deps,
                auto_install_peers && (!spec.is_optional || platform_compatible),
                spec.is_optional && !platform_compatible,
                &dependency_names_before_expansion,
            ) {
                if spec.is_optional {
                    tracing::warn!(
                        dependency = %spec.local_name,
                        tarball_url = %spec.display_url,
                        error = %error,
                        "skipping optional remote tarball dependency with unsupported transitive dependencies"
                    );
                    if !json_output {
                        output::warn(&format!(
                            "skipping optional tarball dependency '{}' ({}): {}",
                            lpm_common::sanitize_terminal_inline(&spec.local_name),
                            lpm_common::sanitize_terminal_inline(&spec.display_url),
                            lpm_common::sanitize_terminal_inline(&error.to_string()),
                        ));
                    }
                    continue;
                }
                return Err(error);
            }

            if let (Some(store_v2), Some(declared)) = (store_v2, spec.declared_integrity.as_deref())
                && !super::linking::names_stored_object(declared)
            {
                let _ =
                    store_v2.record_checked_pin(&real_name, &real_version, declared, &computed_sri);
            }

            let pkg = InstallPackage {
                instance_id: None,
                dependency_targets: HashMap::new(),
                peer_targets: HashMap::new(),
                name: real_name,
                version: real_version,
                source,
                dependencies: Vec::new(),
                aliases: HashMap::new(),
                root_link_names: Some(vec![spec.local_name]),
                is_direct: true,
                is_lpm: false,
                optional_dependencies: Some(Vec::new()),
                peers: Vec::new(),
                integrity: Some(computed_sri),
                unpacked_size: None,
                registry_signatures: Vec::new(),
                registry_published_at: None,
                registry_publish_time_old_by_modified: false,
                packument_modified: None,
                platform,
                node_engine,
                optional: spec.is_optional,
                tarball_url: Some(spec.url),
                metadata_checked_for_tarball: false,
                manifest_fingerprint: None,
            };
            fresh_non_registry_materialized.insert(install_pkg_key(&pkg));
            install_pkgs.push(pkg);
        }
    }

    // ── Arm 2: — local-file tarballs ────────────────
    if !file_tarball_specs.is_empty() {
        use futures::stream::{self, StreamExt as _, TryStreamExt as _};

        let mut prepared_local_tarballs = Vec::with_capacity(file_tarball_specs.len());
        let mut extraction_tasks = Vec::with_capacity(file_tarball_specs.len());
        for (index, (local_name, raw_path)) in file_tarball_specs.into_iter().enumerate() {
            let abs_path = project_dir.join(&raw_path);
            let is_optional = inherited_optional_registry_roots.contains(&local_name);
            extraction_tasks.push((index, local_name.clone(), abs_path.clone()));
            prepared_local_tarballs.push((local_name, raw_path, abs_path, is_optional));
        }

        let mut extracted_local_tarballs: Vec<(usize, PathBuf, String)> = stream::iter(
            extraction_tasks
                .into_iter()
                .map(|(index, local_name, abs_path)| {
                    let store = store.clone();
                    let store_v2 = store_v2.cloned();
                    async move {
                        let (cas_path, integrity_sri) = tokio::task::spawn_blocking(move || {
                            materialize_local_tarball_streaming_for_dep(
                                Some(&local_name),
                                &abs_path,
                                MAX_LOCAL_TARBALL_BYTES,
                                &store,
                                store_v2.as_ref(),
                            )
                        })
                        .await
                        .map_err(|error| {
                            LpmError::Internal(format!(
                                "local tarball extract task panicked: {error}"
                            ))
                        })??;
                        Ok::<_, LpmError>((index, cas_path, integrity_sri))
                    }
                }),
        )
        .buffer_unordered(NON_REGISTRY_PRE_RESOLVE_CONCURRENCY)
        .try_collect()
        .await?;
        extracted_local_tarballs.sort_unstable_by_key(|(index, _, _)| *index);

        for ((local_name, raw_path, abs_path, is_optional), (_, cas_path, integrity_sri)) in
            prepared_local_tarballs
                .into_iter()
                .zip(extracted_local_tarballs)
        {
            let (
                ArchiveManifestMetadata {
                    name: real_name,
                    version: real_version,
                    node_engine,
                    platform,
                },
                pkg_json,
            ) = read_archive_manifest_with_json(
                &cas_path,
                &format!("local tarball at {}", abs_path.display()),
            )?;

            if local_name != real_name && !json_output {
                let local_name = lpm_common::sanitize_terminal_inline(&local_name);
                let real_name = lpm_common::sanitize_terminal_inline(&real_name);
                let path = lpm_common::sanitize_terminal_inline(&abs_path.display().to_string())
                    .into_owned();
                output::warn(&format!(
                    "dep '{local_name}' resolves to package '{real_name}' from local \
                     tarball {path}; using local key as the link name in node_modules",
                ));
            }

            let source = format!("tarball+file:{raw_path}");

            let platform_compatible = platform
                .as_ref()
                .is_none_or(lpm_resolver::is_platform_compatible);
            collect_archive_source_dependencies_from_value(
                &cas_path,
                &pkg_json,
                &source,
                deps,
                &mut archive_source_deps,
                auto_install_peers && (!is_optional || platform_compatible),
                is_optional && !platform_compatible,
                &dependency_names_before_expansion,
            )?;

            install_pkgs.push(InstallPackage {
                instance_id: None,
                dependency_targets: HashMap::new(),
                peer_targets: HashMap::new(),
                name: real_name,
                version: real_version,
                source,
                dependencies: Vec::new(),
                aliases: HashMap::new(),
                root_link_names: Some(vec![local_name]),
                is_direct: true,
                is_lpm: false,
                optional_dependencies: Some(Vec::new()),
                peers: Vec::new(),
                integrity: Some(integrity_sri),
                unpacked_size: None,
                registry_signatures: Vec::new(),
                registry_published_at: None,
                registry_publish_time_old_by_modified: false,
                packument_modified: None,
                platform,
                node_engine,
                optional: is_optional,
                tarball_url: None,
                metadata_checked_for_tarball: false,
                manifest_fingerprint: None,
            });
        }
    }

    let workspace_overlap_index = (!directory_specs.is_empty() || !link_specs.is_empty())
        .then(|| WorkspaceOverlapIndex::new(workspace_members));
    let mut node_modules_warned: std::collections::HashSet<PathBuf> =
        std::collections::HashSet::new();

    // ── Arm 3: — directory deps ─────────────────────
    for (local_name, raw_path) in directory_specs {
        let abs_path = project_dir.join(&raw_path);
        let realpath = abs_path.canonicalize().map_err(|e| {
            LpmError::PackageJson(format!(
                "dep '{local_name}' file: directory at {} could not be canonicalized: {e}",
                abs_path.display()
            ))
        })?;

        let semantics = read_local_manifest_semantics(&realpath)?;
        let real_name = semantics.name;
        let real_version = semantics.version;

        let overlap = match workspace_overlap_index.as_ref() {
            Some(index) => index.detect_overlap(
                &realpath,
                &real_version,
                &local_name,
                &format!("file:{raw_path}"),
            )?,
            None => WorkspaceOverlap::NoOverlap,
        };
        match overlap {
            WorkspaceOverlap::DedupeWith(member) => {
                if !json_output {
                    let local_name = lpm_common::sanitize_terminal_inline(&local_name);
                    let raw_path = lpm_common::sanitize_terminal_inline(&raw_path);
                    let member_name = lpm_common::sanitize_terminal_inline(&member.name);
                    output::info(&format!(
                        "note: file: dep '{local_name}' at {} resolves to workspace \
                         member '{member_name}'; using workspace symlink instead",
                        raw_path,
                    ));
                }
                additional_workspace_links.push(WorkspaceMemberLink {
                    name: member.name.clone(),
                    link_name: local_name.clone(),
                    version: member.version.clone(),
                    package_dir: member.package_dir.clone(),
                    source_dir: member.source_dir.clone(),
                    optional: inherited_optional_registry_roots.contains(&local_name),
                });
                continue;
            }
            WorkspaceOverlap::NoOverlap => {}
        }

        maybe_warn_pkg_node_modules(
            &realpath,
            &local_name,
            json_output,
            &mut node_modules_warned,
        );

        if local_name != real_name && !json_output {
            let local_name = lpm_common::sanitize_terminal_inline(&local_name);
            let real_name = lpm_common::sanitize_terminal_inline(&real_name);
            let path =
                lpm_common::sanitize_terminal_inline(&realpath.display().to_string()).into_owned();
            output::warn(&format!(
                "dep '{local_name}' resolves to package '{real_name}' from local \
                 directory {path}; using local key as the link name in node_modules",
            ));
        }

        install_pkgs.push(InstallPackage {
            instance_id: None,
            dependency_targets: HashMap::new(),
            peer_targets: HashMap::new(),
            name: real_name,
            version: real_version,
            source: format!("directory+{raw_path}"),
            dependencies: Vec::new(),
            aliases: HashMap::new(),
            root_link_names: Some(vec![local_name]),
            is_direct: true,
            is_lpm: false,
            optional_dependencies: Some(Vec::new()),
            peers: Vec::new(),
            integrity: None,
            unpacked_size: None,
            registry_signatures: Vec::new(),
            registry_published_at: None,
            registry_publish_time_old_by_modified: false,
            packument_modified: None,
            platform: semantics.platform,
            node_engine: semantics.node_engine,
            optional: false,
            tarball_url: None,
            metadata_checked_for_tarball: false,
            manifest_fingerprint: Some(semantics.fingerprint),
        });
    }

    // ── Arm 4: link: deps ─────────────────────────
    // A `link:` folder is linked as it is: its own dependencies come from
    // its own `node_modules`, so its manifest is read only for its identity.
    for (local_name, raw_path) in link_specs {
        let abs_path = project_dir.join(&raw_path);
        let realpath = match link_target(&abs_path) {
            Ok(LinkFolder::Folder(realpath)) => Some(realpath),
            Ok(LinkFolder::Missing(path)) if store_v2.is_some() => {
                warn_missing_link_folder(&local_name, &path, json_output);
                None
            }
            Ok(LinkFolder::Missing(folder)) => {
                return Err(store_v1_missing_link_error(&[(local_name, folder)]));
            }
            Err(error) => {
                return Err(link_target_error(&local_name, &raw_path, &abs_path, &error));
            }
        };
        let linked = match &realpath {
            Some(realpath) => {
                let identity = read_local_manifest_identity(realpath, Some(&local_name))?;
                if let Some(identity) = &identity {
                    warn_link_folder_without_its_dependencies(
                        &local_name,
                        identity,
                        realpath,
                        json_output,
                    );
                }
                identity.map(|identity| identity.linked())
            }
            None => None,
        };

        let overlap = match (workspace_overlap_index.as_ref(), &realpath, &linked) {
            (Some(index), Some(realpath), Some(linked)) => index.detect_overlap(
                realpath,
                &linked.version,
                &local_name,
                &format!("link:{raw_path}"),
            )?,
            _ => WorkspaceOverlap::NoOverlap,
        };
        match overlap {
            WorkspaceOverlap::DedupeWith(member) => {
                if !json_output {
                    let local_name = lpm_common::sanitize_terminal_inline(&local_name);
                    let raw_path = lpm_common::sanitize_terminal_inline(&raw_path);
                    let member_name = lpm_common::sanitize_terminal_inline(&member.name);
                    output::info(&format!(
                        "note: link: dep '{local_name}' at {} resolves to workspace \
                         member '{member_name}'; using workspace symlink instead",
                        raw_path,
                    ));
                }
                additional_workspace_links.push(WorkspaceMemberLink {
                    name: member.name.clone(),
                    link_name: local_name.clone(),
                    version: member.version.clone(),
                    package_dir: member.package_dir.clone(),
                    source_dir: member.source_dir.clone(),
                    optional: inherited_optional_registry_roots.contains(&local_name),
                });
                continue;
            }
            WorkspaceOverlap::NoOverlap => {}
        }

        if let (Some(realpath), Some(linked)) = (&realpath, &linked)
            && local_name != linked.name
            && !json_output
        {
            let local_name = lpm_common::sanitize_terminal_inline(&local_name);
            let real_name = lpm_common::sanitize_terminal_inline(&linked.name);
            let path =
                lpm_common::sanitize_terminal_inline(&realpath.display().to_string()).into_owned();
            output::warn(&format!(
                "dep '{local_name}' resolves to package '{real_name}' from link: \
                 source {path}; using local key as the link name in node_modules",
            ));
        }

        install_pkgs.push(link_install_package(
            &local_name,
            format!("link+{raw_path}"),
            linked,
            Some(vec![local_name.clone()]),
            false,
        ));
    }

    mark_direct_root_optionality(&mut install_pkgs, inherited_optional_registry_roots);
    let LocalSourceExpansionResult {
        source_deps: mut source_deps_out,
        additional_workspace_links: expanded_workspace_links,
        promoted_git_root_names: _,
    } = expand_local_source_install_packages_with_root_git(
        project_dir,
        deps,
        &mut install_pkgs,
        workspace_members,
        json_output,
        if store_v2.is_some() {
            WorkspaceTransitiveMode::LinkedMember
        } else {
            WorkspaceTransitiveMode::RootSymlinkOnly
        },
        auto_install_peers,
        block_exotic_subdeps,
        &root_declared_git_specs,
    )?;
    if !resolved_git_sources.is_empty() {
        bind_resolved_git_source_dependencies(&mut source_deps_out, &resolved_git_sources);
    }
    additional_workspace_links.extend(expanded_workspace_links);
    source_deps_out.extend(archive_source_deps);
    let optional_registry_roots = merge_optional_registry_roots(
        &dependency_names_before_expansion,
        inherited_optional_registry_roots,
        registry_root_optionality(&install_pkgs, &source_deps_out),
    );

    Ok(NonRegistryPreResolveResult {
        install_pkgs,
        source_deps: source_deps_out,
        additional_workspace_links,
        optional_registry_roots,
        resolved_git_sources,
        fresh_non_registry_materialized,
        socket_precheck,
    })
}

/// A tarball URL dependency as the firewalls check it: its name, its URL,
/// and the integrity it declares, if any.
pub(super) struct TarballDependency<'a> {
    pub(super) name: &'a str,
    pub(super) url: &'a str,
    pub(super) integrity: Option<&'a str>,
}

/// The firewalls that check the npm versions tarball URL dependencies name,
/// before pre-resolution downloads them.
pub(super) struct TarballFirewalls<'a> {
    pub(super) npm: Option<super::firewall::NpmFirewallPrecheck<'a>>,
    pub(super) socket: &'a super::socket_firewall::SocketFirewall,
}

impl TarballFirewalls<'_> {
    #[cfg(test)]
    pub(super) const OFF: TarballFirewalls<'static> = TarballFirewalls {
        npm: None,
        socket: &super::socket_firewall::SocketFirewall::Off,
    };

    /// Checks `dependencies`, LPM Firewall first, so its block is the one
    /// reported when both block.
    pub(super) async fn precheck(
        &self,
        dependencies: &[TarballDependency<'_>],
        json_output: bool,
    ) -> Result<Option<super::socket_firewall::SocketPrecheck>, LpmError> {
        let lifted = match &self.npm {
            Some(npm) => {
                super::firewall::precheck_npm_tarball_urls(npm, dependencies, json_output).await?
            }
            None => Vec::new(),
        };
        let socket = super::socket_firewall::precheck_tarball_urls(
            self.socket,
            dependencies
                .iter()
                .map(|dependency| (dependency.name, dependency.url)),
            json_output,
        )
        .await?;
        // What a rule let through downloads next, so it is recorded as
        // reaching the download only once Socket.dev let it through too.
        if let Some(npm) = &self.npm {
            npm.release(&lifted)?;
        }
        Ok(socket)
    }
}

pub(super) struct NonRegistryDependencySpecs {
    tarball_url_specs: Vec<(String, String, Option<String>)>,
    file_tarball_specs: Vec<(String, String)>,
    directory_specs: Vec<(String, String)>,
    link_specs: Vec<(String, String)>,
    git_specs: Vec<(String, String, String, Option<String>)>,
}

pub(super) fn partition_non_registry_dependency_specs(
    deps: &mut HashMap<String, String>,
    file_kinds: &HashMap<String, FileKindClassification>,
) -> NonRegistryDependencySpecs {
    let mut specs = NonRegistryDependencySpecs {
        tarball_url_specs: Vec::new(),
        file_tarball_specs: Vec::new(),
        directory_specs: Vec::new(),
        link_specs: Vec::new(),
        git_specs: Vec::new(),
    };
    deps.retain(
        |local_name, raw| match lpm_resolver::Specifier::parse(raw) {
            Ok(lpm_resolver::Specifier::Tarball { url, integrity }) => {
                specs
                    .tarball_url_specs
                    .push((local_name.clone(), url, integrity));
                false
            }
            Ok(lpm_resolver::Specifier::File { path }) => {
                match file_kinds
                    .get(local_name)
                    .expect("pre-flight loop classifies every File specifier or returns Err")
                {
                    FileKindClassification::Tarball => {
                        specs.file_tarball_specs.push((local_name.clone(), path));
                    }
                    FileKindClassification::Directory => {
                        specs.directory_specs.push((local_name.clone(), path));
                    }
                }
                false
            }
            Ok(lpm_resolver::Specifier::Link { path }) => {
                specs.link_specs.push((local_name.clone(), path));
                false
            }
            Ok(lpm_resolver::Specifier::Workspace(path))
                if lpm_workspace::workspace_relative_path(raw).is_some() =>
            {
                specs.link_specs.push((local_name.clone(), path));
                false
            }
            Ok(lpm_resolver::Specifier::Git { url, refspec }) => {
                specs
                    .git_specs
                    .push((local_name.clone(), raw.clone(), url, refspec));
                false
            }
            _ => true,
        },
    );
    specs
        .tarball_url_specs
        .sort_unstable_by(|a, b| a.0.cmp(&b.0));
    specs
        .file_tarball_specs
        .sort_unstable_by(|a, b| a.0.cmp(&b.0));
    specs.directory_specs.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    specs.link_specs.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    specs.git_specs.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    specs
}

pub(super) fn registry_resolver_roots_are_eligible(deps: &HashMap<String, String>) -> bool {
    deps.values().all(|raw| {
        matches!(
            lpm_resolver::Specifier::parse(raw),
            Ok(lpm_resolver::Specifier::SemverRange(_))
                | Ok(lpm_resolver::Specifier::NpmAlias { .. })
        )
    })
}

/// follow-up — extract the lowercase-hex form of
/// a SHA-256 SRI's raw hash bytes.
///
/// The local-tarball CAS keys by 64-char lowercase hex (the same
/// shape `sha2::Sha256::finalize()` produces); the lockfile carries
/// integrity in canonical SRI form (`sha256-<base64>`). This helper
/// bridges the two representations so the post-resolve dispatcher
/// can route a `Source::Tarball { file:... }` package to its
/// content-keyed CAS slot without a redundant rehash.
///
/// Returns `None` if the SRI is unparseable or uses an unsupported
/// algorithm — caller treats that the same as a missing-SRI case, with no
/// fallback to a different subtree.
pub(super) fn sri_to_sha256_hex(sri: &str) -> Option<String> {
    let int = lpm_common::integrity::Integrity::parse(sri).ok()?;
    if int.algorithm != lpm_common::integrity::HashAlgorithm::Sha256 {
        // Local tarballs are stored sha256-keyed by construction
        // (computed in pre_resolve via sha2::Sha256). A non-sha256
        // SRI on a `file:` source should never appear in practice;
        // refuse to silently route to the wrong subtree.
        return None;
    }
    Some(int.hash.iter().map(|b| format!("{b:02x}")).collect())
}

/// Reject a `tarball+file:<raw_path>` manifest entry whose raw path
/// contains `..` traversal components. The lockfile parser accepts
/// the `./` / `../` / `/` shape on this scheme; without this check a
/// tampered manifest entry like `tarball+file:../../etc/passwd.tgz`
/// would be read into the LPM CAS as a "package", surfacing arbitrary
/// host-filesystem content under the store's content-addressable
/// layout. Absolute paths are still accepted (legitimate shared-cache
/// pattern) — they're an explicit user choice, not a traversal
/// surprise.
pub(super) fn validate_local_tarball_raw_path(raw_path: &str) -> Result<(), String> {
    let p = Path::new(raw_path);
    if p.is_absolute() {
        return Ok(());
    }
    for component in p.components() {
        if component == Component::ParentDir {
            return Err(
                "relative file: path contains `..` component, which is not permitted; \
                 use an absolute path if the tarball lives outside the project root"
                    .to_string(),
            );
        }
    }
    Ok(())
}

/// Stream-hash a local `.tgz` file with a hard byte ceiling (64 KiB buffer)
/// and extract it into the active store without buffering the archive in RAM.
fn materialize_local_tarball_streaming_for_dep(
    dep_name: Option<&str>,
    abs_path: &Path,
    limit: u64,
    store: &PackageStore,
    store_v2: Option<&lpm_store::v2::Store>,
) -> Result<(PathBuf, String), LpmError> {
    use sha2::Digest as _;
    use std::io::Read as _;

    let map_read_io = |io_err: std::io::Error| match dep_name {
        Some(local_name) => LpmError::PackageJson(format!(
            "dep '{local_name}' file: tarball at {} is unreadable: {io_err}",
            abs_path.display()
        )),
        None => LpmError::Io(io_err),
    };

    let (mut file, metadata) =
        lpm_common::open_regular_file_nonblocking(abs_path).map_err(map_read_io)?;
    let declared_len = metadata.len();
    if declared_len > limit {
        return Err(map_read_io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("file is {declared_len} bytes; exceeds local-tarball ceiling of {limit} bytes"),
        )));
    }

    // Small/medium archives that fit the buffered libdeflate fast path are read once
    // into memory so a store miss hashes and extracts in a single pass with zero re-reads.
    if let Some(store_v2) = store_v2
        && lpm_extractor::file_fits_buffered_extraction(&file)
    {
        let mut bytes = Vec::with_capacity(declared_len as usize);
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = file.read(&mut buf).map_err(map_read_io)?;
            if n == 0 {
                break;
            }
            if (bytes.len() as u64).saturating_add(n as u64) > limit {
                return Err(map_read_io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("file exceeds local-tarball ceiling of {limit} bytes while reading"),
                )));
            }
            bytes.extend_from_slice(&buf[..n]);
        }
        let digest = sha2::Sha256::digest(&bytes).to_vec();
        let integrity = lpm_common::integrity::Integrity {
            algorithm: lpm_common::integrity::HashAlgorithm::Sha256,
            hash: digest,
        };
        let integrity_sri = integrity.to_string();
        let cas_path = if let Some(reusable_dir) = store_v2.reusable_object_dir(&integrity_sri)? {
            reusable_dir
        } else {
            store_v2.extract_object_from_owned_bytes(&integrity_sri, bytes)?
        };
        return Ok((cas_path, integrity_sri));
    }

    let mut hasher = sha2::Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total_read = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(map_read_io)?;
        if n == 0 {
            break;
        }
        total_read = total_read.saturating_add(n as u64);
        if total_read > limit {
            return Err(map_read_io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("file exceeds local-tarball ceiling of {limit} bytes while reading"),
            )));
        }
        hasher.update(&buf[..n]);
    }

    let digest = hasher.finalize().to_vec();
    let integrity = lpm_common::integrity::Integrity {
        algorithm: lpm_common::integrity::HashAlgorithm::Sha256,
        hash: digest,
    };
    let integrity_sri = integrity.to_string();

    let cas_path = if let Some(store_v2) = store_v2 {
        if let Some(reusable_dir) = store_v2.reusable_object_dir(&integrity_sri)? {
            reusable_dir
        } else {
            store_v2
                .extract_object_from_verified_file(file, &integrity_sri, Some(limit))?
                .0
        }
    } else {
        let content_hash = hex::encode(&integrity.hash);
        if store.has_local_tarball(&content_hash) {
            store.tarball_local_store_path(&content_hash)?
        } else {
            store.store_local_tarball_at_cas_path_from_file_handle(
                &content_hash,
                file,
                &integrity_sri,
                limit,
            )?
        }
    };

    Ok((cas_path, integrity_sri))
}

/// Read `package.json` from an extracted package directory and
/// return `(name, version, engines.node)` as owned values.
///
/// Shared between the remote-tarball-URL arm and the local-file-
/// tarball arm of [`pre_resolve_non_registry_deps`]; the two used to
/// inline this logic with identical error shapes. `source_label` is
/// embedded in error messages so the user knows which arm produced
/// them (`"tarball at https://..."` vs `"local tarball at ..."`).
#[derive(Debug, Clone)]
pub(super) struct ArchiveManifestMetadata {
    pub(super) name: String,
    pub(super) version: String,
    pub(super) node_engine: Option<String>,
    pub(super) platform: Option<lpm_resolver::PlatformMeta>,
}

#[cfg(test)]
pub(super) fn read_archive_manifest_metadata(
    cas_path: &Path,
    source_label: &str,
) -> Result<ArchiveManifestMetadata, LpmError> {
    read_archive_manifest_with_json(cas_path, source_label).map(|(meta, _)| meta)
}

fn read_archive_manifest_with_json(
    cas_path: &Path,
    source_label: &str,
) -> Result<(ArchiveManifestMetadata, serde_json::Value), LpmError> {
    let pkg_json = read_pkg_json(cas_path, source_label)?;
    let (name, version, node_engine) =
        parse_archive_pkg_json_name_version(&pkg_json, source_label)?;
    let platform = package_json_platform(&pkg_json);
    Ok((
        ArchiveManifestMetadata {
            name,
            version,
            node_engine,
            platform,
        },
        pkg_json,
    ))
}

fn parse_archive_pkg_json_name_version(
    pkg_json: &serde_json::Value,
    source_label: &str,
) -> Result<(String, String, Option<String>), LpmError> {
    let name = pkg_json
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            LpmError::DependencySource(format!(
                "{source_label} has no `name` field in package.json"
            ))
        })?
        .to_string();
    let version = pkg_json
        .get("version")
        .and_then(|value| value.as_str())
        .ok_or_else(|| {
            LpmError::DependencySource(format!(
                "{source_label} has no `version` field in package.json"
            ))
        })?
        .to_string();
    lpm_lockfile::Lockfile::validate_package_name_and_version(&name, &version).map_err(
        |error| match error {
            lpm_lockfile::LockfileError::InvalidPackageField {
                field: "name",
                reason,
                ..
            } => LpmError::DependencySource(format!(
                "{source_label} has invalid package name {name:?}: {reason}"
            )),
            lpm_lockfile::LockfileError::InvalidPackageField {
                field: "version",
                reason,
                ..
            } => LpmError::DependencySource(format!(
                "{source_label} has invalid package version {version:?}: {reason}"
            )),
            error => LpmError::DependencySource(format!(
                "{source_label} has invalid package identity: {error}"
            )),
        },
    )?;
    let node_engine = package_json_node_engine(pkg_json);
    Ok((name, version, node_engine))
}

fn package_json_platform_field(pkg_json: &serde_json::Value, key: &str) -> Vec<String> {
    let Some(value) = pkg_json.get(key) else {
        return Vec::new();
    };
    let values = match value {
        serde_json::Value::String(single) => vec![single.clone()],
        serde_json::Value::Array(items) => items
            .iter()
            .filter_map(|item| item.as_str().map(str::to_owned))
            .collect(),
        _ => Vec::new(),
    };
    normalize_local_platform_values(values)
}

fn package_json_platform(pkg_json: &serde_json::Value) -> Option<lpm_resolver::PlatformMeta> {
    let os = package_json_platform_field(pkg_json, "os");
    let cpu = package_json_platform_field(pkg_json, "cpu");
    let libc = package_json_platform_field(pkg_json, "libc");
    (!os.is_empty() || !cpu.is_empty() || !libc.is_empty()).then_some(lpm_resolver::PlatformMeta {
        os,
        cpu,
        libc,
    })
}

pub(super) fn read_pkg_json_node_engine(
    package_dir: &Path,
    source_label: &str,
) -> Result<Option<String>, LpmError> {
    let pkg_json = read_pkg_json(package_dir, source_label)?;
    Ok(package_json_node_engine(&pkg_json))
}

fn read_pkg_json(cas_path: &Path, source_label: &str) -> Result<serde_json::Value, LpmError> {
    let pkg_json_path = cas_path.join("package.json");
    let pkg_json_str =
        lpm_common::read_text_file_capped(&pkg_json_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
            .map_err(|e| {
            LpmError::Io(std::io::Error::new(
                e.kind(),
                format!("failed to read package.json from {source_label}: {e}"),
            ))
        })?;
    serde_json::from_str(lpm_common::strip_utf8_bom_str(&pkg_json_str)).map_err(|e| {
        LpmError::DependencySource(format!("invalid package.json in {source_label}: {e}"))
    })
}

fn package_json_node_engine(pkg_json: &serde_json::Value) -> Option<String> {
    pkg_json
        .get("engines")
        .and_then(|engines| engines.get("node"))
        .and_then(|value| value.as_str())
        .map(str::to_string)
}

fn project_relative_source_path_with_root(
    project_realpath: &Path,
    source_realpath: &Path,
) -> String {
    let path = pathdiff::diff_paths(source_realpath, project_realpath)
        .unwrap_or_else(|| source_realpath.to_path_buf());
    if path.as_os_str().is_empty() {
        ".".to_string()
    } else {
        path.to_string_lossy().replace('\\', "/")
    }
}

/// read a local source's
/// `package.json` and return its transitive deps with their kind
/// classification.
///
/// Walks `dependencies` + `peerDependencies` + `optionalDependencies`.
/// `devDependencies` belong to the source project itself and are not
/// transitive dependencies of a consumer. Each entry is classified as:
/// Registry entries flow to the semver resolver, while source-backed
/// entries are classified before they can be mistaken for version ranges.
///
/// Allowed shapes:
/// - `DepKind::Registry` for SemverRange / NpmAlias —
///   the resolver handles these cleanly.
/// - `DepKind::Workspace` for `workspace:` protocol.
/// - `DepKind::FileDir` for `file:` specs whose target is a
///   directory.
/// - `DepKind::Link` for `link:` specs (always a directory).
/// - `DepKind::Git` for Git sources promoted into the non-registry
///   source pipeline by the v2 workspace graph.
///
/// Rejected shapes (typed [`LpmError::DependencySource`] error from
/// [`classify_source_dep`]):
/// - `https://` Tarball — would crash the resolver.
/// - `file:` whose target is a regular file (tarball) — same.
/// - `Specifier::parse` errors (empty path, invalid host
///   shorthand, etc.).
///
/// Errors propagate so callers can surface a clear manifest-
/// boundary error if a local source's `package.json` is missing,
/// unparseable, or contains an unsupported transitive dep spec.
/// Sync-only — these are local file ops; sync recursion in
/// [`recurse_local_source_deps`] is cleaner than the async
/// alternative.
pub(super) fn read_source_dep_specs(source_dir: &Path) -> Result<Vec<SourceDep>, LpmError> {
    let pkg_json_path = source_dir.join("package.json");
    let pkg_json_str =
        lpm_common::read_text_file_capped(&pkg_json_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
            .map_err(|e| {
            LpmError::Io(std::io::Error::new(
                e.kind(),
                format!(
                    "failed to read package.json from local source at {}: {e}",
                    source_dir.display()
                ),
            ))
        })?;
    let pkg_json: serde_json::Value =
        serde_json::from_str(lpm_common::strip_utf8_bom_str(&pkg_json_str)).map_err(|e| {
            LpmError::DependencySource(format!(
                "invalid package.json in local source at {}: {e}",
                source_dir.display()
            ))
        })?;

    source_dep_specs_from_value(source_dir, &pkg_json)
}

pub(super) fn source_dep_specs_from_value(
    source_dir: &Path,
    pkg_json: &serde_json::Value,
) -> Result<Vec<SourceDep>, LpmError> {
    source_dep_specs_from_value_with_bundled(source_dir, pkg_json, None)
}

pub(super) fn source_dep_specs_from_value_with_bundled(
    source_dir: &Path,
    pkg_json: &serde_json::Value,
    bundled_names: Option<&HashSet<&str>>,
) -> Result<Vec<SourceDep>, LpmError> {
    let dependency_fields = ["dependencies", "peerDependencies", "optionalDependencies"];
    let has_catalog_references = dependency_fields.iter().any(|field| {
        pkg_json
            .get(field)
            .and_then(serde_json::Value::as_object)
            .is_some_and(|dependencies| {
                dependencies.values().any(|value| {
                    value
                        .as_str()
                        .is_some_and(|specifier| specifier.starts_with("catalog:"))
                })
            })
    });
    let local_catalogs = if has_catalog_references {
        pkg_json
            .get("catalogs")
            .cloned()
            .map(serde_json::from_value)
            .transpose()
            .map_err(|error| {
                LpmError::DependencySource(format!(
                    "invalid catalogs in local source at {}: {error}",
                    source_dir.display()
                ))
            })?
            .unwrap_or_default()
    } else {
        HashMap::new()
    };
    let workspace = if has_catalog_references {
        crate::workspace_discovery_cache::discover_workspace(source_dir).map_err(|error| {
            LpmError::Workspace(format!(
                "workspace discovery failed for local source {}: {error}",
                source_dir.display()
            ))
        })?
    } else {
        None
    };
    let catalogs = workspace.as_deref().map_or(&local_catalogs, |workspace| {
        &workspace.root_package.catalogs
    });

    let optional_names = pkg_json
        .get("optionalDependencies")
        .and_then(|value| value.as_object())
        .map(|deps| deps.keys().map(String::as_str).collect::<HashSet<_>>())
        .unwrap_or_default();
    // Mirror `CachedPackageInfo`'s peer-shadowing rule: when a package declares
    // the same slot in `dependencies` or `optionalDependencies` AND in
    // `peerDependencies`, the direct dependency shadows the peer so lockfile
    // validation never sees a dual dependency+peer slot.
    let dependency_slot_names: HashSet<&str> = ["dependencies", "optionalDependencies"]
        .into_iter()
        .filter_map(|field| pkg_json.get(field).and_then(|value| value.as_object()))
        .flat_map(|deps| deps.keys().map(String::as_str))
        .collect();
    let optional_peer_names = pkg_json
        .get("peerDependenciesMeta")
        .and_then(|value| value.as_object())
        .map(|metadata| {
            metadata
                .iter()
                .filter_map(|(name, value)| {
                    value
                        .get("optional")
                        .and_then(|optional| optional.as_bool())
                        .is_some_and(|optional| optional)
                        .then_some(name.as_str())
                })
                .collect::<HashSet<_>>()
        })
        .unwrap_or_default();
    let mut out = Vec::new();
    for field in dependency_fields {
        let Some(deps) = pkg_json.get(field).and_then(|v| v.as_object()) else {
            continue;
        };
        let mut resolved_specs = deps
            .iter()
            .filter_map(|(name, value)| {
                value
                    .as_str()
                    .map(|specifier| (name.clone(), specifier.to_string()))
            })
            .collect::<HashMap<_, _>>();
        if field == "peerDependencies" {
            // A peer the catalogs can't resolve is an unmet peer, which the
            // declaring package's own install reports.
            resolved_specs.retain(
                |name, specifier| match lpm_workspace::resolve_catalog_reference(
                    name, specifier, catalogs,
                ) {
                    Ok(Some(resolved)) => {
                        *specifier = resolved.to_string();
                        true
                    }
                    Ok(None) => true,
                    Err(_) => false,
                },
            );
        } else {
            lpm_workspace::resolve_catalog_protocol(&mut resolved_specs, catalogs)
                .map_err(catalog_protocol_error_to_lpm)?;
        }
        for local_name in deps.keys() {
            if field == "dependencies" && optional_names.contains(local_name.as_str()) {
                continue;
            }
            if field == "peerDependencies" && dependency_slot_names.contains(local_name.as_str()) {
                continue;
            }
            if field != "peerDependencies"
                && bundled_names.is_some_and(|names| names.contains(local_name.as_str()))
            {
                continue;
            }
            let Some(raw_str) = resolved_specs.get(local_name).map(String::as_str) else {
                continue;
            };
            let normalized_spec = lpm_resolver::normalize_jsr_dependency(local_name, raw_str)
                .map_err(|e| {
                    LpmError::DependencySource(format!(
                        "invalid transitive dep spec for `{local_name}` (\"{}\") declared in {}: {}",
                        lpm_resolver::spec_without_url_secrets(raw_str),
                        source_dir.display(),
                        e.reason(),
                    ))
                })?;
            let effective_raw = normalized_spec.as_deref().unwrap_or(raw_str);
            // Propagate tarball-URL and file:tarball errors at the manifest-read
            // boundary so the user sees a clear actionable message
            // pointing at the offending source dir + dep key,
            // instead of a deep "invalid semver range" error from
            // inside the resolver.
            let kind = match classify_source_dep(source_dir, effective_raw, local_name) {
                Ok(kind) => kind,
                // An optional dependency a local source's graph can't hold
                // (a tarball, a missing `file:` folder) is left out, as an
                // unavailable optional dependency of the project's own is.
                Err(error) if field == "optionalDependencies" => {
                    tracing::warn!(
                        dependency = %local_name,
                        source = %source_dir.display(),
                        error = %error,
                        "skipping unavailable optional dependency of a local source"
                    );
                    continue;
                }
                Err(error) => return Err(error),
            };
            let optional_peer =
                field == "peerDependencies" && optional_peer_names.contains(local_name.as_str());
            out.push(SourceDep {
                local_name: local_name.clone(),
                raw_spec: normalized_spec.unwrap_or_else(|| raw_str.to_string()),
                kind,
                role: if field == "peerDependencies" {
                    SourceDepRole::Peer
                } else {
                    SourceDepRole::Dependency
                },
                optional: field == "optionalDependencies" || optional_peer,
                auto_install: !optional_peer,
                target_source: None,
                registry_root: None,
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
pub(super) fn collect_archive_source_dependencies(
    package_dir: &Path,
    parent_source: &str,
    resolver_dependencies: &mut HashMap<String, String>,
    source_dependencies: &mut HashMap<String, Vec<SourceDep>>,
    auto_install_peers: bool,
) -> Result<(), LpmError> {
    let pkg_json = read_pkg_json(
        package_dir,
        &format!("archive source at {}", package_dir.display()),
    )?;
    let existing_roots: HashSet<String> = resolver_dependencies.keys().cloned().collect();
    collect_archive_source_dependencies_from_value(
        package_dir,
        &pkg_json,
        parent_source,
        resolver_dependencies,
        source_dependencies,
        auto_install_peers,
        false,
        &existing_roots,
    )
}

const LPM_ARCHIVE_ROOT_PREFIX: &str = "lpm-archive-";
pub(super) const LPM_LOCAL_ROOT_PREFIX: &str = "lpm-local-";

fn allocate_synthetic_registry_root(
    prefix: &str,
    parent_source: &str,
    spec: &mut SourceDep,
    resolver_dependencies: &mut HashMap<String, String>,
) {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(
        format!("{parent_source}\0{}\0{}", spec.local_name, spec.raw_spec).as_bytes(),
    );
    let base = format!("{prefix}{}", hex::encode(digest));
    let mut key = base.clone();
    let mut suffix = 0usize;
    while resolver_dependencies.contains_key(&key) {
        suffix += 1;
        key = format!("{base}-{suffix}");
    }
    let request = if lpm_resolver::ranges::parse_npm_alias(&spec.raw_spec).is_some() {
        spec.raw_spec.clone()
    } else {
        format!("npm:{}@{}", spec.local_name, spec.raw_spec)
    };
    resolver_dependencies.insert(key.clone(), request);
    spec.registry_root = Some(key);
}

#[allow(clippy::too_many_arguments)]
fn collect_archive_source_dependencies_from_value(
    package_dir: &Path,
    pkg_json: &serde_json::Value,
    parent_source: &str,
    resolver_dependencies: &mut HashMap<String, String>,
    source_dependencies: &mut HashMap<String, Vec<SourceDep>>,
    auto_install_peers: bool,
    is_optional_foreign: bool,
    dependency_names_before_expansion: &HashSet<String>,
) -> Result<(), LpmError> {
    if is_optional_foreign {
        // An optional archive incompatible with the current platform will be
        // skipped on this host; do not promote its dependencies or peers into
        // the registry resolver graph.
        return Ok(());
    }
    let bundled_list: Vec<String> = pkg_json
        .get("bundleDependencies")
        .or_else(|| pkg_json.get("bundledDependencies"))
        .map(|raw| {
            let regular_deps = pkg_json
                .get("dependencies")
                .and_then(serde_json::Value::as_object)
                .into_iter()
                .flat_map(|map| map.keys().map(String::as_str));
            lpm_registry::parse_bundle_dependencies_value(raw, regular_deps)
        })
        .unwrap_or_default();
    let bundled_set: HashSet<&str> = bundled_list.iter().map(String::as_str).collect();
    let mut specs = source_dep_specs_from_value_with_bundled(
        package_dir,
        pkg_json,
        (!bundled_set.is_empty()).then_some(&bundled_set),
    )?;
    if !auto_install_peers {
        for spec in &mut specs {
            if matches!(spec.role, SourceDepRole::Peer) {
                spec.auto_install = false;
            }
        }
    }
    // Validate all specs before mutating `resolver_dependencies` so skipping
    // an optional archive with an unsupported nested dependency never leaks
    // partial synthetic roots.
    for spec in &specs {
        if matches!(
            spec.kind,
            DepKind::Workspace | DepKind::FileDir | DepKind::Link | DepKind::Git
        ) {
            return Err(LpmError::DependencySource(format!(
                "Archive dependency {:?} declares unsupported nested non-registry dependency {:?} ({:?}); publish or vendor that nested source",
                lpm_resolver::source_without_url_secrets(parent_source),
                spec.local_name,
                lpm_resolver::spec_without_url_secrets(&spec.raw_spec)
            )));
        }
    }
    for spec in &mut specs {
        if matches!(spec.kind, DepKind::Registry) && spec.auto_install {
            let needs_synthetic_root = matches!(spec.role, SourceDepRole::Dependency)
                && (parent_source.starts_with("tarball+") || parent_source.starts_with("git+"))
                && (!dependency_names_before_expansion.contains(&spec.local_name)
                    || resolver_dependencies
                        .get(&spec.local_name)
                        .is_some_and(|existing| existing != &spec.raw_spec));
            if needs_synthetic_root {
                allocate_synthetic_registry_root(
                    LPM_ARCHIVE_ROOT_PREFIX,
                    parent_source,
                    spec,
                    resolver_dependencies,
                );
                continue;
            }
            resolver_dependencies
                .entry(spec.local_name.clone())
                .or_insert_with(|| spec.raw_spec.clone());
        }
    }
    source_dependencies.insert(parent_source.to_string(), specs);
    Ok(())
}

/// Returns `true` when an extracted tarball archive declares at least one
/// unbundled required dependency (or required peer dependency when
/// `auto_install_peers` is enabled) not removed by `overrides`, or when its
/// manifest cannot be read/parsed or declares an unsupported nested
/// non-registry dependency (failing closed so replay never silently skips
/// required transitive dependencies or malformed archives).
pub(super) fn archive_has_unbundled_dependencies(
    package_dir: &Path,
    overrides: Option<&lpm_resolver::OverrideSet>,
    auto_install_peers: bool,
) -> bool {
    let Ok(pkg_json) = read_pkg_json(package_dir, "locked tarball archive") else {
        return true;
    };
    let bundled_list = pkg_json
        .get("bundleDependencies")
        .or_else(|| pkg_json.get("bundledDependencies"))
        .map(|raw| {
            let regular_deps = pkg_json
                .get("dependencies")
                .and_then(serde_json::Value::as_object)
                .into_iter()
                .flat_map(|map| map.keys().map(String::as_str));
            lpm_registry::parse_bundle_dependencies_value(raw, regular_deps)
        })
        .unwrap_or_default();
    let bundled_set: HashSet<&str> = bundled_list.iter().map(String::as_str).collect();
    let Ok(specs) = source_dep_specs_from_value_with_bundled(
        package_dir,
        &pkg_json,
        (!bundled_set.is_empty()).then_some(&bundled_set),
    ) else {
        return true;
    };
    let parent_name = pkg_json.get("name").and_then(serde_json::Value::as_str);
    let parent_version = pkg_json
        .get("version")
        .and_then(serde_json::Value::as_str)
        .and_then(|v| lpm_resolver::NpmVersion::parse(v).ok());
    specs.iter().any(|spec| {
        if matches!(
            spec.kind,
            DepKind::Workspace | DepKind::FileDir | DepKind::Link | DepKind::Git
        ) {
            return true;
        }
        let is_required_dep = matches!(spec.role, SourceDepRole::Dependency) && !spec.optional;
        let is_required_auto_peer =
            auto_install_peers && matches!(spec.role, SourceDepRole::Peer) && !spec.optional;
        if !is_required_dep && !is_required_auto_peer {
            return false;
        }
        if let Some(ov) = overrides
            && ov.has_removals()
        {
            let (canonical_dep, range_str) = match lpm_resolver::Specifier::parse(&spec.raw_spec) {
                Ok(lpm_resolver::Specifier::NpmAlias { target, range }) => (target, range),
                Ok(lpm_resolver::Specifier::SemverRange(range)) => (spec.local_name.clone(), range),
                _ => return true,
            };
            let Ok(declared_range) = lpm_resolver::NpmRange::parse_registry_spec(&range_str) else {
                return true;
            };
            if ov.removal_covers_declared_dep(
                &canonical_dep,
                parent_name,
                parent_version.as_ref(),
                &declared_range,
            ) {
                return false;
            }
        }
        true
    })
}

/// Classify a single transitive dep spec from inside a local-source
/// `package.json` into [`DepKind`].
///
/// Uses [`lpm_resolver::Specifier::parse`] for canonical classification
/// — the same parser the IMMEDIATE arm of [`pre_resolve_non_registry_deps`]
/// uses at the root manifest depth. This keeps classification
/// behavior bit-identical between immediate and transitive arms.
///
/// **Allowed shapes (route through -transitive):**
/// - SemverRange / NpmAlias → [`DepKind::Registry`]; the
///   spec is appended to the consumer's `deps` map and the root
///   resolver (PubGrub or fusion) picks it up.
/// - Workspace → [`DepKind::Workspace`]; the local-source walker
///   resolves it against the workspace member set.
/// - `link:<path>` → [`DepKind::Link`]; recursed into and produces
///   a transitive InstallPackage.
/// - `file:<path>` whose target is a directory → [`DepKind::FileDir`];
///   same as `link:` for recursion purposes.
///
/// **Rejected shapes (hard error at manifest read time):**
/// - `https://…tgz` Tarball — these are not valid semver ranges for
///   [`lpm_resolver::ranges::NpmRange::parse`]. The immediate arm handles
///   tarball URLs at depth 0; transitive coverage requires deeper resolver
///   support.
/// - `file:<path>` whose target is a regular file (a tarball) —
///   same reason as above.
/// - `Specifier::parse` errors propagate as a typed manifest-
///   boundary error.
///
/// `dep_name` is the dep's KEY in the parent `package.json`
/// (`require(dep_name)`); included in the error message so the user
/// can locate the offending entry without grepping. `base_dir` is
/// the parent source's realpath, used for the file: stat AND the
/// error message.
pub(super) fn classify_source_dep(
    base_dir: &Path,
    raw: &str,
    dep_name: &str,
) -> Result<DepKind, LpmError> {
    if raw.starts_with("workspace:") {
        return if lpm_workspace::workspace_relative_path(raw).is_some() {
            Ok(DepKind::Link)
        } else {
            Ok(DepKind::Workspace)
        };
    }

    let unsupported_transitive = |kind: &str| -> LpmError {
        let raw = lpm_resolver::spec_without_url_secrets(raw);
        LpmError::DependencySource(format!(
            "transitive non-registry dep `{dep_name}` (\"{raw}\", a {kind}) declared in \
             {} is not supported in a local-source dependency graph. Remote and file: \
             tarballs cannot be represented as resolver ranges; publish or vendor the \
             nested dependency instead.",
            base_dir.display(),
        ))
    };

    match lpm_resolver::Specifier::parse(raw) {
        Ok(lpm_resolver::Specifier::SemverRange(_))
        | Ok(lpm_resolver::Specifier::NpmAlias { .. }) => Ok(DepKind::Registry),
        Ok(lpm_resolver::Specifier::Workspace(_))
            if lpm_workspace::workspace_relative_path(raw).is_some() =>
        {
            Ok(DepKind::Link)
        }
        Ok(lpm_resolver::Specifier::Workspace(_)) => Ok(DepKind::Workspace),
        Ok(lpm_resolver::Specifier::Link { .. }) => Ok(DepKind::Link),
        Ok(lpm_resolver::Specifier::File { path }) => {
            // file: must be stat'd to disambiguate directory (FileDir,
            // walked) from regular file / tarball (rejected — see above).
            // Invariant invariant: distinguish the regular-file case
            // (likely a tarball, by far the most common shape) from
            // exotic file types (devices, fifos, sockets) so the error
            // message accurately describes what the user pointed at.
            let abs = base_dir.join(&path);
            match std::fs::metadata(&abs) {
                Ok(meta) if meta.is_dir() => Ok(DepKind::FileDir),
                Ok(meta) if meta.is_file() => {
                    Err(unsupported_transitive("file: tarball (regular file)"))
                }
                Ok(_) => Err(unsupported_transitive(
                    "file: target of an unsupported file type (not a directory or regular file)",
                )),
                Err(e) => Err(LpmError::Io(std::io::Error::new(
                    e.kind(),
                    format!(
                        "transitive `file:` dep `{dep_name}` (\"{}\") declared in {} \
                         cannot be stat'd: {e}",
                        lpm_resolver::spec_without_url_secrets(raw),
                        base_dir.display(),
                    ),
                ))),
            }
        }
        Ok(lpm_resolver::Specifier::Tarball { .. }) => Err(unsupported_transitive("tarball URL")),
        Ok(lpm_resolver::Specifier::Git { .. }) => Ok(DepKind::Git),
        Err(e) => Err(LpmError::DependencySource(format!(
            "invalid transitive dep spec for `{dep_name}` (\"{}\") declared in {}: {}",
            lpm_resolver::spec_without_url_secrets(raw),
            base_dir.display(),
            e.reason(),
        ))),
    }
}

/// outcome of comparing
/// a directory/link source's realpath against every workspace member.
///
/// Used by [`pre_resolve_non_registry_deps`] (and its recursive
/// walker) to either skip building an InstallPackage when the source
/// IS a workspace member, or to surface a hard error on version
/// drift between the workspace's recorded version and the source's
/// current `package.json` version.
pub(super) enum WorkspaceOverlap<'a> {
    /// No workspace member overlaps this source — proceed with
    /// normal directory/link InstallPackage construction.
    NoOverlap,
    /// Source realpath matches a workspace member; versions agree.
    /// The caller emits an info note and SKIPS building the
    /// InstallPackage — the workspace member is already extracted
    /// and will be linked by `link_workspace_members` after the
    /// install pipeline finishes.
    DedupeWith(&'a WorkspaceMemberLink),
}

/// Detect whether a directory/link source's realpath overlaps a
/// workspace member.
///
/// Path-comparison shape:
/// - **Realpath both sides** before comparing — tolerates relative
///   paths, symlinks, and `..` traversal that don't normalize to
///   identical lexical strings.
/// - **Windows case-fold** before comparing — `C:\Foo` and `c:\foo`
///   are the same dir on Windows. Lowercase the lossy string
///   representation before comparing on `target_os = "windows"`.
///   Non-Windows: byte-equal comparison suffices.
///
/// Version semantics: when realpaths match, read the source's
/// current `package.json` version and compare against the workspace
/// member's recorded version. A mismatch is a hard error
/// (`LpmError::Workspace`) — that means the workspace member's
/// metadata drifted from the source between workspace-discovery
/// time and pre_resolve time, which would silently corrupt the
/// install (the member's version is what's stamped into the
/// lockfile + `node_modules/<name>` symlink target).
///
/// Returns `WorkspaceOverlap::NoOverlap` if no member matches, or
/// `DedupeWith(member)` on a clean match. Errors are reserved for
/// the version-mismatch case.
#[cfg(test)]
pub(super) fn detect_workspace_overlap<'a>(
    source_realpath: &Path,
    source_version: &str,
    workspace_members: &'a [WorkspaceMemberLink],
    dep_local_name: &str,
    dep_raw_path: &str,
) -> Result<WorkspaceOverlap<'a>, LpmError> {
    if workspace_members.is_empty() {
        return Ok(WorkspaceOverlap::NoOverlap);
    }
    for member in workspace_members {
        // Canonicalize the member's effective resolution directory.
        // The dir was discovered by lpm-workspace; re-canonicalizing
        // here costs one stat per member but avoids storing
        // realpaths upstream just for this comparison.
        let Ok(member_realpath) = member.resolution_dir().canonicalize() else {
            // Member's source_dir is missing/unreadable —
            // workspace discovery should have caught this, so we
            // fall through to "no overlap" rather than masking the
            // upstream bug with a confusing error here.
            continue;
        };
        if !path_equal_with_case_fold(source_realpath, &member_realpath) {
            continue;
        }
        // Realpath matched. Verify version consistency.
        if member.version != source_version {
            return Err(LpmError::Workspace(format!(
                "dep '{dep_local_name}' uses '{dep_raw_path}' which resolves to \
                 workspace member '{name}', but versions disagree (workspace \
                 member declares version='{ws_ver}'; source's package.json \
                 declares version='{src_ver}'). Re-run `lpm install` from the \
                 workspace root to sync, or update one of the package.json \
                 files so both agree.",
                name = member.name,
                ws_ver = member.version,
                src_ver = source_version,
            )));
        }
        return Ok(WorkspaceOverlap::DedupeWith(member));
    }
    Ok(WorkspaceOverlap::NoOverlap)
}

/// Compare two paths for equality with platform-appropriate case
/// folding. Used by [`detect_workspace_overlap`] so a `file:` dep
/// that resolves to the same directory under a different
/// case-presentation (`C:\Foo` vs `c:\foo` on Windows) is detected
/// as the same.
///
/// Non-Windows: byte-equal `==`. Windows: lowercase the lossy
/// string representation and compare. The lossy form is acceptable
/// here because the comparison is for filesystem-level identity,
/// not display.
#[cfg(test)]
pub(super) fn path_equal_with_case_fold(a: &Path, b: &Path) -> bool {
    #[cfg(target_os = "windows")]
    {
        a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
    }
    #[cfg(not(target_os = "windows"))]
    {
        a == b
    }
}

/// emit a warn-once for a
/// local source whose top-level `node_modules/` will be ignored.
///
/// The `materialize_directory_source` already excludes
/// `node_modules/` from the wrapper materialization (and any depth
/// deeper); 's contribution is the user-facing communication.
/// Each unique source realpath gets at most one warn per install
/// regardless of how many times it's encountered (immediate dep,
/// transitive dep, diamond from multiple parents) — keeps the
/// warn signal-to-noise high.
///
/// `warned_set` carries the dedupe state across the entire
/// pre_resolve invocation (immediate arms + recursive walker).
pub(super) fn maybe_warn_pkg_node_modules(
    source_realpath: &Path,
    dep_local_name: &str,
    json_output: bool,
    warned_set: &mut std::collections::HashSet<PathBuf>,
) {
    if json_output {
        return;
    }
    if !source_realpath.join("node_modules").is_dir() {
        return;
    }
    if !warned_set.insert(source_realpath.to_path_buf()) {
        // Already warned for this realpath in this install.
        return;
    }
    output::warn(&format!(
        "dep '{dep_local_name}' source at {} contains node_modules/ — \
         ignored (untracked host state would silently change install \
         output). Run `lpm install` in {} to populate the source's \
         own deps.",
        lpm_common::sanitize_terminal_inline(&source_realpath.display().to_string()),
        lpm_common::sanitize_terminal_inline(&source_realpath.display().to_string())
    ));
}

/// The version of a `link:` folder that holds no `package.json` (yet): the
/// folder is named by the dependency that links it, as pnpm names it.
pub(super) const UNNAMED_LINK_VERSION: &str = "0.0.0";

/// The fingerprint a `link:` folder that holds no `package.json` (yet)
/// records: the lockfile keeps one for every local folder, and no manifest
/// hashes to it.
pub(super) fn unnamed_link_fingerprint() -> String {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(b"lpm-unnamed-link-fingerprint-v1\0");
    format!("sha256-{}", hex::encode(hasher.finalize()))
}

/// The package of a `link:` folder linked under `local_name` from `source`:
/// the folder's identity from its manifest (`linked`), or, while it holds no
/// `package.json`, `local_name` at [`UNNAMED_LINK_VERSION`]. Its dependencies
/// are the folder's own, so it has none here.
fn link_install_package(
    local_name: &str,
    source: String,
    linked: Option<LinkedManifestSemantics>,
    root_link_names: Option<Vec<String>>,
    optional: bool,
) -> InstallPackage {
    let is_direct = root_link_names
        .as_ref()
        .is_some_and(|names| !names.is_empty());
    let (name, version, platform, node_engine, manifest_fingerprint) = match linked {
        Some(linked) => (
            linked.name,
            linked.version,
            linked.platform,
            linked.node_engine,
            Some(linked.fingerprint),
        ),
        None => (
            local_name.to_string(),
            UNNAMED_LINK_VERSION.to_string(),
            None,
            None,
            Some(unnamed_link_fingerprint()),
        ),
    };
    InstallPackage {
        instance_id: None,
        dependency_targets: HashMap::new(),
        peer_targets: HashMap::new(),
        name,
        version,
        source,
        dependencies: Vec::new(),
        aliases: HashMap::new(),
        root_link_names,
        is_direct,
        is_lpm: false,
        optional_dependencies: Some(Vec::new()),
        peers: Vec::new(),
        integrity: None,
        unpacked_size: None,
        registry_signatures: Vec::new(),
        registry_published_at: None,
        registry_publish_time_old_by_modified: false,
        packument_modified: None,
        platform,
        node_engine,
        optional,
        tarball_url: None,
        metadata_checked_for_tarball: false,
        manifest_fingerprint,
    }
}

fn link_target_error(
    local_name: &str,
    raw_path: &str,
    abs_path: &Path,
    error: &std::io::Error,
) -> LpmError {
    LpmError::DependencySource(format!(
        "dep '{local_name}' uses link: specifier '{raw_path}', but {} is no directory ({error}); \
         link: requires a directory",
        link_folder_path(abs_path).display()
    ))
}

/// Say that the `link:` folder at `folder`, linked under `local_name`,
/// declares dependencies Node can't find from it: it runs with its own,
/// which only its own install provides.
fn warn_link_folder_without_its_dependencies(
    local_name: &str,
    identity: &LocalManifestIdentity,
    folder: &Path,
    json_output: bool,
) {
    if json_output {
        return;
    }
    let missing = dependencies_node_cannot_find(&identity.declared_dependencies(), folder);
    if missing.is_empty() {
        return;
    }
    let local_name = lpm_common::sanitize_terminal_inline(local_name);
    let folder = lpm_common::sanitize_terminal_inline(&folder.display().to_string()).into_owned();
    let missing = lpm_common::sanitize_terminal_inline(&missing.join(", ")).into_owned();
    output::warn(&format!(
        "link: dependency '{local_name}' at {folder} declares dependencies no node_modules at or \
         above it holds ({missing}); a linked folder runs with its own, so run `lpm install` in {folder}",
    ));
}

/// The dependencies of the linked folder at `folder` that Node, looking in
/// the `node_modules` of the folder and each of its ancestors, can't find.
/// An optional one counts only when no such `node_modules` exists at all,
/// as the folder's own install may leave it out.
pub(super) fn dependencies_node_cannot_find<'a>(
    declared: &DeclaredDependencies<'a>,
    folder: &Path,
) -> Vec<&'a str> {
    if declared.required.is_empty() && declared.optional.is_empty() {
        return Vec::new();
    }
    let node_modules = folder
        .ancestors()
        .map(|dir| dir.join("node_modules"))
        .filter(|dir| dir.is_dir())
        .collect::<Vec<_>>();
    let found = |name: &str| node_modules.iter().any(|dir| dir.join(name).exists());
    let optional = if node_modules.is_empty() {
        declared.optional.as_slice()
    } else {
        &[]
    };
    declared
        .required
        .iter()
        .chain(optional)
        .copied()
        .filter(|name| !found(name))
        .collect()
}

fn warn_missing_link_folder(local_name: &str, path: &Path, json_output: bool) {
    let raw_message = format!(
        "link: dependency '{local_name}' points at {}, which does not exist; it is linked anyway and resolves once the folder is there",
        path.display(),
    );
    super::report_capture::push_structured_warning(serde_json::json!({
        "code": "link_target_missing",
        "dependency": local_name,
        "path": path.display().to_string(),
        "message": raw_message,
    }));
    if json_output {
        return;
    }
    let local_name = lpm_common::sanitize_terminal_inline(local_name);
    let path = lpm_common::sanitize_terminal_inline(&path.display().to_string()).into_owned();
    output::warn(&format!(
        "link: dependency '{local_name}' points at {path}, which does not exist; it is linked \
         anyway and resolves once the folder is there",
    ));
}

/// Make the workspace member `member`, which a copied folder reaches
/// through `spec`, a package of the graph that the linker links to the
/// member's folder (see [`InstallPackage::linked_member_dir`]): the copy
/// lives in the store, where no link at the project's root reaches it, so
/// its own entry links the member. The member's own install provides its
/// dependencies, so nothing in it is walked; one package serves every copy
/// that reaches it.
fn link_reached_workspace_member(
    project_dir: &Path,
    spec: &mut SourceDep,
    member: &WorkspaceMemberLink,
    install_pkgs_out: &mut Vec<InstallPackage>,
    visited: &mut VisitedFolders,
    optional: bool,
) -> Result<(), LpmError> {
    let Ok(realpath) =
        crate::workspace_discovery_cache::canonicalize_cached(member.resolution_dir())
    else {
        return Ok(());
    };
    if let Some(existing_source) = visited.directories.get(&realpath) {
        spec.target_source = Some(existing_source.clone());
        return Ok(());
    }
    let linked = read_linked_manifest_semantics(member.resolution_dir(), &member.name)?
        .ok_or_else(|| {
            LpmError::Workspace(format!(
                "workspace member {} has no package.json at {}",
                member.name,
                member.resolution_dir().display()
            ))
        })?;
    let source = workspace_member_source(project_dir, member.resolution_dir());
    visited.directories.insert(realpath, source.clone());
    spec.target_source = Some(source.clone());
    install_pkgs_out.push(InstallPackage {
        instance_id: None,
        dependency_targets: HashMap::new(),
        peer_targets: HashMap::new(),
        name: member.name.clone(),
        version: member.version.clone(),
        source,
        dependencies: Vec::new(),
        aliases: HashMap::new(),
        root_link_names: Some(Vec::new()),
        is_direct: false,
        is_lpm: false,
        optional_dependencies: Some(Vec::new()),
        peers: Vec::new(),
        integrity: None,
        unpacked_size: None,
        registry_signatures: Vec::new(),
        registry_published_at: None,
        registry_publish_time_old_by_modified: false,
        packument_modified: None,
        platform: linked.platform,
        node_engine: linked.node_engine,
        optional,
        tarball_url: None,
        metadata_checked_for_tarball: false,
        manifest_fingerprint: Some(linked.fingerprint),
    });
    Ok(())
}

/// Whether the install of `project_dir` copies the workspace member
/// `member` (see [`super::workspace::member_copy_folders`]): a folder copy
/// that reaches it then reaches that copy, walked like the project's own,
/// so both describe one package.
fn install_copies_member(project_dir: &Path, member: &WorkspaceMemberLink) -> bool {
    crate::workspace_discovery_cache::canonicalize_cached(member.resolution_dir()).is_ok_and(
        |realpath| {
            super::workspace::member_copy_folders(project_dir)
                .all
                .contains(&realpath)
        },
    )
}

/// The mode a member promoted from `workspace_transitives` is walked in:
/// one a folder copy reaches in [`WorkspaceTransitiveMode::LinkedMember`]
/// is a member the install copies, walked as the project's own copy is.
fn copied_member_walk(workspace_transitives: WorkspaceTransitiveMode) -> WorkspaceTransitiveMode {
    match workspace_transitives {
        WorkspaceTransitiveMode::LinkedMember => WorkspaceTransitiveMode::SourceGraph,
        other => other,
    }
}

#[allow(clippy::too_many_arguments)]
fn promote_workspace_member_source_graph(
    project_dir: &Path,
    project_realpath: &Path,
    spec: &mut SourceDep,
    matched_member: &WorkspaceMemberLink,
    root_link_name: Option<&str>,
    consumer_deps_map: &mut HashMap<String, String>,
    install_pkgs_out: &mut Vec<InstallPackage>,
    source_deps_out: &mut HashMap<String, Vec<SourceDep>>,
    visited: &mut VisitedFolders,
    max_depth: u32,
    workspace_index: &WorkspaceOverlapIndex<'_>,
    json_output: bool,
    node_modules_warned: &mut std::collections::HashSet<PathBuf>,
    additional_workspace_links: &mut Vec<WorkspaceMemberLink>,
    workspace_transitives: WorkspaceTransitiveMode,
    promoted_git_root_names: &mut HashSet<String>,
    inherited_optional: bool,
    auto_install_peers: bool,
    exotic_git: &mut ExoticGitWalkState<'_>,
) -> Result<(), LpmError> {
    let realpath = match crate::workspace_discovery_cache::canonicalize_cached(
        matched_member.resolution_dir(),
    ) {
        Ok(path) => path,
        Err(_) => return Ok(()),
    };
    let source_string = workspace_member_source(project_dir, matched_member.resolution_dir());
    if let Some(existing_source) = visited.directories.get(&realpath) {
        spec.target_source = Some(existing_source.clone());
        if let Some(root_link_name) = root_link_name
            && let Some(package) = install_pkgs_out
                .iter_mut()
                .find(|package| package.source == *existing_source)
        {
            let root_links = package.root_link_names.get_or_insert_default();
            if !root_links.iter().any(|name| name == root_link_name) {
                root_links.push(root_link_name.to_string());
            }
        }
        return Ok(());
    }
    // A member an injected copy reaches that the install doesn't copy is
    // linked, and its own install resolves its dependencies.
    if matches!(workspace_transitives, WorkspaceTransitiveMode::SourceGraph)
        && root_link_name.is_none()
        && !super::workspace::member_copy_folders(project_dir)
            .all
            .contains(&realpath)
    {
        return link_reached_workspace_member(
            project_dir,
            spec,
            matched_member,
            install_pkgs_out,
            visited,
            inherited_optional || spec.optional,
        );
    }
    visited
        .directories
        .insert(realpath.clone(), source_string.clone());
    spec.target_source = Some(source_string.clone());
    let semantics = read_local_manifest_semantics(matched_member.resolution_dir())?;
    install_pkgs_out.push(InstallPackage {
        instance_id: None,
        dependency_targets: HashMap::new(),
        peer_targets: HashMap::new(),
        name: matched_member.name.clone(),
        version: matched_member.version.clone(),
        source: source_string.clone(),
        dependencies: Vec::new(),
        aliases: HashMap::new(),
        root_link_names: Some(root_link_name.into_iter().map(str::to_string).collect()),
        is_direct: false,
        is_lpm: false,
        optional_dependencies: Some(Vec::new()),
        peers: Vec::new(),
        integrity: None,
        unpacked_size: None,
        registry_signatures: Vec::new(),
        registry_published_at: None,
        registry_publish_time_old_by_modified: false,
        packument_modified: None,
        platform: semantics.platform,
        node_engine: semantics.node_engine,
        optional: inherited_optional || spec.optional,
        tarball_url: None,
        metadata_checked_for_tarball: false,
        manifest_fingerprint: Some(semantics.fingerprint),
    });
    // A member's dependencies expand as fully as a direct member's, however
    // deep the chain that reached it: `visited` already ends a cycle.
    recurse_local_source_deps_with_index(
        project_dir,
        project_realpath,
        &realpath,
        &source_string,
        consumer_deps_map,
        install_pkgs_out,
        source_deps_out,
        visited,
        1,
        max_depth,
        workspace_index,
        json_output,
        node_modules_warned,
        additional_workspace_links,
        workspace_transitives,
        promoted_git_root_names,
        inherited_optional || spec.optional,
        auto_install_peers,
        exotic_git,
    )
}

#[allow(clippy::too_many_arguments)]
fn recurse_local_source_deps_with_index(
    project_dir: &Path,
    project_realpath: &Path,
    source_dir: &Path,
    parent_source_string: &str,
    consumer_deps_map: &mut HashMap<String, String>,
    install_pkgs_out: &mut Vec<InstallPackage>,
    source_deps_out: &mut HashMap<String, Vec<SourceDep>>,
    visited: &mut VisitedFolders,
    current_depth: u32,
    max_depth: u32,
    workspace_index: &WorkspaceOverlapIndex<'_>,
    json_output: bool,
    node_modules_warned: &mut std::collections::HashSet<PathBuf>,
    additional_workspace_links: &mut Vec<WorkspaceMemberLink>,
    workspace_transitives: WorkspaceTransitiveMode,
    promoted_git_root_names: &mut HashSet<String>,
    inherited_optional: bool,
    auto_install_peers: bool,
    exotic_git: &mut ExoticGitWalkState<'_>,
) -> Result<(), LpmError> {
    if current_depth > max_depth {
        return Ok(());
    }
    let mut specs = read_source_dep_specs(source_dir)?;
    if !auto_install_peers {
        for spec in &mut specs {
            if matches!(spec.role, SourceDepRole::Peer) {
                spec.auto_install = false;
            }
        }
    }

    let is_workspace_member = workspace_index.is_workspace_member(source_dir);
    if is_workspace_member {
        for spec in &specs {
            if matches!(spec.kind, DepKind::Git) && spec.auto_install {
                exotic_git
                    .member_declared_git_specs
                    .entry(spec.local_name.clone())
                    .or_default()
                    .push(spec.raw_spec.clone());
            }
        }
    }
    let mut skipped_optional_git: Vec<usize> = Vec::new();
    for (spec_idx, spec) in specs.iter_mut().enumerate() {
        match spec.kind {
            DepKind::Registry => {
                if !spec.auto_install {
                    continue;
                }
                if matches!(spec.role, SourceDepRole::Dependency) {
                    allocate_synthetic_registry_root(
                        LPM_LOCAL_ROOT_PREFIX,
                        parent_source_string,
                        spec,
                        consumer_deps_map,
                    );
                }
                // `SourceDepRole::Peer` is routed through consumer-0 `own_peers`
                // so required folder peers auto-install as ambient peers rather
                // than leaking as direct roots.
            }
            DepKind::Git => {
                if !spec.auto_install {
                    continue;
                }
                if let Some(root_raw) = declared_git_match(
                    exotic_git.root_declared_git_specs,
                    &spec.local_name,
                    &spec.raw_spec,
                ) {
                    spec.raw_spec = root_raw.to_string();
                    continue;
                }
                let matched_member_raw = (!is_workspace_member)
                    .then(|| {
                        declared_git_match(
                            &exotic_git.member_declared_git_specs,
                            &spec.local_name,
                            &spec.raw_spec,
                        )
                    })
                    .flatten()
                    .map(str::to_string);
                if exotic_git.block_exotic_subdeps
                    && !is_workspace_member
                    && matched_member_raw.is_none()
                {
                    let shown = lpm_resolver::spec_without_url_secrets(&spec.raw_spec);
                    if spec.optional {
                        warn_skipped_optional_exotic_git(
                            &spec.local_name,
                            &shown,
                            parent_source_string,
                            json_output,
                        );
                        skipped_optional_git.push(spec_idx);
                        continue;
                    }
                    if inherited_optional {
                        exotic_git
                            .deferred_optional_blocked
                            .push(DeferredBlockedGit {
                                parent_source: parent_source_string.to_string(),
                                local_name: spec.local_name.clone(),
                                raw_spec: spec.raw_spec.clone(),
                                shown: shown.into_owned(),
                                mode: workspace_transitives,
                            });
                        continue;
                    }
                    return Err(blocked_exotic_git_error(
                        &spec.local_name,
                        &shown,
                        parent_source_string,
                        workspace_transitives,
                    ));
                }
                if let Some(member_raw) = matched_member_raw {
                    spec.raw_spec = member_raw;
                }
                if matches!(
                    workspace_transitives,
                    WorkspaceTransitiveMode::RootSymlinkOnly
                        | WorkspaceTransitiveMode::LinkedMember
                ) {
                    return Err(LpmError::DependencySource(format!(
                        "Git dependency {:?} declared in {} requires the virtual-store source graph",
                        spec.local_name,
                        source_dir.display()
                    )));
                }
                if let std::collections::hash_map::Entry::Vacant(entry) =
                    consumer_deps_map.entry(spec.local_name.clone())
                {
                    entry.insert(spec.raw_spec.clone());
                    promoted_git_root_names.insert(spec.local_name.clone());
                }
            }
            DepKind::Workspace => {
                let target_name =
                    lpm_workspace::parse_workspace_protocol(&spec.local_name, &spec.raw_spec)
                        .map_or(spec.local_name.as_str(), |(target, _)| target);
                let matched_member = workspace_index.get_by_name(target_name);
                // A peer no member satisfies is an unmet peer, which the
                // declaring member's own install reports.
                if matches!(spec.role, SourceDepRole::Peer)
                    && matched_member.is_none_or(|member| {
                        lpm_workspace::validate_workspace_protocol_version(
                            target_name,
                            &spec.raw_spec,
                            &member.version,
                        )
                        .is_err()
                    })
                {
                    continue;
                }
                let Some(matched_member) = matched_member else {
                    let mut available: Vec<&str> = workspace_index
                        .members
                        .iter()
                        .map(|m| m.name.as_str())
                        .collect();
                    available.sort();
                    let available_str = if available.is_empty() {
                        "(this project is not a workspace)".to_string()
                    } else {
                        available.join(", ")
                    };
                    return Err(LpmError::Workspace(format!(
                        "transitive `workspace:` dep `{}` (\"{}\") declared in {} \
                         references package `{target_name}` which is not a workspace member. \
                         Available members: {}. Workspace transitives only resolve \
                         when the consumer's project is a workspace AND the named \
                         package is a member.",
                        spec.local_name,
                        spec.raw_spec,
                        source_dir.display(),
                        available_str,
                    )));
                };
                lpm_workspace::validate_workspace_protocol_version(
                    target_name,
                    &spec.raw_spec,
                    &matched_member.version,
                )
                .map_err(LpmError::Workspace)?;
                let optional_path = inherited_optional || spec.optional;
                if matches!(workspace_transitives, WorkspaceTransitiveMode::LinkedMember)
                    && !install_copies_member(project_dir, matched_member)
                {
                    link_reached_workspace_member(
                        project_dir,
                        spec,
                        matched_member,
                        install_pkgs_out,
                        visited,
                        optional_path,
                    )?;
                    continue;
                }
                let graph_backed_root_link = matches!(
                    workspace_transitives,
                    WorkspaceTransitiveMode::RootSymlinkOnly
                ) && optional_path;
                // The source graph holds the edge to the member itself, so
                // the consumer gets no root link for a member it doesn't
                // declare.
                let root_symlink_only = matches!(
                    workspace_transitives,
                    WorkspaceTransitiveMode::RootSymlinkOnly
                );
                if root_symlink_only && !graph_backed_root_link {
                    additional_workspace_links.push(WorkspaceMemberLink {
                        name: matched_member.name.clone(),
                        link_name: spec.local_name.clone(),
                        version: matched_member.version.clone(),
                        package_dir: matched_member.package_dir.clone(),
                        source_dir: matched_member.source_dir.clone(),
                        optional: optional_path,
                    });
                }
                if matches!(
                    workspace_transitives,
                    WorkspaceTransitiveMode::RootSymlinkOnly
                ) && !optional_path
                {
                    continue;
                }
                let root_link_name = graph_backed_root_link.then(|| spec.local_name.clone());

                promote_workspace_member_source_graph(
                    project_dir,
                    project_realpath,
                    spec,
                    matched_member,
                    root_link_name.as_deref(),
                    consumer_deps_map,
                    install_pkgs_out,
                    source_deps_out,
                    visited,
                    max_depth,
                    workspace_index,
                    json_output,
                    node_modules_warned,
                    additional_workspace_links,
                    copied_member_walk(workspace_transitives),
                    promoted_git_root_names,
                    optional_path,
                    auto_install_peers,
                    exotic_git,
                )?;
            }
            DepKind::FileDir | DepKind::Link => {
                let link = matches!(spec.kind, DepKind::Link);
                let is_workspace_rel = lpm_workspace::workspace_relative_path(&spec.raw_spec);
                let path_str = if let Some(p) =
                    lpm_resolver::specifier::local_file_specifier_path(&spec.raw_spec)
                {
                    p
                } else if let Some(p) = spec.raw_spec.strip_prefix("link:") {
                    p
                } else if let Some(p) = is_workspace_rel {
                    p
                } else {
                    continue;
                };
                let abs = source_dir.join(path_str);
                let realpath = if link {
                    match link_target(&abs) {
                        Ok(LinkFolder::Folder(realpath)) => {
                            if is_workspace_rel.is_some() {
                                validate_workspace_relative_target(
                                    source_dir,
                                    &spec.local_name,
                                    &spec.raw_spec,
                                    path_str,
                                    &realpath,
                                )?;
                            }
                            realpath
                        }
                        Ok(LinkFolder::Missing(path))
                            if workspace_transitives.links_missing_folders() =>
                        {
                            if is_workspace_rel.is_some() {
                                validate_workspace_relative_target(
                                    source_dir,
                                    &spec.local_name,
                                    &spec.raw_spec,
                                    path_str,
                                    &path,
                                )?;
                            }
                            if let Some(existing_source) = visited.links.get(&path) {
                                spec.target_source = Some(existing_source.clone());
                                continue;
                            }
                            warn_missing_link_folder(&spec.local_name, &path, json_output);
                            let source_string = format!(
                                "link+{}",
                                project_relative_source_path_with_root(project_realpath, &path)
                            );
                            spec.target_source = Some(source_string.clone());
                            visited.links.insert(path, source_string.clone());
                            install_pkgs_out.push(link_install_package(
                                &spec.local_name,
                                source_string,
                                None,
                                Some(Vec::new()),
                                inherited_optional || spec.optional,
                            ));
                            continue;
                        }
                        // Store v1 links a folder's files: a required link
                        // needs its folder, as its replay does.
                        Ok(LinkFolder::Missing(folder)) => {
                            if inherited_optional || spec.optional {
                                continue;
                            }
                            return Err(store_v1_missing_link_error(&[(
                                spec.local_name.clone(),
                                folder,
                            )]));
                        }
                        Err(error) => {
                            return Err(link_target_error(
                                &spec.local_name,
                                path_str,
                                &abs,
                                &error,
                            ));
                        }
                    }
                } else {
                    match abs.canonicalize() {
                        Ok(p) => p,
                        Err(_) => continue,
                    }
                };
                if let Some(existing_source) = visited.of_kind(link).get(&realpath) {
                    spec.target_source = Some(existing_source.clone());
                    continue;
                }
                // Identity first: a folder that is a workspace member is
                // linked, and its dependencies are its own install's.
                let identity = read_local_manifest_identity(
                    &realpath,
                    link.then_some(spec.local_name.as_str()),
                )?;
                let overlap = match identity.as_ref() {
                    Some(identity) => workspace_index.detect_overlap(
                        &realpath,
                        &identity.version,
                        &spec.local_name,
                        &spec.raw_spec,
                    )?,
                    None => WorkspaceOverlap::NoOverlap,
                };
                match overlap {
                    WorkspaceOverlap::DedupeWith(member) => {
                        if !json_output {
                            let local_name = lpm_common::sanitize_terminal_inline(&spec.local_name);
                            let path = lpm_common::sanitize_terminal_inline(
                                &realpath.display().to_string(),
                            )
                            .into_owned();
                            let member_name = lpm_common::sanitize_terminal_inline(&member.name);
                            output::info(&format!(
                                "note: transitive '{local_name}' at {path} resolves to workspace \
                                 member '{member_name}'; using workspace symlink instead",
                            ));
                        }
                        let optional_path = inherited_optional || spec.optional;
                        if matches!(workspace_transitives, WorkspaceTransitiveMode::LinkedMember)
                            && !install_copies_member(project_dir, member)
                        {
                            link_reached_workspace_member(
                                project_dir,
                                spec,
                                member,
                                install_pkgs_out,
                                visited,
                                optional_path,
                            )?;
                            continue;
                        }
                        let root_symlink_only = matches!(
                            workspace_transitives,
                            WorkspaceTransitiveMode::RootSymlinkOnly
                        );
                        let graph_backed_root_link = root_symlink_only && optional_path;
                        if root_symlink_only && !graph_backed_root_link {
                            additional_workspace_links.push(WorkspaceMemberLink {
                                name: member.name.clone(),
                                link_name: spec.local_name.clone(),
                                version: member.version.clone(),
                                package_dir: member.package_dir.clone(),
                                source_dir: member.source_dir.clone(),
                                optional: optional_path,
                            });
                        }
                        // A copied folder reaches a member the install copies
                        // through the copy, as the project's own dependency on
                        // it does.
                        if matches!(
                            workspace_transitives,
                            WorkspaceTransitiveMode::SourceGraph
                                | WorkspaceTransitiveMode::LinkedMember
                        ) || graph_backed_root_link
                        {
                            let root_link_name =
                                graph_backed_root_link.then(|| spec.local_name.clone());
                            promote_workspace_member_source_graph(
                                project_dir,
                                project_realpath,
                                spec,
                                member,
                                root_link_name.as_deref(),
                                consumer_deps_map,
                                install_pkgs_out,
                                source_deps_out,
                                visited,
                                max_depth,
                                workspace_index,
                                json_output,
                                node_modules_warned,
                                additional_workspace_links,
                                copied_member_walk(workspace_transitives),
                                promoted_git_root_names,
                                optional_path,
                                auto_install_peers,
                                exotic_git,
                            )?;
                        }
                        continue;
                    }
                    WorkspaceOverlap::NoOverlap => {}
                }
                let source_path =
                    project_relative_source_path_with_root(project_realpath, &realpath);
                if link {
                    // The folder's own dependencies come from its own
                    // `node_modules`: nothing in it is walked.
                    if let Some(identity) = &identity {
                        warn_link_folder_without_its_dependencies(
                            &spec.local_name,
                            identity,
                            &realpath,
                            json_output,
                        );
                    }
                    let linked = identity.map(|identity| identity.linked());
                    let source_string = format!("link+{source_path}");
                    spec.target_source = Some(source_string.clone());
                    visited.links.insert(realpath, source_string.clone());
                    install_pkgs_out.push(link_install_package(
                        &spec.local_name,
                        source_string,
                        linked,
                        Some(Vec::new()),
                        inherited_optional || spec.optional,
                    ));
                    continue;
                }
                let semantics = match identity {
                    Some(identity) => identity.semantics(&realpath)?,
                    None => read_local_manifest_semantics(&realpath)?,
                };
                maybe_warn_pkg_node_modules(
                    &realpath,
                    &spec.local_name,
                    json_output,
                    node_modules_warned,
                );
                let source_string = format!("directory+{source_path}");
                spec.target_source = Some(source_string.clone());
                visited
                    .directories
                    .insert(realpath.clone(), source_string.clone());
                install_pkgs_out.push(InstallPackage {
                    instance_id: None,
                    dependency_targets: HashMap::new(),
                    peer_targets: HashMap::new(),
                    name: semantics.name,
                    version: semantics.version,
                    source: source_string.clone(),
                    dependencies: Vec::new(),
                    aliases: HashMap::new(),
                    root_link_names: Some(Vec::new()),
                    is_direct: false,
                    is_lpm: false,
                    optional_dependencies: Some(Vec::new()),
                    peers: Vec::new(),
                    integrity: None,
                    unpacked_size: None,
                    registry_signatures: Vec::new(),
                    registry_published_at: None,
                    registry_publish_time_old_by_modified: false,
                    packument_modified: None,
                    platform: semantics.platform,
                    node_engine: semantics.node_engine,
                    optional: inherited_optional || spec.optional,
                    tarball_url: None,
                    metadata_checked_for_tarball: false,
                    manifest_fingerprint: Some(semantics.fingerprint),
                });
                recurse_local_source_deps_with_index(
                    project_dir,
                    project_realpath,
                    &realpath,
                    &source_string,
                    consumer_deps_map,
                    install_pkgs_out,
                    source_deps_out,
                    visited,
                    current_depth + 1,
                    max_depth,
                    workspace_index,
                    json_output,
                    node_modules_warned,
                    additional_workspace_links,
                    workspace_transitives,
                    promoted_git_root_names,
                    inherited_optional || spec.optional,
                    auto_install_peers,
                    exotic_git,
                )?;
            }
        }
    }
    for idx in skipped_optional_git.into_iter().rev() {
        specs.remove(idx);
    }
    source_deps_out.insert(parent_source_string.to_string(), specs);
    Ok(())
}

pub(super) fn bind_resolved_git_source_dependencies(
    source_deps: &mut HashMap<String, Vec<SourceDep>>,
    resolved_git_sources: &HashMap<String, String>,
) {
    for specs in source_deps.values_mut() {
        for spec in specs {
            if matches!(spec.kind, DepKind::Git)
                && let Some(source) = resolved_git_sources.get(&spec.raw_spec)
            {
                spec.target_source = Some(source.clone());
            }
        }
    }
}

pub(super) fn local_source_peer_range(
    spec: &SourceDep,
) -> Result<Option<lpm_resolver::NpmRange>, String> {
    let raw_range = match spec.kind {
        DepKind::Registry => lpm_resolver::ranges::parse_npm_alias(&spec.raw_spec)
            .map_or_else(|| spec.raw_spec.clone(), |alias| alias.range),
        DepKind::Workspace => {
            let workspace_range =
                lpm_workspace::parse_workspace_protocol(&spec.local_name, &spec.raw_spec)
                    .map_or_else(
                        || {
                            spec.raw_spec
                                .strip_prefix("workspace:")
                                .unwrap_or(spec.raw_spec.as_str())
                        },
                        |(_, range)| range,
                    );
            if matches!(workspace_range, "" | "*" | "^" | "~") {
                "*".to_string()
            } else {
                workspace_range.to_string()
            }
        }
        DepKind::FileDir | DepKind::Link | DepKind::Git => return Ok(None),
    };
    lpm_resolver::NpmRange::parse(&raw_range).map(Some)
}

fn local_source_peer_range_error(
    consumer: &InstallPackage,
    spec: &SourceDep,
    error: &str,
) -> LpmError {
    LpmError::InvalidVersionRange(format!(
        "local source {}@{} declares invalid peer range {:?} for {:?}: {error}",
        consumer.name, consumer.version, spec.raw_spec, spec.local_name
    ))
}

fn peer_version_satisfies_range(
    consumer: &InstallPackage,
    spec: &SourceDep,
    version: &str,
    range: &lpm_resolver::NpmRange,
) -> Result<bool, LpmError> {
    let version = lpm_resolver::NpmVersion::parse(version).map_err(|error| {
        LpmError::Internal(format!(
            "local source {}@{} peer {:?} resolved to invalid provider version {:?}: {error}",
            consumer.name, consumer.version, spec.local_name, version
        ))
    })?;
    Ok(range.satisfies(&version))
}

fn select_registry_peer_version(
    consumer: &InstallPackage,
    spec: &SourceDep,
    target_name: &str,
    candidates: &[String],
    preferred_root_versions: &[String],
) -> Result<Option<String>, LpmError> {
    let range = match local_source_peer_range(spec) {
        Ok(Some(range)) => range,
        Ok(None) => return Ok(None),
        Err(_) if spec.optional => return Ok(None),
        Err(error) => return Err(local_source_peer_range_error(consumer, spec, &error)),
    };
    let mut matching = Vec::with_capacity(candidates.len());
    for version in candidates {
        if peer_version_satisfies_range(consumer, spec, version, &range)? {
            matching.push(version.as_str());
        }
    }
    if matching.len() > 1 && !preferred_root_versions.is_empty() {
        let root_matching: Vec<&str> = matching
            .iter()
            .copied()
            .filter(|ver| preferred_root_versions.iter().any(|rv| rv == ver))
            .collect();
        if root_matching.len() == 1 {
            return Ok(Some(root_matching[0].to_string()));
        }
    }
    match matching.as_slice() {
        [version] => Ok(Some((*version).to_string())),
        [] if spec.optional || candidates.is_empty() && !spec.auto_install => Ok(None),
        [] => Err(LpmError::DependencySource(format!(
            "local source {}@{} requires peer {:?} targeting {target_name:?} at {:?}, but resolved provider versions {:?} are incompatible",
            consumer.name, consumer.version, spec.local_name, spec.raw_spec, candidates
        ))),
        _ => Err(LpmError::DependencySource(format!(
            "local source {}@{} peer {:?} targeting {target_name:?} at {:?} matches multiple resolved provider versions {:?}; exact provider selection is ambiguous",
            consumer.name, consumer.version, spec.local_name, spec.raw_spec, matching
        ))),
    }
}

fn source_peer_version_is_compatible(
    consumer: &InstallPackage,
    spec: &SourceDep,
    target_name: &str,
    target_version: &str,
) -> Result<bool, LpmError> {
    let range = match local_source_peer_range(spec) {
        Ok(Some(range)) => range,
        Ok(None) => return Ok(true),
        Err(_) if spec.optional => return Ok(false),
        Err(error) => return Err(local_source_peer_range_error(consumer, spec, &error)),
    };
    if peer_version_satisfies_range(consumer, spec, target_version, &range)? {
        return Ok(true);
    }
    if spec.optional {
        return Ok(false);
    }
    Err(LpmError::DependencySource(format!(
        "local source {}@{} requires peer {:?} targeting {target_name:?} at {:?}, but resolved provider version {target_version:?} is incompatible",
        consumer.name, consumer.version, spec.local_name, spec.raw_spec
    )))
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct SourcePeerProvider {
    name: String,
    version: String,
    instance_id: lpm_common::PackageInstanceId,
    wrapper_id: Option<String>,
}

pub(super) const LPM_SOURCE_OVERRIDE_ROOT_PREFIX: &str = "lpm-source-override-";

pub(super) fn filter_v2_source_deps_for_locked_replay(
    packages: &[InstallPackage],
    v2_source_deps: &HashMap<String, Vec<SourceDep>>,
    filter_removed_deps: bool,
) -> Option<HashMap<String, Vec<SourceDep>>> {
    let locked_members: HashMap<&str, (HashSet<&str>, HashSet<&str>)> = packages
        .iter()
        .filter(|p| v2_source_deps.contains_key(&p.source))
        .map(|p| {
            let deps = p
                .dependencies
                .iter()
                .map(|(local, _)| local.as_str())
                .collect();
            let peers = p
                .peers
                .iter()
                .map(|edge| edge.local_name.as_str())
                .collect();
            (p.source.as_str(), (deps, peers))
        })
        .collect();
    if locked_members.is_empty() {
        return None;
    }
    let mut dropped_any = false;
    let filtered: HashMap<String, Vec<SourceDep>> = v2_source_deps
        .iter()
        .map(|(source, sdeps)| {
            let kept = if let Some((locked_deps, locked_peers)) =
                locked_members.get(source.as_str())
            {
                let kept_vec: Vec<SourceDep> = sdeps
                    .iter()
                    .filter(|sdep| {
                        if !matches!(sdep.kind, DepKind::Registry) {
                            return true;
                        }
                        match sdep.role {
                            SourceDepRole::Dependency => {
                                !filter_removed_deps
                                    || locked_deps.contains(sdep.local_name.as_str())
                            }
                            SourceDepRole::Peer => {
                                !sdep.optional || locked_peers.contains(sdep.local_name.as_str())
                            }
                        }
                    })
                    .cloned()
                    .collect();
                if kept_vec.len() != sdeps.len() {
                    dropped_any = true;
                }
                kept_vec
            } else {
                sdeps.clone()
            };
            (source.clone(), kept)
        })
        .collect();
    dropped_any.then_some(filtered)
}

pub(super) fn strip_internal_source_override_roots(
    packages: &mut [InstallPackage],
    synthetic_override_roots: &HashSet<String>,
) {
    if synthetic_override_roots.is_empty() {
        return;
    }
    for package in packages {
        if let Some(names) = &mut package.root_link_names {
            names.retain(|name| !synthetic_override_roots.contains(name));
            if names.is_empty() {
                package.root_link_names = None;
                package.is_direct = false;
            }
        }
    }
}

/// post-resolve fix-up that
/// populates each source-backed `InstallPackage.dependencies`
/// field.
///
/// **Resolver-agnostic** (per plan): runs after the merged
/// `packages` vec is assembled (i.e., after both `resolved_to_install_packages`
/// AND the non-registry merge), regardless of which resolver
/// produced the registry portion.
///
/// For each directory, link, or Git InstallPackage, looks up its source-deps
/// in `source_deps` and produces `(local_name, target_segment_value)`
/// pairs for the linker:
///
/// - Registry dep → `(local_name, resolved_version)`. The resolved
///   version comes from another InstallPackage in `packages` whose
///   name matches. The linker uses this to build
///   `<safe>@<resolved_version>/...` symlink targets.
/// - FileDir/Link/Git dep → `(local_name, source_id)` from the exact
///   `target_source` recorded by the recursive local-source walker.
///
/// Missing-from-packages registry deps are skipped (the resolver
/// failed to provide a version, which is a separate bug surfaced
/// upstream). Missing-from-source_deps source-backed InstallPackages
/// (not in the map) are left with empty dependencies — common for
/// CAS-backed deps the work doesn't touch.
pub(super) fn apply_post_resolve_directory_link_fixup(
    packages: &mut [InstallPackage],
    source_deps: &HashMap<String, Vec<SourceDep>>,
) -> Result<(), LpmError> {
    apply_post_resolve_directory_link_fixup_with_overrides(packages, source_deps, None, &[], None)
}

pub(super) fn apply_post_resolve_directory_link_fixup_with_overrides(
    packages: &mut [InstallPackage],
    source_deps: &HashMap<String, Vec<SourceDep>>,
    overrides: Option<&lpm_resolver::OverrideSet>,
    applied_overrides: &[lpm_resolver::OverrideHit],
    synthetic_override_roots: Option<&HashSet<String>>,
) -> Result<(), LpmError> {
    apply_post_resolve_directory_link_fixup_with_overrides_and_peer_warnings(
        packages,
        source_deps,
        overrides,
        applied_overrides,
        synthetic_override_roots,
        None,
    )
}

pub(super) fn apply_post_resolve_directory_link_fixup_with_overrides_and_peer_warnings(
    packages: &mut [InstallPackage],
    source_deps: &HashMap<String, Vec<SourceDep>>,
    overrides: Option<&lpm_resolver::OverrideSet>,
    applied_overrides: &[lpm_resolver::OverrideHit],
    synthetic_override_roots: Option<&HashSet<String>>,
    mut missing_peer_warnings: Option<&mut Vec<PeerWarning>>,
) -> Result<(), LpmError> {
    ensure_install_package_instance_ids(packages);

    // Build indexes over the merged list. Registry/tarball entries
    // are still resolved by package name here; directory/link edges
    // resolve by exact source string so same-name local forks do not
    // collapse onto the first package encountered.
    let mut name_to_version: HashMap<String, String> = HashMap::new();
    let mut peer_candidates: HashMap<String, Vec<String>> = HashMap::new();
    let mut peer_providers: HashMap<String, HashMap<String, Vec<SourcePeerProvider>>> =
        HashMap::new();
    let mut peer_provider_by_instance: HashMap<lpm_common::PackageInstanceId, SourcePeerProvider> =
        HashMap::new();
    let mut peer_root_providers: HashMap<String, Vec<SourcePeerProvider>> = HashMap::new();
    let mut registry_roots: HashMap<String, Vec<(String, String, lpm_common::PackageInstanceId)>> =
        HashMap::new();
    let mut registry_instances: HashMap<
        String,
        HashMap<String, Vec<lpm_common::PackageInstanceId>>,
    > = HashMap::new();
    let mut source_to_package: HashMap<
        String,
        (String, String, String, lpm_common::PackageInstanceId),
    > = HashMap::new();
    let mut source_instance_by_wrapper = HashMap::new();
    let is_synthetic_root =
        |name: &str| synthetic_override_roots.is_some_and(|roots| roots.contains(name));
    for p in packages.iter() {
        if let Ok(s) = p.source_kind() {
            let instance_id = p
                .instance_id
                .expect("source fix-up assigns package instance IDs before indexing");
            let peer_provider = SourcePeerProvider {
                name: p.name.clone(),
                version: p.version.clone(),
                instance_id,
                wrapper_id: p.wrapper_id_for_source(),
            };
            peer_provider_by_instance.insert(instance_id, peer_provider.clone());
            let is_internal_override_only = p.root_link_names.as_ref().is_some_and(|names| {
                !names.is_empty() && names.iter().all(|name| is_synthetic_root(name))
            });
            if !is_internal_override_only {
                peer_candidates
                    .entry(p.name.clone())
                    .or_default()
                    .push(p.version.clone());
                peer_providers
                    .entry(p.name.clone())
                    .or_default()
                    .entry(p.version.clone())
                    .or_default()
                    .push(peer_provider.clone());
                if let Some(root_link_names) = &p.root_link_names {
                    for local_name in root_link_names {
                        if !is_synthetic_root(local_name) {
                            peer_root_providers
                                .entry(local_name.clone())
                                .or_default()
                                .push(peer_provider.clone());
                        }
                    }
                }
            }
            match s {
                lpm_lockfile::Source::Directory { .. }
                | lpm_lockfile::Source::Link { .. }
                | lpm_lockfile::Source::Git { .. } => {
                    if let Some(sid) = p.wrapper_id_for_source() {
                        source_instance_by_wrapper
                            .entry(sid.clone())
                            .or_insert(instance_id);
                        source_to_package
                            .entry(p.source.clone())
                            .or_insert_with(|| {
                                (sid, p.name.clone(), p.version.clone(), instance_id)
                            });
                    }
                }
                lpm_lockfile::Source::Registry { .. } => {
                    if !is_internal_override_only {
                        name_to_version
                            .entry(p.name.clone())
                            .or_insert(p.version.clone());
                    }
                    registry_instances
                        .entry(p.name.clone())
                        .or_default()
                        .entry(p.version.clone())
                        .or_default()
                        .push(instance_id);
                    if let Some(root_link_names) = &p.root_link_names {
                        for local_name in root_link_names {
                            registry_roots.entry(local_name.clone()).or_default().push((
                                p.name.clone(),
                                p.version.clone(),
                                instance_id,
                            ));
                        }
                    }
                }
                lpm_lockfile::Source::Tarball { .. } => {}
            }
        }
    }
    for versions in peer_candidates.values_mut() {
        versions.sort_unstable();
        versions.dedup();
    }
    for versions in registry_instances.values_mut() {
        for instances in versions.values_mut() {
            instances.sort_unstable();
            instances.dedup();
        }
    }
    for versions in peer_providers.values_mut() {
        for providers in versions.values_mut() {
            providers.sort_unstable();
            providers.dedup();
        }
    }
    for providers in peer_root_providers.values_mut() {
        providers.sort_unstable();
        providers.dedup();
    }

    // Walk and patch.
    for p in packages.iter_mut() {
        let Ok(s) = p.source_kind() else {
            continue;
        };
        let is_source_backed = matches!(
            s,
            lpm_lockfile::Source::Directory { .. }
                | lpm_lockfile::Source::Link { .. }
                | lpm_lockfile::Source::Git { .. }
                | lpm_lockfile::Source::Tarball { .. }
        );
        if !is_source_backed {
            continue;
        }
        let Some(specs) = source_deps.get(&p.source) else {
            // No stashed source-deps for this entry — leave
            // `dependencies` as-is (Vec::new() from pre_resolve).
            continue;
        };
        let mut deps_out: Vec<(String, String)> = Vec::with_capacity(specs.len());
        let mut dependency_targets_out = HashMap::with_capacity(specs.len());
        let mut peers_out: Vec<lpm_common::PeerEdge> = Vec::with_capacity(specs.len());
        let mut peer_targets_out = HashMap::with_capacity(specs.len());
        let mut aliases_out: HashMap<String, String> = HashMap::new();
        let has_override_context = overrides.is_some() || !applied_overrides.is_empty();
        let parent_ver = has_override_context
            .then(|| lpm_resolver::NpmVersion::parse(&p.version).ok())
            .flatten();
        let parent_ver_norm = parent_ver.as_ref().map(ToString::to_string);
        for spec in specs {
            match spec.kind {
                DepKind::Registry => {
                    let alias = lpm_resolver::ranges::parse_npm_alias(&spec.raw_spec);
                    let lookup_name = alias
                        .as_ref()
                        .map_or(spec.local_name.as_str(), |a| a.target.as_str());
                    match spec.role {
                        SourceDepRole::Dependency => {
                            let unconditionally_removed = overrides.is_some_and(|set| {
                                set.find_unconditional_removal(
                                    lookup_name,
                                    Some(&p.name),
                                    parent_ver.as_ref(),
                                )
                                .is_some()
                            });
                            if unconditionally_removed {
                                continue;
                            }
                            let locked_selection = p
                                .dependencies
                                .iter()
                                .find(|(local, _)| local == &spec.local_name)
                                .and_then(|(_, locked_ver)| {
                                    let instances = registry_instances
                                        .get(lookup_name)
                                        .and_then(|by_ver| by_ver.get(locked_ver.as_str()))?;
                                    let instance_id = p
                                        .dependency_targets
                                        .get(&spec.local_name)
                                        .copied()
                                        .filter(|id| instances.contains(id))
                                        .or_else(|| {
                                            (instances.len() == 1).then_some(instances[0])
                                        })?;
                                    Some((locked_ver.clone(), instance_id))
                                });
                            let selection = match locked_selection {
                                Some(locked) => Some(locked),
                                None => select_local_source_registry_root(
                                    &registry_roots,
                                    spec.registry_root.as_deref().unwrap_or(&spec.local_name),
                                    lookup_name,
                                    &p.name,
                                    &p.version,
                                )?,
                            };
                            let version =
                                selection.as_ref().map(|(version, _)| version).or_else(|| {
                                    if spec.registry_root.is_some() {
                                        return None;
                                    }
                                    let removed_for_this_parent =
                                        applied_overrides.iter().any(|hit| {
                                            hit.package == lookup_name
                                                && hit.to_version == "-"
                                                && hit.via_parent.as_deref()
                                                    == Some(p.name.as_str())
                                                && (hit.via_parent_versions.is_empty()
                                                    || parent_ver_norm.as_deref().is_some_and(
                                                        |norm| {
                                                            hit.via_parent_versions
                                                                .iter()
                                                                .any(|v| v == norm)
                                                        },
                                                    ))
                                        });
                                    if removed_for_this_parent {
                                        return None;
                                    }
                                    let removed_unscoped = applied_overrides.iter().any(|hit| {
                                        hit.package == lookup_name
                                            && hit.to_version == "-"
                                            && hit.via_parent.is_none()
                                    }) && !overrides.is_some_and(|set| {
                                        set.find_match_with_parent_version(
                                            lookup_name,
                                            None,
                                            Some(&p.name),
                                            parent_ver.as_ref(),
                                        )
                                        .is_some_and(|e| !e.target.is_remove())
                                    });
                                    if removed_unscoped {
                                        None
                                    } else {
                                        name_to_version.get(lookup_name)
                                    }
                                });
                            if let Some(version) = version {
                                if p.source.starts_with("tarball+")
                                    || p.source.starts_with("directory+")
                                {
                                    let requested_range =
                                        alias.as_ref().map_or(spec.raw_spec.as_str(), |alias| {
                                            alias.range.as_str()
                                        });
                                    if let (Ok(range), Ok(resolved_version)) = (
                                        lpm_resolver::NpmRange::parse(requested_range),
                                        lpm_resolver::NpmVersion::parse(version),
                                    ) && !range.satisfies(&resolved_version)
                                    {
                                        let allowed_by_override =
                                            applied_overrides.iter().any(|hit| {
                                                hit.package == lookup_name
                                                    && hit.to_version == *version
                                                    && (hit.via_parent.is_none()
                                                        || hit.via_parent.as_deref()
                                                            == Some(p.name.as_str()))
                                            }) || overrides.is_some_and(|set| {
                                                set.find_match_with_parent_version(
                                                    lookup_name,
                                                    None,
                                                    Some(&p.name),
                                                    parent_ver.as_ref(),
                                                )
                                                .is_some_and(|e| !e.target.is_remove())
                                            });
                                        if !allowed_by_override {
                                            if spec.optional {
                                                continue;
                                            }
                                            let source_label =
                                                if p.source.starts_with("tarball+file:") {
                                                    "archive"
                                                } else {
                                                    "local package"
                                                };
                                            return Err(LpmError::DependencySource(format!(
                                                "{source_label} {}@{} requires {}@{}, but resolved {}",
                                                p.name,
                                                p.version,
                                                spec.local_name,
                                                requested_range,
                                                version
                                            )));
                                        }
                                    }
                                }
                                deps_out.push((spec.local_name.clone(), version.clone()));
                                let instance_id = selection
                                    .as_ref()
                                    .map(|(_, instance_id)| *instance_id)
                                    .map_or_else(
                                        || {
                                            unique_registry_instance(
                                                &registry_instances,
                                                lookup_name,
                                                version,
                                                &p.name,
                                                &p.version,
                                                &spec.local_name,
                                            )
                                        },
                                        Ok,
                                    )?;
                                dependency_targets_out.insert(spec.local_name.clone(), instance_id);
                                if let Some(alias) = alias {
                                    aliases_out.insert(spec.local_name.clone(), alias.target);
                                }
                            }
                        }
                        SourceDepRole::Peer => {
                            let locked_peer_provider = p
                                .peers
                                .iter()
                                .find(|edge| {
                                    edge.local_name == spec.local_name
                                        && edge.target_name == lookup_name
                                })
                                .and_then(|edge| {
                                    let provider = p
                                        .peer_targets
                                        .get(&spec.local_name)
                                        .and_then(|id| peer_provider_by_instance.get(id))
                                        .filter(|provider| {
                                            provider.name == lookup_name
                                                && provider.version == edge.target_version
                                        })
                                        .cloned()
                                        .or_else(|| {
                                            let providers =
                                                peer_providers.get(lookup_name).and_then(
                                                    |by_ver| by_ver.get(&edge.target_version),
                                                )?;
                                            (providers.len() == 1).then(|| providers[0].clone())
                                        })?;
                                    Some((edge.target_version.clone(), provider))
                                });
                            if let Some((version, provider)) = locked_peer_provider {
                                peers_out.push(lpm_common::PeerEdge {
                                    local_name: spec.local_name.clone(),
                                    target_name: lookup_name.to_string(),
                                    target_version: version,
                                    target_wrapper_id: provider.wrapper_id,
                                    optional: spec.optional,
                                });
                                peer_targets_out
                                    .insert(spec.local_name.clone(), provider.instance_id);
                            } else {
                                let candidates = peer_candidates
                                    .get(lookup_name)
                                    .map_or(&[][..], Vec::as_slice);
                                let mut preferred_root_versions: Vec<String> = peer_root_providers
                                    .get(&spec.local_name)
                                    .into_iter()
                                    .flatten()
                                    .chain(
                                        peer_root_providers.get(lookup_name).into_iter().flatten(),
                                    )
                                    .filter(|prov| prov.name == lookup_name)
                                    .map(|prov| prov.version.clone())
                                    .collect();
                                preferred_root_versions.sort();
                                preferred_root_versions.dedup();
                                if let Some(version) = select_registry_peer_version(
                                    p,
                                    spec,
                                    lookup_name,
                                    candidates,
                                    &preferred_root_versions,
                                )? {
                                    let root_selection = select_local_source_peer_root(
                                        &peer_root_providers,
                                        &spec.local_name,
                                        lookup_name,
                                        &version,
                                        &p.name,
                                        &p.version,
                                    )?;
                                    let provider = root_selection.map_or_else(
                                        || {
                                            unique_source_peer_provider(
                                                &peer_providers,
                                                lookup_name,
                                                &version,
                                                &p.name,
                                                &p.version,
                                                &spec.local_name,
                                            )
                                        },
                                        Ok,
                                    )?;
                                    peers_out.push(lpm_common::PeerEdge {
                                        local_name: spec.local_name.clone(),
                                        target_name: lookup_name.to_string(),
                                        target_version: version,
                                        target_wrapper_id: provider.wrapper_id,
                                        optional: spec.optional,
                                    });
                                    peer_targets_out
                                        .insert(spec.local_name.clone(), provider.instance_id);
                                } else if !spec.optional
                                    && candidates.is_empty()
                                    && !spec.auto_install
                                    && let Some(warnings) = missing_peer_warnings.as_deref_mut()
                                {
                                    let required_range =
                                        lpm_resolver::ranges::parse_npm_alias(&spec.raw_spec)
                                            .map_or_else(
                                                || spec.raw_spec.clone(),
                                                |alias| alias.range,
                                            );
                                    warnings.push(PeerWarning {
                                        package: p.name.clone(),
                                        version: p.version.clone(),
                                        peer: spec.local_name.clone(),
                                        target: lookup_name.to_string(),
                                        required_range,
                                        resolved_version: None,
                                        optional: false,
                                    });
                                }
                            }
                        }
                    }
                    // Missing → resolver didn't fulfill this spec
                    // (e.g., optionalDependencies platform-skip).
                    // Drop silently; the linker won't try to
                    // create a symlink without a corresponding
                    // wrapper.
                }
                DepKind::FileDir | DepKind::Link | DepKind::Workspace | DepKind::Git => {
                    if let Some(target_source) = &spec.target_source
                        && let Some((sid, canonical_name, target_version, instance_id)) =
                            source_to_package.get(target_source)
                    {
                        match spec.role {
                            SourceDepRole::Dependency => {
                                deps_out.push((spec.local_name.clone(), sid.clone()));
                                dependency_targets_out
                                    .insert(spec.local_name.clone(), *instance_id);
                                if spec.local_name != *canonical_name {
                                    aliases_out
                                        .insert(spec.local_name.clone(), canonical_name.clone());
                                }
                            }
                            SourceDepRole::Peer => {
                                if source_peer_version_is_compatible(
                                    p,
                                    spec,
                                    canonical_name,
                                    target_version,
                                )? {
                                    peers_out.push(lpm_common::PeerEdge {
                                        local_name: spec.local_name.clone(),
                                        target_name: canonical_name.clone(),
                                        target_version: target_version.clone(),
                                        target_wrapper_id: Some(sid.clone()),
                                        optional: spec.optional,
                                    });
                                    peer_targets_out.insert(spec.local_name.clone(), *instance_id);
                                }
                            }
                        }
                    } else if matches!(spec.kind, DepKind::Git)
                        && matches!(spec.role, SourceDepRole::Dependency)
                        && let Some((_, locked_target)) = p
                            .dependencies
                            .iter()
                            .find(|(local_name, _)| local_name == &spec.local_name)
                    {
                        deps_out.push((spec.local_name.clone(), locked_target.clone()));
                        let instance_id = source_instance_by_wrapper.get(locked_target).ok_or_else(
                            || {
                                LpmError::Internal(format!(
                                    "local source {}@{} dependency slot {:?} references missing source wrapper {:?}",
                                    p.name, p.version, spec.local_name, locked_target
                                ))
                            },
                        )?;
                        dependency_targets_out.insert(spec.local_name.clone(), *instance_id);
                    }
                }
            }
        }
        // Every slot the fixup wires has a target.
        let mut optional_dependencies: Vec<String> = specs
            .iter()
            .filter(|spec| {
                spec.optional
                    && matches!(spec.role, SourceDepRole::Dependency)
                    && dependency_targets_out.contains_key(&spec.local_name)
            })
            .map(|spec| spec.local_name.clone())
            .collect();
        optional_dependencies.sort_unstable();
        peers_out.retain(|edge| !dependency_targets_out.contains_key(&edge.local_name));
        peer_targets_out.retain(|local_name, _| !dependency_targets_out.contains_key(local_name));
        p.dependencies = deps_out;
        p.dependency_targets = dependency_targets_out;
        p.peers = peers_out;
        p.peer_targets = peer_targets_out;
        p.aliases = aliases_out;
        p.optional_dependencies = Some(optional_dependencies);
    }

    apply_local_source_optionality(packages, source_deps);
    let internal_roots: HashSet<&str> = source_deps
        .values()
        .flatten()
        .filter_map(|spec| spec.registry_root.as_deref())
        .filter(|name| !synthetic_override_roots.is_some_and(|roots| roots.contains(*name)))
        .collect();
    if internal_roots.is_empty() {
        return Ok(());
    }
    for package in packages {
        if let Some(names) = &mut package.root_link_names {
            names.retain(|name| !internal_roots.contains(name.as_str()));
            if names.is_empty() {
                package.root_link_names = None;
                package.is_direct = false;
            }
        }
    }
    Ok(())
}

/// Re-binds peers of direct and transitive registry dependencies of local
/// `file:` folders and injected workspace copies so a folder's own
/// dependencies act as sibling peer scope (e.g. `folder -> { rx@1, bridge }`
/// or `folder -> uikit -> bridge` or chained `folder -> { react@17, react-redux,
/// @reduxjs/toolkit }`). Clones shared dependency instances with a
/// deterministic `PackageInstanceId` when another consumer also references them.
pub(super) fn apply_local_folder_sibling_peer_scope(
    packages: &mut Vec<InstallPackage>,
    source_deps: &HashMap<String, Vec<SourceDep>>,
    resolve_cache: Option<
        &HashMap<lpm_resolver::CanonicalKey, Arc<lpm_resolver::CachedPackageInfo>>,
    >,
) {
    if source_deps.is_empty() || packages.is_empty() {
        return;
    }
    ensure_install_package_instance_ids(packages);

    let mut folder_indices: Vec<usize> = packages
        .iter()
        .enumerate()
        .filter(|(_, p)| source_deps.contains_key(&p.source) && p.dependency_targets.len() >= 2)
        .map(|(idx, _)| idx)
        .collect();
    if folder_indices.is_empty() {
        return;
    }
    folder_indices.sort_by(|&a, &b| packages[a].source.cmp(&packages[b].source));

    let mut idx_by_id: HashMap<lpm_common::PackageInstanceId, usize> =
        HashMap::with_capacity(packages.len());
    for (idx, p) in packages.iter().enumerate() {
        if let Some(id) = p.instance_id {
            idx_by_id.insert(id, idx);
        }
    }

    // Count incoming references to each instance so we know when a dependency
    // can be re-bound in-place vs cloned for isolation from other consumers.
    let mut ref_counts: HashMap<lpm_common::PackageInstanceId, usize> =
        HashMap::with_capacity(packages.len());
    for p in packages.iter() {
        if p.root_link_names.as_ref().is_some_and(|n| !n.is_empty())
            && let Some(id) = p.instance_id
        {
            *ref_counts.entry(id).or_insert(0) += 1;
        }
        for &tid in p.dependency_targets.values().chain(p.peer_targets.values()) {
            *ref_counts.entry(tid).or_insert(0) += 1;
        }
    }

    let folder_ids: Vec<lpm_common::PackageInstanceId> = folder_indices
        .iter()
        .filter_map(|&idx| packages[idx].instance_id)
        .collect();

    // Precompute bottom-up `needed_peer_names` per instance so memo keys
    // include ONLY the scope entries relevant to each node's subtree.
    let mut needed_peer_names: HashMap<lpm_common::PackageInstanceId, HashSet<String>> =
        HashMap::with_capacity(packages.len());
    for p in packages.iter() {
        if source_deps.contains_key(&p.source) {
            continue;
        }
        if let Some(id) = p.instance_id {
            let set: HashSet<String> = p.peers.iter().map(|e| e.local_name.clone()).collect();
            needed_peer_names.insert(id, set);
        }
    }
    let mut needed_changed = true;
    while needed_changed {
        needed_changed = false;
        for p in packages.iter() {
            if source_deps.contains_key(&p.source) {
                continue;
            }
            let Some(id) = p.instance_id else {
                continue;
            };
            let mut to_add: Vec<String> = Vec::new();
            for &child_id in p.dependency_targets.values() {
                if let Some(child_needed) = needed_peer_names.get(&child_id) {
                    let cur = needed_peer_names.get(&id);
                    for name in child_needed {
                        if !cur.is_some_and(|s| s.contains(name)) {
                            to_add.push(name.clone());
                        }
                    }
                }
            }
            if !to_add.is_empty() {
                let entry = needed_peer_names.entry(id).or_default();
                for name in to_add {
                    if entry.insert(name) {
                        needed_changed = true;
                    }
                }
            }
        }
    }

    type ProviderEntry = (
        String,
        String,
        lpm_common::PackageInstanceId,
        Option<String>,
    );
    type ScopeMemoKey = (
        lpm_common::PackageInstanceId,
        Vec<(String, lpm_common::PackageInstanceId)>,
    );

    fn relevant_scope_key(
        dep_id: lpm_common::PackageInstanceId,
        scope: &HashMap<String, ProviderEntry>,
        needed_peer_names: &HashMap<lpm_common::PackageInstanceId, HashSet<String>>,
    ) -> ScopeMemoKey {
        let mut relevant: Vec<(String, lpm_common::PackageInstanceId)> = needed_peer_names
            .get(&dep_id)
            .map(|needed| {
                scope
                    .iter()
                    .filter(|(local, _)| needed.contains(*local))
                    .map(|(local, (_, _, pid, _))| (local.clone(), *pid))
                    .collect()
            })
            .unwrap_or_default();
        relevant.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        (dep_id, relevant)
    }

    type PeerRebind = (
        String,
        String,
        String,
        lpm_common::PackageInstanceId,
        Option<String>,
    );

    fn compute_peer_rebinds(
        dep_idx: usize,
        scope: &HashMap<String, ProviderEntry>,
        resolve_cache: Option<
            &HashMap<lpm_resolver::CanonicalKey, Arc<lpm_resolver::CachedPackageInfo>>,
        >,
        packages: &[InstallPackage],
    ) -> Vec<PeerRebind> {
        let mut rebinds: Vec<PeerRebind> = Vec::new();
        if packages[dep_idx].peers.is_empty() {
            return rebinds;
        }
        let dep_name = &packages[dep_idx].name;
        let dep_ver = &packages[dep_idx].version;
        let manifest_peer_ranges: HashMap<String, String> = resolve_cache
            .and_then(|cache| cache.get(&lpm_resolver::CanonicalKey::from_dep_name(dep_name)))
            .and_then(|info| info.peer_dependencies(dep_ver))
            .map(|peers| {
                peers
                    .map(|p| (p.name.to_owned(), p.range.to_owned()))
                    .collect()
            })
            .unwrap_or_default();

        for edge in &packages[dep_idx].peers {
            let Some((sib_name, sib_ver, sib_id, sib_wrapper)) = scope.get(&edge.local_name) else {
                continue;
            };
            if *sib_name != edge.target_name {
                continue;
            }
            if packages[dep_idx].peer_targets.get(&edge.local_name) == Some(sib_id) {
                continue;
            }
            let compatible = match (
                manifest_peer_ranges.get(&edge.local_name),
                lpm_resolver::NpmVersion::parse(sib_ver),
            ) {
                (Some(raw_range), Ok(parsed_ver)) => {
                    let parsed_alias = lpm_resolver::ranges::parse_npm_alias(raw_range);
                    let effective_range = parsed_alias
                        .as_ref()
                        .map_or(raw_range.as_str(), |alias| alias.range.as_str());
                    lpm_resolver::NpmRange::parse_registry_spec(effective_range)
                        .is_ok_and(|r| r.satisfies(&parsed_ver))
                }
                _ => false,
            };
            if compatible {
                rebinds.push((
                    edge.local_name.clone(),
                    sib_name.clone(),
                    sib_ver.clone(),
                    *sib_id,
                    sib_wrapper.clone(),
                ));
            }
        }
        rebinds.sort_by(|a, b| a.0.cmp(&b.0));
        rebinds
    }

    /// Order sibling slots into provider-first topological SCCs via iterative
    /// Tarjan's algorithm so acyclic sibling chains converge in one pass and
    /// mutually peering sibling cycles (`a <-> b`) are grouped into a cohort.
    fn order_folder_sibling_sccs(
        entries: &[(String, lpm_common::PackageInstanceId)],
        needed_peer_names: &HashMap<lpm_common::PackageInstanceId, HashSet<String>>,
    ) -> Vec<Vec<usize>> {
        let n = entries.len();
        if n <= 1 {
            return (0..n).map(|i| vec![i]).collect();
        }
        let mut idx_by_local: HashMap<&str, Vec<usize>> = HashMap::with_capacity(n);
        for (i, (local, _)) in entries.iter().enumerate() {
            idx_by_local.entry(local.as_str()).or_default().push(i);
        }
        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
        for (i, (_, id)) in entries.iter().enumerate() {
            let Some(needed) = needed_peer_names.get(id) else {
                continue;
            };
            for peer_name in needed {
                if let Some(targets) = idx_by_local.get(peer_name.as_str()) {
                    for &j in targets {
                        if j != i && !adj[i].contains(&j) {
                            adj[i].push(j);
                        }
                    }
                }
            }
            adj[i].sort_unstable();
        }

        let mut index_counter = 0usize;
        let mut indices = vec![usize::MAX; n];
        let mut lowlink = vec![0usize; n];
        let mut on_stack = vec![false; n];
        let mut tarjan_stack: Vec<usize> = Vec::with_capacity(n);
        let mut call_stack: Vec<(usize, usize)> = Vec::new();
        let mut sccs: Vec<Vec<usize>> = Vec::new();

        for start in 0..n {
            if indices[start] != usize::MAX {
                continue;
            }
            indices[start] = index_counter;
            lowlink[start] = index_counter;
            index_counter += 1;
            tarjan_stack.push(start);
            on_stack[start] = true;
            call_stack.push((start, 0));

            while let Some((v, next_edge)) = call_stack.last_mut() {
                let v_val = *v;
                if *next_edge < adj[v_val].len() {
                    let w = adj[v_val][*next_edge];
                    *next_edge += 1;
                    if indices[w] == usize::MAX {
                        indices[w] = index_counter;
                        lowlink[w] = index_counter;
                        index_counter += 1;
                        tarjan_stack.push(w);
                        on_stack[w] = true;
                        call_stack.push((w, 0));
                    } else if on_stack[w] {
                        lowlink[v_val] = lowlink[v_val].min(indices[w]);
                    }
                } else {
                    if lowlink[v_val] == indices[v_val] {
                        let mut scc = Vec::new();
                        while let Some(w) = tarjan_stack.pop() {
                            on_stack[w] = false;
                            scc.push(w);
                            if w == v_val {
                                break;
                            }
                        }
                        scc.sort_unstable();
                        sccs.push(scc);
                    }
                    call_stack.pop();
                    if let Some((parent, _)) = call_stack.last() {
                        lowlink[*parent] = lowlink[*parent].min(lowlink[v_val]);
                    }
                }
            }
        }
        sccs
    }

    /// Allocate and wire a mutually peering sibling SCC cohort (`a <-> b`)
    /// atomically so every cohort member points at its cohort siblings instead
    /// of unwinding across passes into an alternating chain.
    #[allow(clippy::too_many_arguments)]
    fn specialize_sibling_scc_cohort(
        scc: &[usize],
        orig_entries: &[(String, lpm_common::PackageInstanceId)],
        current_entries: &mut [(String, lpm_common::PackageInstanceId)],
        parent_is_shared: bool,
        folder_source: &str,
        scope: &mut HashMap<String, ProviderEntry>,
        source_deps: &HashMap<String, Vec<SourceDep>>,
        resolve_cache: Option<
            &HashMap<lpm_resolver::CanonicalKey, Arc<lpm_resolver::CachedPackageInfo>>,
        >,
        packages: &mut Vec<InstallPackage>,
        idx_by_id: &mut HashMap<lpm_common::PackageInstanceId, usize>,
        ref_counts: &mut HashMap<lpm_common::PackageInstanceId, usize>,
        needed_peer_names: &mut HashMap<lpm_common::PackageInstanceId, HashSet<String>>,
        memo: &mut HashMap<ScopeMemoKey, lpm_common::PackageInstanceId>,
        created_any_clone: &mut bool,
    ) -> bool {
        let scc_locals: HashSet<&str> = scc
            .iter()
            .map(|&idx| orig_entries[idx].0.as_str())
            .collect();
        let mut scc_external_needed: HashSet<String> = HashSet::new();
        let mut eligible: Vec<(usize, lpm_common::PackageInstanceId, usize)> =
            Vec::with_capacity(scc.len());
        for &idx in scc {
            let orig_id = orig_entries[idx].1;
            let Some(&orig_idx) = idx_by_id.get(&orig_id) else {
                continue;
            };
            if source_deps.contains_key(&packages[orig_idx].source) {
                continue;
            }
            eligible.push((idx, orig_id, orig_idx));
            if let Some(needed) = needed_peer_names.get(&orig_id) {
                for name in needed {
                    if !scc_locals.contains(name.as_str()) {
                        scc_external_needed.insert(name.clone());
                    }
                }
            }
        }
        if eligible.is_empty() {
            return false;
        }

        // Compute one uniform `scc_is_shared` across all eligible members so a
        // mutual-peer cohort never mixes in-place and cloned instances.
        let scc_is_shared = parent_is_shared
            || eligible.iter().any(|&(idx, orig_id, orig_idx)| {
                let cur_id = current_entries[idx].1;
                let external_refs = ref_counts
                    .get(&orig_id)
                    .copied()
                    .unwrap_or(0)
                    .saturating_sub(usize::from(cur_id == orig_id));
                external_refs > 0
                    || packages[orig_idx]
                        .root_link_names
                        .as_ref()
                        .is_some_and(|n| !n.is_empty())
            });

        // Before allocating any cohort clones or mutating `scope`, verify that
        // at least one eligible member actually has a direct peer rebind OR an
        // actual dependency child specialization under `scope`. Conflict-free
        // mutual peer cohorts return immediately with zero duplicate clones.
        let mut needs_specialization = eligible.iter().any(|&(_, _, orig_idx)| {
            !compute_peer_rebinds(orig_idx, scope, resolve_cache, packages).is_empty()
        });
        if !needs_specialization {
            for &(_, _, orig_idx) in &eligible {
                let child_entries: Vec<(String, lpm_common::PackageInstanceId)> = {
                    let mut list: Vec<(String, lpm_common::PackageInstanceId)> = packages[orig_idx]
                        .dependency_targets
                        .iter()
                        .map(|(k, &v)| (k.clone(), v))
                        .collect();
                    list.sort_by(|a, b| a.0.cmp(&b.0));
                    list
                };
                if child_entries.is_empty() {
                    continue;
                }
                let mut probe_scope = scope.clone();
                for (clocal, cid) in &child_entries {
                    if let Some(&tidx) = idx_by_id.get(cid) {
                        let tp = &packages[tidx];
                        probe_scope.insert(
                            clocal.clone(),
                            (
                                tp.name.clone(),
                                tp.version.clone(),
                                *cid,
                                tp.wrapper_id_for_source(),
                            ),
                        );
                    }
                }
                for (_, orig_cid) in &child_entries {
                    if needed_peer_names
                        .get(orig_cid)
                        .is_none_or(HashSet::is_empty)
                    {
                        continue;
                    }
                    let (new_cid, child_mutated) = specialize_under_scope_iterative(
                        *orig_cid,
                        scc_is_shared,
                        folder_source,
                        &probe_scope,
                        source_deps,
                        resolve_cache,
                        packages,
                        idx_by_id,
                        ref_counts,
                        needed_peer_names,
                        memo,
                        created_any_clone,
                    );
                    if new_cid != *orig_cid || child_mutated {
                        needs_specialization = true;
                        break;
                    }
                }
                if needs_specialization {
                    break;
                }
            }
        }
        if !needs_specialization {
            return false;
        }

        let mut external_scope_key: Vec<(String, lpm_common::PackageInstanceId)> = scope
            .iter()
            .filter(|(local, _)| scc_external_needed.contains(*local))
            .map(|(local, (_, _, pid, _))| (local.clone(), *pid))
            .collect();
        external_scope_key.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        // Include the sorted `(local, orig_id)` signature of all eligible SCC
        // members in the cohort digest so two parents sharing `cyc-a` with
        // different `cyc-b` versions never collide on the same instance ID.
        let mut scc_member_sig: Vec<(&str, lpm_common::PackageInstanceId)> = eligible
            .iter()
            .map(|&(idx, orig_id, _)| (orig_entries[idx].0.as_str(), orig_id))
            .collect();
        scc_member_sig.sort_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(&b.1)));

        // Step 1: Allocate deterministic cohort IDs (or mark in-place) for all
        // eligible SCC members and publish them into `scope` together.
        struct CohortMember {
            slot_idx: usize,
            orig_idx: usize,
            cohort_id: lpm_common::PackageInstanceId,
            needs_wire: bool,
        }
        let mut members: Vec<CohortMember> = Vec::with_capacity(eligible.len());
        for &(idx, orig_id, orig_idx) in &eligible {
            let (cohort_id, needs_wire) = if !scc_is_shared {
                (orig_id, true)
            } else {
                use sha2::{Digest, Sha256};
                let mut hasher = Sha256::new();
                hasher.update(b"lpm-folder-sibling-peer-scc-ctx\0");
                hasher.update(orig_id.as_bytes());
                hasher.update(b"\0");
                hasher.update(folder_source.as_bytes());
                for &(mlocal, mid) in &scc_member_sig {
                    hasher.update(b"\0scc:");
                    hasher.update(mlocal.as_bytes());
                    hasher.update(b"=");
                    hasher.update(mid.as_bytes());
                }
                for (local, pid) in &external_scope_key {
                    hasher.update(b"\0ext:");
                    hasher.update(local.as_bytes());
                    hasher.update(b"=");
                    hasher.update(pid.as_bytes());
                }
                let digest = hasher.finalize();
                let mut bytes = [0u8; 32];
                bytes.copy_from_slice(&digest);
                let new_id = lpm_common::PackageInstanceId::derive_from_path_digest(
                    &packages[orig_idx].name,
                    &packages[orig_idx].version,
                    &packages[orig_idx].source,
                    bytes,
                );
                let newly_inserted = if let std::collections::hash_map::Entry::Vacant(vacant) =
                    idx_by_id.entry(new_id)
                {
                    let mut cloned = packages[orig_idx].clone();
                    cloned.instance_id = Some(new_id);
                    cloned.is_direct = false;
                    cloned.root_link_names = None;
                    let new_idx = packages.len();
                    packages.push(cloned);
                    vacant.insert(new_idx);
                    if let Some(needed) = needed_peer_names.get(&orig_id).cloned() {
                        needed_peer_names.insert(new_id, needed);
                    }
                    *created_any_clone = true;
                    true
                } else {
                    false
                };
                (new_id, newly_inserted)
            };
            members.push(CohortMember {
                slot_idx: idx,
                orig_idx,
                cohort_id,
                needs_wire,
            });
        }

        // Publish every member's cohort ID into `scope` before wiring so mutual
        // peers (`a <-> b`) bind directly to each other's cohort instance.
        for member in &members {
            let local = &orig_entries[member.slot_idx].0;
            if let Some(&cidx) = idx_by_id.get(&member.cohort_id) {
                let tp = &packages[cidx];
                scope.insert(
                    local.clone(),
                    (
                        tp.name.clone(),
                        tp.version.clone(),
                        member.cohort_id,
                        tp.wrapper_id_for_source(),
                    ),
                );
            }
        }

        // Step 2: Specialize any dependency children (updating `member_child_scope`
        // across bounded fixed-point passes so nested sibling chains converge) and
        // apply peer rebinds against the published cohort `scope`.
        let mut any_changed = false;
        for member in &members {
            if member.needs_wire {
                let child_entries: Vec<(String, lpm_common::PackageInstanceId)> = {
                    let mut list: Vec<(String, lpm_common::PackageInstanceId)> = packages
                        [member.orig_idx]
                        .dependency_targets
                        .iter()
                        .map(|(k, &v)| (k.clone(), v))
                        .collect();
                    list.sort_by(|a, b| a.0.cmp(&b.0));
                    list
                };
                let mut child_changes: Vec<(String, lpm_common::PackageInstanceId)> = Vec::new();
                if !child_entries.is_empty() {
                    let mut current_member_children = child_entries.clone();
                    let mut member_child_scope = scope.clone();
                    for (clocal, cid) in &child_entries {
                        if let Some(&tidx) = idx_by_id.get(cid) {
                            let tp = &packages[tidx];
                            member_child_scope.insert(
                                clocal.clone(),
                                (
                                    tp.name.clone(),
                                    tp.version.clone(),
                                    *cid,
                                    tp.wrapper_id_for_source(),
                                ),
                            );
                        }
                    }
                    let child_max_passes = child_entries.len().min(4) + 1;
                    for _ in 0..child_max_passes {
                        let mut pass_changed = false;
                        for (cidx, (clocal, orig_cid)) in child_entries.iter().enumerate() {
                            if needed_peer_names
                                .get(orig_cid)
                                .is_none_or(HashSet::is_empty)
                            {
                                continue;
                            }
                            let cur_cid = current_member_children[cidx].1;
                            let child_external_refs = ref_counts
                                .get(orig_cid)
                                .copied()
                                .unwrap_or(0)
                                .saturating_sub(usize::from(cur_cid == *orig_cid));
                            let child_shared = scc_is_shared || child_external_refs > 0;
                            let (new_cid, child_mutated) = specialize_under_scope_iterative(
                                *orig_cid,
                                child_shared,
                                folder_source,
                                &member_child_scope,
                                source_deps,
                                resolve_cache,
                                packages,
                                idx_by_id,
                                ref_counts,
                                needed_peer_names,
                                memo,
                                created_any_clone,
                            );
                            if new_cid != cur_cid {
                                current_member_children[cidx].1 = new_cid;
                                if let Some(&tidx) = idx_by_id.get(&new_cid) {
                                    let tp = &packages[tidx];
                                    member_child_scope.insert(
                                        clocal.clone(),
                                        (
                                            tp.name.clone(),
                                            tp.version.clone(),
                                            new_cid,
                                            tp.wrapper_id_for_source(),
                                        ),
                                    );
                                }
                                pass_changed = true;
                            } else if child_mutated {
                                pass_changed = true;
                            }
                        }
                        if !pass_changed {
                            break;
                        }
                    }
                    for ((clocal, orig_cid), (_, cur_cid)) in
                        child_entries.iter().zip(current_member_children.iter())
                    {
                        if cur_cid != orig_cid {
                            child_changes.push((clocal.clone(), *cur_cid));
                        }
                    }
                }
                let rebinds = compute_peer_rebinds(member.orig_idx, scope, resolve_cache, packages);
                let cohort_idx = idx_by_id[&member.cohort_id];
                if !scc_is_shared {
                    let pkg = &mut packages[cohort_idx];
                    for (child_local, new_child_id) in child_changes {
                        if let Some(old_child_id) =
                            pkg.dependency_targets.insert(child_local, new_child_id)
                            && let Some(c) = ref_counts.get_mut(&old_child_id)
                        {
                            *c = c.saturating_sub(1);
                        }
                        *ref_counts.entry(new_child_id).or_insert(0) += 1;
                        any_changed = true;
                    }
                    for (local_name, _, sib_ver, sib_id, sib_wrapper) in rebinds {
                        if let Some(edge) =
                            pkg.peers.iter_mut().find(|e| e.local_name == local_name)
                        {
                            edge.target_version = sib_ver;
                            edge.target_wrapper_id = sib_wrapper;
                        }
                        if let Some(old_peer_id) = pkg.peer_targets.insert(local_name, sib_id)
                            && let Some(c) = ref_counts.get_mut(&old_peer_id)
                        {
                            *c = c.saturating_sub(1);
                        }
                        *ref_counts.entry(sib_id).or_insert(0) += 1;
                        any_changed = true;
                    }
                } else {
                    let pkg = &mut packages[cohort_idx];
                    for (child_local, new_child_id) in child_changes {
                        pkg.dependency_targets.insert(child_local, new_child_id);
                    }
                    for (local_name, _, sib_ver, sib_id, sib_wrapper) in rebinds {
                        if let Some(edge) =
                            pkg.peers.iter_mut().find(|e| e.local_name == local_name)
                        {
                            edge.target_version = sib_ver;
                            edge.target_wrapper_id = sib_wrapper;
                        }
                        pkg.peer_targets.insert(local_name, sib_id);
                    }
                    for &tid in pkg
                        .dependency_targets
                        .values()
                        .chain(pkg.peer_targets.values())
                    {
                        *ref_counts.entry(tid).or_insert(0) += 1;
                    }
                }
            }
            if current_entries[member.slot_idx].1 != member.cohort_id {
                current_entries[member.slot_idx].1 = member.cohort_id;
                any_changed = true;
            }
        }
        any_changed
    }

    struct SpecializeFrame {
        dep_id: lpm_common::PackageInstanceId,
        this_is_shared: bool,
        scope: HashMap<String, ProviderEntry>,
        memo_key: ScopeMemoKey,
        orig_child_entries: Vec<(String, lpm_common::PackageInstanceId)>,
        current_children: Vec<(String, lpm_common::PackageInstanceId)>,
        child_sccs: Vec<Vec<usize>>,
        child_scope: HashMap<String, ProviderEntry>,
        pass: usize,
        max_passes: usize,
        next_scc_idx: usize,
        waiting_for_child_slot: Option<usize>,
        pass_changed: bool,
    }

    #[allow(clippy::too_many_arguments)]
    fn specialize_under_scope_iterative(
        root_dep_id: lpm_common::PackageInstanceId,
        root_parent_is_shared: bool,
        folder_source: &str,
        root_scope: &HashMap<String, ProviderEntry>,
        source_deps: &HashMap<String, Vec<SourceDep>>,
        resolve_cache: Option<
            &HashMap<lpm_resolver::CanonicalKey, Arc<lpm_resolver::CachedPackageInfo>>,
        >,
        packages: &mut Vec<InstallPackage>,
        idx_by_id: &mut HashMap<lpm_common::PackageInstanceId, usize>,
        ref_counts: &mut HashMap<lpm_common::PackageInstanceId, usize>,
        needed_peer_names: &mut HashMap<lpm_common::PackageInstanceId, HashSet<String>>,
        memo: &mut HashMap<ScopeMemoKey, lpm_common::PackageInstanceId>,
        created_any_clone: &mut bool,
    ) -> (lpm_common::PackageInstanceId, bool) {
        let mut active: HashSet<lpm_common::PackageInstanceId> = HashSet::new();
        let mut stack: Vec<SpecializeFrame> = Vec::new();
        let mut last_result: Option<(lpm_common::PackageInstanceId, bool)> = None;

        let make_frame =
            |dep_id: lpm_common::PackageInstanceId,
             parent_is_shared: bool,
             scope: &HashMap<String, ProviderEntry>,
             packages: &[InstallPackage],
             idx_by_id: &HashMap<lpm_common::PackageInstanceId, usize>,
             ref_counts: &HashMap<lpm_common::PackageInstanceId, usize>,
             needed_peer_names: &HashMap<lpm_common::PackageInstanceId, HashSet<String>>,
             memo: &HashMap<ScopeMemoKey, lpm_common::PackageInstanceId>,
             active: &mut HashSet<lpm_common::PackageInstanceId>|
             -> Result<SpecializeFrame, (lpm_common::PackageInstanceId, bool)> {
                // Fast-skip peer-free subtrees before allocating memo keys or
                // cloning scope maps.
                if needed_peer_names.get(&dep_id).is_none_or(HashSet::is_empty) {
                    return Err((dep_id, false));
                }
                let memo_key = relevant_scope_key(dep_id, scope, needed_peer_names);
                if let Some(&cached) = memo.get(&memo_key) {
                    return Err((cached, false));
                }
                if active.contains(&dep_id) {
                    return Err((dep_id, false));
                }
                let Some(&dep_idx) = idx_by_id.get(&dep_id) else {
                    return Err((dep_id, false));
                };
                // Never rewrite nested folder/local-copy nodes themselves; their
                // own outer folder pass handles their children with their own scope.
                if source_deps.contains_key(&packages[dep_idx].source) {
                    return Err((dep_id, false));
                }
                active.insert(dep_id);

                let this_is_shared = parent_is_shared
                    || ref_counts.get(&dep_id).copied().unwrap_or(0) > 1
                    || packages[dep_idx]
                        .root_link_names
                        .as_ref()
                        .is_some_and(|n| !n.is_empty());

                let mut orig_child_entries: Vec<(String, lpm_common::PackageInstanceId)> = packages
                    [dep_idx]
                    .dependency_targets
                    .iter()
                    .map(|(k, &v)| (k.clone(), v))
                    .collect();
                orig_child_entries.sort_by(|a, b| a.0.cmp(&b.0));

                let mut child_scope = scope.clone();
                for (local_name, target_id) in &orig_child_entries {
                    if let Some(&tidx) = idx_by_id.get(target_id) {
                        let tp = &packages[tidx];
                        child_scope.insert(
                            local_name.clone(),
                            (
                                tp.name.clone(),
                                tp.version.clone(),
                                *target_id,
                                tp.wrapper_id_for_source(),
                            ),
                        );
                    }
                }
                let child_sccs = order_folder_sibling_sccs(&orig_child_entries, needed_peer_names);
                let max_passes = orig_child_entries.len().clamp(1, 16);
                let current_children = orig_child_entries.clone();
                Ok(SpecializeFrame {
                    dep_id,
                    this_is_shared,
                    scope: scope.clone(),
                    memo_key,
                    orig_child_entries,
                    current_children,
                    child_sccs,
                    child_scope,
                    pass: 0,
                    max_passes,
                    next_scc_idx: 0,
                    waiting_for_child_slot: None,
                    pass_changed: false,
                })
            };

        match make_frame(
            root_dep_id,
            root_parent_is_shared,
            root_scope,
            packages,
            idx_by_id,
            ref_counts,
            needed_peer_names,
            memo,
            &mut active,
        ) {
            Ok(frame) => stack.push(frame),
            Err(res) => return res,
        }

        while let Some(frame) = stack.last_mut() {
            if let Some(slot_idx) = frame.waiting_for_child_slot.take() {
                if let Some((new_child_id, child_mutated)) = last_result.take() {
                    let (child_local, cur_child_id) = &mut frame.current_children[slot_idx];
                    if new_child_id != *cur_child_id {
                        *cur_child_id = new_child_id;
                        if let Some(&tidx) = idx_by_id.get(&new_child_id) {
                            let tp = &packages[tidx];
                            frame.child_scope.insert(
                                child_local.clone(),
                                (
                                    tp.name.clone(),
                                    tp.version.clone(),
                                    new_child_id,
                                    tp.wrapper_id_for_source(),
                                ),
                            );
                        }
                        frame.pass_changed = true;
                    } else if child_mutated {
                        frame.pass_changed = true;
                    }
                }
                frame.next_scc_idx += 1;
                continue;
            }

            if frame.next_scc_idx < frame.child_sccs.len() {
                let scc_idx = frame.next_scc_idx;
                if frame.child_sccs[scc_idx].len() == 1 {
                    let slot_idx = frame.child_sccs[scc_idx][0];
                    let orig_child_id = frame.orig_child_entries[slot_idx].1;
                    let cur_child_id = frame.current_children[slot_idx].1;
                    let external_refs = ref_counts
                        .get(&orig_child_id)
                        .copied()
                        .unwrap_or(0)
                        .saturating_sub(usize::from(cur_child_id == orig_child_id));
                    let child_parent_shared = frame.this_is_shared || external_refs > 0;
                    match make_frame(
                        orig_child_id,
                        child_parent_shared,
                        &frame.child_scope,
                        packages,
                        idx_by_id,
                        ref_counts,
                        needed_peer_names,
                        memo,
                        &mut active,
                    ) {
                        Ok(child_frame) => {
                            frame.waiting_for_child_slot = Some(slot_idx);
                            stack.push(child_frame);
                        }
                        Err((new_child_id, child_mutated)) => {
                            let (child_local, cur_child_id) = &mut frame.current_children[slot_idx];
                            if new_child_id != *cur_child_id {
                                *cur_child_id = new_child_id;
                                if let Some(&tidx) = idx_by_id.get(&new_child_id) {
                                    let tp = &packages[tidx];
                                    frame.child_scope.insert(
                                        child_local.clone(),
                                        (
                                            tp.name.clone(),
                                            tp.version.clone(),
                                            new_child_id,
                                            tp.wrapper_id_for_source(),
                                        ),
                                    );
                                }
                                frame.pass_changed = true;
                            } else if child_mutated {
                                frame.pass_changed = true;
                            }
                            frame.next_scc_idx += 1;
                        }
                    }
                } else {
                    let scc = frame.child_sccs[scc_idx].clone();
                    let changed = specialize_sibling_scc_cohort(
                        &scc,
                        &frame.orig_child_entries,
                        &mut frame.current_children,
                        frame.this_is_shared,
                        folder_source,
                        &mut frame.child_scope,
                        source_deps,
                        resolve_cache,
                        packages,
                        idx_by_id,
                        ref_counts,
                        needed_peer_names,
                        memo,
                        created_any_clone,
                    );
                    if changed {
                        frame.pass_changed = true;
                    }
                    frame.next_scc_idx += 1;
                }
                continue;
            }

            if frame.pass_changed && frame.pass + 1 < frame.max_passes {
                frame.pass += 1;
                frame.next_scc_idx = 0;
                frame.pass_changed = false;
                continue;
            }

            // All children converged for this frame: compute final child & peer
            // rebinds and either mutate in-place or emit a deterministic clone.
            let frame = stack.pop().expect("frame present");
            let dep_id = frame.dep_id;
            let Some(&dep_idx) = idx_by_id.get(&dep_id) else {
                active.remove(&dep_id);
                last_result = Some((dep_id, false));
                continue;
            };

            let mut child_changes: Vec<(String, lpm_common::PackageInstanceId)> = frame
                .orig_child_entries
                .iter()
                .zip(frame.current_children.iter())
                .filter(|((_, orig_id), (_, cur_id))| cur_id != orig_id)
                .map(|(_, (local, cur_id))| (local.clone(), *cur_id))
                .collect();

            let rebinds = compute_peer_rebinds(dep_idx, &frame.scope, resolve_cache, packages);

            if rebinds.is_empty() && child_changes.is_empty() {
                active.remove(&dep_id);
                memo.insert(frame.memo_key, dep_id);
                last_result = Some((dep_id, false));
                continue;
            }
            child_changes.sort_by(|a, b| a.0.cmp(&b.0));

            let (result_id, mutated_in_place) = if !frame.this_is_shared {
                let pkg = &mut packages[dep_idx];
                for (child_local, new_child_id) in child_changes {
                    if let Some(old_child_id) =
                        pkg.dependency_targets.insert(child_local, new_child_id)
                        && let Some(c) = ref_counts.get_mut(&old_child_id)
                    {
                        *c = c.saturating_sub(1);
                    }
                    *ref_counts.entry(new_child_id).or_insert(0) += 1;
                }
                for (local_name, _, sib_ver, sib_id, sib_wrapper) in rebinds {
                    if let Some(edge) = pkg.peers.iter_mut().find(|e| e.local_name == local_name) {
                        edge.target_version = sib_ver;
                        edge.target_wrapper_id = sib_wrapper;
                    }
                    if let Some(old_peer_id) = pkg.peer_targets.insert(local_name, sib_id)
                        && let Some(c) = ref_counts.get_mut(&old_peer_id)
                    {
                        *c = c.saturating_sub(1);
                    }
                    *ref_counts.entry(sib_id).or_insert(0) += 1;
                }
                (dep_id, true)
            } else {
                use sha2::{Digest, Sha256};
                let mut hasher = Sha256::new();
                hasher.update(b"lpm-folder-sibling-peer-ctx\0");
                hasher.update(dep_id.as_bytes());
                hasher.update(b"\0");
                hasher.update(folder_source.as_bytes());
                for (child_local, new_child_id) in &child_changes {
                    hasher.update(b"\0d:");
                    hasher.update(child_local.as_bytes());
                    hasher.update(b"=");
                    hasher.update(new_child_id.as_bytes());
                }
                for (local_name, _, _, sib_id, _) in &rebinds {
                    hasher.update(b"\0p:");
                    hasher.update(local_name.as_bytes());
                    hasher.update(b"=");
                    hasher.update(sib_id.as_bytes());
                }
                let digest = hasher.finalize();
                let mut bytes = [0u8; 32];
                bytes.copy_from_slice(&digest);
                let new_id = lpm_common::PackageInstanceId::derive_from_path_digest(
                    &packages[dep_idx].name,
                    &packages[dep_idx].version,
                    &packages[dep_idx].source,
                    bytes,
                );
                if let std::collections::hash_map::Entry::Vacant(vacant) = idx_by_id.entry(new_id) {
                    let mut cloned = packages[dep_idx].clone();
                    cloned.instance_id = Some(new_id);
                    cloned.is_direct = false;
                    cloned.root_link_names = None;
                    for (child_local, new_child_id) in child_changes {
                        cloned.dependency_targets.insert(child_local, new_child_id);
                    }
                    for (local_name, _, sib_ver, sib_id, sib_wrapper) in rebinds {
                        if let Some(edge) =
                            cloned.peers.iter_mut().find(|e| e.local_name == local_name)
                        {
                            edge.target_version = sib_ver;
                            edge.target_wrapper_id = sib_wrapper;
                        }
                        cloned.peer_targets.insert(local_name, sib_id);
                    }
                    for &tid in cloned
                        .dependency_targets
                        .values()
                        .chain(cloned.peer_targets.values())
                    {
                        *ref_counts.entry(tid).or_insert(0) += 1;
                    }
                    let idx = packages.len();
                    packages.push(cloned);
                    vacant.insert(idx);
                    if let Some(needed) = needed_peer_names.get(&dep_id).cloned() {
                        needed_peer_names.insert(new_id, needed);
                    }
                    *created_any_clone = true;
                }
                (new_id, false)
            };

            active.remove(&dep_id);
            memo.insert(frame.memo_key, result_id);
            last_result = Some((result_id, mutated_in_place));
        }

        last_result.unwrap_or((root_dep_id, false))
    }

    let mut created_any_clone = false;
    for folder_idx in folder_indices {
        let folder_source = packages[folder_idx].source.clone();
        let orig_dep_entries: Vec<(String, lpm_common::PackageInstanceId)> = {
            let mut entries: Vec<(String, lpm_common::PackageInstanceId)> = packages[folder_idx]
                .dependency_targets
                .iter()
                .map(|(k, &v)| (k.clone(), v))
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            entries
        };
        let mut current_dep_entries = orig_dep_entries.clone();
        let folder_sccs = order_folder_sibling_sccs(&orig_dep_entries, &needed_peer_names);
        let max_passes = orig_dep_entries.len().clamp(1, 16);
        let mut sibling_providers: HashMap<String, ProviderEntry> =
            HashMap::with_capacity(orig_dep_entries.len());
        for (local_name, target_id) in &orig_dep_entries {
            if let Some(&tidx) = idx_by_id.get(target_id) {
                let tp = &packages[tidx];
                sibling_providers.insert(
                    local_name.clone(),
                    (
                        tp.name.clone(),
                        tp.version.clone(),
                        *target_id,
                        tp.wrapper_id_for_source(),
                    ),
                );
            }
        }
        let mut memo: HashMap<ScopeMemoKey, lpm_common::PackageInstanceId> = HashMap::new();
        for _ in 0..max_passes {
            let mut any_folder_child_changed = false;
            for scc in &folder_sccs {
                if scc.len() == 1 {
                    let slot_idx = scc[0];
                    let (dep_local, orig_dep_id) = &orig_dep_entries[slot_idx];
                    let cur_dep_id = current_dep_entries[slot_idx].1;
                    // Preserve external references on Pass 1+: if `cur_dep_id`
                    // already moved to a clone, any remaining reference on
                    // `orig_dep_id` belongs to an external consumer (e.g. host).
                    let external_refs = ref_counts
                        .get(orig_dep_id)
                        .copied()
                        .unwrap_or(0)
                        .saturating_sub(usize::from(cur_dep_id == *orig_dep_id));
                    let root_parent_is_shared = external_refs > 0;
                    let (new_id, mutated_in_place) = specialize_under_scope_iterative(
                        *orig_dep_id,
                        root_parent_is_shared,
                        &folder_source,
                        &sibling_providers,
                        source_deps,
                        resolve_cache,
                        packages,
                        &mut idx_by_id,
                        &mut ref_counts,
                        &mut needed_peer_names,
                        &mut memo,
                        &mut created_any_clone,
                    );
                    if new_id != cur_dep_id {
                        current_dep_entries[slot_idx].1 = new_id;
                        packages[folder_idx]
                            .dependency_targets
                            .insert(dep_local.clone(), new_id);
                        if let Some(c) = ref_counts.get_mut(&cur_dep_id) {
                            *c = c.saturating_sub(1);
                        }
                        *ref_counts.entry(new_id).or_insert(0) += 1;
                        if let Some(&new_idx) = idx_by_id.get(&new_id) {
                            let tp = &packages[new_idx];
                            sibling_providers.insert(
                                dep_local.clone(),
                                (
                                    tp.name.clone(),
                                    tp.version.clone(),
                                    new_id,
                                    tp.wrapper_id_for_source(),
                                ),
                            );
                        }
                        any_folder_child_changed = true;
                    } else if mutated_in_place {
                        any_folder_child_changed = true;
                    }
                } else {
                    let prev_ids: Vec<lpm_common::PackageInstanceId> =
                        scc.iter().map(|&i| current_dep_entries[i].1).collect();
                    let changed = specialize_sibling_scc_cohort(
                        scc,
                        &orig_dep_entries,
                        &mut current_dep_entries,
                        false,
                        &folder_source,
                        &mut sibling_providers,
                        source_deps,
                        resolve_cache,
                        packages,
                        &mut idx_by_id,
                        &mut ref_counts,
                        &mut needed_peer_names,
                        &mut memo,
                        &mut created_any_clone,
                    );
                    for (&slot_idx, prev_id) in scc.iter().zip(prev_ids) {
                        let new_id = current_dep_entries[slot_idx].1;
                        if new_id != prev_id {
                            let dep_local = &orig_dep_entries[slot_idx].0;
                            packages[folder_idx]
                                .dependency_targets
                                .insert(dep_local.clone(), new_id);
                            if let Some(c) = ref_counts.get_mut(&prev_id) {
                                *c = c.saturating_sub(1);
                            }
                            *ref_counts.entry(new_id).or_insert(0) += 1;
                        }
                    }
                    if changed {
                        any_folder_child_changed = true;
                    }
                }
            }
            if !any_folder_child_changed {
                break;
            }
        }
    }

    // Compact any orphaned intermediate clones produced during multi-pass
    // sibling specialization so lockfile reachability validation always passes.
    if created_any_clone {
        let mut reachable: HashSet<lpm_common::PackageInstanceId> =
            HashSet::with_capacity(packages.len());
        let mut queue: std::collections::VecDeque<lpm_common::PackageInstanceId> =
            std::collections::VecDeque::new();
        for &fid in &folder_ids {
            if reachable.insert(fid) {
                queue.push_back(fid);
            }
        }
        for pkg in packages.iter() {
            let is_root_entry = pkg.is_direct
                || pkg
                    .root_link_names
                    .as_ref()
                    .is_some_and(|names| !names.is_empty());
            if is_root_entry
                && let Some(id) = pkg.instance_id
                && reachable.insert(id)
            {
                queue.push_back(id);
            }
        }
        while let Some(id) = queue.pop_front() {
            if let Some(&idx) = idx_by_id.get(&id) {
                for &tid in packages[idx]
                    .dependency_targets
                    .values()
                    .chain(packages[idx].peer_targets.values())
                {
                    if reachable.insert(tid) {
                        queue.push_back(tid);
                    }
                }
            }
        }
        packages.retain(|pkg| pkg.instance_id.is_none_or(|id| reachable.contains(&id)));
    }
}

fn select_local_source_registry_root(
    registry_roots: &HashMap<String, Vec<(String, String, lpm_common::PackageInstanceId)>>,
    local_name: &str,
    target_name: &str,
    consumer_name: &str,
    consumer_version: &str,
) -> Result<Option<(String, lpm_common::PackageInstanceId)>, LpmError> {
    let Some(candidates) = registry_roots.get(local_name) else {
        return Ok(None);
    };
    let mut matching = candidates
        .iter()
        .filter(|(name, _, _)| name == target_name)
        .map(|(_, version, instance_id)| (version.clone(), *instance_id))
        .collect::<Vec<_>>();
    matching.sort_unstable();
    matching.dedup();
    match matching.as_slice() {
        [] => Ok(None),
        [selection] => Ok(Some(selection.clone())),
        _ => Err(LpmError::DependencySource(format!(
            "local source {consumer_name}@{consumer_version} dependency slot {local_name:?} has multiple exact root selections for {target_name:?}"
        ))),
    }
}

fn unique_registry_instance(
    registry_instances: &HashMap<String, HashMap<String, Vec<lpm_common::PackageInstanceId>>>,
    name: &str,
    version: &str,
    consumer_name: &str,
    consumer_version: &str,
    local_name: &str,
) -> Result<lpm_common::PackageInstanceId, LpmError> {
    let instances = registry_instances
        .get(name)
        .and_then(|versions| versions.get(version))
        .map_or(&[][..], Vec::as_slice);
    match instances {
        [instance_id] => Ok(*instance_id),
        [] => Err(LpmError::Internal(format!(
            "local source {consumer_name}@{consumer_version} dependency slot {local_name:?} references missing registry target {name}@{version}"
        ))),
        _ => Err(LpmError::DependencySource(format!(
            "local source {consumer_name}@{consumer_version} dependency slot {local_name:?} matches {} instances of {name}@{version}; exact target identity is required",
            instances.len()
        ))),
    }
}

fn select_local_source_peer_root(
    peer_roots: &HashMap<String, Vec<SourcePeerProvider>>,
    local_name: &str,
    target_name: &str,
    target_version: &str,
    consumer_name: &str,
    consumer_version: &str,
) -> Result<Option<SourcePeerProvider>, LpmError> {
    let Some(candidates) = peer_roots.get(local_name) else {
        return Ok(None);
    };
    let mut matching = candidates
        .iter()
        .filter(|provider| provider.name == target_name && provider.version == target_version)
        .cloned()
        .collect::<Vec<_>>();
    matching.sort_unstable();
    matching.dedup();
    match matching.as_slice() {
        [] => Ok(None),
        [selection] => Ok(Some(selection.clone())),
        _ => Err(LpmError::DependencySource(format!(
            "local source {consumer_name}@{consumer_version} peer slot {local_name:?} has multiple exact root selections for {target_name}@{target_version}"
        ))),
    }
}

fn unique_source_peer_provider(
    peer_providers: &HashMap<String, HashMap<String, Vec<SourcePeerProvider>>>,
    name: &str,
    version: &str,
    consumer_name: &str,
    consumer_version: &str,
    local_name: &str,
) -> Result<SourcePeerProvider, LpmError> {
    let providers = peer_providers
        .get(name)
        .and_then(|versions| versions.get(version))
        .map_or(&[][..], Vec::as_slice);
    match providers {
        [provider] => Ok(provider.clone()),
        [] => Err(LpmError::Internal(format!(
            "local source {consumer_name}@{consumer_version} peer slot {local_name:?} references missing target {name}@{version}"
        ))),
        _ => Err(LpmError::DependencySource(format!(
            "local source {consumer_name}@{consumer_version} peer slot {local_name:?} matches {} instances of {name}@{version}; exact target identity is required",
            providers.len()
        ))),
    }
}

fn apply_local_source_optionality(
    packages: &mut [InstallPackage],
    source_deps: &HashMap<String, Vec<SourceDep>>,
) {
    let local_sources = all_local_sources(source_deps);
    let required_sources = required_local_sources(packages, source_deps);
    for package in packages {
        if local_sources.contains(package.source.as_str()) {
            package.optional = !required_sources.contains(package.source.as_str());
        }
    }
}

fn mark_direct_root_optionality(
    packages: &mut [InstallPackage],
    optional_root_names: &HashSet<String>,
) {
    for package in packages.iter_mut().filter(|package| package.is_direct) {
        let Some(root_link_names) = package.root_link_names.as_ref() else {
            continue;
        };
        package.optional = !root_link_names.is_empty()
            && root_link_names
                .iter()
                .all(|name| optional_root_names.contains(name));
    }
}

fn all_local_sources(source_deps: &HashMap<String, Vec<SourceDep>>) -> HashSet<&str> {
    let mut local_sources: HashSet<&str> = HashSet::with_capacity(source_deps.len() * 2);
    for (source, specs) in source_deps {
        local_sources.insert(source);
        for spec in specs {
            if let Some(target_source) = spec.target_source.as_deref() {
                local_sources.insert(target_source);
            }
        }
    }
    local_sources
}

fn required_local_sources<'a>(
    packages: &[InstallPackage],
    source_deps: &'a HashMap<String, Vec<SourceDep>>,
) -> HashSet<&'a str> {
    let local_sources = all_local_sources(source_deps);
    let mut required_sources: HashSet<&str> = HashSet::with_capacity(local_sources.len());
    let mut queue = VecDeque::with_capacity(local_sources.len());
    for package in packages.iter() {
        if !package.is_direct || package.optional {
            continue;
        }
        let Some(&source) = local_sources.get(package.source.as_str()) else {
            continue;
        };
        if required_sources.insert(source) {
            queue.push_back(source);
        }
    }

    while let Some(source) = queue.pop_front() {
        let Some(specs) = source_deps.get(source) else {
            continue;
        };
        for spec in specs {
            if spec.optional || matches!(spec.role, SourceDepRole::Peer) {
                continue;
            }
            let Some(target_source) = spec.target_source.as_deref() else {
                continue;
            };
            let Some(&target_source) = local_sources.get(target_source) else {
                continue;
            };
            if required_sources.insert(target_source) {
                queue.push_back(target_source);
            }
        }
    }
    required_sources
}

/// Which roots the expansion promoted from local sources' dependencies
/// (registry ranges, and Git sources, which the consumer fetches as its
/// own) only optional edges reach, and which a required edge reaches.
pub(super) fn registry_root_optionality(
    packages: &[InstallPackage],
    source_deps: &HashMap<String, Vec<SourceDep>>,
) -> RegistryRootOptionality {
    let required_sources = required_local_sources(packages, source_deps);
    let mut optionality = RegistryRootOptionality::default();
    for (source, specs) in source_deps {
        let parent_required = required_sources.contains(source.as_str());
        for spec in specs {
            if !matches!(spec.kind, DepKind::Registry | DepKind::Git)
                || matches!(spec.role, SourceDepRole::Peer)
            {
                continue;
            }
            if parent_required && !spec.optional {
                optionality.required.insert(
                    spec.registry_root
                        .as_ref()
                        .unwrap_or(&spec.local_name)
                        .clone(),
                );
            } else {
                optionality.optional.insert(
                    spec.registry_root
                        .as_ref()
                        .unwrap_or(&spec.local_name)
                        .clone(),
                );
            }
        }
    }
    optionality
}

pub(super) fn merge_optional_registry_roots(
    dependency_names_before_expansion: &HashSet<String>,
    inherited_optional: &HashSet<String>,
    source_optionality: RegistryRootOptionality,
) -> HashSet<String> {
    let mut optional = inherited_optional.clone();
    optional.extend(source_optionality.optional);
    for name in source_optionality.required {
        optional.remove(&name);
    }
    for name in dependency_names_before_expansion {
        if !inherited_optional.contains(name) {
            optional.remove(name);
        }
    }
    optional
}

#[cfg(test)]
mod routing_tests {
    use super::*;

    #[test]
    fn preloaded_install_route_table_is_reused_after_the_npmrc_changes() {
        let project = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"route-reuse","version":"1.0.0"}"#,
        )
        .expect("write package manifest");
        std::fs::write(
            project.path().join(".npmrc"),
            "registry=https://original.example/\n",
        )
        .expect("write npmrc");
        let client = RegistryClient::new();
        let route_table =
            load_install_route_table(project.path(), &client).expect("load route table once");
        std::fs::write(
            project.path().join(".npmrc"),
            "strict-npmrc=true\nunknown-setting=true\n",
        )
        .expect("replace npmrc after preflight");

        let context = prepare_install_routing_context(
            project.path(),
            &HashMap::from([("package-a".to_string(), "^1.0.0".to_string())]),
            &client,
            "route-reuse",
            true,
            true,
            Some(route_table),
        )
        .expect("pipeline must reuse the command-scoped route table");

        match context.route_table.route_for_package("package-a") {
            UpstreamRoute::Custom { target, .. } => {
                assert_eq!(target.base_url.as_ref(), "https://original.example");
            }
            route => panic!("expected the preloaded custom route, got {route:?}"),
        }
    }

    #[test]
    fn load_install_route_table_authorizes_project_lpm_token_for_active_registry_flag() {
        let project = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"registry-flag-trust","version":"1.0.0"}"#,
        )
        .expect("write package manifest");
        std::fs::write(
            project.path().join(".npmrc"),
            "//staging.lpm.example/api/registry/:_authToken=${LPM_TOKEN?}\n",
        )
        .expect("write npmrc");

        let matching_client = RegistryClient::new().with_base_url("https://staging.lpm.example");
        let route_table = load_install_route_table(project.path(), &matching_client)
            .expect("active --registry base_url must authorize project LPM_TOKEN scope");
        assert!(
            route_table.npmrc_warnings().is_empty(),
            "optional unset LPM_TOKEN? should not emit warnings: {:?}",
            route_table.npmrc_warnings()
        );

        let mismatched_client = RegistryClient::new().with_base_url("https://other.lpm.example");
        let err = load_install_route_table(project.path(), &mismatched_client)
            .expect_err("unrelated --registry base_url must not authorize staging.lpm.example");
        assert!(
            err.to_string().contains("untrusted registry scope"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn recursive_metadata_sharing_remains_enabled_for_unused_npm_auth() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let package = "shared-route-package";
        Mock::given(method("GET"))
            .and(path(format!("/{package}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": package,
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": {
                        "name": package,
                        "version": "1.0.0",
                        "dist": {
                            "tarball": "https://example.invalid/shared-route-package.tgz",
                            "integrity": "sha512-test"
                        }
                    }
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let shared_client = RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(None)
            .clone_with_metadata_memory_cache();
        let registry_origin = server.uri().trim_start_matches("http://").to_owned();
        let npmrc = lpm_registry::NpmrcConfig::parse(
            &format!("//{registry_origin}/:_authToken=test-token"),
            "test",
            &|_| None,
        );
        let route_table =
            RouteTable::new(lpm_registry::RouteMode::Direct, npmrc).expect("valid route table");
        assert!(route_table.supports_workspace_fetch_sharing());

        let coordinator = Arc::new(workspace_resolution::WorkspaceResolutionCoordinator::new(
            1, 1,
        ));
        workspace_resolution::scope(coordinator, 0, async {
            let first =
                configure_install_client_for_routing(&shared_client, &route_table, &[], true)?;
            let second =
                configure_install_client_for_routing(&shared_client, &route_table, &[], true)?;
            assert_eq!(first.get_npm_metadata_direct(package).await?.name, package);
            assert_eq!(second.get_npm_metadata_direct(package).await?.name, package);
            Ok::<(), LpmError>(())
        })
        .await
        .expect("shared metadata requests");
    }

    #[tokio::test]
    async fn matching_custom_registry_and_tls_workspace_members_share_http_pool_and_partitioned_metadata_cache()
     {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let package = "enterprise-shared-pkg";
        Mock::given(method("GET"))
            .and(path(format!("/{package}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": package,
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": {
                        "name": package,
                        "version": "1.0.0",
                        "dist": {
                            "tarball": format!("{}/{package}/-/{package}-1.0.0.tgz", server.uri()),
                            "integrity": "sha512-test"
                        }
                    }
                }
            })))
            .expect(2)
            .mount(&server)
            .await;

        let shared_client = RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(None)
            .clone_with_metadata_memory_cache();
        let registry_origin = server.uri().trim_start_matches("http://").to_owned();
        let npmrc_a = lpm_registry::NpmrcConfig::parse(
            &format!(
                "registry={}/\n//{registry_origin}/:_authToken=token-a\nstrict-ssl=false\n",
                server.uri()
            ),
            "test",
            &|_| None,
        );
        let route_a =
            RouteTable::new(lpm_registry::RouteMode::Direct, npmrc_a).expect("valid route table a");
        let npmrc_b = lpm_registry::NpmrcConfig::parse(
            &format!(
                "registry={}/\n//{registry_origin}/:_authToken=token-b\nstrict-ssl=false\n",
                server.uri()
            ),
            "test",
            &|_| None,
        );
        let route_b =
            RouteTable::new(lpm_registry::RouteMode::Direct, npmrc_b).expect("valid route table b");

        let coordinator = Arc::new(workspace_resolution::WorkspaceResolutionCoordinator::new(
            1, 1,
        ));
        workspace_resolution::scope(coordinator, 0, async {
            let member_a1 =
                configure_install_client_for_routing(&shared_client, &route_a, &[], true)?;
            let member_a2 =
                configure_install_client_for_routing(&shared_client, &route_a, &[], true)?;
            let member_b =
                configure_install_client_for_routing(&shared_client, &route_b, &[], true)?;

            assert!(
                std::ptr::eq(
                    member_a1.http().for_url_no_build(&server.uri()),
                    member_a2.http().for_url_no_build(&server.uri()),
                ),
                "matching custom registry + TLS members must share the same HttpClients pool"
            );
            assert!(
                !std::ptr::eq(
                    member_a1.http().for_url_no_build(&server.uri()),
                    member_b.http().for_url_no_build(&server.uri()),
                ),
                "members with different credentials must stay on isolated HttpClients pools"
            );

            // First member in group A fetches once; second member in group A hits
            // the group's partitioned metadata memory cache; group B fetches independently.
            let route_pkg_a = route_a.route_for_package(package);
            let route_pkg_b = route_b.route_for_package(package);
            assert_eq!(
                member_a1
                    .get_npm_metadata_routed(package, route_pkg_a.clone())
                    .await?
                    .name,
                package
            );
            assert_eq!(
                member_a2
                    .get_npm_metadata_routed(package, route_pkg_a)
                    .await?
                    .name,
                package
            );
            assert_eq!(
                member_b
                    .get_npm_metadata_routed(package, route_pkg_b)
                    .await?
                    .name,
                package
            );
            Ok::<(), LpmError>(())
        })
        .await
        .expect("partitioned custom-route metadata sharing");
    }

    #[tokio::test]
    async fn additive_node_extra_ca_certs_workspace_members_retain_ca_and_share_http_pool() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        const TEST_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBkjCCATegAwIBAgIUNbOM1jHkETbsaRWLvT4rL2qHMU0wCgYIKoZIzj0EAwIw
HjEcMBoGA1UEAwwTbHBtLXRlc3QtY2EuaW52YWxpZDAeFw0yNjEyMzAxNTIxMzJa
Fw0zNjEyMjcxNTIxMzJaMB4xHDAaBgNVBAMME2xwbS10ZXN0LWNhLmludmFsaWQw
WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASjTKv+p0Q6yyhKFhyaK0RUcQ0XdZS3
w8ArkVg8H22PZ3SQfMcxnSuW55Tk45XK+TINeOuF/vp26pssNqjCA1Pqo1MwUTAd
BgNVHQ4EFgQUEScI3MeNpnz58o9kgK22mEnP7aQwHwYDVR0jBBgwFoAUEScI3MeN
pnz58o9kgK22mEnP7aQwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNJADBG
AiEApfQI0lrOyO/Zrr2zEKIp10/cOGU0hNJV1XWfLfCMOEcCIQDiDVp2KHSulLBp
ravM1c/NwNMkjR9YZZSEtSsxmtvGKA==
-----END CERTIFICATE-----
";

        let server = MockServer::start().await;
        let package = "additive-ca-shared-pkg";
        Mock::given(method("GET"))
            .and(path(format!("/{package}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": package,
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": {
                        "name": package,
                        "version": "1.0.0",
                        "dist": {
                            "tarball": format!("{}/{package}/-/{package}-1.0.0.tgz", server.uri()),
                            "integrity": "sha512-test"
                        }
                    }
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let shared_client = RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(None)
            .clone_with_metadata_memory_cache();
        let mut npmrc = lpm_registry::NpmrcConfig::default();
        npmrc.tls.additive_roots.push(lpm_registry::TaggedRoot {
            pem_bytes: Arc::new(TEST_CA_PEM.as_bytes().to_vec()),
            source: "NODE_EXTRA_CA_CERTS (/tmp/test-ca.pem)".to_string(),
            line: 1,
        });
        npmrc.finalize();
        let route_table =
            RouteTable::new(lpm_registry::RouteMode::Direct, npmrc).expect("valid route table");
        assert!(
            !route_table.supports_workspace_fetch_sharing(),
            "additive NODE_EXTRA_CA_CERTS must route through workspace_resolution::shared_route_client_for so TLS roots are attached"
        );

        let coordinator = Arc::new(workspace_resolution::WorkspaceResolutionCoordinator::new(
            1, 1,
        ));
        workspace_resolution::scope(coordinator, 0, async {
            let member_1 =
                configure_install_client_for_routing(&shared_client, &route_table, &[], true)?;
            let member_2 =
                configure_install_client_for_routing(&shared_client, &route_table, &[], true)?;

            assert_eq!(
                member_1.render_effective_tls_summary().as_deref(),
                Some("TLS overrides active: 1 extra root certificate"),
                "workspace member client must retain NODE_EXTRA_CA_CERTS root"
            );
            assert!(
                std::ptr::eq(
                    member_1.http().for_url_no_build(&server.uri()),
                    member_2.http().for_url_no_build(&server.uri()),
                ),
                "sibling workspace members with matching NODE_EXTRA_CA_CERTS must share the HttpClients pool"
            );

            let route = route_table.route_for_package(package);
            assert_eq!(
                member_1
                    .get_npm_metadata_routed(package, route.clone())
                    .await?
                    .name,
                package
            );
            assert_eq!(
                member_2.get_npm_metadata_routed(package, route).await?.name,
                package
            );
            Ok::<(), LpmError>(())
        })
        .await
        .expect("workspace additive CA routing");
    }
}
