use lpm_linker::{LinkResult, MaterializedPackage};

use super::*;
use crate::unshared_packages::UnsharedPackages;

#[derive(Debug, Clone)]
pub(super) struct LinkDependencyTarget {
    pub(super) name: String,
    pub(super) version: String,
    pub(super) wrapper_id: String,
}

pub(super) fn looks_like_source_dependency_key(value: &str) -> bool {
    matches!(value.as_bytes(), [b'f' | b'l' | b't' | b'g', b'-', ..])
}

pub(super) fn source_dependency_index(
    packages: &[InstallPackage],
) -> HashMap<String, LinkDependencyTarget> {
    let mut index = HashMap::with_capacity(packages.len());
    for package in packages {
        if let Some(wrapper_id) = package.wrapper_id_for_source() {
            index
                .entry(wrapper_id.clone())
                .or_insert(LinkDependencyTarget {
                    name: package.name.clone(),
                    version: package.version.clone(),
                    wrapper_id,
                });
        }
    }
    index
}

pub(super) fn link_dependencies_for_package(
    package: &InstallPackage,
    source_index: &HashMap<String, LinkDependencyTarget>,
) -> Result<Vec<lpm_linker::LinkDependency>, LpmError> {
    let mut deps = Vec::with_capacity(package.dependencies.len());
    for (local, value) in &package.dependencies {
        if let Some(target) = source_index.get(value) {
            deps.push(lpm_linker::LinkDependency::new(
                local.clone(),
                target.name.clone(),
                target.version.clone(),
                Some(target.wrapper_id.clone()),
            ));
            continue;
        }
        if looks_like_source_dependency_key(value) {
            return Err(LpmError::Internal(format!(
                "source dependency edge {local}@{value} of {}@{} has no matching package identity",
                package.name, package.version
            )));
        }
        let target_name = package
            .aliases
            .get(local)
            .cloned()
            .unwrap_or_else(|| local.clone());
        deps.push(lpm_linker::LinkDependency::new(
            local.clone(),
            target_name,
            value.clone(),
            None,
        ));
    }
    Ok(deps)
}

pub(super) fn link_target_lookup_key(name: &str, version: &str) -> String {
    let mut k = String::with_capacity(name.len() + 1 + version.len());
    k.push_str(name);
    k.push('\x00');
    k.push_str(version);
    k
}

/// The identity of the store entry for a local folder `target`: a copy of
/// the folder's files and a link to the folder get different identities, so
/// one never stands in for the other.
pub(super) fn local_source_sri_for_target(target: &LinkTarget) -> String {
    let domain = match target.materialization {
        lpm_linker::Materialization::LinkedDirectory => LINKED_DIRECTORY_DOMAIN,
        lpm_linker::Materialization::DirectorySource | lpm_linker::Materialization::CasBacked => {
            LOCAL_SOURCE_DOMAIN
        }
    };
    local_directory_sri(
        domain,
        &target.name,
        &target.version,
        target.wrapper_id.as_deref(),
        &target.store_path,
    )
}

/// Refreshes the store object of every target linked from a copy of a local
/// folder from the folder's files as they are now, sharing each population
/// with the other targets of a recursive install. A refresh of injected
/// copies makes only its member's copies again and links every other copy
/// as the store holds it. Returns how many populations this install
/// performed.
pub(super) async fn populate_local_folder_objects(
    project_dir: &Path,
    link_targets: &[Arc<LinkTarget>],
    store_v2: &Arc<lpm_store::v2::Store>,
) -> Result<u64, LpmError> {
    let coordinator = super::workspace_materialization::current();
    let refresh = super::replay::refresh_replay();
    let mut performed = 0u64;
    for target in link_targets.iter().filter(|target| {
        matches!(
            target.materialization,
            lpm_linker::Materialization::DirectorySource
        )
    }) {
        let sri = local_source_sri_for_target(target);
        let held = match refresh.as_ref() {
            Some(refresh)
                if !refresh.copies_again(
                    &crate::workspace_discovery_cache::canonicalize_or_original(&target.store_path),
                ) =>
            {
                let store = Arc::clone(store_v2);
                let sri = sri.clone();
                tokio::task::spawn_blocking(move || store.existing_local_source_object(&sri))
                    .await
                    .map_err(|error| {
                        LpmError::Internal(format!(
                            "virtual-store local-source task panicked: {error}"
                        ))
                    })??
            }
            _ => None,
        };
        let population = if let Some(held) = held {
            held
        } else if let Some(coordinator) = coordinator.as_ref() {
            let population = coordinator
                .populate_local_source(target.store_path.clone(), sri, Arc::clone(store_v2))
                .await?;
            performed += u64::from(population.performed);
            population.value
        } else {
            let store = Arc::clone(store_v2);
            let source = target.store_path.clone();
            let population = tokio::task::spawn_blocking(move || {
                store.populate_local_source_object(&source, &sri)
            })
            .await
            .map_err(|error| {
                LpmError::Internal(format!("virtual-store local-source task panicked: {error}"))
            })??;
            performed += 1;
            population
        };
        crate::install_state::note_copied_local_folder(
            project_dir,
            &target.store_path,
            population.fingerprint,
        );
    }
    Ok(performed)
}

const LOCAL_SOURCE_DOMAIN: &str = "lpm-v2-local-source";
const LINKED_DIRECTORY_DOMAIN: &str = "lpm-v2-linked-directory";

/// The identity of the store object copied from the local folder
/// `store_path`.
pub(super) fn local_source_sri(
    name: &str,
    version: &str,
    wrapper_id: Option<&str>,
    store_path: &Path,
) -> String {
    local_directory_sri(LOCAL_SOURCE_DOMAIN, name, version, wrapper_id, store_path)
}

fn local_directory_sri(
    domain: &str,
    name: &str,
    version: &str,
    wrapper_id: Option<&str>,
    store_path: &Path,
) -> String {
    // The path goes in as the platform wrote it: its display form would give
    // two directories one identity when their names differ only in bytes
    // that aren't valid UTF-8.
    let mut seed = format!(
        "{domain}\0{}\0{}\0{}\0",
        name,
        version,
        wrapper_id.unwrap_or(""),
    )
    .into_bytes();
    seed.extend_from_slice(store_path.as_os_str().as_encoded_bytes());
    lpm_store::compute_sri_hash(&seed)
}

/// Whether every package unpacked from the store already carries the
/// integrity its object is stored under. A fetch stores an object under the
/// sha512 it computes and records that for the package, and a store key
/// covers each package's source, so a link plan made from a declared sha1 or
/// sha256 would name other entries than the links after the fetch look for.
pub(super) fn stored_integrities_known(
    packages: &[InstallPackage],
    link_targets: &[Arc<LinkTarget>],
) -> bool {
    packages.iter().zip(link_targets).all(|(package, target)| {
        target.materialization.is_local_directory()
            || package
                .integrity
                .as_deref()
                .is_some_and(names_stored_object)
    })
}

/// Whether `sri` is the one a fetched package's object is stored under.
pub(super) fn names_stored_object(sri: &str) -> bool {
    let mut scratch = [0u8; 64];
    lpm_common::integrity::Integrity::decode_into(sri, &mut scratch)
        .is_some_and(|(algorithm, _)| algorithm == lpm_common::integrity::HashAlgorithm::Sha512)
}

/// The integrity the store keeps a package's object under, by package
/// key, for each package pinned by an integrity that names no object
/// itself and that an earlier fetch checked against the object's bytes. A
/// lockfile that can't take the sha512 keeps such a pin: a frozen one, or
/// a row whose registry signature covers it.
pub(super) fn checked_pins_in_store(
    packages: &[InstallPackage],
    store: &lpm_store::v2::Store,
) -> HashMap<String, String> {
    let mut stored = HashMap::new();
    let mut asked = HashSet::new();
    for package in packages {
        let Some(pin) = package.integrity.as_deref() else {
            continue;
        };
        if names_stored_object(pin) {
            continue;
        }
        let key = install_pkg_key(package);
        if asked.contains(&key) {
            continue;
        }
        if let Some(object) = store.checked_pin(&package.name, &package.version, pin) {
            stored.insert(key.clone(), object);
        }
        asked.insert(key);
    }
    stored
}

/// Which of a project's packages have a link entry of its own.
pub(super) struct ProjectScopes<'a> {
    unshared: UnsharedPackages,
    /// The other names packages are installed under by those that depend on
    /// them.
    aliases: HashMap<lpm_common::PackageInstanceId, Vec<&'a str>>,
}

impl<'a> ProjectScopes<'a> {
    pub(super) fn new(project_dir: &Path, packages: &'a [InstallPackage]) -> Self {
        let mut aliases: HashMap<_, Vec<&str>> = HashMap::new();
        for package in packages {
            for alias in package.aliases.keys() {
                let target = package
                    .dependency_targets
                    .get(alias)
                    .or_else(|| package.peer_targets.get(alias));
                if let Some(target) = target {
                    aliases.entry(*target).or_default().push(alias);
                }
            }
            for peer in &package.peers {
                if peer.local_name != peer.target_name
                    && let Some(target) = package.peer_targets.get(&peer.local_name)
                {
                    aliases
                        .entry(*target)
                        .or_default()
                        .push(peer.local_name.as_str());
                }
            }
        }
        Self {
            unshared: UnsharedPackages::for_project(project_dir),
            aliases,
        }
    }

    /// The project that owns a package's link entry, or `None` for a package
    /// whose entry is shared. A local folder's entry is the project's already.
    pub(super) fn scope(
        &self,
        instance_id: &lpm_common::PackageInstanceId,
        target: &LinkTarget,
    ) -> Result<Option<Arc<str>>, LpmError> {
        if target.materialization != lpm_linker::Materialization::CasBacked {
            return Ok(None);
        }
        let from_root = target.root_link_names.iter().flatten().map(String::as_str);
        let from_dependents = self.aliases.get(instance_id).into_iter().flatten().copied();
        self.unshared.scope(
            std::iter::once(target.name.as_str())
                .chain(from_root)
                .chain(from_dependents),
        )
    }

    /// The project that owns the link entries of packages with install scripts,
    /// or `None` when it links into a store of its own.
    fn script_scope(&self, project_dir: &Path) -> Result<Option<Arc<str>>, LpmError> {
        if !links_into_global_store(project_dir)? {
            return Ok(None);
        }
        register_for_cache_prune(project_dir)?;
        self.unshared.owner_id().map(Some)
    }

    /// Read-only variant of [`Self::scope`] for speculative background prefetch:
    /// returns `None` instead of mutating `copy-owners.json` when an unshared
    /// package has no previously claimed owner id.
    pub(super) fn scope_if_claimed(
        &self,
        instance_id: &lpm_common::PackageInstanceId,
        target: &LinkTarget,
    ) -> Option<Option<Arc<str>>> {
        if target.materialization != lpm_linker::Materialization::CasBacked {
            return Some(None);
        }
        let from_root = target.root_link_names.iter().flatten().map(String::as_str);
        let from_dependents = self.aliases.get(instance_id).into_iter().flatten().copied();
        self.unshared.scope_if_claimed(
            std::iter::once(target.name.as_str())
                .chain(from_root)
                .chain(from_dependents),
        )
    }

    pub(super) fn writes_beside_only(
        &self,
        instance_id: &lpm_common::PackageInstanceId,
        target: &LinkTarget,
    ) -> bool {
        if target.materialization != lpm_linker::Materialization::CasBacked {
            return false;
        }
        let from_root = target.root_link_names.iter().flatten().map(String::as_str);
        let from_dependents = self.aliases.get(instance_id).into_iter().flatten().copied();
        self.unshared.writes_beside_only(
            target.name.as_str(),
            std::iter::once(target.name.as_str())
                .chain(from_root)
                .chain(from_dependents),
        )
    }
}

/// Make the project, and the workspace around it, known to `lpm cache prune`
/// before it links to packages in the global store. The install holds the store
/// lock while it links, so a prune that waits for it then counts the project.
fn register_for_cache_prune(project_dir: &Path) -> Result<(), LpmError> {
    static REGISTERED: std::sync::Mutex<BTreeSet<PathBuf>> = std::sync::Mutex::new(BTreeSet::new());
    let mut registered = REGISTERED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if registered.contains(project_dir) {
        return Ok(());
    }
    let mut importers = vec![project_dir.to_path_buf()];
    if let Ok(Some(workspace)) = crate::workspace_discovery_cache::discover_workspace(project_dir) {
        importers.push(workspace.root.clone());
        importers.extend(workspace.members.iter().map(|member| member.path.clone()));
    }
    importers.retain(|dir| dir.is_dir());
    importers.sort_unstable();
    importers.dedup();
    let dirs: Vec<&Path> = importers.iter().map(PathBuf::as_path).collect();
    match lpm_common::known_projects::register_many(
        &lpm_common::LpmRoot::from_env()?.known_projects(),
        &dirs,
    ) {
        Ok(_) => {}
        // Nothing prunes a store that can't be written to.
        Err(LpmError::Io(error)) if error.kind() == std::io::ErrorKind::ReadOnlyFilesystem => {}
        Err(error) => {
            return Err(LpmError::Store(format!(
                "failed to record this project for `lpm cache prune`, which would delete its packages: {error}"
            )));
        }
    }
    registered.extend(importers);
    Ok(())
}

/// Whether the project's virtual-store layouts link into the global store.
pub(super) fn links_into_global_store(project_dir: &Path) -> Result<bool, LpmError> {
    let manifest = lpm_common::read_text_file_capped(
        &project_dir.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )
    .unwrap_or_default();
    crate::linker_config::resolve_effective_virtual_store_for_linker_from_bytes(
        lpm_linker::LinkerMode::Linked,
        crate::linker_config::current_virtual_store_override(),
        &manifest,
        &lpm_cli_config::GlobalConfig::load(),
        project_dir,
    )
    .map(|mode| mode == lpm_linker::VirtualStoreMode::Global)
    .map_err(LpmError::Config)
}

struct WorkspaceRuntimeAbiMemo {
    heterogeneous: bool,
    member_abi_tags: HashMap<PathBuf, Arc<str>>,
    fingerprint: Option<String>,
}

fn workspace_runtime_abi_memo(
    workspace: &Arc<lpm_workspace::Workspace>,
) -> Arc<WorkspaceRuntimeAbiMemo> {
    crate::workspace_discovery_cache::memoized(workspace, || {
        Ok::<_, std::convert::Infallible>(compute_workspace_runtime_abi_memo(workspace))
    })
    .expect("infallible workspace runtime ABI memo")
}

fn compute_workspace_runtime_abi_memo(
    workspace: &lpm_workspace::Workspace,
) -> WorkspaceRuntimeAbiMemo {
    if workspace.members.is_empty() {
        return WorkspaceRuntimeAbiMemo {
            heterogeneous: false,
            member_abi_tags: HashMap::new(),
            fingerprint: None,
        };
    }
    let root_spec = normalized_node_selector_for_dir_with_manifest(
        &workspace.root,
        Some(&workspace.root_package),
    );
    let abi_env_snapshot = collect_active_abi_override_env();
    let root_override = effective_member_abi_override_key_with_env(
        &workspace.root,
        Some(&workspace.root_package),
        abi_env_snapshot.as_deref(),
    );
    let mut distinct: BTreeSet<(String, Option<String>)> = BTreeSet::new();
    distinct.insert((
        root_spec.clone().unwrap_or_else(|| "<ambient>".to_string()),
        root_override.clone(),
    ));
    let mut member_specs: Vec<(&Path, Option<String>, Option<String>)> =
        Vec::with_capacity(workspace.members.len());
    for member in &workspace.members {
        let member_spec =
            normalized_node_selector_for_dir_with_manifest(&member.path, Some(&member.package))
                .or_else(|| root_spec.clone());
        let member_override = effective_member_abi_override_key_with_env(
            &member.path,
            Some(&member.package),
            abi_env_snapshot.as_deref(),
        );
        distinct.insert((
            member_spec
                .clone()
                .unwrap_or_else(|| "<ambient>".to_string()),
            member_override.clone(),
        ));
        member_specs.push((member.path.as_path(), member_spec, member_override));
    }
    if distinct.len() <= 1 {
        return WorkspaceRuntimeAbiMemo {
            heterogeneous: false,
            member_abi_tags: HashMap::new(),
            fingerprint: None,
        };
    }

    // Heterogeneous workspace: list installed Node versions once and resolve
    // each distinct `(effective_spec, approved_abi_override_key)` at most once.
    let installed_nodes = lpm_runtime::node::list_installed().unwrap_or_default();
    let mut tag_by_key: HashMap<(Option<String>, Option<String>), Arc<str>> = HashMap::new();
    let mut resolve_tag =
        |dir: &Path, effective_spec: Option<String>, override_key: Option<String>| -> Arc<str> {
            let cache_key = (effective_spec, override_key);
            if let Some(tag) = tag_by_key.get(&cache_key) {
                return Arc::clone(tag);
            }
            let tag_str = resolve_member_runtime_abi_tag_with_installed(
                dir,
                cache_key.0.as_deref(),
                cache_key.1.as_deref(),
                &installed_nodes,
            );
            let arc: Arc<str> = Arc::from(tag_str);
            tag_by_key.insert(cache_key, Arc::clone(&arc));
            arc
        };

    let mut member_abi_tags: HashMap<PathBuf, Arc<str>> =
        HashMap::with_capacity((workspace.members.len() + 1) * 2);
    let mut parts: Vec<String> = Vec::with_capacity(workspace.members.len() + 1);

    let root_tag = resolve_tag(&workspace.root, root_spec, root_override);
    parts.push(format!(".={root_tag}"));
    member_abi_tags.insert(workspace.root.clone(), Arc::clone(&root_tag));
    let canonical_root =
        crate::workspace_discovery_cache::canonicalize_or_original(&workspace.root);
    member_abi_tags.insert(canonical_root, root_tag);

    for (member_path, effective_spec, override_key) in member_specs {
        let tag = resolve_tag(member_path, effective_spec, override_key);
        let rel = member_path
            .strip_prefix(&workspace.root)
            .unwrap_or(member_path)
            .to_string_lossy()
            .replace('\\', "/");
        parts.push(format!("{rel}={tag}"));
        member_abi_tags.insert(member_path.to_path_buf(), Arc::clone(&tag));
        let canonical_member =
            crate::workspace_discovery_cache::canonicalize_or_original(member_path);
        member_abi_tags.insert(canonical_member, tag);
    }
    parts.sort_unstable();

    WorkspaceRuntimeAbiMemo {
        heterogeneous: true,
        member_abi_tags,
        fingerprint: Some(parts.join(";")),
    }
}

/// Return a member-scoped runtime ABI tag ONLY when `project_dir` belongs to a
/// workspace whose members (or root) declare heterogeneous Node.js selectors
/// (for example root pins Node 22 while member B pins Node 24).
///
/// Single-package projects and uniform workspaces return `None` immediately
/// without probing Node, guaranteeing zero graph-key churn and O(1) lookup
/// across workspace members via [`crate::workspace_discovery_cache::memoized`].
pub(super) fn workspace_member_runtime_abi_scope(project_dir: &Path) -> Option<Arc<str>> {
    let workspace = crate::workspace_discovery_cache::discover_workspace(project_dir)
        .ok()
        .flatten()?;
    let memo = workspace_runtime_abi_memo(&workspace);
    if !memo.heterogeneous {
        return None;
    }
    if let Some(tag) = memo.member_abi_tags.get(project_dir) {
        return Some(Arc::clone(tag));
    }
    let canonical = crate::workspace_discovery_cache::canonicalize_or_original(project_dir);
    if let Some(tag) = memo.member_abi_tags.get(&canonical) {
        return Some(Arc::clone(tag));
    }
    let effective_spec = normalized_node_selector_for_dir(project_dir)
        .or_else(|| normalized_node_selector_for_dir(&workspace.root));
    let abi_env_snapshot = collect_active_abi_override_env();
    let override_key =
        effective_member_abi_override_key_with_env(project_dir, None, abi_env_snapshot.as_deref());
    let installed_nodes = lpm_runtime::node::list_installed().unwrap_or_default();
    Some(Arc::from(resolve_member_runtime_abi_tag_with_installed(
        project_dir,
        effective_spec.as_deref(),
        override_key.as_deref(),
        &installed_nodes,
    )))
}

/// Deterministic fingerprint of every member's Node ABI scope across a
/// heterogeneous-Node workspace, or `None` for uniform workspaces.
pub(super) fn workspace_heterogeneous_runtime_abi_fingerprint(
    workspace_root: &Path,
) -> Option<String> {
    let workspace = crate::workspace_discovery_cache::discover_workspace(workspace_root)
        .ok()
        .flatten()?;
    workspace_runtime_abi_memo(&workspace).fingerprint.clone()
}

/// Fast-lane variant of [`workspace_heterogeneous_runtime_abi_fingerprint`]
/// that computes the fingerprint directly from known workspace target
/// directories (e.g. `state.targets` in `workspace-sync-noop.json`) without
/// triggering an unscoped `discover_workspace` walk.
pub(super) fn workspace_heterogeneous_runtime_abi_fingerprint_for_dirs(
    workspace_root: &Path,
    member_dirs: &[PathBuf],
) -> Option<String> {
    if member_dirs.is_empty() {
        return None;
    }
    let abi_env_snapshot = collect_active_abi_override_env();
    let root_spec = normalized_node_selector_for_dir(workspace_root);
    let root_override = effective_member_abi_override_key_with_env(
        workspace_root,
        None,
        abi_env_snapshot.as_deref(),
    );
    let mut distinct: BTreeSet<(String, Option<String>)> = BTreeSet::new();
    distinct.insert((
        root_spec.clone().unwrap_or_else(|| "<ambient>".to_string()),
        root_override.clone(),
    ));
    let mut member_specs: Vec<(&Path, Option<String>, Option<String>)> =
        Vec::with_capacity(member_dirs.len());
    for member_path in member_dirs {
        let member_spec =
            normalized_node_selector_for_dir(member_path).or_else(|| root_spec.clone());
        let member_override = effective_member_abi_override_key_with_env(
            member_path,
            None,
            abi_env_snapshot.as_deref(),
        );
        distinct.insert((
            member_spec
                .clone()
                .unwrap_or_else(|| "<ambient>".to_string()),
            member_override.clone(),
        ));
        member_specs.push((member_path.as_path(), member_spec, member_override));
    }
    if distinct.len() <= 1 {
        return None;
    }
    let installed_nodes = lpm_runtime::node::list_installed().unwrap_or_default();
    let mut tag_by_key: HashMap<(Option<String>, Option<String>), String> = HashMap::new();
    let mut resolve_tag =
        |dir: &Path, effective_spec: Option<String>, override_key: Option<String>| -> String {
            let cache_key = (effective_spec, override_key);
            if let Some(tag) = tag_by_key.get(&cache_key) {
                return tag.clone();
            }
            let tag = resolve_member_runtime_abi_tag_with_installed(
                dir,
                cache_key.0.as_deref(),
                cache_key.1.as_deref(),
                &installed_nodes,
            );
            tag_by_key.insert(cache_key, tag.clone());
            tag
        };
    let mut parts: Vec<String> = Vec::with_capacity(member_specs.len() + 1);
    let root_tag = resolve_tag(workspace_root, root_spec, root_override);
    parts.push(format!(".={root_tag}"));
    for (member_path, effective_spec, override_key) in member_specs {
        let tag = resolve_tag(member_path, effective_spec, override_key);
        let rel = member_path
            .strip_prefix(workspace_root)
            .unwrap_or(member_path)
            .to_string_lossy()
            .replace('\\', "/");
        parts.push(format!("{rel}={tag}"));
    }
    parts.sort_unstable();
    Some(parts.join(";"))
}

/// Fast zero-syscall check: returns `true` iff any ABI override environment
/// variable (matched case-insensitively on every platform) is set to a
/// non-empty value in the current process environment.
pub(super) fn any_member_abi_override_env_is_set() -> bool {
    std::env::vars_os().any(|(key, val)| {
        !val.to_string_lossy().trim().is_empty()
            && crate::rebuild::build_cache::ABI_OVERRIDE_ENV_VARS
                .iter()
                .any(|abi_var| key.eq_ignore_ascii_case(abi_var))
    })
}

fn collect_active_abi_override_env() -> Option<Vec<(std::ffi::OsString, std::ffi::OsString)>> {
    let vars: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os()
        .filter(|(key, val)| {
            !val.to_string_lossy().trim().is_empty()
                && crate::rebuild::build_cache::ABI_OVERRIDE_ENV_VARS
                    .iter()
                    .any(|abi_var| key.eq_ignore_ascii_case(abi_var))
        })
        .collect();
    (!vars.is_empty()).then_some(vars)
}

fn validated_pass_env_from_preparsed_manifest(
    pkg: &lpm_workspace::PackageJson,
) -> Option<Vec<String>> {
    let scripts = pkg.lpm.as_ref()?.scripts.as_ref()?;
    let pass_env = scripts.get("passEnv")?;
    let arr = pass_env.as_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for entry in arr {
        let s = entry.as_str()?;
        if s.is_empty() || s.contains(['=', '\0']) || crate::capability::reserved_env_name(s) {
            return None;
        }
        out.push(s.to_string());
    }
    Some(out)
}

fn effective_member_abi_override_key_with_env(
    dir: &Path,
    preparsed_manifest: Option<&lpm_workspace::PackageJson>,
    active_abi_env: Option<&[(std::ffi::OsString, std::ffi::OsString)]>,
) -> Option<String> {
    let active_env = active_abi_env?;
    let pass_env: Vec<String> = match preparsed_manifest {
        Some(pkg) => validated_pass_env_from_preparsed_manifest(pkg).unwrap_or_default(),
        None => crate::capability::CapabilitySet::from_package_json(&dir.join("package.json"))
            .ok()
            .map(|caps| caps.pass_env.into_iter().collect())
            .unwrap_or_default(),
    };
    if pass_env.is_empty() {
        return None;
    }
    let filtered_env: Vec<(&std::ffi::OsStr, &std::ffi::OsStr)> = active_env
        .iter()
        .filter(|(key, _)| {
            key.to_str().is_some_and(|key_str| {
                pass_env.iter().any(|approved| {
                    #[cfg(windows)]
                    {
                        approved.eq_ignore_ascii_case(key_str)
                    }
                    #[cfg(not(windows))]
                    {
                        approved == key_str
                    }
                })
            })
        })
        .map(|(k, v)| (k.as_os_str(), v.as_os_str()))
        .collect();
    if filtered_env.is_empty() {
        return None;
    }
    let mut records = Vec::new();
    for &abi_var in crate::rebuild::build_cache::ABI_OVERRIDE_ENV_VARS {
        if let Some(val) =
            crate::rebuild::build_cache::lookup_abi_env_var(filtered_env.iter().copied(), abi_var)
        {
            records.push(format!("{abi_var}={val}"));
        }
    }
    if records.is_empty() {
        None
    } else {
        Some(records.join("&"))
    }
}

fn dev_engine_node_download_selector_from_manifest(
    dir: &Path,
    pkg: &lpm_workspace::PackageJson,
) -> Option<String> {
    let dev_engines = pkg.dev_engines.as_deref()?;
    if !dev_engines.invalid_fields.is_empty() {
        // Fall back to `detect_node_version` when `devEngines` carries any
        // validation error (such as an unrelated `devEngines.packageManager`
        // entry) so preparsed and fast-lane readers always match.
        return normalized_node_selector_for_dir(dir);
    }
    dev_engines
        .runtime
        .iter()
        .find(|entry| {
            entry.name.eq_ignore_ascii_case("node")
                && entry.on_fail == lpm_workspace::DevEngineOnFail::Download
        })
        .map(|entry| {
            entry
                .version
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("*")
                .to_string()
        })
}

fn normalized_node_selector_for_dir_with_manifest(
    dir: &Path,
    preparsed_manifest: Option<&lpm_workspace::PackageJson>,
) -> Option<String> {
    if let Some(pkg) = preparsed_manifest {
        // Check `lpm.json`, `.nvmrc`, and `.node-version` first without
        // re-reading or re-parsing `package.json`. Match `detect_node_version`
        // semantics: on read/parse error (e.g. malformed `lpm.json`), do NOT
        // fall through to `devEngines.runtime`.
        match lpm_runtime::detect::detect_node_selector_without_package_json(dir) {
            Ok(Some(det)) => {
                return det
                    .is_runtime_selector()
                    .then(|| det.spec.trim().to_string())
                    .filter(|spec| !spec.is_empty());
            }
            Ok(None) => return dev_engine_node_download_selector_from_manifest(dir, pkg),
            Err(_) => return None,
        }
    }
    normalized_node_selector_for_dir(dir)
}

fn normalized_node_selector_for_dir(dir: &Path) -> Option<String> {
    lpm_runtime::detect::detect_node_version(dir)
        .ok()
        .flatten()
        .filter(|det| det.is_runtime_selector())
        .map(|det| det.spec.trim().to_string())
        .filter(|spec| !spec.is_empty())
}

fn append_override_digest_suffix(base: String, override_key: Option<&str>) -> String {
    let Some(ovr) = override_key.filter(|s| !s.is_empty()) else {
        return base;
    };
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"lpm-abi-ovr-v1\0");
    hasher.update(ovr.as_bytes());
    let hex_digest = hex::encode(hasher.finalize());
    format!("{base}+ovr:{}", &hex_digest[..12])
}

fn resolve_member_runtime_abi_tag_with_installed(
    project_dir: &Path,
    effective_spec: Option<&str>,
    override_key: Option<&str>,
    installed_nodes: &[String],
) -> String {
    if let Some(spec) = effective_spec
        && lpm_runtime::find_matching_installed(
            lpm_runtime::detect::RuntimeKind::Node,
            spec,
            installed_nodes,
        )
        .is_none()
    {
        // Pinned Node is not yet installed locally; still isolate this
        // member's link entries by its selector + active override so siblings
        // never collide.
        return append_override_digest_suffix(format!("node-spec:{spec}"), override_key);
    }
    let base =
        crate::rebuild::compute_runtime_abi_tag_for_project(project_dir).unwrap_or_else(|| {
            effective_spec.map_or_else(
                || "node-ambient".to_string(),
                |spec| format!("node-spec:{spec}"),
            )
        });
    append_override_digest_suffix(base, override_key)
}

pub(super) fn build_v2_targets(
    project_dir: &Path,
    packages: &[InstallPackage],
    link_targets: &[Arc<LinkTarget>],
) -> Result<Vec<lpm_linker::v2::V2Target>, LpmError> {
    if packages.len() != link_targets.len() {
        return Err(LpmError::Internal(format!(
            "virtual-store install: package/link-target cardinality mismatch ({} != {})",
            packages.len(),
            link_targets.len(),
        )));
    }

    let scopes = ProjectScopes::new(project_dir, packages);
    let member_runtime_abi = workspace_member_runtime_abi_scope(project_dir);
    let script_scope = if packages.is_empty() {
        None
    } else {
        scopes.script_scope(project_dir)?
    };
    let mut v2_targets: Vec<lpm_linker::v2::V2Target> = Vec::with_capacity(link_targets.len());
    for (package, target) in packages.iter().zip(link_targets) {
        if package.name != target.name || package.version != target.version {
            return Err(LpmError::Internal(format!(
                "virtual-store install: package/link-target order mismatch for {}@{} and {}@{}",
                package.name, package.version, target.name, target.version,
            )));
        }
        let instance_id = package.instance_id.ok_or_else(|| {
            LpmError::Internal(format!(
                "virtual-store install: missing exact instance ID for {}@{}",
                package.name, package.version
            ))
        })?;
        let sri = match target.materialization {
            lpm_linker::Materialization::CasBacked => package.integrity.clone(),
            lpm_linker::Materialization::DirectorySource
            | lpm_linker::Materialization::LinkedDirectory => {
                Some(local_source_sri_for_target(target))
            }
        }
        .ok_or_else(|| {
            LpmError::Internal(format!(
                "virtual-store install: missing source SRI for {}@{}",
                target.name, target.version
            ))
        })?;
        v2_targets.push(lpm_linker::v2::V2Target {
            instance_id,
            target: Arc::clone(target),
            dependency_targets: package.dependency_targets.clone(),
            peer_targets: package.peer_targets.clone(),
            source_sri: sri,
            runtime_abi: member_runtime_abi.clone(),
            script_scope: script_scope.clone(),
            project_scope: scopes.scope(&instance_id, target)?,
            project_scope_writes_beside_only: scopes.writes_beside_only(&instance_id, target),
            verified_object_integrity: None,
            fresh_object: None,
            warm_object_hints: None,
        });
    }

    Ok(v2_targets)
}

pub(super) fn validate_store_graph_compatibility(
    packages: &[InstallPackage],
    store_version: lpm_store::StoreVersion,
) -> Result<(), LpmError> {
    if store_version.uses_virtual_store() {
        return Ok(());
    }

    let mut instance_by_coordinate: HashMap<(&str, &str), lpm_common::PackageInstanceId> =
        HashMap::with_capacity(packages.len());
    for package in packages {
        let Some(instance_id) = package.instance_id else {
            continue;
        };
        if let Some(existing) = instance_by_coordinate.insert(
            (package.name.as_str(), package.version.as_str()),
            instance_id,
        ) && existing != instance_id
        {
            return Err(LpmError::Config(format!(
                "legacy store v1 cannot safely link multiple dependency contexts for {}@{}; unset LPM_STORE_VERSION or set LPM_STORE_VERSION=v2",
                package.name, package.version
            )));
        }
    }
    Ok(())
}

pub(super) fn build_materialized_baseline_index(
    packages: &[InstallPackage],
    materialized: &[MaterializedPackage],
    store_v2: Option<&lpm_store::v2::Store>,
    has_applied_patches: bool,
) -> lpm_store::V2BaselineIndex {
    let pkg_by_instance: HashMap<&lpm_common::PackageInstanceId, &InstallPackage> = packages
        .iter()
        .filter_map(|pkg| pkg.instance_id.as_ref().map(|id| (id, pkg)))
        .collect();
    let mut pkg_by_coords: HashMap<(&str, &str), &InstallPackage> =
        HashMap::with_capacity(packages.len());
    for pkg in packages {
        let key = (pkg.name.as_str(), pkg.version.as_str());
        pkg_by_coords
            .entry(key)
            .and_modify(|existing| {
                if pkg.is_direct && !existing.is_direct {
                    *existing = pkg;
                }
            })
            .or_insert(pkg);
    }
    let coordinator = workspace_materialization::current();
    let mut object_dir_exists: HashMap<&str, Option<PathBuf>> = HashMap::new();
    let mut ordered: Vec<(bool, String, String, PathBuf, PathBuf, String)> =
        Vec::with_capacity(materialized.len());
    for entry in materialized {
        let matched_pkg = entry
            .instance_id
            .as_ref()
            .and_then(|id| pkg_by_instance.get(id).copied())
            .or_else(|| {
                pkg_by_coords
                    .get(&(entry.name.as_str(), entry.version.as_str()))
                    .copied()
            });
        // A linked folder (a `link:` folder or a linked workspace member)
        // is a link to the folder, not a store package with a baseline, as
        // `V2BaselineIndex::for_project` finds too; indexed, it would stand
        // in for a store package of the same name and version. Only a local
        // folder's entry can be one.
        let linked_folder = match matched_pkg {
            Some(pkg) if pkg.is_link_source() => true,
            Some(pkg) if pkg.local_folder_source_path().is_none() => false,
            _ => !std::fs::symlink_metadata(&entry.destination)
                .is_ok_and(|metadata| metadata.is_dir() && !metadata.file_type().is_symlink()),
        };
        if linked_folder {
            continue;
        }
        let is_direct = matched_pkg.is_some_and(|pkg| pkg.is_direct);
        let integrity_ref = matched_pkg
            .and_then(|pkg| pkg.integrity.as_deref())
            .unwrap_or("");
        let pristine_dir = if !integrity_ref.is_empty()
            && let Some(store_v2) = store_v2
        {
            if let Some(path) = coordinator
                .as_deref()
                .and_then(|c| c.known_reusable_object_dir(store_v2, integrity_ref))
                .filter(|dir| dir.is_dir())
            {
                path
            } else if has_applied_patches {
                // When patches were applied, never alias `pristine_dir` to a
                // potentially patched `entry.destination`: resolve through the
                // store (including ext4 adopted link entries) to obtain the
                // genuine pristine tree.
                object_dir_exists
                    .entry(integrity_ref)
                    .or_insert_with(|| {
                        store_v2
                            .resolved_object_dir(integrity_ref)
                            .ok()
                            .filter(|dir| dir.is_dir())
                    })
                    .clone()
                    .unwrap_or_else(|| entry.destination.clone())
            } else {
                // Check the canonical `objects/<sri>` path (always present for
                // scripted/patched packages and all macOS/btrfs/v3 entries).
                // On ext4 direct-rename adopted scriptless packages where
                // `objects/<sri>` was moved into `links/<key>`, fall back
                // directly to `entry.destination` without parsing 500+
                // `ObjectRecord` JSONs sequentially in the install tail.
                object_dir_exists
                    .entry(integrity_ref)
                    .or_insert_with(|| {
                        store_v2
                            .paths()
                            .object_dir(integrity_ref)
                            .ok()
                            .filter(|dir| dir.is_dir())
                    })
                    .clone()
                    .unwrap_or_else(|| entry.destination.clone())
            }
        } else {
            entry.destination.clone()
        };
        ordered.push((
            is_direct,
            entry.name.clone(),
            entry.version.clone(),
            entry.destination.clone(),
            pristine_dir,
            integrity_ref.to_owned(),
        ));
    }
    ordered.sort_by_key(|(is_direct, ..)| !*is_direct);
    lpm_store::V2BaselineIndex::from_materialized_coords(ordered.into_iter().map(
        |(_, name, version, package_dir, pristine_dir, integrity)| {
            (name, version, package_dir, pristine_dir, integrity)
        },
    ))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn refresh_links_after_patches(
    project_dir: &Path,
    packages: &[InstallPackage],
    targets: &[Arc<LinkTarget>],
    store: &lpm_store::v2::Store,
    linker_mode: lpm_linker::LinkerMode,
    compatibility_bin_names: &[String],
    plan: Option<&lpm_linker::v2::LinkPlanV2>,
    authoritative_peer_context: bool,
    applied_patches: &[patch_engine::AppliedPatch],
) -> Result<Option<usize>, LpmError> {
    let mutated_dirs: HashSet<&Path> = applied_patches
        .iter()
        .filter(|applied| applied.touched_anything())
        .flat_map(|applied| applied.locations_patched.iter().map(PathBuf::as_path))
        .collect();
    if mutated_dirs.is_empty() {
        return Ok(None);
    }

    let prepared;
    let plan = if let Some(plan) = plan {
        plan
    } else {
        let base_plan = if authoritative_peer_context {
            lpm_linker::v2::link_v2_prepare_with_authoritative_peer_context_and_compatibility_bin_names(
                project_dir,
                build_v2_targets(project_dir, packages, targets)?,
                store,
                linker_mode,
                compatibility_bin_names,
            )?
        } else {
            lpm_linker::v2::link_v2_prepare_with_compatibility_bin_names(
                project_dir,
                build_v2_targets(project_dir, packages, targets)?,
                store,
                linker_mode,
                compatibility_bin_names,
            )?
        };
        prepared = crate::linker_config::configure_link_plan_for_project(
            project_dir,
            base_plan,
            store,
            true,
        )?;
        &prepared
    };
    lpm_linker::v2::refresh_links_after_mutated_packages(project_dir, plan, store, &mutated_dirs)
}

pub(super) struct OmittedOptionalClosure {
    pub(super) omitted_indices: HashSet<usize>,
    pub(super) cascaded_warnings: Vec<crate::commands::rebuild::OptionalBuildFailure>,
}

pub(super) fn optional_failure_matches_package(
    fail: &crate::commands::rebuild::OptionalBuildFailure,
    pkg: &InstallPackage,
) -> bool {
    match (fail.instance_id, pkg.instance_id) {
        (Some(a), Some(b)) => a == b,
        _ => fail.name == pkg.name && fail.version == pkg.version,
    }
}

pub(crate) fn read_optional_dep_slots_from_pkg_dir(pkg_dir: &Path) -> Option<HashSet<String>> {
    let manifest_path = pkg_dir.join("package.json");
    let bytes =
        lpm_common::read_file_capped(&manifest_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
            .ok()?;
    let val = serde_json::from_slice::<serde_json::Value>(&bytes).ok()?;
    let obj = val.as_object()?;
    let mut slots = HashSet::new();
    if let Some(opt_deps) = obj
        .get("optionalDependencies")
        .and_then(serde_json::Value::as_object)
    {
        slots.extend(opt_deps.keys().cloned());
    }
    Some(slots)
}

/// Computes the transitive closure of exclusively-optional packages that must
/// be omitted when one or more optional packages fail their lifecycle build:
/// every directly failing optional package plus any optional-only parent whose
/// *required* dependency edge points into the omitted set.
pub(super) fn compute_omitted_optional_closure(
    packages: &[InstallPackage],
    link_targets: &[Arc<LinkTarget>],
    optional_failures: &[crate::commands::rebuild::OptionalBuildFailure],
    resolve_optional_slots: impl Fn(usize) -> Option<HashSet<String>>,
) -> OmittedOptionalClosure {
    let mut omitted_indices: HashSet<usize> = HashSet::new();
    let mut by_instance_id: HashMap<lpm_common::PackageInstanceId, usize> =
        HashMap::with_capacity(packages.len());
    let mut by_coords: HashMap<(&str, &str), Vec<usize>> = HashMap::with_capacity(packages.len());

    for (idx, pkg) in packages.iter().enumerate() {
        if let Some(id) = pkg.instance_id {
            by_instance_id.insert(id, idx);
        }
        by_coords
            .entry((pkg.name.as_str(), pkg.version.as_str()))
            .or_default()
            .push(idx);
        if optional_failures
            .iter()
            .any(|fail| optional_failure_matches_package(fail, pkg))
        {
            omitted_indices.insert(idx);
        }
    }

    let mut fallback_opt_slots_cache: HashMap<usize, Option<HashSet<String>>> = HashMap::new();
    let mut cascaded_warnings = Vec::new();
    loop {
        let mut newly_omitted = Vec::new();
        for (idx, (pkg, target)) in packages.iter().zip(link_targets.iter()).enumerate() {
            if omitted_indices.contains(&idx) || !pkg.optional {
                continue;
            }
            let recorded_opt_slots: Option<HashSet<&str>> = pkg
                .optional_dependencies
                .as_deref()
                .map(|slots| slots.iter().map(String::as_str).collect());
            let disk_opt_slots: Option<&HashSet<String>> = if recorded_opt_slots.is_none() {
                fallback_opt_slots_cache
                    .entry(idx)
                    .or_insert_with(|| resolve_optional_slots(idx))
                    .as_ref()
            } else {
                None
            };
            // When lockfile metadata does not record `optional_dependencies`
            // (e.g. lockfile <= v14) and on-disk `package.json` is unavailable,
            // fall back conservatively to NOT cascading rather than deleting a
            // healthy optional parent.
            if recorded_opt_slots.is_none() && disk_opt_slots.is_none() {
                continue;
            }
            let is_optional_slot = |local: &str| {
                if let Some(slots) = recorded_opt_slots.as_ref() {
                    slots.contains(local)
                } else {
                    disk_opt_slots.is_some_and(|slots| slots.contains(local))
                }
            };

            let mut missing_required_dep: Option<String> = None;
            for (local, dep_id) in &pkg.dependency_targets {
                if is_optional_slot(local.as_str()) {
                    continue;
                }
                if let Some(&dep_idx) = by_instance_id.get(dep_id)
                    && omitted_indices.contains(&dep_idx)
                {
                    missing_required_dep = Some(format!(
                        "{}@{}",
                        packages[dep_idx].name, packages[dep_idx].version
                    ));
                    break;
                }
            }
            if missing_required_dep.is_none() {
                for dep in &target.dependencies {
                    if pkg.dependency_targets.contains_key(&dep.local)
                        || is_optional_slot(dep.local.as_str())
                    {
                        continue;
                    }
                    if let Some(matches) =
                        by_coords.get(&(dep.target_name.as_str(), dep.target_version.as_str()))
                        && !matches.is_empty()
                        && matches.iter().all(|m| omitted_indices.contains(m))
                    {
                        missing_required_dep =
                            Some(format!("{}@{}", dep.target_name, dep.target_version));
                        break;
                    }
                }
            }
            if let Some(dep_label) = missing_required_dep {
                newly_omitted.push((idx, dep_label));
            }
        }
        if newly_omitted.is_empty() {
            break;
        }
        for (idx, dep_label) in newly_omitted {
            omitted_indices.insert(idx);
            let pkg = &packages[idx];
            cascaded_warnings.push(crate::commands::rebuild::OptionalBuildFailure {
                name: pkg.name.clone(),
                version: pkg.version.clone(),
                instance_id: pkg.instance_id,
                script: "dependencies".to_string(),
                reason: format!("required dependency {dep_label} failed to build"),
            });
        }
    }

    OmittedOptionalClosure {
        omitted_indices,
        cascaded_warnings,
    }
}

fn remove_materialized_node_modules_path(path: &Path) -> Result<(), LpmError> {
    match lpm_common::symlink::remove_path_entry(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(LpmError::Io(std::io::Error::new(
            err.kind(),
            format!(
                "failed to remove failed optional dependency at {}: {err}",
                path.display()
            ),
        ))),
    }
}

pub(super) fn remove_scoped_node_modules_entry(
    nm_dir: &Path,
    entry_name: &str,
) -> Result<(), LpmError> {
    if !lpm_linker::is_safe_node_modules_entry_name(entry_name) {
        return Ok(());
    }
    let entry_path = nm_dir.join(entry_name);
    remove_materialized_node_modules_path(&entry_path)?;
    if entry_name.starts_with('@')
        && let Some(scope_dir) = entry_path.parent()
        && scope_dir != nm_dir
    {
        let _ = std::fs::remove_dir(scope_dir);
    }
    Ok(())
}

fn target_root_link_names(pkg: &InstallPackage, target: &LinkTarget) -> Vec<String> {
    if let Some(names) = target.root_link_names.as_ref() {
        return names.clone();
    }
    if let Some(names) = pkg.root_link_names.as_ref() {
        return names.clone();
    }
    if target.is_direct || pkg.is_direct {
        return vec![target.name.clone()];
    }
    Vec::new()
}

fn collect_declared_bin_names_from_pkg_dir(pkg_dir: &Path, fallback_name: &str) -> Vec<String> {
    let pkg_json = pkg_dir.join("package.json");
    let Ok(content) =
        lpm_common::read_file_capped(&pkg_json, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
    else {
        return Vec::new();
    };
    if !lpm_workspace::manifest_bytes_may_contain_bin(&content) {
        return Vec::new();
    }
    match lpm_workspace::parse_bin_entries_for_dir(pkg_dir, &content, fallback_name) {
        Ok((_, entries)) => entries.into_iter().map(|(cmd, _)| cmd).collect(),
        Err(_) => Vec::new(),
    }
}

/// Refreshes `.bin/` shims for surviving root-linked packages after omitted
/// optional packages have been pruned in place, without mutating surviving
/// virtual-store graph keys or re-materializing packages.
///
/// Emits direct dependencies before publicly hoisted transitive dependencies so
/// direct dependencies always supersede transitive shims while hoisted
/// transitives can still claim unclaimed commands (including commands freed by
/// a failed optional package).
pub(super) fn reconcile_kept_direct_package_bins(
    project_dir: &Path,
    packages: &[InstallPackage],
    link_targets: &[Arc<LinkTarget>],
    omitted_indices: &HashSet<usize>,
    is_shared_workspace_store: bool,
) -> Result<usize, LpmError> {
    let nm = project_dir.join("node_modules");
    let mut direct_roots: Vec<(String, PathBuf)> = Vec::new();
    let mut transitive_roots: Vec<(String, PathBuf)> = Vec::new();
    let mut seen_direct: HashSet<String> = HashSet::new();
    let mut seen_transitive: HashSet<String> = HashSet::new();
    for (idx, (pkg, target)) in packages.iter().zip(link_targets.iter()).enumerate() {
        if omitted_indices.contains(&idx) {
            continue;
        }
        let is_direct = pkg.is_direct || target.is_direct;
        for root_name in target_root_link_names(pkg, target) {
            let inserted = if is_direct {
                seen_direct.insert(root_name.clone())
            } else {
                !seen_direct.contains(&root_name) && seen_transitive.insert(root_name.clone())
            };
            if !inserted {
                continue;
            }
            if let Ok(canon) = nm.join(&root_name).canonicalize()
                && canon.is_dir()
            {
                if is_direct {
                    direct_roots.push((root_name, canon));
                } else {
                    transitive_roots.push((root_name, canon));
                }
            }
        }
    }
    transitive_roots.retain(|(name, _)| !seen_direct.contains(name));

    // If a direct dependency declares a command currently owned by a hoisted
    // transitive package (e.g. direct dep created its bin file in postinstall),
    // clear that transitive shim first so the direct dependency supersedes it.
    if !direct_roots.is_empty() && !transitive_roots.is_empty() {
        let bin_dir = nm.join(".bin");
        if bin_dir
            .symlink_metadata()
            .is_ok_and(|m| m.is_dir() && !lpm_common::is_symlink_or_junction(&m))
        {
            let canon_bin_dir = bin_dir.canonicalize().unwrap_or_else(|_| bin_dir.clone());
            let transitive_canon_dirs: Vec<PathBuf> = transitive_roots
                .iter()
                .map(|(_, dir)| dir.clone())
                .collect();
            for (root_name, dir) in &direct_roots {
                for cmd in collect_declared_bin_names_from_pkg_dir(dir, root_name) {
                    if lpm_linker::validate_bin_name(&cmd, root_name).is_err() {
                        continue;
                    }
                    #[cfg(windows)]
                    let shim_name = format!("{cmd}.cmd");
                    #[cfg(not(windows))]
                    let shim_name = cmd;
                    let shim_path = canon_bin_dir.join(&shim_name);
                    if lpm_linker::v2::bin_shim_points_into_any_dir(
                        &canon_bin_dir,
                        &shim_path,
                        &transitive_canon_dirs,
                    ) {
                        remove_materialized_node_modules_path(&shim_path)?;
                    }
                }
            }
        }
    }

    let direct_count = lpm_linker::v2::reconcile_rebuilt_package_bins(
        project_dir,
        &direct_roots,
        is_shared_workspace_store,
    )?;
    let transitive_count = lpm_linker::v2::reconcile_rebuilt_package_bins(
        project_dir,
        &transitive_roots,
        is_shared_workspace_store,
    )?;
    Ok(direct_count + transitive_count)
}

/// Surgically removes ONLY failed exclusively-optional packages (and any
/// optional-only parent chain whose required dependency failed) without
/// changing surviving consumers' virtual-store graph keys or re-materializing
/// pristine copies — preserving every surviving consumer's postinstall
/// artifacts, `.lpm-built` markers, and applied patches.
#[allow(clippy::too_many_arguments)]
pub(super) fn prune_failed_optional_entries_in_place(
    project_dir: &Path,
    packages: &[InstallPackage],
    link_targets: &[Arc<LinkTarget>],
    optional_failures: &[crate::commands::rebuild::OptionalBuildFailure],
    linker_mode: lpm_linker::LinkerMode,
    lpm_root: &lpm_common::LpmRoot,
    object_integrity_policy: lpm_store::v2::ObjectIntegrityPolicy,
    compatibility_bin_names: &[String],
    store_version: lpm_store::StoreVersion,
    authoritative_peer_context: bool,
    self_package_name: Option<&str>,
    existing_v2_plan: Option<&lpm_linker::v2::LinkPlanV2>,
) -> Result<OmittedOptionalClosure, LpmError> {
    if optional_failures.is_empty() {
        return Ok(OmittedOptionalClosure {
            omitted_indices: HashSet::new(),
            cascaded_warnings: Vec::new(),
        });
    }

    let nm = project_dir.join("node_modules");
    let use_v2_virtual_store =
        store_version.uses_virtual_store() && linker_mode != lpm_linker::LinkerMode::Hoisted;
    let use_v2_hoisted =
        store_version.uses_virtual_store() && linker_mode == lpm_linker::LinkerMode::Hoisted;

    let prepared_plan: Option<lpm_linker::v2::LinkPlanV2> = if use_v2_virtual_store
        && existing_v2_plan.is_none()
    {
        let store_v2 = lpm_store::v2::Store::from_lpm_root_for_version_with_object_integrity_policy(
            lpm_root,
            store_version,
            object_integrity_policy,
        );
        let v2_targets = build_v2_targets(project_dir, packages, link_targets)?;
        let base_plan = if authoritative_peer_context {
            lpm_linker::v2::link_v2_prepare_with_authoritative_peer_context_and_compatibility_bin_names(
                    project_dir,
                    v2_targets,
                    &store_v2,
                    linker_mode,
                    compatibility_bin_names,
                )?
        } else {
            lpm_linker::v2::link_v2_prepare_with_compatibility_bin_names(
                project_dir,
                v2_targets,
                &store_v2,
                linker_mode,
                compatibility_bin_names,
            )?
        };
        Some(crate::linker_config::configure_link_plan_for_project(
            project_dir,
            base_plan,
            &store_v2,
            true,
        )?)
    } else {
        None
    };
    let active_v2_plan: Option<&lpm_linker::v2::LinkPlanV2> = if use_v2_virtual_store {
        existing_v2_plan.or(prepared_plan.as_ref())
    } else {
        None
    };

    let mut key_by_index: Vec<Option<Arc<lpm_store::v2::GraphKey>>> = vec![None; packages.len()];
    if let Some(plan) = active_v2_plan
        && plan.augmented_targets.len() == packages.len()
    {
        for (idx, v2t) in plan.augmented_targets.iter().enumerate() {
            if let Ok(key) = plan.graph_key_for(v2t) {
                key_by_index[idx] = Some(key);
            }
        }
    }

    let mut hoisted_manifest = if use_v2_hoisted {
        lpm_linker::v2::flat_hoist::HoistedV2Manifest::read_from(project_dir)
    } else {
        None
    };

    let mut closure =
        compute_omitted_optional_closure(packages, link_targets, optional_failures, |idx| {
            if let Some(plan) = active_v2_plan
                && let Some(key) = key_by_index[idx].as_deref()
            {
                let pkg_dir = lpm_linker::v2::link_package_dir_in(&plan.virtual_store_root, key);
                if let Some(slots) = read_optional_dep_slots_from_pkg_dir(&pkg_dir) {
                    return Some(slots);
                }
            }
            let pkg = &packages[idx];
            let target = &link_targets[idx];
            if let Some(manifest) = hoisted_manifest.as_ref() {
                let pkg_id_str = pkg.instance_id.map(|id| id.to_string());
                if let Some(entry) = manifest.entries.iter().find(|entry| {
                    if let (Some(a), Some(b)) =
                        (pkg_id_str.as_deref(), entry.instance_id.as_deref())
                    {
                        a == b
                    } else {
                        entry.name == pkg.name && entry.version == pkg.version
                    }
                }) && lpm_linker::is_valid_hoisted_rel_path(&entry.rel_path)
                {
                    let mut dst = nm.clone();
                    for segment in entry.rel_path.split('/') {
                        dst.push(segment);
                    }
                    if let Some(slots) = read_optional_dep_slots_from_pkg_dir(&dst) {
                        return Some(slots);
                    }
                }
            }
            for root_name in target_root_link_names(pkg, target) {
                if let Ok(canon) = nm.join(&root_name).canonicalize()
                    && let Some(slots) = read_optional_dep_slots_from_pkg_dir(&canon)
                {
                    return Some(slots);
                }
            }
            None
        });
    if closure.omitted_indices.is_empty() {
        return Ok(closure);
    }

    if let Some(plan) = active_v2_plan
        && plan.virtual_store_mode == lpm_linker::VirtualStoreMode::Global
    {
        let store_v2 = lpm_store::v2::Store::from_lpm_root_for_version_with_object_integrity_policy(
            lpm_root,
            store_version,
            object_integrity_policy,
        );
        relink_global_project_without(
            project_dir,
            packages,
            link_targets,
            &closure.omitted_indices,
            &key_by_index,
            &store_v2,
            linker_mode,
            compatibility_bin_names,
            authoritative_peer_context,
            self_package_name,
        )?;
        return Ok(closure);
    }

    let mut kept_root_names: HashSet<String> = HashSet::new();
    let mut kept_coords: HashSet<(&str, &str)> = HashSet::new();
    for (idx, (pkg, target)) in packages.iter().zip(link_targets.iter()).enumerate() {
        if closure.omitted_indices.contains(&idx) {
            continue;
        }
        kept_coords.insert((pkg.name.as_str(), pkg.version.as_str()));
        for root_name in target_root_link_names(pkg, target) {
            kept_root_names.insert(root_name);
        }
    }

    let mut omitted_instance_ids: HashSet<lpm_common::PackageInstanceId> = HashSet::new();
    let mut omitted_instance_id_strings: HashSet<String> = HashSet::new();
    let mut omitted_coords: HashSet<(&str, &str)> = HashSet::new();
    let mut root_names_to_remove: HashSet<String> = HashSet::new();
    let mut omitted_bin_cmds: HashSet<String> = HashSet::new();
    let mut omitted_canon_dirs: Vec<PathBuf> = Vec::new();

    for &idx in &closure.omitted_indices {
        let pkg = &packages[idx];
        let target = &link_targets[idx];
        if let Some(id) = pkg.instance_id {
            omitted_instance_ids.insert(id);
            omitted_instance_id_strings.insert(id.to_string());
        }
        omitted_coords.insert((pkg.name.as_str(), pkg.version.as_str()));
        for root_name in target_root_link_names(pkg, target) {
            if let Ok(canon) = nm.join(&root_name).canonicalize() {
                for cmd in collect_declared_bin_names_from_pkg_dir(&canon, &pkg.name) {
                    omitted_bin_cmds.insert(cmd);
                }
                if !kept_root_names.contains(&root_name) {
                    omitted_canon_dirs.push(canon);
                }
            }
            if !kept_root_names.contains(&root_name)
                && lpm_linker::is_safe_node_modules_entry_name(&root_name)
            {
                root_names_to_remove.insert(root_name);
            }
        }
    }

    let mut removed_store_keys: HashSet<String> = HashSet::new();
    let mut removed_bin_shims: HashSet<String> = HashSet::new();
    let mut removed_hoisted_rel_paths: HashSet<String> = HashSet::new();
    let mut standalone_shared_prunes: Vec<
        super::workspace_materialization::DeferredSharedOptionalPrune,
    > = Vec::new();

    if let Some(plan) = active_v2_plan {
        let mut kept_store_keys: HashSet<String> = HashSet::new();
        let mut kept_v2_targets: Vec<Arc<lpm_linker::v2::V2Target>> = Vec::new();
        let mut omitted_key_by_id: HashMap<lpm_common::PackageInstanceId, String> = HashMap::new();
        let mut omitted_key_by_coord: HashMap<(&str, &str), String> = HashMap::new();
        if plan.augmented_targets.len() == packages.len() {
            for (idx, v2t) in plan.augmented_targets.iter().enumerate() {
                if !closure.omitted_indices.contains(&idx) {
                    kept_v2_targets.push(Arc::clone(v2t));
                    if let Some(key) = key_by_index[idx].as_deref() {
                        kept_store_keys.insert(key.dir_name().to_string());
                    }
                } else if let Some(key) = key_by_index[idx].as_deref() {
                    let dir_name = key.dir_name().to_string();
                    if let Some(id) = packages[idx].instance_id {
                        omitted_key_by_id.insert(id, dir_name.clone());
                    }
                    omitted_key_by_coord.insert(
                        (packages[idx].name.as_str(), packages[idx].version.as_str()),
                        dir_name,
                    );
                }
            }
        }

        let shared_coordinator = if plan.is_shared_workspace_store {
            let coord = super::workspace_materialization::current();
            if let Some(coordinator) = coord.as_ref() {
                coordinator.note_deferred_shared_optional_prune();
            }
            coord
        } else {
            None
        };

        // 1. Remove symlinks to omitted packages inside surviving consumers'
        //    existing `.lpm/<consumer_key>/node_modules/<local>` (or
        //    `<consumer_pkg_dir>/node_modules/<local>` when `local == pkg.name`)
        //    without touching the consumer's own package directory, build
        //    outputs, `.lpm-built` marker, or applied patches.
        //    For shared workspace stores, defer shared-store link removals
        //    until after manifest/lockfile commit and verify no surviving
        //    importer in the workspace still owns the provider store key.
        for (idx, (pkg, target)) in packages.iter().zip(link_targets.iter()).enumerate() {
            if closure.omitted_indices.contains(&idx) {
                continue;
            }
            let Some(consumer_key) = key_by_index[idx].as_deref() else {
                continue;
            };
            let consumer_nm = plan
                .virtual_store_root
                .join(consumer_key.dir_name())
                .join("node_modules");
            if consumer_nm.symlink_metadata().is_err() {
                continue;
            }
            let mut slots_to_remove: HashMap<&str, Option<String>> = HashMap::new();
            for (local, dep_id) in &pkg.dependency_targets {
                if omitted_instance_ids.contains(dep_id) {
                    slots_to_remove.insert(local.as_str(), omitted_key_by_id.get(dep_id).cloned());
                }
            }
            for dep in &target.dependencies {
                if !pkg.dependency_targets.contains_key(&dep.local)
                    && omitted_coords
                        .contains(&(dep.target_name.as_str(), dep.target_version.as_str()))
                {
                    slots_to_remove.insert(
                        dep.local.as_str(),
                        omitted_key_by_coord
                            .get(&(dep.target_name.as_str(), dep.target_version.as_str()))
                            .cloned(),
                    );
                }
            }
            for (local, peer_id) in &pkg.peer_targets {
                if omitted_instance_ids.contains(peer_id) {
                    slots_to_remove.insert(local.as_str(), omitted_key_by_id.get(peer_id).cloned());
                }
            }
            for peer in &target.peers {
                if !pkg.peer_targets.contains_key(&peer.local_name)
                    && omitted_coords
                        .contains(&(peer.target_name.as_str(), peer.target_version.as_str()))
                {
                    slots_to_remove.insert(
                        peer.local_name.as_str(),
                        omitted_key_by_coord
                            .get(&(peer.target_name.as_str(), peer.target_version.as_str()))
                            .cloned(),
                    );
                }
            }
            for (slot, provider_store_key) in slots_to_remove {
                let target_nm = if slot == pkg.name {
                    lpm_linker::v2::link_package_dir_in(&plan.virtual_store_root, consumer_key)
                        .join("node_modules")
                } else {
                    consumer_nm.clone()
                };
                if let Some(coordinator) = shared_coordinator.as_ref() {
                    coordinator.record_deferred_shared_optional_prune(
                        target_nm,
                        slot.to_string(),
                        provider_store_key,
                    );
                } else if plan.is_shared_workspace_store {
                    standalone_shared_prunes.push(
                        super::workspace_materialization::DeferredSharedOptionalPrune {
                            nm_dir: target_nm,
                            slot: slot.to_string(),
                            provider_store_key,
                        },
                    );
                } else {
                    remove_scoped_node_modules_entry(&target_nm, slot)?;
                }
            }
        }

        // 2. Remove each omitted package's own `.lpm/<failed_key>/` directory
        //    (harvesting its declared bin names and canonical path first).
        for &idx in &closure.omitted_indices {
            let Some(failed_key) = key_by_index[idx].as_deref() else {
                continue;
            };
            let dir_name = failed_key.dir_name().to_string();
            let pkg_dir = lpm_linker::v2::link_package_dir_in(&plan.virtual_store_root, failed_key);
            if let Ok(canon) = pkg_dir.canonicalize() {
                omitted_canon_dirs.push(canon);
            }
            for cmd in collect_declared_bin_names_from_pkg_dir(&pkg_dir, &packages[idx].name) {
                omitted_bin_cmds.insert(cmd);
            }
            if kept_store_keys.contains(&dir_name) {
                continue;
            }
            removed_store_keys.insert(dir_name.clone());
            if !plan.is_shared_workspace_store {
                let entry_dir = plan.virtual_store_root.join(&dir_name);
                remove_materialized_node_modules_path(&entry_dir)?;
            }
        }

        // 2b. For standalone projects, reconcile `.lpm/node_modules/` over the
        //     kept targets so surviving lower versions replace removed higher
        //     versions instead of leaving dangling fallback links.
        if !plan.is_shared_workspace_store && plan.augmented_targets.len() == packages.len() {
            lpm_linker::v2::reconcile_standalone_hidden_fallback_for_kept_targets(
                plan,
                &kept_v2_targets,
            )?;
        }
    } else if use_v2_hoisted {
        // Flat-hoisted layouts record physical copies (root and nested) in
        // HoistedV2Manifest; remove only entries owned by omitted instances.
        if let Some(manifest) = hoisted_manifest.as_ref() {
            for entry in &manifest.entries {
                let matches_omitted = if let Some(id) = entry.instance_id.as_deref() {
                    omitted_instance_id_strings.contains(id)
                } else {
                    omitted_coords.contains(&(entry.name.as_str(), entry.version.as_str()))
                        && !kept_coords.contains(&(entry.name.as_str(), entry.version.as_str()))
                };
                if matches_omitted
                    && lpm_linker::is_valid_hoisted_rel_path(&entry.rel_path)
                    && (entry.rel_path.contains("/node_modules/")
                        || !kept_root_names.contains(&entry.rel_path))
                {
                    let mut dst = nm.clone();
                    for segment in entry.rel_path.split('/') {
                        dst.push(segment);
                    }
                    if let Ok(canon) = dst.canonicalize() {
                        omitted_canon_dirs.push(canon);
                    }
                    for cmd in collect_declared_bin_names_from_pkg_dir(&dst, &entry.name) {
                        omitted_bin_cmds.insert(cmd);
                    }
                    remove_materialized_node_modules_path(&dst)?;
                    if let Some(parent) = dst.parent()
                        && parent != nm
                        && parent
                            .file_name()
                            .and_then(std::ffi::OsStr::to_str)
                            .is_some_and(|name| name.starts_with('@'))
                    {
                        let _ = std::fs::remove_dir(parent);
                    }
                    removed_hoisted_rel_paths.insert(entry.rel_path.clone());
                }
            }
        }
    } else {
        // Legacy v1 layout: also prune nested node_modules/<slot> under kept roots.
        for (idx, (pkg, target)) in packages.iter().zip(link_targets.iter()).enumerate() {
            if closure.omitted_indices.contains(&idx) {
                continue;
            }
            for root_name in target_root_link_names(pkg, target) {
                let nested_nm = nm.join(&root_name).join("node_modules");
                if !nested_nm.is_dir() {
                    continue;
                }
                for dep in &target.dependencies {
                    if omitted_coords
                        .contains(&(dep.target_name.as_str(), dep.target_version.as_str()))
                    {
                        remove_scoped_node_modules_entry(&nested_nm, &dep.local)?;
                    }
                }
            }
        }
    }

    // 3. Remove omitted packages' own root `node_modules/<root_name>` entries.
    for root_name in &root_names_to_remove {
        remove_scoped_node_modules_entry(&nm, root_name)?;
    }

    // 4. Remove omitted packages' own `.bin/` shims ONLY when the existing shim
    //    points into an omitted package directory (or is now dangling), so
    //    surviving package shims, compatibility shims, and custom user shims
    //    are never deleted.
    let bin_dir = nm.join(".bin");
    if bin_dir
        .symlink_metadata()
        .is_ok_and(|m| m.is_dir() && !lpm_common::is_symlink_or_junction(&m))
    {
        let canon_bin_dir = bin_dir.canonicalize().unwrap_or_else(|_| bin_dir.clone());
        for cmd in &omitted_bin_cmds {
            if lpm_linker::validate_bin_name(cmd, cmd).is_err() {
                continue;
            }
            #[cfg(windows)]
            let shim_name = format!("{cmd}.cmd");
            #[cfg(not(windows))]
            let shim_name = cmd.clone();
            let shim_path = canon_bin_dir.join(&shim_name);
            if lpm_linker::v2::bin_shim_points_into_any_dir(
                &canon_bin_dir,
                &shim_path,
                &omitted_canon_dirs,
            ) {
                remove_materialized_node_modules_path(&shim_path)?;
                removed_bin_shims.insert(shim_name);
            }
        }
    }

    // 5. Keep `<project>/node_modules/.lpm/.manifest.json` or
    //    `<project>/.lpm/hoisted-v2.json` consistent with the removed entries
    //    and bin shims (never altering surviving virtual-store graph keys).
    if use_v2_virtual_store {
        if let Some(mut manifest) = lpm_linker::v2::ProjectOwnershipManifest::read_from(project_dir)
        {
            let mut changed = false;
            for root_name in &root_names_to_remove {
                if manifest.root_entries.remove(root_name) {
                    changed = true;
                }
            }
            for key in &removed_store_keys {
                if manifest.store_keys.remove(key) {
                    changed = true;
                }
            }
            if let Some(bin_shims) = &mut manifest.bin_shims {
                let before = bin_shims.len();
                bin_shims.retain(|shim| !removed_bin_shims.contains(shim));
                if bin_shims.len() != before {
                    changed = true;
                }
            }
            if changed {
                manifest.write_atomic(project_dir)?;
            }
        }
        if active_v2_plan.is_some_and(|plan| plan.is_shared_workspace_store)
            && super::workspace_materialization::current().is_none()
        {
            if !standalone_shared_prunes.is_empty()
                && let Ok(Some(workspace)) = lpm_workspace::discover_workspace(project_dir)
            {
                let importer_dirs: Vec<PathBuf> = workspace
                    .members
                    .iter()
                    .map(|member| member.path.clone())
                    .collect();
                let scan = lpm_linker::v2::scan_shared_workspace_ownership(
                    &workspace.root,
                    &importer_dirs,
                );
                for prune in standalone_shared_prunes {
                    let Some(provider_key) = prune.provider_store_key.as_deref() else {
                        continue;
                    };
                    if !scan.key_is_unreferenced(provider_key) {
                        continue;
                    }
                    remove_scoped_node_modules_entry(&prune.nm_dir, &prune.slot)?;
                }
            }
            crate::linker_config::reconcile_shared_workspace_store_if_standalone(
                project_dir,
                true,
            )?;
        }
    } else if use_v2_hoisted && let Some(mut manifest) = hoisted_manifest.take() {
        let mut changed = false;
        if !removed_hoisted_rel_paths.is_empty() {
            let before = manifest.entries.len();
            let mut dropped_nested_ids: HashSet<String> = HashSet::new();
            let mut dropped_nested_coords: HashSet<(String, String)> = HashSet::new();
            manifest.entries.retain(|entry| {
                let exact_match = removed_hoisted_rel_paths.contains(&entry.rel_path);
                let nested_match = !exact_match
                    && removed_hoisted_rel_paths.iter().any(|removed| {
                        entry
                            .rel_path
                            .strip_prefix(removed.as_str())
                            .is_some_and(|rest| rest.starts_with("/node_modules/"))
                    });
                if nested_match {
                    if let Some(id) = entry.instance_id.as_ref() {
                        dropped_nested_ids.insert(id.clone());
                    } else {
                        dropped_nested_coords.insert((entry.name.clone(), entry.version.clone()));
                    }
                }
                !(exact_match || nested_match)
            });
            if manifest.entries.len() != before {
                changed = true;
            }
            if !dropped_nested_ids.is_empty() || !dropped_nested_coords.is_empty() {
                let remaining_ids: HashSet<&str> = manifest
                    .entries
                    .iter()
                    .filter_map(|e| e.instance_id.as_deref())
                    .collect();
                let remaining_coords: HashSet<(&str, &str)> = manifest
                    .entries
                    .iter()
                    .map(|e| (e.name.as_str(), e.version.as_str()))
                    .collect();
                for (idx, pkg) in packages.iter().enumerate() {
                    if closure.omitted_indices.contains(&idx) {
                        continue;
                    }
                    let dropped_without_survivor = if let Some(id) = pkg.instance_id {
                        let id_str = id.to_string();
                        dropped_nested_ids.contains(&id_str)
                            && !remaining_ids.contains(id_str.as_str())
                    } else {
                        let key = (pkg.name.clone(), pkg.version.clone());
                        dropped_nested_coords.contains(&key)
                            && !remaining_coords
                                .contains(&(pkg.name.as_str(), pkg.version.as_str()))
                    };
                    if dropped_without_survivor {
                        closure.omitted_indices.insert(idx);
                    }
                }
            }
        }
        if let Some(bin_shims) = &mut manifest.bin_shims {
            let before = bin_shims.len();
            bin_shims.retain(|shim| !removed_bin_shims.contains(shim));
            if bin_shims.len() != before {
                changed = true;
            }
        }
        if changed {
            manifest.write_atomic(project_dir)?;
        }
    }

    Ok(closure)
}

/// Link a global-store project again without the packages at `omitted`.
///
/// Other projects use the same store entries, so none is edited or removed.
/// What an entry links to is part of its key: each package that reached an
/// omitted one gets an entry of its own, with the files the project already
/// built and patched.
#[allow(clippy::too_many_arguments)]
fn relink_global_project_without(
    project_dir: &Path,
    packages: &[InstallPackage],
    link_targets: &[Arc<LinkTarget>],
    omitted: &HashSet<usize>,
    key_by_index: &[Option<Arc<lpm_store::v2::GraphKey>>],
    store: &lpm_store::v2::Store,
    linker_mode: lpm_linker::LinkerMode,
    compatibility_bin_names: &[String],
    authoritative_peer_context: bool,
    self_package_name: Option<&str>,
) -> Result<(), LpmError> {
    let omitted_ids: HashSet<lpm_common::PackageInstanceId> = omitted
        .iter()
        .filter_map(|&idx| packages[idx].instance_id)
        .collect();
    let mut kept_packages = Vec::with_capacity(packages.len() - omitted.len());
    let mut kept_targets = Vec::with_capacity(packages.len() - omitted.len());
    let mut previous_keys = Vec::with_capacity(packages.len() - omitted.len());
    for (idx, (package, target)) in packages.iter().zip(link_targets).enumerate() {
        if omitted.contains(&idx) {
            continue;
        }
        let dropped: HashSet<&str> = package
            .dependency_targets
            .iter()
            .chain(&package.peer_targets)
            .filter(|(_, id)| omitted_ids.contains(id))
            .map(|(local, _)| local.as_str())
            .collect();
        previous_keys.push(key_by_index[idx].clone());
        if dropped.is_empty() {
            kept_packages.push(package.clone());
            kept_targets.push(Arc::clone(target));
            continue;
        }
        let mut target = LinkTarget::clone(target);
        target
            .dependencies
            .retain(|dependency| !dropped.contains(dependency.local.as_str()));
        target
            .peers
            .retain(|peer| !dropped.contains(peer.local_name.as_str()));
        target
            .aliases
            .retain(|local, _| !dropped.contains(local.as_str()));
        let mut kept = package.clone();
        kept.dependency_targets
            .retain(|_, id| !omitted_ids.contains(id));
        kept.peer_targets.retain(|_, id| !omitted_ids.contains(id));
        kept_packages.push(kept);
        kept_targets.push(Arc::new(target));
    }

    let v2_targets = build_v2_targets(project_dir, &kept_packages, &kept_targets)?;
    let prepare = if authoritative_peer_context {
        lpm_linker::v2::link_v2_prepare_with_authoritative_peer_context_and_compatibility_bin_names
    } else {
        lpm_linker::v2::link_v2_prepare_with_compatibility_bin_names
    };
    let plan = crate::linker_config::configure_link_plan_for_project(
        project_dir,
        prepare(
            project_dir,
            v2_targets,
            store,
            linker_mode,
            compatibility_bin_names,
        )?,
        store,
        true,
    )?;
    if plan.augmented_targets.len() != previous_keys.len() {
        return Err(LpmError::Internal(format!(
            "relink without optional packages: {} targets for {} packages",
            plan.augmented_targets.len(),
            previous_keys.len()
        )));
    }
    for (target, previous) in plan.augmented_targets.iter().zip(&previous_keys) {
        let key = plan.graph_key_for(target)?;
        match previous {
            Some(previous) if *previous == key => {}
            Some(previous) => {
                lpm_linker::v2::link_v2_one_with_files_of(&plan, target, store, previous)?;
            }
            None => {
                lpm_linker::v2::link_v2_one(&plan, target, store)?;
            }
        }
    }
    lpm_linker::v2::link_v2_finalize(project_dir, &plan, store, self_package_name)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn relink_bins_after_lifecycle_build(
    project_dir: &Path,
    packages: &[InstallPackage],
    link_targets: &[Arc<LinkTarget>],
    linker_mode: lpm_linker::LinkerMode,
    lpm_root: &lpm_common::LpmRoot,
    object_integrity_policy: lpm_store::v2::ObjectIntegrityPolicy,
    self_package_name: Option<&str>,
    compatibility_bin_names: &[String],
    store_version: lpm_store::StoreVersion,
    authoritative_peer_context: bool,
    existing_v2_plan: Option<&lpm_linker::v2::LinkPlanV2>,
) -> Result<usize, LpmError> {
    let result = if store_version.uses_virtual_store() {
        let store_v2 = lpm_store::v2::Store::from_lpm_root_for_version_with_object_integrity_policy(
            lpm_root,
            store_version,
            object_integrity_policy,
        );
        let prepared_plan;
        let plan = if let Some(existing_plan) = existing_v2_plan {
            existing_plan
        } else {
            let v2_targets = build_v2_targets(project_dir, packages, link_targets)?;
            let base_plan = if authoritative_peer_context {
                lpm_linker::v2::link_v2_prepare_with_authoritative_peer_context_and_compatibility_bin_names(
                    project_dir,
                    v2_targets,
                    &store_v2,
                    linker_mode,
                    compatibility_bin_names,
                )?
            } else {
                lpm_linker::v2::link_v2_prepare_with_compatibility_bin_names(
                    project_dir,
                    v2_targets,
                    &store_v2,
                    linker_mode,
                    compatibility_bin_names,
                )?
            };
            prepared_plan = crate::linker_config::configure_link_plan_for_project(
                project_dir,
                base_plan,
                &store_v2,
                true,
            )?;
            &prepared_plan
        };
        let is_shared = plan.is_shared_workspace_store;
        crate::install_recovery::mark_mutation_started();
        let finalized = lpm_linker::v2::finalize_existing_link_entries_with_plan(
            project_dir,
            plan,
            &store_v2,
            self_package_name,
        )?;
        crate::linker_config::reconcile_shared_workspace_store_if_standalone(
            project_dir,
            is_shared,
        )?;
        finalized
    } else {
        let v1_targets: Vec<LinkTarget> = link_targets.iter().map(|t| (**t).clone()).collect();
        crate::install_recovery::mark_mutation_started();
        match linker_mode {
            lpm_linker::LinkerMode::Linked | lpm_linker::LinkerMode::Hoisted => {
                lpm_linker::link_packages_hoisted(
                    project_dir,
                    &v1_targets,
                    false,
                    self_package_name,
                )?
            }
            lpm_linker::LinkerMode::Isolated => {
                lpm_linker::link_packages(project_dir, &v1_targets, false, self_package_name)?
            }
        }
    };
    Ok(result.bin_linked)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn package_name_glob_matches(pattern: &str, name: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    let p = pattern.as_bytes();
    let s = name.as_bytes();
    let (mut pi, mut si) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_si = 0usize;
    while si < s.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            star_si = si;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_si += 1;
            si = star_si;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn matches_pnpm_public_hoist_patterns(positives: &[&str], negatives: &[&str], name: &str) -> bool {
    if positives.is_empty() {
        return false;
    }
    let positive_matched = positives
        .iter()
        .any(|pat| *pat == "*" || package_name_glob_matches(pat, name));
    if !positive_matched {
        return false;
    }
    !negatives
        .iter()
        .any(|pat| *pat == "*" || package_name_glob_matches(pat, name))
}

struct PublicHoistPatterns(Vec<String>);
struct WorkspaceDeniedBuilds(HashSet<String>);

fn cached_workspace_denied_builds(
    ws: &Arc<lpm_workspace::Workspace>,
) -> Arc<WorkspaceDeniedBuilds> {
    crate::workspace_discovery_cache::memoized(ws, || {
        Ok::<_, std::convert::Infallible>(WorkspaceDeniedBuilds(
            lpm_workspace::read_pnpm_workspace_denied_builds(&ws.root),
        ))
    })
    .unwrap_or_else(|_| {
        Arc::new(WorkspaceDeniedBuilds(
            lpm_workspace::read_pnpm_workspace_denied_builds(&ws.root),
        ))
    })
}

pub(super) fn cached_security_policy(policy_dir: &Path) -> Arc<lpm_security::SecurityPolicy> {
    if let Some(policy) = crate::global_trust_scope::load_scoped_global_security_policy(policy_dir)
    {
        return policy;
    }
    if let Ok(Some(ws)) = crate::workspace_discovery_cache::discover_workspace(policy_dir) {
        if ws.root == policy_dir
            && let Ok(policy) = crate::workspace_discovery_cache::memoized(&ws, || {
                // Read from disk rather than `ws.root_package` so cache invalidation
                // after a `pnpm:devPreinstall` hook picks up mutated approvals.
                Ok::<_, std::convert::Infallible>(lpm_security::SecurityPolicy::from_package_json(
                    &ws.root.join("package.json"),
                ))
            })
        {
            return policy;
        }
        let mut policy =
            lpm_security::SecurityPolicy::from_package_json(&policy_dir.join("package.json"));
        let denied = cached_workspace_denied_builds(&ws);
        if !denied.0.is_empty() {
            policy
                .denied_build_packages
                .extend(denied.0.iter().cloned());
        }
        return Arc::new(policy);
    }
    Arc::new(lpm_security::SecurityPolicy::from_package_json(
        &policy_dir.join("package.json"),
    ))
}

pub fn security_policy_with_workspace_denials(
    policy_project_dir: &Path,
) -> lpm_security::SecurityPolicy {
    (*cached_security_policy(policy_project_dir)).clone()
}

fn cached_public_hoist_patterns(policy_dir: &Path) -> Arc<PublicHoistPatterns> {
    if let Ok(Some(ws)) = crate::workspace_discovery_cache::discover_workspace(policy_dir)
        && let Ok(patterns) = crate::workspace_discovery_cache::memoized(&ws, || {
            Ok::<_, std::convert::Infallible>(PublicHoistPatterns(
                lpm_workspace::read_pnpm_workspace_public_hoist_patterns(&ws.root),
            ))
        })
    {
        return patterns;
    }
    Arc::new(PublicHoistPatterns(
        lpm_workspace::read_pnpm_workspace_public_hoist_patterns(policy_dir),
    ))
}

pub(super) fn apply_pnpm_public_hoist_patterns_to_link_targets(
    policy_dir: &Path,
    link_targets: &mut [Arc<LinkTarget>],
    _package_name: Option<&str>,
) {
    let raw_patterns = cached_public_hoist_patterns(policy_dir);
    if raw_patterns.0.is_empty() {
        return;
    }
    let mut positives: Vec<&str> = Vec::with_capacity(raw_patterns.0.len());
    let mut negatives: Vec<&str> = Vec::new();
    for raw in &raw_patterns.0 {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(neg) = trimmed.strip_prefix('!') {
            let neg = neg.trim();
            if !neg.is_empty() {
                negatives.push(neg);
            }
        } else {
            positives.push(trimmed);
        }
    }
    if positives.is_empty() {
        return;
    }

    let mut claimed: HashSet<&str> = HashSet::new();
    for lt in link_targets.iter() {
        if let Some(names) = &lt.root_link_names {
            for name in names {
                claimed.insert(name.as_str());
            }
        } else if lt.is_direct {
            claimed.insert(lt.name.as_str());
        }
    }

    // Defer semver parsing until two candidates actually collide on the same name.
    let mut best_by_name: HashMap<&str, (usize, Option<Option<lpm_semver::Version>>)> =
        HashMap::new();
    for (idx, lt) in link_targets.iter().enumerate() {
        let name = lt.name.as_str();
        if claimed.contains(name)
            || !matches_pnpm_public_hoist_patterns(&positives, &negatives, name)
        {
            continue;
        }
        match best_by_name.entry(name) {
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert((idx, None));
            }
            std::collections::hash_map::Entry::Occupied(mut slot) => {
                let (best_idx, cached_best_ver) = slot.get_mut();
                let best_ver = cached_best_ver.get_or_insert_with(|| {
                    lpm_semver::Version::parse(&link_targets[*best_idx].version).ok()
                });
                let candidate_ver = lpm_semver::Version::parse(&lt.version).ok();
                let replace = match (&candidate_ver, best_ver.as_ref()) {
                    (Some(a), Some(b)) => a > b,
                    (Some(_), None) => true,
                    (None, Some(_)) => false,
                    (None, None) => lt.version > link_targets[*best_idx].version,
                };
                if replace {
                    *best_idx = idx;
                    *cached_best_ver = Some(candidate_ver);
                }
            }
        }
    }

    let winners: Vec<(usize, String)> = best_by_name
        .into_iter()
        .map(|(name, (idx, _))| (idx, name.to_string()))
        .collect();
    for (idx, name) in winners {
        let target = Arc::make_mut(&mut link_targets[idx]);
        match &mut target.root_link_names {
            Some(names) => {
                if !names.contains(&name) {
                    names.push(name);
                }
            }
            None => {
                target.root_link_names = Some(vec![name]);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn link_v2_packages_with_patched_entries_sealed(
    project_dir: &Path,
    v2_targets: Vec<lpm_linker::v2::V2Target>,
    store_v2: &lpm_store::v2::Store,
    lpm_root: &lpm_common::LpmRoot,
    linker_mode: lpm_linker::LinkerMode,
    package_name: Option<&str>,
    compatibility_bin_names: &[String],
    authoritative_peer_context: bool,
    current_patches: &HashMap<String, PatchedDependencyEntry>,
    current_lockfile_patches: &lpm_lockfile::LockfilePatches,
    require_locked_applied: bool,
    dedupe_identical_range_overlap: bool,
) -> Result<(LinkResult, SealedV2PatchCounts), LpmError> {
    let allow_trust_local_store = true;
    if linker_mode == lpm_linker::LinkerMode::Hoisted
        || current_patches.is_empty()
        || !v2_targets
            .iter()
            .any(|t| t.target.patch_fingerprint.is_some())
    {
        let base_plan = if authoritative_peer_context {
            lpm_linker::v2::link_v2_prepare_with_authoritative_peer_context_and_compatibility_bin_names(
                project_dir,
                v2_targets,
                store_v2,
                linker_mode,
                compatibility_bin_names,
            )?
        } else {
            lpm_linker::v2::link_v2_prepare_with_compatibility_bin_names(
                project_dir,
                v2_targets,
                store_v2,
                linker_mode,
                compatibility_bin_names,
            )?
        };
        let plan = crate::linker_config::configure_link_plan_for_project(
            project_dir,
            base_plan,
            store_v2,
            allow_trust_local_store,
        )?;
        let is_shared = plan.is_shared_workspace_store;
        crate::install_recovery::mark_mutation_started();
        let link_result =
            lpm_linker::v2::link_packages_v2_with_plan(project_dir, plan, store_v2, package_name)?;
        crate::linker_config::reconcile_shared_workspace_store_if_standalone(
            project_dir,
            is_shared,
        )?;
        return Ok((link_result, SealedV2PatchCounts::new()));
    }

    let mut sealer = V2PatchSealer::prepare(
        project_dir,
        current_patches,
        current_lockfile_patches,
        require_locked_applied,
        dedupe_identical_range_overlap,
        store_v2,
        &v2_targets,
    )?;
    let base_plan = if authoritative_peer_context {
        lpm_linker::v2::link_v2_prepare_with_authoritative_peer_context_and_compatibility_bin_names(
            project_dir,
            v2_targets,
            store_v2,
            linker_mode,
            compatibility_bin_names,
        )?
    } else {
        lpm_linker::v2::link_v2_prepare_with_compatibility_bin_names(
            project_dir,
            v2_targets,
            store_v2,
            linker_mode,
            compatibility_bin_names,
        )?
    };
    let plan = crate::linker_config::configure_link_plan_for_project(
        project_dir,
        base_plan,
        store_v2,
        allow_trust_local_store,
    )?;

    let target_total = plan.augmented_targets.len();
    let unpatched_targets: Vec<&lpm_linker::v2::V2Target> = plan
        .augmented_targets
        .iter()
        .map(Arc::as_ref)
        .filter(|v2t| v2t.target.patch_fingerprint.is_none())
        .collect();
    let patched_targets: Vec<&lpm_linker::v2::V2Target> = plan
        .augmented_targets
        .iter()
        .map(Arc::as_ref)
        .filter(|v2t| v2t.target.patch_fingerprint.is_some())
        .collect();

    // Materialize unpatched entries first (in parallel above the same
    // threshold as `link_packages_v2_with_plan`) so a failure on an unpatched
    // package never touches any shared patched v2 link entry.
    use std::sync::atomic::{AtomicUsize, Ordering};

    let linked_count_atomic = AtomicUsize::new(0);
    let materialize_unpatched =
        |v2t: &lpm_linker::v2::V2Target| -> Result<MaterializedPackage, LpmError> {
            if let Some((mat, _)) = lpm_linker::v2::link_v2_try_warm_hit(&plan, v2t, store_v2)? {
                return Ok(mat);
            }
            let (mat, fresh) = lpm_linker::v2::link_v2_one(&plan, v2t, store_v2)?;
            if fresh {
                linked_count_atomic.fetch_add(1, Ordering::Relaxed);
            }
            Ok(mat)
        };
    let unpatched_results: Vec<Result<MaterializedPackage, LpmError>> =
        if unpatched_targets.len() > lpm_linker::v2::V2_LINK_PARALLEL_THRESHOLD {
            let workers = lpm_common::resources::effective_cpu_count()
                .clamp(1, 8)
                .min(unpatched_targets.len());
            let next_idx = AtomicUsize::new(0);
            let slots: Vec<std::sync::Mutex<Option<Result<MaterializedPackage, LpmError>>>> = (0
                ..unpatched_targets.len())
                .map(|_| std::sync::Mutex::new(None))
                .collect();
            std::thread::scope(|scope| {
                let run_worker = || loop {
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    if idx >= unpatched_targets.len() {
                        break;
                    }
                    let res = materialize_unpatched(unpatched_targets[idx]);
                    *slots[idx]
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(res);
                };
                for _ in 1..workers {
                    let _ = std::thread::Builder::new().spawn_scoped(scope, run_worker);
                }
                run_worker();
            });
            slots
                .into_iter()
                .map(|slot| {
                    slot.into_inner()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .unwrap_or_else(|| {
                            Err(LpmError::Internal(
                                "parallel link worker dropped unpatched target slot".into(),
                            ))
                        })
                })
                .collect()
        } else {
            unpatched_targets
                .iter()
                .map(|v2t| materialize_unpatched(v2t))
                .collect()
        };
    let mut materialized = Vec::with_capacity(target_total);
    for result in unpatched_results {
        match result {
            Ok(item) => materialized.push(item),
            Err(error) => {
                let _ = plan.flush_pending_store_index();
                return Err(error);
            }
        }
    }
    let mut linked_count = linked_count_atomic.into_inner();

    // Materialize each patched entry atomically: any fresh populate/heal
    // applies the patch and records its layout-content snapshot inside the
    // store's private staging directory BEFORE the atomic swap into
    // `v2/links/<graph_key>`. If staging fails (e.g. `EFBIG`/`ENOSPC`), the
    // existing shared entry is left untouched. Reused entries are verified and
    // sealed before `link_v2_finalize`.
    for v2t in patched_targets {
        let mut staged_counts: Option<(usize, usize, usize)> = None;
        let (mat, fresh) = lpm_linker::v2::link_v2_one_with_post_stage(
            &plan,
            v2t,
            store_v2,
            |staging_pkg_dir, pristine_object_dir| {
                let applied = sealer.apply_in_staging(
                    &v2t.target.name,
                    &v2t.target.version,
                    &v2t.source_sri,
                    staging_pkg_dir,
                    pristine_object_dir,
                )?;
                let modified = applied.is_some();
                staged_counts = applied;
                Ok(modified)
            },
        )?;
        if fresh {
            linked_count += 1;
            if let Some(counts) = staged_counts {
                sealer.record_staged_seal(mat.destination.clone(), counts);
            }
        } else {
            // Ensure any pending `.store-index` entries (e.g. from earlier
            // targets or sibling workspace members sharing the virtual store)
            // are visible on disk before `seal_reused_location` reads `LinkMeta`.
            plan.flush_pending_store_index()?;
            if !sealer.seal_reused_location(&mat, store_v2, lpm_root)? {
                let mut restaged_counts: Option<(usize, usize, usize)> = None;
                let (restaged_mat, _) = lpm_linker::v2::link_v2_one_with_post_stage_force_restage(
                    &plan,
                    v2t,
                    store_v2,
                    |staging_pkg_dir, pristine_object_dir| {
                        let applied = sealer.apply_in_staging(
                            &v2t.target.name,
                            &v2t.target.version,
                            &v2t.source_sri,
                            staging_pkg_dir,
                            pristine_object_dir,
                        )?;
                        let modified = applied.is_some();
                        restaged_counts = applied;
                        Ok(modified)
                    },
                )?;
                linked_count += 1;
                if let Some(counts) = restaged_counts {
                    sealer.record_staged_seal(restaged_mat.destination.clone(), counts);
                }
                materialized.push(restaged_mat);
                continue;
            }
        }
        materialized.push(mat);
    }

    let finalize = lpm_linker::v2::link_v2_finalize(project_dir, &plan, store_v2, package_name)?;
    crate::linker_config::reconcile_shared_workspace_store_if_standalone(
        project_dir,
        plan.is_shared_workspace_store,
    )?;
    let link_result = LinkResult {
        linked: linked_count,
        symlinked: finalize.symlinked,
        bin_linked: finalize.bin_count,
        skipped: target_total.saturating_sub(linked_count),
        self_referenced: finalize.self_referenced,
        materialized,
    };
    Ok((link_result, sealer.into_sealed_counts()))
}

pub(super) struct OnlineLinkPhaseInput<'a> {
    pub(super) start: Instant,
    pub(super) project_dir: &'a Path,
    pub(super) lpm_root: &'a lpm_common::LpmRoot,
    pub(super) package_name: Option<&'a str>,
    pub(super) packages: &'a [InstallPackage],
    pub(super) link_targets: &'a [Arc<LinkTarget>],
    pub(super) event_driven_link: bool,
    pub(super) event_link_handles: Vec<LinkHandle>,
    pub(super) v2_mode: bool,
    pub(super) store_v2: Option<Arc<lpm_store::v2::Store>>,
    pub(super) v2_event_driven: bool,
    pub(super) v2_plan: Option<Arc<lpm_linker::v2::LinkPlanV2>>,
    pub(super) v2_event_link_handles: Vec<V2LinkHandle>,
    pub(super) prepared_v2_link_tasks: Option<PreparedV2LinkTasks>,
    pub(super) v2_link_task_timings: &'a mut V2LinkTaskTimings,
    pub(super) slow_package_timings: &'a mut SlowPackageTimings,
    pub(super) timing_detail_mode: TimingDetailMode,
    pub(super) linker_mode: lpm_linker::LinkerMode,
    pub(super) force: bool,
    pub(super) compatibility_bin_names: &'a [String],
    pub(super) store_version: lpm_store::StoreVersion,
    pub(super) authoritative_peer_context: bool,
    pub(super) current_patches: &'a HashMap<String, PatchedDependencyEntry>,
    pub(super) current_lockfile_patches: &'a lpm_lockfile::LockfilePatches,
    pub(super) require_locked_applied_patches: bool,
    pub(super) dedupe_identical_overlapping_range_patches: bool,
    pub(super) unified_optional_peer_ids: &'a HashSet<lpm_common::PackageInstanceId>,
}

pub(super) struct OnlineLinkPhaseResult {
    pub(super) link_result: LinkResult,
    pub(super) pre_sealed_patch_counts: SealedV2PatchCounts,
    pub(super) link_ms: u128,
    pub(super) waterfall_start_ms: u128,
    pub(super) waterfall_end_ms: u128,
    pub(super) await_ms: u128,
    pub(super) finalize_ms: u128,
    pub(super) reconcile_ms: u128,
    pub(super) root_symlinks_ms: u128,
    pub(super) compatibility_ms: u128,
    pub(super) bin_shims_ms: u128,
}

pub(super) struct PreparedV2LinkTasks {
    materialized: Vec<MaterializedPackage>,
    linked_count: usize,
    await_ms: u128,
}

pub(super) async fn prepare_v2_link_tasks(
    handles: Vec<V2LinkHandle>,
    v2_link_task_timings: &mut V2LinkTaskTimings,
    slow_package_timings: &mut SlowPackageTimings,
    timing_detail_mode: TimingDetailMode,
    unified_optional_peer_ids: &HashSet<lpm_common::PackageInstanceId>,
) -> Result<PreparedV2LinkTasks, LpmError> {
    let mut materialized = Vec::with_capacity(handles.len());
    let mut linked_count = 0usize;
    let started = Instant::now();
    for handle in handles {
        let task = handle.wait().await?;
        let package_display = timing_detail_mode
            .trace()
            .then(|| format!("{}@{}", task.materialized.name, task.materialized.version));
        v2_link_task_timings.record(
            task.ms,
            task.freshly_populated,
            task.timings,
            task.waits,
            task.joined,
        );
        if let Some(package_display) = package_display.as_deref() {
            slow_package_timings.record_link_v2_one(
                package_display,
                task.ms,
                task.timings,
                task.waits,
            );
        }
        if task.freshly_populated
            && task
                .materialized
                .instance_id
                .is_none_or(|id| !unified_optional_peer_ids.contains(&id))
        {
            linked_count += 1;
        }
        materialized.push(task.materialized);
    }
    Ok(PreparedV2LinkTasks {
        materialized,
        linked_count,
        await_ms: started.elapsed().as_millis(),
    })
}

pub(super) async fn run_online_link_phase(
    input: OnlineLinkPhaseInput<'_>,
) -> Result<OnlineLinkPhaseResult, LpmError> {
    let OnlineLinkPhaseInput {
        start,
        project_dir,
        lpm_root,
        package_name,
        packages,
        link_targets,
        event_driven_link,
        mut event_link_handles,
        v2_mode,
        store_v2,
        v2_event_driven,
        v2_plan,
        v2_event_link_handles,
        prepared_v2_link_tasks,
        v2_link_task_timings,
        slow_package_timings,
        timing_detail_mode,
        linker_mode,
        force,
        compatibility_bin_names,
        store_version,
        authoritative_peer_context,
        current_patches,
        current_lockfile_patches,
        require_locked_applied_patches,
        dedupe_identical_overlapping_range_patches,
        unified_optional_peer_ids,
    } = input;

    validate_store_graph_compatibility(packages, store_version)?;

    let waterfall_start_ms = start.elapsed().as_millis();
    let link_start = Instant::now();
    let mut await_ms = 0u128;
    let mut finalize_ms = 0u128;
    let mut reconcile_ms = 0u128;
    let mut root_symlinks_ms = 0u128;
    let mut compatibility_ms = 0u128;
    let mut bin_shims_ms = 0u128;
    let mut pre_sealed_patch_counts = SealedV2PatchCounts::new();

    let link_result = if event_driven_link {
        let mut linked_count = 0usize;
        let mut skipped_count = 0usize;
        let mut symlinked_count = 0usize;
        let mut materialized_all: Vec<MaterializedPackage> =
            Vec::with_capacity(event_link_handles.len());

        for handle in event_link_handles.drain(..) {
            let (materialized, result) = handle
                .await
                .map_err(|e| LpmError::Internal(format!("link task panicked: {e}")))??;
            materialized_all.push(materialized);
            if result.linked {
                linked_count += 1;
            } else {
                skipped_count += 1;
            }
            symlinked_count += result.symlinks_created;
        }

        let v1_targets: Vec<LinkTarget> = link_targets.iter().map(|t| (**t).clone()).collect();
        let finalize = lpm_linker::link_finalize(project_dir, &v1_targets, package_name)?;
        symlinked_count += finalize.symlinks_created;

        LinkResult {
            linked: linked_count,
            symlinked: symlinked_count,
            bin_linked: finalize.bin_count,
            skipped: skipped_count,
            self_referenced: finalize.self_referenced,
            materialized: materialized_all,
        }
    } else if v2_mode {
        let store_v2 = store_v2.expect("v2_mode implies virtual-store store handle is available");

        if v2_event_driven {
            let plan = v2_plan.expect("v2_event_driven implies v2_plan is Some");
            let prepared = match prepared_v2_link_tasks {
                Some(prepared) => prepared,
                None => {
                    prepare_v2_link_tasks(
                        v2_event_link_handles,
                        v2_link_task_timings,
                        slow_package_timings,
                        timing_detail_mode,
                        unified_optional_peer_ids,
                    )
                    .await?
                }
            };
            await_ms = prepared.await_ms;
            let link_finalize_start = Instant::now();
            let target_total = if unified_optional_peer_ids.is_empty() {
                plan.augmented_targets.len()
            } else {
                plan.augmented_targets
                    .iter()
                    .filter(|target| !unified_optional_peer_ids.contains(&target.instance_id))
                    .count()
            };
            // Run `link_v2_finalize` inline via `block_in_place` (on multi-thread
            // runtimes) instead of `spawn_blocking`: if a sibling workspace member
            // fails and calls `in_flight.abort_all()`, `spawn_blocking` would keep
            // mutating `node_modules` concurrently with workspace rollback.
            let flush_warm_index = super::workspace_materialization::current()
                .is_none_or(|coordinator| !coordinator.owns_shared_v2_store(&store_v2));
            let run_finalize = || -> Result<lpm_linker::v2::LinkV2FinalizeResult, LpmError> {
                let result = lpm_linker::v2::link_v2_finalize_with_flush(
                    project_dir,
                    &plan,
                    &store_v2,
                    package_name,
                    flush_warm_index,
                )?;
                crate::linker_config::reconcile_shared_workspace_store_if_standalone(
                    project_dir,
                    plan.is_shared_workspace_store,
                )?;
                Ok(result)
            };
            let finalize_permit = match super::workspace_materialization::current() {
                Some(coordinator) => coordinator
                    .link_finalize_semaphore()
                    .acquire_owned()
                    .await
                    .ok(),
                None => None,
            };
            let finalize = match tokio::runtime::Handle::try_current() {
                Ok(handle)
                    if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread =>
                {
                    tokio::task::block_in_place(run_finalize)?
                }
                _ => run_finalize()?,
            };
            drop(finalize_permit);
            finalize_ms = link_finalize_start.elapsed().as_millis();
            reconcile_ms = finalize.reconcile_ms;
            root_symlinks_ms = finalize.root_symlinks_ms;
            compatibility_ms = finalize.compatibility_ms;
            bin_shims_ms = finalize.bin_shims_ms;
            LinkResult {
                linked: prepared.linked_count,
                symlinked: finalize.symlinked,
                bin_linked: finalize.bin_count,
                skipped: target_total.saturating_sub(prepared.linked_count),
                self_referenced: finalize.self_referenced,
                materialized: prepared.materialized,
            }
        } else {
            let v2_targets = build_v2_targets(project_dir, packages, link_targets)?;
            let store_for_link = store_v2
                .as_ref()
                .clone()
                .with_warm_link_index_bypassed(force)
                .with_force_reverify(force);
            let (result, sealed) = link_v2_packages_with_patched_entries_sealed(
                project_dir,
                v2_targets,
                &store_for_link,
                lpm_root,
                linker_mode,
                package_name,
                compatibility_bin_names,
                authoritative_peer_context,
                current_patches,
                current_lockfile_patches,
                require_locked_applied_patches,
                dedupe_identical_overlapping_range_patches,
            )?;
            pre_sealed_patch_counts = sealed;
            result
        }
    } else {
        let v1_targets: Vec<LinkTarget> = link_targets.iter().map(|t| (**t).clone()).collect();
        crate::install_recovery::mark_mutation_started();
        match linker_mode {
            lpm_linker::LinkerMode::Linked | lpm_linker::LinkerMode::Hoisted => {
                lpm_linker::link_packages_hoisted(project_dir, &v1_targets, force, package_name)?
            }
            lpm_linker::LinkerMode::Isolated => {
                lpm_linker::link_packages(project_dir, &v1_targets, force, package_name)?
            }
        }
    };

    Ok(OnlineLinkPhaseResult {
        link_result,
        pre_sealed_patch_counts,
        link_ms: link_start.elapsed().as_millis(),
        waterfall_start_ms,
        waterfall_end_ms: start.elapsed().as_millis(),
        await_ms,
        finalize_ms,
        reconcile_ms,
        root_symlinks_ms,
        compatibility_ms,
        bin_shims_ms,
    })
}

/// Offline/shared path: link packages from store, write lockfile, print output.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_link_and_finish(
    client: &RegistryClient,
    project_dir: &Path,
    _deps: &HashMap<String, String>,
    pkg: &lpm_workspace::PackageJson,
    mut packages: Vec<InstallPackage>,
    downloaded: usize,
    cached: usize,
    used_lockfile: bool,
    npm_firewall_stats: NpmFirewallPreflightStats,
    socket_verdicts: super::socket_firewall::SocketVerdicts,
    policy_extension_stats: PolicyExtensionStats,
    json_output: bool,
    start: Instant,
    linker_mode: lpm_linker::LinkerMode,
    force: bool,
    workspace_member_deps: &[WorkspaceMemberLink],
    own_workspace_peers: &OwnWorkspacePeers,
    current_lockfile_patches: &lpm_lockfile::LockfilePatches,
    omitted_patch_targets: &HashMap<(String, String), Option<String>>,
    allow_unused_patches: bool,
    // same CLI-side policy override as
    // [`run_with_options`]. Reached via the lockfile fast path when
    // `run_with_options` short-circuits resolution; both paths must
    // render the same triage summary line when the effective policy
    // is `triage`.
    script_policy_override: Option<crate::script_policy_config::ScriptPolicy>,
    lpm_root: &lpm_common::LpmRoot,
    global_config: &lpm_cli_config::GlobalConfig,
    object_integrity_policy: lpm_store::v2::ObjectIntegrityPolicy,
    security_analysis_policy: lpm_store::SecurityAnalysisPolicy,
    auto_build: bool,
    no_sandbox: bool,
    strict_sandbox: bool,
    emit_timing: bool,
    compatibility_bin_names: &[String],
    store_version: lpm_store::StoreVersion,
    emit_install_report: bool,
    strict_peer_dependencies: bool,
    package_extensions: &lpm_resolver::PackageExtensionSet,
    overrides: &OverrideSet,
    removed_peers: &std::collections::BTreeMap<lpm_common::PackageInstanceId, Vec<String>>,
    lockfile_peer_context_authoritative: bool,
    route_table: &RouteTable,
) -> Result<(), LpmError> {
    crate::security_floor::clear_recorded_suppressions();
    let force_security_floor = crate::security_floor::force_security_floor_enabled(global_config);
    validate_store_graph_compatibility(&packages, store_version)?;
    if strict_peer_dependencies {
        enforce_replayed_peer_dependencies(
            &packages,
            pkg,
            PeerReplayContext {
                client,
                route_table,
                offline: true,
                project_dir,
                lpm_root,
                store_version,
                package_extensions,
                overrides,
                removed_peers,
            },
        )
        .await?;
    }
    let store = PackageStore::from_root(lpm_root);

    // Mirror of the online-arm
    // hoist: pre-resolve the per-target patch fingerprint map before
    // building LinkTargets so v2's GraphKey can fold patch identity
    // into the link-entry directory. The drift gate in
    // `run_with_options` already validated that `current_patches`
    // matches the persisted fingerprint by the time we reach here, so
    // any read failures are an integrity bug rather than user-visible
    // drift.
    let declared_root_patches =
        crate::workspace_discovery_cache::find_declared_member_workspace_with_root_patches(
            project_dir,
        );
    let (ws_root_pkg, ws_root_dir) = match declared_root_patches.as_ref() {
        Some(crate::workspace_discovery_cache::DeclaredMemberRootPatches::Scoped(ws)) => {
            (Some(&ws.root_package), Some(ws.root.as_path()))
        }
        Some(crate::workspace_discovery_cache::DeclaredMemberRootPatches::Standalone(
            root_dir,
            root_pkg,
        )) => (Some(root_pkg.as_ref()), Some(root_dir.as_path())),
        None => (None, None),
    };
    let (current_patches_for_link, inherited_root_keys) =
        validation::effective_patches_for_package(project_dir, pkg, ws_root_pkg, ws_root_dir);
    if !inherited_root_keys.is_empty() {
        workspace_lockfile::register_inherited_root_patches(inherited_root_keys);
    }
    if !current_patches_for_link.is_empty() {
        check_unused_patches_for_lockfile(
            &current_patches_for_link,
            packages.iter(),
            Some(omitted_patch_targets),
            Some(current_lockfile_patches),
            None,
            false,
            allow_unused_patches,
            true,
        )?;
    }
    let patch_fingerprints = compute_patch_fingerprints(
        &current_patches_for_link,
        current_lockfile_patches,
        Some(project_dir),
        true,
        false,
        packages
            .iter()
            .map(|p| (p.name.as_str(), p.version.as_str(), p.integrity.as_deref())),
    )?;

    let source_index = source_dependency_index(&packages);
    let linked_member_dirs = workspace::linked_member_dirs_for_packages(project_dir, &packages);
    let virtual_store = store_version.uses_virtual_store();
    let mut graph_linked_members = Vec::new();
    let mut link_targets: Vec<Arc<LinkTarget>> = packages
        .iter()
        .map(|p| -> Result<Arc<LinkTarget>, LpmError> {
            let linked_member_dir = p.linked_member_dir(project_dir, &linked_member_dirs);
            let materialization =
                p.link_materialization(linked_member_dir.is_some(), virtual_store);
            graph_linked_members.extend(linked_member_dir);
            let store_path = if virtual_store
                && matches!(materialization, lpm_linker::Materialization::CasBacked)
                && matches!(p.source_kind(), Ok(lpm_lockfile::Source::Registry { .. }))
            {
                PathBuf::new()
            } else {
                p.store_path_or_err(&store, project_dir, None)?
            };
            let patch_fingerprint = (!patch_fingerprints.is_empty())
                .then(|| {
                    patch_fingerprints
                        .get(&(p.name.clone(), p.version.clone()))
                        .cloned()
                })
                .flatten();
            Ok(Arc::new(LinkTarget {
                name: p.name.clone(),
                version: p.version.clone(),
                store_path,
                dependencies: link_dependencies_for_package(p, &source_index)?,
                aliases: p.aliases.clone(),
                is_direct: p.is_direct,
                root_link_names: p.root_link_names.clone(),
                wrapper_id: p.wrapper_id_for_source(),
                materialization,
                peers: p.peers.clone(),
                patch_fingerprint,
            }))
        })
        .collect::<Result<_, _>>()?;
    workspace::note_graph_linked_members(graph_linked_members);
    if store_version.uses_virtual_store() && linker_mode != lpm_linker::LinkerMode::Hoisted {
        apply_pnpm_public_hoist_patterns_to_link_targets(
            project_dir,
            &mut link_targets,
            pkg.name.as_deref(),
        );
    }

    let authoritative_peer_context = !used_lockfile || lockfile_peer_context_authoritative;
    let link_start = Instant::now();
    let mut pre_sealed_patch_counts = SealedV2PatchCounts::new();
    let package_import_method = {
        let global_cfg = lpm_cli_config::GlobalConfig::load_checked()?;
        crate::linker_config::resolve_effective_package_import_method(
            project_dir,
            &global_cfg,
            None,
        )?
    };
    let store_v2_for_offline = store_version.uses_virtual_store().then(|| {
        Arc::new(
            lpm_store::v2::Store::from_lpm_root_for_version_with_policies(
                lpm_root,
                store_version,
                object_integrity_policy,
                security_analysis_policy,
            )
            .with_package_import_method(package_import_method)
            .with_warm_link_index_bypassed(force)
            .with_force_reverify(force),
        )
    });
    let mut link_result = if let Some(store_v2) = store_v2_for_offline.as_ref() {
        // A replay links copies of local folders as the folders are now,
        // and makes a copy no earlier install left in the store.
        populate_local_folder_objects(project_dir, &link_targets, store_v2).await?;
        let v2_targets = build_v2_targets(project_dir, &packages, &link_targets)?;
        let (result, sealed) = link_v2_packages_with_patched_entries_sealed(
            project_dir,
            v2_targets,
            store_v2,
            lpm_root,
            linker_mode,
            pkg.name.as_deref(),
            compatibility_bin_names,
            authoritative_peer_context,
            &current_patches_for_link,
            current_lockfile_patches,
            true,
            false,
        )?;
        pre_sealed_patch_counts = sealed;
        result
    } else {
        let v1_targets: Vec<LinkTarget> = link_targets.iter().map(|t| (**t).clone()).collect();
        crate::install_recovery::mark_mutation_started();
        match linker_mode {
            lpm_linker::LinkerMode::Linked | lpm_linker::LinkerMode::Hoisted => {
                lpm_linker::link_packages_hoisted(
                    project_dir,
                    &v1_targets,
                    force,
                    pkg.name.as_deref(),
                )?
            }
            lpm_linker::LinkerMode::Isolated => {
                lpm_linker::link_packages(project_dir, &v1_targets, force, pkg.name.as_deref())?
            }
        }
    };
    let link_ms = link_start.elapsed().as_millis();

    // invariant: link workspace member dependencies AFTER
    // the regular linker run. Same rationale as the online path — see
    // `run_with_options`. Offline mode does not write a lockfile entry for
    // workspace members because they're never resolved through the registry.
    let workspace_links =
        link_workspace_members(project_dir, workspace_member_deps, own_workspace_peers)?;
    workspace_links.report(pkg.name.as_deref(), project_dir, json_output);
    if workspace_links.linked > 0 && !json_output {
        output::info_line(crate::install_ui::terminal_line!(
            "Linked {} workspace member(s)",
            install_ui::bold(&workspace_links.linked.to_string())
        ));
    }

    //
    // Mirror of the online path. The drift gate already ran in
    // `run_with_options` BEFORE this function was reached, so any
    // declared patch is guaranteed to match the previously-recorded
    // fingerprint at this point. The apply pass enforces store
    // integrity binding per-package and is safe to run offline because
    // the store baseline is local-only and the linker has just
    // materialized everything.
    //
    // ** follow-up:** the `current_patches` map was already read
    // above into `current_patches_for_link` to feed
    // `compute_patch_fingerprints`. Re-bind here under the original
    // name so the rest of the function (state-file persist, JSON
    // envelope writes) keeps the symmetric naming with the online
    // path; the underlying clone is one HashMap and patches are rare,
    // so the cost is negligible.
    let current_patches = current_patches_for_link;
    let ApplyPatchesOutcome {
        applied: applied_patches,
        unused: unused_patches,
    } = apply_patches_for_install(
        &current_patches,
        current_lockfile_patches,
        &link_result,
        &pre_sealed_patch_counts,
        &store,
        project_dir,
        omitted_patch_targets,
        store_version.uses_virtual_store(),
        object_integrity_policy,
        lpm_root,
        true,
        allow_unused_patches,
        None,
        false,
        json_output,
    )?;

    if !applied_patches.is_empty()
        && let Some(store_v2) = store_v2_for_offline.as_deref()
        && let Some(bin_linked) = refresh_links_after_patches(
            project_dir,
            &packages,
            &link_targets,
            store_v2,
            linker_mode,
            compatibility_bin_names,
            None,
            authoritative_peer_context,
            &applied_patches,
        )?
    {
        link_result.bin_linked = bin_linked;
        // Refreshing the patched packages' links can relink the root
        // symlinks the workspace links replaced.
        link_workspace_members(project_dir, workspace_member_deps, own_workspace_peers)?;
    }
    let baseline_index = store_version.uses_virtual_store().then(|| {
        build_materialized_baseline_index(
            &packages,
            &link_result.materialized,
            store_v2_for_offline.as_deref(),
            !applied_patches.is_empty(),
        )
    });

    let policy = security_policy_with_workspace_denials(project_dir);
    let script_policy_cfg =
        crate::script_policy_config::ScriptPolicyConfig::try_from_package_json(project_dir)?;
    let effective_policy = crate::script_policy_config::resolve_script_policy_with_security(
        project_dir,
        script_policy_override,
        &script_policy_cfg,
        json_output,
    )?;

    // capture the install-time blocked set into
    // build-state.json. Same wiring as the online path — see comment there.
    let installed_with_integrity =
        super::lifecycle::script_owner_coordinates(project_dir, &packages);
    let registry_packages = super::lifecycle::registry_packages(&packages);
    // Parse the project
    // capability request + user bound so the offline / lockfile-
    // fast-path install also catches capability-widening packages.
    // The online path above does the same at install.rs:2369;
    // without this, the shared `run_link_and_finish` path would
    // silently omit capability-widened packages from build-state.json
    // and leave approve-scripts with nothing actionable.
    let offline_requested_capabilities =
        crate::capability::CapabilitySet::from_project(&project_dir.join("package.json"))
            .map_err(|e| LpmError::PackageJson(format!("{e}")))?;
    let offline_user_bound = crate::security_approval::authorized_capability_user_bound();
    let no_trusted_entries = match &policy.trusted_dependencies {
        lpm_workspace::TrustedDependencies::Legacy(entries) => entries.is_empty(),
        lpm_workspace::TrustedDependencies::Rich(entries) => entries.is_empty(),
    };
    let all_trusted_for_auto_build = if auto_build
        || script_policy_cfg.auto_build
        || effective_policy == crate::script_policy_config::ScriptPolicy::Allow
        || force_security_floor
        || (effective_policy == crate::script_policy_config::ScriptPolicy::Deny
            && no_trusted_entries
            && script_policy_cfg.trusted_scopes.is_empty())
    {
        false
    } else {
        crate::commands::rebuild::all_scripted_packages_trusted_in_context(
            lpm_root,
            &installed_with_integrity,
            &policy,
            project_dir,
            project_dir,
            effective_policy,
            force_security_floor,
            &offline_requested_capabilities,
            &offline_user_bound,
            None,
            baseline_index.as_ref(),
            Some(&registry_packages),
        )
    };
    let auto_build_attempted = should_auto_build(
        auto_build,
        script_policy_cfg.auto_build,
        all_trusted_for_auto_build,
        effective_policy,
    );

    let verified_scriptless_pkg_dirs = if applied_patches.is_empty() {
        store_v2_for_offline
            .as_deref()
            .map(lpm_store::v2::Store::verified_scriptless_pkg_dirs)
            .filter(|set| !set.is_empty())
    } else {
        None
    };

    let capture_packages = resolve_blocked_capture_packages(
        project_dir,
        &store,
        &packages,
        &link_result.materialized,
        store_version.uses_virtual_store(),
    )?;
    let mut git_prepare_warnings =
        super::lifecycle::collect_git_prepare_script_warnings(&packages, &capture_packages);
    let mut offline_structured_warnings: Vec<serde_json::Value> = Vec::new();
    if !json_output {
        for warning in &git_prepare_warnings {
            install_ui::warn_untrusted(warning);
        }
    }
    let mut blocked_capture = crate::build_state::capture_blocked_set_after_install_with_options(
        project_dir,
        &capture_packages,
        &policy,
        &crate::build_state::BlockedSetMetadata::default(),
        &offline_requested_capabilities,
        &offline_user_bound,
        crate::build_state::BlockedSetCaptureOptions {
            advisor_approvals: None,
            execution_exclusions: None,
            registry_packages: Some(&registry_packages),
            scriptless_pkg_dirs: verified_scriptless_pkg_dirs.as_ref(),
            scriptless_store: None,
            record_unbuilt_trusted: true,
        },
    )?;

    let mut auto_build_report = crate::commands::rebuild::RebuildRunReport::default();
    if auto_build_attempted {
        super::workspace_lockfile::validate_active_frozen_preflight()?;
        match crate::commands::rebuild::run_with_report(
            project_dir,
            &[],
            false,
            false,
            false,
            None,
            json_output,
            false,
            no_sandbox,
            strict_sandbox,
            false,
            effective_policy,
            None,
            false,
            None,
            // Only the offline install links here, and it checks no
            // provenance, so its builds check the lockfile's.
            crate::commands::rebuild::ProvenanceCheck::Lockfile,
        )
        .await
        {
            Ok(report) => {
                if (report.built_any_packages() || report.covered_any_packages())
                    && let Some(coordinator) = super::workspace_materialization::current()
                {
                    coordinator.note_dependency_script_ran();
                }
                auto_build_report = report;
            }
            Err(e) => {
                if !json_output {
                    output::warn(&format!(
                        "Auto-build failed: {}",
                        lpm_common::sanitize_terminal_inline(&e.to_string())
                    ));
                }
                return Err(e);
            }
        }
    }

    if auto_build_report.covered_any_packages()
        || auto_build_report.built_any_packages()
        || auto_build_report.has_optional_failures()
    {
        let mut execution_exclusions = auto_build_report
            .covered_packages
            .iter()
            .cloned()
            .collect::<HashSet<_>>();
        for opt_fail in &auto_build_report.optional_failures {
            for p in &packages {
                let matches_failure = match (opt_fail.instance_id, p.instance_id) {
                    (Some(a), Some(b)) => a == b,
                    _ => p.name == opt_fail.name && p.version == opt_fail.version,
                };
                if matches_failure {
                    execution_exclusions.insert((
                        p.name.clone(),
                        p.version.clone(),
                        p.integrity.clone(),
                        p.instance_id,
                    ));
                }
            }
        }
        blocked_capture = crate::build_state::capture_blocked_set_after_install_with_options(
            project_dir,
            &capture_packages,
            &policy,
            &crate::build_state::BlockedSetMetadata::default(),
            &offline_requested_capabilities,
            &offline_user_bound,
            crate::build_state::BlockedSetCaptureOptions {
                advisor_approvals: None,
                execution_exclusions: Some(&execution_exclusions),
                registry_packages: Some(&registry_packages),
                scriptless_pkg_dirs: None,
                scriptless_store: None,
                record_unbuilt_trusted: false,
            },
        )?;

        let mut relinked_bins = None;
        if auto_build_report.has_optional_failures() {
            let closure = prune_failed_optional_entries_in_place(
                project_dir,
                &packages,
                &link_targets,
                &auto_build_report.optional_failures,
                linker_mode,
                lpm_root,
                object_integrity_policy,
                compatibility_bin_names,
                store_version,
                authoritative_peer_context,
                pkg.name.as_deref(),
                None,
            )?;
            let is_shared_store = store_version.uses_virtual_store()
                && linker_mode != lpm_linker::LinkerMode::Hoisted
                && lpm_linker::v2::resolve_installed_virtual_store_root(project_dir).1;
            relinked_bins = Some(reconcile_kept_direct_package_bins(
                project_dir,
                &packages,
                &link_targets,
                &closure.omitted_indices,
                is_shared_store,
            )?);
            let mut idx = 0usize;
            packages.retain(|_| {
                let keep = !closure.omitted_indices.contains(&idx);
                idx += 1;
                keep
            });
            for opt_fail in auto_build_report
                .optional_failures
                .iter()
                .chain(closure.cascaded_warnings.iter())
            {
                git_prepare_warnings.push(opt_fail.warning_message());
                offline_structured_warnings.push(opt_fail.structured_warning_json());
            }
        } else if auto_build_report.covered_any_packages() || auto_build_report.built_any_packages()
        {
            relinked_bins = Some(relink_bins_after_lifecycle_build(
                project_dir,
                &packages,
                &link_targets,
                linker_mode,
                lpm_root,
                object_integrity_policy,
                pkg.name.as_deref(),
                compatibility_bin_names,
                store_version,
                authoritative_peer_context,
                None,
            )?);
        }
        if let Some(relinked_bins) = relinked_bins {
            link_result.bin_linked = relinked_bins;
            // The relink after the build reconciled node_modules, which drops
            // the links made after linking.
            link_workspace_members(project_dir, workspace_member_deps, own_workspace_peers)?;
        }
    }

    maybe_emit_post_auto_build_triage_pointer(
        auto_build_attempted,
        effective_policy,
        &blocked_capture,
        json_output,
    );

    //: snapshot write on the fast path too — a warm
    // install that only changed `trustedDependencies` (not deps)
    // would otherwise skip the update and leave the next install
    // comparing against stale state. Non-fatal on failure.
    {
        let trust_snap_start = std::time::Instant::now();
        let snap = crate::trust_snapshot::TrustSnapshot::capture_current(pkg.lpm.as_ref().map_or(
            &lpm_workspace::TrustedDependencies::Legacy(Vec::new()),
            |l| &l.trusted_dependencies,
        ));
        if let Err(e) = crate::trust_snapshot::stage_install_snapshot(project_dir, snap) {
            tracing::warn!("failed to write trust-snapshot.json: {e}");
        }
        tracing::debug!(
            "perf.trust_snapshot ms={}",
            trust_snap_start.elapsed().as_millis()
        );
    }

    let elapsed = start.elapsed();

    // persist patch state in offline mode too.
    // The drift gate already ran in `run_with_options`, so reaching
    // this point means the on-disk state file (if any) matches the
    // current parsed map fingerprint, OR both sides are empty.
    //
    // **invariant :** re-read the prior state here so the
    // persist helper can preserve the prior `applied` trace on
    // idempotent reruns (the alternative — passing it down from
    // `run_with_options` — would require threading the value through
    // the offline early-return). The cost is one extra `read` of a
    // ~few-KB JSON file.
    let prior_patch_state_for_offline = patch_state::read_state(project_dir);
    persist_patch_state(
        project_dir,
        &current_patches,
        &prior_patch_state_for_offline,
        &applied_patches,
    );

    // Compute the filtered summary once; reuse for JSON + human output.
    let applied_patches_summary: Vec<&patch_engine::AppliedPatch> = applied_patches
        .iter()
        .filter(|a| a.touched_anything())
        .collect();

    if emit_install_report && json_output {
        let pkg_list: Vec<serde_json::Value> = packages
            .iter()
            .map(|p| {
                serde_json::json!({
                    "name": p.name,
                    "version": p.version,
                    "source": p.source,
                    "direct": p.is_direct,
                })
            })
            .collect();

        let mut json = serde_json::json!({
            "schema_version": crate::json_contract::INSTALL_JSON_SCHEMA_VERSION,
            "success": true,
            "packages": pkg_list,
            "count": packages.len(),
            "downloaded": downloaded,
            "cached": cached,
            "linked": link_result.linked,
            "symlinked": link_result.symlinked,
            "counts": InstallCountSemantics {
                resolved_package_row_count: packages.len(),
                authoritative_fetch_candidate_count: downloaded,
                store_reuse_observation_count: cached,
                linker_entry_created_count: link_result.linked,
                linker_entry_reused_count: link_result.skipped,
                project_root_symlink_created_count: link_result.symlinked,
                bin_link_created_count: link_result.bin_linked,
            }.to_json(),
            "used_lockfile": used_lockfile,
            "offline": true,
            "duration_ms": elapsed.as_millis() as u64,
            "timing": {
                "firewall_batch_ms": npm_firewall_stats.batch_ms,
                "firewall": npm_firewall_stats.to_json(),
                "policy_extensions": policy_extension_stats.to_json(),
                "link_ms": link_ms,
                "total_ms": elapsed.as_millis(),
            },
            "security": {
                "firewall": npm_firewall_stats.to_security_json(),
                "socket_firewall": socket_verdicts.to_json(),
                "policy_extensions": policy_extension_stats.to_json(),
            },
            "warnings": git_prepare_warnings,
            "errors": [],
        });
        if !offline_structured_warnings.is_empty() {
            json["warning_details"] = serde_json::Value::Array(offline_structured_warnings);
        }
        attach_target_timing_semantics(&mut json["timing"]);
        if !emit_timing && let Some(obj) = json.as_object_mut() {
            obj.remove("timing");
        }
        // invariant: surface workspace member deps that
        // were linked locally instead of going through the registry.
        let mut linked_members = workspace_member_deps
            .iter()
            .filter(|member| !own_workspace_peers.holds_name_against(member))
            .peekable();
        if linked_members.peek().is_some() {
            json["workspace_members"] = serde_json::Value::Array(
                linked_members
                    .map(|m| {
                        serde_json::json!({
                            "name": m.name,
                            "version": m.version,
                            "source_dir": m.source_dir.display().to_string(),
                        })
                    })
                    .collect(),
            );
        }
        // surface applied_patches in offline mode.
        // invariant : use the filtered summary so a no-op
        // idempotent rerun reports an empty array.
        json["applied_patches"] = applied_patches_to_json(&applied_patches_summary, project_dir);
        json["patches_count"] = serde_json::json!(current_patches.len());
        json["patches_fingerprint"] = fingerprint_json_value(
            current_patches.len(),
            patch_state::compute_fingerprint(&current_patches),
        );
        if !unused_patches.is_empty() {
            json["unused_patches"] = serde_json::json!(unused_patches);
        }
        // surface the install-time blocked set so
        // agents and CI can drive `lpm approve-scripts` without re-scanning.
        // Mirrors the online path.
        json["blocked_count"] = serde_json::json!(blocked_capture.state.blocked_packages.len());
        json["blocked_set_changed"] = serde_json::json!(blocked_capture.should_emit_warning);
        json["blocked_set_fingerprint"] = fingerprint_json_value(
            blocked_capture.state.blocked_packages.len(),
            blocked_capture.state.blocked_set_fingerprint.clone(),
        );
        // + per-entry shape now
        // includes `static_tier` () and `version_diff` () via
        // the shared `version_diff::blocked_to_json` helper —
        // mirrors the run_with_options site above. See that site's
        // comment block for the wire-shape rationale.
        let trusted_for_json = read_trusted_deps_from_manifest(project_dir).unwrap_or_default();
        json["blocked_packages"] = serde_json::Value::Array(
            blocked_capture
                .state
                .blocked_packages
                .iter()
                .map(|bp| crate::version_diff::blocked_to_json(bp, &trusted_for_json))
                .collect(),
        );
        crate::security_floor::attach_security_posture(&mut json, force_security_floor);
        report_capture::emit_install_json(&json);
    } else if emit_install_report {
        // patch summary in human mode.
        // invariant : use the filtered summary so a no-op
        // idempotent rerun does NOT print "Applied 1 patch" with zero
        // files.
        if !applied_patches_summary.is_empty() {
            println!();
            output::info_line(crate::install_ui::terminal_line!(
                "Applied {} patch{}:",
                install_ui::bold(&applied_patches_summary.len().to_string()),
                if applied_patches_summary.len() == 1 {
                    ""
                } else {
                    "es"
                }
            ));
            for a in &applied_patches_summary {
                let rel_patch = a
                    .patch_path
                    .strip_prefix(project_dir)
                    .unwrap_or(&a.patch_path);
                let total = a.files_modified + a.files_added + a.files_deleted;
                println!(
                    "{}",
                    crate::install_ui::terminal_line!(
                        "   {}@{} ({}, {} file{})",
                        install_ui::bold(&a.name),
                        install_ui::dim(&a.version),
                        install_ui::dim(&rel_patch.display().to_string()),
                        total,
                        if total == 1 { "" } else { "s" },
                    )
                );
            }
        }
        println!();
        output::success_line(crate::install_ui::terminal_line!(
            "{} packages installed in {}s",
            install_ui::bold(&packages.len().to_string()),
            format!("{:.1}", elapsed.as_secs_f64())
        ));
        println!(
            "  {} linked, {} symlinked",
            link_result.linked.to_string().dimmed(),
            link_result.symlinked.to_string().dimmed(),
        );
        println!();
        super::framework_hints::warn_if_next_cannot_read_global_store(project_dir);
    }

    maybe_emit_post_install_lifecycle_hint(
        lpm_root,
        &packages,
        &policy,
        project_dir,
        script_policy_override,
        &offline_requested_capabilities,
        &offline_user_bound,
        &blocked_capture,
        baseline_index.as_ref(),
        json_output,
    )?;

    Ok(())
}

#[cfg(test)]
mod optional_cleanup_tests {
    use super::*;

    #[test]
    fn target_root_link_names_treats_explicit_empty_list_as_owning_no_root_slot() {
        let pkg = InstallPackage {
            instance_id: None,
            name: "hidden-direct".to_string(),
            version: "1.0.0".to_string(),
            source: "registry+https://registry.npmjs.org".to_string(),
            dependencies: Vec::new(),
            dependency_targets: HashMap::new(),
            aliases: HashMap::new(),
            optional_dependencies: None,
            root_link_names: Some(Vec::new()),
            is_direct: true,
            is_lpm: false,
            peers: Vec::new(),
            peer_targets: HashMap::new(),
            integrity: None,
            unpacked_size: None,
            registry_signatures: Vec::new(),
            registry_published_at: None,
            registry_publish_time_old_by_modified: false,
            packument_modified: None,
            platform: None,
            node_engine: None,
            optional: true,
            tarball_url: None,
            metadata_checked_for_tarball: false,
            manifest_fingerprint: None,
        };
        let target = LinkTarget {
            name: "hidden-direct".to_string(),
            version: "1.0.0".to_string(),
            store_path: PathBuf::new(),
            is_direct: true,
            root_link_names: Some(Vec::new()),
            dependencies: Vec::new(),
            aliases: HashMap::new(),
            peers: Vec::new(),
            materialization: lpm_linker::Materialization::CasBacked,
            wrapper_id: None,
            patch_fingerprint: None,
        };
        assert!(
            target_root_link_names(&pkg, &target).is_empty(),
            "Some([]) must mean explicitly no root link slot even when is_direct=true"
        );
    }

    fn test_install_pkg(
        name: &str,
        version: &str,
        optional: bool,
        optional_dependencies: Option<Vec<String>>,
    ) -> (InstallPackage, Arc<LinkTarget>) {
        let pkg = InstallPackage {
            instance_id: None,
            name: name.to_string(),
            version: version.to_string(),
            source: "registry+https://registry.npmjs.org".to_string(),
            dependencies: Vec::new(),
            dependency_targets: HashMap::new(),
            aliases: HashMap::new(),
            optional_dependencies,
            root_link_names: None,
            is_direct: false,
            is_lpm: false,
            peers: Vec::new(),
            peer_targets: HashMap::new(),
            integrity: None,
            unpacked_size: None,
            registry_signatures: Vec::new(),
            registry_published_at: None,
            registry_publish_time_old_by_modified: false,
            packument_modified: None,
            platform: None,
            node_engine: None,
            optional,
            tarball_url: None,
            metadata_checked_for_tarball: false,
            manifest_fingerprint: None,
        };
        let target = Arc::new(LinkTarget {
            name: name.to_string(),
            version: version.to_string(),
            store_path: PathBuf::new(),
            is_direct: false,
            root_link_names: None,
            dependencies: Vec::new(),
            aliases: HashMap::new(),
            peers: Vec::new(),
            materialization: lpm_linker::Materialization::CasBacked,
            wrapper_id: None,
            patch_fingerprint: None,
        });
        (pkg, target)
    }

    #[test]
    fn compute_omitted_optional_closure_preserves_optional_parent_when_lockfile_optional_edges_unknown()
     {
        let (parent_pkg, mut parent_target) = test_install_pkg("opt-parent", "1.0.0", true, None);
        Arc::make_mut(&mut parent_target)
            .dependencies
            .push(lpm_linker::LinkDependency {
                local: "bad-opt".to_string(),
                target_name: "bad-opt".to_string(),
                target_version: "1.0.0".to_string(),
                target_wrapper_id: None,
            });
        let (bad_pkg, bad_target) = test_install_pkg("bad-opt", "1.0.0", true, Some(Vec::new()));
        let packages = vec![parent_pkg, bad_pkg];
        let targets = vec![parent_target, bad_target];
        let failures = vec![crate::commands::rebuild::OptionalBuildFailure {
            name: "bad-opt".to_string(),
            version: "1.0.0".to_string(),
            instance_id: None,
            script: "postinstall".to_string(),
            reason: "exit code 1".to_string(),
        }];

        // Unknown optional slots (resolver returns None) must conservatively NOT cascade.
        let conservative =
            compute_omitted_optional_closure(&packages, &targets, &failures, |_| None);
        assert!(conservative.omitted_indices.contains(&1));
        assert!(
            !conservative.omitted_indices.contains(&0),
            "unknown optional_dependencies metadata must not cascade-delete opt-parent"
        );

        // Disk fallback identifying bad-opt as optional must also preserve opt-parent.
        let from_disk = compute_omitted_optional_closure(&packages, &targets, &failures, |idx| {
            (idx == 0).then(|| HashSet::from(["bad-opt".to_string()]))
        });
        assert!(from_disk.omitted_indices.contains(&1));
        assert!(
            !from_disk.omitted_indices.contains(&0),
            "disk-resolved optionalDependencies must preserve opt-parent"
        );

        // Disk fallback confirming bad-opt is required DOES cascade-omit opt-parent.
        let required_on_disk =
            compute_omitted_optional_closure(&packages, &targets, &failures, |idx| {
                (idx == 0).then(HashSet::new)
            });
        assert!(required_on_disk.omitted_indices.contains(&0));
        assert!(required_on_disk.omitted_indices.contains(&1));
    }
}

#[cfg(test)]
mod runtime_abi_scope_tests {
    use super::*;

    #[test]
    fn workspace_with_root_selector_and_different_member_selector_is_heterogeneous() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"ws-root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(dir.path().join(".nvmrc"), "22\n").unwrap();

        let member = dir.path().join("packages/app");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(member.join("package.json"), r#"{"name":"app"}"#).unwrap();
        std::fs::write(member.join(".nvmrc"), "24\n").unwrap();

        let ws = Arc::new(
            lpm_workspace::discover_workspace(dir.path())
                .unwrap()
                .expect("workspace"),
        );
        assert!(
            workspace_runtime_abi_memo(&ws).heterogeneous,
            "root=Node 22 + member=Node 24 must be classified as heterogeneous"
        );
        let root_scope = workspace_member_runtime_abi_scope(dir.path());
        let member_scope = workspace_member_runtime_abi_scope(&member);
        assert!(root_scope.is_some());
        assert!(member_scope.is_some());
        assert_ne!(root_scope, member_scope);
    }

    #[test]
    fn uniform_workspace_returns_none_runtime_abi_scope_and_fingerprint() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"ws-root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(dir.path().join(".nvmrc"), "22\n").unwrap();

        let member_a = dir.path().join("packages/a");
        let member_b = dir.path().join("packages/b");
        std::fs::create_dir_all(&member_a).unwrap();
        std::fs::create_dir_all(&member_b).unwrap();
        std::fs::write(member_a.join("package.json"), r#"{"name":"a"}"#).unwrap();
        std::fs::write(member_b.join("package.json"), r#"{"name":"b"}"#).unwrap();

        assert_eq!(workspace_member_runtime_abi_scope(dir.path()), None);
        assert_eq!(workspace_member_runtime_abi_scope(&member_a), None);
        assert_eq!(
            workspace_heterogeneous_runtime_abi_fingerprint(dir.path()),
            None
        );
    }

    #[tokio::test]
    async fn single_package_under_active_none_workspace_scope_skips_parent_discovery() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"ws-root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(dir.path().join(".nvmrc"), "22\n").unwrap();
        let nested = dir.path().join("packages/standalone");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(nested.join("package.json"), r#"{"name":"standalone"}"#).unwrap();
        std::fs::write(nested.join(".nvmrc"), "24\n").unwrap();

        // When the caller's workspace discovery scope has already recorded
        // "no workspace" for this directory, `workspace_member_runtime_abi_scope`
        // must honor it without walking ancestor directories.
        let scope_result =
            crate::workspace_discovery_cache::scope_discovery(&nested, None, async {
                workspace_member_runtime_abi_scope(&nested)
            })
            .await;
        assert_eq!(scope_result, None);
    }

    #[test]
    fn preparsed_and_fast_lane_runtime_abi_fingerprints_match_for_versionless_dev_engines() {
        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([("LPM_HOME", home.path().into())]);
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"ws-root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(dir.path().join(".nvmrc"), "22\n").unwrap();

        let member_a = dir.path().join("packages/a");
        let member_b = dir.path().join("packages/b");
        std::fs::create_dir_all(&member_a).unwrap();
        std::fs::create_dir_all(&member_b).unwrap();
        std::fs::write(
            member_a.join("package.json"),
            r#"{"name":"a","devEngines":{"runtime":{"name":"node","onFail":"download"}}}"#,
        )
        .unwrap();
        std::fs::write(member_b.join("package.json"), r#"{"name":"b"}"#).unwrap();
        std::fs::write(member_b.join(".nvmrc"), "24\n").unwrap();

        let ws = lpm_workspace::discover_workspace(dir.path())
            .unwrap()
            .expect("workspace");
        let writer_fp = compute_workspace_runtime_abi_memo(&ws).fingerprint;
        let reader_fp = workspace_heterogeneous_runtime_abi_fingerprint_for_dirs(
            dir.path(),
            &[member_a, member_b],
        );
        assert!(writer_fp.is_some());
        assert_eq!(
            writer_fp, reader_fp,
            "writer memo and fast-lane reader must agree on versionless devEngines.runtime download entries"
        );
    }

    #[test]
    fn uppercase_abi_override_env_and_uninstalled_node_produce_distinct_member_tags() {
        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", home.path().into()),
            ("NPM_CONFIG_TARGET", "30.0.0".into()),
            ("npm_config_runtime", "electron".into()),
        ]);
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"ws-root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(dir.path().join(".nvmrc"), "22\n").unwrap();

        let electron_member = dir.path().join("packages/electron-app");
        let plain_member = dir.path().join("packages/plain-app");
        std::fs::create_dir_all(&electron_member).unwrap();
        std::fs::create_dir_all(&plain_member).unwrap();
        std::fs::write(
            electron_member.join("package.json"),
            r#"{"name":"electron-app","lpm":{"scripts":{"passEnv":["npm_config_runtime","NPM_CONFIG_TARGET"]}}}"#,
        )
        .unwrap();
        std::fs::write(plain_member.join("package.json"), r#"{"name":"plain-app"}"#).unwrap();

        let ws = lpm_workspace::discover_workspace(dir.path())
            .unwrap()
            .expect("workspace");
        let memo = compute_workspace_runtime_abi_memo(&ws);
        assert!(memo.heterogeneous);
        let electron_tag = memo.member_abi_tags.get(&electron_member).unwrap();
        let plain_tag = memo.member_abi_tags.get(&plain_member).unwrap();
        assert_ne!(
            electron_tag, plain_tag,
            "approved Electron ABI overrides must isolate fallback tags even when Node 22 is not installed"
        );
        assert!(
            electron_tag.contains("+ovr:"),
            "fallback tag should encode override digest: {electron_tag}"
        );
        let reader_fp = workspace_heterogeneous_runtime_abi_fingerprint_for_dirs(
            dir.path(),
            &[electron_member, plain_member],
        );
        assert_eq!(memo.fingerprint, reader_fp);
    }

    #[test]
    fn invalid_package_manager_dev_engines_and_invalid_pass_env_match_between_writer_and_reader() {
        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", home.path().into()),
            ("npm_config_runtime", "electron".into()),
        ]);
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"ws-root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(dir.path().join(".nvmrc"), "22\n").unwrap();

        let member_pm = dir.path().join("packages/pm-invalid");
        let member_bad_pass_env = dir.path().join("packages/bad-pass-env");
        std::fs::create_dir_all(&member_pm).unwrap();
        std::fs::create_dir_all(&member_bad_pass_env).unwrap();
        // Valid `devEngines.runtime` alongside an invalid `devEngines.packageManager`.
        std::fs::write(
            member_pm.join("package.json"),
            r#"{"name":"pm-invalid","devEngines":{"packageManager":{"name":"","onFail":"error"},"runtime":{"name":"node","version":"24","onFail":"download"}}}"#,
        )
        .unwrap();
        // Invalid `passEnv` entry (contains reserved env name) must fail closed on both paths.
        std::fs::write(
            member_bad_pass_env.join("package.json"),
            r#"{"name":"bad-pass-env","lpm":{"scripts":{"passEnv":["npm_config_runtime","LD_PRELOAD"]}}}"#,
        )
        .unwrap();

        let ws = lpm_workspace::discover_workspace(dir.path())
            .unwrap()
            .expect("workspace");
        let memo = compute_workspace_runtime_abi_memo(&ws);
        let reader_fp = workspace_heterogeneous_runtime_abi_fingerprint_for_dirs(
            dir.path(),
            &[member_pm, member_bad_pass_env.clone()],
        );
        assert!(memo.heterogeneous);
        assert_eq!(memo.fingerprint, reader_fp);
        assert_eq!(
            memo.member_abi_tags
                .get(&member_bad_pass_env)
                .map(|s| s.as_ref()),
            memo.member_abi_tags.get(dir.path()).map(|s| s.as_ref()),
            "invalid passEnv must fail closed identically to CapabilitySet::from_package_json"
        );
    }
}
