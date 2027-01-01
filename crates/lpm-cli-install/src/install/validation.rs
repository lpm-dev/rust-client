use super::diff_util::{
    MapDiff, btree_from_hash_map, compare_nested_string_maps, compare_option, compare_string_maps,
    nested_btree_from_hash_map,
};
use super::*;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum FrozenLockfileMode {
    #[default]
    Auto,
    Always,
    Never,
}

impl FrozenLockfileMode {
    /// Whether the install of the project whose lockfile is `lockfile_path`
    /// runs frozen. In CI, `Auto` freezes a workspace project whenever the
    /// workspace had a lockfile when the command decided it, as a recursive
    /// install does, so a member missing from `lpm.lock` is refused rather
    /// than written in.
    pub(super) fn is_active(self, lockfile_path: &Path) -> bool {
        match self {
            Self::Always => true,
            Self::Never => false,
            Self::Auto => {
                install_running_in_ci()
                    && workspace_lockfile::active_workspace_freezes_auto()
                        .unwrap_or_else(|| workspace_lockfile::exists(lockfile_path))
            }
        }
    }
}

/// The oldest lockfile a frozen install replays. Version 14 only adds verified
/// `libc` on Linux native rows, which the install recovers in memory for a
/// version-13 lockfile without writing it.
pub(super) const MIN_FROZEN_LOCKFILE_VERSION: u32 =
    lpm_lockfile::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES;

pub fn install_running_in_ci() -> bool {
    crate::install_state::ci_env_is_truthy()
}

pub(super) fn validate_project_layout(project_dir: &Path) -> Result<(), LpmError> {
    lpm_linker::validate_project_node_modules(project_dir)
}

pub(super) struct LockfileValidationInput<'a> {
    pub(super) project_dir: &'a Path,
    pub(super) lockfile_path: &'a Path,
    pub(super) package: &'a lpm_workspace::PackageJson,
    pub(super) workspace_root_package: Option<&'a lpm_workspace::PackageJson>,
    pub(super) workspace_root_dir: Option<&'a Path>,
    pub(super) lpm_overrides: &'a HashMap<String, String>,
    pub(super) overrides: &'a HashMap<String, String>,
    pub(super) resolutions: &'a HashMap<String, String>,
    pub(super) pnpm_overrides: &'a HashMap<String, String>,
    pub(super) catalogs: &'a HashMap<String, HashMap<String, String>>,
    pub(super) package_extensions_fingerprint: Option<&'a str>,
    pub(super) resolution_mode: Option<&'a str>,
    pub(super) auto_install_peers: bool,
    pub(super) frozen_lockfile_active: bool,
    pub(super) offline: bool,
    pub(super) force: bool,
    pub(super) json_output: bool,
}

pub(super) enum ChangedOverrides {
    Diff {
        locked: lpm_resolver::OverrideSet,
        current: lpm_resolver::OverrideSet,
    },
    DropAll,
}

pub(super) struct LockfileValidationState {
    pub(super) current_patches: HashMap<String, PatchedDependencyEntry>,
    pub(super) allow_unused_patches: bool,
    pub(super) current_patch_fingerprint: String,
    pub(super) current_lockfile_patches: lpm_lockfile::LockfilePatches,
    pub(super) current_importer_snapshot: lpm_lockfile::ImporterSnapshot,
    pub(super) prior_verified_provenance:
        std::collections::BTreeMap<String, lpm_lockfile::LockedProvenance>,
    pub(super) workspace_root_provider_state_changed: bool,
    pub(super) importer_snapshot_changed: bool,
    /// Whether `lpm.lock` was resolved with the current overrides; `None`
    /// when the lockfile holds no authoritative importer record.
    pub(super) overrides_match_lockfile: Option<bool>,
    pub(super) changed_override_set: Option<ChangedOverrides>,
    pub(super) loaded_lockfile: Option<Arc<lpm_lockfile::Lockfile>>,
}

pub(super) fn peer_rules_fingerprint(pkg: &lpm_workspace::PackageJson) -> Option<String> {
    let rules = pkg.lpm.as_ref().map(|lpm| &lpm.peer_dependency_rules)?;
    if rules == &lpm_workspace::PeerDependencyRules::default() {
        return None;
    }
    Some(peer_rules_fingerprint_for_rules(rules))
}

fn peer_rules_fingerprint_for_rules(rules: &lpm_workspace::PeerDependencyRules) -> String {
    #[derive(serde::Serialize)]
    struct CanonicalPeerDependencyRules<'a> {
        ignore_missing: Vec<&'a str>,
        allowed_versions: BTreeMap<&'a str, &'a str>,
        allow_any: Vec<&'a str>,
    }

    let mut ignore_missing = rules
        .ignore_missing
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    ignore_missing.sort_unstable();
    ignore_missing.dedup();
    let allowed_versions = rules
        .allowed_versions
        .iter()
        .map(|(selector, range)| (selector.as_str(), range.as_str()))
        .collect();
    let mut allow_any = rules
        .allow_any
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    allow_any.sort_unstable();
    allow_any.dedup();
    let bytes = serde_json::to_vec(&CanonicalPeerDependencyRules {
        ignore_missing,
        allowed_versions,
        allow_any,
    })
    .expect("canonical peer dependency rules must serialize");
    use sha2::{Digest, Sha256};
    format!("sha256-{}", hex::encode(Sha256::digest(bytes)))
}

pub(super) fn resolve_allow_unused_patches(
    package: &lpm_workspace::PackageJson,
    workspace_root: Option<&lpm_workspace::PackageJson>,
) -> bool {
    if let Some(allow) = package.lpm.as_ref().and_then(|l| l.allow_unused_patches) {
        return allow;
    }
    workspace_root
        .and_then(|root| root.lpm.as_ref())
        .and_then(|l| l.allow_unused_patches)
        .unwrap_or(false)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn importer_snapshot_for_current_manifest(
    pkg: &lpm_workspace::PackageJson,
    lpm_overrides: &HashMap<String, String>,
    overrides: &HashMap<String, String>,
    resolutions: &HashMap<String, String>,
    pnpm_overrides: &HashMap<String, String>,
    catalogs: &HashMap<String, HashMap<String, String>>,
    patches_fingerprint: Option<&str>,
    allow_unused_patches: bool,
    package_extensions_fingerprint: Option<&str>,
    resolution_mode: Option<&str>,
    auto_install_peers: bool,
) -> lpm_lockfile::ImporterSnapshot {
    let mut optional_peer_dependencies: Vec<String> = pkg
        .peer_dependencies_meta
        .iter()
        .filter(|(_, meta)| meta.optional)
        .map(|(name, _)| name.clone())
        .collect();
    optional_peer_dependencies.sort();
    lpm_lockfile::ImporterSnapshot {
        dependencies: btree_from_hash_map(&pkg.dependencies),
        dev_dependencies: btree_from_hash_map(&pkg.dev_dependencies),
        optional_dependencies: btree_from_hash_map(&pkg.optional_dependencies),
        peer_dependencies: btree_from_hash_map(&pkg.peer_dependencies),
        lpm_overrides: btree_from_hash_map(lpm_overrides),
        overrides: btree_from_hash_map(overrides),
        resolutions: btree_from_hash_map(resolutions),
        pnpm_overrides: btree_from_hash_map(pnpm_overrides),
        catalogs: nested_btree_from_hash_map(catalogs),
        patches_fingerprint: patches_fingerprint.map(str::to_string),
        allow_unused_patches: (allow_unused_patches && patches_fingerprint.is_some())
            .then_some(true),
        peer_dependency_rules_fingerprint: peer_rules_fingerprint(pkg),
        package_extensions_fingerprint: package_extensions_fingerprint.map(str::to_string),
        resolution_mode: resolution_mode.map(str::to_string),
        auto_install_peers: Some(auto_install_peers),
        optional_peer_dependencies,
        workspace_root_peer_providers_fingerprint: None,
        ..lpm_lockfile::ImporterSnapshot::default()
    }
}

/// What the project's root importer is now, for checking its lockfile: the
/// patches the manifest declares, the patch records they make, and the
/// importer snapshot of the manifest as it stands.
struct CurrentImporterState {
    patches: HashMap<String, PatchedDependencyEntry>,
    inherited_root_keys: HashSet<String>,
    own_patches_fingerprint: Option<String>,
    allow_unused_patches: bool,
    patch_fingerprint: String,
    lockfile_patches: lpm_lockfile::LockfilePatches,
    importer_snapshot: lpm_lockfile::ImporterSnapshot,
}

pub(super) fn effective_patches_for_package(
    project_dir: &Path,
    package: &lpm_workspace::PackageJson,
    workspace_root: Option<&lpm_workspace::PackageJson>,
    workspace_root_dir: Option<&Path>,
) -> (HashMap<String, PatchedDependencyEntry>, HashSet<String>) {
    let has_own_patches = package
        .lpm
        .as_ref()
        .is_some_and(|l| !l.patched_dependencies.is_empty());
    let has_root_patches = workspace_root
        .and_then(|root| root.lpm.as_ref())
        .is_some_and(|l| !l.patched_dependencies.is_empty());
    if !has_own_patches && !has_root_patches {
        return (HashMap::new(), HashSet::new());
    }
    let mut merged: HashMap<String, PatchedDependencyEntry> = HashMap::new();
    let mut inherited = HashSet::new();
    let is_different_dir = workspace_root_dir.is_some_and(|root| root != project_dir);
    if is_different_dir && let Some(root_lpm) = workspace_root.and_then(|root| root.lpm.as_ref()) {
        for (key, entry) in &root_lpm.patched_dependencies {
            merged.insert(key.clone(), entry.clone());
            inherited.insert(key.clone());
        }
    }
    if let Some(own_lpm) = package.lpm.as_ref() {
        for (key, entry) in &own_lpm.patched_dependencies {
            merged.insert(key.clone(), entry.clone());
            inherited.remove(key);
        }
    }
    (merged, inherited)
}

#[allow(clippy::too_many_arguments)]
fn current_importer_state(
    project_dir: &Path,
    package: &lpm_workspace::PackageJson,
    workspace_root: Option<&lpm_workspace::PackageJson>,
    workspace_root_dir: Option<&Path>,
    lpm_overrides: &HashMap<String, String>,
    overrides: &HashMap<String, String>,
    resolutions: &HashMap<String, String>,
    pnpm_overrides: &HashMap<String, String>,
    catalogs: &HashMap<String, HashMap<String, String>>,
    package_extensions_fingerprint: Option<&str>,
    resolution_mode: Option<&str>,
    auto_install_peers: bool,
) -> Result<CurrentImporterState, LpmError> {
    let (patches, inherited_root_keys) =
        effective_patches_for_package(project_dir, package, workspace_root, workspace_root_dir);
    let own_patches_fingerprint = if inherited_root_keys.is_empty() {
        None
    } else {
        package
            .lpm
            .as_ref()
            .filter(|l| !l.patched_dependencies.is_empty())
            .map(|l| patch_state::compute_fingerprint(&l.patched_dependencies))
    };
    if !inherited_root_keys.is_empty() {
        workspace_lockfile::register_inherited_root_patches(inherited_root_keys.iter().cloned());
    }
    let allow_unused_patches = resolve_allow_unused_patches(package, workspace_root);
    let patch_fingerprint = patch_state::compute_fingerprint(&patches);
    let importer_patch_fingerprint = (!patches.is_empty()).then_some(patch_fingerprint.as_str());
    let lockfile_patches = if patches.is_empty() {
        lpm_lockfile::LockfilePatches::new()
    } else if inherited_root_keys.is_empty() {
        patch_state::lockfile_patches_from_manifest(project_dir, &patches)?
    } else {
        let root_dir = workspace_root_dir.unwrap_or(project_dir);
        let mut out = lpm_lockfile::LockfilePatches::new();
        let mut sorted: Vec<(&String, &PatchedDependencyEntry)> = patches.iter().collect();
        sorted.sort_by_key(|(a, _)| *a);
        for (key, entry) in sorted {
            patch_engine::validate_patch_entry(key, entry)?;
            let base = if inherited_root_keys.contains(key) {
                root_dir
            } else {
                project_dir
            };
            let sha256 = crate::patch_fs::patch_artifact_sha256(base, &entry.path)?;
            out.insert(
                key.clone(),
                lpm_lockfile::LockfilePatch {
                    path: entry.path.clone(),
                    sha256,
                    original_integrity: entry.original_integrity.clone(),
                    applied: std::collections::BTreeMap::new(),
                },
            );
        }
        out
    };
    let mut importer_snapshot = importer_snapshot_for_current_manifest(
        package,
        lpm_overrides,
        overrides,
        resolutions,
        pnpm_overrides,
        catalogs,
        importer_patch_fingerprint,
        allow_unused_patches,
        package_extensions_fingerprint,
        resolution_mode,
        auto_install_peers,
    );
    let global_config = lpm_cli_config::GlobalConfig::load();
    let dedupe_peers = super::setup::resolve_dedupe_peer_dependents(
        project_dir,
        Some(package),
        workspace_root,
        &global_config,
    );
    importer_snapshot.dedupe_peer_dependents = (!dedupe_peers).then_some(false);
    Ok(CurrentImporterState {
        patches,
        inherited_root_keys,
        own_patches_fingerprint,
        allow_unused_patches,
        patch_fingerprint,
        lockfile_patches,
        importer_snapshot,
    })
}

impl CurrentImporterState {
    /// Records the workspace root's peer providers as `lockfile` locks them,
    /// which the snapshot compares only once a lockfile is read.
    fn with_locked_root_providers(
        mut self,
        project_dir: &Path,
        lockfile: Option<&lpm_lockfile::Lockfile>,
    ) -> Self {
        let locked_root_providers = lockfile
            .and_then(|lockfile| lockfile.importers.get("."))
            .and_then(|importer| {
                importer
                    .workspace_root_peer_providers_fingerprint
                    .as_deref()
            });
        self.importer_snapshot
            .workspace_root_peer_providers_fingerprint =
            crate::workspace_discovery_cache::root_provider_fingerprint_for_locked_member(
                project_dir,
                locked_root_providers,
            )
            .map(|fingerprint| fingerprint.to_string());
        self
    }
}

/// Whether a frozen install would accept `lockfile` for the project as it
/// stands: the checks a frozen install makes before it resolves, for an
/// up-to-date answer that would otherwise skip them. `workspace` is the
/// workspace the project belongs to, whose root overrides and catalogs it
/// inherits.
pub(super) fn frozen_install_accepts_lockfile(
    project_dir: &Path,
    lockfile_path: &Path,
    package: &lpm_workspace::PackageJson,
    workspace: Option<&lpm_workspace::Workspace>,
    lockfile: &lpm_lockfile::Lockfile,
    auto_install_peers: bool,
    resolution_mode: lpm_resolver::ResolutionMode,
) -> Result<(), LpmError> {
    frozen_install_accepts_lockfile_and_force(
        project_dir,
        lockfile_path,
        package,
        workspace,
        lockfile,
        auto_install_peers,
        resolution_mode,
        false,
    )
}

/// [`frozen_install_accepts_lockfile`] for an install given `force`, which
/// it refuses where the install does: after the patch records, before the
/// importer snapshot.
#[allow(clippy::too_many_arguments)]
pub(super) fn frozen_install_accepts_lockfile_and_force(
    project_dir: &Path,
    lockfile_path: &Path,
    package: &lpm_workspace::PackageJson,
    workspace: Option<&lpm_workspace::Workspace>,
    lockfile: &lpm_lockfile::Lockfile,
    auto_install_peers: bool,
    resolution_mode: lpm_resolver::ResolutionMode,
    force: bool,
) -> Result<(), LpmError> {
    let mut catalog_resolutions = Vec::new();
    let overrides = prepare_override_resolution_state_with_warnings(
        OverrideResolutionInput {
            package,
            workspace_root: workspace.map(|workspace| &workspace.root_package),
            workspace,
            project_dir: Some(project_dir),
            catalog_resolutions: &mut catalog_resolutions,
        },
        false,
    )?;
    let current = current_importer_state(
        project_dir,
        package,
        workspace.map(|workspace| &workspace.root_package),
        workspace.map(|workspace| workspace.root.as_path()),
        &overrides.lpm_overrides,
        overrides.overrides.as_ref(),
        overrides.resolutions.as_ref(),
        overrides.pnpm_overrides.as_ref(),
        overrides.override_catalogs,
        overrides.package_extensions.fingerprint(),
        crate::resolution_mode_config::lockfile_resolution_mode(resolution_mode),
        auto_install_peers,
    )?
    .with_locked_root_providers(project_dir, Some(lockfile));
    let root_locked_patch_state = (!current.inherited_root_keys.is_empty())
        .then(|| {
            workspace_lockfile::existing_root_importer_patches(
                workspace.map(|workspace| workspace.root.as_path()),
            )
        })
        .flatten();
    validate_lockfile_patch_records(
        lockfile_path,
        lockfile,
        &current.lockfile_patches,
        &current.inherited_root_keys,
        root_locked_patch_state.as_ref().map(|(_, patches)| patches),
        false,
        false,
        false,
    )?;
    if force {
        return Err(frozen_force_refusal());
    }
    if !workspace_lockfile::active() {
        lpm_lockfile::verify_frozen_fixed_point_for_layout(lockfile, Some(false))
            .map_err(|e| LpmError::Lockfile(e.to_string()))?;
    }
    let root_locks_inherited = root_locks_inherited_patches(
        workspace.map(|workspace| &workspace.root_package),
        &current.inherited_root_keys,
        &current.lockfile_patches,
        root_locked_patch_state.as_ref(),
    );
    validate_frozen_importer_snapshot(
        lockfile_path,
        lockfile,
        &current.importer_snapshot,
        root_locks_inherited,
        current.own_patches_fingerprint.as_deref(),
        current.allow_unused_patches,
    )
}

/// Workspace-level preflight cache for verifying legacy members that omit
/// inherited root patches, computing root patch SHA-256 hashes at most once
/// across all members and zero times on current-format lockfiles.
pub(super) struct FrozenRootPatchPreflightCache {
    root_dir: PathBuf,
    root_locked: Option<(Option<String>, lpm_lockfile::LockfilePatches)>,
    verified_keys: std::cell::OnceCell<Option<HashSet<String>>>,
}

impl FrozenRootPatchPreflightCache {
    pub(super) fn from_lockfile(root_dir: &Path, lockfile: &lpm_lockfile::Lockfile) -> Self {
        let root_locked = lockfile.importers.get(".").map(|root| {
            let patches = if !root.patches.is_empty() {
                root.patches.clone()
            } else {
                lockfile.patches.clone()
            };
            (root.patches_fingerprint.clone(), patches)
        });
        Self {
            root_dir: root_dir.to_path_buf(),
            root_locked,
            verified_keys: std::cell::OnceCell::new(),
        }
    }

    fn root_locks_inherited_for_member(
        &self,
        workspace_root: &lpm_workspace::PackageJson,
        member: &lpm_workspace::PackageJson,
    ) -> bool {
        let Some(root_patches) = workspace_root
            .lpm
            .as_ref()
            .map(|l| &l.patched_dependencies)
            .filter(|m| !m.is_empty())
        else {
            return false;
        };
        let verified = self.verified_keys.get_or_init(|| {
            let (locked_fp, locked_patches) = self.root_locked.as_ref()?;
            let expected_root_fp = patch_state::compute_fingerprint(root_patches);
            if locked_fp.as_deref() != Some(expected_root_fp.as_str()) {
                return None;
            }
            let mut keys = HashSet::with_capacity(root_patches.len());
            for (k, entry) in root_patches {
                let Some(locked_rec) = locked_patches.get(k) else {
                    continue;
                };
                if locked_rec.path == entry.path
                    && locked_rec.original_integrity == entry.original_integrity
                    && crate::patch_fs::patch_artifact_sha256(&self.root_dir, &entry.path)
                        .ok()
                        .as_deref()
                        == Some(locked_rec.sha256.as_str())
                {
                    keys.insert(k.clone());
                }
            }
            Some(keys)
        });
        let Some(verified_keys) = verified.as_ref() else {
            return false;
        };
        let own_patches = member.lpm.as_ref().map(|l| &l.patched_dependencies);
        root_patches
            .keys()
            .filter(|k| own_patches.is_none_or(|own| !own.contains_key(*k)))
            .all(|k| verified_keys.contains(k))
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn validate_frozen_importer_manifest_preflight(
    importer: &str,
    project_dir: Option<&Path>,
    package: &lpm_workspace::PackageJson,
    workspace_root: &lpm_workspace::PackageJson,
    workspace: Option<&lpm_workspace::Workspace>,
    locked: &lpm_lockfile::ImporterSnapshot,
    lockfile_scoped_peers: bool,
    global_auto_install_peers: Option<bool>,
    resolution_mode: lpm_resolver::ResolutionMode,
    root_patch_cache: Option<&FrozenRootPatchPreflightCache>,
) -> Result<(), LpmError> {
    let mut catalog_resolutions = Vec::new();
    let importer_dir = workspace
        .map(|ws| {
            if importer == "." || importer.is_empty() {
                ws.root.clone()
            } else {
                ws.root.join(importer)
            }
        })
        .or_else(|| project_dir.map(Path::to_path_buf));
    let overrides = prepare_override_resolution_state_with_warnings(
        OverrideResolutionInput {
            package,
            workspace_root: Some(workspace_root),
            workspace,
            project_dir: importer_dir.as_deref(),
            catalog_resolutions: &mut catalog_resolutions,
        },
        false,
    )?;
    let has_own_patches = package
        .lpm
        .as_ref()
        .is_some_and(|l| !l.patched_dependencies.is_empty());
    let has_root_patches = importer != "."
        && !importer.is_empty()
        && workspace_root
            .lpm
            .as_ref()
            .is_some_and(|l| !l.patched_dependencies.is_empty());
    let patches: HashMap<String, PatchedDependencyEntry> = if !has_own_patches && !has_root_patches
    {
        HashMap::new()
    } else {
        let mut merged = HashMap::new();
        if has_root_patches && let Some(root_lpm) = workspace_root.lpm.as_ref() {
            merged.extend(
                root_lpm
                    .patched_dependencies
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone())),
            );
        }
        if let Some(own_lpm) = package.lpm.as_ref() {
            merged.extend(
                own_lpm
                    .patched_dependencies
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone())),
            );
        }
        merged
    };
    let patch_fingerprint = patch_state::compute_fingerprint(&patches);
    let importer_patch_fingerprint = (!patches.is_empty()).then_some(patch_fingerprint.as_str());
    let auto_install_peers = package
        .lpm
        .as_ref()
        .and_then(|lpm| lpm.auto_install_peers)
        .or_else(|| {
            workspace_root
                .lpm
                .as_ref()
                .and_then(|lpm| lpm.auto_install_peers)
        })
        .or(global_auto_install_peers)
        .unwrap_or(true);
    let allow_unused_patches = resolve_allow_unused_patches(package, Some(workspace_root));
    let mut current = importer_snapshot_for_current_manifest(
        package,
        &overrides.lpm_overrides,
        overrides.overrides.as_ref(),
        overrides.resolutions.as_ref(),
        overrides.pnpm_overrides.as_ref(),
        overrides.override_catalogs,
        importer_patch_fingerprint,
        allow_unused_patches,
        overrides.package_extensions.fingerprint(),
        crate::resolution_mode_config::lockfile_resolution_mode(resolution_mode),
        auto_install_peers,
    );
    let global_config = lpm_cli_config::GlobalConfig::load();
    let dedupe_peers = super::setup::resolve_dedupe_peer_dependents(
        importer_dir.as_deref().unwrap_or_else(|| Path::new(".")),
        Some(package),
        Some(workspace_root),
        &global_config,
    );
    current.dedupe_peer_dependents = (!dedupe_peers).then_some(false);
    // Root-provider fingerprint is resolved per member from the projected lockfile later.
    current.workspace_root_peer_providers_fingerprint =
        locked.workspace_root_peer_providers_fingerprint.clone();
    let own_patches_fingerprint = if has_root_patches {
        package
            .lpm
            .as_ref()
            .filter(|l| !l.patched_dependencies.is_empty())
            .map(|l| patch_state::compute_fingerprint(&l.patched_dependencies))
    } else {
        None
    };
    let tolerate_legacy_pre_scoped_peers = !lockfile_scoped_peers && !locked.scoped_peers;
    let needs_legacy_root_patch_check = has_root_patches
        && locked.patches_fingerprint != current.patches_fingerprint
        && locked.patches_fingerprint.as_deref() == own_patches_fingerprint.as_deref();
    let root_locks_inherited = if needs_legacy_root_patch_check {
        if let Some(cache) = root_patch_cache {
            cache.root_locks_inherited_for_member(workspace_root, package)
        } else {
            let root_dir = workspace.map(|ws| ws.root.as_path());
            let root_locked_state = workspace_lockfile::existing_root_importer_patches(root_dir);
            let root_patches = workspace_root.lpm.as_ref().map(|l| &l.patched_dependencies);
            let expected_root_fp = root_patches
                .filter(|m| !m.is_empty())
                .map(patch_state::compute_fingerprint);
            let own_patches = package.lpm.as_ref().map(|l| &l.patched_dependencies);
            root_locked_state
                .as_ref()
                .is_some_and(|(locked_fp, locked_patches)| {
                    expected_root_fp.is_some()
                        && locked_fp.as_deref() == expected_root_fp.as_deref()
                        && root_patches.is_some_and(|rp| {
                            rp.iter()
                                .filter(|(k, _)| {
                                    own_patches.is_none_or(|own| !own.contains_key(*k))
                                })
                                .all(|(k, entry)| {
                                    locked_patches.get(k).is_some_and(|locked_rec| {
                                        locked_rec.path == entry.path
                                            && locked_rec.original_integrity
                                                == entry.original_integrity
                                            && root_dir.is_some_and(|dir| {
                                                crate::patch_fs::patch_artifact_sha256(
                                                    dir,
                                                    &entry.path,
                                                )
                                                .ok()
                                                .as_deref()
                                                    == Some(locked_rec.sha256.as_str())
                                            })
                                    })
                                })
                        })
                })
        }
    } else {
        false
    };
    let effective_current = normalize_legacy_inherited_root_patch_snapshot(
        &current,
        locked,
        root_locks_inherited,
        own_patches_fingerprint.as_deref(),
        allow_unused_patches,
    );
    if let Some(diff) = first_importer_snapshot_diff_with_legacy(
        &effective_current,
        locked,
        tolerate_legacy_pre_scoped_peers,
    ) {
        return Err(LpmError::Lockfile(format!(
            "Frozen lockfile mismatch\n  importer    {importer}\n  {}  {}\n  manifest    {}\n  lockfile    {}\n  hint        {}",
            diff.kind,
            diff.name,
            diff.manifest,
            diff.lockfile,
            super::frozen_mismatch_hint(),
        )));
    }
    Ok(())
}

/// The error of a frozen install given `--force`.
pub(super) fn frozen_force_refusal() -> LpmError {
    LpmError::Lockfile(
        "Frozen lockfile mismatch\n  flag        --force\n  hint        frozen installs cannot force fresh resolution; pass --no-frozen-lockfile for a mutable install"
            .into(),
    )
}

/// The error of a frozen install whose `lpm.lock` at `lockfile_path` is
/// missing or can't be read.
pub(super) fn unreadable_frozen_lockfile(
    lockfile_path: &Path,
    error: &lpm_lockfile::LockfileError,
) -> LpmError {
    if let lpm_lockfile::LockfileError::UnsupportedVersion {
        found,
        max_supported,
    } = error
    {
        return LpmError::Lockfile(format!(
            "Frozen lockfile error\n  lockfile    {}\n  error       unsupported lockfile version {found} (max supported: {max_supported})\n  hint        upgrade LPM before running a frozen install against this lockfile",
            lockfile_path.display(),
        ));
    }
    if lpm_lockfile::file_has_git_conflict_markers(lockfile_path) {
        return LpmError::Lockfile(format!(
            "Frozen lockfile error\n  lockfile    {}\n  error       lpm.lock contains unresolved git merge conflict markers\n  hint        run `lpm install` locally to repair and re-resolve lpm.lock, then commit the result",
            lockfile_path.display(),
        ));
    }
    LpmError::Lockfile(format!(
        "Frozen lockfile mismatch\n  lockfile    {}\n  error       {}\n  hint        run `lpm install` locally and commit lpm.lock before running a frozen install",
        lockfile_path.display(),
        error,
    ))
}

/// The error when an existing `lpm.lock` cannot be read or parsed on a
/// mutable install. Refuses to silently discard and overwrite the lockfile.
pub(super) fn unreadable_lockfile_error(
    lockfile_path: &Path,
    error: &lpm_lockfile::LockfileError,
) -> LpmError {
    match error {
        lpm_lockfile::LockfileError::UnsupportedVersion {
            found,
            max_supported,
        } => LpmError::Lockfile(format!(
            "{} uses lockfile version {found}, which is newer than the maximum version \
             ({max_supported}) supported by this version of LPM. Upgrade LPM before running \
             install; {} was left untouched.",
            lockfile_path.display(),
            lpm_lockfile::LOCKFILE_NAME,
        )),
        _ => LpmError::Lockfile(format!(
            "failed to read {}: {error}. Restore a valid {} from git, or delete {} and re-run \
             `lpm install` to regenerate it; {} was left untouched.",
            lockfile_path.display(),
            lpm_lockfile::LOCKFILE_NAME,
            lpm_lockfile::LOCKFILE_NAME,
            lpm_lockfile::LOCKFILE_NAME,
        )),
    }
}

pub(super) fn is_lockfile_not_found(error: &lpm_lockfile::LockfileError) -> bool {
    matches!(
        error,
        lpm_lockfile::LockfileError::NotFound(_)
            | lpm_lockfile::LockfileError::Read {
                kind: std::io::ErrorKind::NotFound,
                ..
            }
    )
}

pub(super) fn validate_install_lockfile_state(
    input: LockfileValidationInput<'_>,
) -> Result<LockfileValidationState, LpmError> {
    let current = current_importer_state(
        input.project_dir,
        input.package,
        input.workspace_root_package,
        input.workspace_root_dir,
        input.lpm_overrides,
        input.overrides,
        input.resolutions,
        input.pnpm_overrides,
        input.catalogs,
        input.package_extensions_fingerprint,
        input.resolution_mode,
        input.auto_install_peers,
    )?;
    let lockfile_for_validation = if workspace_lockfile::exists(input.lockfile_path)
        || input.frozen_lockfile_active
    {
        match workspace_lockfile::read_metadata_shared(input.lockfile_path) {
            Ok(lockfile) => Some(lockfile),
            Err(e) if input.frozen_lockfile_active => {
                return Err(unreadable_frozen_lockfile(input.lockfile_path, &e));
            }
            Err(e) if is_lockfile_not_found(&e) => None,
            Err(e) if matches!(e, lpm_lockfile::LockfileError::UnsupportedVersion { .. }) => {
                return Err(unreadable_lockfile_error(input.lockfile_path, &e));
            }
            Err(e) => {
                if let Ok(raw) = lpm_lockfile::read_conflicted_lockfile_text(input.lockfile_path)
                    && lpm_lockfile::has_git_conflict_markers(&raw)
                {
                    match lpm_lockfile::repair_conflicted_lockfile_with_selector(
                        &raw,
                        |_, ours_snap, theirs_snap| {
                            let ours_norm = ours_snap.without_projection();
                            let theirs_norm = theirs_snap.without_projection();
                            theirs_norm == current.importer_snapshot
                                && ours_norm != current.importer_snapshot
                        },
                    ) {
                        Ok(repaired) => {
                            let repaired_arc = if repaired
                                .merged_lockfile
                                .as_lockfile()
                                .has_workspace_projections()
                            {
                                match repaired.merged_lockfile.project_importer(".") {
                                    Ok(projected) => Arc::new(projected),
                                    Err(_) => repaired.merged_lockfile.as_arc(),
                                }
                            } else {
                                repaired.merged_lockfile.as_arc()
                            };
                            // Keep repaired lockfile in memory so read-only checks and failed
                            // installs never destroy conflict markers on disk before commit.
                            workspace_lockfile::set_standalone_repaired(
                                input.lockfile_path,
                                Arc::clone(&repaired_arc),
                            );
                            let message = if let Some(note) = &repaired.dropped_side_note {
                                format!(
                                    "Detected {} git merge conflict hunk(s) in {}; repaired ({note}) and continuing.",
                                    repaired.hunk_count,
                                    input.lockfile_path.display()
                                )
                            } else {
                                format!(
                                    "Detected {} git merge conflict hunk(s) in {}; repaired from both sides and continuing.",
                                    repaired.hunk_count,
                                    input.lockfile_path.display()
                                )
                            };
                            if input.json_output {
                                super::report_capture::push_structured_warning(serde_json::json!({
                                    "code": "lockfile_conflict_repaired",
                                    "hunk_count": repaired.hunk_count,
                                    "lockfile": input.lockfile_path.display().to_string(),
                                    "message": message,
                                }));
                            } else if repaired.dropped_side_note.is_some() {
                                crate::output::warn(&message);
                            } else {
                                crate::output::info(&message);
                            }
                            Some(repaired_arc)
                        }
                        Err(repair_err) => {
                            if lpm_lockfile::is_fatal_conflict_repair_error(&repair_err) {
                                return Err(LpmError::Lockfile(format!(
                                    "failed to repair git merge conflicts in {}: {repair_err}",
                                    input.lockfile_path.display()
                                )));
                            }
                            if !current.lockfile_patches.is_empty() {
                                return Err(LpmError::Lockfile(format!(
                                    "Patch lockfile mismatch\n  lockfile    {}\n  error       {}\n  hint        resolve the git merge conflict in lpm.lock and run `lpm install`",
                                    input.lockfile_path.display(),
                                    repair_err,
                                )));
                            }
                            let message = format!(
                                "Detected git merge conflict markers in {} that could not be merged cleanly ({repair_err}); resolving freshly from package.json.",
                                input.lockfile_path.display()
                            );
                            if input.json_output {
                                super::report_capture::push_structured_warning(serde_json::json!({
                                    "code": "lockfile_conflict_repaired",
                                    "lockfile": input.lockfile_path.display().to_string(),
                                    "message": message,
                                }));
                            } else {
                                crate::output::warn(&message);
                            }
                            None
                        }
                    }
                } else if !current.lockfile_patches.is_empty() {
                    return Err(LpmError::Lockfile(format!(
                        "Patch lockfile mismatch\n  lockfile    {}\n  error       {}\n  hint        run `lpm install` after restoring a readable lpm.lock",
                        input.lockfile_path.display(),
                        e,
                    )));
                } else {
                    return Err(unreadable_lockfile_error(input.lockfile_path, &e));
                }
            }
        }
    } else {
        None
    };
    let CurrentImporterState {
        patches: current_patches,
        inherited_root_keys,
        own_patches_fingerprint,
        allow_unused_patches,
        patch_fingerprint: current_patch_fingerprint,
        lockfile_patches: mut current_lockfile_patches,
        importer_snapshot: current_importer_snapshot,
    } = current.with_locked_root_providers(input.project_dir, lockfile_for_validation.as_deref());
    let root_patch_state = if inherited_root_keys.is_empty() {
        workspace_lockfile::RootImporterPatchState::Unavailable
    } else {
        workspace_lockfile::existing_root_importer_patch_state(input.workspace_root_dir)
    };
    let root_locked_patch_state = match &root_patch_state {
        workspace_lockfile::RootImporterPatchState::Present(fp, patches) => {
            Some((fp.clone(), patches.clone()))
        }
        workspace_lockfile::RootImporterPatchState::MissingRootImporter
        | workspace_lockfile::RootImporterPatchState::Unavailable => None,
    };
    let allow_missing_root_importer = !input.frozen_lockfile_active
        && matches!(
            root_patch_state,
            workspace_lockfile::RootImporterPatchState::MissingRootImporter
        )
        && lockfile_for_validation.as_ref().is_some_and(|lockfile| {
            lockfile.importers.get(".").is_some_and(|locked| {
                locked.patches_fingerprint != current_importer_snapshot.patches_fingerprint
                    && locked.patches_fingerprint.as_deref() == own_patches_fingerprint.as_deref()
            })
        });
    let lockfile_records_same_fingerprint = lockfile_for_validation
        .as_ref()
        .and_then(|lockfile| lockfile.importers.get("."))
        .is_some_and(|locked| {
            locked.patches_fingerprint == current_importer_snapshot.patches_fingerprint
        });
    let root_lockfile_unreadable = !inherited_root_keys.is_empty()
        && matches!(
            root_patch_state,
            workspace_lockfile::RootImporterPatchState::Unavailable
        )
        && input
            .workspace_root_dir
            .is_some_and(|root| root.join(lpm_lockfile::LOCKFILE_NAME).is_file());
    let allow_added_or_removed_selectors =
        !input.frozen_lockfile_active && !input.offline && !lockfile_records_same_fingerprint;
    if let Some(lockfile) = lockfile_for_validation.as_ref() {
        validate_lockfile_patch_records(
            input.lockfile_path,
            lockfile,
            &current_lockfile_patches,
            &inherited_root_keys,
            root_locked_patch_state.as_ref().map(|(_, patches)| patches),
            allow_missing_root_importer,
            allow_added_or_removed_selectors,
            root_lockfile_unreadable,
        )?;
        for (selector, record) in &mut current_lockfile_patches {
            if record.original_integrity.is_none()
                && let Some(locked) = lockfile.patches.get(selector)
            {
                record.applied = locked.applied.clone();
            }
        }
    }
    if input.frozen_lockfile_active {
        if input.force {
            return Err(frozen_force_refusal());
        }
        let lockfile = lockfile_for_validation
            .as_ref()
            .expect("frozen lockfile validation loaded lockfile or returned");
        // Workspace targets receive a package-stripped metadata projection here;
        // the enclosing WorkspaceLockfileCoordinator already verifies the
        // complete union once in `validate_frozen_preflight`.
        if workspace_lockfile::active() {
            workspace_lockfile::validate_active_frozen_preflight()?;
        } else {
            lpm_lockfile::verify_frozen_fixed_point_for_layout(lockfile, Some(false))
                .map_err(|e| LpmError::Lockfile(e.to_string()))?;
        }
        let root_locks_inherited = root_locks_inherited_patches(
            input.workspace_root_package,
            &inherited_root_keys,
            &current_lockfile_patches,
            root_locked_patch_state.as_ref(),
        );
        validate_frozen_importer_snapshot(
            input.lockfile_path,
            lockfile,
            &current_importer_snapshot,
            root_locks_inherited,
            own_patches_fingerprint.as_deref(),
            allow_unused_patches,
        )?;
    }

    let workspace_root_provider_state_changed = current_importer_snapshot
        .workspace_root_peer_providers_fingerprint
        .as_deref()
        .is_some_and(|current| {
            lockfile_for_validation
                .as_ref()
                .and_then(|lockfile| lockfile.importers.get("."))
                .and_then(|importer| {
                    importer
                        .workspace_root_peer_providers_fingerprint
                        .as_deref()
                })
                != Some(current)
        });
    let locked_importer = lockfile_for_validation
        .as_ref()
        .and_then(|lockfile| lockfile.importers.get("."));
    let fixed_point_needs_rewrite = !input.frozen_lockfile_active
        && !workspace_lockfile::active()
        && lockfile_for_validation.as_ref().is_some_and(|lockfile| {
            lpm_lockfile::verify_frozen_fixed_point_for_layout(lockfile, Some(false)).is_err()
        });
    let importer_snapshot_changed =
        fixed_point_needs_rewrite || locked_importer != Some(&current_importer_snapshot);
    let authoritative_locked_importer =
        locked_importer.filter(|locked| importer_snapshot_is_authoritative(locked));
    let overrides_match_lockfile = authoritative_locked_importer
        .map(|locked| importer_overrides_match(locked, &current_importer_snapshot));
    let changed_override_set = authoritative_locked_importer
        .filter(|locked| !importer_overrides_match(locked, &current_importer_snapshot))
        .map(|locked| diff_changed_override_set(locked, &current_importer_snapshot));
    let prior_verified_provenance = lockfile_for_validation
        .as_ref()
        .map(|lockfile| lockfile.provenance.clone())
        .unwrap_or_default();

    Ok(LockfileValidationState {
        current_patches,
        allow_unused_patches,
        current_patch_fingerprint,
        current_lockfile_patches,
        current_importer_snapshot,
        prior_verified_provenance,
        workspace_root_provider_state_changed,
        importer_snapshot_changed,
        overrides_match_lockfile,
        changed_override_set,
        loaded_lockfile: lockfile_for_validation,
    })
}

fn parse_importer_override_set(
    snapshot: &lpm_lockfile::ImporterSnapshot,
) -> Result<lpm_resolver::OverrideSet, lpm_resolver::OverrideError> {
    let to_hash = |map: &BTreeMap<String, String>| -> HashMap<String, String> {
        map.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
    };
    lpm_resolver::OverrideSet::parse_with_pnpm_overrides(
        &to_hash(&snapshot.lpm_overrides),
        &to_hash(&snapshot.overrides),
        &to_hash(&snapshot.resolutions),
        &to_hash(&snapshot.pnpm_overrides),
    )
}

fn diff_changed_override_set(
    locked: &lpm_lockfile::ImporterSnapshot,
    current: &lpm_lockfile::ImporterSnapshot,
) -> ChangedOverrides {
    match (
        parse_importer_override_set(locked),
        parse_importer_override_set(current),
    ) {
        (Ok(locked), Ok(current)) => ChangedOverrides::Diff { locked, current },
        // Fail closed when either override map fails to parse so stale pins never survive.
        _ => ChangedOverrides::DropAll,
    }
}

fn importer_overrides_match(
    locked: &lpm_lockfile::ImporterSnapshot,
    current: &lpm_lockfile::ImporterSnapshot,
) -> bool {
    locked.lpm_overrides == current.lpm_overrides
        && locked.overrides == current.overrides
        && locked.resolutions == current.resolutions
        && locked.pnpm_overrides == current.pnpm_overrides
}

fn root_locks_inherited_patches(
    workspace_root_package: Option<&lpm_workspace::PackageJson>,
    inherited_root_keys: &HashSet<String>,
    current_lockfile_patches: &lpm_lockfile::LockfilePatches,
    root_locked_patch_state: Option<&(Option<String>, lpm_lockfile::LockfilePatches)>,
) -> bool {
    if inherited_root_keys.is_empty() {
        return false;
    }
    let expected_root_fp = workspace_root_package
        .and_then(|root| root.lpm.as_ref())
        .filter(|lpm| !lpm.patched_dependencies.is_empty())
        .map(|lpm| patch_state::compute_fingerprint(&lpm.patched_dependencies));
    root_locked_patch_state.is_some_and(|(root_fp, root_patches)| {
        expected_root_fp.is_some()
            && root_fp.as_deref() == expected_root_fp.as_deref()
            && inherited_root_keys.iter().all(|selector| {
                current_lockfile_patches.get(selector).is_some_and(|cur| {
                    root_patches.get(selector).is_some_and(|locked| {
                        cur.path == locked.path
                            && cur.sha256 == locked.sha256
                            && cur.original_integrity == locked.original_integrity
                    })
                })
            })
    })
}

fn normalize_legacy_inherited_root_patch_snapshot<'a>(
    current: &'a lpm_lockfile::ImporterSnapshot,
    locked: &lpm_lockfile::ImporterSnapshot,
    has_inherited_root_patches: bool,
    own_patches_fingerprint: Option<&str>,
    allow_unused_patches: bool,
) -> std::borrow::Cow<'a, lpm_lockfile::ImporterSnapshot> {
    if has_inherited_root_patches
        && locked.patches_fingerprint != current.patches_fingerprint
        && locked.patches_fingerprint.as_deref() == own_patches_fingerprint
    {
        let mut adjusted = current.clone();
        adjusted.patches_fingerprint = locked.patches_fingerprint.clone();
        adjusted.allow_unused_patches =
            (allow_unused_patches && adjusted.patches_fingerprint.is_some()).then_some(true);
        return std::borrow::Cow::Owned(adjusted);
    }
    std::borrow::Cow::Borrowed(current)
}

fn validate_frozen_importer_snapshot(
    lockfile_path: &Path,
    lockfile: &lpm_lockfile::Lockfile,
    current: &lpm_lockfile::ImporterSnapshot,
    has_inherited_root_patches: bool,
    own_patches_fingerprint: Option<&str>,
    allow_unused_patches: bool,
) -> Result<(), LpmError> {
    if lockfile.metadata.lockfile_version < MIN_FROZEN_LOCKFILE_VERSION {
        if lockfile.metadata.resolved_with.as_deref()
            == Some(lpm_migrate::MIGRATED_LOCKFILE_RESOLVER)
        {
            return Err(LpmError::Lockfile(format!(
                "Frozen lockfile mismatch\n  lockfile    {} (v{}, unfinalized migration seed)\n  reason      this lockfile was converted by `lpm migrate` and has no exact package-instance graph yet\n  hint        run `lpm install --no-frozen-lockfile` once locally and commit the updated lpm.lock",
                lockfile_path.display(),
                lockfile.metadata.lockfile_version,
            )));
        }
        return Err(LpmError::Lockfile(format!(
            "Frozen lockfile mismatch\n  lockfile    {}\n  found       v{}\n  required    v{}\n  reason      lockfile has no exact package-instance graph\n  hint        run `lpm install` locally and commit lpm.lock before running a frozen install",
            lockfile_path.display(),
            lockfile.metadata.lockfile_version,
            MIN_FROZEN_LOCKFILE_VERSION,
        )));
    }
    let Some(locked) = lockfile.importers.get(".") else {
        if legacy_empty_lockfile_matches_importer(lockfile, current) {
            return Ok(());
        }
        return Err(LpmError::Lockfile(format!(
            "Frozen lockfile mismatch\n  lockfile    {}\n  importer    .\n  hint        run `lpm install` locally and commit lpm.lock",
            lockfile_path.display()
        )));
    };

    let tolerate_legacy_pre_scoped_peers = !lockfile.metadata.scoped_peers && !locked.scoped_peers;
    let effective_current = normalize_legacy_inherited_root_patch_snapshot(
        current,
        locked,
        has_inherited_root_patches,
        own_patches_fingerprint,
        allow_unused_patches,
    );
    if let Some(diff) = first_importer_snapshot_diff_with_legacy(
        &effective_current,
        locked,
        tolerate_legacy_pre_scoped_peers,
    ) {
        return Err(LpmError::Lockfile(format!(
            "Frozen lockfile mismatch\n  {}  {}\n  manifest    {}\n  lockfile    {}\n  hint        {}",
            diff.kind,
            diff.name,
            diff.manifest,
            diff.lockfile,
            super::frozen_mismatch_hint(),
        )));
    }

    Ok(())
}

fn legacy_empty_lockfile_matches_importer(
    lockfile: &lpm_lockfile::Lockfile,
    current: &lpm_lockfile::ImporterSnapshot,
) -> bool {
    let empty_importer = lpm_lockfile::ImporterSnapshot {
        auto_install_peers: current.auto_install_peers,
        ..Default::default()
    };
    current == &empty_importer
        && lockfile.importers.is_empty()
        && lockfile.patches.is_empty()
        && lockfile.catalogs.is_empty()
        && lockfile.provenance.is_empty()
        && lockfile.packages.is_empty()
        && lockfile.root_aliases.is_empty()
        && lockfile.ambient_peer_installs.is_empty()
        && !lockfile.metadata.auto_isolated_peer_conflicts
}

#[allow(clippy::too_many_arguments)]
fn validate_lockfile_patch_records(
    lockfile_path: &Path,
    lockfile: &lpm_lockfile::Lockfile,
    current: &lpm_lockfile::LockfilePatches,
    inherited_root_keys: &HashSet<String>,
    root_locked_patches: Option<&lpm_lockfile::LockfilePatches>,
    allow_missing_root_importer: bool,
    allow_added_or_removed_selectors: bool,
    root_lockfile_unreadable: bool,
) -> Result<(), LpmError> {
    let Some(diff) = first_lockfile_patch_diff(
        current,
        &lockfile.patches,
        inherited_root_keys,
        root_locked_patches,
        allow_missing_root_importer,
        allow_added_or_removed_selectors,
        root_lockfile_unreadable,
    ) else {
        return Ok(());
    };
    Err(LpmError::Lockfile(format!(
        "Patch lockfile mismatch\n  patch       {}\n  field       {}\n  current     {}\n  lockfile    {}\n  file        {}\n  hint        restore the patch file recorded in lpm.lock, re-run `lpm patch` and `lpm patch-commit`, or remove it with `lpm patch-remove {}`",
        diff.selector,
        diff.field,
        diff.current,
        diff.lockfile,
        lockfile_path.display(),
        diff.selector,
    )))
}

struct LockfilePatchDiff {
    selector: String,
    field: &'static str,
    current: String,
    lockfile: String,
}

fn first_lockfile_patch_diff(
    current: &lpm_lockfile::LockfilePatches,
    locked: &lpm_lockfile::LockfilePatches,
    inherited_root_keys: &HashSet<String>,
    root_locked_patches: Option<&lpm_lockfile::LockfilePatches>,
    allow_missing_root_importer: bool,
    allow_added_or_removed_selectors: bool,
    root_lockfile_unreadable: bool,
) -> Option<LockfilePatchDiff> {
    if current.len() == locked.len()
        && current
            .iter()
            .zip(locked.iter())
            .all(|((ck, cv), (lk, lv))| {
                ck == lk
                    && cv.path == lv.path
                    && cv.sha256 == lv.sha256
                    && cv.original_integrity == lv.original_integrity
            })
    {
        return None;
    }
    let selectors: BTreeSet<&String> = current.keys().chain(locked.keys()).collect();
    for selector in selectors {
        match (current.get(selector), locked.get(selector)) {
            (Some(current), Some(locked)) => {
                if current.path != locked.path {
                    return Some(LockfilePatchDiff {
                        selector: selector.clone(),
                        field: "path",
                        current: current.path.clone(),
                        lockfile: locked.path.clone(),
                    });
                }
                if current.sha256 != locked.sha256 {
                    return Some(LockfilePatchDiff {
                        selector: selector.clone(),
                        field: "sha256",
                        current: current.sha256.clone(),
                        lockfile: locked.sha256.clone(),
                    });
                }
                if current.original_integrity != locked.original_integrity {
                    return Some(LockfilePatchDiff {
                        selector: selector.clone(),
                        field: "original-integrity",
                        current: current
                            .original_integrity
                            .clone()
                            .unwrap_or_else(|| "<absent>".to_string()),
                        lockfile: locked
                            .original_integrity
                            .clone()
                            .unwrap_or_else(|| "<absent>".to_string()),
                    });
                }
            }
            (Some(current), None) => {
                if inherited_root_keys.contains(selector) {
                    if let Some(root_locked) =
                        root_locked_patches.and_then(|patches| patches.get(selector))
                    {
                        if current.path != root_locked.path {
                            return Some(LockfilePatchDiff {
                                selector: selector.clone(),
                                field: "path",
                                current: current.path.clone(),
                                lockfile: root_locked.path.clone(),
                            });
                        }
                        if current.sha256 != root_locked.sha256 {
                            return Some(LockfilePatchDiff {
                                selector: selector.clone(),
                                field: "sha256",
                                current: current.sha256.clone(),
                                lockfile: root_locked.sha256.clone(),
                            });
                        }
                        if current.original_integrity != root_locked.original_integrity {
                            return Some(LockfilePatchDiff {
                                selector: selector.clone(),
                                field: "original-integrity",
                                current: current
                                    .original_integrity
                                    .clone()
                                    .unwrap_or_else(|| "<absent>".to_string()),
                                lockfile: root_locked
                                    .original_integrity
                                    .clone()
                                    .unwrap_or_else(|| "<absent>".to_string()),
                            });
                        }
                        continue;
                    }
                    if allow_missing_root_importer
                        || (allow_added_or_removed_selectors && !root_lockfile_unreadable)
                    {
                        continue;
                    }
                } else if allow_added_or_removed_selectors {
                    continue;
                }
                return Some(LockfilePatchDiff {
                    selector: selector.clone(),
                    field: "record",
                    current: format!(
                        "{} {} {}",
                        current.path,
                        current.sha256,
                        current.original_integrity.as_deref().unwrap_or("<range>")
                    ),
                    lockfile: "<absent>".to_string(),
                });
            }
            (None, Some(locked)) => {
                if allow_added_or_removed_selectors {
                    continue;
                }
                return Some(LockfilePatchDiff {
                    selector: selector.clone(),
                    field: "record",
                    current: "<absent>".to_string(),
                    lockfile: format!(
                        "{} {} {}",
                        locked.path,
                        locked.sha256,
                        locked.original_integrity.as_deref().unwrap_or("<range>")
                    ),
                });
            }
            (None, None) => {}
        }
    }
    None
}

fn first_importer_snapshot_diff_with_legacy(
    current: &lpm_lockfile::ImporterSnapshot,
    locked: &lpm_lockfile::ImporterSnapshot,
    tolerate_legacy_pre_scoped_peers: bool,
) -> Option<MapDiff> {
    compare_string_maps("dependency", &current.dependencies, &locked.dependencies)
        .or_else(|| {
            compare_string_maps(
                "dev dependency",
                &current.dev_dependencies,
                &locked.dev_dependencies,
            )
        })
        .or_else(|| {
            compare_string_maps(
                "optional dependency",
                &current.optional_dependencies,
                &locked.optional_dependencies,
            )
        })
        .or_else(|| {
            compare_string_maps(
                "peer dependency",
                &current.peer_dependencies,
                &locked.peer_dependencies,
            )
        })
        .or_else(|| {
            if tolerate_legacy_pre_scoped_peers && locked.optional_peer_dependencies.is_empty() {
                return None;
            }
            let mut cur = current.optional_peer_dependencies.clone();
            cur.sort();
            cur.dedup();
            let mut lck = locked.optional_peer_dependencies.clone();
            lck.sort();
            lck.dedup();
            (cur != lck).then(|| MapDiff {
                kind: "optional peer dependencies",
                name: "peerDependenciesMeta".to_string(),
                manifest: cur.join(", "),
                lockfile: lck.join(", "),
            })
        })
        .or_else(|| {
            compare_string_maps(
                "lpm override",
                &current.lpm_overrides,
                &locked.lpm_overrides,
            )
        })
        .or_else(|| compare_string_maps("override", &current.overrides, &locked.overrides))
        .or_else(|| compare_string_maps("resolution", &current.resolutions, &locked.resolutions))
        .or_else(|| {
            compare_string_maps(
                "pnpm override",
                &current.pnpm_overrides,
                &locked.pnpm_overrides,
            )
        })
        .or_else(|| compare_nested_string_maps("catalog", &current.catalogs, &locked.catalogs))
        .or_else(|| {
            compare_option(
                "patches",
                &current.patches_fingerprint,
                &locked.patches_fingerprint,
            )
        })
        .or_else(|| {
            let cur = current.allow_unused_patches.unwrap_or(false);
            let lck = locked.allow_unused_patches.unwrap_or(false);
            (cur != lck).then(|| MapDiff {
                kind: "patch policy",
                name: "allowUnusedPatches".to_string(),
                manifest: cur.to_string(),
                lockfile: lck.to_string(),
            })
        })
        .or_else(|| {
            compare_option(
                "peer dependency rules",
                &current.peer_dependency_rules_fingerprint,
                &locked.peer_dependency_rules_fingerprint,
            )
        })
        .or_else(|| {
            compare_option(
                "package extensions",
                &current.package_extensions_fingerprint,
                &locked.package_extensions_fingerprint,
            )
        })
        .or_else(|| {
            compare_option(
                "resolution mode",
                &current.resolution_mode,
                &locked.resolution_mode,
            )
        })
        .or_else(|| {
            let manifest = current.auto_install_peers.map(|value| value.to_string());
            let lockfile = locked.auto_install_peers.map(|value| value.to_string());
            compare_option("auto install peers", &manifest, &lockfile)
        })
        .or_else(|| {
            let cur = current.dedupe_peer_dependents.unwrap_or(true);
            let lck = locked.dedupe_peer_dependents.unwrap_or(true);
            if tolerate_legacy_pre_scoped_peers && locked.dedupe_peer_dependents.is_none() && cur {
                return None;
            }
            (cur != lck).then(|| MapDiff {
                kind: "peer resolution policy",
                name: "dedupePeerDependents".to_string(),
                manifest: cur.to_string(),
                lockfile: lck.to_string(),
            })
        })
        .or_else(|| {
            compare_option(
                "workspace root peer providers",
                &current.workspace_root_peer_providers_fingerprint,
                &locked.workspace_root_peer_providers_fingerprint,
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_rule_fingerprint_is_independent_of_semantically_irrelevant_order() {
        let first = lpm_workspace::PeerDependencyRules {
            ignore_missing: vec!["vite".to_string(), "rollup".to_string()],
            allowed_versions: HashMap::from([
                ("vitest>vite".to_string(), "^8.0.0".to_string()),
                ("plugin>rollup".to_string(), "^4.0.0".to_string()),
            ]),
            allow_any: vec!["typescript".to_string(), "eslint".to_string()],
        };
        let second = lpm_workspace::PeerDependencyRules {
            ignore_missing: vec!["rollup".to_string(), "vite".to_string()],
            allowed_versions: HashMap::from([
                ("plugin>rollup".to_string(), "^4.0.0".to_string()),
                ("vitest>vite".to_string(), "^8.0.0".to_string()),
            ]),
            allow_any: vec!["eslint".to_string(), "typescript".to_string()],
        };

        assert_eq!(
            peer_rules_fingerprint_for_rules(&first),
            peer_rules_fingerprint_for_rules(&second)
        );
    }

    fn run_validation(dir: &Path, force: bool) -> Result<LockfileValidationState, LpmError> {
        let pkg: lpm_workspace::PackageJson =
            serde_json::from_str(r#"{"name":"app","version":"1.0.0"}"#).unwrap();
        let empty = HashMap::new();
        let empty_catalogs = HashMap::new();
        validate_install_lockfile_state(LockfileValidationInput {
            project_dir: dir,
            lockfile_path: &dir.join(lpm_lockfile::LOCKFILE_NAME),
            package: &pkg,
            workspace_root_package: None,
            workspace_root_dir: None,
            lpm_overrides: &empty,
            overrides: &empty,
            resolutions: &empty,
            pnpm_overrides: &empty,
            catalogs: &empty_catalogs,
            package_extensions_fingerprint: None,
            resolution_mode: None,
            auto_install_peers: true,
            frozen_lockfile_active: false,
            offline: false,
            force,
            json_output: true,
        })
    }

    #[test]
    fn mutable_install_accepts_absent_lockfile() {
        let dir = tempfile::tempdir().unwrap();
        let state = run_validation(dir.path(), false).unwrap();
        assert!(state.loaded_lockfile.is_none());
    }

    #[test]
    fn workspace_member_inherits_root_patches_with_root_relative_paths_and_local_override() {
        let dir = tempfile::tempdir().unwrap();
        let root_dir = dir.path();
        let member_dir = root_dir.join("packages/app");
        std::fs::create_dir_all(root_dir.join("patches")).unwrap();
        std::fs::create_dir_all(member_dir.join("patches")).unwrap();
        std::fs::write(root_dir.join("patches/a@1.0.0.patch"), "--- a\n+++ b\n").unwrap();
        std::fs::write(
            root_dir.join("patches/b@1.0.0.patch"),
            "--- root\n+++ root\n",
        )
        .unwrap();
        std::fs::write(
            member_dir.join("patches/b@1.0.0.patch"),
            "--- local\n+++ local\n",
        )
        .unwrap();

        let root_pkg: lpm_workspace::PackageJson = serde_json::from_str(
            r#"{
                "name": "root",
                "lpm": {
                    "patchedDependencies": {
                        "a@1.0.0": { "path": "patches/a@1.0.0.patch", "originalIntegrity": "sha512-AAA" },
                        "b@1.0.0": { "path": "patches/b@1.0.0.patch", "originalIntegrity": "sha512-ROOT" }
                    }
                }
            }"#,
        )
        .unwrap();
        let member_pkg: lpm_workspace::PackageJson = serde_json::from_str(
            r#"{
                "name": "app",
                "lpm": {
                    "patchedDependencies": {
                        "b@1.0.0": { "path": "patches/b@1.0.0.patch", "originalIntegrity": "sha512-LOCAL" }
                    }
                }
            }"#,
        )
        .unwrap();

        let empty = HashMap::new();
        let empty_catalogs = HashMap::new();
        let state = validate_install_lockfile_state(LockfileValidationInput {
            project_dir: &member_dir,
            lockfile_path: &root_dir.join(lpm_lockfile::LOCKFILE_NAME),
            package: &member_pkg,
            workspace_root_package: Some(&root_pkg),
            workspace_root_dir: Some(root_dir),
            lpm_overrides: &empty,
            overrides: &empty,
            resolutions: &empty,
            pnpm_overrides: &empty,
            catalogs: &empty_catalogs,
            package_extensions_fingerprint: None,
            resolution_mode: None,
            auto_install_peers: true,
            frozen_lockfile_active: false,
            offline: false,
            force: false,
            json_output: true,
        })
        .unwrap();

        assert!(state.current_patches.contains_key("a@1.0.0"));
        assert_eq!(
            state.current_patches["b@1.0.0"]
                .original_integrity
                .as_deref(),
            Some("sha512-LOCAL"),
            "member patch must win over workspace root patch on conflict"
        );
        assert!(state.current_lockfile_patches.contains_key("a@1.0.0"));
        assert!(state.current_lockfile_patches.contains_key("b@1.0.0"));
    }

    #[test]
    fn legacy_lockfile_without_member_inherited_root_patch_passes_frozen_and_mutable() {
        let dir = tempfile::tempdir().unwrap();
        let root_dir = dir.path();
        let member_dir = root_dir.join("packages/app");
        std::fs::create_dir_all(root_dir.join("patches")).unwrap();
        std::fs::create_dir_all(&member_dir).unwrap();
        std::fs::write(root_dir.join("patches/a@1.0.0.patch"), "--- a\n+++ b\n").unwrap();

        let root_pkg: lpm_workspace::PackageJson = serde_json::from_str(
            r#"{
                "name": "root",
                "workspaces": ["packages/*"],
                "lpm": {
                    "allowUnusedPatches": true,
                    "patchedDependencies": {
                        "a@1.0.0": { "path": "patches/a@1.0.0.patch", "originalIntegrity": "sha512-AAA" }
                    }
                }
            }"#,
        )
        .unwrap();
        let member_pkg: lpm_workspace::PackageJson = serde_json::from_str(
            r#"{
                "name": "app",
                "version": "1.0.0"
            }"#,
        )
        .unwrap();

        let root_patches = &root_pkg.lpm.as_ref().unwrap().patched_dependencies;
        let locked_root_patches =
            patch_state::lockfile_patches_from_manifest(root_dir, root_patches).unwrap();
        let root_fp = patch_state::compute_fingerprint(root_patches);
        let mut root_lock = lpm_lockfile::Lockfile::new();
        root_lock.importers.insert(
            ".".to_string(),
            lpm_lockfile::ImporterSnapshot {
                auto_install_peers: Some(true),
                patches_fingerprint: Some(root_fp),
                allow_unused_patches: Some(true),
                patches: locked_root_patches,
                ..Default::default()
            },
        );
        root_lock
            .write_to_file(&root_dir.join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        let mut legacy_lock = lpm_lockfile::Lockfile::new();
        legacy_lock.importers.insert(
            ".".to_string(),
            lpm_lockfile::ImporterSnapshot {
                auto_install_peers: Some(true),
                ..Default::default()
            },
        );
        let lockfile_path = member_dir.join(lpm_lockfile::LOCKFILE_NAME);
        legacy_lock.write_to_file(&lockfile_path).unwrap();

        let empty = HashMap::new();
        let empty_catalogs = HashMap::new();
        let mutable_state = validate_install_lockfile_state(LockfileValidationInput {
            project_dir: &member_dir,
            lockfile_path: &lockfile_path,
            package: &member_pkg,
            workspace_root_package: Some(&root_pkg),
            workspace_root_dir: Some(root_dir),
            lpm_overrides: &empty,
            overrides: &empty,
            resolutions: &empty,
            pnpm_overrides: &empty,
            catalogs: &empty_catalogs,
            package_extensions_fingerprint: None,
            resolution_mode: None,
            auto_install_peers: true,
            frozen_lockfile_active: false,
            offline: false,
            force: false,
            json_output: true,
        })
        .expect("mutable install must accept legacy member lockfile missing root patch record");
        assert!(
            mutable_state.importer_snapshot_changed,
            "mutable install must upgrade legacy member snapshot with inherited root patch fingerprint"
        );

        validate_install_lockfile_state(LockfileValidationInput {
            project_dir: &member_dir,
            lockfile_path: &lockfile_path,
            package: &member_pkg,
            workspace_root_package: Some(&root_pkg),
            workspace_root_dir: Some(root_dir),
            lpm_overrides: &empty,
            overrides: &empty,
            resolutions: &empty,
            pnpm_overrides: &empty,
            catalogs: &empty_catalogs,
            package_extensions_fingerprint: None,
            resolution_mode: None,
            auto_install_peers: true,
            frozen_lockfile_active: true,
            offline: false,
            force: false,
            json_output: true,
        })
        .expect("frozen install must accept legacy member lockfile missing root patch record");
    }

    #[test]
    fn inherited_root_patch_with_invalid_key_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let root_dir = dir.path();
        let member_dir = root_dir.join("packages/app");
        std::fs::create_dir_all(root_dir.join("patches")).unwrap();
        std::fs::create_dir_all(&member_dir).unwrap();
        std::fs::write(root_dir.join("patches/bad.patch"), "--- a\n+++ b\n").unwrap();

        let root_pkg: lpm_workspace::PackageJson = serde_json::from_str(
            r#"{
                "name": "root",
                "lpm": {
                    "patchedDependencies": {
                        "bad@@version": { "path": "patches/bad.patch" }
                    }
                }
            }"#,
        )
        .unwrap();
        let member_pkg: lpm_workspace::PackageJson =
            serde_json::from_str(r#"{"name": "app"}"#).unwrap();

        let empty = HashMap::new();
        let empty_catalogs = HashMap::new();
        let err = validate_install_lockfile_state(LockfileValidationInput {
            project_dir: &member_dir,
            lockfile_path: &root_dir.join(lpm_lockfile::LOCKFILE_NAME),
            package: &member_pkg,
            workspace_root_package: Some(&root_pkg),
            workspace_root_dir: Some(root_dir),
            lpm_overrides: &empty,
            overrides: &empty,
            resolutions: &empty,
            pnpm_overrides: &empty,
            catalogs: &empty_catalogs,
            package_extensions_fingerprint: None,
            resolution_mode: None,
            auto_install_peers: true,
            frozen_lockfile_active: false,
            offline: false,
            force: false,
            json_output: true,
        })
        .err()
        .expect("invalid inherited root patch key must be rejected");
        assert!(
            err.to_string().contains("bad@@version"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn frozen_member_install_rejects_unlocked_or_tampered_root_patch() {
        let dir = tempfile::tempdir().unwrap();
        let root_dir = dir.path();
        let member_dir = root_dir.join("packages/app");
        std::fs::create_dir_all(root_dir.join("patches")).unwrap();
        std::fs::create_dir_all(&member_dir).unwrap();
        std::fs::write(root_dir.join("patches/a@1.0.0.patch"), "--- a\n+++ b\n").unwrap();

        let root_pkg: lpm_workspace::PackageJson = serde_json::from_str(
            r#"{
                "name": "root",
                "workspaces": ["packages/*"],
                "lpm": {
                    "allowUnusedPatches": true,
                    "patchedDependencies": {
                        "a@1.0.0": { "path": "patches/a@1.0.0.patch", "originalIntegrity": "sha512-AAA" }
                    }
                }
            }"#,
        )
        .unwrap();
        let member_pkg: lpm_workspace::PackageJson = serde_json::from_str(
            r#"{
                "name": "app",
                "version": "1.0.0"
            }"#,
        )
        .unwrap();

        // Case 1: root lpm.lock has NO record for the newly added root patch.
        let mut unlocked_root_lock = lpm_lockfile::Lockfile::new();
        unlocked_root_lock.importers.insert(
            ".".to_string(),
            lpm_lockfile::ImporterSnapshot {
                auto_install_peers: Some(true),
                ..Default::default()
            },
        );
        unlocked_root_lock
            .write_to_file(&root_dir.join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        let mut member_lock = lpm_lockfile::Lockfile::new();
        member_lock.importers.insert(
            ".".to_string(),
            lpm_lockfile::ImporterSnapshot {
                auto_install_peers: Some(true),
                ..Default::default()
            },
        );
        let member_lock_path = member_dir.join(lpm_lockfile::LOCKFILE_NAME);
        member_lock.write_to_file(&member_lock_path).unwrap();

        let empty = HashMap::new();
        let empty_catalogs = HashMap::new();
        let err = validate_install_lockfile_state(LockfileValidationInput {
            project_dir: &member_dir,
            lockfile_path: &member_lock_path,
            package: &member_pkg,
            workspace_root_package: Some(&root_pkg),
            workspace_root_dir: Some(root_dir),
            lpm_overrides: &empty,
            overrides: &empty,
            resolutions: &empty,
            pnpm_overrides: &empty,
            catalogs: &empty_catalogs,
            package_extensions_fingerprint: None,
            resolution_mode: None,
            auto_install_peers: true,
            frozen_lockfile_active: true,
            offline: false,
            force: false,
            json_output: true,
        })
        .err()
        .expect("frozen member install must reject unlocked root patch");
        assert!(
            err.to_string().contains("Patch lockfile mismatch"),
            "unexpected error: {err}"
        );

        // Case 2: root lpm.lock locks original sha256, then the root .patch file is tampered.
        let root_patches = &root_pkg.lpm.as_ref().unwrap().patched_dependencies;
        let locked_root_patches =
            patch_state::lockfile_patches_from_manifest(root_dir, root_patches).unwrap();
        let root_fp = patch_state::compute_fingerprint(root_patches);
        let mut locked_root_lock = lpm_lockfile::Lockfile::new();
        locked_root_lock.importers.insert(
            ".".to_string(),
            lpm_lockfile::ImporterSnapshot {
                auto_install_peers: Some(true),
                patches_fingerprint: Some(root_fp),
                allow_unused_patches: Some(true),
                patches: locked_root_patches,
                ..Default::default()
            },
        );
        locked_root_lock
            .write_to_file(&root_dir.join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        // Tamper with the root patch file on disk.
        std::fs::write(
            root_dir.join("patches/a@1.0.0.patch"),
            "--- a\n+++ tampered\n",
        )
        .unwrap();
        let err = validate_install_lockfile_state(LockfileValidationInput {
            project_dir: &member_dir,
            lockfile_path: &member_lock_path,
            package: &member_pkg,
            workspace_root_package: Some(&root_pkg),
            workspace_root_dir: Some(root_dir),
            lpm_overrides: &empty,
            overrides: &empty,
            resolutions: &empty,
            pnpm_overrides: &empty,
            catalogs: &empty_catalogs,
            package_extensions_fingerprint: None,
            resolution_mode: None,
            auto_install_peers: true,
            frozen_lockfile_active: true,
            offline: false,
            force: false,
            json_output: true,
        })
        .err()
        .expect("frozen member install must reject tampered root patch file");
        assert!(
            err.to_string().contains("sha256"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn mutable_install_upgrades_legacy_member_only_lockfile_while_frozen_rejects() {
        let dir = tempfile::tempdir().unwrap();
        let root_dir = dir.path();
        let member_dir = root_dir.join("packages/app");
        std::fs::create_dir_all(root_dir.join("patches")).unwrap();
        std::fs::create_dir_all(&member_dir).unwrap();
        std::fs::write(root_dir.join("patches/a@1.0.0.patch"), "--- a\n+++ b\n").unwrap();

        let root_pkg: lpm_workspace::PackageJson = serde_json::from_str(
            r#"{
                "name": "root",
                "workspaces": ["packages/*"],
                "lpm": {
                    "allowUnusedPatches": true,
                    "patchedDependencies": {
                        "a@1.0.0": { "path": "patches/a@1.0.0.patch", "originalIntegrity": "sha512-AAA" }
                    }
                }
            }"#,
        )
        .unwrap();
        let member_pkg: lpm_workspace::PackageJson = serde_json::from_str(
            r#"{
                "name": "app",
                "version": "1.0.0"
            }"#,
        )
        .unwrap();

        // Legacy member-only workspace lockfile: has `packages/app` importer, NO `.` root importer.
        let mut workspace_lock = lpm_lockfile::Lockfile::new();
        workspace_lock.importers.insert(
            "packages/app".to_string(),
            lpm_lockfile::ImporterSnapshot {
                auto_install_peers: Some(true),
                ..Default::default()
            },
        );
        workspace_lock
            .write_to_file(&root_dir.join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        let mut projected_member_lock = lpm_lockfile::Lockfile::new();
        projected_member_lock.importers.insert(
            ".".to_string(),
            lpm_lockfile::ImporterSnapshot {
                auto_install_peers: Some(true),
                ..Default::default()
            },
        );
        let member_lock_path = member_dir.join(lpm_lockfile::LOCKFILE_NAME);
        projected_member_lock
            .write_to_file(&member_lock_path)
            .unwrap();

        let empty = HashMap::new();
        let empty_catalogs = HashMap::new();

        for force in [false, true] {
            let state = validate_install_lockfile_state(LockfileValidationInput {
                project_dir: &member_dir,
                lockfile_path: &member_lock_path,
                package: &member_pkg,
                workspace_root_package: Some(&root_pkg),
                workspace_root_dir: Some(root_dir),
                lpm_overrides: &empty,
                overrides: &empty,
                resolutions: &empty,
                pnpm_overrides: &empty,
                catalogs: &empty_catalogs,
                package_extensions_fingerprint: None,
                resolution_mode: None,
                auto_install_peers: true,
                frozen_lockfile_active: false,
                offline: false,
                force,
                json_output: true,
            })
            .expect("mutable install must accept and upgrade legacy member-only lockfile");
            assert!(
                state.importer_snapshot_changed,
                "mutable install must mark member snapshot changed so upgraded patch record is written"
            );
        }

        let err = validate_install_lockfile_state(LockfileValidationInput {
            project_dir: &member_dir,
            lockfile_path: &member_lock_path,
            package: &member_pkg,
            workspace_root_package: Some(&root_pkg),
            workspace_root_dir: Some(root_dir),
            lpm_overrides: &empty,
            overrides: &empty,
            resolutions: &empty,
            pnpm_overrides: &empty,
            catalogs: &empty_catalogs,
            package_extensions_fingerprint: None,
            resolution_mode: None,
            auto_install_peers: true,
            frozen_lockfile_active: true,
            offline: false,
            force: false,
            json_output: true,
        })
        .err()
        .expect("frozen install must still reject legacy member-only lockfile lacking root patch record");
        assert!(
            err.to_string().contains("Patch lockfile mismatch"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn mutable_install_rejects_current_format_member_missing_checksum_even_without_root_importer() {
        let dir = tempfile::tempdir().unwrap();
        let root_dir = dir.path();
        let member_dir = root_dir.join("packages/app");
        std::fs::create_dir_all(root_dir.join("patches")).unwrap();
        std::fs::create_dir_all(&member_dir).unwrap();
        std::fs::write(root_dir.join("patches/a@1.0.0.patch"), "--- a\n+++ b\n").unwrap();

        let root_pkg: lpm_workspace::PackageJson = serde_json::from_str(
            r#"{
                "name": "root",
                "workspaces": ["packages/*"],
                "lpm": {
                    "allowUnusedPatches": true,
                    "patchedDependencies": {
                        "a@1.0.0": { "path": "patches/a@1.0.0.patch", "originalIntegrity": "sha512-AAA" }
                    }
                }
            }"#,
        )
        .unwrap();
        let member_pkg: lpm_workspace::PackageJson = serde_json::from_str(
            r#"{
                "name": "app",
                "version": "1.0.0"
            }"#,
        )
        .unwrap();

        let root_patches = &root_pkg.lpm.as_ref().unwrap().patched_dependencies;
        let effective_fp = patch_state::compute_fingerprint(root_patches);

        // Workspace lockfile lacks `.` root importer, while member already uses the
        // current-format patches_fingerprint covering the inherited root patch,
        // yet the checksum record was removed from member lockfile.patches and
        // the patch file on disk was modified.
        let mut workspace_lock = lpm_lockfile::Lockfile::new();
        workspace_lock.importers.insert(
            "packages/app".to_string(),
            lpm_lockfile::ImporterSnapshot {
                auto_install_peers: Some(true),
                patches_fingerprint: Some(effective_fp.clone()),
                allow_unused_patches: Some(true),
                ..Default::default()
            },
        );
        workspace_lock
            .write_to_file(&root_dir.join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        let mut projected_member_lock = lpm_lockfile::Lockfile::new();
        projected_member_lock.importers.insert(
            ".".to_string(),
            lpm_lockfile::ImporterSnapshot {
                auto_install_peers: Some(true),
                patches_fingerprint: Some(effective_fp),
                allow_unused_patches: Some(true),
                ..Default::default()
            },
        );
        let member_lock_path = member_dir.join(lpm_lockfile::LOCKFILE_NAME);
        projected_member_lock
            .write_to_file(&member_lock_path)
            .unwrap();

        std::fs::write(
            root_dir.join("patches/a@1.0.0.patch"),
            "--- a\n+++ tampered\n",
        )
        .unwrap();

        let empty = HashMap::new();
        let empty_catalogs = HashMap::new();
        for force in [false, true] {
            let err = validate_install_lockfile_state(LockfileValidationInput {
                project_dir: &member_dir,
                lockfile_path: &member_lock_path,
                package: &member_pkg,
                workspace_root_package: Some(&root_pkg),
                workspace_root_dir: Some(root_dir),
                lpm_overrides: &empty,
                overrides: &empty,
                resolutions: &empty,
                pnpm_overrides: &empty,
                catalogs: &empty_catalogs,
                package_extensions_fingerprint: None,
                resolution_mode: None,
                auto_install_peers: true,
                frozen_lockfile_active: false,
                offline: false,
                force,
                json_output: true,
            })
            .err()
            .expect("current-format member missing patch checksum record must be rejected on mutable install");
            assert!(
                err.to_string().contains("Patch lockfile mismatch"),
                "unexpected error (force={force}): {err}"
            );
        }

        // Unreadable workspace lockfile must also fail closed even on a legacy member snapshot.
        std::fs::write(
            root_dir.join(lpm_lockfile::LOCKFILE_NAME),
            "not valid toml = [[[",
        )
        .unwrap();
        let mut legacy_member_lock = lpm_lockfile::Lockfile::new();
        legacy_member_lock.importers.insert(
            ".".to_string(),
            lpm_lockfile::ImporterSnapshot {
                auto_install_peers: Some(true),
                ..Default::default()
            },
        );
        legacy_member_lock.write_to_file(&member_lock_path).unwrap();
        let err = validate_install_lockfile_state(LockfileValidationInput {
            project_dir: &member_dir,
            lockfile_path: &member_lock_path,
            package: &member_pkg,
            workspace_root_package: Some(&root_pkg),
            workspace_root_dir: Some(root_dir),
            lpm_overrides: &empty,
            overrides: &empty,
            resolutions: &empty,
            pnpm_overrides: &empty,
            catalogs: &empty_catalogs,
            package_extensions_fingerprint: None,
            resolution_mode: None,
            auto_install_peers: true,
            frozen_lockfile_active: false,
            offline: false,
            force: false,
            json_output: true,
        })
        .err()
        .expect("unreadable root lockfile must not be treated as a readable missing-root-importer lockfile");
        assert!(
            err.to_string().contains("Patch lockfile mismatch"),
            "unexpected error for corrupt root lockfile: {err}"
        );
    }

    #[test]
    fn mutable_install_rejects_unsupported_newer_lockfile_version_even_with_force() {
        let dir = tempfile::tempdir().unwrap();
        let lockfile_path = dir.path().join(lpm_lockfile::LOCKFILE_NAME);
        let original = "[metadata]\nlockfile-version = 99\n";
        std::fs::write(&lockfile_path, original).unwrap();

        for force in [false, true] {
            let err = run_validation(dir.path(), force)
                .err()
                .expect("unsupported version must fail closed")
                .to_string();
            assert!(err.contains("version 99"), "unexpected error: {err}");
            assert!(err.contains("Upgrade LPM"), "unexpected error: {err}");
            assert_eq!(
                std::fs::read_to_string(&lockfile_path).unwrap(),
                original,
                "lpm.lock must remain byte-identical"
            );
        }
    }

    #[test]
    fn mutable_install_rejects_empty_truncated_and_corrupt_lockfiles() {
        let dir = tempfile::tempdir().unwrap();
        let lockfile_path = dir.path().join(lpm_lockfile::LOCKFILE_NAME);
        for (label, content) in [
            ("empty", ""),
            ("truncated", "[metadata]\nlockfile-version = "),
            ("corrupt", "not valid toml = [[["),
        ] {
            std::fs::write(&lockfile_path, content).unwrap();
            let err = run_validation(dir.path(), true)
                .err()
                .unwrap_or_else(|| panic!("{label} lockfile must fail closed"))
                .to_string();
            assert!(
                err.contains("Restore a valid lpm.lock"),
                "{label}: unexpected error: {err}"
            );
            assert_eq!(
                std::fs::read_to_string(&lockfile_path).unwrap(),
                content,
                "{label}: lpm.lock must remain untouched"
            );
        }
    }

    #[test]
    fn legacy_pre_scoped_peers_lockfile_tolerates_missing_optional_peers_and_catches_dedupe_policy_drift()
     {
        let current_default_dedupe = lpm_lockfile::ImporterSnapshot {
            peer_dependencies: BTreeMap::from([("react".to_string(), "^18.0.0".to_string())]),
            optional_peer_dependencies: vec!["react".to_string()],
            dedupe_peer_dependents: None,
            ..Default::default()
        };
        let legacy_locked = lpm_lockfile::ImporterSnapshot {
            peer_dependencies: BTreeMap::from([("react".to_string(), "^18.0.0".to_string())]),
            optional_peer_dependencies: Vec::new(),
            dedupe_peer_dependents: None,
            ..Default::default()
        };

        assert!(
            first_importer_snapshot_diff_with_legacy(&current_default_dedupe, &legacy_locked, true)
                .is_none(),
            "legacy v17 lockfile without scoped-peers must tolerate absent optional-peer-dependencies when dedupe policy is default"
        );
        assert!(
            first_importer_snapshot_diff_with_legacy(
                &current_default_dedupe,
                &legacy_locked,
                false
            )
            .is_some(),
            "modern lockfile with scoped-peers must still detect optional-peer-dependencies drift"
        );

        let peerless_explicit_opt_out = lpm_lockfile::ImporterSnapshot {
            dedupe_peer_dependents: Some(false),
            ..Default::default()
        };
        let peerless_locked = lpm_lockfile::ImporterSnapshot::default();
        assert!(
            first_importer_snapshot_diff_with_legacy(
                &peerless_explicit_opt_out,
                &peerless_locked,
                true
            )
            .is_some(),
            "adding explicit dedupePeerDependents = false to a peerless project must be caught by frozen lockfile validation"
        );
    }

    #[tokio::test]
    async fn frozen_mismatch_hint_omits_no_frozen_lockfile_flag_inside_ci_subcommand() {
        assert!(
            super::super::frozen_mismatch_hint().contains("--no-frozen-lockfile"),
            "non-ci frozen installs should keep mentioning --no-frozen-lockfile"
        );
        let ci_hint =
            super::super::scope_ci_subcommand(async { super::super::frozen_mismatch_hint() }).await;
        assert!(
            !ci_hint.contains("--no-frozen-lockfile"),
            "lpm ci mismatch hint must not recommend rejected --no-frozen-lockfile flag: {ci_hint}"
        );
        assert!(ci_hint.contains("lpm install"));
    }

    #[test]
    fn frozen_validation_error_for_migrated_v12_lockfile_explains_migration_finalization() {
        let mut lockfile = lpm_lockfile::Lockfile::new();
        lockfile.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION_WITH_STRUCTURED_PEERS;
        lockfile.metadata.resolved_with = Some(lpm_migrate::MIGRATED_LOCKFILE_RESOLVER.to_string());
        let err = validate_frozen_importer_snapshot(
            Path::new("lpm.lock"),
            &lockfile,
            &lpm_lockfile::ImporterSnapshot::default(),
            false,
            None,
            false,
        )
        .expect_err("migrated v12 lockfile must still be rejected by frozen validation");
        let msg = err.to_string();
        assert!(
            msg.contains("lpm migrate"),
            "error must explain that the lockfile came from lpm migrate: {msg}"
        );
        assert!(
            msg.contains("--no-frozen-lockfile"),
            "error must give the exact finalization command: {msg}"
        );
    }
}
