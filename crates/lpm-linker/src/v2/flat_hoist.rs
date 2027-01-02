//! Real npm-v3 flat `node_modules` linker backed by the v2 CAS store.
//!
//! Materializes packages as physical directories directly under
//! `<project>/node_modules/` (with nested `<parent>/node_modules/<dep>/` only
//! where version or peer-variant conflicts prevent hoisting) and zero
//! `node_modules/.lpm/` symlinks.
//!
//! Metadata lives at `<project>/.lpm/hoisted-v2.json` with O(1) generation
//! markers at `<project>/.lpm/hoisted-v2.id` and
//! `<project>/node_modules/.lpm-hoisted-id` (never under `.lpm/hoisted/`,
//! which is reserved for legacy v1 migration detection).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use lpm_common::symlink::{is_symlink_or_junction, remove_symlink_or_junction_entry};
use lpm_common::{LpmError, PackageInstanceId};
use lpm_store::v2::Store;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::bin_shims::create_bin_links_flat_hoisted;
use super::project_store::{
    FOREIGN_MANAGER_MARKERS, PROJECT_VIRTUAL_STORE_DIR, ProjectOwnershipManifest,
    STORE_INTERNAL_MARKERS, create_relative_dir_symlink, detect_foreign_package_manager,
    is_lpm_managed_symlink, project_scope_allows_hardlinks, resolve_package_source_dir,
};
use super::reconcile::{
    cleanup_v1_state, ensure_node_modules_dir_with_status, ensure_real_dir,
    remove_abandoned_temporary, remove_node_modules_entry, root_link_names,
};
use super::{LinkPlanV2, V2Target};
use crate::validation::{
    cleanup_stale_self_link, is_safe_node_modules_entry_name, is_valid_hoisted_rel_path,
    manifest_declares_dependency,
};
use crate::{LinkResult, Materialization, MaterializedPackage};

/// Whether `error` is a flat-hoisted layout-impossibility error (where the
/// dependency graph cannot be represented in a flat `node_modules` tree and
/// should fall back to `linked` or `isolated`).
pub fn is_flat_hoist_layout_impossibility(error: &LpmError) -> bool {
    let LpmError::Store(message) = error else {
        return false;
    };
    const MARKERS: &[&str] = &[
        "flat hoisted linker: dependency nesting depth exceeded maximum",
        "flat hoisted linker: total placement budget exceeded",
        "flat hoisted linker: root dependency ",
        "flat hoisted linker: dependency graph cannot be soundly represented",
        "flat hoisted linker: cannot place ",
    ];
    MARKERS.iter().any(|prefix| message.contains(prefix))
}

/// Manifest file written at `<project>/.lpm/hoisted-v2.json`.
pub const HOISTED_V2_MANIFEST_FILENAME: &str = "hoisted-v2.json";
/// O(1) generation-ID sidecar written at `<project>/.lpm/hoisted-v2.id`.
pub const HOISTED_V2_ID_FILENAME: &str = "hoisted-v2.id";
/// O(1) generation-ID marker bound inside `<project>/node_modules/.lpm-hoisted-id`.
pub const HOISTED_V2_NM_ID_FILENAME: &str = ".lpm-hoisted-id";
pub const HOISTED_V2_SCHEMA_VERSION: u32 = 1;
/// Hard cap on nested `node_modules` depth to prevent cyclic dependency graphs
/// from causing unbounded directory expansion or OOM.
pub const MAX_FLAT_NESTING_DEPTH: usize = 32;
/// Hard cap on total planned placements to bound memory on pathological
/// mutually conflicting cyclic graphs.
pub const MAX_FLAT_TOTAL_PLACEMENTS: usize = 50_000;

const FLAT_STAGE_PREFIX: &str = ".lpm-flat-stage-";

static GENERATION_COUNTER: AtomicU64 = AtomicU64::new(0);
static FLAT_STAGE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Path to `<project>/.lpm/hoisted-v2.json`.
#[inline]
pub fn hoisted_v2_manifest_path(project_dir: &Path) -> PathBuf {
    project_dir.join(".lpm").join(HOISTED_V2_MANIFEST_FILENAME)
}

/// Path to `<project>/.lpm/hoisted-v2.id`.
#[inline]
pub fn hoisted_v2_id_path(project_dir: &Path) -> PathBuf {
    project_dir.join(".lpm").join(HOISTED_V2_ID_FILENAME)
}

/// Path to `<project>/node_modules/.lpm-hoisted-id`.
#[inline]
pub fn hoisted_v2_nm_id_path(project_dir: &Path) -> PathBuf {
    project_dir
        .join("node_modules")
        .join(HOISTED_V2_NM_ID_FILENAME)
}

/// Remove flat-hoisted generation markers first and `.lpm/hoisted-v2.json` last,
/// propagating non-`NotFound` IO errors so callers never continue with stale state.
pub fn remove_hoisted_v2_state(project_dir: &Path) -> Result<(), LpmError> {
    let remove_if_present = |path: &Path| -> Result<(), LpmError> {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(LpmError::Store(format!(
                "flat hoisted linker: failed to remove {}: {err}",
                path.display()
            ))),
        }
    };
    let nm = project_dir.join("node_modules");
    if nm
        .symlink_metadata()
        .is_ok_and(|meta| meta.is_dir() && !is_symlink_or_junction(&meta))
    {
        remove_if_present(&nm.join(HOISTED_V2_NM_ID_FILENAME))?;
    }
    remove_if_present(&hoisted_v2_id_path(project_dir))?;
    remove_if_present(&hoisted_v2_manifest_path(project_dir))?;
    Ok(())
}

/// Normalize a slot name for map keys: case-insensitive on macOS and Windows
/// so case-colliding package names (`JSONStream` vs `jsonstream`) do not
/// overwrite each other on case-insensitive filesystems.
#[inline]
fn slot_key(slot: &str) -> Cow<'_, str> {
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        if slot.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(slot.to_ascii_lowercase())
        } else {
            Cow::Borrowed(slot)
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        Cow::Borrowed(slot)
    }
}

/// Persisted manifest of every placement in a flat `hoisted` `node_modules` tree.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HoistedV2Manifest {
    pub schema_version: u32,
    pub generation_id: String,
    pub entries: Vec<HoistedV2Entry>,
    /// Exact filenames emitted into `<project>/node_modules/.bin/` by the linker.
    /// `None` indicates a pre-upgrade manifest written before bin shims were recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bin_shims: Option<Vec<String>>,
}

/// One materialized slot in a flat `hoisted` `node_modules` tree.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HoistedV2Entry {
    /// Relative path under `node_modules/` using `/` separators
    /// (e.g. `"debug"`, `"@scope/pkg"`, `"a/node_modules/debug"`).
    pub rel_path: String,
    /// Canonical package name (may differ from slot basename for npm aliases).
    pub name: String,
    pub version: String,
    /// CAS object SRI in `~/.lpm/store/v2/objects/<sri>/` (empty/synthetic for local links).
    pub source_sri: String,
    /// Content/configuration fingerprint for incremental diffing.
    pub fingerprint: String,
    /// `"cas"`, `"directory"`, or `"linked"`.
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_target: Option<String>,
    #[serde(default)]
    pub detached: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<String>,
}

/// Maximum byte size accepted when reading `<project>/.lpm/hoisted-v2.json`.
pub const HOISTED_MANIFEST_MAX_BYTES: u64 = 32 * 1024 * 1024;

impl HoistedV2Manifest {
    /// Read `<project>/.lpm/hoisted-v2.json` without following symlinks.
    ///
    /// Rejects the entire manifest (`None`) if the schema version is unsupported
    /// or ANY entry has a malformed/unsafe `rel_path`.
    pub fn read_from(project_dir: &Path) -> Option<Self> {
        let path = hoisted_v2_manifest_path(project_dir);
        let raw =
            lpm_common::read_text_file_capped_nofollow(&path, HOISTED_MANIFEST_MAX_BYTES).ok()?;
        let parsed: Self = serde_json::from_str(&raw).ok()?;
        if parsed.schema_version != HOISTED_V2_SCHEMA_VERSION {
            return None;
        }
        if parsed
            .entries
            .iter()
            .any(|entry| !is_valid_hoisted_rel_path(&entry.rel_path))
        {
            return None;
        }
        if parsed.bin_shims.as_ref().is_some_and(|shims| {
            shims
                .iter()
                .any(|shim| !super::project_store::is_safe_bin_shim_filename(shim))
        }) {
            return None;
        }
        Some(parsed)
    }

    /// Write `<project>/.lpm/hoisted-v2.json`, `<project>/.lpm/hoisted-v2.id`,
    /// and (when `node_modules/` exists as a real directory)
    /// `<project>/node_modules/.lpm-hoisted-id` atomically.
    pub fn write_atomic(&self, project_dir: &Path) -> Result<(), LpmError> {
        let dot_lpm = lpm_common::ensure_project_state_dir(project_dir).map_err(|e| {
            LpmError::Store(format!(
                "flat hoisted linker: failed to prepare .lpm dir for {}: {e}",
                project_dir.display()
            ))
        })?;
        ensure_real_dir(&dot_lpm, "project .lpm directory")?;
        let path = dot_lpm.join(HOISTED_V2_MANIFEST_FILENAME);
        let bytes = serde_json::to_vec(self).map_err(|e| {
            LpmError::Store(format!(
                "flat hoisted linker: failed to serialize hoisted-v2 manifest: {e}"
            ))
        })?;
        lpm_common::write_file_atomic(&path, bytes).map_err(|e| {
            LpmError::Store(format!(
                "flat hoisted linker: failed to write {}: {e}",
                path.display()
            ))
        })?;
        let id_bytes = format!("{}\n", self.generation_id);
        let id_path = dot_lpm.join(HOISTED_V2_ID_FILENAME);
        lpm_common::write_file_atomic(&id_path, id_bytes.as_bytes()).map_err(|e| {
            LpmError::Store(format!(
                "flat hoisted linker: failed to write {}: {e}",
                id_path.display()
            ))
        })?;
        let nm = project_dir.join("node_modules");
        if nm
            .symlink_metadata()
            .is_ok_and(|meta| meta.is_dir() && !is_symlink_or_junction(&meta))
        {
            let nm_id_path = nm.join(HOISTED_V2_NM_ID_FILENAME);
            lpm_common::write_file_atomic(&nm_id_path, id_bytes.as_bytes()).map_err(|e| {
                LpmError::Store(format!(
                    "flat hoisted linker: failed to write {}: {e}",
                    nm_id_path.display()
                ))
            })?;
        }
        Ok(())
    }

    /// Top-level `node_modules/<slot>` names owned by this manifest
    /// (including `@scope/pkg` names).
    pub fn top_level_slots(&self) -> BTreeSet<String> {
        self.entries
            .iter()
            .filter(|entry| !entry.rel_path.contains("/node_modules/"))
            .map(|entry| entry.rel_path.clone())
            .collect()
    }
}

fn read_single_line_id_nofollow(path: &Path) -> Option<String> {
    let raw = lpm_common::read_text_file_capped_nofollow(path, 256).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\n') || trimmed.contains('\r') {
        return None;
    }
    Some(trimmed.to_string())
}

/// Read the `generation_id` in O(1), requiring `<project>/.lpm/hoisted-v2.json`
/// to exist alongside a matching `<project>/node_modules/.lpm-hoisted-id`
/// marker (except for empty-dependency projects where `node_modules/` does not
/// exist and the manifest declares zero entries).
pub fn read_hoisted_v2_generation_id(project_dir: &Path) -> Option<String> {
    let manifest_path = hoisted_v2_manifest_path(project_dir);
    if !manifest_path
        .symlink_metadata()
        .is_ok_and(|meta| meta.is_file() && !is_symlink_or_junction(&meta))
    {
        return None;
    }
    let nm = project_dir.join("node_modules");
    match nm.symlink_metadata() {
        Ok(meta) if meta.is_dir() && !is_symlink_or_junction(&meta) => {
            let nm_id = read_single_line_id_nofollow(&nm.join(HOISTED_V2_NM_ID_FILENAME))?;
            let sidecar_path = hoisted_v2_id_path(project_dir);
            if sidecar_path.symlink_metadata().is_ok() {
                let sidecar_id = read_single_line_id_nofollow(&sidecar_path)?;
                if sidecar_id != nm_id {
                    return None;
                }
            }
            Some(nm_id)
        }
        Ok(_) => None,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let manifest = HoistedV2Manifest::read_from(project_dir)?;
            manifest
                .entries
                .is_empty()
                .then_some(manifest.generation_id)
        }
        Err(_) => None,
    }
}

fn next_generation_id() -> String {
    let seq = GENERATION_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0u128, |d| d.as_nanos());
    format!("{:x}-{:x}-{:x}", std::process::id(), nanos, seq)
}

// ── BFS Arborist / @pnpm/hoist-style Planner ─────────────────────────────────

type NodeId = usize;

struct TreeNode {
    parent: Option<NodeId>,
    /// `0` for project root, `1` for `node_modules/<slot>`, `2` for
    /// `node_modules/<a>/node_modules/<b>`, etc.
    depth: usize,
    /// Relative path under `node_modules/` (empty for root `0`).
    rel_path: String,
    /// Target index in `targets` (`None` for root `0`).
    target_idx: Option<usize>,
    /// Normalized `slot_key(local_name)` -> child `NodeId`.
    children: BTreeMap<String, NodeId>,
}

#[derive(Debug, Clone)]
pub(crate) struct FlatPlacement {
    pub(crate) rel_path: String,
    pub(crate) depth: usize,
    pub(crate) target: Arc<V2Target>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CandidateRank {
    is_direct: bool,
    ref_count: usize,
    min_depth: usize,
    semver: Option<lpm_semver::Version>,
    lex_name: String,
    lex_version: String,
    lex_wrapper_id: String,
    instance_id: PackageInstanceId,
}

impl CandidateRank {
    fn cmp_higher_wins(&self, other: &Self) -> std::cmp::Ordering {
        self.is_direct
            .cmp(&other.is_direct)
            .then_with(|| self.ref_count.cmp(&other.ref_count))
            .then_with(|| other.min_depth.cmp(&self.min_depth))
            .then_with(|| match (&self.semver, &other.semver) {
                (Some(a), Some(b)) => a.cmp(b),
                (Some(_), None) => std::cmp::Ordering::Greater,
                (None, Some(_)) => std::cmp::Ordering::Less,
                (None, None) => std::cmp::Ordering::Equal,
            })
            // Lower lexicographic key wins ties so output is deterministic.
            .then_with(|| other.lex_name.cmp(&self.lex_name))
            .then_with(|| other.lex_version.cmp(&self.lex_version))
            .then_with(|| other.lex_wrapper_id.cmp(&self.lex_wrapper_id))
            .then_with(|| other.instance_id.cmp(&self.instance_id))
    }
}

struct RankTable {
    entries: Vec<CandidateRank>,
    index_by_key: HashMap<(String, PackageInstanceId), usize>,
}

impl RankTable {
    fn rank_idx_or_insert(&mut self, slot: &str, v2t: &V2Target) -> usize {
        let key = (slot.to_string(), v2t.instance_id);
        if let Some(&idx) = self.index_by_key.get(&key) {
            return idx;
        }
        let idx = self.entries.len();
        self.entries.push(CandidateRank {
            is_direct: false,
            ref_count: 0,
            min_depth: usize::MAX,
            semver: lpm_semver::Version::parse(&v2t.target.version).ok(),
            lex_name: v2t.target.name.clone(),
            lex_version: v2t.target.version.clone(),
            lex_wrapper_id: v2t.target.wrapper_id.clone().unwrap_or_default(),
            instance_id: v2t.instance_id,
        });
        self.index_by_key.insert(key, idx);
        idx
    }
}

/// Plan a sound, deterministic npm-v3 flat `node_modules` tree for `targets`.
#[cfg(test)]
pub(crate) fn plan_flat_hoist(targets: &[Arc<V2Target>]) -> Result<Vec<FlatPlacement>, LpmError> {
    plan_flat_hoist_with_reserved_and_bundled(targets, &HashSet::new(), &[])
}

/// Plan a sound, deterministic npm-v3 flat `node_modules` tree for `targets`,
/// reserving any top-level root slots in `reserved_root_slots` (such as direct
/// workspace member links or an occupied user-owned self directory) so
/// transitive dependencies with colliding names nest instead of overwriting
/// root entries.
pub(crate) fn plan_flat_hoist_with_reserved(
    targets: &[Arc<V2Target>],
    reserved_root_slots: &HashSet<String>,
) -> Result<Vec<FlatPlacement>, LpmError> {
    plan_flat_hoist_with_reserved_and_bundled(targets, reserved_root_slots, &[])
}

/// Plan a sound, deterministic npm-v3 flat `node_modules` tree for `targets`,
/// reserving `reserved_root_slots` at root and treating each target's bundled
/// `node_modules/` slots in `bundled_slots` (indexed by target position) as
/// occupied slots so transitive dependencies nest beneath bundled packages.
pub(crate) fn plan_flat_hoist_with_reserved_and_bundled(
    targets: &[Arc<V2Target>],
    reserved_root_slots: &HashSet<String>,
    bundled_slots: &[HashSet<String>],
) -> Result<Vec<FlatPlacement>, LpmError> {
    if targets.is_empty() {
        return Ok(Vec::new());
    }

    let mut by_id: HashMap<PackageInstanceId, usize> = HashMap::with_capacity(targets.len());
    for (idx, v2t) in targets.iter().enumerate() {
        by_id.insert(v2t.instance_id, idx);
    }

    let mut rank_table = compute_candidate_ranks(targets, &by_id);
    let reserved_root_keys: HashSet<String> = reserved_root_slots
        .iter()
        .map(|s| slot_key(s).into_owned())
        .collect();

    let mut nodes: Vec<TreeNode> = Vec::with_capacity(targets.len() + 1);
    nodes.push(TreeNode {
        parent: None,
        depth: 0,
        rel_path: String::new(),
        target_idx: None,
        children: BTreeMap::new(),
    });

    // `forbidden_slots[node][slot_key] = required_inst` records that some
    // already-resolved consumer at or under `node` relies on walking upward
    // through `node` to reach `required_inst` for `slot`. Indexed by `NodeId`
    // for zero-allocation `&str` lookups.
    let mut forbidden_slots: Vec<HashMap<String, PackageInstanceId>> =
        Vec::with_capacity(targets.len() + 1);
    forbidden_slots.push(HashMap::new());

    // Step 1: Collect and place direct root dependencies deterministically at root (depth 1).
    let mut root_claims: Vec<(String, usize, usize)> = Vec::new();
    for (idx, v2t) in targets.iter().enumerate() {
        for slot in root_link_names(&v2t.target) {
            if !is_safe_node_modules_entry_name(&slot) {
                continue;
            }
            let r_idx = rank_table.rank_idx_or_insert(&slot, v2t.as_ref());
            root_claims.push((slot, idx, r_idx));
        }
    }
    root_claims.sort_by(|(slot_a, _, ra), (slot_b, _, rb)| {
        slot_a
            .cmp(slot_b)
            .then_with(|| rank_table.entries[*rb].cmp_higher_wins(&rank_table.entries[*ra]))
    });

    let mut current_level: Vec<NodeId> = Vec::new();
    for (slot, idx, _) in &root_claims {
        let key = slot_key(slot);
        if let Some(&existing_child) = nodes[0].children.get(key.as_ref()) {
            if nodes[existing_child].target_idx == Some(*idx) {
                continue;
            }
            let existing_slot = &nodes[existing_child].rel_path;
            return Err(LpmError::Store(format!(
                "flat hoisted linker: direct dependencies {existing_slot:?} and {slot:?} collide on the same root node_modules slot on this filesystem; rename one with an npm alias"
            )));
        }
        let child_id = create_child_node(&mut nodes, &mut forbidden_slots, 0, slot, *idx)?;
        current_level.push(child_id);
    }

    // Step 2: BFS expansion across levels.
    // Within each level:
    //   Pass 1: dependency edges targeting packages with NO peer targets
    //   Pass 2: dependency edges targeting packages WITH peer targets
    //   Pass 3: peer edges not yet satisfied by an ancestor
    let mut expanded: HashSet<NodeId> = HashSet::new();
    while !current_level.is_empty() {
        let mut next_level: Vec<NodeId> = Vec::new();

        // Tuple: `(consumer_id, slot, dep_idx, rank_idx)`.
        let mut peerless_edges: Vec<(NodeId, String, usize, usize)> = Vec::new();
        let mut peered_edges: Vec<(NodeId, String, usize, usize)> = Vec::new();
        let mut peer_edges: Vec<(NodeId, String, usize, usize)> = Vec::new();

        for &consumer_id in &current_level {
            if !expanded.insert(consumer_id) {
                continue;
            }
            let Some(consumer_idx) = nodes[consumer_id].target_idx else {
                continue;
            };
            let consumer = &targets[consumer_idx];
            // LinkedDirectory (`link:` / workspace member) resolves deps from
            // its own directory; never nest inside a live source folder.
            if consumer.target.materialization == Materialization::LinkedDirectory {
                continue;
            }

            let mut dep_slots: Vec<(&str, PackageInstanceId)> = consumer
                .dependency_targets
                .iter()
                .map(|(k, v)| (k.as_str(), *v))
                .collect();
            dep_slots.sort_unstable_by(|a, b| a.0.cmp(b.0));

            for (slot, dep_inst) in dep_slots {
                if !is_safe_node_modules_entry_name(slot) {
                    continue;
                }
                let Some(&dep_idx) = by_id.get(&dep_inst) else {
                    continue;
                };
                let r_idx = rank_table.rank_idx_or_insert(slot, targets[dep_idx].as_ref());
                if targets[dep_idx].peer_targets.is_empty() {
                    peerless_edges.push((consumer_id, slot.to_string(), dep_idx, r_idx));
                } else {
                    peered_edges.push((consumer_id, slot.to_string(), dep_idx, r_idx));
                }
            }

            let mut p_slots: Vec<(&str, PackageInstanceId)> = consumer
                .peer_targets
                .iter()
                .map(|(k, v)| (k.as_str(), *v))
                .collect();
            p_slots.sort_unstable_by(|a, b| a.0.cmp(b.0));
            for (slot, peer_inst) in p_slots {
                if !is_safe_node_modules_entry_name(slot) {
                    continue;
                }
                let Some(&peer_idx) = by_id.get(&peer_inst) else {
                    continue;
                };
                let r_idx = rank_table.rank_idx_or_insert(slot, targets[peer_idx].as_ref());
                peer_edges.push((consumer_id, slot.to_string(), peer_idx, r_idx));
            }
        }

        let rank_entries = &rank_table.entries;
        let sort_edges = |edges: &mut Vec<(NodeId, String, usize, usize)>, nodes: &[TreeNode]| {
            edges.sort_by(|(c_a, s_a, _, ra), (c_b, s_b, _, rb)| {
                rank_entries[*rb]
                    .cmp_higher_wins(&rank_entries[*ra])
                    .then_with(|| s_a.cmp(s_b))
                    .then_with(|| nodes[*c_a].rel_path.cmp(&nodes[*c_b].rel_path))
            });
        };

        sort_edges(&mut peerless_edges, &nodes);
        for (consumer_id, slot, dep_idx, _) in peerless_edges {
            if let Some(new_node) = place_or_reuse_edge(
                &mut nodes,
                &mut forbidden_slots,
                &reserved_root_keys,
                bundled_slots,
                targets,
                consumer_id,
                &slot,
                dep_idx,
            )? {
                next_level.push(new_node);
            }
        }

        // Order peered edges by fewer peer targets first, then global ranking.
        peered_edges.sort_by(|(c_a, s_a, i_a, ra), (c_b, s_b, i_b, rb)| {
            targets[*i_a]
                .peer_targets
                .len()
                .cmp(&targets[*i_b].peer_targets.len())
                .then_with(|| rank_entries[*rb].cmp_higher_wins(&rank_entries[*ra]))
                .then_with(|| s_a.cmp(s_b))
                .then_with(|| nodes[*c_a].rel_path.cmp(&nodes[*c_b].rel_path))
        });
        for (consumer_id, slot, dep_idx, _) in peered_edges {
            if let Some(new_node) = place_or_reuse_edge(
                &mut nodes,
                &mut forbidden_slots,
                &reserved_root_keys,
                bundled_slots,
                targets,
                consumer_id,
                &slot,
                dep_idx,
            )? {
                next_level.push(new_node);
            }
        }

        sort_edges(&mut peer_edges, &nodes);
        for (consumer_id, slot, peer_idx, _) in peer_edges {
            if let Some(new_node) = place_or_reuse_edge(
                &mut nodes,
                &mut forbidden_slots,
                &reserved_root_keys,
                bundled_slots,
                targets,
                consumer_id,
                &slot,
                peer_idx,
            )? {
                next_level.push(new_node);
            }
        }

        current_level = next_level;
    }

    verify_flat_plan_soundness(
        &nodes,
        targets,
        &by_id,
        &reserved_root_keys,
        bundled_slots,
        &root_claims,
    )?;

    let mut placements: Vec<FlatPlacement> = nodes
        .into_iter()
        .skip(1)
        .filter_map(|node| {
            let idx = node.target_idx?;
            Some(FlatPlacement {
                rel_path: node.rel_path,
                depth: node.depth,
                target: Arc::clone(&targets[idx]),
            })
        })
        .collect();
    placements.sort_by(|a, b| {
        a.depth
            .cmp(&b.depth)
            .then_with(|| a.rel_path.cmp(&b.rel_path))
    });
    Ok(placements)
}

fn create_child_node(
    nodes: &mut Vec<TreeNode>,
    forbidden_slots: &mut Vec<HashMap<String, PackageInstanceId>>,
    parent: NodeId,
    slot: &str,
    target_idx: usize,
) -> Result<NodeId, LpmError> {
    let depth = nodes[parent].depth + 1;
    if depth > MAX_FLAT_NESTING_DEPTH {
        return Err(LpmError::Store(format!(
            "flat hoisted linker: dependency nesting depth exceeded maximum ({MAX_FLAT_NESTING_DEPTH}) while placing {slot:?} under {:?}; use `--linker=linked` or `--linker=isolated` for deeply conflicting graphs",
            nodes[parent].rel_path
        )));
    }
    if nodes.len() > MAX_FLAT_TOTAL_PLACEMENTS {
        return Err(LpmError::Store(format!(
            "flat hoisted linker: total placement budget exceeded ({MAX_FLAT_TOTAL_PLACEMENTS}) while placing {slot:?}; use `--linker=linked` or `--linker=isolated` to avoid exponential duplication"
        )));
    }
    let rel_path = if parent == 0 {
        slot.to_string()
    } else {
        format!("{}/node_modules/{slot}", nodes[parent].rel_path)
    };
    let id = nodes.len();
    nodes.push(TreeNode {
        parent: Some(parent),
        depth,
        rel_path,
        target_idx: Some(target_idx),
        children: BTreeMap::new(),
    });
    forbidden_slots.push(HashMap::new());
    nodes[parent]
        .children
        .insert(slot_key(slot).into_owned(), id);
    Ok(id)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResolvedSlot {
    Placed(NodeId, NodeId, PackageInstanceId),
    Bundled(NodeId),
    ReservedRoot,
}

#[inline]
fn node_has_bundled_slot(
    nodes: &[TreeNode],
    bundled_slots: &[HashSet<String>],
    node_id: NodeId,
    slot_key_str: &str,
) -> bool {
    nodes[node_id]
        .target_idx
        .and_then(|idx| bundled_slots.get(idx))
        .is_some_and(|slots| slots.contains(slot_key_str))
}

/// Resolve `slot` upward from `start` following Node.js `node_modules` lookup,
/// accounting for both planned children, bundled `node_modules/` directories
/// shipped inside tarballs, and reserved root slots.
fn resolve_slot_upward(
    nodes: &[TreeNode],
    targets: &[Arc<V2Target>],
    bundled_slots: &[HashSet<String>],
    reserved_root_keys: &HashSet<String>,
    start: NodeId,
    slot: &str,
) -> Option<ResolvedSlot> {
    let key = slot_key(slot);
    let mut cur = Some(start);
    while let Some(node_id) = cur {
        if let Some(&child_id) = nodes[node_id].children.get(key.as_ref())
            && let Some(idx) = nodes[child_id].target_idx
        {
            return Some(ResolvedSlot::Placed(
                node_id,
                child_id,
                targets[idx].instance_id,
            ));
        }
        if node_has_bundled_slot(nodes, bundled_slots, node_id, key.as_ref()) {
            return Some(ResolvedSlot::Bundled(node_id));
        }
        if node_id == 0 && reserved_root_keys.contains(key.as_ref()) {
            return Some(ResolvedSlot::ReservedRoot);
        }
        cur = nodes[node_id].parent;
    }
    None
}

/// Whether `node_id` itself declares a dependency or peer edge on `slot`
/// (comparing case-insensitively on macOS/Windows) pointing to an instance
/// OTHER than `expected_inst`. Because that edge may be materialized in a later
/// pass at `node_id`, no descendant may assume `node_id` passes `slot` through
/// to an ancestor.
fn node_declares_conflicting_edge(
    nodes: &[TreeNode],
    targets: &[Arc<V2Target>],
    node_id: NodeId,
    slot: &str,
    expected_inst: PackageInstanceId,
) -> bool {
    let Some(idx) = nodes[node_id].target_idx else {
        return false;
    };
    let target = &targets[idx];
    let conflicts = |map: &HashMap<String, PackageInstanceId>| -> bool {
        if let Some(&inst) = map.get(slot) {
            return inst != expected_inst;
        }
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        {
            let key = slot_key(slot);
            map.iter()
                .any(|(edge_slot, &inst)| slot_key(edge_slot) == key && inst != expected_inst)
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            false
        }
    };
    conflicts(&target.dependency_targets) || conflicts(&target.peer_targets)
}

/// Post-plan soundness verification: walk every planned node's dependency and
/// peer edges using Node's upward resolution rule and fail closed if any edge
/// does not resolve to its exact expected `PackageInstanceId`.
fn verify_flat_plan_soundness(
    nodes: &[TreeNode],
    targets: &[Arc<V2Target>],
    by_id: &HashMap<PackageInstanceId, usize>,
    reserved_root_keys: &HashSet<String>,
    bundled_slots: &[HashSet<String>],
    root_claims: &[(String, usize, usize)],
) -> Result<(), LpmError> {
    for (slot, idx, _) in root_claims {
        let expected_inst = targets[*idx].instance_id;
        match resolve_slot_upward(nodes, targets, bundled_slots, reserved_root_keys, 0, slot) {
            Some(ResolvedSlot::Placed(0, _, actual)) if actual == expected_inst => {}
            _ => {
                return Err(LpmError::Store(format!(
                    "flat hoisted linker: root dependency {slot:?} cannot be soundly placed in a flat node_modules tree; use `--linker=linked` or `--linker=isolated`"
                )));
            }
        }
    }

    for node_id in 1..nodes.len() {
        let Some(idx) = nodes[node_id].target_idx else {
            continue;
        };
        let target = &targets[idx];
        if target.target.materialization == Materialization::LinkedDirectory {
            continue;
        }
        for (slot, &expected_inst) in target
            .dependency_targets
            .iter()
            .chain(target.peer_targets.iter())
        {
            if !is_safe_node_modules_entry_name(slot) || !by_id.contains_key(&expected_inst) {
                continue;
            }
            match resolve_slot_upward(
                nodes,
                targets,
                bundled_slots,
                reserved_root_keys,
                node_id,
                slot,
            ) {
                Some(ResolvedSlot::Placed(_, _, actual)) if actual == expected_inst => {}
                _ => {
                    return Err(LpmError::Store(format!(
                        "flat hoisted linker: dependency graph cannot be soundly represented in a flat node_modules tree ({} requires {slot:?} -> {expected_inst}); use `--linker=linked` or `--linker=isolated`",
                        nodes[node_id].rel_path
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Record `forbidden_slots[cur][slot_key] = inst` for every node from `start`
/// strictly up to (not including) `owner`.
fn mark_forbidden_path(
    nodes: &[TreeNode],
    forbidden_slots: &mut [HashMap<String, PackageInstanceId>],
    start: NodeId,
    owner: NodeId,
    slot: &str,
    inst: PackageInstanceId,
) {
    let key = slot_key(slot);
    let mut cur = start;
    while cur != owner {
        forbidden_slots[cur].insert(key.as_ref().to_string(), inst);
        match nodes[cur].parent {
            Some(parent) => cur = parent,
            None => break,
        }
    }
}

/// Place or reuse `dep_idx` at `slot` for `consumer_id`.
/// Returns `Some(new_node_id)` when a new physical placement was created,
/// or `None` when an existing ancestor/sibling placement was soundly reused.
#[allow(clippy::too_many_arguments)]
fn place_or_reuse_edge(
    nodes: &mut Vec<TreeNode>,
    forbidden_slots: &mut Vec<HashMap<String, PackageInstanceId>>,
    reserved_root_keys: &HashSet<String>,
    bundled_slots: &[HashSet<String>],
    targets: &[Arc<V2Target>],
    consumer_id: NodeId,
    slot: &str,
    dep_idx: usize,
) -> Result<Option<NodeId>, LpmError> {
    let dep = &targets[dep_idx];
    let dep_inst = dep.instance_id;
    let key = slot_key(slot);

    // 1. Check if `consumer_id` already resolves `slot` upward to `dep_inst`
    //    without any intermediate node declaring a conflicting edge.
    if let Some(ResolvedSlot::Placed(owner, _child, existing_inst)) = resolve_slot_upward(
        nodes,
        targets,
        bundled_slots,
        reserved_root_keys,
        consumer_id,
        slot,
    ) && existing_inst == dep_inst
    {
        let mut path_clear = true;
        let mut cur = consumer_id;
        while cur != owner {
            if node_declares_conflicting_edge(nodes, targets, cur, slot, dep_inst) {
                path_clear = false;
                break;
            }
            match nodes[cur].parent {
                Some(parent) => cur = parent,
                None => break,
            }
        }
        if path_clear {
            mark_forbidden_path(nodes, forbidden_slots, consumer_id, owner, slot, dep_inst);
            return Ok(None);
        }
    }

    // 2. Compute minimum allowed hoist depth for peer-variant soundness:
    //    For every peer `(peer_slot, peer_inst)` of `dep`, if an ancestor of
    //    `consumer_id` already provides `peer_inst`, do not hoist `dep` above
    //    that provider's owner node.
    let mut min_peer_owner_depth = 0usize;
    for (peer_slot, &peer_inst) in &dep.peer_targets {
        if let Some(ResolvedSlot::Placed(peer_owner, _, resolved_peer)) = resolve_slot_upward(
            nodes,
            targets,
            bundled_slots,
            reserved_root_keys,
            consumer_id,
            peer_slot,
        ) && resolved_peer == peer_inst
        {
            min_peer_owner_depth = min_peer_owner_depth.max(nodes[peer_owner].depth);
        }
    }

    // 3. Walk upward from `consumer_id` to `root` finding the highest valid
    //    unobstructed, non-forbidden, peer-sound ancestor.
    let mut best_parent: Option<NodeId> = None;
    let mut cur = Some(consumer_id);
    while let Some(ancestor) = cur {
        if nodes[ancestor].depth < min_peer_owner_depth {
            break;
        }

        // Check existing child at `ancestor.children[key]`.
        if let Some(&existing_child) = nodes[ancestor].children.get(key.as_ref()) {
            if nodes[existing_child]
                .target_idx
                .is_some_and(|i| targets[i].instance_id == dep_inst)
            {
                mark_forbidden_path(
                    nodes,
                    forbidden_slots,
                    consumer_id,
                    ancestor,
                    slot,
                    dep_inst,
                );
                return Ok(None);
            }
            // Different instance already occupies `ancestor.children[slot]`:
            // anything above `ancestor` would be shadowed by this slot.
            break;
        }

        // Never hoist into a reserved root slot (workspace member link or
        // user-owned real directory at `self_package_name`).
        if ancestor == 0 && reserved_root_keys.contains(key.as_ref()) {
            break;
        }

        // Check `forbidden_slots`: placing `dep_inst` here must not hijack an
        // earlier consumer's upward resolution.
        if let Some(&required_inst) = forbidden_slots[ancestor].get(key.as_ref())
            && required_inst != dep_inst
        {
            break;
        }

        // Do not hoist into an ancestor that declares a conflicting edge on
        // `slot` (which may still be placed in a later pass).
        if ancestor != consumer_id
            && node_declares_conflicting_edge(nodes, targets, ancestor, slot, dep_inst)
        {
            break;
        }

        // Tarball-shipped `node_modules/<slot>`:
        // - If `consumer_id` itself ships `node_modules/<slot>` AND declares a
        //   dep/peer on `slot`, place the planned version directly at
        //   `consumer_id` (replacing the shipped copy on materialization) and
        //   never hoist above `consumer_id` (where the shipped copy would
        //   shadow the hoisted slot).
        // - On any strict ancestor (`ancestor != consumer_id`), never overwrite
        //   or hoist above the ancestor's bundled/shipped `node_modules/<slot>`.
        if node_has_bundled_slot(nodes, bundled_slots, ancestor, key.as_ref()) {
            if ancestor == consumer_id {
                best_parent = Some(ancestor);
            }
            break;
        }

        // Peer-variant soundness at `ancestor`: if hoisting strictly above
        // `consumer_id`, verify `ancestor` does not resolve any peer of `dep`
        // to a DIFFERENT instance (or bundled copy), is not forbidden for that
        // peer, and does not declare a conflicting edge on that peer.
        let peer_sound = if ancestor == consumer_id {
            true
        } else {
            dep.peer_targets.iter().all(|(peer_slot, &peer_inst)| {
                let p_key = slot_key(peer_slot);
                let upward_ok = match resolve_slot_upward(
                    nodes,
                    targets,
                    bundled_slots,
                    reserved_root_keys,
                    ancestor,
                    peer_slot,
                ) {
                    Some(ResolvedSlot::Placed(_, _, resolved)) => resolved == peer_inst,
                    Some(ResolvedSlot::Bundled(_) | ResolvedSlot::ReservedRoot) => false,
                    None => true,
                };
                let forbidden_ok = match forbidden_slots[ancestor].get(p_key.as_ref()) {
                    Some(&req) => req == peer_inst,
                    None => true,
                };
                let declared_ok =
                    !node_declares_conflicting_edge(nodes, targets, ancestor, peer_slot, peer_inst);
                upward_ok && forbidden_ok && declared_ok
            })
        };

        if peer_sound {
            best_parent = Some(ancestor);
        }

        cur = nodes[ancestor].parent;
    }

    let Some(chosen_parent) = best_parent else {
        return Err(LpmError::Store(format!(
            "flat hoisted linker: cannot place {slot:?} ({dep_inst}) for {} without conflicting with an existing or required slot; use `--linker=linked` or `--linker=isolated`",
            nodes[consumer_id].rel_path
        )));
    };

    let new_node = create_child_node(nodes, forbidden_slots, chosen_parent, slot, dep_idx)?;
    mark_forbidden_path(
        nodes,
        forbidden_slots,
        consumer_id,
        chosen_parent,
        slot,
        dep_inst,
    );

    // Protect any already-resolved peers that `new_node` relies on from being
    // shadowed by later placements, skipping protection across any node that
    // declares its own conflicting edge on `peer_slot`.
    for (peer_slot, &peer_inst) in &dep.peer_targets {
        if let Some(ResolvedSlot::Placed(peer_owner, _, resolved_peer)) = resolve_slot_upward(
            nodes,
            targets,
            bundled_slots,
            reserved_root_keys,
            chosen_parent,
            peer_slot,
        ) && resolved_peer == peer_inst
        {
            let mut path_clear = true;
            let mut cur_node = chosen_parent;
            while cur_node != peer_owner {
                if node_declares_conflicting_edge(nodes, targets, cur_node, peer_slot, peer_inst) {
                    path_clear = false;
                    break;
                }
                match nodes[cur_node].parent {
                    Some(parent) => cur_node = parent,
                    None => break,
                }
            }
            if path_clear {
                mark_forbidden_path(
                    nodes,
                    forbidden_slots,
                    chosen_parent,
                    peer_owner,
                    peer_slot,
                    peer_inst,
                );
            }
        }
    }

    Ok(Some(new_node))
}

fn compute_candidate_ranks(
    targets: &[Arc<V2Target>],
    by_id: &HashMap<PackageInstanceId, usize>,
) -> RankTable {
    let mut direct_keys: HashSet<(String, PackageInstanceId)> = HashSet::new();
    let mut min_depth: HashMap<(String, PackageInstanceId), usize> = HashMap::new();
    let mut consumers: HashMap<(String, PackageInstanceId), HashSet<Option<PackageInstanceId>>> =
        HashMap::new();

    let mut queue: VecDeque<(usize, usize)> = VecDeque::new();
    let mut visited_depth: Vec<usize> = vec![usize::MAX; targets.len()];

    for (idx, v2t) in targets.iter().enumerate() {
        for slot in root_link_names(&v2t.target) {
            let key = (slot, v2t.instance_id);
            direct_keys.insert(key.clone());
            min_depth.insert(key.clone(), 0);
            consumers.entry(key).or_default().insert(None);
            if 0 < visited_depth[idx] {
                visited_depth[idx] = 0;
                queue.push_back((idx, 0));
            }
        }
    }

    while let Some((idx, depth)) = queue.pop_front() {
        let v2t = &targets[idx];
        let next_depth = depth + 1;
        for (slot, &dep_inst) in v2t.dependency_targets.iter().chain(v2t.peer_targets.iter()) {
            let key = (slot.clone(), dep_inst);
            min_depth
                .entry(key.clone())
                .and_modify(|d| *d = (*d).min(next_depth))
                .or_insert(next_depth);
            consumers
                .entry(key)
                .or_default()
                .insert(Some(v2t.instance_id));
            if let Some(&dep_idx) = by_id.get(&dep_inst)
                && next_depth < visited_depth[dep_idx]
            {
                visited_depth[dep_idx] = next_depth;
                queue.push_back((dep_idx, next_depth));
            }
        }
    }

    let mut entries = Vec::with_capacity(min_depth.len());
    let mut index_by_key = HashMap::with_capacity(min_depth.len());
    for ((slot, inst_id), depth) in min_depth {
        let Some(&idx) = by_id.get(&inst_id) else {
            continue;
        };
        let v2t = &targets[idx];
        let key = (slot, inst_id);
        let ref_count = consumers.get(&key).map_or(0, HashSet::len);
        let is_direct = direct_keys.contains(&key);
        let entry_idx = entries.len();
        entries.push(CandidateRank {
            is_direct,
            ref_count,
            min_depth: depth,
            semver: lpm_semver::Version::parse(&v2t.target.version).ok(),
            lex_name: v2t.target.name.clone(),
            lex_version: v2t.target.version.clone(),
            lex_wrapper_id: v2t.target.wrapper_id.clone().unwrap_or_default(),
            instance_id: inst_id,
        });
        index_by_key.insert(key, entry_idx);
    }
    RankTable {
        entries,
        index_by_key,
    }
}

// ── Materialization, Incremental Diff, and Bottom-Up Prune ───────────────────

struct PlannedMaterialization {
    placement: FlatPlacement,
    entry: HoistedV2Entry,
    allow_hardlinks: bool,
    #[cfg_attr(not(all(unix, not(target_os = "linux"))), allow(dead_code))]
    needs_owner_writable: bool,
    rel_link_target: Option<PathBuf>,
    abs_link_target: Option<PathBuf>,
}

fn entry_fingerprint(
    v2t: &V2Target,
    kind: &str,
    link_target: Option<&str>,
    detached: bool,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(kind.as_bytes());
    hasher.update(b"\0");
    hasher.update(v2t.target.name.as_bytes());
    hasher.update(b"\0");
    hasher.update(v2t.target.version.as_bytes());
    hasher.update(b"\0");
    hasher.update(v2t.source_sri.as_bytes());
    hasher.update(b"\0");
    if let Some(patch) = v2t.target.patch_fingerprint.as_deref() {
        hasher.update(patch.as_bytes());
    }
    hasher.update(b"\0");
    if let Some(lt) = link_target {
        hasher.update(lt.as_bytes());
    }
    hasher.update(b"\0");
    hasher.update(if detached {
        b"detached".as_slice()
    } else {
        b"shared".as_slice()
    });
    hex::encode(hasher.finalize())
}

fn entry_path_on_disk(nm: &Path, rel_path: &str) -> PathBuf {
    let mut p = nm.to_path_buf();
    for segment in rel_path.split('/') {
        p.push(segment);
    }
    p
}

fn ancestor_rel_path(rel_path: &str) -> Option<&str> {
    rel_path
        .rsplit_once("/node_modules/")
        .map(|(parent, _)| parent)
}

fn any_ancestor_in_set(rel_path: &str, set: &HashSet<&str>) -> bool {
    let mut cur = ancestor_rel_path(rel_path);
    while let Some(anc) = cur {
        if set.contains(anc) {
            return true;
        }
        cur = ancestor_rel_path(anc);
    }
    false
}

fn entry_depth(rel_path: &str) -> usize {
    rel_path.matches("/node_modules/").count() + 1
}

/// Verify that every intermediate directory from `nm` strictly down to
/// `path.parent()` exists and is a real non-symlink directory. Returns `false`
/// if any ancestor is missing, a symlink/junction, or not a directory so
/// callers never prune or mutate through a symlinked parent.
fn verify_real_ancestors_under(nm: &Path, path: &Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    let Ok(rel) = parent.strip_prefix(nm) else {
        return false;
    };
    let mut cur = nm.to_path_buf();
    for component in rel.components() {
        let std::path::Component::Normal(part) = component else {
            return false;
        };
        cur.push(part);
        let Ok(meta) = cur.symlink_metadata() else {
            return false;
        };
        if !meta.is_dir() || is_symlink_or_junction(&meta) {
            return false;
        }
    }
    true
}

fn is_abandoned_flat_stage_name(name: &str) -> bool {
    name.starts_with(FLAT_STAGE_PREFIX)
}

fn scan_shipped_node_modules_slots(source_dir: &Path) -> HashSet<String> {
    let nm_dir = source_dir.join("node_modules");
    let Ok(entries) = std::fs::read_dir(&nm_dir) else {
        return HashSet::new();
    };
    let mut slots = HashSet::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('.') {
            continue;
        }
        if name_str.starts_with('@') {
            let scope_path = entry.path();
            if scope_path
                .symlink_metadata()
                .is_ok_and(|meta| meta.is_dir() && !is_symlink_or_junction(&meta))
                && let Ok(scoped_entries) = std::fs::read_dir(&scope_path)
            {
                for child in scoped_entries.flatten() {
                    let child_name = child.file_name();
                    let child_str = child_name.to_string_lossy();
                    if child_str.starts_with('.') {
                        continue;
                    }
                    let full = format!("{name_str}/{child_str}");
                    slots.insert(slot_key(&full).into_owned());
                }
            }
            continue;
        }
        slots.insert(slot_key(&name_str).into_owned());
    }
    slots
}

fn collect_bundled_slots_for_targets(
    targets: &[Arc<V2Target>],
    store: &Store,
) -> Vec<HashSet<String>> {
    let mut unique_dirs: Vec<PathBuf> = Vec::new();
    let mut dir_to_unique_idx: HashMap<PathBuf, usize> = HashMap::new();
    let mut target_to_unique_idx: Vec<Option<usize>> = Vec::with_capacity(targets.len());

    for v2t in targets {
        if v2t.target.materialization == Materialization::LinkedDirectory {
            target_to_unique_idx.push(None);
            continue;
        }
        if v2t.target.materialization == Materialization::CasBacked {
            let known_no_bundled = v2t
                .verified_object_integrity
                .as_ref()
                .and_then(|v| v.has_bundled_node_modules())
                == Some(false)
                || v2t
                    .fresh_object
                    .as_ref()
                    .and_then(|f| f.has_bundled_node_modules())
                    == Some(false);
            if known_no_bundled {
                target_to_unique_idx.push(None);
                continue;
            }
        }
        let Ok(source_dir) = resolve_package_source_dir(store, v2t) else {
            target_to_unique_idx.push(None);
            continue;
        };
        let u_idx = match dir_to_unique_idx.get(&source_dir) {
            Some(&idx) => idx,
            None => {
                let idx = unique_dirs.len();
                unique_dirs.push(source_dir.clone());
                dir_to_unique_idx.insert(source_dir, idx);
                idx
            }
        };
        target_to_unique_idx.push(Some(u_idx));
    }

    let scanned_unique: Vec<HashSet<String>> =
        if unique_dirs.len() > super::V2_LINK_PARALLEL_THRESHOLD {
            let results: Vec<std::sync::Mutex<HashSet<String>>> = (0..unique_dirs.len())
                .map(|_| std::sync::Mutex::new(HashSet::new()))
                .collect();
            let _ = run_parallel_indexed(unique_dirs.len(), |i| {
                let slots = scan_shipped_node_modules_slots(&unique_dirs[i]);
                *results[i]
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = slots;
                Ok(())
            });
            results
                .into_iter()
                .map(|m| {
                    m.into_inner()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                })
                .collect()
        } else {
            unique_dirs
                .iter()
                .map(|dir| scan_shipped_node_modules_slots(dir))
                .collect()
        };

    target_to_unique_idx
        .into_iter()
        .map(|opt_idx| opt_idx.map_or_else(HashSet::new, |idx| scanned_unique[idx].clone()))
        .collect()
}

/// Remove the virtual store of a project that no longer has one. At a workspace
/// root, what members that link into the global store keep there stays: the id
/// their own packages are stored under, and the hidden fallback they share.
pub fn remove_root_virtual_store(project_dir: &Path, local_lpm: &Path) -> Result<(), LpmError> {
    // What a link leads to isn't LPM's: only the link goes, and nothing below it.
    let is_real_dir = |dir: &Path| {
        dir.symlink_metadata()
            .is_ok_and(|meta| meta.is_dir() && !is_symlink_or_junction(&meta))
    };
    if !is_real_dir(&project_dir.join("node_modules")) {
        return Ok(());
    }
    if !is_real_dir(local_lpm)
        || (!super::project_store::workspace_global_fallback_store(project_dir).is_dir()
            && !has_global_members(project_dir))
    {
        return remove_node_modules_entry(local_lpm, "virtual store directory");
    }
    for entry in std::fs::read_dir(local_lpm)?.flatten() {
        let name = entry.file_name();
        if name != ".package-copies"
            && name != lpm_common::modules_yaml::WORKSPACE_GLOBAL_FALLBACK_DIRNAME
        {
            remove_node_modules_entry(&entry.path(), "virtual store entry")?;
        }
    }
    Ok(())
}

fn has_global_members(project_dir: &Path) -> bool {
    lpm_workspace::discover_workspace(project_dir)
        .ok()
        .flatten()
        .filter(|workspace| lpm_workspace::is_same_directory(&workspace.root, project_dir))
        .is_some_and(|workspace| {
            workspace.members.iter().any(|member| {
                super::ProjectOwnershipManifest::read_from(&member.path)
                    .is_some_and(|manifest| manifest.is_global_virtual_store())
            })
        })
}

/// Whether `project_dir` is a workspace root whose sibling workspace members
/// still have virtual-store manifests or top-level symlinks pointing into
/// `local_lpm` (`<workspace_root>/node_modules/.lpm`).
///
/// Fails closed (returns `true` to preserve `local_lpm`) if workspace discovery
/// errors.
pub fn workspace_members_reference_shared_store(project_dir: &Path, local_lpm: &Path) -> bool {
    match lpm_workspace::find_workspace_location(project_dir) {
        Ok(Some(location)) if lpm_workspace::is_same_directory(&location.root, project_dir) => {}
        Ok(_) => return false,
        Err(_) => return true,
    }
    let workspace = match lpm_workspace::discover_workspace(project_dir) {
        Ok(Some(ws)) => ws,
        Ok(None) => return false,
        Err(_) => return true,
    };
    if !lpm_workspace::is_same_directory(&workspace.root, project_dir) {
        return false;
    }
    let canon_local_lpm = local_lpm
        .canonicalize()
        .unwrap_or_else(|_| local_lpm.to_path_buf());
    for member in &workspace.members {
        if lpm_workspace::is_same_directory(&member.path, project_dir) {
            continue;
        }
        if read_hoisted_v2_generation_id(&member.path).is_some()
            || member.path.join("node_modules").symlink_metadata().is_err()
        {
            continue;
        }
        let (installed_root, is_shared) =
            super::project_store::resolve_installed_virtual_store_root(&member.path);
        if is_shared {
            let canon_installed = installed_root.canonicalize().unwrap_or(installed_root);
            if canon_installed == canon_local_lpm {
                return true;
            }
        }
        let member_nm = member.path.join("node_modules");
        if member_nm_symlinks_into(&member_nm, &canon_local_lpm) {
            return true;
        }
    }
    false
}

fn member_nm_symlinks_into(member_nm: &Path, canon_local_lpm: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(member_nm) else {
        return false;
    };
    let points_into = |entry_path: &Path| -> bool {
        let Ok(target) = std::fs::read_link(entry_path) else {
            return false;
        };
        let resolved = if target.is_absolute() {
            target
        } else {
            entry_path
                .parent()
                .map_or_else(|| target.clone(), |p| p.join(&target))
        };
        let canon = resolved.canonicalize().unwrap_or(resolved);
        canon.starts_with(canon_local_lpm)
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('.') {
            continue;
        }
        let Ok(meta) = path.symlink_metadata() else {
            continue;
        };
        if is_symlink_or_junction(&meta) {
            if points_into(&path) {
                return true;
            }
        } else if name_str.starts_with('@')
            && meta.is_dir()
            && let Ok(scoped) = std::fs::read_dir(&path)
        {
            for child in scoped.flatten() {
                let child_path = child.path();
                if child_path
                    .symlink_metadata()
                    .is_ok_and(|m| is_symlink_or_junction(&m))
                    && points_into(&child_path)
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Materialize a complete npm-v3 flat `hoisted` `node_modules` tree for `plan`.
pub fn link_packages_flat_hoisted(
    project_dir: &Path,
    plan: &LinkPlanV2,
    store: &Store,
    self_package_name: Option<&str>,
) -> Result<LinkResult, LpmError> {
    let _span = tracing::info_span!(
        "linker.flat_hoist",
        target_count = plan.augmented_targets.len(),
    )
    .entered();

    let augmented_slice = &plan.augmented_targets[..];
    let self_is_declared = self_package_name.is_some_and(|self_name| {
        augmented_slice.iter().any(|v2t| {
            root_link_names(&v2t.target)
                .iter()
                .any(|name| name == self_name)
        }) || manifest_declares_dependency(project_dir, self_name)
    });

    if augmented_slice.is_empty() && project_dir.join("node_modules").symlink_metadata().is_err() {
        cleanup_v1_state(project_dir)?;
        remove_hoisted_v2_state(project_dir)?;
        let manifest = HoistedV2Manifest {
            schema_version: HOISTED_V2_SCHEMA_VERSION,
            generation_id: next_generation_id(),
            entries: Vec::new(),
            bin_shims: Some(Vec::new()),
        };
        manifest.write_atomic(project_dir)?;
        return Ok(LinkResult {
            linked: 0,
            symlinked: 0,
            bin_linked: 0,
            skipped: 0,
            self_referenced: false,
            materialized: Vec::new(),
        });
    }

    let (nm, fresh_nm) = ensure_node_modules_dir_with_status(project_dir)?;
    cleanup_v1_state(project_dir)?;

    // Read previous state (skip disk probes on brand-new `node_modules/`).
    let prev_hoisted = if fresh_nm {
        None
    } else {
        HoistedV2Manifest::read_from(project_dir)
    };
    let prev_virtual_manifest = if fresh_nm {
        None
    } else {
        ProjectOwnershipManifest::read_from(project_dir)
    };
    let foreign_manager = if fresh_nm {
        None
    } else {
        detect_foreign_package_manager(project_dir)
    };

    // Reserve direct workspace links AND any pre-existing user-owned real
    // directory at `node_modules/<self_package_name>` so transitive deps with
    // colliding names nest instead of overwriting them.
    let mut reserved_root_slots = plan.reserved_root_slots.clone();
    if !fresh_nm
        && !self_is_declared
        && let Some(self_name) = self_package_name
        && is_safe_node_modules_entry_name(self_name)
    {
        let self_path = nm.join(self_name);
        let self_is_real_dir = self_path
            .symlink_metadata()
            .is_ok_and(|meta| meta.is_dir() && !is_symlink_or_junction(&meta));
        let owned_by_prev_hoisted = prev_hoisted
            .as_ref()
            .is_some_and(|m| m.top_level_slots().contains(self_name));
        if self_is_real_dir && !owned_by_prev_hoisted && foreign_manager.is_none() {
            reserved_root_slots.insert(self_name.to_string());
        }
    }

    // Plan the flat hoisted tree via BFS, respecting reserved root slots and
    // any bundled/shipped `node_modules/` directories inside package tarballs.
    let bundled_slots = collect_bundled_slots_for_targets(augmented_slice, store);
    let shipped_slots_by_instance: HashMap<PackageInstanceId, &HashSet<String>> = augmented_slice
        .iter()
        .zip(bundled_slots.iter())
        .filter(|(_, slots)| !slots.is_empty())
        .map(|(v2t, slots)| (v2t.instance_id, slots))
        .collect();
    let placements = plan_flat_hoist_with_reserved_and_bundled(
        augmented_slice,
        &reserved_root_slots,
        &bundled_slots,
    )?;

    // Build planned entries + fingerprints.
    let mut planned: Vec<PlannedMaterialization> = Vec::with_capacity(placements.len());
    for placement in placements {
        let v2t = &placement.target;
        let dst = entry_path_on_disk(&nm, &placement.rel_path);
        match v2t.target.materialization {
            Materialization::LinkedDirectory => {
                let abs_target = v2t.target.store_path.clone();
                let link_parent = dst.parent().unwrap_or(&nm);
                let rel_target = pathdiff::diff_paths(&abs_target, link_parent)
                    .unwrap_or_else(|| abs_target.clone());
                #[cfg(windows)]
                let rel_str = rel_target.to_string_lossy().replace('\\', "/");
                #[cfg(not(windows))]
                let rel_str = rel_target.to_string_lossy().into_owned();
                let fp = entry_fingerprint(v2t, "linked", Some(&rel_str), false);
                let entry = HoistedV2Entry {
                    rel_path: placement.rel_path.clone(),
                    name: v2t.target.name.clone(),
                    version: v2t.target.version.clone(),
                    source_sri: v2t.source_sri.clone(),
                    fingerprint: fp,
                    kind: "linked".to_string(),
                    link_target: Some(rel_str),
                    detached: false,
                    patch_fingerprint: v2t.target.patch_fingerprint.clone(),
                    instance_id: Some(v2t.instance_id.to_string()),
                };
                planned.push(PlannedMaterialization {
                    placement,
                    entry,
                    allow_hardlinks: false,
                    needs_owner_writable: false,
                    rel_link_target: Some(rel_target),
                    abs_link_target: Some(abs_target),
                });
            }
            Materialization::CasBacked | Materialization::DirectorySource => {
                let kind = if v2t.target.materialization == Materialization::CasBacked {
                    "cas"
                } else {
                    "directory"
                };
                let is_patched = v2t.target.patch_fingerprint.is_some();
                let scope_allows_hl = project_scope_allows_hardlinks(v2t, plan.defer_script_detach);
                #[cfg(any(target_os = "linux", windows))]
                let allow_hardlinks = {
                    let source_has_scripts = if plan.defer_script_detach {
                        false
                    } else if let Some(hints) = v2t.warm_object_hints.as_ref() {
                        !hints.no_lifecycle_scripts
                    } else if let Some(fresh) = v2t.fresh_object.as_ref() {
                        !fresh.no_lifecycle_scripts()
                    } else {
                        resolve_package_source_dir(store, v2t)
                            .ok()
                            .is_none_or(|dir| {
                                super::project_store::package_has_lifecycle_scripts(&dir)
                            })
                    };
                    kind == "cas"
                        && !is_patched
                        && scope_allows_hl
                        && !source_has_scripts
                        && plan.package_import_method.allows_hardlinks()
                };
                #[cfg(not(any(target_os = "linux", windows)))]
                let allow_hardlinks = false;

                // Separate `detached` (not hardlinked) from `needs_owner_writable`
                // so macOS APFS `clonefile` does not pay a full-tree `chmod`
                // walk for clean, unpatched, non-scripted packages.
                let detached = is_patched || !scope_allows_hl || !allow_hardlinks;
                let needs_owner_writable = is_patched || !scope_allows_hl;
                let fp = entry_fingerprint(v2t, kind, None, detached);
                let entry = HoistedV2Entry {
                    rel_path: placement.rel_path.clone(),
                    name: v2t.target.name.clone(),
                    version: v2t.target.version.clone(),
                    source_sri: v2t.source_sri.clone(),
                    fingerprint: fp,
                    kind: kind.to_string(),
                    link_target: None,
                    detached,
                    patch_fingerprint: v2t.target.patch_fingerprint.clone(),
                    instance_id: Some(v2t.instance_id.to_string()),
                };
                planned.push(PlannedMaterialization {
                    placement,
                    entry,
                    allow_hardlinks,
                    needs_owner_writable,
                    rel_link_target: None,
                    abs_link_target: None,
                });
            }
        }
    }

    let prev_by_rel: HashMap<&str, &HoistedV2Entry> = prev_hoisted
        .as_ref()
        .map(|m| m.entries.iter().map(|e| (e.rel_path.as_str(), e)).collect())
        .unwrap_or_default();

    let desired_rels: HashSet<&str> = planned.iter().map(|p| p.entry.rel_path.as_str()).collect();
    let desired_top_slots: HashSet<&str> = planned
        .iter()
        .filter(|p| p.placement.depth == 1)
        .map(|p| p.entry.rel_path.as_str())
        .collect();
    let desired_scopes: HashSet<&str> = desired_top_slots
        .iter()
        .filter_map(|slot| slot.split_once('/').map(|(scope, _)| scope))
        .collect();

    // If a previously placed nested entry is being pruned and its slot name
    // exists in its parent placement's tarball-shipped `node_modules/`, mark
    // the parent dirty so the tarball's shipped copy is restored cleanly and
    // incremental relinks stay identical to fresh installs.
    let mut parents_needing_shipped_restore: HashSet<&str> = HashSet::new();
    if let Some(prev) = prev_hoisted.as_ref()
        && !shipped_slots_by_instance.is_empty()
    {
        let planned_by_rel: HashMap<&str, PackageInstanceId> = planned
            .iter()
            .map(|p| (p.entry.rel_path.as_str(), p.placement.target.instance_id))
            .collect();
        for prev_entry in &prev.entries {
            if desired_rels.contains(prev_entry.rel_path.as_str()) {
                continue;
            }
            if let Some((parent_rel, slot)) = prev_entry.rel_path.rsplit_once("/node_modules/")
                && let Some(&parent_inst) = planned_by_rel.get(parent_rel)
                && let Some(shipped) = shipped_slots_by_instance.get(&parent_inst)
                && shipped.contains(slot_key(slot).as_ref())
            {
                parents_needing_shipped_restore.insert(parent_rel);
            }
        }
    }

    // Determine dirty entries (in ascending depth order so a dirty ancestor
    // automatically marks all descendants dirty). `DirectorySource` (`file:`
    // local folders) are always marked dirty so local edits refresh on relink.
    let force_relink = fresh_nm
        || store.force_reverify()
        || !plan.trust_existing_local_store
        || plan.import_method_tightened
        || foreign_manager.is_some()
        || prev_virtual_manifest.is_some();

    let mut dirty_rels: HashSet<String> = HashSet::new();
    for item in &planned {
        let rel = &item.entry.rel_path;
        let ancestor_dirty = ancestor_rel_path(rel).is_some_and(|anc| dirty_rels.contains(anc));
        if force_relink
            || ancestor_dirty
            || parents_needing_shipped_restore.contains(rel.as_str())
            || item.entry.patch_fingerprint.is_some()
            || item.entry.kind == "directory"
        {
            dirty_rels.insert(rel.clone());
            continue;
        }
        let Some(prev_entry) = prev_by_rel.get(rel.as_str()) else {
            dirty_rels.insert(rel.clone());
            continue;
        };
        if prev_entry.fingerprint != item.entry.fingerprint {
            dirty_rels.insert(rel.clone());
            continue;
        }
        let on_disk = entry_path_on_disk(&nm, rel);
        let ok_on_disk = verify_real_ancestors_under(&nm, &on_disk)
            && match on_disk.symlink_metadata() {
                Ok(meta) if item.entry.kind == "linked" => {
                    is_symlink_or_junction(&meta)
                        && item.abs_link_target.as_deref().is_some_and(|target| {
                            std::fs::read_link(&on_disk).ok().is_some_and(|existing| {
                                lpm_common::link_targets_equivalent(&existing, &on_disk, target)
                            })
                        })
                }
                Ok(meta) => meta.is_dir() && !is_symlink_or_junction(&meta),
                Err(_) => false,
            };
        if !ok_on_disk {
            dirty_rels.insert(rel.clone());
        }
    }

    let local_lpm = nm.join(PROJECT_VIRTUAL_STORE_DIR);
    let local_lpm_exists = !fresh_nm && local_lpm.symlink_metadata().is_ok();

    // Collect stale/dirty entries to prune before materialization.
    let mut to_remove: Vec<(usize, String)> = Vec::new();
    if !fresh_nm {
        if let Some(prev) = prev_hoisted.as_ref() {
            for entry in &prev.entries {
                if !desired_rels.contains(entry.rel_path.as_str())
                    || dirty_rels.contains(&entry.rel_path)
                {
                    to_remove.push((entry_depth(&entry.rel_path), entry.rel_path.clone()));
                }
            }
        }
        for rel in &dirty_rels {
            if !prev_by_rel.contains_key(rel.as_str()) {
                let path = entry_path_on_disk(&nm, rel);
                if verify_real_ancestors_under(&nm, &path) && path.symlink_metadata().is_ok() {
                    to_remove.push((entry_depth(rel), rel.clone()));
                }
            }
        }
        to_remove.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        to_remove.dedup_by(|a, b| a.1 == b.1);
    }

    // Invalidate flat-hoisted generation markers and `.lpm/hoisted-v2.json`
    // unconditionally BEFORE the first on-disk mutation (including on `fresh_nm`)
    // so an interrupted or failed install can never leave stale state behind.
    remove_hoisted_v2_state(project_dir)?;

    // Step 3: Bottom-up prune of removed or dirty entries (deepest first,
    // parallelized per depth level). Skip any descendant whose ancestor is
    // also being removed or is a symlink — never traverse through a symlinked
    // parent when pruning!
    if !to_remove.is_empty() {
        let to_remove_set: HashSet<&str> = to_remove.iter().map(|(_, r)| r.as_str()).collect();
        let filtered: Vec<(usize, String)> = to_remove
            .iter()
            .filter(|(_, rel)| !any_ancestor_in_set(rel, &to_remove_set))
            .cloned()
            .collect();

        let mut by_depth: BTreeMap<usize, Vec<String>> = BTreeMap::new();
        for (depth, rel) in filtered {
            by_depth.entry(depth).or_default().push(rel);
        }
        for (_, level_rels) in by_depth.into_iter().rev() {
            let remove_one = |rel: &str| -> Result<(), LpmError> {
                let path = entry_path_on_disk(&nm, rel);
                if !verify_real_ancestors_under(&nm, &path) {
                    return Ok(());
                }
                if path.symlink_metadata().is_ok() {
                    remove_node_modules_entry(&path, "stale flat hoisted package")?;
                    prune_empty_parent_dirs(&nm, &path);
                }
                Ok(())
            };
            if level_rels.len() > super::V2_LINK_PARALLEL_THRESHOLD {
                run_parallel_indexed(level_rels.len(), |i| remove_one(&level_rels[i]))?;
            } else {
                for rel in &level_rels {
                    remove_one(rel)?;
                }
            }
        }
    }

    // Sweep stale top-level root entries (skipped on cold `fresh_nm` installs).
    if !fresh_nm {
        let workspace_root = lpm_workspace::find_workspace_location(project_dir)
            .ok()
            .flatten()
            .filter(|loc| loc.undeclared_project.is_none())
            .map(|loc| loc.root.canonicalize().unwrap_or(loc.root));
        sweep_stale_top_level_entries(
            &nm,
            &desired_top_slots,
            &desired_scopes,
            &reserved_root_slots,
            prev_hoisted.as_ref(),
            prev_virtual_manifest.as_ref(),
            foreign_manager.is_some(),
            workspace_root.as_deref(),
            self_package_name,
        )?;
    }

    // Step 4: Level-order parallel materialization (ascending depth 1, 2, ...).
    // APFS `clonefile` requires every parent package dir at depth `d` to be
    // materialized before any nested child at depth `d + 1` is created inside it.
    let max_depth = planned.iter().map(|p| p.placement.depth).max().unwrap_or(0);

    let linked_count = AtomicUsize::new(0);
    let symlinked_count = AtomicUsize::new(0);
    let skipped_count = AtomicUsize::new(0);
    #[cfg(target_os = "linux")]
    let (linux_objects_root_dev, linux_nm_dev) = {
        use std::os::unix::fs::MetadataExt as _;
        let objects_dev = std::fs::metadata(store.paths().objects_root())
            .ok()
            .map(|m| m.dev());
        let nm_dev = std::fs::metadata(&nm).ok().map(|m| m.dev());
        (objects_dev, nm_dev)
    };

    for depth in 1..=max_depth {
        let mut level_dirty: Vec<&PlannedMaterialization> = Vec::new();
        for item in &planned {
            if item.placement.depth != depth {
                continue;
            }
            if dirty_rels.contains(&item.entry.rel_path) {
                level_dirty.push(item);
            } else {
                skipped_count.fetch_add(1, Ordering::Relaxed);
            }
        }
        if level_dirty.is_empty() {
            continue;
        }

        // Pre-create all parent `node_modules/` and `@scope/` directories for
        // this level sequentially, verifying every intermediate directory is
        // real (never creating through a symlinked parent).
        let mut ensured_parents: HashSet<PathBuf> = HashSet::new();
        for item in &level_dirty {
            let dst = entry_path_on_disk(&nm, &item.entry.rel_path);
            if let Some(parent) = dst.parent()
                && ensured_parents.insert(parent.to_path_buf())
            {
                ensure_flat_parent_dir(&nm, parent)?;
            }
        }

        let materialize_one = |item: &PlannedMaterialization| -> Result<(), LpmError> {
            let dst = entry_path_on_disk(&nm, &item.entry.rel_path);
            if (!fresh_nm || item.placement.depth > 1) && dst.symlink_metadata().is_ok() {
                remove_node_modules_entry(&dst, "pre-existing flat hoisted slot")?;
            }
            let v2t = &item.placement.target;
            match v2t.target.materialization {
                Materialization::LinkedDirectory => {
                    let rel = item
                        .rel_link_target
                        .as_deref()
                        .expect("linked placement has relative target");
                    let abs = item
                        .abs_link_target
                        .as_deref()
                        .expect("linked placement has absolute target");
                    create_relative_dir_symlink(rel, abs, &dst)?;
                    symlinked_count.fetch_add(1, Ordering::Relaxed);
                }
                Materialization::CasBacked | Materialization::DirectorySource => {
                    if store.force_reverify()
                        && v2t.fresh_object.is_none()
                        && v2t.target.materialization == Materialization::CasBacked
                    {
                        store.verify_object_for_force_reverify(&v2t.source_sri)?;
                    }
                    let source_dir = resolve_package_source_dir(store, v2t)?;
                    let warm_source = v2t.fresh_object.is_none();
                    let fresh_flags = v2t
                        .fresh_object
                        .as_ref()
                        .filter(|o| o.path() == source_dir)
                        .and_then(|o| o.materialization_flags());
                    let clean_package_root = v2t
                        .warm_object_hints
                        .as_ref()
                        .is_some_and(|h| h.clean_package_root)
                        || fresh_flags.is_some_and(|(_, clean)| clean);
                    let is_canonical_obj = v2t.target.materialization == Materialization::CasBacked
                        && store
                            .paths()
                            .object_dir(&v2t.source_sri)
                            .is_ok_and(|expected| expected == source_dir);
                    let fresh_published_by_this_process = fresh_flags.is_some() && is_canonical_obj;
                    let warm_published_by_this_process = is_canonical_obj
                        && v2t
                            .warm_object_hints
                            .as_ref()
                            .and_then(|h| h.published_record_identity)
                            .is_some_and(|id| id.matches_object_dir(&source_dir));
                    let record_readonly = fresh_flags
                        .map(|(ro, _)| ro)
                        .or_else(|| v2t.warm_object_hints.as_ref().map(|h| h.readonly_files))
                        .unwrap_or(false);
                    let walk_verified_readonly = !store.force_reverify()
                        && is_canonical_obj
                        && store.object_integrity_policy()
                            == lpm_store::v2::ObjectIntegrityPolicy::Source
                        && v2t
                            .verified_object_integrity
                            .as_ref()
                            .is_some_and(|v| v.source_known_readonly());
                    let source_known_readonly = record_readonly
                        && (fresh_published_by_this_process
                            || warm_published_by_this_process
                            || walk_verified_readonly);
                    #[cfg(target_os = "macos")]
                    let object_dir_owner_writable = v2t
                        .verified_object_integrity
                        .as_ref()
                        .is_some_and(|v| v.object_dir_owner_writable())
                        || v2t
                            .fresh_object
                            .as_ref()
                            .is_some_and(|f| f.object_dir_owner_writable());
                    let hints = crate::materialize::ProjectMaterializeHints {
                        source_known_readonly,
                        clean_package_root,
                        allow_reflink: plan.package_import_method.allows_reflink(),
                        #[cfg(target_os = "macos")]
                        object_dir_owner_writable,
                        #[cfg(target_os = "linux")]
                        linux_src_dev: is_canonical_obj.then_some(linux_objects_root_dev).flatten(),
                        #[cfg(target_os = "linux")]
                        linux_dst_dev: linux_nm_dev,
                        #[cfg(target_os = "linux")]
                        linux_dst_base_fd: None,
                        #[cfg(windows)]
                        windows_refs_support: if !plan.package_import_method.allows_reflink() {
                            Some(None)
                        } else {
                            None
                        },
                    };

                    // Stage into a sibling temp dir and atomically rename into
                    // `dst` so readers never observe a half-populated package dir.
                    let parent_dir = dst.parent().unwrap_or(&nm);
                    let seq = FLAT_STAGE_COUNTER.fetch_add(1, Ordering::Relaxed);
                    let stage_dir =
                        parent_dir.join(format!("{FLAT_STAGE_PREFIX}{}-{seq}", std::process::id()));
                    #[cfg(any(target_os = "linux", windows))]
                    let expected_completeness = if v2t.target.materialization
                        == Materialization::CasBacked
                        && v2t.fresh_object.is_none()
                    {
                        if let Some(hints) = v2t.warm_object_hints.as_ref() {
                            hints.expected_file_count.zip(hints.expected_total_bytes)
                        } else {
                            store.object_completeness_expectations(&v2t.source_sri)
                        }
                    } else {
                        None
                    };
                    let materialize_res = (|| -> Result<(), LpmError> {
                        let observed_tally = crate::materialize::materialize_project_package_dir(
                            &source_dir,
                            &stage_dir,
                            item.allow_hardlinks,
                            warm_source,
                            STORE_INTERNAL_MARKERS,
                            hints,
                        )?;
                        #[cfg(any(target_os = "linux", windows))]
                        if let (Some((expected_files, expected_bytes)), Some(observed)) =
                            (expected_completeness, observed_tally)
                            && !observed.matches_expected(expected_files, expected_bytes)
                        {
                            store.evict_damaged_object(&v2t.source_sri);
                            return Err(LpmError::Store(format!(
                                "store object for {}@{} is incomplete or damaged (expected {expected_files} files / {expected_bytes} bytes, found {} files{}); evicted from store — re-run install to re-download",
                                v2t.target.name,
                                v2t.target.version,
                                observed.total_files(),
                                observed
                                    .total_bytes()
                                    .map_or_else(String::new, |b| format!(" / {b} bytes")),
                            )));
                        }
                        #[cfg(not(any(target_os = "linux", windows)))]
                        let _ = observed_tally;
                        #[cfg(all(unix, not(target_os = "linux")))]
                        if item.needs_owner_writable {
                            lpm_store::v2::ensure_tree_regular_files_owner_writable(&stage_dir)?;
                        }
                        lpm_common::rename_entry_with_retry(&stage_dir, &dst).map_err(|err| {
                            LpmError::Store(format!(
                                "flat hoisted linker: failed to move staged package into {}: {err}",
                                dst.display()
                            ))
                        })
                    })();
                    if let Err(err) = materialize_res {
                        let _ = lpm_common::symlink::remove_path_entry(&stage_dir);
                        return Err(err);
                    }
                    linked_count.fetch_add(1, Ordering::Relaxed);
                }
            }
            Ok(())
        };

        if level_dirty.len() > super::V2_LINK_PARALLEL_THRESHOLD {
            run_parallel_indexed(level_dirty.len(), |i| materialize_one(level_dirty[i]))?;
        } else {
            for item in level_dirty {
                materialize_one(item)?;
            }
        }
    }

    // Step 5: Remove `<project>/node_modules/.lpm/` AFTER Step 4 succeeds so a
    // mid-materialization failure leaves any pre-existing virtual store intact.
    // When `plan.defer_store_pruning` is set (active recursive workspace
    // transaction), defer deletion until post-commit finalization so a mid-run
    // rollback always retains `<workspace_root>/node_modules/.lpm/`. Also
    // preserve `<workspace_root>/node_modules/.lpm/` on standalone `-w` root
    // installs if sibling workspace members still point into it.
    if !plan.defer_store_pruning
        && local_lpm_exists
        && local_lpm.symlink_metadata().is_ok()
        && !workspace_members_reference_shared_store(project_dir, &local_lpm)
    {
        remove_root_virtual_store(project_dir, &local_lpm)?;
    }

    // Step 6: Create `.bin/` shims for direct dependencies pointing directly
    // to `../<slot>/<bin>`.
    let top_level_bin_sources: Vec<(&str, &V2Target)> = planned
        .iter()
        .filter(|item| item.placement.depth == 1)
        .map(|item| (item.entry.rel_path.as_str(), item.placement.target.as_ref()))
        .collect();
    let emitted_bins = create_bin_links_flat_hoisted(project_dir, &top_level_bin_sources)?;
    let bin_linked = emitted_bins.len();

    // Step 7: Clean up any legacy project self-link (skipped on fresh `node_modules/`)
    // and atomically write `.lpm/hoisted-v2.json` + `.lpm/hoisted-v2.id`.
    if !fresh_nm {
        let _ = cleanup_stale_self_link(project_dir, self_package_name, self_is_declared)?;
    }

    let mut entries: Vec<HoistedV2Entry> = Vec::with_capacity(planned.len());
    let mut materialized: Vec<MaterializedPackage> = Vec::with_capacity(planned.len());
    for item in planned {
        let dst = entry_path_on_disk(&nm, &item.entry.rel_path);
        let analysis_source = item
            .placement
            .target
            .target
            .materialization
            .is_local_directory()
            .then(|| item.placement.target.target.store_path.clone());
        materialized.push(MaterializedPackage {
            instance_id: Some(item.placement.target.instance_id),
            name: item.entry.name.clone(),
            version: item.entry.version.clone(),
            analysis_source,
            destination: dst,
        });
        entries.push(item.entry);
    }

    let manifest = HoistedV2Manifest {
        schema_version: HOISTED_V2_SCHEMA_VERSION,
        generation_id: next_generation_id(),
        entries,
        bin_shims: Some(emitted_bins),
    };
    manifest.write_atomic(project_dir)?;
    if !plan.defer_store_pruning {
        super::project_store::settle_workspace_around(project_dir, false);
    }

    Ok(LinkResult {
        linked: linked_count.into_inner(),
        symlinked: symlinked_count.into_inner(),
        bin_linked,
        skipped: skipped_count.into_inner(),
        self_referenced: false,
        materialized,
    })
}

/// Refresh `.bin/` shims and clean stale self-links for an already-materialized
/// flat hoisted project without re-running the full BFS planner when
/// `.lpm/hoisted-v2.json` is already present.
pub fn refresh_flat_hoisted_bins(
    project_dir: &Path,
    plan: &LinkPlanV2,
    self_package_name: Option<&str>,
) -> Result<LinkResult, LpmError> {
    let nm = project_dir.join("node_modules");
    let mut by_instance: HashMap<String, &V2Target> =
        HashMap::with_capacity(plan.augmented_targets.len());
    for v2t in &plan.augmented_targets {
        by_instance.insert(v2t.instance_id.to_string(), v2t.as_ref());
    }

    let (top_level_bin_sources, materialized): (
        Vec<(String, &V2Target)>,
        Vec<MaterializedPackage>,
    ) = if let Some(manifest) = HoistedV2Manifest::read_from(project_dir) {
        let mut top_bins = Vec::new();
        let mut mats = Vec::with_capacity(manifest.entries.len());
        for entry in manifest.entries {
            let Some(v2t) = entry
                .instance_id
                .as_deref()
                .and_then(|id| by_instance.get(id).copied())
            else {
                continue;
            };
            if !entry.rel_path.contains("/node_modules/") {
                top_bins.push((entry.rel_path.clone(), v2t));
            }
            let dst = entry_path_on_disk(&nm, &entry.rel_path);
            let analysis_source = v2t
                .target
                .materialization
                .is_local_directory()
                .then(|| v2t.target.store_path.clone());
            mats.push(MaterializedPackage {
                instance_id: Some(v2t.instance_id),
                name: v2t.target.name.clone(),
                version: v2t.target.version.clone(),
                analysis_source,
                destination: dst,
            });
        }
        (top_bins, mats)
    } else {
        let placements =
            plan_flat_hoist_with_reserved(&plan.augmented_targets, &plan.reserved_root_slots)?;
        let mut top_bins = Vec::new();
        let mut mats = Vec::with_capacity(placements.len());
        for p in placements {
            if let Some(v2t) = by_instance.get(&p.target.instance_id.to_string()).copied()
                && p.depth == 1
            {
                top_bins.push((p.rel_path.clone(), v2t));
            }
            let dst = entry_path_on_disk(&nm, &p.rel_path);
            let analysis_source = p
                .target
                .target
                .materialization
                .is_local_directory()
                .then(|| p.target.target.store_path.clone());
            mats.push(MaterializedPackage {
                instance_id: Some(p.target.instance_id),
                name: p.target.target.name.clone(),
                version: p.target.target.version.clone(),
                analysis_source,
                destination: dst,
            });
        }
        (top_bins, mats)
    };

    let borrowed_bins: Vec<(&str, &V2Target)> = top_level_bin_sources
        .iter()
        .map(|(slot, target)| (slot.as_str(), *target))
        .collect();
    let emitted_bins = create_bin_links_flat_hoisted(project_dir, &borrowed_bins)?;
    let bin_linked = emitted_bins.len();
    if let Some(mut manifest) = HoistedV2Manifest::read_from(project_dir)
        && manifest.bin_shims.as_deref() != Some(emitted_bins.as_slice())
    {
        manifest.bin_shims = Some(emitted_bins);
        manifest.write_atomic(project_dir)?;
    }

    let self_is_declared = self_package_name.is_some_and(|self_name| {
        plan.augmented_targets.iter().any(|v2t| {
            root_link_names(&v2t.target)
                .iter()
                .any(|name| name == self_name)
        }) || manifest_declares_dependency(project_dir, self_name)
    });
    let _ = cleanup_stale_self_link(project_dir, self_package_name, self_is_declared)?;

    let skipped = materialized.len();
    Ok(LinkResult {
        linked: 0,
        symlinked: 0,
        bin_linked,
        skipped,
        self_referenced: false,
        materialized,
    })
}

fn run_parallel_indexed<F>(count: usize, f: F) -> Result<(), LpmError>
where
    F: Fn(usize) -> Result<(), LpmError> + Sync,
{
    let workers = lpm_common::resources::effective_cpu_count()
        .clamp(1, 8)
        .min(count);
    let next_idx = AtomicUsize::new(0);
    let errors: std::sync::Mutex<Option<LpmError>> = std::sync::Mutex::new(None);
    std::thread::scope(|scope| {
        let run_worker = || loop {
            if errors
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_some()
            {
                break;
            }
            let idx = next_idx.fetch_add(1, Ordering::Relaxed);
            if idx >= count {
                break;
            }
            if let Err(err) = f(idx) {
                let mut guard = errors
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if guard.is_none() {
                    *guard = Some(err);
                }
                break;
            }
        };
        for _ in 1..workers {
            let _ = std::thread::Builder::new().spawn_scoped(scope, run_worker);
        }
        run_worker();
    });
    if let Some(err) = errors
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
    {
        return Err(err);
    }
    Ok(())
}

/// Ensure every intermediate directory from `nm` down to `parent` exists as a
/// real non-symlink directory. Never follows or writes through a symlinked
/// parent: any symlink/junction or regular file encountered along the chain is
/// unlinked in place (without descending into its target) and replaced with a
/// real directory.
fn ensure_flat_parent_dir(nm: &Path, parent: &Path) -> Result<(), LpmError> {
    if parent == nm {
        return Ok(());
    }
    let rel = parent.strip_prefix(nm).map_err(|_| {
        LpmError::Store(format!(
            "flat hoisted linker: parent {} escapes node_modules root {}",
            parent.display(),
            nm.display()
        ))
    })?;
    let mut cur = nm.to_path_buf();
    let mut leaf_existed = false;
    for component in rel.components() {
        let std::path::Component::Normal(part) = component else {
            return Err(LpmError::Store(format!(
                "flat hoisted linker: invalid parent path {}",
                parent.display()
            )));
        };
        cur.push(part);
        let is_leaf = cur == parent;
        match cur.symlink_metadata() {
            Ok(meta) if meta.is_dir() && !is_symlink_or_junction(&meta) => {
                if is_leaf {
                    leaf_existed = true;
                }
            }
            Ok(meta) if is_symlink_or_junction(&meta) => {
                remove_symlink_or_junction_entry(&cur).map_err(|e| {
                    LpmError::Store(format!(
                        "flat hoisted linker: failed to remove symlinked parent {}: {e}",
                        cur.display()
                    ))
                })?;
                std::fs::create_dir(&cur).map_err(|e| {
                    LpmError::Store(format!(
                        "flat hoisted linker: failed to create parent directory {}: {e}",
                        cur.display()
                    ))
                })?;
            }
            Ok(_) => {
                std::fs::remove_file(&cur).map_err(|e| {
                    LpmError::Store(format!(
                        "flat hoisted linker: failed to remove non-directory parent {}: {e}",
                        cur.display()
                    ))
                })?;
                std::fs::create_dir(&cur).map_err(|e| {
                    LpmError::Store(format!(
                        "flat hoisted linker: failed to create parent directory {}: {e}",
                        cur.display()
                    ))
                })?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&cur).map_err(|e| {
                    LpmError::Store(format!(
                        "flat hoisted linker: failed to create parent directory {}: {e}",
                        cur.display()
                    ))
                })?;
            }
            Err(err) => {
                return Err(LpmError::Store(format!(
                    "flat hoisted linker: failed to inspect parent directory {}: {err}",
                    cur.display()
                )));
            }
        }
    }
    if leaf_existed && let Ok(entries) = std::fs::read_dir(parent) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if is_abandoned_flat_stage_name(&name.to_string_lossy()) {
                let _ = lpm_common::symlink::remove_path_entry(&entry.path());
            }
        }
    }
    Ok(())
}

fn prune_empty_parent_dirs(nm: &Path, removed_path: &Path) {
    let mut cur = removed_path.parent();
    while let Some(dir) = cur {
        if dir == nm || !dir.starts_with(nm) {
            break;
        }
        let name = dir.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name.starts_with('@') || name == "node_modules" {
            if std::fs::remove_dir(dir).is_err() {
                break;
            }
            cur = dir.parent();
        } else {
            break;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn sweep_stale_top_level_entries(
    nm: &Path,
    desired_top_slots: &HashSet<&str>,
    desired_scopes: &HashSet<&str>,
    reserved_root_slots: &HashSet<String>,
    prev_hoisted: Option<&HoistedV2Manifest>,
    prev_virtual: Option<&ProjectOwnershipManifest>,
    is_foreign_tree: bool,
    workspace_root: Option<&Path>,
    self_package_name: Option<&str>,
) -> Result<(), LpmError> {
    let entries = match std::fs::read_dir(nm) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(LpmError::Store(format!(
                "flat hoisted linker: failed to read {}: {e}",
                nm.display()
            )));
        }
    };

    let prev_hoisted_slots: BTreeSet<String> = prev_hoisted
        .map(HoistedV2Manifest::top_level_slots)
        .unwrap_or_default();
    let has_any_lpm_manifest = prev_hoisted.is_some() || prev_virtual.is_some();

    let mut deferred_foreign_markers: Vec<PathBuf> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == ".bin"
            || name_str == PROJECT_VIRTUAL_STORE_DIR
            || name_str == HOISTED_V2_NM_ID_FILENAME
        {
            continue;
        }
        if lpm_common::atomic_write::is_atomic_temp_name(&name_str)
            || is_abandoned_flat_stage_name(&name_str)
        {
            let _ = remove_abandoned_temporary(&path);
            if path.symlink_metadata().is_ok() && is_abandoned_flat_stage_name(&name_str) {
                let _ = lpm_common::symlink::remove_path_entry(&path);
            }
            continue;
        }
        let Ok(meta) = path.symlink_metadata() else {
            continue;
        };
        let is_real_dir = meta.is_dir() && !is_symlink_or_junction(&meta);
        if nm.parent().is_some_and(|project_dir| {
            super::project_store::is_modules_yaml_for_members(project_dir, &name_str)
        }) {
            continue;
        }
        if FOREIGN_MANAGER_MARKERS.contains(&name_str.as_ref()) {
            deferred_foreign_markers.push(path);
            continue;
        }
        if name_str.starts_with('@') {
            if is_real_dir {
                let remaining = sweep_stale_scoped_entries(
                    &path,
                    &name_str,
                    desired_top_slots,
                    reserved_root_slots,
                    &prev_hoisted_slots,
                    prev_virtual,
                    has_any_lpm_manifest,
                    is_foreign_tree,
                    workspace_root,
                    self_package_name,
                )?;
                if remaining == 0 {
                    let _ = std::fs::remove_dir(&path);
                }
                continue;
            }
            if desired_scopes.contains(name_str.as_ref()) {
                remove_node_modules_entry(&path, "symlinked scope parent")?;
                continue;
            }
        }
        if desired_top_slots.contains(name_str.as_ref())
            || reserved_root_slots.contains(name_str.as_ref())
        {
            continue;
        }
        // Never let legacy ownership delete a user's real directory at `self_package_name`;
        // stale self-link symlinks are removed strictly by `cleanup_stale_self_link`.
        if self_package_name == Some(name_str.as_ref()) && !is_symlink_or_junction(&meta) {
            continue;
        }
        let is_dot_entry = name_str.starts_with('.');
        let should_remove = if is_foreign_tree {
            !is_dot_entry || name_str == ".lpm-metadata.json"
        } else if has_any_lpm_manifest {
            prev_hoisted_slots.contains(name_str.as_ref())
                || (is_symlink_or_junction(&meta)
                    && prev_virtual.is_some_and(|m| m.root_entries.contains(name_str.as_ref())))
                || is_lpm_managed_symlink(&path, workspace_root)
        } else {
            is_lpm_managed_symlink(&path, workspace_root)
                || name_str == ".lpm-metadata.json"
                || (!is_dot_entry && is_real_dir && path.join("package.json").is_file())
        };
        if should_remove {
            remove_node_modules_entry(&path, "stale node_modules entry")?;
        }
    }

    for marker in deferred_foreign_markers {
        remove_node_modules_entry(&marker, "foreign package manager marker")?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn sweep_stale_scoped_entries(
    scope_dir: &Path,
    scope_name: &str,
    desired_top_slots: &HashSet<&str>,
    reserved_root_slots: &HashSet<String>,
    prev_hoisted_slots: &BTreeSet<String>,
    prev_virtual: Option<&ProjectOwnershipManifest>,
    has_any_lpm_manifest: bool,
    is_foreign_tree: bool,
    workspace_root: Option<&Path>,
    self_package_name: Option<&str>,
) -> Result<usize, LpmError> {
    let entries = std::fs::read_dir(scope_dir).map_err(|e| {
        LpmError::Store(format!(
            "flat hoisted linker: failed to read {}: {e}",
            scope_dir.display()
        ))
    })?;
    let mut remaining = 0usize;
    for entry in entries.flatten() {
        let child_path = entry.path();
        let child_name = entry.file_name();
        let child_str = child_name.to_string_lossy();
        if lpm_common::atomic_write::is_atomic_temp_name(&child_str)
            || is_abandoned_flat_stage_name(&child_str)
        {
            if is_abandoned_flat_stage_name(&child_str) {
                let _ = lpm_common::symlink::remove_path_entry(&child_path);
            } else if !remove_abandoned_temporary(&child_path)? {
                remaining += 1;
            }
            continue;
        }
        let full_name = format!("{scope_name}/{child_str}");
        if desired_top_slots.contains(full_name.as_str())
            || reserved_root_slots.contains(full_name.as_str())
        {
            remaining += 1;
            continue;
        }
        let meta = child_path.symlink_metadata().ok();
        let is_link = meta.as_ref().is_some_and(is_symlink_or_junction);
        let is_real_dir = meta
            .as_ref()
            .is_some_and(|m| m.is_dir() && !is_symlink_or_junction(m));
        if self_package_name == Some(full_name.as_str()) && !is_link {
            remaining += 1;
            continue;
        }
        let should_remove = if is_foreign_tree {
            true
        } else if has_any_lpm_manifest {
            prev_hoisted_slots.contains(&full_name)
                || (is_link && prev_virtual.is_some_and(|m| m.root_entries.contains(&full_name)))
                || is_lpm_managed_symlink(&child_path, workspace_root)
        } else {
            is_lpm_managed_symlink(&child_path, workspace_root)
                || (is_real_dir && child_path.join("package.json").is_file())
        };
        if should_remove {
            remove_node_modules_entry(&child_path, "stale scoped node_modules entry")?;
        } else {
            remaining += 1;
        }
    }
    Ok(remaining)
}
