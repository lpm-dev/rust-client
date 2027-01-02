//! Project-local virtual store (`<project>/node_modules/.lpm/`), hidden
//! private fallback (`<project>/node_modules/.lpm/node_modules/`), and
//! atomic ownership manifest (`<project>/node_modules/.lpm/.manifest.json`).
//!
//! Every symlink inside `<project>/node_modules/` is 100% relative and stays
//! inside `<project>/node_modules/`, making installs natively compatible with
//! Next.js 16 Turbopack and portable Docker standalone builds while keeping
//! `~/.lpm/store/v2/objects/<sri>/` as the shared immutable content store.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use lpm_common::LpmError;
#[cfg(windows)]
use lpm_common::symlink::create_dir_symlink_or_junction;
use lpm_common::symlink::{is_symlink_or_junction, remove_path_entry};
use lpm_store::v2::{
    DepLink, GraphKey, LinkEntryTimings, LinkMeta, LinkMetaDep, LinkMetaPlatform,
    PROJECT_STORE_INDEX_FILENAME, ProjectStoreIndex, Store,
};
use serde::{Deserialize, Serialize};

use super::keymap::KeyMap;
use super::reconcile::{
    ensure_real_dir, remove_abandoned_temporary, remove_node_modules_entry, root_link_names,
};
use super::{PopulatedEntry, PostStageHook, V2Target};
use crate::validation::is_safe_node_modules_entry_name as is_safe_root_link_name;
use crate::{LinkerMode, Materialization};

/// Directory under `<project>/node_modules/` holding the project-local virtual store.
pub const PROJECT_VIRTUAL_STORE_DIR: &str = ".lpm";
/// Atomic ownership manifest inside `<project>/node_modules/.lpm/`.
pub const PROJECT_MANIFEST_FILENAME: &str = ".manifest.json";
/// Per-store generation identifier written inside `<virtual_store_root>/`.
pub const PROJECT_STORE_ID_FILENAME: &str = ".store-id";
/// Hidden private fallback directory inside `<project>/node_modules/.lpm/`.
pub const PROJECT_HIDDEN_NODE_MODULES: &str = "node_modules";

pub(super) const PROJECT_MANIFEST_SCHEMA_VERSION: u32 = 1;
pub(super) const PROJECT_MANIFEST_LAYOUT: &str = "project-local-v2";
const PROJECT_MANIFEST_MAX_BYTES: u64 = 16 * 1024 * 1024;
const PROJECT_STORE_ID_MAX_BYTES: u64 = 128;

/// Foreign package manager markers inside `<project>/node_modules/`.
pub(super) const FOREIGN_MANAGER_MARKERS: &[&str] = &[
    ".package-lock.json",
    ".pnpm",
    ".modules.yaml",
    ".yarn-integrity",
    ".yarn-state.yml",
    ".bun",
];

#[cfg(target_os = "linux")]
#[inline]
fn linux_materialization_uses_hardlinks(
    allow_hardlinks: bool,
    record_readonly: bool,
    src_dev: Option<u64>,
    dst_dev: Option<u64>,
) -> bool {
    allow_hardlinks && record_readonly && src_dev.zip(dst_dev).is_some_and(|(src, dst)| src == dst)
}

/// Internal store markers stripped from materialized package roots.
pub(super) const STORE_INTERNAL_MARKERS: &[&str] = &[
    ".integrity",
    ".lpm-local-source",
    ".lpm-security.json",
    ".lpm-tree-snapshot.json",
    ".lpm-object-integrity",
];

static STAGING_SEQ: AtomicU64 = AtomicU64::new(0);
static SHARED_STORE_PUBLISH_EPOCH_SEQ: AtomicU64 = AtomicU64::new(1);
static ACTIVE_SHARED_STORE_PUBLISH_EPOCHS: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone)]
struct PublishedEpochEntry {
    meta: LinkMeta,
    import_method: lpm_common::PackageImportMethod,
    copy_verified: bool,
    full_detach_verified: bool,
}

struct SharedStorePublishEpochState {
    epoch: u64,
    ref_count: usize,
    published: HashMap<String, PublishedEpochEntry>,
}

type SharedStoreEntryLockMap = HashMap<(PathBuf, String), Arc<std::sync::Mutex<()>>>;

struct SharedStorePublishCoordinator {
    epochs: std::sync::Mutex<HashMap<PathBuf, SharedStorePublishEpochState>>,
    entry_locks: std::sync::Mutex<SharedStoreEntryLockMap>,
}

impl SharedStorePublishCoordinator {
    fn global() -> &'static Self {
        static COORDINATOR: std::sync::OnceLock<SharedStorePublishCoordinator> =
            std::sync::OnceLock::new();
        COORDINATOR.get_or_init(|| Self {
            epochs: std::sync::Mutex::new(HashMap::new()),
            entry_locks: std::sync::Mutex::new(HashMap::new()),
        })
    }

    fn canonical_store_root(store_root: &Path) -> PathBuf {
        if let Ok(canon) = std::fs::canonicalize(store_root) {
            return canon;
        }
        let mut tail = Vec::new();
        let mut cursor = store_root;
        while let Some(parent) = cursor.parent() {
            if let Some(name) = cursor.file_name() {
                tail.push(name.to_os_string());
            }
            if let Ok(canon_parent) = std::fs::canonicalize(parent) {
                let mut resolved = canon_parent;
                for segment in tail.into_iter().rev() {
                    resolved.push(segment);
                }
                return resolved;
            }
            cursor = parent;
        }
        store_root.to_path_buf()
    }

    fn enter_epoch(&self, store_root: &Path) -> (PathBuf, u64) {
        let canonical = Self::canonical_store_root(store_root);
        let mut epochs = self
            .epochs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry =
            epochs
                .entry(canonical.clone())
                .or_insert_with(|| SharedStorePublishEpochState {
                    epoch: SHARED_STORE_PUBLISH_EPOCH_SEQ.fetch_add(1, Ordering::Relaxed),
                    ref_count: 0,
                    published: HashMap::new(),
                });
        entry.ref_count += 1;
        ACTIVE_SHARED_STORE_PUBLISH_EPOCHS.fetch_add(1, Ordering::AcqRel);
        (canonical, entry.epoch)
    }

    fn leave_epoch(&self, canonical: &Path) {
        let mut epochs = self
            .epochs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut decremented = false;
        let remove = if let Some(state) = epochs.get_mut(canonical) {
            if state.ref_count > 0 {
                state.ref_count -= 1;
                decremented = true;
            }
            state.ref_count == 0
        } else {
            false
        };
        if decremented {
            ACTIVE_SHARED_STORE_PUBLISH_EPOCHS.fetch_sub(1, Ordering::AcqRel);
        }
        if remove {
            epochs.remove(canonical);
            let mut locks = self
                .entry_locks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            locks.retain(|(root, _), _| root != canonical);
        }
    }

    fn active_epoch(&self, canonical: &Path) -> Option<u64> {
        let epochs = self
            .epochs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        epochs.get(canonical).map(|state| state.epoch)
    }

    fn entry_lock(&self, canonical: &Path, key_dir: &str) -> Arc<std::sync::Mutex<()>> {
        let mut locks = self
            .entry_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(
            locks
                .entry((canonical.to_path_buf(), key_dir.to_owned()))
                .or_insert_with(|| Arc::new(std::sync::Mutex::new(()))),
        )
    }

    fn lookup_published(
        &self,
        canonical: &Path,
        epoch: u64,
        key_dir: &str,
    ) -> Option<PublishedEpochEntry> {
        let epochs = self
            .epochs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        epochs
            .get(canonical)
            .filter(|state| state.epoch == epoch)
            .and_then(|state| state.published.get(key_dir).cloned())
    }

    #[allow(clippy::too_many_arguments)]
    fn record_published(
        &self,
        canonical: &Path,
        epoch: u64,
        key_dir: String,
        meta: LinkMeta,
        import_method: lpm_common::PackageImportMethod,
        copy_verified: bool,
        full_detach_verified: bool,
        replace: bool,
    ) {
        let mut epochs = self
            .epochs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(state) = epochs.get_mut(canonical)
            && state.epoch == epoch
        {
            let (effective_method, effective_copy_verified, effective_full_detach_verified) =
                if replace {
                    (import_method, copy_verified, full_detach_verified)
                } else {
                    state.published.get(&key_dir).map_or(
                        (import_method, copy_verified, full_detach_verified),
                        |prev| {
                            (
                                prev.import_method.stricter(import_method),
                                prev.copy_verified || copy_verified,
                                prev.full_detach_verified || full_detach_verified,
                            )
                        },
                    )
                };
            state.published.insert(
                key_dir,
                PublishedEpochEntry {
                    meta,
                    import_method: effective_method,
                    copy_verified: effective_copy_verified,
                    full_detach_verified: effective_full_detach_verified,
                },
            );
        }
    }

    fn upgrade_published_method(
        &self,
        canonical: &Path,
        epoch: u64,
        key_dir: &str,
        import_method: lpm_common::PackageImportMethod,
        copy_verified: bool,
        full_detach_verified: bool,
    ) {
        let mut epochs = self
            .epochs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(state) = epochs.get_mut(canonical)
            && state.epoch == epoch
            && let Some(entry) = state.published.get_mut(key_dir)
        {
            entry.import_method = entry.import_method.stricter(import_method);
            entry.copy_verified |= copy_verified;
            entry.full_detach_verified |= full_detach_verified;
        }
    }
}

/// RAII scope coordinating concurrent sibling workers linking into the same
/// shared workspace virtual store (`<workspace_root>/node_modules/.lpm`) so
/// once a graph key is published in this run, sibling workers reuse it instead
/// of renaming the live directory out from under active readers.
pub struct SharedStorePublishEpochGuard {
    canonical_store_root: PathBuf,
}

impl Drop for SharedStorePublishEpochGuard {
    fn drop(&mut self) {
        SharedStorePublishCoordinator::global().leave_epoch(&self.canonical_store_root);
    }
}

pub fn enter_shared_store_publish_epoch(store_root: &Path) -> SharedStorePublishEpochGuard {
    let (canonical_store_root, _) = SharedStorePublishCoordinator::global().enter_epoch(store_root);
    SharedStorePublishEpochGuard {
        canonical_store_root,
    }
}

/// `<project>/node_modules/.lpm`
#[inline]
pub fn project_virtual_store_root(project_dir: &Path) -> PathBuf {
    project_dir
        .join("node_modules")
        .join(PROJECT_VIRTUAL_STORE_DIR)
}

/// `<project>/node_modules/.lpm/.manifest.json`
#[inline]
pub fn project_manifest_path(project_dir: &Path) -> PathBuf {
    project_virtual_store_root(project_dir).join(PROJECT_MANIFEST_FILENAME)
}

/// `<project>/node_modules/.lpm/node_modules`
#[inline]
pub fn project_hidden_node_modules_dir(project_dir: &Path) -> PathBuf {
    project_virtual_store_root(project_dir).join(PROJECT_HIDDEN_NODE_MODULES)
}

/// Resolve the owning virtual store root (`<root>/node_modules/.lpm`) for `project_dir`.
///
/// Owned workspace members share `<workspace_root>/node_modules/.lpm` when the
/// workspace root already hosts a real virtual store directory so monorepos
/// materialize each graph key once and preserve module singletons via relative
/// symlinks staying inside the workspace root. Standalone, member-only, and
/// undeclared nested projects use their own `<project_dir>/node_modules/.lpm`.
pub fn resolve_virtual_store_root(project_dir: &Path) -> (PathBuf, bool) {
    if let Ok(Some(location)) = lpm_workspace::find_workspace_location(project_dir)
        && location.undeclared_project.is_none()
    {
        // Keep `virtual_store_root` in `project_dir`'s lexical spelling when
        // popping verified relative segments lands on the same directory so
        // `pathdiff::diff_paths` never mixes `/var` and `/private/var` on macOS.
        let root_in_proj_spelling = if project_dir.is_absolute() {
            match (
                project_dir.canonicalize().ok(),
                location.root.canonicalize().ok(),
            ) {
                (Some(cp), Some(cr)) => {
                    if let Ok(rel) = cp.strip_prefix(&cr) {
                        let mut p = project_dir.to_path_buf();
                        let mut popped = true;
                        for _ in 0..rel.components().count() {
                            if !p.pop() {
                                popped = false;
                                break;
                            }
                        }
                        if popped && lpm_workspace::is_same_directory(&p, &location.root) {
                            p
                        } else {
                            location.root
                        }
                    } else {
                        location.root
                    }
                }
                _ => location.root,
            }
        } else {
            location.root
        };
        let shared_nm = root_in_proj_spelling.join("node_modules");
        let shared_root = shared_nm.join(PROJECT_VIRTUAL_STORE_DIR);
        let shared_nm_is_real = shared_nm
            .symlink_metadata()
            .is_ok_and(|m| m.is_dir() && !is_symlink_or_junction(&m));
        let shared_root_is_real = shared_root
            .symlink_metadata()
            .is_ok_and(|m| m.is_dir() && !is_symlink_or_junction(&m));
        if shared_nm_is_real && shared_root_is_real {
            return (shared_root, true);
        }
    }
    (project_virtual_store_root(project_dir), false)
}

pub use lpm_store::v2::{
    GLOBAL_VIRTUAL_STORE_REL_PREFIX, global_virtual_store_rel_tag,
    parse_global_virtual_store_rel_tag,
};

/// Resolve the virtual store root currently recorded in `<project>/node_modules/.lpm/.manifest.json`,
/// falling back to [`resolve_virtual_store_root`] when no manifest exists.
///
/// Commands such as `lpm rebuild` and `lpm publish` call this so a member that
/// was installed member-first (with its own `<member>/node_modules/.lpm`) keeps
/// resolving its actual installed store even after a root `.lpm/` appears later.
pub fn resolve_installed_virtual_store_root(project_dir: &Path) -> (PathBuf, bool) {
    let local_store = project_virtual_store_root(project_dir);
    if let Some(manifest) = ProjectOwnershipManifest::read_from(project_dir)
        && let Some(rel) = manifest.virtual_store_rel.as_deref()
        && let Some(resolved) = resolve_manifest_virtual_store_rel(project_dir, &local_store, rel)
    {
        let is_shared = !manifest.is_global_virtual_store()
            && !lpm_workspace::is_same_directory(&resolved, &local_store);
        return (resolved, is_shared);
    }
    resolve_virtual_store_root(project_dir)
}

fn resolve_manifest_virtual_store_rel(
    project_dir: &Path,
    local_store: &Path,
    rel: &str,
) -> Option<PathBuf> {
    if let Some(store_version) = parse_global_virtual_store_rel_tag(rel) {
        let lpm_root = lpm_common::LpmRoot::from_env().ok()?;
        let links_root =
            lpm_store::v2::StoreV2Paths::from_lpm_root_for_version(&lpm_root, store_version)
                .links_root();
        let store_ok = links_root
            .symlink_metadata()
            .is_ok_and(|m| m.is_dir() && !is_symlink_or_junction(&m));
        return store_ok.then_some(links_root);
    }
    let local_nm = local_store.parent()?;
    let local_nm_ok = local_nm
        .symlink_metadata()
        .is_ok_and(|m| m.is_dir() && !is_symlink_or_junction(&m));
    if rel.is_empty() || rel == "." {
        let store_ok = local_store
            .symlink_metadata()
            .is_ok_and(|m| m.is_dir() && !is_symlink_or_junction(&m));
        return (local_nm_ok && store_ok).then(|| local_store.to_path_buf());
    }
    let rel_path = Path::new(rel);
    if rel_path.is_absolute()
        || rel_path
            .components()
            .any(|c| matches!(c, std::path::Component::Prefix(_)))
    {
        return None;
    }
    let joined = normalize_lexical_path(&local_store.join(rel_path));
    if joined.file_name().and_then(|n| n.to_str()) != Some(PROJECT_VIRTUAL_STORE_DIR)
        || joined
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            != Some("node_modules")
    {
        return None;
    }
    let parent_ok = joined.parent().is_some_and(|p| {
        p.symlink_metadata()
            .is_ok_and(|m| m.is_dir() && !is_symlink_or_junction(&m))
    });
    let store_ok = joined
        .symlink_metadata()
        .is_ok_and(|m| m.is_dir() && !is_symlink_or_junction(&m));
    if !(parent_ok && store_ok) {
        return None;
    }
    // Shared virtual stores may only resolve to `project_dir`'s declared owning
    // workspace root, never an unrelated sibling project via arbitrary `..`.
    let ws_root = lpm_workspace::find_workspace_location(project_dir)
        .ok()
        .flatten()
        .filter(|loc| loc.undeclared_project.is_none())?
        .root;
    let expected_ws_store = project_virtual_store_root(&ws_root);
    lpm_workspace::is_same_directory(&joined, &expected_ws_store).then_some(joined)
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Read `<virtual_store_root>/.store-id` without following symlinks.
pub fn read_virtual_store_id(virtual_store_root: &Path) -> Option<String> {
    let path = virtual_store_root.join(PROJECT_STORE_ID_FILENAME);
    let raw = lpm_common::read_text_file_capped_nofollow(&path, PROJECT_STORE_ID_MAX_BYTES).ok()?;
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

/// Ensure `<virtual_store_root>/.store-id` exists as a regular file and return
/// its generation ID. Concurrent callers racing to initialize a new store all
/// converge on the winning file's ID via `create_new`.
pub fn ensure_virtual_store_id(virtual_store_root: &Path) -> Result<String, LpmError> {
    if let Some(existing) = read_virtual_store_id(virtual_store_root) {
        return Ok(existing);
    }
    let path = virtual_store_root.join(PROJECT_STORE_ID_FILENAME);
    let mut replace_corrupt_file = false;
    if let Ok(meta) = path.symlink_metadata() {
        if is_symlink_or_junction(&meta) || !meta.is_file() {
            return Err(LpmError::Store(format!(
                "project-local virtual store: refusing unsafe store ID path {}",
                path.display()
            )));
        }
        // Re-read after observing the regular file so a concurrent publisher
        // racing between our initial read and `symlink_metadata()` is not
        // misclassified as corrupt and overwritten.
        if let Some(existing) = read_virtual_store_id(virtual_store_root) {
            return Ok(existing);
        }
        // An empty/corrupt regular `.store-id` left behind by a crash must be
        // atomically replaced rather than permanently failing on AlreadyExists.
        replace_corrupt_file = true;
    }
    let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0u128, |d| d.as_nanos());
    let mut hasher = <sha2::Sha256 as sha2::Digest>::new();
    sha2::Digest::update(&mut hasher, nanos.to_le_bytes());
    sha2::Digest::update(&mut hasher, std::process::id().to_le_bytes());
    sha2::Digest::update(&mut hasher, seq.to_le_bytes());
    sha2::Digest::update(&mut hasher, virtual_store_root.to_string_lossy().as_bytes());
    let id = hex::encode(&sha2::Digest::finalize(hasher)[..16]);

    use std::io::Write as _;
    let tmp_path = virtual_store_root.join(format!(".tmp-store-id-{}-{seq}", std::process::id()));
    {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| {
                LpmError::Store(format!(
                    "project-local virtual store: failed to create {}: {e}",
                    tmp_path.display()
                ))
            })?;
        file.write_all(id.as_bytes()).map_err(|e| {
            let _ = std::fs::remove_file(&tmp_path);
            LpmError::Store(format!(
                "project-local virtual store: failed to write {}: {e}",
                tmp_path.display()
            ))
        })?;
    }
    let mut used_rename = false;
    let publish_result = if replace_corrupt_file {
        if let Some(existing) = read_virtual_store_id(virtual_store_root) {
            let _ = std::fs::remove_file(&tmp_path);
            return Ok(existing);
        }
        used_rename = true;
        std::fs::rename(&tmp_path, &path)
    } else {
        std::fs::hard_link(&tmp_path, &path).or_else(|err| {
            if err.kind() == std::io::ErrorKind::AlreadyExists {
                Err(err)
            } else {
                // Filesystems without hardlink support fall back to atomic rename.
                used_rename = true;
                std::fs::rename(&tmp_path, &path)
            }
        })
    };
    let _ = std::fs::remove_file(&tmp_path);
    match publish_result {
        Ok(()) => {
            if used_rename {
                Ok(read_virtual_store_id(virtual_store_root).unwrap_or(id))
            } else {
                Ok(id)
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            read_virtual_store_id(virtual_store_root).ok_or_else(|| {
                LpmError::Store(format!(
                    "project-local virtual store: failed to read {}",
                    path.display()
                ))
            })
        }
        Err(e) => Err(LpmError::Store(format!(
            "project-local virtual store: failed to publish {}: {e}",
            path.display()
        ))),
    }
}

#[derive(Clone)]
pub(super) struct ActiveSharedStoreEpoch {
    canonical_store_root: Arc<PathBuf>,
    epoch: u64,
}

impl ActiveSharedStoreEpoch {
    fn resolve(store_root: &Path) -> Option<Self> {
        if ACTIVE_SHARED_STORE_PUBLISH_EPOCHS.load(Ordering::Acquire) == 0 {
            return None;
        }
        let coordinator = SharedStorePublishCoordinator::global();
        let canonical_store_root = SharedStorePublishCoordinator::canonical_store_root(store_root);
        coordinator
            .active_epoch(&canonical_store_root)
            .map(|epoch| Self {
                canonical_store_root: Arc::new(canonical_store_root),
                epoch,
            })
    }
}

#[derive(Clone)]
pub(super) struct VirtualStoreReadyState {
    pub(super) created_fresh: bool,
    pub(super) package_import_method: lpm_common::PackageImportMethod,
    pub(super) import_method_tightened: bool,
    pub(super) needs_volume_populate_cap: bool,
    pub(super) store_index: Option<Arc<ProjectStoreIndex>>,
    pub(super) active_shared_store_epoch: Option<ActiveSharedStoreEpoch>,
    #[cfg(target_os = "linux")]
    pub(super) linux_dst_dev: Option<u64>,
    #[cfg(target_os = "linux")]
    pub(super) linux_objects_root_dev: Option<u64>,
    #[cfg(target_os = "linux")]
    pub(super) linux_vstore_fd: Option<Arc<std::os::fd::OwnedFd>>,
    #[cfg(windows)]
    pub(super) windows_refs_support: Option<Option<Option<u64>>>,
}

impl VirtualStoreReadyState {
    pub(super) fn probe(
        virtual_store_root: &Path,
        store: &Store,
        created_fresh: bool,
        package_import_method: lpm_common::PackageImportMethod,
        import_method_tightened: bool,
    ) -> Self {
        let needs_volume_populate_cap = Store::path_needs_project_populate_cap(virtual_store_root);
        let store_index = if created_fresh {
            None
        } else {
            ProjectStoreIndex::read_from(virtual_store_root)
                .ok()
                .flatten()
                .map(Arc::new)
        };
        #[cfg(target_os = "linux")]
        let (linux_dst_dev, linux_objects_root_dev, linux_vstore_fd) = {
            use std::ffi::CString;
            use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
            use std::os::unix::ffi::OsStrExt as _;
            use std::os::unix::fs::MetadataExt as _;

            let vstore_fd = CString::new(virtual_store_root.as_os_str().as_bytes())
                .ok()
                .and_then(|c_path| {
                    // SAFETY: `c_path` is NUL-terminated.
                    let fd = unsafe {
                        libc::open(
                            c_path.as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                        )
                    };
                    // SAFETY: `fd` is a freshly opened directory descriptor owned exclusively here.
                    (fd >= 0).then(|| Arc::new(unsafe { OwnedFd::from_raw_fd(fd) }))
                });
            let dst_dev = vstore_fd
                .as_ref()
                .and_then(|fd| {
                    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
                    // SAFETY: `fd` is live and `st` is writable.
                    let ok = unsafe { libc::fstat(fd.as_raw_fd(), st.as_mut_ptr()) } == 0;
                    // SAFETY: `fstat` succeeded.
                    ok.then(|| unsafe { st.assume_init().st_dev })
                })
                .or_else(|| std::fs::metadata(virtual_store_root).ok().map(|m| m.dev()));
            let objects_root_dev = std::fs::metadata(store.paths().objects_root())
                .ok()
                .map(|m| m.dev());
            (dst_dev, objects_root_dev, vstore_fd)
        };
        #[cfg(windows)]
        let windows_refs_support = if !package_import_method.allows_reflink() {
            Some(None)
        } else {
            let objects_root = store.paths().objects_root();
            objects_root.exists().then(|| {
                lpm_store::v2::windows_pair_refs_support(&objects_root, virtual_store_root)
            })
        };
        let active_shared_store_epoch = ActiveSharedStoreEpoch::resolve(virtual_store_root);
        #[cfg(not(any(target_os = "linux", windows)))]
        let _ = store;
        Self {
            created_fresh,
            package_import_method,
            import_method_tightened,
            needs_volume_populate_cap,
            store_index,
            active_shared_store_epoch,
            #[cfg(target_os = "linux")]
            linux_dst_dev,
            #[cfg(target_os = "linux")]
            linux_objects_root_dev,
            #[cfg(target_os = "linux")]
            linux_vstore_fd,
            #[cfg(windows)]
            windows_refs_support,
        }
    }
}

/// Validate that `virtual_store_root` (and `<project>/node_modules` when
/// `check_project_nm` is true) are real non-symlink directories, create
/// `virtual_store_root` once if absent, and initialize `.store-id`.
///
/// Returns `Ok(true)` when `virtual_store_root` was freshly created by this call.
pub(super) fn ensure_virtual_store_ready(
    project_dir: &Path,
    virtual_store_root: &Path,
    check_project_nm: bool,
) -> Result<bool, LpmError> {
    let nm = project_dir.join("node_modules");
    match nm.symlink_metadata() {
        Ok(meta) => {
            if is_symlink_or_junction(&meta) {
                return Err(LpmError::ProjectLayout(format!(
                    "project-local virtual store: refusing unsafe node_modules at {} because it is a symlink",
                    nm.display()
                )));
            }
            if !meta.is_dir() {
                return Err(LpmError::ProjectLayout(format!(
                    "project-local virtual store: refusing unsafe node_modules at {} (not a real directory)",
                    nm.display()
                )));
            }
            let local_lpm = nm.join(PROJECT_VIRTUAL_STORE_DIR);
            if let Ok(lpm_meta) = local_lpm.symlink_metadata()
                && (is_symlink_or_junction(&lpm_meta) || !lpm_meta.is_dir())
            {
                return Err(LpmError::ProjectLayout(format!(
                    "project-local virtual store: refusing unsafe virtual store at {} because it is not a real directory",
                    local_lpm.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if check_project_nm {
                std::fs::create_dir_all(&nm).map_err(|err| {
                    LpmError::Store(format!(
                        "project-local virtual store: failed to create {}: {err}",
                        nm.display()
                    ))
                })?;
                ensure_real_dir(&nm, "project node_modules")?;
            }
        }
        Err(e) => {
            return Err(LpmError::Store(format!(
                "project-local virtual store: failed to inspect {}: {e}",
                nm.display()
            )));
        }
    }

    if let Some(store_nm) = virtual_store_root.parent() {
        match store_nm.symlink_metadata() {
            Ok(meta) => {
                if is_symlink_or_junction(&meta) {
                    return Err(LpmError::ProjectLayout(format!(
                        "project-local virtual store: refusing unsafe node_modules at {} because it is a symlink",
                        store_nm.display()
                    )));
                }
                if !meta.is_dir() {
                    return Err(LpmError::ProjectLayout(format!(
                        "project-local virtual store: refusing unsafe node_modules at {} (not a real directory)",
                        store_nm.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir_all(store_nm).map_err(|err| {
                    LpmError::Store(format!(
                        "project-local virtual store: failed to create {}: {err}",
                        store_nm.display()
                    ))
                })?;
                ensure_real_dir(store_nm, "virtual store node_modules")?;
            }
            Err(e) => {
                return Err(LpmError::Store(format!(
                    "project-local virtual store: failed to inspect {}: {e}",
                    store_nm.display()
                )));
            }
        }
    }

    let created_fresh = match virtual_store_root.symlink_metadata() {
        Ok(meta) => {
            if is_symlink_or_junction(&meta) {
                return Err(LpmError::ProjectLayout(format!(
                    "project-local virtual store: refusing unsafe virtual store at {} because it is a symlink",
                    virtual_store_root.display()
                )));
            }
            if !meta.is_dir() {
                return Err(LpmError::ProjectLayout(format!(
                    "project-local virtual store: refusing unsafe virtual store at {} (not a real directory)",
                    virtual_store_root.display()
                )));
            }
            false
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let fresh = match std::fs::create_dir(virtual_store_root) {
                Ok(()) => true,
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => false,
                Err(err) => {
                    return Err(LpmError::Store(format!(
                        "project-local virtual store: failed to create {}: {err}",
                        virtual_store_root.display()
                    )));
                }
            };
            ensure_real_dir(virtual_store_root, "project-local virtual store")?;
            fresh
        }
        Err(e) => {
            return Err(LpmError::Store(format!(
                "project-local virtual store: failed to inspect {}: {e}",
                virtual_store_root.display()
            )));
        }
    };
    let _ = ensure_virtual_store_id(virtual_store_root)?;
    Ok(created_fresh)
}

/// Return `true` when `<project>/node_modules` contains no entries other than `.lpm`
/// (so `link_v2_finalize` can use the fast create-only root symlink lane while still
/// detecting any directory or symlink planted between `prepare` and `finalize`).
pub(super) fn node_modules_has_only_virtual_store(project_dir: &Path) -> bool {
    let nm = project_dir.join("node_modules");
    let Ok(entries) = std::fs::read_dir(&nm) else {
        return false;
    };
    for entry in entries {
        let Ok(entry) = entry else {
            return false;
        };
        if entry.file_name() != PROJECT_VIRTUAL_STORE_DIR {
            return false;
        }
    }
    true
}

/// `<virtual_store_root>/<key>`
#[inline]
pub fn link_dir_in(virtual_store_root: &Path, key: &GraphKey) -> PathBuf {
    virtual_store_root.join(key.dir_name())
}

#[cfg(windows)]
fn join_package_name_segments(base: &Path, name: &str) -> PathBuf {
    let mut path = base.to_path_buf();
    for segment in name.split('/') {
        if !segment.is_empty() {
            path.push(segment);
        }
    }
    path
}

#[cfg(not(windows))]
#[inline]
fn join_package_name_segments(base: &Path, name: &str) -> PathBuf {
    base.join(name)
}

/// `<virtual_store_root>/<key>/node_modules/<pkg>`
#[inline]
pub fn link_package_dir_in(virtual_store_root: &Path, key: &GraphKey) -> PathBuf {
    join_package_name_segments(
        &link_dir_in(virtual_store_root, key).join("node_modules"),
        key.name(),
    )
}

/// `<project>/node_modules/.lpm/<key>`
#[inline]
pub fn project_link_dir(project_dir: &Path, key: &GraphKey) -> PathBuf {
    let (store_root, _) = resolve_virtual_store_root(project_dir);
    link_dir_in(&store_root, key)
}

/// `<project>/node_modules/.lpm/<key>/node_modules/<pkg>`
#[inline]
pub fn project_link_package_dir(project_dir: &Path, key: &GraphKey) -> PathBuf {
    let (store_root, _) = resolve_virtual_store_root(project_dir);
    link_package_dir_in(&store_root, key)
}

/// Relative symlink target for `<project>/node_modules/<root_name>` pointing to
/// `<virtual_store_root>/<key>/node_modules/<target_name>`.
pub(super) fn relative_root_link_target(
    project_dir: &Path,
    virtual_store_root: &Path,
    root_name: &str,
    key: &GraphKey,
) -> PathBuf {
    let nm = project_dir.join("node_modules");
    let link_parent = if let Some((scope, _)) = root_name.split_once('/') {
        nm.join(scope)
    } else {
        nm
    };
    let abs_target = link_package_dir_in(virtual_store_root, key);
    if let Some(rel) = pathdiff::diff_paths(&abs_target, &link_parent) {
        return rel;
    }
    let mut path = PathBuf::new();
    if root_name.contains('/') {
        path.push("..");
    }
    path.push(PROJECT_VIRTUAL_STORE_DIR);
    path.push(key.dir_name());
    path.push("node_modules");
    path.push(key.name());
    path
}

/// Relative symlink target for `<key>/node_modules/<dep_local>`.
/// - unscoped `dep_local` -> `../../<dep_key>/node_modules/<dep_name>`
/// - scoped `@scope/dep` -> `../../../<dep_key>/node_modules/<dep_name>`
fn relative_internal_dep_target(dep_local: &str, dep_key: &GraphKey) -> PathBuf {
    let mut path = PathBuf::new();
    path.push("..");
    path.push("..");
    if dep_local.contains('/') {
        path.push("..");
    }
    path.push(dep_key.dir_name());
    path.push("node_modules");
    path.push(dep_key.name());
    path
}

/// Relative symlink target for nested same-name dep inside `<key>/node_modules/<pkg>/node_modules/<dep_local>`.
fn relative_nested_dep_target(pkg_name: &str, dep_local: &str, dep_key: &GraphKey) -> PathBuf {
    let mut path = PathBuf::new();
    // From `<key>/node_modules/<pkg>/node_modules[/<dep_scope>]` back to `.lpm/`:
    // `<key>` (1) + `node_modules` (1) + `<pkg>` (1 or 2) + `node_modules` (1) + `<dep_scope>` (0 or 1)
    let depth = 3 + usize::from(pkg_name.contains('/')) + 1 + usize::from(dep_local.contains('/'));
    for _ in 0..depth {
        path.push("..");
    }
    path.push(dep_key.dir_name());
    path.push("node_modules");
    path.push(dep_key.name());
    path
}

/// Relative symlink target for `<project>/node_modules/.lpm/node_modules/<pkg>`.
/// - unscoped `pkg` -> `../<key>/node_modules/<pkg>`
/// - scoped `@scope/pkg` -> `../../<key>/node_modules/@scope/<pkg>`
fn relative_hidden_fallback_target(pkg_name: &str, key: &GraphKey) -> PathBuf {
    let mut path = PathBuf::new();
    path.push("..");
    if pkg_name.contains('/') {
        path.push("..");
    }
    path.push(key.dir_name());
    path.push("node_modules");
    path.push(key.name());
    path
}

/// Atomic ownership manifest stored at `<project>/node_modules/.lpm/.manifest.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProjectOwnershipManifest {
    pub schema_version: u32,
    pub layout: String,
    pub linker_mode: String,
    pub strict_hoist: bool,
    /// Relative path from `<project>/node_modules/.lpm` to the owning virtual
    /// store root (`"."` for standalone projects, e.g. `"../../../node_modules/.lpm"`
    /// for a workspace member).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_store_rel: Option<String>,
    pub root_entries: BTreeSet<String>,
    pub store_keys: BTreeSet<String>,
    /// Exact filenames emitted into `<project>/node_modules/.bin/` by the linker.
    /// `None` indicates a pre-upgrade manifest written before bin shims were recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bin_shims: Option<Vec<String>>,
    /// Whose packages those of a global-store project's that no other project
    /// shares are. A copy of the project links to the original's until it is
    /// installed, and has another id from then on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packages_owner: Option<String>,
}

pub(super) fn is_safe_bin_shim_filename(name: &str) -> bool {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\\') {
        return false;
    }
    let mut comps = Path::new(name).components();
    matches!(comps.next(), Some(std::path::Component::Normal(_))) && comps.next().is_none()
}

fn is_safe_store_key_dir_name(key: &str) -> bool {
    if key.is_empty() || key.starts_with('.') || key.contains('/') || key.contains('\\') {
        return false;
    }
    let mut comps = Path::new(key).components();
    matches!(comps.next(), Some(std::path::Component::Normal(_))) && comps.next().is_none()
}

fn key_dir_matches_package_name(key_dir: &str, pkg_name: &str) -> bool {
    let encoded_prefix = pkg_name.replace('/', "+");
    key_dir
        .strip_prefix(&encoded_prefix)
        .is_some_and(|rest| rest.starts_with('@'))
}

/// The package's folder in the store entry named `key_dir`.
pub fn store_key_package_dir(store_root: &Path, key_dir: &str) -> Option<PathBuf> {
    let (encoded, _version) = strip_store_key_digest(key_dir).rsplit_once('@')?;
    let name = if encoded.starts_with('@') {
        encoded.replacen('+', "/", 1)
    } else {
        encoded.to_string()
    };
    Some(store_root.join(key_dir).join("node_modules").join(name))
}

fn strip_store_key_digest(key_dir: &str) -> &str {
    if let Some((base, suffix)) = key_dir.rsplit_once('+')
        && matches!(
            suffix.len(),
            GraphKey::SHORT_HEX_LEN | GraphKey::LEGACY_SHORT_HEX_LEN
        )
        && suffix.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return base;
    }
    key_dir
}

fn apparent_tree_bytes(path: &Path) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if is_symlink_or_junction(&meta) || meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() {
        return 0;
    }
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let entry_path = entry.path();
            let Ok(entry_meta) = std::fs::symlink_metadata(&entry_path) else {
                continue;
            };
            if is_symlink_or_junction(&entry_meta) || entry_meta.is_file() {
                total = total.saturating_add(entry_meta.len());
            } else if entry_meta.is_dir() {
                stack.push(entry_path);
            }
        }
    }
    total
}

/// Deferred shared workspace virtual store reconciliation returned when an
/// uninstall updates a member or root manifest backed by a shared workspace
/// virtual store. Callers updating multiple members in one batch can collect
/// these and invoke [`finalize_shared_workspace_store_prune`] once per
/// workspace root.
#[derive(Debug, Clone)]
pub struct DeferredSharedStorePrune {
    pub workspace_root: PathBuf,
    pub dropped_keys: Vec<String>,
    pub strict_hoist: bool,
}

fn shared_workspace_root_for_store(
    project_dir: &Path,
    virtual_store_root: &Path,
) -> Option<PathBuf> {
    let local_store = project_virtual_store_root(project_dir);
    let candidate_root = virtual_store_root.parent().and_then(Path::parent)?;
    if !lpm_workspace::is_same_directory(&local_store, virtual_store_root) {
        return Some(candidate_root.to_path_buf());
    }
    if let Ok(Some(workspace)) = lpm_workspace::discover_workspace(candidate_root)
        && !workspace.members.is_empty()
        && lpm_workspace::is_same_directory(&workspace.root, candidate_root)
    {
        return Some(workspace.root);
    }
    None
}

/// Update `<project_dir>/node_modules/.lpm/.manifest.json` after an uninstall,
/// finalizing immediately when the store is isolated to `project_dir`, or
/// returning a [`DeferredSharedStorePrune`] when backed by a shared workspace
/// virtual store so multi-member uninstalls can reconcile once.
pub fn update_project_store_after_uninstall(
    project_dir: &Path,
    removed_root_entries: &[&str],
    removed_package_versions: &[(&str, &str)],
    removed_bin_shims: &[&str],
    track_removed_bytes: bool,
) -> Result<(u64, Option<DeferredSharedStorePrune>), LpmError> {
    let Some(mut manifest) = ProjectOwnershipManifest::read_from(project_dir) else {
        return Ok((0, None));
    };

    let mut changed = false;
    for entry in removed_root_entries {
        if manifest.root_entries.remove(*entry) {
            changed = true;
        }
    }
    if !removed_bin_shims.is_empty()
        && let Some(shims) = manifest.bin_shims.as_mut()
    {
        let drop_set: HashSet<&str> = removed_bin_shims.iter().copied().collect();
        let before = shims.len();
        shims.retain(|shim| !drop_set.contains(shim.as_str()));
        if shims.len() != before {
            changed = true;
        }
    }

    let mut dropped_keys = Vec::new();
    if !removed_package_versions.is_empty() {
        let removed_encoded: HashSet<String> = removed_package_versions
            .iter()
            .map(|(name, version)| {
                if name.contains(['/', '\\']) {
                    format!("{}@{version}", name.replace(['/', '\\'], "+"))
                } else {
                    format!("{name}@{version}")
                }
            })
            .collect();
        let keys_to_drop: Vec<String> = manifest
            .store_keys
            .iter()
            .filter(|key| removed_encoded.contains(strip_store_key_digest(key)))
            .cloned()
            .collect();
        for key in keys_to_drop {
            if manifest.store_keys.remove(&key) {
                dropped_keys.push(key);
                changed = true;
            }
        }
    }

    if !changed {
        return Ok((0, None));
    }

    manifest.write_atomic(project_dir)?;

    if manifest.is_global_virtual_store() {
        reconcile_global_hidden_fallback_from_manifest(project_dir)?;
        return Ok((0, None));
    }

    let Some(virtual_store_root) = manifest.resolve_virtual_store_root(project_dir) else {
        return Ok((0, None));
    };

    if let Some(workspace_root) = shared_workspace_root_for_store(project_dir, &virtual_store_root)
    {
        return Ok((
            0,
            Some(DeferredSharedStorePrune {
                workspace_root,
                dropped_keys,
                strict_hoist: manifest.strict_hoist,
            }),
        ));
    }

    let removed_bytes = if track_removed_bytes {
        dropped_keys
            .iter()
            .map(|key| apparent_tree_bytes(&virtual_store_root.join(key)))
            .fold(0u64, u64::saturating_add)
    } else {
        0
    };
    finalize_deferred_isolated_store(project_dir, manifest.strict_hoist)?;
    Ok((removed_bytes, None))
}

/// Reconcile a shared workspace virtual store once after one or more member or
/// root ownership manifests have been updated by uninstall, reusing a single
/// importer scan for both hidden-fallback reconciliation and stale-entry
/// pruning.
pub fn finalize_shared_workspace_store_prune(
    workspace_root: &Path,
    extra_importer_dirs: &[PathBuf],
    dropped_keys: &[String],
    fallback_strict_hoist: bool,
    track_removed_bytes: bool,
) -> Result<u64, LpmError> {
    let mut importer_dirs = vec![workspace_root.to_path_buf()];
    if let Ok(Some(workspace)) = lpm_workspace::discover_workspace(workspace_root) {
        for member in workspace.members {
            importer_dirs.push(member.path);
        }
    }
    for dir in extra_importer_dirs {
        if !importer_dirs
            .iter()
            .any(|existing| lpm_workspace::is_same_directory(existing, dir))
        {
            importer_dirs.push(dir.clone());
        }
    }

    let root_strict_hoist = ProjectOwnershipManifest::read_from(workspace_root)
        .map_or(fallback_strict_hoist, |root_manifest| {
            root_manifest.strict_hoist
        });
    let scan = match reconcile_shared_workspace_hidden_fallback_with_scan(
        workspace_root,
        &importer_dirs,
        root_strict_hoist,
    )? {
        Some(scan) => scan,
        None => scan_shared_workspace_ownership(workspace_root, &importer_dirs),
    };

    let virtual_store_root = project_virtual_store_root(workspace_root);
    let removed_bytes = if track_removed_bytes && !dropped_keys.is_empty() && scan.can_safely_prune
    {
        let unique_dropped: HashSet<&str> = dropped_keys.iter().map(String::as_str).collect();
        unique_dropped
            .into_iter()
            .filter(|key| !scan.active_keys.contains(*key))
            .map(|key| apparent_tree_bytes(&virtual_store_root.join(key)))
            .fold(0u64, u64::saturating_add)
    } else {
        0
    };

    prune_shared_workspace_virtual_store_with_scan(workspace_root, &scan)?;
    Ok(removed_bytes)
}

/// Drop removed root entries and `(name, version)` store keys from
/// `<project_dir>/node_modules/.lpm/.manifest.json`, then reconcile and prune
/// unused entries from the project-local or shared workspace virtual store.
///
/// Returns the apparent byte size of removed virtual-store entries when
/// `track_removed_bytes` is `true`, or `0` otherwise.
pub fn prune_removed_packages_from_project_store(
    project_dir: &Path,
    removed_root_entries: &[&str],
    removed_package_versions: &[(&str, &str)],
    removed_bin_shims: &[&str],
    track_removed_bytes: bool,
) -> Result<u64, LpmError> {
    let (local_bytes, deferred) = update_project_store_after_uninstall(
        project_dir,
        removed_root_entries,
        removed_package_versions,
        removed_bin_shims,
        track_removed_bytes,
    )?;
    if let Some(shared) = deferred {
        let shared_bytes = finalize_shared_workspace_store_prune(
            &shared.workspace_root,
            &[project_dir.to_path_buf()],
            &shared.dropped_keys,
            shared.strict_hoist,
            track_removed_bytes,
        )?;
        return Ok(local_bytes.saturating_add(shared_bytes));
    }
    Ok(local_bytes)
}

impl ProjectOwnershipManifest {
    /// Whether this ownership manifest points to the machine-global virtual
    /// store (`<LPM_HOME>/store/v2/links/` or `v3/links/`) rather than a
    /// project-local `node_modules/.lpm/` store.
    pub fn is_global_virtual_store(&self) -> bool {
        self.virtual_store_rel
            .as_deref()
            .and_then(parse_global_virtual_store_rel_tag)
            .is_some()
    }

    /// Resolve and validate the owning virtual store root recorded in this
    /// manifest. Returns `None` if `virtual_store_rel` escapes the project's
    /// owning workspace root, is a symlink/junction, or does not exist as a
    /// real directory.
    pub fn resolve_virtual_store_root(&self, project_dir: &Path) -> Option<PathBuf> {
        let local_store = project_virtual_store_root(project_dir);
        let rel = self.virtual_store_rel.as_deref().unwrap_or(".");
        resolve_manifest_virtual_store_rel(project_dir, &local_store, rel)
    }

    pub fn read_from(project_dir: &Path) -> Option<Self> {
        let nm = project_dir.join("node_modules");
        let store_root = nm.join(PROJECT_VIRTUAL_STORE_DIR);
        if !nm
            .symlink_metadata()
            .is_ok_and(|m| m.is_dir() && !is_symlink_or_junction(&m))
            || !store_root
                .symlink_metadata()
                .is_ok_and(|m| m.is_dir() && !is_symlink_or_junction(&m))
        {
            return None;
        }
        let path = project_manifest_path(project_dir);
        let content =
            lpm_common::read_text_file_capped_nofollow(&path, PROJECT_MANIFEST_MAX_BYTES).ok()?;
        let parsed: Self = serde_json::from_str(&content).ok()?;
        let valid = parsed.schema_version == PROJECT_MANIFEST_SCHEMA_VERSION
            && parsed.layout == PROJECT_MANIFEST_LAYOUT
            && parsed
                .root_entries
                .iter()
                .all(|entry| is_safe_root_link_name(entry))
            && parsed
                .store_keys
                .iter()
                .all(|key| is_safe_store_key_dir_name(key))
            && parsed
                .bin_shims
                .as_ref()
                .is_none_or(|shims| shims.iter().all(|shim| is_safe_bin_shim_filename(shim)));
        valid.then_some(parsed)
    }

    pub fn write_atomic(&self, project_dir: &Path) -> Result<(), LpmError> {
        let nm = project_dir.join("node_modules");
        if nm.symlink_metadata().is_ok() {
            ensure_real_dir(&nm, "project node_modules")?;
        } else {
            std::fs::create_dir_all(&nm).map_err(|e| {
                LpmError::Store(format!(
                    "project-local virtual store: failed to create {}: {e}",
                    nm.display()
                ))
            })?;
            ensure_real_dir(&nm, "project node_modules")?;
        }
        let store_root = nm.join(PROJECT_VIRTUAL_STORE_DIR);
        if store_root.symlink_metadata().is_ok() {
            ensure_real_dir(&store_root, "project virtual store")?;
        } else {
            std::fs::create_dir(&store_root).map_err(|e| {
                LpmError::Store(format!(
                    "project-local virtual store: failed to create {}: {e}",
                    store_root.display()
                ))
            })?;
            ensure_real_dir(&store_root, "project virtual store")?;
        }
        let path = project_manifest_path(project_dir);
        let bytes = serde_json::to_vec(self).map_err(|e| {
            LpmError::Store(format!(
                "project-local virtual store: failed to serialize ownership manifest: {e}"
            ))
        })?;
        lpm_common::write_file_atomic(&path, bytes).map_err(|e| {
            LpmError::Store(format!(
                "project-local virtual store: failed to write {}: {e}",
                path.display()
            ))
        })
    }
}

const EPHEMERAL_NPM_COMPAT_LOCK_CONTENT: &[u8] =
    b"{\"lockfileVersion\":3,\"packages\":{},\"_lpm_ephemeral_compat\":true}\n";

fn is_ephemeral_npm_compat_lock(path: &Path) -> bool {
    let Ok(mut file) = lpm_common::open_nofollow(path) else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if !meta.is_file() || meta.len() != EPHEMERAL_NPM_COMPAT_LOCK_CONTENT.len() as u64 {
        return false;
    }
    let mut buf = Vec::with_capacity(EPHEMERAL_NPM_COMPAT_LOCK_CONTENT.len());
    std::io::Read::read_to_end(&mut file, &mut buf).is_ok()
        && buf == EPHEMERAL_NPM_COMPAT_LOCK_CONTENT
}

/// Detect whether `<project>/node_modules/` carries a foreign package manager's
/// marker file (npm, pnpm, yarn, or bun). Checked even when `.lpm/.manifest.json`
/// exists so `lpm -> npm -> lpm` transitions cleanly purge foreign trees.
pub fn detect_foreign_package_manager(project_dir: &Path) -> Option<&'static str> {
    let nm = project_dir.join("node_modules");
    FOREIGN_MANAGER_MARKERS.iter().copied().find(|marker| {
        let path = nm.join(marker);
        path.symlink_metadata().is_ok()
            && !(*marker == ".package-lock.json" && is_ephemeral_npm_compat_lock(&path))
            && !is_lpm_modules_yaml(&nm, marker)
    })
}

fn is_lpm_modules_yaml(node_modules: &Path, name: &str) -> bool {
    name == lpm_common::modules_yaml::MODULES_YAML_FILENAME
        && lpm_common::modules_yaml::read_lpm_modules_yaml(node_modules).is_some()
}

pub(super) fn is_workspace_root(project_dir: &Path) -> bool {
    lpm_workspace::find_workspace_location(project_dir)
        .ok()
        .flatten()
        .is_some_and(|location| lpm_workspace::is_same_directory(&location.root, project_dir))
}

/// Whether `name` is LPM's `.modules.yaml` at a workspace root, which may be
/// there for members and is settled for all of them together.
pub(super) fn is_modules_yaml_for_members(project_dir: &Path, name: &str) -> bool {
    is_lpm_modules_yaml(&project_dir.join("node_modules"), name) && is_workspace_root(project_dir)
}

/// Write LPM's `.modules.yaml` for a project linked into `global_store`, or
/// remove it when `global_store` is `None`.
pub(super) fn sync_modules_yaml(
    project_dir: &Path,
    global_store: Option<&Path>,
) -> Result<(), LpmError> {
    use lpm_common::modules_yaml::{remove_lpm_modules_yaml, write_lpm_modules_yaml};
    let node_modules = project_dir.join("node_modules");
    match global_store {
        Some(store) => write_lpm_modules_yaml(&node_modules, store),
        None => remove_lpm_modules_yaml(&node_modules),
    }
    .map_err(|e| {
        LpmError::Store(format!(
            "virtual-store linker: failed to update {}: {e}",
            node_modules
                .join(lpm_common::modules_yaml::MODULES_YAML_FILENAME)
                .display()
        ))
    })
}

/// Settle the workspace around a project that was linked on its own, which no
/// workspace-wide install follows up on.
pub(super) fn settle_workspace_around(project_dir: &Path, is_global: bool) {
    let location = match lpm_workspace::find_workspace_location(project_dir) {
        Ok(Some(location)) => location,
        Ok(None) => {
            // The project may have been a workspace root.
            let fallback = workspace_global_fallback_store(project_dir);
            if fallback.symlink_metadata().is_ok()
                && let Err(error) = ensure_fallback_path_is_real(&fallback)
                    .and_then(|()| remove_node_modules_entry(&fallback, "shared hidden fallback"))
            {
                tracing::warn!("failed to remove what the project held for members: {error}");
            }
            return;
        }
        Err(_) => return,
    };
    if location.undeclared_project.is_some()
        || !(is_global
            || workspace_global_fallback_store(&location.root)
                .symlink_metadata()
                .is_ok()
            || lpm_common::modules_yaml::read_lpm_modules_yaml(&location.root.join("node_modules"))
                .is_some())
    {
        return;
    }
    if let Ok(Some(workspace)) = lpm_workspace::discover_workspace(&location.root) {
        let member_dirs: Vec<PathBuf> = workspace.members.into_iter().map(|m| m.path).collect();
        if let Err(error) = settle_workspace_global_store(&location.root, &member_dirs) {
            tracing::warn!("failed to update what the workspace root holds for members: {error}");
        }
    }
}

/// Refuse to write a hidden fallback through a link that replaced a folder on
/// the way from `node_modules` to `fallback_store`.
fn ensure_fallback_path_is_real(fallback_store: &Path) -> Result<(), LpmError> {
    for dir in fallback_store.ancestors() {
        if dir.symlink_metadata().is_ok() {
            ensure_real_dir(dir, "virtual store holding the hidden fallback")?;
        }
        if dir.ends_with("node_modules") {
            break;
        }
    }
    Ok(())
}

/// Where the importers of the workspace at `workspace_root` that link into the
/// global store share a hidden fallback.
pub fn workspace_global_fallback_store(workspace_root: &Path) -> PathBuf {
    project_virtual_store_root(workspace_root)
        .join(lpm_common::modules_yaml::WORKSPACE_GLOBAL_FALLBACK_DIRNAME)
}

/// Bring what a workspace root holds for importers that link into the global
/// store in line with what they have installed: the `.modules.yaml` that names
/// the store, which Vite reads from the root only, and the hidden fallback they
/// share. Both go when the last such importer does. A root that another package
/// manager installed is left as it is.
pub fn settle_workspace_global_store(
    workspace_root: &Path,
    member_dirs: &[PathBuf],
) -> Result<(), LpmError> {
    if detect_foreign_package_manager(workspace_root).is_some() {
        return Ok(());
    }
    let mut first_store: Option<PathBuf> = None;
    // Importers linked by different store versions link into different stores.
    let mut stores: Vec<(PathBuf, BTreeMap<String, u8>)> = Vec::new();
    let importers = std::iter::once((workspace_root, 2)).chain(
        member_dirs
            .iter()
            .filter(|dir| !lpm_workspace::is_same_directory(dir, workspace_root))
            .map(|dir| (dir.as_path(), 1)),
    );
    for (dir, direct_tier) in importers {
        let Some(manifest) = ProjectOwnershipManifest::read_from(dir)
            .filter(ProjectOwnershipManifest::is_global_virtual_store)
        else {
            continue;
        };
        let Some(store) = manifest.resolve_virtual_store_root(dir) else {
            continue;
        };
        first_store.get_or_insert_with(|| store.clone());
        if manifest.strict_hoist {
            continue;
        }
        let known = stores.iter().position(|(known, _)| *known == store);
        let index = known.unwrap_or_else(|| {
            stores.push((store.clone(), BTreeMap::new()));
            stores.len() - 1
        });
        let tiers = &mut stores[index].1;
        let node_modules = dir.join("node_modules");
        for entry in &manifest.root_entries {
            if let Some(key) = global_root_link_key_dir(&node_modules, entry, &store) {
                let tier = tiers.entry(key).or_default();
                *tier = (*tier).max(direct_tier);
            }
        }
        for key in &manifest.store_keys {
            tiers.entry(key.clone()).or_default();
        }
    }
    if first_store.is_some() {
        super::reconcile::ensure_node_modules_dir(workspace_root)?;
    }
    sync_modules_yaml(workspace_root, first_store.as_deref())?;
    let mut entries: Vec<(String, PathBuf, PathBuf)> = Vec::new();
    for (store, tiers) in &stores {
        for entry in hidden_fallback_entries_for_keys(store, tiers, true) {
            let slot = hidden_fallback_slot_key(&entry.0);
            if !entries
                .iter()
                .any(|(name, _, _)| stores.len() > 1 && hidden_fallback_slot_key(name) == slot)
            {
                entries.push(entry);
            }
        }
    }
    let fallback = workspace_global_fallback_store(workspace_root);
    ensure_fallback_path_is_real(&fallback)?;
    if !entries.is_empty() {
        write_hidden_fallback_entries_for_store(&fallback, &entries, true, true)?;
    } else if fallback.symlink_metadata().is_ok() {
        remove_node_modules_entry(&fallback, "shared hidden fallback")?;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct WarmLinkObservedMeta {
    pub(super) pkg_json_ino: Option<u64>,
    pub(super) pkg_json_mtime_nanos: Option<i128>,
    pub(super) pkg_json_readonly: bool,
}

fn metadata_mtime_nanos(meta: &std::fs::Metadata) -> Option<i128> {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .and_then(|d| i128::try_from(d.as_nanos()).ok())
}

fn observe_pkg_json_meta(meta: &std::fs::Metadata) -> WarmLinkObservedMeta {
    #[cfg(unix)]
    let (pkg_json_ino, pkg_json_readonly) = {
        use std::os::unix::fs::MetadataExt as _;
        (Some(meta.ino()), (meta.mode() & 0o222) == 0)
    };
    #[cfg(not(unix))]
    let (pkg_json_ino, pkg_json_readonly) = (None, false);
    WarmLinkObservedMeta {
        pkg_json_ino,
        pkg_json_mtime_nanos: metadata_mtime_nanos(meta),
        pkg_json_readonly,
    }
}

/// Fast warm-hit check for an already-materialized project-local link entry.
#[allow(clippy::too_many_arguments)]
pub(super) fn try_warm_project_link_hit(
    virtual_store_root: &Path,
    v2t: &V2Target,
    store: &Store,
    key_map: &KeyMap,
    trust_existing_local_store: bool,
    store_index: Option<&ProjectStoreIndex>,
    pending_store_index: Option<&lpm_store::v2::PendingStoreIndex>,
) -> Result<Option<(PathBuf, WarmLinkObservedMeta)>, LpmError> {
    if !trust_existing_local_store
        || store.force_reverify()
        || v2t.target.materialization != Materialization::CasBacked
        || v2t.target.patch_fingerprint.is_some()
    {
        return Ok(None);
    }
    let Some(key) = key_map.get_for(v2t) else {
        return Ok(None);
    };
    let link_dir = link_dir_in(virtual_store_root, key);
    let deps = super::collect_dep_links(v2t, key_map)?;
    let Some(mtimes) = check_project_link_entry_reusable(
        virtual_store_root,
        &link_dir,
        key,
        v2t,
        &deps,
        store,
        trust_existing_local_store,
        store_index,
        pending_store_index,
    ) else {
        return Ok(None);
    };
    Ok(Some((link_package_dir_in(virtual_store_root, key), mtimes)))
}

fn link_meta_deps_match(existing: &[LinkMetaDep], expected: &[DepLink]) -> bool {
    if existing.len() != expected.len() {
        return false;
    }
    let mut existing_pairs: Vec<(String, String)> = existing
        .iter()
        .map(|d| (d.local.clone(), d.target_graph_key.clone()))
        .collect();
    let mut expected_pairs: Vec<(String, String)> = expected
        .iter()
        .map(|d| (d.local.clone(), d.target.digest_hex()))
        .collect();
    existing_pairs.sort_unstable();
    expected_pairs.sort_unstable();
    existing_pairs == expected_pairs
}

/// Packages whose generators only write into a sibling directory (e.g.
/// `@prisma/client` writes generated output into sibling `.prisma/client/`,
/// never mutating its own read-only files) keep per-project GraphKey isolation
/// (`project_scope`) while safely hardlinking immutable CAS files under
/// `--policy=deny` / deferred script detach. Packages patched by
/// `patch-package`, matched by `REWRITERS`, or explicitly listed in
/// `lpm.unsharedPackages` have `project_scope_writes_beside_only == false` and
/// remain copied.
#[inline]
pub(super) fn project_scope_allows_hardlinks(v2t: &V2Target, defer_script_detach: bool) -> bool {
    v2t.project_scope.is_none() || (defer_script_detach && v2t.project_scope_writes_beside_only)
}

/// Whether an existing reused `project_scope` entry for `v2t` needs a
/// hardlink-detach pass because it may have been hardlinked by an earlier
/// writes-beside install (`@prisma/client`) and this caller disallows hardlinks.
///
/// Packages with `patch_fingerprint.is_some()` or non-CAS materialization can
/// never share a GraphKey with a hardlinked writes-beside entry, and packages
/// other than `@prisma/client` are never hardlinked when `project_scope` is
/// `Some`, so skipping the walk avoids redundant `lstat` traversals on
/// `typescript`, native addons, and patched packages during warm installs.
#[inline]
pub(super) fn project_scope_requires_reuse_detach(
    v2t: &V2Target,
    defer_script_detach: bool,
) -> bool {
    v2t.project_scope.is_some()
        && !project_scope_allows_hardlinks(v2t, defer_script_detach)
        && v2t.target.materialization == Materialization::CasBacked
        && v2t.target.patch_fingerprint.is_none()
        && v2t.target.name == "@prisma/client"
}

/// Materialize one package into `<virtual_store_root>/<key>/`.
#[allow(clippy::too_many_arguments)]
pub(super) fn populate_project_link_entry(
    virtual_store_root: &Path,
    v2t: &V2Target,
    store: &Store,
    key_map: &KeyMap,
    meta_platform: &Arc<LinkMetaPlatform>,
    post_stage: Option<PostStageHook<'_>>,
    force_restage: bool,
    trust_existing_local_store: bool,
    defer_script_detach: bool,
    ready_state: VirtualStoreReadyState,
    direct_stage_eligible: bool,
    pending_store_index: &lpm_store::v2::PendingStoreIndex,
) -> Result<PopulatedEntry, LpmError> {
    let key = key_map.get_for(v2t).cloned().ok_or_else(|| {
        LpmError::Store(format!(
            "project-local virtual store: missing graph key for {}@{}",
            v2t.target.name, v2t.target.version
        ))
    })?;
    let started = std::time::Instant::now();
    let tightened_to_copy = ready_state.import_method_tightened
        && !ready_state.package_import_method.allows_reflink()
        && v2t.target.materialization == Materialization::CasBacked;
    let skip_same_epoch_reuse = force_restage;
    let effective_force = force_restage || store.force_reverify();
    let store_root = virtual_store_root;

    let final_dir = link_dir_in(store_root, &key);
    let deps = super::collect_dep_links(v2t, key_map)?;

    let active_epoch = ready_state
        .active_shared_store_epoch
        .as_ref()
        .map(|resolved| {
            (
                SharedStorePublishCoordinator::global(),
                resolved.canonical_store_root.as_path(),
                resolved.epoch,
            )
        });
    let _entry_publish_guard = active_epoch
        .as_ref()
        .map(|(coordinator, canonical, _)| coordinator.entry_lock(canonical, key.dir_name()));
    let _entry_publish_lock = _entry_publish_guard.as_ref().map(|lock| {
        lock.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    });

    if let Some((publish_coordinator, canonical_store_root, epoch)) = active_epoch
        && let Some(published) =
            publish_coordinator.lookup_published(canonical_store_root, epoch, key.dir_name())
        && final_dir
            .symlink_metadata()
            .is_ok_and(|m| m.is_dir() && !is_symlink_or_junction(&m))
    {
        if published.meta.graph_key_digest_hex != key.digest_hex() {
            return Err(LpmError::Store(format!(
                "project-local virtual store: short graph-key directory collision for '{}' ({} vs {})",
                key.dir_name(),
                published.meta.graph_key_digest_hex,
                key.digest_hex()
            )));
        }
        if !skip_same_epoch_reuse {
            let scope_detach = project_scope_requires_reuse_detach(v2t, defer_script_detach);
            let is_cas = v2t.target.materialization == Materialization::CasBacked;
            let waiter_tightened = ready_state.import_method_tightened;
            let force_full_detach = scope_detach || waiter_tightened;
            let needs_copy_upgrade = is_cas
                && !ready_state.package_import_method.allows_reflink()
                && (lpm_common::PackageImportMethod::tightens_materialization(
                    published.import_method,
                    ready_state.package_import_method,
                ) || (waiter_tightened && !published.copy_verified));
            let waiter_requires_detach =
                scope_detach || (is_cas && !ready_state.package_import_method.allows_hardlinks());
            let needs_hardlink_detach = waiter_requires_detach
                && (published.import_method.allows_hardlinks()
                    || (force_full_detach && !published.full_detach_verified));
            if needs_copy_upgrade {
                let pkg_dir = final_dir.join("node_modules").join(&v2t.target.name);
                crate::platform::upgrade_package_to_independent_copies(&pkg_dir)?;
                publish_coordinator.upgrade_published_method(
                    canonical_store_root,
                    epoch,
                    key.dir_name(),
                    lpm_common::PackageImportMethod::Copy,
                    true,
                    true,
                );
            } else if needs_hardlink_detach {
                let pkg_dir = final_dir.join("node_modules").join(&v2t.target.name);
                crate::platform::detach_package_hardlinks(&pkg_dir)?;
                publish_coordinator.upgrade_published_method(
                    canonical_store_root,
                    epoch,
                    key.dir_name(),
                    lpm_common::PackageImportMethod::Clone,
                    false,
                    true,
                );
            }
            pending_store_index.insert(key.dir_name().to_owned(), published.meta);
            return Ok(PopulatedEntry {
                key,
                freshly_populated: false,
                timings: LinkEntryTimings::default(),
            });
        }
    }

    // Enforce deep verification on `--offline --force` before restaging.
    if store.force_reverify()
        && v2t.fresh_object.is_none()
        && v2t.target.materialization == Materialization::CasBacked
    {
        store.verify_object_for_force_reverify(&v2t.source_sri)?;
    }

    // Fast reuse when the project-local entry is already present, trusted, and verified.
    if !direct_stage_eligible
        && !effective_force
        && is_project_link_entry_reusable(
            store_root,
            &final_dir,
            &key,
            v2t,
            &deps,
            store,
            trust_existing_local_store,
            ready_state.store_index.as_deref(),
            Some(pending_store_index),
        )
    {
        // If this project-scoped entry no longer allows hardlinks (e.g. user
        // added `lpm.unsharedPackages: ["@prisma/client"]`, switched to
        // `--policy=allow`, or a workspace member opted out), detach any
        // previously hardlinked or reflinked files into independent writable copies.
        let scope_detach = project_scope_requires_reuse_detach(v2t, defer_script_detach);
        let is_cas = v2t.target.materialization == Materialization::CasBacked;
        let cas_import_detach = is_cas && !ready_state.package_import_method.allows_hardlinks();
        let (copy_verified, full_detach_verified) = if tightened_to_copy {
            let pkg_dir = final_dir.join("node_modules").join(&v2t.target.name);
            crate::platform::upgrade_package_to_independent_copies(&pkg_dir)?;
            (true, true)
        } else if scope_detach || cas_import_detach {
            let pkg_dir = final_dir.join("node_modules").join(&v2t.target.name);
            let full_walk = scope_detach || ready_state.import_method_tightened;
            crate::platform::detach_package_hardlinks_if_needed(&pkg_dir, full_walk)?;
            (false, full_walk)
        } else if !is_cas {
            (true, true)
        } else {
            (false, false)
        };
        if let Some((publish_coordinator, canonical_store_root, epoch)) = active_epoch
            && let Some(meta) = pending_store_index
                .get_cloned(key.dir_name())
                .or_else(|| {
                    ready_state
                        .store_index
                        .as_deref()
                        .and_then(|idx| idx.get(key.dir_name()).cloned())
                })
                .or_else(|| LinkMeta::read_from(&final_dir).ok())
        {
            publish_coordinator.record_published(
                canonical_store_root,
                epoch,
                key.dir_name().to_owned(),
                meta,
                ready_state.package_import_method,
                copy_verified,
                full_detach_verified,
                false,
            );
        }
        return Ok(PopulatedEntry {
            key,
            freshly_populated: false,
            timings: LinkEntryTimings::default(),
        });
    }

    // Fail closed before replacing an existing live virtual-store entry that
    // holds valid, self-consistent metadata for a different full digest sharing
    // the same 8-hex short directory suffix (including under `--force` restaging).
    // Skip on `direct_stage_eligible` (brand-new virtual store) to avoid wasted
    // `lstat` probes on cold installs; if `create_dir` hits `AlreadyExists`,
    // `publish_project_link_dir` checks live on-disk metadata before replacement.
    if !direct_stage_eligible {
        reject_existing_on_disk_graph_key_collision(
            &final_dir,
            &key,
            ready_state.store_index.as_deref(),
            false,
        )?;
    }

    // Prepare all read-only source metadata BEFORE acquiring the volume-wide
    // populate permit so APFS/Btrfs mutator slots are never held across
    // `<sri>.json` / `package.json` / `lstat` probes.
    struct PreparedMaterialization {
        source_dir: PathBuf,
        warm_source: bool,
        clean_package_root: bool,
        allow_hardlinks: bool,
        using_hardlinks: bool,
        #[cfg(target_os = "linux")]
        known_no_lifecycle_scripts: bool,
        #[cfg(any(target_os = "linux", windows))]
        expected_completeness: Option<(u64, u64)>,
        materialize_hints: crate::materialize::ProjectMaterializeHints,
    }
    let prepared_mat = if v2t.target.materialization != Materialization::LinkedDirectory {
        let source_dir = resolve_package_source_dir(store, v2t)?;
        let warm_source = v2t.fresh_object.is_none();
        let fresh_flags = if v2t.target.materialization == Materialization::CasBacked {
            v2t.fresh_object
                .as_ref()
                .filter(|obj| obj.path() == source_dir)
                .and_then(|obj| obj.materialization_flags())
        } else {
            None
        };
        let is_canonical_object_dir = v2t.target.materialization == Materialization::CasBacked
            && store
                .paths()
                .object_dir(&v2t.source_sri)
                .is_ok_and(|expected| expected == source_dir);
        let warm_has_published_identity = v2t
            .warm_object_hints
            .as_ref()
            .and_then(|h| h.published_record_identity);
        let warm_published_by_this_process = is_canonical_object_dir
            && warm_has_published_identity.is_some_and(|id| id.matches_object_dir(&source_dir));
        // If `warm_object_hints` carried a `published_record_identity` from
        // this process but the on-disk record or object dir changed since
        // extraction (e.g. concurrent `--force` or replacement with writable
        // files), discard the stale cached flags and re-read from disk.
        let warm_hints_trustworthy =
            warm_has_published_identity.is_none() || warm_published_by_this_process;
        let fallback_link_hints = if v2t.target.materialization == Materialization::CasBacked
            && fresh_flags.is_none()
            && !(warm_hints_trustworthy && v2t.warm_object_hints.is_some())
        {
            Some(store.object_link_hints(&v2t.source_sri))
        } else {
            None
        };
        let (record_readonly, clean_package_root) = if v2t.target.materialization
            == Materialization::CasBacked
        {
            fresh_flags
                .or_else(|| {
                    warm_hints_trustworthy
                        .then_some(v2t.warm_object_hints.as_ref())
                        .flatten()
                        .map(|h| (h.readonly_files, h.clean_package_root))
                })
                .or_else(|| fallback_link_hints.map(|h| (h.readonly_files, h.clean_package_root)))
                .unwrap_or((false, false))
        } else {
            (false, false)
        };
        let allow_o1_warm_immutability_probe = !store.force_reverify()
            && store.object_integrity_policy() == lpm_store::v2::ObjectIntegrityPolicy::Source;

        // `fresh_flags` already verified `obj.path() == source_dir`,
        // `adopted_link_pkg_dir.is_none()`, and `identity.matches_object_dir(&source_dir)`.
        let fresh_published_by_this_process = fresh_flags.is_some() && is_canonical_object_dir;
        let trusted_this_process_readonly =
            fresh_published_by_this_process || warm_published_by_this_process;

        #[cfg(target_os = "macos")]
        let object_dir_owner_writable = v2t
            .verified_object_integrity
            .as_ref()
            .is_some_and(|v| v.object_dir_owner_writable())
            || v2t
                .fresh_object
                .as_ref()
                .is_some_and(|f| f.object_dir_owner_writable());

        #[cfg(target_os = "linux")]
        let (source_known_readonly, restored_cache_writable) = if record_readonly {
            if trusted_this_process_readonly {
                (true, false)
            } else if allow_o1_warm_immutability_probe && is_canonical_object_dir {
                let walk_verified_readonly = v2t
                    .verified_object_integrity
                    .as_ref()
                    .is_some_and(|v| v.source_known_readonly());
                let pkg_immutable = v2t
                    .verified_object_integrity
                    .as_ref()
                    .and_then(|v| v.package_json_readonly())
                    .unwrap_or_else(|| {
                        use std::os::unix::fs::PermissionsExt as _;
                        source_dir
                            .join("package.json")
                            .symlink_metadata()
                            .is_ok_and(|m| {
                                m.file_type().is_file() && (m.permissions().mode() & 0o222) == 0
                            })
                    });
                (walk_verified_readonly && pkg_immutable, !pkg_immutable)
            } else {
                (false, false)
            }
        } else {
            (false, false)
        };
        #[cfg(windows)]
        let (source_known_readonly, restored_cache_writable) = if record_readonly {
            if trusted_this_process_readonly {
                (true, false)
            } else if allow_o1_warm_immutability_probe {
                let pkg_json = source_dir.join("package.json");
                let pkg_immutable = pkg_json
                    .symlink_metadata()
                    .is_ok_and(|m| m.file_type().is_file() && !m.permissions().readonly())
                    && !lpm_common::windows_file_is_writable_nofollow(&pkg_json);
                (false, !pkg_immutable)
            } else {
                (false, false)
            }
        } else {
            (false, false)
        };
        #[cfg(not(any(target_os = "linux", windows)))]
        let (source_known_readonly, restored_cache_writable) = {
            let _ = (
                record_readonly,
                fresh_flags,
                trusted_this_process_readonly,
                allow_o1_warm_immutability_probe,
            );
            (false, false)
        };

        #[cfg(any(target_os = "linux", windows))]
        let known_no_lifecycle_scripts = v2t
            .fresh_object
            .as_ref()
            .is_some_and(|o| o.no_lifecycle_scripts())
            || (warm_hints_trustworthy
                && v2t
                    .warm_object_hints
                    .as_ref()
                    .is_some_and(|h| h.no_lifecycle_scripts))
            || fallback_link_hints.is_some_and(|h| h.no_lifecycle_scripts);
        let project_scope_allows_hardlinks =
            project_scope_allows_hardlinks(v2t, defer_script_detach);
        #[cfg(target_os = "linux")]
        let allow_hardlinks = !restored_cache_writable
            && v2t.target.materialization == Materialization::CasBacked
            && post_stage.is_none()
            && v2t.target.patch_fingerprint.is_none()
            && project_scope_allows_hardlinks
            && ready_state.package_import_method.allows_hardlinks()
            && (defer_script_detach
                || known_no_lifecycle_scripts
                || !package_has_lifecycle_scripts(&source_dir));
        #[cfg(windows)]
        let allow_hardlinks = record_readonly
            && !restored_cache_writable
            && v2t.target.materialization == Materialization::CasBacked
            && post_stage.is_none()
            && v2t.target.patch_fingerprint.is_none()
            && project_scope_allows_hardlinks
            && ready_state.package_import_method.allows_hardlinks()
            && (defer_script_detach
                || known_no_lifecycle_scripts
                || !package_has_lifecycle_scripts(&source_dir));
        #[cfg(not(any(target_os = "linux", windows)))]
        let allow_hardlinks = {
            let _ = (
                restored_cache_writable,
                defer_script_detach,
                project_scope_allows_hardlinks,
                ready_state.package_import_method,
            );
            false
        };
        let materialize_hints = crate::materialize::ProjectMaterializeHints {
            source_known_readonly,
            clean_package_root,
            allow_reflink: ready_state.package_import_method.allows_reflink(),
            #[cfg(target_os = "macos")]
            object_dir_owner_writable,
            #[cfg(target_os = "linux")]
            linux_src_dev: is_canonical_object_dir
                .then_some(ready_state.linux_objects_root_dev)
                .flatten(),
            #[cfg(target_os = "linux")]
            linux_dst_dev: ready_state.linux_dst_dev,
            #[cfg(target_os = "linux")]
            linux_dst_base_fd: None,
            #[cfg(windows)]
            windows_refs_support: if !ready_state.package_import_method.allows_reflink() {
                Some(None)
            } else {
                (v2t.target.materialization == Materialization::CasBacked)
                    .then_some(ready_state.windows_refs_support)
                    .flatten()
            },
        };
        #[cfg(any(target_os = "linux", windows))]
        let expected_completeness = if v2t.target.materialization == Materialization::CasBacked
            && !fresh_published_by_this_process
        {
            match (warm_hints_trustworthy, v2t.warm_object_hints.as_ref()) {
                (true, Some(hints)) => hints.expected_file_count.zip(hints.expected_total_bytes),
                _ => fallback_link_hints.and_then(|h| h.expected_completeness),
            }
        } else {
            None
        };
        #[cfg(target_os = "linux")]
        let using_hardlinks = linux_materialization_uses_hardlinks(
            allow_hardlinks,
            record_readonly,
            materialize_hints.linux_src_dev,
            materialize_hints.linux_dst_dev,
        );
        #[cfg(not(target_os = "linux"))]
        let using_hardlinks = false;
        Some(PreparedMaterialization {
            source_dir,
            warm_source,
            clean_package_root,
            allow_hardlinks,
            using_hardlinks,
            #[cfg(target_os = "linux")]
            known_no_lifecycle_scripts,
            #[cfg(any(target_os = "linux", windows))]
            expected_completeness,
            materialize_hints,
        })
    } else {
        None
    };

    // Bound concurrent filesystem mutators on APFS and Btrfs where kernel-level
    // directory/transaction locks degrade throughput above the per-volume cap.
    let using_hardlinks = prepared_mat.as_ref().is_some_and(|p| p.using_hardlinks);
    let _volume_permit = Store::acquire_project_populate_permit_for(
        ready_state.needs_volume_populate_cap,
        using_hardlinks,
    );

    // On a freshly created `.lpm/` directory with no post-stage hook and unique
    // single-flight claimed graph key, stage directly into `final_dir` to save
    // `.tmp-stage-*` mkdir + rename syscalls per package.
    let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
    #[cfg(target_os = "linux")]
    let linux_vstore_raw_fd = ready_state
        .linux_vstore_fd
        .as_ref()
        .map(|fd| std::os::fd::AsRawFd::as_raw_fd(fd.as_ref()));
    let direct_stage = if direct_stage_eligible {
        #[cfg(target_os = "linux")]
        {
            if let Some(vstore_fd) = linux_vstore_raw_fd {
                linux_mkdirat_name(vstore_fd, key.dir_name()).is_ok()
            } else {
                std::fs::create_dir(&final_dir).is_ok()
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            std::fs::create_dir(&final_dir).is_ok()
        }
    } else {
        false
    };
    let staging_name_owned;
    let (staging_dir, staging_rel_name): (PathBuf, &str) = if direct_stage {
        (final_dir.clone(), key.dir_name())
    } else {
        staging_name_owned = format!(
            ".tmp-stage-{}-{}-{seq}",
            std::process::id(),
            &key.digest_hex()[..12]
        );
        (store_root.join(&staging_name_owned), &staging_name_owned)
    };
    struct StagingCleanup(Option<PathBuf>);
    impl Drop for StagingCleanup {
        fn drop(&mut self) {
            if let Some(path) = self.0.as_ref()
                && path.symlink_metadata().is_ok()
            {
                let _ = remove_path_entry(path);
            }
        }
    }
    let mut staging_cleanup = StagingCleanup(Some(staging_dir.clone()));
    let staging_nm = staging_dir.join("node_modules");
    #[cfg(target_os = "linux")]
    let staging_nm_rel = format!("{staging_rel_name}/node_modules");
    #[cfg(target_os = "linux")]
    let staging_nm_fd: Option<std::os::fd::OwnedFd> = if let Some(vstore_fd) = linux_vstore_raw_fd {
        if !direct_stage {
            linux_mkdirat_name(vstore_fd, staging_rel_name).map_err(|e| {
                LpmError::Store(format!(
                    "project-local virtual store: failed to create staging dir {}: {e}",
                    staging_dir.display()
                ))
            })?;
        }
        linux_mkdirat_name(vstore_fd, &staging_nm_rel).map_err(|e| {
            LpmError::Store(format!(
                "project-local virtual store: failed to create staging dir {}: {e}",
                staging_nm.display()
            ))
        })?;
        if deps.is_empty() {
            None
        } else {
            let nm_fd = linux_openat_dir(vstore_fd, &staging_nm_rel).map_err(|e| {
                LpmError::Store(format!(
                    "project-local virtual store: failed to open staging dir {}: {e}",
                    staging_nm.display()
                ))
            })?;
            Some(nm_fd)
        }
    } else {
        if direct_stage {
            std::fs::create_dir(&staging_nm)
        } else {
            std::fs::create_dir_all(&staging_nm)
        }
        .map_err(|e| {
            LpmError::Store(format!(
                "project-local virtual store: failed to create staging dir {}: {e}",
                staging_nm.display()
            ))
        })?;
        None
    };
    #[cfg(not(target_os = "linux"))]
    {
        let _ = staging_rel_name;
        if direct_stage {
            std::fs::create_dir(&staging_nm)
        } else {
            std::fs::create_dir_all(&staging_nm)
        }
        .map_err(|e| {
            LpmError::Store(format!(
                "project-local virtual store: failed to create staging dir {}: {e}",
                staging_nm.display()
            ))
        })?;
    }

    let staging_pkg_dir = staging_nm.join(&v2t.target.name);
    #[cfg(target_os = "linux")]
    if let Some((scope, _)) = v2t.target.name.split_once('/') {
        if let Some(ref nm_fd) = staging_nm_fd {
            let nm_raw = std::os::fd::AsRawFd::as_raw_fd(nm_fd);
            match linux_mkdirat_name(nm_raw, scope) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => {
                    return Err(LpmError::Store(format!(
                        "project-local virtual store: failed to create scope dir {}/{}: {e}",
                        staging_nm.display(),
                        scope
                    )));
                }
            }
        } else if let Some(vstore_fd) = linux_vstore_raw_fd {
            let scope_rel = format!("{staging_nm_rel}/{scope}");
            match linux_mkdirat_name(vstore_fd, &scope_rel) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => {
                    return Err(LpmError::Store(format!(
                        "project-local virtual store: failed to create scope dir {}/{}: {e}",
                        staging_nm.display(),
                        scope
                    )));
                }
            }
        } else if let Some(parent) = staging_pkg_dir.parent()
            && parent != staging_nm
        {
            std::fs::create_dir_all(parent).map_err(|e| {
                LpmError::Store(format!(
                    "project-local virtual store: failed to create scope dir {}: {e}",
                    parent.display()
                ))
            })?;
        }
    }
    #[cfg(not(target_os = "linux"))]
    if let Some(parent) = staging_pkg_dir.parent()
        && parent != staging_nm
    {
        std::fs::create_dir_all(parent).map_err(|e| {
            LpmError::Store(format!(
                "project-local virtual store: failed to create scope dir {}: {e}",
                parent.display()
            ))
        })?;
    }

    let (post_stage_used, adopted_preclone, preclone_wait_ns) = if let Some(prepared) = prepared_mat
    {
        let can_adopt_preclone = store.has_active_link_preclones()
            && prepared.materialize_hints.allow_reflink
            && post_stage.is_none()
            && v2t.target.patch_fingerprint.is_none()
            && v2t.project_scope.is_none()
            && {
                #[cfg(target_os = "linux")]
                {
                    prepared.known_no_lifecycle_scripts
                        || !package_has_lifecycle_scripts(&prepared.source_dir)
                }
                #[cfg(not(target_os = "linux"))]
                {
                    true
                }
            };
        let (adopted_preclone, preclone_wait_ns) = if can_adopt_preclone {
            store.try_adopt_precloned_package_dir(&prepared.source_dir, &staging_pkg_dir)
        } else {
            (false, 0)
        };
        if adopted_preclone {
            if !prepared.clean_package_root {
                for marker in STORE_INTERNAL_MARKERS {
                    let marker_path = staging_pkg_dir.join(marker);
                    if marker_path.symlink_metadata().is_ok() {
                        let _ = remove_path_entry(&marker_path);
                    }
                }
            } else {
                let marker_path = staging_pkg_dir.join(".lpm-security.json");
                if marker_path.symlink_metadata().is_ok() {
                    let _ = remove_path_entry(&marker_path);
                }
            }
        } else {
            #[cfg(target_os = "linux")]
            let mut hints = prepared.materialize_hints;
            #[cfg(not(target_os = "linux"))]
            let hints = prepared.materialize_hints;
            #[cfg(target_os = "linux")]
            let _staging_pkg_fd: Option<std::os::fd::OwnedFd> = {
                if let Some(ref nm_fd) = staging_nm_fd {
                    let nm_raw = std::os::fd::AsRawFd::as_raw_fd(nm_fd);
                    match linux_mkdirat_name(nm_raw, &v2t.target.name) {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                        Err(e) => {
                            return Err(LpmError::Store(format!(
                                "project-local virtual store: failed to create package dir {}: {e}",
                                staging_pkg_dir.display()
                            )));
                        }
                    }
                    let pkg_fd = linux_openat_dir(nm_raw, &v2t.target.name).ok();
                    hints.linux_dst_base_fd = pkg_fd.as_ref().map(std::os::fd::AsRawFd::as_raw_fd);
                    pkg_fd
                } else if let Some(vstore_fd) = linux_vstore_raw_fd {
                    let pkg_rel = format!("{staging_nm_rel}/{}", v2t.target.name);
                    match linux_mkdirat_name(vstore_fd, &pkg_rel) {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                        Err(e) => {
                            return Err(LpmError::Store(format!(
                                "project-local virtual store: failed to create package dir {}: {e}",
                                staging_pkg_dir.display()
                            )));
                        }
                    }
                    let pkg_fd = linux_openat_dir(vstore_fd, &pkg_rel).ok();
                    hints.linux_dst_base_fd = pkg_fd.as_ref().map(std::os::fd::AsRawFd::as_raw_fd);
                    pkg_fd
                } else {
                    None
                }
            };
            let observed_tally = crate::materialize::materialize_project_package_dir(
                &prepared.source_dir,
                &staging_pkg_dir,
                prepared.allow_hardlinks,
                prepared.warm_source,
                STORE_INTERNAL_MARKERS,
                hints,
            )?;
            #[cfg(any(target_os = "linux", windows))]
            if let (Some((expected_files, expected_bytes)), Some(observed)) =
                (prepared.expected_completeness, observed_tally)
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
        }

        let post_stage_used = post_stage.is_some();
        if let Some(hook) = post_stage {
            let _ = hook(&staging_pkg_dir, &prepared.source_dir)?;
        }
        (post_stage_used, adopted_preclone, preclone_wait_ns)
    } else {
        #[cfg(unix)]
        {
            let link_parent = staging_pkg_dir.parent().unwrap_or(&staging_nm);
            // Compute the relative path against the canonicalized final published
            // parent directory so symlinked project ancestors (`/var` -> `/private/var`)
            // never produce broken `../` chains.
            let canon_store_root = store_root
                .canonicalize()
                .unwrap_or_else(|_| store_root.to_path_buf());
            let final_pkg_path = canon_store_root
                .join(key.dir_name())
                .join("node_modules")
                .join(&v2t.target.name);
            let final_parent = final_pkg_path
                .parent()
                .map_or_else(|| link_parent.to_path_buf(), Path::to_path_buf);
            let rel_target = pathdiff::diff_paths(&v2t.target.store_path, &final_parent)
                .filter(|rel| {
                    lpm_common::link_targets_equivalent(
                        rel,
                        &final_pkg_path,
                        &v2t.target.store_path,
                    )
                })
                .unwrap_or_else(|| v2t.target.store_path.clone());
            std::os::unix::fs::symlink(&rel_target, &staging_pkg_dir).map_err(|e| {
                LpmError::Store(format!(
                    "project-local virtual store: failed to link directory {} -> {}: {e}",
                    staging_pkg_dir.display(),
                    rel_target.display()
                ))
            })?;
        }
        #[cfg(windows)]
        {
            create_dir_symlink_or_junction(&v2t.target.store_path, &staging_pkg_dir).map_err(
                |e| {
                    LpmError::Store(format!(
                        "project-local virtual store: failed to link directory {} -> {}: {e}",
                        staging_pkg_dir.display(),
                        v2t.target.store_path.display()
                    ))
                },
            )?;
        }
        (false, false, 0)
    };

    // Create internal relative dep and peer symlinks inside `staging/node_modules/`.
    create_internal_dep_symlinks(
        &staging_nm,
        &staging_pkg_dir,
        &v2t.target.name,
        &deps,
        store_root,
        #[cfg(target_os = "linux")]
        staging_nm_fd.as_ref(),
    )?;
    #[cfg(target_os = "linux")]
    drop(staging_nm_fd);

    // Write `LinkMeta` sidecar so `BuildCacheScratch`, `read_v2_graph_key_digest`,
    // and warm incremental installs recognize the entry.
    let meta_deps: Vec<LinkMetaDep> = deps
        .iter()
        .map(|dep| LinkMetaDep {
            local: dep.local.clone(),
            target_graph_key: dep.target.digest_hex(),
            target_name: dep.target.name().to_string(),
            target_version: dep.target.version().to_string(),
        })
        .collect();
    let object_path = if v2t.target.materialization == Materialization::LinkedDirectory {
        store
            .paths()
            .relative_object_path(&v2t.source_sri)
            .unwrap_or_else(|_| v2t.target.store_path.to_string_lossy().into_owned())
    } else {
        store
            .paths()
            .relative_object_path(&v2t.source_sri)
            .unwrap_or_default()
    };
    let mut meta = LinkMeta::new(
        &key,
        &v2t.source_sri,
        object_path,
        meta_deps,
        Arc::clone(meta_platform),
    );
    meta.linked_directory = v2t.target.materialization == Materialization::LinkedDirectory;
    meta.unshared = v2t.project_scope.is_some();
    if !meta.linked_directory {
        meta.tree_digest = store.file_cas_tree_digest(&v2t.source_sri)?;
    }
    if post_stage_used {
        store.record_patched_link_snapshot(&staging_dir, &staging_pkg_dir, &v2t.source_sri)?;
    }

    let published_fresh = if direct_stage {
        true
    } else {
        // Atomically move `staging_dir` -> `final_dir` (swapping aside an existing dir
        // on forced restage, untrusted local store, post-stage patches, live directory
        // sources, or whenever the existing entry is incomplete/corrupt).
        publish_project_link_dir(
            &staging_dir,
            &final_dir,
            store_root,
            seq,
            effective_force
                || !trust_existing_local_store
                || post_stage_used
                || v2t.target.materialization == Materialization::DirectorySource,
            &key,
            v2t,
            &deps,
            store,
            trust_existing_local_store,
            defer_script_detach,
            ready_state.package_import_method,
            ready_state.store_index.as_deref(),
            Some(pending_store_index),
        )?
    };
    staging_cleanup.0.take();
    // Record `LinkMeta` into the consolidated `.store-index` batch after the
    // entry directory is live (flushed once atomically on finalize/reconcile).
    // Release the volume populate permit before in-memory index insertion so
    // APFS/Btrfs mutator slots are held strictly across filesystem mutations.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    drop(_volume_permit);
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let _ = _volume_permit;
    if let Some((publish_coordinator, canonical_store_root, epoch)) = active_epoch {
        let is_cas = v2t.target.materialization == Materialization::CasBacked;
        let (recorded_method, copy_verified, full_detach_verified) = if published_fresh {
            (
                ready_state.package_import_method,
                !is_cas || !ready_state.package_import_method.allows_reflink(),
                !is_cas || !ready_state.package_import_method.allows_hardlinks(),
            )
        } else {
            let scope_detach = project_scope_requires_reuse_detach(v2t, defer_script_detach);
            if is_cas && !ready_state.package_import_method.allows_reflink() {
                (lpm_common::PackageImportMethod::Copy, true, true)
            } else if scope_detach
                || (is_cas && !ready_state.package_import_method.allows_hardlinks())
            {
                (lpm_common::PackageImportMethod::Clone, false, true)
            } else if !is_cas {
                (ready_state.package_import_method, true, true)
            } else {
                (ready_state.package_import_method, false, false)
            }
        };
        publish_coordinator.record_published(
            canonical_store_root,
            epoch,
            key.dir_name().to_owned(),
            meta.clone(),
            recorded_method,
            copy_verified,
            full_detach_verified,
            published_fresh,
        );
    }
    pending_store_index.insert(key.dir_name().to_owned(), meta);

    let elapsed = started.elapsed();
    Ok(PopulatedEntry {
        key,
        freshly_populated: published_fresh,
        timings: LinkEntryTimings {
            total_ms: elapsed.as_millis(),
            populate_ns: u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX).max(1),
            adopted_preclone,
            preclone_wait_ns,
            ..LinkEntryTimings::default()
        },
    })
}

#[allow(clippy::too_many_arguments)]
fn is_project_link_entry_reusable(
    virtual_store_root: &Path,
    final_dir: &Path,
    key: &GraphKey,
    v2t: &V2Target,
    deps: &[DepLink],
    store: &Store,
    trust_existing_local_store: bool,
    store_index: Option<&ProjectStoreIndex>,
    pending_store_index: Option<&lpm_store::v2::PendingStoreIndex>,
) -> bool {
    check_project_link_entry_reusable(
        virtual_store_root,
        final_dir,
        key,
        v2t,
        deps,
        store,
        trust_existing_local_store,
        store_index,
        pending_store_index,
    )
    .is_some()
}

#[allow(clippy::too_many_arguments)]
fn check_project_link_entry_reusable(
    virtual_store_root: &Path,
    final_dir: &Path,
    key: &GraphKey,
    v2t: &V2Target,
    deps: &[DepLink],
    store: &Store,
    trust_existing_local_store: bool,
    store_index: Option<&ProjectStoreIndex>,
    pending_store_index: Option<&lpm_store::v2::PendingStoreIndex>,
) -> Option<WarmLinkObservedMeta> {
    if !trust_existing_local_store {
        return None;
    }
    if v2t.target.materialization == Materialization::DirectorySource {
        // Local folder & injected workspace copies may change bytes without
        // changing their graph key; always re-materialize fresh files.
        return None;
    }
    if !final_dir
        .symlink_metadata()
        .is_ok_and(|m| m.is_dir() && !is_symlink_or_junction(&m))
    {
        return None;
    }
    let entry_nm = final_dir.join("node_modules");
    let pkg_dir = entry_nm.join(&v2t.target.name);
    let mut observed_mtimes = WarmLinkObservedMeta::default();
    if v2t.target.materialization == Materialization::LinkedDirectory {
        if let Ok(existing_target) = std::fs::read_link(&pkg_dir) {
            if !lpm_common::link_targets_equivalent(
                &existing_target,
                &pkg_dir,
                &v2t.target.store_path,
            ) {
                return None;
            }
        } else {
            return None;
        }
    } else {
        let Ok(pkg_dir_meta) = pkg_dir.symlink_metadata() else {
            return None;
        };
        if !pkg_dir_meta.is_dir() || is_symlink_or_junction(&pkg_dir_meta) {
            return None;
        }
        let Ok(pkg_json_meta) = pkg_dir.join("package.json").symlink_metadata() else {
            return None;
        };
        if !pkg_json_meta.is_file() || is_symlink_or_junction(&pkg_json_meta) {
            return None;
        }
        observed_mtimes = observe_pkg_json_meta(&pkg_json_meta);
    }
    let pending_meta = pending_store_index.and_then(|pending| pending.get_cloned(key.dir_name()));
    let disk_meta;
    let meta: &LinkMeta = if let Some(ref m) = pending_meta {
        m
    } else if final_dir
        .join(lpm_store::v2::LINK_META_FILENAME)
        .symlink_metadata()
        .is_ok()
    {
        // A per-entry `.lpm-link-meta.json` sidecar takes precedence over
        // `.store-index` so a corrupt or tampered legacy sidecar forces a heal
        // rather than being masked by `.store-index`.
        let Ok(m) = LinkMeta::read_from(final_dir) else {
            return None;
        };
        disk_meta = m;
        &disk_meta
    } else if let Some(m) = store_index.and_then(|idx| idx.get(key.dir_name())) {
        m
    } else {
        let Ok(m) = LinkMeta::read_from(final_dir) else {
            return None;
        };
        disk_meta = m;
        &disk_meta
    };
    if meta.graph_key_digest_hex != key.digest_hex()
        || meta.source_sri != v2t.source_sri
        || meta.name != v2t.target.name
        || meta.version != v2t.target.version
        || !link_meta_deps_match(&meta.deps, deps)
    {
        return None;
    }
    if !internal_dep_symlinks_intact(
        &entry_nm,
        &pkg_dir,
        &v2t.target.name,
        deps,
        virtual_store_root,
    ) {
        return None;
    }
    if v2t.target.patch_fingerprint.is_some() {
        return store
            .verify_patched_link_snapshot(final_dir, &pkg_dir, &v2t.source_sri)
            .then_some(observed_mtimes);
    }
    if store.object_integrity_policy() == lpm_store::v2::ObjectIntegrityPolicy::Tree
        && v2t.target.materialization == Materialization::CasBacked
        && !store.verify_project_link_tree_matches_object(&pkg_dir, &v2t.source_sri)
    {
        return None;
    }
    Some(observed_mtimes)
}

fn internal_dep_symlinks_intact(
    entry_nm: &Path,
    pkg_dir: &Path,
    pkg_name: &str,
    deps: &[DepLink],
    virtual_store_root: &Path,
) -> bool {
    for dep in deps {
        let is_self_name = dep.local == pkg_name;
        let (link_path, rel_target, abs_target) = if is_self_name {
            (
                join_package_name_segments(&pkg_dir.join("node_modules"), &dep.local),
                relative_nested_dep_target(pkg_name, &dep.local, &dep.target),
                join_package_name_segments(
                    &virtual_store_root
                        .join(dep.target.dir_name())
                        .join("node_modules"),
                    dep.target.name(),
                ),
            )
        } else {
            (
                join_package_name_segments(entry_nm, &dep.local),
                relative_internal_dep_target(&dep.local, &dep.target),
                join_package_name_segments(
                    &virtual_store_root
                        .join(dep.target.dir_name())
                        .join("node_modules"),
                    dep.target.name(),
                ),
            )
        };
        let Ok(existing) = std::fs::read_link(&link_path) else {
            return false;
        };
        #[cfg(unix)]
        {
            let _ = abs_target;
            if existing != rel_target {
                return false;
            }
        }
        #[cfg(windows)]
        {
            let _ = rel_target;
            if !lpm_common::link_targets_equivalent(&existing, &link_path, &abs_target) {
                return false;
            }
        }
    }
    true
}

pub(super) fn resolve_package_source_dir(
    store: &Store,
    v2t: &V2Target,
) -> Result<PathBuf, LpmError> {
    if let Some(fresh) = v2t.fresh_object.as_ref()
        && fresh.path().is_dir()
    {
        return Ok(fresh.path().to_path_buf());
    }
    if v2t.target.materialization == crate::types::Materialization::CasBacked
        && let Some(source_dir) = v2t
            .warm_object_hints
            .as_ref()
            .and_then(|h| h.source_dir.as_ref())
        && (v2t.verified_object_integrity.is_some()
            || source_dir
                .symlink_metadata()
                .is_ok_and(|meta| meta.file_type().is_dir() && !is_symlink_or_junction(&meta)))
    {
        return Ok(source_dir.clone());
    }
    if let Ok(resolved) = store.resolved_object_dir(&v2t.source_sri)
        && resolved.is_dir()
    {
        return Ok(resolved);
    }
    let object_dir = store.paths().object_dir(&v2t.source_sri)?;
    if object_dir.is_dir() {
        return Ok(object_dir);
    }
    if v2t.target.store_path.is_dir() {
        return Ok(v2t.target.store_path.clone());
    }
    Err(LpmError::Store(format!(
        "project-local virtual store: missing extracted store object for {}@{} ({})",
        v2t.target.name, v2t.target.version, v2t.source_sri
    )))
}

#[cfg(any(target_os = "linux", windows, test))]
pub(super) fn package_has_lifecycle_scripts(source_dir: &Path) -> bool {
    lpm_store::v2::package_dir_may_run_install_scripts(source_dir)
}

#[cfg(target_os = "linux")]
fn linux_mkdirat_name(parent_fd: std::os::fd::RawFd, name: &str) -> std::io::Result<()> {
    use std::ffi::CString;

    let c_name = CString::new(name.as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in dir name"))?;
    // SAFETY: `parent_fd` is a live directory fd and `c_name` is NUL-terminated.
    if unsafe { libc::mkdirat(parent_fd, c_name.as_ptr(), 0o755) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
fn linux_openat_dir(
    parent_fd: std::os::fd::RawFd,
    name: &str,
) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::ffi::CString;
    use std::os::fd::FromRawFd as _;

    let c_name = CString::new(name.as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in dir name"))?;
    // SAFETY: `parent_fd` is a live directory fd and `c_name` is NUL-terminated.
    let fd = unsafe {
        libc::openat(
            parent_fd,
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is a freshly opened directory descriptor exclusively owned here.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
}

fn create_internal_dep_symlinks(
    staging_nm: &Path,
    staging_pkg_dir: &Path,
    pkg_name: &str,
    deps: &[DepLink],
    store_root: &Path,
    #[cfg(target_os = "linux")] existing_nm_fd: Option<&std::os::fd::OwnedFd>,
) -> Result<(), LpmError> {
    if deps.is_empty() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags, mkdirat, open, symlinkat};
        use std::os::fd::AsFd as _;

        let _ = store_root;
        #[cfg(target_os = "linux")]
        let opened_nm_fd = match existing_nm_fd {
            Some(_) => None,
            None => Some(
                open(
                    staging_nm,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|e| {
                    LpmError::Store(format!(
                        "project-local virtual store: failed to open staging node_modules {}: {e}",
                        staging_nm.display()
                    ))
                })?,
            ),
        };
        #[cfg(target_os = "linux")]
        let nm_fd = existing_nm_fd.map_or_else(
            || opened_nm_fd.as_ref().expect("opened nm fd").as_fd(),
            std::os::fd::AsFd::as_fd,
        );
        #[cfg(not(target_os = "linux"))]
        let opened_nm_fd = open(
            staging_nm,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            LpmError::Store(format!(
                "project-local virtual store: failed to open staging node_modules {}: {e}",
                staging_nm.display()
            ))
        })?;
        #[cfg(not(target_os = "linux"))]
        let nm_fd = opened_nm_fd.as_fd();
        let mut created_scopes: HashSet<&str> = HashSet::new();
        if let Some((own_scope, _)) = pkg_name.split_once('/') {
            created_scopes.insert(own_scope);
        }
        for dep in deps {
            if dep.local == pkg_name {
                let nested_nm = staging_pkg_dir.join("node_modules");
                std::fs::create_dir_all(&nested_nm).map_err(|e| {
                    LpmError::Store(format!(
                        "project-local virtual store: failed to create nested node_modules {}: {e}",
                        nested_nm.display()
                    ))
                })?;
                let link_path = nested_nm.join(&dep.local);
                if let Some(parent) = link_path.parent()
                    && parent != nested_nm
                {
                    std::fs::create_dir_all(parent).map_err(|e| {
                        LpmError::Store(format!(
                            "project-local virtual store: failed to create scope parent {}: {e}",
                            parent.display()
                        ))
                    })?;
                }
                let rel_target = relative_nested_dep_target(pkg_name, &dep.local, &dep.target);
                std::os::unix::fs::symlink(&rel_target, &link_path).map_err(|e| {
                    LpmError::Store(format!(
                        "project-local virtual store: failed to symlink {} -> {}: {e}",
                        link_path.display(),
                        rel_target.display()
                    ))
                })?;
                continue;
            }
            if let Some((scope, _)) = dep.local.split_once('/')
                && created_scopes.insert(scope)
            {
                match mkdirat(nm_fd, scope, Mode::from_raw_mode(0o755)) {
                    Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                    Err(e) => {
                        return Err(LpmError::Store(format!(
                            "project-local virtual store: failed to create scope dir {}/{}: {e}",
                            staging_nm.display(),
                            scope
                        )));
                    }
                }
            }
            let rel_target = relative_internal_dep_target(&dep.local, &dep.target);
            symlinkat(&rel_target, nm_fd, dep.local.as_str()).map_err(|e| {
                LpmError::Store(format!(
                    "project-local virtual store: failed to symlink {}/{} -> {}: {e}",
                    staging_nm.display(),
                    dep.local,
                    rel_target.display()
                ))
            })?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let mut created_scopes: HashSet<String> = HashSet::new();
        if let Some((own_scope, _)) = pkg_name.split_once('/') {
            created_scopes.insert(own_scope.to_owned());
        }
        for dep in deps {
            let is_self_name = dep.local == pkg_name;
            let (link_path, rel_target, abs_target) = if is_self_name {
                let nested_nm = staging_pkg_dir.join("node_modules");
                std::fs::create_dir_all(&nested_nm).map_err(|e| {
                    LpmError::Store(format!(
                        "project-local virtual store: failed to create nested node_modules {}: {e}",
                        nested_nm.display()
                    ))
                })?;
                let link_path = join_package_name_segments(&nested_nm, &dep.local);
                let rel_target = relative_nested_dep_target(pkg_name, &dep.local, &dep.target);
                let abs_target = join_package_name_segments(
                    &store_root.join(dep.target.dir_name()).join("node_modules"),
                    dep.target.name(),
                );
                (link_path, rel_target, abs_target)
            } else {
                let link_path = join_package_name_segments(staging_nm, &dep.local);
                let rel_target = relative_internal_dep_target(&dep.local, &dep.target);
                let abs_target = join_package_name_segments(
                    &store_root.join(dep.target.dir_name()).join("node_modules"),
                    dep.target.name(),
                );
                (link_path, rel_target, abs_target)
            };

            if let Some((scope, _)) = dep.local.split_once('/') {
                let scope_key = if is_self_name {
                    format!("nested:{scope}")
                } else {
                    scope.to_owned()
                };
                if created_scopes.insert(scope_key)
                    && let Some(parent) = link_path.parent()
                {
                    std::fs::create_dir_all(parent).map_err(|e| {
                        LpmError::Store(format!(
                            "project-local virtual store: failed to create scope parent {}: {e}",
                            parent.display()
                        ))
                    })?;
                }
            }

            create_relative_dir_symlink(&rel_target, &abs_target, &link_path)?;
        }
        Ok(())
    }
}

/// Create a directory symlink using the exact relative target on Unix (and
/// on Windows when Developer Mode / symlink privilege is available), falling
/// back to an NTFS junction with the absolute target on Windows.
pub(super) fn create_relative_dir_symlink(
    rel_target: &Path,
    abs_target: &Path,
    link_path: &Path,
) -> Result<(), LpmError> {
    #[cfg(unix)]
    {
        let _ = abs_target;
        std::os::unix::fs::symlink(rel_target, link_path).map_err(|e| {
            LpmError::Store(format!(
                "project-local virtual store: failed to symlink {} -> {}: {e}",
                link_path.display(),
                rel_target.display()
            ))
        })
    }
    #[cfg(windows)]
    {
        lpm_common::symlink::create_relative_dir_symlink_or_junction(
            rel_target, abs_target, link_path,
        )
        .map_err(|e| {
            LpmError::Store(format!(
                "project-local virtual store: failed to link {} -> {}: {e}",
                link_path.display(),
                abs_target.display()
            ))
        })
    }
}

fn reject_existing_on_disk_graph_key_collision(
    final_dir: &Path,
    key: &GraphKey,
    store_index: Option<&ProjectStoreIndex>,
    prefer_live_index: bool,
) -> Result<(), LpmError> {
    if !final_dir
        .symlink_metadata()
        .is_ok_and(|m| m.is_dir() && !is_symlink_or_junction(&m))
    {
        return Ok(());
    }
    let existing_meta = if prefer_live_index {
        // `LinkMeta::read_from` reads any per-entry sidecar first and falls back
        // to the live, stamp-cached `.store-index` lookup (negative-caching
        // malformed indices), catching concurrent publishers without repeated parses.
        LinkMeta::read_from(final_dir).ok()
    } else if final_dir
        .join(lpm_store::v2::link_meta::LINK_META_FILENAME)
        .symlink_metadata()
        .is_ok()
    {
        LinkMeta::read_from(final_dir).ok()
    } else {
        store_index.and_then(|idx| idx.get(key.dir_name()).cloned())
    };
    if let Some(existing) = existing_meta
        && existing.graph_key == key.dir_name()
        && lpm_store::v2::GraphKey::matches_canonical_dir_name_from_hex(
            key.dir_name(),
            &existing.name,
            &existing.version,
            &existing.graph_key_digest_hex,
        )
        && existing.graph_key_digest_hex != key.digest_hex()
    {
        return Err(LpmError::Store(format!(
            "project-local virtual store: short graph-key directory collision for '{}' ({} vs {})",
            key.dir_name(),
            existing.graph_key_digest_hex,
            key.digest_hex()
        )));
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn publish_project_link_dir_for_test(
    staging_dir: &Path,
    final_dir: &Path,
    store_root: &Path,
    key: &GraphKey,
    v2t: &V2Target,
    store: &Store,
    store_index: Option<&ProjectStoreIndex>,
) -> Result<bool, LpmError> {
    publish_project_link_dir(
        staging_dir,
        final_dir,
        store_root,
        0,
        true,
        key,
        v2t,
        &[],
        store,
        false,
        false,
        lpm_common::PackageImportMethod::Auto,
        store_index,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn publish_project_link_dir(
    staging_dir: &Path,
    final_dir: &Path,
    store_root: &Path,
    seq: u64,
    replace_existing: bool,
    key: &GraphKey,
    v2t: &V2Target,
    deps: &[DepLink],
    store: &Store,
    trust_existing_local_store: bool,
    defer_script_detach: bool,
    package_import_method: lpm_common::PackageImportMethod,
    store_index: Option<&ProjectStoreIndex>,
    pending_store_index: Option<&lpm_store::v2::PendingStoreIndex>,
) -> Result<bool, LpmError> {
    match lpm_common::rename_entry_with_retry(staging_dir, final_dir) {
        Ok(()) => Ok(true),
        Err(_) if final_dir.symlink_metadata().is_ok() => {
            // Under concurrent workspace member installs, if another worker already
            // published the identical, complete content-addressed graph key and we
            // are not forcing a replacement, keep the live entry untouched so
            // concurrent readers never observe a transiently missing directory.
            // Because the racing winner's import method is unknown, upgrade or
            // detach unconditionally when this caller requires `Copy` or non-hardlink.
            if !replace_existing
                && is_project_link_entry_reusable(
                    store_root,
                    final_dir,
                    key,
                    v2t,
                    deps,
                    store,
                    trust_existing_local_store,
                    store_index,
                    pending_store_index,
                )
            {
                let _ = remove_path_entry(staging_dir);
                let scope_detach = project_scope_requires_reuse_detach(v2t, defer_script_detach);
                let is_cas = v2t.target.materialization == Materialization::CasBacked;
                let cas_import_detach = is_cas && !package_import_method.allows_hardlinks();
                if is_cas && !package_import_method.allows_reflink() {
                    let pkg_dir = final_dir.join("node_modules").join(&v2t.target.name);
                    crate::platform::upgrade_package_to_independent_copies(&pkg_dir)?;
                } else if scope_detach || cas_import_detach {
                    let pkg_dir = final_dir.join("node_modules").join(&v2t.target.name);
                    crate::platform::detach_package_hardlinks_if_needed(&pkg_dir, true)?;
                }
                return Ok(false);
            }
            if let Err(err) =
                reject_existing_on_disk_graph_key_collision(final_dir, key, store_index, true)
            {
                let _ = remove_path_entry(staging_dir);
                return Err(err);
            }
            let backup = store_root.join(format!(".tmp-old-{}-{seq}", std::process::id()));
            if lpm_common::rename_entry_with_retry(final_dir, &backup).is_ok() {
                match lpm_common::rename_entry_with_retry(staging_dir, final_dir) {
                    Ok(()) => {
                        let _ = remove_path_entry(&backup);
                        Ok(true)
                    }
                    Err(err) => {
                        let _ = lpm_common::rename_entry_with_retry(&backup, final_dir);
                        Err(LpmError::Store(format!(
                            "project-local virtual store: failed to swap {} into place: {err}",
                            final_dir.display()
                        )))
                    }
                }
            } else if !replace_existing
                && is_project_link_entry_reusable(
                    store_root,
                    final_dir,
                    key,
                    v2t,
                    deps,
                    store,
                    trust_existing_local_store,
                    store_index,
                    pending_store_index,
                )
            {
                let _ = remove_path_entry(staging_dir);
                let scope_detach = project_scope_requires_reuse_detach(v2t, defer_script_detach);
                let is_cas = v2t.target.materialization == Materialization::CasBacked;
                let cas_import_detach = is_cas && !package_import_method.allows_hardlinks();
                if is_cas && !package_import_method.allows_reflink() {
                    let pkg_dir = final_dir.join("node_modules").join(&v2t.target.name);
                    crate::platform::upgrade_package_to_independent_copies(&pkg_dir)?;
                } else if scope_detach || cas_import_detach {
                    let pkg_dir = final_dir.join("node_modules").join(&v2t.target.name);
                    crate::platform::detach_package_hardlinks_if_needed(&pkg_dir, true)?;
                }
                Ok(false)
            } else {
                remove_path_entry(final_dir).map_err(|e| {
                    LpmError::Store(format!(
                        "project-local virtual store: failed to replace {}: {e}",
                        final_dir.display()
                    ))
                })?;
                lpm_common::rename_entry_with_retry(staging_dir, final_dir).map_err(|e| {
                    LpmError::Store(format!(
                        "project-local virtual store: failed to rename {} -> {}: {e}",
                        staging_dir.display(),
                        final_dir.display()
                    ))
                })?;
                Ok(true)
            }
        }
        Err(e) => Err(LpmError::Store(format!(
            "project-local virtual store: failed to publish {}: {e}",
            final_dir.display()
        ))),
    }
}

/// Normalize a hidden-fallback package name for winner/slot map keys:
/// case-folded on macOS and Windows so case-only collisions (such as
/// `JSONStream` vs `jsonstream`) pick one deterministic winner instead of
/// failing with `EEXIST` on case-insensitive filesystems.
#[inline]
fn hidden_fallback_slot_key(name: &str) -> std::borrow::Cow<'_, str> {
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        if name.bytes().any(|b| b.is_ascii_uppercase()) {
            std::borrow::Cow::Owned(name.to_ascii_lowercase())
        } else {
            std::borrow::Cow::Borrowed(name)
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        std::borrow::Cow::Borrowed(name)
    }
}

/// Create or remove `<virtual_store_root>/node_modules/<pkg>` hidden private
/// fallback symlinks for transitive dependencies.
///
/// Deterministic winner selection per package name:
/// 1. Direct dependency beats transitive dependency.
/// 2. Higher parsed semver wins (ties broken by raw version string).
/// 3. Lexicographically smallest `GraphKey::dir_name()`.
pub(super) fn collect_hidden_fallback_entries(
    virtual_store_root: &Path,
    targets: &[Arc<V2Target>],
    key_map: &KeyMap,
    observed_no_optional_peers: Option<&HashSet<String>>,
    observed_optional_peer_names: Option<&HashMap<String, Vec<String>>>,
    use_cached_manifest_hints: bool,
) -> Vec<(String, PathBuf, PathBuf)> {
    let mut excluded_optional_peers: HashSet<String> = HashSet::new();
    let mut winners: BTreeMap<std::borrow::Cow<'_, str>, (&str, &V2Target, Arc<GraphKey>)> =
        BTreeMap::new();
    for v2t in targets {
        let Some(key) = key_map.get_for(v2t) else {
            continue;
        };
        let is_unpatched_cas = use_cached_manifest_hints
            && v2t.target.patch_fingerprint.is_none()
            && v2t.target.materialization == Materialization::CasBacked;
        let can_use_target_hints = is_unpatched_cas && v2t.known_no_lifecycle_scripts();
        let skip_optional_peer_scan = is_unpatched_cas
            && (observed_no_optional_peers.is_some_and(|set| set.contains(key.dir_name()))
                || (can_use_target_hints
                    && (v2t
                        .warm_object_hints
                        .as_ref()
                        .is_some_and(|h| h.no_optional_peers)
                        || v2t
                            .fresh_object
                            .as_ref()
                            .is_some_and(|obj| obj.no_optional_peers()))));
        if !skip_optional_peer_scan {
            let cached_optional_peers = if is_unpatched_cas {
                observed_optional_peer_names
                    .and_then(|map| map.get(key.dir_name()).map(Vec::as_slice))
                    .or_else(|| {
                        can_use_target_hints
                            .then(|| {
                                v2t.verified_object_integrity
                                    .as_ref()
                                    .and_then(|v| v.optional_peer_names())
                                    .or_else(|| {
                                        v2t.fresh_object
                                            .as_ref()
                                            .and_then(|obj| obj.optional_peer_names())
                                    })
                            })
                            .flatten()
                    })
            } else {
                None
            };
            if let Some(optional_peers) = cached_optional_peers {
                for peer_name in optional_peers {
                    if !v2t.dependency_targets.contains_key(peer_name.as_str())
                        && !v2t.peer_targets.contains_key(peer_name.as_str())
                    {
                        excluded_optional_peers
                            .insert(hidden_fallback_slot_key(peer_name).into_owned());
                    }
                }
            } else {
                let pkg_dir = virtual_store_root
                    .join(key.dir_name())
                    .join("node_modules")
                    .join(&v2t.target.name);
                let present_deps: HashSet<&str> = v2t
                    .dependency_targets
                    .keys()
                    .chain(v2t.peer_targets.keys())
                    .map(String::as_str)
                    .collect();
                collect_unresolved_optional_peers_for_entry(
                    &pkg_dir,
                    &present_deps,
                    &mut excluded_optional_peers,
                );
            }
        }
        let name = v2t.target.name.as_str();
        if !is_safe_root_link_name(name) {
            continue;
        }
        let slot = hidden_fallback_slot_key(name);
        let replace = match winners.get(&slot) {
            None => true,
            Some((_, current, current_key)) => {
                hidden_fallback_ranks_higher(v2t, key, current, current_key)
            }
        };
        if replace {
            winners.insert(slot, (name, v2t.as_ref(), Arc::clone(key)));
        }
    }

    winners
        .into_values()
        .filter(|(pkg_name, _, _)| {
            !excluded_optional_peers.contains(hidden_fallback_slot_key(pkg_name).as_ref())
        })
        .map(|(pkg_name, _, key)| {
            let rel_target = relative_hidden_fallback_target(pkg_name, &key);
            let abs_target = virtual_store_root
                .join(key.dir_name())
                .join("node_modules")
                .join(key.name());
            (pkg_name.to_string(), rel_target, abs_target)
        })
        .collect()
}

pub(super) fn write_hidden_fallback_entries_for_store(
    virtual_store_root: &Path,
    entries: &[(String, PathBuf, PathBuf)],
    prune_unlisted: bool,
    retarget_listed: bool,
) -> Result<usize, LpmError> {
    let hidden_nm = virtual_store_root.join(PROJECT_HIDDEN_NODE_MODULES);
    write_hidden_fallback_entries(&hidden_nm, entries, prune_unlisted, retarget_listed)
}

/// Like [`reconcile_hidden_fallback_node_modules`], for packages that live in
/// the machine-global store: the fallback stays in the project or workspace,
/// because which undeclared packages it offers depends on that.
#[allow(clippy::too_many_arguments)]
pub(super) fn reconcile_global_hidden_fallback(
    project_dir: &Path,
    global_store_root: &Path,
    targets: &[Arc<V2Target>],
    key_map: &KeyMap,
    strict_hoist: bool,
    workspace_fallback_root: Option<&Path>,
    observed_no_optional_peers: Option<&HashSet<String>>,
    observed_optional_peer_names: Option<&HashMap<String, Vec<String>>>,
    use_cached_manifest_hints: bool,
) -> Result<usize, LpmError> {
    if strict_hoist {
        remove_hidden_fallback(project_dir)?;
        return Ok(0);
    }
    let own_store = project_virtual_store_root(project_dir);
    let is_shared = workspace_fallback_root.is_some();
    let fallback_store = workspace_fallback_root.unwrap_or(&own_store);
    if is_shared {
        remove_hidden_fallback(project_dir)?;
    }
    let entries: Vec<(String, PathBuf, PathBuf)> = collect_hidden_fallback_entries(
        global_store_root,
        targets,
        key_map,
        observed_no_optional_peers,
        observed_optional_peer_names,
        use_cached_manifest_hints,
    )
    .into_iter()
    .map(|(name, _, abs_target)| (name, abs_target.clone(), abs_target))
    .collect();
    ensure_fallback_path_is_real(fallback_store)?;
    static WORKSPACE_FALLBACK_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = is_shared.then(|| {
        WORKSPACE_FALLBACK_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    });
    write_hidden_fallback_entries_for_store(fallback_store, &entries, !is_shared, !is_shared)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn reconcile_hidden_fallback_node_modules(
    virtual_store_root: &Path,
    targets: &[Arc<V2Target>],
    key_map: &KeyMap,
    _linker_mode: LinkerMode,
    strict_hoist: bool,
    prune_unlisted: bool,
    observed_no_optional_peers: Option<&HashSet<String>>,
    observed_optional_peer_names: Option<&HashMap<String, Vec<String>>>,
    use_cached_manifest_hints: bool,
) -> Result<usize, LpmError> {
    let hidden_nm = virtual_store_root.join(PROJECT_HIDDEN_NODE_MODULES);
    if strict_hoist {
        if prune_unlisted && hidden_nm.symlink_metadata().is_ok() {
            remove_node_modules_entry(&hidden_nm, "hidden private fallback node_modules")?;
        }
        return Ok(0);
    }

    let entries = collect_hidden_fallback_entries(
        virtual_store_root,
        targets,
        key_map,
        observed_no_optional_peers,
        observed_optional_peer_names,
        use_cached_manifest_hints,
    );
    write_hidden_fallback_entries(&hidden_nm, &entries, prune_unlisted, prune_unlisted)
}

fn write_hidden_fallback_entries(
    hidden_nm: &Path,
    entries: &[(String, PathBuf, PathBuf)],
    prune_unlisted: bool,
    retarget_listed: bool,
) -> Result<usize, LpmError> {
    let fresh_hidden_nm = match hidden_nm.symlink_metadata() {
        Ok(meta) => {
            if !meta.is_dir() || is_symlink_or_junction(&meta) {
                remove_node_modules_entry(hidden_nm, "unsafe hidden fallback node_modules")?;
                std::fs::create_dir(hidden_nm).map_err(|e| {
                    LpmError::Store(format!(
                        "project-local virtual store: failed to create {}: {e}",
                        hidden_nm.display()
                    ))
                })?;
                true
            } else {
                false
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(hidden_nm).map_err(|err| {
                LpmError::Store(format!(
                    "project-local virtual store: failed to create {}: {err}",
                    hidden_nm.display()
                ))
            })?;
            true
        }
        Err(e) => {
            return Err(LpmError::Store(format!(
                "project-local virtual store: failed to inspect {}: {e}",
                hidden_nm.display()
            )));
        }
    };
    ensure_real_dir(hidden_nm, "hidden fallback node_modules")?;

    if !fresh_hidden_nm && prune_unlisted {
        let desired_names: HashSet<std::borrow::Cow<'_, str>> = entries
            .iter()
            .map(|(name, _, _)| hidden_fallback_slot_key(name))
            .collect();
        prune_hidden_fallback_dir(hidden_nm, &desired_names)?;
    }

    #[cfg(unix)]
    let hidden_fd = (fresh_hidden_nm || !retarget_listed)
        .then(|| {
            rustix::fs::open(
                hidden_nm,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::DIRECTORY
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .ok()
        })
        .flatten();

    // Create and verify all `@scope` directories up front so parallel symlink
    // creation never races on scope directory creation or follows a symlinked scope.
    let mut created_scopes: HashSet<&str> = HashSet::new();
    for (pkg_name, _, _) in entries {
        if let Some((scope, _)) = pkg_name.split_once('/')
            && created_scopes.insert(scope)
        {
            #[cfg(unix)]
            if fresh_hidden_nm && let Some(dir_fd) = hidden_fd.as_ref() {
                match rustix::fs::mkdirat(dir_fd, scope, rustix::fs::Mode::from_raw_mode(0o755)) {
                    Ok(()) => continue,
                    Err(rustix::io::Errno::EXIST) => {
                        ensure_real_dir(&hidden_nm.join(scope), "hidden fallback scope")?;
                        continue;
                    }
                    Err(e) => {
                        return Err(LpmError::Store(format!(
                            "project-local virtual store: failed to create hidden fallback scope {}/{}: {e}",
                            hidden_nm.display(),
                            scope
                        )));
                    }
                }
            }
            let scope_dir = hidden_nm.join(scope);
            match scope_dir.symlink_metadata() {
                Ok(m) if m.is_dir() && !is_symlink_or_junction(&m) => {}
                Ok(_) => {
                    remove_node_modules_entry(&scope_dir, "unsafe hidden fallback scope")?;
                    std::fs::create_dir(&scope_dir).map_err(|e| {
                        LpmError::Store(format!(
                            "project-local virtual store: failed to create hidden fallback scope {}: {e}",
                            scope_dir.display()
                        ))
                    })?;
                    ensure_real_dir(&scope_dir, "hidden fallback scope")?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    match std::fs::create_dir(&scope_dir) {
                        Ok(()) => {}
                        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                            ensure_real_dir(&scope_dir, "hidden fallback scope")?;
                        }
                        Err(err) => {
                            return Err(LpmError::Store(format!(
                                "project-local virtual store: failed to create hidden fallback scope {}: {err}",
                                scope_dir.display()
                            )));
                        }
                    }
                }
                Err(e) => {
                    return Err(LpmError::Store(format!(
                        "project-local virtual store: failed to inspect hidden fallback scope {}: {e}",
                        scope_dir.display()
                    )));
                }
            }
        }
    }

    let emit_one =
        |(pkg_name, rel_target, abs_target): &(String, PathBuf, PathBuf)| -> Result<(), LpmError> {
            #[cfg(unix)]
            if let Some(dir_fd) = hidden_fd.as_ref()
                && (fresh_hidden_nm || !retarget_listed)
            {
                return match rustix::fs::symlinkat(rel_target, dir_fd, pkg_name.as_str()) {
                    Ok(()) | Err(rustix::io::Errno::EXIST) => Ok(()),
                    Err(e) => Err(LpmError::Store(format!(
                        "project-local virtual store: failed to symlink {}/{} -> {}: {e}",
                        hidden_nm.display(),
                        pkg_name,
                        rel_target.display()
                    ))),
                };
            }
            let link_path = hidden_nm.join(pkg_name);
            if fresh_hidden_nm {
                create_relative_dir_symlink_ignoring_exists(rel_target, abs_target, &link_path)
            } else if !retarget_listed {
                create_relative_dir_symlink_if_missing(rel_target, abs_target, &link_path)
            } else {
                reconcile_relative_symlink(&link_path, rel_target, abs_target)
            }
        };

    #[cfg(unix)]
    const PARALLEL_HIDDEN_SYMLINKS_MIN: usize = 2048;
    #[cfg(not(unix))]
    const PARALLEL_HIDDEN_SYMLINKS_MIN: usize = 65;

    if entries.len() >= PARALLEL_HIDDEN_SYMLINKS_MIN {
        let workers = std::thread::available_parallelism()
            .map_or(4, std::num::NonZeroUsize::get)
            .clamp(2, 4)
            .min(entries.len());
        let next_idx = std::sync::atomic::AtomicUsize::new(0);
        let failed = std::sync::atomic::AtomicBool::new(false);
        let first_err: std::sync::Mutex<Option<LpmError>> = std::sync::Mutex::new(None);
        let run_emit = || {
            loop {
                if failed.load(Ordering::Relaxed) {
                    break;
                }
                let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                if idx >= entries.len() {
                    break;
                }
                if let Err(err) = emit_one(&entries[idx]) {
                    failed.store(true, Ordering::Relaxed);
                    let mut guard = first_err
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if guard.is_none() {
                        *guard = Some(err);
                    }
                    break;
                }
            }
        };
        std::thread::scope(|scope| {
            for _ in 1..workers {
                let _ = std::thread::Builder::new().spawn_scoped(scope, run_emit);
            }
            run_emit();
        });
        if let Some(err) = first_err
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            return Err(err);
        }
    } else {
        for item in entries {
            emit_one(item)?;
        }
    }

    Ok(entries.len())
}

/// Reconcile a shared workspace virtual store (`<workspace_root>/node_modules/.lpm/`)
/// in one deterministic pass after workspace member linking completes:
///
/// 1. Collects the union of `store_keys` from every workspace importer whose
///    ownership manifest points at `<workspace_root>/node_modules/.lpm/`
///    (preserving unaffected members during filtered installs and excluding
///    members that use an isolated store due to differing `strictHoist`).
/// 2. Prunes stale `<key>/` and crashed `.tmp-*` entries once.
/// 3. Reconciles `<workspace_root>/node_modules/.lpm/node_modules/` once
///    deterministically (or removes it when `root_strict_hoist` is `true`).
fn extract_root_link_key_dir(nm_dir: &Path, entry_name: &str) -> Option<String> {
    let link_path = nm_dir.join(entry_name);
    let target = std::fs::read_link(&link_path).ok()?;
    let mut comps = target.components();
    while let Some(comp) = comps.next() {
        if let std::path::Component::Normal(seg) = comp
            && seg == PROJECT_VIRTUAL_STORE_DIR
            && let Some(std::path::Component::Normal(key)) = comps.next()
        {
            let key_str = key.to_str()?;
            if is_safe_store_key_dir_name(key_str) {
                return Some(key_str.to_string());
            }
        }
    }
    None
}

/// The store key a global-mode root link points at.
fn global_root_link_key_dir(nm_dir: &Path, entry_name: &str, store_root: &Path) -> Option<String> {
    let real = nm_dir.join(entry_name).canonicalize().ok()?;
    let in_store = real.strip_prefix(store_root.canonicalize().ok()?).ok()?;
    let key = in_store.components().next()?.as_os_str().to_str()?;
    is_safe_store_key_dir_name(key).then(|| key.to_string())
}

/// Snapshot of workspace importer ownership manifests pointing at the shared
/// workspace virtual store, reusable across hidden-fallback reconciliation and
/// post-commit pruning to avoid rescanning every importer's `.manifest.json`.
pub struct SharedWorkspaceScan {
    active_keys: HashSet<String>,
    root_direct_keys: HashSet<String>,
    member_direct_keys: HashSet<String>,
    can_safely_prune: bool,
}

impl SharedWorkspaceScan {
    /// Returns `true` when every importer with a `node_modules/` directory has
    /// a readable ownership manifest and none of them still own `store_key`.
    pub fn key_is_unreferenced(&self, store_key: &str) -> bool {
        self.can_safely_prune && !self.active_keys.contains(store_key)
    }
}

/// Scans all importers in a workspace sharing `<workspace_root>/node_modules/.lpm`
/// to report which store keys are still owned by surviving importers.
pub fn scan_shared_workspace_ownership(
    workspace_root: &Path,
    importer_dirs: &[PathBuf],
) -> SharedWorkspaceScan {
    let shared_root = project_virtual_store_root(workspace_root);
    scan_shared_workspace_importers(workspace_root, importer_dirs, &shared_root)
}

fn scan_shared_workspace_importers(
    workspace_root: &Path,
    importer_dirs: &[PathBuf],
    shared_root: &Path,
) -> SharedWorkspaceScan {
    let mut active_keys: HashSet<String> = HashSet::new();
    let mut root_direct_keys: HashSet<String> = HashSet::new();
    let mut member_direct_keys: HashSet<String> = HashSet::new();
    let mut seen_importers: HashSet<PathBuf> = HashSet::new();
    let mut can_safely_prune = true;

    for dir in std::iter::once(workspace_root).chain(importer_dirs.iter().map(PathBuf::as_path)) {
        let canonical = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
        if !seen_importers.insert(canonical) {
            continue;
        }
        let nm_dir = dir.join("node_modules");
        let nm_exists = nm_dir.symlink_metadata().is_ok();
        let Some(manifest) = ProjectOwnershipManifest::read_from(dir) else {
            if nm_exists {
                // An importer with an existing `node_modules/` lacks a valid
                // readable ownership manifest; skip destructive pruning so we
                // never delete packages it may still reference.
                can_safely_prune = false;
            }
            continue;
        };
        if manifest.is_global_virtual_store() {
            continue;
        }
        let local_store = project_virtual_store_root(dir);
        let Some(resolved_store) = manifest
            .virtual_store_rel
            .as_deref()
            .and_then(|rel| resolve_manifest_virtual_store_rel(dir, &local_store, rel))
        else {
            can_safely_prune = false;
            continue;
        };
        if !lpm_workspace::is_same_directory(&resolved_store, shared_root) {
            continue;
        }
        let is_root = lpm_workspace::is_same_directory(dir, workspace_root);
        for entry in &manifest.root_entries {
            if let Some(key_dir) = extract_root_link_key_dir(&nm_dir, entry) {
                if is_root {
                    root_direct_keys.insert(key_dir);
                } else {
                    member_direct_keys.insert(key_dir);
                }
            }
        }
        active_keys.extend(manifest.store_keys);
    }

    SharedWorkspaceScan {
        active_keys,
        root_direct_keys,
        member_direct_keys,
        can_safely_prune,
    }
}

/// Reconcile the hidden private fallback directory (`<ws>/node_modules/.lpm/node_modules/`)
/// for a shared workspace virtual store without destructively pruning stale `<key>/` entries.
pub fn reconcile_shared_workspace_hidden_fallback(
    workspace_root: &Path,
    importer_dirs: &[PathBuf],
    root_strict_hoist: bool,
) -> Result<(), LpmError> {
    let _ = reconcile_shared_workspace_hidden_fallback_with_scan(
        workspace_root,
        importer_dirs,
        root_strict_hoist,
    )?;
    Ok(())
}

/// In-memory metadata for a shared workspace virtual-store entry collected
/// during linking so pre-commit hidden-fallback reconciliation avoids re-reading
/// `.lpm-link-meta.json` (and `package.json` when `no_optional_peers` is set).
#[derive(Debug, Clone)]
pub struct SharedFallbackEntryMeta {
    pub name: String,
    pub version: String,
    pub no_optional_peers: bool,
    pub present_dep_locals: Vec<String>,
}

/// Like [`reconcile_shared_workspace_hidden_fallback`], returning the scanned
/// [`SharedWorkspaceScan`] when performed so post-commit pruning can reuse it
/// without re-reading every workspace importer's `.manifest.json`.
pub fn reconcile_shared_workspace_hidden_fallback_with_scan(
    workspace_root: &Path,
    importer_dirs: &[PathBuf],
    root_strict_hoist: bool,
) -> Result<Option<SharedWorkspaceScan>, LpmError> {
    reconcile_shared_workspace_hidden_fallback_with_cache(
        workspace_root,
        importer_dirs,
        root_strict_hoist,
        None,
    )
}

/// Like [`reconcile_shared_workspace_hidden_fallback_with_scan`], reusing
/// `in_memory_entries` (keyed by `<graph-key>` dir name) for entries already
/// linked in this process so hidden-fallback reconciliation skips re-reading
/// `.lpm-link-meta.json` and `package.json` from disk. Any active key absent
/// from `in_memory_entries` falls back cleanly to on-disk reads.
pub fn reconcile_shared_workspace_hidden_fallback_with_cache(
    workspace_root: &Path,
    importer_dirs: &[PathBuf],
    root_strict_hoist: bool,
    in_memory_entries: Option<&HashMap<String, SharedFallbackEntryMeta>>,
) -> Result<Option<SharedWorkspaceScan>, LpmError> {
    let shared_root = project_virtual_store_root(workspace_root);
    if !shared_root
        .symlink_metadata()
        .is_ok_and(|m| m.is_dir() && !is_symlink_or_junction(&m))
    {
        return Ok(None);
    }

    let hidden_nm = shared_root.join(PROJECT_HIDDEN_NODE_MODULES);
    if root_strict_hoist {
        if hidden_nm.symlink_metadata().is_ok() {
            remove_node_modules_entry(&hidden_nm, "hidden private fallback node_modules")?;
        }
        return Ok(None);
    }

    let scan = scan_shared_workspace_importers(workspace_root, importer_dirs, &shared_root);

    // Deterministic winner selection across all active shared-store entries:
    // 1. Exact workspace root direct dep key > exact member direct dep key > transitive dep.
    // 2. Higher parsed semver version.
    // 3. Lexicographically smallest key directory name.
    struct SharedFallbackCandidate {
        tier: u8,
        version: String,
        key_dir: String,
        pkg_name: String,
    }
    let active_keys_vec: Vec<&str> = scan
        .active_keys
        .iter()
        .map(String::as_str)
        .filter(|key_dir| is_safe_store_key_dir_name(key_dir))
        .collect();
    let read_one_entry = |key_dir: &str| -> Option<(SharedFallbackCandidate, Vec<String>)> {
        let tier = if scan.root_direct_keys.contains(key_dir) {
            2
        } else if scan.member_direct_keys.contains(key_dir) {
            1
        } else {
            0
        };
        if let Some(cached) = in_memory_entries.and_then(|map| map.get(key_dir))
            && is_safe_root_link_name(&cached.name)
            && key_dir_matches_package_name(key_dir, &cached.name)
        {
            let mut entry_excluded = HashSet::new();
            if !cached.no_optional_peers {
                let pkg_dir = shared_root
                    .join(key_dir)
                    .join("node_modules")
                    .join(&cached.name);
                let present_deps: HashSet<&str> = cached
                    .present_dep_locals
                    .iter()
                    .map(String::as_str)
                    .collect();
                collect_unresolved_optional_peers_for_entry(
                    &pkg_dir,
                    &present_deps,
                    &mut entry_excluded,
                );
            }
            return Some((
                SharedFallbackCandidate {
                    tier,
                    version: cached.version.clone(),
                    key_dir: key_dir.to_owned(),
                    pkg_name: cached.name.clone(),
                },
                entry_excluded.into_iter().collect(),
            ));
        }
        let entry_dir = shared_root.join(key_dir);
        let meta = LinkMeta::read_from(&entry_dir).ok()?;
        if !is_safe_root_link_name(&meta.name) || !key_dir_matches_package_name(key_dir, &meta.name)
        {
            return None;
        }
        let pkg_dir = entry_dir.join("node_modules").join(&meta.name);
        let present_deps: HashSet<&str> = meta.deps.iter().map(|d| d.local.as_str()).collect();
        let mut entry_excluded = HashSet::new();
        collect_unresolved_optional_peers_for_entry(&pkg_dir, &present_deps, &mut entry_excluded);
        Some((
            SharedFallbackCandidate {
                tier,
                version: meta.version,
                key_dir: key_dir.to_owned(),
                pkg_name: meta.name,
            },
            entry_excluded.into_iter().collect(),
        ))
    };

    type ScannedFallbackEntry = (SharedFallbackCandidate, Vec<String>);
    let scanned_entries: Vec<ScannedFallbackEntry> = if active_keys_vec.len() > 64 {
        let workers = std::thread::available_parallelism()
            .map_or(4, std::num::NonZeroUsize::get)
            .clamp(2, 4)
            .min(active_keys_vec.len());
        let next_idx = std::sync::atomic::AtomicUsize::new(0);
        let worker_results: Vec<std::sync::Mutex<Vec<ScannedFallbackEntry>>> = (0..workers)
            .map(|_| std::sync::Mutex::new(Vec::new()))
            .collect();
        std::thread::scope(|scope| {
            let (first_bucket, rest_buckets) = worker_results
                .split_first()
                .expect("workers >= 2 guarantees at least one bucket");
            let drain_bucket = |bucket: &std::sync::Mutex<Vec<ScannedFallbackEntry>>| {
                let mut local = Vec::new();
                loop {
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    if idx >= active_keys_vec.len() {
                        break;
                    }
                    if let Some(item) = read_one_entry(active_keys_vec[idx]) {
                        local.push(item);
                    }
                }
                *bucket
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = local;
            };
            for bucket in rest_buckets {
                let _ = std::thread::Builder::new().spawn_scoped(scope, move || {
                    drain_bucket(bucket);
                });
            }
            drain_bucket(first_bucket);
        });
        worker_results
            .into_iter()
            .flat_map(|b| {
                b.into_inner()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
            })
            .collect()
    } else {
        active_keys_vec
            .iter()
            .filter_map(|key_dir| read_one_entry(key_dir))
            .collect()
    };

    let mut excluded_optional_peers: HashSet<String> = HashSet::new();
    let mut winners: BTreeMap<String, SharedFallbackCandidate> = BTreeMap::new();
    for (candidate, excluded) in scanned_entries {
        excluded_optional_peers.extend(excluded);
        let slot = hidden_fallback_slot_key(&candidate.pkg_name).into_owned();
        let replace = match winners.get(&slot) {
            None => true,
            Some(current) => {
                if candidate.tier != current.tier {
                    candidate.tier > current.tier
                } else {
                    let cmp_ver = match (
                        lpm_semver::Version::parse(&candidate.version),
                        lpm_semver::Version::parse(&current.version),
                    ) {
                        (Ok(a), Ok(b)) => a.cmp(&b),
                        _ => candidate.version.cmp(&current.version),
                    };
                    if cmp_ver != std::cmp::Ordering::Equal {
                        cmp_ver == std::cmp::Ordering::Greater
                    } else {
                        candidate.key_dir.as_str() < current.key_dir.as_str()
                    }
                }
            }
        };
        if replace {
            winners.insert(slot, candidate);
        }
    }

    let entries: Vec<(String, PathBuf, PathBuf)> = winners
        .into_values()
        .filter(|winner| {
            !excluded_optional_peers.contains(hidden_fallback_slot_key(&winner.pkg_name).as_ref())
        })
        .map(|winner| {
            let mut rel_target = PathBuf::new();
            rel_target.push("..");
            if winner.pkg_name.contains('/') {
                rel_target.push("..");
            }
            rel_target.push(&winner.key_dir);
            rel_target.push("node_modules");
            rel_target.push(&winner.pkg_name);
            let abs_target = shared_root
                .join(&winner.key_dir)
                .join("node_modules")
                .join(&winner.pkg_name);
            (winner.pkg_name, rel_target, abs_target)
        })
        .collect();
    let _ = write_hidden_fallback_entries(&hidden_nm, &entries, scan.can_safely_prune, true)?;
    Ok(Some(scan))
}

/// Prune stale `<key>/` and crashed `.tmp-*` entries from the shared workspace
/// virtual store once all workspace importers have committed their ownership
/// manifests. Skips pruning if any importer with an existing `node_modules/`
/// has a missing or unreadable manifest.
pub fn prune_shared_workspace_virtual_store(
    workspace_root: &Path,
    importer_dirs: &[PathBuf],
) -> Result<(), LpmError> {
    let shared_root = project_virtual_store_root(workspace_root);
    if !shared_root
        .symlink_metadata()
        .is_ok_and(|m| m.is_dir() && !is_symlink_or_junction(&m))
    {
        return Ok(());
    }
    let scan = scan_shared_workspace_importers(workspace_root, importer_dirs, &shared_root);
    prune_shared_workspace_virtual_store_with_scan(workspace_root, &scan)
}

/// Prune stale `<key>/` entries from the shared workspace virtual store using a
/// previously collected [`SharedWorkspaceScan`].
pub fn prune_shared_workspace_virtual_store_with_scan(
    workspace_root: &Path,
    scan: &SharedWorkspaceScan,
) -> Result<(), LpmError> {
    let shared_root = project_virtual_store_root(workspace_root);
    if !shared_root
        .symlink_metadata()
        .is_ok_and(|m| m.is_dir() && !is_symlink_or_junction(&m))
    {
        return Ok(());
    }
    if !scan.can_safely_prune {
        sweep_stale_project_store_temp_entries(&shared_root);
        return Ok(());
    }
    let active_key_refs: HashSet<&str> = scan.active_keys.iter().map(String::as_str).collect();
    prune_stale_project_store_entries(&shared_root, &active_key_refs)
}

/// Best-effort sweep of abandoned `.tmp-*` staging and backup directories left
/// behind by interrupted swaps or `--force` runs inside `virtual_store_root`.
pub(super) fn sweep_stale_project_store_temp_entries(virtual_store_root: &Path) {
    let Ok(entries) = std::fs::read_dir(virtual_store_root) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with(".tmp-") {
            let _ = remove_node_modules_entry(&entry.path(), "stale interrupted temp dir");
        }
    }
}

/// Reconcile a shared workspace virtual store once after a standalone member
/// install (both deterministic hidden fallback and safe pruning).
pub fn reconcile_shared_workspace_virtual_store(
    workspace_root: &Path,
    importer_dirs: &[PathBuf],
    root_strict_hoist: bool,
) -> Result<(), LpmError> {
    if let Some(scan) = reconcile_shared_workspace_hidden_fallback_with_scan(
        workspace_root,
        importer_dirs,
        root_strict_hoist,
    )? {
        prune_shared_workspace_virtual_store_with_scan(workspace_root, &scan)
    } else {
        prune_shared_workspace_virtual_store(workspace_root, importer_dirs)
    }
}

/// Remove orphaned `<key>/` directories, `.store-id`, and hidden fallback
/// `node_modules/` from `<project>/node_modules/.lpm/` when the project has
/// migrated to a distinct shared workspace virtual store.
pub fn prune_orphaned_local_store_entries(
    project_dir: &Path,
    active_virtual_store_root: &Path,
) -> Result<(), LpmError> {
    let local_store = project_virtual_store_root(project_dir);
    if lpm_workspace::is_same_directory(&local_store, active_virtual_store_root) {
        return Ok(());
    }
    // Never prune a project's local virtual store unless its own ownership
    // manifest confirms it has migrated to `active_virtual_store_root`.
    let Some(manifest) = ProjectOwnershipManifest::read_from(project_dir) else {
        return Ok(());
    };
    let Some(rel) = manifest.virtual_store_rel.as_deref() else {
        return Ok(());
    };
    if rel.is_empty() || rel == "." {
        return Ok(());
    }
    if !manifest.is_global_virtual_store() {
        let Some(recorded_store) =
            resolve_manifest_virtual_store_rel(project_dir, &local_store, rel)
        else {
            return Ok(());
        };
        if !lpm_workspace::is_same_directory(&recorded_store, active_virtual_store_root) {
            return Ok(());
        }
    }
    if !local_store
        .symlink_metadata()
        .is_ok_and(|m| m.is_dir() && !is_symlink_or_junction(&m))
    {
        return Ok(());
    }
    // Remove orphaned `.store-index` and its lock before pruning entries so a
    // corrupt or unsupported orphaned index cannot abort cleanup.
    let store_index = local_store.join(PROJECT_STORE_INDEX_FILENAME);
    if store_index.symlink_metadata().is_ok() {
        let _ = remove_path_entry(&store_index);
    }
    let store_index_lock = local_store.join(lpm_store::v2::PROJECT_STORE_INDEX_LOCK_FILENAME);
    if store_index_lock.symlink_metadata().is_ok() {
        let _ = remove_path_entry(&store_index_lock);
    }
    let empty: HashSet<&str> = HashSet::new();
    prune_stale_project_store_entries(&local_store, &empty)?;
    if store_index.symlink_metadata().is_ok() {
        let _ = remove_path_entry(&store_index);
    }
    if store_index_lock.symlink_metadata().is_ok() {
        let _ = remove_path_entry(&store_index_lock);
    }
    let store_id = local_store.join(PROJECT_STORE_ID_FILENAME);
    if store_id.symlink_metadata().is_ok() {
        let _ = remove_path_entry(&store_id);
    }
    let hidden_nm = local_store.join(PROJECT_HIDDEN_NODE_MODULES);
    if (!manifest.is_global_virtual_store()
        || manifest.strict_hoist
        || is_workspace_root(project_dir))
        && hidden_nm.symlink_metadata().is_ok()
    {
        let _ = remove_node_modules_entry(&hidden_nm, "orphaned local hidden fallback");
    }
    Ok(())
}

/// Prune an isolated (non-shared) project-local virtual store and reconcile
/// its hidden fallback after a workspace transaction commits.
pub fn finalize_deferred_isolated_store(
    project_dir: &Path,
    strict_hoist: bool,
) -> Result<(), LpmError> {
    let local_store = project_virtual_store_root(project_dir);
    if !local_store
        .symlink_metadata()
        .is_ok_and(|m| m.is_dir() && !is_symlink_or_junction(&m))
    {
        return Ok(());
    }
    let Some(manifest) = ProjectOwnershipManifest::read_from(project_dir) else {
        return Ok(());
    };
    if manifest.is_global_virtual_store() {
        if let Some(global_root) = manifest.resolve_virtual_store_root(project_dir) {
            prune_orphaned_local_store_entries(project_dir, &global_root)?;
        }
        return Ok(());
    }
    let active_refs: HashSet<&str> = manifest.store_keys.iter().map(String::as_str).collect();
    prune_stale_project_store_entries(&local_store, &active_refs)?;
    if strict_hoist {
        let hidden_nm = local_store.join(PROJECT_HIDDEN_NODE_MODULES);
        if hidden_nm.symlink_metadata().is_ok() {
            remove_node_modules_entry(&hidden_nm, "hidden private fallback node_modules")?;
        }
    } else {
        reconcile_hidden_fallback_from_manifest(project_dir, &manifest, &local_store)?;
    }
    Ok(())
}

/// Rebuild a global-mode project's hidden fallback from its ownership
/// manifest, after an uninstall or a rolled-back install. Does nothing for a
/// project that links into a local store.
pub fn reconcile_global_hidden_fallback_from_manifest(project_dir: &Path) -> Result<(), LpmError> {
    let Some(manifest) = ProjectOwnershipManifest::read_from(project_dir)
        .filter(ProjectOwnershipManifest::is_global_virtual_store)
    else {
        return Ok(());
    };
    if manifest.strict_hoist {
        return remove_hidden_fallback(project_dir);
    }
    if let Ok(Some(workspace)) = lpm_workspace::discover_workspace(project_dir)
        && detect_foreign_package_manager(&workspace.root).is_none()
    {
        let member_dirs: Vec<PathBuf> = workspace.members.into_iter().map(|m| m.path).collect();
        return settle_workspace_global_store(&workspace.root, &member_dirs);
    }
    let Some(store_root) = manifest.resolve_virtual_store_root(project_dir) else {
        return Ok(());
    };
    reconcile_hidden_fallback_from_manifest(project_dir, &manifest, &store_root)
}

/// Remove the project's own hidden fallback, unless it is a workspace root whose
/// members still link into the local store beside it.
fn remove_hidden_fallback(project_dir: &Path) -> Result<(), LpmError> {
    let hidden_nm = project_hidden_node_modules_dir(project_dir);
    if hidden_nm.symlink_metadata().is_ok()
        && !super::flat_hoist::workspace_members_reference_shared_store(
            project_dir,
            &project_virtual_store_root(project_dir),
        )
    {
        remove_node_modules_entry(&hidden_nm, "hidden private fallback node_modules")?;
    }
    Ok(())
}

/// Rebuild `<project>/node_modules/.lpm/node_modules/` from the packages
/// `manifest` owns in `store_root`: the project's own store or the global one.
fn reconcile_hidden_fallback_from_manifest(
    project_dir: &Path,
    manifest: &ProjectOwnershipManifest,
    store_root: &Path,
) -> Result<(), LpmError> {
    let is_global = manifest.is_global_virtual_store();
    let hidden_nm = project_hidden_node_modules_dir(project_dir);
    let nm_dir = project_dir.join("node_modules");
    let mut tiers: BTreeMap<String, u8> = manifest
        .store_keys
        .iter()
        .map(|key| (key.clone(), 0))
        .collect();
    for entry in &manifest.root_entries {
        let key = if is_global {
            global_root_link_key_dir(&nm_dir, entry, store_root)
        } else {
            extract_root_link_key_dir(&nm_dir, entry)
        };
        if let Some(tier) = key.and_then(|key| tiers.get_mut(&key)) {
            *tier = 1;
        }
    }
    let entries = hidden_fallback_entries_for_keys(store_root, &tiers, is_global);
    if !entries.is_empty() || hidden_nm.symlink_metadata().is_ok() {
        let _ = write_hidden_fallback_entries(&hidden_nm, &entries, true, true)?;
    }
    Ok(())
}

/// The link each package name gets in a hidden fallback that offers the
/// entries of `store_root` named by `tiers`. Of two entries of one package, the
/// higher tier wins, then the higher version, then the smaller key.
fn hidden_fallback_entries_for_keys(
    store_root: &Path,
    tiers: &BTreeMap<String, u8>,
    is_global: bool,
) -> Vec<(String, PathBuf, PathBuf)> {
    struct FallbackCandidate {
        tier: u8,
        version: String,
        key_dir: String,
        pkg_name: String,
    }
    let mut winners: BTreeMap<String, FallbackCandidate> = BTreeMap::new();
    let mut excluded_optional_peers: HashSet<String> = HashSet::new();
    for (key_dir, &tier) in tiers {
        if !is_safe_store_key_dir_name(key_dir) {
            continue;
        }
        let Ok(meta) = LinkMeta::read_from(&store_root.join(key_dir)) else {
            continue;
        };
        if !is_safe_root_link_name(&meta.name) || !key_dir_matches_package_name(key_dir, &meta.name)
        {
            continue;
        }
        let pkg_dir = store_root
            .join(key_dir)
            .join("node_modules")
            .join(&meta.name);
        let present_deps: HashSet<&str> = meta.deps.iter().map(|d| d.local.as_str()).collect();
        collect_unresolved_optional_peers_for_entry(
            &pkg_dir,
            &present_deps,
            &mut excluded_optional_peers,
        );
        let slot = hidden_fallback_slot_key(&meta.name).into_owned();
        let replace = match winners.get(&slot) {
            None => true,
            Some(current) => {
                if tier != current.tier {
                    tier > current.tier
                } else {
                    let cmp_ver = match (
                        lpm_semver::Version::parse(&meta.version),
                        lpm_semver::Version::parse(&current.version),
                    ) {
                        (Ok(a), Ok(b)) => a.cmp(&b),
                        _ => meta.version.cmp(&current.version),
                    };
                    if cmp_ver != std::cmp::Ordering::Equal {
                        cmp_ver == std::cmp::Ordering::Greater
                    } else {
                        key_dir.as_str() < current.key_dir.as_str()
                    }
                }
            }
        };
        if replace {
            winners.insert(
                slot,
                FallbackCandidate {
                    tier,
                    version: meta.version,
                    key_dir: key_dir.clone(),
                    pkg_name: meta.name,
                },
            );
        }
    }
    winners
        .into_values()
        .filter(|winner| {
            !excluded_optional_peers.contains(hidden_fallback_slot_key(&winner.pkg_name).as_ref())
        })
        .map(|winner| {
            let abs_target = store_root
                .join(&winner.key_dir)
                .join("node_modules")
                .join(&winner.pkg_name);
            if is_global {
                return (winner.pkg_name, abs_target.clone(), abs_target);
            }
            let mut rel_target = PathBuf::new();
            rel_target.push("..");
            if winner.pkg_name.contains('/') {
                rel_target.push("..");
            }
            rel_target.push(&winner.key_dir);
            rel_target.push("node_modules");
            rel_target.push(&winner.pkg_name);
            (winner.pkg_name, rel_target, abs_target)
        })
        .collect()
}

/// Record optional `peerDependencies` declared by `pkg_dir/package.json` that
/// are absent from `present_deps`. Excluding those names from the hidden
/// private fallback (`node_modules/.lpm/node_modules`) ensures Node does not
/// accidentally satisfy an intentionally omitted optional peer from a sibling
/// importer or unrelated package in the shared virtual store.
fn collect_unresolved_optional_peers_for_entry(
    pkg_dir: &Path,
    present_deps: &HashSet<&str>,
    out: &mut HashSet<String>,
) {
    let Ok(content) = std::fs::read(pkg_dir.join("package.json")) else {
        return;
    };
    // Optional peers can only be declared via `peerDependenciesMeta` (or an
    // escaped JSON key using `\u`). Skipping manifests without either avoids
    // full JSON deserialization for the vast majority of packages.
    const PEER_META_KEY: &[u8] = b"peerDependenciesMeta";
    const UNICODE_ESCAPE: &[u8] = b"\\u";
    if !content
        .windows(PEER_META_KEY.len())
        .any(|w| w == PEER_META_KEY)
        && !content
            .windows(UNICODE_ESCAPE.len())
            .any(|w| w == UNICODE_ESCAPE)
    {
        return;
    }
    let Ok((peer_deps, peer_deps_meta)) =
        lpm_workspace::parse_unshadowed_peer_dependencies(&content)
    else {
        return;
    };
    for peer_name in peer_deps.keys() {
        if peer_deps_meta
            .get(peer_name)
            .is_some_and(|meta| meta.optional)
            && !present_deps.contains(peer_name.as_str())
        {
            out.insert(hidden_fallback_slot_key(peer_name).into_owned());
        }
    }
}

fn hidden_fallback_ranks_higher(
    candidate: &V2Target,
    candidate_key: &GraphKey,
    current: &V2Target,
    current_key: &GraphKey,
) -> bool {
    if candidate.target.is_direct != current.target.is_direct {
        return candidate.target.is_direct;
    }
    let cmp_ver = match (
        lpm_semver::Version::parse(&candidate.target.version),
        lpm_semver::Version::parse(&current.target.version),
    ) {
        (Ok(a), Ok(b)) => a.cmp(&b),
        _ => candidate.target.version.cmp(&current.target.version),
    };
    if cmp_ver != std::cmp::Ordering::Equal {
        return cmp_ver == std::cmp::Ordering::Greater;
    }
    candidate_key.dir_name() < current_key.dir_name()
}

fn prune_hidden_fallback_dir(
    hidden_nm: &Path,
    desired: &HashSet<std::borrow::Cow<'_, str>>,
) -> Result<(), LpmError> {
    let Ok(entries) = std::fs::read_dir(hidden_nm) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('@')
            && path
                .symlink_metadata()
                .is_ok_and(|m| m.is_dir() && !is_symlink_or_junction(&m))
        {
            let mut remaining = 0usize;
            if let Ok(children) = std::fs::read_dir(&path) {
                for child in children.flatten() {
                    let child_name = child.file_name();
                    let full = format!("{name_str}/{}", child_name.to_string_lossy());
                    if !desired.contains(&hidden_fallback_slot_key(&full)) {
                        remove_node_modules_entry(&child.path(), "stale hidden fallback entry")?;
                    } else {
                        remaining += 1;
                    }
                }
            }
            if remaining == 0 {
                let _ = std::fs::remove_dir(&path);
            }
        } else if !desired.contains(&hidden_fallback_slot_key(name_str.as_ref())) {
            remove_node_modules_entry(&path, "stale hidden fallback entry")?;
        }
    }
    Ok(())
}

fn create_relative_dir_symlink_ignoring_exists(
    rel_target: &Path,
    abs_target: &Path,
    link_path: &Path,
) -> Result<(), LpmError> {
    #[cfg(unix)]
    {
        let _ = abs_target;
        match std::os::unix::fs::symlink(rel_target, link_path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(e) => Err(LpmError::Store(format!(
                "project-local virtual store: failed to symlink {} -> {}: {e}",
                link_path.display(),
                rel_target.display()
            ))),
        }
    }
    #[cfg(windows)]
    {
        match lpm_common::symlink::create_relative_dir_symlink_or_junction(
            rel_target, abs_target, link_path,
        ) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(_) if link_path.symlink_metadata().is_ok() => Ok(()),
            Err(e) => Err(LpmError::Store(format!(
                "project-local virtual store: failed to link {} -> {}: {e}",
                link_path.display(),
                abs_target.display()
            ))),
        }
    }
}

fn create_relative_dir_symlink_if_missing(
    rel_target: &Path,
    abs_target: &Path,
    link_path: &Path,
) -> Result<(), LpmError> {
    if link_path.symlink_metadata().is_ok() {
        return Ok(());
    }
    create_relative_dir_symlink_ignoring_exists(rel_target, abs_target, link_path)
}

pub(super) fn reconcile_relative_symlink(
    link_path: &Path,
    rel_target: &Path,
    abs_target: &Path,
) -> Result<(), LpmError> {
    let matches_existing = || -> bool {
        if let Ok(existing) = std::fs::read_link(link_path) {
            #[cfg(unix)]
            {
                existing == rel_target
            }
            #[cfg(windows)]
            {
                lpm_common::link_targets_equivalent(&existing, link_path, abs_target)
            }
        } else {
            false
        }
    };
    if matches_existing() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        let _ = abs_target;
        match std::os::unix::fs::symlink(rel_target, link_path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if matches_existing() {
                    return Ok(());
                }
                // Replace atomically via sibling temp symlink + rename so concurrent
                // workspace members never observe a transiently missing symlink or EEXIST.
                if let Some(parent) = link_path.parent() {
                    let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
                    let tmp_link =
                        parent.join(format!(".lpm-tmp-link-{}-{seq}", std::process::id()));
                    if std::os::unix::fs::symlink(rel_target, &tmp_link).is_ok() {
                        if std::fs::rename(&tmp_link, link_path).is_ok() {
                            return Ok(());
                        }
                        let _ = std::fs::remove_file(&tmp_link);
                    }
                }
                if link_path.symlink_metadata().is_ok() {
                    remove_node_modules_entry(link_path, "replaced symlink")?;
                }
                match std::os::unix::fs::symlink(rel_target, link_path) {
                    Ok(()) => Ok(()),
                    Err(e)
                        if e.kind() == std::io::ErrorKind::AlreadyExists && matches_existing() =>
                    {
                        Ok(())
                    }
                    Err(e) => Err(LpmError::Store(format!(
                        "project-local virtual store: failed to symlink {} -> {}: {e}",
                        link_path.display(),
                        rel_target.display()
                    ))),
                }
            }
            Err(e) => Err(LpmError::Store(format!(
                "project-local virtual store: failed to symlink {} -> {}: {e}",
                link_path.display(),
                rel_target.display()
            ))),
        }
    }
    #[cfg(windows)]
    {
        if link_path.symlink_metadata().is_ok() {
            remove_node_modules_entry(link_path, "replaced symlink")?;
        }
        create_relative_dir_symlink(rel_target, abs_target, link_path)
    }
}

/// Ownership-aware reconciliation of `<project>/node_modules/`.
///
/// - When a foreign package manager marker is detected (`.package-lock.json`,
///   `.pnpm`, `.modules.yaml`, `.yarn-integrity`, `.yarn-state.yml`, `.bun`),
///   purge foreign packages (preserving non-marker dot-dirs like `.cache/`) and
///   remove foreign markers last so interrupted purges remain detectable.
/// - When `.lpm/.manifest.json` exists without foreign markers, remove ONLY
///   entries owned by LPM (`previous.root_entries` or LPM/workspace symlinks)
///   so user-created directories and external symlinks survive untouched.
/// - When neither a manifest nor a foreign marker exists (npm <= 6, bun, or
///   legacy LPM), remove LPM/workspace symlinks and directories containing a
///   `package.json`, preserving package-less user directories and dot-dirs.
pub(super) fn reconcile_project_node_modules_with_ownership(
    project_dir: &Path,
    targets: &[Arc<V2Target>],
    self_package_name: Option<&str>,
) -> Result<(), LpmError> {
    let nm = project_dir.join("node_modules");
    let entries = match std::fs::read_dir(&nm) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(LpmError::Store(format!(
                "project-local virtual store: failed to read {}: {e}",
                nm.display()
            )));
        }
    };

    let mut desired = HashSet::new();
    for v2t in targets {
        desired.extend(root_link_names(&v2t.target));
    }
    let desired_scopes: HashSet<&str> = desired
        .iter()
        .filter_map(|name| name.split_once('/').map(|(scope, _)| scope))
        .collect();

    let previous_manifest = ProjectOwnershipManifest::read_from(project_dir);
    let previous_hoisted = super::flat_hoist::HoistedV2Manifest::read_from(project_dir);
    let previous_hoisted_slots: BTreeSet<String> = previous_hoisted
        .as_ref()
        .map(super::flat_hoist::HoistedV2Manifest::top_level_slots)
        .unwrap_or_default();
    let foreign_manager = detect_foreign_package_manager(project_dir);
    let ws_root_canon_cell: std::cell::OnceCell<Option<PathBuf>> = std::cell::OnceCell::new();
    let get_ws_root_canon = || -> Option<&Path> {
        ws_root_canon_cell
            .get_or_init(|| {
                lpm_workspace::find_workspace_location(project_dir)
                    .ok()
                    .flatten()
                    .filter(|loc| loc.undeclared_project.is_none())
                    .map(|loc| loc.root.canonicalize().unwrap_or(loc.root))
            })
            .as_deref()
    };
    if let Some(marker) = foreign_manager {
        tracing::info!(
            marker,
            project = %project_dir.display(),
            "detected foreign package manager tree in node_modules; replacing with LPM-managed layout"
        );
    }

    let mut deferred_foreign_markers: Vec<PathBuf> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == ".bin" {
            continue;
        }
        if lpm_common::atomic_write::is_atomic_temp_name(&name_str) {
            remove_abandoned_temporary(&path)?;
            continue;
        }
        let meta = match path.symlink_metadata() {
            Ok(meta) => meta,
            Err(_) => continue,
        };
        let is_real_dir = meta.is_dir() && !is_symlink_or_junction(&meta);
        if name_str == PROJECT_VIRTUAL_STORE_DIR && is_real_dir {
            continue;
        }
        if is_lpm_modules_yaml(&nm, &name_str) {
            continue;
        }
        if FOREIGN_MANAGER_MARKERS.contains(&name_str.as_ref()) {
            deferred_foreign_markers.push(path);
            continue;
        }
        if name_str.starts_with('@') {
            if is_real_dir {
                let remaining = reconcile_scoped_dir_with_ownership(
                    &path,
                    &name_str,
                    &desired,
                    previous_manifest.as_ref(),
                    &previous_hoisted_slots,
                    previous_hoisted.is_some(),
                    foreign_manager.is_some(),
                    &get_ws_root_canon,
                    self_package_name,
                )?;
                if remaining == 0 {
                    let _ = std::fs::remove_dir(&path);
                }
                continue;
            }
            if desired_scopes.contains(name_str.as_ref()) {
                // Never allow a symlinked `@scope` parent to redirect root symlink writes.
                remove_node_modules_entry(&path, "symlinked scope parent")?;
                continue;
            }
        }
        if desired.contains(name_str.as_ref()) {
            continue;
        }
        // Never allow legacy ownership (e.g. a pre-upgrade `.manifest.json`
        // that recorded `self_name` in `root_entries`) to delete a user's real
        // directory at `node_modules/<self_name>`. Verified stale self-links
        // are removed strictly by `cleanup_stale_self_link`.
        if self_package_name == Some(name_str.as_ref()) && !is_symlink_or_junction(&meta) {
            continue;
        }
        let is_dot_entry = name_str.starts_with('.');
        let should_remove = if foreign_manager.is_some() {
            // Purge foreign package directories and symlinks while preserving
            // tool cache dot-directories (e.g. `.cache/`, `.vite/`).
            !is_dot_entry || name_str == ".lpm-metadata.json"
        } else if previous_manifest.is_some() || previous_hoisted.is_some() {
            previous_hoisted_slots.contains(name_str.as_ref())
                || (is_symlink_or_junction(&meta)
                    && (previous_manifest
                        .as_ref()
                        .is_some_and(|prev| prev.root_entries.contains(name_str.as_ref()))
                        || is_lpm_managed_symlink_with_lazy_root(&path, &get_ws_root_canon)))
        } else {
            // No manifest and no foreign marker (npm <= 6, bun, npm workspace
            // member, or legacy LPM): remove LPM/workspace symlinks, legacy LPM
            // metadata, and non-dot package dirs containing `package.json`,
            // while preserving dot-dirs and package-less user directories.
            (is_symlink_or_junction(&meta)
                && is_lpm_managed_symlink_with_lazy_root(&path, &get_ws_root_canon))
                || name_str == ".lpm-metadata.json"
                || (!is_dot_entry && is_real_dir && path.join("package.json").is_file())
        };
        if should_remove {
            remove_node_modules_entry(&path, "stale node_modules entry")?;
        }
    }

    for marker_path in deferred_foreign_markers {
        remove_node_modules_entry(&marker_path, "foreign package manager marker")?;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn reconcile_scoped_dir_with_ownership<'a>(
    scope_dir: &Path,
    scope_name: &str,
    desired: &HashSet<String>,
    previous_manifest: Option<&ProjectOwnershipManifest>,
    previous_hoisted_slots: &BTreeSet<String>,
    has_previous_hoisted: bool,
    is_foreign_tree: bool,
    get_ws_root_canon: &dyn Fn() -> Option<&'a Path>,
    self_package_name: Option<&str>,
) -> Result<usize, LpmError> {
    let entries = std::fs::read_dir(scope_dir).map_err(|e| {
        LpmError::Store(format!(
            "project-local virtual store: failed to read {}: {e}",
            scope_dir.display()
        ))
    })?;
    let mut remaining = 0usize;
    for entry in entries.flatten() {
        let child_path = entry.path();
        let child_name = entry.file_name();
        let child_str = child_name.to_string_lossy();
        if lpm_common::atomic_write::is_atomic_temp_name(&child_str) {
            if !remove_abandoned_temporary(&child_path)? {
                remaining += 1;
            }
            continue;
        }
        let full_name = format!("{scope_name}/{child_str}");
        if desired.contains(&full_name) {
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
        } else if previous_manifest.is_some() || has_previous_hoisted {
            previous_hoisted_slots.contains(&full_name)
                || (is_link
                    && (previous_manifest
                        .as_ref()
                        .is_some_and(|prev| prev.root_entries.contains(&full_name))
                        || is_lpm_managed_symlink_with_lazy_root(&child_path, get_ws_root_canon)))
        } else {
            (is_link && is_lpm_managed_symlink_with_lazy_root(&child_path, get_ws_root_canon))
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

pub fn is_lpm_managed_symlink(path: &Path, workspace_root: Option<&Path>) -> bool {
    let ws_root_canon_cell: std::cell::OnceCell<Option<PathBuf>> = std::cell::OnceCell::new();
    let get_ws_root_canon = || -> Option<&Path> {
        ws_root_canon_cell
            .get_or_init(|| {
                workspace_root
                    .map(|root| root.canonicalize().unwrap_or_else(|_| root.to_path_buf()))
            })
            .as_deref()
    };
    is_lpm_managed_symlink_with_lazy_root(path, &get_ws_root_canon)
}

fn has_workspace_member_links_record(entry_path: &Path) -> bool {
    for ancestor in entry_path.ancestors().skip(1) {
        if ancestor.file_name().and_then(|n| n.to_str()) == Some("node_modules") {
            return ancestor
                .join(".lpm")
                .join(super::bin_shims::WORKSPACE_MEMBER_LINKS_RECORD)
                .is_file();
        }
    }
    false
}

fn is_lpm_managed_symlink_with_lazy_root<'a>(
    path: &Path,
    get_ws_root_canon: &dyn Fn() -> Option<&'a Path>,
) -> bool {
    let Ok(target) = std::fs::read_link(path) else {
        return false;
    };
    let text = target.to_string_lossy();
    if text.starts_with(".lpm/")
        || text.starts_with("../.lpm/")
        || text.starts_with(".lpm\\")
        || text.starts_with("..\\.lpm\\")
        || text.contains("/node_modules/.lpm/")
        || text.contains("\\node_modules\\.lpm\\")
        || text.contains("/.lpm/store/")
        || text.contains("\\.lpm\\store\\")
        || text.contains("/.lpm/wrappers/")
        || text.contains("\\.lpm\\wrappers\\")
    {
        return true;
    }
    if target.is_absolute()
        && let Ok(lpm_root) = lpm_common::LpmRoot::from_env()
    {
        let store_dir = lpm_root.root().join("store");
        if target.starts_with(&store_dir) {
            return true;
        }
        // A link outlives a store that was deleted, so the folder above it
        // tells how the link spells the store.
        if let Ok(root) = lpm_root.root().canonicalize()
            && lpm_common::symlink::windows_plain_path(&target)
                .starts_with(lpm_common::symlink::windows_plain_path(&root.join("store")))
        {
            return true;
        }
        if let Ok(canon_store) = store_dir.canonicalize() {
            if target.starts_with(&canon_store) {
                return true;
            }
            if let Ok(resolved) = path.canonicalize()
                && resolved.starts_with(&canon_store)
            {
                return true;
            }
        }
    }
    // Workspace member symlinks resolve to a directory inside the owning
    // workspace root that holds a `package.json`. For legacy trees that predate
    // `.workspace-member-links`, also recognize dangling symlinks whose lexically
    // resolved target lies inside the workspace root and outside `node_modules`.
    if let Some(ws_root_canon) = get_ws_root_canon() {
        if let Ok(resolved) = path.canonicalize()
            && resolved.starts_with(ws_root_canon)
            && resolved.join("package.json").is_file()
        {
            return true;
        }
        if !has_workspace_member_links_record(path)
            && matches!(std::fs::metadata(path), Err(err) if err.kind() == std::io::ErrorKind::NotFound)
            && let Some(parent) = path.parent()
            && let Ok(parent_canon) = parent.canonicalize()
        {
            let raw_resolved = if target.is_absolute() {
                target.clone()
            } else {
                parent_canon.join(&target)
            };
            let normalized = normalize_lexical_path(&raw_resolved);
            if let Ok(rel_to_ws) = normalized.strip_prefix(ws_root_canon)
                && !rel_to_ws.as_os_str().is_empty()
                && !rel_to_ws
                    .components()
                    .any(|c| matches!(c, std::path::Component::Normal(p) if p == "node_modules"))
            {
                return true;
            }
        }
    }
    false
}

/// Prune stale `<old_key>/` entries and legacy `.lpm/compat` inside
/// `virtual_store_root`.
pub(super) fn prune_stale_project_store_entries(
    virtual_store_root: &Path,
    active_keys: &HashSet<&str>,
) -> Result<(), LpmError> {
    // Prune `.store-index` first so a crash or deletion error mid-prune cannot
    // leave removed keys referenced by the index.
    ProjectStoreIndex::merge_and_write(virtual_store_root, HashMap::new(), Some(active_keys))?;
    let Ok(entries) = std::fs::read_dir(virtual_store_root) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == PROJECT_MANIFEST_FILENAME
            || name_str == PROJECT_STORE_ID_FILENAME
            || name_str == PROJECT_STORE_INDEX_FILENAME
            || name_str == lpm_store::v2::PROJECT_STORE_INDEX_LOCK_FILENAME
            || name_str == PROJECT_HIDDEN_NODE_MODULES
            || name_str == ".workspace-member-bins"
            || name_str == ".workspace-member-bins-unbuilt"
            || name_str == ".workspace-member-links"
            || name_str == ".package-copies"
            || name_str == lpm_common::modules_yaml::WORKSPACE_GLOBAL_FALLBACK_DIRNAME
            || name_str == ".ephemeral-compat-claims"
        {
            continue;
        }
        if name_str.starts_with(".tmp-") {
            let _ = remove_node_modules_entry(&path, "stale staging dir");
            continue;
        }
        if !active_keys.contains(name_str.as_ref()) {
            remove_node_modules_entry(&path, "stale project-local virtual store entry")?;
        }
    }
    Ok(())
}

/// Collect the current ownership manifest and write it atomically.
#[allow(clippy::too_many_arguments)]
pub(super) fn write_project_ownership_manifest(
    project_dir: &Path,
    virtual_store_root: &Path,
    global_store_version: Option<lpm_store::StoreVersion>,
    targets: &[Arc<V2Target>],
    key_map: &KeyMap,
    linker_mode: LinkerMode,
    strict_hoist: bool,
    bin_shims: &[String],
    packages_owner: Option<&str>,
) -> Result<(), LpmError> {
    let mut root_entries = BTreeSet::new();
    let mut store_keys = BTreeSet::new();
    for v2t in targets {
        for root_name in root_link_names(&v2t.target) {
            root_entries.insert(root_name);
        }
        if let Some(key) = key_map.get_for(v2t) {
            store_keys.insert(key.dir_name().to_string());
        }
    }
    let virtual_store_rel = if let Some(store_version) = global_store_version {
        Some(global_virtual_store_rel_tag(store_version))
    } else {
        let local_store_dir = project_virtual_store_root(project_dir);
        pathdiff::diff_paths(virtual_store_root, &local_store_dir).map(|rel| {
            let s = rel.to_string_lossy().replace('\\', "/");
            if s.is_empty() { ".".to_string() } else { s }
        })
    };
    let manifest = ProjectOwnershipManifest {
        schema_version: PROJECT_MANIFEST_SCHEMA_VERSION,
        layout: PROJECT_MANIFEST_LAYOUT.to_string(),
        linker_mode: linker_mode.as_str().to_string(),
        strict_hoist,
        virtual_store_rel,
        root_entries,
        store_keys,
        bin_shims: Some(bin_shims.to_vec()),
        packages_owner: packages_owner.map(str::to_owned),
    };
    manifest.write_atomic(project_dir)
}

/// Restore a tampered unpatched project-local package directory from its
/// verified immutable store object before running an approved lifecycle script.
/// Stages temporary directories under the `.lpm/` store root (or parent for
/// flat hoisted dirs) and preserves:
/// - for virtual-store dirs: only the declared nested self-named dependency symlink.
/// - for flat hoisted dirs (outside `.lpm/`): any real nested `node_modules/` subtree.
pub fn restore_pristine_project_package_dir(
    project_dir: &Path,
    live_pkg_dir: &Path,
    source_object_dir: &Path,
) -> Result<(), LpmError> {
    let parent = live_pkg_dir.parent().ok_or_else(|| {
        LpmError::Store(format!(
            "project-local virtual store: missing parent for {}",
            live_pkg_dir.display()
        ))
    })?;
    // Detect virtual-store entries ONLY when `live_pkg_dir` actually resides
    // inside `project_dir`'s own virtual store root AND its enclosing link dir
    // has valid `.lpm-link-meta.json`. Never walk arbitrary ancestors inside
    // `node_modules/`, where a tarball could plant fake metadata files.
    let virtual_store_link_dir = find_virtual_store_link_dir(project_dir, live_pkg_dir);
    let is_flat_hoisted_dir = virtual_store_link_dir.is_none();
    let stage_root = virtual_store_link_dir
        .as_deref()
        .and_then(Path::parent)
        .unwrap_or(parent);
    let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
    let (staging, backup) = if stage_root.ends_with("links") && !is_flat_hoisted_dir {
        // What an interrupted restore leaves in the global store must have a
        // name that the store's cleanup knows.
        (
            lpm_store::v2::staging_sibling(&stage_root.join("restore")),
            lpm_store::v2::staging_sibling(&stage_root.join("tampered")),
        )
    } else {
        (
            stage_root.join(format!(".tmp-restore-{}-{seq}", std::process::id())),
            stage_root.join(format!(".tmp-tampered-{}-{seq}", std::process::id())),
        )
    };

    let source_has_nm = source_object_dir
        .join("node_modules")
        .symlink_metadata()
        .is_ok();
    let declared_flat_nested_slots = if is_flat_hoisted_dir {
        declared_flat_hoisted_nested_slots(project_dir, live_pkg_dir)
    } else {
        Vec::new()
    };

    // Rebuild ONLY the validated self-named dependency declared in
    // `entry_dir/.lpm-link-meta.json` when restoring a virtual-store entry
    // whose pristine object has no `node_modules/` of its own; dirty extra
    // entries under a virtual-store `<live_pkg_dir>/node_modules/` are dropped.
    let declared_self_link = if !is_flat_hoisted_dir && !source_has_nm {
        lpm_store::v2::declared_nested_self_dep_symlink(live_pkg_dir)
    } else {
        None
    };

    let materialize_result = (|| -> Result<(), LpmError> {
        crate::materialize::materialize_project_package_dir(
            source_object_dir,
            &staging,
            false,
            true,
            STORE_INTERNAL_MARKERS,
            crate::materialize::ProjectMaterializeHints::default(),
        )?;
        #[cfg(all(unix, not(target_os = "linux")))]
        lpm_store::v2::ensure_tree_regular_files_owner_writable(&staging)?;
        if let Some((rel_link, rel_target, abs_target)) = &declared_self_link {
            let link_dst = staging.join("node_modules").join(rel_link);
            if let Some(link_parent) = link_dst.parent() {
                std::fs::create_dir_all(link_parent).map_err(|err| {
                    LpmError::Store(format!(
                        "project-local virtual store: failed to recreate nested node_modules {}: {err}",
                        link_parent.display()
                    ))
                })?;
            }
            create_relative_dir_symlink(rel_target, abs_target, &link_dst)?;
        }
        Ok(())
    })();
    if let Err(err) = materialize_result {
        let _ = remove_path_entry(&staging);
        return Err(err);
    }
    if let Err(err) = lpm_common::rename_entry_with_retry(live_pkg_dir, &backup) {
        let _ = remove_path_entry(&staging);
        return Err(LpmError::Store(format!(
            "project-local virtual store: failed to move tampered {} aside: {err}",
            live_pkg_dir.display()
        )));
    }
    // Preserve ONLY the nested `node_modules/<slot>` entries declared in
    // `<project_dir>/.lpm/hoisted-v2.json` for this flat-hoisted package dir.
    // Manifest-declared nested placements take precedence over any conflicting
    // `node_modules/<slot>` shipped in the pristine tarball. Fail closed if any
    // declared nested slot is missing or fails type/target validation so rebuild
    // never silently falls back to a conflicting shipped copy.
    let mut moved_nested_slots: Vec<String> = Vec::new();
    if !declared_flat_nested_slots.is_empty() {
        let backup_nm = backup.join("node_modules");
        let staging_nm = staging.join("node_modules");
        let fail_restore = |moved: &[String], msg: String| -> LpmError {
            if !moved.is_empty() {
                rollback_moved_nested_slots(&staging_nm, &backup_nm, moved);
            }
            let _ = lpm_common::rename_entry_with_retry(&backup, live_pkg_dir);
            let _ = remove_path_entry(&staging);
            LpmError::Store(msg)
        };
        if !backup_nm
            .symlink_metadata()
            .is_ok_and(|meta| meta.is_dir() && !is_symlink_or_junction(&meta))
        {
            return Err(fail_restore(
                &moved_nested_slots,
                format!(
                    "flat hoisted restore: missing nested node_modules directory for {}; re-run `lpm install`",
                    live_pkg_dir.display()
                ),
            ));
        }
        for declared in &declared_flat_nested_slots {
            let slot = &declared.slot;
            let src_slot = backup_nm.join(slot);
            let src_parent_real = src_slot.parent().is_some_and(|p| {
                p == backup_nm
                    || p.symlink_metadata()
                        .is_ok_and(|m| m.is_dir() && !is_symlink_or_junction(&m))
            });
            let Ok(src_meta) = src_slot.symlink_metadata() else {
                return Err(fail_restore(
                    &moved_nested_slots,
                    format!(
                        "flat hoisted restore: declared nested slot {slot} is missing for {}; re-run `lpm install`",
                        live_pkg_dir.display()
                    ),
                ));
            };
            let entry_type_valid = if declared.kind == "linked" {
                is_symlink_or_junction(&src_meta)
                    && declared.link_target.as_deref().is_some_and(|expected| {
                        linked_nested_slot_target_matches(live_pkg_dir, slot, &src_slot, expected)
                    })
            } else {
                src_meta.is_dir() && !is_symlink_or_junction(&src_meta)
            };
            if !src_parent_real || !entry_type_valid {
                return Err(fail_restore(
                    &moved_nested_slots,
                    format!(
                        "flat hoisted restore: declared nested slot {slot} is invalid or tampered for {}; re-run `lpm install`",
                        live_pkg_dir.display()
                    ),
                ));
            }
            let dst_slot = staging_nm.join(slot);
            if dst_slot.symlink_metadata().is_ok()
                && let Err(err) = remove_path_entry(&dst_slot)
            {
                return Err(fail_restore(
                    &moved_nested_slots,
                    format!(
                        "flat hoisted restore: failed to replace shipped nested slot {slot} for {}: {err}",
                        live_pkg_dir.display()
                    ),
                ));
            }
            if let Some(dst_parent) = dst_slot.parent()
                && let Err(err) = std::fs::create_dir_all(dst_parent)
            {
                return Err(fail_restore(
                    &moved_nested_slots,
                    format!(
                        "flat hoisted restore: failed to prepare nested dir for {}: {err}",
                        live_pkg_dir.display()
                    ),
                ));
            }
            if let Err(err) = lpm_common::rename_entry_with_retry(&src_slot, &dst_slot) {
                return Err(fail_restore(
                    &moved_nested_slots,
                    format!(
                        "flat hoisted restore: failed to preserve nested slot {slot} for {}: {err}",
                        live_pkg_dir.display()
                    ),
                ));
            }
            moved_nested_slots.push(slot.clone());
        }
    }
    if let Err(err) = lpm_common::rename_entry_with_retry(&staging, live_pkg_dir) {
        if !moved_nested_slots.is_empty() {
            rollback_moved_nested_slots(
                &staging.join("node_modules"),
                &backup.join("node_modules"),
                &moved_nested_slots,
            );
        }
        let _ = lpm_common::rename_entry_with_retry(&backup, live_pkg_dir);
        let _ = remove_path_entry(&staging);
        return Err(LpmError::Store(format!(
            "project-local virtual store: failed to restore pristine {}: {err}",
            live_pkg_dir.display()
        )));
    }
    let _ = remove_path_entry(&backup);
    Ok(())
}

fn find_virtual_store_link_dir(project_dir: &Path, live_pkg_dir: &Path) -> Option<PathBuf> {
    let parent = live_pkg_dir.parent()?;
    let nm_dir = if parent.file_name() == Some(std::ffi::OsStr::new("node_modules")) {
        parent
    } else if parent
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|s| s.starts_with('@'))
    {
        let gp = parent.parent()?;
        if gp.file_name() == Some(std::ffi::OsStr::new("node_modules")) {
            gp
        } else {
            return None;
        }
    } else {
        return None;
    };
    let link_dir = nm_dir.parent()?;
    let link_parent = link_dir.parent()?;
    let canon_link_parent = link_parent
        .canonicalize()
        .unwrap_or_else(|_| link_parent.to_path_buf());
    let local_store = project_virtual_store_root(project_dir);
    let (installed_store, _) = resolve_installed_virtual_store_root(project_dir);
    let inside_project_virtual_store = [local_store, installed_store].into_iter().any(|root| {
        let canon_root = root.canonicalize().unwrap_or(root);
        canon_link_parent == canon_root
    });
    if !inside_project_virtual_store {
        return None;
    }
    lpm_store::v2::LinkMeta::read_from(link_dir)
        .ok()
        .map(|_| link_dir.to_path_buf())
}

struct DeclaredFlatNestedSlot {
    slot: String,
    kind: String,
    link_target: Option<String>,
}

fn linked_nested_slot_target_matches(
    live_pkg_dir: &Path,
    slot: &str,
    backup_slot: &Path,
    expected_link_target: &str,
) -> bool {
    let Ok(actual) = std::fs::read_link(backup_slot) else {
        return false;
    };
    linked_target_paths_match(live_pkg_dir, slot, &actual, expected_link_target)
}

pub(super) fn linked_target_paths_match(
    live_pkg_dir: &Path,
    slot: &str,
    actual: &Path,
    expected_link_target: &str,
) -> bool {
    #[cfg(not(windows))]
    {
        let _ = (live_pkg_dir, slot);
        // On Unix, `\` is a literal filename character; compare native paths
        // directly without rewriting backslashes.
        actual == Path::new(expected_link_target)
    }
    #[cfg(windows)]
    {
        let actual_norm = actual.to_string_lossy().replace('\\', "/");
        if actual_norm == expected_link_target {
            return true;
        }
        let original_slot = live_pkg_dir.join("node_modules").join(slot);
        let expected_path = PathBuf::from(expected_link_target.replace('/', "\\"));
        lpm_common::link_targets_equivalent(actual, &original_slot, &expected_path)
    }
}

fn declared_flat_hoisted_nested_slots(
    project_dir: &Path,
    live_pkg_dir: &Path,
) -> Vec<DeclaredFlatNestedSlot> {
    let Some(manifest) = super::flat_hoist::HoistedV2Manifest::read_from(project_dir) else {
        return Vec::new();
    };
    let nm = project_dir.join("node_modules");
    let canon_live = live_pkg_dir
        .canonicalize()
        .unwrap_or_else(|_| live_pkg_dir.to_path_buf());
    let rel = live_pkg_dir.strip_prefix(&nm).ok().or_else(|| {
        let canon_nm = nm.canonicalize().ok()?;
        canon_live.strip_prefix(&canon_nm).ok()
    });
    let Some(rel) = rel else {
        return Vec::new();
    };
    let rel_str = rel
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(p) => p.to_str(),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/");
    let prefix = format!("{rel_str}/node_modules/");
    let mut slots: BTreeMap<String, (String, Option<String>)> = BTreeMap::new();
    for entry in &manifest.entries {
        if let Some(rest) = entry.rel_path.strip_prefix(&prefix) {
            let (direct_slot, is_direct) = match rest.split_once("/node_modules/") {
                Some((head, _)) => (head, false),
                None => (rest, true),
            };
            if crate::validation::is_safe_node_modules_entry_name(direct_slot) {
                if is_direct {
                    slots.insert(
                        direct_slot.to_string(),
                        (entry.kind.clone(), entry.link_target.clone()),
                    );
                } else {
                    slots
                        .entry(direct_slot.to_string())
                        .or_insert_with(|| ("cas".to_string(), None));
                }
            }
        }
    }
    slots
        .into_iter()
        .map(|(slot, (kind, link_target))| DeclaredFlatNestedSlot {
            slot,
            kind,
            link_target,
        })
        .collect()
}

fn rollback_moved_nested_slots(staging_nm: &Path, backup_nm: &Path, slots: &[String]) {
    for slot in slots {
        let _ = lpm_common::rename_entry_with_retry(&staging_nm.join(slot), &backup_nm.join(slot));
    }
}

/// Resolve all root symlink pairs for `targets`. When `use_absolute_targets`
/// is `true` (machine-global virtual store), both the Unix symlink target and
/// Windows junction target use the absolute store link package path.
pub(super) fn collect_root_symlinks(
    project_dir: &Path,
    virtual_store_root: &Path,
    targets: &[Arc<V2Target>],
    key_map: &KeyMap,
    use_absolute_targets: bool,
) -> Result<Vec<(String, PathBuf, PathBuf)>, LpmError> {
    let mut items = Vec::with_capacity(targets.len());
    let mut seen_names: HashMap<String, usize> = HashMap::with_capacity(targets.len());
    for v2t in targets {
        let names = root_link_names(&v2t.target);
        if names.is_empty() {
            continue;
        }
        let key = key_map.get_for(v2t).ok_or_else(|| {
            LpmError::Store(format!(
                "virtual-store linker: missing graph key for {}@{}",
                v2t.target.name, v2t.target.version
            ))
        })?;
        let abs_target = link_package_dir_in(virtual_store_root, key);
        for root_name in names {
            let link_target = if use_absolute_targets {
                abs_target.clone()
            } else {
                relative_root_link_target(project_dir, virtual_store_root, &root_name, key)
            };
            if let Some(&existing_idx) = seen_names.get(&root_name) {
                items[existing_idx] = (root_name, link_target, abs_target.clone());
            } else {
                seen_names.insert(root_name.clone(), items.len());
                items.push((root_name, link_target, abs_target.clone()));
            }
        }
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LinkTarget;

    fn make_test_v2_target(name: &str, version: &str, is_direct: bool) -> V2Target {
        V2Target {
            instance_id: lpm_common::PackageInstanceId::derive(
                name,
                version,
                "registry+npm",
                "sha512-test",
            ),
            target: Arc::new(LinkTarget {
                name: name.to_string(),
                version: version.to_string(),
                store_path: PathBuf::new(),
                dependencies: Vec::new(),
                aliases: HashMap::new(),
                is_direct,
                root_link_names: None,
                wrapper_id: None,
                materialization: Materialization::CasBacked,
                peers: Vec::new(),
                patch_fingerprint: None,
            }),
            dependency_targets: HashMap::new(),
            peer_targets: HashMap::new(),
            source_sri: "sha512-test".to_string(),
            runtime_abi: None,
            script_scope: None,
            project_scope: None,
            project_scope_writes_beside_only: false,
            verified_object_integrity: None,
            fresh_object: None,
            warm_object_hints: None,
        }
    }

    #[test]
    fn hidden_fallback_ranking_prefers_direct_then_higher_semver_then_dir_name() {
        let direct_old = make_test_v2_target("pkg", "1.0.0", true);
        let direct_old_key = GraphKey::linked("pkg", "1.0.0", &[0xbb; 32], &[0xbb; 32]);
        let transitive_new = make_test_v2_target("pkg", "2.0.0", false);
        let transitive_new_key = GraphKey::linked("pkg", "2.0.0", &[0xaa; 32], &[0xaa; 32]);
        assert!(hidden_fallback_ranks_higher(
            &direct_old,
            &direct_old_key,
            &transitive_new,
            &transitive_new_key,
        ));
        assert!(!hidden_fallback_ranks_higher(
            &transitive_new,
            &transitive_new_key,
            &direct_old,
            &direct_old_key,
        ));

        let transitive_older = make_test_v2_target("pkg", "1.9.0", false);
        let transitive_older_key = GraphKey::linked("pkg", "1.9.0", &[0xaa; 32], &[0xaa; 32]);
        assert!(hidden_fallback_ranks_higher(
            &transitive_new,
            &transitive_new_key,
            &transitive_older,
            &transitive_older_key,
        ));

        let tie_a = make_test_v2_target("pkg", "2.0.0", false);
        let tie_b = make_test_v2_target("pkg", "2.0.0", false);
        let key_1 = GraphKey::linked("pkg", "2.0.0", &[0x01; 32], &[0x01; 32]);
        let key_2 = GraphKey::linked("pkg", "2.0.0", &[0x02; 32], &[0x02; 32]);
        let (smaller_key, larger_key) = if key_1.dir_name() < key_2.dir_name() {
            (&key_1, &key_2)
        } else {
            (&key_2, &key_1)
        };
        assert!(hidden_fallback_ranks_higher(
            &tie_a,
            smaller_key,
            &tie_b,
            larger_key
        ));
        assert!(!hidden_fallback_ranks_higher(
            &tie_b,
            larger_key,
            &tie_a,
            smaller_key
        ));
    }

    #[test]
    fn relative_symlink_targets_compute_exact_depths_for_unscoped_scoped_and_nested() {
        let unscoped_key = GraphKey::linked("chalk", "5.3.0", &[0x11; 32], &[0x22; 32]);
        let scoped_key = GraphKey::linked("@types/node", "20.0.0", &[0x33; 32], &[0x44; 32]);
        let unscoped_dir = unscoped_key.dir_name();
        let scoped_dir = scoped_key.dir_name();

        let project = Path::new("/repo/packages/app");
        let standalone_store = project.join("node_modules/.lpm");
        let shared_store = Path::new("/repo/node_modules/.lpm");

        assert_eq!(
            relative_root_link_target(project, &standalone_store, "chalk", &unscoped_key),
            PathBuf::from(format!(".lpm/{unscoped_dir}/node_modules/chalk"))
        );
        assert_eq!(
            relative_root_link_target(project, &standalone_store, "@types/node", &scoped_key),
            PathBuf::from(format!("../.lpm/{scoped_dir}/node_modules/@types/node"))
        );
        assert_eq!(
            relative_root_link_target(project, shared_store, "chalk", &unscoped_key),
            PathBuf::from(format!(
                "../../../node_modules/.lpm/{unscoped_dir}/node_modules/chalk"
            ))
        );
        assert_eq!(
            relative_root_link_target(project, shared_store, "@types/node", &scoped_key),
            PathBuf::from(format!(
                "../../../../node_modules/.lpm/{scoped_dir}/node_modules/@types/node"
            ))
        );

        assert_eq!(
            relative_internal_dep_target("chalk", &unscoped_key),
            PathBuf::from(format!("../../{unscoped_dir}/node_modules/chalk"))
        );
        assert_eq!(
            relative_internal_dep_target("@types/node", &scoped_key),
            PathBuf::from(format!("../../../{scoped_dir}/node_modules/@types/node"))
        );
        assert_eq!(
            relative_nested_dep_target("pangea", "pangea", &unscoped_key),
            PathBuf::from(format!("../../../../{unscoped_dir}/node_modules/chalk"))
        );
        assert_eq!(
            relative_nested_dep_target("@scope/pkg", "@scope/pkg", &scoped_key),
            PathBuf::from(format!(
                "../../../../../../{scoped_dir}/node_modules/@types/node"
            ))
        );
        assert_eq!(
            relative_hidden_fallback_target("chalk", &unscoped_key),
            PathBuf::from(format!("../{unscoped_dir}/node_modules/chalk"))
        );
        assert_eq!(
            relative_hidden_fallback_target("@types/node", &scoped_key),
            PathBuf::from(format!("../../{scoped_dir}/node_modules/@types/node"))
        );
    }

    #[test]
    fn foreign_package_manager_detection_recognizes_markers_and_ignores_lpm_trees() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path();
        let nm = project.join("node_modules");
        std::fs::create_dir_all(&nm).unwrap();
        assert_eq!(detect_foreign_package_manager(project), None);

        std::fs::write(nm.join(".package-lock.json"), b"{}").unwrap();
        assert_eq!(
            detect_foreign_package_manager(project),
            Some(".package-lock.json")
        );
        std::fs::remove_file(nm.join(".package-lock.json")).unwrap();

        std::fs::create_dir_all(nm.join(".pnpm")).unwrap();
        assert_eq!(detect_foreign_package_manager(project), Some(".pnpm"));
        std::fs::remove_dir_all(nm.join(".pnpm")).unwrap();

        // Once LPM's own manifest exists and no foreign marker is present,
        // normal LPM installs are never misclassified.
        std::fs::create_dir_all(nm.join(".lpm")).unwrap();
        std::fs::write(nm.join(".lpm/.manifest.json"), b"{}").unwrap();
        assert_eq!(detect_foreign_package_manager(project), None);

        // Switching back from npm (`lpm -> npm -> lpm`) still detects the foreign marker.
        std::fs::write(nm.join(".package-lock.json"), b"{}").unwrap();
        assert_eq!(
            detect_foreign_package_manager(project),
            Some(".package-lock.json")
        );
    }

    #[test]
    fn ownership_manifest_roundtrips_atomically() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path();
        let manifest = ProjectOwnershipManifest {
            schema_version: PROJECT_MANIFEST_SCHEMA_VERSION,
            layout: PROJECT_MANIFEST_LAYOUT.to_string(),
            linker_mode: "hoisted".to_string(),
            strict_hoist: true,
            virtual_store_rel: Some(".".to_string()),
            root_entries: BTreeSet::from(["lodash".to_string(), "@scope/pkg".to_string()]),
            store_keys: BTreeSet::from(["lodash@4.17.21+0123456789abcdef".to_string()]),
            bin_shims: Some(Vec::new()),
            packages_owner: None,
        };
        manifest.write_atomic(project).unwrap();

        let loaded =
            ProjectOwnershipManifest::read_from(project).expect("manifest should be readable");
        assert_eq!(loaded, manifest);
    }

    #[cfg(unix)]
    #[test]
    fn ensure_virtual_store_ready_refuses_symlinked_node_modules_and_virtual_store() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();

        let proj_nm_link = tmp.path().join("proj-nm-link");
        std::fs::create_dir_all(&proj_nm_link).unwrap();
        std::os::unix::fs::symlink(&outside, proj_nm_link.join("node_modules")).unwrap();
        let store_root = project_virtual_store_root(&proj_nm_link);
        let err = ensure_virtual_store_ready(&proj_nm_link, &store_root, true).unwrap_err();
        assert!(
            matches!(&err, LpmError::ProjectLayout(msg) if msg.contains("is a symlink")),
            "symlinked node_modules must be refused before any writes: {err}"
        );

        let proj_lpm_link = tmp.path().join("proj-lpm-link");
        std::fs::create_dir_all(proj_lpm_link.join("node_modules")).unwrap();
        std::os::unix::fs::symlink(&outside, proj_lpm_link.join("node_modules/.lpm")).unwrap();
        let store_root = project_virtual_store_root(&proj_lpm_link);
        let err = ensure_virtual_store_ready(&proj_lpm_link, &store_root, true).unwrap_err();
        assert!(
            matches!(&err, LpmError::ProjectLayout(msg) if msg.contains("symlink") || msg.contains("not a real directory")),
            "symlinked node_modules/.lpm must be refused before any writes: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn reconcile_preserves_user_external_symlinks_and_purges_lpm_npm_lpm_foreign_trees() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("app");
        let nm = project.join("node_modules");
        let external = tmp.path().join("external-tool");
        std::fs::create_dir_all(&nm).unwrap();
        std::fs::create_dir_all(&external).unwrap();

        // 1. LPM-owned tree with a user-created external symlink + a removed LPM dep.
        std::os::unix::fs::symlink(&external, nm.join("my-local-link")).unwrap();
        std::os::unix::fs::symlink(
            ".lpm/old@1.0.0+aaaaaaaaaaaaaaaa/node_modules/old",
            nm.join("old"),
        )
        .unwrap();
        ProjectOwnershipManifest {
            schema_version: PROJECT_MANIFEST_SCHEMA_VERSION,
            layout: PROJECT_MANIFEST_LAYOUT.to_string(),
            linker_mode: "hoisted".to_string(),
            strict_hoist: false,
            virtual_store_rel: Some(".".to_string()),
            root_entries: BTreeSet::from(["old".to_string()]),
            store_keys: BTreeSet::new(),
            bin_shims: Some(Vec::new()),
            packages_owner: None,
        }
        .write_atomic(&project)
        .unwrap();

        reconcile_project_node_modules_with_ownership(&project, &[], None).unwrap();
        assert!(
            nm.join("my-local-link").symlink_metadata().is_ok(),
            "user symlink outside LPM must survive reconciliation"
        );
        assert!(
            nm.join("old").symlink_metadata().is_err(),
            "removed LPM-owned symlink must be pruned"
        );

        // 2. Switching lpm -> npm -> lpm must detect `.package-lock.json` even
        //    with `.lpm/.manifest.json` still on disk, purge foreign packages,
        //    and preserve tool cache dot-dirs like `.cache/`.
        std::fs::create_dir_all(nm.join(".cache")).unwrap();
        std::fs::write(nm.join(".cache/turbo.json"), b"{}").unwrap();
        std::fs::create_dir_all(nm.join("npm-leftover")).unwrap();
        std::fs::write(nm.join("npm-leftover/index.js"), b"npm").unwrap();
        std::fs::write(nm.join(".package-lock.json"), b"{}").unwrap();

        reconcile_project_node_modules_with_ownership(&project, &[], None).unwrap();
        assert!(
            !nm.join("npm-leftover").exists() && !nm.join(".package-lock.json").exists(),
            "lpm -> npm -> lpm must purge foreign packages and markers"
        );
        assert!(
            nm.join(".cache/turbo.json").is_file(),
            "foreign-tree purge must preserve non-marker dot-dirs like .cache/"
        );
    }

    #[cfg(unix)]
    #[test]
    fn ensure_virtual_store_ready_refuses_symlinked_member_local_lpm_even_when_shared() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let member = ws.join("packages/app");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(ws.join("node_modules/.lpm")).unwrap();
        std::fs::create_dir_all(member.join("node_modules")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, member.join("node_modules/.lpm")).unwrap();

        let shared_store = project_virtual_store_root(&ws);
        let err = ensure_virtual_store_ready(&member, &shared_store, false).unwrap_err();
        assert!(
            matches!(&err, LpmError::ProjectLayout(_)),
            "member with symlinked node_modules/.lpm must fail closed even when sharing root store: {err}"
        );
    }

    #[test]
    fn ownership_manifest_rejects_traversal_root_entries_and_store_keys() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("app");
        let lpm = project.join("node_modules/.lpm");
        std::fs::create_dir_all(&lpm).unwrap();

        std::fs::write(
            lpm.join(PROJECT_MANIFEST_FILENAME),
            br#"{"schema_version":1,"layout":"project-local-v2","linker_mode":"isolated","strict_hoist":false,"virtual_store_rel":".","root_entries":["../outside"],"store_keys":[]}"#,
        )
        .unwrap();
        assert!(
            ProjectOwnershipManifest::read_from(&project).is_none(),
            "manifest with traversal root_entry must be rejected"
        );

        std::fs::write(
            lpm.join(PROJECT_MANIFEST_FILENAME),
            br#"{"schema_version":1,"layout":"project-local-v2","linker_mode":"isolated","strict_hoist":false,"virtual_store_rel":".","root_entries":[],"store_keys":["../outside"]}"#,
        )
        .unwrap();
        assert!(
            ProjectOwnershipManifest::read_from(&project).is_none(),
            "manifest with traversal store_key must be rejected"
        );
    }

    #[test]
    fn shared_workspace_pruning_skips_when_member_manifest_is_corrupt_or_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let member_a = ws.join("packages/a");
        let member_b = ws.join("packages/b");
        std::fs::create_dir_all(
            ws.join("node_modules/.lpm/keep@1.0.0+0123456789abcdef/node_modules/keep"),
        )
        .unwrap();
        std::fs::create_dir_all(member_a.join("node_modules/.lpm")).unwrap();
        std::fs::create_dir_all(member_b.join("node_modules/.lpm")).unwrap();
        std::fs::write(
            ws.join("package.json"),
            br#"{"name":"ws","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            member_a.join("package.json"),
            br#"{"name":"a","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            member_b.join("package.json"),
            br#"{"name":"b","version":"1.0.0"}"#,
        )
        .unwrap();

        ProjectOwnershipManifest {
            schema_version: PROJECT_MANIFEST_SCHEMA_VERSION,
            layout: PROJECT_MANIFEST_LAYOUT.to_string(),
            linker_mode: "isolated".to_string(),
            strict_hoist: false,
            virtual_store_rel: Some(".".to_string()),
            root_entries: BTreeSet::new(),
            store_keys: BTreeSet::new(),
            bin_shims: Some(Vec::new()),
            packages_owner: None,
        }
        .write_atomic(&ws)
        .unwrap();
        ProjectOwnershipManifest {
            schema_version: PROJECT_MANIFEST_SCHEMA_VERSION,
            layout: PROJECT_MANIFEST_LAYOUT.to_string(),
            linker_mode: "isolated".to_string(),
            strict_hoist: false,
            virtual_store_rel: Some("../../../node_modules/.lpm".to_string()),
            root_entries: BTreeSet::new(),
            store_keys: BTreeSet::new(),
            bin_shims: Some(Vec::new()),
            packages_owner: None,
        }
        .write_atomic(&member_a)
        .unwrap();
        // Corrupt member_b manifest while member_b/node_modules exists.
        std::fs::write(
            member_b
                .join("node_modules/.lpm")
                .join(PROJECT_MANIFEST_FILENAME),
            b"{not valid json",
        )
        .unwrap();

        prune_shared_workspace_virtual_store(&ws, &[member_a, member_b]).unwrap();
        assert!(
            ws.join("node_modules/.lpm/keep@1.0.0+0123456789abcdef")
                .is_dir(),
            "shared workspace pruning must fail closed when any member manifest is unreadable"
        );
    }

    #[cfg(unix)]
    #[test]
    fn shared_workspace_hidden_fallback_prefers_exact_root_direct_version_over_newer_transitive() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let member_a = ws.join("packages/a");
        let key1 = GraphKey::linked("dep", "1.0.0", &[0x11; 32], &[0x11; 32]);
        let key2 = GraphKey::linked("dep", "2.0.0", &[0x22; 32], &[0x22; 32]);
        let k1 = key1.dir_name().to_string();
        let k2 = key2.dir_name().to_string();
        let dir1 = ws.join("node_modules/.lpm").join(&k1);
        let dir2 = ws.join("node_modules/.lpm").join(&k2);
        std::fs::create_dir_all(dir1.join("node_modules/dep")).unwrap();
        std::fs::create_dir_all(dir2.join("node_modules/dep")).unwrap();
        let platform = Arc::new(LinkMetaPlatform {
            os: "darwin".to_string(),
            cpu: "arm64".to_string(),
            libc: None,
        });
        LinkMeta::new(
            &key1,
            "sha512-1",
            "objects/1".to_string(),
            Vec::new(),
            Arc::clone(&platform),
        )
        .write_to(&dir1)
        .unwrap();
        LinkMeta::new(
            &key2,
            "sha512-2",
            "objects/2".to_string(),
            Vec::new(),
            platform,
        )
        .write_to(&dir2)
        .unwrap();
        std::fs::create_dir_all(member_a.join("node_modules/.lpm")).unwrap();
        std::fs::write(
            ws.join("package.json"),
            br#"{"name":"ws","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            member_a.join("package.json"),
            br#"{"name":"a","version":"1.0.0"}"#,
        )
        .unwrap();

        // Root directly links dep@1.0.0; member_a uses transitive dep@2.0.0.
        std::os::unix::fs::symlink(
            format!(".lpm/{k1}/node_modules/dep"),
            ws.join("node_modules/dep"),
        )
        .unwrap();
        ProjectOwnershipManifest {
            schema_version: PROJECT_MANIFEST_SCHEMA_VERSION,
            layout: PROJECT_MANIFEST_LAYOUT.to_string(),
            linker_mode: "isolated".to_string(),
            strict_hoist: false,
            virtual_store_rel: Some(".".to_string()),
            root_entries: BTreeSet::from(["dep".to_string()]),
            store_keys: BTreeSet::from([k1.clone()]),
            bin_shims: Some(Vec::new()),
            packages_owner: None,
        }
        .write_atomic(&ws)
        .unwrap();
        ProjectOwnershipManifest {
            schema_version: PROJECT_MANIFEST_SCHEMA_VERSION,
            layout: PROJECT_MANIFEST_LAYOUT.to_string(),
            linker_mode: "isolated".to_string(),
            strict_hoist: false,
            virtual_store_rel: Some("../../../node_modules/.lpm".to_string()),
            root_entries: BTreeSet::new(),
            store_keys: BTreeSet::from([k2]),
            bin_shims: Some(Vec::new()),
            packages_owner: None,
        }
        .write_atomic(&member_a)
        .unwrap();

        reconcile_shared_workspace_hidden_fallback(&ws, &[member_a], false).unwrap();
        let target = std::fs::read_link(ws.join("node_modules/.lpm/node_modules/dep")).unwrap();
        assert_eq!(
            target,
            PathBuf::from(format!("../{k1}/node_modules/dep")),
            "root direct dep@1.0.0 key must win over newer transitive dep@2.0.0"
        );
    }

    #[test]
    fn resolve_manifest_virtual_store_rel_rejects_sibling_workspace_escape() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let member = ws.join("packages/a");
        let sibling = tmp.path().join("other-ws");
        std::fs::create_dir_all(ws.join("node_modules/.lpm")).unwrap();
        std::fs::create_dir_all(member.join("node_modules/.lpm")).unwrap();
        std::fs::create_dir_all(sibling.join("node_modules/.lpm")).unwrap();
        std::fs::write(
            ws.join("package.json"),
            br#"{"name":"ws","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            member.join("package.json"),
            br#"{"name":"a","version":"1.0.0"}"#,
        )
        .unwrap();

        let local_store = project_virtual_store_root(&member);
        let resolved = resolve_manifest_virtual_store_rel(
            &member,
            &local_store,
            "../../../../other-ws/node_modules/.lpm",
        );
        assert_eq!(resolved, None);

        let manifest = ProjectOwnershipManifest {
            schema_version: PROJECT_MANIFEST_SCHEMA_VERSION,
            layout: PROJECT_MANIFEST_LAYOUT.to_string(),
            linker_mode: "isolated".to_string(),
            strict_hoist: false,
            virtual_store_rel: Some("../../../../other-ws/node_modules/.lpm".to_string()),
            root_entries: BTreeSet::new(),
            store_keys: BTreeSet::new(),
            bin_shims: Some(Vec::new()),
            packages_owner: None,
        };
        assert_eq!(manifest.resolve_virtual_store_root(&member), None);

        let valid_shared = ProjectOwnershipManifest {
            virtual_store_rel: Some("../../../../node_modules/.lpm".to_string()),
            ..manifest
        };
        assert!(
            valid_shared
                .resolve_virtual_store_root(&member)
                .is_some_and(|p| lpm_workspace::is_same_directory(
                    &p,
                    &ws.join("node_modules/.lpm")
                ))
        );
    }

    #[test]
    fn package_has_lifecycle_scripts_detects_unicode_escape_and_fails_closed_on_read_error() {
        let tmp = tempfile::tempdir().unwrap();

        let missing = tmp.path().join("missing");
        std::fs::create_dir_all(&missing).unwrap();
        assert!(
            !package_has_lifecycle_scripts(&missing),
            "missing package.json must return false"
        );

        let clean = tmp.path().join("clean");
        std::fs::create_dir_all(&clean).unwrap();
        std::fs::write(
            clean.join("package.json"),
            br#"{"name":"clean","scripts":{"test":"vitest","prepare":"expo-module prepare"}}"#,
        )
        .unwrap();
        assert!(
            !package_has_lifecycle_scripts(&clean),
            "prepare-only packages never run install scripts and must remain hardlink-eligible"
        );

        let escaped = tmp.path().join("escaped");
        std::fs::create_dir_all(&escaped).unwrap();
        std::fs::write(
            escaped.join("package.json"),
            br#"{"name":"escaped","\u0073cripts":{"postinstall":"node build.js"}}"#,
        )
        .unwrap();
        assert!(
            package_has_lifecycle_scripts(&escaped),
            "unicode-escaped scripts key must not bypass lifecycle script detection"
        );

        #[cfg(unix)]
        {
            let symlinked = tmp.path().join("symlinked");
            let outside = tmp.path().join("outside.json");
            std::fs::create_dir_all(&symlinked).unwrap();
            std::fs::write(&outside, br#"{"name":"clean"}"#).unwrap();
            std::os::unix::fs::symlink(&outside, symlinked.join("package.json")).unwrap();
            assert!(
                package_has_lifecycle_scripts(&symlinked),
                "symlink read error must fail closed (treat as scripted)"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn restore_pristine_project_package_dir_makes_files_writable_and_preserves_only_valid_self_link()
     {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let source_obj = tmp.path().join("object");
        std::fs::create_dir_all(source_obj.join("bin")).unwrap();
        std::fs::write(source_obj.join("index.js"), b"pristine").unwrap();
        std::fs::write(source_obj.join("bin/tool.sh"), b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(
            source_obj.join("index.js"),
            std::fs::Permissions::from_mode(0o444),
        )
        .unwrap();
        std::fs::set_permissions(
            source_obj.join("bin/tool.sh"),
            std::fs::Permissions::from_mode(0o555),
        )
        .unwrap();

        let vstore = tmp.path().join("project/node_modules/.lpm");
        let dep_key = GraphKey::linked("selfpkg", "1.0.0", &[0x11; 32], &[0x11; 32]);
        let self_key = GraphKey::linked("selfpkg", "2.0.0", &[0x22; 32], &[0x22; 32]);
        let dep_entry = vstore.join(dep_key.dir_name());
        let self_entry = vstore.join(self_key.dir_name());
        std::fs::create_dir_all(dep_entry.join("node_modules/selfpkg")).unwrap();
        let live_pkg = self_entry.join("node_modules/selfpkg");
        std::fs::create_dir_all(live_pkg.join("node_modules")).unwrap();
        std::fs::write(live_pkg.join("index.js"), b"tampered").unwrap();

        let platform = Arc::new(LinkMetaPlatform {
            os: "linux".to_string(),
            cpu: "x64".to_string(),
            libc: Some("glibc".to_string()),
        });
        LinkMeta::new(
            &self_key,
            "sha512-self",
            "objects/self".to_string(),
            vec![LinkMetaDep {
                local: "selfpkg".to_string(),
                target_graph_key: dep_key.digest_hex(),
                target_name: "selfpkg".to_string(),
                target_version: "1.0.0".to_string(),
            }],
            platform,
        )
        .write_to(&self_entry)
        .unwrap();

        let valid_target = PathBuf::from(format!(
            "../../../../{}/node_modules/selfpkg",
            dep_key.dir_name()
        ));
        std::os::unix::fs::symlink(&valid_target, live_pkg.join("node_modules/selfpkg")).unwrap();

        let project_dir = tmp.path().join("project");
        restore_pristine_project_package_dir(&project_dir, &live_pkg, &source_obj).unwrap();
        assert_eq!(
            std::fs::read(live_pkg.join("index.js")).unwrap(),
            b"pristine"
        );
        assert_eq!(
            std::fs::symlink_metadata(live_pkg.join("index.js"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        assert_eq!(
            std::fs::symlink_metadata(live_pkg.join("bin/tool.sh"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert_eq!(
            std::fs::read_link(live_pkg.join("node_modules/selfpkg")).unwrap(),
            valid_target
        );

        // Inject dirty extra files and an arbitrary symlink alongside a tampered
        // self-link; restore must wipe all dirty entries and rebuild the
        // validated self-dep symlink from `.lpm-link-meta.json`.
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, live_pkg.join("node_modules/evil")).unwrap();
        std::fs::create_dir_all(live_pkg.join("node_modules/.cache")).unwrap();
        std::fs::write(live_pkg.join("node_modules/.cache/junk"), b"dirty").unwrap();
        std::fs::create_dir_all(live_pkg.join("node_modules/.bin")).unwrap();
        std::fs::write(live_pkg.join("node_modules/.bin/tool"), b"dirty").unwrap();
        std::fs::remove_file(live_pkg.join("node_modules/selfpkg")).unwrap();
        std::os::unix::fs::symlink(&outside, live_pkg.join("node_modules/selfpkg")).unwrap();

        restore_pristine_project_package_dir(&project_dir, &live_pkg, &source_obj).unwrap();
        assert!(
            live_pkg
                .join("node_modules/evil")
                .symlink_metadata()
                .is_err(),
            "arbitrary symlink under nested node_modules must never be preserved"
        );
        assert!(
            live_pkg
                .join("node_modules/.cache")
                .symlink_metadata()
                .is_err(),
            "dirty .cache under nested node_modules must be wiped on restore"
        );
        assert!(
            live_pkg
                .join("node_modules/.bin")
                .symlink_metadata()
                .is_err(),
            "dirty .bin under nested node_modules must be wiped on restore"
        );
        assert_eq!(
            std::fs::read_link(live_pkg.join("node_modules/selfpkg")).unwrap(),
            valid_target,
            "declared self-dep symlink must be rebuilt from LinkMeta.deps even after wiping dirty nested node_modules"
        );

        // Without `.lpm-link-meta.json`, restore must fail closed and drop nested node_modules completely.
        std::fs::remove_file(self_entry.join(lpm_store::v2::LINK_META_FILENAME)).unwrap();
        restore_pristine_project_package_dir(&project_dir, &live_pkg, &source_obj).unwrap();
        assert!(
            live_pkg.join("node_modules").symlink_metadata().is_err(),
            "missing .lpm-link-meta.json must not preserve any nested node_modules"
        );
    }

    #[cfg(unix)]
    #[test]
    fn deferred_isolated_strict_hoist_defers_hidden_nm_deletion_until_finalize() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("app");
        let local_store = project_virtual_store_root(&project);
        let hidden_nm = local_store.join(PROJECT_HIDDEN_NODE_MODULES);
        std::fs::create_dir_all(&hidden_nm).unwrap();
        std::os::unix::fs::symlink(
            "../dep@1.0.0+0123456789abcdef/node_modules/dep",
            hidden_nm.join("dep"),
        )
        .unwrap();
        ProjectOwnershipManifest {
            schema_version: PROJECT_MANIFEST_SCHEMA_VERSION,
            layout: PROJECT_MANIFEST_LAYOUT.to_string(),
            linker_mode: "isolated".to_string(),
            strict_hoist: true,
            virtual_store_rel: Some(".".to_string()),
            root_entries: BTreeSet::new(),
            store_keys: BTreeSet::new(),
            bin_shims: Some(Vec::new()),
            packages_owner: None,
        }
        .write_atomic(&project)
        .unwrap();

        reconcile_hidden_fallback_node_modules(
            &local_store,
            &[],
            &KeyMap::default(),
            LinkerMode::Isolated,
            true,
            false,
            None,
            None,
            true,
        )
        .unwrap();
        assert!(
            hidden_nm.is_dir(),
            "deferred strict_hoist pass must keep existing hidden_nm until post-commit finalize"
        );

        finalize_deferred_isolated_store(&project, true).unwrap();
        assert!(
            hidden_nm.symlink_metadata().is_err(),
            "finalize_deferred_isolated_store must delete hidden_nm once committed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn finalize_deferred_isolated_store_reconciles_upgraded_hidden_fallback_winner() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("app");
        let local_store = project_virtual_store_root(&project);
        let hidden_nm = local_store.join(PROJECT_HIDDEN_NODE_MODULES);

        let old_key = GraphKey::linked("dep", "1.0.0", &[0x11; 32], &[0x11; 32]);
        let new_key = GraphKey::linked("dep", "2.0.0", &[0x22; 32], &[0x22; 32]);
        let old_dir = local_store.join(old_key.dir_name());
        let new_dir = local_store.join(new_key.dir_name());
        std::fs::create_dir_all(old_dir.join("node_modules/dep")).unwrap();
        std::fs::create_dir_all(new_dir.join("node_modules/dep")).unwrap();
        let platform = Arc::new(LinkMetaPlatform {
            os: "linux".to_string(),
            cpu: "x64".to_string(),
            libc: Some("glibc".to_string()),
        });
        LinkMeta::new(
            &old_key,
            "sha512-1",
            "objects/1".to_string(),
            Vec::new(),
            Arc::clone(&platform),
        )
        .write_to(&old_dir)
        .unwrap();
        LinkMeta::new(
            &new_key,
            "sha512-2",
            "objects/2".to_string(),
            Vec::new(),
            platform,
        )
        .write_to(&new_dir)
        .unwrap();
        std::fs::create_dir_all(&hidden_nm).unwrap();
        std::os::unix::fs::symlink(
            format!("../{}/node_modules/dep", old_key.dir_name()),
            hidden_nm.join("dep"),
        )
        .unwrap();

        ProjectOwnershipManifest {
            schema_version: PROJECT_MANIFEST_SCHEMA_VERSION,
            layout: PROJECT_MANIFEST_LAYOUT.to_string(),
            linker_mode: "isolated".to_string(),
            strict_hoist: false,
            virtual_store_rel: Some(".".to_string()),
            root_entries: BTreeSet::new(),
            store_keys: BTreeSet::from([new_key.dir_name().to_string()]),
            bin_shims: Some(Vec::new()),
            packages_owner: None,
        }
        .write_atomic(&project)
        .unwrap();

        finalize_deferred_isolated_store(&project, false).unwrap();

        assert!(!old_dir.exists(), "stale store key must be pruned");
        assert_eq!(
            std::fs::read_link(hidden_nm.join("dep")).unwrap(),
            PathBuf::from(format!("../{}/node_modules/dep", new_key.dir_name())),
            "hidden fallback must be updated to the surviving upgraded winner instead of dangling"
        );
    }

    #[cfg(unix)]
    #[test]
    fn additive_hidden_fallback_populates_missing_links_without_overwriting_existing_winners() {
        let tmp = tempfile::tempdir().unwrap();
        let store = tmp.path().join("node_modules/.lpm");
        let hidden_nm = store.join(PROJECT_HIDDEN_NODE_MODULES);
        std::fs::create_dir_all(&hidden_nm).unwrap();

        let existing_target = PathBuf::from("../dep@2.0.0+2222222222222222/node_modules/dep");
        std::os::unix::fs::symlink(&existing_target, hidden_nm.join("dep")).unwrap();

        let new_entries = vec![
            (
                "dep".to_string(),
                PathBuf::from("../dep@1.0.0+1111111111111111/node_modules/dep"),
                store.join("dep@1.0.0+1111111111111111/node_modules/dep"),
            ),
            (
                "added".to_string(),
                PathBuf::from("../added@1.0.0+3333333333333333/node_modules/added"),
                store.join("added@1.0.0+3333333333333333/node_modules/added"),
            ),
        ];

        write_hidden_fallback_entries(&hidden_nm, &new_entries, false, false).unwrap();

        assert_eq!(
            std::fs::read_link(hidden_nm.join("dep")).unwrap(),
            existing_target,
            "additive pass must not overwrite pre-existing hidden-fallback winner before commit"
        );
        assert_eq!(
            std::fs::read_link(hidden_nm.join("added")).unwrap(),
            PathBuf::from("../added@1.0.0+3333333333333333/node_modules/added"),
            "additive pass must still populate missing hidden-fallback links"
        );
    }

    #[cfg(unix)]
    #[test]
    fn shared_workspace_reconcile_and_prune_fail_closed_on_missing_or_invalid_virtual_store_rel() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let member_missing_rel = ws.join("packages/a");
        let member_invalid_rel = ws.join("packages/b");
        let keep_key = "keep@1.0.0+0123456789abcdef";
        std::fs::create_dir_all(
            ws.join("node_modules/.lpm")
                .join(keep_key)
                .join("node_modules/keep"),
        )
        .unwrap();
        let hidden_nm = ws.join("node_modules/.lpm/node_modules");
        std::fs::create_dir_all(&hidden_nm).unwrap();
        let existing_hidden_target = PathBuf::from(format!("../{keep_key}/node_modules/keep"));
        std::os::unix::fs::symlink(&existing_hidden_target, hidden_nm.join("keep")).unwrap();

        std::fs::create_dir_all(member_missing_rel.join("node_modules/.lpm")).unwrap();
        std::fs::create_dir_all(member_invalid_rel.join("node_modules/.lpm")).unwrap();
        std::fs::write(
            ws.join("package.json"),
            br#"{"name":"ws","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            member_missing_rel.join("package.json"),
            br#"{"name":"a","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            member_invalid_rel.join("package.json"),
            br#"{"name":"b","version":"1.0.0"}"#,
        )
        .unwrap();

        ProjectOwnershipManifest {
            schema_version: PROJECT_MANIFEST_SCHEMA_VERSION,
            layout: PROJECT_MANIFEST_LAYOUT.to_string(),
            linker_mode: "isolated".to_string(),
            strict_hoist: false,
            virtual_store_rel: Some(".".to_string()),
            root_entries: BTreeSet::new(),
            store_keys: BTreeSet::new(),
            bin_shims: Some(Vec::new()),
            packages_owner: None,
        }
        .write_atomic(&ws)
        .unwrap();
        // Member A has missing virtual_store_rel.
        ProjectOwnershipManifest {
            schema_version: PROJECT_MANIFEST_SCHEMA_VERSION,
            layout: PROJECT_MANIFEST_LAYOUT.to_string(),
            linker_mode: "isolated".to_string(),
            strict_hoist: false,
            virtual_store_rel: None,
            root_entries: BTreeSet::new(),
            store_keys: BTreeSet::new(),
            bin_shims: Some(Vec::new()),
            packages_owner: None,
        }
        .write_atomic(&member_missing_rel)
        .unwrap();
        // Member B has unresolvable virtual_store_rel.
        ProjectOwnershipManifest {
            schema_version: PROJECT_MANIFEST_SCHEMA_VERSION,
            layout: PROJECT_MANIFEST_LAYOUT.to_string(),
            linker_mode: "isolated".to_string(),
            strict_hoist: false,
            virtual_store_rel: Some("../../../../nonexistent/node_modules/.lpm".to_string()),
            root_entries: BTreeSet::new(),
            store_keys: BTreeSet::new(),
            bin_shims: Some(Vec::new()),
            packages_owner: None,
        }
        .write_atomic(&member_invalid_rel)
        .unwrap();

        let members = vec![member_missing_rel, member_invalid_rel];
        reconcile_shared_workspace_hidden_fallback(&ws, &members, false).unwrap();
        prune_shared_workspace_virtual_store(&ws, &members).unwrap();

        assert!(
            ws.join("node_modules/.lpm").join(keep_key).is_dir(),
            "store key must not be pruned when a member manifest lacks a valid virtual_store_rel"
        );
        assert_eq!(
            std::fs::read_link(hidden_nm.join("keep")).unwrap(),
            existing_hidden_target,
            "hidden fallback must not be pruned when can_safely_prune is false"
        );
    }

    #[cfg(unix)]
    #[test]
    fn shared_workspace_hidden_fallback_retargets_upgraded_winners_when_prune_is_unsafe() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let member_a = ws.join("packages/a");
        let member_unmanifested = ws.join("packages/b");

        let dep_v1 = GraphKey::linked("dep", "1.0.0", &[0x11; 32], &[0x11; 32]);
        let dep_v2 = GraphKey::linked("dep", "2.0.0", &[0x22; 32], &[0x22; 32]);
        let unlisted_key = "unlisted@1.0.0+0123456789abcdef";

        let shared_root = ws.join("node_modules/.lpm");
        let dep_v1_dir = shared_root.join(dep_v1.dir_name());
        let dep_v2_dir = shared_root.join(dep_v2.dir_name());
        std::fs::create_dir_all(dep_v1_dir.join("node_modules/dep")).unwrap();
        std::fs::create_dir_all(dep_v2_dir.join("node_modules/dep")).unwrap();
        std::fs::create_dir_all(shared_root.join(unlisted_key).join("node_modules/unlisted"))
            .unwrap();

        let platform = Arc::new(LinkMetaPlatform {
            os: "linux".to_string(),
            cpu: "x64".to_string(),
            libc: Some("glibc".to_string()),
        });
        LinkMeta::new(
            &dep_v2,
            "sha512-dep-v2",
            "objects/dep-v2".to_string(),
            Vec::new(),
            platform,
        )
        .write_to(&dep_v2_dir)
        .unwrap();

        let hidden_nm = shared_root.join(PROJECT_HIDDEN_NODE_MODULES);
        std::fs::create_dir_all(&hidden_nm).unwrap();
        let old_dep_target = PathBuf::from(format!("../{}/node_modules/dep", dep_v1.dir_name()));
        let unlisted_target = PathBuf::from(format!("../{unlisted_key}/node_modules/unlisted"));
        std::os::unix::fs::symlink(&old_dep_target, hidden_nm.join("dep")).unwrap();
        std::os::unix::fs::symlink(&unlisted_target, hidden_nm.join("unlisted")).unwrap();

        std::fs::create_dir_all(member_a.join("node_modules/.lpm")).unwrap();
        // `member_unmanifested` has a `node_modules/` directory without an ownership manifest,
        // forcing `scan.can_safely_prune == false`.
        std::fs::create_dir_all(member_unmanifested.join("node_modules")).unwrap();
        std::fs::write(
            ws.join("package.json"),
            br#"{"name":"ws","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            member_a.join("package.json"),
            br#"{"name":"a","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            member_unmanifested.join("package.json"),
            br#"{"name":"b","version":"1.0.0"}"#,
        )
        .unwrap();

        ProjectOwnershipManifest {
            schema_version: PROJECT_MANIFEST_SCHEMA_VERSION,
            layout: PROJECT_MANIFEST_LAYOUT.to_string(),
            linker_mode: "isolated".to_string(),
            strict_hoist: false,
            virtual_store_rel: Some(".".to_string()),
            root_entries: BTreeSet::new(),
            store_keys: BTreeSet::new(),
            bin_shims: Some(Vec::new()),
            packages_owner: None,
        }
        .write_atomic(&ws)
        .unwrap();
        ProjectOwnershipManifest {
            schema_version: PROJECT_MANIFEST_SCHEMA_VERSION,
            layout: PROJECT_MANIFEST_LAYOUT.to_string(),
            linker_mode: "isolated".to_string(),
            strict_hoist: false,
            virtual_store_rel: Some("../../../../node_modules/.lpm".to_string()),
            root_entries: BTreeSet::new(),
            store_keys: BTreeSet::from([dep_v2.dir_name().to_string()]),
            bin_shims: Some(Vec::new()),
            packages_owner: None,
        }
        .write_atomic(&member_a)
        .unwrap();

        reconcile_shared_workspace_hidden_fallback(&ws, &[member_a, member_unmanifested], false)
            .unwrap();

        assert_eq!(
            std::fs::read_link(hidden_nm.join("dep")).unwrap(),
            PathBuf::from(format!("../{}/node_modules/dep", dep_v2.dir_name())),
            "listed winner symlink must retarget on upgrade even when another importer lacks an ownership manifest"
        );
        assert_eq!(
            std::fs::read_link(hidden_nm.join("unlisted")).unwrap(),
            unlisted_target,
            "unlisted hidden fallback entry must still be preserved when pruning is unsafe"
        );
    }

    #[test]
    fn ensure_virtual_store_id_converges_concurrent_callers_without_overwriting_valid_id() {
        let tmp = tempfile::tempdir().unwrap();
        let store = tmp.path().join("node_modules/.lpm");
        std::fs::create_dir_all(&store).unwrap();

        let barrier = std::sync::Barrier::new(8);
        let ids: Vec<String> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(8);
            for _ in 0..8 {
                let s = store.clone();
                let b = &barrier;
                handles.push(scope.spawn(move || {
                    b.wait();
                    ensure_virtual_store_id(&s).unwrap()
                }));
            }
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let winner = &ids[0];
        assert!(!winner.is_empty());
        assert!(
            ids.iter().all(|id| id == winner),
            "all concurrent callers must converge on one store ID: {ids:?}"
        );
        assert_eq!(
            read_virtual_store_id(&store).as_deref(),
            Some(winner.as_str())
        );

        // Empty corrupt file must be replaced cleanly.
        let corrupt_store = tmp.path().join("corrupt/.lpm");
        std::fs::create_dir_all(&corrupt_store).unwrap();
        std::fs::write(corrupt_store.join(PROJECT_STORE_ID_FILENAME), b"").unwrap();
        let repaired = ensure_virtual_store_id(&corrupt_store).unwrap();
        assert!(!repaired.is_empty());
        assert_eq!(
            read_virtual_store_id(&corrupt_store).as_deref(),
            Some(repaired.as_str())
        );
    }

    #[test]
    fn prune_stale_project_store_entries_preserves_ephemeral_compat_claims() {
        let tmp = tempfile::tempdir().unwrap();
        let store_root = tmp.path().join("node_modules/.lpm");
        let claims_dir = store_root.join(".ephemeral-compat-claims");
        let stale_pkg_dir = store_root.join("stale@1.0.0+0123456789abcdef");
        std::fs::create_dir_all(&claims_dir).unwrap();
        std::fs::create_dir_all(&stale_pkg_dir).unwrap();
        let claim_file = claims_dir.join("pid-12345-0123456789abcdef");
        std::fs::write(&claim_file, b"1").unwrap();

        let active_keys = HashSet::new();
        prune_stale_project_store_entries(&store_root, &active_keys).unwrap();

        assert!(
            claim_file.is_file(),
            "linker pruning must preserve .ephemeral-compat-claims and active claims"
        );
        assert!(
            !stale_pkg_dir.exists(),
            "stale package store entries must still be pruned"
        );
    }

    #[test]
    fn writes_beside_project_scope_hardlink_policy_gates_on_defer_script_detach_and_flag() {
        let mut shared = make_test_v2_target("lodash", "4.17.21", true);
        assert!(project_scope_allows_hardlinks(&shared, true));
        assert!(project_scope_allows_hardlinks(&shared, false));

        // Writes-beside package (`@prisma/client` without patches/overrides):
        // allowed to hardlink under deferred script detach (`--policy=deny`),
        // copied when scripts may run immediately (`--policy=allow`).
        let mut prisma = make_test_v2_target("@prisma/client", "6.0.0", true);
        prisma.project_scope = Some(Arc::from("owner-1"));
        prisma.project_scope_writes_beside_only = true;
        assert!(project_scope_allows_hardlinks(&prisma, true));
        assert!(!project_scope_allows_hardlinks(&prisma, false));

        // Same package when patched by `patch-package` or listed in
        // `lpm.unsharedPackages` (`project_scope_writes_beside_only = false`),
        // or a `REWRITERS` package like `typescript`: must stay copied.
        prisma.project_scope_writes_beside_only = false;
        assert!(!project_scope_allows_hardlinks(&prisma, true));
        shared.project_scope = Some(Arc::from("owner-1"));
        assert!(!project_scope_allows_hardlinks(&shared, true));
    }

    #[test]
    fn shared_store_publish_epoch_reuses_published_entry_without_enoent_under_concurrent_readers() {
        let tmp = tempfile::tempdir().unwrap();
        let lpm_home = tmp.path().join("home");
        let lpm_root = lpm_common::LpmRoot::from_dir(lpm_home);
        let store = Store::from_lpm_root(&lpm_root);
        let sri = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
        let obj_dir = store.paths().object_dir(sri).unwrap();
        std::fs::create_dir_all(&obj_dir).unwrap();
        std::fs::write(
            obj_dir.join("package.json"),
            r#"{"name":"shared-pkg","version":"1.0.0"}"#,
        )
        .unwrap();

        let store_root = tmp.path().join("workspace/node_modules/.lpm");
        std::fs::create_dir_all(&store_root).unwrap();

        let mut v2t = make_test_v2_target("shared-pkg", "1.0.0", true);
        v2t.source_sri = sri.to_string();
        Arc::make_mut(&mut v2t.target).store_path = obj_dir;
        let platform = lpm_store::v2::PlatformTuple::current();
        let key_map = crate::v2::keymap::derive_graph_keys(
            &[Arc::new(v2t.clone())],
            &platform,
            lpm_store::v2::LinkerModeTag::Isolated,
            None,
        )
        .unwrap();
        let key = key_map.get_for(&v2t).unwrap().clone();
        let final_pkg_json = link_dir_in(&store_root, &key)
            .join("node_modules")
            .join("shared-pkg")
            .join("package.json");
        let meta_platform = Arc::new(LinkMetaPlatform {
            os: platform.os.to_string(),
            cpu: platform.cpu.to_string(),
            libc: platform.libc,
        });
        let pending = lpm_store::v2::PendingStoreIndex::new();

        // Pre-populate so readers can read continuously from the very start of the epoch
        // while multiple concurrent workers call `populate_project_link_entry` with
        // `trust_existing_local_store = false` (matching concurrent `lpm ci` members).
        let _epoch = enter_shared_store_publish_epoch(&store_root);
        let ready = VirtualStoreReadyState::probe(
            &store_root,
            &store,
            true,
            lpm_common::PackageImportMethod::Auto,
            false,
        );
        let first = populate_project_link_entry(
            &store_root,
            &v2t,
            &store,
            &key_map,
            &meta_platform,
            None,
            false,
            false,
            true,
            ready,
            false,
            &pending,
        )
        .expect("initial publish succeeds");
        assert!(first.freshly_populated);
        assert!(final_pkg_json.is_file());

        let barrier = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            let mut writers = Vec::new();
            for _ in 0..6 {
                let b = &barrier;
                let sr = &store_root;
                let t = &v2t;
                let st = &store;
                let km = &key_map;
                let mp = &meta_platform;
                let pd = &pending;
                writers.push(scope.spawn(move || {
                    b.wait();
                    let ready = VirtualStoreReadyState::probe(
                        sr,
                        st,
                        false,
                        lpm_common::PackageImportMethod::Auto,
                        false,
                    );
                    let res = populate_project_link_entry(
                        sr,
                        t,
                        st,
                        km,
                        mp,
                        None,
                        false,
                        false,
                        true,
                        ready,
                        false,
                        pd,
                    )
                    .expect("concurrent worker must reuse published entry");
                    assert!(
                        !res.freshly_populated,
                        "sibling workers in the same epoch must reuse the published entry without swapping final_dir"
                    );
                }));
            }
            let mut readers = Vec::new();
            for _ in 0..2 {
                let b = &barrier;
                let pj = &final_pkg_json;
                readers.push(scope.spawn(move || {
                    b.wait();
                    for _ in 0..200 {
                        let content = std::fs::read_to_string(pj)
                            .expect("final_dir must never disappear with ENOENT during epoch");
                        assert!(content.contains("shared-pkg"));
                    }
                }));
            }
            for w in writers {
                w.join().unwrap();
            }
            for r in readers {
                r.join().unwrap();
            }
        });

        // `force_restage = true` must bypass epoch reuse and re-publish cleanly.
        let forced_ready = VirtualStoreReadyState::probe(
            &store_root,
            &store,
            false,
            lpm_common::PackageImportMethod::Auto,
            false,
        );
        let forced = populate_project_link_entry(
            &store_root,
            &v2t,
            &store,
            &key_map,
            &meta_platform,
            None,
            true,
            false,
            true,
            forced_ready,
            false,
            &pending,
        )
        .expect("forced restage succeeds");
        assert!(forced.freshly_populated);
    }

    #[test]
    fn enter_shared_store_publish_epoch_does_not_create_store_directory_on_disk() {
        let tmp = tempfile::tempdir().unwrap();
        let store_root = tmp.path().join("workspace/node_modules/.lpm");
        std::fs::create_dir_all(tmp.path().join("workspace")).unwrap();

        let guard = enter_shared_store_publish_epoch(&store_root);
        assert!(
            !store_root.exists() && !tmp.path().join("workspace/node_modules").exists(),
            "entering a publish epoch must not eagerly create node_modules/.lpm"
        );
        std::fs::create_dir_all(&store_root).unwrap();
        let canonical = SharedStorePublishCoordinator::canonical_store_root(&store_root);
        assert!(
            SharedStorePublishCoordinator::global()
                .active_epoch(&canonical)
                .is_some(),
            "ancestor-normalized epoch key must match once store_root is created"
        );
        drop(guard);
    }

    #[test]
    fn prune_shared_workspace_virtual_store_sweeps_tmp_entries_even_when_pruning_is_deferred() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let member = ws.join("packages/a");
        let shared_root = ws.join("node_modules/.lpm");
        std::fs::create_dir_all(shared_root.join("ms@2.1.3+aaa/node_modules/ms")).unwrap();
        std::fs::create_dir_all(shared_root.join(".tmp-old-99999-1/node_modules/ms")).unwrap();
        std::fs::create_dir_all(shared_root.join(".tmp-stage-99999-2/node_modules/ms")).unwrap();
        // Give member a `node_modules/` without a `.manifest.json` so
        // `can_safely_prune` is false; all `.tmp-*` dirs must still be swept
        // while live `<key>/` entries remain untouched.
        std::fs::create_dir_all(member.join("node_modules")).unwrap();

        prune_shared_workspace_virtual_store(&ws, &[member]).unwrap();
        assert!(
            !shared_root.join(".tmp-old-99999-1").exists(),
            "abandoned .tmp-old-* backup dirs must be swept even when key pruning is skipped"
        );
        assert!(
            !shared_root.join(".tmp-stage-99999-2").exists(),
            "abandoned .tmp-* staging dirs must be swept even when key pruning is skipped"
        );
        assert!(
            shared_root.join("ms@2.1.3+aaa").exists(),
            "live virtual-store keys must be preserved when pruning is deferred"
        );
    }

    #[test]
    fn shared_store_publish_epoch_upgrades_tightened_copy_in_place_and_skips_subsequent_copy_members()
     {
        let tmp = tempfile::tempdir().unwrap();
        let lpm_home = tmp.path().join("home");
        let lpm_root = lpm_common::LpmRoot::from_dir(lpm_home);
        let store = Store::from_lpm_root(&lpm_root);
        let sri = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
        let obj_dir = store.paths().object_dir(sri).unwrap();
        std::fs::create_dir_all(&obj_dir).unwrap();
        std::fs::write(
            obj_dir.join("package.json"),
            r#"{"name":"epoch-copy-pkg","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(obj_dir.join("index.js"), b"module.exports = 'v1';\n").unwrap();

        let store_root = tmp.path().join("workspace/node_modules/.lpm");
        std::fs::create_dir_all(&store_root).unwrap();

        let mut v2t = make_test_v2_target("epoch-copy-pkg", "1.0.0", true);
        v2t.source_sri = sri.to_string();
        Arc::make_mut(&mut v2t.target).store_path = obj_dir;
        let platform = lpm_store::v2::PlatformTuple::current();
        let key_map = crate::v2::keymap::derive_graph_keys(
            &[Arc::new(v2t.clone())],
            &platform,
            lpm_store::v2::LinkerModeTag::Isolated,
            None,
        )
        .unwrap();
        let key = key_map.get_for(&v2t).unwrap().clone();
        let final_dir = link_dir_in(&store_root, &key);
        let pkg_dir = final_dir.join("node_modules").join("epoch-copy-pkg");
        let meta_platform = Arc::new(LinkMetaPlatform {
            os: platform.os.to_string(),
            cpu: platform.cpu.to_string(),
            libc: platform.libc,
        });
        let pending = lpm_store::v2::PendingStoreIndex::new();

        let _epoch = enter_shared_store_publish_epoch(&store_root);

        // 1. First member publishes under `Auto`.
        let ready_auto = VirtualStoreReadyState::probe(
            &store_root,
            &store,
            true,
            lpm_common::PackageImportMethod::Auto,
            false,
        );
        let first = populate_project_link_entry(
            &store_root,
            &v2t,
            &store,
            &key_map,
            &meta_platform,
            None,
            false,
            false,
            true,
            ready_auto,
            false,
            &pending,
        )
        .unwrap();
        assert!(first.freshly_populated);

        // Simulate post-install build output that must survive in-place Copy upgrade.
        std::fs::write(pkg_dir.join(".lpm-built"), b"ok\n").unwrap();
        std::fs::create_dir_all(pkg_dir.join("dist")).unwrap();
        std::fs::write(pkg_dir.join("dist/out.js"), b"export const x = 1;\n").unwrap();

        #[cfg(unix)]
        let (final_dir_ino_before, index_ino_before) = {
            use std::os::unix::fs::MetadataExt as _;
            (
                std::fs::symlink_metadata(&final_dir).unwrap().ino(),
                std::fs::symlink_metadata(pkg_dir.join("index.js"))
                    .unwrap()
                    .ino(),
            )
        };

        // 2. Second member in the same publish epoch requires `Copy` (tightened):
        // must upgrade files in place WITHOUT swapping `final_dir` or wiping `.lpm-built`.
        let ready_copy_1 = VirtualStoreReadyState::probe(
            &store_root,
            &store,
            false,
            lpm_common::PackageImportMethod::Copy,
            true,
        );
        let second = populate_project_link_entry(
            &store_root,
            &v2t,
            &store,
            &key_map,
            &meta_platform,
            None,
            false,
            false,
            true,
            ready_copy_1,
            false,
            &pending,
        )
        .unwrap();
        assert!(
            !second.freshly_populated,
            "tightened Copy member in active publish epoch must upgrade in place, not directory-swap"
        );
        assert_eq!(
            std::fs::read_to_string(pkg_dir.join(".lpm-built")).unwrap(),
            "ok\n"
        );
        assert_eq!(
            std::fs::read_to_string(pkg_dir.join("dist/out.js")).unwrap(),
            "export const x = 1;\n"
        );
        #[cfg(unix)]
        let index_ino_after_copy_1 = {
            use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
            assert_eq!(
                std::fs::symlink_metadata(&final_dir).unwrap().ino(),
                final_dir_ino_before,
                "final_dir inode must stay identical across in-place Copy upgrade"
            );
            let meta = std::fs::symlink_metadata(pkg_dir.join("index.js")).unwrap();
            assert_eq!(meta.nlink(), 1);
            assert_ne!(
                meta.ino(),
                index_ino_before,
                "in-place Copy upgrade must replace file with an independent copy inode"
            );
            assert_ne!(meta.permissions().mode() & 0o200, 0);
            meta.ino()
        };

        // 3. Third member in the same publish epoch also requires `Copy`: must skip
        // redundant re-copy because epoch already recorded `Copy`.
        let ready_copy_2 = VirtualStoreReadyState::probe(
            &store_root,
            &store,
            false,
            lpm_common::PackageImportMethod::Copy,
            true,
        );
        let third = populate_project_link_entry(
            &store_root,
            &v2t,
            &store,
            &key_map,
            &meta_platform,
            None,
            false,
            false,
            true,
            ready_copy_2,
            false,
            &pending,
        )
        .unwrap();
        assert!(!third.freshly_populated);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            assert_eq!(
                std::fs::symlink_metadata(pkg_dir.join("index.js"))
                    .unwrap()
                    .ino(),
                index_ino_after_copy_1,
                "subsequent Copy member in the same publish epoch must skip redundant re-copy"
            );
        }

        // 4. Forced fresh restage under `Auto` must overwrite the epoch's recorded
        // `Copy` method back to `Auto`, so a subsequent `Copy` member upgrades the
        // freshly restaged files in place instead of assuming they are still `Copy`.
        let ready_auto_force = VirtualStoreReadyState::probe(
            &store_root,
            &store,
            false,
            lpm_common::PackageImportMethod::Auto,
            false,
        );
        let fourth = populate_project_link_entry(
            &store_root,
            &v2t,
            &store,
            &key_map,
            &meta_platform,
            None,
            true,
            false,
            true,
            ready_auto_force,
            false,
            &pending,
        )
        .unwrap();
        assert!(fourth.freshly_populated);
        #[cfg(unix)]
        let index_ino_after_forced_auto = {
            use std::os::unix::fs::MetadataExt as _;
            std::fs::symlink_metadata(pkg_dir.join("index.js"))
                .unwrap()
                .ino()
        };

        let ready_copy_3 = VirtualStoreReadyState::probe(
            &store_root,
            &store,
            false,
            lpm_common::PackageImportMethod::Copy,
            true,
        );
        let fifth = populate_project_link_entry(
            &store_root,
            &v2t,
            &store,
            &key_map,
            &meta_platform,
            None,
            false,
            false,
            true,
            ready_copy_3,
            false,
            &pending,
        )
        .unwrap();
        assert!(!fifth.freshly_populated);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            assert_ne!(
                std::fs::symlink_metadata(pkg_dir.join("index.js"))
                    .unwrap()
                    .ino(),
                index_ino_after_forced_auto,
                "forced Auto restage must overwrite epoch method so subsequent Copy member upgrades in place"
            );
        }

        // 5. New steady-state warm epoch: two non-tightened `Copy` members reusing
        // an existing entry must leave file inodes untouched (0 rewrites), while a
        // subsequent tightened `Copy` member still upgrades in place once.
        drop(_epoch);
        let _epoch_steady = enter_shared_store_publish_epoch(&store_root);
        #[cfg(unix)]
        let index_ino_before_steady = {
            use std::os::unix::fs::MetadataExt as _;
            std::fs::symlink_metadata(pkg_dir.join("index.js"))
                .unwrap()
                .ino()
        };
        for _ in 0..2 {
            let ready_steady = VirtualStoreReadyState::probe(
                &store_root,
                &store,
                false,
                lpm_common::PackageImportMethod::Copy,
                false,
            );
            let reused = populate_project_link_entry(
                &store_root,
                &v2t,
                &store,
                &key_map,
                &meta_platform,
                None,
                false,
                true,
                true,
                ready_steady,
                false,
                &pending,
            )
            .unwrap();
            assert!(!reused.freshly_populated);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            assert_eq!(
                std::fs::symlink_metadata(pkg_dir.join("index.js"))
                    .unwrap()
                    .ino(),
                index_ino_before_steady,
                "two non-tightened Copy members reusing a warm entry must perform zero rewrites"
            );
        }

        let ready_tightened = VirtualStoreReadyState::probe(
            &store_root,
            &store,
            false,
            lpm_common::PackageImportMethod::Copy,
            true,
        );
        let upgraded_after_steady = populate_project_link_entry(
            &store_root,
            &v2t,
            &store,
            &key_map,
            &meta_platform,
            None,
            false,
            true,
            true,
            ready_tightened,
            false,
            &pending,
        )
        .unwrap();
        assert!(!upgraded_after_steady.freshly_populated);
        #[cfg(unix)]
        let index_ino_after_steady_tighten = {
            use std::os::unix::fs::MetadataExt as _;
            let ino = std::fs::symlink_metadata(pkg_dir.join("index.js"))
                .unwrap()
                .ino();
            assert_ne!(
                ino, index_ino_before_steady,
                "tightened Copy member after unverified warm reuse must upgrade in place"
            );
            ino
        };

        let ready_tightened_2 = VirtualStoreReadyState::probe(
            &store_root,
            &store,
            false,
            lpm_common::PackageImportMethod::Copy,
            true,
        );
        let skipped_after_verify = populate_project_link_entry(
            &store_root,
            &v2t,
            &store,
            &key_map,
            &meta_platform,
            None,
            false,
            true,
            true,
            ready_tightened_2,
            false,
            &pending,
        )
        .unwrap();
        assert!(!skipped_after_verify.freshly_populated);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            assert_eq!(
                std::fs::symlink_metadata(pkg_dir.join("index.js"))
                    .unwrap()
                    .ino(),
                index_ino_after_steady_tighten,
                "subsequent tightened Copy member after copy_verified must skip redundant rewrite"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn dangling_workspace_member_symlink_is_managed_and_recorded_links_clean_up() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let app = ws.join("packages/app");
        let lib = ws.join("packages/lib");
        let user_target = dir.path().join("user-custom");
        std::fs::create_dir_all(app.join("node_modules")).unwrap();
        std::fs::create_dir_all(&lib).unwrap();
        std::fs::create_dir_all(&user_target).unwrap();
        std::fs::write(
            lib.join("package.json"),
            r#"{"name":"lib","version":"1.0.0"}"#,
        )
        .unwrap();

        // 1. In a legacy tree WITHOUT `.workspace-member-links`, a dangling symlink
        // inside the workspace root is recognized as LPM-managed, while one outside is not.
        let lib_link = app.join("node_modules/lib");
        symlink("../../lib", &lib_link).unwrap();
        std::fs::remove_dir_all(&lib).unwrap();
        assert!(is_lpm_managed_symlink(&lib_link, Some(&ws)));

        let outside_link = app.join("node_modules/outside");
        symlink("../../../../nowhere-outside", &outside_link).unwrap();
        assert!(!is_lpm_managed_symlink(&outside_link, Some(&ws)));
        std::fs::remove_file(&outside_link).unwrap();

        // 2. Recreate lib, link & record in `.workspace-member-links`. Once the record
        // exists, an unrecorded dangling symlink inside the workspace root is NOT treated
        // as LPM-managed by the legacy heuristic, while the recorded link is cleaned up.
        std::fs::create_dir_all(&lib).unwrap();
        std::fs::write(
            lib.join("package.json"),
            r#"{"name":"lib","version":"1.0.0"}"#,
        )
        .unwrap();
        let sources = [crate::v2::WorkspaceMemberBinSource {
            link_name: "lib",
            folder: &lib,
        }];
        crate::v2::link_workspace_member_bins(&app, &sources).unwrap();
        assert!(
            app.join("node_modules/.lpm/.workspace-member-links")
                .is_file()
        );
        let user_dangling = app.join("node_modules/user-dangling");
        symlink("../../missing-user-dir", &user_dangling).unwrap();
        assert!(
            !is_lpm_managed_symlink(&user_dangling, Some(&ws)),
            "unrecorded dangling symlink must not be deleted once .workspace-member-links exists"
        );
        std::fs::remove_file(&user_dangling).unwrap();

        // 3. Deleting lib and removing the last workspace member cleans up the recorded link.
        std::fs::remove_dir_all(&lib).unwrap();
        crate::v2::link_workspace_member_bins(&app, &[]).unwrap();
        assert!(std::fs::symlink_metadata(&lib_link).is_err());
        assert!(
            !app.join("node_modules/.lpm/.workspace-member-links")
                .exists()
        );

        // 4. User-replaced symlink whose target changed is preserved.
        let lib2 = ws.join("packages/lib2");
        std::fs::create_dir_all(&lib2).unwrap();
        std::fs::write(
            lib2.join("package.json"),
            r#"{"name":"lib2","version":"1.0.0"}"#,
        )
        .unwrap();
        let lib2_link = app.join("node_modules/lib2");
        symlink("../../lib2", &lib2_link).unwrap();
        crate::v2::link_workspace_member_bins(
            &app,
            &[crate::v2::WorkspaceMemberBinSource {
                link_name: "lib2",
                folder: &lib2,
            }],
        )
        .unwrap();
        std::fs::remove_file(&lib2_link).unwrap();
        symlink(&user_target, &lib2_link).unwrap();
        crate::v2::link_workspace_member_bins(&app, &[]).unwrap();
        assert!(
            std::fs::symlink_metadata(&lib2_link).is_ok(),
            "user-created symlink with changed target must be preserved"
        );
    }

    #[test]
    fn hidden_fallback_keeps_one_entry_for_names_differing_only_in_case() {
        let tmp = tempfile::tempdir().unwrap();
        let vstore = tmp.path().join("node_modules/.lpm");
        std::fs::create_dir_all(&vstore).unwrap();

        let make_target = |name: &str, version: &str, direct: bool| -> Arc<V2Target> {
            Arc::new(V2Target {
                instance_id: lpm_common::PackageInstanceId::derive(
                    name,
                    version,
                    "registry",
                    &format!("{name}@{version}"),
                ),
                target: Arc::new(LinkTarget {
                    name: name.to_string(),
                    version: version.to_string(),
                    store_path: tmp.path().join("store").join(name),
                    dependencies: Vec::new(),
                    aliases: HashMap::new(),
                    is_direct: direct,
                    root_link_names: None,
                    wrapper_id: None,
                    materialization: Materialization::CasBacked,
                    peers: Vec::new(),
                    patch_fingerprint: None,
                }),
                dependency_targets: HashMap::new(),
                peer_targets: HashMap::new(),
                source_sri: format!("sha512-{name}-{version}"),
                project_scope: None,
                project_scope_writes_beside_only: false,
                runtime_abi: None,
                script_scope: None,
                verified_object_integrity: None,
                fresh_object: None,
                warm_object_hints: None,
            })
        };

        let upper = make_target("JSONStream", "1.3.5", false);
        let lower = make_target("jsonstream", "1.0.0", false);
        let targets = vec![Arc::clone(&upper), Arc::clone(&lower)];
        let key_map = crate::v2::keymap::derive_graph_keys(
            &targets,
            &lpm_store::v2::PlatformTuple::current(),
            lpm_store::v2::LinkerModeTag::Hoisted,
            None,
        )
        .unwrap();

        for t in &targets {
            let key = key_map.get_for(t).unwrap();
            let pkg_dir = vstore
                .join(key.dir_name())
                .join("node_modules")
                .join(&t.target.name);
            std::fs::create_dir_all(&pkg_dir).unwrap();
            std::fs::write(
                pkg_dir.join("package.json"),
                format!(
                    r#"{{"name":"{}","version":"{}"}}"#,
                    t.target.name, t.target.version
                ),
            )
            .unwrap();
        }

        let entries =
            collect_hidden_fallback_entries(&vstore, &targets, &key_map, None, None, true);
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        {
            assert_eq!(
                entries.len(),
                1,
                "case-insensitive platforms must pick one deterministic hidden fallback winner: {entries:?}"
            );
            assert_eq!(
                entries[0].0, "JSONStream",
                "higher semver version (1.3.5 vs 1.0.0) must win"
            );
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            assert_eq!(
                entries.len(),
                2,
                "case-sensitive platforms keep both distinct-case hidden fallback entries: {entries:?}"
            );
        }

        let written = reconcile_hidden_fallback_node_modules(
            &vstore,
            &targets,
            &key_map,
            LinkerMode::Linked,
            false,
            true,
            None,
            None,
            true,
        )
        .expect("writing hidden fallback entries must succeed on first install");
        assert!(written >= 1);
    }

    #[test]
    fn strip_store_key_digest_requires_exact_short_hex_boundary() {
        assert_eq!(strip_store_key_digest("foo@1.0.0+01234567"), "foo@1.0.0");
        assert_eq!(
            strip_store_key_digest("foo@1.0.0+build.1+01234567"),
            "foo@1.0.0+build.1"
        );
        assert_eq!(
            strip_store_key_digest("@scope+pkg@2.0.0+fedcba98"),
            "@scope+pkg@2.0.0"
        );
        assert_eq!(
            strip_store_key_digest("foo@1.0.0+0123456789abcdef"),
            "foo@1.0.0"
        );
        assert_eq!(
            strip_store_key_digest("foo@1.0.0+build.1+0123456789abcdef"),
            "foo@1.0.0+build.1"
        );
        assert_ne!(
            strip_store_key_digest("foo@1.0.0+build.1+0123456789abcdef"),
            "foo@1.0.0"
        );
        assert_eq!(
            strip_store_key_digest("@scope+pkg@2.0.0+fedcba9876543210"),
            "@scope+pkg@2.0.0"
        );
        assert_eq!(strip_store_key_digest("foo@1.0.0+dead"), "foo@1.0.0+dead");
        assert_eq!(
            strip_store_key_digest("foo@1.0.0+0123456789ab"),
            "foo@1.0.0+0123456789ab"
        );
    }

    #[test]
    fn workspace_root_store_prune_preserves_member_owned_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let ws_root = tmp.path();
        let member_dir = ws_root.join("packages/app");
        std::fs::create_dir_all(&member_dir).unwrap();
        std::fs::write(
            ws_root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            member_dir.join("package.json"),
            r#"{"name":"app","version":"1.0.0"}"#,
        )
        .unwrap();

        let shared_vstore = project_virtual_store_root(ws_root);
        let root_key = "root-only@1.0.0+0123456789abcdef";
        let member_key = "member-only@2.0.0+fedcba9876543210";
        for key in [root_key, member_key] {
            let dir = shared_vstore.join(key).join("node_modules/pkg");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("index.js"), "module.exports = 1;\n").unwrap();
        }
        let _store_id = ensure_virtual_store_id(&shared_vstore).unwrap();

        let root_manifest = ProjectOwnershipManifest {
            schema_version: PROJECT_MANIFEST_SCHEMA_VERSION,
            layout: PROJECT_MANIFEST_LAYOUT.to_string(),
            linker_mode: "isolated".to_string(),
            strict_hoist: false,
            virtual_store_rel: Some(".".to_string()),
            root_entries: BTreeSet::from(["root-only".to_string()]),
            store_keys: BTreeSet::from([root_key.to_string()]),
            bin_shims: None,
            packages_owner: None,
        };
        root_manifest.write_atomic(ws_root).unwrap();

        let member_manifest = ProjectOwnershipManifest {
            schema_version: PROJECT_MANIFEST_SCHEMA_VERSION,
            layout: PROJECT_MANIFEST_LAYOUT.to_string(),
            linker_mode: "isolated".to_string(),
            strict_hoist: false,
            virtual_store_rel: Some("../../../../node_modules/.lpm".to_string()),
            root_entries: BTreeSet::from(["member-only".to_string()]),
            store_keys: BTreeSet::from([member_key.to_string()]),
            bin_shims: None,
            packages_owner: None,
        };
        member_manifest.write_atomic(&member_dir).unwrap();

        prune_removed_packages_from_project_store(
            ws_root,
            &["root-only"],
            &[("root-only", "1.0.0")],
            &[],
            true,
        )
        .unwrap();

        assert!(
            !shared_vstore.join(root_key).exists(),
            "root-only virtual store entry must be pruned"
        );
        assert!(
            shared_vstore.join(member_key).is_dir(),
            "member-only virtual store entry must survive workspace-root uninstall"
        );
    }

    #[cfg(unix)]
    #[test]
    fn apparent_tree_bytes_does_not_follow_cyclic_directory_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let tree = tmp.path().join("pkg");
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::write(tree.join("index.js"), b"hello").unwrap();
        std::os::unix::fs::symlink(&tree, tree.join("loop")).unwrap();

        let bytes = apparent_tree_bytes(&tree);
        assert!((5..10_000).contains(&bytes));
    }

    #[test]
    fn shared_workspace_prune_preserves_member_strict_hoist_without_root_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        let ws_root = tmp.path();
        let member_dir = ws_root.join("packages/app");
        std::fs::create_dir_all(&member_dir).unwrap();
        std::fs::write(
            ws_root.join("package.json"),
            r#"{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            member_dir.join("package.json"),
            r#"{"name":"app","version":"1.0.0"}"#,
        )
        .unwrap();

        let shared_vstore = project_virtual_store_root(ws_root);
        let removed_key = "removed-dep@1.0.0+0123456789abcdef";
        let kept_key = "kept-dep@1.0.0+fedcba9876543210";
        for (key, pkg) in [(removed_key, "removed-dep"), (kept_key, "kept-dep")] {
            let pkg_dir = shared_vstore.join(key).join("node_modules").join(pkg);
            std::fs::create_dir_all(&pkg_dir).unwrap();
            std::fs::write(
                pkg_dir.join("package.json"),
                format!(r#"{{"name":"{pkg}","version":"1.0.0"}}"#),
            )
            .unwrap();
        }

        // Workspace root has NO .manifest.json, only the member has one with strict_hoist = true.
        let member_manifest = ProjectOwnershipManifest {
            schema_version: PROJECT_MANIFEST_SCHEMA_VERSION,
            layout: PROJECT_MANIFEST_LAYOUT.to_string(),
            linker_mode: "isolated".to_string(),
            strict_hoist: true,
            virtual_store_rel: Some("../../../../node_modules/.lpm".to_string()),
            root_entries: BTreeSet::from(["removed-dep".to_string(), "kept-dep".to_string()]),
            store_keys: BTreeSet::from([removed_key.to_string(), kept_key.to_string()]),
            bin_shims: None,
            packages_owner: None,
        };
        member_manifest.write_atomic(&member_dir).unwrap();

        let (_, deferred) = update_project_store_after_uninstall(
            &member_dir,
            &["removed-dep"],
            &[("removed-dep", "1.0.0")],
            &[],
            false,
        )
        .unwrap();
        let deferred = deferred.expect("shared workspace prune should be deferred");
        finalize_shared_workspace_store_prune(
            &deferred.workspace_root,
            std::slice::from_ref(&member_dir),
            &deferred.dropped_keys,
            deferred.strict_hoist,
            false,
        )
        .unwrap();

        assert!(
            !shared_vstore.join("node_modules").join("kept-dep").exists(),
            "strict_hoist = true workspace without a root manifest must not materialize hidden fallback symlinks"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn btrfs_writer_cap_stays_active_for_cross_device_and_non_readonly_objects() {
        assert!(
            linux_materialization_uses_hardlinks(true, true, Some(42), Some(42)),
            "same-device readonly hardlink materialization uses hardlinks"
        );
        assert!(
            Store::acquire_project_populate_permit_for(
                true,
                linux_materialization_uses_hardlinks(true, true, Some(42), Some(42)),
            )
            .is_none(),
            "same-device readonly hardlinks may bypass the Btrfs writer cap"
        );

        assert!(
            !linux_materialization_uses_hardlinks(true, true, Some(42), Some(99)),
            "cross-device (cross-subvolume) materialization falls back to copy/reflink"
        );
        assert!(
            Store::acquire_project_populate_permit_for(
                true,
                linux_materialization_uses_hardlinks(true, true, Some(42), Some(99)),
            )
            .is_some(),
            "cross-device materialization must retain the Btrfs writer cap"
        );

        assert!(
            !linux_materialization_uses_hardlinks(true, true, None, Some(42)),
            "unknown source device must fail closed and retain the Btrfs writer cap"
        );
        assert!(
            !linux_materialization_uses_hardlinks(true, false, Some(42), Some(42)),
            "legacy writable objects fall back to copy/reflink and must retain the Btrfs writer cap"
        );
        assert!(
            Store::acquire_project_populate_permit_for(
                true,
                linux_materialization_uses_hardlinks(true, false, Some(42), Some(42)),
            )
            .is_some(),
            "non-readonly objects must retain the Btrfs writer cap"
        );
        assert!(
            !linux_materialization_uses_hardlinks(false, true, Some(42), Some(42)),
            "copy/reflink materialization with allow_hardlinks=false must retain the Btrfs writer cap"
        );
    }
}
