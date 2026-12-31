use lpm_workspace::{Workspace, WorkspaceError};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[derive(Default)]
pub struct WorkspaceFreshnessSnapshot {
    pub entries: Vec<(PathBuf, Vec<u8>)>,
    pub entry_offsets: Vec<(usize, usize)>,
    pub flattened: Vec<u8>,
}

impl WorkspaceFreshnessSnapshot {
    pub fn from_normalized_entries(mut entries: Vec<(PathBuf, Vec<u8>)>) -> Self {
        entries.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        entries.dedup_by(|left, right| left.0 == right.0);
        let capacity = entries.iter().fold(0usize, |total, (path, content)| {
            total
                .saturating_add(path.as_os_str().as_encoded_bytes().len())
                .saturating_add(content.len())
                .saturating_add(2)
        });
        let mut flattened = Vec::with_capacity(capacity);
        let mut entry_offsets = Vec::with_capacity(entries.len());
        for (path, content) in &entries {
            let start = flattened.len();
            flattened.extend_from_slice(path.to_string_lossy().as_bytes());
            flattened.push(0);
            flattened.extend_from_slice(content);
            flattened.push(0);
            entry_offsets.push((start, flattened.len()));
        }
        Self {
            entries,
            entry_offsets,
            flattened,
        }
    }
}

type MemberCanonicalSetSlot = Arc<std::sync::OnceLock<Arc<std::collections::HashSet<PathBuf>>>>;

#[derive(Default)]
struct CanonicalPathState {
    generation: u64,
    entries: std::collections::HashMap<PathBuf, PathBuf>,
    member_sets: Vec<(std::sync::Weak<Workspace>, MemberCanonicalSetSlot)>,
    linked_member_sets: Vec<(std::sync::Weak<Workspace>, MemberCanonicalSetSlot)>,
    memos: Vec<(std::sync::Weak<Workspace>, std::any::TypeId, Memo)>,
}

type Memo = Arc<dyn std::any::Any + Send + Sync>;

#[derive(Default)]
pub struct WorkspaceFreshnessCache {
    snapshot: Mutex<Option<Arc<WorkspaceFreshnessSnapshot>>>,
    workspace_specs: Mutex<Option<Arc<lpm_resolver::WorkspaceSpecs>>>,
    canonical_paths: Mutex<CanonicalPathState>,
    #[cfg(test)]
    canonicalize_calls: std::sync::atomic::AtomicUsize,
}

impl WorkspaceFreshnessCache {
    #[cfg(test)]
    pub fn canonicalize_call_count(&self) -> usize {
        self.canonicalize_calls
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn invalidate(&self) {
        *self
            .snapshot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        *self
            .workspace_specs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        let mut state = self
            .canonical_paths
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.generation = state.generation.wrapping_add(1);
        state.entries.clear();
        state.member_sets.clear();
        state.linked_member_sets.clear();
        state.memos.clear();
    }

    fn memoized<T, E>(
        &self,
        workspace: &Arc<Workspace>,
        build: impl FnOnce() -> Result<T, E>,
    ) -> Result<Arc<T>, E>
    where
        T: Send + Sync + 'static,
    {
        let type_id = std::any::TypeId::of::<T>();
        let stored = |state: &CanonicalPathState| {
            state
                .memos
                .iter()
                .find(|(weak, kind, _)| {
                    *kind == type_id && weak.upgrade().is_some_and(|ws| Arc::ptr_eq(&ws, workspace))
                })
                .and_then(|(_, _, memo)| Arc::clone(memo).downcast::<T>().ok())
        };
        let generation = {
            let mut state = self
                .canonical_paths
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.memos.retain(|(weak, _, _)| weak.strong_count() > 0);
            if let Some(value) = stored(&state) {
                return Ok(value);
            }
            state.generation
        };
        let value = Arc::new(build()?);
        let mut state = self
            .canonical_paths
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // A value built across an invalidation may describe the files as they
        // were before it; it serves this caller only.
        if state.generation != generation {
            return Ok(value);
        }
        if let Some(existing) = stored(&state) {
            return Ok(existing);
        }
        state.memos.push((
            Arc::downgrade(workspace),
            type_id,
            Arc::clone(&value) as Memo,
        ));
        Ok(value)
    }

    fn get_or_init(
        &self,
        build: impl FnOnce() -> WorkspaceFreshnessSnapshot,
    ) -> Arc<WorkspaceFreshnessSnapshot> {
        let mut snapshot = self
            .snapshot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(snapshot.get_or_insert_with(|| Arc::new(build())))
    }

    fn canonicalize(&self, path: &Path) -> std::io::Result<PathBuf> {
        let generation = {
            let state = self
                .canonical_paths
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(cached) = state.entries.get(path) {
                return Ok(cached.clone());
            }
            state.generation
        };
        #[cfg(test)]
        self.canonicalize_calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let canonical = path.canonicalize()?;
        let mut state = self
            .canonical_paths
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.generation == generation {
            state.entries.insert(path.to_path_buf(), canonical.clone());
        }
        Ok(canonical)
    }

    fn linked_member_dirs(
        &self,
        workspace: &Arc<Workspace>,
        build: impl FnOnce() -> std::collections::HashSet<PathBuf>,
    ) -> Arc<std::collections::HashSet<PathBuf>> {
        let slot = {
            let mut state = self
                .canonical_paths
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state
                .linked_member_sets
                .retain(|(weak, _)| weak.strong_count() > 0);
            if let Some((_, existing)) = state
                .linked_member_sets
                .iter()
                .find(|(weak, _)| weak.upgrade().is_some_and(|ws| Arc::ptr_eq(&ws, workspace)))
            {
                Arc::clone(existing)
            } else {
                let slot = Arc::new(std::sync::OnceLock::new());
                state
                    .linked_member_sets
                    .push((Arc::downgrade(workspace), Arc::clone(&slot)));
                slot
            }
        };
        Arc::clone(slot.get_or_init(|| Arc::new(build())))
    }

    fn canonical_member_paths(
        &self,
        workspace: &Arc<Workspace>,
    ) -> Arc<std::collections::HashSet<PathBuf>> {
        let slot = {
            let mut state = self
                .canonical_paths
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state
                .member_sets
                .retain(|(weak, _)| weak.strong_count() > 0);
            if let Some((_, existing)) = state
                .member_sets
                .iter()
                .find(|(weak, _)| weak.upgrade().is_some_and(|ws| Arc::ptr_eq(&ws, workspace)))
            {
                Arc::clone(existing)
            } else {
                let slot = Arc::new(std::sync::OnceLock::new());
                state
                    .member_sets
                    .push((Arc::downgrade(workspace), Arc::clone(&slot)));
                slot
            }
        };
        Arc::clone(slot.get_or_init(|| {
            let mut paths = std::collections::HashSet::with_capacity(workspace.members.len());
            for member in &workspace.members {
                paths.insert(
                    self.canonicalize(&member.path)
                        .unwrap_or_else(|_| member.path.clone()),
                );
            }
            Arc::new(paths)
        }))
    }
}

pub fn canonicalize_cached(path: &Path) -> std::io::Result<PathBuf> {
    match ACTIVE_WORKSPACE.try_with(|context| Arc::clone(&context.freshness_cache)) {
        Ok(cache) => cache.canonicalize(path),
        Err(_) => path.canonicalize(),
    }
}

pub fn canonicalize_or_original(path: &Path) -> PathBuf {
    canonicalize_cached(path).unwrap_or_else(|_| path.to_path_buf())
}

/// The canonical folders of the projects of `workspace` installs link,
/// built by `build` once per workspace an install scope sees, so a
/// recursive install builds them once for all its targets.
pub fn linked_member_dirs(
    workspace: &Arc<Workspace>,
    build: impl FnOnce() -> std::collections::HashSet<PathBuf>,
) -> Arc<std::collections::HashSet<PathBuf>> {
    match ACTIVE_WORKSPACE.try_with(|context| Arc::clone(&context.freshness_cache)) {
        Ok(cache) => cache.linked_member_dirs(workspace, build),
        Err(_) => Arc::new(build()),
    }
}

/// `build`'s value for `workspace`, built once per workspace an install
/// scope sees (until its cache is invalidated); outside a scope, built each
/// time. A failed build isn't kept.
pub fn memoized<T, E>(
    workspace: &Arc<Workspace>,
    build: impl FnOnce() -> Result<T, E>,
) -> Result<Arc<T>, E>
where
    T: Send + Sync + 'static,
{
    match ACTIVE_WORKSPACE.try_with(|context| Arc::clone(&context.freshness_cache)) {
        Ok(cache) => cache.memoized(workspace, build),
        Err(_) => build().map(Arc::new),
    }
}

struct ActiveWorkspaceContext {
    workspace: Option<Arc<Workspace>>,
    scope_root: PathBuf,
    freshness_cache: Arc<WorkspaceFreshnessCache>,
}

tokio::task_local! {
    static ACTIVE_WORKSPACE: ActiveWorkspaceContext;
    static ACTIVE_ROOT_PROVIDER_FINGERPRINT: Option<Arc<crate::install::workspace_resolution::RootProviderFingerprintSource>>;
}

pub(crate) async fn scope<F>(
    workspace: Arc<Workspace>,
    root_provider_fingerprint: Option<
        Arc<crate::install::workspace_resolution::RootProviderFingerprintSource>,
    >,
    freshness_cache: Arc<WorkspaceFreshnessCache>,
    future: F,
) -> F::Output
where
    F: Future,
{
    let scope_root = workspace.root.clone();
    ACTIVE_WORKSPACE
        .scope(
            ActiveWorkspaceContext {
                workspace: Some(workspace),
                scope_root,
                freshness_cache,
            },
            ACTIVE_ROOT_PROVIDER_FINGERPRINT.scope(root_provider_fingerprint, future),
        )
        .await
}

pub async fn scope_discovery<F>(
    start_dir: &Path,
    workspace: Option<Arc<Workspace>>,
    future: F,
) -> F::Output
where
    F: Future,
{
    let scope_root = workspace.as_ref().map_or_else(
        || start_dir.to_path_buf(),
        |workspace| workspace.root.clone(),
    );
    let freshness_cache = Arc::new(WorkspaceFreshnessCache::default());
    ACTIVE_WORKSPACE
        .scope(
            ActiveWorkspaceContext {
                workspace,
                scope_root,
                freshness_cache,
            },
            ACTIVE_ROOT_PROVIDER_FINGERPRINT.scope(None, future),
        )
        .await
}

/// Snapshot of the current task's active workspace discovery scope, suitable
/// for forwarding into `tokio::spawn` or `tokio::task::spawn_blocking`.
#[derive(Clone)]
pub struct CapturedWorkspaceScope {
    workspace: Option<Arc<Workspace>>,
    scope_root: PathBuf,
    freshness_cache: Arc<WorkspaceFreshnessCache>,
}

/// Capture the active workspace discovery scope on the current task, if any.
pub fn capture_scope() -> Option<CapturedWorkspaceScope> {
    ACTIVE_WORKSPACE
        .try_with(|context| CapturedWorkspaceScope {
            workspace: context.workspace.as_ref().map(Arc::clone),
            scope_root: context.scope_root.clone(),
            freshness_cache: Arc::clone(&context.freshness_cache),
        })
        .ok()
}

/// Run an async future inside an optional previously captured discovery scope.
pub async fn scope_captured<F>(captured: Option<CapturedWorkspaceScope>, future: F) -> F::Output
where
    F: Future,
{
    match captured {
        Some(scope) => {
            ACTIVE_WORKSPACE
                .scope(
                    ActiveWorkspaceContext {
                        workspace: scope.workspace,
                        scope_root: scope.scope_root,
                        freshness_cache: scope.freshness_cache,
                    },
                    ACTIVE_ROOT_PROVIDER_FINGERPRINT.scope(None, future),
                )
                .await
        }
        None => future.await,
    }
}

/// Run a synchronous closure inside an optional previously captured discovery scope.
pub fn run_in_captured_scope<R>(
    captured: Option<CapturedWorkspaceScope>,
    f: impl FnOnce() -> R,
) -> R {
    match captured {
        Some(scope) => ACTIVE_WORKSPACE.sync_scope(
            ActiveWorkspaceContext {
                workspace: scope.workspace,
                scope_root: scope.scope_root,
                freshness_cache: scope.freshness_cache,
            },
            || ACTIVE_ROOT_PROVIDER_FINGERPRINT.sync_scope(None, f),
        ),
        None => f(),
    }
}

/// Run `f` in a discovery scope of `workspace` that keeps what it learns in
/// `freshness_cache`, as [`scope`] runs a future.
pub fn with_discovery<R>(
    workspace: Arc<Workspace>,
    freshness_cache: Arc<WorkspaceFreshnessCache>,
    f: impl FnOnce() -> R,
) -> R {
    let scope_root = workspace.root.clone();
    ACTIVE_WORKSPACE.sync_scope(
        ActiveWorkspaceContext {
            workspace: Some(workspace),
            scope_root,
            freshness_cache,
        },
        || ACTIVE_ROOT_PROVIDER_FINGERPRINT.sync_scope(None, f),
    )
}

/// Run `f` in a discovery scope of `workspace`, reusing the current task's
/// `WorkspaceFreshnessCache` when it already scopes the same `Arc<Workspace>`.
pub fn with_discovery_reusing_active<R>(workspace: Arc<Workspace>, f: impl FnOnce() -> R) -> R {
    let same_active = ACTIVE_WORKSPACE
        .try_with(|context| {
            context
                .workspace
                .as_ref()
                .is_some_and(|active| Arc::ptr_eq(active, &workspace))
        })
        .unwrap_or(false);
    if same_active {
        return f();
    }
    with_discovery(workspace, Arc::new(WorkspaceFreshnessCache::default()), f)
}

pub fn workspace_freshness_snapshot(
    start_dir: &Path,
    build: impl FnOnce() -> WorkspaceFreshnessSnapshot,
) -> Arc<WorkspaceFreshnessSnapshot> {
    if active_workspace(start_dir).is_none() {
        return Arc::new(build());
    }
    match ACTIVE_WORKSPACE.try_with(|context| Arc::clone(&context.freshness_cache)) {
        Ok(cache) => cache.get_or_init(build),
        Err(_) => Arc::new(build()),
    }
}

/// The registry version specs of the workspace `start_dir` is in, built
/// once per scoped workspace and again after [`WorkspaceFreshnessCache::invalidate`].
pub fn workspace_specs(
    start_dir: &Path,
    build: impl FnOnce() -> lpm_resolver::WorkspaceSpecs,
) -> Arc<lpm_resolver::WorkspaceSpecs> {
    if active_workspace(start_dir).is_none() {
        return Arc::new(build());
    }
    match ACTIVE_WORKSPACE.try_with(|context| Arc::clone(&context.freshness_cache)) {
        Ok(cache) => Arc::clone(
            cache
                .workspace_specs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get_or_insert_with(|| Arc::new(build())),
        ),
        Err(_) => Arc::new(build()),
    }
}

pub fn discover_workspace(start_dir: &Path) -> Result<Option<Arc<Workspace>>, WorkspaceError> {
    if let Ok(cached) = ACTIVE_WORKSPACE.try_with(|context| {
        start_dir
            .starts_with(&context.scope_root)
            .then(|| context.workspace.clone())
    }) && let Some(cached) = cached
    {
        return Ok(cached);
    }

    #[cfg(test)]
    UNSCOPED_DISCOVERIES.with(|count| count.set(count.get() + 1));
    lpm_workspace::discover_workspace(start_dir).map(|workspace| workspace.map(Arc::new))
}

#[cfg(test)]
thread_local! {
    static UNSCOPED_DISCOVERIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many times this thread discovered a workspace from disk outside a
/// discovery scope.
#[cfg(test)]
pub fn unscoped_discoveries() -> usize {
    UNSCOPED_DISCOVERIES.with(std::cell::Cell::get)
}

pub fn active_workspace(start_dir: &Path) -> Option<Arc<Workspace>> {
    ACTIVE_WORKSPACE
        .try_with(|context| {
            start_dir
                .starts_with(&context.scope_root)
                .then(|| context.workspace.clone())
                .flatten()
        })
        .ok()
        .flatten()
}

/// Return the active scoped workspace if `project_dir` is an exact declared
/// member (O(1) lookup against the pre-canonicalized member set).
pub fn active_workspace_for_declared_member(project_dir: &Path) -> Option<Arc<Workspace>> {
    ACTIVE_WORKSPACE
        .try_with(|context| {
            let workspace = context.workspace.as_ref()?;
            let canonical = canonicalize_or_original(project_dir);
            let member_paths = context.freshness_cache.canonical_member_paths(workspace);
            member_paths
                .contains(&canonical)
                .then(|| Arc::clone(workspace))
        })
        .ok()
        .flatten()
}

/// Return `(workspace_detected, distinct_declared_workspace)` in O(1) when an
/// active discovery scope covers `project_dir`, or `None` outside a scope.
pub fn active_workspace_linker_context(
    project_dir: &Path,
) -> Option<(bool, Option<Arc<Workspace>>)> {
    ACTIVE_WORKSPACE
        .try_with(|context| {
            if !project_dir.starts_with(&context.scope_root) {
                return None;
            }
            let Some(workspace) = context.workspace.as_ref() else {
                return Some((false, None));
            };
            let canonical_target = canonicalize_or_original(project_dir);
            let canonical_root = canonicalize_or_original(&workspace.root);
            if canonical_target == canonical_root {
                return Some((true, None));
            }
            let is_declared = context
                .freshness_cache
                .canonical_member_paths(workspace)
                .contains(&canonical_target);
            Some((true, is_declared.then(|| Arc::clone(workspace))))
        })
        .ok()
        .flatten()
}

pub struct ProjectWorkspace {
    pub root: PathBuf,
    pub declared: bool,
}

/// A publish folder inside a member uses the workspace transaction but
/// keeps its own lockfile. Only an exact member or the root shares both.
pub fn find_project_workspace(
    project_dir: &Path,
) -> Result<Option<ProjectWorkspace>, WorkspaceError> {
    if let Ok(Some(cached)) = ACTIVE_WORKSPACE.try_with(|context| {
        project_dir.starts_with(&context.scope_root).then(|| {
            context
                .workspace
                .as_ref()
                .map(|workspace| ProjectWorkspace {
                    root: workspace.root.clone(),
                    declared: workspace.root == project_dir
                        || context
                            .freshness_cache
                            .canonical_member_paths(workspace)
                            .contains(&canonicalize_or_original(project_dir)),
                })
        })
    }) {
        return Ok(cached);
    }
    Ok(
        lpm_workspace::find_workspace_location(project_dir)?.map(|location| ProjectWorkspace {
            declared: location.root == project_dir || location.member == Some(project_dir),
            root: location.root,
        }),
    )
}

pub fn find_workspace_root(start_dir: &Path) -> Result<Option<PathBuf>, WorkspaceError> {
    if let Ok(cached) = ACTIVE_WORKSPACE.try_with(|context| {
        start_dir
            .starts_with(&context.scope_root)
            .then(|| context.workspace.as_ref().map(|ws| ws.root.clone()))
    }) && let Some(cached) = cached
    {
        return Ok(cached);
    }
    lpm_workspace::find_workspace_root(start_dir)
}

pub fn find_workspace_root_package(
    start_dir: &Path,
) -> Result<Option<(PathBuf, lpm_workspace::PackageJson)>, WorkspaceError> {
    if let Ok(Some(cached)) = ACTIVE_WORKSPACE.try_with(|context| {
        if let Some(workspace) = &context.workspace {
            if start_dir == workspace.root {
                return Some(Some((
                    workspace.root.clone(),
                    workspace.root_package.clone(),
                )));
            }
            let canonical = canonicalize_or_original(start_dir);
            if canonical == canonicalize_or_original(&workspace.root)
                || context
                    .freshness_cache
                    .canonical_member_paths(workspace)
                    .contains(&canonical)
            {
                return Some(Some((
                    workspace.root.clone(),
                    workspace.root_package.clone(),
                )));
            }
            None
        } else if start_dir == context.scope_root {
            Some(None)
        } else {
            None
        }
    }) {
        return Ok(cached);
    }
    lpm_workspace::find_workspace_root_package(start_dir)
}

/// Workspace root patch state for a declared non-root workspace member.
/// Avoids cloning `PackageJson` when an active discovery scope is present.
pub enum DeclaredMemberRootPatches {
    Scoped(Arc<Workspace>),
    Standalone(PathBuf, Box<lpm_workspace::PackageJson>),
}

impl DeclaredMemberRootPatches {
    pub fn root_dir(&self) -> &Path {
        match self {
            Self::Scoped(ws) => ws.root.as_path(),
            Self::Standalone(root, _) => root.as_path(),
        }
    }

    pub fn root_patches(
        &self,
    ) -> &std::collections::HashMap<String, lpm_workspace::PatchedDependencyEntry> {
        static EMPTY: std::sync::OnceLock<
            std::collections::HashMap<String, lpm_workspace::PatchedDependencyEntry>,
        > = std::sync::OnceLock::new();
        let pkg = match self {
            Self::Scoped(ws) => &ws.root_package,
            Self::Standalone(_, pkg) => pkg.as_ref(),
        };
        pkg.lpm.as_ref().map_or_else(
            || EMPTY.get_or_init(std::collections::HashMap::new),
            |lpm| &lpm.patched_dependencies,
        )
    }
}

/// Return workspace root patch info only if `project_dir` is an exact declared
/// non-root workspace member AND the workspace root declares non-empty
/// `lpm.patchedDependencies`. Zero `PackageJson` clones inside an active scope,
/// and never falls through to disk when an active scope already knows there is
/// no workspace.
pub fn find_declared_member_workspace_with_root_patches(
    project_dir: &Path,
) -> Option<DeclaredMemberRootPatches> {
    if let Ok(Some(scoped_answer)) = ACTIVE_WORKSPACE.try_with(|context| {
        if !project_dir.starts_with(&context.scope_root) {
            return None;
        }
        let Some(workspace) = context.workspace.as_ref() else {
            return Some(None);
        };
        if workspace.root == project_dir {
            return Some(None);
        }
        if workspace
            .root_package
            .lpm
            .as_ref()
            .is_none_or(|lpm| lpm.patched_dependencies.is_empty())
        {
            return Some(None);
        }
        let canonical = canonicalize_or_original(project_dir);
        let is_declared = context
            .freshness_cache
            .canonical_member_paths(workspace)
            .contains(&canonical);
        Some(is_declared.then(|| DeclaredMemberRootPatches::Scoped(Arc::clone(workspace))))
    }) {
        return scoped_answer;
    }
    let (location, root_pkg) =
        lpm_workspace::find_workspace_location_with_package(project_dir).ok()??;
    if location.root != project_dir
        && location.member == Some(project_dir)
        && location.undeclared_project.is_none()
        && root_pkg
            .lpm
            .as_ref()
            .is_some_and(|lpm| !lpm.patched_dependencies.is_empty())
    {
        Some(DeclaredMemberRootPatches::Standalone(
            location.root,
            Box::new(root_pkg),
        ))
    } else {
        None
    }
}

pub fn read_workspace_root_package(
    root: &Path,
) -> Result<lpm_workspace::PackageJson, WorkspaceError> {
    if let Some(workspace) = active_workspace(root)
        && workspace.root == root
    {
        return Ok(workspace.root_package.clone());
    }
    lpm_workspace::read_workspace_root_package(root)
}

pub(crate) fn root_provider_fingerprint_source_for_member(
    start_dir: &Path,
) -> Option<Arc<crate::install::workspace_resolution::RootProviderFingerprintSource>> {
    let workspace = active_workspace(start_dir)?;
    if start_dir == workspace.root {
        return None;
    }
    ACTIVE_ROOT_PROVIDER_FINGERPRINT
        .try_with(Clone::clone)
        .ok()
        .flatten()
}

pub fn root_provider_fingerprint_for_locked_member(
    start_dir: &Path,
    locked_fingerprint: Option<&str>,
) -> Option<Arc<str>> {
    let locked = locked_fingerprint?;
    Some(root_provider_fingerprint_source_for_member(start_dir)?.fingerprint_matching(Some(locked)))
}

pub fn refresh_target(workspace: &mut Workspace, target_dir: &Path) -> Result<(), WorkspaceError> {
    if target_dir == workspace.root {
        workspace.root_package = lpm_workspace::read_workspace_root_package(target_dir)?;
    } else if let Some(member) = workspace
        .members
        .iter_mut()
        .find(|member| member.path == target_dir)
    {
        member.package = lpm_workspace::read_package_json(&target_dir.join("package.json"))?;
    }

    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn refresh_target_root_reloads_manifest_without_following_workspace_symlink_cycles() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(
            directory.path().join("package.json"),
            r#"{"name":"root","private":true}"#,
        )
        .unwrap();
        std::fs::write(
            directory.path().join("pnpm-workspace.yaml"),
            "packages:\n  - 'playground/**'\n",
        )
        .unwrap();
        let member = directory.path().join("playground/alias");
        std::fs::create_dir_all(member.join("node_modules/@vitejs")).unwrap();
        std::fs::create_dir_all(member.join("__tests__")).unwrap();
        std::fs::write(
            member.join("package.json"),
            r#"{"name":"@vitejs/test-alias","private":true,"version":"0.0.0"}"#,
        )
        .unwrap();
        let mut workspace = lpm_workspace::discover_workspace(directory.path())
            .unwrap()
            .unwrap();
        std::os::unix::fs::symlink(
            member.canonicalize().unwrap(),
            member.join("node_modules/@vitejs/test-alias"),
        )
        .unwrap();
        std::fs::write(
            directory.path().join("package.json"),
            r#"{"name":"refreshed-root","private":true}"#,
        )
        .unwrap();

        refresh_target(&mut workspace, directory.path()).unwrap();

        assert_eq!(
            workspace.root_package.name.as_deref(),
            Some("refreshed-root")
        );
    }

    #[tokio::test]
    async fn recursive_targets_reuse_one_workspace_freshness_snapshot() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(
            directory.path().join("package.json"),
            r#"{"name":"root","private":true}"#,
        )
        .unwrap();
        let workspace = Arc::new(Workspace {
            root: directory.path().to_path_buf(),
            root_package: lpm_workspace::PackageJson::default(),
            members: Vec::new(),
            skipped_member_symlinks: Vec::new(),
        });
        let cache = Arc::new(WorkspaceFreshnessCache::default());
        let builds = AtomicUsize::new(0);

        scope(workspace, None, cache, async {
            let first = workspace_freshness_snapshot(directory.path(), || {
                builds.fetch_add(1, Ordering::SeqCst);
                WorkspaceFreshnessSnapshot::from_normalized_entries(vec![(
                    directory.path().to_path_buf(),
                    b"first".to_vec(),
                )])
            });
            let second = workspace_freshness_snapshot(directory.path(), || {
                builds.fetch_add(1, Ordering::SeqCst);
                WorkspaceFreshnessSnapshot::default()
            });

            assert!(Arc::ptr_eq(&first, &second));
            assert_eq!(builds.load(Ordering::SeqCst), 1);
        })
        .await;
    }

    #[tokio::test]
    async fn lifecycle_invalidation_refreshes_workspace_freshness_snapshot() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(
            directory.path().join("package.json"),
            r#"{"name":"root","private":true}"#,
        )
        .unwrap();
        let workspace = Arc::new(Workspace {
            root: directory.path().to_path_buf(),
            root_package: lpm_workspace::PackageJson::default(),
            members: Vec::new(),
            skipped_member_symlinks: Vec::new(),
        });
        let cache = Arc::new(WorkspaceFreshnessCache::default());
        let scoped_cache = Arc::clone(&cache);

        scope(workspace, None, cache, async {
            let first =
                workspace_freshness_snapshot(directory.path(), WorkspaceFreshnessSnapshot::default);
            scoped_cache.invalidate();
            let second =
                workspace_freshness_snapshot(directory.path(), WorkspaceFreshnessSnapshot::default);

            assert!(!Arc::ptr_eq(&first, &second));
        })
        .await;
    }

    fn empty_workspace(root: &Path) -> Arc<Workspace> {
        Arc::new(Workspace {
            root: root.to_path_buf(),
            root_package: lpm_workspace::PackageJson::default(),
            members: Vec::new(),
            skipped_member_symlinks: Vec::new(),
        })
    }

    #[test]
    fn a_memo_built_across_an_invalidation_is_not_kept() {
        let directory = tempfile::tempdir().unwrap();
        let workspace = empty_workspace(directory.path());
        let cache = WorkspaceFreshnessCache::default();

        let stale = cache
            .memoized(&workspace, || {
                cache.invalidate();
                Ok::<_, ()>(1_u32)
            })
            .unwrap();
        let fresh = cache.memoized(&workspace, || Ok::<_, ()>(2_u32)).unwrap();

        assert_eq!((*stale, *fresh), (1, 2));
    }

    #[test]
    fn a_memo_stored_while_another_was_built_is_the_one_returned() {
        let directory = tempfile::tempdir().unwrap();
        let workspace = empty_workspace(directory.path());
        let cache = WorkspaceFreshnessCache::default();

        let built = cache
            .memoized(&workspace, || {
                cache.memoized(&workspace, || Ok::<_, ()>(1_u32)).unwrap();
                Ok::<_, ()>(2_u32)
            })
            .unwrap();
        let later = cache.memoized(&workspace, || Ok::<_, ()>(3_u32)).unwrap();

        assert_eq!((*built, *later), (1, 1));
        assert_eq!(cache.canonical_paths.lock().unwrap().memos.len(), 1);
    }

    #[tokio::test]
    async fn scoped_absence_is_reused_after_workspace_files_appear() {
        let directory = tempfile::tempdir().unwrap();

        scope_discovery(directory.path(), None, async {
            std::fs::write(
                directory.path().join("package.json"),
                r#"{"name":"root","private":true}"#,
            )
            .unwrap();
            std::fs::write(
                directory.path().join("pnpm-workspace.yaml"),
                "packages:\n  - 'packages/*'\n",
            )
            .unwrap();

            assert!(discover_workspace(directory.path()).unwrap().is_none());
            assert!(find_project_workspace(directory.path()).unwrap().is_none());
        })
        .await;

        assert!(discover_workspace(directory.path()).unwrap().is_some());
    }

    #[cfg(unix)]
    #[test]
    fn canonical_path_cache_clears_on_invalidation_and_reflects_retargeted_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let target_a = dir.path().join("target-a");
        let target_b = dir.path().join("target-b");
        std::fs::create_dir_all(&target_a).unwrap();
        std::fs::create_dir_all(&target_b).unwrap();
        let link = dir.path().join("current");
        std::os::unix::fs::symlink(&target_a, &link).unwrap();

        let cache = WorkspaceFreshnessCache::default();
        assert_eq!(
            cache.canonicalize(&link).unwrap(),
            target_a.canonicalize().unwrap()
        );

        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&target_b, &link).unwrap();
        cache.invalidate();
        assert_eq!(
            cache.canonicalize(&link).unwrap(),
            target_b.canonicalize().unwrap()
        );
    }

    #[tokio::test]
    async fn scope_reuses_shared_canonical_member_index_in_linear_canonicalizations() {
        let root = tempfile::tempdir().unwrap();
        let mut members = Vec::new();
        for idx in 0..8 {
            let member_path = root.path().join(format!("packages/pkg-{idx}"));
            std::fs::create_dir_all(&member_path).unwrap();
            members.push(lpm_workspace::WorkspaceMember {
                path: member_path,
                package: lpm_workspace::PackageJson {
                    name: Some(format!("pkg-{idx}")),
                    version: Some("1.0.0".to_string()),
                    ..lpm_workspace::PackageJson::default()
                },
            });
        }
        let workspace = Arc::new(Workspace {
            root: root.path().to_path_buf(),
            root_package: lpm_workspace::PackageJson::default(),
            members,
            skipped_member_symlinks: Vec::new(),
        });
        let cache = Arc::new(WorkspaceFreshnessCache::default());

        let first_set = scope(Arc::clone(&workspace), None, Arc::clone(&cache), async {
            ACTIVE_WORKSPACE.with(|ctx| {
                ctx.freshness_cache
                    .canonical_member_paths(ctx.workspace.as_ref().unwrap())
            })
        })
        .await;
        for _ in 0..7 {
            let next_set = scope(Arc::clone(&workspace), None, Arc::clone(&cache), async {
                ACTIVE_WORKSPACE.with(|ctx| {
                    ctx.freshness_cache
                        .canonical_member_paths(ctx.workspace.as_ref().unwrap())
                })
            })
            .await;
            assert!(
                Arc::ptr_eq(&first_set, &next_set),
                "repeated scopes with the same workspace snapshot must share one canonical member set"
            );
        }
        assert_eq!(
            cache.canonicalize_calls.load(Ordering::Relaxed),
            8,
            "entering scope N times must canonicalize each member once (O(N), not O(N^2))"
        );

        // Invalidation must drop the cached member set so `active_workspace_for_declared_member`
        // observes newly canonicalized paths instead of a stale scope-entry snapshot.
        cache.invalidate();
        let rebuilt = scope(Arc::clone(&workspace), None, Arc::clone(&cache), async {
            assert!(active_workspace_for_declared_member(&workspace.members[0].path).is_some());
            ACTIVE_WORKSPACE.with(|ctx| {
                ctx.freshness_cache
                    .canonical_member_paths(ctx.workspace.as_ref().unwrap())
            })
        })
        .await;
        assert!(
            !Arc::ptr_eq(&first_set, &rebuilt),
            "invalidate() must force rebuilding the canonical member set"
        );
    }

    #[tokio::test]
    async fn find_workspace_root_package_uses_scoped_cache_and_falls_back_for_excluded_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let member_dir = dir.path().join("packages/app");
        let excluded_dir = dir.path().join("standalone");
        std::fs::create_dir_all(&member_dir).unwrap();
        std::fs::create_dir_all(&excluded_dir).unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"disk-root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            member_dir.join("package.json"),
            r#"{"name":"app","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            excluded_dir.join("package.json"),
            r#"{"name":"standalone","version":"1.0.0"}"#,
        )
        .unwrap();

        let workspace = Arc::new(Workspace {
            root: dir.path().to_path_buf(),
            root_package: lpm_workspace::PackageJson {
                name: Some("cached-root".to_string()),
                ..lpm_workspace::PackageJson::default()
            },
            members: vec![lpm_workspace::WorkspaceMember {
                path: member_dir.clone(),
                package: lpm_workspace::PackageJson {
                    name: Some("app".to_string()),
                    version: Some("1.0.0".to_string()),
                    ..lpm_workspace::PackageJson::default()
                },
            }],
            skipped_member_symlinks: Vec::new(),
        });
        let cache = Arc::new(WorkspaceFreshnessCache::default());

        scope(workspace, None, cache, async {
            assert!(find_project_workspace(dir.path()).unwrap().unwrap().declared);
            assert!(find_project_workspace(&member_dir).unwrap().unwrap().declared);
            assert!(!find_project_workspace(&excluded_dir).unwrap().unwrap().declared);
            let (root_dir, root_pkg) = find_workspace_root_package(dir.path()).unwrap().unwrap();
            assert_eq!(root_dir, dir.path());
            assert_eq!(root_pkg.name.as_deref(), Some("cached-root"));

            let (member_root, member_root_pkg) =
                find_workspace_root_package(&member_dir).unwrap().unwrap();
            assert_eq!(member_root, dir.path());
            assert_eq!(member_root_pkg.name.as_deref(), Some("cached-root"));

            assert!(
                find_workspace_root_package(&excluded_dir)
                    .unwrap()
                    .is_none(),
                "excluded subdirectory must fall back to disk discovery instead of falsely matching the workspace"
            );
        })
        .await;
    }

    #[test]
    fn with_discovery_reusing_active_shares_memoized_cache_across_nested_calls() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = Arc::new(Workspace {
            root: dir.path().to_path_buf(),
            root_package: lpm_workspace::PackageJson::default(),
            members: Vec::new(),
            skipped_member_symlinks: Vec::new(),
        });
        let builds = std::sync::atomic::AtomicUsize::new(0);
        with_discovery_reusing_active(Arc::clone(&workspace), || {
            let outer = memoized(&workspace, || {
                Ok::<usize, std::convert::Infallible>(
                    builds.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1,
                )
            })
            .unwrap();
            let inner = with_discovery_reusing_active(Arc::clone(&workspace), || {
                memoized(&workspace, || {
                    Ok::<usize, std::convert::Infallible>(
                        builds.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1,
                    )
                })
                .unwrap()
            });
            assert!(Arc::ptr_eq(&outer, &inner));
            assert_eq!(*inner, 1);
        });
        assert_eq!(builds.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}
