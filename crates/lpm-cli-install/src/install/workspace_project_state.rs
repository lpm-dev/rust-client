use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

static NEXT_TRANSACTION_ID: AtomicU64 = AtomicU64::new(0);

const ROLLBACK_DIR_PREFIX: &str = ".workspace-install-rollback-";

const PROJECT_STATE_FILES: &[&str] = &[
    ".gitignore",
    ".lpm/install-hash",
    ".lpm/hoisted-v2.json",
    ".lpm/hoisted-v2.id",
    ".lpm/install-omit-state.json",
    ".lpm/overrides-state.json",
    ".lpm/patch-state.json",
    ".lpm/trust-snapshot.json",
    ".lpm/build-state.json",
    ".lpm/has-local-sources",
];

pub(super) struct WorkspaceProjectStateCoordinator {
    transactions: Box<[std::sync::Mutex<Option<WorkspaceProjectStateTransaction>>]>,
}

impl WorkspaceProjectStateCoordinator {
    pub(super) fn new(target_count: usize) -> Self {
        Self {
            transactions: (0..target_count)
                .map(|_| std::sync::Mutex::new(None))
                .collect(),
        }
    }

    /// Begin a rollback transaction for target `index` directly without
    /// entering a per-target task-local scope.
    pub(super) fn enter_target(&self, index: usize, project_dir: &Path) -> std::io::Result<()> {
        let mut slot = self.transactions[index]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if slot.is_some() {
            return Ok(());
        }
        let transaction = WorkspaceProjectStateTransaction::begin(project_dir)?;
        *slot = Some(transaction);
        Ok(())
    }

    /// Whether any target began changing its project state, which an
    /// install that finds its project up to date never does.
    pub(super) fn any_target_changed(&self) -> bool {
        self.transactions.iter().any(|transaction| {
            transaction
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_some()
        })
    }

    pub(super) fn commit(&self) {
        for transaction in &self.transactions {
            if let Some(transaction) = transaction
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
            {
                transaction.commit();
            }
        }
    }

    pub(super) fn rollback(&self) -> Vec<String> {
        let mut errors = Vec::new();
        for transaction in self.transactions.iter().rev() {
            if let Some(transaction) = transaction
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
            {
                errors.extend(transaction.rollback());
            }
        }
        errors
    }
}

struct WorkspaceProjectStateTask {
    coordinator: Arc<WorkspaceProjectStateCoordinator>,
    index: usize,
    entered: AtomicBool,
}

impl WorkspaceProjectStateTask {
    fn enter(&self, project_dir: &Path) -> std::io::Result<()> {
        if self.entered.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let transaction = WorkspaceProjectStateTransaction::begin(project_dir)?;
        *self.coordinator.transactions[self.index]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(transaction);
        Ok(())
    }
}

tokio::task_local! {
    static ACTIVE_TASK: WorkspaceProjectStateTask;
}

pub(super) async fn scope<F>(
    coordinator: Arc<WorkspaceProjectStateCoordinator>,
    index: usize,
    future: F,
) -> F::Output
where
    F: Future,
{
    ACTIVE_TASK
        .scope(
            WorkspaceProjectStateTask {
                coordinator,
                index,
                entered: AtomicBool::new(false),
            },
            future,
        )
        .await
}

pub(super) fn enter(project_dir: &Path) -> std::io::Result<()> {
    ACTIVE_TASK
        .try_with(|task| task.enter(project_dir))
        .unwrap_or(Ok(()))
}

pub(super) struct WorkspaceProjectStateTransaction {
    project_dir: PathBuf,
    backup_root: Option<PathBuf>,
    moved_paths: Vec<MovedPath>,
    /// Individual LPM-owned / foreign entries moved out of `node_modules/` into
    /// rollback backup while preserving `<project>/node_modules/.lpm/` and any
    /// unknown user-owned directories in place. Each `(original, backup)` pair is
    /// recorded immediately after rename succeeds so a mid-backup error restores
    /// everything already moved.
    moved_nm_entries: Vec<(PathBuf, PathBuf)>,
    /// Pre-existing top-level and scoped entries inside `node_modules/` that
    /// were intentionally preserved (user-owned directories, external symlinks)
    /// so rollback removes any newly added entries without touching user files.
    preserved_nm_entries: std::collections::HashSet<PathBuf>,
    nm_existed_before: bool,
    dot_lpm_nm_existed_before: bool,
    backup_completed: bool,
    file_snapshots: Vec<FileSnapshot>,
    /// Snapshot of `node_modules/.lpm/.manifest.json` captured ONLY when both
    /// `node_modules` and `node_modules/.lpm` were verified real non-symlink
    /// directories at transaction start.
    manifest_snapshot: Option<Option<Vec<u8>>>,
    dot_lpm_existed: bool,
    finalized: bool,
}

struct MovedPath {
    original: PathBuf,
    backup: Option<PathBuf>,
    existed: bool,
}

struct FileSnapshot {
    path: PathBuf,
    original: Option<Vec<u8>>,
}

impl WorkspaceProjectStateTransaction {
    pub(super) fn begin(project_dir: &Path) -> std::io::Result<Self> {
        let dot_lpm = project_dir.join(".lpm");
        let dot_lpm_existed = match dot_lpm.symlink_metadata() {
            Ok(metadata) if metadata.is_dir() && !lpm_common::is_symlink_or_junction(&metadata) => {
                true
            }
            Ok(_) => {
                return Err(std::io::Error::other(format!(
                    "refusing workspace transaction because {} is not a real directory",
                    dot_lpm.display()
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(error),
        };
        if dot_lpm_existed {
            sweep_stale_rollback_dirs(project_dir);
        }
        let package_json = project_dir.join("package.json");
        let package_json_bytes =
            lpm_common::read_file_capped(&package_json, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
                .map_err(std::io::Error::other)?;
        let mut file_snapshots = Vec::with_capacity(PROJECT_STATE_FILES.len() + 1);
        file_snapshots.push(FileSnapshot {
            path: package_json,
            original: Some(package_json_bytes),
        });
        for relative in PROJECT_STATE_FILES {
            let path = project_dir.join(relative);
            let original =
                match lpm_common::read_file_capped(&path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES) {
                    Ok(bytes) => Some(bytes),
                    Err(lpm_common::BoundedReadError::NotFound { .. }) => None,
                    Err(error) => return Err(std::io::Error::other(error)),
                };
            file_snapshots.push(FileSnapshot { path, original });
        }

        let nm = project_dir.join("node_modules");
        let nm_meta = nm.symlink_metadata();
        let nm_is_real_dir = nm_meta
            .as_ref()
            .is_ok_and(|meta| meta.is_dir() && !lpm_common::is_symlink_or_junction(meta));
        let nm_existed_before = nm_meta.is_ok();
        let nm_dot_lpm = nm.join(lpm_linker::v2::PROJECT_VIRTUAL_STORE_DIR);
        let nm_dot_lpm_meta = nm_dot_lpm.symlink_metadata();
        let dot_lpm_nm_existed_before = nm_dot_lpm_meta.is_ok();
        let nm_dot_lpm_is_real_dir = nm_is_real_dir
            && nm_dot_lpm_meta
                .as_ref()
                .is_ok_and(|meta| meta.is_dir() && !lpm_common::is_symlink_or_junction(meta));
        let layout = lpm_linker::LayoutPaths::for_project(project_dir);
        let legacy_nm_dot_lpm = nm_dot_lpm_is_real_dir
            && (layout.legacy_isolated_root_has_wrapper_segments()
                || (!nm_dot_lpm
                    .join(lpm_linker::v2::PROJECT_MANIFEST_FILENAME)
                    .is_file()
                    && layout.hoisted_legacy_metadata_path().exists()
                    && nm_dot_lpm.join("nested").exists()));
        // When switching an existing virtual-store project to flat `--linker=hoisted`,
        // move `node_modules/.lpm` into the transaction rollback backup so a failed
        // install rolls back cleanly to the working virtual store.
        let switching_to_flat_hoisted = nm_dot_lpm_is_real_dir
            && std::str::from_utf8(file_snapshots[0].original.as_deref().unwrap_or_default())
                .ok()
                .and_then(|pkg_raw| {
                    let cfg = lpm_cli_config::GlobalConfig::load();
                    crate::linker_config::resolve_effective_linker_from_bytes(
                        crate::linker_config::current_linker_override(),
                        pkg_raw,
                        &cfg,
                        project_dir,
                    )
                    .ok()
                })
                == Some(lpm_linker::LinkerMode::Hoisted);
        let backup_nm_dot_lpm = legacy_nm_dot_lpm
            || (switching_to_flat_hoisted
                && !lpm_linker::v2::workspace_members_reference_shared_store(
                    project_dir,
                    &nm_dot_lpm,
                ));
        let manifest_snapshot = if nm_dot_lpm_is_real_dir && !backup_nm_dot_lpm {
            let manifest_path = nm_dot_lpm.join(lpm_linker::v2::PROJECT_MANIFEST_FILENAME);
            let original = match lpm_common::read_file_capped_nofollow(
                &manifest_path,
                lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
            ) {
                Ok(bytes) => Some(bytes),
                Err(lpm_common::BoundedReadError::NotFound { .. }) => None,
                Err(error) => return Err(std::io::Error::other(error)),
            };
            Some(original)
        } else {
            None
        };
        let mut transaction = Self {
            project_dir: project_dir.to_path_buf(),
            backup_root: None,
            moved_paths: Vec::with_capacity(3),
            moved_nm_entries: Vec::new(),
            preserved_nm_entries: std::collections::HashSet::new(),
            nm_existed_before,
            dot_lpm_nm_existed_before: dot_lpm_nm_existed_before && !backup_nm_dot_lpm,
            backup_completed: false,
            file_snapshots,
            manifest_snapshot,
            dot_lpm_existed,
            finalized: false,
        };
        match nm_meta {
            Ok(meta) if meta.is_dir() && !lpm_common::is_symlink_or_junction(&meta) => {
                // Preserve a live project-local `<project>/node_modules/.lpm/`
                // virtual store in place unless migrating/switching to flat hoisted,
                // and preserve unknown user-owned directories in place.
                if backup_nm_dot_lpm {
                    let lpm_root =
                        lpm_common::LpmRoot::from_env().map_err(std::io::Error::other)?;
                    lpm_store::CopyOwners::of(&lpm_root)
                        .keeping_id(project_dir, || {
                            transaction.backup_owned_node_modules_entries(true)
                        })
                        .map_err(std::io::Error::other)?;
                } else {
                    transaction.backup_owned_node_modules_entries(false)?;
                }
            }
            Ok(_) => {
                let lpm_root = lpm_common::LpmRoot::from_env().map_err(std::io::Error::other)?;
                lpm_store::CopyOwners::of(&lpm_root)
                    .keeping_id(project_dir, || {
                        transaction.move_to_backup("node_modules", "node_modules")
                    })
                    .map_err(std::io::Error::other)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                transaction.moved_paths.push(MovedPath {
                    original: nm,
                    backup: None,
                    existed: false,
                });
            }
            Err(error) => return Err(error),
        }
        for (relative, backup_name) in [(".lpm/wrappers", "wrappers"), (".lpm/hoisted", "hoisted")]
        {
            transaction.move_to_backup(relative, backup_name)?;
        }
        transaction.backup_completed = true;
        Ok(transaction)
    }

    fn backup_owned_node_modules_entries(
        &mut self,
        backup_legacy_dot_lpm: bool,
    ) -> std::io::Result<()> {
        let nm = self.project_dir.join("node_modules");
        let entries = match std::fs::read_dir(&nm) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        let manifest = lpm_linker::v2::ProjectOwnershipManifest::read_from(&self.project_dir);
        let hoisted_v2 = lpm_linker::v2::HoistedV2Manifest::read_from(&self.project_dir);
        let hoisted_top_slots = hoisted_v2
            .as_ref()
            .map(lpm_linker::v2::HoistedV2Manifest::top_level_slots)
            .unwrap_or_default();
        let has_any_lpm_manifest = manifest.is_some() || hoisted_v2.is_some();
        let self_package_name = self
            .file_snapshots
            .first()
            .and_then(|snap| snap.original.as_deref())
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .and_then(|raw| {
                serde_json::from_str::<serde_json::Value>(lpm_common::strip_utf8_bom_str(raw)).ok()
            })
            .and_then(|v| v.get("name").and_then(|n| n.as_str()).map(str::to_string));
        let foreign_manager = lpm_linker::v2::detect_foreign_package_manager(&self.project_dir);
        let workspace_root = lpm_workspace::find_workspace_location(&self.project_dir)
            .ok()
            .flatten()
            .filter(|loc| loc.undeclared_project.is_none())
            .map(|loc| loc.root.canonicalize().unwrap_or(loc.root));
        let mut backup_dir: Option<PathBuf> = None;

        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if name_str == lpm_linker::v2::PROJECT_VIRTUAL_STORE_DIR && !backup_legacy_dot_lpm {
                continue;
            }
            let src = entry.path();
            let Ok(meta) = src.symlink_metadata() else {
                continue;
            };
            let is_link = lpm_common::is_symlink_or_junction(&meta);
            let is_real_dir = meta.is_dir() && !is_link;
            if name_str.starts_with('@') && is_real_dir {
                let Ok(children) = std::fs::read_dir(&src) else {
                    continue;
                };
                for child in children.flatten() {
                    let child_name = child.file_name();
                    let child_str = child_name.to_string_lossy();
                    let full_name = format!("{name_str}/{child_str}");
                    let child_src = child.path();
                    let child_meta = child_src.symlink_metadata().ok();
                    let child_is_link = child_meta
                        .as_ref()
                        .is_some_and(lpm_common::is_symlink_or_junction);
                    let child_is_real_dir = child_meta
                        .as_ref()
                        .is_some_and(|m| m.is_dir() && !lpm_common::is_symlink_or_junction(m));
                    if self_package_name.as_deref() == Some(full_name.as_str())
                        && !child_is_link
                        && !hoisted_top_slots.contains(&full_name)
                    {
                        self.preserved_nm_entries.insert(child_src);
                        continue;
                    }
                    let should_backup = foreign_manager.is_some()
                        || hoisted_top_slots.contains(&full_name)
                        || (child_is_link
                            && manifest
                                .as_ref()
                                .is_some_and(|m| m.root_entries.contains(&full_name)))
                        || lpm_linker::v2::is_lpm_managed_symlink(
                            &child_src,
                            workspace_root.as_deref(),
                        )
                        || (!has_any_lpm_manifest
                            && child_is_real_dir
                            && child_src.join("package.json").is_file());
                    if !should_backup {
                        self.preserved_nm_entries.insert(child_src);
                        continue;
                    }
                    let root_dir = match backup_dir.as_ref() {
                        Some(dir) => dir.clone(),
                        None => {
                            let dir = self.reserve_backup_root()?.join("nm-entries");
                            std::fs::create_dir_all(&dir)?;
                            backup_dir = Some(dir.clone());
                            dir
                        }
                    };
                    let scope_backup = root_dir.join(&name);
                    std::fs::create_dir_all(&scope_backup)?;
                    let dst = scope_backup.join(&child_name);
                    match lpm_common::rename_entry_with_retry(&child_src, &dst) {
                        Ok(()) => self.moved_nm_entries.push((child_src, dst)),
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                        Err(error) => return Err(error),
                    }
                }
                continue;
            }
            if self_package_name.as_deref() == Some(name_str.as_ref())
                && !is_link
                && !hoisted_top_slots.contains(name_str.as_ref())
            {
                self.preserved_nm_entries.insert(src);
                continue;
            }
            let is_dot_entry = name_str.starts_with('.');
            let should_backup = (backup_legacy_dot_lpm
                && name_str == lpm_linker::v2::PROJECT_VIRTUAL_STORE_DIR)
                || name_str == ".bin"
                || name_str == ".lpm-metadata.json"
                || name_str == lpm_linker::v2::HOISTED_V2_NM_ID_FILENAME
                || (foreign_manager.is_some() && !is_dot_entry)
                || matches!(
                    name_str.as_ref(),
                    ".package-lock.json"
                        | ".pnpm"
                        | ".modules.yaml"
                        | ".yarn-integrity"
                        | ".yarn-state.yml"
                        | ".bun"
                )
                || hoisted_top_slots.contains(name_str.as_ref())
                || (is_link
                    && manifest
                        .as_ref()
                        .is_some_and(|m| m.root_entries.contains(name_str.as_ref())))
                || lpm_linker::v2::is_lpm_managed_symlink(&src, workspace_root.as_deref())
                || (!has_any_lpm_manifest
                    && !is_dot_entry
                    && is_real_dir
                    && src.join("package.json").is_file());
            if !should_backup {
                self.preserved_nm_entries.insert(src);
                continue;
            }
            let root_dir = match backup_dir.as_ref() {
                Some(dir) => dir.clone(),
                None => {
                    let dir = self.reserve_backup_root()?.join("nm-entries");
                    std::fs::create_dir_all(&dir)?;
                    backup_dir = Some(dir.clone());
                    dir
                }
            };
            let dst = root_dir.join(&name);
            match lpm_common::rename_entry_with_retry(&src, &dst) {
                Ok(()) => self.moved_nm_entries.push((src, dst)),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn move_to_backup(&mut self, relative: &str, backup_name: &str) -> std::io::Result<()> {
        let original = self.project_dir.join(relative);
        let existed = match original.symlink_metadata() {
            Ok(_) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(error),
        };
        let backup = if existed {
            let backup = self.reserve_backup_root()?.join(backup_name);
            lpm_common::rename_entry_with_retry(&original, &backup)?;
            Some(backup)
        } else {
            None
        };
        self.moved_paths.push(MovedPath {
            original,
            backup,
            existed,
        });
        Ok(())
    }

    fn reserve_backup_root(&mut self) -> std::io::Result<&Path> {
        if self.backup_root.is_none() {
            let dot_lpm = lpm_common::ensure_project_state_dir(&self.project_dir)?;
            loop {
                let transaction_id = NEXT_TRANSACTION_ID.fetch_add(1, Ordering::Relaxed);
                let candidate = dot_lpm.join(format!(
                    "{ROLLBACK_DIR_PREFIX}{}-{transaction_id}",
                    std::process::id()
                ));
                match std::fs::create_dir(&candidate) {
                    Ok(()) => {
                        self.backup_root = Some(candidate);
                        break;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(self.backup_root.as_deref().expect("backup root reserved"))
    }

    pub(super) fn commit(mut self) {
        self.finalized = true;
        if let Some(backup_root) = self.backup_root.as_deref()
            && let Err(error) = remove_if_present(backup_root)
        {
            tracing::warn!(path = %backup_root.display(), %error, "failed to remove committed workspace install rollback state");
        }
    }

    pub(super) fn rollback(mut self) -> Vec<String> {
        let errors = self.rollback_inner();
        self.finalized = true;
        errors
    }

    fn rollback_inner(&mut self) -> Vec<String> {
        let mut errors = Vec::new();
        // Only run replacement cleanup when `begin()` completed moving owned
        // entries out; a mid-`begin()` failure must only restore what was
        // actually moved without deleting un-backed-up entries.
        if self.nm_existed_before && self.backup_completed {
            let nm = self.project_dir.join("node_modules");
            if let Ok(entries) = std::fs::read_dir(&nm) {
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    let name_str = name.to_string_lossy();
                    if name_str == lpm_linker::v2::PROJECT_VIRTUAL_STORE_DIR {
                        continue;
                    }
                    let path = entry.path();
                    if self.preserved_nm_entries.contains(&path) {
                        continue;
                    }
                    let is_real_dir = path
                        .symlink_metadata()
                        .is_ok_and(|m| m.is_dir() && !lpm_common::is_symlink_or_junction(&m));
                    if name_str.starts_with('@') && is_real_dir {
                        if let Ok(children) = std::fs::read_dir(&path) {
                            for child in children.flatten() {
                                let child_path = child.path();
                                if self.preserved_nm_entries.contains(&child_path) {
                                    continue;
                                }
                                if let Err(error) = remove_if_present(&child_path) {
                                    errors.push(format!(
                                        "failed to remove replacement {}: {error}",
                                        child_path.display()
                                    ));
                                }
                            }
                        }
                        if std::fs::read_dir(&path)
                            .ok()
                            .is_some_and(|mut it| it.next().is_none())
                        {
                            let _ = std::fs::remove_dir(&path);
                        }
                        continue;
                    }
                    if let Err(error) = remove_if_present(&path) {
                        errors.push(format!(
                            "failed to remove replacement {}: {error}",
                            path.display()
                        ));
                    }
                }
            }
            if !self.dot_lpm_nm_existed_before {
                let local_lpm = nm.join(lpm_linker::v2::PROJECT_VIRTUAL_STORE_DIR);
                if local_lpm.symlink_metadata().is_ok()
                    && let Err(error) = remove_if_present(&local_lpm)
                {
                    errors.push(format!(
                        "failed to remove replacement {}: {error}",
                        local_lpm.display()
                    ));
                }
            }
        }
        if self.nm_existed_before {
            for (original, backup) in self.moved_nm_entries.iter().rev() {
                if let Err(error) = remove_if_present(original) {
                    errors.push(format!(
                        "failed to remove replacement {}: {error}",
                        original.display()
                    ));
                    continue;
                }
                if let Some(parent) = original.parent()
                    && let Err(error) = std::fs::create_dir_all(parent)
                {
                    errors.push(format!(
                        "failed to recreate parent {}: {error}",
                        parent.display()
                    ));
                    continue;
                }
                if let Err(error) = lpm_common::rename_entry_with_retry(backup, original) {
                    errors.push(format!("failed to restore {}: {error}", original.display()));
                }
            }
        }
        for moved in self.moved_paths.iter().rev() {
            if let Err(error) = remove_if_present(&moved.original) {
                errors.push(format!(
                    "failed to remove replacement {}: {error}",
                    moved.original.display()
                ));
                continue;
            }
            if moved.existed {
                if let Some(parent) = moved.original.parent()
                    && let Err(error) = std::fs::create_dir_all(parent)
                {
                    errors.push(format!(
                        "failed to recreate parent {}: {error}",
                        parent.display()
                    ));
                    continue;
                }
                let backup = moved.backup.as_deref().expect("existing path has a backup");
                if let Err(error) = lpm_common::rename_entry_with_retry(backup, &moved.original) {
                    errors.push(format!(
                        "failed to restore {}: {error}",
                        moved.original.display()
                    ));
                }
            }
        }
        for snapshot in &self.file_snapshots {
            if let Err(error) = restore_file(snapshot) {
                errors.push(format!(
                    "failed to restore {}: {error}",
                    snapshot.path.display()
                ));
            }
        }
        if let Some(original) = &self.manifest_snapshot
            && let Err(error) = restore_manifest_snapshot(&self.project_dir, original.as_deref())
        {
            errors.push(format!(
                "failed to restore {}: {error}",
                lpm_linker::v2::project_manifest_path(&self.project_dir).display()
            ));
        }
        // Only delete the rollback backup directory once every restoration
        // succeeded so a partial restore never destroys the remaining backup.
        if errors.is_empty()
            && let Some(backup_root) = self.backup_root.as_deref()
            && let Err(error) = remove_if_present(backup_root)
        {
            errors.push(format!(
                "failed to remove rollback directory {}: {error}",
                backup_root.display()
            ));
        }
        if !self.dot_lpm_existed {
            let dot_lpm = self.project_dir.join(".lpm");
            match std::fs::remove_dir(&dot_lpm) {
                Ok(()) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::DirectoryNotEmpty
                    ) => {}
                Err(error) => errors.push(format!(
                    "failed to remove transaction-created {}: {error}",
                    dot_lpm.display()
                )),
            }
        }
        errors
    }
}

impl Drop for WorkspaceProjectStateTransaction {
    fn drop(&mut self) {
        if self.finalized {
            return;
        }
        for error in self.rollback_inner() {
            tracing::error!(%error, "workspace install rollback failed");
        }
    }
}

/// Removes the rollback directories of workspace installs whose process is
/// gone. They hold the `node_modules` such an install moved aside, which the
/// next install rebuilds.
pub(super) fn sweep_stale_rollback_dirs(project_dir: &Path) {
    let dot_lpm = project_dir.join(".lpm");
    if !dot_lpm
        .symlink_metadata()
        .is_ok_and(|metadata| metadata.is_dir() && !lpm_common::is_symlink_or_junction(&metadata))
    {
        return;
    }
    let Ok(entries) = std::fs::read_dir(&dot_lpm) else {
        return;
    };
    let own_pid = std::process::id();
    for entry in entries.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(rollback_dir_pid) else {
            continue;
        };
        if pid == own_pid || lpm_runner::ports::process_is_running(pid) {
            continue;
        }
        let path = entry.path();
        if let Err(error) = remove_if_present(&path) {
            tracing::warn!(path = %path.display(), %error, "failed to remove stale workspace install rollback state");
        }
    }
}

fn rollback_dir_pid(name: &str) -> Option<u32> {
    let (pid, transaction_id) = name.strip_prefix(ROLLBACK_DIR_PREFIX)?.split_once('-')?;
    transaction_id.parse::<u64>().ok()?;
    pid.parse().ok()
}

fn restore_manifest_snapshot(project_dir: &Path, original: Option<&[u8]>) -> std::io::Result<()> {
    let nm = project_dir.join("node_modules");
    let nm_is_real = nm
        .symlink_metadata()
        .is_ok_and(|meta| meta.is_dir() && !lpm_common::is_symlink_or_junction(&meta));
    if !nm_is_real {
        return Err(std::io::Error::other(format!(
            "refusing to restore manifest because {} is not a real directory",
            nm.display()
        )));
    }
    let nm_dot_lpm = nm.join(lpm_linker::v2::PROJECT_VIRTUAL_STORE_DIR);
    let nm_dot_lpm_is_real = nm_dot_lpm
        .symlink_metadata()
        .is_ok_and(|meta| meta.is_dir() && !lpm_common::is_symlink_or_junction(&meta));
    if !nm_dot_lpm_is_real {
        return Err(std::io::Error::other(format!(
            "refusing to restore manifest because {} is not a real directory",
            nm_dot_lpm.display()
        )));
    }
    let manifest_path = nm_dot_lpm.join(lpm_linker::v2::PROJECT_MANIFEST_FILENAME);
    match manifest_path.symlink_metadata() {
        Ok(meta) if lpm_common::is_symlink_or_junction(&meta) || !meta.is_file() => {
            return Err(std::io::Error::other(format!(
                "refusing to restore manifest over non-regular/symlink path {}",
                manifest_path.display()
            )));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    match original {
        Some(original_bytes) => {
            if lpm_common::read_file_capped_nofollow(
                &manifest_path,
                lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
            )
            .is_ok_and(|current| current == original_bytes)
            {
                return Ok(());
            }
            lpm_common::write_file_atomic(&manifest_path, original_bytes)
        }
        None => match std::fs::remove_file(&manifest_path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        },
    }
}

fn restore_file(snapshot: &FileSnapshot) -> std::io::Result<()> {
    match &snapshot.original {
        Some(original) => {
            if lpm_common::read_file_capped(&snapshot.path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
                .is_ok_and(|current| current == *original)
            {
                return Ok(());
            }
            lpm_common::write_file_atomic(&snapshot.path, original)
        }
        None => match std::fs::remove_file(&snapshot.path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        },
    }
}

fn remove_if_present(path: &Path) -> std::io::Result<()> {
    match path.symlink_metadata() {
        Ok(_) => lpm_common::symlink::remove_path_entry(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_project_state(project: &Path) {
        std::fs::create_dir_all(project.join("node_modules/old-package")).unwrap();
        std::fs::write(
            project.join("node_modules/old-package/package.json"),
            b"{\"name\":\"old-package\",\"version\":\"1.0.0\"}",
        )
        .unwrap();
        std::fs::create_dir_all(project.join(".lpm/wrappers/old-wrapper")).unwrap();
        std::fs::write(project.join("package.json"), b"{\"name\":\"before\"}").unwrap();
        std::fs::write(project.join(".gitignore"), b"before\n").unwrap();
        std::fs::write(project.join(".lpm/install-hash"), b"old-hash").unwrap();
    }

    #[test]
    fn rollback_restores_project_state_and_removes_replacements() {
        let directory = tempfile::tempdir().unwrap();
        let project = directory.path();
        write_project_state(project);
        let transaction = WorkspaceProjectStateTransaction::begin(project).unwrap();
        std::fs::create_dir_all(project.join("node_modules/new-package")).unwrap();
        std::fs::create_dir_all(project.join(".lpm/wrappers/new-wrapper")).unwrap();
        std::fs::write(project.join("package.json"), b"{\"name\":\"after\"}").unwrap();
        std::fs::write(project.join(".gitignore"), b"after\n").unwrap();
        std::fs::write(project.join(".lpm/install-hash"), b"new-hash").unwrap();

        assert!(transaction.rollback().is_empty());

        assert!(project.join("node_modules/old-package").is_dir());
        assert!(!project.join("node_modules/new-package").exists());
        assert!(project.join(".lpm/wrappers/old-wrapper").is_dir());
        assert!(!project.join(".lpm/wrappers/new-wrapper").exists());
        assert_eq!(
            std::fs::read(project.join("package.json")).unwrap(),
            b"{\"name\":\"before\"}"
        );
        assert_eq!(
            std::fs::read(project.join(".gitignore")).unwrap(),
            b"before\n"
        );
        assert_eq!(
            std::fs::read(project.join(".lpm/install-hash")).unwrap(),
            b"old-hash"
        );
    }

    #[test]
    fn commit_keeps_replacement_state_and_removes_backups() {
        let directory = tempfile::tempdir().unwrap();
        let project = directory.path();
        write_project_state(project);
        let transaction = WorkspaceProjectStateTransaction::begin(project).unwrap();
        let backup_root = transaction.backup_root.clone().unwrap();
        std::fs::create_dir_all(project.join("node_modules/new-package")).unwrap();

        transaction.commit();

        assert!(project.join("node_modules/new-package").is_dir());
        assert!(!project.join("node_modules/old-package").exists());
        assert!(!backup_root.exists());
    }

    #[cfg(unix)]
    #[test]
    fn sweep_removes_only_rollback_dirs_of_exited_installs() {
        let directory = tempfile::tempdir().unwrap();
        let project = directory.path();
        let mut exited = std::process::Command::new("true").spawn().unwrap();
        let exited_pid = exited.id();
        exited.wait().unwrap();
        let rollback = |pid: u32| project.join(format!(".lpm/{ROLLBACK_DIR_PREFIX}{pid}-0"));
        std::fs::create_dir_all(rollback(exited_pid).join("node_modules/old")).unwrap();
        std::fs::create_dir_all(rollback(std::process::id())).unwrap();
        std::fs::create_dir_all(rollback(1)).unwrap();
        std::fs::create_dir_all(project.join(".lpm/.workspace-install-rollback-notes")).unwrap();

        sweep_stale_rollback_dirs(project);

        assert!(!rollback(exited_pid).exists());
        assert!(rollback(std::process::id()).exists());
        assert!(
            rollback(1).exists(),
            "a running process keeps its rollback state"
        );
        assert!(
            project
                .join(".lpm/.workspace-install-rollback-notes")
                .exists()
        );
    }

    #[cfg(unix)]
    #[test]
    fn begin_rejects_a_symlinked_project_state_directory() {
        let directory = tempfile::tempdir().unwrap();
        let project = directory.path().join("project");
        let outside = directory.path().join("outside");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(project.join("package.json"), b"{}").unwrap();
        std::fs::write(outside.join("sentinel"), b"unchanged").unwrap();
        std::os::unix::fs::symlink(&outside, project.join(".lpm")).unwrap();

        let error = WorkspaceProjectStateTransaction::begin(&project)
            .err()
            .expect("symlinked .lpm must be rejected");

        assert!(error.to_string().contains("is not a real directory"));
        assert_eq!(
            std::fs::read(outside.join("sentinel")).unwrap(),
            b"unchanged"
        );
    }

    #[test]
    fn rollback_restores_ownership_manifest_and_preserves_unowned_user_directories() {
        let directory = tempfile::tempdir().unwrap();
        let project = directory.path();
        std::fs::write(project.join("package.json"), b"{\"name\":\"app\"}").unwrap();
        std::fs::create_dir_all(project.join("node_modules/old-pkg")).unwrap();
        std::fs::write(
            project.join("node_modules/old-pkg/package.json"),
            b"{\"name\":\"old-pkg\",\"version\":\"1.0.0\"}",
        )
        .unwrap();
        std::fs::create_dir_all(project.join("node_modules/user-custom")).unwrap();
        std::fs::write(
            project.join("node_modules/user-custom/note.txt"),
            b"keep-me",
        )
        .unwrap();
        let original_manifest = lpm_linker::v2::ProjectOwnershipManifest {
            schema_version: 1,
            layout: "project-local-v2".to_string(),
            linker_mode: "isolated".to_string(),
            strict_hoist: false,
            virtual_store_rel: Some(".".to_string()),
            root_entries: std::collections::BTreeSet::from(["old-pkg".to_string()]),
            store_keys: std::collections::BTreeSet::from([
                "old-pkg@1.0.0+1111111111111111".to_string()
            ]),
            bin_shims: Some(Vec::new()),
            packages_owner: None,
        };
        original_manifest.write_atomic(project).unwrap();

        let transaction = WorkspaceProjectStateTransaction::begin(project).unwrap();
        assert!(
            project.join("node_modules/user-custom/note.txt").is_file(),
            "unowned user directory must remain untouched during workspace transaction"
        );

        std::fs::create_dir_all(project.join("node_modules/new-pkg")).unwrap();
        let replacement_manifest = lpm_linker::v2::ProjectOwnershipManifest {
            root_entries: std::collections::BTreeSet::from(["new-pkg".to_string()]),
            store_keys: std::collections::BTreeSet::from([
                "new-pkg@2.0.0+2222222222222222".to_string()
            ]),
            ..original_manifest.clone()
        };
        replacement_manifest.write_atomic(project).unwrap();

        assert!(transaction.rollback().is_empty());

        assert!(project.join("node_modules/old-pkg/package.json").is_file());
        assert!(!project.join("node_modules/new-pkg").exists());
        assert_eq!(
            std::fs::read(project.join("node_modules/user-custom/note.txt")).unwrap(),
            b"keep-me"
        );
        assert_eq!(
            lpm_linker::v2::ProjectOwnershipManifest::read_from(project),
            Some(original_manifest),
            "rollback must restore the pre-install ownership manifest"
        );
    }

    #[cfg(unix)]
    #[test]
    fn transaction_never_reads_or_restores_manifest_through_symlinks() {
        let directory = tempfile::tempdir().unwrap();
        let outside = directory.path().join("outside");
        std::fs::create_dir_all(outside.join(".lpm")).unwrap();
        std::fs::write(outside.join(".manifest.json"), b"external-lpm-secret").unwrap();
        std::fs::write(outside.join(".lpm/.manifest.json"), b"external-nm-secret").unwrap();

        // Case 1: `node_modules/.lpm` is a symlink -> manifest must NOT be snapshotted or clobbered.
        let proj_sym_lpm = directory.path().join("proj-sym-lpm");
        std::fs::create_dir_all(proj_sym_lpm.join("node_modules")).unwrap();
        std::fs::write(proj_sym_lpm.join("package.json"), b"{\"name\":\"a\"}").unwrap();
        std::os::unix::fs::symlink(&outside, proj_sym_lpm.join("node_modules/.lpm")).unwrap();
        let tx = WorkspaceProjectStateTransaction::begin(&proj_sym_lpm).unwrap();
        assert!(tx.manifest_snapshot.is_none());
        std::fs::write(outside.join(".manifest.json"), b"external-modified").unwrap();
        assert!(tx.rollback().is_empty());
        assert_eq!(
            std::fs::read(outside.join(".manifest.json")).unwrap(),
            b"external-modified",
            "rollback must not overwrite external manifest through symlinked node_modules/.lpm"
        );

        // Case 2: `node_modules` itself is a symlink -> manifest must NOT be snapshotted or clobbered.
        let proj_sym_nm = directory.path().join("proj-sym-nm");
        std::fs::create_dir_all(&proj_sym_nm).unwrap();
        std::fs::write(proj_sym_nm.join("package.json"), b"{\"name\":\"b\"}").unwrap();
        std::os::unix::fs::symlink(&outside, proj_sym_nm.join("node_modules")).unwrap();
        let tx = WorkspaceProjectStateTransaction::begin(&proj_sym_nm).unwrap();
        assert!(tx.manifest_snapshot.is_none());
        assert!(tx.rollback().is_empty());
        assert_eq!(
            std::fs::read(outside.join(".lpm/.manifest.json")).unwrap(),
            b"external-nm-secret"
        );

        // Case 3: Both real dirs at begin(), then `.manifest.json` is replaced with a symlink before rollback.
        let proj_real = directory.path().join("proj-real");
        std::fs::create_dir_all(proj_real.join("node_modules/.lpm")).unwrap();
        std::fs::write(proj_real.join("package.json"), b"{\"name\":\"c\"}").unwrap();
        std::fs::write(
            proj_real.join("node_modules/.lpm/.manifest.json"),
            b"original-manifest",
        )
        .unwrap();
        let tx = WorkspaceProjectStateTransaction::begin(&proj_real).unwrap();
        assert!(tx.manifest_snapshot.is_some());
        std::fs::remove_file(proj_real.join("node_modules/.lpm/.manifest.json")).unwrap();
        std::os::unix::fs::symlink(
            outside.join(".manifest.json"),
            proj_real.join("node_modules/.lpm/.manifest.json"),
        )
        .unwrap();
        let errs = tx.rollback();
        assert!(
            !errs.is_empty(),
            "rollback must refuse restoring over a symlinked .manifest.json"
        );
        assert_eq!(
            std::fs::read(outside.join(".manifest.json")).unwrap(),
            b"external-modified",
            "symlink target outside project must remain untouched"
        );
    }
}
