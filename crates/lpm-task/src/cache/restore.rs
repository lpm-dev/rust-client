use super::*;

pub(super) const RESTORE_JOURNAL_NAME: &str = "transaction.bin";
pub(super) const RESTORE_JOURNAL_MAGIC: &[u8] = b"LPMRESTORE\x02";
pub(super) const RESTORE_OWNER_NAME: &str = "owner";
const RESTORE_OWNER_MAGIC: &[u8] = b"LPMRESTOREOWNER\x01";
const RESTORE_COMMITTED_NAME: &str = "committed";
const RESTORE_COMMITTED_MAGIC: &[u8] = b"LPMRESTORECOMMITTED\x01";
const RESTORE_REGISTRY_MAGIC_V1: &[u8] = b"LPMRESTORERECORD\x01";
const RESTORE_REGISTRY_MAGIC_V2: &[u8] = b"LPMRESTORERECORD\x02";
const RESTORE_REGISTRY_MAGIC: &[u8] = b"LPMRESTORERECORD\x03";
const RESTORE_REGISTRY_DIR: &str = ".task-restores";
const RESTORE_TOKEN_BYTES: usize = 32;
const MAX_RESTORE_REGISTRY_BYTES: u64 = 16 * 1024;
pub(super) const MAX_RESTORE_JOURNAL_BYTES: u64 = 64 * 1024 * 1024;

fn copy_with_reusable_buffer(
    reader: &mut impl Read,
    writer: &mut impl Write,
    buf: &mut [u8],
) -> std::io::Result<()> {
    loop {
        let bytes_read = match reader.read(buf) {
            Ok(0) => return Ok(()),
            Ok(bytes_read) => bytes_read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        writer.write_all(&buf[..bytes_read])?;
    }
}

fn copy_and_hash_with_reusable_buffer(
    reader: &mut impl Read,
    writer: &mut impl Write,
    buf: &mut [u8],
) -> std::io::Result<[u8; 32]> {
    let mut hasher = blake3::Hasher::new();
    loop {
        let bytes_read = match reader.read(buf) {
            Ok(0) => return Ok(*hasher.finalize().as_bytes()),
            Ok(bytes_read) => bytes_read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        hasher.update(&buf[..bytes_read]);
        writer.write_all(&buf[..bytes_read])?;
    }
}

/// Restore a cache archive only after all entries pass validation.
#[cfg(test)]
pub(super) fn restore_archive(
    archive_path: &Path,
    project_dir: &Path,
    output_globs: &[String],
) -> Result<(), LpmError> {
    let root_dir = tempfile::tempdir()?;
    let root = LpmRoot::from_dir(root_dir.path());
    ensure_real_file(archive_path, "task cache archive")?;
    let archive = std::fs::File::open(archive_path)?;
    let staged = stage_cache_archive(&root, archive, project_dir, "task cache archive")?;
    staged.apply(output_globs)
}

pub(super) enum ApplyOutcome {
    Applied {
        restored_files: Vec<PathBuf>,
        restored_hashes: std::collections::BTreeMap<PathBuf, [u8; 32]>,
        untracked_outputs: Vec<String>,
        precomputed_stamps:
            Option<HashMap<PathBuf, (owned::OwnedFileStamp, Option<owned::OwnedFileIdentity>)>>,
    },
    Conflict(Vec<PathBuf>),
    Declined,
}

struct HashingReader<R> {
    inner: R,
    hasher: blake3::Hasher,
    bytes_read: u64,
}

impl<R: Read> HashingReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: blake3::Hasher::new(),
            bytes_read: 0,
        }
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
            self.bytes_read = self.bytes_read.saturating_add(n as u64);
        }
        Ok(n)
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "transactional archive restore needs cache root, archive handle, project, expected count, output globs, empty dirs, ownership state, and validation callback"
)]
pub(super) fn restore_archive_with_expected_count_if(
    root: &LpmRoot,
    archive: std::fs::File,
    project: &OpenProject,
    expected_count: usize,
    output_globs: &[String],
    empty_dirs: &[PathBuf],
    owned_manifest: Option<&owned::OwnedOutputsManifest>,
    sibling_owned: &owned::LazySiblingOwned<'_>,
    hash_staged_files: bool,
    sidecar_hashes: Option<std::collections::BTreeMap<PathBuf, [u8; 32]>>,
    expected_archive: Option<(u64, [u8; 32])>,
    validate: impl FnOnce() -> Result<bool, LpmError>,
) -> Result<ApplyOutcome, LpmError> {
    let (mut staged, archive_verified) = stage_cache_archive_with_project(
        root,
        archive,
        project,
        "task cache archive",
        hash_staged_files,
        expected_archive,
    )?;
    if staged.file_count() != expected_count {
        return Err(LpmError::Task(format!(
            "cache entry output count mismatch (expected {expected_count}, found {})",
            staged.file_count()
        )));
    }
    if archive_verified && let Some(hashes) = sidecar_hashes {
        staged.file_hashes = hashes;
    } else if !archive_verified && sidecar_hashes.is_some() {
        staged.hash_staged_output_files();
    }
    staged.apply_if_with_options(
        output_globs,
        empty_dirs,
        owned_manifest,
        sibling_owned,
        validate,
    )
}

pub(super) fn apply_empty_archive_restore_if(
    root: &LpmRoot,
    project: &OpenProject,
    output_globs: &[String],
    empty_dirs: &[PathBuf],
    owned_manifest: Option<&owned::OwnedOutputsManifest>,
    sibling_owned: &owned::LazySiblingOwned<'_>,
    validate: impl FnOnce() -> Result<bool, LpmError>,
) -> Result<ApplyOutcome, LpmError> {
    if output_globs.is_empty() && empty_dirs.is_empty() {
        verify_open_directory_path(&project.dir, &project.path, "task cache project directory")?;
        return if validate()? {
            Ok(ApplyOutcome::Applied {
                restored_files: Vec::new(),
                restored_hashes: std::collections::BTreeMap::new(),
                untracked_outputs: Vec::new(),
                precomputed_stamps: None,
            })
        } else {
            Ok(ApplyOutcome::Declined)
        };
    }

    // Avoid creating a staging directory or restore registration when no
    // stale owned file needs removal and no empty directory needs creation.
    if empty_dirs.is_empty() && !has_pending_restore_registration(root, &project.path)? {
        verify_open_directory_path(&project.dir, &project.path, "task cache project directory")?;
        let stored_outputs = collect_output_files(&project.path, output_globs)?;
        verify_open_directory_path(&project.dir, &project.path, "task cache project directory")?;
        if let Some(owned) = owned_manifest {
            let plan = owned::plan_restore_ownership(
                owned,
                sibling_owned,
                &project.path,
                &[],
                empty_dirs,
                &stored_outputs,
                &|_, _| None,
            );
            if !plan.conflicts.is_empty() {
                return Ok(ApplyOutcome::Conflict(plan.conflicts));
            }
            if plan.safe_stale_to_remove.is_empty() {
                let untracked_outputs = plan
                    .untracked_outputs
                    .iter()
                    .map(|p| owned::path_display_slash(p))
                    .collect();
                return if validate()? {
                    Ok(ApplyOutcome::Applied {
                        restored_files: Vec::new(),
                        restored_hashes: std::collections::BTreeMap::new(),
                        untracked_outputs,
                        precomputed_stamps: None,
                    })
                } else {
                    Ok(ApplyOutcome::Declined)
                };
            }
        } else if stored_outputs.is_empty() {
            return if validate()? {
                Ok(ApplyOutcome::Applied {
                    restored_files: Vec::new(),
                    restored_hashes: std::collections::BTreeMap::new(),
                    untracked_outputs: Vec::new(),
                    precomputed_stamps: None,
                })
            } else {
                Ok(ApplyOutcome::Declined)
            };
        }
    }

    let staged = StagedOutputs::new_with_project(root, project)?;
    staged.apply_if_with_options(
        output_globs,
        empty_dirs,
        owned_manifest,
        sibling_owned,
        validate,
    )
}

#[cfg(test)]
fn stage_cache_archive(
    root: &LpmRoot,
    archive_file: std::fs::File,
    project_dir: &Path,
    label: &str,
) -> Result<StagedOutputs, LpmError> {
    let project = open_project(project_dir)?;
    let (staged, _) =
        stage_cache_archive_with_project(root, archive_file, &project, label, false, None)?;
    Ok(staged)
}

fn stage_cache_archive_with_project(
    root: &LpmRoot,
    archive_file: std::fs::File,
    project: &OpenProject,
    label: &str,
    hash_staged_files: bool,
    expected_archive: Option<(u64, [u8; 32])>,
) -> Result<(StagedOutputs, bool), LpmError> {
    let mut total_bytes: u64 = 0;
    let mut staged = StagedOutputs::new_with_project_and_hashing(root, project, hash_staged_files)?;
    let archive_limits = lpm_extractor::TarArchiveLimits {
        max_entry_bytes: MAX_CACHE_ENTRY_BYTES,
        max_total_entry_bytes: MAX_CACHE_ARCHIVE_BYTES,
        ..lpm_extractor::TarArchiveLimits::new(MAX_CACHE_ARCHIVE_ENTRIES)
    };

    let archive_verified = if let Some((expected_size, expected_blake3)) = expected_archive {
        let dec = archive_decoder(HashingReader::new(archive_file), label)?;
        let (mut dec, _) = lpm_extractor::visit_tar_archive(dec, archive_limits, |mut entry| {
            let path = entry.path().to_path_buf();
            validate_archive_path(&path, label)?;
            validate_archive_entry_type(entry.header().entry_type(), &path, label)?;

            let entry_size = entry.header().size().unwrap_or(0);
            check_archive_size_limits(entry_size, &mut total_bytes, &path, label)?;
            let header = entry.header().clone();
            staged.append(&mut entry, &header, &path)?;
            Ok(std::ops::ControlFlow::<()>::Continue(()))
        })?;
        finish_archive_stream(&mut dec, label)?;
        let mut hr = dec.into_inner().inner.finish().into_inner();
        let drained_ok = std::io::copy(&mut hr, &mut std::io::sink()).is_ok();
        drained_ok
            && hr.bytes_read == expected_size
            && *hr.hasher.finalize().as_bytes() == expected_blake3
    } else {
        let dec = archive_decoder(archive_file, label)?;
        let (dec, _) = lpm_extractor::visit_tar_archive(dec, archive_limits, |mut entry| {
            let path = entry.path().to_path_buf();
            validate_archive_path(&path, label)?;
            validate_archive_entry_type(entry.header().entry_type(), &path, label)?;

            let entry_size = entry.header().size().unwrap_or(0);
            check_archive_size_limits(entry_size, &mut total_bytes, &path, label)?;
            let header = entry.header().clone();
            staged.append(&mut entry, &header, &path)?;
            Ok(std::ops::ControlFlow::<()>::Continue(()))
        })?;
        finish_archive_stream(dec, label)?;
        true
    };

    Ok((staged, archive_verified))
}

pub(super) fn scan_cache_archive(
    archive_file: std::fs::File,
    label: &str,
) -> Result<usize, LpmError> {
    let dec = archive_decoder(archive_file, label)?;
    let mut total_bytes = 0;
    let mut paths = HashSet::new();
    let mut file_count = 0;
    let archive_limits = lpm_extractor::TarArchiveLimits {
        max_entry_bytes: MAX_CACHE_ENTRY_BYTES,
        max_total_entry_bytes: MAX_CACHE_ARCHIVE_BYTES,
        ..lpm_extractor::TarArchiveLimits::new(MAX_CACHE_ARCHIVE_ENTRIES)
    };

    let (dec, _) = lpm_extractor::visit_tar_archive(dec, archive_limits, |mut entry| {
        let path = entry.path().to_path_buf();
        validate_archive_path(&path, label)?;
        validate_archive_entry_type(entry.header().entry_type(), &path, label)?;
        let entry_size = entry.header().size().unwrap_or(0);
        check_archive_size_limits(entry_size, &mut total_bytes, &path, label)?;
        let normalized = normalize_archive_path(&path, label)?;
        if !paths.insert(normalized) {
            return Err(LpmError::Task(format!(
                "{label} contains duplicate entry: {}",
                path.display()
            )));
        }
        if entry.header().entry_type().is_file() {
            file_count += 1;
            std::io::copy(&mut entry, &mut std::io::sink()).map_err(|error| {
                LpmError::Task(format!("failed to read {}: {error}", path.display()))
            })?;
        }
        Ok(std::ops::ControlFlow::<()>::Continue(()))
    })?;
    finish_archive_stream(dec, label)?;

    Ok(file_count)
}

/// Where a restore keeps its staging directory, as a registry record names
/// it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StagingLocation {
    /// `<project>/.lpm/`, where every restore stages.
    ProjectState,
    /// `<project>/`, where restores staged before they moved into `.lpm/`;
    /// still recovered from records those releases left.
    ProjectRoot,
}

impl StagingLocation {
    fn parent(self, project_dir: &Path) -> PathBuf {
        match self {
            Self::ProjectState => lpm_common::project_state_dir(project_dir),
            Self::ProjectRoot => project_dir.to_path_buf(),
        }
    }

    fn open_parent(self, project: &Dir) -> std::io::Result<Dir> {
        match self {
            Self::ProjectState => project.open_dir_nofollow(lpm_common::PROJECT_STATE_DIR),
            Self::ProjectRoot => project.try_clone(),
        }
    }
}

/// A restore's open staging directory and the `outputs` directory in it,
/// released together: Windows can't remove the staging directory while a
/// handle to either is open.
struct OpenStaging {
    root: Dir,
    outputs: Dir,
}

impl OpenStaging {
    fn into_root(self) -> Dir {
        let Self { root, outputs } = self;
        drop(outputs);
        root
    }
}

pub(super) struct StagedOutputs {
    temp_path: PathBuf,
    staging: Option<OpenStaging>,
    staged_parent: Option<(PathBuf, Dir)>,
    staging_parent: Dir,
    project: Dir,
    canonical_project: PathBuf,
    registry_record: RestoreRegistryRecord,
    token: [u8; RESTORE_TOKEN_BYTES],
    cleanup_registry_on_drop: bool,
    seen_paths: HashSet<PathBuf>,
    files: Vec<PathBuf>,
    file_hashes: std::collections::BTreeMap<PathBuf, [u8; 32]>,
    hash_staged_files: bool,
    io_buf: Vec<u8>,
}

impl StagedOutputs {
    #[cfg(test)]
    pub(super) fn new(root: &LpmRoot, project_dir: &Path) -> Result<Self, LpmError> {
        let project = open_project(project_dir)?;
        Self::new_with_project(root, &project)
    }

    pub(super) fn new_with_project(
        root: &LpmRoot,
        open_project: &OpenProject,
    ) -> Result<Self, LpmError> {
        Self::new_with_project_and_hashing(root, open_project, false)
    }

    pub(super) fn new_with_project_and_hashing(
        root: &LpmRoot,
        open_project: &OpenProject,
        hash_staged_files: bool,
    ) -> Result<Self, LpmError> {
        let canonical_project = open_project.path.clone();
        let project = open_project.dir.try_clone()?;
        let registry_record = restore_registry_record(root, &canonical_project)?;
        recover_interrupted_restore(&canonical_project, &registry_record)?;
        let staging_parent = lpm_common::ensure_project_state_dir_in(&project, &canonical_project)?;
        let staging_parent_path = StagingLocation::ProjectState.parent(&canonical_project);
        let temp = tempfile::Builder::new()
            .prefix(RESTORE_TEMP_PREFIX)
            .tempdir_in(&staging_parent_path)?;
        let staging_name = temp
            .path()
            .strip_prefix(&staging_parent_path)
            .map_err(|_| {
                LpmError::Task("task cache restore staging directory escaped the project".into())
            })?;
        let staging = staging_parent.open_dir_nofollow(staging_name)?;
        restrict_open_directory(&staging, "task cache restore staging directory")?;
        let mut token = [0u8; RESTORE_TOKEN_BYTES];
        getrandom::fill(&mut token).map_err(|error| {
            LpmError::Task(format!(
                "failed to create task cache restore token: {error}"
            ))
        })?;
        write_restore_owner_open(&staging, &token)?;
        staging.create_dir("outputs")?;
        staging.create_dir("backups")?;
        let output = staging.open_dir_nofollow("outputs")?;
        write_restore_registration(
            &registry_record,
            temp.path(),
            StagingLocation::ProjectState,
            &token,
            false,
        )?;
        let temp_path = temp.keep();

        Ok(Self {
            temp_path,
            staging: Some(OpenStaging {
                root: staging,
                outputs: output,
            }),
            staged_parent: None,
            staging_parent,
            project,
            canonical_project,
            registry_record,
            token,
            cleanup_registry_on_drop: true,
            seen_paths: HashSet::new(),
            files: Vec::new(),
            file_hashes: std::collections::BTreeMap::new(),
            hash_staged_files,
            io_buf: vec![0u8; ARCHIVE_IO_BUFFER_BYTES],
        })
    }

    pub(super) fn append(
        &mut self,
        entry: &mut impl Read,
        header: &tar::Header,
        archive_path: &Path,
    ) -> Result<(), LpmError> {
        let relative = normalize_archive_path(archive_path, "task cache archive")?;
        if !self.seen_paths.insert(relative.clone()) {
            return Err(LpmError::Task(format!(
                "task cache archive contains duplicate entry: {}",
                archive_path.display()
            )));
        }

        let parent_path = relative.parent().unwrap_or_else(|| Path::new(""));
        let name = relative.file_name().ok_or_else(|| {
            LpmError::Task(format!(
                "invalid empty task cache staged output path: {}",
                relative.display()
            ))
        })?;
        let reuse_parent = self
            .staged_parent
            .as_ref()
            .is_some_and(|(cached_path, _)| cached_path == parent_path);
        if !reuse_parent {
            let outputs_root = &self
                .staging
                .as_ref()
                .expect("restore staging directory exists")
                .outputs;
            let (parent, _) =
                open_or_create_parent_nofollow(outputs_root, &relative, "staged output")?;
            self.staged_parent = Some((parent_path.to_path_buf(), parent));
        }
        let parent = &self
            .staged_parent
            .as_ref()
            .expect("staged parent was populated")
            .1;
        let mut options = cap_std::fs::OpenOptions::new();
        options
            .read(true)
            .write(true)
            .create_new(true)
            .follow(FollowSymlinks::No);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut staged_file = parent
            .open_with(name, &options)
            .map(cap_std::fs::File::into_std)
            .map_err(|error| {
                LpmError::Task(format!(
                    "failed to stage task cache output {}: {error}",
                    archive_path.display()
                ))
            })?;
        let archived_mtime = header.mtime().map_err(|error| {
            LpmError::Task(format!(
                "failed to read task cache output timestamp {}: {error}",
                archive_path.display()
            ))
        })?;
        let file_hash = if self.hash_staged_files {
            Some(
                copy_and_hash_with_reusable_buffer(entry, &mut staged_file, &mut self.io_buf)
                    .map_err(|error| {
                        LpmError::Task(format!(
                            "failed to stage task cache output {}: {error}",
                            archive_path.display()
                        ))
                    })?,
            )
        } else {
            copy_with_reusable_buffer(entry, &mut staged_file, &mut self.io_buf).map_err(
                |error| {
                    LpmError::Task(format!(
                        "failed to stage task cache output {}: {error}",
                        archive_path.display()
                    ))
                },
            )?;
            None
        };
        staged_file.set_times(
            std::fs::FileTimes::new().set_modified(
                std::time::SystemTime::UNIX_EPOCH
                    .checked_add(std::time::Duration::from_secs(archived_mtime))
                    .ok_or_else(|| {
                        LpmError::Task(format!(
                            "task cache output timestamp is out of range: {}",
                            archive_path.display()
                        ))
                    })?,
            ),
        )?;
        set_staged_file_permissions(&staged_file, header.mode().unwrap_or(0o644))?;
        #[cfg(test)]
        {
            let failure = STAGED_FILE_FINALIZE_FAILURE
                .lock()
                .expect("staged file finalize failure lock")
                .clone();
            if failure.is_some_and(|failure| {
                failure.project == self.canonical_project && failure.relative == relative
            }) {
                return Err(LpmError::Task(format!(
                    "failed to finalize staged task cache output {}: injected failure",
                    relative.display()
                )));
            }
        }
        staged_file.flush().map_err(|error| {
            LpmError::Task(format!(
                "failed to finalize staged task cache output {}: {error}",
                relative.display()
            ))
        })?;
        if let Some(hash) = file_hash {
            self.file_hashes.insert(relative.clone(), hash);
        }
        self.files.push(relative);
        Ok(())
    }

    pub(super) fn file_count(&self) -> usize {
        self.files.len()
    }

    fn hash_staged_output_files(&mut self) {
        let staged_outputs_dir = self.temp_path.join("outputs");
        for (rel, result) in owned::hash_files_blake3_parallel(&staged_outputs_dir, &self.files) {
            if let Ok((digest, _)) = result {
                self.file_hashes.insert(rel, digest);
            }
        }
    }

    #[cfg(test)]
    pub(super) fn apply(self, output_globs: &[String]) -> Result<(), LpmError> {
        let project_path = self.canonical_project.clone();
        let dummy_root = LpmRoot::from_dir(&project_path);
        let no_siblings = owned::LazySiblingOwned::new(&dummy_root, &project_path, None);
        match self.apply_if_with_options(output_globs, &[], None, &no_siblings, || Ok(true))? {
            ApplyOutcome::Applied { .. } => Ok(()),
            ApplyOutcome::Conflict(paths) => Err(LpmError::Task(format!(
                "task cache restore hit unexpected output conflict: {paths:?}"
            ))),
            ApplyOutcome::Declined => Err(LpmError::Task(
                "task cache restore validation unexpectedly rejected an unconditional restore"
                    .into(),
            )),
        }
    }

    pub(super) fn apply_if_with_options(
        self,
        output_globs: &[String],
        empty_dirs: &[PathBuf],
        owned_manifest: Option<&owned::OwnedOutputsManifest>,
        sibling_owned: &owned::LazySiblingOwned<'_>,
        validate: impl FnOnce() -> Result<bool, LpmError>,
    ) -> Result<ApplyOutcome, LpmError> {
        let mut this = self;
        // Release any cached staged-parent directory handle before moving or
        // cleaning up staged trees (Windows refuses renames of open dirs).
        this.staged_parent = None;
        let staging_outputs = this.temp_path.join("outputs");
        verify_open_directory_path(
            &this.open_staging().outputs,
            &staging_outputs,
            "staged task outputs",
        )?;
        let declared_files = collect_output_files(&staging_outputs, output_globs)?;
        verify_open_directory_path(
            &this.open_staging().outputs,
            &staging_outputs,
            "staged task outputs",
        )?;
        this.files.sort_unstable();
        if this.files != declared_files {
            return Err(LpmError::Task(
                "task cache archive contains files outside the declared outputs".into(),
            ));
        }
        let mut short_named = ShortNamedDirectories::default();
        if this
            .files
            .iter()
            .chain(empty_dirs.iter())
            .any(|relative| short_named.reaches_withheld(&this.canonical_project, relative))
        {
            return Err(LpmError::Task(
                "task cache archive reaches the project's .lpm, a .git or a project record by a short name"
                    .into(),
            ));
        }
        let mut git_directories = GitDirectories::default();
        if let Some(relative) = this
            .files
            .iter()
            .chain(empty_dirs.iter())
            .find(|relative| git_directories.contain(&this.canonical_project, relative))
        {
            return Err(LpmError::Task(format!(
                "task cache archive writes into a git directory in the project: {}",
                relative.display()
            )));
        }
        verify_open_directory_path(
            &this.project,
            &this.canonical_project,
            "task cache project directory",
        )?;
        let install_count = this.files.len();
        let restored_files = this.files.clone();
        let stored_outputs = collect_output_files(&this.canonical_project, output_globs)?;
        verify_open_directory_path(
            &this.project,
            &this.canonical_project,
            "task cache project directory",
        )?;
        let (stale_outputs, untracked_outputs, expected_stamps) =
            if let Some(owned) = owned_manifest {
                let plan = owned::plan_restore_ownership(
                    owned,
                    sibling_owned,
                    &this.canonical_project,
                    &this.files,
                    empty_dirs,
                    &stored_outputs,
                    &|rel, disk_size| {
                        let staged_path = staging_outputs.join(rel);
                        let meta = std::fs::symlink_metadata(&staged_path).ok()?;
                        if !meta.is_file() || meta.len() != disk_size {
                            return None;
                        }
                        let mut file = std::fs::File::open(&staged_path).ok()?;
                        let mut hasher = blake3::Hasher::new();
                        let mut buf = [0u8; 64 * 1024];
                        loop {
                            let n = file.read(&mut buf).ok()?;
                            if n == 0 {
                                break;
                            }
                            hasher.update(&buf[..n]);
                        }
                        Some(*hasher.finalize().as_bytes())
                    },
                );
                if !plan.conflicts.is_empty() {
                    return Ok(ApplyOutcome::Conflict(plan.conflicts));
                }
                let untracked = plan
                    .untracked_outputs
                    .iter()
                    .map(|p| owned::path_display_slash(p))
                    .collect();
                (
                    plan.safe_stale_to_remove,
                    untracked,
                    Some(plan.expected_stamps),
                )
            } else {
                let stale = stored_outputs
                    .iter()
                    .filter(|relative| !this.seen_paths.contains(*relative))
                    .cloned()
                    .collect();
                (stale, Vec::new(), None)
            };
        if install_count.saturating_add(stale_outputs.len()) > MAX_CACHE_ARCHIVE_ENTRIES {
            return Err(LpmError::Task(format!(
                "task cache restore exceeds entry-count cap ({MAX_CACHE_ARCHIVE_ENTRIES} entries)"
            )));
        }
        this.files.extend(stale_outputs);

        let mut files = std::mem::take(&mut this.files);
        let planned = write_restore_journal_for_plan_open(
            &this.open_staging().root,
            &this.project,
            &this.canonical_project,
            &mut files,
            install_count,
            &stored_outputs,
        );
        this.files = files;
        let existing_outputs = planned?;

        let mut transaction = RestoreTransaction::new_with_open_staging(
            this.canonical_project.clone(),
            this.project.try_clone()?,
            &this.open_staging().root,
            this.files.len(),
        )?;
        let installed_trees =
            match transaction.install_missing_top_level_trees(&this.files[..install_count]) {
                Ok(installed) => installed,
                Err(error) => {
                    let (error, rollback_failed) = transaction.rollback_error(error);
                    drop(transaction);
                    if rollback_failed {
                        return Err(this.preserve_recovery_data(error));
                    }
                    return Err(error);
                }
            };
        for (index, (relative, had_existing)) in this.files.iter().zip(existing_outputs).enumerate()
        {
            let installed_as_tree = index < install_count
                && relative.components().next().is_some_and(|component| {
                    let Component::Normal(root) = component else {
                        return false;
                    };
                    installed_trees.contains(root)
                });
            if installed_as_tree {
                continue;
            }
            let expected_stamp = expected_stamps
                .as_ref()
                .and_then(|stamps| stamps.get(relative).copied());
            let operation = if index < install_count {
                transaction.install_checked(relative, had_existing, expected_stamp)
            } else {
                transaction.remove_checked(relative, had_existing, expected_stamp)
            };
            match operation {
                Ok(()) => {}
                Err(RestoreStepFailure::Conflict(conflict_path)) => {
                    let dummy = LpmError::Task("task cache restore ownership conflict".into());
                    let (error, rollback_failed) = transaction.rollback_error(dummy);
                    drop(transaction);
                    if rollback_failed {
                        return Err(this.preserve_recovery_data(error));
                    }
                    return Ok(ApplyOutcome::Conflict(vec![conflict_path]));
                }
                Err(RestoreStepFailure::Error(error)) => {
                    let (error, rollback_failed) = transaction.rollback_error(error);
                    drop(transaction);
                    if rollback_failed {
                        return Err(this.preserve_recovery_data(error));
                    }
                    return Err(error);
                }
            }
        }
        if let Err(error) = transaction.create_empty_dirs(empty_dirs) {
            let (error, rollback_failed) = transaction.rollback_error(error);
            drop(transaction);
            if rollback_failed {
                return Err(this.preserve_recovery_data(error));
            }
            return Err(error);
        }
        match validate() {
            Ok(true) => {}
            Ok(false) => {
                let error = LpmError::Task(
                    "task cache context changed while cached outputs were restored".into(),
                );
                let (error, rollback_failed) = transaction.rollback_error(error);
                drop(transaction);
                if rollback_failed {
                    return Err(this.preserve_recovery_data(error));
                }
                return Ok(ApplyOutcome::Declined);
            }
            Err(error) => {
                let (error, rollback_failed) = transaction.rollback_error(error);
                drop(transaction);
                if rollback_failed {
                    return Err(this.preserve_recovery_data(error));
                }
                return Err(error);
            }
        }
        if let Err(error) = transaction.prepare_commit() {
            let (error, rollback_failed) = transaction.rollback_error(error);
            drop(transaction);
            if rollback_failed {
                return Err(this.preserve_recovery_data(error));
            }
            return Err(error);
        }
        if let Err(error) = write_restore_registration(
            &this.registry_record,
            &this.temp_path,
            StagingLocation::ProjectState,
            &this.token,
            true,
        ) {
            let (error, rollback_failed) = transaction.rollback_error(error);
            drop(transaction);
            if rollback_failed {
                return Err(this.preserve_recovery_data(error));
            }
            return Err(error);
        }
        transaction.mark_committed();
        drop(transaction);
        this.cleanup_registry_on_drop = false;
        if cleanup_open_staging(
            &this.staging_parent,
            Path::new(this.temp_path.file_name().ok_or_else(|| {
                LpmError::Task("restore staging directory has no file name".into())
            })?),
            this.staging
                .take()
                .expect("restore staging directory exists")
                .into_root(),
            &this.token,
        )? {
            remove_restore_registration(&this.registry_record)?;
        }
        Ok(ApplyOutcome::Applied {
            restored_files,
            restored_hashes: std::mem::take(&mut this.file_hashes),
            untracked_outputs,
            precomputed_stamps: None,
        })
    }

    fn open_staging(&self) -> &OpenStaging {
        self.staging
            .as_ref()
            .expect("restore staging directory exists")
    }

    #[cfg(test)]
    pub(super) fn temp_path(&self) -> &Path {
        &self.temp_path
    }

    pub(super) fn preserve_recovery_data(&mut self, error: LpmError) -> LpmError {
        self.cleanup_registry_on_drop = false;
        self.staged_parent = None;
        self.staging.take();
        LpmError::Task(format!(
            "{error}; recovery data was preserved at {}",
            self.temp_path.display()
        ))
    }
}

impl Drop for StagedOutputs {
    fn drop(&mut self) {
        self.staged_parent = None;
        if self.cleanup_registry_on_drop {
            let cleanup_succeeded = if let Some(staging) = self.staging.take()
                && let Some(name) = self.temp_path.file_name()
            {
                cleanup_open_staging(
                    &self.staging_parent,
                    Path::new(name),
                    staging.into_root(),
                    &self.token,
                )
                .is_ok_and(|removed| removed)
            } else {
                true
            };
            if cleanup_succeeded {
                let _ = remove_restore_registration(&self.registry_record);
            }
        }
    }
}

#[cfg(test)]
pub(super) fn write_restore_journal(
    restore_dir: &Path,
    project_dir: &Path,
    files: &[PathBuf],
) -> Result<Vec<bool>, LpmError> {
    write_restore_journal_for_plan(restore_dir, project_dir, files, files.len())
}

#[cfg(test)]
fn write_restore_journal_for_plan(
    restore_dir: &Path,
    project_dir: &Path,
    files: &[PathBuf],
    install_count: usize,
) -> Result<Vec<bool>, LpmError> {
    let restore = Dir::open_ambient_dir(restore_dir, cap_std::ambient_authority())?;
    let project = Dir::open_ambient_dir(project_dir, cap_std::ambient_authority())?;
    let mut stored = files.to_vec();
    stored.sort_unstable();
    write_restore_journal_for_plan_open(
        &restore,
        &project,
        project_dir,
        &mut files.to_vec(),
        install_count,
        &stored,
    )
}

/// Journals the restore of `files`: the first `install_count` from the
/// archive, the rest stale outputs to remove. `stored_outputs` are the
/// outputs as the project's directories store their names, sorted.
fn write_restore_journal_for_plan_open(
    restore: &Dir,
    project: &Dir,
    project_dir: &Path,
    files: &mut Vec<PathBuf>,
    install_count: usize,
    stored_outputs: &[PathBuf],
) -> Result<Vec<bool>, LpmError> {
    use std::io::BufWriter;

    if files.len() > MAX_CACHE_ARCHIVE_ENTRIES || install_count > files.len() {
        return Err(LpmError::Task(format!(
            "task cache restore journal exceeds output-count cap ({MAX_CACHE_ARCHIVE_ENTRIES} entries)"
        )));
    }
    let (existing_outputs, missing_directories) =
        analyze_restore_plan(project, project_dir, files, install_count, stored_outputs)?;
    write_open_file_atomic_with(
        restore,
        std::ffi::OsStr::new(RESTORE_JOURNAL_NAME),
        |file| {
            let mut writer = BufWriter::with_capacity(64 * 1024, file);
            writer.write_all(RESTORE_JOURNAL_MAGIC)?;
            let file_count = u32::try_from(files.len())
                .map_err(|_| LpmError::Task("too many task cache outputs for recovery".into()))?;
            writer.write_all(&file_count.to_le_bytes())?;
            let mut journal_bytes = RESTORE_JOURNAL_MAGIC.len() as u64 + 4;

            for (relative, had_existing) in files.iter().zip(&existing_outputs) {
                let path_bytes = restore_journal_path_bytes(relative);
                let path_len = u32::try_from(path_bytes.len()).map_err(|_| {
                    LpmError::Task(format!(
                        "task cache restore path is too long for recovery: {}",
                        relative.display()
                    ))
                })?;
                journal_bytes = journal_bytes.saturating_add(5 + u64::from(path_len));
                if journal_bytes > MAX_RESTORE_JOURNAL_BYTES {
                    return Err(LpmError::Task(format!(
                        "task cache restore journal exceeds {MAX_RESTORE_JOURNAL_BYTES} bytes"
                    )));
                }
                writer.write_all(&[u8::from(*had_existing)])?;
                writer.write_all(&path_len.to_le_bytes())?;
                writer.write_all(&path_bytes)?;
            }

            let directory_count = u32::try_from(missing_directories.len()).map_err(|_| {
                LpmError::Task("too many task cache directories for recovery".into())
            })?;
            writer.write_all(&directory_count.to_le_bytes())?;
            journal_bytes = journal_bytes.saturating_add(4);
            for relative in &missing_directories {
                let path_bytes = restore_journal_path_bytes(relative);
                let path_len = u32::try_from(path_bytes.len()).map_err(|_| {
                    LpmError::Task(format!(
                        "task cache restore directory path is too long for recovery: {}",
                        relative.display()
                    ))
                })?;
                journal_bytes = journal_bytes.saturating_add(4 + u64::from(path_len));
                if journal_bytes > MAX_RESTORE_JOURNAL_BYTES {
                    return Err(LpmError::Task(format!(
                        "task cache restore journal exceeds {MAX_RESTORE_JOURNAL_BYTES} bytes"
                    )));
                }
                writer.write_all(&path_len.to_le_bytes())?;
                writer.write_all(&path_bytes)?;
            }
            writer.flush()?;
            Ok(())
        },
    )?;
    Ok(existing_outputs)
}

fn analyze_restore_plan(
    project: &Dir,
    project_dir: &Path,
    files: &mut Vec<PathBuf>,
    install_count: usize,
    stored_outputs: &[PathBuf],
) -> Result<(Vec<bool>, Vec<PathBuf>), LpmError> {
    use cap_fs_ext::MetadataExt as _;

    let mut missing = HashSet::new();
    let mut existing_outputs = Vec::with_capacity(files.len());
    let mut identities = Vec::with_capacity(files.len());
    let mut cached_parent: Option<(PathBuf, Option<Dir>)> = None;

    for (index, relative) in files.iter().enumerate() {
        let parent_path = relative.parent().unwrap_or_else(|| Path::new(""));
        if cached_parent
            .as_ref()
            .is_none_or(|(cached_path, _)| cached_path != parent_path)
        {
            let mut current_path = PathBuf::new();
            let mut current_dir = Some(project.try_clone()?);
            for component in parent_path.components() {
                let Component::Normal(name) = component else {
                    return Err(LpmError::Task(format!(
                        "invalid task cache restore path: {}",
                        relative.display()
                    )));
                };
                current_path.push(name);
                if current_dir.is_none() || missing.contains(&current_path) {
                    current_dir = None;
                } else {
                    let parent = current_dir.as_ref().expect("restore parent is present");
                    match parent.open_dir_nofollow(name) {
                        Ok(next) => current_dir = Some(next),
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                            current_dir = None;
                        }
                        Err(error) => {
                            return Err(LpmError::Task(format!(
                                "task cache restore destination has an unsafe parent at {}: {error}",
                                project_dir.join(&current_path).display(),
                            )));
                        }
                    }
                }
                if current_dir.is_none()
                    && index < install_count
                    && missing.insert(current_path.clone())
                    && missing.len() > MAX_CACHE_ARCHIVE_ENTRIES
                {
                    return Err(LpmError::Task(format!(
                        "task cache restore journal exceeds directory-count cap ({MAX_CACHE_ARCHIVE_ENTRIES} entries)"
                    )));
                }
            }
            cached_parent = Some((parent_path.to_path_buf(), current_dir));
        }

        let name = relative.file_name().ok_or_else(|| {
            LpmError::Task(format!(
                "invalid empty task cache restore path: {}",
                relative.display()
            ))
        })?;
        let Some(parent) = cached_parent
            .as_ref()
            .and_then(|(_, parent)| parent.as_ref())
        else {
            existing_outputs.push(false);
            identities.push(None);
            continue;
        };
        match parent.symlink_metadata(name) {
            Ok(metadata) if cap_metadata_is_link_or_reparse(&metadata) => {
                return Err(LpmError::Task(format!(
                    "task cache restore destination contains a symlink or junction: {}",
                    project_dir.join(relative).display()
                )));
            }
            Ok(metadata) if metadata.is_file() => {
                existing_outputs.push(true);
                identities.push(Some((metadata.dev(), metadata.ino())));
            }
            Ok(_) => {
                return Err(LpmError::Task(format!(
                    "task cache restore destination has an incompatible entry: {}",
                    project_dir.join(relative).display()
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                existing_outputs.push(false);
                identities.push(None);
            }
            Err(error) => return Err(error.into()),
        }
    }
    keep_stale_outputs_that_are_other_files(
        files,
        &mut existing_outputs,
        &identities,
        install_count,
        stored_outputs,
    );

    let mut missing: Vec<_> = missing.into_iter().collect();
    missing.sort_unstable_by_key(|path| std::cmp::Reverse(path.components().count()));
    Ok((existing_outputs, missing))
}

/// Drops each stale output that is the file an archived output replaces,
/// reached by another spelling of its name, as a volume that folds case or
/// Unicode forms takes one: macOS and Windows volumes do by default. The
/// archive's path then names no stored entry, and the stale one is that
/// entry, which removing after the install would delete. A stale output
/// with the identity of an archived path the directory stores is another
/// link to the same file, and is removed as before.
fn keep_stale_outputs_that_are_other_files(
    files: &mut Vec<PathBuf>,
    existing_outputs: &mut Vec<bool>,
    identities: &[Option<(u64, u64)>],
    install_count: usize,
    stored_outputs: &[PathBuf],
) {
    if files.len() == install_count {
        return;
    }
    let replaced: HashSet<(u64, u64)> = files[..install_count]
        .iter()
        .zip(&identities[..install_count])
        .filter_map(|(relative, identity)| {
            identity.filter(|_| stored_outputs.binary_search(relative).is_err())
        })
        .collect();
    if replaced.is_empty() {
        return;
    }
    let keep: Vec<bool> = identities
        .iter()
        .enumerate()
        .map(|(index, identity)| {
            index < install_count || identity.is_none_or(|identity| !replaced.contains(&identity))
        })
        .collect();
    let mut kept = keep.iter();
    files.retain(|_| *kept.next().expect("one decision per output"));
    let mut kept = keep.iter();
    existing_outputs.retain(|_| *kept.next().expect("one decision per output"));
}

struct RestoreRegistryRecord {
    dir: Dir,
    name: std::ffi::OsString,
    path: PathBuf,
}

fn restore_registry_record(
    root: &LpmRoot,
    canonical_project: &Path,
) -> Result<RestoreRegistryRecord, LpmError> {
    let (cache, cache_path) = open_cache_root(root, true)?.expect("created cache directory");
    let registry_dir = open_or_create_directory_with(
        &cache,
        RESTORE_REGISTRY_DIR,
        true,
        false,
        "task cache restore registry",
    )?
    .expect("created task cache restore registry");
    let registry_path = cache_path.join(RESTORE_REGISTRY_DIR);
    let mut hasher = Sha256::new();
    hash_path_identity(&mut hasher, canonical_project);
    let name = std::ffi::OsString::from(format!("{}.bin", hex::encode(hasher.finalize())));
    Ok(RestoreRegistryRecord {
        path: registry_path.join(&name),
        dir: registry_dir,
        name,
    })
}

#[cfg(test)]
fn write_restore_owner(
    restore_dir: &Path,
    token: &[u8; RESTORE_TOKEN_BYTES],
) -> Result<(), LpmError> {
    let restore = Dir::open_ambient_dir(restore_dir, cap_std::ambient_authority())?;
    write_restore_owner_open(&restore, token)
}

fn write_restore_owner_open(
    restore: &Dir,
    token: &[u8; RESTORE_TOKEN_BYTES],
) -> Result<(), LpmError> {
    let mut options = cap_std::fs::OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create_new(true)
        .follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut owner = restore.open_with(RESTORE_OWNER_NAME, &options)?.into_std();
    owner.write_all(RESTORE_OWNER_MAGIC)?;
    owner.write_all(token)?;
    set_open_file_permissions_restricted(&owner)?;
    Ok(())
}

#[cfg(test)]
fn write_restore_committed(staging: &Dir) -> Result<(), LpmError> {
    write_open_file_atomic_with(
        staging,
        std::ffi::OsStr::new(RESTORE_COMMITTED_NAME),
        |file| {
            file.write_all(RESTORE_COMMITTED_MAGIC)?;
            Ok(())
        },
    )
}

#[cfg(test)]
pub(super) fn write_restore_committed_for_test(restore_dir: &Path) -> Result<(), LpmError> {
    let staging = Dir::open_ambient_dir(restore_dir, cap_std::ambient_authority())?;
    write_restore_committed(&staging)
}

fn restore_is_committed(staging: &Dir, restore_dir: &Path) -> Result<bool, LpmError> {
    let Some(marker) = open_optional_regular_file(
        staging,
        std::ffi::OsStr::new(RESTORE_COMMITTED_NAME),
        "task cache restore commit marker",
    )?
    else {
        return Ok(false);
    };
    let marker_path = restore_dir.join(RESTORE_COMMITTED_NAME);
    let (bytes, metadata) = lpm_common::read_file_capped_from_open_file(
        marker.into_std(),
        &marker_path,
        RESTORE_COMMITTED_MAGIC.len() as u64,
    )?;
    if !metadata.is_file() || bytes != RESTORE_COMMITTED_MAGIC {
        return Err(LpmError::Task(format!(
            "invalid task cache restore commit marker: {}",
            marker_path.display()
        )));
    }
    Ok(true)
}

fn write_restore_registration(
    record: &RestoreRegistryRecord,
    restore_dir: &Path,
    location: StagingLocation,
    token: &[u8; RESTORE_TOKEN_BYTES],
    committed: bool,
) -> Result<(), LpmError> {
    let staging_name = restore_dir.file_name().ok_or_else(|| {
        LpmError::Task(format!(
            "task cache restore directory has no name: {}",
            restore_dir.display()
        ))
    })?;
    let staging_path = Path::new(staging_name);
    let Some(Component::Normal(_)) = staging_path.components().next() else {
        return Err(LpmError::Task(
            "invalid task cache restore directory name".into(),
        ));
    };
    if staging_path.components().count() != 1 {
        return Err(LpmError::Task(
            "invalid task cache restore directory name".into(),
        ));
    }
    let name_bytes = restore_journal_path_bytes(staging_path);
    let name_len = u32::try_from(name_bytes.len())
        .map_err(|_| LpmError::Task("task cache restore directory name is too long".into()))?;
    let mut record_bytes = Vec::with_capacity(
        RESTORE_REGISTRY_MAGIC.len() + 1 + 4 + name_bytes.len() + RESTORE_TOKEN_BYTES,
    );
    record_bytes.extend_from_slice(match location {
        StagingLocation::ProjectState => RESTORE_REGISTRY_MAGIC,
        StagingLocation::ProjectRoot => RESTORE_REGISTRY_MAGIC_V2,
    });
    record_bytes.push(u8::from(committed));
    record_bytes.extend_from_slice(&name_len.to_le_bytes());
    record_bytes.extend_from_slice(&name_bytes);
    record_bytes.extend_from_slice(token);
    write_open_file_atomic_with(&record.dir, &record.name, |file| {
        file.write_all(&record_bytes)?;
        Ok(())
    })?;
    Ok(())
}

struct RestoreRegistration {
    staging_name: PathBuf,
    location: StagingLocation,
    token: [u8; RESTORE_TOKEN_BYTES],
    committed: bool,
}

fn decode_restore_registration(bytes: &[u8]) -> Result<RestoreRegistration, LpmError> {
    let with_state = [
        (RESTORE_REGISTRY_MAGIC, StagingLocation::ProjectState),
        (RESTORE_REGISTRY_MAGIC_V2, StagingLocation::ProjectRoot),
    ]
    .into_iter()
    .find(|(magic, _)| bytes.starts_with(magic));
    let (mut cursor, location, committed) = if let Some((magic, location)) = with_state {
        let state = *bytes
            .get(magic.len())
            .ok_or_else(|| LpmError::Task("truncated task cache restore registry record".into()))?;
        let committed = match state {
            0 => false,
            1 => true,
            _ => {
                return Err(LpmError::Task(
                    "invalid task cache restore registry state".into(),
                ));
            }
        };
        (magic.len() + 1, location, committed)
    } else if bytes.starts_with(RESTORE_REGISTRY_MAGIC_V1) {
        (
            RESTORE_REGISTRY_MAGIC_V1.len(),
            StagingLocation::ProjectRoot,
            false,
        )
    } else {
        return Err(LpmError::Task(
            "invalid task cache restore registry record".into(),
        ));
    };
    let name_len = read_restore_journal_u32(bytes, &mut cursor)? as usize;
    let name_end = cursor.checked_add(name_len).ok_or_else(|| {
        LpmError::Task("invalid task cache restore registry record length".into())
    })?;
    let name_bytes = bytes
        .get(cursor..name_end)
        .ok_or_else(|| LpmError::Task("truncated task cache restore registry record".into()))?;
    cursor = name_end;
    let token_end = cursor.checked_add(RESTORE_TOKEN_BYTES).ok_or_else(|| {
        LpmError::Task("invalid task cache restore registry record length".into())
    })?;
    let token: [u8; RESTORE_TOKEN_BYTES] = bytes
        .get(cursor..token_end)
        .ok_or_else(|| LpmError::Task("truncated task cache restore registry record".into()))?
        .try_into()
        .expect("restore token length was checked");
    if token_end != bytes.len() {
        return Err(LpmError::Task(
            "task cache restore registry record has trailing data".into(),
        ));
    }
    let staging_name = restore_journal_path_from_bytes(name_bytes)?;
    let mut components = staging_name.components();
    let Some(Component::Normal(name)) = components.next() else {
        return Err(LpmError::Task(
            "invalid task cache restore directory name".into(),
        ));
    };
    if components.next().is_some() || !name.to_string_lossy().starts_with(RESTORE_TEMP_PREFIX) {
        return Err(LpmError::Task(
            "invalid task cache restore directory name".into(),
        ));
    }
    Ok(RestoreRegistration {
        staging_name,
        location,
        token,
        committed,
    })
}

fn remove_restore_registration(record: &RestoreRegistryRecord) -> Result<(), LpmError> {
    match record.dir.remove_file_or_symlink(&record.name) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn register_restore_for_test(
    root: &LpmRoot,
    project_dir: &Path,
    restore_dir: &Path,
) -> Result<(), LpmError> {
    let canonical_project = std::fs::canonicalize(project_dir)?;
    let record = restore_registry_record(root, &canonical_project)?;
    let token = [0x5au8; RESTORE_TOKEN_BYTES];
    set_dir_permissions_restricted(restore_dir)?;
    write_restore_owner(restore_dir, &token)?;
    write_restore_registration(
        &record,
        restore_dir,
        staging_location_for_test(&canonical_project, restore_dir),
        &token,
        false,
    )
}

#[cfg(test)]
fn staging_location_for_test(canonical_project: &Path, restore_dir: &Path) -> StagingLocation {
    let parent = restore_dir
        .parent()
        .and_then(|parent| std::fs::canonicalize(parent).ok());
    if parent.as_deref() == Some(canonical_project) {
        StagingLocation::ProjectRoot
    } else {
        StagingLocation::ProjectState
    }
}

#[cfg(test)]
pub(super) fn mark_restore_registration_committed_for_test(
    root: &LpmRoot,
    project_dir: &Path,
    restore_dir: &Path,
) -> Result<(), LpmError> {
    let canonical_project = std::fs::canonicalize(project_dir)?;
    let record = restore_registry_record(root, &canonical_project)?;
    write_restore_registration(
        &record,
        restore_dir,
        staging_location_for_test(&canonical_project, restore_dir),
        &[0x5au8; RESTORE_TOKEN_BYTES],
        true,
    )
}

fn recover_interrupted_restore(
    project_dir: &Path,
    record: &RestoreRegistryRecord,
) -> Result<(), LpmError> {
    let record_file = match open_optional_regular_file(
        &record.dir,
        &record.name,
        "task cache restore registry record",
    ) {
        Ok(Some(file)) => file,
        Ok(None) => return Ok(()),
        Err(error) => {
            remove_restore_registration(record)?;
            return Err(error);
        }
    };
    let record_metadata = record_file.metadata()?;
    if record_metadata.len() > MAX_RESTORE_REGISTRY_BYTES {
        remove_restore_registration(record)?;
        return Err(LpmError::Task(format!(
            "task cache restore registry record exceeds {MAX_RESTORE_REGISTRY_BYTES} bytes"
        )));
    }
    let (record_bytes, _) = lpm_common::read_file_capped_from_open_file(
        record_file.into_std(),
        &record.path,
        MAX_RESTORE_REGISTRY_BYTES,
    )
    .map_err(|error| {
        LpmError::Task(format!(
            "failed to read task cache restore registry: {error}"
        ))
    })?;
    let registration = match decode_restore_registration(&record_bytes) {
        Ok(registration) => registration,
        Err(error) => {
            remove_restore_registration(record)?;
            return Err(error);
        }
    };
    let restore_dir = registration
        .location
        .parent(project_dir)
        .join(&registration.staging_name);
    recover_registered_restore(
        project_dir,
        registration.location,
        &restore_dir,
        record,
        &registration.token,
        registration.committed,
    )
}

fn recover_registered_restore(
    project_dir: &Path,
    location: StagingLocation,
    restore_dir: &Path,
    record: &RestoreRegistryRecord,
    token: &[u8; RESTORE_TOKEN_BYTES],
    committed: bool,
) -> Result<(), LpmError> {
    let project = Dir::open_ambient_dir(project_dir, cap_std::ambient_authority())?;
    let staging_name = restore_dir
        .strip_prefix(location.parent(project_dir))
        .map_err(|_| {
            LpmError::Task(format!(
                "task cache restore directory is outside the project: {}",
                restore_dir.display()
            ))
        })?;
    if staging_name.components().count() != 1 {
        return Err(LpmError::Task(format!(
            "invalid task cache restore directory: {}",
            restore_dir.display()
        )));
    }
    let staging_parent = match location.open_parent(&project) {
        Ok(parent) => parent,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            remove_restore_registration(record)?;
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };
    let staging = match staging_parent.open_dir_nofollow(staging_name) {
        Ok(staging) => staging,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            remove_restore_registration(record)?;
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };
    if !restore_owner_matches_open(&staging, token)? {
        remove_restore_registration(record)?;
        return Ok(());
    }
    if committed || restore_is_committed(&staging, restore_dir)? {
        if cleanup_open_staging(&staging_parent, staging_name, staging, token)? {
            remove_restore_registration(record)?;
        }
        return Ok(());
    }
    let journal_path = restore_dir.join(RESTORE_JOURNAL_NAME);
    let journal_file = match open_cap_file_nofollow(&staging, Path::new(RESTORE_JOURNAL_NAME)) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if cleanup_open_staging(&staging_parent, staging_name, staging, token)? {
                remove_restore_registration(record)?;
            }
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };
    // A restore doesn't sync its journal, so one a crash tore is abandoned:
    // its staging directory goes, and the outputs stay as the crash left
    // them, as an unsynced restore's would. Failing here instead would fail
    // every later restore of the project.
    let abandon_torn_journal = |staging: Dir| -> Result<(), LpmError> {
        tracing::debug!(
            "abandoning task cache restore with a torn journal: {}",
            restore_dir.display()
        );
        if cleanup_open_staging(&staging_parent, staging_name, staging, token)? {
            remove_restore_registration(record)?;
        }
        Ok(())
    };
    if journal_file.metadata()?.len() > MAX_RESTORE_JOURNAL_BYTES {
        drop(journal_file);
        return abandon_torn_journal(staging);
    }
    let (journal, metadata) = lpm_common::read_file_capped_from_open_file(
        journal_file.into_std(),
        &journal_path,
        MAX_RESTORE_JOURNAL_BYTES,
    )
    .map_err(|error| {
        LpmError::Task(format!(
            "failed to read task cache restore journal: {error}"
        ))
    })?;
    if !metadata.is_file() || lpm_common::is_symlink_or_junction(&metadata) {
        return Err(LpmError::Task(format!(
            "task cache restore journal is not a real file: {}",
            journal_path.display()
        )));
    }
    let Ok(journal) = decode_restore_journal(&journal) else {
        return abandon_torn_journal(staging);
    };
    let output = staging.open_dir_nofollow("outputs").map_err(|error| {
        LpmError::Task(format!(
            "task cache recovery output root is unsafe: {error}"
        ))
    })?;
    let backup = staging.open_dir_nofollow("backups").map_err(|error| {
        LpmError::Task(format!(
            "task cache recovery backup root is unsafe: {error}"
        ))
    })?;

    for (relative, had_existing) in journal.outputs.into_iter().rev() {
        let backup_entry = lookup_file_nofollow(&backup, &relative, "recovery backup")?;
        if let Some(backup_file) = backup_entry {
            #[cfg(test)]
            wait_for_cache_race_barrier(
                &RECOVERY_BACKUP_RACE_BARRIER,
                &restore_dir.join("backups").join(&relative),
            );
            let (destination_parent, destination_name) =
                open_or_create_parent_nofollow(&project, &relative, "recovery destination")?;
            match destination_parent.remove_file_or_symlink(&destination_name) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
            publish_verified_file(
                backup_file,
                &destination_parent,
                &destination_name,
                "task cache recovery backup",
            )?;
        } else if !had_existing
            && recovery_output_was_installed(&output, &project, &relative)?
            && let Some((destination_parent, destination_name)) =
                lookup_path_parent_nofollow(&project, &relative, "recovery destination")?
        {
            match destination_parent.remove_file_or_symlink(&destination_name) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
    }

    for relative in journal.initially_missing_directories {
        if let Some((parent, name)) =
            lookup_path_parent_nofollow(&project, &relative, "recovery directory")?
        {
            match parent.remove_dir(name) {
                Ok(()) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::DirectoryNotEmpty
                    ) => {}
                Err(error) => return Err(error.into()),
            }
        }
    }

    // Windows can't remove the staging directory while a handle to a
    // directory in it is open.
    drop((output, backup));
    if cleanup_open_staging(&staging_parent, staging_name, staging, token)? {
        remove_restore_registration(record)?;
    }
    Ok(())
}

fn recovery_output_was_installed(
    output: &Dir,
    project: &Dir,
    relative: &Path,
) -> Result<bool, LpmError> {
    let Some(staged) = lookup_file_nofollow(output, relative, "recovery output")? else {
        return Ok(true);
    };
    let Some(destination) = lookup_file_nofollow(project, relative, "recovery destination")? else {
        return Ok(false);
    };
    let staged_identity = same_file::Handle::from_file(staged.into_std())?;
    let destination_identity = same_file::Handle::from_file(destination.into_std())?;
    Ok(staged_identity == destination_identity)
}

/// Removes a restore's staging directory and says whether it is gone. One
/// that stays, as Windows keeps a directory while another process holds a
/// deleted entry in it open, gets its owner token back, so the registry
/// record that the caller then keeps still leads a later restore to it.
fn cleanup_open_staging(
    project: &Dir,
    staging_name: &Path,
    staging: Dir,
    token: &[u8; RESTORE_TOKEN_BYTES],
) -> Result<bool, LpmError> {
    #[cfg(test)]
    {
        let mut failure = STAGING_CLEANUP_FAILURE
            .lock()
            .expect("staging cleanup failure lock");
        if failure.as_deref() == staging_name.file_name() {
            failure.take();
            return Err(LpmError::Task(format!(
                "failed to clean task cache restore staging directory {}: injected failure",
                staging_name.display()
            )));
        }
    }
    clean_open_cache_ephemeral(&staging)?;
    #[cfg(test)]
    {
        let mut leftover = STAGING_CLEANUP_LEFTOVER
            .lock()
            .expect("staging cleanup leftover lock");
        if leftover.as_deref() == staging_name.file_name() {
            leftover.take();
            staging.write("leftover", b"held open elsewhere")?;
        }
    }
    let identity = lpm_common::atomic_write::file_identity(&staging.try_clone()?.into_std_file())?;
    drop(staging);
    match project.remove_dir(staging_name) {
        Ok(()) => Ok(true),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::DirectoryNotEmpty => {
            let staging = project.open_dir_nofollow(staging_name)?;
            if lpm_common::atomic_write::file_identity(&staging.try_clone()?.into_std_file())?
                == identity
            {
                write_restore_owner_open(&staging, token)?;
            }
            Ok(false)
        }
        Err(error) => Err(error.into()),
    }
}

fn restore_owner_matches_open(
    staging: &Dir,
    token: &[u8; RESTORE_TOKEN_BYTES],
) -> Result<bool, LpmError> {
    let owner = match open_cap_file_nofollow(staging, Path::new(RESTORE_OWNER_NAME)) {
        Ok(owner) => owner,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    let expected_len = RESTORE_OWNER_MAGIC.len() + RESTORE_TOKEN_BYTES;
    let (owner, metadata) = lpm_common::read_file_capped_from_open_file(
        owner.into_std(),
        Path::new(RESTORE_OWNER_NAME),
        expected_len as u64,
    )
    .map_err(|error| LpmError::Task(format!("failed to read task cache restore owner: {error}")))?;
    Ok(metadata.is_file()
        && !lpm_common::is_symlink_or_junction(&metadata)
        && owner.len() == expected_len
        && owner.starts_with(RESTORE_OWNER_MAGIC)
        && owner[RESTORE_OWNER_MAGIC.len()..] == token[..])
}

fn open_cap_file_nofollow(
    root: &Dir,
    relative: &Path,
) -> Result<cap_std::fs::File, std::io::Error> {
    let (parent, name) = open_existing_parent_nofollow(root, relative, "restore file")
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    parent.open_with(name, &options)
}

fn open_optional_regular_file(
    parent: &Dir,
    name: &std::ffi::OsStr,
    label: &str,
) -> Result<Option<cap_std::fs::File>, LpmError> {
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    let file = match parent.open_with(name, &options) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(LpmError::Task(format!(
                "failed to open {label} without following links: {error}"
            )));
        }
    };
    if !file.metadata()?.is_file() {
        return Err(LpmError::Task(format!("{label} is not a real file")));
    }
    Ok(Some(file))
}

/// Whether `existing` already holds what publishing `staged` over it would
/// leave: the same bytes, permissions and modification time. Both handles
/// are left at an unspecified offset.
/// What an output already in the project needs for the restore to leave
/// what the archive holds there.
enum ExistingOutput {
    /// Nothing: it holds the archive's bytes, mode and mtime.
    Restored,
    /// The archived mtime, `archived`, in place of its own, `original`: it
    /// holds the archive's bytes and mode, and its mtime is finer than the
    /// whole second the archive keeps, as the run that stored the entry left
    /// it.
    ArchivedTime {
        original: std::time::SystemTime,
        archived: std::time::SystemTime,
    },
    /// Replacing.
    Replace,
}

fn compare_existing_output(
    existing: &cap_std::fs::File,
    staged: &cap_std::fs::File,
    buffer: &mut Vec<u8>,
) -> Result<ExistingOutput, LpmError> {
    let existing_metadata = existing.metadata()?;
    let staged_metadata = staged.metadata()?;
    if existing_metadata.len() != staged_metadata.len()
        || !restored_permissions_match(&existing_metadata, &staged_metadata)
    {
        return Ok(ExistingOutput::Replace);
    }
    let original = existing_metadata.modified()?.into_std();
    let archived = staged_metadata.modified()?.into_std();
    let needed = if original == archived {
        ExistingOutput::Restored
    } else if archived_time_settable_in_place(&existing_metadata, original, archived) {
        ExistingOutput::ArchivedTime { original, archived }
    } else {
        return Ok(ExistingOutput::Replace);
    };
    Ok(
        if same_bytes(existing, staged, existing_metadata.len(), buffer)? {
            needed
        } else {
            ExistingOutput::Replace
        },
    )
}

/// Whether an output's own mtime, `original`, can take the `archived` one
/// in place (`set_open_file_modified`): when no other link shares the file
/// and the two agree to the whole second the archive keeps. A crash leaves
/// such an output with the same bytes and an mtime under a second from its
/// own. Windows sets times only through a handle open to write attributes,
/// which the restore doesn't hold, so it replaces the output instead.
#[cfg(unix)]
fn archived_time_settable_in_place(
    metadata: &cap_std::fs::Metadata,
    original: std::time::SystemTime,
    archived: std::time::SystemTime,
) -> bool {
    use cap_std::fs::MetadataExt as _;

    metadata.nlink() == 1
        && original
            .duration_since(archived)
            .is_ok_and(|finer| finer < std::time::Duration::from_secs(1))
}

#[cfg(not(unix))]
fn archived_time_settable_in_place(
    _metadata: &cap_std::fs::Metadata,
    _original: std::time::SystemTime,
    _archived: std::time::SystemTime,
) -> bool {
    false
}

/// Sets an open file's mtime through a duplicate of its handle. Unix needs
/// only ownership of the file for that, not a handle open to write.
fn set_open_file_modified(
    file: &cap_std::fs::File,
    modified: std::time::SystemTime,
) -> std::io::Result<()> {
    file.try_clone()?.into_std().set_modified(modified)
}

/// Whether both readers hold exactly `len` bytes, the same ones. A reader
/// that ends early or goes on past `len`, as a file written to since its
/// size was read does, doesn't match.
pub(super) fn same_bytes(
    mut existing: impl std::io::Read,
    mut staged: impl std::io::Read,
    len: u64,
    buffer: &mut Vec<u8>,
) -> std::io::Result<bool> {
    const CHUNK: usize = 64 * 1024;
    buffer.resize(2 * CHUNK, 0);
    let (existing_chunk, staged_chunk) = buffer.split_at_mut(CHUNK);
    let mut remaining = len;
    while remaining > 0 {
        let length = usize::try_from(remaining.min(CHUNK as u64)).unwrap_or(CHUNK);
        for (reader, chunk) in [
            (
                &mut existing as &mut dyn std::io::Read,
                &mut existing_chunk[..length],
            ),
            (
                &mut staged as &mut dyn std::io::Read,
                &mut staged_chunk[..length],
            ),
        ] {
            match reader.read_exact(chunk) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                    return Ok(false);
                }
                Err(error) => return Err(error),
            }
        }
        if existing_chunk[..length] != staged_chunk[..length] {
            return Ok(false);
        }
        remaining -= length as u64;
    }
    Ok(at_end(&mut existing)? && at_end(&mut staged)?)
}

fn at_end(reader: &mut impl std::io::Read) -> std::io::Result<bool> {
    let mut extra = [0u8; 1];
    loop {
        match reader.read(&mut extra) {
            Ok(read) => return Ok(read == 0),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

#[cfg(unix)]
fn restored_permissions_match(
    existing: &cap_std::fs::Metadata,
    staged: &cap_std::fs::Metadata,
) -> bool {
    use cap_std::fs::PermissionsExt as _;

    existing.permissions().mode() & 0o7777 == staged.permissions().mode() & 0o7777
}

#[cfg(not(unix))]
fn restored_permissions_match(
    existing: &cap_std::fs::Metadata,
    staged: &cap_std::fs::Metadata,
) -> bool {
    existing.permissions().readonly() == staged.permissions().readonly()
}

fn publish_verified_file(
    source: cap_std::fs::File,
    destination_parent: &Dir,
    destination_name: &std::ffi::OsStr,
    label: &str,
) -> Result<(), LpmError> {
    use std::io::{Read as _, Seek as _, Write as _};

    let mut source = source.into_std();
    let metadata = source.metadata()?;
    if !metadata.is_file() {
        return Err(LpmError::Task(format!("{label} is not a real file")));
    }
    source.rewind()?;
    let (temporary_name, temporary) = create_private_restore_file(destination_parent)?;
    let mut temporary = temporary.into_std();
    let result = (|| {
        let size = metadata.len();
        if copy_file_bytes(&mut source, &mut temporary, size)? != size {
            return Err(LpmError::Task(format!(
                "{label} became shorter while it was copied"
            )));
        }
        let mut extra = [0u8; 1];
        if source.read(&mut extra)? != 0 || source.metadata()?.len() != size {
            return Err(LpmError::Task(format!(
                "{label} changed size while it was copied"
            )));
        }
        temporary.set_times(std::fs::FileTimes::new().set_modified(metadata.modified()?))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            temporary.set_permissions(std::fs::Permissions::from_mode(
                metadata.permissions().mode() & 0o777,
            ))?;
        }
        temporary.flush()?;
        drop(temporary);
        destination_parent.rename(
            Path::new(&temporary_name),
            destination_parent,
            Path::new(destination_name),
        )?;
        Ok(())
    })();
    if result.is_err() {
        let _ = destination_parent.remove_file_or_symlink(&temporary_name);
    }
    result
}

fn publish_staged_file(
    source: cap_std::fs::File,
    source_parent: &Dir,
    source_name: &Path,
    destination_parent: &Dir,
    destination_name: &std::ffi::OsStr,
) -> Result<(), LpmError> {
    let (temporary_name, temporary) = create_private_restore_file(destination_parent)?;
    let result = (|| {
        let temporary_identity = copy_staged_file(source, temporary)?;
        link_publication_receipt(
            destination_parent,
            &temporary_name,
            source_parent,
            source_name,
            &temporary_identity,
        )?;
        match rename_staged_file_noreplace(
            destination_parent,
            Path::new(&temporary_name),
            destination_parent,
            destination_name,
        ) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(LpmError::Task(format!(
                    "task cache output appeared during publication: {}",
                    destination_name.to_string_lossy()
                )));
            }
            Err(error) => return Err(error.into()),
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = destination_parent.remove_file_or_symlink(&temporary_name);
    }
    result
}

/// Copies the verified staged output, read through its open handle, into
/// `temporary` with its modification time and mode, and closes
/// both, as FAT can't rename or remove a name a handle holds open.
/// Copies up to `size` bytes from `source` and returns how many it copied.
/// `std::io::copy` copies between files in the kernel on Linux, and
/// elsewhere reads 8 KiB at a time, so a larger file elsewhere goes through
/// a 64 KiB buffer.
fn copy_file_bytes(
    source: &mut std::fs::File,
    destination: &mut std::fs::File,
    size: u64,
) -> std::io::Result<u64> {
    use std::io::{Read as _, Write as _};

    const COPY_BUFFER_BYTES: usize = 64 * 1024;
    let mut limited = source.take(size);
    if cfg!(target_os = "linux") || size <= 8 * 1024 {
        return std::io::copy(&mut limited, destination);
    }
    let mut buffered = std::io::BufWriter::with_capacity(COPY_BUFFER_BYTES, destination);
    let copied = std::io::copy(&mut limited, &mut buffered)?;
    buffered.flush()?;
    Ok(copied)
}

fn copy_staged_file(
    source: cap_std::fs::File,
    temporary: cap_std::fs::File,
) -> Result<same_file::Handle, LpmError> {
    use std::io::{Read as _, Seek as _, Write as _};

    let mut source = source.into_std();
    let metadata = source.metadata()?;
    source.rewind()?;
    let mut temporary = temporary.into_std();
    let size = metadata.len();
    if copy_file_bytes(&mut source, &mut temporary, size)? != size {
        return Err(LpmError::Task(
            "staged task cache output became shorter while it was copied".into(),
        ));
    }
    let mut extra = [0u8; 1];
    if source.read(&mut extra)? != 0 || source.metadata()?.len() != size {
        return Err(LpmError::Task(
            "staged task cache output changed size while it was copied".into(),
        ));
    }
    drop(source);
    temporary.set_times(std::fs::FileTimes::new().set_modified(metadata.modified()?))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        temporary.set_permissions(std::fs::Permissions::from_mode(
            metadata.permissions().mode() & 0o777,
        ))?;
    }
    temporary.flush()?;
    Ok(same_file::Handle::from_file(temporary)?)
}

/// Replaces the staged output with a hard link to its published copy,
/// which recovery takes as proof that the published file is the restore's
/// own. A volume without hard links, as exFAT and FAT are, keeps the
/// staged file, and recovery leaves a new output it can't prove is its
/// own where it is.
fn link_publication_receipt(
    destination_parent: &Dir,
    temporary_name: &str,
    source_parent: &Dir,
    source_name: &Path,
    temporary_identity: &same_file::Handle,
) -> Result<(), LpmError> {
    let receipt_name = random_private_name(".lpm-cache-receipt-")?;
    match destination_parent.hard_link(
        Path::new(temporary_name),
        source_parent,
        Path::new(&receipt_name),
    ) {
        Ok(()) => {}
        Err(error) if volume_lacks_hard_links(&error) => return Ok(()),
        Err(error) => return Err(error.into()),
    }
    let receipt = open_optional_regular_file(
        source_parent,
        std::ffi::OsStr::new(&receipt_name),
        "task cache restore publication receipt",
    )?
    .ok_or_else(|| LpmError::Task("task cache restore publication receipt disappeared".into()))?;
    if &same_file::Handle::from_file(receipt.into_std())? != temporary_identity {
        let _ = source_parent.remove_file_or_symlink(&receipt_name);
        return Err(LpmError::Task(
            "task cache restore publication receipt changed while it was created".into(),
        ));
    }
    source_parent.rename(Path::new(&receipt_name), source_parent, source_name)?;
    Ok(())
}

/// Whether a hard link failed because the volume keeps none: exFAT and FAT
/// report `ENOTSUP` on macOS, `EPERM` on Linux, and
/// `ERROR_INVALID_FUNCTION` or `ERROR_NOT_SUPPORTED` on Windows.
fn volume_lacks_hard_links(error: &std::io::Error) -> bool {
    let Some(code) = error.raw_os_error() else {
        return false;
    };
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        use rustix::io::Errno;

        let unsupported = [Errno::NOTSUP, Errno::OPNOTSUPP];
        #[cfg(target_os = "linux")]
        let unsupported = [unsupported[0], unsupported[1], Errno::PERM];
        unsupported.iter().any(|errno| errno.raw_os_error() == code)
    }
    #[cfg(windows)]
    {
        matches!(code, 1 | 50)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = code;
        false
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn rename_staged_file_noreplace(
    source_parent: &Dir,
    source_name: &Path,
    destination_parent: &Dir,
    destination_name: &std::ffi::OsStr,
) -> Result<(), std::io::Error> {
    use rustix::fs::{RenameFlags, renameat_with};

    match renameat_with(
        source_parent,
        source_name,
        destination_parent,
        Path::new(destination_name),
        RenameFlags::NOREPLACE,
    ) {
        Err(error) if lacks_noreplace_rename(error) => {
            // exFAT and FAT on macOS have no rename that refuses an existing
            // name, so this checks, then renames, which leaves a window
            // such a volume can't close.
            match destination_parent.symlink_metadata(destination_name) {
                Ok(_) => Err(std::io::ErrorKind::AlreadyExists.into()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    source_parent.rename(source_name, destination_parent, destination_name)
                }
                Err(error) => Err(error),
            }
        }
        result => result.map_err(std::io::Error::from),
    }
}

/// Whether a no-replace rename failed because the volume has none, as
/// exFAT and FAT on macOS report. Linux gives `ENOTSUP` and `EOPNOTSUPP` one
/// number.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn lacks_noreplace_rename(error: rustix::io::Errno) -> bool {
    use rustix::io::Errno;

    error == Errno::NOTSUP || error == Errno::OPNOTSUPP || error == Errno::INVAL
}

#[cfg(windows)]
fn rename_staged_file_noreplace(
    source_parent: &Dir,
    source_name: &Path,
    destination_parent: &Dir,
    destination_name: &std::ffi::OsStr,
) -> Result<(), std::io::Error> {
    use cap_std::fs::OpenOptionsExt as _;
    use windows_sys::Win32::Storage::FileSystem::{DELETE, SYNCHRONIZE};

    let mut options = cap_std::fs::OpenOptions::new();
    options
        .access_mode(DELETE | SYNCHRONIZE)
        .follow(FollowSymlinks::No);
    let staged = source_parent.open_with(source_name, &options)?;
    lpm_common::rename_open_file_noreplace(destination_parent, destination_name, &staged)
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn rename_staged_file_noreplace(
    source_parent: &Dir,
    source_name: &Path,
    _destination_parent: &Dir,
    _destination_name: &std::ffi::OsStr,
) -> Result<(), std::io::Error> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        format!(
            "atomic task cache publication is unsupported for {}",
            source_parent
                .metadata(source_name)
                .map(|_| source_name.display().to_string())
                .unwrap_or_else(|_| "staged output".into())
        ),
    ))
}

fn create_private_restore_file(directory: &Dir) -> Result<(String, cap_std::fs::File), LpmError> {
    use std::fmt::Write as _;

    let mut last_collision = None;
    for _ in 0..32 {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|error| {
            LpmError::Task(format!("failed to create restore temporary name: {error}"))
        })?;
        let mut name = String::with_capacity(51);
        name.push_str(".lpm-cache-publish-");
        for byte in random {
            write!(name, "{byte:02x}").expect("writing to a String cannot fail");
        }
        let mut options = cap_std::fs::OpenOptions::new();
        options
            .read(true)
            .write(true)
            .create_new(true)
            .follow(FollowSymlinks::No);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        match directory.open_with(&name, &options) {
            Ok(file) => return Ok((name, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                last_collision = Some(error);
            }
            Err(error) => return Err(error.into()),
        }
    }
    Err(last_collision
        .unwrap_or_else(|| std::io::Error::other("could not create restore temporary file"))
        .into())
}

fn write_open_file_atomic_with<T>(
    directory: &Dir,
    destination_name: &std::ffi::OsStr,
    write: impl FnOnce(&mut std::fs::File) -> Result<T, LpmError>,
) -> Result<T, LpmError> {
    let (temporary_name, temporary) = create_private_restore_file(directory)?;
    let mut temporary = temporary.into_std();
    let result = (|| {
        let output = write(&mut temporary)?;
        set_open_file_permissions_restricted(&temporary)?;
        drop(temporary);
        directory.rename(
            Path::new(&temporary_name),
            directory,
            Path::new(destination_name),
        )?;
        Ok(output)
    })();
    if result.is_err() {
        let _ = directory.remove_file_or_symlink(&temporary_name);
    }
    result
}

fn lookup_file_nofollow(
    root: &Dir,
    relative: &Path,
    label: &str,
) -> Result<Option<cap_std::fs::File>, LpmError> {
    let Some((parent, name)) = lookup_path_parent_nofollow(root, relative, label)? else {
        return Ok(None);
    };
    open_optional_regular_file(&parent, &name, &format!("task cache {label}"))
        .map_err(|error| LpmError::Task(format!("{error}: {}", relative.display())))
}

fn lookup_path_parent_nofollow(
    root: &Dir,
    relative: &Path,
    label: &str,
) -> Result<Option<(Dir, std::ffi::OsString)>, LpmError> {
    let mut components = relative.components().peekable();
    let mut parent = root.try_clone()?;
    while let Some(component) = components.next() {
        let Component::Normal(name) = component else {
            return Err(LpmError::Task(format!(
                "invalid task cache {label} path: {}",
                relative.display()
            )));
        };
        if components.peek().is_none() {
            return Ok(Some((parent, name.to_os_string())));
        }
        match parent.open_dir_nofollow(name) {
            Ok(next) => parent = next,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(LpmError::Task(format!(
                    "task cache {label} parent is unsafe at {}: {error}",
                    relative.display()
                )));
            }
        }
    }
    Err(LpmError::Task(format!(
        "invalid empty task cache {label} path"
    )))
}

struct RestoreJournal {
    outputs: Vec<(PathBuf, bool)>,
    initially_missing_directories: Vec<PathBuf>,
}

fn decode_restore_journal(bytes: &[u8]) -> Result<RestoreJournal, LpmError> {
    if !bytes.starts_with(RESTORE_JOURNAL_MAGIC) {
        return Err(LpmError::Task("invalid task cache restore journal".into()));
    }
    let mut cursor = RESTORE_JOURNAL_MAGIC.len();
    let count = read_restore_journal_u32(bytes, &mut cursor)? as usize;
    if count > MAX_CACHE_ARCHIVE_ENTRIES {
        return Err(LpmError::Task(format!(
            "task cache restore journal exceeds entry-count cap ({MAX_CACHE_ARCHIVE_ENTRIES} entries)"
        )));
    }
    let mut outputs = Vec::with_capacity(count);
    let mut output_paths = HashSet::with_capacity(count);
    for _ in 0..count {
        let had_existing = match bytes.get(cursor) {
            Some(0) => false,
            Some(1) => true,
            _ => return Err(LpmError::Task("invalid task cache restore journal".into())),
        };
        cursor += 1;
        let path_len = read_restore_journal_u32(bytes, &mut cursor)? as usize;
        let path_end = cursor.checked_add(path_len).ok_or_else(|| {
            LpmError::Task("invalid task cache restore journal path length".into())
        })?;
        let path_bytes = bytes
            .get(cursor..path_end)
            .ok_or_else(|| LpmError::Task("truncated task cache restore journal".into()))?;
        cursor = path_end;
        let relative = restore_journal_path_from_bytes(path_bytes)?;
        let relative = normalize_archive_path(&relative, "task cache restore journal")?;
        if !output_paths.insert(relative.clone()) {
            return Err(LpmError::Task(format!(
                "task cache restore journal contains duplicate output: {}",
                relative.display()
            )));
        }
        outputs.push((relative, had_existing));
    }
    let directory_count = read_restore_journal_u32(bytes, &mut cursor)? as usize;
    if directory_count > MAX_CACHE_ARCHIVE_ENTRIES {
        return Err(LpmError::Task(format!(
            "task cache restore journal exceeds directory-count cap ({MAX_CACHE_ARCHIVE_ENTRIES} entries)"
        )));
    }
    let mut initially_missing_directories = Vec::with_capacity(directory_count);
    let mut directory_paths = HashSet::with_capacity(directory_count);
    for _ in 0..directory_count {
        let path_len = read_restore_journal_u32(bytes, &mut cursor)? as usize;
        let path_end = cursor.checked_add(path_len).ok_or_else(|| {
            LpmError::Task("invalid task cache restore journal path length".into())
        })?;
        let path_bytes = bytes
            .get(cursor..path_end)
            .ok_or_else(|| LpmError::Task("truncated task cache restore journal".into()))?;
        cursor = path_end;
        let relative = restore_journal_path_from_bytes(path_bytes)?;
        let relative = normalize_archive_path(&relative, "task cache restore journal")?;
        if !directory_paths.insert(relative.clone()) {
            return Err(LpmError::Task(format!(
                "task cache restore journal contains duplicate directory: {}",
                relative.display()
            )));
        }
        initially_missing_directories.push(relative);
    }
    if cursor != bytes.len() {
        return Err(LpmError::Task(
            "task cache restore journal has trailing data".into(),
        ));
    }
    initially_missing_directories
        .sort_unstable_by_key(|path| std::cmp::Reverse(path.components().count()));
    Ok(RestoreJournal {
        outputs,
        initially_missing_directories,
    })
}

fn read_restore_journal_u32(bytes: &[u8], cursor: &mut usize) -> Result<u32, LpmError> {
    let end = cursor
        .checked_add(4)
        .ok_or_else(|| LpmError::Task("invalid task cache restore journal".into()))?;
    let encoded: [u8; 4] = bytes
        .get(*cursor..end)
        .ok_or_else(|| LpmError::Task("truncated task cache restore journal".into()))?
        .try_into()
        .expect("journal length was checked");
    *cursor = end;
    Ok(u32::from_le_bytes(encoded))
}

pub(super) fn has_pending_restore_registration(
    root: &LpmRoot,
    canonical_project: &Path,
) -> Result<bool, LpmError> {
    let Some((cache, _)) = open_cache_root(root, false)? else {
        return Ok(false);
    };
    let Some(registry_dir) = open_or_create_directory_with(
        &cache,
        RESTORE_REGISTRY_DIR,
        false,
        false,
        "task cache restore registry",
    )?
    else {
        return Ok(false);
    };
    let mut hasher = Sha256::new();
    hash_path_identity(&mut hasher, canonical_project);
    let name = format!("{}.bin", hex::encode(hasher.finalize()));
    match registry_dir.symlink_metadata(&name) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
pub(super) fn has_active_restore_test_hooks(archive_path: &Path, canonical_project: &Path) -> bool {
    let any_barrier = |mutex: &std::sync::Mutex<Vec<CacheRaceBarrier>>, prefix: &Path| {
        mutex
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .any(|b| b.target == prefix || b.target.starts_with(prefix))
    };
    if any_barrier(&CACHE_FILE_READ_RACE_BARRIER, archive_path)
        || any_barrier(&RESTORE_RACE_BARRIER, canonical_project)
        || any_barrier(&STAGED_OUTPUT_RACE_BARRIER, canonical_project)
        || any_barrier(&PUBLISHED_OUTPUT_RACE_BARRIER, canonical_project)
    {
        return true;
    }
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    if any_barrier(&STAGED_TREE_RACE_BARRIER, canonical_project) {
        return true;
    }
    STAGED_FILE_FINALIZE_FAILURE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
        .is_some_and(|failure| failure.project == canonical_project)
}

#[cfg(unix)]
pub(super) fn restore_journal_path_bytes(path: &Path) -> std::borrow::Cow<'_, [u8]> {
    use std::os::unix::ffi::OsStrExt;
    std::borrow::Cow::Borrowed(path.as_os_str().as_bytes())
}

#[cfg(windows)]
pub(super) fn restore_journal_path_bytes(path: &Path) -> std::borrow::Cow<'_, [u8]> {
    use std::os::windows::ffi::OsStrExt;
    let mut bytes = Vec::new();
    for unit in path.as_os_str().encode_wide() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    std::borrow::Cow::Owned(bytes)
}

#[cfg(unix)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the Windows implementation rejects malformed UTF-16 path bytes"
)]
pub(super) fn restore_journal_path_from_bytes(bytes: &[u8]) -> Result<PathBuf, LpmError> {
    use std::os::unix::ffi::OsStringExt;
    Ok(PathBuf::from(std::ffi::OsString::from_vec(bytes.to_vec())))
}

#[cfg(windows)]
pub(super) fn restore_journal_path_from_bytes(bytes: &[u8]) -> Result<PathBuf, LpmError> {
    use std::os::windows::ffi::OsStringExt;
    let (pairs, []) = bytes.as_chunks::<2>() else {
        return Err(LpmError::Task(
            "invalid Windows path in task cache restore journal".into(),
        ));
    };
    let units: Vec<u16> = pairs.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
    Ok(PathBuf::from(std::ffi::OsString::from_wide(&units)))
}

pub(super) struct RestoreTransaction {
    project_dir: PathBuf,
    project: Dir,
    output: Dir,
    backup: Dir,
    project_parent: Option<CachedRestoreDirectory>,
    output_parent: Option<CachedRestoreDirectory>,
    backup_parent: Option<CachedRestoreDirectory>,
    installed: Vec<AppliedOutput>,
    retimed: Vec<RetimedOutput>,
    installed_trees: Vec<PathBuf>,
    created_dirs: Vec<PathBuf>,
    mutated_dirs: HashSet<PathBuf>,
    comparison_buffer: Vec<u8>,
    committed: bool,
}

struct CachedRestoreDirectory {
    relative: PathBuf,
    dir: Dir,
}

struct AppliedOutput {
    relative: PathBuf,
    backed_up: bool,
    installed: bool,
}

enum RestoreStepFailure {
    Conflict(PathBuf),
    Error(LpmError),
}

impl From<LpmError> for RestoreStepFailure {
    fn from(error: LpmError) -> Self {
        Self::Error(error)
    }
}

impl From<std::io::Error> for RestoreStepFailure {
    fn from(error: std::io::Error) -> Self {
        Self::Error(error.into())
    }
}

/// An output the restore gave the archived mtime in place, with the mtime
/// a rollback puts back.
struct RetimedOutput {
    relative: PathBuf,
    original: std::time::SystemTime,
}

impl RestoreTransaction {
    #[cfg(test)]
    pub(super) fn new(
        project_dir: PathBuf,
        restore_dir: &Path,
        output_count: usize,
    ) -> Result<Self, LpmError> {
        let project = Dir::open_ambient_dir(&project_dir, cap_std::ambient_authority())?;
        let staging_name = restore_dir.strip_prefix(&project_dir).map_err(|_| {
            LpmError::Task(format!(
                "task cache restore staging directory is outside the project: {}",
                restore_dir.display()
            ))
        })?;
        let staging = project.open_dir_nofollow(staging_name)?;
        Self::new_with_open_staging(project_dir, project, &staging, output_count)
    }

    fn new_with_open_staging(
        project_dir: PathBuf,
        project: Dir,
        staging: &Dir,
        output_count: usize,
    ) -> Result<Self, LpmError> {
        let output = staging.open_dir_nofollow("outputs")?;
        let backup = staging.open_dir_nofollow("backups")?;
        Ok(Self {
            project_dir,
            project,
            output,
            backup,
            project_parent: None,
            output_parent: None,
            backup_parent: None,
            installed: Vec::with_capacity(output_count),
            retimed: Vec::new(),
            installed_trees: Vec::new(),
            created_dirs: Vec::with_capacity(output_count.min(64)),
            mutated_dirs: HashSet::with_capacity(output_count.min(64)),
            comparison_buffer: Vec::new(),
            committed: false,
        })
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub(super) fn install_missing_top_level_trees(
        &mut self,
        files: &[PathBuf],
    ) -> Result<HashSet<std::ffi::OsString>, LpmError> {
        use rustix::fs::{RenameFlags, renameat_with};

        let candidates = top_level_tree_candidates(files);
        let mut installed = HashSet::with_capacity(candidates.len());
        for root in candidates {
            match self.project.symlink_metadata(&root) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Ok(_) => continue,
                Err(error) => return Err(error.into()),
            }
            let source = self.output.open_dir_nofollow(&root).map_err(|error| {
                LpmError::Task(format!(
                    "staged task cache output tree is unsafe at {}: {error}",
                    Path::new(&root).display()
                ))
            })?;
            let expected = same_file::Handle::from_file(source.try_clone()?.into_std_file())?;
            #[cfg(test)]
            wait_for_cache_race_barrier(&STAGED_TREE_RACE_BARRIER, &self.project_dir.join(&root));
            match renameat_with(
                &self.output,
                Path::new(&root),
                &self.project,
                Path::new(&root),
                RenameFlags::NOREPLACE,
            ) {
                Ok(()) => {}
                Err(error)
                    if lacks_noreplace_rename(error)
                        || tree_stays_for_files(&std::io::Error::from(error)) =>
                {
                    continue;
                }
                Err(error) => return Err(std::io::Error::from(error).into()),
            }
            let destination = match self.project.open_dir_nofollow(&root) {
                Ok(destination) => destination,
                Err(error) => {
                    let _ = self.project.remove_file_or_symlink(&root);
                    return Err(LpmError::Task(format!(
                        "task cache output tree changed during publication at {}: {error}",
                        self.project_dir.join(&root).display()
                    )));
                }
            };
            let actual = same_file::Handle::from_file(destination.try_clone()?.into_std_file())?;
            if actual != expected {
                drop(actual);
                drop(expected);
                clean_open_cache_ephemeral(&destination)?;
                drop(destination);
                self.project.remove_dir(&root)?;
                return Err(LpmError::Task(format!(
                    "staged task cache output tree changed during publication at {}",
                    self.project_dir.join(&root).display()
                )));
            }
            self.installed_trees.push(PathBuf::from(&root));
            installed.insert(root);
        }
        if !installed.is_empty() {
            self.mutated_dirs.insert(PathBuf::new());
        }
        Ok(installed)
    }

    #[cfg(windows)]
    pub(super) fn install_missing_top_level_trees(
        &mut self,
        files: &[PathBuf],
    ) -> Result<HashSet<std::ffi::OsString>, LpmError> {
        use cap_fs_ext::OpenOptionsMaybeDirExt as _;
        use cap_std::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_READ_ATTRIBUTES, SYNCHRONIZE};

        let candidates = top_level_tree_candidates(files);
        let mut installed = HashSet::with_capacity(candidates.len());
        for root in candidates {
            match self.project.symlink_metadata(&root) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Ok(_) => continue,
                Err(error) => return Err(error.into()),
            }
            // The tree moves by this handle, which no one else can rename or
            // delete while it is open, so it is the tree the staging verified.
            let mut options = cap_std::fs::OpenOptions::new();
            options
                .access_mode(DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
                .maybe_dir(true)
                .follow(FollowSymlinks::No);
            let unsafe_tree = |error: &dyn std::fmt::Display| {
                LpmError::Task(format!(
                    "staged task cache output tree is unsafe at {}: {error}",
                    Path::new(&root).display()
                ))
            };
            let source = self
                .output
                .open_with(&root, &options)
                .map_err(|error| unsafe_tree(&error))?;
            let metadata = source.metadata()?;
            if !metadata.is_dir() || cap_metadata_is_link_or_reparse(&metadata) {
                return Err(unsafe_tree(&"not a directory"));
            }
            let expected =
                lpm_common::atomic_write::file_identity(&source.try_clone()?.into_std())?;
            #[cfg(test)]
            wait_for_cache_race_barrier(&STAGED_TREE_RACE_BARRIER, &self.project_dir.join(&root));
            match lpm_common::rename_open_file_noreplace(&self.project, &root, &source) {
                Ok(()) => {}
                // A handle another process holds in the tree, as a virus
                // scanner opens fresh files, refuses the move past the
                // rename's retries; its files still publish one by one.
                Err(error)
                    if tree_stays_for_files(&error)
                        || matches!(
                            error.kind(),
                            std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ResourceBusy
                        ) =>
                {
                    continue;
                }
                Err(error) => return Err(error.into()),
            }
            drop(source);
            let destination = match self.project.open_dir_nofollow(&root) {
                Ok(destination) => destination,
                Err(error) => {
                    return Err(LpmError::Task(format!(
                        "task cache output tree changed during publication at {}: {error}",
                        self.project_dir.join(&root).display()
                    )));
                }
            };
            let actual =
                lpm_common::atomic_write::file_identity(&destination.try_clone()?.into_std_file())?;
            if actual != expected {
                clean_open_cache_ephemeral(&destination)?;
                drop(destination);
                self.project.remove_dir(&root)?;
                return Err(LpmError::Task(format!(
                    "staged task cache output tree changed during publication at {}",
                    self.project_dir.join(&root).display()
                )));
            }
            self.installed_trees.push(PathBuf::from(&root));
            installed.insert(root);
        }
        if !installed.is_empty() {
            self.mutated_dirs.insert(PathBuf::new());
        }
        Ok(installed)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    pub(super) fn install_missing_top_level_trees(
        &mut self,
        _files: &[PathBuf],
    ) -> Result<HashSet<std::ffi::OsString>, LpmError> {
        Ok(HashSet::new())
    }

    #[cfg(test)]
    pub(super) fn install(&mut self, relative: &Path, had_existing: bool) -> Result<(), LpmError> {
        self.install_checked(relative, had_existing, None)
            .map_err(|failure| match failure {
                RestoreStepFailure::Conflict(path) => LpmError::Task(format!(
                    "task cache restore destination changed during restore: {}",
                    path.display()
                )),
                RestoreStepFailure::Error(error) => error,
            })
    }

    fn install_checked(
        &mut self,
        relative: &Path,
        had_existing: bool,
        expected_stamp: Option<Option<owned::OwnedFileStamp>>,
    ) -> Result<(), RestoreStepFailure> {
        let destination_parent_path = relative.parent().unwrap_or_else(|| Path::new(""));
        let destination_name = relative.file_name().ok_or_else(|| {
            RestoreStepFailure::Error(LpmError::Task(format!(
                "invalid empty task cache restore path: {}",
                relative.display()
            )))
        })?;
        self.ensure_project_parent(destination_parent_path, true)?;
        self.ensure_output_parent(destination_parent_path)?;
        let destination_parent = &self
            .project_parent
            .as_ref()
            .expect("project restore parent was opened")
            .dir;
        let output_parent = &self
            .output_parent
            .as_ref()
            .expect("staged output parent was opened")
            .dir;
        let destination = self.project_dir.join(relative);
        #[cfg(test)]
        wait_for_cache_race_barrier(&RESTORE_RACE_BARRIER, &destination);
        let existing = open_optional_regular_file(
            destination_parent,
            destination_name,
            "task cache restore destination",
        )?;
        let has_existing_now = existing.is_some();
        if has_existing_now != had_existing {
            if expected_stamp.is_some() {
                return Err(RestoreStepFailure::Conflict(relative.to_path_buf()));
            }
            return Err(RestoreStepFailure::Error(LpmError::Task(format!(
                "task cache restore destination changed during restore: {}",
                destination.display()
            ))));
        }
        let stamp_changed = match (expected_stamp, &existing) {
            (Some(None), Some(_)) => true,
            (Some(Some(expected)), Some(file)) => {
                let actual = file
                    .metadata()
                    .ok()
                    .and_then(|meta| owned::OwnedFileStamp::from_cap_metadata(&meta));
                actual != Some(expected)
            }
            _ => false,
        };
        // Replacing an output backs it up and removes it. One that already
        // holds what the restore would leave stays as it is, and one that
        // differs only below the archived second gets the archived mtime in
        // place: recovery and rollback never touch the bytes of an existing
        // output without a backup.
        let open_staged = || {
            open_optional_regular_file(output_parent, destination_name, "staged task cache output")?
                .ok_or_else(|| {
                    LpmError::Task(format!(
                        "staged task cache output disappeared: {}",
                        relative.display()
                    ))
                })
        };
        let mut staged = None;
        if let Some(existing) = &existing {
            let compared = staged.insert(open_staged()?);
            match compare_existing_output(existing, compared, &mut self.comparison_buffer)? {
                ExistingOutput::Restored => return Ok(()),
                ExistingOutput::ArchivedTime { original, archived } => {
                    set_open_file_modified(existing, archived)?;
                    self.retimed.push(RetimedOutput {
                        relative: relative.to_path_buf(),
                        original,
                    });
                    return Ok(());
                }
                ExistingOutput::Replace => {
                    if stamp_changed {
                        return Err(RestoreStepFailure::Conflict(relative.to_path_buf()));
                    }
                }
            }
        }
        let output_file = match staged {
            Some(staged) => staged,
            None => open_staged()?,
        };
        if let Some(existing) = existing {
            self.back_up_and_remove(existing, relative, destination_name)?;
        } else {
            self.installed.push(AppliedOutput {
                relative: relative.to_path_buf(),
                backed_up: false,
                installed: false,
            });
        }
        let destination_parent = &self
            .project_parent
            .as_ref()
            .expect("project restore parent was opened")
            .dir;
        let output_parent = &self
            .output_parent
            .as_ref()
            .expect("staged output parent was opened")
            .dir;
        #[cfg(test)]
        wait_for_cache_race_barrier(
            &STAGED_OUTPUT_RACE_BARRIER,
            &self.project_dir.join(relative),
        );
        publish_staged_file(
            output_file,
            output_parent,
            Path::new(destination_name),
            destination_parent,
            destination_name,
        )?;
        #[cfg(test)]
        wait_for_cache_race_barrier(
            &PUBLISHED_OUTPUT_RACE_BARRIER,
            &self.project_dir.join(relative),
        );
        self.installed
            .last_mut()
            .expect("output record was added")
            .installed = true;
        self.mutated_dirs
            .insert(destination_parent_path.to_path_buf());
        Ok(())
    }

    fn remove_checked(
        &mut self,
        relative: &Path,
        had_existing: bool,
        expected_stamp: Option<Option<owned::OwnedFileStamp>>,
    ) -> Result<(), RestoreStepFailure> {
        let destination_parent_path = relative.parent().unwrap_or_else(|| Path::new(""));
        let destination_name = relative.file_name().ok_or_else(|| {
            RestoreStepFailure::Error(LpmError::Task(format!(
                "invalid empty task cache restore path: {}",
                relative.display()
            )))
        })?;
        self.ensure_project_parent(destination_parent_path, false)?;
        let destination_parent = &self
            .project_parent
            .as_ref()
            .expect("project restore parent was opened")
            .dir;
        let destination = self.project_dir.join(relative);
        let existing = open_optional_regular_file(
            destination_parent,
            destination_name,
            "task cache restore destination",
        )?;
        let has_existing_now = existing.is_some();
        if has_existing_now != had_existing {
            if expected_stamp.is_some() {
                return Err(RestoreStepFailure::Conflict(relative.to_path_buf()));
            }
            return Err(RestoreStepFailure::Error(LpmError::Task(format!(
                "task cache restore destination changed during restore: {}",
                destination.display()
            ))));
        }
        if let (Some(Some(expected)), Some(file)) = (expected_stamp, &existing) {
            let actual = file
                .metadata()
                .ok()
                .and_then(|meta| owned::OwnedFileStamp::from_cap_metadata(&meta));
            if actual != Some(expected) {
                return Err(RestoreStepFailure::Conflict(relative.to_path_buf()));
            }
        }
        if let Some(existing) = existing {
            self.back_up_and_remove(existing, relative, destination_name)?;
        } else {
            self.installed.push(AppliedOutput {
                relative: relative.to_path_buf(),
                backed_up: false,
                installed: false,
            });
        }
        self.mutated_dirs
            .insert(destination_parent_path.to_path_buf());
        Ok(())
    }

    fn create_empty_dirs(&mut self, empty_dirs: &[PathBuf]) -> Result<(), LpmError> {
        for relative in empty_dirs {
            self.ensure_project_parent(relative, true)?;
        }
        Ok(())
    }

    fn ensure_project_parent(&mut self, parent_path: &Path, create: bool) -> Result<(), LpmError> {
        if self
            .project_parent
            .as_ref()
            .is_some_and(|cached| cached.relative == parent_path)
        {
            return Ok(());
        }
        let mut parent = self.project.try_clone()?;
        let mut current_path = PathBuf::new();
        for (depth, component) in parent_path.components().enumerate() {
            let Component::Normal(name) = component else {
                return Err(LpmError::Task(format!(
                    "invalid task cache restore path: {}",
                    parent_path.display()
                )));
            };
            current_path.push(name);
            match parent.open_dir_nofollow(name) {
                Ok(next) => {
                    refuse_short_name_of_withheld(&parent, name, &next, depth == 0)?;
                    parent = next;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound && create => {
                    parent.create_dir(name)?;
                    self.created_dirs.push(current_path.clone());
                    match parent.open_dir_nofollow(name) {
                        Ok(next) => parent = next,
                        Err(error) => {
                            self.created_dirs.pop();
                            return Err(error.into());
                        }
                    }
                }
                Err(error) => {
                    return Err(LpmError::Task(format!(
                        "task cache restore destination has an unsafe parent at {}: {error}",
                        self.project_dir.join(&current_path).display()
                    )));
                }
            }
        }
        self.project_parent = Some(CachedRestoreDirectory {
            relative: parent_path.to_path_buf(),
            dir: parent,
        });
        Ok(())
    }

    fn ensure_backup_parent(&mut self, relative: &Path) -> Result<(), LpmError> {
        let parent_path = relative.parent().unwrap_or_else(|| Path::new(""));
        if self
            .backup_parent
            .as_ref()
            .is_some_and(|cached| cached.relative == parent_path)
        {
            return Ok(());
        }
        let (dir, _) = open_or_create_parent_nofollow(&self.backup, relative, "restore backup")?;
        self.backup_parent = Some(CachedRestoreDirectory {
            relative: parent_path.to_path_buf(),
            dir,
        });
        Ok(())
    }

    /// Backs `existing` up and removes it from the project, recorded so a
    /// rollback puts it back.
    fn back_up_and_remove(
        &mut self,
        existing: cap_std::fs::File,
        relative: &Path,
        destination_name: &std::ffi::OsStr,
    ) -> Result<(), LpmError> {
        self.installed.push(AppliedOutput {
            relative: relative.to_path_buf(),
            backed_up: false,
            installed: false,
        });
        self.ensure_backup_parent(relative)?;
        publish_verified_file(
            existing,
            &self
                .backup_parent
                .as_ref()
                .expect("restore backup parent was opened")
                .dir,
            destination_name,
            "task cache restore backup source",
        )?;
        self.installed
            .last_mut()
            .expect("output record was added")
            .backed_up = true;
        #[cfg(test)]
        fail_after_first_backup(&self.project_dir, relative)?;
        self.project_parent
            .as_ref()
            .expect("project restore parent was opened")
            .dir
            .remove_file_or_symlink(destination_name)?;
        Ok(())
    }

    fn ensure_output_parent(&mut self, parent_path: &Path) -> Result<(), LpmError> {
        if self
            .output_parent
            .as_ref()
            .is_some_and(|cached| cached.relative == parent_path)
        {
            return Ok(());
        }
        self.output_parent = Some(CachedRestoreDirectory {
            relative: parent_path.to_path_buf(),
            dir: open_directory_nofollow(&self.output, parent_path, "staged output")?,
        });
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn commit(&mut self) -> Result<(), LpmError> {
        self.prepare_commit()?;
        self.mark_committed();
        Ok(())
    }

    /// Reopens each project directory the restore changed by its path,
    /// without following links, so one swapped for a link while the restore
    /// ran fails it before it commits.
    fn prepare_commit(&self) -> Result<(), LpmError> {
        for relative in &self.mutated_dirs {
            open_directory_nofollow(&self.project, relative, "restore output")?;
        }
        Ok(())
    }

    fn mark_committed(&mut self) {
        self.committed = true;
    }

    pub(super) fn rollback_error(&mut self, original: LpmError) -> (LpmError, bool) {
        match self.rollback() {
            Ok(()) => (original, false),
            Err(rollback) => {
                self.committed = true;
                (
                    LpmError::Task(format!(
                        "task cache restore failed: {original}; rollback also failed: {rollback}"
                    )),
                    true,
                )
            }
        }
    }

    fn rollback(&mut self) -> Result<(), LpmError> {
        self.project_parent = None;
        self.output_parent = None;
        self.backup_parent = None;
        let mut first_error: Option<std::io::Error> = None;
        for retimed in self.retimed.iter().rev() {
            let put_back = lookup_file_nofollow(&self.project, &retimed.relative, "restore output")
                .map_err(|error| std::io::Error::other(error.to_string()))
                .and_then(|output| match output {
                    Some(output) => set_open_file_modified(&output, retimed.original),
                    None => Ok(()),
                });
            if let Err(error) = put_back
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        for applied in self.installed.iter().rev() {
            let destination_parent =
                open_existing_parent_nofollow(&self.project, &applied.relative, "restore output");
            let Ok((destination_parent, destination_name)) = destination_parent else {
                if first_error.is_none() {
                    first_error = Some(std::io::Error::other(
                        "failed to reopen task cache restore destination",
                    ));
                }
                continue;
            };
            if applied.installed
                && let Err(error) = destination_parent.remove_file_or_symlink(&destination_name)
                && error.kind() != std::io::ErrorKind::NotFound
                && first_error.is_none()
            {
                first_error = Some(error);
            }
            if applied.backed_up {
                match destination_parent.remove_file_or_symlink(&destination_name) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) if first_error.is_none() => first_error = Some(error),
                    Err(_) => {}
                }
                match open_cap_file_nofollow(&self.backup, &applied.relative) {
                    Ok(backup) => {
                        if let Err(error) = publish_verified_file(
                            backup,
                            &destination_parent,
                            &destination_name,
                            "task cache restore backup",
                        ) && first_error.is_none()
                        {
                            first_error = Some(std::io::Error::other(error.to_string()));
                        }
                    }
                    Err(error) if first_error.is_none() => {
                        first_error = Some(error);
                    }
                    Err(_) => {}
                }
            }
        }
        for relative in self.installed_trees.iter().rev() {
            let tree = match self.project.open_dir_nofollow(relative) {
                Ok(tree) => tree,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                    continue;
                }
            };
            if let Err(error) = clean_open_cache_ephemeral(&tree) {
                if first_error.is_none() {
                    first_error = Some(std::io::Error::other(error.to_string()));
                }
                continue;
            }
            drop(tree);
            match self.project.remove_dir(relative) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) if first_error.is_none() => first_error = Some(error),
                Err(_) => {}
            }
        }
        for directory in self.created_dirs.iter().rev() {
            match open_existing_parent_nofollow(&self.project, directory, "restore directory") {
                Ok((parent, name)) => {
                    if let Err(error) = parent.remove_dir(name)
                        && error.kind() != std::io::ErrorKind::NotFound
                        && first_error.is_none()
                    {
                        first_error = Some(error);
                    }
                }
                Err(_) if first_error.is_none() => {
                    first_error = Some(std::io::Error::other(
                        "failed to reopen task cache restore directory",
                    ));
                }
                Err(_) => {}
            }
        }
        if let Some(error) = first_error {
            return Err(error.into());
        }
        self.installed.clear();
        self.installed_trees.clear();
        self.created_dirs.clear();
        self.mutated_dirs.clear();
        Ok(())
    }
}

/// The top-level directories of the outputs a restore installs, sorted:
/// those it can move into place whole when the project lacks them.
#[cfg(any(target_os = "macos", target_os = "linux", windows))]
fn top_level_tree_candidates(files: &[PathBuf]) -> Vec<std::ffi::OsString> {
    let mut candidates = HashSet::new();
    for relative in files {
        let mut components = relative.components();
        let Some(Component::Normal(root)) = components.next() else {
            continue;
        };
        if components.next().is_some() {
            candidates.insert(root.to_os_string());
        }
    }
    let mut candidates: Vec<_> = candidates.into_iter().collect();
    candidates.sort_unstable();
    candidates
}

/// Whether a staged tree that couldn't move whole stays for its files to
/// be published one by one: the project gained the directory meanwhile, or
/// the staging is on another volume than the project.
#[cfg(any(target_os = "macos", target_os = "linux", windows))]
fn tree_stays_for_files(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::AlreadyExists
            | std::io::ErrorKind::DirectoryNotEmpty
            | std::io::ErrorKind::CrossesDevices
    )
}

fn open_directory_nofollow(root: &Dir, relative: &Path, label: &str) -> Result<Dir, LpmError> {
    let mut current = root.try_clone()?;
    for component in relative.components() {
        let Component::Normal(name) = component else {
            return Err(LpmError::Task(format!(
                "invalid task cache {label} directory: {}",
                relative.display()
            )));
        };
        current = current.open_dir_nofollow(name).map_err(|error| {
            LpmError::Task(format!(
                "task cache {label} directory is unsafe at {}: {error}",
                relative.display()
            ))
        })?;
    }
    Ok(current)
}

/// Refuses `opened`, the directory `name` in `parent` led to, when `name`
/// is a short name of a directory the cache never writes into, as NTFS and
/// FAT resolve `GIT~1` to `.git`. The restore checked its paths' names
/// before it began; this binds the check to the directory it opened, as a
/// `git init` while the restore runs can give a new `.git` such a name.
fn refuse_short_name_of_withheld(
    parent: &Dir,
    name: &std::ffi::OsStr,
    opened: &Dir,
    at_root: bool,
) -> Result<(), LpmError> {
    use cap_fs_ext::MetadataExt as _;

    if !name.to_string_lossy().contains('~') {
        return Ok(());
    }
    let opened = opened.dir_metadata()?;
    let identity = (opened.dev(), opened.ino());
    let records = lpm_common::project_state::PROJECT_RECORD_DIRS
        .iter()
        .filter(|_| at_root)
        .copied();
    for withheld in [lpm_common::PROJECT_STATE_DIR, ".git"]
        .into_iter()
        .chain(records)
    {
        if parent
            .symlink_metadata(withheld)
            .is_ok_and(|metadata| (metadata.dev(), metadata.ino()) == identity)
        {
            return Err(LpmError::Task(format!(
                "task cache restore reaches {withheld} by its short name {}",
                name.to_string_lossy()
            )));
        }
    }
    Ok(())
}

fn open_existing_parent_nofollow(
    root: &Dir,
    relative: &Path,
    label: &str,
) -> Result<(Dir, std::ffi::OsString), LpmError> {
    let mut components = relative.components().peekable();
    let mut parent = root.try_clone()?;
    while let Some(component) = components.next() {
        let Component::Normal(name) = component else {
            return Err(LpmError::Task(format!(
                "invalid task cache {label} path: {}",
                relative.display()
            )));
        };
        if components.peek().is_none() {
            return Ok((parent, name.to_os_string()));
        }
        parent = parent.open_dir_nofollow(name).map_err(|error| {
            LpmError::Task(format!(
                "task cache {label} parent is unsafe at {}: {error}",
                relative.display()
            ))
        })?;
    }
    Err(LpmError::Task(format!(
        "invalid empty task cache {label} path"
    )))
}

fn open_or_create_parent_nofollow(
    root: &Dir,
    relative: &Path,
    label: &str,
) -> Result<(Dir, std::ffi::OsString), LpmError> {
    let mut components = relative.components().peekable();
    let mut parent = root.try_clone()?;
    while let Some(component) = components.next() {
        let Component::Normal(name) = component else {
            return Err(LpmError::Task(format!(
                "invalid task cache {label} path: {}",
                relative.display()
            )));
        };
        if components.peek().is_none() {
            return Ok((parent, name.to_os_string()));
        }
        match parent.open_dir_nofollow(name) {
            Ok(next) => parent = next,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                parent.create_dir(name)?;
                parent = parent.open_dir_nofollow(name)?;
            }
            Err(error) => {
                return Err(LpmError::Task(format!(
                    "task cache {label} parent is unsafe at {}: {error}",
                    relative.display()
                )));
            }
        }
    }
    Err(LpmError::Task(format!(
        "invalid empty task cache {label} path"
    )))
}

#[cfg(test)]
fn fail_after_first_backup(project_dir: &Path, relative: &Path) -> Result<(), LpmError> {
    let injected = BACKUP_FAILURES
        .lock()
        .expect("backup failure lock")
        .iter()
        .any(|failure| failure.project == project_dir && failure.relative == relative);
    if injected {
        return Err(LpmError::Task(format!(
            "failed to back up task cache output {}: injected failure",
            relative.display()
        )));
    }
    Ok(())
}

impl Drop for RestoreTransaction {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.rollback();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_restore_rejects_paths_deeper_than_256_components_before_staging() {
        use std::io::Write as _;

        let root_dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(root_dir.path());
        let project = tempfile::tempdir().unwrap();
        let archive_path = root_dir.path().join("deep.tar.zst");
        let archive_file = std::fs::File::create(&archive_path).unwrap();
        let encoder = archive_encoder(archive_file, "task cache archive").unwrap();
        let mut builder = tar::Builder::new(encoder);
        let mut path = String::new();
        path.push_str(&"a/".repeat(256));
        path.push_str("file.txt");
        let mut header = tar::Header::new_gnu();
        header.set_size(0);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, &path, std::io::empty())
            .unwrap();
        let encoder = builder.into_inner().unwrap();
        encoder.finish().unwrap().flush().unwrap();

        let archive = std::fs::File::open(&archive_path).unwrap();
        let error = match stage_cache_archive(&root, archive, project.path(), "task cache archive")
        {
            Ok(_) => panic!("an excessively deep archive path was accepted"),
            Err(error) => error,
        };

        assert!(
            error.to_string().contains("nesting"),
            "expected nesting-depth limit error, got: {error}"
        );
        let entries = std::fs::read_dir(project.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        assert_eq!(entries, [".lpm"], "rejected restore created project output");
        let state = std::fs::read_dir(project.path().join(".lpm"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        assert_eq!(state, [".gitignore"], "rejected restore left its staging");
    }

    fn append_journal_path(bytes: &mut Vec<u8>, path: &[u8]) {
        bytes.extend_from_slice(&(path.len() as u32).to_le_bytes());
        bytes.extend_from_slice(path);
    }

    #[test]
    fn restore_journal_rejects_duplicate_output_paths() {
        let mut bytes = RESTORE_JOURNAL_MAGIC.to_vec();
        bytes.extend_from_slice(&2u32.to_le_bytes());
        for had_existing in [0, 1] {
            bytes.push(had_existing);
            append_journal_path(
                &mut bytes,
                &restore_journal_path_bytes(Path::new("dist/value.txt")),
            );
        }
        bytes.extend_from_slice(&0u32.to_le_bytes());

        let error = match decode_restore_journal(&bytes) {
            Err(error) => error,
            Ok(_) => panic!("duplicate recovery outputs were accepted"),
        };

        assert!(
            error.to_string().contains("duplicate"),
            "duplicate output diagnostic was unclear: {error}"
        );
    }

    #[test]
    fn restore_journal_rejects_duplicate_directory_paths() {
        let mut bytes = RESTORE_JOURNAL_MAGIC.to_vec();
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&2u32.to_le_bytes());
        let nested = restore_journal_path_bytes(Path::new("dist/nested"));
        append_journal_path(&mut bytes, &nested);
        append_journal_path(&mut bytes, &nested);

        let error = match decode_restore_journal(&bytes) {
            Err(error) => error,
            Ok(_) => panic!("duplicate recovery directories were accepted"),
        };

        assert!(
            error.to_string().contains("duplicate"),
            "duplicate directory diagnostic was unclear: {error}"
        );
    }

    #[test]
    fn restore_journal_failure_does_not_publish_a_partial_file() {
        let restore = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        let invalid = PathBuf::from(std::ffi::OsString::from("invalid\0path"));

        let error = write_restore_journal(restore.path(), project.path(), &[invalid])
            .expect_err("an invalid path must fail journal publication");

        assert!(
            !restore.path().join(RESTORE_JOURNAL_NAME).exists(),
            "a failed journal write published a partial recovery file: {error}"
        );
    }

    #[test]
    fn restore_journal_writer_rejects_a_directory_count_above_the_decoder_limit() {
        let restore = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        let files: Vec<_> = (0..=(MAX_CACHE_ARCHIVE_ENTRIES / 2))
            .map(|index| PathBuf::from(format!("a{index}/b{index}/file")))
            .collect();

        let error = write_restore_journal(restore.path(), project.path(), &files)
            .expect_err("an oversized recovery directory list must be rejected");

        assert!(error.to_string().contains("directory-count cap"));
        assert!(
            !restore.path().join(RESTORE_JOURNAL_NAME).exists(),
            "an oversized recovery journal was published"
        );
    }

    #[test]
    fn staged_restore_publishes_a_trusted_record_before_apply() {
        let root_dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(root_dir.path());
        let project = tempfile::tempdir().unwrap();
        let staged = StagedOutputs::new(&root, project.path()).unwrap();

        assert!(
            staged.registry_record.path.is_file(),
            "staged restore was not registered outside the project"
        );
    }

    #[test]
    fn successful_restore_removes_its_record_and_staging_directory() {
        let root_dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(root_dir.path());
        let project = tempfile::tempdir().unwrap();
        let staged = StagedOutputs::new(&root, project.path()).unwrap();
        let record = staged.registry_record.path.clone();
        let staging = staged.temp_path.clone();

        staged.apply(&[]).unwrap();

        assert!(!record.exists(), "completed restore left a trusted record");
        assert!(!staging.exists(), "completed restore left staging data");
    }
}
