use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::{
    LOCKFILE_NAME, LOCKFILE_VERSION, Lockfile, LockfileError, TOML_LOCKFILE_SIZE_CAP_BYTES,
    ValidatedLockfile,
};

fn read_authoritative_toml_with_metadata(
    path: &Path,
) -> Result<(String, std::fs::Metadata), LockfileError> {
    lpm_common::read_text_regular_file_capped_with_metadata(path, TOML_LOCKFILE_SIZE_CAP_BYTES)
        .map_err(|error| LockfileError::Read {
            path: error.path().to_path_buf(),
            kind: error.kind(),
            message: error.to_string(),
        })
}

fn read_authoritative_toml(path: &Path) -> Result<String, LockfileError> {
    read_authoritative_toml_with_metadata(path).map(|(content, _)| content)
}

impl ValidatedLockfile {
    /// Deserialize and validate the authoritative TOML lockfile.
    /// Shares the parsed value with any earlier read of the same text instead
    /// of copying it.
    pub fn from_toml(input: &str) -> Result<Self, LockfileError> {
        Lockfile::from_toml_shared(input).map(Self)
    }

    /// Read and validate the authoritative TOML lockfile from disk.
    pub fn read_fast(toml_path: &Path) -> Result<Self, LockfileError> {
        Lockfile::read_shared(toml_path).map(Self)
    }
}

impl Lockfile {
    /// Locate the physical lockfile path owning `project_dir` using the same
    /// ancestor/workspace-importer precedence as [`Self::locate_for_project`],
    /// returning a local lockfile path directly without reading or parsing it
    /// when no ancestor lockfile owns this project.
    pub fn locate_path_for_project(project_dir: &Path) -> Result<PathBuf, LockfileError> {
        let project_root = project_view_root(project_dir);
        let local_path = project_root.join(LOCKFILE_NAME);
        let local_exists = local_path.exists();
        for root in project_root.ancestors().skip(1) {
            let path = root.join(LOCKFILE_NAME);
            if !path.exists() {
                continue;
            }
            let relative = project_root.strip_prefix(root).map_err(|error| {
                LockfileError::Io(format!(
                    "failed to derive importer path below {}: {error}",
                    root.display()
                ))
            })?;
            let Some(importer) = importer_path(relative) else {
                continue;
            };
            let lockfile = match Lockfile::read_shared(&path) {
                Ok(lockfile) => lockfile,
                Err(error) => {
                    if local_exists {
                        let is_member =
                            lpm_workspace::workspace_declares_member(root, project_root).map_err(
                                |error| {
                                    LockfileError::Io(format!(
                                        "failed to determine workspace ownership for {}: {error}",
                                        project_root.display()
                                    ))
                                },
                            )?;
                        if !is_member {
                            continue;
                        }
                    }
                    return Err(error);
                }
            };
            if lockfile.importers.contains_key(&importer) {
                return Ok(path);
            }
        }
        if local_exists {
            Ok(local_path)
        } else {
            Err(LockfileError::NotFound(format!(
                "no {LOCKFILE_NAME} found for {}",
                project_root.display()
            )))
        }
    }

    /// Locate the physical lockfile path owning `project_dir` using the same
    /// ancestor/workspace-importer precedence as [`Self::read_for_project`],
    /// without cloning or projecting the parsed lockfile.
    pub fn locate_for_project(project_dir: &Path) -> Result<PathBuf, LockfileError> {
        let project_root = if project_dir.join(LOCKFILE_NAME).exists() {
            project_dir
        } else {
            project_dir
                .ancestors()
                .find(|ancestor| ancestor.join("package.json").is_file())
                .unwrap_or(project_dir)
        };
        locate_project_document(project_root)
    }

    /// Read the lockfile view for a project, resolving a workspace member to
    /// its importer projection in the nearest ancestor union lockfile.
    pub fn read_for_project(project_dir: &Path) -> Result<ProjectLockfile, LockfileError> {
        let project_root = if project_dir.join(LOCKFILE_NAME).exists() {
            project_dir
        } else {
            project_dir
                .ancestors()
                .find(|ancestor| ancestor.join("package.json").is_file())
                .unwrap_or(project_dir)
        };
        let selected = read_project_document(project_root)?;
        let workspace_root = (selected.importer != ".")
            .then(|| {
                Ok(WorkspaceRootLockfile {
                    root: selected.path.parent().unwrap_or(project_root).to_path_buf(),
                    lockfile: selected.lockfile.project_root_importer()?,
                })
            })
            .transpose()?;
        let lockfile = if selected.importer == "." {
            Lockfile::root_importer_from_shared(selected.lockfile.0)?
        } else {
            selected.lockfile.project_importer(&selected.importer)?
        };
        Ok(ProjectLockfile {
            path: selected.path,
            importer: selected.importer,
            lockfile,
            workspace_root,
            content: selected.content,
        })
    }

    /// Read only the locked `[runtimes]` pins for `project_dir` along with the
    /// exact owning lockfile path on disk, without parsing `[packages]` or
    /// reading unrelated ancestor lockfiles.
    pub fn read_project_runtimes_with_path(
        project_dir: &Path,
    ) -> Result<(PathBuf, crate::LockfileRuntimes), LockfileError> {
        let project_root = project_view_root(project_dir);
        let local_lock = project_root.join(LOCKFILE_NAME);
        let (path, content) = if let Ok(Some(ws_root)) =
            lpm_workspace::find_workspace_root(project_root)
            && ws_root.join(LOCKFILE_NAME).is_file()
        {
            let ws_path = ws_root.join(LOCKFILE_NAME);
            if lpm_workspace::is_same_directory(&ws_root, project_root) {
                let ws_content = read_authoritative_toml(&ws_path)?;
                (ws_path, ws_content)
            } else {
                let ws_content = read_authoritative_toml(&ws_path)?;
                if !local_lock.is_file() {
                    // Member has no local lockfile, so inherit workspace-level `[runtimes]`
                    // directly without scanning `[importers]`.
                    (ws_path, ws_content)
                } else {
                    let relative = project_root.strip_prefix(&ws_root).ok();
                    let importer = relative.and_then(importer_path);
                    let ws_declares_importer = if let Some(imp) = importer.as_deref() {
                        let quoted_table = format!("[importers.\"{imp}\"]");
                        let quoted_subtable = format!("[importers.\"{imp}\".");
                        let bare_table = format!("[importers.{imp}]");
                        let bare_subtable = format!("[importers.{imp}.");
                        let mut matched = false;
                        let mut saw_non_canonical_importers = false;
                        let mut seen_any_table = false;
                        for line in ws_content.lines() {
                            let trimmed = line.trim_start();
                            if trimmed.is_empty() || trimmed.starts_with('#') {
                                continue;
                            }
                            if trimmed.starts_with('[') {
                                seen_any_table = true;
                                // Trim comments only after the closing `]`, preserving `#`
                                // characters inside quoted importer paths (e.g. `packages/c#`).
                                let header = trimmed
                                    .rfind(']')
                                    .map_or(trimmed, |idx| &trimmed[..=idx])
                                    .trim();
                                if header == quoted_table
                                    || header == bare_table
                                    || header.starts_with(&quoted_subtable)
                                    || header.starts_with(&bare_subtable)
                                {
                                    matched = true;
                                    break;
                                }
                                // Skip standard canonical `[importers."other"]` /
                                // `[importers.other]` headers naming a different
                                // importer so only non-canonical TOML spellings
                                // trigger the full lockfile parse fallback.
                                let is_canonical_other_importer = header
                                    .strip_prefix("[importers.\"")
                                    .and_then(|rest| rest.strip_suffix(']'))
                                    .is_some_and(|rest| {
                                        !rest.contains('\\')
                                            && rest.split_once('"').is_some_and(|(_, tail)| {
                                                tail.is_empty() || tail.starts_with('.')
                                            })
                                    })
                                    || header
                                        .strip_prefix("[importers.")
                                        .and_then(|rest| rest.strip_suffix(']'))
                                        .is_some_and(|rest| {
                                            !rest.is_empty()
                                                && rest.bytes().all(|b| {
                                                    b.is_ascii_alphanumeric()
                                                        || matches!(b, b'_' | b'-' | b'.')
                                                })
                                        });
                                if is_canonical_other_importer {
                                    continue;
                                }
                                let inner = header
                                    .strip_prefix('[')
                                    .and_then(|s| s.strip_suffix(']'))
                                    .map(str::trim);
                                if let Some(inner) = inner {
                                    let first_seg = inner
                                        .trim_start_matches('[')
                                        .trim()
                                        .split(['.', ' ', '\t', ']'])
                                        .next()
                                        .unwrap_or("");
                                    if first_seg.contains('\\')
                                        || first_seg.trim_matches(['"', '\'']) == "importers"
                                    {
                                        saw_non_canonical_importers = true;
                                    }
                                }
                            } else if !seen_any_table {
                                let first_seg =
                                    trimmed.split(['=', '.', ' ', '\t']).next().unwrap_or("");
                                if first_seg.contains('\\')
                                    || first_seg.trim_matches(['"', '\'']) == "importers"
                                {
                                    saw_non_canonical_importers = true;
                                }
                            }
                        }
                        if matched {
                            true
                        } else if saw_non_canonical_importers {
                            Self::from_toml_shared(&ws_content)?
                                .importers
                                .contains_key(imp)
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    if ws_declares_importer {
                        (ws_path, ws_content)
                    } else {
                        let local_content = read_authoritative_toml(&local_lock)?;
                        (local_lock, local_content)
                    }
                }
            }
        } else if local_lock.is_file() {
            let local_content = read_authoritative_toml(&local_lock)?;
            (local_lock, local_content)
        } else {
            return Err(LockfileError::NotFound(format!(
                "no {LOCKFILE_NAME} found for {}",
                project_root.display()
            )));
        };
        let runtimes = extract_runtimes_from_lockfile_content(&content)?;
        Ok((path, runtimes))
    }

    /// Read only the locked `[runtimes]` pins for `project_dir` without parsing
    /// `[packages]` or reading unrelated ancestor lockfiles.
    pub fn read_project_runtimes(
        project_dir: &Path,
    ) -> Result<crate::LockfileRuntimes, LockfileError> {
        Self::read_project_runtimes_with_path(project_dir).map(|(_, runtimes)| runtimes)
    }

    /// Read only the target project's lockfile view along with its owning
    /// lockfile path and importer key, skipping the ancestor workspace root
    /// projection and dropping raw TOML text.
    pub fn read_project_view_with_path(
        project_dir: &Path,
    ) -> Result<ProjectLockfileView, LockfileError> {
        let selected = read_project_document_shared(project_view_root(project_dir))?;
        let lockfile = if selected.importer == "." {
            Lockfile::root_importer_from_shared(selected.lockfile.0)?
        } else {
            selected.lockfile.project_importer(&selected.importer)?
        };
        Ok(ProjectLockfileView {
            path: selected.path,
            importer: selected.importer,
            lockfile,
        })
    }

    /// Read only the target project's lockfile view, skipping the ancestor
    /// workspace root projection when invoked from a workspace member.
    pub fn read_project_view(project_dir: &Path) -> Result<Self, LockfileError> {
        Self::read_project_view_with_path(project_dir).map(|view| view.lockfile)
    }

    /// [`Self::read_project_view`] without a workspace member's package rows,
    /// for callers that read only its importer metadata and root records.
    pub fn read_project_metadata_view(project_dir: &Path) -> Result<Self, LockfileError> {
        let selected = read_project_document_shared(project_view_root(project_dir))?;
        let lockfile = selected.lockfile.as_lockfile();
        if selected.importer == "."
            && lockfile.has_workspace_projections()
            && !lockfile.importers.contains_key(".")
        {
            // A workspace root its union doesn't list projects as empty.
            return Lockfile::root_importer_from_shared(selected.lockfile.0);
        }
        selected
            .lockfile
            .project_importer_metadata(&selected.importer)
    }

    /// Read the complete owning lockfile along with the exact path on disk it
    /// was loaded from, so callers that rewrite it always write back to the
    /// exact file that was read.
    pub fn read_full_for_project_with_path(
        project_dir: &Path,
    ) -> Result<(PathBuf, Self), LockfileError> {
        let project_root = project_dir
            .ancestors()
            .find(|ancestor| {
                ancestor.join("package.json").is_file() || ancestor.join(LOCKFILE_NAME).exists()
            })
            .unwrap_or(project_dir);
        read_project_document_shared(project_root)
            .map(|selected| (selected.path, Arc::unwrap_or_clone(selected.lockfile.0)))
    }

    /// Read the complete owning lockfile, including all workspace importers.
    /// A lockfile-only directory takes precedence over an unrelated ancestor
    /// manifest; an ancestor union that records this project remains authoritative.
    pub fn read_full_for_project(project_dir: &Path) -> Result<Self, LockfileError> {
        Self::read_full_for_project_with_path(project_dir).map(|(_, lockfile)| lockfile)
    }

    /// Atomically write a standalone project view back to its owning
    /// workspace union, or to the local lockfile for standalone projects.
    pub fn write_for_project(
        project_dir: &Path,
        lockfile: Lockfile,
    ) -> Result<PathBuf, LockfileError> {
        let project_root = if project_dir.join(LOCKFILE_NAME).exists() {
            project_dir
        } else {
            project_dir
                .ancestors()
                .find(|ancestor| ancestor.join("package.json").is_file())
                .unwrap_or(project_dir)
        };
        match read_project_document_shared(project_root) {
            Ok(selected) => {
                let mut owner = Arc::unwrap_or_clone(selected.lockfile.0);
                owner.replace_importer(&selected.importer, lockfile)?;
                owner.write_all(&selected.path)?;
                Ok(selected.path)
            }
            Err(LockfileError::NotFound(_)) => {
                let path = project_dir.join(crate::LOCKFILE_NAME);
                lockfile.write_all(&path)?;
                Ok(path)
            }
            Err(error) => Err(error),
        }
    }

    /// Serialize to TOML string.
    ///
    /// **Writer guard:** refuses to serialize a Lockfile whose package
    /// shape would fail the reader-side gate. Every package's
    /// `tarball_field_hint_is_consistent()` must hold — pairing a
    /// non-Registry source with a `tarball` field-hint is rejected
    /// here so the conflation never reaches disk. Symmetric with
    /// [`Lockfile::from_toml`]'s reader gate; together they make a
    /// bidirectional invariant rather than parser-only.
    pub fn to_toml(&self) -> Result<String, LockfileError> {
        crate::libc_verification::lockfile_for_write(self)?.serialize_checked()
    }

    /// Stream canonical TOML directly into `sink` using best-effort section /
    /// record chunk flushes (peak buffer depends on the largest buffered
    /// section) without allocating the full serialized `String`. Output is
    /// byte-for-byte identical to [`Self::to_toml`] and runs the exact same
    /// writer guards.
    pub fn stream_to_toml<F: FnMut(&[u8])>(&self, sink: F) -> Result<(), LockfileError> {
        let checked = crate::libc_verification::lockfile_for_write(self)?;
        checked.validate_for_serialize()?;
        crate::toml_writer::serialize_lockfile_to_sink(&checked, sink);
        Ok(())
    }

    fn serialize_checked(&self) -> Result<String, LockfileError> {
        self.validate_for_serialize()?;
        Ok(crate::toml_writer::serialize_lockfile_to_toml(self))
    }

    fn validate_for_serialize(&self) -> Result<(), LockfileError> {
        let lockfile_version = self.metadata.lockfile_version;
        let mut first_git_package: Option<&str> = None;
        let mut schema_scratch = crate::model::SchemaValidationScratch::default();
        for package in self.packages.iter().chain(self.workspace_packages.values()) {
            let parsed_source = package.source_ref();
            if !package.tarball_field_hint_is_consistent_with(&parsed_source) {
                return Err(LockfileError::InvalidTarballHint {
                    package: package.name.clone(),
                });
            }
            Self::validate_loaded_package_with_source(package, &parsed_source)?;
            Self::validate_package_schema_with_source_scratch(
                package,
                lockfile_version,
                &parsed_source,
                &mut schema_scratch,
            )
            .map_err(|error| LockfileError::Serialize(error.to_string()))?;
            if let Some(reason) = package.git_metadata_error_with_source(&parsed_source) {
                return Err(LockfileError::Serialize(format!(
                    "package {:?} has invalid git metadata: {reason}",
                    package.name
                )));
            }
            if first_git_package.is_none()
                && lockfile_version < crate::LOCKFILE_VERSION_WITH_GIT_RESOLUTIONS
                && matches!(parsed_source, Some(Ok(crate::source::SourceRef::Git(_))))
            {
                first_git_package = Some(package.name.as_str());
            }
        }
        Self::validate_standalone_package_order(&self.packages)
            .map_err(|error| LockfileError::Serialize(error.to_string()))?;
        Self::validate_root_resolution_schema(&self.root_resolutions, lockfile_version)
            .map_err(|error| LockfileError::Serialize(error.to_string()))?;
        for snapshot in self.importers.values() {
            Self::validate_root_resolution_schema(&snapshot.root_resolutions, lockfile_version)
                .map_err(|error| LockfileError::Serialize(error.to_string()))?;
            Self::validate_importer_patch_schema(snapshot, lockfile_version)
                .map_err(LockfileError::Serialize)?;
        }
        Self::validate_patch_schema(&self.patches, lockfile_version)
            .map_err(LockfileError::Serialize)?;
        self.validate_workspace_projections()
            .map_err(|error| LockfileError::Serialize(error.to_string()))?;
        self.validate_peer_edge_targets()
            .map_err(|error| LockfileError::Serialize(error.to_string()))?;
        self.validate_instance_graph()
            .map_err(|error| LockfileError::Serialize(error.to_string()))?;
        self.validate_provenance()
            .map_err(LockfileError::Serialize)?;
        if let Some(package_name) = first_git_package {
            return Err(LockfileError::Serialize(format!(
                "package {:?} uses Git metadata, which requires lockfile version {}",
                package_name,
                crate::LOCKFILE_VERSION_WITH_GIT_RESOLUTIONS
            )));
        }
        Ok(())
    }

    /// Deserialize and validate a TOML lockfile.
    ///
    /// Text identical to an earlier parse in this process reuses that result.
    pub fn from_toml(input: &str) -> Result<Self, LockfileError> {
        Self::from_toml_shared(input).map(Arc::unwrap_or_clone)
    }

    /// Like [`Self::from_toml`], sharing the parsed value instead of cloning it.
    pub fn from_toml_shared(input: &str) -> Result<Arc<Self>, LockfileError> {
        crate::parse_cache::parse_shared(input)
    }

    /// Read and validate the authoritative TOML lockfile, sharing the parsed value.
    pub fn read_shared(toml_path: &Path) -> Result<Arc<Self>, LockfileError> {
        let libc_generation = crate::libc_verification::generation();
        let before_stamp =
            match crate::parse_cache::lookup_path_shared_or_stamp(toml_path, libc_generation) {
                crate::parse_cache::PathLookup::Hit(lockfile) => return Ok(lockfile),
                crate::parse_cache::PathLookup::Miss(stamp) => stamp,
            };
        let (content, metadata) = read_authoritative_toml_with_metadata(toml_path)?;
        let lockfile = crate::parse_cache::parse_shared_with_generation(&content, libc_generation)?;
        #[cfg(unix)]
        {
            let _ = before_stamp;
            crate::parse_cache::record_path_shared_with_metadata(
                toml_path,
                &metadata,
                content.len(),
                libc_generation,
                &lockfile,
            );
        }
        #[cfg(not(unix))]
        {
            let _ = metadata;
            crate::parse_cache::record_path_shared_from_path(
                toml_path,
                before_stamp,
                libc_generation,
                &lockfile,
            );
        }
        Ok(lockfile)
    }

    pub(crate) fn parse_uncached(input: &str) -> Result<Self, LockfileError> {
        let lockfile: Lockfile = crate::toml_reader::deserialize_lockfile_from_toml(input)?;
        Self::validate_deserialized(lockfile)
    }

    pub(crate) fn validate_deserialized(mut lockfile: Lockfile) -> Result<Self, LockfileError> {
        let lockfile_version = lockfile.metadata.lockfile_version;
        if lockfile_version > LOCKFILE_VERSION {
            return Err(LockfileError::UnsupportedVersion {
                found: lockfile_version,
                max_supported: LOCKFILE_VERSION,
            });
        }
        let mut first_git_package: Option<&str> = None;
        let mut first_empty_tarball_package: Option<&str> = None;
        let mut schema_scratch = crate::model::SchemaValidationScratch::default();
        for package in lockfile
            .packages
            .iter()
            .chain(lockfile.workspace_packages.values())
        {
            let parsed_source = package.source_ref();
            if !package.tarball_field_hint_is_consistent_with(&parsed_source) {
                return Err(LockfileError::InvalidTarballHint {
                    package: package.name.clone(),
                });
            }
            Self::validate_loaded_package_with_source(package, &parsed_source)?;
            Self::validate_package_schema_with_source_scratch(
                package,
                lockfile_version,
                &parsed_source,
                &mut schema_scratch,
            )?;
            if first_git_package.is_none()
                && lockfile_version < crate::LOCKFILE_VERSION_WITH_GIT_RESOLUTIONS
                && matches!(parsed_source, Some(Ok(crate::source::SourceRef::Git(_))))
            {
                first_git_package = Some(package.name.as_str());
            }
            if first_empty_tarball_package.is_none() && package.tarball.as_deref() == Some("") {
                first_empty_tarball_package = Some(package.name.as_str());
            }
        }
        Self::validate_standalone_package_order(&lockfile.packages)?;
        Self::validate_root_resolution_schema(&lockfile.root_resolutions, lockfile_version)?;
        for snapshot in lockfile.importers.values() {
            Self::validate_root_resolution_schema(&snapshot.root_resolutions, lockfile_version)?;
            Self::validate_importer_patch_schema(snapshot, lockfile_version)
                .map_err(LockfileError::Deserialize)?;
        }
        Self::validate_patch_schema(&lockfile.patches, lockfile_version)
            .map_err(LockfileError::Deserialize)?;
        if let Some(package_name) = first_git_package {
            return Err(LockfileError::Deserialize(format!(
                "package {:?} uses Git metadata, which requires lockfile version {}",
                package_name,
                crate::LOCKFILE_VERSION_WITH_GIT_RESOLUTIONS
            )));
        }
        lockfile.validate_workspace_projections()?;
        lockfile.validate_peer_edge_targets()?;
        lockfile.validate_instance_graph()?;
        if let Some(package_name) = first_empty_tarball_package {
            return Err(LockfileError::Deserialize(format!(
                "package '{package_name}' has an empty 'tarball'; omit the field instead"
            )));
        }
        lockfile
            .validate_provenance()
            .map_err(LockfileError::Deserialize)?;
        crate::libc_verification::fill_after_parse(&mut lockfile);
        Ok(lockfile)
    }

    /// Write the lockfile with an atomic same-directory replacement.
    pub fn write_to_file(&self, path: &Path) -> Result<(), LockfileError> {
        let content = self.to_toml()?;
        if content.len() as u64 > TOML_LOCKFILE_SIZE_CAP_BYTES {
            return Err(LockfileError::Io(format!(
                "lockfile {} is {} bytes and exceeds {}-byte limit",
                path.display(),
                content.len(),
                TOML_LOCKFILE_SIZE_CAP_BYTES
            )));
        }
        lpm_common::write_file_atomic(path, content)
            .map_err(|e| LockfileError::Io(format!("failed to write {}: {e}", path.display())))
    }

    /// Read lockfile from disk.
    pub fn read_from_file(path: &Path) -> Result<Self, LockfileError> {
        Self::read_shared(path).map(Arc::unwrap_or_clone)
    }

    /// Write the lockfile and remove an obsolete `lpm.lockb` beside it.
    pub fn write_all(&self, toml_path: &Path) -> Result<(), LockfileError> {
        let symlink_targets_binary = symlink_targets_obsolete_binary(toml_path);
        self.write_to_file(toml_path)?;
        if symlink_targets_binary {
            return Ok(());
        }
        remove_obsolete_binary_lockfile(toml_path)
    }

    /// Read the authoritative TOML lockfile.
    pub fn read_fast(toml_path: &Path) -> Result<Self, LockfileError> {
        Self::read_from_file(toml_path)
    }

    /// Check if a lockfile exists at the given path.
    pub fn exists(path: &Path) -> bool {
        path.exists()
    }
}

/// The `lockfile-version` a lockfile declares in a leading `[metadata]` table,
/// the way LPM writes it, read without parsing the rest. `None` when the text
/// doesn't start that way; callers then parse it in full.
pub fn lockfile_version_from_header(text: &str) -> Option<u32> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    // Workspace lockfiles written by LPM place `packages = []` right before
    // `[metadata]`; allow that single leading empty-array declaration.
    let mut first = lines.next()?;
    if first == "packages = []" {
        first = lines.next()?;
    }
    if first != "[metadata]" {
        return None;
    }
    for line in lines {
        // A table, a multi-line string or an inline table, which may span
        // lines, ends what a plain scan can trust.
        if line.starts_with('[')
            || line.contains("\"\"\"")
            || line.contains("'''")
            || line.contains('{')
        {
            return None;
        }
        if let Some(value) = line.strip_prefix("lockfile-version") {
            return value.trim_start().strip_prefix('=')?.trim().parse().ok();
        }
    }
    None
}

/// [`lockfile_version_from_header`] for the lockfile at `path`, reading only
/// its first few kilobytes.
pub fn read_lockfile_version_from_header(path: &Path) -> Option<u32> {
    use std::io::Read as _;

    let mut head = [0u8; 4096];
    let (mut file, _) = lpm_common::open_regular_file_nonblocking(path).ok()?;
    let mut filled = 0;
    while filled < head.len() {
        match file.read(&mut head[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    let head = &head[..filled];
    let complete_lines = match head.iter().rposition(|byte| *byte == b'\n') {
        Some(end) if filled == 4096 => &head[..=end],
        _ => head,
    };
    lockfile_version_from_header(std::str::from_utf8(complete_lines).ok()?)
}

fn symlink_targets_obsolete_binary(toml_path: &Path) -> bool {
    let binary_path = toml_path.with_file_name(crate::OBSOLETE_BINARY_LOCKFILE_NAME);
    std::fs::symlink_metadata(toml_path)
        .ok()
        .is_some_and(|meta| lpm_common::is_symlink_or_junction(&meta))
        && matches!(
            (
                std::fs::canonicalize(toml_path),
                std::fs::canonicalize(&binary_path),
            ),
            (Ok(toml_canon), Ok(binary_canon)) if toml_canon == binary_canon
        )
}

/// Remove the `lpm.lockb` that earlier LPM CLI versions wrote beside
/// `toml_path`. Nothing reads it any more. A symlink is removed, not followed,
/// and a failure other than a missing file is reported.
pub fn remove_obsolete_binary_lockfile(toml_path: &Path) -> Result<(), LockfileError> {
    if symlink_targets_obsolete_binary(toml_path) {
        return Ok(());
    }
    let binary_path = toml_path.with_file_name(crate::OBSOLETE_BINARY_LOCKFILE_NAME);
    match std::fs::remove_file(&binary_path) {
        Ok(()) => {
            tracing::debug!(path = %binary_path.display(), "removed obsolete binary lockfile");
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(LockfileError::Io(format!(
            "failed to remove obsolete binary lockfile {}: {error}",
            binary_path.display()
        ))),
    }
}

fn locate_project_document(project_root: &Path) -> Result<PathBuf, LockfileError> {
    let mut local: Option<Result<PathBuf, LockfileError>> = None;
    for root in project_root.ancestors() {
        let path = root.join(LOCKFILE_NAME);
        if !path.exists() {
            continue;
        }
        if root == project_root {
            local = Some(Lockfile::read_shared(&path).map(|_| path));
            continue;
        }
        let lockfile = match Lockfile::read_shared(&path) {
            Ok(lockfile) => lockfile,
            Err(error) => {
                if local.is_some() {
                    let is_member = lpm_workspace::workspace_declares_member(root, project_root)
                        .map_err(|error| {
                            LockfileError::Io(format!(
                                "failed to determine workspace ownership for {}: {error}",
                                project_root.display()
                            ))
                        })?;
                    if !is_member {
                        continue;
                    }
                }
                return Err(error);
            }
        };
        let relative = project_root.strip_prefix(root).map_err(|error| {
            LockfileError::Io(format!(
                "failed to derive importer path below {}: {error}",
                root.display()
            ))
        })?;
        let Some(importer) = importer_path(relative) else {
            continue;
        };
        if lockfile.importers.contains_key(&importer) {
            return Ok(path);
        }
    }
    local.unwrap_or_else(|| {
        Err(LockfileError::NotFound(format!(
            "no {LOCKFILE_NAME} found for {}",
            project_root.display()
        )))
    })
}

/// Where a project view starts looking for its lockfile: the project's own
/// lockfile directory, or the nearest directory with a manifest.
pub(crate) fn project_view_root(project_dir: &Path) -> &Path {
    if project_dir.join(LOCKFILE_NAME).exists() {
        project_dir
    } else {
        project_dir
            .ancestors()
            .find(|ancestor| ancestor.join("package.json").is_file())
            .unwrap_or(project_dir)
    }
}

pub(crate) struct ProjectDocument<C = String> {
    pub(crate) path: PathBuf,
    pub(crate) importer: String,
    pub(crate) lockfile: ValidatedLockfile,
    #[allow(dead_code)]
    pub(crate) content: C,
}

pub(crate) fn read_project_document(
    project_root: &Path,
) -> Result<ProjectDocument<String>, LockfileError> {
    read_project_document_with(project_root, |path| {
        let content = read_authoritative_toml(path)?;
        let lockfile = ValidatedLockfile::from_toml(&content)?;
        Ok((content, lockfile))
    })
}

pub(crate) fn read_project_document_shared(
    project_root: &Path,
) -> Result<ProjectDocument<()>, LockfileError> {
    read_project_document_with(project_root, |path| {
        ValidatedLockfile::read_fast(path).map(|lockfile| ((), lockfile))
    })
}

fn read_project_document_with<C>(
    project_root: &Path,
    mut load: impl FnMut(&Path) -> Result<(C, ValidatedLockfile), LockfileError>,
) -> Result<ProjectDocument<C>, LockfileError> {
    let mut local = None;
    for root in project_root.ancestors() {
        let path = root.join(LOCKFILE_NAME);
        if !path.exists() {
            continue;
        }
        if root == project_root {
            local = Some(load(&path).map(|(content, lockfile)| ProjectDocument {
                path,
                importer: ".".into(),
                lockfile,
                content,
            }));
            continue;
        }
        let (content, lockfile) = match load(&path) {
            Ok(document) => document,
            Err(error) => {
                if local.is_some() {
                    let is_member = lpm_workspace::workspace_declares_member(root, project_root)
                        .map_err(|error| {
                            LockfileError::Io(format!(
                                "failed to determine workspace ownership for {}: {error}",
                                project_root.display()
                            ))
                        })?;
                    if !is_member {
                        continue;
                    }
                }
                return Err(error);
            }
        };
        let relative = project_root.strip_prefix(root).map_err(|error| {
            LockfileError::Io(format!(
                "failed to derive importer path below {}: {error}",
                root.display()
            ))
        })?;
        let Some(importer) = importer_path(relative) else {
            continue;
        };
        if lockfile.as_lockfile().importers.contains_key(&importer) {
            return Ok(ProjectDocument {
                path,
                importer,
                lockfile,
                content,
            });
        }
    }
    local.unwrap_or_else(|| {
        Err(LockfileError::NotFound(format!(
            "no {LOCKFILE_NAME} found for {}",
            project_root.display()
        )))
    })
}

/// A project-local lockfile view and its owning path/importer without
/// workspace-root re-projection or retained raw TOML bytes.
pub struct ProjectLockfileView {
    pub path: PathBuf,
    pub importer: String,
    pub lockfile: Lockfile,
}

/// A project-local view and the physical lockfile that owns it.
pub struct ProjectLockfile {
    pub path: PathBuf,
    pub importer: String,
    pub lockfile: Lockfile,
    pub workspace_root: Option<WorkspaceRootLockfile>,
    /// Exact authoritative TOML bytes decoded into this project view.
    pub content: String,
}

/// Owning workspace-container projection retained with a member lockfile view.
pub struct WorkspaceRootLockfile {
    pub root: PathBuf,
    pub lockfile: Lockfile,
}

fn importer_path(relative: &Path) -> Option<String> {
    let mut importer = String::new();
    for component in relative.components() {
        let value = component.as_os_str().to_str()?;
        if !importer.is_empty() {
            importer.push('/');
        }
        importer.push_str(value);
    }
    (!importer.is_empty()).then_some(importer)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuntimesFastScan {
    None,
    FromOffset(usize),
    FullScan,
}

fn has_hex_digits(bytes: &[u8], start: usize, count: usize) -> bool {
    bytes
        .get(start..start + count)
        .is_some_and(|slice| slice.iter().all(u8::is_ascii_hexdigit))
}

fn scan_runtimes_fast_start(content: &str) -> RuntimesFastScan {
    let bytes = content.as_bytes();
    let mut pos = 0;
    let mut first_runtimes: Option<usize> = None;
    while let Some(rel) = content[pos..].find('\\') {
        if first_runtimes.is_none()
            && let Some(found) = content[pos..pos + rel].find("runtimes")
        {
            first_runtimes = Some(pos + found);
        }
        let next_idx = pos + rel + 1;
        match bytes.get(next_idx) {
            Some(b'\\') => pos = next_idx + 1,
            Some(b'u') if has_hex_digits(bytes, next_idx + 1, 4) => {
                return RuntimesFastScan::FullScan;
            }
            Some(b'U') if has_hex_digits(bytes, next_idx + 1, 8) => {
                return RuntimesFastScan::FullScan;
            }
            Some(b'x') if has_hex_digits(bytes, next_idx + 1, 2) => {
                return RuntimesFastScan::FullScan;
            }
            // Advance only past the ASCII `\` so a following multibyte UTF-8
            // scalar (e.g. `'file:..\Émile\pkg'` or `# C:\用户`) is never split.
            Some(_) => pos = next_idx,
            None => {
                pos = next_idx;
                break;
            }
        }
    }
    if first_runtimes.is_none()
        && let Some(found) = content[pos..].find("runtimes")
    {
        first_runtimes = Some(pos + found);
    }
    match first_runtimes {
        Some(offset) => RuntimesFastScan::FromOffset(offset),
        None => RuntimesFastScan::None,
    }
}

fn has_table_header_before(prefix: &str) -> bool {
    prefix.lines().any(|line| {
        let trimmed = line.trim_start();
        trimmed.starts_with('[')
    })
}

fn extract_runtimes_from_lockfile_content(
    content: &str,
) -> Result<crate::LockfileRuntimes, LockfileError> {
    let (scan_slice, initial_seen_any_table) = match scan_runtimes_fast_start(content) {
        RuntimesFastScan::None => return Ok(crate::LockfileRuntimes::new()),
        RuntimesFastScan::FromOffset(first_pos) => {
            let line_start = content[..first_pos].rfind('\n').map_or(0, |idx| idx + 1);
            let seen_table = has_table_header_before(&content[..line_start]);
            (&content[line_start..], seen_table)
        }
        RuntimesFastScan::FullScan => (content, false),
    };

    let mut section = String::new();
    let mut in_runtimes = false;
    let mut seen_any_table = initial_seen_any_table;
    let mut saw_non_canonical = false;
    for line in scan_slice.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('[') {
            seen_any_table = true;
            let header = trimmed.split('#').next().unwrap_or(trimmed).trim();
            let inner = header
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .map(str::trim);
            in_runtimes =
                inner.is_some_and(|key| key == "runtimes" || key.starts_with("runtimes."));
            if !in_runtimes {
                let raw_first_seg = inner
                    .map(|key| key.trim_start_matches('[').trim())
                    .and_then(|key| key.split(['.', ' ', '\t', ']']).next())
                    .unwrap_or("");
                if raw_first_seg.contains('\\')
                    || raw_first_seg.trim_matches(['"', '\'']) == "runtimes"
                {
                    saw_non_canonical = true;
                }
            }
        } else if !seen_any_table && !trimmed.is_empty() && !trimmed.starts_with('#') {
            let raw_first_seg = trimmed.split(['=', '.', ' ', '\t']).next().unwrap_or("");
            if raw_first_seg.contains('\\') || raw_first_seg.trim_matches(['"', '\'']) == "runtimes"
            {
                saw_non_canonical = true;
            }
        }
        if in_runtimes {
            section.push_str(line);
            section.push('\n');
        }
    }
    if section.is_empty() && !saw_non_canonical {
        return Ok(crate::LockfileRuntimes::new());
    }
    #[derive(serde::Deserialize)]
    struct RuntimesSection {
        #[serde(default)]
        runtimes: crate::LockfileRuntimes,
    }
    if !section.is_empty()
        && !saw_non_canonical
        && let Ok(parsed) = toml::from_str::<RuntimesSection>(&section)
    {
        return Ok(parsed.runtimes);
    }
    // Handles non-canonical or mixed valid TOML spellings such as
    // `["runtimes".node.checksums]`, `["runt\u0069mes".node.checksums]`, or
    // dotted `runtimes.node.version = ...` without re-reading disk.
    let shared = Lockfile::from_toml_shared(content)?;
    Ok(shared.runtimes.clone())
}

#[cfg(test)]
mod header_tests {
    use super::{
        RuntimesFastScan, extract_runtimes_from_lockfile_content, lockfile_version_from_header,
        scan_runtimes_fast_start,
    };
    use crate::{LOCKFILE_NAME, Lockfile};

    #[test]
    fn lockfile_version_from_header_handles_workspace_packages_empty_prefix() {
        let workspace = "# comment\npackages = []\n\n[metadata]\nlockfile-version = 11\n";
        assert_eq!(lockfile_version_from_header(workspace), Some(11));

        let standalone = "[metadata]\nlockfile-version = 11\n";
        assert_eq!(lockfile_version_from_header(standalone), Some(11));

        let non_empty = "packages = [\"foo\"]\n[metadata]\nlockfile-version = 11\n";
        assert_eq!(lockfile_version_from_header(non_empty), None);
    }

    #[test]
    fn extract_runtimes_fast_path_handles_absent_trailing_and_escaped_tables() {
        let without_runtimes = "[metadata]\nlockfile-version = 15\n\n[[packages]]\nname = \"a\"\nversion = \"1.0.0\"\n";
        assert!(
            extract_runtimes_from_lockfile_content(without_runtimes)
                .unwrap()
                .is_empty()
        );

        let with_trailing_runtimes =
            format!("{without_runtimes}\n[runtimes.node]\nversion = \"22.12.0\"\n");
        let parsed = extract_runtimes_from_lockfile_content(&with_trailing_runtimes).unwrap();
        assert_eq!(
            parsed.get("node").map(|pin| pin.version.as_str()),
            Some("22.12.0")
        );

        let with_escaped_runtimes = "[metadata]\nlockfile-version = 15\n\n[\"runt\\u0069mes\".node]\nversion = \"20.18.0\"\n";
        let escaped = extract_runtimes_from_lockfile_content(with_escaped_runtimes).unwrap();
        assert_eq!(
            escaped.get("node").map(|pin| pin.version.as_str()),
            Some("20.18.0")
        );
    }

    #[test]
    fn locate_path_for_project_returns_local_lockfile_without_parsing_toml() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join(LOCKFILE_NAME);
        std::fs::write(&lock_path, "this is intentionally not valid toml [[[").unwrap();

        let located = Lockfile::locate_path_for_project(dir.path()).unwrap();
        assert_eq!(located, lock_path);
        assert!(
            Lockfile::locate_for_project(dir.path()).is_err(),
            "locate_for_project must still validate lockfile content"
        );
    }

    #[test]
    fn windows_escaped_backslash_paths_stay_on_runtimes_fast_path_while_unicode_escapes_scan_full()
    {
        let windows_path_lock = "[metadata]\nlockfile-version = 15\n\n[[packages]]\nname = \"local-pkg\"\nversion = \"1.0.0\"\nsource = \"directory+C:\\\\Users\\\\dev\\\\pkg\"\n";
        assert_eq!(
            scan_runtimes_fast_start(windows_path_lock),
            RuntimesFastScan::None
        );
        assert!(
            extract_runtimes_from_lockfile_content(windows_path_lock)
                .unwrap()
                .is_empty()
        );

        let unicode_escaped_runtimes = "[metadata]\nlockfile-version = 15\n\n[\"\\u0072untimes\".node]\nversion = \"22.1.0\"\n";
        assert_eq!(
            scan_runtimes_fast_start(unicode_escaped_runtimes),
            RuntimesFastScan::FullScan
        );
        let parsed = extract_runtimes_from_lockfile_content(unicode_escaped_runtimes).unwrap();
        assert_eq!(
            parsed.get("node").map(|pin| pin.version.as_str()),
            Some("22.1.0")
        );
    }

    #[test]
    fn serialized_lockfile_windows_literal_and_multibyte_utf8_backslash_paths_stay_on_fast_path() {
        let mut lockfile = Lockfile::new();
        let emile_id = lpm_common::PackageInstanceId::derive(
            "emile-pkg",
            "1.0.0",
            r"directory+..\Émile\pkg",
            "root/emile-pkg",
        );
        let win_id = lpm_common::PackageInstanceId::derive(
            "win-pkg",
            "1.0.0",
            r"directory+C:\Users\dev\pkg",
            "root/win-pkg",
        );
        lockfile.packages.push(crate::LockedPackage {
            instance_id: Some(emile_id),
            name: "emile-pkg".to_string(),
            version: "1.0.0".to_string(),
            source: Some(r"directory+..\Émile\pkg".to_string()),
            manifest_fingerprint: Some(format!("sha256-{}", "a".repeat(64))),
            ..Default::default()
        });
        lockfile.packages.push(crate::LockedPackage {
            instance_id: Some(win_id),
            name: "win-pkg".to_string(),
            version: "1.0.0".to_string(),
            source: Some(r"directory+C:\Users\dev\pkg".to_string()),
            manifest_fingerprint: Some(format!("sha256-{}", "b".repeat(64))),
            ..Default::default()
        });
        lockfile.root_resolutions.insert(
            "emile-pkg".to_string(),
            crate::LockedRootResolution {
                package: "emile-pkg".to_string(),
                version: "1.0.0".to_string(),
                source: Some(r"directory+..\Émile\pkg".to_string()),
                instance_id: Some(emile_id),
            },
        );
        lockfile.root_resolutions.insert(
            "win-pkg".to_string(),
            crate::LockedRootResolution {
                package: "win-pkg".to_string(),
                version: "1.0.0".to_string(),
                source: Some(r"directory+C:\Users\dev\pkg".to_string()),
                instance_id: Some(win_id),
            },
        );

        let toml_text = lockfile.to_toml().expect("serialize standalone lockfile");
        assert!(
            toml_text.contains(r"'directory+..\Émile\pkg'")
                || toml_text.contains(r"directory+..\Émile\pkg")
        );
        assert!(
            toml_text.contains(r"'directory+C:\Users\dev\pkg'")
                || toml_text.contains(r"directory+C:\Users\dev\pkg")
        );
        assert_eq!(scan_runtimes_fast_start(&toml_text), RuntimesFastScan::None);
        assert!(
            extract_runtimes_from_lockfile_content(&toml_text)
                .unwrap()
                .is_empty()
        );

        // Also serialize a lockfile carrying `'file:..\Émile\pkg'` in an
        // importer's dependencies map via `Lockfile::to_toml()`.
        let mut ws_lockfile = Lockfile::new();
        let emile_pkg = lockfile.packages[0].clone();
        let emile_key = crate::model::workspace_package_id_for_test(
            &emile_pkg,
            ws_lockfile.metadata.lockfile_version,
        );
        ws_lockfile
            .workspace_packages
            .insert(emile_key.clone(), emile_pkg);
        let mut importer = crate::ImporterSnapshot::default();
        importer
            .dependencies
            .insert("emile-pkg".to_string(), r"file:..\Émile\pkg".to_string());
        importer.locked_packages.push(emile_key);
        importer.root_resolutions.insert(
            "emile-pkg".to_string(),
            crate::LockedRootResolution {
                package: "emile-pkg".to_string(),
                version: "1.0.0".to_string(),
                source: Some(r"directory+..\Émile\pkg".to_string()),
                instance_id: Some(emile_id),
            },
        );
        ws_lockfile.importers.insert(".".to_string(), importer);
        let ws_toml = ws_lockfile.to_toml().expect("serialize workspace lockfile");
        assert!(ws_toml.contains(r"'file:..\Émile\pkg'") || ws_toml.contains(r"file:..\Émile\pkg"));
        assert_eq!(scan_runtimes_fast_start(&ws_toml), RuntimesFastScan::None);
        assert!(
            extract_runtimes_from_lockfile_content(&ws_toml)
                .unwrap()
                .is_empty()
        );

        let comment_utf8 = format!("# C:\\用户\\project\n{toml_text}");
        assert_eq!(
            scan_runtimes_fast_start(&comment_utf8),
            RuntimesFastScan::None
        );
        assert!(
            extract_runtimes_from_lockfile_content(&comment_utf8)
                .unwrap()
                .is_empty()
        );

        // Windows paths like `C:\ubuntu` or `C:\xampp` start with `\u`/`\x`
        // followed by a hex digit (`b`/`a`), but do NOT have a full 4/8/2-digit
        // hex escape sequence and therefore stay on the fast path.
        let windows_hex_prefix_paths = "[metadata]\nlockfile-version = 15\n\n[[packages]]\nname = \"u-pkg\"\nversion = \"1.0.0\"\nsource = 'directory+C:\\ubuntu\\pkg'\n\n[[packages]]\nname = \"x-pkg\"\nversion = \"1.0.0\"\nsource = 'directory+C:\\xampp\\pkg'\n";
        assert_eq!(
            scan_runtimes_fast_start(windows_hex_prefix_paths),
            RuntimesFastScan::None
        );
        assert_eq!(
            scan_runtimes_fast_start("[\"\\U00000072untimes\".node]\nversion = \"22.1.0\"\n"),
            RuntimesFastScan::FullScan
        );
        assert_eq!(
            scan_runtimes_fast_start("[\"\\x72untimes\".node]\nversion = \"22.1.0\"\n"),
            RuntimesFastScan::FullScan
        );
    }
}
