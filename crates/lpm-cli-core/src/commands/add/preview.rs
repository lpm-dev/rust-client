use super::plan::{self, SourceContent, StaleFileAction};
use super::target::AddTarget;
use crate::added_sources_state::{self, AddedSourceFile, AddedSourceFileAction, AddedSourcesState};
use lpm_common::LpmError;
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Serialize)]
pub(super) struct FileAction {
    pub path: String,
    pub action: &'static str,
}

#[derive(Serialize)]
pub(super) struct PackagePreview {
    pub success: bool,
    pub dry_run: bool,
    pub package: String,
    pub version: String,
    pub target: String,
    pub files: Vec<FileAction>,
    pub dependencies_count: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub stale_files: Vec<FileAction>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dependencies_removed: Vec<plan::RemovedDependency>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub source_dependencies: Vec<PackagePreview>,
    /// The added package's own LPM Firewall check, as `lpm add --json`
    /// reports it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firewall: Option<serde_json::Value>,
    /// The added package's own Socket.dev firewall check, when it is on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socket_firewall: Option<serde_json::Value>,
    /// What LPM Firewall bypass rules let through while previewing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security: Option<serde_json::Value>,
}

#[derive(Default)]
pub(super) struct PreviewState {
    state: Option<AddedSourcesState>,
    manifest: Option<serde_json::Value>,
    paths: BTreeMap<String, Option<String>>,
    directories: HashSet<String>,
    created_dirs_by_folded: std::collections::HashMap<String, Vec<PathBuf>>,
    non_dir_paths_by_folded: std::collections::HashMap<String, Vec<PathBuf>>,
    observed_directories: BTreeMap<PathBuf, Vec<std::ffi::OsString>>,
    // Preview leaves version resolution to install, but earlier source declarations protect shared names.
    dependency_owners: HashSet<String>,
    observed: BTreeMap<PathBuf, Option<String>>,
    mutated_relink_targets: HashSet<(String, PathBuf)>,
    virtual_local_backups: std::collections::HashMap<(String, PathBuf), bool>,
    pub packages: Vec<PackagePreview>,
}

fn digest_if_present(path: &Path) -> Result<Option<String>, LpmError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => added_sources_state::digest_file(path).map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

impl PreviewState {
    pub(super) fn state(&self) -> Option<&AddedSourcesState> {
        self.state.as_ref()
    }

    pub(super) fn has_directory(&self, path: &Path) -> bool {
        let planned =
            super::project::planned_target_root(path).unwrap_or_else(|_| path.to_path_buf());
        let folded = super::paths::portable_destination_identity(&planned);
        if let Some(bucket) = self.created_dirs_by_folded.get(&folded)
            && bucket.iter().any(|created| {
                created == &planned
                    || created == path
                    || lpm_common::project_git::same_entry(&planned, created)
                    || lpm_common::project_git::missing_paths_alias(&planned, created)
            })
        {
            return true;
        }
        if let Some(bucket) = self.non_dir_paths_by_folded.get(&folded)
            && bucket.iter().any(|non_dir| {
                non_dir == &planned
                    || non_dir == path
                    || lpm_common::project_git::same_entry(&planned, non_dir)
                    || lpm_common::project_git::missing_paths_alias(&planned, non_dir)
            })
        {
            return false;
        }
        path.is_dir()
    }

    pub(super) fn planned_digest(&self, path: &Path) -> Option<Option<&str>> {
        self.paths
            .get(&super::paths::portable_destination_identity(path))
            .map(Option::as_deref)
    }

    pub(super) fn virtual_has_local_backup(&self, pkg_key: &str, path: &Path) -> Option<bool> {
        self.virtual_local_backups
            .get(&(pkg_key.to_string(), path.to_path_buf()))
            .copied()
    }

    pub(super) fn seed_from_shadcn(
        &mut self,
        handoff: super::shadcn::adapter::ShadcnDryRunHandoff,
    ) {
        for (path, digest) in handoff.state_snapshots {
            self.observed.entry(path).or_insert(digest);
        }
        self.state = Some(handoff.state);
        if let Some(manifest) = handoff.manifest {
            self.manifest = Some(manifest);
        }
        self.dependency_owners.extend(handoff.dependency_owners);
        for (path, digest) in handoff.planned_files {
            if digest.is_some() {
                for parent in path.ancestors().skip(1) {
                    let identity = super::paths::portable_destination_identity(parent);
                    self.directories.insert(identity.clone());
                    let bucket = self.created_dirs_by_folded.entry(identity).or_default();
                    let parent_buf = parent.to_path_buf();
                    if !bucket.contains(&parent_buf) {
                        bucket.push(parent_buf);
                    }
                }
            }
            self.set(&path, digest);
        }
        self.mutated_relink_targets.extend(handoff.mutated_targets);
        self.virtual_local_backups
            .extend(handoff.virtual_local_backups);
    }

    pub fn removed(&self, path: &Path) -> bool {
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return false;
        };
        super::project::planned_target_root(parent).is_ok_and(|parent| {
            let path = parent.join(name);
            self.paths
                .get(&super::paths::portable_destination_identity(&path))
                == Some(&None)
        })
    }

    fn prune_directories(
        &mut self,
        project: &Path,
        mut candidates: Vec<PathBuf>,
    ) -> Result<(), LpmError> {
        candidates.sort_by_key(|path| std::cmp::Reverse(path.components().count()));
        for relative in candidates {
            let directory =
                added_sources_state::resolve_tracked_directory_path_from_root(project, &relative)?;
            let entries = match directory_entries(&directory) {
                Ok(entries) => entries,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            };
            self.observed_directories
                .entry(directory.clone())
                .or_insert_with(|| entries.clone());
            if entries
                .iter()
                .any(|name| !self.removed(&directory.join(name)))
            {
                continue;
            }
            let identity = super::paths::portable_destination_identity(&directory);
            let prefix = format!("{identity}/");
            if self
                .paths
                .range(prefix.clone()..)
                .take_while(|(path, _)| path.starts_with(&prefix))
                .any(|(_, digest)| digest.is_some())
            {
                continue;
            }
            self.paths.insert(identity.clone(), None);
            if let Some(bucket) = self.created_dirs_by_folded.get_mut(&identity) {
                bucket.retain(|created| {
                    created != &directory
                        && !lpm_common::project_git::same_entry(&directory, created)
                        && !lpm_common::project_git::missing_paths_alias(&directory, created)
                });
                if bucket.is_empty() {
                    self.created_dirs_by_folded.remove(&identity);
                }
            }
            if !self.created_dirs_by_folded.contains_key(&identity) {
                self.directories.remove(&identity);
            }
            let non_dir_bucket = self.non_dir_paths_by_folded.entry(identity).or_default();
            if !non_dir_bucket.contains(&directory) {
                non_dir_bucket.push(directory);
            }
        }
        Ok(())
    }

    fn prepare_destination(&mut self, path: &Path) -> Result<(), LpmError> {
        if self
            .directories
            .contains(&super::paths::portable_destination_identity(path))
        {
            return Err(LpmError::SourcePackage(format!(
                "source destination '{}' conflicts with a planned directory",
                path.display()
            )));
        }
        for parent in path.ancestors().skip(1) {
            let identity = super::paths::portable_destination_identity(parent);
            if self.paths.get(&identity).is_some_and(Option::is_some) {
                return Err(LpmError::SourcePackage(format!(
                    "source destination '{}' requires a directory at planned file '{}'",
                    path.display(),
                    parent.display()
                )));
            }
            self.directories.insert(identity.clone());
            let bucket = self.created_dirs_by_folded.entry(identity).or_default();
            let parent_buf = parent.to_path_buf();
            if !bucket.contains(&parent_buf) {
                bucket.push(parent_buf);
            }
        }
        Ok(())
    }

    fn current(&mut self, path: &Path) -> Result<Option<String>, LpmError> {
        let identity = super::paths::portable_destination_identity(path);
        if let Some(digest) = self.paths.get(&identity) {
            return Ok(digest.clone());
        }
        let digest = digest_if_present(path)?;
        self.observed
            .entry(path.to_path_buf())
            .or_insert_with(|| digest.clone());
        Ok(digest)
    }

    fn set(&mut self, path: &Path, digest: Option<String>) {
        let identity = super::paths::portable_destination_identity(path);
        self.paths.insert(identity.clone(), digest);
        let bucket = self.non_dir_paths_by_folded.entry(identity).or_default();
        let path_buf = path.to_path_buf();
        if !bucket.contains(&path_buf) {
            bucket.push(path_buf);
        }
    }

    fn manifest(&mut self, project: &Path) -> Result<&mut serde_json::Value, LpmError> {
        if self.manifest.is_none() {
            let path = project.join("package.json");
            let content =
                lpm_common::read_text_file_capped(&path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)?;
            self.observed.insert(
                path,
                Some(added_sources_state::digest_bytes(content.as_bytes())),
            );
            self.manifest = Some(
                serde_json::from_str(lpm_common::strip_utf8_bom_str(&content)).map_err(
                    |error| LpmError::PackageJson(format!("failed to parse package.json: {error}")),
                )?,
            );
        }
        self.manifest
            .as_mut()
            .ok_or_else(|| LpmError::PackageJson("source preview requires package.json".into()))
    }

    pub fn ensure_unchanged(&self) -> Result<(), LpmError> {
        for (path, expected) in &self.observed_directories {
            if &directory_entries(path)? != expected {
                return Err(LpmError::ProjectFile(format!(
                    "project directory changed during source preview: {}. Run the preview again",
                    path.display()
                )));
            }
        }
        for (path, expected) in &self.observed {
            if &digest_if_present(path)? != expected {
                return Err(LpmError::ProjectFile(format!(
                    "project file changed during source preview: {}. Run the preview again",
                    path.display()
                )));
            }
        }
        Ok(())
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "source preview uses the same resolved package and copy context as delivery"
)]
pub(super) fn plan_package(
    project: &Path,
    sources: &Path,
    target: &Path,
    files: &[(String, String)],
    file_is_template: &[bool],
    rewrite_dests: &[String],
    display_dests: &[String],
    destinations: &[PathBuf],
    content: &SourceContent<'_>,
    force: bool,
    yes: bool,
    json_output: bool,
    package: &AddTarget,
    version: &str,
    no_install_deps: bool,
    dependencies: &[super::dependencies::PlannedDependency],
    answers: &lpm_source_config::Answers,
    recorded_install_path: Option<PathBuf>,
    recorded_slot_paths: BTreeMap<String, PathBuf>,
    update_options: super::AddUpdateOptions,
    reconstructed_bases: &std::collections::HashMap<String, Vec<u8>>,
    preview: &mut PreviewState,
) -> Result<(), LpmError> {
    let mut state = match preview.state.take() {
        Some(state) => state,
        None => {
            let (state, snapshot) = added_sources_state::load_state_with_snapshot(project)?;
            for (path, bytes) in snapshot.files {
                preview.observed.insert(
                    path,
                    bytes.as_deref().map(added_sources_state::digest_bytes),
                );
            }
            state
        }
    };
    let canonical_project = project.canonicalize().map_err(LpmError::Io)?;
    let key = package.json_name();
    let mut previous = state.take_package(&key);
    let mut shared_by_id: std::collections::HashMap<String, Vec<(String, PathBuf)>> =
        std::collections::HashMap::new();
    for (other_pkg, record) in &state.packages {
        for path in record.files.keys() {
            shared_by_id
                .entry(super::shadcn::adapter::portable_manifest_identity(path))
                .or_default()
                .push((other_pkg.clone(), path.clone()));
        }
    }
    let declared_all: HashSet<PathBuf> = destinations
        .iter()
        .map(|d| added_sources_state::manifest_path_for_file(project, d))
        .collect();
    let previous_by_id = previous.as_ref().map(super::index_record_files_by_id);
    // Mirror `add/mod.rs`: backfill layers on any declared file that mixes
    // layered and unlayered owners so shadowing checks match real delivery.
    {
        let mut mixed_ids: HashSet<String> = HashSet::new();
        for destination in destinations {
            let mp = added_sources_state::manifest_path_for_file(project, destination);
            let id = super::shadcn::adapter::portable_manifest_identity(&mp);
            let mut has_layered = false;
            let mut has_unlayered = false;
            if let Some(prev_f) = previous
                .as_ref()
                .zip(previous_by_id.as_ref())
                .map(|(rec, by_id)| {
                    super::find_native_previous_file(
                        &canonical_project,
                        rec,
                        by_id,
                        &declared_all,
                        &mp,
                    )
                })
                .transpose()?
                .flatten()
                .map(|(_, f)| f)
                .filter(|f| f.action.is_some())
            {
                if prev_f.layer.is_some() {
                    has_layered = true;
                } else {
                    has_unlayered = true;
                }
            }
            if let Some(cands) = shared_by_id.get(&id) {
                for (other_pkg, other_path) in cands {
                    let Some(other_f) = state
                        .packages
                        .get(other_pkg)
                        .and_then(|rec| rec.files.get(other_path))
                    else {
                        continue;
                    };
                    if other_f.action.is_some()
                        && super::shadcn::adapter::same_physical_manifest_file(
                            &canonical_project,
                            other_path,
                            &mp,
                        )?
                    {
                        if other_f.layer.is_some() {
                            has_layered = true;
                        } else {
                            has_unlayered = true;
                        }
                    }
                }
            }
            if has_layered && has_unlayered {
                mixed_ids.insert(id);
            }
        }
        if !mixed_ids.is_empty() {
            super::shadcn::adapter::backfill_layers_for_touched_files(
                &canonical_project,
                &mixed_ids,
                &mut state.packages,
                &[key.as_str()],
                std::slice::from_mut(&mut previous),
            )?;
        }
    }
    let is_tty = std::io::IsTerminal::is_terminal(&std::io::stdin())
        && std::io::IsTerminal::is_terminal(&std::io::stderr());
    let mut tracked_files = Vec::with_capacity(files.len());
    let mut actions = Vec::with_capacity(files.len());
    let mut declared = HashSet::with_capacity(files.len());
    let mut external_imports = HashSet::new();
    for (idx, ((source_relative, _), destination)) in files.iter().zip(destinations).enumerate() {
        let rewrite_dest = rewrite_dests[idx].as_str();
        let display_dest = &display_dests[idx];
        let is_template = file_is_template.get(idx).copied().unwrap_or(false);
        let source = sources.join(source_relative);
        preview.prepare_destination(destination)?;
        let manifest_path = added_sources_state::manifest_path_for_file(project, destination);
        declared.insert(manifest_path.clone());
        let matched_prev = previous
            .as_ref()
            .zip(previous_by_id.as_ref())
            .map(|(record, by_id)| {
                super::find_native_previous_file(
                    &canonical_project,
                    record,
                    by_id,
                    &declared_all,
                    &manifest_path,
                )
            })
            .transpose()?
            .flatten();
        let prev_manifest_path = matched_prev.map_or(manifest_path.as_path(), |(p, _)| p.as_path());
        let previous_file = matched_prev.map(|(_, f)| f);
        let manifest_id = super::shadcn::adapter::portable_manifest_identity(&manifest_path);
        let mut other_max_layer: Option<u64> = None;
        let mut physical_others: Vec<(String, PathBuf)> = Vec::new();
        if let Some(cands) = shared_by_id.get(&manifest_id) {
            for (other_pkg, other_path) in cands {
                let Some(other_f) = state
                    .packages
                    .get(other_pkg)
                    .and_then(|rec| rec.files.get(other_path))
                else {
                    continue;
                };
                if other_f.action.is_none() {
                    continue;
                }
                if super::shadcn::adapter::same_physical_manifest_file(
                    &canonical_project,
                    other_path,
                    &manifest_path,
                )? {
                    if let Some(l) = other_f.layer {
                        other_max_layer = Some(other_max_layer.map_or(l, |cur| cur.max(l)));
                    }
                    physical_others.push((other_pkg.clone(), other_path.clone()));
                }
            }
        }
        let prev_layer = previous_file
            .filter(|f| f.action.is_some())
            .and_then(|f| f.layer);
        let shadowed_by_higher_layer = prev_layer
            .zip(other_max_layer)
            .is_some_and(|(pl, other_max)| other_max > pl);
        let has_other_at_prev_layer = prev_layer.is_some_and(|pl| {
            physical_others.iter().any(|(other_pkg, other_path)| {
                state
                    .packages
                    .get(other_pkg)
                    .and_then(|rec| rec.files.get(other_path))
                    .is_some_and(|f| f.layer == Some(pl))
            })
        });
        let current = preview.current(destination)?;
        let prepared = content.prepare(
            &source,
            source_relative,
            rewrite_dest,
            is_template,
            &mut external_imports,
        )?;
        let incoming = match &prepared {
            Some(text) => added_sources_state::digest_bytes(text.as_bytes()),
            None => added_sources_state::digest_file(&source)?,
        };
        let managed = !shadowed_by_higher_layer
            && plan::managed_file_matches(previous_file, current.as_deref());
        let mut preview_merge_action: Option<&'static str> = None;
        if current.is_some()
            && !managed
            && !force
            && !shadowed_by_higher_layer
            && update_options.enabled
            && let Some(prev_digest) = previous_file.and_then(|p| p.installed_digest.as_deref())
        {
            let ours_opt = super::merge::read_bounded_text_file(destination);
            if ours_opt
                .as_deref()
                .is_some_and(super::merge::contains_conflict_markers)
            {
                preview_merge_action = Some("conflict");
            } else if incoming == prev_digest {
                preview_merge_action = Some("skip");
            } else if let Some(base_bytes) =
                super::merge::read_cached_base(&canonical_project, prev_digest)
                    .or_else(|| reconstructed_bases.get(prev_digest).cloned())
            {
                let theirs_opt = match &prepared {
                    Some(text) => Some(text.as_bytes().to_vec()),
                    None => super::merge::read_bounded_text_file(&source),
                };
                if let (Some(ours_bytes), Some(theirs_bytes)) = (ours_opt, theirs_opt) {
                    preview_merge_action = Some(
                        match super::merge::three_way_merge(
                            &base_bytes,
                            &ours_bytes,
                            &theirs_bytes,
                            update_options.strategy,
                        ) {
                            super::merge::ThreeWayMergeResult::NoChange => "skip",
                            super::merge::ThreeWayMergeResult::BinaryFallback => {
                                if matches!(
                                    update_options.strategy,
                                    super::merge::MergeStrategy::Theirs
                                ) {
                                    "overwrite"
                                } else {
                                    return Err(LpmError::SourcePackage(format!(
                                        "cannot 3-way merge '{}' (binary or exceeds merge size limit); re-run with --update --theirs or --force to take upstream",
                                        display_dest
                                    )));
                                }
                            }
                            super::merge::ThreeWayMergeResult::Clean(_)
                            | super::merge::ThreeWayMergeResult::ResolvedOurs(_) => "merged",
                            super::merge::ThreeWayMergeResult::ResolvedTheirs(_) => "overwrite",
                            super::merge::ThreeWayMergeResult::Conflicted(_)
                            | super::merge::ThreeWayMergeResult::AlreadyConflicted => "conflict",
                        },
                    );
                } else if matches!(update_options.strategy, super::merge::MergeStrategy::Theirs) {
                    preview_merge_action = Some("overwrite");
                } else {
                    return Err(LpmError::SourcePackage(format!(
                        "cannot 3-way merge '{}' (binary or exceeds merge size limit); re-run with --update --theirs or --force to take upstream",
                        display_dest
                    )));
                }
            } else if matches!(update_options.strategy, super::merge::MergeStrategy::Theirs) {
                preview_merge_action = Some("overwrite");
            } else {
                return Err(LpmError::SourcePackage(format!(
                    "cannot 3-way merge '{}' (verified base for previous version is unavailable); re-run with --update --theirs or --force to take upstream",
                    display_dest
                )));
            }
        }
        let action = if let Some(merge_act) = preview_merge_action {
            merge_act
        } else if current.is_none() {
            "create"
        } else if force && !managed {
            "overwrite"
        } else if current.as_ref() == Some(&incoming) {
            "skip"
        } else if managed || force {
            "overwrite"
        } else if yes || json_output || !is_tty {
            "kept_conflict"
        } else {
            "conflict"
        };
        if matches!(action, "skip" | "kept_conflict" | "conflict") {
            if let Some(previous_file) = previous_file {
                if managed
                    && !preview
                        .mutated_relink_targets
                        .contains(&(key.clone(), prev_manifest_path.to_path_buf()))
                {
                    super::validate_previous_file_provenance(
                        project,
                        &key,
                        prev_manifest_path,
                        previous_file,
                    )?;
                }
                let renamed_managed = managed && prev_manifest_path != manifest_path.as_path();
                let old_prev_path = prev_manifest_path.to_path_buf();
                let kept_path = if managed {
                    manifest_path
                } else {
                    old_prev_path.clone()
                };
                let mut kept = previous_file.clone();
                if renamed_managed && kept.action == Some(AddedSourceFileAction::Overwrite) {
                    let old_has_local = if let Some(&v) = preview
                        .virtual_local_backups
                        .get(&(key.clone(), old_prev_path))
                    {
                        v
                    } else if let Some(backup_rel) = previous_file.backup_path.as_deref() {
                        added_sources_state::local_backup(
                            &canonical_project,
                            backup_rel,
                            previous_file.backup_digest.as_deref(),
                        )?
                        .is_some()
                    } else {
                        false
                    };
                    kept.backup_path =
                        Some(added_sources_state::backup_path_for_file(&key, &kept_path));
                    let tk = (key.clone(), kept_path.clone());
                    preview.mutated_relink_targets.insert(tk.clone());
                    preview.virtual_local_backups.insert(tk, old_has_local);
                }
                tracked_files.push((kept_path, kept));
            }
        } else {
            let needs_relink = previous_file.is_some_and(|f| f.action.is_some())
                && prev_layer.is_some()
                && (shadowed_by_higher_layer || (!managed && has_other_at_prev_layer));
            if needs_relink
                && let Some(prev_f) = previous_file
                && let Some(prev_act) = prev_f.action
                && let Some(my_l) = prev_layer
            {
                let validate_preview_provenance = |mutated: &HashSet<(String, PathBuf)>,
                                                   pkg_key: &str,
                                                   path: &Path,
                                                   file: &AddedSourceFile|
                 -> Result<(), LpmError> {
                    if mutated.contains(&(pkg_key.to_string(), path.to_path_buf())) {
                        return Ok(());
                    }
                    super::validate_previous_file_provenance(project, pkg_key, path, file)
                        .map(|_| ())
                };
                validate_preview_provenance(
                    &preview.mutated_relink_targets,
                    &key,
                    prev_manifest_path,
                    prev_f,
                )?;
                let mut others: Vec<(
                    String,
                    PathBuf,
                    u64,
                    AddedSourceFileAction,
                    Option<String>,
                    AddedSourceFile,
                )> = Vec::new();
                for (other_pkg, other_path) in &physical_others {
                    let Some(f) = state
                        .packages
                        .get(other_pkg)
                        .and_then(|r| r.files.get(other_path))
                    else {
                        continue;
                    };
                    let Some(act) = f.action else {
                        continue;
                    };
                    others.push((
                        other_pkg.clone(),
                        other_path.clone(),
                        f.layer.unwrap_or(0),
                        act,
                        f.backup_digest.clone(),
                        f.clone(),
                    ));
                }
                let preview_has_local_for = |preview: &PreviewState,
                                             pkg_key: &str,
                                             path: &Path,
                                             file: &AddedSourceFile|
                 -> Result<bool, LpmError> {
                    if let Some(&v) = preview
                        .virtual_local_backups
                        .get(&(pkg_key.to_string(), path.to_path_buf()))
                    {
                        return Ok(v);
                    }
                    if let Some(backup_rel) = file.backup_path.as_deref() {
                        Ok(added_sources_state::local_backup(
                            &canonical_project,
                            backup_rel,
                            file.backup_digest.as_deref(),
                        )?
                        .is_some())
                    } else {
                        Ok(false)
                    }
                };
                let prev_has_local =
                    preview_has_local_for(preview, &key, prev_manifest_path, prev_f)?;
                let mut same_layer_peers: Vec<usize> = others
                    .iter()
                    .enumerate()
                    .filter(|(_, (_, _, l, _, _, _))| *l == my_l)
                    .map(|(i, _)| i)
                    .collect();
                same_layer_peers.sort_by(|&a, &b| {
                    (&others[a].0, &others[a].1).cmp(&(&others[b].0, &others[b].1))
                });
                if !same_layer_peers.is_empty() {
                    if prev_act == AddedSourceFileAction::Overwrite {
                        if let Some(&peer_i) = same_layer_peers
                            .iter()
                            .find(|&&i| others[i].3 == AddedSourceFileAction::Create)
                        {
                            validate_preview_provenance(
                                &preview.mutated_relink_targets,
                                &others[peer_i].0,
                                &others[peer_i].1,
                                &others[peer_i].5,
                            )?;
                            if let Some(dst) = state
                                .packages
                                .get_mut(&others[peer_i].0)
                                .and_then(|r| r.files.get_mut(&others[peer_i].1))
                            {
                                dst.action = Some(AddedSourceFileAction::Overwrite);
                                dst.backup_path = Some(added_sources_state::backup_path_for_file(
                                    &others[peer_i].0,
                                    &others[peer_i].1,
                                ));
                                dst.backup_digest = prev_f.backup_digest.clone();
                                dst.backup_mode = prev_f.backup_mode;
                                let tk = (others[peer_i].0.clone(), others[peer_i].1.clone());
                                preview.mutated_relink_targets.insert(tk.clone());
                                preview.virtual_local_backups.insert(tk, prev_has_local);
                            }
                        } else if let Some(&peer_i) = same_layer_peers.iter().find(|&&i| {
                            others[i].3 == AddedSourceFileAction::Overwrite
                                && others[i].4 == prev_f.backup_digest
                        }) {
                            validate_preview_provenance(
                                &preview.mutated_relink_targets,
                                &others[peer_i].0,
                                &others[peer_i].1,
                                &others[peer_i].5,
                            )?;
                            let dst_has_local = preview_has_local_for(
                                preview,
                                &others[peer_i].0,
                                &others[peer_i].1,
                                &others[peer_i].5,
                            )?;
                            if let Some(dst) = state
                                .packages
                                .get_mut(&others[peer_i].0)
                                .and_then(|r| r.files.get_mut(&others[peer_i].1))
                            {
                                dst.backup_mode = dst.backup_mode.or(prev_f.backup_mode);
                                let tk = (others[peer_i].0.clone(), others[peer_i].1.clone());
                                preview.mutated_relink_targets.insert(tk.clone());
                                preview
                                    .virtual_local_backups
                                    .insert(tk, dst_has_local || prev_has_local);
                            }
                        } else {
                            return Err(LpmError::SourcePackage(format!(
                                "source state has conflicting overwrite backups at the same layer for '{}'",
                                prev_manifest_path.display()
                            )));
                        }
                    }
                } else if let Some(next_l) = others
                    .iter()
                    .filter(|(_, _, l, _, _, _)| *l > my_l)
                    .map(|(_, _, l, _, _, _)| *l)
                    .min()
                {
                    let next_overwrites: Vec<usize> = others
                        .iter()
                        .enumerate()
                        .filter(|(_, (_, _, l, act, _, _))| {
                            *l == next_l && *act == AddedSourceFileAction::Overwrite
                        })
                        .map(|(i, _)| i)
                        .collect();
                    if next_overwrites.len() > 1 {
                        return Err(LpmError::SourcePackage(format!(
                            "source state has an ambiguous overwrite chain for '{}'",
                            prev_manifest_path.display()
                        )));
                    }
                    if next_overwrites.len() == 1 {
                        let succ_i = next_overwrites[0];
                        if others[succ_i].4 == prev_f.installed_digest {
                            validate_preview_provenance(
                                &preview.mutated_relink_targets,
                                &others[succ_i].0,
                                &others[succ_i].1,
                                &others[succ_i].5,
                            )?;
                            let dst_has_local = preview_has_local_for(
                                preview,
                                &others[succ_i].0,
                                &others[succ_i].1,
                                &others[succ_i].5,
                            )?;
                            if let Some(dst) = state
                                .packages
                                .get_mut(&others[succ_i].0)
                                .and_then(|r| r.files.get_mut(&others[succ_i].1))
                            {
                                let next_has_local = if prev_act == AddedSourceFileAction::Create {
                                    dst.action = Some(AddedSourceFileAction::Create);
                                    dst.backup_path = None;
                                    dst.backup_digest = None;
                                    dst.backup_mode = None;
                                    false
                                } else {
                                    let same_bak = dst.backup_digest == prev_f.backup_digest;
                                    dst.backup_digest = prev_f.backup_digest.clone();
                                    dst.backup_mode = if same_bak {
                                        prev_f.backup_mode.or(dst.backup_mode)
                                    } else {
                                        prev_f.backup_mode
                                    };
                                    if same_bak {
                                        dst_has_local || prev_has_local
                                    } else {
                                        prev_has_local
                                    }
                                };
                                let tk = (others[succ_i].0.clone(), others[succ_i].1.clone());
                                preview.mutated_relink_targets.insert(tk.clone());
                                preview.virtual_local_backups.insert(tk, next_has_local);
                            }
                        } else if prev_act == AddedSourceFileAction::Overwrite
                            && others[succ_i].4 == prev_f.backup_digest
                        {
                            validate_preview_provenance(
                                &preview.mutated_relink_targets,
                                &others[succ_i].0,
                                &others[succ_i].1,
                                &others[succ_i].5,
                            )?;
                            let dst_has_local = preview_has_local_for(
                                preview,
                                &others[succ_i].0,
                                &others[succ_i].1,
                                &others[succ_i].5,
                            )?;
                            if let Some(dst) = state
                                .packages
                                .get_mut(&others[succ_i].0)
                                .and_then(|r| r.files.get_mut(&others[succ_i].1))
                            {
                                dst.backup_mode = dst.backup_mode.or(prev_f.backup_mode);
                                let tk = (others[succ_i].0.clone(), others[succ_i].1.clone());
                                preview.mutated_relink_targets.insert(tk.clone());
                                preview
                                    .virtual_local_backups
                                    .insert(tk, dst_has_local || prev_has_local);
                            }
                        }
                    } else if prev_act == AddedSourceFileAction::Overwrite
                        && let Some(peer_i) = others
                            .iter()
                            .enumerate()
                            .filter(|(_, (_, _, l, act, _, _))| {
                                *l == next_l && *act == AddedSourceFileAction::Create
                            })
                            .min_by(|(_, a), (_, b)| (&a.0, &a.1).cmp(&(&b.0, &b.1)))
                            .map(|(i, _)| i)
                    {
                        validate_preview_provenance(
                            &preview.mutated_relink_targets,
                            &others[peer_i].0,
                            &others[peer_i].1,
                            &others[peer_i].5,
                        )?;
                        if let Some(dst) = state
                            .packages
                            .get_mut(&others[peer_i].0)
                            .and_then(|r| r.files.get_mut(&others[peer_i].1))
                        {
                            dst.action = Some(AddedSourceFileAction::Overwrite);
                            dst.backup_path = Some(added_sources_state::backup_path_for_file(
                                &others[peer_i].0,
                                &others[peer_i].1,
                            ));
                            dst.backup_digest = prev_f.backup_digest.clone();
                            dst.backup_mode = prev_f.backup_mode;
                            let tk = (others[peer_i].0.clone(), others[peer_i].1.clone());
                            preview.mutated_relink_targets.insert(tk.clone());
                            preview.virtual_local_backups.insert(tk, prev_has_local);
                        }
                    }
                }
            } else if !needs_relink
                && previous_file.is_some_and(|p| {
                    p.action.is_none()
                        && (p.backup_path.is_some()
                            || p.backup_digest.is_some()
                            || p.backup_mode.is_some())
                })
            {
                return Err(LpmError::SourcePackage(format!(
                    "source state for '{}' has backup metadata without overwrite ownership",
                    manifest_path.display()
                )));
            }
            let max_layer = other_max_layer.unwrap_or(0).max(prev_layer.unwrap_or(0));
            let file_layer = if needs_relink {
                Some(super::shadcn::adapter::checked_next_layer(max_layer)?)
            } else if let Some(pl) = prev_layer {
                Some(pl)
            } else if let Some(other_max) = other_max_layer {
                Some(super::shadcn::adapter::checked_next_layer(other_max)?)
            } else {
                None
            };
            let file = if !needs_relink
                && let Some(previous_file) = previous_file.filter(|file| file.action.is_some())
            {
                if !preview
                    .mutated_relink_targets
                    .contains(&(key.clone(), prev_manifest_path.to_path_buf()))
                {
                    super::validate_previous_file_provenance(
                        project,
                        &key,
                        prev_manifest_path,
                        previous_file,
                    )?;
                }
                if managed && let Some(pl) = prev_layer {
                    for (other_pkg, other_path) in &physical_others {
                        if let Some(other_file) = state
                            .packages
                            .get_mut(other_pkg)
                            .and_then(|r| r.files.get_mut(other_path))
                            && other_file.layer == Some(pl)
                            && other_file.installed_digest == current
                        {
                            other_file.installed_digest = Some(incoming.clone());
                        }
                    }
                }
                let mut kept = AddedSourceFile {
                    source: Some(PathBuf::from(source_relative)),
                    installed_digest: Some(incoming.clone()),
                    layer: file_layer,
                    ..previous_file.clone()
                };
                if prev_manifest_path != manifest_path.as_path()
                    && kept.action == Some(AddedSourceFileAction::Overwrite)
                {
                    let old_has_local = if let Some(&v) = preview
                        .virtual_local_backups
                        .get(&(key.clone(), prev_manifest_path.to_path_buf()))
                    {
                        v
                    } else if let Some(backup_rel) = previous_file.backup_path.as_deref() {
                        added_sources_state::local_backup(
                            &canonical_project,
                            backup_rel,
                            previous_file.backup_digest.as_deref(),
                        )?
                        .is_some()
                    } else {
                        false
                    };
                    kept.backup_path = Some(added_sources_state::backup_path_for_file(
                        &key,
                        &manifest_path,
                    ));
                    let tk = (key.clone(), manifest_path.clone());
                    preview.mutated_relink_targets.insert(tk.clone());
                    preview.virtual_local_backups.insert(tk, old_has_local);
                }
                kept
            } else {
                let backup_path = current
                    .as_ref()
                    .map(|_| added_sources_state::backup_path_for_file(&key, &manifest_path));
                if let Some(backup) = &backup_path {
                    preview.set(&project.join(backup), current.clone());
                    preview
                        .mutated_relink_targets
                        .insert((key.clone(), manifest_path.clone()));
                    preview
                        .virtual_local_backups
                        .insert((key.clone(), manifest_path.clone()), true);
                }
                AddedSourceFile {
                    source: Some(PathBuf::from(source_relative)),
                    installed_digest: Some(incoming.clone()),
                    action: Some(if current.is_some() {
                        AddedSourceFileAction::Overwrite
                    } else {
                        AddedSourceFileAction::Create
                    }),
                    backup_path,
                    backup_digest: current.clone(),
                    backup_mode: None,
                    layer: file_layer,
                }
            };
            preview.set(destination, Some(incoming));
            tracked_files.push((manifest_path, file));
        }
        actions.push(FileAction {
            path: display_dest.clone(),
            action,
        });
    }
    let mut declared_by_id: std::collections::HashMap<String, Vec<&PathBuf>> =
        std::collections::HashMap::new();
    for path in &declared {
        declared_by_id
            .entry(super::shadcn::adapter::portable_manifest_identity(path))
            .or_default()
            .push(path);
    }
    let mut stale_files = Vec::new();
    let mut reconciled = Vec::new();
    if let Some(previous) = &previous {
        for (path, file) in &previous.files {
            if declared.contains(path) {
                continue;
            }
            let mut aliases_declared = false;
            if let Some(cands) =
                declared_by_id.get(&super::shadcn::adapter::portable_manifest_identity(path))
            {
                for decl_path in cands {
                    if super::shadcn::adapter::same_physical_manifest_file(
                        &canonical_project,
                        decl_path,
                        path,
                    )? {
                        aliases_declared = true;
                        break;
                    }
                }
            }
            if aliases_declared {
                continue;
            }
            let mut is_shared = false;
            if let Some(cands) =
                shared_by_id.get(&super::shadcn::adapter::portable_manifest_identity(path))
            {
                for (_, other_path) in cands {
                    if super::shadcn::adapter::same_physical_manifest_file(
                        &canonical_project,
                        other_path,
                        path,
                    )? {
                        is_shared = true;
                        break;
                    }
                }
            }
            if is_shared {
                tracked_files.push((path.clone(), file.clone()));
                stale_files.push(FileAction {
                    path: path.to_string_lossy().replace('\\', "/"),
                    action: "preserve",
                });
                continue;
            }
            let destination = added_sources_state::resolve_tracked_manifest_path_from_root(
                &canonical_project,
                path,
            )?;
            if file.installed_digest.is_none() {
                tracked_files.push((path.clone(), file.clone()));
                stale_files.push(FileAction {
                    path: path.to_string_lossy().replace('\\', "/"),
                    action: "preserve",
                });
                continue;
            }
            let current = preview.current(&destination)?;
            let mut action = plan::stale_file_action(false, file, current.as_deref());
            match action {
                StaleFileAction::Preserve => tracked_files.push((path.clone(), file.clone())),
                StaleFileAction::Remove | StaleFileAction::Forget => {
                    reconciled.push(path.clone());
                    preview.set(&destination, None)
                }
                StaleFileAction::Restore => {
                    let target_key = (key.clone(), path.clone());
                    if preview.mutated_relink_targets.contains(&target_key) {
                        let has_local = preview
                            .virtual_local_backups
                            .get(&target_key)
                            .copied()
                            .unwrap_or(true);
                        if has_local {
                            reconciled.push(path.clone());
                            preview.set(&destination, file.backup_digest.clone());
                        } else {
                            action = StaleFileAction::Preserve;
                            tracked_files.push((path.clone(), file.clone()));
                        }
                    } else {
                        let (_, backup, digest, _) =
                            super::validate_previous_file_provenance(project, &key, path, file)?;
                        let local = if let Some(backup_rel) = backup.as_deref() {
                            added_sources_state::local_backup(
                                &canonical_project,
                                backup_rel,
                                digest.as_deref(),
                            )?
                        } else {
                            None
                        };
                        if let Some(backup_abs) = local {
                            reconciled.push(path.clone());
                            preview.current(&backup_abs)?;
                            preview.set(&backup_abs, None);
                            preview.set(&destination, digest);
                        } else {
                            action = StaleFileAction::Preserve;
                            tracked_files.push((path.clone(), file.clone()));
                        }
                    }
                }
            }
            stale_files.push(FileAction {
                path: path.to_string_lossy().replace('\\', "/"),
                action: action.as_str(),
            });
        }
    }
    let retained_ancestors = added_sources_state::tracked_file_ancestor_directories(
        tracked_files.iter().map(|(path, _)| path.as_path()),
    );
    let reconciled_ancestors = added_sources_state::tracked_file_ancestor_directories(
        reconciled.iter().map(PathBuf::as_path),
    );
    let other_ancestors = added_sources_state::tracked_file_ancestor_directories(
        state
            .packages
            .values()
            .flat_map(|record| record.files.keys().map(PathBuf::as_path)),
    );
    if let Some(previous) = &previous {
        preview.prune_directories(
            &canonical_project,
            previous
                .created_directories
                .iter()
                .filter(|path| {
                    !retained_ancestors.contains(*path)
                        && !other_ancestors.contains(*path)
                        && reconciled_ancestors.contains(*path)
                })
                .cloned()
                .collect(),
        )?;
    }
    let desired = dependencies
        .iter()
        .map(|dependency| dependency.name.as_str())
        .collect::<HashSet<_>>();
    let mut candidates = if no_install_deps {
        Vec::new()
    } else {
        plan::stale_dependency_candidates(&mut state, previous.as_ref(), &desired)
    };
    candidates.retain(|(name, _)| !preview.dependency_owners.contains(name));
    let removed = if candidates.is_empty() {
        Vec::new()
    } else {
        plan::remove_unchanged_dependencies(
            preview.manifest(project)?,
            &candidates,
            Some(&mut state),
        )?
    };
    let tracked_dependencies = previous.as_ref().map(|record| {
        record
            .dependencies
            .iter()
            .filter(|(name, _)| no_install_deps || desired.contains(name.as_str()))
            .map(|(name, dependency)| (name.clone(), dependency.clone()))
            .collect()
    });
    if !no_install_deps {
        preview
            .dependency_owners
            .extend(desired.into_iter().map(str::to_string));
    }
    let mut merged_slot_paths: BTreeMap<String, PathBuf> = BTreeMap::new();
    if let Some(prev) = previous.as_ref() {
        for (slot_name, rel_path) in &prev.slot_paths {
            let still_referenced = tracked_files.iter().any(|(file_rel, _)| {
                if rel_path == Path::new(".") {
                    true
                } else {
                    file_rel.starts_with(rel_path)
                }
            });
            if still_referenced {
                merged_slot_paths.insert(slot_name.clone(), rel_path.clone());
            }
        }
    }
    merged_slot_paths.extend(recorded_slot_paths);
    state.record_package_delivery(
        &key,
        version,
        tracked_files,
        std::iter::empty(),
        tracked_dependencies,
        previous
            .as_ref()
            .and_then(|record| record.skill_package_short.as_deref()),
        answers.clone(),
    );
    state.record_package_paths(&key, recorded_install_path, merged_slot_paths);
    preview.state = Some(state);
    preview.packages.push(PackagePreview {
        success: true,
        dry_run: true,
        package: key,
        version: version.to_string(),
        target: super::display_install_path(project, target),
        files: actions,
        dependencies_count: if no_install_deps || !content.configured {
            0
        } else {
            dependencies.len()
        },
        stale_files,
        dependencies_removed: removed,
        firewall: None,
        socket_firewall: None,
        security: None,
        source_dependencies: Vec::new(),
    });
    Ok(())
}

fn directory_entries(path: &Path) -> std::io::Result<Vec<std::ffi::OsString>> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_dir() || lpm_common::is_symlink_or_junction(&metadata) {
        return Err(std::io::Error::other(
            "source preview directory is linked or not a directory",
        ));
    }
    let mut entries = std::fs::read_dir(path)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_unstable();
    Ok(entries)
}
