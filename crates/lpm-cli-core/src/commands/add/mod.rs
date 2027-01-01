mod conflict;
pub(crate) mod css_inject;
mod dependencies;
mod display;
pub mod merge;
mod paths;
mod picker;
mod plan;
mod preview;
mod project;
mod security;
pub mod shadcn;
pub mod slots;
mod source;
mod swift;
mod target;

pub use merge::MergeStrategy;
pub use security::{print_install_security_warnings, print_security_warnings};
pub use target::AddSourceOrigin;

/// Options controlling `lpm add --update` 3-way merge behavior.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AddUpdateOptions {
    pub enabled: bool,
    pub strategy: MergeStrategy,
}

use crate::commands::install::{
    MaterializationCommand, MaterializationPolicyOptions, MaterializationPolicyPackage,
    NpmFirewallMaterializationPackage, SocketMaterialization,
    begin_prepared_npm_firewall_materialization_preflight, enforce_materialization_policies,
    prepare_npm_firewall_materialization_preflight, registry_materialization_route_is_public_npm,
    registry_source_for_route,
};
use crate::prompt::prompt_err;
use crate::{install_ui, output};
use conflict::{ConflictAction, handle_file_conflict};
use dependencies::{
    DependencyOutcome, DependencyOwnership, collect_source_pkg_deps, handle_dependencies,
    preflight_no_manifest_with_deps, refresh_dependency_install,
};
use display::{files_word, print_add_file, print_add_project_structure};
use lpm_common::LpmError;
use lpm_registry::{RegistryClient, RouteTable};
use paths::{
    CreatedDirectoryRollback, portable_destination_identity, prepare_safe_dest_parent_tracked,
    validate_extracted_paths, validate_source_delivery_namespace,
};
use project::{
    RELATIVE_IMPORTS_ANSWER, alias_from_prompt, detect_buyer_alias_with_tsconfig,
    detect_default_install_dir, detect_framework, planned_target_root, resolve_target_dir,
    validate_target_dir,
};
use serde::ser::SerializeSeq;
use serde::{Serialize, Serializer};
use source::{collect_source_with_fallback, filter_config_files, read_lpm_config};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use swift::{SwiftTraversal, handle_swift_lpm_deps};
use target::{
    AddTarget, add_target_for_name, parse_add_target, resolve_command_line_target,
    split_inline_configuration,
};

#[derive(Serialize)]
struct AddJsonPackage<'a> {
    name: String,
    version: &'a str,
    ecosystem: &'a str,
}

#[derive(Serialize)]
struct AddJsonFile<'a> {
    src: &'a str,
    dest: &'a str,
    action: &'a str,
}

struct AddJsonFiles<'a>(&'a [(&'a str, &'a str, &'static str)]);

impl Serialize for AddJsonFiles<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut sequence = serializer.serialize_seq(Some(self.0.len()))?;
        for (src, dest, action) in self.0 {
            sequence.serialize_element(&AddJsonFile { src, dest, action })?;
        }
        sequence.end()
    }
}

#[derive(Serialize)]
struct AddJsonOutput<'a> {
    success: bool,
    package: AddJsonPackage<'a>,
    files: AddJsonFiles<'a>,
    install_path: String,
    files_copied: usize,
    files_skipped: usize,
    dependencies_installed: usize,
    external_imports: &'a [String],
    unresolved_imports: &'a [String],
    config: &'a lpm_source_config::Answers,
    alias: &'a Option<String>,
    warnings: &'a [String],
    errors: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    firewall: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    socket_firewall: Option<serde_json::Value>,
    /// What LPM Firewall bypass rules let through in the dependency install,
    /// in the `security.firewall` shape other commands report.
    #[serde(skip_serializing_if = "Option::is_none")]
    security: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dependency_skills: Option<serde_json::Value>,
    /// What the add did with files an earlier delivery wrote and this one
    /// doesn't, as `--dry-run` reports it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    stale_files: Vec<preview::FileAction>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    dependencies_removed: Vec<plan::RemovedDependency>,
}

/// Splits the bare specifiers a plain copy uses into the package names they
/// need and the imports that name no package, such as `#internal`,
/// `@/lib/utils` or `/abs/file.js`, each sorted and without duplicates. Node
/// built-ins, URLs and other `scheme:` imports are in neither list.
fn classify_external_imports(specifiers: &HashSet<String>) -> (Vec<String>, Vec<String>) {
    let mut packages = BTreeSet::new();
    let mut unresolved = BTreeSet::new();
    for specifier in specifiers {
        if specifier.is_empty() || lpm_common::node_builtins::is_node_builtin(specifier) {
            continue;
        }
        if let Some(name) = crate::intelligence::extract_package_name(specifier) {
            packages.insert(name);
        } else if !is_url_or_scheme(specifier) {
            unresolved.insert(specifier.clone());
        }
    }
    (
        packages.into_iter().collect(),
        unresolved.into_iter().collect(),
    )
}

/// A protocol-relative URL, or a specifier that starts with a URI scheme such
/// as `https:`, `data:` or `bun:`. `#internal:feature` names a subpath import.
fn is_url_or_scheme(specifier: &str) -> bool {
    if specifier.starts_with("//") {
        return true;
    }
    let Some((scheme, _)) = specifier.split_once(':') else {
        return false;
    };
    let mut chars = scheme.chars();
    chars
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// The warning for entries left out of a source package because their
/// names hold `\`, which `lpm add` reads as a folder separator.
fn left_out_warning(package: &str, version: &str, left_out: &BTreeSet<PathBuf>) -> Option<String> {
    let (names, those) = match left_out.len() {
        0 => return None,
        1 => ("name", "that entry"),
        _ => ("names", "those entries"),
    };
    Some(format!(
        "{package}@{version} has {} file or folder {names} with `\\`. `lpm add` reads `\\` \
         as a folder separator, so it skipped {those}",
        left_out.len()
    ))
}

fn ensure_unique_destinations(
    files: &[(String, String)],
    file_slots: &[Option<lpm_source_config::FileSlot>],
) -> Result<(), LpmError> {
    let mut destinations = HashSet::with_capacity(files.len());
    for (idx, (_, destination)) in files.iter().enumerate() {
        let slot = file_slots.get(idx).copied().flatten();
        if !destinations.insert((slot, destination.as_str())) {
            return Err(LpmError::SourcePackage(format!(
                "source package declares destination '{}' more than once",
                destination_for_display(destination)
            )));
        }
    }
    Ok(())
}

/// A file `lpm add` writes into the project is committed with it, so each
/// name the package gives it must be one a Windows checkout creates too,
/// whichever OS runs the add. Windows reads `\` as a separator.
fn ensure_portable_destinations(files: &[(String, String)]) -> Result<(), LpmError> {
    for (_, destination) in files {
        if let Some(reason) = destination
            .split(['/', '\\'])
            .filter(|name| !matches!(*name, "" | "." | ".."))
            .find_map(unportable_name_reason)
        {
            return Err(LpmError::SourcePackage(format!(
                "source package destination '{}' has a name Windows can't create: {reason}; \
                 a file lpm add writes into the project must check out on every OS",
                destination_for_display(destination)
            )));
        }
    }
    Ok(())
}

/// Why Windows can't create a file or folder named `name`, or `None` when
/// it can. The reason quotes none of the name, which can hold a credential.
fn unportable_name_reason(name: &str) -> Option<String> {
    if lpm_common::names::is_portable_file_name(name) {
        return None;
    }
    if lpm_common::names::is_windows_device_name(name) {
        return Some("it is a device name Windows reserves".to_string());
    }
    let mut buffer = [0; 4];
    if let Some(forbidden) = name
        .chars()
        .find(|ch| lpm_common::names::has_character_windows_forbids(ch.encode_utf8(&mut buffer)))
    {
        return Some(format!(
            "it holds '{}', a character Windows forbids in a name",
            forbidden.escape_default()
        ));
    }
    Some("it ends in a dot or a space, which Windows drops".to_string())
}

/// `destination` as a diagnostic shows it, since a package can name a signed
/// URL there: a URL's userinfo, query and fragment left out, and elsewhere a
/// `user:password@` before a name and everything after a `?`, which no
/// portable destination holds.
pub(super) fn destination_for_display(destination: &str) -> String {
    let redacted = lpm_http::redact_urls_in_text(destination);
    let (path, query) = match redacted.split_once('?') {
        Some((path, _)) => (path, true),
        None => (redacted.as_ref(), false),
    };
    let mut shown = String::with_capacity(path.len() + 4);
    for segment in path.split_inclusive(['/', '\\']) {
        let name = segment.trim_end_matches(['/', '\\']);
        let separators = &segment[name.len()..];
        let name = name
            .rfind('@')
            .filter(|&at| name[..at].contains(':'))
            .map_or(name, |at| &name[at + 1..]);
        shown.push_str(name);
        shown.push_str(separators);
    }
    if query {
        shown.push_str("?…");
    }
    shown
}

#[expect(
    clippy::too_many_arguments,
    reason = "destination validation keeps project, workspace root, preview, and ownership explicit"
)]
fn validate_destination_plan(
    project_dir: &Path,
    project_root_canonical: &Path,
    workspace_matcher: Option<&lpm_workspace::WorkspaceMemberMatcher>,
    file_base_dirs: &[(&Path, &Path)],
    files: &[(String, String)],
    previous_package_record: Option<&crate::added_sources_state::AddedSourceRecord>,
    preview: Option<&preview::PreviewState>,
    force: bool,
) -> Result<Vec<PathBuf>, LpmError> {
    let mut identities = HashSet::with_capacity(files.len());
    let mut destinations = Vec::with_capacity(files.len());
    let mut planned_parents: HashMap<PathBuf, PathBuf> = HashMap::new();
    for ((_, destination), (base_dir, base_root_canonical)) in files.iter().zip(file_base_dirs) {
        let removed = preview.is_some_and(|preview| preview.removed(&base_dir.join(destination)));
        let resolved = if removed {
            paths::resolve_safe_dest_validate_planned(
                base_root_canonical,
                base_dir,
                destination,
                true,
            )
        } else {
            paths::resolve_safe_dest_validate(base_root_canonical, base_dir, destination)
        }?;
        let resolved =
            if let (Some(parent), Some(file_name)) = (resolved.parent(), resolved.file_name()) {
                if let Some(cached_parent) = planned_parents.get(parent) {
                    if resolved.symlink_metadata().is_ok() {
                        planned_target_root(&resolved)?
                    } else {
                        cached_parent.join(file_name)
                    }
                } else {
                    let planned_parent = planned_target_root(parent)?;
                    planned_parents.insert(parent.to_path_buf(), planned_parent.clone());
                    if resolved.symlink_metadata().is_ok() {
                        planned_target_root(&resolved)?
                    } else {
                        planned_parent.join(file_name)
                    }
                }
            } else {
                planned_target_root(&resolved)?
            };
        validate_source_delivery_namespace(project_root_canonical, &resolved)?;
        if !force
            && paths::sensitive_root_target_reason_with_workspace(
                project_root_canonical,
                workspace_matcher,
                &resolved,
            )
            .is_some()
        {
            let manifest_path =
                crate::added_sources_state::manifest_path_for_file(project_dir, &resolved);
            let owned_by_package = if let Some(record) = previous_package_record {
                if record.files.contains_key(&manifest_path) {
                    true
                } else {
                    let target_id = shadcn::adapter::portable_manifest_identity(&manifest_path);
                    let mut aliased = false;
                    for old_path in record.files.keys() {
                        if shadcn::adapter::portable_manifest_identity(old_path) == target_id
                            && shadcn::adapter::same_physical_manifest_file(
                                project_root_canonical,
                                old_path,
                                &manifest_path,
                            )?
                        {
                            aliased = true;
                            break;
                        }
                    }
                    aliased
                }
            } else {
                false
            };
            if !owned_by_package {
                paths::check_sensitive_root_action(
                    project_root_canonical,
                    workspace_matcher,
                    &resolved,
                    "write",
                    force,
                )?;
            }
        }
        let identity = portable_destination_identity(&resolved);
        if !identities.insert(identity) {
            return Err(LpmError::SourcePackage(format!(
                "source package declares multiple paths for destination '{}'",
                resolved.display()
            )));
        }
        destinations.push(resolved);
    }
    for destination in &destinations {
        for parent in destination.ancestors().skip(1) {
            if identities.contains(&portable_destination_identity(parent)) {
                return Err(LpmError::SourcePackage(format!(
                    "source destination '{}' conflicts with file destination '{}'",
                    destination.display(),
                    parent.display()
                )));
            }
        }
    }
    Ok(destinations)
}

/// The directories under `root_canonical`, the project's real path, that
/// `directory` needs and that don't exist yet, itself included, deepest first,
/// under the real path of their nearest existing ancestor. The add creates
/// them there when an in-project symlink is on the way, so the recovery
/// journal records the directories it will have to remove.
fn directories_to_create(root_canonical: &Path, directory: &Path) -> Vec<PathBuf> {
    let mut missing = Vec::new();
    let mut directory = directory;
    while directory.starts_with(root_canonical)
        && directory != root_canonical
        && directory.symlink_metadata().is_err()
    {
        missing.push(directory.to_path_buf());
        let Some(parent) = directory.parent() else {
            break;
        };
        directory = parent;
    }
    if missing.is_empty() {
        return missing;
    }
    // An ancestor that doesn't resolve inside the project, such as a dangling
    // symlink, is one the add can't create directories through either.
    let Ok(mut resolved) = directory.canonicalize() else {
        return Vec::new();
    };
    if !resolved.starts_with(root_canonical) {
        return Vec::new();
    }
    let names: Vec<_> = missing
        .iter()
        .rev()
        .filter_map(|directory| directory.file_name().map(ToOwned::to_owned))
        .collect();
    missing.clear();
    for name in names {
        resolved.push(name);
        missing.push(resolved.clone());
    }
    missing.reverse();
    missing
}

type PreservedFileProvenance = (
    crate::added_sources_state::AddedSourceFileAction,
    Option<PathBuf>,
    Option<String>,
    Option<u32>,
);

fn validate_previous_file_provenance(
    project_dir: &Path,
    package: &str,
    manifest_path: &Path,
    previous: &crate::added_sources_state::AddedSourceFile,
) -> Result<PreservedFileProvenance, LpmError> {
    validate_previous_file_provenance_with_local(project_dir, package, manifest_path, previous)
        .map(|(provenance, _)| provenance)
}

fn validate_previous_file_provenance_with_local(
    project_dir: &Path,
    package: &str,
    manifest_path: &Path,
    previous: &crate::added_sources_state::AddedSourceFile,
) -> Result<(PreservedFileProvenance, bool), LpmError> {
    let action = previous.action.ok_or_else(|| {
        LpmError::SourcePackage(format!(
            "source state for '{}' has no delivery action",
            manifest_path.display()
        ))
    })?;
    match action {
        crate::added_sources_state::AddedSourceFileAction::Create => {
            if previous.backup_path.is_some()
                || previous.backup_digest.is_some()
                || previous.backup_mode.is_some()
            {
                return Err(LpmError::SourcePackage(format!(
                    "source state for '{}' has backup metadata without overwrite ownership",
                    manifest_path.display()
                )));
            }
            Ok(((action, None, None, None), false))
        }
        crate::added_sources_state::AddedSourceFileAction::Overwrite => {
            if previous.backup_mode.is_some_and(|mode| mode & !0o7777 != 0) {
                return Err(LpmError::SourcePackage(format!(
                    "source state for '{}' has an invalid backup mode",
                    manifest_path.display()
                )));
            }
            let recorded_backup = previous.backup_path.as_deref().ok_or_else(|| {
                LpmError::SourcePackage(format!(
                    "source state for '{}' is missing its overwrite backup",
                    manifest_path.display()
                ))
            })?;
            let backup_path = crate::added_sources_state::validate_recorded_backup_path(
                package,
                manifest_path,
                recorded_backup,
            )?;
            let backup_digest = previous.backup_digest.as_deref().ok_or_else(|| {
                LpmError::SourcePackage(format!(
                    "source overwrite backup '{}' has no recorded backup integrity",
                    backup_path.display()
                ))
            })?;
            let has_local = crate::added_sources_state::local_backup(
                project_dir,
                &backup_path,
                Some(backup_digest),
            )?
            .is_some();
            Ok((
                (
                    action,
                    Some(backup_path),
                    Some(backup_digest.to_string()),
                    previous.backup_mode,
                ),
                has_local,
            ))
        }
    }
}

/// A file an earlier delivery of the package wrote that this one doesn't,
/// with what the add did about it.
struct StaleChange {
    path: PathBuf,
    action: plan::StaleFileAction,
    /// Kept because the project changed the file since it was delivered.
    changed_in_project: bool,
}

fn index_record_files_by_id(
    record: &crate::added_sources_state::AddedSourceRecord,
) -> HashMap<String, Vec<PathBuf>> {
    let mut by_id: HashMap<String, Vec<PathBuf>> = HashMap::new();
    for path in record.files.keys() {
        by_id
            .entry(shadcn::adapter::portable_manifest_identity(path))
            .or_default()
            .push(path.clone());
    }
    by_id
}

fn find_native_previous_file<'a>(
    project_root_canonical: &Path,
    record: &'a crate::added_sources_state::AddedSourceRecord,
    record_by_id: &HashMap<String, Vec<PathBuf>>,
    declared: &HashSet<PathBuf>,
    manifest_path: &Path,
) -> Result<Option<(&'a PathBuf, &'a crate::added_sources_state::AddedSourceFile)>, LpmError> {
    if let Some((k, v)) = record.files.get_key_value(manifest_path) {
        return Ok(Some((k, v)));
    }
    let target_id = shadcn::adapter::portable_manifest_identity(manifest_path);
    let Some(cands) = record_by_id.get(&target_id) else {
        return Ok(None);
    };
    let mut best: Option<(&'a PathBuf, &'a crate::added_sources_state::AddedSourceFile)> = None;
    for cand in cands {
        if declared.contains(cand) {
            continue;
        }
        let Some((old_path, old_file)) = record.files.get_key_value(cand) else {
            continue;
        };
        if shadcn::adapter::same_physical_manifest_file(
            project_root_canonical,
            old_path,
            manifest_path,
        )? {
            let better = match best {
                None => true,
                Some((bp, bf)) => {
                    let cand_key = (
                        u8::from(old_file.action.is_none()),
                        std::cmp::Reverse(old_file.layer.unwrap_or(0)),
                        old_path,
                    );
                    let best_key = (
                        u8::from(bf.action.is_none()),
                        std::cmp::Reverse(bf.layer.unwrap_or(0)),
                        bp,
                    );
                    cand_key < best_key
                }
            };
            if better {
                best = Some((old_path, old_file));
            }
        }
    }
    Ok(best)
}

#[expect(
    clippy::too_many_arguments,
    reason = "stale file reconciliation keeps project, workspace matcher, force, and transaction explicit"
)]
fn reconcile_stale_source_files(
    project_root_canonical: &Path,
    workspace_matcher: Option<&lpm_workspace::WorkspaceMemberMatcher>,
    package: &str,
    state: &crate::added_sources_state::AddedSourcesState,
    previous: Option<&crate::added_sources_state::AddedSourceRecord>,
    declared: &HashSet<PathBuf>,
    force_unshared_paths: &HashSet<PathBuf>,
    force: bool,
    transaction: &mut crate::manifest_tx::ManifestTransaction,
    tracked_files: &mut Vec<(PathBuf, crate::added_sources_state::AddedSourceFile)>,
) -> Result<Vec<StaleChange>, LpmError> {
    let Some(previous) = previous else {
        return Ok(Vec::new());
    };
    let mut declared_by_id: HashMap<String, Vec<&PathBuf>> = HashMap::new();
    for path in declared {
        declared_by_id
            .entry(shadcn::adapter::portable_manifest_identity(path))
            .or_default()
            .push(path);
    }
    let mut other_by_id: HashMap<String, Vec<&PathBuf>> = HashMap::new();
    for record in state.packages.values() {
        for path in record.files.keys() {
            other_by_id
                .entry(shadcn::adapter::portable_manifest_identity(path))
                .or_default()
                .push(path);
        }
    }

    let mut reconciled = Vec::new();
    let kept = |path: &Path, changed_in_project: bool| StaleChange {
        path: path.to_path_buf(),
        action: plan::StaleFileAction::Preserve,
        changed_in_project,
    };
    for (manifest_path, file) in &previous.files {
        if declared.contains(manifest_path) {
            continue;
        }
        let mut aliases_declared = false;
        if !force_unshared_paths.contains(manifest_path)
            && let Some(cands) =
                declared_by_id.get(&shadcn::adapter::portable_manifest_identity(manifest_path))
        {
            for decl_path in cands {
                if shadcn::adapter::same_physical_manifest_file(
                    project_root_canonical,
                    decl_path,
                    manifest_path,
                )? {
                    aliases_declared = true;
                    break;
                }
            }
        }
        if aliases_declared {
            continue;
        }
        let mut owned_by_other = false;
        if !force_unshared_paths.contains(manifest_path)
            && let Some(cands) =
                other_by_id.get(&shadcn::adapter::portable_manifest_identity(manifest_path))
        {
            for other_path in cands {
                if shadcn::adapter::same_physical_manifest_file(
                    project_root_canonical,
                    other_path,
                    manifest_path,
                )? {
                    owned_by_other = true;
                    break;
                }
            }
        }
        if owned_by_other {
            tracked_files.push((manifest_path.clone(), file.clone()));
            reconciled.push(kept(manifest_path, false));
            continue;
        }

        let destination = crate::added_sources_state::resolve_tracked_manifest_path_from_root(
            project_root_canonical,
            manifest_path,
        )?;
        if file.installed_digest.is_none() {
            tracked_files.push((manifest_path.clone(), file.clone()));
            reconciled.push(kept(manifest_path, false));
            continue;
        }
        let current_digest = match std::fs::symlink_metadata(&destination) {
            Ok(meta) if lpm_common::is_symlink_or_junction(&meta) || !meta.is_file() => {
                // Never follow symlinks or open special files during stale cleanup;
                // preserve the entry so user-replaced symlinks/directories stay untouched.
                tracked_files.push((manifest_path.clone(), file.clone()));
                reconciled.push(kept(manifest_path, true));
                continue;
            }
            Ok(_) => Some(crate::added_sources_state::digest_file(&destination)?),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(LpmError::Io(error)),
        };
        let action = plan::stale_file_action(false, file, current_digest.as_deref());
        match action {
            plan::StaleFileAction::Remove => {
                paths::check_sensitive_root_action(
                    project_root_canonical,
                    workspace_matcher,
                    &destination,
                    "remove",
                    force,
                )?;
                transaction
                    .snapshot_optional_path(&destination)
                    .map_err(LpmError::Io)?;
                crate::install_recovery::remove_source(&destination).map_err(LpmError::Io)?;
                transaction
                    .restore_only_if_current(&destination)
                    .map_err(LpmError::Io)?;
                reconciled.push(StaleChange {
                    path: manifest_path.clone(),
                    action,
                    changed_in_project: false,
                });
            }
            plan::StaleFileAction::Forget => {
                reconciled.push(StaleChange {
                    path: manifest_path.clone(),
                    action,
                    changed_in_project: false,
                });
            }
            plan::StaleFileAction::Restore => {
                if file.backup_mode.is_some_and(|mode| mode & !0o7777 != 0) {
                    return Err(LpmError::SourcePackage(format!(
                        "source state for '{}' has an invalid backup mode",
                        manifest_path.display()
                    )));
                }
                let recorded_backup = file.backup_path.as_deref().ok_or_else(|| {
                    LpmError::SourcePackage(format!(
                        "source state for '{}' is missing its overwrite backup",
                        manifest_path.display()
                    ))
                })?;
                let relative_backup = crate::added_sources_state::validate_recorded_backup_path(
                    package,
                    manifest_path,
                    recorded_backup,
                )?;
                let expected_digest = file.backup_digest.as_deref().ok_or_else(|| {
                    LpmError::SourcePackage(format!(
                        "source overwrite backup '{}' has no recorded backup integrity",
                        relative_backup.display()
                    ))
                })?;
                let Some(backup) = crate::added_sources_state::local_backup(
                    project_root_canonical,
                    &relative_backup,
                    Some(expected_digest),
                )?
                else {
                    tracked_files.push((manifest_path.clone(), file.clone()));
                    reconciled.push(kept(manifest_path, false));
                    continue;
                };
                paths::check_sensitive_root_action(
                    project_root_canonical,
                    workspace_matcher,
                    &destination,
                    "restore",
                    force,
                )?;
                transaction
                    .snapshot_optional_path(&destination)
                    .map_err(LpmError::Io)?;
                transaction
                    .snapshot_optional_path(&backup)
                    .map_err(LpmError::Io)?;
                crate::added_sources_state::copy_file_atomic_with_mode(
                    &backup,
                    &destination,
                    file.backup_mode,
                )?;
                transaction
                    .restore_only_if_current(&destination)
                    .map_err(LpmError::Io)?;
                crate::install_recovery::remove_source(&backup).map_err(LpmError::Io)?;
                transaction
                    .restore_only_if_current(&backup)
                    .map_err(LpmError::Io)?;
                reconciled.push(StaleChange {
                    path: manifest_path.clone(),
                    action,
                    changed_in_project: false,
                });
            }
            plan::StaleFileAction::Preserve => {
                tracked_files.push((manifest_path.clone(), file.clone()));
                reconciled.push(kept(manifest_path, true));
            }
        }
    }
    Ok(reconciled)
}

fn reconcile_stale_dependencies(
    project_dir: &Path,
    state: &mut crate::added_sources_state::AddedSourcesState,
    previous: Option<&crate::added_sources_state::AddedSourceRecord>,
    desired: &HashSet<&str>,
    transaction: &mut crate::manifest_tx::ManifestTransaction,
) -> Result<Vec<plan::RemovedDependency>, LpmError> {
    let stale = plan::stale_dependency_candidates(state, previous, desired);
    if stale.is_empty() {
        return Ok(Vec::new());
    }

    let manifest_path = project_dir.join("package.json");
    let content = lpm_common::read_text_file_capped(
        &manifest_path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )
    .map_err(|error| LpmError::PackageJson(format!("failed to read package.json: {error}")))?;
    let mut manifest: serde_json::Value =
        serde_json::from_str(lpm_common::strip_utf8_bom_str(&content)).map_err(|error| {
            LpmError::PackageJson(format!("failed to parse package.json: {error}"))
        })?;
    let removed = plan::remove_unchanged_dependencies(&mut manifest, &stale, Some(state))?;
    if !removed.is_empty() {
        let mut body = serde_json::to_vec_pretty(&manifest).map_err(|error| {
            LpmError::PackageJson(format!("failed to serialize package.json: {error}"))
        })?;
        body.push(b'\n');
        transaction
            .snapshot_path_with_bytes_if_unchanged(&manifest_path, content.as_bytes().to_vec())
            .map_err(LpmError::Io)?;
        transaction
            .restore_only_if_unchanged(&manifest_path, content.as_bytes())
            .map_err(LpmError::Io)?;
        crate::install_recovery::write_manifest(&manifest_path, &content, &body)
            .map_err(LpmError::Io)?;
        transaction
            .restore_only_if_unchanged(&manifest_path, &body)
            .map_err(LpmError::Io)?;
    }
    Ok(removed)
}

pub(super) fn write_and_guard_source_state(
    project_dir: &Path,
    state: &crate::added_sources_state::AddedSourcesState,
    state_paths: &[PathBuf; 2],
    had_legacy_state: &mut bool,
    transaction: &mut crate::manifest_tx::ManifestTransaction,
) -> Result<(), LpmError> {
    let [current_path, legacy_path] = state_paths;
    // Serialize BEFORE the final pre-write guard check so large state records
    // do not widen the verify-to-write window.
    let written_state_bytes = crate::added_sources_state::serialize_primary_state(state)?;
    transaction
        .verify_guarded_path(current_path)
        .map_err(|error| {
            LpmError::ProjectFile(format!(
                "project files changed during the transaction: {error}"
            ))
        })?;
    crate::added_sources_state::write_primary_state_bytes(
        project_dir,
        written_state_bytes.as_deref(),
    )?;
    // Update `lpm-sources.json`'s guard immediately after writing it so that
    // if legacy cleanup fails next, rollback still reverts our own write.
    match written_state_bytes.as_deref() {
        Some(bytes) => transaction.restore_only_if_unchanged(current_path, bytes),
        None => transaction.restore_only_if_missing(current_path),
    }
    .map_err(LpmError::Io)?;
    if *had_legacy_state {
        transaction
            .verify_guarded_path(legacy_path)
            .map_err(|error| {
                LpmError::ProjectFile(format!(
                    "project files changed during the transaction: {error}"
                ))
            })?;
        crate::added_sources_state::remove_legacy_state(project_dir)?;
        transaction
            .restore_only_if_missing(legacy_path)
            .map_err(LpmError::Io)?;
        *had_legacy_state = false;
    }
    Ok(())
}

fn snapshot_lockfiles_for_install(
    project_dir: &Path,
    transaction: &mut crate::manifest_tx::ManifestTransaction,
) -> Result<Vec<PathBuf>, LpmError> {
    let mut paths = Vec::new();
    // Workspace runs delegate `lpm.lock` / `lpm.lockb` ownership to
    // `WorkspaceLockfileCoordinator`, which verifies the shared lockfile
    // fingerprint and writes it atomically at batch commit.
    if crate::commands::install::workspace_lockfile::active_workspace_root().is_none() {
        let lpm_lock_path =
            crate::commands::install::workspace_lockfile::active_lockfile_path(project_dir);
        let lpm_lock_bin_path = lpm_lock_path.with_extension("lockb");
        paths.push(lpm_lock_path);
        paths.push(lpm_lock_bin_path);
    }

    for path in &paths {
        transaction.snapshot_optional_path(path).map_err(|error| {
            LpmError::Io(std::io::Error::new(
                error.kind(),
                format!("failed to snapshot lockfile '{}': {error}", path.display()),
            ))
        })?;
    }
    Ok(paths)
}

fn guard_lockfiles_after_install(
    lockfile_paths: &[PathBuf],
    transaction: &mut crate::manifest_tx::ManifestTransaction,
) -> Result<(), LpmError> {
    for path in lockfile_paths {
        transaction
            .restore_only_if_current(path)
            .map_err(LpmError::Io)?;
    }
    Ok(())
}

pub(super) fn exclusively_owned_dependencies(
    state: &crate::added_sources_state::AddedSourcesState,
    previous: Option<&crate::added_sources_state::AddedSourceRecord>,
) -> HashMap<String, crate::added_sources_state::AddedSourceDependency> {
    let Some(previous) = previous else {
        return HashMap::new();
    };
    let inserted_elsewhere = state
        .packages
        .values()
        .flat_map(|record| &record.dependencies)
        .filter(|(name, dependency)| {
            dependency.inserted && previous.dependencies.contains_key(name.as_str())
        })
        .map(|(name, _)| name.as_str())
        .collect::<HashSet<_>>();
    previous
        .dependencies
        .iter()
        .filter(|(name, dependency)| {
            dependency.inserted && !inserted_elsewhere.contains(name.as_str())
        })
        .map(|(name, dependency)| (name.clone(), dependency.clone()))
        .collect()
}

/// Prints what the add did to files: `+` for one it created, `~` for one it
/// replaced or restored, `-` for one it removed, and a note for a file it
/// kept because the project changed it.
fn print_file_changes(
    project_dir: &Path,
    target_dir: &Path,
    file_actions: &[(&str, &str, &'static str)],
    stale_changes: &[StaleChange],
    unchanged: usize,
) {
    let written = file_actions
        .iter()
        .filter(|(_, _, action)| !matches!(*action, "skip" | "kept_conflict"))
        .count();
    let reconciled = stale_changes
        .iter()
        .filter(|change| change.action != plan::StaleFileAction::Preserve)
        .count();
    if written > 0 {
        install_ui::done("Files copied");
    } else if reconciled > 0 {
        install_ui::done("Files updated");
    }
    for (_, destination, action) in file_actions {
        match *action {
            "create" => print_add_file(destination),
            "overwrite" | "merged" => display::print_replaced_file(destination, None),
            "conflict" => output::warn(&format!(
                "merge conflict in {} (resolve conflict markers before committing)",
                destination
            )),
            _ => {}
        }
    }
    // Paths in the record are the project's; show them from the install
    // directory, as the copied files are.
    let install_dir = target_dir.strip_prefix(project_dir).unwrap_or(target_dir);
    let shown = |path: &Path| {
        crate::added_sources_state::display_manifest_path(
            path.strip_prefix(install_dir).unwrap_or(path),
        )
    };
    for change in stale_changes {
        match change.action {
            plan::StaleFileAction::Remove => display::print_removed_file(&shown(&change.path)),
            plan::StaleFileAction::Restore => {
                display::print_replaced_file(&shown(&change.path), Some("your original restored"))
            }
            plan::StaleFileAction::Preserve if change.changed_in_project => {
                install_ui::skipped_untrusted(&format!(
                    "kept {}: it changed since lpm add delivered it",
                    shown(&change.path)
                ));
            }
            _ => {}
        }
    }
    if unchanged > 0 {
        install_ui::skipped_untrusted(&format!(
            "{} {} unchanged",
            unchanged,
            files_word(unchanged)
        ));
    }
}

/// What `lpm add` adds: the argument typed on the command line, or a
/// dependency a Swift source package's registry metadata declares, whose
/// range is never read as command-line syntax.
pub(super) enum AddRequest<'a> {
    CommandLine(&'a str),
    SwiftDependency { name: &'a str, range: &'a str },
}

#[derive(Serialize)]
struct MultiAddJsonOutput<'a> {
    success: bool,
    items: &'a [serde_json::Value],
    total_files_copied: usize,
    total_files_skipped: usize,
    total_dependencies_installed: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    dependency_skills: Option<serde_json::Value>,
    warnings: &'a [String],
    errors: &'a [String],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EffectiveTailwindVersion {
    V3,
    V4,
    Unknown,
}

fn parse_tailwind_major(spec: &str) -> Option<u64> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return None;
    }
    let digits_start = trimmed
        .find(|c: char| c.is_ascii_digit())
        .unwrap_or(trimmed.len());
    let rest = &trimmed[digits_start..];
    let digits_end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    if digits_end == 0 {
        return None;
    }
    rest[..digits_end].parse::<u64>().ok()
}

fn detect_tailwind_version_from_package_json(dir: &Path) -> Option<EffectiveTailwindVersion> {
    let pkg_json_path = dir.join("package.json");
    let content =
        lpm_common::read_text_file_capped(&pkg_json_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
            .ok()?;
    let doc = serde_json::from_str::<serde_json::Value>(&content).ok()?;
    let dep_spec = |name: &str| -> Option<&str> {
        doc.get("dependencies")
            .and_then(|d| d.get(name))
            .and_then(serde_json::Value::as_str)
            .or_else(|| {
                doc.get("devDependencies")
                    .and_then(|d| d.get(name))
                    .and_then(serde_json::Value::as_str)
            })
    };
    if dep_spec("@tailwindcss/postcss").is_some()
        || dep_spec("@tailwindcss/vite").is_some()
        || dep_spec("@tailwindcss/cli").is_some()
    {
        return Some(EffectiveTailwindVersion::V4);
    }
    if let Some(spec) = dep_spec("tailwindcss")
        && let Some(major) = parse_tailwind_major(spec)
    {
        if major >= 4 {
            return Some(EffectiveTailwindVersion::V4);
        }
        if major == 3 {
            return Some(EffectiveTailwindVersion::V3);
        }
    }
    None
}

fn detect_tailwind_version_from_css_file(abs_css: &Path) -> Option<EffectiveTailwindVersion> {
    let bytes = std::fs::read(abs_css).ok()?;
    let text = std::str::from_utf8(&bytes).ok()?;
    let has_v4 = text.lines().any(|line| {
        let t = line.trim();
        t.starts_with("@import ") && t.contains("tailwindcss")
    });
    if has_v4 {
        return Some(EffectiveTailwindVersion::V4);
    }
    let has_v3 = text
        .lines()
        .any(|line| line.trim().starts_with("@tailwind "));
    if has_v3 {
        return Some(EffectiveTailwindVersion::V3);
    }
    None
}

fn has_tailwind_v3_config_file(dir: &Path) -> bool {
    [
        "tailwind.config.js",
        "tailwind.config.cjs",
        "tailwind.config.mjs",
        "tailwind.config.ts",
    ]
    .iter()
    .any(|name| dir.join(name).is_file())
}

pub(super) fn detect_effective_tailwind_version(
    project_dir: &Path,
    workspace_root: Option<&Path>,
    components_json: Option<&slots::ComponentsJson>,
) -> EffectiveTailwindVersion {
    // 1. Honor explicit Tailwind major version declared in this project's `package.json`
    // before falling back to `tailwind.config` (so `tailwindcss@4` is not forced to v3).
    if let Some(ver) = detect_tailwind_version_from_package_json(project_dir) {
        return ver;
    }

    // 2. Locate configured CSS target (including monorepo sibling workspace members
    // such as `../../packages/ui/src/styles/globals.css`), inspecting BOTH the
    // owning member's `package.json` and the stylesheet contents.
    let mut css_owner_root: Option<PathBuf> = None;
    let mut resolved_css_abs: Option<PathBuf> = None;
    if let Some(raw_css) = components_json
        .and_then(|cj| cj.tailwind.as_ref())
        .and_then(|tw| tw.css.as_deref())
    {
        if let Ok(Some((_, abs_css))) =
            css_inject::resolve_existing_css_target(project_dir, raw_css)
        {
            resolved_css_abs = Some(abs_css);
        } else if let Ok(canonical_project) = project_dir.canonicalize()
            && let Ok(ws_table) = shadcn::workspace::WorkspaceRoutingTable::build(
                &canonical_project,
                workspace_root,
                components_json,
                None,
            )
            && let Some(ws_css) = ws_table.css_target
        {
            css_owner_root = Some(ws_css.member_root);
            resolved_css_abs = Some(ws_css.abs_path);
        }
    }

    if let Some(owner) = css_owner_root.as_deref()
        && let Some(ver) = detect_tailwind_version_from_package_json(owner)
    {
        return ver;
    }

    if let Some(abs_css) = resolved_css_abs.as_deref()
        && let Some(ver) = detect_tailwind_version_from_css_file(abs_css)
    {
        return ver;
    }

    // 3. Respect `components.json > tailwind.config`: empty `""` is the Tailwind v4
    // convention; a non-empty config path indicates v3 when no v4 package/CSS matched.
    if let Some(raw_config) = components_json
        .and_then(|cj| cj.tailwind.as_ref())
        .and_then(|tw| tw.config.as_deref())
    {
        if raw_config.trim().is_empty() {
            return EffectiveTailwindVersion::V4;
        }
        return EffectiveTailwindVersion::V3;
    }

    if has_tailwind_v3_config_file(project_dir)
        || css_owner_root
            .as_deref()
            .is_some_and(has_tailwind_v3_config_file)
    {
        return EffectiveTailwindVersion::V3;
    }

    EffectiveTailwindVersion::Unknown
}

pub(super) fn compute_effective_official_style(
    components_json: Option<&slots::ComponentsJson>,
    tailwind_version: EffectiveTailwindVersion,
) -> String {
    let configured = components_json
        .and_then(|cj| cj.style.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if tailwind_version == EffectiveTailwindVersion::V4
        && matches!(configured, None | Some("new-york"))
    {
        return "new-york-v4".to_string();
    }
    configured
        .unwrap_or(shadcn::fetch::DEFAULT_OFFICIAL_STYLE)
        .to_string()
}

pub(super) struct ProjectAddContext {
    pub components_json: Option<slots::ComponentsJson>,
    pub components_json_warning: Option<String>,
    pub add_paths: Option<lpm_cli_config::project_config::AddPathsProjectConfig>,
    pub tsconfig: Option<slots::ResolvedTsconfigPaths>,
    pub framework: String,
    pub source_root: Option<PathBuf>,
    pub effective_tailwind_version: EffectiveTailwindVersion,
    pub effective_official_style: String,
    pub default_js_install_dir: PathBuf,
    pub workspace_root: Option<PathBuf>,
    pub workspace_matcher: Option<lpm_workspace::WorkspaceMemberMatcher>,
    pub no_skills: bool,
}

impl ProjectAddContext {
    fn load(
        project_dir: &Path,
        skills: crate::lpm_skills_config::LpmSkillsPreference,
    ) -> Result<Self, LpmError> {
        let (components_json, components_json_warning) =
            slots::load_components_json_for_paths(project_dir);
        Self::load_with_components(
            project_dir,
            skills,
            components_json,
            components_json_warning,
        )
    }

    fn load_with_components(
        project_dir: &Path,
        skills: crate::lpm_skills_config::LpmSkillsPreference,
        components_json: Option<slots::ComponentsJson>,
        components_json_warning: Option<String>,
    ) -> Result<Self, LpmError> {
        let no_skills = !skills.resolve(&crate::commands::config::GlobalConfig::load_checked()?)?;
        let workspace_root = lpm_workspace::find_workspace_root(project_dir)
            .map_err(|error| LpmError::Workspace(format!("workspace discovery failed: {error}")))?;
        let workspace_matcher = match workspace_root.as_deref() {
            Some(root) => {
                let canonical_root = root.canonicalize().map_err(LpmError::Io)?;
                lpm_workspace::WorkspaceMemberMatcher::from_root(&canonical_root).map_err(
                    |error| LpmError::Workspace(format!("workspace discovery failed: {error}")),
                )?
            }
            None => None,
        };
        let add_paths = load_add_paths_config(project_dir, workspace_root.as_deref())?;
        let tsconfig = slots::load_tsconfig_paths(project_dir, workspace_root.as_deref());
        let framework = detect_framework(project_dir);
        let source_root =
            project::detect_source_root_with_dir_check(project_dir, &framework, &|p| p.is_dir())
                .map(PathBuf::from);
        let effective_tailwind_version = detect_effective_tailwind_version(
            project_dir,
            workspace_root.as_deref(),
            components_json.as_ref(),
        );
        let effective_official_style =
            compute_effective_official_style(components_json.as_ref(), effective_tailwind_version);
        let fallback = detect_default_install_dir(project_dir, &framework);
        let default_js_install_dir = if add_paths.is_some() || components_json.is_some() {
            slots::resolve_slot_dir_with_tsconfig(
                project_dir,
                slots::DestinationSlot::Components,
                add_paths.as_ref(),
                components_json.as_ref(),
                tsconfig.as_ref(),
                &framework,
                &fallback,
            )
        } else {
            fallback
        };
        Ok(Self {
            components_json,
            components_json_warning,
            add_paths,
            tsconfig,
            framework,
            source_root,
            effective_tailwind_version,
            effective_official_style,
            default_js_install_dir,
            workspace_root,
            workspace_matcher,
            no_skills,
        })
    }
}

struct RunLockedOutcome {
    completion: crate::commands::install::InstallCompletion,
    item_json: Option<serde_json::Value>,
    dry_run_preview: Option<preview::PackagePreview>,
    needs_skill_reconciliation: bool,
    merge_conflicts: Vec<String>,
}

pub(super) fn display_install_path(project_dir: &Path, target_dir: &Path) -> String {
    let stripped = target_dir.strip_prefix(project_dir).unwrap_or(target_dir);
    let rendered = stripped.to_string_lossy().replace('\\', "/");
    if rendered.is_empty() {
        ".".to_string()
    } else {
        rendered
    }
}

fn merge_add_paths(
    root: Option<lpm_cli_config::project_config::AddPathsProjectConfig>,
    member: Option<lpm_cli_config::project_config::AddPathsProjectConfig>,
) -> Option<lpm_cli_config::project_config::AddPathsProjectConfig> {
    match (root, member) {
        (None, None) => None,
        (Some(r), None) => Some(r),
        (None, Some(m)) => Some(m),
        (Some(r), Some(m)) => Some(lpm_cli_config::project_config::AddPathsProjectConfig {
            ui: m.ui.or(r.ui),
            components: m.components.or(r.components),
            hooks: m.hooks.or(r.hooks),
            lib: m.lib.or(r.lib),
            utils: m.utils.or(r.utils),
            styles: m.styles.or(r.styles),
            root: m.root.or(r.root),
        }),
    }
}

fn load_add_paths_config(
    project_dir: &Path,
    workspace_root: Option<&Path>,
) -> Result<Option<lpm_cli_config::project_config::AddPathsProjectConfig>, LpmError> {
    let member_config = lpm_cli_config::project_config::load_project_config_dir(project_dir)?;
    let member_paths = member_config
        .as_ref()
        .and_then(|config| config.add.as_ref().and_then(|add| add.paths.clone()));

    if let Some(root) = workspace_root
        && !lpm_workspace::is_same_directory(root, project_dir)
    {
        if member_config.is_some() {
            lpm_cli_config::project_config::warn_deprecated_member_lpm_toml(
                &project_dir.join("lpm.toml"),
                root,
            );
        }
        let root_paths = lpm_cli_config::project_config::load_project_config_dir(root)?
            .and_then(|config| config.add.and_then(|add| add.paths));
        return Ok(merge_add_paths(root_paths, member_paths));
    }

    Ok(member_paths)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JsonOutputMode {
    Suppress,
    CollectItem,
}

fn attach_security_warnings(report: &mut serde_json::Value) {
    let warnings = crate::security_approval::take_security_warnings();
    if warnings.is_empty() {
        return;
    }
    let values = warnings
        .into_iter()
        .map(|warning| serde_json::Value::String(warning.message));
    match report
        .get_mut("warnings")
        .and_then(serde_json::Value::as_array_mut)
    {
        Some(existing) => existing.extend(values),
        None => report["warnings"] = serde_json::Value::Array(values.collect()),
    }
}

fn write_json_stdout(value: &serde_json::Value) -> Result<(), LpmError> {
    let stdout = std::io::stdout();
    let mut stdout = stdout.lock();
    serde_json::to_writer_pretty(&mut stdout, value).map_err(|error| {
        crate::output::json_output_error(error, "failed to serialize add output")
    })?;
    use std::io::Write as _;
    stdout.write_all(b"\n").map_err(LpmError::Io)
}

/// Add source files from one or more packages or shadcn registries into your project.
///
/// Always does source delivery: download, extract, copy files.
/// For managed dependency installation, use `lpm install` instead.
#[allow(clippy::too_many_arguments)]
pub async fn run(
    client: &RegistryClient,
    project_dir: &Path,
    package_specs: &[String],
    target_path: Option<&Path>,
    yes: bool,
    json_output: bool,
    force: bool,
    dry_run: bool,
    no_install_deps: bool,
    skills: crate::lpm_skills_config::LpmSkillsPreference,
    no_engine_strict: bool,
    source_origin: AddSourceOrigin,
    allow_registry_env: &[String],
    alias_override: Option<&str>,
    swift_target: Option<&str>,
    update_options: AddUpdateOptions,
) -> Result<(), LpmError> {
    let owned_update_specs: Vec<String>;
    let owned_update_origins: Vec<AddSourceOrigin>;
    let (package_specs, spec_origins): (&[String], Option<&[AddSourceOrigin]>) =
        if package_specs.is_empty() && update_options.enabled {
            let (state, _) = crate::added_sources_state::load_state_with_snapshot(project_dir)?;
            let mut specs: Vec<String> = Vec::new();
            let mut origins: Vec<AddSourceOrigin> = Vec::new();
            let mut seen_specs = std::collections::HashSet::new();
            for (key, record) in state.packages {
                if record.transitive {
                    continue;
                }
                // Skip partially-removed tombstone records whose version was cleared during `lpm remove`.
                if record.version.is_none() {
                    continue;
                }
                if let Some(origin) = record.source.as_ref().filter(|s| s.kind == "shadcn") {
                    if source_origin == AddSourceOrigin::Npm {
                        continue;
                    }
                    let spec = if let Some(item) = key.strip_prefix("@shadcn/") {
                        format!("shadcn:{item}")
                    } else if key.starts_with('@') {
                        format!("shadcn:{key}")
                    } else {
                        // Direct URLs in committed `lpm-sources.json` must be HTTPS-only
                        // and never grant loopback HTTP bypass or inject non-URL targets.
                        shadcn::resolver::validate_tracked_direct_url(&key, &origin.url)?;
                        if let Some((_, frag)) = key.split_once('#') {
                            format!("{}#{frag}", origin.url)
                        } else {
                            origin.url.clone()
                        }
                    };
                    if seen_specs.insert((spec.clone(), AddSourceOrigin::Shadcn)) {
                        specs.push(spec);
                        origins.push(AddSourceOrigin::Shadcn);
                    }
                } else {
                    if source_origin == AddSourceOrigin::Shadcn {
                        continue;
                    }
                    if record.files.is_empty() {
                        continue;
                    }
                    let native_origin = if key.to_ascii_lowercase().starts_with("@lpm.dev/") {
                        AddSourceOrigin::Auto
                    } else {
                        AddSourceOrigin::Npm
                    };
                    if seen_specs.insert((key.clone(), native_origin)) {
                        specs.push(key);
                        origins.push(native_origin);
                    }
                }
            }
            if specs.is_empty() {
                return Err(LpmError::SourcePackage(
                    "no tracked source packages found in lpm-sources.json to update".to_string(),
                ));
            }
            owned_update_specs = specs;
            owned_update_origins = origins;
            (&owned_update_specs, Some(&owned_update_origins))
        } else if package_specs.is_empty() {
            return Err(LpmError::Usage {
                kind: lpm_common::UsageKind::MissingRequiredArgument,
                message: "expected at least one package to add".to_string(),
            });
        } else {
            (package_specs, None)
        };
    let parsed_allow_env: Vec<shadcn::AllowRegistryEnv> = allow_registry_env
        .iter()
        .map(|raw| shadcn::AllowRegistryEnv::parse(raw))
        .collect::<Result<Vec<_>, _>>()?;

    #[cfg(windows)]
    let canonical_project = project_dir.canonicalize().map_err(LpmError::Io)?;
    #[cfg(windows)]
    let project_dir = canonical_project.as_path();

    // Disambiguate every CLI target upfront using `components.json` and `.npmrc`.
    let route_table_for_disambiguation = RouteTable::from_env_and_filesystem(project_dir)?;
    let (lenient_components, lenient_components_warning) =
        slots::load_components_json_for_paths(project_dir);
    let components_load_error = lenient_components
        .is_none()
        .then_some(lenient_components_warning.as_deref())
        .flatten();
    let show_shadcn_hint = source_origin != AddSourceOrigin::Npm;

    enum DisambiguatedSpec {
        Native(String),
        Shadcn(shadcn::ShadcnTarget),
    }

    let mut disambiguated = Vec::with_capacity(package_specs.len());
    let mut seen_names = HashSet::with_capacity(package_specs.len());
    let mut has_shadcn = false;
    for (idx, spec) in package_specs.iter().enumerate() {
        let item_origin = spec_origins.map_or(source_origin, |origins| origins[idx]);
        let (target, _, _) = resolve_command_line_target(
            spec,
            item_origin,
            lenient_components.as_ref(),
            components_load_error,
            Some(&route_table_for_disambiguation),
        )?;
        let dedup_key = match &target {
            AddTarget::Shadcn(shadcn_target) => shadcn_target.cli_dedup_key(),
            AddTarget::Lpm(_) | AddTarget::Npm { .. } => target.json_name(),
        };
        if !seen_names.insert(dedup_key) {
            return Err(LpmError::Usage {
                kind: lpm_common::UsageKind::InvalidValue,
                message: format!(
                    "duplicate package '{}' in `lpm add` arguments; pass each package once",
                    lpm_common::sanitize_terminal_inline(&target.json_name())
                ),
            });
        }
        match target {
            AddTarget::Shadcn(shadcn_target) => {
                has_shadcn = true;
                disambiguated.push(DisambiguatedSpec::Shadcn(shadcn_target));
            }
            AddTarget::Lpm(_) | AddTarget::Npm { .. } => {
                disambiguated.push(DisambiguatedSpec::Native(spec.to_string()));
            }
        }
    }

    if has_shadcn {
        // Run pre-network recovery, release-transaction, and engine guards
        // BEFORE making any outbound registry requests or prompting for env trust.
        let workspace_root = lpm_workspace::find_workspace_root(project_dir)
            .map_err(|error| LpmError::Workspace(format!("workspace discovery failed: {error}")))?;
        let recovery_root = workspace_root.as_deref().unwrap_or(project_dir);
        if dry_run {
            if crate::install_recovery::pending(recovery_root)
                || crate::install_recovery::pending(project_dir)
            {
                return Err(LpmError::SourcePackage("source preview requires completed recovery; run lpm add without --dry-run or lpm remove to recover first".into()));
            }
            crate::release_plan::ensure_no_pending_release_transaction(recovery_root)?;
        } else {
            crate::release_plan::ensure_no_pending_release_transaction(recovery_root)?;
            crate::engine_check::enforce(project_dir, no_engine_strict, json_output)?;
        }

        // Strictly validate `components.json` when shadcn targets are present so
        // syntax or schema errors fail clearly, and share one immutable
        // `ProjectAddContext` across resolution, preview, and delivery.
        let strict_components = slots::load_components_json(project_dir)?;
        let project_ctx =
            ProjectAddContext::load_with_components(project_dir, skills, strict_components, None)?;
        let shadcn_targets: Vec<shadcn::ShadcnTarget> = disambiguated
            .iter()
            .filter_map(|item| match item {
                DisambiguatedSpec::Shadcn(t) => Some(t.clone()),
                DisambiguatedSpec::Native(_) => None,
            })
            .collect();
        let native_specs: Vec<String> = disambiguated
            .iter()
            .filter_map(|item| match item {
                DisambiguatedSpec::Native(s) => Some(s.clone()),
                DisambiguatedSpec::Shadcn(_) => None,
            })
            .collect();

        // Typosquat-check any native targets before network/disk mutations, and
        // re-check duplicates after typosquat review.
        let mut reviewed_native_specs = Vec::with_capacity(native_specs.len());
        let mut reviewed_native_keys = HashSet::with_capacity(native_specs.len());
        if !native_specs.is_empty() {
            let mut req_parts = Vec::with_capacity(native_specs.len());
            let mut query_parts = Vec::with_capacity(native_specs.len());
            for spec in &native_specs {
                let (requested, _) = split_inline_configuration(spec)?;
                let _ = parse_add_target(requested)?;
                req_parts.push(requested.to_string());
                query_parts.push(spec.split_once('?').map(|(_, q)| q.to_string()));
            }
            let guarded = crate::typosquat_guard::guard_explicit_package_specs(
                project_dir,
                &req_parts,
                &[project_dir.to_path_buf()],
                yes || dry_run,
                json_output,
            )?;
            for (reviewed, query) in guarded.specs.into_iter().zip(query_parts) {
                let (reviewed_target, _) = parse_add_target(&reviewed)?;
                let canonical_name = reviewed_target.json_name();
                if !reviewed_native_keys.insert(canonical_name.clone()) {
                    return Err(LpmError::Usage {
                        kind: lpm_common::UsageKind::InvalidValue,
                        message: format!(
                            "duplicate package '{}' in `lpm add` arguments after typosquat review; pass each package once",
                            lpm_common::sanitize_terminal_inline(&canonical_name)
                        ),
                    });
                }
                reviewed_native_specs.push(match query {
                    Some(q) => format!("{reviewed}?{q}"),
                    None => reviewed,
                });
            }
        }

        let is_tty = std::io::IsTerminal::is_terminal(&std::io::stdin())
            && std::io::IsTerminal::is_terminal(&std::io::stderr());
        let allowed_lpm_origins = shadcn::configured_lpm_origins(client.base_url());
        let mut trust = shadcn::RegistryEnvTrust::load(
            project_dir,
            &parsed_allow_env,
            allowed_lpm_origins,
            yes,
            json_output,
            is_tty,
            dry_run,
        )?;
        let graph = shadcn::resolve_shadcn_graph_with_style(
            &shadcn_targets,
            project_ctx.components_json.as_ref(),
            Some(&project_ctx.effective_official_style),
            &mut trust,
        )
        .await?;

        // Reject mixed npm/lpm + shadcn batches where an npm/lpm target shares
        // a state key with any direct or transitive shadcn item in the graph.
        for item in &graph.items {
            if reviewed_native_keys.contains(&item.key) {
                return Err(LpmError::Usage {
                    kind: lpm_common::UsageKind::InvalidValue,
                    message: format!(
                        "package '{}' appears as both an npm/LPM target and a shadcn registry item in the same `lpm add` command",
                        lpm_common::sanitize_terminal_inline(&item.key)
                    ),
                });
            }
        }

        let total_units = graph.items.len() + reviewed_native_specs.len();
        let emit_multi = total_units > 1;

        if dry_run {
            let route_table = RouteTable::from_env_and_filesystem(project_dir)?;
            let firewall_bypass_report =
                std::sync::Arc::new(crate::commands::install::FirewallBypassReport::default());
            let mut previews = Vec::with_capacity(total_units);
            let mut command_warnings = Vec::new();
            let outcome = shadcn::deliver_resolved_shadcn_graph(
                client,
                &route_table,
                project_dir,
                &project_ctx,
                &graph,
                target_path,
                alias_override,
                yes,
                json_output,
                force,
                true,
                no_install_deps,
                skills,
                no_engine_strict,
                false,
                false,
                &firewall_bypass_report,
                update_options,
            )
            .await?;
            command_warnings.extend(outcome.warnings);
            previews.extend(outcome.dry_run_previews);

            let mut swift_traversal = SwiftTraversal::default();
            let mut command_warning_details = Vec::new();
            if let Some(handoff) = outcome.dry_run_handoff {
                swift_traversal.preview.seed_from_shadcn(handoff);
            }
            for spec in &reviewed_native_specs {
                swift_traversal.begin_root_target();
                let outcome = run_locked(
                    client,
                    project_dir,
                    &project_ctx,
                    AddRequest::CommandLine(spec),
                    target_path,
                    yes,
                    json_output,
                    force,
                    true,
                    no_install_deps,
                    skills,
                    no_engine_strict,
                    alias_override,
                    swift_target,
                    &mut swift_traversal,
                    JsonOutputMode::Suppress,
                    false,
                    true,
                    show_shadcn_hint,
                    update_options,
                )
                .await?;
                if let Some(preview) = outcome.dry_run_preview {
                    previews.push(preview);
                }
                if json_output {
                    command_warnings.extend(swift_traversal.take_warnings());
                    command_warning_details.extend(swift_traversal.take_warning_details());
                }
            }
            swift_traversal.preview.ensure_unchanged()?;
            if emit_multi {
                display::print_multi_dry_run(
                    &mut previews,
                    json_output,
                    command_warnings,
                    command_warning_details,
                )?;
            } else {
                display::print_dry_run(
                    &mut previews,
                    json_output,
                    None,
                    None,
                    None,
                    command_warnings,
                    command_warning_details,
                )?;
            }
            return Ok(());
        }

        let item_json_mode = if json_output {
            JsonOutputMode::CollectItem
        } else {
            JsonOutputMode::Suppress
        };
        let batch_result = crate::commands::install::scope_lockfile_libc_verification(
            client,
            json_output,
            crate::commands::install::workspace_lockfile::scope_member_source_delivery(
                project_dir,
                async {
                    crate::engine_check::enforce(project_dir, no_engine_strict, json_output)?;
                    let route_table = RouteTable::from_env_and_filesystem(project_dir)?;
                    if !json_output {
                        for w in route_table.npmrc_warnings() {
                            output::warn(&lpm_common::sanitize_terminal_inline(w));
                        }
                    }
                    if let Some(tagged) = route_table.tls_overrides().strict_ssl.as_ref()
                        && !tagged.value
                        && crate::commands::registry_reads::first_npmrc_security_warning(
                            &crate::commands::registry_reads::strict_ssl_warning_key(
                                &tagged.source,
                                tagged.line,
                            ),
                        )
                    {
                        output::warn(&format!(
                            "strict-ssl=false in {}:{} — TLS certificate verification is \
                             DISABLED for this `lpm add` across ALL registries. This is a \
                             security risk.",
                            lpm_common::sanitize_terminal_inline(&tagged.source),
                            tagged.line
                        ));
                    }
                    for w in route_table.npmrc_security_warnings() {
                        if crate::commands::registry_reads::first_npmrc_security_warning(w) {
                            output::warn(&lpm_common::sanitize_terminal_inline(w));
                        }
                    }
                    let all_shadcn_dep_names: Vec<String> = graph
                        .items
                        .iter()
                        .flat_map(|item| {
                            item.item
                                .dependencies
                                .iter()
                                .chain(item.item.dev_dependencies.iter())
                        })
                        .filter_map(|raw| {
                            crate::save_spec::parse_save_intent(raw.trim())
                                .ok()
                                .map(|(name, _)| name)
                        })
                        .collect();
                    let eager_origins = route_table.effective_registry_origins(
                        &all_shadcn_dep_names,
                        client.base_url(),
                        client.npm_registry_url(),
                    );
                    let owned_client = client
                        .clone_with_config()
                        .with_npmrc_config(route_table.npmrc_config())
                        .with_tls_overrides_for(route_table.tls_overrides(), &eager_origins)?;
                    if !json_output && let Some(line) = owned_client.render_effective_tls_summary()
                    {
                        output::info(&lpm_common::sanitize_terminal_inline(&line));
                    }

                    let firewall_bypass_report = std::sync::Arc::new(
                        crate::commands::install::FirewallBypassReport::default(),
                    );
                    let mut completion = crate::commands::install::InstallCompletion::confirmed();
                    let mut items = Vec::with_capacity(total_units);
                    let mut command_warnings = Vec::new();
                    let mut all_merge_conflicts = Vec::new();
                    let mut any_needs_skill_reconciliation = false;

                    let shadcn_outcome = shadcn::deliver_resolved_shadcn_graph(
                        &owned_client,
                        &route_table,
                        project_dir,
                        &project_ctx,
                        &graph,
                        target_path,
                        alias_override,
                        yes,
                        json_output,
                        force,
                        false,
                        no_install_deps,
                        skills,
                        no_engine_strict,
                        json_output,
                        reviewed_native_specs.is_empty(),
                        &firewall_bypass_report,
                        update_options,
                    )
                    .await?;
                    completion.merge(shadcn_outcome.completion);
                    any_needs_skill_reconciliation |= shadcn_outcome.ran_dependency_install;
                    command_warnings.extend(shadcn_outcome.warnings);
                    all_merge_conflicts.extend(shadcn_outcome.merge_conflicts);
                    items.extend(shadcn_outcome.item_jsons);

                    if completion.is_confirmed() && !reviewed_native_specs.is_empty() {
                        let mut swift_traversal = SwiftTraversal::default();
                        for spec in &reviewed_native_specs {
                            swift_traversal.begin_root_target();
                            let outcome = match run_locked(
                                client,
                                project_dir,
                                &project_ctx,
                                AddRequest::CommandLine(spec),
                                target_path,
                                yes,
                                json_output,
                                force,
                                false,
                                no_install_deps,
                                skills,
                                no_engine_strict,
                                alias_override,
                                swift_target,
                                &mut swift_traversal,
                                item_json_mode,
                                false,
                                true,
                                show_shadcn_hint,
                                update_options,
                            )
                            .await
                            {
                                Ok(outcome) => outcome,
                                Err(error) => {
                                    if !json_output {
                                        output::warn(
                                            "Rolled back earlier targets from this batch.",
                                        );
                                    }
                                    return Err(error);
                                }
                            };
                            completion.merge(outcome.completion);
                            any_needs_skill_reconciliation |= outcome.needs_skill_reconciliation;
                            all_merge_conflicts.extend(outcome.merge_conflicts);
                            if let Some(item_value) = outcome.item_json {
                                items.push(item_value);
                            }
                            if !completion.is_confirmed() {
                                break;
                            }
                        }
                    }

                    Ok::<_, LpmError>((
                        completion,
                        items,
                        any_needs_skill_reconciliation,
                        command_warnings,
                        all_merge_conflicts,
                    ))
                },
            ),
        )
        .await?;
        merge::prune_unreferenced_bases_from_disk(project_dir);

        let (
            completion,
            mut items,
            any_needs_skill_reconciliation,
            mut command_warnings,
            all_merge_conflicts,
        ) = batch_result;
        let dependency_skills = (any_needs_skill_reconciliation
            && !crate::commands::install::dependency_skills_deferred())
        .then(|| {
            crate::commands::install_host::reconcile_dependency_skills(
                project_dir,
                skills,
                crate::commands::install::InstallOmitPolicy::default(),
                false,
            )
        });
        if json_output && let Some(reconciled) = &dependency_skills {
            command_warnings.extend(reconciled.warnings.iter().cloned());
        } else if !json_output && let Some(reconciled) = &dependency_skills {
            crate::dependency_skills::print_report(reconciled);
        }

        completion.into_result(lpm_common::PoolAttributionRetry::ProjectInstall)?;

        if json_output {
            let conflict_errors: Vec<String> = if all_merge_conflicts.is_empty() {
                Vec::new()
            } else {
                vec![format!(
                    "3-way merge left conflict markers in: {}",
                    all_merge_conflicts.join(", ")
                )]
            };
            if !emit_multi && items.len() == 1 {
                let mut single = items.pop().expect("checked len == 1");
                if !conflict_errors.is_empty() {
                    single["success"] = serde_json::Value::Bool(false);
                    single["error"] = serde_json::json!(conflict_errors[0]);
                    single["error_code"] = serde_json::json!("merge_conflict");
                    single["errors"] = serde_json::json!(conflict_errors);
                }
                if let Some(reconciled) = dependency_skills
                    .as_ref()
                    .filter(|r| !r.is_quiet() || r.unchanged > 0)
                {
                    single["dependency_skills"] = crate::dependency_skills::report_json(reconciled);
                }
                if !command_warnings.is_empty()
                    && let Some(existing_warnings) = single
                        .get_mut("warnings")
                        .and_then(serde_json::Value::as_array_mut)
                {
                    for warning in &command_warnings {
                        let val = serde_json::Value::String(warning.clone());
                        if !existing_warnings.contains(&val) {
                            existing_warnings.push(val);
                        }
                    }
                }
                crate::commands::install::attach_lockfile_libc_report(&mut single);
                crate::oidc::attach_spent_by_the_firewall_warning(&mut single);
                attach_security_warnings(&mut single);
                write_json_stdout(&single)?;
            } else {
                let total_files_copied: usize = items
                    .iter()
                    .filter_map(|v| v.get("files_copied").and_then(serde_json::Value::as_u64))
                    .map(|n| n as usize)
                    .sum();
                let total_files_skipped: usize = items
                    .iter()
                    .filter_map(|v| v.get("files_skipped").and_then(serde_json::Value::as_u64))
                    .map(|n| n as usize)
                    .sum();
                let total_dependencies_installed: usize = items
                    .iter()
                    .filter_map(|v| {
                        v.get("dependencies_installed")
                            .and_then(serde_json::Value::as_u64)
                    })
                    .map(|n| n as usize)
                    .sum();
                let envelope = MultiAddJsonOutput {
                    success: conflict_errors.is_empty(),
                    items: &items,
                    total_files_copied,
                    total_files_skipped,
                    total_dependencies_installed,
                    dependency_skills: dependency_skills
                        .as_ref()
                        .filter(|reconciled| !reconciled.is_quiet() || reconciled.unchanged > 0)
                        .map(crate::dependency_skills::report_json),
                    warnings: &command_warnings,
                    errors: &conflict_errors,
                };
                let mut output = serde_json::to_value(&envelope).map_err(|error| {
                    crate::output::json_output_error(error, "failed to serialize add output")
                })?;
                if !conflict_errors.is_empty() {
                    output["error"] = serde_json::json!(conflict_errors[0]);
                    output["error_code"] = serde_json::json!("merge_conflict");
                }
                crate::commands::install::attach_lockfile_libc_report(&mut output);
                crate::oidc::attach_spent_by_the_firewall_warning(&mut output);
                attach_security_warnings(&mut output);
                write_json_stdout(&output)?;
            }
            if !all_merge_conflicts.is_empty() {
                return Err(LpmError::ExitCode(1));
            }
            return Ok(());
        }
        if !all_merge_conflicts.is_empty() {
            return Err(LpmError::SourcePackage(format!(
                "3-way merge left conflict markers in: {}; resolve the conflicts before committing",
                all_merge_conflicts.join(", ")
            )));
        }
        return Ok(());
    }

    let multi = package_specs.len() > 1;
    let mut reviewed_multi_specs: Vec<String> = Vec::new();
    if multi {
        // Validate syntax, reject duplicate targets, and run typosquat review
        // for every requested target before mutating disk.
        let mut seen_names = HashSet::with_capacity(package_specs.len());
        let mut requested_parts = Vec::with_capacity(package_specs.len());
        let mut query_parts = Vec::with_capacity(package_specs.len());
        for spec in package_specs {
            let (requested, _) = split_inline_configuration(spec)?;
            let (target, _) = parse_add_target(requested)?;
            let canonical_name = target.json_name();
            if !seen_names.insert(canonical_name.clone()) {
                return Err(LpmError::Usage {
                    kind: lpm_common::UsageKind::InvalidValue,
                    message: format!(
                        "duplicate package '{}' in `lpm add` arguments; pass each package once",
                        lpm_common::sanitize_terminal_inline(&canonical_name)
                    ),
                });
            }
            requested_parts.push(requested.to_string());
            query_parts.push(spec.split_once('?').map(|(_, q)| q.to_string()));
        }
        let guarded = crate::typosquat_guard::guard_explicit_package_specs(
            project_dir,
            &requested_parts,
            &[project_dir.to_path_buf()],
            yes || dry_run,
            json_output,
        )?;
        let mut reviewed_seen_names = HashSet::with_capacity(guarded.specs.len());
        for (reviewed, query) in guarded.specs.into_iter().zip(query_parts) {
            let (reviewed_target, _) = parse_add_target(&reviewed)?;
            let canonical_name = reviewed_target.json_name();
            if !reviewed_seen_names.insert(canonical_name.clone()) {
                return Err(LpmError::Usage {
                    kind: lpm_common::UsageKind::InvalidValue,
                    message: format!(
                        "duplicate package '{}' in `lpm add` arguments after typosquat review; pass each package once",
                        lpm_common::sanitize_terminal_inline(&canonical_name)
                    ),
                });
            }
            reviewed_multi_specs.push(match query {
                Some(q) => format!("{reviewed}?{q}"),
                None => reviewed,
            });
        }
    }

    if dry_run {
        let workspace_root = lpm_workspace::find_workspace_root(project_dir)
            .map_err(|error| LpmError::Workspace(format!("workspace discovery failed: {error}")))?;
        let root = workspace_root.as_deref().unwrap_or(project_dir);
        if crate::install_recovery::pending(root) || crate::install_recovery::pending(project_dir) {
            return Err(LpmError::SourcePackage("source preview requires completed recovery; run lpm add without --dry-run or lpm remove to recover first".into()));
        }
        crate::release_plan::ensure_no_pending_release_transaction(root)?;

        let project_ctx = ProjectAddContext::load(project_dir, skills)?;
        let mut command_warnings: Vec<String> = Vec::new();
        if let Some(warning) = &project_ctx.components_json_warning {
            if !json_output {
                output::warn(&lpm_common::sanitize_terminal_inline(warning));
            } else {
                command_warnings.push(warning.clone());
            }
        }

        if !multi {
            let mut swift_traversal = SwiftTraversal::default();
            for warning in command_warnings {
                swift_traversal.push_warning(warning);
            }
            let outcome = run_locked(
                client,
                project_dir,
                &project_ctx,
                AddRequest::CommandLine(&package_specs[0]),
                target_path,
                yes,
                json_output,
                force,
                true,
                no_install_deps,
                skills,
                no_engine_strict,
                alias_override,
                swift_target,
                &mut swift_traversal,
                JsonOutputMode::Suppress,
                true,
                false,
                show_shadcn_hint,
                update_options,
            )
            .await?;
            return outcome
                .completion
                .into_result(lpm_common::PoolAttributionRetry::ProjectInstall);
        }

        let mut swift_traversal = SwiftTraversal::default();
        let mut command_warning_details = Vec::new();
        let mut root_previews = Vec::with_capacity(reviewed_multi_specs.len());
        for spec in &reviewed_multi_specs {
            swift_traversal.begin_root_target();
            let outcome = run_locked(
                client,
                project_dir,
                &project_ctx,
                AddRequest::CommandLine(spec),
                target_path,
                yes,
                json_output,
                force,
                true,
                no_install_deps,
                skills,
                no_engine_strict,
                alias_override,
                swift_target,
                &mut swift_traversal,
                JsonOutputMode::Suppress,
                false,
                true,
                show_shadcn_hint,
                update_options,
            )
            .await?;
            if let Some(preview) = outcome.dry_run_preview {
                root_previews.push(preview);
            }
            if json_output {
                command_warnings.extend(swift_traversal.take_warnings());
                command_warning_details.extend(swift_traversal.take_warning_details());
            }
        }
        swift_traversal.preview.ensure_unchanged()?;
        display::print_multi_dry_run(
            &mut root_previews,
            json_output,
            command_warnings,
            command_warning_details,
        )?;
        return Ok(());
    }

    if !multi {
        let json_mode = if json_output {
            JsonOutputMode::CollectItem
        } else {
            JsonOutputMode::Suppress
        };
        let outcome = crate::commands::install::scope_lockfile_libc_verification(
            client,
            json_output,
            crate::commands::install::workspace_lockfile::scope_member_source_delivery(
                project_dir,
                async {
                    crate::engine_check::enforce(project_dir, no_engine_strict, json_output)?;
                    let project_ctx = ProjectAddContext::load(project_dir, skills)?;
                    let mut swift_traversal = SwiftTraversal::default();
                    if let Some(warning) = &project_ctx.components_json_warning {
                        if !json_output {
                            output::warn(&lpm_common::sanitize_terminal_inline(warning));
                        } else {
                            swift_traversal.push_warning(warning.clone());
                        }
                    }
                    run_locked(
                        client,
                        project_dir,
                        &project_ctx,
                        AddRequest::CommandLine(&package_specs[0]),
                        target_path,
                        yes,
                        json_output,
                        force,
                        false,
                        no_install_deps,
                        skills,
                        no_engine_strict,
                        alias_override,
                        swift_target,
                        &mut swift_traversal,
                        json_mode,
                        true,
                        false,
                        show_shadcn_hint,
                        update_options,
                    )
                    .await
                },
            ),
        )
        .await?;
        merge::prune_unreferenced_bases_from_disk(project_dir);
        outcome
            .completion
            .into_result(lpm_common::PoolAttributionRetry::ProjectInstall)?;
        if let Some(mut output) = outcome.item_json {
            if !outcome.merge_conflicts.is_empty() {
                let msg = format!(
                    "3-way merge left conflict markers in: {}",
                    outcome.merge_conflicts.join(", ")
                );
                output["success"] = serde_json::Value::Bool(false);
                output["error"] = serde_json::json!(msg);
                output["error_code"] = serde_json::json!("merge_conflict");
                output["errors"] = serde_json::json!([msg]);
            }
            crate::commands::install::attach_lockfile_libc_report(&mut output);
            crate::oidc::attach_spent_by_the_firewall_warning(&mut output);
            attach_security_warnings(&mut output);
            write_json_stdout(&output)?;
            if !outcome.merge_conflicts.is_empty() {
                return Err(LpmError::ExitCode(1));
            }
        } else if !outcome.merge_conflicts.is_empty() {
            return Err(LpmError::SourcePackage(format!(
                "3-way merge left conflict markers in: {}; resolve the conflicts before committing",
                outcome.merge_conflicts.join(", ")
            )));
        }
        return Ok(());
    }

    // Multi-target real run: hold one source-delivery scope for the batch so
    // project context loads under the lock, both standalone and workspace
    // batches commit or roll back atomically via LIFO staged transactions, and
    // JSON output waits until every transaction and skill reconciliation succeeds.
    let item_json_mode = if json_output {
        JsonOutputMode::CollectItem
    } else {
        JsonOutputMode::Suppress
    };
    let batch_result = crate::commands::install::scope_lockfile_libc_verification(
        client,
        json_output,
        crate::commands::install::workspace_lockfile::scope_member_source_delivery(
            project_dir,
            async {
                crate::engine_check::enforce(project_dir, no_engine_strict, json_output)?;
                let project_ctx = ProjectAddContext::load(project_dir, skills)?;
                let mut command_warnings: Vec<String> = Vec::new();
                if let Some(warning) = &project_ctx.components_json_warning {
                    if !json_output {
                        output::warn(&lpm_common::sanitize_terminal_inline(warning));
                    } else {
                        command_warnings.push(warning.clone());
                    }
                }
                let mut swift_traversal = SwiftTraversal::default();
                let mut completion = crate::commands::install::InstallCompletion::confirmed();
                let mut items: Vec<serde_json::Value> =
                    Vec::with_capacity(reviewed_multi_specs.len());
                let mut all_merge_conflicts = Vec::new();
                let mut any_needs_skill_reconciliation = false;

                for (idx, spec) in reviewed_multi_specs.iter().enumerate() {
                    swift_traversal.begin_root_target();
                    let outcome = match run_locked(
                        client,
                        project_dir,
                        &project_ctx,
                        AddRequest::CommandLine(spec),
                        target_path,
                        yes,
                        json_output,
                        force,
                        false,
                        no_install_deps,
                        skills,
                        no_engine_strict,
                        alias_override,
                        swift_target,
                        &mut swift_traversal,
                        item_json_mode,
                        false,
                        true,
                        show_shadcn_hint,
                        update_options,
                    )
                    .await
                    {
                        Ok(outcome) => outcome,
                        Err(error) => {
                            if idx > 0 && !json_output {
                                output::warn("Rolled back earlier targets from this batch.");
                            }
                            return Err(error);
                        }
                    };
                    completion.merge(outcome.completion);
                    any_needs_skill_reconciliation |= outcome.needs_skill_reconciliation;
                    all_merge_conflicts.extend(outcome.merge_conflicts);
                    if let Some(item_value) = outcome.item_json {
                        items.push(item_value);
                    }
                    if !completion.is_confirmed() {
                        break;
                    }
                }
                Ok::<_, LpmError>((
                    completion,
                    items,
                    any_needs_skill_reconciliation,
                    command_warnings,
                    all_merge_conflicts,
                ))
            },
        ),
    )
    .await?;
    merge::prune_unreferenced_bases_from_disk(project_dir);

    let (
        completion,
        items,
        any_needs_skill_reconciliation,
        mut command_warnings,
        all_merge_conflicts,
    ) = batch_result;
    let dependency_skills = (any_needs_skill_reconciliation
        && !crate::commands::install::dependency_skills_deferred())
    .then(|| {
        crate::commands::install_host::reconcile_dependency_skills(
            project_dir,
            skills,
            crate::commands::install::InstallOmitPolicy::default(),
            false,
        )
    });
    if json_output && let Some(reconciled) = &dependency_skills {
        command_warnings.extend(reconciled.warnings.iter().cloned());
    } else if !json_output && let Some(reconciled) = &dependency_skills {
        crate::dependency_skills::print_report(reconciled);
    }

    completion.into_result(lpm_common::PoolAttributionRetry::ProjectInstall)?;

    if json_output {
        let conflict_errors: Vec<String> = if all_merge_conflicts.is_empty() {
            Vec::new()
        } else {
            vec![format!(
                "3-way merge left conflict markers in: {}",
                all_merge_conflicts.join(", ")
            )]
        };
        let total_files_copied: usize = items
            .iter()
            .filter_map(|v| v.get("files_copied").and_then(serde_json::Value::as_u64))
            .map(|n| n as usize)
            .sum();
        let total_files_skipped: usize = items
            .iter()
            .filter_map(|v| v.get("files_skipped").and_then(serde_json::Value::as_u64))
            .map(|n| n as usize)
            .sum();
        let total_dependencies_installed: usize = items
            .iter()
            .filter_map(|v| {
                v.get("dependencies_installed")
                    .and_then(serde_json::Value::as_u64)
            })
            .map(|n| n as usize)
            .sum();
        let envelope = MultiAddJsonOutput {
            success: conflict_errors.is_empty(),
            items: &items,
            total_files_copied,
            total_files_skipped,
            total_dependencies_installed,
            dependency_skills: dependency_skills
                .as_ref()
                .filter(|reconciled| !reconciled.is_quiet() || reconciled.unchanged > 0)
                .map(crate::dependency_skills::report_json),
            warnings: &command_warnings,
            errors: &conflict_errors,
        };
        let mut output = serde_json::to_value(&envelope).map_err(|error| {
            crate::output::json_output_error(error, "failed to serialize add output")
        })?;
        if !conflict_errors.is_empty() {
            output["error"] = serde_json::json!(conflict_errors[0]);
            output["error_code"] = serde_json::json!("merge_conflict");
        }
        crate::commands::install::attach_lockfile_libc_report(&mut output);
        crate::oidc::attach_spent_by_the_firewall_warning(&mut output);
        attach_security_warnings(&mut output);
        write_json_stdout(&output)?;
        if !all_merge_conflicts.is_empty() {
            return Err(LpmError::ExitCode(1));
        }
    } else if !all_merge_conflicts.is_empty() {
        return Err(LpmError::SourcePackage(format!(
            "3-way merge left conflict markers in: {}; resolve the conflicts before committing",
            all_merge_conflicts.join(", ")
        )));
    }

    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "the locked command keeps its complete CLI and registry context explicit"
)]
async fn run_locked(
    client: &RegistryClient,
    project_dir: &Path,
    project_ctx: &ProjectAddContext,
    request: AddRequest<'_>,
    target_path: Option<&Path>,
    yes: bool,
    json_output: bool,
    force: bool,
    dry_run: bool,
    no_install_deps: bool,
    skills: crate::lpm_skills_config::LpmSkillsPreference,
    no_engine_strict: bool,
    alias_override: Option<&str>,
    swift_target: Option<&str>,
    swift_traversal: &mut SwiftTraversal,
    json_mode: JsonOutputMode,
    emit_output: bool,
    skip_typosquat_review: bool,
    show_shadcn_hint: bool,
    update_options: AddUpdateOptions,
) -> Result<RunLockedOutcome, LpmError> {
    let add_started = std::time::Instant::now();
    let no_skills = project_ctx.no_skills;
    let is_tty = std::io::IsTerminal::is_terminal(&std::io::stdin())
        && std::io::IsTerminal::is_terminal(&std::io::stderr());
    let review = |spec: &str| -> Result<String, LpmError> {
        if skip_typosquat_review {
            return Ok(spec.to_string());
        }
        crate::typosquat_guard::guard_explicit_package_specs(
            project_dir,
            &[spec.to_string()],
            &[project_dir.to_path_buf()],
            yes || dry_run,
            json_output,
        )?
        .specs
        .into_iter()
        .next()
        .ok_or_else(|| LpmError::Internal("typosquat guard returned no package".into()))
    };

    // `@lpm.dev/owner.name` → AddTarget::Lpm(PackageName); everything else
    // → AddTarget::Npm { spec } verbatim. No dotted-name auto-prepend.
    let (target, version_spec, inline_ops) = match request {
        AddRequest::CommandLine(argument) => {
            let (requested, inline_ops) = split_inline_configuration(argument)?;
            let _ = parse_add_target(requested)?;
            let (target, version_spec) = parse_add_target(&review(requested)?)?;
            (target, version_spec, inline_ops)
        }
        AddRequest::SwiftDependency { name, range } => (
            add_target_for_name(review(name)?)?,
            Some(range.to_string()),
            lpm_source_config::InlineConfig::new(),
        ),
    };

    // `.npmrc` setup before any network call.
    //
    // Build the RouteTable BEFORE any network call so:
    // - fatal `${MISSING_VAR}` errors abort early (npm parity);
    // - advisory warnings surface in non-JSON mode;
    // - the `strict-ssl=false` security warning escapes `--json` (stderr);
    // - TLS overrides (`cafile=`, `strict-ssl=false`) take effect on the
    //   metadata + tarball fetches via `with_tls_overrides`.
    let route_table = RouteTable::from_env_and_filesystem_with_lpm_registry(
        project_dir,
        Some(client.base_url()),
    )?;
    if !json_output {
        for w in route_table.npmrc_warnings() {
            output::warn(&lpm_common::sanitize_terminal_inline(w));
        }
    }
    // strict-ssl=false is a security signal; emit unconditionally on stderr.
    if let Some(tagged) = route_table.tls_overrides().strict_ssl.as_ref()
        && !tagged.value
        && crate::commands::registry_reads::first_npmrc_security_warning(
            &crate::commands::registry_reads::strict_ssl_warning_key(&tagged.source, tagged.line),
        )
    {
        output::warn(&format!(
            "strict-ssl=false in {}:{} — TLS certificate verification is \
             DISABLED for this `lpm add` across ALL registries. This is a \
             security risk.",
            lpm_common::sanitize_terminal_inline(&tagged.source),
            tagged.line
        ));
    }
    // Project-local `.npmrc` refusals are surfaced even in JSON mode.
    for w in route_table.npmrc_security_warnings() {
        if crate::commands::registry_reads::first_npmrc_security_warning(w) {
            output::warn(&lpm_common::sanitize_terminal_inline(w));
        }
    }
    // Request-aware eager-build: `lpm add <spec>`'s
    // top-level request is exactly `{spec}`. The fetch site below
    // (`get_npm_metadata_routed(spec, …)`) and version resolution
    // (`resolve_version_spec(version_spec)`) both operate on the
    // raw `target` and `version_spec` strings — npm aliases like
    // `lpm add foo@npm:react@18` are NOT currently supported by
    // those paths (they'd route + fetch as `foo`, not `react`). So
    // the eager-set inputs mirror actual fetch behavior: the local
    // target name, no alias unwrapping. If alias support lands for
    // `lpm add` later, the alias-target unwrap should be applied
    // here AND in the fetch + resolve paths in lockstep.
    let top_level_specs: Vec<String> = vec![target.display()];
    let eager_origins = route_table.effective_registry_origins(
        &top_level_specs,
        client.base_url(),
        client.npm_registry_url(),
    );
    let owned_client = client
        .clone_with_config()
        .with_npmrc_config(route_table.npmrc_config())
        .with_tls_overrides_for(route_table.tls_overrides(), &eager_origins)?;
    let client = &owned_client;
    // Install-start summary of effective TLS overrides.
    if !json_output && let Some(line) = client.render_effective_tls_summary() {
        output::info(&lpm_common::sanitize_terminal_inline(&line));
    }

    if let Ok((existing_state, _)) =
        crate::added_sources_state::load_state_with_snapshot(project_dir)
        && let Some(existing) = existing_state.package(&target.json_name())
        && existing.source.is_some()
    {
        return Err(LpmError::SourcePackage(format!(
            "'{}' is already tracked as a shadcn registry item; run `lpm remove {}` before adding an npm/LPM package under the same name",
            lpm_common::sanitize_terminal_inline(&target.json_name()),
            lpm_common::sanitize_terminal_inline(&target.json_name()),
        )));
    }

    // Routed metadata fetch.
    // - AddTarget::Lpm → lpm.dev metadata API (LpmWorker route, forced
    //   by `@lpm.dev/` prefix in `RouteTable::route_for_package`).
    // - AddTarget::Npm → routed npm metadata via .npmrc / NpmDirect /
    //   LpmWorker per the route table.
    let mut metadata = match &target {
        AddTarget::Lpm(pkg) => client.get_package_metadata(pkg).await?,
        AddTarget::Npm { spec } => {
            let route = route_table.route_for_package(spec);
            match client.get_npm_metadata_routed(spec, route).await {
                Ok(meta) => meta,
                Err(error)
                    if show_shadcn_hint
                        && error.is_not_found()
                        && project_ctx.components_json.is_some()
                        && !spec.contains('/') =>
                {
                    let hint = format!(
                        "Looking for the shadcn component? Run `lpm add shadcn:{}`.",
                        lpm_common::sanitize_terminal_inline(spec)
                    );
                    let (error, unreported) = error.with_note(hint);
                    if let Some(note) = unreported
                        && !json_output
                    {
                        output::info(&note);
                    }
                    return Err(error);
                }
                Err(error) => return Err(error),
            }
        }
        AddTarget::Shadcn(_) => {
            return Err(LpmError::Internal(
                "shadcn targets are dispatched before native tarball resolution".into(),
            ));
        }
    };

    // Version-spec resolution covers dist-tags + semver ranges
    // such as `react@beta` and `lodash@^4`.
    let resolver_policy = crate::release_age_selection::resolver_policy_for_project(
        project_dir,
        None,
        false,
        json_output,
    )?;
    if let Some(requested) = &version_spec
        && metadata.resolve_version_spec(requested).is_err()
    {
        metadata = match &target {
            AddTarget::Lpm(package) => {
                client
                    .refetch_package_metadata_after_missing_version(package)
                    .await?
            }
            AddTarget::Npm { spec } => {
                let route = route_table.route_for_package(spec);
                client.invalidate_routed_metadata_cache(&route, spec, None);
                client.get_npm_metadata_routed(spec, route).await?
            }
            AddTarget::Shadcn(_) => {
                return Err(LpmError::Internal(
                    "shadcn targets are dispatched before native tarball resolution".into(),
                ));
            }
        };
    }
    if let AddTarget::Npm { spec } = &target
        && resolver_policy.has_time_cutoff()
    {
        let route = route_table.route_for_package(spec);
        crate::release_age_selection::hydrate_release_times_if_needed(
            client,
            &mut metadata,
            &resolver_policy,
            crate::release_age_selection::ReleaseTimeMetadataSource::Routed(&route),
        )
        .await?;
    }
    let version = if let Some(v) = &version_spec {
        crate::release_age_selection::resolve_version_spec_with_policy(
            &metadata,
            v,
            &resolver_policy,
        )?
    } else {
        crate::release_age_selection::latest_allowed_version_or_policy_error(
            &metadata,
            &resolver_policy,
        )?
    };
    match request {
        AddRequest::CommandLine(_) => {
            swift_traversal.record_explicit_resolution(&target.json_name(), &version)?;
        }
        AddRequest::SwiftDependency { .. } => {
            if !swift_traversal.record_swift_dependency(&target.json_name(), &version)? {
                return Ok(RunLockedOutcome {
                    completion: crate::commands::install::InstallCompletion::confirmed(),
                    item_json: None,
                    dry_run_preview: None,
                    needs_skill_reconciliation: false,
                    merge_conflicts: Vec::new(),
                });
            }
        }
    }

    let ver_meta = metadata
        .version(&version)
        .cloned()
        .ok_or_else(|| {
            let name = target.json_name();
            LpmError::NotFound(format!(
                "version {version} not found for {name}. Run `lpm info {name}` to see its published versions."
            ))
        })?;
    let integrity = ver_meta.integrity_or_shasum().ok_or_else(|| {
        LpmError::Registry(format!(
            "refusing to install {}@{version}: registry metadata has no integrity or shasum",
            target.display()
        ))
    })?;
    let target_route_name = target.route_name();
    let firewall_packages = match &target {
        AddTarget::Npm { .. }
            if registry_materialization_route_is_public_npm(
                &route_table,
                client,
                &target_route_name,
            ) =>
        {
            vec![NpmFirewallMaterializationPackage::new(
                &metadata.name,
                &version,
                Some(integrity.as_ref()),
                metadata.time.get(&version).map(String::as_str),
            )]
        }
        AddTarget::Npm { .. } | AddTarget::Lpm(_) | AddTarget::Shadcn(_) => Vec::new(),
    };
    let firewall_preflight = prepare_npm_firewall_materialization_preflight(
        project_dir,
        &firewall_packages,
        json_output,
    )?;
    let socket_firewall =
        SocketMaterialization::prepare(project_dir, &firewall_packages, json_output)?;
    let add_policy_package = MaterializationPolicyPackage {
        name: metadata.name.clone(),
        version: version.clone(),
        source: registry_source_for_route(&route_table, client, &target_route_name),
        resolved_url: ver_meta.tarball_url().map(str::to_string),
        integrity: Some(integrity.to_string()),
        registry_signatures: ver_meta
            .dist
            .as_ref()
            .and_then(|d| d.signatures.clone())
            .unwrap_or_default(),
        attestations: ver_meta.dist.as_ref().and_then(|d| d.attestations.clone()),
        published_at: metadata.time.get(&version).cloned(),
        expected_modified: metadata
            .modified
            .clone()
            .or_else(|| metadata.time.get("modified").cloned()),
        is_lpm: matches!(target, AddTarget::Lpm(_)),
        is_direct: true,
    };
    let metadata_version_tarballs: HashMap<String, (String, Option<String>)> =
        if update_options.enabled {
            metadata
                .versions
                .iter()
                .filter_map(|(ver, meta)| {
                    let url = meta.tarball_url()?.to_string();
                    let integ = meta.integrity_or_shasum().map(std::borrow::Cow::into_owned);
                    Some((ver.clone(), (url, integ)))
                })
                .collect()
        } else {
            HashMap::new()
        };
    drop(metadata);

    let policy_report = enforce_materialization_policies(
        std::sync::Arc::new(client.clone_with_config()),
        &route_table,
        project_dir,
        &[add_policy_package],
        MaterializationPolicyOptions {
            command: MaterializationCommand::Add,
            json_output,
            enforce_release_age: true,
        },
    )
    .await?;
    for warning in policy_report.warnings {
        swift_traversal.push_warning(warning);
    }
    swift_traversal.push_warning_details(policy_report.warning_details);

    if !json_output {
        let download_message = install_ui::TerminalLine::new("Downloading source package ")
            .yellow(&format!("{}@{version}", target.display()));
        install_ui::phase_line(install_ui::with_firewall_badge(
            download_message,
            install_ui::ActiveFirewalls {
                lpm: firewall_preflight.is_active(),
                socket: socket_firewall.is_active(),
            },
        ));
    }

    let firewall_bypass_report = swift_traversal.firewall_bypass_report();
    let (firewall_verdict, socket_verdicts) = tokio::join!(
        begin_prepared_npm_firewall_materialization_preflight(
            client,
            firewall_preflight,
            json_output,
        ),
        socket_firewall.verdicts(),
    );
    let firewall_verdict = firewall_verdict?;
    let socket_firewall_json = socket_verdicts.report(json_output)?;

    // File-spool tarball download.
    // Uses `download_tarball_routed` so:
    //   - LpmWorker / NpmDirect → no-auth file-spool;
    //   - Custom (`.npmrc`-declared private registry) → auth-attached
    //     file-spool, no LPM session bearer leak to the custom origin.
    // File-spool gives bounded memory (`MAX_COMPRESSED_TARBALL_SIZE`,
    // 500 MB) for free — `lpm add typescript` (~22 MB) and the worst-
    // case `lpm add @scope/giant-fixture` no longer load the full
    // tarball into RAM.
    let tarball_url = ver_meta
        .tarball_url()
        .ok_or_else(|| LpmError::NotFound("no tarball URL".into()))?;
    let downloaded = client
        .download_tarball_routed(&route_table, &target.route_name(), tarball_url)
        .await?;
    let firewall_json = firewall_verdict
        .settle_into(json_output, &firewall_bypass_report)
        .await?;

    // Verify integrity. Fast path: SRI compare against the
    // SHA-512 hash already computed during download. Slow path: stream-
    // verify from the temp file (covers non-sha512 expected values).
    // Mirrors install.rs:8156-8170.
    if downloaded.sri != integrity.as_ref()
        && let Err(e) =
            lpm_extractor::verify_integrity_file(downloaded.file.path(), integrity.as_ref())
    {
        let (error, unreported) = e.with_note(format_args!(
            "integrity verification failed for {}@{version}",
            target.display()
        ));
        if let Some(note) = unreported {
            output::warn(&note);
        }
        return Err(error);
    }

    // Extract tarball from the spooled file (bounded-memory
    // path).
    let temp_dir = tempfile::tempdir().map_err(LpmError::Io)?;
    let extracted_paths =
        lpm_extractor::extract_tarball_from_file(downloaded.file.path(), temp_dir.path())?;

    // Validate extracted paths for path traversal. The user-side
    // write-time containment check happens before copying files.
    validate_extracted_paths(&extracted_paths, temp_dir.path())?;
    drop(extracted_paths);

    // Read lpm.config.json.
    let lpm_config = read_lpm_config(temp_dir.path())?;

    // Load committed source state early so a remembered `installPath`
    // satisfies the non-interactive simple-path guard on re-runs. In dry-run,
    // reuse any virtual state handed off from earlier targets in the batch so
    // conflict and sensitive-root checks match real delivery.
    let (mut added_sources_state, added_sources_state_snapshot) =
        if dry_run && let Some(preview_state) = swift_traversal.preview.state() {
            (
                preview_state.clone(),
                crate::added_sources_state::StateSnapshot { files: Vec::new() },
            )
        } else {
            crate::added_sources_state::load_state_with_snapshot(project_dir)?
        };
    if let Some(existing) = added_sources_state.package(&target.json_name())
        && existing.source.is_some()
    {
        return Err(LpmError::SourcePackage(format!(
            "'{}' is already tracked as a shadcn registry item; run `lpm remove {}` before adding an npm/LPM package under the same name",
            lpm_common::sanitize_terminal_inline(&target.json_name()),
            lpm_common::sanitize_terminal_inline(&target.json_name()),
        )));
    }
    let has_existing_record = added_sources_state.package(&target.json_name()).is_some();
    let remembered_install_path = added_sources_state
        .package(&target.json_name())
        .and_then(|record| record.install_path.clone());
    let remembered_slot_paths = added_sources_state
        .package(&target.json_name())
        .map(|record| record.slot_paths.clone())
        .unwrap_or_default();

    let is_non_interactive = yes || json_output || !is_tty;
    if lpm_config.is_none()
        && target_path.is_none()
        && remembered_install_path.is_none()
        && is_non_interactive
    {
        return Err(LpmError::SourcePackage(format!(
            "non-interactive mode (--yes, --json, or non-TTY) requires --path \
             for packages without lpm.config.json: cannot safely default a \
             target directory for arbitrary source copy. If you meant to install \
             '{}' as a dependency instead of copying its source files, run \
             `lpm install {}`",
            target.display(),
            target.display(),
        )));
    }

    let mut source_index = source::ScopedSourceIndex::new(temp_dir.path());
    let template_scan = match &lpm_config {
        Some(config) => source::scan_templates(&mut source_index, config)?,
        None => source::TemplateScan::default(),
    };
    let (mut inline_config, saved_answers) = match &lpm_config {
        Some(config) => {
            let saved = added_sources_state
                .package(&target.json_name())
                .map(|record| record.config.clone())
                .unwrap_or_default();
            let (usable, rejected) =
                lpm_source_config::usable_saved_answers(config, &saved, &template_scan.fields);
            let rejected_set: BTreeSet<String> = rejected.iter().cloned().collect();
            for key in rejected {
                let warning = format!(
                    "{}@{version} no longer accepts the answer saved for '{}', so it is answered again",
                    target.display(),
                    lpm_common::sanitize_terminal_inline(&key)
                );
                if !json_output {
                    output::warn(&warning);
                }
                swift_traversal.push_warning(warning);
            }
            let applied = lpm_source_config::apply_inline_config(
                config,
                &inline_ops,
                &usable,
                has_existing_record,
                &rejected_set,
            )?;
            for note in applied.notes {
                if !json_output {
                    output::info(&lpm_common::sanitize_terminal_inline(&note));
                }
                swift_traversal.push_warning(note);
            }
            let mut answers = applied.answers;
            lpm_source_config::check_answers(config, &mut answers)?;
            lpm_source_config::check_template_answers(&template_scan.fields, &answers)?;
            (answers, usable)
        }
        None => {
            if inline_ops
                .values()
                .any(|entry| entry.op != lpm_source_config::ConfigOp::Set)
            {
                return Err(LpmError::SourcePackage(
                    "operators '+=' and '-=' require a declared multiSelect field in lpm.config.json"
                        .to_string(),
                ));
            }
            let answers = inline_ops
                .iter()
                .map(|(k, v)| (k.clone(), v.value.clone()))
                .collect();
            (answers, lpm_source_config::Answers::new())
        }
    };

    // Config schema interactive prompts.
    let mut prompted_config = false;
    if let Some(config) = &lpm_config
        && !is_non_interactive
    {
        for (key, field) in config.fields() {
            if inline_config.contains_key(key) {
                continue;
            }
            prompted_config = true;
            let initial = lpm_source_config::initial_answer(config, key, &saved_answers);
            let label = crate::prompt::untrusted(field.label.as_deref().unwrap_or(key));
            let answer = match field.kind {
                lpm_source_config::FieldKind::Boolean => cliclack::confirm(label)
                    .initial_value(initial.as_deref() == Some("true"))
                    .interact()
                    .map_err(prompt_err)?
                    .to_string(),
                lpm_source_config::FieldKind::Select if field.multi_select => {
                    let small_optional = !field.required
                        && field.options.len() <= lpm_source_config::LARGE_MULTI_SELECT_THRESHOLD;
                    let saved_direct: Vec<&str> = saved_answers
                        .get(key)
                        .map(|s| {
                            s.split(',')
                                .map(str::trim)
                                .filter(|v| !v.is_empty())
                                .collect()
                        })
                        .unwrap_or_default();
                    let saved_direct_set: HashSet<&str> = saved_direct.iter().copied().collect();
                    let saved_extra_set: HashSet<&str> =
                        lpm_source_config::extra_required_options(field, &saved_direct)
                            .into_iter()
                            .collect();
                    let option_hint = |value: &str, reqs: &[String]| -> String {
                        if saved_direct_set.contains(value) {
                            if reqs.is_empty() {
                                "[installed]".to_string()
                            } else {
                                format!("[installed] requires: {}", reqs.join(", "))
                            }
                        } else if saved_extra_set.contains(value) {
                            "[installed via requires]".to_string()
                        } else if !reqs.is_empty() {
                            format!("requires: {}", reqs.join(", "))
                        } else {
                            String::new()
                        }
                    };
                    // Pre-check saved answers, else default, else all options
                    // for small optional checklists, else empty for required or
                    // large (>10) kits.
                    let initial_vals: Vec<String> = match initial.as_deref() {
                        Some(answer) => answer
                            .split(',')
                            .map(str::trim)
                            .filter(|value| !value.is_empty())
                            .map(str::to_string)
                            .collect(),
                        None if small_optional => {
                            field.option_values().map(str::to_string).collect()
                        }
                        None => Vec::new(),
                    };
                    let chosen =
                        if field.options.len() > lpm_source_config::LARGE_MULTI_SELECT_THRESHOLD {
                            let picker_items: Vec<picker::PickerItem> = field
                                .options
                                .iter()
                                .map(|option| {
                                    let hint = option_hint(option.value(), option.requires());
                                    picker::PickerItem {
                                        value: option.value().to_string(),
                                        label: crate::prompt::untrusted(option.label()),
                                        hint: crate::prompt::untrusted(&hint),
                                    }
                                })
                                .collect();
                            picker::fuzzy_multiselect(
                                &label,
                                picker_items,
                                &initial_vals,
                                field.required,
                                15,
                            )
                            .map_err(prompt_err)?
                        } else {
                            let mut prompt = cliclack::multiselect(label).required(field.required);
                            for option in &field.options {
                                let hint = option_hint(option.value(), option.requires());
                                prompt = prompt.item(
                                    option.value().to_string(),
                                    crate::prompt::untrusted(option.label()),
                                    crate::prompt::untrusted(&hint),
                                );
                            }
                            prompt
                                .initial_values(initial_vals)
                                .interact()
                                .map_err(prompt_err)?
                        };
                    let chosen_refs: Vec<&str> = chosen.iter().map(String::as_str).collect();
                    let extra = lpm_source_config::extra_required_options(field, &chosen_refs);
                    if !extra.is_empty() {
                        output::info(&format!(
                            "Also including required options for '{}': {}",
                            lpm_common::sanitize_terminal_inline(key),
                            lpm_common::sanitize_terminal_inline(&extra.join(", "))
                        ));
                    }
                    chosen.join(",")
                }
                lpm_source_config::FieldKind::Select => {
                    let mut prompt = cliclack::select(label);
                    for option in &field.options {
                        prompt = prompt.item(
                            option.value().to_string(),
                            crate::prompt::untrusted(option.label()),
                            "",
                        );
                    }
                    if !field.required {
                        prompt = prompt.item(String::new(), "None", "");
                    }
                    let start = match &initial {
                        Some(value) if field.has_option(value) => value.clone(),
                        _ if !field.required => String::new(),
                        _ => field.option_values().next().unwrap_or_default().to_string(),
                    };
                    let chosen: String =
                        prompt.initial_value(start).interact().map_err(prompt_err)?;
                    // None kept with nothing to start from stays unanswered,
                    // as `--yes` leaves it.
                    if chosen.is_empty() && initial.is_none() {
                        continue;
                    }
                    chosen
                }
                lpm_source_config::FieldKind::String => {
                    let mut prompt = cliclack::input(label).required(field.required);
                    // A starting value, even an empty one, turns off the
                    // prompt's own check that a required answer isn't blank.
                    if let Some(initial) = &initial {
                        prompt = prompt.default_input(&crate::prompt::untrusted(initial));
                    }
                    if template_scan.fields.contains(key) {
                        prompt = prompt.validate(|input: &String| {
                            if input.is_empty() || lpm_source_config::is_template_value(input) {
                                Ok(())
                            } else {
                                Err("Use a letter, then letters and digits with single '_' or '-' between them: 64 at most, and no device name such as con")
                            }
                        });
                    }
                    let typed: String = prompt.interact().map_err(prompt_err)?;
                    // Left blank with nothing to start from, it stays
                    // unanswered, as `--yes` leaves it.
                    if typed.is_empty() && initial.is_none() {
                        continue;
                    }
                    typed
                }
            };
            inline_config.insert(key.to_string(), answer);
        }
    }
    let given: BTreeSet<String> = inline_config.keys().cloned().collect();
    if let Some(config) = &lpm_config {
        if prompted_config {
            lpm_source_config::check_answers(config, &mut inline_config)?;
        }
        lpm_source_config::resolve_unattended_with_state(
            config,
            &mut inline_config,
            &saved_answers,
            has_existing_record,
        )?;
        lpm_source_config::check_template_answers(&template_scan.fields, &inline_config)?;
    }
    let selection = lpm_config
        .as_ref()
        .map(|config| lpm_source_config::Selection::new(config, &inline_config));
    // What the next `lpm add` starts from: answers someone gave, here or
    // in an earlier add, never package defaults, which a later version may
    // change. A package without `configSchema` saves none: its keys are
    // unchecked, and text after `?` can be a credential.
    let delivered_answers: lpm_source_config::Answers = match &lpm_config {
        Some(config) if config.fields.is_some() => inline_config
            .iter()
            .filter(|(key, _)| given.contains(*key) || saved_answers.contains_key(*key))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect(),
        _ => lpm_source_config::Answers::new(),
    };

    // Detect ecosystem and determine target.
    let ecosystem = lpm_config
        .as_ref()
        .map_or("js", |config| config.ecosystem.as_str());
    let framework = if ecosystem == "swift" {
        "swift"
    } else {
        project_ctx.framework.as_str()
    };

    let default_dir_without_memory = if ecosystem == "swift" {
        resolve_target_dir(project_dir, None, ecosystem, framework, None)
    } else {
        project_ctx.default_js_install_dir.clone()
    };

    let remembered_dir = remembered_install_path
        .as_deref()
        .filter(|_| ecosystem != "swift" || swift_target.is_none())
        .map(|remembered| {
            if remembered == Path::new(".") {
                project_dir.to_path_buf()
            } else {
                project_dir.join(remembered)
            }
        });

    // Build file list (config-based, lpm.source fallback, or all files) before
    // prompting for an install directory so all-slotted packages that don't
    // fall back to `target_dir` avoid unnecessary directory prompts or state.
    let rules = lpm_config
        .as_ref()
        .and_then(|config| config.files.as_deref());
    let (files, file_slots, file_is_template, delivering_rules) = match (rules, &selection) {
        (Some(rules), Some(selection)) => {
            let configured = filter_config_files(&mut source_index, rules, selection)?;
            (
                configured.files,
                configured.file_slots,
                configured.file_is_template,
                configured.delivering_rules,
            )
        }
        _ => {
            let collected =
                collect_source_with_fallback(temp_dir.path(), &mut source_index.left_out)?;
            let count = collected.len();
            (collected, vec![None; count], vec![false; count], Vec::new())
        }
    };
    let skipped = left_out_warning(&target.display(), &version, &source_index.left_out);
    // Allow intentional subtraction of the final tracked selection via `-=` so
    // stale reconciliation removes only the package's tracked files and deps.
    let is_final_subtraction = files.is_empty()
        && has_existing_record
        && inline_ops
            .values()
            .any(|entry| entry.op == lpm_source_config::ConfigOp::Remove);
    // With nothing left to copy (and not subtracting a previously tracked selection),
    // the error says why instead.
    if files.is_empty() && !is_final_subtraction {
        return Err(LpmError::SourcePackage(match skipped {
            Some(skipped) => format!("no files to install: {skipped}"),
            None => "no files to install".into(),
        }));
    }
    if let Some(warning) = skipped {
        if !json_output {
            output::warn(&warning);
        }
        swift_traversal.push_warning(warning);
    }
    for (fields, _) in template_scan
        .fields_by_rule
        .iter()
        .zip(&delivering_rules)
        .filter(|(_, delivers)| **delivers)
    {
        if let Some(key) = fields
            .iter()
            .find(|key| inline_config.get(**key).is_none_or(String::is_empty))
        {
            let key = lpm_common::sanitize_terminal_inline(key);
            return Err(LpmError::SourcePackage(format!(
                "{}@{version} writes the answer to '{key}' into the files it delivers, so it needs \
                 one; provide it in the package spec as '?{key}=name'",
                target.display()
            )));
        }
    }

    ensure_unique_destinations(&files, &file_slots)?;
    ensure_portable_destinations(&files)?;
    let dir_exists = |path: &Path| -> bool {
        if dry_run {
            swift_traversal.preview.has_directory(path)
        } else {
            path.is_dir()
        }
    };
    let has_unslotted_files = file_slots.iter().any(Option::is_none);
    let uses_slots = file_slots.iter().any(Option::is_some);
    let components_slot_uses_fallback = file_slots
        .contains(&Some(lpm_source_config::FileSlot::Components))
        && project_ctx
            .add_paths
            .as_ref()
            .and_then(|p| p.get("components"))
            .is_none()
        && project_ctx
            .components_json
            .as_ref()
            .and_then(|cj| {
                cj.aliases
                    .alias_for_slot(slots::DestinationSlot::Components)
            })
            .and_then(|alias| {
                slots::resolve_alias_to_project_path_with_dir_check(
                    project_dir,
                    alias,
                    project_ctx.tsconfig.as_ref(),
                    dir_exists,
                )
            })
            .is_none()
        && (target_path.is_some() || !remembered_slot_paths.contains_key("components"));
    let needs_target_dir =
        target_path.is_some() || has_unslotted_files || components_slot_uses_fallback;

    let target_dir = if target_path.is_some() || (ecosystem == "swift" && swift_target.is_some()) {
        resolve_target_dir(project_dir, target_path, ecosystem, framework, swift_target)
    } else if needs_target_dir && !yes && !json_output && is_tty && ecosystem != "swift" {
        if lpm_config.is_none() {
            output::info(&format!(
                "`lpm add` copies source files into your project (to install '{}' as a dependency instead, run `lpm install {}`).",
                target.display(),
                target.display(),
            ));
        }
        let default_dir = remembered_dir
            .clone()
            .unwrap_or_else(|| default_dir_without_memory.clone());
        let default_str = display_install_path(project_dir, &default_dir);

        let target: String = cliclack::input("Install directory")
            .default_input(&default_str)
            .placeholder(&default_str)
            .interact()
            .map_err(prompt_err)?;

        project_dir.join(target)
    } else if let Some(dir) = remembered_dir {
        dir
    } else {
        default_dir_without_memory.clone()
    };
    let project_root_canonical = project_dir.canonicalize().map_err(LpmError::Io)?;
    let target_root_planned = if target_path.is_some()
        || (ecosystem == "swift" && swift_target.is_some())
        || needs_target_dir
    {
        validate_target_dir(project_dir, &target_dir)?;
        planned_target_root(&target_dir)?
    } else {
        project_root_canonical.clone()
    };
    let distinct_non_root_slots: HashSet<lpm_source_config::FileSlot> = file_slots
        .iter()
        .flatten()
        .copied()
        .filter(|s| slots::DestinationSlot::from(*s) != slots::DestinationSlot::Root)
        .collect();
    let multiple_non_root_slots = distinct_non_root_slots.len() > 1;
    let resolve_slot_dir_for = |slot: lpm_source_config::FileSlot| -> PathBuf {
        let dst_slot = slots::DestinationSlot::from(slot);
        if dst_slot == slots::DestinationSlot::Root {
            return project_dir.to_path_buf();
        }
        // When the package is all-slotted and `--path` was passed explicitly:
        // - Single non-root slot: deliver directly into `target_dir`.
        // - Multiple non-root slots: keep slot subdirectories distinct
        //   (`target_dir/<slot>`) so e.g. `ui/index.ts` and `hooks/index.ts`
        //   never collide on `target_dir/index.ts`.
        if target_path.is_some() && !has_unslotted_files {
            if multiple_non_root_slots {
                return target_dir.join(dst_slot.as_str());
            }
            return target_dir.clone();
        }
        // Priority for slotted files:
        // 1. Explicit `[add.paths]` in `lpm.toml` overrides everything.
        // 2. On re-add/update without `--path`, `remembered_slot_paths` overrides
        //    `components.json` so a prior `--path` install stays in place.
        // 3. `components.json` slot aliases route slotted files (even when `--path`
        //    is passed for unslotted files on a mixed package).
        // 4. Explicit `--path` on a mixed package without a slot alias lands in
        //    `target_dir/<slot>`.
        // 5. Framework default slot directory.
        let has_explicit_add_paths = project_ctx
            .add_paths
            .as_ref()
            .and_then(|p| p.get(dst_slot.as_str()))
            .is_some();
        let has_components_json_alias = project_ctx
            .components_json
            .as_ref()
            .and_then(|cj| cj.aliases.alias_for_slot(dst_slot))
            .is_some();
        if has_explicit_add_paths {
            slots::resolve_slot_dir_with_tsconfig_and_dir_check(
                project_dir,
                dst_slot,
                project_ctx.add_paths.as_ref(),
                project_ctx.components_json.as_ref(),
                project_ctx.tsconfig.as_ref(),
                framework,
                &target_dir,
                dir_exists,
            )
        } else if target_path.is_none()
            && let Some(remembered) = remembered_slot_paths.get(dst_slot.as_str())
        {
            if remembered == Path::new(".") {
                project_dir.to_path_buf()
            } else {
                project_dir.join(remembered)
            }
        } else if has_components_json_alias {
            slots::resolve_slot_dir_with_tsconfig_and_dir_check(
                project_dir,
                dst_slot,
                project_ctx.add_paths.as_ref(),
                project_ctx.components_json.as_ref(),
                project_ctx.tsconfig.as_ref(),
                framework,
                &target_dir,
                dir_exists,
            )
        } else if target_path.is_some() {
            target_dir.join(dst_slot.as_str())
        } else {
            slots::resolve_slot_dir_with_tsconfig_and_dir_check(
                project_dir,
                dst_slot,
                project_ctx.add_paths.as_ref(),
                project_ctx.components_json.as_ref(),
                project_ctx.tsconfig.as_ref(),
                framework,
                &target_dir,
                dir_exists,
            )
        }
    };
    let mut slot_base_dirs: std::collections::BTreeMap<
        lpm_source_config::FileSlot,
        (PathBuf, PathBuf),
    > = std::collections::BTreeMap::new();
    if uses_slots {
        for slot in file_slots.iter().flatten().copied() {
            if slot_base_dirs.contains_key(&slot) {
                continue;
            }
            let slot_dir = resolve_slot_dir_for(slot);
            validate_target_dir(project_dir, &slot_dir)?;
            let planned_slot_root = planned_target_root(&slot_dir)?;
            slot_base_dirs.insert(slot, (slot_dir, planned_slot_root));
        }
    }
    let planned_file_base_dirs: Vec<(&Path, &Path)> = file_slots
        .iter()
        .map(|slot| match slot {
            Some(s) => {
                let (dir, root) = &slot_base_dirs[s];
                (dir.as_path(), root.as_path())
            }
            None => (target_dir.as_path(), target_root_planned.as_path()),
        })
        .collect();
    let existing_package_record = added_sources_state.package(&target.json_name());
    let planned_destinations = validate_destination_plan(
        project_dir,
        &project_root_canonical,
        project_ctx.workspace_matcher.as_ref(),
        &planned_file_base_dirs,
        &files,
        existing_package_record,
        dry_run.then_some(&swift_traversal.preview),
        force,
    )?;
    let planned_dependency_entries = match (&lpm_config, &selection) {
        (Some(config), Some(selection)) => {
            collect_source_pkg_deps(config, selection, &delivering_rules, temp_dir.path())?
        }
        _ => Vec::new(),
    };

    preflight_no_manifest_with_deps(
        project_dir,
        no_install_deps,
        planned_dependency_entries.len(),
    )?;

    // Prepare import rewriting.
    let author_alias = lpm_config
        .as_ref()
        .and_then(|config| config.import_alias.as_deref())
        .and_then(lpm_source_config::import_alias_prefix);

    // Detect buyer alias from tsconfig/jsconfig, then prompt to confirm.
    // --alias flag overrides all detection and prompting.
    let mut explicit_relative_imports = false;
    let mut alias_prompted = false;
    let buyer_alias = if ecosystem == "swift" {
        // Swift uses `import ModuleName`, not path aliases
        None
    } else if let Some(explicit) = alias_override {
        // --alias flag takes precedence; empty or `-` explicitly requests relative imports.
        let trimmed = explicit.trim();
        if trimmed.is_empty() || trimmed == RELATIVE_IMPORTS_ANSWER {
            explicit_relative_imports = true;
            None
        } else {
            lpm_source_config::import_alias_prefix(trimmed)
        }
    } else {
        let detected = project_ctx.tsconfig.as_ref().and_then(|tsconfig| {
            detect_buyer_alias_with_tsconfig(project_dir, &target_dir, tsconfig)
        });

        if needs_target_dir && !yes && !json_output && is_tty {
            alias_prompted = true;
            // Build a sensible default: detected alias + target relative path
            let default_alias = if let Some(ref alias) = detected {
                alias.clone()
            } else {
                String::new()
            };

            let question = match detected.as_deref() {
                Some(alias) => format!(
                    "Import alias for this directory? (Enter keeps {}, {RELATIVE_IMPORTS_ANSWER} for relative imports)",
                    lpm_common::sanitize_terminal_inline(alias)
                ),
                None => {
                    "Import alias for this directory? (leave empty for relative imports)".into()
                }
            };
            let input: String = cliclack::input(question)
                .default_input(&default_alias)
                .placeholder(&default_alias)
                .required(false)
                .interact()
                .map_err(prompt_err)?;

            let chosen = alias_from_prompt(&input, detected.as_deref());
            if chosen.is_none() {
                explicit_relative_imports = true;
            }
            chosen
        } else {
            detected
        }
    };

    if !json_output {
        print_add_project_structure(project_dir, &target_dir, &buyer_alias, ecosystem, framework);
    }

    let rewrite_dests: Vec<String> = if uses_slots {
        planned_destinations
            .iter()
            .map(|dest| {
                dest.strip_prefix(&project_root_canonical)
                    .unwrap_or(dest.as_path())
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect()
    } else {
        files.iter().map(|(_, dest)| dest.clone()).collect()
    };
    let display_dests: Vec<String> = rewrite_dests.clone();

    let canonical_prefix_string = |root: &Path| -> String {
        let rel = root
            .strip_prefix(&project_root_canonical)
            .unwrap_or(Path::new(""))
            .to_string_lossy()
            .replace('\\', "/");
        if rel.is_empty() || rel == "." {
            String::new()
        } else {
            format!("{}/", rel.trim_end_matches('/'))
        }
    };
    let slot_root_prefixes: std::collections::BTreeMap<lpm_source_config::FileSlot, String> =
        slot_base_dirs
            .iter()
            .map(|(&slot, (_, planned_root))| (slot, canonical_prefix_string(planned_root)))
            .collect();
    let target_root_prefix = canonical_prefix_string(&target_root_planned);

    let is_non_relative_alias = |raw: &str| -> bool {
        let trimmed = raw.trim();
        !trimmed.is_empty()
            && trimmed != "."
            && trimmed != ".."
            && !trimmed.starts_with("./")
            && !trimmed.starts_with("../")
    };
    let mut slot_buyer_aliases: std::collections::BTreeMap<lpm_source_config::FileSlot, String> =
        std::collections::BTreeMap::new();
    let fallback_prefix_rewriter = if uses_slots
        && ecosystem != "swift"
        && !explicit_relative_imports
    {
        let aliasable_slots = [
            lpm_source_config::FileSlot::Ui,
            lpm_source_config::FileSlot::Components,
            lpm_source_config::FileSlot::Hooks,
            lpm_source_config::FileSlot::Lib,
            lpm_source_config::FileSlot::Utils,
        ];
        let mut all_slot_dirs: std::collections::BTreeMap<lpm_source_config::FileSlot, PathBuf> =
            slot_base_dirs
                .iter()
                .map(|(&slot, (dir, _))| (slot, dir.clone()))
                .collect();
        for slot in aliasable_slots {
            all_slot_dirs
                .entry(slot)
                .or_insert_with(|| resolve_slot_dir_for(slot));
        }

        let mut utils_exact_alias: Option<(String, bool, bool)> = None;
        let explicit_buyer_alias = alias_override.is_some() || alias_prompted;
        for (&slot, slot_dir) in &all_slot_dirs {
            let dst_slot = slots::DestinationSlot::from(slot);
            let slot_rel_raw = slot_dir
                .strip_prefix(project_dir)
                .unwrap_or(slot_dir.as_path())
                .to_string_lossy()
                .replace('\\', "/");
            let slot_rel_norm = slots::normalize_relative_path(&slot_rel_raw);

            let from_components_json = project_ctx.components_json.as_ref().and_then(|cj| {
                if dst_slot == slots::DestinationSlot::Styles
                    || dst_slot == slots::DestinationSlot::Root
                {
                    return None;
                }
                if dst_slot == slots::DestinationSlot::Utils {
                    let raw_alias = cj.aliases.utils.as_deref().map(str::trim)?;
                    if !is_non_relative_alias(raw_alias) {
                        return None;
                    }
                    let resolved = slots::resolve_alias_to_project_path_with_dir_check(
                        project_dir,
                        raw_alias,
                        project_ctx.tsconfig.as_ref(),
                        dir_exists,
                    )?;
                    let used_parent = !dir_exists(&project_dir.join(&resolved))
                        && resolved.parent().is_some_and(|p| !p.as_os_str().is_empty());
                    let resolved_dir = if used_parent {
                        resolved.parent().unwrap().to_path_buf()
                    } else {
                        resolved.clone()
                    };
                    if slot_rel_norm.as_deref() == Some(resolved_dir.as_path()) {
                        let clean_exact = raw_alias.trim_end_matches('/');
                        let exact_supports_children = !used_parent
                            && slots::alias_supports_child_paths(
                                clean_exact,
                                &resolved_dir,
                                project_ctx.tsconfig.as_ref(),
                            );
                        if slots::alias_resolves_in_tsconfig(
                            clean_exact,
                            &resolved,
                            project_ctx.tsconfig.as_ref(),
                        ) {
                            utils_exact_alias = Some((
                                clean_exact.to_string(),
                                exact_supports_children,
                                used_parent,
                            ));
                        }
                        if used_parent {
                            if let Some((parent_alias, _)) = clean_exact.rsplit_once('/')
                                && !parent_alias.is_empty()
                                && is_non_relative_alias(parent_alias)
                                && slots::alias_supports_child_paths(
                                    parent_alias,
                                    &resolved_dir,
                                    project_ctx.tsconfig.as_ref(),
                                )
                            {
                                return slots::normalize_dir_alias(parent_alias);
                            }
                        } else if exact_supports_children {
                            return slots::normalize_dir_alias(clean_exact);
                        }
                    }
                    return None;
                }
                let derived_ui;
                let raw_alias = if let Some(direct) = cj.aliases.alias_for_slot(dst_slot) {
                    direct
                } else if dst_slot == slots::DestinationSlot::Ui
                    && let Some(components_alias) = cj.aliases.components.as_deref()
                    && is_non_relative_alias(components_alias)
                {
                    derived_ui = format!("{}/ui", components_alias.trim().trim_end_matches('/'));
                    derived_ui.as_str()
                } else {
                    return None;
                };
                if !is_non_relative_alias(raw_alias) {
                    return None;
                }
                let resolved = slots::resolve_alias_to_project_path_with_dir_check(
                    project_dir,
                    raw_alias,
                    project_ctx.tsconfig.as_ref(),
                    dir_exists,
                )?;
                (slot_rel_norm.as_deref() == Some(resolved.as_path())
                    && slots::alias_supports_child_paths(
                        raw_alias,
                        &resolved,
                        project_ctx.tsconfig.as_ref(),
                    ))
                .then(|| slots::normalize_dir_alias(raw_alias))
                .flatten()
            });
            let resolved_alias = if slot == lpm_source_config::FileSlot::Components
                && (components_slot_uses_fallback
                    || (explicit_buyer_alias && slot_dir == &target_dir))
            {
                buyer_alias.clone()
            } else {
                from_components_json.or_else(|| {
                    project_ctx.tsconfig.as_ref().and_then(|tsconfig| {
                        detect_buyer_alias_with_tsconfig(project_dir, slot_dir, tsconfig)
                    })
                })
            };
            if let Some(alias) = resolved_alias {
                slot_buyer_aliases.insert(slot, alias);
            }
        }

        // Only rewrite external imports that start with the package's declared
        // `importAlias`, keeping `lib` (`<author>lib/`) and `utils` (exact
        // `<author>lib/utils`) separate so neither clobbers the other.
        author_alias.as_deref().and_then(|author_base| {
            let mut prefix_rules: Vec<(String, String)> = Vec::new();
            let mut exact_rules: Vec<(String, String)> = Vec::new();
            let push_author = |target_vec: &mut Vec<(String, String)>, sub: &str, to: String| {
                target_vec.push((format!("{author_base}{sub}"), to.clone()));
                if !author_base.ends_with('/') {
                    target_vec.push((format!("{author_base}/{sub}"), to));
                }
            };
            for slot in [
                lpm_source_config::FileSlot::Ui,
                lpm_source_config::FileSlot::Components,
                lpm_source_config::FileSlot::Hooks,
                lpm_source_config::FileSlot::Lib,
                lpm_source_config::FileSlot::Styles,
            ] {
                if let Some(buyer_slot_alias) = slot_buyer_aliases.get(&slot) {
                    let sub = match slot {
                        lpm_source_config::FileSlot::Ui => "components/ui/",
                        lpm_source_config::FileSlot::Components => "components/",
                        lpm_source_config::FileSlot::Hooks => "hooks/",
                        lpm_source_config::FileSlot::Lib => "lib/",
                        lpm_source_config::FileSlot::Styles => "styles/",
                        lpm_source_config::FileSlot::Utils | lpm_source_config::FileSlot::Root => {
                            continue;
                        }
                    };
                    push_author(&mut prefix_rules, sub, buyer_slot_alias.clone());
                }
            }
            let lib_same_dir = all_slot_dirs
                .get(&lpm_source_config::FileSlot::Utils)
                .is_some_and(|u| all_slot_dirs.get(&lpm_source_config::FileSlot::Lib) == Some(u));
            let utils_configured = project_ctx
                .add_paths
                .as_ref()
                .and_then(|p| p.get("utils"))
                .is_some()
                || project_ctx
                    .components_json
                    .as_ref()
                    .and_then(|cj| cj.aliases.utils.as_deref())
                    .is_some_and(|s| !s.trim().is_empty());
            let utils_exact_used_parent = utils_exact_alias
                .as_ref()
                .is_some_and(|(_, _, used_parent)| *used_parent);
            let utils_target: Option<(String, bool)> = if project_ctx
                .add_paths
                .as_ref()
                .and_then(|p| p.get("utils"))
                .is_some()
            {
                slot_buyer_aliases
                    .get(&lpm_source_config::FileSlot::Utils)
                    .map(|alias| (format!("{alias}utils"), true))
            } else if !utils_configured {
                slot_buyer_aliases
                    .get(&lpm_source_config::FileSlot::Lib)
                    .map(|alias| (format!("{alias}utils"), true))
            } else {
                utils_exact_alias
                    .map(|(exact, allow_children, _)| (exact, allow_children))
                    .or_else(|| {
                        slot_buyer_aliases
                            .get(&lpm_source_config::FileSlot::Utils)
                            .or_else(|| {
                                lib_same_dir
                                    .then(|| {
                                        slot_buyer_aliases.get(&lpm_source_config::FileSlot::Lib)
                                    })
                                    .flatten()
                            })
                            .map(|alias| (format!("{alias}utils"), true))
                    })
            };
            let push_author_identity = |target_vec: &mut Vec<(String, String)>, sub: &str| {
                let from = format!("{author_base}{sub}");
                target_vec.push((from.clone(), from));
                if !author_base.ends_with('/') {
                    let slashed = format!("{author_base}/{sub}");
                    target_vec.push((slashed.clone(), slashed));
                }
            };
            match utils_target {
                Some((target_utils, true)) => {
                    push_author(&mut prefix_rules, "lib/utils", target_utils);
                }
                Some((target_utils, false)) => {
                    push_author(&mut exact_rules, "lib/utils", target_utils);
                    if !utils_exact_used_parent
                        && let Some(utils_dir_alias) =
                            slot_buyer_aliases.get(&lpm_source_config::FileSlot::Utils)
                    {
                        push_author(&mut prefix_rules, "lib/utils/", utils_dir_alias.clone());
                    } else if utils_configured
                        && !lib_same_dir
                        && slot_buyer_aliases.contains_key(&lpm_source_config::FileSlot::Lib)
                    {
                        push_author_identity(&mut prefix_rules, "lib/utils/");
                    }
                }
                None => {
                    if utils_configured
                        && !lib_same_dir
                        && slot_buyer_aliases.contains_key(&lpm_source_config::FileSlot::Lib)
                    {
                        push_author_identity(&mut prefix_rules, "lib/utils");
                    }
                }
            }
            (!prefix_rules.is_empty() || !exact_rules.is_empty()).then(|| {
                crate::import_rewriter::CompiledPrefixRewriter::new_with_exact(
                    prefix_rules,
                    exact_rules,
                )
            })
        })
    } else {
        None
    };

    let dest_buyer_aliases_map: HashMap<&str, (&str, &str)> = if uses_slots {
        files
            .iter()
            .enumerate()
            .filter_map(|(idx, _)| {
                let rewrite_dest = rewrite_dests[idx].as_str();
                match file_slots[idx] {
                    Some(slot) => {
                        let slot_alias = slot_buyer_aliases.get(&slot).map(String::as_str)?;
                        let root_prefix = slot_root_prefixes[&slot].as_str();
                        Some((rewrite_dest, (slot_alias, root_prefix)))
                    }
                    None => {
                        let alias = buyer_alias.as_deref()?;
                        Some((rewrite_dest, (alias, target_root_prefix.as_str())))
                    }
                }
            })
            .collect()
    } else {
        HashMap::new()
    };

    let src_to_dest: HashMap<&str, &str> = files
        .iter()
        .enumerate()
        .map(|(idx, (source, _))| (source.as_str(), rewrite_dests[idx].as_str()))
        .collect();
    let dest_files: HashSet<&str> = rewrite_dests.iter().map(String::as_str).collect();

    let source_content = plan::SourceContent {
        configured: lpm_config.is_some(),
        author_alias: author_alias.as_deref(),
        buyer_alias: if uses_slots {
            None
        } else {
            buyer_alias.as_deref()
        },
        src_to_dest: &src_to_dest,
        dest_files: &dest_files,
        dest_buyer_aliases: uses_slots.then_some(&dest_buyer_aliases_map),
        unslotted_dest_prefix: (uses_slots
            && has_unslotted_files
            && !target_root_prefix.is_empty())
        .then_some(target_root_prefix.as_str()),
        fallback_prefix_rewriter: fallback_prefix_rewriter.as_ref(),
        selection: selection.as_ref(),
    };
    // Allow re-adding a package that already owns a sensitive root file without
    // `--force` only when the file on disk is unmodified and the incoming
    // package delivers the exact same bytes (i.e. a no-op skip). Backfill
    // layers on a temporary copy of touched sensitive files so pre-v4 or mixed
    // stacks compute `shadowed_by_higher_layer` identically to real delivery.
    let mut owned_unchanged_sensitive: HashSet<PathBuf> = HashSet::new();
    if !force {
        let this_package = target.json_name();
        let planned_declared_paths: HashSet<PathBuf> = planned_destinations
            .iter()
            .map(|p| crate::added_sources_state::manifest_path_for_file(project_dir, p))
            .collect();
        let mut sensitive_ids: HashSet<String> = HashSet::new();
        for dest_path in &planned_destinations {
            if paths::sensitive_root_target_reason_with_workspace(
                &project_root_canonical,
                project_ctx.workspace_matcher.as_ref(),
                dest_path,
            )
            .is_some()
            {
                let mp = crate::added_sources_state::manifest_path_for_file(project_dir, dest_path);
                let id = shadcn::adapter::portable_manifest_identity(&mp);
                // Mirror native delivery & preview: backfill only when a
                // touched sensitive file mixes layered and unlayered owners.
                let mut has_layered = false;
                let mut has_unlayered = false;
                for rec in added_sources_state.packages.values() {
                    for (other_path, other_f) in &rec.files {
                        if other_f.action.is_some()
                            && shadcn::adapter::portable_manifest_identity(other_path) == id
                            && shadcn::adapter::same_physical_manifest_file(
                                &project_root_canonical,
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
                    sensitive_ids.insert(id);
                }
            }
        }
        let sensitive_check_packages = if sensitive_ids.is_empty() {
            None
        } else {
            let mut tmp_packages = added_sources_state.packages.clone();
            let mut empty_prevs: Vec<Option<crate::added_sources_state::AddedSourceRecord>> =
                Vec::new();
            shadcn::adapter::backfill_layers_for_touched_files(
                &project_root_canonical,
                &sensitive_ids,
                &mut tmp_packages,
                &[],
                &mut empty_prevs,
            )?;
            Some(tmp_packages)
        };
        let check_packages = sensitive_check_packages
            .as_ref()
            .unwrap_or(&added_sources_state.packages);
        let check_prev_record = check_packages.get(&this_package);
        let check_prev_by_id = check_prev_record.map(index_record_files_by_id);
        for (idx, ((src_rel, _), dest_path)) in
            files.iter().zip(planned_destinations.iter()).enumerate()
        {
            if paths::sensitive_root_target_reason_with_workspace(
                &project_root_canonical,
                project_ctx.workspace_matcher.as_ref(),
                dest_path,
            )
            .is_none()
            {
                continue;
            }
            let rewrite_dest = rewrite_dests[idx].as_str();
            let is_template = file_is_template[idx];
            let manifest_path =
                crate::added_sources_state::manifest_path_for_file(project_dir, dest_path);
            let previous_file = check_prev_record
                .zip(check_prev_by_id.as_ref())
                .map(|(record, by_id)| {
                    find_native_previous_file(
                        &project_root_canonical,
                        record,
                        by_id,
                        &planned_declared_paths,
                        &manifest_path,
                    )
                })
                .transpose()?
                .flatten()
                .map(|(_, f)| f);
            let shadowed_by_higher_layer = if let Some(prev_l) = previous_file
                .filter(|f| f.action.is_some())
                .and_then(|f| f.layer)
            {
                let mut shadowed = false;
                'shadow_check: for (pkg, rec) in check_packages {
                    if pkg == &this_package {
                        continue;
                    }
                    for (other_path, other_file) in &rec.files {
                        if other_file.action.is_some()
                            && other_file.layer.is_some_and(|l| l > prev_l)
                            && shadcn::adapter::same_physical_manifest_file(
                                &project_root_canonical,
                                other_path,
                                &manifest_path,
                            )?
                        {
                            shadowed = true;
                            break 'shadow_check;
                        }
                    }
                }
                shadowed
            } else {
                false
            };
            let is_unchanged = if !shadowed_by_higher_layer && let Some(previous) = previous_file {
                let planned_digest_opt = if dry_run {
                    swift_traversal.preview.planned_digest(dest_path)
                } else {
                    None
                };
                let current_digest_opt = if let Some(planned) = planned_digest_opt {
                    planned.map(str::to_string)
                } else if dest_path
                    .symlink_metadata()
                    .is_ok_and(|meta| !lpm_common::is_symlink_or_junction(&meta) && meta.is_file())
                {
                    Some(crate::added_sources_state::digest_file(dest_path)?)
                } else {
                    None
                };
                if let Some(current_digest) = current_digest_opt
                    && plan::managed_file_matches(Some(previous), Some(current_digest.as_str()))
                {
                    let src_path = temp_dir.path().join(src_rel);
                    let mut ignored_imports = HashSet::new();
                    let prepared = source_content.prepare(
                        &src_path,
                        src_rel,
                        rewrite_dest,
                        is_template,
                        &mut ignored_imports,
                    )?;
                    let incoming_digest = if let Some(text) = prepared.as_deref() {
                        crate::added_sources_state::digest_bytes(text.as_bytes())
                    } else {
                        crate::added_sources_state::digest_file(&src_path)?
                    };
                    previous.installed_digest.as_deref() == Some(incoming_digest.as_str())
                } else {
                    false
                }
            } else {
                false
            };
            if is_unchanged {
                owned_unchanged_sensitive.insert(manifest_path);
            } else {
                paths::check_sensitive_root_action(
                    &project_root_canonical,
                    project_ctx.workspace_matcher.as_ref(),
                    dest_path,
                    "write",
                    force,
                )?;
            }
        }
        // Refuse removing or restoring a previously owned sensitive root file
        // on upgrade without `--force`, while allowing `Preserve` (user-edited)
        // and `Forget` (already deleted) since neither mutates the file.
        if let Some(previous) = existing_package_record {
            let planned_manifest_paths: HashSet<PathBuf> = planned_destinations
                .iter()
                .map(|path| crate::added_sources_state::manifest_path_for_file(project_dir, path))
                .collect();
            let mut planned_by_id: HashMap<String, Vec<&PathBuf>> = HashMap::new();
            for p in &planned_manifest_paths {
                planned_by_id
                    .entry(shadcn::adapter::portable_manifest_identity(p))
                    .or_default()
                    .push(p);
            }
            let this_package = target.json_name();
            for (stale_rel, previous_file) in &previous.files {
                if planned_manifest_paths.contains(stale_rel) {
                    continue;
                }
                let mut aliases_planned = false;
                if let Some(cands) =
                    planned_by_id.get(&shadcn::adapter::portable_manifest_identity(stale_rel))
                {
                    for planned_path in cands {
                        if shadcn::adapter::same_physical_manifest_file(
                            &project_root_canonical,
                            planned_path,
                            stale_rel,
                        )? {
                            aliases_planned = true;
                            break;
                        }
                    }
                }
                if aliases_planned {
                    continue;
                }
                let stale_abs = project_root_canonical.join(stale_rel);
                if paths::sensitive_root_target_reason_with_workspace(
                    &project_root_canonical,
                    project_ctx.workspace_matcher.as_ref(),
                    &stale_abs,
                )
                .is_none()
                {
                    continue;
                }
                let mut owned_elsewhere = false;
                'other_pkgs: for (pkg, rec) in &added_sources_state.packages {
                    if pkg == &this_package {
                        continue;
                    }
                    for other_path in rec.files.keys() {
                        if shadcn::adapter::same_physical_manifest_file(
                            &project_root_canonical,
                            other_path,
                            stale_rel,
                        )? {
                            owned_elsewhere = true;
                            break 'other_pkgs;
                        }
                    }
                }
                if owned_elsewhere || previous_file.installed_digest.is_none() {
                    continue;
                }
                let current_digest = if dry_run
                    && let Some(planned) = swift_traversal.preview.planned_digest(&stale_abs)
                {
                    planned.map(str::to_string)
                } else {
                    match std::fs::symlink_metadata(&stale_abs) {
                        Ok(meta)
                            if !lpm_common::is_symlink_or_junction(&meta) && meta.is_file() =>
                        {
                            Some(crate::added_sources_state::digest_file(&stale_abs)?)
                        }
                        Ok(_) => Some(String::new()),
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                        Err(error) => return Err(LpmError::Io(error)),
                    }
                };
                match plan::stale_file_action(
                    owned_elsewhere,
                    previous_file,
                    current_digest.as_deref(),
                ) {
                    plan::StaleFileAction::Remove => {
                        paths::check_sensitive_root_action(
                            &project_root_canonical,
                            project_ctx.workspace_matcher.as_ref(),
                            &stale_abs,
                            "remove",
                            force,
                        )?;
                    }
                    plan::StaleFileAction::Restore => {
                        let has_local_backup = if dry_run
                            && let Some(v) = swift_traversal
                                .preview
                                .virtual_has_local_backup(&this_package, stale_rel)
                        {
                            v
                        } else if let Some(bp) = previous_file.backup_path.as_deref()
                            && let Ok(rel) =
                                crate::added_sources_state::validate_recorded_backup_path(
                                    &this_package,
                                    stale_rel,
                                    bp,
                                )
                        {
                            crate::added_sources_state::local_backup(
                                &project_root_canonical,
                                &rel,
                                previous_file.backup_digest.as_deref(),
                            )?
                            .is_some()
                        } else {
                            true
                        };
                        if has_local_backup {
                            paths::check_sensitive_root_action(
                                &project_root_canonical,
                                project_ctx.workspace_matcher.as_ref(),
                                &stale_abs,
                                "restore",
                                force,
                            )?;
                        }
                    }
                    plan::StaleFileAction::Preserve | plan::StaleFileAction::Forget => {}
                }
            }
        }
    }
    // When `--update` needs a 3-way merge base that is absent from `.lpm/added-source-bases/`
    // (for example, in a freshly cloned checkout), reconstruct the exact recorded
    // previous version from the registry and accept reconstructed bytes ONLY when
    // their SHA-256 digest matches the committed `installed_digest`.
    let mut prepared_content_cache: Vec<Option<(Option<String>, HashSet<String>)>> =
        vec![None; files.len()];
    let reconstructed_bases: HashMap<String, Vec<u8>> = if update_options.enabled
        && !force
        && update_options.strategy != merge::MergeStrategy::Theirs
        && let Some(prev_record) = added_sources_state.package(&target.json_name())
    {
        let mut needed_digests: HashSet<String> = HashSet::new();
        for (idx, ((src_rel, _), dest_path)) in files.iter().zip(&planned_destinations).enumerate()
        {
            let is_regular = dest_path
                .symlink_metadata()
                .is_ok_and(|m| !lpm_common::is_symlink_or_junction(&m) && m.is_file());
            if !is_regular {
                continue;
            }
            let mp = crate::added_sources_state::manifest_path_for_file(project_dir, dest_path);
            let Some(prev_f) = prev_record.files.get(&mp) else {
                continue;
            };
            let Some(prev_digest) = prev_f.installed_digest.as_deref() else {
                continue;
            };
            let current_digest = crate::added_sources_state::digest_file(dest_path).ok();
            if current_digest.as_deref() == Some(prev_digest) {
                continue;
            }
            let mut ext_tmp = HashSet::new();
            let src_path = temp_dir.path().join(src_rel);
            let prepared = source_content.prepare(
                &src_path,
                src_rel,
                &rewrite_dests[idx],
                file_is_template[idx],
                &mut ext_tmp,
            )?;
            let incoming_digest = match &prepared {
                Some(text) => crate::added_sources_state::digest_bytes(text.as_bytes()),
                None => crate::added_sources_state::digest_file(&src_path)?,
            };
            prepared_content_cache[idx] = Some((prepared, ext_tmp));
            if incoming_digest != prev_digest
                && merge::read_cached_base(&project_root_canonical, prev_digest).is_none()
            {
                needed_digests.insert(prev_digest.to_string());
            }
        }
        if needed_digests.is_empty() {
            HashMap::new()
        } else {
            reconstruct_verified_previous_npm_bases(
                client,
                &route_table,
                &target,
                project_dir,
                project_ctx,
                prev_record,
                &metadata_version_tarballs,
                &target_dir,
                &buyer_alias,
                &slot_buyer_aliases,
                &slot_root_prefixes,
                &target_root_prefix,
                &fallback_prefix_rewriter,
                &needed_digests,
                dry_run,
            )
            .await
        }
    } else {
        HashMap::new()
    };

    if dry_run {
        let preview_recorded_install_path = if !needs_target_dir {
            remembered_install_path.clone()
        } else if lpm_config.is_none()
            || target_dir != default_dir_without_memory
            || remembered_install_path.is_some()
        {
            target_root_planned
                .strip_prefix(&project_root_canonical)
                .ok()
                .map(|p| {
                    if p.as_os_str().is_empty() {
                        PathBuf::from(".")
                    } else {
                        p.to_path_buf()
                    }
                })
        } else {
            None
        };
        let mut preview_recorded_slot_paths: std::collections::BTreeMap<String, PathBuf> =
            std::collections::BTreeMap::new();
        for (&slot, (_, planned_root)) in &slot_base_dirs {
            if let Ok(rel) = planned_root.strip_prefix(&project_root_canonical) {
                let stored = if rel.as_os_str().is_empty() {
                    PathBuf::from(".")
                } else {
                    rel.to_path_buf()
                };
                preview_recorded_slot_paths.insert(slot.as_str().to_string(), stored);
            }
        }
        preview::plan_package(
            project_dir,
            temp_dir.path(),
            &target_dir,
            &files,
            &file_is_template,
            &rewrite_dests,
            &display_dests,
            &planned_destinations,
            &source_content,
            force,
            yes,
            json_output,
            &target,
            &version,
            no_install_deps,
            &planned_dependency_entries,
            &delivered_answers,
            preview_recorded_install_path,
            preview_recorded_slot_paths,
            update_options,
            &reconstructed_bases,
            &mut swift_traversal.preview,
        )?;
        if ecosystem == "swift" {
            handle_swift_lpm_deps(
                client,
                project_dir,
                project_ctx,
                &ver_meta,
                yes,
                json_output,
                force,
                true,
                no_install_deps,
                skills,
                no_engine_strict,
                update_options,
                swift_traversal,
            )
            .await?
            .completion
            .into_result(lpm_common::PoolAttributionRetry::ProjectInstall)?;
        }
        if emit_output {
            swift_traversal.preview.ensure_unchanged()?;
            let (warnings, warning_details) = if json_output {
                (
                    swift_traversal.take_warnings(),
                    swift_traversal.take_warning_details(),
                )
            } else {
                (Vec::new(), Vec::new())
            };
            display::print_dry_run(
                &mut swift_traversal.preview.packages,
                json_output,
                firewall_json,
                socket_firewall_json,
                firewall_bypass_report.take().security_json(),
                warnings,
                warning_details,
            )?;
            return Ok(RunLockedOutcome {
                completion: crate::commands::install::InstallCompletion::confirmed(),
                item_json: None,
                dry_run_preview: None,
                needs_skill_reconciliation: false,
                merge_conflicts: Vec::new(),
            });
        }
        let mut dry_run_preview = None;
        if matches!(request, AddRequest::CommandLine(_)) {
            swift_traversal.preview.ensure_unchanged()?;
            let mut previews = std::mem::take(&mut swift_traversal.preview.packages).into_iter();
            if let Some(mut root) = previews.next() {
                root.source_dependencies.extend(previews);
                root.firewall = firewall_json;
                root.socket_firewall = socket_firewall_json;
                root.security = firewall_bypass_report.take().security_json();
                dry_run_preview = Some(root);
            }
        }
        return Ok(RunLockedOutcome {
            completion: crate::commands::install::InstallCompletion::confirmed(),
            item_json: None,
            dry_run_preview,
            needs_skill_reconciliation: false,
            merge_conflicts: Vec::new(),
        });
    }

    if !json_output && ver_meta.has_security_issues() {
        print_security_warnings(&target.display(), &version, &ver_meta);
    }

    // Destination validation first runs without filesystem mutations.
    // The transaction then owns every directory creation, file write, and
    // dependency mutation through the final install.
    let mut copied = 0;
    let mut skipped = 0;
    let mut file_actions: Vec<(&str, &str, &'static str)> = Vec::with_capacity(files.len());
    let mut tracked_files = Vec::with_capacity(files.len());
    let mut collected_external_imports = HashSet::new();
    let mut created_directories_this_run = BTreeSet::new();

    let added_sources_state_paths = crate::added_sources_state::state_paths(project_dir);
    let install_hash_path = project_dir.join(".lpm").join("install-hash");

    // `package.json` and lockfiles are snapshotted lazily right before
    // dependency reconciliation/install runs so dependency-free or early-failing
    // targets never overwrite unrelated manifest or lockfile edits on rollback.
    let mut tx = crate::manifest_tx::ManifestTransaction::snapshot_install_state(
        &[],
        &[],
        &[install_hash_path.as_path()],
    )
    .map_err(|e| {
        LpmError::Io(std::io::Error::new(
            e.kind(),
            format!("failed to snapshot install state: {e}"),
        ))
    })?;
    // The record was read before the questions, so a change made while
    // they were open stops the add instead of being overwritten, and arming
    // the guard immediately protects concurrent edits made during dependency
    // installation or skill fetches.
    let mut had_legacy_state = false;
    for (path, bytes) in added_sources_state_snapshot.files {
        if path == added_sources_state_paths[1] && bytes.is_some() {
            had_legacy_state = true;
        }
        match bytes {
            Some(bytes) => {
                let guard_bytes = bytes.clone();
                tx.snapshot_path_with_bytes_if_unchanged(&path, bytes)
                    .and_then(|()| tx.restore_only_if_unchanged(&path, &guard_bytes))
            }
            None => tx.snapshot_missing_path_if_unchanged(&path),
        }
        .map_err(|error| {
            LpmError::Io(std::io::Error::new(
                error.kind(),
                format!(
                    "failed to snapshot source package record '{}': {error}",
                    path.display()
                ),
            ))
        })?;
    }
    let package_state_key = target.json_name();
    let mut previous_package_record = added_sources_state.take_package(&package_state_key);
    let mut created_directories = previous_package_record
        .as_ref()
        .map(|record| record.created_directories.clone())
        .unwrap_or_default();

    let mut created_directory_rollback = CreatedDirectoryRollback::new(&project_root_canonical)?;
    crate::install_recovery::enable_source_recovery();
    let destination_directories: HashSet<PathBuf> = files
        .iter()
        .enumerate()
        .filter_map(|(idx, (_, destination))| {
            let base_dir = planned_file_base_dirs[idx].0;
            base_dir.join(destination).parent().map(Path::to_path_buf)
        })
        .collect();
    let mut missing_directories: Vec<PathBuf> = destination_directories
        .iter()
        .flat_map(|directory| directories_to_create(&project_root_canonical, directory))
        .collect();
    missing_directories.sort_unstable();
    missing_directories.dedup();
    crate::install_recovery::record_source_directories(&missing_directories)?;
    let prepared_destinations = (|| {
        let target_root_canonical = if has_unslotted_files {
            prepare_safe_dest_parent_tracked(
                &target_dir,
                &project_root_canonical,
                &mut created_directory_rollback,
                |directory| {
                    created_directories_this_run.insert(
                        crate::added_sources_state::manifest_path_for_file(project_dir, directory),
                    );
                },
            )?
        } else {
            target_root_planned.clone()
        };
        let mut slot_roots_canonical: std::collections::BTreeMap<
            lpm_source_config::FileSlot,
            PathBuf,
        > = std::collections::BTreeMap::new();
        let mut any_root_changed = target_root_canonical != target_root_planned;
        for (&slot, (slot_dir, planned_slot_root)) in &slot_base_dirs {
            let canonical_slot = prepare_safe_dest_parent_tracked(
                slot_dir,
                &project_root_canonical,
                &mut created_directory_rollback,
                |directory| {
                    created_directories_this_run.insert(
                        crate::added_sources_state::manifest_path_for_file(project_dir, directory),
                    );
                },
            )?;
            if canonical_slot != *planned_slot_root {
                any_root_changed = true;
            }
            slot_roots_canonical.insert(slot, canonical_slot);
        }
        let canonical_file_base_dirs: Vec<(&Path, &Path)> = file_slots
            .iter()
            .map(|slot| match slot {
                Some(s) => (
                    slot_base_dirs[s].0.as_path(),
                    slot_roots_canonical[s].as_path(),
                ),
                None => (target_dir.as_path(), target_root_canonical.as_path()),
            })
            .collect();
        let mut canonical_parents = HashMap::<(PathBuf, PathBuf), PathBuf>::new();
        let validated_destinations = if !any_root_changed {
            planned_destinations
        } else {
            validate_destination_plan(
                project_dir,
                &project_root_canonical,
                project_ctx.workspace_matcher.as_ref(),
                &canonical_file_base_dirs,
                &files,
                previous_package_record.as_ref(),
                None,
                force,
            )?
        };
        let final_dest_paths = validated_destinations
            .into_iter()
            .enumerate()
            .map(|(idx, validated)| {
                let base_root_canonical = canonical_file_base_dirs[idx].1;
                let parent = validated.parent().ok_or_else(|| {
                    LpmError::SourcePackage(format!(
                        "destination '{}' has no parent",
                        validated.display()
                    ))
                })?;
                let cache_key = (base_root_canonical.to_path_buf(), parent.to_path_buf());
                let parent_canonical = if let Some(canonical) = canonical_parents.get(&cache_key) {
                    canonical.clone()
                } else {
                    let canonical = prepare_safe_dest_parent_tracked(
                        parent,
                        base_root_canonical,
                        &mut created_directory_rollback,
                        |directory| {
                            created_directories_this_run.insert(
                                crate::added_sources_state::manifest_path_for_file(
                                    project_dir,
                                    directory,
                                ),
                            );
                        },
                    )?;
                    canonical_parents.insert(cache_key, canonical.clone());
                    canonical
                };
                let file_name = validated.file_name().ok_or_else(|| {
                    LpmError::SourcePackage(format!(
                        "destination '{}' has no file name",
                        validated.display()
                    ))
                })?;
                let candidate = parent_canonical.join(file_name);
                if let Ok(meta) = candidate.symlink_metadata()
                    && lpm_common::is_symlink_or_junction(&meta)
                {
                    return Err(LpmError::SourcePackage(format!(
                        "destination '{}' is a symlink",
                        candidate.display()
                    )));
                }
                Ok::<PathBuf, LpmError>(candidate)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut final_identities = HashSet::with_capacity(final_dest_paths.len());
        for destination in &final_dest_paths {
            validate_source_delivery_namespace(&project_root_canonical, destination)?;
            let manifest_path =
                crate::added_sources_state::manifest_path_for_file(project_dir, destination);
            if !owned_unchanged_sensitive.contains(&manifest_path) {
                paths::check_sensitive_root_action(
                    &project_root_canonical,
                    project_ctx.workspace_matcher.as_ref(),
                    destination,
                    "write",
                    force,
                )?;
            }
            let identity = portable_destination_identity(destination);
            if !final_identities.insert(identity) {
                return Err(LpmError::SourcePackage(format!(
                    "source package resolves multiple files to destination '{}'",
                    destination.display()
                )));
            }
        }
        Ok::<_, LpmError>((
            target_root_canonical,
            slot_roots_canonical,
            final_dest_paths,
        ))
    })();
    let (target_root_canonical, slot_roots_canonical, final_dest_paths) =
        match prepared_destinations {
            Ok(prepared) => prepared,
            Err(error) => {
                created_directory_rollback.rollback_best_effort();
                return Err(error);
            }
        };
    let declared_manifest_paths: HashSet<PathBuf> = final_dest_paths
        .iter()
        .map(|path| crate::added_sources_state::manifest_path_for_file(project_dir, path))
        .collect();

    let mut other_owners_by_id: HashMap<String, Vec<(String, PathBuf)>> = HashMap::new();
    for (other_pkg, other_rec) in &added_sources_state.packages {
        for other_path in other_rec.files.keys() {
            other_owners_by_id
                .entry(shadcn::adapter::portable_manifest_identity(other_path))
                .or_default()
                .push((other_pkg.clone(), other_path.clone()));
        }
    }
    let previous_record_by_id = previous_package_record
        .as_ref()
        .map(index_record_files_by_id);
    // If any declared file mixes layered (`Some(layer)`) and unlayered (`None`)
    // active owners (e.g. merged legacy + v4 state), backfill layers on those
    // touched files before computing shadowing or unwinding.
    {
        let mut mixed_ids: HashSet<String> = HashSet::new();
        for mp in &declared_manifest_paths {
            let id = shadcn::adapter::portable_manifest_identity(mp);
            let mut has_layered = false;
            let mut has_unlayered = false;
            if let Some(prev_f) = previous_package_record
                .as_ref()
                .zip(previous_record_by_id.as_ref())
                .map(|(rec, by_id)| {
                    find_native_previous_file(
                        &project_root_canonical,
                        rec,
                        by_id,
                        &declared_manifest_paths,
                        mp,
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
            if let Some(cands) = other_owners_by_id.get(&id) {
                for (other_pkg, other_path) in cands {
                    let Some(other_f) = added_sources_state
                        .packages
                        .get(other_pkg)
                        .and_then(|rec| rec.files.get(other_path))
                    else {
                        continue;
                    };
                    if other_f.action.is_some()
                        && shadcn::adapter::same_physical_manifest_file(
                            &project_root_canonical,
                            other_path,
                            mp,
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
            shadcn::adapter::backfill_layers_for_touched_files(
                &project_root_canonical,
                &mixed_ids,
                &mut added_sources_state.packages,
                &[package_state_key.as_str()],
                std::slice::from_mut(&mut previous_package_record),
            )?;
        }
    }
    let mut obsolete_transferred_backups: Vec<PathBuf> = Vec::new();

    // Writes use the prepared canonical paths. Re-resolving authored paths
    // here would reintroduce package-controlled link traversal.
    let mut merge_conflicts: Vec<String> = Vec::new();
    let mut had_unmerged_missing_base = false;
    for (idx, ((src_rel, _), dest_path)) in files.iter().zip(final_dest_paths.iter()).enumerate() {
        let rewrite_dest = rewrite_dests[idx].as_str();
        let display_dest = display_dests[idx].as_str();
        let is_template = file_is_template[idx];
        let src_path = temp_dir.path().join(src_rel);

        // A file kept because of a conflict leaves its imports out of the
        // notice: they never reach the project. Reuse any content already
        // prepared during base reconstruction so each file is prepared at most once.
        let (content, file_imports) = if let Some(cached) = prepared_content_cache[idx].take() {
            cached
        } else {
            let mut imports = HashSet::new();
            let prepared = source_content.prepare(
                &src_path,
                src_rel,
                rewrite_dest,
                is_template,
                &mut imports,
            )?;
            (prepared, imports)
        };
        let final_content = content.as_deref();

        let dest_existed = dest_path.exists();
        let manifest_path =
            crate::added_sources_state::manifest_path_for_file(project_dir, dest_path);
        let matched_prev = previous_package_record
            .as_ref()
            .zip(previous_record_by_id.as_ref())
            .map(|(record, by_id)| {
                find_native_previous_file(
                    &project_root_canonical,
                    record,
                    by_id,
                    &declared_manifest_paths,
                    &manifest_path,
                )
            })
            .transpose()?
            .flatten()
            .map(|(p, f)| (p.clone(), f.clone()));
        let prev_manifest_path = matched_prev
            .as_ref()
            .map_or_else(|| manifest_path.clone(), |(p, _)| p.clone());
        let previous_file = matched_prev.map(|(_, f)| f);
        let manifest_id = shadcn::adapter::portable_manifest_identity(&manifest_path);
        let mut other_max_layer: Option<u64> = None;
        let mut physical_others: Vec<(String, PathBuf)> = Vec::new();
        if let Some(cands) = other_owners_by_id.get(&manifest_id) {
            for (other_pkg, other_path) in cands {
                let Some(other_file) = added_sources_state
                    .packages
                    .get(other_pkg)
                    .and_then(|rec| rec.files.get(other_path))
                else {
                    continue;
                };
                if other_file.action.is_none() {
                    continue;
                }
                if shadcn::adapter::same_physical_manifest_file(
                    &project_root_canonical,
                    other_path,
                    &manifest_path,
                )? {
                    if let Some(l) = other_file.layer {
                        other_max_layer = Some(other_max_layer.map_or(l, |cur| cur.max(l)));
                    }
                    physical_others.push((other_pkg.clone(), other_path.clone()));
                }
            }
        }
        let prev_layer = previous_file
            .as_ref()
            .filter(|p| p.action.is_some())
            .and_then(|p| p.layer);
        let shadowed_by_higher_layer = prev_layer
            .zip(other_max_layer)
            .is_some_and(|(pl, other_max)| other_max > pl);
        let has_other_at_prev_layer = prev_layer.is_some_and(|pl| {
            physical_others.iter().any(|(other_pkg, other_path)| {
                added_sources_state
                    .packages
                    .get(other_pkg)
                    .and_then(|rec| rec.files.get(other_path))
                    .is_some_and(|f| f.layer == Some(pl))
            })
        });
        let current_digest = (dest_existed
            && (previous_file.is_some() || !physical_others.is_empty()))
        .then(|| crate::added_sources_state::digest_file(dest_path))
        .transpose()?;
        let previous_is_current = !shadowed_by_higher_layer
            && plan::managed_file_matches(previous_file.as_ref(), current_digest.as_deref());

        if previous_is_current {
            let incoming_digest = if let Some(text) = final_content {
                crate::added_sources_state::digest_bytes(text.as_bytes())
            } else {
                crate::added_sources_state::digest_file(&src_path)?
            };
            let previous = previous_file.as_ref().expect("checked above");
            if previous.installed_digest.as_deref() == Some(incoming_digest.as_str()) {
                let tracked = if prev_manifest_path != manifest_path {
                    shadcn::adapter::transfer_file_provenance(
                        &project_root_canonical,
                        &package_state_key,
                        &package_state_key,
                        &prev_manifest_path,
                        &manifest_path,
                        Some(Path::new(src_rel)),
                        previous,
                        &mut tx,
                        &mut obsolete_transferred_backups,
                    )?
                } else {
                    validate_previous_file_provenance(
                        project_dir,
                        &package_state_key,
                        &prev_manifest_path,
                        previous,
                    )?;
                    let mut tracked = previous.clone();
                    tracked.source = Some(PathBuf::from(src_rel));
                    tracked
                };
                tracked_files.push((manifest_path, tracked));
                collected_external_imports.extend(file_imports);
                skipped += 1;
                file_actions.push((src_rel.as_str(), display_dest, "skip"));
                continue;
            }
        }

        // Defense-in-depth TOCTOU check: an unchanged-only sensitive-root
        // allowlist entry must never reach a write or interactive overwrite.
        if !force && owned_unchanged_sensitive.contains(&manifest_path) {
            paths::check_sensitive_root_action(
                &project_root_canonical,
                project_ctx.workspace_matcher.as_ref(),
                dest_path,
                "write",
                force,
            )?;
        }

        // Check for conflicts using 3-way merge (under `--update`) or diff-aware resolution.
        let mut merged_write_override: Option<(Vec<u8>, Vec<u8>, &'static str)> = None;
        let mut force_overwrite_binary = false;
        if dest_existed && !previous_is_current {
            if update_options.enabled
                && !force
                && !shadowed_by_higher_layer
                && let Some(prev_digest) = previous_file
                    .as_ref()
                    .and_then(|p| p.installed_digest.as_deref())
            {
                let theirs_opt = match final_content {
                    Some(text) => Some(text.as_bytes().to_vec()),
                    None => merge::read_bounded_text_file(&src_path),
                };
                let incoming_digest_for_merge = match &theirs_opt {
                    Some(bytes) => crate::added_sources_state::digest_bytes(bytes),
                    None => crate::added_sources_state::digest_file(&src_path)?,
                };
                let ours_opt = merge::read_bounded_text_file(dest_path);
                if ours_opt
                    .as_deref()
                    .is_some_and(merge::contains_conflict_markers)
                {
                    merge_conflicts.push(display_dest.to_string());
                    let warning = format!(
                        "'{}' already contains unresolved conflict markers; resolve them or pass --force",
                        display_dest
                    );
                    if !json_output {
                        output::warn(&warning);
                    }
                    swift_traversal.push_warning(warning);
                    had_unmerged_missing_base = true;
                    skipped += 1;
                    if let Some(previous) = previous_file.as_ref() {
                        tracked_files.push((prev_manifest_path, previous.clone()));
                    }
                    file_actions.push((src_rel.as_str(), display_dest, "conflict"));
                    continue;
                }
                if incoming_digest_for_merge == prev_digest {
                    if let Some(theirs_bytes) = &theirs_opt {
                        let _ = merge::write_cached_base(&project_root_canonical, theirs_bytes);
                    }
                    collected_external_imports.extend(file_imports);
                    skipped += 1;
                    if let Some(previous) = previous_file.as_ref() {
                        tracked_files.push((prev_manifest_path, previous.clone()));
                    }
                    file_actions.push((src_rel.as_str(), display_dest, "skip"));
                    continue;
                }
                if let Some(base_bytes) =
                    merge::read_cached_base(&project_root_canonical, prev_digest)
                        .or_else(|| reconstructed_bases.get(prev_digest).cloned())
                {
                    if let (Some(ours_bytes), Some(theirs_bytes)) = (ours_opt, theirs_opt) {
                        match merge::three_way_merge(
                            &base_bytes,
                            &ours_bytes,
                            &theirs_bytes,
                            update_options.strategy,
                        ) {
                            merge::ThreeWayMergeResult::NoChange => {
                                let _ = merge::write_cached_base(
                                    &project_root_canonical,
                                    &theirs_bytes,
                                );
                                collected_external_imports.extend(file_imports);
                                skipped += 1;
                                if let Some(previous) = previous_file.as_ref() {
                                    let mut updated_prev = previous.clone();
                                    updated_prev.installed_digest = Some(
                                        crate::added_sources_state::digest_bytes(&theirs_bytes),
                                    );
                                    tracked_files.push((prev_manifest_path, updated_prev));
                                }
                                file_actions.push((src_rel.as_str(), display_dest, "skip"));
                                continue;
                            }
                            merge::ThreeWayMergeResult::Clean(merged) => {
                                merged_write_override = Some((merged, theirs_bytes, "merged"));
                            }
                            merge::ThreeWayMergeResult::ResolvedOurs(ours) => {
                                merged_write_override = Some((ours, theirs_bytes, "merged"));
                            }
                            merge::ThreeWayMergeResult::ResolvedTheirs(theirs) => {
                                merged_write_override = Some((theirs, theirs_bytes, "overwrite"));
                            }
                            merge::ThreeWayMergeResult::Conflicted(marked) => {
                                merge_conflicts.push(display_dest.to_string());
                                merged_write_override = Some((marked, theirs_bytes, "conflict"));
                            }
                            merge::ThreeWayMergeResult::AlreadyConflicted => {
                                merge_conflicts.push(display_dest.to_string());
                                let warning = format!(
                                    "'{}' already contains unresolved conflict markers; resolve them or pass --force",
                                    display_dest
                                );
                                if !json_output {
                                    output::warn(&warning);
                                }
                                swift_traversal.push_warning(warning);
                                had_unmerged_missing_base = true;
                                skipped += 1;
                                if let Some(previous) = previous_file.as_ref() {
                                    tracked_files.push((prev_manifest_path, previous.clone()));
                                }
                                file_actions.push((src_rel.as_str(), display_dest, "conflict"));
                                continue;
                            }
                            merge::ThreeWayMergeResult::BinaryFallback => {
                                match update_options.strategy {
                                    merge::MergeStrategy::Theirs => {
                                        force_overwrite_binary = true;
                                    }
                                    merge::MergeStrategy::Ours | merge::MergeStrategy::Markers => {
                                        return Err(LpmError::SourcePackage(format!(
                                            "cannot 3-way merge '{}' (binary or exceeds merge size limit); re-run with --update --theirs or --force to take upstream",
                                            display_dest
                                        )));
                                    }
                                }
                            }
                        }
                    } else {
                        match update_options.strategy {
                            merge::MergeStrategy::Theirs => {
                                force_overwrite_binary = true;
                            }
                            merge::MergeStrategy::Ours | merge::MergeStrategy::Markers => {
                                return Err(LpmError::SourcePackage(format!(
                                    "cannot 3-way merge '{}' (binary or exceeds merge size limit); re-run with --update --theirs or --force to take upstream",
                                    display_dest
                                )));
                            }
                        }
                    }
                } else {
                    match update_options.strategy {
                        merge::MergeStrategy::Theirs => {
                            if let Some(theirs_bytes) = theirs_opt {
                                merged_write_override =
                                    Some((theirs_bytes.clone(), theirs_bytes, "overwrite"));
                            } else {
                                force_overwrite_binary = true;
                            }
                        }
                        merge::MergeStrategy::Ours | merge::MergeStrategy::Markers => {
                            return Err(LpmError::SourcePackage(format!(
                                "cannot 3-way merge '{}' (verified base for previous version is unavailable); re-run with --update --theirs or --force to take upstream",
                                display_dest
                            )));
                        }
                    }
                }
            }
            if merged_write_override.is_none() && !force_overwrite_binary {
                let action = handle_file_conflict(
                    &src_path,
                    dest_path,
                    final_content,
                    force,
                    yes,
                    json_output,
                )?;
                match action {
                    ConflictAction::Unchanged | ConflictAction::Skip => {
                        let is_kept_conflict = matches!(action, ConflictAction::Skip);
                        if !is_kept_conflict {
                            collected_external_imports.extend(file_imports);
                        } else {
                            let warning = format!(
                                "kept {}: it differs from the package (use --force to overwrite)",
                                display_dest
                            );
                            if !json_output {
                                output::warn(&warning);
                            }
                            swift_traversal.push_warning(warning);
                        }
                        skipped += 1;
                        if let Some(previous) = previous_file.as_ref() {
                            tracked_files.push((prev_manifest_path, previous.clone()));
                        }
                        file_actions.push((
                            src_rel.as_str(),
                            display_dest,
                            if is_kept_conflict {
                                "kept_conflict"
                            } else {
                                "skip"
                            },
                        ));
                        continue;
                    }
                    ConflictAction::Overwrite => {
                        // Fall through to write
                    }
                }
            }
        }

        let mut relinked_to_top = false;
        if let Some(previous) = previous_file.as_ref().filter(|p| p.action.is_some())
            && prev_layer.is_some()
            && (shadowed_by_higher_layer || (!previous_is_current && has_other_at_prev_layer))
        {
            shadcn::adapter::unwind_single_owner_layer_in_state(
                &project_root_canonical,
                &package_state_key,
                &prev_manifest_path,
                previous,
                &physical_others,
                &mut added_sources_state.packages,
                &mut tx,
                &mut obsolete_transferred_backups,
            )?;
            relinked_to_top = true;
        }

        let max_layer = other_max_layer.unwrap_or(0).max(prev_layer.unwrap_or(0));
        let (source_action, backup_path, backup_digest, backup_mode, destination_snapshot) =
            if !relinked_to_top
                && let Some(previous) = previous_file
                    .as_ref()
                    .filter(|previous| previous.action.is_some())
            {
                if prev_manifest_path != manifest_path {
                    let adopted = shadcn::adapter::transfer_file_provenance(
                        &project_root_canonical,
                        &package_state_key,
                        &package_state_key,
                        &prev_manifest_path,
                        &manifest_path,
                        Some(Path::new(src_rel)),
                        previous,
                        &mut tx,
                        &mut obsolete_transferred_backups,
                    )?;
                    (
                        adopted
                            .action
                            .unwrap_or(crate::added_sources_state::AddedSourceFileAction::Create),
                        adopted.backup_path,
                        adopted.backup_digest,
                        adopted.backup_mode,
                        None,
                    )
                } else {
                    let (action, backup_path, backup_digest, backup_mode) =
                        validate_previous_file_provenance(
                            project_dir,
                            &package_state_key,
                            &manifest_path,
                            previous,
                        )?;
                    (action, backup_path, backup_digest, backup_mode, None)
                }
            } else {
                if !relinked_to_top
                    && previous_file.as_ref().is_some_and(|previous| {
                        previous.action.is_none()
                            && (previous.backup_path.is_some()
                                || previous.backup_digest.is_some()
                                || previous.backup_mode.is_some())
                    })
                {
                    return Err(LpmError::SourcePackage(format!(
                        "source state for '{}' has backup metadata without overwrite ownership",
                        manifest_path.display()
                    )));
                }
                if dest_existed {
                    let backup_path = crate::added_sources_state::backup_path_for_file(
                        &package_state_key,
                        &manifest_path,
                    );
                    let absolute_backup = project_root_canonical.join(&backup_path);
                    let backup_directories = absolute_backup
                        .parent()
                        .map(|directory| directories_to_create(&project_root_canonical, directory))
                        .unwrap_or_default();
                    crate::install_recovery::record_source_directories(&backup_directories)?;
                    tx.remove_dirs_on_rollback(backup_directories);
                    tx.snapshot_optional_path(&absolute_backup)
                        .map_err(|error| {
                            LpmError::Io(std::io::Error::new(
                                error.kind(),
                                format!(
                                    "failed to snapshot source backup '{}': {error}",
                                    absolute_backup.display()
                                ),
                            ))
                        })?;
                    let written_backup = crate::added_sources_state::write_backup(
                        project_dir,
                        &backup_path,
                        dest_path,
                    )?;
                    tx.restore_only_if_current(&absolute_backup)
                        .map_err(LpmError::Io)?;
                    let destination_snapshot =
                        std::fs::File::open(&absolute_backup).map_err(LpmError::Io)?;
                    (
                        crate::added_sources_state::AddedSourceFileAction::Overwrite,
                        Some(backup_path),
                        Some(written_backup.digest),
                        written_backup.original_mode,
                        Some(destination_snapshot),
                    )
                } else {
                    (
                        crate::added_sources_state::AddedSourceFileAction::Create,
                        None,
                        None,
                        None,
                        None,
                    )
                }
            };
        // Write (rewritten text or copy binary)
        let snapshot_result = if let Some(snapshot) = destination_snapshot {
            tx.snapshot_optional_path_from_file(dest_path, snapshot)
        } else {
            tx.snapshot_optional_path(dest_path)
        };
        snapshot_result.map_err(|error| {
            LpmError::Io(std::io::Error::new(
                error.kind(),
                format!(
                    "failed to snapshot destination '{}': {error}",
                    dest_path.display()
                ),
            ))
        })?;
        let source_mode = crate::added_sources_state::source_delivery_mode(&src_path)?;
        let (installed_digest, action_label) =
            if let Some((merged_bytes, upstream_bytes, merge_action)) = merged_write_override {
                let _ = merge::write_cached_base(&project_root_canonical, &upstream_bytes);
                use std::io::Write as _;
                crate::install_recovery::write_source_with(dest_path, source_mode, |file| {
                    file.write_all(&merged_bytes)
                })
                .map_err(LpmError::Io)?;
                (
                    crate::added_sources_state::digest_bytes(&upstream_bytes),
                    merge_action,
                )
            } else if let Some(text) = final_content {
                let _ = merge::write_cached_base(&project_root_canonical, text.as_bytes());
                use std::io::Write as _;
                crate::install_recovery::write_source_with(dest_path, source_mode, |file| {
                    file.write_all(text.as_bytes())
                })
                .map_err(LpmError::Io)?;
                (
                    crate::added_sources_state::digest_bytes(text.as_bytes()),
                    if dest_existed { "overwrite" } else { "create" },
                )
            } else {
                let _ = merge::write_cached_base_from_file(&project_root_canonical, &src_path);
                (
                    crate::added_sources_state::copy_file_atomic_with_mode(
                        &src_path,
                        dest_path,
                        source_mode,
                    )?,
                    if dest_existed { "overwrite" } else { "create" },
                )
            };
        tx.restore_only_if_current(dest_path)
            .map_err(LpmError::Io)?;
        collected_external_imports.extend(file_imports);
        copied += 1;
        if previous_is_current
            && !relinked_to_top
            && let Some(pl) = prev_layer
        {
            for (other_pkg, other_path) in &physical_others {
                if let Some(other_file) = added_sources_state
                    .packages
                    .get_mut(other_pkg)
                    .and_then(|rec| rec.files.get_mut(other_path))
                    && other_file.layer == Some(pl)
                    && other_file.installed_digest == current_digest
                {
                    other_file.installed_digest = Some(installed_digest.clone());
                }
            }
        }
        let file_layer = if relinked_to_top {
            Some(shadcn::adapter::checked_next_layer(max_layer)?)
        } else if let Some(pl) = prev_layer {
            Some(pl)
        } else if let Some(other_max) = other_max_layer {
            Some(shadcn::adapter::checked_next_layer(other_max)?)
        } else {
            None
        };
        tracked_files.push((
            manifest_path,
            crate::added_sources_state::AddedSourceFile {
                source: Some(PathBuf::from(src_rel)),
                installed_digest: Some(installed_digest),
                action: Some(source_action),
                backup_path,
                backup_digest,
                backup_mode,
                layer: file_layer,
            },
        ));
        file_actions.push((src_rel.as_str(), display_dest, action_label));
    }

    let empty_force_unshared = HashSet::new();
    let stale_changes = reconcile_stale_source_files(
        &project_root_canonical,
        project_ctx.workspace_matcher.as_ref(),
        &package_state_key,
        &added_sources_state,
        previous_package_record.as_ref(),
        &declared_manifest_paths,
        &empty_force_unshared,
        force,
        &mut tx,
        &mut tracked_files,
    )?;
    if !json_output {
        let unchanged_only = file_actions
            .iter()
            .filter(|(_, _, action)| *action == "skip")
            .count();
        print_file_changes(
            project_dir,
            &target_dir,
            &file_actions,
            &stale_changes,
            unchanged_only,
        );
    }

    let desired_dependency_names: HashSet<&str> = planned_dependency_entries
        .iter()
        .map(|dependency| dependency.name.as_str())
        .collect();
    let exclusively_owned_dependencies =
        exclusively_owned_dependencies(&added_sources_state, previous_package_record.as_ref());
    let mut removed_stale_dependencies = if no_install_deps {
        Vec::new()
    } else {
        reconcile_stale_dependencies(
            project_dir,
            &mut added_sources_state,
            previous_package_record.as_ref(),
            &desired_dependency_names,
            &mut tx,
        )?
    };

    // Handle dependencies.
    //
    // Gate: only when `lpm.config.json` is present. The legacy fallback
    // at `handle_dependencies` would read the package's
    // own `package.json#dependencies + peerDependencies` whenever
    // `lpm.config.json#dependencies` was absent — fine for source-shape
    // packages on lpm.dev, but a footgun for arbitrary npm tarballs:
    // `lpm add typescript --yes` would silently bloat the user's
    // `package.json` with TypeScript's transitive deps. Simple-path
    // (no `lpm.config.json`) keeps the download-manager contract:
    // copy bytes, surface external imports, let the user install deps
    // themselves.
    let dependency_outcome = if !no_install_deps && lpm_config.is_some() {
        handle_dependencies(
            client,
            &route_table,
            project_dir,
            &planned_dependency_entries,
            &DependencyOwnership {
                owned: &exclusively_owned_dependencies,
                held_by_others: added_sources_state
                    .packages
                    .values()
                    .flat_map(|record| record.dependencies.keys().cloned())
                    .collect(),
                placed_dev_by_others: added_sources_state
                    .packages
                    .values()
                    .flat_map(|record| &record.dependencies)
                    .filter(|(_, dependency)| {
                        dependency.inserted && dependency.section == "devDependencies"
                    })
                    .map(|(name, dependency)| (name.clone(), dependency.spec.clone()))
                    .collect(),
            },
            ecosystem,
            yes,
            json_output,
            no_engine_strict,
            skills,
            &mut tx,
            &firewall_bypass_report,
        )
        .await?
    } else if !no_install_deps && lpm_config.is_none() {
        // Simple path → no auto-install. The bare-imports notice
        // below surfaces what the user should add themselves.
        DependencyOutcome {
            requirements: Vec::new(),
            written: Vec::new(),
            completion: crate::commands::install::InstallCompletion::confirmed(),
            moved: Vec::new(),
            yielded: Vec::new(),
            ran_install: false,
        }
    } else {
        let count = planned_dependency_entries.len();
        if count > 0 && !json_output {
            install_ui::skipped_untrusted(&format!(
                "Skipped {count} dependencies (--no-install-deps)"
            ));
        }
        DependencyOutcome {
            requirements: Vec::new(),
            written: Vec::new(),
            completion: crate::commands::install::InstallCompletion::confirmed(),
            moved: Vec::new(),
            yielded: Vec::new(),
            ran_install: false,
        }
    };
    // Every other record that lists an entry this add rewrote follows it,
    // so the record still matches package.json when its package is added
    // again or removed.
    for moved in &dependency_outcome.moved {
        for record in added_sources_state.packages.values_mut() {
            if let Some(dependency) = record.dependencies.get_mut(&moved.name) {
                dependency.spec.clone_from(&moved.spec);
                moved.section.clone_into(&mut dependency.section);
            }
        }
    }
    let ran_dependency_install =
        !removed_stale_dependencies.is_empty() || dependency_outcome.ran_install;
    let mut completion = dependency_outcome.completion;
    if !removed_stale_dependencies.is_empty() && !dependency_outcome.ran_install {
        let lockfile_paths = snapshot_lockfiles_for_install(project_dir, &mut tx)?;
        completion.merge(
            refresh_dependency_install(
                client,
                project_dir,
                json_output,
                no_engine_strict,
                skills,
                &firewall_bypass_report,
            )
            .await?,
        );
        guard_lockfiles_after_install(&lockfile_paths, &mut tx)?;
    }
    removed_stale_dependencies.extend(dependency_outcome.yielded);
    let written_dependencies = &dependency_outcome.written;
    if !json_output {
        let dev = |section: &str| (section == "devDependencies").then_some("(dev)");
        for dependency in written_dependencies {
            let section = dev(dependency.section);
            match dependency.change {
                dependencies::DependencyChange::Added => {
                    install_ui::plus(&dependency.name, &dependency.spec, section);
                }
                dependencies::DependencyChange::Updated => {
                    install_ui::tilde(&dependency.name, &dependency.spec, section);
                }
            }
        }
        for dependency in &removed_stale_dependencies {
            install_ui::minus(&dependency.name, None, dev(&dependency.section));
        }
    }

    // Bare-imports notice.
    //
    // Simple path (no `lpm.config.json`) only: the bare specifiers of every
    // JS/TS file we just copied tell the user which packages to install and
    // which imports they must make resolve themselves.
    // Anti-drift: shares the `SpecifierKind` classifier with
    // `import_rewriter::rewrite_imports` so "bare" means the same thing
    // in both places.
    let (external_imports, unresolved_imports) = if lpm_config.is_none() {
        classify_external_imports(&collected_external_imports)
    } else {
        (Vec::new(), Vec::new())
    };
    if !json_output {
        let terminal_list = |items: &[String]| {
            items
                .iter()
                .map(|item| lpm_common::sanitize_terminal_inline(item).into_owned())
                .collect::<Vec<_>>()
                .join(", ")
        };
        if !external_imports.is_empty() {
            output::info(&format!(
                "Source uses external imports: {}",
                terminal_list(&external_imports),
            ));
            output::info("Make sure these are in your project's dependencies.");
        }
        if !unresolved_imports.is_empty() {
            output::info(&format!(
                "Source uses imports that name no package: {}",
                terminal_list(&unresolved_imports),
            ));
            output::info("Make sure these resolve in your project.");
        }
    }

    // Persist exact source-delivery outputs so `lpm remove` can reverse the
    // add precisely for npm/private-registry packages and custom `--path`
    // installs, instead of guessing from a fixed directory list.
    let tracked_skill_short = previous_package_record
        .as_ref()
        .and_then(|record| record.skill_package_short.as_deref());
    let tracked_dependencies = (!no_install_deps && lpm_config.is_some())
        .then(|| {
            dependency_outcome
                .requirements
                .into_iter()
                .map(|requirement| {
                    (
                        requirement.name,
                        crate::added_sources_state::AddedSourceDependency {
                            spec: requirement.spec,
                            section: requirement.section,
                            inserted: requirement.inserted,
                            created_section: requirement.created_section,
                        },
                    )
                })
                .collect()
        })
        .or_else(|| {
            no_install_deps.then(|| {
                previous_package_record
                    .as_ref()
                    .map(|record| {
                        record
                            .dependencies
                            .iter()
                            .map(|(name, dependency)| (name.clone(), dependency.clone()))
                            .collect()
                    })
                    .unwrap_or_default()
            })
        });
    let tracked_ancestors = crate::added_sources_state::tracked_file_ancestor_directories(
        tracked_files.iter().map(|(path, _)| path.as_path()),
    );
    let reconciled_ancestors = crate::added_sources_state::tracked_file_ancestor_directories(
        stale_changes
            .iter()
            .filter(|change| change.action != plan::StaleFileAction::Preserve)
            .map(|change| change.path.as_path()),
    );
    let mut stale_owned_directories = Vec::new();
    if let Some(previous) = previous_package_record.as_ref() {
        let candidate_dirs: HashSet<&Path> = previous
            .created_directories
            .iter()
            .filter(|directory| !tracked_ancestors.contains(*directory))
            .map(PathBuf::as_path)
            .collect();
        let mut descendant_owners = HashMap::<PathBuf, String>::with_capacity(candidate_dirs.len());
        if !candidate_dirs.is_empty() {
            'packages: for (package, record) in &added_sources_state.packages {
                for file in record.files.keys() {
                    let mut parent = file.parent();
                    while let Some(directory) =
                        parent.filter(|directory| !directory.as_os_str().is_empty())
                    {
                        if candidate_dirs.contains(directory)
                            && !descendant_owners.contains_key(directory)
                        {
                            descendant_owners.insert(directory.to_path_buf(), package.clone());
                            if descendant_owners.len() == candidate_dirs.len() {
                                break 'packages;
                            }
                        }
                        parent = directory.parent();
                    }
                }
            }
        }
        for directory in &previous.created_directories {
            if tracked_ancestors.contains(directory) {
                continue;
            }
            if let Some(owner) = descendant_owners.get(directory) {
                added_sources_state
                    .packages
                    .get_mut(owner)
                    .expect("descendant owner was indexed above")
                    .created_directories
                    .insert(directory.clone());
            } else if reconciled_ancestors.contains(directory) {
                stale_owned_directories.push(directory.clone());
            }
        }
    }
    created_directories.extend(created_directories_this_run);
    created_directories.retain(|directory| tracked_ancestors.contains(directory));
    let persisted_version = if had_unmerged_missing_base {
        previous_package_record
            .as_ref()
            .and_then(|r| r.version.as_deref())
            .unwrap_or(&version)
    } else {
        &version
    };
    let remove_empty_final_subtraction = is_final_subtraction
        && tracked_files.is_empty()
        && tracked_dependencies.as_ref().is_none_or(Vec::is_empty)
        && created_directories.is_empty()
        && tracked_skill_short.is_none();
    if remove_empty_final_subtraction {
        added_sources_state.packages.remove(&package_state_key);
    } else {
        added_sources_state.record_package_delivery(
            &package_state_key,
            persisted_version,
            tracked_files,
            created_directories,
            tracked_dependencies,
            tracked_skill_short,
            delivered_answers,
        );
    }
    // Record `installPath` whenever the package uses `target_dir` and either
    // has no `lpm.config.json`, differs from the computed default, or already
    // held a remembered `installPath`.
    if !remove_empty_final_subtraction {
        let recorded_install_path = if !needs_target_dir {
            remembered_install_path.clone()
        } else if lpm_config.is_none()
            || target_dir != default_dir_without_memory
            || remembered_install_path.is_some()
        {
            target_root_canonical
                .strip_prefix(&project_root_canonical)
                .ok()
                .map(|p| {
                    if p.as_os_str().is_empty() {
                        PathBuf::from(".")
                    } else {
                        p.to_path_buf()
                    }
                })
        } else {
            None
        };
        let mut recorded_slot_paths: std::collections::BTreeMap<String, PathBuf> =
            std::collections::BTreeMap::new();
        for (slot_name, rel_path) in &remembered_slot_paths {
            let still_referenced =
                added_sources_state
                    .package(&package_state_key)
                    .is_some_and(|rec| {
                        rec.files.keys().any(|file_rel| {
                            if rel_path == Path::new(".") {
                                true
                            } else {
                                file_rel.starts_with(rel_path)
                            }
                        })
                    });
            if still_referenced {
                recorded_slot_paths.insert(slot_name.clone(), rel_path.clone());
            }
        }
        for (&slot, canonical_slot) in &slot_roots_canonical {
            if let Ok(rel) = canonical_slot.strip_prefix(&project_root_canonical) {
                let stored = if rel.as_os_str().is_empty() {
                    PathBuf::from(".")
                } else {
                    rel.to_path_buf()
                };
                recorded_slot_paths.insert(slot.as_str().to_string(), stored);
            }
        }
        added_sources_state.record_package_paths(
            &package_state_key,
            recorded_install_path,
            recorded_slot_paths,
        );
    }
    shadcn::adapter::delete_obsolete_backups(
        &project_root_canonical,
        &added_sources_state,
        obsolete_transferred_backups,
        &mut tx,
    )?;
    shadcn::adapter::strip_unneeded_native_layers(&mut added_sources_state);
    for path in &added_sources_state_paths {
        tx.verify_guarded_path(path).map_err(|error| {
            LpmError::ProjectFile(format!(
                "project files changed during the transaction: {error}"
            ))
        })?;
    }
    write_and_guard_source_state(
        project_dir,
        &added_sources_state,
        &added_sources_state_paths,
        &mut had_legacy_state,
        &mut tx,
    )?;

    let mut materialized_package_skills = false;
    if !no_skills
        && !remove_empty_final_subtraction
        && let AddTarget::Lpm(pkg) = &target
    {
        let short_name = pkg.short();
        let skills_result = async {
            let response = client.get_skills(&short_name, Some(&version)).await?;
            crate::commands::skills::package::answers_for(&response, &short_name, Some(&version))?;
            crate::commands::skills::package::validate_response(&response)?;
            let result = crate::commands::skills::package::materialize(
                project_dir,
                &short_name,
                Some(&version),
                &response.skills,
                &response.skill_directories,
            )?;
            Ok::<_, LpmError>(result)
        }
        .await;
        match skills_result {
            Ok(result) => {
                let installed = result.installed;
                let rollback = result.rollback;
                tx.on_rollback(move || rollback.restore());
                materialized_package_skills = true;
                added_sources_state
                    .record_package_skill_materialization(&package_state_key, &short_name);
                for path in &added_sources_state_paths {
                    tx.verify_guarded_path(path).map_err(|error| {
                        LpmError::ProjectFile(format!(
                            "project files changed during the transaction: {error}"
                        ))
                    })?;
                }
                let provenance_result = write_and_guard_source_state(
                    project_dir,
                    &added_sources_state,
                    &added_sources_state_paths,
                    &mut had_legacy_state,
                    &mut tx,
                );
                if let Err(error) = provenance_result {
                    let warning = format!(
                        "package skills for {short_name} were materialized, but their cleanup provenance could not be recorded: {error}"
                    );
                    if !json_output {
                        output::warn(&warning);
                    }
                    swift_traversal.push_warning(warning);
                } else if !json_output {
                    output::info(&format!(
                        "Materialized {installed} package-published skill(s) for {}",
                        lpm_common::sanitize_terminal_inline(&short_name)
                    ));
                }
            }
            Err(error) => {
                let warning = format!(
                    "source files were added, but package skills for {short_name} could not be materialized: {}",
                    crate::commands::skills::warning_detail(&error)
                );
                if !json_output {
                    output::warn(&warning);
                }
                swift_traversal.push_warning(warning);
            }
        }
    }

    let stale_directory_cleanup = crate::commands::remove::prune_owned_empty_directories(
        &project_root_canonical,
        stale_owned_directories,
    )?;
    stale_directory_cleanup.stage_in(&mut tx);

    // Source recovery remains active across recursive Swift delivery.
    crate::commands::install::workspace_lockfile::commit_manifest_transaction_checked(tx)?;

    // For Swift, handle recursive LPM dependencies before reconciling skills so
    // any dependency skills installed by recursive children are included too.
    let mut swift_deps_needs_skill_reconciliation = false;
    if ecosystem == "swift" {
        let swift_deps_outcome = handle_swift_lpm_deps(
            client,
            project_dir,
            project_ctx,
            &ver_meta,
            yes,
            json_output,
            force,
            dry_run,
            no_install_deps,
            skills,
            no_engine_strict,
            update_options,
            swift_traversal,
        )
        .await?;
        completion.merge(swift_deps_outcome.completion);
        swift_deps_needs_skill_reconciliation = swift_deps_outcome.needs_skill_reconciliation;
        merge_conflicts.extend(swift_deps_outcome.merge_conflicts);
    }

    let needs_skill_reconciliation = ran_dependency_install
        || materialized_package_skills
        || swift_deps_needs_skill_reconciliation;
    let dependency_skills = (emit_output
        && needs_skill_reconciliation
        && !crate::commands::install::dependency_skills_deferred())
    .then(|| {
        crate::commands::install_host::reconcile_dependency_skills(
            project_dir,
            skills,
            crate::commands::install::InstallOmitPolicy::default(),
            false,
        )
    });
    if json_output && let Some(reconciled) = &dependency_skills {
        for warning in &reconciled.warnings {
            swift_traversal.push_warning(warning.clone());
        }
    }

    // Output. An unconfirmed Pool attribution is the command's error, so
    // nothing reports success.
    if !completion.is_confirmed() {
        return Ok(RunLockedOutcome {
            completion,
            item_json: None,
            dry_run_preview: None,
            needs_skill_reconciliation,
            merge_conflicts: Vec::new(),
        });
    }
    let mut emitted_item_json = None;
    if json_output && json_mode != JsonOutputMode::Suppress {
        let (item_warnings, item_warning_details) = display::aggregate_warning_details(
            swift_traversal.take_warnings(),
            swift_traversal.take_warning_details(),
        );
        let conflict_errors: Vec<String> = if merge_conflicts.is_empty() {
            Vec::new()
        } else {
            vec![format!(
                "3-way merge left conflict markers in: {}",
                merge_conflicts.join(", ")
            )]
        };
        let output = AddJsonOutput {
            success: conflict_errors.is_empty(),
            package: AddJsonPackage {
                name: target.json_name(),
                version: &version,
                ecosystem,
            },
            files: AddJsonFiles(&file_actions),
            install_path: display_install_path(project_dir, &target_dir),
            files_copied: copied,
            files_skipped: skipped,
            dependencies_installed: written_dependencies.len(),
            external_imports: &external_imports,
            unresolved_imports: &unresolved_imports,
            config: &inline_config,
            alias: &buyer_alias,
            warnings: &item_warnings,
            errors: &conflict_errors,
            firewall: firewall_json,
            socket_firewall: socket_firewall_json,
            security: firewall_bypass_report.take().security_json(),
            dependency_skills: dependency_skills
                .as_ref()
                .filter(|reconciled| !reconciled.is_quiet() || reconciled.unchanged > 0)
                .map(crate::dependency_skills::report_json),
            stale_files: stale_changes
                .iter()
                .map(|change| preview::FileAction {
                    path: change.path.to_string_lossy().replace('\\', "/"),
                    action: change.action.as_str(),
                })
                .collect(),
            dependencies_removed: removed_stale_dependencies,
        };
        let mut value = serde_json::to_value(&output).map_err(|error| {
            crate::output::json_output_error(error, "failed to serialize add output")
        })?;
        if !item_warning_details.is_empty() {
            value["warning_details"] = serde_json::Value::Array(item_warning_details);
        }
        if let Some(msg) = conflict_errors.first() {
            value["error"] = serde_json::json!(msg);
            value["error_code"] = serde_json::json!("merge_conflict");
        }
        emitted_item_json = Some(value);
    } else if !json_output {
        if let Some(reconciled) = &dependency_skills {
            crate::dependency_skills::print_report(reconciled);
        }
        let files_added = file_actions
            .iter()
            .filter(|(_, _, action)| *action == "create")
            .count();
        let counts = display::ChangeCounts {
            files_added,
            files_updated: copied.saturating_sub(files_added)
                + stale_changes
                    .iter()
                    .filter(|change| change.action == plan::StaleFileAction::Restore)
                    .count(),
            files_removed: stale_changes
                .iter()
                .filter(|change| change.action == plan::StaleFileAction::Remove)
                .count(),
            dependencies_added: written_dependencies
                .iter()
                .filter(|dependency| dependency.change == dependencies::DependencyChange::Added)
                .count(),
            dependencies_updated: written_dependencies
                .iter()
                .filter(|dependency| dependency.change == dependencies::DependencyChange::Updated)
                .count(),
            dependencies_removed: removed_stale_dependencies.len(),
        };
        let elapsed = install_ui::green(&install_ui::format_duration(add_started.elapsed()));
        install_ui::done_line(crate::install_ui::terminal_line!(
            "Done · {} in {}",
            counts.describe(),
            elapsed
        ));
    }

    Ok(RunLockedOutcome {
        completion,
        item_json: emitted_item_json,
        dry_run_preview: None,
        needs_skill_reconciliation,
        merge_conflicts,
    })
}

/// Reconstructs clean upstream base bytes for a previously installed npm/LPM
/// source package version (e.g. in a fresh Git clone where `.lpm/added-source-bases/`
/// does not exist) using the recorded version, saved answers, and import/template
/// transformations. Only returns bytes whose SHA-256 digest matches one of
/// `needed_digests` (verified against committed `lpm-sources.json`).
#[expect(
    clippy::too_many_arguments,
    reason = "base reconstruction mirrors source preparation inputs from the delivery pipeline"
)]
async fn reconstruct_verified_previous_npm_bases(
    client: &RegistryClient,
    route_table: &RouteTable,
    target: &AddTarget,
    project_dir: &Path,
    project_ctx: &ProjectAddContext,
    prev_record: &crate::added_sources_state::AddedSourceRecord,
    metadata_version_tarballs: &HashMap<String, (String, Option<String>)>,
    target_dir: &Path,
    buyer_alias: &Option<String>,
    slot_buyer_aliases: &std::collections::BTreeMap<lpm_source_config::FileSlot, String>,
    slot_root_prefixes: &std::collections::BTreeMap<lpm_source_config::FileSlot, String>,
    target_root_prefix: &str,
    fallback_prefix_rewriter: &Option<crate::import_rewriter::CompiledPrefixRewriter>,
    needed_digests: &HashSet<String>,
    dry_run: bool,
) -> HashMap<String, Vec<u8>> {
    let mut verified = HashMap::new();
    let Some(prev_version) = prev_record.version.as_deref() else {
        return verified;
    };
    let Some((tarball_url, integrity)) = metadata_version_tarballs.get(prev_version) else {
        return verified;
    };
    let Ok(downloaded) = client
        .download_tarball_routed(route_table, &target.route_name(), tarball_url)
        .await
    else {
        return verified;
    };
    if let Some(expected_integrity) = integrity.as_deref()
        && downloaded.sri != expected_integrity
        && lpm_extractor::verify_integrity_file(downloaded.file.path(), expected_integrity).is_err()
    {
        return verified;
    }
    let Ok(temp_dir) = tempfile::tempdir() else {
        return verified;
    };
    let Ok(extracted_files) =
        lpm_extractor::extract_tarball_from_file(downloaded.file.path(), temp_dir.path())
    else {
        return verified;
    };
    if validate_extracted_paths(&extracted_files, temp_dir.path()).is_err() {
        return verified;
    }

    let prev_lpm_config = match read_lpm_config(temp_dir.path()) {
        Ok(cfg) => cfg,
        Err(_) => return verified,
    };
    let mut prev_source_index = source::ScopedSourceIndex::new(temp_dir.path());
    let mut prev_answers = prev_record.config.clone();
    if let Some(config) = &prev_lpm_config {
        let _ = lpm_source_config::resolve_unattended_with_state(
            config,
            &mut prev_answers,
            &prev_record.config,
            true,
        );
    }
    let prev_selection = prev_lpm_config
        .as_ref()
        .map(|cfg| lpm_source_config::Selection::new(cfg, &prev_answers));
    let prev_rules = prev_lpm_config
        .as_ref()
        .and_then(|cfg| cfg.files.as_deref());
    let (prev_files, prev_file_slots, prev_is_template) = match (prev_rules, &prev_selection) {
        (Some(rules), Some(sel)) => match filter_config_files(&mut prev_source_index, rules, sel) {
            Ok(configured) => (
                configured.files,
                configured.file_slots,
                configured.file_is_template,
            ),
            Err(_) => return verified,
        },
        _ => match collect_source_with_fallback(temp_dir.path(), &mut prev_source_index.left_out) {
            Ok(collected) => {
                let len = collected.len();
                (collected, vec![None; len], vec![false; len])
            }
            Err(_) => return verified,
        },
    };

    let prev_author_alias = prev_lpm_config
        .as_ref()
        .and_then(|cfg| cfg.import_alias.as_deref())
        .and_then(lpm_source_config::import_alias_prefix);
    let prev_uses_slots = prev_file_slots.iter().any(Option::is_some);
    let prev_has_unslotted = prev_file_slots.iter().any(Option::is_none);

    let prev_rewrite_dests: Vec<String> = prev_files
        .iter()
        .zip(&prev_file_slots)
        .map(|((_, dest), slot)| {
            if !prev_uses_slots {
                return dest.clone();
            }
            let prefix = match slot {
                Some(s) => slot_root_prefixes.get(s).map_or("", String::as_str),
                None => target_root_prefix,
            };
            if prefix.is_empty() {
                dest.clone()
            } else {
                format!("{prefix}{dest}")
            }
        })
        .collect();
    let prev_dest_buyer_aliases_map: HashMap<&str, (&str, &str)> = if prev_uses_slots {
        prev_rewrite_dests
            .iter()
            .zip(&prev_file_slots)
            .filter_map(|(rd, slot)| match slot {
                Some(s) => {
                    let alias = slot_buyer_aliases.get(s).map(String::as_str)?;
                    let root = slot_root_prefixes.get(s).map_or("", String::as_str);
                    Some((rd.as_str(), (alias, root)))
                }
                None => {
                    let alias = buyer_alias.as_deref()?;
                    Some((rd.as_str(), (alias, target_root_prefix)))
                }
            })
            .collect()
    } else {
        HashMap::new()
    };
    let prev_src_to_dest: HashMap<&str, &str> = prev_files
        .iter()
        .enumerate()
        .map(|(i, (src, _))| (src.as_str(), prev_rewrite_dests[i].as_str()))
        .collect();
    let prev_dest_files: HashSet<&str> = prev_rewrite_dests.iter().map(String::as_str).collect();
    let prev_source_content = plan::SourceContent {
        configured: prev_lpm_config.is_some(),
        author_alias: prev_author_alias.as_deref(),
        buyer_alias: if prev_uses_slots {
            None
        } else {
            buyer_alias.as_deref()
        },
        src_to_dest: &prev_src_to_dest,
        dest_files: &prev_dest_files,
        dest_buyer_aliases: prev_uses_slots.then_some(&prev_dest_buyer_aliases_map),
        unslotted_dest_prefix: (prev_uses_slots
            && prev_has_unslotted
            && !target_root_prefix.is_empty())
        .then_some(target_root_prefix),
        fallback_prefix_rewriter: fallback_prefix_rewriter.as_ref(),
        selection: prev_selection.as_ref(),
    };

    let canonical_project = project_dir.canonicalize().ok();
    let _ = (project_ctx, target_dir);
    for (idx, (src_rel, _)) in prev_files.iter().enumerate() {
        let src_path = temp_dir.path().join(src_rel);
        let mut ext_tmp = HashSet::new();
        let bytes = match prev_source_content.prepare(
            &src_path,
            src_rel,
            &prev_rewrite_dests[idx],
            prev_is_template[idx],
            &mut ext_tmp,
        ) {
            Ok(Some(text)) => text.into_bytes(),
            Ok(None) => match merge::read_bounded_text_file(&src_path) {
                Some(b) => b,
                None => continue,
            },
            Err(_) => continue,
        };
        let digest = crate::added_sources_state::digest_bytes(&bytes);
        if needed_digests.contains(&digest) {
            if !dry_run && let Some(canon) = canonical_project.as_deref() {
                let _ = merge::write_cached_base(canon, &bytes);
            }
            verified.insert(digest, bytes);
        }
    }
    verified
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn directories_to_create_are_named_through_links_only_when_they_lead_into_the_project() {
        let project = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let root = project.path().canonicalize().unwrap();
        std::fs::create_dir(root.join("real")).unwrap();
        std::os::unix::fs::symlink("real", root.join("link")).unwrap();
        std::os::unix::fs::symlink("missing", root.join("dangling")).unwrap();
        std::os::unix::fs::symlink(outside.path(), root.join("out")).unwrap();

        assert_eq!(
            directories_to_create(&root, &root.join("new/ui")),
            [root.join("new/ui"), root.join("new")]
        );
        assert_eq!(
            directories_to_create(&root, &root.join("link/ui/nested")),
            [root.join("real/ui/nested"), root.join("real/ui")]
        );
        assert!(directories_to_create(&root, &root.join("real")).is_empty());
        assert!(directories_to_create(&root, &root.join("dangling/ui")).is_empty());
        assert!(directories_to_create(&root, &root.join("out/ui")).is_empty());
    }

    #[test]
    fn a_destination_is_shown_without_url_credentials_or_a_query() {
        for (destination, shown) in [
            (
                "https://user:secret@cdn.example/lib/a.ts?sig=secret#frag",
                "https://cdn.example/lib/a.ts",
            ),
            ("//user:secret@cdn.example/a.ts", "//cdn.example/a.ts"),
            (
                "lib\\user:secret@cdn.example\\a.ts?sig=secret",
                "lib\\cdn.example\\a.ts?…",
            ),
            ("lib/what?.ts", "lib/what?…"),
            ("lib/icon@2x.png", "lib/icon@2x.png"),
        ] {
            assert_eq!(destination_for_display(destination), shown);
        }
    }

    #[test]
    fn an_unportable_name_is_explained_without_quoting_it() {
        assert_eq!(unportable_name_reason("index.ts"), None);
        assert_eq!(
            unportable_name_reason("aux.secret").as_deref(),
            Some("it is a device name Windows reserves")
        );
        assert_eq!(
            unportable_name_reason("secret\u{1}").as_deref(),
            Some("it holds '\\u{1}', a character Windows forbids in a name")
        );
        assert_eq!(
            unportable_name_reason("secret.").as_deref(),
            Some("it ends in a dot or a space, which Windows drops")
        );
    }

    #[test]
    fn detect_effective_tailwind_version_honors_v4_pkg_empty_config_and_monorepo_css_owner() {
        // 1. Installed tailwindcss@^4 wins over a non-empty tailwind.config entry.
        let v4_with_config = tempfile::tempdir().unwrap();
        std::fs::write(
            v4_with_config.path().join("package.json"),
            r#"{"name":"app","dependencies":{"tailwindcss":"^4.1.0"}}"#,
        )
        .unwrap();
        let cj_with_cfg = slots::ComponentsJson {
            tailwind: Some(slots::ComponentsTailwind {
                config: Some("tailwind.config.ts".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(
            detect_effective_tailwind_version(v4_with_config.path(), None, Some(&cj_with_cfg)),
            EffectiveTailwindVersion::V4
        );

        // 2. Empty `tailwind.config: ""` without a package.json tailwind entry resolves to v4.
        let empty_cfg = tempfile::tempdir().unwrap();
        std::fs::write(
            empty_cfg.path().join("package.json"),
            r#"{"name":"app","version":"1.0.0"}"#,
        )
        .unwrap();
        let cj_empty_cfg = slots::ComponentsJson {
            tailwind: Some(slots::ComponentsTailwind {
                config: Some(String::new()),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(
            detect_effective_tailwind_version(empty_cfg.path(), None, Some(&cj_empty_cfg)),
            EffectiveTailwindVersion::V4
        );

        // 3. Monorepo where only `packages/ui` declares `tailwindcss@^4` and hosts the CSS file.
        let ws = tempfile::tempdir().unwrap();
        std::fs::write(
            ws.path().join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["apps/*","packages/*"]}"#,
        )
        .unwrap();
        let app_dir = ws.path().join("apps/web");
        let ui_dir = ws.path().join("packages/ui");
        std::fs::create_dir_all(&app_dir).unwrap();
        std::fs::create_dir_all(ui_dir.join("src/styles")).unwrap();
        std::fs::write(app_dir.join("package.json"), r#"{"name":"web"}"#).unwrap();
        std::fs::write(
            ui_dir.join("package.json"),
            r#"{"name":"@workspace/ui","dependencies":{"tailwindcss":"^4.1.0"}}"#,
        )
        .unwrap();
        std::fs::write(
            ui_dir.join("src/styles/globals.css"),
            "/* stylesheet owned by packages/ui */\n",
        )
        .unwrap();
        let cj_mono = slots::ComponentsJson {
            tailwind: Some(slots::ComponentsTailwind {
                css: Some("../../packages/ui/src/styles/globals.css".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(
            detect_effective_tailwind_version(&app_dir, Some(ws.path()), Some(&cj_mono)),
            EffectiveTailwindVersion::V4
        );
    }
}
