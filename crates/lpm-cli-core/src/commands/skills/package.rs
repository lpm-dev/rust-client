use lpm_common::{LpmError, PackageName};
use lpm_registry::{Skill, SkillDirectory, SkillsResponse};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub(crate) const MANIFEST_FILE: &str = ".lpm-package-skills.json";
pub(super) const MANIFEST_VERSION: u32 = 1;
pub(super) const MAX_MANIFEST_SIZE: u64 = 64 * 1024;
const MAX_MATERIALIZED_SKILL_SIZE: u64 = 1024 * 1024;

/// How a materialized set came into a project.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SetOrigin {
    /// An install fetched it for a dependency.
    #[default]
    Dependency,
    /// `lpm skills add` delivered it without the package.
    Added,
}

impl SetOrigin {
    fn is_dependency(&self) -> bool {
        *self == Self::Dependency
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct PackageSkillsManifest {
    pub(super) schema_version: u32,
    pub(super) package: String,
    pub(super) version: Option<String>,
    pub(super) skills: BTreeMap<String, String>,
    /// The `skills/<name>/` directories of the version that review
    /// approved, by name, with the digest of the approved files.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) directories: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "SetOrigin::is_dependency")]
    pub(super) origin: SetOrigin,
}

/// One package's reviewed skills as an install materialized them, with no
/// local changes.
#[derive(Debug, Clone)]
pub(crate) struct MaterializedSet {
    /// `owner.package`.
    pub(crate) package: String,
    pub(crate) version: Option<String>,
    /// Each flat skill's name and document.
    pub(crate) skills: Vec<(String, String)>,
    /// The approved `skills/<name>/` directories, by name, with the digest
    /// of their files.
    pub(crate) directories: BTreeMap<String, String>,
    pub(crate) origin: SetOrigin,
}

pub(super) enum PackageManifestStatus {
    Missing,
    Invalid,
    Valid(PackageSkillsManifest),
}

pub(crate) struct PackageSkillsResult {
    pub installed: usize,
    pub directory: PathBuf,
    pub rollback: MaterializedSkillsRollback,
}

struct PreviousMaterializedSkills {
    manifest_bytes: Vec<u8>,
    skills: Vec<(String, String)>,
}

/// Restores a package skill directory to its exact pre-`materialize` state
/// when an enclosing batch transaction rolls back, preserving concurrent
/// edits or additions made after `materialize` finished.
pub(crate) struct MaterializedSkillsRollback {
    project_dir: PathBuf,
    package: String,
    previous: Option<PreviousMaterializedSkills>,
    written_manifest_bytes: Vec<u8>,
}

impl MaterializedSkillsRollback {
    pub(crate) fn restore(self) {
        let Ok(_lock) = acquire_mutation_lock(&self.project_dir) else {
            return;
        };
        let root = self.project_dir.join(".lpm").join("skills");
        let Ok(Some(canonical_root)) = super::path_security::canonicalize_contained_directory(
            &self.project_dir,
            &root,
            "package skill storage",
        ) else {
            return;
        };
        let target = canonical_root.join(&self.package);
        self.restore_locked(&canonical_root, &target);
    }

    fn is_unmodified_target(&self, dir: &Path) -> bool {
        read_intact_set_with_manifest_bytes(dir, &self.package, false)
            .is_some_and(|set| set.manifest_bytes == self.written_manifest_bytes)
    }

    fn restore_locked(&self, root: &Path, target: &Path) {
        // Stage previous files BEFORE verifying `target` so the intactness
        // check happens immediately before the atomic directory swap.
        let staged = if let Some(prev) = &self.previous {
            let Ok(staging) = tempfile::Builder::new()
                .prefix(".package-skills-rollback-")
                .tempdir_in(root)
            else {
                return;
            };
            for (name, content) in &prev.skills {
                if std::fs::write(
                    staging.path().join(format!("{name}.md")),
                    content.as_bytes(),
                )
                .is_err()
                {
                    return;
                }
            }
            if std::fs::write(staging.path().join(MANIFEST_FILE), &prev.manifest_bytes).is_err() {
                return;
            }
            Some(staging)
        } else {
            None
        };

        if !self.is_unmodified_target(target) {
            return;
        }

        let Ok(backup_root) = tempfile::Builder::new()
            .prefix(".package-skills-rollback-backup-")
            .tempdir_in(root)
        else {
            return;
        };
        let backup = backup_root.path().join("current");
        if std::fs::rename(target, &backup).is_err() {
            return;
        }
        // Re-verify the quarantined directory after rename so a concurrent file
        // created right before rename is never deleted.
        if !self.is_unmodified_target(&backup) {
            if let Err(restore_error) = std::fs::rename(&backup, target) {
                let retained = backup_root.keep();
                tracing::warn!(
                    "failed to restore concurrently modified package skills ({restore_error}); quarantined files remain in {}",
                    retained.join("current").display()
                );
            }
            return;
        }

        let Some(staging) = staged else {
            return;
        };
        let staging_path = staging.keep();
        if std::fs::rename(&staging_path, target).is_err() {
            if let Err(restore_error) = std::fs::rename(&backup, target) {
                let retained = backup_root.keep();
                tracing::warn!(
                    "failed to restore package skills after rollback swap failure ({restore_error}); quarantined files remain in {}",
                    retained.join("current").display()
                );
            }
            let _ = std::fs::remove_dir_all(&staging_path);
        }
    }
}

pub(crate) fn materialize(
    project_dir: &Path,
    package: &str,
    version: Option<&str>,
    skills: &[Skill],
    directories: &[SkillDirectory],
) -> Result<PackageSkillsResult, LpmError> {
    let _lock = acquire_mutation_lock(project_dir)?;
    let parsed = PackageName::parse(package)?;
    let package = parsed.short();
    let entries = validated_entries(skills)?;
    let directories_answered = directories;
    let directories = validated_directories(directories)?;
    let directory_count = directories.len();
    let root = super::path_security::ensure_contained_directory(
        project_dir,
        &project_dir.join(".lpm").join("skills"),
        "package skill storage",
    )?;
    let target = root.join(&package);
    let had_previous = match std::fs::symlink_metadata(&target) {
        Ok(metadata) if lpm_common::is_symlink_or_junction(&metadata) || !metadata.is_dir() => {
            return Err(LpmError::Skills(format!(
                "refusing to replace package skill path that is not a regular directory: {}",
                target.display()
            )));
        }
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(LpmError::Io(error)),
    };

    let previous_intact = had_previous
        .then(|| read_intact_set_with_manifest_bytes(&target, &package, true))
        .flatten();
    if had_previous && previous_intact.is_none() {
        return Err(LpmError::Skills(format!(
            "package skills contain local changes or an invalid manifest: {}. Back up and move this directory before retrying",
            target.display()
        )));
    }
    let (previous_origin, previous_snapshot) = match previous_intact {
        Some(set) => (
            set.manifest.origin,
            Some(PreviousMaterializedSkills {
                manifest_bytes: set.manifest_bytes,
                skills: set.documents,
            }),
        ),
        None => (SetOrigin::default(), None),
    };

    let staging = tempfile::Builder::new()
        .prefix(".package-skills-stage-")
        .tempdir_in(&root)
        .map_err(LpmError::Io)?;
    let mut manifest_skills = BTreeMap::new();
    for entry in &entries {
        let bytes = entry.content.as_bytes();
        let staged_file = staging.path().join(format!("{}.md", entry.name));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staged_file)
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::AlreadyExists {
                    LpmError::Registry(format!(
                        "registry returned colliding package skill name: {}",
                        entry.name
                    ))
                } else {
                    LpmError::Io(error)
                }
            })?;
        std::io::Write::write_all(&mut file, bytes)?;
        manifest_skills.insert(entry.name.to_string(), digest(bytes));
    }
    let manifest = PackageSkillsManifest {
        schema_version: MANIFEST_VERSION,
        package,
        version: version.map(str::to_string),
        skills: manifest_skills,
        directories,
        origin: previous_origin,
    };
    let record = version.map(|version| {
        let approvals = super::reviews::Approvals {
            skills: manifest.skills.clone(),
            directories: manifest.directories.clone(),
            skill_warnings: entries
                .iter()
                .filter_map(|entry| {
                    let issues = entry.warning?;
                    Some((
                        entry.name.to_string(),
                        super::reviews::recorded_warning(issues),
                    ))
                })
                .collect(),
            directory_warnings: directory_warnings(directories_answered),
        };
        (manifest.package.clone(), version.to_string(), approvals)
    });
    let mut manifest_content = serde_json::to_vec_pretty(&manifest).map_err(|error| {
        LpmError::Json(serde::ser::Error::custom(format!(
            "failed to serialize package skill manifest: {error}"
        )))
    })?;
    manifest_content.push(b'\n');
    if manifest_content.len() as u64 > MAX_MANIFEST_SIZE {
        return Err(LpmError::Skills(format!(
            "package skill manifest exceeds the {MAX_MANIFEST_SIZE}-byte limit ({} bytes)",
            manifest_content.len()
        )));
    }
    std::fs::write(staging.path().join(MANIFEST_FILE), &manifest_content)?;

    let backup_root = tempfile::Builder::new()
        .prefix(".package-skills-backup-")
        .tempdir_in(&root)
        .map_err(LpmError::Io)?;
    let backup = backup_root.path().join("previous");
    if had_previous {
        std::fs::rename(&target, &backup)?;
        // Re-verify the quarantined previous directory after rename so a
        // concurrent user file created during staging is never discarded.
        let still_matches_previous = previous_snapshot.as_ref().is_some_and(|prev| {
            read_intact_set_with_manifest_bytes(&backup, &manifest.package, false)
                .is_some_and(|set| set.manifest_bytes == prev.manifest_bytes)
        });
        if !still_matches_previous {
            if let Err(restore_error) = std::fs::rename(&backup, &target) {
                let retained_backup = backup_root.keep();
                return Err(LpmError::Skills(format!(
                    "package skills changed during update and could not be restored ({restore_error}); previous files remain in {}",
                    retained_backup.join("previous").display()
                )));
            }
            return Err(LpmError::Skills(format!(
                "package skills contain local changes or changed during update: {}. Back up and move this directory before retrying",
                target.display()
            )));
        }
    }
    let staging_path = staging.keep();
    if let Err(error) = std::fs::rename(&staging_path, &target) {
        if had_previous && let Err(restore_error) = std::fs::rename(&backup, &target) {
            let retained_backup = backup_root.keep();
            let _ = std::fs::remove_dir_all(&staging_path);
            return Err(LpmError::Io(std::io::Error::new(
                error.kind(),
                format!(
                    "failed to replace package skills: {error}; failed to restore previous skills: {restore_error}. Previous files remain in {}",
                    retained_backup.join("previous").display()
                ),
            )));
        }
        let _ = std::fs::remove_dir_all(&staging_path);
        return Err(LpmError::Io(error));
    }
    let logical_directory = project_dir
        .join(".lpm")
        .join("skills")
        .join(&manifest.package);
    let rollback = MaterializedSkillsRollback {
        project_dir: project_dir.to_path_buf(),
        package: manifest.package,
        previous: previous_snapshot,
        written_manifest_bytes: manifest_content,
    };
    if let Some((package, version, approvals)) = record
        && let Err(error) = super::reviews::write(&package, &version, approvals)
    {
        rollback.restore_locked(&root, &target);
        return Err(error);
    }

    Ok(PackageSkillsResult {
        installed: entries.len() + directory_count,
        directory: logical_directory,
        rollback,
    })
}

/// Marks the set of `package` (`owner.package`) materialized in
/// `project_dir` as one `lpm skills add` delivered, so it links for agents
/// although the project doesn't install the package.
pub(crate) fn mark_added(project_dir: &Path, package: &str) -> Result<(), LpmError> {
    let _lock = acquire_mutation_lock(project_dir)?;
    let directory = project_dir.join(".lpm").join("skills").join(package);
    let Some(mut manifest) = materialized_directory_manifest(&directory, package) else {
        return Ok(());
    };
    if manifest.origin == SetOrigin::Added {
        return Ok(());
    }
    manifest.origin = SetOrigin::Added;
    let mut content = serde_json::to_vec_pretty(&manifest).map_err(|error| {
        LpmError::Json(serde::ser::Error::custom(format!(
            "failed to serialize package skill manifest: {error}"
        )))
    })?;
    content.push(b'\n');
    if content.len() as u64 > MAX_MANIFEST_SIZE {
        return Err(LpmError::Skills(format!(
            "package skill manifest exceeds the {MAX_MANIFEST_SIZE}-byte limit ({} bytes)",
            content.len()
        )));
    }
    lpm_common::write_file_atomic(&directory.join(MANIFEST_FILE), content)?;
    Ok(())
}

/// Why a registry response offers no skills for a version that has some.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SkillsUnavailable {
    UnderReview,
    ReviewFailed,
    Rejected,
    NoneApproved,
    Withheld,
}

impl SkillsUnavailable {
    /// `package skills for <label> ...`, saying the installed set is kept.
    pub(crate) fn message(self, label: &str) -> String {
        let reason = match self {
            Self::UnderReview => "are still under security review",
            Self::ReviewFailed => "could not be security reviewed",
            Self::Rejected => "were rejected by security review",
            Self::NoneApproved => "did not pass security review",
            Self::Withheld => "are not available",
        };
        let retry = if self == Self::UnderReview {
            ". Try again in a few minutes"
        } else {
            ""
        };
        format!("package skills for {label} {reason}; existing skills were kept{retry}")
    }
}

pub(crate) fn unavailable_reason(response: &SkillsResponse) -> Option<SkillsUnavailable> {
    let names_skills = response.skills_count.unwrap_or(0) > 0
        || !response.skills.is_empty()
        || !response.skill_directories.is_empty();
    match response.skills_status.as_deref() {
        Some("pending" | "processing") => Some(SkillsUnavailable::UnderReview),
        Some("rejected") => Some(SkillsUnavailable::Rejected),
        Some("approved" | "flagged") | None if response.available != Some(false) => None,
        Some("flagged") => Some(SkillsUnavailable::NoneApproved),
        Some("approved") | None => names_skills.then_some(SkillsUnavailable::Withheld),
        Some(_) => Some(SkillsUnavailable::ReviewFailed),
    }
}

pub(crate) fn validate_response(response: &SkillsResponse) -> Result<(), LpmError> {
    if let Some(reason) = unavailable_reason(response) {
        let label = match response.version.as_deref() {
            Some(version) => format!("{}@{version}", response.name),
            None => response.name.clone(),
        };
        return Err(LpmError::Skills(reason.message(&label)));
    }
    validate(&response.skills)
}

/// Refuses `response` unless it describes `package` (`owner.package`) and,
/// when one was asked for, `version`, and names the version it describes:
/// a review record is kept for exactly the release the answer was about.
/// An answer naming a malformed version is refused without repeating it,
/// since later messages and the skill manifest quote the version, and a
/// refusal repeats the registry's package name only when it is well formed.
pub(crate) fn answers_for(
    response: &SkillsResponse,
    package: &str,
    version: Option<&str>,
) -> Result<(), LpmError> {
    let answered = response.version.as_deref();
    if answered.is_some_and(|answered| lpm_semver::Version::parse(answered).is_err()) {
        return Err(LpmError::Registry(format!(
            "the registry's skills answer about {package} names a malformed version"
        )));
    }
    let named = response
        .name
        .strip_prefix("@lpm.dev/")
        .unwrap_or(&response.name);
    if named != package || answered.is_none() || (version.is_some() && answered != version) {
        let answered_for = if is_canonical_package_name(&response.name) {
            response.name.as_str()
        } else {
            "a malformed package name"
        };
        return Err(LpmError::Registry(format!(
            "the registry answered for {answered_for}@{} when asked about {package}@{}",
            answered.unwrap_or("an unnamed version"),
            version.unwrap_or("its latest version")
        )));
    }
    Ok(())
}

/// Whether `name` is an LPM package name exactly as LPM writes one, in its
/// scoped or short form.
fn is_canonical_package_name(name: &str) -> bool {
    lpm_common::PackageName::parse(name)
        .is_ok_and(|parsed| parsed.scoped() == name || parsed.short() == name)
}

pub(crate) fn validate(skills: &[Skill]) -> Result<(), LpmError> {
    validated_entries(skills).map(|_| ())
}

/// The reviewed skill directories a registry returned, by name, refusing a
/// name agents couldn't load or a digest LPM doesn't compute.
fn validated_directories(
    directories: &[SkillDirectory],
) -> Result<BTreeMap<String, String>, LpmError> {
    let mut validated = BTreeMap::new();
    for directory in directories {
        if !lpm_skill::is_skill_name(&directory.name) || !is_files_digest(&directory.digest) {
            return Err(LpmError::Registry(format!(
                "registry returned an invalid reviewed skill directory: {}",
                directory.name
            )));
        }
        if validated
            .insert(directory.name.clone(), directory.digest.clone())
            .is_some()
        {
            return Err(LpmError::Registry(format!(
                "registry returned duplicate reviewed skill directory: {}",
                directory.name
            )));
        }
    }
    Ok(validated)
}

/// The reviewed directories a registry served with a warning, by name, with
/// the risks it found as a record keeps them.
fn directory_warnings(
    directories: &[SkillDirectory],
) -> BTreeMap<String, Vec<lpm_registry::SkillReviewIssue>> {
    directories
        .iter()
        .filter_map(|directory| {
            let issues = directory.warning.as_deref()?;
            Some((
                directory.name.clone(),
                super::reviews::recorded_warning(issues),
            ))
        })
        .collect()
}

fn is_files_digest(digest: &str) -> bool {
    digest.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

pub(crate) fn remove(project_dir: &Path, package: &str) -> Result<u64, LpmError> {
    let _lock = acquire_mutation_lock(project_dir)?;
    let package = PackageName::parse(package)?.short();
    let root = project_dir.join(".lpm").join("skills");
    super::path_security::ensure_contained_directory(project_dir, &root, "package skill storage")?;
    let directory = root.join(&package);
    let metadata = match std::fs::symlink_metadata(&directory) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(LpmError::Io(error)),
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(LpmError::Skills(format!(
            "refusing to remove package skill path that is not a regular directory: {}",
            directory.display()
        )));
    }
    if materialized_directory_manifest(&directory, &package).is_none() {
        return Err(LpmError::Skills(format!(
            "package skills contain local changes or an invalid manifest: {}. Back up and move this directory before retrying",
            directory.display()
        )));
    }
    let bytes = crate::commands::cache::dir_size(&directory).unwrap_or(0);
    std::fs::remove_dir_all(directory)?;
    Ok(bytes)
}

pub(super) fn read_manifest(directory: &Path, expected_package: &str) -> PackageManifestStatus {
    read_manifest_with_bytes(directory, expected_package).0
}

fn read_manifest_with_bytes(
    directory: &Path,
    expected_package: &str,
) -> (PackageManifestStatus, Option<Vec<u8>>) {
    let path = directory.join(MANIFEST_FILE);
    if PackageName::parse(&format!("@lpm.dev/{expected_package}")).is_err() {
        return (PackageManifestStatus::Invalid, None);
    }
    let content = match lpm_common::read_text_file_capped_nofollow(&path, MAX_MANIFEST_SIZE) {
        Ok(content) => content,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => {
            return (PackageManifestStatus::Missing, None);
        }
        Err(_) => return (PackageManifestStatus::Invalid, None),
    };
    let Ok(manifest) = serde_json::from_str::<PackageSkillsManifest>(&content) else {
        return (PackageManifestStatus::Invalid, None);
    };
    if manifest.schema_version == MANIFEST_VERSION
        && manifest.package == expected_package
        && manifest
            .skills
            .keys()
            .all(|name| lpm_common::is_safe_skill_name(name))
        && manifest
            .directories
            .iter()
            .all(|(name, digest)| lpm_skill::is_skill_name(name) && is_files_digest(digest))
    {
        (
            PackageManifestStatus::Valid(manifest),
            Some(content.into_bytes()),
        )
    } else {
        (PackageManifestStatus::Invalid, None)
    }
}

pub(crate) fn is_materialized_directory(directory: &Path) -> bool {
    materialized_skill_names(directory).is_some()
}

pub(crate) fn materialized_skill_names(directory: &Path) -> Option<Vec<String>> {
    let package = directory.file_name().and_then(|name| name.to_str())?;
    materialized_directory_manifest(directory, package)
        .map(|manifest| manifest.skills.into_keys().collect())
}

pub(crate) fn acquire_mutation_lock(
    project_dir: &Path,
) -> Result<lpm_common::ExclusiveLockHandle, LpmError> {
    lpm_common::ensure_project_state_dir(project_dir)?;
    super::path_security::ensure_contained_directory(
        project_dir,
        &project_dir.join(".lpm"),
        "package skill state",
    )?;
    lpm_common::acquire_exclusive_lock(project_dir.join(".lpm/.package-skills.lock"))
}

pub(crate) fn materialization_complete(project_dir: &Path, package_json: &str) -> bool {
    let package_json = lpm_common::strip_utf8_bom_str(package_json);
    // Only a `\u` escape can spell `@lpm.dev` in JSON without those bytes.
    let names_lpm_dev = package_json.contains("@lpm.dev") || package_json.contains("\\u");
    if !names_lpm_dev {
        return added_sources_materialized(project_dir);
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(package_json) else {
        return false;
    };
    let Ok(added) = added_source_skills(project_dir, &BTreeSet::new()) else {
        return false;
    };
    let Ok(packages) = direct_lpm_dependencies(&value) else {
        return false;
    };
    packages
        .iter()
        .all(|package| package_materialization_complete(project_dir, package))
        && added
            .iter()
            .filter(|(name, _)| !packages.contains(name.strip_prefix("@lpm.dev/").unwrap_or(name)))
            .all(|(name, version)| version_is_materialized(project_dir, name, version))
}

/// Whether every skill `lpm-sources.json` records is materialized in
/// `project_dir` at its recorded version: [`materialization_complete`] for
/// a project without direct LPM.dev dependencies, read without its
/// manifest.
pub(crate) fn added_sources_materialized(project_dir: &Path) -> bool {
    added_source_skills(project_dir, &BTreeSet::new()).is_ok_and(|added| {
        added
            .iter()
            .all(|(name, version)| version_is_materialized(project_dir, name, version))
    })
}

/// The `@lpm.dev` packages a manifest depends on directly, by short name,
/// aliases (`"ui": "npm:@lpm.dev/owner.ui@^1.0.0"`) included: the packages
/// whose skills an install materializes.
pub(crate) fn direct_lpm_dependencies(
    manifest: &serde_json::Value,
) -> Result<BTreeSet<String>, LpmError> {
    let mut packages = BTreeSet::new();
    for section in ["dependencies", "devDependencies", "optionalDependencies"] {
        let Some(dependencies) = manifest.get(section).and_then(serde_json::Value::as_object)
        else {
            continue;
        };
        for (name, spec) in dependencies {
            let target = spec
                .as_str()
                .and_then(|spec| spec.strip_prefix("npm:"))
                .map_or(name.as_str(), |aliased| {
                    aliased
                        .rfind('@')
                        .filter(|&at| at > 0)
                        .map_or(aliased, |at| &aliased[..at])
                });
            if target.starts_with("@lpm.dev/") {
                packages.insert(PackageName::parse(target)?.short());
            }
        }
    }
    Ok(packages)
}

/// The skills `lpm add` delivered, as `(@lpm.dev/<package>, version)` from
/// `lpm-sources.json`, for packages other than `direct` dependencies, which
/// install with their dependency's version.
pub(crate) fn added_source_skills(
    project_dir: &Path,
    direct: &BTreeSet<&str>,
) -> Result<Vec<(String, String)>, LpmError> {
    let mut skills: Vec<(String, String)> =
        crate::added_sources_state::load_skill_versions(project_dir)?
            .into_iter()
            .filter_map(|(short, version)| {
                let name = format!("@lpm.dev/{short}");
                (!direct.contains(name.as_str())).then_some((name, version))
            })
            .collect();
    skills.sort();
    skills.dedup_by(|left, right| left.0 == right.0);
    Ok(skills)
}

pub(crate) fn version_is_materialized(project_dir: &Path, name: &str, version: &str) -> bool {
    let Ok(name) = PackageName::parse(name) else {
        return false;
    };
    let package = name.short();
    let directory = project_dir.join(".lpm").join("skills").join(&package);
    materialized_directory_manifest(&directory, &package).is_some_and(|manifest| {
        manifest.version.as_deref() == Some(version) && recorded_on_this_machine(&manifest)
    })
}

fn package_materialization_complete(project_dir: &Path, package: &str) -> bool {
    let directory = project_dir.join(".lpm").join("skills").join(package);
    materialized_directory_manifest(&directory, package)
        .is_some_and(|manifest| recorded_on_this_machine(&manifest))
}

/// Whether LPM recorded the registry's answer for this set on this machine,
/// with exactly the set's skills and approvals, and needn't ask again yet.
/// A set copied in from elsewhere, such as one a repository commits, isn't.
fn recorded_on_this_machine(manifest: &PackageSkillsManifest) -> bool {
    let Some(version) = manifest.version.as_deref() else {
        return false;
    };
    super::reviews::read(&manifest.package, version).is_some_and(|record| {
        record.skills == manifest.skills
            && record.directories == manifest.directories
            && !record.wants_recheck()
    })
}

fn materialized_directory_manifest(
    directory: &Path,
    package: &str,
) -> Option<PackageSkillsManifest> {
    read_intact_set(directory, package, false).map(|(manifest, _)| manifest)
}

/// The set materialized at `directory`, `.lpm/skills/<owner.package>`, when
/// nothing in it changed since: its manifest is valid and each file
/// matches the digest the manifest records for it.
pub(crate) fn materialized_set(directory: &Path) -> Option<MaterializedSet> {
    let package = directory.file_name().and_then(|name| name.to_str())?;
    let (manifest, skills) = read_intact_set(directory, package, true)?;
    Some(MaterializedSet {
        package: manifest.package,
        version: manifest.version,
        skills,
        directories: manifest.directories,
        origin: manifest.origin,
    })
}

struct IntactSkillSet {
    manifest: PackageSkillsManifest,
    manifest_bytes: Vec<u8>,
    documents: Vec<(String, String)>,
}

/// The manifest of the intact set at `directory`, with each skill's name
/// and, when `keep_documents`, its document.
fn read_intact_set(
    directory: &Path,
    package: &str,
    keep_documents: bool,
) -> Option<(PackageSkillsManifest, Vec<(String, String)>)> {
    read_intact_set_with_manifest_bytes(directory, package, keep_documents)
        .map(|set| (set.manifest, set.documents))
}

fn read_intact_set_with_manifest_bytes(
    directory: &Path,
    package: &str,
    keep_documents: bool,
) -> Option<IntactSkillSet> {
    let Ok(metadata) = std::fs::symlink_metadata(directory) else {
        return None;
    };
    if lpm_common::is_symlink_or_junction(&metadata) || !metadata.is_dir() {
        return None;
    }
    let (PackageManifestStatus::Valid(manifest), Some(manifest_bytes)) =
        read_manifest_with_bytes(directory, package)
    else {
        return None;
    };
    let Ok(entries) = std::fs::read_dir(directory) else {
        return None;
    };
    let mut seen = BTreeSet::new();
    let mut documents = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else {
            return None;
        };
        let name = entry.file_name();
        if name == MANIFEST_FILE {
            continue;
        }
        let path = entry.path();
        if path.extension().is_none_or(|extension| extension != "md") {
            return None;
        }
        let skill_name = path.file_stem().and_then(|name| name.to_str())?;
        let expected_digest = manifest.skills.get(skill_name)?;
        let Ok(content) =
            lpm_common::read_text_file_capped_nofollow(&path, MAX_MATERIALIZED_SKILL_SIZE)
        else {
            return None;
        };
        if digest(content.as_bytes()) != *expected_digest {
            return None;
        }
        seen.insert(skill_name.to_string());
        if keep_documents {
            documents.push((skill_name.to_string(), content));
        }
    }
    documents.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    (seen.len() == manifest.skills.len()).then_some(IntactSkillSet {
        manifest,
        manifest_bytes,
        documents,
    })
}

struct ValidatedEntry<'a> {
    name: &'a str,
    content: Cow<'a, str>,
    warning: Option<&'a [lpm_registry::SkillReviewIssue]>,
}

fn validated_entries(skills: &[Skill]) -> Result<Vec<ValidatedEntry<'_>>, LpmError> {
    let mut seen = BTreeSet::new();
    let mut seen_folded = BTreeSet::new();
    let mut entries = Vec::with_capacity(skills.len());
    for skill in skills {
        if !lpm_common::is_safe_skill_name(&skill.name) {
            return Err(LpmError::Registry(format!(
                "registry returned an unsafe package skill name: {}",
                skill.name
            )));
        }
        let folded = lpm_common::names::fold_name(&skill.name).to_ascii_lowercase();
        if !seen.insert(skill.name.as_str()) || !seen_folded.insert(folded) {
            return Err(LpmError::Registry(format!(
                "registry returned duplicate package skill name: {}",
                skill.name
            )));
        }
        let content = materialized_content(skill)?;
        if content.len() as u64 > MAX_MATERIALIZED_SKILL_SIZE {
            return Err(LpmError::Skills(format!(
                "package skill '{}' exceeds the {MAX_MATERIALIZED_SKILL_SIZE}-byte limit ({} bytes)",
                skill.name,
                content.len()
            )));
        }
        entries.push(ValidatedEntry {
            name: skill.name.as_str(),
            content,
            warning: skill.warning.as_deref(),
        });
    }
    Ok(entries)
}

fn materialized_content(skill: &Skill) -> Result<Cow<'_, str>, LpmError> {
    if let Some(raw_content) = skill
        .raw_content
        .as_deref()
        .filter(|content| !content.is_empty())
    {
        return Ok(Cow::Borrowed(raw_content));
    }

    let content = skill
        .content
        .as_deref()
        .filter(|content| !content.is_empty())
        .ok_or_else(|| {
            LpmError::Registry(format!(
                "registry returned package skill `{}` without content",
                skill.name
            ))
        })?;
    if content.starts_with("---\n") || content.starts_with("---\r\n") {
        return Ok(Cow::Borrowed(content));
    }
    let Some(description) = skill.description.as_deref() else {
        return Ok(Cow::Borrowed(content));
    };

    let mut document = String::with_capacity(content.len() + description.len() + 128);
    document.push_str("---\nname: ");
    push_yaml_string(&mut document, &skill.name)?;
    document.push_str("\ndescription: ");
    push_yaml_string(&mut document, description)?;
    if let Some(version) = skill
        .version
        .as_deref()
        .filter(|version| !version.is_empty())
    {
        document.push_str("\nversion: ");
        push_yaml_string(&mut document, version)?;
    }
    if !skill.globs.is_empty() {
        document.push_str("\nglobs:");
        for glob in &skill.globs {
            document.push_str("\n  - ");
            push_yaml_string(&mut document, glob)?;
        }
    }
    document.push_str("\n---\n");
    document.push_str(content);
    Ok(Cow::Owned(document))
}

fn push_yaml_string(output: &mut String, value: &str) -> Result<(), LpmError> {
    let encoded = serde_json::to_string(value).map_err(|error| {
        LpmError::Json(serde::ser::Error::custom(format!(
            "failed to encode package skill frontmatter: {error}"
        )))
    })?;
    output.push_str(&encoded);
    Ok(())
}

pub(crate) fn digest(content: &[u8]) -> String {
    hex::encode(Sha256::digest(content))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_env::isolated_lpm_home;

    fn skill(name: &str, content: &str) -> Skill {
        Skill {
            name: name.to_string(),
            description: None,
            version: None,
            globs: Vec::new(),
            content: Some(content.to_string()),
            raw_content: None,
            size_bytes: None,
            warning: None,
        }
    }

    fn response(status: Option<&str>, available: Option<bool>, count: u32) -> SkillsResponse {
        SkillsResponse {
            name: "@lpm.dev/owner.package".into(),
            version: Some("1.0.0".into()),
            available,
            skills_count: Some(count),
            skills_status: status.map(str::to_string),
            skills: Vec::new(),
            skill_directories: Vec::new(),
        }
    }

    #[test]
    fn an_answer_counts_only_for_the_package_and_version_it_names() {
        let answer = response(None, Some(true), 1);
        assert!(answers_for(&answer, "owner.package", Some("1.0.0")).is_ok());
        assert!(answers_for(&answer, "owner.package", None).is_ok());
        assert!(answers_for(&answer, "owner.other", Some("1.0.0")).is_err());
        assert!(answers_for(&answer, "owner.package", Some("2.0.0")).is_err());
        let unversioned = SkillsResponse {
            version: None,
            ..response(None, Some(true), 1)
        };
        assert!(answers_for(&unversioned, "owner.package", Some("1.0.0")).is_err());
    }

    #[test]
    fn an_answer_naming_a_malformed_version_is_refused_without_repeating_it() {
        let malformed = "https://x-access-token:SKILLS-VERSION-SECRET@example.com/\u{1b}[2J";
        for asked in [None, Some("1.0.0")] {
            let answer = SkillsResponse {
                version: Some(malformed.into()),
                ..response(Some("rejected"), Some(false), 1)
            };

            let error = answers_for(&answer, "owner.package", asked).unwrap_err();

            let message = error.to_string();
            assert!(message.contains("owner.package"), "{message}");
            assert!(
                !message.contains("SKILLS-VERSION-SECRET") && !message.contains('\u{1b}'),
                "{message}"
            );
        }
    }

    #[test]
    fn an_answer_for_a_malformed_package_name_is_refused_without_repeating_it() {
        let answer = SkillsResponse {
            name: "https://x-access-token:SKILLS-NAME-SECRET@example.com/".into(),
            ..response(None, Some(true), 1)
        };

        let error = answers_for(&answer, "owner.package", None).unwrap_err();

        let message = error.to_string();
        assert!(message.contains("owner.package"), "{message}");
        assert!(!message.contains("SKILLS-NAME-SECRET"), "{message}");
    }

    #[test]
    fn direct_lpm_dependencies_follow_aliases_to_the_package_they_install() {
        let manifest = serde_json::json!({
            "dependencies": {
                "@lpm.dev/owner.direct": "^1.0.0",
                "ui": "npm:@lpm.dev/owner.aliased@^2.0.0",
                "bare": "npm:@lpm.dev/owner.unversioned",
                "@lpm.dev/owner.renamed": "npm:left-pad@1.3.0",
            },
            "devDependencies": { "@lpm.dev/owner.dev": "1.0.0", "react": "^19.0.0" },
        });

        let packages = direct_lpm_dependencies(&manifest).unwrap();

        assert_eq!(
            packages.into_iter().collect::<Vec<_>>(),
            [
                "owner.aliased",
                "owner.dev",
                "owner.direct",
                "owner.unversioned"
            ]
        );
    }

    #[test]
    fn unavailable_reason_follows_the_registry_review_states() {
        use SkillsUnavailable::*;
        let cases = [
            (Some("pending"), Some(false), 2, Some(UnderReview)),
            (Some("processing"), Some(false), 2, Some(UnderReview)),
            (Some("error"), Some(false), 2, Some(ReviewFailed)),
            (Some("unknown"), Some(false), 2, Some(ReviewFailed)),
            (Some("rejected"), Some(false), 2, Some(Rejected)),
            (Some("flagged"), Some(false), 0, Some(NoneApproved)),
            (Some("flagged"), Some(true), 1, None),
            (Some("approved"), Some(true), 2, None),
            (Some("approved"), Some(false), 2, Some(Withheld)),
            (None, Some(false), 0, None),
            (Some("approved"), Some(false), 0, None),
        ];
        for (status, available, count, expected) in cases {
            assert_eq!(
                unavailable_reason(&response(status, available, count)),
                expected,
                "{status:?} available={available:?} count={count}"
            );
        }
    }

    #[test]
    fn an_unavailable_answer_offering_only_skill_directories_offers_nothing() {
        let mut answer = response(None, Some(false), 0);
        answer.skill_directories = vec![SkillDirectory {
            name: "kit".into(),
            digest: format!("sha256:{}", "a".repeat(64)),
            warning: None,
        }];

        assert_eq!(
            unavailable_reason(&answer),
            Some(SkillsUnavailable::Withheld)
        );
    }

    #[test]
    fn unavailable_skills_name_the_version_and_keep_existing_skills() {
        let error = validate_response(&response(Some("rejected"), Some(false), 1)).unwrap_err();

        assert_eq!(error.error_code(), "skills");
        assert_eq!(
            error.to_string(),
            "skills error: package skills for @lpm.dev/owner.package@1.0.0 were rejected by security review; existing skills were kept"
        );
    }

    #[test]
    fn materialize_rejects_registry_path_traversal_before_writing() {
        let _lpm_home = isolated_lpm_home();
        let project = tempfile::tempdir().unwrap();
        let skills = vec![skill("../../escape", "bad")];

        let error = materialize(project.path(), "owner.package", Some("1.0.0"), &skills, &[])
            .err()
            .expect("unsafe registry skill name must fail");

        assert!(error.to_string().contains("unsafe package skill name"));
        assert!(!project.path().join("escape.md").exists());
    }

    #[cfg(unix)]
    #[test]
    fn materialize_rejects_symlinked_skills_parent_without_external_write() {
        let _lpm_home = isolated_lpm_home();
        let project = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir(project.path().join(".lpm")).unwrap();
        std::os::unix::fs::symlink(outside.path(), project.path().join(".lpm/skills")).unwrap();

        let error = materialize(
            project.path(),
            "owner.package",
            Some("1.0.0"),
            &[skill("guide", "content")],
            &[],
        )
        .err()
        .expect("symlinked parent must be rejected");

        assert!(error.to_string().contains("symlink"));
        assert!(!outside.path().join("owner.package").exists());
    }

    #[cfg(unix)]
    #[test]
    fn remove_rejects_symlinked_skills_parent_without_external_deletion() {
        let project = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let package = outside.path().join("owner.package");
        std::fs::create_dir_all(&package).unwrap();
        std::fs::write(package.join("guide.md"), "content").unwrap();
        std::fs::create_dir(project.path().join(".lpm")).unwrap();
        std::os::unix::fs::symlink(outside.path(), project.path().join(".lpm/skills")).unwrap();

        let error =
            remove(project.path(), "owner.package").expect_err("symlinked parent must be rejected");

        assert!(error.to_string().contains("symlink"));
        assert!(package.join("guide.md").is_file());
    }

    #[test]
    fn materialize_reconciles_removed_package_skills() {
        let _lpm_home = isolated_lpm_home();
        let project = tempfile::tempdir().unwrap();
        materialize(
            project.path(),
            "owner.package",
            Some("1.0.0"),
            &[skill("old", "old"), skill("kept", "before")],
            &[],
        )
        .unwrap();

        materialize(
            project.path(),
            "owner.package",
            Some("2.0.0"),
            &[skill("kept", "after")],
            &[],
        )
        .unwrap();

        let directory = project.path().join(".lpm/skills/owner.package");
        assert!(!directory.join("old.md").exists());
        assert_eq!(
            std::fs::read_to_string(directory.join("kept.md")).unwrap(),
            "after"
        );
    }

    #[test]
    fn materialize_reconstructs_redacted_frontmatter_with_the_authored_version() {
        let _lpm_home = isolated_lpm_home();
        let project = tempfile::tempdir().unwrap();
        let skill: Skill = serde_json::from_value(serde_json::json!({
            "name": "guide",
            "description": "Guidance written for an earlier package release",
            "version": "0.8.0",
            "globs": ["**/*.rs"],
            "content": "# Guide\n\nUse the supported API."
        }))
        .unwrap();

        materialize(
            project.path(),
            "owner.package",
            Some("1.0.0"),
            &[skill],
            &[],
        )
        .unwrap();

        let content =
            std::fs::read_to_string(project.path().join(".lpm/skills/owner.package/guide.md"))
                .unwrap();
        let (meta, body, errors) = lpm_skill::parse_agent_skill_frontmatter(&content);
        assert!(errors.is_empty(), "reconstructed frontmatter: {errors:?}");
        assert_eq!(meta.version.as_deref(), Some("0.8.0"));
        assert_eq!(meta.globs, ["**/*.rs"]);
        assert!(body.contains("Use the supported API."));
    }

    #[test]
    fn materialization_complete_detects_missing_skill_content() {
        let _lpm_home = isolated_lpm_home();
        let project = tempfile::tempdir().unwrap();
        materialize(
            project.path(),
            "owner.package",
            Some("1.0.0"),
            &[skill("guide", "content")],
            &[],
        )
        .unwrap();
        std::fs::remove_file(project.path().join(".lpm/skills/owner.package/guide.md")).unwrap();
        let package_json = r#"{"dependencies":{"@lpm.dev/owner.package":"1.0.0"}}"#;

        assert!(!materialization_complete(project.path(), package_json));
    }

    #[test]
    fn materialization_complete_reads_escaped_names_and_manifests_with_a_byte_order_mark() {
        let _lpm_home = isolated_lpm_home();
        let project = tempfile::tempdir().unwrap();
        let escaped = r#"{"dependencies":{"\u0040lpm.dev/owner.package":"1.0.0"}}"#;
        assert!(
            !materialization_complete(project.path(), escaped),
            "an escaped scope still names an LPM.dev dependency whose skills are missing"
        );
        materialize(
            project.path(),
            "owner.package",
            Some("1.0.0"),
            &[skill("guide", "content")],
            &[],
        )
        .unwrap();

        assert!(materialization_complete(
            project.path(),
            "\u{feff}{\"dependencies\":{\"@lpm.dev/owner.package\":\"1.0.0\"}}"
        ));
    }

    #[test]
    fn read_manifest_rejects_oversized_ownership_files() {
        let project = tempfile::tempdir().unwrap();
        let directory = project.path().join("owner.package");
        std::fs::create_dir(&directory).unwrap();
        std::fs::write(
            directory.join(MANIFEST_FILE),
            vec![b' '; MAX_MANIFEST_SIZE as usize + 1],
        )
        .unwrap();

        assert!(matches!(
            read_manifest(&directory, "owner.package"),
            PackageManifestStatus::Invalid
        ));
    }

    #[cfg(unix)]
    #[test]
    fn read_manifest_rejects_symlinked_ownership_files() {
        let project = tempfile::tempdir().unwrap();
        let directory = project.path().join("owner.package");
        let external = project.path().join("manifest.json");
        std::fs::create_dir(&directory).unwrap();
        std::fs::write(
            &external,
            r#"{"schema_version":1,"package":"owner.package","version":"1.0.0","skills":{}}"#,
        )
        .unwrap();
        std::os::unix::fs::symlink(&external, directory.join(MANIFEST_FILE)).unwrap();

        assert!(matches!(
            read_manifest(&directory, "owner.package"),
            PackageManifestStatus::Invalid
        ));
    }

    #[test]
    fn remove_deletes_package_owned_skill_directory() {
        let _lpm_home = isolated_lpm_home();
        let project = tempfile::tempdir().unwrap();
        materialize(
            project.path(),
            "owner.package",
            Some("1.0.0"),
            &[skill("guide", "content")],
            &[],
        )
        .unwrap();

        let removed = remove(project.path(), "@lpm.dev/owner.package").unwrap();

        assert!(removed > 0);
        assert!(!project.path().join(".lpm/skills/owner.package").exists());
    }

    #[test]
    fn materialized_skills_rollback_restores_previous_version_and_preserves_concurrent_user_files()
    {
        let _lpm_home = isolated_lpm_home();
        let project = tempfile::tempdir().unwrap();
        let dir = project.path().join(".lpm/skills/owner.package");

        // Fresh materialization rolls back by removing the new skill dir.
        let r1 = materialize(
            project.path(),
            "owner.package",
            Some("1.0.0"),
            &[skill("guide", "v1 content")],
            &[],
        )
        .unwrap();
        r1.rollback.restore();
        assert!(!dir.exists());

        // Upgrade materialization (v1 -> v2) rolls back cleanly to v1.
        materialize(
            project.path(),
            "owner.package",
            Some("1.0.0"),
            &[skill("guide", "v1 content")],
            &[],
        )
        .unwrap();
        let r2 = materialize(
            project.path(),
            "owner.package",
            Some("2.0.0"),
            &[skill("guide", "v2 content")],
            &[],
        )
        .unwrap();
        assert!(
            std::fs::read_to_string(dir.join("guide.md"))
                .unwrap()
                .contains("v2 content")
        );
        r2.rollback.restore();
        assert!(
            std::fs::read_to_string(dir.join("guide.md"))
                .unwrap()
                .contains("v1 content")
        );

        // Concurrent user file added after materialize is preserved on rollback.
        let r3 = materialize(
            project.path(),
            "owner.package",
            Some("2.0.0"),
            &[skill("guide", "v2 content")],
            &[],
        )
        .unwrap();
        std::fs::write(dir.join("local.md"), "user notes").unwrap();
        r3.rollback.restore();
        assert_eq!(
            std::fs::read_to_string(dir.join("local.md")).unwrap(),
            "user notes"
        );

        // Oversized (> 1 MiB) skill is rejected cleanly before writing.
        let large_project = tempfile::tempdir().unwrap();
        let large_dir = large_project.path().join(".lpm/skills/owner.large");
        let big_body = "x".repeat(MAX_MATERIALIZED_SKILL_SIZE as usize + 64);
        assert!(
            materialize(
                large_project.path(),
                "owner.large",
                Some("1.0.0"),
                &[skill("guide", &big_body)],
                &[],
            )
            .is_err()
        );
        assert!(!large_dir.exists());

        // Oversized (> 64 KiB) skill manifest is rejected cleanly before publishing.
        let many_skills: Vec<Skill> = (0..900)
            .map(|i| skill(&format!("skill-{i:04}"), "short body"))
            .collect();
        let many_dir = large_project.path().join(".lpm/skills/owner.many");
        assert!(
            materialize(
                large_project.path(),
                "owner.many",
                Some("1.0.0"),
                &many_skills,
                &[],
            )
            .is_err()
        );
        assert!(!many_dir.exists());

        // Case-colliding skill names are rejected before staging.
        let collide_dir = large_project.path().join(".lpm/skills/owner.collide");
        assert!(
            materialize(
                large_project.path(),
                "owner.collide",
                Some("1.0.0"),
                &[skill("Guide", "first"), skill("guide", "second")],
                &[],
            )
            .is_err()
        );
        assert!(!collide_dir.exists());
    }
}
