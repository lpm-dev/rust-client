//! A package's authored skills: the direct `.md` files in `lpm-skills/` at
//! the published root, checked with [`lpm_skill`]'s rules before publish.
//! They ship in the tarball at the same path. `.lpm/` is never published,
//! so skills left in `.lpm/skills/` by older versions are reported until
//! they move.

use std::io::Read as _;
use std::path::Path;

use lpm_common::LpmError;
use lpm_skill::{AUTHORED_SKILLS_DIR, LocatedSecurityIssue, SkillEntry};
use sha2::{Digest, Sha256};

const SKILLS_PREFIX: &str = "lpm-skills/";
/// How deep the walk for Markdown in subdirectories of `lpm-skills/` goes.
const MAX_NESTING: usize = 16;

#[derive(Debug, Default)]
pub(crate) struct ValidationReport {
    pub(crate) directory_found: bool,
    pub(crate) valid_files: Vec<String>,
    pub(crate) errors: Vec<String>,
    pub(crate) security_issues: Vec<LocatedSecurityIssue>,
    /// Security warnings the skills publish with.
    pub(crate) security_warnings: Vec<LocatedSecurityIssue>,
    pub(crate) total_size_bytes: u64,
    pub(crate) validated_files: Vec<ValidatedSkillFile>,
    /// The `skills/<name>/` directories, in the standard Agent Skills
    /// layout, that pass the rules installs check them with.
    pub(crate) skill_directories: Vec<String>,
    /// What keeps the others from linking for agents: structural problems
    /// and blocking scan findings, each naming its path.
    pub(crate) skill_directory_problems: Vec<String>,
    /// Scan warnings in the directories, which don't keep them from
    /// linking or publishing.
    pub(crate) skill_directory_warnings: Vec<String>,
    /// The directories that pass but that LPM.dev won't review, so installs
    /// from LPM.dev never link them, each saying why.
    pub(crate) skill_directories_unreviewed: Vec<String>,
}

#[derive(Debug)]
pub(crate) struct ValidatedSkillFile {
    pub(crate) archive_path: String,
    pub(crate) name: String,
    pub(crate) content: Vec<u8>,
}

impl ValidationReport {
    pub(crate) fn is_valid(&self) -> bool {
        self.errors.is_empty() && self.security_issues.is_empty()
    }

    pub(crate) fn error_count(&self) -> usize {
        self.errors.len() + self.security_issues.len()
    }
}

/// Checks the authored skills a publish of the project at `project_dir`
/// would ship: those of `publishConfig.directory` when `package.json`
/// names one, else of the project.
pub(crate) fn validate_project(project_dir: &Path) -> Result<ValidationReport, LpmError> {
    let canonical = project_dir.canonicalize().map_err(LpmError::Io)?;
    let root = crate::commands::publish_common::open_tarball_source_root(&canonical)
        .map_err(skills_path_error)?;
    let directory = match lpm_common::read_text_file_capped_nofollow(
        &canonical.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) {
        Ok(content) => {
            let pkg_json: serde_json::Value = serde_json::from_str(lpm_common::strip_utf8_bom_str(
                &content,
            ))
            .map_err(|error| LpmError::PackageJson(format!("invalid package.json: {error}")))?;
            crate::commands::publish_common::publish_directory(&pkg_json)?
        }
        Err(lpm_common::BoundedReadError::NotFound { .. }) => None,
        Err(error) => return Err(LpmError::PackageJson(error.to_string())),
    };
    let Some(relative) = directory else {
        return validate_publish_directory(&root, project_dir);
    };
    let published_path = project_dir.join(&relative);
    let published = crate::commands::publish_common::open_cap_directory_path(&root, &relative)
        .map_err(skills_path_error)?
        .ok_or_else(|| {
            LpmError::PackageJson(format!(
                "package.json publishConfig.directory does not exist or is not a safe directory: {}",
                published_path.display()
            ))
        })?;
    validate_publish_directory(&published, &published_path)
}

/// Checks the authored skills in an open published root. `project_path`
/// names the root in errors.
pub(crate) fn validate_publish_directory(
    project_root: &cap_std::fs::Dir,
    project_path: &Path,
) -> Result<ValidationReport, LpmError> {
    use cap_fs_ext::DirExt as _;

    let mut host_errors = skills_left_in_lpm_state(project_root)?;
    let SkillDirectoriesCheck {
        valid: skill_directories,
        problems: skill_directory_problems,
        warnings: skill_directory_warnings,
        unreviewed: skill_directories_unreviewed,
    } = check_skill_directories(project_root);
    let skills_dir = match project_root.open_dir_nofollow(AUTHORED_SKILLS_DIR) {
        Ok(directory) => directory,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            host_errors.sort();
            return Ok(ValidationReport {
                errors: host_errors,
                skill_directories,
                skill_directory_problems,
                skill_directory_warnings,
                skill_directories_unreviewed,
                ..ValidationReport::default()
            });
        }
        Err(_) => {
            return Err(LpmError::Skills(format!(
                "package skill path is unsafe: {}",
                project_path.join(AUTHORED_SKILLS_DIR).display()
            )));
        }
    };
    let mut entries = Vec::new();
    collect_entries(&skills_dir, "", 0, &mut entries, &mut host_errors)?;
    entries.sort_by(|left, right| left.path.cmp(&right.path));
    let mut skill_files = 0usize;
    for entry in &mut entries {
        if !lpm_skill::is_skill_file(&entry.path) {
            continue;
        }
        skill_files += 1;
        if skill_files > lpm_skill::MAX_SKILL_COUNT + 1 {
            break;
        }
        if lpm_skill::reads_content(&entry.path, entry.size) {
            entry.content = Some(read_skill_file(&skills_dir, &entry.path, entry.size)?);
        }
    }
    let report = lpm_skill::validate(SKILLS_PREFIX, &entries);

    let mut errors = host_errors;
    errors.extend(report.errors);
    errors.sort();
    let validated_files = if errors.is_empty() {
        report
            .skills
            .iter()
            .map(|skill| ValidatedSkillFile {
                archive_path: format!("{SKILLS_PREFIX}{}", skill.path),
                name: skill.name.clone(),
                content: skill.raw.clone().into_bytes(),
            })
            .collect()
    } else {
        Vec::new()
    };
    Ok(ValidationReport {
        directory_found: true,
        valid_files: validated_files
            .iter()
            .map(|skill| skill.archive_path.clone())
            .collect(),
        errors,
        security_issues: report.security_issues,
        security_warnings: report.security_warnings,
        total_size_bytes: report.total_size,
        validated_files,
        skill_directories,
        skill_directory_problems,
        skill_directory_warnings,
        skill_directories_unreviewed,
    })
}

/// What checking the `skills/<name>/` directories found.
struct SkillDirectoriesCheck {
    /// The directories that pass, as `skills/<name>/`.
    valid: Vec<String>,
    /// What keeps a directory from linking for agents.
    problems: Vec<String>,
    /// Scan warnings, which don't.
    warnings: Vec<String>,
    /// Why LPM.dev won't review some that pass.
    unreviewed: Vec<String>,
}

/// Checks the `skills/<name>/` directories at the published root as
/// installs read and check them: the first ones in name order that hold a
/// regular `SKILL.md`, never through a link. Links, names installs ignore
/// and directories past the limit are reported.
fn check_skill_directories(project_root: &cap_std::fs::Dir) -> SkillDirectoriesCheck {
    use cap_fs_ext::DirExt as _;

    let mut check = SkillDirectoriesCheck {
        valid: Vec::new(),
        problems: Vec::new(),
        warnings: Vec::new(),
        unreviewed: Vec::new(),
    };
    let mut passed = Vec::new();
    let root = match project_root.open_dir_nofollow(lpm_skill::SKILL_DIRECTORIES_ROOT) {
        Ok(root) => root,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return check,
        Err(error) => {
            check.problems.push(format!("skills/: {error}"));
            return check;
        }
    };
    let Ok(entries) = root.entries() else {
        check
            .problems
            .push("skills/: the directory can't be listed".into());
        return check;
    };
    let mut names = Vec::new();
    for (index, entry) in entries.flatten().enumerate() {
        if index == lpm_skill::MAX_SKILLS_ROOT_ENTRIES {
            check.problems.push(format!(
                "skills/: holds more than {} entries; installs link none of its skills",
                lpm_skill::MAX_SKILLS_ROOT_ENTRIES
            ));
            return check;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let Ok(metadata) = root.symlink_metadata(&name) else {
            continue;
        };
        if crate::project_fs::is_link(&metadata) {
            check.problems.push(format!(
                "skills/{name}: is a link; installs never follow it"
            ));
        } else if metadata.is_dir() {
            if lpm_skill::is_skill_name(&name) {
                names.push(name);
            } else {
                check.problems.push(format!(
                    "skills/{name}/: isn't a skill name (lowercase letters, digits and single hyphens); installs ignore it"
                ));
            }
        }
    }
    names.sort_unstable();
    let mut checked = 0;
    for name in names {
        let prefix = format!("skills/{name}/");
        let document = root
            .symlink_metadata(std::path::Path::new(&name).join(lpm_skill::SKILL_DOCUMENT))
            .is_ok_and(|metadata| metadata.is_file());
        if !document {
            check.problems.push(format!(
                "{prefix}: has no regular SKILL.md; installs ignore it"
            ));
            continue;
        }
        if checked == lpm_skill::MAX_SKILL_DIRECTORIES {
            check.problems.push(format!(
                "{prefix}: past the first {} skill directories, which installs read",
                lpm_skill::MAX_SKILL_DIRECTORIES
            ));
            continue;
        }
        checked += 1;
        let entries = match crate::dependency_skills::read_skill_directory(project_root, &name) {
            Ok(entries) => entries,
            Err(error) => {
                check.problems.push(format!("{prefix}: {error}"));
                continue;
            }
        };
        match lpm_skill::check_skill_directory(&name, &entries) {
            Err(errors) => check
                .problems
                .extend(errors.into_iter().map(|error| format!("{prefix}{error}"))),
            Ok(skill) => {
                let mut blocked = false;
                for finding in &skill.findings {
                    let line = finding.directory_message(&name);
                    if finding.issue.severity == lpm_skill::SkillSecuritySeverity::Block {
                        blocked = true;
                        check.problems.push(line);
                    } else {
                        check.warnings.push(line);
                    }
                }
                if !blocked && let Some(problem) = skill.link_problem() {
                    blocked = true;
                    check.problems.push(problem);
                }
                if !blocked {
                    check.valid.push(prefix);
                    passed.push((name, skill.size));
                }
            }
        }
    }
    check.unreviewed =
        lpm_skill::review_plan(passed.iter().map(|(name, size)| (name.as_str(), *size)))
            .into_iter()
            .filter_map(|(name, outcome)| outcome.map(|unreviewed| unreviewed.message(name)))
            .collect();
    check
}

/// Errors for skills an older version had authors keep directly in
/// `.lpm/skills/`, which is never published.
fn skills_left_in_lpm_state(project_root: &cap_std::fs::Dir) -> Result<Vec<String>, LpmError> {
    use cap_fs_ext::DirExt as _;

    let Ok(state) = project_root.open_dir_nofollow(lpm_common::PROJECT_STATE_DIR) else {
        return Ok(Vec::new());
    };
    let Ok(skills) = state.open_dir_nofollow("skills") else {
        return Ok(Vec::new());
    };
    let mut errors = Vec::new();
    for entry in skills.entries()? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let metadata = skills.symlink_metadata(name)?;
        if metadata.is_file()
            && !crate::commands::publish_common::metadata_is_link_or_reparse(&metadata)
            && lpm_skill::is_skill_file(name)
        {
            errors.push(format!(
                ".lpm/skills/{name}: authored skills live in lpm-skills/ — move it to lpm-skills/{name} (.lpm/ is never published or committed)"
            ));
        }
    }
    Ok(errors)
}

fn collect_entries(
    directory: &cap_std::fs::Dir,
    relative: &str,
    depth: usize,
    entries: &mut Vec<SkillEntry>,
    errors: &mut Vec<String>,
) -> Result<(), LpmError> {
    use cap_fs_ext::DirExt as _;

    for entry in directory.entries()? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            errors.push(format!(
                "{SKILLS_PREFIX}{relative}{}: skill file names must be UTF-8",
                name.to_string_lossy()
            ));
            continue;
        };
        let path = format!("{relative}{name}");
        let metadata = directory.symlink_metadata(name)?;
        if crate::commands::publish_common::metadata_is_link_or_reparse(&metadata) {
            errors.push(format!(
                "{SKILLS_PREFIX}{path}: package skill entries must not be symlinks"
            ));
        } else if metadata.is_dir() {
            if depth >= MAX_NESTING {
                errors.push(format!(
                    "{SKILLS_PREFIX}{path}: nested too deeply under {SKILLS_PREFIX}"
                ));
                continue;
            }
            let nested = directory.open_dir_nofollow(name).map_err(LpmError::Io)?;
            collect_entries(&nested, &format!("{path}/"), depth + 1, entries, errors)?;
        } else if metadata.is_file()
            && (lpm_skill::is_skill_file(&path) || lpm_skill::is_nested_markdown(&path))
        {
            entries.push(SkillEntry {
                path,
                size: metadata.len(),
                content: None,
            });
        }
    }
    Ok(())
}

fn read_skill_file(
    skills_dir: &cap_std::fs::Dir,
    path: &str,
    size: u64,
) -> Result<Vec<u8>, LpmError> {
    let (file, _) = crate::commands::publish_common::open_tarball_source_file(
        skills_dir,
        Path::new(path),
        &format!("{SKILLS_PREFIX}{path}"),
    )
    .map_err(skills_path_error)?;
    let mut bytes = Vec::with_capacity(size as usize);
    file.take(lpm_skill::MAX_SKILL_SIZE + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Reports a publish helper's refusal of a path the skills check opens, or
/// its failure to open one, as a skills failure, keeping its message and,
/// for an I/O failure whose message doesn't say it, its kind.
fn skills_path_error(error: LpmError) -> LpmError {
    match error {
        LpmError::Publish(message) => LpmError::Skills(message),
        LpmError::Io(error) => {
            let message = error.to_string();
            let kind = error.kind().to_string();
            if message.to_lowercase().contains(&kind) {
                LpmError::Skills(message)
            } else {
                LpmError::Skills(format!("{message} ({kind})"))
            }
        }
        other => other,
    }
}

#[cfg(test)]
pub(crate) fn compute_digest(project_dir: &Path) -> Result<String, LpmError> {
    let report = validate_project(project_dir)?;
    if !report.is_valid() {
        return Err(LpmError::Skills(format!(
            "cannot compute package skill digest: {}",
            report.errors.join(", ")
        )));
    }
    Ok(compute_validated_digest(&report.validated_files))
}

pub(crate) fn compute_validated_digest(skills: &[ValidatedSkillFile]) -> String {
    let mut entries = skills.iter().collect::<Vec<_>>();
    entries.sort_by(|left, right| left.name.cmp(&right.name));
    let mut hasher = Sha256::new();
    for skill in entries {
        hasher.update(skill.name.as_bytes());
        hasher.update(b"\0");
        hasher.update(&skill.content);
        hasher.update(b"\0");
    }
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_skill(name: &str) -> String {
        format!(
            "---\nname: {name}\ndescription: A complete package skill for validation\n---\n# Guide\n\n{}",
            "This package guidance explains the supported workflow with concrete examples and enough detail for an agent to use it correctly."
        )
    }

    fn project_with_skills(files: &[(&str, String)]) -> tempfile::TempDir {
        let project = tempfile::tempdir().unwrap();
        for (path, content) in files {
            let path = project.path().join("lpm-skills").join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        }
        project
    }

    #[test]
    fn a_project_directory_that_cannot_be_opened_is_a_skills_error() {
        let parent = tempfile::tempdir().unwrap();
        let not_a_directory = parent.path().join("project");
        std::fs::write(&not_a_directory, "a file where the project should be").unwrap();

        let error = validate_project(&not_a_directory).unwrap_err();

        assert_eq!(error.error_code(), "skills", "{error}");
        let message = error.to_string();
        assert!(
            message.contains("failed to open publish source directory")
                && message.contains("project"),
            "{message}"
        );
    }

    #[test]
    fn validates_direct_markdown_files_in_lpm_skills() {
        let project = project_with_skills(&[
            ("usage.md", valid_skill("usage")),
            ("notes.txt", "kept out of the package".into()),
        ]);

        let report = validate_project(project.path()).unwrap();

        assert!(report.is_valid(), "{:?}", report.errors);
        assert_eq!(report.valid_files, ["lpm-skills/usage.md"]);
        assert_eq!(
            report.validated_files[0].archive_path,
            "lpm-skills/usage.md"
        );
        assert_eq!(report.validated_files[0].name, "usage");
    }

    #[test]
    fn validates_the_skills_of_the_directory_publish_packs() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"pkg","version":"1.0.0","publishConfig":{"directory":"dist"}}"#,
        )
        .unwrap();
        std::fs::create_dir_all(project.path().join("lpm-skills")).unwrap();
        std::fs::write(
            project.path().join("lpm-skills/usage.md"),
            valid_skill("usage"),
        )
        .unwrap();
        std::fs::create_dir_all(project.path().join("dist/lpm-skills")).unwrap();
        std::fs::write(
            project.path().join("dist/lpm-skills/broken.md"),
            "no frontmatter\n",
        )
        .unwrap();

        let report = validate_project(project.path()).unwrap();

        assert!(!report.is_valid());
        assert!(
            report
                .errors
                .iter()
                .any(|error| error.contains("broken.md")),
            "{:?}",
            report.errors
        );
    }

    #[test]
    fn a_project_without_lpm_skills_has_nothing_to_validate() {
        let project = tempfile::tempdir().unwrap();

        let report = validate_project(project.path()).unwrap();

        assert!(!report.directory_found);
        assert!(report.is_valid());
    }

    #[test]
    fn reports_skills_left_in_lpm_state_and_ignores_installed_sets() {
        let project = tempfile::tempdir().unwrap();
        let state = project.path().join(".lpm/skills");
        std::fs::create_dir_all(state.join("owner.package")).unwrap();
        std::fs::write(state.join("owner.package/usage.md"), valid_skill("usage")).unwrap();
        std::fs::write(state.join("guide.md"), valid_skill("guide")).unwrap();

        let report = validate_project(project.path()).unwrap();

        assert_eq!(
            report.errors,
            [
                ".lpm/skills/guide.md: authored skills live in lpm-skills/ — move it to lpm-skills/guide.md (.lpm/ is never published or committed)"
            ]
        );
    }

    #[test]
    fn markdown_in_a_subdirectory_fails_validation() {
        let project = project_with_skills(&[
            ("usage.md", valid_skill("usage")),
            ("guides/intro.md", valid_skill("intro")),
        ]);

        let report = validate_project(project.path()).unwrap();

        assert_eq!(
            report.errors,
            [
                "lpm-skills/guides/intro.md: package skills must be direct .md files under lpm-skills/"
            ]
        );
        assert!(report.validated_files.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_linked_skill_fails_validation() {
        let project = project_with_skills(&[("usage.md", valid_skill("usage"))]);
        std::os::unix::fs::symlink(
            project.path().join("lpm-skills/usage.md"),
            project.path().join("lpm-skills/linked.md"),
        )
        .unwrap();

        let report = validate_project(project.path()).unwrap();

        assert_eq!(
            report.errors,
            ["lpm-skills/linked.md: package skill entries must not be symlinks"]
        );
    }

    #[test]
    fn a_skill_file_that_changed_before_it_was_read_is_a_skills_error() {
        let project = project_with_skills(&[("usage.md", valid_skill("usage"))]);
        let skills_dir = cap_std::fs::Dir::open_ambient_dir(
            project.path().join("lpm-skills"),
            cap_std::ambient_authority(),
        )
        .unwrap();
        std::fs::remove_file(project.path().join("lpm-skills/usage.md")).unwrap();

        let error = read_skill_file(&skills_dir, "usage.md", 0).unwrap_err();

        assert_eq!(error.error_code(), "skills");
        assert!(error.to_string().contains("lpm-skills/usage.md"), "{error}");
    }

    #[test]
    fn rejects_more_than_ten_skills_and_reads_at_most_one_more() {
        let files: Vec<(String, String)> = (0..=lpm_skill::MAX_SKILL_COUNT + 3)
            .map(|index| {
                let name = format!("skill-{index:02}");
                (format!("{name}.md"), valid_skill(&name))
            })
            .collect();
        let files: Vec<(&str, String)> = files
            .iter()
            .map(|(path, content)| (path.as_str(), content.clone()))
            .collect();
        let project = project_with_skills(&files);

        let report = validate_project(project.path()).unwrap();

        assert!(
            report
                .errors
                .contains(&"too many package skills; maximum is 10".to_string())
        );
        assert!(report.validated_files.is_empty());
    }

    #[test]
    fn digest_depends_on_names_and_content() {
        let first = project_with_skills(&[("usage.md", valid_skill("usage"))]);
        let second = project_with_skills(&[("usage.md", valid_skill("usage"))]);
        let changed = project_with_skills(&[("usage.md", valid_skill("usage") + " more")]);

        assert_eq!(
            compute_digest(first.path()).unwrap(),
            compute_digest(second.path()).unwrap()
        );
        assert_ne!(
            compute_digest(first.path()).unwrap(),
            compute_digest(changed.path()).unwrap()
        );
    }
}
