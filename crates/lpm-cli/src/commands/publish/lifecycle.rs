use crate::commands::publish_common::{self, DirectoryIdentity};
use crate::install_ui;
use lpm_common::LpmError;
use std::collections::{BTreeSet, HashSet};
use std::io::IsTerminal as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

const BEFORE_PACK_PHASES: &[&str] = &["prepublishOnly", "prepack", "prepare"];
const AFTER_PACK_PHASES: &[&str] = &["postpack"];
const AFTER_PUBLISH_PHASES: &[&str] = &["publish", "postpublish"];
const PUBLISH_LIFECYCLE_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Debug)]
pub(crate) struct PublishLifecycle {
    directory_identity: DirectoryIdentity,
    package_name: String,
    package_version: String,
    before_pack: Vec<PublishLifecycleScript>,
    after_pack: Vec<PublishLifecycleScript>,
    after_publish: Vec<PublishLifecycleScript>,
    /// What the project's scripts read besides the project, found once for
    /// the run's first script.
    dependency_read_dirs: std::sync::OnceLock<Vec<std::path::PathBuf>>,
}

#[derive(Debug)]
struct PublishLifecycleScript {
    phase: &'static str,
    command: String,
}

/// The command a package's lifecycle scripts run for.
#[derive(Debug, Clone, Copy)]
enum LifecycleCommand {
    Publish,
    Release,
    Stage,
}

impl LifecycleCommand {
    fn name(self) -> &'static str {
        match self {
            Self::Publish => "lpm publish",
            Self::Release => "lpm release",
            Self::Stage => "lpm stage",
        }
    }

    fn operation(self) -> &'static str {
        match self {
            Self::Publish | Self::Release => "publish",
            Self::Stage => "stage",
        }
    }

    /// A stage stops before the upload, so `publish` and `postpublish`
    /// don't run.
    fn runs_publish_phases(self) -> bool {
        !matches!(self, Self::Stage)
    }
}

/// How a failed publish script can be run again. Before the upload, the
/// whole command runs again. After it the version may already be published,
/// so nothing is suggested and the run's own warning says what to check.
fn retry_after_failure(after_upload: bool) -> Option<&'static str> {
    (!after_upload).then_some("the command again")
}

impl PublishLifecycle {
    pub(crate) fn load_for_publish(
        project_dir: &Path,
        yes: bool,
        ignore_scripts: bool,
        json_output: bool,
    ) -> Result<Option<Self>, LpmError> {
        Self::load(
            project_dir,
            yes,
            ignore_scripts,
            json_output,
            LifecycleCommand::Publish,
        )
    }

    pub(crate) fn load_for_stage(
        project_dir: &Path,
        yes: bool,
        ignore_scripts: bool,
        json_output: bool,
    ) -> Result<Option<Self>, LpmError> {
        Self::load(
            project_dir,
            yes,
            ignore_scripts,
            json_output,
            LifecycleCommand::Stage,
        )
    }

    fn load(
        project_dir: &Path,
        yes: bool,
        ignore_scripts: bool,
        json_output: bool,
        command: LifecycleCommand,
    ) -> Result<Option<Self>, LpmError> {
        if ignore_scripts {
            return Ok(None);
        }
        let directory = publish_common::open_tarball_source_root(project_dir)?;
        Self::load_from_directory(project_dir, &directory, yes, json_output, command)
    }

    pub(crate) fn load_for_release(
        project_dir: &Path,
        directory: &cap_std::fs::Dir,
        yes: bool,
        ignore_scripts: bool,
        json_output: bool,
    ) -> Result<Option<Self>, LpmError> {
        if ignore_scripts {
            return Ok(None);
        }
        Self::load_from_directory(
            project_dir,
            directory,
            yes,
            json_output,
            LifecycleCommand::Release,
        )
    }

    fn load_from_directory(
        project_dir: &Path,
        directory: &cap_std::fs::Dir,
        yes: bool,
        json_output: bool,
        command: LifecycleCommand,
    ) -> Result<Option<Self>, LpmError> {
        let content = read_lifecycle_manifest_text(project_dir, directory)?;
        let package: lpm_workspace::PackageJson =
            serde_json::from_str(lpm_common::strip_utf8_bom_str(&content))?;
        let before_pack = scripts_for_phases(&package.scripts, BEFORE_PACK_PHASES);
        let after_pack = scripts_for_phases(&package.scripts, AFTER_PACK_PHASES);
        let after_publish = if command.runs_publish_phases() {
            scripts_for_phases(&package.scripts, AFTER_PUBLISH_PHASES)
        } else {
            Vec::new()
        };
        let script_count = before_pack.len() + after_pack.len() + after_publish.len();
        if script_count == 0 {
            return Ok(None);
        }
        require_consent(yes, json_output, command, script_count)?;
        Ok(Some(Self {
            directory_identity: DirectoryIdentity::from_directory(directory)
                .map_err(LpmError::Io)?,
            package_name: package.name.unwrap_or_else(|| "<anonymous>".into()),
            package_version: package.version.unwrap_or_else(|| "0.0.0".into()),
            before_pack,
            after_pack,
            after_publish,
            dependency_read_dirs: std::sync::OnceLock::new(),
        }))
    }

    pub(crate) fn run_before_pack(
        &self,
        project_dir: &Path,
        json_output: bool,
    ) -> Result<(), LpmError> {
        self.run_scripts(
            project_dir,
            &self.before_pack,
            json_output,
            retry_after_failure(false),
        )
    }

    pub(crate) fn run_after_pack(
        &self,
        project_dir: &Path,
        json_output: bool,
    ) -> Result<(), LpmError> {
        self.run_scripts(
            project_dir,
            &self.after_pack,
            json_output,
            retry_after_failure(false),
        )
    }

    pub(crate) fn run_after_publish(
        &self,
        project_dir: &Path,
        json_output: bool,
    ) -> Result<(), LpmError> {
        self.run_scripts(
            project_dir,
            &self.after_publish,
            json_output,
            retry_after_failure(true),
        )
    }

    fn run_scripts(
        &self,
        project_dir: &Path,
        scripts: &[PublishLifecycleScript],
        json_output: bool,
        retry: Option<&str>,
    ) -> Result<(), LpmError> {
        for script in scripts {
            self.run_script(project_dir, script, json_output, retry)?;
        }
        Ok(())
    }

    fn run_script(
        &self,
        project_dir: &Path,
        script: &PublishLifecycleScript,
        json_output: bool,
        retry: Option<&str>,
    ) -> Result<(), LpmError> {
        let directory = publish_common::open_tarball_source_root(project_dir)?;
        if DirectoryIdentity::from_directory(&directory).map_err(LpmError::Io)?
            != self.directory_identity
        {
            return Err(LpmError::ProjectFile(
                "publish lifecycle directory changed; retry the command".into(),
            ));
        }
        #[cfg(windows)]
        let _guards = pin_windows_lifecycle_directory(project_dir, &directory)?;
        if !json_output {
            install_ui::phase_line(crate::install_ui::terminal_line!(
                "Running publish lifecycle {}",
                install_ui::yellow(script.phase)
            ));
        }
        let runtime = tempfile::Builder::new()
            .prefix("lpm-publish-lifecycle-")
            .tempdir()
            .map_err(LpmError::Io)?;
        let store_root = runtime.path().join("store");
        std::fs::create_dir(&store_root).map_err(LpmError::Io)?;
        #[cfg(target_os = "macos")]
        lpm_common::platform::macos_seed_xcrun_cache(runtime.path());
        let envs = self.envs_for(project_dir, runtime.path(), script);
        let dependency_read_dirs = match self.dependency_read_dirs.get() {
            Some(dirs) => dirs,
            None => {
                let dirs = publish_read_dirs(project_dir, &directory)?;
                self.dependency_read_dirs.get_or_init(|| dirs)
            }
        };
        crate::commands::rebuild::execute_publish_lifecycle_script(
            &script.command,
            &self.package_name,
            &self.package_version,
            project_dir,
            &directory,
            &envs,
            dependency_read_dirs,
            &store_root,
            runtime.path(),
            runtime.path(),
            PUBLISH_LIFECYCLE_TIMEOUT,
            retry,
        )
        .map_err(|error| {
            LpmError::Script(format!(
                "publish lifecycle script `{}` failed: {error}",
                script.phase
            ))
        })?;
        let current = publish_common::open_tarball_source_root(project_dir)?;
        if DirectoryIdentity::from_directory(&current).map_err(LpmError::Io)?
            != self.directory_identity
        {
            return Err(LpmError::ProjectFile(
                "publish lifecycle directory changed; retry the command".into(),
            ));
        }
        Ok(())
    }

    fn envs_for(
        &self,
        project_dir: &Path,
        runtime_dir: &Path,
        script: &PublishLifecycleScript,
    ) -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
        let inherited_path = std::env::var_os("PATH");
        let mut envs = Vec::with_capacity(14);
        envs.push((
            "PATH".into(),
            crate::commands::rebuild::publish_lifecycle_path(
                project_dir,
                inherited_path.as_deref(),
            ),
        ));
        let runtime = runtime_dir.as_os_str();
        envs.push(("HOME".into(), runtime.to_owned()));
        envs.push(("TMPDIR".into(), runtime.to_owned()));
        envs.push(("TMP".into(), runtime.to_owned()));
        envs.push(("TEMP".into(), runtime.to_owned()));
        envs.extend(crate::commands::rebuild::xcrun_cache_variable(runtime_dir));
        envs.push(("INIT_CWD".into(), project_dir.as_os_str().to_owned()));
        envs.push(("npm_lifecycle_event".into(), script.phase.into()));
        envs.push(("npm_lifecycle_script".into(), script.command.clone().into()));
        envs.push(("npm_package_name".into(), self.package_name.clone().into()));
        envs.push((
            "npm_package_version".into(),
            self.package_version.clone().into(),
        ));
        for key in ["SYSTEMROOT", "WINDIR", "PATHEXT", "COMSPEC"] {
            if let Some(value) = std::env::var_os(key) {
                envs.push((key.into(), value));
            }
        }
        envs
    }
}

/// What a project's publish scripts read besides the project: what its
/// dependencies resolve to and, for a workspace member, the root's manifest,
/// lockfiles, configuration and installed dependencies, and the members it
/// depends on. Links are followed only into LPM's store and to the
/// workspace's members, so a link elsewhere grants nothing. A dependency
/// copied into the project, as the hoisted layout does, is already readable
/// as part of it.
fn publish_read_dirs(
    project_dir: &Path,
    directory: &cap_std::fs::Dir,
) -> Result<Vec<PathBuf>, LpmError> {
    let workspace_error =
        |error: lpm_workspace::WorkspaceError| LpmError::Workspace(error.to_string());
    let workspace =
        match lpm_workspace::find_workspace_root_from_open_project(project_dir, directory)
            .map_err(workspace_error)?
        {
            Some(root) if !lpm_workspace::is_same_directory(root.path(), project_dir) => {
                lpm_workspace::discover_workspace_from_open_root(
                    root.path(),
                    root.directory(),
                    project_dir,
                )
                .map_err(workspace_error)?
            }
            _ => None,
        };
    let mut reads = BTreeSet::new();
    let mut projects = vec![project_dir.to_path_buf()];
    if let Some(workspace) = &workspace {
        reads.extend(lpm_sandbox::project_reads(&workspace.root));
        let project = std::fs::canonicalize(project_dir).map_err(LpmError::Io)?;
        let mut members: HashSet<PathBuf> = workspace
            .members
            .iter()
            .filter_map(|member| std::fs::canonicalize(&member.path).ok())
            .filter(|member| *member != project)
            .collect();
        let mut next = 0;
        while let Some(dependent) = projects.get(next) {
            next += 1;
            let linked: Vec<PathBuf> = dependency_links(&dependent.join("node_modules"))
                .filter_map(|link| std::fs::canonicalize(link).ok())
                .filter(|target| members.remove(target))
                .collect();
            reads.extend(linked.iter().cloned());
            projects.extend(linked);
        }
        projects.push(workspace.root.clone());
    }
    let lpm_root = lpm_common::LpmRoot::from_env()?;
    let index = lpm_store::V2BaselineIndex::for_projects(&projects, &lpm_root);
    reads.extend(index.materializations().filter_map(|baseline| {
        baseline
            .package_dir
            .ancestors()
            .find(|ancestor| {
                ancestor
                    .file_name()
                    .is_some_and(|name| name == "node_modules")
            })
            .map(Path::to_path_buf)
    }));
    Ok(reads.into_iter().collect())
}

/// The links in `node_modules` that can name a dependency: those at its top
/// and those in its `@scope` folders.
fn dependency_links(node_modules: &Path) -> impl Iterator<Item = PathBuf> + use<> {
    fn entries(directory: &Path) -> impl Iterator<Item = std::fs::DirEntry> + use<> {
        std::fs::read_dir(directory).into_iter().flatten().flatten()
    }
    entries(node_modules)
        .flat_map(|entry| {
            let scope = entry.file_type().is_ok_and(|kind| kind.is_dir())
                && entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.starts_with('@'));
            let scoped = scope.then(|| entries(&entry.path())).into_iter().flatten();
            std::iter::once(entry).chain(scoped)
        })
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_symlink()))
        .map(|entry| entry.path())
}

fn require_consent(
    yes: bool,
    json_output: bool,
    command: LifecycleCommand,
    script_count: usize,
) -> Result<(), LpmError> {
    if yes {
        return Ok(());
    }
    let operation = command.operation();
    let interactive =
        !json_output && std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    if !interactive {
        return Err(LpmError::ConfirmationRequired {
            command: command.name(),
            change: format!(
                "run {script_count} package lifecycle {}",
                if script_count == 1 {
                    "script"
                } else {
                    "scripts"
                }
            ),
            help: "Pass `--yes` to run them, or `--ignore-scripts` to skip them. It asks only in an interactive terminal, and never with `--json`.",
        });
    }
    let confirmed = cliclack::confirm(crate::prompt::untrusted(format!(
        "Run {script_count} package lifecycle script(s) for this {operation}?"
    )))
    .initial_value(false)
    .interact()
    .map_err(crate::prompt::prompt_err)?;
    if confirmed {
        Ok(())
    } else {
        Err(LpmError::ConfirmationDeclined(format!(
            "{operation} lifecycle scripts were not authorized; rerun with `--ignore-scripts` to skip them"
        )))
    }
}

/// What a release can tell about a package from its `package.json` before
/// any lifecycle script runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ManifestBeforeScripts {
    /// A release runs a lifecycle script before it packs, when scripts run
    /// at all.
    pub(crate) runs_scripts_before_pack: bool,
    /// Publishing takes it: its `private` is absent or `false`.
    pub(crate) publishable: bool,
}

/// What `package.json` in `directory` says before any lifecycle script
/// runs, read as lifecycle scripts are loaded.
pub(crate) fn manifest_before_scripts(
    project_dir: &Path,
    directory: &cap_std::fs::Dir,
) -> Result<ManifestBeforeScripts, LpmError> {
    let content = read_lifecycle_manifest_text(project_dir, directory)?;
    let manifest: serde_json::Value =
        serde_json::from_str(lpm_common::strip_utf8_bom_str(&content))?;
    let package =
        lpm_workspace::package_json_from_value(&manifest).map_err(LpmError::PackageJson)?;
    Ok(ManifestBeforeScripts {
        runs_scripts_before_pack: BEFORE_PACK_PHASES
            .iter()
            .any(|phase| phase_command(&package.scripts, phase).is_some()),
        publishable: manifest
            .get("private")
            .is_none_or(|private| *private == serde_json::Value::Bool(false)),
    })
}

fn read_lifecycle_manifest_text(
    project_dir: &Path,
    directory: &cap_std::fs::Dir,
) -> Result<String, LpmError> {
    let (file, size) = publish_common::open_tarball_source_file(
        directory,
        Path::new("package.json"),
        "package.json",
    )?;
    Ok(
        lpm_common::read_text_file_capped_from_open_file_with_known_size(
            file,
            &project_dir.join("package.json"),
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
            size,
        )?,
    )
}

fn phase_command<'a>(
    scripts: &'a std::collections::HashMap<String, String>,
    phase: &str,
) -> Option<&'a String> {
    scripts
        .get(phase)
        .filter(|command| !command.trim().is_empty())
}

fn scripts_for_phases(
    scripts: &std::collections::HashMap<String, String>,
    phases: &'static [&'static str],
) -> Vec<PublishLifecycleScript> {
    phases
        .iter()
        .filter_map(|phase| {
            phase_command(scripts, phase).map(|command| PublishLifecycleScript {
                phase,
                command: command.clone(),
            })
        })
        .collect()
}

#[cfg(windows)]
fn pin_windows_lifecycle_directory(
    path: &Path,
    retained: &cap_std::fs::Dir,
) -> Result<Vec<std::fs::File>, LpmError> {
    use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    let mut paths: Vec<_> = path.ancestors().collect();
    paths.reverse();
    let mut guards = Vec::with_capacity(paths.len());
    for parent in paths {
        let guard = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(parent)
            .map_err(LpmError::Io)?;
        let metadata = guard.metadata().map_err(LpmError::Io)?;
        if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(LpmError::ProjectFile(
                "publish lifecycle directory changed; retry the command".into(),
            ));
        }
        guards.push(guard);
    }
    let actual = same_file::Handle::from_file(
        guards
            .last()
            .ok_or_else(|| LpmError::Internal("missing lifecycle directory".into()))?
            .try_clone()
            .map_err(LpmError::Io)?,
    )
    .map_err(LpmError::Io)?;
    let expected =
        same_file::Handle::from_file(retained.try_clone().map_err(LpmError::Io)?.into_std_file())
            .map_err(LpmError::Io)?;
    if actual != expected {
        return Err(LpmError::ProjectFile(
            "publish lifecycle directory changed; retry the command".into(),
        ));
    }
    Ok(guards)
}

#[cfg(test)]
mod manifest_before_scripts_tests {
    use super::{ManifestBeforeScripts, manifest_before_scripts};

    fn read(package_json: &str) -> ManifestBeforeScripts {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), package_json).unwrap();
        let directory =
            cap_std::fs::Dir::open_ambient_dir(dir.path(), cap_std::ambient_authority()).unwrap();
        manifest_before_scripts(dir.path(), &directory).unwrap()
    }

    #[test]
    fn a_release_runs_scripts_before_pack_only_for_a_non_blank_before_pack_phase() {
        for phase in ["prepublishOnly", "prepack", "prepare"] {
            let manifest = read(&format!(
                r#"{{"name":"a","version":"1.0.0","scripts":{{"{phase}":"tsc"}}}}"#
            ));
            assert!(manifest.runs_scripts_before_pack, "{phase}");
        }
        let manifest = read(
            r#"{"name":"a","version":"1.0.0","scripts":{"prepack":"  ","postpack":"tsc","build":"tsc"}}"#,
        );
        assert!(!manifest.runs_scripts_before_pack);
    }

    #[test]
    fn a_package_is_publishable_only_when_private_is_absent_or_false() {
        assert!(read(r#"{"name":"a","version":"1.0.0"}"#).publishable);
        assert!(read(r#"{"name":"a","version":"1.0.0","private":false}"#).publishable);
        assert!(!read(r#"{"name":"a","version":"1.0.0","private":true}"#).publishable);
        assert!(
            !read(r#"{"name":"a","version":"1.0.0","private":"false"}"#).publishable,
            "publishing refuses a private that isn't a boolean"
        );
    }

    #[test]
    fn a_package_json_with_a_byte_order_mark_is_read() {
        let manifest = read(
            "\u{feff}{\"name\":\"a\",\"version\":\"1.0.0\",\"scripts\":{\"prepare\":\"tsc\"}}",
        );
        assert!(manifest.runs_scripts_before_pack && manifest.publishable);
    }
}

#[cfg(all(test, target_os = "macos"))]
mod xcrun_cache_tests {
    use super::{LifecycleCommand, PublishLifecycle};

    #[test]
    fn a_publish_scripts_xcrun_cache_is_in_its_own_runtime_directory() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"a","version":"1.0.0","scripts":{"prepack":"cc --version"}}"#,
        )
        .unwrap();
        let directory =
            cap_std::fs::Dir::open_ambient_dir(project.path(), cap_std::ambient_authority())
                .unwrap();
        let lifecycle = PublishLifecycle::load_from_directory(
            project.path(),
            &directory,
            true,
            true,
            LifecycleCommand::Release,
        )
        .unwrap()
        .expect("a prepack script");
        let runtime = tempfile::tempdir().unwrap();
        let envs = lifecycle.envs_for(project.path(), runtime.path(), &lifecycle.before_pack[0]);
        let caches: Vec<&std::ffi::OsStr> = envs
            .iter()
            .filter(|(name, _)| name == "xcrun_db")
            .map(|(_, value)| value.as_os_str())
            .collect();
        assert_eq!(caches, [runtime.path().join("xcrun_db").as_os_str()]);
    }

    /// Publish scripts build with the system's developer directory: an
    /// override in LPM's own environment doesn't reach them, since publish
    /// has no `passEnv` approval to carry it.
    #[test]
    fn a_publish_script_gets_no_developer_directory_override() {
        let _env = crate::test_env::ScopedEnv::set([(
            "DEVELOPER_DIR",
            "/Applications/Xcode-beta.app/Contents/Developer".into(),
        )]);
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"a","version":"1.0.0","scripts":{"prepack":"cc --version"}}"#,
        )
        .unwrap();
        let directory =
            cap_std::fs::Dir::open_ambient_dir(project.path(), cap_std::ambient_authority())
                .unwrap();
        let lifecycle = PublishLifecycle::load_from_directory(
            project.path(),
            &directory,
            true,
            true,
            LifecycleCommand::Release,
        )
        .unwrap()
        .expect("a prepack script");
        let runtime = tempfile::tempdir().unwrap();
        let envs = lifecycle.envs_for(project.path(), runtime.path(), &lifecycle.before_pack[0]);
        assert!(
            !envs
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("DEVELOPER_DIR")),
            "{envs:?}"
        );
    }
}

#[cfg(test)]
mod retry_tests {
    #[test]
    fn a_failed_publish_script_after_the_upload_never_says_to_run_the_command_again() {
        assert_eq!(super::retry_after_failure(false), Some("the command again"));
        assert_eq!(
            super::retry_after_failure(true),
            None,
            "the version may already be published"
        );
    }
}
