use crate::commands::publish_common::{self, DirectoryIdentity};
use crate::commands::rebuild::PublishReads;
use crate::install_ui;
use lpm_common::LpmError;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::IsTerminal as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

const BEFORE_PACK_PHASES: &[&str] = &["prepublishOnly", "prepack", "prepare"];
const AFTER_PACK_PHASES: &[&str] = &["postpack"];
const AFTER_PUBLISH_PHASES: &[&str] = &["publish", "postpublish"];
const PUBLISH_LIFECYCLE_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Debug)]
pub(crate) struct PublishLifecycle {
    command: LifecycleCommand,
    directory_identity: DirectoryIdentity,
    package_name: String,
    package_version: String,
    before_pack: Vec<PublishLifecycleScript>,
    after_pack: Vec<PublishLifecycleScript>,
    after_publish: Vec<PublishLifecycleScript>,
    /// What the project's scripts read besides the project, found once for
    /// the run's first script.
    reads: OnceLock<ProjectReads>,
    read_cache: Arc<PublishReadCache>,
}

/// What a project's publish scripts read besides the project, and the
/// workspace root whose tools join their `PATH`.
#[derive(Debug)]
struct ProjectReads {
    sandbox: PublishReads,
    workspace_root: Option<PathBuf>,
}

/// The workspaces and installed packages publish scripts read, found once
/// per command and shared by every package it runs scripts for, so a
/// release of many members reads each workspace and each project's store
/// entries once.
#[derive(Debug, Default)]
pub(crate) struct PublishReadCache {
    workspaces: Mutex<HashMap<PathBuf, Arc<lpm_workspace::Workspace>>>,
    installed: Mutex<HashMap<PathBuf, Arc<[PathBuf]>>>,
}

impl PublishReadCache {
    /// The workspace rooted at `root`, from `discover` the first time.
    fn workspace(
        &self,
        root: &Path,
        discover: impl FnOnce() -> Result<Option<lpm_workspace::Workspace>, LpmError>,
    ) -> Result<Option<Arc<lpm_workspace::Workspace>>, LpmError> {
        let mut workspaces = self
            .workspaces
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(workspace) = workspaces.get(root) {
            return Ok(Some(Arc::clone(workspace)));
        }
        let Some(workspace) = discover()? else {
            return Ok(None);
        };
        let workspace = Arc::new(workspace);
        workspaces.insert(root.to_path_buf(), Arc::clone(&workspace));
        Ok(Some(workspace))
    }

    /// What `project`'s `node_modules` reaches in LPM's store, from `walk`
    /// the first time.
    fn installed(&self, project: &Path, walk: impl FnOnce() -> Vec<PathBuf>) -> Arc<[PathBuf]> {
        let mut installed = self
            .installed
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Arc::clone(
            installed
                .entry(project.to_path_buf())
                .or_insert_with(|| walk().into()),
        )
    }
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

    fn ignore_scripts_command(self) -> &'static str {
        match self {
            Self::Publish => "lpm publish --ignore-scripts",
            Self::Release => "lpm release publish --ignore-scripts",
            Self::Stage => "lpm stage publish --ignore-scripts",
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
        Self::load_from_directory(
            project_dir,
            &directory,
            yes,
            json_output,
            command,
            Arc::default(),
        )
    }

    /// `read_cache` is shared by every member the release runs scripts for.
    pub(crate) fn load_for_release(
        project_dir: &Path,
        directory: &cap_std::fs::Dir,
        yes: bool,
        ignore_scripts: bool,
        json_output: bool,
        read_cache: &Arc<PublishReadCache>,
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
            Arc::clone(read_cache),
        )
    }

    fn load_from_directory(
        project_dir: &Path,
        directory: &cap_std::fs::Dir,
        yes: bool,
        json_output: bool,
        command: LifecycleCommand,
        read_cache: Arc<PublishReadCache>,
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
            command,
            directory_identity: DirectoryIdentity::from_directory(directory)
                .map_err(LpmError::Io)?,
            package_name: package.name.unwrap_or_else(|| "<anonymous>".into()),
            package_version: package.version.unwrap_or_else(|| "0.0.0".into()),
            before_pack,
            after_pack,
            after_publish,
            reads: OnceLock::new(),
            read_cache,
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
        let reads = match self.reads.get() {
            Some(reads) => reads,
            None => {
                let reads = project_reads(project_dir, &directory, &self.read_cache)?;
                self.reads.get_or_init(|| reads)
            }
        };
        let envs = self.envs_for(
            project_dir,
            reads.workspace_root.as_deref(),
            runtime.path(),
            script,
        );
        if !json_output {
            let stripped_env = stripped_publish_lifecycle_env_names();
            if !stripped_env.is_empty() {
                tracing::debug!(
                    stripped = ?stripped_env,
                    "publish lifecycle sandbox stripped inherited secret environment variables"
                );
                let joined_raw = stripped_env.join(", ");
                let joined = lpm_common::sanitize_terminal_inline(&joined_raw);
                install_ui::detail_line(crate::install_ui::terminal_line!(
                    "{} stripped inherited secret env for `{}`: {}",
                    install_ui::dim("sandbox:"),
                    script.phase,
                    joined
                ));
            }
        }
        crate::commands::rebuild::execute_publish_lifecycle_script(
            &script.command,
            &self.package_name,
            &self.package_version,
            project_dir,
            &directory,
            &envs,
            &reads.sandbox,
            &store_root,
            runtime.path(),
            runtime.path(),
            PUBLISH_LIFECYCLE_TIMEOUT,
            retry,
        )
        .map_err(|error| {
            classify_publish_lifecycle_error(self.command, script.phase, retry.is_some(), error)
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
        workspace_root: Option<&Path>,
        runtime_dir: &Path,
        script: &PublishLifecycleScript,
    ) -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
        const EXPLICIT_KEYS: &[&str] = &[
            "PATH",
            "HOME",
            "TMPDIR",
            "TMP",
            "TEMP",
            "XCRUN_DB",
            "INIT_CWD",
            "NPM_LIFECYCLE_EVENT",
            "NPM_LIFECYCLE_SCRIPT",
            "NPM_PACKAGE_NAME",
            "NPM_PACKAGE_VERSION",
            "NPM_PACKAGE_JSON",
            "NPM_CONFIG_USER_AGENT",
            "DEVELOPER_DIR",
        ];
        let inherited_path = std::env::var_os("PATH");
        let mut envs = Vec::with_capacity(32);
        for (key, value) in std::env::vars_os() {
            if publish_lifecycle_env_is_stripped(&key, &value) {
                continue;
            }
            let upper = key.as_encoded_bytes().to_ascii_uppercase();
            if EXPLICIT_KEYS.iter().any(|k| upper == k.as_bytes()) {
                continue;
            }
            if upper == b"NODE_OPTIONS" {
                match lpm_common::child_env::sanitize_inherited_node_options(&value) {
                    lpm_common::child_env::SanitizedNodeOptions::Unchanged => {
                        envs.push((key, value));
                    }
                    lpm_common::child_env::SanitizedNodeOptions::Remove => {}
                    lpm_common::child_env::SanitizedNodeOptions::Replace(cleaned) => {
                        envs.push((key, cleaned.into()));
                    }
                }
                continue;
            }
            envs.push((key, value));
        }
        envs.push((
            "PATH".into(),
            crate::commands::rebuild::publish_lifecycle_path(
                project_dir,
                workspace_root,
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
        envs.push((
            "npm_package_json".into(),
            project_dir.join("package.json").into_os_string(),
        ));
        envs.push((
            "npm_config_user_agent".into(),
            crate::commands::run::nested_pm::user_agent().into(),
        ));
        envs
    }
}

fn publish_lifecycle_env_key_is_stripped(key: &std::ffi::OsStr) -> bool {
    const ALWAYS_STRIPPED_EXACT: &[&[u8]] = &[b"DOCKER_AUTH_CONFIG", b"SSH_AUTH_SOCK"];
    const ALWAYS_STRIPPED_SUFFIXES: &[&[u8]] = &[
        b"_SECRET",
        b"_PASSWORD",
        b"PASSWORD",
        b"PASSWD",
        b"_PWD",
        b"_PAT",
        b"_CREDENTIALS",
        b"AUTHTOKEN",
        b"_AUTH",
        b"_PRIVATE_KEY",
        b"_KEY_ID",
        b"_TOKEN",
    ];
    const PUBLIC_BUILD_PREFIXES: &[&[u8]] =
        &[b"VITE_", b"NEXT_PUBLIC_", b"NUXT_PUBLIC_", b"PUBLIC_"];
    if lpm_common::child_env::inherited_env_key_is_stripped_with_policy(
        key,
        lpm_common::child_env::ChildEnvPolicy::ProjectCommand,
    ) {
        return true;
    }
    let upper = key.as_encoded_bytes().to_ascii_uppercase();
    if upper != b"NODE_OPTIONS"
        && lpm_env::INHERITED_RUNTIME_HOOKS
            .iter()
            .any(|hook| upper == hook.as_bytes())
    {
        return true;
    }
    if ALWAYS_STRIPPED_EXACT.iter().any(|exact| upper == *exact) {
        return true;
    }
    if let Some(rest) = upper.strip_prefix(b"NPM_CONFIG_")
        && (rest.ends_with(b"_AUTH")
            || rest.windows(9).any(|w| w == b"AUTHTOKEN")
            || rest.windows(5).any(|w| w == b"AUTH_")
            || rest.windows(6).any(|w| w == b"_AUTH_")
            || rest.windows(8).any(|w| w == b"PASSWORD")
            || rest.windows(5).any(|w| w == b"TOKEN"))
    {
        return true;
    }
    if ALWAYS_STRIPPED_SUFFIXES
        .iter()
        .any(|suffix| upper.ends_with(suffix))
    {
        return true;
    }
    if (upper.ends_with(b"_KEY") || upper.ends_with(b"_DSN"))
        && !PUBLIC_BUILD_PREFIXES
            .iter()
            .any(|prefix| upper.starts_with(prefix))
    {
        return true;
    }
    false
}

fn env_value_contains_url_credentials(value: &std::ffi::OsStr) -> bool {
    let text = value.to_string_lossy();
    let bytes = text.as_bytes();
    let mut cursor = 0usize;
    while let Some(rel) = text[cursor..].find("://") {
        let authority_start = cursor + rel + 3;
        let rest = &text[authority_start..];
        let authority_end = rest
            .find(['/', '?', '#', ' ', '\t', '\r', '\n'])
            .unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            let userinfo = &authority[..at_pos];
            if let Some(colon_pos) = userinfo.find(':')
                && !userinfo[colon_pos + 1..].is_empty()
            {
                return true;
            }
        }
        cursor = authority_start;
        if cursor >= bytes.len() {
            break;
        }
    }
    false
}

fn publish_lifecycle_env_is_stripped(key: &std::ffi::OsStr, value: &std::ffi::OsStr) -> bool {
    publish_lifecycle_env_key_is_stripped(key) || env_value_contains_url_credentials(value)
}

fn stripped_publish_lifecycle_env_names() -> Vec<String> {
    let mut names = lpm_common::child_env::stripped_inherited_env_names_for_policy(
        lpm_common::child_env::ChildEnvPolicy::ProjectCommand,
    );
    for (key, value) in std::env::vars_os() {
        let upper = key.as_encoded_bytes().to_ascii_uppercase();
        if upper.starts_with(b"LPM_TS_RUNTIME_")
            || upper == b"LPM_INTERNAL_NESTED_PM_TRANSLATED"
            || upper == lpm_common::child_env::LPM_PM_SWITCHED_ENV.as_bytes()
            || upper == lpm_common::child_env::LPM_SESSION_LOG_FILE_ENV.as_bytes()
        {
            continue;
        }
        if publish_lifecycle_env_is_stripped(&key, &value) {
            names.push(key.to_string_lossy().into_owned());
        }
    }
    names.sort_unstable();
    names.dedup();
    names
}

fn classify_publish_lifecycle_error(
    command: LifecycleCommand,
    phase: &str,
    can_retry_without_scripts: bool,
    error: String,
) -> LpmError {
    let mut message = format!("publish lifecycle script `{phase}` failed: {error}");
    if error.contains("lpm-sandbox")
        || error.contains("sandboxed child")
        || error.contains("user namespaces")
    {
        if can_retry_without_scripts && error.contains("user namespaces") {
            let ignore_cmd = command.ignore_scripts_command();
            if !error.contains(ignore_cmd) {
                message.push_str(&format!(
                    " Build first and run `{ignore_cmd}` to continue without running lifecycle scripts."
                ));
            }
        }
        LpmError::Sandbox(message)
    } else {
        LpmError::Script(message)
    }
}

/// What a project's publish scripts read besides the project:
/// - the store entries its `node_modules` reaches;
/// - for a workspace member, also the root's manifest, lockfiles,
///   configuration and `node_modules` (only where they stay inside the
///   workspace) and the store entries that reaches;
/// - the members the project depends on, read as source with their secret
///   files refused, with their own store entries.
///
/// A dependency copied into the project, as the hoisted layout does, is
/// already readable as part of it.
fn project_reads(
    project_dir: &Path,
    directory: &cap_std::fs::Dir,
    cache: &PublishReadCache,
) -> Result<ProjectReads, LpmError> {
    let workspace_error =
        |error: lpm_workspace::WorkspaceError| LpmError::Workspace(error.to_string());
    let project = std::fs::canonicalize(project_dir).map_err(LpmError::Io)?;
    let workspace =
        match lpm_workspace::find_workspace_root_from_open_project(project_dir, directory)
            .map_err(workspace_error)?
        {
            Some(root) if !lpm_workspace::is_same_directory(root.path(), project_dir) => {
                let key = std::fs::canonicalize(root.path()).map_err(LpmError::Io)?;
                cache.workspace(&key, || {
                    lpm_workspace::discover_workspace_from_open_root(
                        root.path(),
                        root.directory(),
                        project_dir,
                    )
                    .map_err(workspace_error)
                })?
            }
            _ => None,
        };
    let mut dependency_dirs = BTreeSet::new();
    let mut source_dirs = BTreeSet::new();
    let mut projects = vec![project.clone()];
    let mut workspace_root = None;
    if let Some(workspace) = &workspace {
        let root = std::fs::canonicalize(&workspace.root).map_err(LpmError::Io)?;
        dependency_dirs.extend(
            lpm_sandbox::project_reads(&workspace.root)
                .into_iter()
                .filter_map(|path| std::fs::canonicalize(path).ok())
                .filter(|path| path.starts_with(&root)),
        );
        let linked = linked_members(&project, &root, workspace);
        let linked_set: BTreeSet<PathBuf> = linked.folders.iter().cloned().collect();
        source_dirs.extend(linked.folders);
        let userns_blocked = lpm_sandbox::linux_user_namespaces_likely_blocked();
        for member in &workspace.members {
            if let Ok(canon_member) = std::fs::canonicalize(&member.path)
                && canon_member != project
                && canon_member.starts_with(&root)
            {
                if userns_blocked
                    && !linked_set.contains(&canon_member)
                    && lpm_sandbox::directory_contains_secret_files(&canon_member)
                {
                    continue;
                }
                source_dirs.insert(canon_member);
            }
        }
        projects.extend(linked.members);
        if dependency_dirs.contains(&root.join("node_modules"))
            || dependency_dirs.contains(&root.join("node_modules").join(".bin"))
        {
            workspace_root = Some(workspace.root.clone());
        }
        projects.push(root);
    }
    // Windows publish scripts read no store entries: the walk below hasn't
    // been run against a Windows store, whose links are junctions.
    if !cfg!(windows) {
        let lpm_root = lpm_common::LpmRoot::from_env()?;
        for project in &projects {
            let entries = cache.installed(project, || installed_entries(project, &lpm_root));
            dependency_dirs.extend(entries.iter().cloned());
        }
    }
    Ok(ProjectReads {
        sandbox: PublishReads {
            dependency_dirs: dependency_dirs.into_iter().collect(),
            source_dirs: source_dirs.into_iter().collect(),
        },
        workspace_root,
    })
}

/// The `node_modules` of each link entry `project`'s `node_modules` reaches
/// in LPM's store, directly or through other entries: it holds the package
/// and the links to its own dependencies.
fn installed_entries(project: &Path, lpm_root: &lpm_common::LpmRoot) -> Vec<PathBuf> {
    let index = lpm_store::V2BaselineIndex::for_project(project, lpm_root);
    let entries: BTreeSet<PathBuf> = index
        .materialized_package_dirs()
        .filter_map(|package_dir| {
            package_dir
                .ancestors()
                .find(|ancestor| {
                    ancestor
                        .file_name()
                        .is_some_and(|name| name == "node_modules")
                })
                .map(Path::to_path_buf)
        })
        .collect();
    entries.into_iter().collect()
}

/// The workspace members a project depends on, directly or through other
/// members.
#[derive(Debug, Default, PartialEq, Eq)]
struct LinkedMembers {
    /// Each member's root, whose `node_modules` holds its own dependencies.
    members: Vec<PathBuf>,
    /// Where the dependents' slots hold those members: a member's root or a
    /// folder inside it such as its `publishConfig.directory` when linked,
    /// or the member's copy in LPM's store. Each is read as source, its
    /// secret files refused, since a copy carries them too.
    folders: Vec<PathBuf>,
}

/// Each dependency `project` and the members it reaches declare resolves as
/// Node resolves it: the first `node_modules/<name>` from the dependent up to
/// the workspace root. That slot holds a member when it links into the
/// member's folder, or when the package there carries the member's name, as
/// a copy in LPM's store does. All paths are canonical.
fn linked_members(
    project: &Path,
    root: &Path,
    workspace: &lpm_workspace::Workspace,
) -> LinkedMembers {
    let members: Vec<(PathBuf, &lpm_workspace::PackageJson)> = workspace
        .members
        .iter()
        .filter_map(|member| Some((std::fs::canonicalize(&member.path).ok()?, &member.package)))
        .collect();
    let mut linked = LinkedMembers::default();
    let mut visited = HashSet::from([project.to_path_buf()]);
    let mut pending = vec![project.to_path_buf()];
    let mut folders = BTreeSet::new();
    while let Some(dependent) = pending.pop() {
        let Some((_, manifest)) = members.iter().find(|(path, _)| *path == dependent) else {
            continue;
        };
        let names = manifest
            .dependencies
            .keys()
            .chain(manifest.dev_dependencies.keys())
            .chain(manifest.optional_dependencies.keys())
            .chain(manifest.peer_dependencies.keys());
        for name in names {
            let Some(installed) = installed_package(&dependent, root, name) else {
                continue;
            };
            if installed.starts_with(project) {
                continue;
            }
            let member = members
                .iter()
                .filter(|(path, _)| installed.starts_with(path))
                .max_by_key(|(path, _)| path.as_os_str().len())
                .or_else(|| {
                    let installed_name = package_name_at(&installed)?;
                    members
                        .iter()
                        .find(|(_, package)| package.name.as_deref() == Some(&installed_name))
                });
            let Some((member, _)) = member else {
                continue;
            };
            if *member == project {
                continue;
            }
            folders.insert(installed);
            if visited.insert(member.clone()) {
                linked.members.push(member.clone());
                pending.push(member.clone());
            }
        }
    }
    linked.folders = folders.into_iter().collect();
    linked
}

/// The canonical folder of the first `node_modules/<name>` from `dependent`
/// up to `root`, whether a link, a junction or a real folder; `None` when
/// nothing is there or `name` isn't a package name.
fn installed_package(dependent: &Path, root: &Path, name: &str) -> Option<PathBuf> {
    let name_path = Path::new(name);
    let segments = name_path.components().count();
    if !(1..=2).contains(&segments)
        || !name_path
            .components()
            .all(|component| matches!(component, std::path::Component::Normal(_)))
    {
        return None;
    }
    dependent
        .ancestors()
        .take_while(|directory| directory.starts_with(root))
        .map(|directory| directory.join("node_modules").join(name))
        .find(|slot| std::fs::symlink_metadata(slot).is_ok())
        .and_then(|slot| std::fs::canonicalize(slot).ok())
}

/// The `name` in the `package.json` at `package_dir`.
fn package_name_at(package_dir: &Path) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct Name {
        name: Option<String>,
    }
    let manifest = lpm_common::read_text_file_capped_nofollow(
        &package_dir.join("package.json"),
        lpm_common::STATE_FILE_SIZE_CAP_BYTES,
    )
    .ok()?;
    serde_json::from_str::<Name>(lpm_common::strip_utf8_bom_str(&manifest))
        .ok()?
        .name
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
            agent_command: None,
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
            std::sync::Arc::default(),
        )
        .unwrap()
        .expect("a prepack script");
        let runtime = tempfile::tempdir().unwrap();
        let envs = lifecycle.envs_for(
            project.path(),
            None,
            runtime.path(),
            &lifecycle.before_pack[0],
        );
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
            std::sync::Arc::default(),
        )
        .unwrap()
        .expect("a prepack script");
        let runtime = tempfile::tempdir().unwrap();
        let envs = lifecycle.envs_for(
            project.path(),
            None,
            runtime.path(),
            &lifecycle.before_pack[0],
        );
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

#[cfg(test)]
mod read_cache_tests {
    use super::PublishReadCache;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    /// A release runs scripts for many members of one workspace: each
    /// project's store entries are walked, and the workspace discovered,
    /// once for all of them.
    #[test]
    fn the_read_cache_walks_each_project_and_discovers_each_workspace_once() {
        let cache = PublishReadCache::default();
        let project = Path::new("/workspace/packages/lib");
        let first = cache.installed(project, || {
            vec![PathBuf::from("/store/links/a/node_modules")]
        });
        let again = cache.installed(project, || panic!("walked the same project twice"));
        assert!(Arc::ptr_eq(&first, &again));

        let root = Path::new("/workspace");
        let first = cache
            .workspace(root, || {
                Ok(Some(lpm_workspace::Workspace {
                    root: root.to_path_buf(),
                    root_package: lpm_workspace::PackageJson::default(),
                    members: Vec::new(),
                    skipped_member_symlinks: Vec::new(),
                }))
            })
            .unwrap()
            .unwrap();
        let again = cache
            .workspace(root, || panic!("discovered the same workspace twice"))
            .unwrap()
            .unwrap();
        assert!(Arc::ptr_eq(&first, &again));
    }
}

#[cfg(test)]
mod publish_sandbox_env_and_reads_tests {
    use super::{LifecycleCommand, PublishLifecycle, PublishReadCache, project_reads};
    use std::collections::HashMap;
    use std::ffi::OsString;
    use std::path::PathBuf;

    #[test]
    fn publish_lifecycle_inherits_ordinary_env_and_strips_secrets() {
        let _env = crate::test_env::ScopedEnv::set([
            ("NODE_ENV", "production".into()),
            ("CI", "true".into()),
            ("API_URL", "https://api.example.test".into()),
            ("GITHUB_SHA", "abcdef123456".into()),
            ("NODE_OPTIONS", "--max-old-space-size=4096 --disable-warning=ExperimentalWarning --require=/tmp/lpm-ts-runtime-loader.cjs".into()),
            ("SOURCE_DATE_EPOCH", "1700000000".into()),
            ("VITE_PUBLIC_KEY", "pk_123".into()),
            ("NEXT_PUBLIC_APP", "demo".into()),
            ("NEXT_PUBLIC_SENTRY_DSN", "https://public@sentry.example/1".into()),
            ("VITE_SENTRY_DSN", "https://public@sentry.example/2".into()),
            ("npm_config_init_author_name", "Jane Doe".into()),
            ("NPM_TOKEN", "npm_secret_value".into()),
            ("LPM_TOKEN", "lpm_secret_value".into()),
            ("AWS_SECRET_ACCESS_KEY", "aws_secret_value".into()),
            ("PUBLISH_AMBIENT_SECRET", "ambient_secret_value".into()),
            ("npm_config__authToken", "npm_cfg_token".into()),
            ("npm_config_//registry.npmjs.org/:_authToken", "npm_scoped_token".into()),
            ("npm_config__auth", "base64creds".into()),
            ("DOCKER_AUTH_CONFIG", "{}".into()),
            ("SSH_AUTH_SOCK", "/tmp/ssh.sock".into()),
            ("DB_PASSWD", "pw123".into()),
            ("SERVICE_DSN", "https://sentry.example/1".into()),
            ("BASH_ENV", "/tmp/hook.sh".into()),
            ("PYTHONSTARTUP", "/tmp/hook.py".into()),
            ("GIT_SSH_COMMAND", "ssh -i /tmp/key".into()),
            ("DATABASE_URL", "postgres://app:s3cret@db.internal:5432/prod".into()),
            ("LD_PRELOAD", "/tmp/evil.so".into()),
        ]);
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"env-pkg","version":"1.2.3","scripts":{"prepack":"echo ok"}}"#,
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
            LifecycleCommand::Publish,
            std::sync::Arc::default(),
        )
        .unwrap()
        .expect("prepack script");
        let runtime = tempfile::tempdir().unwrap();
        let envs: HashMap<OsString, OsString> = lifecycle
            .envs_for(
                project.path(),
                None,
                runtime.path(),
                &lifecycle.before_pack[0],
            )
            .into_iter()
            .collect();

        for (key, expected) in [
            ("NODE_ENV", "production"),
            ("CI", "true"),
            ("API_URL", "https://api.example.test"),
            ("GITHUB_SHA", "abcdef123456"),
            ("NODE_OPTIONS", "--max-old-space-size=4096"),
            ("SOURCE_DATE_EPOCH", "1700000000"),
            ("VITE_PUBLIC_KEY", "pk_123"),
            ("NEXT_PUBLIC_APP", "demo"),
            ("NEXT_PUBLIC_SENTRY_DSN", "https://public@sentry.example/1"),
            ("VITE_SENTRY_DSN", "https://public@sentry.example/2"),
            ("npm_config_init_author_name", "Jane Doe"),
        ] {
            assert_eq!(
                envs.get(&OsString::from(key)).and_then(|v| v.to_str()),
                Some(expected),
                "expected ordinary env var {key} to be inherited"
            );
        }
        assert_eq!(
            envs.get(&OsString::from("npm_package_json")),
            Some(&project.path().join("package.json").into_os_string())
        );
        assert!(
            envs.get(&OsString::from("npm_config_user_agent"))
                .and_then(|v| v.to_str())
                .is_some_and(|ua| ua.starts_with("lpm/")),
            "expected npm_config_user_agent to be set"
        );
        for stripped in [
            "NPM_TOKEN",
            "LPM_TOKEN",
            "AWS_SECRET_ACCESS_KEY",
            "PUBLISH_AMBIENT_SECRET",
            "npm_config__authToken",
            "npm_config_//registry.npmjs.org/:_authToken",
            "npm_config__auth",
            "DOCKER_AUTH_CONFIG",
            "SSH_AUTH_SOCK",
            "DB_PASSWD",
            "SERVICE_DSN",
            "BASH_ENV",
            "PYTHONSTARTUP",
            "GIT_SSH_COMMAND",
            "DATABASE_URL",
            "LD_PRELOAD",
        ] {
            assert!(
                !envs.contains_key(&OsString::from(stripped)),
                "secret or loader var {stripped} must be stripped"
            );
        }
    }

    #[test]
    fn workspace_publish_reads_include_unlinked_sibling_members_and_root_docs() {
        let ws = tempfile::tempdir().unwrap();
        let root_canon = std::fs::canonicalize(ws.path()).unwrap();
        let root = root_canon.as_path();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(root.join("README.md"), "# Root").unwrap();
        std::fs::write(root.join("LICENSE"), "MIT").unwrap();
        std::fs::write(root.join("lpm.json"), "{}").unwrap();
        std::fs::write(root.join(".env"), "SECRET=1").unwrap();

        let pkg_a = root.join("packages/a");
        let pkg_b = root.join("packages/b");
        std::fs::create_dir_all(&pkg_a).unwrap();
        std::fs::create_dir_all(&pkg_b).unwrap();
        std::fs::write(
            pkg_a.join("package.json"),
            r#"{"name":"@ws/a","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            pkg_b.join("package.json"),
            r#"{"name":"@ws/b","version":"1.0.0"}"#,
        )
        .unwrap();

        let dir_a =
            cap_std::fs::Dir::open_ambient_dir(&pkg_a, cap_std::ambient_authority()).unwrap();
        let reads = project_reads(&pkg_a, &dir_a, &PublishReadCache::default()).unwrap();
        let canon_root = std::fs::canonicalize(root).unwrap();
        let canon_b = std::fs::canonicalize(&pkg_b).unwrap();

        assert!(
            reads
                .sandbox
                .source_dirs
                .iter()
                .any(|dir| canon_b.starts_with(dir)),
            "unlinked sibling member must be readable via source_dirs: {:?}",
            reads.sandbox.source_dirs
        );
        assert!(
            reads
                .sandbox
                .dependency_dirs
                .contains(&canon_root.join("README.md")),
            "root README.md must be readable: {:?}",
            reads.sandbox.dependency_dirs
        );
        assert!(
            reads
                .sandbox
                .dependency_dirs
                .contains(&canon_root.join("LICENSE")),
            "root LICENSE must be readable: {:?}",
            reads.sandbox.dependency_dirs
        );
        assert!(
            !reads
                .sandbox
                .dependency_dirs
                .contains(&canon_root.join(".env")),
            "root .env must never be readable"
        );
    }

    #[test]
    fn workspace_publish_reads_keep_exact_member_roots_without_widening_to_container() {
        let ws = tempfile::tempdir().unwrap();
        let root_canon = std::fs::canonicalize(ws.path()).unwrap();
        let root = root_canon.as_path();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        let non_member = root.join("packages/non-member");
        std::fs::create_dir_all(&non_member).unwrap();
        std::fs::write(non_member.join("private.txt"), "not a workspace member").unwrap();

        let mut first_pkg = PathBuf::new();
        for idx in 0..400 {
            let pkg = root.join(format!("packages/pkg-{idx:03}"));
            std::fs::create_dir_all(&pkg).unwrap();
            std::fs::write(
                pkg.join("package.json"),
                format!(r#"{{"name":"@ws/pkg-{idx:03}","version":"1.0.0"}}"#),
            )
            .unwrap();
            if idx == 0 {
                first_pkg = pkg;
            }
        }
        let dir =
            cap_std::fs::Dir::open_ambient_dir(&first_pkg, cap_std::ambient_authority()).unwrap();
        let reads = project_reads(&first_pkg, &dir, &PublishReadCache::default()).unwrap();
        assert!(
            !reads.sandbox.source_dirs.contains(&root.join("packages")),
            "source_dirs must never widen to packages/ container"
        );
        assert!(
            !reads.sandbox.source_dirs.contains(&first_pkg),
            "project_dir itself must not be added to sibling source_dirs"
        );
        assert!(
            !reads.sandbox.source_dirs.contains(&non_member),
            "non-workspace sibling directory must not be granted"
        );
        assert_eq!(reads.sandbox.source_dirs.len(), 399);
    }

    #[test]
    fn sandbox_spawn_failure_maps_to_sandbox_error_without_script_command_hint() {
        let sandbox_err = super::classify_publish_lifecycle_error(
            LifecycleCommand::Publish,
            "prepack",
            true,
            "failed to spawn: failed to spawn sandboxed child: lpm-sandbox spawn failed: Operation not permitted. Linux user namespaces (`unshare`) are blocked".into(),
        );
        assert!(
            matches!(sandbox_err, lpm_common::LpmError::Sandbox(_)),
            "{sandbox_err:?}"
        );
        assert!(
            sandbox_err
                .to_string()
                .contains("lpm publish --ignore-scripts"),
            "{sandbox_err}"
        );

        let stage_err = super::classify_publish_lifecycle_error(
            LifecycleCommand::Stage,
            "prepack",
            true,
            "Linux user namespaces (`unshare`) are blocked".into(),
        );
        assert!(
            stage_err
                .to_string()
                .contains("lpm stage publish --ignore-scripts")
                && !stage_err
                    .to_string()
                    .contains("lpm publish --ignore-scripts"),
            "{stage_err}"
        );

        let stage_bind_err = super::classify_publish_lifecycle_error(
            LifecycleCommand::Stage,
            "prepack",
            true,
            "lpm-sandbox spawn failed during secret-file overlay setup (bind mount): Permission denied. Unprivileged user namespaces may be restricted in this environment (for example by AppArmor)".into(),
        );
        assert!(
            matches!(stage_bind_err, lpm_common::LpmError::Sandbox(_))
                && stage_bind_err
                    .to_string()
                    .contains("lpm stage publish --ignore-scripts"),
            "{stage_bind_err}"
        );

        let post_upload_err = super::classify_publish_lifecycle_error(
            LifecycleCommand::Publish,
            "postpublish",
            false,
            "Linux user namespaces (`unshare`) are blocked".into(),
        );
        assert!(
            !post_upload_err.to_string().contains("--ignore-scripts"),
            "post-upload hooks must not suggest re-running with --ignore-scripts: {post_upload_err}"
        );

        let script_err = super::classify_publish_lifecycle_error(
            LifecycleCommand::Publish,
            "prepack",
            true,
            "exit code 1".into(),
        );
        assert!(
            matches!(script_err, lpm_common::LpmError::Script(_)),
            "{script_err:?}"
        );
    }
}
