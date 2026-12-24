//! `syncInjectedDepsAfterScripts`: once a script the workspace lists runs in
//! a member, every project that installs the member as a copy (an injected
//! workspace dependency) gets that copy refreshed from the member's files,
//! as pnpm's setting of the same name does.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use lpm_common::LpmError;
use lpm_registry::RegistryClient;

use crate::commands::install::{RelinkSkip, Relinked};
use crate::install_ui;

/// Whether running any of `tasks` in a project of the workspace with `root`
/// for its manifest can call for a refresh: the workspace lists one of them.
pub(super) fn may_follow(root: Option<&lpm_workspace::PackageJson>, tasks: &[&str]) -> bool {
    root.is_some_and(|root| listed_among(root, tasks).is_some())
}

fn listed_script(project_dir: &Path, tasks: &[&str]) -> Option<String> {
    let (_, root) = crate::workspace_discovery_cache::find_workspace_root_package(project_dir)
        .ok()
        .flatten()?;
    listed_among(&root, tasks)
}

fn listed_among(root: &lpm_workspace::PackageJson, tasks: &[&str]) -> Option<String> {
    let listed = root.sync_injected_deps_after_scripts();
    tasks
        .iter()
        .find(|task| listed.iter().any(|script| script == *task))
        .map(|task| (*task).to_string())
}

/// The refresh `syncInjectedDepsAfterScripts` calls for once a listed
/// script succeeded in a member.
pub(super) struct InjectedCopyRefresh {
    script: String,
    member_name: String,
    /// The member's canonical folders, package and publish.
    member_folders: Vec<PathBuf>,
    consumers: Vec<Consumer>,
}

#[derive(Clone)]
struct Consumer {
    dir: PathBuf,
    name: String,
}

/// The copies one or more refreshes refreshed and left as they were, for a
/// run's report.
#[derive(Debug, Default)]
pub(super) struct RefreshReport {
    refreshed: Vec<(String, String)>,
    skipped: Vec<(String, String, Skip)>,
}

impl RefreshReport {
    pub(super) fn is_empty(&self) -> bool {
        self.refreshed.is_empty() && self.skipped.is_empty()
    }

    pub(super) fn extend(&mut self, other: Self) {
        self.refreshed.extend(other.refreshed);
        self.skipped.extend(other.skipped);
    }

    /// The `injected_copies` value of a run's JSON report.
    pub(super) fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "refreshed": self
                .refreshed
                .iter()
                .map(|(member, project)| serde_json::json!({ "member": member, "project": project }))
                .collect::<Vec<_>>(),
            "skipped": self
                .skipped
                .iter()
                .map(|(member, project, skip)| {
                    serde_json::json!({ "member": member, "project": project, "reason": skip.code() })
                })
                .collect::<Vec<_>>(),
        })
    }
}

/// What a refresh did: its report, and the consumers whose copies it
/// couldn't refresh, each with why.
pub(super) struct RefreshOutcome {
    pub(super) report: RefreshReport,
    pub(super) failures: Vec<(PathBuf, LpmError)>,
}

impl RefreshOutcome {
    /// The report, or the first failure.
    pub(super) fn into_result(self) -> Result<RefreshReport, LpmError> {
        match self.failures.into_iter().next() {
            Some((_, error)) => Err(error),
            None => Ok(self.report),
        }
    }
}

/// Why a refresh left a consumer's copy as it was.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Skip {
    /// Its lockfile records the member as a link, as before its first
    /// install that copies it.
    LinksMember,
    /// Its lockfile records another member differently from its manifest.
    LockfileOutOfDate,
    /// Another install holds it.
    InstallRunning,
    /// It was installed with options a refresh can't repeat, or by an
    /// `lpm` whose options this one can't read.
    InstallNotRepeatable,
    /// Its install doesn't say which store generation it used.
    StoreGenerationUnknown,
}

impl Skip {
    fn from_relink(skip: RelinkSkip) -> Self {
        use crate::commands::install::{ReplayStop, UnrepeatableInstall};
        match skip {
            RelinkSkip::Stopped(ReplayStop::LockfileLinksMember) => Self::LinksMember,
            RelinkSkip::Stopped(ReplayStop::LockfileOutOfDate) => Self::LockfileOutOfDate,
            RelinkSkip::Stopped(ReplayStop::InstallRunning) => Self::InstallRunning,
            RelinkSkip::Unrepeatable(
                UnrepeatableInstall::NoRecord | UnrepeatableInstall::UnknownOptions,
            ) => Self::InstallNotRepeatable,
            RelinkSkip::StoreGenerationUnknown => Self::StoreGenerationUnknown,
        }
    }

    fn code(self) -> &'static str {
        match self {
            Self::LinksMember => "links_member",
            Self::LockfileOutOfDate => "lockfile_out_of_date",
            Self::InstallRunning => "install_running",
            Self::InstallNotRepeatable => "install_not_repeatable",
            Self::StoreGenerationUnknown => "store_generation_unknown",
        }
    }

    fn warning(self, consumer: &Consumer, member: &str) -> String {
        let dir = consumer.dir.display();
        let name = &consumer.name;
        match self {
            Self::LinksMember => format!(
                "{name} links {member} until its next install: run `lpm install` in {dir} to copy it"
            ),
            Self::LockfileOutOfDate => format!(
                "{name}'s lockfile doesn't match its package.json: run `lpm install` in {dir} to copy {member} again"
            ),
            Self::InstallRunning => format!(
                "another install holds {name}: run `lpm install` in {dir} once it finishes to copy {member} again"
            ),
            Self::InstallNotRepeatable => format!(
                "{name} was installed with options a refresh can't repeat, such as leaving out its dev dependencies: install it again with the same options to copy {member} again"
            ),
            Self::StoreGenerationUnknown => format!(
                "{name}'s install doesn't say which store it used: run `lpm install` in {dir} to copy {member} again"
            ),
        }
    }
}

/// Refreshes run one at a time: each replays installs, which share the store.
static ONE_REFRESH_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

impl InjectedCopyRefresh {
    /// The refresh due once the tasks `succeeded` ran in the project at
    /// `project_dir`: `None` when its workspace lists none of them or no
    /// installed project of the workspace copies it. Inside an install
    /// (a lifecycle script of one), the refresh is left to that install:
    /// it copies the members it installs itself, and refreshes the
    /// projects it doesn't once it ends.
    pub(super) fn after(project_dir: &Path, succeeded: &[&str]) -> Option<Self> {
        let script = listed_script(project_dir, succeeded)?;
        if lpm_common::runs_inside_an_install() {
            pending::record(project_dir, &script);
            return None;
        }
        Self::for_member_dir(project_dir, script)
    }

    fn for_member_dir(project_dir: &Path, script: String) -> Option<Self> {
        Self::for_member_dirs(project_dir, vec![(project_dir.to_path_buf(), script)])
            .into_iter()
            .next()
    }

    /// The refreshes the members at `members` call for, as (member
    /// directory, script), in that order, from one discovery of the
    /// workspace of `start_dir`: none when the workspace injects nothing,
    /// and none for a member no installed project copies.
    fn for_member_dirs(start_dir: &Path, members: Vec<(PathBuf, String)>) -> Vec<Self> {
        if members.is_empty() {
            return Vec::new();
        }
        let Some(workspace) = lpm_workspace::discover_workspace(start_dir).ok().flatten() else {
            return Vec::new();
        };
        let workspace = Arc::new(workspace);
        let anything_injected = workspace.root_package.inject_workspace_packages()
            || std::iter::once(&workspace.root_package)
                .chain(workspace.members.iter().map(|member| &member.package))
                .any(|package| package.dependencies_meta.values().any(|meta| meta.injected));
        if !anything_injected {
            return Vec::new();
        }
        let projects: Vec<(PathBuf, Option<String>)> =
            std::iter::once((workspace.root.clone(), workspace.root_package.name.clone()))
                .chain(
                    workspace
                        .members
                        .iter()
                        .map(|member| (member.path.clone(), member.package.name.clone())),
                )
                .collect();
        crate::workspace_discovery_cache::with_discovery(
            Arc::clone(&workspace),
            Arc::new(crate::workspace_discovery_cache::WorkspaceFreshnessCache::default()),
            || Self::for_members(start_dir, members, &projects),
        )
    }

    /// The refreshes of `members` in the workspace whose projects are
    /// `projects`: each project's folders, and the copies each installed
    /// project makes, are read once for all the members. A project this
    /// command installed made its copies itself and is left out.
    fn for_members(
        start_dir: &Path,
        members: Vec<(PathBuf, String)>,
        projects: &[(PathBuf, Option<String>)],
    ) -> Vec<Self> {
        let canonicalize = crate::workspace_discovery_cache::canonicalize_or_original;
        let folders = crate::commands::install::workspace_project_folders(start_dir);
        let candidates: Vec<(PathBuf, Consumer, Vec<PathBuf>)> = projects
            .iter()
            .filter(|(dir, _)| {
                dir.join("node_modules").is_dir()
                    && !crate::commands::install::installed_by_this_command(dir)
            })
            .map(|(dir, name)| {
                (
                    canonicalize(dir),
                    Consumer {
                        dir: dir.clone(),
                        name: name.clone().unwrap_or_else(|| dir.display().to_string()),
                    },
                    crate::commands::install::member_copy_folders(dir)
                        .sources
                        .clone(),
                )
            })
            .filter(|(_, _, sources)| !sources.is_empty())
            .collect();
        // Indexes, so each member costs its own folders and copies, not a
        // scan of the workspace.
        let mut name_of: HashMap<PathBuf, Option<&String>> = HashMap::with_capacity(projects.len());
        for (dir, name) in projects {
            name_of.entry(canonicalize(dir)).or_insert(name.as_ref());
        }
        let mut folders_of: HashMap<&Path, Vec<PathBuf>> = HashMap::new();
        for (folder, package_dir) in &folders {
            folders_of
                .entry(package_dir.as_path())
                .or_default()
                .push(folder.clone());
        }
        let mut consumers_of: HashMap<&Path, Vec<usize>> = HashMap::new();
        for (index, (_, _, sources)) in candidates.iter().enumerate() {
            for source in sources {
                consumers_of
                    .entry(source.as_path())
                    .or_default()
                    .push(index);
            }
        }
        members
            .into_iter()
            .filter_map(|(member_dir, script)| {
                let member = canonicalize(&member_dir);
                let member_name = (*name_of.get(&member)?)?.clone();
                let member_folders = folders_of
                    .get(member.as_path())
                    .cloned()
                    .unwrap_or_default();
                let mut copying: Vec<usize> = member_folders
                    .iter()
                    .filter_map(|folder| consumers_of.get(folder.as_path()))
                    .flatten()
                    .copied()
                    .filter(|&index| candidates[index].0 != member)
                    .collect();
                // In the order the workspace lists the consumers, each once.
                copying.sort_unstable();
                copying.dedup();
                let consumers: Vec<Consumer> = copying
                    .into_iter()
                    .map(|index| candidates[index].1.clone())
                    .collect();
                (!consumers.is_empty()).then_some(Self {
                    script,
                    member_name,
                    member_folders,
                    consumers,
                })
            })
            .collect()
    }

    /// Refreshes each consumer's copies of the member by linking its
    /// lockfile's graph again, offline, as its install record says (see
    /// [`crate::commands::install::relink_local_copies`]). One refresh runs
    /// at a time. A failure ends the refresh unless `keep_going`, which
    /// refreshes the other consumers.
    pub(super) async fn run(
        self,
        client: Arc<RegistryClient>,
        json_output: bool,
        keep_going: bool,
    ) -> RefreshOutcome {
        let _turn = ONE_REFRESH_AT_A_TIME.lock().await;
        let mut outcome = RefreshOutcome {
            report: RefreshReport::default(),
            failures: Vec::new(),
        };
        for consumer in &self.consumers {
            let failed = self
                .refresh_consumer(&client, consumer, json_output, &mut outcome)
                .await;
            if failed && !keep_going {
                break;
            }
        }
        outcome
    }

    /// Refreshes `refreshes` with one replay of each consumer for all the
    /// members it copies, consumers in the order they first appear. When
    /// the consumer's lockfile links one of the members, or the replay
    /// fails, each member is replayed alone, so the warning or the error
    /// names the member it is about. Any other skip is about the consumer,
    /// so it is reported for each member without another replay. A failure
    /// doesn't stop the other consumers.
    async fn run_by_consumer(
        refreshes: &[Self],
        client: Arc<RegistryClient>,
        json_output: bool,
    ) -> RefreshOutcome {
        let _turn = ONE_REFRESH_AT_A_TIME.lock().await;
        let mut outcome = RefreshOutcome {
            report: RefreshReport::default(),
            failures: Vec::new(),
        };
        let mut batches: Vec<(&Consumer, Vec<&Self>)> = Vec::new();
        let mut batch_of: std::collections::HashMap<&Path, usize> =
            std::collections::HashMap::new();
        for refresh in refreshes {
            for consumer in &refresh.consumers {
                let index = *batch_of.entry(consumer.dir.as_path()).or_insert_with(|| {
                    batches.push((consumer, Vec::new()));
                    batches.len() - 1
                });
                batches[index].1.push(refresh);
            }
        }
        for (consumer, members) in batches {
            if let [member] = members.as_slice() {
                member
                    .refresh_consumer(&client, consumer, json_output, &mut outcome)
                    .await;
                continue;
            }
            let names: Vec<&str> = members
                .iter()
                .map(|member| member.member_name.as_str())
                .collect();
            let folders: Vec<PathBuf> = members
                .iter()
                .flat_map(|member| member.member_folders.iter().cloned())
                .collect();
            match crate::commands::install::relink_local_copies(
                &client,
                &consumer.dir,
                &names,
                &folders,
            )
            .await
            {
                Ok(Relinked::Refreshed) => {
                    for member in members {
                        member.report_refreshed(consumer, json_output, &mut outcome);
                    }
                }
                Ok(Relinked::Linked) => {}
                // The lockfile links one of the members, perhaps not all: each
                // member alone says which. An error names the member too.
                Ok(Relinked::Skipped(RelinkSkip::Stopped(
                    crate::commands::install::ReplayStop::LockfileLinksMember,
                )))
                | Err(_) => {
                    for member in members {
                        member
                            .refresh_consumer(&client, consumer, json_output, &mut outcome)
                            .await;
                    }
                }
                // Every other skip is about the consumer, so it holds for each
                // member alike: replaying each would say nothing more.
                Ok(Relinked::Skipped(skip)) => {
                    for member in members {
                        member.report_skipped(consumer, skip, &mut outcome);
                    }
                }
            }
        }
        outcome
    }

    /// Refreshes `consumer`'s copies of this member alone, and records the
    /// result in `outcome`. Returns whether the refresh failed.
    async fn refresh_consumer(
        &self,
        client: &RegistryClient,
        consumer: &Consumer,
        json_output: bool,
        outcome: &mut RefreshOutcome,
    ) -> bool {
        let relinked = crate::commands::install::relink_local_copies(
            client,
            &consumer.dir,
            &[self.member_name.as_str()],
            &self.member_folders,
        )
        .await;
        match relinked {
            Ok(Relinked::Refreshed) => {
                self.report_refreshed(consumer, json_output, outcome);
                false
            }
            Ok(Relinked::Linked) => false,
            Ok(Relinked::Skipped(skip)) => {
                self.report_skipped(consumer, skip, outcome);
                false
            }
            Err(error) => {
                outcome
                    .failures
                    .push((consumer.dir.clone(), self.failure(consumer, &error)));
                true
            }
        }
    }

    fn report_skipped(&self, consumer: &Consumer, skip: RelinkSkip, outcome: &mut RefreshOutcome) {
        let skip = Skip::from_relink(skip);
        install_ui::warn_untrusted(&skip.warning(consumer, &self.member_name));
        outcome
            .report
            .skipped
            .push((self.member_name.clone(), consumer.name.clone(), skip));
    }

    fn report_refreshed(
        &self,
        consumer: &Consumer,
        json_output: bool,
        outcome: &mut RefreshOutcome,
    ) {
        if !json_output {
            crate::output::info_line(install_ui::terminal_line!(
                "Refreshed the injected copy of {} in {}",
                install_ui::bold(&self.member_name),
                install_ui::bold(&consumer.name)
            ));
        }
        outcome
            .report
            .refreshed
            .push((self.member_name.clone(), consumer.name.clone()));
    }

    fn failure(&self, consumer: &Consumer, error: &LpmError) -> LpmError {
        LpmError::InjectedCopyRefresh(format!(
            "`{}` succeeded in {}, but refreshing its injected copy in {} failed: {error}\n  hint        run `lpm install` in {}",
            self.script,
            self.member_name,
            consumer.name,
            consumer.dir.display(),
        ))
    }
}

/// Runs the refresh `syncInjectedDepsAfterScripts` calls for once the tasks
/// `succeeded` ran in the project at `project_dir`, if any: its report, or
/// its first failure.
pub(super) async fn refresh_after(
    project_dir: &Path,
    succeeded: &[String],
    client: &RegistryClient,
    json_output: bool,
) -> Result<RefreshReport, LpmError> {
    match due(project_dir, succeeded) {
        Some(refresh) => refresh
            .run(Arc::new(client.clone_with_config()), json_output, false)
            .await
            .into_result(),
        None => Ok(RefreshReport::default()),
    }
}

/// [`refresh_after`] for a member of a workspace run, keeping going past a
/// failed consumer when `keep_going`.
pub(super) async fn refresh_member_after(
    project_dir: &Path,
    succeeded: &[String],
    client: Arc<RegistryClient>,
    json_output: bool,
    keep_going: bool,
) -> RefreshOutcome {
    match due(project_dir, succeeded) {
        Some(refresh) => refresh.run(client, json_output, keep_going).await,
        None => RefreshOutcome {
            report: RefreshReport::default(),
            failures: Vec::new(),
        },
    }
}

/// [`refresh_member_after`] from a thread that doesn't drive async work,
/// such as a workspace task worker or a watch cycle. The refresh runs on
/// `runtime`'s workers, whose stacks an install needs; this thread only
/// waits for it.
pub(super) fn refresh_member_after_blocking(
    runtime: &tokio::runtime::Handle,
    project_dir: &Path,
    succeeded: &[String],
    client: &Arc<RegistryClient>,
    json_output: bool,
    keep_going: bool,
) -> RefreshOutcome {
    let Some(refresh) = due(project_dir, succeeded) else {
        return RefreshOutcome {
            report: RefreshReport::default(),
            failures: Vec::new(),
        };
    };
    let client = Arc::clone(client);
    let task = runtime.spawn(async move { refresh.run(client, json_output, keep_going).await });
    match tokio::task::block_in_place(|| runtime.block_on(task)) {
        Ok(outcome) => outcome,
        Err(error) => RefreshOutcome {
            report: RefreshReport::default(),
            failures: vec![(
                project_dir.to_path_buf(),
                LpmError::Internal(format!("injected copy refresh task failed: {error}")),
            )],
        },
    }
}

fn due(project_dir: &Path, succeeded: &[String]) -> Option<InjectedCopyRefresh> {
    if succeeded.is_empty() {
        return None;
    }
    let succeeded: Vec<&str> = succeeded.iter().map(String::as_str).collect();
    InjectedCopyRefresh::after(project_dir, &succeeded)
}

/// Refreshes the copies listed scripts run inside this command's installs
/// left to them, once those installs have ended (see
/// [`InjectedCopyRefresh::after`]): every consumer of each such member that
/// the command didn't install. A failed refresh doesn't stop the others;
/// the first failure is returned.
pub(crate) async fn refresh_left_by_installs(
    client: &RegistryClient,
    start_dir: &Path,
    json_output: bool,
) -> Result<(), LpmError> {
    // A member's copies are made again once, whichever of its listed
    // scripts ran; the first one names it in a failure.
    let mut members: Vec<(PathBuf, String)> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (member_dir, script) in pending::take(start_dir) {
        if seen.insert(member_dir.clone()) {
            members.push((member_dir, script));
        }
    }
    if members.is_empty() {
        return Ok(());
    }
    let refreshes = InjectedCopyRefresh::for_member_dirs(start_dir, members);
    if refreshes.is_empty() {
        return Ok(());
    }
    let client = Arc::new(client.clone_with_config());
    let outcome = InjectedCopyRefresh::run_by_consumer(&refreshes, client, json_output).await;
    let mut first_failure = None;
    for (_, error) in outcome.failures {
        if first_failure.is_none() {
            first_failure = Some(error);
        } else {
            crate::cli::render_lpm_error(&error);
        }
    }
    match first_failure {
        // The install printed its JSON document; the failure goes to stderr.
        Some(error) if json_output => {
            crate::cli::render_lpm_error(&error);
            Err(LpmError::ExitCode(1))
        }
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// The refreshes listed scripts run inside an install leave to it, kept in
/// the workspace's state directory so the install that ran them (another
/// process) finds them once it ends.
mod pending {
    use std::path::{Path, PathBuf};

    fn dir(project_dir: &Path) -> Option<PathBuf> {
        let root = crate::workspace_discovery_cache::find_workspace_root(project_dir)
            .ok()
            .flatten()?;
        Some(root.join(".lpm").join("pending-injected-refreshes"))
    }

    /// Leaves the refresh `script`, which ran in the member at
    /// `member_dir`, to the install running it.
    pub(super) fn record(member_dir: &Path, script: &str) {
        let Some(dir) = dir(member_dir) else {
            return;
        };
        let entry = serde_json::json!({
            "member": crate::workspace_discovery_cache::canonicalize_or_original(member_dir),
            "script": script,
        });
        let name = name_left_at(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos()),
        );
        let written = std::fs::create_dir_all(&dir)
            .and_then(|()| lpm_common::write_file_atomic(&dir.join(name), entry.to_string()));
        if let Err(error) = written {
            tracing::warn!(
                "failed to leave an injected copy refresh to the running install: {error}"
            );
        }
    }

    /// The file name of a refresh left at `nanos` since the epoch: the time
    /// comes first, padded, then a count this process keeps, so the names
    /// sort in the order the refreshes were left, in timestamp order across
    /// processes, and two left in one clock tick by one process never share
    /// a name. The process ID keeps processes apart.
    pub(super) fn name_left_at(nanos: u128) -> String {
        static LEFT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        format!(
            "{nanos:020}-{:010}-{}.json",
            LEFT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            std::process::id(),
        )
    }

    /// The refreshes left in the workspace of `start_dir`, as (member
    /// directory, script), each taken out of the directory.
    pub(super) fn take(start_dir: &Path) -> Vec<(PathBuf, String)> {
        let Some(dir) = dir(start_dir) else {
            return Vec::new();
        };
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return Vec::new();
        };
        // Sorted by name, refreshes run in the order they were left, by
        // timestamp, on every file system.
        let mut paths: Vec<PathBuf> = entries.flatten().map(|entry| entry.path()).collect();
        paths.sort();
        let mut pending: Vec<(PathBuf, String)> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for path in paths {
            let read =
                lpm_common::read_text_file_capped(&path, lpm_common::STATE_FILE_SIZE_CAP_BYTES);
            let _ = std::fs::remove_file(&path);
            let Ok(value) = read.map(|text| serde_json::from_str::<serde_json::Value>(&text))
            else {
                continue;
            };
            let Ok(value) = value else {
                continue;
            };
            if let (Some(member), Some(script)) =
                (value["member"].as_str(), value["script"].as_str())
            {
                let entry = (PathBuf::from(member), script.to_owned());
                if seen.insert(entry.clone()) {
                    pending.push(entry);
                }
            }
        }
        pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &Path, path: &str, content: &str) {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    /// A workspace whose app copies lib and whose web links it.
    fn workspace(root_lpm: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(
            root,
            "package.json",
            &format!(
                r#"{{ "name": "ws", "private": true, "workspaces": ["packages/*"], "lpm": {{ {root_lpm} }} }}"#
            ),
        );
        write(
            root,
            "packages/lib/package.json",
            r#"{ "name": "lib", "version": "1.0.0" }"#,
        );
        write(
            root,
            "packages/app/package.json",
            r#"{ "name": "app", "version": "1.0.0", "dependencies": { "lib": "workspace:*" }, "dependenciesMeta": { "lib": { "injected": true } } }"#,
        );
        write(
            root,
            "packages/web/package.json",
            r#"{ "name": "web", "version": "1.0.0", "dependencies": { "lib": "workspace:*" } }"#,
        );
        for project in ["packages/app", "packages/web"] {
            std::fs::create_dir_all(root.join(project).join("node_modules")).unwrap();
        }
        dir
    }

    const LISTED: &str = r#""syncInjectedDepsAfterScripts": ["build", "compile"]"#;

    #[test]
    fn two_refreshes_left_in_one_clock_tick_get_names_that_sort_in_the_order_they_were_left() {
        let first = pending::name_left_at(1_700_000_000_000_000_000);
        let second = pending::name_left_at(1_700_000_000_000_000_000);
        let later = pending::name_left_at(1_700_000_000_000_000_001);

        assert_ne!(first, second, "one tick, two names");
        assert!(first < second, "{first} sorts before {second}");
        assert!(second < later, "{second} sorts before {later}");
    }

    #[test]
    fn refreshes_left_in_one_clock_tick_all_come_back_in_the_order_they_were_left() {
        let dir = workspace(LISTED);
        let lib = dir.path().join("packages/lib");
        let app = dir.path().join("packages/app");
        for (member, script) in [(&lib, "build"), (&app, "build"), (&lib, "compile")] {
            pending::record(member, script);
        }

        let taken: Vec<(PathBuf, String)> = pending::take(dir.path());

        let canonical = crate::workspace_discovery_cache::canonicalize_or_original;
        assert_eq!(
            taken,
            [
                (canonical(&lib), "build".to_owned()),
                (canonical(&app), "build".to_owned()),
                (canonical(&lib), "compile".to_owned()),
            ]
        );
        assert!(pending::take(dir.path()).is_empty(), "take removes them");
    }

    #[test]
    fn only_a_listed_task_can_call_for_a_refresh() {
        let may_follow = |settings: &str, tasks: &[&str]| {
            let dir = workspace(settings);
            let (_, root) =
                lpm_workspace::find_workspace_root_package(&dir.path().join("packages/lib"))
                    .unwrap()
                    .unwrap();
            may_follow(Some(&root), tasks)
        };
        assert!(may_follow(LISTED, &["test", "compile"]));
        assert!(!may_follow(LISTED, &["test", "lint"]));
        assert!(!may_follow("", &["build"]));
        assert!(!super::may_follow(None, &["build"]));
    }

    #[test]
    fn a_project_outside_a_workspace_calls_for_no_refresh() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "package.json",
            r#"{ "name": "solo", "lpm": { "syncInjectedDepsAfterScripts": ["build"] } }"#,
        );
        assert!(InjectedCopyRefresh::after(dir.path(), &["build"]).is_none());
    }

    #[test]
    fn a_refresh_reaches_only_the_installed_projects_that_copy_the_member() {
        let _store = crate::test_env::ScopedEnv::set([("LPM_STORE_VERSION", "v2".into())]);
        let dir = workspace(LISTED);
        let refresh = InjectedCopyRefresh::after(&dir.path().join("packages/lib"), &["build"])
            .expect("app copies lib");
        assert_eq!(refresh.member_name, "lib");
        assert_eq!(refresh.script, "build");
        let consumers: Vec<&str> = refresh.consumers.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(consumers, ["app"], "web links lib");

        std::fs::remove_dir_all(dir.path().join("packages/app/node_modules")).unwrap();
        assert!(
            InjectedCopyRefresh::after(&dir.path().join("packages/lib"), &["build"]).is_none(),
            "a project that was never installed has no copy to refresh"
        );
    }

    #[test]
    fn a_store_that_never_copies_members_calls_for_no_refresh() {
        let _store = crate::test_env::ScopedEnv::set([("LPM_STORE_VERSION", "v1".into())]);
        let dir = workspace(LISTED);
        assert!(InjectedCopyRefresh::after(&dir.path().join("packages/lib"), &["build"]).is_none());
    }

    #[test]
    fn a_task_that_did_not_succeed_calls_for_no_refresh() {
        let dir = workspace(LISTED);
        assert!(due(&dir.path().join("packages/lib"), &[]).is_none());
        assert!(due(&dir.path().join("packages/lib"), &["lint".to_string()]).is_none());
    }
}
