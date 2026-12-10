//! `syncInjectedDepsAfterScripts`: once a script the workspace lists runs in
//! a member, every project that installs the member as a copy (an injected
//! workspace dependency) gets that copy refreshed from the member's files,
//! as pnpm's setting of the same name does.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use lpm_common::LpmError;
use lpm_registry::RegistryClient;

use crate::install_ui;

/// Whether running any of `tasks` in the project at `project_dir` can call
/// for a refresh: its workspace lists one of them. Reads only the workspace
/// root's settings.
pub(super) fn may_follow(project_dir: &Path, tasks: &[&str]) -> bool {
    listed_script(project_dir, tasks).is_some()
}

fn listed_script(project_dir: &Path, tasks: &[&str]) -> Option<String> {
    let (_, root) = crate::workspace_discovery_cache::find_workspace_root_package(project_dir)
        .ok()
        .flatten()?;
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
    consumers: Vec<Consumer>,
    /// Installed projects that copy the member but that a refresh leaves as
    /// they are, each with why.
    skipped: Vec<(Consumer, SkipReason)>,
}

struct Consumer {
    dir: PathBuf,
    name: String,
}

enum SkipReason {
    /// Its install links the member, as an unbuilt publish directory is.
    NoCopyYet,
    /// Its install has no record of its options, as one that omitted
    /// dependencies has.
    NoInstallRecord,
}

impl InjectedCopyRefresh {
    /// The refresh due once the tasks `succeeded` ran in the project at
    /// `project_dir`: `None` when its workspace lists none of them, no
    /// installed project of the workspace copies it, or this runs inside an
    /// install, which copies the member itself once its scripts ran.
    pub(super) fn after(project_dir: &Path, succeeded: &[&str]) -> Option<Self> {
        let script = listed_script(project_dir, succeeded)?;
        if lpm_common::runs_inside_an_install() {
            return None;
        }
        let workspace = Arc::new(
            lpm_workspace::discover_workspace(project_dir)
                .ok()
                .flatten()?,
        );
        let projects: Vec<(PathBuf, Option<String>)> =
            std::iter::once((workspace.root.clone(), workspace.root_package.name.clone()))
                .chain(
                    workspace
                        .members
                        .iter()
                        .map(|member| (member.path.clone(), member.package.name.clone())),
                )
                .collect();
        let anything_injected = workspace.root_package.inject_workspace_packages()
            || std::iter::once(&workspace.root_package)
                .chain(workspace.members.iter().map(|member| &member.package))
                .any(|package| package.dependencies_meta.values().any(|meta| meta.injected));
        if !anything_injected {
            return None;
        }
        crate::workspace_discovery_cache::with_discovery(
            Arc::clone(&workspace),
            Arc::new(crate::workspace_discovery_cache::WorkspaceFreshnessCache::default()),
            || Self::for_member(project_dir, script, &projects),
        )
    }

    fn for_member(
        project_dir: &Path,
        script: String,
        projects: &[(PathBuf, Option<String>)],
    ) -> Option<Self> {
        let canonicalize = crate::workspace_discovery_cache::canonicalize_or_original;
        let member = canonicalize(project_dir);
        let member_name = projects
            .iter()
            .find(|(dir, _)| canonicalize(dir) == member)?
            .1
            .clone()?;
        let member_folders: Vec<PathBuf> =
            crate::commands::install::workspace_project_folders(project_dir)
                .into_iter()
                .filter(|(_, package_dir)| *package_dir == member)
                .map(|(folder, _)| folder)
                .collect();
        let mut consumers = Vec::new();
        let mut skipped = Vec::new();
        for (dir, name) in projects {
            if canonicalize(dir) == member || !dir.join("node_modules").is_dir() {
                continue;
            }
            let copies = crate::commands::install::member_copy_folders(dir);
            if !copies
                .sources
                .iter()
                .any(|source| member_folders.contains(source))
            {
                continue;
            }
            let consumer = Consumer {
                dir: dir.clone(),
                name: name.clone().unwrap_or_else(|| dir.display().to_string()),
            };
            if !crate::commands::install::lockfile_records_member_copy(dir, &member_folders) {
                skipped.push((consumer, SkipReason::NoCopyYet));
            } else {
                consumers.push(consumer);
            }
        }
        (!consumers.is_empty() || !skipped.is_empty()).then_some(Self {
            script,
            member_name,
            consumers,
            skipped,
        })
    }

    /// Refreshes each consumer's copies by linking its lockfile's graph
    /// again from the store, offline, with the options its install record
    /// holds (see [`crate::commands::install::relink_local_copies`]). One
    /// refresh runs at a time.
    pub(super) async fn run(
        mut self,
        client: Arc<RegistryClient>,
        json_output: bool,
    ) -> Result<(), LpmError> {
        static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        let _turn = ONE_AT_A_TIME.lock().await;
        for consumer in std::mem::take(&mut self.consumers) {
            let refreshed = crate::commands::install::relink_local_copies(&client, &consumer.dir)
                .await
                .map_err(|error| self.failure(&consumer, &error))?;
            if !refreshed {
                self.skipped.push((consumer, SkipReason::NoInstallRecord));
                continue;
            }
            if !json_output {
                crate::output::info_line(install_ui::terminal_line!(
                    "Refreshed the injected copy of {} in {}",
                    install_ui::bold(&self.member_name),
                    install_ui::bold(&consumer.name)
                ));
            }
        }
        if !json_output {
            for (consumer, reason) in &self.skipped {
                let why = match reason {
                    SkipReason::NoCopyYet => "links it until its next install",
                    SkipReason::NoInstallRecord => {
                        "was installed with options a refresh can't repeat"
                    }
                };
                install_ui::warn_untrusted(&format!(
                    "{} {why}: run `lpm install` in {} to copy {} again",
                    consumer.name,
                    consumer.dir.display(),
                    self.member_name,
                ));
            }
        }
        Ok(())
    }

    fn failure(&self, consumer: &Consumer, error: &LpmError) -> LpmError {
        LpmError::Workspace(format!(
            "`{}` succeeded in {}, but refreshing its injected copy in {} failed: {error}\n  hint        run `lpm install` in {}",
            self.script,
            self.member_name,
            consumer.name,
            consumer.dir.display(),
        ))
    }
}

/// Runs the refresh `syncInjectedDepsAfterScripts` calls for once the tasks
/// `succeeded` ran in the project at `project_dir`, if any.
pub(super) async fn refresh_after(
    project_dir: &Path,
    succeeded: &[String],
    client: &RegistryClient,
    json_output: bool,
) -> Result<(), LpmError> {
    match due(project_dir, succeeded) {
        Some(refresh) => {
            refresh
                .run(Arc::new(client.clone_with_config()), json_output)
                .await
        }
        None => Ok(()),
    }
}

/// [`refresh_after`] from a thread that doesn't drive async work, such as
/// a workspace task worker or a watch cycle. The refresh runs on
/// `runtime`'s workers, whose stacks an install needs; this thread only
/// waits for it.
pub(super) fn refresh_after_blocking(
    runtime: &tokio::runtime::Handle,
    project_dir: &Path,
    succeeded: &[String],
    client: &Arc<RegistryClient>,
    json_output: bool,
) -> Result<(), LpmError> {
    let Some(refresh) = due(project_dir, succeeded) else {
        return Ok(());
    };
    let client = Arc::clone(client);
    let task = runtime.spawn(async move { refresh.run(client, json_output).await });
    tokio::task::block_in_place(|| runtime.block_on(task)).map_err(|error| {
        LpmError::Internal(format!("injected copy refresh task failed: {error}"))
    })?
}

fn due(project_dir: &Path, succeeded: &[String]) -> Option<InjectedCopyRefresh> {
    if succeeded.is_empty() {
        return None;
    }
    let succeeded: Vec<&str> = succeeded.iter().map(String::as_str).collect();
    InjectedCopyRefresh::after(project_dir, &succeeded)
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
    fn only_a_listed_task_can_call_for_a_refresh() {
        let dir = workspace(LISTED);
        let lib = dir.path().join("packages/lib");
        assert!(may_follow(&lib, &["test", "compile"]));
        assert!(!may_follow(&lib, &["test", "lint"]));
        assert!(!may_follow(
            &workspace("").path().join("packages/lib"),
            &["build"]
        ));
    }

    #[test]
    fn a_project_outside_a_workspace_calls_for_no_refresh() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "package.json",
            r#"{ "name": "solo", "lpm": { "syncInjectedDepsAfterScripts": ["build"] } }"#,
        );
        assert!(!may_follow(dir.path(), &["build"]));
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
        assert!(refresh.consumers.is_empty(), "no lockfile records a copy");
        let skipped: Vec<(&str, bool)> = refresh
            .skipped
            .iter()
            .map(|(consumer, reason)| {
                (
                    consumer.name.as_str(),
                    matches!(reason, SkipReason::NoCopyYet),
                )
            })
            .collect();
        assert_eq!(skipped, [("app", true)], "web links lib");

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
