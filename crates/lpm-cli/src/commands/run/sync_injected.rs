//! `syncInjectedDepsAfterScripts`: once a script the workspace lists runs in
//! a member, every project that installs the member as a copy (an injected
//! workspace dependency) gets that copy refreshed from the member's files,
//! as pnpm's setting of the same name does.

use std::path::{Path, PathBuf};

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
}

struct Consumer {
    dir: PathBuf,
    name: String,
}

impl InjectedCopyRefresh {
    /// The refresh due once the tasks `succeeded` ran in the project at
    /// `project_dir`: `None` when its workspace lists none of them, or no
    /// installed project of the workspace copies it.
    pub(super) fn after(project_dir: &Path, succeeded: &[&str]) -> Option<Self> {
        let script = listed_script(project_dir, succeeded)?;
        let workspace = lpm_workspace::discover_workspace(project_dir)
            .ok()
            .flatten()?;
        let canonicalize = crate::workspace_discovery_cache::canonicalize_or_original;
        let member = canonicalize(project_dir);
        let projects = || {
            std::iter::once((&workspace.root_package, workspace.root.as_path())).chain(
                workspace
                    .members
                    .iter()
                    .map(|member| (&member.package, member.path.as_path())),
            )
        };
        let member_name = projects()
            .find(|(_, dir)| canonicalize(dir) == member)?
            .0
            .name
            .clone()?;
        let folders = crate::commands::install::workspace_project_folders(project_dir);
        let consumers: Vec<Consumer> = projects()
            .filter(|(_, dir)| canonicalize(dir) != member && dir.join("node_modules").is_dir())
            .filter(|(_, dir)| {
                crate::commands::install::member_copy_folders(dir)
                    .sources
                    .iter()
                    .any(|source| folders.get(source) == Some(&member))
            })
            .map(|(package, dir)| Consumer {
                dir: dir.to_path_buf(),
                name: package
                    .name
                    .clone()
                    .unwrap_or_else(|| dir.display().to_string()),
            })
            .collect();
        (!consumers.is_empty()).then_some(Self {
            script,
            member_name,
            consumers,
        })
    }

    /// Refreshes each consumer's copies by linking its lockfile's graph
    /// again from the store, offline (see
    /// [`crate::commands::install::relink_local_copies`]). One refresh runs
    /// at a time.
    pub(super) async fn run(
        self,
        client: &RegistryClient,
        json_output: bool,
    ) -> Result<(), LpmError> {
        static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        let _turn = ONE_AT_A_TIME.lock().await;
        for consumer in &self.consumers {
            let relinked = {
                let _stdout = crate::output::suppress_stdout(true).map_err(LpmError::Internal)?;
                let _stderr = crate::output::suppress_stderr(true).map_err(LpmError::Internal)?;
                crate::commands::install::relink_local_copies(client, &consumer.dir).await
            };
            relinked.map_err(|error| self.failure(consumer, &error))?;
            if !json_output {
                crate::output::info_line(install_ui::terminal_line!(
                    "Refreshed the injected copy of {} in {}",
                    install_ui::bold(&self.member_name),
                    install_ui::bold(&consumer.name)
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
        Some(refresh) => refresh.run(client, json_output).await,
        None => Ok(()),
    }
}

/// [`refresh_after`] from a thread that doesn't drive async work, such as
/// a workspace task worker or a watch cycle, on `runtime`.
pub(super) fn refresh_after_blocking(
    runtime: &tokio::runtime::Handle,
    project_dir: &Path,
    succeeded: &[String],
    client: &RegistryClient,
    json_output: bool,
) -> Result<(), LpmError> {
    match due(project_dir, succeeded) {
        Some(refresh) => {
            tokio::task::block_in_place(|| runtime.block_on(refresh.run(client, json_output)))
        }
        None => Ok(()),
    }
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
        if !lpm_store::StoreVersion::from_env().uses_virtual_store() {
            return;
        }
        let dir = workspace(LISTED);
        let refresh = InjectedCopyRefresh::after(&dir.path().join("packages/lib"), &["build"])
            .expect("app copies lib");
        assert_eq!(refresh.member_name, "lib");
        assert_eq!(refresh.script, "build");
        let consumers: Vec<&str> = refresh.consumers.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(consumers, ["app"]);

        std::fs::remove_dir_all(dir.path().join("packages/app/node_modules")).unwrap();
        assert!(
            InjectedCopyRefresh::after(&dir.path().join("packages/lib"), &["build"]).is_none(),
            "a project that was never installed has no copy to refresh"
        );
    }

    #[test]
    fn a_task_that_did_not_succeed_calls_for_no_refresh() {
        let dir = workspace(LISTED);
        assert!(due(&dir.path().join("packages/lib"), &[]).is_none());
        assert!(due(&dir.path().join("packages/lib"), &["lint".to_string()]).is_none());
    }
}
