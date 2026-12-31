//! The marker a cached task's processes report to (see
//! [`lpm_vault::override_marker`]): each cached task has a directory of its
//! own, so only that task, and what depends on it, stays out of the task
//! caches when an `lpm` it starts reads what its key doesn't hold. A task's
//! processes get it with the markers this process inherited, so every `lpm`
//! above learns of the read too.

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use lpm_vault::override_marker::Reported;
pub use lpm_vault::override_marker::{FolderWithoutEnvProject, MARKER_ENV};

/// The most folders without an env project a task's cache entry keeps, so
/// the check each hit makes of them stays brief. A task whose `lpm`
/// processes report more isn't cached.
pub const MAX_FOLDERS_WITHOUT_ENV_PROJECT: usize = 4096;

/// How the temporary file an `lpm` writes an entry to before the entry
/// takes its name starts (see `lpm_common::atomic_write`).
const UNFINISHED_ENTRY: &str = ".lpm-";

/// Subdirectory inside a task marker where nested child `lpm run` processes
/// record outputs they created, restored, or verified so the enclosing task
/// recognizes them as its own outputs.
pub const CHILD_OUTPUTS_DIR: &str = "task-outputs";

/// Environment variable propagating active enclosing task run IDs across
/// nested `lpm run` invocations regardless of whether caching is enabled.
pub const ACTIVE_TASK_RUN_IDS_ENV: &str = "LPM_ACTIVE_TASK_RUN_IDS";

const MAX_PROPAGATED_RUN_IDS: usize = 256;

static NEXT_ACTIVE_RUN_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

thread_local! {
    /// The marker list the task this thread starts gets, while it's watched.
    static WATCHED: RefCell<Option<String>> = const { RefCell::new(None) };
    /// Active task run IDs currently executing on this thread, propagated to
    /// spawned child processes via `ACTIVE_TASK_RUN_IDS_ENV`.
    static ACTIVE_RUN_STACK: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// RAII guard that pushes an active task run ID onto the current thread's
/// child-propagation stack and pops it on drop.
#[must_use]
pub struct ActiveTaskRunIdGuard {
    run_id: Option<String>,
}

impl Drop for ActiveTaskRunIdGuard {
    fn drop(&mut self) {
        if let Some(target) = self.run_id.take() {
            ACTIVE_RUN_STACK.with_borrow_mut(|stack| {
                if let Some(idx) = stack.iter().rposition(|id| id == &target) {
                    stack.remove(idx);
                }
            });
        }
    }
}

fn sanitize_active_run_id(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > 128 {
        return None;
    }
    if raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        Some(raw.to_owned())
    } else {
        None
    }
}

/// Generates a process-unique active task run identifier using only characters
/// valid in `.active/` coordination filenames.
pub fn generate_active_run_id() -> String {
    use std::hash::{BuildHasher as _, Hasher as _};

    let seq = NEXT_ACTIVE_RUN_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let random = std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish();
    format!("run-{}-{seq}-{random:016x}", std::process::id())
}

/// Registers `run_id` on the current thread so child processes spawned during
/// this guard's lifetime inherit it via [`ACTIVE_TASK_RUN_IDS_ENV`].
pub fn enter_active_task_run_id(run_id: &str) -> ActiveTaskRunIdGuard {
    if let Some(id) = sanitize_active_run_id(run_id) {
        ACTIVE_RUN_STACK.with_borrow_mut(|stack| stack.push(id.clone()));
        ActiveTaskRunIdGuard { run_id: Some(id) }
    } else {
        ActiveTaskRunIdGuard { run_id: None }
    }
}

/// A task's own marker, watched until it's dropped: the processes the task
/// starts on this thread report to it and to the markers this process
/// inherited.
#[must_use]
pub struct TaskMarker {
    /// The task's directory, or why it couldn't be made or passed to the
    /// task, so what the task reads can't be told.
    directory: Result<PathBuf, String>,
    previous: Option<String>,
    /// The folder entries already read, by name. An entry's name is its
    /// content's digest, so a later look at the marker reads only new ones.
    read: RefCell<std::collections::HashMap<String, FolderWithoutEnvProject>>,
}

impl TaskMarker {
    /// A marker of its own for the task this thread starts next. One that
    /// can't be made or passed is uncertain, which the `lpm` processes above
    /// are told at once.
    pub fn watch() -> Result<Self, String> {
        Self::watch_in(&std::env::temp_dir())
    }

    /// [`Self::watch`] with the marker in `temporary`.
    fn watch_in(temporary: &Path) -> Result<Self, String> {
        let directory = new_marker_directory(temporary).and_then(|directory| {
            let list = std::env::join_paths(
                lpm_vault::override_marker::inherited()
                    .iter()
                    .chain(std::iter::once(&directory)),
            )
            .ok()
            .and_then(|list| list.into_string().ok());
            match list {
                Some(list) => Ok((directory, list)),
                None => {
                    let _ = std::fs::remove_dir(&directory);
                    Err(format!(
                        "{} can't be passed to a process in a list of paths",
                        directory.display()
                    ))
                }
            }
        });
        if directory.is_err() {
            lpm_vault::override_marker::report_uncertain()?;
        }
        let (directory, list) = match directory {
            Ok((directory, list)) => (Ok(directory), Some(list)),
            Err(reason) => (Err(reason), None),
        };
        let previous = WATCHED.with_borrow_mut(|watched| std::mem::replace(watched, list));
        Ok(Self {
            directory,
            previous,
            read: RefCell::default(),
        })
    }

    /// Directory where nested child `lpm run` executions record outputs
    /// claimed on behalf of this task.
    pub fn child_outputs_dir(&self) -> Option<PathBuf> {
        self.directory
            .as_ref()
            .ok()
            .map(|dir| dir.join(CHILD_OUTPUTS_DIR))
    }

    /// Why the task has no marker of its own, when it has none.
    pub fn unwatched(&self) -> Option<&str> {
        self.directory.as_ref().err().map(String::as_str)
    }

    /// What every `lpm` the task started, if any, reported, when a cache
    /// whose key holds the reads that `keyed` entries report (see
    /// [`lpm_vault::override_marker::Access::keyed`]) may keep what the
    /// task built; else what keeps it out.
    pub fn judge(&self, keyed: &[String]) -> Result<Keyed, Unkeyed> {
        match &self.directory {
            Ok(directory) => judge(directory, keyed, &mut self.read.borrow_mut()),
            Err(_) => Err(Unkeyed::Unwatched),
        }
    }
}

/// What a task's `lpm` processes reported, all of which its key holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Keyed {
    /// The folders they found no env project for, sorted. What the task
    /// built is reused only while each still has none.
    pub folders_without_env_project: Vec<FolderWithoutEnvProject>,
}

/// Why what a task built can't be cached under its key, the most specific
/// reason first.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Unkeyed {
    /// An `lpm` the task started changed personal overrides.
    Changed,
    /// An `lpm` the task started read, with personal overrides applied,
    /// what the key doesn't hold: another env project or environment, or
    /// values or overrides other than the key's.
    Used,
    /// An `lpm` the task started read every environment of an env project,
    /// as `lpm env ls` and `lpm env check` without `--env` do.
    EveryEnvironment,
    /// An `lpm` the task started couldn't make a marker for a task of its
    /// own, so what that task used can't be told.
    Untold,
    /// The marker was gone, or couldn't be listed, once the task ended, as
    /// when the task empties the temporary folder.
    Unlisted,
    /// The marker holds a file no `lpm` adds, named here, as the file
    /// system gave it.
    Foreign(String),
    /// An `lpm` the task started found no env project for this folder,
    /// which no path from the task's own folder reaches, as one on another
    /// drive, so a cache can't check it again.
    Unreachable(PathBuf),
    /// An `lpm` the task started in this folder, which no path from the
    /// task's own folder reaches, found no env project for its folder.
    UnreachableStart(PathBuf),
    /// An `lpm` the task started found no env project for a folder whose
    /// path, or that of the folder it started in, isn't UTF-8.
    UnnamedFolder,
    /// An `lpm` the task started found no env project for this folder,
    /// which has one now, or which a look from where that `lpm` started
    /// finds no more, so what the task built may already be out of date.
    FolderChanged(PathBuf),
    /// An `lpm` the task left running found no env project for another
    /// folder once the cache had taken what the task built.
    LateFolder,
    /// An `lpm` the task left running was adding an entry, or one that was
    /// stopped left the file it wrote the entry to, named here.
    Unfinished(String),
    /// The task's `lpm` processes found no env project for more folders
    /// than an entry keeps (see [`MAX_FOLDERS_WITHOUT_ENV_PROJECT`]).
    TooManyFolders,
    /// The task has no marker of its own (see [`TaskMarker::unwatched`]).
    Unwatched,
}

/// [`TaskMarker::judge`] for the entries in `directory`, reading only the
/// folder entries `read` doesn't hold already.
fn judge(
    directory: &Path,
    keyed: &[String],
    read: &mut std::collections::HashMap<String, FolderWithoutEnvProject>,
) -> Result<Keyed, Unkeyed> {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Err(Unkeyed::Unlisted);
    };
    let mut found: Option<Unkeyed> = None;
    let mut folders = Vec::new();
    for entry in entries {
        let reason = match entry {
            Err(_) => Unkeyed::Unlisted,
            Ok(entry) => {
                let name = entry.file_name();
                match name.to_str() {
                    Some(CHILD_OUTPUTS_DIR) if entry.file_type().is_ok_and(|t| t.is_dir()) => {
                        continue;
                    }
                    Some(name) if keyed.iter().any(|keyed| keyed == name) => continue,
                    Some(name) if name.starts_with(UNFINISHED_ENTRY) => {
                        Unkeyed::Unfinished(name.to_owned())
                    }
                    Some(name) => match Reported::of_entry(name) {
                        Some(Reported::Change) => return Err(Unkeyed::Changed),
                        Some(Reported::NoProject) => {
                            if folders.len() == MAX_FOLDERS_WITHOUT_ENV_PROJECT {
                                Unkeyed::TooManyFolders
                            } else if let Some(folder) = read.get(name).cloned().or_else(|| {
                                #[cfg(test)]
                                FOLDER_ENTRIES_READ.set(FOLDER_ENTRIES_READ.get() + 1);
                                let folder =
                                    lpm_vault::override_marker::folder_without_env_project(
                                        directory, name,
                                    )?;
                                read.insert(name.to_owned(), folder.clone());
                                Some(folder)
                            }) {
                                folders.push(folder);
                                continue;
                            } else {
                                Unkeyed::Foreign(name.to_owned())
                            }
                        }
                        Some(Reported::UnnamedFolder) => Unkeyed::UnnamedFolder,
                        Some(Reported::Environment | Reported::Overrides) => Unkeyed::Used,
                        Some(Reported::Environments) => Unkeyed::EveryEnvironment,
                        Some(Reported::Uncertain) => Unkeyed::Untold,
                        None => Unkeyed::Foreign(name.to_owned()),
                    },
                    None => Unkeyed::Foreign(name.to_string_lossy().into_owned()),
                }
            }
        };
        found = Some(match found {
            Some(found) => found.min(reason),
            None => reason,
        });
    }
    match found {
        Some(unkeyed) => Err(unkeyed),
        None => {
            // An entry's name is its folder's digest, so each is there once.
            folders.sort_unstable();
            Ok(Keyed {
                folders_without_env_project: folders,
            })
        }
    }
}

#[cfg(test)]
thread_local! {
    /// The folder entries this thread read from a marker.
    static FOLDER_ENTRIES_READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl Drop for TaskMarker {
    fn drop(&mut self) {
        if let Ok(directory) = &self.directory {
            let _ = std::fs::remove_dir_all(directory);
        }
        let previous = self.previous.take();
        WATCHED.with_borrow_mut(|watched| *watched = previous);
    }
}

/// Child-output claim directories for every enclosing `lpm` task above this
/// process.
pub fn inherited_child_outputs_dirs() -> Vec<PathBuf> {
    lpm_vault::override_marker::inherited()
        .iter()
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(CHILD_OUTPUTS_DIR))
        .collect()
}

/// Active run identifiers for every enclosing `lpm` task above this process,
/// combining [`ACTIVE_TASK_RUN_IDS_ENV`] and inherited `MARKER_ENV` directories.
pub fn inherited_run_ids() -> Vec<String> {
    let mut ids = Vec::new();
    if let Ok(raw) = std::env::var(ACTIVE_TASK_RUN_IDS_ENV) {
        for part in raw.split(',') {
            if ids.len() >= MAX_PROPAGATED_RUN_IDS {
                break;
            }
            if let Some(id) = sanitize_active_run_id(part.trim())
                && !ids.contains(&id)
            {
                ids.push(id);
            }
        }
    }
    for dir in lpm_vault::override_marker::inherited() {
        if ids.len() >= MAX_PROPAGATED_RUN_IDS {
            break;
        }
        if dir.is_absolute()
            && let Some(name) = dir.file_name().and_then(|n| n.to_str())
            && let Some(id) = sanitize_active_run_id(name)
            && !ids.contains(&id)
        {
            ids.push(id);
        }
    }
    ids
}

/// Comma-separated active task run IDs to inject into child processes spawned
/// from the current thread.
pub(crate) fn current_child_active_run_ids() -> Option<String> {
    let mut ids = inherited_run_ids();
    ACTIVE_RUN_STACK.with_borrow(|stack| {
        for id in stack {
            if ids.len() >= MAX_PROPAGATED_RUN_IDS {
                break;
            }
            if !ids.contains(id) {
                ids.push(id.clone());
            }
        }
    });
    if let Some(watched_id) = current_watched_run_id()
        && let Some(id) = sanitize_active_run_id(&watched_id)
        && ids.len() < MAX_PROPAGATED_RUN_IDS
        && !ids.contains(&id)
    {
        ids.push(id);
    }
    (!ids.is_empty()).then(|| ids.join(","))
}

/// Active run identifier of the currently watched task on this thread, if any.
pub fn current_watched_run_id() -> Option<String> {
    WATCHED.with_borrow(|watched| {
        let list = watched.as_ref()?;
        std::env::split_paths(list)
            .last()
            .filter(|dir| dir.is_absolute())
            .and_then(|dir| {
                dir.file_name()
                    .and_then(|name| name.to_str())
                    .map(ToOwned::to_owned)
            })
    })
}

/// The marker list the processes this thread starts get: the watched
/// task's, or the one this process inherited. It's UTF-8, as a runtime
/// value must be; an inherited list that isn't stays in this process's own
/// environment, which a process it starts inherits.
pub(crate) fn marker() -> Option<String> {
    WATCHED.with_borrow(Clone::clone).or_else(|| {
        let inherited = lpm_vault::override_marker::inherited();
        (!inherited.is_empty())
            .then(|| std::env::join_paths(inherited).ok()?.into_string().ok())
            .flatten()
    })
}

/// A new directory only this user can add to, in `temporary`, the user's
/// temporary directory, named by the process and a random number, absolute
/// so a process in another folder reports to the same one, or why it can't
/// be made.
fn new_marker_directory(temporary: &Path) -> Result<PathBuf, String> {
    use std::hash::{BuildHasher as _, Hasher as _};

    let random = std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish();
    let directory = temporary.join(format!(
        "lpm-personal-overrides-{}-{random:016x}",
        std::process::id()
    ));
    let directory = std::path::absolute(&directory)
        .map_err(|error| format!("{}: {error}", directory.display()))?;
    let builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    let builder = {
        let mut builder = builder;
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder
    };
    builder
        .create(&directory)
        .map_err(|error| format!("{}: {error}", directory.display()))?;
    Ok(directory)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpm_vault::override_marker::Access;

    fn report(directory: &Path, access: Access<'_>) {
        std::fs::write(directory.join(access.entry()), "").expect("a nested lpm reports");
    }

    fn read(vault_id: &'static str, environment: &'static str, overrides: bool) -> Access<'static> {
        Access::Environment {
            vault_id,
            environment,
            values: None,
            overrides: overrides.then(record),
        }
    }

    fn record() -> lpm_vault::OverridesIdentity {
        lpm_vault::OverridesIdentity::of(b"record")
    }

    fn keyed() -> [String; 2] {
        Access::keyed("vault-1", "default", None, None)
    }

    #[test]
    fn a_task_reports_to_its_own_marker_while_it_is_watched() {
        let outer = marker();
        let task = TaskMarker::watch().expect("watch");
        let directory = task.directory.clone().expect("a marker of its own");
        assert!(directory.is_absolute());
        assert!(
            marker().is_some_and(|list| {
                std::env::split_paths(&list).last().as_deref() == Some(directory.as_path())
            }),
            "its own marker comes after the ones this process inherited"
        );
        assert_eq!(task.judge(&keyed()).err(), None, "nothing read yet");
        assert_eq!(task.judge(&[]).err(), None);

        report(&directory, read("vault-1", "default", false));
        report(
            &directory,
            Access::Overrides {
                vault_id: "vault-1",
                overrides: None,
            },
        );
        assert_eq!(task.judge(&keyed()).err(), None, "reads the key holds");
        assert_eq!(
            task.judge(&[]).err(),
            Some(Unkeyed::Used),
            "a task of a project without one"
        );
        drop(task);

        assert!(!directory.exists(), "the marker goes with the task");
        assert_eq!(marker(), outer);
    }

    #[test]
    fn a_use_the_key_doesn_t_hold_keeps_the_task_out() {
        for (access, reason) in [
            (read("vault-2", "default", false), Unkeyed::Used),
            (read("Vault-1", "default", false), Unkeyed::Used),
            (read("vault-1", "staging", false), Unkeyed::Used),
            (read("vault-1", "default", true), Unkeyed::Used),
            (
                Access::Environment {
                    vault_id: "vault-1",
                    environment: "default",
                    values: Some(lpm_vault::ValuesIdentity::of(
                        &std::collections::HashMap::from([(
                            "API_URL".to_owned(),
                            "one".to_owned(),
                        )]),
                    )),
                    overrides: None,
                },
                Unkeyed::Used,
            ),
            (
                Access::Environments {
                    vault_id: "vault-1",
                    overrides: false,
                },
                Unkeyed::EveryEnvironment,
            ),
            (
                Access::Overrides {
                    vault_id: "vault-1",
                    overrides: Some(record()),
                },
                Unkeyed::Used,
            ),
            (
                Access::Change {
                    vault_id: "vault-1",
                },
                Unkeyed::Changed,
            ),
            (Access::Uncertain, Unkeyed::Untold),
        ] {
            let task = TaskMarker::watch().expect("watch");
            report(task.directory.as_deref().expect("marker"), access);
            assert_eq!(task.judge(&keyed()).err(), Some(reason), "{access:?}");
        }
    }

    /// Add the entry of a folder without an env project, as an `lpm` that
    /// started in `start` does.
    fn report_folder(directory: &Path, folder: &str, start: Option<&str>) {
        let walk = start.map(|start| lpm_vault::override_marker::Walk {
            start,
            manifests: "01",
        });
        let content = match start {
            Some(start) => format!("{folder}\0{start}\001"),
            None => folder.to_owned(),
        };
        std::fs::write(
            directory.join(Access::NoProject { folder, walk }.entry()),
            content,
        )
        .expect("report");
    }

    #[test]
    fn folders_an_lpm_found_no_env_project_for_go_with_the_task_but_a_planted_one_doesn_t() {
        let folder = tempfile::tempdir().expect("folder");
        let canonical = std::fs::canonicalize(folder.path()).expect("canonical");
        let name = canonical.to_str().expect("UTF-8");
        let start = canonical.join("tools");
        let task = TaskMarker::watch().expect("watch");
        let directory = task.directory.clone().expect("a marker of its own");
        for _ in 0..2 {
            report_folder(&directory, name, None);
        }
        report_folder(&directory, name, start.to_str());
        report(&directory, read("vault-1", "default", false));
        let mut expected = vec![
            FolderWithoutEnvProject {
                folder: canonical.clone(),
                walk: None,
            },
            FolderWithoutEnvProject {
                folder: canonical.clone(),
                walk: Some(lpm_vault::override_marker::FoundWalk {
                    start,
                    manifests: "01".to_owned(),
                }),
            },
        ];
        expected.sort_unstable();
        FOLDER_ENTRIES_READ.set(0);
        for _ in 0..2 {
            assert_eq!(
                task.judge(&keyed()),
                Ok(Keyed {
                    folders_without_env_project: expected.clone()
                })
            );
        }
        assert_eq!(
            FOLDER_ENTRIES_READ.get(),
            2,
            "a later look reads no entry it read already"
        );

        std::fs::write(directory.join("unnamed-folder"), "").expect("report");
        assert_eq!(task.judge(&keyed()), Err(Unkeyed::UnnamedFolder));
        std::fs::remove_file(directory.join("unnamed-folder")).expect("remove");

        let elsewhere = Access::NoProject {
            folder: "/elsewhere",
            walk: None,
        }
        .entry();
        std::fs::write(directory.join(&elsewhere), name).expect("plant");
        assert_eq!(task.judge(&keyed()), Err(Unkeyed::Foreign(elsewhere)));
    }

    #[test]
    fn an_entry_an_lpm_is_still_adding_or_left_half_written_keeps_the_task_out() {
        let task = TaskMarker::watch().expect("watch");
        let directory = task.directory.clone().expect("a marker of its own");
        std::fs::write(directory.join(".lpm-AbCd_123"), "/repo").expect("unfinished");
        assert_eq!(
            task.judge(&keyed()),
            Err(Unkeyed::Unfinished(".lpm-AbCd_123".to_owned()))
        );
    }

    #[test]
    fn a_task_whose_lpm_processes_find_too_many_folders_without_an_env_project_isn_t_cached() {
        let task = TaskMarker::watch().expect("watch");
        let directory = task.directory.clone().expect("a marker of its own");
        let root = if cfg!(windows) { r"C:\repo" } else { "/repo" };
        for index in 0..MAX_FOLDERS_WITHOUT_ENV_PROJECT {
            report_folder(&directory, &format!("{root}{index}"), None);
        }
        assert_eq!(
            task.judge(&keyed())
                .map(|keyed| keyed.folders_without_env_project.len()),
            Ok(MAX_FOLDERS_WITHOUT_ENV_PROJECT)
        );
        report_folder(&directory, &format!("{root}-one-more"), None);
        assert_eq!(task.judge(&keyed()), Err(Unkeyed::TooManyFolders));
    }

    #[test]
    fn a_marker_that_can_t_be_listed_or_holds_an_unknown_entry_can_t_be_told() {
        let root = tempfile::tempdir().expect("temporary folder");
        assert_eq!(
            judge(&root.path().join("gone"), &keyed(), &mut Default::default()).err(),
            Some(Unkeyed::Unlisted)
        );

        let unknown = root.path().join("unknown");
        std::fs::create_dir(&unknown).expect("marker");
        std::fs::write(unknown.join("read-vault-1"), "").expect("entry");
        assert_eq!(
            judge(&unknown, &keyed(), &mut Default::default()).err(),
            Some(Unkeyed::Foreign("read-vault-1".to_owned()))
        );

        let both = root.path().join("both");
        std::fs::create_dir(&both).expect("marker");
        std::fs::write(both.join("read-vault-1"), "").expect("entry");
        report(&both, Access::Uncertain);
        report(
            &both,
            Access::Environments {
                vault_id: "vault-1",
                overrides: false,
            },
        );
        assert_eq!(
            judge(&both, &keyed(), &mut Default::default()).err(),
            Some(Unkeyed::EveryEnvironment),
            "a use is named before what can't be told"
        );
        report(&both, read("vault-2", "default", false));
        assert_eq!(
            judge(&both, &keyed(), &mut Default::default()).err(),
            Some(Unkeyed::Used)
        );
        report(
            &both,
            Access::Change {
                vault_id: "vault-2",
            },
        );
        assert_eq!(
            judge(&both, &keyed(), &mut Default::default()).err(),
            Some(Unkeyed::Changed),
            "a change is named first"
        );

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt as _;
            use std::os::unix::fs::PermissionsExt as _;

            // APFS refuses a name that isn't UTF-8; most Linux file
            // systems take it.
            let not_utf8 = root.path().join("not-utf8");
            std::fs::create_dir(&not_utf8).expect("marker");
            if std::fs::write(not_utf8.join(std::ffi::OsStr::from_bytes(b"read-\xff")), "").is_ok()
            {
                assert_eq!(
                    judge(&not_utf8, &keyed(), &mut Default::default()).err(),
                    Some(Unkeyed::Foreign("read-\u{fffd}".to_owned()))
                );
            }

            let unreadable = root.path().join("unreadable");
            std::fs::create_dir(&unreadable).expect("marker");
            std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o300))
                .expect("make it unreadable");
            let listed = std::fs::read_dir(&unreadable).is_ok();
            assert!(
                listed
                    || judge(&unreadable, &keyed(), &mut Default::default()).err()
                        == Some(Unkeyed::Unlisted)
            );
            std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o700))
                .expect("make it readable again");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_marker_that_can_t_be_passed_to_the_task_is_uncertain() {
        let root = tempfile::tempdir().expect("temporary folder");
        let separated = root.path().join("a:b");
        std::fs::create_dir(&separated).expect("a folder whose path holds the separator");
        let outer = marker();

        let task = TaskMarker::watch_in(&separated).expect("watch");

        assert!(
            task.unwatched()
                .is_some_and(|reason| reason.contains("a:b"))
        );
        assert_eq!(task.judge(&keyed()).err(), Some(Unkeyed::Unwatched));
        assert_eq!(task.judge(&[]).err(), Some(Unkeyed::Unwatched));
        assert_eq!(marker(), outer, "the task gets the inherited markers");
        assert_eq!(
            std::fs::read_dir(&separated).expect("folder").count(),
            0,
            "the marker that couldn't be passed is gone"
        );
    }

    #[test]
    fn a_marker_that_can_t_be_made_says_why() {
        let root = tempfile::tempdir().expect("temporary folder");
        let gone = root.path().join("gone");

        let task = TaskMarker::watch_in(&gone).expect("watch");

        assert!(
            task.unwatched()
                .is_some_and(|reason| reason.contains("gone")),
            "{:?}",
            task.unwatched()
        );
        assert_eq!(task.judge(&keyed()).err(), Some(Unkeyed::Unwatched));
    }

    #[cfg(unix)]
    #[test]
    fn a_task_s_marker_is_its_user_s_alone() {
        use std::os::unix::fs::PermissionsExt as _;

        let task = TaskMarker::watch().expect("watch");
        let directory = task.directory.as_deref().expect("marker");
        let mode = std::fs::metadata(directory)
            .expect("marker")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
    }
}
