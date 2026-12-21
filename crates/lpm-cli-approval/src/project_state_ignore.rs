//! Tracks the directory a command started in so `.lpm` and `LPM_HOME` state
//! directories are kept git-ignored once as the command exits.

static STARTED_IN: std::sync::Mutex<Option<std::path::PathBuf>> = std::sync::Mutex::new(None);

/// Has the command keep its state ignored as it ends, on whichever path it
/// exits.
pub fn keep_state_ignored_at_exit_from(started_in: &std::path::Path) {
    if let Ok(mut slot) = STARTED_IN.lock() {
        *slot = Some(started_in.to_path_buf());
    }
}

/// Keeps the project's `.lpm` and the LPM home out of git as the command
/// ends, once.
pub fn keep_state_ignored_at_exit() {
    let Some(cwd) = STARTED_IN.lock().ok().and_then(|mut slot| slot.take()) else {
        return;
    };
    let user_home = dirs::home_dir();
    let project_dir =
        lpm_workspace::find_project_config_root(&cwd, user_home.as_deref()).unwrap_or(cwd);
    let active = lpm_common::LpmRoot::from_env().ok();
    keep_project_state_ignored(&project_dir, active.as_ref(), user_home.as_deref());
}

/// Keeps the project's `.lpm` and the LPM home, `active`, out of git after
/// any command, whichever path wrote state there. A project `.lpm` that is
/// an LPM home, as [`lpm_workspace::lpm_home_at_project_state`] finds for
/// the user whose home directory is `user_home`, is left to that home: a
/// command run from the home directory under another `LPM_HOME` must not
/// change the real one.
pub fn keep_project_state_ignored(
    project_dir: &std::path::Path,
    active: Option<&lpm_common::LpmRoot>,
    user_home: Option<&std::path::Path>,
) {
    if lpm_workspace::lpm_home_at_project_state(project_dir, active, user_home).is_none() {
        lpm_common::keep_existing_project_state_ignored(project_dir);
    }
    if let Some(root) = active {
        lpm_common::keep_existing_lpm_home_ignored(root.root());
    }
}
