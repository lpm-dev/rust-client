//! When the menu scans, and which scan it shows.

use crate::model::Snapshot;

/// The menu's scans: at most one runs, a request or change during it
/// schedules exactly one more, and a partial scan that would empty the list
/// keeps the previous rows once: a cause that lasts, such as an unreadable
/// record, shows the empty partial list from the next scan on.
#[derive(Debug)]
pub(super) struct RefreshState {
    pub(super) snapshot: Option<Snapshot>,
    pub(super) error: Option<String>,
    pub(super) running: bool,
    /// Session records changed since the last scan that finished.
    pub(super) stale: bool,
    pending: bool,
    /// The rows shown are from before a partial scan that came back empty.
    kept_previous: bool,
}

impl Default for RefreshState {
    fn default() -> Self {
        Self {
            snapshot: None,
            error: None,
            running: false,
            stale: true,
            pending: false,
            kept_previous: false,
        }
    }
}

impl RefreshState {
    /// A finished scan of `snapshot`, as a design preview or a test shows it.
    #[cfg(any(feature = "menu-preview", test))]
    pub(super) fn showing(snapshot: Snapshot) -> Self {
        Self {
            snapshot: Some(snapshot),
            stale: false,
            ..Self::default()
        }
    }

    /// Asks for a scan. Returns whether to start one now; while one runs,
    /// another follows it instead.
    pub(super) fn request(&mut self) -> bool {
        if self.running {
            self.pending = true;
            false
        } else {
            self.running = true;
            true
        }
    }

    /// Notes that session records changed.
    pub(super) fn changed(&mut self) {
        self.stale = true;
    }

    /// Takes a finished scan.
    pub(super) fn finished(&mut self, result: Result<Snapshot, String>) -> Finished {
        self.running = false;
        let error_before = self.error.clone();
        let mut rows_changed = false;
        let mut accepted_snapshot = false;
        match result {
            Ok(snapshot) => {
                let would_lose_rows = !snapshot.discovery.complete()
                    && snapshot.sessions.is_empty()
                    && !self.kept_previous
                    && self
                        .snapshot
                        .as_ref()
                        .is_some_and(|previous| !previous.sessions.is_empty());
                self.kept_previous = would_lose_rows;
                if would_lose_rows {
                    self.error = Some(
                        "The last scan could not read every session, so this shows the previous one."
                            .to_string(),
                    );
                } else {
                    rows_changed = self.snapshot.as_ref().is_none_or(|previous| {
                        previous.sessions != snapshot.sessions
                            || previous.inactive != snapshot.inactive
                            || previous
                                .inactive
                                .iter()
                                .zip(&snapshot.inactive)
                                .any(|(a, b)| {
                                    a.status_text(previous.observed_at_ms)
                                        != b.status_text(snapshot.observed_at_ms)
                                })
                            || previous.discovery != snapshot.discovery
                    });
                    self.snapshot = Some(snapshot);
                    self.error = None;
                    accepted_snapshot = true;
                }
            }
            Err(error) => self.error = Some(error),
        }
        let changed = rows_changed || self.error != error_before;
        let rescan = if std::mem::take(&mut self.pending) {
            self.running = true;
            true
        } else {
            self.stale = false;
            false
        };
        Finished {
            rescan,
            changed,
            accepted_snapshot,
        }
    }
}

/// What a finished scan asks of the menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Finished {
    /// Start the scan that was asked for while this one ran.
    pub(super) rescan: bool,
    /// The rows or the note differ from what is shown, so the view needs
    /// building again; otherwise only the header changes.
    pub(super) changed: bool,
    /// True when the incoming snapshot replaced the stored snapshot.
    pub(super) accepted_snapshot: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::label::ProjectLabel;
    use crate::model::{Discovery, SessionState, SessionView};
    use std::path::PathBuf;

    fn snapshot(sessions: usize, complete: bool) -> Snapshot {
        let session = SessionView {
            id: None,
            generation: None,
            project_dir: PathBuf::from("/code/shop"),
            project: ProjectLabel {
                name: "shop".to_string(),
                branch: None,
                folder: "shop".to_string(),
                worktree: false,
            },
            show_folder: true,
            distinct_folder: None,
            service: None,
            services: Vec::new(),
            script: None,
            is_passive_script: false,
            worktree_root: None,
            state: SessionState::Ready,
            readiness: None,
            started_at_ms: None,
            ready_at_ms: None,
            preview: None,
            proxy_hosts: Vec::new(),
            environment: None,
            lan: None,
            tunnel: None,
            cache: None,
            log_file: None,
            lpm_pid: 0,
            lpm_identity: None,
            local_origin: true,
            shared_controller_sessions: 1,
        };
        Snapshot {
            sessions: vec![session; sessions],
            inactive: Vec::new(),
            discovery: Discovery {
                listener_scan_complete: true,
                skipped_records: usize::from(!complete),
                ..Discovery::default()
            },
            observed_at_ms: 0,
        }
    }

    #[test]
    fn a_change_during_a_scan_starts_exactly_one_more_scan() {
        let mut state = RefreshState::default();
        assert!(state.request());
        state.changed();
        assert!(!state.request(), "a second scan started while one ran");
        assert!(!state.request());

        assert!(
            state.finished(Ok(snapshot(1, true))).rescan,
            "the change during the scan was lost"
        );
        assert!(state.stale, "the follow-up scan has not run yet");
        assert!(!state.finished(Ok(snapshot(2, true))).rescan);

        assert!(!state.stale);
        assert_eq!(state.snapshot.as_ref().unwrap().sessions.len(), 2);
    }

    #[test]
    fn a_partial_scan_that_would_empty_the_list_keeps_the_previous_rows_once() {
        let mut state = RefreshState::default();
        state.request();
        state.finished(Ok(snapshot(2, true)));

        state.request();
        state.finished(Ok(snapshot(0, false)));
        assert_eq!(state.snapshot.as_ref().unwrap().sessions.len(), 2);
        assert!(state.error.is_some());

        state.request();
        state.finished(Ok(snapshot(0, false)));
        assert!(
            state.snapshot.as_ref().unwrap().sessions.is_empty(),
            "an unreadable record kept stopped sessions listed as ready"
        );
        assert!(state.error.is_none());

        state.request();
        state.finished(Ok(snapshot(1, true)));
        state.request();
        state.finished(Ok(snapshot(0, true)));
        assert!(state.snapshot.as_ref().unwrap().sessions.is_empty());
        assert!(state.error.is_none());
    }

    #[test]
    fn a_scan_that_found_the_same_rows_asks_for_no_rebuild() {
        let mut state = RefreshState::default();
        state.request();
        assert!(state.finished(Ok(snapshot(2, true))).changed);

        state.request();
        assert!(!state.finished(Ok(snapshot(2, true))).changed);

        state.request();
        assert!(state.finished(Ok(snapshot(3, true))).changed);
        state.request();
        assert!(state.finished(Err("disk error".to_string())).changed);
        state.request();
        assert!(!state.finished(Err("disk error".to_string())).changed);
        state.request();
        assert!(
            state.finished(Ok(snapshot(3, true))).changed,
            "clearing the error did not rebuild"
        );
    }

    #[test]
    fn a_failed_scan_keeps_the_previous_rows_with_its_error() {
        let mut state = RefreshState::default();
        state.request();
        state.finished(Ok(snapshot(1, true)));

        state.request();
        state.finished(Err("disk error".to_string()));

        assert_eq!(state.snapshot.as_ref().unwrap().sessions.len(), 1);
        assert_eq!(state.error.as_deref(), Some("disk error"));
    }

    #[test]
    fn a_scan_whose_inactive_session_list_or_relative_age_changes_asks_for_a_rebuild() {
        use crate::model::InactiveSessionView;
        use lpm_runner::dev_session::{DevRelaunchFlags, RelaunchSpec};

        let make_snap = |observed_at_ms: u64, stopped_at_ms: u64| {
            let mut snap = snapshot(0, true);
            snap.observed_at_ms = observed_at_ms;
            snap.inactive.push(InactiveSessionView {
                project_dir: PathBuf::from("/code/shop"),
                worktree_root: None,
                project: ProjectLabel {
                    name: "shop".to_string(),
                    branch: None,
                    folder: "shop".to_string(),
                    worktree: false,
                },
                show_folder: false,
                distinct_folder: None,
                script: None,
                relaunch: RelaunchSpec::Dev {
                    environment: None,
                    services: Vec::new(),
                    flags: DevRelaunchFlags::default(),
                },
                stopped_at_ms,
                exit_code: Some(0),
                log_file: None,
            });
            snap
        };

        let mut state = RefreshState::default();
        state.request();
        assert!(state.finished(Ok(make_snap(100_000, 90_000))).changed);

        // Same relative age ("just now") -> no rebuild needed.
        state.request();
        assert!(!state.finished(Ok(make_snap(110_000, 90_000))).changed);

        // Relative age ticks to "1 min ago" -> rebuild needed.
        state.request();
        assert!(state.finished(Ok(make_snap(155_000, 90_000))).changed);
    }
}
