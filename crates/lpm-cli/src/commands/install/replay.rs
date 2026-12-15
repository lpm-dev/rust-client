//! Replaying an earlier install of one project: the options of the command
//! that wrote its install record, and the scope a refresh of injected copies
//! runs its replay in (see [`super::relink_local_copies`]).

use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use crate::script_policy_config::ScriptPolicy;

use super::state::RecordedInstall;

/// The options of the `lpm install` that wrote an install record which
/// change what an offline replay of its lockfile does, beyond what the
/// record's other lines hold (linker, integrity and analysis policies,
/// store generation). Options that only steer resolving or fetching
/// (`--allow-new`, `--min-release-age`, `--advisor`, `--verify`) can't
/// change a replay, and an install that leaves something out (`--prod`,
/// `--no-optional`) writes no record to replay.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub(crate) struct ReplayedInstallOptions {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) no_engine_strict: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) strict_peer_dependencies: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) script_policy: Option<ScriptPolicy>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) no_sandbox: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) strict_sandbox: bool,
}

impl ReplayedInstallOptions {
    /// The options as an install record's `o:` line holds them.
    pub(crate) fn record_value(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".to_owned())
    }

    /// The options an `o:` line holds; `None` for one this version can't
    /// read, such as one naming an option it doesn't know.
    pub(crate) fn from_record_value(value: &str) -> Option<Self> {
        serde_json::from_str(value).ok()
    }
}

tokio::task_local! {
    static INSTALL_OPTIONS: ReplayedInstallOptions;
    static REFRESH: Arc<RefreshReplay>;
}

/// Runs the install `future` with `options` as the ones its record holds.
pub(super) async fn with_install_options<F: Future>(
    options: ReplayedInstallOptions,
    future: F,
) -> F::Output {
    INSTALL_OPTIONS.scope(options, future).await
}

/// The `o:` value of the record the running install writes, if this runs
/// inside one.
pub(crate) fn running_install_options() -> Option<String> {
    INSTALL_OPTIONS
        .try_with(ReplayedInstallOptions::record_value)
        .ok()
}

/// Why a refresh's replay of a consumer stopped before relinking it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReplayStop {
    /// Another install holds the consumer's install lock, or recorded the
    /// consumer anew since the refresh read its record.
    InstallRunning,
    /// The consumer's lockfile records the member as a link: it has no copy
    /// to refresh until it is installed again.
    LockfileLinksMember,
    /// The consumer's lockfile records another member's copy or link
    /// differently from its manifest: only an install can reconcile them.
    LockfileOutOfDate,
}

/// A refresh's replay of one consumer's install.
pub(crate) struct RefreshReplay {
    /// The names of the members whose scripts ran.
    pub(crate) member_names: Vec<String>,
    /// Their canonical folders (package and publish): only copies of these
    /// are made again.
    pub(crate) member_folders: Vec<PathBuf>,
    /// The install record the replay repeats, and its text as read.
    pub(crate) planned: RecordedInstall,
    planned_text: String,
    stopped: Mutex<Option<ReplayStop>>,
}

impl RefreshReplay {
    pub(super) fn new(
        member_names: Vec<String>,
        member_folders: Vec<PathBuf>,
        planned: RecordedInstall,
        planned_text: String,
    ) -> Self {
        Self {
            member_names,
            member_folders,
            planned,
            planned_text,
            stopped: Mutex::new(None),
        }
    }

    /// Whether `project_dir`'s install record is still the one the replay
    /// was planned from.
    pub(super) fn record_unchanged(&self, project_dir: &std::path::Path) -> bool {
        RecordedInstall::read_text(project_dir).is_some_and(|text| text == self.planned_text)
    }

    /// Records that the replay stopped for `reason`.
    pub(super) fn stop(&self, reason: ReplayStop) {
        *self
            .stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(reason);
    }

    pub(super) fn stopped(&self) -> Option<ReplayStop> {
        *self
            .stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether the replay makes the copy of the local folder `folder`
    /// (canonical) again, rather than linking the one the store holds.
    pub(super) fn copies_again(&self, folder: &std::path::Path) -> bool {
        self.member_folders.iter().any(|member| member == folder)
    }
}

/// Runs `future`, a refresh's replay, in `replay`'s scope.
pub(super) async fn with_refresh<F: Future>(replay: Arc<RefreshReplay>, future: F) -> F::Output {
    REFRESH.scope(replay, future).await
}

/// The refresh replay this runs in, if any.
pub(super) fn refresh_replay() -> Option<Arc<RefreshReplay>> {
    REFRESH.try_with(Arc::clone).ok()
}

#[cfg(test)]
mod tests {
    use super::super::state::{RecordedInstall, UnrepeatableInstall};
    use super::*;

    const RECORD: &str = "0123\nm:stale:stale\nl:hoisted\ni:tree\np:darwin/arm64/none\na:enabled\ne:none\nn:none\ns:1\nk:6\nr:2\nw:4\n";

    #[test]
    fn options_a_record_holds_read_back_as_written() {
        let options = ReplayedInstallOptions {
            no_engine_strict: true,
            strict_peer_dependencies: Some(false),
            script_policy: Some(ScriptPolicy::Deny),
            no_sandbox: false,
            strict_sandbox: true,
        };
        assert_eq!(
            ReplayedInstallOptions::from_record_value(&options.record_value()),
            Some(options)
        );
        assert_eq!(ReplayedInstallOptions::default().record_value(), "{}");
    }

    #[test]
    fn a_record_with_an_option_this_version_doesnt_know_cant_be_replayed() {
        assert_eq!(
            RecordedInstall::parse(&format!("{RECORD}v:v3\no:{{\"frozen\":true}}\n")),
            Err(UnrepeatableInstall::UnknownOptions)
        );
    }

    #[test]
    fn a_record_holds_the_store_generation_and_options_a_replay_repeats() {
        let recorded = RecordedInstall::parse(&format!(
            "{RECORD}v:v3\no:{{\"no-engine-strict\":true,\"script-policy\":\"deny\"}}\n"
        ))
        .unwrap();
        assert_eq!(recorded.store_version, Some(lpm_store::StoreVersion::V3));
        assert_eq!(recorded.linker_mode, lpm_linker::LinkerMode::Hoisted);
        assert!(recorded.options.no_engine_strict);
        assert_eq!(recorded.options.script_policy, Some(ScriptPolicy::Deny));

        let older = RecordedInstall::parse(RECORD).unwrap();
        assert_eq!(
            older.store_version, None,
            "an older record names no generation"
        );
        assert_eq!(older.options, ReplayedInstallOptions::default());
    }

    #[test]
    fn a_partial_record_cant_be_replayed() {
        assert_eq!(
            RecordedInstall::parse("0123\nm:stale:stale\nl:isolated\n"),
            Err(UnrepeatableInstall::NoRecord)
        );
    }
}
