//! Background update banner — checks once a day, prints a one-line
//! "update available" notice on the next CLI invocation.
//!
//! All shared state (cache file, network probe, semver compare) lives
//! in [`crate::release_lookup`]. This module is just the banner-policy
//! layer: 24h success TTL, 1h failure backoff (with jitter), and the
//! coloured notice formatter.

use crate::release_channel::ReleaseChannel;
use crate::release_lookup::{
    UpdateCache, default_cache_path, is_newer_semver, is_stale as base_is_stale, probe_release,
    read_cache_at, write_cache_at,
};
use crate::self_update::{canonical_account_home, try_acquire_self_update_lock};
use lpm_common::color::Painted;
use std::path::{Path, PathBuf};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Don't probe more than once a day on the success path.
const SUCCESS_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// On failure, back off for an hour (+ ≤10% jitter) before letting the
/// next invocation fork another refresh child.
const FAILURE_BACKOFF: Duration = Duration::from_secs(60 * 60);

/// Read the cached update info and return a notice if outdated.
/// This is instant (no network) — called before the command runs.
pub fn read_cached_notice() -> Option<String> {
    UpdateCheckSnapshot::load().cached_notice()
}

pub struct UpdateCheckSnapshot {
    disabled: bool,
    cache: Option<UpdateCache>,
    now: u64,
    channel: ReleaseChannel,
    current: &'static str,
}

impl UpdateCheckSnapshot {
    pub fn load() -> Self {
        let disabled = update_checks_disabled();
        Self::load_at(disabled, (!disabled).then(default_cache_path).flatten())
    }

    fn load_at(disabled: bool, cache_path: Option<PathBuf>) -> Self {
        let cache = cache_path.and_then(|path| read_cache_at(&path));
        Self {
            disabled,
            cache,
            now: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            channel: ReleaseChannel::from_installed_version(crate::build_version::version()),
            current: crate::build_version::version(),
        }
    }

    pub fn cached_notice(&self) -> Option<String> {
        if self.disabled {
            return None;
        }
        let latest = self.cache.as_ref()?.latest_for(self.channel);
        if !latest.is_empty() && latest != self.current && is_newer_semver(latest, self.current) {
            Some(format_notice(self.current, latest))
        } else {
            None
        }
    }

    pub fn should_spawn_background_check(&self) -> bool {
        !self.disabled
            && base_is_stale(
                self.cache.as_ref(),
                self.channel,
                self.now,
                SUCCESS_TTL,
                FAILURE_BACKOFF,
            )
    }
}

/// The update check for a command, with its cache path resolved while the
/// command runs. Finding the account home asks the operating system's user
/// directory, which can take a millisecond; reading the cache stays at the
/// end, so a long command sees the cache as it is then.
pub struct PendingUpdateCheck {
    cache_path: Option<JoinHandle<Option<PathBuf>>>,
}

#[cfg(any(test, feature = "test-support"))]
static PENDING_START_COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

impl PendingUpdateCheck {
    pub fn start() -> Self {
        #[cfg(any(test, feature = "test-support"))]
        PENDING_START_COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let cache_path = (!update_checks_disabled())
            .then(|| {
                std::thread::Builder::new()
                    .name("lpm-update-check".into())
                    .spawn(default_cache_path)
                    .ok()
            })
            .flatten();
        Self { cache_path }
    }

    pub fn finish(self) -> UpdateCheckSnapshot {
        let disabled = update_checks_disabled();
        if disabled {
            return UpdateCheckSnapshot::load_at(true, None);
        }
        let cache_path = match self.cache_path {
            Some(lookup) => lookup.join().ok().flatten(),
            None => default_cache_path(),
        };
        UpdateCheckSnapshot::load_at(false, cache_path)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn has_inflight_lookup(&self) -> bool {
        self.cache_path.is_some()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn start_count() -> usize {
        PENDING_START_COUNT.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[inline]
fn env_flag_truthy(name: &str) -> bool {
    std::env::var_os(name)
        .is_some_and(|v| !v.is_empty() && v != "0" && !v.eq_ignore_ascii_case("false"))
}

#[inline]
fn update_checks_disabled() -> bool {
    std::env::var_os("LPM_NO_UPDATE_CHECK").is_some()
        || env_flag_truthy("CI")
        || env_flag_truthy("GITHUB_ACTIONS")
}

/// Unconditionally refresh the update cache. Called by the hidden
/// `internal-update-check` subcommand spawned as a detached child.
/// The parent already checked staleness — this just does the network
/// call and persists the result (success OR failure).
pub fn refresh_cache_now() -> lpm_common::BoxFuture<'static, ()> {
    Box::pin(async move {
        let account_home = match canonical_account_home() {
            Ok(home) => home,
            Err(_) => return,
        };
        let Some(refresh) = prepare_background_refresh(&account_home) else {
            return;
        };

        let channel = ReleaseChannel::from_installed_version(crate::build_version::version());
        // `probe_release` mutates `cache` in-place on every outcome:
        // fresh / not-modified bumps `last_check`; failure bumps
        // `last_failure_check`. Either way, persist so the next
        // invocation's staleness gate sees the new state.
        //
        // npm registry is the primary source; GitHub Releases is the
        // fallback. See `release_lookup::probe_release` for cascade rules.
        let mut probed = refresh.cache.clone();
        let _ = probe_release(channel, &mut probed).await;
        publish_background_refresh(&account_home, &refresh, &probed);
    })
}

struct BackgroundRefresh {
    path: std::path::PathBuf,
    cache: crate::release_lookup::UpdateCache,
}

/// Reads the cache a background refresh starts from, or `None` while a
/// self-update runs: it writes the cache itself. The self-update lock is not
/// held through the probe, which can take 20 seconds, so `lpm self-update`
/// run right after the update notice doesn't find the lock taken.
fn prepare_background_refresh(account_home: &Path) -> Option<BackgroundRefresh> {
    let _operation_lock = try_acquire_self_update_lock(account_home).ok().flatten()?;
    let path = account_home.join(".lpm").join("update-check.json");
    let cache = read_cache_at(&path).unwrap_or_default();
    Some(BackgroundRefresh { path, cache })
}

/// Writes a background probe's result under the self-update lock, unless a
/// self-update holds it or wrote the cache since the refresh read it.
fn publish_background_refresh(
    account_home: &Path,
    refresh: &BackgroundRefresh,
    probed: &crate::release_lookup::UpdateCache,
) {
    let Some(_operation_lock) = try_acquire_self_update_lock(account_home).ok().flatten() else {
        return;
    };
    if read_cache_at(&refresh.path).unwrap_or_default() != refresh.cache {
        return;
    }
    let _ = write_cache_at(&refresh.path, probed);
}

fn format_notice(current: &str, latest: &str) -> String {
    let current = lpm_common::sanitize_terminal_inline(current);
    let latest = lpm_common::sanitize_terminal_inline(latest);
    format!(
        "\n  {} Update available: {} → {} — run {}\n",
        "⬆".yellow(),
        current.dimmed(),
        latest.green().bold(),
        "lpm self-update".cyan(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::release_lookup;
    use crate::release_lookup::UpdateCache;

    #[test]
    fn update_notice_versions_cannot_inject_terminal_rows_or_controls() {
        let hostile = "safe\nFORGED\rrewritten\u{8}\u{1b}]52;c;AAAA\u{7}\u{0090}hidden\u{009c}end";
        let notice = format_notice(hostile, hostile);

        assert_eq!(notice.matches('\n').count(), 2, "{notice:?}");
        assert!(!notice.contains("\u{1b}]52"), "{notice:?}");
        assert!(!notice.contains(['\r', '\u{8}', '\u{7}']), "{notice:?}");
        assert!(!notice.contains("hidden"), "{notice:?}");
    }

    /// Regression: refresh_cache_now must persist the cache even on
    /// network failure, so is_stale() backs off instead of forking
    /// another doomed child on the next invocation. Modeled here by
    /// checking the on-disk staleness contract directly.
    #[test]
    fn cache_with_recent_failure_is_not_stale() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cache = UpdateCache {
            last_failure_check: now - 60,
            ..Default::default()
        };
        assert!(!release_lookup::is_stale(
            Some(&cache),
            ReleaseChannel::Stable,
            now,
            SUCCESS_TTL,
            FAILURE_BACKOFF,
        ));
    }

    #[test]
    fn notice_appears_only_when_strictly_newer() {
        // Direct check of the comparator branch the banner uses.
        assert!(is_newer_semver("99.0.0", crate::build_version::version()));
        assert!(!is_newer_semver(crate::build_version::version(), "99.0.0"));
    }

    #[test]
    fn background_refresh_skips_while_self_update_owns_the_operation_lock() {
        let account_home = tempfile::tempdir().unwrap();
        let account_home = std::fs::canonicalize(account_home.path()).unwrap();
        let _self_update_lock =
            crate::self_update::acquire_self_update_lock(&account_home).unwrap();

        assert!(prepare_background_refresh(&account_home).is_none());
    }

    #[test]
    fn a_self_update_can_start_while_a_background_refresh_probes() {
        let account_home = tempfile::tempdir().unwrap();
        let account_home = std::fs::canonicalize(account_home.path()).unwrap();

        let _refresh = prepare_background_refresh(&account_home).unwrap();

        assert!(
            crate::self_update::try_acquire_self_update_lock(&account_home)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn a_background_refresh_does_not_overwrite_a_cache_written_during_its_probe() {
        let account_home = tempfile::tempdir().unwrap();
        let account_home = std::fs::canonicalize(account_home.path()).unwrap();
        let refresh = prepare_background_refresh(&account_home).unwrap();
        let mut written_meanwhile = refresh.cache.clone();
        written_meanwhile.record_success_for(ReleaseChannel::Stable, "1.0.0".into(), 1_700_000_300);
        write_cache_at(&refresh.path, &written_meanwhile).unwrap();
        let mut probed = refresh.cache.clone();
        probed.record_success_for(ReleaseChannel::Stable, "0.9.0".into(), 1_700_000_200);

        publish_background_refresh(&account_home, &refresh, &probed);

        assert_eq!(
            read_cache_at(&refresh.path)
                .unwrap()
                .latest_for(ReleaseChannel::Stable),
            "1.0.0"
        );
    }

    #[test]
    fn background_refresh_preserves_the_other_release_channel_fields() {
        let account_home = tempfile::tempdir().unwrap();
        let account_home = std::fs::canonicalize(account_home.path()).unwrap();
        let cache_path = account_home.join(".lpm").join("update-check.json");
        std::fs::create_dir_all(cache_path.parent().unwrap()).unwrap();
        std::fs::write(
            &cache_path,
            serde_json::to_vec(&serde_json::json!({
                "latest": "0.74.1",
                "lastCheck": 1_700_000_000_u64,
                "nightly": {
                    "latest": "0.75.0-nightly.20260817.1.abcdef0",
                    "lastCheck": 1_700_000_100_u64,
                    "npmEtag": "n1"
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let refresh = prepare_background_refresh(&account_home).unwrap();
        let mut probed = refresh.cache.clone();
        probed.record_success_for(ReleaseChannel::Stable, "0.74.2".into(), 1_700_000_200);
        publish_background_refresh(&account_home, &refresh, &probed);
        let persisted = read_cache_at(&cache_path).unwrap();
        let persisted_json = serde_json::to_value(&persisted).unwrap();

        assert_eq!(
            persisted.latest_for(ReleaseChannel::Nightly),
            "0.75.0-nightly.20260817.1.abcdef0"
        );
        assert_eq!(
            persisted_json.pointer("/nightly/npmEtag"),
            Some(&"n1".into())
        );
    }

    #[test]
    fn update_check_reads_and_writes_same_canonical_account_home() {
        let account_home = tempfile::tempdir().unwrap();
        let other_home = tempfile::tempdir().unwrap();
        let canonical = std::fs::canonicalize(account_home.path()).unwrap();
        let _env = lpm_cli_test_support::test_env::ScopedEnv::update([
            (
                "LPM_TEST_SELF_UPDATE_ACCOUNT_HOME",
                Some(account_home.path().as_os_str().to_os_string()),
            ),
            ("HOME", Some(other_home.path().as_os_str().to_os_string())),
            (
                "USERPROFILE",
                Some(other_home.path().as_os_str().to_os_string()),
            ),
            ("LPM_NO_UPDATE_CHECK", None),
            ("CI", None),
            ("GITHUB_ACTIONS", None),
        ]);

        let expected_path = canonical.join(".lpm").join("update-check.json");
        assert_eq!(
            default_cache_path().as_deref(),
            Some(expected_path.as_path())
        );
        assert_eq!(canonical_account_home().unwrap(), canonical);

        let mut cache = UpdateCache::default();
        cache.record_success_for(
            ReleaseChannel::from_installed_version(crate::build_version::version()),
            "99999.0.0".into(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        );
        write_cache_at(&expected_path, &cache).unwrap();

        let snapshot = UpdateCheckSnapshot::load();
        assert!(
            snapshot
                .cached_notice()
                .is_some_and(|notice| notice.contains("99999.0.0")),
            "UpdateCheckSnapshot::load must read from canonical_account_home even when HOME differs"
        );
        assert!(
            !snapshot.should_spawn_background_check(),
            "fresh cache in canonical_account_home must suppress background refresh"
        );
    }
}
