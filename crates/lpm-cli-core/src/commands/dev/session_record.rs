//! What one `lpm dev` launch publishes about itself for `lpm sessions`.

use lpm_common::{LocalScheme, LocalTarget, LpmError, LpmRoot};
use lpm_runner::dev_session::{
    DevLaunchDetails, DevLaunchIdentity, DevRelaunchFlags, DevServiceEndpoint, DevSessionEndpoint,
    DevSessionLaunch, DevSessionLease, NetworkExposure, PreparedDevSession, PreviewUrl,
    ReadinessEvidence, TunnelAccess, TunnelExposure,
};
use lpm_runner::script::{DevEnvironmentLoadedCallback, DevEnvironmentSummary};
use std::sync::{Arc, Mutex, PoisonError};

/// The launch's identity and the facts every record it publishes repeats.
pub(super) struct LaunchRecorder {
    identity: DevLaunchIdentity,
    /// The LPM home as the launch resolved it when it started, for all its
    /// publications; `None` when there is none to resolve.
    home: Option<LpmRoot>,
    config: Option<Arc<lpm_runner::lpm_json::LpmJsonConfig>>,
    requested_environment: Option<String>,
    relaunch_flags: Option<DevRelaunchFlags>,
    environment: Mutex<Option<DevEnvironmentSummary>>,
    worktree_root: std::sync::OnceLock<std::path::PathBuf>,
}

/// What a publication knows about the endpoint beside its address.
#[derive(Clone)]
pub(super) struct PublishedEndpoint {
    pub readiness: ReadinessEvidence,
    /// When the run saw the endpoint ready.
    pub ready_at: std::time::SystemTime,
    pub preview: Option<PreviewUrl>,
    pub proxy_hosts: Vec<String>,
    pub network: Option<NetworkExposure>,
    pub tunnel: Option<TunnelExposure>,
    pub services: Vec<DevServiceEndpoint>,
    pub no_primary: bool,
}

impl LaunchRecorder {
    #[cfg(test)]
    pub(super) fn new(
        config: Option<Arc<lpm_runner::lpm_json::LpmJsonConfig>>,
        requested_environment: Option<&str>,
    ) -> Arc<Self> {
        Self::new_with_relaunch_flags(config, requested_environment, None)
    }

    pub(super) fn new_with_relaunch_flags(
        config: Option<Arc<lpm_runner::lpm_json::LpmJsonConfig>>,
        requested_environment: Option<&str>,
        relaunch_flags: Option<DevRelaunchFlags>,
    ) -> Arc<Self> {
        Arc::new(Self {
            identity: DevLaunchIdentity::new(),
            home: LpmRoot::from_env()
                .ok()
                .map(|root| lpm_runner::dev_session::resolved_home(&root)),
            config,
            requested_environment: requested_environment.map(str::to_owned),
            relaunch_flags,
            environment: Mutex::new(None),
            worktree_root: std::sync::OnceLock::new(),
        })
    }

    /// Records what the launch's environment load found.
    pub(super) fn environment_callback(self: &Arc<Self>) -> DevEnvironmentLoadedCallback {
        let recorder = Arc::clone(self);
        Box::new(move |summary| {
            *recorder
                .environment
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(summary);
        })
    }

    /// Stages the launch's next record in the home it started in.
    pub(super) fn prepare(
        &self,
        endpoint: DevSessionEndpoint<'_>,
        mut launch: DevSessionLaunch,
    ) -> Result<PreparedDevSession, LpmError> {
        if launch.worktree_root.is_none() {
            let wt = self
                .worktree_root
                .get_or_init(|| lpm_runner::dev_session::worktree_scope_root(endpoint.project_dir));
            launch.worktree_root = Some(wt.clone());
        }
        match &self.home {
            Some(home) => PreparedDevSession::prepare_in(home, endpoint, Some(launch)),
            None => PreparedDevSession::prepare(endpoint, Some(launch)),
        }
    }

    /// Launch details for the next publication of `endpoint`.
    pub(super) fn launch(&self, endpoint: PublishedEndpoint) -> DevSessionLaunch {
        let environment = self
            .environment
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .unwrap_or_default();
        self.identity.next(DevLaunchDetails {
            readiness: endpoint.readiness,
            ready_at: Some(endpoint.ready_at),
            preview: endpoint.preview,
            proxy_hosts: endpoint.proxy_hosts,
            network: endpoint.network,
            tunnel: endpoint.tunnel,
            environment: environment
                .environment
                .or_else(|| self.requested_environment.clone()),
            task_cache: self.home.as_ref().map(|home| {
                crate::commands::remote_cache::session_task_cache_policy(
                    home,
                    self.config.as_deref(),
                    environment.personal_overrides,
                )
            }),
            script: None,
            services: endpoint.services,
            no_primary: endpoint.no_primary,
            relaunch_flags: self.relaunch_flags.clone(),
        })
    }
}

/// The browser-facing URL of `target` shown under `host`.
pub(super) fn preview_url(target: &LocalTarget, host: &str) -> PreviewUrl {
    PreviewUrl {
        scheme: target.scheme,
        host: host.to_owned(),
        port: target.port,
        base_path: target.base_path.clone(),
        address: Some(target.address),
        any_loopback_family: target.any_loopback_family,
    }
}

/// The local network access LPM serves on `port`.
pub(super) fn network_exposure(port: Option<u16>, https: bool) -> Option<NetworkExposure> {
    port.map(|port| NetworkExposure {
        scheme: if https {
            LocalScheme::Https
        } else {
            LocalScheme::Http
        },
        port,
    })
}

/// The exposure a relay-confirmed tunnel gives, without its access token.
pub(super) fn tunnel_exposure(
    session: &lpm_tunnel::TunnelSession,
    protected: bool,
) -> TunnelExposure {
    TunnelExposure {
        domain: Some(session.domain.clone()),
        access: if protected {
            TunnelAccess::Protected
        } else {
            TunnelAccess::Public
        },
    }
}

impl LaunchRecorder {
    /// Republishes `lease` with `tunnel`, `None` once the tunnel ended,
    /// unless it already carries it. A failure leaves the previous record in
    /// place, and the keeper's next refresh tries again; the session itself
    /// keeps running.
    pub(super) fn publish_tunnel(
        &self,
        lease: &mut DevSessionLease,
        tunnel: Option<&TunnelExposure>,
    ) {
        let Some(current) = lease.launch() else {
            return;
        };
        if current.tunnel.as_ref() == tunnel {
            return;
        }
        let next = self.identity.with_tunnel(current, tunnel.cloned());
        if let Err(error) = lease.republish(next) {
            tracing::warn!(%error, "could not publish the confirmed tunnel to lpm sessions");
        }
    }

    /// Republishes `lease` with an updated service endpoint list when a
    /// non-primary service restarts or binds a new port.
    pub(super) fn publish_services(
        &self,
        lease: &mut DevSessionLease,
        services: Vec<DevServiceEndpoint>,
    ) {
        let Some(current) = lease.launch() else {
            return;
        };
        if current.services == services {
            return;
        }
        let next = self.identity.with_services(current, services);
        if let Err(error) = lease.republish(next) {
            tracing::warn!(%error, "could not publish updated service endpoints to lpm sessions");
        }
    }
}

/// How often a running launch refreshes its record.
const RECORD_CHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(15);

/// Keeps the record current for as long as `owner` lives: restores it when
/// it is gone or changed, since an older CLI's discovery deletes records it
/// can't verify, and otherwise refreshes its time, so a scan from another
/// host sharing this LPM home can tell the launch still runs.
pub(super) fn keep_record<T, F>(owner: &Arc<T>, restore: F)
where
    T: Send + Sync + 'static,
    F: Fn(&T) + Send + 'static,
{
    keep_record_every(owner, RECORD_CHECK_INTERVAL, restore);
}

fn keep_record_every<T, F>(owner: &Arc<T>, interval: std::time::Duration, restore: F)
where
    T: Send + Sync + 'static,
    F: Fn(&T) + Send + 'static,
{
    let owner = Arc::downgrade(owner);
    let spawned = std::thread::Builder::new()
        .name("lpm-dev-session-keeper".to_string())
        .spawn(move || {
            loop {
                std::thread::sleep(interval);
                let Some(owner) = owner.upgrade() else {
                    return;
                };
                restore(&owner);
            }
        });
    if let Err(error) = spawned {
        tracing::debug!(%error, "could not start the dev session record keeper");
    }
}

/// Keeps a multi-service launch's record current.
pub(super) fn refresh_record(record: &Mutex<Option<DevSessionLease>>) {
    if let Some(lease) = record
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
    {
        refresh_logged(lease);
    }
}

fn refresh_logged(lease: &DevSessionLease) {
    match lease.refresh() {
        Ok(true) => tracing::debug!("restored the dev session record another CLI removed"),
        Ok(false) => {}
        Err(error) => tracing::debug!(%error, "could not restore the dev session record"),
    }
}

/// The latest tunnel the relay confirmed, which every later publication of a
/// multi-service record carries, including after a reconnect, until the
/// tunnel ends for good.
#[derive(Clone, Default)]
pub(super) struct ConfirmedTunnel(Arc<Mutex<Option<TunnelExposure>>>);

impl ConfirmedTunnel {
    pub(super) fn latest(&self) -> Option<TunnelExposure> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Records a relay confirmation and republishes the current record.
    pub(super) fn confirmed(
        &self,
        tunnel: TunnelExposure,
        recorder: &Arc<LaunchRecorder>,
        record: &Arc<Mutex<Option<DevSessionLease>>>,
    ) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(tunnel);
        let (confirmed, recorder, record) =
            (self.clone(), Arc::clone(recorder), Arc::clone(record));
        off_runtime(move || confirmed.sync(&recorder, &record));
    }

    /// Stops publishing a tunnel that ended for good, whether the run stops
    /// with it or its services keep running.
    pub(super) fn ended(
        &self,
        recorder: &Arc<LaunchRecorder>,
        record: &Arc<Mutex<Option<DevSessionLease>>>,
    ) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = None;
        let (confirmed, recorder, record) =
            (self.clone(), Arc::clone(recorder), Arc::clone(record));
        off_runtime(move || confirmed.sync(&recorder, &record));
    }

    /// Makes the current record carry the latest tunnel, or none once it
    /// ended. The tunnel is read under the record's lock, so a publication
    /// that waited for it can't put back an older tunnel than one published
    /// meanwhile.
    pub(super) fn sync(&self, recorder: &LaunchRecorder, record: &Mutex<Option<DevSessionLease>>) {
        let mut record = record.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(lease) = record.as_mut() {
            recorder.publish_tunnel(lease, self.latest().as_ref());
        }
    }
}

/// Unpublishes a tunnel when dropped, however its task ends: returned,
/// failed, panicked or cancelled.
pub(super) struct UnpublishOnEnd(Option<Box<dyn FnOnce() + Send>>);

impl UnpublishOnEnd {
    pub(super) fn new(unpublish: impl FnOnce() + Send + 'static) -> Self {
        Self(Some(Box::new(unpublish)))
    }
}

impl Drop for UnpublishOnEnd {
    fn drop(&mut self) {
        if let Some(unpublish) = self.0.take() {
            unpublish();
        }
    }
}

/// Runs record work on the blocking pool when called on the async runtime:
/// relay callbacks arrive on a runtime worker, and a restart holds the
/// record's lock across work that worker may have to drive.
fn off_runtime(work: impl FnOnce() + Send + 'static) {
    match tokio::runtime::Handle::try_current() {
        Ok(runtime) => drop(runtime.spawn_blocking(work)),
        Err(_) => work(),
    }
}

/// The single-service record, which a tunnel the relay confirms after
/// registration republishes.
pub(super) struct SingleServiceRecord {
    recorder: Arc<LaunchRecorder>,
    /// The tunnel to publish, under its own lock, so a relay callback never
    /// waits for file work on the record.
    tunnel: Mutex<Option<TunnelExposure>>,
    lease: Mutex<Option<DevSessionLease>>,
}

impl SingleServiceRecord {
    pub(super) fn new(recorder: Arc<LaunchRecorder>) -> Arc<Self> {
        Arc::new(Self {
            recorder,
            tunnel: Mutex::new(None),
            lease: Mutex::new(None),
        })
    }

    fn latest_tunnel(&self) -> Option<TunnelExposure> {
        self.tunnel
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(super) fn register(
        &self,
        endpoint: DevSessionEndpoint<'_>,
        mut published: PublishedEndpoint,
    ) -> Result<(), LpmError> {
        let mut lease = self.lease.lock().unwrap_or_else(PoisonError::into_inner);
        published.tunnel = self.latest_tunnel();
        let launch = self.recorder.launch(published);
        let next = self.recorder.prepare(endpoint, launch)?.commit()?;
        if let Some(previous) = lease.as_mut() {
            previous.suppress_recent_history();
        }
        *lease = Some(next);
        Ok(())
    }

    /// Publishes the tunnel the relay confirmed.
    pub(super) fn tunnel_connected(self: &Arc<Self>, tunnel: TunnelExposure) {
        self.set_tunnel(Some(tunnel));
    }

    /// Stops publishing a tunnel that ended for good; the run stops with it,
    /// and until the server has stopped the record must not offer it.
    pub(super) fn tunnel_ended(self: &Arc<Self>) {
        self.set_tunnel(None);
    }

    fn set_tunnel(self: &Arc<Self>, tunnel: Option<TunnelExposure>) {
        *self.tunnel.lock().unwrap_or_else(PoisonError::into_inner) = tunnel;
        let record = Arc::clone(self);
        off_runtime(move || record.publish_latest_tunnel());
    }

    /// Publishes the latest tunnel, read under the record's lock so a
    /// publication that waited for it can't put back an older one.
    fn publish_latest_tunnel(&self) {
        let mut lease = self.lease.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(lease) = lease.as_mut() {
            self.recorder
                .publish_tunnel(lease, self.latest_tunnel().as_ref());
        }
    }

    /// Keeps the record current, as [`DevSessionLease::refresh`] does, and
    /// publishes a tunnel change an earlier attempt failed to.
    pub(super) fn refresh(&self) {
        self.publish_latest_tunnel();
        if let Some(lease) = self
            .lease
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            refresh_logged(lease);
        }
    }

    /// Removes the record, recording `exit_code` into recent inactive-session history.
    pub(super) fn release_with_exit_code(&self, exit_code: Option<i32>) {
        let mut lease = self
            .lease
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(lease) = lease.as_mut() {
            lease.set_exit_code(exit_code);
        }
        drop(lease);
    }

    /// Removes the record without recording a stopped-session entry (used when
    /// startup fails before the dev session is running).
    pub(super) fn release_suppressed(&self) {
        let mut lease = self
            .lease
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(lease) = lease.as_mut() {
            lease.suppress_recent_history();
        }
        drop(lease);
    }

    /// Removes the record.
    #[cfg(test)]
    pub(super) fn release(&self) {
        self.release_with_exit_code(None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpm_runner::dev_session::RemoteTaskCachePolicy;

    fn endpoint() -> PublishedEndpoint {
        PublishedEndpoint {
            readiness: ReadinessEvidence::Listener,
            ready_at: std::time::SystemTime::now(),
            preview: Some(preview_url(
                &LocalTarget::loopback(LocalScheme::Https, 9443),
                "localhost",
            )),
            proxy_hosts: Vec::new(),
            network: None,
            tunnel: None,
            services: Vec::new(),
            no_primary: false,
        }
    }

    #[test]
    fn the_loaded_environment_and_its_personal_overrides_reach_the_launch() {
        let recorder = LaunchRecorder::new(None, Some("staging"));
        assert_eq!(
            recorder.launch(endpoint()).environment.as_deref(),
            Some("staging")
        );

        (recorder.environment_callback())(DevEnvironmentSummary {
            environment: Some("development".to_string()),
            personal_overrides: true,
        });
        let launch = recorder.launch(endpoint());

        assert_eq!(launch.environment.as_deref(), Some("development"));
        assert_eq!(launch.generation, 2);
        assert!(!launch.task_cache.unwrap().cacheable_tasks);
    }

    #[test]
    fn personal_overrides_make_a_configured_remote_cache_local_only() {
        let config: lpm_runner::lpm_json::LpmJsonConfig =
            serde_json::from_value(serde_json::json!({
                "remoteCache": { "enabled": true },
                "tasks": { "build": { "cache": true, "outputs": ["dist/**"] } }
            }))
            .unwrap();
        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_REMOTE_CACHE", None),
            ("LPM_REMOTE_CACHE_PROVIDER", None),
            ("LPM_REMOTE_CACHE_READ_ONLY", None),
        ]);
        let recorder = LaunchRecorder::new(Some(Arc::new(config)), None);
        (recorder.environment_callback())(DevEnvironmentSummary {
            environment: None,
            personal_overrides: true,
        });

        let policy = recorder.launch(endpoint()).task_cache.unwrap();

        assert!(policy.cacheable_tasks);
        assert_eq!(
            policy.remote,
            RemoteTaskCachePolicy::LocalOnly {
                provider: "lpm".to_string()
            }
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_tunnel_change_that_failed_to_publish_is_published_by_the_next_refresh() {
        use std::os::unix::fs::PermissionsExt as _;

        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("lpm");
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let _env = crate::test_env::ScopedEnv::set([("LPM_HOME", home.clone().into_os_string())]);
        let record = SingleServiceRecord::new(LaunchRecorder::new(None, None));
        record
            .register(
                DevSessionEndpoint {
                    project_dir: &project,
                    target: LocalTarget::loopback(LocalScheme::Http, 5173),
                    owner_pid: None,
                    owner_identity: None,
                    service: None,
                    https_active: false,
                },
                endpoint(),
            )
            .unwrap();
        let sessions = home.join("dev-sessions");
        let tunnel = TunnelExposure {
            domain: Some("demo.lpm.fyi".to_string()),
            access: TunnelAccess::Protected,
        };
        let published_tunnel = || {
            let entry = std::fs::read_dir(&sessions)
                .unwrap()
                .filter_map(Result::ok)
                .find(|entry| entry.file_name().to_string_lossy().ends_with(".json"))
                .unwrap();
            let record: serde_json::Value =
                serde_json::from_slice(&std::fs::read(entry.path()).unwrap()).unwrap();
            record["launch"]["tunnel"]["domain"]
                .as_str()
                .map(str::to_owned)
        };

        std::fs::set_permissions(&sessions, std::fs::Permissions::from_mode(0o500)).unwrap();
        record.tunnel_connected(tunnel);
        std::fs::set_permissions(&sessions, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(published_tunnel(), None);

        record.refresh();
        assert_eq!(
            published_tunnel().as_deref(),
            Some("demo.lpm.fyi"),
            "the tunnel stayed unpublished without another relay confirmation"
        );

        record.tunnel_ended();
        assert_eq!(
            published_tunnel(),
            None,
            "a tunnel that ended for good was still published"
        );
        record.release();
    }

    #[cfg(unix)]
    #[test]
    fn a_restart_publishes_into_the_home_the_launch_started_in() {
        let temp = tempfile::tempdir().unwrap();
        let (first, second) = (temp.path().join("first"), temp.path().join("second"));
        std::fs::create_dir_all(&first).unwrap();
        std::fs::create_dir_all(&second).unwrap();
        let link = temp.path().join("lpm");
        std::os::unix::fs::symlink(&first, &link).unwrap();
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let _env = crate::test_env::ScopedEnv::set([("LPM_HOME", link.clone().into_os_string())]);
        let record = SingleServiceRecord::new(LaunchRecorder::new(None, None));
        let register = |port| {
            record
                .register(
                    DevSessionEndpoint {
                        project_dir: &project,
                        target: LocalTarget::loopback(LocalScheme::Http, port),
                        owner_pid: None,
                        owner_identity: None,
                        service: None,
                        https_active: false,
                    },
                    endpoint(),
                )
                .unwrap();
        };
        register(5173);

        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&second, &link).unwrap();
        register(5174);

        assert!(
            !second.join("dev-sessions").exists(),
            "the restart published into the home the link names now"
        );
        let published: Vec<_> = std::fs::read_dir(first.join("dev-sessions"))
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".json"))
            .collect();
        assert_eq!(published.len(), 1);
        record.release();
    }

    #[test]
    fn the_keeper_restores_a_record_another_cli_deleted_until_the_launch_ends() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("lpm");
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let _env = crate::test_env::ScopedEnv::set([("LPM_HOME", home.clone().into_os_string())]);
        let record = SingleServiceRecord::new(LaunchRecorder::new(None, None));
        record
            .register(
                DevSessionEndpoint {
                    project_dir: &project,
                    target: LocalTarget::loopback(LocalScheme::Http, 5173),
                    owner_pid: None,
                    owner_identity: None,
                    service: None,
                    https_active: false,
                },
                endpoint(),
            )
            .unwrap();
        let published = std::fs::read_dir(home.join("dev-sessions"))
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .find(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "json")
            })
            .unwrap();
        keep_record_every(
            &record,
            std::time::Duration::from_millis(10),
            SingleServiceRecord::refresh,
        );

        std::fs::remove_file(&published).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !published.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            published.exists(),
            "the keeper did not restore the deleted record"
        );

        record.release();
        assert!(!published.exists());
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(
            !published.exists(),
            "the keeper recreated a released record"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tunnel_changes_queued_behind_the_record_lock_publish_the_latest() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("lpm");
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let _env = crate::test_env::ScopedEnv::set([("LPM_HOME", home.into_os_string())]);
        let record = SingleServiceRecord::new(LaunchRecorder::new(None, None));
        record
            .register(
                DevSessionEndpoint {
                    project_dir: &project,
                    target: LocalTarget::loopback(LocalScheme::Http, 5173),
                    owner_pid: None,
                    owner_identity: None,
                    service: None,
                    https_active: false,
                },
                endpoint(),
            )
            .unwrap();
        let tunnel = |domain: &str| TunnelExposure {
            domain: Some(domain.to_string()),
            access: TunnelAccess::Protected,
        };

        {
            let _held = record.lease.lock().unwrap();
            for domain in ["first.lpm.fyi", "second.lpm.fyi", "third.lpm.fyi"] {
                record.tunnel_connected(tunnel(domain));
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let published = || {
            record
                .lease
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|lease| lease.launch())
                .and_then(|launch| launch.tunnel.clone())
                .and_then(|tunnel| tunnel.domain)
        };
        while published().as_deref() != Some("third.lpm.fyi")
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));

        assert_eq!(
            published().as_deref(),
            Some("third.lpm.fyi"),
            "an older tunnel was published after the latest"
        );
        record.release();
    }

    #[test]
    fn a_multi_service_record_stops_carrying_a_tunnel_that_ended_for_good() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("lpm");
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let _env = crate::test_env::ScopedEnv::set([("LPM_HOME", home.into_os_string())]);
        let recorder = Arc::new(LaunchRecorder::new(None, None));
        let record = Arc::new(Mutex::new(Some(
            DevSessionLease::register(
                DevSessionEndpoint {
                    project_dir: &project,
                    target: LocalTarget::loopback(LocalScheme::Http, 5173),
                    owner_pid: None,
                    owner_identity: None,
                    service: None,
                    https_active: false,
                },
                Some(recorder.launch(endpoint())),
            )
            .unwrap(),
        )));
        let published_tunnel = || {
            record
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|lease| lease.launch())
                .and_then(|launch| launch.tunnel.clone())
        };
        let confirmed = ConfirmedTunnel::default();
        confirmed.confirmed(
            TunnelExposure {
                domain: Some("demo.lpm.fyi".to_string()),
                access: TunnelAccess::Protected,
            },
            &recorder,
            &record,
        );
        assert!(published_tunnel().is_some());

        confirmed.ended(&recorder, &record);

        assert_eq!(
            published_tunnel(),
            None,
            "the record kept a tunnel that ended for good"
        );
        assert_eq!(confirmed.latest(), None);
    }

    #[test]
    fn a_tunnel_task_that_panics_still_unpublishes_its_tunnel() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("lpm");
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let _env = crate::test_env::ScopedEnv::set([("LPM_HOME", home.into_os_string())]);
        let record = SingleServiceRecord::new(LaunchRecorder::new(None, None));
        record
            .register(
                DevSessionEndpoint {
                    project_dir: &project,
                    target: LocalTarget::loopback(LocalScheme::Http, 5173),
                    owner_pid: None,
                    owner_identity: None,
                    service: None,
                    https_active: false,
                },
                endpoint(),
            )
            .unwrap();
        record.tunnel_connected(TunnelExposure {
            domain: Some("demo.lpm.fyi".to_string()),
            access: TunnelAccess::Public,
        });
        let published = || {
            record
                .lease
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|lease| lease.launch())
                .and_then(|launch| launch.tunnel.clone())
        };
        assert!(published().is_some());

        let ended = Arc::clone(&record);
        let task = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _unpublish = UnpublishOnEnd::new(move || ended.tunnel_ended());
            panic!("tunnel task failed");
        }));

        assert!(task.is_err());
        assert_eq!(published(), None, "a panicked tunnel stayed published");
        record.release();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_relay_confirmation_never_waits_on_the_runtime_for_the_record_lock() {
        let record = Arc::new(Mutex::new(None::<DevSessionLease>));
        let recorder = Arc::new(LaunchRecorder::new(None, None));
        let (locked, held) = std::sync::mpsc::channel();
        let holder = {
            let record = Arc::clone(&record);
            std::thread::spawn(move || {
                let _guard = record.lock().unwrap();
                locked.send(()).unwrap();
                std::thread::sleep(std::time::Duration::from_secs(2));
            })
        };
        held.recv().unwrap();

        let started = std::time::Instant::now();
        ConfirmedTunnel::default().confirmed(
            TunnelExposure {
                domain: Some("demo.lpm.fyi".to_string()),
                access: TunnelAccess::Protected,
            },
            &recorder,
            &record,
        );

        assert!(
            started.elapsed() < std::time::Duration::from_millis(500),
            "the runtime thread waited {:?} for the record lock",
            started.elapsed()
        );
        holder.join().unwrap();
    }

    #[test]
    fn a_tunnel_exposure_never_carries_the_access_token() {
        let session = lpm_tunnel::TunnelSession {
            tunnel_url: "https://demo.lpm.fyi".to_string(),
            domain: "demo.lpm.fyi".to_string(),
            session_id: "relay-session".to_string(),
            local_port: 5173,
            plan: None,
            base_domain: None,
            domain_kind: None,
            limits: None,
        };

        let exposure = tunnel_exposure(&session, true);
        let serialized = serde_json::to_string(&exposure).unwrap();

        assert_eq!(exposure.access, TunnelAccess::Protected);
        assert_eq!(
            serialized,
            r#"{"domain":"demo.lpm.fyi","access":"protected"}"#
        );
    }
}
