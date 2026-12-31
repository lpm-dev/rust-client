//! The Socket.dev firewall: before a command downloads npm packages, it asks
//! Socket.dev what the organization's security policy does about each
//! version, stops on any alert the policy acts on with `error`, and warns on
//! those it acts on with `warn`. When Socket.dev can't answer, or has no
//! verdict for a version yet, the command goes on and says which packages
//! went unchecked.
//!
//! Every request spends the organization's API quota, so a command asks as
//! rarely as it can: the answers it holds are shared by every check it runs,
//! such as a workspace's importers, whose uncached versions go out together
//! in the next request; at most 1024 versions go in one request; and answers
//! stay in a private cache for an hour, with a quota refusal kept too, so the
//! commands after it don't ask again until it passes.

use super::InstallPackage;
use crate::install_ui;
use crate::output;
use crate::socket_dev::{AlertAction, Answer, Endpoint, Row};
use lpm_cli_config::GlobalConfig;
use lpm_common::LpmError;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// The longest one request may wait for Socket.dev before the command goes
/// on without its answers.
const ROUND_DEADLINE: Duration = Duration::from_secs(20);
const VERDICT_TTL_MS: u64 = 60 * 60 * 1000;
/// How long LPM waits to ask again about a version Socket.dev has no
/// verdict for yet.
const NO_VERDICT_TTL_MS: u64 = 15 * 60 * 1000;
/// How long a version Socket.dev couldn't be asked about stays unasked, so
/// one command asks once, and a longer-lived process asks again later.
const UNANSWERED_TTL_MS: u64 = 60 * 1000;
const DEFAULT_QUOTA_WAIT_MS: u64 = 15 * 60 * 1000;
const MIN_QUOTA_WAIT_MS: u64 = 60 * 1000;
const MAX_QUOTA_WAIT_MS: u64 = 24 * 60 * 60 * 1000;
const MAX_CACHE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_CACHE_ENTRIES: usize = 50_000;
const CACHE_SUBDIR: &str = "socket-dev-verdicts";
const CACHE_VERSION: u8 = 2;
/// The most warned versions a command lists; `--json` reports every one.
const MAX_LISTED_WARNINGS: usize = 20;
const MISSING_TOKEN_WARNING: &str = "Socket.dev Firewall is on, but no Socket.dev token is set; packages aren't checked (run `lpm login --socket`)";
const NO_VERDICT_YET: &str = "Socket.dev has no verdict for them yet";
const UNREADABLE_ANSWER: &str =
    "the system clock moved back while Socket.dev answered, so its answers couldn't be used";
/// The alerts that say Socket.dev has no verdict for a version yet: it is
/// still being scanned, or Socket.dev has no record of it.
const PENDING_ALERTS: [&str; 2] = ["pendingScan", "notFound"];

/// Whether a command checks packages with Socket.dev, and the API and token
/// it asks with, resolved once for the command.
#[derive(Clone, Debug)]
pub enum SocketFirewall {
    Off,
    /// On, but with no Socket.dev token to ask with: nothing is asked, and
    /// the command says so.
    MissingToken,
    /// On with a token LPM can't send, such as one an unusable
    /// `LPM_SOCKET_API_URL` override rules out: nothing is asked, and the
    /// command says why.
    Unusable(Arc<str>),
    Active(Arc<Endpoint>),
}

impl SocketFirewall {
    /// Read-only resolution of the firewall state when no interactive unlock
    /// or approval prompt is required. Returns `Ok(None)` whenever disabling
    /// an approved firewall would require user authorization.
    pub fn peek_without_approval(
        effective: &crate::security_approval::EffectiveAuthorizedPosture,
        global: &GlobalConfig,
    ) -> Result<Option<Self>, LpmError> {
        let request = crate::socket_config::firewall_request(global)?;
        let approved = effective.posture.socket_firewall();
        let enabled = match request.source {
            lpm_cli_config::socket_config::FirewallRequestSource::Default => approved,
            _ if request.enabled || !approved => request.enabled,
            _ => return Ok(None),
        };
        if !enabled {
            return Ok(Some(Self::Off));
        }
        Ok(Some(Self::from_scope()))
    }

    /// The firewall a command in `project_dir` runs with, after checking that
    /// turning it off there is approved.
    pub fn resolve(
        global: &GlobalConfig,
        project_dir: &Path,
        json_output: bool,
    ) -> Result<Self, LpmError> {
        if !Self::authorize(global, project_dir, json_output)? {
            return Ok(Self::Off);
        }
        Ok(Self::from_scope())
    }

    /// Resolves the active firewall endpoint from the current [`SocketScope`]
    /// after the caller has already authorized that the firewall is enabled.
    pub fn resolve_when_authorized() -> Self {
        Self::from_scope()
    }

    fn from_scope() -> Self {
        match SocketScope::resolve() {
            None => Self::MissingToken,
            Some(Ok(endpoint)) => Self::Active(endpoint),
            Some(Err(reason)) => Self::Unusable(reason),
        }
    }

    /// Whether the firewall is on for a command in `project_dir`, after
    /// checking that turning it off there is approved; an install with
    /// nothing to download checks only this.
    pub fn authorize_with_effective(
        effective: &crate::security_approval::EffectiveAuthorizedPosture,
        global: &GlobalConfig,
        project_dir: &Path,
        json_output: bool,
    ) -> Result<bool, LpmError> {
        crate::security_approval::resolve_runtime_socket_firewall_with_effective(
            effective,
            project_dir,
            json_output,
            crate::socket_config::firewall_request(global)?,
        )
    }

    pub fn authorize(
        global: &GlobalConfig,
        project_dir: &Path,
        json_output: bool,
    ) -> Result<bool, LpmError> {
        crate::security_approval::resolve_runtime_socket_firewall(
            project_dir,
            json_output,
            crate::socket_config::firewall_request(global)?,
        )
    }

    /// What an install cached under this firewall depends on: whether it
    /// asked Socket.dev, and with which API and token, by a digest that names
    /// neither.
    pub fn receipt_identity(&self) -> String {
        match self {
            Self::Off => "off".to_string(),
            Self::MissingToken => "missing-token".to_string(),
            Self::Unusable(_) => "unusable".to_string(),
            Self::Active(endpoint) => format!("active:{}", endpoint.fingerprint("receipt-v1")),
        }
    }

    /// Whether the firewall asks Socket.dev about the command's packages.
    #[inline]
    pub fn is_active(&self) -> bool {
        matches!(self, Self::Active(_))
    }

    #[inline]
    pub fn is_on(&self) -> bool {
        !matches!(self, Self::Off)
    }

    /// Says, once a command is about to install packages, what keeps the
    /// firewall from asking, or which API it asks instead of Socket.dev's.
    pub fn announce(&self, json_output: bool) {
        if json_output {
            return;
        }
        match self {
            Self::Off => {}
            Self::MissingToken => output::warn(MISSING_TOKEN_WARNING),
            Self::Unusable(reason) => output::warn(&format!(
                "Socket.dev Firewall is on, but LPM can't ask Socket.dev: {}; packages aren't checked",
                lpm_common::sanitize_terminal_inline(reason)
            )),
            Self::Active(endpoint) => {
                if let Some(origin) = endpoint.override_origin() {
                    output::warn(&format!(
                        "Socket.dev Firewall asks {} instead of Socket.dev ({})",
                        lpm_common::sanitize_terminal_inline(&origin),
                        crate::socket_dev::API_OVERRIDE_VARIABLE,
                    ));
                }
            }
        }
    }
}

/// What the Socket.dev checks of one command share, such as a recursive
/// workspace install's members: the API and token, resolved once so the
/// token is read from the credential store once, and whether a check left
/// versions unchecked.
#[derive(Default)]
pub struct SocketScope {
    endpoint: OnceLock<ResolvedEndpoint>,
    left_unchecked: std::sync::atomic::AtomicBool,
}

type ResolvedEndpoint = Option<Result<Arc<Endpoint>, Arc<str>>>;

tokio::task_local! {
    static SOCKET_SCOPE: Arc<SocketScope>;
}

std::thread_local! {
    static SYNC_SOCKET_SCOPE: std::cell::RefCell<Option<Arc<SocketScope>>> =
        const { std::cell::RefCell::new(None) };
}

impl SocketScope {
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    /// Runs `f` synchronously with `scope` shared on the current thread so
    /// pre-runtime peeks, authorization, and an async fallback share a single
    /// Socket.dev credential lookup.
    pub fn run_sync<R>(scope: &Arc<Self>, f: impl FnOnce() -> R) -> R {
        struct Guard(Option<Arc<SocketScope>>);
        impl Drop for Guard {
            fn drop(&mut self) {
                SYNC_SOCKET_SCOPE.with(|cell| {
                    *cell.borrow_mut() = self.0.take();
                });
            }
        }
        let previous = SYNC_SOCKET_SCOPE.with(|cell| cell.borrow_mut().replace(Arc::clone(scope)));
        let _guard = Guard(previous);
        f()
    }

    /// Runs `future` with `scope` shared by every check in it.
    pub async fn run<F: std::future::Future>(scope: Arc<Self>, future: F) -> F::Output {
        SOCKET_SCOPE.scope(scope, future).await
    }

    fn get_or_init_endpoint(&self) -> ResolvedEndpoint {
        self.endpoint.get_or_init(Self::resolve_uncached).clone()
    }

    fn resolve_uncached() -> ResolvedEndpoint {
        Endpoint::resolve_if_token().map(|endpoint| {
            endpoint
                .map(Arc::new)
                .map_err(|failure| failure.reason.into())
        })
    }

    /// The endpoint for the current command: the scope's when one is set,
    /// resolved now otherwise.
    fn resolve() -> ResolvedEndpoint {
        if let Ok(resolved) = SOCKET_SCOPE.try_with(|scope| scope.get_or_init_endpoint()) {
            return resolved;
        }
        let sync_scope = SYNC_SOCKET_SCOPE.with(|cell| cell.borrow().clone());
        if let Some(scope) = sync_scope {
            return scope.get_or_init_endpoint();
        }
        Self::resolve_uncached()
    }

    fn note_unchecked() {
        let _ = SOCKET_SCOPE.try_with(|scope| {
            scope
                .left_unchecked
                .store(true, std::sync::atomic::Ordering::Relaxed);
        });
    }

    /// Whether a check in the current scope left versions unchecked since
    /// this was last asked, so what it installed isn't kept for reuse as if
    /// it had been checked.
    pub fn take_left_unchecked() -> bool {
        SOCKET_SCOPE
            .try_with(|scope| {
                scope
                    .left_unchecked
                    .swap(false, std::sync::atomic::Ordering::Relaxed)
            })
            .unwrap_or(false)
    }
}

/// The npm releases among `packages` that Socket.dev can answer for, each
/// once, in order: public npm versions for this platform, and those that
/// tarball URLs on the public npm registry name.
pub(super) fn socket_packages(
    packages: &[InstallPackage],
    route_table: &lpm_registry::RouteTable,
    client: &lpm_registry::RegistryClient,
) -> Result<Vec<(String, String)>, LpmError> {
    let mut seen = HashSet::with_capacity(packages.len());
    let mut selected = Vec::with_capacity(packages.len());
    for package in packages {
        if let Some((name, version)) = socket_release(package, route_table, client)?
            && seen.insert(entry_key(&name, &version))
        {
            selected.push((name, version));
        }
    }
    Ok(selected)
}

/// Whether the Socket.dev firewall has any of `packages` to check.
pub(super) fn checks_any(
    packages: &[InstallPackage],
    route_table: &lpm_registry::RouteTable,
    client: &lpm_registry::RegistryClient,
) -> bool {
    packages
        .iter()
        .any(|package| !matches!(socket_release(package, route_table, client), Ok(None)))
}

fn socket_release(
    package: &InstallPackage,
    route_table: &lpm_registry::RouteTable,
    client: &lpm_registry::RegistryClient,
) -> Result<Option<(String, String)>, LpmError> {
    if let Ok(lpm_lockfile::Source::Tarball { url }) = package.source_kind() {
        return crate::npm_public_source::tarball_url_release(&package.name, &url);
    }
    Ok(super::firewall::npm_firewall_package(
        package,
        route_table,
        client,
        super::firewall::NpmFirewallLookupMode::PackageOnly,
    )
    .map(|release| (release.name, release.version)))
}

/// What the Socket.dev firewall found, before resolution, about the npm
/// versions a manifest's tarball URLs name; the install's own check counts it
/// in and doesn't ask about them again.
#[derive(Debug)]
pub struct SocketPrecheck {
    verdicts: SocketVerdicts,
    covered: HashSet<String>,
}

/// Checks the public npm versions among `dependencies`, each a dependency
/// name and its tarball URL, before they download: a block stops the command
/// here, and anything else is reported with the install's own check.
pub(super) async fn precheck_tarball_urls<'a>(
    firewall: &SocketFirewall,
    dependencies: impl IntoIterator<Item = (&'a str, &'a str)>,
    json_output: bool,
) -> Result<Option<SocketPrecheck>, LpmError> {
    if !firewall.is_active() {
        return Ok(None);
    }
    let mut covered = HashSet::new();
    let mut releases = Vec::new();
    for (dependency, url) in dependencies {
        if let Some((name, version)) =
            crate::npm_public_source::tarball_url_release(dependency, url)?
            && covered.insert(entry_key(&name, &version))
        {
            releases.push((name, version));
        }
    }
    if releases.is_empty() {
        return Ok(None);
    }
    let verdicts = check(firewall.clone(), releases, false).await;
    let verdicts = if verdicts.blocked.is_empty() {
        verdicts
    } else {
        firewall.announce(json_output);
        verdicts.report(json_output)?
    };
    Ok(Some(SocketPrecheck { verdicts, covered }))
}

/// The Socket.dev firewall for a command that downloads packages itself, as
/// `lpm download`, `lpm fetch` and a source `lpm add` do.
pub struct SocketMaterialization {
    firewall: SocketFirewall,
    packages: Vec<(String, String)>,
}

impl SocketMaterialization {
    /// The firewall for downloading `packages` in `project_dir`; the same
    /// public npm versions the LPM Firewall checks there.
    pub fn prepare(
        project_dir: &Path,
        packages: &[super::firewall::NpmFirewallMaterializationPackage],
        json_output: bool,
    ) -> Result<Self, LpmError> {
        let global = GlobalConfig::load_checked()?;
        let firewall = SocketFirewall::resolve(&global, project_dir, json_output)?;
        let mut seen = HashSet::with_capacity(packages.len());
        let packages = packages
            .iter()
            .map(super::firewall::NpmFirewallMaterializationPackage::release)
            .filter(|(name, version)| seen.insert(entry_key(name, version)))
            .collect();
        Ok(Self { firewall, packages })
    }

    /// Adds the npm versions that tarball URLs on the public npm registry
    /// among `downloads`, each a package name and its tarball URL, name.
    pub fn add_tarball_urls<'a>(
        &mut self,
        downloads: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<(), LpmError> {
        let mut downloads = downloads.into_iter().peekable();
        if !self.firewall.is_active() || downloads.peek().is_none() {
            return Ok(());
        }
        let mut seen: HashSet<String> = self
            .packages
            .iter()
            .map(|(name, version)| entry_key(name, version))
            .collect();
        for (package, url) in downloads {
            if let Some((name, version)) =
                crate::npm_public_source::tarball_url_release(package, url)?
                && seen.insert(entry_key(&name, &version))
            {
                self.packages.push((name, version));
            }
        }
        Ok(())
    }

    #[inline]
    pub fn is_active(&self) -> bool {
        self.firewall.is_active() && !self.packages.is_empty()
    }

    /// What Socket.dev says about the packages, before they download; it is
    /// reported with [`MaterializationVerdicts::report`] once the LPM
    /// Firewall's check has been, so the two never interleave.
    pub fn verdicts(self) -> lpm_common::BoxFuture<'static, MaterializationVerdicts> {
        Box::pin(async move {
            if self.packages.is_empty() {
                return MaterializationVerdicts(None);
            }
            let verdicts = check(self.firewall.clone(), self.packages, false).await;
            MaterializationVerdicts(Some((self.firewall, verdicts)))
        })
    }
}

/// What the Socket.dev firewall found for a materialization: nothing when the
/// command downloads no package it checks.
pub struct MaterializationVerdicts(Option<(SocketFirewall, SocketVerdicts)>);

impl MaterializationVerdicts {
    /// Reports the check: a block ends the command, and a firewall that is
    /// on reports what it found in `--json`.
    pub fn report(self, json_output: bool) -> Result<Option<serde_json::Value>, LpmError> {
        let Some((firewall, verdicts)) = self.0 else {
            return Ok(None);
        };
        firewall.announce(json_output);
        let verdicts = verdicts.report(json_output)?;
        Ok(firewall.is_on().then(|| verdicts.to_json()))
    }
}

/// A version the organization's policy acts on, with the alert types.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Flagged {
    name: String,
    version: String,
    alerts: Vec<String>,
}

impl Flagged {
    fn coordinate(&self) -> String {
        format!("{}@{}", self.name, self.version)
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "name": self.name,
            "version": self.version,
            "alerts": self.alerts,
        })
    }
}

/// What the Socket.dev firewall found for one command.
#[derive(Debug)]
pub struct SocketVerdicts {
    on: bool,
    token_set: bool,
    /// The API asked instead of Socket.dev's, when `LPM_SOCKET_API_URL`
    /// names one.
    api_override: Option<String>,
    checked_count: usize,
    cache_hit_count: usize,
    request_count: usize,
    warned: Vec<Flagged>,
    blocked: Vec<Flagged>,
    unchecked_count: usize,
    unchecked_reason: Option<String>,
    elapsed_ms: u64,
}

impl SocketVerdicts {
    fn new(firewall: &SocketFirewall) -> Self {
        Self {
            on: firewall.is_on(),
            token_set: matches!(
                firewall,
                SocketFirewall::Active(_) | SocketFirewall::Unusable(_)
            ),
            api_override: match firewall {
                SocketFirewall::Active(endpoint) => endpoint.override_origin(),
                _ => None,
            },
            checked_count: 0,
            cache_hit_count: 0,
            request_count: 0,
            warned: Vec::new(),
            blocked: Vec::new(),
            unchecked_count: 0,
            unchecked_reason: None,
            elapsed_ms: 0,
        }
    }

    /// What a command that checks nothing reports.
    pub fn skipped(firewall: &SocketFirewall) -> Self {
        Self::new(firewall)
    }

    /// [`Self::apply`] for an answer the check didn't ask for, held from the
    /// cache or another check's request.
    fn apply_held(&mut self, name: &str, version: &str, verdict: &CachedVerdict) {
        if !verdict.no_verdict {
            self.cache_hit_count += 1;
        }
        self.apply(name, version, verdict);
    }

    fn apply(&mut self, name: &str, version: &str, verdict: &CachedVerdict) {
        if verdict.no_verdict {
            self.leave_unchecked(1, NO_VERDICT_YET);
            return;
        }
        let flagged = |alerts: &[String]| Flagged {
            name: name.to_string(),
            version: version.to_string(),
            alerts: alerts.to_vec(),
        };
        if !verdict.block.is_empty() {
            self.blocked.push(flagged(&verdict.block));
        } else if !verdict.warn.is_empty() {
            self.warned.push(flagged(&verdict.warn));
        }
    }

    /// Counts `count` versions left unchecked; the first reason given is the
    /// one reported.
    fn leave_unchecked(&mut self, count: usize, reason: &str) {
        if count == 0 {
            return;
        }
        self.unchecked_count += count;
        if self.unchecked_reason.is_none() {
            self.unchecked_reason = Some(reason.to_string());
        }
    }

    /// Adds what a later check of other versions found.
    fn absorb(&mut self, other: Self) {
        self.checked_count += other.checked_count;
        self.cache_hit_count += other.cache_hit_count;
        self.request_count += other.request_count;
        self.warned.extend(other.warned);
        self.blocked.extend(other.blocked);
        if let Some(reason) = other.unchecked_reason {
            self.leave_unchecked(other.unchecked_count, &reason);
        }
        self.elapsed_ms += other.elapsed_ms;
    }

    /// Reports what the check found: the packages it couldn't check and
    /// those the policy warns about, then the blocked ones as the error that
    /// stops the command.
    pub fn report(self, json_output: bool) -> Result<Self, LpmError> {
        if self.unchecked_count > 0 {
            SocketScope::note_unchecked();
        }
        if !json_output {
            if let Some(reason) = &self.unchecked_reason {
                output::warn(&format!(
                    "Socket.dev Firewall couldn't check {} {}: {}; installing without its verdicts",
                    self.unchecked_count,
                    install_ui::packages_word(self.unchecked_count),
                    lpm_common::sanitize_terminal_inline(reason),
                ));
            }
            if !self.warned.is_empty() {
                output::warn(&format!(
                    "Socket.dev warns about {} {}:",
                    self.warned.len(),
                    install_ui::packages_word(self.warned.len()),
                ));
                for flagged in self.warned.iter().take(MAX_LISTED_WARNINGS) {
                    install_ui::detail_line(install_ui::terminal_line!(
                        "  {} {} - {}",
                        install_ui::yellow("›"),
                        install_ui::yellow(&flagged.coordinate()),
                        install_ui::field(&flagged.alerts.join(", ")),
                    ));
                }
                if self.warned.len() > MAX_LISTED_WARNINGS {
                    install_ui::detail_line(install_ui::terminal_line!(
                        "  {}",
                        install_ui::dim(&format!(
                            "and {} more; `--json` lists every one",
                            self.warned.len() - MAX_LISTED_WARNINGS
                        )),
                    ));
                }
            }
        }
        if self.blocked.is_empty() {
            return Ok(self);
        }
        Err(LpmError::SocketFirewallBlocked(Box::new(
            lpm_common::SocketFirewallBlockedErrorContext {
                packages: self
                    .blocked
                    .into_iter()
                    .map(|flagged| lpm_common::SocketFirewallBlockedPackage {
                        name: flagged.name,
                        version: flagged.version,
                        alerts: flagged.alerts,
                    })
                    .collect(),
            },
        )))
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "enabled": self.on,
            "token_set": self.token_set,
            "api_override": self.api_override,
            "checked_count": self.checked_count,
            "cache_hit_count": self.cache_hit_count,
            "request_count": self.request_count,
            "warn_count": self.warned.len(),
            "block_count": self.blocked.len(),
            "unchecked_count": self.unchecked_count,
            "unchecked_reason": self.unchecked_reason,
            "warned": self.warned.iter().map(Flagged::to_json).collect::<Vec<_>>(),
        })
    }

    #[inline]
    pub fn elapsed_ms(&self) -> u64 {
        self.elapsed_ms
    }
}

/// A check running alongside the rest of the command; dropping it stops the
/// check and any request it is waiting on.
pub struct SocketCheck {
    firewall: SocketFirewall,
    package_count: usize,
    handle: Option<tokio_util::task::AbortOnDropHandle<SocketVerdicts>>,
}

impl SocketCheck {
    /// What the check found, once it settles.
    pub fn settle(mut self) -> lpm_common::BoxFuture<'static, SocketVerdicts> {
        Box::pin(async move {
            let Some(handle) = self.handle.take() else {
                return SocketVerdicts::skipped(&self.firewall);
            };
            handle.await.unwrap_or_else(|error| {
                let mut verdicts = SocketVerdicts::new(&self.firewall);
                verdicts.leave_unchecked(
                    self.package_count,
                    &format!("the Socket.dev check stopped: {error}"),
                );
                verdicts
            })
        })
    }
}

/// Starts [`check`] on a task of its own, so it runs while the command does
/// other work; a firewall that isn't active starts nothing.
pub fn spawn_check(
    firewall: SocketFirewall,
    packages: Vec<(String, String)>,
    offline: bool,
) -> SocketCheck {
    let package_count = packages.len();
    let handle = (firewall.is_active() && package_count > 0).then(|| {
        tokio_util::task::AbortOnDropHandle::new(tokio::spawn(check(
            firewall.clone(),
            packages,
            offline,
        )))
    });
    SocketCheck {
        firewall,
        package_count,
        handle,
    }
}

/// Asks Socket.dev about `packages`, npm names and versions, with what this
/// command and the cache already hold; `offline` asks nothing.
pub fn check(
    firewall: SocketFirewall,
    packages: Vec<(String, String)>,
    offline: bool,
) -> lpm_common::BoxFuture<'static, SocketVerdicts> {
    Box::pin(async move {
        let mut verdicts = SocketVerdicts::new(&firewall);
        let SocketFirewall::Active(endpoint) = firewall else {
            return verdicts;
        };
        if packages.is_empty() {
            return verdicts;
        }
        let started = Instant::now();
        let ledger = Ledger::for_endpoint(&endpoint).await;
        ledger
            .settle(&endpoint, &packages, offline, &mut verdicts)
            .await
            .finish()
            .await;
        verdicts.elapsed_ms = elapsed_ms(started);
        verdicts
    })
}

/// The cache writes a check started. The check waits for them before it
/// reports, so what Socket.dev answered is kept even when the command then
/// fails, but only after it has let the answered versions go on to download.
#[must_use]
#[derive(Default)]
struct CacheWrites(Vec<tokio::task::JoinHandle<()>>);

impl CacheWrites {
    async fn finish(self) {
        for write in self.0 {
            let _ = write.await;
        }
    }
}

/// The ledger for one API and token, loaded once.
type LedgerCell = Arc<tokio::sync::OnceCell<Arc<Ledger>>>;

/// What this process holds from Socket.dev for one API and token, shared by
/// every check the command runs.
struct Ledger {
    state: Mutex<LedgerState>,
    /// Held while a request is out, so concurrent checks queue their
    /// versions for the next request instead of each sending their own.
    asking: tokio::sync::Mutex<()>,
    cache: Option<VerdictCache>,
}

#[derive(Default)]
struct LedgerState {
    verdicts: HashMap<String, CachedVerdict>,
    /// Versions Socket.dev couldn't be asked about, why, and when.
    unanswered: HashMap<String, (Arc<str>, u64)>,
    /// Versions waiting for the next request.
    pending: Vec<(String, String)>,
    queued: HashSet<String>,
    quota_wait_until_ms: Option<u64>,
}

impl Ledger {
    /// The ledger for `endpoint`, loading what the cache holds the first
    /// time; checks that start together wait for that one load.
    async fn for_endpoint(endpoint: &Endpoint) -> Arc<Self> {
        static LEDGERS: OnceLock<Mutex<HashMap<String, LedgerCell>>> = OnceLock::new();
        let key = endpoint.fingerprint("verdicts-v2");
        let cell = Arc::clone(
            lock(LEDGERS.get_or_init(Mutex::default))
                .entry(key.clone())
                .or_default(),
        );
        Arc::clone(cell.get_or_init(|| Self::load(key)).await)
    }

    async fn load(key: String) -> Arc<Self> {
        let cache = VerdictCache::open(&key);
        let loaded = match cache.clone() {
            Some(cache) => tokio::task::spawn_blocking(move || cache.read(now_ms()))
                .await
                .unwrap_or_default(),
            None => CacheFile::default(),
        };
        Arc::new(Self {
            state: Mutex::new(LedgerState {
                verdicts: loaded.entries,
                quota_wait_until_ms: loaded.quota_wait_until_ms,
                ..LedgerState::default()
            }),
            asking: tokio::sync::Mutex::new(()),
            cache,
        })
    }

    /// What the ledger already says about `key`.
    fn known<'a>(state: &'a LedgerState, key: &str, now: u64) -> Option<Known<'a>> {
        if let Some(verdict) = state.verdicts.get(key).filter(|verdict| verdict.fresh(now)) {
            return Some(Known::Verdict(verdict));
        }
        state
            .unanswered
            .get(key)
            .filter(|(_, at_ms)| *at_ms <= now && now - at_ms < UNANSWERED_TTL_MS)
            .map(|(reason, _)| Known::Unanswered(reason))
    }

    /// Settles `packages` into `verdicts`: from the ledger when it holds an
    /// answer, else from a request, which carries every version any check
    /// has queued by then. The cache writes it started are returned for the
    /// caller to wait for.
    async fn settle(
        &self,
        endpoint: &Endpoint,
        packages: &[(String, String)],
        offline: bool,
        verdicts: &mut SocketVerdicts,
    ) -> CacheWrites {
        let mut writes = CacheWrites::default();
        let mut waiting: Vec<(String, &str, &str)> = Vec::with_capacity(packages.len());
        {
            let mut state = lock(&self.state);
            let now = now_ms();
            let quota_wait = state.quota_wait_ms(now);
            for (name, version) in packages {
                verdicts.checked_count += 1;
                let key = entry_key(name, version);
                match Self::known(&state, &key, now) {
                    Some(Known::Verdict(verdict)) => verdicts.apply_held(name, version, verdict),
                    Some(Known::Unanswered(reason)) => verdicts.leave_unchecked(1, reason),
                    None if offline => verdicts.leave_unchecked(1, "LPM is offline"),
                    None => match quota_wait {
                        Some(wait_ms) => {
                            verdicts.leave_unchecked(1, &quota_wait_reason(wait_ms));
                        }
                        None => {
                            if state.queued.insert(key.clone()) {
                                state.pending.push((name.clone(), version.clone()));
                            }
                            waiting.push((key, name, version));
                        }
                    },
                }
            }
        }
        if waiting.is_empty() {
            return writes;
        }
        let asking = self.asking.lock().await;
        let batch = {
            let mut state = lock(&self.state);
            let now = now_ms();
            waiting.retain(|(key, name, version)| match Self::known(&state, key, now) {
                Some(Known::Verdict(verdict)) => {
                    verdicts.apply_held(name, version, verdict);
                    false
                }
                Some(Known::Unanswered(reason)) => {
                    verdicts.leave_unchecked(1, reason);
                    false
                }
                None => true,
            });
            if waiting.is_empty() {
                return writes;
            }
            if let Some(wait_ms) = state.quota_wait_ms(now) {
                verdicts.leave_unchecked(waiting.len(), &quota_wait_reason(wait_ms));
                return writes;
            }
            let mut batch = std::mem::take(&mut state.pending);
            batch.retain(|(name, version)| {
                Self::known(&state, &entry_key(name, version), now).is_none()
            });
            for (key, name, version) in &waiting {
                if !state.queued.contains(key) {
                    batch.push(((*name).to_string(), (*version).to_string()));
                }
            }
            state.queued.clear();
            batch
        };
        let (requests, write) = self.ask(endpoint, batch).await;
        drop(asking);
        verdicts.request_count += requests;
        writes.0.extend(write);
        let state = lock(&self.state);
        let now = now_ms();
        for (key, name, version) in &waiting {
            match Self::known(&state, key, now) {
                Some(Known::Verdict(verdict)) => verdicts.apply(name, version, verdict),
                Some(Known::Unanswered(reason)) => verdicts.leave_unchecked(1, reason),
                None => verdicts.leave_unchecked(1, UNREADABLE_ANSWER),
            }
        }
        writes
    }

    /// Asks Socket.dev about `batch`, records every answer and every version
    /// it left unanswered, and starts saving what is worth keeping. The
    /// number of requests that reached Socket.dev, and the cache write.
    async fn ask(
        &self,
        endpoint: &Endpoint,
        batch: Vec<(String, String)>,
    ) -> (usize, Option<tokio::task::JoinHandle<()>>) {
        let deadline = tokio::time::Instant::now() + ROUND_DEADLINE;
        let lookup = match crate::socket_dev::client() {
            Ok(client) => {
                crate::socket_dev::lookup_in_batches(
                    &client,
                    endpoint,
                    &batch,
                    crate::socket_dev::MAX_PURLS_PER_REQUEST,
                    deadline,
                )
                .await
            }
            Err(reason) => Err(reason),
        };
        let now = now_ms();
        let mut fresh = Vec::with_capacity(batch.len());
        let requests;
        let mut quota_wait_until_ms = None;
        {
            let mut state = lock(&self.state);
            match lookup {
                Err(reason) => {
                    requests = 0;
                    let reason: Arc<str> = reason.into();
                    for (name, version) in &batch {
                        state
                            .unanswered
                            .insert(entry_key(name, version), (Arc::clone(&reason), now));
                    }
                }
                Ok(lookup) => {
                    requests = lookup.requests;
                    let failure: Option<Arc<str>> = lookup
                        .failure
                        .as_ref()
                        .map(|failure| failure.reason.as_str().into());
                    if let Some(failure) = lookup.failure.as_ref().filter(|f| f.rate_limited) {
                        let wait_ms = failure
                            .retry_after
                            .map_or(DEFAULT_QUOTA_WAIT_MS, |wait| {
                                u64::try_from(wait.as_millis()).unwrap_or(u64::MAX)
                            })
                            .clamp(MIN_QUOTA_WAIT_MS, MAX_QUOTA_WAIT_MS);
                        quota_wait_until_ms = Some(now.saturating_add(wait_ms));
                        state.quota_wait_until_ms = quota_wait_until_ms;
                    }
                    for (name, version) in batch {
                        let key = entry_key(&name, &version);
                        let answer = lookup.answers.get(&(name, version));
                        match (answer, &failure) {
                            (Some(answer), _) => {
                                state.record(key, CachedVerdict::of(answer, now), now, &mut fresh);
                            }
                            (None, Some(failure)) => {
                                state.unanswered.insert(key, (Arc::clone(failure), now));
                            }
                            (None, None) => {
                                state.record(key, CachedVerdict::no_verdict(now), now, &mut fresh);
                            }
                        }
                    }
                }
            }
        }
        let write = (!fresh.is_empty() || quota_wait_until_ms.is_some())
            .then(|| self.cache.clone())
            .flatten()
            .map(|cache| {
                tokio::task::spawn_blocking(move || cache.merge(fresh, quota_wait_until_ms, now))
            });
        (requests, write)
    }
}

enum Known<'a> {
    Verdict(&'a CachedVerdict),
    Unanswered(&'a Arc<str>),
}

impl LedgerState {
    /// How long the quota stays used up, when it does.
    fn quota_wait_ms(&self, now: u64) -> Option<u64> {
        quota_wait_ms(self.quota_wait_until_ms, now)
    }

    /// Keeps `verdict` for `key`, and adds it to what is saved, unless it is
    /// no verdict and the ledger holds a fresh one.
    fn record(
        &mut self,
        key: String,
        verdict: CachedVerdict,
        now: u64,
        fresh: &mut Vec<(String, CachedVerdict)>,
    ) {
        if verdict.no_verdict
            && self
                .verdicts
                .get(&key)
                .is_some_and(|held| held.supersedes(&verdict, now))
        {
            return;
        }
        self.verdicts.insert(key.clone(), verdict.clone());
        fresh.push((key, verdict));
    }
}

fn quota_wait_ms(until: Option<u64>, now: u64) -> Option<u64> {
    until
        .filter(|until| *until > now && *until - now <= MAX_QUOTA_WAIT_MS)
        .map(|until| until - now)
}

fn quota_wait_reason(wait_ms: u64) -> String {
    format!(
        "Socket.dev's rate limit or API quota for the organization is used up for about {} more {}",
        wait_ms.div_ceil(60_000),
        if wait_ms <= 60_000 {
            "minute"
        } else {
            "minutes"
        }
    )
}

fn entry_key(name: &str, version: &str) -> String {
    let mut key = String::with_capacity(name.len() + 1 + version.len());
    key.push_str(name);
    key.push('@');
    key.push_str(version);
    key
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What the policy does about one version: the alert types it blocks and
/// those it warns about, or that Socket.dev has no verdict for it yet.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
struct CachedVerdict {
    at_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    block: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    warn: Vec<String>,
    /// Socket.dev answered without a verdict, such as for a version it is
    /// still scanning or has no record of.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    no_verdict: bool,
}

impl CachedVerdict {
    /// The verdict in `answer`: the alerts of every artifact row, by the
    /// action the policy takes on each, with an alert of no known type still
    /// counted. No verdict when no artifact row answered, or when one says
    /// the version is still being scanned or unknown and the policy blocks
    /// nothing.
    fn of(answer: &Answer, at_ms: u64) -> Self {
        let mut answered = false;
        let mut pending = false;
        let mut block = Vec::new();
        let mut warn = Vec::new();
        for row in &answer.rows {
            let Row::Artifact { alerts } = row else {
                continue;
            };
            answered = true;
            for alert in alerts.iter().flatten() {
                pending |= alert
                    .kind
                    .as_deref()
                    .is_some_and(|kind| PENDING_ALERTS.contains(&kind));
                let target = match alert.action {
                    Some(AlertAction::Error) => &mut block,
                    Some(AlertAction::Warn) => &mut warn,
                    _ => continue,
                };
                target.push(
                    alert
                        .kind
                        .clone()
                        .unwrap_or_else(|| "unnamed alert".to_string()),
                );
            }
        }
        if !answered || (pending && block.is_empty()) {
            return Self::no_verdict(at_ms);
        }
        for alerts in [&mut block, &mut warn] {
            alerts.sort_unstable();
            alerts.dedup();
        }
        Self {
            at_ms,
            block,
            warn,
            no_verdict: false,
        }
    }

    fn no_verdict(at_ms: u64) -> Self {
        Self {
            at_ms,
            no_verdict: true,
            ..Self::default()
        }
    }

    fn fresh(&self, now: u64) -> bool {
        let ttl = if self.no_verdict {
            NO_VERDICT_TTL_MS
        } else {
            VERDICT_TTL_MS
        };
        self.at_ms <= now && now - self.at_ms < ttl
    }

    /// Whether this answer stands over `other` for the same version: a fresh
    /// verdict over no verdict, which a lookup that failed for the moment can
    /// give, and otherwise the newer answer.
    fn supersedes(&self, other: &Self, now: u64) -> bool {
        match (self.no_verdict, other.no_verdict) {
            (false, true) => self.fresh(now),
            (true, false) => !other.fresh(now) && self.at_ms > other.at_ms,
            _ => self.at_ms > other.at_ms,
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct CacheFile {
    version: u8,
    #[serde(default)]
    entries: HashMap<String, CachedVerdict>,
    /// Until when, in milliseconds since the Unix epoch, Socket.dev's quota
    /// for the organization is used up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    quota_wait_until_ms: Option<u64>,
}

impl CacheFile {
    /// The file as bytes no larger than the cache allows, keeping the newest
    /// answers.
    fn into_bounded_bytes(mut self, now: u64) -> Option<Vec<u8>> {
        self.entries.retain(|_, verdict| verdict.fresh(now));
        if self.entries.len() > MAX_CACHE_ENTRIES {
            self.keep_newest(MAX_CACHE_ENTRIES);
        }
        loop {
            let bytes = serde_json::to_vec(&self).ok()?;
            if bytes.len() as u64 <= MAX_CACHE_BYTES {
                return Some(bytes);
            }
            if self.entries.len() <= 1 {
                return None;
            }
            self.keep_newest(self.entries.len() / 2);
        }
    }

    fn keep_newest(&mut self, count: usize) {
        if self.entries.len() <= count {
            return;
        }
        let mut newest: Vec<_> = self.entries.drain().collect();
        if count > 0 {
            newest.select_nth_unstable_by_key(count - 1, |(_, verdict)| {
                std::cmp::Reverse(verdict.at_ms)
            });
        }
        newest.truncate(count);
        self.entries = newest.into_iter().collect();
    }
}

/// The private file that keeps one API and token's answers.
#[derive(Clone)]
struct VerdictCache {
    cache_root: PathBuf,
    filename: String,
}

impl VerdictCache {
    fn open(fingerprint: &str) -> Option<Self> {
        Some(Self {
            cache_root: lpm_common::LpmRoot::from_env().ok()?.cache_root(),
            filename: format!("{fingerprint}.json"),
        })
    }

    fn read(&self, now: u64) -> CacheFile {
        crate::private_cache_dir::open_nofollow(&self.cache_root, CACHE_SUBDIR, false)
            .map_or_else(CacheFile::default, |opened| {
                self.read_from(&opened.dir, now)
            })
    }

    fn read_from(&self, dir: &cap_std::fs::Dir, now: u64) -> CacheFile {
        let Some(mut file) =
            crate::private_cache_dir::read_trusted_file(dir, &self.filename, MAX_CACHE_BYTES)
                .and_then(|bytes| serde_json::from_slice::<CacheFile>(&bytes).ok())
                .filter(|file| file.version == CACHE_VERSION)
        else {
            return CacheFile::default();
        };
        file.entries.retain(|_, verdict| verdict.fresh(now));
        file
    }

    /// Adds `fresh` answers and a quota wait to what the cache holds now,
    /// under a lock, so concurrent commands never drop each other's answers;
    /// the newer of two answers for a version wins, and the later wait.
    fn merge(
        &self,
        fresh: Vec<(String, CachedVerdict)>,
        quota_wait_until_ms: Option<u64>,
        now: u64,
    ) {
        // One lock for the whole directory, beside it rather than in it:
        // opening the directory can purge it of untrusted files, every token's
        // and the lock files included, so that runs under the lock too.
        let lock_path = self.cache_root.join(format!("{CACHE_SUBDIR}.lock"));
        let _ = lpm_common::with_exclusive_lock(lock_path, || {
            // A merge can run after one a later request started, so what the
            // file holds is judged by the time the lock is held.
            let now = now_ms().max(now);
            let Some(opened) =
                crate::private_cache_dir::open_nofollow(&self.cache_root, CACHE_SUBDIR, true)
            else {
                return Ok(());
            };
            let mut file = if opened.was_previously_untrusted {
                CacheFile::default()
            } else {
                self.read_from(&opened.dir, now)
            };
            for (key, verdict) in fresh {
                if !file
                    .entries
                    .get(&key)
                    .is_some_and(|held| held.supersedes(&verdict, now))
                {
                    file.entries.insert(key, verdict);
                }
            }
            file.quota_wait_until_ms = match (file.quota_wait_until_ms, quota_wait_until_ms) {
                (Some(held), Some(new)) => Some(held.max(new)),
                (held, new) => new.or(held),
            }
            .filter(|until| *until > now);
            file.version = CACHE_VERSION;
            if let Some(bytes) = file.into_bounded_bytes(now)
                && let Err(error) =
                    crate::private_cache_dir::write_owner_only(&opened.dir, &self.filename, &bytes)
            {
                tracing::debug!(%error, "failed to persist Socket.dev verdict cache");
            }
            Ok::<(), LpmError>(())
        });
    }
}

/// The Socket.dev firewall between the resolver and the downloader: a
/// version Socket.dev already answered for goes on to download as soon as it
/// is selected, unless the policy blocks it; the rest wait until resolution
/// ends and go out in the next request. After a block nothing more goes on,
/// since the command stops.
pub(super) struct SocketGate {
    firewall: SocketFirewall,
    handle: Option<tokio_util::task::AbortOnDropHandle<(SocketVerdicts, HashSet<String>)>>,
    precheck: Option<SocketPrecheck>,
    upstream_blocked: Option<tokio_util::sync::CancellationToken>,
}

impl SocketGate {
    /// Counts `precheck` into the install's check: into `gate` when the
    /// selected versions streamed through one, else into one that saw
    /// nothing.
    pub(super) fn with_precheck(
        gate: Option<Self>,
        firewall: &SocketFirewall,
        precheck: Option<SocketPrecheck>,
    ) -> Option<Self> {
        let Some(precheck) = precheck else {
            return gate;
        };
        let mut gate = gate.unwrap_or_else(|| Self {
            firewall: firewall.clone(),
            handle: None,
            precheck: None,
            upstream_blocked: None,
        });
        gate.precheck = Some(precheck);
        Some(gate)
    }

    /// The check of everything the install resolved: what the gate decided,
    /// and a check of the `packages` it never saw, so no version reaches the
    /// downloader unchecked whichever way the resolver reported it. Dropping
    /// the check stops the gate too.
    pub(super) fn finish(mut self, packages: Vec<(String, String)>, offline: bool) -> SocketCheck {
        let firewall = self.firewall.clone();
        let package_count = packages.len();
        let gate = self.handle.take();
        let precheck = self.precheck.take();
        let upstream_blocked = self.upstream_blocked.take();
        let task_firewall = firewall.clone();
        let handle = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            let (mut verdicts, mut covered) = match gate {
                Some(gate) => gate
                    .await
                    .unwrap_or_else(|_| (SocketVerdicts::new(&task_firewall), HashSet::new())),
                None => (SocketVerdicts::new(&task_firewall), HashSet::new()),
            };
            if let Some(precheck) = precheck {
                verdicts.absorb(precheck.verdicts);
                covered.extend(precheck.covered);
            }
            if !verdicts.blocked.is_empty()
                || upstream_blocked
                    .as_ref()
                    .is_some_and(tokio_util::sync::CancellationToken::is_cancelled)
            {
                return verdicts;
            }
            let unseen: Vec<_> = packages
                .into_iter()
                .filter(|(name, version)| !covered.contains(&entry_key(name, version)))
                .collect();
            if !unseen.is_empty() {
                verdicts.absorb(check(task_firewall, unseen, offline).await);
            }
            verdicts
        }));
        SocketCheck {
            firewall,
            package_count,
            handle: Some(handle),
        }
    }
}

/// Starts a [`SocketGate`] that passes the selected versions from
/// `selected_rx` on to `fetch_tx`; versions Socket.dev can't answer for,
/// such as `@lpm.dev` packages, pass at once.
pub(super) fn spawn_gate(
    firewall: SocketFirewall,
    selected_rx: tokio::sync::mpsc::Receiver<lpm_resolver::SelectedPackageEvent>,
    fetch_tx: tokio::sync::mpsc::Sender<lpm_resolver::SelectedPackageEvent>,
    context: GateContext,
    precheck: Option<&SocketPrecheck>,
) -> SocketGate {
    let upstream_blocked = context.upstream_blocked.clone();
    let counted = precheck
        .map(|precheck| precheck.covered.clone())
        .unwrap_or_default();
    let target_platform = lpm_common::platform::TargetPlatform::effective();
    let handle = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(
        lpm_common::platform::scope_target_platform(
            target_platform,
            run_gate(firewall.clone(), selected_rx, fetch_tx, context, counted),
        ),
    ));
    SocketGate {
        firewall,
        handle: Some(handle),
        precheck: None,
        upstream_blocked,
    }
}

/// What the gate needs besides its channels.
pub(super) struct GateContext {
    pub(super) route_table: lpm_registry::RouteTable,
    pub(super) client: Arc<lpm_registry::RegistryClient>,
    pub(super) offline: bool,
    /// Cancelled when a check in front of the gate, LPM Firewall's, blocks:
    /// the install then fails, so the gate asks Socket.dev nothing more.
    pub(super) upstream_blocked: Option<tokio_util::sync::CancellationToken>,
}

/// Where the gate sends versions on: the downloader, until a block stops the
/// command or the downloader stops listening.
struct Downstream {
    fetch_tx: tokio::sync::mpsc::Sender<lpm_resolver::SelectedPackageEvent>,
    open: bool,
}

impl Downstream {
    async fn send(&mut self, event: lpm_resolver::SelectedPackageEvent) {
        if self.open && self.fetch_tx.send(event).await.is_err() {
            self.open = false;
        }
    }
}

async fn run_gate(
    firewall: SocketFirewall,
    mut selected_rx: tokio::sync::mpsc::Receiver<lpm_resolver::SelectedPackageEvent>,
    fetch_tx: tokio::sync::mpsc::Sender<lpm_resolver::SelectedPackageEvent>,
    context: GateContext,
    mut covered: HashSet<String>,
) -> (SocketVerdicts, HashSet<String>) {
    let GateContext {
        route_table,
        client,
        offline,
        upstream_blocked,
    } = context;
    let mut verdicts = SocketVerdicts::new(&firewall);
    let mut downstream = Downstream {
        fetch_tx,
        open: true,
    };
    let SocketFirewall::Active(endpoint) = firewall else {
        while let Some(event) = selected_rx.recv().await {
            downstream.send(event).await;
        }
        return (verdicts, covered);
    };
    let ledger = Ledger::for_endpoint(&endpoint).await;
    let mut held = Vec::new();
    let mut uncached = Vec::new();
    while let Some(event) = selected_rx.recv().await {
        if upstream_blocked
            .as_ref()
            .is_some_and(tokio_util::sync::CancellationToken::is_cancelled)
        {
            downstream.open = false;
            continue;
        }
        let Some(release) = super::firewall::npm_firewall_package_from_selected_event(
            &event,
            &route_table,
            &client,
            super::firewall::NpmFirewallLookupMode::PackageOnly,
        ) else {
            downstream.send(event).await;
            continue;
        };
        let key = entry_key(&release.name, &release.version);
        let first = !covered.contains(&key);
        let passes = {
            let state = lock(&ledger.state);
            match Ledger::known(&state, &key, now_ms()) {
                Some(Known::Verdict(verdict)) => {
                    if first {
                        verdicts.checked_count += 1;
                        verdicts.apply_held(&release.name, &release.version, verdict);
                    }
                    Some(verdict.block.is_empty())
                }
                Some(Known::Unanswered(reason)) => {
                    if first {
                        verdicts.checked_count += 1;
                        verdicts.leave_unchecked(1, reason);
                    }
                    Some(true)
                }
                None => None,
            }
        };
        match passes {
            Some(true) if verdicts.blocked.is_empty() => downstream.send(event).await,
            Some(_) => downstream.open = false,
            None => {
                if first {
                    uncached.push((release.name, release.version));
                }
                held.push(event);
            }
        }
        if first {
            covered.insert(key);
        }
    }
    if upstream_blocked
        .as_ref()
        .is_some_and(tokio_util::sync::CancellationToken::is_cancelled)
    {
        return (verdicts, covered);
    }
    let mut writes = CacheWrites::default();
    if !uncached.is_empty() && verdicts.blocked.is_empty() {
        let asked = Instant::now();
        writes = ledger
            .settle(&endpoint, &uncached, offline, &mut verdicts)
            .await;
        verdicts.elapsed_ms = elapsed_ms(asked);
    }
    if verdicts.blocked.is_empty() {
        for event in held {
            downstream.send(event).await;
        }
    }
    drop(downstream);
    writes.finish().await;
    (verdicts, covered)
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socket_dev::Alert;
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn alert(kind: Option<&str>, action: Option<AlertAction>) -> Alert {
        Alert {
            kind: kind.map(str::to_string),
            action,
        }
    }

    fn releases(packages: &[(&str, &str)]) -> Vec<(String, String)> {
        packages
            .iter()
            .map(|(name, version)| ((*name).to_string(), (*version).to_string()))
            .collect()
    }

    fn isolated_home() -> (tempfile::TempDir, crate::test_env::ScopedEnv) {
        let home = tempfile::tempdir().unwrap();
        let env = crate::test_env::ScopedEnv::set([("LPM_HOME", home.path().into())]);
        (home, env)
    }

    /// The firewall asking `server` with a token no other test uses, so each
    /// test's answers stay in a ledger of their own even when a later mock
    /// server reuses a port.
    fn active(server: &MockServer) -> SocketFirewall {
        static TOKENS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let token = format!(
            "test-token-{}",
            TOKENS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        SocketFirewall::Active(Arc::new(Endpoint::for_test(
            format!("{}/v0", server.uri()),
            &token,
        )))
    }

    async fn organizations(server: &MockServer) {
        Mock::given(method("GET"))
            .and(path("/v0/organizations"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "organizations": { "1": { "slug": "acme" } }
            })))
            .mount(server)
            .await;
    }

    async fn socket_api(rows: &[&str], expected_lookups: u64) -> MockServer {
        let server = MockServer::start().await;
        organizations(&server).await;
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/purl"))
            .and(query_param("notFoundAlerts", "true"))
            .respond_with(ResponseTemplate::new(200).set_body_string(rows.join("\n")))
            .expect(expected_lookups)
            .mount(&server)
            .await;
        server
    }

    const MALWARE_ROW: &str = r#"{"type":"npm","name":"evil","version":"1.0.0","alerts":[{"type":"malware","action":"error","severity":"critical"}]}"#;
    const CVE_ROW: &str = r#"{"type":"npm","name":"old","version":"2.0.0","alerts":[{"type":"criticalCVE","action":"warn","severity":"critical"}]}"#;
    const CLEAN_ROW: &str = r#"{"type":"npm","name":"fine","version":"3.0.0"}"#;

    #[test]
    fn the_policy_action_on_each_alert_decides_block_warn_or_nothing() {
        let answer = Answer {
            rows: vec![
                Row::Artifact {
                    alerts: Some(vec![
                        alert(Some("malware"), Some(AlertAction::Error)),
                        alert(Some("criticalCVE"), Some(AlertAction::Warn)),
                        alert(Some("cve"), Some(AlertAction::Monitor)),
                        alert(Some("notFound"), Some(AlertAction::Ignore)),
                        alert(None, Some(AlertAction::Error)),
                        alert(Some("unknownAction"), None),
                    ]),
                },
                Row::Artifact {
                    alerts: Some(vec![alert(Some("malware"), Some(AlertAction::Error))]),
                },
                Row::PurlError { retryable: true },
            ],
        };

        let verdict = CachedVerdict::of(&answer, 7);

        assert_eq!(verdict.block, ["malware", "unnamed alert"]);
        assert_eq!(verdict.warn, ["criticalCVE"]);
        assert!(!verdict.no_verdict);
        let clean = CachedVerdict::of(
            &Answer {
                rows: vec![Row::Artifact { alerts: None }],
            },
            7,
        );
        assert!(clean.block.is_empty() && clean.warn.is_empty() && !clean.no_verdict);
    }

    #[test]
    fn an_answer_with_no_artifact_row_is_no_verdict_rather_than_clean() {
        for rows in [
            Vec::new(),
            vec![Row::PurlError { retryable: true }],
            vec![Row::PurlError { retryable: false }],
        ] {
            let verdict = CachedVerdict::of(&Answer { rows }, 7);
            assert!(verdict.no_verdict, "{verdict:?}");
            assert!(verdict.fresh(7 + NO_VERDICT_TTL_MS - 1));
            assert!(!verdict.fresh(7 + NO_VERDICT_TTL_MS));
        }
    }

    #[tokio::test]
    async fn blocks_and_warnings_come_from_one_request_and_the_next_check_reads_the_answers() {
        let (_home, _env) = isolated_home();
        let server = socket_api(&[MALWARE_ROW, CVE_ROW, CLEAN_ROW], 1).await;
        let packages = releases(&[("evil", "1.0.0"), ("old", "2.0.0"), ("fine", "3.0.0")]);

        let firewall = active(&server);
        let first = check(firewall.clone(), packages.clone(), false).await;
        let second = check(firewall, packages, false).await;

        for verdicts in [&first, &second] {
            assert_eq!(verdicts.blocked.len(), 1, "{verdicts:?}");
            assert_eq!(verdicts.blocked[0].alerts, ["malware"]);
            assert_eq!(verdicts.warned.len(), 1);
            assert_eq!(verdicts.warned[0].alerts, ["criticalCVE"]);
            assert!(verdicts.unchecked_reason.is_none(), "{verdicts:?}");
        }
        assert_eq!((first.request_count, first.cache_hit_count), (1, 0));
        assert_eq!((second.request_count, second.cache_hit_count), (0, 3));
    }

    #[tokio::test]
    async fn versions_socket_dev_gave_no_verdict_for_go_unchecked_and_wait_before_asking_again() {
        let (_home, _env) = isolated_home();
        let pending = r#"{"_type":"purlError","value":{"inputPurl":"pkg:npm/pending@1.0.0","retryable":true}}"#;
        let server = socket_api(&[CLEAN_ROW, pending], 1).await;
        let packages = releases(&[
            ("fine", "3.0.0"),
            ("pending", "1.0.0"),
            ("rowless", "1.0.0"),
        ]);

        let firewall = active(&server);
        let first = check(firewall.clone(), packages.clone(), false).await;
        let second = check(firewall, packages, false).await;

        for verdicts in [&first, &second] {
            assert_eq!(verdicts.unchecked_count, 2, "{verdicts:?}");
            assert_eq!(verdicts.unchecked_reason.as_deref(), Some(NO_VERDICT_YET));
            assert!(verdicts.blocked.is_empty() && verdicts.warned.is_empty());
        }
        assert_eq!(second.request_count, 0);
    }

    fn endpoint_of(firewall: &SocketFirewall) -> &Endpoint {
        match firewall {
            SocketFirewall::Active(endpoint) => endpoint,
            _ => unreachable!("tests ask with an active firewall"),
        }
    }

    /// Waits until `condition` holds, for what a test can only observe by
    /// looking, such as a check having queued its versions.
    async fn eventually(mut condition: impl FnMut() -> bool) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !condition() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the condition never held"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// Waits until `server` has received a lookup, not only the organization
    /// request before it.
    async fn first_lookup_sent(server: &MockServer) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let lookups = server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .filter(|request| request.method.as_str() == "POST")
                .count();
            if lookups > 0 {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the first check never sent its lookup"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// The PURLs every lookup `server` received asked about, in order.
    async fn asked_purls(server: &MockServer) -> Vec<String> {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.method.as_str() == "POST")
            .flat_map(|request| {
                let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                body["components"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|component| component["purl"].as_str().unwrap().to_string())
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    const A_ROW: &str = r#"{"type":"npm","name":"a","version":"1.0.0"}"#;
    const B_ROW: &str = r#"{"type":"npm","name":"b","version":"1.0.0"}"#;
    const C_ROW: &str = r#"{"type":"npm","name":"c","version":"1.0.0"}"#;

    #[tokio::test]
    async fn checks_waiting_on_a_request_go_out_together_and_count_the_answers_they_share() {
        let (_home, _env) = isolated_home();
        let server = socket_api(&[A_ROW, B_ROW, C_ROW], 1).await;
        let firewall = active(&server);
        let ledger = Ledger::for_endpoint(endpoint_of(&firewall)).await;
        let asking = ledger.asking.lock().await;

        let checks = ["a", "b", "c"]
            .map(|name| tokio::spawn(check(firewall.clone(), releases(&[(name, "1.0.0")]), false)));
        eventually(|| lock(&ledger.state).pending.len() == 3).await;
        drop(asking);
        let mut verdicts = Vec::new();
        for check in checks {
            verdicts.push(check.await.unwrap());
        }

        let mut asked = asked_purls(&server).await;
        asked.sort();
        assert_eq!(
            asked,
            ["pkg:npm/a@1.0.0", "pkg:npm/b@1.0.0", "pkg:npm/c@1.0.0"]
        );
        assert_eq!(verdicts.iter().map(|v| v.request_count).sum::<usize>(), 1);
        assert_eq!(verdicts.iter().map(|v| v.cache_hit_count).sum::<usize>(), 2);
        for verdict in &verdicts {
            assert_eq!(verdict.checked_count, 1);
            assert_eq!(verdict.unchecked_count, 0);
        }
    }

    #[tokio::test]
    async fn a_version_asked_about_while_a_request_for_it_is_out_is_not_asked_again() {
        let (_home, _env) = isolated_home();
        let server = MockServer::start().await;
        organizations(&server).await;
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/purl"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string([CLEAN_ROW, A_ROW, B_ROW].join("\n"))
                    .set_delay(Duration::from_secs(2)),
            )
            .expect(2)
            .mount(&server)
            .await;
        let firewall = active(&server);
        let ledger = Ledger::for_endpoint(endpoint_of(&firewall)).await;

        let first = tokio::spawn(check(
            firewall.clone(),
            releases(&[("fine", "3.0.0"), ("a", "1.0.0")]),
            false,
        ));
        first_lookup_sent(&server).await;
        let second = tokio::spawn(check(
            firewall.clone(),
            releases(&[("fine", "3.0.0"), ("b", "1.0.0")]),
            false,
        ));
        eventually(|| lock(&ledger.state).queued.contains("b@1.0.0")).await;
        let (first, second) = (first.await.unwrap(), second.await.unwrap());

        assert_eq!(
            asked_purls(&server).await,
            ["pkg:npm/fine@3.0.0", "pkg:npm/a@1.0.0", "pkg:npm/b@1.0.0"]
        );
        assert_eq!(first.request_count + second.request_count, 2);
        assert_eq!(second.cache_hit_count, 1);
    }

    #[tokio::test]
    async fn a_block_answered_before_the_quota_ran_out_still_blocks() {
        let (_home, _env) = isolated_home();
        let server = MockServer::start().await;
        organizations(&server).await;
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/purl"))
            .respond_with(ResponseTemplate::new(200).set_body_string(MALWARE_ROW))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/purl"))
            .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "600"))
            .mount(&server)
            .await;
        let mut packages = releases(&[("evil", "1.0.0")]);
        packages.extend(
            (0..crate::socket_dev::MAX_PURLS_PER_REQUEST)
                .map(|index| (format!("filler-{index}"), "1.0.0".to_string())),
        );

        let firewall = active(&server);
        let verdicts = check(firewall.clone(), packages, false).await;

        assert_eq!(
            packages_asked(&server).await,
            crate::socket_dev::MAX_PURLS_PER_REQUEST + 1
        );
        assert_eq!(verdicts.blocked.len(), 1);
        assert_eq!(verdicts.blocked[0].coordinate(), "evil@1.0.0");
        assert_eq!(
            verdicts.unchecked_count,
            crate::socket_dev::MAX_PURLS_PER_REQUEST
        );
        let ledger = Ledger::for_endpoint(endpoint_of(&firewall)).await;
        assert!(lock(&ledger.state).quota_wait_until_ms.is_some());
    }

    async fn packages_asked(server: &MockServer) -> usize {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.method.as_str() == "POST")
            .map(|request| {
                let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                body["components"].as_array().unwrap().len()
            })
            .sum()
    }

    #[tokio::test]
    async fn a_quota_already_used_up_queues_nothing_for_the_next_request() {
        let (_home, _env) = isolated_home();
        let server = socket_api(&[], 0).await;
        let firewall = active(&server);
        let ledger = Ledger::for_endpoint(endpoint_of(&firewall)).await;
        lock(&ledger.state).quota_wait_until_ms = Some(now_ms() + 10 * 60 * 1000);

        let verdicts = check(firewall, releases(&[("a", "1.0.0")]), false).await;

        assert_eq!(verdicts.unchecked_count, 1);
        assert!(lock(&ledger.state).pending.is_empty());
    }

    #[tokio::test]
    async fn a_used_up_quota_goes_on_unchecked_and_spares_the_next_check_the_request() {
        let (_home, _env) = isolated_home();
        let server = MockServer::start().await;
        organizations(&server).await;
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/purl"))
            .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "600"))
            .expect(1)
            .mount(&server)
            .await;
        let packages = releases(&[("evil", "1.0.0")]);

        let firewall = active(&server);
        let first = check(firewall.clone(), packages.clone(), false).await;
        let second = check(firewall, releases(&[("other", "1.0.0")]), false).await;

        assert!(first.blocked.is_empty());
        assert_eq!(first.unchecked_count, 1);
        assert!(
            first.unchecked_reason.as_deref().unwrap().contains("quota"),
            "{first:?}"
        );
        assert_eq!(second.request_count, 0);
        assert!(
            second
                .unchecked_reason
                .as_deref()
                .unwrap()
                .contains("about 10 more minutes"),
            "{second:?}"
        );
    }

    #[tokio::test]
    async fn offline_applies_the_answers_held_and_asks_nothing() {
        let (_home, _env) = isolated_home();
        let server = socket_api(&[MALWARE_ROW], 1).await;
        let firewall = active(&server);
        check(firewall.clone(), releases(&[("evil", "1.0.0")]), false).await;

        let offline = check(
            firewall,
            releases(&[("evil", "1.0.0"), ("never-asked", "1.0.0")]),
            true,
        )
        .await;

        assert_eq!(offline.blocked.len(), 1);
        assert_eq!(offline.cache_hit_count, 1);
        assert_eq!(offline.unchecked_count, 1);
        assert_eq!(offline.unchecked_reason.as_deref(), Some("LPM is offline"));
    }

    #[tokio::test]
    async fn a_firewall_that_cant_ask_checks_nothing() {
        for firewall in [
            SocketFirewall::Off,
            SocketFirewall::MissingToken,
            SocketFirewall::Unusable("no".into()),
        ] {
            assert!(
                spawn_check(firewall.clone(), releases(&[("evil", "1.0.0")]), false)
                    .handle
                    .is_none()
            );
            let verdicts = check(firewall, releases(&[("evil", "1.0.0")]), false).await;
            assert_eq!(verdicts.checked_count, 0);
            assert!(verdicts.unchecked_reason.is_none());
        }
    }

    #[test]
    fn a_block_is_the_error_that_stops_the_command_and_a_warning_is_not() {
        let firewall = SocketFirewall::MissingToken;
        let mut verdicts = SocketVerdicts::new(&firewall);
        verdicts.apply(
            "old",
            "2.0.0",
            &CachedVerdict {
                warn: vec!["criticalCVE".into()],
                ..CachedVerdict::default()
            },
        );
        let json = verdicts.report(true).unwrap().to_json();
        assert_eq!(json["warn_count"], 1);
        assert_eq!(json["warned"][0]["alerts"][0], "criticalCVE");
        assert_eq!(json["token_set"], false);
        assert_eq!(json["enabled"], true);

        let mut verdicts = SocketVerdicts::new(&firewall);
        verdicts.apply(
            "@acme/evil",
            "1.0.0",
            &CachedVerdict {
                block: vec!["malware".into()],
                warn: vec!["criticalCVE".into()],
                ..CachedVerdict::default()
            },
        );
        let LpmError::SocketFirewallBlocked(blocked) = verdicts.report(true).unwrap_err() else {
            panic!("a block must stop the command");
        };
        assert_eq!(blocked.packages[0].coordinate(), "@acme/evil@1.0.0");
        assert_eq!(blocked.packages[0].alerts, ["malware"]);
    }

    #[test]
    fn the_cache_keeps_only_fresh_answers_within_its_size() {
        let now = 10 * VERDICT_TTL_MS;
        let mut file = CacheFile {
            version: CACHE_VERSION,
            ..CacheFile::default()
        };
        for (key, at_ms) in [
            ("stale@1.0.0", now - VERDICT_TTL_MS),
            ("fresh@1.0.0", now - 1),
            ("future@1.0.0", now + 1),
        ] {
            file.entries.insert(
                key.into(),
                CachedVerdict {
                    at_ms,
                    ..CachedVerdict::default()
                },
            );
        }

        let written: CacheFile =
            serde_json::from_slice(&file.into_bounded_bytes(now).unwrap()).unwrap();

        assert_eq!(written.entries.keys().collect::<Vec<_>>(), ["fresh@1.0.0"]);
    }

    #[test]
    fn keeping_the_newest_answers_drops_the_oldest() {
        let mut file = CacheFile::default();
        for at_ms in 0..10 {
            file.entries.insert(
                format!("p{at_ms}@1.0.0"),
                CachedVerdict {
                    at_ms,
                    ..CachedVerdict::default()
                },
            );
        }

        file.keep_newest(3);

        let mut kept: Vec<_> = file.entries.values().map(|verdict| verdict.at_ms).collect();
        kept.sort_unstable();
        assert_eq!(kept, [7, 8, 9]);
        file.keep_newest(0);
        assert!(file.entries.is_empty());
    }

    #[test]
    fn a_version_still_being_scanned_or_unknown_has_no_verdict_unless_the_policy_blocks_it() {
        let of = |alerts: Vec<Alert>| {
            CachedVerdict::of(
                &Answer {
                    rows: vec![Row::Artifact {
                        alerts: Some(alerts),
                    }],
                },
                1,
            )
        };

        assert!(of(vec![alert(Some("pendingScan"), Some(AlertAction::Ignore))]).no_verdict);
        assert!(of(vec![alert(Some("notFound"), Some(AlertAction::Ignore))]).no_verdict);
        assert!(
            of(vec![
                alert(Some("pendingScan"), Some(AlertAction::Monitor)),
                alert(Some("criticalCVE"), Some(AlertAction::Warn)),
            ])
            .no_verdict
        );
        let blocked = of(vec![
            alert(Some("pendingScan"), Some(AlertAction::Ignore)),
            alert(Some("malware"), Some(AlertAction::Error)),
        ]);
        assert!(!blocked.no_verdict);
        assert_eq!(blocked.block, ["malware"]);
        assert_eq!(
            of(vec![alert(Some("pendingScan"), Some(AlertAction::Error))]).block,
            ["pendingScan"]
        );
        let warned = of(vec![alert(Some("criticalCVE"), Some(AlertAction::Warn))]);
        assert!(!warned.no_verdict);
        assert_eq!(warned.warn, ["criticalCVE"]);
    }

    #[test]
    fn no_verdict_never_replaces_a_fresh_verdict() {
        let (home, _env) = isolated_home();
        let cache = VerdictCache::open("no-verdict-test").unwrap();
        let now = now_ms();
        let blocked = |at_ms| CachedVerdict {
            at_ms,
            block: vec!["malware".to_string()],
            ..CachedVerdict::default()
        };

        cache.merge(vec![("evil@1".into(), blocked(now - 10))], None, now);
        cache.merge(
            vec![("evil@1".into(), CachedVerdict::no_verdict(now - 5))],
            None,
            now,
        );
        assert_eq!(cache.read(now).entries["evil@1"].block, ["malware"]);

        let mut state = LedgerState::default();
        let mut saved = Vec::new();
        state.record("evil@1".into(), blocked(now - 10), now, &mut saved);
        state.record(
            "evil@1".into(),
            CachedVerdict::no_verdict(now),
            now,
            &mut saved,
        );
        assert_eq!(state.verdicts["evil@1"].block, ["malware"]);
        assert_eq!(saved.len(), 1);
        state.record(
            "old@1".into(),
            blocked(now - VERDICT_TTL_MS),
            now,
            &mut saved,
        );
        state.record(
            "old@1".into(),
            CachedVerdict::no_verdict(now),
            now,
            &mut saved,
        );
        assert!(state.verdicts["old@1"].no_verdict);
        drop(home);
    }

    #[tokio::test]
    async fn the_gate_asks_nothing_once_the_check_in_front_of_it_blocked() {
        let (_home, _env) = isolated_home();
        let server = socket_api(&[], 0).await;
        let stopped = tokio_util::sync::CancellationToken::new();
        let (gate, selected_tx, mut fetch_rx) =
            gate_for_seeded(active(&server), None, Some(stopped.clone()));

        selected_tx.send(selected("fresh")).await.unwrap();
        stopped.cancel();
        drop(selected_tx);
        let verdicts = gate
            .finish(releases(&[("unseen", "1.0.0")]), false)
            .settle()
            .await;

        assert!(fetch_rx.recv().await.is_none());
        assert_eq!(verdicts.request_count, 0);
        assert!(asked_purls(&server).await.is_empty());
    }

    #[tokio::test]
    async fn once_stopped_the_gate_passes_on_nothing_more_even_versions_already_answered() {
        let (_home, _env) = isolated_home();
        let server = socket_api(&[CLEAN_ROW], 1).await;
        let firewall = active(&server);
        check(firewall.clone(), releases(&[("fine", "3.0.0")]), false).await;
        let stopped = tokio_util::sync::CancellationToken::new();
        let (gate, selected_tx, mut fetch_rx) =
            gate_for_seeded(firewall, None, Some(stopped.clone()));

        stopped.cancel();
        selected_tx
            .send(lpm_resolver::SelectedPackageEvent {
                version: "3.0.0".to_string(),
                ..selected("fine")
            })
            .await
            .unwrap();
        drop(selected_tx);
        gate.finish(Vec::new(), false).settle().await;

        assert!(fetch_rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn a_gate_whose_stop_token_stays_uncancelled_asks_about_what_it_held() {
        let (_home, _env) = isolated_home();
        let server = socket_api(&[A_ROW], 1).await;
        let stopped = tokio_util::sync::CancellationToken::new();
        let (gate, selected_tx, mut fetch_rx) =
            gate_for_seeded(active(&server), None, Some(stopped.clone()));

        selected_tx.send(selected("a")).await.unwrap();
        drop(selected_tx);
        let verdicts = gate.finish(Vec::new(), false).settle().await;

        assert_eq!(verdicts.request_count, 1);
        assert_eq!(fetch_rx.recv().await.unwrap().name, "a");
        assert!(!stopped.is_cancelled());
    }

    #[tokio::test]
    async fn checks_in_one_scope_share_the_socket_dev_endpoint_they_resolve() {
        let _env = crate::test_env::ScopedEnv::set([
            ("SOCKET_CLI_API_TOKEN", "scope-token".into()),
            ("LPM_SOCKET_API_URL", "".into()),
        ]);

        let (first, second) = SocketScope::run(SocketScope::new(), async {
            (SocketScope::resolve(), SocketScope::resolve())
        })
        .await;
        let outside = SocketScope::resolve();

        let (Some(Ok(first)), Some(Ok(second)), Some(Ok(outside))) = (first, second, outside)
        else {
            panic!("a token in the environment resolves an endpoint");
        };
        assert!(Arc::ptr_eq(&first, &second));
        assert!(!Arc::ptr_eq(&first, &outside));
    }

    #[tokio::test]
    async fn sync_socket_scope_reuses_resolved_endpoint_across_sync_and_async_handoff() {
        let scope = SocketScope::new();
        let sync_first = {
            let _env = crate::test_env::ScopedEnv::set([
                ("SOCKET_CLI_API_TOKEN", "initial-scope-token".into()),
                ("LPM_SOCKET_API_URL", "".into()),
            ]);
            SocketScope::run_sync(&scope, SocketScope::resolve)
        };

        let _changed = crate::test_env::ScopedEnv::set([
            ("SOCKET_CLI_API_TOKEN", "changed-scope-token".into()),
            ("LPM_SOCKET_API_URL", "".into()),
        ]);
        let sync_second = SocketScope::run_sync(&scope, SocketScope::resolve);
        let async_handed_off =
            SocketScope::run(Arc::clone(&scope), async { SocketScope::resolve() }).await;

        let (Some(Ok(sync_first)), Some(Ok(sync_second)), Some(Ok(async_handed_off))) =
            (sync_first, sync_second, async_handed_off)
        else {
            panic!("a token in the environment resolves an endpoint");
        };
        assert!(Arc::ptr_eq(&sync_first, &sync_second));
        assert!(Arc::ptr_eq(&sync_first, &async_handed_off));
        assert_eq!(
            sync_first.fingerprint("receipt-v1"),
            async_handed_off.fingerprint("receipt-v1")
        );
    }

    #[tokio::test]
    async fn a_scope_remembers_a_report_that_left_versions_unchecked_until_asked() {
        let firewall = SocketFirewall::MissingToken;
        let (clean, unchecked, asked_again) = SocketScope::run(SocketScope::new(), async {
            SocketVerdicts::new(&firewall).report(true).unwrap();
            let clean = SocketScope::take_left_unchecked();
            let mut verdicts = SocketVerdicts::new(&firewall);
            verdicts.leave_unchecked(1, "Socket.dev is down");
            verdicts.report(true).unwrap();
            (
                clean,
                SocketScope::take_left_unchecked(),
                SocketScope::take_left_unchecked(),
            )
        })
        .await;

        assert!(!clean);
        assert!(unchecked);
        assert!(!asked_again);
        assert!(!SocketScope::take_left_unchecked());
    }

    #[test]
    fn a_cached_install_names_the_socket_dev_state_it_was_made_under_without_the_token() {
        let with_token = |token: &str| {
            SocketFirewall::Active(Arc::new(Endpoint::for_test(
                "https://api.socket.dev/v0".to_string(),
                token,
            )))
        };
        let identities = [
            SocketFirewall::Off,
            SocketFirewall::MissingToken,
            SocketFirewall::Unusable("unusable".into()),
            with_token("first-secret"),
            with_token("second-secret"),
        ]
        .map(|firewall| firewall.receipt_identity());

        let distinct: HashSet<_> = identities.iter().collect();
        assert_eq!(distinct.len(), identities.len(), "{identities:?}");
        assert!(
            identities
                .iter()
                .all(|identity| !identity.contains("secret"))
        );
    }

    #[test]
    fn the_report_names_the_api_asked_instead_of_socket_dev() {
        let overridden = SocketFirewall::Active(Arc::new(Endpoint::for_test(
            "http://127.0.0.1:9/v0".to_string(),
            "token",
        )));

        assert_eq!(
            SocketVerdicts::new(&overridden).to_json()["api_override"],
            "http://127.0.0.1:9"
        );
        assert_eq!(
            SocketVerdicts::new(&SocketFirewall::MissingToken).to_json()["api_override"],
            serde_json::Value::Null
        );
    }

    #[test]
    fn a_merge_that_runs_late_keeps_answers_written_after_it_was_started() {
        let (home, _env) = isolated_home();
        let cache = VerdictCache::open("late-merge-test").unwrap();
        let started = now_ms();
        std::thread::sleep(Duration::from_millis(5));
        let written = now_ms();

        cache.merge(
            vec![(
                "evil@1".into(),
                CachedVerdict {
                    at_ms: written,
                    block: vec!["malware".to_string()],
                    ..CachedVerdict::default()
                },
            )],
            None,
            written,
        );
        cache.merge(
            vec![(
                "fine@1".into(),
                CachedVerdict {
                    at_ms: started,
                    ..CachedVerdict::default()
                },
            )],
            None,
            started,
        );

        let file = cache.read(now_ms());
        assert_eq!(file.entries["evil@1"].block, ["malware"]);
        assert!(file.entries.contains_key("fine@1"));
        drop(home);
    }

    #[tokio::test]
    async fn a_check_that_asked_settles_without_waiting_for_the_next_checks_request() {
        let (_home, _env) = isolated_home();
        let server = MockServer::start().await;
        organizations(&server).await;
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/purl"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(A_ROW)
                    .set_delay(Duration::from_secs(1)),
            )
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/purl"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(B_ROW)
                    .set_delay(Duration::from_secs(60)),
            )
            .mount(&server)
            .await;
        let firewall = active(&server);
        let ledger = Ledger::for_endpoint(endpoint_of(&firewall)).await;

        let first = tokio::spawn(check(firewall.clone(), releases(&[("a", "1.0.0")]), false));
        first_lookup_sent(&server).await;
        let second = tokio::spawn(check(firewall.clone(), releases(&[("b", "1.0.0")]), false));
        eventually(|| lock(&ledger.state).queued.contains("b@1.0.0")).await;

        let first = tokio::time::timeout(Duration::from_secs(10), first)
            .await
            .expect("the first check settles once its own request is answered")
            .unwrap();
        second.abort();

        assert_eq!(first.request_count, 1);
        assert_eq!(first.unchecked_count, 0);
    }

    #[test]
    fn concurrent_merges_keep_every_answer_the_newer_of_two_and_the_later_wait() {
        let (home, _env) = isolated_home();
        let cache = VerdictCache::open("merge-test").unwrap();
        let now = now_ms();
        let verdict = |at_ms, block: &[&str]| CachedVerdict {
            at_ms,
            block: block.iter().map(|alert| (*alert).to_string()).collect(),
            ..CachedVerdict::default()
        };

        cache.merge(
            vec![("a@1".into(), verdict(now - 5, &["malware"]))],
            Some(now + 1_000),
            now,
        );
        cache.merge(
            vec![
                ("b@1".into(), verdict(now - 4, &[])),
                ("a@1".into(), verdict(now - 9, &[])),
            ],
            Some(now + 500),
            now,
        );

        let file = cache.read(now);
        assert_eq!(file.entries["a@1"].block, ["malware"]);
        assert!(file.entries.contains_key("b@1"));
        assert_eq!(file.quota_wait_until_ms, Some(now + 1_000));
        drop(home);
    }

    #[cfg(unix)]
    #[test]
    fn healing_a_cache_others_could_write_keeps_the_answers_just_fetched() {
        use std::os::unix::fs::PermissionsExt as _;

        let (home, _env) = isolated_home();
        let cache = VerdictCache::open("heal-test").unwrap();
        let now = now_ms();
        cache.merge(
            vec![(
                "planted@1".into(),
                CachedVerdict {
                    at_ms: now,
                    ..CachedVerdict::default()
                },
            )],
            None,
            now,
        );
        std::fs::set_permissions(
            home.path().join("cache").join(CACHE_SUBDIR),
            std::fs::Permissions::from_mode(0o777),
        )
        .unwrap();

        cache.merge(
            vec![(
                "fresh@1".into(),
                CachedVerdict {
                    at_ms: now,
                    ..CachedVerdict::default()
                },
            )],
            None,
            now,
        );

        let file = cache.read(now);
        assert!(file.entries.contains_key("fresh@1"));
        assert!(!file.entries.contains_key("planted@1"));
    }

    fn selected(name: &str) -> lpm_resolver::SelectedPackageEvent {
        lpm_resolver::SelectedPackageEvent {
            name: name.to_string(),
            version: "1.0.0".to_string(),
            is_lpm: false,
            tarball_url: None,
            integrity: None,
            unpacked_size: None,
            platform: None,
            node_engine: None,
            optional: false,
        }
    }

    fn gate_for(
        firewall: SocketFirewall,
    ) -> (
        SocketGate,
        tokio::sync::mpsc::Sender<lpm_resolver::SelectedPackageEvent>,
        tokio::sync::mpsc::Receiver<lpm_resolver::SelectedPackageEvent>,
    ) {
        gate_for_seeded(firewall, None, None)
    }

    fn gate_for_seeded(
        firewall: SocketFirewall,
        precheck: Option<&SocketPrecheck>,
        upstream_blocked: Option<tokio_util::sync::CancellationToken>,
    ) -> (
        SocketGate,
        tokio::sync::mpsc::Sender<lpm_resolver::SelectedPackageEvent>,
        tokio::sync::mpsc::Receiver<lpm_resolver::SelectedPackageEvent>,
    ) {
        let client = Arc::new(lpm_registry::RegistryClient::new().with_base_url("https://lpm.dev"));
        let (selected_tx, selected_rx) = tokio::sync::mpsc::channel(16);
        let (fetch_tx, fetch_rx) = tokio::sync::mpsc::channel(16);
        let gate = spawn_gate(
            firewall,
            selected_rx,
            fetch_tx,
            GateContext {
                route_table: lpm_registry::RouteTable::from_mode_only(
                    lpm_registry::RouteMode::Direct,
                ),
                client,
                offline: false,
                upstream_blocked,
            },
            precheck,
        );
        (gate, selected_tx, fetch_rx)
    }

    #[tokio::test]
    async fn the_gate_passes_known_versions_at_once_and_asks_about_the_rest_when_resolution_ends() {
        let (_home, _env) = isolated_home();
        let server = socket_api(
            &[
                r#"{"type":"npm","name":"known","version":"1.0.0"}"#,
                r#"{"type":"npm","name":"fresh","version":"1.0.0"}"#,
            ],
            2,
        )
        .await;
        let firewall = active(&server);
        check(firewall.clone(), releases(&[("known", "1.0.0")]), false).await;
        let (gate, selected_tx, mut fetch_rx) = gate_for(firewall);

        for name in ["known", "fresh", "@lpm.dev/acme.tool"] {
            selected_tx.send(selected(name)).await.unwrap();
        }
        let mut passed = Vec::new();
        for _ in 0..2 {
            passed.push(fetch_rx.recv().await.unwrap().name);
        }
        assert_eq!(passed, ["known", "@lpm.dev/acme.tool"]);
        assert!(fetch_rx.try_recv().is_err(), "fresh waits for Socket.dev");

        drop(selected_tx);
        let verdicts = gate
            .finish(releases(&[("known", "1.0.0"), ("late", "1.0.0")]), true)
            .settle()
            .await;

        assert_eq!(fetch_rx.recv().await.unwrap().name, "fresh");
        assert!(fetch_rx.recv().await.is_none());
        assert_eq!(verdicts.request_count, 1);
        assert_eq!(verdicts.cache_hit_count, 1);
        assert_eq!(verdicts.checked_count, 3);
        assert_eq!(
            verdicts.unchecked_count, 1,
            "late was never selected: {verdicts:?}"
        );
    }

    #[tokio::test]
    async fn after_a_block_the_gate_passes_nothing_more() {
        let (_home, _env) = isolated_home();
        let server = socket_api(
            &[
                MALWARE_ROW,
                r#"{"type":"npm","name":"clean","version":"1.0.0"}"#,
            ],
            1,
        )
        .await;
        let firewall = active(&server);
        check(
            firewall.clone(),
            releases(&[("evil", "1.0.0"), ("clean", "1.0.0")]),
            false,
        )
        .await;
        let (gate, selected_tx, mut fetch_rx) = gate_for(firewall);

        for name in ["evil", "clean", "fresh"] {
            selected_tx.send(selected(name)).await.unwrap();
        }
        drop(selected_tx);
        let verdicts = gate.finish(Vec::new(), true).settle().await;

        assert!(
            fetch_rx.recv().await.is_none(),
            "nothing reaches the downloader"
        );
        assert_eq!(verdicts.blocked.len(), 1);
    }

    #[tokio::test]
    async fn dropping_a_finished_gates_check_stops_the_gate() {
        let (_home, _env) = isolated_home();
        let server = socket_api(&[], 0).await;
        let (gate, selected_tx, _fetch_rx) = gate_for(active(&server));
        let check = gate.finish(Vec::new(), false);

        drop(check);
        let stopped = tokio::time::timeout(Duration::from_secs(5), async {
            while selected_tx.send(selected("after")).await.is_ok() {
                tokio::task::yield_now().await;
            }
        })
        .await;

        assert!(
            stopped.is_ok(),
            "the gate stops listening once its check is dropped"
        );
    }

    #[test]
    fn an_unset_setting_runs_with_the_managed_or_approved_firewall_without_asking() {
        use crate::security_approval::test_support::test_env_answering;

        let home = tempfile::tempdir().unwrap();
        let project = home.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let _unattended = test_env_answering(home.path(), None);
        let empty = GlobalConfig::empty();

        std::fs::write(
            home.path().join("managed-security-policy.toml"),
            "[socket]\nfirewall = true\n",
        )
        .unwrap();
        assert!(SocketFirewall::authorize(&empty, &project, true).unwrap());

        std::fs::remove_file(home.path().join("managed-security-policy.toml")).unwrap();
        crate::security_approval::persist_authorized_posture(
            &crate::security_approval::AuthorizedPosture {
                socket_firewall: true,
                ..crate::security_approval::AuthorizedPosture::default()
            },
        )
        .unwrap();
        assert!(SocketFirewall::authorize(&empty, &project, true).unwrap());

        let explicit_off: toml::Value = toml::from_str("[socket]\nfirewall = false\n").unwrap();
        let explicit_off = GlobalConfig::from_table(explicit_off.as_table().unwrap().clone());
        assert!(matches!(
            SocketFirewall::authorize(&explicit_off, &project, true),
            Err(LpmError::SecurityApprovalRequired(_))
        ));
    }

    const EVIL_URL: &str = "https://registry.npmjs.org/evil/-/evil-1.0.0.tgz";
    const OLD_URL: &str = "https://registry.npmjs.org/old/-/old-2.0.0.tgz";

    #[tokio::test]
    async fn a_tarball_url_the_policy_blocks_stops_the_precheck() {
        let (_home, _env) = isolated_home();
        let server = socket_api(&[MALWARE_ROW], 1).await;

        let precheck = precheck_tarball_urls(
            &active(&server),
            [
                ("evil", EVIL_URL),
                ("elsewhere", "https://example.com/x-1.0.0.tgz"),
            ],
            true,
        )
        .await;

        let Err(LpmError::SocketFirewallBlocked(context)) = precheck else {
            panic!("expected a block, got {precheck:?}");
        };
        assert_eq!(context.packages.len(), 1);
        assert_eq!(context.packages[0].name, "evil");
    }

    #[tokio::test]
    async fn the_install_counts_a_precheck_in_without_asking_about_its_versions_again() {
        let (_home, _env) = isolated_home();
        let server = socket_api(&[CVE_ROW, CLEAN_ROW], 2).await;
        let firewall = active(&server);

        let precheck = precheck_tarball_urls(&firewall, [("old", OLD_URL)], true)
            .await
            .unwrap();
        assert!(precheck.is_some());
        let verdicts = SocketGate::with_precheck(None, &firewall, precheck)
            .expect("a precheck makes a gate")
            .finish(releases(&[("old", "2.0.0"), ("fine", "3.0.0")]), false)
            .settle()
            .await;

        assert_eq!(verdicts.checked_count, 2);
        assert_eq!(verdicts.request_count, 2);
        assert_eq!(verdicts.cache_hit_count, 0);
        assert_eq!(verdicts.warned.len(), 1);
        assert_eq!(verdicts.warned[0].coordinate(), "old@2.0.0");
        let asked = server.received_requests().await.unwrap();
        let second: serde_json::Value =
            serde_json::from_slice(&asked.last().unwrap().body).unwrap();
        assert_eq!(
            second["components"],
            serde_json::json!([{ "purl": "pkg:npm/fine@3.0.0" }])
        );
    }

    #[tokio::test]
    async fn a_gate_seeded_by_a_precheck_does_not_count_its_versions_twice() {
        let (_home, _env) = isolated_home();
        let server = socket_api(&[CVE_ROW], 1).await;
        let firewall = active(&server);
        let precheck = precheck_tarball_urls(&firewall, [("old", OLD_URL)], true)
            .await
            .unwrap();
        let (gate, selected_tx, mut fetch_rx) =
            gate_for_seeded(firewall.clone(), precheck.as_ref(), None);

        selected_tx
            .send(lpm_resolver::SelectedPackageEvent {
                version: "2.0.0".to_string(),
                ..selected("old")
            })
            .await
            .unwrap();
        drop(selected_tx);
        assert_eq!(fetch_rx.recv().await.unwrap().name, "old");
        let verdicts = SocketGate::with_precheck(Some(gate), &firewall, precheck)
            .unwrap()
            .finish(releases(&[("old", "2.0.0")]), false)
            .settle()
            .await;

        assert_eq!(verdicts.checked_count, 1);
        assert_eq!(verdicts.request_count, 1);
        assert_eq!(verdicts.warned.len(), 1);
    }

    #[tokio::test]
    async fn an_unrecognized_npm_url_is_refused_only_when_the_firewall_asks() {
        let unrecognized = [("evil", "https://registry.npmjs.org/evil/-/evil-latest.tgz")];

        let refused = precheck_tarball_urls(
            &SocketFirewall::Active(Arc::new(Endpoint::for_test(
                "http://127.0.0.1:9/v0".to_string(),
                "unused-token",
            ))),
            unrecognized,
            true,
        )
        .await;
        let Err(LpmError::InstallPolicy(message)) = refused else {
            panic!("expected a refusal, got {refused:?}");
        };
        assert!(
            message.contains("'evil' (https://registry.npmjs.org)"),
            "{message}"
        );

        for firewall in [
            SocketFirewall::Off,
            SocketFirewall::MissingToken,
            SocketFirewall::Unusable("no".into()),
        ] {
            assert!(
                precheck_tarball_urls(&firewall, unrecognized, true)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[test]
    fn a_fetch_checks_the_version_a_public_npm_tarball_url_names_not_the_one_the_lockfile_claims() {
        let mut materialization = SocketMaterialization {
            firewall: SocketFirewall::Active(Arc::new(Endpoint::for_test(
                "http://127.0.0.1:9/v0".to_string(),
                "unused-token",
            ))),
            packages: releases(&[("fine", "3.0.0")]),
        };

        materialization
            .add_tarball_urls([
                ("nice", EVIL_URL),
                ("fine", "https://registry.npmjs.org/fine/-/fine-3.0.0.tgz"),
                ("other", "https://example.com/other-1.0.0.tgz"),
            ])
            .unwrap();

        assert_eq!(
            materialization.packages,
            releases(&[("fine", "3.0.0"), ("evil", "1.0.0")])
        );
        assert!(matches!(
            materialization.add_tarball_urls([("x", "https://registry.npmjs.org/x/-/y.tgz")]),
            Err(LpmError::InstallPolicy(_))
        ));
    }

    #[test]
    fn a_quota_wait_in_the_past_or_too_far_ahead_is_ignored() {
        let now = 1_000_000_000;
        assert_eq!(quota_wait_ms(Some(now + 5), now), Some(5));
        assert_eq!(quota_wait_ms(Some(now), now), None);
        assert_eq!(quota_wait_ms(Some(now + MAX_QUOTA_WAIT_MS + 1), now), None);
        assert_eq!(quota_wait_ms(None, now), None);
    }
}
