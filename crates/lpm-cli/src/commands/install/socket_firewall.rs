//! The Socket.dev firewall: before a command downloads npm packages, it asks
//! Socket.dev what the organization's security policy does about each
//! version, stops on any alert the policy acts on with `error`, and warns on
//! those it acts on with `warn`. When Socket.dev can't answer, the command
//! goes on and says which packages went unchecked.
//!
//! Every request spends the organization's API quota, so a command asks
//! once for its whole package set, at most 1024 versions a request, and
//! answers stay in a private cache for an hour; a quota refusal is kept too,
//! so the commands after it don't ask again until it passes.

use super::InstallPackage;
use crate::commands::config::GlobalConfig;
use crate::install_ui;
use crate::output;
use crate::socket_dev::{AlertAction, Answer, Endpoint, Query, Row};
use lpm_common::LpmError;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::{Duration, Instant};

/// The longest one check may wait for Socket.dev before the command goes on
/// without its answers.
const ROUND_DEADLINE: Duration = Duration::from_secs(20);
const VERDICT_TTL_MS: u64 = 60 * 60 * 1000;
const DEFAULT_QUOTA_WAIT_MS: u64 = 15 * 60 * 1000;
const MIN_QUOTA_WAIT_MS: u64 = 60 * 1000;
const MAX_QUOTA_WAIT_MS: u64 = 24 * 60 * 60 * 1000;
const MAX_CACHE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_CACHE_ENTRIES: usize = 50_000;
const CACHE_SUBDIR: &str = "socket-dev-verdicts";
const CACHE_VERSION: u8 = 1;
/// The most warned versions a command lists; `--json` reports every one.
const MAX_LISTED_WARNINGS: usize = 20;
const MISSING_TOKEN_WARNING: &str = "Socket.dev Firewall is on, but no Socket.dev token is set; packages aren't checked (run `lpm login --socket`)";

/// Whether a command checks packages with Socket.dev.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SocketFirewall {
    Off,
    /// On, but with no Socket.dev token to ask with: nothing is asked, and
    /// the command says so.
    MissingToken,
    Active,
}

impl SocketFirewall {
    /// The firewall a command in `project_dir` runs with, after checking that
    /// turning it off there is approved.
    pub(crate) fn resolve(
        global: &GlobalConfig,
        project_dir: &Path,
        json_output: bool,
    ) -> Result<Self, LpmError> {
        Ok(if !Self::authorize(global, project_dir, json_output)? {
            Self::Off
        } else if crate::socket_dev::token_is_set() {
            Self::Active
        } else {
            Self::MissingToken
        })
    }

    /// Whether the firewall is on for a command in `project_dir`, after
    /// checking that turning it off there is approved; an install with
    /// nothing to download checks only this.
    pub(crate) fn authorize(
        global: &GlobalConfig,
        project_dir: &Path,
        json_output: bool,
    ) -> Result<bool, LpmError> {
        let request = crate::socket_config::firewall_request(global)?;
        crate::security_approval::ensure_runtime_socket_firewall_authorized(
            project_dir,
            json_output,
            request,
        )?;
        Ok(request.enabled)
    }

    #[inline]
    pub(crate) fn is_active(self) -> bool {
        matches!(self, Self::Active)
    }

    /// Says, once a command is about to install packages, that the firewall
    /// is on but checks nothing without a token.
    pub(crate) fn warn_when_unchecked(self, json_output: bool) {
        if self == Self::MissingToken && !json_output {
            output::warn(MISSING_TOKEN_WARNING);
        }
    }
}

/// The npm releases among `packages` that Socket.dev can answer for: public
/// npm versions for this platform, each once, in order.
pub(super) fn socket_packages(
    packages: &[InstallPackage],
    route_table: &lpm_registry::RouteTable,
    client: &lpm_registry::RegistryClient,
) -> Vec<(String, String)> {
    let mut seen = HashSet::with_capacity(packages.len());
    let mut selected = Vec::with_capacity(packages.len());
    for package in packages {
        let Some(release) = super::firewall::npm_firewall_package(
            package,
            route_table,
            client,
            super::firewall::NpmFirewallLookupMode::PackageOnly,
        ) else {
            continue;
        };
        if seen.insert((release.name.clone(), release.version.clone())) {
            selected.push((release.name, release.version));
        }
    }
    selected
}

/// The Socket.dev firewall for a command that downloads packages itself, as
/// `lpm download`, `lpm fetch` and a source `lpm add` do.
pub(crate) struct SocketMaterialization {
    firewall: SocketFirewall,
    packages: Vec<(String, String)>,
}

impl SocketMaterialization {
    /// The firewall for downloading `packages` in `project_dir`; the same
    /// public npm versions the LPM Firewall checks there.
    pub(crate) fn prepare(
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
            .filter(|release| seen.insert(release.clone()))
            .collect();
        Ok(Self { firewall, packages })
    }

    #[inline]
    pub(crate) fn is_active(&self) -> bool {
        self.firewall.is_active() && !self.packages.is_empty()
    }

    /// Checks the packages before they download: a block ends the command,
    /// and a firewall that is on reports what it found in `--json`.
    pub(crate) async fn check(
        self,
        json_output: bool,
    ) -> Result<Option<serde_json::Value>, LpmError> {
        if self.packages.is_empty() {
            return Ok(None);
        }
        self.firewall.warn_when_unchecked(json_output);
        let firewall = self.firewall;
        let verdicts = check(firewall, self.packages, false)
            .await
            .report(json_output)?;
        Ok((firewall != SocketFirewall::Off).then(|| verdicts.to_json()))
    }
}

/// A version the organization's policy acts on, with the alert types.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Flagged {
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
pub(crate) struct SocketVerdicts {
    firewall: SocketFirewall,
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
    fn new(firewall: SocketFirewall, checked_count: usize) -> Self {
        Self {
            firewall,
            checked_count,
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
    pub(crate) fn skipped(firewall: SocketFirewall) -> Self {
        Self::new(firewall, 0)
    }

    fn apply(&mut self, name: &str, version: &str, verdict: &CachedVerdict) {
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

    fn leave_unchecked(&mut self, count: usize, reason: String) {
        self.unchecked_count = count;
        self.unchecked_reason = Some(reason);
    }

    /// Adds what a later check of other versions found.
    fn absorb(&mut self, other: Self) {
        self.checked_count += other.checked_count;
        self.cache_hit_count += other.cache_hit_count;
        self.request_count += other.request_count;
        self.warned.extend(other.warned);
        self.blocked.extend(other.blocked);
        self.unchecked_count += other.unchecked_count;
        if self.unchecked_reason.is_none() {
            self.unchecked_reason = other.unchecked_reason;
        }
        self.elapsed_ms += other.elapsed_ms;
    }

    /// Reports what the check found: the packages it couldn't check and
    /// those the policy warns about, then the blocked ones as the error that
    /// stops the command.
    pub(crate) fn report(self, json_output: bool) -> Result<Self, LpmError> {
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

    pub(crate) fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "enabled": self.firewall != SocketFirewall::Off,
            "token_set": self.firewall == SocketFirewall::Active,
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
    pub(crate) fn elapsed_ms(&self) -> u64 {
        self.elapsed_ms
    }
}

/// A check running alongside the rest of the command; dropping it stops the
/// request.
pub(crate) struct SocketCheck {
    firewall: SocketFirewall,
    package_count: usize,
    handle: Option<tokio::task::JoinHandle<SocketVerdicts>>,
}

impl SocketCheck {
    /// What the check found, once it settles.
    pub(crate) async fn settle(mut self) -> SocketVerdicts {
        let (firewall, package_count) = (self.firewall, self.package_count);
        match self.handle.take() {
            Some(handle) => handle.await.unwrap_or_else(|error| {
                let mut verdicts = SocketVerdicts::new(firewall, package_count);
                verdicts.leave_unchecked(
                    package_count,
                    format!("the Socket.dev check stopped: {error}"),
                );
                verdicts
            }),
            None => SocketVerdicts::skipped(firewall),
        }
    }
}

impl Drop for SocketCheck {
    fn drop(&mut self) {
        if let Some(handle) = &self.handle {
            handle.abort();
        }
    }
}

/// The Socket.dev firewall between the resolver and the downloader: a
/// version Socket.dev already answered for within the hour goes on to
/// download as soon as it is selected, unless the policy blocks it; the rest
/// wait until resolution ends and are asked about together, which spends
/// no more quota than checking after resolution would.
pub(super) struct SocketGate {
    firewall: SocketFirewall,
    handle: Option<tokio::task::JoinHandle<(SocketVerdicts, HashSet<String>)>>,
}

impl Drop for SocketGate {
    fn drop(&mut self) {
        if let Some(handle) = &self.handle {
            handle.abort();
        }
    }
}

impl SocketGate {
    /// The check of everything the install resolved: what the gate decided,
    /// and a check of the `packages` it never saw, so no version reaches the
    /// downloader unchecked whichever way the resolver reported it.
    pub(super) fn finish(mut self, packages: Vec<(String, String)>, offline: bool) -> SocketCheck {
        let firewall = self.firewall;
        let package_count = packages.len();
        let gate = self.handle.take();
        SocketCheck {
            firewall,
            package_count,
            handle: Some(tokio::spawn(async move {
                let (mut verdicts, covered) = match gate {
                    Some(gate) => gate.await.unwrap_or_else(|error| {
                        let mut verdicts = SocketVerdicts::new(firewall, 0);
                        verdicts.leave_unchecked(
                            package_count,
                            format!("the Socket.dev check stopped: {error}"),
                        );
                        (verdicts, HashSet::new())
                    }),
                    None => (SocketVerdicts::new(firewall, 0), HashSet::new()),
                };
                let unseen: Vec<_> = packages
                    .into_iter()
                    .filter(|(name, version)| !covered.contains(&entry_key(name, version)))
                    .collect();
                if !unseen.is_empty() {
                    verdicts.absorb(check(firewall, unseen, offline).await);
                }
                verdicts
            })),
        }
    }
}

/// Starts a [`SocketGate`] that passes the resolver's selected versions from
/// `selected_rx` on to `fetch_tx`; versions Socket.dev can't answer for,
/// such as `@lpm.dev` packages, pass at once.
pub(super) fn spawn_gate(
    firewall: SocketFirewall,
    selected_rx: tokio::sync::mpsc::Receiver<lpm_resolver::SelectedPackageEvent>,
    fetch_tx: tokio::sync::mpsc::Sender<lpm_resolver::SelectedPackageEvent>,
    route_table: lpm_registry::RouteTable,
    client: std::sync::Arc<lpm_registry::RegistryClient>,
    offline: bool,
) -> SocketGate {
    SocketGate {
        firewall,
        handle: Some(tokio::spawn(run_gate(
            firewall,
            selected_rx,
            fetch_tx,
            route_table,
            client,
            offline,
        ))),
    }
}

/// Passes `event` on unless the downloader already stopped listening.
async fn forward(
    fetch_tx: &tokio::sync::mpsc::Sender<lpm_resolver::SelectedPackageEvent>,
    downstream_open: &mut bool,
    event: lpm_resolver::SelectedPackageEvent,
) {
    if *downstream_open && fetch_tx.send(event).await.is_err() {
        *downstream_open = false;
    }
}

async fn run_gate(
    firewall: SocketFirewall,
    mut selected_rx: tokio::sync::mpsc::Receiver<lpm_resolver::SelectedPackageEvent>,
    fetch_tx: tokio::sync::mpsc::Sender<lpm_resolver::SelectedPackageEvent>,
    route_table: lpm_registry::RouteTable,
    client: std::sync::Arc<lpm_registry::RegistryClient>,
    offline: bool,
) -> (SocketVerdicts, HashSet<String>) {
    let mut verdicts = SocketVerdicts::new(firewall, 0);
    let mut covered = HashSet::new();
    let endpoint = Endpoint::resolve();
    let cache = endpoint.as_ref().ok().and_then(VerdictCache::open);
    let mut cached = cache
        .as_ref()
        .map(|cache| cache.read(now_ms()))
        .unwrap_or_default();
    let mut downstream_open = true;
    let mut held = Vec::new();
    let mut uncached = Vec::new();
    while let Some(event) = selected_rx.recv().await {
        let Some(release) = super::firewall::npm_firewall_package_from_selected_event(
            &event,
            &route_table,
            &client,
            super::firewall::NpmFirewallLookupMode::PackageOnly,
        ) else {
            forward(&fetch_tx, &mut downstream_open, event).await;
            continue;
        };
        let key = entry_key(&release.name, &release.version);
        let first = covered.insert(key.clone());
        if first {
            verdicts.checked_count += 1;
        }
        match cached.entries.get(&key) {
            Some(verdict) => {
                if first {
                    verdicts.cache_hit_count += 1;
                    verdicts.apply(&release.name, &release.version, verdict);
                }
                if verdict.block.is_empty() {
                    forward(&fetch_tx, &mut downstream_open, event).await;
                }
            }
            None => {
                if first {
                    uncached.push((release.name, release.version));
                }
                held.push((key, event));
            }
        }
    }
    if !uncached.is_empty() {
        let asked = Instant::now();
        let now = now_ms();
        match &endpoint {
            Err(failure) => verdicts.leave_unchecked(uncached.len(), failure.reason.clone()),
            Ok(_) if offline => {
                verdicts.leave_unchecked(uncached.len(), "LPM is offline".into());
            }
            Ok(endpoint) => match cached.quota_wait_ms(now) {
                Some(wait_ms) => {
                    verdicts.leave_unchecked(uncached.len(), quota_wait_reason(wait_ms));
                }
                None => {
                    ask(endpoint, &uncached, &mut cached, &mut verdicts, now).await;
                    if let Some(cache) = &cache {
                        cache.write(cached, now);
                    }
                }
            },
        }
        verdicts.elapsed_ms = elapsed_ms(asked);
    }
    let blocked: HashSet<String> = verdicts
        .blocked
        .iter()
        .map(|flagged| entry_key(&flagged.name, &flagged.version))
        .collect();
    for (key, event) in held {
        if !blocked.contains(&key) {
            forward(&fetch_tx, &mut downstream_open, event).await;
        }
    }
    (verdicts, covered)
}

/// Starts [`check`] on a task of its own, so it runs while the command does
/// other work; a firewall that isn't active starts nothing.
pub(crate) fn spawn_check(
    firewall: SocketFirewall,
    packages: Vec<(String, String)>,
    offline: bool,
) -> SocketCheck {
    SocketCheck {
        firewall,
        package_count: packages.len(),
        handle: (firewall.is_active() && !packages.is_empty())
            .then(|| tokio::spawn(check(firewall, packages, offline))),
    }
}

/// Asks Socket.dev about `packages`, npm names and versions, using what an
/// earlier command learned within the hour; `offline` asks nothing.
pub(crate) async fn check(
    firewall: SocketFirewall,
    packages: Vec<(String, String)>,
    offline: bool,
) -> SocketVerdicts {
    if !firewall.is_active() || packages.is_empty() {
        return SocketVerdicts::new(firewall, 0);
    }
    let started = Instant::now();
    let mut verdicts = SocketVerdicts::new(firewall, packages.len());
    let endpoint = match Endpoint::resolve() {
        Ok(endpoint) => endpoint,
        Err(failure) => {
            verdicts.leave_unchecked(packages.len(), failure.reason);
            verdicts.elapsed_ms = elapsed_ms(started);
            return verdicts;
        }
    };
    let now = now_ms();
    let cache = VerdictCache::open(&endpoint);
    let mut cached = cache
        .as_ref()
        .map(|cache| cache.read(now))
        .unwrap_or_default();
    let mut uncached = Vec::with_capacity(packages.len());
    for (name, version) in packages {
        match cached.entries.get(&entry_key(&name, &version)) {
            Some(verdict) => {
                verdicts.cache_hit_count += 1;
                verdicts.apply(&name, &version, verdict);
            }
            None => uncached.push((name, version)),
        }
    }
    if uncached.is_empty() {
        verdicts.elapsed_ms = elapsed_ms(started);
        return verdicts;
    }
    if offline {
        verdicts.leave_unchecked(uncached.len(), "LPM is offline".into());
    } else if let Some(wait_ms) = cached.quota_wait_ms(now) {
        verdicts.leave_unchecked(uncached.len(), quota_wait_reason(wait_ms));
    } else {
        ask(&endpoint, &uncached, &mut cached, &mut verdicts, now).await;
        if let Some(cache) = &cache {
            cache.write(cached, now);
        }
    }
    verdicts.elapsed_ms = elapsed_ms(started);
    verdicts
}

async fn ask(
    endpoint: &Endpoint,
    uncached: &[(String, String)],
    cached: &mut CacheFile,
    verdicts: &mut SocketVerdicts,
    now: u64,
) {
    let deadline = tokio::time::Instant::now() + ROUND_DEADLINE;
    let lookup = match crate::socket_dev::lookup_in_batches(
        endpoint,
        uncached,
        crate::socket_dev::MAX_PURLS_PER_REQUEST,
        deadline,
        Query::PolicyActions,
    )
    .await
    {
        Ok(lookup) => lookup,
        Err(reason) => {
            verdicts.leave_unchecked(uncached.len(), reason);
            return;
        }
    };
    verdicts.request_count = lookup.requests;
    let mut unanswered = 0;
    for (name, version) in uncached {
        let Some(answer) = lookup.answers.get(&(name.clone(), version.clone())) else {
            unanswered += 1;
            continue;
        };
        let verdict = CachedVerdict::of(answer, now);
        verdicts.apply(name, version, &verdict);
        cached.entries.insert(entry_key(name, version), verdict);
    }
    if let Some(failure) = lookup.failure {
        if failure.rate_limited {
            let wait_ms = failure
                .retry_after
                .map_or(DEFAULT_QUOTA_WAIT_MS, |wait| {
                    u64::try_from(wait.as_millis()).unwrap_or(u64::MAX)
                })
                .clamp(MIN_QUOTA_WAIT_MS, MAX_QUOTA_WAIT_MS);
            cached.quota_wait_until_ms = Some(now.saturating_add(wait_ms));
        }
        verdicts.leave_unchecked(unanswered, failure.reason);
    }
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

/// What the policy does about one version: the alert types it blocks and
/// those it warns about, when Socket.dev said so.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
struct CachedVerdict {
    at_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    block: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    warn: Vec<String>,
}

impl CachedVerdict {
    /// The alerts of every row Socket.dev gave for a version, by the action
    /// the policy takes on each; an alert of no known type still counts.
    fn of(answer: &Answer, at_ms: u64) -> Self {
        let mut block = Vec::new();
        let mut warn = Vec::new();
        for row in &answer.rows {
            let Row::Artifact {
                alerts: Some(alerts),
            } = row
            else {
                continue;
            };
            for alert in alerts {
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
        for alerts in [&mut block, &mut warn] {
            alerts.sort_unstable();
            alerts.dedup();
        }
        Self { at_ms, block, warn }
    }

    fn fresh(&self, now: u64) -> bool {
        self.at_ms <= now && now - self.at_ms < VERDICT_TTL_MS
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
    /// How long the quota stays used up, when it does.
    fn quota_wait_ms(&self, now: u64) -> Option<u64> {
        self.quota_wait_until_ms
            .filter(|until| *until > now && *until - now <= MAX_QUOTA_WAIT_MS)
            .map(|until| until - now)
    }

    /// The file as bytes no larger than the cache allows, keeping the newest
    /// answers.
    fn into_bounded_bytes(mut self, now: u64) -> Option<Vec<u8>> {
        self.entries.retain(|_, verdict| verdict.fresh(now));
        if self.entries.len() > MAX_CACHE_ENTRIES {
            let mut newest: Vec<_> = self.entries.drain().collect();
            newest.sort_unstable_by_key(|(_, verdict)| std::cmp::Reverse(verdict.at_ms));
            newest.truncate(MAX_CACHE_ENTRIES);
            self.entries = newest.into_iter().collect();
        }
        loop {
            let bytes = serde_json::to_vec(&self).ok()?;
            if bytes.len() as u64 <= MAX_CACHE_BYTES {
                return Some(bytes);
            }
            if self.entries.len() <= 1 {
                return None;
            }
            let mut newest: Vec<_> = self.entries.drain().collect();
            newest.sort_unstable_by_key(|(_, verdict)| std::cmp::Reverse(verdict.at_ms));
            newest.truncate(newest.len() / 2);
            self.entries = newest.into_iter().collect();
        }
    }
}

/// The private file that keeps one token's answers.
struct VerdictCache {
    cache_root: std::path::PathBuf,
    filename: String,
}

impl VerdictCache {
    fn open(endpoint: &Endpoint) -> Option<Self> {
        Some(Self {
            cache_root: lpm_common::LpmRoot::from_env().ok()?.cache_root(),
            filename: format!("{}.json", endpoint.fingerprint("verdicts-v1")),
        })
    }

    fn read(&self, now: u64) -> CacheFile {
        let Some(opened) =
            crate::private_cache_dir::open_nofollow(&self.cache_root, CACHE_SUBDIR, false)
        else {
            return CacheFile::default();
        };
        let Some(mut file) = crate::private_cache_dir::read_trusted_file(
            &opened.dir,
            &self.filename,
            MAX_CACHE_BYTES,
        )
        .and_then(|bytes| serde_json::from_slice::<CacheFile>(&bytes).ok())
        .filter(|file| file.version == CACHE_VERSION) else {
            return CacheFile::default();
        };
        file.entries.retain(|_, verdict| verdict.fresh(now));
        file
    }

    fn write(&self, mut file: CacheFile, now: u64) {
        let Some(opened) =
            crate::private_cache_dir::open_nofollow(&self.cache_root, CACHE_SUBDIR, true)
        else {
            return;
        };
        if opened.was_previously_untrusted {
            file.entries.clear();
        }
        file.version = CACHE_VERSION;
        let Some(bytes) = file.into_bounded_bytes(now) else {
            return;
        };
        if let Err(error) =
            crate::private_cache_dir::write_owner_only(&opened.dir, &self.filename, &bytes)
        {
            tracing::debug!(%error, "failed to persist Socket.dev verdict cache");
        }
    }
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
            severity: None,
        }
    }

    fn releases(packages: &[(&str, &str)]) -> Vec<(String, String)> {
        packages
            .iter()
            .map(|(name, version)| ((*name).to_string(), (*version).to_string()))
            .collect()
    }

    /// An isolated LPM home that asks the mock Socket.dev API with a token
    /// from the environment.
    fn socket_env(home: &Path, server: &MockServer) -> crate::test_env::ScopedEnv {
        crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(home.as_os_str().to_owned())),
            ("LPM_FORCE_FILE_AUTH", Some("1".into())),
            ("SOCKET_CLI_API_TOKEN", Some("test-token".into())),
            ("SOCKET_SECURITY_API_TOKEN", None),
            (
                crate::socket_dev::API_OVERRIDE_VARIABLE,
                Some(format!("{}/v0", server.uri()).into()),
            ),
        ])
    }

    async fn socket_api(rows: &[&str], expected_lookups: u64) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v0/organizations"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "organizations": { "1": { "slug": "acme" } }
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/purl"))
            .and(query_param("actions", "error,warn"))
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
        assert_eq!(verdict.at_ms, 7);
        assert_eq!(
            CachedVerdict::of(&Answer::default(), 7),
            CachedVerdict {
                at_ms: 7,
                ..CachedVerdict::default()
            }
        );
    }

    #[tokio::test]
    async fn blocks_and_warnings_come_from_one_request_and_the_next_check_reads_the_cache() {
        let home = tempfile::tempdir().unwrap();
        let server = socket_api(&[MALWARE_ROW, CVE_ROW, CLEAN_ROW], 1).await;
        let _env = socket_env(home.path(), &server);
        let packages = releases(&[("evil", "1.0.0"), ("old", "2.0.0"), ("fine", "3.0.0")]);

        let first = check(SocketFirewall::Active, packages.clone(), false).await;
        let second = check(SocketFirewall::Active, packages, false).await;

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
    async fn a_used_up_quota_goes_on_unchecked_and_spares_the_next_check_the_request() {
        let home = tempfile::tempdir().unwrap();
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v0/organizations"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "organizations": { "1": { "slug": "acme" } }
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/purl"))
            .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "600"))
            .expect(1)
            .mount(&server)
            .await;
        let _env = socket_env(home.path(), &server);
        let packages = releases(&[("evil", "1.0.0")]);

        let first = check(SocketFirewall::Active, packages.clone(), false).await;
        let second = check(SocketFirewall::Active, packages, false).await;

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
    async fn offline_applies_what_socket_dev_said_before_and_asks_nothing() {
        let home = tempfile::tempdir().unwrap();
        let server = socket_api(&[MALWARE_ROW], 1).await;
        let _env = socket_env(home.path(), &server);
        check(
            SocketFirewall::Active,
            releases(&[("evil", "1.0.0")]),
            false,
        )
        .await;

        let offline = check(
            SocketFirewall::Active,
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
    async fn a_firewall_that_isnt_active_asks_nothing() {
        let server = MockServer::start().await;
        for firewall in [SocketFirewall::Off, SocketFirewall::MissingToken] {
            let verdicts = check(firewall, releases(&[("evil", "1.0.0")]), false).await;
            assert_eq!(verdicts.checked_count, 0);
            assert!(verdicts.unchecked_reason.is_none());
        }
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[test]
    fn a_block_is_the_error_that_stops_the_command_and_a_warning_is_not() {
        let mut verdicts = SocketVerdicts::new(SocketFirewall::Active, 2);
        verdicts.apply(
            "old",
            "2.0.0",
            &CachedVerdict {
                at_ms: 0,
                block: Vec::new(),
                warn: vec!["criticalCVE".into()],
            },
        );
        let json = verdicts.report(true).unwrap().to_json();
        assert_eq!(json["warn_count"], 1);
        assert_eq!(json["warned"][0]["alerts"][0], "criticalCVE");
        assert_eq!(json["token_set"], true);

        let mut verdicts = SocketVerdicts::new(SocketFirewall::Active, 1);
        verdicts.apply(
            "@acme/evil",
            "1.0.0",
            &CachedVerdict {
                at_ms: 0,
                block: vec!["malware".into()],
                warn: vec!["criticalCVE".into()],
            },
        );
        let error = verdicts.report(true).unwrap_err();
        let LpmError::SocketFirewallBlocked(blocked) = error else {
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
        file.entries.insert(
            "stale@1.0.0".into(),
            CachedVerdict {
                at_ms: now - VERDICT_TTL_MS,
                ..CachedVerdict::default()
            },
        );
        file.entries.insert(
            "fresh@1.0.0".into(),
            CachedVerdict {
                at_ms: now - 1,
                ..CachedVerdict::default()
            },
        );
        file.entries.insert(
            "future@1.0.0".into(),
            CachedVerdict {
                at_ms: now + 1,
                ..CachedVerdict::default()
            },
        );

        let bytes = file.into_bounded_bytes(now).unwrap();
        let written: CacheFile = serde_json::from_slice(&bytes).unwrap();

        assert_eq!(written.entries.keys().collect::<Vec<_>>(), ["fresh@1.0.0"]);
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

    #[tokio::test]
    async fn the_gate_passes_known_versions_at_once_and_asks_about_the_rest_when_resolution_ends() {
        let home = tempfile::tempdir().unwrap();
        let server = socket_api(
            &[
                MALWARE_ROW,
                r#"{"type":"npm","name":"fresh","version":"1.0.0"}"#,
            ],
            2,
        )
        .await;
        let _env = socket_env(home.path(), &server);
        check(
            SocketFirewall::Active,
            releases(&[("evil", "1.0.0"), ("known", "1.0.0")]),
            false,
        )
        .await;
        let client = std::sync::Arc::new(
            lpm_registry::RegistryClient::new().with_base_url("https://lpm.dev"),
        );
        let (selected_tx, selected_rx) = tokio::sync::mpsc::channel(16);
        let (fetch_tx, mut fetch_rx) = tokio::sync::mpsc::channel(16);
        let gate = spawn_gate(
            SocketFirewall::Active,
            selected_rx,
            fetch_tx,
            lpm_registry::RouteTable::from_mode_only(lpm_registry::RouteMode::Direct),
            client,
            false,
        );

        for name in ["known", "evil", "fresh", "@lpm.dev/acme.tool"] {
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
        assert!(
            fetch_rx.recv().await.is_none(),
            "evil never reaches the downloader"
        );
        assert_eq!(verdicts.blocked.len(), 1);
        assert_eq!(verdicts.blocked[0].name, "evil");
        assert_eq!(verdicts.request_count, 1);
        assert_eq!(verdicts.cache_hit_count, 2);
        assert_eq!(verdicts.checked_count, 4);
        assert_eq!(
            verdicts.unchecked_count, 1,
            "late was never selected: {verdicts:?}"
        );
    }

    #[test]
    fn a_quota_wait_in_the_past_or_too_far_ahead_is_ignored() {
        let now = 1_000_000_000;
        let wait = |until| CacheFile {
            quota_wait_until_ms: Some(until),
            ..CacheFile::default()
        };
        assert_eq!(wait(now + 5).quota_wait_ms(now), Some(5));
        assert_eq!(wait(now).quota_wait_ms(now), None);
        assert_eq!(wait(now + MAX_QUOTA_WAIT_MS + 1).quota_wait_ms(now), None);
    }
}
