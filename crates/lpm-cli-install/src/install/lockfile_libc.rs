//! Verify the `libc` restriction of Linux native rows that lockfiles older
//! than version 14 may have lost, before the install reads the lockfile.
//!
//! Earlier releases could lock a Linux native build from npm's abbreviated
//! packument, which drops `libc`, so the row installed on glibc and musl hosts
//! alike. Each such row's registry document is read once and the answers are
//! handed to [`lpm_lockfile::record_libc_verifications`], which fills them into
//! every later read of the lockfile and into the next write. Frozen installs
//! use the answers without writing.
//!
//! A command runs its install transaction inside [`scope_verification`]; the
//! transaction then verifies the lockfiles it is about to load under its lock,
//! with [`verify_in_transaction`].
//!
//! An answer describes a locked artifact, which never changes, so answers
//! persist in a private cache beside the registry metadata: later installs
//! reuse them without asking again, and offline installs apply them.

use std::collections::HashSet;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use futures::StreamExt;
use lpm_lockfile::{LibcVerification, LibcVerificationCandidate};
use lpm_registry::{RegistryClient, RouteTable};

use super::lockfile::registry_base_urls_match;
use super::source_resolution::registry_source_url_for;
use crate::output;

/// Version documents are small, so a modest fan-out finishes a lockfile's
/// handful of native rows in about one round trip.
const CONCURRENT_VERIFICATIONS: usize = 16;

/// What this command's verification passes found, for the `--json` report.
static RECOVERED: AtomicUsize = AtomicUsize::new(0);
static UNCONFIRMED: AtomicUsize = AtomicUsize::new(0);
/// Of the unconfirmed rows, those an offline install found no cached answer for.
static OFFLINE_MISSES: AtomicUsize = AtomicUsize::new(0);
/// The command is `lpm fetch`, which never writes the lockfile.
static FETCH_REPORT: AtomicBool = AtomicBool::new(false);

/// How a transaction reaches the registry to verify lockfiles before loading
/// them.
struct VerificationContext {
    client: RegistryClient,
    route_table: Option<RouteTable>,
    offline: bool,
    json_output: bool,
}

tokio::task_local! {
    static CONTEXT: Arc<VerificationContext>;
    static COMMAND_REPORT: ();
}

/// Run `future` on a task its command spawned, whose report already counts
/// what the command's verification found, so the install it runs starts no
/// counts of its own.
pub async fn within_command_report<F: Future>(future: F) -> F::Output {
    COMMAND_REPORT.scope((), future).await
}

fn command_report_in_scope() -> bool {
    CONTEXT.try_with(|_| ()).is_ok() || COMMAND_REPORT.try_with(|_| ()).is_ok()
}

/// Run `future`, a command's install or mutation, so that the workspace or
/// project transaction it opens verifies the lockfiles it loads. Offline
/// commands apply only cached answers. The outermost scope starts the command's report
/// counts from zero; so does every command that spawns installs, before it
/// runs them inside [`within_command_report`].
pub async fn scope_verification<F: Future>(
    client: &RegistryClient,
    route_table: Option<&RouteTable>,
    offline: bool,
    json_output: bool,
    future: F,
) -> F::Output {
    if !command_report_in_scope() {
        reset_report();
    }
    let context = Arc::new(VerificationContext {
        client: client.clone_with_config(),
        route_table: route_table.cloned(),
        offline,
        json_output,
    });
    CONTEXT.scope(context, future).await
}

/// Verify the lockfile owning `project_root` and `extra` lockfiles, when the
/// command runs inside [`scope_verification`]. Transactions call this under
/// their lock, right before loading those lockfiles.
pub fn verify_in_transaction<'fut>(
    project_root: &'fut Path,
    extra: &'fut [PathBuf],
) -> lpm_common::BoxFuture<'fut, ()> {
    Box::pin(async move {
        let Ok(context) = CONTEXT.try_with(Arc::clone) else {
            return;
        };
        verify_lockfile_libc_before_install(
            project_root,
            extra,
            &context.client,
            context.route_table.as_ref(),
            context.offline,
            context.json_output,
        )
        .await;
    })
}

/// Start a command's report counts from zero; a long-lived process runs
/// several.
pub fn reset_report() {
    RECOVERED.store(0, Ordering::Relaxed);
    UNCONFIRMED.store(0, Ordering::Relaxed);
    OFFLINE_MISSES.store(0, Ordering::Relaxed);
    FETCH_REPORT.store(false, Ordering::Relaxed);
    lpm_lockfile::forget_libc_verification_attempts();
}

/// Word this command's report for `lpm fetch`, which records nothing in the
/// lockfile: the next install does.
pub fn report_for_fetch() {
    FETCH_REPORT.store(true, Ordering::Relaxed);
}

/// Adds `lockfile_libc` counts to a command's JSON `report` when a pass
/// verified anything, and the unconfirmed warning to its `warnings`. A report
/// that already carries them is left as it is.
pub fn attach_to_report(report: &mut serde_json::Value) {
    let recovered = RECOVERED.load(Ordering::Relaxed);
    let unconfirmed = UNCONFIRMED.load(Ordering::Relaxed);
    if (recovered == 0 && unconfirmed == 0) || report.get("lockfile_libc").is_some() {
        return;
    }
    report["lockfile_libc"] = serde_json::json!({
        "recovered": recovered,
        "unconfirmed": unconfirmed,
    });
    let offline_misses = OFFLINE_MISSES.load(Ordering::Relaxed).min(unconfirmed);
    let asked_unconfirmed = unconfirmed - offline_misses;
    let warnings = [
        (asked_unconfirmed > 0).then(|| unconfirmed_message(asked_unconfirmed)),
        (offline_misses > 0).then(|| offline_miss_message(offline_misses)),
    ];
    for warning in warnings.into_iter().flatten() {
        let warning = serde_json::Value::String(warning);
        match report
            .get_mut("warnings")
            .and_then(serde_json::Value::as_array_mut)
        {
            Some(existing) => existing.push(warning),
            None => report["warnings"] = serde_json::Value::Array(vec![warning]),
        }
    }
}

fn recovered_message(count: usize) -> String {
    if FETCH_REPORT.load(Ordering::Relaxed) {
        return format!(
            "lpm.lock, from an older release, leaves out the libc restriction of {count} Linux \
             native package{}; saved it for the install that follows. Run `lpm install` and \
             commit lpm.lock to record it.",
            plural(count)
        );
    }
    format!(
        "Recovered the libc restriction of {count} Linux native package{} in lpm.lock",
        plural(count)
    )
}

fn unconfirmed_message(count: usize) -> String {
    if FETCH_REPORT.load(Ordering::Relaxed) {
        return format!(
            "Couldn't confirm the libc restriction of {count} Linux native package{} in lpm.lock \
             from the registry. An offline install may install them for both glibc and musl; an \
             online install confirms them.",
            plural(count)
        );
    }
    format!(
        "Couldn't confirm the libc restriction of {count} Linux native package{} in lpm.lock \
         from the registry. Unless this install resolves them again, they may install for both \
         glibc and musl, and a later install retries.",
        plural(count)
    )
}

fn offline_miss_message(count: usize) -> String {
    format!(
        "No cached libc restriction for {count} Linux native package{} in lpm.lock. Offline, they \
         may install for both glibc and musl; an online install confirms them.",
        plural(count)
    )
}

/// Verify the rows of the lockfile owning `project_root`, and of `extra`
/// lockfiles the install will read, before anything loads them for the
/// install: from cached answers first, then, online, from the registry. Must
/// run before a workspace coordinator snapshots the lockfile.
pub(super) async fn verify_lockfile_libc_before_install(
    project_root: &Path,
    extra: &[PathBuf],
    client: &RegistryClient,
    preloaded_route_table: Option<&RouteTable>,
    offline: bool,
    json_output: bool,
) {
    let mut lockfiles = Vec::with_capacity(extra.len() + 1);
    lockfiles.push(project_root.join(lpm_lockfile::LOCKFILE_NAME));
    lockfiles.extend_from_slice(extra);
    verify_candidates(
        libc_candidates(&lockfiles),
        project_root,
        client,
        preloaded_route_table,
        offline,
        json_output,
    )
    .await;
}

/// Verify `candidates`, from cached answers first, then, online, from the
/// registry, and record the answers for every later read of their lockfile.
/// Returns how many rows gained a `libc` restriction.
pub(super) async fn verify_candidates(
    candidates: Vec<LibcVerificationCandidate>,
    project_root: &Path,
    client: &RegistryClient,
    preloaded_route_table: Option<&RouteTable>,
    offline: bool,
    json_output: bool,
) -> usize {
    if candidates.is_empty() {
        return 0;
    }
    let cache_root = client.cache_dir().map(Path::to_path_buf);
    let (cached, remaining) = {
        let cache_root = cache_root.clone();
        let fallback = candidates.clone();
        tokio::task::spawn_blocking(move || cached_answers(cache_root.as_deref(), candidates))
            .await
            .unwrap_or_else(|_| (Vec::new(), fallback))
    };
    let mut outcome = VerificationOutcome {
        offline,
        ..VerificationOutcome::default()
    };
    outcome.record(cached);
    if remaining.is_empty() || offline {
        outcome.unanswered = remaining;
        return outcome.finish(json_output);
    }
    let loaded_route_table;
    let route_table = match preloaded_route_table {
        Some(route_table) => route_table,
        None => match super::load_install_route_table(project_root, client) {
            Ok(route_table) => {
                loaded_route_table = route_table;
                &loaded_route_table
            }
            Err(error) => {
                tracing::debug!("lockfile libc check skipped: routes unavailable: {error}");
                outcome.unanswered = remaining;
                return outcome.finish(json_output);
            }
        },
    };
    let client = match client
        .clone_with_config()
        .with_npmrc_config(route_table.npmrc_config())
        .with_tls_overrides_for(route_table.tls_overrides(), &[])
    {
        Ok(client) => client,
        Err(error) => {
            tracing::debug!("lockfile libc check skipped: TLS configuration failed: {error}");
            outcome.unanswered = remaining;
            return outcome.finish(json_output);
        }
    };
    let (answered, unanswered) = ask_registry(remaining, &client, route_table).await;
    let persisted: Vec<LibcVerification> = answered
        .iter()
        .filter(|answer| answer_may_be_saved(answer, route_table, &client))
        .cloned()
        .collect();
    if !persisted.is_empty() {
        // Nothing in this command reads the cache back, and the runtime
        // finishes blocking tasks before the process exits.
        drop(tokio::task::spawn_blocking(move || {
            persist_answers(cache_root.as_deref(), &persisted);
        }));
    }
    outcome.record(answered);
    outcome.unanswered = unanswered;
    outcome.finish(json_output)
}

/// What one verification pass found.
#[derive(Default)]
struct VerificationOutcome {
    recovered: usize,
    unanswered: Vec<LibcVerificationCandidate>,
    /// The pass couldn't ask the registry, so unanswered rows were never asked.
    offline: bool,
}

impl VerificationOutcome {
    fn record(&mut self, answers: Vec<LibcVerification>) {
        self.recovered += answers
            .iter()
            .filter(|answer| !answer.libc.is_empty())
            .count();
        lpm_lockfile::record_libc_verifications(answers);
    }

    /// Count what the pass found into the command's report and tell the
    /// user; returns how many rows gained a restriction.
    fn finish(self, json_output: bool) -> usize {
        let unverified = self.unanswered.len();
        if self.offline {
            OFFLINE_MISSES.fetch_add(unverified, Ordering::Relaxed);
        } else {
            lpm_lockfile::record_libc_verification_attempts(&self.unanswered);
        }
        RECOVERED.fetch_add(self.recovered, Ordering::Relaxed);
        UNCONFIRMED.fetch_add(unverified, Ordering::Relaxed);
        if json_output {
            return self.recovered;
        }
        if self.recovered > 0 {
            output::info(&recovered_message(self.recovered));
        }
        if unverified > 0 {
            output::warn(&if self.offline {
                offline_miss_message(unverified)
            } else {
                unconfirmed_message(unverified)
            });
        }
        self.recovered
    }
}

/// Rows of the given lockfiles that no answer in this process covers yet. A
/// current lockfile is recognised from its header alone.
fn libc_candidates(lockfiles: &[PathBuf]) -> Vec<LibcVerificationCandidate> {
    let mut seen = HashSet::new();
    let mut candidates = Vec::new();
    for path in lockfiles {
        if lpm_lockfile::read_lockfile_version_from_header(path)
            .is_some_and(|version| version >= lpm_lockfile::LOCKFILE_VERSION_WITH_VERIFIED_LIBC)
        {
            continue;
        }
        let Ok(lockfile) = lpm_lockfile::Lockfile::read_shared(path) else {
            continue;
        };
        for candidate in lockfile.libc_verification_candidates() {
            if seen.insert((
                candidate.source.clone(),
                candidate.name.clone(),
                candidate.version.clone(),
                candidate.integrity.clone(),
            )) {
                candidates.push(candidate);
            }
        }
    }
    candidates
}

/// The registry's answers for `candidates`, and the candidates it couldn't
/// answer for their locked artifact.
async fn ask_registry(
    candidates: Vec<LibcVerificationCandidate>,
    client: &RegistryClient,
    route_table: &RouteTable,
) -> (Vec<LibcVerification>, Vec<LibcVerificationCandidate>) {
    let answers: Vec<(LibcVerificationCandidate, Option<Vec<String>>)> =
        futures::stream::iter(candidates)
            .map(|candidate| async move {
                let libc = registry_libc(client, route_table, &candidate).await;
                (candidate, libc)
            })
            .buffer_unordered(CONCURRENT_VERIFICATIONS)
            .collect()
            .await;
    let mut answered = Vec::with_capacity(answers.len());
    let mut unanswered = Vec::new();
    for (candidate, libc) in answers {
        match libc {
            Some(libc) => answered.push(LibcVerification {
                name: candidate.name,
                version: candidate.version,
                source: candidate.source,
                integrity: candidate.integrity,
                libc,
            }),
            None => unanswered.push(candidate),
        }
    }
    (answered, unanswered)
}

const ANSWER_CACHE_SUBDIR: &str = "libc-answers";
const ANSWER_CACHE_FILE: &str = "answers-v1.json";
const ANSWER_CACHE_LOCK: &str = "libc-answers.lock";
const MAX_ANSWER_CACHE_BYTES: u64 = 4 * 1024 * 1024;
/// Writes stay this far under the read cap, so a file written is a file read.
const ANSWER_CACHE_WRITE_BUDGET: usize = 3 * 1024 * 1024;
/// How long a write waits for another to finish before giving up; the cache
/// is best-effort.
const ANSWER_CACHE_LOCK_PATIENCE: std::time::Duration = std::time::Duration::from_secs(2);

#[derive(Default, serde::Serialize, serde::Deserialize)]
struct AnswerCacheFile {
    answers: std::collections::BTreeMap<String, CachedAnswer>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct CachedAnswer {
    libc: Vec<String>,
    /// Unix seconds the answer was stored; the oldest go first when full.
    stored_at: u64,
}

/// Whether `url` was reached over TLS, or over loopback, which nothing on the
/// network can answer for.
/// The cache serves every project of this user, so it keeps only answers for
/// a named artifact that came over default certificate checks, from a
/// registry reached over TLS or loopback.
fn answer_may_be_saved(
    answer: &LibcVerification,
    route_table: &RouteTable,
    client: &RegistryClient,
) -> bool {
    route_table.tls_overrides().uses_default_trust()
        && is_cacheable(answer.source.as_deref(), answer.integrity.as_deref())
        && reached_over_checked_transport(&metadata_transport_url(
            &answer.name,
            route_table,
            client,
        ))
}

/// Where `name`'s registry documents come from: in proxy mode the LPM Worker
/// serves npm packages too, whatever registry the lockfile names.
fn metadata_transport_url(name: &str, route_table: &RouteTable, client: &RegistryClient) -> String {
    match route_table.route_for_package(name) {
        lpm_registry::UpstreamRoute::LpmWorker => client.base_url().to_string(),
        lpm_registry::UpstreamRoute::NpmDirect => client.npm_registry_url().to_string(),
        lpm_registry::UpstreamRoute::Custom { target, .. } => target.base_url.as_ref().to_string(),
    }
}

fn reached_over_checked_transport(url: &str) -> bool {
    reqwest::Url::parse(url).is_ok_and(|parsed| match parsed.scheme() {
        "https" => true,
        "http" => parsed.host_str().is_some_and(lpm_common::is_loopback_host),
        _ => false,
    })
}

/// Whether an answer can be shared with other projects: it names the
/// registry it came from and the exact artifact it describes.
fn is_cacheable(source: Option<&str>, integrity: Option<&str>) -> bool {
    source.is_some_and(|source| source.starts_with("registry+"))
        && integrity.is_some_and(|integrity| !integrity.is_empty())
}

fn read_answer_cache(dir: &cap_std::fs::Dir) -> AnswerCacheFile {
    crate::private_cache_dir::read_trusted_file(dir, ANSWER_CACHE_FILE, MAX_ANSWER_CACHE_BYTES)
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

/// Answers the cache under `cache_root` holds for `candidates`, and the
/// candidates it holds none for. Answers persist only where the cache's owner
/// and mode are checked.
fn cached_answers(
    cache_root: Option<&Path>,
    candidates: Vec<LibcVerificationCandidate>,
) -> (Vec<LibcVerification>, Vec<LibcVerificationCandidate>) {
    if !cfg!(unix) {
        return (Vec::new(), candidates);
    }
    let Some(opened) = cache_root
        .and_then(|root| crate::private_cache_dir::open_nofollow(root, ANSWER_CACHE_SUBDIR, false))
    else {
        return (Vec::new(), candidates);
    };
    let mut cache = read_answer_cache(&opened.dir);
    if cache.answers.is_empty() {
        return (Vec::new(), candidates);
    }
    let mut answered = Vec::new();
    let mut remaining = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        let cached = is_cacheable(candidate.source.as_deref(), candidate.integrity.as_deref())
            .then(|| cache.answers.remove(&candidate.answer_key()))
            .flatten();
        match cached {
            Some(cached) => answered.push(LibcVerification {
                name: candidate.name,
                version: candidate.version,
                source: candidate.source,
                integrity: candidate.integrity,
                libc: cached.libc,
            }),
            None => remaining.push(candidate),
        }
    }
    (answered, remaining)
}

/// Add `answers` to the cache under `cache_root`, under its lock, evicting
/// the oldest answers to stay within its size.
fn persist_answers(cache_root: Option<&Path>, answers: &[LibcVerification]) {
    if !cfg!(unix) {
        return;
    }
    let Some(cache_root) = cache_root else {
        return;
    };
    let Some(opened) =
        crate::private_cache_dir::open_nofollow(cache_root, ANSWER_CACHE_SUBDIR, true)
    else {
        return;
    };
    let Some(_lock) = lock_answer_cache(&opened.root, cache_root) else {
        tracing::debug!("lockfile libc answer cache stayed locked; skipped its update");
        return;
    };
    // Opening it with `create` purged whatever an untrusted mode let others
    // plant, so what it holds now was written under this lock.
    let mut cache = read_answer_cache(&opened.dir);
    let stored_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    for answer in answers {
        cache.answers.insert(
            answer.answer_key(),
            CachedAnswer {
                libc: answer.libc.clone(),
                stored_at,
            },
        );
    }
    let Some(bytes) = encode_within_budget(&mut cache, ANSWER_CACHE_WRITE_BUDGET) else {
        return;
    };
    if let Err(error) =
        crate::private_cache_dir::write_owner_only(&opened.dir, ANSWER_CACHE_FILE, &bytes)
    {
        tracing::debug!(%error, "failed to persist lockfile libc answers");
    }
}

/// `cache` encoded within `budget` bytes, after dropping its oldest answers
/// if it doesn't fit.
fn encode_within_budget(cache: &mut AnswerCacheFile, budget: usize) -> Option<Vec<u8>> {
    loop {
        let bytes = serde_json::to_vec(cache).ok()?;
        if bytes.len() <= budget {
            return Some(bytes);
        }
        if cache.answers.is_empty() {
            return None;
        }
        // Drop about the share of answers the overrun is, oldest first.
        let excess = bytes.len() - budget;
        let drop = (cache.answers.len() * excess / bytes.len()).max(1);
        let mut by_age: Vec<(u64, String)> = cache
            .answers
            .iter()
            .map(|(key, answer)| (answer.stored_at, key.clone()))
            .collect();
        by_age.sort_unstable();
        for (_, key) in by_age.into_iter().take(drop) {
            cache.answers.remove(&key);
        }
    }
}

fn lock_answer_cache(
    root: &cap_std::fs::Dir,
    cache_root: &Path,
) -> Option<lpm_common::ExclusiveLockHandle> {
    let name = std::ffi::OsStr::new(ANSWER_CACHE_LOCK);
    let started = std::time::Instant::now();
    let mut delay = std::time::Duration::from_millis(1);
    loop {
        match lpm_common::try_acquire_capability_exclusive_lock(root, cache_root, name) {
            Ok(Some(handle)) => return Some(handle),
            Ok(None) if started.elapsed() < ANSWER_CACHE_LOCK_PATIENCE => {
                std::thread::sleep(delay);
                delay = (delay * 2).min(std::time::Duration::from_millis(50));
            }
            Ok(None) => return None,
            Err(error) => {
                tracing::debug!(%error, "failed to lock the lockfile libc answer cache");
                return None;
            }
        }
    }
}

fn plural(count: usize) -> &'static str {
    if count == 1 { "" } else { "s" }
}

/// The `libc` restriction the registry declares for the locked artifact, or
/// `None` when its document can't be read from the registry the row was locked
/// from or describes a different artifact.
async fn registry_libc(
    client: &RegistryClient,
    route_table: &RouteTable,
    candidate: &LibcVerificationCandidate,
) -> Option<Vec<String>> {
    let LibcVerificationCandidate {
        name,
        version,
        registry,
        integrity,
        ..
    } = candidate;
    if let Some(registry) = registry.as_deref()
        && !registry_base_urls_match(
            registry,
            &registry_source_url_for(name, route_table, client),
        )
    {
        tracing::debug!(
            "lockfile libc check skipped {name}@{version}: locked from {registry}, which is not its active route"
        );
        return None;
    }
    let route = route_table.route_for_package(name);
    let manifest = lpm_registry::timing::with_metadata_purpose(
        lpm_registry::timing::MetadataPurpose::PlatformHydration,
        async {
            let metadata = match client.public_npm_access(&route) {
                Some(access) => {
                    client
                        .get_npm_version_metadata_direct_attempt(name, version, access)
                        .await
                        .map_err(|failure| failure.error)?
                        .metadata
                }
                None => {
                    client
                        .get_npm_metadata_routed_full(name, route.clone())
                        .await?
                }
            };
            Ok::<_, lpm_common::LpmError>(metadata.versions.get(version).cloned())
        },
    )
    .await;
    let manifest = match manifest {
        Ok(Some(manifest)) => manifest,
        Ok(None) => {
            tracing::debug!(
                "lockfile libc check: {name}@{version} missing from its registry document"
            );
            return None;
        }
        Err(error) => {
            tracing::debug!("lockfile libc check failed for {name}@{version}: {error}");
            return None;
        }
    };
    if let Some(locked) = integrity.as_deref()
        && manifest.integrity_or_shasum().as_deref() != Some(locked)
    {
        tracing::debug!(
            "lockfile libc check: {name}@{version} registry document describes another artifact"
        );
        return None;
    }
    Some(manifest.libc)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(integrity: &str) -> LibcVerificationCandidate {
        LibcVerificationCandidate {
            name: "native".to_string(),
            version: "1.0.0".to_string(),
            source: Some("registry+https://registry.npmjs.org".to_string()),
            registry: Some("https://registry.npmjs.org".to_string()),
            integrity: Some(integrity.to_string()),
        }
    }

    fn answer(integrity: &str, libc: &[&str]) -> LibcVerification {
        let candidate = candidate(integrity);
        LibcVerification {
            name: candidate.name,
            version: candidate.version,
            source: candidate.source,
            integrity: candidate.integrity,
            libc: libc.iter().map(|value| (*value).to_string()).collect(),
        }
    }

    #[cfg(unix)]
    #[test]
    fn cached_answers_cover_only_the_artifact_they_were_given_for() {
        let root = tempfile::tempdir().unwrap();
        let cache_root = root.path().join("metadata");
        persist_answers(Some(&cache_root), &[answer("sha512-a", &["musl"])]);

        let (answered, remaining) = cached_answers(
            Some(&cache_root),
            vec![candidate("sha512-a"), candidate("sha512-b")],
        );

        assert_eq!(answered, [answer("sha512-a", &["musl"])]);
        assert_eq!(remaining, [candidate("sha512-b")]);
    }

    #[cfg(unix)]
    #[test]
    fn answers_written_by_separate_installs_accumulate() {
        let root = tempfile::tempdir().unwrap();
        let cache_root = root.path().join("metadata");
        persist_answers(Some(&cache_root), &[answer("sha512-a", &["musl"])]);
        persist_answers(Some(&cache_root), &[answer("sha512-b", &[])]);

        let (answered, remaining) = cached_answers(
            Some(&cache_root),
            vec![candidate("sha512-a"), candidate("sha512-b")],
        );

        assert_eq!(answered.len(), 2);
        assert!(remaining.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn answers_planted_while_the_cache_was_writable_by_others_are_ignored() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = tempfile::tempdir().unwrap();
        let cache_root = root.path().join("metadata");
        persist_answers(Some(&cache_root), &[answer("sha512-a", &["musl"])]);
        let dir = cache_root.join(ANSWER_CACHE_SUBDIR);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let mut planted = AnswerCacheFile::default();
        planted.answers.insert(
            candidate("sha512-planted").answer_key(),
            CachedAnswer {
                libc: vec!["musl".to_string()],
                stored_at: 0,
            },
        );
        let planted_file = dir.join(ANSWER_CACHE_FILE);
        std::fs::write(&planted_file, serde_json::to_vec(&planted).unwrap()).unwrap();
        std::fs::set_permissions(&planted_file, std::fs::Permissions::from_mode(0o600)).unwrap();

        let (answered, _) = cached_answers(Some(&cache_root), vec![candidate("sha512-planted")]);
        assert!(
            answered.is_empty(),
            "a directory others can write is not trusted"
        );

        persist_answers(Some(&cache_root), &[answer("sha512-b", &[])]);
        let (answered, remaining) = cached_answers(
            Some(&cache_root),
            vec![candidate("sha512-planted"), candidate("sha512-b")],
        );
        assert_eq!(answered, [answer("sha512-b", &[])]);
        assert_eq!(
            remaining,
            [candidate("sha512-planted")],
            "the planted answer is gone"
        );
    }

    #[test]
    fn an_answer_is_saved_only_when_the_transport_that_served_it_was_checked() {
        let client = RegistryClient::new()
            .with_base_url("http://worker.example")
            .with_npm_registry_url("https://registry.npmjs.org");
        let direct = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
        let proxy = RouteTable::from_mode_only(lpm_registry::RouteMode::Proxy);
        let saved = answer("sha512-a", &["musl"]);

        assert!(answer_may_be_saved(&saved, &direct, &client));
        assert!(
            !answer_may_be_saved(&saved, &proxy, &client),
            "the Worker served it over plain HTTP, whatever npm's own URL says"
        );
    }

    #[test]
    fn only_answers_over_tls_or_loopback_count_as_checked_transport() {
        assert!(reached_over_checked_transport(
            "https://registry.npmjs.org/"
        ));
        assert!(reached_over_checked_transport("http://127.0.0.1:4873/"));
        assert!(reached_over_checked_transport("http://localhost:4873/"));
        assert!(reached_over_checked_transport("http://[::1]:4873/"));
        assert!(!reached_over_checked_transport(
            "http://registry.example.com/"
        ));
        assert!(!reached_over_checked_transport("http://10.0.0.5:4873/"));
        assert!(!reached_over_checked_transport("file:///tmp/registry"));
        assert!(!reached_over_checked_transport("not a url"));
    }

    #[cfg(unix)]
    #[test]
    fn answers_without_a_registry_or_an_integrity_are_never_served_from_the_cache() {
        let root = tempfile::tempdir().unwrap();
        let cache_root = root.path().join("metadata");
        let mut sourceless = answer("sha512-a", &["musl"]);
        sourceless.source = None;
        persist_answers(Some(&cache_root), &[sourceless]);
        let mut unpinned = candidate("sha512-a");
        unpinned.source = None;
        unpinned.registry = None;

        let (answered, remaining) = cached_answers(Some(&cache_root), vec![unpinned.clone()]);

        assert!(answered.is_empty());
        assert_eq!(remaining, [unpinned]);
        assert!(!is_cacheable(None, Some("sha512-a")));
        assert!(!is_cacheable(
            Some("registry+https://registry.npmjs.org"),
            None
        ));
        assert!(!is_cacheable(
            Some("registry+https://registry.npmjs.org"),
            Some("")
        ));
    }

    #[test]
    fn a_report_tells_rows_an_offline_install_had_no_answer_for_from_rows_the_registry_left_unconfirmed()
     {
        reset_report();
        VerificationOutcome {
            unanswered: vec![candidate("sha512-offline")],
            offline: true,
            ..VerificationOutcome::default()
        }
        .finish(true);
        VerificationOutcome {
            unanswered: vec![candidate("sha512-asked")],
            ..VerificationOutcome::default()
        }
        .finish(true);
        let mut report = serde_json::json!({});

        attach_to_report(&mut report);
        reset_report();

        assert_eq!(report["lockfile_libc"]["unconfirmed"], 2);
        let warnings: Vec<&str> = report["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(serde_json::Value::as_str)
            .collect();
        assert!(warnings[0].starts_with("Couldn't confirm the libc restriction of 1 "));
        assert!(warnings[1].starts_with("No cached libc restriction for 1 "));
    }

    #[test]
    fn a_full_cache_drops_its_oldest_answers_to_fit() {
        let mut cache = AnswerCacheFile::default();
        for index in 0..200u64 {
            cache.answers.insert(
                format!("registry+https://registry.npmjs.org\npackage-{index:03}@1.0.0\nsha512-x"),
                CachedAnswer {
                    libc: vec!["glibc".to_string()],
                    stored_at: index,
                },
            );
        }
        let full = serde_json::to_vec(&cache).unwrap().len();

        let bytes = encode_within_budget(&mut cache, full / 2).expect("fits once trimmed");

        assert!(bytes.len() <= full / 2);
        assert!(
            !cache
                .answers
                .contains_key("registry+https://registry.npmjs.org\npackage-000@1.0.0\nsha512-x")
        );
        assert!(
            cache
                .answers
                .contains_key("registry+https://registry.npmjs.org\npackage-199@1.0.0\nsha512-x")
        );
    }
}
