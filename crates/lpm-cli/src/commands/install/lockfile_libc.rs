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
use std::sync::atomic::{AtomicUsize, Ordering};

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
pub(crate) async fn within_command_report<F: Future>(future: F) -> F::Output {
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
pub(crate) async fn scope_verification<F: Future>(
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
pub(crate) async fn verify_in_transaction(project_root: &Path, extra: &[PathBuf]) {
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
}

/// Start a command's report counts from zero; a long-lived process runs
/// several.
pub(crate) fn reset_report() {
    RECOVERED.store(0, Ordering::Relaxed);
    UNCONFIRMED.store(0, Ordering::Relaxed);
}

/// Adds `lockfile_libc` counts to a command's JSON `report` when a pass
/// verified anything, and the unconfirmed warning to its `warnings`. A report
/// that already carries them is left as it is.
pub(crate) fn attach_to_report(report: &mut serde_json::Value) {
    let recovered = RECOVERED.load(Ordering::Relaxed);
    let unconfirmed = UNCONFIRMED.load(Ordering::Relaxed);
    if (recovered == 0 && unconfirmed == 0) || report.get("lockfile_libc").is_some() {
        return;
    }
    report["lockfile_libc"] = serde_json::json!({
        "recovered": recovered,
        "unconfirmed": unconfirmed,
    });
    if unconfirmed == 0 {
        return;
    }
    let warning = serde_json::Value::String(unconfirmed_message(unconfirmed));
    match report
        .get_mut("warnings")
        .and_then(serde_json::Value::as_array_mut)
    {
        Some(existing) => existing.push(warning),
        None => report["warnings"] = serde_json::Value::Array(vec![warning]),
    }
}

fn unconfirmed_message(count: usize) -> String {
    format!(
        "Couldn't confirm the libc restriction of {count} Linux native package{} in lpm.lock \
         from the registry. Unless this install resolves them again, they may install for both \
         glibc and musl, and a later install retries.",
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
    let candidates = libc_candidates(&lockfiles);
    if candidates.is_empty() {
        return;
    }
    let cache_root = client.cache_dir().map(Path::to_path_buf);
    let (cached, remaining) = {
        let cache_root = cache_root.clone();
        tokio::task::spawn_blocking(move || cached_answers(cache_root.as_deref(), candidates))
            .await
            .unwrap_or_else(|_| (Vec::new(), Vec::new()))
    };
    let mut outcome = VerificationOutcome::default();
    outcome.record(cached);
    if remaining.is_empty() || offline {
        outcome.unanswered = remaining;
        outcome.finish(json_output);
        return;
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
                outcome.finish(json_output);
                return;
            }
        },
    };
    let client = match client
        .clone_with_config()
        .with_tls_overrides_for(route_table.tls_overrides(), &[])
    {
        Ok(client) => client,
        Err(error) => {
            tracing::debug!("lockfile libc check skipped: TLS configuration failed: {error}");
            outcome.finish(json_output);
            return;
        }
    };
    let (answered, unanswered) = ask_registry(remaining, &client, route_table).await;
    if !answered.is_empty() {
        let persisted = answered.clone();
        let _ = tokio::task::spawn_blocking(move || {
            persist_answers(cache_root.as_deref(), &persisted);
        })
        .await;
    }
    outcome.record(answered);
    outcome.unanswered = unanswered;
    outcome.finish(json_output);
}

/// What one verification pass found.
#[derive(Default)]
struct VerificationOutcome {
    recovered: usize,
    unanswered: Vec<LibcVerificationCandidate>,
}

impl VerificationOutcome {
    fn record(&mut self, answers: Vec<LibcVerification>) {
        self.recovered += answers
            .iter()
            .filter(|answer| !answer.libc.is_empty())
            .count();
        lpm_lockfile::record_libc_verifications(answers);
    }

    fn finish(self, json_output: bool) {
        lpm_lockfile::record_libc_verification_attempts(&self.unanswered);
        let unverified = self.unanswered.len();
        RECOVERED.fetch_add(self.recovered, Ordering::Relaxed);
        UNCONFIRMED.fetch_add(unverified, Ordering::Relaxed);
        if json_output {
            return;
        }
        if self.recovered > 0 {
            output::info(&format!(
                "Recovered the libc restriction of {} Linux native package{} in lpm.lock",
                self.recovered,
                plural(self.recovered)
            ));
        }
        if unverified > 0 {
            output::warn(&unconfirmed_message(unverified));
        }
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
const MAX_CACHED_ANSWERS: usize = 20_000;
/// How long a write waits for another to finish before giving up; the cache
/// is best-effort.
const ANSWER_CACHE_LOCK_PATIENCE: std::time::Duration = std::time::Duration::from_secs(2);

#[derive(Default, serde::Serialize, serde::Deserialize)]
struct AnswerCacheFile {
    answers: std::collections::BTreeMap<String, Vec<String>>,
}

fn answer_cache_key(
    source: Option<&str>,
    name: &str,
    version: &str,
    integrity: Option<&str>,
) -> String {
    let source = source.unwrap_or_default();
    let integrity = integrity.unwrap_or_default();
    let mut key =
        String::with_capacity(source.len() + name.len() + version.len() + integrity.len() + 3);
    key.push_str(source);
    key.push('\n');
    key.push_str(name);
    key.push('@');
    key.push_str(version);
    key.push('\n');
    key.push_str(integrity);
    key
}

fn read_answer_cache(dir: &cap_std::fs::Dir) -> AnswerCacheFile {
    crate::private_cache_dir::read_trusted_file(dir, ANSWER_CACHE_FILE, MAX_ANSWER_CACHE_BYTES)
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

/// Answers the cache under `cache_root` holds for `candidates`, and the
/// candidates it holds none for.
fn cached_answers(
    cache_root: Option<&Path>,
    candidates: Vec<LibcVerificationCandidate>,
) -> (Vec<LibcVerification>, Vec<LibcVerificationCandidate>) {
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
        let key = answer_cache_key(
            candidate.source.as_deref(),
            &candidate.name,
            &candidate.version,
            candidate.integrity.as_deref(),
        );
        match cache.answers.remove(&key) {
            Some(libc) => answered.push(LibcVerification {
                name: candidate.name,
                version: candidate.version,
                source: candidate.source,
                integrity: candidate.integrity,
                libc,
            }),
            None => remaining.push(candidate),
        }
    }
    (answered, remaining)
}

/// Add `answers` to the cache under `cache_root`, under its lock.
fn persist_answers(cache_root: Option<&Path>, answers: &[LibcVerification]) {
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
    for answer in answers {
        if cache.answers.len() >= MAX_CACHED_ANSWERS {
            break;
        }
        cache.answers.insert(
            answer_cache_key(
                answer.source.as_deref(),
                &answer.name,
                &answer.version,
                answer.integrity.as_deref(),
            ),
            answer.libc.clone(),
        );
    }
    match serde_json::to_vec(&cache) {
        Ok(bytes) => {
            if let Err(error) =
                crate::private_cache_dir::write_owner_only(&opened.dir, ANSWER_CACHE_FILE, &bytes)
            {
                tracing::debug!(%error, "failed to persist lockfile libc answers");
            }
        }
        Err(error) => tracing::debug!(%error, "failed to encode lockfile libc answers"),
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

        let (answered, _) = cached_answers(Some(&cache_root), vec![candidate("sha512-a")]);
        assert!(
            answered.is_empty(),
            "a directory others can write is not trusted"
        );

        persist_answers(Some(&cache_root), &[answer("sha512-b", &[])]);
        let (answered, _) = cached_answers(
            Some(&cache_root),
            vec![candidate("sha512-a"), candidate("sha512-b")],
        );
        assert_eq!(answered, [answer("sha512-b", &[])]);
    }
}
