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
//! A command that can reach the registry runs its install transaction inside
//! [`scope_verification`]; the transaction then verifies the lockfiles it is
//! about to load under its lock, with [`verify_in_transaction`].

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
    json_output: bool,
}

tokio::task_local! {
    static CONTEXT: Arc<VerificationContext>;
}

/// Run `future`, a command's install or mutation, so that the workspace or
/// project transaction it opens verifies the lockfiles it loads. Offline
/// commands verify nothing. The outermost scope starts the command's report
/// counts from zero.
pub(crate) async fn scope_verification<F: Future>(
    client: &RegistryClient,
    route_table: Option<&RouteTable>,
    offline: bool,
    json_output: bool,
    future: F,
) -> F::Output {
    if offline {
        return future.await;
    }
    if CONTEXT.try_with(|_| ()).is_err() {
        reset_report();
    }
    let context = Arc::new(VerificationContext {
        client: client.clone_with_config(),
        route_table: route_table.cloned(),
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
        context.json_output,
    )
    .await;
}

/// Whether the command runs inside [`scope_verification`].
pub(crate) fn verification_in_scope() -> bool {
    CONTEXT.try_with(|_| ()).is_ok()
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
/// install. Must run before a workspace coordinator snapshots the lockfile.
pub(super) async fn verify_lockfile_libc_before_install(
    project_root: &Path,
    extra: &[PathBuf],
    client: &RegistryClient,
    preloaded_route_table: Option<&RouteTable>,
    json_output: bool,
) {
    let mut lockfiles = Vec::with_capacity(extra.len() + 1);
    lockfiles.push(project_root.join(lpm_lockfile::LOCKFILE_NAME));
    lockfiles.extend_from_slice(extra);
    let candidates = libc_candidates(&lockfiles);
    if candidates.is_empty() {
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
            return;
        }
    };
    verify_candidates(candidates, &client, route_table, json_output).await;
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

async fn verify_candidates(
    candidates: Vec<LibcVerificationCandidate>,
    client: &RegistryClient,
    route_table: &RouteTable,
    json_output: bool,
) {
    let answers: Vec<(LibcVerificationCandidate, Option<Vec<String>>)> =
        futures::stream::iter(candidates)
            .map(|candidate| async move {
                let libc = registry_libc(client, route_table, &candidate).await;
                (candidate, libc)
            })
            .buffer_unordered(CONCURRENT_VERIFICATIONS)
            .collect()
            .await;

    let mut recovered = 0usize;
    let mut unanswered = Vec::new();
    let mut verifications = Vec::with_capacity(answers.len());
    for (candidate, libc) in answers {
        match libc {
            Some(libc) => {
                recovered += usize::from(!libc.is_empty());
                verifications.push(LibcVerification {
                    name: candidate.name,
                    version: candidate.version,
                    source: candidate.source,
                    integrity: candidate.integrity,
                    libc,
                });
            }
            None => unanswered.push(candidate),
        }
    }
    lpm_lockfile::record_libc_verifications(verifications);
    lpm_lockfile::record_libc_verification_attempts(&unanswered);
    let unverified = unanswered.len();
    RECOVERED.fetch_add(recovered, Ordering::Relaxed);
    UNCONFIRMED.fetch_add(unverified, Ordering::Relaxed);

    if json_output {
        return;
    }
    if recovered > 0 {
        output::info(&format!(
            "Recovered the libc restriction of {recovered} Linux native package{} in lpm.lock",
            plural(recovered)
        ));
    }
    if unverified > 0 {
        output::warn(&unconfirmed_message(unverified));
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
