//! Verify the `libc` restriction of Linux native rows that lockfiles older
//! than version 14 may have lost, before the install relies on the lockfile.
//!
//! Earlier releases could lock a Linux native build from npm's abbreviated
//! packument, which drops `libc`, so the row installed on glibc and musl hosts
//! alike. Each such row's registry document is read once and the answers are
//! handed to [`lpm_lockfile::record_libc_verifications`], which fills them into
//! every later read of the lockfile and into the next write. Frozen installs
//! use the answers without writing.

use std::path::Path;

use futures::StreamExt;
use lpm_lockfile::{LibcVerification, LibcVerificationCandidate};
use lpm_registry::{RegistryClient, RouteTable};

use super::lockfile::registry_base_urls_match;
use super::source_resolution::registry_source_url_for;
use crate::output;

/// Version documents are small, so a modest fan-out finishes a lockfile's
/// handful of native rows in about one round trip.
const CONCURRENT_VERIFICATIONS: usize = 16;

pub(super) async fn verify_lockfile_libc(
    lockfile_path: &Path,
    client: &RegistryClient,
    route_table: &RouteTable,
    json_output: bool,
) {
    let Ok(lockfile) = lpm_lockfile::Lockfile::read_shared(lockfile_path) else {
        return;
    };
    let candidates = lockfile.libc_verification_candidates();
    drop(lockfile);
    if candidates.is_empty() {
        return;
    }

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
    let mut unverified = 0usize;
    let mut verifications = Vec::with_capacity(answers.len());
    for (candidate, libc) in answers {
        match libc {
            Some(libc) => {
                recovered += usize::from(!libc.is_empty());
                verifications.push(LibcVerification {
                    name: candidate.name,
                    version: candidate.version,
                    libc,
                });
            }
            None => unverified += 1,
        }
    }
    lpm_lockfile::record_libc_verifications(verifications);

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
        output::warn(&format!(
            "Couldn't confirm the libc restriction of {unverified} Linux native package{} in lpm.lock. \
             Until an install can, lpm.lock keeps its older format and those packages may install \
             for both glibc and musl.",
            plural(unverified)
        ));
    }
}

fn plural(count: usize) -> &'static str {
    if count == 1 { "" } else { "s" }
}

/// The `libc` restriction the version's registry document declares, or
/// `None` when it can't be read from the registry the row was locked from.
async fn registry_libc(
    client: &RegistryClient,
    route_table: &RouteTable,
    candidate: &LibcVerificationCandidate,
) -> Option<Vec<String>> {
    let LibcVerificationCandidate {
        name,
        version,
        registry,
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
    let libc = lpm_registry::timing::with_metadata_purpose(
        lpm_registry::timing::MetadataPurpose::PlatformHydration,
        async {
            if let Some(access) = client.public_npm_access(&route) {
                let document: Result<_, lpm_common::LpmError> = client
                    .get_npm_version_metadata_direct_attempt(name, version, access)
                    .await
                    .map_err(|failure| failure.error);
                return document.map(|document| {
                    document
                        .metadata
                        .versions
                        .get(version)
                        .map(|manifest| manifest.libc.clone())
                });
            }
            let metadata = client
                .get_npm_platform_metadata_routed_full(name, route.clone(), None)
                .await?;
            Ok(metadata
                .versions
                .as_ref()
                .and_then(|versions| versions.get(version))
                .map(|manifest| manifest.libc.clone()))
        },
    )
    .await;
    match libc {
        Ok(Some(libc)) => Some(libc),
        Ok(None) => {
            tracing::debug!(
                "lockfile libc check: {name}@{version} missing from its registry document"
            );
            None
        }
        Err(error) => {
            tracing::debug!("lockfile libc check failed for {name}@{version}: {error}");
            None
        }
    }
}
