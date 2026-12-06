//! When an exact public npm version was published, for the release-age policy.
//!
//! A version document carries no publication time. The full packument's
//! `time` map does, and npm puts it near the end of the document, so a suffix
//! read usually holds all of it. The proof has to name the pinned version
//! itself: a copy of the packument that predates the version (a CDN edge
//! still serving it, or a cached map) doesn't list it, so it proves nothing,
//! whereas any copy that does list it carries the version's one publication
//! time.

use super::RegistryClient;
use super::metadata::SuffixRangeStrategy;
use crate::types::ReleaseTimeMetadata;
use std::sync::Arc;

/// Most packuments' `time` maps begin within 32 KiB of their end; those of
/// packages with thousands of versions, within a few hundred.
const FIRST_SUFFIX_BYTES: usize = 32 * 1024;
const WIDER_SUFFIX_BYTES: usize = 512 * 1024;

impl RegistryClient {
    /// The release times of public npm package `name`, read anonymously from
    /// the `time` map of its full packument, when that map lists `version`;
    /// None when it doesn't or can't be read.
    ///
    /// Reads a 32 KiB suffix, then a 512 KiB one when the first ended before
    /// the map began, then the whole document. A cached map counts only when
    /// it lists `version`.
    pub async fn npm_release_times_listing_version(
        &self,
        name: &str,
        version: &str,
    ) -> Option<Arc<ReleaseTimeMetadata>> {
        let required_versions = [version];
        let listing = self
            .get_npm_release_times_direct_full_inner_with_strategy(
                name,
                true,
                None,
                Some(SuffixRangeStrategy::ForRequestedVersions {
                    expected_modified: None,
                    required_versions: &required_versions,
                    range_bytes: FIRST_SUFFIX_BYTES,
                    wider_range_bytes: Some(WIDER_SUFFIX_BYTES),
                }),
            )
            .await
            .ok()
            .map(|timed| timed.metadata)
            .filter(|metadata| {
                metadata.matches_package(name)
                    && metadata
                        .time
                        .get(version)
                        .is_some_and(|published| !published.is_empty())
            });
        crate::timing::record_exact_release_time_lookup(listing.is_some());
        listing
    }
}
