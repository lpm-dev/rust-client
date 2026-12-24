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

impl RegistryClient {
    /// The release times of public npm package `name`, read anonymously from
    /// the `time` map of its full packument, when that map lists `version`
    /// with an RFC 3339 time; None when it doesn't or can't be read.
    ///
    /// Reads a 64 KiB suffix, then 256 KiB and 1 MiB ones while a suffix
    /// starts after the map begins; never the whole document unless the
    /// registry ignores the range and sends it. A verified map that omits
    /// `version` ends the lookup, and a cached map counts only when it lists
    /// `version`.
    pub fn npm_release_times_listing_version<'fut>(
        &'fut self,
        name: &'fut str,
        version: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Option<Arc<ReleaseTimeMetadata>>> {
        Box::pin(async move {
            let versions = [version];
            let listing = self
                .get_npm_release_times_direct_full_inner_with_strategy(
                    name,
                    true,
                    None,
                    Some(SuffixRangeStrategy::ListingVersions {
                        versions: &versions,
                    }),
                )
                .await
                .ok()
                .map(|timed| timed.metadata)
                .filter(|metadata| {
                    metadata.matches_package(name)
                        && metadata.time.get(version).is_some_and(|published| {
                            time::OffsetDateTime::parse(
                                published,
                                &time::format_description::well_known::Rfc3339,
                            )
                            .is_ok()
                        })
                });
            crate::timing::record_exact_release_time_lookup(listing.is_some());
            listing
        })
    }
}
