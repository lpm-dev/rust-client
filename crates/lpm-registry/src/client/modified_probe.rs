//! When a public npm packument last changed, read from the last bytes of its
//! abbreviated document.
//!
//! npm ends the abbreviated packument with its top-level `modified` time and
//! its CDN answers suffix ranges un-encoded, so 128 bytes prove that no
//! version of the package is newer than that time. The release-age policy
//! accepts every version of a package whose packument hasn't changed since
//! the cutoff, which lets an exact pin keep its small version document under
//! that policy instead of downloading the whole history.

use super::RegistryClient;
use super::body::read_capped_body;
use super::release_time_stream::{
    extract_modified_from_packument_suffix, parse_suffix_content_range,
};
use crate::timing::{PackumentModifiedLookup, record_packument_modified_lookup};

const MODIFIED_PROBE_BYTES: u64 = 128;

#[derive(serde::Serialize, serde::Deserialize)]
struct PackumentModified {
    name: String,
    modified: String,
}

impl RegistryClient {
    /// `name`'s packument `modified` time on public npm, or None when the
    /// registry doesn't prove it: any answer but `206`, a malformed
    /// `Content-Range`, or a tail that doesn't end with the top-level
    /// `,"modified":"<RFC 3339>"}`. A proof is cached for as long as the
    /// registry says the packument stays fresh.
    pub async fn npm_packument_modified(&self, name: &str) -> Option<String> {
        let cache_key = self.metadata_cache_key_for_origin(
            "npm-direct-packument-modified",
            &self.npm_registry_url,
            name,
            None,
        );
        if let Some((cached, _)) = self
            .read_metadata_cache_as_async::<PackumentModified>(&cache_key)
            .await
            && cached.name == name
        {
            record_packument_modified_lookup(PackumentModifiedLookup::Cached);
            return Some(cached.modified);
        }
        let Some((modified, directive)) = self.probe_npm_packument_modified(name).await else {
            record_packument_modified_lookup(PackumentModifiedLookup::Unproven);
            return None;
        };
        record_packument_modified_lookup(PackumentModifiedLookup::Probed);
        self.write_metadata_cache_with_directive(
            &cache_key,
            &PackumentModified {
                name: name.to_owned(),
                modified: modified.clone(),
            },
            None,
            directive,
        );
        Some(modified)
    }

    async fn probe_npm_packument_modified(
        &self,
        name: &str,
    ) -> Option<(String, super::cache::MetadataCacheDirective)> {
        let url = format!("{}/{}", self.npm_registry_url, name);
        let lane = self.http.next_policy_lane();
        let request = self
            .http
            .for_policy_metadata_url_lane(&url, lane)
            .await
            .ok()?
            .get(&url)
            .header("Accept", "application/vnd.npm.install-v1+json")
            .header(reqwest::header::ACCEPT_ENCODING, "identity")
            .header(
                reqwest::header::RANGE,
                format!("bytes=-{MODIFIED_PROBE_BYTES}"),
            );
        let response = self
            .send_policy_metadata_request_on_lane(request, lane)
            .await
            .ok()?;
        // Dropping any other answer unread keeps a registry that ignores the
        // range from sending its whole document.
        if response.status() != reqwest::StatusCode::PARTIAL_CONTENT {
            return None;
        }
        let (start, end, _) = response
            .headers()
            .get(reqwest::header::CONTENT_RANGE)
            .and_then(|value| value.to_str().ok())
            .and_then(parse_suffix_content_range)?;
        let expected_len = end - start + 1;
        if expected_len > MODIFIED_PROBE_BYTES {
            return None;
        }
        let directive = Self::metadata_cache_directive(response.headers());
        let body = read_capped_body(
            response,
            MODIFIED_PROBE_BYTES as usize,
            "npm packument modified probe",
        )
        .await
        .ok()?;
        if body.len() as u64 != expected_len {
            return None;
        }
        Some((extract_modified_from_packument_suffix(&body)?, directive))
    }
}
