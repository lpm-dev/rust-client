//! What expired cache entries last said about a public npm package, read
//! without network. A resolver revalidating a stale cache otherwise learns a
//! package's dependencies only when its revalidation answers, so requests go
//! out one dependency level at a time; the expired view names them at once.

use super::*;

impl RegistryClient {
    /// The expired entry `name`'s next resolution would revalidate: its
    /// complete history, else its partial one, else its `/latest` document.
    /// None when nothing is cached or any of those entries is still fresh,
    /// since a fetch then answers from it at once.
    pub async fn npm_stale_resolver_view<P: MetadataProjection>(
        &self,
        name: &str,
        access: PublicNpmAccess<'_>,
    ) -> Option<StaleResolverView<P>> {
        let complete_path = self.cache_path(&self.npm_direct_metadata_cache_key(name, access));
        let preferred_path = self.cache_path(&self.npm_preferred_metadata_cache_key(name, access));
        let latest_path = self.cache_path(&self.npm_latest_metadata_cache_key(name, access));
        if complete_path.is_none() && preferred_path.is_none() && latest_path.is_none() {
            return None;
        }
        let mutations = Arc::clone(&self.metadata_cache_mutations);
        let target_name = name.to_owned();
        let prefer_offline_max_staleness = self.prefer_offline_max_staleness;
        let force_revalidate = self.force_revalidate_metadata;
        tokio::task::spawn_blocking(move || {
            let open = |path: &Option<std::path::PathBuf>| {
                path.as_deref()
                    .and_then(crate::client::cache::open_metadata_cache_entry)
            };
            let preferred = open(&preferred_path);
            let complete = open(&complete_path);
            let latest = open(&latest_path);
            // Any usable entry answers demand's own fetch at once.
            if !force_revalidate
                && [&preferred, &complete, &latest]
                    .into_iter()
                    .flatten()
                    .any(|entry| {
                        entry
                            .effective_remaining_freshness(prefer_offline_max_staleness)
                            .is_some()
                    })
            {
                return None;
            }
            if let (Some(path), Some(entry)) = (complete_path, complete) {
                let mutation = RegistryClient::metadata_cache_mutation_in(&mutations, &path);
                let content_revision = mutation
                    .content_revision
                    .load(std::sync::atomic::Ordering::Acquire);
                let history = match entry.resolve::<resolver_cache::ResolverMetadata, P>(
                    &path,
                    mutation,
                    content_revision,
                )? {
                    CachedResolution::Projected {
                        value,
                        facts,
                        source,
                    } => CachedHistory::projected(value, facts, source.is_none()),
                    CachedResolution::Document { value, source } => {
                        if !batch_metadata_entry_matches_name(&target_name, &value.0) {
                            return None;
                        }
                        CachedHistory::document(value.0, true, Vec::new(), source)
                    }
                };
                return Some(StaleResolverView::History {
                    versions_complete: history.versions_complete(),
                    metadata: history.metadata,
                });
            }
            if let (Some(path), Some(entry)) = (preferred_path, preferred) {
                let mutation = RegistryClient::metadata_cache_mutation_in(&mutations, &path);
                let content_revision = mutation
                    .content_revision
                    .load(std::sync::atomic::Ordering::Acquire);
                let history = match entry.resolve::<ResolverPreferred, P>(
                    &path,
                    mutation,
                    content_revision,
                )? {
                    CachedResolution::Projected {
                        value,
                        facts,
                        source,
                    } => CachedHistory::projected(value, facts, source.is_none()),
                    CachedResolution::Document { value, source } => {
                        let preferred = PreferredMetadata::from(value);
                        if !preferred.is_valid(&target_name) {
                            return None;
                        }
                        CachedHistory::document(
                            preferred.metadata,
                            preferred.versions_complete,
                            preferred.covered_ranges,
                            source,
                        )
                    }
                };
                return Some(StaleResolverView::History {
                    versions_complete: history.versions_complete(),
                    metadata: history.metadata,
                });
            }
            let mut entry = latest?;
            let manifest = crate::client::cache::decode_metadata_cache_payload::<VersionMetadata>(
                &mut entry.reader,
            )?;
            latest::valid_latest(&target_name, &manifest)
                .then(|| StaleResolverView::Latest(Box::new(manifest)))
        })
        .await
        .ok()
        .flatten()
    }
}
