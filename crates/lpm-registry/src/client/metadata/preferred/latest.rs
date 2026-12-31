use super::*;
use crate::TimedPreferredMetadata;

/// Delay before firing `/<pkg>/latest` as a hedge while abbreviated packument
/// history is already in flight. Small/fast packuments finish well under 80 ms,
/// cutting cold HTTP traffic nearly in half, while large packuments still get
/// fast `/latest` answers.
const LATEST_HEDGE_DELAY: Duration = Duration::from_millis(80);

enum Preference<P> {
    History(Box<CachedHistory<P>>),
    Latest(Arc<VersionMetadata>),
}

enum PreferenceProbe<P> {
    Hit(Preference<P>),
    Miss {
        has_stale_complete_validator: bool,
        stale_preferred_coverage: Option<StalePreferredCoverage>,
        /// The version of an expired latest document. npm sends no validator
        /// for `/<pkg>/latest`, so this is a hint: while it satisfies the
        /// range, asking `/latest` again (2–3 KB) usually answers without the
        /// packument.
        stale_latest_version: Option<String>,
    },
}

/// How one known preference answers a ranged request.
enum Selection<P> {
    Ready(Box<Selected<P>>),
    CompleteHistory,
    History,
}

struct Selected<P> {
    metadata: ResolutionMetadata<P>,
    versions_complete: bool,
    platform_metadata_complete: bool,
}

impl<P> Selected<P> {
    fn with_timings(self, timings: PackageMetadataFetchTimings) -> TimedPreferredResolution<P> {
        TimedPreferredResolution {
            metadata: self.metadata,
            timings,
            versions_complete: self.versions_complete,
            platform_metadata_complete: self.platform_metadata_complete,
        }
    }
}

fn select_preference<P: MetadataProjection>(
    name: &str,
    preference: Preference<P>,
    range_raw: Option<&str>,
    accepts: &impl Fn(&str) -> bool,
) -> Selection<P> {
    match preference {
        Preference::History(selected) if selected.covers(range_raw, accepts) => {
            Selection::Ready(Box::new(Selected {
                versions_complete: selected.versions_complete(),
                metadata: selected.metadata,
                platform_metadata_complete: false,
            }))
        }
        Preference::History(_) => Selection::CompleteHistory,
        Preference::Latest(manifest) if accepts(&manifest.version) && !manifest.is_deprecated() => {
            let version = manifest.version.clone();
            match package_metadata_from_version_doc(name, &version, manifest.as_ref().clone()) {
                Ok(mut metadata) => {
                    metadata.dist_tags.insert("latest".to_owned(), version);
                    Selection::Ready(Box::new(Selected {
                        metadata: ResolutionMetadata::Document {
                            metadata: std::sync::Arc::new(metadata),
                            projection: None,
                        },
                        versions_complete: false,
                        platform_metadata_complete: true,
                    }))
                }
                Err(_) => Selection::History,
            }
        }
        Preference::Latest(_) => Selection::History,
    }
}

pub(super) fn valid_latest(name: &str, manifest: &VersionMetadata) -> bool {
    if manifest.name != name || lpm_semver::Version::parse(&manifest.version).is_err() {
        return false;
    }
    let Some(dist) = &manifest.dist else {
        return false;
    };
    let valid_url = dist.tarball.as_deref().is_some_and(|value| {
        reqwest::Url::parse(value)
            .is_ok_and(|url| matches!(url.scheme(), "http" | "https") && url.host_str().is_some())
    });
    let valid_integrity = match dist.integrity.as_deref() {
        Some(value) => lpm_common::Sri::parse(value).is_ok(),
        None => dist.shasum.as_deref().is_some_and(|value| {
            value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
        }),
    };
    valid_url && valid_integrity
}

impl RegistryClient {
    pub(in crate::client) fn npm_latest_metadata_cache_key(
        &self,
        name: &str,
        access: PublicNpmAccess<'_>,
    ) -> String {
        self.npm_access_cache_key("npm-direct-latest", name, access)
    }

    /// Resolve a ranged request from the smallest document that can answer it.
    ///
    /// Fresh history caches take precedence over cached latest documents. Without a
    /// usable cache, the latest document and the preferred history are requested
    /// together: a latest version inside the range answers the request and cancels
    /// the history transfer, while any other outcome continues with the history
    /// already in flight, so a miss never adds a sequential round trip. Partial
    /// documents never populate complete-history caches or provide
    /// publication-time authority.
    pub async fn get_npm_preferred_resolution_metadata_with_timings<F>(
        &self,
        name: &str,
        access: PublicNpmAccess<'_>,
        accepts: F,
    ) -> Result<TimedPreferredMetadata, LpmError>
    where
        F: Fn(&str) -> bool + Send + Sync + 'static,
    {
        self.get_npm_preferred_resolution_with_timings::<NoProjection, _>(name, access, accepts)
            .await
            .map(TimedPreferredMetadata::from)
    }

    /// Like [`Self::get_npm_preferred_resolution_metadata_with_timings`], but a
    /// cached history answers with its stored projection `P` when one is bound,
    /// and a document that has none carries the slot for storing it.
    #[tracing::instrument(
        target = "lpm_install_timeline",
        level = "debug",
        name = "preferred_metadata",
        skip_all
    )]
    pub async fn get_npm_preferred_resolution_with_timings<P, F>(
        &self,
        name: &str,
        access: PublicNpmAccess<'_>,
        accepts: F,
    ) -> Result<TimedPreferredResolution<P>, LpmError>
    where
        P: MetadataProjection,
        F: Fn(&str) -> bool + Send + Sync + 'static,
    {
        self.get_npm_preferred_resolution_for_range_with_timings(name, access, None, accepts)
            .await
    }

    /// Range-aware variant of [`Self::get_npm_preferred_resolution_with_timings`]
    /// that can selectively decode only matching versions from a large packument
    /// (e.g. `@prisma/client@^5.22.0` when `latest` is `7.x`) without
    /// deserializing tens of thousands of out-of-range or prerelease versions.
    #[tracing::instrument(
        target = "lpm_install_timeline",
        level = "debug",
        name = "preferred_metadata",
        skip_all
    )]
    pub async fn get_npm_preferred_resolution_for_range_with_timings<P, F>(
        &self,
        name: &str,
        access: PublicNpmAccess<'_>,
        range_raw: Option<&str>,
        accepts: F,
    ) -> Result<TimedPreferredResolution<P>, LpmError>
    where
        P: MetadataProjection,
        F: Fn(&str) -> bool + Send + Sync + 'static,
    {
        self.get_npm_preferred_resolution_for_range_with_query_and_timings(
            name,
            access,
            range_raw,
            P::Query::default(),
            accepts,
        )
        .await
    }

    /// Query-aware variant of [`Self::get_npm_preferred_resolution_for_range_with_timings`]
    /// that forwards `query` into indexed binary projections so warm cache hits
    /// decode only the matching version(s) instead of the entire packument.
    #[tracing::instrument(
        target = "lpm_install_timeline",
        level = "debug",
        name = "preferred_metadata",
        skip_all
    )]
    pub async fn get_npm_preferred_resolution_for_range_with_query_and_timings<P, F>(
        &self,
        name: &str,
        access: PublicNpmAccess<'_>,
        range_raw: Option<&str>,
        query: P::Query,
        accepts: F,
    ) -> Result<TimedPreferredResolution<P>, LpmError>
    where
        P: MetadataProjection,
        F: Fn(&str) -> bool + Send + Sync + 'static,
    {
        crate::timing::record_metadata_request(name);
        let range_owned = range_raw.map(str::to_owned);
        let mut timings = PackageMetadataFetchTimings::default();
        let complete_key = self.npm_direct_metadata_cache_key(name, access);
        let latest_key = self.npm_latest_metadata_cache_key(name, access);
        let history_flight_token = metadata_fetch_flight_token(&complete_key);
        let latest_flight_token = metadata_fetch_flight_token(&latest_key);
        let started = std::time::Instant::now();
        let probe = self
            .probe_preference_cache::<P>(name, access, &latest_key, query)
            .await;
        timings.cache_read_ms += started.elapsed().as_millis();
        match probe {
            PreferenceProbe::Hit(preference) => {
                match select_preference(name, preference, range_owned.as_deref(), &accepts) {
                    Selection::Ready(selected) => {
                        timings.cache_hit = true;
                        crate::timing::record_metadata_cache_hit();
                        Ok(selected.with_timings(timings))
                    }
                    Selection::CompleteHistory => {
                        let mut fetched = self
                            .get_npm_metadata_direct_inner(
                                name,
                                MetadataCachePolicy::UseFresh,
                                access,
                            )
                            .await?;
                        self.invalidate_metadata_cache_key(
                            &self.npm_preferred_metadata_cache_key(name, access),
                        );
                        fetched.timings.add_attempt(&timings);
                        Ok(TimedPreferredResolution {
                            metadata: ResolutionMetadata::Document {
                                metadata: std::sync::Arc::new(fetched.metadata),
                                projection: None,
                            },
                            timings: fetched.timings,
                            versions_complete: true,
                            platform_metadata_complete: false,
                        })
                    }
                    Selection::History => {
                        crate::timing::record_metadata_cache_miss();
                        self.fetch_npm_preferred_history_with_token::<_, true, P>(
                            name,
                            access,
                            range_owned,
                            accepts,
                            timings,
                            history_flight_token,
                        )
                        .await
                    }
                }
            }
            PreferenceProbe::Miss {
                has_stale_complete_validator,
                stale_preferred_coverage,
                stale_latest_version,
            } => {
                crate::timing::record_metadata_cache_miss();
                let has_usable_stale_history_validator = has_stale_complete_validator
                    || stale_preferred_coverage
                        .as_ref()
                        .is_some_and(|coverage| coverage.covers(range_owned.as_deref(), &accepts));
                if has_usable_stale_history_validator {
                    self.fetch_npm_preferred_history_with_token::<_, true, P>(
                        name,
                        access,
                        range_owned,
                        accepts,
                        timings,
                        history_flight_token,
                    )
                    .await
                } else if stale_latest_version.as_deref().is_some_and(&accepts) {
                    let (latest_result, mut latest_timings) = self
                        .fetch_latest_leg_with_token::<P>(
                            name,
                            access,
                            &latest_key,
                            latest_flight_token,
                        )
                        .await;
                    latest_timings.add_attempt(&timings);
                    if let Ok(preference) = latest_result
                        && let Selection::Ready(selected) =
                            select_preference(name, preference, range_owned.as_deref(), &accepts)
                    {
                        return Ok(selected.with_timings(latest_timings));
                    }
                    self.fetch_npm_preferred_history_with_token::<_, true, P>(
                        name,
                        access,
                        range_owned,
                        accepts,
                        latest_timings,
                        history_flight_token,
                    )
                    .await
                } else {
                    self.race_latest_and_history(
                        name,
                        access,
                        &latest_key,
                        range_owned,
                        accepts,
                        timings,
                        history_flight_token,
                        latest_flight_token,
                    )
                    .await
                }
            }
        }
    }

    /// Like [`Self::get_npm_preferred_resolution_with_timings`], but only tries
    /// cached preferences and the single `/<pkg>/latest` document without racing
    /// a partial packument download. Returns `Ok(None)` when `/latest` is absent
    /// or does not satisfy `accepts`, letting speculative prefetch callers fall
    /// back to a complete packument fetch without discarding versions.
    pub async fn try_get_npm_latest_resolution_with_timings<P, F>(
        &self,
        name: &str,
        access: PublicNpmAccess<'_>,
        accepts: F,
    ) -> Result<Option<TimedPreferredResolution<P>>, LpmError>
    where
        P: MetadataProjection,
        F: Fn(&str) -> bool + Send + Sync + 'static,
    {
        self.try_get_npm_latest_resolution_for_range_with_timings(name, access, None, accepts)
            .await
    }

    pub async fn try_get_npm_latest_resolution_for_range_with_timings<P, F>(
        &self,
        name: &str,
        access: PublicNpmAccess<'_>,
        range_raw: Option<&str>,
        accepts: F,
    ) -> Result<Option<TimedPreferredResolution<P>>, LpmError>
    where
        P: MetadataProjection,
        F: Fn(&str) -> bool + Send + Sync + 'static,
    {
        let mut timings = PackageMetadataFetchTimings::default();
        let latest_key = self.npm_latest_metadata_cache_key(name, access);
        let latest_flight_token = metadata_fetch_flight_token(&latest_key);
        let started = std::time::Instant::now();
        let probe = self
            .probe_preference_cache::<P>(name, access, &latest_key, P::Query::default())
            .await;
        timings.cache_read_ms += started.elapsed().as_millis();
        match probe {
            PreferenceProbe::Hit(preference) => {
                return Ok(
                    match select_preference(name, preference, range_raw, &accepts) {
                        Selection::Ready(selected) => {
                            timings.cache_hit = true;
                            Some(selected.with_timings(timings))
                        }
                        Selection::CompleteHistory | Selection::History => None,
                    },
                );
            }
            PreferenceProbe::Miss {
                has_stale_complete_validator,
                stale_preferred_coverage,
                ..
            } if has_stale_complete_validator
                || stale_preferred_coverage
                    .as_ref()
                    .is_some_and(|coverage| coverage.covers(range_raw, &accepts)) =>
            {
                return Ok(None);
            }
            PreferenceProbe::Miss { .. } => {}
        }
        let (latest_result, mut latest_timings) = self
            .fetch_latest_leg_with_token::<P>(name, access, &latest_key, latest_flight_token)
            .await;
        latest_timings.add_attempt(&timings);
        match latest_result {
            Ok(preference) => match select_preference(name, preference, range_raw, &accepts) {
                Selection::Ready(selected) => Ok(Some(selected.with_timings(latest_timings))),
                Selection::CompleteHistory | Selection::History => Ok(None),
            },
            Err(
                error @ (LpmError::NpmFirewallBlocked(_)
                | LpmError::AuthRequired
                | LpmError::SessionExpired
                | LpmError::EnvTokenRejected),
            ) => Err(error),
            Err(_) => Ok(None),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn race_latest_and_history<P, F>(
        &self,
        name: &str,
        access: PublicNpmAccess<'_>,
        latest_key: &str,
        range_raw: Option<String>,
        accepts: F,
        timings: PackageMetadataFetchTimings,
        history_flight_token: MetadataFetchFlightToken,
        latest_flight_token: MetadataFetchFlightToken,
    ) -> Result<TimedPreferredResolution<P>, LpmError>
    where
        P: MetadataProjection,
        F: Fn(&str) -> bool + Send + Sync + 'static,
    {
        let accepts = Arc::new(accepts);
        let history_accepts = Arc::clone(&accepts);
        let history = self.fetch_npm_preferred_history_with_token::<_, true, P>(
            name,
            access,
            range_raw.clone(),
            move |version: &str| history_accepts(version),
            PackageMetadataFetchTimings::default(),
            history_flight_token,
        );
        tokio::pin!(history);

        let hedge_delay = tokio::time::sleep(LATEST_HEDGE_DELAY);
        tokio::pin!(hedge_delay);
        let early_history_error = tokio::select! {
            biased;
            history_outcome = &mut history => {
                match history_outcome {
                    Ok(mut fetched) => {
                        fetched.timings.add_attempt(&timings);
                        return Ok(fetched);
                    }
                    Err(error) => Some(error),
                }
            }
            () = &mut hedge_delay => None,
        };
        if let Some(history_error) = early_history_error {
            let (latest_result, mut latest_timings) = self
                .fetch_latest_leg_with_token(name, access, latest_key, latest_flight_token)
                .await;
            latest_timings.add_attempt(&timings);
            return match latest_result.map(|preference| {
                select_preference(name, preference, range_raw.as_deref(), &*accepts)
            }) {
                Ok(Selection::Ready(selected)) => Ok(selected.with_timings(latest_timings)),
                _ => Err(history_error),
            };
        }

        let latest =
            self.fetch_latest_leg_with_token(name, access, latest_key, latest_flight_token);
        tokio::pin!(latest);
        let (latest_result, latest_timings) = tokio::select! {
            biased;
            latest_outcome = &mut latest => latest_outcome,
            history_outcome = &mut history => {
                let history_error = match history_outcome {
                    Ok(mut fetched) => {
                        fetched.timings.add_attempt(&timings);
                        return Ok(fetched);
                    }
                    Err(error) => error,
                };
                let (latest_result, mut latest_timings) = latest.await;
                latest_timings.add_attempt(&timings);
                return match latest_result
                    .map(|preference| select_preference(name, preference, range_raw.as_deref(), &*accepts))
                {
                    Ok(Selection::Ready(selected)) => Ok(selected.with_timings(latest_timings)),
                    _ => Err(history_error),
                };
            }
        };
        if let Ok(preference) = latest_result
            && let Selection::Ready(selected) =
                select_preference(name, preference, range_raw.as_deref(), &*accepts)
        {
            let mut answer = latest_timings;
            answer.add_attempt(&timings);
            return Ok(selected.with_timings(answer));
        }
        let mut fetched = history.await?;
        fetched.timings.add_concurrent_attempt(&latest_timings);
        fetched.timings.add_attempt(&timings);
        Ok(fetched)
    }

    /// Read a fresh direct abbreviated packument's stored projection using
    /// `query`, returning `Some((projection, is_partial))` without touching
    /// zstd MessagePack when the projection answers the query directly.
    pub async fn read_direct_projected_if_fresh<P: MetadataProjection>(
        &self,
        name: &str,
        access: PublicNpmAccess<'_>,
        query: P::Query,
    ) -> Option<(P, bool)> {
        if self.force_revalidate_metadata || P::FORMAT.is_empty() {
            return None;
        }
        let complete_key = self.npm_direct_metadata_cache_key(name, access);
        let path = self.existing_cache_path(&complete_key)?;
        let prefer_offline_max_staleness = self.prefer_offline_max_staleness;
        tokio::task::spawn_blocking(move || {
            let entry = crate::client::cache::open_metadata_cache_entry(&path)?;
            entry.effective_remaining_freshness(prefer_offline_max_staleness)?;
            let (value, _facts, is_partial) =
                crate::client::projection::read_projection_with_query::<P>(
                    &path,
                    entry.header.content_id,
                    &query,
                )?;
            Some((value, is_partial))
        })
        .await
        .ok()
        .flatten()
    }

    async fn probe_preference_cache<P: MetadataProjection>(
        &self,
        name: &str,
        access: PublicNpmAccess<'_>,
        latest_key: &str,
        query: P::Query,
    ) -> PreferenceProbe<P> {
        let mem_latest_body = self
            .history_cache
            .lookup(latest_key)
            .1
            .map(|entry| Arc::clone(&entry.body));
        let preferred_path =
            self.existing_cache_path(&self.npm_preferred_metadata_cache_key(name, access));
        let complete_path =
            self.existing_cache_path(&self.npm_direct_metadata_cache_key(name, access));
        let latest_path = self.existing_cache_path(latest_key);

        if preferred_path.is_none() && complete_path.is_none() && latest_path.is_none() {
            if let Some(body) = mem_latest_body {
                let body_len = body.bytes().len();
                let parse = move || {
                    serde_json::from_slice::<VersionMetadata>(lpm_common::strip_utf8_bom_bytes(
                        body.bytes(),
                    ))
                };
                let manifest = if body_len < crate::client::body::BLOCKING_METADATA_PARSE_THRESHOLD
                {
                    parse().ok()
                } else {
                    tokio::task::spawn_blocking(parse)
                        .await
                        .ok()
                        .and_then(Result::ok)
                };
                if let Some(manifest) = manifest.filter(|manifest| valid_latest(name, manifest)) {
                    return PreferenceProbe::Hit(Preference::Latest(Arc::new(manifest)));
                }
            }
            return PreferenceProbe::Miss {
                has_stale_complete_validator: false,
                stale_preferred_coverage: None,
                stale_latest_version: None,
            };
        }

        let mutations = Arc::clone(&self.metadata_cache_mutations);
        let target_name = name.to_owned();
        let prefer_offline_max_staleness = self.prefer_offline_max_staleness;
        let force_revalidate = self.force_revalidate_metadata;
        tokio::task::spawn_blocking(move || {
            let mut has_stale_complete_validator = false;
            let mut stale_preferred_coverage = None;
            if let Some(path) = preferred_path {
                let mutation = RegistryClient::metadata_cache_mutation_in(&mutations, &path);
                let content_revision = mutation
                    .content_revision
                    .load(std::sync::atomic::Ordering::Acquire);
                if let Some(mut entry) = crate::client::cache::open_metadata_cache_entry(&path) {
                    let entry_has_etag = entry.header.etag.is_some();
                    if !force_revalidate
                        && entry
                            .effective_remaining_freshness(prefer_offline_max_staleness)
                            .is_some()
                    {
                        if let Some(resolution) = entry.resolve::<ResolverPreferred, P>(
                            &path,
                            Arc::clone(&mutation),
                            content_revision,
                        ) {
                            match resolution {
                                CachedResolution::Projected {
                                    value,
                                    facts,
                                    source,
                                } => {
                                    return PreferenceProbe::Hit(Preference::History(Box::new(
                                        CachedHistory::projected(value, facts, source.is_none()),
                                    )));
                                }
                                CachedResolution::Document { value, source } => {
                                    let preferred = PreferredMetadata::from(value);
                                    if preferred.is_valid(&target_name) {
                                        return PreferenceProbe::Hit(Preference::History(
                                            Box::new(CachedHistory::document(
                                                preferred.metadata,
                                                preferred.versions_complete,
                                                preferred.covered_ranges,
                                                source,
                                            )),
                                        ));
                                    }
                                }
                            }
                        }
                    } else if entry_has_etag {
                        stale_preferred_coverage =
                            read_stale_preferred_coverage_from_entry(&mut entry, &target_name);
                    }
                }
            }
            if let Some(path) = complete_path {
                let mutation = RegistryClient::metadata_cache_mutation_in(&mutations, &path);
                let content_revision = mutation
                    .content_revision
                    .load(std::sync::atomic::Ordering::Acquire);
                if let Some(entry) = crate::client::cache::open_metadata_cache_entry(&path) {
                    let entry_has_etag = entry.header.etag.is_some();
                    if !force_revalidate
                        && entry
                            .effective_remaining_freshness(prefer_offline_max_staleness)
                            .is_some()
                        && let Some(resolution) = entry
                            .resolve_with_query::<resolver_cache::ResolverMetadata, P>(
                                &path,
                                Arc::clone(&mutation),
                                content_revision,
                                &query,
                            )
                    {
                        match resolution {
                            CachedResolution::Projected {
                                value,
                                facts,
                                source,
                            } => {
                                return PreferenceProbe::Hit(Preference::History(Box::new(
                                    CachedHistory::projected(value, facts, source.is_none()),
                                )));
                            }
                            CachedResolution::Document { value, source } => {
                                if batch_metadata_entry_matches_name(&target_name, &value.0) {
                                    return PreferenceProbe::Hit(Preference::History(Box::new(
                                        CachedHistory::document(value.0, true, Vec::new(), source),
                                    )));
                                }
                            }
                        }
                    }
                    has_stale_complete_validator |= entry_has_etag;
                }
            }
            if let Some(body) = mem_latest_body
                && let Ok(manifest) = serde_json::from_slice::<VersionMetadata>(
                    lpm_common::strip_utf8_bom_bytes(body.bytes()),
                )
                && valid_latest(&target_name, &manifest)
            {
                return PreferenceProbe::Hit(Preference::Latest(Arc::new(manifest)));
            }
            let mut stale_latest_version = None;
            if let Some(path) = latest_path
                && let Some(mut entry) = crate::client::cache::open_metadata_cache_entry(&path)
            {
                let is_fresh = !force_revalidate
                    && entry
                        .effective_remaining_freshness(prefer_offline_max_staleness)
                        .is_some();
                if let Some(manifest) = crate::client::cache::decode_metadata_cache_payload::<
                    VersionMetadata,
                >(&mut entry.reader)
                    && valid_latest(&target_name, &manifest)
                {
                    if is_fresh {
                        return PreferenceProbe::Hit(Preference::Latest(Arc::new(manifest)));
                    }
                    stale_latest_version = Some(manifest.version);
                }
            }
            PreferenceProbe::Miss {
                has_stale_complete_validator,
                stale_preferred_coverage,
                stale_latest_version,
            }
        })
        .await
        .unwrap_or(PreferenceProbe::Miss {
            has_stale_complete_validator: false,
            stale_preferred_coverage: None,
            stale_latest_version: None,
        })
    }

    /// Fetch the latest document after the caller found no usable cache. The flight
    /// re-checks preference caches only when another concurrent flight ran.
    async fn fetch_latest_leg_with_token<P: MetadataProjection>(
        &self,
        name: &str,
        access: PublicNpmAccess<'_>,
        key: &str,
        flight_token: MetadataFetchFlightToken,
    ) -> (Result<Preference<P>, LpmError>, PackageMetadataFetchTimings) {
        let mut timings = PackageMetadataFetchTimings::default();
        let flight = flight_token.lock().await;
        let _history_flight = self.history_cache.flight(key).await;
        let (generation, _) = self.history_cache.lookup(key);
        if flight.should_recheck_disk() {
            let started = std::time::Instant::now();
            let probe = self
                .probe_preference_cache(name, access, key, P::Query::default())
                .await;
            timings.cache_read_ms += started.elapsed().as_millis();
            if let PreferenceProbe::Hit(cached) = probe {
                timings.cache_hit = true;
                return (Ok(cached), timings);
            }
        }
        let rpc_start = std::time::Instant::now();
        let result = self
            .fetch_latest_document(name, access, key, generation, &mut timings)
            .await;
        crate::timing::record_rpc(rpc_start.elapsed());
        (result.map(Preference::Latest), timings)
    }

    async fn fetch_latest_document(
        &self,
        name: &str,
        access: PublicNpmAccess<'_>,
        key: &str,
        generation: u64,
        timings: &mut PackageMetadataFetchTimings,
    ) -> Result<Arc<VersionMetadata>, LpmError> {
        let started = std::time::Instant::now();
        let validator = self.read_cache_validator_async(key).await;
        timings.validator_read_ms += started.elapsed().as_millis();
        let url = format!(
            "{}/latest",
            super::super::npm_packument_url(&self.npm_registry_url, name)
        );
        let request = self
            .npm_registry_get(&url, "application/json", access)
            .await?;
        let request = Self::apply_cached_etag(request, validator.as_ref());
        let started = std::time::Instant::now();
        let result = self
            .send_package_metadata_request_with_npmrc_auth(request, access.auth())
            .await;
        timings.http_ms += started.elapsed().as_millis();
        let mut response = result?;
        if response.status() == reqwest::StatusCode::NOT_MODIFIED {
            let started = std::time::Instant::now();
            let cached = self
                .cached_metadata_after_304_at_generation::<VersionMetadata, _>(
                    key,
                    &response,
                    validator.as_ref(),
                    |manifest| valid_latest(name, manifest),
                    Some(generation),
                )
                .await;
            timings.cache_after_304_ms += started.elapsed().as_millis();
            if let Some(cached) = cached {
                timings.not_modified = true;
                let expires_at = std::time::Instant::now() + cached.remaining_freshness;
                if !cached.remaining_freshness.is_zero() {
                    let history_cache = Arc::clone(&self.history_cache);
                    let (cached, body) = tokio::task::spawn_blocking(move || {
                        let body = history_cache.retain_json(&cached.value);
                        (cached, body)
                    })
                    .await
                    .map_err(|error| {
                        LpmError::Internal(format!("latest revalidation task failed: {error}"))
                    })?;
                    if let Some(body) = body {
                        let stale_reuse_allowed =
                            Self::metadata_cache_directive(response.headers()).stale_reuse()
                                != crate::client::cache::StaleReuse::Forbid;
                        self.history_cache.insert(
                            key.to_owned(),
                            generation,
                            crate::client::history_cache::HistoryEntry {
                                body,
                                expires_at,
                                etag: None,
                                stale_reuse_allowed,
                            },
                        );
                    }
                    return Ok(Arc::new(cached.value));
                }
                return Ok(Arc::new(cached.value));
            }
            let request = self
                .npm_registry_get(&url, "application/json", access)
                .await?;
            let started = std::time::Instant::now();
            let result = self
                .send_package_metadata_request_with_npmrc_auth(request, access.auth())
                .await;
            timings.http_ms += started.elapsed().as_millis();
            response = result?;
        }
        let etag = Self::response_etag(&response);
        let directive = Self::metadata_cache_directive(response.headers());
        let expires_at = directive
            .local_freshness()
            .filter(|fresh_for| !fresh_for.is_zero())
            .map(|fresh_for| std::time::Instant::now() + fresh_for);
        let history_cache = expires_at.map(|_| Arc::clone(&self.history_cache));
        let (parsed, body) = crate::client::body::parse_capped_metadata_owned_attempt(
            response,
            MAX_VERSION_METADATA_BYTES,
            &format!("latest npm document {name}"),
            move |bytes| {
                let manifest = serde_json::from_slice::<VersionMetadata>(
                    lpm_common::strip_utf8_bom_bytes(&bytes),
                )?;
                let body = history_cache.and_then(|cache| cache.retain_compact(bytes));
                Ok((manifest, body))
            },
        )
        .await;
        timings.body_read_ms += body.body_read_ms;
        timings.json_decode_ms += body.json_parse_ms;
        timings.body_bytes += body.body_bytes;
        let (manifest, body) = parsed?;
        if !valid_latest(name, &manifest) {
            return Err(LpmError::Registry(format!(
                "latest npm document has an invalid package binding for {name}"
            )));
        }
        if let (Some(body), Some(expires_at)) = (body, expires_at) {
            self.history_cache.insert(
                key.to_owned(),
                generation,
                crate::client::history_cache::HistoryEntry {
                    body,
                    expires_at,
                    etag: None,
                    stale_reuse_allowed: directive.stale_reuse()
                        != crate::client::cache::StaleReuse::Forbid,
                },
            );
        }
        let started = std::time::Instant::now();
        let (manifest, _written) = self
            .write_metadata_cache_entry_arc_async(
                key,
                Arc::new(manifest),
                etag.as_deref(),
                directive,
                Some(generation),
            )
            .await?;
        timings.cache_write_dispatch_ms += started.elapsed().as_millis();
        Ok(manifest)
    }
}
