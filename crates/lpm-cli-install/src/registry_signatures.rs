use futures::StreamExt;
use lpm_common::LpmError;
use lpm_registry::{
    RegistryClient, RegistrySignature, RegistrySignatureVerification, RegistrySigningKey,
    RouteTable, UpstreamRoute,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

const VERIFY_CONCURRENCY: usize = 16;

#[derive(Debug, Default)]
pub struct RegistrySignatureTimings {
    total_wall_ns: AtomicU64,
    hydration_ns: AtomicU64,
    hydration_count: AtomicU64,
    key_fetch_ns: AtomicU64,
    key_fetch_count: AtomicU64,
    crypto_ns: AtomicU64,
    crypto_count: AtomicU64,
    crypto_max_ns: AtomicU64,
}

impl RegistrySignatureTimings {
    fn record_total_wall(&self, elapsed: std::time::Duration) {
        self.total_wall_ns
            .fetch_add(elapsed.as_nanos() as u64, Ordering::Relaxed);
    }

    fn record_hydration(&self, elapsed: std::time::Duration) {
        self.hydration_ns
            .fetch_add(elapsed.as_nanos() as u64, Ordering::Relaxed);
        self.hydration_count.fetch_add(1, Ordering::Relaxed);
    }

    fn record_key_fetch(&self, elapsed: std::time::Duration) {
        self.key_fetch_ns
            .fetch_add(elapsed.as_nanos() as u64, Ordering::Relaxed);
        self.key_fetch_count.fetch_add(1, Ordering::Relaxed);
    }

    fn record_crypto(&self, elapsed: std::time::Duration) {
        let ns = elapsed.as_nanos() as u64;
        self.crypto_ns.fetch_add(ns, Ordering::Relaxed);
        self.crypto_count.fetch_add(1, Ordering::Relaxed);
        let mut current = self.crypto_max_ns.load(Ordering::Relaxed);
        while ns > current {
            match self.crypto_max_ns.compare_exchange_weak(
                current,
                ns,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(next) => current = next,
            }
        }
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "total_wall_ms": self.total_wall_ns.load(Ordering::Relaxed) / 1_000_000,
            "hydration": {
                "sum_ms": self.hydration_ns.load(Ordering::Relaxed) / 1_000_000,
                "count": self.hydration_count.load(Ordering::Relaxed),
            },
            "key_fetch": {
                "sum_ms": self.key_fetch_ns.load(Ordering::Relaxed) / 1_000_000,
                "count": self.key_fetch_count.load(Ordering::Relaxed),
            },
            "crypto_verify": {
                "sum_ms": self.crypto_ns.load(Ordering::Relaxed) / 1_000_000,
                "max_ms": self.crypto_max_ns.load(Ordering::Relaxed) / 1_000_000,
                "count": self.crypto_count.load(Ordering::Relaxed),
            },
        })
    }
}

#[derive(Debug, Clone)]
pub struct RegistrySignatureInput {
    pub name: String,
    pub version: String,
    pub source: Option<String>,
    pub resolved_url: Option<String>,
    pub integrity: Option<String>,
    pub signatures: Vec<RegistrySignature>,
    pub published_at: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrySignatureStatus {
    Verified,
    NotVerified,
    Skipped,
}

impl RegistrySignatureStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::NotVerified => "not_verified",
            Self::Skipped => "skipped",
        }
    }
}

#[derive(Debug, Clone)]
pub enum RegistrySignatureReason {
    MissingIntegrity,
    MissingSignatures,
    MetadataUnavailable(String),
    VerificationFailed(String),
    NonRegistrySource,
    LpmRegistryPackage,
    InvalidSource(String),
}

impl RegistrySignatureReason {
    pub fn code(&self) -> &'static str {
        match self {
            Self::MissingIntegrity => "missing_integrity",
            Self::MissingSignatures => "missing_signatures",
            Self::MetadataUnavailable(_) => "metadata_unavailable",
            Self::VerificationFailed(_) => "verification_failed",
            Self::NonRegistrySource => "non_registry_source",
            Self::LpmRegistryPackage => "lpm_registry_package",
            Self::InvalidSource(_) => "invalid_source",
        }
    }

    pub fn human(&self) -> String {
        match self {
            Self::MissingIntegrity => "missing dist.integrity".to_string(),
            Self::MissingSignatures => "missing dist.signatures".to_string(),
            Self::MetadataUnavailable(err) => format!("metadata unavailable: {err}"),
            Self::VerificationFailed(err) => format!("verification failed: {err}"),
            Self::NonRegistrySource => "not a registry package".to_string(),
            Self::LpmRegistryPackage => "LPM registry package".to_string(),
            Self::InvalidSource(err) => format!("invalid source: {err}"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RegistrySignaturePackageResult {
    pub name: String,
    pub version: String,
    pub status: RegistrySignatureStatus,
    pub reason: Option<RegistrySignatureReason>,
    pub signatures_verified: usize,
    pub hydrated_integrity: Option<String>,
    pub hydrated_signatures: Vec<RegistrySignature>,
    pub hydrated_published_at: Option<String>,
}

impl RegistrySignaturePackageResult {
    pub fn package_id(&self) -> String {
        format!("{}@{}", self.name, self.version)
    }
}

#[derive(Debug, Clone)]
pub struct RegistrySignatureReport {
    pub packages: Vec<RegistrySignaturePackageResult>,
}

impl RegistrySignatureReport {
    pub fn scanned(&self) -> usize {
        self.packages.len()
    }

    pub fn verified(&self) -> usize {
        self.packages
            .iter()
            .filter(|package| package.status == RegistrySignatureStatus::Verified)
            .count()
    }

    pub fn not_verified(&self) -> usize {
        self.packages
            .iter()
            .filter(|package| package.status == RegistrySignatureStatus::NotVerified)
            .count()
    }

    pub fn skipped(&self) -> usize {
        self.packages
            .iter()
            .filter(|package| package.status == RegistrySignatureStatus::Skipped)
            .count()
    }

    pub fn has_failures(&self) -> bool {
        self.not_verified() > 0
    }

    pub fn not_verified_packages(&self) -> impl Iterator<Item = &RegistrySignaturePackageResult> {
        self.packages
            .iter()
            .filter(|package| package.status == RegistrySignatureStatus::NotVerified)
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "success": !self.has_failures(),
            "scanned": self.scanned(),
            "verified": self.verified(),
            "not_verified": self.not_verified(),
            "skipped": self.skipped(),
            "packages": self.packages.iter().map(package_result_to_json).collect::<Vec<_>>(),
        })
    }
}

pub fn verify_packages(
    client: Arc<RegistryClient>,
    route_table: RouteTable,
    inputs: Vec<RegistrySignatureInput>,
    allow_metadata_hydration: bool,
) -> lpm_common::BoxFuture<'static, RegistrySignatureReport> {
    Box::pin(async move {
        verify_packages_with_timings(client, route_table, inputs, allow_metadata_hydration, None)
            .await
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SignatureDedupKey {
    name: String,
    version: String,
    source: Option<String>,
    resolved_url: Option<String>,
    integrity: Option<String>,
    published_at: Option<String>,
    signatures: Vec<(Option<String>, Option<String>)>,
}

impl SignatureDedupKey {
    fn from_input(input: &RegistrySignatureInput) -> Self {
        Self {
            name: input.name.clone(),
            version: input.version.clone(),
            source: input.source.clone(),
            resolved_url: input.resolved_url.clone(),
            integrity: input.integrity.clone(),
            published_at: input.published_at.clone(),
            signatures: input
                .signatures
                .iter()
                .map(|sig| (sig.keyid.clone(), sig.sig.clone()))
                .collect(),
        }
    }
}

pub fn verify_packages_with_timings(
    client: Arc<RegistryClient>,
    route_table: RouteTable,
    inputs: Vec<RegistrySignatureInput>,
    allow_metadata_hydration: bool,
    timings: Option<Arc<RegistrySignatureTimings>>,
) -> lpm_common::BoxFuture<'static, RegistrySignatureReport> {
    Box::pin(async move {
        let total_start = std::time::Instant::now();
        let route_table = Arc::new(route_table);

        let mut seen: std::collections::HashMap<SignatureDedupKey, usize> =
            std::collections::HashMap::with_capacity(inputs.len());
        let mut unique_inputs = Vec::with_capacity(inputs.len());
        let mut index_map = Vec::with_capacity(inputs.len());
        let mut unique_counts = Vec::with_capacity(inputs.len());
        for input in inputs {
            let key = SignatureDedupKey::from_input(&input);
            let unique_idx = match seen.entry(key) {
                std::collections::hash_map::Entry::Occupied(entry) => {
                    let idx = *entry.get();
                    unique_counts[idx] += 1;
                    idx
                }
                std::collections::hash_map::Entry::Vacant(entry) => {
                    let idx = unique_inputs.len();
                    entry.insert(idx);
                    unique_inputs.push(input);
                    unique_counts.push(1usize);
                    idx
                }
            };
            index_map.push(unique_idx);
        }
        drop(seen);

        let unique_results: Vec<RegistrySignaturePackageResult> =
            futures::stream::iter(unique_inputs.into_iter().map(|input| {
                let client = Arc::clone(&client);
                let route_table = Arc::clone(&route_table);
                let timings = timings.clone();
                async move {
                    verify_one_package(
                        client,
                        route_table,
                        input,
                        allow_metadata_hydration,
                        timings.as_deref(),
                    )
                    .await
                }
            }))
            .buffered(VERIFY_CONCURRENCY)
            .collect()
            .await;

        let packages = if unique_results.len() == index_map.len() {
            unique_results
        } else {
            let mut slots: Vec<Option<RegistrySignaturePackageResult>> =
                unique_results.into_iter().map(Some).collect();
            let mut packages = Vec::with_capacity(index_map.len());
            for idx in index_map {
                unique_counts[idx] -= 1;
                let row = if unique_counts[idx] == 0 {
                    slots[idx]
                        .take()
                        .expect("unique signature result present for last consumer")
                } else {
                    slots[idx]
                        .as_ref()
                        .expect("unique signature result present for shared consumer")
                        .clone()
                };
                packages.push(row);
            }
            packages
        };

        if let Some(timings) = &timings {
            timings.record_total_wall(total_start.elapsed());
        }

        RegistrySignatureReport { packages }
    })
}

fn package_result_to_json(package: &RegistrySignaturePackageResult) -> serde_json::Value {
    let mut value = serde_json::json!({
        "name": package.name,
        "version": package.version,
        "status": package.status.as_str(),
        "signatures_verified": package.signatures_verified,
    });
    if let Some(reason) = &package.reason {
        value["reason"] = serde_json::Value::String(reason.code().to_string());
        value["reason_detail"] = serde_json::Value::String(reason.human());
    }
    value
}

async fn verify_one_package(
    client: Arc<RegistryClient>,
    route_table: Arc<RouteTable>,
    mut input: RegistrySignatureInput,
    allow_metadata_hydration: bool,
    timings: Option<&RegistrySignatureTimings>,
) -> RegistrySignaturePackageResult {
    if is_lpm_registry_package(
        &client,
        &input.name,
        input.source.as_deref(),
        input.resolved_url.as_deref(),
    ) {
        return skipped(input, RegistrySignatureReason::LpmRegistryPackage);
    }

    let route = match route_for_input(&client, &route_table, &input) {
        Ok(Some(route)) => route,
        Ok(None) => return skipped(input, RegistrySignatureReason::NonRegistrySource),
        Err(reason) => return not_verified(input, reason),
    };

    let abbreviated_hint =
        if allow_metadata_hydration && (input.signatures.is_empty() || input.integrity.is_none()) {
            match hydrate_from_metadata(&client, &route, &mut input, timings).await {
                Ok(hint) => hint,
                Err(reason) => return not_verified(input, reason),
            }
        } else {
            None
        };

    if input.signatures.is_empty() {
        return not_verified(input, RegistrySignatureReason::MissingSignatures);
    }

    let Some(integrity) = input
        .integrity
        .as_deref()
        .map(str::trim)
        .filter(|integrity| !integrity.is_empty())
        .map(str::to_owned)
    else {
        return not_verified(input, RegistrySignatureReason::MissingIntegrity);
    };

    let key_fetch_start = std::time::Instant::now();
    let keys_route = match &route {
        UpstreamRoute::Custom { target, .. } => {
            let keys_url = format!("{}/-/npm/v1/keys", target.base_url.trim_end_matches('/'));
            UpstreamRoute::Custom {
                target: target.clone(),
                auth: route_table
                    .auth_for_url(&keys_url)
                    .cloned()
                    .map(std::sync::Arc::new),
            }
        }
        other => other.clone(),
    };
    let keys = match registry_signing_keys_for_route(&client, &keys_route, &input.signatures).await
    {
        Ok(keys) => keys,
        Err(error) => {
            return not_verified(
                input,
                RegistrySignatureReason::VerificationFailed(error.to_string()),
            );
        }
    };
    if let Some(timings) = timings {
        timings.record_key_fetch(key_fetch_start.elapsed());
    }
    if allow_metadata_hydration
        && input.published_at.is_none()
        && signed_by_an_expiring_key(&input.signatures, &keys)
    {
        if let Err(reason) =
            hydrate_publish_time(&client, &route, &mut input, abbreviated_hint, timings).await
        {
            return not_verified(input, reason);
        }
    } else {
        drop(abbreviated_hint);
    }

    let name = input.name;
    let version = input.version;
    let fallback_name = name.clone();
    let fallback_version = version.clone();
    let signatures = input.signatures;
    let published_at = input.published_at;
    let hydrated_integrity = integrity.clone();
    let hydrated_signatures = signatures.clone();
    let hydrated_published_at = published_at.clone();
    let verify_result = tokio::task::spawn_blocking(move || {
        let crypto_start = std::time::Instant::now();
        let verification = lpm_registry::verify_registry_signatures(
            &name,
            &version,
            &integrity,
            &signatures,
            &keys,
            published_at.as_deref(),
        );
        let crypto_elapsed = crypto_start.elapsed();
        (name, version, verification, crypto_elapsed)
    })
    .await;
    match verify_result {
        Ok((name, version, outcome, crypto_elapsed)) => {
            if let Some(timings) = timings {
                timings.record_crypto(crypto_elapsed);
            }
            match outcome {
                Ok(RegistrySignatureVerification::Verified { count }) => {
                    RegistrySignaturePackageResult {
                        name,
                        version,
                        status: RegistrySignatureStatus::Verified,
                        reason: None,
                        signatures_verified: count,
                        hydrated_integrity: Some(hydrated_integrity),
                        hydrated_signatures,
                        hydrated_published_at,
                    }
                }
                Ok(RegistrySignatureVerification::NoSignatures) => RegistrySignaturePackageResult {
                    name,
                    version,
                    status: RegistrySignatureStatus::NotVerified,
                    reason: Some(RegistrySignatureReason::MissingSignatures),
                    signatures_verified: 0,
                    hydrated_integrity: Some(hydrated_integrity),
                    hydrated_signatures,
                    hydrated_published_at,
                },
                Err(error) => RegistrySignaturePackageResult {
                    name,
                    version,
                    status: RegistrySignatureStatus::NotVerified,
                    reason: Some(RegistrySignatureReason::VerificationFailed(
                        error.to_string(),
                    )),
                    signatures_verified: 0,
                    hydrated_integrity: Some(hydrated_integrity),
                    hydrated_signatures,
                    hydrated_published_at,
                },
            }
        }
        Err(join_error) => RegistrySignaturePackageResult {
            name: fallback_name,
            version: fallback_version,
            status: RegistrySignatureStatus::NotVerified,
            reason: Some(RegistrySignatureReason::VerificationFailed(
                join_error.to_string(),
            )),
            signatures_verified: 0,
            hydrated_integrity: Some(hydrated_integrity),
            hydrated_signatures,
            hydrated_published_at,
        },
    }
}

struct AbbreviatedSuffixHint {
    modified: String,
    known_versions: Box<[Box<str>]>,
}

impl AbbreviatedSuffixHint {
    fn from_metadata(modified: String, metadata: &lpm_registry::PackageMetadata) -> Self {
        let known_versions: Box<[Box<str>]> = metadata
            .versions
            .keys()
            .map(|version| Box::<str>::from(version.as_str()))
            .collect();
        Self {
            modified,
            known_versions,
        }
    }
}

async fn hydrate_from_metadata(
    client: &RegistryClient,
    route: &UpstreamRoute,
    input: &mut RegistrySignatureInput,
    timings: Option<&RegistrySignatureTimings>,
) -> Result<Option<AbbreviatedSuffixHint>, RegistrySignatureReason> {
    let hydration_start = std::time::Instant::now();
    let metadata = lpm_registry::timing::with_metadata_purpose(
        lpm_registry::timing::MetadataPurpose::SignatureHydration,
        client.get_npm_metadata_routed(&input.name, route.clone()),
    )
    .await
    .map_err(|error| RegistrySignatureReason::MetadataUnavailable(error.to_string()))?;
    if let Some(timings) = timings {
        timings.record_hydration(hydration_start.elapsed());
    }

    let version = metadata.version(&input.version).ok_or_else(|| {
        RegistrySignatureReason::MetadataUnavailable(format!(
            "{}@{} not found in registry metadata",
            input.name, input.version
        ))
    })?;

    if let Some(dist) = version.dist.as_ref() {
        if input.integrity.is_none() {
            input.integrity = dist.integrity.clone();
        }
        if input.signatures.is_empty() {
            input.signatures = dist.signatures.clone().unwrap_or_default();
        }
    }

    if input.published_at.is_none() {
        input.published_at = metadata.time.get(&input.version).cloned();
    }

    let suffix_hint = if matches!(route, UpstreamRoute::NpmDirect)
        && input.published_at.is_none()
        && let Some(modified) = metadata.modified.clone()
        && !metadata.versions.is_empty()
    {
        Some(AbbreviatedSuffixHint::from_metadata(modified, &metadata))
    } else {
        None
    };

    Ok(suffix_hint)
}

/// A signature by a key with an expiry is valid only if the version was
/// published before it, so its verification needs the publish time.
fn signed_by_an_expiring_key(
    signatures: &[RegistrySignature],
    keys: &[RegistrySigningKey],
) -> bool {
    signatures.iter().any(|signature| {
        keys.iter().any(|key| {
            signature.keyid.as_deref() == Some(key.keyid.as_str()) && key.expires.is_some()
        })
    })
}

/// Read the version's publish time from the package's release times. npm's
/// abbreviated documents omit it, so lockfiles resolved from them lack it.
async fn hydrate_publish_time(
    client: &RegistryClient,
    route: &UpstreamRoute,
    input: &mut RegistrySignatureInput,
    abbreviated_hint: Option<AbbreviatedSuffixHint>,
    timings: Option<&RegistrySignatureTimings>,
) -> Result<(), RegistrySignatureReason> {
    let hydration_start = std::time::Instant::now();
    let hint = if matches!(route, UpstreamRoute::NpmDirect) {
        if abbreviated_hint.is_some() {
            abbreviated_hint
        } else if let Ok(metadata) = lpm_registry::timing::with_metadata_purpose(
            lpm_registry::timing::MetadataPurpose::SignatureHydration,
            client.get_npm_metadata_routed(&input.name, route.clone()),
        )
        .await
        {
            if let Some(published_at) = metadata.time.get(&input.version).cloned() {
                if let Some(timings) = timings {
                    timings.record_hydration(hydration_start.elapsed());
                }
                input.published_at = Some(published_at);
                return Ok(());
            }
            let modified = metadata
                .modified
                .clone()
                .filter(|_| !metadata.versions.is_empty());
            modified.map(|modified| AbbreviatedSuffixHint::from_metadata(modified, &metadata))
        } else {
            None
        }
    } else {
        None
    };

    let release_times = if let Some(hint) = hint.as_ref() {
        let known_versions: Vec<&str> = hint.known_versions.iter().map(Box::as_ref).collect();
        let suffix_hint = lpm_registry::ReleaseTimeSuffixHint {
            expected_modified: &hint.modified,
            known_versions: &known_versions,
        };
        lpm_registry::timing::with_metadata_purpose(
            lpm_registry::timing::MetadataPurpose::SignatureHydration,
            client.get_npm_release_times_routed_full_with_hint(
                &input.name,
                route.clone(),
                Some(&hint.modified),
                Some(suffix_hint),
            ),
        )
        .await
        .map_err(|error| RegistrySignatureReason::MetadataUnavailable(error.to_string()))?
    } else {
        lpm_registry::timing::with_metadata_purpose(
            lpm_registry::timing::MetadataPurpose::SignatureHydration,
            client.get_npm_release_times_routed_full(&input.name, route.clone()),
        )
        .await
        .map(Arc::new)
        .map_err(|error| RegistrySignatureReason::MetadataUnavailable(error.to_string()))?
    };
    if let Some(timings) = timings {
        timings.record_hydration(hydration_start.elapsed());
    }
    input.published_at = release_times.time.get(&input.version).cloned();
    Ok(())
}

/// The registries [`verify_packages`] reads for `inputs`: a package routed
/// through the LPM worker or straight to npm takes npm's signing keys and
/// may need its metadata from that route; a first-party LPM package or a
/// non-registry source reads nothing, and a custom registry builds its TLS
/// client when first used.
pub fn registries_read(
    client: &RegistryClient,
    route_table: &RouteTable,
    inputs: &[RegistrySignatureInput],
) -> crate::commands::registry_reads::RegistryReads {
    let mut reads = crate::commands::registry_reads::RegistryReads::NONE;
    for input in inputs {
        if is_lpm_registry_package(
            client,
            &input.name,
            input.source.as_deref(),
            input.resolved_url.as_deref(),
        ) {
            continue;
        }
        match route_for_input(client, route_table, input) {
            Ok(Some(UpstreamRoute::LpmWorker)) => {
                reads.lpm = true;
                reads.npm = true;
            }
            Ok(Some(UpstreamRoute::NpmDirect)) => reads.npm = true,
            Ok(Some(UpstreamRoute::Custom { .. })) | Ok(None) | Err(_) => {}
        }
    }
    reads
}

fn route_for_input(
    client: &RegistryClient,
    route_table: &RouteTable,
    input: &RegistrySignatureInput,
) -> Result<Option<UpstreamRoute>, RegistrySignatureReason> {
    if let Some(source) = input.source.as_deref() {
        return match lpm_lockfile::Source::parse(source) {
            Ok(lpm_lockfile::Source::Registry { url }) => {
                authorized_registry_route(client, route_table, input, &url).map(Some)
            }
            Ok(_) => Ok(None),
            Err(error) => Err(RegistrySignatureReason::InvalidSource(error.to_string())),
        };
    }
    let Some(resolved_url) = input.resolved_url.as_deref() else {
        return Ok(Some(route_table.route_for_package(&input.name)));
    };
    route_for_foreign_resolved_url(client, route_table, input, resolved_url)
}

pub(crate) fn is_lpm_registry_package(
    client: &RegistryClient,
    name: &str,
    source: Option<&str>,
    resolved_url: Option<&str>,
) -> bool {
    if !name.starts_with("@lpm.dev/") {
        return false;
    }
    if let Some(source) = source
        && let Ok(lpm_lockfile::Source::Registry { url }) = lpm_lockfile::Source::parse(source)
    {
        return normalized_registry_endpoint(&url)
            == normalized_registry_endpoint(client.base_url());
    }
    resolved_url.is_some_and(|url| url_is_below_registry(url, client.base_url()))
}

fn normalized_registry_endpoint(raw: &str) -> Option<String> {
    let mut parsed = reqwest::Url::parse(raw).ok()?;
    parsed.set_query(None);
    parsed.set_fragment(None);
    let path = parsed.path().trim_end_matches('/').to_string();
    parsed.set_path(&path);
    Some(parsed.to_string().trim_end_matches('/').to_string())
}

fn authorized_registry_route(
    client: &RegistryClient,
    route_table: &RouteTable,
    input: &RegistrySignatureInput,
    recorded_url: &str,
) -> Result<UpstreamRoute, RegistrySignatureReason> {
    let recorded = normalized_registry_endpoint(recorded_url).ok_or_else(|| {
        RegistrySignatureReason::InvalidSource("registry source has an invalid URL".into())
    })?;
    if Some(recorded.clone()) == normalized_registry_endpoint(client.base_url()) {
        return Ok(UpstreamRoute::LpmWorker);
    }
    if Some(recorded.clone()) == normalized_registry_endpoint(client.npm_registry_url()) {
        return Ok(UpstreamRoute::NpmDirect);
    }
    if let Some(configured) = route_table.custom_route_for_package_url(&input.name, &recorded) {
        return Ok(configured);
    }
    Err(RegistrySignatureReason::InvalidSource(
        "lockfile registry source is not an authorized registry route".into(),
    ))
}

fn route_for_foreign_resolved_url(
    client: &RegistryClient,
    route_table: &RouteTable,
    input: &RegistrySignatureInput,
    resolved_url: &str,
) -> Result<Option<UpstreamRoute>, RegistrySignatureReason> {
    let parsed = reqwest::Url::parse(resolved_url).map_err(|_| {
        RegistrySignatureReason::InvalidSource(
            "foreign lockfile has an invalid resolved URL".into(),
        )
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Ok(None);
    }
    if url_is_below_registry(resolved_url, client.npm_registry_url()) {
        return Ok(Some(UpstreamRoute::NpmDirect));
    }
    if let Some(configured) = route_table.custom_route_for_package_url(&input.name, resolved_url) {
        return Ok(Some(configured));
    }
    if url_is_below_registry(resolved_url, client.base_url()) {
        return Ok(Some(UpstreamRoute::LpmWorker));
    }
    Ok(None)
}

fn url_is_below_registry(candidate: &str, registry: &str) -> bool {
    let Ok(candidate) = reqwest::Url::parse(candidate) else {
        return false;
    };
    let Ok(registry) = reqwest::Url::parse(registry) else {
        return false;
    };
    if candidate.scheme() != registry.scheme()
        || candidate.host_str().map(str::to_ascii_lowercase)
            != registry.host_str().map(str::to_ascii_lowercase)
        || candidate.port_or_known_default() != registry.port_or_known_default()
    {
        return false;
    }
    let base = registry.path().trim_end_matches('/');
    if base.is_empty() {
        return true;
    }
    candidate.path() == base
        || candidate
            .path()
            .strip_prefix(base)
            .is_some_and(|suffix| suffix.starts_with('/'))
}

const SIGNING_KEY_REFRESH_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(60);

async fn registry_signing_keys_matching_or_refresh(
    client: &RegistryClient,
    base_url: &str,
    auth: Option<&lpm_registry::npmrc::RegistryAuth>,
    signatures: &[RegistrySignature],
) -> Result<Arc<[RegistrySigningKey]>, LpmError> {
    let keys = client.get_registry_signing_keys_arc(base_url, auth).await?;
    if registry_signatures_have_matching_key(signatures, &keys) {
        return Ok(keys);
    }
    match client
        .refresh_registry_signing_keys_arc_if_stale(base_url, auth, SIGNING_KEY_REFRESH_COOLDOWN)
        .await
    {
        Ok(refreshed) => Ok(refreshed),
        Err(error) if !keys.is_empty() => {
            tracing::debug!(
                target: "lpm_cli::registry_signatures",
                registry = %base_url,
                error = %error,
                "failed to refresh cached signing keys after keyid miss; keeping cached keys"
            );
            Ok(keys)
        }
        Err(error) => Err(error),
    }
}

pub fn registry_signing_keys_for_route<'fut>(
    client: &'fut RegistryClient,
    route: &'fut UpstreamRoute,
    signatures: &'fut [RegistrySignature],
) -> lpm_common::BoxFuture<'fut, Result<Arc<[RegistrySigningKey]>, LpmError>> {
    Box::pin(async move {
        match route {
            UpstreamRoute::Custom { target, auth } => {
                match registry_signing_keys_matching_or_refresh(
                    client,
                    target.base_url.as_ref(),
                    auth.as_deref(),
                    signatures,
                )
                .await
                {
                    Ok(keys) => {
                        if registry_signatures_have_matching_key(signatures, &keys) {
                            return Ok(keys);
                        }
                        let npm_keys = registry_signing_keys_matching_or_refresh(
                            client,
                            client.npm_registry_url(),
                            None,
                            signatures,
                        )
                        .await?;
                        if keys.is_empty() {
                            return Ok(npm_keys);
                        }
                        let mut combined = Vec::with_capacity(keys.len() + npm_keys.len());
                        combined.extend_from_slice(&keys);
                        combined.extend_from_slice(&npm_keys);
                        Ok(Arc::from(combined))
                    }
                    Err(custom_error) => {
                        let npm_keys = match registry_signing_keys_matching_or_refresh(
                            client,
                            client.npm_registry_url(),
                            None,
                            signatures,
                        )
                        .await
                        {
                            Ok(keys) => keys,
                            Err(npm_error) => {
                                return Err(LpmError::Registry(format!(
                                    "custom registry signing keys unavailable ({custom_error}); \
                                 npm signing-key fallback failed ({npm_error})"
                                )));
                            }
                        };
                        if registry_signatures_have_matching_key(signatures, &npm_keys) {
                            tracing::debug!(
                                target: "lpm_cli::registry_signatures",
                                custom_registry = %target.base_url,
                                error = %custom_error,
                                "custom registry signing keys unavailable; using npm public keys for npm registry signatures"
                            );
                            Ok(npm_keys)
                        } else {
                            Err(custom_error)
                        }
                    }
                }
            }
            UpstreamRoute::LpmWorker | UpstreamRoute::NpmDirect => {
                registry_signing_keys_matching_or_refresh(
                    client,
                    client.npm_registry_url(),
                    None,
                    signatures,
                )
                .await
            }
        }
    })
}

pub fn registry_signatures_have_matching_key(
    signatures: &[RegistrySignature],
    keys: &[RegistrySigningKey],
) -> bool {
    signatures
        .iter()
        .filter_map(|signature| signature.keyid.as_deref())
        .any(|keyid| keys.iter().any(|key| key.keyid == keyid))
}

fn not_verified(
    input: RegistrySignatureInput,
    reason: RegistrySignatureReason,
) -> RegistrySignaturePackageResult {
    RegistrySignaturePackageResult {
        name: input.name,
        version: input.version,
        status: RegistrySignatureStatus::NotVerified,
        reason: Some(reason),
        signatures_verified: 0,
        hydrated_integrity: input.integrity,
        hydrated_signatures: input.signatures,
        hydrated_published_at: input.published_at,
    }
}

fn skipped(
    input: RegistrySignatureInput,
    reason: RegistrySignatureReason,
) -> RegistrySignaturePackageResult {
    RegistrySignaturePackageResult {
        name: input.name,
        version: input.version,
        status: RegistrySignatureStatus::Skipped,
        reason: Some(reason),
        signatures_verified: 0,
        hydrated_integrity: input.integrity,
        hydrated_signatures: input.signatures,
        hydrated_published_at: input.published_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn foreign_input(resolved_url: &str) -> RegistrySignatureInput {
        RegistrySignatureInput {
            name: "foreign-package".to_string(),
            version: "1.0.0".to_string(),
            source: None,
            resolved_url: Some(resolved_url.to_string()),
            integrity: Some("sha512-test".to_string()),
            signatures: Vec::new(),
            published_at: None,
        }
    }

    #[test]
    fn unconfigured_foreign_resolved_origin_cannot_create_a_registry_route() {
        let client = RegistryClient::new();
        let routes = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
        let input = foreign_input("http://127.0.0.1:4873/foreign-package/-/foreign-package.tgz");

        let route = route_for_input(&client, &routes, &input).unwrap();

        assert!(route.is_none());
    }

    #[test]
    fn configured_path_registry_preserves_its_authorized_base_path() {
        let npmrc = lpm_registry::NpmrcConfig::parse(
            "registry=https://registry.example.test/npm/virtual/\n",
            "test",
            &|_| None,
        );
        let routes = RouteTable::new(lpm_registry::RouteMode::Direct, npmrc).unwrap();
        let client = RegistryClient::new();
        let input = foreign_input(
            "https://registry.example.test/npm/virtual/foreign-package/-/foreign-package.tgz",
        );

        let route = route_for_input(&client, &routes, &input).unwrap().unwrap();

        match route {
            UpstreamRoute::Custom { target, .. } => {
                assert_eq!(
                    target.base_url.as_ref(),
                    "https://registry.example.test/npm/virtual"
                )
            }
            other => panic!("expected configured custom route, got {other:?}"),
        }
    }

    #[test]
    fn configured_default_registry_authorizes_a_foreign_lpm_scope() {
        let npmrc =
            lpm_registry::NpmrcConfig::parse("registry=http://127.0.0.1:4873/\n", "test", &|_| {
                None
            });
        let routes = RouteTable::new(lpm_registry::RouteMode::Direct, npmrc).unwrap();
        let client = RegistryClient::new();
        let mut input = foreign_input(
            "http://127.0.0.1:4873/@lpm.dev/dependency-confusion/-/dependency-confusion-1.0.0.tgz",
        );
        input.name = "@lpm.dev/dependency-confusion".to_string();

        let route = route_for_input(&client, &routes, &input).unwrap().unwrap();

        assert!(matches!(route, UpstreamRoute::Custom { .. }));
    }

    #[test]
    fn sibling_path_on_the_same_origin_is_not_an_authorized_registry_route() {
        let npmrc = lpm_registry::NpmrcConfig::parse(
            "registry=https://registry.example.test/npm/virtual/\n",
            "test",
            &|_| None,
        );
        let routes = RouteTable::new(lpm_registry::RouteMode::Direct, npmrc).unwrap();
        let client = RegistryClient::new();
        let input = foreign_input(
            "https://registry.example.test/npm/other/foreign-package/-/foreign-package.tgz",
        );

        let route = route_for_input(&client, &routes, &input).unwrap();

        assert!(route.is_none());
    }

    #[tokio::test]
    async fn foreign_lpm_scoped_package_is_not_skipped_by_name_alone() {
        let result = verify_one_package(
            Arc::new(RegistryClient::new()),
            Arc::new(RouteTable::from_mode_only(lpm_registry::RouteMode::Direct)),
            RegistrySignatureInput {
                name: "@lpm.dev/dependency-confusion".to_string(),
                version: "1.0.0".to_string(),
                source: Some("registry+https://registry.npmjs.org".to_string()),
                resolved_url: None,
                integrity: Some("sha512-test".to_string()),
                signatures: Vec::new(),
                published_at: None,
            },
            false,
            None,
        )
        .await;

        assert_eq!(result.status, RegistrySignatureStatus::NotVerified);
        assert!(matches!(
            result.reason,
            Some(RegistrySignatureReason::MissingSignatures)
        ));
    }

    #[tokio::test]
    async fn lpm_scoped_package_from_configured_lpm_registry_is_skipped() {
        let result = verify_one_package(
            Arc::new(RegistryClient::new()),
            Arc::new(RouteTable::from_mode_only(lpm_registry::RouteMode::Direct)),
            RegistrySignatureInput {
                name: "@lpm.dev/owner.package".to_string(),
                version: "1.0.0".to_string(),
                source: Some("registry+https://lpm.dev".to_string()),
                resolved_url: None,
                integrity: None,
                signatures: Vec::new(),
                published_at: None,
            },
            false,
            None,
        )
        .await;

        assert_eq!(result.status, RegistrySignatureStatus::Skipped);
        assert!(matches!(
            result.reason,
            Some(RegistrySignatureReason::LpmRegistryPackage)
        ));
    }

    #[tokio::test]
    async fn verify_packages_deduplicates_identical_inputs_and_preserves_order() {
        let dup = RegistrySignatureInput {
            name: "dup-pkg".to_string(),
            version: "1.0.0".to_string(),
            source: Some("registry+https://registry.npmjs.org".to_string()),
            resolved_url: None,
            integrity: Some("sha512-test".to_string()),
            signatures: Vec::new(),
            published_at: None,
        };
        let skipped_lpm = RegistrySignatureInput {
            name: "@lpm.dev/owner.pkg".to_string(),
            version: "2.0.0".to_string(),
            source: Some("registry+https://lpm.dev".to_string()),
            resolved_url: None,
            integrity: None,
            signatures: Vec::new(),
            published_at: None,
        };
        let report = verify_packages(
            Arc::new(RegistryClient::new()),
            RouteTable::from_mode_only(lpm_registry::RouteMode::Direct),
            vec![dup.clone(), skipped_lpm, dup],
            false,
        )
        .await;

        assert_eq!(report.packages.len(), 3);
        assert_eq!(report.packages[0].name, "dup-pkg");
        assert_eq!(
            report.packages[0].status,
            RegistrySignatureStatus::NotVerified
        );
        assert_eq!(report.packages[1].name, "@lpm.dev/owner.pkg");
        assert_eq!(report.packages[1].status, RegistrySignatureStatus::Skipped);
        assert_eq!(report.packages[2].name, "dup-pkg");
        assert_eq!(
            report.packages[2].status,
            RegistrySignatureStatus::NotVerified
        );
    }

    #[tokio::test]
    async fn hydrate_publish_time_uses_suffix_range_on_npm_direct_without_full_packument() {
        use wiremock::matchers::{header, header_exists, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let modified = "2025-05-01T12:00:00.000Z";
        let mut versions = serde_json::Map::new();
        let mut time = serde_json::Map::new();
        time.insert("created".to_string(), serde_json::json!(modified));
        time.insert("modified".to_string(), serde_json::json!(modified));
        for minor in 0..25 {
            let ver = format!("1.{minor}.0");
            versions.insert(
                ver.clone(),
                serde_json::json!({
                    "name": "suffix-sig-pkg",
                    "version": ver,
                    "dist": {
                        "tarball": format!("{}/suffix-sig-pkg/-/suffix-sig-pkg-1.{minor}.0.tgz", server.uri()),
                        "integrity": "sha512-test"
                    }
                }),
            );
            time.insert(format!("1.{minor}.0"), serde_json::json!(modified));
        }
        let abbreviated = serde_json::json!({
            "name": "suffix-sig-pkg",
            "modified": modified,
            "versions": versions
        });
        let full_body = serde_json::to_vec(&serde_json::json!({
            "name": "suffix-sig-pkg",
            "versions": { "1.0.0": { "name": "suffix-sig-pkg", "licenseText": "a".repeat(8192) } },
            "time": time,
            "readme": "short"
        }))
        .unwrap();
        let tail_start = full_body.len() - 2048;
        let tail = full_body[tail_start..].to_vec();
        let content_range = format!(
            "bytes {}-{}/{}",
            tail_start,
            full_body.len() - 1,
            full_body.len()
        );

        Mock::given(method("GET"))
            .and(path("/suffix-sig-pkg"))
            .and(header("Accept", "application/vnd.npm.install-v1+json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(abbreviated))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/suffix-sig-pkg"))
            .and(header("Accept", "application/json"))
            .and(header_exists("Range"))
            .respond_with(
                ResponseTemplate::new(206)
                    .insert_header("Content-Range", content_range.as_str())
                    .set_body_bytes(tail),
            )
            .expect(1)
            .mount(&server)
            .await;

        let cache_dir = tempfile::tempdir().unwrap();
        let client = RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(Some(cache_dir.path().to_path_buf()));
        let mut input = RegistrySignatureInput {
            name: "suffix-sig-pkg".to_string(),
            version: "1.0.0".to_string(),
            source: Some(format!("registry+{}", server.uri())),
            resolved_url: None,
            integrity: Some("sha512-test".to_string()),
            signatures: Vec::new(),
            published_at: None,
        };

        hydrate_publish_time(&client, &UpstreamRoute::NpmDirect, &mut input, None, None)
            .await
            .expect("suffix range hydration succeeds");

        assert_eq!(input.published_at.as_deref(), Some(modified));
        let requests = server.received_requests().await.unwrap();
        assert_eq!(
            requests.len(),
            2,
            "expected abbreviated + 206 suffix range only"
        );
        assert!(
            requests
                .iter()
                .filter(
                    |req| req.headers.get("accept").and_then(|v| v.to_str().ok())
                        == Some("application/json")
                )
                .all(|req| req.headers.contains_key("range")),
            "full packument request without Range must not be issued"
        );
    }
}
