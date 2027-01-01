use super::*;

/// Maximum compressed tarball size (500 MB). Enforced during download to prevent
/// malicious registries from exhausting memory or disk before extraction even starts.
/// Extraction-time limits (5 GB total, 500 MB per file) remain as a second defense.
pub const MAX_COMPRESSED_TARBALL_SIZE: u64 = 500 * 1024 * 1024;
/// Maximum aggregate compressed bytes retained in install temp files.
pub const MAX_COMPRESSED_TARBALL_SPOOL_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub(super) const COMPRESSED_TARBALL_SPOOL_PERMIT_BYTES: u64 = 64 * 1024;
/// Maximum compressed tarball size eligible for in-memory buffering on
/// memory-constrained hosts (< 4 GiB) before falling back to a temporary file spool.
pub const MAX_IN_MEMORY_TARBALL_BYTES: u64 = 2 * 1024 * 1024;
const LARGE_HOST_MAX_IN_MEMORY_TARBALL_BYTES: u64 = 8 * 1024 * 1024;
/// Single-slot in-memory ceiling on >=8 GiB hosts for mid-sized compressed
/// tarballs (8–12 MiB) that still fit within the buffered `libdeflate` decode
/// ceiling, keeping at most one resident while larger archives stream or spool.
const LARGE_HOST_SINGLE_SLOT_IN_MEMORY_TARBALL_BYTES: u64 = 12 * 1024 * 1024;
const IN_MEMORY_TARBALL_BUDGET_BYTES: u64 = 16 * 1024 * 1024;
const LARGE_HOST_IN_MEMORY_TARBALL_BUDGET_BYTES: u64 = 16 * 1024 * 1024;
const IN_MEMORY_TARBALL_PERMIT_BYTES: u64 = 16 * 1024;

pub(super) fn effective_large_slot_in_memory_tarball_bytes_for_memory_limit(
    memory_limit_bytes: Option<u64>,
) -> u64 {
    const EIGHT_GIB: u64 = 8 * 1024 * 1024 * 1024;
    match memory_limit_bytes {
        Some(bytes) if bytes < EIGHT_GIB => {
            effective_max_in_memory_tarball_bytes_for_memory_limit(memory_limit_bytes)
        }
        _ => LARGE_HOST_SINGLE_SLOT_IN_MEMORY_TARBALL_BYTES,
    }
}

pub(super) fn effective_large_slot_in_memory_tarball_bytes() -> u64 {
    effective_large_slot_in_memory_tarball_bytes_for_memory_limit(
        lpm_common::resources::effective_memory_limit_bytes(),
    )
}

fn large_in_memory_tarball_slot() -> &'static Arc<tokio::sync::Semaphore> {
    static LARGE_SLOT: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> =
        std::sync::OnceLock::new();
    LARGE_SLOT.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(1)))
}

fn try_reserve_large_in_memory_tarball() -> Option<tokio::sync::OwnedSemaphorePermit> {
    Arc::clone(large_in_memory_tarball_slot())
        .try_acquire_owned()
        .ok()
}

pub(super) fn effective_max_in_memory_tarball_bytes_for_memory_limit(
    memory_limit_bytes: Option<u64>,
) -> u64 {
    const FOUR_GIB: u64 = 4 * 1024 * 1024 * 1024;
    match memory_limit_bytes {
        Some(bytes) if bytes < FOUR_GIB => MAX_IN_MEMORY_TARBALL_BYTES,
        _ => LARGE_HOST_MAX_IN_MEMORY_TARBALL_BYTES,
    }
}

/// Effective compressed tarball ceiling eligible for in-memory buffering.
///
/// Hosts with at least 4 GiB of effective memory buffer tarballs up to 8 MiB
/// directly in RAM while larger archives stream or use the single-slot fast
/// lane, and constrained hosts stay at 2 MiB.
pub fn effective_max_in_memory_tarball_bytes() -> u64 {
    effective_max_in_memory_tarball_bytes_for_memory_limit(
        lpm_common::resources::effective_memory_limit_bytes(),
    )
}

pub(super) fn effective_in_memory_tarball_budget_bytes_for_memory_limit(
    memory_limit_bytes: Option<u64>,
) -> u64 {
    const FOUR_GIB: u64 = 4 * 1024 * 1024 * 1024;
    match memory_limit_bytes {
        Some(bytes) if bytes < FOUR_GIB => IN_MEMORY_TARBALL_BUDGET_BYTES,
        _ => LARGE_HOST_IN_MEMORY_TARBALL_BUDGET_BYTES,
    }
}

fn effective_in_memory_tarball_budget_bytes() -> u64 {
    effective_in_memory_tarball_budget_bytes_for_memory_limit(
        lpm_common::resources::effective_memory_limit_bytes(),
    )
}

pub(super) fn in_memory_tarball_permits(bytes: u64) -> usize {
    let budget = effective_in_memory_tarball_budget_bytes();
    usize::try_from(
        bytes
            .div_ceil(IN_MEMORY_TARBALL_PERMIT_BYTES)
            .clamp(1, budget / IN_MEMORY_TARBALL_PERMIT_BYTES),
    )
    .unwrap_or(1)
}

fn in_memory_tarball_budget() -> &'static Arc<tokio::sync::Semaphore> {
    static BUDGET: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    BUDGET.get_or_init(|| {
        let total_permits = usize::try_from(
            effective_in_memory_tarball_budget_bytes() / IN_MEMORY_TARBALL_PERMIT_BYTES,
        )
        .unwrap_or(1024);
        Arc::new(tokio::sync::Semaphore::new(total_permits))
    })
}

fn try_reserve_in_memory_tarball(bytes: u64) -> Option<tokio::sync::OwnedSemaphorePermit> {
    let permits = u32::try_from(in_memory_tarball_permits(bytes)).ok()?;
    Arc::clone(in_memory_tarball_budget())
        .try_acquire_many_owned(permits)
        .ok()
}

/// Attempts, including the first, that one tarball download gets when its
/// body fails mid-stream. Failures before the response headers arrive are
/// retried separately by the transport.
pub const TARBALL_BODY_ATTEMPTS: u32 = super::transport::BODY_READ_ATTEMPTS;

/// A failed tarball body read, split by whether requesting the tarball again
/// can succeed.
#[derive(Debug)]
pub enum TarballBodyError {
    /// The connection failed while the body was streaming.
    Transport(LpmError),
    /// A size limit, local I/O failure, or anything else a new request would
    /// repeat.
    Fatal(LpmError),
}

impl TarballBodyError {
    pub fn is_retryable(&self) -> bool {
        matches!(self, Self::Transport(_))
    }
}

impl std::fmt::Display for TarballBodyError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(error) | Self::Fatal(error) => error.fmt(formatter),
        }
    }
}

impl From<LpmError> for TarballBodyError {
    fn from(error: LpmError) -> Self {
        Self::Fatal(error)
    }
}

impl From<TarballBodyError> for LpmError {
    fn from(error: TarballBodyError) -> Self {
        match error {
            TarballBodyError::Transport(error) | TarballBodyError::Fatal(error) => error,
        }
    }
}

/// Retry budget for one tarball whose body can fail mid-stream.
///
/// A response body is consumed once, so a retry is a new request: callers
/// loop over "request, then drain the body" and hand every body failure to
/// [`Self::before_retry`].
#[derive(Debug, Default)]
pub struct TarballBodyRetry {
    failures: u32,
}

impl TarballBodyRetry {
    /// Waits out the backoff and returns `Ok` when the tarball should be
    /// requested again. Returns the failure itself when it is not a transport
    /// failure or when [`TARBALL_BODY_ATTEMPTS`] are spent.
    pub fn before_retry<'fut>(
        &'fut mut self,
        error: TarballBodyError,
    ) -> lpm_common::BoxFuture<'fut, Result<(), LpmError>> {
        Box::pin(async move {
            let TarballBodyError::Transport(error) = error else {
                return Err(error.into());
            };
            self.failures += 1;
            if self.failures >= TARBALL_BODY_ATTEMPTS {
                return Err(error);
            }
            let delay = super::transport::body_retry_delay(self.failures);
            tracing::debug!(
                failures = self.failures,
                delay_ms = delay.as_millis() as u64,
                "requesting tarball again after its body failed: {error}"
            );
            tokio::time::sleep(delay).await;
            Ok(())
        })
    }
}

pub(super) fn compressed_tarball_spool_permits(bytes: u64) -> usize {
    bytes.div_ceil(COMPRESSED_TARBALL_SPOOL_PERMIT_BYTES) as usize
}

#[derive(Debug)]
pub(super) struct CompressedTarballSpoolBudget {
    capacity: Arc<tokio::sync::Semaphore>,
}

impl CompressedTarballSpoolBudget {
    pub(super) fn new(bytes: u64) -> Self {
        Self {
            capacity: Arc::new(tokio::sync::Semaphore::new(
                compressed_tarball_spool_permits(bytes),
            )),
        }
    }

    pub(super) async fn reserve(
        &self,
        content_length: Option<u64>,
        per_archive_limit: u64,
    ) -> Result<CompressedTarballSpoolReservation, LpmError> {
        let bytes = content_length.unwrap_or(per_archive_limit);
        if bytes > MAX_COMPRESSED_TARBALL_SPOOL_BYTES {
            return Err(LpmError::Internal(format!(
                "compressed tarball spool reservation exceeds aggregate limit ({bytes} bytes > {} bytes limit)",
                MAX_COMPRESSED_TARBALL_SPOOL_BYTES
            )));
        }
        let permits = u32::try_from(compressed_tarball_spool_permits(bytes)).map_err(|_| {
            LpmError::Internal(format!(
                "compressed tarball spool reservation exceeds supported size ({bytes} bytes)"
            ))
        })?;
        let permit = Arc::clone(&self.capacity)
            .acquire_many_owned(permits)
            .await
            .map_err(|_| {
                LpmError::Internal("compressed tarball spool budget closed unexpectedly".into())
            })?;
        Ok(CompressedTarballSpoolReservation {
            permit,
            reserved_bytes: bytes,
        })
    }
}

/// Reserve process-wide temp-file capacity for one compressed archive.
///
/// A response without `Content-Length` reserves its full per-archive limit so
/// several incomplete downloads cannot deadlock while incrementally competing
/// for the remaining capacity. Excess capacity is returned after the spool
/// completes and its actual size is known.
pub fn reserve_compressed_tarball_spool(
    content_length: Option<u64>,
    per_archive_limit: u64,
) -> lpm_common::BoxFuture<'static, Result<CompressedTarballSpoolReservation, LpmError>> {
    Box::pin(async move {
        static BUDGET: std::sync::OnceLock<CompressedTarballSpoolBudget> =
            std::sync::OnceLock::new();
        BUDGET
            .get_or_init(|| CompressedTarballSpoolBudget::new(MAX_COMPRESSED_TARBALL_SPOOL_BYTES))
            .reserve(content_length, per_archive_limit)
            .await
    })
}

impl RegistryClient {
    async fn send_lpm_tarball_with_recovery(
        &self,
        url: &str,
        accounting: Option<ManagedInstallAccounting>,
    ) -> Result<reqwest::Response, LpmError> {
        if !self.is_base_url_scope(url) {
            let request = self
                .build_get_with_posture(url, AuthPosture::AnonymousOnly)
                .await?;
            return self.send_with_retry(request).await;
        }
        self.execute_with_package_access_recovery(|| async {
            let mut request = self.build_get(url).await?;
            if accounting.is_some() {
                request = request.header(
                    MANAGED_INSTALL_ACCOUNTING_HEADER,
                    MANAGED_INSTALL_ACCOUNTING_VERSION,
                );
            }
            self.send_with_retry(request).await
        })
        .await
    }

    /// Download a tarball as raw bytes.
    ///
    /// The URL comes from `VersionMetadata.dist.tarball`.
    ///
    /// Only HTTPS URLs are allowed (with exceptions for localhost/127.0.0.1/[::1]
    /// during development, or when `allow_insecure` is set via `--insecure`).
    /// This prevents supply-chain attacks where a compromised lockfile or
    /// registry response redirects downloads to a malicious HTTP server.
    ///
    /// Note: This method buffers the entire tarball in memory. For install flows,
    /// prefer `download_tarball_to_file()` which spools to disk with bounded memory.
    pub fn download_tarball<'fut>(
        &'fut self,
        url: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<Vec<u8>, LpmError>> {
        Box::pin(async move {
            self.check_tarball_url_scheme(url)?;

            let mut retry = TarballBodyRetry::default();
            loop {
                let response = self.send_lpm_tarball_with_recovery(url, None).await?;
                match read_buffered_tarball_response(response, MAX_COMPRESSED_TARBALL_SIZE as usize)
                    .await
                {
                    Ok(bytes) => return Ok(bytes),
                    Err(error) => retry.before_retry(error).await?,
                }
            }
        })
    }

    /// Download a tarball to a temp file, computing SHA-512 as chunks arrive.
    ///
    /// Returns a `DownloadedTarball` containing the temp file path, SRI hash,
    /// and compressed byte count. The tarball is never fully buffered in memory —
    /// each network chunk (~64KB) is written to disk and fed to the hasher, keeping
    /// peak memory bounded regardless of package size.
    ///
    /// Enforces `MAX_COMPRESSED_TARBALL_SIZE` (500 MB) during download.
    /// The temp file is created with restrictive permissions (0600) and is deleted
    /// when the `DownloadedTarball` is dropped.
    pub fn download_tarball_to_file<'fut>(
        &'fut self,
        url: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<DownloadedTarball, LpmError>> {
        Box::pin(async move {
            self.download_tarball_to_file_with_limit(url, MAX_COMPRESSED_TARBALL_SIZE)
                .await
        })
    }

    /// Download a tarball using an `.npmrc`-derived credential.
    ///
    /// Distinct from [`Self::download_tarball_to_file`] in two ways:
    /// 1. Attaches the supplied `auth` (origin-checked) instead of the
    ///    LPM session bearer that `build_get` would supply. The LPM
    ///    bearer is for `lpm.dev`; sending it to a `.npmrc`-declared
    ///    custom registry would leak the token cross-origin.
    /// 2. When `auth` is `None`, the request goes anonymous — no LPM
    ///    bearer attached either.
    ///
    /// Same temp-file + SRI shape as `download_tarball_to_file`. The
    /// caller is responsible for routing to the correct method
    /// (this one for npm-style tarballs; `download_tarball_to_file`
    /// for LPM tarballs that need the session bearer).
    pub fn download_tarball_to_file_with_auth<'fut>(
        &'fut self,
        url: &'fut str,
        auth: Option<&'fut crate::npmrc::RegistryAuth>,
    ) -> lpm_common::BoxFuture<'fut, Result<DownloadedTarball, LpmError>> {
        Box::pin(async move {
            self.download_tarball_to_file_with_auth_and_limit(
                url,
                auth,
                MAX_COMPRESSED_TARBALL_SIZE,
            )
            .await
        })
    }

    /// Download a tarball with route-scoped npm auth and verify its SRI.
    pub fn download_tarball_to_file_with_auth_and_integrity<'fut>(
        &'fut self,
        url: &'fut str,
        auth: Option<&'fut crate::npmrc::RegistryAuth>,
        expected_integrity: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<DownloadedTarball, LpmError>> {
        Box::pin(async move {
            let downloaded = self.download_tarball_to_file_with_auth(url, auth).await?;
            verify_downloaded_tarball_integrity(downloaded, expected_integrity).await
        })
    }

    pub(super) async fn download_tarball_to_file_with_auth_and_limit(
        &self,
        url: &str,
        auth: Option<&crate::npmrc::RegistryAuth>,
        max_compressed_size: u64,
    ) -> Result<DownloadedTarball, LpmError> {
        let destination = self.parse_and_check_tarball_destination(url)?;
        self.download_tarball_to_file_with_auth_destination(
            &destination,
            auth,
            max_compressed_size,
            None,
        )
        .await
    }

    async fn download_tarball_to_file_with_auth_destination_once(
        &self,
        destination: &RequestDestination,
        auth: Option<&crate::npmrc::RegistryAuth>,
        max_compressed_size: u64,
    ) -> Result<DownloadedTarball, LpmError> {
        self.spool_with_body_retry(max_compressed_size, || async move {
            let mut request =
                reqwest::Request::new(reqwest::Method::GET, destination.as_url().clone());
            apply_npmrc_auth_to_request(&mut request, destination, auth)?;
            self.send_request_with_retry_and_npmrc_auth(request, None, auth)
                .await
        })
        .await
    }

    async fn download_tarball_to_file_with_auth_destination(
        &self,
        destination: &RequestDestination,
        auth: Option<&crate::npmrc::RegistryAuth>,
        max_compressed_size: u64,
        expected_npm_fallback_scope: Option<&str>,
    ) -> Result<DownloadedTarball, LpmError> {
        let Some(expected_scope) = expected_npm_fallback_scope.filter(|_| auth.is_none()) else {
            return self
                .download_tarball_to_file_with_auth_destination_once(
                    destination,
                    auth,
                    max_compressed_size,
                )
                .await;
        };
        let Some(scope) = self
            .eligible_npm_fallback_scope_for_tarball(destination.as_url())
            .filter(|s| s == expected_scope)
        else {
            return self
                .download_tarball_to_file_with_auth_destination_once(
                    destination,
                    None,
                    max_compressed_size,
                )
                .await;
        };
        let preauth = if let Some(resolved) = self.memoized_npm_fallback_for_scope(&scope) {
            Some(resolved)
        } else if !self.is_npm_fallback_scope_rejected(&scope)
            && self.has_persisted_private_npm_scope_marker(&scope)
        {
            self.resolve_npm_install_fallback().await
        } else {
            None
        };
        if let Some(resolved) = preauth {
            match self
                .download_tarball_to_file_with_auth_destination_once(
                    destination,
                    Some(&resolved.auth),
                    max_compressed_size,
                )
                .await
            {
                Ok(downloaded) => {
                    self.memoize_npm_fallback_scope(&scope);
                    return Ok(downloaded);
                }
                Err(retry_error) if self.is_npm_private_auth_error(&retry_error) => {
                    let was_401 = self.is_npm_unauthorized_error(&retry_error);
                    if was_401 {
                        self.mark_npm_fallback_credential_rejected_401(&scope);
                    }
                    return match self
                        .download_tarball_to_file_with_auth_destination_once(
                            destination,
                            None,
                            max_compressed_size,
                        )
                        .await
                    {
                        Ok(downloaded) => {
                            self.mark_npm_fallback_scope_rejected(&scope);
                            Ok(downloaded)
                        }
                        Err(anon_error) if self.is_npm_private_auth_error(&anon_error) => {
                            Err(Self::annotate_npm_fallback_rejection(
                                anon_error,
                                retry_error,
                                resolved.source,
                            ))
                        }
                        Err(anon_error) => Err(anon_error),
                    };
                }
                Err(error) => return Err(error),
            }
        }
        match self
            .download_tarball_to_file_with_auth_destination_once(
                destination,
                None,
                max_compressed_size,
            )
            .await
        {
            Ok(downloaded) => Ok(downloaded),
            Err(error) if self.is_npm_private_auth_error(&error) => {
                let Some(resolved) = self.resolve_npm_install_fallback().await else {
                    return Err(error);
                };
                match self
                    .download_tarball_to_file_with_auth_destination_once(
                        destination,
                        Some(&resolved.auth),
                        max_compressed_size,
                    )
                    .await
                {
                    Ok(downloaded) => {
                        self.memoize_npm_fallback_scope(&scope);
                        Ok(downloaded)
                    }
                    Err(retry_error) if self.is_npm_private_auth_error(&retry_error) => {
                        if self.is_npm_unauthorized_error(&retry_error) {
                            self.mark_npm_fallback_credential_rejected_401(&scope);
                        }
                        Err(Self::annotate_npm_fallback_rejection(
                            error,
                            retry_error,
                            resolved.source,
                        ))
                    }
                    Err(retry_error) => Err(retry_error),
                }
            }
            Err(error) => Err(error),
        }
    }

    async fn spool_with_body_retry<Request, Requested>(
        &self,
        max_compressed_size: u64,
        mut send: Request,
    ) -> Result<DownloadedTarball, LpmError>
    where
        Request: FnMut() -> Requested,
        Requested: std::future::Future<Output = Result<reqwest::Response, LpmError>>,
    {
        let mut retry = TarballBodyRetry::default();
        loop {
            let response = send().await?;
            match self
                .spool_tarball_response_with_limit(response, max_compressed_size)
                .await
            {
                Ok(downloaded) => return Ok(downloaded),
                Err(error) => retry.before_retry(error).await?,
            }
        }
    }

    /// Streaming variant of [`Self::download_tarball_to_file_with_auth`].
    /// Same auth semantics; returns the raw `reqwest::Response` for the
    /// caller to drain via `.bytes_stream()`. Mirrors
    /// `download_tarball_streaming` shape exactly except for the auth
    /// pathway.
    #[tracing::instrument(
        target = "lpm_install_timeline",
        level = "debug",
        name = "tarball_headers",
        skip_all
    )]
    pub fn download_tarball_streaming_with_auth<'fut>(
        &'fut self,
        url: &'fut str,
        auth: Option<&'fut crate::npmrc::RegistryAuth>,
    ) -> lpm_common::BoxFuture<'fut, Result<reqwest::Response, LpmError>> {
        Box::pin(async move {
            let destination = self.parse_and_check_tarball_destination(url)?;
            self.download_tarball_streaming_with_auth_destination(&destination, auth, None)
                .await
        })
    }

    async fn download_tarball_streaming_with_auth_destination_once(
        &self,
        destination: &RequestDestination,
        auth: Option<&crate::npmrc::RegistryAuth>,
    ) -> Result<reqwest::Response, LpmError> {
        let mut request = reqwest::Request::new(reqwest::Method::GET, destination.as_url().clone());
        apply_npmrc_auth_to_request(&mut request, destination, auth)?;
        let response = self
            .send_request_with_retry_and_npmrc_auth(request, None, auth)
            .await?;

        if let Some(content_length) = response.content_length()
            && content_length > MAX_COMPRESSED_TARBALL_SIZE
        {
            return Err(LpmError::Archive(format!(
                "tarball Content-Length exceeds maximum compressed size ({} bytes > {} bytes limit)",
                content_length, MAX_COMPRESSED_TARBALL_SIZE
            )));
        }
        Ok(response)
    }

    async fn download_tarball_streaming_with_auth_destination(
        &self,
        destination: &RequestDestination,
        auth: Option<&crate::npmrc::RegistryAuth>,
        expected_npm_fallback_scope: Option<&str>,
    ) -> Result<reqwest::Response, LpmError> {
        let Some(expected_scope) = expected_npm_fallback_scope.filter(|_| auth.is_none()) else {
            return self
                .download_tarball_streaming_with_auth_destination_once(destination, auth)
                .await;
        };
        let Some(scope) = self
            .eligible_npm_fallback_scope_for_tarball(destination.as_url())
            .filter(|s| s == expected_scope)
        else {
            return self
                .download_tarball_streaming_with_auth_destination_once(destination, None)
                .await;
        };
        let preauth = if let Some(resolved) = self.memoized_npm_fallback_for_scope(&scope) {
            Some(resolved)
        } else if !self.is_npm_fallback_scope_rejected(&scope)
            && self.has_persisted_private_npm_scope_marker(&scope)
        {
            self.resolve_npm_install_fallback().await
        } else {
            None
        };
        if let Some(resolved) = preauth {
            match self
                .download_tarball_streaming_with_auth_destination_once(
                    destination,
                    Some(&resolved.auth),
                )
                .await
            {
                Ok(response) => {
                    self.memoize_npm_fallback_scope(&scope);
                    return Ok(response);
                }
                Err(retry_error) if self.is_npm_private_auth_error(&retry_error) => {
                    let was_401 = self.is_npm_unauthorized_error(&retry_error);
                    if was_401 {
                        self.mark_npm_fallback_credential_rejected_401(&scope);
                    }
                    return match self
                        .download_tarball_streaming_with_auth_destination_once(destination, None)
                        .await
                    {
                        Ok(response) => {
                            self.mark_npm_fallback_scope_rejected(&scope);
                            Ok(response)
                        }
                        Err(anon_error) if self.is_npm_private_auth_error(&anon_error) => {
                            Err(Self::annotate_npm_fallback_rejection(
                                anon_error,
                                retry_error,
                                resolved.source,
                            ))
                        }
                        Err(anon_error) => Err(anon_error),
                    };
                }
                Err(error) => return Err(error),
            }
        }
        match self
            .download_tarball_streaming_with_auth_destination_once(destination, None)
            .await
        {
            Ok(response) => Ok(response),
            Err(error) if self.is_npm_private_auth_error(&error) => {
                let Some(resolved) = self.resolve_npm_install_fallback().await else {
                    return Err(error);
                };
                match self
                    .download_tarball_streaming_with_auth_destination_once(
                        destination,
                        Some(&resolved.auth),
                    )
                    .await
                {
                    Ok(response) => {
                        self.memoize_npm_fallback_scope(&scope);
                        Ok(response)
                    }
                    Err(retry_error) if self.is_npm_private_auth_error(&retry_error) => {
                        if self.is_npm_unauthorized_error(&retry_error) {
                            self.mark_npm_fallback_credential_rejected_401(&scope);
                        }
                        Err(Self::annotate_npm_fallback_rejection(
                            error,
                            retry_error,
                            resolved.source,
                        ))
                    }
                    Err(retry_error) => Err(retry_error),
                }
            }
            Err(error) => Err(error),
        }
    }

    /// Drain an already-authenticated tarball response into the bounded temp-file spool.
    ///
    /// The caller owns the request, so a [`TarballBodyError::Transport`]
    /// failure is the caller's to retry, typically with [`TarballBodyRetry`].
    #[tracing::instrument(
        target = "lpm_install_timeline",
        level = "debug",
        name = "tarball_spool",
        skip_all
    )]
    pub fn spool_tarball_response<'fut>(
        &'fut self,
        response: reqwest::Response,
    ) -> lpm_common::BoxFuture<'fut, Result<DownloadedTarball, TarballBodyError>> {
        Box::pin(async move {
            self.spool_tarball_response_with_limit(response, MAX_COMPRESSED_TARBALL_SIZE)
                .await
        })
    }

    /// Drain an already-authenticated tarball response into bounded memory for
    /// small archives (`<= effective_max_in_memory_tarball_bytes()` when
    /// `Content-Length` is known, up to `effective_large_slot_in_memory_tarball_bytes()`
    /// for one concurrent large archive on >=8 GiB hosts, or
    /// `<= MAX_IN_MEMORY_TARBALL_BYTES` for chunked responses), falling back
    /// cleanly to a temporary file spool for larger archives or when the memory
    /// budget/large slot is full.
    #[tracing::instrument(
        target = "lpm_install_timeline",
        level = "debug",
        name = "tarball_spool",
        skip_all
    )]
    pub fn spool_tarball_response_adaptive<'fut>(
        &'fut self,
        response: reqwest::Response,
    ) -> lpm_common::BoxFuture<'fut, Result<AdaptiveDownloadedTarball, TarballBodyError>> {
        Box::pin(async move {
            self.spool_tarball_response_adaptive_with_limit(response, MAX_COMPRESSED_TARBALL_SIZE)
                .await
        })
    }

    /// Adaptive tarball spool that bypasses in-memory buffering whenever the
    /// archive's declared `unpacked_size` already exceeds the caller's buffered
    /// decode ceiling, avoiding RAM allocations that would immediately fall
    /// back to streaming decompression.
    #[tracing::instrument(
        target = "lpm_install_timeline",
        level = "debug",
        name = "tarball_spool",
        skip_all
    )]
    pub fn spool_tarball_response_adaptive_for_unpacked_size<'fut>(
        &'fut self,
        response: reqwest::Response,
        unpacked_size: Option<u64>,
        max_buffered_decode_bytes: usize,
    ) -> lpm_common::BoxFuture<'fut, Result<AdaptiveDownloadedTarball, TarballBodyError>> {
        Box::pin(async move {
            if unpacked_size.is_some_and(|size| size > max_buffered_decode_bytes as u64) {
                return self
                    .spool_tarball_response_with_limit(response, MAX_COMPRESSED_TARBALL_SIZE)
                    .await
                    .map(AdaptiveDownloadedTarball::File);
            }
            self.spool_tarball_response_adaptive_with_limit(response, MAX_COMPRESSED_TARBALL_SIZE)
                .await
        })
    }

    pub(super) async fn spool_tarball_response_adaptive_with_limit(
        &self,
        mut response: reqwest::Response,
        max_compressed_size: u64,
    ) -> Result<AdaptiveDownloadedTarball, TarballBodyError> {
        let content_length = response.content_length();
        if let Some(len) = content_length
            && len > max_compressed_size
        {
            return Err(LpmError::Archive(format!(
                "tarball Content-Length exceeds maximum compressed size ({len} bytes > {max_compressed_size} bytes limit)"
            ))
            .into());
        }
        let mut memory_cap = match content_length {
            Some(_) => effective_max_in_memory_tarball_bytes().min(max_compressed_size),
            // Chunked responses have no declared Content-Length; cap their
            // upfront in-memory reservation at 2 MiB so concurrent chunked
            // downloads don't exhaust the shared 16 MiB memory budget.
            None => MAX_IN_MEMORY_TARBALL_BYTES.min(max_compressed_size),
        };
        let large_slot_cap =
            effective_large_slot_in_memory_tarball_bytes().min(max_compressed_size);
        let memory_reservation = match content_length {
            Some(len) if len <= memory_cap => try_reserve_in_memory_tarball(len),
            Some(len) if len <= large_slot_cap => {
                let permit = try_reserve_large_in_memory_tarball();
                if permit.is_some() {
                    memory_cap = len;
                }
                permit
            }
            Some(_) => None,
            None => try_reserve_in_memory_tarball(memory_cap),
        };
        let Some(memory_permit) = memory_reservation else {
            return self
                .spool_tarball_response_with_limit(response, max_compressed_size)
                .await
                .map(AdaptiveDownloadedTarball::File);
        };

        use base64::Engine;
        use sha2::{Digest, Sha512};

        let mut hasher = Sha512::new();
        let initial_cap = content_length
            .and_then(|len| usize::try_from(len).ok())
            .unwrap_or(16 * 1024)
            .min(memory_cap as usize);
        let mut buffer = Vec::with_capacity(initial_cap);
        let mut compressed_size = 0u64;
        let mut spilled: Option<(TarballSpool, CompressedTarballSpoolReservation)> = None;
        let mut memory_permit = Some(memory_permit);
        let safe_origin = lpm_common::safe_url_origin(response.url().as_str());
        let artifact_label = Self::tarball_artifact_label(response.url());

        while let Some(chunk) = response.chunk().await.map_err(|error| {
            TarballBodyError::Transport(Self::tarball_chunk_read_error(
                &artifact_label,
                &safe_origin,
                &error,
            ))
        })? {
            compressed_size += chunk.len() as u64;
            if compressed_size > max_compressed_size {
                return Err(LpmError::Archive(format!(
                    "tarball exceeds maximum compressed size ({compressed_size} bytes > {max_compressed_size} bytes limit)"
                ))
                .into());
            }
            hasher.update(&chunk);
            if let Some((spool, spool_reservation)) = spilled.as_mut() {
                spool_reservation.ensure_size(compressed_size)?;
                spool.write(&chunk)?;
            } else if compressed_size <= memory_cap {
                let next_len = buffer.len() + chunk.len();
                if next_len > buffer.capacity() {
                    let target_cap = buffer
                        .capacity()
                        .saturating_mul(2)
                        .max(next_len)
                        .min(memory_cap as usize);
                    buffer.reserve_exact(target_cap.saturating_sub(buffer.len()));
                }
                buffer.extend_from_slice(&chunk);
            } else {
                let spool_reservation =
                    reserve_compressed_tarball_spool(content_length, max_compressed_size).await?;
                spool_reservation.ensure_size(compressed_size)?;
                let mut spool = TarballSpool::create()?;
                if !buffer.is_empty() {
                    spool.write(&buffer)?;
                    buffer = Vec::new();
                }
                drop(memory_permit.take());
                spool.write(&chunk)?;
                spilled = Some((spool, spool_reservation));
            }
        }

        let sri = format!(
            "sha512-{}",
            base64::engine::general_purpose::STANDARD.encode(hasher.finalize())
        );
        if let Some((spool, spool_reservation)) = spilled {
            return Ok(AdaptiveDownloadedTarball::File(DownloadedTarball::new(
                spool.finish()?,
                sri.clone(),
                sri,
                compressed_size,
                spool_reservation,
            )?));
        }
        let permit = memory_permit.expect("in-memory path retains memory budget permit");
        Ok(AdaptiveDownloadedTarball::InMemory(BufferedTarball::new(
            buffer,
            sri.clone(),
            sri,
            permit,
        )))
    }

    pub(super) async fn spool_tarball_response_with_limit(
        &self,
        mut response: reqwest::Response,
        max_compressed_size: u64,
    ) -> Result<DownloadedTarball, TarballBodyError> {
        if let Some(content_length) = response.content_length()
            && content_length > max_compressed_size
        {
            return Err(LpmError::Archive(format!(
                "tarball Content-Length exceeds maximum compressed size ({} bytes > {} bytes limit)",
                content_length, max_compressed_size
            ))
            .into());
        }
        let spool_reservation =
            reserve_compressed_tarball_spool(response.content_length(), max_compressed_size)
                .await?;

        use base64::Engine;
        use sha2::{Digest, Sha512};

        let mut hasher = Sha512::new();
        let mut spool = TarballSpool::create()?;

        let safe_origin = lpm_common::safe_url_origin(response.url().as_str());
        let artifact_label = Self::tarball_artifact_label(response.url());
        let mut compressed_size = 0;
        while let Some(chunk) = response.chunk().await.map_err(|error| {
            TarballBodyError::Transport(Self::tarball_chunk_read_error(
                &artifact_label,
                &safe_origin,
                &error,
            ))
        })? {
            compressed_size += chunk.len() as u64;
            if compressed_size > max_compressed_size {
                return Err(LpmError::Archive(format!(
                    "tarball exceeds maximum compressed size ({} bytes > {} bytes limit)",
                    compressed_size, max_compressed_size
                ))
                .into());
            }
            spool_reservation.ensure_size(compressed_size)?;
            hasher.update(&chunk);
            spool.write(&chunk)?;
        }
        let temp_file = spool.finish()?;

        let sri = format!(
            "sha512-{}",
            base64::engine::general_purpose::STANDARD.encode(hasher.finalize())
        );
        Ok(DownloadedTarball::new(
            temp_file,
            sri.clone(),
            sri,
            compressed_size,
            spool_reservation,
        )?)
    }

    fn tarball_artifact_label(url: &reqwest::Url) -> String {
        url.path_segments()
            .and_then(|mut segments| segments.next_back())
            .filter(|segment| !segment.is_empty())
            .unwrap_or("tarball")
            .to_string()
    }

    fn tarball_chunk_read_error(artifact: &str, origin: &str, error: &reqwest::Error) -> LpmError {
        let kind = if error.is_timeout() {
            "timed out while reading tarball"
        } else {
            "failed to read tarball chunk"
        };
        let chain = lpm_http::error_chain(error);
        if origin.is_empty() {
            LpmError::Network(format!("{kind} for {artifact}: {chain}"))
        } else {
            LpmError::Network(format!("{kind} for {artifact} from {origin}: {chain}"))
        }
    }

    /// Download a tarball to a temp file with a custom size limit.
    ///
    /// `download_tarball_to_file()` uses the default `MAX_COMPRESSED_TARBALL_SIZE` (500 MB).
    /// This variant is exposed for testing the rejection path with smaller limits.
    pub fn download_tarball_to_file_with_limit<'fut>(
        &'fut self,
        url: &'fut str,
        max_compressed_size: u64,
    ) -> lpm_common::BoxFuture<'fut, Result<DownloadedTarball, LpmError>> {
        Box::pin(async move {
            self.download_tarball_to_file_with_limit_and_accounting(url, max_compressed_size, None)
                .await
        })
    }

    async fn download_tarball_to_file_with_limit_and_accounting(
        &self,
        url: &str,
        max_compressed_size: u64,
        accounting: Option<ManagedInstallAccounting>,
    ) -> Result<DownloadedTarball, LpmError> {
        self.check_tarball_url_scheme(url)?;
        self.spool_with_body_retry(max_compressed_size, || {
            self.send_lpm_tarball_with_recovery(url, accounting)
        })
        .await
    }

    /// Streaming tarball download — low-allocation fast path.
    ///
    /// Returns the validated [`reqwest::Response`] with its body left intact
    /// for the caller to drain via `.bytes_stream()`. No temp file spool,
    /// no in-memory buffering: the caller pipes response bytes directly
    /// into a hashing extractor writing into the store's staging directory,
    /// on a thread of its own via `tokio_util::io::StreamReader` +
    /// `tokio::io::SyncIoBridge`.
    ///
    /// Validation performed before returning:
    /// - URL scheme (HTTPS or localhost)
    /// - HTTP status: a non-2xx answer is the registry's refusal
    ///   (`LpmError::RegistryHttp`, whose `is_not_found()` a 404 meets), a
    ///   rate limit, or an lpm.dev firewall or credential error
    /// - `Content-Length` against `MAX_COMPRESSED_TARBALL_SIZE` when the
    ///   server declares one (streaming size enforcement is the caller's
    ///   responsibility — we can't check it here without consuming the
    ///   body).
    /// - Auth + retry via `send_with_retry`, identical to
    ///   `download_tarball_to_file_with_limit`.
    ///
    /// The retry window closes at `send_with_retry`'s return: the caller
    /// owns mid-stream failures and retries them with a new request (see
    /// [`TarballBodyRetry`]); cleanup of the partial staging directory is
    /// the store's responsibility (see
    /// `lpm_store::PackageStore::stream_and_store_package`).
    pub fn download_tarball_streaming<'fut>(
        &'fut self,
        url: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<reqwest::Response, LpmError>> {
        Box::pin(async move {
            self.download_tarball_streaming_with_accounting(url, None)
                .await
        })
    }

    async fn download_tarball_streaming_with_accounting(
        &self,
        url: &str,
        accounting: Option<ManagedInstallAccounting>,
    ) -> Result<reqwest::Response, LpmError> {
        self.check_tarball_url_scheme(url)?;

        let response = self.send_lpm_tarball_with_recovery(url, accounting).await?;

        if let Some(content_length) = response.content_length()
            && content_length > MAX_COMPRESSED_TARBALL_SIZE
        {
            return Err(LpmError::Archive(format!(
                "tarball Content-Length exceeds maximum compressed size ({} bytes > {} bytes limit)",
                content_length, MAX_COMPRESSED_TARBALL_SIZE
            )));
        }

        Ok(response)
    }

    fn custom_route_tarball_auth_parsed<'a>(
        target_base_url: &str,
        route_auth: Option<&'a crate::npmrc::RegistryAuth>,
        candidate: &reqwest::Url,
    ) -> Option<&'a crate::npmrc::RegistryAuth> {
        let auth = route_auth?;
        let registry = reqwest::Url::parse(target_base_url).ok()?;
        if !crate::route::registry_serves_tarball(candidate, &registry) {
            return None;
        }
        auth.matches_destination(candidate).then_some(auth)
    }

    fn npm_direct_tarball_auth_parsed<'a>(
        &self,
        route_table: &'a crate::route::RouteTable,
        name: &str,
        candidate: &reqwest::Url,
    ) -> Option<&'a crate::npmrc::RegistryAuth> {
        if !route_table.has_any_origin_auth() {
            return None;
        }
        let registry = self.npm_registry_url_parsed.as_ref()?;
        if !crate::route::registry_serves_tarball(candidate, registry) {
            return None;
        }
        let package_url = format!("{}/{name}", self.npm_registry_url.trim_end_matches('/'));
        route_table
            .auth_for_url(&package_url)
            .filter(|auth| auth.matches_destination(candidate))
    }

    /// File-spool tarball download with route-appropriate auth.
    ///
    /// Custom-route destinations attach only the package route's `.npmrc`
    /// credential when the tarball URL stays within that route's authorized
    /// registry scope; approved external CDN URLs go anonymous. `@lpm.dev/*`
    /// packages keep the LPM session bearer. Public npm tarballs, including npm
    /// packages whose metadata came through the Worker proxy, go anonymous so
    /// the LPM session bearer is not sent cross-origin.
    ///
    /// File-spool variant — bounded memory via
    /// [`MAX_COMPRESSED_TARBALL_SIZE`] (500 MB). The streaming sibling
    /// [`Self::download_tarball_streaming_routed`] is preferable when the
    /// consumer can stream-extract.
    fn rewrite_tarball_url_for_registry_host<'a>(
        &self,
        url: &'a str,
        target_base_url: &str,
        mode: &crate::npmrc::ReplaceRegistryHost,
    ) -> Result<std::borrow::Cow<'a, str>, LpmError> {
        if *mode == crate::npmrc::ReplaceRegistryHost::Never {
            return Ok(std::borrow::Cow::Borrowed(url));
        }

        let source = reqwest::Url::parse(url).map_err(|_| {
            LpmError::Registry(format!(
                "tarball URL is invalid (got: {})",
                lpm_common::safe_url_origin(url)
            ))
        })?;
        if !matches!(source.scheme(), "http" | "https") {
            return Err(LpmError::Registry(format!(
                "tarball URL must use HTTPS (got: {})",
                lpm_common::safe_url_origin(url)
            )));
        }
        if !source.username().is_empty() || source.password().is_some() {
            return Err(LpmError::Registry(format!(
                "tarball URL must not include embedded credentials (got: {})",
                lpm_common::safe_url_origin(url)
            )));
        }

        // Preserve signed external URLs (query/fragment) unmodified.
        if source.query().is_some() || source.fragment().is_some() {
            return Ok(std::borrow::Cow::Borrowed(url));
        }

        if !mode.matches_url(&source) {
            return Ok(std::borrow::Cow::Borrowed(url));
        }

        let target = reqwest::Url::parse(target_base_url).map_err(|_| {
            LpmError::Registry(format!(
                "configured registry URL is invalid (got: {})",
                lpm_common::safe_url_origin(target_base_url)
            ))
        })?;
        if !target.username().is_empty() || target.password().is_some() {
            return Err(LpmError::Registry(format!(
                "configured registry URL must not include embedded credentials (got: {})",
                lpm_common::safe_url_origin(target_base_url)
            )));
        }

        // Keep URLs already served by the active destination registry intact
        // (e.g. GitLab group -> project download URLs or GitHub Packages /download/).
        if crate::route::registry_serves_tarball(&source, &target) {
            return Ok(std::borrow::Cow::Borrowed(url));
        }

        if raw_url_has_unsafe_path_components(url, source.path()) {
            return Err(LpmError::Registry(format!(
                "tarball URL contains unsafe path components (got: {})",
                lpm_common::safe_url_origin(url)
            )));
        }

        let target_prefix = target.path().trim_end_matches('/');
        let source_path = source.path();
        let already_prefixed = !target_prefix.is_empty()
            && (source_path == target_prefix
                || source_path
                    .strip_prefix(target_prefix)
                    .is_some_and(|rest| rest.starts_with('/') && !rest.starts_with("/-/")));
        let rewritten_path = if target_prefix.is_empty() || already_prefixed {
            source_path.to_string()
        } else {
            format!("{target_prefix}{source_path}")
        };

        let mut rewritten = target;
        rewritten.set_path(&rewritten_path);
        rewritten.set_query(None);
        rewritten.set_fragment(None);
        Ok(std::borrow::Cow::Owned(rewritten.to_string()))
    }

    pub fn download_tarball_routed<'fut>(
        &'fut self,
        route_table: &'fut crate::route::RouteTable,
        name: &'fut str,
        url: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<DownloadedTarball, LpmError>> {
        Box::pin(async move {
            let replace_mode = route_table.replace_registry_host();
            match route_table.route_for_package(name) {
                crate::route::UpstreamRoute::Custom { target, auth } => {
                    let expected_scope = (auth.is_none()
                        && self.is_strict_default_npm_registry_url(&target.base_url))
                    .then(|| Self::npm_install_fallback_scope_from_package(name))
                    .flatten();
                    let effective_url = self.rewrite_tarball_url_for_registry_host(
                        url,
                        &target.base_url,
                        replace_mode,
                    )?;
                    let destination =
                        self.parse_and_check_tarball_destination(effective_url.as_ref())?;
                    let auth = Self::custom_route_tarball_auth_parsed(
                        &target.base_url,
                        auth.as_deref(),
                        destination.as_url(),
                    );
                    self.download_tarball_to_file_with_auth_destination(
                        &destination,
                        auth,
                        MAX_COMPRESSED_TARBALL_SIZE,
                        expected_scope.as_deref(),
                    )
                    .await
                }
                crate::route::UpstreamRoute::LpmWorker if name.starts_with("@lpm.dev/") => {
                    self.ensure_lpm_tarball_origin(url)?;
                    self.download_tarball_to_file(url).await
                }
                crate::route::UpstreamRoute::LpmWorker => {
                    let effective_url = if *replace_mode == crate::npmrc::ReplaceRegistryHost::Never
                        || self.is_base_url_scope(url)
                    {
                        std::borrow::Cow::Borrowed(url)
                    } else {
                        self.rewrite_tarball_url_for_registry_host(
                            url,
                            &self.npm_registry_url,
                            replace_mode,
                        )?
                    };
                    let destination =
                        self.parse_and_check_tarball_destination(effective_url.as_ref())?;
                    self.ensure_configured_tarball_origin_parsed(destination.as_url())?;
                    self.download_tarball_to_file_with_auth_destination(
                        &destination,
                        None,
                        MAX_COMPRESSED_TARBALL_SIZE,
                        None,
                    )
                    .await
                }
                crate::route::UpstreamRoute::NpmDirect => {
                    let effective_url = self.rewrite_tarball_url_for_registry_host(
                        url,
                        &self.npm_registry_url,
                        replace_mode,
                    )?;
                    let destination =
                        self.parse_and_check_tarball_destination(effective_url.as_ref())?;
                    self.ensure_configured_tarball_origin_parsed(destination.as_url())?;
                    let auth = self.npm_direct_tarball_auth_parsed(
                        route_table,
                        name,
                        destination.as_url(),
                    );
                    let expected_scope = auth
                        .is_none()
                        .then(|| Self::npm_install_fallback_scope_from_package(name))
                        .flatten();
                    self.download_tarball_to_file_with_auth_destination(
                        &destination,
                        auth,
                        MAX_COMPRESSED_TARBALL_SIZE,
                        expected_scope.as_deref(),
                    )
                    .await
                }
            }
        })
    }

    /// Download a registry tarball with route-appropriate auth and verify its SRI.
    pub fn download_tarball_routed_with_integrity<'fut>(
        &'fut self,
        route_table: &'fut crate::route::RouteTable,
        name: &'fut str,
        url: &'fut str,
        expected_integrity: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<DownloadedTarball, LpmError>> {
        Box::pin(async move {
            let downloaded = self.download_tarball_routed(route_table, name, url).await?;
            verify_downloaded_tarball_integrity(downloaded, expected_integrity).await
        })
    }

    /// Download a routed install tarball and mark only LPM-origin requests as managed.
    pub fn download_tarball_routed_managed<'fut>(
        &'fut self,
        route_table: &'fut crate::route::RouteTable,
        name: &'fut str,
        url: &'fut str,
        accounting: ManagedInstallAccounting,
    ) -> lpm_common::BoxFuture<'fut, Result<DownloadedTarball, LpmError>> {
        Box::pin(async move {
            match route_table.route_for_package(name) {
                crate::route::UpstreamRoute::LpmWorker if name.starts_with("@lpm.dev/") => {
                    self.ensure_lpm_tarball_origin(url)?;
                    self.download_tarball_to_file_with_limit_and_accounting(
                        url,
                        MAX_COMPRESSED_TARBALL_SIZE,
                        Some(accounting),
                    )
                    .await
                }
                _ => self.download_tarball_routed(route_table, name, url).await,
            }
        })
    }

    /// Adaptive variant of [`Self::download_tarball_routed_managed`] that keeps
    /// small compressed archives in bounded memory and spools larger ones to disk.
    pub fn download_tarball_routed_managed_adaptive<'fut>(
        &'fut self,
        route_table: &'fut crate::route::RouteTable,
        name: &'fut str,
        url: &'fut str,
        accounting: ManagedInstallAccounting,
    ) -> lpm_common::BoxFuture<'fut, Result<AdaptiveDownloadedTarball, LpmError>> {
        Box::pin(async move {
            let mut retry = TarballBodyRetry::default();
            loop {
                let response = self
                    .download_tarball_streaming_routed_managed(route_table, name, url, accounting)
                    .await?;
                match self.spool_tarball_response_adaptive(response).await {
                    Ok(downloaded) => return Ok(downloaded),
                    Err(error) => retry.before_retry(error).await?,
                }
            }
        })
    }

    fn ensure_lpm_tarball_origin(&self, url: &str) -> Result<(), LpmError> {
        if self.is_base_url_scope(url) {
            Ok(())
        } else {
            Err(LpmError::Registry(format!(
                "LPM tarball URL refused because its origin does not match the configured LPM registry: {}",
                lpm_common::safe_url_origin(url)
            )))
        }
    }

    #[cfg(test)]
    pub(super) fn ensure_configured_tarball_origin(&self, url: &str) -> Result<(), LpmError> {
        if self.is_configured_origin(url) {
            Ok(())
        } else {
            Err(LpmError::Registry(format!(
                "tarball URL refused — fresh dist.tarball origin is not in the configured \
                 set (likely poisoned mirror or metadata tamper): {}",
                lpm_common::safe_url_origin(url)
            )))
        }
    }

    fn ensure_configured_tarball_origin_parsed(
        &self,
        parsed: &reqwest::Url,
    ) -> Result<(), LpmError> {
        if self.is_configured_origin_parsed(parsed) {
            Ok(())
        } else {
            Err(LpmError::Registry(format!(
                "tarball URL refused — fresh dist.tarball origin is not in the configured \
                 set (likely poisoned mirror or metadata tamper): {}",
                lpm_common::safe_url_origin(parsed.as_str())
            )))
        }
    }

    /// Streaming variant of [`Self::download_tarball_routed`].
    ///
    /// For the non-Custom path, the fresh `dist.tarball` URL's origin
    /// is verified against `is_configured_origin` before the body is
    /// read. The shape check (`/-/` + `.tgz`) that
    /// `evaluate_cached_url` applies to lockfile-cached URLs is
    /// intentionally not applied here: a fresh packument from the
    /// configured registry is allowed to use any path shape the
    /// registry serves. The origin check alone prevents a compromised
    /// mirror from redirecting the tarball to an unrelated host.
    ///
    /// The Custom route path is exempt because its npmrc-declared
    /// target origin is intentionally outside the `(base_url,
    /// npm_registry_url)` pair `is_configured_origin` knows about;
    /// the H2 auth-mismatch gate on `apply_npmrc_auth` already
    /// enforces destination/credential parity for that flow.
    pub fn download_tarball_streaming_routed<'fut>(
        &'fut self,
        route_table: &'fut crate::route::RouteTable,
        name: &'fut str,
        url: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<reqwest::Response, LpmError>> {
        Box::pin(async move {
            let replace_mode = route_table.replace_registry_host();
            match route_table.route_for_package(name) {
                crate::route::UpstreamRoute::Custom { target, auth } => {
                    let expected_scope = (auth.is_none()
                        && self.is_strict_default_npm_registry_url(&target.base_url))
                    .then(|| Self::npm_install_fallback_scope_from_package(name))
                    .flatten();
                    let effective_url = self.rewrite_tarball_url_for_registry_host(
                        url,
                        &target.base_url,
                        replace_mode,
                    )?;
                    let destination =
                        self.parse_and_check_tarball_destination(effective_url.as_ref())?;
                    let auth = Self::custom_route_tarball_auth_parsed(
                        &target.base_url,
                        auth.as_deref(),
                        destination.as_url(),
                    );
                    self.download_tarball_streaming_with_auth_destination(
                        &destination,
                        auth,
                        expected_scope.as_deref(),
                    )
                    .await
                }
                crate::route::UpstreamRoute::LpmWorker if name.starts_with("@lpm.dev/") => {
                    self.ensure_lpm_tarball_origin(url)?;
                    self.download_tarball_streaming(url).await
                }
                crate::route::UpstreamRoute::LpmWorker => {
                    let effective_url = if *replace_mode == crate::npmrc::ReplaceRegistryHost::Never
                        || self.is_base_url_scope(url)
                    {
                        std::borrow::Cow::Borrowed(url)
                    } else {
                        self.rewrite_tarball_url_for_registry_host(
                            url,
                            &self.npm_registry_url,
                            replace_mode,
                        )?
                    };
                    let destination =
                        self.parse_and_check_tarball_destination(effective_url.as_ref())?;
                    self.ensure_configured_tarball_origin_parsed(destination.as_url())?;
                    self.download_tarball_streaming_with_auth_destination(&destination, None, None)
                        .await
                }
                crate::route::UpstreamRoute::NpmDirect => {
                    let effective_url = self.rewrite_tarball_url_for_registry_host(
                        url,
                        &self.npm_registry_url,
                        replace_mode,
                    )?;
                    let destination =
                        self.parse_and_check_tarball_destination(effective_url.as_ref())?;
                    self.ensure_configured_tarball_origin_parsed(destination.as_url())?;
                    let auth = self.npm_direct_tarball_auth_parsed(
                        route_table,
                        name,
                        destination.as_url(),
                    );
                    let expected_scope = auth
                        .is_none()
                        .then(|| Self::npm_install_fallback_scope_from_package(name))
                        .flatten();
                    self.download_tarball_streaming_with_auth_destination(
                        &destination,
                        auth,
                        expected_scope.as_deref(),
                    )
                    .await
                }
            }
        })
    }

    /// Stream a routed install tarball and mark only LPM-origin requests as managed.
    pub fn download_tarball_streaming_routed_managed<'fut>(
        &'fut self,
        route_table: &'fut crate::route::RouteTable,
        name: &'fut str,
        url: &'fut str,
        accounting: ManagedInstallAccounting,
    ) -> lpm_common::BoxFuture<'fut, Result<reqwest::Response, LpmError>> {
        Box::pin(async move {
            match route_table.route_for_package(name) {
                crate::route::UpstreamRoute::LpmWorker if name.starts_with("@lpm.dev/") => {
                    self.ensure_lpm_tarball_origin(url)?;
                    self.download_tarball_streaming_with_accounting(url, Some(accounting))
                        .await
                }
                _ => {
                    self.download_tarball_streaming_routed(route_table, name, url)
                        .await
                }
            }
        })
    }

    /// Download a tarball and compute its SHA-512 hash, returning bytes in memory.
    ///
    /// **Deprecated in favor of `download_tarball_to_file()`** which uses bounded
    /// memory. This variant is kept for backward compatibility with callers that
    /// need the raw bytes (e.g., `lpm publish` verification).
    pub fn download_tarball_with_hash<'fut>(
        &'fut self,
        url: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<(Vec<u8>, String), LpmError>> {
        Box::pin(async move {
            let mut downloaded = self.download_tarball_to_file(url).await?;
            let data = std::fs::read(downloaded.file.path()).map_err(|e| {
                LpmError::Io(std::io::Error::new(
                    e.kind(),
                    format!("failed to read downloaded tarball: {e}"),
                ))
            })?;
            Ok((data, std::mem::take(&mut downloaded.sri)))
        })
    }

    /// Download a tarball from an arbitrary URL and verify its content
    /// against an optionally-supplied SRI integrity hash.
    ///
    /// - `expected_integrity = Some("sha…-…")` — the downloaded tarball's
    ///   content is verified against the declared hash. The verification is
    ///   algorithm-aware: the expected SRI is parsed for its algorithm
    ///   prefix, the tarball is re-hashed with that algorithm if it differs
    ///   from the streaming download's default sha512, and the raw hash
    ///   bytes are compared. `sha1-…`, `sha256-…`, and `sha512-…` work natively.
    ///   Mismatch returns [`LpmError::IntegrityMismatch`] with `actual` in
    ///   the same algorithm the caller declared.
    /// - `expected_integrity = None` — trust-on-first-use. Returns the
    ///   bytes plus the computed sha512 SRI; caller is responsible for
    ///   recording it in the lockfile so subsequent installs verify.
    ///
    /// All scheme + auth + redirect handling is inherited from
    /// [`Self::download_tarball_with_hash`]. This is the non-registry-
    /// routed path: the URL points directly at the tarball, NOT at a
    /// packument.
    pub fn download_tarball_with_integrity<'fut>(
        &'fut self,
        url: &'fut str,
        expected_integrity: Option<&'fut str>,
    ) -> lpm_common::BoxFuture<'fut, Result<(Vec<u8>, String), LpmError>> {
        Box::pin(async move {
            use lpm_common::integrity::{HashAlgorithm, Integrity, Sri};

            let (data, computed_sha512_sri) = self.download_tarball_with_hash(url).await?;

            let Some(expected) = expected_integrity else {
                // Trust-on-first-use: return the streaming sha512 hash.
                return Ok((data, computed_sha512_sri));
            };

            let expected_sri = Sri::parse(expected)?;
            let actual_int = match expected_sri.strongest_algorithm() {
                HashAlgorithm::Sha512 => Integrity::parse(&computed_sha512_sri)?,
                algo => Integrity::from_bytes(algo, &data),
            };
            expected_sri.verify_integrity(&actual_int)?;
            Ok((data, actual_int.to_string()))
        })
    }

    /// Download a tarball to disk and verify it against the declared SRI
    /// without buffering the compressed archive in memory.
    pub fn download_tarball_to_file_with_integrity<'fut>(
        &'fut self,
        url: &'fut str,
        expected_integrity: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<DownloadedTarball, LpmError>> {
        Box::pin(async move {
            let downloaded = self.download_tarball_to_file(url).await?;
            verify_downloaded_tarball_integrity(downloaded, expected_integrity).await
        })
    }
}

pub(super) async fn read_buffered_tarball_response(
    response: reqwest::Response,
    max_compressed_size: usize,
) -> Result<Vec<u8>, TarballBodyError> {
    lpm_http::read_body_capped(response, max_compressed_size)
        .await
        .map_err(|error| match error {
            lpm_http::ResponseBodyError::DeclaredTooLarge { declared, cap } => {
                TarballBodyError::Fatal(LpmError::Archive(format!(
                    "tarball Content-Length ({declared} bytes) exceeds maximum compressed size ({cap} bytes)"
                )))
            }
            lpm_http::ResponseBodyError::StreamedTooLarge { cap } => {
                TarballBodyError::Fatal(LpmError::Archive(format!(
                    "tarball exceeds maximum compressed size ({cap} bytes)"
                )))
            }
            lpm_http::ResponseBodyError::Read(error) => TarballBodyError::Transport(
                LpmError::Network(format!("failed to read tarball bytes: {error}")),
            ),
        })
}

async fn verify_downloaded_tarball_integrity(
    mut downloaded: DownloadedTarball,
    expected_integrity: &str,
) -> Result<DownloadedTarball, LpmError> {
    use lpm_common::integrity::{HashAlgorithm, Integrity, Sri};

    let expected = Sri::parse(expected_integrity)?;
    if expected.strongest_algorithm() == HashAlgorithm::Sha512 {
        let actual = Integrity::parse(&downloaded.sha512_sri)?;
        expected.verify_integrity(&actual)?;
        downloaded.sri = actual.to_string();
        return Ok(downloaded);
    }
    tokio::task::spawn_blocking(move || {
        use std::io::Read;
        let mut file = std::fs::File::open(downloaded.file.path()).map_err(LpmError::Io)?;
        let mut buf = [0u8; 64 * 1024];
        let mut hasher = expected.hasher();
        loop {
            let n = file.read(&mut buf).map_err(LpmError::Io)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let actual = hasher.finish();
        expected.verify_integrity(&actual)?;
        downloaded.sri = actual.to_string();
        Ok(downloaded)
    })
    .await
    .map_err(|error| LpmError::Internal(format!("tarball integrity task panicked: {error}")))?
}

/// Bytes a tarball spool buffers before it writes to its temp file.
const TARBALL_SPOOL_BUFFER_BYTES: usize = 256 * 1024;

/// A downloaded tarball on its way to a private temp file. Response chunks
/// arrive about 16 KiB at a time on a tokio worker, so the spool buffers
/// them rather than making a write syscall per chunk.
struct TarballSpool {
    writer: std::io::BufWriter<tempfile::NamedTempFile>,
}

impl TarballSpool {
    /// `NamedTempFile` creates the file readable and writable by its owner
    /// alone (0600 on Unix).
    fn create() -> Result<Self, LpmError> {
        let file = tempfile::NamedTempFile::new().map_err(|error| {
            LpmError::Io(std::io::Error::other(format!(
                "failed to create temp file for tarball: {error}"
            )))
        })?;
        Ok(Self {
            writer: std::io::BufWriter::with_capacity(TARBALL_SPOOL_BUFFER_BYTES, file),
        })
    }

    fn write(&mut self, chunk: &[u8]) -> Result<(), LpmError> {
        write_tarball_chunk(&mut self.writer, chunk)
    }

    /// The temp file with every byte written, or the write that failed.
    fn finish(mut self) -> Result<tempfile::NamedTempFile, LpmError> {
        flush_tarball_file(&mut self.writer)?;
        self.writer.into_inner().map_err(|error| {
            LpmError::Io(std::io::Error::new(
                error.error().kind(),
                format!("failed to flush tarball temp file: {}", error.error()),
            ))
        })
    }
}

pub(super) fn write_tarball_chunk(
    writer: &mut impl std::io::Write,
    chunk: &[u8],
) -> Result<(), LpmError> {
    writer.write_all(chunk).map_err(|e| {
        LpmError::Io(std::io::Error::new(
            e.kind(),
            format!("failed to write tarball chunk to temp file: {e}"),
        ))
    })
}

pub(super) fn flush_tarball_file(writer: &mut impl std::io::Write) -> Result<(), LpmError> {
    writer.flush().map_err(|e| {
        LpmError::Io(std::io::Error::new(
            e.kind(),
            format!("failed to flush tarball temp file: {e}"),
        ))
    })
}

fn raw_url_has_unsafe_path_components(raw_url: &str, parsed_path: &str) -> bool {
    if lpm_common::path_has_encoded_traversal(parsed_path) {
        return true;
    }
    let after_scheme = raw_url.split_once("://").map_or(raw_url, |(_, rest)| rest);
    let before_query = after_scheme.split(['?', '#']).next().unwrap_or("");
    if before_query.contains('\\') || before_query.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return true;
    }
    let raw_path = before_query
        .find(['/', '\\'])
        .map_or("", |idx| &before_query[idx..]);
    if lpm_common::path_has_encoded_traversal(raw_path) {
        return true;
    }
    raw_path
        .split('/')
        .any(|segment| segment == ".." || segment == ".")
}

#[cfg(test)]
mod large_in_memory_slot_tests {
    use super::*;

    static LARGE_SLOT_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[test]
    fn large_slot_in_memory_tarball_ceiling_follows_host_memory_tiers() {
        const GIB: u64 = 1024 * 1024 * 1024;
        assert_eq!(
            effective_large_slot_in_memory_tarball_bytes_for_memory_limit(Some(2 * GIB)),
            MAX_IN_MEMORY_TARBALL_BYTES
        );
        assert_eq!(
            effective_large_slot_in_memory_tarball_bytes_for_memory_limit(Some(4 * GIB)),
            LARGE_HOST_MAX_IN_MEMORY_TARBALL_BYTES
        );
        assert_eq!(
            effective_large_slot_in_memory_tarball_bytes_for_memory_limit(Some(8 * GIB)),
            LARGE_HOST_SINGLE_SLOT_IN_MEMORY_TARBALL_BYTES
        );
        assert_eq!(
            effective_large_slot_in_memory_tarball_bytes_for_memory_limit(None),
            LARGE_HOST_SINGLE_SLOT_IN_MEMORY_TARBALL_BYTES
        );
    }

    #[tokio::test]
    async fn large_in_memory_tarball_slot_allows_only_one_concurrent_holder() {
        let _guard = LARGE_SLOT_TEST_LOCK.lock().await;
        let first = try_reserve_large_in_memory_tarball().expect("slot should start free");
        assert!(
            try_reserve_large_in_memory_tarball().is_none(),
            "second concurrent >8 MiB download must spill to disk while slot is held"
        );
        drop(first);
        assert!(
            try_reserve_large_in_memory_tarball().is_some(),
            "slot must be released when holder drops"
        );
    }

    #[tokio::test]
    async fn adaptive_download_uses_single_large_in_memory_slot_and_releases_on_drop_or_error() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let _guard = LARGE_SLOT_TEST_LOCK.lock().await;

        if effective_large_slot_in_memory_tarball_bytes() <= effective_max_in_memory_tarball_bytes()
        {
            // Constrained host (<8 GiB): single-slot 12 MiB lane is intentionally off.
            return;
        }

        let server = MockServer::start().await;
        let payload_len = (effective_max_in_memory_tarball_bytes() as usize) + 64 * 1024;
        let payload = vec![0x5Au8; payload_len];
        Mock::given(method("GET"))
            .and(path("/large.tgz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(payload.clone()))
            .mount(&server)
            .await;

        let client = RegistryClient::new().with_cache_dir(None);
        let url = format!("{}/large.tgz", server.uri());

        // 1. First >8 MiB download acquires the single large slot and stays in memory.
        let resp1 = reqwest::get(&url).await.unwrap();
        let first = client
            .spool_tarball_response_adaptive(resp1)
            .await
            .expect("first large download should succeed");
        assert!(
            matches!(first, AdaptiveDownloadedTarball::InMemory(_)),
            "first >8 MiB download should stay in memory via the large slot"
        );

        // 2. While `first` holds the large slot permit, a second concurrent >8 MiB
        //    download must spill cleanly to a temp file spool.
        let resp2 = reqwest::get(&url).await.unwrap();
        let second = client
            .spool_tarball_response_adaptive(resp2)
            .await
            .expect("second concurrent large download should spill cleanly");
        assert!(
            matches!(second, AdaptiveDownloadedTarball::File(_)),
            "second concurrent >12 MiB download must fall back to File while slot is held"
        );
        drop(second);

        // 3. Dropping `first` releases the large slot so a subsequent download
        //    takes the in-memory lane again.
        drop(first);
        let resp3 = reqwest::get(&url).await.unwrap();
        let third = client
            .spool_tarball_response_adaptive(resp3)
            .await
            .expect("third download after drop should succeed");
        assert!(
            matches!(third, AdaptiveDownloadedTarball::InMemory(_)),
            "large slot must be reusable after previous InMemory payload drops"
        );
        drop(third);

        // 4. An errored download (exceeding a smaller `max_compressed_size` or
        //    aborted mid-stream) must release the large slot immediately.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let truncated_server = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 512];
            let _ = socket.read(&mut req_buf).await;
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {payload_len}\r\nConnection: close\r\n\r\n"
            );
            let _ = socket.write_all(header.as_bytes()).await;
            let _ = socket.write_all(&[0xAB; 4096]).await;
            // Close early so the client hits a body-read transport error.
            let _ = socket.shutdown().await;
        });
        let resp_err = reqwest::get(format!("http://{addr}/truncated.tgz"))
            .await
            .unwrap();
        let err = client.spool_tarball_response_adaptive(resp_err).await;
        assert!(err.is_err(), "truncated large body must error");
        let _ = truncated_server.await;

        let resp4 = reqwest::get(&url).await.unwrap();
        let fourth = client
            .spool_tarball_response_adaptive(resp4)
            .await
            .expect("fourth download after error should succeed");
        assert!(
            matches!(fourth, AdaptiveDownloadedTarball::InMemory(_)),
            "large slot must be released when a download errors mid-stream"
        );
    }

    #[tokio::test]
    async fn adaptive_download_bypasses_in_memory_buffer_when_unpacked_size_exceeds_decode_cap() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let payload = vec![0x5Au8; 256 * 1024];
        Mock::given(method("GET"))
            .and(path("/huge-unpacked.tgz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(payload))
            .mount(&server)
            .await;

        let client = RegistryClient::new().with_cache_dir(None);
        let url = format!("{}/huge-unpacked.tgz", server.uri());

        let resp_over = reqwest::get(&url).await.unwrap();
        let over = client
            .spool_tarball_response_adaptive_for_unpacked_size(
                resp_over,
                Some(91 * 1024 * 1024),
                32 * 1024 * 1024,
            )
            .await
            .expect("oversized unpacked download should spool to file");
        assert!(
            matches!(over, AdaptiveDownloadedTarball::File(_)),
            "archive exceeding buffered decode ceiling must not buffer in RAM"
        );

        let resp_under = reqwest::get(&url).await.unwrap();
        let under = client
            .spool_tarball_response_adaptive_for_unpacked_size(
                resp_under,
                Some(4 * 1024 * 1024),
                32 * 1024 * 1024,
            )
            .await
            .expect("within-ceiling download should stay in memory");
        assert!(
            matches!(under, AdaptiveDownloadedTarball::InMemory(_)),
            "archive within buffered decode ceiling should keep using in-memory buffer"
        );
    }
}

#[cfg(all(test, unix))]
mod file_ownership_tests {
    use super::*;

    #[test]
    fn a_tarball_spool_stays_private_and_keeps_every_byte_past_its_buffer() {
        use std::os::unix::fs::PermissionsExt;

        let body: Vec<u8> = (0..3 * TARBALL_SPOOL_BUFFER_BYTES + 123)
            .map(|index| (index % 251) as u8)
            .collect();
        let mut spool = TarballSpool::create().unwrap();
        for chunk in body.chunks(16 * 1024) {
            spool.write(chunk).unwrap();
        }
        let file = spool.finish().unwrap();

        let mode = file.as_file().metadata().unwrap().permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "another user could read a spooled tarball"
        );
        assert_eq!(std::fs::read(file.path()).unwrap(), body);
    }

    #[tokio::test]
    async fn cancelled_integrity_verifier_retains_spool_until_file_read_finishes() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::OpenOptionsExt;

        use lpm_common::integrity::{HashAlgorithm, Integrity};

        let budget = CompressedTarballSpoolBudget::new(4);
        let reservation = budget.reserve(Some(4), 4).await.unwrap();
        let file = tempfile::NamedTempFile::new().unwrap();
        let path = file.path().to_path_buf();
        std::fs::remove_file(&path).unwrap();
        let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // The FIFO holds the real verifier inside its file read until cancellation.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        let downloaded =
            DownloadedTarball::new(file, String::new(), String::new(), 4, reservation).unwrap();
        let expected = Integrity::from_bytes(HashAlgorithm::Sha256, b"data").to_string();
        let task = tokio::spawn(async move {
            verify_downloaded_tarball_integrity(downloaded, &expected).await
        });
        let mut writer = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                match std::fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(&path)
                {
                    Ok(writer) => break writer,
                    Err(error) if error.raw_os_error() == Some(libc::ENXIO) => {
                        tokio::task::yield_now().await;
                    }
                    Err(error) => panic!("opening verifier FIFO: {error}"),
                }
            }
        })
        .await
        .unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        let early_reservation = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            budget.reserve(Some(4), 4),
        )
        .await;
        let retained = early_reservation.is_err();
        drop(early_reservation);
        std::io::Write::write_all(&mut writer, b"data").unwrap();
        drop(writer);
        let _reservation = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            budget.reserve(Some(4), 4),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            retained,
            "the blocking verifier must retain its spool budget"
        );
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn verify_downloaded_tarball_integrity_reuses_sha512_and_rejects_mismatch() {
        use lpm_common::integrity::{HashAlgorithm, Integrity};

        let budget = CompressedTarballSpoolBudget::new(64);
        let reservation = budget.reserve(Some(15), 64).await.unwrap();
        let mut file = tempfile::NamedTempFile::new().unwrap();
        std::io::Write::write_all(&mut file, b"tarball-payload").unwrap();
        let sha512 = Integrity::from_bytes(HashAlgorithm::Sha512, b"tarball-payload").to_string();
        let downloaded =
            DownloadedTarball::new(file, sha512.clone(), sha512.clone(), 15, reservation).unwrap();
        let verified = verify_downloaded_tarball_integrity(downloaded, &sha512)
            .await
            .expect("matching sha512 succeeds");
        assert_eq!(verified.sri, sha512);

        let wrong_sha512 =
            Integrity::from_bytes(HashAlgorithm::Sha512, b"different-payload").to_string();
        let err = verify_downloaded_tarball_integrity(verified, &wrong_sha512)
            .await
            .expect_err("mismatched sha512 fails closed");
        assert!(matches!(err, LpmError::IntegrityMismatch { .. }));
    }
}
