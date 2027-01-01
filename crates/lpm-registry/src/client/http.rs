use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ClientPool {
    General,
    PolicyMetadata(usize),
    ManualRedirect(usize),
    Transfer,
    /// One connection per origin for LPM Firewall verdicts. The server caches
    /// its flagged-package index per isolate and a connection keeps reaching
    /// the same isolate, so verdicts on one connection pay one cold index load
    /// per command, and no tarball stream holds back their small responses.
    /// Carries the [`FirewallConnection`] generation the client is for.
    Firewall(u64),
}

/// Lets an LPM Firewall warm-up open the connection verdict requests share.
///
/// A request sent while the warm-up is still connecting would open a
/// connection of its own and reach an isolate whose index is cold, so it waits
/// for the warm-up's answer. Without a warm-up in flight nothing waits.
///
/// A connection that reached a failing server isolate keeps reaching it, so a
/// failed answer retires the connection: the next request builds a client of
/// its own, on a new connection.
#[derive(Default)]
pub(super) struct FirewallConnection {
    used: std::sync::atomic::AtomicBool,
    warming: tokio::sync::Mutex<()>,
    generation: std::sync::atomic::AtomicU64,
}

impl FirewallConnection {
    /// Run `send` once a warm-up in flight has been answered, with how long
    /// it waited for that.
    pub(super) async fn send<T>(
        &self,
        send: impl std::future::Future<Output = T>,
    ) -> (T, std::time::Duration) {
        self.used.store(true, std::sync::atomic::Ordering::Release);
        let waiting = std::time::Instant::now();
        drop(self.warming.lock().await);
        let waited = waiting.elapsed();
        (send.await, waited)
    }

    /// Whether a verdict request or a warm-up has used the connection.
    pub(super) fn is_used(&self) -> bool {
        self.used.load(std::sync::atomic::Ordering::Acquire)
    }

    /// The right to warm the connection up: once, and only before any
    /// verdict request. Requests wait while the guard is held. Taking the
    /// guard before marking the connection used means a verdict request
    /// either waits for this warm-up or stops it from starting.
    pub(super) fn try_warm(&self) -> Option<tokio::sync::MutexGuard<'_, ()>> {
        let guard = self.warming.try_lock().ok()?;
        (!self.used.swap(true, std::sync::atomic::Ordering::AcqRel)).then_some(guard)
    }

    /// The generation of the connection requests use now.
    pub(super) fn generation(&self) -> u64 {
        self.generation.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Stop using the connection of `generation` after a failed answer on it.
    /// Requests that failed on one connection together retire it once.
    pub(super) fn retire(&self, generation: u64) {
        let _ = self.generation.compare_exchange(
            generation,
            generation.wrapping_add(1),
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        );
    }
}

/// The client for one origin's LPM Firewall connection, built again for a
/// newer [`FirewallConnection`] generation.
#[derive(Default)]
pub(super) struct FirewallClientSlot(std::sync::Mutex<Option<(u64, reqwest::Client)>>);

impl FirewallClientSlot {
    /// The client for `generation`, built by `build` unless the slot already
    /// holds one at least that new.
    pub(super) fn get_or_build(
        &self,
        generation: u64,
        build: impl FnOnce() -> reqwest::Client,
    ) -> reqwest::Client {
        let mut slot = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match slot.as_ref() {
            Some((built_for, client)) if *built_for >= generation => client.clone(),
            _ => {
                let client = build();
                *slot = Some((generation, client.clone()));
                client
            }
        }
    }

    #[cfg(test)]
    pub(super) fn is_built(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }
}

/// Connections per origin that carry registry requests in turn.
///
/// One HTTP/2 connection moves at most its flow-control window and the
/// kernel's TCP receive buffer per round trip, and every metadata response
/// queues behind tarball data sharing it. Spreading requests over 8 lanes
/// keeps WAN throughput saturated even on 3–4 vCPU runners, while the trimmed
/// per-connection H2 window (8 MiB) bounds peak RSS.
const REQUEST_LANES: usize = 8;

/// HTTP/1.1 pools already open a connection per concurrent request.
pub(super) const POLICY_METADATA_LANES: usize = 4;

pub(super) fn request_lane_count(lpm_http: Option<&str>) -> usize {
    if lpm_http == Some("h1-pool") {
        1
    } else {
        REQUEST_LANES
    }
}

pub(super) fn policy_metadata_lane_count(lpm_http: Option<&str>) -> usize {
    request_lane_count(lpm_http).min(POLICY_METADATA_LANES)
}

/// The clients built for one TLS configuration in unit tests.
#[cfg(test)]
pub(super) struct HttpClientSet {
    pub(super) client: reqwest::Client,
    pub(super) policy_metadata_lanes: Arc<[reqwest::Client]>,
    pub(super) request_lanes: Arc<[reqwest::Client]>,
    pub(super) transfer_client: reqwest::Client,
}

#[cfg(test)]
impl HttpClientSet {
    pub(super) fn cached(self, identity_fp: Option<Arc<str>>) -> CachedClient {
        CachedClient::from_eager(self, identity_fp)
    }
}

/// Maximum time to establish a TCP + TLS connection.
///
/// Kept conservative — connecting is trivially fast on healthy networks,
/// and anything that exceeds 10 s on connect is usually a DNS or route
/// problem better surfaced quickly than hidden under the body-read
/// window.
pub(super) const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum time between successful reads from the response body.
///
/// Replaces a wall-clock `.timeout(30s)` which killed entire requests
/// even when bytes were still flowing. On large NDJSON responses the
/// server can legitimately take 30+ seconds to stream the full body;
/// a wall-clock timer fires mid-body and surfaces as a body-read error.
///
/// `read_timeout` fires ONLY when no bytes arrive for the full window.
/// Healthy streams reset the timer on each successful chunk, so a
/// 5-minute streaming response completes fine as long as chunks keep
/// landing. Hung/stalled servers still get interrupted.
pub(super) const READ_TIMEOUT: Duration = Duration::from_secs(30);

impl std::fmt::Debug for HttpClients {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpClients")
            .field(
                "eager_origins",
                &self.eager.keys().map(|k| k.to_string()).collect::<Vec<_>>(),
            )
            .field("tls_overrides", &self.tls_overrides)
            .finish_non_exhaustive()
    }
}

impl HttpClients {
    /// Render a one-line summary of TLS overrides actually applied this
    /// invocation. Returns `None` when nothing is in effect (default-only,
    /// no global identity, no eager per-origin clients) so callers can
    /// suppress the line cleanly.
    ///
    /// **Effective-only.** Configured-but-unreached per-origin TLS
    /// (entries in `tls_overrides.per_origin` for origins NOT in the
    /// eager set) is deliberately excluded — it might still fire later
    /// via the lazy path, and reporting it eagerly would imply a failure
    /// precondition that doesn't actually exist. The `strict-ssl=false`
    /// security warning is rendered separately by `install.rs` / `add.rs`;
    /// this summary covers extra roots, mTLS identity, and per-origin TLS
    /// only.
    pub fn render_effective_tls_summary(&self) -> Option<String> {
        let global_roots = self.default.extra_root_cert_count().unwrap_or_else(|| {
            self.tls_overrides.extra_roots.len() + self.tls_overrides.additive_roots.len()
        });
        let global_identity = self.tls_overrides.identity_certfile.is_some()
            && self.tls_overrides.identity_keyfile.is_some();
        let per_origin_count = self.eager.len();
        if global_roots == 0 && !global_identity && per_origin_count == 0 {
            return None;
        }
        let mut parts: Vec<String> = Vec::new();
        if global_roots > 0 {
            parts.push(format!(
                "{global_roots} extra root certificate{}",
                if global_roots == 1 { "" } else { "s" }
            ));
        }
        if global_identity {
            parts.push("global mTLS identity".to_string());
        }
        if per_origin_count > 0 {
            // Sort origins for deterministic rendering — install logs
            // diff cleanly between runs.
            let mut origins: Vec<String> = self.eager.keys().map(|o| o.to_string()).collect();
            origins.sort();
            parts.push(format!("per-origin TLS for {}", origins.join(", ")));
        }
        Some(format!("TLS overrides active: {}", parts.join("; ")))
    }

    /// Use the supplied general client and a shared redirect-disabled test pool.
    #[cfg(test)]
    pub(super) fn from_default_client(default: reqwest::Client) -> Arc<Self> {
        let manual_redirect = lpm_http::client_builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("build redirect-disabled test client");
        Self::from_default_clients(default, manual_redirect.clone(), manual_redirect)
    }

    /// Build an `HttpClients` with one request lane and empty eager/lazy maps.
    #[cfg(test)]
    pub(super) fn from_default_clients(
        default: reqwest::Client,
        policy_metadata: reqwest::Client,
        manual_redirect: reqwest::Client,
    ) -> Arc<Self> {
        Self::from_default_client_set(HttpClientSet {
            client: default,
            policy_metadata_lanes: Arc::from([policy_metadata]),
            request_lanes: Arc::from([manual_redirect.clone()]),
            transfer_client: manual_redirect,
        })
    }

    /// Build an `HttpClients` around one cached client set with empty eager/lazy maps.
    #[cfg(test)]
    pub(super) fn from_default_cached_client(client: CachedClient) -> Arc<Self> {
        Self::with_default(DefaultClient::built(client))
    }

    /// Build an `HttpClients` around one client set with empty eager/lazy maps.
    #[cfg(test)]
    pub(super) fn from_default_client_set(clients: HttpClientSet) -> Arc<Self> {
        Self::from_default_cached_client(clients.cached(None))
    }

    /// An `HttpClients` without TLS overrides, whose default client set is
    /// built by the first request.
    pub(super) fn with_default_built_on_first_use() -> Arc<Self> {
        Self::with_default(DefaultClient::on_first_use())
    }

    fn with_default(default: DefaultClient) -> Arc<Self> {
        Arc::new(Self {
            default,
            eager: HashMap::new(),
            lazy: HashMap::new(),
            built_client_sets: std::sync::atomic::AtomicUsize::new(0),
            tls_overrides: Arc::new(TlsOverrides::default()),
            passphrase: Arc::new(EnvThenTtyPassphrase::new()),
            global_identity: None,
            tls_material_budget: Arc::new(TlsMaterialBudget::new(0).expect("zero TLS budget")),
            per_origin_identity_certs: HashMap::new(),
            next_request_lane: std::sync::atomic::AtomicUsize::new(0),
            next_policy_metadata_lane: std::sync::atomic::AtomicUsize::new(0),
            firewall_connection: FirewallConnection::default(),
        })
    }

    /// Public-API variant returning the underlying `reqwest::Client`.
    /// Kept for callers that don't care about the cached fingerprint
    /// (the retry executors, request-builder helpers, tests).
    pub fn for_url_no_build(&self, url: &str) -> &reqwest::Client {
        if let Some(origin) = OriginKey::from_request_url(url)
            && let Some(cached) = self.eager.get(&origin)
        {
            return cached.general();
        }
        self.default.general()
    }

    /// Identity fingerprint for the client that would handle a request
    /// to `url`, consulting eager + the pre-computed lazy-target map +
    /// default fallback.
    ///
    /// Used by metadata cache-key composition: the fingerprint is
    /// included in the namespace so a re-issued client cert invalidates
    /// cached entries cleanly.
    ///
    /// Resolution order:
    /// 1. **Eager hit** (port-exact then port-none) — return that
    ///    client's `identity_fp`.
    /// 2. **Pre-computed lazy-target fp** (port-exact then port-none) —
    ///    same fallback rule. The map was populated at
    ///    `with_tls_overrides_for` time by hashing every configured
    ///    per-origin certfile (read-and-hash is non-fatal). Origins with
    ///    per-origin cafile only (no own identity) inherit the global
    ///    identity_fp at populate time.
    /// 3. **Default** — the global identity_fp on the default client.
    ///
    /// Sync. Pre-computation keeps this sync-safe: lazy-only origins
    /// were previously identity-blind because cache-key composition runs
    /// BEFORE the actual lazy dispatch.
    pub fn identity_fp_for_url(&self, url: &str) -> Option<&str> {
        let Some(origin) = OriginKey::from_request_url(url) else {
            return self.default.identity_fp();
        };
        self.identity_fp_for_origin(&origin)
    }

    /// Whether custom CA roots, `strict-ssl=false`, or per-origin TLS overrides
    /// alter TLS verification for `url`. Fails closed on malformed URLs.
    pub(super) fn has_custom_tls_for_url(&self, url: &str) -> bool {
        if !self.tls_overrides.extra_roots.is_empty()
            || !self.tls_overrides.additive_roots.is_empty()
            || matches!(self.tls_overrides.strict_ssl.as_ref(), Some(setting) if !setting.value)
        {
            return true;
        }
        if self.tls_overrides.per_origin.is_empty() {
            return false;
        }
        let Some(origin) = OriginKey::from_request_url(url) else {
            return true;
        };
        self.tls_overrides
            .per_origin
            .get(&origin)
            .is_some_and(|overrides| !overrides.is_empty())
    }

    pub(super) fn identity_fp_for_destination(
        &self,
        destination: &RequestDestination,
    ) -> Option<&str> {
        self.identity_fp_for_origin(destination.origin())
    }

    fn identity_fp_for_origin(&self, origin: &OriginKey) -> Option<&str> {
        if let Some(c) = self.eager.get(origin) {
            return c.identity_fp.as_deref();
        }
        if let Some(material) = self.lazy_identity_material(origin) {
            return Some(match material {
                Ok(material) => material.fingerprint.as_ref(),
                Err(_) => "identity-unavailable",
            });
        }
        self.default.identity_fp()
    }

    fn lazy_identity_material(
        &self,
        origin: &OriginKey,
    ) -> Option<Result<&LazyIdentityMaterial, &Arc<str>>> {
        let lazy = self.per_origin_identity_certs.get(origin)?;
        Some(
            lazy.material
                .get_or_init(|| {
                    let resolved = lazy.certfile.resolve();
                    let context = format!(
                        "{}:{}: failed to read per-origin certfile for {origin}",
                        lazy.certfile.source, lazy.certfile.line
                    );
                    let (bytes, _, reservation) = self
                        .tls_material_budget
                        .read_material(&resolved, &context)
                        .map_err(|error| Arc::from(error.to_string()))?;
                    let cert_pem = Arc::new(bytes);
                    let material = LazyIdentityMaterial {
                        fingerprint: cert_pem_fingerprint(cert_pem.as_ref()),
                        cert_pem,
                    };
                    reservation.commit();
                    Ok(material)
                })
                .as_ref(),
        )
    }

    /// A client builder for requests to `url` with the TLS settings this
    /// client set's `.npmrc` gives `url`'s origin: the roots it trusts, its
    /// `strict-ssl` setting and its client certificate. It is for a caller
    /// that sets its own redirect policy and timeouts; with no `.npmrc` TLS
    /// settings it trusts the bundled roots, as [`lpm_http::client_builder`]
    /// does.
    ///
    /// An origin with `.npmrc` TLS settings of its own reads their files on
    /// each call.
    pub fn tls_client_builder_for<'fut>(
        &'fut self,
        url: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<reqwest::ClientBuilder, LpmError>> {
        Box::pin(async move {
            let configured = OriginKey::from_request_url(url).and_then(|origin| {
                let per_origin = self.tls_overrides.per_origin.get(&origin)?.clone();
                Some((origin, per_origin))
            });
            let Some((origin, per_origin)) = configured else {
                return RegistryClient::tls_client_builder(
                    &self.tls_overrides,
                    self.global_identity
                        .as_ref()
                        .map(|loaded| loaded.identity.clone()),
                );
            };
            let preloaded_cert_pem = match self.lazy_identity_material(&origin) {
                Some(Ok(material)) => Some(Arc::clone(&material.cert_pem)),
                Some(Err(error)) => return Err(LpmError::Cert(error.to_string())),
                None => None,
            };
            let global = Arc::clone(&self.tls_overrides);
            let passphrase = Arc::clone(&self.passphrase);
            let global_identity = self.global_identity.clone();
            let material_budget = Arc::clone(&self.tls_material_budget);
            tokio::task::spawn_blocking(move || {
                let material = read_origin_tls_material(
                    &global,
                    &per_origin,
                    &origin,
                    passphrase.as_ref(),
                    global_identity.as_deref(),
                    preloaded_cert_pem.as_ref(),
                    &material_budget,
                )?;
                RegistryClient::tls_client_builder(
                    &material.overrides,
                    material.identity.map(|loaded| loaded.identity),
                )
            })
            .await
            .map_err(|error| LpmError::Cert(format!("TLS client builder task failed: {error}")))?
        })
    }

    /// Look up (or lazily build) a client for `url`. Returns the eager
    /// or lazy per-origin client if one exists OR can be constructed
    /// for an origin that has per-origin TLS configuration; otherwise
    /// returns the default.
    ///
    /// Async + fallible because lazy build can perform IO (read
    /// per-origin cafile, decrypt PKCS#8 keyfile via the passphrase
    /// provider). For origins guaranteed to be eager-built, prefer
    /// [`Self::for_url_no_build`] — it's sync and infallible.
    ///
    /// Single-flight is keyed by origin, so matching callers share one build
    /// while unrelated origins can build independently.
    pub(super) async fn for_url_inner(&self, url: &str) -> Result<reqwest::Client, LpmError> {
        self.for_url_pool(url, ClientPool::General).await
    }

    pub fn for_url<'fut>(
        &'fut self,
        url: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<reqwest::Client, LpmError>> {
        Box::pin(self.for_url_inner(url))
    }

    pub(super) async fn for_destination(
        &self,
        destination: &RequestDestination,
    ) -> Result<reqwest::Client, LpmError> {
        self.for_origin_pool(destination.origin(), ClientPool::General)
            .await
    }

    /// Allocate the next dedicated policy metadata lane index once per
    /// logical request so redirects and send retries stay pinned to one lane.
    pub(super) fn next_policy_lane(&self) -> usize {
        self.next_policy_metadata_lane
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    pub(super) async fn for_policy_metadata_url_lane(
        &self,
        url: &str,
        lane: usize,
    ) -> Result<reqwest::Client, LpmError> {
        self.for_url_pool(url, ClientPool::PolicyMetadata(lane))
            .await
    }

    /// Resolve the configuration-equivalent client from the dedicated
    /// policy metadata connection pool, rotating across lanes to avoid
    /// single-connection HTTP/2 flow-control serialization on large packuments.
    pub(super) async fn for_policy_metadata_url_inner(
        &self,
        url: &str,
    ) -> Result<reqwest::Client, LpmError> {
        let lane = self.next_policy_lane();
        self.for_policy_metadata_url_lane(url, lane).await
    }

    pub fn for_policy_metadata_url<'fut>(
        &'fut self,
        url: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<reqwest::Client, LpmError>> {
        Box::pin(self.for_policy_metadata_url_inner(url))
    }

    /// Resolve the redirect-disabled client for a request that moves a
    /// tarball. It has no read timeout, which in reqwest also bounds the
    /// wait for response headers while the body uploads; the request's own
    /// total timeout bounds it instead.
    pub(super) async fn for_transfer_url_inner(
        &self,
        url: &str,
    ) -> Result<reqwest::Client, LpmError> {
        self.for_url_pool(url, ClientPool::Transfer).await
    }

    pub fn for_transfer_url<'fut>(
        &'fut self,
        url: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<reqwest::Client, LpmError>> {
        Box::pin(self.for_transfer_url_inner(url))
    }

    /// Resolve a redirect-disabled client for one explicit redirect hop.
    /// Successive requests rotate across the origin's request lanes.
    pub(super) async fn for_manual_redirect_url_inner(
        &self,
        url: &str,
    ) -> Result<reqwest::Client, LpmError> {
        let lane = self
            .next_request_lane
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.for_url_pool(url, ClientPool::ManualRedirect(lane))
            .await
    }

    pub fn for_manual_redirect_url<'fut>(
        &'fut self,
        url: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<reqwest::Client, LpmError>> {
        Box::pin(self.for_manual_redirect_url_inner(url))
    }

    /// Resolve the redirect-disabled client that carries every LPM Firewall
    /// verdict request to `url`'s origin over one connection, with the
    /// generation of that connection.
    pub(super) async fn for_firewall_url(
        &self,
        url: &str,
    ) -> Result<(reqwest::Client, u64), LpmError> {
        self.for_firewall_url_from(url, self.firewall_connection.generation())
            .await
    }

    /// [`Self::for_firewall_url`] for a caller that read `generation`
    /// earlier. The slot may already hold a newer client, and the generation
    /// returned is the one the client was built for.
    pub(super) async fn for_firewall_url_from(
        &self,
        url: &str,
        mut generation: u64,
    ) -> Result<(reqwest::Client, u64), LpmError> {
        loop {
            let client = self
                .for_url_pool(url, ClientPool::Firewall(generation))
                .await?;
            // A slot holds a client newer than `generation` only after the
            // generation has moved past it, and it never moves back, so an
            // unchanged generation is the client's own.
            let current = self.firewall_connection.generation();
            if current == generation {
                return Ok((client, generation));
            }
            generation = current;
        }
    }

    pub(super) async fn for_url_pool(
        &self,
        url: &str,
        pool: ClientPool,
    ) -> Result<reqwest::Client, LpmError> {
        let Some(origin) = OriginKey::from_request_url(url) else {
            return Ok(self.default.select(pool));
        };
        self.for_origin_pool(&origin, pool).await
    }

    async fn for_origin_pool(
        &self,
        origin: &OriginKey,
        pool: ClientPool,
    ) -> Result<reqwest::Client, LpmError> {
        let select = |cached: &CachedClient| select_pool(cached, pool);
        if let Some(c) = self.eager.get(origin) {
            return Ok(select(c));
        }
        let Some(per_origin_tls) = self.tls_overrides.per_origin.get(origin) else {
            return Ok(self.default.select(pool));
        };
        let preloaded_cert_pem = match self.lazy_identity_material(origin) {
            Some(Ok(material)) => Some(Arc::clone(&material.cert_pem)),
            Some(Err(error)) => return Err(LpmError::Cert(error.to_string())),
            None => None,
        };
        let cell = self
            .lazy
            .get(origin)
            .expect("every non-eager TLS origin has a lazy cell");
        let cached = cell
            .get_or_init(|| {
                let global = Arc::clone(&self.tls_overrides);
                let per_origin_tls = per_origin_tls.clone();
                let origin = origin.clone();
                let passphrase = Arc::clone(&self.passphrase);
                let global_identity = self.global_identity.clone();
                let material_budget = Arc::clone(&self.tls_material_budget);
                async move {
                    use std::sync::atomic::Ordering;

                    if self
                        .built_client_sets
                        .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                            (used < MAX_NPMRC_TLS_CLIENT_SETS).then_some(used + 1)
                        })
                        .is_err()
                    {
                        return Err(Arc::from(format!(
                            "npmrc per-origin TLS client-set limit of {MAX_NPMRC_TLS_CLIENT_SETS} reached while building {origin}"
                        )));
                    }
                    let result = tokio::task::spawn_blocking(move || {
                        build_per_origin_http_client(
                            global.as_ref(),
                            &per_origin_tls,
                            &origin,
                            passphrase.as_ref(),
                            global_identity.as_deref(),
                            preloaded_cert_pem.as_ref(),
                            material_budget.as_ref(),
                        )
                    })
                    .await
                    .map_err(|error| LpmError::Cert(format!("per-origin TLS client build task failed: {error}")))
                    .and_then(|result| result);
                    if result.is_err() {
                        self.built_client_sets.fetch_sub(1, Ordering::AcqRel);
                    }
                    result.map_err(|error| Arc::from(error.to_string()))
                }
            })
            .await;
        match cached {
            Ok(cached) => Ok(select(cached)),
            Err(error) => Err(LpmError::Cert(error.to_string())),
        }
    }
}

impl lpm_auth::RefreshClientSource for HttpClients {
    fn refresh_client_builder<'a>(
        &'a self,
        url: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<reqwest::ClientBuilder, LpmError>> + Send + 'a>,
    > {
        self.tls_client_builder_for(url)
    }
}

pub(super) fn select_pool(cached: &CachedClient, pool: ClientPool) -> reqwest::Client {
    cached.select(pool)
}

/// Build a `reqwest::Client` for a specific origin, layering its
/// per-origin TLS overrides on top of the global TLS surface.
///
/// Composition rules:
///
/// - **Trust roots**: global `extra_roots` PLUS this origin's
///   `cafiles` (additive — both are valid). Per-origin `cafile=` is
///   read here; IO failures surface with cited source/line.
/// - **Identity**: per-origin `(certfile, keyfile)` REPLACES the
///   global identity for this origin. Per-origin XOR validation fires
///   here, so a half-configured per-origin identity only fails the
///   install if THIS origin is actually built.
/// - **strict-ssl**: global only. Per-origin strict-ssl is not
///   supported in v1; the parser warns if used per-origin.
///
/// Caller is responsible for caching the returned client. The
/// passphrase provider is shared across all per-origin builds so its
/// inner `PassphraseCache` memoizes across calls.
pub(super) fn build_per_origin_http_client(
    global: &TlsOverrides,
    per_origin: &OriginTlsOverrides,
    origin: &OriginKey,
    passphrase: &dyn PassphraseProvider,
    global_identity: Option<&LoadedIdentity>,
    preloaded_cert_pem: Option<&Arc<Vec<u8>>>,
    material_budget: &TlsMaterialBudget,
) -> Result<CachedClient, LpmError> {
    let material = read_origin_tls_material(
        global,
        per_origin,
        origin,
        passphrase,
        global_identity,
        preloaded_cert_pem,
        material_budget,
    )?;

    // Hash the cert PEM once so cache-key composition doesn't re-read
    // or re-hash on every request.
    let identity_fp = material
        .identity
        .as_ref()
        .map(|l| cert_pem_fingerprint(&l.cert_pem));
    let context = format!("per-origin TLS for {origin}");
    let reserved_bytes = material_budget.reserve_client_set(
        material.root_bytes,
        material.identity_bytes,
        &context,
    )?;
    let clients = RegistryClient::build_http_client_set_with_tls_and_identity(
        CONNECT_TIMEOUT,
        READ_TIMEOUT,
        &material.overrides,
        material.identity.map(|l| l.identity),
    );
    let clients = match clients {
        Ok(clients) => clients,
        Err(error) => {
            material_budget.release(reserved_bytes);
            return Err(error);
        }
    };
    drop(material.reservations);
    Ok(CachedClient::from_lazy(clients, identity_fp))
}

/// One origin's TLS settings with their files read: the global roots plus
/// the origin's `cafile=`s, the global `strict-ssl`, and the origin's client
/// identity or the global one it inherits. The reservations hold the files'
/// bytes against the material budget until the caller has built from them.
struct OriginTlsMaterial<'a> {
    overrides: TlsOverrides,
    identity: Option<crate::tls_identity::LoadedIdentity>,
    root_bytes: u64,
    identity_bytes: Option<u64>,
    reservations: Vec<super::state::TlsMaterialReservation<'a>>,
}

fn read_origin_tls_material<'a>(
    global: &TlsOverrides,
    per_origin: &OriginTlsOverrides,
    origin: &OriginKey,
    passphrase: &dyn PassphraseProvider,
    global_identity: Option<&LoadedIdentity>,
    preloaded_cert_pem: Option<&Arc<Vec<u8>>>,
    material_budget: &'a TlsMaterialBudget,
) -> Result<OriginTlsMaterial<'a>, LpmError> {
    // Compose extra roots: global + per-origin (additive).
    // Per-origin cafiles are deferred-read; do the IO here.
    let mut all_roots: Vec<TaggedRoot> = global.extra_roots.clone();
    let mut origin_root_bytes = 0_u64;
    let mut source_material_reservations = Vec::new();
    for cafile in &per_origin.cafiles {
        let resolved = cafile.resolve();
        let context = format!(
            "{}:{}: failed to read per-origin cafile for {origin}",
            cafile.source, cafile.line
        );
        let (bytes, _, reservation) = material_budget.read_material(&resolved, &context)?;
        origin_root_bytes = origin_root_bytes
            .checked_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX))
            .ok_or_else(|| {
                LpmError::Cert(format!("per-origin TLS material overflow for {origin}"))
            })?;
        if !contains_pem_certificate_block_inline(&bytes) {
            return Err(LpmError::Cert(format!(
                "{}:{}: per-origin cafile for {origin} contains no '-----BEGIN CERTIFICATE-----' block",
                cafile.source, cafile.line,
            )));
        }
        all_roots.push(TaggedRoot {
            pem_bytes: Arc::new(bytes),
            source: cafile.source.clone(),
            line: cafile.line,
        });
        source_material_reservations.push(reservation);
    }

    // Resolve identity. Per-origin replaces global; per-origin
    // XOR validation fires here (only fatal when this origin is built).
    // The `LoadedIdentity` carries cert PEM bytes alongside the
    // `reqwest::Identity` so we can fingerprint without re-reading.
    let loaded: Option<crate::tls_identity::LoadedIdentity> = match (
        per_origin.certfile.as_ref(),
        per_origin.keyfile.as_ref(),
    ) {
        (Some(cert), Some(key)) => {
            let key_path = key.resolve();
            let key_context = format!(
                "{}:{}: failed to read keyfile {}",
                key.source,
                key.line,
                key_path.display()
            );
            let (key_bytes, key_metadata, key_reservation) =
                material_budget.read_material(&key_path, &key_context)?;
            source_material_reservations.push(key_reservation);

            let cert_pem = match preloaded_cert_pem {
                Some(cert_pem) => Arc::clone(cert_pem),
                None => {
                    let cert_path = cert.resolve();
                    let cert_context = format!(
                        "{}:{}: failed to read certfile {}",
                        cert.source,
                        cert.line,
                        cert_path.display()
                    );
                    let (cert_bytes, _, cert_reservation) =
                        material_budget.read_material(&cert_path, &cert_context)?;
                    source_material_reservations.push(cert_reservation);
                    Arc::new(cert_bytes)
                }
            };
            let identity_context = format!("per-origin TLS identity for {origin}");
            let (loaded, bundle_reservation) = load_identity_with_material_and_reservation(
                cert,
                cert_pem,
                key,
                key_bytes,
                key_metadata,
                passphrase,
                |bytes| material_budget.reserve_temporary(bytes, &identity_context),
            )?;
            source_material_reservations.push(bundle_reservation);
            Some(loaded)
        }
        (Some(cert), None) => {
            return Err(LpmError::Cert(format!(
                "{}:{}: per-origin certfile is set for {origin} but matching keyfile is missing across all merged layers — both must be set or both absent",
                cert.source, cert.line
            )));
        }
        (None, Some(key)) => {
            return Err(LpmError::Cert(format!(
                "{}:{}: per-origin keyfile is set for {origin} but matching certfile is missing across all merged layers — both must be set or both absent",
                key.source, key.line
            )));
        }
        // No per-origin identity → inherit global (if any).
        (None, None) => global_identity.cloned(),
    };
    let per_origin_identity_bytes = per_origin
        .certfile
        .as_ref()
        .and_then(|_| loaded.as_ref().map(|identity| identity.material_bytes));

    // A single-origin view: combined roots and the global strict_ssl, with
    // no per-origin map, since no further dispatch lives below it.
    Ok(OriginTlsMaterial {
        overrides: TlsOverrides {
            extra_roots: all_roots,
            additive_roots: global.additive_roots.clone(),
            strict_ssl: global.strict_ssl.clone(),
            identity_certfile: None,
            identity_keyfile: None,
            per_origin: HashMap::new(),
        },
        identity: loaded,
        root_bytes: origin_root_bytes,
        identity_bytes: per_origin_identity_bytes,
        reservations: source_material_reservations,
    })
}

impl lpm_http::ReplayableHttpClientProvider for HttpClients {
    type Error = LpmError;

    fn client_for_url(
        &self,
        url: &reqwest::Url,
    ) -> impl std::future::Future<Output = Result<reqwest::Client, Self::Error>> + Send {
        self.for_manual_redirect_url_inner(url.as_str())
    }
}

pub(super) struct PolicyMetadataClientProvider<'a> {
    pub(super) http: &'a HttpClients,
    pub(super) lane: usize,
}

impl lpm_http::ReplayableHttpClientProvider for PolicyMetadataClientProvider<'_> {
    type Error = LpmError;

    fn client_for_url(
        &self,
        url: &reqwest::Url,
    ) -> impl std::future::Future<Output = Result<reqwest::Client, Self::Error>> + Send {
        self.http
            .for_policy_metadata_url_lane(url.as_str(), self.lane)
    }
}

/// Hands out LPM Firewall's connection and retires it once an attempt fails
/// on it.
pub(super) struct FirewallClientProvider<'a> {
    http: &'a HttpClients,
    generation: std::sync::atomic::AtomicU64,
}

impl<'a> FirewallClientProvider<'a> {
    pub(super) fn new(http: &'a HttpClients) -> Self {
        Self {
            http,
            generation: std::sync::atomic::AtomicU64::new(http.firewall_connection.generation()),
        }
    }
}

impl lpm_http::ReplayableHttpClientProvider for FirewallClientProvider<'_> {
    type Error = LpmError;

    async fn client_for_url(&self, url: &reqwest::Url) -> Result<reqwest::Client, Self::Error> {
        let (client, generation) = self.http.for_firewall_url(url.as_str()).await?;
        self.generation
            .store(generation, std::sync::atomic::Ordering::Release);
        Ok(client)
    }
}

impl RetriedClientProvider for FirewallClientProvider<'_> {
    fn attempt_failed(&self) {
        self.http
            .firewall_connection
            .retire(self.generation.load(std::sync::atomic::Ordering::Acquire));
    }
}

/// A client provider the retry loop tells when an attempt failed on its
/// connection: a network error, or a 408 or 5xx answer, retried or not.
pub(super) trait RetriedClientProvider:
    lpm_http::ReplayableHttpClientProvider<Error = LpmError> + Sync
{
    fn attempt_failed(&self) {}
}

impl RetriedClientProvider for HttpClients {}

impl RetriedClientProvider for PolicyMetadataClientProvider<'_> {}

pub(super) struct TransferClientProvider<'a>(pub(super) &'a HttpClients);

impl lpm_http::ReplayableHttpClientProvider for TransferClientProvider<'_> {
    type Error = LpmError;

    fn client_for_url(
        &self,
        url: &reqwest::Url,
    ) -> impl std::future::Future<Output = Result<reqwest::Client, Self::Error>> + Send {
        self.0.for_transfer_url_inner(url.as_str())
    }
}

/// Inline PEM marker check — duplicates the parser-time helper in
/// `npmrc.rs` since that one is private. Kept private here too;
/// the duplication is one byte-search per per-origin cafile build,
/// which is negligible.
fn contains_pem_certificate_block_inline(bytes: &[u8]) -> bool {
    const MARKER: &[u8] = b"-----BEGIN CERTIFICATE-----";
    bytes.windows(MARKER.len()).any(|w| w == MARKER)
}
