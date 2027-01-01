use super::*;

#[derive(Clone, Copy, Eq, PartialEq)]
enum HttpTransportMode {
    Default,
    WorkerMetadataHttp3,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum HttpRedirectMode {
    Automatic,
    Manual,
}

/// The roots a registry client trusts. CAs from `.npmrc`'s `cafile` or `ca`
/// replace the bundled roots, as they do for npm; `NODE_EXTRA_CA_CERTS`
/// extends whichever root set is active.
#[derive(Debug)]
pub(super) enum TrustedRoots {
    Bundled,
    BundledPlus {
        certificates: Vec<reqwest::Certificate>,
        der_roots: Vec<Vec<u8>>,
        preconfigured: std::sync::OnceLock<lpm_http::PreconfiguredTlsConfig>,
    },
    Configured {
        certificates: Vec<reqwest::Certificate>,
        der_roots: Vec<Vec<u8>>,
        preconfigured: std::sync::OnceLock<lpm_http::PreconfiguredTlsConfig>,
    },
}

impl TrustedRoots {
    pub(super) fn extra_cert_count(&self) -> usize {
        match self {
            Self::Bundled => 0,
            Self::BundledPlus { certificates, .. } | Self::Configured { certificates, .. } => {
                certificates.len()
            }
        }
    }

    fn client_builder(&self) -> reqwest::ClientBuilder {
        match self {
            Self::Bundled => lpm_http::client_builder(),
            Self::BundledPlus { certificates, .. } => {
                lpm_http::client_builder_trusting_bundled_plus(certificates.iter().cloned())
            }
            Self::Configured { certificates, .. } => {
                lpm_http::client_builder_trusting_only(certificates.iter().cloned())
            }
        }
    }

    fn preconfigured_client_builder(&self, http1_only: bool) -> reqwest::ClientBuilder {
        match self {
            Self::Bundled => lpm_http::PreconfiguredTlsConfig::bundled()
                .client_builder(lpm_http::DEFAULT_REDIRECT_LIMIT, http1_only),
            Self::BundledPlus {
                der_roots,
                preconfigured,
                ..
            } => preconfigured
                .get_or_init(|| {
                    lpm_http::PreconfiguredTlsConfig::trusting_bundled_plus(
                        der_roots.iter().map(Vec::as_slice),
                    )
                    .expect("DER roots were already validated by rustls in prepare_tls_roots")
                })
                .client_builder(lpm_http::DEFAULT_REDIRECT_LIMIT, http1_only),
            Self::Configured {
                der_roots,
                preconfigured,
                ..
            } => preconfigured
                .get_or_init(|| {
                    lpm_http::PreconfiguredTlsConfig::trusting_only(
                        der_roots.iter().map(Vec::as_slice),
                    )
                    .expect("DER roots were already validated by rustls in prepare_tls_roots")
                })
                .client_builder(lpm_http::DEFAULT_REDIRECT_LIMIT, http1_only),
        }
    }
}

impl RegistryClient {
    /// Return the source label for credentials this client will attach.
    pub fn auth_source_label(&self) -> Result<Option<&'static str>, LpmError> {
        if let Some(session) = &self.session
            && let Some(source) = session.current_source()?
        {
            return Ok(Some(source.label()));
        }
        Ok(self
            .token
            .as_ref()
            .filter(|token| !token.expose_secret().is_empty())
            .map(|_| "configured token"))
    }

    pub fn diagnostic_auth_storage_status(
        &self,
        registry_url: &str,
    ) -> lpm_auth::AuthStorageStatus {
        self.session.as_ref().map_or_else(
            || lpm_auth::auth_storage_status(registry_url),
            |session| session.diagnostic_storage_status(),
        )
    }

    pub(super) fn worker_metadata_http3_enabled_from_env() -> bool {
        Self::worker_metadata_http3_enabled_for_lpm_http(std::env::var("LPM_HTTP").ok().as_deref())
    }

    pub(super) fn worker_metadata_http3_enabled_for_lpm_http(mode: Option<&str>) -> bool {
        if !cfg!(feature = "experimental-http3") {
            return false;
        }
        !matches!(
            mode.filter(|value| !value.is_empty()),
            Some("default" | "h2-worker" | "h1-pool")
        )
    }

    #[cfg(test)]
    pub(super) fn deserialize_cached_metadata(data: &[u8]) -> Option<PackageMetadata> {
        Self::deserialize_cached_metadata_as(data)
    }

    #[cfg(test)]
    pub(super) fn deserialize_cached_metadata_as<T: serde::de::DeserializeOwned>(
        data: &[u8],
    ) -> Option<T> {
        if let Some(rest) = data.strip_prefix(&[super::cache::METADATA_CACHE_JSON_MARKER]) {
            if rest.starts_with(super::cache::ZSTD_FRAME_MAGIC) {
                return super::cache::decode_zstd_msgpack_payload(rest);
            }
            return serde_json::from_slice(rest).ok();
        }
        rmp_serde::from_slice(data)
            .or_else(|_| serde_json::from_slice(data))
            .ok()
    }

    /// Build the underlying `reqwest::Client` with the configured timeout:
    /// connect-phase cap + per-read idle cap, no whole-request wall-clock
    /// timeout.
    ///
    /// Lets tests construct clients with short timeouts against a local
    /// fake server through the production builder.
    #[cfg(test)]
    pub(super) fn build_http_client(
        connect_timeout: Duration,
        read_timeout: Duration,
    ) -> reqwest::Client {
        Self::build_http_client_with_tls(connect_timeout, read_timeout, &TlsOverrides::default())
            .expect("default TLS config never fails to build")
    }

    /// Build the underlying `reqwest::Client` with optional `.npmrc`-derived
    /// TLS overrides applied:
    ///
    /// - `extra_roots` from `cafile=` / `ca=` replace the bundled root
    ///   set, matching npm's configured-CA trust contract.
    /// - `strict_ssl == Some(false)` flips
    ///   [`reqwest::ClientBuilder::tls_danger_accept_invalid_certs(true)`].
    ///   This is process-wide on the resulting client; install.rs gates
    ///   it behind a loud install-start warning so a typo can't
    ///   silently turn off verification.
    ///
    /// Any PEM that fails [`reqwest::Certificate::from_pem`] (despite
    /// passing the parse-time marker check) surfaces as
    /// `LpmError::Cert(...)` with the contributing source/line so the
    /// user can find the offending `.npmrc` line.
    #[cfg(test)]
    pub(super) fn build_http_client_with_tls(
        connect_timeout: Duration,
        read_timeout: Duration,
        tls: &TlsOverrides,
    ) -> Result<reqwest::Client, LpmError> {
        // Resolve the global identity inline so call sites that don't
        // thread per-origin TLS still pick up `certfile=`/`keyfile=` from
        // `~/.npmrc` correctly. The XOR contract is enforced at
        // `NpmrcConfig::finalize`, so by the time we get here, either both
        // are present or neither.
        let global_identity = match (
            tls.identity_certfile.as_ref(),
            tls.identity_keyfile.as_ref(),
        ) {
            (Some(cert), Some(key)) => {
                let pp = EnvThenTtyPassphrase::new();
                Some(load_identity(cert, key, &pp)?.identity)
            }
            _ => None,
        };
        Self::build_http_client_with_tls_and_identity(
            connect_timeout,
            read_timeout,
            tls,
            global_identity,
        )
    }

    /// Variant of `build_http_client_with_tls` that takes a pre-resolved
    /// [`reqwest::Identity`].
    ///
    /// Used by the per-origin client builder (`build_per_origin_http_client`)
    /// which resolves the effective identity for each origin (per-origin
    /// overrides global) before calling here. The wrapping
    /// `build_http_client_with_tls` handles the global-identity case
    /// inline so prior call sites continue to work.
    #[cfg(test)]
    pub(super) fn build_http_client_with_tls_and_identity(
        connect_timeout: Duration,
        read_timeout: Duration,
        tls: &TlsOverrides,
        identity: Option<reqwest::Identity>,
    ) -> Result<reqwest::Client, LpmError> {
        Self::build_http_client_with_tls_identity_and_transport(
            connect_timeout,
            read_timeout,
            tls,
            identity,
            HttpTransportMode::Default,
            HttpRedirectMode::Automatic,
        )
    }

    pub(super) fn build_http_client_set_with_tls_and_identity(
        connect_timeout: Duration,
        read_timeout: Duration,
        tls: &TlsOverrides,
        identity: Option<reqwest::Identity>,
    ) -> Result<super::state::LazyTlsClientSet, LpmError> {
        let roots = Self::prepare_tls_roots(tls)?;
        let strict_ssl_false = matches!(tls.strict_ssl.as_ref(), Some(t) if !t.value);
        let has_extra_roots = !tls.extra_roots.is_empty() || !tls.additive_roots.is_empty();
        let set = super::state::LazyTlsClientSet {
            connect_timeout,
            read_timeout,
            roots,
            strict_ssl_false,
            has_extra_roots,
            identity,
            client: std::sync::OnceLock::new(),
            policy_metadata_lanes: std::sync::OnceLock::new(),
            request_lanes: std::sync::OnceLock::new(),
            transfer_client: std::sync::OnceLock::new(),
            firewall_client: super::http::FirewallClientSlot::default(),
        };
        if set.identity.is_some() {
            // Validate client identity credentials eagerly by building the first
            // request lane once (1 client instead of 14), so invalid cert/key pairs
            // fail at configuration time while leaving every other pool lazy.
            let first_lane = Self::build_prepared_tls_pool_client(
                &set,
                super::http::ClientPool::ManualRedirect(0),
            )?;
            let count = super::http::request_lane_count(std::env::var("LPM_HTTP").ok().as_deref());
            let lanes: Arc<[std::sync::OnceLock<reqwest::Client>]> = (0..count)
                .map(|_| std::sync::OnceLock::new())
                .collect::<Vec<_>>()
                .into();
            let _ = lanes[0].set(first_lane);
            let _ = set.request_lanes.set(lanes);
        }
        Ok(set)
    }

    pub(super) fn build_prepared_tls_pool_client(
        set: &super::state::LazyTlsClientSet,
        pool: super::http::ClientPool,
    ) -> Result<reqwest::Client, LpmError> {
        let (read_timeout, redirect, large_h2_window) = match pool {
            super::http::ClientPool::General => {
                (Some(set.read_timeout), HttpRedirectMode::Automatic, false)
            }
            super::http::ClientPool::PolicyMetadata(_)
            | super::http::ClientPool::ManualRedirect(_) => {
                (Some(set.read_timeout), HttpRedirectMode::Manual, true)
            }
            super::http::ClientPool::Firewall(_) => {
                (Some(set.read_timeout), HttpRedirectMode::Manual, false)
            }
            super::http::ClientPool::Transfer => (None, HttpRedirectMode::Manual, true),
        };
        Self::build_http_client_with_prepared_tls_identity_and_transport(
            set.connect_timeout,
            read_timeout,
            set.strict_ssl_false,
            set.has_extra_roots,
            &set.roots,
            set.identity.clone(),
            HttpTransportMode::Default,
            redirect,
            large_h2_window,
        )
    }

    /// A client builder that trusts `tls`'s roots, keeps its `strict-ssl`
    /// setting and presents `identity`, with same-origin redirect isolation
    /// when a client certificate or custom CA trust roots are attached.
    pub(super) fn tls_client_builder(
        tls: &TlsOverrides,
        identity: Option<reqwest::Identity>,
    ) -> Result<reqwest::ClientBuilder, LpmError> {
        let roots = Self::prepare_tls_roots(tls)?;
        let mut builder = roots.client_builder();
        if identity.is_some() || !tls.extra_roots.is_empty() || !tls.additive_roots.is_empty() {
            builder = builder.redirect(lpm_http::same_origin_redirect_policy());
        }
        Ok(Self::apply_tls_settings_parts(
            builder,
            matches!(tls.strict_ssl.as_ref(), Some(t) if !t.value),
            identity,
        ))
    }

    fn apply_tls_settings_parts(
        mut builder: reqwest::ClientBuilder,
        strict_ssl_false: bool,
        identity: Option<reqwest::Identity>,
    ) -> reqwest::ClientBuilder {
        if strict_ssl_false {
            builder = builder.tls_danger_accept_invalid_certs(true);
        }
        if let Some(identity) = identity {
            builder = builder.identity(identity);
        }
        builder
    }

    fn prepare_tls_roots(tls: &TlsOverrides) -> Result<TrustedRoots, LpmError> {
        let mut extra_certificates = Vec::with_capacity(tls.extra_roots.len());
        let mut extra_ders = Vec::with_capacity(tls.extra_roots.len());
        for root in &tls.extra_roots {
            let ders = validate_pem_root(root.pem_bytes.as_ref(), &root.source, root.line)?;
            lpm_http::validate_der_root_certificates(ders.iter().map(Vec::as_slice)).map_err(
                |error| {
                    LpmError::Cert(format!(
                        "npmrc cafile/ca at {}:{}: failed to parse PEM: {error}",
                        root.source, root.line
                    ))
                },
            )?;
            for der in ders {
                let certificate = reqwest::Certificate::from_der(&der).map_err(|error| {
                    LpmError::Cert(format!(
                        "npmrc cafile/ca at {}:{}: failed to parse PEM: {error}",
                        root.source, root.line
                    ))
                })?;
                extra_certificates.push(certificate);
                extra_ders.push(der);
            }
        }
        let mut additive_certificates = Vec::with_capacity(tls.additive_roots.len());
        let mut additive_ders = Vec::with_capacity(tls.additive_roots.len());
        for root in &tls.additive_roots {
            let prefix = if root.source.starts_with("NODE_EXTRA_CA_CERTS") {
                root.source.clone()
            } else {
                format!("NODE_EXTRA_CA_CERTS ({})", root.source)
            };
            let ders =
                crate::npmrc::validate_pem_root_with_prefix(root.pem_bytes.as_ref(), &prefix)?;
            lpm_http::validate_der_root_certificates(ders.iter().map(Vec::as_slice)).map_err(
                |error| LpmError::Cert(format!("{prefix}: failed to parse PEM: {error}")),
            )?;
            for der in ders {
                let certificate = reqwest::Certificate::from_der(&der).map_err(|error| {
                    LpmError::Cert(format!("{prefix}: failed to parse PEM: {error}"))
                })?;
                additive_certificates.push(certificate);
                additive_ders.push(der);
            }
        }
        if extra_certificates.is_empty() && additive_certificates.is_empty() {
            Ok(TrustedRoots::Bundled)
        } else if extra_certificates.is_empty() {
            Ok(TrustedRoots::BundledPlus {
                certificates: additive_certificates,
                der_roots: additive_ders,
                preconfigured: std::sync::OnceLock::new(),
            })
        } else {
            extra_certificates.extend(additive_certificates);
            extra_ders.extend(additive_ders);
            Ok(TrustedRoots::Configured {
                certificates: extra_certificates,
                der_roots: extra_ders,
                preconfigured: std::sync::OnceLock::new(),
            })
        }
    }

    #[cfg(any(test, feature = "experimental-http3"))]
    fn build_http_client_with_tls_identity_and_transport(
        connect_timeout: Duration,
        read_timeout: Duration,
        tls: &TlsOverrides,
        identity: Option<reqwest::Identity>,
        transport: HttpTransportMode,
        redirect: HttpRedirectMode,
    ) -> Result<reqwest::Client, LpmError> {
        let roots = Self::prepare_tls_roots(tls)?;
        Self::build_http_client_with_prepared_tls_identity_and_transport(
            connect_timeout,
            Some(read_timeout),
            matches!(tls.strict_ssl.as_ref(), Some(t) if !t.value),
            !tls.extra_roots.is_empty() || !tls.additive_roots.is_empty(),
            &roots,
            identity,
            transport,
            redirect,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_http_client_with_prepared_tls_identity_and_transport(
        connect_timeout: Duration,
        read_timeout: Option<Duration>,
        strict_ssl_false: bool,
        has_extra_roots: bool,
        roots: &TrustedRoots,
        identity: Option<reqwest::Identity>,
        transport: HttpTransportMode,
        redirect: HttpRedirectMode,
        large_h2_window: bool,
    ) -> Result<reqwest::Client, LpmError> {
        let is_h1_pool = transport == HttpTransportMode::Default
            && std::env::var("LPM_HTTP").as_deref() == Ok("h1-pool");
        let use_preconfigured_tls = !strict_ssl_false
            && identity.is_none()
            && transport != HttpTransportMode::WorkerMetadataHttp3;
        let mut b = if use_preconfigured_tls {
            roots.preconfigured_client_builder(is_h1_pool)
        } else {
            roots.client_builder()
        }
        .connect_timeout(connect_timeout)
        .user_agent(format!("lpm-rs/{}", env!("CARGO_PKG_VERSION")));
        if let Some(read_timeout) = read_timeout {
            b = b.read_timeout(read_timeout);
        }
        if redirect == HttpRedirectMode::Manual {
            b = b.redirect(reqwest::redirect::Policy::none());
        } else if identity.is_some() || has_extra_roots {
            // Per-origin client certificates and custom CA trust roots must
            // never be presented to a different origin across an automatic redirect.
            b = b.redirect(lpm_http::same_origin_redirect_policy());
        }
        if transport == HttpTransportMode::WorkerMetadataHttp3 {
            b = Self::apply_http3_prior_knowledge(b);
        } else if is_h1_pool {
            // Opt-in for network-regime debugging; cold installs measured
            // slower than HTTP/2 on low-latency links.
            b = b
                .http1_only()
                .pool_max_idle_per_host(64)
                .pool_idle_timeout(Duration::from_secs(120))
                .tcp_keepalive(Duration::from_secs(60))
                .tcp_nodelay(true);
        } else if large_h2_window {
            // Hyper's adaptive_window(true) resets initial windows to 64 KiB,
            // stalling large full packuments and tarballs across extra RTTs;
            // wide static windows plus 64 KiB frames cut DATA-frame overhead 4x
            // and let multi-MiB transfers stream at full rate immediately.
            b = b
                .http2_initial_stream_window_size(1024 * 1024)
                .http2_initial_connection_window_size(8 * 1024 * 1024)
                .http2_max_frame_size(Some(64 * 1024));
        }
        if !use_preconfigured_tls {
            b = Self::apply_tls_settings_parts(b, strict_ssl_false, identity);
        }
        b.build().map_err(|e| {
            let chain: Vec<String> =
                std::iter::successors(Some(&e as &dyn std::error::Error), |err| err.source())
                    .map(|err| err.to_string())
                    .collect();
            LpmError::Cert(format!("HTTP client build failed: {}", chain.join(" <- ")))
        })
    }

    #[cfg(feature = "experimental-http3")]
    fn apply_http3_prior_knowledge(b: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
        b.http3_prior_knowledge()
    }

    #[cfg(not(feature = "experimental-http3"))]
    fn apply_http3_prior_knowledge(b: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
        b
    }

    #[cfg(feature = "experimental-http3")]
    pub(super) fn build_worker_metadata_http3_client_with_tls(
        tls: &TlsOverrides,
    ) -> Result<reqwest::Client, LpmError> {
        let global_identity = match (
            tls.identity_certfile.as_ref(),
            tls.identity_keyfile.as_ref(),
        ) {
            (Some(cert), Some(key)) => {
                let pp = EnvThenTtyPassphrase::new();
                Some(load_identity(cert, key, &pp)?.identity)
            }
            _ => None,
        };
        Self::build_http_client_with_tls_identity_and_transport(
            CONNECT_TIMEOUT,
            READ_TIMEOUT,
            tls,
            global_identity,
            HttpTransportMode::WorkerMetadataHttp3,
            HttpRedirectMode::Automatic,
        )
    }

    pub(super) fn warn_env_proxy_if_set() {
        for var in [
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
            "ALL_PROXY",
        ] {
            if let Ok(val) = std::env::var(var)
                && !val.trim().is_empty()
            {
                tracing::warn!(
                    env_var = var,
                    proxy = %safe_url_for_diagnostic(&val),
                    "registry HTTP client will route through proxy from env; \
                     confirm this is expected (the LPM bearer goes via this proxy)",
                );
                break;
            }
        }
    }

    pub(super) fn build_default_pool_client(pool: super::http::ClientPool) -> reqwest::Client {
        let (read_timeout, redirect, large_h2_window) = match pool {
            super::http::ClientPool::General => {
                (Some(READ_TIMEOUT), HttpRedirectMode::Automatic, false)
            }
            super::http::ClientPool::PolicyMetadata(_)
            | super::http::ClientPool::ManualRedirect(_) => {
                (Some(READ_TIMEOUT), HttpRedirectMode::Manual, true)
            }
            super::http::ClientPool::Firewall(_) => {
                (Some(READ_TIMEOUT), HttpRedirectMode::Manual, false)
            }
            super::http::ClientPool::Transfer => (None, HttpRedirectMode::Manual, true),
        };
        Self::build_http_client_with_prepared_tls_identity_and_transport(
            CONNECT_TIMEOUT,
            read_timeout,
            false,
            false,
            &TrustedRoots::Bundled,
            None,
            HttpTransportMode::Default,
            redirect,
            large_h2_window,
        )
        .expect("default TLS config never fails to build")
    }

    /// Create a new registry client with default settings.
    pub fn new() -> Self {
        let http = HttpClients::with_default_built_on_first_use();

        // Defer creating ~/.lpm/cache/metadata/ until the first disk cache write
        // so read-only / local commands never pay mkdir+chmod syscalls at startup.
        let cache_dir = LpmRoot::from_env().ok().map(|root| root.cache_metadata());
        let base_url_parsed = reqwest::Url::parse(DEFAULT_REGISTRY_URL).ok();
        let base_url_origin = base_url_parsed
            .as_ref()
            .map(|u| u.origin().ascii_serialization())
            .unwrap_or_default();
        let npm_registry_url_parsed = reqwest::Url::parse(NPM_REGISTRY_URL).ok();
        let npm_registry_url_origin = npm_registry_url_parsed
            .as_ref()
            .map(|u| u.origin().ascii_serialization())
            .unwrap_or_default();

        RegistryClient {
            http,
            base_url: DEFAULT_REGISTRY_URL.to_string(),
            base_url_parsed,
            npm_registry_url: NPM_REGISTRY_URL.to_string(),
            npm_registry_url_parsed,
            npm_transport_url: None,
            token: None,
            cache_dir,
            pending_cache_writes: Arc::new(super::state::PendingCacheWrites::default()),
            pending_cache_write_bytes: Arc::new(tokio::sync::Semaphore::new(
                super::cache::MAX_PENDING_METADATA_CACHE_BYTES,
            )),
            metadata_cache_mutations: Arc::new(std::sync::Mutex::new(
                super::state::WeakEntryMap::new(),
            )),
            history_cache: Arc::new(super::history_cache::HistoryCache::default()),
            selective_raw_bodies: Arc::new(std::sync::Mutex::new(
                super::state::SelectiveRawBodyCache::default(),
            )),
            metadata_memory_cache: None,
            release_time_memory_cache: None,
            metadata_route_overrides: None,
            metadata_command_cache_policies: None,
            synchronous_cache_writes: false,
            allow_insecure: false,
            session: None,
            package_read_recovery: Arc::new(tokio::sync::Mutex::new(false)),
            ci_read: None,
            registry_signing_keys_cache: Arc::new(std::sync::RwLock::new(HashMap::new())),
            base_url_origin,
            npm_registry_url_origin,
            worker_metadata_http3_enabled: Self::worker_metadata_http3_enabled_from_env(),
            worker_metadata_http3_client: Arc::new(tokio::sync::Mutex::new(None)),
            prefer_offline_max_staleness: None,
            force_revalidate_metadata: false,
            npm_install_auth_fallback: Arc::new(super::state::NpmInstallAuthFallback::default()),
            npm_fallback_by_posture: Arc::new(std::sync::Mutex::new(Vec::new())),
            allow_npm_install_fallback: true,
        }
    }

    /// Get the current base URL.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Configured metadata cache directory, if on-disk caching is enabled.
    pub fn cache_dir(&self) -> Option<&std::path::Path> {
        self.cache_dir.as_deref()
    }

    /// Return whether this client can attach or recover a bearer of its own
    /// for `posture`. A read token the CI job's OIDC identity was exchanged
    /// for isn't one: callers that keep state per principal, such as the npm
    /// firewall's verdict cache, treat that token as short-lived.
    pub fn has_bearer_for_posture(&self, posture: AuthPosture) -> Result<bool, LpmError> {
        if !posture.attaches_bearer() {
            return Ok(false);
        }
        if let Some(session) = &self.session {
            if session.has_token()? {
                return Ok(true);
            }
            if session
                .current_source()?
                .is_some_and(|source| source.refresh_policy() == RefreshPolicy::IfRefreshable)
            {
                return Ok(true);
            }
        }
        Ok(self
            .token
            .as_ref()
            .is_some_and(|secret| !secret.expose_secret().is_empty()))
    }

    /// Get the configured direct-npm registry URL (default
    /// `https://registry.npmjs.org`). Exposed so install/add can pass it
    /// to [`crate::route::RouteTable::effective_registry_origins`] when
    /// computing the request-aware eager set.
    pub fn npm_registry_url(&self) -> &str {
        &self.npm_registry_url
    }

    /// Render a one-line install-start summary of TLS overrides actually
    /// applied this invocation. Delegates to
    /// [`HttpClients::render_effective_tls_summary`]; see that method's
    /// doc for the effective-only rationale.
    pub fn render_effective_tls_summary(&self) -> Option<String> {
        self.http.render_effective_tls_summary()
    }

    /// Read access to the underlying [`HttpClients`] bundle. Exposed
    /// primarily for integration tests that need pointer-identity
    /// assertions on the dispatch path (`for_url_no_build`'s borrow).
    /// Production code should use the higher-level request methods on
    /// [`RegistryClient`]; this accessor is intentionally read-only.
    pub fn http(&self) -> &HttpClients {
        &self.http
    }

    /// Returns true if the URL's origin matches one of the origins this
    /// client is configured to talk to (the LPM `base_url` or the npm
    /// `npm_registry_url`). Used by [`evaluate_cached_url`] as the origin
    /// gate on lockfile-stored tarball URLs: a rebased URL from an older
    /// `LPM_REGISTRY_URL` mismatches and falls through to on-demand lookup
    /// against the current mirror.
    ///
    /// Opaque origins (`file://`, `data:`, etc.) never match because
    /// `base_url` / `npm_registry_url` are always tuple origins
    /// (https or http(localhost)). Malformed URLs return `false`.
    pub fn is_configured_origin(&self, url: &str) -> bool {
        let Ok(parsed) = reqwest::Url::parse(url) else {
            return false;
        };
        self.is_configured_origin_parsed(&parsed)
    }

    pub(crate) fn is_configured_origin_parsed(&self, parsed: &reqwest::Url) -> bool {
        self.base_url_parsed
            .as_ref()
            .is_some_and(|base| same_tuple_origin(parsed, base))
            || self
                .npm_registry_url_parsed
                .as_ref()
                .is_some_and(|npm| same_tuple_origin(parsed, npm))
    }

    pub(super) fn is_base_url_scope_parsed(&self, candidate: &reqwest::Url) -> bool {
        let Some(base) = self.base_url_parsed.as_ref() else {
            return false;
        };
        lpm_common::url_matches_base_scope(candidate, base)
    }

    pub(super) fn is_base_url_scope(&self, url: &str) -> bool {
        let Ok(candidate) = reqwest::Url::parse(url) else {
            return false;
        };
        self.is_base_url_scope_parsed(&candidate)
    }

    /// Set the registry base URL.
    ///
    /// Stores the URL for later validation. Non-localhost HTTP URLs are rejected
    /// at request time unless `--insecure` is set via [`with_insecure`].
    pub fn with_base_url(mut self, url: impl Into<String>) -> Self {
        self.base_url = url.into();
        self.base_url_parsed = reqwest::Url::parse(&self.base_url).ok();
        self.base_url_origin = self
            .base_url_parsed
            .as_ref()
            .map(|u| u.origin().ascii_serialization())
            .unwrap_or_default();
        self
    }

    /// Override the npm registry URL (default: `https://registry.npmjs.org`).
    ///
    /// Used by cross-crate tests to point a mocked registry at the walker
    /// via `UpstreamRoute::NpmDirect` without round-tripping the real
    /// npmjs.
    pub fn with_npm_registry_url(mut self, url: impl Into<String>) -> Self {
        self.npm_registry_url = url.into();
        self.npm_registry_url_parsed = reqwest::Url::parse(&self.npm_registry_url).ok();
        self.npm_registry_url_origin = self
            .npm_registry_url_parsed
            .as_ref()
            .map(|u| u.origin().ascii_serialization())
            .unwrap_or_default();
        let preserved_npmrc = self
            .npm_install_auth_fallback
            .npmrc_config
            .read()
            .ok()
            .and_then(|guard| guard.clone());
        self.npm_install_auth_fallback = Arc::new(super::state::NpmInstallAuthFallback::default());
        self.npm_fallback_by_posture = Arc::new(std::sync::Mutex::new(Vec::new()));
        if let Some(npmrc) = preserved_npmrc {
            if let Ok(mut guard) = self.npm_install_auth_fallback.npmrc_config.write() {
                *guard = Some(Arc::clone(&npmrc));
            }
            if let Ok(mut cache) = self.npm_fallback_by_posture.lock() {
                cache.push((npmrc, Arc::clone(&self.npm_install_auth_fallback)));
            }
        }
        self
    }

    /// Serve requests addressed to the npm registry from `url`.
    ///
    /// Unlike [`Self::with_npm_registry_url`], the npm registry keeps its
    /// identity: lockfile sources, routing and cache keys still name it, and
    /// only the connection goes to `url`.
    pub fn with_npm_transport_url(mut self, url: impl Into<String>) -> Self {
        self.npm_transport_url = Some(url.into());
        self
    }

    /// Override the on-disk metadata cache directory.
    ///
    /// The default is `~/.lpm/cache/metadata/`, which is shared across
    /// every `RegistryClient` instance in the process (and all
    /// processes, since it's file-system-persistent). That sharing
    /// causes test cross-contamination: one walker test's metadata
    /// writes bleed into later tests that use the same package names.
    /// Tests should call this with a unique tempdir per test to
    /// isolate.
    ///
    /// Pass `None` to disable disk caching entirely (all reads miss,
    /// all writes are no-ops).
    pub fn with_cache_dir(mut self, dir: Option<std::path::PathBuf>) -> Self {
        if let Some(path) = dir.as_deref()
            && let Err(error) = super::cache::ensure_private_metadata_cache_dir(path)
        {
            tracing::warn!("failed to secure metadata cache directory: {error}");
        }
        self.history_cache = Arc::new(super::history_cache::HistoryCache::default());
        self.selective_raw_bodies = Arc::new(std::sync::Mutex::new(
            super::state::SelectiveRawBodyCache::default(),
        ));
        let preserved_npmrc = self
            .npm_install_auth_fallback
            .npmrc_config
            .read()
            .ok()
            .and_then(|guard| guard.clone());
        self.npm_install_auth_fallback = Arc::new(super::state::NpmInstallAuthFallback::default());
        self.npm_fallback_by_posture = Arc::new(std::sync::Mutex::new(Vec::new()));
        if let Some(npmrc) = preserved_npmrc {
            if let Ok(mut guard) = self.npm_install_auth_fallback.npmrc_config.write() {
                *guard = Some(Arc::clone(&npmrc));
            }
            if let Ok(mut cache) = self.npm_fallback_by_posture.lock() {
                cache.push((npmrc, Arc::clone(&self.npm_install_auth_fallback)));
            }
        }
        self.cache_dir = dir;
        self
    }

    /// Allow insecure HTTP connections to non-localhost registries.
    /// Required when using `--insecure` CLI flag.
    pub fn with_insecure(mut self, allow: bool) -> Self {
        self.allow_insecure = allow;
        self
    }

    /// A client builder for requests to `url` with this client's `.npmrc`
    /// TLS settings for `url`'s origin, for a request that needs its own
    /// redirect policy or timeouts. See [`HttpClients::tls_client_builder_for`].
    pub fn tls_client_builder_for<'fut>(
        &'fut self,
        url: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<reqwest::ClientBuilder, LpmError>> {
        Box::pin(async move { self.http.tls_client_builder_for(url).await })
    }

    /// Apply `.npmrc`-derived TLS overrides to this client.
    ///
    /// Rebuilds the inner default `reqwest::Client` with `cafile`/`ca`
    /// extra roots attached, `strict-ssl=false` honored, and global
    /// `certfile`/`keyfile` mTLS identity attached.
    ///
    /// Builds only the DEFAULT client. To also pre-build per-origin clients
    /// for the origins this invocation provably reaches, use
    /// [`Self::with_tls_overrides_for`] (the route-table-aware variant)
    /// instead. `with_tls_overrides` remains for callers that don't need
    /// per-origin pre-building.
    ///
    /// Fast path: with `TlsOverrides::default()` (no `.npmrc`, or one
    /// that says nothing about TLS), this returns `self` unchanged.
    ///
    /// **Orthogonal to `--insecure`.** That flag widens scheme acceptance
    /// (HTTP non-localhost); this widens cert verification.
    pub fn with_tls_overrides(self, tls: &TlsOverrides) -> Result<Self, LpmError> {
        // Empty effective set → no eager per-origin clients. Δ1 default.
        self.with_tls_overrides_for(tls, &[])
    }

    /// Attach the command's effective `.npmrc` config so scoped npm fallback
    /// auth checks `NPM_TOKEN` host bindings against the command's actual
    /// project directory rather than falling back to process CWD.
    ///
    /// Detaches into a fresh fallback state whenever the config changes so
    /// sibling workspace clones never overwrite one another's `.npmrc` rules
    /// or reuse a `OnceCell` credential resolved under a different config.
    pub fn with_npmrc_config(mut self, npmrc: Arc<crate::npmrc::NpmrcConfig>) -> Self {
        let already_same = self
            .npm_install_auth_fallback
            .npmrc_config
            .read()
            .ok()
            .is_some_and(|guard| {
                guard.as_ref().is_some_and(|existing| {
                    Arc::ptr_eq(existing, &npmrc)
                        || existing.has_same_npm_token_host_binding_posture(&npmrc)
                })
            });
        if already_same {
            return self;
        }
        let mut posture_cache = self
            .npm_fallback_by_posture
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((_, shared)) = posture_cache.iter().find(|(cfg, _)| {
            Arc::ptr_eq(cfg, &npmrc) || cfg.has_same_npm_token_host_binding_posture(&npmrc)
        }) {
            let shared = Arc::clone(shared);
            drop(posture_cache);
            self.npm_install_auth_fallback = shared;
            return self;
        }
        let fresh = crate::client::state::NpmInstallAuthFallback::default();
        if let Ok(mut guard) = fresh.npmrc_config.write() {
            *guard = Some(Arc::clone(&npmrc));
        }
        #[cfg(test)]
        {
            if let Ok(existing_override) = self.npm_install_auth_fallback.test_override.lock()
                && let Ok(mut next_override) = fresh.test_override.lock()
            {
                *next_override = existing_override.clone();
            }
            fresh.allow_test_loopback.store(
                self.npm_install_auth_fallback
                    .allow_test_loopback
                    .load(std::sync::atomic::Ordering::Relaxed),
                std::sync::atomic::Ordering::Relaxed,
            );
        }
        let fresh = Arc::new(fresh);
        posture_cache.push((npmrc, Arc::clone(&fresh)));
        drop(posture_cache);
        self.npm_install_auth_fallback = fresh;
        self
    }

    /// Apply `.npmrc`-derived TLS overrides AND eagerly build per-origin
    /// clients for the supplied set of origins.
    ///
    /// `eager_origins` is the request-aware effective-origin set computed
    /// from the top-level package request + the route table. Origins not
    /// in the set, but with per-origin TLS configured, build lazily on
    /// first use via [`HttpClients::for_url`].
    ///
    /// **Eager-build failure semantics.** If any of the supplied origins
    /// has per-origin TLS configured AND its identity load (encrypted
    /// PKCS#8 decryption, file IO, etc.) fails, this method returns
    /// `Err(LpmError::Cert(...))` with the cited source/line. Origins NOT
    /// in `eager_origins` (transitive scopes, tarball CDNs) are not touched
    /// here — half-configured per-origin TLS for unreached origins does not
    /// abort the install.
    pub fn with_tls_overrides_for(
        mut self,
        tls: &TlsOverrides,
        eager_origins: &[OriginKey],
    ) -> Result<Self, LpmError> {
        if !tls_settings_apply(tls) {
            return Ok(self);
        }
        // Reuse the existing passphrase provider so its inner cache
        // (built up across previous calls) survives into the new
        // HttpClients. First-build path falls back to a fresh provider.
        let passphrase = Arc::clone(&self.http.passphrase);

        let additive_only_roots = tls.extra_roots.is_empty() && !tls.additive_roots.is_empty();
        let tls_material_label = if additive_only_roots {
            "NODE_EXTRA_CA_CERTS"
        } else {
            "npmrc TLS material"
        };
        let global_root_bytes = tls
            .extra_roots
            .iter()
            .chain(tls.additive_roots.iter())
            .try_fold(0_u64, |total, root| {
                total.checked_add(u64::try_from(root.pem_bytes.len()).unwrap_or(u64::MAX))
            });
        let global_root_bytes = global_root_bytes
            .ok_or_else(|| LpmError::Cert(format!("global {tls_material_label} size overflow")))?;
        let tls_material_budget = Arc::new(
            TlsMaterialBudget::new_with_retained_source(global_root_bytes, global_root_bytes)
                .map_err(|error| match error {
                    LpmError::Cert(msg) if additive_only_roots => {
                        LpmError::Cert(msg.replace("npmrc TLS material", "NODE_EXTRA_CA_CERTS"))
                    }
                    other => other,
                })?,
        );

        let global_loaded = match (
            tls.identity_certfile.as_ref(),
            tls.identity_keyfile.as_ref(),
        ) {
            (Some(cert), Some(key)) => {
                let cert_path = cert.resolve();
                let cert_context = format!(
                    "{}:{}: failed to read certfile {}",
                    cert.source,
                    cert.line,
                    cert_path.display()
                );
                let (cert_bytes, _, cert_reservation) =
                    tls_material_budget.read_material(&cert_path, &cert_context)?;
                let key_path = key.resolve();
                let key_context = format!(
                    "{}:{}: failed to read keyfile {}",
                    key.source,
                    key.line,
                    key_path.display()
                );
                let (key_bytes, key_metadata, key_reservation) =
                    tls_material_budget.read_material(&key_path, &key_context)?;
                let identity_context = "global npmrc TLS identity";
                let (loaded, bundle_reservation) = load_identity_with_material_and_reservation(
                    cert,
                    Arc::new(cert_bytes),
                    key,
                    key_bytes,
                    key_metadata,
                    passphrase.as_ref(),
                    |bytes| tls_material_budget.reserve_temporary(bytes, identity_context),
                )?;
                drop(key_reservation);
                let additional_identity_bytes =
                    loaded.material_bytes.checked_mul(2).ok_or_else(|| {
                        LpmError::Cert("global npmrc TLS identity size overflow".to_string())
                    })?;
                tls_material_budget.reserve(additional_identity_bytes, identity_context)?;
                tls_material_budget.set_global_identity_bytes(loaded.material_bytes)?;
                bundle_reservation.commit();
                cert_reservation.commit();
                Some(Arc::new(loaded))
            }
            _ => None,
        };
        let default_identity_fp = global_loaded
            .as_ref()
            .map(|l| cert_pem_fingerprint(&l.cert_pem));
        let default_identity = global_loaded.as_ref().map(|l| l.identity.clone());
        let default_cached = CachedClient::from_lazy(
            Self::build_http_client_set_with_tls_and_identity(
                CONNECT_TIMEOUT,
                READ_TIMEOUT,
                tls,
                default_identity,
            )?,
            default_identity_fp,
        );
        let eager_tls_origin_count = eager_origins
            .iter()
            .filter(|origin| {
                tls.per_origin
                    .get(*origin)
                    .is_some_and(|overrides| !overrides.is_empty())
            })
            .collect::<std::collections::HashSet<_>>()
            .len();
        if eager_tls_origin_count > MAX_NPMRC_TLS_CLIENT_SETS {
            return Err(LpmError::Cert(format!(
                "npmrc requests {eager_tls_origin_count} eager per-origin TLS client sets; the limit is {MAX_NPMRC_TLS_CLIENT_SETS}"
            )));
        }
        // Eager per-origin builds — only for origins in the supplied set
        // that ALSO have per-origin TLS configured.
        let mut eager_map = HashMap::new();
        for origin in eager_origins {
            let per_origin_tls = tls.per_origin.get(origin);
            let Some(per_origin_tls) = per_origin_tls else {
                continue;
            };
            let cached = build_per_origin_http_client(
                tls,
                per_origin_tls,
                origin,
                passphrase.as_ref(),
                global_loaded.as_deref(),
                None,
                tls_material_budget.as_ref(),
            )?;
            eager_map.insert(origin.clone(), cached);
        }
        let mut per_origin_identity_certs = HashMap::with_capacity(tls.per_origin.len());
        for (origin, per_origin) in &tls.per_origin {
            if let Some(certfile) = per_origin.certfile.as_ref() {
                per_origin_identity_certs.insert(
                    origin.clone(),
                    LazyIdentityCert {
                        certfile: certfile.clone(),
                        material: std::sync::OnceLock::new(),
                    },
                );
            }
        }
        let lazy = tls
            .per_origin
            .keys()
            .filter(|origin| !eager_map.contains_key(*origin))
            .map(|origin| (origin.clone(), tokio::sync::OnceCell::new()))
            .collect();
        let built_client_sets = std::sync::atomic::AtomicUsize::new(eager_map.len());
        let http = Arc::new(HttpClients {
            default: DefaultClient::built(default_cached),
            eager: eager_map,
            lazy,
            built_client_sets,
            tls_overrides: Arc::new(tls.clone()),
            passphrase,
            global_identity: global_loaded,
            tls_material_budget,
            per_origin_identity_certs,
            next_request_lane: std::sync::atomic::AtomicUsize::new(0),
            next_policy_metadata_lane: std::sync::atomic::AtomicUsize::new(0),
            firewall_connection: super::http::FirewallConnection::default(),
        });
        self.history_cache = Arc::new(super::history_cache::HistoryCache::default());
        self.selective_raw_bodies = Arc::new(std::sync::Mutex::new(
            super::state::SelectiveRawBodyCache::default(),
        ));
        self.http = http;
        self.worker_metadata_http3_client = Arc::new(tokio::sync::Mutex::new(None));
        self.share_tls_settings_with_session();
        Ok(self)
    }

    /// A silent refresh goes to the same registry and needs the same trust
    /// and client certificate as the requests it refreshes for, however the
    /// client and its session were put together.
    fn share_tls_settings_with_session(&self) {
        if let Some(session) = &self.session
            && tls_settings_apply(&self.http.tls_overrides)
        {
            session.use_refresh_client_source(
                Arc::clone(&self.http) as Arc<dyn lpm_auth::RefreshClientSource>
            );
        }
    }

    /// Whether `--insecure` is enabled on this client.
    ///
    /// Exposed so free functions composing URL-safety gates
    /// (e.g. [`evaluate_cached_url`]) can honor the same carve-out the
    /// method-based guards on `download_tarball*` apply. Visibility-
    /// only accessor; the field itself stays private.
    pub fn allow_insecure(&self) -> bool {
        self.allow_insecure
    }

    /// Validate the base URL scheme. Returns an error if the URL is not
    /// one of: HTTPS, HTTP to localhost, or HTTP anywhere with
    /// `--insecure` set.
    ///
    /// Called before the first request, not in the builder, so the client
    /// can be constructed in any order.
    ///
    /// `--insecure` is narrow by design: it widens the carve-out to HTTP
    /// specifically, never to `file://`, `ftp://`, `data:`, or any other
    /// non-HTTPS scheme. The `is_http_url` clause in the allowed-set
    /// (rather than `!is_https_url`) is what enforces that.
    pub fn validate_base_url(&self) -> Result<(), LpmError> {
        let Some(parsed) = self.base_url_parsed.as_ref() else {
            return Err(LpmError::Config(
                "the registry URL is not a valid URL. Use an HTTPS URL such as https://lpm.dev."
                    .into(),
            ));
        };
        let is_https = parsed.scheme() == "https";
        let is_loopback_http = super::url_gate::is_loopback_http_url(parsed);
        let is_http = parsed.scheme() == "http";
        let allowed = is_https || is_loopback_http || (self.allow_insecure && is_http);
        if !allowed {
            return Err(LpmError::Config(format!(
                "registry URL '{}' uses insecure transport. Use HTTPS, or pass --insecure to allow HTTP non-localhost.",
                safe_url_for_diagnostic(&self.base_url)
            )));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(LpmError::Config(lpm_http::URL_CREDENTIALS_REFUSAL.into()));
        }
        // When `--insecure` is the path that admitted an HTTP
        // non-loopback URL, surface the DNS-rebinding window
        // explicitly. The string-based scheme check happens here; the
        // actual TCP connect happens later inside reqwest with a
        // fresh DNS resolve. An attacker whose DNS server returns
        // 127.0.0.1 (or another internal IP) on the second resolve
        // can steer the request to a different host than the one
        // the URL named. We can't fix the rebinding window cheaply
        // without forking reqwest's connector (would need a resolve-
        // once + connect-to-IP pattern), but we CAN surface the
        // trust posture so operators see they're agreeing to it.
        if self.allow_insecure && is_http && !is_loopback_http {
            tracing::warn!(
                target: "lpm_registry::client",
                base_url = %safe_url_for_diagnostic(&self.base_url),
                "--insecure HTTP non-loopback registry: there is a DNS-rebinding window between this URL validation and the eventual TCP connect. Use HTTPS to anchor the trust to a TLS cert rather than DNS"
            );
        }
        Ok(())
    }

    /// Refuses a request URL LPM built from configuration that carries
    /// credentials or uses insecure transport.
    pub(super) fn validate_request_url(&self, url: &reqwest::Url) -> Result<(), LpmError> {
        self.request_url_refusal(url)
            .map_or(Ok(()), |refusal| Err(LpmError::Config(refusal)))
    }

    /// Why `url` can't be requested, if it can't: it carries credentials,
    /// or uses insecure transport. Callers decide whose fault that is.
    pub(super) fn request_url_refusal(&self, url: &reqwest::Url) -> Option<String> {
        if !url.username().is_empty() || url.password().is_some() {
            return Some(lpm_http::URL_CREDENTIALS_REFUSAL.into());
        }
        let allowed = url.scheme() == "https"
            || super::url_gate::is_loopback_http_url(url)
            || (self.allow_insecure && url.scheme() == "http");
        (!allowed).then(|| {
            format!(
                "request destination '{}' uses insecure transport. Use HTTPS, or pass --insecure to allow HTTP non-localhost.",
                safe_url_for_diagnostic(url.as_str())
            )
        })
    }

    /// Validate a tarball URL's scheme. Allows HTTPS, localhost HTTP
    /// (loopback carve-out for development), and — only when
    /// `--insecure` is set — non-localhost HTTP. `file://`, `ftp://`,
    /// `data:`, and every other non-HTTPS non-HTTP scheme remain
    /// rejected regardless of the flag.
    ///
    /// Shared by all three tarball download paths so the scheme gate
    /// stays symmetric across in-memory, streaming, and file-spool
    /// variants. The [`evaluate_cached_url`] gate mirrors this same
    /// predicate set on the lockfile-read path.
    pub(super) fn check_tarball_url_scheme(&self, url: &str) -> Result<(), LpmError> {
        self.parse_and_check_tarball_destination(url).map(|_| ())
    }

    pub(super) fn parse_and_check_tarball_destination(
        &self,
        url: &str,
    ) -> Result<RequestDestination, LpmError> {
        let Ok(parsed) = reqwest::Url::parse(url) else {
            return Err(LpmError::Registry(format!(
                "tarball URL is not an absolute URL (got: {}). Expected an absolute https:// or http:// URL.",
                safe_url_for_diagnostic(url)
            )));
        };
        self.check_tarball_url_scheme_parsed(&parsed)?;
        RequestDestination::from_parsed(parsed)
    }

    pub(super) fn check_tarball_url_scheme_parsed(
        &self,
        parsed: &reqwest::Url,
    ) -> Result<(), LpmError> {
        let allowed = parsed.scheme() == "https"
            || super::url_gate::is_loopback_http_url(parsed)
            || (self.allow_insecure && parsed.scheme() == "http");
        if !allowed {
            return Err(LpmError::Registry(format!(
                "tarball URL must use HTTPS (got: {}). Pass --insecure to allow HTTP non-localhost.",
                safe_url_for_diagnostic(parsed.as_str())
            )));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(LpmError::Registry(lpm_http::URL_CREDENTIALS_REFUSAL.into()));
        }
        Ok(())
    }

    fn reset_metadata_memory_cache_if_enabled(&mut self) {
        if self.metadata_memory_cache.is_some() {
            self.metadata_memory_cache = Some(Arc::new(std::sync::Mutex::new(HashMap::new())));
            self.release_time_memory_cache = Some(Arc::new(std::sync::Mutex::new(HashMap::new())));
            self.metadata_route_overrides = Some(Arc::new(std::sync::Mutex::new(HashMap::new())));
            self.metadata_command_cache_policies =
                Some(Arc::new(std::sync::Mutex::new(HashMap::new())));
        }
    }

    /// Set the bearer token for authenticated requests.
    ///
    /// The token is stored as a `SecretString` (S5) — it will not appear
    /// in `Debug` output and is zeroized on drop.
    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        let token = token.into();
        let same_static_principal = self.session.is_none()
            && self
                .token
                .as_ref()
                .is_some_and(|existing| existing.expose_secret() == token);
        self.token = Some(SecretString::from(token));
        if !same_static_principal {
            self.reset_metadata_memory_cache_if_enabled();
        }
        self
    }

    /// Gives this client the CI job's OIDC identity to exchange, through
    /// `exchange`, for a read token from this client's registry: when a
    /// caller asks before anything is refused, and, as `refused_reads` says,
    /// when a package read is refused while there is no credential. Every
    /// clone shares the one credential, and its token is sent only to that
    /// registry.
    pub fn with_ci_read_exchange(
        mut self,
        exchange: super::CiReadExchange,
        refused_reads: super::CiRefusedReads,
    ) -> Self {
        self.ci_read = Some(Arc::new(super::ci_read::CiReadCredential::new(
            self.base_url.clone(),
            exchange,
            refused_reads,
        )));
        self
    }

    /// Replace session-backed authentication with an explicit bearer token.
    ///
    /// Use this for short-lived credentials minted by an OIDC exchange. An
    /// attached session otherwise takes precedence over `self.token`, which
    /// would cause subsequent requests to keep using the pre-exchange bearer.
    pub fn with_token_override(mut self, token: impl Into<String>) -> Self {
        let token = token.into();
        let same_static_principal = self.session.is_none()
            && self
                .token
                .as_ref()
                .is_some_and(|existing| existing.expose_secret() == token);
        self.token = Some(SecretString::from(token));
        self.session = None;
        if !same_static_principal {
            self.reset_metadata_memory_cache_if_enabled();
        }
        self
    }

    /// Attach the shared `SessionManager` so request methods can fetch a
    /// token / trigger silent refresh on demand. Idempotent — subsequent
    /// calls replace the prior session reference.
    pub fn with_session(mut self, session: Arc<SessionManager>) -> Self {
        let same_session = self
            .session
            .as_ref()
            .is_some_and(|existing| Arc::ptr_eq(existing, &session));
        self.session = Some(session);
        self.package_read_recovery = Arc::new(tokio::sync::Mutex::new(false));
        if !same_session {
            self.reset_metadata_memory_cache_if_enabled();
        }
        self.share_tls_settings_with_session();
        self
    }

    /// Read access to the attached session (for callers that need to
    /// consult source/posture without going through request methods —
    /// e.g., the `tunnel` command checks this before connecting).
    pub fn session(&self) -> Option<&Arc<SessionManager>> {
        self.session.as_ref()
    }

    /// Whether command-scoped in-memory metadata caching is enabled on this client.
    #[inline]
    pub fn has_metadata_memory_cache(&self) -> bool {
        self.metadata_memory_cache.is_some()
    }

    /// Opaque identity digest covering this client's transport, registry URLs,
    /// cache configuration, and LPM credential posture for safe workspace
    /// client-pool sharing.
    pub fn transport_cache_identity(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};

        let mut hasher = Sha256::new();
        hasher.update(b"lpm-registry-client-identity-v1\0");
        hasher.update((Arc::as_ptr(&self.http) as usize as u64).to_le_bytes());
        hasher.update((self.base_url.len() as u64).to_le_bytes());
        hasher.update(self.base_url.as_bytes());
        hasher.update((self.npm_registry_url.len() as u64).to_le_bytes());
        hasher.update(self.npm_registry_url.as_bytes());
        match self.npm_transport_url.as_deref() {
            Some(url) => {
                hasher.update([1u8]);
                hasher.update((url.len() as u64).to_le_bytes());
                hasher.update(url.as_bytes());
            }
            None => hasher.update([0u8]),
        }
        match self.cache_dir.as_deref() {
            Some(dir) => {
                let bytes = dir.as_os_str().as_encoded_bytes();
                hasher.update([1u8]);
                hasher.update((bytes.len() as u64).to_le_bytes());
                hasher.update(bytes);
            }
            None => hasher.update([0u8]),
        }
        hasher.update([
            u8::from(self.allow_insecure),
            u8::from(self.metadata_memory_cache.is_some()),
            u8::from(self.worker_metadata_http3_enabled),
            u8::from(self.synchronous_cache_writes),
            u8::from(self.force_revalidate_metadata),
            u8::from(self.allow_npm_install_fallback),
        ]);
        match self.prefer_offline_max_staleness {
            Some(window) => {
                hasher.update([1u8]);
                hasher.update(window.as_secs().to_le_bytes());
                hasher.update(window.subsec_nanos().to_le_bytes());
            }
            None => hasher.update([0u8]),
        }
        match self.session.as_ref() {
            Some(session) => {
                hasher.update([1u8]);
                hasher.update((Arc::as_ptr(session) as usize as u64).to_le_bytes());
            }
            None => hasher.update([0u8]),
        }
        match self.token.as_ref() {
            Some(token) => {
                let bytes = token.expose_secret().as_bytes();
                hasher.update([1u8]);
                hasher.update((bytes.len() as u64).to_le_bytes());
                hasher.update(bytes);
            }
            None => hasher.update([0u8]),
        }
        match self.ci_read.as_ref() {
            Some(credential) => {
                hasher.update([1u8]);
                hasher.update((Arc::as_ptr(credential) as usize as u64).to_le_bytes());
            }
            None => hasher.update([0u8]),
        }
        hasher.finalize().into()
    }

    /// Create a new client sharing the same HTTP connection pool.
    /// Reuses the inner `reqwest::Client` (which is `Arc`-wrapped internally)
    /// so all clones share TCP/TLS connections via HTTP/2 multiplexing.
    pub fn clone_with_config(&self) -> Self {
        Self {
            http: self.http.clone(), // Arc clone — shares connection pool
            base_url: self.base_url.clone(),
            base_url_parsed: self.base_url_parsed.clone(),
            npm_registry_url: self.npm_registry_url.clone(),
            npm_registry_url_parsed: self.npm_registry_url_parsed.clone(),
            npm_transport_url: self.npm_transport_url.clone(),
            token: self.token.clone(),
            cache_dir: self.cache_dir.clone(),
            // Share the pending-writes tracker so flush() drains writes
            // queued by ANY clone of this client.
            pending_cache_writes: Arc::clone(&self.pending_cache_writes),
            pending_cache_write_bytes: Arc::clone(&self.pending_cache_write_bytes),
            metadata_cache_mutations: Arc::clone(&self.metadata_cache_mutations),
            history_cache: Arc::clone(&self.history_cache),
            selective_raw_bodies: Arc::clone(&self.selective_raw_bodies),
            metadata_memory_cache: self.metadata_memory_cache.as_ref().map(Arc::clone),
            release_time_memory_cache: self.release_time_memory_cache.as_ref().map(Arc::clone),
            metadata_route_overrides: self.metadata_route_overrides.as_ref().map(Arc::clone),
            metadata_command_cache_policies: self
                .metadata_command_cache_policies
                .as_ref()
                .map(Arc::clone),
            synchronous_cache_writes: self.synchronous_cache_writes,
            allow_insecure: self.allow_insecure,
            session: self.session.clone(),
            package_read_recovery: Arc::clone(&self.package_read_recovery),
            ci_read: self.ci_read.clone(),
            registry_signing_keys_cache: Arc::clone(&self.registry_signing_keys_cache),
            base_url_origin: self.base_url_origin.clone(),
            npm_registry_url_origin: self.npm_registry_url_origin.clone(),
            worker_metadata_http3_enabled: self.worker_metadata_http3_enabled,
            worker_metadata_http3_client: Arc::clone(&self.worker_metadata_http3_client),
            prefer_offline_max_staleness: self.prefer_offline_max_staleness,
            force_revalidate_metadata: self.force_revalidate_metadata,
            npm_install_auth_fallback: Arc::clone(&self.npm_install_auth_fallback),
            npm_fallback_by_posture: Arc::clone(&self.npm_fallback_by_posture),
            allow_npm_install_fallback: self.allow_npm_install_fallback,
        }
    }

    /// Enable or disable forced conditional revalidation for disk metadata
    /// cache reads. When enabled, cached entries are treated as TTL-expired on
    /// read so the client sends conditional validators and writes updated
    /// metadata back to disk. Changing the flag detaches command-scoped memory
    /// and history caches so sibling clients stay isolated.
    pub fn with_force_revalidate_metadata(mut self, enabled: bool) -> Self {
        let clears_prefer_offline = enabled && self.prefer_offline_max_staleness.is_some();
        if self.force_revalidate_metadata != enabled || clears_prefer_offline {
            self.history_cache = Arc::new(super::history_cache::HistoryCache::default());
            self.selective_raw_bodies = Arc::new(std::sync::Mutex::new(
                super::state::SelectiveRawBodyCache::default(),
            ));
            if self.metadata_memory_cache.is_some() {
                self.metadata_memory_cache = Some(Arc::new(std::sync::Mutex::new(HashMap::new())));
            }
            if self.release_time_memory_cache.is_some() {
                self.release_time_memory_cache =
                    Some(Arc::new(std::sync::Mutex::new(HashMap::new())));
            }
        }
        self.force_revalidate_metadata = enabled;
        if enabled {
            self.prefer_offline_max_staleness = None;
        }
        self
    }

    /// Whether disk metadata cache entries are treated as TTL-expired on read
    /// so conditional revalidation always runs.
    pub fn force_revalidate_metadata(&self) -> bool {
        self.force_revalidate_metadata
    }

    /// Enable or disable bounded stale-cache preference for `UseFresh` metadata lookups.
    pub fn with_prefer_offline(self, enabled: bool) -> Self {
        self.with_prefer_offline_max_staleness(
            enabled.then_some(super::state::DEFAULT_PREFER_OFFLINE_MAX_STALENESS),
        )
    }

    /// Configure an explicit bounded staleness window for `--prefer-offline`.
    /// Zero durations disable stale-cache preference. Changing the window
    /// detaches any shared command-scoped memory caches so sibling clients
    /// with a stricter policy cannot read stale-seeded entries.
    pub fn with_prefer_offline_max_staleness(
        mut self,
        max_staleness: Option<std::time::Duration>,
    ) -> Self {
        let normalized = max_staleness.filter(|window| !window.is_zero());
        let clears_force_revalidate = normalized.is_some() && self.force_revalidate_metadata;
        if self.prefer_offline_max_staleness != normalized || clears_force_revalidate {
            if clears_force_revalidate {
                self.history_cache = Arc::new(super::history_cache::HistoryCache::default());
                self.selective_raw_bodies = Arc::new(std::sync::Mutex::new(
                    super::state::SelectiveRawBodyCache::default(),
                ));
            }
            if self.metadata_memory_cache.is_some() {
                self.metadata_memory_cache = Some(Arc::new(std::sync::Mutex::new(HashMap::new())));
            }
            if self.release_time_memory_cache.is_some() {
                self.release_time_memory_cache =
                    Some(Arc::new(std::sync::Mutex::new(HashMap::new())));
            }
        }
        self.prefer_offline_max_staleness = normalized;
        if normalized.is_some() {
            self.force_revalidate_metadata = false;
        }
        self
    }

    /// Whether this client prefers bounded stale metadata cache entries over
    /// conditional revalidation when the cache already satisfies the request.
    pub fn prefer_offline(&self) -> bool {
        self.prefer_offline_max_staleness
            .is_some_and(|window| !window.is_zero())
    }

    /// Active `--prefer-offline` staleness cap, if enabled.
    pub fn prefer_offline_max_staleness(&self) -> Option<std::time::Duration> {
        self.prefer_offline_max_staleness
    }

    /// Clone this client with a fresh command-scoped immutable metadata cache.
    ///
    /// Clones derived from the returned client share the cache. The cache is
    /// intentionally opt-in so long-lived callers retain normal disk-cache
    /// TTL and revalidation behavior.
    pub fn clone_with_metadata_memory_cache(&self) -> Self {
        let mut client = self.clone_with_config();
        client.metadata_memory_cache = Some(Arc::new(std::sync::Mutex::new(HashMap::new())));
        client.release_time_memory_cache = Some(Arc::new(std::sync::Mutex::new(HashMap::new())));
        client.metadata_route_overrides = Some(Arc::new(std::sync::Mutex::new(HashMap::new())));
        client.metadata_command_cache_policies =
            Some(Arc::new(std::sync::Mutex::new(HashMap::new())));
        client
    }

    /// Detach command-scoped metadata sharing while preserving transport
    /// configuration and persistent cache behavior.
    pub fn without_metadata_memory_cache(mut self) -> Self {
        self.metadata_memory_cache = None;
        self.release_time_memory_cache = None;
        self.metadata_route_overrides = None;
        self.metadata_command_cache_policies = None;
        self
    }

    /// Clone transport, TLS, routing, and cache configuration without any
    /// bearer or refresh-backed session.
    ///
    /// Use for unattended public-package flows that must never open a
    /// credential-store prompt merely to enrich an anonymous request.
    pub fn clone_anonymous(&self) -> Self {
        let mut client = self.clone_with_config();
        let already_anonymous = client.session.is_none()
            && client.token.is_none()
            && !client.allow_npm_install_fallback;
        client.session = None;
        client.token = None;
        client.allow_npm_install_fallback = false;
        if !already_anonymous {
            client.reset_metadata_memory_cache_if_enabled();
        }
        client
    }

    /// Clone the client's transport configuration while installing one
    /// explicit bearer and detaching any refresh-backed session.
    ///
    /// Use this when the credential being acted on must authenticate the
    /// request itself. An attached session otherwise takes precedence over
    /// `with_token`, which would authorize the request as the wrong principal.
    pub fn clone_with_static_token(&self, token: impl Into<String>) -> Self {
        let token = token.into();
        let mut client = self.clone_with_config();
        let same_static_principal = client.session.is_none()
            && client
                .token
                .as_ref()
                .is_some_and(|existing| existing.expose_secret() == token);
        client.session = None;
        client.token = Some(SecretString::from(token));
        if !same_static_principal {
            client.reset_metadata_memory_cache_if_enabled();
        }
        client
    }

    /// Clone the client's transport configuration with one session as the
    /// exclusive credential source.
    ///
    /// The direct-token bridge is cleared so an explicit or environment
    /// credential from the original client cannot authorize a request if
    /// the supplied session expires.
    pub fn clone_with_session_only(&self, session: Arc<SessionManager>) -> Self {
        let mut client = self.clone_with_config();
        let same_session = client.token.is_none()
            && client
                .session
                .as_ref()
                .is_some_and(|existing| Arc::ptr_eq(existing, &session));
        client.session = Some(session);
        client.package_read_recovery = Arc::new(tokio::sync::Mutex::new(false));
        client.token = None;
        if !same_session {
            client.reset_metadata_memory_cache_if_enabled();
        }
        client.share_tls_settings_with_session();
        client
    }

    /// Force `write_metadata_cache` to run the blocking file write
    /// inline on the calling thread instead of spawning it onto
    /// `tokio::task::spawn_blocking`. See the field doc on
    /// `synchronous_cache_writes` for the test motivation. Production
    /// MUST NOT call this — losing the spawn_blocking is intentional.
    /// `#[cfg(test)]`-gated so the method (and the otherwise-unused-in-prod
    /// field) doesn't trip dead-code warnings.
    #[cfg(test)]
    pub(crate) fn with_synchronous_cache_writes(mut self, sync: bool) -> Self {
        self.synchronous_cache_writes = sync;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_worker_metadata_http3_enabled(mut self, enabled: bool) -> Self {
        self.worker_metadata_http3_enabled = enabled;
        self.worker_metadata_http3_client = Arc::new(tokio::sync::Mutex::new(None));
        self
    }

    #[cfg(test)]
    pub(crate) fn with_npm_install_fallback_test_credential(
        self,
        credential: Option<(String, lpm_auth::NpmInstallFallbackSource)>,
        allow_test_loopback: bool,
    ) -> Self {
        *self
            .npm_install_auth_fallback
            .test_override
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(credential);
        self.npm_install_auth_fallback
            .allow_test_loopback
            .store(allow_test_loopback, std::sync::atomic::Ordering::Release);
        self
    }

    #[cfg(test)]
    pub(crate) fn npm_install_fallback_resolve_attempts(&self) -> usize {
        self.npm_install_auth_fallback
            .resolve_attempts
            .load(std::sync::atomic::Ordering::Acquire)
    }
}

fn same_tuple_origin(a: &reqwest::Url, b: &reqwest::Url) -> bool {
    matches!(a.scheme(), "http" | "https" | "ws" | "wss" | "ftp")
        && a.scheme() == b.scheme()
        && a.host() == b.host()
        && a.port_or_known_default() == b.port_or_known_default()
}

pub(super) fn safe_url_for_diagnostic(value: &str) -> String {
    let Ok(url) = reqwest::Url::parse(value) else {
        return "<invalid-url>".to_string();
    };
    let Some(host) = url.host_str() else {
        return format!("{}:<redacted>", url.scheme());
    };
    let mut rendered = String::with_capacity(url.scheme().len() + host.len() + 10);
    rendered.push_str(url.scheme());
    rendered.push_str("://");
    rendered.push_str(host);
    if let Some(port) = url.port() {
        rendered.push(':');
        rendered.push_str(&port.to_string());
    }
    rendered
}

impl Default for RegistryClient {
    fn default() -> Self {
        Self::new()
    }
}

/// Whether `.npmrc` TLS settings change how clients connect: extra roots,
/// `strict-ssl=false`, a client certificate, or per-origin settings.
fn tls_settings_apply(tls: &TlsOverrides) -> bool {
    !tls.extra_roots.is_empty()
        || !tls.additive_roots.is_empty()
        || matches!(tls.strict_ssl.as_ref(), Some(t) if !t.value)
        || tls.identity_certfile.is_some()
        || tls.identity_keyfile.is_some()
        || !tls.per_origin.is_empty()
}

#[cfg(test)]
mod config_tests {
    use super::*;

    #[test]
    fn configured_ca_replaces_the_builtin_root_store() {
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("generate certificate");
        let tls = TlsOverrides {
            extra_roots: vec![TaggedRoot {
                pem_bytes: Arc::new(certificate.cert.pem().into_bytes()),
                source: "test".to_string(),
                line: 1,
            }],
            ..TlsOverrides::default()
        };

        let roots = RegistryClient::prepare_tls_roots(&tls).expect("prepare TLS roots");

        assert!(
            matches!(&roots, TrustedRoots::Configured { certificates, .. } if certificates.len() == 1),
            "{roots:?}"
        );
    }

    #[test]
    fn without_a_configured_ca_the_bundled_roots_are_trusted() {
        let roots =
            RegistryClient::prepare_tls_roots(&TlsOverrides::default()).expect("prepare TLS roots");

        assert!(matches!(roots, TrustedRoots::Bundled), "{roots:?}");
    }

    #[test]
    fn additive_roots_extend_bundled_and_configured_root_stores() {
        let cert_a = rcgen::generate_simple_self_signed(vec!["a.internal".to_string()])
            .expect("generate certificate a");
        let cert_b = rcgen::generate_simple_self_signed(vec!["b.internal".to_string()])
            .expect("generate certificate b");

        let additive_only = TlsOverrides {
            additive_roots: vec![TaggedRoot {
                pem_bytes: Arc::new(cert_a.cert.pem().into_bytes()),
                source: "NODE_EXTRA_CA_CERTS (/tmp/a.pem)".to_string(),
                line: 1,
            }],
            ..TlsOverrides::default()
        };
        let roots = RegistryClient::prepare_tls_roots(&additive_only).expect("prepare additive");
        assert!(
            matches!(&roots, TrustedRoots::BundledPlus { certificates, .. } if certificates.len() == 1),
            "{roots:?}"
        );
        roots
            .client_builder()
            .build()
            .expect("reqwest bundled+additive client builds");
        roots
            .preconfigured_client_builder(false)
            .build()
            .expect("preconfigured h2 bundled+additive client builds");
        roots
            .preconfigured_client_builder(true)
            .build()
            .expect("preconfigured h1 bundled+additive client builds");

        let combined = TlsOverrides {
            extra_roots: vec![TaggedRoot {
                pem_bytes: Arc::new(cert_b.cert.pem().into_bytes()),
                source: "test".to_string(),
                line: 1,
            }],
            additive_roots: vec![TaggedRoot {
                pem_bytes: Arc::new(cert_a.cert.pem().into_bytes()),
                source: "NODE_EXTRA_CA_CERTS (/tmp/a.pem)".to_string(),
                line: 1,
            }],
            ..TlsOverrides::default()
        };
        let combined_roots =
            RegistryClient::prepare_tls_roots(&combined).expect("prepare combined");
        assert!(
            matches!(&combined_roots, TrustedRoots::Configured { certificates, .. } if certificates.len() == 2),
            "{combined_roots:?}"
        );
        assert_ne!(
            additive_only.workspace_fingerprint().unwrap(),
            combined.workspace_fingerprint().unwrap()
        );

        // Oversized additive root aggregate budget error must name NODE_EXTRA_CA_CERTS
        // without duplicating the `certificate error:` prefix.
        let huge_additive = TlsOverrides {
            additive_roots: vec![TaggedRoot {
                pem_bytes: Arc::new(vec![b'A'; 6 * 1024 * 1024]),
                source: "NODE_EXTRA_CA_CERTS (/tmp/huge.pem)".to_string(),
                line: 1,
            }],
            ..TlsOverrides::default()
        };
        let err = RegistryClient::new()
            .with_tls_overrides(&huge_additive)
            .err()
            .expect("oversized additive roots must exceed aggregate budget");
        let msg = err.to_string();
        assert!(
            msg.contains("NODE_EXTRA_CA_CERTS"),
            "budget overflow should name NODE_EXTRA_CA_CERTS: {msg}"
        );
        assert!(
            !msg.contains("certificate error: certificate error:"),
            "budget overflow must not duplicate certificate error prefix: {msg}"
        );
    }

    #[test]
    fn global_identity_reads_respect_remaining_aggregate_capacity() {
        let directory = tempfile::tempdir().unwrap();
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("generate certificate");
        let cert_path = directory.path().join("client.pem");
        let key_path = directory.path().join("client.key");
        std::fs::write(&cert_path, certificate.cert.pem()).unwrap();
        std::fs::write(&key_path, certificate.signing_key.serialize_pem()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let root_bytes = usize::try_from(lpm_common::TLS_MATERIAL_AGGREGATE_CAP_BYTES / 4).unwrap();
        let mut root = vec![b' '; root_bytes];
        let marker = b"-----BEGIN CERTIFICATE-----";
        root[..marker.len()].copy_from_slice(marker);
        let tls = TlsOverrides {
            extra_roots: vec![TaggedRoot {
                pem_bytes: Arc::new(root),
                source: "test".to_string(),
                line: 1,
            }],
            identity_certfile: Some(TaggedPath {
                path: cert_path,
                source: "test".to_string(),
                line: 2,
                source_dir: None,
            }),
            identity_keyfile: Some(TaggedPath {
                path: key_path,
                source: "test".to_string(),
                line: 3,
                source_dir: None,
            }),
            ..TlsOverrides::default()
        };

        let error = match RegistryClient::new().with_tls_overrides(&tls) {
            Ok(_) => panic!("the global identity read must honor the exhausted aggregate budget"),
            Err(error) => error.to_string(),
        };

        assert!(error.contains("aggregate limit"), "{error}");
    }
}
