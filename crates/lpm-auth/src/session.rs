//! `SessionManager` — lazy auth orchestrator.
//!
//! `SessionManager` is constructed once at CLI startup with **no
//! network or keychain calls**. It classifies the effective token by
//! source and refreshes lazily, only when an auth-required operation
//! actually needs it, and only for refresh-backed stored sessions.

use lpm_common::LpmError;
use secrecy::{ExposeSecret, SecretString};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use tokio::sync::Mutex;

use crate::{persist_refresh_backed_session_unlocked, session_lock_path};

/// Where the current effective token came from.
///
/// Refresh eligibility, "session-required" semantics, and the user-facing
/// re-login message all depend on this. Eager classification is limited
/// to env/flag sources at `SessionManager::new`; stored sources are
/// classified on first use. A refresh rotates the secret value but the
/// source stays `StoredSession`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenSource {
    /// Provided via `--token <value>` on the command line.
    ExplicitFlag,
    /// Read from the `LPM_TOKEN` environment variable.
    EnvVar,
    /// Loaded from local storage and eligible to prove/use the refresh
    /// token lazily. `SessionRequired` verifies refresh-token availability
    /// before accepting this source.
    StoredSession,
    /// Issued by a CI / OIDC token exchange. Never refreshed.
    CiToken,
}

impl TokenSource {
    /// Whether this source can be silently refreshed when the access
    /// token expires.
    pub fn refresh_policy(self) -> RefreshPolicy {
        match self {
            TokenSource::StoredSession => RefreshPolicy::IfRefreshable,
            TokenSource::ExplicitFlag | TokenSource::EnvVar | TokenSource::CiToken => {
                RefreshPolicy::Never
            }
        }
    }

    /// Whether this source satisfies a `SessionRequired` operation.
    pub fn is_session_backed(self) -> bool {
        matches!(self, TokenSource::StoredSession)
    }

    /// Whether LPM can replace this credential in its local secure storage.
    pub fn is_locally_managed(self) -> bool {
        matches!(self, TokenSource::StoredSession)
    }

    /// Short human-readable label for diagnostics.
    pub fn label(self) -> &'static str {
        match self {
            TokenSource::ExplicitFlag => "--token",
            TokenSource::EnvVar => "LPM_TOKEN",
            TokenSource::StoredSession => "stored session",
            TokenSource::CiToken => "CI token",
        }
    }
}

/// Refresh eligibility for a given token source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshPolicy {
    /// The source must never trigger a silent refresh on 401.
    Never,
    /// The source may be silently refreshed if a refresh token is
    /// available and the network call succeeds.
    IfRefreshable,
}

/// What a caller needs from `SessionManager::token_for`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthRequirement {
    /// Anonymous use is allowed. `token_for` returns `Ok(None)`.
    /// Callers on truly anonymous endpoints should not call
    /// `token_for` at all; this variant exists for endpoints that may
    /// optionally enrich a request when a token is naturally present.
    AnonymousAllowed,
    /// Any token is acceptable. Returns `Err(AuthRequired)` if no
    /// token is available.
    TokenRequired,
    /// Only a refresh-backed stored session satisfies this. Explicit /
    /// env and CI tokens fail with `SessionExpired`.
    SessionRequired,
}

/// Stored credential whose macOS Keychain read requires user interaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthStorageAccessKind {
    /// Stored short-lived access token.
    AccessToken,
    /// Stored refresh token used for silent session rotation.
    RefreshToken,
}

impl AuthStorageAccessKind {
    /// Human notice text for macOS Keychain permission sheets.
    pub fn macos_notice_message(self) -> &'static str {
        match self {
            AuthStorageAccessKind::AccessToken => {
                "macOS needs permission to read the stored LPM CLI token. Choose Allow or Always Allow in the Keychain sheet."
            }
            AuthStorageAccessKind::RefreshToken => {
                "macOS needs permission to read the stored LPM CLI refresh token. Choose Allow or Always Allow in the Keychain sheet."
            }
        }
    }

    #[inline]
    fn notice_bit(self) -> u8 {
        match self {
            AuthStorageAccessKind::AccessToken => 0b0000_0001,
            AuthStorageAccessKind::RefreshToken => 0b0000_0010,
        }
    }
}

/// Lazy session orchestrator — loaded once at startup, refreshed only
/// when an auth-required operation actually needs it.
pub struct SessionManager {
    /// Shared with the task a silent refresh runs on, which outlives a
    /// caller that stops waiting for it.
    state: Arc<SessionState>,
}

/// A notice that a stored credential lookup is about to ask the OS.
type AuthStorageNotice = Arc<dyn Fn(AuthStorageAccessKind) + Send + Sync + 'static>;

struct SessionState {
    registry_url: String,
    /// Effective token + its source. `RwLock` so concurrent readers
    /// don't block on the (rare) refresh path.
    cached: RwLock<Option<CachedToken>>,
    /// `true` once the keychain has been consulted (or
    /// skipped because env/flag already produced a token). Until this
    /// flips, reads that depend on the full classification must call
    /// [`Self::ensure_classified`] first. Stored access classification
    /// deliberately defers refresh-token inspection; refresh-only recovery
    /// still checks the refresh token when no access token exists. Eager
    /// reads intended only for the startup bridge
    /// path (`current_bearer_for_bridge`) surface whatever's already
    /// cached without forcing classification, so the ~50 ms macOS
    /// Keychain IPC round-trip never runs on commands that don't
    /// touch the network (warm `lpm install` being the canonical
    /// case).
    classified: AtomicBool,
    /// Serializes the keychain classification so two concurrent reads
    /// don't both fire the Keychain IPC. Short-held (only across the
    /// `classify_keychain_sources` body), so it doesn't serialize the
    /// hot paths after classification completes.
    classify_lock: std::sync::Mutex<()>,
    /// Bumped on every successful silent refresh. Concurrent
    /// `refresh_now` callers snapshot this BEFORE acquiring
    /// `refresh_lock`; if the counter advances while they wait, a
    /// peer rotated the token and they return the cached value
    /// without making a redundant HTTP call.
    refresh_generation: AtomicU64,
    /// In-process single-flight gate around refresh coordination, held
    /// until a refresh's own task finishes, even when its caller stopped
    /// waiting. The per-registry file lock provides the matching
    /// cross-process gate.
    refresh_lock: Arc<Mutex<()>>,
    /// The silent refresh's HTTP client, built on the first refresh (no
    /// startup cost when refresh never happens), and where it comes from.
    refresh_client: std::sync::Mutex<RefreshClient>,
    auth_storage_notice: RwLock<Option<AuthStorageNotice>>,
    auth_storage_notice_bits: AtomicU8,
    /// Whether a refresh saves the rotated pair, or keeps it in memory for a
    /// session that is about to be revoked and cleared.
    persists_refreshed_session: bool,
    /// The pair a refresh rotated to while `persists_refreshed_session` is
    /// off: the stored refresh token is spent once the Registry rotates it.
    unsaved_rotation: std::sync::Mutex<Option<UnsavedRotation>>,
    /// Counts this session's refreshes in flight, so the process can wait
    /// for them as it exits.
    refresh_exchanges: &'static crate::refresh_exchanges::RefreshExchanges,
}

/// Builds the HTTP client a silent refresh sends with, for a registry whose
/// TLS settings, such as `.npmrc`'s `cafile=` or client certificate, the
/// bundled trust store doesn't cover.
pub trait RefreshClientSource: Send + Sync {
    fn refresh_client_builder<'a>(
        &'a self,
        url: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<reqwest::ClientBuilder, LpmError>> + Send + 'a>,
    >;
}

/// The silent refresh's HTTP client and the source it is built from.
#[derive(Default)]
struct RefreshClient {
    source: Option<Arc<dyn RefreshClientSource>>,
    /// Built from `source` on the first refresh after it was set.
    client: Option<reqwest::Client>,
}

/// A rotated session a revocation keeps in memory instead of saving.
struct UnsavedRotation {
    refresh_token: String,
    expires_at: Option<lpm_common::Timestamp>,
}

#[derive(Clone)]
struct CachedToken {
    secret: SecretString,
    source: TokenSource,
    refresh_state: RefreshState,
    storage_backend: Option<crate::AuthStorageBackend>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct RefreshSessionResponse {
    token: String,
    refresh_token: String,
    expires_at: String,
}

const MAX_REFRESH_RESPONSE_BYTES: usize = 64 * 1024;

async fn parse_capped_refresh_response(
    mut response: reqwest::Response,
) -> Result<RefreshSessionResponse, LpmError> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_REFRESH_RESPONSE_BYTES as u64)
    {
        return Err(LpmError::Registry(
            "refresh response exceeded the 64 KiB limit".to_string(),
        ));
    }

    let mut body = Vec::with_capacity(
        response
            .content_length()
            .unwrap_or(1024)
            .min(MAX_REFRESH_RESPONSE_BYTES as u64) as usize,
    );
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| LpmError::Network(format!("refresh response read: {error}")))?
    {
        if body.len().saturating_add(chunk.len()) > MAX_REFRESH_RESPONSE_BYTES {
            return Err(LpmError::Registry(
                "refresh response exceeded the 64 KiB limit".to_string(),
            ));
        }
        body.extend_from_slice(&chunk);
    }

    serde_json::from_slice(&body)
        .map_err(|error| LpmError::Registry(format!("refresh response parse: {error}")))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefreshState {
    NotRefreshable,
    Unchecked,
    Available,
}

impl RefreshState {
    #[cfg(test)]
    fn for_source(source: TokenSource) -> Self {
        match source {
            TokenSource::StoredSession => Self::Available,
            TokenSource::ExplicitFlag | TokenSource::EnvVar | TokenSource::CiToken => {
                Self::NotRefreshable
            }
        }
    }
}

impl SessionManager {
    /// Build a session manager from a registry URL and any
    /// `--token <value>` flag passed on the command line. Reads
    /// `LPM_TOKEN` and stored session state from local sources only —
    /// no network calls.
    ///
    /// `explicit_flag_token` should be the value the user explicitly
    /// passed via `--token`, *not* including the env-var fallback.
    /// SessionManager itself reads `LPM_TOKEN` so that the source can
    /// be classified correctly.
    pub fn new(registry_url: impl Into<String>, explicit_flag_token: Option<String>) -> Self {
        let mut registry_url = registry_url.into();
        // Requests such as the refresh append `/api/...`, and stored logins
        // are keyed without the slash.
        registry_url.truncate(registry_url.trim_end_matches('/').len());
        // Eager classification is limited to env/flag. Keychain reads are
        // deferred to `ensure_classified`, called on the first method that
        // actually needs the cached value. On macOS the keychain IPC costs
        // ~50 ms; skipping it on commands that never touch the network
        // (warm `lpm install` from cache, offline lookups, read-only
        // queries) is pure win.
        let eager = classify_eager_sources(explicit_flag_token);
        let classified = AtomicBool::new(eager.is_some());
        Self::from_state(SessionState {
            registry_url,
            cached: RwLock::new(eager),
            classified,
            classify_lock: std::sync::Mutex::new(()),
            refresh_generation: AtomicU64::new(0),
            refresh_lock: Arc::new(Mutex::new(())),
            refresh_client: std::sync::Mutex::new(RefreshClient::default()),
            auth_storage_notice: RwLock::new(None),
            auth_storage_notice_bits: AtomicU8::new(0),
            persists_refreshed_session: true,
            unsaved_rotation: std::sync::Mutex::new(None),
            refresh_exchanges: &crate::refresh_exchanges::SESSION_REFRESHES,
        })
    }

    fn from_state(state: SessionState) -> Self {
        Self {
            state: Arc::new(state),
        }
    }

    /// Another handle to this session, for the task a silent refresh runs on.
    fn share(&self) -> Self {
        Self {
            state: Arc::clone(&self.state),
        }
    }

    /// Register a callback that runs before a stored credential lookup retries
    /// with macOS Keychain interaction enabled.
    ///
    /// A silent preflight hit, missing credential, unrelated storage failure,
    /// or encrypted-file fallback does not invoke it. The callback is
    /// de-duplicated per access/refresh credential kind for this manager so
    /// CLI surfaces can explain the imminent OS prompt without making the auth
    /// crate depend on terminal rendering.
    pub fn with_auth_storage_access_notice(
        self,
        notice: impl Fn(AuthStorageAccessKind) + Send + Sync + 'static,
    ) -> Self {
        *self
            .state
            .auth_storage_notice
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::new(notice));
        self
    }

    fn auth_storage_notice(&self) -> Option<AuthStorageNotice> {
        self.state
            .auth_storage_notice
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn emit_auth_storage_notice(&self, kind: AuthStorageAccessKind) {
        let bit = kind.notice_bit();
        if self
            .state
            .auth_storage_notice_bits
            .fetch_or(bit, Ordering::AcqRel)
            & bit
            == 0
            && let Some(notice) = self.auth_storage_notice()
        {
            notice(kind);
        }
    }

    /// Resolve the keychain portion of the classification if it hasn't run
    /// yet. Idempotent; all but the first call are atomic-load-only. Safe to
    /// call from either blocking or async contexts: the keychain IPC itself is
    /// synchronous blocking, which is the cost we're amortizing away from
    /// startup — running it here instead of at `new()` ensures it fires at
    /// most once, and only when a read actually depends on the answer.
    fn ensure_classified(&self) -> Result<(), LpmError> {
        if self.state.classified.load(Ordering::Acquire) {
            return Ok(());
        }
        // Serialize the actual keychain call so parallel readers don't both
        // hit secure storage. Short-held.
        let _guard = self
            .state
            .classify_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if self.state.classified.load(Ordering::Acquire) {
            return Ok(());
        }
        if let Some(resolved) = credential_io(|| {
            classify_keychain_sources(&self.state.registry_url, |kind| {
                self.emit_auth_storage_notice(kind);
            })
        })? && let Ok(mut guard) = self.state.cached.write()
        {
            *guard = Some(resolved);
        }
        self.state.classified.store(true, Ordering::Release);
        Ok(())
    }

    fn mark_refresh_available(&self) {
        if let Ok(mut guard) = self.state.cached.write()
            && let Some(cached) = guard.as_mut()
            && cached.source == TokenSource::StoredSession
        {
            cached.refresh_state = RefreshState::Available;
        }
    }

    fn mark_refresh_unavailable(&self) {
        if let Ok(mut guard) = self.state.cached.write()
            && let Some(cached) = guard.as_mut()
            && cached.source == TokenSource::StoredSession
        {
            if cached.secret.expose_secret().is_empty() {
                *guard = None;
            } else {
                cached.refresh_state = RefreshState::NotRefreshable;
            }
        }
    }

    fn load_refresh_token(&self) -> Result<String, LpmError> {
        if let Some(rotation) = self
            .state
            .unsaved_rotation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            return Ok(rotation.refresh_token.clone());
        }
        match credential_io(|| {
            crate::get_refresh_token_with_interaction_notice(&self.state.registry_url, || {
                self.emit_auth_storage_notice(AuthStorageAccessKind::RefreshToken);
            })
        })
        .map_err(|error| error.into_lpm_error("failed to read stored refresh credential"))?
        {
            Some(refresh_token) => {
                self.mark_refresh_available();
                Ok(refresh_token)
            }
            None => {
                self.mark_refresh_unavailable();
                Err(LpmError::SessionExpired)
            }
        }
    }

    fn load_access_token(&self) -> Result<Option<String>, LpmError> {
        credential_io(|| {
            crate::get_stored_access_token_with_interaction_notice(&self.state.registry_url, || {
                self.emit_auth_storage_notice(AuthStorageAccessKind::AccessToken);
            })
        })
        .map_err(|error| error.into_lpm_error("failed to read stored access credential"))
    }

    /// The registry URL this session is bound to.
    pub fn registry_url(&self) -> &str {
        &self.state.registry_url
    }

    /// Returns the source of the currently cached token, if any.
    /// Useful for diagnostics and dispatch logic that needs to know
    /// e.g. whether to allow `tunnel start`.
    ///
    /// Triggers lazy keychain classification on first call. Callers that
    /// specifically want "cached-only, no work" semantics should use
    /// [`Self::current_source_peek`].
    pub fn current_source(&self) -> Result<Option<TokenSource>, LpmError> {
        self.ensure_classified()?;
        Ok(self
            .state
            .cached
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|c| c.source)))
    }

    /// Cached-only variant of [`Self::current_source`]. Returns whatever
    /// the eager classification produced without triggering the keychain
    /// IPC. Suitable for diagnostics or fast-lane checks where "not yet
    /// known" is an acceptable answer.
    pub fn current_source_peek(&self) -> Option<TokenSource> {
        self.state
            .cached
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|c| c.source))
    }

    pub fn diagnostic_storage_status(&self) -> crate::AuthStorageStatus {
        if self.ensure_classified().is_err() {
            return crate::AuthStorageStatus::none();
        }
        let cached = self
            .state
            .cached
            .read()
            .ok()
            .and_then(|guard| guard.clone());
        let Some(cached) = cached else {
            return crate::AuthStorageStatus::none();
        };
        let Some(access_or_refresh_backend) = cached.storage_backend else {
            return crate::auth_storage_status(&self.state.registry_url);
        };
        let refresh_backend = if cached.source == TokenSource::StoredSession
            && cached.refresh_state != RefreshState::NotRefreshable
        {
            crate::get_stored_credential_with_backend_result(
                &self.state.registry_url,
                crate::CredentialKind::Refresh,
                || self.emit_auth_storage_notice(AuthStorageAccessKind::RefreshToken),
            )
            .ok()
            .flatten()
            .map(|credential| credential.backend)
        } else {
            None
        };
        crate::AuthStorageStatus::from_backends(Some(access_or_refresh_backend), refresh_backend)
    }

    /// Acquire a usable bearer for the given requirement.
    ///
    /// Designed for command sites that build their own HTTP client
    /// (env sync, swift registry login, tunnel handshake) and so do
    /// not benefit from `RegistryClient::execute_with_recovery`'s
    /// 401 → refresh → retry path. Encapsulates two things:
    ///
    /// 1. The `ExposeSecret` boundary, so command code stays free of
    ///    `secrecy` imports.
    /// 2. The refresh-only-state case: if the cached access token is
    ///    empty but the source is refresh-eligible
    ///    (a `StoredSession` placeholder seeded from the on-disk
    ///    refresh token), this method performs one silent refresh
    ///    and returns the rotated bearer.
    ///
    /// Returns `LpmError::SessionExpired` for `SessionRequired` when
    /// the source isn't `StoredSession`; `LpmError::AuthRequired`
    /// for other unmet requirements.
    pub fn bearer_string_for<'fut>(
        &'fut self,
        requirement: AuthRequirement,
    ) -> lpm_common::BoxFuture<'fut, Result<String, LpmError>> {
        Box::pin(async move {
            // Fast path: cache hit + token still locally believed valid.
            //
            // Refresh-backed sessions with missing, malformed, or nearly expired
            // metadata must rotate before use. Callers that build their own HTTP
            // client do not get `RegistryClient::execute_with_recovery`'s
            // 401-retry, and older clients may have persisted credentials without
            // their matching expiry metadata.
            match self.token_for(requirement).await {
                Ok(Some(secret)) => {
                    let needs_proactive_refresh = self
                        .current_source()?
                        .is_some_and(|s| s.refresh_policy() == RefreshPolicy::IfRefreshable)
                        && self.access_token_needs_refresh();

                    if !needs_proactive_refresh {
                        return Ok(secret.expose_secret().to_string());
                    }
                    match self.load_refresh_token() {
                        Ok(_) => {}
                        Err(LpmError::SessionExpired) => {
                            return Ok(secret.expose_secret().to_string());
                        }
                        Err(error) => return Err(error),
                    }
                }
                Ok(None) | Err(LpmError::AuthRequired | LpmError::SessionExpired) => {}
                Err(error) => return Err(error),
            }

            // Refresh-only or locally uncertain access state: do the silent
            // exchange and return the rotated bearer.
            if let Some(source) = self.current_source()?
                && source.refresh_policy() == RefreshPolicy::IfRefreshable
                && (requirement == AuthRequirement::TokenRequired
                    || requirement == AuthRequirement::SessionRequired
                    || requirement == AuthRequirement::AnonymousAllowed)
            {
                let rotated = self.refresh_now().await?;
                return Ok(rotated.expose_secret().to_string());
            }

            match requirement {
                AuthRequirement::SessionRequired => Err(LpmError::SessionExpired),
                _ => Err(LpmError::AuthRequired),
            }
        })
    }

    /// Create a manager that resolves only the refresh-backed session stored
    /// for this Registry.
    ///
    /// Explicit flags, `LPM_TOKEN`, and CI credentials are deliberately
    /// ignored. Keeping the manager alive lets request clients refresh and
    /// retry the stored session without falling back to another credential.
    pub fn stored_session_only(&self) -> Self {
        Self::from_state(self.stored_session_state(true))
    }

    /// [`Self::stored_session_only`] for revoking the stored session, which
    /// is cleared afterwards: a refresh keeps the rotated pair in memory, so
    /// revoking also works where git could commit the LPM home, which must
    /// get no new login state.
    pub fn stored_session_for_revocation(&self) -> Self {
        Self::from_state(self.stored_session_state(false))
    }

    fn stored_session_state(&self, persists_refreshed_session: bool) -> SessionState {
        SessionState {
            registry_url: self.state.registry_url.clone(),
            cached: RwLock::new(None),
            classified: AtomicBool::new(false),
            classify_lock: std::sync::Mutex::new(()),
            refresh_generation: AtomicU64::new(0),
            refresh_lock: Arc::new(Mutex::new(())),
            refresh_client: std::sync::Mutex::new(RefreshClient {
                source: self.refresh_client_source(),
                client: None,
            }),
            auth_storage_notice: RwLock::new(self.auth_storage_notice()),
            auth_storage_notice_bits: AtomicU8::new(0),
            persists_refreshed_session,
            unsaved_rotation: std::sync::Mutex::new(None),
            refresh_exchanges: self.state.refresh_exchanges,
        }
    }

    /// Build silent refreshes from `source`'s client builder, such as one
    /// with the registry's `.npmrc` TLS settings. The next refresh builds
    /// its client from it, and a session derived from this one keeps it.
    pub fn use_refresh_client_source(&self, source: Arc<dyn RefreshClientSource>) {
        *self
            .state
            .refresh_client
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = RefreshClient {
            source: Some(source),
            client: None,
        };
    }

    fn refresh_client_source(&self) -> Option<Arc<dyn RefreshClientSource>> {
        self.state
            .refresh_client
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .source
            .clone()
    }

    async fn refresh_http_client(&self, refresh_url: &str) -> Result<reqwest::Client, LpmError> {
        let source = {
            let state = self
                .state
                .refresh_client
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(client) = &state.client {
                return Ok(client.clone());
            }
            state.source.clone()
        };
        let builder = match &source {
            Some(source) => source.refresh_client_builder(refresh_url).await?,
            None => lpm_http::client_builder(),
        };
        let base_scope = reqwest::Url::parse(&self.state.registry_url)
            .or_else(|_| reqwest::Url::parse(refresh_url))
            .map_err(|e| LpmError::Network(format!("refresh client init: {e}")))?;
        // A refresh carries the refresh token, and the registry's client
        // certificate when `.npmrc` names one: neither may follow a
        // redirect outside the configured registry's origin and base path.
        let client = builder
            .redirect(reqwest::redirect::Policy::custom(move |attempt| {
                // `previous` holds the first URL too, as in `Policy::limited`.
                if attempt.previous().len() > lpm_http::DEFAULT_REDIRECT_LIMIT {
                    return attempt.error("too many redirects");
                }
                let next = attempt.url();
                if !matches!(next.scheme(), "http" | "https") {
                    return attempt.error("refused redirect to unsupported URL scheme");
                }
                if !next.username().is_empty() || next.password().is_some() {
                    return attempt.error(lpm_http::URL_CREDENTIALS_REFUSAL);
                }
                if attempt
                    .previous()
                    .iter()
                    .any(|prev| prev.scheme() == "https")
                    && next.scheme() != "https"
                {
                    return attempt.error(lpm_http::HTTPS_DOWNGRADE_REFUSAL);
                }
                if lpm_common::url_matches_base_scope(next, &base_scope) {
                    attempt.follow()
                } else {
                    attempt.stop()
                }
            }))
            .timeout(crate::refresh_exchanges::REFRESH_EXCHANGE_TIMEOUT)
            .build()
            .map_err(|e| LpmError::Network(format!("refresh client init: {e}")))?;
        let mut state = self
            .state
            .refresh_client
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let source_unchanged = match (&state.source, &source) {
            (Some(current), Some(used)) => Arc::ptr_eq(current, used),
            (None, None) => true,
            _ => false,
        };
        if source_unchanged {
            state.client = Some(client.clone());
        }
        Ok(client)
    }

    /// **Step-3 transition bridge — do not introduce new callers.**
    /// Exposes the cached bearer as a plain `String` so `main.rs` can
    /// seed `RegistryClient::with_token` while Step 4 is still in
    /// flight. Step 4 plumbs the secret directly through the
    /// `AuthPosture`-aware request methods, at which point this method
    /// is removed.
    ///
    /// Cached-only semantics: NEVER triggers keychain classification. When
    /// the eager path finds an env/flag token, this returns it; when it
    /// doesn't, this returns `None` and the caller leaves the
    /// `with_token` bridge empty. The session-aware request path
    /// ([`Self::current_bearer_lazy`]) is the one that actually resolves
    /// the keychain at request time.
    pub fn current_bearer_for_bridge(&self) -> Option<String> {
        self.state
            .cached
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|c| c.secret.expose_secret().to_string()))
            .filter(|s| !s.is_empty())
    }

    /// Resolve the bearer at actual request time, triggering the keychain
    /// IPC on first call if necessary. Used by
    /// `RegistryClient::current_bearer` to get the live bearer without
    /// paying keychain cost at startup. Returns `None` if no token source
    /// is available (env, flag, or keychain).
    pub fn current_bearer_lazy(&self) -> Result<Option<String>, LpmError> {
        self.ensure_classified()?;
        Ok(self
            .state
            .cached
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|c| c.secret.expose_secret().to_string()))
            .filter(|s| !s.is_empty()))
    }

    /// Whether a non-empty token is currently cached.
    ///
    /// Triggers lazy keychain classification. Callers that need the "is it
    /// available right now, without touching the keychain" answer should use
    /// [`Self::has_token_peek`].
    pub fn has_token(&self) -> Result<bool, LpmError> {
        self.ensure_classified()?;
        Ok(self
            .state
            .cached
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|c| !c.secret.expose_secret().is_empty()))
            .unwrap_or(false))
    }

    /// Cached-only variant of [`Self::has_token`]. Returns whether a
    /// non-empty token is in the cache *right now* without triggering
    /// keychain classification.
    pub fn has_token_peek(&self) -> bool {
        self.state
            .cached
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|c| !c.secret.expose_secret().is_empty()))
            .unwrap_or(false)
    }

    /// Resolve the appropriate token for a given requirement.
    ///
    /// **Never returns `Some("")`** — an empty token is reported as
    /// `Ok(None)` for `AnonymousAllowed` or as `Err(AuthRequired)` for
    /// `TokenRequired` / `SessionRequired`. This makes it impossible
    /// to send `Authorization: Bearer ` (empty bearer) headers.
    pub fn token_for<'fut>(
        &'fut self,
        requirement: AuthRequirement,
    ) -> lpm_common::BoxFuture<'fut, Result<Option<SecretString>, LpmError>> {
        Box::pin(async move {
            // `token_for` is the canonical "I need a bearer to make a request"
            // entry point, so this is where deferred keychain classification
            // fires. First call pays the macOS Keychain IPC; subsequent calls
            // are cache hits.
            self.ensure_classified()?;
            let cached = self.state.cached.read().ok().and_then(|g| g.clone());

            match requirement {
                AuthRequirement::AnonymousAllowed => Ok(cached.and_then(non_empty)),
                AuthRequirement::TokenRequired => match cached.and_then(non_empty) {
                    Some(secret) => Ok(Some(secret)),
                    None => Err(LpmError::AuthRequired),
                },
                AuthRequirement::SessionRequired => match cached {
                    Some(cached)
                        if cached.source.is_session_backed()
                            && !cached.secret.expose_secret().is_empty() =>
                    {
                        match cached.refresh_state {
                            RefreshState::Available => Ok(Some(cached.secret)),
                            RefreshState::Unchecked => {
                                self.load_refresh_token()?;
                                Ok(Some(cached.secret))
                            }
                            RefreshState::NotRefreshable => Err(LpmError::SessionExpired),
                        }
                    }
                    Some(_) | None => Err(LpmError::SessionExpired),
                },
            }
        })
    }

    #[cfg(test)]
    fn cached_source_and_refresh_state(&self) -> Option<(TokenSource, RefreshState)> {
        self.state
            .cached
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|c| (c.source, c.refresh_state)))
    }

    fn cached_non_empty_refreshable_secret(&self) -> Option<SecretString> {
        self.state.cached.read().ok().and_then(|g| {
            g.as_ref().and_then(|cached| {
                if cached.source.refresh_policy() == RefreshPolicy::IfRefreshable
                    && cached.refresh_state == RefreshState::Available
                    && !cached.secret.expose_secret().is_empty()
                {
                    Some(cached.secret.clone())
                } else {
                    None
                }
            })
        })
    }

    /// Whether the session's access token expires within five minutes, as
    /// the rotated pair this session keeps says, else as stored.
    fn access_token_needs_refresh(&self) -> bool {
        match self
            .state
            .unsaved_rotation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            Some(rotation) => rotation.expires_at.is_none_or(|expiry| {
                expiry <= lpm_common::Timestamp::now() + lpm_common::timestamp::Duration::minutes(5)
            }),
            None => crate::should_refresh_session_access_token(&self.state.registry_url),
        }
    }

    fn cache_rotated_stored_session(&self, secret: SecretString) {
        if let Ok(mut guard) = self.state.cached.write() {
            *guard = Some(CachedToken {
                secret,
                source: TokenSource::StoredSession,
                refresh_state: RefreshState::Available,
                storage_backend: None,
            });
        }
    }

    /// Force a silent refresh of the access token using the stored
    /// refresh token. Single-flight: concurrent callers wait on the
    /// same network round-trip and observe the rotated token.
    ///
    /// Returns the rotated access token on success. Returns
    /// `LpmError::SessionExpired` if the cached source is not
    /// refreshable, the refresh token is missing, or the server
    /// rejects the refresh.
    ///
    /// A caller may stop waiting for it: once it holds the session lock,
    /// the refresh runs on its own task and stores what the Registry
    /// answers, and [`crate::finish_refreshes_before_exit`] waits
    /// for that as the process exits.
    pub fn refresh_now<'fut>(
        &'fut self,
    ) -> lpm_common::BoxFuture<'fut, Result<SecretString, LpmError>> {
        Box::pin(async move {
            // Source must be refresh-eligible.
            let source = self.current_source()?.ok_or(LpmError::SessionExpired)?;
            if source.refresh_policy() != RefreshPolicy::IfRefreshable {
                return Err(LpmError::SessionExpired);
            }

            // Snapshot the rotation generation BEFORE taking the lock.
            // If it advances while we wait, a peer rotated for us and we
            // can return their result without an extra HTTP call.
            let gen_before = self.state.refresh_generation.load(Ordering::Acquire);

            // Single-flight: serialize concurrent refresh attempts.
            let single_flight = Arc::clone(&self.state.refresh_lock).lock_owned().await;

            if self.state.refresh_generation.load(Ordering::Acquire) != gen_before
                && let Some(secret) = self.cached_non_empty_refreshable_secret()
            {
                return Ok(secret);
            }

            let refresh_before_process_lock = self.load_refresh_token()?;
            let access_before_process_lock = self.load_access_token()?;
            let lock_path = session_lock_path(&self.state.registry_url).map_err(|error| {
                LpmError::CredentialStorage(format!("failed to resolve session lock: {error}"))
            })?;
            // The Registry spends the stored refresh token once it answers, so
            // the rest runs on its own task: a caller that stops waiting, at a
            // deadline or because the command was interrupted, doesn't cut it
            // short, and the process waits for it as it exits.
            // The task holds the single-flight gate too, so the next caller
            // waits for this refresh and reuses its session instead of
            // spending the rotated token again.
            let session = self.share();
            match tokio::spawn(async move {
                let _single_flight = single_flight;
                session
                    .refresh_under_session_lock(
                        lock_path,
                        refresh_before_process_lock,
                        access_before_process_lock,
                    )
                    .await
            })
            .await
            {
                Ok(refreshed) => refreshed,
                Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
                Err(error) => Err(LpmError::Internal(format!(
                    "the session refresh stopped before it finished: {error}"
                ))),
            }
        })
    }

    /// The part of [`Self::refresh_now`] that holds the cross-process session
    /// lock: it takes a session a peer rotated to, or exchanges the stored
    /// refresh token and stores what the Registry answers.
    async fn refresh_under_session_lock(
        &self,
        lock_path: std::path::PathBuf,
        refresh_before_process_lock: String,
        access_before_process_lock: Option<String>,
    ) -> Result<SecretString, LpmError> {
        let secret = lpm_common::paths::with_exclusive_lock_async(lock_path, async {
            if let Some(error) = crate::session_metadata_corruption_error() {
                return Err(LpmError::CredentialStorage(format!(
                    "cannot refresh while session metadata is corrupt: {error}"
                )));
            }

            let current_refresh = self.load_refresh_token()?;
            let current_access = self.load_access_token()?;

            if current_refresh != refresh_before_process_lock
                && current_access != access_before_process_lock
                && !self.access_token_needs_refresh()
                && let Some(peer_access) = current_access
                && !peer_access.is_empty()
            {
                let secret = SecretString::from(peer_access);
                self.cache_rotated_stored_session(secret.clone());
                return Ok(secret);
            }

            let rejected_access = self.load_access_token()?;
            // A revocation keeps the rotated pair in memory, which the exit
            // loses anyway, so only a refresh that stores it counts.
            let exchange = if self.state.persists_refreshed_session {
                Some(self.state.refresh_exchanges.begin()?)
            } else {
                None
            };
            let refreshed = self
                .do_silent_refresh(rejected_access.as_deref(), &current_refresh)
                .await?;
            if self.state.persists_refreshed_session {
                credential_io(|| {
                    persist_refresh_backed_session_unlocked(
                        &self.state.registry_url,
                        &refreshed.token,
                        &refreshed.refresh_token,
                        &refreshed.expires_at,
                    )
                })
                .map_err(|error| {
                    LpmError::CredentialStorage(format!(
                        "failed to persist refreshed session: {error}"
                    ))
                })?;
            } else {
                *self
                    .state
                    .unsaved_rotation
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(UnsavedRotation {
                    refresh_token: refreshed.refresh_token.clone(),
                    expires_at: lpm_common::Timestamp::parse_rfc3339(&refreshed.expires_at).ok(),
                });
            }

            if let Some(exchange) = exchange {
                exchange.stored();
            }

            let secret = SecretString::from(refreshed.token);
            self.cache_rotated_stored_session(secret.clone());
            Ok(secret)
        })
        .await?;

        self.state.refresh_generation.fetch_add(1, Ordering::AcqRel);

        Ok(secret)
    }

    /// Read stored credentials again, in place of what this manager found
    /// when it first looked.
    ///
    /// A long-running process, such as `lpm mcp serve`, calls this when a
    /// request needed a login it didn't have, since the user may have run
    /// `lpm login` or `lpm logout` after the process started. A `--token`
    /// flag, `LPM_TOKEN`, or CI token stays in force. Returns whether stored
    /// credentials were read again.
    ///
    /// The new login replaces the old one in one step: a concurrent request
    /// that classified before the re-read reads the cache without
    /// classifying again, so the cache must never be empty in between.
    pub fn reread_stored_credentials(&self) -> Result<bool, LpmError> {
        let _guard = self
            .state
            .classify_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if self
            .state
            .cached
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|cached| !cached.source.is_locally_managed())
        {
            return Ok(false);
        }
        let resolved = credential_io(|| {
            classify_keychain_sources(&self.state.registry_url, |kind| {
                self.emit_auth_storage_notice(kind);
            })
        })?;
        *self.state.cached.write().unwrap_or_else(|e| e.into_inner()) = resolved;
        self.state.classified.store(true, Ordering::Release);
        Ok(true)
    }

    /// Clear the local stored session state (access + refresh + expiry
    /// metadata) and drop the in-memory cache. Used when the server
    /// authoritatively rejects the session.
    pub fn clear_session(&self) -> Result<(), LpmError> {
        let result =
            credential_io(|| crate::clear_login_state(&self.state.registry_url)).map_err(|error| {
                LpmError::CredentialStorage(format!(
                    "failed to clear rejected local session state: {error}"
                ))
            });
        self.clear_cached_session();
        result
    }

    fn clear_cached_session(&self) {
        if let Ok(mut guard) = self.state.cached.write() {
            *guard = None;
        }
    }

    fn clear_rejected_session_if_current(
        &self,
        rejected_access: Option<&str>,
        rejected_refresh: &str,
    ) -> Result<(), LpmError> {
        let result = crate::clear_rejected_refresh_session_if_current(
            &self.state.registry_url,
            rejected_access,
            rejected_refresh,
            || self.emit_auth_storage_notice(AuthStorageAccessKind::AccessToken),
            || self.emit_auth_storage_notice(AuthStorageAccessKind::RefreshToken),
        )
        .map_err(|error| {
            LpmError::CredentialStorage(format!("failed to clear rejected session: {error}"))
        });
        self.clear_cached_session();
        result
    }

    /// Perform the HTTP silent-refresh round-trip. Called inside the
    /// single-flight lock; never called directly from outside.
    async fn do_silent_refresh(
        &self,
        rejected_access: Option<&str>,
        refresh_token: &str,
    ) -> Result<RefreshSessionResponse, LpmError> {
        let device_fingerprint = compute_device_fingerprint();
        let refresh_url = format!("{}/api/cli/refresh", self.state.registry_url);

        let http = self.refresh_http_client(&refresh_url).await?;

        let resp = http
            .post(&refresh_url)
            .json(&serde_json::json!({
                "refreshToken": refresh_token,
                "deviceFingerprint": device_fingerprint,
            }))
            .send()
            .await
            .map_err(|e| {
                LpmError::Network(format!("silent refresh: {}", lpm_http::display_error(&e)))
            })?;

        if !resp.status().is_success() {
            let status = resp.status();
            tracing::debug!("silent refresh failed: {status}");
            // A 401 authoritatively rejects the submitted refresh token.
            // Clear each local credential only while the exact value used by
            // this request remains current; a peer may replace either value
            // while the request is in flight.
            //
            // 5xx and network errors are transient — keep state
            // intact so the next attempt can recover.
            if status == reqwest::StatusCode::UNAUTHORIZED {
                self.clear_rejected_session_if_current(rejected_access, refresh_token)?;
                return Err(LpmError::SessionExpired);
            }
            let redirected_elsewhere = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|location| location.to_str().ok())
                .and_then(|location| resp.url().join(location).ok())
                .is_some_and(|target| target.origin() != resp.url().origin());
            // The statuses the redirect policy decides on; reqwest hands any
            // other 3xx back without asking it.
            let followable = matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308);
            if followable && redirected_elsewhere {
                return Err(LpmError::Http {
                    status: status.as_u16(),
                    message: "the registry redirected the session refresh to another origin, \
                              which a refresh doesn't follow"
                        .to_string(),
                });
            }
            let reason = lpm_http::read_body_capped(resp, 64 * 1024)
                .await
                .ok()
                .and_then(|body| {
                    lpm_common::registry_error_body_message(&String::from_utf8_lossy(&body))
                });
            return Err(LpmError::Http {
                status: status.as_u16(),
                message: match reason {
                    Some(reason) => format!("the registry couldn't refresh the session: {reason}"),
                    None => "the registry couldn't refresh the session".to_string(),
                },
            });
        }

        let data = parse_capped_refresh_response(resp).await?;
        crate::validate_refresh_backed_session(&data.token, &data.refresh_token, &data.expires_at)
            .map_err(LpmError::Registry)?;
        if data.refresh_token == refresh_token {
            return Err(LpmError::Registry(
                "refresh response reused the consumed refresh credential".to_string(),
            ));
        }

        Ok(data)
    }
}

/// Eager classification: env var + explicit `--token` flag only. These
/// sources are free (memory reads), so there's no reason to defer them.
/// Keychain reads live in [`classify_keychain_sources`] behind the lazy
/// gate.
///
/// Returns `Some(...)` iff one of the eager sources is populated.
fn classify_eager_sources(explicit_flag_token: Option<String>) -> Option<CachedToken> {
    if let Some(tok) = explicit_flag_token.filter(|t| !t.is_empty()) {
        return Some(CachedToken {
            secret: SecretString::from(tok),
            source: TokenSource::ExplicitFlag,
            refresh_state: RefreshState::NotRefreshable,
            storage_backend: None,
        });
    }

    if let Ok(tok) = std::env::var("LPM_TOKEN")
        && !tok.is_empty()
    {
        let source = if is_ci_token_env() {
            TokenSource::CiToken
        } else {
            TokenSource::EnvVar
        };
        return Some(CachedToken {
            secret: SecretString::from(tok),
            source,
            refresh_state: RefreshState::NotRefreshable,
            storage_backend: None,
        });
    }

    None
}

/// Deferred keychain classification. Runs at most once per
/// `SessionManager`, gated by `classified` + `classify_lock` in
/// `ensure_classified`. Performs the macOS Keychain IPC (or its
/// equivalent on Linux / Windows) which is the ~50 ms per-command
/// tax we're amortizing away from startup.
///
/// Access-token classification deliberately does not inspect the refresh
/// token. That keeps ordinary `AuthRequired` reads from touching two
/// separate secure-storage items on macOS. Session-required and refresh
/// paths prove refresh-token availability when they actually need it.
///
/// If only a refresh token is present (access token wiped, keychain
/// reset, etc.), we still seed an empty `StoredSession` placeholder so
/// `refresh_now` can rotate it on the next auth-required request.
/// Run work on stored credentials without holding an async worker. It can
/// wait on another process's lock on the credential store, or on the user at
/// a macOS Keychain prompt, which in a long-running process such as
/// `lpm mcp serve` would stall every task the worker carries. On a
/// multi-thread runtime the worker hands its tasks to another thread first;
/// on a current-thread runtime, or outside one, the work runs in place.
fn credential_io<T>(work: impl FnOnce() -> T) -> T {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(work)
        }
        _ => work(),
    }
}

fn classify_keychain_sources(
    registry_url: &str,
    mut notice: impl FnMut(AuthStorageAccessKind),
) -> Result<Option<CachedToken>, LpmError> {
    if let Some(stored) = crate::get_stored_credential_with_backend_result(
        registry_url,
        crate::CredentialKind::Access,
        || notice(AuthStorageAccessKind::AccessToken),
    )
    .map_err(|error| error.into_lpm_error("failed to read stored access credential"))?
    {
        return Ok(Some(CachedToken {
            secret: SecretString::from(stored.token),
            source: TokenSource::StoredSession,
            refresh_state: RefreshState::Unchecked,
            storage_backend: Some(stored.backend),
        }));
    }

    // Refresh-token-only recovery: if the access token was wiped (keychain
    // reset, store corruption, manual edit) but the refresh token survives,
    // seed an empty `StoredSession` placeholder so `refresh_now` can
    // recover on the next auth-required request. Without this, a user in
    // that state gets a hard `SessionExpired` instead of a silent exchange.
    //
    // Seed the cache with an *empty* `StoredSession` placeholder. The first
    // auth-required request hits 401 (no bearer attached because
    // `current_bearer` filters empty), `execute_with_recovery` sees
    // an `IfRefreshable` source and calls `refresh_now`, which reads
    // the refresh token from disk and exchanges it. The retry then
    // attaches the rotated access token.
    if let Some(stored) = crate::get_stored_credential_with_backend_result(
        registry_url,
        crate::CredentialKind::Refresh,
        || notice(AuthStorageAccessKind::RefreshToken),
    )
    .map_err(|error| error.into_lpm_error("failed to read stored refresh credential"))?
    {
        return Ok(Some(CachedToken {
            secret: SecretString::from(String::new()),
            source: TokenSource::StoredSession,
            refresh_state: RefreshState::Available,
            storage_backend: Some(stored.backend),
        }));
    }

    Ok(None)
}

/// Heuristic: a token in `LPM_TOKEN` was minted by CI when the
/// surrounding environment looks like a CI runner with an OIDC issuer.
/// Conservative — only flips to `CiToken` for known CI OIDC contexts;
/// otherwise stays `EnvVar` so the table-driven refresh policy is the
/// same (`Never`).
fn is_ci_token_env() -> bool {
    let ci = std::env::var("CI")
        .ok()
        .is_some_and(|v| v == "true" || v == "1");
    let has_oidc = std::env::var("ACTIONS_ID_TOKEN_REQUEST_TOKEN").is_ok()
        || std::env::var("CI_JOB_JWT_V2").is_ok()
        || std::env::var("BITBUCKET_STEP_OIDC_TOKEN").is_ok()
        || ["VERCEL_OIDC_TOKEN", "VERCEL_OIDC_TOKEN_FILE"]
            .into_iter()
            .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()));
    ci && has_oidc
}

/// Per-install random device fingerprint.
///
/// L13: the legacy `sha256(hostname:username:lpm-cli)` shape was
/// predictable (anyone with shell access on the box could compute it)
/// AND leaked a stable per-user identifier to every proxy on the
/// login / refresh path. The current shape is a 256-bit random ID
/// generated on first use and stored in `~/.lpm/device-id` at 0o600.
/// Subsequent runs read it back; the server still gets a stable
/// per-install identifier (needed for the device-binding gate), but
/// the value is unpredictable from outside the host and decoupled
/// from username / hostname.
///
/// **Fallback:** if `~/.lpm/` cannot be created (read-only HOME,
/// permission denied, exotic mount), we synthesise a process-local
/// random value so login still proceeds. The server treats this as
/// "new device" and the user re-pairs.
pub fn compute_device_fingerprint() -> String {
    compute_device_fingerprint_after_initial_read(|| {})
}

fn compute_device_fingerprint_after_initial_read(after_initial_read: impl FnOnce()) -> String {
    use rand::Rng;
    use std::path::{Path, PathBuf};

    fn device_id_path() -> Option<PathBuf> {
        lpm_common::LpmRoot::from_env()
            .ok()
            .map(|root| root.root().join("device-id"))
    }

    fn generate_random_id() -> String {
        let mut bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut bytes);
        hex::encode(bytes)
    }

    fn parse_device_id(contents: &str) -> Option<String> {
        let trimmed = contents.trim();
        (trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()))
            .then(|| trimmed.to_string())
    }

    /// The device-id file's contents, kept to its owner first, as one an
    /// earlier release wrote may not be.
    fn read_stored(path: &Path) -> Option<String> {
        let file = lpm_common::atomic_write::open_owner_only_file(path, false).ok()?;
        lpm_common::read_text_file_capped_from_open_file(
            file,
            path,
            lpm_common::STATE_FILE_SIZE_CAP_BYTES,
        )
        .ok()
        .map(|(contents, _)| contents)
    }

    fn read_device_id(path: &Path) -> Option<String> {
        read_stored(path).and_then(|contents| parse_device_id(&contents))
    }

    let Some(path) = device_id_path() else {
        tracing::warn!(
            "no $HOME — using process-local device fingerprint (server will treat each run as a new device)"
        );
        return generate_random_id();
    };

    // A home git could commit gets no ID. One already there is still read:
    // the sessions there are bound to it, and revoking them needs it.
    let exposed = path
        .parent()
        .and_then(|parent| super::prepare_lpm_home(parent).err());

    if let Some(contents) = read_stored(&path) {
        if let Some(id) = parse_device_id(&contents) {
            return id;
        }
        tracing::warn!(
            path = %path.display(),
            "device-id file is malformed — regenerating"
        );
    }

    if let Some(e) = exposed {
        tracing::warn!(
            path = %path.display(),
            "can't keep device-id in the LPM home ({e}) — using process-local fingerprint"
        );
        return generate_random_id();
    }

    after_initial_read();

    let lock_path = path.with_file_name("device-id.lock");
    let lock_file = match lpm_common::atomic_write::open_owner_only_file(&lock_path, true) {
        Ok(file) => file,
        Err(e) => {
            tracing::warn!(
                path = %lock_path.display(),
                "failed to open device-id lock ({e}) — using process-local fingerprint"
            );
            return generate_random_id();
        }
    };
    let _lock = match lpm_common::paths::acquire_single_file_exclusive_lock_from_file(lock_file) {
        Ok(lock) => lock,
        Err(e) => {
            tracing::warn!(
                path = %lock_path.display(),
                "failed to lock device-id ({e}) — using process-local fingerprint"
            );
            return generate_random_id();
        }
    };

    if let Some(id) = read_device_id(&path) {
        return id;
    }

    let id = generate_random_id();
    if let Err(e) = lpm_common::write_file_atomic_with_options(
        &path,
        id.as_bytes(),
        lpm_common::AtomicWriteOptions::new()
            .owner_only()
            .sync_file()
            .sync_parent(),
    ) {
        tracing::warn!(
            path = %path.display(),
            "failed to persist device-id ({e}) — using one-shot fingerprint for this run"
        );
        return id;
    }

    match read_device_id(&path) {
        Some(persisted) => persisted,
        None => {
            tracing::warn!(
                path = %path.display(),
                "failed to read persisted device-id — using one-shot fingerprint for this run"
            );
            id
        }
    }
}

/// Drop tokens whose secret value is the empty string. Empty bearer
/// headers are worse than no header at all — `token_for` must never
/// surface them.
fn non_empty(c: CachedToken) -> Option<SecretString> {
    if c.secret.expose_secret().is_empty() {
        None
    } else {
        Some(c.secret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_env::ScopedEnv;

    /// L13: two invocations under the same HOME return the same value
    /// (server expects a stable per-install identifier across runs).
    /// The first call generates and persists; the second reads it back.
    #[test]
    fn device_fingerprint_is_stable_across_calls_under_same_home() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let _env = ScopedEnv::set([
            ("HOME", tmp.path().as_os_str().to_owned()),
            ("LPM_HOME", tmp.path().join(".lpm").into_os_string()),
        ]);
        let first = compute_device_fingerprint();
        let second = compute_device_fingerprint();
        assert_eq!(first, second, "fingerprint must persist across calls");
        assert_eq!(first.len(), 64, "32-byte random encoded as 64 hex chars");
        assert!(
            first.chars().all(|c| c.is_ascii_hexdigit()),
            "fingerprint should be lowercase hex"
        );
    }

    #[test]
    fn a_device_fingerprint_is_never_written_where_git_would_commit_it() {
        let tmp = tempfile::tempdir().expect("tempdir");
        // The LPM home is a repository's root, which no ignore file in it can
        // keep out of git.
        let home = tmp.path().join(".lpm");
        std::fs::create_dir_all(home.join(".git")).unwrap();
        let _env = ScopedEnv::set([
            ("HOME", tmp.path().as_os_str().to_owned()),
            ("LPM_HOME", home.clone().into_os_string()),
        ]);

        let fingerprint = compute_device_fingerprint();

        assert_eq!(fingerprint.len(), 64);
        assert!(!home.join("device-id").exists());

        // An ID an earlier release left there is the device its sessions
        // are bound to, which revoking them needs.
        let stored = "a".repeat(64);
        std::fs::write(home.join("device-id"), &stored).unwrap();
        assert_eq!(compute_device_fingerprint(), stored);
    }

    #[cfg(unix)]
    #[test]
    fn a_stored_device_id_open_to_others_is_kept_to_its_owner() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = tmp.path().join(".lpm");
        std::fs::create_dir_all(&home).unwrap();
        let stored = "b".repeat(64);
        std::fs::write(home.join("device-id"), &stored).unwrap();
        std::fs::set_permissions(
            home.join("device-id"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let _env = ScopedEnv::set([
            ("HOME", tmp.path().as_os_str().to_owned()),
            ("LPM_HOME", home.clone().into_os_string()),
        ]);

        assert_eq!(compute_device_fingerprint(), stored);

        let mode = std::fs::metadata(home.join("device-id"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn device_fingerprint_drops_access_its_directory_hands_down() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let status = std::process::Command::new("/bin/chmod")
            .args([
                "+a",
                "group:everyone allow read,write,list,search,add_file,file_inherit,directory_inherit",
            ])
            .arg(tmp.path())
            .status()
            .unwrap();
        assert!(status.success());
        let home = tmp.path().join(".lpm");
        let _env = ScopedEnv::set([
            ("HOME", tmp.path().as_os_str().to_owned()),
            ("LPM_HOME", home.clone().into_os_string()),
        ]);

        compute_device_fingerprint();

        for name in ["device-id", "device-id.lock"] {
            assert!(
                !lpm_common::macos_acl::has_extended_acl_at(&home.join(name)).unwrap(),
                "{name}"
            );
        }
    }

    #[test]
    fn device_fingerprint_returns_same_id_when_initialization_races() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let _env = ScopedEnv::set([
            ("HOME", tmp.path().as_os_str().to_owned()),
            ("LPM_HOME", tmp.path().join(".lpm").into_os_string()),
        ]);
        let barrier = Arc::new(std::sync::Barrier::new(2));

        let (first, second) = std::thread::scope(|scope| {
            let first_barrier = Arc::clone(&barrier);
            let first = scope.spawn(move || {
                compute_device_fingerprint_after_initial_read(move || {
                    first_barrier.wait();
                })
            });
            let second_barrier = Arc::clone(&barrier);
            let second = scope.spawn(move || {
                compute_device_fingerprint_after_initial_read(move || {
                    second_barrier.wait();
                })
            });
            (
                first.join().expect("first initializer"),
                second.join().expect("second initializer"),
            )
        });

        assert_eq!(first, second);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let mode = std::fs::metadata(tmp.path().join(".lpm/device-id.lock"))
                .expect("device-id lock metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    /// Two distinct HOMEs (≈ two distinct installs) produce distinct
    /// random fingerprints — proves the value is not derived from
    /// machine-identifying inputs like hostname / username.
    #[test]
    fn device_fingerprint_differs_across_distinct_installs() {
        let tmp_a = tempfile::tempdir().unwrap();
        let tmp_b = tempfile::tempdir().unwrap();
        let a = {
            let _env = ScopedEnv::set([
                ("HOME", tmp_a.path().as_os_str().to_owned()),
                ("LPM_HOME", tmp_a.path().join(".lpm").into_os_string()),
            ]);
            compute_device_fingerprint()
        };
        let b = {
            let _env = ScopedEnv::set([
                ("HOME", tmp_b.path().as_os_str().to_owned()),
                ("LPM_HOME", tmp_b.path().join(".lpm").into_os_string()),
            ]);
            compute_device_fingerprint()
        };
        assert_ne!(
            a, b,
            "distinct installs must have distinct fingerprints (random per-install)"
        );
    }

    /// Malformed device-id file is regenerated rather than trusted.
    #[cfg(unix)]
    #[test]
    fn device_fingerprint_regenerates_on_malformed_file() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let lpm_dir = tmp.path().join(".lpm");
        std::fs::create_dir_all(&lpm_dir).unwrap();
        let path = lpm_dir.join("device-id");
        std::fs::write(&path, b"not-a-valid-hex-digest").unwrap();

        let _env = ScopedEnv::set([
            ("HOME", tmp.path().as_os_str().to_owned()),
            ("LPM_HOME", tmp.path().join(".lpm").into_os_string()),
        ]);
        let id = compute_device_fingerprint();
        assert_eq!(id.len(), 64);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
        // File should also have been rewritten at 0o600.
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "rewritten device-id must be 0o600");
    }

    #[test]
    fn refresh_policy_table() {
        assert_eq!(
            TokenSource::ExplicitFlag.refresh_policy(),
            RefreshPolicy::Never
        );
        assert_eq!(TokenSource::EnvVar.refresh_policy(), RefreshPolicy::Never);
        assert_eq!(TokenSource::CiToken.refresh_policy(), RefreshPolicy::Never);
        assert_eq!(
            TokenSource::StoredSession.refresh_policy(),
            RefreshPolicy::IfRefreshable
        );
    }

    #[test]
    fn session_backed_table() {
        assert!(TokenSource::StoredSession.is_session_backed());
        assert!(!TokenSource::ExplicitFlag.is_session_backed());
        assert!(!TokenSource::EnvVar.is_session_backed());
        assert!(!TokenSource::CiToken.is_session_backed());
    }

    #[test]
    fn locally_managed_table() {
        assert!(TokenSource::StoredSession.is_locally_managed());
        assert!(!TokenSource::ExplicitFlag.is_locally_managed());
        assert!(!TokenSource::EnvVar.is_locally_managed());
        assert!(!TokenSource::CiToken.is_locally_managed());
    }

    /// Build a SessionManager directly from a `CachedToken` for tests
    /// that don't want to touch the keychain or env. Bypasses
    /// `classify_initial_token` so each test can pick its source.
    fn manager_with(source: TokenSource, token: &str) -> SessionManager {
        // Set classified=true so ensure_classified short-circuits and the
        // pre-seeded `cached` value stands.
        SessionManager::from_state(SessionState {
            registry_url: "https://example.invalid".into(),
            cached: RwLock::new(Some(CachedToken {
                secret: SecretString::from(token.to_string()),
                source,
                refresh_state: RefreshState::for_source(source),
                storage_backend: None,
            })),
            classified: AtomicBool::new(true),
            classify_lock: std::sync::Mutex::new(()),
            refresh_generation: AtomicU64::new(0),
            refresh_lock: Arc::new(Mutex::new(())),
            refresh_client: std::sync::Mutex::new(RefreshClient::default()),
            auth_storage_notice: RwLock::new(None),
            auth_storage_notice_bits: AtomicU8::new(0),
            persists_refreshed_session: true,
            unsaved_rotation: std::sync::Mutex::new(None),
            refresh_exchanges: &crate::refresh_exchanges::SESSION_REFRESHES,
        })
    }

    fn manager_empty() -> SessionManager {
        SessionManager::from_state(SessionState {
            registry_url: "https://example.invalid".into(),
            cached: RwLock::new(None),
            classified: AtomicBool::new(true),
            classify_lock: std::sync::Mutex::new(()),
            refresh_generation: AtomicU64::new(0),
            refresh_lock: Arc::new(Mutex::new(())),
            refresh_client: std::sync::Mutex::new(RefreshClient::default()),
            auth_storage_notice: RwLock::new(None),
            auth_storage_notice_bits: AtomicU8::new(0),
            persists_refreshed_session: true,
            unsaved_rotation: std::sync::Mutex::new(None),
            refresh_exchanges: &crate::refresh_exchanges::SESSION_REFRESHES,
        })
    }

    #[tokio::test]
    async fn anonymous_allowed_returns_none_when_empty() {
        let mgr = manager_empty();
        let res = mgr.token_for(AuthRequirement::AnonymousAllowed).await;
        assert!(matches!(res, Ok(None)));
    }

    #[tokio::test]
    async fn token_required_errs_when_empty() {
        let mgr = manager_empty();
        let res = mgr.token_for(AuthRequirement::TokenRequired).await;
        assert!(matches!(res, Err(LpmError::AuthRequired)));
    }

    #[tokio::test]
    async fn token_required_reports_credential_authority_failure_instead_of_auth_required() {
        let (_home, _env) = token_classify_isolate();
        let authority_path = crate::credential_authority::path_for_test()
            .expect("credential authority path should resolve");
        std::fs::create_dir_all(
            authority_path
                .parent()
                .expect("credential authority path should have parent"),
        )
        .expect("create credential authority directory");
        std::fs::write(&authority_path, b"not-json")
            .expect("write corrupt credential authority store");
        let mgr = SessionManager::new("https://authority-failure.invalid", None);

        let result = mgr.token_for(AuthRequirement::TokenRequired).await;

        let error = result.expect_err("credential authority failure must remain an error");
        assert_eq!(
            error.error_code(),
            "credential_storage",
            "credential authority failure must retain its local-storage classification: {error:?}"
        );
    }

    #[tokio::test]
    async fn session_required_reports_refresh_storage_failure_instead_of_session_expired() {
        let (_home, _env) = token_classify_isolate();
        let authority_path = crate::credential_authority::path_for_test()
            .expect("credential authority path should resolve");
        std::fs::create_dir_all(
            authority_path
                .parent()
                .expect("credential authority path should have parent"),
        )
        .expect("create credential authority directory");
        std::fs::write(&authority_path, b"not-json")
            .expect("write corrupt credential authority store");
        let mgr = manager_with(TokenSource::StoredSession, "stored-access");
        mgr.state
            .cached
            .write()
            .expect("cached session lock should be available")
            .as_mut()
            .expect("cached session should exist")
            .refresh_state = RefreshState::Unchecked;

        let result = mgr.token_for(AuthRequirement::SessionRequired).await;

        let error = result.expect_err("refresh storage failure must remain an error");
        assert_eq!(
            error.error_code(),
            "credential_storage",
            "refresh storage failure must retain its local-storage classification: {error:?}"
        );
    }

    #[tokio::test]
    async fn session_required_errs_for_explicit_flag() {
        let mgr = manager_with(TokenSource::ExplicitFlag, "explicit-tok");
        let res = mgr.token_for(AuthRequirement::SessionRequired).await;
        assert!(matches!(res, Err(LpmError::SessionExpired)));
    }

    #[tokio::test]
    async fn session_required_errs_for_env_var() {
        let mgr = manager_with(TokenSource::EnvVar, "env-tok");
        let res = mgr.token_for(AuthRequirement::SessionRequired).await;
        assert!(matches!(res, Err(LpmError::SessionExpired)));
    }

    #[tokio::test]
    async fn session_required_errs_for_ci_token() {
        let mgr = manager_with(TokenSource::CiToken, "ci-tok");
        let res = mgr.token_for(AuthRequirement::SessionRequired).await;
        assert!(matches!(res, Err(LpmError::SessionExpired)));
    }

    #[tokio::test]
    async fn session_required_ok_for_stored_session() {
        let mgr = manager_with(TokenSource::StoredSession, "session-tok");
        let res = mgr.token_for(AuthRequirement::SessionRequired).await;
        let secret = res.expect("session source should satisfy SessionRequired");
        assert_eq!(secret.unwrap().expose_secret(), "session-tok");
    }

    #[tokio::test]
    async fn token_required_ok_for_any_source() {
        for source in [
            TokenSource::ExplicitFlag,
            TokenSource::EnvVar,
            TokenSource::StoredSession,
            TokenSource::CiToken,
        ] {
            let mgr = manager_with(source, "tok");
            let res = mgr.token_for(AuthRequirement::TokenRequired).await;
            let secret = res.expect("any source satisfies TokenRequired");
            assert_eq!(secret.unwrap().expose_secret(), "tok");
        }
    }

    #[tokio::test]
    async fn empty_token_value_yields_none_or_auth_required() {
        // Empty tokens must never surface as Some("") — the cached
        // value is filtered. Build a manager with an empty secret
        // through the public constructor by simulating an env source.
        let mgr = manager_with(TokenSource::EnvVar, "");

        assert!(matches!(
            mgr.token_for(AuthRequirement::AnonymousAllowed).await,
            Ok(None)
        ));
        assert!(matches!(
            mgr.token_for(AuthRequirement::TokenRequired).await,
            Err(LpmError::AuthRequired)
        ));
        assert!(matches!(
            mgr.token_for(AuthRequirement::SessionRequired).await,
            Err(LpmError::SessionExpired)
        ));
    }

    #[tokio::test]
    async fn refresh_rejects_non_session_sources() {
        for source in [
            TokenSource::ExplicitFlag,
            TokenSource::EnvVar,
            TokenSource::CiToken,
        ] {
            let mgr = manager_with(source, "tok");
            let res = mgr.refresh_now().await;
            assert!(
                matches!(res, Err(LpmError::SessionExpired)),
                "refresh_now must refuse {source:?}"
            );
        }
    }

    #[tokio::test]
    async fn refresh_rejects_when_no_cached_token() {
        let mgr = manager_empty();
        assert!(matches!(
            mgr.refresh_now().await,
            Err(LpmError::SessionExpired)
        ));
    }

    #[test]
    fn current_source_observable() {
        let mgr = manager_with(TokenSource::StoredSession, "tok");
        assert_eq!(
            mgr.current_source().unwrap(),
            Some(TokenSource::StoredSession)
        );

        let empty = manager_empty();
        assert_eq!(empty.current_source().unwrap(), None);
    }

    #[test]
    fn has_token_reflects_cache() {
        assert!(
            manager_with(TokenSource::StoredSession, "tok")
                .has_token()
                .unwrap()
        );
        assert!(!manager_with(TokenSource::EnvVar, "").has_token().unwrap());
        assert!(!manager_empty().has_token().unwrap());
    }

    /// Lazy keychain classification helper.
    ///
    /// When `SessionManager::new` is called with no explicit token and
    /// no `LPM_TOKEN` env var, the eager path returns `None` and the
    /// classification bit stays `false`. `current_bearer_for_bridge`
    /// (the startup-only peek) must NOT trigger keychain classification;
    /// callers that need the answer for an actual request (e.g.
    /// `current_bearer_lazy`, `has_token`, `token_for`) must.
    ///
    /// Build a scoped env that makes the keychain path a safe no-op:
    /// LPM_FORCE_FILE_AUTH=1 causes `get_token` / `get_refresh_token`
    /// to skip the keychain, and an isolated HOME keeps file-auth
    /// writes off the host.
    #[derive(Clone, Copy)]
    enum CiTokenTestEnv {
        Cleared,
        GitHubOidc,
        VercelOidc,
        VercelOidcFile,
    }

    fn token_classify_isolate_with_lpm_token(
        lpm_token: Option<&str>,
        ci_env: CiTokenTestEnv,
    ) -> (tempfile::TempDir, crate::test_env::ScopedEnv) {
        let tempdir = tempfile::tempdir().expect("create test home tempdir");
        let mut vercel_oidc_file = None;
        let (ci, github_oidc, gitlab_oidc, bitbucket_oidc, vercel_oidc) = match ci_env {
            CiTokenTestEnv::Cleared => (None, None, None, None, None),
            CiTokenTestEnv::VercelOidcFile => {
                vercel_oidc_file = Some(tempdir.path().join("vercel-oidc-token").into_os_string());
                (Some("1".into()), None, None, None, None)
            }
            CiTokenTestEnv::GitHubOidc => (
                Some("true".into()),
                Some("github-oidc-token".into()),
                None,
                None,
                None,
            ),
            // Vercel sets CI=1 in builds.
            CiTokenTestEnv::VercelOidc => (
                Some("1".into()),
                None,
                None,
                None,
                Some("vercel-oidc-token".into()),
            ),
        };
        let scoped = crate::test_env::ScopedEnv::update([
            ("HOME", Some(tempdir.path().as_os_str().to_owned())),
            (
                "LPM_HOME",
                Some(tempdir.path().join(".lpm").into_os_string()),
            ),
            ("LPM_FORCE_FILE_AUTH", Some("1".into())),
            ("LPM_TOKEN", lpm_token.map(std::ffi::OsString::from)),
            ("CI", ci),
            ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", github_oidc),
            ("CI_JOB_JWT_V2", gitlab_oidc),
            ("BITBUCKET_STEP_OIDC_TOKEN", bitbucket_oidc),
            ("VERCEL_OIDC_TOKEN", vercel_oidc),
            ("VERCEL_OIDC_TOKEN_FILE", vercel_oidc_file),
        ]);
        (tempdir, scoped)
    }

    fn token_classify_isolate() -> (tempfile::TempDir, crate::test_env::ScopedEnv) {
        token_classify_isolate_with_lpm_token(None, CiTokenTestEnv::Cleared)
    }

    #[test]
    fn clear_session_drops_cached_bearer_when_expiry_metadata_is_corrupt() {
        let (home, _env) = token_classify_isolate();
        let registry = "https://rejected-session.invalid";
        crate::set_token(registry, "rejected-access").expect("access token should store");
        crate::set_refresh_token(registry, "rejected-refresh").expect("refresh token should store");

        let manager = SessionManager::new(registry, None);
        assert_eq!(
            manager.current_bearer_lazy().unwrap().as_deref(),
            Some("rejected-access")
        );

        let metadata_path = home.path().join(".lpm").join(".token-expiry.json");
        std::fs::write(&metadata_path, b"not-json").expect("corrupt expiry metadata");

        assert!(manager.clear_session().is_err());
        assert_eq!(crate::get_stored_access_token(registry), None);
        assert_eq!(crate::get_refresh_token(registry), None);
        assert_eq!(manager.current_bearer_lazy().unwrap(), None);
    }

    #[test]
    fn rereading_stored_credentials_finds_a_login_made_after_the_first_lookup() {
        let _env = token_classify_isolate();
        let registry = "https://later-login.invalid";
        let manager = SessionManager::new(registry, None);
        assert_eq!(manager.current_bearer_lazy().unwrap(), None);

        crate::set_token(registry, "later-access").expect("access token should store");
        crate::set_refresh_token(registry, "later-refresh").expect("refresh token should store");
        assert_eq!(
            manager.current_bearer_lazy().unwrap(),
            None,
            "a manager reads stored credentials once until asked to read them again"
        );

        assert!(manager.reread_stored_credentials().unwrap());
        assert_eq!(
            manager.current_bearer_lazy().unwrap().as_deref(),
            Some("later-access")
        );
        assert_eq!(
            manager.current_source().unwrap(),
            Some(TokenSource::StoredSession)
        );
    }

    #[test]
    fn rereading_stored_credentials_forgets_a_login_removed_after_the_first_lookup() {
        let _env = token_classify_isolate();
        let registry = "https://later-logout.invalid";
        crate::set_token(registry, "removed-access").expect("access token should store");
        crate::set_refresh_token(registry, "removed-refresh").expect("refresh token should store");
        let manager = SessionManager::new(registry, None);
        assert_eq!(
            manager.current_bearer_lazy().unwrap().as_deref(),
            Some("removed-access")
        );

        crate::clear_login_state(registry).expect("logout should clear stored state");
        assert!(manager.reread_stored_credentials().unwrap());

        assert_eq!(manager.current_bearer_lazy().unwrap(), None);
    }

    #[test]
    fn rereading_stored_credentials_leaves_no_moment_without_a_login() {
        let _env = token_classify_isolate();
        let registry = "https://concurrent-reread.invalid";
        crate::set_token(registry, "first-access").expect("access token should store");
        crate::set_refresh_token(registry, "first-refresh").expect("refresh token should store");
        let manager = SessionManager::new(registry, None);
        assert_eq!(
            manager.current_bearer_lazy().unwrap().as_deref(),
            Some("first-access")
        );
        crate::set_token(registry, "second-access").expect("access token should store");

        manager.reread_stored_credentials().unwrap();

        // A request that classified before the re-read reads the cache
        // without classifying again, so the cache must already hold a login.
        assert_eq!(
            manager.current_bearer_for_bridge().as_deref(),
            Some("second-access")
        );
        assert!(manager.state.classified.load(Ordering::Acquire));
    }

    #[test]
    fn a_refresh_waiting_on_credential_storage_leaves_the_async_worker_free() {
        let _env = token_classify_isolate();
        let registry = "https://blocked-store.invalid";
        crate::set_token(registry, "stored-access").expect("access token should store");
        crate::set_refresh_token(registry, "stored-refresh").expect("refresh token should store");
        let manager = std::sync::Arc::new(SessionManager::new(registry, None));
        assert_eq!(
            manager.current_source().unwrap(),
            Some(TokenSource::StoredSession)
        );
        let lock_path = crate::session_lock_path("lpm-auth://credential-store").unwrap();
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            lpm_common::paths::with_exclusive_lock(lock_path, || {
                held_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                Ok::<_, LpmError>(())
            })
        });
        held_rx.recv().unwrap();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();

        let refreshing = {
            let manager = std::sync::Arc::clone(&manager);
            runtime.spawn(async move { manager.refresh_now().await })
        };
        std::thread::sleep(std::time::Duration::from_millis(200));
        let (ran_tx, ran_rx) = std::sync::mpsc::channel();
        runtime.spawn(async move { ran_tx.send(()).unwrap() });
        let other_task_ran = ran_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .is_ok();
        release_tx.send(()).unwrap();
        holder.join().unwrap().unwrap();
        let _ = runtime.block_on(refreshing);
        runtime.shutdown_timeout(std::time::Duration::from_secs(5));

        assert!(
            other_task_ran,
            "a task must run while a refresh waits on credential storage"
        );
    }

    #[test]
    fn rereading_stored_credentials_keeps_an_explicit_token() {
        let _env = token_classify_isolate();
        let registry = "https://explicit-token.invalid";
        crate::set_token(registry, "stored-access").expect("access token should store");
        let manager = SessionManager::new(registry, Some("flag-token".into()));

        assert!(!manager.reread_stored_credentials().unwrap());

        assert_eq!(
            manager.current_bearer_lazy().unwrap().as_deref(),
            Some("flag-token")
        );
        assert_eq!(
            manager.current_source().unwrap(),
            Some(TokenSource::ExplicitFlag)
        );
    }

    #[test]
    fn bridge_peek_does_not_classify() {
        let _env = token_classify_isolate();
        let mgr = SessionManager::new("https://example.invalid", None);
        // Sanity: isolated env means no tokens anywhere, so the eager
        // classification returned None.
        assert_eq!(mgr.current_source_peek(), None);
        // The bridge peek must not flip classified. After calling it,
        // a peer that calls a lazy method will still see the bit as
        // false and run `classify_keychain_sources`.
        let _ = mgr.current_bearer_for_bridge();
        assert!(
            !mgr.state.classified.load(Ordering::Acquire),
            "current_bearer_for_bridge must not trigger keychain classification"
        );
    }

    #[test]
    fn lazy_bearer_triggers_classification() {
        let _env = token_classify_isolate();
        let mgr = SessionManager::new("https://example.invalid", None);
        assert!(!mgr.state.classified.load(Ordering::Acquire));
        // Calling the lazy variant must run ensure_classified once.
        let _ = mgr.current_bearer_lazy();
        assert!(
            mgr.state.classified.load(Ordering::Acquire),
            "current_bearer_lazy must trigger classification"
        );
        // Idempotent — a second call stays on the atomic-load fast path.
        let _ = mgr.current_bearer_lazy();
        assert!(mgr.state.classified.load(Ordering::Acquire));
    }

    #[test]
    fn diagnostic_storage_status_reuses_the_classified_access_backend() {
        let _env = token_classify_isolate();
        let registry = "https://diagnostic-storage.invalid";
        crate::set_token(registry, "stored-access").unwrap();
        crate::set_refresh_token(registry, "stored-refresh").unwrap();
        let manager = SessionManager::new(registry, None);

        assert_eq!(
            manager.current_source().unwrap(),
            Some(TokenSource::StoredSession)
        );
        assert_eq!(
            manager.diagnostic_storage_status(),
            crate::AuthStorageStatus::from_backend(
                crate::AuthStorageBackend::EncryptedFileFallback
            )
        );
    }

    #[test]
    fn encrypted_file_access_token_read_emits_no_keychain_notice() {
        let _env = token_classify_isolate();
        let registry = "https://notice-access.invalid";
        crate::set_token(registry, "stored-access").expect("access token should store");

        let notices = Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured = Arc::clone(&notices);
        let mgr =
            SessionManager::new(registry, None).with_auth_storage_access_notice(move |kind| {
                captured.lock().unwrap().push(kind);
            });

        assert_eq!(
            mgr.current_bearer_lazy().unwrap().as_deref(),
            Some("stored-access")
        );
        assert_eq!(
            mgr.current_bearer_lazy().unwrap().as_deref(),
            Some("stored-access")
        );
        assert_eq!(
            notices.lock().unwrap().as_slice(),
            &[],
            "encrypted-file reads cannot display a macOS Keychain permission sheet",
        );
    }

    #[test]
    fn encrypted_file_refresh_only_recovery_emits_no_keychain_notice() {
        let _env = token_classify_isolate();
        let registry = "https://notice-refresh-only.invalid";
        crate::set_refresh_token(registry, "stored-refresh").unwrap();

        let notices = Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured = Arc::clone(&notices);
        let mgr =
            SessionManager::new(registry, None).with_auth_storage_access_notice(move |kind| {
                captured.lock().unwrap().push(kind);
            });

        assert_eq!(mgr.current_bearer_lazy().unwrap(), None);
        assert_eq!(
            notices.lock().unwrap().as_slice(),
            &[],
            "encrypted-file refresh recovery cannot display a macOS Keychain permission sheet",
        );
    }

    #[tokio::test]
    async fn encrypted_file_session_required_check_emits_no_keychain_notice() {
        let _env = token_classify_isolate();
        let registry = "https://notice-session-required.invalid";
        crate::set_token(registry, "stored-access").expect("access token should store");
        crate::set_refresh_token(registry, "stored-refresh").unwrap();

        let notices = Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured = Arc::clone(&notices);
        let mgr =
            SessionManager::new(registry, None).with_auth_storage_access_notice(move |kind| {
                captured.lock().unwrap().push(kind);
            });

        assert_eq!(
            mgr.current_bearer_lazy().unwrap().as_deref(),
            Some("stored-access")
        );
        let first = mgr
            .token_for(AuthRequirement::SessionRequired)
            .await
            .expect("stored refresh token should satisfy SessionRequired");
        assert_eq!(first.unwrap().expose_secret(), "stored-access");
        let second = mgr
            .token_for(AuthRequirement::SessionRequired)
            .await
            .expect("confirmed refresh token should stay cached");
        assert_eq!(second.unwrap().expose_secret(), "stored-access");

        assert_eq!(
            notices.lock().unwrap().as_slice(),
            &[],
            "encrypted-file session checks cannot display a macOS Keychain permission sheet",
        );
    }

    #[tokio::test]
    async fn stored_access_without_refresh_stays_a_non_refreshable_session() {
        let _env = token_classify_isolate();
        let registry = "https://defer-refresh.invalid";
        crate::set_token(registry, "stored-access").expect("access token should store");

        let mgr = SessionManager::new(registry, None);
        assert_eq!(
            mgr.current_bearer_lazy().unwrap().as_deref(),
            Some("stored-access")
        );
        assert_eq!(
            mgr.cached_source_and_refresh_state(),
            Some((TokenSource::StoredSession, RefreshState::Unchecked)),
            "ordinary bearer reads must not inspect the refresh token"
        );

        let result = mgr.token_for(AuthRequirement::SessionRequired).await;
        assert!(matches!(result, Err(LpmError::SessionExpired)));
        assert_eq!(
            mgr.cached_source_and_refresh_state(),
            Some((TokenSource::StoredSession, RefreshState::NotRefreshable)),
            "session-required reads must retain the current source while marking it non-refreshable"
        );
    }

    #[tokio::test]
    async fn token_required_uses_valid_stored_access_without_refresh_metadata() {
        let _env = token_classify_isolate();
        let registry = "https://stored-access.invalid";
        crate::set_token(registry, "valid-stored-access").expect("access token should store");
        let manager = SessionManager::new(registry, None);

        let bearer = manager
            .bearer_string_for(AuthRequirement::TokenRequired)
            .await
            .expect("an access-only stored credential remains a valid bearer");

        assert_eq!(bearer, "valid-stored-access");
    }

    #[tokio::test]
    async fn session_required_confirms_refresh_for_stored_access_bearer() {
        let _env = token_classify_isolate();
        let registry = "https://confirm-refresh.invalid";
        crate::set_token(registry, "stored-access").expect("access token should store");
        crate::set_refresh_token(registry, "stored-refresh").unwrap();

        let mgr = SessionManager::new(registry, None);
        assert_eq!(
            mgr.current_bearer_lazy().unwrap().as_deref(),
            Some("stored-access")
        );
        assert_eq!(
            mgr.cached_source_and_refresh_state(),
            Some((TokenSource::StoredSession, RefreshState::Unchecked))
        );

        let result = mgr
            .token_for(AuthRequirement::SessionRequired)
            .await
            .expect("stored refresh token should satisfy SessionRequired");
        assert_eq!(result.unwrap().expose_secret(), "stored-access");
        assert_eq!(
            mgr.cached_source_and_refresh_state(),
            Some((TokenSource::StoredSession, RefreshState::Available))
        );
    }

    #[test]
    fn eager_env_token_classifies_immediately() {
        // When LPM_TOKEN is set, eager classification should succeed
        // and `classified` should start as `true` — the keychain never
        // needs to be consulted.
        let _env =
            token_classify_isolate_with_lpm_token(Some("env-token-value"), CiTokenTestEnv::Cleared);
        let mgr = SessionManager::new("https://example.invalid", None);
        assert!(
            mgr.state.classified.load(Ordering::Acquire),
            "LPM_TOKEN in env must produce eager-classified state"
        );
        assert_eq!(mgr.current_source_peek(), Some(TokenSource::EnvVar));
    }

    #[test]
    fn eager_ci_env_token_classifies_immediately() {
        let _env = token_classify_isolate_with_lpm_token(
            Some("ci-token-value"),
            CiTokenTestEnv::GitHubOidc,
        );
        let mgr = SessionManager::new("https://example.invalid", None);
        assert!(
            mgr.state.classified.load(Ordering::Acquire),
            "CI-issued LPM_TOKEN must produce eager-classified state"
        );
        assert_eq!(mgr.current_source_peek(), Some(TokenSource::CiToken));
    }

    #[test]
    fn env_token_in_a_vercel_build_classifies_as_a_ci_token() {
        for ci_env in [CiTokenTestEnv::VercelOidc, CiTokenTestEnv::VercelOidcFile] {
            let _env = token_classify_isolate_with_lpm_token(Some("ci-token-value"), ci_env);
            let mgr = SessionManager::new("https://example.invalid", None);
            assert_eq!(mgr.current_source_peek(), Some(TokenSource::CiToken));
        }
    }

    #[tokio::test]
    async fn stored_session_only_ignores_the_environment_credential() {
        let (_home, _env) =
            token_classify_isolate_with_lpm_token(Some("env-token"), CiTokenTestEnv::Cleared);
        let registry = "https://stored-session.invalid";
        crate::set_token(registry, "stored-access").expect("access token should store");
        crate::set_refresh_token(registry, "stored-refresh").unwrap();
        crate::set_session_access_token_expiry(registry, "2099-01-01T00:00:00Z");
        let mgr = SessionManager::new(registry, None);

        assert_eq!(mgr.current_source_peek(), Some(TokenSource::EnvVar));
        assert_eq!(
            mgr.stored_session_only()
                .bearer_string_for(AuthRequirement::SessionRequired)
                .await
                .expect("stored session should resolve"),
            "stored-access"
        );
    }

    #[test]
    fn explicit_flag_bypasses_keychain() {
        let _env = token_classify_isolate();
        let mgr = SessionManager::new(
            "https://example.invalid",
            Some("flag-token-value".to_string()),
        );
        assert!(
            mgr.state.classified.load(Ordering::Acquire),
            "--token value must produce eager-classified state"
        );
        assert_eq!(mgr.current_source_peek(), Some(TokenSource::ExplicitFlag));
        // The bridge peek surfaces the flag bearer synchronously.
        assert_eq!(
            mgr.current_bearer_for_bridge().as_deref(),
            Some("flag-token-value")
        );
    }

    /// When the access token is missing but the refresh token is
    /// still present, the manager must classify as `StoredSession`
    /// with an empty placeholder secret so `current_source()`
    /// returns `Some(StoredSession)` and `refresh_now()` is allowed
    /// to attempt the exchange.
    #[tokio::test]
    async fn refresh_only_state_classifies_as_stored_session_with_empty_secret() {
        // Use a synthetic CachedToken to verify the contract that
        // `classify_initial_token` is required to produce. Validating
        // the helper directly would touch keychain/disk; this asserts
        // the post-classification state instead.
        let mgr = manager_with(TokenSource::StoredSession, "");
        assert_eq!(
            mgr.current_source().unwrap(),
            Some(TokenSource::StoredSession),
            "refresh-only state must observably be StoredSession so refresh_now can proceed"
        );
        assert!(
            !mgr.has_token().unwrap(),
            "refresh-only state must not surface a usable bearer until refresh succeeds"
        );
        // Anonymous-allowed lookups return None (no bearer to enrich
        // with) — bridge skips `with_token` and the request goes out
        // anonymous, which the registry will 401, triggering the
        // recovery path.
        let res = mgr.token_for(AuthRequirement::AnonymousAllowed).await;
        assert!(matches!(res, Ok(None)));
    }
}

#[cfg(test)]
mod refresh_http_tests {
    //! Integration-shaped tests for the silent-refresh HTTP round-trip.
    //!
    //! These tests stand up a real `wiremock` server, so they verify
    //! the request shape, single-flight behavior, and the rotated
    //! refresh-token persistence path end-to-end.

    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::Barrier;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    #[derive(Clone)]
    struct RotatingRefreshResponder {
        calls: Arc<AtomicUsize>,
    }

    impl Respond for RotatingRefreshResponder {
        fn respond(&self, _request: &Request) -> ResponseTemplate {
            if self.calls.fetch_add(1, AtomicOrdering::SeqCst) == 0 {
                ResponseTemplate::new(200)
                    .set_delay(std::time::Duration::from_millis(50))
                    .set_body_json(serde_json::json!({
                        "token": "at-rotated",
                        "refreshToken": "rt-rotated",
                        "expiresAt": "2099-01-01T00:00:00Z",
                    }))
            } else {
                ResponseTemplate::new(401).set_delay(std::time::Duration::from_millis(150))
            }
        }
    }

    #[derive(Clone)]
    struct BreakCredentialStoreBeforeSuccess {
        credentials_path: std::path::PathBuf,
    }

    impl Respond for BreakCredentialStoreBeforeSuccess {
        fn respond(&self, _request: &Request) -> ResponseTemplate {
            std::fs::remove_file(&self.credentials_path)
                .expect("remove credential file before refresh response");
            std::fs::create_dir(&self.credentials_path)
                .expect("replace credential file with an unwritable directory");
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "at-rotated",
                "refreshToken": "rt-rotated",
                "expiresAt": "2099-01-01T00:00:00Z",
            }))
        }
    }

    #[derive(Clone)]
    struct PeerRotationBeforeUnauthorized {
        registry_url: String,
    }

    impl Respond for PeerRotationBeforeUnauthorized {
        fn respond(&self, _request: &Request) -> ResponseTemplate {
            crate::persist_refresh_backed_session_unlocked(
                &self.registry_url,
                "at-peer",
                "rt-peer",
                "2099-01-01T00:00:00Z",
            )
            .expect("peer rotation should persist");
            ResponseTemplate::new(401)
        }
    }

    #[derive(Clone)]
    struct AccessOnlyPeerRotationBeforeUnauthorized {
        registry_url: String,
    }

    impl Respond for AccessOnlyPeerRotationBeforeUnauthorized {
        fn respond(&self, _request: &Request) -> ResponseTemplate {
            crate::set_token(&self.registry_url, "at-peer")
                .expect("peer access-token rotation should persist");
            crate::set_session_access_token_expiry(&self.registry_url, "2099-01-01T00:00:00Z");
            ResponseTemplate::new(401)
        }
    }

    #[derive(Clone)]
    struct RefreshOnlyPeerRotationBeforeUnauthorized {
        registry_url: String,
    }

    impl Respond for RefreshOnlyPeerRotationBeforeUnauthorized {
        fn respond(&self, _request: &Request) -> ResponseTemplate {
            crate::set_refresh_token(&self.registry_url, "rt-peer")
                .expect("peer refresh-token rotation should persist");
            ResponseTemplate::new(401)
        }
    }

    #[derive(Clone)]
    struct DelayedSuccessfulRefresh {
        calls: Arc<AtomicUsize>,
    }

    impl Respond for DelayedSuccessfulRefresh {
        fn respond(&self, _request: &Request) -> ResponseTemplate {
            self.calls.fetch_add(1, AtomicOrdering::SeqCst);
            ResponseTemplate::new(200)
                .set_delay(std::time::Duration::from_millis(250))
                .set_body_json(serde_json::json!({
                    "token": "at-rotated",
                    "refreshToken": "rt-rotated",
                    "expiresAt": "2099-01-01T00:00:00Z",
                }))
        }
    }

    /// Per-test isolation guard. Each test gets:
    ///
    /// - A unique `HOME` pointing at a fresh tempdir, so the
    ///   encrypted-file fallback path lands in its own directory.
    /// - `LPM_FORCE_FILE_AUTH=1`, which makes the storage layer
    ///   skip the keychain entirely.
    ///
    /// `ScopedEnv` uses a global mutex internally, so concurrent
    /// tests serialize through env mutations rather than racing on
    /// the real keychain. The tempdir + scoped env are both held in
    /// the returned guard for the duration of the test.
    struct IsolatedTestEnv {
        _tempdir: tempfile::TempDir,
        _scoped_env: crate::test_env::ScopedEnv,
    }

    fn isolate_test_env() -> IsolatedTestEnv {
        let tempdir = tempfile::tempdir().expect("create test home tempdir");
        let scoped = crate::test_env::ScopedEnv::set([
            ("HOME", tempdir.path().as_os_str().to_owned()),
            ("LPM_HOME", tempdir.path().join(".lpm").into_os_string()),
            ("LPM_FORCE_FILE_AUTH", "1".into()),
        ]);
        IsolatedTestEnv {
            _tempdir: tempdir,
            _scoped_env: scoped,
        }
    }

    /// Build a manager pointed at the wiremock server, pre-loaded with
    /// a `StoredSession` source whose refresh token is in *real* local
    /// encrypted-file storage scoped to the server URL — so the round
    /// trip exercises the full persistence path.
    ///
    /// **Caller must hold an `IsolatedTestEnv` guard for the duration
    /// of the test** so the writes land in a per-test temp HOME and
    /// don't escape into the user's keychain.
    fn manager_for(server_url: &str) -> SessionManager {
        manager_for_tracked(server_url, &crate::refresh_exchanges::SESSION_REFRESHES)
    }

    /// [`manager_for`] with `refresh_exchanges` counting its refreshes.
    fn manager_for_tracked(
        server_url: &str,
        refresh_exchanges: &'static crate::refresh_exchanges::RefreshExchanges,
    ) -> SessionManager {
        crate::set_refresh_token(server_url, "rt-original").unwrap();

        // classified=true so the pre-seeded `cached` StoredSession value is
        // authoritative without triggering `classify_keychain_sources`
        // (which would overwrite from the keychain the test doesn't want
        // to touch).
        SessionManager::from_state(SessionState {
            registry_url: server_url.to_string(),
            cached: RwLock::new(Some(CachedToken {
                secret: SecretString::from("at-stale".to_string()),
                source: TokenSource::StoredSession,
                refresh_state: RefreshState::Available,
                storage_backend: None,
            })),
            classified: AtomicBool::new(true),
            classify_lock: std::sync::Mutex::new(()),
            refresh_generation: AtomicU64::new(0),
            refresh_lock: Arc::new(Mutex::new(())),
            refresh_client: std::sync::Mutex::new(RefreshClient::default()),
            auth_storage_notice: RwLock::new(None),
            auth_storage_notice_bits: AtomicU8::new(0),
            persists_refreshed_session: true,
            unsaved_rotation: std::sync::Mutex::new(None),
            refresh_exchanges,
        })
    }

    /// A tracker of its own, so that closing it for an exit affects this
    /// test alone.
    fn own_refresh_exchanges() -> &'static crate::refresh_exchanges::RefreshExchanges {
        Box::leak(Box::new(crate::refresh_exchanges::RefreshExchanges::new()))
    }

    /// A Registry that rotates the session after `delay`, once.
    async fn delayed_refresh_server(delay: std::time::Duration) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/cli/refresh"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({
                        "token": "at-rotated",
                        "refreshToken": "rt-rotated",
                        "expiresAt": "2099-01-01T00:00:00Z",
                    }))
                    .set_delay(delay),
            )
            .expect(1)
            .mount(&server)
            .await;
        server
    }

    async fn wait_for_the_refresh_request(server: &MockServer) {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while server
                .received_requests()
                .await
                .unwrap_or_default()
                .is_empty()
            {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the refresh must reach the Registry");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn the_exit_waits_for_a_refresh_storing_its_session_even_from_the_only_worker() {
        let server = delayed_refresh_server(std::time::Duration::from_millis(300)).await;
        let _isolated = isolate_test_env();
        let exchanges = own_refresh_exchanges();
        let session = Arc::new(manager_for_tracked(&server.uri(), exchanges));
        let refresh = tokio::spawn({
            let session = Arc::clone(&session);
            async move { session.refresh_now().await }
        });
        wait_for_the_refresh_request(&server).await;

        let outcome = tokio::spawn(async move {
            exchanges.finish_before_exit(std::time::Duration::from_secs(3), || {})
        })
        .await
        .unwrap();

        assert_eq!(outcome, crate::refresh_exchanges::RefreshesAtExit::Finished);
        assert_eq!(
            crate::get_refresh_token(&server.uri()).as_deref(),
            Some("rt-rotated")
        );
        refresh.await.unwrap().expect("the refresh succeeds");
    }

    /// A revocation keeps the rotated pair in memory, which the exit loses
    /// anyway, so there is nothing to wait for.
    #[tokio::test]
    async fn a_revocation_refresh_never_holds_up_the_exit() {
        let server = delayed_refresh_server(std::time::Duration::from_millis(300)).await;
        let _isolated = isolate_test_env();
        let exchanges = own_refresh_exchanges();
        let session =
            Arc::new(manager_for_tracked(&server.uri(), exchanges).stored_session_for_revocation());
        let refresh = tokio::spawn({
            let session = Arc::clone(&session);
            async move { session.refresh_now().await }
        });
        wait_for_the_refresh_request(&server).await;

        assert_eq!(
            exchanges.finish_before_exit(std::time::Duration::from_millis(200), || {
                panic!("a revocation's refresh stores nothing to wait for")
            }),
            crate::refresh_exchanges::RefreshesAtExit::Idle
        );
        refresh
            .await
            .unwrap()
            .expect("the revocation's refresh succeeds");
    }

    async fn spawn_chunked_refresh_server(body: Vec<u8>) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind chunked refresh server");
        let address = listener.local_addr().expect("read chunked server address");
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept refresh request");
            let mut request = Vec::with_capacity(1024);
            let mut scratch = [0_u8; 1024];
            loop {
                let count = stream
                    .read(&mut scratch)
                    .await
                    .expect("read refresh request");
                if count == 0 {
                    return;
                }
                request.extend_from_slice(&scratch[..count]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }

            if stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n",
                )
                .await
                .is_err()
            {
                return;
            }
            for chunk in body.chunks(4096) {
                let prefix = format!("{:X}\r\n", chunk.len());
                if stream.write_all(prefix.as_bytes()).await.is_err()
                    || stream.write_all(chunk).await.is_err()
                    || stream.write_all(b"\r\n").await.is_err()
                {
                    return;
                }
            }
            let _ = stream.write_all(b"0\r\n\r\n").await;
        });

        (format!("http://{address}"), task)
    }

    /// Rotates to a new pair on every refresh: `at-1`/`rt-1`, `at-2`/`rt-2`, …
    struct EveryCallRotates {
        calls: Arc<AtomicUsize>,
    }

    impl Respond for EveryCallRotates {
        fn respond(&self, _request: &Request) -> ResponseTemplate {
            let call = self.calls.fetch_add(1, AtomicOrdering::SeqCst) + 1;
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": format!("at-{call}"),
                "refreshToken": format!("rt-{call}"),
                "expiresAt": "2099-01-01T00:00:00Z",
            }))
        }
    }

    /// A refresh client source that counts the builders it hands out.
    struct CountingRefreshClientSource {
        builds: Arc<AtomicUsize>,
    }

    impl RefreshClientSource for CountingRefreshClientSource {
        fn refresh_client_builder<'a>(
            &'a self,
            _url: &'a str,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<reqwest::ClientBuilder, LpmError>>
                    + Send
                    + 'a,
            >,
        > {
            self.builds.fetch_add(1, AtomicOrdering::SeqCst);
            Box::pin(async { Ok(lpm_http::client_builder()) })
        }
    }

    #[tokio::test]
    async fn a_silent_refresh_does_not_follow_a_redirect_to_another_origin() {
        let elsewhere = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/cli/refresh"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "at-elsewhere",
                "refreshToken": "rt-elsewhere",
                "expiresAt": "2099-01-01T00:00:00Z",
            })))
            .mount(&elsewhere)
            .await;
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/cli/refresh"))
            .respond_with(
                ResponseTemplate::new(307)
                    .insert_header("location", format!("{}/api/cli/refresh", elsewhere.uri())),
            )
            .mount(&server)
            .await;

        let _isolated = isolate_test_env();
        let mgr = manager_for(&server.uri());

        let error = mgr
            .refresh_now()
            .await
            .expect_err("a refresh redirected elsewhere fails");
        assert!(
            elsewhere.received_requests().await.unwrap().is_empty(),
            "the refresh token must not leave the registry's origin"
        );
        assert!(
            error
                .to_string()
                .contains("redirected the session refresh to another origin"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_silent_refresh_answered_with_a_redirect_it_cant_follow_isnt_called_cross_origin() {
        for (status, location) in [
            (300, "/api/cli/refresh"),
            (307, "http://[::1"),
            (304, "https://elsewhere.example/api/cli/refresh"),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/api/cli/refresh"))
                .respond_with(ResponseTemplate::new(status).insert_header("location", location))
                .mount(&server)
                .await;

            let _isolated = isolate_test_env();
            let mgr = manager_for(&server.uri());

            let error = mgr
                .refresh_now()
                .await
                .expect_err("a refresh answered with a redirect it can't follow fails");
            assert!(
                matches!(
                    &error,
                    LpmError::Http { status: answered, message }
                        if *answered == status
                            && message.contains("couldn't refresh the session")
                ),
                "{status} to {location}: {error}"
            );
        }
    }

    #[tokio::test]
    async fn a_silent_refresh_follows_as_many_same_origin_redirects_as_any_request() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/cli/refresh"))
            .respond_with(ResponseTemplate::new(307).insert_header("location", "/hop/1"))
            .mount(&server)
            .await;
        for hop in 1..lpm_http::DEFAULT_REDIRECT_LIMIT {
            Mock::given(method("POST"))
                .and(path(format!("/hop/{hop}")))
                .respond_with(
                    ResponseTemplate::new(307)
                        .insert_header("location", format!("/hop/{}", hop + 1)),
                )
                .mount(&server)
                .await;
        }
        Mock::given(method("POST"))
            .and(path(format!("/hop/{}", lpm_http::DEFAULT_REDIRECT_LIMIT)))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "at-after-redirects",
                "refreshToken": "rt-after-redirects",
                "expiresAt": "2099-01-01T00:00:00Z",
            })))
            .mount(&server)
            .await;

        let _isolated = isolate_test_env();
        let mgr = manager_for(&server.uri());

        mgr.refresh_now()
            .await
            .expect("a refresh follows the redirect limit's worth of same-origin hops");
    }

    #[tokio::test]
    async fn a_refresh_client_source_set_after_a_refresh_builds_the_next_refresh_client() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/cli/refresh"))
            .respond_with(EveryCallRotates {
                calls: Arc::new(AtomicUsize::new(0)),
            })
            .mount(&server)
            .await;
        let _isolated = isolate_test_env();
        let mgr = manager_for(&server.uri());
        let first = Arc::new(AtomicUsize::new(0));
        let second = Arc::new(AtomicUsize::new(0));

        mgr.use_refresh_client_source(Arc::new(CountingRefreshClientSource {
            builds: Arc::clone(&first),
        }));
        mgr.refresh_now().await.expect("first refresh");
        mgr.use_refresh_client_source(Arc::new(CountingRefreshClientSource {
            builds: Arc::clone(&second),
        }));
        mgr.refresh_now().await.expect("second refresh");

        assert_eq!(
            (
                first.load(AtomicOrdering::SeqCst),
                second.load(AtomicOrdering::SeqCst)
            ),
            (1, 1),
            "each source builds the refresh client for the refreshes after it was set"
        );
    }

    #[tokio::test]
    async fn refresh_succeeds_and_rotates_secret() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/cli/refresh"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "at-rotated",
                "refreshToken": "rt-rotated",
                "expiresAt": "2099-01-01T00:00:00Z",
            })))
            .mount(&server)
            .await;

        let _isolated = isolate_test_env();
        let mgr = manager_for(&server.uri());
        let new_token = mgr.refresh_now().await.expect("refresh should succeed");
        assert_eq!(new_token.expose_secret(), "at-rotated");
        // Cache is updated.
        let cached = mgr.token_for(AuthRequirement::TokenRequired).await.unwrap();
        assert_eq!(cached.unwrap().expose_secret(), "at-rotated");
    }

    /// A revocation manager keeps the rotated pair in memory, so the next
    /// refresh can't find it in storage: it must wait for the refresh in
    /// flight and reuse its session, not spend the rotated token again.
    #[tokio::test]
    async fn a_refresh_whose_caller_stops_waiting_holds_off_the_next_until_it_finishes() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/cli/refresh"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({
                        "token": "at-rotated",
                        "refreshToken": "rt-rotated",
                        "expiresAt": "2099-01-01T00:00:00Z",
                    }))
                    .set_delay(std::time::Duration::from_millis(300)),
            )
            .expect(1)
            .mount(&server)
            .await;

        let _isolated = isolate_test_env();
        let session = Arc::new(manager_for(&server.uri()).stored_session_for_revocation());
        let first = tokio::spawn({
            let session = Arc::clone(&session);
            async move { session.refresh_now().await }
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while server
                .received_requests()
                .await
                .unwrap_or_default()
                .is_empty()
            {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the first refresh must reach the Registry");
        first.abort();

        let second = session
            .refresh_now()
            .await
            .expect("the next refresh reuses the session the first one rotated to");
        assert_eq!(second.expose_secret(), "at-rotated");
    }

    #[tokio::test]
    async fn a_refresh_whose_caller_stops_waiting_still_stores_the_rotated_session() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/cli/refresh"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({
                        "token": "at-rotated",
                        "refreshToken": "rt-rotated",
                        "expiresAt": "2099-01-01T00:00:00Z",
                    }))
                    .set_delay(std::time::Duration::from_millis(300)),
            )
            .expect(1)
            .mount(&server)
            .await;

        let _isolated = isolate_test_env();
        let mgr = manager_for(&server.uri());
        let gave_up =
            tokio::time::timeout(std::time::Duration::from_millis(50), mgr.refresh_now()).await;
        assert!(gave_up.is_err(), "the caller stops waiting mid-exchange");

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while mgr.state.refresh_generation.load(Ordering::Acquire) == 0 {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the refresh must finish");
        assert_eq!(
            crate::get_refresh_token(&server.uri()).as_deref(),
            Some("rt-rotated")
        );
        assert_eq!(
            crate::get_stored_access_token(&server.uri()).as_deref(),
            Some("at-rotated")
        );
        let cached = mgr.token_for(AuthRequirement::TokenRequired).await.unwrap();
        assert_eq!(cached.unwrap().expose_secret(), "at-rotated");
    }

    #[tokio::test]
    async fn independent_managers_reuse_credentials_rotated_by_a_peer() {
        let server = MockServer::start().await;
        let calls = Arc::new(AtomicUsize::new(0));
        Mock::given(method("POST"))
            .and(path("/api/cli/refresh"))
            .respond_with(RotatingRefreshResponder {
                calls: Arc::clone(&calls),
            })
            .mount(&server)
            .await;

        let _isolated = isolate_test_env();
        let manager_a = manager_for(&server.uri());
        let manager_b = manager_for(&server.uri());
        let barrier = Arc::new(Barrier::new(3));

        let barrier_a = Arc::clone(&barrier);
        let task_a = tokio::spawn(async move {
            barrier_a.wait().await;
            manager_a.refresh_now().await
        });
        let barrier_b = Arc::clone(&barrier);
        let task_b = tokio::spawn(async move {
            barrier_b.wait().await;
            manager_b.refresh_now().await
        });
        barrier.wait().await;

        let result_a = task_a.await.expect("first refresh task should finish");
        let result_b = task_b.await.expect("second refresh task should finish");
        let stored_access = crate::get_token(&server.uri());
        let stored_refresh = crate::get_refresh_token(&server.uri());

        assert!(
            result_a.is_ok()
                && result_b.is_ok()
                && stored_access.as_deref() == Some("at-rotated")
                && stored_refresh.as_deref() == Some("rt-rotated")
                && calls.load(AtomicOrdering::SeqCst) == 1,
            "both managers must reuse one durable rotation: result_a={result_a:?}, result_b={result_b:?}, stored_access={stored_access:?}, stored_refresh={stored_refresh:?}, calls={}",
            calls.load(AtomicOrdering::SeqCst),
        );
    }

    #[tokio::test]
    async fn refresh_does_not_accept_partial_peer_rotation_as_complete() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/cli/refresh"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "at-rotated",
                "refreshToken": "rt-rotated",
                "expiresAt": "2099-01-01T00:00:00Z",
            })))
            .expect(1)
            .mount(&server)
            .await;

        let tempdir = tempfile::tempdir().expect("create test home tempdir");
        let contention_marker = tempdir.path().join("session-lock-contention");
        let _env = crate::test_env::ScopedEnv::set([
            ("HOME", tempdir.path().as_os_str().to_owned()),
            ("LPM_HOME", tempdir.path().join(".lpm").into_os_string()),
            ("LPM_FORCE_FILE_AUTH", "1".into()),
            (
                "LPM_TEST_LOCK_CONTENTION_MARKER",
                contention_marker.as_os_str().to_owned(),
            ),
        ]);
        let manager = manager_for(&server.uri());
        crate::set_token(&server.uri(), "at-stale").expect("seed stored access token");

        let lock_path = crate::session_lock_path(&server.uri()).unwrap();
        let lock_path_for_holder = lock_path.clone();
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            lpm_common::paths::with_exclusive_lock(lock_path_for_holder, || {
                locked_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                Ok::<_, LpmError>(())
            })
            .unwrap();
        });
        locked_rx.recv().unwrap();

        let refresh = tokio::spawn(async move { manager.refresh_now().await });
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !contention_marker.exists() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("refresh must reach the held session lock");
        assert_eq!(
            std::fs::read_to_string(&contention_marker).unwrap(),
            lock_path.to_string_lossy(),
        );

        crate::set_refresh_token(&server.uri(), "rt-peer")
            .expect("simulate durable refresh half of peer rotation");
        release_tx.send(()).unwrap();
        holder.join().unwrap();

        let bearer = refresh
            .await
            .expect("refresh task must finish")
            .expect("partial peer state must be recovered");
        assert_eq!(bearer.expose_secret(), "at-rotated");
    }

    #[tokio::test]
    async fn refresh_rejects_success_without_replacement_refresh_token() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/cli/refresh"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "at-rotated",
                "expiresAt": "2099-01-01T00:00:00Z",
            })))
            .mount(&server)
            .await;

        let _isolated = isolate_test_env();
        let result = manager_for(&server.uri()).refresh_now().await;

        assert!(
            result.is_err(),
            "a rotating refresh response without its replacement token must fail: {result:?}"
        );
    }

    #[tokio::test]
    async fn refresh_rejects_success_that_reuses_consumed_refresh_token() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/cli/refresh"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "at-rotated",
                "refreshToken": "rt-original",
                "expiresAt": "2099-01-01T00:00:00Z",
            })))
            .mount(&server)
            .await;

        let _isolated = isolate_test_env();
        let result = manager_for(&server.uri()).refresh_now().await;

        assert!(
            result.is_err(),
            "a rotating refresh response must replace the consumed refresh token: {result:?}"
        );
        assert_eq!(
            crate::get_refresh_token(&server.uri()).as_deref(),
            Some("rt-original")
        );
    }

    #[tokio::test]
    async fn refresh_rejects_success_with_empty_access_token() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/cli/refresh"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "",
                "refreshToken": "rt-rotated",
                "expiresAt": "2099-01-01T00:00:00Z",
            })))
            .mount(&server)
            .await;

        let _isolated = isolate_test_env();
        let result = manager_for(&server.uri()).refresh_now().await;

        assert!(
            result.is_err(),
            "an empty access token must never become the active bearer: {result:?}"
        );
    }

    #[tokio::test]
    async fn refresh_rejects_success_with_invalid_expiry() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/cli/refresh"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "at-rotated",
                "refreshToken": "rt-rotated",
                "expiresAt": "tomorrow",
            })))
            .mount(&server)
            .await;

        let _isolated = isolate_test_env();
        let result = manager_for(&server.uri()).refresh_now().await;

        assert!(
            result.is_err(),
            "a malformed access-token expiry must fail closed: {result:?}"
        );
    }

    #[tokio::test]
    async fn refresh_rejects_success_with_expired_session() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/cli/refresh"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "at-rotated",
                "refreshToken": "rt-rotated",
                "expiresAt": "2000-01-01T00:00:00Z",
            })))
            .mount(&server)
            .await;

        let _isolated = isolate_test_env();
        let result = manager_for(&server.uri()).refresh_now().await;

        assert!(
            result.is_err(),
            "an already-expired refresh response must not become the active session: {result:?}"
        );
        assert_eq!(
            crate::get_refresh_token(&server.uri()).as_deref(),
            Some("rt-original")
        );
    }

    #[tokio::test]
    async fn refresh_rejects_success_response_above_64_kib() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/cli/refresh"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "at-rotated",
                "refreshToken": "rt-rotated",
                "expiresAt": "2099-01-01T00:00:00Z",
                "padding": "x".repeat(64 * 1024),
            })))
            .mount(&server)
            .await;

        let _isolated = isolate_test_env();
        let result = manager_for(&server.uri()).refresh_now().await;

        assert!(
            matches!(&result, Err(LpmError::Registry(message)) if message.contains("64 KiB")),
            "an oversized refresh response must fail at the byte limit: {result:?}"
        );
    }

    #[tokio::test]
    async fn refresh_rejects_chunked_success_response_above_64_kib() {
        let body = serde_json::to_vec(&serde_json::json!({
            "token": "at-rotated",
            "refreshToken": "rt-rotated",
            "expiresAt": "2099-01-01T00:00:00Z",
            "padding": "x".repeat(64 * 1024),
        }))
        .expect("encode oversized refresh response");
        let (server_url, server_task) = spawn_chunked_refresh_server(body).await;

        let _isolated = isolate_test_env();
        let result = manager_for(&server_url).refresh_now().await;
        server_task.await.expect("chunked refresh server task");

        assert!(
            matches!(&result, Err(LpmError::Registry(message)) if message.contains("64 KiB")),
            "a chunked oversized refresh response must fail at the byte limit: {result:?}"
        );
    }

    #[tokio::test]
    async fn refresh_fails_when_rotated_credentials_cannot_be_persisted() {
        let server = MockServer::start().await;
        let _isolated = isolate_test_env();
        let manager = manager_for(&server.uri());
        Mock::given(method("POST"))
            .and(path("/api/cli/refresh"))
            .respond_with(BreakCredentialStoreBeforeSuccess {
                credentials_path: crate::credentials_path()
                    .expect("credentials path should resolve"),
            })
            .mount(&server)
            .await;

        let result = manager.refresh_now().await;

        assert!(
            result.is_err(),
            "refresh must not report success unless the rotation is durable: {result:?}"
        );
    }

    #[tokio::test]
    async fn refresh_unauthorized_does_not_delete_credentials_rotated_by_a_peer() {
        let server = MockServer::start().await;
        let _isolated = isolate_test_env();
        let manager = manager_for(&server.uri());
        Mock::given(method("POST"))
            .and(path("/api/cli/refresh"))
            .respond_with(PeerRotationBeforeUnauthorized {
                registry_url: server.uri(),
            })
            .mount(&server)
            .await;

        let result = manager.refresh_now().await;
        let stored_access = crate::get_token(&server.uri());
        let stored_refresh = crate::get_refresh_token(&server.uri());

        assert!(
            result.is_err()
                && stored_access.as_deref() == Some("at-peer")
                && stored_refresh.as_deref() == Some("rt-peer"),
            "a rejection of the old refresh token must preserve newer peer credentials: result={result:?}, stored_access={stored_access:?}, stored_refresh={stored_refresh:?}"
        );
    }

    #[tokio::test]
    async fn refresh_unauthorized_preserves_access_token_replaced_by_a_peer() {
        let server = MockServer::start().await;
        let _isolated = isolate_test_env();
        let manager = manager_for(&server.uri());
        crate::set_token(&server.uri(), "at-stale").expect("seed stored access token");
        Mock::given(method("POST"))
            .and(path("/api/cli/refresh"))
            .respond_with(AccessOnlyPeerRotationBeforeUnauthorized {
                registry_url: server.uri(),
            })
            .mount(&server)
            .await;

        let result = manager.refresh_now().await;
        let stored_access = crate::get_token(&server.uri());
        let stored_refresh = crate::get_refresh_token(&server.uri());

        assert!(
            result.is_err()
                && stored_access.as_deref() == Some("at-peer")
                && stored_refresh.is_none()
                && !crate::should_refresh_session_access_token(&server.uri()),
            "a rejected refresh must preserve a peer-replaced access token while removing only the rejected refresh token: result={result:?}, stored_access={stored_access:?}, stored_refresh={stored_refresh:?}"
        );
    }

    #[test]
    fn rejected_refresh_cleanup_preserves_access_replaced_after_comparison() {
        let tempdir = tempfile::tempdir().expect("create test home tempdir");
        let contention_marker = tempdir.path().join("metadata-lock-contention");
        let _env = crate::test_env::ScopedEnv::set([
            ("HOME", tempdir.path().as_os_str().to_owned()),
            ("LPM_HOME", tempdir.path().join(".lpm").into_os_string()),
            ("LPM_FORCE_FILE_AUTH", "1".into()),
            (
                "LPM_TEST_LOCK_CONTENTION_MARKER",
                contention_marker.as_os_str().to_owned(),
            ),
        ]);
        let registry = "https://registry.example";
        let manager = manager_for(registry);
        crate::set_token(registry, "rejected-access").expect("seed rejected access token");
        crate::set_refresh_token(registry, "rejected-refresh")
            .expect("seed rejected refresh token");

        let metadata_lock_path = crate::token_expiry_lock_path().unwrap();
        let metadata_lock_for_holder = metadata_lock_path.clone();
        let (metadata_locked_tx, metadata_locked_rx) = std::sync::mpsc::channel();
        let (release_metadata_tx, release_metadata_rx) = std::sync::mpsc::channel();
        let metadata_holder = std::thread::spawn(move || {
            lpm_common::paths::with_exclusive_lock(metadata_lock_for_holder, || {
                metadata_locked_tx.send(()).unwrap();
                release_metadata_rx.recv().unwrap();
                Ok::<_, LpmError>(())
            })
            .unwrap();
        });
        metadata_locked_rx.recv().unwrap();

        let (invalidation_tx, invalidation_rx) = std::sync::mpsc::channel();
        let invalidator =
            std::thread::spawn(move || {
                invalidation_tx
                    .send(manager.clear_rejected_session_if_current(
                        Some("rejected-access"),
                        "rejected-refresh",
                    ))
                    .unwrap();
            });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !contention_marker.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(
            std::fs::read_to_string(&contention_marker).unwrap(),
            metadata_lock_path.to_string_lossy(),
        );

        let (replacement_tx, replacement_rx) = std::sync::mpsc::channel();
        let replacement = std::thread::spawn(move || {
            replacement_tx
                .send(crate::set_token(registry, "replacement-access"))
                .unwrap();
        });
        let replacement_finished_early =
            match replacement_rx.recv_timeout(std::time::Duration::from_millis(500)) {
                Ok(result) => {
                    result.unwrap();
                    true
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => false,
                Err(error) => panic!("replacement writer disconnected: {error}"),
            };

        release_metadata_tx.send(()).unwrap();
        metadata_holder.join().unwrap();
        invalidation_rx.recv().unwrap().unwrap();
        invalidator.join().unwrap();
        if !replacement_finished_early {
            replacement_rx.recv().unwrap().unwrap();
        }
        replacement.join().unwrap();

        assert_eq!(
            crate::get_stored_access_token(registry).as_deref(),
            Some("replacement-access")
        );
    }

    #[tokio::test]
    async fn refresh_unauthorized_removes_rejected_access_and_preserves_peer_refresh() {
        let server = MockServer::start().await;
        let _isolated = isolate_test_env();
        let manager = manager_for(&server.uri());
        crate::set_token(&server.uri(), "at-stale").expect("seed stored access token");
        Mock::given(method("POST"))
            .and(path("/api/cli/refresh"))
            .respond_with(RefreshOnlyPeerRotationBeforeUnauthorized {
                registry_url: server.uri(),
            })
            .mount(&server)
            .await;

        let result = manager.refresh_now().await;
        let stored_access = crate::get_token(&server.uri());
        let stored_refresh = crate::get_refresh_token(&server.uri());

        assert!(
            result.is_err()
                && stored_access.is_none()
                && stored_refresh.as_deref() == Some("rt-peer"),
            "a rejected refresh must remove only the rejected access token while preserving a peer-replaced refresh token: result={result:?}, stored_access={stored_access:?}, stored_refresh={stored_refresh:?}"
        );
    }

    #[tokio::test]
    async fn login_state_clear_waits_for_in_flight_refresh_and_removes_its_rotation() {
        let server = MockServer::start().await;
        let calls = Arc::new(AtomicUsize::new(0));
        Mock::given(method("POST"))
            .and(path("/api/cli/refresh"))
            .respond_with(DelayedSuccessfulRefresh {
                calls: Arc::clone(&calls),
            })
            .mount(&server)
            .await;

        let _isolated = isolate_test_env();
        let manager = manager_for(&server.uri());
        let registry_url = server.uri();
        let refresh = tokio::spawn(async move { manager.refresh_now().await });

        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while calls.load(AtomicOrdering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("refresh request should reach the server");

        crate::clear_login_state_async(&registry_url)
            .await
            .expect("credential clear should succeed");
        refresh
            .await
            .expect("refresh task should finish")
            .expect("refresh should complete before the serialized clear");

        let stored_access = crate::get_token(&registry_url);
        let stored_refresh = crate::get_refresh_token(&registry_url);
        assert!(
            stored_access.is_none() && stored_refresh.is_none(),
            "logout must be the final writer when it overlaps refresh: stored_access={stored_access:?}, stored_refresh={stored_refresh:?}"
        );
    }

    /// A 401 from `/api/cli/refresh` must wipe **both** the refresh token
    /// AND the cached access token, so subsequent commands don't keep
    /// replaying a dead bearer (which causes a permanent auth-loop until
    /// the user runs `lpm logout` manually).
    #[tokio::test]
    async fn refresh_401_clears_refresh_token_and_returns_session_expired() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/cli/refresh"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;

        let _isolated = isolate_test_env();
        let mgr = manager_for(&server.uri());
        // Pre-fix invariant: cache holds the stale "at-stale" bearer
        // before the refresh attempt.
        assert!(
            mgr.has_token().unwrap(),
            "cache should hold the stale bearer pre-call"
        );

        let res = mgr.refresh_now().await;
        assert!(matches!(res, Err(LpmError::SessionExpired)));
        // Refresh token was cleared so subsequent refreshes don't loop.
        assert!(crate::get_refresh_token(&server.uri()).is_none());
        // Cached access token AND its in-memory cache are both wiped, so the
        // next request goes out anonymous instead of replaying a dead bearer.
        assert!(
            !mgr.has_token().unwrap(),
            "in-memory cache must be cleared after authoritative refresh failure"
        );
        assert_eq!(
            mgr.current_source().unwrap(),
            None,
            "source must be cleared after authoritative refresh failure"
        );
        assert!(
            crate::get_token(&server.uri()).is_none(),
            "persisted access token must be cleared after authoritative refresh failure"
        );
    }

    #[tokio::test]
    async fn refresh_500_is_transient_and_keeps_session() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/cli/refresh"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;

        let _isolated = isolate_test_env();
        let mgr = manager_for(&server.uri());
        let res = mgr.refresh_now().await;
        assert!(matches!(res, Err(LpmError::Http { status: 500, .. })));
        // 5xx is transient — we keep ALL local state so the next
        // attempt can recover. Counterpart to the 401 wipe assertion
        // above: only authoritative rejections clear state.
        assert!(crate::get_refresh_token(&server.uri()).is_some());
        assert!(
            mgr.has_token().unwrap(),
            "transient 5xx must leave the cached bearer in place"
        );
        assert_eq!(
            mgr.current_source().unwrap(),
            Some(TokenSource::StoredSession)
        );
    }

    #[tokio::test]
    async fn concurrent_refreshes_are_single_flight() {
        let server = MockServer::start().await;
        // Use a slow response so concurrent callers actually pile up
        // on the lock.
        Mock::given(method("POST"))
            .and(path("/api/cli/refresh"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(std::time::Duration::from_millis(150))
                    .set_body_json(serde_json::json!({
                        "token": "at-rotated",
                        "refreshToken": "rt-rotated",
                        "expiresAt": "2099-01-01T00:00:00Z",
                    })),
            )
            .expect(1) // ← assertion: server hit exactly once
            .mount(&server)
            .await;

        let _isolated = isolate_test_env();
        let mgr = Arc::new(manager_for(&server.uri()));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let m = mgr.clone();
            handles.push(tokio::spawn(async move { m.refresh_now().await }));
        }
        for h in handles {
            let result = h.await.unwrap().expect("each task sees the rotated token");
            assert_eq!(result.expose_secret(), "at-rotated");
        }
        // Mock's `.expect(1)` is verified on drop of `server`.
    }

    /// When the cached access token is non-empty but the local expiry
    /// metadata says it's past its TTL, `bearer_string_for` must do the
    /// silent refresh rather than return a known-stale bearer.
    ///
    /// Critical for env / swift-registry / setup callers that build their
    /// own HTTP client and don't get `RegistryClient::execute_with_recovery`
    /// for free — they would surface "auth required" on the first call
    /// after the access token expired locally.
    #[tokio::test]
    async fn bearer_string_for_proactively_refreshes_when_local_metadata_says_expired() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/cli/refresh"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "at-rotated",
                "refreshToken": "rt-rotated",
                "expiresAt": "2099-01-01T00:00:00Z",
            })))
            .expect(1) // exactly one refresh
            .mount(&server)
            .await;

        let _isolated = isolate_test_env();
        let mgr = manager_for(&server.uri());
        // Mark the cached access token as already-expired locally.
        crate::set_session_access_token_expiry(&server.uri(), "2026-04-08T00:00:00Z");
        assert!(crate::is_session_access_token_expired(&server.uri()));

        let bearer = mgr
            .bearer_string_for(AuthRequirement::TokenRequired)
            .await
            .expect("known-stale token should refresh, not surface as Err");
        assert_eq!(
            bearer, "at-rotated",
            "must return the rotated bearer, not the stale 'at-stale' from the cache"
        );
        // Mock's `.expect(1)` verifies the refresh happened.
    }

    #[tokio::test]
    async fn bearer_string_for_refreshes_when_expiry_metadata_is_missing() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/cli/refresh"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "at-rotated",
                "refreshToken": "rt-rotated",
                "expiresAt": "2099-01-01T00:00:00Z",
            })))
            .expect(1)
            .mount(&server)
            .await;

        let _isolated = isolate_test_env();
        let mgr = manager_for(&server.uri());
        crate::clear_token_expiry(&server.uri());

        let bearer = mgr
            .bearer_string_for(AuthRequirement::TokenRequired)
            .await
            .expect("missing metadata should refresh the stored session");
        assert_eq!(bearer, "at-rotated");
    }

    #[tokio::test]
    async fn refresh_refuses_same_scope_redirect_with_userinfo() {
        let server = MockServer::start().await;
        let parsed = reqwest::Url::parse(&server.uri()).unwrap();
        let userinfo_target = format!(
            "http://attacker:secret@{}:{}/api/cli/refresh-v2",
            parsed.host_str().unwrap(),
            parsed.port().unwrap()
        );
        Mock::given(method("POST"))
            .and(path("/api/cli/refresh"))
            .respond_with(
                ResponseTemplate::new(307).insert_header("location", userinfo_target.as_str()),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/cli/refresh-v2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "should-not-follow",
                "refreshToken": "rt-rotated",
                "expiresAt": "2099-01-01T00:00:00Z",
            })))
            .expect(0)
            .mount(&server)
            .await;

        let _isolated = isolate_test_env();
        let mgr = manager_for(&server.uri());
        crate::clear_token_expiry(&server.uri());

        let result = mgr.bearer_string_for(AuthRequirement::TokenRequired).await;
        assert!(
            result.is_err(),
            "refresh must refuse a same-scope redirect carrying userinfo: {result:?}"
        );
    }
}
