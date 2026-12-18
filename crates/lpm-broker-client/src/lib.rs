//! Synchronous CLI client for LPM Vault Agent (`dev.lpm.vault.agent`).
//!
//! On macOS, production builds communicate exclusively over raw `libxpc` with
//! peer code-signing requirements and a secret-free `hello` handshake before
//! any payload. On non-macOS hosts the client stays dormant (`HelperOff`).
//!
//! Under `#[cfg(any(test, feature = "acceptance-test-hooks"))]` on Unix, a
//! Unix-socket transport and in-process [`fake_agent::FakeBrokerAgent`] are
//! available for hermetic testing.

use std::time::Duration;

use lpm_broker_protocol::{
    AccountScopeContext, BrokerError, BrokerErrorCode, BrokerWireRequestRef, BrokerWireResponse,
    CancelSessionQueriesRequest, CancelSessionQueriesResponse, CloseSessionRequest,
    CloseSessionResponse, HELLO_AFTER_INTERRUPT_TIMEOUT_MS, HELLO_INITIAL_TIMEOUT_MS, HelloRequest,
    HelloResponse, InspectBindingsRequest, InspectBindingsResponse, KeychainBatchRequest,
    KeychainBatchResponse, MIN_SUPPORTED_AGENT_PROTOCOL, NoticeRequest, OpenSessionRequest,
    OpenSessionResponse, OperationPolicyViolation, PROTOCOL_VERSION, RenewSessionRequest,
    RenewSessionResponse, SessionLogQuery, SessionLogResponse, SessionStatusRequest,
    SessionStatusResponse, TypedKeychainOp, validate_batch_request,
};

#[cfg(target_os = "macos")]
mod xpc;

#[cfg(all(unix, any(test, feature = "acceptance-test-hooks")))]
pub mod unix_socket;

#[cfg(all(unix, any(test, feature = "acceptance-test-hooks")))]
pub mod fake_agent;

/// Environment variable naming a Unix socket for acceptance-test fake Agents.
/// Only compiled when `test` or `acceptance-test-hooks` is enabled.
#[cfg(all(unix, any(test, feature = "acceptance-test-hooks")))]
pub const ACCEPTANCE_BROKER_SOCKET_ENV: &str = "LPM_ACCEPTANCE_BROKER_SOCKET";

/// Returns a non-secret endpoint discriminator for process-scoped session
/// sharing. Always `None` in production builds; returns the active Unix socket
/// path only when `acceptance-test-hooks` / `test` is enabled on Unix.
pub fn active_endpoint_cache_key() -> Option<String> {
    #[cfg(all(unix, any(test, feature = "acceptance-test-hooks")))]
    {
        std::env::var(ACCEPTANCE_BROKER_SOCKET_ENV)
            .ok()
            .filter(|s| !s.is_empty())
    }
    #[cfg(not(all(unix, any(test, feature = "acceptance-test-hooks"))))]
    {
        None
    }
}

/// Low-level transport outcome distinguishing transient `Connection interrupted`
/// (which triggers one 12 s hello + same-`OperationId` retry) from terminal
/// [`BrokerError`] failures.
#[derive(Debug)]
pub enum TransportError {
    /// Connection was already interrupted or invalidated while idle BEFORE any
    /// bytes of the current request were sent. Re-establishing `hello` fails
    /// with its real error (never `outcome_unknown` on mutations).
    PreSendInterrupted,
    /// XPC `XPC_ERROR_CONNECTION_INTERRUPTED` or peer disconnect mid-flight.
    Interrupted,
    /// Classified terminal broker error.
    Broker(BrokerError),
}

/// Synchronous transport backing [`BrokerClient`].
pub trait BrokerTransport: Send {
    /// Sends `request` and waits up to `timeout` for a single reply.
    ///
    /// Implementations MUST bind `hello` verification to each individual
    /// underlying connection and refuse any non-`Hello` request until that
    /// exact connection has completed a verified `Hello`.
    fn round_trip(
        &mut self,
        request: BrokerWireRequestRef<'_>,
        timeout: Duration,
    ) -> Result<BrokerWireResponse, TransportError>;

    /// Returns whether the transport currently holds a live connection that
    /// has already completed a verified `Hello` handshake.
    fn is_connection_hello_verified(&self) -> bool;

    /// Checks and clears whether the previous connection observed an idle
    /// `CONNECTION_INTERRUPTED` between calls, so the next `hello` uses the
    /// 12 s post-interrupt launchd respawn deadline.
    fn take_was_interrupted(&mut self) -> bool {
        false
    }

    /// Sends one or more fire-and-forget secret-free notices without waiting
    /// for replies. Must verify `hello` on any new connection before sending
    /// any notice, and must never block a CLI run.
    fn send_notices_nonblocking(&mut self, notices: &[NoticeRequest], client_version: &str);

    /// Tears down and resets the underlying connection after an interruption.
    fn reset(&mut self);
}

/// Dormant transport used on non-macOS platforms (and when no Agent is running).
#[cfg(not(target_os = "macos"))]
struct DormantTransport;

#[cfg(not(target_os = "macos"))]
impl BrokerTransport for DormantTransport {
    fn round_trip(
        &mut self,
        _request: BrokerWireRequestRef<'_>,
        _timeout: Duration,
    ) -> Result<BrokerWireResponse, TransportError> {
        Err(TransportError::Broker(BrokerError::default_for(
            BrokerErrorCode::HelperOff,
        )))
    }

    fn is_connection_hello_verified(&self) -> bool {
        false
    }

    fn send_notices_nonblocking(&mut self, _notices: &[NoticeRequest], _client_version: &str) {}

    fn reset(&mut self) {}
}

/// Returns the user-facing sandbox message tailored to Codex's sandbox, Claude
/// Code's sandbox, or a generic process sandbox.
pub fn sandbox_detected_message() -> String {
    if std::env::var_os("CODEX_SANDBOX").as_deref() == Some(std::ffi::OsStr::new("seatbelt")) {
        return "Codex's sandbox blocks LPM Vault's helper and the macOS Keychain; rerun outside the sandbox (approve the escalation) or in a desktop terminal.".to_owned();
    }
    if std::env::var_os("CLAUDECODE").is_some() || std::env::var_os("CLAUDE_CODE").is_some() {
        return "Claude Code's sandbox blocks access to LPM Vault's helper (`dev.lpm.vault.agent`); allow `dev.lpm.vault.agent`, `com.apple.trustd.agent`, and `com.apple.CodeSigningHelper` in sandbox settings, or run `lpm` outside the sandbox.".to_owned();
    }
    BrokerErrorCode::SandboxDetected
        .default_message()
        .to_owned()
}

/// Returns whether the current process is running inside Codex's Seatbelt
/// sandbox (`CODEX_SANDBOX=seatbelt`).
#[inline]
pub fn is_codex_seatbelt_sandbox() -> bool {
    std::env::var_os("CODEX_SANDBOX").as_deref() == Some(std::ffi::OsStr::new("seatbelt"))
}

/// Returns a helpful message for `session_refused` naming SSH and tmux/screen
/// when applicable.
pub fn session_refused_message(server_detail: Option<&str>) -> String {
    if let Some(detail) = server_detail
        && !detail.trim().is_empty()
    {
        return detail.to_owned();
    }
    if std::env::var_os("TMUX").is_some() || std::env::var_os("STY").is_some() {
        return "LPM Vault's helper refused this session because the tmux/screen server was started over SSH or outside a desktop login; restart it from a desktop terminal.".to_owned();
    }
    BrokerErrorCode::SessionRefused.default_message().to_owned()
}

/// Synchronous client talking to LPM Vault Agent over XPC (or an acceptance-test
/// Unix socket).
pub struct BrokerClient {
    transport: Box<dyn BrokerTransport>,
    client_version: String,
    hello: Option<HelloResponse>,
    initial_hello_timeout: Duration,
    retry_hello_timeout: Duration,
    request_timeout: Duration,
}

impl BrokerClient {
    /// Creates a client backed by a custom [`BrokerTransport`].
    pub fn with_transport(
        transport: Box<dyn BrokerTransport>,
        client_version: impl Into<String>,
    ) -> Self {
        Self {
            transport,
            client_version: client_version.into(),
            hello: None,
            initial_hello_timeout: Duration::from_millis(HELLO_INITIAL_TIMEOUT_MS),
            retry_hello_timeout: Duration::from_millis(HELLO_AFTER_INTERRUPT_TIMEOUT_MS),
            // Prompts may wait for Touch ID / password entry; the Agent bounds
            // approval waits on its side and sends an error on decline/cancel.
            request_timeout: Duration::from_secs(120),
        }
    }

    /// Creates a client for the current environment: under
    /// `acceptance-test-hooks` / `test`, honours `LPM_ACCEPTANCE_BROKER_SOCKET`
    /// if set; otherwise uses the macOS raw-libxpc transport (or a dormant
    /// transport on non-macOS hosts).
    pub fn from_env_or_system(client_version: impl Into<String>) -> Self {
        let client_version = client_version.into();
        #[cfg(all(unix, any(test, feature = "acceptance-test-hooks")))]
        if let Some(socket_path) = std::env::var_os(ACCEPTANCE_BROKER_SOCKET_ENV)
            && !socket_path.is_empty()
        {
            return Self::with_transport(
                Box::new(unix_socket::UnixSocketTransport::new(
                    std::path::PathBuf::from(socket_path),
                )),
                client_version,
            );
        }
        #[cfg(target_os = "macos")]
        {
            Self::with_transport(Box::new(xpc::MacosXpcTransport::new()), client_version)
        }
        #[cfg(not(target_os = "macos"))]
        {
            Self::with_transport(Box::new(DormantTransport), client_version)
        }
    }

    /// Overrides the `hello` timeouts (used by best-effort metadata inspection
    /// and tests to keep offline/hung helper fallback bounded).
    pub fn with_hello_timeouts(mut self, initial: Duration, after_interrupt: Duration) -> Self {
        self.initial_hello_timeout = initial;
        self.retry_hello_timeout = after_interrupt;
        self
    }

    /// Overrides the per-request timeout (used by non-interactive renewal and
    /// close calls so shutdown never stalls behind the 120 s approval timeout).
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Returns the cached verified [`HelloResponse`] if the active connection
    /// is still verified.
    #[inline]
    pub fn cached_hello(&self) -> Option<&HelloResponse> {
        if self.transport.is_connection_hello_verified() {
            self.hello.as_ref()
        } else {
            None
        }
    }

    /// Sends a secret-free `hello` handshake on the current connection and
    /// validates version floors.
    ///
    /// Retries once with the 12 s post-interrupt deadline if the Agent was
    /// interrupted mid-handshake.
    pub fn ensure_hello(&mut self) -> Result<&HelloResponse, BrokerError> {
        let was_interrupted = self.transport.take_was_interrupted();
        if was_interrupted || !self.transport.is_connection_hello_verified() {
            self.hello = None;
        }
        if self.hello.is_none() {
            let timeout = if was_interrupted {
                self.retry_hello_timeout
            } else {
                self.initial_hello_timeout
            };
            let response = self.send_hello(timeout)?;
            self.hello = Some(response);
        }
        Ok(self.hello.as_ref().expect("set above"))
    }

    fn send_hello(&mut self, timeout: Duration) -> Result<HelloResponse, BrokerError> {
        let hello_req = HelloRequest::current(self.client_version.clone());
        let req = BrokerWireRequestRef::Hello(&hello_req);
        match self.transport.round_trip(req, timeout) {
            Ok(BrokerWireResponse::Hello(resp)) => {
                validate_hello_reply(&resp)?;
                Ok(resp)
            }
            Ok(_) => {
                self.transport.reset();
                Err(BrokerError::new(
                    BrokerErrorCode::HelperIncompatible,
                    "LPM Vault helper returned an unexpected reply to hello",
                ))
            }
            Err(TransportError::PreSendInterrupted | TransportError::Interrupted) => {
                self.transport.reset();
                match self.transport.round_trip(req, self.retry_hello_timeout) {
                    Ok(BrokerWireResponse::Hello(resp)) => {
                        validate_hello_reply(&resp)?;
                        Ok(resp)
                    }
                    Ok(_) => {
                        self.transport.reset();
                        Err(BrokerError::new(
                            BrokerErrorCode::HelperIncompatible,
                            "LPM Vault helper returned an unexpected reply to hello",
                        ))
                    }
                    Err(TransportError::PreSendInterrupted | TransportError::Interrupted) => {
                        self.transport.reset();
                        Err(BrokerError::default_for(
                            BrokerErrorCode::HelperUnresponsive,
                        ))
                    }
                    Err(TransportError::Broker(err)) => Err(err),
                }
            }
            Err(TransportError::Broker(err)) => Err(err),
        }
    }

    /// Executes a batched typed Keychain request after enforcing a verified
    /// `hello` on the active connection and pre-flight allowlist / vault-scope
    /// validation.
    ///
    /// `hello` runs BEFORE local policy validation so absent or inactive
    /// helpers remain dormant (`HelperOff` -> direct fallback) instead of
    /// producing terminal broker errors.
    ///
    /// If the connection is interrupted mid-batch, re-runs `hello` once (12 s
    /// deadline) and replays the exact same batch with identical `OperationId`s.
    /// If a mutating batch has an unknown outcome (timeout or second
    /// interruption after send), returns a terminal `outcome_unknown` error
    /// that never falls back to an unguarded direct retry.
    pub fn execute_batch(
        &mut self,
        request: &KeychainBatchRequest,
        scope_ctx: &AccountScopeContext,
    ) -> Result<KeychainBatchResponse, BrokerError> {
        let capabilities = self.ensure_hello()?.capabilities;
        validate_batch_request(request, scope_ctx).map_err(map_policy_violation)?;

        if !capabilities.keychain_proxy {
            return Err(BrokerError::new(
                BrokerErrorCode::HelperIncompatible,
                "LPM Vault helper does not advertise Keychain proxy support",
            ));
        }
        if request.mode == lpm_broker_protocol::RequestMode::LockedScreenCacheOnly
            && !capabilities.locked_screen_cache
        {
            return Err(BrokerError::default_for(BrokerErrorCode::MacLocked));
        }

        let has_mutation = request.operations.iter().any(TypedKeychainOp::is_mutating);
        let wire = BrokerWireRequestRef::KeychainBatch(request);
        match self.transport.round_trip(wire, self.request_timeout) {
            Ok(BrokerWireResponse::KeychainBatch(resp)) => {
                finish_batch_response(resp, request, has_mutation)
            }
            Ok(_) => {
                self.hello = None;
                self.transport.reset();
                Err(if has_mutation {
                    BrokerError::mutation_outcome_unknown(
                        "LPM Vault helper returned an unexpected reply after a write was sent; verify project state before retrying",
                    )
                } else {
                    BrokerError::new(
                        BrokerErrorCode::HelperIncompatible,
                        "LPM Vault helper returned an unexpected reply to keychain batch",
                    )
                })
            }
            Err(err @ (TransportError::PreSendInterrupted | TransportError::Interrupted)) => {
                let sent_before_interrupt = matches!(err, TransportError::Interrupted);
                // Re-establish via secret-free hello (12 s deadline) and retry
                // once with the exact same OperationIds for replay safety.
                self.hello = None;
                self.transport.reset();
                let resp = match self.send_hello_strict(self.retry_hello_timeout) {
                    Ok(resp) => resp,
                    Err(err) => {
                        return Err(
                            if sent_before_interrupt && has_mutation && err.allows_direct_fallback()
                            {
                                BrokerError::mutation_outcome_unknown(format!(
                                    "LPM Vault helper disconnected while a write was in flight and could not be reached to confirm completion ({err}); verify project state before retrying"
                                ))
                            } else {
                                err
                            },
                        );
                    }
                };
                if !resp.capabilities.keychain_proxy {
                    return Err(if sent_before_interrupt && has_mutation {
                        BrokerError::mutation_outcome_unknown(
                            "LPM Vault helper reconnected without Keychain proxy capability after a write was sent; verify project state before retrying",
                        )
                    } else {
                        BrokerError::new(
                            BrokerErrorCode::HelperIncompatible,
                            "LPM Vault helper does not advertise Keychain proxy support",
                        )
                    });
                }
                if request.mode == lpm_broker_protocol::RequestMode::LockedScreenCacheOnly
                    && !resp.capabilities.locked_screen_cache
                {
                    return Err(BrokerError::default_for(BrokerErrorCode::MacLocked));
                }
                self.hello = Some(resp);
                match self.transport.round_trip(wire, self.request_timeout) {
                    Ok(BrokerWireResponse::KeychainBatch(batch_resp)) => {
                        finish_batch_response(batch_resp, request, has_mutation)
                    }
                    Ok(_) => {
                        self.hello = None;
                        self.transport.reset();
                        Err(if has_mutation {
                            BrokerError::mutation_outcome_unknown(
                                "LPM Vault helper returned an unexpected reply while confirming a write; verify project state before retrying",
                            )
                        } else {
                            BrokerError::new(
                                BrokerErrorCode::HelperIncompatible,
                                "LPM Vault helper returned an unexpected reply to keychain batch",
                            )
                        })
                    }
                    Err(TransportError::PreSendInterrupted) => {
                        self.hello = None;
                        self.transport.reset();
                        Err(if sent_before_interrupt && has_mutation {
                            BrokerError::mutation_outcome_unknown(
                                "LPM Vault helper disconnected again before confirming an in-flight write; verify project state before retrying",
                            )
                        } else {
                            BrokerError::default_for(BrokerErrorCode::HelperUnresponsive)
                        })
                    }
                    Err(TransportError::Interrupted) => {
                        self.hello = None;
                        self.transport.reset();
                        Err(if has_mutation {
                            BrokerError::mutation_outcome_unknown(
                                "LPM Vault helper disconnected again while confirming an in-flight write; verify project state before retrying",
                            )
                        } else {
                            BrokerError::default_for(BrokerErrorCode::HelperUnresponsive)
                        })
                    }
                    Err(TransportError::Broker(err)) => {
                        if !self.transport.is_connection_hello_verified() {
                            self.hello = None;
                        }
                        Err(map_post_send_error(err, has_mutation))
                    }
                }
            }
            Err(TransportError::Broker(err)) => {
                if !self.transport.is_connection_hello_verified() {
                    self.hello = None;
                }
                Err(map_post_send_error(err, has_mutation))
            }
        }
    }

    /// Opens (or resumes PostgreSQL bindings of) a Level-3 credential broker
    /// session after verifying `hello` and `capabilities.level3_sessions`.
    pub fn open_session(
        &mut self,
        request: &OpenSessionRequest,
    ) -> Result<OpenSessionResponse, BrokerError> {
        let capabilities = self.ensure_hello()?.capabilities;
        request
            .validate()
            .map_err(|detail| BrokerError::new(BrokerErrorCode::ScopeDenied, detail))?;
        if !capabilities.level3_sessions {
            return Err(BrokerError::new(
                BrokerErrorCode::HelperIncompatible,
                "LPM Vault helper does not advertise Level-3 credential brokering support",
            ));
        }
        self.round_trip_level3_once(BrokerWireRequestRef::OpenSession(request), false, |resp| {
            match resp {
                BrokerWireResponse::OpenSession(r) => Ok(*r),
                _ => Err("open_session"),
            }
        })
    }

    /// Renews a live Level-3 session's lease within its 12-hour wall-clock cap.
    pub fn renew_session(
        &mut self,
        request: &RenewSessionRequest,
    ) -> Result<RenewSessionResponse, BrokerError> {
        let capabilities = self.ensure_hello()?.capabilities;
        if !capabilities.level3_sessions {
            return Err(BrokerError::new(
                BrokerErrorCode::HelperIncompatible,
                "LPM Vault helper does not advertise Level-3 credential brokering support",
            ));
        }
        self.round_trip_level3_once(BrokerWireRequestRef::RenewSession(request), true, |resp| {
            match resp {
                BrokerWireResponse::RenewSession(r) => Ok(r),
                _ => Err("renew_session"),
            }
        })
    }

    /// Closes a live Level-3 session and tears down its Relay listeners.
    pub fn close_session(
        &mut self,
        request: &CloseSessionRequest,
    ) -> Result<CloseSessionResponse, BrokerError> {
        let capabilities = self.ensure_hello()?.capabilities;
        if !capabilities.level3_sessions {
            return Err(BrokerError::new(
                BrokerErrorCode::HelperIncompatible,
                "LPM Vault helper does not advertise Level-3 credential brokering support",
            ));
        }
        self.round_trip_level3_once(BrokerWireRequestRef::CloseSession(request), true, |resp| {
            match resp {
                BrokerWireResponse::CloseSession(r) => Ok(r),
                _ => Err("close_session"),
            }
        })
    }

    /// Queries the status of a Level-3 session.
    pub fn session_status(
        &mut self,
        request: &SessionStatusRequest,
    ) -> Result<SessionStatusResponse, BrokerError> {
        let capabilities = self.ensure_hello()?.capabilities;
        if !capabilities.level3_sessions {
            return Err(BrokerError::new(
                BrokerErrorCode::HelperIncompatible,
                "LPM Vault helper does not advertise Level-3 credential brokering support",
            ));
        }
        self.round_trip_level3_once(BrokerWireRequestRef::SessionStatus(request), true, |resp| {
            match resp {
                BrokerWireResponse::SessionStatus(r) => Ok(r),
                _ => Err("session_status"),
            }
        })
    }

    /// Cancels in-flight PostgreSQL queries belonging to a Level-3 session.
    pub fn cancel_session_queries(
        &mut self,
        request: &CancelSessionQueriesRequest,
    ) -> Result<CancelSessionQueriesResponse, BrokerError> {
        let capabilities = self.ensure_hello()?.capabilities;
        if !capabilities.level3_sessions {
            return Err(BrokerError::new(
                BrokerErrorCode::HelperIncompatible,
                "LPM Vault helper does not advertise Level-3 credential brokering support",
            ));
        }
        self.round_trip_level3_once(
            BrokerWireRequestRef::CancelSessionQueries(request),
            true,
            |resp| match resp {
                BrokerWireResponse::CancelSessionQueries(r) => Ok(r),
                _ => Err("cancel_session_queries"),
            },
        )
    }

    /// Fetches sanitized Level-3 session activity log entries.
    pub fn session_log(
        &mut self,
        request: &SessionLogQuery,
    ) -> Result<SessionLogResponse, BrokerError> {
        let capabilities = self.ensure_hello()?.capabilities;
        if !capabilities.level3_sessions {
            return Err(BrokerError::new(
                BrokerErrorCode::HelperIncompatible,
                "LPM Vault helper does not advertise Level-3 credential brokering support",
            ));
        }
        self.round_trip_level3_once(BrokerWireRequestRef::SessionLog(request), true, |resp| {
            match resp {
                BrokerWireResponse::SessionLog(r) => Ok(r),
                _ => Err("session_log"),
            }
        })
    }

    /// Queries authoritative read-only Through LPM binding metadata without
    /// opening a credential session or releasing secrets.
    pub fn inspect_bindings(
        &mut self,
        request: &InspectBindingsRequest,
    ) -> Result<InspectBindingsResponse, BrokerError> {
        request
            .validate()
            .map_err(|msg| BrokerError::new(BrokerErrorCode::ScopeDenied, msg))?;
        let caps = self.ensure_hello()?.capabilities;
        if !caps.level3_sessions {
            return Err(BrokerError::new(
                BrokerErrorCode::HelperIncompatible,
                "LPM Vault helper does not advertise Level-3 credential brokering support",
            ));
        }
        self.round_trip_level3_once(
            BrokerWireRequestRef::InspectBindings(request),
            true,
            |resp| match resp {
                BrokerWireResponse::InspectBindings(r) => Ok(r),
                _ => Err("inspect_bindings"),
            },
        )
    }

    fn round_trip_level3_once<T>(
        &mut self,
        wire: BrokerWireRequestRef<'_>,
        idempotent_after_send: bool,
        extract: impl Fn(BrokerWireResponse) -> Result<T, &'static str>,
    ) -> Result<T, BrokerError> {
        match self.transport.round_trip(wire, self.request_timeout) {
            Ok(resp) => match extract(resp) {
                Ok(parsed) => Ok(parsed),
                Err(op) => {
                    self.hello = None;
                    self.transport.reset();
                    Err(BrokerError::new(
                        BrokerErrorCode::HelperIncompatible,
                        format!("LPM Vault helper returned an unexpected reply to {op}"),
                    ))
                }
            },
            Err(err @ (TransportError::PreSendInterrupted | TransportError::Interrupted)) => {
                self.hello = None;
                self.transport.reset();
                if matches!(err, TransportError::Interrupted) && !idempotent_after_send {
                    return Err(BrokerError::default_for(
                        BrokerErrorCode::HelperUnresponsive,
                    ));
                }
                let resp = self.send_hello_strict(self.retry_hello_timeout)?;
                if !resp.capabilities.level3_sessions {
                    return Err(BrokerError::new(
                        BrokerErrorCode::HelperIncompatible,
                        "LPM Vault helper does not advertise Level-3 credential brokering support",
                    ));
                }
                self.hello = Some(resp);
                match self.transport.round_trip(wire, self.request_timeout) {
                    Ok(resp) => match extract(resp) {
                        Ok(parsed) => Ok(parsed),
                        Err(op) => {
                            self.hello = None;
                            self.transport.reset();
                            Err(BrokerError::new(
                                BrokerErrorCode::HelperIncompatible,
                                format!("LPM Vault helper returned an unexpected reply to {op}"),
                            ))
                        }
                    },
                    Err(TransportError::PreSendInterrupted | TransportError::Interrupted) => {
                        self.hello = None;
                        self.transport.reset();
                        Err(BrokerError::default_for(
                            BrokerErrorCode::HelperUnresponsive,
                        ))
                    }
                    Err(TransportError::Broker(err)) => {
                        if !self.transport.is_connection_hello_verified() {
                            self.hello = None;
                        }
                        Err(err)
                    }
                }
            }
            Err(TransportError::Broker(err)) => {
                if !self.transport.is_connection_hello_verified() {
                    self.hello = None;
                }
                Err(err)
            }
        }
    }

    /// Sends a secret-free fire-and-forget notice (`ProjectInUse` /
    /// `ProjectChanged`) without blocking the CLI run.
    pub fn send_notice_nonblocking(&mut self, notice: &NoticeRequest) {
        self.send_notices_nonblocking(std::slice::from_ref(notice));
    }

    /// Sends a batch of secret-free fire-and-forget notices on a single
    /// verified connection without blocking the CLI run.
    pub fn send_notices_nonblocking(&mut self, notices: &[NoticeRequest]) {
        if notices.is_empty() {
            return;
        }
        self.transport
            .send_notices_nonblocking(notices, &self.client_version);
    }

    fn send_hello_strict(&mut self, timeout: Duration) -> Result<HelloResponse, BrokerError> {
        let hello_req = HelloRequest::current(self.client_version.clone());
        let req = BrokerWireRequestRef::Hello(&hello_req);
        match self.transport.round_trip(req, timeout) {
            Ok(BrokerWireResponse::Hello(resp)) => {
                validate_hello_reply(&resp)?;
                Ok(resp)
            }
            Ok(_) => {
                self.transport.reset();
                Err(BrokerError::new(
                    BrokerErrorCode::HelperIncompatible,
                    "LPM Vault helper returned an unexpected reply to hello",
                ))
            }
            Err(TransportError::PreSendInterrupted | TransportError::Interrupted) => {
                self.transport.reset();
                Err(BrokerError::default_for(
                    BrokerErrorCode::HelperUnresponsive,
                ))
            }
            Err(TransportError::Broker(err)) => Err(err),
        }
    }
}

fn map_post_send_error(err: BrokerError, has_mutation: bool) -> BrokerError {
    if has_mutation && err.allows_direct_fallback() {
        BrokerError::mutation_outcome_unknown(format!(
            "LPM Vault helper failed after a write was sent ({err}); the write may have completed — verify project state before retrying"
        ))
    } else {
        err
    }
}

pub(crate) fn validate_hello_reply(resp: &HelloResponse) -> Result<(), BrokerError> {
    if !resp.ok && resp.error == Some(BrokerErrorCode::SessionRefused) {
        return Err(BrokerError::new(
            BrokerErrorCode::SessionRefused,
            session_refused_message(resp.detail.as_deref()),
        ));
    }
    resp.validate_for_client(PROTOCOL_VERSION, MIN_SUPPORTED_AGENT_PROTOCOL)?;
    Ok(())
}

fn finish_batch_response(
    resp: KeychainBatchResponse,
    request: &KeychainBatchRequest,
    has_mutation: bool,
) -> Result<KeychainBatchResponse, BrokerError> {
    if !resp.ok {
        let err = resp
            .error
            .unwrap_or_else(|| BrokerError::default_for(BrokerErrorCode::ApprovalUnavailable));
        return Err(map_post_send_error(err, has_mutation));
    }
    if resp.results.len() != request.operations.len() {
        let detail = format!(
            "LPM Vault helper returned {} results for {} operations",
            resp.results.len(),
            request.operations.len()
        );
        return Err(if has_mutation {
            BrokerError::mutation_outcome_unknown(format!(
                "{detail} after a write was sent; verify project state before retrying"
            ))
        } else {
            BrokerError::new(BrokerErrorCode::HelperIncompatible, detail)
        });
    }
    Ok(resp)
}

fn map_policy_violation(violation: OperationPolicyViolation) -> BrokerError {
    let code = match violation {
        OperationPolicyViolation::WriteWhileLocked => BrokerErrorCode::MacLocked,
        OperationPolicyViolation::AccountOutOfScope { .. }
        | OperationPolicyViolation::InvalidVaultId
        | OperationPolicyViolation::InvalidHomeScope(_)
        | OperationPolicyViolation::InvalidEnvironmentScope(_)
        | OperationPolicyViolation::ValuesWriteRequiresAllEnvironments => {
            BrokerErrorCode::ScopeDenied
        }
        OperationPolicyViolation::ForbiddenProtectionRecordMutation { .. }
        | OperationPolicyViolation::ForbiddenCacheHmacMutation
        | OperationPolicyViolation::ForbiddenMarkerDowngrade
        | OperationPolicyViolation::WeakenedRecordApproval { .. }
        | OperationPolicyViolation::InvalidAddAccessIntent { .. }
        | OperationPolicyViolation::BatchSizeInvalid { .. }
        | OperationPolicyViolation::DuplicateOperationId(_) => BrokerErrorCode::OperationForbidden,
    };
    BrokerError::new(code, violation.to_string())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use lpm_broker_protocol::{
        AgentCapabilities, BrokerWireRequest, EnvironmentScope, HomeScope, OperationId,
        RequestMode, TypedKeychainResult, WriteAccessIntent,
    };
    use zeroize::Zeroizing;

    use super::*;

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum LogEntry {
        Connect,
        Hello,
        Batch,
        Notice,
    }

    struct ScriptedTransport {
        connected: bool,
        hello_verified: bool,
        idle_interrupted: Arc<Mutex<bool>>,
        hello_timeouts: Arc<Mutex<Vec<Duration>>>,
        next_hello_caps: Arc<Mutex<Option<AgentCapabilities>>>,
        next_hello_error: Arc<Mutex<Option<TransportError>>>,
        log: Arc<Mutex<Vec<LogEntry>>>,
        next_batch_error: Arc<Mutex<Option<TransportError>>>,
        next_batch_response: Arc<Mutex<Option<KeychainBatchResponse>>>,
        always_helper_off: bool,
    }

    impl ScriptedTransport {
        fn new(log: Arc<Mutex<Vec<LogEntry>>>) -> Self {
            Self {
                connected: false,
                hello_verified: false,
                idle_interrupted: Arc::new(Mutex::new(false)),
                hello_timeouts: Arc::new(Mutex::new(Vec::new())),
                next_hello_caps: Arc::new(Mutex::new(None)),
                next_hello_error: Arc::new(Mutex::new(None)),
                log,
                next_batch_error: Arc::new(Mutex::new(None)),
                next_batch_response: Arc::new(Mutex::new(None)),
                always_helper_off: false,
            }
        }
    }

    impl BrokerTransport for ScriptedTransport {
        fn round_trip(
            &mut self,
            request: BrokerWireRequestRef<'_>,
            timeout: Duration,
        ) -> Result<BrokerWireResponse, TransportError> {
            if self.always_helper_off {
                self.connected = false;
                self.hello_verified = false;
                return Err(TransportError::Broker(BrokerError::default_for(
                    BrokerErrorCode::HelperOff,
                )));
            }
            if !self.connected {
                self.connected = true;
                self.hello_verified = false;
                self.log.lock().unwrap().push(LogEntry::Connect);
            }
            match request {
                BrokerWireRequestRef::Hello(_) => {
                    self.log.lock().unwrap().push(LogEntry::Hello);
                    self.hello_timeouts.lock().unwrap().push(timeout);
                    if let Some(err) = self.next_hello_error.lock().unwrap().take() {
                        self.connected = false;
                        self.hello_verified = false;
                        return Err(err);
                    }
                    self.hello_verified = true;
                    let capabilities =
                        self.next_hello_caps
                            .lock()
                            .unwrap()
                            .take()
                            .unwrap_or(AgentCapabilities {
                                keychain_proxy: true,
                                locked_screen_cache: true,
                                level3_sessions: false,
                            });
                    Ok(BrokerWireResponse::Hello(HelloResponse {
                        ok: true,
                        protocol_version: PROTOCOL_VERSION,
                        agent_version: "1.4.0".to_owned(),
                        min_cli_protocol: 1,
                        capabilities,
                        error: None,
                        detail: None,
                    }))
                }
                BrokerWireRequestRef::KeychainBatch(batch) => {
                    assert!(
                        self.hello_verified,
                        "KeychainBatch must never be sent on an unverified connection"
                    );
                    self.log.lock().unwrap().push(LogEntry::Batch);
                    if let Some(err) = self.next_batch_error.lock().unwrap().take() {
                        // Simulate the transport dropping its connection on failure.
                        self.connected = false;
                        self.hello_verified = false;
                        return Err(err);
                    }
                    if let Some(resp) = self.next_batch_response.lock().unwrap().take() {
                        return Ok(BrokerWireResponse::KeychainBatch(resp));
                    }
                    Ok(BrokerWireResponse::KeychainBatch(KeychainBatchResponse {
                        ok: true,
                        results: vec![
                            TypedKeychainResult::Written { applied: true };
                            batch.operations.len()
                        ],
                        error: None,
                    }))
                }
                BrokerWireRequestRef::Notice(_) => {
                    assert!(
                        self.hello_verified,
                        "Notice must never be sent on an unverified connection"
                    );
                    self.log.lock().unwrap().push(LogEntry::Notice);
                    Ok(BrokerWireResponse::NoticeAck)
                }
                BrokerWireRequestRef::OpenSession(_)
                | BrokerWireRequestRef::RenewSession(_)
                | BrokerWireRequestRef::CloseSession(_)
                | BrokerWireRequestRef::SessionStatus(_)
                | BrokerWireRequestRef::CancelSessionQueries(_)
                | BrokerWireRequestRef::SessionLog(_)
                | BrokerWireRequestRef::InspectBindings(_) => {
                    Err(TransportError::Broker(BrokerError::new(
                        BrokerErrorCode::HelperIncompatible,
                        "session RPC not scripted in unit test transport",
                    )))
                }
            }
        }

        fn is_connection_hello_verified(&self) -> bool {
            self.connected && self.hello_verified && !*self.idle_interrupted.lock().unwrap()
        }

        fn take_was_interrupted(&mut self) -> bool {
            let mut flag = self.idle_interrupted.lock().unwrap();
            if *flag {
                *flag = false;
                self.connected = false;
                self.hello_verified = false;
                true
            } else {
                false
            }
        }

        fn send_notices_nonblocking(&mut self, notices: &[NoticeRequest], client_version: &str) {
            if notices.is_empty() {
                return;
            }
            if !self.is_connection_hello_verified() {
                let hello = HelloRequest::current(client_version);
                if self
                    .round_trip(BrokerWireRequestRef::Hello(&hello), Duration::from_secs(1))
                    .is_err()
                {
                    return;
                }
            }
            for notice in notices {
                let _ =
                    self.round_trip(BrokerWireRequestRef::Notice(notice), Duration::from_secs(1));
            }
        }

        fn reset(&mut self) {
            self.connected = false;
            self.hello_verified = false;
        }
    }

    fn sample_home() -> HomeScope {
        HomeScope {
            home_digest: "a".repeat(64),
            credential_scope: None,
        }
    }

    fn sample_read_batch(vault_id: &str, account: &str) -> KeychainBatchRequest {
        KeychainBatchRequest {
            home: sample_home(),
            vault_id: vault_id.to_owned(),
            mode: RequestMode::Normal,
            allowed_stage_accounts: Vec::new(),
            operations: vec![TypedKeychainOp::ReadData {
                account: account.to_owned(),
                include_access: false,
                environments: EnvironmentScope::single("default"),
            }],
        }
    }

    #[test]
    fn re_verifies_hello_on_every_new_connection_after_transport_drop() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let transport = ScriptedTransport::new(Arc::clone(&log));
        let next_err = Arc::clone(&transport.next_batch_error);
        let mut client = BrokerClient::with_transport(Box::new(transport), "0.90.0");

        let req = sample_read_batch("proj-1", "proj-1");
        let ctx = AccountScopeContext {
            vault_id: "proj-1".to_owned(),
            ..Default::default()
        };

        client.execute_batch(&req, &ctx).expect("first batch");

        for err_code in [
            BrokerErrorCode::HelperUnresponsive,
            BrokerErrorCode::HelperOff,
            BrokerErrorCode::HelperImpostor,
        ] {
            *next_err.lock().unwrap() =
                Some(TransportError::Broker(BrokerError::default_for(err_code)));
            let err = client
                .execute_batch(&req, &ctx)
                .expect_err("simulated drop");
            assert_eq!(err.code, err_code);
            // Next batch MUST re-establish with Connect -> Hello before Batch.
            client
                .execute_batch(&req, &ctx)
                .expect("post-drop batch re-verifies hello");
        }

        let entries = log.lock().unwrap().clone();
        // Verify that every Connect is immediately followed by Hello before any Batch.
        for pair in entries.windows(2) {
            if pair[0] == LogEntry::Connect {
                assert_eq!(
                    pair[1],
                    LogEntry::Hello,
                    "new connection must send Hello first, log: {entries:?}"
                );
            }
        }
        assert_eq!(entries.iter().filter(|e| **e == LogEntry::Hello).count(), 4);
    }

    #[test]
    fn dormant_helper_off_returns_helper_off_before_policy_validation() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut transport = ScriptedTransport::new(log);
        transport.always_helper_off = true;
        let mut client = BrokerClient::with_transport(Box::new(transport), "0.90.0");

        // Deliberately pass an out-of-scope account (e.g. home-wide index).
        let req = sample_read_batch("proj-1", "__vault_project_index_marker__");
        let ctx = AccountScopeContext {
            vault_id: "proj-1".to_owned(),
            ..Default::default()
        };
        let err = client
            .execute_batch(&req, &ctx)
            .expect_err("helper off must short-circuit before policy");
        assert_eq!(err.code, BrokerErrorCode::HelperOff);
        assert!(err.allows_direct_fallback());
    }

    #[test]
    fn mutation_timeout_returns_terminal_unknown_outcome_without_fallback() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let transport = ScriptedTransport::new(log);
        let next_err = Arc::clone(&transport.next_batch_error);
        let mut client = BrokerClient::with_transport(Box::new(transport), "0.90.0");

        *next_err.lock().unwrap() = Some(TransportError::Broker(BrokerError::default_for(
            BrokerErrorCode::HelperUnresponsive,
        )));
        let write_req = KeychainBatchRequest {
            home: sample_home(),
            vault_id: "proj-1".to_owned(),
            mode: RequestMode::Normal,
            allowed_stage_accounts: Vec::new(),
            operations: vec![TypedKeychainOp::Update {
                operation_id: OperationId::new("op-write-1").unwrap(),
                account: "proj-1".to_owned(),
                data: Zeroizing::new(b"{}".to_vec()),
                access: WriteAccessIntent::KeepExisting,
                environments: EnvironmentScope::AllProjectEnvironments,
            }],
        };
        let ctx = AccountScopeContext {
            vault_id: "proj-1".to_owned(),
            ..Default::default()
        };
        let err = client
            .execute_batch(&write_req, &ctx)
            .expect_err("mutation timeout");
        assert_eq!(err.code, BrokerErrorCode::HelperUnresponsive);
        assert!(err.outcome_unknown);
        assert!(
            !err.allows_direct_fallback(),
            "in-flight mutation timeout must not fall back to duplicate direct write"
        );
    }

    #[test]
    fn notice_verifies_hello_before_sending_notice_payload() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let transport = ScriptedTransport::new(Arc::clone(&log));
        let mut client = BrokerClient::with_transport(Box::new(transport), "0.90.0");
        client.send_notice_nonblocking(&NoticeRequest::ProjectInUse {
            home: sample_home(),
            vault_id: "proj-1".to_owned(),
            environments: EnvironmentScope::single("default"),
        });
        assert_eq!(
            *log.lock().unwrap(),
            vec![LogEntry::Connect, LogEntry::Hello, LogEntry::Notice]
        );
        // Ensure owned conversion stays intact.
        let _ = BrokerWireRequest::Hello(HelloRequest::current("0.90.0"));
    }

    #[test]
    fn idle_interruption_between_calls_re_runs_hello_and_retries_instead_of_helper_off() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let transport = ScriptedTransport::new(Arc::clone(&log));
        let next_err = Arc::clone(&transport.next_batch_error);
        let mut client = BrokerClient::with_transport(Box::new(transport), "0.90.0");

        let req = sample_read_batch("proj-1", "proj-1");
        let ctx = AccountScopeContext {
            vault_id: "proj-1".to_owned(),
            ..Default::default()
        };
        client.execute_batch(&req, &ctx).expect("initial batch");

        // Simulate idle interruption surfacing on the next batch call.
        *next_err.lock().unwrap() = Some(TransportError::Interrupted);
        client
            .execute_batch(&req, &ctx)
            .expect("idle interruption must re-hello and retry cleanly");

        let entries = log.lock().unwrap().clone();
        assert_eq!(
            entries,
            vec![
                LogEntry::Connect,
                LogEntry::Hello,
                LogEntry::Batch,
                LogEntry::Batch,
                LogEntry::Connect,
                LogEntry::Hello,
                LogEntry::Batch,
            ]
        );
    }

    #[test]
    fn idle_interruption_uses_retry_hello_timeout_on_next_call() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let transport = ScriptedTransport::new(Arc::clone(&log));
        let idle_flag = Arc::clone(&transport.idle_interrupted);
        let timeouts = Arc::clone(&transport.hello_timeouts);
        let mut client = BrokerClient::with_transport(Box::new(transport), "0.90.0")
            .with_hello_timeouts(Duration::from_secs(2), Duration::from_secs(12));

        let req = sample_read_batch("proj-1", "proj-1");
        let ctx = AccountScopeContext {
            vault_id: "proj-1".to_owned(),
            ..Default::default()
        };
        client.execute_batch(&req, &ctx).expect("first batch");
        *idle_flag.lock().unwrap() = true;
        client
            .execute_batch(&req, &ctx)
            .expect("second batch after idle interrupt");

        assert_eq!(
            *timeouts.lock().unwrap(),
            vec![Duration::from_secs(2), Duration::from_secs(12)]
        );
    }

    #[test]
    fn post_send_fallback_codes_and_mismatched_results_on_mutation_become_unknown_outcome() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let transport = ScriptedTransport::new(log);
        let next_err = Arc::clone(&transport.next_batch_error);
        let next_resp = Arc::clone(&transport.next_batch_response);
        let mut client = BrokerClient::with_transport(Box::new(transport), "0.90.0");

        let write_req = KeychainBatchRequest {
            home: sample_home(),
            vault_id: "proj-1".to_owned(),
            mode: RequestMode::Normal,
            allowed_stage_accounts: Vec::new(),
            operations: vec![TypedKeychainOp::Update {
                operation_id: OperationId::new("op-write-1").unwrap(),
                account: "proj-1".to_owned(),
                data: Zeroizing::new(b"{}".to_vec()),
                access: WriteAccessIntent::KeepExisting,
                environments: EnvironmentScope::AllProjectEnvironments,
            }],
        };
        let ctx = AccountScopeContext {
            vault_id: "proj-1".to_owned(),
            ..Default::default()
        };

        for code in [
            BrokerErrorCode::HelperOff,
            BrokerErrorCode::HelperIncompatible,
            BrokerErrorCode::HelperUnresponsive,
        ] {
            *next_err.lock().unwrap() =
                Some(TransportError::Broker(BrokerError::default_for(code)));
            let err = client
                .execute_batch(&write_req, &ctx)
                .expect_err("post-send error on mutation must be terminal");
            assert!(
                err.outcome_unknown,
                "code {code:?} must set outcome_unknown"
            );
            assert!(!err.allows_direct_fallback());
        }

        // Result-count mismatch after a mutating batch also becomes outcome_unknown.
        *next_resp.lock().unwrap() = Some(KeychainBatchResponse {
            ok: true,
            results: Vec::new(),
            error: None,
        });
        let err = client
            .execute_batch(&write_req, &ctx)
            .expect_err("mismatched result count on mutation");
        assert!(err.outcome_unknown);
        assert!(!err.allows_direct_fallback());
    }

    #[test]
    fn post_interrupt_rehello_rechecks_locked_screen_cache_capability() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let transport = ScriptedTransport::new(log);
        let next_err = Arc::clone(&transport.next_batch_error);
        let next_caps = Arc::clone(&transport.next_hello_caps);
        let mut client = BrokerClient::with_transport(Box::new(transport), "0.90.0");

        let mut req = sample_read_batch("proj-1", "proj-1");
        req.mode = RequestMode::LockedScreenCacheOnly;
        let ctx = AccountScopeContext {
            vault_id: "proj-1".to_owned(),
            ..Default::default()
        };

        *next_err.lock().unwrap() = Some(TransportError::Interrupted);
        client.ensure_hello().expect("initial hello with cache");
        *next_caps.lock().unwrap() = Some(AgentCapabilities {
            keychain_proxy: true,
            locked_screen_cache: false,
            level3_sessions: false,
        });
        let err = client
            .execute_batch(&req, &ctx)
            .expect_err("re-hello without locked_screen_cache must return MacLocked");
        assert_eq!(err.code, BrokerErrorCode::MacLocked);
    }

    #[test]
    fn pre_send_interrupted_on_mutation_returns_real_hello_error_instead_of_outcome_unknown() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let transport = ScriptedTransport::new(log);
        let next_batch_err = Arc::clone(&transport.next_batch_error);
        let next_hello_err = Arc::clone(&transport.next_hello_error);
        let mut client = BrokerClient::with_transport(Box::new(transport), "0.90.0");

        client.ensure_hello().expect("initial hello succeeds");
        *next_batch_err.lock().unwrap() = Some(TransportError::PreSendInterrupted);
        *next_hello_err.lock().unwrap() = Some(TransportError::Broker(BrokerError::default_for(
            BrokerErrorCode::HelperOff,
        )));

        let write_req = KeychainBatchRequest {
            home: sample_read_batch("proj-1", "proj-1").home,
            vault_id: "proj-1".to_owned(),
            mode: RequestMode::Normal,
            allowed_stage_accounts: Vec::new(),
            operations: vec![TypedKeychainOp::Update {
                operation_id: OperationId::new("op-presend").unwrap(),
                account: "proj-1".to_owned(),
                data: Zeroizing::new(br#"{"environments":{"default":{"A":"1"}}}"#.to_vec()),
                access: WriteAccessIntent::KeepExisting,
                environments: EnvironmentScope::AllProjectEnvironments,
            }],
        };
        let ctx = AccountScopeContext {
            vault_id: "proj-1".to_owned(),
            ..Default::default()
        };

        let err = client
            .execute_batch(&write_req, &ctx)
            .expect_err("re-hello failure after pre-send interruption must surface HelperOff");
        assert_eq!(err.code, BrokerErrorCode::HelperOff);
        assert!(
            !err.outcome_unknown,
            "nothing was sent before interruption, so outcome_unknown must stay false"
        );
        assert!(err.allows_direct_fallback());
    }
}
