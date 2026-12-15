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
    AccountScopeContext, BrokerError, BrokerErrorCode, BrokerWireRequest, BrokerWireResponse,
    HELLO_AFTER_INTERRUPT_TIMEOUT_MS, HELLO_INITIAL_TIMEOUT_MS, HelloRequest, HelloResponse,
    KeychainBatchRequest, KeychainBatchResponse, MIN_SUPPORTED_AGENT_PROTOCOL, NoticeRequest,
    OperationPolicyViolation, PROTOCOL_VERSION, validate_batch_request,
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

/// Low-level transport outcome distinguishing transient `Connection interrupted`
/// (which triggers one 12 s hello + same-`OperationId` retry) from terminal
/// [`BrokerError`] failures.
#[derive(Debug)]
pub enum TransportError {
    /// XPC `XPC_ERROR_CONNECTION_INTERRUPTED` or peer disconnect mid-flight.
    Interrupted,
    /// Classified terminal broker error.
    Broker(BrokerError),
}

/// Synchronous transport backing [`BrokerClient`].
pub trait BrokerTransport: Send {
    /// Sends `request` and waits up to `timeout` for a single reply.
    fn round_trip(
        &mut self,
        request: &BrokerWireRequest,
        timeout: Duration,
    ) -> Result<BrokerWireResponse, TransportError>;

    /// Sends a fire-and-forget secret-free notice without waiting for a reply.
    /// Must never block for longer than a non-blocking IPC enqueue.
    fn send_notice_nonblocking(&mut self, notice: &NoticeRequest);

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
        _request: &BrokerWireRequest,
        _timeout: Duration,
    ) -> Result<BrokerWireResponse, TransportError> {
        Err(TransportError::Broker(BrokerError::default_for(
            BrokerErrorCode::HelperOff,
        )))
    }

    fn send_notice_nonblocking(&mut self, _notice: &NoticeRequest) {}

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

    /// Overrides the `hello` timeouts (useful in tests for fast timeout checks).
    #[cfg(any(test, feature = "acceptance-test-hooks"))]
    pub fn with_hello_timeouts(mut self, initial: Duration, after_interrupt: Duration) -> Self {
        self.initial_hello_timeout = initial;
        self.retry_hello_timeout = after_interrupt;
        self
    }

    /// Returns the cached verified [`HelloResponse`] if `hello` already succeeded.
    #[inline]
    pub fn cached_hello(&self) -> Option<&HelloResponse> {
        self.hello.as_ref()
    }

    /// Sends a secret-free `hello` handshake and validates version floors.
    ///
    /// Retries once with the 12 s post-interrupt deadline if the Agent was
    /// interrupted mid-handshake.
    pub fn ensure_hello(&mut self) -> Result<&HelloResponse, BrokerError> {
        if self.hello.is_none() {
            let response = self.send_hello(self.initial_hello_timeout)?;
            self.hello = Some(response);
        }
        Ok(self.hello.as_ref().expect("set above"))
    }

    fn send_hello(&mut self, timeout: Duration) -> Result<HelloResponse, BrokerError> {
        let req = BrokerWireRequest::Hello(HelloRequest::current(self.client_version.clone()));
        match self.transport.round_trip(&req, timeout) {
            Ok(BrokerWireResponse::Hello(resp)) => validate_hello_reply(resp),
            Ok(_) => Err(BrokerError::new(
                BrokerErrorCode::HelperIncompatible,
                "LPM Vault helper returned an unexpected reply to hello",
            )),
            Err(TransportError::Interrupted) => {
                self.transport.reset();
                match self.transport.round_trip(&req, self.retry_hello_timeout) {
                    Ok(BrokerWireResponse::Hello(resp)) => validate_hello_reply(resp),
                    Ok(_) => Err(BrokerError::new(
                        BrokerErrorCode::HelperIncompatible,
                        "LPM Vault helper returned an unexpected reply to hello",
                    )),
                    Err(TransportError::Interrupted) => Err(BrokerError::default_for(
                        BrokerErrorCode::HelperUnresponsive,
                    )),
                    Err(TransportError::Broker(err)) => Err(err),
                }
            }
            Err(TransportError::Broker(err)) => Err(err),
        }
    }

    /// Executes a batched typed Keychain request after enforcing `hello` and
    /// pre-flight allowlist / vault-scope validation.
    ///
    /// If the connection is interrupted mid-batch, re-runs `hello` once (12 s
    /// deadline) and replays the exact same batch with identical `OperationId`s.
    pub fn execute_batch(
        &mut self,
        request: &KeychainBatchRequest,
        scope_ctx: &AccountScopeContext,
    ) -> Result<KeychainBatchResponse, BrokerError> {
        validate_batch_request(request, scope_ctx).map_err(map_policy_violation)?;
        let hello = self.ensure_hello()?.clone();
        if !hello.capabilities.keychain_proxy {
            return Err(BrokerError::new(
                BrokerErrorCode::HelperIncompatible,
                "LPM Vault helper does not advertise Keychain proxy support",
            ));
        }
        if request.mode == lpm_broker_protocol::RequestMode::LockedScreenCacheOnly
            && !hello.capabilities.locked_screen_cache
        {
            return Err(BrokerError::default_for(BrokerErrorCode::MacLocked));
        }

        let wire = BrokerWireRequest::KeychainBatch(request.clone());
        match self.transport.round_trip(&wire, self.request_timeout) {
            Ok(BrokerWireResponse::KeychainBatch(resp)) => finish_batch_response(resp, request),
            Ok(_) => Err(BrokerError::new(
                BrokerErrorCode::HelperIncompatible,
                "LPM Vault helper returned an unexpected reply to keychain batch",
            )),
            Err(TransportError::Interrupted) => {
                // Re-establish via secret-free hello (12 s deadline) and retry
                // once with the exact same OperationIds for replay safety.
                self.hello = None;
                self.transport.reset();
                let resp = self.send_hello_strict(self.retry_hello_timeout)?;
                if !resp.capabilities.keychain_proxy {
                    return Err(BrokerError::new(
                        BrokerErrorCode::HelperIncompatible,
                        "LPM Vault helper does not advertise Keychain proxy support",
                    ));
                }
                self.hello = Some(resp);
                match self.transport.round_trip(&wire, self.request_timeout) {
                    Ok(BrokerWireResponse::KeychainBatch(batch_resp)) => {
                        finish_batch_response(batch_resp, request)
                    }
                    Ok(_) => Err(BrokerError::new(
                        BrokerErrorCode::HelperIncompatible,
                        "LPM Vault helper returned an unexpected reply to keychain batch",
                    )),
                    Err(TransportError::Interrupted) => Err(BrokerError::default_for(
                        BrokerErrorCode::HelperUnresponsive,
                    )),
                    Err(TransportError::Broker(err)) => Err(err),
                }
            }
            Err(TransportError::Broker(err)) => Err(err),
        }
    }

    /// Sends a secret-free fire-and-forget notice (`ProjectInUse` /
    /// `ProjectChanged`) without blocking the CLI run.
    pub fn send_notice_nonblocking(&mut self, notice: &NoticeRequest) {
        self.transport.send_notice_nonblocking(notice);
    }

    fn send_hello_strict(&mut self, timeout: Duration) -> Result<HelloResponse, BrokerError> {
        let req = BrokerWireRequest::Hello(HelloRequest::current(self.client_version.clone()));
        match self.transport.round_trip(&req, timeout) {
            Ok(BrokerWireResponse::Hello(resp)) => validate_hello_reply(resp),
            Ok(_) => Err(BrokerError::new(
                BrokerErrorCode::HelperIncompatible,
                "LPM Vault helper returned an unexpected reply to hello",
            )),
            Err(TransportError::Interrupted) => Err(BrokerError::default_for(
                BrokerErrorCode::HelperUnresponsive,
            )),
            Err(TransportError::Broker(err)) => Err(err),
        }
    }
}

fn validate_hello_reply(resp: HelloResponse) -> Result<HelloResponse, BrokerError> {
    if !resp.ok && resp.error == Some(BrokerErrorCode::SessionRefused) {
        return Err(BrokerError::new(
            BrokerErrorCode::SessionRefused,
            session_refused_message(resp.detail.as_deref()),
        ));
    }
    resp.validate_for_client(PROTOCOL_VERSION, MIN_SUPPORTED_AGENT_PROTOCOL)?;
    Ok(resp)
}

fn finish_batch_response(
    resp: KeychainBatchResponse,
    request: &KeychainBatchRequest,
) -> Result<KeychainBatchResponse, BrokerError> {
    if !resp.ok {
        return Err(resp
            .error
            .unwrap_or_else(|| BrokerError::default_for(BrokerErrorCode::ApprovalUnavailable)));
    }
    if resp.results.len() != request.operations.len() {
        return Err(BrokerError::new(
            BrokerErrorCode::HelperIncompatible,
            format!(
                "LPM Vault helper returned {} results for {} operations",
                resp.results.len(),
                request.operations.len()
            ),
        ));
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
        | OperationPolicyViolation::BatchSizeInvalid { .. }
        | OperationPolicyViolation::DuplicateOperationId(_) => BrokerErrorCode::OperationForbidden,
    };
    BrokerError::new(code, violation.to_string())
}
