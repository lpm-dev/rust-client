use std::collections::BTreeSet;
use std::fmt;
use std::io::{Read, Write};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::session::{
    CancelSessionQueriesRequest, CancelSessionQueriesResponse, CloseSessionRequest,
    CloseSessionResponse, InspectBindingsRequest, InspectBindingsResponse, OpenSessionRequest,
    OpenSessionResponse, RenewSessionRequest, RenewSessionResponse, SessionLogQuery,
    SessionLogResponse, SessionStatusRequest, SessionStatusResponse,
};
use crate::{
    MAX_ENVIRONMENTS_PER_REQUEST, MAX_MESSAGE_BYTES, MAX_OPERATION_ID_LEN,
    MIN_SUPPORTED_AGENT_PROTOCOL, PROTOCOL_VERSION, VAULT_KEYCHAIN_BASE_SERVICE,
};

/// Secret-free initial handshake sent before any vault payload so a squatter
/// learns nothing from the first message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HelloRequest {
    pub protocol_version: u16,
    pub client_version: String,
    pub min_agent_protocol: u16,
}

impl HelloRequest {
    pub fn current(client_version: impl Into<String>) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            client_version: client_version.into(),
            min_agent_protocol: MIN_SUPPORTED_AGENT_PROTOCOL,
        }
    }
}

/// Capabilities advertised by LPM Vault Agent in its verified `hello` reply.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentCapabilities {
    #[serde(default)]
    pub keychain_proxy: bool,
    #[serde(default)]
    pub locked_screen_cache: bool,
    #[serde(default)]
    pub level3_sessions: bool,
}

/// Reply to [`HelloRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HelloResponse {
    pub ok: bool,
    pub protocol_version: u16,
    pub agent_version: String,
    pub min_cli_protocol: u16,
    #[serde(default)]
    pub capabilities: AgentCapabilities,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<BrokerErrorCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl HelloResponse {
    /// Validates `self` against `cli_protocol` and `min_agent_protocol`.
    pub fn validate_for_client(
        &self,
        cli_protocol: u16,
        min_agent_protocol: u16,
    ) -> Result<(), BrokerError> {
        if !self.ok {
            let code = self.error.unwrap_or(BrokerErrorCode::HelperIncompatible);
            let message = self
                .detail
                .clone()
                .unwrap_or_else(|| code.default_message().to_owned());
            return Err(BrokerError::new(code, message));
        }
        if self.protocol_version < min_agent_protocol {
            return Err(BrokerError::new(
                BrokerErrorCode::HelperIncompatible,
                format!(
                    "LPM Vault helper protocol v{} is older than required v{}; update LPM Vault",
                    self.protocol_version, min_agent_protocol
                ),
            ));
        }
        if cli_protocol < self.min_cli_protocol {
            return Err(BrokerError::new(
                BrokerErrorCode::ClientUnsupported,
                format!(
                    "LPM CLI protocol v{} is older than LPM Vault helper's minimum v{}; update the CLI with `lpm self-update`",
                    cli_protocol, self.min_cli_protocol
                ),
            ));
        }
        Ok(())
    }
}

/// Identifies the caller's LPM home without passing a raw Keychain service
/// string; the Agent derives `dev.lpm.vault[:credential_scope]` from it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HomeScope {
    /// Hex-encoded SHA-256 digest of the canonical LPM home identity.
    pub home_digest: String,
    /// Optional non-default credential scope suffix (never a raw service name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_scope: Option<String>,
}

impl HomeScope {
    pub fn validate(&self) -> Result<(), String> {
        if self.home_digest.len() != 64
            || !self
                .home_digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("home_digest must be a 64-character lowercase hex SHA-256".to_owned());
        }
        if let Some(scope) = &self.credential_scope
            && scope.as_str() != &self.home_digest[..16]
        {
            return Err(
                "credential_scope must equal the first 16 hex characters of home_digest".to_owned(),
            );
        }
        Ok(())
    }

    /// Derives the canonical macOS Keychain service name (`dev.lpm.vault[:scope]`).
    pub fn derived_keychain_service(&self) -> Result<String, String> {
        self.validate()?;
        Ok(match &self.credential_scope {
            Some(scope) => format!("{VAULT_KEYCHAIN_BASE_SERVICE}:{scope}"),
            None => VAULT_KEYCHAIN_BASE_SERVICE.to_owned(),
        })
    }
}

/// Environment security class used for approval windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvironmentClass {
    Development,
    Production,
}

/// Classifies an environment name into [`EnvironmentClass`].
///
/// Environments marked sensitive in Vault, or named `live`, `prod`, or
/// `production` (ASCII case-insensitive), are [`EnvironmentClass::Production`];
/// everything else is [`EnvironmentClass::Development`].
#[inline]
pub fn classify_environment(
    name: &str,
    sensitive_environments: &BTreeSet<String>,
) -> EnvironmentClass {
    if sensitive_environments.contains(name)
        || name.eq_ignore_ascii_case("live")
        || name.eq_ignore_ascii_case("prod")
        || name.eq_ignore_ascii_case("production")
    {
        EnvironmentClass::Production
    } else {
        EnvironmentClass::Development
    }
}

/// Explicit set of environments a typed Keychain operation reads or writes.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "names", rename_all = "snake_case")]
pub enum EnvironmentScope {
    /// Operation touches only the listed canonical environment names.
    Named(Vec<String>),
    /// Operation touches every environment in the project (e.g. `env diff`,
    /// `env print --all`, `env copy` full check, or full values-item writes).
    AllProjectEnvironments,
}

impl EnvironmentScope {
    pub fn single(name: impl Into<String>) -> Self {
        Self::Named(vec![name.into()])
    }

    pub fn named<I, S>(names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut sorted: Vec<String> = names.into_iter().map(Into::into).collect();
        sorted.sort();
        sorted.dedup();
        Self::Named(sorted)
    }

    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::AllProjectEnvironments => Ok(()),
            Self::Named(names) => {
                if names.is_empty() {
                    return Err("named EnvironmentScope must list at least one environment".into());
                }
                if names.len() > MAX_ENVIRONMENTS_PER_REQUEST {
                    return Err(format!(
                        "EnvironmentScope lists {} environments, exceeding limit {}",
                        names.len(),
                        MAX_ENVIRONMENTS_PER_REQUEST
                    ));
                }
                for name in names {
                    lpm_env::resolver::validate_env_name(name)
                        .map_err(|err| format!("invalid environment name in scope: {err}"))?;
                }
                Ok(())
            }
        }
    }

    /// Computes the set of [`EnvironmentClass`] values required by this scope.
    pub fn required_classes(
        &self,
        sensitive_environments: &BTreeSet<String>,
    ) -> BTreeSet<EnvironmentClass> {
        match self {
            Self::AllProjectEnvironments => {
                BTreeSet::from([EnvironmentClass::Development, EnvironmentClass::Production])
            }
            Self::Named(names) => names
                .iter()
                .map(|name| classify_environment(name, sensitive_environments))
                .collect(),
        }
    }
}

/// Idempotency token attached to every mutating Keychain operation so a
/// disconnect retry never applies the same mutation twice.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct OperationId(String);

impl<'de> Deserialize<'de> for OperationId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(serde::de::Error::custom)
    }
}

impl OperationId {
    pub fn new(raw: impl Into<String>) -> Result<Self, String> {
        let value = raw.into();
        if value.is_empty()
            || value.len() > MAX_OPERATION_ID_LEN
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b':')
        {
            return Err("operation_id must be 1..=128 ASCII [A-Za-z0-9_-:] characters".to_owned());
        }
        Ok(Self(value))
    }

    #[inline]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Claimed access class of a Keychain item, matching `lpm-vault`'s `ClaimedAccess`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeychainAccessClass {
    Automatic,
    RequireApproval,
    Contradictory,
}

/// Allowed access-control intent for typed writes through the broker.
///
/// Raw Keychain ACL manipulation is intentionally absent; callers may only keep
/// existing access, write an open automatic item (when permitted), or require
/// approval matching the project's values item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriteAccessIntent {
    KeepExisting,
    Automatic,
    RequireApproval,
}

/// Single typed Keychain operation forwarded to LPM Vault Agent.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum TypedKeychainOp {
    ReadData {
        account: String,
        #[serde(default)]
        include_access: bool,
        environments: EnvironmentScope,
    },
    ReadAttributes {
        account: String,
        environments: EnvironmentScope,
    },
    ScopedList {
        environments: EnvironmentScope,
    },
    Update {
        operation_id: OperationId,
        account: String,
        #[serde(with = "zeroizing_bytes")]
        data: Zeroizing<Vec<u8>>,
        access: WriteAccessIntent,
        environments: EnvironmentScope,
    },
    Add {
        operation_id: OperationId,
        account: String,
        #[serde(with = "zeroizing_bytes")]
        data: Zeroizing<Vec<u8>>,
        access: WriteAccessIntent,
        environments: EnvironmentScope,
    },
    Delete {
        operation_id: OperationId,
        account: String,
        environments: EnvironmentScope,
    },
}

impl TypedKeychainOp {
    #[inline]
    pub fn environments(&self) -> &EnvironmentScope {
        match self {
            Self::ReadData { environments, .. }
            | Self::ReadAttributes { environments, .. }
            | Self::ScopedList { environments }
            | Self::Update { environments, .. }
            | Self::Add { environments, .. }
            | Self::Delete { environments, .. } => environments,
        }
    }

    #[inline]
    pub fn is_mutating(&self) -> bool {
        matches!(
            self,
            Self::Update { .. } | Self::Add { .. } | Self::Delete { .. }
        )
    }

    #[inline]
    pub fn operation_id(&self) -> Option<&OperationId> {
        match self {
            Self::Update { operation_id, .. }
            | Self::Add { operation_id, .. }
            | Self::Delete { operation_id, .. } => Some(operation_id),
            Self::ReadData { .. } | Self::ReadAttributes { .. } | Self::ScopedList { .. } => None,
        }
    }

    #[inline]
    pub fn account(&self) -> Option<&str> {
        match self {
            Self::ReadData { account, .. }
            | Self::ReadAttributes { account, .. }
            | Self::Update { account, .. }
            | Self::Add { account, .. }
            | Self::Delete { account, .. } => Some(account.as_str()),
            Self::ScopedList { .. } => None,
        }
    }
}

impl fmt::Debug for TypedKeychainOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReadData {
                account,
                include_access,
                environments,
            } => f
                .debug_struct("ReadData")
                .field("account", account)
                .field("include_access", include_access)
                .field("environments", environments)
                .finish(),
            Self::ReadAttributes {
                account,
                environments,
            } => f
                .debug_struct("ReadAttributes")
                .field("account", account)
                .field("environments", environments)
                .finish(),
            Self::ScopedList { environments } => f
                .debug_struct("ScopedList")
                .field("environments", environments)
                .finish(),
            Self::Update {
                operation_id,
                account,
                data,
                access,
                environments,
            } => f
                .debug_struct("Update")
                .field("operation_id", operation_id)
                .field("account", account)
                .field("data_len", &data.len())
                .field("access", access)
                .field("environments", environments)
                .finish(),
            Self::Add {
                operation_id,
                account,
                data,
                access,
                environments,
            } => f
                .debug_struct("Add")
                .field("operation_id", operation_id)
                .field("account", account)
                .field("data_len", &data.len())
                .field("access", access)
                .field("environments", environments)
                .finish(),
            Self::Delete {
                operation_id,
                account,
                environments,
            } => f
                .debug_struct("Delete")
                .field("operation_id", operation_id)
                .field("account", account)
                .field("environments", environments)
                .finish(),
        }
    }
}

/// Result corresponding 1-for-1 with a [`TypedKeychainOp`] in a batch.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TypedKeychainResult {
    Data {
        #[serde(default, with = "opt_zeroizing_bytes")]
        data: Option<Zeroizing<Vec<u8>>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        access: Option<KeychainAccessClass>,
        /// True when the values blob was projected to a subset of the project's
        /// stored environments (for example, production omitted under a
        /// development-only approval window). Callers MUST NOT merge and write
        /// back a projected values blob.
        #[serde(default, skip_serializing_if = "is_false")]
        projected: bool,
        /// `(environment, key)` pairs present in the returned projected blob
        /// whose values contain a hidden secret from an environment excluded by
        /// projection. Carries names only — never any excluded secret bytes.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        cross_class_tainted_keys: Vec<(String, String)>,
    },
    Attributes {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        access: Option<KeychainAccessClass>,
    },
    Accounts {
        accounts: Vec<(String, KeychainAccessClass)>,
    },
    Written {
        applied: bool,
    },
    Deleted {
        existed: bool,
    },
}

#[inline]
const fn is_false(value: &bool) -> bool {
    !*value
}

impl fmt::Debug for TypedKeychainResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Data {
                data,
                access,
                projected,
                cross_class_tainted_keys,
            } => f
                .debug_struct("Data")
                .field("data_len", &data.as_ref().map(|d| d.len()))
                .field("access", access)
                .field("projected", projected)
                .field("cross_class_tainted_count", &cross_class_tainted_keys.len())
                .finish(),
            Self::Attributes { access } => f
                .debug_struct("Attributes")
                .field("access", access)
                .finish(),
            Self::Accounts { accounts } => f
                .debug_struct("Accounts")
                .field("count", &accounts.len())
                .finish(),
            Self::Written { applied } => {
                f.debug_struct("Written").field("applied", applied).finish()
            }
            Self::Deleted { existed } => {
                f.debug_struct("Deleted").field("existed", existed).finish()
            }
        }
    }
}

/// Execution mode for a [`KeychainBatchRequest`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestMode {
    /// Normal interactive mode: Agent may reuse or open an approval window.
    #[default]
    Normal,
    /// Locked-screen mode: Agent serves only from its existing locked-screen
    /// cache for protected projects, never opens a new approval window, and
    /// refuses writes fast with [`BrokerErrorCode::MacLocked`].
    LockedScreenCacheOnly,
}

/// Batched typed Keychain request for a single vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeychainBatchRequest {
    pub home: HomeScope,
    pub vault_id: String,
    #[serde(default)]
    pub mode: RequestMode,
    /// Open transaction stage accounts declared in the project's journal, if any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_stage_accounts: Vec<String>,
    pub operations: Vec<TypedKeychainOp>,
}

/// Response to [`KeychainBatchRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeychainBatchResponse {
    pub ok: bool,
    #[serde(default)]
    pub results: Vec<TypedKeychainResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<BrokerError>,
}

/// Secret-free fire-and-forget notice sent after direct reads/writes of a
/// protected project so the Agent can maintain its locked-screen copy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "notice", rename_all = "snake_case", deny_unknown_fields)]
pub enum NoticeRequest {
    ProjectInUse {
        home: HomeScope,
        vault_id: String,
        environments: EnvironmentScope,
    },
    ProjectChanged {
        home: HomeScope,
        vault_id: String,
        environments: EnvironmentScope,
    },
}

/// Top-level wire request sent over XPC or the acceptance-test Unix socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum BrokerWireRequest {
    Hello(HelloRequest),
    KeychainBatch(KeychainBatchRequest),
    Notice(NoticeRequest),
    OpenSession(OpenSessionRequest),
    RenewSession(RenewSessionRequest),
    CloseSession(CloseSessionRequest),
    SessionStatus(SessionStatusRequest),
    CancelSessionQueries(CancelSessionQueriesRequest),
    SessionLog(SessionLogQuery),
    InspectBindings(InspectBindingsRequest),
}

/// Borrowed view of [`BrokerWireRequest`] for zero-clone serialization.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BrokerWireRequestRef<'a> {
    Hello(&'a HelloRequest),
    KeychainBatch(&'a KeychainBatchRequest),
    Notice(&'a NoticeRequest),
    OpenSession(&'a OpenSessionRequest),
    RenewSession(&'a RenewSessionRequest),
    CloseSession(&'a CloseSessionRequest),
    SessionStatus(&'a SessionStatusRequest),
    CancelSessionQueries(&'a CancelSessionQueriesRequest),
    SessionLog(&'a SessionLogQuery),
    InspectBindings(&'a InspectBindingsRequest),
}

impl BrokerWireRequestRef<'_> {
    #[inline]
    pub const fn is_hello(self) -> bool {
        matches!(self, Self::Hello(_))
    }

    pub fn to_owned_request(self) -> BrokerWireRequest {
        match self {
            Self::Hello(h) => BrokerWireRequest::Hello(h.clone()),
            Self::KeychainBatch(b) => BrokerWireRequest::KeychainBatch(b.clone()),
            Self::Notice(n) => BrokerWireRequest::Notice(n.clone()),
            Self::OpenSession(r) => BrokerWireRequest::OpenSession(r.clone()),
            Self::RenewSession(r) => BrokerWireRequest::RenewSession(r.clone()),
            Self::CloseSession(r) => BrokerWireRequest::CloseSession(r.clone()),
            Self::SessionStatus(r) => BrokerWireRequest::SessionStatus(r.clone()),
            Self::CancelSessionQueries(r) => BrokerWireRequest::CancelSessionQueries(r.clone()),
            Self::SessionLog(r) => BrokerWireRequest::SessionLog(r.clone()),
            Self::InspectBindings(r) => BrokerWireRequest::InspectBindings(r.clone()),
        }
    }
}

impl<'a> From<&'a BrokerWireRequest> for BrokerWireRequestRef<'a> {
    fn from(value: &'a BrokerWireRequest) -> Self {
        match value {
            BrokerWireRequest::Hello(h) => Self::Hello(h),
            BrokerWireRequest::KeychainBatch(b) => Self::KeychainBatch(b),
            BrokerWireRequest::Notice(n) => Self::Notice(n),
            BrokerWireRequest::OpenSession(r) => Self::OpenSession(r),
            BrokerWireRequest::RenewSession(r) => Self::RenewSession(r),
            BrokerWireRequest::CloseSession(r) => Self::CloseSession(r),
            BrokerWireRequest::SessionStatus(r) => Self::SessionStatus(r),
            BrokerWireRequest::CancelSessionQueries(r) => Self::CancelSessionQueries(r),
            BrokerWireRequest::SessionLog(r) => Self::SessionLog(r),
            BrokerWireRequest::InspectBindings(r) => Self::InspectBindings(r),
        }
    }
}

/// Top-level wire response returned by the Agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum BrokerWireResponse {
    Hello(HelloResponse),
    KeychainBatch(KeychainBatchResponse),
    NoticeAck,
    OpenSession(Box<OpenSessionResponse>),
    RenewSession(RenewSessionResponse),
    CloseSession(CloseSessionResponse),
    SessionStatus(SessionStatusResponse),
    CancelSessionQueries(CancelSessionQueriesResponse),
    SessionLog(SessionLogResponse),
    InspectBindings(InspectBindingsResponse),
}

/// Stable `env_broker.*` error codes shared across CLI, Agent, and JSON outputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrokerErrorCode {
    HelperOff,
    HelperIncompatible,
    HelperUnresponsive,
    HelperImpostor,
    ClientUnsupported,
    SandboxDetected,
    SessionRefused,
    ApprovalUnavailable,
    ApprovalDeclined,
    ApprovalCancelled,
    MacLocked,
    ScopeDenied,
    OperationForbidden,
    PortsExhausted,
    CredentialHeld,
    LocalNetworkDenied,
    RelayThrottled,
    SessionEnded,
    RestartRequired,
    SessionNotFound,
    RelayUnavailable,
}

impl BrokerErrorCode {
    #[inline]
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::HelperOff => "env_broker.helper_off",
            Self::HelperIncompatible => "env_broker.helper_incompatible",
            Self::HelperUnresponsive => "env_broker.helper_unresponsive",
            Self::HelperImpostor => "env_broker.helper_impostor",
            Self::ClientUnsupported => "env_broker.client_unsupported",
            Self::SandboxDetected => "env_broker.sandbox_detected",
            Self::SessionRefused => "env_broker.session_refused",
            Self::ApprovalUnavailable => "env_broker.approval_unavailable",
            Self::ApprovalDeclined => "env_broker.approval_declined",
            Self::ApprovalCancelled => "env_broker.approval_cancelled",
            Self::MacLocked => "env_broker.mac_locked",
            Self::ScopeDenied => "env_broker.scope_denied",
            Self::OperationForbidden => "env_broker.operation_forbidden",
            Self::PortsExhausted => "env_broker.ports_exhausted",
            Self::CredentialHeld => "env_broker.credential_held",
            Self::LocalNetworkDenied => "env_broker.local_network_denied",
            Self::RelayThrottled => "env_broker.relay_throttled",
            Self::SessionEnded => "env_broker.session_ended",
            Self::RestartRequired => "env_broker.restart_required",
            Self::SessionNotFound => "env_broker.session_not_found",
            Self::RelayUnavailable => "env_broker.relay_unavailable",
        }
    }

    pub const fn default_message(self) -> &'static str {
        match self {
            Self::HelperOff => {
                "LPM Vault's helper is not running. Open LPM Vault, or turn it on in System Settings → General → Login Items & Extensions."
            }
            Self::HelperIncompatible => {
                "LPM Vault's helper is incompatible with this CLI version. Update LPM Vault."
            }
            Self::HelperUnresponsive => {
                "LPM Vault's helper did not respond before the deadline. Open LPM Vault to check its status."
            }
            Self::HelperImpostor => {
                "Another program is answering for LPM Vault's helper. Open LPM Vault to repair it."
            }
            Self::ClientUnsupported => {
                "This LPM CLI is too old for LPM Vault's helper. Update the CLI: lpm self-update."
            }
            Self::SandboxDetected => {
                "A sandbox around this process blocks access to LPM Vault's helper. Rerun outside the sandbox or in a desktop terminal."
            }
            Self::SessionRefused => {
                "LPM Vault's helper refused this session because it is not an interactive desktop login (for example, an SSH session or a tmux/screen server started over SSH)."
            }
            Self::ApprovalUnavailable => {
                "Env approval is unavailable in this session; retry from an interactive macOS desktop session."
            }
            Self::ApprovalDeclined => {
                "Env access approval was declined; wait before retrying or approve in LPM Vault."
            }
            Self::ApprovalCancelled => {
                "Env access approval was cancelled; no secrets were released."
            }
            Self::MacLocked => "Your Mac is locked; unlock it to continue.",
            Self::ScopeDenied => {
                "The requested Keychain account or environment class is outside this approval window."
            }
            Self::OperationForbidden => {
                "This Keychain operation is forbidden through LPM Vault's helper."
            }
            Self::PortsExhausted => {
                "All 64 reserved local broker ports (23552–23615) are currently in use."
            }
            Self::CredentialHeld => {
                "This credential is held by LPM Vault and cannot be read directly."
            }
            Self::LocalNetworkDenied => {
                "Local Network permission was denied for LPM Vault Agent. Enable it in System Settings → Privacy & Security → Local Network."
            }
            Self::RelayThrottled => "LPM Vault Relay is being throttled by the OS scheduler.",
            Self::SessionEnded => "This brokered credential session has ended.",
            Self::RestartRequired => {
                "LPM Vault's helper restarted; restart this command to reconnect HTTPS API credentials."
            }
            Self::SessionNotFound => "The requested brokered credential session does not exist.",
            Self::RelayUnavailable => "LPM Vault Relay is unavailable; retry or open LPM Vault.",
        }
    }

    /// Whether the CLI may fall back to direct once-per-process Keychain
    /// prompting when the Agent returns this error on an in-process value path.
    #[inline]
    pub const fn allows_direct_fallback(self) -> bool {
        matches!(
            self,
            Self::HelperOff | Self::HelperIncompatible | Self::HelperUnresponsive
        )
    }
}

/// Structured error returned by LPM Vault Agent or the client transport.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{message}")]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BrokerError {
    pub code: BrokerErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_secs: Option<u64>,
    /// True when a mutating request may already have been applied by the Agent
    /// before a transport timeout or disconnect; prevents falling back to a
    /// duplicate direct write without replay protection.
    #[serde(default, skip_serializing_if = "is_false")]
    pub outcome_unknown: bool,
}

impl BrokerError {
    pub fn new(code: BrokerErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            retry_after_secs: None,
            outcome_unknown: false,
        }
    }

    pub fn default_for(code: BrokerErrorCode) -> Self {
        Self::new(code, code.default_message())
    }

    pub fn mutation_outcome_unknown(message: impl Into<String>) -> Self {
        Self {
            code: BrokerErrorCode::HelperUnresponsive,
            message: message.into(),
            retry_after_secs: None,
            outcome_unknown: true,
        }
    }

    pub fn with_retry_after(mut self, secs: u64) -> Self {
        self.retry_after_secs = Some(secs);
        self
    }

    #[inline]
    pub const fn allows_direct_fallback(&self) -> bool {
        !self.outcome_unknown && self.code.allows_direct_fallback()
    }
}

pub(crate) struct BoundedZeroizingWriter {
    pub(crate) buf: Zeroizing<Vec<u8>>,
    limit: usize,
    pub(crate) exceeded: bool,
}

impl BoundedZeroizingWriter {
    pub(crate) fn with_capacity(initial_capacity: usize, limit: usize) -> Self {
        Self {
            buf: Zeroizing::new(Vec::with_capacity(initial_capacity.min(limit))),
            limit,
            exceeded: false,
        }
    }
}

impl Write for BoundedZeroizingWriter {
    fn write(&mut self, chunk: &[u8]) -> std::io::Result<usize> {
        let needed = self.buf.len().saturating_add(chunk.len());
        if needed > self.limit {
            self.exceeded = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "broker message exceeds limit",
            ));
        }
        // Grow via a fresh Zeroizing buffer so dropping the previous buffer
        // explicitly wipes any secret bytes already written before freeing.
        if needed > self.buf.capacity() {
            let grown = self
                .buf
                .capacity()
                .saturating_mul(2)
                .max(needed)
                .min(self.limit);
            let mut next = Zeroizing::new(Vec::with_capacity(grown));
            next.extend_from_slice(&self.buf);
            self.buf = next;
        }
        self.buf.extend_from_slice(chunk);
        Ok(chunk.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Encodes a serializable broker message into a bounded, zeroizing JSON byte
/// buffer without ever growing past [`MAX_MESSAGE_BYTES`].
pub fn encode_payload<T: Serialize>(value: &T) -> Result<Zeroizing<Vec<u8>>, String> {
    encode_payload_with_capacity(value, 512)
}

/// Encodes a serializable broker message with an initial buffer capacity hint
/// so large secret-bearing frames avoid reallocating old heap slabs.
pub fn encode_payload_with_capacity<T: Serialize>(
    value: &T,
    initial_capacity: usize,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut writer = BoundedZeroizingWriter::with_capacity(initial_capacity, MAX_MESSAGE_BYTES);
    match serde_json::to_writer(&mut writer, value) {
        Ok(()) => Ok(writer.buf),
        Err(_) if writer.exceeded => Err(format!(
            "encoded broker message exceeds limit ({MAX_MESSAGE_BYTES} bytes)"
        )),
        Err(err) => Err(format!("failed to encode broker message: {err}")),
    }
}

impl BrokerWireRequestRef<'_> {
    /// Conservative encoded byte-size estimate for pre-sizing the zeroizing
    /// serialization buffer without reallocating secret payloads.
    pub fn estimated_encoded_bytes(self) -> usize {
        match self {
            Self::Hello(_)
            | Self::Notice(_)
            | Self::RenewSession(_)
            | Self::CloseSession(_)
            | Self::SessionStatus(_)
            | Self::CancelSessionQueries(_)
            | Self::SessionLog(_)
            | Self::InspectBindings(_) => 512,
            Self::OpenSession(_) => 2048,
            Self::KeychainBatch(batch) => {
                let stages_bytes: usize = batch
                    .allowed_stage_accounts
                    .iter()
                    .map(|s| s.len().saturating_add(4))
                    .sum();
                let ops_bytes: usize = batch
                    .operations
                    .iter()
                    .map(|op| {
                        let acct_len = op.account().map_or(0, str::len);
                        let env_len: usize = match op.environments() {
                            EnvironmentScope::AllProjectEnvironments => 64,
                            EnvironmentScope::Named(names) => 48usize.saturating_add(
                                names.iter().map(|name| name.len().saturating_add(4)).sum(),
                            ),
                        };
                        let data_len = match op {
                            TypedKeychainOp::Update { data, .. }
                            | TypedKeychainOp::Add { data, .. } => {
                                data.len().div_ceil(3).saturating_mul(4)
                            }
                            _ => 0,
                        };
                        256usize
                            .saturating_add(acct_len)
                            .saturating_add(env_len)
                            .saturating_add(data_len)
                    })
                    .sum();
                512usize
                    .saturating_add(batch.vault_id.len())
                    .saturating_add(stages_bytes)
                    .saturating_add(ops_bytes)
            }
        }
    }
}

/// Decodes a bounded JSON byte buffer into a broker message.
pub fn decode_payload<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, String> {
    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(format!(
            "broker message ({} bytes) exceeds limit ({MAX_MESSAGE_BYTES} bytes)",
            bytes.len()
        ));
    }
    serde_json::from_slice(bytes).map_err(|err| format!("failed to decode broker message: {err}"))
}

/// Writes a 4-byte big-endian length-prefixed frame to `writer`.
pub fn encode_frame<T: Serialize>(writer: &mut impl Write, value: &T) -> Result<(), String> {
    let payload = encode_payload(value)?;
    let len = u32::try_from(payload.len())
        .map_err(|_| "broker message length overflows u32".to_owned())?;
    writer
        .write_all(&len.to_be_bytes())
        .map_err(|err| format!("failed to write broker frame length: {err}"))?;
    writer
        .write_all(&payload)
        .map_err(|err| format!("failed to write broker frame payload: {err}"))?;
    writer
        .flush()
        .map_err(|err| format!("failed to flush broker frame: {err}"))?;
    Ok(())
}

/// Reads a 4-byte big-endian length-prefixed frame from `reader` with strict
/// [`MAX_MESSAGE_BYTES`] enforcement and bounded initial allocation.
pub fn decode_frame<T: for<'de> Deserialize<'de>>(reader: &mut impl Read) -> Result<T, String> {
    let mut header = [0u8; 4];
    reader
        .read_exact(&mut header)
        .map_err(|err| format!("failed to read broker frame length: {err}"))?;
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 || len > MAX_MESSAGE_BYTES {
        return Err(format!(
            "broker frame length {len} outside 1..={MAX_MESSAGE_BYTES}"
        ));
    }
    let mut payload = Zeroizing::new(Vec::with_capacity(len.min(64 * 1024)));
    let read = reader
        .take(len as u64)
        .read_to_end(&mut payload)
        .map_err(|err| format!("failed to read broker frame payload: {err}"))?;
    if read != len {
        return Err(format!(
            "failed to fill whole buffer: expected {len} bytes, got {read}"
        ));
    }
    decode_payload(&payload)
}

pub(crate) mod zeroizing_bytes {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S: Serializer>(
        value: &Zeroizing<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let encoded_len = value.len().div_ceil(3).saturating_mul(4);
        if encoded_len > crate::MAX_MESSAGE_BYTES {
            return Err(serde::ser::Error::custom(format!(
                "encoded broker payload exceeds limit ({} bytes)",
                crate::MAX_MESSAGE_BYTES
            )));
        }
        let mut encoded = Zeroizing::new(String::with_capacity(encoded_len));
        STANDARD.encode_string(value.as_slice(), &mut encoded);
        serializer.serialize_str(&encoded)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Zeroizing<Vec<u8>>, D::Error> {
        let encoded = Zeroizing::new(String::deserialize(deserializer)?);
        let mut out = Zeroizing::new(Vec::with_capacity(base64::decoded_len_estimate(
            encoded.len(),
        )));
        STANDARD
            .decode_vec(encoded.as_bytes(), &mut out)
            .map_err(serde::de::Error::custom)?;
        Ok(out)
    }
}

mod opt_zeroizing_bytes {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S: Serializer>(
        value: &Option<Zeroizing<Vec<u8>>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(bytes) => {
                let encoded_len = bytes.len().div_ceil(3).saturating_mul(4);
                if encoded_len > crate::MAX_MESSAGE_BYTES {
                    return Err(serde::ser::Error::custom(format!(
                        "encoded broker payload exceeds limit ({} bytes)",
                        crate::MAX_MESSAGE_BYTES
                    )));
                }
                let mut encoded = Zeroizing::new(String::with_capacity(encoded_len));
                STANDARD.encode_string(bytes.as_slice(), &mut encoded);
                serializer.serialize_some(encoded.as_str())
            }
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, D::Error> {
        let Some(encoded) = Option::<String>::deserialize(deserializer)?.map(Zeroizing::new) else {
            return Ok(None);
        };
        let mut out = Zeroizing::new(Vec::with_capacity(base64::decoded_len_estimate(
            encoded.len(),
        )));
        STANDARD
            .decode_vec(encoded.as_bytes(), &mut out)
            .map_err(serde::de::Error::custom)?;
        Ok(Some(out))
    }
}

pub(crate) mod zeroizing_string {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S: Serializer>(
        value: &Zeroizing<String>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(value.as_str())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Zeroizing<String>, D::Error> {
        String::deserialize(deserializer).map(Zeroizing::new)
    }
}

pub(crate) mod opt_zeroizing_string {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S: Serializer>(
        value: &Option<Zeroizing<String>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(s) => serializer.serialize_some(s.as_str()),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Zeroizing<String>>, D::Error> {
        Option::<String>::deserialize(deserializer).map(|opt| opt.map(Zeroizing::new))
    }
}

pub(crate) mod zeroizing_string_map {
    use std::collections::BTreeMap;

    use serde::ser::SerializeMap;
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S: Serializer>(
        value: &BTreeMap<String, Zeroizing<String>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(value.len()))?;
        for (k, v) in value {
            map.serialize_entry(k, v.as_str())?;
        }
        map.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<BTreeMap<String, Zeroizing<String>>, D::Error> {
        let raw = BTreeMap::<String, String>::deserialize(deserializer)?;
        Ok(raw
            .into_iter()
            .map(|(k, v)| (k, Zeroizing::new(v)))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_formatting_redacts_secret_payload_bytes() {
        let op = TypedKeychainOp::Update {
            operation_id: OperationId::new("op-1").unwrap(),
            account: "proj-1".to_owned(),
            data: Zeroizing::new(b"TOP_SECRET_VALUE_12345".to_vec()),
            access: WriteAccessIntent::KeepExisting,
            environments: EnvironmentScope::single("default"),
        };
        let rendered = format!("{op:?}");
        assert!(!rendered.contains("TOP_SECRET_VALUE_12345"));
        assert!(rendered.contains("data_len: 22"));

        let res = TypedKeychainResult::Data {
            data: Some(Zeroizing::new(b"ANOTHER_SECRET_999".to_vec())),
            access: Some(KeychainAccessClass::RequireApproval),
            projected: true,
            cross_class_tainted_keys: vec![("default".to_owned(), "LEAKED".to_owned())],
        };
        let rendered_res = format!("{res:?}");
        assert!(!rendered_res.contains("ANOTHER_SECRET_999"));
        assert!(rendered_res.contains("data_len: Some(18)"));
        assert!(rendered_res.contains("projected: true"));
    }

    #[test]
    fn base64_wire_encoding_stays_compact_and_enforces_max_message_bytes() {
        let blob = vec![b'a'; 12_000];
        let op = TypedKeychainOp::Update {
            operation_id: OperationId::new("op-compact").unwrap(),
            account: "proj-1".to_owned(),
            data: Zeroizing::new(blob),
            access: WriteAccessIntent::RequireApproval,
            environments: EnvironmentScope::AllProjectEnvironments,
        };
        let encoded = encode_payload(&op).expect("encode");
        assert!(
            encoded.len() < 17_000,
            "base64 payload should be ~1.33x, got {} bytes",
            encoded.len()
        );
        let decoded: TypedKeychainOp = decode_payload(&encoded).expect("decode");
        assert_eq!(decoded, op);

        let oversized = TypedKeychainOp::Update {
            operation_id: OperationId::new("op-huge").unwrap(),
            account: "proj-1".to_owned(),
            data: Zeroizing::new(vec![b'x'; MAX_MESSAGE_BYTES]),
            access: WriteAccessIntent::RequireApproval,
            environments: EnvironmentScope::AllProjectEnvironments,
        };
        let err = encode_payload(&oversized).expect_err("oversized payload must abort");
        assert!(err.contains("exceeds limit"));
    }

    #[test]
    fn classify_environment_matches_production_and_sensitive_rules() {
        let sensitive = BTreeSet::from(["eu-main".to_owned()]);
        assert_eq!(
            classify_environment("default", &sensitive),
            EnvironmentClass::Development
        );
        assert_eq!(
            classify_environment("staging", &sensitive),
            EnvironmentClass::Development
        );
        assert_eq!(
            classify_environment("live", &sensitive),
            EnvironmentClass::Production
        );
        assert_eq!(
            classify_environment("prod", &sensitive),
            EnvironmentClass::Production
        );
        assert_eq!(
            classify_environment("production", &sensitive),
            EnvironmentClass::Production
        );
        assert_eq!(
            classify_environment("PROD", &sensitive),
            EnvironmentClass::Production
        );
        assert_eq!(
            classify_environment("eu-main", &sensitive),
            EnvironmentClass::Production
        );
    }

    #[test]
    fn hello_response_checks_version_floors() {
        let ok = HelloResponse {
            ok: true,
            protocol_version: 1,
            agent_version: "1.4.0".to_owned(),
            min_cli_protocol: 1,
            capabilities: AgentCapabilities {
                keychain_proxy: true,
                locked_screen_cache: true,
                level3_sessions: false,
            },
            error: None,
            detail: None,
        };
        assert!(ok.validate_for_client(1, 1).is_ok());

        let old_agent = HelloResponse {
            protocol_version: 0,
            ..ok.clone()
        };
        assert_eq!(
            old_agent.validate_for_client(1, 1).unwrap_err().code,
            BrokerErrorCode::HelperIncompatible
        );

        let old_cli = HelloResponse {
            min_cli_protocol: 2,
            ..ok
        };
        assert_eq!(
            old_cli.validate_for_client(1, 1).unwrap_err().code,
            BrokerErrorCode::ClientUnsupported
        );
    }

    #[test]
    fn frame_round_trip_and_length_bounds() {
        let req = BrokerWireRequest::Hello(HelloRequest::current("0.90.0"));
        let mut buf = Vec::new();
        encode_frame(&mut buf, &req).expect("encode");
        let decoded: BrokerWireRequest = decode_frame(&mut buf.as_slice()).expect("decode");
        assert_eq!(decoded, req);

        // Oversized header must be rejected before allocating.
        let huge = ((MAX_MESSAGE_BYTES as u32) + 1).to_be_bytes();
        assert!(decode_frame::<BrokerWireRequest>(&mut huge.as_slice()).is_err());
        let zero = 0u32.to_be_bytes();
        assert!(decode_frame::<BrokerWireRequest>(&mut zero.as_slice()).is_err());
    }

    #[test]
    fn home_scope_requires_credential_scope_to_match_home_digest_prefix() {
        let digest = "0123456789abcdef".repeat(4);
        let valid_default = HomeScope {
            home_digest: digest.clone(),
            credential_scope: None,
        };
        assert!(valid_default.validate().is_ok());

        let valid_scoped = HomeScope {
            home_digest: digest.clone(),
            credential_scope: Some("0123456789abcdef".to_owned()),
        };
        assert!(valid_scoped.validate().is_ok());
        assert_eq!(
            valid_scoped.derived_keychain_service().unwrap(),
            "dev.lpm.vault:0123456789abcdef"
        );

        let mismatched = HomeScope {
            home_digest: digest,
            credential_scope: Some("fedcba9876543210".to_owned()),
        };
        assert!(mismatched.validate().is_err());
    }

    #[test]
    fn estimated_encoded_bytes_avoids_reallocation_with_max_named_environments() {
        let names: Vec<String> = (0..MAX_ENVIRONMENTS_PER_REQUEST)
            .map(|i| format!("environment-name-with-long-suffix-{i:03}"))
            .collect();
        let req = KeychainBatchRequest {
            home: HomeScope {
                home_digest: "a".repeat(64),
                credential_scope: Some("a".repeat(16)),
            },
            vault_id: "proj-1".to_owned(),
            mode: RequestMode::Normal,
            allowed_stage_accounts: Vec::new(),
            operations: vec![TypedKeychainOp::Update {
                operation_id: OperationId::new("op-many-envs").unwrap(),
                account: "proj-1".to_owned(),
                data: Zeroizing::new(vec![b's'; 4096]),
                access: WriteAccessIntent::RequireApproval,
                environments: EnvironmentScope::Named(names),
            }],
        };
        let wire = BrokerWireRequestRef::KeychainBatch(&req);
        let est = wire.estimated_encoded_bytes();
        let encoded = encode_payload_with_capacity(&wire, est).expect("encode");
        assert_eq!(
            encoded.capacity(),
            est.min(MAX_MESSAGE_BYTES),
            "estimated capacity must avoid reallocating secret buffers"
        );
    }
}
