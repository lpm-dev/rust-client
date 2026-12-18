//! Versioned messages, typed Keychain operation allowlists, window errors, and
//! frozen constants shared between the LPM CLI (`lpm-broker-client`) and the
//! LPM Vault Agent.

pub mod messages;
pub mod policy;
pub mod session;

pub use messages::{
    AgentCapabilities, BrokerError, BrokerErrorCode, BrokerWireRequest, BrokerWireRequestRef,
    BrokerWireResponse, EnvironmentClass, EnvironmentScope, HelloRequest, HelloResponse, HomeScope,
    KeychainAccessClass, KeychainBatchRequest, KeychainBatchResponse, NoticeRequest, OperationId,
    RequestMode, TypedKeychainOp, TypedKeychainResult, WriteAccessIntent, classify_environment,
    decode_frame, decode_payload, encode_frame, encode_payload, encode_payload_with_capacity,
};
pub use policy::{
    AccountKind, AccountScopeContext, AllowedWriteFields, ExistingMarkerState,
    OperationFieldAllowlist, OperationPolicyViolation, classes_present_in_overrides_record,
    classes_present_in_values_blob, is_valid_vault_id, project_overrides_record_for_classes,
    project_values_blob_for_classes, validate_account_for_vault, validate_batch_request,
    validate_marker_update_preserves_protection, validate_operation,
};
pub use session::{
    ActiveSessionSummary, AgentStateSnapshot, ApprovalWindowSummary, BindingMetadataProjection,
    BrokerSecurityAlert, BrokerSessionLogEntry, CancelSessionQueriesRequest,
    CancelSessionQueriesResponse, CloseSessionRequest, CloseSessionResponse, HttpProxyGrant,
    InspectBindingsRequest, InspectBindingsResponse, MAX_BINDINGS_PER_SESSION,
    MAX_IDENTIFIER_LEN, MAX_LOG_FIELD_BYTES, MAX_SESSION_ID_LEN, MAX_SESSION_LOG_QUERY_LIMIT,
    ManageRequest, ManageResponse, OpenSessionRequest, OpenSessionResponse, OpenedSession,
    PG_SESSION_TOKEN_PREFIX, PG_SESSION_TOKEN_RANDOM_CHARS, PgStandinGrant, RelayChainedProxy,
    RelayEvent, RelayGrantRequest, RelayGrantResponse, RelayHealthResponse, RelayHttpBindingGrant,
    RelayHttpSessionGrant, RelayLeaseRequest, RelayLeaseResponse, RelayPgBindingGrant,
    RelayRevokeRequest, RelayRevokeResponse, RelaySessionCaMaterial, RelayWireRequest,
    RelayWireResponse, RenewSessionRequest, RenewSessionResponse, SessionEndReason, SessionId,
    SessionLogEntryKind, SessionLogQuery, SessionLogResponse, SessionStatusRequest,
    SessionStatusResponse, SystemLifecycleEvent, is_disallowed_ui_char, is_valid_pg_session_token,
};

/// Current CLI-to-Agent wire protocol version.
pub const PROTOCOL_VERSION: u16 = 1;
/// Lowest Agent protocol version accepted by this CLI.
pub const MIN_SUPPORTED_AGENT_PROTOCOL: u16 = 1;
/// Lowest CLI protocol version accepted by a matching Agent.
pub const MIN_SUPPORTED_CLI_PROTOCOL: u16 = 1;

/// Mach service name served by LPM Vault Agent for CLI requests.
pub const AGENT_MACH_SERVICE: &str = "dev.lpm.vault.agent";
/// Mach service name served by LPM Vault Agent for LPM Vault.app management.
pub const AGENT_MANAGE_MACH_SERVICE: &str = "dev.lpm.vault.agent.manage";

/// Apple Developer Team ID shared by CLI, Vault, and Agent.
pub const APPLE_TEAM_ID: &str = "823S8YKMRW";
/// Bundle/signing identifier for the LPM CLI.
pub const CLI_SIGNING_IDENTIFIER: &str = "dev.lpm.cli";
/// Bundle/signing identifier for LPM Vault.app.
pub const VAULT_SIGNING_IDENTIFIER: &str = "dev.lpm.vault";
/// Bundle/signing identifier for LPM Vault Agent.app.
pub const AGENT_SIGNING_IDENTIFIER: &str = "dev.lpm.vault.agent";
/// Bundle/signing identifier for LPM Vault Relay.xpc.
pub const RELAY_SIGNING_IDENTIFIER: &str = "dev.lpm.vault.relay";

/// Peer code-signing requirement enforced by release builds when connecting to
/// LPM Vault Agent (requires Apple notarization).
pub const PEER_REQUIREMENT_AGENT_RELEASE: &str = concat!(
    r#"anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists "#,
    r#"and certificate leaf[field.1.2.840.113635.100.6.1.13] exists "#,
    r#"and certificate leaf[subject.OU] = "823S8YKMRW" "#,
    r#"and identifier "dev.lpm.vault.agent" and notarized"#,
);

/// Peer code-signing requirement enforced by debug builds only (omits
/// `notarized` for locally signed development builds). Selected strictly via
/// `cfg(debug_assertions)`, never by runtime flag or environment variable.
pub const PEER_REQUIREMENT_AGENT_DEBUG: &str = concat!(
    r#"anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists "#,
    r#"and certificate leaf[field.1.2.840.113635.100.6.1.13] exists "#,
    r#"and certificate leaf[subject.OU] = "823S8YKMRW" "#,
    r#"and identifier "dev.lpm.vault.agent""#,
);

/// Peer code-signing requirement enforced by release Agents accepting the CLI.
pub const PEER_REQUIREMENT_CLI_RELEASE: &str = concat!(
    r#"anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists "#,
    r#"and certificate leaf[field.1.2.840.113635.100.6.1.13] exists "#,
    r#"and certificate leaf[subject.OU] = "823S8YKMRW" "#,
    r#"and identifier "dev.lpm.cli" and notarized"#,
);

/// Peer code-signing requirement enforced by release Agents accepting Vault.app.
pub const PEER_REQUIREMENT_VAULT_RELEASE: &str = concat!(
    r#"anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists "#,
    r#"and certificate leaf[field.1.2.840.113635.100.6.1.13] exists "#,
    r#"and certificate leaf[subject.OU] = "823S8YKMRW" "#,
    r#"and identifier "dev.lpm.vault" and notarized"#,
);

/// Peer code-signing requirement enforced by release Agents connecting to Relay.xpc.
pub const PEER_REQUIREMENT_RELAY_RELEASE: &str = concat!(
    r#"anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists "#,
    r#"and certificate leaf[field.1.2.840.113635.100.6.1.13] exists "#,
    r#"and certificate leaf[subject.OU] = "823S8YKMRW" "#,
    r#"and identifier "dev.lpm.vault.relay" and notarized"#,
);

/// Returns the compile-time peer requirement string the CLI enforces for the
/// Agent. Release builds always require `notarized`.
#[inline]
pub const fn cli_agent_peer_requirement() -> &'static str {
    #[cfg(debug_assertions)]
    {
        PEER_REQUIREMENT_AGENT_DEBUG
    }
    #[cfg(not(debug_assertions))]
    {
        PEER_REQUIREMENT_AGENT_RELEASE
    }
}

/// First port (inclusive) of the frozen loopback broker port block.
pub const PORT_BLOCK_START: u16 = 23552;
/// Last port (inclusive) of the frozen loopback broker port block.
pub const PORT_BLOCK_END: u16 = 23615;
/// Total number of ports in the frozen loopback broker port block (64).
pub const PORT_BLOCK_COUNT: usize = (PORT_BLOCK_END - PORT_BLOCK_START + 1) as usize;

/// Returns whether `port` lies within the frozen broker port block
/// (`23552..=23615`).
#[inline]
pub const fn is_in_port_block(port: u16) -> bool {
    port >= PORT_BLOCK_START && port <= PORT_BLOCK_END
}

/// Initial `hello` handshake deadline in milliseconds (2 s).
pub const HELLO_INITIAL_TIMEOUT_MS: u64 = 2_000;
/// `hello` handshake deadline after `Connection interrupted` in milliseconds
/// (12 s, accommodating launchd's ~10 s respawn throttle).
pub const HELLO_AFTER_INTERRUPT_TIMEOUT_MS: u64 = 12_000;
/// Maximum serialized payload size accepted on the wire (4 MiB).
pub const MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum number of typed Keychain operations permitted in a single batch.
pub const MAX_BATCH_OPS: usize = 32;
/// Maximum number of named environments in one [`EnvironmentScope::Named`].
pub const MAX_ENVIRONMENTS_PER_REQUEST: usize = 128;
/// Maximum byte length of an [`OperationId`].
pub const MAX_OPERATION_ID_LEN: usize = 128;

/// Base Keychain service name derived from `HomeScope` by the Agent.
pub const VAULT_KEYCHAIN_BASE_SERVICE: &str = "dev.lpm.vault";
/// Companion transaction journal marker account name.
pub const TRANSACTION_MARKER_ACCOUNT: &str = "__vault_transaction_v3__";
/// Prefix of staged transaction accounts checked against the open journal.
pub const TRANSACTION_STAGE_PREFIX: &str = "__vault_transaction_stage_v3__:";
/// Mac-level cache HMAC key open account name.
pub const CACHE_HMAC_ACCOUNT: &str = "__lpm_cache_hmac__";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frozen_port_block_has_exact_64_ports() {
        assert_eq!(PORT_BLOCK_START, 23552);
        assert_eq!(PORT_BLOCK_END, 23615);
        assert_eq!(PORT_BLOCK_COUNT, 64);
        assert!(!is_in_port_block(23551));
        assert!(is_in_port_block(23552));
        assert!(is_in_port_block(23615));
        assert!(!is_in_port_block(23616));
    }

    #[test]
    fn release_peer_requirements_always_include_notarized_and_team_id() {
        for req in [
            PEER_REQUIREMENT_AGENT_RELEASE,
            PEER_REQUIREMENT_CLI_RELEASE,
            PEER_REQUIREMENT_VAULT_RELEASE,
            PEER_REQUIREMENT_RELAY_RELEASE,
        ] {
            assert!(req.contains("notarized"), "missing notarized in {req}");
            assert!(
                req.contains(APPLE_TEAM_ID),
                "missing team id {APPLE_TEAM_ID} in {req}"
            );
        }
        assert!(PEER_REQUIREMENT_AGENT_RELEASE.contains(AGENT_SIGNING_IDENTIFIER));
        assert!(PEER_REQUIREMENT_CLI_RELEASE.contains(CLI_SIGNING_IDENTIFIER));
        assert!(PEER_REQUIREMENT_VAULT_RELEASE.contains(VAULT_SIGNING_IDENTIFIER));
    }
}
