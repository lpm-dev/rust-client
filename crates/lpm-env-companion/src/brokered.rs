//! Level-3 brokered credential engine types, binding schemas, broker-group
//! Keychain account naming, mirror consistency checks, values-item invariants,
//! and crash-safe marker/mirror lifecycle planners shared by the CLI, LPM Vault,
//! and the broker helpers.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use lpm_common::stored_env::{
    is_disallowed_metadata_char, is_safe_vault_id, is_valid_environment_name,
    is_valid_variable_name,
};
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use zeroize::Zeroizing;

use crate::account::{CompanionAccount, encode_vault_id};
use crate::graph::{BROKERED, BROKERED_SENTINEL_KIND, PROTECTED};
use crate::lifecycle::{MarkerChange, Mutation, Plan, Transaction, needs_resume, plan_resume};
use crate::marker::{FeatureEntry, FeatureState, Level, Marker, describe_json_error};
use crate::protection::{
    BrokeredKeyEntry, BrokeredMirror, MAX_DESTINATION_FIELD_BYTES, MAX_GENERATION,
    PROTECTION_FEATURE, ProtectionRecord, brokered_account, is_framework_client_prefix,
};

pub const BROKERED_FEATURE: &str = BROKERED.name;
pub const BROKERED_VERSION: u16 = 1;

pub const BROKER_KEYCHAIN_ACCESS_GROUP: &str = "823S8YKMRW.dev.lpm.vault.broker";
pub const BROKER_KEYCHAIN_BASE_SERVICE: &str = "dev.lpm.vault.broker";
pub const BROKER_SESSION_LOG_ACCOUNT: &str = "session-log";

pub const BROKER_BINDINGS_SCHEMA_VERSION: u8 = 1;
pub const BROKER_CREDENTIALS_SCHEMA_VERSION: u8 = 1;

pub const MAX_BINDINGS_PER_PROJECT: usize = 256;
pub const MAX_BINDINGS_RECORD_BYTES: usize = 256 * 1024;
pub const MAX_CREDENTIALS_PER_PROJECT: usize = 1_024;
pub const MAX_CREDENTIAL_BYTES: usize = 16 * 1024;
/// Exact maximum standard base64 length for `MAX_CREDENTIAL_BYTES` (16 KiB -> 21,848 chars).
const MAX_CREDENTIAL_BASE64_BYTES: usize = MAX_CREDENTIAL_BYTES.div_ceil(3) * 4;
pub const MAX_CREDENTIALS_RECORD_BYTES: usize = 512 * 1024;
pub const MAX_HOSTS_PER_BINDING: usize = 32;
pub const MAX_PLACEMENTS_PER_BINDING: usize = 8;
pub const MAX_PATH_RULES_PER_BINDING: usize = 64;
pub const MAX_KEPT_PARAMS: usize = 32;
pub const MAX_REDACT_FIELDS: usize = 32;
pub const MAX_CA_PEM_BYTES: usize = 64 * 1024;
pub const MAX_BINDING_LIFETIME_SECS: u64 = 12 * 60 * 60;
pub const MIN_BINDING_LIFETIME_SECS: u64 = 60;
pub const MAX_BINDING_CONNECTIONS: u32 = 256;
pub const MAX_SCRIPTS_PER_POLICY: usize = 64;
const BROKER_PORT_BLOCK_START: u16 = 23_552;
const BROKER_PORT_BLOCK_END: u16 = 23_615;

const BINDINGS_ACCOUNT_PREFIX: &str = "bindings:";
const CREDENTIALS_ACCOUNT_PREFIX: &str = "credentials:";
const PROTECTION_ACCOUNT_PREFIX: &str = "protection:";

/// Known provider catalog v1 preset identifiers.
pub const KNOWN_HTTP_PRESETS: &[&str] = &[
    "stripe",
    "openai",
    "anthropic",
    "supabase",
    "github",
    "vercel",
    "cloudflare",
    "twilio",
    "sendgrid",
    "resend",
    "postmark",
    "mailgun",
    "upstash",
    "turso",
    "algolia",
    "sentry",
    "prisma-accelerate",
    "clerk",
];

/// Multi-tenant domain suffixes on which wildcard hosts are always forbidden.
pub const FORBIDDEN_WILDCARD_SUFFIXES: &[&str] = &[
    "supabase.co",
    "upstash.io",
    "turso.io",
    "algolia.net",
    "algolianet.com",
    "vercel.app",
    "workers.dev",
    "amazonaws.com",
    "githubusercontent.com",
];

/// Local/internal DNS suffixes forbidden for HTTPS API bindings.
const FORBIDDEN_HTTP_HOST_SUFFIXES: &[&str] = &["localhost", "local", "internal", "home.arpa"];

/// Auth-style headers permitted for unknown (non-preset) HTTP keys.
pub const UNKNOWN_KEY_ALLOWED_HEADERS: &[&str] =
    &["authorization", "x-api-key", "api-key", "apikey"];

/// Query parameter names permitted for unknown (non-preset) HTTP keys when
/// explicitly opted into by the user in LPM Vault.
pub const UNKNOWN_KEY_ALLOWED_QUERY_PARAMS: &[&str] =
    &["key", "api_key", "apikey", "token", "access_token", "auth"];

/// Headers that may never be targeted by credential injection.
const FORBIDDEN_INJECTION_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "upgrade",
    "cookie",
    "set-cookie",
];

/// Non-secret standard JWT claims permitted in a JWT stand-in.
pub const ALLOWED_JWT_PRESERVED_CLAIMS: &[&str] =
    &["role", "ref", "exp", "iss", "iat", "aud", "nbf"];

/// Environment variable names managed by the broker/TLS runtime that may never
/// be bound as brokered credentials.
const BROKER_RESERVED_ENV_VARS: &[&str] = &[
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "NO_PROXY",
    "ALL_PROXY",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "GIT_SSL_CAINFO",
    "NODE_EXTRA_CA_CERTS",
    "DENO_CERT",
    "NODE_OPTIONS",
    "NODE_USE_ENV_PROXY",
];

/// PostgreSQL URL parameters that must be dropped from the stand-in URL and
/// may never appear in `kept_params`.
const FORBIDDEN_PG_KEPT_PARAMS: &[&str] = &[
    "channel_binding",
    "channelbinding",
    "require_auth",
    "requireauth",
    "requiressl",
    "options",
    "database",
    "service",
    "passfile",
    "password",
    "user",
    "host",
    "hostaddr",
    "port",
    "dbname",
    "replication",
    "krbsrvname",
    "gsslib",
    "gssencmode",
    "gssdelegation",
];

#[derive(Debug, Clone, Copy)]
enum PresetPlacementAllow {
    AuthorizationBearer,
    BasicUsername,
    BasicPassword,
    AuthorizationScheme(&'static str),
    Header(&'static str),
    QueryParam {
        name: &'static str,
        path_prefix: &'static str,
    },
    WebsocketJsonField {
        path_prefix: &'static str,
    },
}

#[derive(Debug, Clone, Copy)]
struct HttpPresetPolicy {
    exact_hosts: &'static [&'static str],
    /// Tenant-scoped suffixes where a single-label subdomain `<tenant>.<suffix>`
    /// is permitted (never multi-label, never a wildcard).
    tenant_exact_suffixes: &'static [&'static str],
    /// Vetted single-tenant domains where `*.<domain>` is permitted.
    wildcard_domains: &'static [&'static str],
    placements: &'static [PresetPlacementAllow],
    /// Path prefixes that the preset must never allow credential injection on.
    denied_paths: &'static [&'static str],
}

fn preset_policy(preset_id: &str) -> Option<HttpPresetPolicy> {
    use PresetPlacementAllow as P;
    Some(match preset_id {
        "stripe" => HttpPresetPolicy {
            exact_hosts: &["api.stripe.com", "files.stripe.com", "uploads.stripe.com"],
            tenant_exact_suffixes: &[],
            wildcard_domains: &[],
            placements: &[P::AuthorizationBearer, P::BasicUsername],
            denied_paths: &[],
        },
        "openai" => HttpPresetPolicy {
            exact_hosts: &["api.openai.com"],
            tenant_exact_suffixes: &[],
            wildcard_domains: &[],
            placements: &[P::AuthorizationBearer],
            denied_paths: &[],
        },
        "anthropic" => HttpPresetPolicy {
            exact_hosts: &["api.anthropic.com"],
            tenant_exact_suffixes: &[],
            wildcard_domains: &[],
            placements: &[P::Header("x-api-key"), P::AuthorizationBearer],
            denied_paths: &[],
        },
        "supabase" => HttpPresetPolicy {
            exact_hosts: &[],
            tenant_exact_suffixes: &["supabase.co"],
            wildcard_domains: &[],
            placements: &[
                P::AuthorizationBearer,
                P::Header("apikey"),
                P::QueryParam {
                    name: "apikey",
                    path_prefix: "/realtime/v1/",
                },
                P::WebsocketJsonField {
                    path_prefix: "/realtime/v1/",
                },
            ],
            denied_paths: &["/functions/v1"],
        },
        "github" => HttpPresetPolicy {
            exact_hosts: &["api.github.com", "uploads.github.com"],
            tenant_exact_suffixes: &[],
            wildcard_domains: &[],
            placements: &[P::AuthorizationBearer, P::AuthorizationScheme("token")],
            denied_paths: &[],
        },
        "vercel" => HttpPresetPolicy {
            exact_hosts: &["api.vercel.com"],
            tenant_exact_suffixes: &[],
            wildcard_domains: &[],
            placements: &[P::AuthorizationBearer],
            denied_paths: &[],
        },
        "cloudflare" => HttpPresetPolicy {
            exact_hosts: &["api.cloudflare.com"],
            tenant_exact_suffixes: &[],
            wildcard_domains: &[],
            placements: &[P::AuthorizationBearer, P::Header("x-auth-key")],
            denied_paths: &[],
        },
        "twilio" => HttpPresetPolicy {
            exact_hosts: &[
                "api.twilio.com",
                "verify.twilio.com",
                "messaging.twilio.com",
                "conversations.twilio.com",
            ],
            tenant_exact_suffixes: &[],
            wildcard_domains: &[],
            placements: &[P::BasicPassword],
            denied_paths: &[],
        },
        "sendgrid" => HttpPresetPolicy {
            exact_hosts: &["api.sendgrid.com"],
            tenant_exact_suffixes: &[],
            wildcard_domains: &[],
            placements: &[P::AuthorizationBearer],
            denied_paths: &[],
        },
        "resend" => HttpPresetPolicy {
            exact_hosts: &["api.resend.com"],
            tenant_exact_suffixes: &[],
            wildcard_domains: &[],
            placements: &[P::AuthorizationBearer],
            denied_paths: &[],
        },
        "postmark" => HttpPresetPolicy {
            exact_hosts: &["api.postmarkapp.com"],
            tenant_exact_suffixes: &[],
            wildcard_domains: &[],
            placements: &[
                P::Header("x-postmark-server-token"),
                P::Header("x-postmark-account-token"),
            ],
            denied_paths: &[],
        },
        "mailgun" => HttpPresetPolicy {
            exact_hosts: &["api.mailgun.net", "api.eu.mailgun.net"],
            tenant_exact_suffixes: &[],
            wildcard_domains: &[],
            placements: &[P::BasicPassword],
            denied_paths: &[],
        },
        "upstash" => HttpPresetPolicy {
            exact_hosts: &[],
            tenant_exact_suffixes: &["upstash.io"],
            wildcard_domains: &[],
            placements: &[P::AuthorizationBearer],
            denied_paths: &[],
        },
        "turso" => HttpPresetPolicy {
            exact_hosts: &[],
            tenant_exact_suffixes: &["turso.io"],
            wildcard_domains: &[],
            placements: &[P::AuthorizationBearer],
            denied_paths: &[],
        },
        "algolia" => HttpPresetPolicy {
            exact_hosts: &[],
            tenant_exact_suffixes: &["algolia.net", "algolianet.com"],
            wildcard_domains: &[],
            placements: &[P::Header("x-algolia-api-key")],
            denied_paths: &[],
        },
        "sentry" => HttpPresetPolicy {
            exact_hosts: &["sentry.io", "us.sentry.io", "de.sentry.io"],
            tenant_exact_suffixes: &[
                "ingest.sentry.io",
                "ingest.us.sentry.io",
                "ingest.de.sentry.io",
            ],
            wildcard_domains: &[],
            placements: &[P::AuthorizationBearer, P::Header("x-sentry-auth")],
            denied_paths: &[],
        },
        "prisma-accelerate" => HttpPresetPolicy {
            exact_hosts: &["accelerate.prisma-data.net"],
            tenant_exact_suffixes: &[],
            wildcard_domains: &[],
            placements: &[P::AuthorizationBearer, P::Header("x-api-key")],
            denied_paths: &[],
        },
        "clerk" => HttpPresetPolicy {
            exact_hosts: &["api.clerk.com"],
            tenant_exact_suffixes: &[],
            wildcard_domains: &[],
            placements: &[P::AuthorizationBearer],
            denied_paths: &[],
        },
        _ => return None,
    })
}

/// Parsed account name in the broker Keychain group (`dev.lpm.vault.broker`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum BrokerAccount {
    Bindings { vault_id: String },
    Credentials { vault_id: String },
    Protection { vault_id: String },
    SessionLog,
}

impl BrokerAccount {
    pub fn name(&self) -> String {
        match self {
            Self::Bindings { vault_id } => broker_bindings_account(vault_id),
            Self::Credentials { vault_id } => broker_credentials_account(vault_id),
            Self::Protection { vault_id } => broker_protection_account(vault_id),
            Self::SessionLog => BROKER_SESSION_LOG_ACCOUNT.to_owned(),
        }
    }

    pub fn parse(account: &str) -> Option<Self> {
        if account == BROKER_SESSION_LOG_ACCOUNT {
            return Some(Self::SessionLog);
        }
        let (prefix, kind) = if let Some(rest) = account.strip_prefix(BINDINGS_ACCOUNT_PREFIX) {
            (rest, 0u8)
        } else if let Some(rest) = account.strip_prefix(CREDENTIALS_ACCOUNT_PREFIX) {
            (rest, 1u8)
        } else {
            let rest = account.strip_prefix(PROTECTION_ACCOUNT_PREFIX)?;
            (rest, 2u8)
        };
        let decoded = URL_SAFE_NO_PAD.decode(prefix).ok()?;
        let vault_id = String::from_utf8(decoded).ok()?;
        if !is_safe_vault_id(&vault_id) || encode_vault_id(&vault_id) != prefix {
            return None;
        }
        match kind {
            0 => Some(Self::Bindings { vault_id }),
            1 => Some(Self::Credentials { vault_id }),
            2 => Some(Self::Protection { vault_id }),
            _ => None,
        }
    }

    pub fn vault_id(&self) -> Option<&str> {
        match self {
            Self::Bindings { vault_id }
            | Self::Credentials { vault_id }
            | Self::Protection { vault_id } => Some(vault_id.as_str()),
            Self::SessionLog => None,
        }
    }
}

pub fn broker_bindings_account(vault_id: &str) -> String {
    format!("{BINDINGS_ACCOUNT_PREFIX}{}", encode_vault_id(vault_id))
}

pub fn broker_credentials_account(vault_id: &str) -> String {
    format!("{CREDENTIALS_ACCOUNT_PREFIX}{}", encode_vault_id(vault_id))
}

pub fn broker_protection_account(vault_id: &str) -> String {
    format!("{PROTECTION_ACCOUNT_PREFIX}{}", encode_vault_id(vault_id))
}

/// The `brokered` v1 feature entry in the project marker.
///
/// The actual companion mirror record of kind `"brokered"` is owned by
/// `protected` v1 (so older CLIs' repair accepts it). This feature entry uses a
/// recordless sentinel kind so CLIs without Level-3 support refuse brokered
/// projects cleanly via `ifUnsupported: refuse`.
pub fn brokered_feature_entry() -> FeatureEntry {
    FeatureEntry {
        version: BROKERED_VERSION,
        if_unsupported: Level::Refuse,
        kinds: vec![BROKERED_SENTINEL_KIND.to_owned()],
        state: FeatureState::Active,
    }
}

/// The `brokered` v1 feature entry in `removing` state, written before deleting
/// the `brokered` mirror record when removing the project's last binding.
pub fn brokered_feature_removing_entry() -> FeatureEntry {
    FeatureEntry {
        state: FeatureState::Removing,
        ..brokered_feature_entry()
    }
}

/// Whether `marker` declares the `brokered` feature (active, removing, or in
/// an in-flight restore).
pub fn is_brokered_marker(marker: Option<&Marker>) -> bool {
    marker.is_some_and(|m| {
        m.feature(BROKERED_FEATURE).is_some()
            || m.restore
                .as_ref()
                .is_some_and(|restore| restore.features.contains_key(BROKERED_FEATURE))
    })
}

/// Why a variable name cannot be bound as a Level-3 brokered credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokeredKeyNameError {
    InvalidVariableName,
    ClientVisiblePrefix,
    DeniedEnvironmentVariable,
    ReservedByLpm,
}

impl fmt::Display for BrokeredKeyNameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidVariableName => formatter.write_str("variable name is invalid"),
            Self::ClientVisiblePrefix => formatter.write_str(
                "client-visible framework-prefixed keys cannot be converted to brokered credentials",
            ),
            Self::DeniedEnvironmentVariable => formatter.write_str(
                "process-control or runtime-hook variables cannot be converted to brokered credentials",
            ),
            Self::ReservedByLpm => formatter.write_str(
                "LPM-managed or proxy-control variables cannot be converted to brokered credentials",
            ),
        }
    }
}

impl std::error::Error for BrokeredKeyNameError {}

/// Validates that `key` is eligible to be a Level-3 brokered credential.
pub fn validate_brokered_key_name(key: &str) -> Result<(), BrokeredKeyNameError> {
    if !is_valid_variable_name(key) {
        return Err(BrokeredKeyNameError::InvalidVariableName);
    }
    if is_framework_client_prefix(key) {
        return Err(BrokeredKeyNameError::ClientVisiblePrefix);
    }
    if lpm_env::is_denied_env_var(key) {
        return Err(BrokeredKeyNameError::DeniedEnvironmentVariable);
    }
    if key.len() >= 4 && key[..4].eq_ignore_ascii_case("LPM_") {
        return Err(BrokeredKeyNameError::ReservedByLpm);
    }
    if BROKER_RESERVED_ENV_VARS
        .iter()
        .any(|reserved| key.eq_ignore_ascii_case(reserved))
    {
        return Err(BrokeredKeyNameError::ReservedByLpm);
    }
    Ok(())
}

/// Wire kind tag shared by `BrokeredKeyEntry` and `BindingRecord`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BrokeredKind {
    Postgresql,
    Http,
}

impl BrokeredKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Postgresql => "postgresql",
            Self::Http => "http",
        }
    }

    pub fn parse_str(value: &str) -> Option<Self> {
        match value {
            "postgresql" => Some(Self::Postgresql),
            "http" => Some(Self::Http),
            _ => None,
        }
    }
}

/// Why a bindings or credentials record is invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidBrokerRecord(pub String);

impl fmt::Display for InvalidBrokerRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for InvalidBrokerRecord {}

fn invalid(reason: impl Into<String>) -> InvalidBrokerRecord {
    InvalidBrokerRecord(reason.into())
}

fn validate_identifier_field(
    field: &str,
    value: &str,
    max_len: usize,
) -> Result<(), InvalidBrokerRecord> {
    if value.is_empty()
        || value.len() > max_len
        || value.trim() != value
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(invalid(format!("binding {field} is invalid")));
    }
    Ok(())
}

fn validate_metadata_field(
    field: &str,
    value: &str,
    max_len: usize,
) -> Result<(), InvalidBrokerRecord> {
    if value.is_empty() || value.len() > max_len || value.chars().any(is_disallowed_metadata_char) {
        return Err(invalid(format!("binding {field} is invalid")));
    }
    Ok(())
}

fn validate_ca_pem(pem: &str) -> Result<(), InvalidBrokerRecord> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    if pem.is_empty() || pem.len() > MAX_CA_PEM_BYTES || pem.contains('\0') {
        return Err(invalid(
            "custom CA PEM is empty, too large, or contains NUL",
        ));
    }
    let mut rest = pem;
    let mut blocks = 0usize;
    let mut chunk = [0u8; 1024];
    let mut decoded = [0u8; 768];
    loop {
        rest = rest.trim_start_matches(|ch: char| ch.is_ascii_whitespace());
        if rest.is_empty() {
            break;
        }
        let Some(after_begin) = rest.strip_prefix(BEGIN) else {
            return Err(invalid("custom CA PEM may only contain CERTIFICATE blocks"));
        };
        let Some(end_idx) = after_begin.find(END) else {
            return Err(invalid(
                "custom CA PEM does not contain a closing certificate marker",
            ));
        };
        let body = &after_begin[..end_idx];
        let mut chunk_len = 0usize;
        let mut total_b64 = 0usize;
        let mut saw_padding = false;
        for &byte in body.as_bytes() {
            if byte.is_ascii_whitespace() {
                continue;
            }
            if saw_padding && byte != b'=' {
                return Err(invalid(
                    "custom CA PEM does not contain valid base64 certificate bytes",
                ));
            }
            if byte == b'=' {
                saw_padding = true;
            }
            chunk[chunk_len] = byte;
            chunk_len += 1;
            total_b64 += 1;
            if chunk_len == chunk.len() {
                if STANDARD
                    .decode_slice(&chunk[..chunk_len], &mut decoded)
                    .is_err()
                {
                    return Err(invalid(
                        "custom CA PEM does not contain valid base64 certificate bytes",
                    ));
                }
                chunk_len = 0;
            }
        }
        if total_b64 == 0
            || (chunk_len > 0
                && STANDARD
                    .decode_slice(&chunk[..chunk_len], &mut decoded)
                    .is_err())
        {
            return Err(invalid(
                "custom CA PEM does not contain valid base64 certificate bytes",
            ));
        }
        blocks += 1;
        rest = &after_begin[end_idx + END.len()..];
    }
    if blocks == 0 {
        return Err(invalid(
            "custom CA PEM does not contain a certificate block",
        ));
    }
    Ok(())
}

fn validate_sha256_hex(hex: &str) -> Result<(), InvalidBrokerRecord> {
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(invalid(
            "certificate pin SPKI digest must be 64 lowercase hex characters",
        ));
    }
    Ok(())
}

/// Strictly loopback hosts (`localhost`, `127.0.0.0/8`, `::1`).
fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return ip.is_loopback();
    }
    false
}

/// Hosts that dial the local machine (loopback, unspecified `0.0.0.0`/`::`,
/// IPv4-mapped loopback `::ffff:127.0.0.0/8`, or trailing-dot `localhost.`).
fn is_local_target_host(host: &str) -> bool {
    let trimmed = host.trim_end_matches('.');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_loopback() || v4.is_unspecified(),
        Ok(IpAddr::V6(v6)) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified())
        }
        Err(_) => false,
    }
}

/// Private RFC 1918 / IPv6 ULA literal IP (never link-local `169.254/16`, never
/// public IP, never hostname). Used only with explicit
/// `allow_local_vm_bridge_plaintext` where the relay verifies the kernel route
/// goes through a local VM bridge interface.
fn is_private_vm_bridge_ip(host: &str) -> bool {
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_private(),
        Ok(IpAddr::V6(v6)) => (v6.segments()[0] & 0xfe00) == 0xfc00,
        Err(_) => false,
    }
}

fn validate_hostname_or_ip(host: &str) -> Result<(), InvalidBrokerRecord> {
    if host.is_empty()
        || host.len() > 253
        || host
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        || host.contains('/')
        || host.contains('\\')
        || host.contains('@')
        || host.contains('?')
        || host.contains('#')
    {
        return Err(invalid("binding host is invalid"));
    }
    if host.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    if host.contains(':') || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err(invalid("binding host is invalid"));
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
    {
        return Err(invalid("binding host contains disallowed characters"));
    }
    Ok(())
}

fn validate_unix_socket_path(path: &str) -> Result<(), InvalidBrokerRecord> {
    if !path.starts_with('/')
        || path.len() > 103
        || path.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
        || path.split('/').any(|seg| seg == "..")
    {
        return Err(invalid("PostgreSQL unix socket path is invalid"));
    }
    Ok(())
}

fn starts_with_ignore_ascii_case(value: &str, prefix: &str) -> bool {
    value.len() >= prefix.len() && value[..prefix.len()].eq_ignore_ascii_case(prefix)
}

fn is_forbidden_pg_kept_param(param: &str) -> bool {
    starts_with_ignore_ascii_case(param, "ssl")
        || starts_with_ignore_ascii_case(param, "gss")
        || starts_with_ignore_ascii_case(param, "_pq_")
        || FORBIDDEN_PG_KEPT_PARAMS
            .iter()
            .any(|forbidden| param.eq_ignore_ascii_case(forbidden))
}

fn is_valid_pg_kept_param_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn is_valid_pg_kept_param_value(value: &str) -> bool {
    value.len() <= MAX_DESTINATION_FIELD_BYTES
        && !value.bytes().any(|b| {
            b.is_ascii_control()
                || b.is_ascii_whitespace()
                || matches!(b, b'\'' | b'"' | b'\\' | b'&' | b'#')
        })
}

fn deserialize_unique_kept_params<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<String, String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct UniqueKeptParamsVisitor;

    impl<'de> Visitor<'de> for UniqueKeptParamsVisitor {
        type Value = BTreeMap<String, String>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a map of unique kept PostgreSQL URL parameters")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
            let mut map = BTreeMap::<String, String>::new();
            while let Some(key) = access.next_key::<String>()? {
                if map.len() >= MAX_KEPT_PARAMS {
                    return Err(serde::de::Error::custom(
                        "PostgreSQL binding lists too many kept URL parameters",
                    ));
                }
                if map
                    .keys()
                    .any(|existing| existing.eq_ignore_ascii_case(&key))
                {
                    return Err(serde::de::Error::custom(
                        "PostgreSQL binding lists a duplicate kept URL parameter",
                    ));
                }
                let value = access.next_value::<String>()?;
                map.insert(key, value);
            }
            Ok(map)
        }
    }

    deserializer.deserialize_map(UniqueKeptParamsVisitor)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PgProvider {
    Generic,
    Supabase,
    Neon,
    Rds,
    Railway,
    Local,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PgConnectionMode {
    Direct,
    SessionPooler,
    TransactionPooler,
    DedicatedPooler,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PgUrlSyntax {
    Uri,
    KeywordValue,
    Jdbc,
    DiscreteVars,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PgUpstreamAuth {
    Scram,
    ScramPlus,
    CleartextOverTls,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PgTrustPreset {
    SupabaseRoot2021,
    RdsGlobalBundle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PgPinMethod {
    SpkiSha256,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum PgUpstreamTrust {
    BundledRoots {},
    ProviderPreset {
        preset: PgTrustPreset,
    },
    CustomCa {
        #[serde(rename = "caPem")]
        ca_pem: String,
    },
    FirstContactPin {
        #[serde(rename = "spkiSha256")]
        spki_sha256: String,
        method: PgPinMethod,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PgReadabilityProbe {
    pub pg_authid_readable: bool,
    pub cron_job_readable: bool,
    pub probed_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PgCredentialMode {
    #[default]
    Static,
}

/// Companion variable names rewritten alongside a discrete `DB_PASSWORD`-style
/// binding (for example `DB_HOST`, `DB_PORT`, `DB_USER`, `DB_NAME`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PgDiscreteKeys {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database_key: Option<String>,
}

/// PostgreSQL Level-3 binding specification stored in `bindings:<b64url(vaultId)>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PostgresqlBinding {
    pub host: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unix_socket_path: Option<String>,
    pub database: String,
    pub user: String,
    pub provider: PgProvider,
    pub mode: PgConnectionMode,
    pub url_syntax: PgUrlSyntax,
    #[serde(default, deserialize_with = "deserialize_unique_kept_params")]
    pub kept_params: BTreeMap<String, String>,
    pub upstream_auth: PgUpstreamAuth,
    #[serde(default)]
    pub require_channel_binding: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_auth: Option<String>,
    /// Allows plaintext upstream only to loopback (`localhost`, `127.0.0.0/8`,
    /// `::1`) or a local Unix socket.
    #[serde(default)]
    pub plaintext_loopback: bool,
    /// Explicit opt-in for plaintext upstream to a private RFC 1918 / ULA IP
    /// whose route must be verified by the relay to traverse a local VM bridge.
    #[serde(default)]
    pub allow_local_vm_bridge_plaintext: bool,
    pub trust: PgUpstreamTrust,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_version_major: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readability: Option<PgReadabilityProbe>,
    #[serde(default)]
    pub credential_mode: PgCredentialMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing_options: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discrete_keys: Option<PgDiscreteKeys>,
}

impl PostgresqlBinding {
    pub fn validate(&self, primary_key: &str) -> Result<(), InvalidBrokerRecord> {
        validate_hostname_or_ip(&self.host)?;
        if let Some(socket) = &self.unix_socket_path {
            validate_unix_socket_path(socket)?;
            if !is_loopback_host(&self.host) {
                return Err(invalid(
                    "PostgreSQL unix-socket binding must use a loopback host",
                ));
            }
        }
        if self.port == 0 {
            return Err(invalid(
                "PostgreSQL binding port must be between 1 and 65535",
            ));
        }
        if self.unix_socket_path.is_none()
            && is_local_target_host(&self.host)
            && (BROKER_PORT_BLOCK_START..=BROKER_PORT_BLOCK_END).contains(&self.port)
        {
            return Err(invalid(
                "PostgreSQL local binding port must not target the broker listener port block",
            ));
        }
        validate_metadata_field("database", &self.database, 128)?;
        validate_metadata_field("user", &self.user, 128)?;

        if self.kept_params.len() > MAX_KEPT_PARAMS {
            return Err(invalid(
                "PostgreSQL binding lists too many kept URL parameters",
            ));
        }
        for (idx, (k, v)) in self.kept_params.iter().enumerate() {
            if !is_valid_pg_kept_param_name(k) {
                return Err(invalid("PostgreSQL binding kept parameter name is invalid"));
            }
            if self
                .kept_params
                .keys()
                .take(idx)
                .any(|prev| prev.eq_ignore_ascii_case(k))
            {
                return Err(invalid(
                    "PostgreSQL binding kept parameter names must not collide ignoring case",
                ));
            }
            if is_forbidden_pg_kept_param(k) {
                return Err(invalid(format!(
                    "PostgreSQL binding kept parameter {k:?} must not be carried on the stand-in URL"
                )));
            }
            if !is_valid_pg_kept_param_value(v) {
                return Err(invalid(
                    "PostgreSQL binding kept parameter value is invalid",
                ));
            }
        }

        if let Some(req_auth) = &self.require_auth {
            validate_pg_require_auth(req_auth, self.upstream_auth)?;
        }
        if let Some(routing) = &self.routing_options {
            validate_pg_routing_options(routing)?;
        }
        if let Some(major) = self.server_version_major
            && !(9..=99).contains(&major)
        {
            return Err(invalid("PostgreSQL serverVersionMajor is out of range"));
        }

        if self.plaintext_loopback && self.allow_local_vm_bridge_plaintext {
            return Err(invalid(
                "plaintextLoopback and allowLocalVmBridgePlaintext are mutually exclusive",
            ));
        }
        let is_plaintext = self.plaintext_loopback || self.allow_local_vm_bridge_plaintext;

        match &self.trust {
            PgUpstreamTrust::BundledRoots {} | PgUpstreamTrust::ProviderPreset { .. } => {}
            PgUpstreamTrust::CustomCa { ca_pem } => validate_ca_pem(ca_pem)?,
            PgUpstreamTrust::FirstContactPin { spki_sha256, .. } => {
                validate_sha256_hex(spki_sha256)?;
                if self.upstream_auth == PgUpstreamAuth::CleartextOverTls {
                    return Err(invalid(
                        "first-contact certificate pins are forbidden with cleartext upstream authentication",
                    ));
                }
                if is_plaintext {
                    return Err(invalid(
                        "first-contact certificate pins cannot be combined with plaintext upstream",
                    ));
                }
            }
        }

        if is_plaintext {
            if self.upstream_auth == PgUpstreamAuth::ScramPlus || self.require_channel_binding {
                return Err(invalid(
                    "channel binding (SCRAM-PLUS) requires TLS and cannot be combined with plaintext upstream",
                ));
            }
            if self.upstream_auth == PgUpstreamAuth::CleartextOverTls {
                return Err(invalid(
                    "cleartext upstream authentication requires verified TLS and cannot use plaintext upstream",
                ));
            }
        }

        if self.require_channel_binding && self.upstream_auth != PgUpstreamAuth::ScramPlus {
            return Err(invalid(
                "requireChannelBinding requires scram-plus upstream authentication",
            ));
        }

        if self.upstream_auth == PgUpstreamAuth::CleartextOverTls
            && !matches!(
                self.trust,
                PgUpstreamTrust::ProviderPreset { .. } | PgUpstreamTrust::CustomCa { .. }
            )
        {
            return Err(invalid(
                "cleartext upstream authentication requires a provider preset or custom CA",
            ));
        }

        if self.plaintext_loopback
            && self.unix_socket_path.is_none()
            && !is_loopback_host(&self.host)
        {
            return Err(invalid(
                "plaintextLoopback is only allowed for loopback hosts or unix sockets",
            ));
        }

        if self.allow_local_vm_bridge_plaintext {
            if self.unix_socket_path.is_some() {
                return Err(invalid(
                    "allowLocalVmBridgePlaintext cannot be combined with unixSocketPath",
                ));
            }
            if !is_private_vm_bridge_ip(&self.host) {
                return Err(invalid(
                    "allowLocalVmBridgePlaintext requires a private RFC 1918 or IPv6 ULA literal address",
                ));
            }
        }

        match (self.url_syntax, &self.discrete_keys) {
            (PgUrlSyntax::DiscreteVars, Some(discrete)) => {
                let mut seen = BTreeSet::new();
                seen.insert(primary_key);
                let mut count = 0usize;
                for key in discrete.iter_keys() {
                    count += 1;
                    validate_brokered_key_name(key).map_err(|err| {
                        invalid(format!(
                            "PostgreSQL discrete companion key is invalid: {err}"
                        ))
                    })?;
                    if !seen.insert(key) {
                        return Err(invalid(
                            "PostgreSQL discrete companion keys must be distinct from each other and the password key",
                        ));
                    }
                }
                if count == 0 {
                    return Err(invalid(
                        "discrete-variable PostgreSQL binding must specify at least one companion key",
                    ));
                }
            }
            (PgUrlSyntax::DiscreteVars, None) => {
                return Err(invalid(
                    "discrete-variable PostgreSQL binding requires discreteKeys",
                ));
            }
            (_, Some(_)) => {
                return Err(invalid(
                    "discreteKeys is only allowed when urlSyntax is discrete-vars",
                ));
            }
            (_, None) => {}
        }

        Ok(())
    }
}

fn validate_pg_require_auth(
    require_auth: &str,
    upstream_auth: PgUpstreamAuth,
) -> Result<(), InvalidBrokerRecord> {
    validate_metadata_field("requireAuth", require_auth, 128)?;
    let chosen = match upstream_auth {
        PgUpstreamAuth::ScramPlus | PgUpstreamAuth::Scram => "scram-sha-256",
        PgUpstreamAuth::CleartextOverTls => "password",
    };
    let mut has_positive = false;
    let mut has_negated = false;
    let mut chosen_allowed = false;
    let mut seen_scram = false;
    let mut seen_password = false;
    for raw_item in require_auth.split(',') {
        if raw_item.is_empty() || raw_item.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(invalid(
                "PostgreSQL requireAuth contains an empty or whitespace-padded method",
            ));
        }
        let (negated, method) = match raw_item.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, raw_item),
        };
        let seen_flag = match method {
            "scram-sha-256" => &mut seen_scram,
            "password" => &mut seen_password,
            _ => {
                return Err(invalid(format!(
                    "PostgreSQL requireAuth method {method:?} is unsupported by the broker"
                )));
            }
        };
        if *seen_flag {
            return Err(invalid("PostgreSQL requireAuth lists a duplicate method"));
        }
        *seen_flag = true;
        if negated {
            has_negated = true;
            if method == chosen {
                return Err(invalid(
                    "PostgreSQL requireAuth forbids the binding's configured upstreamAuth method",
                ));
            }
        } else {
            has_positive = true;
            if method == chosen {
                chosen_allowed = true;
            }
        }
        if has_positive && has_negated {
            return Err(invalid(
                "PostgreSQL requireAuth cannot mix positive and negated methods",
            ));
        }
    }
    if has_positive && !chosen_allowed {
        return Err(invalid(
            "PostgreSQL requireAuth does not permit the binding's configured upstreamAuth method",
        ));
    }
    Ok(())
}

fn validate_pg_routing_options(routing: &str) -> Result<(), InvalidBrokerRecord> {
    validate_metadata_field("routingOptions", routing, 256)?;
    let mut count = 0usize;
    for token in routing.split_ascii_whitespace() {
        count += 1;
        let value = token
            .strip_prefix("endpoint=")
            .or_else(|| token.strip_prefix("reference="))
            .ok_or_else(|| {
                invalid(
                    "PostgreSQL routingOptions may only contain endpoint=<id> or reference=<id> tokens",
                )
            })?;
        if value.is_empty()
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(invalid("PostgreSQL routingOptions value is invalid"));
        }
    }
    if count == 0 {
        return Err(invalid("PostgreSQL routingOptions must not be blank"));
    }
    Ok(())
}

impl PgDiscreteKeys {
    fn iter_keys(&self) -> impl Iterator<Item = &str> + '_ {
        [
            self.host_key.as_deref(),
            self.port_key.as_deref(),
            self.user_key.as_deref(),
            self.database_key.as_deref(),
        ]
        .into_iter()
        .flatten()
    }
}

fn is_valid_http_token(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn domain_matches_suffix(domain: &str, suffix: &str) -> bool {
    domain
        .strip_suffix(suffix)
        .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.'))
}

fn domain_is_strict_subdomain(domain: &str, suffix: &str) -> bool {
    // Turso AWS databases use `<db>-<org>.<region>.turso.io` (up to 2 tenant labels);
    // all other tenant suffixes allow strictly 1 label (`<tenant>.<suffix>`).
    let max_dots = usize::from(suffix == "turso.io");
    domain.strip_suffix(suffix).is_some_and(|prefix| {
        prefix.len() > 1
            && prefix.ends_with('.')
            && prefix[..prefix.len() - 1]
                .bytes()
                .filter(|&b| b == b'.')
                .count()
                <= max_dots
    })
}

fn validate_http_host(
    host: &str,
    preset: Option<HttpPresetPolicy>,
) -> Result<(), InvalidBrokerRecord> {
    if host.is_empty() || host.len() > 253 {
        return Err(invalid("HTTP binding host is empty or too long"));
    }
    if host.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(invalid("HTTP binding host must be lowercase"));
    }
    if host.parse::<IpAddr>().is_ok() {
        return Err(invalid(
            "HTTP binding host must be a DNS name, not an IP literal",
        ));
    }
    let (is_wildcard, domain) = match host.strip_prefix("*.") {
        Some(rest) => (true, rest),
        None => (false, host),
    };
    if domain.contains('*') {
        return Err(invalid(
            "HTTP binding host wildcard is only allowed as a leading '*.'",
        ));
    }
    if domain.is_empty()
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
        || !domain.contains('.')
    {
        return Err(invalid("HTTP binding host must be a valid DNS domain"));
    }
    let mut last_label = "";
    for label in domain.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(invalid("HTTP binding host label is invalid"));
        }
        last_label = label;
    }
    // Reject numeric/octal/hex IPv4 shorthands (`127.1`, `0x7f.0.0.1`,
    // `0177.0.0.1`, `169.254.43518`): RFC 1123 / DNS TLDs are never purely
    // numeric or hex-prefixed (`0x...`).
    if last_label.bytes().all(|b| b.is_ascii_digit())
        || (last_label.starts_with("0x") && last_label[2..].bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(invalid(
            "HTTP binding host must not be a numeric or hex IP shorthand",
        ));
    }
    if FORBIDDEN_HTTP_HOST_SUFFIXES
        .iter()
        .any(|suffix| domain_matches_suffix(domain, suffix))
    {
        return Err(invalid(
            "HTTP binding host must not target local or internal domains",
        ));
    }
    if is_wildcard {
        if FORBIDDEN_WILDCARD_SUFFIXES
            .iter()
            .any(|suffix| domain_matches_suffix(domain, suffix))
        {
            return Err(invalid(
                "wildcard HTTP hosts are forbidden on multi-tenant provider suffixes",
            ));
        }
        let Some(policy) = preset else {
            return Err(invalid(
                "wildcard HTTP hosts are only permitted for vetted provider presets",
            ));
        };
        if !policy.wildcard_domains.contains(&domain) {
            return Err(invalid(
                "wildcard HTTP host is not in this preset's vetted domain allowlist",
            ));
        }
        return Ok(());
    }
    if let Some(policy) = preset {
        let exact_match = policy.exact_hosts.contains(&domain);
        let tenant_match = policy
            .tenant_exact_suffixes
            .iter()
            .any(|suffix| domain_is_strict_subdomain(domain, suffix));
        let wildcard_base_match = policy
            .wildcard_domains
            .iter()
            .any(|base| domain_is_strict_subdomain(domain, base));
        if !exact_match && !tenant_match && !wildcard_base_match {
            return Err(invalid(
                "HTTP binding host is not allowed for the selected provider preset",
            ));
        }
    }
    Ok(())
}

fn validate_http_path_prefix(
    path: &str,
    require_lowercase: bool,
) -> Result<(), InvalidBrokerRecord> {
    if !path.starts_with('/')
        || path.len() > 512
        || path.bytes().any(|b| b.is_ascii_control() || b == b'\\')
    {
        return Err(invalid(
            "HTTP path rule must start with '/' and contain no control characters or backslashes",
        ));
    }
    if path.contains('?') || path.contains('#') || path.contains(';') || path.contains('%') {
        return Err(invalid(
            "HTTP path rule must be canonical with no query, fragment, path parameters, or percent-encoding",
        ));
    }
    if path.contains("//") {
        return Err(invalid(
            "HTTP path rule must not contain empty segments ('//')",
        ));
    }
    if require_lowercase && path.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(invalid(
            "HTTP deny-list path rules must be lowercase to match folded paths",
        ));
    }
    for segment in path.split('/') {
        if segment == "." || segment == ".." {
            return Err(invalid("HTTP path rule must not contain dot segments"));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum HttpPlacement {
    AuthorizationBearer {},
    RawAuthorization {},
    AuthorizationScheme {
        scheme: String,
    },
    Header {
        name: String,
    },
    /// HTTP Basic authentication with the credential as the username and an
    /// empty password (e.g., Stripe Basic auth).
    BasicUsername {},
    BasicPassword {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
    },
    QueryParam {
        name: String,
        #[serde(
            rename = "pathPrefix",
            default,
            skip_serializing_if = "Option::is_none"
        )]
        path_prefix: Option<String>,
    },
    WebsocketJsonField {
        #[serde(rename = "pathPrefix")]
        path_prefix: String,
        events: Vec<String>,
        #[serde(rename = "fieldPath")]
        field_path: Vec<String>,
    },
}

impl HttpPlacement {
    fn validate(&self, preset: Option<HttpPresetPolicy>) -> Result<(), InvalidBrokerRecord> {
        match self {
            Self::AuthorizationBearer {} => {}
            Self::RawAuthorization {} => {
                if preset.is_none() {
                    return Err(invalid(
                        "raw-authorization placement is only allowed for catalog presets",
                    ));
                }
            }
            Self::AuthorizationScheme { scheme } => {
                if !is_valid_http_token(scheme) || scheme.len() > 64 {
                    return Err(invalid("HTTP authorization scheme is invalid"));
                }
                if scheme.eq_ignore_ascii_case("bearer") || scheme.eq_ignore_ascii_case("basic") {
                    return Err(invalid(
                        "use authorization-bearer or basic-password instead of authorization-scheme",
                    ));
                }
            }
            Self::Header { name } => {
                if !is_valid_http_token(name)
                    || name.len() > 64
                    || name.bytes().any(|b| b.is_ascii_uppercase())
                {
                    return Err(invalid(
                        "HTTP header placement name must be a lowercase token",
                    ));
                }
                if FORBIDDEN_INJECTION_HEADERS.contains(&name.as_str()) {
                    return Err(invalid(format!(
                        "HTTP header {name:?} is forbidden for credential injection"
                    )));
                }
                if preset.is_none() && !UNKNOWN_KEY_ALLOWED_HEADERS.contains(&name.as_str()) {
                    return Err(invalid(format!(
                        "unknown HTTP key header placement {name:?} is not an allowed auth header"
                    )));
                }
            }
            Self::BasicUsername {} => {}
            Self::BasicPassword { username } => {
                if let Some(user) = username
                    && (user.len() > 128 || user.bytes().any(|b| b.is_ascii_control() || b == b':'))
                {
                    return Err(invalid("HTTP Basic username is invalid"));
                }
            }
            Self::QueryParam { name, path_prefix } => {
                if name.is_empty()
                    || name.len() > 64
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
                {
                    return Err(invalid("HTTP query parameter placement name is invalid"));
                }
                if preset.is_none()
                    && !UNKNOWN_KEY_ALLOWED_QUERY_PARAMS
                        .iter()
                        .any(|allowed| allowed.eq_ignore_ascii_case(name))
                {
                    return Err(invalid(format!(
                        "unknown HTTP key query parameter {name:?} is not an allowed key-like name"
                    )));
                }
                if let Some(prefix) = path_prefix {
                    validate_http_path_prefix(prefix, false)?;
                }
            }
            Self::WebsocketJsonField {
                path_prefix,
                events,
                field_path,
            } => {
                if preset.is_none() {
                    return Err(invalid(
                        "websocket JSON field placement is only allowed for catalog presets",
                    ));
                }
                validate_http_path_prefix(path_prefix, false)?;
                if events.is_empty() || events.len() > 16 {
                    return Err(invalid("websocket placement must list 1..=16 event names"));
                }
                for event in events {
                    validate_metadata_field("websocket event", event, 64)?;
                }
                if field_path.is_empty() || field_path.len() > 8 {
                    return Err(invalid(
                        "websocket placement must list 1..=8 JSON field segments",
                    ));
                }
                for seg in field_path {
                    validate_metadata_field("websocket field", seg, 64)?;
                }
            }
        }
        if let Some(policy) = preset {
            let allowed = policy.placements.iter().any(|rule| match (self, rule) {
                (Self::AuthorizationBearer {}, PresetPlacementAllow::AuthorizationBearer) => true,
                (Self::BasicUsername {}, PresetPlacementAllow::BasicUsername) => true,
                (Self::BasicPassword { .. }, PresetPlacementAllow::BasicPassword) => true,
                (
                    Self::AuthorizationScheme { scheme },
                    PresetPlacementAllow::AuthorizationScheme(expected),
                ) => scheme.eq_ignore_ascii_case(expected),
                (Self::Header { name }, PresetPlacementAllow::Header(expected)) => name == expected,
                (
                    Self::QueryParam { name, path_prefix },
                    PresetPlacementAllow::QueryParam {
                        name: expected_name,
                        path_prefix: expected_prefix,
                    },
                ) => name == expected_name && path_prefix.as_deref() == Some(*expected_prefix),
                (
                    Self::WebsocketJsonField { path_prefix, .. },
                    PresetPlacementAllow::WebsocketJsonField {
                        path_prefix: expected_prefix,
                    },
                ) => path_prefix == expected_prefix,
                _ => false,
            });
            if !allowed {
                return Err(invalid(
                    "HTTP placement is not allowed for the selected provider preset",
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HttpPathRule {
    /// Empty matches any HTTP method; otherwise uppercase HTTP method tokens.
    #[serde(default)]
    pub methods: Vec<String>,
    pub path_prefix: String,
    #[serde(default)]
    pub exact: bool,
}

impl HttpPathRule {
    fn validate(&self, require_lowercase: bool) -> Result<(), InvalidBrokerRecord> {
        validate_http_path_prefix(&self.path_prefix, require_lowercase)?;
        if self.methods.len() > 16 {
            return Err(invalid("HTTP path rule lists too many methods"));
        }
        let mut seen = BTreeSet::new();
        for method in &self.methods {
            if !is_valid_http_token(method)
                || method.len() > 16
                || method.bytes().any(|b| b.is_ascii_lowercase())
            {
                return Err(invalid("HTTP path rule method must be an uppercase token"));
            }
            if !seen.insert(method.as_str()) {
                return Err(invalid("HTTP path rule lists a duplicate method"));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case", deny_unknown_fields)]
pub enum HttpPathPolicy {
    DenyList {
        #[serde(default)]
        denied: Vec<HttpPathRule>,
    },
    AllowList {
        allowed: Vec<HttpPathRule>,
    },
}

fn path_prefix_covers(prefix: &str, target: &str) -> bool {
    let p = prefix.trim_end_matches('/').as_bytes();
    let t = target.trim_end_matches('/').as_bytes();
    if p.is_empty() {
        return true;
    }
    if t.len() < p.len() {
        return false;
    }
    let (head, tail) = t.split_at(p.len());
    head.eq_ignore_ascii_case(p) && (tail.is_empty() || tail[0] == b'/')
}

impl HttpPathPolicy {
    fn validate(
        &self,
        is_admin_class: bool,
        preset: Option<HttpPresetPolicy>,
    ) -> Result<(), InvalidBrokerRecord> {
        let forbidden_paths = preset.map_or(&[][..], |policy| policy.denied_paths);
        match self {
            Self::DenyList { denied } => {
                if is_admin_class {
                    return Err(invalid(
                        "admin-class HTTP keys must use an explicit allow-list path policy",
                    ));
                }
                if denied.len() > MAX_PATH_RULES_PER_BINDING {
                    return Err(invalid("HTTP path policy lists too many denied rules"));
                }
                for rule in denied {
                    rule.validate(true)?;
                }
                for forbidden in forbidden_paths {
                    let covered = denied.iter().any(|rule| {
                        rule.methods.is_empty()
                            && !rule.exact
                            && path_prefix_covers(&rule.path_prefix, forbidden)
                    });
                    if !covered {
                        return Err(invalid(format!(
                            "selected preset requires denying path prefix {forbidden:?}"
                        )));
                    }
                }
                Ok(())
            }
            Self::AllowList { allowed } => {
                if allowed.is_empty() || allowed.len() > MAX_PATH_RULES_PER_BINDING {
                    return Err(invalid(
                        "HTTP allow-list path policy must contain between 1 and 64 rules",
                    ));
                }
                for rule in allowed {
                    rule.validate(false)?;
                    if is_admin_class && rule.path_prefix == "/" && !rule.exact {
                        return Err(invalid(
                            "admin-class allow-list must not allow the catch-all '/' prefix",
                        ));
                    }
                    for forbidden in forbidden_paths {
                        let touches_forbidden = if rule.exact {
                            path_prefix_covers(forbidden, &rule.path_prefix)
                        } else {
                            path_prefix_covers(&rule.path_prefix, forbidden)
                                || path_prefix_covers(forbidden, &rule.path_prefix)
                        };
                        if touches_forbidden {
                            return Err(invalid(format!(
                                "selected preset forbids allowing path prefix {forbidden:?}"
                            )));
                        }
                    }
                }
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PlaceholderCharset {
    Alphanumeric,
    Base64Url,
    HexLower,
    HexUpper,
    UuidLower,
}

impl PlaceholderCharset {
    /// Minimum random character count required to reach >= 96 bits of entropy.
    const fn min_random_chars_for_96_bits(self) -> usize {
        match self {
            // log2(62) ≈ 5.954 -> 17 * 5.954 ≈ 101.2 bits
            Self::Alphanumeric => 17,
            // log2(64) = 6 -> 16 * 6 = 96 bits
            Self::Base64Url => 16,
            // log2(16) = 4 -> 24 * 4 = 96 bits
            Self::HexLower | Self::HexUpper => 24,
            // UUID v4 has 122 random bits across 36 canonical characters
            Self::UuidLower => 36,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum HttpPlaceholderKind {
    Prefixed {
        prefix: String,
        charset: PlaceholderCharset,
        length: u16,
    },
    SameClassRandom {
        charset: PlaceholderCharset,
        length: u16,
    },
    JwtStandIn {
        #[serde(
            rename = "issuerHint",
            default,
            skip_serializing_if = "Option::is_none"
        )]
        issuer_hint: Option<String>,
        #[serde(rename = "preservedClaims", default)]
        preserved_claims: Vec<String>,
    },
}

impl HttpPlaceholderKind {
    fn validate(&self) -> Result<(), InvalidBrokerRecord> {
        match self {
            Self::Prefixed {
                prefix,
                charset,
                length,
            } => {
                if matches!(charset, PlaceholderCharset::UuidLower) {
                    return Err(invalid(
                        "uuid-lower charset must use same-class-random, not prefixed",
                    ));
                }
                if prefix.is_empty()
                    || prefix.len() > 64
                    || prefix
                        .bytes()
                        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
                {
                    return Err(invalid("HTTP placeholder prefix is invalid"));
                }
                // Format-preserving prefixed stand-ins are `<prefix>lpm<random>`,
                // reserving 3 bytes for the `lpm` marker plus >= 96 random bits.
                let min_len = prefix.len() + 3 + charset.min_random_chars_for_96_bits();
                if usize::from(*length) < min_len || *length > 512 {
                    return Err(invalid(format!(
                        "HTTP prefixed placeholder length must be between {min_len} and 512 to provide at least 96 random bits"
                    )));
                }
                Ok(())
            }
            Self::SameClassRandom { charset, length } => {
                let min_len = charset.min_random_chars_for_96_bits();
                if matches!(charset, PlaceholderCharset::UuidLower) {
                    if *length != 36 {
                        return Err(invalid("uuid-lower placeholder length must be exactly 36"));
                    }
                } else if usize::from(*length) < min_len || *length > 512 {
                    return Err(invalid(format!(
                        "HTTP random placeholder length must be between {min_len} and 512 to provide at least 96 random bits"
                    )));
                }
                Ok(())
            }
            Self::JwtStandIn {
                issuer_hint,
                preserved_claims,
            } => {
                if let Some(hint) = issuer_hint {
                    validate_metadata_field("jwt issuerHint", hint, 128)?;
                }
                if preserved_claims.len() > ALLOWED_JWT_PRESERVED_CLAIMS.len() {
                    return Err(invalid("JWT stand-in lists too many preserved claims"));
                }
                let mut seen = BTreeSet::new();
                for claim in preserved_claims {
                    if !ALLOWED_JWT_PRESERVED_CLAIMS.contains(&claim.as_str()) {
                        return Err(invalid(format!(
                            "JWT stand-in claim {claim:?} is not an allowed non-secret claim"
                        )));
                    }
                    if !seen.insert(claim.as_str()) {
                        return Err(invalid("JWT stand-in lists a duplicate preserved claim"));
                    }
                }
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum HttpUpstreamTrust {
    BundledRoots {},
    SystemTrustedCerts {},
    CustomCa {
        #[serde(rename = "caPem")]
        ca_pem: String,
    },
}

impl Default for HttpUpstreamTrust {
    fn default() -> Self {
        Self::BundledRoots {}
    }
}

/// HTTPS API key Level-3 binding specification stored in `bindings:<b64url(vaultId)>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HttpBinding {
    pub hosts: Vec<String>,
    pub placements: Vec<HttpPlacement>,
    pub path_policy: HttpPathPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset_id: Option<String>,
    pub placeholder: HttpPlaceholderKind,
    #[serde(default)]
    pub upstream_trust: HttpUpstreamTrust,
    #[serde(default)]
    pub redact_response_fields: Vec<String>,
    #[serde(default)]
    pub is_admin_class: bool,
}

impl HttpBinding {
    pub fn validate(&self) -> Result<(), InvalidBrokerRecord> {
        let preset = if let Some(preset_id) = &self.preset_id {
            let Some(policy) = preset_policy(preset_id) else {
                return Err(invalid(format!(
                    "HTTP binding presetId {preset_id:?} is unknown"
                )));
            };
            Some(policy)
        } else {
            None
        };

        if self.hosts.is_empty() || self.hosts.len() > MAX_HOSTS_PER_BINDING {
            return Err(invalid("HTTP binding must list between 1 and 32 hosts"));
        }
        let mut seen_hosts = BTreeSet::new();
        for host in &self.hosts {
            validate_http_host(host, preset)?;
            if !seen_hosts.insert(host.as_str()) {
                return Err(invalid("HTTP binding lists a duplicate host"));
            }
        }

        if self.placements.is_empty() || self.placements.len() > MAX_PLACEMENTS_PER_BINDING {
            return Err(invalid("HTTP binding must list between 1 and 8 placements"));
        }
        let mut seen_placements = BTreeSet::new();
        for placement in &self.placements {
            placement.validate(preset)?;
            if !seen_placements.insert(placement) {
                return Err(invalid("HTTP binding lists a duplicate placement"));
            }
        }

        if self.preset_id.as_deref() == Some("twilio") {
            let scoped_api_key = self.placements.iter().all(|placement| {
                matches!(
                    placement,
                    HttpPlacement::BasicPassword { username: Some(user) }
                        if user.starts_with("SK") && user.len() > 2
                )
            });
            if !scoped_api_key && !self.is_admin_class {
                return Err(invalid(
                    "Twilio Account Auth Tokens must set isAdminClass=true with an allow-list path policy (or pin Basic username to an SK... API Key SID)",
                ));
            }
        }

        self.path_policy.validate(self.is_admin_class, preset)?;
        self.placeholder.validate()?;

        if let HttpUpstreamTrust::CustomCa { ca_pem } = &self.upstream_trust {
            validate_ca_pem(ca_pem)?;
        }

        if self.redact_response_fields.len() > MAX_REDACT_FIELDS {
            return Err(invalid(
                "HTTP binding lists too many response redaction fields",
            ));
        }
        let mut seen_fields = BTreeSet::new();
        for field in &self.redact_response_fields {
            validate_identifier_field("redactResponseField", field, 64)?;
            if !seen_fields.insert(field.as_str()) {
                return Err(invalid(
                    "HTTP binding lists a duplicate response redaction field",
                ));
            }
        }

        Ok(())
    }
}

/// Lifecycle state of one binding in the broker group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case", deny_unknown_fields)]
pub enum BindingState {
    Active {},
    /// Staged during conversion or restore, not yet exposed to runs.
    Disabled {},
    /// Held because the binding's own credential stopped working upstream.
    Held {
        reason: String,
    },
}

/// Runtime session policy attached to a binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BindingPolicy {
    pub max_lifetime_secs: u64,
    pub max_connections: u32,
    #[serde(default)]
    pub allow_tunnel: bool,
    #[serde(default)]
    pub revoke_on_screen_lock: bool,
    /// When `Some`, only these named scripts may open a session for this binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scripts: Option<Vec<String>>,
    #[serde(default)]
    pub tools: bool,
    #[serde(default)]
    pub exec: bool,
}

impl BindingPolicy {
    pub fn default_for_development() -> Self {
        Self {
            max_lifetime_secs: MAX_BINDING_LIFETIME_SECS,
            max_connections: 32,
            allow_tunnel: false,
            revoke_on_screen_lock: false,
            scripts: None,
            tools: false,
            exec: false,
        }
    }

    pub fn default_for_production() -> Self {
        Self {
            max_lifetime_secs: 2 * 60 * 60,
            max_connections: 32,
            allow_tunnel: false,
            revoke_on_screen_lock: false,
            scripts: None,
            tools: false,
            exec: false,
        }
    }

    fn validate(&self) -> Result<(), InvalidBrokerRecord> {
        if self.max_lifetime_secs < MIN_BINDING_LIFETIME_SECS
            || self.max_lifetime_secs > MAX_BINDING_LIFETIME_SECS
        {
            return Err(invalid(format!(
                "binding maxLifetimeSecs must be between {MIN_BINDING_LIFETIME_SECS} and {MAX_BINDING_LIFETIME_SECS}"
            )));
        }
        if self.max_connections == 0 || self.max_connections > MAX_BINDING_CONNECTIONS {
            return Err(invalid(format!(
                "binding maxConnections must be between 1 and {MAX_BINDING_CONNECTIONS}"
            )));
        }
        if let Some(scripts) = &self.scripts {
            if scripts.len() > MAX_SCRIPTS_PER_POLICY {
                return Err(invalid("binding policy lists too many scripts"));
            }
            let mut seen = BTreeSet::new();
            for script in scripts {
                validate_metadata_field("script", script, 128)?;
                if !seen.insert(script.as_str()) {
                    return Err(invalid("binding policy lists a duplicate script"));
                }
            }
        }
        Ok(())
    }
}

/// Protocol-specific binding payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum BindingKind {
    Postgresql(Box<PostgresqlBinding>),
    Http(Box<HttpBinding>),
}

impl BindingKind {
    pub const fn brokered_kind(&self) -> BrokeredKind {
        match self {
            Self::Postgresql(_) => BrokeredKind::Postgresql,
            Self::Http(_) => BrokeredKind::Http,
        }
    }
}

/// One Level-3 binding entry stored inside `bindings:<b64url(vaultId)>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BindingRecord {
    pub id: String,
    pub generation: u64,
    pub environment: String,
    pub key: String,
    pub label: String,
    pub hidden_form: String,
    pub placeholder_shape: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_group: Option<String>,
    pub state: BindingState,
    pub policy: BindingPolicy,
    pub spec: BindingKind,
}

impl BindingRecord {
    pub fn validate(&self) -> Result<(), InvalidBrokerRecord> {
        validate_identifier_field("id", &self.id, 128)?;
        if self.generation == 0 || self.generation > MAX_GENERATION {
            return Err(invalid("binding generation is out of range"));
        }
        if !is_valid_environment_name(&self.environment) {
            return Err(invalid("binding environment name is invalid"));
        }
        validate_brokered_key_name(&self.key)
            .map_err(|err| invalid(format!("binding key is invalid: {err}")))?;
        validate_metadata_field("label", &self.label, MAX_DESTINATION_FIELD_BYTES)?;
        validate_metadata_field("hiddenForm", &self.hidden_form, MAX_DESTINATION_FIELD_BYTES)?;
        validate_metadata_field(
            "placeholderShape",
            &self.placeholder_shape,
            MAX_DESTINATION_FIELD_BYTES,
        )?;
        if let Some(group) = &self.credential_group {
            validate_identifier_field("credentialGroup", group, 128)?;
        }
        if let BindingState::Held { reason } = &self.state {
            validate_metadata_field("held reason", reason, MAX_DESTINATION_FIELD_BYTES)?;
        }
        self.policy.validate()?;
        match &self.spec {
            BindingKind::Postgresql(pg) => pg.validate(&self.key)?,
            BindingKind::Http(http) => http.validate()?,
        }
        Ok(())
    }

    /// Converts this binding into its corresponding shared-group `BrokeredKeyEntry`.
    pub fn to_mirror_entry(&self) -> BrokeredKeyEntry {
        BrokeredKeyEntry {
            binding_id: self.id.clone(),
            generation: self.generation,
            kind: self.spec.brokered_kind().as_str().to_owned(),
            label: self.label.clone(),
            hidden_form: self.hidden_form.clone(),
            placeholder_shape: self.placeholder_shape.clone(),
        }
    }

    /// Whether this binding is exposed in the shared `brokered` mirror.
    ///
    /// `Disabled` bindings are staged during conversion/restore and do not
    /// appear in the active mirror until activated; `Held` bindings remain in
    /// the mirror so raw values cannot be written over them and runs fail
    /// closed with `credential_held`.
    pub fn is_exposed_in_mirror(&self) -> bool {
        !matches!(self.state, BindingState::Disabled {})
    }
}

/// Authoritative per-project bindings record stored at `bindings:<b64url(vaultId)>`
/// in the broker Keychain group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectBindingsRecord {
    pub schema_version: u8,
    pub vault_id: String,
    pub generation: u64,
    pub project_label: String,
    #[serde(default)]
    pub bindings: Vec<BindingRecord>,
}

impl ProjectBindingsRecord {
    pub fn empty(vault_id: &str, project_label: &str) -> Self {
        Self {
            schema_version: BROKER_BINDINGS_SCHEMA_VERSION,
            vault_id: vault_id.to_owned(),
            generation: 1,
            project_label: project_label.to_owned(),
            bindings: Vec::new(),
        }
    }

    pub fn parse(vault_id: &str, bytes: &[u8]) -> Result<Self, InvalidBrokerRecord> {
        if bytes.len() > MAX_BINDINGS_RECORD_BYTES {
            return Err(invalid("the broker bindings record is too large"));
        }
        let record: Self = serde_json::from_slice(bytes).map_err(|error| {
            invalid(format!(
                "the broker bindings record is malformed: {}",
                describe_json_error(&error)
            ))
        })?;
        if record.vault_id != vault_id {
            return Err(invalid(
                "the broker bindings record names another env project",
            ));
        }
        record.validate()?;
        Ok(record)
    }

    pub fn encode(&self) -> Result<Vec<u8>, InvalidBrokerRecord> {
        self.validate()?;
        let encoded = serde_json::to_vec(self).map_err(|error| {
            invalid(format!(
                "the broker bindings record can't be encoded: {error}"
            ))
        })?;
        if encoded.len() > MAX_BINDINGS_RECORD_BYTES {
            return Err(invalid("the broker bindings record is too large"));
        }
        Ok(encoded)
    }

    pub fn validate(&self) -> Result<(), InvalidBrokerRecord> {
        if self.schema_version != BROKER_BINDINGS_SCHEMA_VERSION {
            return Err(invalid(
                "the broker bindings record schema version is unknown",
            ));
        }
        if !is_safe_vault_id(&self.vault_id) {
            return Err(invalid(
                "the broker bindings record env project ID is invalid",
            ));
        }
        if self.generation == 0 || self.generation > MAX_GENERATION {
            return Err(invalid(
                "the broker bindings record generation is out of range",
            ));
        }
        validate_metadata_field(
            "projectLabel",
            &self.project_label,
            MAX_DESTINATION_FIELD_BYTES,
        )?;
        if self.bindings.len() > MAX_BINDINGS_PER_PROJECT {
            return Err(invalid(
                "the broker bindings record lists too many bindings",
            ));
        }
        let mut seen_ids = BTreeSet::new();
        let mut claimed_env_keys = BTreeSet::new();
        for binding in &self.bindings {
            binding.validate()?;
            if !seen_ids.insert(binding.id.as_str()) {
                return Err(invalid(format!(
                    "duplicate binding id {:?} in project bindings record",
                    binding.id
                )));
            }
            if !claimed_env_keys.insert((binding.environment.as_str(), binding.key.as_str())) {
                return Err(invalid(format!(
                    "duplicate binding or companion variable for environment {:?} key {:?}",
                    binding.environment, binding.key
                )));
            }
            if let BindingKind::Postgresql(pg) = &binding.spec
                && let Some(discrete) = &pg.discrete_keys
            {
                for companion_key in discrete.iter_keys() {
                    if !claimed_env_keys.insert((binding.environment.as_str(), companion_key)) {
                        return Err(invalid(format!(
                            "discrete PostgreSQL companion key {companion_key:?} in environment {:?} collides with another binding",
                            binding.environment
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    /// Derives the canonical shared-group `BrokeredMirror` from all non-disabled
    /// bindings in this record.
    pub fn derive_mirror(&self) -> Result<BrokeredMirror, InvalidBrokerRecord> {
        self.validate()?;
        self.derive_mirror_validated()
    }

    /// Derives the canonical mirror without re-validating `self` (for callers
    /// that have already validated `self`, such as `ProjectBindingsRecord::parse`).
    pub fn derive_mirror_validated(&self) -> Result<BrokeredMirror, InvalidBrokerRecord> {
        let mut envs: BTreeMap<String, BTreeMap<String, BrokeredKeyEntry>> = BTreeMap::new();
        for binding in &self.bindings {
            if !binding.is_exposed_in_mirror() {
                continue;
            }
            envs.entry(binding.environment.clone())
                .or_default()
                .insert(binding.key.clone(), binding.to_mirror_entry());
        }
        let mirror = BrokeredMirror(envs);
        mirror.validate().map_err(|err| invalid(err.to_string()))?;
        Ok(mirror)
    }

    /// Verifies that `mirror` matches every active/held binding in this record
    /// with no missing, extra, or stale entries.
    pub fn verify_mirror_matches(
        &self,
        mirror: &BrokeredMirror,
    ) -> Result<(), InvalidBrokerRecord> {
        let expected = self.derive_mirror()?;
        if &expected != mirror {
            return Err(invalid(
                "shared brokered mirror does not match the project's broker bindings",
            ));
        }
        Ok(())
    }

    pub fn has_exposed_bindings(&self) -> bool {
        self.bindings
            .iter()
            .any(BindingRecord::is_exposed_in_mirror)
    }

    pub fn binding_by_id(&self, id: &str) -> Option<&BindingRecord> {
        self.bindings.iter().find(|binding| binding.id == id)
    }

    pub fn bindings_in_group<'a>(
        &'a self,
        group: &'a str,
    ) -> impl Iterator<Item = &'a BindingRecord> {
        self.bindings
            .iter()
            .filter(move |b| b.credential_group.as_deref() == Some(group))
    }
}

fn is_admin_class_credential_bytes(bytes: &[u8]) -> bool {
    const OPENAI_ADMIN: &[u8] = b"sk-admin-";
    // Split so static token scanners never match a literal provider prefix.
    const ANTHROPIC_ADMIN_A: &[u8] = b"sk-";
    const ANTHROPIC_ADMIN_B: &[u8] = b"ant-admin01-";
    bytes.starts_with(OPENAI_ADMIN)
        || (bytes.starts_with(ANTHROPIC_ADMIN_A)
            && bytes[ANTHROPIC_ADMIN_A.len()..].starts_with(ANTHROPIC_ADMIN_B))
}

/// Validates raw credential bytes for a specific binding before storing or
/// injecting them.
pub fn validate_credential_bytes_for_binding(
    binding: &BindingRecord,
    bytes: &[u8],
) -> Result<(), InvalidBrokerRecord> {
    if bytes.is_empty() || bytes.len() > MAX_CREDENTIAL_BYTES {
        return Err(invalid(
            "broker credential must be between 1 and 16384 bytes",
        ));
    }
    if bytes.contains(&0) {
        return Err(invalid("broker credential must not contain NUL bytes"));
    }
    if let BindingKind::Http(http) = &binding.spec {
        if bytes.iter().any(|&b| b <= 0x1f || b == 0x7f) {
            return Err(invalid(
                "HTTP broker credentials must not contain ASCII control characters",
            ));
        }
        if bytes[0].is_ascii_whitespace() || bytes[bytes.len() - 1].is_ascii_whitespace() {
            return Err(invalid(
                "HTTP broker credentials must not have leading or trailing whitespace",
            ));
        }
        if is_admin_class_credential_bytes(bytes) && !http.is_admin_class {
            return Err(invalid(
                "admin-class API keys must set isAdminClass=true with an allow-list path policy",
            ));
        }
    }
    Ok(())
}

struct BorrowedBase64(Zeroizing<Vec<u8>>);

impl<'de> Deserialize<'de> for BorrowedBase64 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Base64Visitor;

        impl<'de> Visitor<'de> for Base64Visitor {
            type Value = BorrowedBase64;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an unescaped standard base64 credential string")
            }

            fn visit_borrowed_str<E: serde::de::Error>(
                self,
                encoded: &'de str,
            ) -> Result<Self::Value, E> {
                if encoded.is_empty() || encoded.len() > MAX_CREDENTIAL_BASE64_BYTES {
                    return Err(E::custom("broker credential base64 length out of range"));
                }
                let mut decoded = Zeroizing::new(Vec::with_capacity(base64::decoded_len_estimate(
                    encoded.len(),
                )));
                STANDARD
                    .decode_vec(encoded.as_bytes(), &mut decoded)
                    .map_err(|_| E::custom("invalid base64 credential"))?;
                if decoded.is_empty() || decoded.len() > MAX_CREDENTIAL_BYTES {
                    return Err(E::custom("broker credential size out of range"));
                }
                Ok(BorrowedBase64(decoded))
            }
        }

        deserializer.deserialize_str(Base64Visitor)
    }
}

struct RedactedCredentialMap(BTreeMap<String, Zeroizing<Vec<u8>>>);

impl<'de> Deserialize<'de> for RedactedCredentialMap {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct CredMapVisitor;

        impl<'de> Visitor<'de> for CredMapVisitor {
            type Value = BTreeMap<String, Zeroizing<Vec<u8>>>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a map of unique binding IDs to base64 credential bytes")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
                let mut map = BTreeMap::new();
                while let Some(binding_id) = access.next_key::<String>()? {
                    if map.len() >= MAX_CREDENTIALS_PER_PROJECT {
                        return Err(serde::de::Error::custom(
                            "broker credentials record lists too many entries",
                        ));
                    }
                    if map.contains_key(&binding_id) {
                        return Err(serde::de::Error::custom(
                            "broker credentials record lists a duplicate binding id",
                        ));
                    }
                    let decoded = access.next_value::<BorrowedBase64>()?.0;
                    map.insert(binding_id, decoded);
                }
                Ok(map)
            }
        }

        deserializer.deserialize_map(CredMapVisitor).map(Self)
    }
}

fn deserialize_credentials_map<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<String, Zeroizing<Vec<u8>>>, D::Error>
where
    D: Deserializer<'de>,
{
    RedactedCredentialMap::deserialize(deserializer).map(|wrapper| wrapper.0)
}

/// Per-project broker credentials item stored atomically at
/// `credentials:<b64url(vaultId)>` in the broker Keychain group.
///
/// All credential bytes are held in [`Zeroizing`] buffers and wiped on drop.
/// Serialization is only available through [`Self::encode`], which writes
/// directly into a single pre-sized [`Zeroizing`] buffer with zero heap
/// reallocations so no freed intermediate block ever holds credential bytes.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectCredentialsRecord {
    pub schema_version: u8,
    pub vault_id: String,
    pub generation: u64,
    #[serde(default, deserialize_with = "deserialize_credentials_map")]
    pub credentials: BTreeMap<String, Zeroizing<Vec<u8>>>,
}

impl fmt::Debug for ProjectCredentialsRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProjectCredentialsRecord")
            .field("schema_version", &self.schema_version)
            .field("vault_id", &self.vault_id)
            .field("generation", &self.generation)
            .field("credential_count", &self.credentials.len())
            .finish()
    }
}

impl ProjectCredentialsRecord {
    pub fn empty(vault_id: &str) -> Self {
        Self {
            schema_version: BROKER_CREDENTIALS_SCHEMA_VERSION,
            vault_id: vault_id.to_owned(),
            generation: 1,
            credentials: BTreeMap::new(),
        }
    }

    pub fn parse(vault_id: &str, bytes: &[u8]) -> Result<Self, InvalidBrokerRecord> {
        if bytes.len() > MAX_CREDENTIALS_RECORD_BYTES {
            return Err(invalid("the broker credentials record is too large"));
        }
        // Valid canonical credentials JSON never requires JSON backslash
        // escapes (vaultId, bindingId, and standard base64 contain none).
        // Rejecting `\` before parsing guarantees `serde_json` borrows every
        // credential string directly from `bytes` without populating its
        // internal unwiped scratch buffer.
        if bytes.contains(&b'\\') {
            return Err(invalid(
                "the broker credentials record must use canonical unescaped JSON",
            ));
        }
        let record: Self = serde_json::from_slice(bytes).map_err(|error| {
            invalid(format!(
                "the broker credentials record is malformed: {}",
                describe_json_error(&error)
            ))
        })?;
        if record.vault_id != vault_id {
            return Err(invalid(
                "the broker credentials record names another env project",
            ));
        }
        record.validate()?;
        Ok(record)
    }

    /// Validates and encodes this record into a single pre-sized [`Zeroizing`]
    /// buffer with zero heap reallocations.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, InvalidBrokerRecord> {
        self.validate()?;
        let vault_id_json = serde_json::to_string(&self.vault_id)
            .map_err(|error| invalid(format!("vaultId can't be encoded: {error}")))?;
        let gen_str = self.generation.to_string();
        let ver_str = self.schema_version.to_string();

        // Compute exact output size up front so the output Vec never reallocates
        // and we reject oversized records before allocating.
        let mut exact_len = r#"{"schemaVersion":,"vaultId":,"generation":,"credentials":{}}"#.len()
            + ver_str.len()
            + vault_id_json.len()
            + gen_str.len();
        for (idx, (binding_id, secret)) in self.credentials.iter().enumerate() {
            if idx > 0 {
                exact_len += 1; // ','
            }
            // `binding_id` is validated ASCII identifier `[A-Za-z0-9._-]`, so
            // JSON quoting adds exactly 2 bytes (`"..."`).
            let b64_len = secret.len().div_ceil(3) * 4;
            exact_len += 2 + binding_id.len() + 1 + 2 + b64_len; // "id":"b64"
            if exact_len > MAX_CREDENTIALS_RECORD_BYTES {
                return Err(invalid("the broker credentials record is too large"));
            }
        }
        if exact_len > MAX_CREDENTIALS_RECORD_BYTES {
            return Err(invalid("the broker credentials record is too large"));
        }

        let mut out = Zeroizing::new(Vec::with_capacity(exact_len));
        let write_all = |buf: &mut Vec<u8>, bytes: &[u8]| buf.extend_from_slice(bytes);
        write_all(&mut out, br#"{"schemaVersion":"#);
        write_all(&mut out, ver_str.as_bytes());
        write_all(&mut out, br#","vaultId":"#);
        write_all(&mut out, vault_id_json.as_bytes());
        write_all(&mut out, br#","generation":"#);
        write_all(&mut out, gen_str.as_bytes());
        write_all(&mut out, br#","credentials":{"#);
        for (idx, (binding_id, secret)) in self.credentials.iter().enumerate() {
            if idx > 0 {
                out.push(b',');
            }
            out.push(b'"');
            write_all(&mut out, binding_id.as_bytes());
            write_all(&mut out, br#"":""#);
            let b64_len = secret.len().div_ceil(3) * 4;
            let start = out.len();
            out.resize(start + b64_len, 0);
            let written = STANDARD
                .encode_slice(secret.as_slice(), &mut out[start..])
                .map_err(|error| invalid(format!("credential base64 encode failed: {error}")))?;
            debug_assert_eq!(written, b64_len);
            out.push(b'"');
        }
        write_all(&mut out, b"}}");
        debug_assert_eq!(out.len(), exact_len);
        Ok(out)
    }

    pub fn validate(&self) -> Result<(), InvalidBrokerRecord> {
        if self.schema_version != BROKER_CREDENTIALS_SCHEMA_VERSION {
            return Err(invalid(
                "the broker credentials record schema version is unknown",
            ));
        }
        if !is_safe_vault_id(&self.vault_id)
            || self.vault_id.contains('\\')
            || self.vault_id.contains('"')
            || self.vault_id.bytes().any(|b| b.is_ascii_control())
        {
            return Err(invalid(
                "the broker credentials record env project ID is invalid",
            ));
        }
        if self.generation == 0 || self.generation > MAX_GENERATION {
            return Err(invalid(
                "the broker credentials record generation is out of range",
            ));
        }
        if self.credentials.len() > MAX_CREDENTIALS_PER_PROJECT {
            return Err(invalid(
                "the broker credentials record lists too many entries",
            ));
        }
        for (binding_id, bytes) in &self.credentials {
            validate_identifier_field("credential bindingId", binding_id, 128)?;
            if bytes.is_empty() || bytes.len() > MAX_CREDENTIAL_BYTES {
                return Err(invalid("broker credential size out of range"));
            }
            if bytes.contains(&0) {
                return Err(invalid("broker credential must not contain NUL bytes"));
            }
        }
        Ok(())
    }

    /// Validates that every active/held binding in `bindings` has a valid
    /// credential entry and that no orphan credential references an unknown
    /// binding. Runs in $O(B \log C)$ time with zero allocations on the valid
    /// path.
    pub fn validate_against_bindings(
        &self,
        bindings: &ProjectBindingsRecord,
    ) -> Result<(), InvalidBrokerRecord> {
        self.validate()?;
        bindings.validate()?;
        self.validate_against_bindings_validated(bindings)
    }

    /// Cross-validates already-validated `self` and `bindings` without
    /// re-running per-record validation (for callers that constructed both via
    /// `parse()`). Assumes `bindings.bindings` has unique binding IDs.
    pub fn validate_against_bindings_validated(
        &self,
        bindings: &ProjectBindingsRecord,
    ) -> Result<(), InvalidBrokerRecord> {
        if self.vault_id != bindings.vault_id {
            return Err(invalid(
                "credentials and bindings belong to different projects",
            ));
        }
        let mut matched = 0usize;
        for binding in &bindings.bindings {
            match self.credentials.get(&binding.id) {
                Some(bytes) => {
                    matched += 1;
                    validate_credential_bytes_for_binding(binding, bytes)?;
                }
                None if binding.is_exposed_in_mirror() => {
                    return Err(invalid(format!(
                        "missing broker credential for active binding {:?}",
                        binding.id
                    )));
                }
                None => {}
            }
        }
        if matched != self.credentials.len() {
            for binding_id in self.credentials.keys() {
                if bindings.binding_by_id(binding_id).is_none() {
                    return Err(invalid(format!(
                        "broker credential references unknown binding {binding_id:?}"
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Violation of the values-item invariants for a project with Level-3 brokered
/// credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValuesItemInvariantError {
    /// The values item must always exist (even as `{"environments":{}}`) while
    /// a project has brokered credentials.
    ValuesItemMissing,
    /// A brokered key is still present in the shared values item.
    RawValueShadowsBrokeredKey { environment: String, key: String },
    /// A brokered key is still present in personal overrides.
    OverrideShadowsBrokeredKey { environment: String, key: String },
    /// A brokered key is listed as public in the protection record.
    BrokeredKeyInPublicList { environment: String, key: String },
    /// A key in the brokered mirror is not eligible for brokering.
    InvalidBrokeredKeyName {
        environment: String,
        key: String,
        reason: BrokeredKeyNameError,
    },
    /// Level-3 brokered credentials and cloud sync are mutually exclusive.
    CloudSyncIncompatibleWithBrokered,
}

impl ValuesItemInvariantError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::ValuesItemMissing => "values_item_missing",
            Self::RawValueShadowsBrokeredKey { .. } => "raw_value_shadows_brokered_key",
            Self::OverrideShadowsBrokeredKey { .. } => "override_shadows_brokered_key",
            Self::BrokeredKeyInPublicList { .. } => "brokered_key_in_public_list",
            Self::InvalidBrokeredKeyName { .. } => "invalid_brokered_key_name",
            Self::CloudSyncIncompatibleWithBrokered => "cloud_sync_incompatible_with_brokered",
        }
    }
}

impl fmt::Display for ValuesItemInvariantError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ValuesItemMissing => formatter.write_str(
                "the project's values item must exist (as {\"environments\":{}} when empty) while brokered credentials are present",
            ),
            Self::RawValueShadowsBrokeredKey { environment, key } => write!(
                formatter,
                "brokered key `{key}` in environment `{environment}` must not also exist in the raw values item"
            ),
            Self::OverrideShadowsBrokeredKey { environment, key } => write!(
                formatter,
                "brokered key `{key}` in environment `{environment}` must not also exist in personal overrides"
            ),
            Self::BrokeredKeyInPublicList { environment, key } => write!(
                formatter,
                "brokered key `{key}` in environment `{environment}` must not be listed as public"
            ),
            Self::InvalidBrokeredKeyName {
                environment,
                key,
                reason,
            } => write!(
                formatter,
                "brokered key `{key}` in environment `{environment}` is not allowed: {reason}"
            ),
            Self::CloudSyncIncompatibleWithBrokered => formatter.write_str(
                "brokered credentials cannot be used on a project with cloud sync enabled",
            ),
        }
    }
}

impl std::error::Error for ValuesItemInvariantError {}

/// Checks that cloud sync and Level-3 brokered bindings are not enabled on the
/// same project.
pub fn check_sync_compatible_with_brokered(
    has_cloud_sync: bool,
    has_brokered_bindings: bool,
) -> Result<(), ValuesItemInvariantError> {
    if has_cloud_sync && has_brokered_bindings {
        return Err(ValuesItemInvariantError::CloudSyncIncompatibleWithBrokered);
    }
    Ok(())
}

#[inline]
fn key_set_contains_for_host(set: &BTreeSet<String>, key: &str) -> bool {
    set.contains(key) || (cfg!(windows) && set.iter().any(|k| k.eq_ignore_ascii_case(key)))
}

/// Checks every values-item invariant for a project carrying `mirror`:
/// - the values item must exist when `mirror` has any entries;
/// - every key in `mirror` must pass [`validate_brokered_key_name`];
/// - no key in `mirror` may exist in `raw_keys[env]`, `override_keys[env]`, or
///   `protection.public[env]`;
/// - cloud sync must not be enabled when `mirror` has any entries.
pub fn check_values_item_invariants(
    values_item_exists: bool,
    raw_keys: &BTreeMap<String, BTreeSet<String>>,
    override_keys: &BTreeMap<String, BTreeSet<String>>,
    protection: Option<&ProtectionRecord>,
    mirror: &BrokeredMirror,
    has_cloud_sync: bool,
) -> Result<(), ValuesItemInvariantError> {
    let has_any = mirror.0.values().any(|keys| !keys.is_empty());
    if !has_any {
        return Ok(());
    }
    check_sync_compatible_with_brokered(has_cloud_sync, true)?;
    if !values_item_exists {
        return Err(ValuesItemInvariantError::ValuesItemMissing);
    }
    for (environment, entries) in &mirror.0 {
        for key in entries.keys() {
            if let Err(reason) = validate_brokered_key_name(key) {
                return Err(ValuesItemInvariantError::InvalidBrokeredKeyName {
                    environment: environment.clone(),
                    key: key.clone(),
                    reason,
                });
            }
            if raw_keys
                .get(environment)
                .is_some_and(|keys| key_set_contains_for_host(keys, key))
            {
                return Err(ValuesItemInvariantError::RawValueShadowsBrokeredKey {
                    environment: environment.clone(),
                    key: key.clone(),
                });
            }
            if override_keys
                .get(environment)
                .is_some_and(|keys| key_set_contains_for_host(keys, key))
            {
                return Err(ValuesItemInvariantError::OverrideShadowsBrokeredKey {
                    environment: environment.clone(),
                    key: key.clone(),
                });
            }
            if protection.is_some_and(|prot| {
                prot.public
                    .get(environment)
                    .is_some_and(|keys| key_set_contains_for_host(keys, key))
            }) {
                return Err(ValuesItemInvariantError::BrokeredKeyInPublicList {
                    environment: environment.clone(),
                    key: key.clone(),
                });
            }
        }
    }
    Ok(())
}

/// Why planning a brokered marker/mirror lifecycle change failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokeredPlanError {
    InvalidVaultId,
    NeedsResume,
    RequiresProtectedFeature,
    UnsupportedFeatureVersion(u16),
    EmptyMirror,
    InvalidMirror(String),
    InvalidMarker(String),
}

impl fmt::Display for BrokeredPlanError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidVaultId => formatter.write_str("env project ID is invalid"),
            Self::NeedsResume => {
                formatter.write_str("finish the env project's interrupted change first")
            }
            Self::RequiresProtectedFeature => formatter.write_str(
                "brokered credentials require the protected feature v1 to be active first",
            ),
            Self::UnsupportedFeatureVersion(version) => write!(
                formatter,
                "refusing to downgrade newer brokered feature v{version}"
            ),
            Self::EmptyMirror => formatter.write_str(
                "enabling brokered credentials requires at least one binding in the mirror",
            ),
            Self::InvalidMirror(reason) => formatter.write_str(reason),
            Self::InvalidMarker(reason) => formatter.write_str(reason),
        }
    }
}

impl std::error::Error for BrokeredPlanError {}

/// Plans the ordered transactions to enable or update Level-3 brokered
/// credentials for `vault_id`.
///
/// Write order:
/// 1. If `brokered` v1 is not yet active on `current_marker`, write the updated
///    marker (adding `brokered` v1 with `ifUnsupported: refuse`) first.
/// 2. Write the `brokered` companion mirror record.
///
/// Requires `protected` v1 to already be active on `current_marker`.
pub fn plan_enable_brokered(
    vault_id: &str,
    current_marker: &Marker,
    mirror: &BrokeredMirror,
) -> Result<Vec<Vec<Mutation>>, BrokeredPlanError> {
    if !is_safe_vault_id(vault_id) {
        return Err(BrokeredPlanError::InvalidVaultId);
    }
    if current_marker.vault_id != vault_id {
        return Err(BrokeredPlanError::InvalidMarker(
            "the feature marker names another env project".to_owned(),
        ));
    }
    if needs_resume(current_marker) {
        return Err(BrokeredPlanError::NeedsResume);
    }
    let Some(prot) = current_marker.feature(PROTECTION_FEATURE) else {
        return Err(BrokeredPlanError::RequiresProtectedFeature);
    };
    if prot.state != FeatureState::Active || !PROTECTED.supported_versions.contains(&prot.version) {
        return Err(BrokeredPlanError::RequiresProtectedFeature);
    }
    if !mirror.0.values().any(|keys| !keys.is_empty()) {
        return Err(BrokeredPlanError::EmptyMirror);
    }
    let mirror_bytes = mirror
        .encode()
        .map_err(|err| BrokeredPlanError::InvalidMirror(err.to_string()))?;
    if let Some(existing) = current_marker.feature(BROKERED_FEATURE)
        && existing.version > BROKERED_VERSION
    {
        return Err(BrokeredPlanError::UnsupportedFeatureVersion(
            existing.version,
        ));
    }

    let desired_entry = brokered_feature_entry();
    let needs_marker_write = current_marker.feature(BROKERED_FEATURE) != Some(&desired_entry);
    let mut transactions = Vec::with_capacity(if needs_marker_write { 2 } else { 1 });
    if needs_marker_write {
        let mut next_marker = current_marker.clone();
        next_marker
            .features
            .insert(BROKERED_FEATURE.to_owned(), desired_entry);
        let marker_bytes = next_marker
            .encode()
            .map_err(|err| BrokeredPlanError::InvalidMarker(err.to_string()))?;
        transactions.push(vec![Mutation::Write {
            account: CompanionAccount::Marker {
                vault_id: vault_id.to_owned(),
            },
            value: Zeroizing::new(marker_bytes),
        }]);
    }
    transactions.push(vec![Mutation::Write {
        account: brokered_account(vault_id),
        value: Zeroizing::new(mirror_bytes),
    }]);
    Ok(transactions)
}

/// Plans removing the `brokered` feature and deleting the `brokered` companion
/// mirror record while keeping `protected` intact.
///
/// Write order:
/// 1. Mark `brokered` as `removing` in the marker (skipped if already `removing`).
/// 2. Delete the `brokered` mirror record and remove `brokered` from the marker
///    (computed through [`plan_resume`], so crash-recovery after step 1 runs the
///    exact same mirror deletion and feature removal).
pub fn plan_disable_brokered(
    vault_id: &str,
    current_marker: &Marker,
    inventory: Vec<CompanionAccount>,
) -> Result<Plan, BrokeredPlanError> {
    if !is_safe_vault_id(vault_id) {
        return Err(BrokeredPlanError::InvalidVaultId);
    }
    if current_marker.vault_id != vault_id {
        return Err(BrokeredPlanError::InvalidMarker(
            "the feature marker names another env project".to_owned(),
        ));
    }
    let existing = current_marker.feature(BROKERED_FEATURE).ok_or_else(|| {
        BrokeredPlanError::InvalidMarker(format!(
            "feature {BROKERED_FEATURE:?} isn't in the feature marker"
        ))
    })?;
    if existing.version > BROKERED_VERSION {
        return Err(BrokeredPlanError::UnsupportedFeatureVersion(
            existing.version,
        ));
    }
    let already_removing = existing.state == FeatureState::Removing;
    let other_needs_resume = current_marker.state != crate::marker::ProjectState::Active
        || current_marker
            .features
            .iter()
            .any(|(name, entry)| name != BROKERED_FEATURE && entry.state == FeatureState::Removing);
    if other_needs_resume {
        return Err(BrokeredPlanError::NeedsResume);
    }

    if already_removing {
        return plan_resume(current_marker.clone(), inventory)
            .map_err(BrokeredPlanError::InvalidMarker);
    }

    let mut removing = current_marker.clone();
    removing
        .features
        .get_mut(BROKERED_FEATURE)
        .expect("verified above")
        .state = FeatureState::Removing;
    let mut plan =
        plan_resume(removing.clone(), inventory).map_err(BrokeredPlanError::InvalidMarker)?;
    plan.transactions.insert(
        0,
        Transaction {
            changes: Vec::new(),
            marker: Some(MarkerChange::Write(removing)),
        },
    );
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::marker::ProjectState;
    use crate::protection::protected_feature_entry;

    fn sample_pg_binding(id: &str, env: &str, key: &str) -> BindingRecord {
        BindingRecord {
            id: id.to_owned(),
            generation: 1,
            environment: env.to_owned(),
            key: key.to_owned(),
            label: "Supabase transaction pooler · role postgres".to_owned(),
            hidden_form: "postgresql://postgres:[hidden]@aws-0-eu-central-1.pooler.supabase.com:6543/postgres".to_owned(),
            placeholder_shape: "pg-uri".to_owned(),
            credential_group: Some("supabase-main".to_owned()),
            state: BindingState::Active {},
            policy: BindingPolicy::default_for_development(),
            spec: BindingKind::Postgresql(Box::new(PostgresqlBinding {
                host: "aws-0-eu-central-1.pooler.supabase.com".to_owned(),
                port: 6543,
                unix_socket_path: None,
                database: "postgres".to_owned(),
                user: "postgres.abcdef".to_owned(),
                provider: PgProvider::Supabase,
                mode: PgConnectionMode::TransactionPooler,
                url_syntax: PgUrlSyntax::Uri,
                kept_params: BTreeMap::from([("pgbouncer".to_owned(), "true".to_owned())]),
                upstream_auth: PgUpstreamAuth::Scram,
                require_channel_binding: false,
                require_auth: None,
                plaintext_loopback: false,
                allow_local_vm_bridge_plaintext: false,
                trust: PgUpstreamTrust::ProviderPreset {
                    preset: PgTrustPreset::SupabaseRoot2021,
                },
                server_version_major: Some(15),
                readability: Some(PgReadabilityProbe {
                    pg_authid_readable: true,
                    cron_job_readable: false,
                    probed_at: 1_760_000_000,
                }),
                credential_mode: PgCredentialMode::Static,
                routing_options: None,
                discrete_keys: None,
            })),
        }
    }

    fn sample_http_binding(id: &str, env: &str, key: &str) -> BindingRecord {
        BindingRecord {
            id: id.to_owned(),
            generation: 1,
            environment: env.to_owned(),
            key: key.to_owned(),
            label: "Stripe API".to_owned(),
            hidden_form: "stripe-key-hidden".to_owned(),
            placeholder_shape: "stripe-prefixed".to_owned(),
            credential_group: None,
            state: BindingState::Active {},
            policy: BindingPolicy::default_for_development(),
            spec: BindingKind::Http(Box::new(HttpBinding {
                hosts: vec!["api.stripe.com".to_owned()],
                placements: vec![HttpPlacement::AuthorizationBearer {}],
                path_policy: HttpPathPolicy::DenyList { denied: Vec::new() },
                preset_id: Some("stripe".to_owned()),
                placeholder: HttpPlaceholderKind::Prefixed {
                    prefix: "rk_test_".to_owned(),
                    charset: PlaceholderCharset::Alphanumeric,
                    length: 48,
                },
                upstream_trust: HttpUpstreamTrust::BundledRoots {},
                redact_response_fields: vec!["secret".to_owned()],
                is_admin_class: false,
            })),
        }
    }

    #[test]
    fn broker_group_accounts_round_trip_and_reject_malformed_encodings() {
        let vault_id = "proj_alpha-1";
        let bindings = BrokerAccount::Bindings {
            vault_id: vault_id.to_owned(),
        };
        let creds = BrokerAccount::Credentials {
            vault_id: vault_id.to_owned(),
        };
        let prot = BrokerAccount::Protection {
            vault_id: vault_id.to_owned(),
        };
        assert_eq!(BrokerAccount::parse(&bindings.name()), Some(bindings));
        assert_eq!(BrokerAccount::parse(&creds.name()), Some(creds));
        assert_eq!(BrokerAccount::parse(&prot.name()), Some(prot));
        assert_eq!(
            BrokerAccount::parse(BROKER_SESSION_LOG_ACCOUNT),
            Some(BrokerAccount::SessionLog)
        );
        assert_eq!(BrokerAccount::parse("bindings:not+valid+b64="), None);
        assert_eq!(BrokerAccount::parse("unknown:cHJvag"), None);
        let bad = format!("bindings:{}", URL_SAFE_NO_PAD.encode(b"__bad"));
        assert_eq!(BrokerAccount::parse(&bad), None);
    }

    #[test]
    fn brokered_key_name_rejects_client_prefixes_denied_vars_and_lpm_reserved_names() {
        assert!(validate_brokered_key_name("DATABASE_URL").is_ok());
        assert!(validate_brokered_key_name("STRIPE_SECRET_KEY").is_ok());

        for client_key in [
            "NEXT_PUBLIC_API_KEY",
            "VITE_SECRET",
            "PUBLIC_TOKEN",
            "EXPO_PUBLIC_KEY",
            "GATSBY_API_KEY",
            "NUXT_PUBLIC_URL",
            "REACT_APP_KEY",
            "react_app_key",
        ] {
            assert_eq!(
                validate_brokered_key_name(client_key),
                Err(BrokeredKeyNameError::ClientVisiblePrefix),
                "{client_key}"
            );
        }

        for denied in [
            "PATH",
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "BASH_ENV",
            "lpm_session_proxy",
        ] {
            assert_eq!(
                validate_brokered_key_name(denied),
                Err(BrokeredKeyNameError::DeniedEnvironmentVariable),
                "{denied}"
            );
        }

        for reserved in [
            "LPM_TOKEN",
            "LPM_BROKER_SOCKET",
            "HTTPS_PROXY",
            "https_proxy",
            "NO_PROXY",
            "SSL_CERT_FILE",
            "NODE_USE_ENV_PROXY",
            "REQUESTS_CA_BUNDLE",
            "CURL_CA_BUNDLE",
        ] {
            assert_eq!(
                validate_brokered_key_name(reserved),
                Err(BrokeredKeyNameError::ReservedByLpm),
                "{reserved}"
            );
        }
    }

    #[test]
    fn postgresql_binding_rejects_rfc1918_plaintext_remote_unix_host_and_contradictory_auth() {
        // First-contact pin forbidden with cleartext auth.
        let mut binding = sample_pg_binding("b-pg", "default", "DATABASE_URL");
        if let BindingKind::Postgresql(ref mut pg) = binding.spec {
            pg.upstream_auth = PgUpstreamAuth::CleartextOverTls;
            pg.trust = PgUpstreamTrust::FirstContactPin {
                spki_sha256: "a".repeat(64),
                method: PgPinMethod::SpkiSha256,
            };
        }
        assert!(binding.validate().is_err());

        // CleartextOverTls requires provider preset or custom CA, never bundled roots.
        let mut cleartext_bundled = sample_pg_binding("b-pg", "default", "DATABASE_URL");
        if let BindingKind::Postgresql(ref mut pg) = cleartext_bundled.spec {
            pg.upstream_auth = PgUpstreamAuth::CleartextOverTls;
            pg.trust = PgUpstreamTrust::BundledRoots {};
        }
        assert!(cleartext_bundled.validate().is_err());

        // plaintextLoopback rejects RFC 1918, link-local, ULA, and public hosts.
        for non_loopback in [
            "10.0.0.5",
            "192.168.1.20",
            "169.254.169.254",
            "fd00::1",
            "db.example.com",
        ] {
            let mut b = sample_pg_binding("b-pg", "default", "DATABASE_URL");
            if let BindingKind::Postgresql(ref mut pg) = b.spec {
                pg.plaintext_loopback = true;
                pg.host = non_loopback.to_owned();
            }
            assert!(
                b.validate().is_err(),
                "{non_loopback} must be rejected under plaintextLoopback"
            );
        }

        // Loopback passes plaintextLoopback; explicit allowLocalVmBridgePlaintext accepts RFC 1918
        // but rejects link-local and public hosts.
        let mut local_plain = sample_pg_binding("b-pg", "default", "DATABASE_URL");
        if let BindingKind::Postgresql(ref mut pg) = local_plain.spec {
            pg.plaintext_loopback = true;
            pg.host = "127.0.0.1".to_owned();
        }
        assert!(local_plain.validate().is_ok());

        let mut vm_bridge = sample_pg_binding("b-pg", "default", "DATABASE_URL");
        if let BindingKind::Postgresql(ref mut pg) = vm_bridge.spec {
            pg.allow_local_vm_bridge_plaintext = true;
            pg.host = "192.168.64.2".to_owned();
        }
        assert!(vm_bridge.validate().is_ok());
        if let BindingKind::Postgresql(ref mut pg) = vm_bridge.spec {
            pg.host = "169.254.169.254".to_owned();
        }
        assert!(vm_bridge.validate().is_err());

        // unixSocketPath rejects non-loopback host.
        let mut bad_sock = sample_pg_binding("b-pg", "default", "DATABASE_URL");
        if let BindingKind::Postgresql(ref mut pg) = bad_sock.spec {
            pg.unix_socket_path = Some("/tmp/.s.PGSQL.5432".to_owned());
            pg.host = "evil.example.com".to_owned();
            pg.plaintext_loopback = true;
        }
        assert!(bad_sock.validate().is_err());
        if let BindingKind::Postgresql(ref mut pg) = bad_sock.spec {
            pg.host = "localhost".to_owned();
        }
        assert!(bad_sock.validate().is_ok());

        // Contradictory auth: ScramPlus + plaintextLoopback or requireChannelBinding + Scram.
        let mut bad_cb = sample_pg_binding("b-pg", "default", "DATABASE_URL");
        if let BindingKind::Postgresql(ref mut pg) = bad_cb.spec {
            pg.require_channel_binding = true;
            pg.upstream_auth = PgUpstreamAuth::Scram;
        }
        assert!(bad_cb.validate().is_err());

        let mut bad_plain_plus = sample_pg_binding("b-pg", "default", "DATABASE_URL");
        if let BindingKind::Postgresql(ref mut pg) = bad_plain_plus.spec {
            pg.plaintext_loopback = true;
            pg.host = "127.0.0.1".to_owned();
            pg.upstream_auth = PgUpstreamAuth::ScramPlus;
        }
        assert!(bad_plain_plus.validate().is_err());
    }

    #[test]
    fn postgresql_binding_rejects_bad_kept_params_and_cross_binding_discrete_key_collisions() {
        for (k, v) in [
            ("sslmode", "require"),
            ("channelBinding", "require"),
            ("requiressl", "1"),
            ("options", "-c search_path=evil"),
            ("%68ost", "evil.example"),
            ("schema", "public host=evil.example"),
        ] {
            let mut b = sample_pg_binding("b-pg", "default", "DATABASE_URL");
            if let BindingKind::Postgresql(ref mut pg) = b.spec {
                pg.kept_params.insert(k.to_owned(), v.to_owned());
            }
            assert!(b.validate().is_err(), "kept_param {k}={v} must be rejected");
        }

        // Cross-binding discrete companion key collision must be rejected at project level.
        let mut b1 = sample_pg_binding("b-pg-1", "default", "DB_PASSWORD");
        if let BindingKind::Postgresql(ref mut pg) = b1.spec {
            pg.url_syntax = PgUrlSyntax::DiscreteVars;
            pg.discrete_keys = Some(PgDiscreteKeys {
                host_key: Some("DB_HOST".to_owned()),
                port_key: Some("DB_PORT".to_owned()),
                user_key: None,
                database_key: None,
            });
        }
        let b2 = sample_http_binding("b-http-2", "default", "DB_HOST");
        let mut project = ProjectBindingsRecord::empty("proj-1", "Acme");
        project.bindings = vec![b1.clone(), b2];
        assert!(project.validate().is_err());

        // Two discrete bindings claiming the same hostKey also collide.
        let mut b3 = sample_pg_binding("b-pg-3", "default", "DB_PASSWORD_TWO");
        if let BindingKind::Postgresql(ref mut pg) = b3.spec {
            pg.url_syntax = PgUrlSyntax::DiscreteVars;
            pg.discrete_keys = Some(PgDiscreteKeys {
                host_key: Some("DB_HOST".to_owned()),
                port_key: None,
                user_key: None,
                database_key: None,
            });
        }
        project.bindings = vec![b1, b3];
        assert!(project.validate().is_err());
    }

    #[test]
    fn http_binding_binds_presets_to_hosts_and_placements_and_blocks_host_and_path_bypasses() {
        // Preset cannot unlock arbitrary hosts, wildcards, or unrelated headers.
        for bad_host in [
            "*.co.uk",
            "*.herokuapp.com",
            "attacker.example",
            "*.supabase.co",
        ] {
            let mut b = sample_http_binding("b-stripe", "default", "STRIPE_SECRET_KEY");
            if let BindingKind::Http(ref mut http) = b.spec {
                http.hosts = vec![bad_host.to_owned()];
            }
            assert!(
                b.validate().is_err(),
                "stripe preset must reject {bad_host}"
            );
        }

        let mut bad_header = sample_http_binding("b-stripe", "default", "STRIPE_SECRET_KEY");
        if let BindingKind::Http(ref mut http) = bad_header.spec {
            http.placements = vec![HttpPlacement::Header {
                name: "user-agent".to_owned(),
            }];
        }
        assert!(bad_header.validate().is_err());

        // Unknown key rejects IP shorthands (`127.1`, `0x7f.0.0.1`, `0177.0.0.1`) and `.localhost`/`.local`.
        for bad_unknown_host in [
            "127.1",
            "0x7f.0.0.1",
            "0177.0.0.1",
            "169.254.43518",
            "foo.localhost",
            "db.local",
        ] {
            let mut unk = sample_http_binding("b-unk", "default", "MY_API_KEY");
            if let BindingKind::Http(ref mut http) = unk.spec {
                http.preset_id = None;
                http.hosts = vec![bad_unknown_host.to_owned()];
            }
            assert!(
                unk.validate().is_err(),
                "unknown host {bad_unknown_host} must be rejected"
            );
        }

        // Supabase preset requires denying /functions/v1, allows exact single-label tenant host +
        // apikey header + realtime query param, and rejects multi-label subdomains or unguarded paths.
        let mut supa = sample_http_binding("b-supa", "default", "SUPABASE_SECRET_KEY");
        if let BindingKind::Http(ref mut http) = supa.spec {
            http.preset_id = Some("supabase".to_owned());
            http.hosts = vec!["abc123.supabase.co".to_owned()];
            http.placements = vec![
                HttpPlacement::AuthorizationBearer {},
                HttpPlacement::Header {
                    name: "apikey".to_owned(),
                },
                HttpPlacement::QueryParam {
                    name: "apikey".to_owned(),
                    path_prefix: Some("/realtime/v1/".to_owned()),
                },
            ];
            http.path_policy = HttpPathPolicy::DenyList { denied: Vec::new() };
        }
        assert!(supa.validate().is_err());

        if let BindingKind::Http(ref mut http) = supa.spec {
            http.path_policy = HttpPathPolicy::DenyList {
                denied: vec![HttpPathRule {
                    methods: Vec::new(),
                    path_prefix: "/functions/v1".to_owned(),
                    exact: false,
                }],
            };
        }
        assert!(supa.validate().is_ok());

        if let BindingKind::Http(ref mut http) = supa.spec {
            http.hosts = vec!["db.abc123.supabase.co".to_owned()];
        }
        assert!(supa.validate().is_err());

        // DenyList rejects uppercase, empty segments, `;params`, and `%` encoding.
        for bad_path in ["/v1/Keys", "/v1//keys", "/v1/keys;x=1", "/v1/%6beys"] {
            let mut b = sample_http_binding("b-stripe", "default", "STRIPE_SECRET_KEY");
            if let BindingKind::Http(ref mut http) = b.spec {
                http.path_policy = HttpPathPolicy::DenyList {
                    denied: vec![HttpPathRule {
                        methods: Vec::new(),
                        path_prefix: bad_path.to_owned(),
                        exact: false,
                    }],
                };
            }
            assert!(
                b.validate().is_err(),
                "deny path {bad_path} must be rejected"
            );
        }

        // Admin-class key requires AllowList and rejects catch-all `/`.
        let mut admin = sample_http_binding("b-admin", "default", "OPENAI_ADMIN_KEY");
        if let BindingKind::Http(ref mut http) = admin.spec {
            http.preset_id = Some("openai".to_owned());
            http.hosts = vec!["api.openai.com".to_owned()];
            http.is_admin_class = true;
            http.path_policy = HttpPathPolicy::AllowList {
                allowed: vec![HttpPathRule {
                    methods: Vec::new(),
                    path_prefix: "/".to_owned(),
                    exact: false,
                }],
            };
        }
        assert!(admin.validate().is_err());

        // Placeholder entropy check rejects short prefixed stand-ins.
        let mut short_ph = sample_http_binding("b-stripe", "default", "STRIPE_SECRET_KEY");
        if let BindingKind::Http(ref mut http) = short_ph.spec {
            http.placeholder = HttpPlaceholderKind::Prefixed {
                prefix: "rk_test_".to_owned(),
                charset: PlaceholderCharset::Alphanumeric,
                length: 24, // needs >= 8 + 3 + 17 = 28
            };
        }
        assert!(short_ph.validate().is_err());
    }

    #[test]
    fn tagged_enum_unit_variants_reject_unknown_fields() {
        assert!(
            serde_json::from_str::<BindingState>(r#"{"status":"active","reason":"x"}"#).is_err()
        );
        assert!(serde_json::from_str::<BindingState>(r#"{"status":"active"}"#).is_ok());
        assert!(
            serde_json::from_str::<HttpPlacement>(r#"{"kind":"authorization-bearer","name":"x"}"#)
                .is_err()
        );
        assert!(
            serde_json::from_str::<PgUpstreamTrust>(r#"{"kind":"bundled-roots","caPem":"x"}"#)
                .is_err()
        );
        assert!(
            serde_json::from_str::<HttpUpstreamTrust>(r#"{"kind":"bundled-roots","caPem":"x"}"#)
                .is_err()
        );
    }

    #[test]
    fn project_bindings_derive_mirror_excludes_disabled_and_verifies_exact_match() {
        let mut record = ProjectBindingsRecord::empty("proj-1", "Acme Web");
        let pg = sample_pg_binding("b-pg", "default", "DATABASE_URL");
        let mut staged = sample_http_binding("b-staged", "default", "STRIPE_SECRET_KEY");
        staged.state = BindingState::Disabled {};
        record.bindings = vec![pg, staged];

        let mirror = record.derive_mirror().expect("derive mirror");
        let encoded = record.encode().expect("encode bindings");
        let parsed = ProjectBindingsRecord::parse("proj-1", &encoded).expect("round-trip parse");
        assert_eq!(parsed, record);
        assert!(mirror.entry("default", "DATABASE_URL").is_some());
        assert!(mirror.entry("default", "STRIPE_SECRET_KEY").is_none());
        assert!(record.verify_mirror_matches(&mirror).is_ok());

        let mut tampered = mirror;
        tampered
            .0
            .get_mut("default")
            .unwrap()
            .get_mut("DATABASE_URL")
            .unwrap()
            .generation = 99;
        assert!(record.verify_mirror_matches(&tampered).is_err());
    }

    #[test]
    fn credentials_record_round_trips_rejects_escapes_control_chars_and_unmarked_admin_keys() {
        let mut bindings = ProjectBindingsRecord::empty("proj-1", "Acme Web");
        bindings.bindings = vec![
            sample_pg_binding("b-pg", "default", "DATABASE_URL"),
            sample_http_binding("b-http", "default", "STRIPE_SECRET_KEY"),
        ];
        let mut creds = ProjectCredentialsRecord::empty("proj-1");
        creds
            .credentials
            .insert("b-pg".to_owned(), Zeroizing::new(b"pg-pass-123".to_vec()));
        creds.credentials.insert(
            "b-http".to_owned(),
            Zeroizing::new(b"test-token-value-123".to_vec()),
        );
        assert!(creds.validate_against_bindings(&bindings).is_ok());

        let debug = format!("{creds:?}");
        assert!(!debug.contains("pg-pass-123"));
        assert!(!debug.contains("test-token-value-123"));

        let encoded = creds.encode().expect("encode");
        let parsed = ProjectCredentialsRecord::parse("proj-1", &encoded).expect("parse");
        assert_eq!(parsed, creds);

        // Escaped JSON (`\/`) is rejected so serde_json never allocates unwiped scratch bytes.
        let escaped =
            br#"{"schemaVersion":1,"vaultId":"proj-1","generation":1,"credentials":{"b-pg":"cGc\/"}}"#;
        assert!(ProjectCredentialsRecord::parse("proj-1", escaped).is_err());

        // ASCII control characters (CR, LF, ESC) rejected for HTTP credentials.
        creds.credentials.insert(
            "b-http".to_owned(),
            Zeroizing::new(b"bad\x1b[31m-token".to_vec()),
        );
        assert!(creds.validate_against_bindings(&bindings).is_err());

        // Admin-class key bytes rejected when binding does not declare isAdminClass=true.
        creds.credentials.insert(
            "b-http".to_owned(),
            Zeroizing::new(b"sk-admin-0123456789abcdef0123456789".to_vec()),
        );
        assert!(creds.validate_against_bindings(&bindings).is_err());
    }

    #[test]
    fn values_item_invariants_reject_missing_values_shadowing_public_listing_and_cloud_sync() {
        let mut bindings = ProjectBindingsRecord::empty("proj-1", "Acme Web");
        bindings.bindings = vec![sample_pg_binding("b-pg", "prod", "DATABASE_URL")];
        let mirror = bindings.derive_mirror().unwrap();

        let empty_keys = BTreeMap::new();
        assert_eq!(
            check_values_item_invariants(false, &empty_keys, &empty_keys, None, &mirror, false),
            Err(ValuesItemInvariantError::ValuesItemMissing)
        );
        assert_eq!(
            check_values_item_invariants(true, &empty_keys, &empty_keys, None, &mirror, true),
            Err(ValuesItemInvariantError::CloudSyncIncompatibleWithBrokered)
        );
        assert_eq!(
            check_values_item_invariants(true, &empty_keys, &empty_keys, None, &mirror, false),
            Ok(())
        );

        let shadowing = BTreeMap::from([(
            "prod".to_owned(),
            BTreeSet::from(["DATABASE_URL".to_owned()]),
        )]);
        assert_eq!(
            check_values_item_invariants(true, &shadowing, &empty_keys, None, &mirror, false),
            Err(ValuesItemInvariantError::RawValueShadowsBrokeredKey {
                environment: "prod".to_owned(),
                key: "DATABASE_URL".to_owned(),
            })
        );
        assert_eq!(
            check_values_item_invariants(true, &empty_keys, &shadowing, None, &mirror, false),
            Err(ValuesItemInvariantError::OverrideShadowsBrokeredKey {
                environment: "prod".to_owned(),
                key: "DATABASE_URL".to_owned(),
            })
        );

        let mut prot = ProtectionRecord::empty("proj-1");
        prot.public.insert(
            "prod".to_owned(),
            BTreeSet::from(["DATABASE_URL".to_owned()]),
        );
        assert_eq!(
            check_values_item_invariants(
                true,
                &empty_keys,
                &empty_keys,
                Some(&prot),
                &mirror,
                false
            ),
            Err(ValuesItemInvariantError::BrokeredKeyInPublicList {
                environment: "prod".to_owned(),
                key: "DATABASE_URL".to_owned(),
            })
        );
    }

    #[test]
    fn plan_enable_and_disable_brokered_are_crash_safe_under_generic_plan_resume() {
        let mut marker = Marker::empty("proj-1", ProjectState::Active);
        let mut bindings = ProjectBindingsRecord::empty("proj-1", "Acme Web");
        bindings.bindings = vec![sample_pg_binding("b-pg", "default", "DATABASE_URL")];
        let mirror = bindings.derive_mirror().unwrap();

        assert_eq!(
            plan_enable_brokered("proj-1", &marker, &mirror),
            Err(BrokeredPlanError::RequiresProtectedFeature)
        );

        marker
            .features
            .insert(PROTECTION_FEATURE.to_owned(), protected_feature_entry());
        let txns = plan_enable_brokered("proj-1", &marker, &mirror).expect("enable plan");
        assert_eq!(txns.len(), 2);

        let next_marker = match &txns[0][0] {
            Mutation::Write { value, .. } => Marker::parse("proj-1", value).expect("valid marker"),
            _ => unreachable!(),
        };
        assert_eq!(
            next_marker.feature(BROKERED_FEATURE),
            Some(&brokered_feature_entry())
        );

        let inventory = vec![
            crate::protection::protection_account("proj-1"),
            brokered_account("proj-1"),
        ];
        let disable =
            plan_disable_brokered("proj-1", &next_marker, inventory.clone()).expect("disable");
        assert_eq!(disable.transactions.len(), 2);
        let removing_marker = match disable.transactions[0].marker.as_ref() {
            Some(MarkerChange::Write(m)) => m.clone(),
            other => panic!("expected removing marker write, got {other:?}"),
        };
        assert_eq!(
            removing_marker.feature(BROKERED_FEATURE).map(|e| e.state),
            Some(FeatureState::Removing)
        );
        // Step 2 deletes the `brokered` mirror record atomically with removing the feature.
        assert_eq!(
            disable.transactions[1].changes,
            vec![crate::lifecycle::PlannedChange::Delete(brokered_account(
                "proj-1"
            ))]
        );
        let final_marker = disable.result.expect("protected remains");
        assert!(final_marker.feature(PROTECTION_FEATURE).is_some());
        assert!(final_marker.feature(BROKERED_FEATURE).is_none());

        // Simulate crash right after step 0 (`brokered: removing` committed, mirror still on disk):
        // BOTH generic `plan_resume` AND re-calling `plan_disable_brokered` must delete the mirror!
        let resumed = plan_resume(removing_marker.clone(), inventory.clone()).expect("resume");
        assert_eq!(resumed.transactions.len(), 1);
        assert_eq!(
            resumed.transactions[0].changes,
            vec![crate::lifecycle::PlannedChange::Delete(brokered_account(
                "proj-1"
            ))]
        );
        let resumed_final = resumed.result.as_ref().expect("protected remains");
        assert!(resumed_final.feature(PROTECTION_FEATURE).is_some());
        assert!(resumed_final.feature(BROKERED_FEATURE).is_none());

        let resumed_via_disable =
            plan_disable_brokered("proj-1", &removing_marker, inventory.clone())
                .expect("resume disable");
        assert_eq!(resumed_via_disable, resumed);

        // Generic feature removal and check_transaction refuse removing `protected` while
        // `brokered` is still present.
        assert!(
            crate::lifecycle::plan_feature_removal(
                &next_marker,
                PROTECTION_FEATURE,
                inventory.clone()
            )
            .is_err()
        );
        let mut brokered_only = Marker::empty("proj-1", ProjectState::Active);
        brokered_only
            .features
            .insert(BROKERED_FEATURE.to_owned(), brokered_feature_entry());
        let marker_name = crate::account::marker_account("proj-1");
        let encoded_brokered_only = brokered_only.encode().expect("encode");
        assert!(
            crate::invariants::check_transaction(
                &[(&marker_name, Some(&encoded_brokered_only))],
                |_| Ok(Some(next_marker.encode().expect("encode"))),
                |_| Ok(inventory.clone()),
            )
            .is_err()
        );
    }

    #[test]
    fn pg_require_auth_routing_options_port_block_and_ca_pem_are_strictly_validated() {
        // requireAuth must agree with upstreamAuth and reject none/md5.
        let mut b = sample_pg_binding("b-pg", "prod", "DATABASE_URL");
        if let BindingKind::Postgresql(ref mut pg) = b.spec {
            pg.upstream_auth = PgUpstreamAuth::CleartextOverTls;
            pg.require_auth = Some("scram-sha-256".to_owned());
        }
        assert!(b.validate().is_err());
        if let BindingKind::Postgresql(ref mut pg) = b.spec {
            pg.require_auth = Some("none".to_owned());
        }
        assert!(b.validate().is_err());
        if let BindingKind::Postgresql(ref mut pg) = b.spec {
            pg.require_auth = Some("password".to_owned());
        }
        assert!(b.validate().is_ok());

        // routingOptions accepts only endpoint=/reference= tokens, never `-c`.
        if let BindingKind::Postgresql(ref mut pg) = b.spec {
            pg.routing_options = Some("-c session_preload_libraries=evil".to_owned());
        }
        assert!(b.validate().is_err());
        if let BindingKind::Postgresql(ref mut pg) = b.spec {
            pg.routing_options = Some("endpoint=ep-cool-rain-123".to_owned());
        }
        assert!(b.validate().is_ok());

        // Loopback PG upstream rejects broker listener port block 23552..=23615.
        let mut lb = sample_pg_binding("b-lb", "default", "DATABASE_URL");
        if let BindingKind::Postgresql(ref mut pg) = lb.spec {
            pg.host = "127.0.0.1".to_owned();
            pg.port = 23_552;
            pg.plaintext_loopback = true;
            pg.upstream_auth = PgUpstreamAuth::Scram;
            pg.require_channel_binding = false;
            pg.trust = PgUpstreamTrust::BundledRoots {};
        }
        assert!(lb.validate().is_err());

        // Custom CA PEM rejects trailing PRIVATE KEY block.
        let mut ca = sample_pg_binding("b-ca", "prod", "DATABASE_URL");
        if let BindingKind::Postgresql(ref mut pg) = ca.spec {
            pg.trust = PgUpstreamTrust::CustomCa {
                ca_pem: "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nAQID\n-----END PRIVATE KEY-----\n".to_owned(),
            };
        }
        assert!(ca.validate().is_err());
    }

    #[test]
    fn twilio_admin_policy_stripe_basic_username_whitespace_and_quote_vault_id_are_enforced() {
        // Twilio AC... Account SID requires isAdminClass=true; SK... API Key SID does not.
        let mut twilio = sample_http_binding("b-tw", "prod", "TWILIO_AUTH_TOKEN");
        if let BindingKind::Http(ref mut http) = twilio.spec {
            http.preset_id = Some("twilio".to_owned());
            http.hosts = vec!["api.twilio.com".to_owned()];
            http.placements = vec![HttpPlacement::BasicPassword {
                username: Some(format!("AC{}", "0".repeat(32))),
            }];
            http.is_admin_class = false;
        }
        assert!(twilio.validate().is_err());

        if let BindingKind::Http(ref mut http) = twilio.spec {
            http.placements = vec![HttpPlacement::BasicPassword {
                username: Some(format!("SK{}", "0".repeat(32))),
            }];
        }
        assert!(twilio.validate().is_ok());

        // Stripe accepts BasicUsername and rejects BasicPassword.
        let mut stripe = sample_http_binding("b-st", "prod", "STRIPE_SECRET_KEY");
        if let BindingKind::Http(ref mut http) = stripe.spec {
            http.placements = vec![HttpPlacement::BasicPassword { username: None }];
        }
        assert!(stripe.validate().is_err());
        if let BindingKind::Http(ref mut http) = stripe.spec {
            http.placements = vec![HttpPlacement::BasicUsername {}];
        }
        assert!(stripe.validate().is_ok());

        // Leading whitespace on HTTP credential is rejected before admin-prefix check.
        assert!(
            validate_credential_bytes_for_binding(&stripe, b" sk-admin-0123456789abcdef").is_err()
        );

        // Non-ASCII allow-list path whose byte offset matches `/functions/v1` length
        // must not panic on UTF-8 char boundaries.
        let mut supa_utf8 = sample_http_binding("b-supa-utf8", "default", "SUPABASE_SECRET_KEY");
        if let BindingKind::Http(ref mut http) = supa_utf8.spec {
            http.preset_id = Some("supabase".to_owned());
            http.hosts = vec!["abc123.supabase.co".to_owned()];
            http.placements = vec![HttpPlacement::AuthorizationBearer {}];
            http.path_policy = HttpPathPolicy::AllowList {
                allowed: vec![HttpPathRule {
                    methods: Vec::new(),
                    path_prefix: "/aaaaaaaaaaaé".to_owned(),
                    exact: false,
                }],
            };
        }
        assert!(supa_utf8.validate().is_ok());

        // Vault ID containing `"` is rejected so ProjectCredentialsRecord::encode never emits `\"`.
        let bad_creds = ProjectCredentialsRecord::empty(r#"my"vault"#);
        assert!(bad_creds.validate().is_err());
    }
}
