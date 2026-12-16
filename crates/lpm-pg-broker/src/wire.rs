//! PostgreSQL wire protocol v3.0 and v3.2 startup-phase codec, startup
//! parameter filtering, ErrorResponse parsing, and transaction-pooler hint
//! injection.

use std::collections::BTreeMap;

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const PROTOCOL_V3_0: u32 = 0x0003_0000;
pub const PROTOCOL_V3_2: u32 = 0x0003_0002;
pub const SSL_REQUEST_CODE: u32 = 80_877_103;
pub const GSSENC_REQUEST_CODE: u32 = 80_877_104;
pub const CANCEL_REQUEST_CODE: u32 = 80_877_102;

/// Maximum startup packet or handshake frame size (v1 §6: <= 10 KiB).
pub const MAX_STARTUP_PACKET_BYTES: usize = 10 * 1024;
/// Maximum single backend/frontend message during the startup phase.
pub const MAX_STARTUP_MESSAGE_BYTES: usize = 64 * 1024;
/// Maximum variable-length cancel key (PostgreSQL protocol 3.2 allows up to 256 bytes).
pub const MAX_CANCEL_KEY_BYTES: usize = 256;
pub const MIN_CANCEL_KEY_BYTES: usize = 4;

/// Driver-only URL parameters stripped before forwarding StartupMessage upstream.
const DRIVER_ONLY_STARTUP_PARAMS: &[&str] = &[
    "pgbouncer",
    "connection_limit",
    "pool_timeout",
    "schema",
    "statement_cache_size",
    "uselibpqcompat",
    "preparethreshold",
    "currentschema",
    "sslmode",
    "sslrootcert",
    "sslcert",
    "sslkey",
    "sslpassword",
    "sslcrl",
    "sslcrldir",
    "sslcertmode",
    "sslnegotiation",
    "sslsni",
    "sslcompression",
    "ssl_min_protocol_version",
    "ssl_max_protocol_version",
    "ssl",
    "sslfactory",
    "sslaccept",
    "channel_binding",
    "channelbinding",
    "require_auth",
    "requireauth",
    "requiressl",
    "gssencmode",
    "krbsrvname",
    "gsslib",
    "gssdelegation",
    "requirepeer",
    "service",
    "passfile",
    "scram_client_key",
    "scram_server_key",
];

#[derive(Debug, Error)]
pub enum WireError {
    #[error("I/O error on PostgreSQL stream: {0}")]
    Io(#[from] std::io::Error),
    #[error("connection closed unexpectedly")]
    UnexpectedEof,
    #[error("PostgreSQL packet length {0} is invalid or exceeds limit")]
    InvalidLength(u32),
    #[error("unsupported PostgreSQL protocol version {0:#010x}")]
    UnsupportedProtocol(u32),
    #[error("malformed PostgreSQL startup or protocol message: {0}")]
    Malformed(String),
}

/// Decoded initial packet before authentication begins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InitialPacket {
    SslRequest,
    GssEncRequest,
    CancelRequest {
        pid: i32,
        secret: Vec<u8>,
    },
    Startup {
        protocol_version: u32,
        params: Vec<(String, String)>,
    },
}

/// Backend authentication challenge variants relevant to the broker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthMessage {
    Ok,
    CleartextPassword,
    Md5Password([u8; 4]),
    Sasl { mechanisms: Vec<String> },
    SaslContinue(Vec<u8>),
    SaslFinal(Vec<u8>),
    Unsupported(i32),
}

/// Parsed fields of a PostgreSQL `ErrorResponse` (`E`) or `NoticeResponse` (`N`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ErrorFields {
    pub severity: Option<String>,
    pub code: Option<String>,
    pub message: Option<String>,
    pub detail: Option<String>,
    pub hint: Option<String>,
    /// Preserves unknown fields verbatim so re-encoding is lossless.
    pub raw: Vec<(u8, String)>,
}

impl ErrorFields {
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let mut fields = Self::default();
        let mut pos = 0;
        while pos < body.len() {
            let tag = body[pos];
            pos += 1;
            if tag == 0 {
                break;
            }
            let Some(rel_end) = body[pos..].iter().position(|&b| b == 0) else {
                return Err(WireError::Malformed(
                    "unterminated ErrorResponse field".to_owned(),
                ));
            };
            let value = String::from_utf8_lossy(&body[pos..pos + rel_end]).into_owned();
            pos += rel_end + 1;
            match tag {
                b'V' => fields.severity = Some(value.clone()),
                b'S' if fields.severity.is_none() => fields.severity = Some(value.clone()),
                b'C' => fields.code = Some(value.clone()),
                b'M' => fields.message = Some(value.clone()),
                b'D' => fields.detail = Some(value.clone()),
                b'H' => fields.hint = Some(value.clone()),
                _ => {}
            }
            fields.raw.push((tag, value));
        }
        Ok(fields)
    }

    pub fn is_fatal(&self) -> bool {
        self.severity
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("FATAL") || s.eq_ignore_ascii_case("PANIC"))
    }
}

/// Reads an initial PostgreSQL startup/SSL/GSS/cancel packet from `reader`.
///
/// The caller may optionally pass 1 already-peeked byte (used when distinguishing
/// direct TLS `0x16` from a length-prefixed PostgreSQL startup packet).
pub async fn read_initial_packet<R: AsyncRead + Unpin>(
    reader: &mut R,
    first_byte: Option<u8>,
) -> Result<InitialPacket, WireError> {
    let mut len_buf = [0u8; 4];
    match first_byte {
        Some(b) => {
            len_buf[0] = b;
            read_exact_or_eof(reader, &mut len_buf[1..]).await?;
        }
        None => {
            read_exact_or_eof(reader, &mut len_buf).await?;
        }
    }
    let total_len = u32::from_be_bytes(len_buf);
    if total_len < 8 || (total_len as usize) > MAX_STARTUP_PACKET_BYTES {
        return Err(WireError::InvalidLength(total_len));
    }
    let body_len = (total_len as usize) - 4;
    let mut body = vec![0u8; body_len];
    read_exact_or_eof(reader, &mut body).await?;
    decode_initial_packet_body(&body)
}

/// Pure decoder for initial packet body (everything after the 4-byte length).
pub fn decode_initial_packet_body(body: &[u8]) -> Result<InitialPacket, WireError> {
    if body.len() < 4 {
        return Err(WireError::Malformed(
            "initial packet shorter than 4 bytes".to_owned(),
        ));
    }
    let code = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
    match code {
        SSL_REQUEST_CODE => {
            if body.len() != 4 {
                return Err(WireError::Malformed(
                    "SSLRequest must be exactly 8 bytes".to_owned(),
                ));
            }
            Ok(InitialPacket::SslRequest)
        }
        GSSENC_REQUEST_CODE => {
            if body.len() != 4 {
                return Err(WireError::Malformed(
                    "GSSENCRequest must be exactly 8 bytes".to_owned(),
                ));
            }
            Ok(InitialPacket::GssEncRequest)
        }
        CANCEL_REQUEST_CODE => {
            let rest = &body[4..];
            if rest.len() < 4 + MIN_CANCEL_KEY_BYTES || rest.len() > 4 + MAX_CANCEL_KEY_BYTES {
                return Err(WireError::Malformed(format!(
                    "CancelRequest body length {} is out of range",
                    rest.len()
                )));
            }
            let pid = i32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
            let secret = rest[4..].to_vec();
            Ok(InitialPacket::CancelRequest { pid, secret })
        }
        PROTOCOL_V3_0 | PROTOCOL_V3_2 => {
            let params = decode_cstr_pairs(&body[4..])?;
            Ok(InitialPacket::Startup {
                protocol_version: code,
                params,
            })
        }
        other => Err(WireError::UnsupportedProtocol(other)),
    }
}

fn decode_cstr_pairs(mut bytes: &[u8]) -> Result<Vec<(String, String)>, WireError> {
    let mut pairs = Vec::new();
    while !bytes.is_empty() {
        if bytes[0] == 0 {
            if bytes.len() != 1 {
                return Err(WireError::Malformed(
                    "trailing bytes after StartupMessage terminator".to_owned(),
                ));
            }
            return Ok(pairs);
        }
        let Some(k_end) = bytes.iter().position(|&b| b == 0) else {
            return Err(WireError::Malformed(
                "unterminated startup parameter key".to_owned(),
            ));
        };
        let key = std::str::from_utf8(&bytes[..k_end])
            .map_err(|_| WireError::Malformed("non-UTF-8 startup parameter key".to_owned()))?
            .to_owned();
        bytes = &bytes[k_end + 1..];
        let Some(v_end) = bytes.iter().position(|&b| b == 0) else {
            return Err(WireError::Malformed(
                "unterminated startup parameter value".to_owned(),
            ));
        };
        let val = std::str::from_utf8(&bytes[..v_end])
            .map_err(|_| WireError::Malformed("non-UTF-8 startup parameter value".to_owned()))?
            .to_owned();
        bytes = &bytes[v_end + 1..];
        pairs.push((key, val));
    }
    Err(WireError::Malformed(
        "missing StartupMessage NUL terminator".to_owned(),
    ))
}

/// Encodes a StartupMessage packet (`length || protocol || (k\0v\0)* || \0`).
pub fn encode_startup_message(
    protocol_version: u32,
    params: &[(String, String)],
) -> Result<Vec<u8>, WireError> {
    let mut body = Vec::with_capacity(256);
    body.extend_from_slice(&protocol_version.to_be_bytes());
    for (k, v) in params {
        if k.as_bytes().contains(&0) || v.as_bytes().contains(&0) {
            return Err(WireError::Malformed(
                "startup parameter contains NUL byte".to_owned(),
            ));
        }
        body.extend_from_slice(k.as_bytes());
        body.push(0);
        body.extend_from_slice(v.as_bytes());
        body.push(0);
    }
    body.push(0);
    let total_len = body.len() + 4;
    if total_len > MAX_STARTUP_PACKET_BYTES {
        return Err(WireError::InvalidLength(total_len as u32));
    }
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&(total_len as u32).to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Encodes an 8-byte `SSLRequest`.
pub fn encode_ssl_request() -> [u8; 8] {
    let mut out = [0u8; 8];
    out[..4].copy_from_slice(&8u32.to_be_bytes());
    out[4..8].copy_from_slice(&SSL_REQUEST_CODE.to_be_bytes());
    out
}

/// Encodes a `CancelRequest` with variable-length secret key (4..=256 bytes).
pub fn encode_cancel_request(pid: i32, secret: &[u8]) -> Result<Vec<u8>, WireError> {
    if secret.len() < MIN_CANCEL_KEY_BYTES || secret.len() > MAX_CANCEL_KEY_BYTES {
        return Err(WireError::Malformed(format!(
            "cancel key length {} is out of range",
            secret.len()
        )));
    }
    let total_len = (12 + secret.len()) as u32;
    let mut out = Vec::with_capacity(total_len as usize);
    out.extend_from_slice(&total_len.to_be_bytes());
    out.extend_from_slice(&CANCEL_REQUEST_CODE.to_be_bytes());
    out.extend_from_slice(&pid.to_be_bytes());
    out.extend_from_slice(secret);
    Ok(out)
}

/// Reads one typed PostgreSQL message (`tag: u8, len: u32, payload`) bounded by `max_len`.
pub async fn read_typed_message<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_len: usize,
) -> Result<(u8, Vec<u8>), WireError> {
    let mut hdr = [0u8; 5];
    read_exact_or_eof(reader, &mut hdr).await?;
    let tag = hdr[0];
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
    if len < 4 || (len as usize) > max_len {
        return Err(WireError::InvalidLength(len));
    }
    let body_len = (len as usize) - 4;
    let mut body = vec![0u8; body_len];
    if body_len > 0 {
        read_exact_or_eof(reader, &mut body).await?;
    }
    Ok((tag, body))
}

/// Writes one typed PostgreSQL message (`tag: u8, len: u32, payload`).
pub async fn write_typed_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    tag: u8,
    body: &[u8],
) -> Result<(), WireError> {
    let len = u32::try_from(body.len() + 4).map_err(|_| WireError::InvalidLength(u32::MAX))?;
    let mut hdr = [0u8; 5];
    hdr[0] = tag;
    hdr[1..5].copy_from_slice(&len.to_be_bytes());
    writer.write_all(&hdr).await?;
    if !body.is_empty() {
        writer.write_all(body).await?;
    }
    writer.flush().await?;
    Ok(())
}

/// Parses an `Authentication` (`R`) backend message body.
pub fn decode_auth_message(body: &[u8]) -> Result<AuthMessage, WireError> {
    if body.len() < 4 {
        return Err(WireError::Malformed(
            "Authentication message too short".to_owned(),
        ));
    }
    let code = i32::from_be_bytes([body[0], body[1], body[2], body[3]]);
    let rest = &body[4..];
    match code {
        0 => Ok(AuthMessage::Ok),
        3 => Ok(AuthMessage::CleartextPassword),
        5 => {
            if rest.len() != 4 {
                return Err(WireError::Malformed("MD5 salt must be 4 bytes".to_owned()));
            }
            let mut salt = [0u8; 4];
            salt.copy_from_slice(rest);
            Ok(AuthMessage::Md5Password(salt))
        }
        10 => {
            let mut mechanisms = Vec::new();
            let mut slice = rest;
            while !slice.is_empty() {
                if slice[0] == 0 {
                    break;
                }
                let Some(end) = slice.iter().position(|&b| b == 0) else {
                    return Err(WireError::Malformed(
                        "unterminated SASL mechanism name".to_owned(),
                    ));
                };
                let mech = std::str::from_utf8(&slice[..end])
                    .map_err(|_| WireError::Malformed("non-UTF-8 SASL mechanism".to_owned()))?
                    .to_owned();
                mechanisms.push(mech);
                slice = &slice[end + 1..];
            }
            Ok(AuthMessage::Sasl { mechanisms })
        }
        11 => Ok(AuthMessage::SaslContinue(rest.to_vec())),
        12 => Ok(AuthMessage::SaslFinal(rest.to_vec())),
        other => Ok(AuthMessage::Unsupported(other)),
    }
}

/// Encodes `AuthenticationSASL` (`R`, code 10) offering `mechanisms`.
pub fn encode_auth_sasl(mechanisms: &[&str]) -> Vec<u8> {
    let mut body = Vec::with_capacity(32);
    body.extend_from_slice(&10i32.to_be_bytes());
    for m in mechanisms {
        body.extend_from_slice(m.as_bytes());
        body.push(0);
    }
    body.push(0);
    body
}

/// Encodes `AuthenticationSASLContinue` (`R`, code 11).
pub fn encode_auth_sasl_continue(data: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(4 + data.len());
    body.extend_from_slice(&11i32.to_be_bytes());
    body.extend_from_slice(data);
    body
}

/// Encodes `AuthenticationSASLFinal` (`R`, code 12).
pub fn encode_auth_sasl_final(data: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(4 + data.len());
    body.extend_from_slice(&12i32.to_be_bytes());
    body.extend_from_slice(data);
    body
}

/// Encodes `AuthenticationOk` (`R`, code 0).
pub fn encode_auth_ok() -> [u8; 4] {
    0i32.to_be_bytes()
}

/// Encodes `SASLInitialResponse` (`p` body).
pub fn encode_sasl_initial_response(mechanism: &str, client_first: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(mechanism.len() + 5 + client_first.len());
    body.extend_from_slice(mechanism.as_bytes());
    body.push(0);
    body.extend_from_slice(&(client_first.len() as i32).to_be_bytes());
    body.extend_from_slice(client_first);
    body
}

/// Decodes a frontend `SASLInitialResponse` (`p` body).
pub fn decode_sasl_initial_response(body: &[u8]) -> Result<(String, Vec<u8>), WireError> {
    let Some(end) = body.iter().position(|&b| b == 0) else {
        return Err(WireError::Malformed(
            "unterminated SASL mechanism".to_owned(),
        ));
    };
    let mech = std::str::from_utf8(&body[..end])
        .map_err(|_| WireError::Malformed("non-UTF-8 SASL mechanism".to_owned()))?
        .to_owned();
    let rest = &body[end + 1..];
    if rest.len() < 4 {
        return Err(WireError::Malformed(
            "missing SASL initial response length".to_owned(),
        ));
    }
    let len = i32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
    if len == -1 {
        return Ok((mech, Vec::new()));
    }
    if len < 0 || (len as usize) != rest.len() - 4 {
        return Err(WireError::Malformed(
            "SASL initial response length mismatch".to_owned(),
        ));
    }
    Ok((mech, rest[4..].to_vec()))
}

/// Decodes `BackendKeyData` (`K` body) supporting variable-length keys (4..=256 bytes).
pub fn decode_backend_key_data(body: &[u8]) -> Result<(i32, Vec<u8>), WireError> {
    if body.len() < 4 + MIN_CANCEL_KEY_BYTES || body.len() > 4 + MAX_CANCEL_KEY_BYTES {
        return Err(WireError::Malformed(format!(
            "BackendKeyData length {} out of range",
            body.len()
        )));
    }
    let pid = i32::from_be_bytes([body[0], body[1], body[2], body[3]]);
    Ok((pid, body[4..].to_vec()))
}

/// Encodes `BackendKeyData` (`K` body).
pub fn encode_backend_key_data(pid: i32, secret: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(4 + secret.len());
    body.extend_from_slice(&pid.to_be_bytes());
    body.extend_from_slice(secret);
    body
}

/// Encodes `NegotiateProtocolVersion` (`v` body) downgrading a 3.2 client to 3.0.
pub fn encode_negotiate_protocol_version(minor: u32, unrecognized: &[&str]) -> Vec<u8> {
    let mut body = Vec::with_capacity(16);
    body.extend_from_slice(&minor.to_be_bytes());
    body.extend_from_slice(&(unrecognized.len() as u32).to_be_bytes());
    for opt in unrecognized {
        body.extend_from_slice(opt.as_bytes());
        body.push(0);
    }
    body
}

/// Builds a safe FATAL `ErrorResponse` (`E`) message body carrying the binding label
/// and SQLSTATE (never raw upstream pre-TLS text or secrets).
pub fn encode_error_response(
    severity: &str,
    sqlstate: &str,
    message: &str,
    hint: Option<&str>,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(severity.len() * 2 + sqlstate.len() + message.len() + 32);
    push_error_field(&mut body, b'S', severity);
    push_error_field(&mut body, b'V', severity);
    push_error_field(&mut body, b'C', sqlstate);
    push_error_field(&mut body, b'M', message);
    if let Some(h) = hint {
        push_error_field(&mut body, b'H', h);
    }
    body.push(0);
    body
}

fn push_error_field(buf: &mut Vec<u8>, tag: u8, value: &str) {
    buf.push(tag);
    for &b in value.as_bytes() {
        buf.push(if b == 0 { b' ' } else { b });
    }
    buf.push(0);
}

/// Sends a safe FATAL `ErrorResponse` (`E`) to `writer`.
pub async fn send_fatal<W: AsyncWrite + Unpin>(
    writer: &mut W,
    sqlstate: &str,
    message: &str,
    hint: Option<&str>,
) -> Result<(), WireError> {
    let body = encode_error_response("FATAL", sqlstate, message, hint);
    write_typed_message(writer, b'E', &body).await
}

/// Extracts a safe SQLSTATE from an upstream error when it belongs to a
/// preserved class (class `53`, `57P03`, `3D000`, `28P01`), else returns `default`.
pub fn preserved_sqlstate<'a>(fields: &'a ErrorFields, default: &'a str) -> &'a str {
    match fields.code.as_deref() {
        Some(code)
            if code.starts_with("53") || code == "57P03" || code == "3D000" || code == "28P01" =>
        {
            code
        }
        _ => default,
    }
}

/// Filters client startup parameters per §7:
/// - Rejects `replication` (hard stop).
/// - Validates `user` matches `binding_user`.
/// - Passes `database` through (falling back to `binding_database` when omitted).
/// - Strips relay-owned (`user`, `database`, `replication`, `_pq_.*`) and
///   driver-only URL parameters.
/// - Strips routing tokens (`endpoint=`, `reference=`) from client `options`,
///   keeping only `-c <k>=<v>` pairs and prepending the binding's `routing_options`.
/// - Forwards every other parameter (`search_path`, `statement_timeout`, `TimeZone`, etc.).
pub struct FilteredStartup {
    pub database: String,
    pub upstream_params: Vec<(String, String)>,
}

pub fn filter_startup_params(
    client_params: &[(String, String)],
    binding_user: &str,
    binding_database: &str,
    binding_routing_options: Option<&str>,
) -> Result<FilteredStartup, (String, String)> {
    let mut map: BTreeMap<&str, &str> = BTreeMap::new();
    for (k, v) in client_params {
        map.insert(k.as_str(), v.as_str());
    }

    if let Some(&repl) = map.get("replication")
        && !repl.is_empty()
        && !repl.eq_ignore_ascii_case("false")
        && !repl.eq_ignore_ascii_case("off")
        && repl != "0"
    {
        return Err((
            "0A000".to_owned(),
            "LPM Vault: PostgreSQL replication connections are refused by the credential broker"
                .to_owned(),
        ));
    }

    let client_user = map.get("user").copied().unwrap_or("");
    if client_user != binding_user {
        return Err((
            "28000".to_owned(),
            format!(
                "LPM Vault: broker session only accepts user `{binding_user}`, not `{client_user}`"
            ),
        ));
    }

    let database = map
        .get("database")
        .copied()
        .filter(|d| !d.is_empty())
        .unwrap_or(binding_database)
        .to_owned();

    let mut upstream_params = Vec::with_capacity(client_params.len() + 3);
    upstream_params.push(("user".to_owned(), binding_user.to_owned()));
    upstream_params.push(("database".to_owned(), database.clone()));

    let mut client_c_options = Vec::new();
    for (k, v) in client_params {
        let lower = k.to_ascii_lowercase();
        if matches!(lower.as_str(), "user" | "database" | "replication")
            || lower.starts_with("_pq_.")
            || lower.starts_with("oauth_")
            || DRIVER_ONLY_STARTUP_PARAMS.contains(&lower.as_str())
        {
            continue;
        }
        if lower == "options" {
            client_c_options.extend(extract_dash_c_options(v));
            continue;
        }
        upstream_params.push((k.clone(), v.clone()));
    }

    let mut combined_options = Vec::new();
    if let Some(routing) = binding_routing_options
        && !routing.trim().is_empty()
    {
        combined_options.push(routing.trim().to_owned());
    }
    combined_options.extend(client_c_options);
    if !combined_options.is_empty() {
        upstream_params.push(("options".to_owned(), combined_options.join(" ")));
    }

    Ok(FilteredStartup {
        database,
        upstream_params,
    })
}

/// Extracts only `-c <name>=<value>` and `--<name>=<value>` GUC pairs from a
/// PostgreSQL `options` string, dropping routing directives (`endpoint=`,
/// `reference=`) and arbitrary flags.
pub fn extract_dash_c_options(options: &str) -> Vec<String> {
    let tokens = split_pg_options(options);
    let mut kept = Vec::new();
    let mut idx = 0;
    while idx < tokens.len() {
        let tok = &tokens[idx];
        if tok == "-c" {
            if let Some(next) = tokens.get(idx + 1)
                && is_safe_guc_assignment(next)
            {
                kept.push(format!("-c {}", escape_pg_option_token(next)));
                idx += 2;
                continue;
            }
            idx += 1;
        } else if let Some(rest) = tok.strip_prefix("-c") {
            if is_safe_guc_assignment(rest) {
                kept.push(format!("-c {}", escape_pg_option_token(rest)));
            }
            idx += 1;
        } else if let Some(rest) = tok.strip_prefix("--") {
            if is_safe_guc_assignment(rest) {
                kept.push(format!("-c {}", escape_pg_option_token(rest)));
            }
            idx += 1;
        } else {
            // Drop routing tokens (`endpoint=...`, `reference=...`) and unknown flags.
            idx += 1;
        }
    }
    kept
}

fn is_safe_guc_assignment(pair: &str) -> bool {
    let Some((name, _val)) = pair.split_once('=') else {
        return false;
    };
    !name.is_empty()
        && !name.eq_ignore_ascii_case("endpoint")
        && !name.eq_ignore_ascii_case("reference")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.'))
}

fn split_pg_options(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(escaped) = chars.next() {
                current.push(escaped);
            }
        } else if ch.is_ascii_whitespace() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
        } else {
            current.push(ch);
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn escape_pg_option_token(token: &str) -> String {
    let mut out = String::with_capacity(token.len());
    for ch in token.chars() {
        if ch == '\\' || ch.is_ascii_whitespace() {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Transaction-mode (port 6543) SQLSTATE codes that trigger the `DIRECT_URL`
/// migration hint per §7 and Appendix D.
pub fn should_inject_tx_pooler_hint(sqlstate: &str) -> bool {
    matches!(sqlstate, "42P05" | "26000" | "55P03" | "25P02")
}

/// Rewrites an upstream `ErrorResponse` body to append a labelled hint when the
/// binding targets a transaction pooler (6543) and hits a prepared-statement or
/// lock failure. Returns `None` if no rewrite is needed.
pub fn maybe_inject_tx_pooler_hint(error_body: &[u8], binding_label: &str) -> Option<Vec<u8>> {
    let fields = ErrorFields::parse(error_body).ok()?;
    let code = fields.code.as_deref()?;
    if !should_inject_tx_pooler_hint(code) {
        return None;
    }
    let lpm_hint = format!(
        "LPM Vault ({binding_label}): this binding uses transaction pooler mode (port 6543); use DIRECT_URL for migrations."
    );
    let mut out = Vec::with_capacity(error_body.len() + lpm_hint.len() + 8);
    let mut wrote_hint = false;
    for (tag, val) in &fields.raw {
        if *tag == b'H' {
            let merged = if val.is_empty() {
                lpm_hint.clone()
            } else {
                format!("{val} {lpm_hint}")
            };
            push_error_field(&mut out, b'H', &merged);
            wrote_hint = true;
        } else {
            push_error_field(&mut out, *tag, val);
        }
    }
    if !wrote_hint {
        push_error_field(&mut out, b'H', &lpm_hint);
    }
    out.push(0);
    Some(out)
}

async fn read_exact_or_eof<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
) -> Result<(), WireError> {
    match reader.read_exact(buf).await {
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
            Err(WireError::UnexpectedEof)
        }
        Err(err) => Err(WireError::Io(err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_parameter_filter_forwards_settings_strips_driver_params_and_preserves_dash_c() {
        let client_params = vec![
            ("user".to_owned(), "app".to_owned()),
            ("database".to_owned(), "prisma_shadow_123".to_owned()),
            ("search_path".to_owned(), "myschema,public".to_owned()),
            ("statement_timeout".to_owned(), "30000".to_owned()),
            ("pgbouncer".to_owned(), "true".to_owned()),
            ("connection_limit".to_owned(), "5".to_owned()),
            ("schema".to_owned(), "public".to_owned()),
            ("sslmode".to_owned(), "disable".to_owned()),
            ("_pq_.internal".to_owned(), "1".to_owned()),
            (
                "options".to_owned(),
                "endpoint=attacker-ep -c work_mem=7MB --statement_timeout=5000 reference=evil"
                    .to_owned(),
            ),
        ];

        let filtered =
            filter_startup_params(&client_params, "app", "appdb", Some("endpoint=real-ep"))
                .expect("filter succeeds");
        assert_eq!(filtered.database, "prisma_shadow_123");
        let map: BTreeMap<&str, &str> = filtered
            .upstream_params
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(map.get("user"), Some(&"app"));
        assert_eq!(map.get("database"), Some(&"prisma_shadow_123"));
        assert_eq!(map.get("search_path"), Some(&"myschema,public"));
        assert_eq!(map.get("statement_timeout"), Some(&"30000"));
        assert!(!map.contains_key("pgbouncer"));
        assert!(!map.contains_key("connection_limit"));
        assert!(!map.contains_key("schema"));
        assert!(!map.contains_key("sslmode"));
        assert!(!map.contains_key("_pq_.internal"));
        assert_eq!(
            map.get("options"),
            Some(&"endpoint=real-ep -c work_mem=7MB -c statement_timeout=5000")
        );
    }

    #[test]
    fn startup_parameter_filter_rejects_replication_and_mismatched_user() {
        let repl = vec![
            ("user".to_owned(), "app".to_owned()),
            ("replication".to_owned(), "database".to_owned()),
        ];
        assert!(filter_startup_params(&repl, "app", "appdb", None).is_err());

        let wrong_user = vec![("user".to_owned(), "other".to_owned())];
        assert!(filter_startup_params(&wrong_user, "app", "appdb", None).is_err());
    }

    #[test]
    fn cancel_request_supports_variable_length_keys_for_protocol_30_and_32() {
        for key_len in [4usize, 12, 32, 256] {
            let secret = vec![0xab; key_len];
            let wire = encode_cancel_request(4242, &secret).expect("encode cancel");
            let decoded = decode_initial_packet_body(&wire[4..]).expect("decode cancel");
            assert_eq!(decoded, InitialPacket::CancelRequest { pid: 4242, secret });
        }
        assert!(encode_cancel_request(1, &[1, 2, 3]).is_err());
        assert!(encode_cancel_request(1, &[0u8; 257]).is_err());
    }

    #[test]
    fn tx_pooler_hint_is_injected_on_prepared_statement_and_lock_sqlstates() {
        let body =
            encode_error_response("ERROR", "42P05", "prepared statement already exists", None);
        let rewritten =
            maybe_inject_tx_pooler_hint(&body, "Supabase 6543").expect("42P05 triggers hint");
        let parsed = ErrorFields::parse(&rewritten).expect("parse rewritten");
        assert!(
            parsed
                .hint
                .as_deref()
                .is_some_and(|h| h.contains("DIRECT_URL") && h.contains("Supabase 6543"))
        );

        let unrelated = encode_error_response("ERROR", "42P01", "relation does not exist", None);
        assert!(maybe_inject_tx_pooler_hint(&unrelated, "Supabase 6543").is_none());
    }
}
