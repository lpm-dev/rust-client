//! Pure-Rust stand-in token and environment value generators for PostgreSQL
//! and HTTPS credential brokering.
//!
//! Kept free of `lpm-pg-broker` / `lpm-http-broker` so `LPMAgentCore` contains
//! zero C objects. Format and entropy match the Relay's verification contract:
//! - PostgreSQL session token: `lpms_<43 base64url>` (256 bits)
//! - HTTPS proxy token: 64 lowercase hex characters (256 bits)
//! - HTTPS credential placeholders: >= 96 bits of entropy, format-preserving

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use lpm_env_companion::brokered::{
    ALLOWED_JWT_PRESERVED_CLAIMS, HttpPlaceholderKind, PgUrlSyntax, PlaceholderCharset,
    PostgresqlBinding,
};
use rand::Rng as _;
use rand::RngExt as _;
use serde_json::{Map, Value};
use thiserror::Error;
use zeroize::Zeroizing;

pub const PG_SESSION_TOKEN_PREFIX: &str = "lpms_";
pub const PG_SESSION_TOKEN_RANDOM_CHARS: usize = 43;

const ALPHANUMERIC_CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const BASE64URL_CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const HEX_LOWER_CHARS: &[u8] = b"0123456789abcdef";
const HEX_UPPER_CHARS: &[u8] = b"0123456789ABCDEF";

#[derive(Debug, Error)]
pub enum StandInError {
    #[error("placeholder configuration is invalid: {0}")]
    InvalidConfig(String),
    #[error("real credential contains disallowed control characters (CR, LF, or NUL)")]
    UnusableSecret,
    #[error("real credential is empty")]
    EmptySecret,
}

/// Generates a fresh 256-bit PostgreSQL session token (`lpms_<43 base64url>`).
pub fn generate_pg_session_token() -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; 32]);
    rand::rng().fill_bytes(&mut *raw);
    let mut token = Zeroizing::new(String::with_capacity(
        PG_SESSION_TOKEN_PREFIX.len() + PG_SESSION_TOKEN_RANDOM_CHARS,
    ));
    token.push_str(PG_SESSION_TOKEN_PREFIX);
    URL_SAFE_NO_PAD.encode_string(raw.as_slice(), &mut token);
    debug_assert_eq!(
        token.len(),
        PG_SESSION_TOKEN_PREFIX.len() + PG_SESSION_TOKEN_RANDOM_CHARS
    );
    token
}

/// Generates a fresh 256-bit hex proxy bearer token (64 lowercase hex chars).
pub fn generate_http_proxy_token() -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; 32]);
    rand::rng().fill_bytes(&mut *raw);
    Zeroizing::new(hex::encode(*raw))
}

/// Generates a fresh 128-bit URL-safe opaque identifier for sessions/windows/prompts.
pub fn generate_opaque_id(prefix: &str) -> String {
    let mut raw = [0u8; 16];
    rand::rng().fill_bytes(&mut raw);
    format!("{prefix}_{}", URL_SAFE_NO_PAD.encode(raw))
}

/// Renders the local stand-in environment variables for a PostgreSQL binding
/// listening on `127.0.0.1:<port>` with `session_token`.
pub fn build_pg_standin_env(
    env_key: &str,
    binding: &PostgresqlBinding,
    port: u16,
    session_token: &str,
) -> BTreeMap<String, Zeroizing<String>> {
    let mut out = BTreeMap::new();
    match binding.url_syntax {
        PgUrlSyntax::Uri => {
            let user = percent_encode_component(&binding.user);
            let db = percent_encode_component(&binding.database);
            let encoded_params: Vec<(String, String)> = binding
                .kept_params
                .iter()
                .map(|(k, v)| (percent_encode_query(k), percent_encode_query(v)))
                .collect();
            let params_len: usize = encoded_params
                .iter()
                .map(|(k, v)| 2 + k.len() + v.len())
                .sum();
            let cap = 64 + user.len() + session_token.len() * 3 + db.len() + params_len;
            let mut url = Zeroizing::new(String::with_capacity(cap));
            let initial_cap = url.capacity();
            url.push_str("postgresql://");
            url.push_str(&user);
            url.push(':');
            push_percent_encoded_component(&mut url, session_token);
            url.push_str(&format!("@127.0.0.1:{port}/{db}?sslmode=disable"));
            for (k, v) in &encoded_params {
                url.push('&');
                url.push_str(k);
                url.push('=');
                url.push_str(v);
            }
            debug_assert_eq!(url.capacity(), initial_cap);
            out.insert(env_key.to_owned(), url);
        }
        PgUrlSyntax::Jdbc => {
            let db = percent_encode_component(&binding.database);
            let user = percent_encode_query(&binding.user);
            let encoded_params: Vec<(String, String)> = binding
                .kept_params
                .iter()
                .map(|(k, v)| (percent_encode_query(k), percent_encode_query(v)))
                .collect();
            let params_len: usize = encoded_params
                .iter()
                .map(|(k, v)| 2 + k.len() + v.len())
                .sum();
            let cap = 80 + db.len() + user.len() + session_token.len() * 3 + params_len;
            let mut url = Zeroizing::new(String::with_capacity(cap));
            let initial_cap = url.capacity();
            url.push_str(&format!(
                "jdbc:postgresql://127.0.0.1:{port}/{db}?user={user}&password="
            ));
            push_percent_encoded_component(&mut url, session_token);
            url.push_str("&sslmode=disable");
            for (k, v) in &encoded_params {
                url.push('&');
                url.push_str(k);
                url.push('=');
                url.push_str(v);
            }
            debug_assert_eq!(url.capacity(), initial_cap);
            out.insert(env_key.to_owned(), url);
        }
        PgUrlSyntax::KeywordValue => {
            let db = quote_conninfo_value(&binding.database);
            let user = quote_conninfo_value(&binding.user);
            let quoted_params: Vec<(&str, String)> = binding
                .kept_params
                .iter()
                .map(|(k, v)| (k.as_str(), quote_conninfo_value(v)))
                .collect();
            let params_len: usize = quoted_params
                .iter()
                .map(|(k, v)| 2 + k.len() + v.len())
                .sum();
            let cap = 96 + db.len() + user.len() + session_token.len() * 2 + 2 + params_len;
            let mut conninfo = Zeroizing::new(String::with_capacity(cap));
            let initial_cap = conninfo.capacity();
            conninfo.push_str(&format!(
                "host=127.0.0.1 port={port} dbname={db} user={user} password="
            ));
            push_quoted_conninfo_value(&mut conninfo, session_token);
            conninfo.push_str(" sslmode=disable");
            for (k, v) in &quoted_params {
                conninfo.push(' ');
                conninfo.push_str(k);
                conninfo.push('=');
                conninfo.push_str(v);
            }
            debug_assert_eq!(conninfo.capacity(), initial_cap);
            out.insert(env_key.to_owned(), conninfo);
        }
        PgUrlSyntax::DiscreteVars => {
            out.insert(env_key.to_owned(), Zeroizing::new(session_token.to_owned()));
            if let Some(discrete) = &binding.discrete_keys {
                if let Some(host_key) = &discrete.host_key {
                    out.insert(host_key.clone(), Zeroizing::new("127.0.0.1".to_owned()));
                }
                if let Some(port_key) = &discrete.port_key {
                    out.insert(port_key.clone(), Zeroizing::new(port.to_string()));
                }
                if let Some(user_key) = &discrete.user_key {
                    out.insert(user_key.clone(), Zeroizing::new(binding.user.clone()));
                }
                if let Some(db_key) = &discrete.database_key {
                    out.insert(db_key.clone(), Zeroizing::new(binding.database.clone()));
                }
            }
        }
    }
    out
}

/// Validates that a real HTTP credential contains no CR, LF, or NUL bytes.
pub fn validate_http_real_secret(secret: &[u8]) -> Result<(), StandInError> {
    if secret.is_empty() {
        return Err(StandInError::EmptySecret);
    }
    if secret.iter().any(|&b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(StandInError::UnusableSecret);
    }
    Ok(())
}

/// Generates a fresh per-session format-preserving stand-in for an HTTPS
/// credential binding with >= 96 bits of entropy, guaranteed distinct from
/// `real_secret`.
pub fn generate_http_placeholder(
    kind: &HttpPlaceholderKind,
    real_secret: &[u8],
) -> Result<String, StandInError> {
    validate_http_real_secret(real_secret)?;
    let mut rng = rand::rng();
    for _ in 0..8 {
        let candidate = match kind {
            HttpPlaceholderKind::Prefixed {
                prefix,
                charset,
                length,
            } => {
                let min_rand = min_random_chars(*charset);
                let min_total = prefix.len() + 3 + min_rand;
                let total = usize::from(*length).max(min_total);
                let rand_len = total - prefix.len() - 3;
                let mut out = String::with_capacity(total);
                out.push_str(prefix);
                out.push_str("lpm");
                append_random_chars(&mut out, *charset, rand_len, &mut rng)?;
                out
            }
            HttpPlaceholderKind::SameClassRandom { charset, length } => {
                if matches!(charset, PlaceholderCharset::UuidLower) {
                    generate_uuid_v4(&mut rng)
                } else {
                    let min_rand = min_random_chars(*charset);
                    let total = usize::from(*length).max(min_rand);
                    let mut out = String::with_capacity(total);
                    append_random_chars(&mut out, *charset, total, &mut rng)?;
                    out
                }
            }
            HttpPlaceholderKind::JwtStandIn {
                issuer_hint,
                preserved_claims,
            } => generate_jwt_standin(
                real_secret,
                issuer_hint.as_deref(),
                preserved_claims,
                &mut rng,
            ),
        };
        if candidate.as_bytes() != real_secret {
            return Ok(candidate);
        }
    }
    Err(StandInError::InvalidConfig(
        "failed to generate distinct placeholder".to_owned(),
    ))
}

const fn min_random_chars(charset: PlaceholderCharset) -> usize {
    match charset {
        PlaceholderCharset::Alphanumeric => 17,
        PlaceholderCharset::Base64Url => 16,
        PlaceholderCharset::HexLower | PlaceholderCharset::HexUpper => 24,
        PlaceholderCharset::UuidLower => 36,
    }
}

fn append_random_chars(
    out: &mut String,
    charset: PlaceholderCharset,
    count: usize,
    rng: &mut impl rand::Rng,
) -> Result<(), StandInError> {
    let alphabet = match charset {
        PlaceholderCharset::Alphanumeric => ALPHANUMERIC_CHARS,
        PlaceholderCharset::Base64Url => BASE64URL_CHARS,
        PlaceholderCharset::HexLower => HEX_LOWER_CHARS,
        PlaceholderCharset::HexUpper => HEX_UPPER_CHARS,
        PlaceholderCharset::UuidLower => {
            return Err(StandInError::InvalidConfig(
                "uuid-lower cannot be used with prefixed placeholder".to_owned(),
            ));
        }
    };
    for _ in 0..count {
        let idx = rng.random_range(0..alphabet.len());
        out.push(alphabet[idx] as char);
    }
    Ok(())
}

fn generate_uuid_v4(rng: &mut impl rand::Rng) -> String {
    let mut bytes = [0u8; 16];
    rng.fill_bytes(&mut bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

fn generate_jwt_standin(
    real_secret: &[u8],
    issuer_hint: Option<&str>,
    preserved_claims: &[String],
    rng: &mut impl rand::Rng,
) -> String {
    let header_b64 = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let mut claims = Map::new();
    if let Ok(real_str) = std::str::from_utf8(real_secret) {
        let mut parts = real_str.split('.');
        if let (Some(_hdr), Some(payload_b64), Some(_sig), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
            && let Ok(decoded) = URL_SAFE_NO_PAD.decode(payload_b64.as_bytes())
            && let Ok(Value::Object(real_obj)) = serde_json::from_slice::<Value>(&decoded)
        {
            for name in preserved_claims {
                if ALLOWED_JWT_PRESERVED_CLAIMS.contains(&name.as_str())
                    && let Some(val) = real_obj.get(name)
                {
                    claims.insert(name.clone(), val.clone());
                }
            }
        }
    }
    if let Some(iss) = issuer_hint
        && !claims.contains_key("iss")
    {
        claims.insert("iss".to_owned(), Value::String(iss.to_owned()));
    }
    let payload_json =
        serde_json::to_vec(&Value::Object(claims)).unwrap_or_else(|_| b"{}".to_vec());
    let payload_b64 = URL_SAFE_NO_PAD.encode(&payload_json);
    let mut sig_bytes = [0u8; 32];
    rng.fill_bytes(&mut sig_bytes);
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig_bytes);
    format!("{header_b64}.{payload_b64}.{sig_b64}")
}

fn quote_conninfo_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    push_quoted_conninfo_value(&mut out, value);
    out
}

fn push_quoted_conninfo_value(out: &mut String, value: &str) {
    if !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b':'))
    {
        out.push_str(value);
        return;
    }
    out.push('\'');
    for ch in value.chars() {
        if ch == '\'' || ch == '\\' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('\'');
}

fn push_percent_encoded_component(out: &mut String, input: &str) {
    use std::fmt::Write as _;
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
}

fn percent_encode_component(input: &str) -> String {
    percent_encode(input, |b| {
        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
    })
}

fn percent_encode_query(input: &str) -> String {
    percent_encode(input, |b| {
        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
    })
}

fn percent_encode(input: &str, unreserved: impl Fn(u8) -> bool) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if unreserved(byte) {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_256_bit_tokens_and_format_preserving_placeholders() {
        let pg_tok = generate_pg_session_token();
        assert!(pg_tok.starts_with("lpms_"));
        assert_eq!(pg_tok.len(), 5 + 43);

        let http_tok = generate_http_proxy_token();
        assert_eq!(http_tok.len(), 64);
        assert!(http_tok.bytes().all(|b| b.is_ascii_hexdigit()));

        let standin = generate_http_placeholder(
            &HttpPlaceholderKind::Prefixed {
                prefix: "tok_".to_owned(),
                charset: PlaceholderCharset::Alphanumeric,
                length: 32,
            },
            b"real-secret-value-1234567890",
        )
        .unwrap();
        assert!(standin.starts_with("tok_lpm"));
        assert_eq!(standin.len(), 32);
    }
}
