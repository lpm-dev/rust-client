//! Display forms and setting-shaped value classification for hidden secrets.

use crate::terminal::sanitize_terminal_inline;

/// Replacement emitted for session and proxy tokens.
pub const SESSION_TOKEN_MASK: &str = "[lpm-session]";

/// Replacement emitted for an unresolved partial match flushed on idle or EOF.
pub const GENERIC_HIDDEN_MASK: &str = "[hidden]";

const DB_SCHEMES: &[&str] = &[
    "postgres",
    "postgresql",
    "mysql",
    "mongodb",
    "mongodb+srv",
    "redis",
    "rediss",
];

const GENERIC_URL_SCHEMES: &[&str] = &[
    "http", "https", "ws", "wss", "ftp", "sftp", "amqp", "amqps", "ldap", "ldaps", "smtp", "smtps",
    "nats", "kafka", "grpc", "grpcs",
];

const APPROVED_DB_QUERY_PARAMS: &[&str] = &[
    "sslmode",
    "pgbouncer",
    "schema",
    "connection_limit",
    "application_name",
    "connect_timeout",
];

/// Longest-match-first table of known public API key prefixes kept in display
/// forms and skipped before prefix masking of the secret body.
const KNOWN_KEY_PREFIXES: &[&str] = &[
    "sk-ant-admin01-",
    "sk-ant-api03-",
    "sk-svcacct-",
    "github_pat_",
    "sb_secret_",
    "sk-admin-",
    "sk-proj-",
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "rk_test_",
    "sk-ant-",
    "whsec_",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "xoxs-",
    "xapp-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "sbp_",
    "npm_",
    "lpm_",
    "sk-",
    "SG.",
    "re_",
];

const MIN_REMAINDER_AFTER_KNOWN_PREFIX: usize = 8;

/// Returns `true` when `value` is an ordinary configuration setting that must
/// never be masked in streams or taint public values unless explicitly forced.
pub fn is_setting_shaped(value: &str) -> bool {
    is_setting_shaped_bytes(value.as_bytes())
}

/// Byte-slice variant of [`is_setting_shaped`].
pub fn is_setting_shaped_bytes(value: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(value) else {
        return false;
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.len() <= 6 && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if trimmed.len() > 11 {
        return false;
    }
    let mut lower = [0u8; 11];
    for (dst, &src) in lower.iter_mut().zip(trimmed.as_bytes()) {
        *dst = src.to_ascii_lowercase();
    }
    matches!(
        &lower[..trimmed.len()],
        b"true"
            | b"false"
            | b"null"
            | b"yes"
            | b"no"
            | b"on"
            | b"off"
            | b"development"
            | b"production"
            | b"staging"
            | b"test"
            | b"preview"
            | b"info"
            | b"debug"
            | b"warn"
            | b"error"
            | b"localhost"
            | b"127.0.0.1"
            | b"0.0.0.0"
            | b"::1"
    )
}

/// Returns the documented public prefix of `value` when `value` is a
/// single-line token with enough secret material after the prefix.
pub fn known_key_prefix(value: &str) -> Option<&'static str> {
    if value.bytes().any(|b| b.is_ascii_whitespace() || b < 0x20) {
        return None;
    }
    for &prefix in KNOWN_KEY_PREFIXES {
        if let Some(rest) = value.strip_prefix(prefix)
            && rest.len() >= MIN_REMAINDER_AFTER_KNOWN_PREFIX
        {
            return Some(prefix);
        }
    }
    None
}

/// Formats the hidden display form of a secret value for CLI output.
///
/// - Database URLs with a userinfo password keep only approved structural
///   fields and non-secret query parameters, summarizing others as `…`.
/// - Other recognized hierarchical URLs keep only scheme and host (plus
///   explicit port), followed by `/[hidden]`, dropping userinfo, path, query,
///   and fragment.
/// - Ambiguous URL authorities (multiple `@`, or `@` after `/`, `?`, `#`, or
///   `\`) and unknown schemes fail closed to `[hidden:KEY]`.
/// - Known API key shapes keep their public prefix (`sk_live_…[hidden]`).
/// - Everything else renders as `[hidden:KEY]`.
pub fn format_hidden_display(key: &str, value: &str) -> String {
    if let Some(url_display) = format_url_hidden_display(value) {
        return url_display;
    }
    if let Some(prefix) = known_key_prefix(value) {
        return format!("{prefix}…[hidden]");
    }
    format_generic_mask(key)
}

/// Formats the standard `[hidden:KEY]` placeholder for `key`.
pub fn format_generic_mask(key: &str) -> String {
    let safe_key = sanitize_terminal_inline(key);
    format!("[hidden:{safe_key}]")
}

/// Formats the inline context shown beside a level-3 brokered key.
pub fn format_brokered_context(label: &str) -> String {
    let safe_label = sanitize_terminal_inline(label);
    format!("(hidden by LPM Vault · {safe_label})")
}

fn format_url_hidden_display(value: &str) -> Option<String> {
    let scheme_end = value.find("://")?;
    if value.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let raw_scheme = &value[..scheme_end];
    let is_db = DB_SCHEMES
        .iter()
        .any(|candidate| raw_scheme.eq_ignore_ascii_case(candidate));
    let is_known_generic = GENERIC_URL_SCHEMES
        .iter()
        .any(|candidate| raw_scheme.eq_ignore_ascii_case(candidate));
    if !is_db && !is_known_generic {
        return None;
    }

    let after_scheme = &value[scheme_end + 3..];
    // Fail closed whenever authority boundaries are ambiguous (unencoded `@`,
    // `/`, `?`, `#`, or `\` inside a password).
    let auth_end = after_scheme
        .find(['/', '?', '#', '\\'])
        .unwrap_or(after_scheme.len());
    if after_scheme[auth_end..].contains('@') {
        return None;
    }
    let raw_authority = &after_scheme[..auth_end];
    if raw_authority.bytes().filter(|&b| b == b'@').count() > 1 {
        return None;
    }

    let parsed = url::Url::parse(value).ok()?;
    let host = parsed.host_str()?;
    let scheme = parsed.scheme();

    if is_db && parsed.password().is_some() {
        let mut out = String::with_capacity(value.len().min(128));
        out.push_str(scheme);
        out.push_str("://");
        let user = parsed.username();
        if !user.is_empty() {
            if username_looks_like_secret(user) {
                out.push_str("[hidden]");
            } else {
                out.push_str(user);
            }
        }
        out.push_str(":[hidden]@");
        out.push_str(host);
        if let Some(port) = parsed.port() {
            out.push(':');
            out.push_str(&port.to_string());
        }
        let path = parsed.path();
        if !path.is_empty() && path != "/" {
            let seg = &path[1..];
            if is_safe_db_name_segment(seg) {
                out.push_str(path);
            } else {
                out.push_str("/[hidden]");
            }
        }
        if let Some(query) = parsed.query() {
            let mut kept_any = false;
            let mut omitted_any = false;
            for pair in query.split('&') {
                if pair.is_empty() {
                    continue;
                }
                let (param_name, param_val) = match pair.split_once('=') {
                    Some((k, v)) => (k, Some(v)),
                    None => (pair, None),
                };
                let is_approved = APPROVED_DB_QUERY_PARAMS
                    .iter()
                    .any(|allowed| param_name.eq_ignore_ascii_case(allowed));
                let val_safe = param_val.is_none_or(|v| {
                    known_key_prefix(v).is_none() && !v.bytes().any(|b| b < 0x20 || b == 0x7f)
                });
                if is_approved && val_safe {
                    out.push(if kept_any { '&' } else { '?' });
                    out.push_str(pair);
                    kept_any = true;
                } else {
                    omitted_any = true;
                }
            }
            if omitted_any {
                out.push(if kept_any { '&' } else { '?' });
                out.push('…');
            }
        }
        return Some(out);
    }

    let mut out = String::with_capacity(scheme.len() + host.len() + 24);
    out.push_str(scheme);
    out.push_str("://");
    out.push_str(host);
    if let Some(port) = parsed.port() {
        out.push(':');
        out.push_str(&port.to_string());
    }
    out.push_str("/[hidden]");
    Some(out)
}

fn is_safe_db_name_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg.len() <= 64
        && !seg.contains('/')
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        && known_key_prefix(seg).is_none()
        && !username_looks_like_secret(seg)
}

pub(crate) fn username_looks_like_secret(user: &str) -> bool {
    if known_key_prefix(user).is_some() {
        return true;
    }
    // High-entropy token-like usernames (e.g. API keys or 24+ char hex tokens
    // placed in the user slot) are hidden rather than echoed.
    if user.len() >= 16 && !user.contains('.') && !user.contains('@') {
        let has_upper = user.bytes().any(|b| b.is_ascii_uppercase());
        let has_lower = user.bytes().any(|b| b.is_ascii_lowercase());
        let has_digit = user.bytes().any(|b| b.is_ascii_digit());
        if has_upper && has_lower && has_digit {
            return true;
        }
        if user.len() >= 24
            && has_digit
            && (has_lower || has_upper)
            && user.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return true;
        }
    }
    false
}
