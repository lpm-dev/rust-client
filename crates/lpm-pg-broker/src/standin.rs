//! Stand-in PostgreSQL URL/connection-string generation (URI, keyword/value,
//! `jdbc:`, and discrete vars), hidden display form formatting, and 256-bit
//! `lpms_<43 base64url>` session token generation per §7 and H §3.6.

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use lpm_env_companion::brokered::{PgUrlSyntax, PostgresqlBinding};
use rand::Rng as _;
use zeroize::Zeroizing;

pub const PG_SESSION_TOKEN_PREFIX: &str = "lpms_";
/// 32 random bytes encoded as unpadded base64url = 43 characters.
pub const PG_SESSION_TOKEN_RANDOM_CHARS: usize = 43;

/// Generates a fresh 256-bit session token (`lpms_<43 base64url>`).
pub fn generate_session_token() -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; 32]);
    rand::rng().fill_bytes(&mut *raw);
    let encoded = URL_SAFE_NO_PAD.encode(raw.as_slice());
    debug_assert_eq!(encoded.len(), PG_SESSION_TOKEN_RANDOM_CHARS);
    let mut token = Zeroizing::new(String::with_capacity(
        PG_SESSION_TOKEN_PREFIX.len() + encoded.len(),
    ));
    token.push_str(PG_SESSION_TOKEN_PREFIX);
    token.push_str(&encoded);
    token
}

/// Rendered stand-in environment variable assignments for one PostgreSQL binding.
#[derive(Clone)]
pub struct PgStandInEnv {
    /// Primary variable value (URL / conninfo / JDBC / password for discrete-vars).
    pub primary_value: Zeroizing<String>,
    /// Additional companion variables populated only for `PgUrlSyntax::DiscreteVars`.
    pub companion_values: BTreeMap<String, String>,
}

impl std::fmt::Debug for PgStandInEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgStandInEnv")
            .field("primary_value", &"[redacted]")
            .field(
                "companion_keys",
                &self.companion_values.keys().collect::<Vec<_>>(),
            )
            .finish()
    }
}

/// Renders the local stand-in connection value(s) for `binding` listening on
/// `127.0.0.1:<port>` with `session_token` (`lpms_<43 base64url>`).
///
/// Preserves the binding's original syntax (`URI`, `KeywordValue`, `Jdbc`,
/// `DiscreteVars`), original user, database, `sslmode=disable`, and kept
/// parameters in deterministic order.
pub fn build_standin_env(
    binding: &PostgresqlBinding,
    port: u16,
    session_token: &str,
) -> PgStandInEnv {
    match binding.url_syntax {
        PgUrlSyntax::Uri => {
            let mut url = format!(
                "postgresql://{}:{}@127.0.0.1:{}/{}?sslmode=disable",
                percent_encode_component(&binding.user),
                percent_encode_component(session_token),
                port,
                percent_encode_component(&binding.database),
            );
            for (k, v) in &binding.kept_params {
                url.push('&');
                url.push_str(&percent_encode_query(k));
                url.push('=');
                url.push_str(&percent_encode_query(v));
            }
            PgStandInEnv {
                primary_value: Zeroizing::new(url),
                companion_values: BTreeMap::new(),
            }
        }
        PgUrlSyntax::Jdbc => {
            let mut url = format!(
                "jdbc:postgresql://127.0.0.1:{}/{}?user={}&password={}&sslmode=disable",
                port,
                percent_encode_component(&binding.database),
                percent_encode_query(&binding.user),
                percent_encode_query(session_token),
            );
            for (k, v) in &binding.kept_params {
                url.push('&');
                url.push_str(&percent_encode_query(k));
                url.push('=');
                url.push_str(&percent_encode_query(v));
            }
            PgStandInEnv {
                primary_value: Zeroizing::new(url),
                companion_values: BTreeMap::new(),
            }
        }
        PgUrlSyntax::KeywordValue => {
            let mut parts = vec![
                "host=127.0.0.1".to_owned(),
                format!("port={port}"),
                format!("dbname={}", quote_conninfo_value(&binding.database)),
                format!("user={}", quote_conninfo_value(&binding.user)),
                format!("password={}", quote_conninfo_value(session_token)),
                "sslmode=disable".to_owned(),
            ];
            for (k, v) in &binding.kept_params {
                parts.push(format!("{k}={}", quote_conninfo_value(v)));
            }
            PgStandInEnv {
                primary_value: Zeroizing::new(parts.join(" ")),
                companion_values: BTreeMap::new(),
            }
        }
        PgUrlSyntax::DiscreteVars => {
            let mut companion = BTreeMap::new();
            if let Some(discrete) = &binding.discrete_keys {
                if let Some(host_key) = &discrete.host_key {
                    companion.insert(host_key.clone(), "127.0.0.1".to_owned());
                }
                if let Some(port_key) = &discrete.port_key {
                    companion.insert(port_key.clone(), port.to_string());
                }
                if let Some(user_key) = &discrete.user_key {
                    companion.insert(user_key.clone(), binding.user.clone());
                }
                if let Some(db_key) = &discrete.database_key {
                    companion.insert(db_key.clone(), binding.database.clone());
                }
            }
            PgStandInEnv {
                primary_value: Zeroizing::new(session_token.to_owned()),
                companion_values: companion,
            }
        }
    }
}

/// Builds the non-secret hidden display form shown by `lpm env get` / `list`
/// (replaces credentials with `[hidden]`, keeping host, port, user, and database).
pub fn build_hidden_display_form(binding: &PostgresqlBinding) -> String {
    match binding.url_syntax {
        PgUrlSyntax::Uri => {
            let mut url = format!(
                "postgresql://{}:[hidden]@{}:{}/{}",
                percent_encode_component(&binding.user),
                format_url_host(&binding.host),
                binding.port,
                percent_encode_component(&binding.database),
            );
            if !binding.kept_params.is_empty() {
                url.push('?');
                for (idx, (k, v)) in binding.kept_params.iter().enumerate() {
                    if idx > 0 {
                        url.push('&');
                    }
                    url.push_str(&percent_encode_query(k));
                    url.push('=');
                    url.push_str(&percent_encode_query(v));
                }
            }
            url
        }
        PgUrlSyntax::Jdbc => format!(
            "jdbc:postgresql://{}:{}/{}?user={}&password=[hidden]",
            format_url_host(&binding.host),
            binding.port,
            percent_encode_component(&binding.database),
            percent_encode_query(&binding.user),
        ),
        PgUrlSyntax::KeywordValue => format!(
            "host={} port={} dbname={} user={} password=[hidden]",
            quote_conninfo_value(&binding.host),
            binding.port,
            quote_conninfo_value(&binding.database),
            quote_conninfo_value(&binding.user),
        ),
        PgUrlSyntax::DiscreteVars => format!(
            "[hidden] ({}@{}:{}/{})",
            binding.user, binding.host, binding.port, binding.database
        ),
    }
}

fn format_url_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

fn quote_conninfo_value(value: &str) -> String {
    if !value.is_empty()
        && value
            .bytes()
            .all(|b| !b.is_ascii_whitespace() && b != b'\'' && b != b'\\')
    {
        return value.to_owned();
    }
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for ch in value.chars() {
        if ch == '\'' || ch == '\\' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('\'');
    out
}

fn percent_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn percent_encode_query(input: &str) -> String {
    percent_encode_component(input)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpm_env_companion::brokered::{
        PgConnectionMode, PgCredentialMode, PgDiscreteKeys, PgProvider, PgUpstreamAuth,
        PgUpstreamTrust,
    };

    fn base_binding(syntax: PgUrlSyntax) -> PostgresqlBinding {
        let mut kept = BTreeMap::new();
        kept.insert("pgbouncer".to_owned(), "true".to_owned());
        kept.insert("schema".to_owned(), "app".to_owned());
        PostgresqlBinding {
            host: "aws-0-eu-central-1.pooler.supabase.com".to_owned(),
            port: 6543,
            database: "postgres".to_owned(),
            user: "postgres.projref".to_owned(),
            provider: PgProvider::Supabase,
            mode: PgConnectionMode::TransactionPooler,
            url_syntax: syntax,
            kept_params: kept,
            trust: PgUpstreamTrust::BundledRoots {},
            upstream_auth: PgUpstreamAuth::Scram,
            require_channel_binding: false,
            require_auth: None,
            plaintext_loopback: false,
            allow_local_vm_bridge_plaintext: false,
            unix_socket_path: None,
            server_version_major: None,
            readability: None,
            credential_mode: PgCredentialMode::Static,
            routing_options: None,
            discrete_keys: None,
        }
    }

    #[test]
    fn session_token_has_exact_prefix_and_256_bit_base64url_length() {
        let tok = generate_session_token();
        assert!(tok.starts_with("lpms_"));
        assert_eq!(tok.len(), 5 + 43);
        assert!(
            tok[5..]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
    }

    #[test]
    fn standin_builder_preserves_uri_jdbc_keyword_and_discrete_syntax() {
        let token = "lpms_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

        let uri = build_standin_env(&base_binding(PgUrlSyntax::Uri), 23552, token);
        assert_eq!(
            uri.primary_value.as_str(),
            "postgresql://postgres.projref:lpms_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa@127.0.0.1:23552/postgres?sslmode=disable&pgbouncer=true&schema=app"
        );

        let jdbc = build_standin_env(&base_binding(PgUrlSyntax::Jdbc), 23552, token);
        assert!(jdbc.primary_value.starts_with(
            "jdbc:postgresql://127.0.0.1:23552/postgres?user=postgres.projref&password=lpms_"
        ));
        assert!(jdbc.primary_value.contains("sslmode=disable"));

        let kv = build_standin_env(&base_binding(PgUrlSyntax::KeywordValue), 23552, token);
        assert!(kv.primary_value.contains("host=127.0.0.1 port=23552"));
        assert!(kv.primary_value.contains("sslmode=disable"));

        let mut disc = base_binding(PgUrlSyntax::DiscreteVars);
        disc.discrete_keys = Some(PgDiscreteKeys {
            host_key: Some("PGHOST".to_owned()),
            port_key: Some("PGPORT".to_owned()),
            user_key: Some("PGUSER".to_owned()),
            database_key: Some("PGDATABASE".to_owned()),
        });
        let disc_env = build_standin_env(&disc, 23552, token);
        assert_eq!(disc_env.primary_value.as_str(), token);
        assert_eq!(
            disc_env.companion_values.get("PGHOST").map(String::as_str),
            Some("127.0.0.1")
        );
        assert_eq!(
            disc_env.companion_values.get("PGPORT").map(String::as_str),
            Some("23552")
        );
        assert_eq!(
            disc_env.companion_values.get("PGUSER").map(String::as_str),
            Some("postgres.projref")
        );
        assert_eq!(
            disc_env
                .companion_values
                .get("PGDATABASE")
                .map(String::as_str),
            Some("postgres")
        );
    }

    #[test]
    fn hidden_display_form_never_contains_secret_and_shows_target() {
        let hidden = build_hidden_display_form(&base_binding(PgUrlSyntax::Uri));
        assert!(hidden.contains(":[hidden]@aws-0-eu-central-1.pooler.supabase.com:6543/postgres"));
    }
}
