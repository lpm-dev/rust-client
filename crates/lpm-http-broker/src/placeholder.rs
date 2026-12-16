//! Format-preserving HTTP credential stand-in generator and injected-form
//! derivation for response scrubbing.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use lpm_env_companion::brokered::{
    ALLOWED_JWT_PRESERVED_CLAIMS, HttpPlaceholderKind, PlaceholderCharset,
};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use rand::RngExt;
use serde_json::{Map, Value};
use thiserror::Error;
use zeroize::Zeroizing;

/// Query-component percent-encoding set matching RFC 3986 unreserved characters
/// (`ALPHA / DIGIT / "-" / "." / "_" / "~"`).
pub const QUERY_VALUE_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

const ALPHANUMERIC_CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const BASE64URL_CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const HEX_LOWER_CHARS: &[u8] = b"0123456789abcdef";
const HEX_UPPER_CHARS: &[u8] = b"0123456789ABCDEF";

#[derive(Debug, Error)]
pub enum PlaceholderError {
    #[error("placeholder configuration is invalid: {0}")]
    InvalidConfig(String),
    #[error("real credential contains disallowed control characters (CR, LF, or NUL)")]
    UnusableSecret,
    #[error("real credential is empty")]
    EmptySecret,
}

/// Validates that a real credential is safe to inject into HTTP headers/queries/JSON.
pub fn validate_real_secret(secret: &[u8]) -> Result<(), PlaceholderError> {
    if secret.is_empty() {
        return Err(PlaceholderError::EmptySecret);
    }
    if secret.iter().any(|&b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(PlaceholderError::UnusableSecret);
    }
    Ok(())
}

/// Generates a fresh per-session format-preserving stand-in for `kind`.
///
/// Always provides at least 96 bits of entropy and never returns a value equal
/// to `real_secret`.
pub fn generate_placeholder(
    kind: &HttpPlaceholderKind,
    real_secret: &[u8],
) -> Result<String, PlaceholderError> {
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
    Err(PlaceholderError::InvalidConfig(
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
) -> Result<(), PlaceholderError> {
    let alphabet = match charset {
        PlaceholderCharset::Alphanumeric => ALPHANUMERIC_CHARS,
        PlaceholderCharset::Base64Url => BASE64URL_CHARS,
        PlaceholderCharset::HexLower => HEX_LOWER_CHARS,
        PlaceholderCharset::HexUpper => HEX_UPPER_CHARS,
        PlaceholderCharset::UuidLower => {
            return Err(PlaceholderError::InvalidConfig(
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
    rng.fill(&mut bytes);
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
    rng.fill(&mut sig_bytes);
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig_bytes);
    format!("{header_b64}.{payload_b64}.{sig_b64}")
}

/// All wire-encoded forms of a real secret that the proxy could inject and
/// therefore must scrub from upstream responses, trailers, and websocket frames.
#[derive(Clone, Default)]
pub struct InjectedForms {
    forms: Vec<Zeroizing<Vec<u8>>>,
}

impl std::fmt::Debug for InjectedForms {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InjectedForms")
            .field("count", &self.forms.len())
            .finish()
    }
}

impl InjectedForms {
    /// Derives every form of `real_secret` that the proxy can emit:
    /// raw, URL-encoded (query & full non-alphanumeric), JSON-escaped (standard
    /// and `\/`-escaped), Basic base64 of `user:real`, and Basic base64 of `real:`.
    pub fn from_secret(
        real_secret: &[u8],
        basic_usernames: &[String],
        include_basic_user: bool,
    ) -> Self {
        let mut forms = Vec::<Zeroizing<Vec<u8>>>::new();
        let mut push_unique = |bytes: Vec<u8>| {
            if !bytes.is_empty()
                && !forms
                    .iter()
                    .any(|existing| existing.as_slice() == bytes.as_slice())
            {
                forms.push(Zeroizing::new(bytes));
            }
        };
        if !real_secret.is_empty() {
            push_unique(real_secret.to_vec());
        }
        if let Ok(s) = std::str::from_utf8(real_secret) {
            let query_enc =
                Zeroizing::new(utf8_percent_encode(s, QUERY_VALUE_ENCODE_SET).to_string());
            push_unique(query_enc.as_bytes().to_vec());
            let strict_enc = Zeroizing::new(utf8_percent_encode(s, NON_ALPHANUMERIC).to_string());
            push_unique(strict_enc.as_bytes().to_vec());
            if let Ok(quoted) = serde_json::to_string(s) {
                let json_quoted = Zeroizing::new(quoted);
                if json_quoted.len() >= 2 {
                    let inner = &json_quoted[1..json_quoted.len() - 1];
                    push_unique(inner.as_bytes().to_vec());
                    if inner.contains('/') {
                        let slashed = Zeroizing::new(inner.replace('/', r"\/"));
                        push_unique(slashed.as_bytes().to_vec());
                    }
                }
            }
        }
        for user in basic_usernames {
            let mut pair = Zeroizing::new(Vec::with_capacity(user.len() + 1 + real_secret.len()));
            pair.extend_from_slice(user.as_bytes());
            pair.push(b':');
            pair.extend_from_slice(real_secret);
            let encoded = Zeroizing::new(STANDARD.encode(pair.as_slice()));
            push_unique(encoded.as_bytes().to_vec());
        }
        if include_basic_user {
            let mut pair = Zeroizing::new(Vec::with_capacity(real_secret.len() + 1));
            pair.extend_from_slice(real_secret);
            pair.push(b':');
            let encoded = Zeroizing::new(STANDARD.encode(pair.as_slice()));
            push_unique(encoded.as_bytes().to_vec());
        }
        Self { forms }
    }

    pub fn forms(&self) -> &[Zeroizing<Vec<u8>>] {
        &self.forms
    }

    pub fn push_form(&mut self, form: Vec<u8>) {
        if form.is_empty() {
            return;
        }
        if !self
            .forms
            .iter()
            .any(|existing| existing.as_slice() == form.as_slice())
        {
            self.forms.push(Zeroizing::new(form));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixed_and_random_placeholders_preserve_shape_and_entropy() {
        let prefix = format!("{}_{}_", "sk", "test");
        let kind = HttpPlaceholderKind::Prefixed {
            prefix: prefix.clone(),
            charset: PlaceholderCharset::Alphanumeric,
            length: 40,
        };
        let real = format!("{prefix}realvalue0123456789ABCDEFGH");
        let standin = generate_placeholder(&kind, real.as_bytes()).expect("standin");
        assert!(standin.starts_with(&format!("{prefix}lpm")));
        assert_eq!(standin.len(), 40);
        assert_ne!(standin, real);

        let uuid_kind = HttpPlaceholderKind::SameClassRandom {
            charset: PlaceholderCharset::UuidLower,
            length: 36,
        };
        let u = generate_placeholder(&uuid_kind, b"00000000-0000-4000-8000-000000000000")
            .expect("uuid standin");
        assert_eq!(u.len(), 36);
        assert_eq!(&u[14..15], "4");
    }

    #[test]
    fn jwt_standin_preserves_only_allowed_non_secret_claims_and_replaces_signature() {
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD.encode(
            br#"{"role":"service_role","ref":"abc123","exp":2000000000,"secret_claim":"must_drop"}"#,
        );
        let sig = URL_SAFE_NO_PAD.encode(b"original-secret-signature-bytes!");
        let real_jwt = format!("{header}.{payload}.{sig}");

        let kind = HttpPlaceholderKind::JwtStandIn {
            issuer_hint: Some("supabase".to_owned()),
            preserved_claims: vec!["role".to_owned(), "ref".to_owned(), "exp".to_owned()],
        };
        let standin = generate_placeholder(&kind, real_jwt.as_bytes()).expect("jwt standin");
        let parts: Vec<&str> = standin.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert_ne!(parts[2], sig);
        let decoded: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(decoded["role"], "service_role");
        assert_eq!(decoded["ref"], "abc123");
        assert_eq!(decoded["exp"], 2_000_000_000);
        assert_eq!(decoded["iss"], "supabase");
        assert!(decoded.get("secret_claim").is_none());
    }

    #[test]
    fn injected_forms_cover_raw_url_json_and_basic_encodings() {
        let forms = InjectedForms::from_secret(b"sec/ret+val=1", &["AC123".to_owned()], true);
        let raw_slices: Vec<&[u8]> = forms.forms().iter().map(|z| z.as_slice()).collect();
        assert!(raw_slices.contains(&&b"sec/ret+val=1"[..]));
        assert!(raw_slices.contains(&&b"sec%2Fret%2Bval%3D1"[..]));
        assert!(raw_slices.contains(&&br"sec\/ret+val=1"[..]));
        let basic_pw = STANDARD.encode(b"AC123:sec/ret+val=1");
        assert!(raw_slices.contains(&basic_pw.as_bytes()));
        let basic_user = STANDARD.encode(b"sec/ret+val=1:");
        assert!(raw_slices.contains(&basic_user.as_bytes()));
    }
}
