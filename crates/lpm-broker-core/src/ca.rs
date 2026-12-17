//! Pure-Rust ephemeral two-level P-256 session CA generator.
//!
//! Produces a fresh per-session root CA (whose private key is dropped and
//! zeroized immediately after signing the intermediate) and a name-constrained
//! intermediate CA (`CA:TRUE, pathlen=0`, critical `NameConstraints` permitting
//! only the session's bound DNS hostnames and excluding `0.0.0.0/0` and `::/0`).
//!
//! Uses only pure-Rust RustCrypto primitives so `LPMAgentCore` contains zero C
//! objects and stays byte-for-byte reproducible across machines.

use std::collections::BTreeSet;
use std::net::IpAddr;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use lpm_broker_protocol::RelaySessionCaMaterial;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{DerSignature, SigningKey};
use pkcs8::EncodePrivateKey as _;
use rand::Rng as _;
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use time::OffsetDateTime;
use zeroize::Zeroizing;

/// Clock-skew backdate applied to generated session CA certificates (5 minutes).
pub const SESSION_CA_BACKDATE_SECS: i64 = 300;
/// Maximum session CA validity window (12 hours).
pub const MAX_SESSION_CA_LIFETIME_SECS: u64 = 12 * 3600;
/// Minimum session CA validity window (60 seconds).
pub const MIN_SESSION_CA_LIFETIME_SECS: u64 = 60;
/// Maximum permitted DNS hosts allowed in a single session CA's NameConstraints.
pub const MAX_SESSION_CA_PERMITTED_HOSTS: usize = 2_048;

const OID_ECDSA_WITH_SHA256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_PRIME256V1: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_ORGANIZATION_NAME: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x0a];
const OID_COMMON_NAME: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x03];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x13];
const OID_KEY_USAGE: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x0f];
const OID_SUBJECT_KEY_IDENTIFIER: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x0e];
const OID_AUTHORITY_KEY_IDENTIFIER: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x23];
const OID_NAME_CONSTRAINTS: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x1e];

#[derive(Debug, Error)]
pub enum SessionCaError {
    #[error("session CA requires at least one permitted DNS host")]
    NoPermittedHosts,
    #[error("invalid DNS host for session CA NameConstraints: {0:?}")]
    InvalidHost(String),
    #[error("invalid system timestamp for session CA generation")]
    InvalidTimestamp,
    #[error("failed to encode P-256 intermediate private key: {0}")]
    KeyEncoding(String),
}

/// Canonicalizes, validates, deduplicates, and sorts permitted DNS hostnames
/// for `NameConstraints`. Rejects IP literals, wildcards, ports, control bytes,
/// and malformed DNS labels.
pub fn normalize_permitted_hosts(hosts: &[String]) -> Result<Vec<String>, SessionCaError> {
    let mut set = BTreeSet::new();
    for raw in hosts {
        let host = canonicalize_dns_host(raw)?;
        set.insert(host);
    }
    if set.is_empty() {
        return Err(SessionCaError::NoPermittedHosts);
    }
    if set.len() > MAX_SESSION_CA_PERMITTED_HOSTS {
        return Err(SessionCaError::InvalidHost(format!(
            "session CA permitted hosts ({}) exceed limit ({MAX_SESSION_CA_PERMITTED_HOSTS})",
            set.len()
        )));
    }
    Ok(set.into_iter().collect())
}

fn canonicalize_dns_host(raw: &str) -> Result<String, SessionCaError> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(SessionCaError::InvalidHost(raw.to_owned()));
    }
    let lowered = trimmed.to_ascii_lowercase();
    if lowered.parse::<IpAddr>().is_ok()
        || lowered.contains(':')
        || lowered.contains('*')
        || lowered.contains('/')
        || lowered.starts_with('.')
    {
        return Err(SessionCaError::InvalidHost(raw.to_owned()));
    }
    let labels: Vec<&str> = lowered.split('.').collect();
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(SessionCaError::InvalidHost(raw.to_owned()));
        }
    }
    // Reject all-numeric / legacy IPv4 look-alike hostnames (e.g. `2130706433`,
    // `127.1`, `0x7f.1`, `1.2.3`) by requiring the final label to include an
    // ASCII letter (RFC 1123 / WHATWG host rules).
    let last_label = labels.last().copied().unwrap_or("");
    if !last_label.bytes().any(|b| b.is_ascii_lowercase()) {
        return Err(SessionCaError::InvalidHost(raw.to_owned()));
    }
    Ok(lowered)
}

/// Generates a fresh two-level ephemeral P-256 session CA valid from
/// `now_ms - 300s` to `now_ms + clamped_lifetime`.
///
/// The root private key is zeroized and dropped immediately after signing the
/// name-constrained intermediate certificate.
pub fn generate_session_ca(
    permitted_hosts: &[String],
    lifetime_secs: u64,
    now_ms: u64,
) -> Result<RelaySessionCaMaterial, SessionCaError> {
    let normalized_hosts = normalize_permitted_hosts(permitted_hosts)?;
    let clamped_lifetime =
        lifetime_secs.clamp(MIN_SESSION_CA_LIFETIME_SECS, MAX_SESSION_CA_LIFETIME_SECS);
    let now_unix = i64::try_from(now_ms / 1_000).map_err(|_| SessionCaError::InvalidTimestamp)?;
    let not_before_unix = now_unix
        .checked_sub(SESSION_CA_BACKDATE_SECS)
        .ok_or(SessionCaError::InvalidTimestamp)?;
    let not_after_unix = now_unix
        .checked_add(i64::try_from(clamped_lifetime).unwrap_or(12 * 3600))
        .ok_or(SessionCaError::InvalidTimestamp)?;

    let not_before_der = encode_x509_time(not_before_unix)?;
    let not_after_der = encode_x509_time(not_after_unix)?;

    // 1. Ephemeral Root CA (private key dropped immediately after signing intermediate).
    let root_key = generate_p256_key();
    let root_pub_sec1 = root_key
        .verifying_key()
        .to_sec1_point(false)
        .as_bytes()
        .to_vec();
    let root_ski = compute_ski(&root_pub_sec1);
    let root_dn = encode_dn("LPM Vault", "LPM Vault Session Root CA");
    let root_serial = random_positive_serial();

    let root_extensions = encode_extensions(&[
        encode_extension(OID_BASIC_CONSTRAINTS, true, &encode_basic_constraints(1)),
        encode_extension(OID_KEY_USAGE, true, &encode_ca_key_usage()),
        encode_extension(
            OID_SUBJECT_KEY_IDENTIFIER,
            false,
            &der_octet_string(&root_ski),
        ),
    ]);

    let root_cert_der = build_and_sign_certificate(
        &root_serial,
        &root_dn,
        &root_dn,
        &not_before_der,
        &not_after_der,
        &root_pub_sec1,
        &root_extensions,
        &root_key,
    );
    let root_cert_pem = encode_cert_pem(&root_cert_der);

    // 2. Name-constrained Intermediate CA (pathlen=0, critical NameConstraints).
    let inter_key = generate_p256_key();
    let inter_pub_sec1 = inter_key
        .verifying_key()
        .to_sec1_point(false)
        .as_bytes()
        .to_vec();
    let inter_ski = compute_ski(&inter_pub_sec1);
    let inter_dn = encode_dn("LPM Vault", "LPM Vault Session Intermediate CA");
    let inter_serial = random_positive_serial();

    let inter_extensions = encode_extensions(&[
        encode_extension(OID_BASIC_CONSTRAINTS, true, &encode_basic_constraints(0)),
        encode_extension(OID_KEY_USAGE, true, &encode_ca_key_usage()),
        encode_extension(
            OID_SUBJECT_KEY_IDENTIFIER,
            false,
            &der_octet_string(&inter_ski),
        ),
        encode_extension(
            OID_AUTHORITY_KEY_IDENTIFIER,
            false,
            &encode_authority_key_identifier(&root_ski),
        ),
        encode_extension(
            OID_NAME_CONSTRAINTS,
            true,
            &encode_name_constraints(&normalized_hosts),
        ),
    ]);

    let intermediate_cert_der = build_and_sign_certificate(
        &inter_serial,
        &root_dn,
        &inter_dn,
        &not_before_der,
        &not_after_der,
        &inter_pub_sec1,
        &inter_extensions,
        &root_key,
    );

    // Discard and zeroize root key immediately.
    drop(root_key);

    let pkcs8_doc = inter_key
        .to_pkcs8_der()
        .map_err(|err| SessionCaError::KeyEncoding(err.to_string()))?;
    let intermediate_key_der = Zeroizing::new(pkcs8_doc.as_bytes().to_vec());
    drop(pkcs8_doc);
    drop(inter_key);

    let intermediate_cert_pem = encode_cert_pem(&intermediate_cert_der);

    Ok(RelaySessionCaMaterial {
        root_cert_pem,
        intermediate_cert_pem,
        intermediate_key_der,
    })
}

fn generate_p256_key() -> SigningKey {
    let mut rng = rand::rng();
    let mut scalar = Zeroizing::new([0u8; 32]);
    loop {
        rng.fill_bytes(&mut *scalar);
        if let Ok(key) = SigningKey::from_slice(&*scalar) {
            return key;
        }
    }
}

fn random_positive_serial() -> [u8; 16] {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    // Clear MSB so DER INTEGER is positive, and set bit 6 so it never has
    // leading zero bytes requiring canonical trimming.
    bytes[0] = (bytes[0] & 0x7f) | 0x40;
    bytes
}

fn compute_ski(uncompressed_pub_sec1: &[u8]) -> [u8; 20] {
    let digest = Sha256::digest(uncompressed_pub_sec1);
    let mut ski = [0u8; 20];
    ski.copy_from_slice(&digest[..20]);
    ski
}

#[allow(clippy::too_many_arguments)]
fn build_and_sign_certificate(
    serial: &[u8; 16],
    issuer_dn: &[u8],
    subject_dn: &[u8],
    not_before_der: &[u8],
    not_after_der: &[u8],
    subject_pub_sec1: &[u8],
    extensions_der: &[u8],
    signing_key: &SigningKey,
) -> Vec<u8> {
    let sig_alg = der_sequence(OID_ECDSA_WITH_SHA256);

    let mut tbs_body = Vec::with_capacity(512);
    // version [0] EXPLICIT INTEGER v3 (2)
    tbs_body.extend_from_slice(&der_explicit(0, &der_integer(&[0x02])));
    // serialNumber INTEGER
    tbs_body.extend_from_slice(&der_integer(serial));
    // signature AlgorithmIdentifier
    tbs_body.extend_from_slice(&sig_alg);
    // issuer Name
    tbs_body.extend_from_slice(issuer_dn);
    // validity Validity
    let mut validity_body = Vec::with_capacity(not_before_der.len() + not_after_der.len());
    validity_body.extend_from_slice(not_before_der);
    validity_body.extend_from_slice(not_after_der);
    tbs_body.extend_from_slice(&der_sequence(&validity_body));
    // subject Name
    tbs_body.extend_from_slice(subject_dn);
    // subjectPublicKeyInfo
    tbs_body.extend_from_slice(&encode_spki(subject_pub_sec1));
    // extensions [3] EXPLICIT SEQUENCE OF Extension
    tbs_body.extend_from_slice(&der_explicit(3, extensions_der));

    let tbs_der = der_sequence(&tbs_body);
    let signature: DerSignature = signing_key.sign(&tbs_der);

    let mut cert_body = Vec::with_capacity(tbs_der.len() + sig_alg.len() + 80);
    cert_body.extend_from_slice(&tbs_der);
    cert_body.extend_from_slice(&sig_alg);
    cert_body.extend_from_slice(&der_bit_string(0, signature.as_bytes()));
    der_sequence(&cert_body)
}

fn encode_spki(uncompressed_pub_sec1: &[u8]) -> Vec<u8> {
    let mut alg_body = Vec::with_capacity(OID_EC_PUBLIC_KEY.len() + OID_PRIME256V1.len());
    alg_body.extend_from_slice(OID_EC_PUBLIC_KEY);
    alg_body.extend_from_slice(OID_PRIME256V1);
    let alg = der_sequence(&alg_body);

    let key_bits = der_bit_string(0, uncompressed_pub_sec1);
    let mut spki_body = Vec::with_capacity(alg.len() + key_bits.len());
    spki_body.extend_from_slice(&alg);
    spki_body.extend_from_slice(&key_bits);
    der_sequence(&spki_body)
}

fn encode_dn(org: &str, cn: &str) -> Vec<u8> {
    let rdn_o = encode_rdn(OID_ORGANIZATION_NAME, org);
    let rdn_cn = encode_rdn(OID_COMMON_NAME, cn);
    let mut body = Vec::with_capacity(rdn_o.len() + rdn_cn.len());
    body.extend_from_slice(&rdn_o);
    body.extend_from_slice(&rdn_cn);
    der_sequence(&body)
}

fn encode_rdn(oid_tlv: &[u8], value: &str) -> Vec<u8> {
    let val_tlv = der_tlv(0x0c, value.as_bytes()); // UTF8String
    let mut atv_body = Vec::with_capacity(oid_tlv.len() + val_tlv.len());
    atv_body.extend_from_slice(oid_tlv);
    atv_body.extend_from_slice(&val_tlv);
    der_tlv(0x31, &der_sequence(&atv_body)) // SET OF AttributeTypeAndValue
}

fn encode_extensions(exts: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = exts.iter().map(Vec::len).sum();
    let mut body = Vec::with_capacity(total);
    for ext in exts {
        body.extend_from_slice(ext);
    }
    der_sequence(&body)
}

fn encode_extension(oid_tlv: &[u8], critical: bool, extn_value: &[u8]) -> Vec<u8> {
    let octet = der_octet_string(extn_value);
    let mut body = Vec::with_capacity(oid_tlv.len() + 3 + octet.len());
    body.extend_from_slice(oid_tlv);
    if critical {
        body.extend_from_slice(&[0x01, 0x01, 0xff]); // BOOLEAN TRUE
    }
    body.extend_from_slice(&octet);
    der_sequence(&body)
}

fn encode_basic_constraints(path_len: u8) -> Vec<u8> {
    let mut body = Vec::with_capacity(8);
    body.extend_from_slice(&[0x01, 0x01, 0xff]); // cA BOOLEAN TRUE
    body.extend_from_slice(&der_integer(&[path_len]));
    der_sequence(&body)
}

fn encode_ca_key_usage() -> Vec<u8> {
    // keyCertSign (bit 5) | cRLSign (bit 6) -> 0b0000_0110 = 0x06, 1 unused trailing bit.
    der_bit_string(1, &[0x06])
}

fn encode_authority_key_identifier(key_id: &[u8; 20]) -> Vec<u8> {
    // AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0] IMPLICIT KeyIdentifier }
    let tagged = der_tlv(0x80, key_id);
    der_sequence(&tagged)
}

fn encode_name_constraints(permitted_dns_hosts: &[String]) -> Vec<u8> {
    // permittedSubtrees [0] IMPLICIT GeneralSubtrees
    let mut permitted_body = Vec::new();
    for host in permitted_dns_hosts {
        // GeneralSubtree ::= SEQUENCE { base [2] IMPLICIT IA5String (dNSName) }
        let dns_gn = der_tlv(0x82, host.as_bytes());
        permitted_body.extend_from_slice(&der_sequence(&dns_gn));
    }
    let permitted = der_tlv(0xa0, &permitted_body);

    // excludedSubtrees [1] IMPLICIT GeneralSubtrees:
    // exclude 0.0.0.0/0 (8 zero bytes) and ::/0 (32 zero bytes).
    let mut excluded_body = Vec::new();
    let ipv4_all = der_tlv(0x87, &[0u8; 8]);
    excluded_body.extend_from_slice(&der_sequence(&ipv4_all));
    let ipv6_all = der_tlv(0x87, &[0u8; 32]);
    excluded_body.extend_from_slice(&der_sequence(&ipv6_all));
    let excluded = der_tlv(0xa1, &excluded_body);

    let mut nc_body = Vec::with_capacity(permitted.len() + excluded.len());
    nc_body.extend_from_slice(&permitted);
    nc_body.extend_from_slice(&excluded);
    der_sequence(&nc_body)
}

fn encode_x509_time(unix_secs: i64) -> Result<Vec<u8>, SessionCaError> {
    let dt = OffsetDateTime::from_unix_timestamp(unix_secs)
        .map_err(|_| SessionCaError::InvalidTimestamp)?;
    let year = dt.year();
    let month = u8::from(dt.month());
    let day = dt.day();
    let hour = dt.hour();
    let minute = dt.minute();
    let second = dt.second();

    if (1950..=2049).contains(&year) {
        let yy = year % 100;
        let s = format!("{yy:02}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
        Ok(der_tlv(0x17, s.as_bytes())) // UTCTime
    } else if (0..=9999).contains(&year) {
        let s = format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
        Ok(der_tlv(0x18, s.as_bytes())) // GeneralizedTime
    } else {
        Err(SessionCaError::InvalidTimestamp)
    }
}

fn encode_cert_pem(der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let mut pem = String::with_capacity(b64.len() + b64.len() / 64 + 64);
    pem.push_str("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            pem.push_str(line);
            pem.push('\n');
        }
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

fn der_sequence(content: &[u8]) -> Vec<u8> {
    der_tlv(0x30, content)
}

fn der_integer(positive_big_endian: &[u8]) -> Vec<u8> {
    let mut trimmed = positive_big_endian;
    while trimmed.len() > 1 && trimmed[0] == 0 {
        trimmed = &trimmed[1..];
    }
    if trimmed.first().is_some_and(|&b| b & 0x80 != 0) {
        let mut padded = Vec::with_capacity(trimmed.len() + 1);
        padded.push(0);
        padded.extend_from_slice(trimmed);
        der_tlv(0x02, &padded)
    } else {
        der_tlv(0x02, trimmed)
    }
}

fn der_octet_string(content: &[u8]) -> Vec<u8> {
    der_tlv(0x04, content)
}

fn der_bit_string(unused_bits: u8, content: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(content.len() + 1);
    body.push(unused_bits);
    body.extend_from_slice(content);
    der_tlv(0x03, &body)
}

fn der_explicit(tag_num: u8, inner_tlv: &[u8]) -> Vec<u8> {
    der_tlv(0xa0 | (tag_num & 0x1f), inner_tlv)
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = Vec::with_capacity(1 + 5 + len);
    out.push(tag);
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else if len <= 0xff_ffff {
        out.push(0x83);
        let be = (len as u32).to_be_bytes();
        out.extend_from_slice(&be[1..4]);
    } else {
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
    out.extend_from_slice(content);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{SigningKey, VerifyingKey, signature::Verifier as _};
    use pkcs8::DecodePrivateKey as _;

    #[test]
    fn generates_valid_two_level_ca_material_with_normalized_hosts_and_parseable_pkcs8_key() {
        let now_ms = 1_800_000_000_000u64;
        let hosts = vec![
            "API.Stripe.COM.".to_owned(),
            "api.openai.com".to_owned(),
            "api.stripe.com".to_owned(),
        ];
        let material = generate_session_ca(&hosts, 3600, now_ms).expect("generate session CA");
        assert!(
            material
                .root_cert_pem
                .starts_with("-----BEGIN CERTIFICATE-----\n")
        );
        assert!(
            material
                .root_cert_pem
                .ends_with("-----END CERTIFICATE-----\n")
        );
        assert!(
            material
                .intermediate_cert_pem
                .starts_with("-----BEGIN CERTIFICATE-----\n")
        );
        assert!(
            material
                .intermediate_cert_pem
                .ends_with("-----END CERTIFICATE-----\n")
        );
        assert_ne!(material.root_cert_pem, material.intermediate_cert_pem);

        // Intermediate PKCS#8 private key must decode cleanly and sign/verify.
        let key = SigningKey::from_pkcs8_der(&material.intermediate_key_der)
            .expect("decode PKCS#8 P-256 intermediate key");
        let verify_key: VerifyingKey = *key.verifying_key();
        let sig: DerSignature = key.sign(b"lpm-broker-core-ca-self-check");
        verify_key
            .verify(b"lpm-broker-core-ca-self-check", &sig)
            .expect("verify signature with decoded intermediate key");
    }

    #[test]
    fn rejects_empty_ip_wildcard_and_port_hosts_for_name_constraints() {
        let now_ms = 1_800_000_000_000u64;
        assert!(matches!(
            generate_session_ca(&[], 3600, now_ms),
            Err(SessionCaError::NoPermittedHosts)
        ));
        for bad in [
            "127.0.0.1",
            "::1",
            "2130706433",
            "127.1",
            "0x7f.1",
            "1.2.3",
            "*.stripe.com",
            "api.stripe.com:443",
            "bad host.com",
            "-leading.com",
        ] {
            assert!(
                matches!(
                    generate_session_ca(&[bad.to_owned()], 3600, now_ms),
                    Err(SessionCaError::InvalidHost(_))
                ),
                "expected InvalidHost for {bad:?}"
            );
        }
    }
}
