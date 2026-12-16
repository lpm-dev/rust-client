//! Upstream verify-full TLS configuration (custom CA, Supabase Root 2021,
//! AWS RDS global bundle, bundled Mozilla roots, and first-contact SPKI pin
//! verifier), RFC 5929 `tls-server-end-point` channel-binding hash extraction,
//! and lazy ephemeral P-256 local TLS server configuration.

use std::sync::{Arc, OnceLock};

use aws_lc_rs::digest::{self, SHA256, SHA384, SHA512};
use lpm_env_companion::brokered::{PgTrustPreset, PgUpstreamTrust};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use subtle::ConstantTimeEq as _;
use thiserror::Error;
use x509_parser::prelude::{FromDer, X509Certificate};

const SUPABASE_ROOT_2021_PEM: &str = include_str!("../certs/supabase-root-2021.pem");
const AWS_RDS_GLOBAL_BUNDLE_PEM: &str = include_str!("../certs/aws-rds-global-bundle.pem");

pub const PG_ALPN: &[u8] = b"postgresql";

#[derive(Debug, Error)]
pub enum TlsConfigError {
    #[error("failed to parse CA PEM certificates: {0}")]
    InvalidCaPem(String),
    #[error("invalid SPKI pin hex digest")]
    InvalidPinHex,
    #[error("failed to build rustls config: {0}")]
    Rustls(String),
    #[error("failed to generate local ephemeral P-256 TLS certificate: {0}")]
    EphemeralCert(String),
    #[error("failed to parse peer X.509 certificate: {0}")]
    PeerCert(String),
}

/// Ensures the aws-lc-rs crypto provider is returned cleanly without relying on
/// process-global provider installation.
pub fn crypto_provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    Arc::clone(PROVIDER.get_or_init(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider())))
}

/// Parses one or more PEM `CERTIFICATE` blocks into DER certificates.
pub fn parse_pem_certificates(pem: &str) -> Result<Vec<CertificateDer<'static>>, TlsConfigError> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut certs = Vec::new();
    let mut rest = pem;
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }
        let Some(after_begin) = rest.strip_prefix(BEGIN) else {
            return Err(TlsConfigError::InvalidCaPem(
                "unexpected non-CERTIFICATE PEM block".to_owned(),
            ));
        };
        let Some(end_idx) = after_begin.find(END) else {
            return Err(TlsConfigError::InvalidCaPem(
                "missing END CERTIFICATE marker".to_owned(),
            ));
        };
        let body = &after_begin[..end_idx];
        let mut clean = Vec::with_capacity(body.len());
        for &b in body.as_bytes() {
            if !b.is_ascii_whitespace() {
                clean.push(b);
            }
        }
        let der = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &clean)
            .map_err(|e| TlsConfigError::InvalidCaPem(e.to_string()))?;
        certs.push(CertificateDer::from(der));
        rest = &after_begin[end_idx + END.len()..];
    }
    if certs.is_empty() {
        return Err(TlsConfigError::InvalidCaPem(
            "no CERTIFICATE blocks found".to_owned(),
        ));
    }
    Ok(certs)
}

fn root_store_from_pem(pem: &str) -> Result<RootCertStore, TlsConfigError> {
    let certs = parse_pem_certificates(pem)?;
    let mut store = RootCertStore::empty();
    let (added, _ignored) = store.add_parsable_certificates(certs);
    if added == 0 {
        return Err(TlsConfigError::InvalidCaPem(
            "no valid X.509 certificates could be loaded into root store".to_owned(),
        ));
    }
    Ok(store)
}

fn bundled_mozilla_roots() -> RootCertStore {
    let mut store = RootCertStore::empty();
    store.add_parsable_certificates(webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned());
    store
}

/// Builds a cached verify-full upstream `ClientConfig` matching `trust`.
///
/// An explicit setting never falls through to a wider trust store on failure.
pub fn build_upstream_tls_config(
    trust: &PgUpstreamTrust,
) -> Result<Arc<ClientConfig>, TlsConfigError> {
    let provider = crypto_provider();
    let mut config = match trust {
        PgUpstreamTrust::CustomCa { ca_pem } => {
            let roots = root_store_from_pem(ca_pem)?;
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| TlsConfigError::Rustls(e.to_string()))?
                .with_root_certificates(roots)
                .with_no_client_auth()
        }
        PgUpstreamTrust::ProviderPreset { preset } => {
            let pem = match preset {
                PgTrustPreset::SupabaseRoot2021 => SUPABASE_ROOT_2021_PEM,
                PgTrustPreset::RdsGlobalBundle => AWS_RDS_GLOBAL_BUNDLE_PEM,
            };
            let roots = root_store_from_pem(pem)?;
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| TlsConfigError::Rustls(e.to_string()))?
                .with_root_certificates(roots)
                .with_no_client_auth()
        }
        PgUpstreamTrust::BundledRoots {} => {
            let roots = bundled_mozilla_roots();
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| TlsConfigError::Rustls(e.to_string()))?
                .with_root_certificates(roots)
                .with_no_client_auth()
        }
        PgUpstreamTrust::FirstContactPin { spki_sha256, .. } => {
            let expected = decode_sha256_hex(spki_sha256)?;
            let verifier = Arc::new(SpkiPinVerifier {
                expected_spki_sha256: expected,
                provider: Arc::clone(&provider),
            });
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| TlsConfigError::Rustls(e.to_string()))?
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth()
        }
    };
    config.alpn_protocols = vec![PG_ALPN.to_vec()];
    config.enable_sni = true;
    Ok(Arc::new(config))
}

fn decode_sha256_hex(hex_str: &str) -> Result<[u8; 32], TlsConfigError> {
    let decoded = hex::decode(hex_str).map_err(|_| TlsConfigError::InvalidPinHex)?;
    decoded
        .try_into()
        .map_err(|_| TlsConfigError::InvalidPinHex)
}

/// Computes the SHA-256 digest of a DER certificate's SubjectPublicKeyInfo (SPKI).
pub fn certificate_spki_sha256(cert_der: &[u8]) -> Result<[u8; 32], TlsConfigError> {
    let (_, cert) =
        X509Certificate::from_der(cert_der).map_err(|e| TlsConfigError::PeerCert(e.to_string()))?;
    let spki_raw = cert.public_key().raw;
    let d = digest::digest(&SHA256, spki_raw);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    Ok(out)
}

/// Dedicated verifier for `PgUpstreamTrust::FirstContactPin`:
/// - Checks exact SPKI SHA-256 equality (constant time).
/// - Checks leaf certificate validity window (`notBefore <= now <= notAfter`).
/// - Accepts non-CA self-signed leaf certificates.
/// - Verifies TLS 1.2 / 1.3 handshake signatures against the pinned key.
#[derive(Debug)]
struct SpkiPinVerifier {
    expected_spki_sha256: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for SpkiPinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let (_, cert) = X509Certificate::from_der(end_entity.as_ref()).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        let now_secs = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
        let not_before = cert.validity().not_before.timestamp();
        let not_after = cert.validity().not_after.timestamp();
        if now_secs < not_before {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidYet,
            ));
        }
        if now_secs > not_after {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Expired,
            ));
        }
        let spki_hash = digest::digest(&SHA256, cert.public_key().raw);
        if spki_hash
            .as_ref()
            .ct_eq(&self.expected_spki_sha256)
            .unwrap_u8()
            != 1
        {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Computes the RFC 5929 `tls-server-end-point` channel-binding hash for `cert_der`
/// based on the certificate's signature algorithm OID:
/// - MD5 / SHA-1 / SHA-256 -> SHA-256
/// - SHA-384 -> SHA-384
/// - SHA-512 -> SHA-512
/// - Ed25519 / Ed448 -> SHA-512 (per RFC 5929 / libpq)
pub fn tls_server_end_point_hash(cert_der: &[u8]) -> Result<Vec<u8>, TlsConfigError> {
    let (_, cert) =
        X509Certificate::from_der(cert_der).map_err(|e| TlsConfigError::PeerCert(e.to_string()))?;
    let oid = cert.signature_algorithm.algorithm.to_id_string();
    let algo: &'static digest::Algorithm = match oid.as_str() {
        // sha384WithRSAEncryption, ecdsa-with-SHA384
        "1.2.840.113549.1.1.12" | "1.2.840.10045.4.3.3" => &SHA384,
        // sha512WithRSAEncryption, ecdsa-with-SHA512, id-Ed25519, id-Ed448
        "1.2.840.113549.1.1.13" | "1.2.840.10045.4.3.4" | "1.3.101.112" | "1.3.101.113" => &SHA512,
        // RSASSA-PSS: inspect hash parameter if present; default to SHA-256.
        "1.2.840.113549.1.1.10" => {
            let params_bytes = cert
                .signature_algorithm
                .parameters
                .as_ref()
                .map_or(&[][..], |a| a.data);
            // DER OID bytes for SHA-384 (2.16.840.1.101.3.4.2.2) and SHA-512 (...2.3)
            const SHA384_OID_DER: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
            const SHA512_OID_DER: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
            if params_bytes
                .windows(SHA384_OID_DER.len())
                .any(|w| w == SHA384_OID_DER)
            {
                &SHA384
            } else if params_bytes
                .windows(SHA512_OID_DER.len())
                .any(|w| w == SHA512_OID_DER)
            {
                &SHA512
            } else {
                &SHA256
            }
        }
        // MD5, SHA-1, SHA-256, or any other signature algorithm -> SHA-256 per RFC 5929.
        _ => &SHA256,
    };
    Ok(digest::digest(algo, cert_der).as_ref().to_vec())
}

/// Lazily creates an ephemeral self-signed P-256 TLS `ServerConfig` for local
/// clients that insist on `sslmode=require` or `sslnegotiation=direct`
/// (e.g., `postgres.js`, `psycopg`, `pgJDBC`, `psql`).
pub fn build_ephemeral_local_tls_config() -> Result<Arc<ServerConfig>, TlsConfigError> {
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| TlsConfigError::EphemeralCert(e.to_string()))?;
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .map_err(|e| TlsConfigError::EphemeralCert(e.to_string()))?;
    params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress(std::net::IpAddr::V4(
            std::net::Ipv4Addr::LOCALHOST,
        )));
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| TlsConfigError::EphemeralCert(e.to_string()))?;
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));

    let mut cfg = ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| TlsConfigError::Rustls(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| TlsConfigError::Rustls(e.to_string()))?;
    cfg.alpn_protocols = vec![PG_ALPN.to_vec()];
    Ok(Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_presets_and_bundled_roots_build_cleanly() {
        let supa = build_upstream_tls_config(&PgUpstreamTrust::ProviderPreset {
            preset: PgTrustPreset::SupabaseRoot2021,
        })
        .expect("Supabase Root 2021 preset");
        assert_eq!(supa.alpn_protocols, vec![PG_ALPN.to_vec()]);

        let rds = build_upstream_tls_config(&PgUpstreamTrust::ProviderPreset {
            preset: PgTrustPreset::RdsGlobalBundle,
        })
        .expect("AWS RDS Global preset");
        assert_eq!(rds.alpn_protocols, vec![PG_ALPN.to_vec()]);

        let bundled = build_upstream_tls_config(&PgUpstreamTrust::BundledRoots {})
            .expect("bundled Mozilla roots");
        assert_eq!(bundled.alpn_protocols, vec![PG_ALPN.to_vec()]);
    }

    #[test]
    fn supabase_root_2021_pem_matches_expected_sha256_fingerprint() {
        let certs = parse_pem_certificates(SUPABASE_ROOT_2021_PEM).expect("parse supabase CA");
        assert_eq!(certs.len(), 1);
        let fp = hex::encode(digest::digest(&SHA256, certs[0].as_ref()).as_ref());
        assert_eq!(
            fp,
            "807025ad50d4ed219d2c9c7d299c004f824eb00cf7f65afef607d07b72e6cafa"
        );
    }

    #[test]
    fn first_contact_spki_pin_verifier_accepts_matching_leaf_and_rejects_mismatch() {
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params = rcgen::CertificateParams::new(vec!["db.example.internal".to_owned()]).unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        let cert_der = CertificateDer::from(cert.der().to_vec());

        let spki = certificate_spki_sha256(cert_der.as_ref()).unwrap();
        let verifier = SpkiPinVerifier {
            expected_spki_sha256: spki,
            provider: crypto_provider(),
        };
        let name = ServerName::try_from("db.example.internal").unwrap();
        assert!(
            verifier
                .verify_server_cert(&cert_der, &[], &name, &[], UnixTime::now())
                .is_ok()
        );

        let wrong_verifier = SpkiPinVerifier {
            expected_spki_sha256: [0xaa; 32],
            provider: crypto_provider(),
        };
        assert!(
            wrong_verifier
                .verify_server_cert(&cert_der, &[], &name, &[], UnixTime::now())
                .is_err()
        );

        // Channel binding hash for ECDSA-P256-SHA256 is 32 bytes; for ECDSA-P384-SHA384 is 48 bytes.
        let cb256 = tls_server_end_point_hash(cert_der.as_ref()).unwrap();
        assert_eq!(cb256.len(), 32);

        let key384 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let cert384 = rcgen::CertificateParams::new(vec!["pg18.example".to_owned()])
            .unwrap()
            .self_signed(&key384)
            .unwrap();
        let cb384 = tls_server_end_point_hash(cert384.der()).unwrap();
        assert_eq!(cb384.len(), 48);
    }

    #[test]
    fn ephemeral_local_tls_config_builds_with_postgresql_alpn() {
        let cfg = build_ephemeral_local_tls_config().expect("build ephemeral local TLS");
        assert_eq!(cfg.alpn_protocols, vec![PG_ALPN.to_vec()]);
    }
}
