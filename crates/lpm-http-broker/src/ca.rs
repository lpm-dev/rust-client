//! Two-level ephemeral P-256 session CA (root + name-constrained intermediate)
//! and upstream TLS client configuration builders.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use lpm_env_companion::brokered::HttpUpstreamTrust;
use parking_lot::RwLock;
use rcgen::{
    BasicConstraints, CertificateParams, CidrSubnet, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    NameConstraints, PKCS_ECDSA_P256_SHA256, SanType,
};
use rustls::RootCertStore;
use rustls::client::ClientConfig;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello as RustlsClientHello, ResolvesServerCert, ServerConfig};
use rustls::sign::CertifiedKey;
use thiserror::Error;
use time::OffsetDateTime;
use x509_parser::prelude::FromDer as _;
use zeroize::Zeroizing;

/// Clock skew backdate applied to generated session certificates.
const CERT_BACKDATE_SECS: i64 = 300;
/// Maximum number of cached leaf certificates / server configs per session CA.
const MAX_CACHED_LEAVES: usize = 256;

fn shared_crypto_provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    Arc::clone(PROVIDER.get_or_init(|| Arc::new(aws_lc_rs::default_provider())))
}

fn cached_bundled_roots_config(allow_h2: bool) -> Result<Arc<ClientConfig>, CaError> {
    static BUNDLED_H2: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    static BUNDLED_H1: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    let slot = if allow_h2 { &BUNDLED_H2 } else { &BUNDLED_H1 };
    if let Some(existing) = slot.get() {
        return Ok(Arc::clone(existing));
    }
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned());
    let alpn: &[&[u8]] = if allow_h2 {
        &[b"h2", b"http/1.1"]
    } else {
        &[b"http/1.1"]
    };
    let mut config = ClientConfig::builder_with_provider(shared_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| CaError::TlsConfig(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    let arc = Arc::new(config);
    let _ = slot.set(Arc::clone(&arc));
    Ok(arc)
}

#[derive(Debug, Error)]
pub enum CaError {
    #[error("session CA requires at least one bound host")]
    NoPermittedHosts,
    #[error("invalid DNS host for certificate constraint or SAN: {0:?}")]
    InvalidHost(String),
    #[error("failed to generate or sign session certificate: {0}")]
    CertGeneration(String),
    #[error("failed to configure TLS: {0}")]
    TlsConfig(String),
    #[error("upstream trust store contains no usable root certificates: {0}")]
    EmptyTrustStore(String),
}

/// Portable session CA material passed from the Agent to the Relay in a session grant.
///
/// The ephemeral root CA private key is discarded immediately after signing the
/// name-constrained intermediate CA and is never stored here.
#[derive(Clone)]
pub struct SessionCaMaterial {
    pub root_cert_pem: String,
    pub intermediate_cert_der: Vec<u8>,
    pub intermediate_key_der: Zeroizing<Vec<u8>>,
    pub permitted_hosts: Vec<String>,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
}

impl std::fmt::Debug for SessionCaMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionCaMaterial")
            .field("permitted_hosts", &self.permitted_hosts)
            .field("not_before_unix", &self.not_before_unix)
            .field("not_after_unix", &self.not_after_unix)
            .field("intermediate_cert_len", &self.intermediate_cert_der.len())
            .field("intermediate_key_der", &"[REDACTED]")
            .finish()
    }
}

/// Per-session two-level P-256 certificate authority.
///
/// Root (key discarded) -> Intermediate (critical NameConstraints permitting
/// exact bound hosts + mandatory IP exclusion `0.0.0.0/0` & `::/0`) -> lazy
/// per-host leaf certs (SAN + AKI, no CN), served as `[leaf, intermediate]`.
pub struct SessionCa {
    material: SessionCaMaterial,
    intermediate_cert_der: CertificateDer<'static>,
    intermediate_issuer: Issuer<'static, KeyPair>,
    leaf_cache: RwLock<HashMap<String, Arc<CertifiedKey>>>,
    server_config_cache: RwLock<HashMap<(String, bool), Arc<ServerConfig>>>,
}

impl SessionCa {
    /// Generates a fresh two-level ephemeral P-256 CA chain valid for `lifetime`.
    pub fn generate(permitted_hosts: &[String], lifetime: Duration) -> Result<Self, CaError> {
        let normalized_hosts = normalize_permitted_hosts(permitted_hosts)?;
        if normalized_hosts.is_empty() {
            return Err(CaError::NoPermittedHosts);
        }

        let now = OffsetDateTime::now_utc();
        let not_before = now - time::Duration::seconds(CERT_BACKDATE_SECS);
        let lifetime_secs = i64::try_from(lifetime.as_secs().max(60)).unwrap_or(12 * 3600);
        let not_after = now + time::Duration::seconds(lifetime_secs);

        // 1. Ephemeral Root CA (key is dropped immediately after signing intermediate).
        let root_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| CaError::CertGeneration(e.to_string()))?;
        let mut root_params = CertificateParams::default();
        root_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
        root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        root_params.use_authority_key_identifier_extension = true;
        root_params.not_before = not_before;
        root_params.not_after = not_after;
        let mut root_dn = DistinguishedName::new();
        root_dn.push(DnType::CommonName, "LPM Vault Session Root CA");
        root_dn.push(DnType::OrganizationName, "LPM Vault");
        root_params.distinguished_name = root_dn;

        let root_cert = root_params
            .self_signed(&root_key)
            .map_err(|e| CaError::CertGeneration(e.to_string()))?;
        let root_cert_pem = root_cert.pem();
        let root_issuer = Issuer::from_params(&root_params, root_key);

        // 2. Name-Constrained Intermediate Session CA (pathlen = 0).
        let inter_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| CaError::CertGeneration(e.to_string()))?;
        let inter_key_der = Zeroizing::new(inter_key.serialize_der());

        let mut inter_params = CertificateParams::default();
        inter_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        inter_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        inter_params.use_authority_key_identifier_extension = true;
        inter_params.not_before = not_before;
        inter_params.not_after = not_after;
        let mut inter_dn = DistinguishedName::new();
        inter_dn.push(DnType::CommonName, "LPM Vault Session Intermediate CA");
        inter_dn.push(DnType::OrganizationName, "LPM Vault");
        inter_params.distinguished_name = inter_dn;

        let permitted_subtrees = normalized_hosts
            .iter()
            .map(|h| GeneralSubtree::DnsName(h.clone()))
            .collect();
        // Mandatory IP exclusion prevents OpenSSL 1.1/3 from accepting IP SAN leaves.
        let excluded_subtrees = vec![
            GeneralSubtree::IpAddress(CidrSubnet::V4([0; 4], [0; 4])),
            GeneralSubtree::IpAddress(CidrSubnet::V6([0; 16], [0; 16])),
        ];
        inter_params.name_constraints = Some(NameConstraints {
            permitted_subtrees,
            excluded_subtrees,
        });

        let inter_cert = inter_params
            .signed_by(&inter_key, &root_issuer)
            .map_err(|e| CaError::CertGeneration(e.to_string()))?;
        // Root key is dropped right here.
        drop(root_issuer);

        let intermediate_cert_der_vec = inter_cert.der().to_vec();
        let intermediate_cert_der = CertificateDer::from(intermediate_cert_der_vec.clone());
        let intermediate_issuer = Issuer::new(inter_params, inter_key);

        let material = SessionCaMaterial {
            root_cert_pem,
            intermediate_cert_der: intermediate_cert_der_vec,
            intermediate_key_der: inter_key_der,
            permitted_hosts: normalized_hosts,
            not_before_unix: not_before.unix_timestamp(),
            not_after_unix: not_after.unix_timestamp(),
        };

        Ok(Self {
            material,
            intermediate_cert_der,
            intermediate_issuer,
            leaf_cache: RwLock::new(HashMap::new()),
            server_config_cache: RwLock::new(HashMap::new()),
        })
    }

    /// Reconstructs a `SessionCa` from previously exported `SessionCaMaterial`
    /// (for example when a Relay restarts and receives the Agent's session grant).
    ///
    /// Verifies that the intermediate certificate is not expired, carries
    /// `CA:TRUE, pathlen:0`, and carries a critical `NameConstraints` extension
    /// excluding `0.0.0.0/0` and `::/0` with permitted DNS subtrees covering
    /// `material.permitted_hosts`.
    pub fn from_material(mut material: SessionCaMaterial) -> Result<Self, CaError> {
        let normalized_hosts = normalize_permitted_hosts(&material.permitted_hosts)?;
        if normalized_hosts.is_empty() {
            return Err(CaError::NoPermittedHosts);
        }

        let now_unix = OffsetDateTime::now_utc().unix_timestamp();
        if material.not_after_unix <= now_unix
            || material.not_before_unix >= material.not_after_unix
        {
            return Err(CaError::CertGeneration(
                "session CA material is expired or has invalid validity bounds".to_owned(),
            ));
        }

        let (_, inter_x509) =
            x509_parser::prelude::X509Certificate::from_der(&material.intermediate_cert_der)
                .map_err(|e| {
                    CaError::CertGeneration(format!(
                        "invalid intermediate certificate DER in session grant: {e}"
                    ))
                })?;

        let cert_not_before = inter_x509.validity().not_before.timestamp();
        let cert_not_after = inter_x509.validity().not_after.timestamp();
        if cert_not_after <= now_unix || cert_not_before >= cert_not_after {
            return Err(CaError::CertGeneration(
                "intermediate certificate in session grant is expired".to_owned(),
            ));
        }
        material.not_before_unix = material.not_before_unix.max(cert_not_before);
        material.not_after_unix = material.not_after_unix.min(cert_not_after);

        let bc = inter_x509
            .basic_constraints()
            .map_err(|e| CaError::CertGeneration(format!("invalid BasicConstraints: {e}")))?
            .ok_or_else(|| {
                CaError::CertGeneration(
                    "intermediate certificate missing BasicConstraints".to_owned(),
                )
            })?;
        if !bc.value.ca || bc.value.path_len_constraint != Some(0) {
            return Err(CaError::CertGeneration(
                "intermediate certificate must have CA:TRUE and pathlen=0".to_owned(),
            ));
        }

        let nc_ext = inter_x509
            .extensions()
            .iter()
            .find(|ext| {
                matches!(
                    ext.parsed_extension(),
                    x509_parser::extensions::ParsedExtension::NameConstraints(_)
                )
            })
            .ok_or_else(|| {
                CaError::CertGeneration(
                    "intermediate certificate missing NameConstraints extension".to_owned(),
                )
            })?;
        if !nc_ext.critical {
            return Err(CaError::CertGeneration(
                "intermediate certificate NameConstraints must be marked critical".to_owned(),
            ));
        }
        let x509_parser::extensions::ParsedExtension::NameConstraints(nc) =
            nc_ext.parsed_extension()
        else {
            unreachable!()
        };

        let excluded = nc.excluded_subtrees.as_ref().ok_or_else(|| {
            CaError::CertGeneration(
                "intermediate certificate NameConstraints missing IP exclusions".to_owned(),
            )
        })?;
        let mut saw_v4 = false;
        let mut saw_v6 = false;
        for subtree in excluded {
            if let x509_parser::extensions::GeneralName::IPAddress(bytes) = &subtree.base {
                if *bytes == [0u8; 8] {
                    saw_v4 = true;
                } else if *bytes == [0u8; 32] {
                    saw_v6 = true;
                }
            }
        }
        if !saw_v4 || !saw_v6 {
            return Err(CaError::CertGeneration(
                "intermediate certificate NameConstraints must exclude 0.0.0.0/0 and ::/0"
                    .to_owned(),
            ));
        }

        let permitted = nc.permitted_subtrees.as_ref().ok_or_else(|| {
            CaError::CertGeneration(
                "intermediate certificate NameConstraints missing permitted DNS subtrees"
                    .to_owned(),
            )
        })?;
        let mut cert_dns = Vec::new();
        for subtree in permitted {
            let x509_parser::extensions::GeneralName::DNSName(dns) = &subtree.base else {
                return Err(CaError::CertGeneration(
                    "intermediate certificate NameConstraints contains non-DNS permitted subtree"
                        .to_owned(),
                ));
            };
            cert_dns.push(canonicalize_dns_host(dns)?);
        }
        if cert_dns.is_empty() {
            return Err(CaError::NoPermittedHosts);
        }
        let normalized_cert_dns = normalize_permitted_hosts(&cert_dns)?;
        if normalized_cert_dns != normalized_hosts {
            return Err(CaError::InvalidHost(
                "intermediate certificate NameConstraints must exactly match material.permitted_hosts"
                    .to_owned(),
            ));
        }
        material.permitted_hosts = normalized_cert_dns;

        let pkcs8 = PrivatePkcs8KeyDer::from(material.intermediate_key_der.as_slice());
        let inter_key = KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8, &PKCS_ECDSA_P256_SHA256)
            .map_err(|e| CaError::CertGeneration(e.to_string()))?;
        if inter_key.public_key_raw() != inter_x509.public_key().subject_public_key.as_ref() {
            return Err(CaError::CertGeneration(
                "intermediate private key does not match intermediate certificate public key"
                    .to_owned(),
            ));
        }
        let intermediate_cert_der = CertificateDer::from(material.intermediate_cert_der.clone());
        let intermediate_issuer = Issuer::from_ca_cert_der(&intermediate_cert_der, inter_key)
            .map_err(|e| CaError::CertGeneration(e.to_string()))?;
        Ok(Self {
            material,
            intermediate_cert_der,
            intermediate_issuer,
            leaf_cache: RwLock::new(HashMap::new()),
            server_config_cache: RwLock::new(HashMap::new()),
        })
    }

    /// Returns true if this CA's permitted host set covers every host in `required_hosts`.
    pub fn covers_hosts(&self, required_hosts: &[String]) -> bool {
        let Ok(required) = normalize_permitted_hosts(required_hosts) else {
            return false;
        };
        required.iter().all(|req| {
            self.material
                .permitted_hosts
                .iter()
                .any(|p| p == req || req.ends_with(&format!(".{p}")))
        })
    }

    /// Root CA certificate in PEM format for installation into the child's CA bundle.
    pub fn root_cert_pem(&self) -> &str {
        &self.material.root_cert_pem
    }

    /// DER-encoded name-constrained intermediate CA certificate.
    pub fn intermediate_cert_der(&self) -> &[u8] {
        self.intermediate_cert_der.as_ref()
    }

    /// Exportable grant material (contains root cert PEM + intermediate cert/key; never root key).
    pub fn material(&self) -> &SessionCaMaterial {
        &self.material
    }

    /// Mints or returns a cached leaf certificate chain `[leaf, intermediate]` for `host`.
    ///
    /// Leaf certs carry a DNS SAN and an Authority Key Identifier and have no CN.
    pub fn leaf_for_host(&self, host: &str) -> Result<Arc<CertifiedKey>, CaError> {
        let canonical = canonicalize_dns_host(host)?;
        if let Some(existing) = self.leaf_cache.read().get(&canonical) {
            return Ok(Arc::clone(existing));
        }

        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| CaError::CertGeneration(e.to_string()))?;
        let leaf_key_der = Zeroizing::new(leaf_key.serialize_der());

        let mut params = CertificateParams::default();
        params.is_ca = IsCa::NoCa;
        // Leaf certificates carry SAN and AKI only, with no CN.
        params.distinguished_name = DistinguishedName::new();
        params.subject_alt_names = vec![SanType::DnsName(
            canonical
                .clone()
                .try_into()
                .map_err(|_| CaError::InvalidHost(canonical.clone()))?,
        )];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        params.not_before = OffsetDateTime::from_unix_timestamp(self.material.not_before_unix)
            .map_err(|e| CaError::CertGeneration(e.to_string()))?;
        params.not_after = OffsetDateTime::from_unix_timestamp(self.material.not_after_unix)
            .map_err(|e| CaError::CertGeneration(e.to_string()))?;

        let leaf_cert = params
            .signed_by(&leaf_key, &self.intermediate_issuer)
            .map_err(|e| CaError::CertGeneration(e.to_string()))?;

        let pkcs8_der = PrivatePkcs8KeyDer::from(leaf_key_der.as_slice());
        let signing_key = aws_lc_rs::sign::any_supported_type(&PrivateKeyDer::Pkcs8(pkcs8_der))
            .map_err(|e| CaError::TlsConfig(e.to_string()))?;

        let certified = Arc::new(CertifiedKey::new(
            vec![
                CertificateDer::from(leaf_cert.der().to_vec()),
                self.intermediate_cert_der.clone(),
            ],
            signing_key,
        ));

        let mut cache = self.leaf_cache.write();
        if let Some(existing) = cache.get(&canonical) {
            return Ok(Arc::clone(existing));
        }
        if cache.len() >= MAX_CACHED_LEAVES {
            cache.clear();
        }
        cache.insert(canonical, Arc::clone(&certified));
        Ok(certified)
    }

    /// Returns an already-cached `rustls::ServerConfig` for `(connect_host, allow_h2)`
    /// without minting a leaf certificate on the caller's thread.
    pub fn cached_server_config_for_host(
        &self,
        connect_host: &str,
        allow_h2: bool,
    ) -> Result<Option<Arc<ServerConfig>>, CaError> {
        let expected_host = canonicalize_dns_host(connect_host)?;
        let cache_key = (expected_host, allow_h2);
        Ok(self
            .server_config_cache
            .read()
            .get(&cache_key)
            .map(Arc::clone))
    }

    /// Builds or returns a cached `rustls::ServerConfig` that serves `[leaf, intermediate]`
    /// ONLY when the TLS client's SNI matches `connect_host` exactly (case-insensitive,
    /// trailing dot stripped). Missing or mismatched SNI aborts the TLS handshake.
    pub fn server_config_for_host(
        &self,
        connect_host: &str,
        allow_h2: bool,
    ) -> Result<Arc<ServerConfig>, CaError> {
        let expected_host = canonicalize_dns_host(connect_host)?;
        let cache_key = (expected_host.clone(), allow_h2);
        if let Some(existing) = self.server_config_cache.read().get(&cache_key) {
            return Ok(Arc::clone(existing));
        }

        let cert_key = self.leaf_for_host(&expected_host)?;
        let resolver = Arc::new(ExactSniCertResolver {
            expected_host,
            cert_key,
        });
        let mut config = ServerConfig::builder_with_provider(shared_crypto_provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| CaError::TlsConfig(e.to_string()))?
            .with_no_client_auth()
            .with_cert_resolver(resolver);
        config.alpn_protocols = if allow_h2 {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        } else {
            vec![b"http/1.1".to_vec()]
        };
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        let arc = Arc::new(config);

        let mut cache = self.server_config_cache.write();
        if let Some(existing) = cache.get(&cache_key) {
            return Ok(Arc::clone(existing));
        }
        if cache.len() >= MAX_CACHED_LEAVES {
            cache.clear();
        }
        cache.insert(cache_key, Arc::clone(&arc));
        Ok(arc)
    }
}

#[derive(Debug)]
struct ExactSniCertResolver {
    expected_host: String,
    cert_key: Arc<CertifiedKey>,
}

impl ResolvesServerCert for ExactSniCertResolver {
    fn resolve(&self, client_hello: RustlsClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = client_hello.server_name()?;
        let normalized = sni.trim_end_matches('.');
        if normalized.eq_ignore_ascii_case(&self.expected_host) {
            Some(Arc::clone(&self.cert_key))
        } else {
            None
        }
    }
}

/// Builds an upstream `rustls::ClientConfig` from the binding's trust setting.
/// Reuses process-wide cached configs for `BundledRoots`.
pub fn build_upstream_client_config(
    trust: &HttpUpstreamTrust,
    alpn_protocols: &[&[u8]],
) -> Result<Arc<ClientConfig>, CaError> {
    if matches!(trust, HttpUpstreamTrust::BundledRoots {}) {
        if alpn_protocols == [b"h2".as_slice(), b"http/1.1".as_slice()] {
            return cached_bundled_roots_config(true);
        }
        if alpn_protocols == [b"http/1.1".as_slice()] {
            return cached_bundled_roots_config(false);
        }
    }

    let roots = load_trust_roots(trust)?;
    let mut config = ClientConfig::builder_with_provider(shared_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| CaError::TlsConfig(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn_protocols.iter().map(|p| p.to_vec()).collect();
    Ok(Arc::new(config))
}

/// Builds both H2+H1 and H1-only upstream TLS configs sharing a single parsed
/// `RootCertStore` (avoids redundant OS trust store loads or PEM parsing).
pub fn build_upstream_client_config_pair(
    trust: &HttpUpstreamTrust,
) -> Result<(Arc<ClientConfig>, Arc<ClientConfig>), CaError> {
    if matches!(trust, HttpUpstreamTrust::BundledRoots {}) {
        return Ok((
            cached_bundled_roots_config(true)?,
            cached_bundled_roots_config(false)?,
        ));
    }
    let shared_roots = Arc::new(load_trust_roots(trust)?);
    let provider = shared_crypto_provider();
    let mut h2 = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| CaError::TlsConfig(e.to_string()))?
        .with_root_certificates(Arc::clone(&shared_roots))
        .with_no_client_auth();
    h2.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let mut h1 = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| CaError::TlsConfig(e.to_string()))?
        .with_root_certificates(shared_roots)
        .with_no_client_auth();
    h1.alpn_protocols = vec![b"http/1.1".to_vec()];

    Ok((Arc::new(h2), Arc::new(h1)))
}

fn load_trust_roots(trust: &HttpUpstreamTrust) -> Result<RootCertStore, CaError> {
    let mut roots = RootCertStore::empty();
    match trust {
        HttpUpstreamTrust::BundledRoots {} => {
            roots.add_parsable_certificates(
                webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned(),
            );
        }
        HttpUpstreamTrust::SystemTrustedCerts {} => {
            let loaded = rustls_native_certs::load_native_certs();
            let mut added = 0usize;
            for cert in loaded.certs {
                if roots.add(cert).is_ok() {
                    added += 1;
                }
            }
            if added == 0 {
                let err_detail = loaded
                    .errors
                    .first()
                    .map_or_else(|| "no native roots found".to_owned(), ToString::to_string);
                return Err(CaError::EmptyTrustStore(err_detail));
            }
        }
        HttpUpstreamTrust::CustomCa { ca_pem } => {
            let ders = parse_pem_certificates(ca_pem)?;
            if ders.is_empty() {
                return Err(CaError::EmptyTrustStore(
                    "custom CA PEM contained no certificates".to_owned(),
                ));
            }
            let (added, _) = roots.add_parsable_certificates(ders);
            if added == 0 {
                return Err(CaError::EmptyTrustStore(
                    "custom CA PEM contained no parsable X.509 certificates".to_owned(),
                ));
            }
        }
    }
    Ok(roots)
}

/// Parses one or more `-----BEGIN CERTIFICATE-----` PEM blocks into DER certificates.
pub fn parse_pem_certificates(pem: &str) -> Result<Vec<CertificateDer<'static>>, CaError> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut rest = pem;
    let mut out = Vec::new();
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }
        let Some(after_begin) = rest.strip_prefix(BEGIN) else {
            return Err(CaError::TlsConfig(
                "PEM contains unexpected non-CERTIFICATE block".to_owned(),
            ));
        };
        let Some(end_idx) = after_begin.find(END) else {
            return Err(CaError::TlsConfig(
                "PEM certificate block missing closing marker".to_owned(),
            ));
        };
        let body: String = after_begin[..end_idx]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let der = STANDARD
            .decode(body.as_bytes())
            .map_err(|e| CaError::TlsConfig(format!("invalid PEM base64: {e}")))?;
        out.push(CertificateDer::from(der));
        rest = &after_begin[end_idx + END.len()..];
    }
    Ok(out)
}

fn normalize_permitted_hosts(hosts: &[String]) -> Result<Vec<String>, CaError> {
    let mut set = BTreeSet::new();
    for raw in hosts {
        let stripped = raw.strip_prefix("*.").unwrap_or(raw.as_str());
        let canonical = canonicalize_dns_host(stripped)?;
        set.insert(canonical);
    }
    Ok(set.into_iter().collect())
}

fn canonicalize_dns_host(host: &str) -> Result<String, CaError> {
    let trimmed = host.trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed.len() > 253
        || trimmed.parse::<std::net::IpAddr>().is_ok()
        || !trimmed.contains('.')
        || trimmed.starts_with('.')
        || trimmed.contains("..")
    {
        return Err(CaError::InvalidHost(host.to_owned()));
    }
    for label in trimmed.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(CaError::InvalidHost(host.to_owned()));
        }
    }
    Ok(trimmed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_parser::extensions::{GeneralName, ParsedExtension};
    use x509_parser::prelude::*;

    #[test]
    fn session_ca_builds_two_level_chain_with_critical_name_constraints_and_ip_exclusion() {
        let ca = SessionCa::generate(
            &["api.openai.com".to_owned(), "api.stripe.com".to_owned()],
            Duration::from_secs(3600),
        )
        .expect("generate session CA");

        // Verify intermediate cert has critical NameConstraints with exact DNS permitted
        // and mandatory IPv4 + IPv6 0.0.0.0/0 & ::/0 exclusions, plus pathlen=0.
        let (_, inter_x509) =
            X509Certificate::from_der(ca.intermediate_cert_der()).expect("parse intermediate DER");
        let bc = inter_x509
            .basic_constraints()
            .expect("basic constraints")
            .expect("present");
        assert!(bc.value.ca);
        assert_eq!(bc.value.path_len_constraint, Some(0));

        let nc_ext = inter_x509
            .extensions()
            .iter()
            .find(|ext| matches!(ext.parsed_extension(), ParsedExtension::NameConstraints(_)))
            .expect("NameConstraints extension must be present");
        assert!(nc_ext.critical, "NameConstraints must be marked critical");
        let ParsedExtension::NameConstraints(nc) = nc_ext.parsed_extension() else {
            unreachable!()
        };
        let permitted = nc.permitted_subtrees.as_ref().expect("permitted subtrees");
        let dns_names: Vec<&str> = permitted
            .iter()
            .filter_map(|s| match &s.base {
                GeneralName::DNSName(d) => Some(*d),
                _ => None,
            })
            .collect();
        assert_eq!(dns_names, vec!["api.openai.com", "api.stripe.com"]);

        let excluded = nc.excluded_subtrees.as_ref().expect("excluded subtrees");
        let mut saw_v4 = false;
        let mut saw_v6 = false;
        for s in excluded {
            if let GeneralName::IPAddress(bytes) = &s.base {
                if *bytes == [0u8; 8] {
                    saw_v4 = true;
                } else if *bytes == [0u8; 32] {
                    saw_v6 = true;
                }
            }
        }
        assert!(saw_v4, "0.0.0.0/0 IP exclusion must be present");
        assert!(saw_v6, "::/0 IP exclusion must be present");

        // Verify leaf has chain length 2 [leaf, intermediate], SAN, AKI, and no CN.
        let leaf = ca.leaf_for_host("api.openai.com").expect("mint leaf");
        assert_eq!(leaf.cert.len(), 2);
        let (_, leaf_x509) = X509Certificate::from_der(leaf.cert[0].as_ref()).expect("parse leaf");
        assert_eq!(
            leaf_x509.subject().iter_common_name().count(),
            0,
            "leaf must have no CN"
        );
        let san = leaf_x509
            .subject_alternative_name()
            .expect("san")
            .expect("san present");
        assert!(
            san.value
                .general_names
                .iter()
                .any(|g| matches!(g, GeneralName::DNSName("api.openai.com")))
        );
        assert!(
            leaf_x509.extensions().iter().any(|ext| matches!(
                ext.parsed_extension(),
                ParsedExtension::AuthorityKeyIdentifier(_)
            )),
            "leaf must carry Authority Key Identifier"
        );

        // Verify material round-trip (Relay restart continuity).
        let restored = SessionCa::from_material(ca.material().clone()).expect("restore CA");
        let leaf2 = restored
            .leaf_for_host("api.stripe.com")
            .expect("mint leaf from restored CA");
        assert_eq!(leaf2.cert.len(), 2);
        assert_eq!(leaf2.cert[1].as_ref(), ca.intermediate_cert_der());
    }

    #[test]
    fn from_material_rejects_expired_uncovered_or_unconstrained_intermediate() {
        let ca = SessionCa::generate(&["api.openai.com".to_owned()], Duration::from_secs(3600))
            .expect("generate CA");

        // 1. Expired material is refused.
        let mut expired = ca.material().clone();
        expired.not_after_unix = 1;
        assert!(SessionCa::from_material(expired).is_err());

        // 2. Claimed permitted_hosts not matching cert's NameConstraints is refused
        //    (both missing coverage and hidden extra permitted hosts).
        let mut uncovered = ca.material().clone();
        uncovered.permitted_hosts.push("api.stripe.com".to_owned());
        assert!(SessionCa::from_material(uncovered).is_err());

        let ca_two = SessionCa::generate(
            &["api.openai.com".to_owned(), "api.stripe.com".to_owned()],
            Duration::from_secs(3600),
        )
        .expect("generate two-host CA");
        let mut widened = ca_two.material().clone();
        widened.permitted_hosts = vec!["api.openai.com".to_owned()];
        assert!(SessionCa::from_material(widened).is_err());

        // 3. Mismatched intermediate private key vs certificate public key is refused.
        let mut wrong_key = ca.material().clone();
        let other_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        wrong_key.intermediate_key_der = Zeroizing::new(other_key.serialize_der());
        assert!(SessionCa::from_material(wrong_key).is_err());

        // 4. Unconstrained intermediate cert (no NameConstraints) is refused.
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut bad_params = CertificateParams::default();
        bad_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        let now = OffsetDateTime::now_utc();
        bad_params.not_before = now - ::time::Duration::seconds(60);
        bad_params.not_after = now + ::time::Duration::seconds(3600);
        let bad_cert = bad_params.self_signed(&key).unwrap();
        let bad_mat = SessionCaMaterial {
            root_cert_pem: bad_cert.pem(),
            intermediate_cert_der: bad_cert.der().to_vec(),
            intermediate_key_der: Zeroizing::new(key.serialize_der()),
            permitted_hosts: vec!["api.openai.com".to_owned()],
            not_before_unix: bad_params.not_before.unix_timestamp(),
            not_after_unix: bad_params.not_after.unix_timestamp(),
        };
        assert!(SessionCa::from_material(bad_mat).is_err());
    }
}
