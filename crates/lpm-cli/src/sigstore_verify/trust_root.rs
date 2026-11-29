use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use lpm_common::Timestamp;
use lpm_common::timestamp::Duration;
use sha2::{Digest, Sha256};
use std::sync::{Arc, OnceLock};
use std::time::SystemTime;
use x509_parser::prelude::*;

use super::VerifyError;

pub(super) const EMBEDDED_TRUST_ROOT_JSON: &[u8] =
    include_bytes!("../../assets/sigstore_trusted_root.json");

/// Warn-window in days before `expires_at_soonest`. Operator hint
/// only — does not affect fail-closed behaviour.
pub(super) const TRUST_ROOT_EXPIRY_WARN_DAYS: i64 = 30;

/// Pre-parsed ECDSA verifying key for a trust-root CA or transparency log.
#[derive(Debug, Clone)]
pub(super) enum CachedEcdsaKey {
    P256(p256::ecdsa::VerifyingKey),
    P384(p384::ecdsa::VerifyingKey),
}

impl CachedEcdsaKey {
    pub(super) fn from_spki_der(spki_der: &[u8]) -> Option<Self> {
        use p256::pkcs8::DecodePublicKey;
        if let Ok(key) = p256::ecdsa::VerifyingKey::from_public_key_der(spki_der) {
            return Some(Self::P256(key));
        }
        if let Ok(key) = p384::ecdsa::VerifyingKey::from_public_key_der(spki_der) {
            return Some(Self::P384(key));
        }
        None
    }
}

/// Pre-parsed Fulcio CA certificate metadata and verifying key.
#[derive(Debug)]
pub(super) struct CachedCaCert {
    pub(super) subject_dn_der: Vec<u8>,
    pub(super) spki_der: Vec<u8>,
    pub(super) not_before: Option<Timestamp>,
    pub(super) not_after: Option<Timestamp>,
    /// True iff BasicConstraints is present, critical, has `cA = TRUE`, and
    /// any present KeyUsage includes `keyCertSign`.
    pub(super) issuer_valid: bool,
    pub(super) path_len_constraint: Option<u32>,
    pub(super) verifying_key: Option<CachedEcdsaKey>,
}

impl CachedCaCert {
    fn parse(der: &[u8]) -> Option<Self> {
        let (_, cert) = X509Certificate::from_der(der).ok()?;
        let validity = cert.validity();
        let not_before = Timestamp::from_unix_seconds(validity.not_before.timestamp());
        let not_after = Timestamp::from_unix_seconds(validity.not_after.timestamp());
        let (issuer_valid, path_len_constraint) = match cert.basic_constraints() {
            Ok(Some(bc)) if bc.critical && bc.value.ca => {
                let ku_ok = match cert.key_usage() {
                    Ok(Some(ku)) => ku.value.key_cert_sign(),
                    Ok(None) => true,
                    Err(_) => false,
                };
                (ku_ok, bc.value.path_len_constraint)
            }
            _ => (false, None),
        };
        let spki_der = cert.tbs_certificate.subject_pki.raw.to_vec();
        let verifying_key = CachedEcdsaKey::from_spki_der(&spki_der);
        Some(Self {
            subject_dn_der: cert.tbs_certificate.subject.as_raw().to_vec(),
            spki_der,
            not_before,
            not_after,
            issuer_valid,
            path_len_constraint,
            verifying_key,
        })
    }
}

/// Pre-parsed transparency-log verifying key used for Rekor SETs and checkpoints.
#[derive(Debug, Clone)]
pub(super) enum CachedLogKey {
    Ed25519(ed25519_dalek::VerifyingKey),
    P256 {
        key: p256::ecdsa::VerifyingKey,
        spki_sha256_prefix: [u8; 4],
    },
    P384 {
        key: p384::ecdsa::VerifyingKey,
        spki_sha256_prefix: [u8; 4],
    },
}

impl CachedLogKey {
    fn from_spki_der(spki_der: &[u8]) -> Result<Self, String> {
        if let Some(raw) = super::checkpoint::ed25519_spki_key(spki_der) {
            return ed25519_dalek::VerifyingKey::from_bytes(&raw)
                .map(Self::Ed25519)
                .map_err(|e| format!("the log's Ed25519 key is invalid: {e}"));
        }
        let spki_digest = Sha256::digest(spki_der);
        let spki_sha256_prefix = [
            spki_digest[0],
            spki_digest[1],
            spki_digest[2],
            spki_digest[3],
        ];
        use p256::pkcs8::DecodePublicKey;
        if let Ok(key) = p256::ecdsa::VerifyingKey::from_public_key_der(spki_der) {
            return Ok(Self::P256 {
                key,
                spki_sha256_prefix,
            });
        }
        if let Ok(key) = p384::ecdsa::VerifyingKey::from_public_key_der(spki_der) {
            return Ok(Self::P384 {
                key,
                spki_sha256_prefix,
            });
        }
        Err("the log's key is not an Ed25519, ECDSA P-256 or ECDSA P-384 key".into())
    }
}

/// A parsed Sigstore trust root: the Fulcio certificate authorities,
/// Rekor logs, CT logs and timestamp authorities bundles are verified
/// against.
#[allow(dead_code)]
#[derive(Debug)]
pub struct TrustRoot {
    pub fulcio_roots: Vec<FulcioRoot>,
    pub rekor_keys: Vec<RekorKey>,
    pub ctlog_keys: Vec<CtLogKey>,
    pub timestamp_authorities: Vec<TimestampAuthority>,
}

#[allow(dead_code)]
#[derive(Debug)]
pub struct FulcioRoot {
    /// DER-encoded certs in chain order — the trust anchor (root)
    /// is `[0]`. Most public-good Fulcio roots ship a single cert,
    /// but the schema permits a chain (root + intermediates) when
    /// Sigstore rotates a cross-signed root through.
    pub cert_chain_der: Vec<Vec<u8>>,
    pub valid_for: ValidityWindow,
    pub(super) cached_certs: Vec<CachedCaCert>,
}

impl FulcioRoot {
    pub fn new(cert_chain_der: Vec<Vec<u8>>, valid_for: ValidityWindow) -> Self {
        let cached_certs = cert_chain_der
            .iter()
            .filter_map(|der| CachedCaCert::parse(der))
            .collect();
        Self {
            cert_chain_der,
            valid_for,
            cached_certs,
        }
    }
}

#[allow(dead_code)]
#[derive(Debug)]
pub struct RekorKey {
    /// Sha-256 of the SPKI bytes — what Rekor embeds as `logID` in
    /// transparency-log entries. Stored raw so the verifier compares
    /// by byte slice; Rekor's API exposes it as hex, the trust root
    /// carries it as base64 — both decode to
    /// the same 32-byte hash, that's the canonical form.
    pub log_id: Vec<u8>,
    /// DER-encoded SubjectPublicKeyInfo for verifying the SET and
    /// checkpoints.
    pub spki_der: Vec<u8>,
    pub valid_for: ValidityWindow,
    /// The log's `baseUrl`, whose host names the log on its
    /// checkpoints. Empty when the trust root doesn't give one.
    pub base_url: String,
    /// The log's C2SP signed-note key ID, when the trust root gives one.
    /// For a Rekor v2 log it equals [`Self::log_id`].
    pub checkpoint_key_id: Option<Vec<u8>>,
    pub(super) cached_log_key: Result<CachedLogKey, String>,
    pub(super) cached_p256_key: Result<p256::ecdsa::VerifyingKey, String>,
    pub(super) cached_log_host: Option<String>,
}

impl RekorKey {
    pub fn new(
        log_id: Vec<u8>,
        spki_der: Vec<u8>,
        valid_for: ValidityWindow,
        base_url: String,
        checkpoint_key_id: Option<Vec<u8>>,
    ) -> Self {
        use p256::pkcs8::DecodePublicKey;
        let cached_log_key = CachedLogKey::from_spki_der(&spki_der);
        let cached_p256_key = match &cached_log_key {
            Ok(CachedLogKey::P256 { key, .. }) => Ok(*key),
            _ => {
                p256::ecdsa::VerifyingKey::from_public_key_der(&spki_der).map_err(|e| e.to_string())
            }
        };
        let cached_log_host = super::checkpoint::log_name(&base_url);
        Self {
            log_id,
            spki_der,
            valid_for,
            base_url,
            checkpoint_key_id,
            cached_log_key,
            cached_p256_key,
            cached_log_host,
        }
    }

    #[inline]
    pub(super) fn p256_verifying_key(&self) -> Result<&p256::ecdsa::VerifyingKey, &str> {
        self.cached_p256_key.as_ref().map_err(String::as_str)
    }

    #[inline]
    pub(super) fn cached_log_key(&self) -> Result<&CachedLogKey, &str> {
        self.cached_log_key.as_ref().map_err(String::as_str)
    }

    #[inline]
    pub(super) fn cached_log_host(&self) -> Option<&str> {
        self.cached_log_host.as_deref()
    }
}

#[allow(dead_code)]
#[derive(Debug)]
pub struct CtLogKey {
    pub log_id: Vec<u8>,
    pub spki_der: Vec<u8>,
    pub valid_for: ValidityWindow,
    pub(super) cached_p256_key: Result<p256::ecdsa::VerifyingKey, String>,
}

impl CtLogKey {
    pub fn new(log_id: Vec<u8>, spki_der: Vec<u8>, valid_for: ValidityWindow) -> Self {
        use p256::pkcs8::DecodePublicKey;
        let cached_p256_key =
            p256::ecdsa::VerifyingKey::from_public_key_der(&spki_der).map_err(|e| e.to_string());
        Self {
            log_id,
            spki_der,
            valid_for,
            cached_p256_key,
        }
    }

    #[inline]
    pub(super) fn p256_verifying_key(&self) -> Result<&p256::ecdsa::VerifyingKey, &str> {
        self.cached_p256_key.as_ref().map_err(String::as_str)
    }
}

/// An RFC 3161 timestamp authority bundles may carry signed timestamps
/// from.
#[allow(dead_code)]
#[derive(Debug)]
pub struct TimestampAuthority {
    pub uri: String,
    /// DER-encoded certs, the signing certificate first when the trust
    /// root gives it and the trust anchor last.
    pub cert_chain_der: Vec<Vec<u8>>,
    pub valid_for: ValidityWindow,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidityWindow {
    pub start: Timestamp,
    /// `None` means open-ended — entry is still in service per
    /// Sigstore; no announced retirement date.
    pub end: Option<Timestamp>,
}

impl ValidityWindow {
    /// Both bounds are inclusive, as Sigstore's `TimeRange` specifies.
    /// An open-ended window contains every `t >= start`.
    #[allow(dead_code)]
    pub fn contains(&self, t: SystemTime) -> bool {
        let t: Timestamp = t.into();
        t >= self.start && self.end.is_none_or(|end| t <= end)
    }
}

// ─── JSON DTOs matching trusted_root.json (protobuf-JSON shape) ──

#[derive(Debug, serde::Deserialize)]
struct TrustedRootJson {
    #[serde(rename = "certificateAuthorities", default)]
    certificate_authorities: Vec<serde_json::Value>,
    #[serde(default)]
    tlogs: Vec<serde_json::Value>,
    #[serde(default)]
    ctlogs: Vec<serde_json::Value>,
    #[serde(rename = "timestampAuthorities", default)]
    timestamp_authorities: Vec<serde_json::Value>,
}

fn deserialize_entry<T: serde::de::DeserializeOwned>(
    value: serde_json::Value,
) -> Result<T, VerifyError> {
    serde_json::from_value(value).map_err(|e| VerifyError::TrustRoot(format!("JSON parse: {e}")))
}

const FULCIO_ROLE: &str = "Fulcio CA";
const REKOR_ROLE: &str = "Rekor signing key";
const CT_LOG_ROLE: &str = "CT log key";
const TIMESTAMP_AUTHORITY_ROLE: &str = "timestamp authority";

fn collect_entries<T>(
    values: Vec<serde_json::Value>,
    skipped: &mut Option<Vec<&'static str>>,
    role: &'static str,
    parse: impl Fn(serde_json::Value) -> Result<T, VerifyError>,
) -> Result<Vec<T>, VerifyError> {
    let mut entries = Vec::with_capacity(values.len());
    for value in values {
        match (parse(value), skipped.as_mut()) {
            (Ok(entry), _) => entries.push(entry),
            (Err(error), Some(skipped)) => {
                tracing::debug!(
                    target: "lpm_cli::sigstore_verify",
                    %error,
                    "skipping a Sigstore trust root entry this version can't read",
                );
                if !skipped.contains(&role) {
                    skipped.push(role);
                }
            }
            (Err(error), None) => return Err(error),
        }
    }
    Ok(entries)
}

#[derive(Debug, serde::Deserialize)]
struct TrustedRootCa {
    #[serde(default)]
    uri: String,
    #[serde(rename = "certChain")]
    cert_chain: TrustedRootCertChain,
    #[serde(rename = "validFor")]
    valid_for: TrustedRootValidFor,
}

#[derive(Debug, serde::Deserialize)]
struct TrustedRootCertChain {
    certificates: Vec<TrustedRootCertEntry>,
}

#[derive(Debug, serde::Deserialize)]
struct TrustedRootCertEntry {
    #[serde(rename = "rawBytes")]
    raw_bytes: String,
}

#[derive(Debug, serde::Deserialize)]
struct TrustedRootLog {
    #[serde(rename = "baseUrl", default)]
    base_url: String,
    #[serde(rename = "logId", default)]
    log_id: Option<TrustedRootLogId>,
    #[serde(rename = "checkpointKeyId", default)]
    checkpoint_key_id: Option<TrustedRootLogId>,
    #[serde(rename = "publicKey")]
    public_key: TrustedRootKey,
}

#[derive(Debug, serde::Deserialize)]
struct TrustedRootLogId {
    #[serde(rename = "keyId")]
    key_id: String,
}

#[derive(Debug, serde::Deserialize)]
struct TrustedRootKey {
    #[serde(rename = "rawBytes")]
    raw_bytes: String,
    #[serde(rename = "validFor")]
    valid_for: TrustedRootValidFor,
}

#[derive(Debug, serde::Deserialize)]
struct TrustedRootValidFor {
    start: Timestamp,
    #[serde(default)]
    end: Option<Timestamp>,
}

impl From<TrustedRootValidFor> for ValidityWindow {
    fn from(v: TrustedRootValidFor) -> Self {
        ValidityWindow {
            start: v.start,
            end: v.end,
        }
    }
}

// ─── Parser + accessors ──────────────────────────────────────────

#[allow(dead_code)]
impl TrustRoot {
    /// Parse a trust root from raw JSON bytes. Pure — no I/O, no
    /// global state. Use [`trust_root`] for the one verification
    /// uses; bytes passed here must come from the binary or from
    /// Sigstore's TUF repository through [`super::tuf`].
    pub fn parse(bytes: &[u8]) -> Result<TrustRoot, VerifyError> {
        Self::parse_entries(bytes, &mut None)
    }

    /// Parse a trust root from Sigstore's TUF repository, skipping any
    /// entry this version can't read rather than refusing the whole
    /// root. Sigstore can add entries in shapes newer than this
    /// version, and the entries it can read must stay usable.
    ///
    /// Also returns the roles, named as [`Self::check_expiry`] names
    /// them, that had an entry skipped.
    pub fn parse_skipping_unreadable(
        bytes: &[u8],
    ) -> Result<(TrustRoot, Vec<&'static str>), VerifyError> {
        let mut skipped = Some(Vec::new());
        let root = Self::parse_entries(bytes, &mut skipped)?;
        Ok((root, skipped.unwrap_or_default()))
    }

    /// `skipped` is `None` to refuse an unreadable entry, or collects the
    /// roles whose unreadable entries were skipped.
    fn parse_entries(
        bytes: &[u8],
        skipped: &mut Option<Vec<&'static str>>,
    ) -> Result<TrustRoot, VerifyError> {
        let raw: TrustedRootJson = serde_json::from_slice(bytes)
            .map_err(|e| VerifyError::TrustRoot(format!("JSON parse: {e}")))?;
        let fulcio_roots =
            collect_entries(raw.certificate_authorities, skipped, FULCIO_ROLE, |value| {
                parse_fulcio_root(deserialize_entry(value)?)
            })?;
        let rekor_keys = collect_entries(raw.tlogs, skipped, REKOR_ROLE, |value| {
            let log = parse_log_key(deserialize_entry(value)?)?;
            Ok(RekorKey::new(
                log.log_id,
                log.spki_der,
                log.valid_for,
                log.base_url,
                log.checkpoint_key_id,
            ))
        })?;
        let ctlog_keys = collect_entries(raw.ctlogs, skipped, CT_LOG_ROLE, |value| {
            let log = parse_log_key(deserialize_entry(value)?)?;
            Ok(CtLogKey::new(log.log_id, log.spki_der, log.valid_for))
        })?;
        let timestamp_authorities = collect_entries(
            raw.timestamp_authorities,
            skipped,
            TIMESTAMP_AUTHORITY_ROLE,
            |value| parse_timestamp_authority(deserialize_entry(value)?),
        )?;
        Ok(TrustRoot {
            fulcio_roots,
            rekor_keys,
            ctlog_keys,
            timestamp_authorities,
        })
    }

    /// Fulcio roots whose CA-level validity window contains `t`. The
    /// individual certs inside also have intrinsic notBefore/notAfter
    /// that the chain walker checks; this filter is the
    /// outer gate from Sigstore's published service-window metadata.
    pub fn fulcio_roots_at(&self, t: SystemTime) -> Vec<&FulcioRoot> {
        self.fulcio_roots
            .iter()
            .filter(|r| r.valid_for.contains(t))
            .collect()
    }

    /// Rekor signing key for the entry's `logID`, valid at `t`.
    /// `log_id` is the raw 32-byte sha256 of the SPKI — callers
    /// hex-decode (Rekor canonical body) or base64-decode (TUF
    /// metadata) into this form.
    pub fn rekor_key_at(&self, log_id: &[u8], t: SystemTime) -> Option<&RekorKey> {
        self.rekor_keys
            .iter()
            .find(|k| k.log_id == log_id && k.valid_for.contains(t))
    }

    /// The Rekor log a bundle's `logId` names. A Rekor v2 entry's `logId`
    /// is the log's checkpoint key ID, which the trust root may give
    /// separately, in full or as its first four bytes.
    pub fn rekor_log(&self, log_id: &[u8]) -> Option<&RekorKey> {
        self.rekor_keys.iter().find(|k| {
            k.log_id == log_id
                || k.checkpoint_key_id
                    .as_deref()
                    .is_some_and(|id| id == log_id || (id.len() == 4 && log_id.starts_with(id)))
        })
    }

    /// CT log key for an SCT's `logID`, valid at `t`.
    pub fn ctlog_key_at(&self, log_id: &[u8], t: SystemTime) -> Option<&CtLogKey> {
        self.ctlog_keys
            .iter()
            .find(|k| k.log_id == log_id && k.valid_for.contains(t))
    }

    /// Hard-fail path: error if any role (Fulcio, Rekor, CT log)
    /// has zero currently-active keys at `now`. Pure for testability.
    /// Wall-clock invocation lives in [`trust_root`].
    ///
    /// "Currently active at `now`" = `valid_for.contains(now)` — both
    /// `start <= now` and (`end is None` OR `end >= now`). Retired
    /// entries (end < now) don't count.
    pub fn check_expiry(&self, now: SystemTime) -> Result<(), VerifyError> {
        let missing = self.roles_without_active_key(now);
        if missing.is_empty() {
            return Ok(());
        }
        Err(VerifyError::TrustRootExpired {
            missing_roles: missing.join(", "),
        })
    }

    /// The roles with no entry at all, active or retired.
    pub fn roles_without_entries(&self) -> Vec<&'static str> {
        let mut empty = Vec::new();
        if self.fulcio_roots.is_empty() {
            empty.push(FULCIO_ROLE);
        }
        if self.rekor_keys.is_empty() {
            empty.push(REKOR_ROLE);
        }
        if self.ctlog_keys.is_empty() {
            empty.push(CT_LOG_ROLE);
        }
        empty
    }

    /// The roles with no key active at `now`.
    pub fn roles_without_active_key(&self, now: SystemTime) -> Vec<&'static str> {
        let mut missing = Vec::new();
        if !self.fulcio_roots.iter().any(|r| r.valid_for.contains(now)) {
            missing.push(FULCIO_ROLE);
        }
        if !self.rekor_keys.iter().any(|k| k.valid_for.contains(now)) {
            missing.push(REKOR_ROLE);
        }
        if !self.ctlog_keys.iter().any(|k| k.valid_for.contains(now)) {
            missing.push(CT_LOG_ROLE);
        }
        missing
    }

    /// Soonest "next currently-active key retirement" date. Per
    /// role, the role's retirement date is the LATEST `end` among
    /// currently-active keys (because the artifact remains useful
    /// while at least one key is active). The artifact's effective
    /// retirement is the EARLIEST such per-role retirement.
    ///
    /// Returns `None` when at least one currently-active key for
    /// every role is open-ended — no announced retirement, so no
    /// warn anchor.
    pub fn next_role_retirement_at(&self, now: SystemTime) -> Option<Timestamp> {
        fn latest_active_end<'a, I>(windows: I, now: SystemTime) -> Option<Timestamp>
        where
            I: IntoIterator<Item = &'a ValidityWindow>,
        {
            let mut latest: Option<Timestamp> = None;
            let mut saw_active = false;
            for w in windows {
                if !w.contains(now) {
                    continue;
                }
                saw_active = true;
                // Open-ended active entry → role has no retirement anchor.
                let end = w.end?;
                latest = Some(latest.map_or(end, |l| l.max(end)));
            }
            if saw_active { latest } else { None }
        }
        let fulcio = latest_active_end(self.fulcio_roots.iter().map(|r| &r.valid_for), now);
        let rekor = latest_active_end(self.rekor_keys.iter().map(|k| &k.valid_for), now);
        let ctlog = latest_active_end(self.ctlog_keys.iter().map(|k| &k.valid_for), now);
        [fulcio, rekor, ctlog].into_iter().flatten().min()
    }

    /// Whether [`Self::next_role_retirement_at`] is within
    /// `TRUST_ROOT_EXPIRY_WARN_DAYS` of `now`, for the trust store's
    /// diagnostic log when it loads a trust root. Returns `None` when no
    /// anchor or when the anchor is further out than the warn window.
    pub fn within_warn_window(&self, now: SystemTime) -> Option<Timestamp> {
        let soonest = self.next_role_retirement_at(now)?;
        let now_dt: Timestamp = now.into();
        let warn_at = soonest - Duration::days(TRUST_ROOT_EXPIRY_WARN_DAYS);
        if now_dt > warn_at && now_dt <= soonest {
            Some(soonest)
        } else {
            None
        }
    }
}

fn parse_fulcio_root(raw: TrustedRootCa) -> Result<FulcioRoot, VerifyError> {
    Ok(FulcioRoot::new(
        parse_cert_chain(raw.cert_chain, FULCIO_ROLE)?,
        raw.valid_for.into(),
    ))
}

fn parse_timestamp_authority(raw: TrustedRootCa) -> Result<TimestampAuthority, VerifyError> {
    Ok(TimestampAuthority {
        cert_chain_der: parse_cert_chain(raw.cert_chain, TIMESTAMP_AUTHORITY_ROLE)?,
        uri: raw.uri,
        valid_for: raw.valid_for.into(),
    })
}

fn parse_cert_chain(
    chain: TrustedRootCertChain,
    role: &'static str,
) -> Result<Vec<Vec<u8>>, VerifyError> {
    let mut cert_chain_der = Vec::with_capacity(chain.certificates.len());
    for cert in chain.certificates {
        let der = BASE64
            .decode(cert.raw_bytes.as_bytes())
            .map_err(|e| VerifyError::TrustRoot(format!("{role} cert rawBytes not base64: {e}")))?;
        cert_chain_der.push(der);
    }
    if cert_chain_der.is_empty() {
        return Err(VerifyError::TrustRoot(format!(
            "{role} entry has an empty certChain"
        )));
    }
    Ok(cert_chain_der)
}

struct ParsedLog {
    log_id: Vec<u8>,
    spki_der: Vec<u8>,
    valid_for: ValidityWindow,
    base_url: String,
    checkpoint_key_id: Option<Vec<u8>>,
}

/// A log's `logId` is due to give way to `checkpointKeyId`, so a log that
/// gives only the latter is identified by it.
fn parse_log_key(raw: TrustedRootLog) -> Result<ParsedLog, VerifyError> {
    let checkpoint_key_id = raw
        .checkpoint_key_id
        .map(|id| BASE64.decode(id.key_id.as_bytes()))
        .transpose()
        .map_err(|e| VerifyError::TrustRoot(format!("checkpointKeyId.keyId not base64: {e}")))?;
    let log_id = match raw.log_id {
        Some(id) => BASE64
            .decode(id.key_id.as_bytes())
            .map_err(|e| VerifyError::TrustRoot(format!("logId.keyId not base64: {e}")))?,
        None => checkpoint_key_id.clone().ok_or_else(|| {
            VerifyError::TrustRoot("log has neither a logId nor a checkpointKeyId".into())
        })?,
    };
    let spki_der = BASE64
        .decode(raw.public_key.raw_bytes.as_bytes())
        .map_err(|e| VerifyError::TrustRoot(format!("log publicKey.rawBytes not base64: {e}")))?;
    Ok(ParsedLog {
        log_id,
        spki_der,
        valid_for: raw.public_key.valid_for.into(),
        base_url: raw.base_url,
        checkpoint_key_id,
    })
}

/// Process-cached parsed copy of [`EMBEDDED_TRUST_ROOT_JSON`].
pub(super) fn built_in_trust_root() -> Result<Arc<TrustRoot>, VerifyError> {
    static BUILT_IN: OnceLock<Result<Arc<TrustRoot>, String>> = OnceLock::new();
    BUILT_IN
        .get_or_init(|| {
            TrustRoot::parse(EMBEDDED_TRUST_ROOT_JSON)
                .map(Arc::new)
                .map_err(|err| err.to_string())
        })
        .as_ref()
        .map(Arc::clone)
        .map_err(|err| VerifyError::TrustRoot(err.clone()))
}

/// The trust root verification uses: the newest one Sigstore's TUF
/// repository has delivered to this machine, or the one built into the
/// binary. See [`super::trust_store`].
pub fn trust_root() -> Result<Arc<TrustRoot>, VerifyError> {
    super::trust_store::global().current()
}
