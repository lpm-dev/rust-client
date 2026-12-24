//! Sigstore client: Fulcio certificate exchange + Rekor transparency log.
//!
//! Implements the Sigstore signing protocol directly using standard crypto
//! libraries (p256/ecdsa) and HTTP (reqwest). This avoids pulling in the
//! heavy `sigstore` monolith crate while giving full control over the flow.
//!
//! Protocol:
//! 1. Generate ephemeral ECDSA P-256 keypair
//! 2. Exchange OIDC token + public key with Fulcio → signing certificate
//! 3. Sign SLSA statement → DSSE envelope
//! 4. Upload to Rekor transparency log → inclusion proof
//! 5. Bundle = DSSE envelope + cert chain + Rekor entry

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use ecdsa::signature::Signer;
use lpm_common::LpmError;
use p256::ecdsa::{SigningKey, VerifyingKey};
use p256::elliptic_curve::Generate;
use p256::pkcs8::EncodePublicKey;

/// Fulcio public instance (v2 API).
const FULCIO_URL: &str = "https://fulcio.sigstore.dev";

/// Rekor public instance.
const REKOR_URL: &str = "https://rekor.sigstore.dev";

/// Wall-clock budget for any single Fulcio or Rekor request, including
/// connection, TLS handshake, and the entire response body. A hostile
/// or unreachable endpoint must surface as an error rather than wedge
/// `lpm publish` indefinitely.
const SIGSTORE_HTTP_TIMEOUT_SECS: u64 = 30;

/// Maximum response body bytes we will buffer from Fulcio or Rekor.
/// Real responses are kilobyte-sized; the cap exists to prevent a
/// compromised endpoint from streaming GiB of data into our heap. Matches
/// the cap in [`crate::provenance_bundle`] for consistency.
const SIGSTORE_RESPONSE_CAP_BYTES: usize = 1024 * 1024;

pub const SIGSTORE_BUNDLE_MEDIA_TYPE: &str = "application/vnd.dev.sigstore.bundle+json;version=0.2";

const INTERNAL_TEST_SIGSTORE_FULCIO_URL_ENV: &str = "LPM_INTERNAL_TEST_SIGSTORE_FULCIO_URL";
const INTERNAL_TEST_SIGSTORE_REKOR_URL_ENV: &str = "LPM_INTERNAL_TEST_SIGSTORE_REKOR_URL";

/// Sigstore service endpoints.
///
/// Fields are intentionally private. Only [`Self::production`] (the
/// pinned public instance) is wired into the publish path. A future
/// override mechanism — e.g. an `SIGSTORE_FULCIO_URL` env var — must
/// add a new public constructor that is visible in code review,
/// which is the gate that prevents attestation traffic from being
/// silently redirected to an attacker-controlled host.
pub struct SigstoreEndpoints {
    fulcio: String,
    rekor: String,
}

impl SigstoreEndpoints {
    /// Pinned public Sigstore instance.
    pub fn production() -> Self {
        Self {
            fulcio: FULCIO_URL.to_string(),
            rekor: REKOR_URL.to_string(),
        }
    }

    /// Test-only constructor for wiremock-driven scenarios.
    #[cfg(test)]
    fn for_test(fulcio: String, rekor: String) -> Self {
        Self { fulcio, rekor }
    }

    fn from_internal_test_env() -> Result<Option<Self>, LpmError> {
        let fulcio = std::env::var_os(INTERNAL_TEST_SIGSTORE_FULCIO_URL_ENV);
        let rekor = std::env::var_os(INTERNAL_TEST_SIGSTORE_REKOR_URL_ENV);

        #[cfg(not(feature = "internal-test-sigstore-mock"))]
        {
            if fulcio.is_some() || rekor.is_some() {
                return Err(LpmError::Config(format!(
                    "{INTERNAL_TEST_SIGSTORE_FULCIO_URL_ENV} and \
                     {INTERNAL_TEST_SIGSTORE_REKOR_URL_ENV} are reserved for hermetic workflow \
                     tests; this lpm-rs binary was built without the \
                     internal-test-sigstore-mock feature"
                )));
            }
            Ok(None)
        }

        #[cfg(feature = "internal-test-sigstore-mock")]
        {
            match (fulcio, rekor) {
                (None, None) => Ok(None),
                (Some(fulcio), Some(rekor)) => Ok(Some(Self {
                    fulcio: validate_internal_test_sigstore_endpoint(
                        INTERNAL_TEST_SIGSTORE_FULCIO_URL_ENV,
                        fulcio,
                    )?,
                    rekor: validate_internal_test_sigstore_endpoint(
                        INTERNAL_TEST_SIGSTORE_REKOR_URL_ENV,
                        rekor,
                    )?,
                })),
                _ => Err(LpmError::Config(format!(
                    "{INTERNAL_TEST_SIGSTORE_FULCIO_URL_ENV} and \
                     {INTERNAL_TEST_SIGSTORE_REKOR_URL_ENV} must be set together"
                ))),
            }
        }
    }
}

#[cfg(any(test, feature = "internal-test-sigstore-mock"))]
fn validate_internal_test_sigstore_endpoint(
    env_name: &str,
    raw_value: std::ffi::OsString,
) -> Result<String, LpmError> {
    let raw = raw_value
        .into_string()
        .map_err(|_| LpmError::Config(format!("{env_name} must be valid UTF-8 when set")))?;
    let url = reqwest::Url::parse(&raw)
        .map_err(|e| LpmError::Config(format!("{env_name} is not a valid URL: {e}")))?;
    if url.scheme() != "http" {
        return Err(LpmError::Config(format!(
            "{env_name} must use http:// loopback for internal Sigstore tests"
        )));
    }
    if url.username() != "" || url.password().is_some() {
        return Err(LpmError::Config(format!(
            "{env_name} must not include credentials"
        )));
    }
    if !matches!(url.path(), "" | "/") || url.query().is_some() || url.fragment().is_some() {
        return Err(LpmError::Config(format!(
            "{env_name} must be an origin URL without path, query, or fragment"
        )));
    }
    let host = url
        .host_str()
        .ok_or_else(|| LpmError::Config(format!("{env_name} must include a loopback host")))?;
    let loopback = parse_numeric_ip_host(host).is_some_and(|addr| addr.is_loopback());
    if !loopback {
        return Err(LpmError::Config(format!(
            "{env_name} must point at a numeric loopback IP address such as 127.0.0.1 or ::1"
        )));
    }
    Ok(raw.trim_end_matches('/').to_string())
}

fn parse_numeric_ip_host(host: &str) -> Option<std::net::IpAddr> {
    host.parse().ok().or_else(|| {
        host.strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .and_then(|host| host.parse().ok())
    })
}

/// Build the HTTP client used for every Fulcio / Rekor exchange.
/// Centralised so the wall-clock timeout cannot be omitted at any
/// call site.
///
/// M2: redirect policy is explicitly set to `Policy::none()`. The
/// Fulcio / Rekor endpoints should never redirect a legitimate
/// signing request; a `Location:` header on either flow would only
/// happen if the canonical endpoint had been compromised AND tried
/// to bounce traffic via a third-party host (where the request body
/// — OIDC bearer + signing-request payload — would be exposed). The
/// pre-fix client used reqwest's default of 10 follows, which strips
/// cross-host `Authorization` only on the host hop reqwest knows
/// about; the OIDC bearer travels in the JSON body, not the
/// `Authorization` header, so reqwest's strip wouldn't have caught
/// it. Explicitly refusing redirects closes the bounce-and-capture
/// arm. A legitimate Fulcio rotation would be announced as a new
/// constant + code release, not a transparent redirect.
fn sigstore_http_client(endpoint_url: &str) -> Result<reqwest::Client, LpmError> {
    let builder = lpm_http::client_builder()
        .timeout(std::time::Duration::from_secs(SIGSTORE_HTTP_TIMEOUT_SECS))
        .redirect(reqwest::redirect::Policy::none());
    let builder = if reqwest::Url::parse(endpoint_url)
        .ok()
        .and_then(|url| url.host_str().and_then(parse_numeric_ip_host))
        .is_some_and(|addr| addr.is_loopback())
    {
        builder.no_proxy()
    } else {
        builder
    };
    builder
        .build()
        .map_err(|e| LpmError::Network(format!("failed to build Sigstore HTTP client: {e}")))
}

/// M2: embedded SPKI pin for the canonical Fulcio TLS leaf. When
/// `Some(hex)`, the TLS connector must reject any handshake whose
/// presented leaf cert SPKI does not match the pinned hash —
/// closes the "system-trust-store CA was compromised, attacker
/// substitutes the Fulcio leaf" arm even when WebPKI says the chain
/// is otherwise valid. Default `None` keeps today's behaviour so a
/// stale pin in a shipped binary can't brick legitimate Sigstore
/// rotation; release process flips the constant to the rotated SPKI
/// hash and ships a new lpm-cli build.
///
/// A custom `rustls::client::ServerCertVerifier` wired through the
/// reqwest builder is the remaining work; the slot here is the
/// audit hook so a future PR that adds the verifier without
/// referencing M2 stands out in code review.
#[allow(dead_code)]
pub(crate) const EMBEDDED_FULCIO_SPKI_PIN_HEX: Option<&str> = None;

/// M2: embedded SPKI pin for the canonical Rekor TLS leaf. Same
/// shape and rationale as [`EMBEDDED_FULCIO_SPKI_PIN_HEX`].
#[allow(dead_code)]
pub(crate) const EMBEDDED_REKOR_SPKI_PIN_HEX: Option<&str> = None;

/// Read a response body with a two-stage size cap: reject pre-stream
/// when `Content-Length` declares an oversized body, then reject mid-
/// stream when accumulating chunks would cross the cap. The label
/// (e.g. `"Fulcio"`) appears in error messages so a failure points at
/// the right hop.
async fn read_response_body_capped(
    response: reqwest::Response,
    label: &str,
) -> Result<String, LpmError> {
    use futures::StreamExt;

    if let Some(declared) = response.content_length()
        && declared as usize > SIGSTORE_RESPONSE_CAP_BYTES
    {
        return Err(LpmError::ProvenanceSigning(format!(
            "{label} response declared body length {declared} exceeds cap {SIGSTORE_RESPONSE_CAP_BYTES}"
        )));
    }

    let mut buf: Vec<u8> = Vec::with_capacity(8 * 1024);
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| {
            LpmError::Network(format!(
                "{label} response body read error: {}",
                lpm_http::display_error(&e)
            ))
        })?;
        if buf.len().saturating_add(chunk.len()) > SIGSTORE_RESPONSE_CAP_BYTES {
            return Err(LpmError::ProvenanceSigning(format!(
                "{label} response streamed body exceeded cap {SIGSTORE_RESPONSE_CAP_BYTES}"
            )));
        }
        buf.extend_from_slice(&chunk);
    }

    String::from_utf8(buf).map_err(|e| {
        LpmError::ProvenanceSigning(format!("{label} response was not valid UTF-8: {e}"))
    })
}

/// A complete Sigstore bundle ready to attach to a publish payload.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SigstoreBundle {
    /// Sigstore bundle wire-format media type.
    #[serde(rename = "mediaType")]
    pub media_type: String,

    /// The DSSE envelope (signed statement).
    #[serde(rename = "dsseEnvelope")]
    pub dsse_envelope: DsseEnvelope,

    /// Verification material (certificate chain + Rekor log entry).
    #[serde(rename = "verificationMaterial")]
    pub verification_material: VerificationMaterial,
}

/// Dead Simple Signing Envelope (DSSE).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DsseEnvelope {
    /// Payload type URI.
    #[serde(rename = "payloadType")]
    pub payload_type: String,

    /// Base64-encoded payload (the SLSA statement).
    pub payload: String,

    /// Signatures over the PAE-encoded payload.
    pub signatures: Vec<DsseSignature>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DsseSignature {
    /// Key ID (empty for Sigstore — identity is in the certificate).
    #[serde(default)]
    pub keyid: String,

    /// Base64-encoded signature.
    pub sig: String,
}

/// Verification material for a Sigstore bundle.
#[derive(Debug, Clone, serde::Serialize)]
pub struct VerificationMaterial {
    /// X.509 certificate chain from Fulcio.
    #[serde(rename = "x509CertificateChain")]
    pub x509_certificate_chain: CertificateChain,

    /// Rekor transparency log entry.
    #[serde(rename = "tlogEntries")]
    pub tlog_entries: Vec<TlogEntry>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct CertificateChain {
    pub certificates: Vec<Certificate>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Certificate {
    /// Base64-encoded DER certificate.
    #[serde(rename = "rawBytes")]
    pub raw_bytes: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct TlogEntry {
    /// Log index in the transparency log. Protobuf JSON writes int64 as a
    /// string and leaves out a zero, the first entry of a new log.
    #[serde(
        rename = "logIndex",
        default = "zero_string",
        deserialize_with = "de_string_from_str_or_num"
    )]
    pub log_index: String,

    /// Log ID (Rekor instance identifier). Empty when the bundle leaves it
    /// out, as Rekor v2 means to.
    #[serde(rename = "logId", default)]
    pub log_id: LogId,

    /// Seconds since the epoch when Rekor v1 integrated the entry. Rekor
    /// v2 has no integrated time, and its bundles leave the field out.
    #[serde(
        rename = "integratedTime",
        default,
        deserialize_with = "de_string_from_str_or_num"
    )]
    pub integrated_time: String,

    /// The entry's kind and version, which its body repeats. Bundles
    /// before v0.2 leave it out.
    #[serde(
        rename = "kindVersion",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub kind_version: Option<KindVersion>,

    /// Sigstore Bundle v0.3 spec: top-level inclusion promise carrying
    /// the Signed Entry Timestamp (SET). Populated when deserializing a
    /// spec-compliant bundle from npm, GitHub `attest-build-provenance`,
    /// or LPM's own publish path (which moves Rekor's
    /// `verification.signedEntryTimestamp` into this field).
    #[serde(
        rename = "inclusionPromise",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub inclusion_promise: Option<RekorInclusionPromise>,

    /// Sigstore Bundle v0.3 spec: top-level inclusion proof + checkpoint.
    /// Populated under the same rules as [`Self::inclusion_promise`].
    #[serde(
        rename = "inclusionProof",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub inclusion_proof: Option<RekorInclusionProof>,

    /// Rekor API response shape (`POST /api/v1/log/entries`), kept as a
    /// deserialization fallback for an entry copied from Rekor's response
    /// verbatim. Rekor nests the inclusion material under `verification`:
    /// `verification.signedEntryTimestamp` and
    /// `verification.inclusionProof`. The Sigstore bundle carries them on
    /// the TlogEntry directly. Verifier reads via the
    /// [`Self::resolved_signed_entry_timestamp`] /
    /// [`Self::resolved_inclusion_proof`] accessors which prefer the
    /// spec-compliant top-level fields and fall back through this
    /// envelope. LPM bundles never write to this field — the publish
    /// path moves the nested values into the top-level fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<RekorVerification>,

    /// The canonicalized entry body.
    #[serde(rename = "canonicalizedBody")]
    pub canonicalized_body: String,
}

impl TlogEntry {
    /// The SET (base64), preferring the Sigstore bundle's top-level
    /// inclusion promise, falling back through Rekor's `verification`
    /// envelope. See the doc-comment on [`Self::verification`] for why
    /// both paths exist.
    pub fn resolved_signed_entry_timestamp(&self) -> Option<&str> {
        self.inclusion_promise
            .as_ref()
            .map(|promise| promise.signed_entry_timestamp.as_str())
            .or_else(|| {
                self.verification
                    .as_ref()
                    .and_then(|v| v.signed_entry_timestamp.as_deref())
            })
    }

    /// Inclusion proof + checkpoint preferring the spec-compliant
    /// top-level field, falling back through the legacy Rekor
    /// `verification` envelope.
    pub fn resolved_inclusion_proof(&self) -> Option<&RekorInclusionProof> {
        self.inclusion_proof.as_ref().or_else(|| {
            self.verification
                .as_ref()
                .and_then(|v| v.inclusion_proof.as_ref())
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct KindVersion {
    pub kind: String,
    pub version: String,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct LogId {
    /// The Rekor log's key ID: base64 as protobuf JSON encodes it, which
    /// LPM's publish path writes, or hex as Rekor's API gives it, which the
    /// verifier also reads. Protobuf JSON leaves an empty one out, as
    /// `"logId": {}`.
    #[serde(rename = "keyId", default)]
    pub key_id: String,
}

/// Rekor's `verification` envelope as `POST /api/v1/log/entries` returns
/// it. This shape is NOT part of the Sigstore bundle (which carries these
/// on the TlogEntry directly); the verifier reads it from an entry copied
/// from Rekor verbatim.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RekorVerification {
    /// The SET, base64-encoded.
    #[serde(
        rename = "signedEntryTimestamp",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub signed_entry_timestamp: Option<String>,

    #[serde(
        rename = "inclusionProof",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub inclusion_proof: Option<RekorInclusionProof>,
}

/// Carries the Signed Entry Timestamp — Rekor's offline-verifiable
/// proof that an entry was integrated into the log at
/// `integratedTime`. The SET is a base64-encoded ECDSA signature over
/// a canonical `{ body, integratedTime, logIndex, logID }` JSON
/// produced by the Rekor log's signing key.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RekorInclusionPromise {
    #[serde(rename = "signedEntryTimestamp")]
    pub signed_entry_timestamp: String,
}

/// Merkle inclusion proof for the Rekor entry's leaf hash, plus the
/// checkpoint the proof terminates at. The checkpoint signature
/// is verified against the same Rekor log key that signs the SET.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RekorInclusionProof {
    /// The signed checkpoint the proof terminates at. Shape varies by
    /// Rekor version; the verifier parses it via the checkpoint format
    /// rather than relying on a fixed struct.
    pub checkpoint: serde_json::Value,

    /// Sibling hashes along the Merkle path from leaf to root. Protobuf
    /// JSON leaves the list out when it's empty, for a one-entry tree.
    #[serde(default)]
    pub hashes: Vec<String>,

    // Sigstore Bundle v0.3 protobuf JSON encodes int64 as JSON
    // strings (JS-interop convention), as LPM's publish path writes them;
    // some producers write bare numbers, which are read too. Rekor v2
    // verifiers ignore this field, the root hash and the tree size, which
    // repeat values the entry and its signed checkpoint give, so a bundle
    // may leave them out.
    #[serde(
        rename = "logIndex",
        default,
        deserialize_with = "de_i64_from_str_or_num",
        serialize_with = "ser_i64_as_string"
    )]
    pub log_index: i64,

    #[serde(rename = "rootHash", default)]
    pub root_hash: String,

    #[serde(
        rename = "treeSize",
        default,
        deserialize_with = "de_i64_from_str_or_num",
        serialize_with = "ser_i64_as_string"
    )]
    pub tree_size: i64,
}

/// An int64 field as protobuf JSON writes it: a decimal string.
fn ser_i64_as_string<S: serde::Serializer>(value: &i64, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(value)
}

fn zero_string() -> String {
    "0".into()
}

/// An int64 field kept as its decimal string, from a JSON string or a bare
/// number: protobuf JSON writes the former, other producers the latter.
fn de_string_from_str_or_num<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize;
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StrOrNum {
        Num(i64),
        Str(String),
    }
    Ok(match StrOrNum::deserialize(deserializer)? {
        StrOrNum::Num(n) => n.to_string(),
        StrOrNum::Str(s) => s,
    })
}

/// Accept i64 as either a JSON string (Sigstore Bundle v0.3 protobuf JSON
/// encoding, which strings int64 to avoid JS precision loss) or a bare JSON
/// number, as some producers write it.
fn de_i64_from_str_or_num<'de, D>(deserializer: D) -> Result<i64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize;
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StrOrNum {
        Num(i64),
        Str(String),
    }
    match StrOrNum::deserialize(deserializer)? {
        StrOrNum::Num(n) => Ok(n),
        StrOrNum::Str(s) => s.parse().map_err(serde::de::Error::custom),
    }
}

/// Run the complete Sigstore signing flow against the public Fulcio /
/// Rekor instances. Thin shim around [`sign_and_record_with_endpoints`].
pub fn sign_and_record<'fut>(
    oidc_token: &'fut str,
    slsa_statement_json: &'fut [u8],
) -> lpm_common::BoxFuture<'fut, Result<SigstoreBundle, LpmError>> {
    Box::pin(async move {
        let endpoints = SigstoreEndpoints::from_internal_test_env()?
            .unwrap_or_else(SigstoreEndpoints::production);

        sign_and_record_with_endpoints(oidc_token, slsa_statement_json, &endpoints).await
    })
}

/// Run the complete Sigstore signing flow against caller-supplied endpoints.
///
/// 1. Generate ephemeral keypair
/// 2. Exchange OIDC token with Fulcio for a signing certificate
/// 3. Sign the SLSA statement as a DSSE envelope
/// 4. Upload to Rekor transparency log
/// 5. Return the complete Sigstore bundle
pub fn sign_and_record_with_endpoints<'fut>(
    oidc_token: &'fut str,
    slsa_statement_json: &'fut [u8],
    endpoints: &'fut SigstoreEndpoints,
) -> lpm_common::BoxFuture<'fut, Result<SigstoreBundle, LpmError>> {
    Box::pin(async move {
        // Step 1: Generate ephemeral ECDSA P-256 keypair
        let signing_key = SigningKey::generate();
        let verifying_key = VerifyingKey::from(&signing_key);

        // Encode public key as PEM (SPKI format) for Fulcio v2
        let public_key_pem = verifying_key
            .to_public_key_pem(p256::pkcs8::LineEnding::LF)
            .map_err(|e| LpmError::Internal(format!("failed to encode public key: {e}")))?;

        // Step 2: Extract subject from OIDC JWT and sign it as proof-of-possession
        // Fulcio verifies that we control the private key by checking this signature
        // against the subject ("sub") claim from the OIDC token
        let subject = extract_jwt_subject(oidc_token)?;
        let proof_signature: p256::ecdsa::Signature = signing_key.sign(subject.as_bytes());
        let proof_b64 = BASE64.encode(proof_signature.to_der().as_bytes());

        // Step 3: Exchange OIDC token for Fulcio signing certificate (v2 API)
        let (cert_pem, cert_chain_der) =
            fulcio_get_certificate(&endpoints.fulcio, oidc_token, &public_key_pem, &proof_b64)
                .await?;

        // Step 4: Create DSSE envelope
        let payload_type = "application/vnd.in-toto+json";
        let payload_b64 = BASE64.encode(slsa_statement_json);

        // Node's `crypto.sign` and sigstore-js emit DER ECDSA signatures.
        // Matching that encoding keeps npm provenance attachments compatible
        // while the verifier still accepts older raw bundles.
        let pae_bytes = crate::sigstore_verify::pae(payload_type, slsa_statement_json);
        let signature: p256::ecdsa::Signature = signing_key.sign(&pae_bytes);
        let signature_b64 = BASE64.encode(signature.to_der().as_bytes());

        let dsse_envelope = DsseEnvelope {
            payload_type: payload_type.into(),
            payload: payload_b64,
            signatures: vec![DsseSignature {
                keyid: String::new(),
                sig: signature_b64,
            }],
        };

        // Step 4: Upload to Rekor
        let tlog_entry = rekor_upload(&endpoints.rekor, &dsse_envelope, &cert_pem).await?;
        // Rekor answers with the entry it logged. One that doesn't record this
        // envelope, its signer and its signature would make a bundle no verifier
        // accepts, on a version that can't be published again.
        let leaf_der = cert_chain_der
            .first()
            .ok_or_else(|| LpmError::Internal("Fulcio returned no certificate".into()))?;
        crate::sigstore_verify::verify_rekor_body(
            &tlog_entry,
            &dsse_envelope,
            leaf_der,
            signature.to_der().as_bytes(),
        )
        .map_err(|e| {
            LpmError::ProvenanceSigning(format!(
                "Rekor logged another entry than LPM uploaded: {e}"
            ))
        })?;

        // Step 5: Build the bundle
        let verification_material = VerificationMaterial {
            x509_certificate_chain: CertificateChain {
                certificates: cert_chain_der
                    .iter()
                    .map(|der| Certificate {
                        raw_bytes: BASE64.encode(der),
                    })
                    .collect(),
            },
            tlog_entries: vec![tlog_entry],
        };

        Ok(SigstoreBundle {
            media_type: SIGSTORE_BUNDLE_MEDIA_TYPE.to_string(),
            dsse_envelope,
            verification_material,
        })
    })
}

/// Exchange an OIDC token and public key with Fulcio for a signing certificate.
///
/// Uses Fulcio v2 API: POST /api/v2/signingCert
/// - OIDC token in request body (credentials.oidcIdentityToken)
/// - PEM public key + proof-of-possession signature
/// - Returns JSON with certificate chain
async fn fulcio_get_certificate(
    fulcio_url: &str,
    oidc_token: &str,
    public_key_pem: &str,
    proof_b64: &str,
) -> Result<(String, Vec<Vec<u8>>), LpmError> {
    let client = sigstore_http_client(fulcio_url)?;

    let body = serde_json::json!({
        "credentials": {
            "oidcIdentityToken": oidc_token,
        },
        "publicKeyRequest": {
            "publicKey": {
                "algorithm": "EC",
                "content": public_key_pem,
            },
            "proofOfPossession": proof_b64,
        },
    });

    let response = client
        .post(format!("{fulcio_url}/api/v2/signingCert"))
        .header("Content-Type", "application/json")
        .json(&body)
        .send()
        .await
        .map_err(|e| {
            LpmError::Network(format!(
                "Fulcio request failed: {}",
                lpm_http::display_error(&e)
            ))
        })?;

    if !response.status().is_success() {
        let status = response.status();
        let text = read_response_body_capped(response, "Fulcio")
            .await
            .unwrap_or_default();
        return Err(LpmError::ProvenanceSigning(format!(
            "Fulcio certificate exchange failed ({status}): {}",
            lpm_registry::server_text(&text, &[oidc_token])
        )));
    }

    // Fulcio v1 with Accept: application/pem-certificate-chain returns
    // a raw PEM chain (multiple certs concatenated). If it returns JSON
    // instead, fall back to parsing the JSON response.
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    let response_text = read_response_body_capped(response, "Fulcio").await?;

    // Parse response — v2 returns JSON with PEM certs inside, v1 returns raw PEM.
    // Check content-type ONLY (not body text) to choose the parser, because v2 JSON
    // contains PEM strings that would falsely match "BEGIN CERTIFICATE".
    let pem_chain = content_type.contains("pem") && !content_type.contains("json");
    tracing::debug!(
        format = if pem_chain { "PEM chain" } else { "JSON" },
        response_len = response_text.len(),
        "Fulcio certificate response received"
    );
    let (cert_pem, cert_chain_der) = if pem_chain {
        let certs_pem = split_pem_chain(&response_text)
            .map_err(|error| fulcio_chain_refused(&error, oidc_token))?;
        if certs_pem.is_empty() {
            return Err(LpmError::ProvenanceSigning(
                "Fulcio returned empty certificate chain".into(),
            ));
        }
        let first_pem = certs_pem[0].clone();
        let ders = certs_pem
            .iter()
            .map(|pem| pem_to_der(pem))
            .collect::<Result<Vec<Vec<u8>>, _>>()
            .map_err(|error| fulcio_chain_refused(&error, oidc_token))?;
        (first_pem, ders)
    } else {
        // JSON response — parse certificate chain.
        //
        // Sigstore-bundle hygiene: ONLY accept the
        // `signedCertificateEmbeddedSct` response variant. The legacy
        // `signedCertificateDetachedSct` variant (Fulcio v1) returns
        // the cert chain plus a separate `signedCertificateTimestamp`
        // field — but the Sigstore Bundle v0.3 spec has no
        // first-class detached-SCT field, so any bundle built from
        // such a response would be signed-but-unverifiable at
        // install time (the install-side verifier requires embedded
        // SCTs per spec). Reject loudly instead of building an
        // unverifiable bundle.
        let result: serde_json::Value = serde_json::from_str(&response_text).map_err(|e| {
            LpmError::ProvenanceSigning(format!("Fulcio response parse error: {e}"))
        })?;

        if result.get("signedCertificateDetachedSct").is_some() {
            tracing::error!(
                target: "lpm_cli::sigstore",
                "Fulcio returned `signedCertificateDetachedSct` — Sigstore Bundle v0.3 \
                 has no first-class detached-SCT field, so a bundle built from this \
                 response would be unverifiable at install time"
            );
            return Err(LpmError::ProvenanceSigning(
                "Fulcio returned the legacy `signedCertificateDetachedSct` response variant; \
                     a Sigstore Bundle built from it would be unverifiable at install time \
                     (no embedded SCT). Update Fulcio to the v2 API that returns \
                     `signedCertificateEmbeddedSct`."
                    .into(),
            ));
        }

        let chain = result
            .get("signedCertificateEmbeddedSct")
            .and_then(|v| v.get("chain"))
            .and_then(|v| v.get("certificates"))
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                LpmError::ProvenanceSigning(format!(
                    "Fulcio response missing certificate chain: {}",
                    lpm_registry::server_text(&response_text, &[oidc_token])
                ))
            })?;

        let mut cert_pem = String::new();
        let mut cert_chain_der = Vec::new();

        for cert_val in chain {
            if let Some(cert_str) = cert_val.as_str() {
                if cert_pem.is_empty() {
                    cert_pem = cert_str.to_string();
                }
                let der = pem_to_der(cert_str)
                    .map_err(|error| fulcio_chain_refused(&error, oidc_token))?;
                cert_chain_der.push(der);
            }
        }

        if cert_pem.is_empty() {
            return Err(LpmError::ProvenanceSigning(
                "Fulcio returned empty certificate chain".into(),
            ));
        }

        (cert_pem, cert_chain_der)
    };

    Ok((cert_pem, cert_chain_der))
}

/// A certificate chain Fulcio sent that LPM can't use, as the PEM parser
/// described it. The parser quotes the lines it refused, which came from
/// Fulcio, so they're shown as any server text is.
fn fulcio_chain_refused(error: &str, oidc_token: &str) -> LpmError {
    LpmError::ProvenanceSigning(lpm_registry::server_text(error, &[oidc_token]))
}

/// Upload a signed DSSE envelope to Rekor transparency log.
///
/// POST https://rekor.sigstore.dev/api/v1/log/entries
async fn rekor_upload(
    rekor_url: &str,
    envelope: &DsseEnvelope,
    cert_pem: &str,
) -> Result<TlogEntry, LpmError> {
    let client = sigstore_http_client(rekor_url)?;

    use sha2::{Digest, Sha256};

    // Rekor intoto v0.0.2: envelope as JSON object with double-encoded payload/sig.
    let cert_b64 = BASE64.encode(cert_pem.as_bytes());
    let payload_double_b64 = BASE64.encode(envelope.payload.as_bytes());

    // Build signature entry — omit keyid if empty (Rekor strips it)
    let sig = &envelope.signatures[0];
    let sig_double_b64 = BASE64.encode(sig.sig.as_bytes());
    let mut sig_entry = serde_json::json!({
        "sig": &sig_double_b64,
        "publicKey": &cert_b64,
    });
    if !sig.keyid.is_empty() {
        sig_entry["keyid"] = serde_json::json!(&sig.keyid);
    }

    let rekor_envelope = serde_json::json!({
        "payloadType": &envelope.payload_type,
        "payload": &payload_double_b64,
        "signatures": [sig_entry],
    });

    // Compute required hashes
    // payloadHash: SHA-256 of the raw payload (before base64 encoding)
    let raw_payload = BASE64
        .decode(envelope.payload.as_bytes())
        .unwrap_or_default();
    let payload_hash = hex::encode(Sha256::digest(&raw_payload));

    // hash: SHA-256 of the canonicalized envelope (with publicKey included)
    let envelope_hash = {
        let canonical = serde_json::to_string(&rekor_envelope).unwrap_or_default();
        hex::encode(Sha256::digest(canonical.as_bytes()))
    };

    let body = serde_json::json!({
        "apiVersion": "0.0.2",
        "kind": "intoto",
        "spec": {
            "content": {
                "envelope": rekor_envelope,
                "hash": {
                    "algorithm": "sha256",
                    "value": envelope_hash,
                },
                "payloadHash": {
                    "algorithm": "sha256",
                    "value": payload_hash,
                },
            },
        },
    });

    let response = client
        .post(format!("{rekor_url}/api/v1/log/entries"))
        .header("Content-Type", "application/json")
        .json(&body)
        .send()
        .await
        .map_err(|e| {
            LpmError::Network(format!(
                "Rekor upload failed: {}",
                lpm_http::display_error(&e)
            ))
        })?;

    if !response.status().is_success() {
        let status = response.status();
        let text = read_response_body_capped(response, "Rekor")
            .await
            .unwrap_or_default();
        return Err(LpmError::ProvenanceSigning(format!(
            "Rekor transparency log upload failed ({status}): {}",
            lpm_registry::server_text(&text, &[])
        )));
    }

    let response_text = read_response_body_capped(response, "Rekor").await?;
    tlog_entry_from_rekor_response(&response_text).map_err(LpmError::ProvenanceSigning)
}

/// One entry as Rekor v1's API returns it from `POST /api/v1/log/entries`.
/// Every field read is required: Rekor sends them all, and a bundle that
/// lacks one wouldn't verify. Fields Rekor adds are ignored.
#[derive(serde::Deserialize)]
struct RekorApiEntry {
    /// The canonicalized entry body, base64-encoded.
    body: String,
    #[serde(rename = "integratedTime")]
    integrated_time: u64,
    /// Hex, where the bundle's log ID is base64.
    #[serde(rename = "logID")]
    log_id: String,
    /// The index across the log's shards.
    #[serde(rename = "logIndex")]
    log_index: u64,
    verification: RekorApiVerification,
}

#[derive(serde::Deserialize)]
struct RekorApiVerification {
    /// The SET, base64-encoded.
    #[serde(rename = "signedEntryTimestamp")]
    signed_entry_timestamp: String,
    #[serde(rename = "inclusionProof")]
    inclusion_proof: RekorApiInclusionProof,
}

/// Rekor v1's inclusion proof as its API returns it: hex hashes and a bare
/// checkpoint, where the bundle has base64 and `{"envelope": ...}`.
#[derive(serde::Deserialize)]
struct RekorApiInclusionProof {
    checkpoint: String,
    hashes: Vec<String>,
    /// The index in the shard's tree, not across the log.
    #[serde(rename = "logIndex")]
    log_index: u64,
    #[serde(rename = "rootHash")]
    root_hash: String,
    #[serde(rename = "treeSize")]
    tree_size: u64,
}

/// The bundle's transparency log entry for Rekor's response to an upload,
/// in the Sigstore bundle's encoding, as Sigstore's clients convert it.
///
/// The response must be whole and consistent, as the verifier will read it:
/// the SET present; the log ID and every hash the right length; the log
/// index and integrated time within the verifier's bounds; the audit path
/// leading from the logged body to the proof's root; and a well-formed
/// checkpoint stating the proof's tree. A bundle built from less wouldn't
/// verify, so the publish stops here instead.
fn tlog_entry_from_rekor_response(response: &str) -> Result<TlogEntry, String> {
    let entries: std::collections::BTreeMap<String, serde_json::Value> =
        serde_json::from_str(response).map_err(|e| {
            format!(
                "Rekor response parse error: {}",
                lpm_registry::json_error_without_values(&e)
            )
        })?;
    let mut entries = entries.into_values();
    let (Some(entry), None) = (entries.next(), entries.next()) else {
        return Err("Rekor's response doesn't carry exactly one entry".into());
    };
    let entry: RekorApiEntry = serde_json::from_value(entry).map_err(|e| {
        format!(
            "Rekor's response entry is incomplete or malformed: {}",
            lpm_registry::json_error_without_values(&e)
        )
    })?;

    let hash = |hex_hash: &str, what: &str| -> Result<Vec<u8>, String> {
        match hex::decode(hex_hash) {
            Ok(bytes) if bytes.len() == 32 => Ok(bytes),
            _ => Err(format!("Rekor's {what} is not a hex SHA-256 hash")),
        }
    };
    let log_id = hash(&entry.log_id, "log ID")?;
    // The verifier reads both as non-negative int64s, and the integrated
    // time as one it can place, before the year 10000.
    let log_index = i64::try_from(entry.log_index)
        .map_err(|_| "Rekor's log index is out of range".to_string())?;
    let integrated_time = i64::try_from(entry.integrated_time)
        .ok()
        .filter(|&seconds| lpm_common::Timestamp::from_unix_seconds(seconds).is_some())
        .ok_or_else(|| "Rekor's integrated time is out of range".to_string())?;
    let body = BASE64
        .decode(entry.body.as_bytes())
        .map_err(|e| format!("Rekor's entry body is not base64: {e}"))?;
    let header: crate::sigstore_verify::EntryHeader =
        serde_json::from_slice(&body).map_err(|e| {
            format!(
                "Rekor's entry body doesn't name its kind and version: {}",
                lpm_registry::json_error_without_values(&e)
            )
        })?;
    let signed_entry_timestamp = &entry.verification.signed_entry_timestamp;
    if BASE64
        .decode(signed_entry_timestamp.as_bytes())
        .map_or(true, |set| set.is_empty())
    {
        return Err("Rekor's response carries no signed entry timestamp".into());
    }

    let proof = &entry.verification.inclusion_proof;
    if proof.checkpoint.is_empty() {
        return Err("Rekor's inclusion proof carries no checkpoint".into());
    }
    let root_hash = hash(&proof.root_hash, "inclusion proof root")?;
    let hashes = proof
        .hashes
        .iter()
        .map(|sibling| hash(sibling, "inclusion proof hash"))
        .collect::<Result<Vec<_>, _>>()?;
    let computed_root = crate::sigstore_verify::inclusion_proof_root(
        &body,
        proof.log_index,
        proof.tree_size,
        &hashes,
    )
    .map_err(|e| format!("Rekor's inclusion proof doesn't fit its tree: {e}"))?;
    if computed_root != root_hash {
        return Err("Rekor's inclusion proof doesn't lead to its root".into());
    }
    let (checkpoint_size, checkpoint_root) =
        crate::sigstore_verify::unverified_tree_head(&proof.checkpoint)
            .map_err(|e| format!("Rekor's checkpoint is malformed: {e}"))?;
    if checkpoint_size != proof.tree_size || checkpoint_root != root_hash {
        return Err("Rekor's checkpoint is for another tree than its inclusion proof".into());
    }

    Ok(TlogEntry {
        log_index: log_index.to_string(),
        log_id: LogId {
            key_id: BASE64.encode(&log_id),
        },
        integrated_time: integrated_time.to_string(),
        kind_version: Some(KindVersion {
            kind: header.kind,
            version: header.api_version,
        }),
        inclusion_promise: Some(RekorInclusionPromise {
            signed_entry_timestamp: signed_entry_timestamp.clone(),
        }),
        inclusion_proof: Some(RekorInclusionProof {
            checkpoint: serde_json::json!({ "envelope": proof.checkpoint }),
            hashes: hashes
                .iter()
                .map(|sibling| BASE64.encode(sibling))
                .collect(),
            log_index: i64::try_from(proof.log_index)
                .map_err(|_| "Rekor's inclusion proof index is out of range".to_string())?,
            root_hash: BASE64.encode(&root_hash),
            tree_size: i64::try_from(proof.tree_size)
                .map_err(|_| "Rekor's inclusion proof tree size is out of range".to_string())?,
        }),
        verification: None,
        canonicalized_body: entry.body,
    })
}

/// Issuers whose JWTs we will accept the `sub` claim from. Fulcio is
/// the canonical signature verifier; this allowlist is a defense-in-
/// depth gate so that even a future bug that bypassed Fulcio would
/// still refuse to trust a JWT from a non-recognised issuer.
///
/// Listed exactly as the OIDC providers we support produce them:
/// - GitHub Actions: <https://token.actions.githubusercontent.com>
/// - GitLab CI:      <https://gitlab.com>
///
/// Tests use `extract_jwt_subject_with_issuers` with a wider set so
/// the wiremock-driven scenarios in this module's test suite continue
/// to work without leaking test-only issuers into the production
/// allowlist.
const ALLOWED_OIDC_ISSUERS: &[&str] = &[
    "https://token.actions.githubusercontent.com",
    "https://gitlab.com",
];

/// Extract the "sub" (subject) claim from a JWT without verifying the
/// signature — but only after the `iss` claim matches an allowlisted
/// issuer.
///
/// The subject is used as the proof-of-possession challenge for Fulcio
/// — we sign it with the ephemeral key to prove we control the
/// private key. M1: pre-fix this function decoded `sub` regardless of
/// who issued the token; a future change that started honouring the
/// `sub` outside the Fulcio flow (or any downstream consumer that
/// trusted the local decode) would have inherited that gap. The
/// allowlist gate closes the structural arm.
fn extract_jwt_subject(jwt: &str) -> Result<String, LpmError> {
    extract_jwt_subject_with_issuers(jwt, ALLOWED_OIDC_ISSUERS)
}

/// Same as [`extract_jwt_subject`] but with a caller-supplied issuer
/// allowlist. Reserved for `#[cfg(test)]` scenarios that need to
/// admit a wiremock issuer.
fn extract_jwt_subject_with_issuers(
    jwt: &str,
    allowed_issuers: &[&str],
) -> Result<String, LpmError> {
    let parts: Vec<&str> = jwt.split('.').collect();
    if parts.len() != 3 {
        return Err(LpmError::Oidc("invalid JWT format".into()));
    }

    // Decode the payload (second part) — JWT uses base64url encoding
    let payload_b64 = parts[1];
    // Pad to multiple of 4 for standard base64
    let padded = match payload_b64.len() % 4 {
        2 => format!("{payload_b64}=="),
        3 => format!("{payload_b64}="),
        _ => payload_b64.to_string(),
    };
    // JWT uses base64url (- instead of +, _ instead of /)
    let standard_b64 = padded.replace('-', "+").replace('_', "/");

    let payload_bytes = BASE64
        .decode(standard_b64.as_bytes())
        .map_err(|e| LpmError::Oidc(format!("failed to decode JWT payload: {e}")))?;

    let payload: serde_json::Value = serde_json::from_slice(&payload_bytes)
        .map_err(|e| LpmError::Oidc(format!("failed to parse JWT payload: {e}")))?;

    // M1: the issuer allowlist gate. Reject a JWT whose `iss` claim is
    // absent OR not in the allowlist BEFORE returning the unverified
    // `sub`. Fulcio remains the canonical signature verifier; this is
    // defense-in-depth.
    let iss = payload
        .get("iss")
        .and_then(|v| v.as_str())
        .ok_or_else(|| LpmError::Oidc("JWT missing 'iss' claim".into()))?;
    if !allowed_issuers.contains(&iss) {
        return Err(LpmError::Oidc(
            "the JWT's issuer is not in the allowlist of CI identity providers".into(),
        ));
    }

    payload
        .get("sub")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| LpmError::Oidc("JWT missing 'sub' claim".into()))
}

/// Decode a single PEM-encoded `CERTIFICATE` block to DER bytes.
///
/// Strict parser: rejects PEMs whose label is anything other than
/// `CERTIFICATE` (so a `PRIVATE KEY` or `SIGNATURE` block can't sneak
/// past as a cert), refuses any non-blank content between the END
/// marker and EOF, and refuses any other `-----LABEL-----` line inside
/// the body. The previous implementation simply stripped every line
/// starting with `-----` and base64-decoded the rest, which let a
/// hostile Fulcio response smuggle bytes into the DER by interleaving
/// extra labels or trailing content.
pub(crate) fn pem_to_der(pem: &str) -> Result<Vec<u8>, String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";

    let mut lines = pem.lines();

    let begin = lines
        .by_ref()
        .map(str::trim_end)
        .find(|l| !l.is_empty())
        .ok_or_else(|| "PEM input is empty".to_owned())?;
    if begin != BEGIN {
        return Err(format!("expected `{BEGIN}`, got `{begin}`"));
    }

    let mut body = String::new();
    let mut saw_end = false;
    for line in lines.by_ref() {
        let trimmed = line.trim_end();
        if trimmed == END {
            saw_end = true;
            break;
        }
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("-----") {
            return Err(format!(
                "unexpected PEM marker inside CERTIFICATE body: `{trimmed}`"
            ));
        }
        body.push_str(trimmed);
    }
    if !saw_end {
        return Err(format!("missing `{END}` marker"));
    }

    for line in lines {
        if !line.trim().is_empty() {
            return Err(format!(
                "unexpected content after `{END}`: `{}`",
                line.trim_end()
            ));
        }
    }

    BASE64
        .decode(body.as_bytes())
        .map_err(|e| format!("invalid PEM certificate base64: {e}"))
}

/// Split a PEM chain (multiple `CERTIFICATE` blocks concatenated) into
/// individual PEM strings, each still terminated by its `-----END
/// CERTIFICATE-----` marker so it parses cleanly through [`pem_to_der`].
///
/// Strict parser: requires the BEGIN / END markers to appear on their
/// own line (no substring match), refuses any non-blank content between
/// blocks, and refuses a nested BEGIN or stray END marker. The previous
/// implementation accepted lines that merely *contained* the marker
/// substring, allowing a hostile Fulcio response to interleave content
/// into the chain.
fn split_pem_chain(text: &str) -> Result<Vec<String>, String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";

    let mut certs = Vec::new();
    let mut current = String::new();
    let mut in_cert = false;

    for line in text.lines() {
        let trimmed = line.trim_end();
        if trimmed == BEGIN {
            if in_cert {
                return Err("nested `-----BEGIN CERTIFICATE-----` in PEM chain".into());
            }
            in_cert = true;
            current.clear();
            current.push_str(line);
            current.push('\n');
        } else if trimmed == END {
            if !in_cert {
                return Err("stray `-----END CERTIFICATE-----` in PEM chain".into());
            }
            current.push_str(line);
            current.push('\n');
            certs.push(std::mem::take(&mut current));
            in_cert = false;
        } else if in_cert {
            current.push_str(line);
            current.push('\n');
        } else if !trimmed.is_empty() {
            return Err(format!(
                "unexpected content outside PEM block in chain: `{trimmed}`"
            ));
        }
    }

    if in_cert {
        return Err("unterminated `-----BEGIN CERTIFICATE-----` in PEM chain".into());
    }

    Ok(certs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_to_der_basic() {
        let pem = "-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----";
        let der = pem_to_der(pem).unwrap();
        assert_eq!(der, b"abc");
    }

    #[test]
    fn pem_to_der_rejects_private_key_label() {
        let pem = "-----BEGIN PRIVATE KEY-----\nYWJj\n-----END PRIVATE KEY-----";
        let err = pem_to_der(pem).expect_err("non-CERTIFICATE label must be rejected");
        assert!(
            err.contains("expected `-----BEGIN CERTIFICATE-----`"),
            "got: {err}"
        );
    }

    #[test]
    fn pem_to_der_rejects_unexpected_marker_inside_body() {
        let pem = "-----BEGIN CERTIFICATE-----\nYWJj\n-----BEGIN SIGNATURE-----\nZGVm\n-----END CERTIFICATE-----";
        let err = pem_to_der(pem).expect_err("nested marker must be rejected");
        assert!(
            err.contains("unexpected PEM marker inside CERTIFICATE body"),
            "got: {err}"
        );
    }

    #[test]
    fn pem_to_der_rejects_trailing_content_after_end_marker() {
        let pem = "-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\nZGVm";
        let err = pem_to_der(pem).expect_err("trailing content must be rejected");
        assert!(err.contains("unexpected content after"), "got: {err}");
    }

    #[test]
    fn pem_to_der_rejects_missing_end_marker() {
        let pem = "-----BEGIN CERTIFICATE-----\nYWJj\n";
        let err = pem_to_der(pem).expect_err("missing END must be rejected");
        assert!(err.contains("missing"), "got: {err}");
    }

    #[test]
    fn pem_to_der_rejects_empty_input() {
        let err = pem_to_der("").expect_err("empty input must be rejected");
        assert!(err.contains("PEM input is empty"), "got: {err}");
    }

    #[test]
    fn pem_to_der_ignores_leading_blank_lines() {
        let pem = "\n\n-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n";
        assert_eq!(pem_to_der(pem).unwrap(), b"abc");
    }

    #[test]
    fn split_pem_chain_handles_concatenated_blocks() {
        let chain = format!("{PEM_CERT_LEAF}{PEM_CERT_INTERMEDIATE}{PEM_CERT_ROOT}");
        let certs = split_pem_chain(&chain).unwrap();
        assert_eq!(certs.len(), 3);
        assert_eq!(pem_to_der(&certs[0]).unwrap(), b"abc");
        assert_eq!(pem_to_der(&certs[1]).unwrap(), b"def");
        assert_eq!(pem_to_der(&certs[2]).unwrap(), b"ghi");
    }

    #[test]
    fn split_pem_chain_rejects_content_between_blocks() {
        // Hostile-server smuggling case: extra base64 between an END
        // and the next BEGIN that the lax parser would have silently
        // ignored. Strict parser refuses.
        let chain = format!("{PEM_CERT_LEAF}smuggled-line\n{PEM_CERT_INTERMEDIATE}");
        let err = split_pem_chain(&chain).expect_err("inter-block content must be rejected");
        assert!(
            err.contains("unexpected content outside PEM block"),
            "got: {err}"
        );
    }

    #[test]
    fn split_pem_chain_rejects_stray_end_marker() {
        let chain = "-----END CERTIFICATE-----\n";
        let err = split_pem_chain(chain).expect_err("stray END must be rejected");
        assert!(err.contains("stray"), "got: {err}");
    }

    #[test]
    fn split_pem_chain_rejects_nested_begin_marker() {
        let chain = "-----BEGIN CERTIFICATE-----\nYWJj\n-----BEGIN CERTIFICATE-----\nZGVm\n-----END CERTIFICATE-----\n";
        let err = split_pem_chain(chain).expect_err("nested BEGIN must be rejected");
        assert!(err.contains("nested"), "got: {err}");
    }

    #[test]
    fn split_pem_chain_rejects_unterminated_block() {
        let chain = "-----BEGIN CERTIFICATE-----\nYWJj\n";
        let err = split_pem_chain(chain).expect_err("missing END must be rejected");
        assert!(err.contains("unterminated"), "got: {err}");
    }

    #[test]
    fn split_pem_chain_rejects_substring_marker_match() {
        // Old parser used `line.contains("BEGIN CERTIFICATE")`, which
        // would treat `# BEGIN CERTIFICATE comment` as a block opener.
        // Strict parser only matches the exact marker line.
        let chain = "# BEGIN CERTIFICATE — this is a comment\n";
        let err =
            split_pem_chain(chain).expect_err("substring match must be rejected as out-of-block");
        assert!(
            err.contains("unexpected content outside PEM block"),
            "got: {err}"
        );
    }

    #[test]
    fn split_pem_chain_empty_input_yields_no_certs() {
        let certs = split_pem_chain("").unwrap();
        assert!(certs.is_empty());
    }

    #[test]
    fn dsse_envelope_serializes() {
        let envelope = DsseEnvelope {
            payload_type: "application/vnd.in-toto+json".into(),
            payload: "eyJ0ZXN0IjogdHJ1ZX0=".into(),
            signatures: vec![DsseSignature {
                keyid: String::new(),
                sig: "c2lnbmF0dXJl".into(),
            }],
        };

        let json = serde_json::to_value(&envelope).unwrap();
        assert_eq!(json["payloadType"], "application/vnd.in-toto+json");
        assert_eq!(json["signatures"][0]["sig"], "c2lnbmF0dXJl");
    }

    #[test]
    fn internal_test_sigstore_endpoint_accepts_loopback_http_origin() {
        let endpoint = validate_internal_test_sigstore_endpoint(
            "LPM_INTERNAL_TEST_SIGSTORE_FULCIO_URL",
            "http://127.0.0.1:12345/".into(),
        )
        .expect("loopback http endpoint must be accepted");
        assert_eq!(endpoint, "http://127.0.0.1:12345");
    }

    #[test]
    fn internal_test_sigstore_endpoint_accepts_ipv6_loopback_http_origin() {
        let endpoint = validate_internal_test_sigstore_endpoint(
            "LPM_INTERNAL_TEST_SIGSTORE_FULCIO_URL",
            "http://[::1]:12345/".into(),
        )
        .expect("IPv6 loopback http endpoint must be accepted");
        assert_eq!(endpoint, "http://[::1]:12345");
    }

    #[test]
    fn internal_test_sigstore_endpoint_rejects_localhost_hostname() {
        let err = validate_internal_test_sigstore_endpoint(
            "LPM_INTERNAL_TEST_SIGSTORE_FULCIO_URL",
            "http://localhost:12345".into(),
        )
        .expect_err("hostnames must not cross the numeric loopback boundary");
        assert!(format!("{err}").contains("numeric loopback"), "got: {err}");
    }

    #[test]
    fn internal_test_sigstore_endpoint_rejects_non_loopback_host() {
        let err = validate_internal_test_sigstore_endpoint(
            "LPM_INTERNAL_TEST_SIGSTORE_FULCIO_URL",
            "http://fulcio.sigstore.dev".into(),
        )
        .expect_err("non-loopback endpoint must be rejected");
        assert!(format!("{err}").contains("numeric loopback"), "got: {err}");
    }

    #[cfg(feature = "internal-test-sigstore-mock")]
    #[test]
    fn internal_test_sigstore_endpoints_must_be_set_together() {
        let _env = lpm_cli_test_support::test_env::ScopedEnv::update([
            (
                INTERNAL_TEST_SIGSTORE_FULCIO_URL_ENV,
                Some("http://localhost:1234".into()),
            ),
            (INTERNAL_TEST_SIGSTORE_REKOR_URL_ENV, None),
        ]);
        let err = match SigstoreEndpoints::from_internal_test_env() {
            Ok(_) => panic!("one-sided endpoint config must reject"),
            Err(err) => err,
        };
        assert!(
            format!("{err}").contains("must be set together"),
            "got: {err}"
        );
    }

    #[cfg(not(feature = "internal-test-sigstore-mock"))]
    #[tokio::test]
    async fn default_build_rejects_reserved_fulcio_endpoint_before_token_parsing() {
        let _env = lpm_cli_test_support::test_env::ScopedEnv::update([
            (
                "LPM_INTERNAL_TEST_SIGSTORE_FULCIO_URL",
                Some("http://127.0.0.1:1234".into()),
            ),
            ("LPM_INTERNAL_TEST_SIGSTORE_REKOR_URL", None),
        ]);
        let err = match sign_and_record("not-a-jwt", b"{}").await {
            Ok(_) => panic!("a normal binary must reject reserved test endpoints"),
            Err(err) => err,
        };
        assert!(
            format!("{err}").contains("internal-test-sigstore-mock"),
            "reserved endpoint must fail before token parsing, got: {err}"
        );
    }

    #[cfg(not(feature = "internal-test-sigstore-mock"))]
    #[tokio::test]
    async fn default_build_rejects_reserved_rekor_endpoint_before_token_parsing() {
        let _env = lpm_cli_test_support::test_env::ScopedEnv::update([
            ("LPM_INTERNAL_TEST_SIGSTORE_FULCIO_URL", None),
            (
                "LPM_INTERNAL_TEST_SIGSTORE_REKOR_URL",
                Some("http://127.0.0.1:1234".into()),
            ),
        ]);
        let err = match sign_and_record("not-a-jwt", b"{}").await {
            Ok(_) => panic!("a normal binary must reject reserved test endpoints"),
            Err(err) => err,
        };
        assert!(
            format!("{err}").contains("internal-test-sigstore-mock"),
            "reserved endpoint must fail before token parsing, got: {err}"
        );
    }

    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use wiremock::matchers::{method, path as match_path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // ─── Fixture helpers ──────────────────────────────────────────

    const PEM_CERT_LEAF: &str = "-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n";
    const PEM_CERT_INTERMEDIATE: &str =
        "-----BEGIN CERTIFICATE-----\nZGVm\n-----END CERTIFICATE-----\n";
    const PEM_CERT_ROOT: &str = "-----BEGIN CERTIFICATE-----\nZ2hp\n-----END CERTIFICATE-----\n";

    fn make_jwt(payload_json: &str) -> String {
        let header_b64 = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
        let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(b"fake-sig-not-verified");
        format!("{header_b64}.{payload_b64}.{sig_b64}")
    }

    fn dsse_fixture() -> DsseEnvelope {
        DsseEnvelope {
            payload_type: "application/vnd.in-toto+json".into(),
            payload: BASE64.encode(b"{}"),
            signatures: vec![DsseSignature {
                keyid: String::new(),
                sig: BASE64.encode(b"sig-bytes"),
            }],
        }
    }

    // ─── Fulcio response parsing ──────────────────────────────────

    #[tokio::test]
    async fn numeric_loopback_sigstore_request_bypasses_proxy_environment() {
        // Every HTTP client this process builds while the proxy variables
        // are set would send its requests to the proxy.
        if !lpm_cli_test_support::test_env::alone_in_a_process(
            "sigstore::tests::numeric_loopback_sigstore_request_bypasses_proxy_environment",
        ) {
            return;
        }
        let origin = MockServer::start().await;
        Mock::given(method("POST"))
            .and(match_path("/api/v2/signingCert"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(
                PEM_CERT_LEAF.as_bytes().to_vec(),
                "application/pem-certificate-chain",
            ))
            .expect(1)
            .mount(&origin)
            .await;
        let proxy = MockServer::start().await;
        let proxy_url = std::ffi::OsString::from(proxy.uri());
        let _env = lpm_cli_test_support::test_env::ScopedEnv::update([
            ("HTTP_PROXY", Some(proxy_url.clone())),
            ("HTTPS_PROXY", Some(proxy_url.clone())),
            ("ALL_PROXY", Some(proxy_url.clone())),
            ("http_proxy", Some(proxy_url.clone())),
            ("https_proxy", Some(proxy_url.clone())),
            ("all_proxy", Some(proxy_url)),
            ("NO_PROXY", None),
            ("no_proxy", None),
        ]);

        let result = fulcio_get_certificate(&origin.uri(), "tok", "key-pem", "proof").await;

        assert!(
            result.is_ok(),
            "loopback request used the proxy: {result:?}"
        );
        let proxy_requests = proxy
            .received_requests()
            .await
            .expect("proxy request log must be available");
        assert!(
            proxy_requests.is_empty(),
            "loopback request reached the configured proxy"
        );
    }

    #[tokio::test]
    async fn fulcio_parses_pem_chain_single_cert() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(match_path("/api/v2/signingCert"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(
                PEM_CERT_LEAF.as_bytes().to_vec(),
                "application/pem-certificate-chain",
            ))
            .expect(1)
            .mount(&server)
            .await;

        let (pem, ders) = fulcio_get_certificate(&server.uri(), "tok", "key-pem", "proof")
            .await
            .expect("expected success");
        assert_eq!(pem, PEM_CERT_LEAF);
        assert_eq!(ders.len(), 1);
        assert_eq!(ders[0], b"abc");
    }

    #[tokio::test]
    async fn fulcio_parses_pem_chain_multi_cert() {
        let server = MockServer::start().await;
        let chain = format!("{PEM_CERT_LEAF}{PEM_CERT_INTERMEDIATE}{PEM_CERT_ROOT}");
        Mock::given(method("POST"))
            .and(match_path("/api/v2/signingCert"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_raw(chain.into_bytes(), "application/pem-certificate-chain"),
            )
            .mount(&server)
            .await;

        let (leaf_pem, ders) = fulcio_get_certificate(&server.uri(), "tok", "key", "proof")
            .await
            .expect("expected success");
        assert_eq!(leaf_pem, PEM_CERT_LEAF);
        assert_eq!(ders.len(), 3);
        assert_eq!(ders[0], b"abc");
        assert_eq!(ders[1], b"def");
        assert_eq!(ders[2], b"ghi");
    }

    #[tokio::test]
    async fn fulcio_parses_json_embedded_sct() {
        let server = MockServer::start().await;
        let body = serde_json::json!({
            "signedCertificateEmbeddedSct": {
                "chain": {
                    "certificates": [PEM_CERT_LEAF, PEM_CERT_INTERMEDIATE]
                }
            }
        });
        Mock::given(method("POST"))
            .and(match_path("/api/v2/signingCert"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .set_body_json(body),
            )
            .mount(&server)
            .await;

        let (leaf_pem, ders) = fulcio_get_certificate(&server.uri(), "tok", "key", "proof")
            .await
            .expect("expected success");
        assert_eq!(leaf_pem, PEM_CERT_LEAF);
        assert_eq!(ders.len(), 2);
    }

    #[tokio::test]
    async fn fulcio_rejects_detached_sct_response_because_bundle_cannot_persist_scts() {
        // hygiene: a Fulcio response carrying the legacy
        // `signedCertificateDetachedSct` variant returns the cert
        // chain plus a separate `signedCertificateTimestamp`, but the
        // Sigstore Bundle v0.3 spec has no first-class detached-SCT
        // field. Accepting this would let publish build an
        // unverifiable bundle (install-side verifier requires
        // embedded SCTs). Reject loudly.
        let server = MockServer::start().await;
        let body = serde_json::json!({
            "signedCertificateDetachedSct": {
                "chain": {
                    "certificates": [PEM_CERT_LEAF]
                },
                "signedCertificateTimestamp": "<some-base64>"
            }
        });
        Mock::given(method("POST"))
            .and(match_path("/api/v2/signingCert"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .set_body_json(body),
            )
            .mount(&server)
            .await;

        let err = fulcio_get_certificate(&server.uri(), "tok", "key", "proof")
            .await
            .expect_err("legacy detached-SCT response must reject");
        assert!(
            format!("{err}").contains("signedCertificateDetachedSct"),
            "expected detached-SCT diagnostic, got: {err}"
        );
    }

    #[tokio::test]
    async fn fulcio_json_with_neither_chain_key_errors() {
        let server = MockServer::start().await;
        let body = serde_json::json!({"someOtherShape": {}});
        Mock::given(method("POST"))
            .and(match_path("/api/v2/signingCert"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .set_body_json(body),
            )
            .mount(&server)
            .await;

        let err = fulcio_get_certificate(&server.uri(), "tok", "key", "proof")
            .await
            .expect_err("expected error");
        let msg = format!("{err}");
        assert!(msg.contains("missing certificate chain"), "got: {msg}");
    }

    #[tokio::test]
    async fn fulcio_pem_empty_chain_errors() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(match_path("/api/v2/signingCert"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(
                b"(no certs here)".to_vec(),
                "application/pem-certificate-chain",
            ))
            .mount(&server)
            .await;

        let err = fulcio_get_certificate(&server.uri(), "tok", "key", "proof")
            .await
            .expect_err("expected error");
        let msg = format!("{err}");
        // Strict parser rejects the stray `(no certs here)` line as
        // out-of-block content rather than reaching the "empty chain"
        // arm below it. Either rejection is the right outcome; the
        // assertion pins the stricter one.
        assert!(
            msg.contains("unexpected content outside PEM block"),
            "got: {msg}"
        );
    }

    #[tokio::test]
    async fn fulcio_http_500_errors_with_status() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(match_path("/api/v2/signingCert"))
            .respond_with(ResponseTemplate::new(500).set_body_string("upstream broken"))
            .mount(&server)
            .await;

        let err = fulcio_get_certificate(&server.uri(), "tok", "key", "proof")
            .await
            .expect_err("expected error");
        let msg = format!("{err}");
        assert!(msg.contains("500"), "expected status echoed, got: {msg}");
        assert!(
            msg.contains("upstream broken"),
            "expected body echoed, got: {msg}"
        );
    }

    #[tokio::test]
    async fn fulcio_refusal_leaves_the_reflected_identity_token_out() {
        let server = MockServer::start().await;
        let identity_token = "ci-identity-token-secret";
        Mock::given(method("POST"))
            .and(match_path("/api/v2/signingCert"))
            .respond_with(ResponseTemplate::new(401).set_body_string(format!(
                "invalid token {identity_token} (as %22{identity_token}%22)\n{}",
                "x".repeat(4096)
            )))
            .mount(&server)
            .await;

        let err = fulcio_get_certificate(&server.uri(), identity_token, "key", "proof")
            .await
            .expect_err("expected error");

        let msg = err.to_string();
        assert!(
            !msg.contains(identity_token),
            "identity token leaked: {msg}"
        );
        assert!(!msg.contains('\n'), "{msg}");
        assert!(msg.len() < 1024, "Fulcio's whole body was echoed: {msg}");
        assert!(msg.contains("invalid token <redacted>"), "{msg}");
        assert_eq!(err.error_code(), "provenance_signing", "{err}");
    }

    #[tokio::test]
    async fn fulcio_answer_without_a_chain_leaves_the_reflected_identity_token_out() {
        let server = MockServer::start().await;
        let identity_token = "ci-identity-token-secret";
        Mock::given(method("POST"))
            .and(match_path("/api/v2/signingCert"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .set_body_json(serde_json::json!({ "echo": identity_token })),
            )
            .mount(&server)
            .await;

        let err = fulcio_get_certificate(&server.uri(), identity_token, "key", "proof")
            .await
            .expect_err("expected error");

        let msg = err.to_string();
        assert!(
            !msg.contains(identity_token),
            "identity token leaked: {msg}"
        );
        assert!(msg.contains("missing certificate chain"), "{msg}");
        assert_eq!(err.error_code(), "provenance_signing", "{err}");
    }

    #[tokio::test]
    async fn fulcio_json_content_type_with_begin_certificate_body_picks_json_branch() {
        // Regression guard for the comment at the content-type-check site:
        // "Check content-type ONLY (not body text) to choose the parser,
        //  because v2 JSON contains PEM strings that would falsely match
        //  'BEGIN CERTIFICATE'." A JSON-typed response whose embedded
        //  PEM string contains the marker must still parse as JSON.
        let server = MockServer::start().await;
        let body = serde_json::json!({
            "signedCertificateEmbeddedSct": {
                "chain": {
                    "certificates": [PEM_CERT_LEAF]
                }
            }
        });
        Mock::given(method("POST"))
            .and(match_path("/api/v2/signingCert"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .set_body_json(body),
            )
            .mount(&server)
            .await;

        let (pem, ders) = fulcio_get_certificate(&server.uri(), "tok", "key", "proof")
            .await
            .expect("expected JSON-branch parse");
        assert_eq!(pem, PEM_CERT_LEAF);
        assert_eq!(ders.len(), 1);
    }

    // ─── Rekor response parsing ───────────────────────────────────

    /// LPM's v0.84.0 release entry as Rekor v1's API returns it.
    fn real_rekor_response() -> serde_json::Value {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/rekor_api/v1-entry-lpm-release-v0.84.0.json");
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    /// The response's one entry.
    fn entry_of(response: &mut serde_json::Value) -> &mut serde_json::Value {
        response
            .as_object_mut()
            .unwrap()
            .values_mut()
            .next()
            .unwrap()
    }

    async fn rekor_answering(response: serde_json::Value) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(match_path("/api/v1/log/entries"))
            .respond_with(ResponseTemplate::new(201).set_body_json(response))
            .mount(&server)
            .await;
        server
    }

    #[tokio::test]
    async fn rekor_upload_writes_rekors_response_in_the_bundles_encoding() {
        // Rekor's API gives hex IDs and hashes, a bare checkpoint, and the
        // SET and proof under `verification`; the bundle has base64,
        // `{"envelope": ...}`, int64s as strings, and both on the entry.
        let server = rekor_answering(real_rekor_response()).await;
        let entry = rekor_upload(&server.uri(), &dsse_fixture(), "cert-pem")
            .await
            .expect("a whole Rekor response makes an entry");
        let json = serde_json::to_value(&entry).unwrap();
        assert_eq!(json["logIndex"], "3637620348");
        assert_eq!(json["integratedTime"], "1793592285");
        assert_eq!(
            json["logId"]["keyId"],
            "wNI9atQGlz+VWfO6LRygH4QUfY/8W4RFwiT5i5WRgB0="
        );
        assert_eq!(
            json["kindVersion"],
            serde_json::json!({"kind": "dsse", "version": "0.0.1"})
        );
        let mut response = real_rekor_response();
        assert_eq!(
            json["inclusionPromise"]["signedEntryTimestamp"],
            entry_of(&mut response)["verification"]["signedEntryTimestamp"]
        );
        let proof = &json["inclusionProof"];
        assert_eq!(proof["logIndex"], "3515716086");
        assert_eq!(proof["treeSize"], "3995884690");
        assert!(
            proof["checkpoint"]["envelope"]
                .as_str()
                .unwrap()
                .starts_with("rekor.sigstore.dev - ")
        );
        let hashes = proof["hashes"].as_array().unwrap();
        assert_eq!(hashes.len(), 32);
        for hash in hashes.iter().chain([&proof["rootHash"]]) {
            assert_eq!(BASE64.decode(hash.as_str().unwrap()).unwrap().len(), 32);
        }
        assert!(
            json.get("verification").is_none(),
            "the bundle must not carry Rekor's API envelope"
        );
    }

    #[test]
    fn a_converted_rekor_response_verifies_against_sigstores_trust_root() {
        // The SET and the checkpoint are Rekor's signatures over the
        // converted fields, so they verify only if the conversion kept
        // what Rekor signed.
        let entry = tlog_entry_from_rekor_response(&real_rekor_response().to_string()).unwrap();
        let trust = crate::sigstore_verify::trust_root().unwrap();
        let integrated = crate::sigstore_verify::verify_rekor_set(
            &entry,
            &trust.rekor_keys,
            crate::sigstore_verify::RekorInclusionProofPolicy::RequireSet,
        )
        .unwrap();
        assert_eq!(
            integrated,
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_793_592_285)
        );
        crate::sigstore_verify::verify_inclusion_proof(&entry, &trust.rekor_keys).unwrap();
    }

    #[test]
    fn a_converted_rekor_response_has_sigstore_js_fields_and_its_refetched_proof_in_shape() {
        // The release bundle holds this entry as sigstore-js converted
        // Rekor's response to the upload. The response here was fetched
        // later: Rekor signed its SET afresh, and its proof is against a
        // larger tree, so those match in shape only.
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/sigstore_bundles/21-real-lpm-release-v0.84.0.json");
        let bundle: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let written = &bundle["verificationMaterial"]["tlogEntries"][0];
        let converted = serde_json::to_value(
            tlog_entry_from_rekor_response(&real_rekor_response().to_string()).unwrap(),
        )
        .unwrap();
        for field in [
            "logIndex",
            "logId",
            "kindVersion",
            "integratedTime",
            "canonicalizedBody",
        ] {
            assert_eq!(converted[field], written[field], "{field}");
        }
        let mut response = real_rekor_response();
        assert_eq!(
            converted["inclusionPromise"]["signedEntryTimestamp"],
            entry_of(&mut response)["verification"]["signedEntryTimestamp"]
        );
        assert_eq!(
            json_kind(&written["inclusionPromise"]["signedEntryTimestamp"]),
            "string"
        );
        for field in ["logIndex", "treeSize", "rootHash", "hashes", "checkpoint"] {
            assert_eq!(
                json_kind(&converted["inclusionProof"][field]),
                json_kind(&written["inclusionProof"][field]),
                "inclusionProof.{field}"
            );
        }
    }

    fn json_kind(value: &serde_json::Value) -> &'static str {
        match value {
            serde_json::Value::Null => "null",
            serde_json::Value::Bool(_) => "bool",
            serde_json::Value::Number(_) => "number",
            serde_json::Value::String(_) => "string",
            serde_json::Value::Array(_) => "array",
            serde_json::Value::Object(_) => "object",
        }
    }

    /// Rekor's response to an `intoto` 0.0.2 upload, as LPM's publish path
    /// sends, logged as the first entry of a new shard: a one-leaf tree,
    /// whose audit path is empty.
    fn first_entry_in_a_shard() -> serde_json::Value {
        use sha2::Digest as _;
        let body = br#"{"apiVersion":"0.0.2","kind":"intoto","spec":{}}"#;
        let mut leaf = sha2::Sha256::new();
        leaf.update([0x00]);
        leaf.update(body);
        let leaf = leaf.finalize();
        serde_json::json!({
            "uuid": {
                "body": BASE64.encode(body),
                "integratedTime": 1_793_592_285_u64,
                "logID": "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d",
                "logIndex": 3_637_620_348_u64,
                "verification": {
                    "signedEntryTimestamp": BASE64.encode(b"set"),
                    "inclusionProof": {
                        "checkpoint": format!(
                            "rekor.sigstore.dev - 1\n1\n{}\n\n\u{2014} rekor.sigstore.dev wNI9agE=\n",
                            BASE64.encode(leaf)
                        ),
                        "hashes": [],
                        "logIndex": 0,
                        "rootHash": hex::encode(leaf),
                        "treeSize": 1
                    }
                }
            }
        })
    }

    #[test]
    fn a_rekor_response_for_the_first_intoto_entry_of_a_shard_converts() {
        let entry = tlog_entry_from_rekor_response(&first_entry_in_a_shard().to_string()).unwrap();
        let json = serde_json::to_value(&entry).unwrap();
        assert_eq!(
            json["kindVersion"],
            serde_json::json!({"kind": "intoto", "version": "0.0.2"})
        );
        assert_eq!(json["inclusionProof"]["hashes"], serde_json::json!([]));
        assert_eq!(json["inclusionProof"]["logIndex"], "0");
        assert_eq!(json["inclusionProof"]["treeSize"], "1");
    }

    #[test]
    fn a_rekor_response_that_would_not_make_a_verifiable_bundle_is_refused() {
        type Change = fn(&mut serde_json::Value);
        let remove = |value: &mut serde_json::Value, field: &str| {
            value.as_object_mut().unwrap().remove(field);
        };
        let cases: [(&str, Change, &str); 23] = [
            (
                "a checkpoint for a tree of another root",
                |entry| {
                    let proof = &entry["verification"]["inclusionProof"];
                    let root = hex::decode(proof["rootHash"].as_str().unwrap()).unwrap();
                    let other = [0x55_u8; 32];
                    let checkpoint = proof["checkpoint"].as_str().unwrap().replacen(
                        &BASE64.encode(root),
                        &BASE64.encode(other),
                        1,
                    );
                    entry["verification"]["inclusionProof"]["checkpoint"] =
                        serde_json::json!(checkpoint);
                },
                "for another tree",
            ),
            (
                "a checkpoint with a malformed signature line",
                |entry| {
                    let checkpoint = format!(
                        "{}\u{2014} witness.example wNI9ag==\n",
                        entry["verification"]["inclusionProof"]["checkpoint"]
                            .as_str()
                            .unwrap()
                    );
                    entry["verification"]["inclusionProof"]["checkpoint"] =
                        serde_json::json!(checkpoint);
                },
                "checkpoint is malformed",
            ),
            (
                "an index past int64",
                |entry| entry["logIndex"] = serde_json::json!(9_223_372_036_854_775_808_u64),
                "log index is out of range",
            ),
            (
                "a checkpoint for another tree",
                |entry| {
                    let checkpoint = entry["verification"]["inclusionProof"]["checkpoint"]
                        .as_str()
                        .unwrap()
                        .replacen("\n3995884690\n", "\n3995884691\n", 1);
                    entry["verification"]["inclusionProof"]["checkpoint"] =
                        serde_json::json!(checkpoint);
                },
                "for another tree",
            ),
            (
                "no index across the log",
                |entry| {
                    entry.as_object_mut().unwrap().remove("logIndex");
                },
                "incomplete or malformed",
            ),
            (
                "no integrated time",
                |entry| {
                    entry.as_object_mut().unwrap().remove("integratedTime");
                },
                "incomplete or malformed",
            ),
            (
                "no log ID",
                |entry| {
                    entry.as_object_mut().unwrap().remove("logID");
                },
                "incomplete or malformed",
            ),
            (
                "no body",
                |entry| {
                    entry.as_object_mut().unwrap().remove("body");
                },
                "incomplete or malformed",
            ),
            (
                "a negative index",
                |entry| entry["logIndex"] = serde_json::json!(-1),
                "incomplete or malformed",
            ),
            (
                "an integrated time in the year 10000",
                |entry| entry["integratedTime"] = serde_json::json!(253_402_300_800_i64),
                "integrated time is out of range",
            ),
            (
                "a SET that isn't base64",
                |entry| {
                    entry["verification"]["signedEntryTimestamp"] = serde_json::json!("not!base64")
                },
                "no signed entry timestamp",
            ),
            (
                "a hash too short",
                |entry| {
                    entry["verification"]["inclusionProof"]["hashes"][0] = serde_json::json!("aa")
                },
                "not a hex SHA-256 hash",
            ),
            (
                "an index outside the tree",
                |entry| {
                    let size = entry["verification"]["inclusionProof"]["treeSize"].clone();
                    entry["verification"]["inclusionProof"]["logIndex"] = size;
                },
                "doesn't fit its tree",
            ),
            (
                "no SET",
                |entry| {
                    entry["verification"]
                        .as_object_mut()
                        .unwrap()
                        .remove("signedEntryTimestamp");
                },
                "incomplete or malformed",
            ),
            (
                "an empty SET",
                |entry| entry["verification"]["signedEntryTimestamp"] = serde_json::json!(""),
                "no signed entry timestamp",
            ),
            (
                "no proof",
                |entry| {
                    entry["verification"]
                        .as_object_mut()
                        .unwrap()
                        .remove("inclusionProof");
                },
                "incomplete or malformed",
            ),
            (
                "no audit path",
                |entry| {
                    entry["verification"]["inclusionProof"]
                        .as_object_mut()
                        .unwrap()
                        .remove("hashes");
                },
                "incomplete or malformed",
            ),
            (
                "no index in the tree",
                |entry| {
                    entry["verification"]["inclusionProof"]
                        .as_object_mut()
                        .unwrap()
                        .remove("logIndex");
                },
                "incomplete or malformed",
            ),
            (
                "an audit path one hash short",
                |entry| {
                    entry["verification"]["inclusionProof"]["hashes"]
                        .as_array_mut()
                        .unwrap()
                        .pop();
                },
                "doesn't fit its tree",
            ),
            (
                "a changed hash",
                |entry| {
                    entry["verification"]["inclusionProof"]["hashes"][0] =
                        serde_json::json!("00".repeat(32));
                },
                "doesn't lead to its root",
            ),
            (
                "an empty checkpoint",
                |entry| {
                    entry["verification"]["inclusionProof"]["checkpoint"] = serde_json::json!("")
                },
                "no checkpoint",
            ),
            (
                "a log ID that isn't hex",
                |entry| {
                    entry["logID"] =
                        serde_json::json!("wNI9atQGlz+VWfO6LRygH4QUfY/8W4RFwiT5i5WRgB0=");
                },
                "log ID",
            ),
            (
                "a body naming no kind",
                |entry| entry["body"] = serde_json::json!(BASE64.encode(b"{}")),
                "kind and version",
            ),
        ];
        for (what, change, expected) in cases {
            let mut response = real_rekor_response();
            change(entry_of(&mut response));
            let err = tlog_entry_from_rekor_response(&response.to_string()).expect_err(what);
            assert!(
                err.contains(expected),
                "{what}: expected {expected:?}, got {err}"
            );
        }

        let mut two_entries = real_rekor_response();
        let entry = entry_of(&mut two_entries).clone();
        two_entries["another-uuid"] = entry;
        let mut no_entries = real_rekor_response();
        let only = no_entries
            .as_object()
            .unwrap()
            .keys()
            .next()
            .unwrap()
            .clone();
        remove(&mut no_entries, &only);
        for response in [two_entries, no_entries] {
            let err = tlog_entry_from_rekor_response(&response.to_string()).unwrap_err();
            assert!(err.contains("exactly one entry"), "{err}");
        }
    }

    #[test]
    fn rekor_response_decode_errors_never_quote_the_answer() {
        let secret = "X-Amz-Signature=npm_RekorSignedUrlSecret";
        let signed_url = format!("https://storage.example.test/entry?{secret}");
        let mut in_integrated_time = real_rekor_response();
        entry_of(&mut in_integrated_time)["integratedTime"] = serde_json::json!(signed_url);
        let mut in_body = real_rekor_response();
        entry_of(&mut in_body)["body"] =
            serde_json::json!(BASE64.encode(serde_json::json!(signed_url).to_string()));

        for response in [in_integrated_time, in_body, serde_json::json!(signed_url)] {
            let err = tlog_entry_from_rekor_response(&response.to_string()).unwrap_err();

            assert!(!err.contains("npm_RekorSignedUrlSecret"), "{err}");
            assert!(!err.contains("storage.example.test"), "{err}");
        }
    }

    #[test]
    fn rekor_checkpoint_errors_name_the_malformed_part_without_its_value() {
        let secret = "npm_RekorCheckpointSecret";
        type Change = fn(&str, &str) -> String;
        let cases: [(&str, Change); 5] = [
            (
                "a signature line that isn't base64",
                |checkpoint, secret| {
                    format!("{checkpoint}\u{2014} witness.example X-Amz-Signature={secret}\n")
                },
            ),
            ("a signature line without its dash", |checkpoint, secret| {
                format!("{checkpoint}{secret} wNI9ag==\n")
            }),
            (
                "a signature line without a signature",
                |checkpoint, secret| format!("{checkpoint}\u{2014} {secret}\n"),
            ),
            ("a short signature line", |checkpoint, secret| {
                format!("{checkpoint}\u{2014} {secret} AAAA\n")
            }),
            ("a malformed tree size", |checkpoint, secret| {
                checkpoint.replacen("\n3995884690\n", &format!("\n3995884690{secret}\n"), 1)
            }),
        ];
        for (what, change) in cases {
            let mut response = real_rekor_response();
            let entry = entry_of(&mut response);
            let checkpoint = entry["verification"]["inclusionProof"]["checkpoint"]
                .as_str()
                .unwrap()
                .to_owned();
            entry["verification"]["inclusionProof"]["checkpoint"] =
                serde_json::json!(change(&checkpoint, secret));

            let err = tlog_entry_from_rekor_response(&response.to_string()).expect_err(what);

            assert!(err.contains("checkpoint is malformed"), "{what}: {err}");
            assert!(!err.contains(secret), "{what}: {err}");
        }
    }

    // ─── TlogEntry schema: spec-compliant vs legacy-nested ────────

    #[test]
    fn tlog_entry_deserializes_set_from_top_level_inclusion_promise_field() {
        // Sigstore Bundle v0.3 spec: TransparencyLogEntry carries
        // `inclusionPromise` and `inclusionProof` as TOP-LEVEL fields.
        // npm and GitHub `attest-build-provenance` emit this shape.
        // The verifier must read SET from here without any
        // `verification` envelope present.
        let json = serde_json::json!({
            "logIndex": "10",
            "logId": {"keyId": "kid"},
            "integratedTime": "1700000000",
            "inclusionPromise": {
                "signedEntryTimestamp": "MEUCIQDspec=="
            },
            "canonicalizedBody": "body"
        });
        let entry: TlogEntry = serde_json::from_value(json).expect("spec-shape must deserialize");
        assert!(entry.verification.is_none());
        assert_eq!(
            entry.resolved_signed_entry_timestamp(),
            Some("MEUCIQDspec=="),
            "resolved accessor must return the top-level SET"
        );
    }

    #[test]
    fn tlog_entry_reads_the_set_from_rekors_verification_envelope() {
        // An entry copied from Rekor's API response carries the SET as
        // `verification.signedEntryTimestamp`. The resolved accessor must
        // fall back through that envelope.
        let json = serde_json::json!({
            "logIndex": "10",
            "logId": {"keyId": "kid"},
            "integratedTime": "1700000000",
            "verification": {
                "signedEntryTimestamp": "MEUCIQDlegacy=="
            },
            "canonicalizedBody": "body"
        });
        let entry: TlogEntry =
            serde_json::from_value(json).expect("Rekor's shape must deserialize");
        assert!(
            entry.inclusion_promise.is_none(),
            "top-level field should be absent on an entry copied from Rekor"
        );
        assert_eq!(
            entry.resolved_signed_entry_timestamp(),
            Some("MEUCIQDlegacy=="),
            "resolved accessor must fall back through Rekor's `verification` envelope"
        );
    }

    #[test]
    fn tlog_entry_top_level_field_wins_when_both_shapes_present() {
        // Defensive: if a future signer emits both the spec-compliant
        // top-level field AND the legacy nested envelope (e.g. during
        // a migration window), the resolved accessor prefers the
        // spec-compliant top-level. Pins which authority the verifier
        // honours when the bundle is internally redundant.
        let json = serde_json::json!({
            "logIndex": "10",
            "logId": {"keyId": "kid"},
            "integratedTime": "1700000000",
            "inclusionPromise": {
                "signedEntryTimestamp": "MEUCIQDtop=="
            },
            "verification": {
                "signedEntryTimestamp": "MEUCIQDnested=="
            },
            "canonicalizedBody": "body"
        });
        let entry: TlogEntry = serde_json::from_value(json).unwrap();
        assert_eq!(
            entry.resolved_signed_entry_timestamp(),
            Some("MEUCIQDtop=="),
            "top-level (spec-compliant) field must win when both shapes are present"
        );
    }

    #[test]
    fn tlog_entry_resolves_inclusion_proof_via_both_shapes() {
        let spec_shape = serde_json::json!({
            "logIndex": "1",
            "logId": {"keyId": "k"},
            "integratedTime": "0",
            "inclusionProof": {
                "checkpoint": "ckpt",
                "hashes": ["a"],
                "logIndex": 1,
                "rootHash": "r",
                "treeSize": 2
            },
            "canonicalizedBody": "b"
        });
        let entry: TlogEntry = serde_json::from_value(spec_shape).unwrap();
        assert_eq!(entry.resolved_inclusion_proof().unwrap().tree_size, 2);

        let legacy_shape = serde_json::json!({
            "logIndex": "1",
            "logId": {"keyId": "k"},
            "integratedTime": "0",
            "verification": {
                "inclusionProof": {
                    "checkpoint": "ckpt",
                    "hashes": ["a"],
                    "logIndex": 1,
                    "rootHash": "r",
                    "treeSize": 99
                }
            },
            "canonicalizedBody": "b"
        });
        let entry: TlogEntry = serde_json::from_value(legacy_shape).unwrap();
        assert_eq!(entry.resolved_inclusion_proof().unwrap().tree_size, 99);
    }

    #[tokio::test]
    async fn rekor_http_500_errors_with_status() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(match_path("/api/v1/log/entries"))
            .respond_with(ResponseTemplate::new(500).set_body_string("rekor down"))
            .mount(&server)
            .await;

        let err = rekor_upload(&server.uri(), &dsse_fixture(), "cert")
            .await
            .expect_err("expected error");
        let msg = format!("{err}");
        assert!(msg.contains("500"), "expected status, got: {msg}");
        assert!(msg.contains("rekor down"), "expected body, got: {msg}");
    }

    // ─── JWT subject extraction ───────────────────────────────────

    #[test]
    fn jwt_subject_extracts_from_valid_token() {
        let jwt = make_jwt(
            r#"{"sub":"user@example.com","iss":"https://token.actions.githubusercontent.com"}"#,
        );
        assert_eq!(extract_jwt_subject(&jwt).unwrap(), "user@example.com");
    }

    #[test]
    fn jwt_subject_handles_base64url_chars() {
        // Build a payload whose base64url encoding contains `-` and `_`.
        // The byte sequence below was chosen so that standard base64
        // would use `+` / `/`, forcing the URL-safe alphabet.
        let payload = "{\"sub\":\"\u{00fb}\u{00fe}~\",\"iss\":\"https://token.actions.githubusercontent.com\"}";
        let jwt = make_jwt(payload);
        // Confirm the test JWT actually contains url-safe chars
        let middle = jwt.split('.').nth(1).unwrap();
        assert!(
            middle.contains('-') || middle.contains('_'),
            "test fixture is meant to exercise base64url decoding; got: {middle}"
        );
        assert_eq!(extract_jwt_subject(&jwt).unwrap(), "\u{00fb}\u{00fe}~");
    }

    #[test]
    fn jwt_subject_handles_all_padding_lengths() {
        // The standard-base64 padding fixup in extract_jwt_subject covers
        // four cases (mod 4 = 0, 1, 2, 3). The "% 4 == 1" branch is
        // invalid base64 — only 0, 2, and 3 round-trip. Cover them.
        for pad_target in [0usize, 2, 3] {
            // Generate JSON payloads whose URL-safe encoding has the
            // target padding-mod. Vary the `sub` value length until it
            // matches.
            let mut sub = String::new();
            let jwt = loop {
                sub.push('x');
                let json = format!(
                    "{{\"sub\":\"{sub}\",\"iss\":\"https://token.actions.githubusercontent.com\"}}",
                );
                let enc = URL_SAFE_NO_PAD.encode(json.as_bytes());
                if enc.len() % 4 == pad_target {
                    break make_jwt(&json);
                }
                if sub.len() > 64 {
                    panic!("could not find input whose b64url length mod 4 = {pad_target}");
                }
            };
            assert_eq!(
                extract_jwt_subject(&jwt).unwrap(),
                sub,
                "padding case {pad_target}"
            );
        }
    }

    #[test]
    fn jwt_subject_rejects_wrong_segment_count() {
        assert!(extract_jwt_subject("only-one-segment").is_err());
        assert!(extract_jwt_subject("two.segments").is_err());
        assert!(extract_jwt_subject("a.b.c.d").is_err());
    }

    #[test]
    fn jwt_subject_rejects_non_base64_payload() {
        let jwt = "header.this-payload-has-====-invalid-padding-chars.sig";
        let err = extract_jwt_subject(jwt).expect_err("expected error");
        assert!(format!("{err}").contains("decode JWT payload"));
    }

    #[test]
    fn jwt_subject_rejects_non_json_payload() {
        let payload_b64 = URL_SAFE_NO_PAD.encode(b"this is not json");
        let jwt = format!("header.{payload_b64}.sig");
        let err = extract_jwt_subject(&jwt).expect_err("expected error");
        assert!(format!("{err}").contains("parse JWT payload"));
    }

    #[test]
    fn jwt_subject_rejects_missing_sub_claim() {
        let jwt =
            make_jwt(r#"{"iss":"https://token.actions.githubusercontent.com","aud":"sigstore"}"#);
        let err = extract_jwt_subject(&jwt).expect_err("expected error");
        assert!(format!("{err}").contains("missing 'sub' claim"));
    }

    #[test]
    fn jwt_subject_rejects_non_string_sub_claim() {
        let jwt = make_jwt(r#"{"sub":42,"iss":"https://token.actions.githubusercontent.com"}"#);
        let err = extract_jwt_subject(&jwt).expect_err("expected error");
        // The current code path bails out via the same "missing 'sub'"
        // arm because `.as_str()` returns None for non-string values.
        // That's a documented contract: assert it explicitly.
        assert!(format!("{err}").contains("missing 'sub' claim"));
    }

    /// M1: a JWT with no `iss` claim must be refused even if the
    /// signature would have verified — defense-in-depth so that a
    /// future bug that bypassed Fulcio cannot trust the decoded sub.
    #[test]
    fn jwt_subject_rejects_missing_iss_claim() {
        let jwt = make_jwt(r#"{"sub":"ci@example.com"}"#);
        let err = extract_jwt_subject(&jwt).expect_err("expected error");
        assert!(
            format!("{err}").contains("missing 'iss' claim"),
            "expected missing-iss error, got: {err}",
        );
    }

    /// M1: an `iss` claim that is not in [`ALLOWED_OIDC_ISSUERS`] is
    /// refused. Pre-fix the function returned the unverified `sub`
    /// regardless of who issued the token.
    #[test]
    fn jwt_subject_rejects_unknown_issuer() {
        let jwt = make_jwt(r#"{"sub":"ci@example.com","iss":"https://attacker.example.com"}"#);
        let err = extract_jwt_subject(&jwt).expect_err("expected error");
        assert!(
            format!("{err}").contains("not in the allowlist"),
            "expected allowlist-rejection error, got: {err}",
        );
    }

    #[test]
    fn jwt_subject_refuses_an_unknown_issuer_without_repeating_the_claim() {
        let jwt = make_jwt(
            r#"{"sub":"ci@example.com","iss":"https://issuer.example.test/?token=npm_IssuerClaimSecret"}"#,
        );

        let err = extract_jwt_subject(&jwt).expect_err("expected error");

        let message = err.to_string();
        assert!(!message.contains("npm_IssuerClaimSecret"), "{message}");
        assert!(!message.contains("issuer.example.test"), "{message}");
        assert!(message.contains("issuer"), "{message}");
        assert_eq!(err.error_code(), "oidc", "{err}");
    }

    #[test]
    fn fulcio_logs_the_certificate_format_it_reads_without_the_raw_content_type() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let server = runtime.block_on(MockServer::start());
        runtime.block_on(
            Mock::given(method("POST"))
                .and(match_path("/api/v2/signingCert"))
                .respond_with(ResponseTemplate::new(200).set_body_raw(
                    PEM_CERT_LEAF.as_bytes().to_vec(),
                    "application/pem-certificate-chain; note=npm_ContentTypeSecret",
                ))
                .mount(&server),
        );

        let (chain, logs) = lpm_cli_test_support::test_tracing::captured_logs_for_target(
            env!("CARGO_CRATE_NAME"),
            || {
                runtime.block_on(fulcio_get_certificate(
                    &server.uri(),
                    "tok",
                    "key-pem",
                    "proof",
                ))
            },
        );

        chain.expect("a PEM chain is read");
        assert!(!logs.contains("npm_ContentTypeSecret"), "{logs}");
        assert!(logs.contains("format=\"PEM chain\""), "{logs}");
    }

    /// M1: the canonical GitHub Actions issuer passes the allowlist
    /// gate, end-to-end. Pinning this here keeps the prod-allowlist
    /// regression visible if the constant is ever silently widened.
    #[test]
    fn jwt_subject_accepts_canonical_github_actions_issuer() {
        let jwt = make_jwt(
            r#"{"sub":"repo:owner/repo:ref:refs/heads/main","iss":"https://token.actions.githubusercontent.com"}"#,
        );
        assert_eq!(
            extract_jwt_subject(&jwt).unwrap(),
            "repo:owner/repo:ref:refs/heads/main",
        );
    }

    // ─── sign_and_record_with_endpoints orchestration ─────────────

    #[tokio::test]
    async fn sign_and_record_with_endpoints_orchestrates_full_flow() {
        let fulcio = MockServer::start().await;
        let rekor = MockServer::start().await;

        Mock::given(method("POST"))
            .and(match_path("/api/v2/signingCert"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(
                format!("{PEM_CERT_LEAF}{PEM_CERT_ROOT}").into_bytes(),
                "application/pem-certificate-chain",
            ))
            .mount(&fulcio)
            .await;

        Mock::given(method("POST"))
            .and(match_path("/api/v1/log/entries"))
            .respond_with(RekorLoggingTheUpload)
            .mount(&rekor)
            .await;

        let endpoints = SigstoreEndpoints::for_test(fulcio.uri(), rekor.uri());
        let jwt = make_jwt(
            r#"{"sub":"ci@example.com","iss":"https://token.actions.githubusercontent.com"}"#,
        );

        let bundle = sign_and_record_with_endpoints(&jwt, b"{\"_type\":\"in-toto\"}", &endpoints)
            .await
            .expect("expected success");

        assert_eq!(
            bundle.dsse_envelope.payload_type,
            "application/vnd.in-toto+json"
        );
        assert_eq!(bundle.dsse_envelope.signatures.len(), 1);
        assert_eq!(
            bundle
                .verification_material
                .x509_certificate_chain
                .certificates
                .len(),
            2
        );
        assert_eq!(bundle.verification_material.tlog_entries.len(), 1);
        assert_eq!(bundle.verification_material.tlog_entries[0].log_index, "7");
    }

    /// Rekor answering an upload by logging it as sent, as the first entry
    /// of a new shard.
    struct RekorLoggingTheUpload;

    impl wiremock::Respond for RekorLoggingTheUpload {
        fn respond(&self, request: &wiremock::Request) -> ResponseTemplate {
            use sha2::Digest as _;
            let mut leaf = sha2::Sha256::new();
            leaf.update([0x00]);
            leaf.update(&request.body);
            let leaf = leaf.finalize();
            ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "uuid": {
                    "body": BASE64.encode(&request.body),
                    "integratedTime": 1_793_592_285_u64,
                    "logID": "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d",
                    "logIndex": 7,
                    "verification": {
                        "signedEntryTimestamp": BASE64.encode(b"set"),
                        "inclusionProof": {
                            "checkpoint": format!(
                                "rekor.sigstore.dev - 1\n1\n{}\n\n\u{2014} rekor.sigstore.dev wNI9agE=\n",
                                BASE64.encode(leaf)
                            ),
                            "hashes": [],
                            "logIndex": 0,
                            "rootHash": hex::encode(leaf),
                            "treeSize": 1
                        }
                    }
                }
            }))
        }
    }

    #[tokio::test]
    async fn sign_and_record_refuses_an_entry_rekor_logged_for_another_envelope() {
        // A whole, consistent entry, but for another upload: LPM's v0.84.0
        // release.
        let fulcio = MockServer::start().await;
        Mock::given(method("POST"))
            .and(match_path("/api/v2/signingCert"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(
                format!("{PEM_CERT_LEAF}{PEM_CERT_ROOT}").into_bytes(),
                "application/pem-certificate-chain",
            ))
            .mount(&fulcio)
            .await;
        let rekor = rekor_answering(real_rekor_response()).await;
        let endpoints = SigstoreEndpoints::for_test(fulcio.uri(), rekor.uri());
        let jwt = make_jwt(
            r#"{"sub":"ci@example.com","iss":"https://token.actions.githubusercontent.com"}"#,
        );

        let err = sign_and_record_with_endpoints(&jwt, b"{\"_type\":\"in-toto\"}", &endpoints)
            .await
            .expect_err("an entry for another envelope must not be published");
        assert!(
            err.to_string().contains("another entry than LPM uploaded"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn sign_and_record_with_endpoints_propagates_fulcio_error() {
        let fulcio = MockServer::start().await;
        let rekor = MockServer::start().await;

        Mock::given(method("POST"))
            .and(match_path("/api/v2/signingCert"))
            .respond_with(ResponseTemplate::new(503).set_body_string("fulcio down"))
            .mount(&fulcio)
            .await;
        // Rekor mock not strictly required — the call must short-circuit
        // before reaching it.

        let endpoints = SigstoreEndpoints::for_test(fulcio.uri(), rekor.uri());
        let jwt = make_jwt(r#"{"sub":"ci","iss":"https://token.actions.githubusercontent.com"}"#);

        let err = sign_and_record_with_endpoints(&jwt, b"{}", &endpoints)
            .await
            .expect_err("expected fulcio error to surface");
        assert!(format!("{err}").contains("503"));
    }

    // ─── Body-size cap on Fulcio / Rekor responses ────────────────

    #[tokio::test]
    async fn read_response_body_capped_accepts_payload_under_cap() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(match_path("/x"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'a'; 1024]))
            .mount(&server)
            .await;

        let resp = reqwest::get(format!("{}/x", server.uri())).await.unwrap();
        let body = read_response_body_capped(resp, "Test").await.unwrap();
        assert_eq!(body.len(), 1024);
    }

    #[tokio::test]
    async fn read_response_body_capped_rejects_oversized_stream() {
        let server = MockServer::start().await;
        let oversized = vec![b'a'; SIGSTORE_RESPONSE_CAP_BYTES + 1024];
        Mock::given(method("GET"))
            .and(match_path("/x"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(oversized))
            .mount(&server)
            .await;

        let resp = reqwest::get(format!("{}/x", server.uri())).await.unwrap();
        let err = read_response_body_capped(resp, "Test")
            .await
            .expect_err("oversized body must be rejected");
        let msg = format!("{err}");
        // Either the pre-stream `Content-Length` check or the
        // mid-stream accumulator check must reject. Both error
        // messages contain "exceed".
        assert!(msg.contains("exceed"), "got: {msg}");
    }

    #[tokio::test]
    async fn read_response_body_capped_rejects_declared_oversized_content_length() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // Bypass hyper to dodge its declared-vs-actual framing panic
        // when the response body doesn't match the declared length.
        // Send headers with a huge Content-Length and close — the
        // pre-stream cap rejects before reading any body.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let declared = SIGSTORE_RESPONSE_CAP_BYTES + 1;

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Length: {declared}\r\n\
                     Content-Type: application/octet-stream\r\n\
                     Connection: close\r\n\
                     \r\n",
                );
                let _ = socket.write_all(resp.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });

        let resp = reqwest::get(format!("http://{addr}/")).await.unwrap();
        let err = read_response_body_capped(resp, "Test")
            .await
            .expect_err("declared oversized length must be rejected pre-stream");
        assert!(
            format!("{err}").contains("declared body length"),
            "got: {err}"
        );
    }

    // ─── Legacy serde-shape tests (kept; format ownership) ────────

    #[test]
    fn sigstore_bundle_serializes() {
        let bundle = SigstoreBundle {
            media_type: SIGSTORE_BUNDLE_MEDIA_TYPE.to_string(),
            dsse_envelope: DsseEnvelope {
                payload_type: "application/vnd.in-toto+json".into(),
                payload: "dGVzdA==".into(),
                signatures: vec![],
            },
            verification_material: VerificationMaterial {
                x509_certificate_chain: CertificateChain {
                    certificates: vec![Certificate {
                        raw_bytes: "Y2VydA==".into(),
                    }],
                },
                tlog_entries: vec![],
            },
        };

        let json = serde_json::to_string(&bundle).unwrap();
        assert!(json.contains("mediaType"));
        assert!(json.contains(SIGSTORE_BUNDLE_MEDIA_TYPE));
        assert!(json.contains("dsseEnvelope"));
        assert!(json.contains("verificationMaterial"));
        assert!(json.contains("x509CertificateChain"));
    }
}
