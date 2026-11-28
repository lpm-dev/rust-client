use lpm_common::Timestamp;
use p256::ecdsa::Signature;
use std::time::SystemTime;
use x509_parser::prelude::*;

use super::trust_root::{CachedCaCert, CachedEcdsaKey};
use super::{FulcioRoot, VerifyError};

// AIA fetch is intentionally not implemented. A Sigstore bundle that's
// missing intermediates fails instead of fetching a URL from inside the
// certificate. `at_time` must be a signed time (Rekor's `integratedTime` or
// an RFC 3161 timestamp), not wall-clock, so historical bundles verify
// against the Fulcio chain active when they were signed.
/// Sigstore profile limits cert chains to 3 (leaf + intermediate +
/// root). Caps the depth so a forged chain with attacker-injected
/// "intermediates" can't grow unbounded under-the-radar even if a
/// per-link constraint somehow misfires.
const MAX_CHAIN_LENGTH: usize = 3;

/// Verify an X.509 cert chain from the bundle terminates at one of
/// the pinned Fulcio roots, with every link valid at `at_time` and
/// every cert satisfying its position-appropriate X.509 extension
/// profile.
#[allow(dead_code)] // wired into provenance_bundle
pub fn verify_cert_chain(
    bundle_chain_der: &[&[u8]],
    fulcio_roots: &[&FulcioRoot],
    at_time: SystemTime,
) -> Result<(), VerifyError> {
    verify_cert_chain_parsed(bundle_chain_der, fulcio_roots, at_time).map(|_| ())
}

/// Like [`verify_cert_chain`], returning the parsed bundle certificates so
/// callers can reuse them without re-parsing DER bytes.
pub(super) fn verify_cert_chain_parsed<'a>(
    bundle_chain_der: &[&'a [u8]],
    fulcio_roots: &[&FulcioRoot],
    at_time: SystemTime,
) -> Result<Vec<X509Certificate<'a>>, VerifyError> {
    if bundle_chain_der.is_empty() {
        return Err(VerifyError::Chain(
            "bundle cert chain is empty (must include at least the leaf)".into(),
        ));
    }
    if bundle_chain_der.len() > MAX_CHAIN_LENGTH {
        return Err(VerifyError::Chain(format!(
            "bundle cert chain has {} certs (Sigstore profile allows at most {})",
            bundle_chain_der.len(),
            MAX_CHAIN_LENGTH
        )));
    }
    if fulcio_roots.is_empty() {
        return Err(VerifyError::MissingTrustMaterial {
            check: "X.509 chain",
            detail: "no Fulcio roots active at the signing time — cannot anchor any chain".into(),
        });
    }

    // Parse every cert in the bundle's chain once up-front. Reject
    // any malformed DER before any signature work runs.
    let mut parsed: Vec<X509Certificate<'a>> = Vec::with_capacity(bundle_chain_der.len());
    for (i, der) in bundle_chain_der.iter().enumerate() {
        let (_, cert) = X509Certificate::from_der(der).map_err(|e| {
            VerifyError::Chain(format!(
                "bundle chain cert[{i}] is not valid DER X.509: {e}"
            ))
        })?;
        parsed.push(cert);
    }

    verify_parsed_cert_chain_at(bundle_chain_der, &parsed, fulcio_roots, at_time)?;
    Ok(parsed)
}

/// Verify an already-parsed bundle chain at `at_time` against `fulcio_roots`.
pub(super) fn verify_parsed_cert_chain_at(
    bundle_chain_der: &[&[u8]],
    parsed: &[X509Certificate<'_>],
    fulcio_roots: &[&FulcioRoot],
    at_time: SystemTime,
) -> Result<(), VerifyError> {
    if fulcio_roots.is_empty() {
        return Err(VerifyError::MissingTrustMaterial {
            check: "X.509 chain",
            detail: "no Fulcio roots active at the signing time — cannot anchor any chain".into(),
        });
    }

    let at_time_dt: Timestamp = at_time.into();

    // Step 1: every chain cert must be valid at `at_time`.
    for (i, cert) in parsed.iter().enumerate() {
        check_cert_validity_at(cert, at_time_dt, &format!("chain[{i}]"))?;
    }

    // Step 2: position-appropriate X.509 extension profile.
    enforce_leaf_constraints(&parsed[0], "chain[0] (leaf)")?;
    for (i, cert) in parsed.iter().enumerate().skip(1) {
        let remaining_depth = i - 1;
        enforce_issuer_constraints(cert, remaining_depth, &format!("chain[{i}]"))?;
    }

    // Step 3: every adjacent (child, parent) pair must chain
    // structurally and cryptographically.
    for i in 0..parsed.len().saturating_sub(1) {
        verify_chain_link(
            &parsed[i],
            &parsed[i + 1],
            &format!("chain[{i}] ⇒ chain[{}]", i + 1),
        )?;
    }

    // Step 4: terminate at a trusted anchor.
    let top_der = bundle_chain_der.last().expect("non-empty checked above");
    if anchor_contains_der(fulcio_roots, top_der) {
        return Ok(());
    }

    let top_parsed = parsed.last().expect("non-empty checked above");
    let anchor_remaining_depth = bundle_chain_der.len() - 1;
    for root in fulcio_roots {
        for anchor in &root.cached_certs {
            let (Some(not_before), Some(not_after)) = (anchor.not_before, anchor.not_after) else {
                continue;
            };
            if at_time_dt < not_before || at_time_dt > not_after {
                continue;
            }
            if !anchor.issuer_valid {
                continue;
            }
            if let Some(plc) = anchor.path_len_constraint
                && (plc as usize) < anchor_remaining_depth
            {
                continue;
            }
            if try_cached_anchor_signature(top_parsed, anchor).is_ok() {
                return Ok(());
            }
        }
    }

    Err(VerifyError::MissingTrustMaterial {
        check: "X.509 chain",
        detail: format!(
            "bundle chain's top cert does not match any trusted Fulcio root and \
             is not signed by any trusted Fulcio root \
             ({} candidate root(s) active at the signing time)",
            fulcio_roots.len()
        ),
    })
}

/// X.509 extension enforcement for a cert acting as a CA — every
/// cert above the leaf in the chain, plus the trust anchor that
/// terminates the chain on the `try_anchor_signature` branch.
///
/// Required:
/// - `BasicConstraints` present, **critical**, `cA = TRUE`. Without
///   this, a real Sigstore leaf cert (which any party can obtain via
///   OIDC) could be used as a forged intermediate to sign an
///   attacker-controlled child cert.
/// - `pathLenConstraint` (when set) `>= remaining_depth`. Sigstore's
///   intermediate has `pathLen = 0`, which means it can sign leaves
///   but not further intermediates — closes "stack arbitrary
///   intermediates between a real cert and a forged leaf."
///
/// If `KeyUsage` is present, require `keyCertSign`. Absent is
/// permissive (real Fulcio CAs always include it, but rcgen-synth
/// CAs may omit it without the strict profile).
pub(super) fn enforce_issuer_constraints(
    cert: &X509Certificate<'_>,
    remaining_depth: usize,
    label: &str,
) -> Result<(), VerifyError> {
    let bc_ext = cert
        .basic_constraints()
        .map_err(|e| VerifyError::Chain(format!("{label}: BasicConstraints parse failed: {e}")))?;
    let bc = bc_ext.ok_or_else(|| {
        VerifyError::Chain(format!(
            "{label}: BasicConstraints extension missing — issuer cert is not authorized to \
             sign other certs (closes 'real Sigstore leaf as CA' forgery)"
        ))
    })?;
    if !bc.critical {
        return Err(VerifyError::Chain(format!(
            "{label}: BasicConstraints extension is not marked critical \
             (Sigstore profile requires criticality on issuers)"
        )));
    }
    if !bc.value.ca {
        return Err(VerifyError::Chain(format!(
            "{label}: BasicConstraints.cA is FALSE — issuer cert is not authorized to sign certs"
        )));
    }
    if let Some(plc) = bc.value.path_len_constraint
        && (plc as usize) < remaining_depth
    {
        return Err(VerifyError::Chain(format!(
            "{label}: BasicConstraints.pathLenConstraint={plc} < remaining intermediate \
             depth={remaining_depth} (forged chain trying to slip past Sigstore's path-length limit)"
        )));
    }

    let ku_ext = cert
        .key_usage()
        .map_err(|e| VerifyError::Chain(format!("{label}: KeyUsage parse failed: {e}")))?;
    if let Some(ku) = ku_ext
        && !ku.value.key_cert_sign()
    {
        return Err(VerifyError::Chain(format!(
            "{label}: KeyUsage extension does not include keyCertSign — issuer cert is not \
             authorized to sign other certs"
        )));
    }

    Ok(())
}

/// X.509 extension enforcement for the leaf cert (`chain[0]`).
///
/// Required:
/// - `BasicConstraints` either absent OR `cA = FALSE`. A leaf
///   flagged as a CA is structurally invalid for a Sigstore signing
///   cert.
///
/// If `KeyUsage` is present, require `digitalSignature` AND reject
/// `keyCertSign`. (A leaf that asserts `keyCertSign` is fundamentally
/// abusable.) If `ExtendedKeyUsage` is present, require `codeSigning`
/// per Sigstore's Fulcio leaf profile. Absent extensions are
/// permissive — rcgen test leaves may omit them.
fn enforce_leaf_constraints(cert: &X509Certificate<'_>, label: &str) -> Result<(), VerifyError> {
    let bc_ext = cert
        .basic_constraints()
        .map_err(|e| VerifyError::Chain(format!("{label}: BasicConstraints parse failed: {e}")))?;
    if let Some(bc) = bc_ext
        && bc.value.ca
    {
        return Err(VerifyError::Chain(format!(
            "{label}: BasicConstraints.cA is TRUE — leaf cert must NOT be a CA"
        )));
    }

    let ku_ext = cert
        .key_usage()
        .map_err(|e| VerifyError::Chain(format!("{label}: KeyUsage parse failed: {e}")))?;
    if let Some(ku) = ku_ext {
        if !ku.value.digital_signature() {
            return Err(VerifyError::Chain(format!(
                "{label}: KeyUsage extension does not include digitalSignature \
                 (Sigstore leaves must be signing-capable)"
            )));
        }
        if ku.value.key_cert_sign() {
            return Err(VerifyError::Chain(format!(
                "{label}: KeyUsage extension includes keyCertSign — leaf cert is fundamentally \
                 abusable as an intermediate"
            )));
        }
    }

    let eku_ext = cert
        .extended_key_usage()
        .map_err(|e| VerifyError::Chain(format!("{label}: ExtendedKeyUsage parse failed: {e}")))?;
    if let Some(eku) = eku_ext
        && !eku.value.code_signing
    {
        return Err(VerifyError::Chain(format!(
            "{label}: ExtendedKeyUsage does not include codeSigning \
             (Sigstore Fulcio leaf profile requires it)"
        )));
    }

    Ok(())
}

fn anchor_contains_der(fulcio_roots: &[&FulcioRoot], top_der: &[u8]) -> bool {
    fulcio_roots
        .iter()
        .flat_map(|r| r.cert_chain_der.iter())
        .any(|d| d.as_slice() == top_der)
}

pub(super) fn check_cert_validity_at(
    cert: &X509Certificate<'_>,
    at_time: Timestamp,
    label: &str,
) -> Result<(), VerifyError> {
    let validity = cert.validity();
    let not_before = Timestamp::from_unix_seconds(validity.not_before.timestamp())
        .ok_or_else(|| VerifyError::Chain(format!("{label} notBefore is unrepresentable")))?;
    let not_after = Timestamp::from_unix_seconds(validity.not_after.timestamp())
        .ok_or_else(|| VerifyError::Chain(format!("{label} notAfter is unrepresentable")))?;
    if at_time < not_before || at_time > not_after {
        return Err(VerifyError::Chain(format!(
            "{label} validity window [{}, {}] does not contain the signing time {}",
            not_before.to_plain_utc(),
            not_after.to_plain_utc(),
            at_time.to_plain_utc()
        )));
    }
    Ok(())
}

pub(super) fn verify_chain_link(
    child: &X509Certificate<'_>,
    parent: &X509Certificate<'_>,
    label: &str,
) -> Result<(), VerifyError> {
    // Structural: child.issuer must equal parent.subject. x509-parser
    // exposes DER-equality comparison on `X509Name` via the wrapper's
    // `as_raw()` (the original DER bytes), which we compare byte-wise
    // — that's the strictest form of name equality.
    if child.tbs_certificate.issuer.as_raw() != parent.tbs_certificate.subject.as_raw() {
        return Err(VerifyError::Chain(format!(
            "{label}: child.issuer DN does not equal parent.subject DN"
        )));
    }

    // Cryptographic: child's `tbs_certificate` bytes, hashed under the
    // signature algorithm declared on the cert, must verify under the
    // parent's SPKI bytes.
    let tbs_bytes = child.tbs_certificate.as_ref();
    let sig_bytes = &child.signature_value.data;
    let sig_alg_oid = &child.signature_algorithm.algorithm;
    verify_ecdsa_signature_by_oid(sig_alg_oid, tbs_bytes, sig_bytes, parent, label)
}

fn try_cached_anchor_signature(
    top: &X509Certificate<'_>,
    anchor: &CachedCaCert,
) -> Result<(), VerifyError> {
    if top.tbs_certificate.issuer.as_raw() != anchor.subject_dn_der.as_slice() {
        return Err(VerifyError::Chain(
            "top cert issuer DN does not equal trust anchor subject DN".into(),
        ));
    }
    let Some(verifying_key) = anchor.verifying_key.as_ref() else {
        return Err(VerifyError::Chain(
            "anchor-link: the signing key is not an ECDSA P-256 or P-384 key".into(),
        ));
    };
    let tbs = top.tbs_certificate.as_ref();
    let sig = &top.signature_value.data;
    let sig_alg = &top.signature_algorithm.algorithm;
    verify_ecdsa_signature_by_oid_with_key(sig_alg, tbs, sig, verifying_key, "anchor-link")
}

/// ECDSA signature OIDs we accept (Sigstore profile).
/// - 1.2.840.10045.4.3.2 = `ecdsa-with-SHA256` (P-256 leaves)
/// - 1.2.840.10045.4.3.3 = `ecdsa-with-SHA384` (P-384 roots/intermediates)
/// - 1.2.840.10045.4.3.4 = `ecdsa-with-SHA512`
pub(super) const OID_ECDSA_WITH_SHA256: [u64; 7] = [1, 2, 840, 10045, 4, 3, 2];
pub(super) const OID_ECDSA_WITH_SHA384: [u64; 7] = [1, 2, 840, 10045, 4, 3, 3];
const OID_ECDSA_WITH_SHA512: [u64; 7] = [1, 2, 840, 10045, 4, 3, 4];

pub(super) fn oid_components_match(
    oid: &x509_parser::der_parser::oid::Oid<'_>,
    expected: &[u64],
) -> bool {
    oid.iter()
        .is_some_and(|iter| iter.eq(expected.iter().copied()))
}

fn hash_tbs_by_oid(
    sig_alg_oid: &x509_parser::der_parser::oid::Oid<'_>,
    tbs_bytes: &[u8],
    label: &str,
) -> Result<Vec<u8>, VerifyError> {
    use sha2::{Digest, Sha256, Sha384, Sha512};

    if oid_components_match(sig_alg_oid, &OID_ECDSA_WITH_SHA256) {
        Ok(Sha256::digest(tbs_bytes).to_vec())
    } else if oid_components_match(sig_alg_oid, &OID_ECDSA_WITH_SHA384) {
        Ok(Sha384::digest(tbs_bytes).to_vec())
    } else if oid_components_match(sig_alg_oid, &OID_ECDSA_WITH_SHA512) {
        Ok(Sha512::digest(tbs_bytes).to_vec())
    } else {
        Err(VerifyError::Chain(format!(
            "{label}: unsupported signature algorithm OID {sig_alg_oid} \
             (accepted: ecdsa-with-SHA256, ecdsa-with-SHA384, ecdsa-with-SHA512)"
        )))
    }
}

fn verify_ecdsa_signature_by_oid(
    sig_alg_oid: &x509_parser::der_parser::oid::Oid<'_>,
    tbs_bytes: &[u8],
    sig_bytes: &[u8],
    parent: &X509Certificate<'_>,
    label: &str,
) -> Result<(), VerifyError> {
    let digest = hash_tbs_by_oid(sig_alg_oid, tbs_bytes, label)?;
    verify_ecdsa_prehash(parent.public_key().raw, &digest, sig_bytes)
        .map_err(|why| VerifyError::Chain(format!("{label}: {why}")))
}

fn verify_ecdsa_signature_by_oid_with_key(
    sig_alg_oid: &x509_parser::der_parser::oid::Oid<'_>,
    tbs_bytes: &[u8],
    sig_bytes: &[u8],
    key: &CachedEcdsaKey,
    label: &str,
) -> Result<(), VerifyError> {
    let digest = hash_tbs_by_oid(sig_alg_oid, tbs_bytes, label)?;
    verify_ecdsa_prehash_with_key(key, &digest, sig_bytes)
        .map_err(|why| VerifyError::Chain(format!("{label}: {why}")))
}

pub(super) fn verify_ecdsa_prehash_with_key(
    key: &CachedEcdsaKey,
    digest: &[u8],
    signature_der: &[u8],
) -> Result<(), String> {
    use ecdsa::signature::hazmat::PrehashVerifier;

    match key {
        CachedEcdsaKey::P256(key) => {
            let signature = Signature::from_der(signature_der)
                .map_err(|e| format!("signature is not valid DER ECDSA: {e}"))?;
            key.verify_prehash(digest, &signature)
                .map_err(|e| format!("ECDSA P-256 signature did not verify: {e}"))
        }
        CachedEcdsaKey::P384(key) => {
            let signature = p384::ecdsa::Signature::from_der(signature_der)
                .map_err(|e| format!("signature is not valid DER ECDSA: {e}"))?;
            key.verify_prehash(digest, &signature)
                .map_err(|e| format!("ECDSA P-384 signature did not verify: {e}"))
        }
    }
}

/// Verify a DER ECDSA signature over `digest` under a P-256 or P-384
/// SubjectPublicKeyInfo. The digest may come from any SHA-2 hash: ECDSA
/// truncates a digest longer than the curve's order, as X.509 and CMS
/// signers expect.
pub(super) fn verify_ecdsa_prehash(
    spki_der: &[u8],
    digest: &[u8],
    signature_der: &[u8],
) -> Result<(), String> {
    let Some(key) = CachedEcdsaKey::from_spki_der(spki_der) else {
        return Err("the signing key is not an ECDSA P-256 or P-384 key".into());
    };
    verify_ecdsa_prehash_with_key(&key, digest, signature_der)
}
