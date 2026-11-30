//! Transparency log checkpoints: C2SP signed notes (c2sp.org/signed-note)
//! whose text is a tree head (c2sp.org/tlog-checkpoint).
//!
//! A note may carry several signatures, such as witness co-signatures
//! after the log's own. Only the log's signature counts and others are
//! ignored; one from the log that doesn't verify refuses the whole note.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use sha2::{Digest, Sha256, Sha384};

use super::RekorKey;
use super::der::{self, Reader};
use super::trust_root::CachedLogKey;

/// More signature lines than any real checkpoint carries; Go's note
/// parser stops at the same bound.
const MAX_SIGNATURES: usize = 100;

const SIGNATURE_PREFIX: &str = "\u{2014} ";

/// How a log signs its checkpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LogStyle {
    /// Rekor v1 signs under a name of its choosing, its host with or
    /// without a port, over an origin naming the shard. Its signature is
    /// the one with the log's key ID, as Rekor's own verifier finds it.
    RekorV1,
    /// Rekor v2 signs under its name, which is also the checkpoint's
    /// origin. Its signature is the one with both that name and the log's
    /// key ID. The name is the host of its base URL, or for an Ed25519 log
    /// a name its full key ID in the trust root commits to.
    RekorV2,
}

/// A checkpoint the log signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Checkpoint {
    pub(super) size: u64,
    pub(super) root_hash: Vec<u8>,
}

/// Verify `envelope`, a signed checkpoint, as the log `log` signed it.
pub(super) fn verify_checkpoint(
    envelope: &str,
    log: &RekorKey,
    style: LogStyle,
) -> Result<Checkpoint, String> {
    let signer = LogSigner::new(log, style)?;
    let (text, signatures) = split_note(envelope)?;
    let mut signed_as: Option<&str> = None;
    for line in signature_lines(signatures)? {
        let (name, signature) = line?;
        if !signer.signs_as(name, &signature[..4]) {
            continue;
        }
        // A repeated signature from the log adds nothing.
        if signed_as.is_some() {
            continue;
        }
        verify_cached_log_key(signer.key, text.as_bytes(), &signature[4..])
            .map_err(|why| format!("the log's signature on the checkpoint: {why}"))?;
        signed_as = Some(name);
    }
    let Some(name) = signed_as else {
        return Err(format!(
            "the checkpoint carries no signature from the log at `{}`",
            log.base_url
        ));
    };

    let checkpoint = parse_checkpoint_text(text)?;
    if style == LogStyle::RekorV2 && checkpoint.origin != name {
        return Err(format!(
            "the checkpoint's origin `{}` is not the log `{name}`",
            checkpoint.origin
        ));
    }
    Ok(Checkpoint {
        size: checkpoint.size,
        root_hash: checkpoint.root_hash,
    })
}

/// The logs among `logs` that one of `envelope`'s signature lines names
/// as the signer under the checkpoint's origin, whether or not it
/// verifies: how a Rekor v2 entry that doesn't name its log finds it.
///
/// A note that doesn't parse, or carries no signature under its origin,
/// is an error: no trust root could supply what it lacks. One signed under
/// its origin by a log `logs` doesn't hold yields no logs.
pub(super) fn logs_signing<'a>(
    envelope: &str,
    logs: &'a [RekorKey],
) -> Result<Vec<&'a RekorKey>, String> {
    let malformed = |why: String| format!("the checkpoint is malformed: {why}");
    let (text, signatures) = split_note(envelope).map_err(malformed)?;
    let origin = parse_checkpoint_text(text).map_err(malformed)?.origin;
    let lines = signature_lines(signatures)
        .and_then(|lines| lines.collect::<Result<Vec<_>, _>>())
        .map_err(malformed)?;
    let by_origin: Vec<&[u8]> = lines
        .iter()
        .filter(|(name, _)| *name == origin)
        .map(|(_, signature)| &signature[..4])
        .collect();
    if by_origin.is_empty() {
        return Err(format!(
            "the checkpoint carries no signature under its origin `{origin}`"
        ));
    }
    Ok(logs
        .iter()
        .filter(|log| {
            LogSigner::new(log, LogStyle::RekorV2).is_ok_and(|signer| {
                by_origin
                    .iter()
                    .any(|key_id| signer.signs_as(&origin, key_id))
            })
        })
        .collect())
}

/// The tree size and root hash a checkpoint's text states, without
/// verifying its signatures, though they must be well formed: for checking
/// a log's response is consistent before LPM writes it into a bundle that
/// will be verified.
pub(crate) fn unverified_tree_head(envelope: &str) -> Result<(u64, Vec<u8>), String> {
    let (text, signatures) = split_note(envelope)?;
    let checkpoint = parse_checkpoint_text(text)?;
    for line in signature_lines(signatures)? {
        line?;
    }
    Ok((checkpoint.size, checkpoint.root_hash))
}

/// Which signature lines on a checkpoint are a log's.
struct LogSigner<'a> {
    log: &'a RekorKey,
    key: &'a CachedLogKey,
    style: LogStyle,
    host: Option<&'a str>,
}

impl<'a> LogSigner<'a> {
    fn new(log: &'a RekorKey, style: LogStyle) -> Result<Self, String> {
        Ok(Self {
            log,
            key: log.cached_log_key().map_err(str::to_owned)?,
            style,
            host: log.cached_log_host(),
        })
    }

    /// Whether a signature line under `name` with `key_id` is the log's.
    ///
    /// A Rekor v2 log signs under its name. For an Ed25519 log the trust
    /// root's 32-byte key ID commits to that name, so a name whose key ID it
    /// is counts even when it isn't the base URL's host, as with a port or
    /// a path; otherwise the name is the host. A four-byte checkpoint key
    /// ID commits to nothing, so it doesn't stand in for the host. Rekor v1
    /// is matched by key ID alone, as Rekor's own verifier matches it.
    fn signs_as(&self, name: &str, key_id: &[u8]) -> bool {
        match self.key {
            CachedLogKey::P256 {
                spki_sha256_prefix, ..
            }
            | CachedLogKey::P384 {
                spki_sha256_prefix, ..
            } => {
                key_id == spki_sha256_prefix.as_slice()
                    && (self.style == LogStyle::RekorV1 || self.host == Some(name))
            }
            CachedLogKey::Ed25519(key) => {
                let mut hasher = Sha256::new();
                hasher.update(name.as_bytes());
                hasher.update([b'\n', 0x01]);
                hasher.update(key.as_bytes());
                let full: [u8; 32] = hasher.finalize().into();
                key_id == &full[..4]
                    && (self.style == LogStyle::RekorV1
                        || self.host == Some(name)
                        || self.log.log_id == full
                        || self.log.checkpoint_key_id.as_deref() == Some(&full[..]))
            }
        }
    }
}

/// The signature lines of a note, each its key name and the decoded
/// key ID and signature, after checking there aren't too many. A line
/// that doesn't parse is named by its position, never quoted: the note is
/// untrusted text.
fn signature_lines(
    signatures: &str,
) -> Result<impl Iterator<Item = Result<(&str, Vec<u8>), String>>, String> {
    if signatures.split_terminator('\n').count() > MAX_SIGNATURES {
        return Err(format!(
            "the checkpoint carries more than {MAX_SIGNATURES} signatures"
        ));
    }
    Ok(signatures
        .split_terminator('\n')
        .enumerate()
        .map(|(index, line)| parse_signature_line(index + 1, line)))
}

/// The name a Rekor v2 log signs its checkpoints with unless its key ID
/// commits to another: the host of its base URL, which may be given
/// without a scheme.
pub(super) fn log_name(base_url: &str) -> Option<String> {
    let parsed = url::Url::parse(base_url)
        .ok()
        .filter(|url| url.has_host())
        .or_else(|| url::Url::parse(&format!("https://{base_url}")).ok())?;
    let host = parsed.host_str()?;
    is_valid_key_name(host).then(|| host.to_string())
}

/// C2SP key names are non-empty, contain no whitespace, and no `+`.
fn is_valid_key_name(name: &str) -> bool {
    !name.is_empty() && !name.chars().any(char::is_whitespace) && !name.contains('+')
}

/// Split a signed note into its text, which ends with a newline, and its
/// signature lines.
fn split_note(envelope: &str) -> Result<(&str, &str), String> {
    if envelope.chars().any(|c| (c as u32) < 0x20 && c != '\n') {
        return Err("the checkpoint contains a control character".into());
    }
    let split = envelope.rfind("\n\n").ok_or_else(|| {
        "the checkpoint has no blank line between its text and its signatures".to_string()
    })?;
    let text = &envelope[..=split];
    let signatures = &envelope[split + 2..];
    if signatures.is_empty() || !signatures.ends_with('\n') {
        return Err("the checkpoint's signature lines don't end with a newline".into());
    }
    Ok((text, signatures))
}

/// `— <key name> base64(key ID || signature)`, the `number`th signature
/// line.
fn parse_signature_line(number: usize, line: &str) -> Result<(&str, Vec<u8>), String> {
    let rest = line
        .strip_prefix(SIGNATURE_PREFIX)
        .ok_or_else(|| format!("checkpoint signature line {number} doesn't start with `— `"))?;
    let (name, encoded) = rest
        .split_once(' ')
        .ok_or_else(|| format!("checkpoint signature line {number} has no signature"))?;
    if !is_valid_key_name(name) {
        return Err(format!(
            "checkpoint signature line {number} has an invalid key name"
        ));
    }
    let decoded = BASE64
        .decode(encoded)
        .map_err(|_| format!("checkpoint signature line {number} is not base64"))?;
    if decoded.len() < 5 {
        return Err(format!("checkpoint signature line {number} is too short"));
    }
    Ok((name, decoded))
}

struct CheckpointText {
    origin: String,
    size: u64,
    root_hash: Vec<u8>,
}

/// The origin, tree size and root hash lines that open the checkpoint
/// text. Lines after them are extensions and carry nothing verified here.
fn parse_checkpoint_text(text: &str) -> Result<CheckpointText, String> {
    if text.contains('\r') {
        return Err("the checkpoint contains a carriage return".into());
    }
    let mut lines = text.splitn(4, '\n');
    let (Some(origin), Some(size), Some(root_hash), Some(_)) =
        (lines.next(), lines.next(), lines.next(), lines.next())
    else {
        return Err("the checkpoint text has fewer than three lines".into());
    };
    if origin.is_empty() {
        return Err("the checkpoint has an empty origin".into());
    }
    if size.is_empty()
        || (size.len() > 1 && size.starts_with('0'))
        || !size.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err("the checkpoint's tree size is malformed".into());
    }
    let size = size
        .parse::<u64>()
        .map_err(|_| "the checkpoint's tree size is out of range".to_string())?;
    let root_hash = BASE64
        .decode(root_hash)
        .map_err(|_| "the checkpoint's root hash is not base64".to_string())?;
    if root_hash.len() != 32 {
        return Err(format!(
            "the checkpoint's root hash is {} bytes where SHA-256 is 32",
            root_hash.len()
        ));
    }
    Ok(CheckpointText {
        origin: origin.to_string(),
        size,
        root_hash,
    })
}

fn verify_cached_log_key(key: &CachedLogKey, text: &[u8], signature: &[u8]) -> Result<(), String> {
    use ecdsa::signature::hazmat::PrehashVerifier;

    match key {
        CachedLogKey::Ed25519(key) => {
            let signature = ed25519_dalek::Signature::from_slice(signature)
                .map_err(|e| format!("not an Ed25519 signature: {e}"))?;
            key.verify_strict(text, &signature)
                .map_err(|e| format!("Ed25519 signature did not verify: {e}"))
        }
        CachedLogKey::P256 { key, .. } => {
            let digest = Sha256::digest(text);
            let signature = p256::ecdsa::Signature::from_der(signature)
                .map_err(|e| format!("signature is not valid DER ECDSA: {e}"))?;
            key.verify_prehash(digest.as_slice(), &signature)
                .map_err(|e| format!("ECDSA P-256 signature did not verify: {e}"))
        }
        CachedLogKey::P384 { key, .. } => {
            let digest = Sha384::digest(text);
            let signature = p384::ecdsa::Signature::from_der(signature)
                .map_err(|e| format!("signature is not valid DER ECDSA: {e}"))?;
            key.verify_prehash(digest.as_slice(), &signature)
                .map_err(|e| format!("ECDSA P-384 signature did not verify: {e}"))
        }
    }
}

/// The raw key of an Ed25519 SubjectPublicKeyInfo (RFC 8410).
pub(super) fn ed25519_spki_key(spki_der: &[u8]) -> Option<[u8; 32]> {
    const OID_ED25519: &[u8] = &[0x2B, 0x65, 0x70];
    let mut outer = Reader::new(spki_der);
    let mut spki = outer
        .nested(der::TAG_SEQUENCE, "SubjectPublicKeyInfo")
        .ok()?;
    outer.finish("SubjectPublicKeyInfo").ok()?;
    let mut algorithm = spki.nested(der::TAG_SEQUENCE, "algorithm").ok()?;
    if algorithm.expect(der::TAG_OID, "algorithm").ok()?.contents != OID_ED25519 {
        return None;
    }
    algorithm.finish("algorithm").ok()?;
    let bits = spki.expect(der::TAG_BIT_STRING, "subjectPublicKey").ok()?;
    spki.finish("SubjectPublicKeyInfo").ok()?;
    match bits.contents {
        [0, key @ ..] => key.try_into().ok(),
        _ => None,
    }
}
