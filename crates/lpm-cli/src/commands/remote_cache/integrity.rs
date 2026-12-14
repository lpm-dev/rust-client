//! An artifact's content hash and signature, computed as it is written or read.

use super::*;

pub(super) type HmacSha256 = Hmac<Sha256>;

pub(super) struct ArtifactDigests {
    pub(super) sha256_hex: String,
    pub(super) hmac_tag: Option<String>,
}

/// Passes writes through to `inner` while it computes the artifact's
/// content hash and, with a key, its signature.
pub(super) struct DigestWriter<W> {
    pub(super) inner: W,
    pub(super) sha: Sha256,
    pub(super) mac: Option<HmacSha256>,
}

impl<W: Write> DigestWriter<W> {
    pub(super) fn new(inner: W, signature_key: Option<&str>) -> Result<Self, String> {
        Ok(Self {
            inner,
            sha: Sha256::new(),
            mac: signature_key.map(new_hmac).transpose()?,
        })
    }

    pub(super) fn finish(mut self) -> Result<ArtifactDigests, String> {
        self.inner
            .flush()
            .map_err(|e| format!("failed to write remote cache artifact: {e}"))?;
        Ok(ArtifactDigests {
            sha256_hex: hex::encode(self.sha.finalize()),
            hmac_tag: self
                .mac
                .map(|mac| format_hmac_tag(&mac.finalize().into_bytes())),
        })
    }
}

impl<W: Write> Write for DigestWriter<W> {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        let written = self.inner.write(buffer)?;
        self.sha.update(&buffer[..written]);
        if let Some(mac) = self.mac.as_mut() {
            mac.update(&buffer[..written]);
        }
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// How a download that stopped arriving is reported.
pub(super) const DOWNLOAD_STALLED: &str = "remote cache download stalled";

pub(super) async fn copy_response_to_temp(
    response: &mut reqwest::Response,
    temp: &mut tempfile::NamedTempFile,
    signature_key: Option<&str>,
    max_artifact_bytes: u64,
    idle: Duration,
) -> Result<ArtifactDigests, String> {
    use tokio::io::AsyncWriteExt as _;

    let mut total = 0u64;
    let mut sha = Sha256::new();
    let mut mac = signature_key.map(new_hmac).transpose()?;
    let async_file = temp
        .as_file()
        .try_clone()
        .map(tokio::fs::File::from_std)
        .map_err(|e| format!("failed to open remote cache artifact handle: {e}"))?;
    let mut writer = tokio::io::BufWriter::with_capacity(UPLOAD_READ_BYTES, async_file);

    while let Some(buffer) = tokio::time::timeout(idle, response.chunk())
        .await
        .map_err(|_| {
            format!(
                "{DOWNLOAD_STALLED}: nothing arrived for {}; treating it as a miss",
                format_wait(idle)
            )
        })?
        .map_err(|error| {
            format!(
                "failed to read remote cache artifact: {}",
                error.without_url()
            )
        })?
    {
        let read = buffer.len();
        total = total.saturating_add(read as u64);
        if total > max_artifact_bytes {
            let _ = writer.into_inner().into_std().await;
            return Err(oversized_download(max_artifact_bytes));
        }

        sha.update(&buffer[..read]);
        if let Some(mac) = mac.as_mut() {
            mac.update(&buffer[..read]);
        }
        writer
            .write_all(&buffer[..read])
            .await
            .map_err(|e| format!("failed to write remote cache artifact: {e}"))?;
    }

    writer
        .flush()
        .await
        .map_err(|e| format!("failed to flush remote cache artifact: {e}"))?;
    let _ = writer.into_inner().into_std().await;

    Ok(ArtifactDigests {
        sha256_hex: hex::encode(sha.finalize()),
        hmac_tag: mac.map(|mac| format_hmac_tag(&mac.finalize().into_bytes())),
    })
}

pub(super) fn new_hmac(key: &str) -> Result<HmacSha256, String> {
    HmacSha256::new_from_slice(key.as_bytes())
        .map_err(|_| "remote cache signature key is invalid".to_string())
}

pub(super) fn format_hmac_tag(bytes: &[u8]) -> String {
    format!("sha256={}", URL_SAFE_NO_PAD.encode(bytes))
}

pub(super) fn verify_artifact_sha(advertised: &str, computed: &str) -> Result<(), String> {
    if advertised.trim().eq_ignore_ascii_case(computed) {
        Ok(())
    } else {
        Err("remote cache artifact failed content-hash verification; treating it as a miss".into())
    }
}

pub(super) fn verify_artifact_tag(
    _key: &str,
    received: &str,
    computed: &Option<String>,
) -> Result<(), String> {
    let Some(computed) = computed else {
        return Err("remote cache signature could not be computed".into());
    };
    let received_bytes = decode_hmac_tag(received)?;
    let computed_bytes = decode_hmac_tag(computed)?;
    if received_bytes == computed_bytes {
        Ok(())
    } else {
        Err("remote cache artifact signature is invalid; treating it as a miss".into())
    }
}

pub(super) fn decode_hmac_tag(tag: &str) -> Result<Vec<u8>, String> {
    let raw = tag.strip_prefix("sha256=").unwrap_or(tag);
    URL_SAFE_NO_PAD
        .decode(raw)
        .or_else(|_| STANDARD_NO_PAD.decode(raw))
        .map_err(|_| "remote cache artifact signature tag is invalid".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_tag_roundtrips_with_expected_key() {
        let mut mac = new_hmac("secret-key").unwrap();
        mac.update(b"artifact bytes");
        let tag = format_hmac_tag(&mac.finalize().into_bytes());

        let computed = Some(tag.clone());
        verify_artifact_tag("secret-key", &tag, &computed).unwrap();
    }

    #[test]
    fn hmac_tag_rejects_mismatch() {
        let mut mac = new_hmac("secret-key").unwrap();
        mac.update(b"artifact bytes");
        let computed = Some(format_hmac_tag(&mac.finalize().into_bytes()));

        let mut other = new_hmac("other-key").unwrap();
        other.update(b"artifact bytes");
        let received = format_hmac_tag(&other.finalize().into_bytes());

        let err = verify_artifact_tag("secret-key", &received, &computed).unwrap_err();
        assert!(err.contains("invalid"));
    }

    #[test]
    fn artifact_sha_accepts_matching_hash_case_insensitively() {
        verify_artifact_sha("ABCDEF0123", "abcdef0123").unwrap();
        verify_artifact_sha("  abcdef0123  ", "abcdef0123").unwrap();
    }

    #[test]
    fn artifact_sha_rejects_mismatch() {
        let err = verify_artifact_sha(&"0".repeat(64), &"1".repeat(64)).unwrap_err();
        assert!(err.contains("content-hash"));
    }

    /// The digest and tag the LPM.dev Registry checks for an uploaded artifact.
    /// The expected values were computed with Python's `hashlib` and `hmac`.
    #[test]
    fn artifact_digest_and_signature_tag_match_independently_computed_values() {
        let mut writer = DigestWriter::new(Vec::new(), Some("remote-cache-kat-key")).unwrap();
        // Written in uneven pieces, as a streaming compressor writes.
        for piece in b"remote cache artifact kat\n".repeat(64).chunks(37) {
            writer.write_all(piece).unwrap();
        }
        let written = writer.inner.clone();
        let digests = writer.finish().unwrap();
        assert_eq!(written, b"remote cache artifact kat\n".repeat(64));
        assert_eq!(
            digests.sha256_hex,
            "8b30bef40bf5a5cd3c55cbbbf7f19b98315cf5bf1ecd4375f8c830f2b9123688"
        );
        assert_eq!(
            digests.hmac_tag.as_deref(),
            Some("sha256=SL8Jsc6nTpiW4RTia2huwm4BPtwf4lhRa-5UOd1AKcM")
        );
    }
}
