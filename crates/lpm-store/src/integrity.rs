use std::path::Path;

use lpm_common::LpmError;
use sha1::Sha1;
use sha2::{Digest, Sha512};

/// Strict validator for the local-tarball CAS key.
///
/// Local tarballs use raw lowercase-hex SHA-256 (not an SRI string)
/// so the input can be sourced from `sha2::Sha256` digests directly
/// without an Integrity round-trip. Strict shape: exactly 64
/// characters, all `[0-9a-f]`. Case sensitivity is intentional —
/// uppercase hex would fork two store entries for the same content,
/// reintroducing the dedupe gap the CAS layer exists to close.
pub(crate) fn validate_sha256_hex(hex: &str) -> Result<(), LpmError> {
    if hex.len() != 64 {
        return Err(LpmError::InvalidIntegrity(format!(
            "expected 64 lowercase hex chars (SHA-256 digest), got {} chars",
            hex.len()
        )));
    }
    if !hex
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(LpmError::InvalidIntegrity(
            "expected 64 lowercase hex chars (SHA-256 digest), got non-hex or uppercase".into(),
        ));
    }
    Ok(())
}

/// Compute an SRI (Subresource Integrity) hash for tarball data.
/// Format: `sha512-<base64>` (matches npm's integrity field format).
pub fn compute_sri_hash(data: &[u8]) -> String {
    use base64::Engine;
    let hash = Sha512::digest(data);
    let b64 = base64::engine::general_purpose::STANDARD.encode(hash);
    format!("sha512-{b64}")
}

/// Compute a sha256 SRI for tarball data. Paired with
/// [`compute_sri_hash`] so callers can verify against the algorithm
/// declared in an `expected` SRI string instead of silently trusting
/// a computed sha512 when the lockfile declares sha256.
pub fn compute_sri_hash_sha256(data: &[u8]) -> String {
    use base64::Engine;
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(data);
    let b64 = base64::engine::general_purpose::STANDARD.encode(hash);
    format!("sha256-{b64}")
}

/// Compute a sha384 SRI for tarball data.
pub fn compute_sri_hash_sha384(data: &[u8]) -> String {
    use base64::Engine;
    use sha2::{Digest, Sha384};
    let hash = Sha384::digest(data);
    let b64 = base64::engine::general_purpose::STANDARD.encode(hash);
    format!("sha384-{b64}")
}

/// Compute a sha1 SRI for tarball data. npm's legacy `dist.shasum`
/// field is a hex SHA-1 digest; converting it to SRI lets the same
/// verifier cover old registry metadata without falling back to
/// unverified downloads.
pub fn compute_sri_hash_sha1(data: &[u8]) -> String {
    use base64::Engine;
    let hash = Sha1::digest(data);
    let b64 = base64::engine::general_purpose::STANDARD.encode(hash);
    format!("sha1-{b64}")
}

/// Read the stored `.integrity` file for a package.
/// Returns `None` if the file doesn't exist (package stored before integrity tracking).
pub fn read_stored_integrity(store_dir: &Path) -> Option<String> {
    let integrity_path = store_dir.join(".integrity");
    std::fs::read_to_string(integrity_path).ok()
}

/// Far above the longest marker the store writes (a SHA-512 SRI is 95 bytes).
const RECORDED_SOURCE_INTEGRITY_CAP_BYTES: u64 = 4096;

/// The tarball integrity a v1 package directory records: its `.integrity`,
/// read without following a link and within a small cap, trimmed, and only
/// when it parses as an SRI string.
pub fn read_recorded_source_integrity(store_dir: &Path) -> Option<String> {
    let text = lpm_common::read_text_file_capped_nofollow(
        &store_dir.join(".integrity"),
        RECORDED_SOURCE_INTEGRITY_CAP_BYTES,
    )
    .ok()?;
    let sri = text.trim();
    lpm_common::Sri::parse(sri).ok()?;
    Some(sri.to_owned())
}

fn integrity_alias_path(store_root: &Path, stored: &str, sri: &str) -> Option<std::path::PathBuf> {
    use lpm_common::Sri;
    let parsed = Sri::parse(sri).ok()?;
    let suffix = parsed.strongest_algorithm().as_str();
    let mut path = store_root.join("integrity-aliases-v1");
    path.push(format!(
        "{}.{suffix}",
        hex::encode(Sha512::digest(stored.as_bytes()))
    ));
    Some(path)
}

/// How much a recorded integrity proves: a SHA-1 match is weaker evidence
/// of the same bytes than a SHA-256, SHA-384, or SHA-512 one.
pub(crate) fn integrity_strength(sri: &str) -> Option<u8> {
    use lpm_common::integrity::HashAlgorithm;
    Some(
        match lpm_common::Sri::parse(sri).ok()?.strongest_algorithm() {
            HashAlgorithm::Sha1 => 1,
            HashAlgorithm::Sha256 => 2,
            HashAlgorithm::Sha384 => 3,
            HashAlgorithm::Sha512 => 4,
        },
    )
}

/// Whether the entry at `store_dir` is recorded as the archive `sri` names:
/// by its marker, or by an alias recorded when both hashes were verified
/// against one archive. An alias to a stronger hash than the marker's is
/// not accepted. Such a file can remain from an LPM that recorded one after
/// checking the weaker hash alone, which doesn't show the stronger.
pub(crate) fn stored_integrity_matches(store_root: &Path, store_dir: &Path, sri: &str) -> bool {
    let Ok(stored) =
        lpm_common::read_text_file_capped_nofollow(&store_dir.join(".integrity"), 4096)
    else {
        return false;
    };
    if stored == sri {
        return true;
    }
    if integrity_strength(sri) > integrity_strength(&stored) {
        return false;
    }
    let Some(alias) = integrity_alias_path(store_root, &stored, sri) else {
        return false;
    };
    lpm_common::read_text_file_capped_nofollow(&alias, 4096)
        .is_ok_and(|receipt| receipt.split_once('\n') == Some((stored.as_str(), sri)))
}

pub(crate) fn record_verified_integrity_alias(
    store_root: &Path,
    stored: &str,
    sri: &str,
) -> Result<(), LpmError> {
    let alias = integrity_alias_path(store_root, stored, sri).ok_or_else(|| {
        LpmError::InvalidIntegrity("cannot record invalid integrity alias".into())
    })?;
    std::fs::create_dir_all(store_root.join("integrity-aliases-v1"))?;
    // Bind the proof to the original marker so replacement invalidates it.
    lpm_common::write_file_atomic(&alias, format!("{stored}\n{sri}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_alias_to_a_stronger_hash_than_the_marker_is_not_a_match() {
        let directory = tempfile::tempdir().unwrap();
        let weak = compute_sri_hash_sha1(b"archive");
        let strong = compute_sri_hash(b"archive");
        std::fs::write(directory.path().join(".integrity"), &weak).unwrap();
        record_verified_integrity_alias(directory.path(), &weak, &strong).unwrap();

        assert!(!stored_integrity_matches(
            directory.path(),
            directory.path(),
            &strong
        ));
        assert!(stored_integrity_matches(
            directory.path(),
            directory.path(),
            &weak
        ));
    }

    #[test]
    fn verified_alias_is_invalid_after_the_original_marker_changes() {
        let directory = tempfile::tempdir().unwrap();
        let original = compute_sri_hash(b"original");
        let alternate = compute_sri_hash_sha256(b"original");
        std::fs::write(directory.path().join(".integrity"), &original).unwrap();
        record_verified_integrity_alias(directory.path(), &original, &alternate).unwrap();
        assert!(stored_integrity_matches(
            directory.path(),
            directory.path(),
            &alternate
        ));
        std::fs::write(
            directory.path().join(".integrity"),
            compute_sri_hash(b"replacement"),
        )
        .unwrap();
        assert!(!stored_integrity_matches(
            directory.path(),
            directory.path(),
            &alternate
        ));
    }

    #[test]
    fn recorded_source_integrity_is_the_trimmed_marker_when_it_parses() {
        let dir = tempfile::tempdir().unwrap();
        let sri = compute_sri_hash(b"tarball");
        std::fs::write(dir.path().join(".integrity"), format!("{sri}\n")).unwrap();
        assert_eq!(read_recorded_source_integrity(dir.path()), Some(sri));
    }

    #[test]
    fn recorded_source_integrity_rejects_a_marker_that_is_not_an_sri() {
        let dir = tempfile::tempdir().unwrap();
        for content in ["", "  \n", "sha512-not base64", "md5-AAAA"] {
            std::fs::write(dir.path().join(".integrity"), content).unwrap();
            assert_eq!(
                read_recorded_source_integrity(dir.path()),
                None,
                "{content:?} must not be taken as a tarball integrity"
            );
        }
    }

    #[test]
    fn recorded_source_integrity_ignores_an_oversized_marker() {
        let dir = tempfile::tempdir().unwrap();
        let sri = compute_sri_hash(b"tarball");
        let padded = format!("{sri}{}", " ".repeat(8192));
        std::fs::write(dir.path().join(".integrity"), padded).unwrap();
        assert_eq!(read_recorded_source_integrity(dir.path()), None);
    }

    #[cfg(unix)]
    #[test]
    fn recorded_source_integrity_does_not_follow_a_linked_marker() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = dir.path().join("elsewhere");
        std::fs::write(&elsewhere, compute_sri_hash(b"tarball")).unwrap();
        let package = dir.path().join("package");
        std::fs::create_dir(&package).unwrap();
        std::os::unix::fs::symlink(&elsewhere, package.join(".integrity")).unwrap();
        assert_eq!(read_recorded_source_integrity(&package), None);
    }

    #[test]
    fn read_stored_integrity_returns_none_when_missing() {
        let dir = tempfile::tempdir().unwrap();
        assert!(read_stored_integrity(dir.path()).is_none());
    }

    #[test]
    fn compute_sri_hash_sha256_known_vector() {
        let sri = compute_sri_hash_sha256(b"");
        assert_eq!(sri, "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=");
    }

    #[test]
    fn compute_sri_hash_sha1_known_vector() {
        let sri = compute_sri_hash_sha1(b"");
        assert_eq!(sri, "sha1-2jmj7l5rSw0yVb/vlWAYkK/YBwk=");
    }
}
