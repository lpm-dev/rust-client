//! Mac-level open vault records for secret hiding:
//!
//! - `__lpm_cache_hmac__`: 32 random bytes per Mac that key local task-cache
//!   fingerprints of hidden environment values.
//! - `__lpm_pairing_allowance__`: a 10-minute allowance written by LPM Vault
//!   after Touch ID so `lpm env pair` can authorize one browser pairing code
//!   while hiding is enabled.
//!
//! Both account names start with `__` (like `__org_associations__`), so Vault
//! never lists them as projects and older companion engines ignore them.

use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::storage_transaction::VaultStorageDirectory;

/// Account name for the Mac-level 32-byte cache HMAC key.
pub const CACHE_HMAC_ACCOUNT: &str = "__lpm_cache_hmac__";

/// Account name for the Mac-level browser pairing allowance.
pub const PAIRING_ALLOWANCE_ACCOUNT: &str = "__lpm_pairing_allowance__";

/// Exact byte length of the cache HMAC key.
pub const CACHE_HMAC_LEN: usize = 32;

/// Maximum lifetime of a pairing allowance in seconds (10 minutes).
pub const PAIRING_ALLOWANCE_MAX_TTL_SECS: u64 = 600;

/// Hard upper bound on a serialized pairing allowance record.
pub const PAIRING_ALLOWANCE_MAX_BYTES: usize = 4 * 1024;

const CACHE_HMAC_FALLBACK_FILE: &str = ".lpm-cache-hmac";
const PAIRING_ALLOWANCE_FALLBACK_FILE: &str = ".lpm-pairing-allowance";

const MIN_PAIRING_CODE_LEN: usize = 6;
const MAX_PAIRING_CODE_LEN: usize = 32;
const MAX_PRINCIPAL_LEN: usize = 128;

const CACHE_FINGERPRINT_DOMAIN: &[u8] = b"lpm-cache-hmac-v1\0";

#[cfg(target_os = "macos")]
fn vault_service() -> String {
    lpm_common::credential_service("dev.lpm.vault")
}

/// Validate raw bytes read for `__lpm_cache_hmac__`.
pub fn validate_cache_hmac_bytes(bytes: &[u8]) -> Result<Zeroizing<[u8; CACHE_HMAC_LEN]>, String> {
    if bytes.len() != CACHE_HMAC_LEN {
        return Err(format!(
            "cache HMAC record is damaged: expected {CACHE_HMAC_LEN} bytes, found {}",
            bytes.len()
        ));
    }
    let mut key = Zeroizing::new([0u8; CACHE_HMAC_LEN]);
    key.copy_from_slice(bytes);
    Ok(key)
}

/// Read the Mac-level cache HMAC key if present.
///
/// Fails closed if the stored record is present but not exactly 32 bytes.
pub fn read_cache_hmac_key() -> Result<Option<Zeroizing<[u8; CACHE_HMAC_LEN]>>, String> {
    let raw = read_open_record(CACHE_HMAC_ACCOUNT, CACHE_HMAC_FALLBACK_FILE, 64)?;
    match raw {
        None => Ok(None),
        Some(bytes) => {
            let bytes = Zeroizing::new(bytes);
            validate_cache_hmac_bytes(&bytes).map(Some)
        }
    }
}

/// Read the Mac-level cache HMAC key, creating and storing 32 random bytes
/// once if absent.
///
/// Never overwrites a damaged record: if an existing record has the wrong
/// length, this returns an error.
pub fn get_or_create_cache_hmac_key() -> Result<Zeroizing<[u8; CACHE_HMAC_LEN]>, String> {
    if let Some(existing) = read_cache_hmac_key()? {
        return Ok(existing);
    }
    crate::with_project_vault_transaction(|directory| {
        if let Some(bytes) =
            read_open_record_unlocked(directory, CACHE_HMAC_ACCOUNT, CACHE_HMAC_FALLBACK_FILE, 64)?
        {
            let bytes = Zeroizing::new(bytes);
            return validate_cache_hmac_bytes(&bytes);
        }
        let mut key = Zeroizing::new([0u8; CACHE_HMAC_LEN]);
        rand::rng().fill_bytes(&mut *key);
        write_open_record_unlocked(
            directory,
            CACHE_HMAC_ACCOUNT,
            CACHE_HMAC_FALLBACK_FILE,
            &*key,
            "cache HMAC key",
        )?;
        Ok(key)
    })
}

/// Store an explicit 32-byte Mac-level cache HMAC key (for home move or tests).
pub fn write_cache_hmac_key(key: &[u8; CACHE_HMAC_LEN]) -> Result<(), String> {
    crate::with_project_vault_transaction(|directory| {
        write_open_record_unlocked(
            directory,
            CACHE_HMAC_ACCOUNT,
            CACHE_HMAC_FALLBACK_FILE,
            key,
            "cache HMAC key",
        )
    })
}

/// Delete the Mac-level cache HMAC key if present.
pub fn delete_cache_hmac_key() -> Result<(), String> {
    crate::with_project_vault_transaction(|directory| {
        delete_open_record_unlocked(
            directory,
            CACHE_HMAC_ACCOUNT,
            CACHE_HMAC_FALLBACK_FILE,
            "cache HMAC key",
        )
    })
}

/// Compute RFC 2104 HMAC-SHA256 over the concatenation of `chunks`.
///
/// Key pad buffers are wiped on drop so key material does not linger on stack.
pub fn hmac_sha256(key: &[u8], chunks: &[&[u8]]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;

    let mut key_block = Zeroizing::new([0u8; BLOCK_SIZE]);
    if key.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; BLOCK_SIZE]);
    let mut opad = Zeroizing::new([0x5cu8; BLOCK_SIZE]);
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad.as_slice());
    for chunk in chunks {
        inner.update(chunk);
    }
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad.as_slice());
    outer.update(inner_digest);
    outer.finalize().into()
}

/// Compute a domain-separated, length-prefixed HMAC-SHA256 fingerprint for a
/// hidden `(env_key, value)` pair keyed by `__lpm_cache_hmac__`.
pub fn fingerprint_hidden_value(
    key: &[u8; CACHE_HMAC_LEN],
    env_key: &str,
    value: &str,
) -> [u8; 32] {
    let key_len = (env_key.len() as u64).to_be_bytes();
    let val_len = (value.len() as u64).to_be_bytes();
    hmac_sha256(
        key,
        &[
            CACHE_FINGERPRINT_DOMAIN,
            &key_len,
            env_key.as_bytes(),
            &val_len,
            value.as_bytes(),
        ],
    )
}

/// A short-lived browser pairing allowance written by LPM Vault after Touch ID.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PairingAllowance {
    #[serde(
        serialize_with = "serialize_zeroizing_str",
        deserialize_with = "deserialize_zeroizing_str"
    )]
    pub code: Zeroizing<String>,
    pub principal: String,
    pub origin: String,
    pub expires_at: u64,
}

fn serialize_zeroizing_str<S: serde::Serializer>(
    value: &Zeroizing<String>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(value.as_str())
}

fn deserialize_zeroizing_str<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(deserializer).map(Zeroizing::new)
}

impl std::fmt::Debug for PairingAllowance {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PairingAllowance")
            .field("code", &"<redacted>")
            .field("principal", &self.principal)
            .field("origin", &self.origin)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl PairingAllowance {
    /// Construct a canonicalized, validated pairing allowance.
    pub fn new(code: &str, principal: &str, origin: &str, expires_at: u64) -> Result<Self, String> {
        let canonical_origin = crate::crypto::personal::registry_origin(origin)?;
        let allowance = Self {
            code: Zeroizing::new(code.to_ascii_uppercase()),
            principal: principal.to_owned(),
            origin: canonical_origin,
            expires_at,
        };
        allowance.validate()?;
        Ok(allowance)
    }

    /// Parse and structurally validate a pairing allowance from UTF-8 JSON bytes.
    pub fn parse_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > PAIRING_ALLOWANCE_MAX_BYTES {
            return Err(format!(
                "pairing allowance exceeds {PAIRING_ALLOWANCE_MAX_BYTES} bytes"
            ));
        }
        let allowance: Self = serde_json::from_slice(bytes)
            .map_err(|_| "pairing allowance record is malformed".to_owned())?;
        allowance.validate()?;
        Ok(allowance)
    }

    /// Serialize a validated pairing allowance into a zeroizing buffer.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        self.validate()?;
        let bytes = serde_json::to_vec(self)
            .map_err(|_| "failed to encode pairing allowance".to_owned())?;
        let bytes = Zeroizing::new(bytes);
        if bytes.len() > PAIRING_ALLOWANCE_MAX_BYTES {
            return Err(format!(
                "pairing allowance exceeds {PAIRING_ALLOWANCE_MAX_BYTES} bytes"
            ));
        }
        Ok(bytes)
    }

    /// Validate structural invariants independent of the current wall clock.
    pub fn validate(&self) -> Result<(), String> {
        let code_len = self.code.len();
        if !(MIN_PAIRING_CODE_LEN..=MAX_PAIRING_CODE_LEN).contains(&code_len)
            || !self
                .code
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            return Err("pairing allowance code is invalid".to_owned());
        }
        if self.principal.is_empty()
            || self.principal.len() > MAX_PRINCIPAL_LEN
            || self.principal.chars().any(is_disallowed_metadata_char)
        {
            return Err("pairing allowance principal is invalid".to_owned());
        }
        let canonical_origin = crate::crypto::personal::registry_origin(&self.origin)
            .map_err(|_| "pairing allowance origin is invalid".to_owned())?;
        if canonical_origin != self.origin {
            return Err("pairing allowance origin is not canonical".to_owned());
        }
        if self.expires_at == 0 {
            return Err("pairing allowance expiresAt must be non-zero".to_owned());
        }
        Ok(())
    }

    /// Validate that the allowance is structurally valid and has a bounded
    /// future TTL (`1..=PAIRING_ALLOWANCE_MAX_TTL_SECS`) relative to `now_secs`.
    pub fn validate_for_write(&self, now_secs: u64) -> Result<(), String> {
        self.validate()?;
        if self.expires_at <= now_secs {
            return Err("pairing allowance is already expired".to_owned());
        }
        if self.expires_at - now_secs > PAIRING_ALLOWANCE_MAX_TTL_SECS {
            return Err(format!(
                "pairing allowance TTL exceeds {PAIRING_ALLOWANCE_MAX_TTL_SECS} seconds"
            ));
        }
        Ok(())
    }

    /// Whether the allowance is active at `now_secs` and within the 10-minute
    /// maximum TTL window.
    pub fn is_active(&self, now_secs: u64) -> bool {
        now_secs < self.expires_at && self.expires_at - now_secs <= PAIRING_ALLOWANCE_MAX_TTL_SECS
    }

    /// Whether this allowance authorizes pairing `code` for `principal` on
    /// `origin` at `now_secs`.
    ///
    /// Uses constant-time byte comparison on the uppercased pairing code so
    /// code checks do not short-circuit.
    pub fn matches(&self, code: &str, principal: &str, origin: &str, now_secs: u64) -> bool {
        if !self.is_active(now_secs) {
            return false;
        }
        let Ok(canonical_origin) = crate::crypto::personal::registry_origin(origin) else {
            return false;
        };
        let normalized_code = Zeroizing::new(code.to_ascii_uppercase());
        let code_ok = constant_time_bytes_eq(self.code.as_bytes(), normalized_code.as_bytes());
        code_ok && self.principal == principal && self.origin == canonical_origin
    }
}

/// Read the active pairing allowance at `now_secs`.
///
/// Returns `Ok(None)` if absent or already expired. Fails closed (`Err`) if the
/// stored record is malformed or claims a TTL exceeding 10 minutes.
pub fn read_pairing_allowance(now_secs: u64) -> Result<Option<PairingAllowance>, String> {
    let raw = read_open_record(
        PAIRING_ALLOWANCE_ACCOUNT,
        PAIRING_ALLOWANCE_FALLBACK_FILE,
        PAIRING_ALLOWANCE_MAX_BYTES as u64,
    )?;
    let Some(bytes) = raw else {
        return Ok(None);
    };
    let bytes = Zeroizing::new(bytes);
    let allowance = PairingAllowance::parse_bytes(&bytes)?;
    if now_secs >= allowance.expires_at {
        return Ok(None);
    }
    if allowance.expires_at - now_secs > PAIRING_ALLOWANCE_MAX_TTL_SECS {
        return Err(format!(
            "pairing allowance TTL exceeds {PAIRING_ALLOWANCE_MAX_TTL_SECS} seconds"
        ));
    }
    Ok(Some(allowance))
}

/// Store a validated pairing allowance whose TTL at `now_secs` does not exceed
/// 10 minutes.
pub fn write_pairing_allowance(allowance: &PairingAllowance, now_secs: u64) -> Result<(), String> {
    allowance.validate_for_write(now_secs)?;
    let bytes = allowance.encode()?;
    crate::with_project_vault_transaction(|directory| {
        write_open_record_unlocked(
            directory,
            PAIRING_ALLOWANCE_ACCOUNT,
            PAIRING_ALLOWANCE_FALLBACK_FILE,
            &bytes,
            "pairing allowance",
        )
    })
}

/// Delete the Mac-level pairing allowance if present.
pub fn delete_pairing_allowance() -> Result<(), String> {
    crate::with_project_vault_transaction(|directory| {
        delete_open_record_unlocked(
            directory,
            PAIRING_ALLOWANCE_ACCOUNT,
            PAIRING_ALLOWANCE_FALLBACK_FILE,
            "pairing allowance",
        )
    })
}

fn is_disallowed_metadata_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}'
        )
}

fn constant_time_bytes_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn read_open_record(
    account: &str,
    fallback_file: &str,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, String> {
    if crate::force_file_vault_backend() {
        return crate::with_project_vault_transaction(|directory| {
            directory.read_owner_only_file_capped(fallback_file, account, max_bytes)
        });
    }
    #[cfg(target_os = "macos")]
    {
        let _ = (fallback_file, max_bytes);
        crate::macos_keychain::read_bytes(&vault_service(), account)
    }
    #[cfg(not(target_os = "macos"))]
    {
        crate::with_project_vault_transaction(|directory| {
            directory.read_owner_only_file_capped(fallback_file, account, max_bytes)
        })
    }
}

fn read_open_record_unlocked(
    directory: &VaultStorageDirectory,
    account: &str,
    fallback_file: &str,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, String> {
    if crate::force_file_vault_backend() {
        return directory.read_owner_only_file_capped(fallback_file, account, max_bytes);
    }
    #[cfg(target_os = "macos")]
    {
        let _ = (directory, fallback_file, max_bytes);
        crate::macos_keychain::read_bytes(&vault_service(), account)
    }
    #[cfg(not(target_os = "macos"))]
    {
        directory.read_owner_only_file_capped(fallback_file, account, max_bytes)
    }
}

fn write_open_record_unlocked(
    directory: &VaultStorageDirectory,
    account: &str,
    fallback_file: &str,
    bytes: &[u8],
    label: &str,
) -> Result<(), String> {
    if crate::force_file_vault_backend() {
        return directory.write_owner_only_file_durable(fallback_file, bytes, label);
    }
    #[cfg(target_os = "macos")]
    {
        let _ = (directory, fallback_file, label);
        crate::macos_keychain::write_bytes(&vault_service(), account, bytes)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = account;
        directory.write_owner_only_file_durable(fallback_file, bytes, label)
    }
}

fn delete_open_record_unlocked(
    directory: &VaultStorageDirectory,
    account: &str,
    fallback_file: &str,
    label: &str,
) -> Result<(), String> {
    if crate::force_file_vault_backend() {
        directory.remove_file_durable(fallback_file, label)?;
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    {
        let _ = (directory, fallback_file, label);
        crate::macos_keychain::delete(&vault_service(), account).map(|_| ())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = account;
        directory.remove_file_durable(fallback_file, label)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fallback::tests::{force_file_vault, with_temp_vault_home};

    #[test]
    fn mac_level_account_names_are_not_projects_and_not_companion_records() {
        for account in [CACHE_HMAC_ACCOUNT, PAIRING_ALLOWANCE_ACCOUNT] {
            assert!(
                !lpm_common::stored_env::is_safe_vault_id(account),
                "{account} must never be listed as a project vault ID"
            );
            assert!(
                !lpm_env_companion::account::is_in_companion_namespace(account),
                "{account} must not be treated as a companion record by older engines"
            );
        }
    }

    #[test]
    fn hmac_sha256_matches_rfc_4231_test_vectors() {
        // RFC 4231 Test Case 1
        let key1 = [0x0bu8; 20];
        let mac1 = hmac_sha256(&key1, &[b"Hi There"]);
        assert_eq!(
            hex::encode(mac1),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );

        // RFC 4231 Test Case 2
        let mac2 = hmac_sha256(b"Jefe", &[b"what do ya want ", b"for nothing?"]);
        assert_eq!(
            hex::encode(mac2),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // RFC 4231 Test Case 6 (key longer than 64-byte block size)
        let key6 = [0xaau8; 131];
        let mac6 = hmac_sha256(
            &key6,
            &[b"Test Using Larger Than Block-Size Key - Hash Key First"],
        );
        assert_eq!(
            hex::encode(mac6),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn fingerprint_hidden_value_is_domain_and_length_separated() {
        let key_a = [0x11u8; CACHE_HMAC_LEN];
        let key_b = [0x22u8; CACHE_HMAC_LEN];
        assert_ne!(
            fingerprint_hidden_value(&key_a, "AB", "C"),
            fingerprint_hidden_value(&key_a, "A", "BC"),
            "length prefix prevents key/value boundary ambiguity"
        );
        assert_ne!(
            fingerprint_hidden_value(&key_a, "DB_PASS", "hunter2"),
            fingerprint_hidden_value(&key_b, "DB_PASS", "hunter2"),
            "different Mac HMAC keys produce distinct fingerprints"
        );
    }

    #[test]
    fn cache_hmac_key_round_trips_is_idempotent_and_fails_closed_when_damaged() {
        with_temp_vault_home(|_home| {
            force_file_vault();

            assert!(read_cache_hmac_key().expect("read absent").is_none());

            let created = get_or_create_cache_hmac_key().expect("create key");
            assert_eq!(created.len(), CACHE_HMAC_LEN);
            assert_ne!(&*created, &[0u8; CACHE_HMAC_LEN]);

            let second = get_or_create_cache_hmac_key().expect("idempotent read");
            assert_eq!(*created, *second);

            let explicit = [0xABu8; CACHE_HMAC_LEN];
            write_cache_hmac_key(&explicit).expect("write explicit");
            assert_eq!(
                *read_cache_hmac_key().expect("read explicit").unwrap(),
                explicit
            );

            // Corrupt the stored file to 16 bytes -> must fail closed and never overwrite.
            let file_path = crate::lpm_root_dir()
                .expect("lpm root")
                .join(CACHE_HMAC_FALLBACK_FILE);
            std::fs::write(&file_path, [0x01u8; 16]).expect("corrupt file");
            assert!(read_cache_hmac_key().is_err());
            assert!(get_or_create_cache_hmac_key().is_err());

            delete_cache_hmac_key().expect("delete damaged");
            assert!(
                read_cache_hmac_key()
                    .expect("absent after delete")
                    .is_none()
            );
        });
    }

    #[test]
    fn pairing_allowance_round_trips_enforces_ten_minute_ttl_and_redacts_code() {
        with_temp_vault_home(|_home| {
            force_file_vault();

            let now = 1_797_100_000_u64;
            let allowance = PairingAllowance::new(
                "ab12cd",
                "usr_123",
                "https://lpm.dev/",
                now + PAIRING_ALLOWANCE_MAX_TTL_SECS,
            )
            .expect("valid allowance");
            assert_eq!(&*allowance.code, "AB12CD");
            assert_eq!(allowance.origin, "https://lpm.dev");
            assert!(
                !format!("{allowance:?}").contains("AB12CD"),
                "Debug must redact pairing code"
            );

            write_pairing_allowance(&allowance, now).expect("write allowance");

            let loaded = read_pairing_allowance(now + 1)
                .expect("read active")
                .expect("active allowance");
            assert!(loaded.matches("ab12cd", "usr_123", "https://lpm.dev/", now + 1));
            assert!(!loaded.matches("ZZZZZZ", "usr_123", "https://lpm.dev", now + 1));
            assert!(!loaded.matches("AB12CD", "usr_other", "https://lpm.dev", now + 1));
            assert!(!loaded.matches("AB12CD", "usr_123", "https://evil.example", now + 1));
            assert!(!loaded.matches(
                "AB12CD",
                "usr_123",
                "https://lpm.dev",
                now + PAIRING_ALLOWANCE_MAX_TTL_SECS
            ));

            // Expired at `expires_at` -> Ok(None).
            assert!(
                read_pairing_allowance(now + PAIRING_ALLOWANCE_MAX_TTL_SECS)
                    .expect("expired returns None")
                    .is_none()
            );

            // Writing TTL > 600s is refused.
            let too_long = PairingAllowance::new(
                "AB12CD",
                "usr_123",
                "https://lpm.dev",
                now + PAIRING_ALLOWANCE_MAX_TTL_SECS + 1,
            )
            .expect("structurally valid");
            assert!(write_pairing_allowance(&too_long, now).is_err());

            // Reading a tampered record with TTL > 600s fails closed.
            let file_path = crate::lpm_root_dir()
                .expect("lpm root")
                .join(PAIRING_ALLOWANCE_FALLBACK_FILE);
            std::fs::write(&file_path, &*too_long.encode().expect("encode"))
                .expect("write tampered ttl");
            assert!(read_pairing_allowance(now).is_err());

            // Malformed JSON fails closed.
            std::fs::write(&file_path, br#"{"code":"AB12CD","extra":1}"#).expect("write bad json");
            assert!(read_pairing_allowance(now).is_err());

            delete_pairing_allowance().expect("delete allowance");
            assert!(read_pairing_allowance(now).expect("absent").is_none());
        });
    }
}
