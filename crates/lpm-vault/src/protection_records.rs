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
//! On macOS, every Keychain operation on these records is strictly
//! non-interactive and never prompts for Touch ID.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex, PoisonError};

use hmac::{Hmac, KeyInit, Mac};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

static PROCESS_CACHE_HMAC: LazyLock<Mutex<HashMap<String, Zeroizing<[u8; CACHE_HMAC_LEN]>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn cache_hmac_scope_key() -> Option<String> {
    #[cfg(target_os = "macos")]
    if !crate::force_file_vault_backend() {
        return Some(format!("keychain:{}", vault_service()));
    }
    let root = lpm_common::LpmRoot::from_env().ok()?;
    Some(format!("file:{}", root.root().display()))
}

#[cfg(test)]
pub(crate) fn invalidate_cached_hmac_key_for_scope() {
    if let Some(scope) = cache_hmac_scope_key() {
        PROCESS_CACHE_HMAC
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&scope);
    }
}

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
const ENV_FILES_FINGERPRINT_DOMAIN: &[u8] = b"lpm-env-files-fingerprint-v1\0";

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
        Some(bytes) => validate_cache_hmac_bytes(&bytes).map(Some),
    }
}

/// Read the Mac-level cache HMAC key, creating and storing 32 random bytes
/// once if absent.
///
/// Never overwrites a damaged record or a key created concurrently by another
/// writer (such as LPM Vault): add-only creation lets the concurrent writer win
/// and returns its stored key.
pub fn get_or_create_cache_hmac_key() -> Result<Zeroizing<[u8; CACHE_HMAC_LEN]>, String> {
    let scope = cache_hmac_scope_key();
    if let Some(ref scope_key) = scope
        && let Some(cached) = PROCESS_CACHE_HMAC
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(scope_key)
    {
        return Ok(cached.clone());
    }
    let key = get_or_create_cache_hmac_key_uncached()?;
    if let Some(scope_key) = scope {
        PROCESS_CACHE_HMAC
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(scope_key, key.clone());
    }
    Ok(key)
}

/// Reads or creates the Mac-level cache HMAC key using an already-held
/// [`crate::storage_transaction::VaultStorageDirectory`] lock, avoiding nested
/// `vault.lock` acquisition when called inside an active vault transaction.
pub(crate) fn get_or_create_cache_hmac_key_unlocked(
    directory: &crate::storage_transaction::VaultStorageDirectory,
) -> Result<Zeroizing<[u8; CACHE_HMAC_LEN]>, String> {
    let scope = cache_hmac_scope_key();
    if let Some(ref scope_key) = scope
        && let Some(cached) = PROCESS_CACHE_HMAC
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(scope_key)
    {
        return Ok(cached.clone());
    }
    let key = get_or_create_cache_hmac_key_with(
        || read_open_record_unlocked(directory, CACHE_HMAC_ACCOUNT, CACHE_HMAC_FALLBACK_FILE, 64),
        |candidate| {
            add_open_record_if_absent_unlocked(
                directory,
                CACHE_HMAC_ACCOUNT,
                CACHE_HMAC_FALLBACK_FILE,
                candidate,
                "cache HMAC key",
            )
        },
    )?;
    if let Some(scope_key) = scope {
        PROCESS_CACHE_HMAC
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(scope_key, key.clone());
    }
    Ok(key)
}

fn get_or_create_cache_hmac_key_uncached() -> Result<Zeroizing<[u8; CACHE_HMAC_LEN]>, String> {
    #[cfg(target_os = "macos")]
    if !crate::force_file_vault_backend() {
        // Fast path on macOS Keychain: single non-interactive open read, no lock.
        if let Some(existing) = read_cache_hmac_key()? {
            return Ok(existing);
        }
    }
    // Single lock acquisition for file fallback and for macOS cold creation.
    crate::with_project_vault_transaction(|directory| {
        get_or_create_cache_hmac_key_with(
            || {
                read_open_record_unlocked(
                    directory,
                    CACHE_HMAC_ACCOUNT,
                    CACHE_HMAC_FALLBACK_FILE,
                    64,
                )
            },
            |candidate| {
                add_open_record_if_absent_unlocked(
                    directory,
                    CACHE_HMAC_ACCOUNT,
                    CACHE_HMAC_FALLBACK_FILE,
                    candidate,
                    "cache HMAC key",
                )
            },
        )
    })
}

fn get_or_create_cache_hmac_key_with(
    mut read: impl FnMut() -> Result<Option<Zeroizing<Vec<u8>>>, String>,
    mut add_if_absent: impl FnMut(&[u8; CACHE_HMAC_LEN]) -> Result<bool, String>,
) -> Result<Zeroizing<[u8; CACHE_HMAC_LEN]>, String> {
    if let Some(bytes) = read()? {
        return validate_cache_hmac_bytes(&bytes);
    }
    let mut candidate = Zeroizing::new([0u8; CACHE_HMAC_LEN]);
    rand::rng().fill_bytes(&mut *candidate);
    if add_if_absent(&candidate)? {
        return Ok(candidate);
    }
    // Another writer (e.g., LPM Vault) created the key concurrently: re-read
    // and return the winning key without overwriting it.
    let stored =
        read()?.ok_or_else(|| "cache HMAC key disappeared after concurrent creation".to_owned())?;
    validate_cache_hmac_bytes(&stored)
}

/// Store an explicit 32-byte Mac-level cache HMAC key (test-only; in
/// production the CLI only creates the key once via [`get_or_create_cache_hmac_key`]).
#[cfg(test)]
pub(crate) fn write_cache_hmac_key(key: &[u8; CACHE_HMAC_LEN]) -> Result<(), String> {
    invalidate_cached_hmac_key_for_scope();
    crate::with_project_vault_transaction(|directory| {
        write_open_record_unlocked(
            directory,
            CACHE_HMAC_ACCOUNT,
            CACHE_HMAC_FALLBACK_FILE,
            key,
            "cache HMAC key",
            true,
        )
    })
}

/// Delete the Mac-level cache HMAC key if present (test-only).
#[cfg(test)]
pub(crate) fn delete_cache_hmac_key() -> Result<(), String> {
    invalidate_cached_hmac_key_for_scope();
    crate::with_project_vault_transaction(|directory| {
        delete_open_record_unlocked(
            directory,
            CACHE_HMAC_ACCOUNT,
            CACHE_HMAC_FALLBACK_FILE,
            "cache HMAC key",
        )
    })
}

/// Compute RFC 2104 HMAC-SHA256 over the concatenation of `chunks` using
/// `hmac::Hmac<Sha256>` (whose `zeroize` feature wipes internal pads and
/// hash midstates on drop).
pub fn hmac_sha256(key: &[u8], chunks: &[&[u8]]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key)
        .expect("HMAC-SHA256 accepts keys of any length");
    for chunk in chunks {
        mac.update(chunk);
    }
    mac.finalize().into_bytes().into()
}

/// Fingerprint the `.env` files a cached task's tools read themselves, keyed by
/// `__lpm_cache_hmac__`.
pub fn fingerprint_env_files(key: &[u8; CACHE_HMAC_LEN], files: &[u8]) -> [u8; 32] {
    hmac_sha256(key, &[ENV_FILES_FINGERPRINT_DOMAIN, files])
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
            || self.principal.trim() != self.principal
            || self
                .principal
                .chars()
                .any(lpm_common::stored_env::is_disallowed_metadata_char)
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
    /// Uses `subtle::ConstantTimeEq` on the uppercased pairing code.
    pub fn matches(&self, code: &str, principal: &str, origin: &str, now_secs: u64) -> bool {
        if !self.is_active(now_secs) {
            return false;
        }
        let Ok(canonical_origin) = crate::crypto::personal::registry_origin(origin) else {
            return false;
        };
        let normalized_code = Zeroizing::new(code.to_ascii_uppercase());
        let code_ok = bool::from(self.code.as_bytes().ct_eq(normalized_code.as_bytes()));
        code_ok && self.principal == principal && self.origin == canonical_origin
    }
}

/// Non-consuming check of whether an active pairing allowance matches `code`
/// (and `principal` / `origin` when provided) at `now_secs`.
///
/// Deletes an expired allowance atomically inside the lock (matching
/// [`take_matching_pairing_allowance`]) and fails closed on malformed records
/// or allowances whose TTL exceeds 10 minutes. Valid matching allowances remain
/// stored so the caller can consume them atomically via
/// [`take_matching_pairing_allowance`] right before the final send.
pub fn peek_pairing_allowance_matches(
    code: &str,
    principal: Option<&str>,
    origin: Option<&str>,
    now_secs: u64,
) -> Result<bool, String> {
    crate::with_project_vault_transaction(|directory| {
        let raw = read_open_record_unlocked(
            directory,
            PAIRING_ALLOWANCE_ACCOUNT,
            PAIRING_ALLOWANCE_FALLBACK_FILE,
            PAIRING_ALLOWANCE_MAX_BYTES as u64,
        )?;
        let Some(bytes) = raw else {
            return Ok(false);
        };
        let allowance = PairingAllowance::parse_bytes(&bytes)?;
        if now_secs >= allowance.expires_at {
            delete_open_record_unlocked(
                directory,
                PAIRING_ALLOWANCE_ACCOUNT,
                PAIRING_ALLOWANCE_FALLBACK_FILE,
                "pairing allowance",
            )?;
            return Ok(false);
        }
        if allowance.expires_at - now_secs > PAIRING_ALLOWANCE_MAX_TTL_SECS {
            return Err(format!(
                "pairing allowance TTL exceeds {PAIRING_ALLOWANCE_MAX_TTL_SECS} seconds"
            ));
        }
        let normalized_code = Zeroizing::new(code.to_ascii_uppercase());
        let code_ok = bool::from(allowance.code.as_bytes().ct_eq(normalized_code.as_bytes()));
        if !code_ok {
            return Ok(false);
        }
        if let Some(expected_principal) = principal
            && allowance.principal != expected_principal
        {
            return Ok(false);
        }
        if let Some(expected_origin) = origin {
            let Ok(canonical_origin) = crate::crypto::personal::registry_origin(expected_origin)
            else {
                return Ok(false);
            };
            if allowance.origin != canonical_origin {
                return Ok(false);
            }
        }
        Ok(true)
    })
}

/// Atomically verify and consume a matching pairing allowance inside the vault
/// lock so a single allowance cannot be replayed across multiple runs, and a
/// wrong code never burns an active allowance.
///
/// - Returns `Ok(false)` when absent, expired (deleting the expired record
///   atomically inside the lock so clock rollback cannot revive it), or when
///   an active allowance does not match `(code, principal, origin)`.
/// - Returns `Ok(true)` and atomically deletes the record when an active
///   allowance matches.
/// - Fails closed (`Err`) if the stored record is malformed or claims a TTL
///   exceeding 10 minutes.
pub fn take_matching_pairing_allowance(
    code: &str,
    principal: &str,
    origin: &str,
    now_secs: u64,
) -> Result<bool, String> {
    crate::with_project_vault_transaction(|directory| {
        let raw = read_open_record_unlocked(
            directory,
            PAIRING_ALLOWANCE_ACCOUNT,
            PAIRING_ALLOWANCE_FALLBACK_FILE,
            PAIRING_ALLOWANCE_MAX_BYTES as u64,
        )?;
        let Some(bytes) = raw else {
            return Ok(false);
        };
        let allowance = PairingAllowance::parse_bytes(&bytes)?;
        if now_secs >= allowance.expires_at {
            delete_open_record_unlocked(
                directory,
                PAIRING_ALLOWANCE_ACCOUNT,
                PAIRING_ALLOWANCE_FALLBACK_FILE,
                "pairing allowance",
            )?;
            return Ok(false);
        }
        if allowance.expires_at - now_secs > PAIRING_ALLOWANCE_MAX_TTL_SECS {
            return Err(format!(
                "pairing allowance TTL exceeds {PAIRING_ALLOWANCE_MAX_TTL_SECS} seconds"
            ));
        }
        if !allowance.matches(code, principal, origin, now_secs) {
            return Ok(false);
        }
        delete_open_record_unlocked(
            directory,
            PAIRING_ALLOWANCE_ACCOUNT,
            PAIRING_ALLOWANCE_FALLBACK_FILE,
            "pairing allowance",
        )?;
        Ok(true)
    })
}

/// Store a validated pairing allowance whose TTL at `now_secs` does not exceed
/// 10 minutes. In production LPM Vault writes `__lpm_pairing_allowance__`; the
/// CLI only consumes it via [`take_matching_pairing_allowance`].
#[cfg(any(test, feature = "acceptance-test-hooks"))]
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
            true,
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

fn read_open_record(
    account: &str,
    fallback_file: &str,
    max_bytes: u64,
) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    if crate::force_file_vault_backend() {
        return crate::with_project_vault_transaction(|directory| {
            Ok(directory
                .read_owner_only_file_capped(fallback_file, account, max_bytes)?
                .map(Zeroizing::new))
        });
    }
    #[cfg(target_os = "macos")]
    {
        let _ = (fallback_file, max_bytes);
        crate::macos_keychain::read_open_bytes_non_interactive(&vault_service(), account)
    }
    #[cfg(not(target_os = "macos"))]
    {
        crate::with_project_vault_transaction(|directory| {
            Ok(directory
                .read_owner_only_file_capped(fallback_file, account, max_bytes)?
                .map(Zeroizing::new))
        })
    }
}

fn read_open_record_unlocked(
    directory: &VaultStorageDirectory,
    account: &str,
    fallback_file: &str,
    max_bytes: u64,
) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    if crate::force_file_vault_backend() {
        return Ok(directory
            .read_owner_only_file_capped(fallback_file, account, max_bytes)?
            .map(Zeroizing::new));
    }
    #[cfg(target_os = "macos")]
    {
        let _ = (directory, fallback_file, max_bytes);
        crate::macos_keychain::read_open_bytes_non_interactive(&vault_service(), account)
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(directory
            .read_owner_only_file_capped(fallback_file, account, max_bytes)?
            .map(Zeroizing::new))
    }
}

fn add_open_record_if_absent_unlocked(
    directory: &VaultStorageDirectory,
    account: &str,
    fallback_file: &str,
    bytes: &[u8],
    label: &str,
) -> Result<bool, String> {
    if crate::force_file_vault_backend() {
        if directory.entry_exists(fallback_file)? {
            return Ok(false);
        }
        directory.write_owner_only_file_durable(fallback_file, bytes, label)?;
        return Ok(true);
    }
    #[cfg(target_os = "macos")]
    {
        let _ = (directory, fallback_file, label);
        crate::macos_keychain::add_open_bytes_non_interactive(&vault_service(), account, bytes)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = account;
        if directory.entry_exists(fallback_file)? {
            return Ok(false);
        }
        directory.write_owner_only_file_durable(fallback_file, bytes, label)?;
        Ok(true)
    }
}

#[cfg(any(test, feature = "acceptance-test-hooks"))]
fn write_open_record_unlocked(
    directory: &VaultStorageDirectory,
    account: &str,
    fallback_file: &str,
    bytes: &[u8],
    label: &str,
    update_first: bool,
) -> Result<(), String> {
    if crate::force_file_vault_backend() {
        return directory.write_owner_only_file_durable(fallback_file, bytes, label);
    }
    #[cfg(target_os = "macos")]
    {
        let _ = (directory, fallback_file, label);
        crate::macos_keychain::write_open_bytes_non_interactive(
            &vault_service(),
            account,
            bytes,
            update_first,
        )
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (account, update_first);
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
        crate::macos_keychain::delete_open_non_interactive(&vault_service(), account)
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
        let key1 = [0x0bu8; 20];
        let mac1 = hmac_sha256(&key1, &[b"Hi There"]);
        assert_eq!(
            hex::encode(mac1),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );

        let mac2 = hmac_sha256(b"Jefe", &[b"what do ya want ", b"for nothing?"]);
        assert_eq!(
            hex::encode(mac2),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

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
    fn concurrent_cache_hmac_creator_wins_without_being_overwritten() {
        let concurrent_key = [0x5Au8; CACHE_HMAC_LEN];
        let stored = std::cell::RefCell::new(None::<Vec<u8>>);
        let result = get_or_create_cache_hmac_key_with(
            || Ok(stored.borrow().clone().map(Zeroizing::new)),
            |_candidate| {
                // Simulate Vault creating the key between read and add.
                *stored.borrow_mut() = Some(concurrent_key.to_vec());
                Ok(false)
            },
        )
        .expect("re-read winning key");
        assert_eq!(*result, concurrent_key);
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
    fn pairing_allowance_round_trips_consumes_once_deletes_on_expiry_and_matches_fixture() {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Fixture {
            schema_version: u8,
            cases: Vec<FixtureCase>,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct FixtureCase {
            name: String,
            now_secs: u64,
            json: String,
            valid: bool,
            active: bool,
        }

        let fixture: Fixture =
            serde_json::from_str(include_str!("../tests/fixtures/pairing-allowance-v1.json"))
                .expect("fixture decodes");
        assert_eq!(fixture.schema_version, 1);
        for case in fixture.cases {
            let parsed = PairingAllowance::parse_bytes(case.json.as_bytes());
            assert_eq!(parsed.is_ok(), case.valid, "{}", case.name);
            if let Ok(allowance) = parsed {
                assert_eq!(
                    allowance.is_active(case.now_secs),
                    case.active,
                    "{}",
                    case.name
                );
            }
        }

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

            // Reject invisible/whitespace principals.
            assert!(
                PairingAllowance::new("AB12CD", " usr_123", "https://lpm.dev", now + 60).is_err()
            );
            assert!(
                PairingAllowance::new("AB12CD", "usr\u{200B}_123", "https://lpm.dev", now + 60)
                    .is_err()
            );

            write_pairing_allowance(&allowance, now).expect("write allowance");

            // Mismatched code/principal/origin returns false WITHOUT burning the allowance.
            assert!(
                !take_matching_pairing_allowance("ZZZZZZ", "usr_123", "https://lpm.dev", now + 1)
                    .expect("wrong code")
            );
            assert!(
                !take_matching_pairing_allowance("AB12CD", "usr_other", "https://lpm.dev", now + 1)
                    .expect("wrong principal")
            );
            assert!(
                !take_matching_pairing_allowance(
                    "AB12CD",
                    "usr_123",
                    "https://evil.example",
                    now + 1
                )
                .expect("wrong origin")
            );

            // Matching call consumes once atomically; replay returns false.
            assert!(
                take_matching_pairing_allowance("ab12cd", "usr_123", "https://lpm.dev/", now + 1)
                    .expect("matching take")
            );
            assert!(
                !take_matching_pairing_allowance("ab12cd", "usr_123", "https://lpm.dev/", now + 2)
                    .expect("replay returns false")
            );

            // Expired attempt deletes the record atomically inside the lock so a clock
            // rollback cannot revive it.
            write_pairing_allowance(&allowance, now).expect("rewrite allowance");
            assert!(
                !take_matching_pairing_allowance(
                    "ab12cd",
                    "usr_123",
                    "https://lpm.dev",
                    now + PAIRING_ALLOWANCE_MAX_TTL_SECS,
                )
                .expect("expired returns false")
            );
            assert!(
                !take_matching_pairing_allowance("ab12cd", "usr_123", "https://lpm.dev", now + 1)
                    .expect("clock rollback must not revive deleted expired allowance")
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

            // Tampered record with TTL > 600s fails closed.
            let file_path = crate::lpm_root_dir()
                .expect("lpm root")
                .join(PAIRING_ALLOWANCE_FALLBACK_FILE);
            std::fs::write(&file_path, &*too_long.encode().expect("encode"))
                .expect("write tampered ttl");
            assert!(
                take_matching_pairing_allowance("AB12CD", "usr_123", "https://lpm.dev", now)
                    .is_err()
            );

            // Malformed JSON fails closed.
            std::fs::write(&file_path, br#"{"code":"AB12CD","extra":1}"#).expect("write bad json");
            assert!(
                take_matching_pairing_allowance("AB12CD", "usr_123", "https://lpm.dev", now)
                    .is_err()
            );

            delete_pairing_allowance().expect("delete allowance");
            assert!(
                !take_matching_pairing_allowance("AB12CD", "usr_123", "https://lpm.dev", now)
                    .expect("absent")
            );
        });
    }

    #[test]
    fn peek_pairing_allowance_is_non_consuming_deletes_expired_and_fails_closed() {
        with_temp_vault_home(|_| {
            force_file_vault();
            let now = 1_750_000_000u64;
            let allowance = PairingAllowance::new(
                "AB12CD",
                "usr_123",
                "https://lpm.dev",
                now + PAIRING_ALLOWANCE_MAX_TTL_SECS,
            )
            .expect("valid allowance");
            write_pairing_allowance(&allowance, now).expect("write allowance");

            // Non-consuming peek succeeds repeatedly for code-only and full tuple.
            assert!(peek_pairing_allowance_matches("ab12cd", None, None, now + 1).unwrap());
            assert!(
                peek_pairing_allowance_matches(
                    "AB12CD",
                    Some("usr_123"),
                    Some("https://lpm.dev/"),
                    now + 2,
                )
                .unwrap()
            );
            assert!(
                !peek_pairing_allowance_matches(
                    "AB12CD",
                    Some("usr_other"),
                    Some("https://lpm.dev"),
                    now + 2,
                )
                .unwrap()
            );
            // Still present for atomic take afterward.
            assert!(
                take_matching_pairing_allowance("AB12CD", "usr_123", "https://lpm.dev", now + 3)
                    .unwrap()
            );

            // Expired peek deletes the record atomically so clock rollback cannot revive it.
            write_pairing_allowance(&allowance, now).expect("rewrite allowance");
            assert!(
                !peek_pairing_allowance_matches(
                    "AB12CD",
                    None,
                    None,
                    now + PAIRING_ALLOWANCE_MAX_TTL_SECS,
                )
                .unwrap()
            );
            assert!(!peek_pairing_allowance_matches("AB12CD", None, None, now + 1).unwrap());

            // Malformed record fails closed.
            let file_path = crate::lpm_root_dir()
                .expect("lpm root")
                .join(PAIRING_ALLOWANCE_FALLBACK_FILE);
            std::fs::write(&file_path, b"{bad").expect("write bad json");
            assert!(peek_pairing_allowance_matches("AB12CD", None, None, now).is_err());
        });
    }
}
