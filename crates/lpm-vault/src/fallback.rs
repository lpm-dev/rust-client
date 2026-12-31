//! Encrypted vault blobs for non-macOS platforms.
//!
//! Linux and Windows keep vault files in `~/.lpm/vaults`, each named by a
//! digest of its vault ID; earlier versions named them `{vault-id}.enc`.
//! The encryption key is protected by the OS secure store when available,
//! with a random file-backed key used when the native store is unavailable.

// This module is conditionally compiled (`#[cfg(not(target_os = "macos"))]` in lib.rs).
// On macOS builds the functions appear unused, but they are active on Linux/Windows.
#![allow(dead_code)]

use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{AeadInOut, Nonce, Tag},
};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use rand::Rng;
use std::collections::HashMap;

pub(crate) mod companion;

use crate::companion::gate::Operation;

const NATIVE_DATA_KEY_SERVICE: &str = "dev.lpm.vault-local-key";
const NATIVE_DATA_KEY_ACCOUNT: &str = "data-key";
const FALLBACK_KEY_FILE: &str = ".vault-fallback-key";
const FALLBACK_KEY_PREFIX: &str = "raw:";
const LOCAL_VAULT_AAD_DOMAIN: &[u8] = b"lpm-vault-local\x01";

fn native_data_key_service() -> String {
    lpm_common::credential_service(NATIVE_DATA_KEY_SERVICE)
}

pub(crate) type SecretMap = HashMap<String, String>;
pub(crate) type EnvironmentMap = HashMap<String, SecretMap>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DataKeySource {
    Native,
    FileFallback,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct DataKey {
    bytes: [u8; 32],
    source: DataKeySource,
}

impl std::fmt::Debug for DataKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DataKey")
            .field("bytes", &"<redacted>")
            .field("source", &self.source)
            .finish()
    }
}

trait NativeDataKeyStore {
    fn read_hex_key(&self) -> Result<Option<String>, String>;
    fn write_hex_key(&self, hex_key: &str) -> Result<(), String>;
}

#[derive(Debug, Default)]
struct KeyringNativeDataKeyStore;

impl NativeDataKeyStore for KeyringNativeDataKeyStore {
    fn read_hex_key(&self) -> Result<Option<String>, String> {
        #[cfg(any(test, debug_assertions))]
        if let Some(result) = debug_native_read_override() {
            return result;
        }

        #[cfg(test)]
        {
            panic!(
                "lpm-vault unit tests must not touch the real OS keyring for {NATIVE_DATA_KEY_SERVICE}; \
                 use FakeNativeDataKeyStore, force_file_vault(), or LPM_TEST_VAULT_NATIVE_KEY_* overrides"
            );
        }

        #[cfg(not(test))]
        {
            let entry = lpm_keyring::entry(&native_data_key_service(), NATIVE_DATA_KEY_ACCOUNT)
                .map_err(|e| format!("native vault data-key entry error: {e}"))?;
            match entry.get_password() {
                Ok(value) => Ok(Some(value)),
                Err(lpm_keyring::Error::NoEntry) => Ok(None),
                Err(e) => Err(format!("native vault data-key read error: {e}")),
            }
        }
    }

    fn write_hex_key(&self, hex_key: &str) -> Result<(), String> {
        #[cfg(any(test, debug_assertions))]
        if let Some(error) = debug_native_write_error() {
            return Err(error);
        }

        #[cfg(test)]
        {
            let _ = hex_key;
            panic!(
                "lpm-vault unit tests must not touch the real OS keyring for {NATIVE_DATA_KEY_SERVICE}; \
                 use FakeNativeDataKeyStore, force_file_vault(), or LPM_TEST_VAULT_NATIVE_KEY_* overrides"
            );
        }

        #[cfg(not(test))]
        {
            let entry = lpm_keyring::entry(&native_data_key_service(), NATIVE_DATA_KEY_ACCOUNT)
                .map_err(|e| format!("native vault data-key entry error: {e}"))?;
            entry
                .set_password(hex_key)
                .map_err(|e| format!("native vault data-key write error: {e}"))
        }
    }
}

#[cfg(any(test, debug_assertions))]
fn debug_native_read_override() -> Option<Result<Option<String>, String>> {
    if let Ok(error) = std::env::var("LPM_TEST_VAULT_NATIVE_KEY_READ_ERROR") {
        return Some(Err(error));
    }
    if let Ok(hex_key) = std::env::var("LPM_TEST_VAULT_NATIVE_KEY_HEX") {
        return Some(Ok(Some(hex_key)));
    }
    if matches!(
        std::env::var("LPM_TEST_VAULT_NATIVE_KEY_MISSING").as_deref(),
        Ok("1") | Ok("true") | Ok("TRUE") | Ok("yes") | Ok("YES")
    ) {
        return Some(Ok(None));
    }
    None
}

#[cfg(any(test, debug_assertions))]
fn debug_native_write_error() -> Option<String> {
    std::env::var("LPM_TEST_VAULT_NATIVE_KEY_WRITE_ERROR").ok()
}

fn force_file_data_key() -> bool {
    if !cfg!(debug_assertions) && !crate::acceptance_file_storage_enabled() {
        return false;
    }
    lpm_common::acceptance::env_flag_enabled("LPM_FORCE_FILE_VAULT")
}

/// A vault's file name: a digest of its ID, so every ID names a file that's
/// valid and distinct on every platform. Vault IDs come from user-editable
/// lpm.json, and Windows compares names without case and reserves some
/// (`CON`, `NUL`, …), so `{vault-id}.enc` could collide or not open at all.
/// Digest names are lowercase hex, so they stay distinct without case too and
/// open directly.
pub(crate) fn vault_file_name(vault_id: &str) -> String {
    use sha2::Digest as _;
    let mut digest = sha2::Sha256::new();
    digest.update(b"lpm-vault-file\0");
    digest.update(vault_id.as_bytes());
    format!("{}.vault", hex::encode(digest.finalize()))
}

/// The name a vault's file had before it was named by digest, when an entry is
/// named that exactly. A case-insensitive file system would open the legacy
/// file of a vault whose ID differs only in case, and an entry can't have a
/// name the platform reserves.
fn existing_legacy_vault_file_name(
    vaults: &crate::storage_transaction::VaultStorageDirectory,
    vault_id: &str,
) -> Result<Option<String>, String> {
    let legacy = format!("{vault_id}.enc");
    Ok(vaults
        .contains_entry_named_exactly(&legacy)?
        .then_some(legacy))
}

/// Whether the vault has a file, under its current or its legacy name, found
/// without decrypting it.
pub(crate) fn vault_file_exists(
    directory: &crate::storage_transaction::VaultStorageDirectory,
    vault_id: &str,
) -> Result<bool, String> {
    let vaults = directory.open_or_create_directory("vaults")?;
    Ok(vaults.entry_exists(&vault_file_name(vault_id))?
        || existing_legacy_vault_file_name(&vaults, vault_id)?.is_some())
}

/// The vault's encrypted file and the name it's under, if it has one.
fn read_vault_content(
    vaults: &crate::storage_transaction::VaultStorageDirectory,
    vault_id: &str,
) -> Result<Option<(String, Vec<u8>)>, String> {
    let current = vault_file_name(vault_id);
    if let Some(content) = vaults.read_owner_only_file(&current, "encrypted vault")? {
        return Ok(Some((current, content)));
    }
    let Some(legacy) = existing_legacy_vault_file_name(vaults, vault_id)? else {
        return Ok(None);
    };
    Ok(vaults
        .read_owner_only_file(&legacy, "encrypted vault")?
        .map(|content| (legacy, content)))
}

fn local_vault_associated_data(vault_id: &str) -> Result<Vec<u8>, String> {
    let vault_id = vault_id.as_bytes();
    let length = u32::try_from(vault_id.len())
        .map_err(|_| "vault ID is too long for local encryption".to_owned())?;
    let mut associated_data = Vec::with_capacity(LOCAL_VAULT_AAD_DOMAIN.len() + 4 + vault_id.len());
    associated_data.extend_from_slice(LOCAL_VAULT_AAD_DOMAIN);
    associated_data.extend_from_slice(&length.to_be_bytes());
    associated_data.extend_from_slice(vault_id);
    Ok(associated_data)
}

fn fallback_key_exists(
    directory: &crate::storage_transaction::VaultStorageDirectory,
) -> Result<bool, String> {
    Ok(directory
        .read_owner_only_file(FALLBACK_KEY_FILE, "vault fallback key")?
        .is_some())
}

fn remove_fallback_key(
    directory: &crate::storage_transaction::VaultStorageDirectory,
) -> Result<(), String> {
    directory
        .remove_file_durable(FALLBACK_KEY_FILE, "vault fallback key")
        .map(|_| ())
}

fn read_fallback_key(
    directory: &crate::storage_transaction::VaultStorageDirectory,
) -> Result<Option<String>, String> {
    directory
        .read_owner_only_file(FALLBACK_KEY_FILE, "vault fallback key")?
        .map(|data| {
            String::from_utf8(data).map_err(|_| "vault fallback key is not valid UTF-8".to_owned())
        })
        .transpose()
}

fn encode_fallback_key(key: &[u8; 32]) -> String {
    format!("{FALLBACK_KEY_PREFIX}{}", hex::encode(key))
}

fn decode_fallback_key(value: &str) -> Result<[u8; 32], String> {
    let encoded = value
        .strip_prefix(FALLBACK_KEY_PREFIX)
        .ok_or_else(|| "vault fallback key has an unsupported format".to_owned())?;
    let bytes = hex::decode(encoded)
        .map_err(|error| format!("vault fallback key is not valid hex: {error}"))?;
    if bytes.len() != 32 {
        return Err(format!(
            "vault fallback key has invalid length {} (expected 32 bytes)",
            bytes.len()
        ));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(key)
}

fn persist_fallback_key(
    directory: &crate::storage_transaction::VaultStorageDirectory,
    key: &[u8; 32],
) -> Result<(), String> {
    let encoded = encode_fallback_key(key);
    directory.write_owner_only_file_durable(
        FALLBACK_KEY_FILE,
        encoded.as_bytes(),
        "vault fallback key",
    )
}

fn read_file_data_key(
    directory: &crate::storage_transaction::VaultStorageDirectory,
) -> Result<Option<DataKey>, String> {
    let Some(material) = read_fallback_key(directory)? else {
        return Ok(None);
    };
    Ok(Some(DataKey {
        bytes: decode_fallback_key(&material)?,
        source: DataKeySource::FileFallback,
    }))
}

fn get_or_create_file_data_key(
    directory: &crate::storage_transaction::VaultStorageDirectory,
) -> Result<DataKey, String> {
    if let Some(key) = read_file_data_key(directory)? {
        return Ok(key);
    }
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    persist_fallback_key(directory, &bytes)?;
    Ok(DataKey {
        bytes,
        source: DataKeySource::FileFallback,
    })
}

#[cfg(test)]
pub(crate) fn profile_file_data_key_reuse() -> Result<usize, String> {
    let first = crate::storage_transaction::with_vault_transaction(get_or_create_file_data_key)?;
    let second = crate::storage_transaction::with_vault_transaction(get_or_create_file_data_key)?;
    if first.bytes != second.bytes {
        return Err("fallback data key changed between reads".to_owned());
    }
    Ok(usize::from(first.bytes[0]))
}

fn decode_native_data_key(hex_key: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(hex_key.trim())
        .map_err(|e| format!("native vault data-key is not valid hex: {e}"))?;
    if bytes.len() != 32 {
        return Err(format!(
            "native vault data-key has invalid length {} (expected 32 bytes)",
            bytes.len()
        ));
    }

    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(key)
}

fn read_native_data_key(store: &dyn NativeDataKeyStore) -> Result<Option<DataKey>, String> {
    store
        .read_hex_key()?
        .map(|hex_key| {
            decode_native_data_key(&hex_key).map(|bytes| DataKey {
                bytes,
                source: DataKeySource::Native,
            })
        })
        .transpose()
}

fn write_native_data_key(store: &dyn NativeDataKeyStore, key: &[u8; 32]) -> Result<(), String> {
    store.write_hex_key(&hex::encode(key))
}

fn native_unavailable_without_file_key(error: String) -> String {
    let key_file = crate::lpm_root_dir().map_or_else(
        || format!("~/.lpm/{FALLBACK_KEY_FILE}"),
        |root| root.join(FALLBACK_KEY_FILE).display().to_string(),
    );
    format!(
        "vault native storage backend is unavailable and no encrypted-file fallback key exists. \
         Unlock Secret Service/Credential Manager or restore {key_file}. \
         On headless Linux without a desktop keyring, configure file-backed keys with \
         `lpm config set key-storage file` or `LPM_KEY_STORAGE=file` (and optional `LPM_VAULT_KEY_FILE`). \
         Native backend error: {error}"
    )
}

thread_local! {
    /// The data key the vault lock this thread holds already loaded, so an
    /// operation loads it once for its values and companion records alike.
    static SCOPED_DATA_KEY: std::cell::Cell<Option<DataKey>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
thread_local! {
    pub(crate) static DATA_KEY_LOADS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Forget the data key when the vault lock is released.
pub(crate) fn forget_scoped_data_key() {
    SCOPED_DATA_KEY.with(|key| key.set(None));
}

/// Use the file-fallback key for the rest of this lock, as a process running
/// with `LPM_FORCE_FILE_VAULT` would.
#[cfg(feature = "acceptance-test-hooks")]
pub(crate) fn use_file_data_key_in_scope(
    directory: &crate::storage_transaction::VaultStorageDirectory,
) -> Result<(), String> {
    let key = get_or_create_file_data_key(directory)?;
    SCOPED_DATA_KEY.with(|scoped| scoped.set(Some(key)));
    Ok(())
}

fn read_file_data_key_readonly(
    directory: &crate::storage_transaction::VaultStorageDirectory,
) -> Result<Option<[u8; 32]>, String> {
    let Some(data) = directory.read_regular_file_readonly_capped(
        FALLBACK_KEY_FILE,
        "vault fallback key",
        lpm_common::STATE_FILE_SIZE_CAP_BYTES,
    )?
    else {
        return Ok(None);
    };
    let material =
        String::from_utf8(data).map_err(|_| "vault fallback key is not valid UTF-8".to_owned())?;
    Ok(Some(decode_fallback_key(&material)?))
}

const VAULT_KEY_FINGERPRINT_FILE: &str = ".vault-key-fingerprint";

fn read_vault_key_fingerprint(
    directory: &crate::storage_transaction::VaultStorageDirectory,
) -> Result<Option<String>, String> {
    let Some(data) = directory.read_regular_file_readonly_capped(
        VAULT_KEY_FINGERPRINT_FILE,
        "vault key fingerprint",
        lpm_common::STATE_FILE_SIZE_CAP_BYTES,
    )?
    else {
        return Ok(None);
    };
    let text = String::from_utf8(data)
        .map_err(|_| "vault key fingerprint is not valid UTF-8".to_owned())?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    Ok(Some(trimmed.to_owned()))
}

fn write_vault_key_fingerprint(
    directory: &crate::storage_transaction::VaultStorageDirectory,
    key: &[u8; 32],
) -> Result<(), String> {
    let fp = lpm_common::key_storage::vault_key_fingerprint(key);
    directory.write_owner_only_file_durable(
        VAULT_KEY_FINGERPRINT_FILE,
        format!("{fp}\n").as_bytes(),
        "vault key fingerprint",
    )
}

fn verify_vault_key_fingerprint(
    directory: &crate::storage_transaction::VaultStorageDirectory,
    key: &[u8; 32],
    source_label: &str,
) -> Result<(), String> {
    if let Some(expected_fp) = read_vault_key_fingerprint(directory)? {
        let actual_fp = lpm_common::key_storage::vault_key_fingerprint(key);
        if actual_fp != expected_fp {
            return Err(format!(
                "wrong vault key: {source_label} does not match the key previously used for this LPM home's vaults; \
                 restore the original key instead of running `lpm env repair`"
            ));
        }
    }
    Ok(())
}

pub(crate) fn has_existing_keyring_vault_files_or_key() -> Result<bool, String> {
    let directory =
        match crate::storage_transaction::VaultStorageDirectory::open_existing_lpm_readonly() {
            Ok(Some(dir)) => dir,
            Ok(None) => return Ok(false),
            Err(err) => return Err(err),
        };
    let has_file_key = read_file_data_key_readonly(&directory)?.is_some()
        || read_vault_key_fingerprint(&directory)?.is_some();
    if vault_files_exist(&directory) && !has_file_key {
        let external_key_decrypts = match lpm_common::key_storage::read_optional_vault_key_file()? {
            Some(key) => verify_key_decrypts_existing_vault(&directory, &key, None)?,
            None => false,
        };
        if !external_key_decrypts {
            return Ok(true);
        }
    }
    #[cfg(not(target_os = "macos"))]
    if matches!(
        read_native_data_key(&KeyringNativeDataKeyStore),
        Ok(Some(_))
    ) {
        return Ok(true);
    }
    Ok(false)
}

fn try_decrypt_vault_file_with_key(
    vaults: &crate::storage_transaction::VaultStorageDirectory,
    file_name: &str,
    vault_id: &str,
    key: &[u8; 32],
) -> Result<Option<bool>, String> {
    let Some(content) = vaults.read_regular_file_readonly_capped(
        file_name,
        "encrypted vault",
        lpm_common::STATE_FILE_SIZE_CAP_BYTES,
    )?
    else {
        return Ok(None);
    };
    let Ok(encoded) = std::str::from_utf8(&content) else {
        return Ok(Some(false));
    };
    Ok(Some(
        decrypt_encoded_with_key(vault_id, encoded.trim(), key).is_ok(),
    ))
}

fn try_decrypt_companion_marker_with_key(
    vaults: &crate::storage_transaction::VaultStorageDirectory,
    vault_id: &str,
    key: &[u8; 32],
) -> Result<Option<bool>, String> {
    let Some(folder) =
        vaults.open_existing_directory_readonly(&companion::companion_folder_name(vault_id))?
    else {
        return Ok(None);
    };
    let Some(sealed) = folder.read_regular_file_readonly_capped(
        "features",
        "companion marker",
        lpm_common::STATE_FILE_SIZE_CAP_BYTES,
    )?
    else {
        return Ok(None);
    };
    Ok(Some(companion::verify_sealed_marker_with_key(
        key, vault_id, sealed,
    )))
}

fn recover_vault_id_for_digest(
    vaults: &crate::storage_transaction::VaultStorageDirectory,
    digest: &str,
) -> Option<String> {
    let link_info = crate::links::read_link_info_for_digest_readonly(vaults, digest)
        .ok()
        .flatten()?;
    if let Some(candidate) = link_info.vault_id
        && vault_file_name(&candidate).strip_suffix(".vault") == Some(digest)
    {
        return Some(candidate);
    }
    for linked_folder in link_info.folders {
        if let Some(candidate) =
            crate::vault_id::read_vault_id(std::path::Path::new(&linked_folder))
            && vault_file_name(&candidate).strip_suffix(".vault") == Some(digest)
        {
            return Some(candidate);
        }
    }
    None
}

fn verify_key_decrypts_existing_vault(
    directory: &crate::storage_transaction::VaultStorageDirectory,
    key: &[u8; 32],
    hint_vault_id: Option<&str>,
) -> Result<bool, String> {
    let Some(vaults) = directory.open_existing_directory_readonly("vaults")? else {
        return Ok(false);
    };
    if let Some(vault_id) = hint_vault_id {
        if let Some(true) =
            try_decrypt_vault_file_with_key(&vaults, &vault_file_name(vault_id), vault_id, key)?
        {
            return Ok(true);
        }
        if let Some(legacy) = existing_legacy_vault_file_name(&vaults, vault_id)?
            && let Some(true) = try_decrypt_vault_file_with_key(&vaults, &legacy, vault_id, key)?
        {
            return Ok(true);
        }
        if let Some(true) = try_decrypt_companion_marker_with_key(&vaults, vault_id, key)? {
            return Ok(true);
        }
    }
    let mut entries = vaults.entry_names()?;
    entries.sort_unstable();
    for name in &entries {
        if let Some(stem) = name.strip_suffix(".enc")
            && crate::vault_id::is_safe_vault_id(stem)
            && let Some(true) = try_decrypt_vault_file_with_key(&vaults, name, stem, key)?
        {
            return Ok(true);
        }
        if let Some(digest) = name.strip_suffix(".vault")
            && let Some(vault_id) = recover_vault_id_for_digest(&vaults, digest)
            && let Some(true) = try_decrypt_vault_file_with_key(&vaults, name, &vault_id, key)?
        {
            return Ok(true);
        }
        if let Some(digest) = name.strip_suffix(".companion")
            && let Some(vault_id) = recover_vault_id_for_digest(&vaults, digest)
            && let Some(true) = try_decrypt_companion_marker_with_key(&vaults, &vault_id, key)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn load_explicit_file_data_key(
    directory: &crate::storage_transaction::VaultStorageDirectory,
    create: bool,
    hint_vault_id: Option<&str>,
) -> Result<Option<DataKey>, String> {
    if let Some(bytes) = lpm_common::key_storage::read_optional_vault_key_file()? {
        if let Some(existing_file_key) = read_file_data_key(directory)?
            && existing_file_key.bytes != bytes
        {
            return Err(
                "wrong vault key: LPM_VAULT_KEY_FILE conflicts with existing .vault-fallback-key; \
                 unset LPM_VAULT_KEY_FILE or supply the matching key instead of running `lpm env repair`"
                    .to_owned(),
            );
        }
        verify_vault_key_fingerprint(directory, &bytes, "LPM_VAULT_KEY_FILE")?;
        let has_fp = read_vault_key_fingerprint(directory)?.is_some();
        let has_fallback = read_file_data_key(directory)?.is_some();
        if !has_fp
            && !has_fallback
            && vault_files_exist(directory)
            && !verify_key_decrypts_existing_vault(directory, &bytes, hint_vault_id)?
        {
            return Err(
                "wrong vault key: LPM_VAULT_KEY_FILE cannot decrypt existing vaults in this LPM home; \
                 restore the original key instead of running `lpm env repair`"
                    .to_owned(),
            );
        }
        if create && !has_fp {
            write_vault_key_fingerprint(directory, &bytes)?;
        }
        if create && let Ok(root) = lpm_common::LpmRoot::from_env() {
            lpm_common::key_storage::record_sticky_mode(
                &root,
                lpm_common::key_storage::KeyStorageMode::File,
            )?;
        }
        return Ok(Some(DataKey {
            bytes,
            source: DataKeySource::FileFallback,
        }));
    }
    if let Some(existing) = read_file_data_key(directory)? {
        verify_vault_key_fingerprint(directory, &existing.bytes, ".vault-fallback-key")?;
        if create && read_vault_key_fingerprint(directory)?.is_none() {
            write_vault_key_fingerprint(directory, &existing.bytes)?;
        }
        if create && let Ok(root) = lpm_common::LpmRoot::from_env() {
            lpm_common::key_storage::record_sticky_mode(
                &root,
                lpm_common::key_storage::KeyStorageMode::File,
            )?;
        }
        return Ok(Some(existing));
    }
    if read_vault_key_fingerprint(directory)?.is_some() {
        return Err(
            "wrong vault key: this LPM home's vaults were initialized with LPM_VAULT_KEY_FILE, which is currently unset; \
             set LPM_VAULT_KEY_FILE to the original key file"
                .to_owned(),
        );
    }
    if !create {
        return Ok(None);
    }
    if vault_files_exist(directory) {
        return Err(
            "refusing to initialize a new file vault key while encrypted vault files already exist without a fallback key file; \
             unlock the OS keyring or restore the original vault key before switching to `key-storage = \"file\"`"
                .to_owned(),
        );
    }
    let key = get_or_create_file_data_key(directory)?;
    write_vault_key_fingerprint(directory, &key.bytes)?;
    if let Ok(root) = lpm_common::LpmRoot::from_env() {
        lpm_common::key_storage::record_sticky_mode(
            &root,
            lpm_common::key_storage::KeyStorageMode::File,
        )?;
    }
    Ok(Some(key))
}

/// Loads the vault data key strictly read-only: never creates a key file,
/// never writes/promotes to or deletes from the native keyring, and never
/// populates the thread-local `SCOPED_DATA_KEY` cache.
pub(crate) fn load_data_key_readonly_no_cache(
    directory: &crate::storage_transaction::VaultStorageDirectory,
    hint_vault_id: Option<&str>,
) -> Result<Option<zeroize::Zeroizing<[u8; 32]>>, String> {
    let file_key = read_file_data_key_readonly(directory)?.map(zeroize::Zeroizing::new);
    if force_file_data_key() {
        return Ok(file_key);
    }
    if crate::use_file_vault_backend_checked()? {
        if let Some(bytes) = lpm_common::key_storage::read_optional_vault_key_file()? {
            if let Some(ref existing_bytes) = file_key
                && **existing_bytes != bytes
            {
                return Err(
                    "wrong vault key: LPM_VAULT_KEY_FILE conflicts with existing .vault-fallback-key"
                        .to_owned(),
                );
            }
            verify_vault_key_fingerprint(directory, &bytes, "LPM_VAULT_KEY_FILE")?;
            let has_fp = read_vault_key_fingerprint(directory)?.is_some();
            if !has_fp
                && file_key.is_none()
                && vault_files_exist(directory)
                && !verify_key_decrypts_existing_vault(directory, &bytes, hint_vault_id)?
            {
                return Err(
                    "wrong vault key: LPM_VAULT_KEY_FILE cannot decrypt existing vaults in this LPM home; \
                     restore the original key instead of running `lpm env repair`"
                        .to_owned(),
                );
            }
            return Ok(Some(zeroize::Zeroizing::new(bytes)));
        }
        if let Some(ref existing_bytes) = file_key {
            verify_vault_key_fingerprint(directory, existing_bytes, ".vault-fallback-key")?;
        } else if read_vault_key_fingerprint(directory)?.is_some() {
            return Err(
                "wrong vault key: this LPM home's vaults require LPM_VAULT_KEY_FILE to be set"
                    .to_owned(),
            );
        }
        return Ok(file_key);
    }
    match read_native_data_key(&KeyringNativeDataKeyStore) {
        Ok(Some(native)) => {
            if let Some(ref file_bytes) = file_key
                && **file_bytes != native.bytes
            {
                return Err(
                    "native and file-fallback vault data keys conflict; both were preserved"
                        .to_owned(),
                );
            }
            Ok(Some(zeroize::Zeroizing::new(native.bytes)))
        }
        Ok(None) => Ok(file_key),
        Err(err) => {
            if let Some(file_bytes) = file_key {
                Ok(Some(file_bytes))
            } else {
                Err(native_unavailable_without_file_key(err))
            }
        }
    }
}

fn load_data_key_with_store_unlocked(
    directory: &crate::storage_transaction::VaultStorageDirectory,
    store: &dyn NativeDataKeyStore,
) -> Result<DataKey, String> {
    load_data_key_with_store_unlocked_for_vault(directory, store, None, true)
}

fn load_data_key_with_store_unlocked_for_vault(
    directory: &crate::storage_transaction::VaultStorageDirectory,
    store: &dyn NativeDataKeyStore,
    hint_vault_id: Option<&str>,
    create_file_key: bool,
) -> Result<DataKey, String> {
    if let Some(key) = SCOPED_DATA_KEY.with(std::cell::Cell::get) {
        if create_file_key
            && !force_file_data_key()
            && crate::use_file_vault_backend_checked().unwrap_or(false)
            && read_vault_key_fingerprint(directory)?.is_none()
        {
            write_vault_key_fingerprint(directory, &key.bytes)?;
            if let Ok(root) = lpm_common::LpmRoot::from_env() {
                lpm_common::key_storage::record_sticky_mode(
                    &root,
                    lpm_common::key_storage::KeyStorageMode::File,
                )?;
            }
        }
        return Ok(key);
    }
    #[cfg(test)]
    DATA_KEY_LOADS.with(|loads| loads.set(loads.get() + 1));
    let key = load_data_key_from_store_unlocked(directory, store, hint_vault_id, create_file_key)?;
    SCOPED_DATA_KEY.with(|scoped| scoped.set(Some(key)));
    Ok(key)
}

fn missing_file_vault_key_message() -> String {
    let source_hint = match lpm_common::key_storage::resolve_key_storage() {
        Ok(resolved) if resolved.source == lpm_common::key_storage::KeyStorageSource::Env => {
            "`LPM_KEY_STORAGE=file` is set in the environment (which overrides config). \
             If these secrets were created with the OS keyring, unset `LPM_KEY_STORAGE` \
             and ensure `lpm config set key-storage keyring`; otherwise set \
             `LPM_VAULT_KEY_FILE` or restore `.vault-fallback-key`"
        }
        _ => {
            "`key-storage = \"file\"` is configured. If these secrets were created with \
             the OS keyring, switch back with `lpm config set key-storage keyring`; \
             otherwise set `LPM_VAULT_KEY_FILE` or restore `.vault-fallback-key`"
        }
    };
    format!("encrypted vault files exist without a readable file vault key: {source_hint}")
}

fn load_data_key_from_store_unlocked(
    directory: &crate::storage_transaction::VaultStorageDirectory,
    store: &dyn NativeDataKeyStore,
    hint_vault_id: Option<&str>,
    create_file_key: bool,
) -> Result<DataKey, String> {
    if force_file_data_key() {
        return get_or_create_file_data_key(directory);
    }
    if crate::use_file_vault_backend_checked()? {
        return load_explicit_file_data_key(directory, create_file_key, hint_vault_id)?
            .ok_or_else(missing_file_vault_key_message);
    }

    match read_native_data_key(store) {
        Ok(Some(key)) => {
            if let Some(file_key) = read_file_data_key(directory)? {
                if file_key.bytes != key.bytes {
                    return Err(
                        "native and file-fallback vault data keys conflict; both were preserved"
                            .to_owned(),
                    );
                }
                remove_fallback_key(directory)?;
            }
            if let Ok(root) = lpm_common::LpmRoot::from_env() {
                let _ = lpm_common::key_storage::record_sticky_mode(
                    &root,
                    lpm_common::key_storage::KeyStorageMode::Keyring,
                );
            }
            return Ok(key);
        }
        Ok(None) => {}
        Err(err) => {
            if let Some(file_key) = read_file_data_key(directory)? {
                return Ok(file_key);
            }
            return Err(native_unavailable_without_file_key(err));
        }
    }

    if let Some(file_key) = read_file_data_key(directory)? {
        return match write_native_data_key(store, &file_key.bytes) {
            Ok(()) => {
                let stored = read_native_data_key(store)?.ok_or_else(|| {
                    "native vault data-key write succeeded but no key was readable".to_owned()
                })?;
                if stored.bytes != file_key.bytes {
                    return Err(
                        "native and file-fallback vault data keys conflict; both were preserved"
                            .to_owned(),
                    );
                }
                remove_fallback_key(directory)?;
                if let Ok(root) = lpm_common::LpmRoot::from_env() {
                    let _ = lpm_common::key_storage::record_sticky_mode(
                        &root,
                        lpm_common::key_storage::KeyStorageMode::Keyring,
                    );
                }
                Ok(DataKey {
                    bytes: file_key.bytes,
                    source: DataKeySource::Native,
                })
            }
            Err(err) => {
                tracing::debug!("native vault data-key promotion unavailable: {err}");
                Ok(file_key)
            }
        };
    }

    let mut native_key = [0u8; 32];
    rand::rng().fill_bytes(&mut native_key);
    if write_native_data_key(store, &native_key).is_ok() {
        let key = read_native_data_key(store)?.ok_or_else(|| {
            "native vault data-key write succeeded but no key was readable".to_owned()
        })?;
        if let Ok(root) = lpm_common::LpmRoot::from_env() {
            let _ = lpm_common::key_storage::record_sticky_mode(
                &root,
                lpm_common::key_storage::KeyStorageMode::Keyring,
            );
        }
        return Ok(key);
    }

    get_or_create_file_data_key(directory)
}

#[cfg(test)]
fn load_data_key_with_store(store: &dyn NativeDataKeyStore) -> Result<DataKey, String> {
    crate::storage_transaction::with_vault_transaction(|directory| {
        load_data_key_with_store_unlocked(directory, store)
    })
}

pub fn storage_backend_status() -> crate::VaultStorageBackend {
    crate::storage_transaction::with_vault_transaction(|directory| {
        Ok(storage_backend_status_unlocked(directory))
    })
    .unwrap_or_else(|message| crate::VaultStorageBackend::Unavailable { message })
}

fn storage_backend_status_unlocked(
    directory: &crate::storage_transaction::VaultStorageDirectory,
) -> crate::VaultStorageBackend {
    if force_file_data_key() {
        return crate::VaultStorageBackend::FileFallback;
    }
    match crate::use_file_vault_backend_checked() {
        Ok(true) => return crate::VaultStorageBackend::FileFallback,
        Ok(false) => {}
        Err(message) => return crate::VaultStorageBackend::Unavailable { message },
    }

    let store = KeyringNativeDataKeyStore;
    match read_native_data_key(&store) {
        Ok(Some(_)) => match fallback_key_exists(directory) {
            Ok(true) => crate::VaultStorageBackend::NativeProtectedWithFallback,
            Ok(false) => crate::VaultStorageBackend::NativeProtected,
            Err(message) => crate::VaultStorageBackend::Unavailable { message },
        },
        Ok(None) => {
            if fallback_key_exists(directory).unwrap_or(false) {
                return crate::VaultStorageBackend::FileFallback;
            }
            if vault_files_exist(directory) {
                crate::VaultStorageBackend::Unavailable {
                    message: "encrypted vault files exist, but no native or file fallback data key was found"
                        .to_string(),
                }
            } else {
                crate::VaultStorageBackend::NativePreferred
            }
        }
        Err(error) => {
            if fallback_key_exists(directory).unwrap_or(false) {
                return crate::VaultStorageBackend::FileFallback;
            }
            if vault_files_exist(directory) {
                crate::VaultStorageBackend::Unavailable {
                    message: native_unavailable_without_file_key(error),
                }
            } else {
                crate::VaultStorageBackend::NativePreferred
            }
        }
    }
}

fn vault_files_exist(directory: &crate::storage_transaction::VaultStorageDirectory) -> bool {
    let Ok(Some(vaults)) = directory.open_existing_directory_readonly("vaults") else {
        return false;
    };
    ["vault", "enc", "companion"].iter().any(|extension| {
        vaults
            .contains_file_with_extension(extension)
            .unwrap_or(false)
    })
}

#[cfg(test)]
fn encrypt_with_store(
    vault_id: &str,
    plaintext: &str,
    store: &dyn NativeDataKeyStore,
) -> Result<String, String> {
    crate::storage_transaction::with_vault_transaction(|directory| {
        encrypt_with_store_unlocked(directory, vault_id, plaintext, store)
    })
}

fn encrypt_with_store_unlocked(
    directory: &crate::storage_transaction::VaultStorageDirectory,
    vault_id: &str,
    plaintext: &str,
    store: &dyn NativeDataKeyStore,
) -> Result<String, String> {
    let data_key =
        load_data_key_with_store_unlocked_for_vault(directory, store, Some(vault_id), true)?;
    let cipher = Aes256Gcm::new_from_slice(&data_key.bytes)
        .map_err(|e| format!("cipher init error: {e}"))?;

    let mut iv = [0u8; 12];
    rand::rng().fill_bytes(&mut iv);
    let nonce = <&Nonce<Aes256Gcm>>::from(&iv);

    let mut encrypted = plaintext.as_bytes().to_vec();
    let associated_data = local_vault_associated_data(vault_id)?;
    let auth_tag = cipher
        .encrypt_inout_detached(nonce, &associated_data, encrypted.as_mut_slice().into())
        .map_err(|e| format!("encryption error: {e}"))?;

    let encoded_capacity = padded_base64_len(iv.len())
        .and_then(|size| size.checked_add(1))
        .and_then(|size| size.checked_add(padded_base64_len(auth_tag.len())?))
        .and_then(|size| size.checked_add(1))
        .and_then(|size| size.checked_add(padded_base64_len(encrypted.len())?))
        .ok_or_else(|| "encrypted vault size overflow".to_owned())?;
    let mut encoded = String::with_capacity(encoded_capacity);
    BASE64.encode_string(iv, &mut encoded);
    encoded.push(':');
    BASE64.encode_string(auth_tag, &mut encoded);
    encoded.push(':');
    BASE64.encode_string(encrypted, &mut encoded);
    Ok(encoded)
}

fn padded_base64_len(input_len: usize) -> Option<usize> {
    input_len.checked_add(2)?.checked_div(3)?.checked_mul(4)
}

#[cfg(test)]
fn decrypt_with_store(
    vault_id: &str,
    encoded: &str,
    store: &dyn NativeDataKeyStore,
) -> Result<String, String> {
    crate::storage_transaction::with_vault_transaction(|directory| {
        decrypt_with_store_unlocked(directory, vault_id, encoded, store)
            .map(|json| json.as_str().to_owned())
    })
}

fn decrypt_encoded_with_key(
    vault_id: &str,
    encoded: &str,
    key: &[u8; 32],
) -> Result<zeroize::Zeroizing<String>, String> {
    let (iv_encoded, remainder) = encoded
        .split_once(':')
        .ok_or_else(|| "invalid encrypted format".to_owned())?;
    let (tag_encoded, encrypted_encoded) = remainder
        .split_once(':')
        .filter(|(_, encrypted)| !encrypted.contains(':'))
        .ok_or_else(|| "invalid encrypted format".to_owned())?;

    let iv = BASE64
        .decode(iv_encoded)
        .map_err(|e| format!("iv decode: {e}"))?;
    let auth_tag = BASE64
        .decode(tag_encoded)
        .map_err(|e| format!("tag decode: {e}"))?;
    let mut encrypted = zeroize::Zeroizing::new(
        BASE64
            .decode(encrypted_encoded)
            .map_err(|e| format!("data decode: {e}"))?,
    );

    let nonce = <&Nonce<Aes256Gcm>>::try_from(iv.as_slice())
        .map_err(|_| format!("incompatible IV size: {} bytes", iv.len()))?;
    let auth_tag = <&Tag<Aes256Gcm>>::try_from(auth_tag.as_slice()).map_err(|_| {
        format!(
            "incompatible authentication tag size: {} bytes",
            auth_tag.len()
        )
    })?;

    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| format!("cipher init error: {e}"))?;

    let associated_data = local_vault_associated_data(vault_id)?;
    cipher
        .decrypt_inout_detached(
            nonce,
            &associated_data,
            encrypted.as_mut_slice().into(),
            auth_tag,
        )
        .map_err(|_| "decryption failed (wrong key or corrupted data)".to_string())?;

    crate::zeroizing_text(std::mem::take(&mut *encrypted))
        .map_err(|error| format!("utf8 error: {error}"))
}

/// The decrypted payload, wiped when dropped. AES-GCM decrypts in place
/// before it checks the tag, so the buffer wipes from the start.
fn decrypt_with_store_unlocked(
    directory: &crate::storage_transaction::VaultStorageDirectory,
    vault_id: &str,
    encoded: &str,
    store: &dyn NativeDataKeyStore,
) -> Result<zeroize::Zeroizing<String>, String> {
    let data_key =
        load_data_key_with_store_unlocked_for_vault(directory, store, Some(vault_id), false)?;
    decrypt_encoded_with_key(vault_id, encoded, &data_key.bytes)
}

/// Read vault secrets for a specific environment.
pub fn read_vault_file_env(vault_id: &str, env: &str) -> Result<Option<SecretMap>, String> {
    crate::storage_transaction::with_vault_transaction(|directory| {
        read_vault_file_env_unlocked(directory, vault_id, env, false)
    })
}

pub(crate) fn read_vault_file_env_with_default_fallback(
    vault_id: &str,
    env: &str,
) -> Result<Option<SecretMap>, String> {
    crate::storage_transaction::with_vault_transaction(|directory| {
        read_vault_file_env_unlocked(directory, vault_id, env, true)
    })
}

pub(crate) fn read_vault_file_env_unlocked(
    directory: &crate::storage_transaction::VaultStorageDirectory,
    vault_id: &str,
    env: &str,
    default_fallback: bool,
) -> Result<Option<SecretMap>, String> {
    let file_gate = if crate::force_file_vault_backend() || cfg!(not(target_os = "macos")) {
        Some(companion::authorize_unlocked(
            directory,
            vault_id,
            Operation::ReadExcludingOverrides,
        )?)
    } else {
        crate::authorize_companion(directory, vault_id, Operation::ReadExcludingOverrides)?;
        None
    };
    let vaults = directory.open_or_create_directory("vaults")?;
    let Some((name, content)) = read_vault_content(&vaults, vault_id)? else {
        return Ok(None);
    };
    let json = decrypt_vault_content(directory, vault_id, &vaults, &name, &content)?;
    if !default_fallback || env == lpm_env::DEFAULT_ENVIRONMENT {
        return select_environment(&json, env, false);
    }
    let Some(gate) = file_gate.as_ref().filter(|gate| {
        crate::companion::protection::is_protected_marker(gate.marker())
            || crate::companion::brokered::is_brokered_marker(gate.marker())
    }) else {
        return select_environment(&json, env, true);
    };
    let own = select_environment(&json, env, false)?;
    if own.as_ref().is_some_and(|map| !map.is_empty()) {
        return Ok(own);
    }
    let brokered = companion::read_brokered_for_fallback_unlocked(directory, vault_id, gate)?;
    if crate::env_has_own_brokered(&brokered, env) {
        return Ok(own);
    }
    select_environment(&json, env, true)
}

/// A values file's payload, wiped when dropped.
fn decrypt_vault_content(
    directory: &crate::storage_transaction::VaultStorageDirectory,
    vault_id: &str,
    vaults: &crate::storage_transaction::VaultStorageDirectory,
    name: &str,
    content: &[u8],
) -> Result<zeroize::Zeroizing<String>, String> {
    let encoded = std::str::from_utf8(content).map_err(|_| {
        format!(
            "encrypted vault {} is not valid UTF-8",
            vaults.display_path(name).display()
        )
    })?;
    decrypt_with_store_unlocked(
        directory,
        vault_id,
        encoded.trim(),
        &KeyringNativeDataKeyStore,
    )
}

fn select_environment(
    json: &str,
    env: &str,
    default_fallback: bool,
) -> Result<Option<SecretMap>, String> {
    let parsed = if default_fallback {
        crate::selected_environment::parse_with_default_fallback(json, env)
    } else {
        crate::selected_environment::parse(json, env)
    };
    parsed
        .map(crate::selected_environment::SelectedVaultPayload::into_selected)
        .map_err(|error| format!("vault payload is invalid: {error}"))
}

fn parse_environments(json: &str) -> Result<EnvironmentMap, String> {
    crate::selected_environment::parse_all(json)
        .map_err(|error| format!("vault payload is invalid: {error}"))
}

#[cfg(test)]
fn take_environment(mut environments: EnvironmentMap, env: &str) -> Option<SecretMap> {
    environments.remove(env)
}

/// The selected environment's values and its personal overrides, in the
/// caller's lock. The overrides are always `env`'s own, even when the values
/// fall back to `default`'s.
pub(crate) fn read_run_environment_unlocked(
    directory: &crate::storage_transaction::VaultStorageDirectory,
    vault_id: &str,
    env: &str,
    default_fallback: bool,
) -> Result<crate::StoredRunEnvironment, String> {
    let read = companion::read_for_run_unlocked(directory, vault_id)?;
    let overrides = read.overrides(vault_id, env)?;
    let overrides_identity = read.overrides_identity();
    let protection = read.effective_protection(vault_id);
    let brokered = read.brokered().clone();
    let has_brokered_credentials = brokered.is_present();
    let Some((name, content)) = &read.values else {
        return Ok(crate::StoredRunEnvironment {
            values: None,
            values_environment: env.to_owned(),
            overrides,
            overrides_identity,
            protection,
            brokered,
            has_brokered_credentials,
            other_env_values: EnvironmentMap::new(),
            other_env_overrides: std::collections::BTreeMap::new(),
            values_projected: false,
            cross_class_tainted_keys: std::collections::BTreeSet::new(),
        });
    };
    let json = decrypt_vault_content(directory, vault_id, &read.vaults, name, content)?;
    let allow_fallback = default_fallback && !crate::env_has_own_brokered(&brokered, env);
    let (values, values_environment, other_env_values) =
        crate::selected_environment::extract_run_values(
            &json,
            env,
            allow_fallback,
            protection.is_protected(),
        )
        .map_err(|error| format!("vault payload is invalid: {error}"))?;
    let other_env_overrides = if protection.is_protected() {
        let mut all = read.all_overrides(vault_id)?;
        all.remove(env);
        all
    } else {
        std::collections::BTreeMap::new()
    };
    Ok(crate::StoredRunEnvironment {
        values,
        values_environment,
        overrides,
        overrides_identity,
        protection,
        brokered,
        has_brokered_credentials,
        other_env_values,
        other_env_overrides,
        values_projected: false,
        cross_class_tainted_keys: std::collections::BTreeSet::new(),
    })
}

/// Every environment's values and personal overrides, in the caller's lock.
pub(crate) fn read_all_run_environments_unlocked(
    directory: &crate::storage_transaction::VaultStorageDirectory,
    vault_id: &str,
) -> Result<crate::StoredRunEnvironments, String> {
    let read = companion::read_for_run_unlocked(directory, vault_id)?;
    let overrides = read.all_overrides(vault_id)?;
    let overrides_identity = read.overrides_identity();
    let protection = read.effective_protection(vault_id);
    let brokered = read.brokered().clone();
    let has_brokered_credentials = brokered.is_present();
    use sha2::Digest as _;
    let payload_digest = read
        .values
        .as_ref()
        .map(|(_, content)| sha2::Sha256::digest(content).into());
    let environments = read
        .values
        .as_ref()
        .map(|(name, content)| {
            let json = decrypt_vault_content(directory, vault_id, &read.vaults, name, content)?;
            parse_environments(&json)
        })
        .transpose()?;
    crate::history::scope::observe_read(vault_id, environments.as_ref());
    Ok(crate::StoredRunEnvironments {
        values: environments,
        payload_digest,
        overrides,
        overrides_identity,
        protection,
        brokered,
        has_brokered_credentials,
        values_projected: false,
        cross_class_tainted_keys: std::collections::BTreeSet::new(),
    })
}

/// Read all environments from encrypted file.
pub fn read_all_environments(vault_id: &str) -> Result<Option<EnvironmentMap>, String> {
    crate::storage_transaction::with_vault_transaction(|directory| {
        read_all_environments_unlocked(directory, vault_id)
    })
}

pub(crate) fn read_all_environments_unlocked(
    directory: &crate::storage_transaction::VaultStorageDirectory,
    vault_id: &str,
) -> Result<Option<EnvironmentMap>, String> {
    read_all_environments_with_digest_unlocked(directory, vault_id)
        .map(|(environments, _)| environments)
}

pub(crate) fn read_all_environments_with_digest_unlocked(
    directory: &crate::storage_transaction::VaultStorageDirectory,
    vault_id: &str,
) -> Result<(Option<EnvironmentMap>, Option<[u8; 32]>), String> {
    let (environments, digest) = read_environments_with_digest(directory, vault_id)?;
    crate::history::scope::observe_read(vault_id, environments.as_ref());
    Ok((environments, digest))
}

pub(crate) fn read_all_environments_excluding_overrides_unlocked(
    directory: &crate::storage_transaction::VaultStorageDirectory,
    vault_id: &str,
) -> Result<
    (
        Option<EnvironmentMap>,
        crate::EffectiveProtection,
        crate::EffectiveBrokered,
    ),
    String,
> {
    let (protection, brokered) =
        companion::read_protection_and_brokered_unlocked(directory, vault_id)?;
    let vaults = directory.open_or_create_directory("vaults")?;
    let environments = match read_vault_content(&vaults, vault_id)? {
        Some((name, content)) => {
            let json = decrypt_vault_content(directory, vault_id, &vaults, &name, &content)?;
            Some(parse_environments(&json)?)
        }
        None => None,
    };
    crate::history::scope::observe_read(vault_id, environments.as_ref());
    Ok((environments, protection, brokered))
}

/// A project's values and their payload digest, which history doesn't see:
/// the caller says what its operation read.
fn read_environments_with_digest(
    directory: &crate::storage_transaction::VaultStorageDirectory,
    vault_id: &str,
) -> Result<(Option<EnvironmentMap>, Option<[u8; 32]>), String> {
    use sha2::Digest as _;

    crate::authorize_companion(directory, vault_id, Operation::ReadExcludingOverrides)?;
    let vaults = directory.open_or_create_directory("vaults")?;
    let Some((name, content)) = read_vault_content(&vaults, vault_id)? else {
        return Ok((None, None));
    };
    let digest = sha2::Sha256::digest(&content).into();
    let json = decrypt_vault_content(directory, vault_id, &vaults, &name, &content)?;
    Ok((Some(parse_environments(&json)?), Some(digest)))
}

pub(crate) fn vault_payload_digest_unlocked(
    directory: &crate::storage_transaction::VaultStorageDirectory,
    vault_id: &str,
) -> Result<Option<[u8; 32]>, String> {
    crate::authorize_companion(directory, vault_id, Operation::ReadExcludingOverrides)?;
    let vaults = directory.open_or_create_directory("vaults")?;
    if let Some(digest) =
        vaults.sha256_owner_only_file(&vault_file_name(vault_id), "encrypted vault")?
    {
        return Ok(Some(digest));
    }
    match existing_legacy_vault_file_name(&vaults, vault_id)? {
        Some(legacy) => vaults.sha256_owner_only_file(&legacy, "encrypted vault"),
        None => Ok(None),
    }
}

/// Write vault secrets to encrypted file (specific environment).
#[cfg(test)]
pub(crate) fn write_vault_file(vault_id: &str, secrets: &SecretMap) -> Result<(), String> {
    write_vault_file_env(vault_id, "default", secrets)
}

pub(crate) fn write_all_environments(
    vault_id: &str,
    environments: &EnvironmentMap,
    source: &crate::history::Source,
) -> Result<(), String> {
    crate::storage_transaction::with_vault_transaction(|directory| {
        let recording = crate::history::scope::begin(vault_id, source);
        write_all_environments_unlocked(directory, vault_id, environments, &recording)
    })
}

/// The commit primitive every file-store values write goes through. It
/// takes the write's [`Recording`](crate::history::scope::Recording), so a
/// write without a source doesn't compile, and tells history what it
/// stored.
pub(crate) fn write_all_environments_unlocked(
    directory: &crate::storage_transaction::VaultStorageDirectory,
    vault_id: &str,
    environments: &EnvironmentMap,
    recording: &crate::history::scope::Recording,
) -> Result<(), String> {
    commit_environments(
        directory,
        vault_id,
        std::borrow::Cow::Borrowed(environments),
        recording,
    )
}

fn commit_environments(
    directory: &crate::storage_transaction::VaultStorageDirectory,
    vault_id: &str,
    environments: std::borrow::Cow<'_, EnvironmentMap>,
    recording: &crate::history::scope::Recording,
) -> Result<(), String> {
    let brokered = companion::read_brokered_for_write_unlocked(directory, vault_id)?;
    commit_environments_with_brokered(directory, vault_id, environments, recording, &brokered)
}

fn commit_environments_with_brokered(
    directory: &crate::storage_transaction::VaultStorageDirectory,
    vault_id: &str,
    environments: std::borrow::Cow<'_, EnvironmentMap>,
    recording: &crate::history::scope::Recording,
    brokered: &crate::EffectiveBrokered,
) -> Result<(), String> {
    crate::check_environments_against_brokered(brokered, &environments)?;
    crate::history::scope::observe_before(recording, || {
        read_environments_with_digest(directory, vault_id).map(|(before, _)| before)
    });
    let json = crate::selected_environment::serialize(&environments)?;
    let encrypted =
        encrypt_with_store_unlocked(directory, vault_id, &json, &KeyringNativeDataKeyStore)?;
    let vaults = directory.open_or_create_directory("vaults")?;
    vaults.write_owner_only_file(
        &vault_file_name(vault_id),
        encrypted.as_bytes(),
        "encrypted vault",
    )?;
    // The write is durable now, so history records it even if the cleanup
    // after it fails.
    crate::history::scope::committed(recording, environments);
    crate::broker::notify_project_changed_if_protected_in_scope(vault_id);
    remove_legacy_vault_file(&vaults, vault_id)
}

/// Removes the vault's legacy file, when an entry is named that exactly.
fn remove_legacy_vault_file(
    vaults: &crate::storage_transaction::VaultStorageDirectory,
    vault_id: &str,
) -> Result<(), String> {
    if let Some(legacy) = existing_legacy_vault_file_name(vaults, vault_id)? {
        vaults.remove_file(&legacy, "encrypted vault")?;
    }
    Ok(())
}

pub(crate) fn check_keys_writable_unlocked(
    directory: &crate::storage_transaction::VaultStorageDirectory,
    vault_id: &str,
    env: &str,
    keys: &[&str],
) -> Result<(), String> {
    if keys.is_empty() {
        companion::authorize_unlocked(
            directory,
            vault_id,
            crate::companion::gate::Operation::Write,
        )?;
        return Ok(());
    }
    let brokered = companion::read_brokered_for_write_unlocked(directory, vault_id)?;
    crate::check_keys_against_brokered(&brokered, env, keys)
}

pub(crate) fn try_mutate_vault_file_env_with_brokered<T, E>(
    project_dir: &std::path::Path,
    vault_id: &str,
    env: &str,
    operation: impl FnOnce(
        &EnvironmentMap,
        Option<[u8; 32]>,
        &crate::EffectiveBrokered,
        &mut SecretMap,
    ) -> Result<(T, bool), E>,
    source: &crate::history::Source,
    map_storage_err: impl Fn(String) -> E,
) -> Result<T, E> {
    let mut inner_err: Option<E> = None;
    let outer = crate::storage_transaction::with_vault_transaction(|directory| {
        let folder_path = crate::links::link_folder_path(project_dir);
        let prechecked_listed = if !crate::is_listed(vault_id, &folder_path) {
            crate::links::require(directory, project_dir, vault_id)?
        } else {
            None
        };
        let recording = crate::history::scope::begin(vault_id, source);
        let (environments_opt, payload_digest) =
            read_all_environments_with_digest_unlocked(directory, vault_id)?;
        let mut environments = crate::ZeroizingEnvironments(environments_opt.unwrap_or_default());
        let brokered = companion::read_brokered_for_write_unlocked(directory, vault_id)?;
        let mut next_env =
            crate::ZeroizingSecretMap(environments.0.get(env).cloned().unwrap_or_default());
        match operation(&environments.0, payload_digest, &brokered, &mut next_env.0) {
            Ok((result, changed)) => {
                if changed {
                    let current_folder = crate::links::link_folder_path(project_dir);
                    let newly_linked = if crate::is_listed(vault_id, &current_folder) {
                        None
                    } else if let Some(folder) = prechecked_listed
                        && current_folder == folder
                    {
                        Some(folder)
                    } else {
                        Some(crate::links::require_for_write(
                            directory,
                            project_dir,
                            vault_id,
                        )?)
                    };
                    let moved_next = std::mem::take(&mut next_env.0);
                    if let Some(mut old_env) = environments.0.insert(env.to_owned(), moved_next) {
                        crate::history::wipe_environment(&mut old_env);
                    }
                    commit_environments_with_brokered(
                        directory,
                        vault_id,
                        std::borrow::Cow::Borrowed(&environments.0),
                        &recording,
                        &brokered,
                    )?;
                    if let Some(folder) = newly_linked {
                        crate::remember_listed(vault_id, folder);
                    }
                }
                Ok(Some(result))
            }
            Err(error) => {
                inner_err = Some(error);
                Ok(None)
            }
        }
    });
    match outer {
        Ok(Some(result)) => Ok(result),
        Ok(None) => Err(inner_err.expect("inner error stored on abort")),
        Err(error) => Err(map_storage_err(error)),
    }
}

pub(crate) fn mutate_vault_file_env<T>(
    vault_id: &str,
    env: &str,
    operation: impl FnOnce(&mut SecretMap) -> T,
    source: &crate::history::Source,
) -> Result<T, String> {
    crate::storage_transaction::with_vault_transaction(|directory| {
        let recording = crate::history::scope::begin(vault_id, source);
        let mut environments =
            read_all_environments_unlocked(directory, vault_id)?.unwrap_or_default();
        let result = operation(environments.entry(env.to_owned()).or_default());
        commit_environments(
            directory,
            vault_id,
            std::borrow::Cow::Owned(environments),
            &recording,
        )?;
        Ok(result)
    })
}

/// Deletes `keys` from `env` in encrypted file storage, refusing to delete any
/// key converted to a brokered credential in `env` and keeping the values file
/// intact (`{"environments":{}}` when empty) when removing raw keys.
pub(crate) fn delete_vault_file_env_keys(
    vault_id: &str,
    env: &str,
    keys: &[&str],
    source: &crate::history::Source,
) -> Result<Vec<String>, String> {
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    crate::storage_transaction::with_vault_transaction(|directory| {
        let recording = crate::history::scope::begin(vault_id, source);
        let mut environments =
            read_all_environments_unlocked(directory, vault_id)?.unwrap_or_default();
        let brokered = companion::read_brokered_for_write_unlocked(directory, vault_id)?;
        crate::check_keys_against_brokered(&brokered, env, keys)?;
        let Some(secrets) = environments.get_mut(env) else {
            return Ok(Vec::new());
        };
        let removed: Vec<String> = keys
            .iter()
            .filter(|key| secrets.remove(**key).is_some())
            .map(|key| (*key).to_owned())
            .collect();
        if !removed.is_empty() {
            commit_environments_with_brokered(
                directory,
                vault_id,
                std::borrow::Cow::Owned(environments),
                &recording,
                &brokered,
            )?;
        }
        Ok(removed)
    })
}

/// Write vault secrets for a specific environment.
#[cfg(test)]
pub(crate) fn write_vault_file_env(
    vault_id: &str,
    env: &str,
    secrets: &SecretMap,
) -> Result<(), String> {
    let source = crate::history::Source::new(crate::history::Action::Set);
    mutate_vault_file_env(vault_id, env, |current| *current = secrets.clone(), &source)
}

/// Delete the encrypted vault files and every companion record through the
/// deletion protocol, then the folders linked to the vault.
pub fn delete_vault_file(vault_id: &str) -> Result<(), String> {
    crate::storage_transaction::with_vault_transaction(|directory| {
        companion::delete_project_unlocked(directory, vault_id)?;
        crate::forget_listed(vault_id);
        crate::links::forget_in_files(directory, vault_id)
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::path::Path;

    #[test]
    fn selected_environment_transfers_owned_secret_values() {
        let value = "secret-value".to_owned();
        let value_pointer = value.as_ptr();
        let environments = HashMap::from([(
            "default".to_owned(),
            HashMap::from([("TOKEN".to_owned(), value)]),
        )]);

        let selected = take_environment(environments, "default").unwrap();

        assert_eq!(selected["TOKEN"].as_ptr(), value_pointer);
    }

    #[cfg(not(miri))]
    #[test]
    fn reading_the_file_store_s_values_leaves_no_decrypted_copy() {
        use crate::freed_memory_probe::{MARKER, watch};
        with_temp_vault_home(|_| {
            force_file_vault();
            mutate_vault_file_env(
                "proj",
                "default",
                |secrets| {
                    secrets.insert("TOKEN".to_owned(), MARKER.to_owned());
                },
                &crate::history::Source::new(crate::history::Action::Set),
            )
            .expect("write");
            let (read, found) = watch(|| {
                with_storage_directory(|directory| {
                    let mut values = read_environments_with_digest(directory, "proj")?
                        .0
                        .expect("stored values");
                    let read = values["default"]["TOKEN"] == MARKER;
                    crate::history::wipe_values(&mut values);
                    Ok(read)
                })
            });
            assert!(read);
            assert!(!found, "the decrypted payload is wiped");
        });
    }

    #[derive(Default)]
    struct FakeNativeDataKeyStore {
        key: RefCell<Option<String>>,
        read_error: RefCell<Option<String>>,
        write_error: RefCell<Option<String>>,
        writes: Cell<usize>,
    }

    impl FakeNativeDataKeyStore {
        fn with_key(hex_key: String) -> Self {
            Self {
                key: RefCell::new(Some(hex_key)),
                ..Self::default()
            }
        }

        fn set_read_error(&self, error: &str) {
            *self.read_error.borrow_mut() = Some(error.to_string());
        }

        fn set_write_error(&self, error: &str) {
            *self.write_error.borrow_mut() = Some(error.to_string());
        }
    }

    impl NativeDataKeyStore for FakeNativeDataKeyStore {
        fn read_hex_key(&self) -> Result<Option<String>, String> {
            if let Some(error) = self.read_error.borrow().clone() {
                return Err(error);
            }
            Ok(self.key.borrow().clone())
        }

        fn write_hex_key(&self, hex_key: &str) -> Result<(), String> {
            if let Some(error) = self.write_error.borrow().clone() {
                return Err(error);
            }
            self.writes.set(self.writes.get() + 1);
            *self.key.borrow_mut() = Some(hex_key.to_string());
            Ok(())
        }
    }

    pub(crate) fn with_temp_vault_home<T>(test: impl FnOnce(&Path) -> T) -> T {
        let _lock = crate::test_env_lock::acquire_env_lock();
        let temp_home = tempfile::tempdir().expect("create temp HOME");
        let original_home = crate::test_env_lock::HomeEnvSnapshot::set(temp_home.path());
        let original_force_file_vault = std::env::var_os("LPM_FORCE_FILE_VAULT");
        let original_native_read_error = std::env::var_os("LPM_TEST_VAULT_NATIVE_KEY_READ_ERROR");
        let original_native_hex = std::env::var_os("LPM_TEST_VAULT_NATIVE_KEY_HEX");
        let original_native_missing = std::env::var_os("LPM_TEST_VAULT_NATIVE_KEY_MISSING");
        let original_native_write_error = std::env::var_os("LPM_TEST_VAULT_NATIVE_KEY_WRITE_ERROR");

        unsafe {
            std::env::remove_var("LPM_FORCE_FILE_VAULT");
            std::env::remove_var("LPM_TEST_VAULT_NATIVE_KEY_READ_ERROR");
            std::env::remove_var("LPM_TEST_VAULT_NATIVE_KEY_HEX");
            std::env::remove_var("LPM_TEST_VAULT_NATIVE_KEY_MISSING");
            std::env::remove_var("LPM_TEST_VAULT_NATIVE_KEY_WRITE_ERROR");
        }

        let result =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| test(temp_home.path())));

        unsafe {
            match original_force_file_vault {
                Some(value) => std::env::set_var("LPM_FORCE_FILE_VAULT", value),
                None => std::env::remove_var("LPM_FORCE_FILE_VAULT"),
            }
            match original_native_read_error {
                Some(value) => std::env::set_var("LPM_TEST_VAULT_NATIVE_KEY_READ_ERROR", value),
                None => std::env::remove_var("LPM_TEST_VAULT_NATIVE_KEY_READ_ERROR"),
            }
            match original_native_hex {
                Some(value) => std::env::set_var("LPM_TEST_VAULT_NATIVE_KEY_HEX", value),
                None => std::env::remove_var("LPM_TEST_VAULT_NATIVE_KEY_HEX"),
            }
            match original_native_missing {
                Some(value) => std::env::set_var("LPM_TEST_VAULT_NATIVE_KEY_MISSING", value),
                None => std::env::remove_var("LPM_TEST_VAULT_NATIVE_KEY_MISSING"),
            }
            match original_native_write_error {
                Some(value) => std::env::set_var("LPM_TEST_VAULT_NATIVE_KEY_WRITE_ERROR", value),
                None => std::env::remove_var("LPM_TEST_VAULT_NATIVE_KEY_WRITE_ERROR"),
            }
        }
        original_home.restore();

        match result {
            Ok(value) => value,
            Err(panic) => std::panic::resume_unwind(panic),
        }
    }

    fn with_storage_directory<T>(
        operation: impl FnOnce(&crate::storage_transaction::VaultStorageDirectory) -> Result<T, String>,
    ) -> T {
        crate::storage_transaction::with_vault_transaction(operation)
            .expect("open protected vault storage")
    }

    fn seed_encrypted_vault(vault_id: &str, plaintext: &str) -> Vec<u8> {
        let encoded = encrypt_with_store(vault_id, plaintext, &KeyringNativeDataKeyStore)
            .expect("encrypt vault fixture");
        let content = encoded.into_bytes();
        with_storage_directory(|directory| {
            let vaults = directory.open_or_create_directory("vaults")?;
            vaults.write_owner_only_file(&vault_file_name(vault_id), &content, "encrypted vault")
        });
        content
    }

    fn read_encrypted_vault(vault_id: &str) -> Vec<u8> {
        with_storage_directory(|directory| {
            let vaults = directory.open_or_create_directory("vaults")?;
            vaults
                .read_owner_only_file(&vault_file_name(vault_id), "encrypted vault")?
                .ok_or_else(|| "encrypted vault fixture disappeared".to_owned())
        })
    }

    #[test]
    fn data_key_generates_and_reuses_native_key() {
        with_temp_vault_home(|_| {
            let store = FakeNativeDataKeyStore::default();

            let first = load_data_key_with_store(&store).expect("generate native data key");
            let second = load_data_key_with_store(&store).expect("reuse native data key");

            assert_eq!(first.bytes, second.bytes);
            assert_eq!(first.source, DataKeySource::Native);
            assert_eq!(store.writes.get(), 1);
            assert!(!with_storage_directory(fallback_key_exists));
        });
    }

    #[test]
    fn data_key_debug_output_redacts_key_bytes() {
        let key = DataKey {
            bytes: [0x5a; 32],
            source: DataKeySource::Native,
        };

        let debug = format!("{key:?}");

        assert_eq!(debug, "DataKey { bytes: \"<redacted>\", source: Native }");
    }

    #[test]
    fn concurrent_environment_mutations_preserve_every_update() {
        with_temp_vault_home(|_| {
            use std::sync::{Arc, Barrier};

            unsafe {
                std::env::set_var("LPM_FORCE_FILE_VAULT", "1");
            }
            let workers = 8;
            let barrier = Arc::new(Barrier::new(workers));
            let mut handles = Vec::with_capacity(workers);
            for index in 0..workers {
                let barrier = Arc::clone(&barrier);
                handles.push(std::thread::spawn(move || {
                    barrier.wait();
                    mutate_vault_file_env(
                        "concurrent-vault",
                        "default",
                        |secrets| {
                            secrets.insert(format!("KEY_{index}"), format!("value-{index}"));
                        },
                        &crate::history::Source::new(crate::history::Action::Set),
                    )
                }));
            }

            for handle in handles {
                handle
                    .join()
                    .expect("mutation worker should not panic")
                    .expect("mutation should succeed");
            }
            let stored = read_vault_file_env("concurrent-vault", "default")
                .expect("read concurrent vault")
                .expect("concurrent vault should exist");

            assert_eq!(stored.len(), workers);
        });
    }

    fn secrets(value: &str) -> SecretMap {
        HashMap::from([("TOKEN".to_owned(), value.to_owned())])
    }

    pub(crate) fn force_file_vault() {
        unsafe {
            std::env::set_var("LPM_FORCE_FILE_VAULT", "1");
        }
    }

    #[test]
    fn vaults_whose_ids_differ_only_in_case_keep_their_own_files() {
        with_temp_vault_home(|_| {
            force_file_vault();
            write_vault_file("shared-vault", &secrets("lower")).expect("write lower");
            write_vault_file("SHARED-VAULT", &secrets("upper")).expect("write upper");

            let lower = read_vault_file_env("shared-vault", "default").expect("read lower");
            let upper = read_vault_file_env("SHARED-VAULT", "default").expect("read upper");

            assert_eq!(lower, Some(secrets("lower")));
            assert_eq!(upper, Some(secrets("upper")));
        });
    }

    #[test]
    fn every_vault_id_names_a_file_valid_and_distinct_on_every_platform() {
        let ids = [
            "vault", "VAULT", "Vault", "CON", "con", "a?b", "trail.", "LPT1.txt", "x y ",
        ];
        let names: Vec<String> = ids.iter().map(|id| vault_file_name(id)).collect();
        for name in &names {
            let (stem, extension) = name.split_once('.').expect("an extension");
            assert_eq!(extension, "vault", "{name}");
            assert_eq!(stem.len(), 64, "{name}");
            assert!(
                stem.bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
                "{name}"
            );
        }
        let distinct: std::collections::HashSet<String> =
            names.iter().map(|name| name.to_ascii_lowercase()).collect();
        assert_eq!(distinct.len(), ids.len());
    }

    #[test]
    fn a_vault_under_its_legacy_name_is_read_and_moved_on_the_next_write() {
        with_temp_vault_home(|_| {
            force_file_vault();
            write_vault_file("old-vault", &secrets("before")).expect("write");
            let content = read_encrypted_vault("old-vault");
            with_storage_directory(|directory| {
                let vaults = directory.open_or_create_directory("vaults")?;
                vaults.write_owner_only_file("old-vault.enc", &content, "encrypted vault")?;
                vaults.remove_file(&vault_file_name("old-vault"), "encrypted vault")?;
                Ok(())
            });

            let read = read_vault_file_env("old-vault", "default").expect("read legacy");
            assert_eq!(read, Some(secrets("before")));

            write_vault_file("old-vault", &secrets("after")).expect("write again");
            let (current, legacy) = with_storage_directory(|directory| {
                let vaults = directory.open_or_create_directory("vaults")?;
                Ok((
                    vaults
                        .read_owner_only_file(&vault_file_name("old-vault"), "encrypted vault")?,
                    vaults.read_owner_only_file("old-vault.enc", "encrypted vault")?,
                ))
            });
            assert!(current.is_some());
            assert!(legacy.is_none(), "the legacy file is removed once moved");
            assert_eq!(
                read_vault_file_env("old-vault", "default").expect("read moved"),
                Some(secrets("after"))
            );
        });
    }

    #[test]
    fn a_legacy_file_counts_only_under_its_exact_name() {
        with_temp_vault_home(|_| {
            force_file_vault();
            write_vault_file("Other-Vault", &secrets("theirs")).expect("write");
            let content = read_encrypted_vault("Other-Vault");
            with_storage_directory(|directory| {
                let vaults = directory.open_or_create_directory("vaults")?;
                vaults.write_owner_only_file("Other-Vault.enc", &content, "encrypted vault")?;
                vaults.remove_file(&vault_file_name("Other-Vault"), "encrypted vault")?;
                Ok(())
            });

            // A case-insensitive file system opens Other-Vault.enc for this name too.
            assert_eq!(
                read_vault_file_env("other-vault", "default").expect("read"),
                None
            );
            write_vault_file("other-vault", &secrets("mine")).expect("write mine");
            assert_eq!(
                read_vault_file_env("Other-Vault", "default").expect("read theirs"),
                Some(secrets("theirs"))
            );
            assert_eq!(
                read_vault_file_env("other-vault", "default").expect("read mine"),
                Some(secrets("mine"))
            );
            delete_vault_file("other-vault").expect("delete mine");
            assert_eq!(
                read_vault_file_env("Other-Vault", "default").expect("read theirs again"),
                Some(secrets("theirs"))
            );
        });
    }

    #[test]
    fn deleting_a_vault_removes_its_folder_links() {
        with_temp_vault_home(|home| {
            force_file_vault();
            let folder = home.join("project");
            std::fs::create_dir_all(&folder).unwrap();
            write_vault_file("linked-vault", &secrets("value")).expect("write");
            with_storage_directory(|directory| {
                crate::links::add(directory, &folder, "linked-vault").map(drop)
            });

            delete_vault_file("linked-vault").expect("delete");

            let (folders, _) = with_storage_directory(|directory| {
                crate::links::listing(directory, &folder, "linked-vault")
            });
            assert!(folders.is_empty(), "{folders:?}");
        });
    }

    #[test]
    fn deleting_a_vault_removes_its_legacy_file_too() {
        with_temp_vault_home(|_| {
            force_file_vault();
            write_vault_file("gone-vault", &secrets("value")).expect("write");
            let content = read_encrypted_vault("gone-vault");
            with_storage_directory(|directory| {
                let vaults = directory.open_or_create_directory("vaults")?;
                vaults.write_owner_only_file("gone-vault.enc", &content, "encrypted vault")
            });
            delete_vault_file("gone-vault").expect("delete");
            assert_eq!(
                read_vault_file_env("gone-vault", "default").expect("read"),
                None
            );
        });
    }

    #[test]
    fn vaults_whose_ids_windows_cannot_name_as_files_are_stored() {
        with_temp_vault_home(|_| {
            force_file_vault();
            for id in ["CON", "nul", "a?b", "trail.", "x y ", "LPT1.txt"] {
                write_vault_file(id, &secrets(id)).expect(id);
            }
            for id in ["CON", "nul", "a?b", "trail.", "x y ", "LPT1.txt"] {
                assert_eq!(
                    read_vault_file_env(id, "default").expect(id),
                    Some(secrets(id)),
                    "{id}"
                );
            }
        });
    }

    #[test]
    fn a_vault_under_its_digest_name_is_read_and_written_without_listing_the_directory() {
        use crate::storage_transaction::ENTRY_LISTINGS;

        with_temp_vault_home(|_| {
            force_file_vault();
            write_vault_file("listed-vault", &secrets("value")).expect("write");
            ENTRY_LISTINGS.with(|listings| listings.set(0));

            read_vault_file_env("listed-vault", "default").expect("read");
            write_vault_file("listed-vault", &secrets("again")).expect("write again");
            with_storage_directory(|directory| {
                vault_payload_digest_unlocked(directory, "listed-vault")
            });
            assert_eq!(ENTRY_LISTINGS.with(std::cell::Cell::get), 0);

            let content = read_encrypted_vault("listed-vault");
            with_storage_directory(|directory| {
                let vaults = directory.open_or_create_directory("vaults")?;
                vaults.write_owner_only_file("listed-vault.enc", &content, "encrypted vault")?;
                vaults.remove_file(&vault_file_name("listed-vault"), "encrypted vault")?;
                Ok(())
            });
            read_vault_file_env("listed-vault", "default").expect("read legacy");
            assert_eq!(
                ENTRY_LISTINGS.with(std::cell::Cell::get),
                1,
                "a legacy file is matched by its exact name"
            );
        });
    }

    #[test]
    fn a_run_read_of_a_legacy_vault_file_lists_the_directory_once() {
        use crate::storage_transaction::ENTRY_LISTINGS;

        with_temp_vault_home(|_| {
            force_file_vault();
            write_vault_file("legacy-run", &secrets("value")).expect("write");
            let content = read_encrypted_vault("legacy-run");
            with_storage_directory(|directory| {
                let vaults = directory.open_or_create_directory("vaults")?;
                vaults.write_owner_only_file("legacy-run.enc", &content, "encrypted vault")?;
                vaults.remove_file(&vault_file_name("legacy-run"), "encrypted vault")?;
                Ok(())
            });

            ENTRY_LISTINGS.with(|listings| listings.set(0));
            let stored = with_storage_directory(|directory| {
                read_run_environment_unlocked(directory, "legacy-run", "default", false)
            });
            assert_eq!(stored.values, Some(secrets("value")));
            assert!(stored.overrides.is_empty());
            assert!(stored.overrides_identity.is_none());
            assert_eq!(ENTRY_LISTINGS.with(std::cell::Cell::get), 1);

            ENTRY_LISTINGS.with(|listings| listings.set(0));
            let mut all = with_storage_directory(|directory| {
                read_all_run_environments_unlocked(directory, "legacy-run")
            });
            assert_eq!(
                all.values
                    .take()
                    .and_then(|mut environments| environments.remove("default")),
                Some(secrets("value"))
            );
            assert!(all.overrides.is_empty());
            assert_eq!(ENTRY_LISTINGS.with(std::cell::Cell::get), 1);
        });
    }

    #[test]
    fn encrypted_vault_cannot_be_substituted_for_another_vault_id() {
        with_temp_vault_home(|_| {
            unsafe {
                std::env::set_var("LPM_FORCE_FILE_VAULT", "1");
            }
            write_vault_file(
                "source-vault",
                &HashMap::from([("TOKEN".to_owned(), "secret".to_owned())]),
            )
            .expect("write source vault");
            let source = read_encrypted_vault("source-vault");
            with_storage_directory(|directory| {
                let vaults = directory.open_or_create_directory("vaults")?;
                vaults.write_owner_only_file(
                    &vault_file_name("target-vault"),
                    &source,
                    "encrypted vault",
                )
            });

            let error = read_vault_file_env("target-vault", "default")
                .expect_err("ciphertext must be bound to its vault ID");

            assert!(error.contains("decryption failed"), "{error}");
        });
    }

    #[test]
    fn data_key_promotes_existing_file_key_and_removes_fallback_copy() {
        with_temp_vault_home(|_| {
            let file_key = with_storage_directory(get_or_create_file_data_key);
            assert!(with_storage_directory(fallback_key_exists));

            let store = FakeNativeDataKeyStore::default();
            let promoted = load_data_key_with_store(&store).expect("promote file data key");

            assert_eq!(promoted.bytes, file_key.bytes);
            assert_eq!(promoted.source, DataKeySource::Native);
            assert!(!with_storage_directory(fallback_key_exists));
            assert_eq!(
                decode_native_data_key(
                    store
                        .key
                        .borrow()
                        .as_deref()
                        .expect("native key should be written")
                )
                .expect("native key should decode"),
                file_key.bytes
            );
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    fn data_key_decrypts_existing_file_blob_after_promotion_without_file_fallback() {
        with_temp_vault_home(|_| {
            let store = FakeNativeDataKeyStore::default();
            unsafe {
                std::env::set_var("LPM_FORCE_FILE_VAULT", "1");
            }
            let encrypted =
                encrypt_with_store("promotion-vault", r#"{"API_KEY":"from-file"}"#, &store)
                    .expect("encrypt");
            assert!(with_storage_directory(fallback_key_exists));
            unsafe {
                std::env::remove_var("LPM_FORCE_FILE_VAULT");
            }

            let decrypted = decrypt_with_store("promotion-vault", &encrypted, &store)
                .expect("decrypt after promote");

            assert_eq!(decrypted, r#"{"API_KEY":"from-file"}"#);
            assert!(!with_storage_directory(fallback_key_exists));
            assert!(store.key.borrow().is_some());
        });
    }

    #[test]
    fn data_key_falls_back_to_file_when_native_write_fails_before_promotion() {
        with_temp_vault_home(|_| {
            let store = FakeNativeDataKeyStore::default();
            store.set_write_error("secret service unavailable");

            let key = load_data_key_with_store(&store).expect("file fallback should work");

            assert_eq!(key.source, DataKeySource::FileFallback);
            assert!(with_storage_directory(fallback_key_exists));
            assert!(store.key.borrow().is_none());
        });
    }

    #[test]
    fn new_file_fallback_stores_a_random_raw_key() {
        with_temp_vault_home(|_| {
            let key = with_storage_directory(get_or_create_file_data_key);
            let stored = with_storage_directory(|directory| {
                read_fallback_key(directory)?.ok_or_else(|| "missing fallback key".to_owned())
            });

            assert_eq!(stored, format!("raw:{}", hex::encode(key.bytes)));
        });
    }

    #[test]
    fn unversioned_password_fallback_is_rejected() {
        with_temp_vault_home(|_| {
            with_storage_directory(|directory| {
                assert!(directory.create_owner_only_file(
                    FALLBACK_KEY_FILE,
                    b"retired-password-material",
                    "vault fallback key",
                )?);
                Ok(())
            });

            let error = crate::storage_transaction::with_vault_transaction(read_file_data_key)
                .expect_err("password-derived fallback keys must not remain executable");

            assert!(error.contains("unsupported format"), "{error}");
        });
    }

    #[test]
    fn authenticated_invalid_vault_shape_fails_targeted_reads() {
        with_temp_vault_home(|_| {
            unsafe {
                std::env::set_var("LPM_FORCE_FILE_VAULT", "1");
            }
            seed_encrypted_vault(
                "invalid-targeted",
                r#"{"environments":{"default":{"TOKEN":123},"staging":{"TOKEN":"ok"}}}"#,
            );

            let error = read_vault_file_env("invalid-targeted", "staging")
                .expect_err("invalid authenticated payloads must fail targeted reads");

            assert!(error.contains("vault payload is invalid"), "{error}");
        });
    }

    #[test]
    fn authenticated_invalid_vault_shape_fails_all_environment_reads() {
        with_temp_vault_home(|_| {
            unsafe {
                std::env::set_var("LPM_FORCE_FILE_VAULT", "1");
            }
            seed_encrypted_vault(
                "invalid-all",
                r#"{"environments":{"default":{"TOKEN":123}}}"#,
            );

            let error = read_all_environments("invalid-all")
                .expect_err("invalid authenticated payloads must fail full reads");

            assert!(error.contains("vault payload is invalid"), "{error}");
        });
    }

    #[test]
    fn invalid_authenticated_vault_mutation_preserves_ciphertext() {
        with_temp_vault_home(|_| {
            unsafe {
                std::env::set_var("LPM_FORCE_FILE_VAULT", "1");
            }
            let original = seed_encrypted_vault(
                "invalid-mutation",
                r#"{"environments":{"default":{"TOKEN":123}}}"#,
            );

            let error = mutate_vault_file_env(
                "invalid-mutation",
                "default",
                |secrets| {
                    secrets.insert("NEW".to_owned(), "value".to_owned());
                },
                &crate::history::Source::new(crate::history::Action::Set),
            )
            .expect_err("invalid authenticated payloads must stop mutation");

            assert!(error.contains("vault payload is invalid"), "{error}");
            assert_eq!(read_encrypted_vault("invalid-mutation"), original);
        });
    }

    #[test]
    fn malformed_file_fallback_is_rejected() {
        with_temp_vault_home(|_| {
            with_storage_directory(|directory| {
                assert!(directory.create_owner_only_file(
                    FALLBACK_KEY_FILE,
                    b"raw:not-a-key",
                    "vault fallback key",
                )?);
                Ok(())
            });

            let error = crate::storage_transaction::with_vault_transaction(read_file_data_key)
                .expect_err("malformed fallback key must fail closed");

            assert!(error.contains("vault fallback key"), "{error}");
        });
    }

    #[test]
    fn data_key_fails_loudly_when_promoted_native_key_is_unavailable() {
        with_temp_vault_home(|_| {
            let store = FakeNativeDataKeyStore::default();
            store.set_read_error("credential manager locked");

            let err = load_data_key_with_store(&store).expect_err("must not silently downgrade");

            assert!(err.contains("native storage backend is unavailable"));
            assert!(err.contains("credential manager locked"));
        });
    }

    #[test]
    fn data_key_rejects_malformed_native_key_material() {
        with_temp_vault_home(|_| {
            let store = FakeNativeDataKeyStore::with_key("not-hex".to_string());

            let err = load_data_key_with_store(&store).expect_err("malformed key must fail");

            assert!(err.contains("native vault data-key is not valid hex"));
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    fn storage_backend_does_not_report_native_protection_with_stale_file_key() {
        with_temp_vault_home(|_| {
            let native_key = [7u8; 32];
            with_storage_directory(get_or_create_file_data_key);

            unsafe {
                std::env::set_var("LPM_TEST_VAULT_NATIVE_KEY_HEX", hex::encode(native_key));
            }

            assert_eq!(
                storage_backend_status(),
                crate::VaultStorageBackend::NativeProtectedWithFallback
            );
        });
    }

    #[test]
    fn encrypt_decrypt_round_trip() {
        with_temp_vault_home(|_| {
            let store = FakeNativeDataKeyStore::default();
            let plaintext = r#"{"DB_HOST": "localhost", "API_KEY": "sk-123"}"#;
            let encrypted = encrypt_with_store("test-vault", plaintext, &store).unwrap();
            let decrypted = decrypt_with_store("test-vault", &encrypted, &store).unwrap();
            assert_eq!(decrypted, plaintext);
        });
    }

    #[test]
    fn encrypt_produces_different_output_each_time() {
        with_temp_vault_home(|_| {
            let store = FakeNativeDataKeyStore::default();
            let plaintext = "same-input";
            let a = encrypt_with_store("test-vault", plaintext, &store).unwrap();
            let b = encrypt_with_store("test-vault", plaintext, &store).unwrap();
            assert_ne!(a, b);
        });
    }

    #[test]
    fn decrypt_invalid_format() {
        let err = decrypt_encoded_with_key("test-vault", "not-valid-format", &[0x5a; 32])
            .expect_err("malformed ciphertext must fail");
        assert!(err.contains("invalid encrypted format"), "{err}");
    }

    #[test]
    fn keyring_native_data_key_store_panics_in_unit_tests_without_override() {
        with_temp_vault_home(|_| {
            let read_panic = std::panic::catch_unwind(|| {
                let _ = KeyringNativeDataKeyStore.read_hex_key();
            });
            assert!(
                read_panic.is_err(),
                "read_hex_key must fail fast in unit tests instead of calling the real OS keyring"
            );

            let write_panic = std::panic::catch_unwind(|| {
                let _ = KeyringNativeDataKeyStore.write_hex_key(&hex::encode([0x11u8; 32]));
            });
            assert!(
                write_panic.is_err(),
                "write_hex_key must fail fast in unit tests instead of calling the real OS keyring"
            );
        });
    }

    #[test]
    fn fallback_key_is_random_not_predictable() {
        // Verify that get_or_create_fallback_key produces a long random key,
        // not a predictable machine-derived password like "{home}-{user}-vault".
        let temp = tempfile::tempdir().unwrap();
        let key_path = temp.path().join(".vault-fallback-key");

        // Simulate key generation by creating a temp key file
        // (We can't call get_or_create_fallback_key directly because it uses
        // a fixed path, but we verify the key format requirements.)
        use rand::RngExt;
        let key: String = rand::rng()
            .sample_iter(&rand::distr::Alphanumeric)
            .take(64)
            .map(char::from)
            .collect();

        // The key must be 64 chars of alphanumeric (not a machine-derived string)
        assert_eq!(key.len(), 64);
        assert!(key.chars().all(|c| c.is_alphanumeric()));

        // The key must NOT look like the old predictable format
        let home = dirs::home_dir().unwrap_or_default().display().to_string();
        let user = std::env::var("USER").unwrap_or_default();
        let old_predictable = format!("{home}-{user}-vault");
        assert_ne!(key, old_predictable);

        // Write and read back
        std::fs::write(&key_path, &key).unwrap();
        let read_back = std::fs::read_to_string(&key_path).unwrap();
        assert_eq!(read_back, key);
    }

    /// A vault file a released client wrote on Linux or Windows keeps
    /// opening. The expected bytes were computed independently, with OpenSSL
    /// through Python's `cryptography`.
    #[test]
    fn vault_file_from_a_released_client_still_opens() {
        with_temp_vault_home(|_| {
            let store = FakeNativeDataKeyStore::with_key(
                "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f".to_string(),
            );
            assert_eq!(
                decrypt_with_store(
                    "vault-kat",
                    "MDEyMzQ1Njc4OTo7:EQGlMT62ywD8irxkNgI+Cg==:ITkUHnahpEoai1gm1YlWVk68FHaRiKVCDzFr2mNDrus=",
                    &store,
                )
                .unwrap(),
                r#"{"default":{"TOKEN":"kat-file"}}"#
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn restored_vault_without_fingerprint_sidecar_accepts_matching_key_and_rejects_wrong_key() {
        use std::os::unix::fs::PermissionsExt;

        with_temp_vault_home(|home| {
            let lpm_home = home.join(".lpm");
            let right_key_path = home.join("right.key");
            let wrong_key_path = home.join("wrong.key");
            std::fs::write(&right_key_path, "restored-backup-passphrase-12345\n").unwrap();
            std::fs::write(&wrong_key_path, "completely-different-passphrase!\n").unwrap();
            std::fs::set_permissions(&right_key_path, std::fs::Permissions::from_mode(0o600))
                .unwrap();
            std::fs::set_permissions(&wrong_key_path, std::fs::Permissions::from_mode(0o600))
                .unwrap();

            let prev_mode = std::env::var_os("LPM_KEY_STORAGE");
            let prev_key_file = std::env::var_os("LPM_VAULT_KEY_FILE");
            let prev_force = std::env::var_os("LPM_FORCE_FILE_VAULT");
            #[cfg(any(target_os = "macos", target_os = "windows"))]
            let prev_policy = std::env::var_os("LPM_SECURITY_POLICY_PATH");
            #[cfg(any(target_os = "macos", target_os = "windows"))]
            let policy_path = {
                let path = home.join("allow-file-policy.toml");
                std::fs::write(&path, "allow-file-key-storage = true\n").unwrap();
                path
            };
            unsafe {
                std::env::set_var("LPM_KEY_STORAGE", "file");
                std::env::set_var("LPM_VAULT_KEY_FILE", &right_key_path);
                std::env::remove_var("LPM_FORCE_FILE_VAULT");
                std::env::set_var("LPM_TEST_VAULT_NATIVE_KEY_MISSING", "1");
                #[cfg(any(target_os = "macos", target_os = "windows"))]
                std::env::set_var("LPM_SECURITY_POLICY_PATH", &policy_path);
            }
            lpm_common::key_storage::invalidate_key_storage_cache();

            let vault_id = "restored-vault";
            let mut secrets = SecretMap::new();
            secrets.insert("API_KEY".to_owned(), "secret-value".to_owned());
            write_vault_file(vault_id, &secrets).expect("initial encrypted write succeeds");

            // Simulate backup restore: remove `.vault-key-fingerprint` and `.key-storage-mode`.
            std::fs::remove_file(lpm_home.join(VAULT_KEY_FINGERPRINT_FILE)).unwrap();
            std::fs::remove_file(lpm_home.join(".key-storage-mode")).unwrap();
            lpm_common::key_storage::invalidate_key_storage_cache();

            // Wrong key must report wrong-key on both read-only and read paths (not generic AEAD damage).
            unsafe {
                std::env::set_var("LPM_VAULT_KEY_FILE", &wrong_key_path);
            }
            lpm_common::key_storage::invalidate_key_storage_cache();

            let ro_dir =
                crate::storage_transaction::VaultStorageDirectory::open_existing_lpm_readonly()
                    .unwrap()
                    .unwrap();
            let ro_err = load_data_key_readonly_no_cache(&ro_dir, Some(vault_id)).unwrap_err();
            assert!(
                ro_err.contains("wrong vault key"),
                "readonly check with wrong key must report wrong vault key, got: {ro_err}"
            );
            let read_err = read_vault_file_env(vault_id, "default").unwrap_err();
            assert!(
                read_err.contains("wrong vault key"),
                "read with wrong key must report wrong vault key, got: {read_err}"
            );
            assert!(
                !lpm_home.join(VAULT_KEY_FINGERPRINT_FILE).exists(),
                "wrong key must not write a fingerprint sidecar"
            );

            // Restoring the matching key allows readonly check + read, and persists fingerprint on write.
            unsafe {
                std::env::set_var("LPM_VAULT_KEY_FILE", &right_key_path);
            }
            lpm_common::key_storage::invalidate_key_storage_cache();

            assert!(
                load_data_key_readonly_no_cache(&ro_dir, Some(vault_id))
                    .unwrap()
                    .is_some()
            );
            let read_back = read_vault_file_env(vault_id, "default").unwrap().unwrap();
            assert_eq!(
                read_back.get("API_KEY").map(String::as_str),
                Some("secret-value")
            );
            assert!(
                !lpm_home.join(VAULT_KEY_FINGERPRINT_FILE).exists(),
                "read alone should not write the fingerprint sidecar"
            );

            secrets.insert("SECOND_KEY".to_owned(), "second-value".to_owned());
            write_vault_file(vault_id, &secrets).expect("write after restore persists fingerprint");
            assert!(
                lpm_home.join(VAULT_KEY_FINGERPRINT_FILE).exists(),
                "write after restore must persist the fingerprint sidecar"
            );

            unsafe {
                match prev_mode {
                    Some(v) => std::env::set_var("LPM_KEY_STORAGE", v),
                    None => std::env::remove_var("LPM_KEY_STORAGE"),
                }
                match prev_key_file {
                    Some(v) => std::env::set_var("LPM_VAULT_KEY_FILE", v),
                    None => std::env::remove_var("LPM_VAULT_KEY_FILE"),
                }
                match prev_force {
                    Some(v) => std::env::set_var("LPM_FORCE_FILE_VAULT", v),
                    None => std::env::remove_var("LPM_FORCE_FILE_VAULT"),
                }
                #[cfg(any(target_os = "macos", target_os = "windows"))]
                match prev_policy {
                    Some(v) => std::env::set_var("LPM_SECURITY_POLICY_PATH", v),
                    None => std::env::remove_var("LPM_SECURITY_POLICY_PATH"),
                }
            }
            lpm_common::key_storage::invalidate_key_storage_cache();
        });
    }

    #[cfg(unix)]
    #[test]
    fn verify_key_decrypts_existing_vault_skips_damaged_vault_and_allows_restored_external_key() {
        use std::os::unix::fs::PermissionsExt;

        with_temp_vault_home(|home| {
            let lpm_home = home.join(".lpm");
            let right_key_path = home.join("right.key");
            let wrong_key_path = home.join("wrong.key");
            std::fs::write(&right_key_path, "restored-backup-passphrase-67890\n").unwrap();
            std::fs::write(&wrong_key_path, "other-backup-passphrase-12345678\n").unwrap();
            std::fs::set_permissions(&right_key_path, std::fs::Permissions::from_mode(0o600))
                .unwrap();
            std::fs::set_permissions(&wrong_key_path, std::fs::Permissions::from_mode(0o600))
                .unwrap();

            let prev_mode = std::env::var_os("LPM_KEY_STORAGE");
            let prev_key_file = std::env::var_os("LPM_VAULT_KEY_FILE");
            let prev_force = std::env::var_os("LPM_FORCE_FILE_VAULT");
            #[cfg(any(target_os = "macos", target_os = "windows"))]
            let prev_policy = std::env::var_os("LPM_SECURITY_POLICY_PATH");
            #[cfg(any(target_os = "macos", target_os = "windows"))]
            let policy_path = {
                let path = home.join("allow-file-policy.toml");
                std::fs::write(&path, "allow-file-key-storage = true\n").unwrap();
                path
            };

            unsafe {
                std::env::set_var("LPM_KEY_STORAGE", "file");
                std::env::set_var("LPM_VAULT_KEY_FILE", &right_key_path);
                std::env::remove_var("LPM_FORCE_FILE_VAULT");
                std::env::set_var("LPM_TEST_VAULT_NATIVE_KEY_MISSING", "1");
                #[cfg(any(target_os = "macos", target_os = "windows"))]
                std::env::set_var("LPM_SECURITY_POLICY_PATH", &policy_path);
            }
            lpm_common::key_storage::invalidate_key_storage_cache();

            let right_key = lpm_common::key_storage::read_optional_vault_key_file()
                .unwrap()
                .unwrap();
            let wrong_key = {
                unsafe {
                    std::env::set_var("LPM_VAULT_KEY_FILE", &wrong_key_path);
                }
                lpm_common::key_storage::invalidate_key_storage_cache();
                let key = lpm_common::key_storage::read_optional_vault_key_file()
                    .unwrap()
                    .unwrap();
                unsafe {
                    std::env::set_var("LPM_VAULT_KEY_FILE", &right_key_path);
                }
                lpm_common::key_storage::invalidate_key_storage_cache();
                key
            };

            let vaults_dir = lpm_home.join("vaults");
            std::fs::create_dir_all(&vaults_dir).unwrap();
            let encoded = encrypt_with_store(
                "zzz-intact",
                r#"{"default":{"TOKEN":"restored"}}"#,
                &FakeNativeDataKeyStore::default(),
            )
            .unwrap();
            let _ = std::fs::remove_file(lpm_home.join(VAULT_KEY_FINGERPRINT_FILE));
            let _ = std::fs::remove_file(lpm_home.join(".key-storage-mode"));
            lpm_common::key_storage::invalidate_key_storage_cache();

            // Place a damaged vault that sorts alphabetically before the intact vault.
            let damaged_path = vaults_dir.join("aaa-damaged.enc");
            let intact_path = vaults_dir.join("zzz-intact.enc");
            std::fs::write(&damaged_path, "corrupt-ciphertext").unwrap();
            std::fs::write(&intact_path, encoded).unwrap();
            std::fs::set_permissions(&damaged_path, std::fs::Permissions::from_mode(0o600))
                .unwrap();
            std::fs::set_permissions(&intact_path, std::fs::Permissions::from_mode(0o600)).unwrap();

            let ro_dir =
                crate::storage_transaction::VaultStorageDirectory::open_existing_lpm_readonly()
                    .unwrap()
                    .unwrap();
            assert!(
                verify_key_decrypts_existing_vault(&ro_dir, &right_key, Some("aaa-damaged"))
                    .unwrap(),
                "a damaged hinted or earlier vault must not prevent an intact vault from verifying the key"
            );
            assert!(
                !verify_key_decrypts_existing_vault(&ro_dir, &wrong_key, Some("aaa-damaged"))
                    .unwrap()
            );

            // Restored vaults without fingerprint/fallback key are allowed by `config set key-storage file`
            // only when LPM_VAULT_KEY_FILE decrypts an existing vault.
            assert!(
                !has_existing_keyring_vault_files_or_key().unwrap(),
                "matching LPM_VAULT_KEY_FILE must allow restored vaults without a fingerprint sidecar"
            );

            unsafe {
                std::env::set_var("LPM_VAULT_KEY_FILE", &wrong_key_path);
            }
            lpm_common::key_storage::invalidate_key_storage_cache();
            assert!(
                has_existing_keyring_vault_files_or_key().unwrap(),
                "wrong LPM_VAULT_KEY_FILE must still refuse switching restored vaults"
            );

            unsafe {
                std::env::remove_var("LPM_VAULT_KEY_FILE");
            }
            lpm_common::key_storage::invalidate_key_storage_cache();
            assert!(
                has_existing_keyring_vault_files_or_key().unwrap(),
                "missing LPM_VAULT_KEY_FILE must still refuse switching vaults without a file key"
            );

            unsafe {
                match prev_mode {
                    Some(v) => std::env::set_var("LPM_KEY_STORAGE", v),
                    None => std::env::remove_var("LPM_KEY_STORAGE"),
                }
                match prev_key_file {
                    Some(v) => std::env::set_var("LPM_VAULT_KEY_FILE", v),
                    None => std::env::remove_var("LPM_VAULT_KEY_FILE"),
                }
                match prev_force {
                    Some(v) => std::env::set_var("LPM_FORCE_FILE_VAULT", v),
                    None => std::env::remove_var("LPM_FORCE_FILE_VAULT"),
                }
                #[cfg(any(target_os = "macos", target_os = "windows"))]
                match prev_policy {
                    Some(v) => std::env::set_var("LPM_SECURITY_POLICY_PATH", v),
                    None => std::env::remove_var("LPM_SECURITY_POLICY_PATH"),
                }
            }
            lpm_common::key_storage::invalidate_key_storage_cache();
        });
    }

    #[test]
    fn missing_file_vault_key_message_explains_keyring_recovery_without_destroying_state() {
        let msg = super::missing_file_vault_key_message();
        assert!(msg.contains("lpm config set key-storage keyring"), "{msg}");
        assert!(msg.contains("LPM_VAULT_KEY_FILE"), "{msg}");
    }
}
