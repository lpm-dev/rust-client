use std::path::Path;
use std::sync::{Mutex, OnceLock};

use rand::Rng;
use secrecy::zeroize::Zeroizing;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const LEGACY_SCRYPT_LOG_N: u8 = 20;
const LEGACY_SCRYPT_R: u32 = 8;
const LEGACY_SCRYPT_P: u32 = 4;
const PROCESS_CACHE_CAPACITY: usize = 4;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DerivedKeyCache {
    fingerprint: String,
    key: String,
}

struct CachedLegacyKey {
    tag: Box<Zeroizing<[u8; 32]>>,
    key: Box<Zeroizing<[u8; 32]>>,
}

struct ProcessDerivedKeyCache {
    secret: Zeroizing<[u8; 32]>,
    slots: [Option<CachedLegacyKey>; PROCESS_CACHE_CAPACITY],
    next_evict: usize,
}

impl ProcessDerivedKeyCache {
    fn new() -> Self {
        let mut secret = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(&mut *secret);
        Self {
            secret,
            slots: std::array::from_fn(|_| None),
            next_evict: 0,
        }
    }

    fn compute_tag(&self, password: &str, salt: &[u8]) -> Zeroizing<[u8; 32]> {
        let mut hasher = Sha256::new();
        hasher.update(*self.secret);
        hasher.update(password.as_bytes());
        hasher.update(salt);
        hasher.update([LEGACY_SCRYPT_LOG_N]);
        hasher.update(LEGACY_SCRYPT_R.to_le_bytes());
        hasher.update(LEGACY_SCRYPT_P.to_le_bytes());
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&hasher.finalize());
        out
    }

    fn get(&self, password: &str, salt: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
        let tag = self.compute_tag(password, salt);
        for entry in self.slots.iter().flatten() {
            if constant_time_eq_32(&entry.tag, &tag) {
                return Some(Zeroizing::new(**entry.key));
            }
        }
        None
    }

    fn insert(&mut self, password: &str, salt: &[u8], key: &[u8; 32]) {
        let tag = self.compute_tag(password, salt);
        for slot in &mut self.slots {
            if let Some(entry) = slot
                && constant_time_eq_32(&entry.tag, &tag)
            {
                *entry.key = Zeroizing::new(*key);
                return;
            }
        }
        if let Some(empty) = self.slots.iter_mut().find(|slot| slot.is_none()) {
            *empty = Some(CachedLegacyKey {
                tag: Box::new(tag),
                key: Box::new(Zeroizing::new(*key)),
            });
            return;
        }
        let idx = self.next_evict % PROCESS_CACHE_CAPACITY;
        self.next_evict = (idx + 1) % PROCESS_CACHE_CAPACITY;
        self.slots[idx] = Some(CachedLegacyKey {
            tag: Box::new(tag),
            key: Box::new(Zeroizing::new(*key)),
        });
    }

    fn clear(&mut self) {
        for slot in &mut self.slots {
            *slot = None;
        }
        self.next_evict = 0;
    }
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= std::hint::black_box(a[i] ^ b[i]);
    }
    std::hint::black_box(diff) == 0
}

fn process_derived_key_cache() -> &'static Mutex<ProcessDerivedKeyCache> {
    static CACHE: OnceLock<Mutex<ProcessDerivedKeyCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(ProcessDerivedKeyCache::new()))
}

pub(crate) fn clear_process_cache() {
    process_derived_key_cache()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear();
}

fn persist_authenticated_cache(cache_path: &Path, fingerprint: String, key: &[u8; 32]) {
    let cache = DerivedKeyCache {
        fingerprint,
        key: super::encode_auth_key(key),
    };
    if let Ok(encoded) = serde_json::to_string(&cache) {
        // This cache is only for a key already stored in a private file;
        // native keyring keys must never be copied into it.
        let _ = lpm_common::write_file_atomic_with_options(
            cache_path,
            encoded,
            lpm_common::AtomicWriteOptions::new()
                .owner_only()
                .sync_file()
                .sync_parent(),
        );
    }
}

pub(super) fn decode(password: &str, directory: &Path) -> Result<[u8; 32], String> {
    if password.len() != 64 || !password.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return Err("auth data key has an unsupported format".to_owned());
    }
    let salt = lpm_common::read_file_capped(&directory.join(".salt"), 32)
        .map_err(|error| format!("failed to read the existing credential salt: {error}"))?;
    if salt.len() != 32 {
        return Err("existing credential salt must contain 32 bytes".to_owned());
    }
    let mut fingerprint = Sha256::new();
    fingerprint.update(password.as_bytes());
    fingerprint.update(&salt);
    let fingerprint = hex::encode(fingerprint.finalize());
    let credentials = match lpm_common::read_text_file_capped(
        &directory.join(".credentials"),
        lpm_common::STATE_FILE_SIZE_CAP_BYTES,
    ) {
        Ok(value) => Some(value),
        Err(lpm_common::BoundedReadError::NotFound { .. }) => None,
        Err(error) => return Err(format!("failed to read credential store: {error}")),
    };
    let cache_path = directory.join(".key-derived");

    if let Some(cached_key) = process_derived_key_cache()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(password, &salt)
    {
        if let Some(credentials) = credentials.as_deref() {
            super::decrypt_with_key(credentials.trim(), &cached_key)?;
            if cfg!(unix) && !cache_path.is_file() {
                persist_authenticated_cache(&cache_path, fingerprint, &cached_key);
            }
        }
        return Ok(*cached_key);
    }

    if cfg!(unix)
        && let Some(key) =
            read_authenticated_cache(&cache_path, &fingerprint, credentials.as_deref())
    {
        let key = Zeroizing::new(key);
        process_derived_key_cache()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(password, &salt, &key);
        return Ok(*key);
    }

    // Released file stores use this exact KDF. Keep their key, salt, and
    // ciphertext intact so a rollback can still read the same login.
    let params = scrypt::Params::new(LEGACY_SCRYPT_LOG_N, LEGACY_SCRYPT_R, LEGACY_SCRYPT_P)
        .map_err(|error| format!("credential key parameters are invalid: {error}"))?;
    let mut key = Zeroizing::new([0_u8; 32]);
    scrypt::scrypt(password.as_bytes(), &salt, &params, &mut *key)
        .map_err(|error| format!("credential key derivation failed: {error}"))?;
    if let Some(credentials) = credentials {
        super::decrypt_with_key(credentials.trim(), &key)?;
        if cfg!(unix) {
            persist_authenticated_cache(&cache_path, fingerprint, &key);
        }
    }
    process_derived_key_cache()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(password, &salt, &key);
    Ok(*key)
}

fn read_authenticated_cache(
    path: &Path,
    fingerprint: &str,
    credentials: Option<&str>,
) -> Option<[u8; 32]> {
    let credentials = credentials?;
    let metadata = std::fs::symlink_metadata(path).ok()?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return None;
    }
    #[cfg(unix)]
    if !lpm_common::permissions_are_owner_only(&metadata.permissions()) {
        return None;
    }
    let encoded = lpm_common::read_text_file_capped(path, 512).ok()?;
    let cache: DerivedKeyCache = serde_json::from_str(&encoded).ok()?;
    if cache.fingerprint != fingerprint {
        return None;
    }
    let key = super::decode_auth_key(&cache.key).ok()?;
    super::decrypt_with_key(credentials.trim(), &key).ok()?;
    Some(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::{
        Aes256Gcm, KeyInit,
        aead::{Aead, Nonce},
    };
    use base64::{Engine, engine::general_purpose::STANDARD};
    use std::path::PathBuf;

    fn cache_fixture() -> (tempfile::TempDir, PathBuf, String) {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(".key-derived");
        let key = [3_u8; 32];
        let nonce = [4_u8; 12];
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let encrypted = cipher
            .encrypt(<&Nonce<Aes256Gcm>>::from(&nonce), b"{}".as_slice())
            .unwrap();
        let (ciphertext, tag) = encrypted.split_at(encrypted.len() - 16);
        let credentials = format!(
            "{}:{}:{}",
            STANDARD.encode(nonce),
            STANDARD.encode(tag),
            STANDARD.encode(ciphertext)
        );
        let cache = DerivedKeyCache {
            fingerprint: "expected".to_owned(),
            key: super::super::encode_auth_key(&key),
        };
        lpm_common::write_file_atomic_with_options(
            &path,
            serde_json::to_string(&cache).unwrap(),
            lpm_common::AtomicWriteOptions::new().unix_mode(0o600),
        )
        .unwrap();
        (directory, path, credentials)
    }

    #[test]
    fn derived_cache_requires_matching_material_and_authenticated_ciphertext() {
        let (_directory, path, credentials) = cache_fixture();
        assert_eq!(
            read_authenticated_cache(&path, "expected", Some(&credentials)),
            Some([3; 32])
        );
        assert!(read_authenticated_cache(&path, "different", Some(&credentials)).is_none());
        assert!(read_authenticated_cache(&path, "expected", Some("corrupt")).is_none());
        assert!(read_authenticated_cache(&path, "expected", None).is_none());
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "released scrypt compatibility vector uses 1 GiB"]
    fn released_file_key_recovers_without_rewriting_legacy_state() {
        let directory = tempfile::tempdir().unwrap();
        let password = "a".repeat(64);
        let salt = [11_u8; 32];
        let expected: [u8; 32] =
            hex::decode("990bc575911841568a9b153f67624f0ab393d558eb21d64b1a7896ae089a8b6f")
                .unwrap()
                .try_into()
                .unwrap();
        let nonce = [4_u8; 12];
        let cipher = Aes256Gcm::new_from_slice(&expected).unwrap();
        let encrypted = cipher
            .encrypt(<&Nonce<Aes256Gcm>>::from(&nonce), b"{}".as_slice())
            .unwrap();
        let (ciphertext, tag) = encrypted.split_at(encrypted.len() - 16);
        let credentials = format!(
            "{}:{}:{}",
            STANDARD.encode(nonce),
            STANDARD.encode(tag),
            STANDARD.encode(ciphertext)
        );
        std::fs::write(directory.path().join(".key"), &password).unwrap();
        std::fs::write(directory.path().join(".salt"), salt).unwrap();
        std::fs::write(directory.path().join(".credentials"), &credentials).unwrap();
        let cold = std::time::Instant::now();
        assert_eq!(decode(&password, directory.path()).unwrap(), expected);
        println!("cold recovery: {:?}", cold.elapsed());
        clear_process_cache();
        let warm = std::time::Instant::now();
        assert_eq!(decode(&password, directory.path()).unwrap(), expected);
        println!("cached recovery: {:?}", warm.elapsed());
        assert_eq!(
            std::fs::read_to_string(directory.path().join(".key")).unwrap(),
            password
        );
        assert_eq!(std::fs::read(directory.path().join(".salt")).unwrap(), salt);
        assert_eq!(
            std::fs::read_to_string(directory.path().join(".credentials")).unwrap(),
            credentials
        );
        assert!(lpm_common::permissions_are_owner_only(
            &std::fs::metadata(directory.path().join(".key-derived"))
                .unwrap()
                .permissions()
        ));
    }

    #[test]
    fn legacy_recovery_never_generates_a_missing_salt() {
        let directory = tempfile::tempdir().unwrap();
        assert!(decode(&"a".repeat(64), directory.path()).is_err());
        assert!(!directory.path().join(".salt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn derived_cache_rejects_shared_permissions_and_symlinks() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let (directory, path, credentials) = cache_fixture();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_authenticated_cache(&path, "expected", Some(&credentials)).is_none());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = directory.path().join("link");
        symlink(path, &link).unwrap();
        assert!(read_authenticated_cache(&link, "expected", Some(&credentials)).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn process_cache_reuses_authenticated_key_still_validates_credentials_and_clears_on_reset() {
        use std::os::unix::fs::PermissionsExt;

        let _env_guard = crate::test_env::lock_env();
        clear_process_cache();
        let (directory, cache_path, credentials) = cache_fixture();
        let password = "b".repeat(64);
        let salt = [22_u8; 32];
        let mut fingerprint = Sha256::new();
        fingerprint.update(password.as_bytes());
        fingerprint.update(salt);
        let fingerprint = hex::encode(fingerprint.finalize());
        let expected = [3_u8; 32];

        let encoded = serde_json::to_string(&DerivedKeyCache {
            fingerprint,
            key: super::super::encode_auth_key(&expected),
        })
        .unwrap();
        std::fs::write(&cache_path, encoded).unwrap();
        std::fs::set_permissions(&cache_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(directory.path().join(".salt"), salt).unwrap();
        std::fs::write(directory.path().join(".credentials"), &credentials).unwrap();

        assert_eq!(decode(&password, directory.path()).unwrap(), expected);

        std::fs::remove_file(&cache_path).unwrap();
        assert_eq!(decode(&password, directory.path()).unwrap(), expected);
        assert!(
            cache_path.is_file(),
            "process cache hit should re-persist missing .key-derived file"
        );

        std::fs::write(directory.path().join(".credentials"), "tampered").unwrap();
        assert!(
            decode(&password, directory.path()).is_err(),
            "process cache hit must still reject tampered .credentials"
        );

        clear_process_cache();
        assert!(
            process_derived_key_cache()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&password, &salt)
                .is_none()
        );
    }

    #[test]
    fn process_cache_evicts_oldest_entry_past_fixed_capacity() {
        let mut cache = ProcessDerivedKeyCache::new();
        let salt = [33_u8; 32];
        for i in 0..=PROCESS_CACHE_CAPACITY {
            let pw = format!("{:064}", i);
            cache.insert(&pw, &salt, &[i as u8; 32]);
        }
        assert!(cache.get(&format!("{:064}", 0), &salt).is_none());
        assert_eq!(
            cache
                .get(&format!("{:064}", PROCESS_CACHE_CAPACITY), &salt)
                .as_deref(),
            Some(&[PROCESS_CACHE_CAPACITY as u8; 32])
        );
    }
}
