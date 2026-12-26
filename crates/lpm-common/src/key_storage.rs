use std::path::{Path, PathBuf};

use crate::{
    AtomicWriteOptions, BoundedReadError, CONFIG_FILE_SIZE_CAP_BYTES, LpmRoot,
    ensure_owner_only_state_dir, read_text_file_capped, read_text_file_capped_nofollow,
    strip_utf8_bom_str, write_file_atomic_with_options,
};

pub const KEY_STORAGE_ENV: &str = "LPM_KEY_STORAGE";
pub const KEY_STORAGE_CONFIG_KEY: &str = "key-storage";
pub const KEY_STORAGE_STICKY_MARKER_FILE: &str = ".key-storage-mode";
pub const VAULT_KEY_FILE_ENV: &str = "LPM_VAULT_KEY_FILE";
pub const ALLOW_FILE_KEY_STORAGE_POLICY_KEY: &str = "allow-file-key-storage";
pub const TRUST_COMMITTED_APPROVALS_POLICY_KEY: &str = "trust-committed-approvals";

#[cfg(not(windows))]
pub const DEFAULT_SECURITY_POLICY_PATH: &str = "/etc/lpm/security-policy.toml";
#[cfg(windows)]
pub const DEFAULT_SECURITY_POLICY_PATH: &str = r"C:\ProgramData\lpm\security-policy.toml";

#[cfg(any(debug_assertions, test, feature = "test-support"))]
const SECURITY_POLICY_PATH_ENV: &str = "LPM_SECURITY_POLICY_PATH";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStorageMode {
    Keyring,
    File,
}

impl KeyStorageMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Keyring => "keyring",
            Self::File => "file",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "keyring" => Ok(Self::Keyring),
            "file" => Ok(Self::File),
            other => Err(format!(
                "invalid `key-storage` value `{other}`: expected `keyring` or `file`"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStorageSource {
    Env,
    Config,
    Default,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedKeyStorage {
    pub mode: KeyStorageMode,
    pub source: KeyStorageSource,
}

pub fn resolve_key_storage_for_root(root: &LpmRoot) -> Result<ResolvedKeyStorage, String> {
    if let Some(raw) = std::env::var_os(KEY_STORAGE_ENV) {
        let value = raw.to_str().ok_or_else(|| {
            format!("invalid `{KEY_STORAGE_ENV}` value: must be valid UTF-8 (`keyring` or `file`)")
        })?;
        if !value.trim().is_empty() {
            return Ok(ResolvedKeyStorage {
                mode: KeyStorageMode::parse(value)?,
                source: KeyStorageSource::Env,
            });
        }
    }

    let config_path = root.root().join("config.toml");
    if let Some(raw) = read_top_level_toml_string(&config_path, &["key-storage", "keyStorage"])? {
        return Ok(ResolvedKeyStorage {
            mode: KeyStorageMode::parse(&raw)?,
            source: KeyStorageSource::Config,
        });
    }

    Ok(ResolvedKeyStorage {
        mode: KeyStorageMode::Keyring,
        source: KeyStorageSource::Default,
    })
}

pub fn resolve_key_storage() -> Result<ResolvedKeyStorage, String> {
    let root = LpmRoot::from_env().map_err(|e| e.to_string())?;
    resolve_key_storage_for_root(&root)
}

pub fn explicit_file_mode_configured() -> bool {
    resolve_key_storage().is_ok_and(|resolved| resolved.mode == KeyStorageMode::File)
}

pub fn read_sticky_mode(root: &LpmRoot) -> Result<Option<KeyStorageMode>, String> {
    let path = root.root().join(KEY_STORAGE_STICKY_MARKER_FILE);
    match read_text_file_capped_nofollow(&path, CONFIG_FILE_SIZE_CAP_BYTES) {
        Ok(raw) => KeyStorageMode::parse(&raw)
            .map(Some)
            .map_err(|err| format!("corrupt key-storage marker {}: {err}", path.display())),
        Err(BoundedReadError::NotFound { .. }) => Ok(None),
        Err(err) => Err(format!(
            "failed to read key-storage marker {}: {err}",
            path.display()
        )),
    }
}

pub fn record_sticky_mode(root: &LpmRoot, mode: KeyStorageMode) -> Result<(), String> {
    if let Some(existing) = read_sticky_mode(root)? {
        if existing == mode {
            return Ok(());
        }
        if existing == KeyStorageMode::Keyring && mode == KeyStorageMode::File {
            return Err(anti_downgrade_error(root));
        }
    }
    ensure_owner_only_state_dir(root.root(), root.root()).map_err(|e| e.to_string())?;
    let path = root.root().join(KEY_STORAGE_STICKY_MARKER_FILE);
    write_file_atomic_with_options(
        &path,
        format!("{}\n", mode.as_str()),
        AtomicWriteOptions::new().unix_mode(0o600),
    )
    .map_err(|e| format!("failed to write key-storage marker {}: {e}", path.display()))
}

pub fn anti_downgrade_error(root: &LpmRoot) -> String {
    format!(
        "refusing to switch {} to `key-storage = \"file\"` because OS keyring-backed state already exists. \
         Keep `key-storage = \"keyring\"` and unlock your OS keyring, or explicitly clear keyring-backed state (`lpm logout` and `lpm security repair`) before using file-backed key storage.",
        root.root().display()
    )
}

pub fn check_file_key_storage_allowed_for_root(root: &LpmRoot) -> Result<(), String> {
    if !managed_policy_allows_file_key_storage()? {
        return Err(format!(
            "managed security policy {} forbids `key-storage = \"file\"` (`{ALLOW_FILE_KEY_STORAGE_POLICY_KEY} = false`)",
            managed_policy_path().display()
        ));
    }
    if read_sticky_mode(root)? == Some(KeyStorageMode::Keyring) {
        return Err(anti_downgrade_error(root));
    }
    Ok(())
}

pub fn use_file_key_storage_checked_for_root(root: &LpmRoot) -> Result<bool, String> {
    let resolved = resolve_key_storage_for_root(root)?;
    if resolved.mode == KeyStorageMode::File {
        check_file_key_storage_allowed_for_root(root)?;
        return Ok(true);
    }
    Ok(false)
}

pub fn use_file_key_storage_checked() -> Result<bool, String> {
    let root = LpmRoot::from_env().map_err(|e| e.to_string())?;
    use_file_key_storage_checked_for_root(&root)
}

pub fn managed_policy_allows_file_key_storage() -> Result<bool, String> {
    let path = managed_policy_path();
    match std::fs::symlink_metadata(&path) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(err) => {
            return Err(format!(
                "failed to inspect managed security policy {}: {err}",
                path.display()
            ));
        }
    }
    validate_managed_policy_file_authority(&path)?;
    match read_top_level_toml_bool(&path, ALLOW_FILE_KEY_STORAGE_POLICY_KEY)? {
        Some(allowed) => Ok(allowed),
        None => Ok(true),
    }
}

fn managed_policy_path() -> PathBuf {
    #[cfg(any(debug_assertions, test, feature = "test-support"))]
    if let Ok(raw) = std::env::var(SECURITY_POLICY_PATH_ENV)
        && !raw.trim().is_empty()
    {
        return PathBuf::from(raw);
    }
    PathBuf::from(DEFAULT_SECURITY_POLICY_PATH)
}

#[cfg(all(unix, not(any(debug_assertions, test))))]
fn validate_managed_policy_file_authority(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;

    let default_path = Path::new(DEFAULT_SECURITY_POLICY_PATH);
    let canonical = std::fs::canonicalize(path).map_err(|e| {
        format!(
            "failed to resolve managed security policy {}: {e}",
            path.display()
        )
    })?;
    let canonical_default = std::fs::canonicalize(default_path).map_err(|e| {
        format!(
            "failed to resolve managed security policy {}: {e}",
            default_path.display()
        )
    })?;
    if canonical != canonical_default {
        return Err(format!(
            "managed security policy {} must resolve to {}",
            path.display(),
            default_path.display()
        ));
    }

    let check = |target: &Path, expect_dir: bool| -> Result<(), String> {
        let meta = std::fs::symlink_metadata(target).map_err(|e| {
            format!(
                "failed to inspect managed security policy path {}: {e}",
                target.display()
            )
        })?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "managed security policy {} must not be a symlink",
                target.display()
            ));
        }
        if expect_dir && !meta.is_dir() {
            return Err(format!(
                "managed security policy ancestor {} must be a directory",
                target.display()
            ));
        }
        if !expect_dir && !meta.is_file() {
            return Err(format!(
                "managed security policy {} must be a regular file",
                target.display()
            ));
        }
        if meta.uid() != 0 {
            return Err(format!(
                "managed security policy {} must be owned by root",
                target.display()
            ));
        }
        if meta.mode() & 0o022 != 0 {
            return Err(format!(
                "managed security policy {} must not be group- or world-writable",
                target.display()
            ));
        }
        Ok(())
    };

    check(path, false)?;
    let mut current = canonical.parent();
    while let Some(dir) = current {
        check(dir, true)?;
        current = dir.parent();
    }
    Ok(())
}

#[cfg(not(all(unix, not(any(debug_assertions, test)))))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "debug/test stub must match release Unix authority check signature"
)]
fn validate_managed_policy_file_authority(_path: &Path) -> Result<(), String> {
    Ok(())
}

fn read_top_level_toml_raw(path: &Path, keys: &[&str]) -> Result<Option<(String, String)>, String> {
    let content = match read_text_file_capped(path, CONFIG_FILE_SIZE_CAP_BYTES) {
        Ok(content) => content,
        Err(BoundedReadError::NotFound { .. }) => return Ok(None),
        Err(err) => {
            return Err(format!("failed to read {}: {err}", path.display()));
        }
    };

    let text = strip_utf8_bom_str(&content);
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            break;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        let key = lhs.trim().trim_matches('"').trim_matches('\'');
        if keys.contains(&key) {
            let value = strip_toml_inline_comment(rhs.trim());
            return Ok(Some((key.to_string(), value.trim().to_string())));
        }
    }
    Ok(None)
}

fn strip_toml_inline_comment(raw: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in raw.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '#' => return &raw[..idx],
                _ => {}
            }
        }
    }
    raw
}

fn read_top_level_toml_string(path: &Path, keys: &[&str]) -> Result<Option<String>, String> {
    let Some((key, raw)) = read_top_level_toml_raw(path, keys)? else {
        return Ok(None);
    };
    if let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        if inner.contains('\\') || inner.contains('"') {
            return Err(format!(
                "{} has unsupported escape in `{key}` value",
                path.display()
            ));
        }
        return Ok(Some(inner.to_string()));
    }
    if let Some(inner) = raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        if inner.contains('\'') {
            return Err(format!("{} has invalid `{key}` value", path.display()));
        }
        return Ok(Some(inner.to_string()));
    }
    Err(format!(
        "{} must set `{key}` to a string (`\"keyring\"` or `\"file\"`)",
        path.display()
    ))
}

fn read_top_level_toml_bool(path: &Path, key: &str) -> Result<Option<bool>, String> {
    let Some((_, raw)) = read_top_level_toml_raw(path, &[key])? else {
        return Ok(None);
    };
    match raw.as_str() {
        "true" => Ok(Some(true)),
        "false" => Ok(Some(false)),
        other => Err(format!(
            "managed security policy {} must set `{key}` to a boolean (got `{other}`)",
            path.display()
        )),
    }
}

/// Read an explicit operator-provided vault key file from `LPM_VAULT_KEY_FILE`
/// when `key-storage = "file"` is active.
///
/// Accepts either a 64-char hex 32-byte key or arbitrary passphrase/secret file
/// bytes (domain-separated SHA-256 derived to 32 bytes). Enforces regular-file
/// and owner-only (`0600`) permissions on Unix.
pub fn read_optional_vault_key_file() -> Result<Option<[u8; 32]>, String> {
    let Some(raw_path) = std::env::var_os(VAULT_KEY_FILE_ENV) else {
        return Ok(None);
    };
    if raw_path.is_empty() {
        return Ok(None);
    }
    let path = PathBuf::from(raw_path);
    let (bytes, metadata) = crate::read_regular_file_capped_with_metadata(
        &path,
        crate::TLS_MATERIAL_FILE_SIZE_CAP_BYTES,
    )
    .map_err(|err| {
        format!(
            "failed to read {VAULT_KEY_FILE_ENV} ({}): {err}",
            path.display()
        )
    })?;
    #[cfg(unix)]
    {
        if !crate::permissions_are_owner_only(&metadata.permissions()) {
            return Err(format!(
                "{VAULT_KEY_FILE_ENV} ({}) must have owner-only permissions (chmod 0600)",
                path.display()
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = metadata;

    let trimmed = std::str::from_utf8(&bytes).ok().map(str::trim);
    if let Some(text) = trimmed {
        if text.is_empty() {
            return Err(format!(
                "{VAULT_KEY_FILE_ENV} ({}) is empty",
                path.display()
            ));
        }
        if text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit()) {
            let mut key = [0u8; 32];
            for (i, chunk) in text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
                let hi = hex_nibble(chunk[0]).ok_or_else(|| "invalid hex".to_string())?;
                let lo = hex_nibble(chunk[1]).ok_or_else(|| "invalid hex".to_string())?;
                key[i] = (hi << 4) | lo;
            }
            return Ok(Some(key));
        }
    } else if bytes.is_empty() {
        return Err(format!(
            "{VAULT_KEY_FILE_ENV} ({}) is empty",
            path.display()
        ));
    }

    use sha2::Digest as _;
    let mut hasher = sha2::Sha256::new();
    hasher.update(b"lpm-vault-key-file-v1\0");
    hasher.update(&bytes);
    let digest = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest);
    Ok(Some(key))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct EnvReset(Vec<(&'static str, Option<std::ffi::OsString>)>);
    impl EnvReset {
        fn set(vars: &[(&'static str, Option<&str>)]) -> Self {
            let mut prev = Vec::with_capacity(vars.len());
            for &(k, v) in vars {
                prev.push((k, std::env::var_os(k)));
                // SAFETY: tests hold ENV_LOCK while mutating process env.
                unsafe {
                    match v {
                        Some(val) => std::env::set_var(k, val),
                        None => std::env::remove_var(k),
                    }
                }
            }
            Self(prev)
        }
    }
    impl Drop for EnvReset {
        fn drop(&mut self) {
            for (k, v) in self.0.drain(..) {
                // SAFETY: tests hold ENV_LOCK while restoring process env.
                unsafe {
                    match v {
                        Some(val) => std::env::set_var(k, val),
                        None => std::env::remove_var(k),
                    }
                }
            }
        }
    }

    #[test]
    fn key_storage_defaults_to_keyring_and_reads_config_and_env_precedence() {
        let _guard = ENV_LOCK.lock().unwrap();
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().to_path_buf());

        let _reset = EnvReset::set(&[(KEY_STORAGE_ENV, None)]);
        let default = resolve_key_storage_for_root(&root).unwrap();
        assert_eq!(default.mode, KeyStorageMode::Keyring);
        assert_eq!(default.source, KeyStorageSource::Default);

        std::fs::write(
            temp.path().join("config.toml"),
            "key-storage = \"file\" # headless linux\n[sandbox]\nkey-storage = \"keyring\"\n",
        )
        .unwrap();
        let from_config = resolve_key_storage_for_root(&root).unwrap();
        assert_eq!(from_config.mode, KeyStorageMode::File);
        assert_eq!(from_config.source, KeyStorageSource::Config);

        let _env = EnvReset::set(&[(KEY_STORAGE_ENV, Some("keyring"))]);
        let from_env = resolve_key_storage_for_root(&root).unwrap();
        assert_eq!(from_env.mode, KeyStorageMode::Keyring);
        assert_eq!(from_env.source, KeyStorageSource::Env);
    }

    #[test]
    fn key_storage_rejects_downgrade_when_keyring_sticky_marker_exists() {
        let _guard = ENV_LOCK.lock().unwrap();
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().to_path_buf());
        let policy_missing = temp.path().join("no-policy.toml");
        let _env = EnvReset::set(&[
            (KEY_STORAGE_ENV, Some("file")),
            (
                SECURITY_POLICY_PATH_ENV,
                Some(policy_missing.to_str().unwrap()),
            ),
        ]);

        record_sticky_mode(&root, KeyStorageMode::Keyring).unwrap();
        let err = use_file_key_storage_checked_for_root(&root).unwrap_err();
        assert!(err.contains("OS keyring-backed state already exists"));
    }

    #[test]
    fn managed_policy_can_forbid_file_key_storage() {
        let _guard = ENV_LOCK.lock().unwrap();
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().to_path_buf());
        let policy_path = temp.path().join("security-policy.toml");
        std::fs::write(&policy_path, "allow-file-key-storage = false\n").unwrap();
        let _env = EnvReset::set(&[
            (KEY_STORAGE_ENV, Some("file")),
            (
                SECURITY_POLICY_PATH_ENV,
                Some(policy_path.to_str().unwrap()),
            ),
        ]);

        let err = use_file_key_storage_checked_for_root(&root).unwrap_err();
        assert!(err.contains("forbids `key-storage = \"file\"`"));
    }

    #[cfg(unix)]
    #[test]
    fn vault_key_file_enforces_owner_only_permissions_and_parses_hex_or_passphrase() {
        use std::os::unix::fs::PermissionsExt;

        let _guard = ENV_LOCK.lock().unwrap();
        let temp = tempfile::tempdir().unwrap();
        let key_path = temp.path().join("vault.key");
        let hex_key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        std::fs::write(&key_path, format!("{hex_key}\n")).unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let _env = EnvReset::set(&[(VAULT_KEY_FILE_ENV, Some(key_path.to_str().unwrap()))]);
        let err = read_optional_vault_key_file().unwrap_err();
        assert!(err.contains("owner-only permissions"));

        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let parsed = read_optional_vault_key_file().unwrap().unwrap();
        assert_eq!(parsed[0], 0x01);
        assert_eq!(parsed[31], 0xef);

        std::fs::write(&key_path, "my-container-passphrase").unwrap();
        let derived = read_optional_vault_key_file().unwrap().unwrap();
        assert_ne!(derived, parsed);
    }
}
