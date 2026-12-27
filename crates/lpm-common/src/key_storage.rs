use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use sha2::{Digest, Sha256};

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

#[cfg(any(debug_assertions, test))]
const SECURITY_POLICY_PATH_ENV: &str = "LPM_SECURITY_POLICY_PATH";

const MIN_VAULT_PASSPHRASE_BYTES: usize = 16;
const PBKDF2_ITERATIONS: u32 = 100_000;
const VAULT_KEY_PBKDF2_SALT: &[u8] = b"lpm-vault-key-file-v1";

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

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    exists: bool,
    len: u64,
    modified: Option<std::time::SystemTime>,
}

impl FileStamp {
    fn of(path: &Path) -> Self {
        match std::fs::symlink_metadata(path) {
            Ok(meta) => Self {
                exists: true,
                len: meta.len(),
                modified: meta.modified().ok(),
            },
            Err(_) => Self {
                exists: false,
                len: 0,
                modified: None,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CacheKey {
    root: PathBuf,
    env_mode: Option<std::ffi::OsString>,
    policy_path: PathBuf,
    config_stamp: FileStamp,
    marker_stamp: FileStamp,
    policy_stamp: FileStamp,
}

#[derive(Debug, Clone)]
struct CachedResolution {
    key: CacheKey,
    resolved: ResolvedKeyStorage,
    managed_allow_file: Option<bool>,
    sticky_mode: Result<Option<KeyStorageMode>, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VaultKeyFileCacheKey {
    canonical_path: PathBuf,
    len: u64,
    modified: Option<std::time::SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    content_sha256: [u8; 32],
}

struct CachedVaultKeyDerivation {
    key: VaultKeyFileCacheKey,
    derived: [u8; 32],
}

static RESOLUTION_CACHE: OnceLock<Mutex<Option<CachedResolution>>> = OnceLock::new();
static VAULT_KEY_DERIVATION_CACHE: OnceLock<Mutex<Option<CachedVaultKeyDerivation>>> =
    OnceLock::new();

#[cfg(test)]
static VAULT_KEY_PBKDF2_DERIVATIONS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

pub fn invalidate_key_storage_cache() {
    if let Some(cache) = RESOLUTION_CACHE.get()
        && let Ok(mut guard) = cache.lock()
    {
        *guard = None;
    }
    if let Some(cache) = VAULT_KEY_DERIVATION_CACHE.get()
        && let Ok(mut guard) = cache.lock()
    {
        *guard = None;
    }
}

fn load_cached_state(root: &LpmRoot) -> Result<CachedResolution, String> {
    let policy_path = managed_policy_path();
    let config_path = root.root().join("config.toml");
    let marker_path = root.root().join(KEY_STORAGE_STICKY_MARKER_FILE);
    let key = CacheKey {
        root: root.root().to_path_buf(),
        env_mode: std::env::var_os(KEY_STORAGE_ENV),
        policy_path: policy_path.clone(),
        config_stamp: FileStamp::of(&config_path),
        marker_stamp: FileStamp::of(&marker_path),
        policy_stamp: FileStamp::of(&policy_path),
    };

    let cache = RESOLUTION_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock()
        && let Some(cached) = guard.as_ref()
        && cached.key == key
    {
        return Ok(cached.clone());
    }

    let resolved = resolve_key_storage_uncached(root, &config_path)?;
    let managed_allow_file = managed_policy_file_key_storage_setting_at(&policy_path)?;
    let sticky_mode = read_sticky_mode(root);

    let entry = CachedResolution {
        key,
        resolved,
        managed_allow_file,
        sticky_mode,
    };
    if let Ok(mut guard) = cache.lock() {
        *guard = Some(entry.clone());
    }
    Ok(entry)
}

fn resolve_key_storage_uncached(
    _root: &LpmRoot,
    config_path: &Path,
) -> Result<ResolvedKeyStorage, String> {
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

    if let Some(raw) = read_config_key_storage(config_path)? {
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

pub fn resolve_key_storage_for_root(root: &LpmRoot) -> Result<ResolvedKeyStorage, String> {
    let state = load_cached_state(root)?;
    if state.resolved.mode == KeyStorageMode::File {
        let _ = state.sticky_mode?;
    }
    Ok(state.resolved)
}

pub fn resolve_key_storage() -> Result<ResolvedKeyStorage, String> {
    let root = LpmRoot::from_env().map_err(|e| e.to_string())?;
    resolve_key_storage_for_root(&root)
}

pub fn config_persists_file_key_storage_for_root(root: &LpmRoot) -> Result<bool, String> {
    let config_path = root.root().join("config.toml");
    match read_config_key_storage(&config_path)? {
        Some(raw) => Ok(KeyStorageMode::parse(&raw)? == KeyStorageMode::File),
        None => Ok(false),
    }
}

pub fn config_persists_file_key_storage() -> Result<bool, String> {
    let root = LpmRoot::from_env().map_err(|e| e.to_string())?;
    config_persists_file_key_storage_for_root(&root)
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
    match read_sticky_mode(root) {
        Ok(Some(existing)) => {
            if existing == mode {
                return Ok(());
            }
            if existing == KeyStorageMode::Keyring && mode == KeyStorageMode::File {
                return Err(anti_downgrade_error(root));
            }
        }
        Ok(None) => {}
        Err(_) if mode == KeyStorageMode::Keyring => {
            // Heal a corrupt marker when recording the stronger keyring mode.
        }
        Err(err) => return Err(err),
    }
    ensure_owner_only_state_dir(root.root(), root.root()).map_err(|e| e.to_string())?;
    let path = root.root().join(KEY_STORAGE_STICKY_MARKER_FILE);
    write_file_atomic_with_options(
        &path,
        format!("{}\n", mode.as_str()),
        AtomicWriteOptions::new().unix_mode(0o600),
    )
    .map_err(|e| format!("failed to write key-storage marker {}: {e}", path.display()))?;
    invalidate_key_storage_cache();
    Ok(())
}

pub fn clear_sticky_mode(root: &LpmRoot) -> Result<(), String> {
    let path = root.root().join(KEY_STORAGE_STICKY_MARKER_FILE);
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!(
                "failed to remove key-storage marker {}: {err}",
                path.display()
            ));
        }
    }
    invalidate_key_storage_cache();
    Ok(())
}

pub fn anti_downgrade_error(root: &LpmRoot) -> String {
    format!(
        "refusing to switch {} to `key-storage = \"file\"` because OS keyring-backed state already exists. \
         Keep `key-storage = \"keyring\"` and unlock your OS keyring; or after clearing all keyring-backed logins (`lpm logout`) and signed approvals (`lpm security repair`), remove `{}` and run `lpm config set key-storage file`.",
        root.root().display(),
        root.root().join(KEY_STORAGE_STICKY_MARKER_FILE).display()
    )
}

pub fn check_file_key_storage_allowed_for_root(root: &LpmRoot) -> Result<(), String> {
    let state = load_cached_state(root)?;
    if state.managed_allow_file == Some(false) {
        return Err(format!(
            "managed security policy {} forbids `key-storage = \"file\"` (`{ALLOW_FILE_KEY_STORAGE_POLICY_KEY} = false`)",
            state.key.policy_path.display()
        ));
    }
    if state.sticky_mode? == Some(KeyStorageMode::Keyring) {
        return Err(anti_downgrade_error(root));
    }
    Ok(())
}

#[cfg_attr(
    not(any(target_os = "macos", target_os = "windows")),
    expect(
        clippy::unnecessary_wraps,
        reason = "macOS and Windows require managed security policy opt-in"
    )
)]
fn check_file_key_storage_platform_policy_setting(
    managed_allow_file: Option<bool>,
) -> Result<(), String> {
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        if managed_allow_file != Some(true) {
            return Err(format!(
                "file-backed key storage is disabled on macOS and Windows unless explicitly permitted by managed security policy (`{ALLOW_FILE_KEY_STORAGE_POLICY_KEY} = true`)"
            ));
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let _ = managed_allow_file;
    Ok(())
}

pub fn check_file_key_storage_platform_policy() -> Result<(), String> {
    check_file_key_storage_platform_policy_setting(managed_policy_file_key_storage_setting()?)
}

pub fn use_file_key_storage_checked_for_root(root: &LpmRoot) -> Result<bool, String> {
    let state = load_cached_state(root)?;
    if state.resolved.mode == KeyStorageMode::File {
        if state.managed_allow_file == Some(false) {
            return Err(format!(
                "managed security policy {} forbids `key-storage = \"file\"` (`{ALLOW_FILE_KEY_STORAGE_POLICY_KEY} = false`)",
                state.key.policy_path.display()
            ));
        }
        if state.sticky_mode? == Some(KeyStorageMode::Keyring) {
            return Err(anti_downgrade_error(root));
        }
        check_file_key_storage_platform_policy_setting(state.managed_allow_file)?;
        return Ok(true);
    }
    Ok(false)
}

pub fn use_file_key_storage_checked() -> Result<bool, String> {
    let root = LpmRoot::from_env().map_err(|e| e.to_string())?;
    use_file_key_storage_checked_for_root(&root)
}

pub fn managed_policy_file_key_storage_setting() -> Result<Option<bool>, String> {
    managed_policy_file_key_storage_setting_at(&managed_policy_path())
}

pub fn managed_policy_allows_file_key_storage() -> Result<bool, String> {
    Ok(managed_policy_file_key_storage_setting()? != Some(false))
}

fn managed_policy_file_key_storage_setting_at(path: &Path) -> Result<Option<bool>, String> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(format!(
                "failed to inspect managed security policy {}: {err}",
                path.display()
            ));
        }
    }
    validate_managed_policy_file_authority(path)?;
    let content = read_text_file_capped(path, CONFIG_FILE_SIZE_CAP_BYTES).map_err(|err| {
        format!(
            "failed to read managed security policy {}: {err}",
            path.display()
        )
    })?;
    let parsed: toml::Value = toml::from_str(strip_utf8_bom_str(&content)).map_err(|err| {
        format!(
            "managed security policy {} parse error: {err}",
            path.display()
        )
    })?;
    let table = parsed.as_table().ok_or_else(|| {
        format!(
            "managed security policy {} must be a TOML table at the top level",
            path.display()
        )
    })?;
    let Some(value) = table.get(ALLOW_FILE_KEY_STORAGE_POLICY_KEY) else {
        return Ok(None);
    };
    value.as_bool().map(Some).ok_or_else(|| {
        format!(
            "managed security policy {} must set `{ALLOW_FILE_KEY_STORAGE_POLICY_KEY}` to a boolean",
            path.display()
        )
    })
}

fn read_config_key_storage(path: &Path) -> Result<Option<String>, String> {
    let content = match read_text_file_capped(path, CONFIG_FILE_SIZE_CAP_BYTES) {
        Ok(content) => content,
        Err(BoundedReadError::NotFound { .. }) => return Ok(None),
        Err(err) => {
            return Err(format!("failed to read {}: {err}", path.display()));
        }
    };
    let parsed: toml::Value = toml::from_str(strip_utf8_bom_str(&content))
        .map_err(|err| format!("{} parse error: {err}", path.display()))?;
    let Some(table) = parsed.as_table() else {
        return Ok(None);
    };
    let Some(value) = table.get(KEY_STORAGE_CONFIG_KEY) else {
        return Ok(None);
    };
    value.as_str().map(str::to_string).map(Some).ok_or_else(|| {
        format!(
            "{} must set `{KEY_STORAGE_CONFIG_KEY}` to a string (`\"keyring\"` or `\"file\"`)",
            path.display()
        )
    })
}

fn managed_policy_path() -> PathBuf {
    #[cfg(any(debug_assertions, test))]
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

#[cfg(all(windows, not(any(debug_assertions, test))))]
fn validate_managed_policy_file_authority(path: &Path) -> Result<(), String> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSidToSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, DACL_SECURITY_INFORMATION, EqualSid, GetAce,
        GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID,
    };
    use windows_sys::Win32::System::SystemServices::{
        ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE,
    };

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    const WRITE_MASK: u32 = 0x1000_0000
        | 0x4000_0000
        | 0x0001_0000
        | 0x0004_0000
        | 0x0008_0000
        | 0x0000_0002
        | 0x0000_0004
        | 0x0000_0010
        | 0x0000_0040
        | 0x0000_0100;

    struct LocalAlloc(*mut c_void);
    impl Drop for LocalAlloc {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = LocalFree(self.0);
                }
            }
        }
    }

    let check = |target: &Path, expect_dir: bool| -> Result<(), String> {
        let meta = std::fs::symlink_metadata(target).map_err(|e| {
            format!(
                "failed to inspect managed security policy {}: {e}",
                target.display()
            )
        })?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(format!(
                "managed security policy {} must not be a reparse point",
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

        let sid_from = |s: &str| -> Result<LocalAlloc, String> {
            let wide: Vec<u16> = s.encode_utf16().chain(Some(0)).collect();
            let mut sid: PSID = std::ptr::null_mut();
            let ok = unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut sid) };
            if ok == 0 || sid.is_null() {
                return Err("failed to resolve Windows administrator SID".into());
            }
            Ok(LocalAlloc(sid.cast()))
        };
        let trusted = [sid_from("S-1-5-18")?, sid_from("S-1-5-32-544")?];
        let is_trusted = |sid: PSID| {
            trusted
                .iter()
                .any(|t| unsafe { EqualSid(sid, t.0.cast()) != 0 })
        };

        let wide: Vec<u16> = target.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut owner: PSID = std::ptr::null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let status = unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut descriptor,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(format!(
                "managed security policy {} security descriptor error {status}",
                target.display()
            ));
        }
        let _guard = LocalAlloc(descriptor.cast());
        if owner.is_null() || !is_trusted(owner) {
            return Err(format!(
                "managed security policy {} must be owned by SYSTEM or Administrators",
                target.display()
            ));
        }
        let mut desc_owner: PSID = std::ptr::null_mut();
        let mut defaulted = 0;
        if unsafe { GetSecurityDescriptorOwner(descriptor, &mut desc_owner, &mut defaulted) } == 0
            || desc_owner.is_null()
            || !is_trusted(desc_owner)
        {
            return Err(format!(
                "managed security policy {} must have a valid SYSTEM or Administrators owner",
                target.display()
            ));
        }
        let mut dacl_present = 0;
        let mut dacl_defaulted = 0;
        let mut dacl = std::ptr::null_mut();
        if unsafe {
            GetSecurityDescriptorDacl(
                descriptor,
                &mut dacl_present,
                &mut dacl,
                &mut dacl_defaulted,
            )
        } == 0
            || dacl_present == 0
            || dacl.is_null()
        {
            return Err(format!(
                "managed security policy {} must have a readable non-null DACL",
                target.display()
            ));
        }
        let count = unsafe { (*dacl).AceCount };
        for i in 0..count {
            let mut ace: *mut c_void = std::ptr::null_mut();
            if unsafe { GetAce(dacl, u32::from(i), &mut ace) } == 0 || ace.is_null() {
                return Err(format!(
                    "managed security policy {} has an unreadable DACL entry",
                    target.display()
                ));
            }
            let header = unsafe { &*(ace.cast::<ACE_HEADER>()) };
            match u32::from(header.AceType) {
                ACCESS_ALLOWED_ACE_TYPE => {}
                ACCESS_DENIED_ACE_TYPE => continue,
                _ => {
                    return Err(format!(
                        "managed security policy {} must not have conditional or special ACEs",
                        target.display()
                    ));
                }
            }
            let allowed = unsafe { &*(ace.cast::<ACCESS_ALLOWED_ACE>()) };
            if allowed.Mask & WRITE_MASK == 0 {
                continue;
            }
            let sid = std::ptr::addr_of!(allowed.SidStart).cast::<c_void>() as PSID;
            if !is_trusted(sid) {
                return Err(format!(
                    "managed security policy {} must not grant write access to non-administrators",
                    target.display()
                ));
            }
        }
        Ok(())
    };

    let canonical = std::fs::canonicalize(path).map_err(|e| {
        format!(
            "failed to resolve managed security policy {}: {e}",
            path.display()
        )
    })?;
    let default_path = PathBuf::from(DEFAULT_SECURITY_POLICY_PATH);
    let canonical_default = std::fs::canonicalize(&default_path).map_err(|e| {
        format!(
            "failed to resolve managed security policy {}: {e}",
            default_path.display()
        )
    })?;
    if !canonical
        .as_os_str()
        .to_string_lossy()
        .eq_ignore_ascii_case(canonical_default.as_os_str().to_string_lossy().as_ref())
    {
        return Err(format!(
            "managed security policy {} must resolve to {}",
            path.display(),
            DEFAULT_SECURITY_POLICY_PATH
        ));
    }
    check(path, false)?;
    let parent = path
        .parent()
        .ok_or_else(|| format!("managed security policy {} has no parent", path.display()))?;
    check(parent, true)?;
    Ok(())
}

#[cfg(any(debug_assertions, test, not(any(unix, windows))))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "debug/test stub must match release authority check signature"
)]
fn validate_managed_policy_file_authority(_path: &Path) -> Result<(), String> {
    Ok(())
}

pub fn vault_key_fingerprint(key: &[u8; 32]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"lpm-vault-key-fp-v1\0");
    hasher.update(key);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Read an explicit operator-provided vault key file from `LPM_VAULT_KEY_FILE`
/// when `key-storage = "file"` is active.
///
/// Accepts either a 64-char hex 32-byte key or a passphrase of at least 16
/// bytes (trailing `\r\n`/`\n` trimmed, derived via PBKDF2-HMAC-SHA256).
/// Enforces owner-only permissions (`0600`/`0400`) or root-owned read-only
/// container secret mounts (`0444`/`0440` owned by root) on Unix.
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
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = metadata.permissions().mode() & 0o777;
        let owner_only = crate::permissions_are_owner_only(&metadata.permissions());
        let root_readonly_mount = metadata.uid() == 0 && (mode & 0o222) == 0;
        if !owner_only && !root_readonly_mount {
            return Err(format!(
                "{VAULT_KEY_FILE_ENV} ({}) must have owner-only permissions (chmod 0600) or be a root-owned read-only secret mount",
                path.display()
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = metadata;

    let trimmed_bytes = trim_trailing_newlines(&bytes);
    if trimmed_bytes.is_empty() {
        return Err(format!(
            "{VAULT_KEY_FILE_ENV} ({}) is empty",
            path.display()
        ));
    }

    if let Ok(text) = std::str::from_utf8(trimmed_bytes) {
        let stripped = text.trim();
        if stripped.len() == 64 && stripped.bytes().all(|b| b.is_ascii_hexdigit()) {
            let mut key = [0u8; 32];
            for (i, chunk) in stripped.as_bytes().as_chunks::<2>().0.iter().enumerate() {
                let hi = hex_nibble(chunk[0]).ok_or_else(|| "invalid hex".to_string())?;
                let lo = hex_nibble(chunk[1]).ok_or_else(|| "invalid hex".to_string())?;
                key[i] = (hi << 4) | lo;
            }
            return Ok(Some(key));
        }
    }

    if trimmed_bytes.len() < MIN_VAULT_PASSPHRASE_BYTES {
        return Err(format!(
            "{VAULT_KEY_FILE_ENV} ({}) must contain either a 64-character hex key or a passphrase of at least {MIN_VAULT_PASSPHRASE_BYTES} bytes",
            path.display()
        ));
    }

    let cache_key = VaultKeyFileCacheKey {
        canonical_path: std::fs::canonicalize(&path).unwrap_or(path),
        len: metadata.len(),
        modified: metadata.modified().ok(),
        #[cfg(unix)]
        dev: {
            use std::os::unix::fs::MetadataExt;
            metadata.dev()
        },
        #[cfg(unix)]
        ino: {
            use std::os::unix::fs::MetadataExt;
            metadata.ino()
        },
        content_sha256: Sha256::digest(trimmed_bytes).into(),
    };

    let cache = VAULT_KEY_DERIVATION_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock()
        && let Some(cached) = guard.as_ref()
        && cached.key == cache_key
    {
        return Ok(Some(cached.derived));
    }

    #[cfg(test)]
    VAULT_KEY_PBKDF2_DERIVATIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let derived = pbkdf2_hmac_sha256_32(trimmed_bytes, VAULT_KEY_PBKDF2_SALT, PBKDF2_ITERATIONS);
    if let Ok(mut guard) = cache.lock() {
        *guard = Some(CachedVaultKeyDerivation {
            key: cache_key,
            derived,
        });
    }
    Ok(Some(derived))
}

fn trim_trailing_newlines(mut bytes: &[u8]) -> &[u8] {
    while let Some(rest) = bytes
        .strip_suffix(b"\r\n")
        .or_else(|| bytes.strip_suffix(b"\n"))
    {
        bytes = rest;
    }
    bytes
}

fn pbkdf2_hmac_sha256_32(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    const BLOCK_LEN: usize = 64;
    let mut key_block = [0u8; BLOCK_LEN];
    if password.len() > BLOCK_LEN {
        let digest = Sha256::digest(password);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..password.len()].copy_from_slice(password);
    }

    let mut ipad = [0x36u8; BLOCK_LEN];
    let mut opad = [0x5cu8; BLOCK_LEN];
    for i in 0..BLOCK_LEN {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner_base = Sha256::new();
    inner_base.update(ipad);
    let mut outer_base = Sha256::new();
    outer_base.update(opad);

    let hmac_with_bases = |data: &[u8]| -> [u8; 32] {
        let mut inner = inner_base.clone();
        inner.update(data);
        let inner_hash = inner.finalize();

        let mut outer = outer_base.clone();
        outer.update(inner_hash);
        let outer_hash = outer.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&outer_hash);
        out
    };

    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1u32.to_be_bytes());

    let mut u = hmac_with_bases(&salt_block);
    let mut out = u;
    for _ in 1..iterations {
        u = hmac_with_bases(&u);
        for (o, b) in out.iter_mut().zip(u.iter()) {
            *o ^= *b;
        }
    }
    out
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

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct EnvReset(Vec<(&'static str, Option<std::ffi::OsString>)>);
    impl EnvReset {
        fn set(vars: &[(&'static str, Option<&str>)]) -> Self {
            invalidate_key_storage_cache();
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
            invalidate_key_storage_cache();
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
    fn key_storage_uses_real_toml_parser_for_multiline_values_and_managed_policy() {
        let _guard = ENV_LOCK.lock().unwrap();
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().to_path_buf());
        let policy_path = temp.path().join("security-policy.toml");
        // Multiline array starting with `[` before allow-file-key-storage = false must still be parsed.
        std::fs::write(
            &policy_path,
            "notes = [\n[\"nested\"],\n]\nallow-file-key-storage = false\n",
        )
        .unwrap();
        // Multiline string containing `key-storage = "file"` must NOT be treated as a real key.
        std::fs::write(
            temp.path().join("config.toml"),
            "description = \"\"\"\nkey-storage = \"file\"\n\"\"\"\n",
        )
        .unwrap();

        let _env = EnvReset::set(&[
            (KEY_STORAGE_ENV, None),
            (
                SECURITY_POLICY_PATH_ENV,
                Some(policy_path.to_str().unwrap()),
            ),
        ]);
        let resolved = resolve_key_storage_for_root(&root).unwrap();
        assert_eq!(resolved.mode, KeyStorageMode::Keyring);

        let _env_file = EnvReset::set(&[
            (KEY_STORAGE_ENV, Some("file")),
            (
                SECURITY_POLICY_PATH_ENV,
                Some(policy_path.to_str().unwrap()),
            ),
        ]);
        let err = use_file_key_storage_checked_for_root(&root).unwrap_err();
        assert!(err.contains("forbids `key-storage = \"file\"`"));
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

    #[cfg(any(target_os = "macos", target_os = "windows"))]
    #[test]
    fn file_key_storage_requires_managed_policy_opt_in_on_macos_and_windows() {
        let _guard = ENV_LOCK.lock().unwrap();
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().to_path_buf());
        let missing_policy = temp.path().join("missing-policy.toml");

        let _missing_env = EnvReset::set(&[
            (KEY_STORAGE_ENV, Some("file")),
            (
                SECURITY_POLICY_PATH_ENV,
                Some(missing_policy.to_str().unwrap()),
            ),
        ]);
        let err = use_file_key_storage_checked_for_root(&root).unwrap_err();
        assert!(
            err.contains("allow-file-key-storage = true"),
            "expected macOS/Windows managed policy requirement error, got: {err}"
        );

        let allow_policy = temp.path().join("allow-policy.toml");
        std::fs::write(&allow_policy, "allow-file-key-storage = true\n").unwrap();
        let _allow_env = EnvReset::set(&[
            (KEY_STORAGE_ENV, Some("file")),
            (
                SECURITY_POLICY_PATH_ENV,
                Some(allow_policy.to_str().unwrap()),
            ),
        ]);
        assert!(use_file_key_storage_checked_for_root(&root).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn vault_key_file_enforces_permissions_trims_newlines_and_rejects_short_passphrases() {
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

        // Short passphrase rejected.
        std::fs::write(&key_path, "short").unwrap();
        let short_err = read_optional_vault_key_file().unwrap_err();
        assert!(short_err.contains("at least 16 bytes"));

        // Trailing newline produces identical key to no trailing newline.
        std::fs::write(&key_path, "my-container-passphrase-1234").unwrap();
        let without_nl = read_optional_vault_key_file().unwrap().unwrap();
        std::fs::write(&key_path, "my-container-passphrase-1234\n").unwrap();
        let with_nl = read_optional_vault_key_file().unwrap().unwrap();
        assert_eq!(without_nl, with_nl);
        assert_ne!(without_nl, parsed);
    }

    #[test]
    fn corrupt_sticky_marker_does_not_break_keyring_mode_but_fails_file_mode() {
        let _guard = ENV_LOCK.lock().unwrap();
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().to_path_buf());
        let policy_missing = temp.path().join("no-policy.toml");
        std::fs::write(
            temp.path().join(KEY_STORAGE_STICKY_MARKER_FILE),
            "corrupted-mode\n",
        )
        .unwrap();

        let _default_env = EnvReset::set(&[
            (KEY_STORAGE_ENV, None),
            (
                SECURITY_POLICY_PATH_ENV,
                Some(policy_missing.to_str().unwrap()),
            ),
        ]);
        let resolved = resolve_key_storage_for_root(&root).unwrap();
        assert_eq!(resolved.mode, KeyStorageMode::Keyring);
        assert!(!use_file_key_storage_checked_for_root(&root).unwrap());

        let _explicit_keyring = EnvReset::set(&[
            (KEY_STORAGE_ENV, Some("keyring")),
            (
                SECURITY_POLICY_PATH_ENV,
                Some(policy_missing.to_str().unwrap()),
            ),
        ]);
        assert_eq!(
            resolve_key_storage_for_root(&root).unwrap().mode,
            KeyStorageMode::Keyring
        );
        assert!(!use_file_key_storage_checked_for_root(&root).unwrap());

        let _file_env = EnvReset::set(&[
            (KEY_STORAGE_ENV, Some("file")),
            (
                SECURITY_POLICY_PATH_ENV,
                Some(policy_missing.to_str().unwrap()),
            ),
        ]);
        assert!(
            resolve_key_storage_for_root(&root)
                .unwrap_err()
                .contains("corrupt key-storage marker")
        );
        assert!(
            use_file_key_storage_checked_for_root(&root)
                .unwrap_err()
                .contains("corrupt key-storage marker")
        );
        assert!(
            check_file_key_storage_allowed_for_root(&root)
                .unwrap_err()
                .contains("corrupt key-storage marker")
        );

        // Recording Keyring heals the corrupt marker.
        record_sticky_mode(&root, KeyStorageMode::Keyring).unwrap();
        assert_eq!(
            read_sticky_mode(&root).unwrap(),
            Some(KeyStorageMode::Keyring)
        );
    }

    #[test]
    fn config_persists_file_key_storage_reports_true_even_when_env_also_sets_file() {
        let _guard = ENV_LOCK.lock().unwrap();
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().to_path_buf());
        std::fs::write(temp.path().join("config.toml"), "key-storage = \"file\"\n").unwrap();

        let _env = EnvReset::set(&[(KEY_STORAGE_ENV, Some("file"))]);
        assert_eq!(
            resolve_key_storage_for_root(&root).unwrap().source,
            KeyStorageSource::Env
        );
        assert!(config_persists_file_key_storage_for_root(&root).unwrap());
    }

    #[test]
    fn pbkdf2_hmac_sha256_matches_standard_vectors_for_short_and_long_passwords() {
        // RFC 7914 / standard PBKDF2-HMAC-SHA256 test vectors (dkLen = 32):
        let short = pbkdf2_hmac_sha256_32(b"password", b"salt", 1);
        assert_eq!(
            short,
            [
                0x12, 0x0f, 0xb6, 0xcf, 0xfc, 0xf8, 0xb3, 0x2c, 0x43, 0xe7, 0x22, 0x52, 0x56, 0xc4,
                0xf8, 0x37, 0xa8, 0x65, 0x48, 0xc9, 0x2c, 0xcc, 0x35, 0x48, 0x08, 0x05, 0x98, 0x7c,
                0xb7, 0x0b, 0xe1, 0x7b,
            ]
        );
        let iter2 = pbkdf2_hmac_sha256_32(b"password", b"salt", 2);
        assert_eq!(
            iter2,
            [
                0xae, 0x4d, 0x0c, 0x95, 0xaf, 0x6b, 0x46, 0xd3, 0x2d, 0x0a, 0xdf, 0xf9, 0x28, 0xf0,
                0x6d, 0xd0, 0x2a, 0x30, 0x3f, 0x8e, 0xf3, 0xc2, 0x51, 0xdf, 0xd6, 0xe2, 0xd8, 0x5a,
                0x95, 0x47, 0x4c, 0x43,
            ]
        );
        // Password longer than SHA-256 64-byte block size must match pre-hashed key.
        let long_pw = vec![b'a'; 131];
        let long_derived = pbkdf2_hmac_sha256_32(&long_pw, b"salt-long", 5);
        let hashed_pw = Sha256::digest(&long_pw);
        let hashed_derived = pbkdf2_hmac_sha256_32(&hashed_pw, b"salt-long", 5);
        assert_eq!(long_derived, hashed_derived);
    }

    #[cfg(unix)]
    #[test]
    fn vault_key_file_caches_pbkdf2_derivation_and_invalidates_on_content_change() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::Ordering;

        let _guard = ENV_LOCK.lock().unwrap();
        let temp = tempfile::tempdir().unwrap();
        let key_path = temp.path().join("cached-vault.key");
        std::fs::write(&key_path, "cached-container-passphrase-v1\n").unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let _env = EnvReset::set(&[(VAULT_KEY_FILE_ENV, Some(key_path.to_str().unwrap()))]);
        let before = VAULT_KEY_PBKDF2_DERIVATIONS.load(Ordering::Relaxed);
        let first = read_optional_vault_key_file().unwrap().unwrap();
        let second = read_optional_vault_key_file().unwrap().unwrap();
        assert_eq!(first, second);
        assert_eq!(
            VAULT_KEY_PBKDF2_DERIVATIONS.load(Ordering::Relaxed) - before,
            1,
            "repeated reads of unchanged LPM_VAULT_KEY_FILE must reuse cached PBKDF2 key"
        );

        std::fs::write(&key_path, "cached-container-passphrase-v2\n").unwrap();
        let third = read_optional_vault_key_file().unwrap().unwrap();
        assert_ne!(first, third);
        assert_eq!(
            VAULT_KEY_PBKDF2_DERIVATIONS.load(Ordering::Relaxed) - before,
            2,
            "modified LPM_VAULT_KEY_FILE content must invalidate the PBKDF2 cache"
        );
    }
}
