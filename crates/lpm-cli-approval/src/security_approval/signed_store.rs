use super::prelude::*;

#[derive(Debug)]
enum SigningSecretReadError {
    Missing,
    Corrupt(String),
    Unavailable(String),
}

impl SigningSecretReadError {
    fn into_lpm_error(self) -> LpmError {
        match self {
            Self::Missing => security_store_error(
                "security approval signing secret is missing; existing signed security state cannot be verified; run `lpm security repair` to quarantine it, or restore the original signing secret",
            ),
            Self::Corrupt(message) | Self::Unavailable(message) => security_store_error(message),
        }
    }
}

struct ParsedSignedJson {
    parsed: serde_json::Value,
    payload: serde_json::Value,
    signature: String,
}

fn security_store_error(message: impl Into<String>) -> LpmError {
    LpmError::SecurityApprovalStore(message.into())
}

fn signed_state_file_error(path: &Path, message: impl AsRef<str>) -> LpmError {
    security_store_error(format!(
        "signed security state file {} {}; run `lpm security repair` to quarantine unverified local approvals, or restore the original signing secret",
        path.display(),
        message.as_ref(),
    ))
}

fn decode_signing_secret(
    raw: &str,
    source: &'static str,
) -> Result<Vec<u8>, SigningSecretReadError> {
    let secret = hex::decode(raw.trim()).map_err(|e| {
        SigningSecretReadError::Corrupt(format!("{source} is corrupt; expected hex: {e}"))
    })?;
    if secret.len() != SIGNING_SECRET_BYTES {
        return Err(SigningSecretReadError::Corrupt(format!(
            "{source} is corrupt; expected {SIGNING_SECRET_BYTES} bytes, got {} bytes",
            secret.len(),
        )));
    }
    Ok(secret)
}

fn random_signing_secret() -> [u8; SIGNING_SECRET_BYTES] {
    let mut secret = [0u8; SIGNING_SECRET_BYTES];
    rand::rng().fill_bytes(&mut secret);
    secret
}

static SIGNING_SECRET_CACHE: std::sync::OnceLock<std::sync::Mutex<BTreeMap<String, Vec<u8>>>> =
    std::sync::OnceLock::new();

fn has_keyring_signing_secret_with(
    account: &str,
    earlier: Option<&str>,
    mut read_secret: impl FnMut(&str) -> Result<Vec<u8>, SigningSecretReadError>,
) -> bool {
    if read_secret(account).is_ok() {
        return true;
    }
    earlier
        .filter(|earlier| *earlier != account)
        .is_some_and(|earlier| read_secret(earlier).is_ok())
}

fn has_keyring_signing_secret() -> bool {
    if force_file_audit_head_backend() {
        return false;
    }
    let Ok(account) = keyring_account(KEYRING_ACCOUNT) else {
        return false;
    };
    let earlier = earlier_keyring_account(
        KEYRING_ACCOUNT,
        std::env::var_os("LPM_HOME").as_deref(),
        dirs::home_dir().as_deref(),
    );
    has_keyring_signing_secret_with(&account, earlier.as_deref(), read_keyring_signing_secret)
}

fn sticky_mode_is_file() -> bool {
    lpm_common::LpmRoot::from_env().ok().and_then(|root| {
        lpm_common::key_storage::read_sticky_mode(&root)
            .ok()
            .flatten()
    }) == Some(lpm_common::key_storage::KeyStorageMode::File)
}

fn use_file_signing_secret_backend() -> Result<bool, SigningSecretReadError> {
    if force_file_audit_head_backend() {
        return Ok(true);
    }
    if !lpm_common::key_storage::use_file_key_storage_checked()
        .map_err(SigningSecretReadError::Unavailable)?
    {
        return Ok(false);
    }
    let secret_path =
        signing_secret_path().map_err(|e| SigningSecretReadError::Unavailable(e.to_string()))?;
    let has_signed_state = has_existing_signed_security_state()
        .map_err(|e| SigningSecretReadError::Unavailable(e.to_string()))?;
    if has_signed_state {
        if !secret_path.try_exists().unwrap_or(false) {
            return Err(SigningSecretReadError::Unavailable(
                "refusing to switch signing secret to file mode while existing signed security state exists without a file signing secret; unlock the OS keyring or run `lpm security repair`"
                    .to_string(),
            ));
        }
        if !sticky_mode_is_file() && has_keyring_signing_secret() {
            return Err(SigningSecretReadError::Unavailable(
                "refusing to switch signing secret to file mode while existing signed security state and a signing secret in the OS keyring both exist; unlock the OS keyring or run `lpm security repair`"
                    .to_string(),
            ));
        }
    }
    Ok(true)
}

fn signing_secret_cache_key_for_mode(
    use_file: bool,
) -> Result<Option<String>, SigningSecretReadError> {
    if test_secret_override().is_some() {
        return Ok(None);
    }

    if use_file {
        let path = signing_secret_path()
            .map_err(|e| SigningSecretReadError::Unavailable(e.to_string()))?;
        return Ok(Some(format!("file:{}", path.display())));
    }

    let account = keyring_account(KEYRING_ACCOUNT)
        .map_err(|e| SigningSecretReadError::Unavailable(e.to_string()))?;
    Ok(Some(format!("keyring:{KEYRING_SERVICE}:{account}")))
}

fn cached_signing_secret(cache_key: &str) -> Option<Vec<u8>> {
    if crate::test_overrides_enabled() {
        return None;
    }
    let cache = SIGNING_SECRET_CACHE.get_or_init(|| std::sync::Mutex::new(BTreeMap::new()));
    cache.lock().ok()?.get(cache_key).cloned()
}

fn remember_signing_secret(cache_key: &str, secret: &[u8]) {
    if crate::test_overrides_enabled() {
        return;
    }
    let cache = SIGNING_SECRET_CACHE.get_or_init(|| std::sync::Mutex::new(BTreeMap::new()));
    if let Ok(mut cache) = cache.lock() {
        cache.insert(cache_key.to_string(), secret.to_vec());
    }
}

fn read_file_signing_secret(path: &Path) -> Result<Vec<u8>, SigningSecretReadError> {
    let raw =
        match lpm_common::read_text_file_capped(path, lpm_common::TLS_MATERIAL_FILE_SIZE_CAP_BYTES)
        {
            Ok(raw) => raw,
            Err(lpm_common::BoundedReadError::NotFound { .. }) => {
                return Err(SigningSecretReadError::Missing);
            }
            Err(error) => {
                return Err(SigningSecretReadError::Unavailable(format!(
                    "security approval signing secret {} could not be read: {error}",
                    path.display(),
                )));
            }
        };
    decode_signing_secret(&raw, "security approval file signing secret")
}

fn create_file_signing_secret(path: &Path) -> Result<Vec<u8>, LpmError> {
    if let Some(parent) = path.parent() {
        lpm_common::ensure_owner_only_state_dir_from_env(parent)?;
    }

    let secret = random_signing_secret();
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    match options.open(path) {
        Ok(mut file) => {
            writeln!(file, "{}", hex::encode(secret))?;
            Ok(secret.to_vec())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            read_file_signing_secret(path).map_err(SigningSecretReadError::into_lpm_error)
        }
        Err(e) => Err(LpmError::Io(e)),
    }
}

fn read_keyring_signing_secret(account: &str) -> Result<Vec<u8>, SigningSecretReadError> {
    #[cfg(target_os = "macos")]
    let _lock = lpm_common::platform::macos_keychain_operation_lock();
    let entry = lpm_keyring::entry(KEYRING_SERVICE, account).map_err(|e| {
        SigningSecretReadError::Unavailable(format!(
            "security approval keyring error: {e} (on headless Linux without a desktop keyring, set `lpm config set key-storage file` or `LPM_KEY_STORAGE=file`)"
        ))
    })?;
    match entry.get_password() {
        Ok(existing) => decode_signing_secret(&existing, "security approval keyring entry"),
        Err(lpm_keyring::Error::NoEntry) => Err(SigningSecretReadError::Missing),
        Err(e) => Err(SigningSecretReadError::Unavailable(format!(
            "security approval keyring read error: {e} (on headless Linux without a desktop keyring, set `lpm config set key-storage file` or `LPM_KEY_STORAGE=file`)"
        ))),
    }
}

fn stored_keychain_signing_secret() -> Result<Vec<u8>, SigningSecretReadError> {
    let account = keyring_account(KEYRING_ACCOUNT)
        .map_err(|e| SigningSecretReadError::Unavailable(e.to_string()))?;
    match read_keyring_signing_secret(&account) {
        Err(SigningSecretReadError::Missing) => adopt_earlier_keyring_signing_secret(&account),
        read => read,
    }
}

/// The secret under the account that earlier versions named for this LPM
/// home, copied to `account`, which replaced it, and kept where it was.
/// Without one there, the secret is missing.
fn adopt_earlier_keyring_signing_secret(account: &str) -> Result<Vec<u8>, SigningSecretReadError> {
    let earlier = earlier_keyring_account(
        KEYRING_ACCOUNT,
        std::env::var_os("LPM_HOME").as_deref(),
        dirs::home_dir().as_deref(),
    )
    .filter(|earlier| earlier != account)
    .ok_or(SigningSecretReadError::Missing)?;
    let secret = read_keyring_signing_secret(&earlier)?;
    #[cfg(target_os = "macos")]
    let _lock = lpm_common::platform::macos_keychain_operation_lock();
    let copied = lpm_keyring::entry(KEYRING_SERVICE, account)
        .and_then(|entry| entry.set_password(&hex::encode(&secret)));
    if let Err(error) = copied {
        tracing::warn!(
            "security approval signing secret not copied to its current account: {error}"
        );
    }
    Ok(secret)
}

/// The account earlier versions named for the LPM home `lpm_home` names:
/// with the variable set, a digest of the home as spelled, where the
/// current name digests its canonical location and keeps `~/.lpm` bare.
/// `None` without the variable, when both names agree.
fn earlier_keyring_account(
    base: &str,
    lpm_home: Option<&std::ffi::OsStr>,
    home: Option<&Path>,
) -> Option<String> {
    let lpm_home = lpm_home?;
    let root = if lpm_home.is_empty() {
        home?.join(".lpm")
    } else {
        PathBuf::from(lpm_home)
    };
    let digest = hex::encode(Sha256::digest(root.display().to_string().as_bytes()));
    Some(format!("{base}:{}", &digest[..16]))
}

fn stored_signing_secret() -> Result<Vec<u8>, SigningSecretReadError> {
    if let Some(raw) = test_secret_override() {
        return decode_signing_secret(&raw, "test security secret override");
    }

    let use_file = use_file_signing_secret_backend()?;
    let cache_key = signing_secret_cache_key_for_mode(use_file)?;
    if let Some(cache_key) = cache_key.as_deref()
        && let Some(secret) = cached_signing_secret(cache_key)
    {
        return Ok(secret);
    }

    if use_file {
        let path = signing_secret_path()
            .map_err(|e| SigningSecretReadError::Unavailable(e.to_string()))?;
        let secret = read_file_signing_secret(&path)?;
        if let Some(cache_key) = cache_key.as_deref() {
            remember_signing_secret(cache_key, &secret);
        }
        return Ok(secret);
    }

    let secret = stored_keychain_signing_secret()?;
    if !force_file_audit_head_backend()
        && let Ok(root) = lpm_common::LpmRoot::from_env()
    {
        let _ = lpm_common::key_storage::record_sticky_mode(
            &root,
            lpm_common::key_storage::KeyStorageMode::Keyring,
        );
    }
    if let Some(cache_key) = cache_key.as_deref() {
        remember_signing_secret(cache_key, &secret);
    }
    Ok(secret)
}

fn read_signing_secret() -> Result<Vec<u8>, LpmError> {
    stored_signing_secret().map_err(SigningSecretReadError::into_lpm_error)
}

fn get_or_create_signing_secret() -> Result<Vec<u8>, LpmError> {
    match stored_signing_secret() {
        Ok(secret) => Ok(secret),
        Err(SigningSecretReadError::Missing) => create_signing_secret(),
        Err(e) => Err(e.into_lpm_error()),
    }
}

fn create_signing_secret() -> Result<Vec<u8>, LpmError> {
    if use_file_signing_secret_backend().map_err(SigningSecretReadError::into_lpm_error)? {
        let secret_path = signing_secret_path()?;
        if !force_file_audit_head_backend()
            && !secret_path.try_exists()?
            && has_existing_signed_security_state()?
        {
            return Err(security_store_error(
                "refusing to initialize a new file-backed signing secret while existing signed security state exists without a file signing secret; unlock the OS keyring or run `lpm security repair` first",
            ));
        }
        let secret = create_file_signing_secret(&secret_path)?;
        if !force_file_audit_head_backend()
            && let Ok(root) = lpm_common::LpmRoot::from_env()
        {
            lpm_common::key_storage::record_sticky_mode(
                &root,
                lpm_common::key_storage::KeyStorageMode::File,
            )
            .map_err(security_store_error)?;
        }
        if let Ok(Some(cache_key)) = signing_secret_cache_key_for_mode(true) {
            remember_signing_secret(&cache_key, &secret);
        }
        return Ok(secret);
    }

    let account = keyring_account(KEYRING_ACCOUNT)?;
    #[cfg(target_os = "macos")]
    let _lock = lpm_common::platform::macos_keychain_operation_lock();
    let entry = lpm_keyring::entry(KEYRING_SERVICE, &account).map_err(|e| {
        security_store_error(format!(
            "security approval keyring error: {e} (on headless Linux without a desktop keyring, set `lpm config set key-storage file` or `LPM_KEY_STORAGE=file`)"
        ))
    })?;

    let secret = random_signing_secret();
    entry.set_password(&hex::encode(secret)).map_err(|e| {
        security_store_error(format!(
            "security approval keyring write error: {e} (on headless Linux without a desktop keyring, set `lpm config set key-storage file` or `LPM_KEY_STORAGE=file`)"
        ))
    })?;
    if !force_file_audit_head_backend()
        && let Ok(root) = lpm_common::LpmRoot::from_env()
    {
        let _ = lpm_common::key_storage::record_sticky_mode(
            &root,
            lpm_common::key_storage::KeyStorageMode::Keyring,
        );
    }
    let secret = secret.to_vec();
    if let Ok(Some(cache_key)) = signing_secret_cache_key_for_mode(false) {
        remember_signing_secret(&cache_key, &secret);
    }
    Ok(secret)
}

fn sign_payload_value_with_secret(
    payload: &serde_json::Value,
    secret: &[u8],
) -> Result<String, LpmError> {
    let bytes = serde_json::to_vec(payload)?;
    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|e| LpmError::Internal(format!("security approval signer init failed: {e}")))?;
    mac.update(&bytes);
    Ok(hex::encode(mac.finalize().into_bytes()))
}

pub(super) fn sign_payload_value(payload: &serde_json::Value) -> Result<String, LpmError> {
    let secret = get_or_create_signing_secret()?;
    sign_payload_value_with_secret(payload, &secret)
}

pub(super) fn verify_payload_value_with_secret(
    payload: &serde_json::Value,
    signature: &str,
    secret: &[u8],
) -> Result<bool, LpmError> {
    let expected = match hex::decode(signature.trim()) {
        Ok(value) => value,
        Err(_) => return Ok(false),
    };
    let bytes = serde_json::to_vec(payload)?;
    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|e| LpmError::Internal(format!("security approval signer init failed: {e}")))?;
    mac.update(&bytes);
    Ok(mac.verify_slice(&expected).is_ok())
}

pub(super) fn verify_payload_value(
    payload: &serde_json::Value,
    signature: &str,
) -> Result<bool, LpmError> {
    let secret = read_signing_secret()?;
    verify_payload_value_with_secret(payload, signature, &secret)
}

pub(super) fn write_signed_json<T: Serialize + Clone>(
    path: &Path,
    payload: &T,
) -> Result<(), LpmError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let payload_value = serde_json::to_value(payload)?;
    let envelope = SignedEnvelope {
        payload: payload.clone(),
        signature: sign_payload_value(&payload_value)?,
    };
    let body = serde_json::to_string_pretty(&envelope)?;
    lpm_common::write_file_atomic_with_options(
        path,
        body,
        lpm_common::AtomicWriteOptions::new().unix_mode(0o600),
    )?;
    Ok(())
}

fn parse_signed_json_file(path: &Path) -> Result<Option<ParsedSignedJson>, LpmError> {
    let body = match lpm_common::read_text_file_capped(path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
    {
        Ok(body) => body,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => return Ok(None),
        Err(error) => return Err(signed_state_file_error(path, error.to_string())),
    };
    let parsed: serde_json::Value = serde_json::from_str(&body)
        .map_err(|e| signed_state_file_error(path, format!("has invalid JSON: {e}")))?;
    let signature = parsed
        .get("signature")
        .and_then(|value| value.as_str())
        .ok_or_else(|| signed_state_file_error(path, "is missing a signature"))?
        .to_string();
    let payload = parsed
        .get("payload")
        .cloned()
        .ok_or_else(|| signed_state_file_error(path, "is missing a payload"))?;
    Ok(Some(ParsedSignedJson {
        parsed,
        payload,
        signature,
    }))
}

fn read_signed_json_with_secret<T>(path: &Path, secret: &[u8]) -> Result<Option<T>, LpmError>
where
    T: for<'de> Deserialize<'de> + Serialize,
{
    let Some(parsed) = parse_signed_json_file(path)? else {
        return Ok(None);
    };
    if !verify_payload_value_with_secret(&parsed.payload, &parsed.signature, secret)? {
        return Err(signed_state_file_error(
            path,
            "failed signature verification",
        ));
    }
    let envelope: SignedEnvelope<T> = serde_json::from_value(parsed.parsed)
        .map_err(|e| signed_state_file_error(path, format!("has invalid payload: {e}")))?;
    Ok(Some(envelope.payload))
}

pub(super) fn read_signed_json<T>(path: &Path) -> Result<Option<T>, LpmError>
where
    T: for<'de> Deserialize<'de> + Serialize,
{
    let Some(parsed) = parse_signed_json_file(path)? else {
        return Ok(None);
    };
    if !verify_payload_value(&parsed.payload, &parsed.signature)? {
        return Err(signed_state_file_error(
            path,
            "failed signature verification",
        ));
    }
    let envelope: SignedEnvelope<T> = serde_json::from_value(parsed.parsed)
        .map_err(|e| signed_state_file_error(path, format!("has invalid payload: {e}")))?;
    Ok(Some(envelope.payload))
}

fn push_existing_path(paths: &mut Vec<PathBuf>, path: PathBuf) -> Result<(), LpmError> {
    if path.try_exists()? {
        paths.push(path);
    }
    Ok(())
}

fn push_existing_json_files(paths: &mut Vec<PathBuf>, dir: PathBuf) -> Result<(), LpmError> {
    if !dir.try_exists()? {
        return Ok(());
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) == Some("json") {
            paths.push(path);
        }
    }
    Ok(())
}

fn signed_security_state_paths() -> Result<Vec<PathBuf>, LpmError> {
    let mut paths = Vec::with_capacity(8);
    push_existing_path(&mut paths, approved_posture_path()?)?;
    push_existing_path(&mut paths, approved_global_trust_path()?)?;
    push_existing_path(&mut paths, audit_head_path()?)?;
    push_existing_path(&mut paths, firewall_bypass_path()?)?;
    push_existing_json_files(&mut paths, approved_projects_dir()?)?;
    push_existing_json_files(&mut paths, unlocks_dir()?)?;
    paths.sort();
    Ok(paths)
}

fn existing_nonempty_audit_log_path() -> Result<Option<PathBuf>, LpmError> {
    let path = audit_log_path()?;
    if !path.try_exists()? || path.metadata()?.len() == 0 {
        return Ok(None);
    }
    Ok(Some(path))
}

pub fn has_existing_signed_security_state() -> Result<bool, LpmError> {
    Ok(!signed_security_state_paths()?.is_empty() || existing_nonempty_audit_log_path()?.is_some())
}

pub fn has_existing_keyring_signed_security_state() -> Result<bool, LpmError> {
    if !has_existing_signed_security_state()? {
        return Ok(false);
    }
    if !signing_secret_path()?.try_exists()? {
        return Ok(true);
    }
    if !sticky_mode_is_file() && has_keyring_signing_secret() {
        return Ok(true);
    }
    Ok(false)
}

fn dir_has_json_files(dir: &Path) -> Result<bool, LpmError> {
    if !dir.try_exists()? {
        return Ok(false);
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if entry.path().extension().and_then(|ext| ext.to_str()) == Some("json") {
            return Ok(true);
        }
    }
    Ok(false)
}

fn security_dir_has_approval_bearing_state(sec_dir: &Path) -> Result<bool, LpmError> {
    if !sec_dir.try_exists()? {
        return Ok(false);
    }
    for file in [
        "approved-posture.json",
        "approved-global-trust.json",
        "firewall-bypass.json",
    ] {
        if sec_dir.join(file).try_exists()? {
            return Ok(true);
        }
    }
    if dir_has_json_files(&sec_dir.join("projects"))?
        || dir_has_json_files(&sec_dir.join("unlocks"))?
    {
        return Ok(true);
    }
    Ok(false)
}

/// True when this machine has approval-bearing workstation security state
/// (posture, global trust, firewall bypass, project approvals, or unlocks) in
/// either the active `LPM_HOME` or the user's default `~/.lpm/security`.
/// Denied-attempt `audit.jsonl` / `audit-head.json` entries alone do NOT count
/// as workstation initialization so a failed run never poisons a clean runner.
pub fn is_workstation_security_initialized() -> Result<bool, LpmError> {
    let active_sec_dir = security_dir()?;
    if security_dir_has_approval_bearing_state(&active_sec_dir)? {
        return Ok(true);
    }
    if !crate::test_overrides_enabled()
        && let Some(home) = dirs::home_dir()
    {
        let default_sec_dir = home.join(".lpm").join("security");
        if default_sec_dir != active_sec_dir
            && security_dir_has_approval_bearing_state(&default_sec_dir)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn signed_json_unverified_reason(path: &Path, secret: &[u8]) -> Result<Option<String>, LpmError> {
    let body = lpm_common::read_text_file_capped(path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
        .map_err(|error| signed_state_file_error(path, error.to_string()))?;
    let parsed: serde_json::Value = match serde_json::from_str(&body) {
        Ok(parsed) => parsed,
        Err(e) => return Ok(Some(format!("invalid JSON: {e}"))),
    };
    let Some(signature) = parsed.get("signature").and_then(|value| value.as_str()) else {
        return Ok(Some("missing signature".to_string()));
    };
    let Some(payload) = parsed.get("payload").cloned() else {
        return Ok(Some("missing payload".to_string()));
    };
    if verify_payload_value_with_secret(&payload, signature, secret)? {
        Ok(None)
    } else {
        Ok(Some("signature verification failed".to_string()))
    }
}

fn audit_log_unverified_reason(path: &Path, secret: &[u8]) -> Result<Option<String>, LpmError> {
    let body = std::fs::read_to_string(path)?;
    let mut previous = None;
    for (index, line) in body
        .lines()
        .filter(|line| !line.trim().is_empty())
        .enumerate()
    {
        let line_number = index + 1;
        let parsed: serde_json::Value = match serde_json::from_str(line) {
            Ok(parsed) => parsed,
            Err(e) => return Ok(Some(format!("line {line_number} has invalid JSON: {e}"))),
        };

        if parsed.get("entry_hash").is_some() || parsed.get("previous_entry_hash").is_some() {
            let envelope: SignedAuditEnvelope = match serde_json::from_value(parsed) {
                Ok(envelope) => envelope,
                Err(e) => {
                    return Ok(Some(format!(
                        "line {line_number} has invalid audit entry: {e}"
                    )));
                }
            };
            if envelope.previous_entry_hash != previous {
                return Ok(Some(format!(
                    "line {line_number} breaks the audit hash chain"
                )));
            }
            let payload_value =
                audit_signature_payload(&envelope.payload, &envelope.previous_entry_hash);
            if hash_json_value(&payload_value)? != envelope.entry_hash {
                return Ok(Some(format!(
                    "line {line_number} hash does not match its payload"
                )));
            }
            if !verify_payload_value_with_secret(&payload_value, &envelope.signature, secret)? {
                return Ok(Some(format!(
                    "line {line_number} failed signature verification"
                )));
            }
            previous = Some(envelope.entry_hash);
        } else {
            let Some(signature) = parsed.get("signature").and_then(|value| value.as_str()) else {
                return Ok(Some(format!("line {line_number} is missing a signature")));
            };
            let Some(payload) = parsed.get("payload").cloned() else {
                return Ok(Some(format!("line {line_number} is missing a payload")));
            };
            if !verify_payload_value_with_secret(&payload, signature, secret)? {
                return Ok(Some(format!(
                    "line {line_number} failed signature verification"
                )));
            }
            let _: SignedEnvelope<AuditEvent> = match serde_json::from_value(parsed.clone()) {
                Ok(envelope) => envelope,
                Err(e) => {
                    return Ok(Some(format!(
                        "line {line_number} has invalid legacy audit entry: {e}"
                    )));
                }
            };
            previous = Some(hash_json_value(&parsed)?);
        }
    }
    Ok(None)
}

fn quarantine_path_for(path: &Path) -> Result<PathBuf, LpmError> {
    let parent = path.parent().ok_or_else(|| {
        security_store_error(format!(
            "signed security state file {} has no parent directory",
            path.display()
        ))
    })?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            security_store_error(format!(
                "signed security state file {} has a non-UTF-8 file name",
                path.display()
            ))
        })?;
    let stamp = Timestamp::now()
        .to_rfc3339_milliseconds()
        .replace(['-', ':'], "");
    for index in 0..1000 {
        let suffix = if index == 0 {
            format!(".unverified-{stamp}")
        } else {
            format!(".unverified-{stamp}-{index}")
        };
        let candidate = parent.join(format!("{file_name}{suffix}"));
        if !candidate.try_exists()? {
            return Ok(candidate);
        }
    }
    Err(security_store_error(format!(
        "could not find an unused quarantine name for {}",
        path.display()
    )))
}

fn quarantine_security_state_file(
    path: &Path,
    reason: impl Into<String>,
) -> Result<QuarantinedSecurityState, LpmError> {
    let reason = reason.into();
    let quarantine_path = quarantine_path_for(path)?;
    std::fs::rename(path, &quarantine_path)?;
    Ok(QuarantinedSecurityState {
        original_path: path.display().to_string(),
        quarantine_path: quarantine_path.display().to_string(),
        reason,
    })
}

pub fn repair_security_state() -> Result<SecurityRepairReport, LpmError> {
    let _unlocks = lpm_common::acquire_exclusive_lock(super::paths::unlocks_lock_path()?)?;
    let _bypass = lpm_common::acquire_exclusive_lock(super::paths::firewall_bypass_lock_path()?)?;
    lpm_common::with_exclusive_lock(audit_lock_path()?, repair_security_state_locked)
}

fn explicit_file_mode_allowed_for_repair() -> bool {
    !force_file_audit_head_backend()
        && lpm_common::key_storage::use_file_key_storage_checked().unwrap_or(false)
}

#[derive(Debug, PartialEq, Eq)]
struct ResolvedRepairSecret {
    secret: Vec<u8>,
    record_file_sticky_mode: bool,
}

fn resolve_repair_secret_with(
    stored: Result<Vec<u8>, SigningSecretReadError>,
    force_file_backend: bool,
    file_secret_exists: bool,
    explicit_file_mode_allowed: bool,
    file_secret_fallback: impl FnOnce() -> Result<Vec<u8>, SigningSecretReadError>,
    keychain_fallback: impl FnOnce() -> Result<Vec<u8>, SigningSecretReadError>,
) -> Result<ResolvedRepairSecret, SigningSecretReadError> {
    match stored {
        Ok(secret) => Ok(ResolvedRepairSecret {
            secret,
            record_file_sticky_mode: false,
        }),
        Err(SigningSecretReadError::Unavailable(_))
            if !force_file_backend && file_secret_exists && explicit_file_mode_allowed =>
        {
            file_secret_fallback().map(|secret| ResolvedRepairSecret {
                secret,
                record_file_sticky_mode: true,
            })
        }
        Err(SigningSecretReadError::Unavailable(_))
            if !force_file_backend && !file_secret_exists =>
        {
            match keychain_fallback() {
                Ok(secret) => Ok(ResolvedRepairSecret {
                    secret,
                    record_file_sticky_mode: false,
                }),
                Err(SigningSecretReadError::Unavailable(_)) if explicit_file_mode_allowed => {
                    Err(SigningSecretReadError::Missing)
                }
                Err(err) => Err(err),
            }
        }
        Err(err) => Err(err),
    }
}

fn repair_security_state_locked() -> Result<SecurityRepairReport, LpmError> {
    let security_dir = security_dir()?;
    let paths = signed_security_state_paths()?;
    let audit_log_path = existing_nonempty_audit_log_path()?;
    let mut quarantined = Vec::new();
    if paths.is_empty() && audit_log_path.is_none() {
        return Ok(SecurityRepairReport {
            security_dir: security_dir.display().to_string(),
            quarantined,
        });
    }

    let bypass_path = firewall_bypass_path()?;
    let secret_path = signing_secret_path()?;
    let repair_secret = resolve_repair_secret_with(
        stored_signing_secret(),
        force_file_audit_head_backend(),
        secret_path.try_exists()?,
        explicit_file_mode_allowed_for_repair(),
        || read_file_signing_secret(&secret_path),
        stored_keychain_signing_secret,
    );
    match repair_secret {
        Ok(ResolvedRepairSecret {
            secret,
            record_file_sticky_mode,
        }) => {
            for path in paths {
                let reason = match signed_json_unverified_reason(&path, &secret)? {
                    Some(reason) => Some(reason),
                    None if path == bypass_path => {
                        read_signed_json_with_secret::<serde_json::Value>(&path, &secret)?.and_then(
                            super::firewall_bypass::firewall_bypass_store_quarantine_reason,
                        )
                    }
                    None => None,
                };
                if let Some(reason) = reason {
                    quarantined.push(quarantine_security_state_file(&path, reason)?);
                }
            }
            let mut audit_reason = audit_log_path
                .as_deref()
                .map(|path| audit_log_unverified_reason(path, &secret))
                .transpose()?
                .flatten();
            let head_path = audit_head_path()?;
            let log_path = super::paths::audit_log_path()?;
            if audit_reason.is_none()
                && let Some(head) = read_signed_json_with_secret::<AuditHead>(&head_path, &secret)?
            {
                let (tail, count) = read_audit_log_tail_with_secret(&log_path, &secret)?;
                if head.last_entry_hash != tail.as_deref().unwrap_or_default()
                    || head.entry_count != count
                {
                    audit_reason =
                        Some("audit log does not match the signed audit head".to_string());
                }
            }
            if let Some(reason) = audit_reason {
                for path in [&log_path, &head_path] {
                    if path.try_exists()? {
                        quarantined.push(quarantine_security_state_file(path, &reason)?);
                    }
                }
            }
            if record_file_sticky_mode && let Ok(root) = lpm_common::LpmRoot::from_env() {
                lpm_common::key_storage::record_sticky_mode(
                    &root,
                    lpm_common::key_storage::KeyStorageMode::File,
                )
                .map_err(security_store_error)?;
            }
        }
        Err(SigningSecretReadError::Missing) => {
            for path in paths {
                quarantined.push(quarantine_security_state_file(
                    &path,
                    "signing secret missing",
                )?);
            }
            if let Some(path) = audit_log_path {
                quarantined.push(quarantine_security_state_file(
                    &path,
                    "signing secret missing",
                )?);
            }
        }
        Err(e) => return Err(e.into_lpm_error()),
    }

    Ok(SecurityRepairReport {
        security_dir: security_dir.display().to_string(),
        quarantined,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_earlier_account_digests_lpm_home_as_spelled() {
        let digest = |root: &str| {
            let digest = hex::encode(Sha256::digest(root.as_bytes()));
            format!("signing-secret-v1:{}", &digest[..16])
        };
        // Earlier versions digested `home.join(".lpm")` as Windows spells it.
        let (home, home_lpm) = if cfg!(windows) {
            (Path::new(r"C:\Users\u"), r"C:\Users\u\.lpm")
        } else {
            (Path::new("/home/u"), "/home/u/.lpm")
        };

        assert_eq!(
            earlier_keyring_account("signing-secret-v1", None, Some(home)),
            None
        );
        assert_eq!(
            earlier_keyring_account(
                "signing-secret-v1",
                Some(std::ffi::OsStr::new("/opt/lpm/")),
                Some(home)
            ),
            Some(digest("/opt/lpm/"))
        );
        assert_eq!(
            earlier_keyring_account(
                "signing-secret-v1",
                Some(std::ffi::OsStr::new("")),
                Some(home)
            ),
            Some(digest(home_lpm))
        );
    }

    #[test]
    fn keyring_signing_secret_check_includes_earlier_keyring_account() {
        let mut checked = Vec::new();
        let found = has_keyring_signing_secret_with("current-acct", Some("earlier-acct"), |acct| {
            checked.push(acct.to_owned());
            if acct == "earlier-acct" {
                Ok(vec![0xAB; SIGNING_SECRET_BYTES])
            } else {
                Err(SigningSecretReadError::Missing)
            }
        });
        assert!(found);
        assert_eq!(checked, vec!["current-acct", "earlier-acct"]);
    }

    #[test]
    fn repair_secret_resolution_treats_unavailable_keyring_as_missing_in_explicit_file_mode_only() {
        let err = resolve_repair_secret_with(
            Err(SigningSecretReadError::Unavailable(
                "missing file secret".to_string(),
            )),
            false,
            false,
            true,
            || panic!("file secret fallback must not run when file secret does not exist"),
            || {
                Err(SigningSecretReadError::Unavailable(
                    "D-Bus unavailable".to_string(),
                ))
            },
        )
        .unwrap_err();
        assert!(matches!(err, SigningSecretReadError::Missing));

        let locked = resolve_repair_secret_with(
            Err(SigningSecretReadError::Unavailable(
                "anti-downgrade".to_string(),
            )),
            false,
            false,
            false,
            || panic!("file secret fallback must not run when file secret does not exist"),
            || {
                Err(SigningSecretReadError::Unavailable(
                    "keyring locked".to_string(),
                ))
            },
        )
        .unwrap_err();
        assert!(matches!(locked, SigningSecretReadError::Unavailable(_)));

        let recovered = resolve_repair_secret_with(
            Err(SigningSecretReadError::Unavailable(
                "anti-downgrade".to_string(),
            )),
            false,
            false,
            false,
            || panic!("file secret fallback must not run when file secret does not exist"),
            || Ok(vec![0x42; SIGNING_SECRET_BYTES]),
        )
        .unwrap();
        assert_eq!(
            recovered,
            ResolvedRepairSecret {
                secret: vec![0x42; SIGNING_SECRET_BYTES],
                record_file_sticky_mode: false,
            }
        );
    }

    #[test]
    fn repair_secret_resolution_uses_existing_file_secret_for_dual_secret_repair_in_permitted_file_mode()
     {
        let resolved = resolve_repair_secret_with(
            Err(SigningSecretReadError::Unavailable(
                "both file and keyring signing secrets exist".to_string(),
            )),
            false,
            true,
            true,
            || Ok(vec![0x77; SIGNING_SECRET_BYTES]),
            || panic!("keychain fallback must not run when existing file secret is selected"),
        )
        .unwrap();
        assert_eq!(
            resolved,
            ResolvedRepairSecret {
                secret: vec![0x77; SIGNING_SECRET_BYTES],
                record_file_sticky_mode: true,
            }
        );

        let refused = resolve_repair_secret_with(
            Err(SigningSecretReadError::Unavailable(
                "file mode forbidden by policy".to_string(),
            )),
            false,
            true,
            false,
            || panic!("file secret fallback must not run when explicit file mode is not allowed"),
            || panic!("keychain fallback must not run when file secret exists"),
        )
        .unwrap_err();
        assert!(matches!(refused, SigningSecretReadError::Unavailable(_)));
    }

    #[test]
    fn read_audit_log_tail_with_secret_verifies_chain_without_reloading_backend_secret() {
        let temp = tempfile::tempdir().unwrap();
        let log_path = temp.path().join("audit.jsonl");
        let secret = vec![0x6Bu8; SIGNING_SECRET_BYTES];

        let event1 = AuditEvent {
            schema_version: AUDIT_EVENT_SCHEMA_VERSION,
            occurred_at: Timestamp::now(),
            event: "posture.approved".to_string(),
            allowed: true,
            scopes: vec!["script-policy".to_string()],
            project_root: None,
            packages: Vec::new(),
            source: None,
            unlock_id: None,
            detail: None,
        };
        let payload1 = audit_signature_payload(&event1, &None);
        let hash1 = hash_json_value(&payload1).unwrap();
        let env1 = SignedAuditEnvelope {
            payload: event1,
            previous_entry_hash: None,
            entry_hash: hash1.clone(),
            signature: sign_payload_value_with_secret(&payload1, &secret).unwrap(),
        };

        let event2 = AuditEvent {
            schema_version: AUDIT_EVENT_SCHEMA_VERSION,
            occurred_at: Timestamp::now(),
            event: "unlock.granted".to_string(),
            allowed: true,
            scopes: vec!["sandbox".to_string()],
            project_root: None,
            packages: Vec::new(),
            source: None,
            unlock_id: Some("u1".to_string()),
            detail: None,
        };
        let payload2 = audit_signature_payload(&event2, &Some(hash1.clone()));
        let hash2 = hash_json_value(&payload2).unwrap();
        let env2 = SignedAuditEnvelope {
            payload: event2,
            previous_entry_hash: Some(hash1),
            entry_hash: hash2.clone(),
            signature: sign_payload_value_with_secret(&payload2, &secret).unwrap(),
        };

        std::fs::write(
            &log_path,
            format!(
                "{}\n{}\n",
                serde_json::to_string(&env1).unwrap(),
                serde_json::to_string(&env2).unwrap(),
            ),
        )
        .unwrap();

        let (tail, count) = read_audit_log_tail_with_secret(&log_path, &secret).unwrap();
        assert_eq!(tail.as_deref(), Some(hash2.as_str()));
        assert_eq!(count, 2);

        let wrong_secret = vec![0x22u8; SIGNING_SECRET_BYTES];
        assert!(read_audit_log_tail_with_secret(&log_path, &wrong_secret).is_err());
    }

    #[test]
    fn read_signed_json_with_secret_verifies_without_reloading_backend_secret() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("audit-head.json");
        let secret = vec![0x5Au8; SIGNING_SECRET_BYTES];
        let payload = AuditHead {
            schema_version: 1,
            entry_count: 3,
            last_entry_hash: "abc123".to_string(),
            updated_at: Timestamp::now(),
        };
        let payload_value = serde_json::to_value(&payload).unwrap();
        let envelope = SignedEnvelope {
            payload,
            signature: sign_payload_value_with_secret(&payload_value, &secret).unwrap(),
        };
        std::fs::write(&path, serde_json::to_string_pretty(&envelope).unwrap()).unwrap();

        let decoded: AuditHead = read_signed_json_with_secret(&path, &secret)
            .unwrap()
            .unwrap();
        assert_eq!(decoded.entry_count, 3);
        assert_eq!(decoded.last_entry_hash, "abc123");

        let wrong_secret = vec![0x11u8; SIGNING_SECRET_BYTES];
        assert!(read_signed_json_with_secret::<AuditHead>(&path, &wrong_secret).is_err());
    }
}
