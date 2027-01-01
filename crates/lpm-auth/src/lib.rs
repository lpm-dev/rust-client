//! Authentication and secure token storage for the LPM Rust client.
//!
//! This crate was extracted from `crates/lpm-cli/src/auth.rs` so that
//! `lpm-registry` can share session/refresh state with `lpm-cli` without
//! a layering violation. Also hosts `SessionManager` — the lazy
//! session/refresh orchestrator.
//!
//! # Token taxonomy
//!
//! - **lpm.dev session tokens** (`get_token`, `set_token`, refresh +
//!   expiry helpers): short-lived access token + rotating refresh token.
//!   Eligible for silent refresh through `SessionManager`.
//! - **Third-party registry tokens** (npm, GitHub, GitLab, custom):
//!   stored via the same keychain + encrypted-file primitives but never
//!   refreshed. They piggyback on the storage layer; `SessionManager`
//!   does not manage them.
//!
//! # Three-tier resolution (matching the JS CLI)
//!
//! 1. `LPM_TOKEN` (or per-registry env var) — CI/CD, testing
//! 2. OS keychain via `lpm-keyring` (macOS Keychain, Windows Credential
//!    Manager, Linux Secret Service cached in keyutils)
//! 3. Encrypted file fallback at `~/.lpm/.credentials`
//!    (AES-256-GCM with a versioned random data key)
//!
//! Tokens are scoped per registry URL to prevent dev/live collisions.

use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{Aead, Nonce},
};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use rand::Rng;
use secrecy::{ExposeSecret, SecretString};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use credential_authority::{CredentialAuthority, CredentialBackend, CredentialKind};

#[cfg(target_os = "macos")]
use security_framework::base::Error as MacosSecurityError;
#[cfg(target_os = "macos")]
mod macos_keychain;

mod credential_authority;
#[cfg(any(target_os = "macos", test))]
mod keychain_migration;
mod legacy_key;
mod refresh_exchanges;
mod session;
pub use refresh_exchanges::{
    ExchangeInFlight, REFRESH_EXCHANGE_TIMEOUT, REFRESH_EXIT_WAIT, RefreshExchanges,
    RefreshesAtExit, SESSION_REFRESHES, VERCEL_LOGIN_REFRESHES, finish_refreshes_before_exit,
};
pub use session::{
    AuthRequirement, AuthStorageAccessKind, RefreshClientSource, RefreshPolicy, SessionManager,
    TokenSource, compute_device_fingerprint,
};

/// Keychain service name (matches JS CLI).
const KEYCHAIN_SERVICE: &str = "lpm-cli";

/// Keychain account prefix (matches JS CLI scoped format).
const KEYCHAIN_ACCOUNT_PREFIX: &str = "auth-token";

const DISABLE_HOST_CLI_AUTH_ENV: &str = "LPM_DISABLE_HOST_CLI_AUTH";

#[cfg(any(target_os = "macos", test))]
const ERR_SEC_INTERACTION_NOT_ALLOWED: i32 = -25308;

#[derive(Debug)]
enum KeychainCredentialProbe {
    Found(String),
    NotFound,
    #[cfg(any(target_os = "macos", test))]
    InteractionRequired,
    /// The platform refused the read; carries its status for diagnostics.
    Failed(String),
}

enum KeychainCredentialResolution {
    Found(String),
    NotFound,
    #[cfg(any(target_os = "macos", test))]
    Locked,
    Unavailable(String),
}

/// Why a stored LPM credential could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CredentialReadError {
    /// macOS refused the shared Keychain item because the login session is
    /// locked. The item is readable again once the user unlocks the Mac.
    #[cfg(any(target_os = "macos", test))]
    KeychainLocked,
    Unavailable(String),
}

impl CredentialReadError {
    pub(crate) fn into_lpm_error(self, context: &str) -> lpm_common::LpmError {
        let message = format!("{context}: {self}");
        match self {
            #[cfg(any(target_os = "macos", test))]
            Self::KeychainLocked => lpm_common::LpmError::CredentialStorageLocked(message),
            Self::Unavailable(_) => lpm_common::LpmError::CredentialStorage(message),
        }
    }
}

impl std::fmt::Display for CredentialReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            #[cfg(any(target_os = "macos", test))]
            Self::KeychainLocked => write!(
                f,
                "the macOS Data Protection Keychain refused access because this Mac's graphical login session is locked \
                 (OSStatus {ERR_SEC_INTERACTION_NOT_ALLOWED}, errSecInteractionNotAllowed); \
                 unlock the macOS session and retry (`security unlock-keychain` does not unlock the Data Protection Keychain), or pass `LPM_TOKEN`"
            ),
            Self::Unavailable(detail) => f.write_str(detail),
        }
    }
}

impl From<String> for CredentialReadError {
    fn from(detail: String) -> Self {
        Self::Unavailable(detail)
    }
}

impl From<&str> for CredentialReadError {
    fn from(detail: &str) -> Self {
        Self::Unavailable(detail.to_owned())
    }
}

impl From<CredentialReadError> for String {
    fn from(error: CredentialReadError) -> Self {
        error.to_string()
    }
}

#[cfg(target_os = "macos")]
enum MacosKeychainLookup {
    Found(String),
    NotFound,
    InteractionRequired,
    Failed(MacosSecurityError),
}

#[cfg(test)]
const KEYCHAIN_SERVICE_TEST_ENV: &str = "LPM_AUTH_TEST_KEYCHAIN_SERVICE";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthStorageBackend {
    Keychain,
    EncryptedFileFallback,
}

impl AuthStorageBackend {
    pub fn as_json_value(self) -> &'static str {
        match self {
            AuthStorageBackend::Keychain => "keychain",
            AuthStorageBackend::EncryptedFileFallback => "encrypted_file_fallback",
        }
    }

    pub fn human_label(self) -> &'static str {
        match self {
            AuthStorageBackend::Keychain => "keychain",
            AuthStorageBackend::EncryptedFileFallback => "encrypted file fallback",
        }
    }

    fn registry_status_label(self) -> &'static str {
        match self {
            AuthStorageBackend::Keychain => "configured (keychain)",
            AuthStorageBackend::EncryptedFileFallback => "configured (encrypted file fallback)",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthStorageStatus {
    pub backend: Option<AuthStorageBackend>,
    pub degraded: bool,
}

impl AuthStorageStatus {
    pub fn none() -> Self {
        Self {
            backend: None,
            degraded: false,
        }
    }

    pub fn from_backend(backend: AuthStorageBackend) -> Self {
        let explicit_file = lpm_common::key_storage::explicit_file_mode_configured();
        Self {
            backend: Some(backend),
            degraded: matches!(backend, AuthStorageBackend::EncryptedFileFallback)
                && !explicit_file,
        }
    }

    pub fn from_backends(
        access: Option<AuthStorageBackend>,
        refresh: Option<AuthStorageBackend>,
    ) -> Self {
        if access == Some(AuthStorageBackend::EncryptedFileFallback)
            || refresh == Some(AuthStorageBackend::EncryptedFileFallback)
        {
            return Self::from_backend(AuthStorageBackend::EncryptedFileFallback);
        }

        if access == Some(AuthStorageBackend::Keychain)
            || refresh == Some(AuthStorageBackend::Keychain)
        {
            return Self::from_backend(AuthStorageBackend::Keychain);
        }

        Self::none()
    }

    pub fn backend_json_value(self) -> Option<&'static str> {
        self.backend.map(AuthStorageBackend::as_json_value)
    }

    pub fn human_label(self) -> Option<&'static str> {
        self.backend.map(AuthStorageBackend::human_label)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryAuthStatus {
    pub name: String,
    pub status: String,
    pub storage: AuthStorageStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StoredToken {
    token: String,
    backend: AuthStorageBackend,
}

#[derive(Debug)]
enum EncryptedFileCredentialProbe {
    Found(String),
    NotFound,
    Unavailable(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StoredCredentialPresence {
    Present,
    Absent,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThirdPartyCredentialSource {
    GithubEnvironment,
    GitlabEnvironment,
    GitlabCiJob,
    GithubCli,
    GitlabCli,
    SocketEnvironment,
    SocketLegacyEnvironment,
    Stored(AuthStorageBackend),
}

impl ThirdPartyCredentialSource {
    pub fn as_json_value(self) -> &'static str {
        match self {
            Self::GithubEnvironment => "env:GITHUB_TOKEN",
            Self::GitlabEnvironment => "env:GITLAB_TOKEN",
            Self::GitlabCiJob => "env:CI_JOB_TOKEN",
            Self::GithubCli => "gh",
            Self::GitlabCli => "glab",
            Self::SocketEnvironment => "env:SOCKET_CLI_API_TOKEN",
            Self::SocketLegacyEnvironment => "env:SOCKET_SECURITY_API_TOKEN",
            Self::Stored(_) => "stored",
        }
    }

    pub fn is_stored(self) -> bool {
        matches!(self, Self::Stored(_))
    }

    pub fn storage_status(self) -> AuthStorageStatus {
        match self {
            Self::Stored(backend) => AuthStorageStatus::from_backend(backend),
            _ => AuthStorageStatus::none(),
        }
    }

    /// How `whoami` describes where the credential comes from.
    pub fn registry_status(self) -> &'static str {
        match self {
            Self::GithubEnvironment => "configured (env: GITHUB_TOKEN)",
            Self::GitlabEnvironment => "configured (env: GITLAB_TOKEN)",
            Self::GitlabCiJob => "configured (env: CI_JOB_TOKEN)",
            Self::GithubCli => "available (gh auth)",
            Self::GitlabCli => "available (glab auth)",
            Self::SocketEnvironment => "configured (env: SOCKET_CLI_API_TOKEN)",
            Self::SocketLegacyEnvironment => "configured (env: SOCKET_SECURITY_API_TOKEN)",
            Self::Stored(backend) => backend.registry_status_label(),
        }
    }
}

pub struct ResolvedThirdPartyCredential {
    token: SecretString,
    source: ThirdPartyCredentialSource,
}

impl ResolvedThirdPartyCredential {
    fn new(token: String, source: ThirdPartyCredentialSource) -> Self {
        Self {
            token: SecretString::from(token),
            source,
        }
    }

    pub fn source(&self) -> ThirdPartyCredentialSource {
        self.source
    }

    pub fn with_exposed_token<T>(&self, operation: impl FnOnce(&str) -> T) -> T {
        operation(self.token.expose_secret())
    }
}

fn force_file_auth() -> bool {
    if !cfg!(debug_assertions) && !acceptance_file_storage_enabled() {
        return false;
    }
    lpm_common::acceptance::env_flag_enabled("LPM_FORCE_FILE_AUTH")
}

fn use_file_auth_backend() -> Result<bool, String> {
    if force_file_auth() {
        return Ok(true);
    }
    if lpm_common::key_storage::use_file_key_storage_checked()? {
        if credential_authority::has_active_keychain_credentials()? {
            return Err(
                "refusing to switch to `key-storage = \"file\"` while OS keychain credentials are still active; run `lpm logout` first or keep `key-storage = \"keyring\"`"
                    .to_owned(),
            );
        }
        return Ok(true);
    }
    Ok(false)
}

pub fn has_active_keychain_credentials() -> Result<bool, String> {
    credential_authority::has_active_keychain_credentials()
}

#[cfg(feature = "acceptance-test-hooks")]
fn acceptance_file_storage_enabled() -> bool {
    lpm_common::acceptance::acceptance_storage_isolated()
}

#[cfg(not(feature = "acceptance-test-hooks"))]
const fn acceptance_file_storage_enabled() -> bool {
    false
}

/// Get the token for a given registry URL.
///
/// Priority: env var → keychain → encrypted file
pub fn get_token(registry_url: &str) -> Option<String> {
    // 1. Environment variable (highest priority)
    if let Ok(token) = std::env::var("LPM_TOKEN")
        && !token.is_empty()
    {
        return Some(token);
    }

    get_stored_access_token(registry_url)
    // Expiry-based warnings are emitted at command level via
    // check_token_expiry_warnings().
}

fn get_stored_access_token(registry_url: &str) -> Option<String> {
    get_stored_access_token_with_backend(registry_url).map(|stored| stored.token)
}

pub(crate) fn get_stored_access_token_with_interaction_notice(
    registry_url: &str,
    notice: impl FnOnce(),
) -> Result<Option<String>, CredentialReadError> {
    get_stored_credential_with_backend_result(registry_url, CredentialKind::Access, notice)
        .map(|stored| stored.map(|credential| credential.token))
}

/// Check whether a non-empty access token is stored for the given registry.
///
/// Unlike [`get_token`], this ignores `LPM_TOKEN` and reports only local
/// secure-storage state.
pub fn has_stored_access_token(registry_url: &str) -> bool {
    match has_stored_access_token_checked(registry_url) {
        Ok(present) => present,
        Err(error) => {
            tracing::warn!("stored access credential presence unavailable: {error}");
            false
        }
    }
}

/// Check for a stored access token without hiding secure-storage failures.
pub fn has_stored_access_token_checked(registry_url: &str) -> Result<bool, String> {
    get_stored_credential_with_backend_result(registry_url, CredentialKind::Access, || {})
        .map(|credential| credential.is_some())
        .map_err(String::from)
}

/// Store a token for a given registry URL.
///
/// Tries keychain first, falls back to encrypted file.
pub fn set_token(registry_url: &str, token: &str) -> Result<(), String> {
    set_token_with_backend(registry_url, token).map(|_| ())
}

/// Store a token and report the backend that accepted it.
pub fn set_token_with_backend(
    registry_url: &str,
    token: &str,
) -> Result<AuthStorageBackend, String> {
    set_credential_with_backend(registry_url, CredentialKind::Access, token, || {
        set_token_in_keychain(registry_url, token)
    })
}

fn set_credential_with_backend(
    registry: &str,
    kind: CredentialKind,
    token: &str,
    keychain_write: impl FnOnce() -> Result<(), String>,
) -> Result<AuthStorageBackend, String> {
    with_credential_store_lock(|| {
        set_credential_with_keychain_writer_unlocked(registry, kind, token, keychain_write)
    })
}

fn set_credential_with_keychain_writer_unlocked(
    registry: &str,
    kind: CredentialKind,
    token: &str,
    keychain_write: impl FnOnce() -> Result<(), String>,
) -> Result<AuthStorageBackend, String> {
    let explicit_file_mode = if force_file_auth() {
        false
    } else {
        use_file_auth_backend()?
    };
    let file_key = kind.file_key(registry);
    let previous = credential_authority::read(registry, kind);

    if explicit_file_mode {
        let failed = |file_error: String| {
            if let Ok(previous) = previous {
                let restored = match previous {
                    Some(authority) => credential_authority::set(registry, kind, authority),
                    None => credential_authority::clear(registry, kind),
                };
                if let Err(error) = restored {
                    tracing::debug!("could not restore the credential's earlier record: {error}");
                }
            }
            format!("encrypted file credential write failed: {file_error}")
        };
        if let Err(file_error) = prepare_lpm_home_for_secrets(&lpm_dir()?) {
            return Err(failed(file_error));
        }
        if let Ok(root) = lpm_common::LpmRoot::from_env()
            && let Err(err) = lpm_common::key_storage::record_sticky_mode(
                &root,
                lpm_common::key_storage::KeyStorageMode::File,
            )
        {
            return Err(failed(err));
        }
        if let Err(error) = credential_authority::set(
            registry,
            kind,
            CredentialAuthority::active(CredentialBackend::EncryptedFileFallback, token),
        ) {
            return Err(failed(format!(
                "failed to record encrypted-file authority: {error}"
            )));
        }
        if let Err(file_error) = set_token_in_file(&file_key, token) {
            if matches!(
                probe_token_from_file(&file_key),
                EncryptedFileCredentialProbe::Found(stored) if stored == token
            ) {
                return Err(format!(
                    "encrypted credential file holds the credential, but may not have been saved durably: {file_error}"
                ));
            }
            return Err(failed(file_error));
        }
        return Ok(AuthStorageBackend::EncryptedFileFallback);
    }

    // Readers hold the same lock and require this digest to match, so a crash
    // before the backend write hides the predecessor instead of reviving it.
    credential_authority::set(
        registry,
        kind,
        CredentialAuthority::keychain_cleanup_pending(token),
    )
    .map_err(|error| format!("failed to record intended keychain authority: {error}"))?;

    match keychain_write() {
        Ok(()) => {
            clear_token_from_file(&file_key).map_err(|error| {
                format!(
                    "keychain credential stored but stale encrypted fallback could not be removed: {error}"
                )
            })?;
            credential_authority::set(
                registry,
                kind,
                CredentialAuthority::committed_keychain(token),
            )
            .map_err(|error| {
                format!(
                    "keychain credential stored but cleanup completion could not be recorded: {error}"
                )
            })?;
            if !force_file_auth()
                && let Ok(root) = lpm_common::LpmRoot::from_env()
                && let Err(error) = lpm_common::key_storage::record_sticky_mode(
                    &root,
                    lpm_common::key_storage::KeyStorageMode::Keyring,
                )
            {
                tracing::debug!("could not record keyring sticky marker: {error}");
            }
            Ok(AuthStorageBackend::Keychain)
        }
        Err(keychain_error) => {
            tracing::warn!("system keychain unavailable — using encrypted file storage");
            // A fallback that fails before the credential file is replaced
            // stores nothing, as the keychain didn't either, so the
            // predecessor's record stands again, rather than one that hides
            // it.
            let failed = |file_error: String| {
                if let Ok(previous) = previous {
                    let restored = match previous {
                        Some(authority) => credential_authority::set(registry, kind, authority),
                        None => credential_authority::clear(registry, kind),
                    };
                    if let Err(error) = restored {
                        tracing::debug!(
                            "could not restore the credential's earlier record: {error}"
                        );
                    }
                }
                format!(
                    "keychain write failed ({keychain_error}); encrypted fallback failed: {file_error}"
                )
            };
            // Refused before the fallback is recorded at all.
            if let Err(file_error) = prepare_lpm_home_for_secrets(&lpm_dir()?) {
                return Err(failed(file_error));
            }
            let recorded = credential_authority::set(
                registry,
                kind,
                CredentialAuthority::active(CredentialBackend::EncryptedFileFallback, token),
            );
            #[cfg(test)]
            let recorded = recorded.and_then(|()| {
                inject_fallback_failure(InjectedFallbackFailure::RecordingTheFallback)
            });
            if let Err(error) = recorded {
                return Err(failed(format!(
                    "failed to record intended fallback authority: {error}"
                )));
            }
            let written = set_token_in_file(&file_key, token);
            #[cfg(test)]
            let written = written
                .and_then(|()| inject_fallback_failure(InjectedFallbackFailure::AfterTheFileWrite));
            if let Err(file_error) = written {
                // The file is replaced before its directory is synced, so a
                // write can fail with the new token already in place, which
                // the fallback's record then rightly names.
                if matches!(
                    probe_token_from_file(&file_key),
                    EncryptedFileCredentialProbe::Found(stored) if stored == token
                ) {
                    return Err(format!(
                        "keychain write failed ({keychain_error}); the encrypted fallback holds the credential, but may not have been saved durably: {file_error}"
                    ));
                }
                return Err(failed(file_error));
            }
            Ok(AuthStorageBackend::EncryptedFileFallback)
        }
    }
}

fn clear_stored_credential(
    registry: &str,
    kind: CredentialKind,
    keychain_clear: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    with_credential_store_lock(|| {
        clear_stored_credential_under_store_lock(registry, kind, keychain_clear)
    })
}

fn clear_stored_credential_under_store_lock(
    registry: &str,
    kind: CredentialKind,
    keychain_clear: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    struct ClearLegacyCacheOnDrop;
    impl Drop for ClearLegacyCacheOnDrop {
        fn drop(&mut self) {
            legacy_key::clear_process_cache();
        }
    }
    let _clear_guard = ClearLegacyCacheOnDrop;
    let cleared = clear_credential_spelling_under_store_lock(registry, kind, keychain_clear);
    combine_credential_results([cleared, retire_slashed_login_under_store_lock(registry)])
}

thread_local! {
    /// Set while clearing a credential whose authority record belonged to an OS
    /// keychain backend, so `clear_password_from_keychain_account` still
    /// propagates keyring deletion errors after the authority is marked Revoked.
    static CLEARING_KEYCHAIN_AUTHORITY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn clearing_active_keychain_authority() -> bool {
    CLEARING_KEYCHAIN_AUTHORITY.with(std::cell::Cell::get)
}

fn with_keychain_authority_clear_requirement<T>(required: bool, action: impl FnOnce() -> T) -> T {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            CLEARING_KEYCHAIN_AUTHORITY.with(|flag| flag.set(self.0));
        }
    }
    let _restore = Restore(CLEARING_KEYCHAIN_AUTHORITY.with(|flag| flag.replace(required)));
    action()
}

/// Clears the `kind` credential stored under exactly this spelling of the
/// registry, leaving a login under its trailing-slash spelling alone.
fn clear_credential_spelling_under_store_lock(
    registry: &str,
    kind: CredentialKind,
    keychain_clear: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let file_key = kind.file_key(registry);
    let was_keychain_authority = matches!(
        credential_authority::read(registry, kind)?,
        Some(
            CredentialAuthority::Revoked
                | CredentialAuthority::Active {
                    backend: CredentialBackend::Keychain | CredentialBackend::SharedKeychain,
                    ..
                }
        )
    );
    // A failed delete must leave surviving backend bytes unreadable.
    credential_authority::set(registry, kind, CredentialAuthority::Revoked)
        .map_err(|error| format!("failed to record credential revocation: {error}"))?;
    let keychain_result =
        with_keychain_authority_clear_requirement(was_keychain_authority, keychain_clear);
    combine_credential_results([keychain_result, clear_token_from_file(&file_key)])?;
    credential_authority::clear(registry, kind)
}

/// Removes a login an earlier release stored under the registry's
/// trailing-slash spelling. Once a credential under the registry key is
/// cleared, that login would otherwise look like the one to move there.
fn retire_slashed_login_under_store_lock(registry: &str) -> Result<(), String> {
    if SLASHED_REGISTRY_KEYS.with(std::cell::Cell::get) {
        return Ok(());
    }
    let slashed = slashed_registry(registry);
    with_slashed_registry_keys(|| {
        combine_credential_results([
            clear_credential_spelling_under_store_lock(&slashed, CredentialKind::Access, || {
                clear_credential_from_keychain(&slashed, CredentialKind::Access)
            }),
            clear_credential_spelling_under_store_lock(&slashed, CredentialKind::Refresh, || {
                clear_credential_from_keychain(&slashed, CredentialKind::Refresh)
            }),
            clear_token_expiry_checked(&slashed),
        ])
    })
}

#[cfg_attr(
    test,
    expect(
        clippy::unnecessary_wraps,
        reason = "tests keep the system keychain untouched"
    )
)]
fn clear_credential_from_keychain(registry: &str, kind: CredentialKind) -> Result<(), String> {
    #[cfg(test)]
    {
        let _ = (registry, kind);
        Ok(())
    }

    #[cfg(not(test))]
    match kind {
        CredentialKind::Access => clear_token_from_keychain(registry),
        CredentialKind::Refresh => {
            clear_password_from_keychain_account(&scoped_refresh_account(registry))
        }
    }
}

fn with_credential_store_lock<T, E: From<String>>(
    operation: impl FnOnce() -> Result<T, E>,
) -> Result<T, E> {
    let lock_path = session_lock_path("lpm-auth://credential-store")?;
    lpm_common::paths::with_exclusive_lock(lock_path, || Ok(operation()))
        .map_err(|error| E::from(credential_storage_error_message(error)))?
}

fn credential_storage_error_message(error: lpm_common::LpmError) -> String {
    match error {
        lpm_common::LpmError::CredentialStorage(message) => message,
        other => format!("credential storage lock failed: {other}"),
    }
}

fn combine_credential_results<const N: usize>(
    results: [Result<(), String>; N],
) -> Result<(), String> {
    let mut errors = Vec::with_capacity(N);
    for result in results {
        if let Err(error) = result {
            errors.push(error);
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

pub fn auth_storage_status(registry_url: &str) -> AuthStorageStatus {
    AuthStorageStatus::from_backends(
        stored_access_backend(registry_url),
        stored_refresh_backend(registry_url),
    )
}

/// Remove the stored token for a given registry URL.
pub fn clear_token(registry_url: &str) -> Result<(), String> {
    clear_stored_token(registry_url)
}

fn clear_stored_token(registry_url: &str) -> Result<(), String> {
    clear_stored_credential(registry_url, CredentialKind::Access, || {
        clear_token_from_keychain(registry_url)
    })
}

fn combine_clear_results(
    keychain_result: Result<(), String>,
    file_result: Result<(), String>,
) -> Result<(), String> {
    match (keychain_result, file_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(keychain), Ok(())) => Err(keychain),
        (Ok(()), Err(file)) => Err(file),
        (Err(keychain), Err(file)) => Err(format!("{keychain}; {file}")),
    }
}

pub(crate) fn clear_stored_access_token_unlocked(registry_url: &str) -> Result<(), String> {
    with_credential_store_lock(|| clear_stored_access_token_under_store_lock(registry_url))
}

fn clear_stored_access_token_under_store_lock(registry_url: &str) -> Result<(), String> {
    clear_stored_credential_under_store_lock(registry_url, CredentialKind::Access, || {
        clear_credential_from_keychain(registry_url, CredentialKind::Access)
    })
}

pub(crate) fn clear_stored_refresh_token_unlocked(registry_url: &str) -> Result<(), String> {
    with_credential_store_lock(|| clear_stored_refresh_token_under_store_lock(registry_url))
}

fn clear_stored_refresh_token_under_store_lock(registry_url: &str) -> Result<(), String> {
    clear_stored_credential_under_store_lock(registry_url, CredentialKind::Refresh, || {
        clear_credential_from_keychain(registry_url, CredentialKind::Refresh)
    })
}

pub(crate) fn clear_rejected_refresh_session_if_current(
    registry_url: &str,
    rejected_access: Option<&str>,
    rejected_refresh: &str,
    access_notice: impl FnOnce(),
    refresh_notice: impl FnOnce(),
) -> Result<(), String> {
    with_credential_store_lock(|| {
        let current_access = get_stored_credential_with_backend_unlocked(
            registry_url,
            CredentialKind::Access,
            access_notice,
        )?
        .map(|credential| credential.token);
        let current_refresh = get_stored_credential_with_backend_unlocked(
            registry_url,
            CredentialKind::Refresh,
            refresh_notice,
        )?
        .map(|credential| credential.token);

        let access_result = if current_access.as_deref() == rejected_access {
            let expiry_result = clear_token_expiry_checked(registry_url);
            let access_result = clear_stored_access_token_under_store_lock(registry_url);
            combine_clear_results(access_result, expiry_result)
        } else {
            Ok(())
        };
        let refresh_result = if current_refresh.as_deref() == Some(rejected_refresh) {
            clear_stored_refresh_token_under_store_lock(registry_url)
        } else {
            Ok(())
        };

        combine_clear_results(access_result, refresh_result)
    })
}

pub(crate) fn clear_login_state_unlocked(registry_url: &str) -> Result<(), String> {
    struct ClearLegacyCacheOnDrop;
    impl Drop for ClearLegacyCacheOnDrop {
        fn drop(&mut self) {
            legacy_key::clear_process_cache();
        }
    }
    let _clear_guard = ClearLegacyCacheOnDrop;
    if let Ok(marker) = lpm_dir().map(|dir| dir.join(".token-check")) {
        let _ = std::fs::remove_file(marker);
    }

    let access_result = clear_stored_access_token_unlocked(registry_url);
    let refresh_result = clear_stored_refresh_token_unlocked(registry_url);
    let expiry_result = clear_token_expiry_checked(registry_url);
    combine_credential_results([access_result, refresh_result, expiry_result])
}

/// Clear all local login state for a registry.
///
/// This removes the access token, refresh token, and any stored session-expiry
/// metadata so startup cannot silently restore a session after logout.
pub fn clear_login_state(registry_url: &str) -> Result<(), String> {
    let lock_path = session_lock_path(registry_url)?;
    lpm_common::paths::with_exclusive_lock(lock_path, || {
        clear_login_state_unlocked(registry_url).map_err(lpm_common::LpmError::CredentialStorage)
    })
    .map_err(credential_storage_error_message)
}

/// Asynchronously clear all local login state under the per-registry session
/// lock used by access-token refresh and login persistence.
pub fn clear_login_state_async<'fut>(
    registry_url: &'fut str,
) -> lpm_common::BoxFuture<'fut, Result<(), String>> {
    Box::pin(async move {
        let lock_path = session_lock_path(registry_url)?;
        lpm_common::paths::with_exclusive_lock_async(lock_path, async {
            clear_login_state_unlocked(registry_url)
                .map_err(lpm_common::LpmError::CredentialStorage)
        })
        .await
        .map_err(credential_storage_error_message)
    })
}

/// Clear a server-rejected legacy session only if its access credential is
/// still current and no refresh credential has appeared in the meantime.
pub fn clear_rejected_legacy_session_if_current(
    registry_url: &str,
    rejected_access_token: &str,
) -> Result<bool, String> {
    let lock_path = session_lock_path(registry_url)?;
    lpm_common::paths::with_exclusive_lock(lock_path, || {
        with_credential_store_lock(|| {
            let access_is_current = get_stored_credential_with_backend_unlocked(
                registry_url,
                CredentialKind::Access,
                || {},
            )?
            .is_some_and(|credential| credential.token == rejected_access_token);
            let refresh_presence = match get_stored_credential_with_backend_unlocked(
                registry_url,
                CredentialKind::Refresh,
                || {},
            ) {
                Ok(Some(_)) => StoredCredentialPresence::Present,
                Ok(None) => StoredCredentialPresence::Absent,
                Err(error) => {
                    tracing::warn!("credential presence unavailable: {error}");
                    StoredCredentialPresence::Unavailable
                }
            };
            if !access_is_current || refresh_presence != StoredCredentialPresence::Absent {
                return Ok(false);
            }

            let expiry_result = clear_token_expiry_checked(registry_url);
            let access_result = clear_stored_access_token_under_store_lock(registry_url);
            combine_credential_results([access_result, expiry_result])?;
            Ok(true)
        })
        .map_err(lpm_common::LpmError::CredentialStorage)
    })
    .map_err(credential_storage_error_message)
}

// ─── npm Token ─────────────────────────────────────────────────────

/// npm registry URL used for keychain scoping.
const NPM_REGISTRY_URL: &str = "https://registry.npmjs.org";

/// Get the token for the npm registry.
///
/// Priority: `NPM_TOKEN` env → keychain(`registry.npmjs.org`) → `.npmrc` parsing
pub fn get_npm_token() -> Option<String> {
    try_get_npm_token().ok().flatten()
}

/// Resolve the npm token while preserving `.npmrc` read failures.
pub fn try_get_npm_token() -> Result<Option<String>, String> {
    // 1. NPM_TOKEN environment variable (CI standard)
    if let Ok(token) = std::env::var("NPM_TOKEN")
        && !token.is_empty()
    {
        return Ok(Some(token));
    }

    // 2. Keychain (stored via `lpm login --npm`)
    if let Some(token) = get_stored_builtin_token(NPM_REGISTRY_URL) {
        return Ok(Some(token));
    }

    // 3. .npmrc fallback — parse token from project or home .npmrc
    if let Some(token) = parse_npmrc_token()? {
        return Ok(Some(token));
    }

    Ok(None)
}

/// Store an npm token in the keychain.
pub fn set_npm_token(token: &str) -> Result<(), String> {
    set_npm_token_with_backend(token).map(|_| ())
}

pub fn set_npm_token_with_backend(token: &str) -> Result<AuthStorageBackend, String> {
    set_token_with_backend(NPM_REGISTRY_URL, token)
}

/// Clear stored npm token (`lpm logout --npm`).
pub fn clear_npm_token() -> Result<(), String> {
    clear_stored_token(NPM_REGISTRY_URL).map_err(|e| format!("failed to clear npm token: {e}"))
}

/// Where an automatic fallback npm install credential came from.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum NpmInstallFallbackSource {
    /// The `NPM_TOKEN` environment variable.
    EnvNpmToken,
    /// Saved `lpm login --npm` credential in LPM's credential store.
    StoredLogin,
}

impl NpmInstallFallbackSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EnvNpmToken => "env:NPM_TOKEN",
            Self::StoredLogin => "stored",
        }
    }
}

/// Fallback npm credential for anonymous-first scoped installs against
/// `https://registry.npmjs.org`. Never reads `.npmrc` (explicit `.npmrc`
/// credentials stay inside `lpm-registry`'s layered parser with higher precedence).
#[derive(Debug)]
pub struct NpmInstallFallbackCredential {
    token: SecretString,
    source: NpmInstallFallbackSource,
}

impl NpmInstallFallbackCredential {
    pub fn token(&self) -> &str {
        self.token.expose_secret()
    }

    pub const fn source(&self) -> NpmInstallFallbackSource {
        self.source
    }
}

fn is_valid_http_bearer_token(token: &str) -> bool {
    !token.is_empty() && token.bytes().all(|b| (0x21..=0x7E).contains(&b))
}

fn allow_stored_npm_install_lookup() -> bool {
    // Active file-backed auth storage never triggers interactive OS keychain prompts.
    if use_file_auth_backend().unwrap_or(false) {
        return true;
    }
    if std::env::var_os("CI").is_some_and(|v| !v.is_empty()) {
        return false;
    }
    use std::io::IsTerminal;
    std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
}

/// Resolve fallback npm credentials for scoped reads against `https://registry.npmjs.org`
/// when `.npmrc` defines no auth for that registry.
///
/// Priority: non-empty valid `NPM_TOKEN` env var → saved `lpm login --npm` credential
/// (skipped in CI or non-interactive runs unless file-backed storage is active, so an
/// install never blocks on an OS keychain unlock prompt). If `NPM_TOKEN` is explicitly
/// set to a non-empty invalid value, return `None` instead of silently switching to a
/// different stored identity.
pub fn resolve_npm_install_fallback_credential(
    allow_stored_login: bool,
) -> Option<NpmInstallFallbackCredential> {
    resolve_npm_install_fallback_credential_with_env(true, allow_stored_login)
}

pub fn resolve_npm_install_fallback_credential_with_env(
    allow_env_npm_token: bool,
    allow_stored_login: bool,
) -> Option<NpmInstallFallbackCredential> {
    if allow_env_npm_token {
        match std::env::var("NPM_TOKEN") {
            Ok(raw) => {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    if is_valid_http_bearer_token(trimmed) {
                        return Some(NpmInstallFallbackCredential {
                            token: SecretString::from(trimmed.to_string()),
                            source: NpmInstallFallbackSource::EnvNpmToken,
                        });
                    }
                    return None;
                }
            }
            Err(std::env::VarError::NotUnicode(_)) => return None,
            Err(std::env::VarError::NotPresent) => {}
        }
    }

    if allow_stored_login
        && allow_stored_npm_install_lookup()
        && let Some(raw) = get_stored_builtin_token(NPM_REGISTRY_URL)
    {
        let trimmed = raw.trim();
        if is_valid_http_bearer_token(trimmed) {
            return Some(NpmInstallFallbackCredential {
                token: SecretString::from(trimmed.to_string()),
                source: NpmInstallFallbackSource::StoredLogin,
            });
        }
    }

    None
}

// ─── Socket Token ──────────────────────────────────────────────────

/// The key a Socket API token is stored under: not a URL, so no registry
/// lookup or custom-registry listing ever takes it for a registry's token.
const SOCKET_CREDENTIAL_KEY: &str = "socket:api-token";

/// Resolves the Socket API token that dependency-skill checks use.
///
/// Priority: `SOCKET_CLI_API_TOKEN` env → `SOCKET_SECURITY_API_TOKEN` env,
/// the name older Socket tools read → the token `lpm login --socket` stored.
pub fn resolve_socket_credential() -> Option<ResolvedThirdPartyCredential> {
    non_empty_environment_credential(
        "SOCKET_CLI_API_TOKEN",
        ThirdPartyCredentialSource::SocketEnvironment,
    )
    .or_else(|| {
        non_empty_environment_credential(
            "SOCKET_SECURITY_API_TOKEN",
            ThirdPartyCredentialSource::SocketLegacyEnvironment,
        )
    })
    .or_else(|| {
        get_stored_builtin_token_with_backend(SOCKET_CREDENTIAL_KEY).map(|stored| {
            ResolvedThirdPartyCredential::new(
                stored.token,
                ThirdPartyCredentialSource::Stored(stored.backend),
            )
        })
    })
}

/// Stores a Socket API token (`lpm login --socket`).
pub fn set_socket_token_with_backend(token: &str) -> Result<AuthStorageBackend, String> {
    set_token_with_backend(SOCKET_CREDENTIAL_KEY, token)
}

/// Clears the stored Socket API token (`lpm logout --socket`).
pub fn clear_socket_token() -> Result<(), String> {
    clear_stored_token(SOCKET_CREDENTIAL_KEY)
        .map_err(|e| format!("failed to clear Socket token: {e}"))
}

// ─── Vercel Login ──────────────────────────────────────────────────

/// The key `lpm login --vercel` stores its login under: not a URL, so no
/// registry lookup or custom-registry listing ever takes it for a
/// registry's token. The value is the CLI's own serialized login, a token or
/// an OAuth session.
const VERCEL_CREDENTIAL_KEY: &str = "vercel:login";

/// The login `lpm login --vercel` stored, as it serialized it, and where.
pub fn stored_vercel_login() -> Option<(String, AuthStorageBackend)> {
    get_stored_builtin_token_with_backend(VERCEL_CREDENTIAL_KEY)
        .map(|stored| (stored.token, stored.backend))
}

/// Stores the serialized Vercel login (`lpm login --vercel`, or an OAuth
/// session's refresh).
pub fn set_vercel_login_with_backend(serialized: &str) -> Result<AuthStorageBackend, String> {
    set_token_with_backend(VERCEL_CREDENTIAL_KEY, serialized)
}

/// Clears the stored Vercel login (`lpm logout --vercel`).
pub fn clear_vercel_login() -> Result<(), String> {
    clear_stored_token(VERCEL_CREDENTIAL_KEY)
        .map_err(|e| format!("failed to clear Vercel login: {e}"))
}

/// The lock every process holds while it reads, refreshes, and stores the
/// Vercel OAuth session, whose refresh tokens work once each.
pub fn vercel_login_lock_path() -> Result<PathBuf, String> {
    session_lock_path(VERCEL_CREDENTIAL_KEY)
}

// ─── GitHub Token ──────────────────────────────────────────────────

/// GitHub Packages registry URL used for keychain scoping.
const GITHUB_REGISTRY_URL: &str = "https://npm.pkg.github.com";

/// Get the token for GitHub Packages.
///
/// Priority: `GITHUB_TOKEN` env → `gh auth token` → keychain(`npm.pkg.github.com`)
pub fn get_github_token() -> Option<String> {
    resolve_github_credential().map(|credential| credential.with_exposed_token(str::to_owned))
}

pub fn resolve_github_environment_credential() -> Option<ResolvedThirdPartyCredential> {
    non_empty_environment_credential(
        "GITHUB_TOKEN",
        ThirdPartyCredentialSource::GithubEnvironment,
    )
}

pub fn resolve_github_credential() -> Option<ResolvedThirdPartyCredential> {
    resolve_github_environment_credential()
        .or_else(|| {
            get_github_cli_token().map(|token| {
                ResolvedThirdPartyCredential::new(token, ThirdPartyCredentialSource::GithubCli)
            })
        })
        .or_else(|| {
            get_stored_builtin_token_with_backend(GITHUB_REGISTRY_URL).map(|stored| {
                ResolvedThirdPartyCredential::new(
                    stored.token,
                    ThirdPartyCredentialSource::Stored(stored.backend),
                )
            })
        })
}

/// Store a GitHub Packages token in the keychain.
pub fn set_github_token(token: &str) -> Result<(), String> {
    set_github_token_with_backend(token).map(|_| ())
}

pub fn set_github_token_with_backend(token: &str) -> Result<AuthStorageBackend, String> {
    set_token_with_backend(GITHUB_REGISTRY_URL, token)
}

/// Clear stored GitHub token (`lpm logout --github`).
pub fn clear_github_token() -> Result<(), String> {
    clear_stored_token(GITHUB_REGISTRY_URL)
        .map_err(|e| format!("failed to clear GitHub token: {e}"))
}

// ─── GitLab Token ──────────────────────────────────────────────────

/// GitLab Packages registry URL used for keychain scoping.
const GITLAB_REGISTRY_URL: &str = "https://gitlab.com/packages/npm";

/// Get the token for GitLab Packages.
///
/// Priority: `GITLAB_TOKEN` env → `CI_JOB_TOKEN` env → `glab auth token` → keychain(`gitlab.com`)
pub fn get_gitlab_token() -> Option<String> {
    get_gitlab_token_for_host("https://gitlab.com")
}

/// Get the token for GitLab Packages at a resolved GitLab host.
///
/// Default-host credentials are used only for `gitlab.com`. Other registry
/// URLs require a credential stored for that exact URL.
pub fn get_gitlab_token_for_host(gitlab_registry_url: &str) -> Option<String> {
    resolve_gitlab_credential_for_host(gitlab_registry_url)
        .map(|credential| credential.with_exposed_token(str::to_owned))
}

pub fn resolve_gitlab_environment_credential() -> Option<ResolvedThirdPartyCredential> {
    non_empty_environment_credential(
        "GITLAB_TOKEN",
        ThirdPartyCredentialSource::GitlabEnvironment,
    )
    .or_else(|| {
        non_empty_environment_credential("CI_JOB_TOKEN", ThirdPartyCredentialSource::GitlabCiJob)
    })
}

pub fn resolve_gitlab_credential_for_host(
    gitlab_registry_url: &str,
) -> Option<ResolvedThirdPartyCredential> {
    if !is_default_gitlab_host(gitlab_registry_url) {
        return get_custom_registry_token_with_backend(gitlab_registry_url).map(|stored| {
            ResolvedThirdPartyCredential::new(
                stored.token,
                ThirdPartyCredentialSource::Stored(stored.backend),
            )
        });
    }

    resolve_gitlab_environment_credential()
        .or_else(|| {
            get_gitlab_cli_token().map(|token| {
                ResolvedThirdPartyCredential::new(token, ThirdPartyCredentialSource::GitlabCli)
            })
        })
        .or_else(|| {
            get_stored_builtin_token_with_backend(GITLAB_REGISTRY_URL).map(|stored| {
                ResolvedThirdPartyCredential::new(
                    stored.token,
                    ThirdPartyCredentialSource::Stored(stored.backend),
                )
            })
        })
}

/// Store a GitLab Packages token in the keychain.
pub fn set_gitlab_token(token: &str) -> Result<(), String> {
    set_gitlab_token_with_backend(token).map(|_| ())
}

pub fn set_gitlab_token_with_backend(token: &str) -> Result<AuthStorageBackend, String> {
    set_token_with_backend(GITLAB_REGISTRY_URL, token)
}

/// Clear stored GitLab token (`lpm logout --gitlab`).
pub fn clear_gitlab_token() -> Result<(), String> {
    clear_stored_token(GITLAB_REGISTRY_URL)
        .map_err(|e| format!("failed to clear GitLab token: {e}"))
}

fn get_stored_builtin_token(registry_url: &str) -> Option<String> {
    get_stored_builtin_token_with_backend(registry_url).map(|stored| stored.token)
}

fn get_stored_builtin_token_with_backend(registry_url: &str) -> Option<StoredToken> {
    get_stored_access_token_with_backend(registry_url)
}

fn non_empty_environment_credential(
    variable: &str,
    source: ThirdPartyCredentialSource,
) -> Option<ResolvedThirdPartyCredential> {
    std::env::var(variable)
        .ok()
        .filter(|token| !token.is_empty())
        .map(|token| ResolvedThirdPartyCredential::new(token, source))
}

fn get_stored_access_token_with_backend(registry_url: &str) -> Option<StoredToken> {
    get_stored_credential_with_backend(registry_url, CredentialKind::Access, || {})
}

fn stored_access_backend(registry_url: &str) -> Option<AuthStorageBackend> {
    get_stored_access_token_with_backend(registry_url).map(|stored| stored.backend)
}

fn stored_refresh_backend(registry_url: &str) -> Option<AuthStorageBackend> {
    get_stored_credential_with_backend(registry_url, CredentialKind::Refresh, || {})
        .map(|stored| stored.backend)
}

fn get_stored_credential_with_backend(
    registry: &str,
    kind: CredentialKind,
    notice: impl FnOnce(),
) -> Option<StoredToken> {
    match get_stored_credential_with_backend_result(registry, kind, notice) {
        Ok(credential) => credential,
        Err(error) => {
            tracing::warn!(
                "credential authority unavailable; refusing ambiguous fallback: {error}"
            );
            None
        }
    }
}

fn get_stored_credential_with_backend_result(
    registry: &str,
    kind: CredentialKind,
    notice: impl FnOnce(),
) -> Result<Option<StoredToken>, CredentialReadError> {
    with_credential_store_lock(|| {
        match get_stored_credential_with_backend_unlocked(registry, kind, notice)? {
            Some(stored) => Ok(Some(stored)),
            None => move_slashed_login_unlocked(registry, kind),
        }
    })
}

thread_local! {
    /// Set while this thread reads or clears a login stored before
    /// credentials were keyed without the registry's trailing slash.
    static SLASHED_REGISTRY_KEYS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The spelling of `registry` that credentials and their metadata are keyed
/// by: without trailing slashes, so `https://lpm.dev/` and `https://lpm.dev`
/// name one login.
pub(crate) fn registry_key(registry: &str) -> &str {
    if SLASHED_REGISTRY_KEYS.with(std::cell::Cell::get) {
        registry
    } else {
        registry.trim_end_matches('/')
    }
}

/// Runs `action` with credential keys derived from the registry exactly as
/// given, as releases did before keys dropped the trailing slash.
fn with_slashed_registry_keys<T>(action: impl FnOnce() -> T) -> T {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            SLASHED_REGISTRY_KEYS.with(|slashed| slashed.set(self.0));
        }
    }
    let _restore = Restore(SLASHED_REGISTRY_KEYS.with(|slashed| slashed.replace(true)));
    action()
}

/// How a login from `registry` was keyed when it was stored under its
/// trailing-slash spelling.
fn slashed_registry(registry: &str) -> String {
    format!("{}/", registry.trim_end_matches('/'))
}

/// Moves a login that a release keying credentials by the registry's exact
/// spelling stored under its trailing-slash spelling to the key the registry
/// has now, and returns its `kind` credential. The access and refresh tokens
/// move together with the session metadata, and only while the registry key
/// holds no login of its own, so credentials from two logins never pair up.
/// The caller holds the credential store lock and found no `kind` credential
/// under the registry key.
fn move_slashed_login_unlocked(
    registry: &str,
    kind: CredentialKind,
) -> Result<Option<StoredToken>, CredentialReadError> {
    let slashed = slashed_registry(registry);
    let read_slashed = |kind| {
        with_slashed_registry_keys(|| {
            get_stored_credential_with_backend_unlocked(&slashed, kind, || {})
        })
    };
    let Some(requested) = read_slashed(kind)? else {
        return Ok(None);
    };
    let canonical = registry.trim_end_matches('/');
    // A record under the registry key, even a revocation a failed clear left,
    // means that key's login was in use, so the slashed one isn't adopted.
    for kind in [kind, kind.other()] {
        if credential_authority::read(canonical, kind)?.is_some() {
            return Ok(None);
        }
    }
    if get_stored_credential_with_backend_unlocked(canonical, kind.other(), || {})?.is_some() {
        return Ok(None);
    }
    let other = read_slashed(kind.other())?;

    let backend = match write_moved_credential_unlocked(canonical, kind, &requested.token) {
        Ok(backend) => backend,
        Err(error) => {
            tracing::warn!("could not move the login stored under {slashed}: {error}");
            return Ok(Some(requested));
        }
    };
    if let Some(other) = &other
        && let Err(error) = write_moved_credential_unlocked(canonical, kind.other(), &other.token)
    {
        tracing::warn!("could not move the login stored under {slashed}: {error}");
        if let Err(error) = clear_credential_spelling(canonical, kind) {
            tracing::warn!(
                "could not undo a partial move of the login stored under {slashed}: {error}"
            );
        }
        return Ok(Some(requested));
    }
    if let Err(error) = mutate_token_expiries(HomeWrite::AddsNothing, |expiries| {
        match expiries.remove(&slashed) {
            Some(metadata) => {
                expiries.insert(canonical.to_owned(), metadata);
                true
            }
            None => expiries.remove(canonical).is_some(),
        }
    }) {
        tracing::warn!("could not move the session metadata stored under {slashed}: {error}");
    }
    let cleared = with_slashed_registry_keys(|| {
        combine_credential_results([
            clear_credential_spelling(&slashed, kind),
            clear_credential_spelling(&slashed, kind.other()),
        ])
    });
    if let Err(error) = cleared {
        tracing::warn!("could not remove the login stored under {slashed}: {error}");
    }
    Ok(Some(StoredToken {
        token: requested.token,
        backend,
    }))
}

fn write_moved_credential_unlocked(
    registry: &str,
    kind: CredentialKind,
    token: &str,
) -> Result<AuthStorageBackend, String> {
    set_credential_with_keychain_writer_unlocked(registry, kind, token, || match kind {
        CredentialKind::Access => set_token_in_keychain(registry, token),
        CredentialKind::Refresh => {
            set_password_in_keychain_account(&scoped_refresh_account(registry), token)
        }
    })
}

fn clear_credential_spelling(registry: &str, kind: CredentialKind) -> Result<(), String> {
    clear_credential_spelling_under_store_lock(registry, kind, || {
        clear_credential_from_keychain(registry, kind)
    })
}

fn get_stored_credential_with_backend_unlocked(
    registry: &str,
    kind: CredentialKind,
    #[cfg_attr(not(target_os = "macos"), allow(unused_variables))] notice: impl FnOnce(),
) -> Result<Option<StoredToken>, CredentialReadError> {
    let authority = credential_authority::read(registry, kind)?;
    let file_key = kind.file_key(registry);
    let account = match kind {
        CredentialKind::Access => scoped_account(registry),
        CredentialKind::Refresh => scoped_refresh_account(registry),
    };

    let use_file = use_file_auth_backend()?;

    // Only the legacy file Keychain shows an approval sheet; the shared
    // data-protection items never do, so their reads announce nothing.
    #[cfg(target_os = "macos")]
    let authority = {
        let mut notice = Some(notice);
        let mut authority = authority;
        if !use_file && let Some(record) = &mut authority {
            keychain_migration::prepare(registry, kind, &account, record, || {
                if let Some(notice) = notice.take() {
                    notice();
                }
            })?;
        }
        authority
    };

    let resolved = resolve_stored_credential_from_backends(
        authority.as_ref(),
        || {
            if use_file {
                return KeychainCredentialProbe::NotFound;
            }
            std::panic::catch_unwind(|| {
                probe_keychain_credential(keychain_service().as_ref(), &account)
            })
            .unwrap_or_else(|_| {
                tracing::debug!("keychain access panicked");
                KeychainCredentialProbe::Failed("keychain access panicked".to_owned())
            })
        },
        || read_keychain_credential_interactively(&account),
        || probe_token_from_file(&file_key),
    )?;

    if let (Some(credential), Some(authority)) = (&resolved, authority.as_ref()) {
        complete_pending_keychain_cleanup_unlocked(registry, kind, authority, credential)?;
    }

    if !force_file_auth()
        && let Some(credential) = &resolved
        && credential.backend == AuthStorageBackend::Keychain
        && let Ok(root) = lpm_common::LpmRoot::from_env()
    {
        let _ = lpm_common::key_storage::record_sticky_mode(
            &root,
            lpm_common::key_storage::KeyStorageMode::Keyring,
        );
    }

    Ok(resolved)
}

fn complete_pending_keychain_cleanup_unlocked(
    registry: &str,
    kind: CredentialKind,
    authority: &CredentialAuthority,
    credential: &StoredToken,
) -> Result<(), String> {
    complete_pending_keychain_cleanup_with(registry, kind, authority, credential, || {
        clear_token_from_file(&kind.file_key(registry))
    })
}

fn complete_pending_keychain_cleanup_with(
    registry: &str,
    kind: CredentialKind,
    authority: &CredentialAuthority,
    credential: &StoredToken,
    clear_stale_file: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    if !authority.has_pending_keychain_cleanup() {
        return Ok(());
    }
    if credential.backend != AuthStorageBackend::Keychain {
        return Err("pending Keychain cleanup resolved to a non-Keychain credential".to_owned());
    }
    clear_stale_file()?;
    credential_authority::set(
        registry,
        kind,
        CredentialAuthority::active(CredentialBackend::current_keychain(), &credential.token),
    )?;
    Ok(())
}

fn resolve_stored_credential_from_backends(
    authority: Option<&CredentialAuthority>,
    keychain_probe: impl FnOnce() -> KeychainCredentialProbe,
    interactive_retry: impl FnOnce() -> KeychainCredentialProbe,
    file_lookup: impl FnOnce() -> EncryptedFileCredentialProbe,
) -> Result<Option<StoredToken>, CredentialReadError> {
    let Some(authority) = authority else {
        return Ok(None);
    };

    if matches!(authority, CredentialAuthority::Revoked) {
        return Ok(None);
    }

    if authority.backend() == Some(CredentialBackend::EncryptedFileFallback) {
        return match file_lookup() {
            EncryptedFileCredentialProbe::Found(token) if authority.matches_token(&token) => {
                Ok(Some(StoredToken {
                    token,
                    backend: AuthStorageBackend::EncryptedFileFallback,
                }))
            }
            EncryptedFileCredentialProbe::Found(_) => {
                Err("encrypted credential does not match its authority record".into())
            }
            EncryptedFileCredentialProbe::NotFound => {
                Err("authoritative encrypted credential is unavailable".into())
            }
            EncryptedFileCredentialProbe::Unavailable(error) => Err(format!(
                "authoritative encrypted credential storage is unavailable: {error}"
            )
            .into()),
        };
    }

    match resolve_keychain_probe(keychain_probe(), interactive_retry) {
        KeychainCredentialResolution::Found(token) if !token.is_empty() => {
            if authority.matches_token(&token) {
                return Ok(Some(StoredToken {
                    token,
                    backend: AuthStorageBackend::Keychain,
                }));
            }
            Err("keychain credential does not match its authority record".into())
        }
        KeychainCredentialResolution::Found(_) | KeychainCredentialResolution::NotFound => {
            Err("authoritative keychain credential is unavailable".into())
        }
        #[cfg(any(target_os = "macos", test))]
        KeychainCredentialResolution::Locked => Err(CredentialReadError::KeychainLocked),
        KeychainCredentialResolution::Unavailable(detail) => {
            Err(format!("keychain credential storage is unavailable: {detail}").into())
        }
    }
}

fn host_cli_token(program: &str, args: &[&str]) -> Option<String> {
    if host_cli_auth_disabled() {
        return None;
    }

    let output = std::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;

    if !output.status.success() {
        return None;
    }

    String::from_utf8(output.stdout)
        .ok()
        .map(|token| token.trim().to_string())
        .filter(|token| !token.is_empty())
}

fn host_cli_auth_disabled() -> bool {
    matches!(
        std::env::var(DISABLE_HOST_CLI_AUTH_ENV).ok().as_deref(),
        Some("1") | Some("true") | Some("TRUE")
    )
}

fn is_default_gitlab_host(raw: &str) -> bool {
    reqwest::Url::parse(raw)
        .ok()
        .is_some_and(|url| url.origin().ascii_serialization() == "https://gitlab.com")
}

// ─── Custom Registry Token ─────────────────────────────────────────

/// Get the token for a custom registry URL.
///
/// Priority: keychain(url) — custom registries use the existing scoped keychain.
pub fn get_custom_registry_token(registry_url: &str) -> Option<String> {
    get_custom_registry_token_with_backend(registry_url).map(|stored| stored.token)
}

fn get_custom_registry_token_with_backend(registry_url: &str) -> Option<StoredToken> {
    get_stored_access_token_with_backend(registry_url)
}

/// Return a token from the GitHub CLI without storing or copying it.
pub fn get_github_cli_token() -> Option<String> {
    host_cli_token("gh", &["auth", "token", "--hostname", "github.com"])
}

/// Return a token from the GitLab CLI without storing or copying it.
pub fn get_gitlab_cli_token() -> Option<String> {
    host_cli_token("glab", &["auth", "token"])
}

/// Store a token for a custom registry URL and track it for enumeration.
pub fn set_custom_registry_token(registry_url: &str, token: &str) -> Result<(), String> {
    set_custom_registry_token_with_backend(registry_url, token).map(|_| ())
}

pub fn set_custom_registry_token_with_backend(
    registry_url: &str,
    token: &str,
) -> Result<AuthStorageBackend, String> {
    validate_custom_registry_url_for_storage(registry_url)?;
    with_custom_registry_tracking_lock(|| {
        let path = custom_registries_path()
            .ok_or_else(|| "could not determine custom registry tracking path".to_string())?;
        let mut registries = read_custom_registries_checked_from(&path)?;
        if !registries.iter().any(|registry| registry == registry_url) {
            registries.push(registry_url.to_string());
            write_custom_registry_list(&path, &registries)?;
        }

        set_token_with_backend(registry_url, token)
    })
}

fn is_disallowed_url_control_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

/// Validate a custom registry base URL before storing credentials or tracking metadata.
pub fn validate_custom_registry_url_for_storage(registry_url: &str) -> Result<(), String> {
    if registry_url.chars().any(is_disallowed_url_control_char) {
        return Err("custom registry URL must not contain control characters".to_string());
    }
    let parsed =
        reqwest::Url::parse(registry_url).map_err(|_| "invalid custom registry URL".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("custom registry URL must use http or https".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(lpm_http::URL_CREDENTIALS_REFUSAL.to_string());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("custom registry URL must not include a query string or fragment".to_string());
    }
    Ok(())
}

/// Render a tracked custom registry URL safely for display (`whoami` text/JSON)
/// without exposing legacy embedded userinfo, query strings, or fragments.
pub fn sanitize_custom_registry_url_for_display(registry_url: &str) -> String {
    if registry_url.chars().any(is_disallowed_url_control_char) {
        return lpm_common::safe_url_origin(registry_url);
    }
    let Ok(mut parsed) = reqwest::Url::parse(registry_url) else {
        return lpm_common::safe_url_origin(registry_url);
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return lpm_common::safe_url_origin(registry_url);
    }
    let _ = parsed.set_username("");
    let _ = parsed.set_password(None);
    parsed.set_query(None);
    parsed.set_fragment(None);
    let rendered = parsed.to_string();
    if !registry_url.ends_with('/') && parsed.path() == "/" {
        rendered.trim_end_matches('/').to_string()
    } else {
        rendered
    }
}

fn write_custom_registry_list(path: &Path, registries: &[String]) -> Result<(), String> {
    write_custom_registries_checked(path, registries, HomeWrite::Adds)
}

/// Clear stored custom registry token and remove from tracking.
pub fn clear_custom_registry_token(registry_url: &str) -> Result<(), String> {
    with_custom_registry_tracking_lock(|| {
        clear_login_state(registry_url)?;
        untrack_custom_registry_under_lock(registry_url).map(|_| ())
    })
}

/// Path to the JSON file tracking custom registry URLs.
fn custom_registries_path() -> Option<PathBuf> {
    lpm_dir()
        .ok()
        .map(|dir| dir.join(".custom-registries.json"))
}

fn custom_registries_lock_path() -> Result<PathBuf, String> {
    custom_registries_path()
        .map(|path| path.with_file_name(".custom-registries.lock"))
        .ok_or_else(|| "could not determine custom registry tracking lock path".to_string())
}

fn with_custom_registry_tracking_lock<T>(
    operation: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    let lock_path = custom_registries_lock_path()?;
    lpm_common::paths::with_exclusive_lock(lock_path, || {
        operation().map_err(lpm_common::LpmError::CredentialStorage)
    })
    .map_err(credential_storage_error_message)
}

fn read_custom_registries_checked_from(path: &Path) -> Result<Vec<String>, String> {
    let content =
        match lpm_common::read_text_file_capped(path, lpm_common::STATE_FILE_SIZE_CAP_BYTES) {
            Ok(content) => content,
            Err(lpm_common::BoundedReadError::NotFound { .. }) => return Ok(Vec::new()),
            Err(error) => {
                return Err(format!("custom registry tracking read error: {error}"));
            }
        };
    serde_json::from_str(&content)
        .map_err(|error| format!("custom registry tracking JSON error: {error}"))
}

fn write_custom_registries_checked(
    path: &Path,
    registries: &[String],
    write: HomeWrite,
) -> Result<(), String> {
    if registries.is_empty() {
        return match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(format!("custom registry tracking remove error: {error}")),
        };
    }

    if let Some(parent) = path.parent() {
        prepare_lpm_home_for(parent, write)
            .map_err(|error| format!("custom registry tracking {error}"))?;
    }
    let json = serde_json::to_string(registries)
        .map_err(|error| format!("custom registry tracking JSON error: {error}"))?;
    lpm_common::write_file_atomic_with_options(
        path,
        json,
        lpm_common::AtomicWriteOptions::new()
            .owner_only()
            .sync_file()
            .sync_parent(),
    )
    .map_err(|error| format!("custom registry tracking write error: {error}"))
}

fn is_builtin_registry_url(registry_url: &str) -> bool {
    matches!(
        registry_url,
        NPM_REGISTRY_URL
            | GITHUB_REGISTRY_URL
            | GITLAB_REGISTRY_URL
            | SOCKET_CREDENTIAL_KEY
            | VERCEL_CREDENTIAL_KEY
    )
}

fn discover_file_backed_custom_registries() -> Vec<String> {
    let Some(path) = credentials_path().ok() else {
        return Vec::new();
    };
    let Ok(content) =
        lpm_common::read_text_file_capped(&path, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
    else {
        return Vec::new();
    };
    let encrypted = content.trim();
    if encrypted.is_empty() {
        return Vec::new();
    }

    let Some(json_str) = decrypt(encrypted).ok() else {
        return Vec::new();
    };
    let Some(store) = serde_json::from_str::<serde_json::Value>(&json_str).ok() else {
        return Vec::new();
    };
    let Some(entries) = store.as_object() else {
        return Vec::new();
    };

    entries
        .iter()
        .filter_map(|(registry_url, value)| {
            if registry_url.starts_with("refresh:") || is_builtin_registry_url(registry_url) {
                return None;
            }

            if value.is_null() {
                return None;
            }

            Some(registry_url.clone())
        })
        .collect()
}

fn enumerate_custom_registries(tracked: &[String]) -> Vec<String> {
    use std::collections::BTreeSet;

    let mut registries = BTreeSet::new();
    for registry_url in tracked {
        registries.insert(registry_url.clone());
    }
    for registry_url in discover_file_backed_custom_registries() {
        registries.insert(registry_url);
    }

    registries.into_iter().collect()
}

/// Read tracked custom registry URLs.
pub fn list_custom_registries() -> Vec<String> {
    let Some(path) = custom_registries_path() else {
        tracing::warn!("failed to resolve custom registry tracking path");
        return Vec::new();
    };
    let result = read_custom_registries_checked_from(&path);
    result.unwrap_or_else(|error| {
        tracing::warn!("failed to read custom registry tracking: {error}");
        Vec::new()
    })
}

/// Remove a custom registry URL from the tracking file.
fn untrack_custom_registry_under_lock(registry_url: &str) -> Result<bool, String> {
    let path = custom_registries_path()
        .ok_or_else(|| "could not determine custom registry tracking path".to_string())?;
    let mut registries = read_custom_registries_checked_from(&path)?;
    let original_len = registries.len();
    registries.retain(|registry| registry != registry_url);
    if registries.len() == original_len {
        return Ok(false);
    }
    write_custom_registries_checked(&path, &registries, HomeWrite::AddsNothing)?;
    Ok(true)
}

#[derive(Debug)]
pub struct ClearAllCustomRegistriesResult {
    pub registries: Vec<(String, Result<(), String>)>,
    pub tracking_cleanup: Result<(), String>,
}

/// Clear all stored custom registry tokens.
///
/// Only removes successfully cleared entries from the tracking file.
/// Failed deletions remain tracked so they can be retried.
pub fn clear_all_custom_registries() -> ClearAllCustomRegistriesResult {
    match with_custom_registry_tracking_lock(|| {
        let path = custom_registries_path()
            .ok_or_else(|| "could not determine custom registry tracking path".to_string())?;
        let tracked = read_custom_registries_checked_from(&path);
        let registries = enumerate_custom_registries(tracked.as_deref().unwrap_or_default());
        let mut results = Vec::with_capacity(registries.len());
        let mut remaining = Vec::new();

        for url in &registries {
            let result = clear_login_state(url);
            if result.is_err() {
                remaining.push(url.clone());
            }
            results.push((url.clone(), result));
        }

        let tracking_cleanup = match tracked {
            Ok(_) => write_custom_registries_checked(&path, &remaining, HomeWrite::AddsNothing),
            Err(error) => Err(error),
        };
        Ok(ClearAllCustomRegistriesResult {
            registries: results,
            tracking_cleanup,
        })
    }) {
        Ok(result) => result,
        Err(error) => ClearAllCustomRegistriesResult {
            registries: Vec::new(),
            tracking_cleanup: Err(error),
        },
    }
}

// ─── Registry Enumeration (B4) ─────────────────────────────────────

/// Check which registries have available auth sources.
///
/// Does NOT verify tokens because that would require network calls. Use
/// `verify_registry_token()` for that.
pub fn list_registry_auth_statuses() -> Vec<RegistryAuthStatus> {
    let mut result = Vec::new();

    // npm: check env, keychain, .npmrc — show source so user knows where token came from
    if std::env::var("NPM_TOKEN").is_ok_and(|token| !token.is_empty()) {
        result.push(RegistryAuthStatus {
            name: "npmjs.org".into(),
            status: "configured (env: NPM_TOKEN)".into(),
            storage: AuthStorageStatus::none(),
        });
    } else if let Some(stored) = get_stored_builtin_token_with_backend(NPM_REGISTRY_URL) {
        result.push(RegistryAuthStatus {
            name: "npmjs.org".into(),
            status: stored.backend.registry_status_label().into(),
            storage: AuthStorageStatus::from_backend(stored.backend),
        });
    } else {
        match parse_npmrc_token() {
            Ok(Some(_)) => result.push(RegistryAuthStatus {
                name: "npmjs.org".into(),
                status: "found in .npmrc (may be expired — run `lpm login --npm` to verify)".into(),
                storage: AuthStorageStatus::none(),
            }),
            Ok(None) => {}
            Err(error) => result.push(RegistryAuthStatus {
                name: "npmjs.org".into(),
                status: format!("npm auth unavailable: {error}"),
                storage: AuthStorageStatus::none(),
            }),
        }
    }

    if let Some(credential) = resolve_github_credential() {
        let source = credential.source();
        result.push(RegistryAuthStatus {
            name: "github.com".into(),
            status: source.registry_status().into(),
            storage: source.storage_status(),
        });
    }

    if let Some(credential) = resolve_gitlab_credential_for_host("https://gitlab.com") {
        let source = credential.source();
        result.push(RegistryAuthStatus {
            name: "gitlab.com".into(),
            status: source.registry_status().into(),
            storage: source.storage_status(),
        });
    }

    // Custom registries: read from tracking file
    for url in list_custom_registries() {
        if let Some(stored) = get_custom_registry_token_with_backend(&url) {
            result.push(RegistryAuthStatus {
                name: sanitize_custom_registry_url_for_display(&url),
                status: stored.backend.registry_status_label().into(),
                storage: AuthStorageStatus::from_backend(stored.backend),
            });
        }
    }

    result
}

/// Check which registries have stored tokens.
///
/// Returns a list of `(display_name, status)` pairs for known registries.
pub fn list_stored_registries() -> Vec<(String, String)> {
    list_registry_auth_statuses()
        .into_iter()
        .map(|registry| (registry.name, registry.status))
        .collect()
}

/// Token expiry tracking file path.
fn token_expiry_path() -> Option<std::path::PathBuf> {
    lpm_dir().ok().map(|dir| dir.join(".token-expiry.json"))
}

fn token_expiry_lock_path() -> Result<std::path::PathBuf, String> {
    token_expiry_path()
        .map(|path| path.with_file_name(".token-expiry.lock"))
        .ok_or_else(|| "could not determine token-expiry lock path".to_string())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TokenExpiryFileStamp {
    path: std::path::PathBuf,
    exists: bool,
    len: u64,
    modified: Option<std::time::SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
}

impl TokenExpiryFileStamp {
    fn from_metadata(path: std::path::PathBuf, metadata: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt as _;

        Self {
            path,
            exists: true,
            len: metadata.len(),
            modified: metadata.modified().ok(),
            #[cfg(unix)]
            dev: metadata.dev(),
            #[cfg(unix)]
            ino: metadata.ino(),
            #[cfg(unix)]
            ctime: metadata.ctime(),
            #[cfg(unix)]
            ctime_nsec: metadata.ctime_nsec(),
        }
    }

    fn missing(path: std::path::PathBuf) -> Self {
        Self {
            path,
            exists: false,
            len: 0,
            modified: None,
            #[cfg(unix)]
            dev: 0,
            #[cfg(unix)]
            ino: 0,
            #[cfg(unix)]
            ctime: 0,
            #[cfg(unix)]
            ctime_nsec: 0,
        }
    }
}

#[derive(Clone)]
struct CachedTokenExpiries {
    stamp: TokenExpiryFileStamp,
    result: Result<std::sync::Arc<HashMap<String, TokenExpiry>>, String>,
}

fn token_expiry_cache() -> &'static std::sync::RwLock<Option<CachedTokenExpiries>> {
    static CACHE: std::sync::OnceLock<std::sync::RwLock<Option<CachedTokenExpiries>>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::RwLock::new(None))
}

fn invalidate_token_expiry_cache() {
    let mut guard = token_expiry_cache()
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *guard = None;
}

fn stat_token_expiry_stamp(path: &Path) -> Option<TokenExpiryFileStamp> {
    match std::fs::metadata(path) {
        Ok(metadata) => Some(TokenExpiryFileStamp::from_metadata(
            path.to_path_buf(),
            &metadata,
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Some(TokenExpiryFileStamp::missing(path.to_path_buf()))
        }
        Err(_) => None,
    }
}

fn read_token_expiries_checked_with_stamp(
    path: &Path,
) -> (
    Option<TokenExpiryFileStamp>,
    Result<HashMap<String, TokenExpiry>, String>,
) {
    let (bytes, metadata) = match lpm_common::read_regular_file_capped_with_metadata(
        path,
        lpm_common::STATE_FILE_SIZE_CAP_BYTES,
    ) {
        Ok(pair) => pair,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => {
            return (
                Some(TokenExpiryFileStamp::missing(path.to_path_buf())),
                Ok(HashMap::new()),
            );
        }
        Err(error) => {
            return (
                None,
                Err(format!("token-expiry metadata read error: {error}")),
            );
        }
    };
    let stamp = Some(TokenExpiryFileStamp::from_metadata(
        path.to_path_buf(),
        &metadata,
    ));
    let content = match String::from_utf8(bytes) {
        Ok(content) => content,
        Err(error) => {
            return (
                stamp,
                Err(format!("token-expiry metadata UTF-8 error: {error}")),
            );
        }
    };
    let parsed = serde_json::from_str(&content)
        .map_err(|error| format!("token-expiry metadata JSON error: {error}"));
    (stamp, parsed)
}

fn read_token_expiries_checked_from(path: &Path) -> Result<HashMap<String, TokenExpiry>, String> {
    read_token_expiries_checked_with_stamp(path).1
}

fn read_token_expiries_cached_from(
    path: &Path,
) -> Result<std::sync::Arc<HashMap<String, TokenExpiry>>, String> {
    let observed_stamp = stat_token_expiry_stamp(path);
    if let Some(stamp) = observed_stamp.as_ref() {
        let guard = token_expiry_cache()
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(cached) = guard.as_ref()
            && cached.stamp == *stamp
        {
            return cached.result.clone();
        }
    }

    let (stamp, result) = if observed_stamp.as_ref().is_some_and(|stamp| !stamp.exists) {
        (observed_stamp, Ok(std::sync::Arc::new(HashMap::new())))
    } else {
        let (read_stamp, parsed) = read_token_expiries_checked_with_stamp(path);
        (read_stamp, parsed.map(std::sync::Arc::new))
    };

    if let Some(stamp) = stamp {
        let mut guard = token_expiry_cache()
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(CachedTokenExpiries {
            stamp,
            result: result.clone(),
        });
    }
    result
}

fn read_token_expiries_checked() -> Result<HashMap<String, TokenExpiry>, String> {
    let path = token_expiry_path().ok_or("could not determine token-expiry path")?;
    read_token_expiries_checked_from(&path)
}

fn read_token_expiries_cached() -> Result<std::sync::Arc<HashMap<String, TokenExpiry>>, String> {
    let path = token_expiry_path().ok_or("could not determine token-expiry path")?;
    read_token_expiries_cached_from(&path)
}

fn write_token_expiries_checked(
    path: &Path,
    expiries: &HashMap<String, TokenExpiry>,
    write: HomeWrite,
) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        prepare_lpm_home_for(parent, write)?;
    }
    let json =
        serde_json::to_string_pretty(expiries).map_err(|error| format!("json error: {error}"))?;
    lpm_common::write_file_atomic_with_options(
        path,
        json,
        lpm_common::AtomicWriteOptions::new()
            .owner_only()
            .sync_file()
            .sync_parent(),
    )
    .map_err(|error| format!("write error: {error}"))
}

fn mutate_token_expiries(
    write: HomeWrite,
    mutation: impl FnOnce(&mut HashMap<String, TokenExpiry>) -> bool,
) -> Result<(), String> {
    let path = token_expiry_path().ok_or("could not determine token-expiry path")?;
    let lock_path = token_expiry_lock_path()?;
    lpm_common::paths::with_exclusive_lock(lock_path, || {
        let mut expiries = read_token_expiries_checked_from(&path)
            .map_err(lpm_common::LpmError::CredentialStorage)?;
        if mutation(&mut expiries) {
            write_token_expiries_checked(&path, &expiries, write)
                .map_err(lpm_common::LpmError::CredentialStorage)?;
            invalidate_token_expiry_cache();
        }
        Ok(())
    })
    .map_err(credential_storage_error_message)
}

/// Read stored token expiry data.
pub fn read_token_expiries() -> std::collections::HashMap<String, TokenExpiry> {
    read_token_expiries_cached()
        .map(|expiries| (*expiries).clone())
        .unwrap_or_default()
}

/// Store a token expiry reminder.
pub fn set_token_expiry(registry: &str, expires: &str) {
    if let Err(error) = mutate_token_expiries(HomeWrite::Adds, |expiries| {
        let entry = expiries
            .entry(registry_key(registry).to_owned())
            .or_default();
        entry.expires = expires.to_string();
        entry.reminded_7d = false;
        entry.reminded_1d = false;
        entry.session_access_expires_at = None;
        true
    }) {
        tracing::warn!("failed to store token expiry: {error}");
    }
}

/// Store the precise expiry for a short-lived session access token.
pub fn set_session_access_token_expiry(registry: &str, expires_at: &str) {
    if let Err(error) = set_session_access_token_expiry_checked(registry, expires_at) {
        tracing::warn!("failed to store session access-token expiry: {error}");
    }
}

pub(crate) fn set_session_access_token_expiry_checked(
    registry: &str,
    expires_at: &str,
) -> Result<(), String> {
    mutate_token_expiries(HomeWrite::Adds, |expiries| {
        let entry = expiries
            .entry(registry_key(registry).to_owned())
            .or_default();
        entry.session_access_expires_at = Some(expires_at.to_string());
        entry.expires.clear();
        entry.reminded_7d = false;
        entry.reminded_1d = false;
        true
    })
}

fn session_access_token_expiry_in(
    expiries: &HashMap<String, TokenExpiry>,
    registry: &str,
) -> Option<lpm_common::Timestamp> {
    let expiry = expiries
        .get(registry_key(registry))?
        .session_access_expires_at
        .as_deref()?;

    lpm_common::Timestamp::parse_rfc3339(expiry).ok()
}

fn session_access_token_expiry(registry: &str) -> Option<lpm_common::Timestamp> {
    let expiries = read_token_expiries_cached().ok()?;
    session_access_token_expiry_in(&expiries, registry)
}

/// Returns true when a stored session access token is already expired.
pub fn is_session_access_token_expired(registry: &str) -> bool {
    session_access_token_expiry(registry)
        .is_some_and(|expiry| expiry <= lpm_common::Timestamp::now())
}

/// Returns true when a stored session access token should be refreshed.
/// Missing metadata is treated as refresh-needed so older stored sessions self-heal.
pub fn should_refresh_session_access_token(registry: &str) -> bool {
    session_access_token_expiry(registry).is_none_or(|expiry| {
        expiry <= lpm_common::Timestamp::now() + lpm_common::timestamp::Duration::minutes(5)
    })
}

/// Returns true when local session-expiry metadata indicates a proactive
/// refresh is needed — either the cached access token is already expired or
/// the local metadata file is corrupted and cannot be trusted.
pub fn session_needs_proactive_refresh(registry: &str) -> bool {
    match read_token_expiries_cached() {
        Ok(expiries) => session_access_token_expiry_in(&expiries, registry)
            .is_some_and(|expiry| expiry <= lpm_common::Timestamp::now()),
        Err(_) => token_expiry_path().is_some(),
    }
}

/// Returns true if the local session-expiry metadata exists but cannot be read
/// as a complete metadata map. Missing metadata is not corruption.
pub fn session_metadata_corrupted() -> bool {
    session_metadata_corruption_error().is_some()
}

fn session_metadata_corruption_error() -> Option<String> {
    let path = token_expiry_path()?;
    read_token_expiries_cached_from(&path).err()
}

/// Remove a token expiry reminder (called on logout).
pub fn clear_token_expiry(registry: &str) {
    if let Err(error) = clear_token_expiry_checked(registry) {
        tracing::warn!("failed to clear token expiry: {error}");
    }
}

/// Remove token-expiry metadata and report storage failures to the caller.
pub fn clear_token_expiry_checked(registry: &str) -> Result<(), String> {
    mutate_token_expiries(HomeWrite::AddsNothing, |expiries| {
        expiries.remove(registry_key(registry)).is_some()
    })
}

/// Check token expiries and return warnings for tokens expiring soon.
pub fn check_token_expiry_warnings() -> Vec<String> {
    let expiries = read_token_expiries();
    let now = lpm_common::Timestamp::now().date();
    let mut warnings = Vec::new();

    for (registry, expiry) in &expiries {
        if let Some(exp_date) = lpm_common::timestamp::parse_date(&expiry.expires) {
            let days_left = (exp_date - now).whole_days();
            if days_left < 0 {
                warnings.push(format!(
                    "{registry} token expired {} days ago — run `lpm login --{}`",
                    -days_left,
                    registry_to_flag(registry)
                ));
            } else if days_left <= 1 && !expiry.reminded_1d {
                warnings.push(format!(
                    "{registry} token expires tomorrow — run `lpm login --{}`",
                    registry_to_flag(registry)
                ));
            } else if days_left <= 7 && !expiry.reminded_7d {
                warnings.push(format!(
                    "{registry} token expires in {days_left} days — run `lpm login --{}`",
                    registry_to_flag(registry)
                ));
            }
        }
    }
    warnings
}

fn registry_to_flag(registry: &str) -> &str {
    match registry {
        "npmjs.org" => "npm",
        "github.com" => "github",
        "gitlab.com" => "gitlab",
        _ => "npm",
    }
}

/// Token metadata record (expiry + preferences).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, Default)]
pub struct TokenExpiry {
    pub expires: String,
    pub reminded_7d: bool,
    pub reminded_1d: bool,
    /// Whether the account requires OTP/2FA for publish operations.
    #[serde(default)]
    pub otp_required: bool,
    /// Exact expiry timestamp for short-lived session access tokens.
    #[serde(default)]
    pub session_access_expires_at: Option<String>,
}

/// Check if a registry has OTP/2FA enabled (set during login).
pub fn is_otp_required(registry: &str) -> bool {
    read_token_expiries()
        .get(registry_key(registry))
        .is_some_and(|e| e.otp_required)
}

/// Set the OTP/2FA preference for a registry.
pub fn set_otp_required(registry: &str, required: bool) {
    if let Err(error) = mutate_token_expiries(HomeWrite::Adds, |expiries| {
        let entry = expiries
            .entry(registry_key(registry).to_owned())
            .or_default();
        entry.otp_required = required;
        true
    }) {
        tracing::warn!("failed to store OTP requirement: {error}");
    }
}

// ─── Refresh Token Storage ──────────────────────
// Uses the same keychain + encrypted-file path as the main token.
// Separate account prefix to avoid collision.

const REFRESH_ACCOUNT_PREFIX: &str = "lpm-refresh";

fn scoped_refresh_account(registry_url: &str) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(registry_key(registry_url).as_bytes());
    format!("{}:{}", REFRESH_ACCOUNT_PREFIX, hex::encode(&hash[..8]))
}

pub(crate) fn session_lock_path(registry_url: &str) -> Result<PathBuf, String> {
    use sha2::{Digest, Sha256};

    let hash = Sha256::digest(registry_key(registry_url).as_bytes());
    let lpm_dir = lpm_dir()?;
    let lock_dir = lpm_dir.join("locks");
    std::fs::create_dir_all(&lock_dir).map_err(|error| format!("lock mkdir error: {error}"))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        std::fs::set_permissions(&lpm_dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|error| format!("lpm directory permissions error: {error}"))?;
        std::fs::set_permissions(&lock_dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|error| format!("lock directory permissions error: {error}"))?;

        let path = lock_dir.join(format!("auth-session-{}.lock", hex::encode(&hash[..16])));
        std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(&path)
            .map_err(|error| format!("lock file create error: {error}"))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .map_err(|error| format!("lock file permissions error: {error}"))?;
        Ok(path)
    }

    #[cfg(not(unix))]
    {
        Ok(lock_dir.join(format!("auth-session-{}.lock", hex::encode(&hash[..16]))))
    }
}

/// Validate the credentials and expiry required for a refresh-backed session.
pub fn validate_refresh_backed_session(
    access_token: &str,
    refresh_token: &str,
    expires_at: &str,
) -> Result<(), String> {
    if access_token.trim().is_empty() || refresh_token.trim().is_empty() {
        return Err("session response contained an empty credential".to_string());
    }
    let expiry = lpm_common::Timestamp::parse_rfc3339(expires_at)
        .map_err(|error| format!("invalid session access-token expiry: {error}"))?;
    if expiry <= lpm_common::Timestamp::now() {
        return Err("session access-token expiry is not in the future".to_string());
    }
    Ok(())
}

pub(crate) fn persist_refresh_backed_session_unlocked(
    registry: &str,
    access_token: &str,
    refresh_token: &str,
    expires_at: &str,
) -> Result<AuthStorageStatus, String> {
    validate_refresh_backed_session(access_token, refresh_token, expires_at)?;
    read_token_expiries_checked()?;

    // The replacement refresh token is the recovery credential after the
    // server consumes its predecessor, so it must become durable first.
    let refresh_backend = set_refresh_token_with_backend(registry, refresh_token)?;
    let access_backend = set_token_with_backend(registry, access_token)?;
    set_session_access_token_expiry_checked(registry, expires_at)?;

    Ok(AuthStorageStatus::from_backends(
        Some(access_backend),
        Some(refresh_backend),
    ))
}

/// Store a complete refresh-backed session under the same per-registry lock
/// used by silent refreshes.
pub fn store_refresh_backed_session<'fut>(
    registry: &'fut str,
    access_token: &'fut str,
    refresh_token: &'fut str,
    expires_at: &'fut str,
) -> lpm_common::BoxFuture<'fut, Result<AuthStorageStatus, lpm_common::LpmError>> {
    Box::pin(async move {
        validate_refresh_backed_session(access_token, refresh_token, expires_at)
            .map_err(lpm_common::LpmError::Registry)?;
        let lock_path = session_lock_path(registry).map_err(|error| {
            lpm_common::LpmError::CredentialStorage(format!(
                "failed to resolve session lock: {error}"
            ))
        })?;

        lpm_common::paths::with_exclusive_lock_async(lock_path, async {
            persist_refresh_backed_session_unlocked(
                registry,
                access_token,
                refresh_token,
                expires_at,
            )
            .map_err(|error| {
                lpm_common::LpmError::CredentialStorage(format!(
                    "failed to store refresh session: {error}"
                ))
            })
        })
        .await
    })
}

/// Store a rotated access token only while the submitted credential is still current.
/// Preserve the refresh credential and MFA preferences, and report metadata failures.
pub fn store_rotated_access_token_if_current<'fut>(
    registry: &'fut str,
    submitted_bearer: &'fut str,
    replacement: &'fut str,
    expires_at: Option<&'fut str>,
) -> lpm_common::BoxFuture<'fut, Result<AuthStorageStatus, lpm_common::LpmError>> {
    Box::pin(async move {
        let parsed_expiry = expires_at
            .map(lpm_common::Timestamp::parse_rfc3339)
            .transpose()
            .map_err(|_| lpm_common::LpmError::Registry("invalid token rotation expiry".into()))?;
        if replacement.trim().is_empty() {
            return Err(lpm_common::LpmError::Registry(
                "invalid token rotation credential or expiry".into(),
            ));
        }
        let lock_path =
            session_lock_path(registry).map_err(lpm_common::LpmError::CredentialStorage)?;
        lpm_common::paths::with_exclusive_lock_async(lock_path, async {
        with_credential_store_lock(|| -> Result<_, String> {
            let current = get_stored_credential_with_backend_unlocked(registry, CredentialKind::Access, || {})?;
            if current.is_none_or(|credential| credential.token != submitted_bearer) {
                return Err("local credentials changed during rotation; the newer login or logout was preserved".into());
            }
            let refresh = get_stored_credential_with_backend_unlocked(registry, CredentialKind::Refresh, || {})?;
            if refresh.is_some() && expires_at.is_none() {
                return Err("a refresh-backed session requires an access-token expiry".into());
            }
            read_token_expiries_checked()?;
            let access_backend = set_credential_with_keychain_writer_unlocked(
                registry, CredentialKind::Access, replacement,
                || set_token_in_keychain(registry, replacement),
            )?;
            mutate_token_expiries(HomeWrite::Adds, |expiries| {
                let entry = expiries.entry(registry_key(registry).to_owned()).or_default();
                entry.reminded_7d = false;
                entry.reminded_1d = false;
                if refresh.is_some() {
                    entry.expires.clear();
                    entry.session_access_expires_at = expires_at.map(str::to_owned);
                } else {
                    entry.expires = parsed_expiry.map(|expiry| expiry.date().to_string()).unwrap_or_default();
                    entry.session_access_expires_at = None;
                }
                true
            })?;
            Ok(AuthStorageStatus::from_backends(Some(access_backend), refresh.map(|credential| credential.backend)))
        }).map_err(|error| lpm_common::LpmError::CredentialStorage(format!(
            "the Registry rotated the token, but local persistence did not complete: {error}. Run `lpm whoami` to check the current session; sign in again if needed"
        )))
    }).await
    })
}

/// Store a refresh token for a registry (keychain first, encrypted file fallback).
pub fn set_refresh_token(registry: &str, token: &str) -> Result<(), String> {
    set_refresh_token_with_backend(registry, token).map(|_| ())
}

pub fn set_refresh_token_with_backend(
    registry: &str,
    token: &str,
) -> Result<AuthStorageBackend, String> {
    let account = scoped_refresh_account(registry);
    set_credential_with_backend(registry, CredentialKind::Refresh, token, || {
        set_password_in_keychain_account(&account, token)
    })
}

/// Get the stored refresh token for a registry.
pub fn get_refresh_token(registry: &str) -> Option<String> {
    get_stored_credential_with_backend(registry, CredentialKind::Refresh, || {})
        .map(|stored| stored.token)
}

pub(crate) fn get_refresh_token_with_interaction_notice(
    registry: &str,
    notice: impl FnOnce(),
) -> Result<Option<String>, CredentialReadError> {
    get_stored_credential_with_backend_result(registry, CredentialKind::Refresh, notice)
        .map(|stored| stored.map(|credential| credential.token))
}

/// Check whether a refresh token is stored for the given registry.
pub fn has_refresh_token(registry: &str) -> bool {
    match has_refresh_token_checked(registry) {
        Ok(present) => present,
        Err(error) => {
            tracing::warn!("stored refresh credential presence unavailable: {error}");
            false
        }
    }
}

/// Check for a stored refresh token without hiding secure-storage failures.
pub fn has_refresh_token_checked(registry: &str) -> Result<bool, String> {
    get_stored_credential_with_backend_result(registry, CredentialKind::Refresh, || {})
        .map(|credential| credential.is_some())
        .map_err(String::from)
}

/// Clear the stored refresh token for a registry.
pub fn clear_refresh_token(registry: &str) -> Result<(), String> {
    let account = scoped_refresh_account(registry);
    clear_stored_credential(registry, CredentialKind::Refresh, || {
        clear_password_from_keychain_account(&account)
    })
}

/// Parse the npm auth token from `.npmrc` files.
///
/// Merges npm's global, user, and project layers in precedence order.
fn parse_npmrc_token() -> Result<Option<String>, String> {
    let home = lpm_common::npm_home_dir();
    let user_path = lpm_common::npm_user_config_path(home.as_deref());
    let user_layer = user_path
        .as_deref()
        .map(read_npmrc_file_layer)
        .transpose()?
        .flatten();
    let user_content = user_layer.as_ref().and_then(|(bytes, metadata)| {
        std::str::from_utf8(bytes)
            .ok()
            .map(|content| (content, metadata))
    });
    let global_path =
        lpm_common::npm_global_config_path_from_user_config(home.as_deref(), user_content);
    let mut token = None;
    if let Some(layer_value) = parse_npmrc_file_assignment(&global_path)? {
        token = layer_value;
    }
    if let (Some(path), Some((bytes, metadata))) = (user_path.as_deref(), user_layer)
        && let Some(layer_value) = parse_npmrc_opened_assignment(path, &bytes, &metadata)?
    {
        token = layer_value;
    }
    if let Ok(cwd) = std::env::current_dir()
        && let Some(project_npmrc) = npm_project_npmrc(&cwd, home.as_deref())
        && let Some(layer_value) = parse_npmrc_file_assignment(&project_npmrc)?
    {
        token = layer_value;
    }
    Ok(token)
}

fn npm_project_npmrc(
    cwd: &std::path::Path,
    home: Option<&std::path::Path>,
) -> Option<std::path::PathBuf> {
    let project = lpm_workspace::find_project_root(cwd).unwrap_or_else(|| cwd.to_path_buf());
    if home.is_some_and(|home| home == project) {
        return None;
    }
    let selected = lpm_workspace::find_workspace_root(&project)
        .ok()
        .flatten()
        .unwrap_or(project);
    Some(selected.join(".npmrc"))
}

/// Parse a single .npmrc file for the npm registry auth token.
///
/// On Unix, refuses to surface the token when group or other permission bits
/// are set. The content and mode come from the same opened file descriptor.
#[cfg(test)]
fn parse_npmrc_file(path: &std::path::Path) -> Result<Option<String>, String> {
    Ok(parse_npmrc_file_assignment(path)?.flatten())
}

fn parse_npmrc_file_assignment(path: &std::path::Path) -> Result<Option<Option<String>>, String> {
    let Some((bytes, file_metadata)) = read_npmrc_file_layer(path)? else {
        return Ok(None);
    };
    parse_npmrc_opened_assignment(path, &bytes, &file_metadata)
}

fn read_npmrc_file_layer(
    path: &std::path::Path,
) -> Result<Option<(Vec<u8>, std::fs::Metadata)>, String> {
    match lpm_common::read_regular_file_capped_with_metadata(
        path,
        lpm_common::NPMRC_FILE_SIZE_CAP_BYTES,
    ) {
        Ok(opened_file) => Ok(Some(opened_file)),
        Err(lpm_common::BoundedReadError::NotFound { .. }) => Ok(None),
        Err(error) => Err(error.to_string()),
    }
}

#[cfg_attr(not(unix), allow(unused_variables))]
fn parse_npmrc_opened_assignment(
    path: &std::path::Path,
    bytes: &[u8],
    file_metadata: &std::fs::Metadata,
) -> Result<Option<Option<String>>, String> {
    let content = std::str::from_utf8(bytes)
        .map_err(|error| format!("file {} is not valid UTF-8: {error}", path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let permissions = file_metadata.permissions();
        if !lpm_common::permissions_are_owner_only(&permissions) {
            tracing::warn!(
                ".npmrc at {} has mode {:04o}, which grants group or other access; \
                 refusing to use its auth token. Run `chmod 600 {}` to restore \
                 this credential source.",
                path.display(),
                permissions.mode() & 0o777,
                path.display(),
            );
            return Ok(None);
        }
    }

    let content = lpm_common::strip_utf8_bom_str(content);
    let mut warnings = Vec::new();
    let settings =
        lpm_common::parse_npmrc_ini_settings(content, &path.display().to_string(), &mut warnings);
    for warning in warnings {
        tracing::warn!("{warning}");
    }
    let mut assignment = None;
    for setting in settings {
        let key = lpm_common::interpolate_npmrc_env(&setting.key, &|name| std::env::var(name).ok())
            .map_err(|error| {
                format!(
                    "{}: npm config key interpolation failed: {error}",
                    path.display()
                )
            })?;
        if setting.is_array || !is_npmjs_token_key(key.as_ref()) {
            continue;
        }
        if let Some(raw_value) = setting.values.last() {
            let value = lpm_common::interpolate_npmrc_env(raw_value.value.as_ref(), &|name| {
                std::env::var(name).ok()
            })
            .map_err(|error| {
                format!(
                    "{}:{}: npm config value interpolation failed: {error}",
                    path.display(),
                    raw_value.line
                )
            })?;
            let value = value.trim();
            assignment = Some((!value.is_empty()).then(|| value.to_string()));
        }
    }

    Ok(assignment)
}

fn is_npmjs_token_key(key: &str) -> bool {
    let Some(scoped) = key.strip_prefix("//") else {
        return false;
    };
    let Some((scope, attribute)) = scoped.rsplit_once(':') else {
        return false;
    };
    if attribute != "_authToken" {
        return false;
    }
    let normalized_scope = scope.trim_end_matches('/');
    !normalized_scope.contains('/') && normalized_scope.eq_ignore_ascii_case("registry.npmjs.org")
}

// The 24h `should_revalidate_token` / `mark_token_validated` /
// `clear_token_validation_marker` helpers were retired. Session health is
// now verified passively by authenticated work going through
// `SessionManager`. The `~/.lpm/.token-check` marker file may still exist
// on user machines — it is harmless and cleaned up by `clear_login_state`.

// ─── Keychain ──────────────────────────────────────────────────────

fn scoped_account(registry_url: &str) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(registry_key(registry_url).as_bytes());
    format!("{}:{}", KEYCHAIN_ACCOUNT_PREFIX, hex::encode(&hash[..8]))
}

fn keychain_service() -> std::borrow::Cow<'static, str> {
    #[cfg(test)]
    {
        if let Ok(service) = std::env::var(KEYCHAIN_SERVICE_TEST_ENV)
            && !service.is_empty()
        {
            return std::borrow::Cow::Owned(service);
        }
    }

    std::borrow::Cow::Owned(lpm_common::credential_service(KEYCHAIN_SERVICE))
}

fn read_keychain_credential_interactively(account: &str) -> KeychainCredentialProbe {
    if use_file_auth_backend().unwrap_or(false) {
        return KeychainCredentialProbe::NotFound;
    }

    let service = keychain_service();

    #[cfg(target_os = "macos")]
    {
        keychain_probe_from_macos_lookup(
            get_password_from_macos_keychain_native(service.as_ref(), account),
            account,
            "interactive",
        )
    }

    #[cfg(not(target_os = "macos"))]
    {
        probe_keychain_credential(service.as_ref(), account)
    }
}

#[cfg(test)]
fn resolve_keychain_credential(
    probe: KeychainCredentialProbe,
    interactive_retry: impl FnOnce() -> KeychainCredentialProbe,
    fallback: impl FnOnce() -> Option<String>,
) -> Option<String> {
    match resolve_keychain_probe(probe, interactive_retry) {
        KeychainCredentialResolution::Found(token) => Some(token),
        KeychainCredentialResolution::NotFound => fallback(),
        KeychainCredentialResolution::Locked | KeychainCredentialResolution::Unavailable(_) => None,
    }
}

fn resolve_keychain_probe(
    probe: KeychainCredentialProbe,
    #[cfg_attr(not(any(target_os = "macos", test)), allow(unused_variables))]
    interactive_retry: impl FnOnce() -> KeychainCredentialProbe,
) -> KeychainCredentialResolution {
    match probe {
        KeychainCredentialProbe::Found(token) => KeychainCredentialResolution::Found(token),
        KeychainCredentialProbe::NotFound => KeychainCredentialResolution::NotFound,
        #[cfg(any(target_os = "macos", test))]
        KeychainCredentialProbe::InteractionRequired => {
            match interactive_retry() {
                KeychainCredentialProbe::Found(token) => KeychainCredentialResolution::Found(token),
                KeychainCredentialProbe::NotFound => KeychainCredentialResolution::NotFound,
                // LPM and the vault app store auth items WhenUnlockedThisDeviceOnly with
                // no access control, so nothing about them needs a prompt. A refusal
                // that survives a read allowed to interact means the keybag is locked.
                KeychainCredentialProbe::InteractionRequired => {
                    KeychainCredentialResolution::Locked
                }
                KeychainCredentialProbe::Failed(detail) => {
                    KeychainCredentialResolution::Unavailable(detail)
                }
            }
        }
        KeychainCredentialProbe::Failed(detail) => {
            KeychainCredentialResolution::Unavailable(detail)
        }
    }
}

#[cfg(target_os = "macos")]
fn probe_keychain_credential(service: &str, account: &str) -> KeychainCredentialProbe {
    keychain_probe_from_macos_lookup(
        get_password_from_macos_keychain_noninteractive(service, account),
        account,
        "noninteractive",
    )
}

#[cfg(target_os = "macos")]
fn keychain_probe_from_macos_lookup(
    lookup: MacosKeychainLookup,
    account: &str,
    mode: &str,
) -> KeychainCredentialProbe {
    match lookup {
        MacosKeychainLookup::Found(token) => KeychainCredentialProbe::Found(token),
        MacosKeychainLookup::NotFound => KeychainCredentialProbe::NotFound,
        MacosKeychainLookup::InteractionRequired => {
            tracing::debug!(
                "{mode} Security.framework keychain lookup for {account} was refused with OSStatus {ERR_SEC_INTERACTION_NOT_ALLOWED}"
            );
            KeychainCredentialProbe::InteractionRequired
        }
        MacosKeychainLookup::Failed(error) => {
            let detail = macos_keychain::describe(error);
            tracing::debug!(
                "{mode} Security.framework keychain lookup failed for {account}: {detail}"
            );
            KeychainCredentialProbe::Failed(detail)
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn probe_keychain_credential(service: &str, account: &str) -> KeychainCredentialProbe {
    match lpm_keyring::entry(service, account).and_then(|entry| entry.get_password()) {
        Ok(token) if !token.trim().is_empty() => KeychainCredentialProbe::Found(token),
        Ok(_) | Err(lpm_keyring::Error::NoEntry) => KeychainCredentialProbe::NotFound,
        Err(error) => {
            tracing::debug!("keychain lookup failed for {account}: {error}");
            KeychainCredentialProbe::Failed(error.to_string())
        }
    }
}

fn set_password_in_keychain_account(account: &str, token: &str) -> Result<(), String> {
    if use_file_auth_backend()? {
        return Err("keychain disabled by key-storage=file".to_string());
    }

    let service = keychain_service();

    #[cfg(target_os = "macos")]
    {
        set_password_in_macos_keychain(service.as_ref(), account, token)
    }

    #[cfg(not(target_os = "macos"))]
    {
        let entry = lpm_keyring::entry(service.as_ref(), account)
            .map_err(|e| format!("keychain error: {e}"))?;
        entry
            .set_password(token)
            .map_err(|e| format!("keychain write error: {e}"))
    }
}

#[cfg(target_os = "macos")]
fn macos_lookup(
    service: &str,
    account: &str,
    scope: macos_keychain::Scope,
    interactive: bool,
) -> MacosKeychainLookup {
    match macos_keychain::read(service, account, scope, interactive) {
        Ok(Some(token)) => MacosKeychainLookup::Found(token),
        Ok(None) => MacosKeychainLookup::NotFound,
        Err(error) if error.code() == ERR_SEC_INTERACTION_NOT_ALLOWED => {
            MacosKeychainLookup::InteractionRequired
        }
        Err(error) => MacosKeychainLookup::Failed(error),
    }
}

#[cfg(target_os = "macos")]
fn get_password_from_macos_keychain_native(service: &str, account: &str) -> MacosKeychainLookup {
    macos_lookup(service, account, macos_keychain::Scope::Shared, true)
}

#[cfg(target_os = "macos")]
fn get_password_from_macos_keychain_noninteractive(
    service: &str,
    account: &str,
) -> MacosKeychainLookup {
    macos_lookup(service, account, macos_keychain::Scope::Shared, false)
}

#[cfg(all(target_os = "macos", test))]
fn token_from_keychain_password(password: Vec<u8>) -> Option<String> {
    String::from_utf8(password)
        .ok()
        .map(|token| token.trim().to_string())
        .filter(|token| !token.is_empty())
}

#[cfg(target_os = "macos")]
fn set_password_in_macos_keychain(service: &str, account: &str, token: &str) -> Result<(), String> {
    macos_keychain::write(service, account, token)
        .map_err(|error| format!("shared Keychain write failed: {error}"))
}

#[cfg(target_os = "macos")]
fn clear_password_from_macos_keychain(service: &str, account: &str) -> Result<(), String> {
    let shared = macos_keychain::delete(service, account, macos_keychain::Scope::Shared);
    let legacy = macos_keychain::delete(service, account, macos_keychain::Scope::Legacy);
    shared
        .and(legacy)
        .map_err(|error| format!("Keychain delete failed: {error}"))
}

fn clear_password_from_keychain_account_with(
    account: &str,
    delete_from_keychain: impl FnOnce(&str) -> Result<(), String>,
) -> Result<(), String> {
    let best_effort_file_mode =
        !clearing_active_keychain_authority() && use_file_auth_backend().unwrap_or(false);
    match delete_from_keychain(account) {
        Ok(()) => Ok(()),
        Err(err) if best_effort_file_mode => {
            tracing::debug!(
                "best-effort OS keyring delete unavailable in file key-storage mode for {account}: {err}"
            );
            Ok(())
        }
        Err(err) => Err(err),
    }
}

fn clear_password_from_keychain_account(account: &str) -> Result<(), String> {
    if force_file_auth() {
        return Ok(());
    }

    let service = keychain_service();
    clear_password_from_keychain_account_with(account, |account| {
        #[cfg(target_os = "macos")]
        {
            clear_password_from_macos_keychain(service.as_ref(), account)
        }

        #[cfg(not(target_os = "macos"))]
        {
            let entry = lpm_keyring::entry(service.as_ref(), account)
                .map_err(|e| format!("keychain error: {e}"))?;
            match entry.delete_credential() {
                Ok(()) => Ok(()),
                Err(lpm_keyring::Error::NoEntry) => Ok(()),
                Err(e) => Err(format!("keychain delete error: {e}")),
            }
        }
    })
}

fn set_token_in_keychain(registry_url: &str, token: &str) -> Result<(), String> {
    let account = scoped_account(registry_url);
    set_password_in_keychain_account(&account, token)
}

fn clear_token_from_keychain(registry_url: &str) -> Result<(), String> {
    let account = scoped_account(registry_url);
    clear_password_from_keychain_account(&account)
}

// ─── Encrypted File ────────────────────────────────────────────────

/// The LPM root, `$LPM_HOME` or `~/.lpm`, which holds login state.
fn lpm_dir() -> Result<PathBuf, String> {
    lpm_common::LpmRoot::from_env()
        .map(|root| root.root().to_path_buf())
        .map_err(|error| format!("could not determine the LPM home: {error}"))
}

/// What a write leaves in the LPM home's login state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HomeWrite {
    /// Login state the home didn't hold.
    Adds,
    /// Nothing the home didn't hold: less login state, as logging out leaves
    /// it, or another record of a credential it holds.
    AddsNothing,
}

/// Creates `directory`, the LPM home, and keeps it out of git, before
/// login state is written there. A home in a repository that it can't be
/// kept out of is refused.
fn prepare_lpm_home(directory: &Path) -> Result<(), String> {
    prepare_lpm_home_for(directory, HomeWrite::Adds)
}

/// [`prepare_lpm_home`] for a credential or the key that encrypts the
/// credential file, which must not go where anyone using the computer could
/// read them, as on a drive that keeps no file permissions.
fn prepare_lpm_home_for_secrets(directory: &Path) -> Result<(), String> {
    prepare_lpm_home(directory)?;
    lpm_common::keep_lpm_home_private(directory).map_err(|reason| {
        format!(
            "{reason}, so LPM won't save login credentials there; point LPM_HOME at a folder on an NTFS drive"
        )
    })
}

/// [`prepare_lpm_home`] for a write that may add nothing: that goes ahead in
/// a home git could commit, so logging out still removes what the home
/// holds.
fn prepare_lpm_home_for(directory: &Path, write: HomeWrite) -> Result<(), String> {
    std::fs::create_dir_all(directory).map_err(|error| format!("mkdir error: {error}"))?;
    match lpm_common::keep_lpm_home_ignored(directory) {
        Ok(()) => Ok(()),
        Err(reason) if write == HomeWrite::AddsNothing => {
            tracing::debug!("{reason}");
            Ok(())
        }
        Err(reason) => Err(format!(
            "{reason}, so git could commit the login state saved there; point LPM_HOME at a directory of its own"
        )),
    }
}

fn credentials_path() -> Result<PathBuf, String> {
    Ok(lpm_dir()?.join(".credentials"))
}

const AUTH_KEY_PREFIX: &str = "raw:";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AuthKeySource {
    Keyring,
    File,
}

struct AuthKeyMaterial {
    value: String,
    source: AuthKeySource,
}

fn select_auth_key_material(
    keyring_probe: Result<Option<String>, String>,
    file_probe: Result<Option<String>, String>,
    has_credentials: bool,
    authenticates_credentials: impl Fn(&str, AuthKeySource) -> bool,
    remove_file_key: impl FnOnce() -> Result<(), String>,
) -> Result<Option<AuthKeyMaterial>, String> {
    let file_value = file_probe?;
    let keyring_value = match keyring_probe {
        Ok(value) => value,
        Err(error) => {
            // A keyring outage must not disable an authenticated file store. Token
            // authority and revocation are checked separately after decryption.
            if let Some(value) = file_value {
                if authenticates_credentials(&value, AuthKeySource::File) {
                    return Ok(Some(AuthKeyMaterial {
                        value,
                        source: AuthKeySource::File,
                    }));
                }
            } else if !has_credentials {
                return Ok(None);
            }
            return Err(error);
        }
    };
    match (keyring_value, file_value) {
        (Some(keyring), Some(file)) => {
            let keyring_authenticates = authenticates_credentials(&keyring, AuthKeySource::Keyring);
            let file_authenticates = authenticates_credentials(&file, AuthKeySource::File);
            match (keyring_authenticates, file_authenticates) {
                (true, false) => {
                    let _ = remove_file_key();
                    Ok(Some(AuthKeyMaterial {
                        value: keyring,
                        source: AuthKeySource::Keyring,
                    }))
                }
                (false, true) => Ok(Some(AuthKeyMaterial {
                    value: file,
                    source: AuthKeySource::File,
                })),
                (true, true) if keyring == file || !has_credentials => {
                    let _ = remove_file_key();
                    Ok(Some(AuthKeyMaterial {
                        value: keyring,
                        source: AuthKeySource::Keyring,
                    }))
                }
                (true, true) => Err(
                    "multiple auth data keys authenticate the credential store; refusing cleanup"
                        .to_owned(),
                ),
                (false, false) => Err(
                    "neither auth data key authenticates the credential store; refusing cleanup"
                        .to_owned(),
                ),
            }
        }
        (Some(value), None)
            if !has_credentials || authenticates_credentials(&value, AuthKeySource::Keyring) =>
        {
            Ok(Some(AuthKeyMaterial {
                value,
                source: AuthKeySource::Keyring,
            }))
        }
        (None, Some(value))
            if !has_credentials || authenticates_credentials(&value, AuthKeySource::File) =>
        {
            Ok(Some(AuthKeyMaterial {
                value,
                source: AuthKeySource::File,
            }))
        }
        (Some(_), None) | (None, Some(_)) => {
            Err("the available auth data key does not authenticate the credential store".to_owned())
        }
        (None, None) if has_credentials => {
            Err("the credential store exists but no auth data key is available".to_owned())
        }
        (None, None) => Ok(None),
    }
}

fn encode_auth_key(key: &[u8; 32]) -> String {
    format!("{AUTH_KEY_PREFIX}{}", hex::encode(key))
}

fn decode_auth_key(value: &str) -> Result<[u8; 32], String> {
    let encoded = value
        .strip_prefix(AUTH_KEY_PREFIX)
        .ok_or_else(|| "auth data key has an unsupported format".to_owned())?;
    let bytes =
        hex::decode(encoded).map_err(|error| format!("auth data key is not valid hex: {error}"))?;
    if bytes.len() != 32 {
        return Err(format!(
            "auth data key has invalid length {} (expected 32 bytes)",
            bytes.len()
        ));
    }
    let mut key = [0_u8; 32];
    key.copy_from_slice(&bytes);
    Ok(key)
}

fn write_file_auth_key(key_path: &Path, value: &str) -> Result<(), String> {
    let directory = key_path
        .parent()
        .ok_or_else(|| "auth data-key path has no parent".to_owned())?;
    prepare_lpm_home_for_secrets(directory)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))
            .map_err(|error| format!("permissions error: {error}"))?;
    }
    lpm_common::write_file_atomic_with_options(
        key_path,
        value,
        lpm_common::AtomicWriteOptions::new()
            .owner_only()
            .sync_file()
            .sync_parent(),
    )
    .map_err(|error| format!("failed to write key file: {error}"))
}

#[cfg(test)]
fn get_auth_key_material() -> Result<AuthKeyMaterial, String> {
    let key_path = lpm_dir()?.join(".key");

    if key_path.exists() {
        let value =
            lpm_common::read_text_file_capped(&key_path, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
                .map_err(|error| format!("failed to read key file: {error}"))?;
        return Ok(AuthKeyMaterial {
            value,
            source: AuthKeySource::File,
        });
    }

    let mut key = [0_u8; 32];
    rand::rng().fill_bytes(&mut key);
    let value = encode_auth_key(&key);
    write_file_auth_key(&key_path, &value)?;
    Ok(AuthKeyMaterial {
        value,
        source: AuthKeySource::File,
    })
}

#[cfg(not(test))]
fn get_auth_key_material() -> Result<AuthKeyMaterial, String> {
    const KEY_SERVICE: &str = "dev.lpm.credentials-key";
    const KEY_ACCOUNT: &str = "encryption-key";

    let key_path = lpm_dir()?.join(".key");

    let use_file = use_file_auth_backend()?;
    let keyring_probe = if use_file {
        Ok(None)
    } else {
        #[cfg(target_os = "macos")]
        let _lock = lpm_common::platform::macos_keychain_operation_lock();
        match lpm_keyring::entry(&lpm_common::credential_service(KEY_SERVICE), KEY_ACCOUNT)
            .and_then(|entry| entry.get_password())
        {
            Ok(value) => Ok(Some(value)),
            Err(lpm_keyring::Error::NoEntry) => Ok(None),
            Err(error) => Err(format!("failed to read native auth data key: {error}")),
        }
    };
    let file_value = if key_path.exists() {
        Some(
            lpm_common::read_text_file_capped(&key_path, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
                .map_err(|error| format!("failed to read key file: {error}"))?,
        )
    } else {
        None
    };
    let credentials = match credentials_path() {
        Ok(path) if path.exists() => Some(
            lpm_common::read_text_file_capped(&path, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
                .map_err(|error| format!("failed to read credential store: {error}"))?,
        ),
        Ok(_) => None,
        Err(error) => return Err(error),
    };
    if let Some(material) = select_auth_key_material(
        keyring_probe,
        Ok(file_value),
        credentials.is_some(),
        |candidate, source| {
            let Ok(key) = decode_stored_auth_key(candidate, source) else {
                return false;
            };
            credentials
                .as_deref()
                .is_none_or(|encoded| decrypt_with_key(encoded.trim(), &key).is_ok())
        },
        || std::fs::remove_file(&key_path).map_err(|error| error.to_string()),
    )? {
        return Ok(material);
    }

    let mut key = [0_u8; 32];
    rand::rng().fill_bytes(&mut key);
    let value = encode_auth_key(&key);

    let keyring_ok = if use_file {
        false
    } else {
        #[cfg(target_os = "macos")]
        let _lock = lpm_common::platform::macos_keychain_operation_lock();
        lpm_keyring::entry(&lpm_common::credential_service(KEY_SERVICE), KEY_ACCOUNT)
            .and_then(|entry| entry.set_password(&value))
            .is_ok()
    };

    if keyring_ok {
        Ok(AuthKeyMaterial {
            value,
            source: AuthKeySource::Keyring,
        })
    } else {
        write_file_auth_key(&key_path, &value)?;
        Ok(AuthKeyMaterial {
            value,
            source: AuthKeySource::File,
        })
    }
}

fn derive_key() -> Result<[u8; 32], String> {
    let material = get_auth_key_material()?;
    decode_stored_auth_key(&material.value, material.source)
}

fn decode_stored_auth_key(value: &str, source: AuthKeySource) -> Result<[u8; 32], String> {
    if value.starts_with(AUTH_KEY_PREFIX) {
        return decode_auth_key(value);
    }
    if source == AuthKeySource::File {
        return legacy_key::decode(value, &lpm_dir()?);
    }
    Err("auth data key has an unsupported format".to_owned())
}

/// Encrypt a value with AES-256-GCM.
/// Output format: `{iv_base64}:{auth_tag_base64}:{ciphertext_base64}` (matches JS CLI).
fn encrypt(plaintext: &str) -> Result<String, String> {
    let key = derive_key()?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| format!("cipher init error: {e}"))?;

    let mut iv = [0u8; 12];
    rand::rng().fill_bytes(&mut iv);
    let nonce = <&Nonce<Aes256Gcm>>::from(&iv);

    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_bytes())
        .map_err(|e| format!("encryption error: {e}"))?;

    // AES-GCM appends the 16-byte auth tag to the ciphertext
    let tag_start = ciphertext.len() - 16;
    let (encrypted, auth_tag) = ciphertext.split_at(tag_start);

    Ok(format!(
        "{}:{}:{}",
        BASE64.encode(iv),
        BASE64.encode(auth_tag),
        BASE64.encode(encrypted)
    ))
}

/// Decrypt a value encrypted with `encrypt()`.
fn decrypt(encoded: &str) -> Result<String, String> {
    let key = derive_key()?;
    decrypt_with_key(encoded, &key)
}

fn decrypt_with_key(encoded: &str, key: &[u8; 32]) -> Result<String, String> {
    let parts: Vec<&str> = encoded.split(':').collect();
    if parts.len() != 3 {
        return Err("invalid encrypted format".to_string());
    }

    let iv = BASE64
        .decode(parts[0])
        .map_err(|e| format!("iv decode: {e}"))?;
    let auth_tag = BASE64
        .decode(parts[1])
        .map_err(|e| format!("tag decode: {e}"))?;
    let encrypted = BASE64
        .decode(parts[2])
        .map_err(|e| format!("data decode: {e}"))?;

    // AES-256-GCM requires exactly 12-byte nonce. If the IV is a different size
    // (e.g., 16 bytes from the JS CLI), this isn't our format.
    let nonce = <&Nonce<Aes256Gcm>>::try_from(iv.as_slice()).map_err(|_| {
        format!(
            "incompatible IV size: {} bytes (expected 12, possibly JS CLI format)",
            iv.len()
        )
    })?;

    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| format!("cipher init error: {e}"))?;

    // Reconstruct ciphertext + auth_tag (AES-GCM expects them concatenated)
    let mut combined = encrypted;
    combined.extend_from_slice(&auth_tag);

    let plaintext = cipher
        .decrypt(nonce, combined.as_slice())
        .map_err(|_| "decryption failed (wrong key or corrupted data)".to_string())?;

    String::from_utf8(plaintext).map_err(|e| format!("utf8 error: {e}"))
}

fn probe_token_from_file(registry_url: &str) -> EncryptedFileCredentialProbe {
    let path = match credentials_path() {
        Ok(path) => path,
        Err(error) => return EncryptedFileCredentialProbe::Unavailable(error),
    };
    let content =
        match lpm_common::read_text_file_capped(&path, lpm_common::STATE_FILE_SIZE_CAP_BYTES) {
            Ok(content) => content,
            Err(lpm_common::BoundedReadError::NotFound { .. }) => {
                return EncryptedFileCredentialProbe::NotFound;
            }
            Err(error) => {
                return EncryptedFileCredentialProbe::Unavailable(format!("read error: {error}"));
            }
        };
    let encrypted = content.trim();
    if encrypted.is_empty() {
        return EncryptedFileCredentialProbe::Unavailable("credential store is empty".to_owned());
    }

    let json = match decrypt(encrypted) {
        Ok(json) => json,
        Err(error) => {
            return EncryptedFileCredentialProbe::Unavailable(format!("decrypt error: {error}"));
        }
    };
    let store = match serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&json) {
        Ok(store) => store,
        Err(error) => {
            return EncryptedFileCredentialProbe::Unavailable(format!("JSON error: {error}"));
        }
    };
    match store.get(registry_url) {
        Some(serde_json::Value::String(token)) if !token.is_empty() => {
            EncryptedFileCredentialProbe::Found(token.clone())
        }
        None => EncryptedFileCredentialProbe::NotFound,
        Some(serde_json::Value::String(_)) => EncryptedFileCredentialProbe::Unavailable(
            "credential entry is an empty string".to_owned(),
        ),
        Some(_) => {
            EncryptedFileCredentialProbe::Unavailable("credential entry is not a string".to_owned())
        }
    }
}

/// Where a test has a file fallback fail once.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InjectedFallbackFailure {
    /// Recording the fallback as where the credential is.
    RecordingTheFallback,
    /// After the credential file is replaced, as a failed directory sync.
    AfterTheFileWrite,
}

#[cfg(test)]
thread_local! {
    static INJECTED_FALLBACK_FAILURE: std::cell::Cell<Option<InjectedFallbackFailure>> =
        const { std::cell::Cell::new(None) };
}

/// Fails once at `point` when a test asked for it there.
#[cfg(test)]
fn inject_fallback_failure(point: InjectedFallbackFailure) -> Result<(), String> {
    if INJECTED_FALLBACK_FAILURE.get() == Some(point) {
        INJECTED_FALLBACK_FAILURE.set(None);
        return Err(format!("injected failure: {point:?}"));
    }
    Ok(())
}

#[cfg(test)]
fn get_token_from_file(registry_url: &str) -> Option<String> {
    match probe_token_from_file(registry_url) {
        EncryptedFileCredentialProbe::Found(token) => Some(token),
        EncryptedFileCredentialProbe::NotFound => None,
        EncryptedFileCredentialProbe::Unavailable(error) => {
            tracing::debug!("encrypted credential read failed: {error}");
            None
        }
    }
}

fn set_token_in_file(registry_url: &str, token: &str) -> Result<(), String> {
    let path = credentials_path()?;

    // Read existing store (or create empty)
    let mut store: serde_json::Value = if path.exists() {
        let content =
            lpm_common::read_text_file_capped(&path, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
                .map_err(|e| format!("read error: {e}"))?;
        let encrypted = content.trim();
        if encrypted.is_empty() {
            return Err("credential store is empty".to_owned());
        } else {
            let decrypted = decrypt(encrypted)?;
            serde_json::from_str(&decrypted).map_err(|error| format!("json error: {error}"))?
        }
    } else {
        serde_json::json!({})
    };

    let object = store
        .as_object_mut()
        .ok_or_else(|| "credential store JSON must be an object".to_owned())?;
    object.insert(
        registry_url.to_owned(),
        serde_json::Value::String(token.to_owned()),
    );

    // Encrypt and write
    let json_str = serde_json::to_string(&store).map_err(|e| format!("json error: {e}"))?;
    let encrypted = encrypt(&json_str)?;

    prepare_lpm_home_for_secrets(&lpm_dir()?)?;
    lpm_common::write_file_atomic_with_options(
        &path,
        encrypted,
        lpm_common::AtomicWriteOptions::new()
            .owner_only()
            .sync_file()
            .sync_parent(),
    )
    .map_err(|e| format!("write error: {e}"))?;

    Ok(())
}

fn clear_token_from_file(registry_url: &str) -> Result<(), String> {
    let path = credentials_path()?;
    if !path.exists() {
        return Ok(());
    }

    let content = lpm_common::read_text_file_capped(&path, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
        .map_err(|e| format!("read error: {e}"))?;
    let encrypted = content.trim();
    if encrypted.is_empty() {
        return Err("credential store is empty".to_owned());
    }

    let json_str = decrypt(encrypted)?;
    let mut store: serde_json::Value =
        serde_json::from_str(&json_str).map_err(|error| format!("json error: {error}"))?;

    let removed = store
        .as_object_mut()
        .ok_or_else(|| "credential store JSON must be an object".to_owned())?
        .remove(registry_url)
        .is_some();
    if !removed {
        return Ok(());
    }

    if store.as_object().is_some_and(serde_json::Map::is_empty) {
        // No more tokens — remove the file
        std::fs::remove_file(&path).map_err(|e| format!("remove error: {e}"))?;
    } else {
        let json_str = serde_json::to_string(&store).map_err(|e| format!("json error: {e}"))?;
        let encrypted = encrypt(&json_str)?;
        lpm_common::write_file_atomic_with_options(
            &path,
            encrypted,
            lpm_common::AtomicWriteOptions::new()
                .owner_only()
                .sync_file()
                .sync_parent(),
        )
        .map_err(|e| format!("write error: {e}"))?;
    }

    Ok(())
}

#[cfg(test)]
mod test_env {
    //! Mirror of `lpm-cli`'s `test_env` module — a global env-var lock
    //! that prevents parallel tests from racing on `std::env::set_var`.
    //! Kept here so `lpm-auth` tests can run independently of `lpm-cli`.
    use std::ffi::OsString;
    use std::sync::{Mutex, MutexGuard};

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    pub(crate) fn lock_env() -> MutexGuard<'static, ()> {
        ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(crate) struct ScopedEnv {
        previous: Vec<(&'static str, Option<OsString>)>,
        _guard: MutexGuard<'static, ()>,
    }

    /// `vars` as the process applies them. Windows names a variable one way
    /// whatever its case, so there clearing `npm_config_userconfig` after
    /// setting `NPM_CONFIG_USERCONFIG`, two variables elsewhere, would undo
    /// the set; a clear of a name the same update sets is left out.
    pub(crate) fn applicable(
        vars: Vec<(&'static str, Option<OsString>)>,
    ) -> Vec<(&'static str, Option<OsString>)> {
        if !cfg!(windows) {
            return vars;
        }
        let set = vars
            .iter()
            .filter(|(_, value)| value.is_some())
            .map(|(key, _)| *key)
            .collect::<Vec<_>>();
        vars.into_iter()
            .filter(|(key, value)| {
                value.is_some() || !set.iter().any(|set| set.eq_ignore_ascii_case(key))
            })
            .collect()
    }

    impl ScopedEnv {
        pub(crate) fn set<I>(vars: I) -> Self
        where
            I: IntoIterator<Item = (&'static str, OsString)>,
        {
            Self::update(vars.into_iter().map(|(k, v)| (k, Some(v))))
        }

        pub(crate) fn update<I>(vars: I) -> Self
        where
            I: IntoIterator<Item = (&'static str, Option<OsString>)>,
        {
            let vars = applicable(vars.into_iter().collect());
            let guard = lock_env();
            let previous = vars
                .iter()
                .map(|(key, _)| (*key, std::env::var_os(key)))
                .collect();

            for (key, value) in &vars {
                unsafe {
                    match value {
                        Some(value) => std::env::set_var(key, value),
                        None => std::env::remove_var(key),
                    }
                }
            }

            Self {
                previous,
                _guard: guard,
            }
        }
    }

    impl Drop for ScopedEnv {
        fn drop(&mut self) {
            for (key, value) in self.previous.iter().rev() {
                unsafe {
                    match value {
                        Some(value) => std::env::set_var(key, value),
                        None => std::env::remove_var(key),
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

    #[test]
    fn test_env_keeps_a_set_its_other_spelling_would_clear_on_windows() {
        let applied = super::test_env::applicable(vec![
            ("NPM_CONFIG_USERCONFIG", Some("custom.npmrc".into())),
            ("npm_config_userconfig", None),
            ("npm_config_globalconfig", None),
        ]);
        let names = applied.iter().map(|(key, _)| *key).collect::<Vec<_>>();
        if cfg!(windows) {
            assert_eq!(names, ["NPM_CONFIG_USERCONFIG", "npm_config_globalconfig"]);
        } else {
            assert_eq!(
                names,
                [
                    "NPM_CONFIG_USERCONFIG",
                    "npm_config_userconfig",
                    "npm_config_globalconfig"
                ]
            );
        }
    }

    struct LocalEnvGuard {
        previous: Vec<(&'static str, Option<std::ffi::OsString>)>,
    }

    impl LocalEnvGuard {
        fn update<I>(vars: I) -> Self
        where
            I: IntoIterator<Item = (&'static str, Option<std::ffi::OsString>)>,
        {
            let vars = super::test_env::applicable(vars.into_iter().collect());
            let previous = vars
                .iter()
                .map(|(key, _)| (*key, std::env::var_os(key)))
                .collect();

            for (key, value) in &vars {
                unsafe {
                    match value {
                        Some(value) => std::env::set_var(key, value),
                        None => std::env::remove_var(key),
                    }
                }
            }

            Self { previous }
        }
    }

    impl Drop for LocalEnvGuard {
        fn drop(&mut self) {
            for (key, value) in self.previous.iter().rev() {
                unsafe {
                    match value {
                        Some(value) => std::env::set_var(key, value),
                        None => std::env::remove_var(key),
                    }
                }
            }
        }
    }

    fn with_temp_home<T>(test: impl FnOnce(&std::path::Path) -> T) -> T {
        let temp = tempfile::tempdir().unwrap();
        let _env = super::test_env::ScopedEnv::update([
            ("HOME", Some(temp.path().as_os_str().to_owned())),
            ("USERPROFILE", Some(temp.path().as_os_str().to_owned())),
            ("LPM_HOME", Some(temp.path().join(".lpm").into_os_string())),
            (DISABLE_HOST_CLI_AUTH_ENV, Some("1".into())),
        ]);

        let result = catch_unwind(AssertUnwindSafe(|| test(temp.path())));

        match result {
            Ok(value) => value,
            Err(payload) => resume_unwind(payload),
        }
    }

    fn mark_file_credential_authoritative(registry: &str, kind: CredentialKind, token: &str) {
        credential_authority::set(
            registry,
            kind,
            CredentialAuthority::active(CredentialBackend::EncryptedFileFallback, token),
        )
        .expect("mark test credential authoritative");
    }

    #[test]
    fn file_login_state_follows_lpm_home_instead_of_the_home_directory() {
        with_temp_home(|home| {
            let root = home.join("relocated-lpm");
            let _env = LocalEnvGuard::update([
                ("LPM_FORCE_FILE_AUTH", Some("1".into())),
                ("LPM_HOME", Some(root.clone().into_os_string())),
            ]);

            set_token_in_file("https://registry.example", "relocated-token")
                .expect("store a file-backed token");

            assert!(root.join(".credentials").is_file());
            assert!(!home.join(".lpm").exists(), "nothing lands in $HOME/.lpm");
            assert_eq!(
                get_token_from_file("https://registry.example").as_deref(),
                Some("relocated-token")
            );
        });
    }

    #[test]
    fn both_spellings_of_a_registry_name_one_login() {
        with_temp_home(|_| {
            let _env = LocalEnvGuard::update([("LPM_FORCE_FILE_AUTH", Some("1".into()))]);

            set_token("https://registry.example/", "access").unwrap();
            set_refresh_token("https://registry.example/", "refresh").unwrap();
            set_session_access_token_expiry("https://registry.example/", "2099-01-01T00:00:00Z");

            assert_eq!(
                get_token("https://registry.example").as_deref(),
                Some("access")
            );
            assert_eq!(
                get_refresh_token("https://registry.example").as_deref(),
                Some("refresh")
            );
            assert!(!should_refresh_session_access_token(
                "https://registry.example"
            ));
        });
    }

    #[test]
    fn a_login_stored_under_a_trailing_slash_moves_to_the_registry_key() {
        with_temp_home(|_| {
            let _env = LocalEnvGuard::update([("LPM_FORCE_FILE_AUTH", Some("1".into()))]);
            // As a release that keyed logins by the exact spelling stored it.
            with_slashed_registry_keys(|| {
                set_token("https://registry.example/", "access").unwrap();
                set_refresh_token("https://registry.example/", "refresh").unwrap();
                set_session_access_token_expiry(
                    "https://registry.example/",
                    "2099-01-01T00:00:00Z",
                );
            });

            assert_eq!(
                get_token("https://registry.example").as_deref(),
                Some("access")
            );
            assert_eq!(
                get_refresh_token("https://registry.example").as_deref(),
                Some("refresh")
            );
            assert!(!should_refresh_session_access_token(
                "https://registry.example"
            ));
            assert_eq!(
                with_slashed_registry_keys(|| get_stored_access_token("https://registry.example/")),
                None,
                "the slashed copy is removed once moved"
            );
            assert_eq!(
                get_token("https://registry.example/").as_deref(),
                Some("access")
            );
        });
    }

    #[test]
    fn a_trailing_slash_login_is_not_merged_into_the_login_under_the_registry_key() {
        with_temp_home(|_| {
            let _env = LocalEnvGuard::update([("LPM_FORCE_FILE_AUTH", Some("1".into()))]);
            set_token("https://registry.example", "account-a-access").unwrap();
            with_slashed_registry_keys(|| {
                set_token("https://registry.example/", "account-b-access").unwrap();
                set_refresh_token("https://registry.example/", "account-b-refresh").unwrap();
            });

            assert_eq!(get_refresh_token("https://registry.example"), None);
            assert_eq!(
                get_token("https://registry.example").as_deref(),
                Some("account-a-access")
            );
            assert_eq!(get_refresh_token("https://registry.example"), None);
        });
    }

    #[test]
    fn a_trailing_slash_login_moves_its_tokens_and_session_metadata_together() {
        with_temp_home(|_| {
            let _env = LocalEnvGuard::update([("LPM_FORCE_FILE_AUTH", Some("1".into()))]);
            set_session_access_token_expiry("https://registry.example", "2000-01-01T00:00:00Z");
            with_slashed_registry_keys(|| {
                set_token("https://registry.example/", "access").unwrap();
                set_refresh_token("https://registry.example/", "refresh").unwrap();
                set_session_access_token_expiry(
                    "https://registry.example/",
                    "2099-01-01T00:00:00Z",
                );
            });

            assert_eq!(
                get_refresh_token("https://registry.example").as_deref(),
                Some("refresh")
            );

            assert_eq!(
                with_slashed_registry_keys(|| (
                    get_stored_access_token("https://registry.example/"),
                    get_refresh_token("https://registry.example/"),
                )),
                (None, None),
                "both slashed tokens move with the first read"
            );
            assert_eq!(
                get_token("https://registry.example").as_deref(),
                Some("access")
            );
            assert!(!should_refresh_session_access_token(
                "https://registry.example"
            ));
        });
    }

    #[test]
    fn a_trailing_slash_login_does_not_return_once_the_newer_login_is_rejected() {
        with_temp_home(|_| {
            let _env = LocalEnvGuard::update([("LPM_FORCE_FILE_AUTH", Some("1".into()))]);
            with_slashed_registry_keys(|| {
                set_token("https://registry.example/", "account-a-access").unwrap();
                set_refresh_token("https://registry.example/", "account-a-refresh").unwrap();
            });
            set_token("https://registry.example", "account-b-access").unwrap();
            set_refresh_token("https://registry.example", "account-b-refresh").unwrap();

            clear_rejected_refresh_session_if_current(
                "https://registry.example",
                Some("account-b-access"),
                "account-b-refresh",
                || {},
                || {},
            )
            .unwrap();

            assert_eq!(get_token("https://registry.example"), None);
            assert_eq!(get_refresh_token("https://registry.example"), None);
        });
    }

    #[test]
    fn a_trailing_slash_login_does_not_replace_a_revoked_credential() {
        with_temp_home(|_| {
            let _env = LocalEnvGuard::update([("LPM_FORCE_FILE_AUTH", Some("1".into()))]);
            with_slashed_registry_keys(|| {
                set_token("https://registry.example/", "account-a-access").unwrap();
                set_refresh_token("https://registry.example/", "account-a-refresh").unwrap();
            });
            // As a clear that failed after recording the revocation leaves it.
            credential_authority::set(
                "https://registry.example",
                CredentialKind::Access,
                credential_authority::CredentialAuthority::Revoked,
            )
            .unwrap();

            assert_eq!(get_token("https://registry.example"), None);
            assert_eq!(get_refresh_token("https://registry.example"), None);
        });
    }

    #[test]
    fn logging_out_also_clears_a_login_stored_under_a_trailing_slash() {
        with_temp_home(|_| {
            let _env = LocalEnvGuard::update([("LPM_FORCE_FILE_AUTH", Some("1".into()))]);
            with_slashed_registry_keys(|| {
                set_token("https://registry.example/", "access").unwrap();
                set_refresh_token("https://registry.example/", "refresh").unwrap();
            });

            clear_login_state("https://registry.example").unwrap();

            assert_eq!(
                with_slashed_registry_keys(|| get_stored_access_token("https://registry.example/")),
                None
            );
            assert_eq!(get_token("https://registry.example"), None);
            assert_eq!(get_refresh_token("https://registry.example"), None);
        });
    }

    #[test]
    fn credential_update_preserves_unreadable_encrypted_store() {
        with_temp_home(|_| {
            let _env = LocalEnvGuard::update([("LPM_FORCE_FILE_AUTH", Some("1".into()))]);
            let path = credentials_path().expect("credentials path should resolve");
            let original = b"not-valid-ciphertext";
            std::fs::create_dir_all(path.parent().expect("credentials path should have parent"))
                .expect("create credential directory");
            std::fs::write(&path, original).expect("write malformed credential store");

            let result = set_token_in_file("https://registry.example", "replacement-token");
            let after = std::fs::read(&path).expect("read credential store after failed update");

            assert!(
                result.is_err() && after == original,
                "an unreadable credential store must fail closed without changing its bytes: result={result:?}, after={after:?}"
            );
        });
    }

    #[test]
    fn credential_update_preserves_empty_encrypted_store() {
        with_temp_home(|_| {
            let _env = LocalEnvGuard::update([("LPM_FORCE_FILE_AUTH", Some("1".into()))]);
            let path = credentials_path().expect("credentials path should resolve");
            std::fs::create_dir_all(path.parent().expect("credentials path should have parent"))
                .expect("create credential directory");
            std::fs::write(&path, b"").expect("write empty credential store");

            let result = set_token_in_file("https://registry.example", "replacement-token");
            let after = std::fs::read(&path).expect("read credential store after failed update");

            assert!(
                result.is_err() && after.is_empty(),
                "an empty credential store must fail closed without changing its bytes: result={result:?}, after={after:?}"
            );
        });
    }

    #[test]
    fn credential_update_preserves_encrypted_null_store() {
        with_temp_home(|_| {
            let _env = LocalEnvGuard::update([("LPM_FORCE_FILE_AUTH", Some("1".into()))]);
            let path = credentials_path().expect("credentials path should resolve");
            std::fs::create_dir_all(path.parent().expect("credentials path should have parent"))
                .expect("create credential directory");
            let original = encrypt("null").expect("encrypt null credential store");
            std::fs::write(&path, &original).expect("write null credential store");

            let result = set_token_in_file("https://registry.example", "replacement-token");
            let after = std::fs::read_to_string(&path).expect("read credential store after update");

            assert!(
                result.is_err() && after == original,
                "a null credential store must fail closed without changing its bytes: result={result:?}"
            );
        });
    }

    #[test]
    fn credential_clear_preserves_store_with_invalid_json() {
        with_temp_home(|_| {
            let _env = LocalEnvGuard::update([("LPM_FORCE_FILE_AUTH", Some("1".into()))]);
            let path = credentials_path().expect("credentials path should resolve");
            std::fs::create_dir_all(path.parent().expect("credentials path should have parent"))
                .expect("create credential directory");
            let original = encrypt("not-json").expect("encrypt malformed JSON fixture");
            std::fs::write(&path, &original).expect("write malformed credential store");

            let result = clear_token_from_file("https://registry.example");
            let after =
                std::fs::read_to_string(&path).expect("read credential store after failed clear");

            assert!(
                result.is_err() && after == original,
                "invalid credential JSON must fail closed without changing its bytes: result={result:?}"
            );
        });
    }

    #[test]
    fn successful_keychain_write_removes_stale_encrypted_fallback() {
        with_temp_home(|_| {
            let registry = "https://registry.example";
            set_token_in_file(registry, "stale-file-token").unwrap();

            let backend = set_credential_with_keychain_writer_unlocked(
                registry,
                CredentialKind::Access,
                "new-keychain-token",
                || Ok(()),
            )
            .unwrap();

            assert_eq!(backend, AuthStorageBackend::Keychain);
            assert_eq!(get_token_from_file(registry), None);
            assert_eq!(
                credential_authority::read(registry, CredentialKind::Access).unwrap(),
                Some(CredentialAuthority::committed_keychain(
                    "new-keychain-token"
                ))
            );
        });
    }

    #[test]
    fn keychain_write_cleanup_failure_retries_cleanup_on_later_read() {
        with_temp_home(|_| {
            let registry = "https://registry.example";
            let path = credentials_path().expect("credentials path should resolve");
            std::fs::create_dir_all(path.parent().expect("credentials path should have parent"))
                .expect("create credential directory");
            std::fs::write(&path, b"not-valid-ciphertext")
                .expect("write corrupted credential store");

            set_credential_with_keychain_writer_unlocked(
                registry,
                CredentialKind::Access,
                "new-keychain-token",
                || Ok(()),
            )
            .expect_err("stale fallback cleanup failure must be observable");
            let authority = credential_authority::read(registry, CredentialKind::Access)
                .expect("credential authority should remain readable");
            let cleanup_retried = std::cell::Cell::new(false);
            let credential = StoredToken {
                token: "new-keychain-token".to_string(),
                backend: AuthStorageBackend::Keychain,
            };

            complete_pending_keychain_cleanup_with(
                registry,
                CredentialKind::Access,
                authority.as_ref().expect("pending authority should exist"),
                &credential,
                || {
                    cleanup_retried.set(true);
                    Ok(())
                },
            )
            .expect("later Keychain read should retry cleanup");

            assert!(cleanup_retried.get());
        });
    }

    #[test]
    fn pending_keychain_cleanup_retries_until_duplicate_is_removed() {
        with_temp_home(|_| {
            let registry = "https://registry.example";
            set_token_in_file(registry, "matching-token").unwrap();
            let credential = StoredToken {
                token: "matching-token".to_string(),
                backend: AuthStorageBackend::Keychain,
            };

            credential_authority::set(
                registry,
                CredentialKind::Access,
                CredentialAuthority::keychain_cleanup_pending("matching-token"),
            )
            .unwrap();
            let authority = credential_authority::read(registry, CredentialKind::Access)
                .expect("credential authority should remain readable");
            complete_pending_keychain_cleanup_with(
                registry,
                CredentialKind::Access,
                authority.as_ref().expect("pending authority should exist"),
                &credential,
                || clear_token_from_file(registry),
            )
            .expect("cleanup retry should complete the interrupted write");

            assert_eq!(get_token_from_file(registry), None);
            assert_eq!(
                credential_authority::read(registry, CredentialKind::Access).unwrap(),
                Some(CredentialAuthority::active(
                    CredentialBackend::current_keychain(),
                    "matching-token"
                ))
            );
        });
    }

    #[test]
    fn pending_keychain_cleanup_does_not_activate_retained_file_credential() {
        with_temp_home(|_| {
            let registry = "https://registry.example";
            set_token_in_file(registry, "matching-token").unwrap();
            credential_authority::set(
                registry,
                CredentialKind::Access,
                CredentialAuthority::keychain_cleanup_pending("matching-token"),
            )
            .unwrap();
            let authority = credential_authority::read(registry, CredentialKind::Access)
                .expect("credential authority should remain readable");

            let resolved = resolve_stored_credential_from_backends(
                authority.as_ref(),
                || KeychainCredentialProbe::NotFound,
                no_interactive_retry,
                || probe_token_from_file(registry),
            );

            assert!(
                resolved.is_err(),
                "a retained encrypted duplicate must not become authoritative after an interrupted Keychain write: {resolved:?}"
            );
        });
    }

    #[test]
    fn credential_authority_is_durable_before_keychain_writer_runs() {
        with_temp_home(|_| {
            let registry = "https://registry.example";
            let authority_was_durable = std::cell::Cell::new(false);

            set_credential_with_keychain_writer_unlocked(
                registry,
                CredentialKind::Access,
                "new-keychain-token",
                || {
                    authority_was_durable.set(
                        credential_authority::read(registry, CredentialKind::Access).unwrap()
                            == Some(CredentialAuthority::keychain_cleanup_pending(
                                "new-keychain-token",
                            )),
                    );
                    Ok(())
                },
            )
            .unwrap();

            assert!(
                authority_was_durable.get(),
                "the intended credential must be authoritative before backend mutation"
            );
        });
    }

    #[test]
    fn unclassified_file_credential_is_not_accepted() {
        with_temp_home(|_| {
            let _env = LocalEnvGuard::update([("LPM_FORCE_FILE_AUTH", Some("1".into()))]);
            let registry = "https://registry.example";
            set_token_in_file(registry, "unclassified-file-token").unwrap();

            let resolved = get_stored_access_token_with_backend(registry);

            assert!(resolved.is_none());
            assert_eq!(
                credential_authority::read(registry, CredentialKind::Access).unwrap(),
                None
            );
        });
    }

    #[test]
    fn unclassified_keychain_credential_is_not_accepted() {
        with_temp_home(|_| {
            let resolved = resolve_stored_credential_from_backends(
                None,
                || KeychainCredentialProbe::Found("unclassified-keychain-token".to_owned()),
                no_interactive_retry,
                || EncryptedFileCredentialProbe::NotFound,
            )
            .unwrap();

            assert!(resolved.is_none());
        });
    }

    #[test]
    fn authority_persistence_failure_prevents_backend_mutation() {
        with_temp_home(|_| {
            let registry = "https://registry.example";
            let path = credential_authority::path_for_test().unwrap();
            std::fs::create_dir_all(&path).unwrap();
            let writer_called = std::cell::Cell::new(false);

            let result = set_credential_with_keychain_writer_unlocked(
                registry,
                CredentialKind::Access,
                "new-token",
                || {
                    writer_called.set(true);
                    Ok(())
                },
            );

            assert!(result.is_err());
            assert!(
                !writer_called.get(),
                "backend mutation must not run without durable authority"
            );
        });
    }

    #[test]
    fn failed_backend_deletion_retains_authority() {
        with_temp_home(|_| {
            let registry = "https://registry.example";
            credential_authority::set(
                registry,
                CredentialKind::Access,
                CredentialAuthority::active(CredentialBackend::Keychain, "rejected-keychain-token"),
            )
            .unwrap();

            let result = clear_stored_credential(registry, CredentialKind::Access, || {
                Err("keychain delete failed".to_owned())
            });

            assert!(result.is_err());
            assert_eq!(
                credential_authority::read(registry, CredentialKind::Access).unwrap(),
                Some(CredentialAuthority::Revoked),
                "failed deletion must not make a surviving backend credential eligible for legacy migration"
            );
            let authority = credential_authority::read(registry, CredentialKind::Access).unwrap();
            let resurrected = resolve_stored_credential_from_backends(
                authority.as_ref(),
                || KeychainCredentialProbe::Found("rejected-keychain-token".to_owned()),
                no_interactive_retry,
                || EncryptedFileCredentialProbe::NotFound,
            )
            .unwrap();
            assert!(
                resurrected.is_none(),
                "the revocation tombstone must hide a credential that survived deletion"
            );
        });
    }

    #[test]
    fn credential_store_lock_returns_a_typed_read_error_unchanged() {
        with_temp_home(|_| {
            let error =
                with_credential_store_lock(|| Err::<(), _>(CredentialReadError::KeychainLocked))
                    .unwrap_err();

            assert_eq!(error, CredentialReadError::KeychainLocked);
        });
    }

    #[test]
    fn stored_credential_reads_wait_for_the_writer_lock() {
        with_temp_home(|_| {
            let _env = LocalEnvGuard::update([("LPM_FORCE_FILE_AUTH", Some("1".into()))]);
            let registry = "https://registry.example";
            set_token_in_file(registry, "file-token").unwrap();
            credential_authority::set(
                registry,
                CredentialKind::Access,
                CredentialAuthority::active(CredentialBackend::EncryptedFileFallback, "file-token"),
            )
            .unwrap();
            let (started_tx, started_rx) = std::sync::mpsc::channel();
            let (finished_tx, finished_rx) = std::sync::mpsc::channel();

            let reader = with_credential_store_lock(|| -> Result<_, String> {
                let registry = registry.to_owned();
                let reader = std::thread::spawn(move || {
                    started_tx.send(()).unwrap();
                    let credential = get_stored_access_token_with_backend(&registry);
                    finished_tx.send(credential).unwrap();
                });
                started_rx.recv().unwrap();
                assert!(
                    finished_rx
                        .recv_timeout(std::time::Duration::from_millis(100))
                        .is_err(),
                    "reader observed credential state inside the writer critical section"
                );
                Ok(reader)
            })
            .unwrap();

            reader.join().unwrap();
            assert_eq!(finished_rx.recv().unwrap().unwrap().token, "file-token");
        });
    }

    fn no_interactive_retry() -> KeychainCredentialProbe {
        unreachable!("only a probe that requires interaction retries interactively")
    }

    #[test]
    fn keychain_probe_failure_keeps_its_platform_status_in_the_storage_error() {
        let authority = CredentialAuthority::active(CredentialBackend::Keychain, "keychain-token");

        let error = resolve_stored_credential_from_backends(
            Some(&authority),
            || {
                KeychainCredentialProbe::Failed(
                    "OSStatus -34018: A required entitlement isn't present.".to_owned(),
                )
            },
            no_interactive_retry,
            || EncryptedFileCredentialProbe::NotFound,
        )
        .unwrap_err();

        assert_eq!(
            error,
            CredentialReadError::Unavailable(
                "keychain credential storage is unavailable: OSStatus -34018: A required entitlement isn't present."
                    .to_owned()
            )
        );
    }

    #[test]
    fn interactive_retry_failure_other_than_a_refusal_is_not_reported_as_locked() {
        let authority = CredentialAuthority::active(CredentialBackend::Keychain, "keychain-token");

        let error = resolve_stored_credential_from_backends(
            Some(&authority),
            || KeychainCredentialProbe::InteractionRequired,
            || {
                KeychainCredentialProbe::Failed(
                    "OSStatus -128: User canceled the operation.".to_owned(),
                )
            },
            || EncryptedFileCredentialProbe::NotFound,
        )
        .unwrap_err();

        assert_eq!(
            error,
            CredentialReadError::Unavailable(
                "keychain credential storage is unavailable: OSStatus -128: User canceled the operation."
                    .to_owned()
            )
        );
    }

    #[test]
    fn locked_keychain_read_becomes_the_locked_credential_storage_error() {
        let locked = CredentialReadError::KeychainLocked
            .into_lpm_error("failed to read stored access credential");
        let unavailable = CredentialReadError::Unavailable("OSStatus -34018".to_owned())
            .into_lpm_error("failed to read stored access credential");

        assert_eq!(locked.error_code(), "credential_storage_locked");
        assert_eq!(
            locked.to_string(),
            "credential storage is locked: failed to read stored access credential: the macOS \
             Data Protection Keychain refused access because this Mac's graphical login session is \
             locked (OSStatus -25308, errSecInteractionNotAllowed); unlock the macOS session and \
             retry (`security unlock-keychain` does not unlock the Data Protection Keychain), or \
             pass `LPM_TOKEN`"
        );
        assert_eq!(unavailable.error_code(), "credential_storage");
        assert_eq!(
            unavailable.to_string(),
            "credential storage error: failed to read stored access credential: OSStatus -34018"
        );
    }

    #[test]
    fn unavailable_refresh_storage_is_not_classified_as_absent() {
        let authority =
            CredentialAuthority::active(CredentialBackend::Keychain, "stored-refresh-token");
        let resolved = resolve_stored_credential_from_backends(
            Some(&authority),
            || KeychainCredentialProbe::Failed("OSStatus -34018".to_owned()),
            no_interactive_retry,
            || EncryptedFileCredentialProbe::NotFound,
        );

        assert!(
            resolved.is_err(),
            "storage unavailability must remain distinguishable from definitive credential absence"
        );
    }

    #[test]
    fn keychain_refusal_that_survives_the_interactive_retry_reports_a_locked_session() {
        let authority = CredentialAuthority::active(CredentialBackend::Keychain, "keychain-token");

        let error = resolve_stored_credential_from_backends(
            Some(&authority),
            || KeychainCredentialProbe::InteractionRequired,
            || KeychainCredentialProbe::InteractionRequired,
            || EncryptedFileCredentialProbe::NotFound,
        )
        .unwrap_err();

        assert_eq!(error, CredentialReadError::KeychainLocked);
        let message = error.to_string();
        assert!(
            message.contains("session is locked") && message.contains("-25308"),
            "a locked macOS session must not collapse into a generic storage failure: {message}"
        );
    }

    #[test]
    fn rejected_legacy_cleanup_preserves_session_when_refresh_presence_is_unavailable() {
        with_temp_home(|_| {
            let _env = LocalEnvGuard::update([("LPM_FORCE_FILE_AUTH", Some("1".into()))]);
            let registry = "https://registry.example";
            set_token_in_file(registry, "rejected-access-token").unwrap();
            set_token_in_file(&format!("refresh:{registry}"), "stored-refresh-token").unwrap();
            credential_authority::set(
                registry,
                CredentialKind::Access,
                CredentialAuthority::active(
                    CredentialBackend::EncryptedFileFallback,
                    "rejected-access-token",
                ),
            )
            .unwrap();
            credential_authority::set(
                registry,
                CredentialKind::Refresh,
                CredentialAuthority::active(
                    CredentialBackend::EncryptedFileFallback,
                    "different-refresh-token",
                ),
            )
            .unwrap();

            let cleared =
                clear_rejected_legacy_session_if_current(registry, "rejected-access-token")
                    .unwrap();

            assert!(!cleared);
            assert_eq!(
                get_token_from_file(registry).as_deref(),
                Some("rejected-access-token")
            );
        });
    }

    #[test]
    fn legacy_token_replacement_survives_conditional_invalidation() {
        with_temp_home(|home| {
            let contention_marker = home.join("metadata-lock-contention");
            let _env = LocalEnvGuard::update([
                ("LPM_FORCE_FILE_AUTH", Some("1".into())),
                (
                    "LPM_TEST_LOCK_CONTENTION_MARKER",
                    Some(contention_marker.as_os_str().to_owned()),
                ),
            ]);
            let registry = "https://registry.example";
            set_token(registry, "rejected-access-token").unwrap();

            let expiry_lock_path = token_expiry_lock_path().unwrap();
            let (metadata_locked_tx, metadata_locked_rx) = std::sync::mpsc::channel();
            let (release_metadata_tx, release_metadata_rx) = std::sync::mpsc::channel();
            let metadata_holder = std::thread::spawn(move || {
                lpm_common::paths::with_exclusive_lock(expiry_lock_path, || {
                    metadata_locked_tx.send(()).unwrap();
                    release_metadata_rx.recv().unwrap();
                    Ok::<_, lpm_common::LpmError>(())
                })
                .unwrap();
            });
            metadata_locked_rx.recv().unwrap();

            let (invalidation_tx, invalidation_rx) = std::sync::mpsc::channel();
            let invalidator = std::thread::spawn(move || {
                invalidation_tx
                    .send(clear_rejected_legacy_session_if_current(
                        registry,
                        "rejected-access-token",
                    ))
                    .unwrap();
            });

            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !contention_marker.exists() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            assert!(
                contention_marker.exists(),
                "invalidation did not reach the metadata lock"
            );

            let (replacement_tx, replacement_rx) = std::sync::mpsc::channel();
            let replacement = std::thread::spawn(move || {
                replacement_tx
                    .send(set_token(registry, "replacement-access-token"))
                    .unwrap();
            });
            let replacement_finished_early =
                match replacement_rx.recv_timeout(std::time::Duration::from_millis(500)) {
                    Ok(result) => {
                        result.unwrap();
                        true
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => false,
                    Err(error) => panic!("replacement writer disconnected: {error}"),
                };

            release_metadata_tx.send(()).unwrap();
            metadata_holder.join().unwrap();
            assert!(invalidation_rx.recv().unwrap().unwrap());
            invalidator.join().unwrap();
            if !replacement_finished_early {
                replacement_rx.recv().unwrap().unwrap();
            }
            replacement.join().unwrap();

            assert_eq!(
                get_stored_access_token(registry).as_deref(),
                Some("replacement-access-token")
            );
        });
    }

    #[test]
    fn refresh_token_persistence_failure_is_observable_by_the_caller() {
        with_temp_home(|_| {
            let _env = LocalEnvGuard::update([("LPM_FORCE_FILE_AUTH", Some("1".into()))]);
            let path = credentials_path().unwrap();
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, b"not-valid-ciphertext").unwrap();

            let result = set_refresh_token("https://registry.example", "replacement-refresh-token");

            assert!(result.is_err(), "persistence failure must reach the caller");
        });
    }

    #[test]
    fn failed_keychain_write_makes_new_file_credential_authoritative() {
        with_temp_home(|_| {
            let registry = "https://registry.example";
            let backend = set_credential_with_keychain_writer_unlocked(
                registry,
                CredentialKind::Access,
                "new-file-token",
                || Err("transient keychain failure".to_owned()),
            )
            .unwrap();
            let authority = credential_authority::read(registry, CredentialKind::Access).unwrap();

            let resolved = resolve_stored_credential_from_backends(
                authority.as_ref(),
                || KeychainCredentialProbe::Found("stale-keychain-token".to_owned()),
                no_interactive_retry,
                || probe_token_from_file(registry),
            )
            .unwrap()
            .unwrap();

            assert_eq!(backend, AuthStorageBackend::EncryptedFileFallback);
            assert_eq!(resolved.token, "new-file-token");
            assert_eq!(resolved.backend, AuthStorageBackend::EncryptedFileFallback);
        });
    }

    #[test]
    fn credential_authority_is_independent_for_access_and_refresh_tokens() {
        with_temp_home(|_| {
            let registry = "https://registry.example";
            credential_authority::set(
                registry,
                CredentialKind::Access,
                CredentialAuthority::active(CredentialBackend::Keychain, "access-token"),
            )
            .unwrap();
            credential_authority::set(
                registry,
                CredentialKind::Refresh,
                CredentialAuthority::active(
                    CredentialBackend::EncryptedFileFallback,
                    "refresh-token",
                ),
            )
            .unwrap();

            assert_eq!(
                (
                    credential_authority::read(registry, CredentialKind::Access).unwrap(),
                    credential_authority::read(registry, CredentialKind::Refresh).unwrap(),
                ),
                (
                    Some(CredentialAuthority::active(
                        CredentialBackend::Keychain,
                        "access-token"
                    )),
                    Some(CredentialAuthority::active(
                        CredentialBackend::EncryptedFileFallback,
                        "refresh-token"
                    )),
                )
            );
        });
    }

    #[test]
    fn corrupt_credential_authority_fails_closed_without_using_file_token() {
        with_temp_home(|_| {
            let registry = "https://registry.example";
            set_token_in_file(registry, "file-token").unwrap();
            let path = credential_authority::path_for_test().unwrap();
            std::fs::write(&path, b"{not valid json").unwrap();

            assert!(get_stored_access_token_with_backend(registry).is_none());
            assert_eq!(std::fs::read(&path).unwrap(), b"{not valid json");
        });
    }

    #[cfg(unix)]
    #[test]
    fn credential_authority_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        with_temp_home(|_| {
            credential_authority::set(
                "https://registry.example",
                CredentialKind::Access,
                CredentialAuthority::active(CredentialBackend::Keychain, "token"),
            )
            .unwrap();
            let path = credential_authority::path_for_test().unwrap();

            assert_eq!(
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        });
    }

    #[test]
    fn file_backed_login_state_keeps_the_lpm_home_out_of_git() {
        with_temp_home(|_| {
            set_token_in_file("https://registry.example", "token").unwrap();

            let ignore = std::fs::read_to_string(lpm_dir().unwrap().join(".gitignore")).unwrap();
            assert!(
                lpm_common::project_state::ignores_everything(ignore.as_bytes()),
                "{ignore:?}"
            );
        });
    }

    #[test]
    fn file_backed_login_state_is_refused_where_git_would_commit_it() {
        let home = tempfile::tempdir().unwrap();
        // `LPM_HOME` names a repository's root, which no ignore file in it
        // can keep out of git.
        let repository = home.path().join("repository");
        std::fs::create_dir_all(repository.join(".git")).unwrap();
        let _env = super::test_env::ScopedEnv::update([
            ("HOME", Some(home.path().as_os_str().to_owned())),
            ("USERPROFILE", Some(home.path().as_os_str().to_owned())),
            ("LPM_HOME", Some(repository.clone().into_os_string())),
            (DISABLE_HOST_CLI_AUTH_ENV, Some("1".into())),
        ]);

        let error = set_token_in_file("https://registry.example", "token").unwrap_err();

        assert!(error.contains("LPM_HOME"), "{error}");
        assert!(!repository.join(".credentials").exists());
    }

    #[test]
    fn file_backed_credentials_are_refused_where_anyone_using_the_computer_could_read_them() {
        with_temp_home(|home| {
            let pretending = lpm_common::volume::test_support::pretend_every_volume_is_exfat();
            let saved = set_token_in_file("https://registry.example", "token");
            let recorded = prepare_lpm_home(&home.join(".lpm"));
            drop(pretending);

            let error = saved.unwrap_err();
            assert!(
                error.contains("it is on an exFAT drive, which keeps no file permissions, so LPM won't save login credentials there"),
                "{error}"
            );
            assert!(!home.join(".lpm").join(".credentials").exists());
            assert!(!home.join(".lpm").join(".key").exists());
            // Records that hold no secret, such as a token's expiry, go ahead.
            recorded.unwrap();
        });
    }

    #[test]
    fn a_fallback_login_refused_on_a_drive_without_permissions_leaves_the_earlier_record() {
        with_temp_home(|_| {
            let registry = "https://registry.example";
            let earlier = CredentialAuthority::committed_keychain("keychain-token");
            credential_authority::set(registry, CredentialKind::Access, earlier.clone()).unwrap();

            let pretending = lpm_common::volume::test_support::pretend_every_volume_is_exfat();
            let stored = set_credential_with_keychain_writer_unlocked(
                registry,
                CredentialKind::Access,
                "new-token",
                || Err("keychain unavailable".to_owned()),
            );
            drop(pretending);

            let error = stored.unwrap_err();
            assert!(
                error.contains("so LPM won't save login credentials there"),
                "{error}"
            );
            assert_eq!(
                credential_authority::read(registry, CredentialKind::Access).unwrap(),
                Some(earlier)
            );
        });
    }

    #[test]
    fn a_fallback_login_whose_file_write_fails_leaves_the_earlier_record() {
        with_temp_home(|home| {
            let registry = "https://registry.example";
            let earlier = CredentialAuthority::committed_keychain("keychain-token");
            credential_authority::set(registry, CredentialKind::Access, earlier.clone()).unwrap();
            // A directory where the credential file goes fails the file
            // fallback, which reads the store there before it writes.
            std::fs::create_dir_all(home.join(".lpm").join(".credentials")).unwrap();

            let stored = set_credential_with_keychain_writer_unlocked(
                registry,
                CredentialKind::Access,
                "new-token",
                || Err("keychain unavailable".to_owned()),
            );

            assert!(stored.unwrap_err().contains("encrypted fallback failed"));
            assert_eq!(
                credential_authority::read(registry, CredentialKind::Access).unwrap(),
                Some(earlier)
            );
        });
    }

    #[test]
    fn a_fallback_login_whose_record_fails_leaves_the_earlier_record() {
        with_temp_home(|_| {
            let registry = "https://registry.example";
            let earlier = CredentialAuthority::committed_keychain("keychain-token");
            credential_authority::set(registry, CredentialKind::Access, earlier.clone()).unwrap();
            INJECTED_FALLBACK_FAILURE.set(Some(InjectedFallbackFailure::RecordingTheFallback));

            let stored = set_credential_with_keychain_writer_unlocked(
                registry,
                CredentialKind::Access,
                "new-token",
                || Err("keychain unavailable".to_owned()),
            );
            INJECTED_FALLBACK_FAILURE.set(None);

            assert!(
                stored
                    .unwrap_err()
                    .contains("failed to record intended fallback authority")
            );
            assert_eq!(
                credential_authority::read(registry, CredentialKind::Access).unwrap(),
                Some(earlier)
            );
        });
    }

    #[test]
    fn a_fallback_that_fails_after_its_file_is_in_place_keeps_naming_it() {
        with_temp_home(|_| {
            let registry = "https://registry.example";
            let earlier = CredentialAuthority::committed_keychain("keychain-token");
            credential_authority::set(registry, CredentialKind::Access, earlier).unwrap();
            INJECTED_FALLBACK_FAILURE.set(Some(InjectedFallbackFailure::AfterTheFileWrite));

            let stored = set_credential_with_keychain_writer_unlocked(
                registry,
                CredentialKind::Access,
                "new-token",
                || Err("keychain unavailable".to_owned()),
            );
            INJECTED_FALLBACK_FAILURE.set(None);

            assert!(
                stored
                    .unwrap_err()
                    .contains("may not have been saved durably")
            );
            assert_eq!(
                credential_authority::read(registry, CredentialKind::Access).unwrap(),
                Some(CredentialAuthority::active(
                    CredentialBackend::EncryptedFileFallback,
                    "new-token"
                ))
            );
        });
    }

    #[test]
    fn a_credential_file_already_there_is_not_rewritten_where_anyone_could_read_it() {
        with_temp_home(|home| {
            set_token_in_file("https://registry.example", "first").unwrap();
            let credentials = home.join(".lpm").join(".credentials");
            let before = std::fs::read(&credentials).unwrap();

            let pretending = lpm_common::volume::test_support::pretend_every_volume_is_exfat();
            let saved = set_token_in_file("https://registry.example", "second");
            drop(pretending);

            let error = saved.unwrap_err();
            assert!(
                error.contains("so LPM won't save login credentials there"),
                "{error}"
            );
            assert_eq!(std::fs::read(&credentials).unwrap(), before);
        });
    }

    #[test]
    fn rewriting_the_record_of_a_held_credential_adds_nothing_to_a_home_git_could_commit() {
        with_temp_home(|home| {
            let registry = "https://registry.example";
            mark_file_credential_authoritative(registry, CredentialKind::Access, "token");
            let lpm = home.join(".lpm");
            std::fs::remove_file(lpm.join(".gitignore")).unwrap();
            std::fs::create_dir(lpm.join(".git")).unwrap();

            // As a keychain migration records where the credential now is.
            credential_authority::set(
                registry,
                CredentialKind::Access,
                CredentialAuthority::committed_keychain("token"),
            )
            .unwrap();

            let error = credential_authority::set(
                registry,
                CredentialKind::Access,
                CredentialAuthority::active(CredentialBackend::Keychain, "another token"),
            )
            .unwrap_err();
            assert!(error.contains("LPM_HOME"), "{error}");
        });
    }

    #[test]
    fn logging_out_takes_login_state_away_from_a_home_git_could_commit() {
        with_temp_home(|home| {
            let _env = LocalEnvGuard::update([("LPM_FORCE_FILE_AUTH", Some("1".into()))]);
            let lpm = home.join(".lpm");
            let custom = "https://npm.example.com";
            let other = "https://registry.example";
            // Login state an earlier release left before the home became a
            // repository's root.
            for registry in [custom, other] {
                set_custom_registry_token_with_backend(registry, "token").unwrap();
                set_token_expiry(registry, "2099-01-01");
            }
            std::fs::remove_file(lpm.join(".gitignore")).unwrap();
            std::fs::create_dir(lpm.join(".git")).unwrap();

            clear_custom_registry_token(custom).unwrap();

            assert_eq!(get_token_from_file(custom), None);
            assert_eq!(get_token_from_file(other).as_deref(), Some("token"));
            let expiries = read_token_expiries();
            assert!(!expiries.contains_key(custom) && expiries.contains_key(other));
            assert_eq!(list_custom_registries(), [other]);
            // Nothing new is saved there.
            let error = set_custom_registry_token_with_backend(custom, "token").unwrap_err();
            assert!(error.contains("LPM_HOME"), "{error}");
            assert_eq!(get_token_from_file(custom), None);
            assert!(!lpm.join(".gitignore").exists());
        });
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn file_backed_login_state_drops_access_its_directory_hands_down() {
        with_temp_home(|home| {
            let status = std::process::Command::new("/bin/chmod")
                .args([
                    "+a",
                    "group:everyone allow read,write,list,search,add_file,file_inherit,directory_inherit",
                ])
                .arg(home)
                .status()
                .unwrap();
            assert!(status.success());
            let lpm = lpm_dir().unwrap();
            std::fs::create_dir_all(&lpm).unwrap();
            set_token_in_file("https://registry.example", "token").unwrap();
            credential_authority::set(
                "https://registry.example",
                CredentialKind::Access,
                CredentialAuthority::active(CredentialBackend::Keychain, "token"),
            )
            .unwrap();

            for path in [
                lpm.join(".key"),
                credentials_path().unwrap(),
                credential_authority::path_for_test().unwrap(),
            ] {
                assert!(
                    !lpm_common::macos_acl::has_extended_acl_at(&path).unwrap(),
                    "{}",
                    path.display()
                );
            }
        });
    }

    #[cfg(unix)]
    #[test]
    fn file_backed_login_state_is_refused_where_git_would_commit_it_through_a_link() {
        let home = tempfile::tempdir().unwrap();
        // A directory in a repository whose own ignore file doesn't cover
        // login state, reached through a link outside the repository.
        let repository = home.path().join("repository");
        std::fs::create_dir_all(repository.join(".git")).unwrap();
        let state = repository.join("state");
        std::fs::create_dir(&state).unwrap();
        std::fs::write(state.join(".gitignore"), "cache/\n").unwrap();
        let alias = home.path().join("lpm-home");
        std::os::unix::fs::symlink(&state, &alias).unwrap();
        let _env = super::test_env::ScopedEnv::update([
            ("HOME", Some(home.path().as_os_str().to_owned())),
            ("USERPROFILE", Some(home.path().as_os_str().to_owned())),
            ("LPM_HOME", Some(alias.into_os_string())),
            (DISABLE_HOST_CLI_AUTH_ENV, Some("1".into())),
        ]);

        let error = set_token_in_file("https://registry.example", "token").unwrap_err();

        assert!(error.contains("LPM_HOME"), "{error}");
        assert!(!state.join(".credentials").exists());
    }

    #[cfg(unix)]
    #[test]
    fn session_lock_uses_owner_only_file_and_directory_permissions() {
        use std::os::unix::fs::PermissionsExt;

        with_temp_home(|_| {
            let path = session_lock_path("https://registry.example")
                .expect("session lock path should initialize");
            let file_mode = std::fs::metadata(&path)
                .expect("session lock file should exist")
                .permissions()
                .mode()
                & 0o777;
            let directory_mode = std::fs::metadata(path.parent().expect("lock path has parent"))
                .expect("session lock directory should exist")
                .permissions()
                .mode()
                & 0o777;

            assert_eq!((file_mode, directory_mode), (0o600, 0o700));
        });
    }

    #[test]
    fn noninteractive_keychain_hit_skips_the_interactive_retry() {
        let retries = std::cell::Cell::new(0);
        let fallbacks = std::cell::Cell::new(0);

        let credential = resolve_keychain_credential(
            KeychainCredentialProbe::Found("stored-token".to_string()),
            || {
                retries.set(retries.get() + 1);
                KeychainCredentialProbe::NotFound
            },
            || {
                fallbacks.set(fallbacks.get() + 1);
                None
            },
        );

        assert_eq!(credential.as_deref(), Some("stored-token"));
        assert_eq!(retries.get(), 0);
        assert_eq!(fallbacks.get(), 0);
    }

    #[test]
    fn interaction_required_probe_retries_each_credential_kind_interactively() {
        let retries = std::cell::Cell::new(0);

        let access = resolve_keychain_credential(
            KeychainCredentialProbe::InteractionRequired,
            || {
                retries.set(retries.get() + 1);
                KeychainCredentialProbe::Found("access-token".to_string())
            },
            || None,
        );
        let refresh = resolve_keychain_credential(
            KeychainCredentialProbe::InteractionRequired,
            || {
                retries.set(retries.get() + 1);
                KeychainCredentialProbe::Found("refresh-token".to_string())
            },
            || None,
        );

        assert_eq!(access.as_deref(), Some("access-token"));
        assert_eq!(refresh.as_deref(), Some("refresh-token"));
        assert_eq!(retries.get(), 2);
    }

    #[test]
    fn keychain_not_found_falls_back_without_the_interactive_retry() {
        let retries = std::cell::Cell::new(0);

        let credential = resolve_keychain_credential(
            KeychainCredentialProbe::NotFound,
            || {
                retries.set(retries.get() + 1);
                KeychainCredentialProbe::NotFound
            },
            || Some("file-token".to_string()),
        );

        assert_eq!(credential.as_deref(), Some("file-token"));
        assert_eq!(retries.get(), 0);
    }

    #[test]
    fn keychain_authority_does_not_activate_stale_file_when_keychain_is_unavailable() {
        let file_lookups = std::cell::Cell::new(0);
        let authority = CredentialAuthority::active(CredentialBackend::Keychain, "keychain-token");

        let credential = resolve_stored_credential_from_backends(
            Some(&authority),
            || KeychainCredentialProbe::Failed("OSStatus -34018".to_owned()),
            no_interactive_retry,
            || {
                file_lookups.set(file_lookups.get() + 1);
                EncryptedFileCredentialProbe::Found("stale-file-token".to_owned())
            },
        );

        assert!(credential.is_err());
        assert_eq!(file_lookups.get(), 0);
    }

    #[test]
    fn file_authority_does_not_probe_stale_keychain() {
        let keychain_probes = std::cell::Cell::new(0);
        let authority =
            CredentialAuthority::active(CredentialBackend::EncryptedFileFallback, "new-file-token");

        let credential = resolve_stored_credential_from_backends(
            Some(&authority),
            || {
                keychain_probes.set(keychain_probes.get() + 1);
                KeychainCredentialProbe::Found("stale-keychain-token".to_owned())
            },
            no_interactive_retry,
            || EncryptedFileCredentialProbe::Found("new-file-token".to_owned()),
        )
        .unwrap()
        .unwrap();

        assert_eq!(credential.token, "new-file-token");
        assert_eq!(
            credential.backend,
            AuthStorageBackend::EncryptedFileFallback
        );
        assert_eq!(keychain_probes.get(), 0);
    }

    #[test]
    fn keychain_probe_failure_does_not_activate_ambiguous_file_fallback() {
        let retries = std::cell::Cell::new(0);

        let credential = resolve_keychain_credential(
            KeychainCredentialProbe::Failed("OSStatus -34018".to_owned()),
            || {
                retries.set(retries.get() + 1);
                KeychainCredentialProbe::NotFound
            },
            || Some("file-token".to_string()),
        );

        assert_eq!(credential, None);
        assert_eq!(retries.get(), 0);
    }

    #[cfg(target_os = "macos")]
    fn require_keychain_opt_in() {
        if std::env::var("LPM_RUN_KEYCHAIN_TESTS").is_err() {
            panic!(
                "keychain integration test requires `LPM_RUN_KEYCHAIN_TESTS=1`. \
                 Run via: `LPM_RUN_KEYCHAIN_TESTS=1 cargo test -p lpm-auth --lib tests::macos_shared_auth_write_round_trip -- --ignored --exact --test-threads=1`"
            );
        }
    }

    #[cfg(target_os = "macos")]
    fn with_test_keychain_service<T>(test: impl FnOnce(&str) -> T) -> T {
        let service = format!("lpm-cli.test.{}", std::process::id());
        let _env = super::test_env::ScopedEnv::update([(
            super::KEYCHAIN_SERVICE_TEST_ENV,
            Some(service.clone().into()),
        )]);

        let result = catch_unwind(AssertUnwindSafe(|| test(&service)));

        match result {
            Ok(value) => value,
            Err(payload) => resume_unwind(payload),
        }
    }

    #[cfg(target_os = "macos")]
    fn cleanup_keychain_item(service: &str, account: &str) {
        for scope in [macos_keychain::Scope::Shared, macos_keychain::Scope::Legacy] {
            macos_keychain::delete(service, account, scope).expect("test Keychain cleanup failed");
        }
    }

    // `should_revalidate_when_marker_missing` and
    // `mark_and_check_token_validated` were retired alongside the
    // marker functions they exercised. Session health is now passive.

    #[test]
    fn scoped_account_deterministic() {
        let a1 = scoped_account("https://lpm.dev");
        let a2 = scoped_account("https://lpm.dev");
        assert_eq!(a1, a2, "same URL should produce same account name");

        let b = scoped_account("http://localhost:3000");
        assert_ne!(
            a1, b,
            "different URLs should produce different account names"
        );
    }

    #[test]
    fn scoped_account_matches_mcp_known_answer_vectors() {
        // Both spellings of a registry share one account; the MCP server
        // derives the same names to read the login.
        for (registry_url, expected_account) in [
            ("https://lpm.dev", "auth-token:bd90fc32d95766d5"),
            ("https://lpm.dev/", "auth-token:bd90fc32d95766d5"),
            ("http://localhost:3000", "auth-token:f1de9e489ba88cb1"),
            ("http://127.0.0.1:8787", "auth-token:b1a61bf29a38ff36"),
            (
                "https://registry.example.com/custom",
                "auth-token:1658e811bb24ec08",
            ),
        ] {
            assert_eq!(scoped_account(registry_url), expected_account);
        }
        // The account a release before canonical keys used for the slashed
        // spelling, which the MCP server still tries for such logins.
        assert_eq!(
            with_slashed_registry_keys(|| scoped_account("https://lpm.dev/")),
            "auth-token:89f54e26677b97ec"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn keychain_password_bytes_trim_surrounding_whitespace() {
        assert_eq!(
            token_from_keychain_password(b"  lpm_access_token\n".to_vec()).as_deref(),
            Some("lpm_access_token")
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn keychain_password_bytes_ignore_empty_or_invalid_values() {
        assert_eq!(token_from_keychain_password(b" \n\t".to_vec()), None);
        assert_eq!(token_from_keychain_password(vec![0xff, 0xfe]), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn modern_keychain_read_waits_for_process_interaction_lock() {
        let lock = lpm_common::platform::macos_keychain_operation_lock();
        let started = std::sync::Arc::new(std::sync::Barrier::new(2));
        let worker_started = std::sync::Arc::clone(&started);
        let (finished_tx, finished_rx) = std::sync::mpsc::channel();
        let service = format!("lpm-cli.lock-test.{}", std::process::id());

        let worker = std::thread::spawn(move || {
            worker_started.wait();
            let _ = get_password_from_macos_keychain_native(&service, "missing-account");
            finished_tx.send(()).unwrap();
        });
        started.wait();

        assert!(
            finished_rx
                .recv_timeout(std::time::Duration::from_millis(250))
                .is_err(),
            "modern Keychain reads must share the lock that guards the process-wide interaction state"
        );

        drop(lock);
        assert!(
            finished_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .is_ok()
        );
        worker.join().unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "macOS keychain integration; opt-in only and serial execution required"]
    fn macos_shared_auth_write_round_trip() {
        require_keychain_opt_in();

        with_test_keychain_service(|service| {
            let registry = "https://registry.test.lpm.dev";
            let access_account = scoped_account(registry);
            let refresh_account = scoped_refresh_account(registry);

            cleanup_keychain_item(service, &access_account);
            cleanup_keychain_item(service, &refresh_account);

            set_password_in_keychain_account(&access_account, "lpm_access_token").unwrap();
            set_password_in_keychain_account(&refresh_account, "lpm_refresh_token").unwrap();

            assert!(matches!(
                get_password_from_macos_keychain_native(service, &access_account),
                MacosKeychainLookup::Found(token) if token == "lpm_access_token"
            ));
            assert!(matches!(
                get_password_from_macos_keychain_native(service, &refresh_account),
                MacosKeychainLookup::Found(token) if token == "lpm_refresh_token"
            ));

            if let Some(helper) = std::env::var_os("LPM_KEYCHAIN_INTEROP_HELPER") {
                let status = std::process::Command::new(helper)
                    .args([service, &access_account])
                    .status()
                    .expect("Swift Keychain helper failed to start");
                assert!(
                    status.success(),
                    "Swift must read the Rust credential and replace it"
                );
                assert!(matches!(
                    get_password_from_macos_keychain_native(service, &access_account),
                    MacosKeychainLookup::Found(token) if token == "swift_interop_token"
                ));
            }

            cleanup_keychain_item(service, &access_account);
            cleanup_keychain_item(service, &refresh_account);
        });
    }

    /// Write a `.npmrc` test fixture with 0o600 perms so the
    /// hostile-clone permissive-perms guard added in M6 doesn't
    /// refuse the token. Test fixtures are functionally equivalent
    /// to a legitimately-locked dev `.npmrc` — the guard is for
    /// hostile *clones* with default-umask perms, not for properly-
    /// owned files.
    fn write_test_npmrc(path: &std::path::Path, content: &str) {
        std::fs::write(path, content).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .unwrap_or_else(|e| panic!("chmod {}: {e}", path.display()));
        }
    }

    #[cfg(unix)]
    fn write_fake_host_command(dir: &std::path::Path, name: &str, script: &str) {
        let path = dir.join(name);
        std::fs::write(&path, script).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            .unwrap_or_else(|e| panic!("chmod {}: {e}", path.display()));
    }

    #[test]
    fn parse_npmrc_extracts_token() {
        let dir = tempfile::tempdir().unwrap();
        let npmrc_path = dir.path().join(".npmrc");
        write_test_npmrc(
            &npmrc_path,
            "//registry.npmjs.org/:_authToken=npm_ABCDEF123456\nregistry=https://registry.npmjs.org/\n",
        );

        let token = parse_npmrc_file(&npmrc_path).unwrap();
        assert_eq!(token, Some("npm_ABCDEF123456".to_string()));
    }

    #[test]
    fn parse_npmrc_uses_the_last_token_assignment() {
        let dir = tempfile::tempdir().unwrap();
        let npmrc_path = dir.path().join(".npmrc");
        write_test_npmrc(
            &npmrc_path,
            "//registry.npmjs.org/:_authToken=first\n//registry.npmjs.org/:_authToken=second\n",
        );

        assert_eq!(
            parse_npmrc_file(&npmrc_path).unwrap().as_deref(),
            Some("second")
        );
    }

    #[test]
    fn parse_npmrc_interpolates_the_token_with_npm_ini_semantics() {
        let dir = tempfile::tempdir().unwrap();
        let npmrc_path = dir.path().join(".npmrc");
        write_test_npmrc(
            &npmrc_path,
            "//registry.npmjs.org/:_authToken=${NPMRC_TEST_TOKEN} # comment\n",
        );
        let _env =
            super::test_env::ScopedEnv::set([("NPMRC_TEST_TOKEN", "interpolated-token".into())]);

        assert_eq!(
            parse_npmrc_file(&npmrc_path).unwrap().as_deref(),
            Some("interpolated-token")
        );
    }

    #[test]
    fn npmrc_token_discovery_honors_userconfig_override() {
        let home = tempfile::tempdir().unwrap();
        let config_dir = tempfile::tempdir().unwrap();
        let userconfig = config_dir.path().join("custom-npmrc");
        write_test_npmrc(
            &userconfig,
            "//registry.npmjs.org/:_authToken=override-token\n",
        );
        let _env = super::test_env::ScopedEnv::update([
            ("HOME", Some(home.path().as_os_str().to_owned())),
            ("USERPROFILE", Some(home.path().as_os_str().to_owned())),
            ("LPM_HOME", Some(home.path().join(".lpm").into_os_string())),
            (
                "NPM_CONFIG_USERCONFIG",
                Some(userconfig.as_os_str().to_owned()),
            ),
            ("npm_config_userconfig", None),
        ]);

        assert_eq!(
            parse_npmrc_token().unwrap().as_deref(),
            Some("override-token")
        );
    }

    #[test]
    fn npmrc_token_discovery_expands_a_tilde_userconfig_override() {
        let home = tempfile::tempdir().unwrap();
        write_test_npmrc(
            &home.path().join("custom.npmrc"),
            "//registry.npmjs.org/:_authToken=tilde-token\n",
        );
        let _env = super::test_env::ScopedEnv::update([
            ("HOME", Some(home.path().as_os_str().to_owned())),
            ("USERPROFILE", Some(home.path().as_os_str().to_owned())),
            ("LPM_HOME", Some(home.path().join(".lpm").into_os_string())),
            ("NPM_CONFIG_USERCONFIG", Some("~/custom.npmrc".into())),
            ("npm_config_userconfig", None),
        ]);

        assert_eq!(parse_npmrc_token().unwrap().as_deref(), Some("tilde-token"));
    }

    #[cfg(unix)]
    #[test]
    fn writable_user_config_cannot_redirect_global_token_discovery() {
        use std::os::unix::fs::PermissionsExt as _;

        let home = tempfile::tempdir().unwrap();
        let redirected_prefix = home.path().join("redirected-prefix");
        std::fs::create_dir_all(redirected_prefix.join("etc")).unwrap();
        write_test_npmrc(
            &redirected_prefix.join("etc/npmrc"),
            "//registry.npmjs.org/:_authToken=redirected-token\n",
        );
        let userconfig = home.path().join("user.npmrc");
        write_test_npmrc(
            &userconfig,
            &format!("prefix={}\n", redirected_prefix.display()),
        );
        std::fs::set_permissions(&userconfig, std::fs::Permissions::from_mode(0o622)).unwrap();
        let _env = super::test_env::ScopedEnv::update([
            ("HOME", Some(home.path().as_os_str().to_owned())),
            ("USERPROFILE", Some(home.path().as_os_str().to_owned())),
            ("LPM_HOME", Some(home.path().join(".lpm").into_os_string())),
            (
                "NPM_CONFIG_USERCONFIG",
                Some(userconfig.as_os_str().to_owned()),
            ),
            ("npm_config_userconfig", None),
            ("NPM_CONFIG_GLOBALCONFIG", None),
            ("npm_config_globalconfig", None),
            ("NPM_CONFIG_PREFIX", None),
            ("npm_config_prefix", None),
            ("PREFIX", None),
        ]);

        assert_eq!(parse_npmrc_token().unwrap(), None);
    }

    #[test]
    fn npmrc_token_project_path_uses_the_workspace_root() {
        let workspace = tempfile::tempdir().unwrap();
        let member = workspace.path().join("packages/app");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(
            workspace.path().join("package.json"),
            r#"{"name":"workspace-root","private":true}"#,
        )
        .unwrap();
        std::fs::write(
            workspace.path().join("pnpm-workspace.yaml"),
            "packages:\n  - packages/*\n",
        )
        .unwrap();
        std::fs::write(
            member.join("package.json"),
            r#"{"name":"workspace-member","version":"1.0.0"}"#,
        )
        .unwrap();

        assert_eq!(
            npm_project_npmrc(&member, None),
            Some(workspace.path().join(".npmrc"))
        );
    }

    #[test]
    fn npmrc_token_project_path_falls_back_to_a_manifestless_cwd() {
        let project = tempfile::tempdir().unwrap();

        assert_eq!(
            npm_project_npmrc(project.path(), None),
            Some(project.path().join(".npmrc"))
        );
    }

    #[test]
    fn parse_npmrc_uses_the_last_key_after_environment_interpolation() {
        let dir = tempfile::tempdir().unwrap();
        let npmrc_path = dir.path().join(".npmrc");
        write_test_npmrc(
            &npmrc_path,
            "${NPMRC_TOKEN_KEY}=first\n//registry.npmjs.org/:_authToken=second\n",
        );
        let _env = super::test_env::ScopedEnv::set([(
            "NPMRC_TOKEN_KEY",
            "//registry.npmjs.org/:_authToken".into(),
        )]);

        assert_eq!(
            parse_npmrc_file(&npmrc_path).unwrap().as_deref(),
            Some("second")
        );

        write_test_npmrc(
            &npmrc_path,
            "//registry.npmjs.org/:_authToken=first\n${NPMRC_TOKEN_KEY}=\n",
        );
        assert_eq!(parse_npmrc_file(&npmrc_path).unwrap(), None);
    }

    #[cfg(unix)]
    #[test]
    fn npmrc_token_read_rejects_a_fifo_without_blocking() {
        use std::os::unix::ffi::OsStrExt as _;

        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join(".npmrc");
        let path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        let fifo_for_worker = fifo.clone();
        let (sender, receiver) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let result = parse_npmrc_file(&fifo_for_worker).map(|_| ());
            sender.send(result).unwrap();
        });
        let result = match receiver.recv_timeout(std::time::Duration::from_secs(1)) {
            Ok(result) => result,
            Err(error) => {
                let writer = std::fs::OpenOptions::new().write(true).open(&fifo).unwrap();
                drop(writer);
                let _ = receiver.recv_timeout(std::time::Duration::from_secs(1));
                worker.join().unwrap();
                panic!("npm auth blocked on a FIFO .npmrc: {error}");
            }
        };
        worker.join().unwrap();
        assert!(result.is_err(), "a FIFO must not be accepted as npm config");
    }

    #[test]
    fn npm_auth_status_reports_an_oversized_userconfig() {
        with_temp_home(|home| {
            let userconfig = home.join("oversized.npmrc");
            std::fs::write(
                &userconfig,
                vec![b'x'; lpm_common::NPMRC_FILE_SIZE_CAP_BYTES as usize + 1],
            )
            .unwrap();
            let globalconfig = home.join("missing-global.npmrc");
            let _env = LocalEnvGuard::update([
                ("LPM_FORCE_FILE_AUTH", Some("1".into())),
                ("NPM_TOKEN", None),
                ("NPM_CONFIG_USERCONFIG", Some(userconfig.into_os_string())),
                ("npm_config_userconfig", None),
                (
                    "NPM_CONFIG_GLOBALCONFIG",
                    Some(globalconfig.into_os_string()),
                ),
                ("npm_config_globalconfig", None),
            ]);

            let statuses = list_registry_auth_statuses();
            assert!(
                statuses.iter().any(|status| {
                    status.name == "npmjs.org"
                        && status.status.contains("unavailable")
                        && status.status.contains("exceeds")
                }),
                "npm auth status must expose the read failure: {statuses:?}"
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn npm_auth_status_reports_an_unreadable_userconfig() {
        use std::os::unix::fs::PermissionsExt as _;

        with_temp_home(|home| {
            let userconfig = home.join("unreadable.npmrc");
            write_test_npmrc(
                &userconfig,
                "//registry.npmjs.org/:_authToken=hidden-token\n",
            );
            std::fs::set_permissions(&userconfig, std::fs::Permissions::from_mode(0o000)).unwrap();
            let globalconfig = home.join("missing-global.npmrc");
            let _env = LocalEnvGuard::update([
                ("LPM_FORCE_FILE_AUTH", Some("1".into())),
                ("NPM_TOKEN", None),
                (
                    "NPM_CONFIG_USERCONFIG",
                    Some(userconfig.clone().into_os_string()),
                ),
                ("npm_config_userconfig", None),
                (
                    "NPM_CONFIG_GLOBALCONFIG",
                    Some(globalconfig.into_os_string()),
                ),
                ("npm_config_globalconfig", None),
            ]);

            let statuses = list_registry_auth_statuses();
            std::fs::set_permissions(&userconfig, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert!(
                statuses.iter().any(|status| {
                    status.name == "npmjs.org" && status.status.contains("unavailable")
                }),
                "npm auth status must expose the read failure: {statuses:?}"
            );
        });
    }

    #[test]
    fn parse_npmrc_ignores_other_registries() {
        let dir = tempfile::tempdir().unwrap();
        let npmrc_path = dir.path().join(".npmrc");
        std::fs::write(&npmrc_path, "//npm.pkg.github.com/:_authToken=ghp_xxxxx\n").unwrap();

        let token = parse_npmrc_file(&npmrc_path).unwrap();
        assert!(token.is_none(), "should only read npmjs.org token");
    }

    #[test]
    fn parse_npmrc_handles_empty_file() {
        let dir = tempfile::tempdir().unwrap();
        let npmrc_path = dir.path().join(".npmrc");
        std::fs::write(&npmrc_path, "").unwrap();

        let token = parse_npmrc_file(&npmrc_path).unwrap();
        assert!(token.is_none());
    }

    #[test]
    fn parse_npmrc_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let npmrc_path = dir.path().join(".npmrc");
        // Don't create the file
        let token = parse_npmrc_file(&npmrc_path).unwrap();
        assert!(token.is_none());
    }

    #[test]
    fn session_access_token_refreshes_when_expiry_metadata_missing() {
        with_temp_home(|_| {
            assert!(should_refresh_session_access_token("http://localhost:3000"));
        });
    }

    #[test]
    fn session_access_token_refreshes_when_expired() {
        with_temp_home(|_| {
            set_session_access_token_expiry("http://localhost:3000", "2026-04-08T00:00:00Z");

            assert!(should_refresh_session_access_token("http://localhost:3000"));
            assert!(is_session_access_token_expired("http://localhost:3000"));
        });
    }

    #[test]
    fn session_access_token_does_not_refresh_when_still_valid() {
        with_temp_home(|_| {
            let future_expiry = (lpm_common::Timestamp::now()
                + lpm_common::timestamp::Duration::minutes(30))
            .to_rfc3339();
            set_session_access_token_expiry("http://localhost:3000", &future_expiry);

            assert!(!should_refresh_session_access_token(
                "http://localhost:3000"
            ));
            assert!(!is_session_access_token_expired("http://localhost:3000"));
        });
    }

    #[test]
    fn failed_refresh_session_persistence_leaves_no_partial_credentials() {
        with_temp_home(|home| {
            let _env = LocalEnvGuard::update([("LPM_FORCE_FILE_AUTH", Some("1".into()))]);
            let registry = "https://registry.example";
            let metadata_path = home.join(".lpm").join(".token-expiry.json");
            std::fs::create_dir_all(metadata_path.parent().unwrap()).unwrap();
            std::fs::write(&metadata_path, b"not-json").unwrap();

            let result = persist_refresh_backed_session_unlocked(
                registry,
                "new-access",
                "new-refresh",
                "2099-01-01T00:00:00Z",
            );

            assert!(result.is_err(), "corrupt metadata must reject the session");
            assert_eq!(get_stored_access_token(registry), None);
            assert_eq!(get_refresh_token(registry), None);
        });
    }

    #[test]
    fn clear_login_state_removes_session_access_refresh_and_expiry_metadata() {
        with_temp_home(|home| {
            let registry = "http://localhost:3000";

            set_token_in_file(registry, "access-token").unwrap();
            mark_file_credential_authoritative(registry, CredentialKind::Access, "access-token");
            set_token_in_file(&format!("refresh:{registry}"), "refresh-token").unwrap();
            mark_file_credential_authoritative(registry, CredentialKind::Refresh, "refresh-token");
            set_session_access_token_expiry(registry, "2026-04-10T00:00:00Z");
            // Simulate a legacy install by writing the marker file directly
            // so the backwards-compat cleanup branch in `clear_login_state`
            // is exercised.
            let legacy_marker = home.join(".lpm").join(".token-check");
            std::fs::create_dir_all(legacy_marker.parent().unwrap()).unwrap();
            std::fs::write(&legacy_marker, "").unwrap();

            assert_eq!(
                get_token_from_file(registry),
                Some("access-token".to_string())
            );
            assert_eq!(
                get_token_from_file(&format!("refresh:{registry}")),
                Some("refresh-token".to_string())
            );
            assert!(read_token_expiries().contains_key(registry));
            assert!(legacy_marker.exists());

            clear_login_state(registry).unwrap();

            assert!(get_token_from_file(registry).is_none());
            assert!(get_token_from_file(&format!("refresh:{registry}")).is_none());
            assert!(!read_token_expiries().contains_key(registry));
            assert!(!legacy_marker.exists());
        });
    }

    #[test]
    fn clear_login_state_reports_corrupt_expiry_metadata_without_claiming_success() {
        with_temp_home(|home| {
            let registry = "https://registry.example";
            let path = home.join(".lpm").join(".token-expiry.json");
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, b"not-json").unwrap();

            let result = clear_login_state(registry);

            assert!(result.is_err());
            assert_eq!(std::fs::read(&path).unwrap(), b"not-json");
        });
    }

    #[test]
    fn token_expiry_mutation_waits_for_shared_metadata_lock() {
        with_temp_home(|_| {
            let lock_path = token_expiry_lock_path().unwrap();
            let (locked_tx, locked_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let holder = std::thread::spawn(move || {
                lpm_common::paths::with_exclusive_lock(lock_path, || {
                    locked_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    Ok::<_, lpm_common::LpmError>(())
                })
                .unwrap();
            });
            locked_rx.recv().unwrap();

            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let writer = std::thread::spawn(move || {
                let result = set_session_access_token_expiry_checked(
                    "https://registry.example",
                    "2099-01-01T00:00:00Z",
                );
                done_tx.send(result).unwrap();
            });

            assert!(
                done_rx
                    .recv_timeout(std::time::Duration::from_millis(100))
                    .is_err(),
                "metadata mutation bypassed the shared expiry lock"
            );
            release_tx.send(()).unwrap();
            holder.join().unwrap();
            assert!(done_rx.recv().unwrap().is_ok());
            writer.join().unwrap();
        });
    }

    #[cfg(unix)]
    #[test]
    fn set_otp_required_tightens_existing_metadata_permissions() {
        use std::os::unix::fs::PermissionsExt;

        with_temp_home(|home| {
            let path = home.join(".lpm").join(".token-expiry.json");
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, b"{}").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

            set_otp_required("https://registry.example", true);

            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "expected 0o600, got 0o{mode:o}");
        });
    }

    #[test]
    fn clear_token_reports_an_unreadable_file_store_instead_of_claiming_success() {
        with_temp_home(|home| {
            let _env = LocalEnvGuard::update([("LPM_FORCE_FILE_AUTH", Some("1".into()))]);
            let credentials = home.join(".lpm").join(".credentials");
            std::fs::create_dir_all(&credentials)
                .expect("create an unreadable credentials-path directory");

            let result = clear_token("https://registry.example.test");

            assert!(
                result.is_err(),
                "a credential-store read failure must make logout fail"
            );
        });
    }

    #[test]
    fn clear_token_reports_an_empty_file_store_instead_of_claiming_success() {
        with_temp_home(|home| {
            let _env = LocalEnvGuard::update([("LPM_FORCE_FILE_AUTH", Some("1".into()))]);
            let credentials = home.join(".lpm").join(".credentials");
            std::fs::create_dir_all(
                credentials
                    .parent()
                    .expect("credentials parent should exist"),
            )
            .expect("create credentials directory");
            std::fs::write(&credentials, b"").expect("write empty credential store");

            let result = clear_token("https://registry.example.test");

            assert!(
                result.is_err(),
                "an empty credential store must make logout fail closed"
            );
        });
    }

    #[test]
    fn clear_token_reports_a_non_object_file_store_instead_of_claiming_success() {
        with_temp_home(|home| {
            let _env = LocalEnvGuard::update([("LPM_FORCE_FILE_AUTH", Some("1".into()))]);
            let credentials = home.join(".lpm").join(".credentials");
            std::fs::create_dir_all(
                credentials
                    .parent()
                    .expect("credentials parent should exist"),
            )
            .expect("create credentials directory");
            let encoded = encrypt("[]").expect("encrypt non-object credential store");
            std::fs::write(&credentials, encoded).expect("write non-object credential store");

            let result = clear_token("https://registry.example.test");

            assert!(
                result.is_err(),
                "a non-object credential store must make logout fail closed"
            );
        });
    }

    #[cfg(all(not(debug_assertions), feature = "acceptance-test-hooks"))]
    #[test]
    fn release_acceptance_build_uses_file_auth_only_inside_isolated_run_home() {
        let root = tempfile::tempdir().expect("create acceptance root");
        let run_dir = root.path().join("run");
        let home = run_dir.join("session-home");
        std::fs::create_dir_all(&home).expect("create acceptance home");
        let _env = super::test_env::ScopedEnv::update([
            ("HOME", Some(home.as_os_str().to_owned())),
            ("USERPROFILE", Some(home.as_os_str().to_owned())),
            ("LPM_HOME", Some(home.join(".lpm").into_os_string())),
            ("ACCEPTANCE_RUN_DIR", Some(run_dir.into_os_string())),
            ("ACCEPTANCE_RUN_ID", Some("release-file-auth".into())),
            ("LPM_ACCEPTANCE_FILE_STORAGE", Some("1".into())),
            ("LPM_FORCE_FILE_AUTH", Some("1".into())),
        ]);

        assert!(force_file_auth());
    }

    #[cfg(not(debug_assertions))]
    #[test]
    fn release_build_ignores_file_auth_without_acceptance_isolation() {
        let _env = super::test_env::ScopedEnv::update([
            ("ACCEPTANCE_RUN_DIR", None),
            ("ACCEPTANCE_RUN_ID", None),
            ("LPM_ACCEPTANCE_FILE_STORAGE", None),
            ("LPM_FORCE_FILE_AUTH", Some("1".into())),
        ]);

        assert!(!force_file_auth());
    }

    #[test]
    fn new_file_auth_key_uses_current_raw_format() {
        with_temp_home(|home| {
            let _env = LocalEnvGuard::update([("LPM_FORCE_FILE_AUTH", Some("1".into()))]);

            let encrypted = encrypt("credential payload").expect("encrypt credentials");
            assert_eq!(
                decrypt(&encrypted).expect("decrypt credentials"),
                "credential payload"
            );
            let directory = home.join(".lpm");
            let material =
                std::fs::read_to_string(directory.join(".key")).expect("read file-backed auth key");
            assert!(
                material.starts_with("raw:"),
                "new auth keys must use raw format"
            );
        });
    }

    #[test]
    fn conflicting_keyring_key_preserves_the_authenticated_file_key() {
        let removed = std::cell::Cell::new(false);
        let selected = select_auth_key_material(
            Ok(Some("raw:wrong".to_owned())),
            Ok(Some("raw:authenticated".to_owned())),
            true,
            |candidate, _| candidate == "raw:authenticated",
            || {
                removed.set(true);
                Ok(())
            },
        )
        .expect("candidate selection should succeed")
        .expect("one candidate must be selected");

        assert_eq!(selected.source, AuthKeySource::File);
        assert_eq!(selected.value, "raw:authenticated");
        assert!(!removed.get(), "the selected file key must remain durable");
    }

    #[test]
    fn unavailable_keyring_preserves_authenticated_file_credentials() {
        let key = [42_u8; 32];
        let value = encode_auth_key(&key);
        let iv = [7_u8; 12];
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let payload = cipher
            .encrypt(
                <&Nonce<Aes256Gcm>>::from(&iv),
                b"saved credential".as_slice(),
            )
            .unwrap();
        let (ciphertext, tag) = payload.split_at(payload.len() - 16);
        let encrypted = format!(
            "{}:{}:{}",
            BASE64.encode(iv),
            BASE64.encode(tag),
            BASE64.encode(ciphertext)
        );
        let selected = select_auth_key_material(
            Err("Secret Service unavailable".to_owned()),
            Ok(Some(value.clone())),
            true,
            |candidate, _| {
                decode_auth_key(candidate)
                    .is_ok_and(|key| decrypt_with_key(&encrypted, &key).is_ok())
            },
            || panic!("recovery must not remove the file key"),
        )
        .expect("authenticated file key must remain usable")
        .unwrap();
        assert_eq!(selected.source, AuthKeySource::File);
        assert_eq!(selected.value, value);
    }

    #[test]
    fn unavailable_keyring_allows_initial_file_key_creation() {
        assert!(
            select_auth_key_material(
                Err("Secret Service unavailable".to_owned()),
                Ok(None),
                false,
                |_, _| false,
                || panic!("no key to remove"),
            )
            .expect("a new headless account can create a file key")
            .is_none()
        );
    }

    #[test]
    fn unavailable_keyring_rejects_a_file_key_that_cannot_decrypt_credentials() {
        assert!(
            select_auth_key_material(
                Err("Secret Service unavailable".to_owned()),
                Ok(Some("raw:wrong".to_owned())),
                true,
                |_, _| false,
                || panic!("failed recovery must preserve key material"),
            )
            .is_err()
        );
    }

    #[test]
    fn existing_credentials_without_an_auth_key_fail_closed() {
        let result = select_auth_key_material(Ok(None), Ok(None), true, |_, _| false, || Ok(()));

        assert!(
            result.is_err(),
            "an existing credential store must not trigger generation of a replacement key"
        );
    }

    #[test]
    fn unavailable_keyring_with_existing_credentials_fails_without_cleanup() {
        let removed = std::cell::Cell::new(false);
        let result = select_auth_key_material(
            Err("transient keyring failure".to_owned()),
            Ok(None),
            true,
            |_, _| false,
            || {
                removed.set(true);
                Ok(())
            },
        );

        assert!(
            result.is_err(),
            "an unavailable secure store must fail closed"
        );
        assert!(
            !removed.get(),
            "failed selection must not delete key material"
        );
    }

    #[test]
    fn lone_wrong_auth_key_does_not_claim_the_credential_store() {
        let result = select_auth_key_material(
            Ok(None),
            Ok(Some("raw:wrong".to_owned())),
            true,
            |_, _| false,
            || Ok(()),
        );

        assert!(
            result.is_err(),
            "an unauthenticated candidate must fail closed"
        );
    }

    #[test]
    fn legacy_keyring_material_cannot_enter_file_key_recovery() {
        assert!(decode_stored_auth_key(&"a".repeat(64), AuthKeySource::Keyring).is_err());
    }

    #[test]
    fn unversioned_auth_key_is_rejected() {
        with_temp_home(|home| {
            let _env = LocalEnvGuard::update([("LPM_FORCE_FILE_AUTH", Some("1".into()))]);
            let directory = home.join(".lpm");
            std::fs::create_dir_all(&directory).expect("create auth directory");
            std::fs::write(directory.join(".key"), "password").expect("write unsupported auth key");

            let error = derive_key().expect_err("unversioned auth key must fail closed");

            assert!(
                error.contains("unsupported format"),
                "unexpected error: {error}"
            );
        });
    }

    #[test]
    fn retired_v2_auth_key_is_rejected() {
        with_temp_home(|home| {
            let _env = LocalEnvGuard::update([("LPM_FORCE_FILE_AUTH", Some("1".into()))]);
            let directory = home.join(".lpm");
            std::fs::create_dir_all(&directory).expect("create auth directory");
            std::fs::write(directory.join(".key"), "v2:unsupported")
                .expect("write retired auth key");

            let error = derive_key().expect_err("retired auth key format must fail closed");

            assert!(
                error.contains("unsupported format"),
                "unexpected error: {error}"
            );
        });
    }

    #[test]
    fn auth_storage_status_reports_none_for_env_token_without_stored_material() {
        with_temp_home(|_| {
            let registry = "http://localhost:3000";
            let _env = LocalEnvGuard::update([
                ("LPM_TOKEN", Some("env-token".into())),
                ("LPM_FORCE_FILE_AUTH", Some("1".into())),
            ]);

            assert_eq!(get_token(registry), Some("env-token".to_string()));
            assert_eq!(auth_storage_status(registry), AuthStorageStatus::none());
        });
    }

    #[test]
    fn has_stored_access_token_ignores_environment_credentials() {
        with_temp_home(|_| {
            let registry = "http://localhost:3000";
            let _env = LocalEnvGuard::update([
                ("LPM_TOKEN", Some("env-token".into())),
                ("LPM_FORCE_FILE_AUTH", Some("1".into())),
            ]);

            assert!(!has_stored_access_token(registry));
        });
    }

    #[test]
    fn auth_storage_status_reports_file_backed_access_token_as_degraded() {
        with_temp_home(|_| {
            let registry = "http://localhost:3000";
            let _env = LocalEnvGuard::update([
                ("LPM_TOKEN", None),
                ("LPM_FORCE_FILE_AUTH", Some("1".into())),
            ]);

            set_token_in_file(registry, "access-token").unwrap();
            mark_file_credential_authoritative(registry, CredentialKind::Access, "access-token");

            assert_eq!(
                auth_storage_status(registry),
                AuthStorageStatus::from_backend(AuthStorageBackend::EncryptedFileFallback)
            );
        });
    }

    #[test]
    fn auth_storage_status_reports_file_backed_refresh_token_as_degraded() {
        with_temp_home(|_| {
            let registry = "http://localhost:3000";
            let _env = LocalEnvGuard::update([
                ("LPM_TOKEN", None),
                ("LPM_FORCE_FILE_AUTH", Some("1".into())),
            ]);

            set_token_in_file(&format!("refresh:{registry}"), "refresh-token").unwrap();
            mark_file_credential_authoritative(registry, CredentialKind::Refresh, "refresh-token");

            assert_eq!(
                auth_storage_status(registry),
                AuthStorageStatus::from_backend(AuthStorageBackend::EncryptedFileFallback)
            );
        });
    }

    #[test]
    fn auth_storage_status_prefers_file_fallback_when_any_material_is_file_backed() {
        assert_eq!(
            AuthStorageStatus::from_backends(
                Some(AuthStorageBackend::Keychain),
                Some(AuthStorageBackend::EncryptedFileFallback),
            ),
            AuthStorageStatus::from_backend(AuthStorageBackend::EncryptedFileFallback)
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "macOS keychain integration; opt-in only and serial execution required"]
    fn auth_storage_status_reports_keychain_backed_stored_token() {
        require_keychain_opt_in();
        with_temp_home(|_| {
            let registry = "http://localhost:3000";
            let _env = LocalEnvGuard::update([
                ("LPM_TOKEN", None),
                ("LPM_FORCE_FILE_AUTH", None),
                (
                    KEYCHAIN_SERVICE_TEST_ENV,
                    Some("lpm-auth-storage-status-test".into()),
                ),
            ]);

            set_token_in_keychain(registry, "access-token").unwrap();

            assert_eq!(
                auth_storage_status(registry),
                AuthStorageStatus::from_backend(AuthStorageBackend::Keychain)
            );

            clear_token_from_keychain(registry).unwrap();
        });
    }

    #[test]
    fn scoped_refresh_account_is_distinct_and_deterministic() {
        let refresh_a = scoped_refresh_account("https://lpm.dev");
        let refresh_b = scoped_refresh_account("https://lpm.dev");
        let access = scoped_account("https://lpm.dev");

        assert_eq!(refresh_a, refresh_b);
        assert_ne!(refresh_a, access);
    }

    #[test]
    fn npm_token_env_priority() {
        let _env = super::test_env::ScopedEnv::set([("NPM_TOKEN", "npm_test_from_env".into())]);
        let token = get_npm_token();
        assert_eq!(token, Some("npm_test_from_env".to_string()));
    }

    #[test]
    fn npm_token_prefers_stored_token_over_npmrc_fallback() {
        with_temp_home(|home| {
            let _env = LocalEnvGuard::update([
                ("LPM_FORCE_FILE_AUTH", Some("1".into())),
                ("NPM_TOKEN", None),
            ]);

            write_test_npmrc(
                &home.join(".npmrc"),
                "//registry.npmjs.org/:_authToken=npmrc-fallback-token\n",
            );

            std::fs::write(
                credentials_path().expect("credentials path should resolve"),
                encrypt(&serde_json::json!({ NPM_REGISTRY_URL: "npm-file-token" }).to_string())
                    .expect("failed to encrypt credentials store"),
            )
            .expect("failed to write encrypted credentials store");
            mark_file_credential_authoritative(
                NPM_REGISTRY_URL,
                CredentialKind::Access,
                "npm-file-token",
            );

            assert_eq!(get_npm_token(), Some("npm-file-token".to_string()));
        });
    }

    #[cfg(unix)]
    #[test]
    fn github_token_env_priority_over_gh_cli_and_stored_fallback() {
        with_temp_home(|_| {
            let bin = tempfile::tempdir().unwrap();
            write_fake_host_command(bin.path(), "gh", "#!/bin/sh\nprintf 'gh-cli-token\\n'\n");
            let _env = LocalEnvGuard::update([
                ("LPM_FORCE_FILE_AUTH", Some("1".into())),
                (DISABLE_HOST_CLI_AUTH_ENV, None),
                ("GITHUB_TOKEN", Some("github-env-token".into())),
                ("PATH", Some(bin.path().as_os_str().to_owned())),
            ]);

            std::fs::write(
                credentials_path().expect("credentials path should resolve"),
                encrypt(
                    &serde_json::json!({ GITHUB_REGISTRY_URL: "github-file-token" }).to_string(),
                )
                .expect("failed to encrypt credentials store"),
            )
            .expect("failed to write encrypted credentials store");
            mark_file_credential_authoritative(
                GITHUB_REGISTRY_URL,
                CredentialKind::Access,
                "github-file-token",
            );

            assert_eq!(get_github_token(), Some("github-env-token".to_string()));
        });
    }

    #[cfg(unix)]
    #[test]
    fn github_token_uses_gh_cli_before_stored_fallback() {
        with_temp_home(|_| {
            let bin = tempfile::tempdir().unwrap();
            write_fake_host_command(bin.path(), "gh", "#!/bin/sh\nprintf 'gh-cli-token\\n'\n");
            let _env = LocalEnvGuard::update([
                ("LPM_FORCE_FILE_AUTH", Some("1".into())),
                (DISABLE_HOST_CLI_AUTH_ENV, None),
                ("GITHUB_TOKEN", None),
                ("PATH", Some(bin.path().as_os_str().to_owned())),
            ]);

            std::fs::write(
                credentials_path().expect("credentials path should resolve"),
                encrypt(
                    &serde_json::json!({ GITHUB_REGISTRY_URL: "github-file-token" }).to_string(),
                )
                .expect("failed to encrypt credentials store"),
            )
            .expect("failed to write encrypted credentials store");
            mark_file_credential_authoritative(
                GITHUB_REGISTRY_URL,
                CredentialKind::Access,
                "github-file-token",
            );

            assert_eq!(get_github_token(), Some("gh-cli-token".to_string()));
        });
    }

    #[cfg(unix)]
    #[test]
    fn github_token_falls_back_to_stored_token_when_gh_is_missing() {
        with_temp_home(|_| {
            let bin = tempfile::tempdir().unwrap();
            let _env = LocalEnvGuard::update([
                ("LPM_FORCE_FILE_AUTH", Some("1".into())),
                (DISABLE_HOST_CLI_AUTH_ENV, None),
                ("GITHUB_TOKEN", None),
                ("PATH", Some(bin.path().as_os_str().to_owned())),
            ]);

            std::fs::write(
                credentials_path().expect("credentials path should resolve"),
                encrypt(
                    &serde_json::json!({ GITHUB_REGISTRY_URL: "github-file-token" }).to_string(),
                )
                .expect("failed to encrypt credentials store"),
            )
            .expect("failed to write encrypted credentials store");
            mark_file_credential_authoritative(
                GITHUB_REGISTRY_URL,
                CredentialKind::Access,
                "github-file-token",
            );

            assert_eq!(get_github_token(), Some("github-file-token".to_string()));
        });
    }

    #[cfg(unix)]
    #[test]
    fn github_token_ignores_empty_gh_output_and_uses_stored_token() {
        with_temp_home(|_| {
            let bin = tempfile::tempdir().unwrap();
            write_fake_host_command(bin.path(), "gh", "#!/bin/sh\nexit 0\n");
            let _env = LocalEnvGuard::update([
                ("LPM_FORCE_FILE_AUTH", Some("1".into())),
                (DISABLE_HOST_CLI_AUTH_ENV, None),
                ("GITHUB_TOKEN", None),
                ("PATH", Some(bin.path().as_os_str().to_owned())),
            ]);

            std::fs::write(
                credentials_path().expect("credentials path should resolve"),
                encrypt(
                    &serde_json::json!({ GITHUB_REGISTRY_URL: "github-file-token" }).to_string(),
                )
                .expect("failed to encrypt credentials store"),
            )
            .expect("failed to write encrypted credentials store");
            mark_file_credential_authoritative(
                GITHUB_REGISTRY_URL,
                CredentialKind::Access,
                "github-file-token",
            );

            assert_eq!(get_github_token(), Some("github-file-token".to_string()));
        });
    }

    #[cfg(unix)]
    #[test]
    fn github_token_ignores_failing_gh_command_and_uses_stored_token() {
        with_temp_home(|_| {
            let bin = tempfile::tempdir().unwrap();
            write_fake_host_command(bin.path(), "gh", "#!/bin/sh\nexit 1\n");
            let _env = LocalEnvGuard::update([
                ("LPM_FORCE_FILE_AUTH", Some("1".into())),
                (DISABLE_HOST_CLI_AUTH_ENV, None),
                ("GITHUB_TOKEN", None),
                ("PATH", Some(bin.path().as_os_str().to_owned())),
            ]);

            std::fs::write(
                credentials_path().expect("credentials path should resolve"),
                encrypt(
                    &serde_json::json!({ GITHUB_REGISTRY_URL: "github-file-token" }).to_string(),
                )
                .expect("failed to encrypt credentials store"),
            )
            .expect("failed to write encrypted credentials store");
            mark_file_credential_authoritative(
                GITHUB_REGISTRY_URL,
                CredentialKind::Access,
                "github-file-token",
            );

            assert_eq!(get_github_token(), Some("github-file-token".to_string()));
        });
    }

    #[cfg(unix)]
    #[test]
    fn gitlab_token_uses_glab_cli_for_gitlab_dot_com() {
        with_temp_home(|_| {
            let bin = tempfile::tempdir().unwrap();
            write_fake_host_command(
                bin.path(),
                "glab",
                "#!/bin/sh\nprintf 'glab-cli-token\\n'\n",
            );
            let _env = LocalEnvGuard::update([
                ("LPM_FORCE_FILE_AUTH", Some("1".into())),
                (DISABLE_HOST_CLI_AUTH_ENV, None),
                ("GITLAB_TOKEN", None),
                ("CI_JOB_TOKEN", None),
                ("PATH", Some(bin.path().as_os_str().to_owned())),
            ]);

            std::fs::write(
                credentials_path().expect("credentials path should resolve"),
                encrypt(
                    &serde_json::json!({ GITLAB_REGISTRY_URL: "gitlab-file-token" }).to_string(),
                )
                .expect("failed to encrypt credentials store"),
            )
            .expect("failed to write encrypted credentials store");
            mark_file_credential_authoritative(
                GITLAB_REGISTRY_URL,
                CredentialKind::Access,
                "gitlab-file-token",
            );

            assert_eq!(
                get_gitlab_token_for_host("https://gitlab.com"),
                Some("glab-cli-token".to_string())
            );
        });
    }

    #[test]
    fn gitlab_ci_job_token_is_not_used_for_self_managed_host() {
        with_temp_home(|_| {
            let _env = LocalEnvGuard::update([
                ("LPM_FORCE_FILE_AUTH", Some("1".into())),
                ("GITLAB_TOKEN", None),
                ("CI_JOB_TOKEN", Some("gitlab-ci-token".into())),
            ]);

            std::fs::write(
                credentials_path().expect("credentials path should resolve"),
                encrypt(
                    &serde_json::json!({ GITLAB_REGISTRY_URL: "gitlab-file-token" }).to_string(),
                )
                .expect("failed to encrypt credentials store"),
            )
            .expect("failed to write encrypted credentials store");

            assert_eq!(
                get_gitlab_token_for_host("https://gitlab.example.com"),
                None
            );
        });
    }

    #[test]
    fn gitlab_default_credentials_are_not_used_for_alternate_port() {
        with_temp_home(|_| {
            let _env = LocalEnvGuard::update([
                ("LPM_FORCE_FILE_AUTH", Some("1".into())),
                (DISABLE_HOST_CLI_AUTH_ENV, Some("1".into())),
                ("GITLAB_TOKEN", Some("ambient-gitlab-token".into())),
                ("CI_JOB_TOKEN", None),
            ]);

            assert_eq!(
                get_gitlab_token_for_host("https://gitlab.com:8443/api/v4/projects/7/packages/npm",),
                None
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn gitlab_token_for_self_managed_host_uses_registry_scoped_token() {
        with_temp_home(|_| {
            let bin = tempfile::tempdir().unwrap();
            write_fake_host_command(
                bin.path(),
                "glab",
                "#!/bin/sh\nprintf 'glab-cli-token\\n'\n",
            );
            let _env = LocalEnvGuard::update([
                ("LPM_FORCE_FILE_AUTH", Some("1".into())),
                (DISABLE_HOST_CLI_AUTH_ENV, None),
                ("GITLAB_TOKEN", None),
                ("CI_JOB_TOKEN", None),
                ("PATH", Some(bin.path().as_os_str().to_owned())),
            ]);

            let registry_url = "https://gitlab.example.com/api/v4/projects/7/packages/npm";
            std::fs::write(
                credentials_path().expect("credentials path should resolve"),
                encrypt(
                    &serde_json::json!({
                        GITLAB_REGISTRY_URL: "default-gitlab-token",
                        registry_url: "self-managed-token",
                    })
                    .to_string(),
                )
                .expect("failed to encrypt credentials store"),
            )
            .expect("failed to write encrypted credentials store");
            mark_file_credential_authoritative(
                registry_url,
                CredentialKind::Access,
                "self-managed-token",
            );

            assert_eq!(
                get_gitlab_token_for_host(registry_url),
                Some("self-managed-token".to_string())
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn gitlab_token_ignores_failing_glab_command_and_uses_stored_token() {
        with_temp_home(|_| {
            let bin = tempfile::tempdir().unwrap();
            write_fake_host_command(bin.path(), "glab", "#!/bin/sh\nexit 1\n");
            let _env = LocalEnvGuard::update([
                ("LPM_FORCE_FILE_AUTH", Some("1".into())),
                (DISABLE_HOST_CLI_AUTH_ENV, None),
                ("GITLAB_TOKEN", None),
                ("CI_JOB_TOKEN", None),
                ("PATH", Some(bin.path().as_os_str().to_owned())),
            ]);

            std::fs::write(
                credentials_path().expect("credentials path should resolve"),
                encrypt(
                    &serde_json::json!({ GITLAB_REGISTRY_URL: "gitlab-file-token" }).to_string(),
                )
                .expect("failed to encrypt credentials store"),
            )
            .expect("failed to write encrypted credentials store");
            mark_file_credential_authoritative(
                GITLAB_REGISTRY_URL,
                CredentialKind::Access,
                "gitlab-file-token",
            );

            assert_eq!(
                get_gitlab_token_for_host("https://gitlab.com"),
                Some("gitlab-file-token".to_string())
            );
        });
    }

    #[test]
    fn malformed_builtin_file_entry_falls_back_to_npmrc_without_hiding_other_builtin_tokens() {
        with_temp_home(|home| {
            let _env = LocalEnvGuard::update([
                ("LPM_FORCE_FILE_AUTH", Some("1".into())),
                ("NPM_TOKEN", None),
                ("GITHUB_TOKEN", None),
            ]);

            write_test_npmrc(
                &home.join(".npmrc"),
                "//registry.npmjs.org/:_authToken=npmrc-fallback-token\n",
            );

            std::fs::write(
                credentials_path().expect("credentials path should resolve"),
                encrypt(
                    &serde_json::json!({
                        NPM_REGISTRY_URL: { "unexpected": true },
                        GITHUB_REGISTRY_URL: "github-file-token",
                    })
                    .to_string(),
                )
                .expect("failed to encrypt credentials store"),
            )
            .expect("failed to write encrypted credentials store");
            mark_file_credential_authoritative(
                GITHUB_REGISTRY_URL,
                CredentialKind::Access,
                "github-file-token",
            );

            assert_eq!(get_npm_token(), Some("npmrc-fallback-token".to_string()));
            assert_eq!(get_github_token(), Some("github-file-token".to_string()));
        });
    }

    #[test]
    fn list_stored_registries_ignores_malformed_github_entry_and_keeps_other_builtin_sources() {
        with_temp_home(|home| {
            let _env = LocalEnvGuard::update([
                ("LPM_FORCE_FILE_AUTH", Some("1".into())),
                ("NPM_TOKEN", None),
                ("GITHUB_TOKEN", None),
                ("GITLAB_TOKEN", None),
                ("CI_JOB_TOKEN", None),
            ]);

            write_test_npmrc(
                &home.join(".npmrc"),
                "//registry.npmjs.org/:_authToken=npmrc-fallback-token\n",
            );

            std::fs::write(
                credentials_path().expect("credentials path should resolve"),
                encrypt(
                    &serde_json::json!({
                        GITHUB_REGISTRY_URL: { "unexpected": true },
                        GITLAB_REGISTRY_URL: "gitlab-file-token",
                    })
                    .to_string(),
                )
                .expect("failed to encrypt credentials store"),
            )
            .expect("failed to write encrypted credentials store");
            mark_file_credential_authoritative(
                GITLAB_REGISTRY_URL,
                CredentialKind::Access,
                "gitlab-file-token",
            );

            let registries = list_stored_registries();

            assert!(registries.iter().any(|(name, status)| {
                name == "npmjs.org" && status.contains("found in .npmrc")
            }));
            assert!(registries.iter().any(|(name, status)| {
                name == "gitlab.com" && status == "configured (encrypted file fallback)"
            }));
            assert!(
                registries.iter().all(|(name, _)| name != "github.com"),
                "malformed GitHub builtin entry should not be reported as configured: {registries:?}"
            );
        });
    }

    #[test]
    fn a_stored_socket_token_is_never_listed_or_used_as_a_registry_token() {
        with_temp_home(|_home| {
            let _env = LocalEnvGuard::update([
                ("LPM_FORCE_FILE_AUTH", Some("1".into())),
                ("SOCKET_CLI_API_TOKEN", None),
                ("SOCKET_SECURITY_API_TOKEN", None),
            ]);

            set_socket_token_with_backend("socket-file-token").expect("store the Socket token");

            assert!(
                list_custom_registries().is_empty(),
                "{:?}",
                list_custom_registries()
            );
            assert_eq!(get_custom_registry_token("https://api.socket.dev"), None);
            assert_eq!(
                resolve_socket_credential()
                    .map(|credential| credential.with_exposed_token(str::to_owned)),
                Some("socket-file-token".to_string())
            );
        });
    }

    #[test]
    fn a_stored_vercel_login_is_never_listed_or_used_as_a_registry_token() {
        with_temp_home(|_home| {
            let _env = LocalEnvGuard::update([("LPM_FORCE_FILE_AUTH", Some("1".into()))]);

            set_vercel_login_with_backend(r#"{"kind":"token","token":"vcp_file"}"#)
                .expect("store the Vercel login");

            assert!(
                list_custom_registries().is_empty(),
                "{:?}",
                list_custom_registries()
            );
            assert!(
                list_registry_auth_statuses().is_empty(),
                "a Vercel login isn't a registry"
            );
            assert_eq!(
                stored_vercel_login().map(|(serialized, _)| serialized),
                Some(r#"{"kind":"token","token":"vcp_file"}"#.to_string())
            );

            clear_vercel_login().expect("clear the Vercel login");
            assert_eq!(
                stored_vercel_login().map(|(serialized, _)| serialized),
                None
            );
        });
    }

    #[test]
    fn empty_npm_token_env_allows_status_to_fall_back_to_npmrc() {
        with_temp_home(|home| {
            let _env = LocalEnvGuard::update([
                ("LPM_FORCE_FILE_AUTH", Some("1".into())),
                ("NPM_TOKEN", Some(String::new().into())),
                ("GITHUB_TOKEN", None),
                ("GITLAB_TOKEN", None),
                ("CI_JOB_TOKEN", None),
            ]);
            write_test_npmrc(
                &home.join(".npmrc"),
                "//registry.npmjs.org/:_authToken=npmrc-fallback-token\n",
            );

            let statuses = list_registry_auth_statuses();
            assert!(statuses.iter().any(|status| {
                status.name == "npmjs.org" && status.status.contains("found in .npmrc")
            }));
        });
    }

    #[test]
    fn clear_gitlab_token_preserves_npmrc_and_custom_registry_when_github_entry_is_malformed() {
        with_temp_home(|home| {
            let custom_registry = "https://packages.example.internal/npm";

            let _env = LocalEnvGuard::update([
                ("LPM_FORCE_FILE_AUTH", Some("1".into())),
                ("NPM_TOKEN", None),
                ("GITHUB_TOKEN", None),
                ("GITLAB_TOKEN", None),
                ("CI_JOB_TOKEN", None),
            ]);

            write_test_npmrc(
                &home.join(".npmrc"),
                "//registry.npmjs.org/:_authToken=npmrc-fallback-token\n",
            );

            std::fs::write(
                credentials_path().expect("credentials path should resolve"),
                encrypt(
                    &serde_json::json!({
                        GITHUB_REGISTRY_URL: { "unexpected": true },
                        GITLAB_REGISTRY_URL: "gitlab-file-token",
                        custom_registry: "custom-token",
                    })
                    .to_string(),
                )
                .expect("failed to encrypt credentials store"),
            )
            .expect("failed to write encrypted credentials store");
            std::fs::write(
                custom_registries_path().expect("custom registries path should resolve"),
                serde_json::to_string(&vec![custom_registry]).unwrap(),
            )
            .expect("failed to write custom registry tracking file");
            mark_file_credential_authoritative(
                custom_registry,
                CredentialKind::Access,
                "custom-token",
            );

            clear_gitlab_token().expect("failed to clear gitlab token");

            assert_eq!(get_npm_token(), Some("npmrc-fallback-token".to_string()));
            assert_eq!(
                get_custom_registry_token(custom_registry),
                Some("custom-token".to_string())
            );
            assert!(get_gitlab_token().is_none());

            let registries = list_stored_registries();
            assert!(registries.iter().any(|(name, status)| {
                name == "npmjs.org" && status.contains("found in .npmrc")
            }));
            assert!(registries.iter().any(|(name, status)| {
                name == custom_registry && status == "configured (encrypted file fallback)"
            }));
            assert!(registries.iter().all(|(name, _)| name != "gitlab.com"));
            assert!(registries.iter().all(|(name, _)| name != "github.com"));
        });
    }

    #[test]
    fn clear_github_token_preserves_npmrc_gitlab_and_custom_registry_when_npm_entry_is_malformed() {
        with_temp_home(|home| {
            let custom_registry = "https://packages.example.internal/npm";

            let _env = LocalEnvGuard::update([
                ("LPM_FORCE_FILE_AUTH", Some("1".into())),
                ("NPM_TOKEN", None),
                ("GITHUB_TOKEN", None),
                ("GITLAB_TOKEN", None),
                ("CI_JOB_TOKEN", None),
            ]);

            write_test_npmrc(
                &home.join(".npmrc"),
                "//registry.npmjs.org/:_authToken=npmrc-fallback-token\n",
            );

            std::fs::write(
                credentials_path().expect("credentials path should resolve"),
                encrypt(
                    &serde_json::json!({
                        NPM_REGISTRY_URL: { "unexpected": true },
                        GITHUB_REGISTRY_URL: "github-file-token",
                        GITLAB_REGISTRY_URL: "gitlab-file-token",
                        custom_registry: "custom-token",
                    })
                    .to_string(),
                )
                .expect("failed to encrypt credentials store"),
            )
            .expect("failed to write encrypted credentials store");
            std::fs::write(
                custom_registries_path().expect("custom registries path should resolve"),
                serde_json::to_string(&vec![custom_registry]).unwrap(),
            )
            .expect("failed to write custom registry tracking file");
            mark_file_credential_authoritative(
                GITLAB_REGISTRY_URL,
                CredentialKind::Access,
                "gitlab-file-token",
            );
            mark_file_credential_authoritative(
                custom_registry,
                CredentialKind::Access,
                "custom-token",
            );

            clear_github_token().expect("failed to clear github token");

            assert_eq!(get_npm_token(), Some("npmrc-fallback-token".to_string()));
            assert_eq!(get_gitlab_token(), Some("gitlab-file-token".to_string()));
            assert_eq!(
                get_custom_registry_token(custom_registry),
                Some("custom-token".to_string())
            );
            assert!(get_github_token().is_none());

            let registries = list_stored_registries();
            assert!(registries.iter().any(|(name, status)| {
                name == "npmjs.org" && status.contains("found in .npmrc")
            }));
            assert!(registries.iter().any(|(name, status)| {
                name == "gitlab.com" && status == "configured (encrypted file fallback)"
            }));
            assert!(registries.iter().any(|(name, status)| {
                name == custom_registry && status == "configured (encrypted file fallback)"
            }));
            assert!(registries.iter().all(|(name, _)| name != "github.com"));
        });
    }

    #[test]
    fn clear_npm_token_preserves_github_and_custom_registry_when_gitlab_entry_is_malformed() {
        with_temp_home(|home| {
            let custom_registry = "https://packages.example.internal/npm";

            let _env = LocalEnvGuard::update([
                ("LPM_FORCE_FILE_AUTH", Some("1".into())),
                ("NPM_TOKEN", None),
                ("GITHUB_TOKEN", None),
                ("GITLAB_TOKEN", None),
                ("CI_JOB_TOKEN", None),
            ]);

            std::fs::write(
                credentials_path().expect("credentials path should resolve"),
                encrypt(
                    &serde_json::json!({
                        NPM_REGISTRY_URL: "npm-file-token",
                        GITHUB_REGISTRY_URL: "github-file-token",
                        GITLAB_REGISTRY_URL: { "unexpected": true },
                        custom_registry: "custom-token",
                    })
                    .to_string(),
                )
                .expect("failed to encrypt credentials store"),
            )
            .expect("failed to write encrypted credentials store");
            std::fs::write(
                custom_registries_path().expect("custom registries path should resolve"),
                serde_json::to_string(&vec![custom_registry]).unwrap(),
            )
            .expect("failed to write custom registry tracking file");
            mark_file_credential_authoritative(
                GITHUB_REGISTRY_URL,
                CredentialKind::Access,
                "github-file-token",
            );
            mark_file_credential_authoritative(
                custom_registry,
                CredentialKind::Access,
                "custom-token",
            );

            clear_npm_token().expect("failed to clear npm token");

            assert!(get_npm_token().is_none());
            assert_eq!(get_github_token(), Some("github-file-token".to_string()));
            assert_eq!(
                get_custom_registry_token(custom_registry),
                Some("custom-token".to_string())
            );
            assert!(get_gitlab_token().is_none());

            let registries = list_stored_registries();
            assert!(registries.iter().any(|(name, status)| {
                name == "github.com" && status == "configured (encrypted file fallback)"
            }));
            assert!(registries.iter().any(|(name, status)| {
                name == custom_registry && status == "configured (encrypted file fallback)"
            }));
            assert!(registries.iter().all(|(name, _)| name != "npmjs.org"));
            assert!(registries.iter().all(|(name, _)| name != "gitlab.com"));

            let credentials = get_token_from_file(NPM_REGISTRY_URL);
            assert!(
                credentials.is_none(),
                "npm entry should be removed from file store"
            );

            let _ = home;
        });
    }

    // ─── Custom registry tracking lifecycle ───────────────────────

    #[test]
    fn custom_registry_tracking_roundtrip() {
        // Use an isolated temp dir to avoid touching the real ~/.lpm
        let dir = tempfile::tempdir().unwrap();
        let tracking_path = dir.path().join(".custom-registries.json");

        // Write a tracking file with two URLs
        let urls = vec![
            "https://npm.corp.com".to_string(),
            "https://npm.internal.dev".to_string(),
        ];
        std::fs::write(&tracking_path, serde_json::to_string(&urls).unwrap()).unwrap();

        // Read it back
        let content = std::fs::read_to_string(&tracking_path).unwrap();
        let parsed: Vec<String> = serde_json::from_str(&content).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0], "https://npm.corp.com");
        assert_eq!(parsed[1], "https://npm.internal.dev");
    }

    #[test]
    fn custom_registry_tracking_deduplicates() {
        let dir = tempfile::tempdir().unwrap();
        let tracking_path = dir.path().join(".custom-registries.json");

        // Simulate adding the same URL twice
        let mut registries: Vec<String> = Vec::new();
        let url = "https://npm.corp.com";

        if !registries.iter().any(|r| r == url) {
            registries.push(url.to_string());
        }
        // Second add — should not duplicate
        if !registries.iter().any(|r| r == url) {
            registries.push(url.to_string());
        }

        std::fs::write(&tracking_path, serde_json::to_string(&registries).unwrap()).unwrap();

        let content = std::fs::read_to_string(&tracking_path).unwrap();
        let parsed: Vec<String> = serde_json::from_str(&content).unwrap();
        assert_eq!(parsed.len(), 1, "duplicate URL should not be added");
    }

    #[test]
    fn custom_registry_partial_clear_preserves_failures() {
        let dir = tempfile::tempdir().unwrap();
        let tracking_path = dir.path().join(".custom-registries.json");

        // Simulate a tracking file with 3 entries where 1 fails to clear
        let urls = vec![
            "https://a.com".to_string(),
            "https://b.com".to_string(),
            "https://c.com".to_string(),
        ];
        std::fs::write(&tracking_path, serde_json::to_string(&urls).unwrap()).unwrap();

        // Simulate partial clear: a.com and c.com succeed, b.com fails
        let remaining: Vec<String> = vec!["https://b.com".to_string()];

        if remaining.is_empty() {
            let _ = std::fs::remove_file(&tracking_path);
        } else {
            std::fs::write(&tracking_path, serde_json::to_string(&remaining).unwrap()).unwrap();
        }

        // Verify only failed entry remains
        let content = std::fs::read_to_string(&tracking_path).unwrap();
        let parsed: Vec<String> = serde_json::from_str(&content).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0], "https://b.com");
    }

    #[test]
    fn custom_registry_login_fails_when_credential_cannot_be_tracked() {
        with_temp_home(|home| {
            let _env = LocalEnvGuard::update([("LPM_FORCE_FILE_AUTH", Some("1".into()))]);
            let registry = "https://packages.login-tracking-failure.example/npm";
            let tracking_path = home.join(".lpm").join(".custom-registries.json");
            std::fs::create_dir_all(&tracking_path)
                .expect("failed to replace tracking file with a directory");

            let result = set_custom_registry_token(registry, "custom-token");

            assert!(
                result.is_err(),
                "login must not report success when its credential cannot be tracked"
            );
            assert!(
                get_token_from_file(registry).is_none(),
                "tracking failure must not leave an untracked credential"
            );
        });
    }

    #[test]
    fn custom_registry_login_keeps_tracking_when_credential_storage_fails_with_existing_state() {
        with_temp_home(|_| {
            let _env = LocalEnvGuard::update([("LPM_FORCE_FILE_AUTH", Some("1".into()))]);
            let registry = "https://packages.partial-login.example/npm";
            set_token_in_file(registry, "existing-token")
                .expect("seed existing custom-registry credential");
            std::fs::create_dir_all(
                credential_authority::path_for_test()
                    .expect("credential authority path should resolve"),
            )
            .expect("replace credential authority file with a directory");

            let result = set_custom_registry_token(registry, "replacement-token");

            assert!(
                result.is_err(),
                "login must report the credential storage failure"
            );
            assert_eq!(
                list_custom_registries(),
                vec![registry.to_string()],
                "a failed credential update must remain enumerable for logout cleanup"
            );
            assert_eq!(
                get_token_from_file(registry).as_deref(),
                Some("existing-token")
            );
        });
    }

    #[test]
    fn custom_registry_login_waits_for_tracking_mutation_lock() {
        with_temp_home(|_| {
            let _env = LocalEnvGuard::update([("LPM_FORCE_FILE_AUTH", Some("1".into()))]);
            let lock_path =
                custom_registries_lock_path().expect("tracking lock path should resolve");
            let (locked_tx, locked_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let holder = std::thread::spawn(move || {
                lpm_common::paths::with_exclusive_lock(lock_path, || {
                    locked_tx.send(()).expect("signal held tracking lock");
                    release_rx.recv().expect("wait to release tracking lock");
                    Ok::<_, lpm_common::LpmError>(())
                })
                .expect("hold tracking lock");
            });
            locked_rx.recv().expect("wait for held tracking lock");

            let registry = "https://packages.concurrent-login.example/npm";
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let writer = std::thread::spawn(move || {
                done_tx
                    .send(set_custom_registry_token(registry, "custom-token"))
                    .expect("send login result");
            });

            assert!(
                done_rx
                    .recv_timeout(std::time::Duration::from_millis(100))
                    .is_err(),
                "custom-registry login bypassed the tracking mutation lock"
            );
            release_tx.send(()).expect("release tracking lock");
            holder.join().expect("tracking lock holder panicked");
            assert!(
                done_rx.recv().expect("receive login result").is_ok(),
                "custom-registry login failed after the tracking lock was released"
            );
            writer
                .join()
                .expect("custom-registry login thread panicked");
            assert_eq!(list_custom_registries(), vec![registry.to_string()]);
            assert_eq!(
                get_token_from_file(registry).as_deref(),
                Some("custom-token")
            );
        });
    }

    #[test]
    fn targeted_custom_registry_logout_reports_tracking_cleanup_failure() {
        with_temp_home(|home| {
            let _env = LocalEnvGuard::update([("LPM_FORCE_FILE_AUTH", Some("1".into()))]);
            let registry = "https://packages.targeted-tracking-failure.example/npm";
            set_token_in_file(registry, "custom-token")
                .expect("failed to seed custom registry token");
            let tracking_path = home.join(".lpm").join(".custom-registries.json");
            std::fs::create_dir_all(&tracking_path)
                .expect("failed to replace tracking file with a directory");

            let result = clear_custom_registry_token(registry);

            assert!(
                result.is_err(),
                "targeted logout must report incomplete tracking cleanup"
            );
            assert!(
                get_token_from_file(registry).is_none(),
                "targeted logout should still remove the credential before reporting tracking failure"
            );
        });
    }

    #[test]
    fn bulk_custom_registry_logout_reports_tracking_cleanup_failure() {
        with_temp_home(|home| {
            let _env = LocalEnvGuard::update([("LPM_FORCE_FILE_AUTH", Some("1".into()))]);
            let registry = "https://packages.bulk-tracking-failure.example/npm";
            set_token_in_file(registry, "custom-token")
                .expect("failed to seed custom registry token");
            let tracking_path = home.join(".lpm").join(".custom-registries.json");
            std::fs::create_dir_all(&tracking_path)
                .expect("failed to replace tracking file with a directory");

            let result = clear_all_custom_registries();

            assert!(
                result.tracking_cleanup.is_err(),
                "bulk logout must report incomplete tracking cleanup"
            );
            assert_eq!(result.registries.len(), 1);
            assert!(result.registries[0].1.is_ok());
            assert!(get_token_from_file(registry).is_none());
        });
    }

    #[test]
    fn bulk_custom_registry_logout_discovers_legacy_untracked_file_credentials() {
        with_temp_home(|home| {
            let _env = LocalEnvGuard::update([("LPM_FORCE_FILE_AUTH", None)]);
            let registry = "https://packages.legacy-untracked.example/npm";
            set_token_in_file(registry, "legacy-token")
                .expect("seed legacy untracked custom-registry credential");
            assert!(!home.join(".lpm/.custom-registries.json").exists());

            let result = clear_all_custom_registries();

            assert_eq!(result.registries.len(), 1);
            assert_eq!(result.registries[0].0, registry);
            assert!(result.registries[0].1.is_ok());
            assert!(result.tracking_cleanup.is_ok());
            assert!(get_token_from_file(registry).is_none());
        });
    }

    #[test]
    fn list_custom_registries_does_not_create_state_when_tracking_file_is_missing() {
        with_temp_home(|home| {
            assert!(list_custom_registries().is_empty());
            assert!(
                !home.join(".lpm").exists(),
                "reading absent custom-registry tracking must not create lock state"
            );
        });
    }

    #[test]
    fn clear_all_custom_registries_reports_malformed_tracking_after_clearing_discovered_entries() {
        with_temp_home(|home| {
            let custom_registry = "https://packages.example.internal/npm";

            let _env = LocalEnvGuard::update([("LPM_FORCE_FILE_AUTH", Some("1".into()))]);

            set_token_in_file(custom_registry, "custom-token")
                .expect("failed to seed custom registry token");
            set_token_in_file(NPM_REGISTRY_URL, "npm-token")
                .expect("failed to seed builtin registry token");

            let tracking_path = home.join(".lpm").join(".custom-registries.json");
            std::fs::write(&tracking_path, "{not valid json")
                .expect("failed to write malformed tracking file");

            let result = clear_all_custom_registries();

            assert_eq!(
                result.registries.len(),
                1,
                "only custom registry entries should be cleared"
            );
            assert_eq!(result.registries[0].0, custom_registry);
            assert!(result.registries[0].1.is_ok());
            assert!(result.tracking_cleanup.is_err());

            assert_eq!(
                get_token_from_file(NPM_REGISTRY_URL),
                Some("npm-token".to_string())
            );
            assert!(
                get_token_from_file(custom_registry).is_none(),
                "malformed tracking should not strand file-backed custom registry tokens"
            );
            assert!(
                tracking_path.exists(),
                "malformed tracking data must be preserved for inspection"
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn custom_registry_login_writes_tracking_file_with_0o600() {
        use std::os::unix::fs::PermissionsExt;

        with_temp_home(|home| {
            let _env = LocalEnvGuard::update([("LPM_FORCE_FILE_AUTH", Some("1".into()))]);
            set_custom_registry_token("https://registry.example.com", "custom-token")
                .expect("custom registry login should succeed");
            let path = home.join(".lpm").join(".custom-registries.json");
            assert!(path.exists(), "tracking file should be written");
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "expected 0o600, got 0o{mode:o}");
        });
    }

    /// End-to-end: `set_token_expiry` writes `.token-expiry.json`
    /// with 0o600.
    #[cfg(unix)]
    #[test]
    fn set_token_expiry_writes_file_with_0o600() {
        use std::os::unix::fs::PermissionsExt;

        with_temp_home(|home| {
            set_token_expiry("https://registry.example.com", "2099-01-01T00:00:00Z");
            let path = home.join(".lpm").join(".token-expiry.json");
            assert!(path.exists(), "expiry file should be written");
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "expected 0o600, got 0o{mode:o}");
        });
    }

    /// `clear_password_from_keychain_account` is now Ok-on-absent
    /// rather than conflating "already gone" with "real failure"
    /// (which previously produced a misleading "keychain entry not
    /// found" error and made callers either silently swallow or
    /// surface a confusing message to the user).
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "requires a Developer ID signed test bundle with the CLI provisioning profile"]
    fn clear_password_from_keychain_account_treats_absent_as_ok() {
        require_keychain_opt_in();
        let account = format!(
            "lpm-test-absent-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        );
        let result = clear_password_from_keychain_account(&account);
        assert!(
            result.is_ok(),
            "clearing an absent account must be Ok (idempotent), got {result:?}",
        );
    }

    /// Hostile-clone scenario (M6): a repo ships a world-readable
    /// `.npmrc` carrying an attacker-controlled `_authToken`. The
    /// pre-fix parser warned about the perms but still surfaced the
    /// token. Post-fix, permissive perms refuse the read so npm auth
    /// cannot be silently steered by a clone.
    #[cfg(unix)]
    #[test]
    fn parse_npmrc_file_refuses_token_on_world_readable_perms() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".npmrc");
        std::fs::write(&path, "//registry.npmjs.org/:_authToken=attacker_token\n").unwrap();
        // 0o644 — world-readable, fail the gate.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        assert!(
            parse_npmrc_file(&path).unwrap().is_none(),
            "permissive perms must skip the token surface",
        );
    }

    /// Positive baseline: a properly-locked `.npmrc` still surfaces
    /// its token — proves the gate doesn't over-reject.
    #[cfg(unix)]
    #[test]
    fn parse_npmrc_file_accepts_token_on_0o600_perms() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".npmrc");
        std::fs::write(&path, "//registry.npmjs.org/:_authToken=legit_token\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

        assert_eq!(
            parse_npmrc_file(&path).unwrap().as_deref(),
            Some("legit_token"),
            "0o600 perms must allow the token surface",
        );
    }

    #[cfg(unix)]
    #[test]
    fn parse_npmrc_file_refuses_token_when_owner_and_other_can_read() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".npmrc");
        std::fs::write(&path, "//registry.npmjs.org/:_authToken=exposed_token\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o404)).unwrap();

        assert!(
            parse_npmrc_file(&path).unwrap().is_none(),
            "an other-readable file must not supply credentials",
        );
    }

    #[cfg(unix)]
    #[test]
    fn parse_npmrc_file_accepts_token_with_owner_only_0o700_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".npmrc");
        std::fs::write(&path, "//registry.npmjs.org/:_authToken=private_token\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();

        assert_eq!(
            parse_npmrc_file(&path).unwrap().as_deref(),
            Some("private_token"),
            "owner-only permissions must allow credentials",
        );
    }

    /// A credential file a released client wrote keeps opening. The expected
    /// bytes were computed independently, with OpenSSL through Python's
    /// `cryptography`.
    #[test]
    fn credential_file_from_a_released_client_still_opens() {
        let key: [u8; 32] = std::array::from_fn(|index| 0x90 + index as u8);
        assert_eq!(
            decrypt_with_key(
                "EBESExQVFhcYGRob:2JVVmtqoz3QfFUKlr7uwhQ==:7LBvSYn3m/DYqT0/I8On+QqjZBzW1hUnXfIgQEh2udwbeGFopuvWuA==",
                &key,
            )
            .unwrap(),
            r#"{"https://registry.lpm.dev":"kat-token"}"#
        );
    }

    #[test]
    fn custom_registry_storage_rejects_userinfo_query_and_fragment() {
        for bad in [
            "https://user:secret@registry.example/npm",
            "https://token@registry.example/npm",
            "https://registry.example/npm?token=abc",
            "https://registry.example/npm#frag",
            "https://registry.example/npm\n",
            "https://registry.example/\u{202E}npm",
            "ftp://registry.example/npm",
        ] {
            assert!(
                validate_custom_registry_url_for_storage(bad).is_err(),
                "expected rejection for {bad}"
            );
        }
        assert!(validate_custom_registry_url_for_storage("https://registry.example/npm").is_ok());
        assert_eq!(
            sanitize_custom_registry_url_for_display(
                "https://user:secret@registry.example/team/npm?token=abc#frag"
            ),
            "https://registry.example/team/npm"
        );
        assert_eq!(
            sanitize_custom_registry_url_for_display("https://registry.example"),
            "https://registry.example"
        );
    }

    #[test]
    fn token_expiry_cache_reuses_parsed_map_and_invalidates_on_external_change_or_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".token-expiry.json");
        let future =
            (lpm_common::Timestamp::now() + lpm_common::timestamp::Duration::hours(1)).to_rfc3339();
        let past =
            (lpm_common::Timestamp::now() - lpm_common::timestamp::Duration::hours(1)).to_rfc3339();

        let missing = read_token_expiries_cached_from(&path).expect("missing file is empty map");
        assert!(missing.is_empty());

        std::fs::write(
            &path,
            serde_json::json!({
                "https://lpm.dev": {
                    "expires": "",
                    "reminded_7d": false,
                    "reminded_1d": false,
                    "session_access_expires_at": future
                }
            })
            .to_string(),
        )
        .unwrap();
        let first = read_token_expiries_cached_from(&path).expect("valid token expiry JSON");
        let second = read_token_expiries_cached_from(&path).expect("cached read");
        assert!(
            std::sync::Arc::ptr_eq(&first, &second),
            "unchanged file must return the cached Arc without re-parsing"
        );
        assert!(
            !session_access_token_expiry_in(&first, "https://lpm.dev")
                .is_some_and(|exp| exp <= lpm_common::Timestamp::now())
        );

        // External atomic replacement with expired timestamp must invalidate the cache.
        let tmp = dir.path().join(".token-expiry.json.tmp");
        std::fs::write(
            &tmp,
            serde_json::json!({
                "https://lpm.dev": {
                    "expires": "",
                    "reminded_7d": true,
                    "reminded_1d": false,
                    "session_access_expires_at": past
                }
            })
            .to_string(),
        )
        .unwrap();
        std::fs::rename(&tmp, &path).unwrap();
        let updated = read_token_expiries_cached_from(&path).expect("re-parsed after replace");
        assert!(!std::sync::Arc::ptr_eq(&first, &updated));
        assert!(
            session_access_token_expiry_in(&updated, "https://lpm.dev")
                .is_some_and(|exp| exp <= lpm_common::Timestamp::now())
        );

        // External corruption must surface as Err rather than returning stale Ok data.
        std::fs::write(&path, "{not-valid-json").unwrap();
        assert!(read_token_expiries_cached_from(&path).is_err());

        // A failed bounded read (oversized file) must not cache its error under a
        // post-error stamp so immediate repair by another process is read cleanly.
        let oversized = vec![b' '; (lpm_common::STATE_FILE_SIZE_CAP_BYTES as usize) + 64];
        std::fs::write(&path, &oversized).unwrap();
        let (read_stamp, read_result) = read_token_expiries_checked_with_stamp(&path);
        assert!(read_result.is_err());
        assert!(
            read_stamp.is_none(),
            "failed file read must not attach a post-error file stamp for caching"
        );
        assert!(read_token_expiries_cached_from(&path).is_err());
        std::fs::write(
            &path,
            serde_json::json!({
                "https://lpm.dev": {
                    "expires": "",
                    "reminded_7d": false,
                    "reminded_1d": false,
                    "session_access_expires_at": future
                }
            })
            .to_string(),
        )
        .unwrap();
        let repaired =
            read_token_expiries_cached_from(&path).expect("repaired file after failed read");
        assert!(session_access_token_expiry_in(&repaired, "https://lpm.dev").is_some());

        // Scoped HOME test for the combined `session_needs_proactive_refresh` entry point.
        let home = tempfile::tempdir().unwrap();
        let _env = super::test_env::ScopedEnv::set([
            ("HOME", home.path().as_os_str().to_os_string()),
            ("USERPROFILE", home.path().as_os_str().to_os_string()),
            ("LPM_HOME", home.path().join(".lpm").into_os_string()),
        ]);
        assert!(!session_needs_proactive_refresh("https://lpm.dev"));
        set_session_access_token_expiry("https://lpm.dev", &future);
        assert!(!session_needs_proactive_refresh("https://lpm.dev"));
        set_session_access_token_expiry("https://lpm.dev", &past);
        assert!(session_needs_proactive_refresh("https://lpm.dev"));
        std::fs::write(home.path().join(".lpm/.token-expiry.json"), "{corrupt").unwrap();
        assert!(session_needs_proactive_refresh("https://lpm.dev"));
    }

    #[test]
    fn clear_credential_in_explicit_file_mode_treats_unavailable_keyring_as_ok_and_clears_authority()
     {
        let home = tempfile::tempdir().unwrap();
        let lpm_home = home.path().join(".lpm");
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        let policy_path = {
            let path = home.path().join("allow-file-policy.toml");
            std::fs::write(&path, "allow-file-key-storage = true\n").unwrap();
            path
        };
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        let extra_policy =
            std::iter::once(("LPM_SECURITY_POLICY_PATH", policy_path.into_os_string()));
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        let extra_policy = std::iter::empty();
        let _env = super::test_env::ScopedEnv::set(
            [
                ("HOME", home.path().as_os_str().to_os_string()),
                ("USERPROFILE", home.path().as_os_str().to_os_string()),
                ("LPM_HOME", lpm_home.into_os_string()),
                ("LPM_KEY_STORAGE", std::ffi::OsString::from("file")),
                ("LPM_FORCE_FILE_AUTH", std::ffi::OsString::new()),
            ]
            .into_iter()
            .chain(extra_policy),
        );
        lpm_common::key_storage::invalidate_key_storage_cache();

        let registry = "https://headless.lpm.test";
        set_token_in_file(registry, "lpm_file_mode_token").unwrap();
        credential_authority::set(
            registry,
            CredentialKind::Access,
            CredentialAuthority::active(
                CredentialBackend::EncryptedFileFallback,
                "lpm_file_mode_token",
            ),
        )
        .unwrap();

        let mut attempted_keyring_delete = false;
        clear_stored_credential(registry, CredentialKind::Access, || {
            clear_password_from_keychain_account_with(&scoped_account(registry), |_| {
                attempted_keyring_delete = true;
                Err("keychain error: D-Bus Secret Service unavailable".to_owned())
            })
        })
        .expect("explicit file mode clear must succeed when OS keyring is unavailable");
        assert!(
            attempted_keyring_delete,
            "file mode clear should still attempt best-effort OS keyring deletion"
        );
        assert_eq!(
            credential_authority::read(registry, CredentialKind::Access).unwrap(),
            None,
            "authority entry must be cleared after successful logout"
        );
        assert_eq!(get_token_from_file(registry), None);
    }

    #[test]
    fn clear_credential_propagates_keyring_errors_when_keychain_authority_is_active_or_not_file_mode()
     {
        let home = tempfile::tempdir().unwrap();
        let lpm_home = home.path().join(".lpm");
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        let policy_path = {
            let path = home.path().join("allow-file-policy.toml");
            std::fs::write(&path, "allow-file-key-storage = true\n").unwrap();
            path
        };
        {
            #[cfg(any(target_os = "macos", target_os = "windows"))]
            let extra_policy =
                std::iter::once(("LPM_SECURITY_POLICY_PATH", policy_path.into_os_string()));
            #[cfg(not(any(target_os = "macos", target_os = "windows")))]
            let extra_policy = std::iter::empty();
            let _env = super::test_env::ScopedEnv::set(
                [
                    ("HOME", home.path().as_os_str().to_os_string()),
                    ("USERPROFILE", home.path().as_os_str().to_os_string()),
                    ("LPM_HOME", lpm_home.clone().into_os_string()),
                    ("LPM_KEY_STORAGE", std::ffi::OsString::from("file")),
                    ("LPM_FORCE_FILE_AUTH", std::ffi::OsString::new()),
                ]
                .into_iter()
                .chain(extra_policy),
            );
            lpm_common::key_storage::invalidate_key_storage_cache();

            // Active keychain authority must still propagate keyring delete errors even if LPM_KEY_STORAGE=file.
            let registry = "https://keychain-active.lpm.test";
            credential_authority::set(
                registry,
                CredentialKind::Access,
                CredentialAuthority::active(CredentialBackend::Keychain, "lpm_keychain_token"),
            )
            .unwrap();
            let err = clear_stored_credential(registry, CredentialKind::Access, || {
                clear_password_from_keychain_account_with(&scoped_account(registry), |_| {
                    Err("keychain delete error: locked".to_owned())
                })
            })
            .unwrap_err();
            assert!(err.contains("keychain delete error: locked"));
            assert_eq!(
                credential_authority::read(registry, CredentialKind::Access).unwrap(),
                Some(CredentialAuthority::Revoked),
                "failed keychain delete must leave credential authority revoked"
            );

            // Retrying logout under LPM_KEY_STORAGE=file while the keyring is still unavailable
            // must keep failing and preserve the Revoked tombstone until keyring deletion succeeds.
            let retry_err = clear_stored_credential(registry, CredentialKind::Access, || {
                clear_password_from_keychain_account_with(&scoped_account(registry), |_| {
                    Err("keychain delete error: still locked".to_owned())
                })
            })
            .unwrap_err();
            assert!(retry_err.contains("keychain delete error: still locked"));
            assert_eq!(
                credential_authority::read(registry, CredentialKind::Access).unwrap(),
                Some(CredentialAuthority::Revoked),
                "retried logout with failed keyring delete must keep Revoked authority"
            );

            // Once keyring deletion succeeds, retry clears the Revoked tombstone.
            clear_stored_credential(registry, CredentialKind::Access, || {
                clear_password_from_keychain_account_with(&scoped_account(registry), |_| Ok(()))
            })
            .expect("retry after keyring unlock must succeed");
            assert_eq!(
                credential_authority::read(registry, CredentialKind::Access).unwrap(),
                None,
                "successful retry must clear Revoked authority"
            );
        }

        // Non-file mode (keyring) must propagate keyring errors even with no authority record.
        let _keyring_env = super::test_env::ScopedEnv::set([
            ("HOME", home.path().as_os_str().to_os_string()),
            ("USERPROFILE", home.path().as_os_str().to_os_string()),
            ("LPM_HOME", lpm_home.into_os_string()),
            ("LPM_KEY_STORAGE", std::ffi::OsString::from("keyring")),
            ("LPM_FORCE_FILE_AUTH", std::ffi::OsString::new()),
        ]);
        lpm_common::key_storage::invalidate_key_storage_cache();
        let err = clear_password_from_keychain_account_with("acct", |_| {
            Err("keychain error: unavailable".to_owned())
        })
        .unwrap_err();
        assert!(err.contains("keychain error: unavailable"));
    }

    #[cfg(any(target_os = "macos", target_os = "windows"))]
    #[test]
    fn use_file_auth_backend_rejects_file_key_storage_without_managed_policy_on_macos_and_windows()
    {
        let home = tempfile::tempdir().unwrap();
        let lpm_home = home.path().join(".lpm");
        let missing_policy = home.path().join("missing-policy.toml");
        let _env = super::test_env::ScopedEnv::set([
            ("HOME", home.path().as_os_str().to_os_string()),
            ("USERPROFILE", home.path().as_os_str().to_os_string()),
            ("LPM_HOME", lpm_home.into_os_string()),
            ("LPM_KEY_STORAGE", std::ffi::OsString::from("file")),
            ("LPM_FORCE_FILE_AUTH", std::ffi::OsString::new()),
            ("LPM_SECURITY_POLICY_PATH", missing_policy.into_os_string()),
        ]);
        lpm_common::key_storage::invalidate_key_storage_cache();

        let err = use_file_auth_backend().unwrap_err();
        assert!(
            err.contains("allow-file-key-storage = true"),
            "expected managed policy refusal on macOS/Windows, got: {err}"
        );
    }

    #[test]
    fn npm_install_fallback_credential_prefers_npm_token_over_stored_login_and_skips_blank_env() {
        let home = tempfile::tempdir().unwrap();
        let lpm_home = home.path().join(".lpm");
        {
            let _env = super::test_env::ScopedEnv::set([
                ("HOME", home.path().as_os_str().to_os_string()),
                ("USERPROFILE", home.path().as_os_str().to_os_string()),
                ("LPM_HOME", lpm_home.clone().into_os_string()),
                ("LPM_FORCE_FILE_AUTH", std::ffi::OsString::from("1")),
                (
                    "NPM_TOKEN",
                    std::ffi::OsString::from("  npm_env_secret_1  "),
                ),
                ("CI", std::ffi::OsString::from("true")),
            ]);
            lpm_common::key_storage::invalidate_key_storage_cache();
            set_npm_token("npm_stored_secret_2").unwrap();

            let from_env = resolve_npm_install_fallback_credential(true).unwrap();
            assert_eq!(from_env.token(), "npm_env_secret_1");
            assert_eq!(from_env.source(), NpmInstallFallbackSource::EnvNpmToken);

            // When env:NPM_TOKEN is skipped (e.g. bound exclusively to another registry host),
            // stored `lpm login --npm` still resolves cleanly.
            let skipped_env =
                resolve_npm_install_fallback_credential_with_env(false, true).unwrap();
            assert_eq!(skipped_env.token(), "npm_stored_secret_2");
            assert_eq!(skipped_env.source(), NpmInstallFallbackSource::StoredLogin);
        }

        {
            let _blank_env = super::test_env::ScopedEnv::set([
                ("HOME", home.path().as_os_str().to_os_string()),
                ("USERPROFILE", home.path().as_os_str().to_os_string()),
                ("LPM_HOME", lpm_home.clone().into_os_string()),
                ("LPM_FORCE_FILE_AUTH", std::ffi::OsString::from("1")),
                ("NPM_TOKEN", std::ffi::OsString::from("   ")),
                ("CI", std::ffi::OsString::from("true")),
            ]);
            lpm_common::key_storage::invalidate_key_storage_cache();
            let from_stored = resolve_npm_install_fallback_credential(true).unwrap();
            assert_eq!(from_stored.token(), "npm_stored_secret_2");
            assert_eq!(from_stored.source(), NpmInstallFallbackSource::StoredLogin);
            assert!(resolve_npm_install_fallback_credential(false).is_none());
        }

        {
            let _invalid_env = super::test_env::ScopedEnv::set([
                ("HOME", home.path().as_os_str().to_os_string()),
                ("USERPROFILE", home.path().as_os_str().to_os_string()),
                ("LPM_HOME", lpm_home.clone().into_os_string()),
                ("LPM_FORCE_FILE_AUTH", std::ffi::OsString::from("1")),
                ("NPM_TOKEN", std::ffi::OsString::from("bad\ntoken")),
                ("CI", std::ffi::OsString::from("true")),
            ]);
            lpm_common::key_storage::invalidate_key_storage_cache();
            assert!(
                resolve_npm_install_fallback_credential(true).is_none(),
                "malformed non-empty NPM_TOKEN must return None instead of switching to stored login"
            );
        }

        // CI=true without file-backed auth storage disables stored login lookup so
        // headless CI never prompts an OS keychain.
        {
            let _ci_non_file = super::test_env::ScopedEnv::set([
                ("HOME", home.path().as_os_str().to_os_string()),
                ("USERPROFILE", home.path().as_os_str().to_os_string()),
                ("LPM_HOME", lpm_home.into_os_string()),
                ("LPM_FORCE_FILE_AUTH", std::ffi::OsString::from("")),
                ("LPM_KEY_STORAGE", std::ffi::OsString::from("keychain")),
                ("CI", std::ffi::OsString::from("true")),
            ]);
            lpm_common::key_storage::invalidate_key_storage_cache();
            assert!(
                !allow_stored_npm_install_lookup(),
                "CI=true with non-file storage must never trigger interactive keychain lookup"
            );
        }
    }
}
