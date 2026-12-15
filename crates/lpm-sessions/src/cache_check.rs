//! The last remote cache check per account, which `lpm cache status`
//! records so Sessions can show a cache badge without contacting the service
//! or reading credentials itself.
//!
//! An account is a digest of the provider, the cache server, the team and
//! the credential source. A token enters it only as a keyed hash under a
//! random key that never leaves the LPM home, so no account names a secret
//! or a hash anyone could test guesses against.

use crate::private_dir::{ensure_private_directory, may_read_private_state_in};
use lpm_common::{LpmError, LpmRoot};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const CHECK_FILE_CAP_BYTES: u64 = 16 * 1024;
const SCOPE_KEY_BYTES: usize = 32;

/// How long a check stands before Sessions shows the cache as unverified again.
pub const CHECK_FRESH_FOR_MS: u64 = 24 * 60 * 60 * 1000;

/// How far ahead of the reader's clock a check may be dated and still
/// count: further ahead, it was made by a clock that has since moved back.
pub const CLOCK_AHEAD_TOLERANCE_MS: u64 = 60_000;

/// One remote cache check, without credentials, usage figures or URLs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteCacheCheck {
    pub provider: String,
    /// The account the check was for, as [`account_key`] gives it.
    pub account: String,
    pub checked_at_ms: u64,
    /// When the credential the check used stops working, where its
    /// provider says, such as a GitHub Actions job's runtime token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until_ms: Option<u64>,
    pub outcome: CheckOutcome,
}

/// What the service answered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum CheckOutcome {
    /// The service reported its state for the account.
    Status {
        status: ServiceStatus,
        /// The credential can read but not write.
        #[serde(default)]
        read_only: bool,
    },
    /// The request failed or the service refused the credential.
    Failed,
    /// An outcome a newer CLI recorded that this one doesn't know.
    #[serde(other)]
    Unknown,
}

/// The remote cache's own state for an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceStatus {
    Enabled,
    Disabled,
    Paused,
    OverLimit,
    /// The credential may upload but not restore, as a GitHub Actions job
    /// in write-only cache mode.
    WriteOnly,
    #[serde(other)]
    Unknown,
}

impl ServiceStatus {
    /// Reads the status string the remote cache API returns.
    pub fn from_api(status: Option<&str>) -> Self {
        match status {
            Some("enabled") => Self::Enabled,
            Some("disabled") => Self::Disabled,
            Some("paused") => Self::Paused,
            Some("over_limit") => Self::OverLimit,
            Some("write-only") => Self::WriteOnly,
            _ => Self::Unknown,
        }
    }
}

/// The parts that tell one remote cache account from another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountScope<'a> {
    pub provider: &'a str,
    /// The cache server's URL, or the repository for GitHub's cache.
    pub server: Option<&'a str>,
    pub team: Option<&'a str>,
    /// Where the credential comes from, such as `login`, or a variable's
    /// name with [`credential_tag`] of its value.
    pub credential: &'a str,
}

/// The account key a check is filed under: 32 lowercase hex digits.
pub fn account_key(scope: AccountScope<'_>) -> String {
    use sha2::Digest as _;

    let mut digest = sha2::Sha256::new();
    for part in [
        Some(scope.provider),
        scope.server,
        scope.team,
        Some(scope.credential),
    ] {
        match part {
            Some(part) => {
                digest.update([1]);
                digest.update(u64::try_from(part.len()).unwrap_or(u64::MAX).to_le_bytes());
                digest.update(part.as_bytes());
            }
            None => digest.update([0]),
        }
    }
    hex::encode(&digest.finalize()[..16])
}

fn is_account_key(key: &str) -> bool {
    key.len() == 32
        && key
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// A keyed hash of a credential's value under this LPM home's own random
/// key, which tells two tokens apart without recording either.
pub fn credential_tag(root: &LpmRoot, secret: &str) -> Result<String, LpmError> {
    use sha2::Digest as _;

    let key = scope_key(root)?;
    // HMAC-SHA-256 (RFC 2104) with a 32-byte key, which fits one block.
    let mut inner_pad = [0x36u8; 64];
    let mut outer_pad = [0x5cu8; 64];
    for (index, byte) in key.iter().enumerate() {
        inner_pad[index] ^= byte;
        outer_pad[index] ^= byte;
    }
    let inner = sha2::Sha256::new()
        .chain_update(inner_pad)
        .chain_update(secret.as_bytes())
        .finalize();
    let outer = sha2::Sha256::new()
        .chain_update(outer_pad)
        .chain_update(inner)
        .finalize();
    Ok(hex::encode(&outer[..16]))
}

/// This LPM home's random key for [`credential_tag`], made on first use.
/// Concurrent first uses agree on one key: each writes its own file and
/// puts it in place without replacing, and the first one wins. A key file
/// of the wrong length is replaced, so a damaged one heals.
fn scope_key(root: &LpmRoot) -> Result<[u8; SCOPE_KEY_BYTES], LpmError> {
    let directory = root.sessions_dir();
    // Before a key is taken from it: a linked folder holds another home's.
    ensure_private_directory(&directory)?;
    let path = directory.join("account-scope.key");
    let damaged = match read_scope_key(&path) {
        StoredKey::Key(key) => return Ok(key),
        StoredKey::Missing => false,
        StoredKey::Damaged => true,
        StoredKey::Unusable(error) => return Err(error),
    };
    let candidate = directory.join(format!(
        ".account-scope.key-{:032x}",
        rand::random::<u128>()
    ));
    let key: [u8; SCOPE_KEY_BYTES] = rand::random();
    write_owner_only(&candidate, key)?;
    let placed = if damaged {
        std::fs::rename(&candidate, &path).map(|()| true)
    } else {
        place_without_replacing(&candidate, &path)
    };
    let _ = std::fs::remove_file(&candidate);
    match placed? {
        true => Ok(key),
        false => match read_scope_key(&path) {
            StoredKey::Key(key) => Ok(key),
            StoredKey::Unusable(error) => Err(error),
            StoredKey::Missing | StoredKey::Damaged => Err(LpmError::Io(std::io::Error::other(
                format!("{} is not a {SCOPE_KEY_BYTES}-byte key", path.display()),
            ))),
        },
    }
}

/// Puts `candidate` at `path` unless something is there. `false` when
/// another key won.
fn place_without_replacing(candidate: &Path, path: &Path) -> std::io::Result<bool> {
    match std::fs::hard_link(candidate, path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(link_error) => match lpm_common::rename_without_replacing(candidate, path) {
            Ok(true) => Ok(true),
            Ok(false) => Err(link_error),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(error) => Err(error),
        },
    }
}

enum StoredKey {
    Key([u8; SCOPE_KEY_BYTES]),
    Missing,
    /// A regular file of the wrong length.
    Damaged,
    Unusable(LpmError),
}

fn read_scope_key(path: &Path) -> StoredKey {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return StoredKey::Missing,
        Err(error) => return StoredKey::Unusable(LpmError::Io(error)),
        Ok(metadata) if !metadata.is_file() => {
            return StoredKey::Unusable(LpmError::Io(std::io::Error::other(format!(
                "{} is not a regular file",
                path.display()
            ))));
        }
        Ok(_) => {}
    }
    match lpm_common::read_regular_file_capped_with_metadata(path, SCOPE_KEY_BYTES as u64) {
        Ok((bytes, _)) => bytes.try_into().map_or(StoredKey::Damaged, StoredKey::Key),
        Err(lpm_common::BoundedReadError::TooLarge { .. }) => StoredKey::Damaged,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => StoredKey::Missing,
        Err(error) => StoredKey::Unusable(LpmError::Io(std::io::Error::other(error.to_string()))),
    }
}

/// A check's file carries the generation it was made in, so a check that
/// ran across a login or logout lands where no reader looks instead of over
/// the next login's check.
fn check_path(root: &LpmRoot, account: &str, generation: &str) -> PathBuf {
    root.sessions_dir()
        .join("remote-cache")
        .join(format!("{account}.{generation}.json"))
}

fn write_check(root: &LpmRoot, check: &RemoteCacheCheck, generation: &str) -> Result<(), LpmError> {
    if !is_account_key(&check.account) {
        return Err(LpmError::Internal(
            "a remote cache account key is 32 lowercase hex digits".into(),
        ));
    }
    let path = check_path(root, &check.account, generation);
    let directory = path
        .parent()
        .ok_or_else(|| LpmError::Internal("remote cache check path has no directory".into()))?;
    ensure_private_directory(&root.sessions_dir())?;
    ensure_private_directory(directory)?;
    write_owner_only(&path, serde_json::to_vec(check)?)?;
    Ok(())
}

/// Which logins the recorded checks belong to: it changes with every
/// [`forget_all`], so a check that was running across a login or logout
/// can tell it no longer stands. `0` before the first, and `None` when it
/// can't be read, since the first one's checks may still be on disk.
pub fn generation(root: &LpmRoot) -> Option<String> {
    // Checks read through a link are another home's, which this one's
    // logins and logouts never replace.
    let sessions = root.sessions_dir();
    if !may_read_private_state_in(&sessions)
        || !may_read_private_state_in(&sessions.join("remote-cache"))
    {
        return None;
    }
    match lpm_common::read_regular_file_capped_with_metadata(&generation_path(root), 64) {
        Ok((bytes, _)) => String::from_utf8(bytes)
            .ok()
            .filter(|generation| is_generation(generation)),
        Err(lpm_common::BoundedReadError::NotFound { .. }) => Some(INITIAL_GENERATION.to_string()),
        Err(_) => None,
    }
}

const INITIAL_GENERATION: &str = "0";

fn is_generation(text: &str) -> bool {
    text == INITIAL_GENERATION || is_account_key(text)
}

fn generation_path(root: &LpmRoot) -> PathBuf {
    root.sessions_dir().join("remote-cache").join("generation")
}

/// Files `check` under `generation_seen`, the generation read before the
/// check began: a check made with the previous login never stands for the
/// next one, even when the login happens while it is being written. Returns
/// whether it was filed for the current generation.
pub fn record_if_current(
    root: &LpmRoot,
    check: &RemoteCacheCheck,
    generation_seen: &str,
) -> Result<bool, LpmError> {
    record_if_current_at(root, check, generation_seen, crate::model::now_ms())
}

fn record_if_current_at(
    root: &LpmRoot,
    check: &RemoteCacheCheck,
    generation_seen: &str,
    now_ms: u64,
) -> Result<bool, LpmError> {
    if !is_generation(generation_seen) {
        return Ok(false);
    }
    let Some(_held) = lock_checks(root)? else {
        return Ok(false);
    };
    if generation(root).as_deref() != Some(generation_seen) {
        return Ok(false);
    }
    // A check that finished later may have been filed first, unless its
    // date lies ahead of the clock now, set from a clock that was ahead.
    if read(root, &check.account).is_some_and(|filed| {
        filed.checked_at_ms > check.checked_at_ms
            && filed.checked_at_ms <= now_ms.saturating_add(CLOCK_AHEAD_TOLERANCE_MS)
    }) {
        return Ok(false);
    }
    write_check(root, check, generation_seen)?;
    Ok(true)
}

/// How long filing or forgetting checks waits for another to finish: each
/// holds the lock for a few file operations, and a wait this short never
/// prints the lock hint.
const CHECKS_LOCK_WAIT: std::time::Duration = std::time::Duration::from_millis(900);

/// Serializes filing a check with forgetting them, so a login's new
/// generation and its sweep never interleave with another login's or with
/// a check being filed. `None` when another held it past the wait.
fn lock_checks(
    root: &LpmRoot,
) -> Result<Option<lpm_common::SingleFileExclusiveLockHandle>, LpmError> {
    let directory = root.sessions_dir().join("remote-cache");
    ensure_private_directory(&root.sessions_dir())?;
    ensure_private_directory(&directory)?;
    let file = lpm_common::open_lock_file_nofollow(&directory.join(".lock"))?;
    lpm_common::acquire_single_file_exclusive_lock_from_file_within(file, CHECKS_LOCK_WAIT)
}

/// Removes every recorded check. A login or logout changes whose account a
/// stored login names, which the account key, made without reading the
/// login, can't tell apart.
pub fn forget_all(root: &LpmRoot) -> Result<usize, LpmError> {
    let directory = root.sessions_dir().join("remote-cache");
    ensure_private_directory(&root.sessions_dir())?;
    ensure_private_directory(&directory)?;
    // A new generation hides every earlier check at once, whatever holds
    // the lock: readers look only at the current one.
    write_owner_only(
        &generation_path(root),
        format!("{:032x}", rand::random::<u128>()),
    )?;
    // The sweep only tidies; a busy lock leaves files nothing reads.
    let Some(_held) = lock_checks(root)? else {
        return Ok(0);
    };
    // Read under the lock: a login since ours may have replaced it, and its
    // checks stay.
    let Some(current) = generation(root) else {
        return Ok(0);
    };
    let entries = std::fs::read_dir(&directory)?;
    let mut removed = 0;
    for entry in entries {
        let entry = entry?;
        let is_check = entry
            .file_name()
            .to_str()
            .and_then(|name| name.strip_suffix(".json"))
            .and_then(|stem| stem.split_once('.'))
            .is_some_and(|(account, generation)| {
                is_account_key(account) && is_generation(generation) && generation != current
            });
        if is_check {
            match std::fs::remove_file(entry.path()) {
                Ok(()) => removed += 1,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(LpmError::Io(error)),
            }
        }
    }
    Ok(removed)
}

/// The latest check for `account`, when one was recorded and still reads.
pub fn read(root: &LpmRoot, account: &str) -> Option<RemoteCacheCheck> {
    read_in(root, &generation(root)?, account)
}

/// The check recorded for `account` in `generation`, for a reader that
/// looks up several accounts in one [`generation`].
pub fn read_in(root: &LpmRoot, generation: &str, account: &str) -> Option<RemoteCacheCheck> {
    if !is_account_key(account) {
        return None;
    }
    let (bytes, _) = lpm_common::read_regular_file_capped_with_metadata(
        &check_path(root, account, generation),
        CHECK_FILE_CAP_BYTES,
    )
    .ok()?;
    serde_json::from_slice::<RemoteCacheCheck>(&bytes)
        .ok()
        .filter(|check| check.account == account)
}

/// Replaces `path` with `contents` in a file only its owner can open from
/// the moment it exists.
fn write_owner_only(path: &Path, contents: impl AsRef<[u8]>) -> Result<(), LpmError> {
    lpm_common::write_file_atomic_with_options(
        path,
        contents,
        lpm_common::AtomicWriteOptions::new().owner_only(),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope<'a>(
        server: Option<&'a str>,
        team: Option<&'a str>,
        credential: &'a str,
    ) -> AccountScope<'a> {
        AccountScope {
            provider: "lpm",
            server,
            team,
            credential,
        }
    }

    #[test]
    fn a_recorded_check_reads_back_under_its_account_key() {
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().join("lpm"));
        let account = account_key(scope(Some("https://lpm.dev/v8"), Some("acme"), "login"));
        let check = RemoteCacheCheck {
            provider: "lpm".to_string(),
            valid_until_ms: None,
            account: account.clone(),
            checked_at_ms: 42,
            outcome: CheckOutcome::Status {
                status: ServiceStatus::Paused,
                read_only: false,
            },
        };

        assert!(record_if_current(&root, &check, INITIAL_GENERATION).unwrap());

        assert_eq!(read(&root, &account), Some(check));
        assert_eq!(
            read(
                &root,
                &account_key(scope(Some("https://lpm.dev/v8"), None, "login"))
            ),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn checks_and_keys_are_never_written_through_a_link_to_another_folder() {
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().join("lpm"));
        let elsewhere = temp.path().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::create_dir_all(root.sessions_dir()).unwrap();
        std::os::unix::fs::symlink(&elsewhere, root.sessions_dir().join("remote-cache")).unwrap();
        let check = RemoteCacheCheck {
            provider: "lpm".to_string(),
            valid_until_ms: None,
            account: account_key(scope(Some("https://lpm.dev/v8"), None, "login")),
            checked_at_ms: 42,
            outcome: CheckOutcome::Failed,
        };

        assert!(record_if_current(&root, &check, INITIAL_GENERATION).is_err());

        std::fs::remove_file(root.sessions_dir().join("remote-cache")).unwrap();
        std::fs::remove_dir(root.sessions_dir()).unwrap();
        std::os::unix::fs::symlink(&elsewhere, root.sessions_dir()).unwrap();

        assert!(credential_tag(&root, "secret").is_err());
        assert!(record_if_current(&root, &check, INITIAL_GENERATION).is_err());
        assert_eq!(
            std::fs::read_dir(&elsewhere).unwrap().count(),
            0,
            "a check or key was written into the folder a link named"
        );
    }

    #[cfg(unix)]
    #[test]
    fn checks_and_keys_of_another_home_are_never_read_through_a_link() {
        let temp = tempfile::tempdir().unwrap();
        let other = LpmRoot::from_dir(temp.path().join("other"));
        let root = LpmRoot::from_dir(temp.path().join("lpm"));
        let account = account_key(scope(Some("https://lpm.dev/v8"), None, "login"));
        let healthy = RemoteCacheCheck {
            provider: "lpm".to_string(),
            valid_until_ms: None,
            account: account.clone(),
            checked_at_ms: 42,
            outcome: CheckOutcome::Status {
                status: ServiceStatus::Enabled,
                read_only: false,
            },
        };
        assert!(record_if_current(&other, &healthy, INITIAL_GENERATION).unwrap());
        credential_tag(&other, "secret").unwrap();
        std::fs::create_dir_all(root.sessions_dir()).unwrap();
        std::os::unix::fs::symlink(
            other.sessions_dir().join("remote-cache"),
            root.sessions_dir().join("remote-cache"),
        )
        .unwrap();

        assert_eq!(generation(&root), None);
        assert_eq!(read(&root, &account), None, "another home's check was read");

        std::fs::remove_file(root.sessions_dir().join("remote-cache")).unwrap();
        std::fs::remove_dir(root.sessions_dir()).unwrap();
        std::os::unix::fs::symlink(other.sessions_dir(), root.sessions_dir()).unwrap();

        assert_eq!(generation(&root), None);
        assert_eq!(read(&root, &account), None, "another home's check was read");
        assert!(
            credential_tag(&root, "secret").is_err(),
            "another home's key tagged this home's credential"
        );
    }

    #[test]
    fn a_check_a_newer_cli_wrote_with_values_this_one_lacks_still_reads() {
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().join("lpm"));
        let account = account_key(scope(Some("https://lpm.dev/v8"), Some("acme"), "login"));
        let written = |outcome: serde_json::Value| {
            let check = serde_json::json!({
                "provider": "lpm",
                "account": account,
                "checkedAtMs": 42,
                "outcome": outcome,
            });
            let path = check_path(&root, &account, &generation(&root).unwrap());
            ensure_private_directory(path.parent().unwrap()).unwrap();
            std::fs::write(path, check.to_string()).unwrap();
            read(&root, &account).map(|check| check.outcome)
        };

        assert_eq!(
            written(
                serde_json::json!({"result": "status", "status": "throttled", "read_only": false})
            ),
            Some(CheckOutcome::Status {
                status: ServiceStatus::Unknown,
                read_only: false,
            })
        );
        assert_eq!(
            written(serde_json::json!({"result": "status", "status": "enabled"})),
            Some(CheckOutcome::Status {
                status: ServiceStatus::Enabled,
                read_only: false,
            })
        );
        assert_eq!(
            written(serde_json::json!({"result": "partial", "detail": 1})),
            Some(CheckOutcome::Unknown)
        );
    }

    #[cfg(unix)]
    #[test]
    fn special_files_in_place_of_a_check_or_the_scope_key_never_block() {
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().join("lpm"));
        let account = account_key(scope(Some("https://lpm.dev/v8"), None, "login"));
        let check = check_path(&root, &account, &generation(&root).unwrap());
        std::fs::create_dir_all(check.parent().unwrap()).unwrap();
        let key = root.sessions_dir().join("account-scope.key");
        for fifo in [&check, &key] {
            let name = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
            // SAFETY: `name` is a NUL-terminated path that outlives the call.
            assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        }
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let check = read(&root, &account);
            let tag = credential_tag(&root, "token");
            let _ = done.send((check, tag.is_err()));
        });

        let (check, tag_failed) = finished
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("a FIFO blocked the read");
        assert_eq!(check, None);
        assert!(tag_failed, "a FIFO was taken for the scope key");
    }

    #[test]
    fn a_scope_key_of_the_wrong_length_is_replaced_and_then_kept() {
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().join("lpm"));
        std::fs::create_dir_all(root.sessions_dir()).unwrap();
        let key = root.sessions_dir().join("account-scope.key");
        std::fs::write(&key, b"short").unwrap();

        let first = credential_tag(&root, "token").expect("a damaged key never healed");
        let second = credential_tag(&root, "token").unwrap();

        assert_eq!(first, second);
        assert_eq!(std::fs::read(&key).unwrap().len(), SCOPE_KEY_BYTES);
    }

    #[test]
    fn forgetting_checks_removes_only_recorded_checks() {
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().join("lpm"));
        let account = account_key(scope(Some("https://lpm.dev/v8"), None, "login"));
        assert!(
            record_if_current(
                &root,
                &RemoteCacheCheck {
                    provider: "lpm".to_string(),
                    valid_until_ms: None,
                    account: account.clone(),
                    checked_at_ms: 42,
                    outcome: CheckOutcome::Failed,
                },
                INITIAL_GENERATION,
            )
            .unwrap()
        );
        let other =
            check_path(&root, &account, &generation(&root).unwrap()).with_file_name("notes.txt");
        std::fs::write(&other, b"kept").unwrap();

        assert_eq!(forget_all(&root).unwrap(), 1);

        assert_eq!(read(&root, &account), None);
        assert!(other.is_file());
        assert_eq!(
            forget_all(&LpmRoot::from_dir(temp.path().join("absent"))).unwrap(),
            0
        );
    }

    #[test]
    fn a_check_made_across_a_login_change_is_not_filed() {
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().join("lpm"));
        let account = account_key(scope(Some("https://lpm.dev/v8"), None, "login"));
        let check = RemoteCacheCheck {
            provider: "lpm".to_string(),
            valid_until_ms: None,
            account: account.clone(),
            checked_at_ms: 42,
            outcome: CheckOutcome::Failed,
        };
        let before = generation(&root).unwrap();

        forget_all(&root).unwrap();

        assert!(!record_if_current(&root, &check, &before).unwrap());
        assert_eq!(read(&root, &account), None);
        assert!(record_if_current(&root, &check, &generation(&root).unwrap()).unwrap());
        assert_eq!(read(&root, &account), Some(check));
    }

    #[test]
    fn a_check_that_ran_across_a_login_never_replaces_the_next_login_s_check() {
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().join("lpm"));
        let account = account_key(scope(Some("https://lpm.dev/v8"), None, "login"));
        let check = |checked_at_ms, outcome| RemoteCacheCheck {
            provider: "lpm".to_string(),
            valid_until_ms: None,
            account: account.clone(),
            checked_at_ms,
            outcome,
        };
        let before = generation(&root).unwrap();
        forget_all(&root).unwrap();
        let next_login = check(
            2,
            CheckOutcome::Status {
                status: ServiceStatus::Enabled,
                read_only: false,
            },
        );
        assert!(record_if_current(&root, &next_login, &generation(&root).unwrap()).unwrap());

        // The previous login's check passed its comparison before the login
        // and writes only now.
        write_check(&root, &check(1, CheckOutcome::Failed), &before).unwrap();

        assert_eq!(read(&root, &account), Some(next_login));
    }

    #[test]
    fn a_login_hides_the_previous_checks_even_while_a_check_is_being_filed() {
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().join("lpm"));
        let account = account_key(scope(Some("https://lpm.dev/v8"), None, "login"));
        assert!(
            record_if_current(
                &root,
                &RemoteCacheCheck {
                    provider: "lpm".to_string(),
                    valid_until_ms: None,
                    account: account.clone(),
                    checked_at_ms: 42,
                    outcome: CheckOutcome::Failed,
                },
                INITIAL_GENERATION,
            )
            .unwrap()
        );
        let held = lock_checks(&root).unwrap().unwrap();

        forget_all(&root).unwrap();

        assert_eq!(
            read(&root, &account),
            None,
            "a check made under the previous login still stands"
        );
        drop(held);
    }

    #[test]
    fn an_older_check_never_replaces_a_newer_one() {
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().join("lpm"));
        let account = account_key(scope(Some("https://lpm.dev/v8"), None, "login"));
        let check = |checked_at_ms, outcome| RemoteCacheCheck {
            provider: "lpm".to_string(),
            valid_until_ms: None,
            account: account.clone(),
            checked_at_ms,
            outcome,
        };
        let current = generation(&root).unwrap();
        let newer = check(2_000, CheckOutcome::Failed);
        assert!(record_if_current(&root, &newer, &current).unwrap());

        let older = check(
            1_500,
            CheckOutcome::Status {
                status: ServiceStatus::Enabled,
                read_only: false,
            },
        );
        assert!(!record_if_current(&root, &older, &current).unwrap());

        assert_eq!(read(&root, &account), Some(newer));
    }

    #[test]
    fn a_damaged_generation_hides_the_checks_of_the_first_one() {
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().join("lpm"));
        let account = account_key(scope(Some("https://lpm.dev/v8"), None, "login"));
        let check = RemoteCacheCheck {
            provider: "lpm".to_string(),
            valid_until_ms: None,
            account: account.clone(),
            checked_at_ms: 42,
            outcome: CheckOutcome::Failed,
        };
        assert!(record_if_current(&root, &check, INITIAL_GENERATION).unwrap());

        std::fs::write(generation_path(&root), "not a generation").unwrap();

        assert_eq!(read(&root, &account), None);
        assert!(!record_if_current(&root, &check, INITIAL_GENERATION).unwrap());
    }

    #[test]
    fn a_check_filed_by_a_clock_set_ahead_gives_way_to_a_current_one() {
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().join("lpm"));
        let account = account_key(scope(Some("https://lpm.dev/v8"), None, "login"));
        let check = |checked_at_ms, outcome| RemoteCacheCheck {
            provider: "lpm".to_string(),
            valid_until_ms: None,
            account: account.clone(),
            checked_at_ms,
            outcome,
        };
        let current = generation(&root).unwrap();
        let now = 1_800_000_000_000;
        let thirty_days = 30 * 24 * 60 * 60 * 1000;
        let from_a_clock_set_ahead = check(now + thirty_days, CheckOutcome::Failed);
        assert!(
            record_if_current_at(&root, &from_a_clock_set_ahead, &current, now + thirty_days)
                .unwrap()
        );

        let after_the_clock_was_fixed = check(
            now,
            CheckOutcome::Status {
                status: ServiceStatus::Enabled,
                read_only: false,
            },
        );
        assert!(record_if_current_at(&root, &after_the_clock_was_fixed, &current, now).unwrap());

        assert_eq!(read(&root, &account), Some(after_the_clock_was_fixed));
    }

    #[test]
    fn a_check_held_back_before_filing_never_replaces_a_newer_one() {
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().join("lpm"));
        let account = account_key(scope(Some("https://lpm.dev/v8"), None, "login"));
        let check = |checked_at_ms, outcome| RemoteCacheCheck {
            provider: "lpm".to_string(),
            valid_until_ms: None,
            account: account.clone(),
            checked_at_ms,
            outcome,
        };
        let current = generation(&root).unwrap();
        let now = 1_800_000_000_000;
        let minute = 60_000;
        let newer_failure = check(now - minute, CheckOutcome::Failed);
        assert!(record_if_current_at(&root, &newer_failure, &current, now - minute).unwrap());

        // Made three minutes ago, then suspended before it was filed.
        let held_back = check(
            now - 3 * minute,
            CheckOutcome::Status {
                status: ServiceStatus::Enabled,
                read_only: false,
            },
        );
        assert!(!record_if_current_at(&root, &held_back, &current, now).unwrap());

        assert_eq!(read(&root, &account), Some(newer_failure));
    }

    #[test]
    fn account_keys_never_merge_different_parts() {
        let base = account_key(scope(Some("https://lpm.dev/v8"), None, "login"));
        assert_ne!(
            base,
            account_key(scope(Some("https://lpm.dev/v8"), Some(""), "login"))
        );
        assert_ne!(
            base,
            account_key(scope(Some("https://lpm.dev/v8/a"), None, "login"))
        );
        assert_ne!(
            base,
            account_key(scope(Some("https://lpm.dev/v8"), None, "token"))
        );
        assert_ne!(
            account_key(scope(Some("ab"), Some("c"), "login")),
            account_key(scope(Some("a"), Some("bc"), "login"))
        );
    }

    #[test]
    fn credential_tags_tell_tokens_apart_with_a_key_of_this_home_only() {
        let temp = tempfile::tempdir().unwrap();
        let home = LpmRoot::from_dir(temp.path().join("a"));
        let other_home = LpmRoot::from_dir(temp.path().join("b"));

        let first = credential_tag(&home, "token-one").unwrap();

        assert_eq!(first, credential_tag(&home, "token-one").unwrap());
        assert_ne!(first, credential_tag(&home, "token-two").unwrap());
        assert_ne!(first, credential_tag(&other_home, "token-one").unwrap());
        assert!(!first.contains("token"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(home.sessions_dir().join("account-scope.key"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn a_check_file_never_names_a_path_outside_its_folder() {
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().join("lpm"));
        assert_eq!(read(&root, "../../etc/passwd"), None);
        let error = record_if_current(
            &root,
            &RemoteCacheCheck {
                provider: "lpm".to_string(),
                valid_until_ms: None,
                account: "../escape".to_string(),
                checked_at_ms: 1,
                outcome: CheckOutcome::Failed,
            },
            INITIAL_GENERATION,
        )
        .unwrap_err();
        assert!(error.to_string().contains("32 lowercase hex digits"));
    }

    #[test]
    fn unknown_api_statuses_read_as_unknown() {
        assert_eq!(
            ServiceStatus::from_api(Some("over_limit")),
            ServiceStatus::OverLimit
        );
        assert_eq!(
            ServiceStatus::from_api(Some("future")),
            ServiceStatus::Unknown
        );
        assert_eq!(ServiceStatus::from_api(None), ServiceStatus::Unknown);
    }
}
