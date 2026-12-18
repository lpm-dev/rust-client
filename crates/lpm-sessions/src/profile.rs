//! Profile tab data model, owner-only snapshot cache, and off-main-thread CLI
//! helpers for the macOS menubar popover.

use lpm_common::{AtomicWriteOptions, LpmRoot, write_file_atomic_with_options};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const PROFILE_SCHEMA_VERSION: u32 = 1;
pub const PROFILE_CACHE_TTL_SECS: i64 = 60;
pub const PROFILE_DASHBOARD_URL: &str = "https://lpm.dev/dashboard";
pub const PROFILE_DOCS_URL: &str = "https://lpm.dev/docs";

const MAX_PROFILE_CACHE_BYTES: u64 = 256 * 1024;
const PROFILE_FETCH_TIMEOUT: Duration = Duration::from_secs(20);
const PROFILE_VERIFY_TIMEOUT: Duration = Duration::from_secs(15);
const STORE_PRUNE_TIMEOUT: Duration = Duration::from_secs(90);
const LOGOUT_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionSeverity {
    Ok,
    Warning,
    Error,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileUsage {
    pub storage_used_bytes: Option<u64>,
    pub storage_limit_bytes: Option<u64>,
    pub remote_cache_used_bytes: Option<u64>,
    pub remote_cache_limit_bytes: Option<u64>,
    pub remote_cache_status: Option<String>,
    pub private_packages: Option<u32>,
    pub private_packages_limit: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalStoreSummary {
    pub total_bytes: u64,
    #[serde(default)]
    pub truncated: bool,
    pub unused_bytes: Option<u64>,
    pub unused_packages: Option<usize>,
    pub registry_warning: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileScope {
    pub label: String,
    pub pattern: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileConnection {
    pub id: String,
    pub name: String,
    pub status: String,
    pub severity: ConnectionSeverity,
    pub verifiable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileSnapshot {
    pub schema_version: u32,
    #[serde(default)]
    pub account_generation: String,
    pub observed_at_utc: i64,
    pub logged_in: bool,
    pub username: Option<String>,
    pub email_masked: Option<String>,
    pub plan: Option<String>,
    pub pool_access: Option<bool>,
    pub mfa_enabled: Option<bool>,
    pub secure_storage: String,
    pub storage_degraded: bool,
    pub usage: ProfileUsage,
    pub local_store: LocalStoreSummary,
    pub scopes: Vec<ProfileScope>,
    pub connections: Vec<ProfileConnection>,
    pub error: Option<String>,
}

impl ProfileSnapshot {
    pub fn is_fresh_at(&self, now_utc: i64) -> bool {
        self.schema_version == PROFILE_SCHEMA_VERSION
            && now_utc.saturating_sub(self.observed_at_utc) < PROFILE_CACHE_TTL_SECS
            && self.observed_at_utc <= now_utc.saturating_add(60)
    }

    pub fn same_visible_content(&self, other: &Self) -> bool {
        self.logged_in == other.logged_in
            && self.username == other.username
            && self.email_masked == other.email_masked
            && self.plan == other.plan
            && self.pool_access == other.pool_access
            && self.mfa_enabled == other.mfa_enabled
            && self.secure_storage == other.secure_storage
            && self.storage_degraded == other.storage_degraded
            && self.usage == other.usage
            && self.local_store == other.local_store
            && self.scopes == other.scopes
            && self.connections == other.connections
            && self.error == other.error
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionVerifyResult {
    pub id: String,
    pub status: String,
    pub severity: ConnectionSeverity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorePruneResult {
    pub bytes_freed: u64,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogoutOutcome {
    pub ok: bool,
    pub local_cleared: bool,
    /// True when the UI should refresh the profile regardless of `ok`, such as
    /// after partial local clearing or a timeout whose final state is unknown.
    pub should_refresh: bool,
    pub message: String,
}

pub fn now_utc_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

pub fn profile_cache_path(root: &LpmRoot) -> PathBuf {
    root.sessions_dir().join("profile-snapshot.json")
}

/// Reads the owner-only cached profile snapshot without following symlinks on
/// either the `sessions/` directory or the file, verifying file ownership,
/// permissions, schema version, and current account generation.
pub fn read_cached_profile(root: &LpmRoot) -> Option<ProfileSnapshot> {
    let sessions_dir = root.sessions_dir();
    if !crate::private_dir::may_read_private_state_in(&sessions_dir) {
        return None;
    }
    let path = profile_cache_path(root);
    let (bytes, metadata) =
        lpm_common::read_file_capped_unlinked(&path, MAX_PROFILE_CACHE_BYTES).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if metadata.uid() != crate::private_dir::effective_uid() || (metadata.mode() & 0o077) != 0 {
            return None;
        }
    }
    #[cfg(not(unix))]
    let _ = metadata;

    let snapshot: ProfileSnapshot = serde_json::from_slice(&bytes).ok()?;
    if snapshot.schema_version != PROFILE_SCHEMA_VERSION {
        return None;
    }
    let current_gen = crate::cache_check::generation(root)?;
    if current_gen.is_empty() || snapshot.account_generation != current_gen {
        return None;
    }
    Some(snapshot)
}

/// Writes `snapshot` atomically with `0600` owner-only permissions inside a
/// verified private `sessions/` directory.
pub fn write_cached_profile(root: &LpmRoot, snapshot: &ProfileSnapshot) -> Result<(), String> {
    let sessions_dir = root.sessions_dir();
    crate::private_dir::ensure_private_directory(&sessions_dir)
        .map_err(|error| format!("Could not prepare private sessions directory: {error}"))?;
    let path = profile_cache_path(root);
    let bytes = serde_json::to_vec(snapshot)
        .map_err(|error| format!("Could not encode profile cache: {error}"))?;
    write_file_atomic_with_options(&path, bytes, AtomicWriteOptions::new().owner_only())
        .map_err(|error| format!("Could not save profile cache: {error}"))
}

/// Removes the cached profile snapshot only if `sessions/` is a verified
/// private directory owned by the current user (never unlinking through a symlink).
pub fn clear_cached_profile(root: &LpmRoot) {
    let sessions_dir = root.sessions_dir();
    if crate::private_dir::may_read_private_state_in(&sessions_dir) {
        let _ = std::fs::remove_file(profile_cache_path(root));
    }
}

/// Refreshes the full profile snapshot off-thread by spawning
/// `<lpm> internal-profile-snapshot --json`.
pub fn fetch_profile_snapshot(root: &LpmRoot, skip_store: bool) -> Result<ProfileSnapshot, String> {
    let exe = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .map_err(|error| format!("Could not locate the lpm executable: {error}"))?;

    let mut command = Command::new(&exe);
    command
        .arg("internal-profile-snapshot")
        .arg("--json")
        .current_dir("/")
        .env("LPM_HOME", root.root())
        .env_remove("LPM_SESSIONS_READY_FD")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if skip_store {
        command.arg("--skip-store");
    }

    let (status, stdout_bytes, stderr_bytes) = crate::crons::run_with_timeout_and_custom_cap(
        command,
        PROFILE_FETCH_TIMEOUT,
        "loading profile",
        MAX_PROFILE_CACHE_BYTES,
    )?;
    let stdout = String::from_utf8_lossy(&stdout_bytes);
    let stderr = String::from_utf8_lossy(&stderr_bytes);
    parse_profile_snapshot_output(status.success(), &stdout, &stderr)
}

pub fn parse_profile_snapshot_output(
    status_success: bool,
    stdout: &str,
    stderr: &str,
) -> Result<ProfileSnapshot, String> {
    if !status_success {
        if let Ok(json) = serde_json::from_str::<serde_json::Value>(stdout.trim())
            && let Some(err) = crate::update::extract_json_error(&json)
        {
            return Err(err);
        }
        let detail = stderr.trim();
        return Err(if !detail.is_empty() {
            lpm_common::sanitize_server_text(detail, 220)
        } else {
            "Could not load account profile.".to_string()
        });
    }
    let snapshot: ProfileSnapshot = serde_json::from_str(stdout.trim())
        .map_err(|_| "Could not read profile snapshot output.".to_string())?;
    if snapshot.schema_version != PROFILE_SCHEMA_VERSION {
        return Err("Profile snapshot version is not supported by this menu.".to_string());
    }
    Ok(snapshot)
}

/// Runs a targeted live verification for one connection (`--verify=<id>`).
pub fn verify_connection(
    root: &LpmRoot,
    connection_id: &str,
) -> Result<ConnectionVerifyResult, String> {
    if connection_id.is_empty()
        || connection_id.len() > 160
        || connection_id.chars().any(char::is_control)
    {
        return Err("Invalid connection identifier.".to_string());
    }
    let exe = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .map_err(|error| format!("Could not locate the lpm executable: {error}"))?;

    let mut command = Command::new(&exe);
    command
        .arg("internal-profile-snapshot")
        .arg(format!("--verify={connection_id}"))
        .arg("--json")
        .current_dir("/")
        .env("LPM_HOME", root.root())
        .env_remove("LPM_SESSIONS_READY_FD")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let (status, stdout_bytes, stderr_bytes) = crate::crons::run_with_timeout_and_capped_output(
        command,
        PROFILE_VERIFY_TIMEOUT,
        "verifying connection",
    )?;
    let stdout = String::from_utf8_lossy(&stdout_bytes);
    let stderr = String::from_utf8_lossy(&stderr_bytes);
    parse_verify_connection_output(status.success(), &stdout, &stderr)
}

pub fn parse_verify_connection_output(
    status_success: bool,
    stdout: &str,
    stderr: &str,
) -> Result<ConnectionVerifyResult, String> {
    if !status_success {
        if let Ok(json) = serde_json::from_str::<serde_json::Value>(stdout.trim())
            && let Some(err) = crate::update::extract_json_error(&json)
        {
            return Err(err);
        }
        let detail = stderr.trim();
        return Err(if !detail.is_empty() {
            lpm_common::sanitize_server_text(detail, 220)
        } else {
            "Could not verify connection.".to_string()
        });
    }
    serde_json::from_str::<ConnectionVerifyResult>(stdout.trim())
        .map_err(|_| "Could not read connection verification result.".to_string())
}

/// Applies local store cleanup via `lpm internal-profile-snapshot --prune-store --json`
/// (which emits a bounded summary without unbounded per-file path arrays) and
/// clears the cached profile snapshot.
pub fn run_store_prune(root: &LpmRoot) -> Result<StorePruneResult, String> {
    let exe = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .map_err(|error| format!("Could not locate the lpm executable: {error}"))?;

    let mut command = Command::new(&exe);
    command
        .arg("internal-profile-snapshot")
        .arg("--prune-store")
        .arg("--json")
        .current_dir("/")
        .env("LPM_HOME", root.root())
        .env_remove("LPM_SESSIONS_READY_FD")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let run_result = crate::crons::run_with_timeout_and_capped_output(
        command,
        STORE_PRUNE_TIMEOUT,
        "pruning local store",
    );
    // Clear the cached profile on every exit path, including timeout/error,
    // because partial deletions may have already modified the local store.
    clear_cached_profile(root);
    let (status, stdout_bytes, stderr_bytes) = run_result?;
    let stdout = String::from_utf8_lossy(&stdout_bytes);
    let stderr = String::from_utf8_lossy(&stderr_bytes);
    parse_store_prune_output(status.success(), &stdout, &stderr)
}

pub fn parse_store_prune_output(
    status_success: bool,
    stdout: &str,
    stderr: &str,
) -> Result<StorePruneResult, String> {
    if let Ok(json) = serde_json::from_str::<serde_json::Value>(stdout.trim()) {
        if !status_success || json.get("success").and_then(|v| v.as_bool()) == Some(false) {
            let detail = crate::update::extract_json_error(&json).unwrap_or_else(|| {
                "Local store cleanup could not finish every step. Run `lpm cache prune` in your terminal."
                    .to_string()
            });
            return Err(detail);
        }
        if let Ok(parsed) = serde_json::from_value::<StorePruneResult>(json.clone()) {
            return Ok(parsed);
        }
        let bytes_freed = json
            .get("observed_physical_bytes_freed")
            .and_then(|v| v.as_u64())
            .or_else(|| json.get("bytes_freed").and_then(|v| v.as_u64()))
            .or_else(|| json.get("bytes_freed_or_eligible").and_then(|v| v.as_u64()))
            .unwrap_or(0);
        let message = if bytes_freed > 0 {
            format!(
                "Cleaned local store ({} freed).",
                format_decimal_bytes(bytes_freed)
            )
        } else {
            "Local store is already clean.".to_string()
        };
        return Ok(StorePruneResult {
            bytes_freed,
            message,
        });
    }
    if !status_success {
        let detail = stderr.trim();
        return Err(if !detail.is_empty() {
            lpm_common::sanitize_server_text(detail, 220)
        } else {
            "Could not clean local store.".to_string()
        });
    }
    Err("Could not read local store cleanup result.".to_string())
}

/// Logs out the active `lpm.dev` session via `lpm logout --json` and removes
/// the cached profile snapshot immediately.
pub fn run_logout(root: &LpmRoot) -> LogoutOutcome {
    let exe = match std::env::current_exe().and_then(std::fs::canonicalize) {
        Ok(exe) => exe,
        Err(error) => {
            return LogoutOutcome {
                ok: false,
                local_cleared: false,
                should_refresh: false,
                message: format!("Could not locate the lpm executable: {error}"),
            };
        }
    };

    let mut command = Command::new(&exe);
    command
        .arg("logout")
        .arg("--json")
        .current_dir("/")
        .env("LPM_HOME", root.root())
        .env_remove("LPM_SESSIONS_READY_FD")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let (status, stdout_bytes, stderr_bytes) =
        match crate::crons::run_with_timeout_and_capped_output(
            command,
            LOGOUT_TIMEOUT,
            "logging out",
        ) {
            Ok(res) => res,
            Err(error) => {
                // On timeout, local credentials may or may not have been cleared
                // before the subprocess was killed; drop the disk cache and
                // refresh so the UI reflects the actual state.
                clear_cached_profile(root);
                return LogoutOutcome {
                    ok: false,
                    local_cleared: false,
                    should_refresh: true,
                    message: error,
                };
            }
        };
    let stdout = String::from_utf8_lossy(&stdout_bytes);
    let stderr = String::from_utf8_lossy(&stderr_bytes);
    let outcome = parse_logout_output(status.success(), &stdout, &stderr);
    if outcome.ok || outcome.local_cleared {
        clear_cached_profile(root);
    }
    outcome
}

pub fn parse_logout_output(status_success: bool, stdout: &str, stderr: &str) -> LogoutOutcome {
    if let Ok(json) = serde_json::from_str::<serde_json::Value>(stdout.trim()) {
        let local_cleared = json
            .get("local_cleared")
            .and_then(|v| v.as_bool())
            .unwrap_or(status_success);
        let ok = status_success
            && json
                .get("success")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
        if ok {
            return LogoutOutcome {
                ok: true,
                local_cleared,
                should_refresh: true,
                message: "Logged out of lpm.dev.".to_string(),
            };
        }
        let errors_joined = json
            .get("errors")
            .and_then(|v| v.as_array())
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_str())
                    .map(|s| lpm_common::sanitize_server_text(s.trim(), 160))
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join("; ")
            })
            .filter(|s| !s.is_empty());
        let detail = errors_joined
            .or_else(|| crate::update::extract_json_error(&json))
            .unwrap_or_else(|| "Could not complete logout.".to_string());
        return LogoutOutcome {
            ok: false,
            local_cleared,
            // Refresh even on partial failure because LPM credentials may already
            // have been removed before a secondary cleanup step failed.
            should_refresh: true,
            message: detail,
        };
    }

    if status_success {
        LogoutOutcome {
            ok: true,
            local_cleared: true,
            should_refresh: true,
            message: "Logged out of lpm.dev.".to_string(),
        }
    } else {
        let detail = if !stderr.trim().is_empty() {
            lpm_common::sanitize_server_text(stderr.trim(), 220)
        } else {
            "Could not log out.".to_string()
        };
        LogoutOutcome {
            ok: false,
            local_cleared: false,
            should_refresh: false,
            message: detail,
        }
    }
}

/// Formats `bytes` with binary IEC units (e.g. `211.71 MiB`, `5 GiB`).
pub fn format_binary_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

    let b = bytes as f64;
    if b >= GIB {
        format_compact_unit(b / GIB, "GiB")
    } else if b >= MIB {
        format_compact_unit(b / MIB, "MiB")
    } else if b >= KIB {
        format_compact_unit(b / KIB, "KiB")
    } else {
        format!("{bytes} B")
    }
}

/// Formats `bytes` with decimal SI units (e.g. `850 MB`, `126 MB`, `1.4 GB`).
pub fn format_decimal_bytes(bytes: u64) -> String {
    const KB: f64 = 1_000.0;
    const MB: f64 = 1_000_000.0;
    const GB: f64 = 1_000_000_000.0;

    let b = bytes as f64;
    if b >= GB {
        let v = b / GB;
        if (v - v.round()).abs() < 0.05 {
            format!("{} GB", v.round() as u64)
        } else {
            format!("{v:.1} GB")
        }
    } else if b >= MB {
        let v = b / MB;
        if v >= 10.0 || (v - v.round()).abs() < 0.05 {
            format!("{} MB", v.round() as u64)
        } else {
            format!("{v:.1} MB")
        }
    } else if b >= KB {
        format!("{} KB", (b / KB).round() as u64)
    } else {
        format!("{bytes} B")
    }
}

fn format_compact_unit(value: f64, unit: &str) -> String {
    if (value - value.round()).abs() < 0.005 {
        format!("{} {unit}", value.round() as u64)
    } else {
        format!("{value:.2} {unit}")
    }
}

pub fn usage_ratio(used: u64, limit: u64) -> f64 {
    if limit == 0 {
        return 0.0;
    }
    ((used as f64) / (limit as f64)).clamp(0.0, 1.0)
}

pub fn avatar_initial(username: &str) -> char {
    username
        .chars()
        .find(|ch| ch.is_alphanumeric())
        .map_or('L', |ch| ch.to_ascii_uppercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_snapshot(generation: String) -> ProfileSnapshot {
        ProfileSnapshot {
            schema_version: PROFILE_SCHEMA_VERSION,
            account_generation: generation,
            observed_at_utc: 1_700_000_000,
            logged_in: true,
            username: Some("neo".to_string()),
            email_masked: Some("n...o@lpm.dev".to_string()),
            plan: Some("Pro".to_string()),
            pool_access: Some(false),
            mfa_enabled: Some(false),
            secure_storage: "Keychain".to_string(),
            storage_degraded: false,
            usage: ProfileUsage {
                storage_used_bytes: Some(221_993_943),
                storage_limit_bytes: Some(5 * 1024 * 1024 * 1024),
                remote_cache_used_bytes: Some(221_993_943),
                remote_cache_limit_bytes: Some(5 * 1024 * 1024 * 1024),
                remote_cache_status: Some("enabled".to_string()),
                private_packages: Some(4),
                private_packages_limit: None,
            },
            local_store: LocalStoreSummary {
                total_bytes: 850_000_000,
                truncated: false,
                unused_bytes: Some(126_000_000),
                unused_packages: Some(3),
                registry_warning: None,
            },
            scopes: vec![ProfileScope {
                label: "Personal".to_string(),
                pattern: "@lpm.dev/neo.*".to_string(),
            }],
            connections: vec![ProfileConnection {
                id: "lpm.dev".to_string(),
                name: "lpm.dev".to_string(),
                status: "Authenticated".to_string(),
                severity: ConnectionSeverity::Ok,
                verifiable: true,
            }],
            error: None,
        }
    }

    #[test]
    fn cached_profile_round_trips_validates_generation_and_rejects_symlinks_and_fifos() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path().to_path_buf());
        let generation = crate::cache_check::generation(&root).unwrap_or_default();
        let snap = sample_snapshot(generation);
        write_cached_profile(&root, &snap).unwrap();
        assert_eq!(read_cached_profile(&root).as_ref(), Some(&snap));

        // Mismatched or empty account generation is never read back.
        let wrong_gen = sample_snapshot("stale-generation-token".to_string());
        write_cached_profile(&root, &wrong_gen).unwrap();
        assert_eq!(read_cached_profile(&root), None);

        let empty_gen = sample_snapshot(String::new());
        write_cached_profile(&root, &empty_gen).unwrap();
        assert_eq!(read_cached_profile(&root), None);

        // Corrupt generation file fails closed even when snapshot has empty generation.
        let remote_cache_dir = root.sessions_dir().join("remote-cache");
        std::fs::create_dir_all(&remote_cache_dir).unwrap();
        std::fs::write(
            remote_cache_dir.join("generation"),
            "not-a-valid-generation!",
        )
        .unwrap();
        assert_eq!(read_cached_profile(&root), None);
        std::fs::remove_file(remote_cache_dir.join("generation")).unwrap();

        clear_cached_profile(&root);
        assert_eq!(read_cached_profile(&root), None);

        #[cfg(unix)]
        {
            // Leaf symlink is rejected.
            let outside_file = dir.path().join("outside.json");
            std::fs::write(&outside_file, serde_json::to_vec(&snap).unwrap()).unwrap();
            let cache_path = profile_cache_path(&root);
            std::os::unix::fs::symlink(&outside_file, &cache_path).unwrap();
            assert_eq!(read_cached_profile(&root), None);
            std::fs::remove_file(&cache_path).unwrap();

            // Leaf FIFO returns None without blocking.
            let c_path = std::ffi::CString::new(cache_path.to_str().unwrap()).unwrap();
            // SAFETY: creating a temporary FIFO inside tempdir.
            assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
            assert_eq!(read_cached_profile(&root), None);
            std::fs::remove_file(&cache_path).unwrap();

            // Symlinked `sessions/` parent is rejected for read, write, and clear.
            let outside_dir = dir.path().join("outside-dir");
            std::fs::create_dir_all(&outside_dir).unwrap();
            std::fs::write(
                outside_dir.join("profile-snapshot.json"),
                serde_json::to_vec(&snap).unwrap(),
            )
            .unwrap();
            let link_home = dir.path().join("link-home");
            std::fs::create_dir_all(&link_home).unwrap();
            std::os::unix::fs::symlink(&outside_dir, link_home.join("sessions")).unwrap();
            let link_root = LpmRoot::from_dir(link_home);
            assert_eq!(read_cached_profile(&link_root), None);
            assert!(write_cached_profile(&link_root, &snap).is_err());
            clear_cached_profile(&link_root);
            assert!(
                outside_dir.join("profile-snapshot.json").exists(),
                "clear_cached_profile must never unlink through a symlinked sessions dir"
            );
        }
    }

    #[test]
    fn byte_formatting_and_usage_ratio_match_expected_labels() {
        assert_eq!(format_binary_bytes(5 * 1024 * 1024 * 1024), "5 GiB");
        assert_eq!(format_binary_bytes(221_993_943), "211.71 MiB");
        assert_eq!(format_decimal_bytes(850_000_000), "850 MB");
        assert_eq!(format_decimal_bytes(126_000_000), "126 MB");
        assert_eq!(usage_ratio(0, 100), 0.0);
        assert_eq!(usage_ratio(50, 100), 0.5);
        assert_eq!(usage_ratio(200, 100), 1.0);
        assert_eq!(usage_ratio(50, 0), 0.0);
        assert_eq!(avatar_initial("neo"), 'N');
        assert_eq!(avatar_initial("..."), 'L');
    }

    #[test]
    fn parse_store_prune_and_logout_outputs_handle_compact_and_partial_envelopes() {
        let compact =
            r#"{"bytes_freed":126000000,"message":"Cleaned local store (126 MB freed)."}"#;
        let parsed = parse_store_prune_output(true, compact, "").unwrap();
        assert_eq!(parsed.bytes_freed, 126_000_000);
        assert!(parsed.message.contains("126 MB"));

        let err = r#"{"success":false,"error":"store locked"}"#;
        assert_eq!(
            parse_store_prune_output(false, err, "").unwrap_err(),
            "store locked"
        );

        let partial_logout =
            r#"{"success":false,"local_cleared":true,"errors":["offline: server revoke failed"]}"#;
        let out = parse_logout_output(false, partial_logout, "");
        assert!(!out.ok);
        assert!(out.local_cleared);
        assert_eq!(out.message, "offline: server revoke failed");
    }
}
