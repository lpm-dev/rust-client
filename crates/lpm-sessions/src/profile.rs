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
const STORE_PRUNE_TIMEOUT: Duration = Duration::from_secs(45);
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorePruneResult {
    pub bytes_freed: u64,
    pub message: String,
}

pub fn now_utc_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

pub fn profile_cache_path(root: &LpmRoot) -> PathBuf {
    root.root().join("sessions").join("profile-snapshot.json")
}

/// Reads the owner-only cached profile snapshot without following symlinks or
/// blocking on FIFOs.
pub fn read_cached_profile(root: &LpmRoot) -> Option<ProfileSnapshot> {
    let path = profile_cache_path(root);
    let (bytes, _) = lpm_common::read_file_capped_unlinked(&path, MAX_PROFILE_CACHE_BYTES).ok()?;
    let snapshot: ProfileSnapshot = serde_json::from_slice(&bytes).ok()?;
    (snapshot.schema_version == PROFILE_SCHEMA_VERSION).then_some(snapshot)
}

/// Writes `snapshot` atomically with `0600` owner-only permissions.
pub fn write_cached_profile(root: &LpmRoot, snapshot: &ProfileSnapshot) -> Result<(), String> {
    let path = profile_cache_path(root);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("Could not prepare sessions cache directory: {error}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let bytes = serde_json::to_vec(snapshot)
        .map_err(|error| format!("Could not encode profile cache: {error}"))?;
    write_file_atomic_with_options(&path, bytes, AtomicWriteOptions::new().owner_only())
        .map_err(|error| format!("Could not save profile cache: {error}"))
}

pub fn clear_cached_profile(root: &LpmRoot) {
    let _ = std::fs::remove_file(profile_cache_path(root));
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

    let (status, stdout_bytes, stderr_bytes) = crate::crons::run_with_timeout_and_capped_output(
        command,
        PROFILE_FETCH_TIMEOUT,
        "loading profile",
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

/// Runs a targeted live verification for one connection (`--verify <id>`).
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
        .arg("--verify")
        .arg(connection_id)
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

/// Applies `lpm cache prune --apply --json` off the UI thread.
pub fn run_store_prune(root: &LpmRoot) -> Result<StorePruneResult, String> {
    let exe = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .map_err(|error| format!("Could not locate the lpm executable: {error}"))?;

    let mut command = Command::new(&exe);
    command
        .arg("cache")
        .arg("prune")
        .arg("--apply")
        .arg("--json")
        .current_dir("/")
        .env("LPM_HOME", root.root())
        .env_remove("LPM_SESSIONS_READY_FD")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let (status, stdout_bytes, stderr_bytes) = crate::crons::run_with_timeout_and_capped_output(
        command,
        STORE_PRUNE_TIMEOUT,
        "pruning local store",
    )?;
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
        let bytes_freed = json
            .get("observed_physical_bytes_freed")
            .and_then(|v| v.as_u64())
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
    Err("Could not read `lpm cache prune` result.".to_string())
}

/// Logs out the active `lpm.dev` session via `lpm logout --json` and removes
/// the cached profile snapshot immediately.
pub fn run_logout(root: &LpmRoot) -> Result<String, String> {
    let exe = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .map_err(|error| format!("Could not locate the lpm executable: {error}"))?;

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
        crate::crons::run_with_timeout_and_capped_output(command, LOGOUT_TIMEOUT, "logging out")?;
    clear_cached_profile(root);
    let stdout = String::from_utf8_lossy(&stdout_bytes);
    let stderr = String::from_utf8_lossy(&stderr_bytes);
    if status.success() {
        Ok("Logged out of lpm.dev.".to_string())
    } else if let Ok(json) = serde_json::from_str::<serde_json::Value>(stdout.trim())
        && let Some(err) = crate::update::extract_json_error(&json)
    {
        Err(err)
    } else if !stderr.trim().is_empty() {
        Err(lpm_common::sanitize_server_text(stderr.trim(), 220))
    } else {
        Err("Could not log out.".to_string())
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

    fn sample_snapshot() -> ProfileSnapshot {
        ProfileSnapshot {
            schema_version: PROFILE_SCHEMA_VERSION,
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
    fn cached_profile_round_trips_and_rejects_symlinks_and_fifos() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path().to_path_buf());
        let snap = sample_snapshot();
        write_cached_profile(&root, &snap).unwrap();
        assert_eq!(read_cached_profile(&root), Some(snap));

        clear_cached_profile(&root);
        assert_eq!(read_cached_profile(&root), None);

        #[cfg(unix)]
        {
            let cache_path = profile_cache_path(&root);
            let c_path = std::ffi::CString::new(cache_path.to_str().unwrap()).unwrap();
            // SAFETY: creating a temporary FIFO inside tempdir.
            assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
            assert_eq!(read_cached_profile(&root), None);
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
    fn parse_store_prune_output_reads_freed_bytes_and_handles_failures() {
        let ok = r#"{"success":true,"applied":true,"bytes_freed_or_eligible":126000000,"observed_physical_bytes_freed":126000000}"#;
        let parsed = parse_store_prune_output(true, ok, "").unwrap();
        assert_eq!(parsed.bytes_freed, 126_000_000);
        assert!(parsed.message.contains("126 MB"));

        let err = r#"{"success":false,"error":"store locked"}"#;
        assert_eq!(
            parse_store_prune_output(false, err, "").unwrap_err(),
            "store locked"
        );
    }
}
