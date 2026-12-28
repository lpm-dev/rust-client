//! Offline update-availability reader for the macOS menubar header.
//!
//! Reads `~/.lpm/update-check.json` written by `lpm`'s background update check
//! without making any network requests.

use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::Duration;

const UPDATE_CACHE_SIZE_CAP_BYTES: u64 = 64 * 1024;
const SELF_UPDATE_TIMEOUT: Duration = Duration::from_secs(180);

/// Set on `lpm self-update --json` spawned by the macOS menu bar's Update
/// button so post-upgrade handover does not kill the parent menu before it
/// receives the JSON result.
pub const SELF_UPDATE_FROM_MENU_ENV: &str = "LPM_SELF_UPDATE_FROM_MENU";

static CACHED_UPDATE_PATH: OnceLock<PathBuf> = OnceLock::new();

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateAvailable {
    pub latest: String,
    pub channel: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelfUpdateOutcome {
    Updated {
        latest: Option<String>,
        message: String,
    },
    UpToDate {
        current: Option<String>,
        message: String,
    },
    ManualCommand {
        command: String,
        message: String,
    },
    Failed(String),
}

#[derive(Debug, Default, Deserialize)]
struct ChannelCache {
    #[serde(default)]
    latest: String,
}

#[derive(Debug, Default, Deserialize)]
struct CachedUpdateFile {
    #[serde(default)]
    latest: String,
    #[serde(default)]
    nightly: ChannelCache,
}

/// Checks `~/.lpm/update-check.json` in the operating-system account home
/// against `current_version` and returns `Some(UpdateAvailable)` only when a
/// strictly newer semver release is cached for the active release channel.
pub fn cached_update_for_current_version(current_version: &str) -> Option<UpdateAvailable> {
    if std::env::var_os("LPM_NO_UPDATE_CHECK").is_some() {
        return None;
    }
    let path = default_update_cache_path()?;
    cached_update_at(path, current_version)
}

pub fn cached_update_at(path: &Path, current_version: &str) -> Option<UpdateAvailable> {
    let (bytes, _) =
        lpm_common::read_file_capped_unlinked(path, UPDATE_CACHE_SIZE_CAP_BYTES).ok()?;
    let cache: CachedUpdateFile = serde_json::from_slice(&bytes).ok()?;
    evaluate_cached_update(&cache, current_version)
}

/// Formats `version` for compact display in the popover header (shortening long
/// nightly build metadata while preserving stable versions intact).
pub fn format_header_version(version: &str) -> String {
    let trimmed = version.trim().strip_prefix('v').unwrap_or(version.trim());
    if let Some((base, _)) = trimmed.split_once("-nightly.") {
        format!("v{base}-nightly")
    } else {
        format!("v{trimmed}")
    }
}

/// Returns `true` when `candidate` is strictly newer than `baseline` by semver.
pub fn is_version_newer(candidate: &str, baseline: &str) -> bool {
    let Ok(cand) = lpm_semver::Version::parse(
        candidate
            .trim()
            .strip_prefix('v')
            .unwrap_or(candidate.trim()),
    ) else {
        return false;
    };
    let Ok(base) =
        lpm_semver::Version::parse(baseline.trim().strip_prefix('v').unwrap_or(baseline.trim()))
    else {
        return false;
    };
    cand > base
}

fn evaluate_cached_update(
    cache: &CachedUpdateFile,
    current_version: &str,
) -> Option<UpdateAvailable> {
    let current = lpm_semver::Version::parse(current_version.trim()).ok()?;
    let is_nightly = current
        .pre_release()
        .first()
        .is_some_and(|id| id == "nightly");
    let (channel, raw_latest) = if is_nightly {
        ("nightly", cache.nightly.latest.trim())
    } else {
        ("stable", cache.latest.trim())
    };
    if raw_latest.is_empty() {
        return None;
    }
    let latest_clean = raw_latest.strip_prefix('v').unwrap_or(raw_latest);
    let latest = lpm_semver::Version::parse(latest_clean).ok()?;
    let channel_matches = if is_nightly {
        latest
            .pre_release()
            .first()
            .is_some_and(|id| id == "nightly")
    } else {
        !latest.is_prerelease()
    };
    if channel_matches && latest > current {
        Some(UpdateAvailable {
            latest: latest.to_string(),
            channel,
        })
    } else {
        None
    }
}

/// Runs `<lpm> self-update --json` off the UI thread with a bounded timeout and
/// parses the CLI JSON contract.
pub fn run_self_update() -> SelfUpdateOutcome {
    let exe = match crate::resolve_live_executable(None) {
        Ok(exe) => exe,
        Err(error) => {
            return SelfUpdateOutcome::Failed(format!(
                "Could not locate the lpm executable: {error}"
            ));
        }
    };

    let mut command = Command::new(&exe);
    command
        .arg("self-update")
        .arg("--json")
        .current_dir("/")
        .env("PATH", crate::crons::package_manager_launcher_path(None))
        .env(SELF_UPDATE_FROM_MENU_ENV, "1")
        .env_remove("LPM_SESSIONS_READY_FD")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let (status, stdout_bytes, stderr_bytes) =
        match crate::crons::run_with_timeout_and_capped_output(
            command,
            SELF_UPDATE_TIMEOUT,
            "`lpm self-update`",
        ) {
            Ok(res) => res,
            Err(error) => {
                let message = if error.starts_with("Timed out") {
                    "Timed out running `lpm self-update`. Run `lpm self-update` in your terminal."
                        .to_string()
                } else {
                    error
                };
                return SelfUpdateOutcome::Failed(message);
            }
        };
    let stdout = String::from_utf8_lossy(&stdout_bytes);
    let stderr = String::from_utf8_lossy(&stderr_bytes);
    parse_self_update_output(status.success(), &stdout, &stderr)
}

pub(crate) fn extract_json_error(json: &serde_json::Value) -> Option<String> {
    if let Some(err) = json.get("error") {
        if let Some(text) = err.as_str().filter(|s| !s.trim().is_empty()) {
            return Some(lpm_common::sanitize_server_text(text.trim(), 220));
        }
        if let Some(text) = err
            .get("message")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
        {
            return Some(lpm_common::sanitize_server_text(text.trim(), 220));
        }
    }
    json.get("message")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(|s| lpm_common::sanitize_server_text(s.trim(), 220))
}

pub fn parse_self_update_output(
    status_success: bool,
    stdout: &str,
    stderr: &str,
) -> SelfUpdateOutcome {
    if let Ok(json) = serde_json::from_str::<serde_json::Value>(stdout.trim()) {
        if !status_success || json.get("success").and_then(|v| v.as_bool()) == Some(false) {
            let detail = extract_json_error(&json).unwrap_or_else(|| {
                if !stderr.trim().is_empty() {
                    lpm_common::sanitize_server_text(stderr.trim(), 220)
                } else {
                    "Run `lpm self-update` in your terminal to update.".to_string()
                }
            });
            return SelfUpdateOutcome::Failed(detail);
        }

        if json.get("up_to_date").and_then(|v| v.as_bool()) == Some(true) {
            let current = json
                .get("current")
                .and_then(|v| v.as_str())
                .map(|s| {
                    lpm_common::sanitize_server_text(
                        s.trim().strip_prefix('v').unwrap_or(s.trim()),
                        48,
                    )
                })
                .filter(|s| !s.is_empty());
            return SelfUpdateOutcome::UpToDate {
                current,
                message: "LPM is already up to date.".to_string(),
            };
        }

        let latest = json
            .get("latest")
            .and_then(|v| v.as_str())
            .map(|s| {
                lpm_common::sanitize_server_text(s.trim().strip_prefix('v').unwrap_or(s.trim()), 48)
            })
            .filter(|s| !s.is_empty());

        if json.get("applied").and_then(|v| v.as_bool()) == Some(true) {
            let message = match latest.as_deref() {
                Some(ver) => {
                    format!("Updated LPM to v{ver}. Reopen the menu to use the new version.")
                }
                None => "Updated LPM. Reopen the menu to use the new version.".to_string(),
            };
            return SelfUpdateOutcome::Updated { latest, message };
        }

        if json.get("applied").and_then(|v| v.as_bool()) == Some(false) {
            if let Some(raw_cmd) = json
                .get("update_command")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
            {
                let display_cmd = lpm_common::sanitize_server_text(raw_cmd, 180);
                let message = format!("Update in your terminal: {display_cmd}");
                return SelfUpdateOutcome::ManualCommand {
                    command: raw_cmd.to_string(),
                    message,
                };
            }
            return SelfUpdateOutcome::Failed(
                "Run `lpm self-update` in your terminal to complete this update.".to_string(),
            );
        }

        if let Some(err) = extract_json_error(&json) {
            return SelfUpdateOutcome::Failed(err);
        }
    }

    if status_success {
        SelfUpdateOutcome::Failed(
            "Could not read `lpm self-update` result. Run `lpm self-update` in your terminal."
                .to_string(),
        )
    } else {
        let detail = if !stderr.trim().is_empty() {
            lpm_common::sanitize_server_text(stderr.trim(), 220)
        } else {
            "Run `lpm self-update` in your terminal to update.".to_string()
        };
        SelfUpdateOutcome::Failed(detail)
    }
}

pub fn default_update_cache_path() -> Option<&'static Path> {
    if let Some(cached) = CACHED_UPDATE_PATH.get() {
        return Some(cached.as_path());
    }
    let home = operating_system_home_dir()?;
    let resolved = std::fs::canonicalize(home)
        .ok()
        .map(|home| home.join(".lpm").join("update-check.json"))?;
    let _ = CACHED_UPDATE_PATH.set(resolved);
    CACHED_UPDATE_PATH.get().map(PathBuf::as_path)
}

#[cfg(unix)]
pub(crate) fn operating_system_home_dir() -> Option<PathBuf> {
    use std::os::unix::ffi::OsStringExt;

    let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut buffer_len = 16 * 1024usize;
    loop {
        let mut buffer = vec![0u8; buffer_len];
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: `entry` and `buffer` are valid writable buffers for their sizes.
        let status = unsafe {
            libc::getpwuid_r(
                libc::geteuid(),
                entry.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut result,
            )
        };
        if status == libc::ERANGE && buffer_len < 1024 * 1024 {
            buffer_len *= 2;
            continue;
        }
        if status != 0 || result.is_null() {
            return None;
        }
        // SAFETY: successful `getpwuid_r` initialized `*result`.
        let directory = unsafe { (*result).pw_dir };
        if directory.is_null() {
            return None;
        }
        // SAFETY: `pw_dir` is a valid NUL-terminated C string.
        let bytes = unsafe { std::ffi::CStr::from_ptr(directory) }.to_bytes();
        return Some(PathBuf::from(std::ffi::OsString::from_vec(bytes.to_vec())));
    }
}

#[cfg(not(unix))]
fn operating_system_home_dir() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_channel_reports_update_only_when_cached_version_is_newer() {
        let cache = CachedUpdateFile {
            latest: "0.91.0".to_string(),
            nightly: ChannelCache {
                latest: "0.92.0-nightly.20261217.1.abcdef1".to_string(),
            },
        };
        assert_eq!(
            evaluate_cached_update(&cache, "0.90.0"),
            Some(UpdateAvailable {
                latest: "0.91.0".to_string(),
                channel: "stable",
            })
        );
        assert_eq!(evaluate_cached_update(&cache, "0.91.0"), None);
        assert_eq!(evaluate_cached_update(&cache, "0.92.0"), None);

        let prerelease_in_stable = CachedUpdateFile {
            latest: "0.95.0-nightly.20261219.1.abcdef1".to_string(),
            nightly: ChannelCache::default(),
        };
        assert_eq!(
            evaluate_cached_update(&prerelease_in_stable, "0.90.0"),
            None
        );
    }

    #[test]
    fn nightly_channel_reads_nightly_entry_and_ignores_stable_entry() {
        let cache = CachedUpdateFile {
            latest: "0.99.0".to_string(),
            nightly: ChannelCache {
                latest: "0.91.0-nightly.20261218.2.deadbee".to_string(),
            },
        };
        assert_eq!(
            evaluate_cached_update(&cache, "0.91.0-nightly.20261217.1.abcdef1"),
            Some(UpdateAvailable {
                latest: "0.91.0-nightly.20261218.2.deadbee".to_string(),
                channel: "nightly",
            })
        );
        assert_eq!(
            evaluate_cached_update(&cache, "0.91.0-nightly.20261218.2.deadbee"),
            None
        );
    }

    #[test]
    fn cached_update_at_reads_valid_json_and_ignores_missing_corrupt_and_fifo_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("update-check.json");
        assert_eq!(cached_update_at(&path, "0.90.0"), None);

        std::fs::write(&path, "{not json").unwrap();
        assert_eq!(cached_update_at(&path, "0.90.0"), None);

        std::fs::write(&path, r#"{"latest":"v0.91.2","lastCheck":1700000000}"#).unwrap();
        assert_eq!(
            cached_update_at(&path, "0.90.0"),
            Some(UpdateAvailable {
                latest: "0.91.2".to_string(),
                channel: "stable",
            })
        );

        #[cfg(unix)]
        {
            let fifo = dir.path().join("fifo.json");
            let c_path = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
            // SAFETY: creating a temporary FIFO inside tempdir.
            assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
            assert_eq!(cached_update_at(&fifo, "0.90.0"), None);
        }
    }

    #[test]
    fn parse_self_update_output_handles_standalone_plan_up_to_date_and_structured_errors() {
        let standalone = r#"{"success":true,"current":"0.90.0","latest":"0.91.0","up_to_date":false,"applied":true}"#;
        assert_eq!(
            parse_self_update_output(true, standalone, ""),
            SelfUpdateOutcome::Updated {
                latest: Some("0.91.0".to_string()),
                message: "Updated LPM to v0.91.0. Reopen the menu to use the new version."
                    .to_string(),
            }
        );

        let up_to_date =
            r#"{"success":true,"current":"0.91.0","latest":"0.91.0","up_to_date":true}"#;
        assert_eq!(
            parse_self_update_output(true, up_to_date, ""),
            SelfUpdateOutcome::UpToDate {
                current: Some("0.91.0".to_string()),
                message: "LPM is already up to date.".to_string(),
            }
        );

        let long_cargo = "/Users/example/My  Apps/.cargo/bin/cargo install --git https://github.com/lpm-dev/rust-client --rev 0123456789abcdef0123456789abcdef01234567 --root /Users/example/My  Apps/.cargo lpm-cli --force --locked";
        let cargo_plan = serde_json::json!({
            "success": true,
            "current": "0.90.0",
            "latest": "0.91.0",
            "up_to_date": false,
            "applied": false,
            "install_method": "cargo",
            "update_command": long_cargo,
        })
        .to_string();
        match parse_self_update_output(true, &cargo_plan, "") {
            SelfUpdateOutcome::ManualCommand { command, message } => {
                assert_eq!(
                    command, long_cargo,
                    "clipboard command must never be truncated or have spaces collapsed"
                );
                assert!(message.starts_with("Update in your terminal: "));
            }
            other => panic!("expected ManualCommand, got {other:?}"),
        }

        // Empty/unparseable stdout on exit 0 must not falsely report an installed update.
        assert!(matches!(
            parse_self_update_output(true, "", ""),
            SelfUpdateOutcome::Failed(_)
        ));

        let object_err =
            r#"{"success":false,"error":{"code":"RATE_LIMITED","message":"Try again later"}}"#;
        assert_eq!(
            parse_self_update_output(false, object_err, ""),
            SelfUpdateOutcome::Failed("Try again later".to_string())
        );
    }

    #[test]
    fn format_header_version_shortens_nightly_builds_without_changing_stable() {
        assert_eq!(format_header_version("0.90.0"), "v0.90.0");
        assert_eq!(
            format_header_version("0.91.0-nightly.20261217.1234.abcdef1"),
            "v0.91.0-nightly"
        );
    }
}
