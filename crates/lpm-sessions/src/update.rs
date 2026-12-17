//! Offline update-availability reader for the macOS menubar header.
//!
//! Reads `~/.lpm/update-check.json` written by `lpm`'s background update check
//! without making any network requests.

use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

const UPDATE_CACHE_SIZE_CAP_BYTES: u64 = 64 * 1024;
const SELF_UPDATE_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateAvailable {
    pub latest: String,
    pub channel: &'static str,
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
    let path = default_update_cache_path()?;
    cached_update_at(&path, current_version)
}

pub fn cached_update_at(path: &Path, current_version: &str) -> Option<UpdateAvailable> {
    let bytes = lpm_common::read_capped_state_file(path, UPDATE_CACHE_SIZE_CAP_BYTES)
        .ok()
        .flatten()?;
    let cache: CachedUpdateFile = serde_json::from_slice(&bytes).ok()?;
    evaluate_cached_update(&cache, current_version)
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
/// returns a concise human-readable outcome message.
pub fn run_self_update() -> Result<String, String> {
    let exe = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .map_err(|error| format!("Could not locate the lpm executable: {error}"))?;

    let mut command = Command::new(&exe);
    command
        .arg("self-update")
        .arg("--json")
        .current_dir("/")
        .env_remove("LPM_SESSIONS_READY_FD")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let (status, stdout_bytes, stderr_bytes) = crate::crons::run_with_timeout_and_capped_output(
        command,
        SELF_UPDATE_TIMEOUT,
        "`lpm self-update`",
    )
    .map_err(|error| {
        if error.starts_with("Timed out") {
            "Timed out running `lpm self-update`. Run `lpm self-update` in your terminal."
                .to_string()
        } else {
            error
        }
    })?;
    let stdout = String::from_utf8_lossy(&stdout_bytes);
    let stderr = String::from_utf8_lossy(&stderr_bytes);

    if let Ok(json) = serde_json::from_str::<serde_json::Value>(stdout.trim()) {
        if let Some(msg) = json
            .get("message")
            .or_else(|| json.get("error"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
        {
            let clean = lpm_common::sanitize_server_text(msg, 220);
            return if status.success() {
                Ok(clean)
            } else {
                Err(clean)
            };
        }
        if status.success() {
            if let Some(version) = json.get("to").or_else(|| json.get("version")).and_then(|v| v.as_str()) {
                return Ok(format!(
                    "Updated LPM to v{}. Reopen the menu to use the new version.",
                    lpm_common::sanitize_server_text(version, 40)
                ));
            }
            return Ok("LPM is up to date.".to_string());
        }
    }

    if status.success() {
        Ok("Updated LPM. Reopen the menu to use the new version.".to_string())
    } else {
        let detail = if !stderr.trim().is_empty() {
            lpm_common::sanitize_server_text(stderr.trim(), 220)
        } else {
            "Run `lpm self-update` in your terminal to update.".to_string()
        };
        Err(detail)
    }
}

pub fn default_update_cache_path() -> Option<PathBuf> {
    let home = operating_system_home_dir()?;
    std::fs::canonicalize(home)
        .ok()
        .map(|home| home.join(".lpm").join("update-check.json"))
}

#[cfg(unix)]
fn operating_system_home_dir() -> Option<PathBuf> {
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
        assert_eq!(evaluate_cached_update(&prerelease_in_stable, "0.90.0"), None);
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
    fn cached_update_at_reads_valid_json_and_ignores_missing_or_corrupt_files() {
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
    }
}
