//! Run-metadata helpers — surface adapter identity so an audit
//! consumer can explain non-determinism in advisor uplift numbers
//! ("same data, same advisor, +1 today vs +2 yesterday").
//!
//! Three fields per run, all best-effort:
//! - Provider slug (always known when an advisor is invoked).
//! - Binary path + version string (where applicable; CLI providers
//!   only — Ollama's "version" is the loaded model name, surfaced
//!   separately via the model setting on [`crate::OllamaAdapter`]).
//! - Prompt-template hash: SHA-256 of the canonical prompt rendering
//!   for a fixed test input. The hash changes iff [`crate::build_prompt`]
//!   changes. Lets a future comparative study attribute uplift drift
//!   to template iterations rather than provider behaviour.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::process::Command;

use crate::{AmberScript, Provider, detection, prompt};

/// Canary input for the prompt-template hash. Stable across runs;
/// changing it changes every hash, so don't.
const PROMPT_HASH_CANARY: AmberScript<'static> = AmberScript {
    package_name: "hash-canary",
    package_version: "0.0.0",
    phase: "postinstall",
    script_body: "tsc",
    // Canary uses `None` so the hash captures the "no repository"
    // render path. Live calls supply `Some(...)` per package; that
    // path is exercised by the prompt unit tests, not the hash canary.
    repository: None,
    // Canary uses an empty referenced-scripts slice so the hash
    // captures the "no embedded files" render path. Calls with
    // referenced files supply non-empty slices; that path is
    // exercised by the prompt unit tests.
    referenced_scripts: &[],
};

const VERSION_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const VERSION_CACHE_SCHEMA: u32 = 2;
const VERSION_CACHE_MAX_BYTES: u64 = 128 * 1024;
const VERSION_CACHE_MAX_ENTRIES: usize = 64;
const VERSION_CACHE_TTL_SECS: i64 = 3600;
const RACILY_CLEAN_WINDOW_NANOS: i128 = 2_000_000_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct BinaryStamp {
    size: u64,
    mtime_secs: i64,
    mtime_nanos: u32,
    #[serde(default)]
    ctime_secs: i64,
    #[serde(default)]
    ctime_nanos: u32,
    #[serde(default)]
    dev: u64,
    #[serde(default)]
    ino: u64,
}

impl BinaryStamp {
    #[cfg(not(windows))]
    fn from_metadata(meta: &std::fs::Metadata) -> Option<Self> {
        let modified = meta.modified().ok()?;
        let (mtime_secs, mtime_nanos) = system_time_parts(modified)?;
        #[cfg(unix)]
        let (ctime_secs, ctime_nanos, dev, ino) = {
            use std::os::unix::fs::MetadataExt;
            (
                meta.ctime(),
                u32::try_from(meta.ctime_nsec()).unwrap_or(0),
                meta.dev(),
                meta.ino(),
            )
        };
        #[cfg(not(unix))]
        let (ctime_secs, ctime_nanos, dev, ino) = (0, 0, 0, 0);
        Some(Self {
            size: meta.len(),
            mtime_secs,
            mtime_nanos,
            ctime_secs,
            ctime_nanos,
            dev,
            ino,
        })
    }

    #[cfg(windows)]
    fn from_windows_stamp(stamp: lpm_common::WindowsFileStamp) -> Option<Self> {
        let mtime_secs = i64::try_from(stamp.mtime_ns / 1_000_000_000).ok()?;
        let mtime_nanos = (stamp.mtime_ns % 1_000_000_000) as u32;
        let ctime_secs = i64::try_from(stamp.ctime_ns / 1_000_000_000).ok()?;
        let ctime_nanos = (stamp.ctime_ns % 1_000_000_000) as u32;
        let ino = (stamp.identity.file_id as u64) ^ ((stamp.identity.file_id >> 64) as u64);
        Some(Self {
            size: stamp.len,
            mtime_secs,
            mtime_nanos,
            ctime_secs,
            ctime_nanos,
            dev: stamp.identity.volume,
            ino,
        })
    }

    fn from_path(path: &Path) -> Option<Self> {
        #[cfg(windows)]
        {
            lpm_common::windows_regular_file_stamp_from_path(path)
                .and_then(Self::from_windows_stamp)
        }
        #[cfg(not(windows))]
        {
            std::fs::metadata(path)
                .ok()
                .and_then(|meta| Self::from_metadata(&meta))
        }
    }

    fn is_racily_clean_safe(&self, now_nanos: i128) -> bool {
        let mtime_ns = i128::from(self.mtime_secs) * 1_000_000_000 + i128::from(self.mtime_nanos);
        let latest = if self.ctime_secs != 0 || self.ctime_nanos != 0 {
            let ctime_ns =
                i128::from(self.ctime_secs) * 1_000_000_000 + i128::from(self.ctime_nanos);
            mtime_ns.max(ctime_ns)
        } else {
            mtime_ns
        };
        now_nanos.saturating_sub(latest) >= RACILY_CLEAN_WINDOW_NANOS
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedProviderVersion {
    stamp: BinaryStamp,
    version: String,
    #[serde(default)]
    cached_at_secs: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProviderVersionCache {
    version: u32,
    entries: HashMap<String, CachedProviderVersion>,
}

impl Default for ProviderVersionCache {
    fn default() -> Self {
        Self {
            version: VERSION_CACHE_SCHEMA,
            entries: HashMap::new(),
        }
    }
}

#[cfg(not(windows))]
fn system_time_parts(time: SystemTime) -> Option<(i64, u32)> {
    match time.duration_since(UNIX_EPOCH) {
        Ok(dur) => Some((i64::try_from(dur.as_secs()).ok()?, dur.subsec_nanos())),
        Err(err) => {
            let dur = err.duration();
            let secs = i64::try_from(dur.as_secs()).ok()?;
            if dur.subsec_nanos() == 0 {
                Some((-secs, 0))
            } else {
                Some((-secs - 1, 1_000_000_000 - dur.subsec_nanos()))
            }
        }
    }
}

fn now_unix_nanos() -> i128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| {
        i128::from(d.as_secs()) * 1_000_000_000 + i128::from(d.subsec_nanos())
    })
}

fn default_version_cache_path() -> Option<PathBuf> {
    lpm_common::LpmRoot::from_env()
        .ok()
        .map(|root| root.cache_root().join("advisor-versions.json"))
}

fn load_version_cache(path: &Path) -> ProviderVersionCache {
    let Ok(raw) = lpm_common::read_text_file_capped(path, VERSION_CACHE_MAX_BYTES) else {
        return ProviderVersionCache::default();
    };
    match serde_json::from_str::<ProviderVersionCache>(&raw) {
        Ok(cache) if cache.version == VERSION_CACHE_SCHEMA => cache,
        _ => ProviderVersionCache::default(),
    }
}

fn save_version_cache(path: &Path, cache: &ProviderVersionCache) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let Ok(encoded) = serde_json::to_string(cache) else {
        return;
    };
    let _ = lpm_common::write_file_atomic_with_options(
        path,
        encoded,
        lpm_common::AtomicWriteOptions::new().owner_only(),
    );
}

/// SHA-256 of the canonical prompt rendering for the canary input,
/// hex-encoded. Stable iff the prompt template is unchanged.
///
/// Computed via [`prompt::build_prompt_with_nonce`] passing the
/// fixed [`prompt::HASH_NONCE`] so the hash is deterministic — the
/// live `build_prompt` uses a fresh random nonce per call, which
/// would otherwise rotate the hash on every invocation.
pub fn prompt_template_hash() -> String {
    let body = prompt::build_prompt_with_nonce(&PROMPT_HASH_CANARY, prompt::HASH_NONCE);
    let mut hasher = Sha256::new();
    hasher.update(body.as_bytes());
    let digest = hasher.finalize();
    format!("sha256-{}", hex_encode(&digest))
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Where the binary lives on disk. None if the provider isn't on
/// PATH (e.g. Ollama configured but binary not installed, or the
/// audit reading a sidecar from a different machine).
pub fn binary_path(provider: Provider) -> Option<PathBuf> {
    detection::resolve_binary(provider)
}

/// Best-effort version string. Spawns `<binary> --version`, captures
/// stdout. Returns `None` on spawn / timeout / non-zero exit; the
/// caller treats absence as "version unknown" without failing.
///
/// **Lifecycle invariant.** A `--version` probe that hangs MUST NOT
/// leak the child process. This function guarantees that:
/// - `kill_on_drop(true)` on the spawned `Command` so any panic /
///   early return between spawn and explicit kill still reaps the
///   child via tokio's drop guard.
/// - On the timeout path, [`tokio::process::Child::start_kill`] is
///   called explicitly so we don't wait for drop semantics to take
///   effect — a hung version probe is a hung child until SIGKILL
///   lands, and the audit may iterate many times before the runtime
///   drops anything.
///
/// Ollama: returns the CLI binary version, not the daemon's loaded
/// model. The model setting lives on
/// [`crate::OllamaAdapter::model`].
pub fn provider_version(provider: Provider) -> lpm_common::BoxFuture<'static, Option<String>> {
    Box::pin(async move {
        let binary = binary_path(provider)?;
        let cache_path = default_version_cache_path();
        provider_version_for_binary(provider, &binary, cache_path.as_deref(), now_unix_nanos())
            .await
    })
}

fn is_cacheable_version_output(provider: Provider, version: &str) -> bool {
    if provider == Provider::Ollama
        && (version.contains("could not connect") || version.contains("Warning:"))
    {
        return false;
    }
    true
}

async fn provider_version_for_binary(
    provider: Provider,
    binary: &Path,
    cache_path: Option<&Path>,
    now_nanos: i128,
) -> Option<String> {
    let canonical = std::fs::canonicalize(binary).unwrap_or_else(|_| binary.to_path_buf());
    // Key by provider + original binary path + canonical target so multicall
    // shims dispatching on argv[0] (e.g. volta-shim) never cross-contaminate.
    let key = format!(
        "{}\0{}\0{}",
        provider.slug(),
        binary.to_string_lossy(),
        canonical.to_string_lossy()
    );
    let stamp = BinaryStamp::from_path(&canonical);
    let now_secs = i64::try_from(now_nanos / 1_000_000_000).unwrap_or(0);

    if let (Some(cache_path), Some(stamp)) = (cache_path, stamp.as_ref())
        && stamp.is_racily_clean_safe(now_nanos)
    {
        let cache = load_version_cache(cache_path);
        if let Some(entry) = cache.entries.get(&key)
            && entry.stamp == *stamp
            && now_secs >= entry.cached_at_secs
            && now_secs.saturating_sub(entry.cached_at_secs) < VERSION_CACHE_TTL_SECS
            && is_cacheable_version_output(provider, &entry.version)
        {
            return Some(entry.version.clone());
        }
    }

    let version = probe_binary_version(binary).await?;

    if let (Some(cache_path), Some(stamp)) = (cache_path, stamp)
        && stamp.is_racily_clean_safe(now_nanos)
        && is_cacheable_version_output(provider, &version)
    {
        let mut cache = load_version_cache(cache_path);
        if cache.entries.len() >= VERSION_CACHE_MAX_ENTRIES && !cache.entries.contains_key(&key) {
            cache.entries.clear();
        }
        cache.entries.insert(
            key,
            CachedProviderVersion {
                stamp,
                version: version.clone(),
                cached_at_secs: now_secs,
            },
        );
        save_version_cache(cache_path, &cache);
    }

    Some(version)
}

async fn probe_binary_version(binary: &Path) -> Option<String> {
    let mut child = Command::new(binary)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        // Belt-and-suspenders: if any path here misses an explicit
        // kill, dropping the Child handle still triggers SIGKILL.
        .kill_on_drop(true)
        .spawn()
        .ok()?;
    // Take stdout BEFORE the timeout-wait so we can collect partial
    // output after killing the child without needing `wait_with_output`
    // (which would consume the child handle).
    let mut stdout_pipe = child.stdout.take()?;
    let stdout_handle = tokio::spawn(async move {
        let mut buf = Vec::new();
        let _ = tokio::io::AsyncReadExt::read_to_end(&mut stdout_pipe, &mut buf).await;
        buf
    });

    let status = match tokio::time::timeout(VERSION_PROBE_TIMEOUT, child.wait()).await {
        Ok(Ok(s)) => s,
        Ok(Err(_)) => {
            let _ = child.start_kill();
            let _ = child.wait().await;
            return None;
        }
        Err(_timeout) => {
            // Eager kill: don't wait for drop. Then reap so we
            // don't leave a zombie.
            let _ = child.start_kill();
            let _ = child.wait().await;
            return None;
        }
    };

    if !status.success() {
        return None;
    }
    let bytes = stdout_handle.await.ok()?;
    let s = String::from_utf8_lossy(&bytes).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_hash_is_stable_and_deterministic() {
        let h1 = prompt_template_hash();
        let h2 = prompt_template_hash();
        assert_eq!(h1, h2);
        assert!(h1.starts_with("sha256-"));
        assert_eq!(h1.len(), 7 + 64); // "sha256-" + 32 bytes hex
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn provider_version_cache_skips_respawn_until_binary_changes() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("fake-provider");
        let counter = dir.path().join("invocations.log");
        let cache_path = dir.path().join("advisor-versions.json");

        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\necho hit >> '{}'\necho 'fake 1.0.0'\n",
                counter.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let future_now = now_unix_nanos() + 10_000_000_000;
        let first = provider_version_for_binary(
            Provider::ClaudeCli,
            &script,
            Some(&cache_path),
            future_now,
        )
        .await;
        assert_eq!(first.as_deref(), Some("fake 1.0.0"));

        let second = provider_version_for_binary(
            Provider::ClaudeCli,
            &script,
            Some(&cache_path),
            future_now,
        )
        .await;
        assert_eq!(second.as_deref(), Some("fake 1.0.0"));

        let hits = std::fs::read_to_string(&counter).unwrap();
        assert_eq!(
            hits.lines().count(),
            1,
            "second probe should hit disk cache"
        );

        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\necho hit >> '{}'\necho 'fake 2.0.0-upgraded'\n",
                counter.display()
            ),
        )
        .unwrap();
        let third = provider_version_for_binary(
            Provider::ClaudeCli,
            &script,
            Some(&cache_path),
            future_now + 10_000_000_000,
        )
        .await;
        assert_eq!(third.as_deref(), Some("fake 2.0.0-upgraded"));
        let hits = std::fs::read_to_string(&counter).unwrap();
        assert_eq!(hits.lines().count(), 2, "modified binary must miss cache");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn provider_version_cache_isolates_multicall_shims_and_expires_after_ttl() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().unwrap();
        let shim = dir.path().join("volta-shim");
        let claude_link = dir.path().join("claude");
        let codex_link = dir.path().join("codex");
        let counter = dir.path().join("shim.log");
        let cache_path = dir.path().join("advisor-versions.json");

        std::fs::write(
            &shim,
            format!(
                "#!/bin/sh\necho \"$(basename \"$0\")\" >> '{}'\necho \"$(basename \"$0\") 1.0\"\n",
                counter.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        symlink(&shim, &claude_link).unwrap();
        symlink(&shim, &codex_link).unwrap();

        let t0 = now_unix_nanos() + 10_000_000_000;
        let v_claude =
            provider_version_for_binary(Provider::ClaudeCli, &claude_link, Some(&cache_path), t0)
                .await;
        let v_codex =
            provider_version_for_binary(Provider::Codex, &codex_link, Some(&cache_path), t0).await;
        assert_eq!(v_claude.as_deref(), Some("claude 1.0"));
        assert_eq!(v_codex.as_deref(), Some("codex 1.0"));

        let t_expired = t0 + i128::from(VERSION_CACHE_TTL_SECS + 1) * 1_000_000_000;
        let v_claude_reprobed = provider_version_for_binary(
            Provider::ClaudeCli,
            &claude_link,
            Some(&cache_path),
            t_expired,
        )
        .await;
        assert_eq!(v_claude_reprobed.as_deref(), Some("claude 1.0"));
        let log = std::fs::read_to_string(&counter).unwrap();
        assert_eq!(
            log.lines().count(),
            3,
            "expired TTL must reprobe unchanged shim binary"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn provider_version_cache_does_not_persist_ollama_daemon_down_warning() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("ollama");
        let cache_path = dir.path().join("advisor-versions.json");
        std::fs::write(
            &script,
            "#!/bin/sh\necho 'Warning: could not connect to a running Ollama instance'\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let future_now = now_unix_nanos() + 10_000_000_000;
        let out =
            provider_version_for_binary(Provider::Ollama, &script, Some(&cache_path), future_now)
                .await;
        assert!(out.is_some());
        assert!(
            !cache_path.exists(),
            "ollama daemon-down warning must not be cached on disk"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn provider_version_cache_skips_racily_clean_recent_binary() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("recent-provider");
        let counter = dir.path().join("invocations.log");
        let cache_path = dir.path().join("advisor-versions.json");

        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\necho hit >> '{}'\necho 'recent 1.0.0'\n",
                counter.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let now = now_unix_nanos();
        let first =
            provider_version_for_binary(Provider::ClaudeCli, &script, Some(&cache_path), now).await;
        assert_eq!(first.as_deref(), Some("recent 1.0.0"));
        assert!(
            !cache_path.exists(),
            "freshly written binary must not be cached before racily-clean window"
        );
    }
}
