//! Plugin management for LPM — lazy-download external tool binaries.
//!
//! Plugins are stored globally at `~/.lpm/plugins/{name}/{version}/{platform}/`.
//! Per-project version pinning via `lpm.json` `tools` section.
//!
//! ```text
//! ~/.lpm/plugins/
//!   oxlint/
//!     1.79.0/
//!       darwin-arm64/
//!         oxlint               ← downloaded binary
//!         .lpm-plugin.json     ← sidecar (verification metadata)
//!   oxfmt/
//!     0.83.0/
//!       linux-x64/
//!         oxfmt
//!         .lpm-plugin.json
//!   .version-cache.json        ← approved-version cache (sticky)
//! ```
//!
//! ## Verification
//!
//! Every install is checksum-verified against either a SHA-256 bundled
//! with the LPM binary (for the registry's pinned `latest_version`) or
//! an upstream sidecar or exact GitHub release asset digest. Reuse from
//! cache is gated on a sidecar metadata file that re-verifies platform
//! match, a hot-path file metadata snapshot, and the trust posture of
//! the current process. If the file snapshot is missing or changed, LPM
//! falls back to the recorded on-disk binary hash before reuse. Set
//! `LPM_ALLOW_UNVERIFIED_PLUGINS=1` to permit missing verification data — that flag
//! must be set on every reuse, by design.
//!
//! ## Update flow
//!
//! `lpm plugin update` follows a strict peek → install → approve
//! sequence. The version is only persisted in the install-selection
//! cache after a successful verified install, so a transient missing
//! upstream `.sha256`, parse failure, or download failure cannot
//! poison the cache and route every subsequent invocation down a
//! permanently-failing install path.

pub mod download;
pub mod engine;
mod io;
pub mod registry;
pub mod sidecar;
mod storage;
pub mod store;
pub mod versions;

use lpm_common::LpmError;
use std::path::{Path, PathBuf};

pub use engine::{
    EngineDef, EngineInstallAsset, EngineInstallEvent, EnginePlatformAsset, bundled_engine_asset,
    ensure_engine, get_engine, get_latest_engine_version, list_engines,
    list_installed_versions as list_installed_engine_versions, peek_latest_engine_version,
    remove_all as remove_all_engine_versions, remove_version as remove_engine_version,
    resolve_engine_version_for_current_platform, rolldown_binding_package_for_platform,
    try_cached_engine_sync, tsgo_package_for_platform, update_engine, update_engine_with_observer,
    user_facing_engine_tool_names,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginInstallEvent {
    Downloading {
        plugin: String,
        version: String,
    },
    VerifiedChecksum {
        plugin: String,
        version: String,
        source: sidecar::VerificationSource,
    },
}

fn current_plugin_platform() -> Result<lpm_runtime::platform::Platform, LpmError> {
    lpm_runtime::platform::Platform::detect()
        .map_err(|unsupported| LpmError::Plugin(unsupported.to_string()))
}

/// Platform cache and release-asset key for standalone managed plugins.
///
/// Linux musl hosts (Alpine) resolve to `linux-x64-musl` / `linux-arm64-musl`
/// so musl binaries are selected and never collide with glibc binaries in a
/// shared `LPM_HOME`.
pub fn plugin_platform_key(platform: &lpm_runtime::platform::Platform) -> String {
    plugin_platform_key_with_libc(platform, lpm_common::platform::detect_libc())
}

pub(crate) fn plugin_platform_key_with_libc(
    platform: &lpm_runtime::platform::Platform,
    libc: Option<&str>,
) -> String {
    if platform.os == "linux" && libc == Some("musl") {
        format!("{}-{}-musl", platform.os, platform.arch)
    } else {
        platform.to_string()
    }
}

/// Ensure a plugin is installed for the current platform and return
/// the path to its binary.
///
/// Version resolution:
///   1. If `pinned_version` is provided (from `lpm.json` tools), uses that exact version.
///   2. Otherwise uses `max(hardcoded, approved-cache)` — the hardcoded
///      version from the registry (always verified) or a newer version
///      from a successful past `lpm plugin update`.
///
/// Reuse is gated on the sidecar metadata file, not on bare file
/// existence. Anything that fails the sidecar check (legacy unscoped
/// layout, missing/tampered binary, mismatched platform, retired
/// schema, changed binary that fails the recorded hash, unverified-override
/// sidecar without the env var set) is treated as a cache miss and
/// re-installed via the full download-and-verify pipeline.
///
/// Set `LPM_FORCE_TOOL_INSTALL=1` to force re-download even on a
/// healthy cache hit (useful for recovering from corrupted installs).
/// Synchronously check whether a plugin is already installed and valid for
/// reuse on the current platform without booting an async runtime.
///
/// Returns `Ok(Some(bin_path))` on a verified warm cache hit, or `Ok(None)`
/// when installation (or a forced reinstall via `LPM_FORCE_TOOL_INSTALL=1`)
/// requires the async download path.
pub fn try_cached_plugin_sync(
    plugin_name: &str,
    pinned_version: Option<&str>,
) -> Result<Option<PathBuf>, LpmError> {
    let def = registry::get_plugin(plugin_name)
        .ok_or_else(|| LpmError::Plugin(format!("unknown plugin: '{plugin_name}'")))?;

    let force = std::env::var("LPM_FORCE_TOOL_INSTALL").is_ok_and(|v| v == "true" || v == "1");
    if force {
        return Ok(None);
    }

    let version = match pinned_version {
        Some(v) => v.to_string(),
        None => versions::get_latest_version_sync(def),
    };

    let platform = current_plugin_platform()?;
    let platform_str = plugin_platform_key(&platform);

    let platform_dir = store::plugin_platform_dir(def.name, &version, &platform_str)?;
    let bin_path = platform_dir.join(def.binary_name);
    let sidecar_path = platform_dir.join(sidecar::SIDECAR_FILE_NAME);

    let lock_path = store::plugin_install_lock_path(def.name, &version)?;
    let decision = lpm_common::with_shared_lock(&lock_path, || {
        Ok(sidecar::validate_for_reuse(
            &sidecar_path,
            &bin_path,
            def.name,
            &version,
            &platform_str,
            download::allow_unverified_override(),
        ))
    })?;

    if matches!(decision, sidecar::ReuseDecision::Hit) {
        Ok(Some(bin_path))
    } else {
        Ok(None)
    }
}

pub fn ensure_plugin<'fut>(
    plugin_name: &'fut str,
    pinned_version: Option<&'fut str>,
    quiet: bool,
) -> lpm_common::BoxFuture<'fut, Result<PathBuf, LpmError>> {
    Box::pin(async move {
        let def = registry::get_plugin(plugin_name)
            .ok_or_else(|| LpmError::Plugin(format!("unknown plugin: '{plugin_name}'")))?;

        let version = match pinned_version {
            Some(v) => v.to_string(),
            None => versions::get_latest_version_sync(def),
        };

        let platform = current_plugin_platform()?;
        let platform_str = plugin_platform_key(&platform);

        let force = std::env::var("LPM_FORCE_TOOL_INSTALL").is_ok_and(|v| v == "true" || v == "1");

        let platform_dir = store::plugin_platform_dir(def.name, &version, &platform_str)?;
        let bin_path = platform_dir.join(def.binary_name);
        let sidecar_path = platform_dir.join(sidecar::SIDECAR_FILE_NAME);

        // Validation can refresh the receipt, so it must not overlap publication.
        if !force {
            let decision = lpm_common::with_shared_lock_async(
                store::plugin_install_lock_path(def.name, &version)?,
                async {
                    Ok(sidecar::validate_for_reuse(
                        &sidecar_path,
                        &bin_path,
                        def.name,
                        &version,
                        &platform_str,
                        download::allow_unverified_override(),
                    ))
                },
            )
            .await?;
            if matches!(decision, sidecar::ReuseDecision::Hit) {
                return Ok(bin_path);
            }
        }

        install_under_lock(def, &version, &platform, plugin_name, force, quiet, None).await
    })
}

/// Serialize cache replacement with update, removal, and receipt validation.
async fn install_under_lock(
    def: &registry::PluginDef,
    version: &str,
    platform: &lpm_runtime::platform::Platform,
    plugin_name: &str,
    force: bool,
    quiet: bool,
    observer: Option<&mut (dyn FnMut(PluginInstallEvent) + Send)>,
) -> Result<PathBuf, LpmError> {
    let lock_path = store::plugin_install_lock_path(def.name, version)?;
    lpm_common::with_exclusive_lock_async(
        lock_path,
        install_locked(def, version, platform, plugin_name, force, quiet, observer),
    )
    .await
}

async fn install_locked(
    def: &registry::PluginDef,
    version: &str,
    platform: &lpm_runtime::platform::Platform,
    plugin_name: &str,
    force: bool,
    quiet: bool,
    observer: Option<&mut (dyn FnMut(PluginInstallEvent) + Send)>,
) -> Result<PathBuf, LpmError> {
    let platform_str = plugin_platform_key(platform);
    let bin_path = store::plugin_binary_path(def.name, version, &platform_str, def.binary_name)?;
    let sidecar_path = store::plugin_sidecar_path(def.name, version, &platform_str)?;

    run_install_locked_body(
        def,
        version,
        platform,
        &platform_str,
        &bin_path,
        &sidecar_path,
        plugin_name,
        force,
        quiet,
        observer,
    )
    .await
}

/// The locked install body. Re-validates the cache after acquiring the
/// lock (a sibling installer may have populated it while we waited), and
/// only emits the user-facing "Downloading..." banner after the
/// re-validation confirms we're actually going to download something.
#[allow(clippy::too_many_arguments)]
async fn run_install_locked_body(
    def: &registry::PluginDef,
    version: &str,
    platform: &lpm_runtime::platform::Platform,
    platform_str: &str,
    bin_path: &Path,
    sidecar_path: &Path,
    plugin_name: &str,
    force: bool,
    quiet: bool,
    mut observer: Option<&mut (dyn FnMut(PluginInstallEvent) + Send)>,
) -> Result<PathBuf, LpmError> {
    // Double-checked locking: another process may have completed the
    // install while we were waiting on the lock. Return the now-valid
    // cache hit instead of re-downloading.
    if !force
        && let sidecar::ReuseDecision::Hit = sidecar::validate_for_reuse(
            sidecar_path,
            bin_path,
            def.name,
            version,
            platform_str,
            download::allow_unverified_override(),
        )
    {
        tracing::debug!(
            "plugin {plugin_name}@{version} ({platform_str}) populated by sibling install while we waited"
        );
        return Ok(bin_path.to_path_buf());
    }

    // `quiet` (or the `LPM_PLUGIN_QUIET=1` env var) suppresses ONLY the
    // user-facing "Plugin not installed. Downloading…" stderr banner —
    // it does NOT gate the download itself. Plugins always download on
    // cache miss; this knob exists so callers that own their own
    // progress messaging (e.g. `lpm plugin update`, JSON-output flows)
    // can avoid double-printing. CI / scripted callers that want a
    // clean stderr capture also set the env var.
    let env_quiet = std::env::var("LPM_PLUGIN_QUIET").is_ok_and(|v| v == "true" || v == "1");

    if !quiet && !env_quiet {
        eprintln!(
            "  Plugin '{}' not installed. Downloading {} v{} ({})...",
            plugin_name, def.binary_name, version, platform_str,
        );
    }

    emit_install_event(
        &mut observer,
        PluginInstallEvent::Downloading {
            plugin: plugin_name.to_string(),
            version: version.to_string(),
        },
    );

    let report = download::download_plugin(def, version, platform).await?;
    emit_verified_checksum_event(
        &mut observer,
        plugin_name,
        version,
        report.verification_source,
    );

    if bin_path.exists() {
        Ok(bin_path.to_path_buf())
    } else {
        if let Ok(platform_dir) = store::plugin_platform_dir(def.name, version, platform_str) {
            let _ = std::fs::remove_dir_all(&platform_dir);
        }
        Err(LpmError::Plugin(format!(
            "plugin {plugin_name}@{version} downloaded but binary not found at {}. \
             The platform directory has been cleaned. Try again or check the plugin version.",
            bin_path.display()
        )))
    }
}

fn emit_install_event(
    observer: &mut Option<&mut (dyn FnMut(PluginInstallEvent) + Send)>,
    event: PluginInstallEvent,
) {
    if let Some(observer) = observer.as_deref_mut() {
        observer(event);
    }
}

fn emit_verified_checksum_event(
    observer: &mut Option<&mut (dyn FnMut(PluginInstallEvent) + Send)>,
    plugin_name: &str,
    version: &str,
    source: sidecar::VerificationSource,
) {
    if matches!(
        source,
        sidecar::VerificationSource::Bundled | sidecar::VerificationSource::Upstream
    ) {
        emit_install_event(
            observer,
            PluginInstallEvent::VerifiedChecksum {
                plugin: plugin_name.to_string(),
                version: version.to_string(),
                source,
            },
        );
    }
}

/// Result of updating a managed plugin binary, including any non-fatal
/// upstream check failure so callers can render color-aware warnings and
/// structured JSON fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginUpdateOutcome {
    pub version: String,
    pub check_error: Option<String>,
}

/// Update a plugin to the latest version GitHub currently lists.
///
/// Strict ordering: peek upstream, then download-and-verify, then —
/// only on success — persist the resolved version to the
/// install-selection cache via [`versions::approve_version`]. A failed
/// install never poisons the cache.
///
/// If the upstream peek itself fails (network error, GitHub rate
/// limit, etc.), falls back to the currently-resolved version
/// (`max(hardcoded, approved-cache)`) and re-runs verification on it
/// — same effect as a no-op when the binary is already on disk.
///
/// Verification is identical to `ensure_plugin` — bundled checksum if
/// available, otherwise upstream sidecar or exact release digest, otherwise refuse unless
/// `LPM_ALLOW_UNVERIFIED_PLUGINS=1`.
pub fn update_plugin<'fut>(
    plugin_name: &'fut str,
) -> lpm_common::BoxFuture<'fut, Result<String, LpmError>> {
    Box::pin(async move {
        update_plugin_outcome_with_optional_observer(plugin_name, None, None)
            .await
            .map(|outcome| outcome.version)
    })
}

pub fn update_plugin_outcome<'fut>(
    plugin_name: &'fut str,
) -> lpm_common::BoxFuture<'fut, Result<PluginUpdateOutcome, LpmError>> {
    Box::pin(
        async move { update_plugin_outcome_with_optional_observer(plugin_name, None, None).await },
    )
}

pub fn update_plugin_with_observer<'fut, 'obs: 'fut>(
    plugin_name: &'fut str,
    observer: &'fut mut (dyn FnMut(PluginInstallEvent) + Send + 'obs),
) -> lpm_common::BoxFuture<'fut, Result<PluginUpdateOutcome, LpmError>> {
    Box::pin(async move {
        update_plugin_outcome_with_optional_observer(plugin_name, None, Some(observer)).await
    })
}

pub fn update_plugin_with_prefetched_latest<'fut>(
    plugin_name: &'fut str,
    prefetched_latest: Result<String, String>,
) -> lpm_common::BoxFuture<'fut, Result<PluginUpdateOutcome, LpmError>> {
    Box::pin(async move {
        update_plugin_outcome_with_optional_observer(plugin_name, Some(prefetched_latest), None)
            .await
    })
}

pub fn update_plugin_with_prefetched_latest_and_observer<'fut, 'obs: 'fut>(
    plugin_name: &'fut str,
    prefetched_latest: Result<String, String>,
    observer: &'fut mut (dyn FnMut(PluginInstallEvent) + Send + 'obs),
) -> lpm_common::BoxFuture<'fut, Result<PluginUpdateOutcome, LpmError>> {
    Box::pin(async move {
        update_plugin_outcome_with_optional_observer(
            plugin_name,
            Some(prefetched_latest),
            Some(observer),
        )
        .await
    })
}

async fn update_plugin_outcome_with_optional_observer(
    plugin_name: &str,
    prefetched_latest: Option<Result<String, String>>,
    observer: Option<&mut (dyn FnMut(PluginInstallEvent) + Send)>,
) -> Result<PluginUpdateOutcome, LpmError> {
    let def = registry::get_plugin(plugin_name)
        .ok_or_else(|| LpmError::Plugin(format!("unknown plugin: '{plugin_name}'")))?;

    let lock_path = store::plugin_update_lock_path(def.name)?;
    lpm_common::with_exclusive_lock_async(
        lock_path,
        run_update_under_lock(def, prefetched_latest, observer),
    )
    .await
}

async fn run_update_under_lock(
    def: &registry::PluginDef,
    prefetched_latest: Option<Result<String, String>>,
    observer: Option<&mut (dyn FnMut(PluginInstallEvent) + Send)>,
) -> Result<PluginUpdateOutcome, LpmError> {
    let latest_res = match prefetched_latest {
        Some(res) => res,
        None => versions::peek_latest_from_github(def).await,
    };
    let (target, check_error) = match latest_res {
        Ok(v) => (v, None),
        Err(e) => {
            // Fall back to the already-resolved version without printing raw
            // ANSI directly from the library; callers render structured output.
            (versions::get_latest_version(def).await, Some(e))
        }
    };

    let approved = versions::get_latest_version(def).await;
    let target = if versions::is_newer_semver(&target, &approved) {
        target
    } else {
        approved
    };
    let platform = current_plugin_platform()?;

    install_locked(def, &target, &platform, def.name, false, true, observer).await?;

    // Install succeeded (or the locked body short-circuited on a
    // valid cache hit) — only NOW persist the cache. A download or
    // verification failure above returns Err and the cache is not
    // touched, so the next invocation falls back to whatever was
    // approved before (or the bundled latest_version if nothing was).
    //
    // Cache-write failure must propagate: the install is on disk, but
    // without a cache update unpinned ensure_plugin still resolves to
    // the older approved version. That's a partial failure the user
    // needs to see — `Err` reports it; the binary stays in the store
    // and a follow-up `lpm plugin update` will retry the approval.
    versions::approve_version(def.name, &target)?;

    Ok(PluginUpdateOutcome {
        version: target,
        check_error,
    })
}

/// Find the newest installed version of a plugin whose binary is
/// **trusted** for use on the current platform. Returns
/// `(version, binary_path)` on hit.
///
/// Trust is determined by [`sidecar::validate_for_reuse`] — the same
/// gate `ensure_plugin` runs. A version is skipped if its sidecar is
/// missing, malformed, schema-mismatched, identity-mismatched, marked
/// `unverified-override` without `LPM_ALLOW_UNVERIFIED_PLUGINS=1` set
/// in the current process, or if the on-disk binary's SHA-256 doesn't
/// match what the sidecar recorded. Bare-binary existence is not
/// enough — invoking an untrusted plugin binary from `lpm doctor` (the
/// primary caller) would undercut the verification model.
///
pub fn find_installed_for_current_platform(
    plugin_name: &str,
    binary_name: &str,
) -> Option<(String, PathBuf)> {
    let plugins_root = store::plugins_dir().ok()?;
    let platform = plugin_platform_key(&lpm_runtime::platform::Platform::detect().ok()?);
    lpm_common::with_shared_lock(store::plugin_update_lock_path(plugin_name).ok()?, || {
        Ok(find_installed_for_current_platform_at(
            &plugins_root,
            plugin_name,
            binary_name,
            &platform,
            download::allow_unverified_override(),
        ))
    })
    .ok()
    .flatten()
}

/// Path-injected variant of [`find_installed_for_current_platform`] for
/// unit testing without env var manipulation.
fn find_installed_for_current_platform_at(
    plugins_root: &Path,
    plugin_name: &str,
    binary_name: &str,
    platform: &str,
    allow_unverified_override: bool,
) -> Option<(String, PathBuf)> {
    let plugin_dir = plugins_root.join(plugin_name);
    if !plugin_dir.exists() {
        return None;
    }

    let mut versions: Vec<String> = std::fs::read_dir(&plugin_dir)
        .ok()?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();

    versions.sort_by(|a, b| versions::compare_versions(b, a));

    for v in versions {
        let platform_dir = plugin_dir.join(&v).join(platform);
        let bin = platform_dir.join(binary_name);
        let sidecar_path = platform_dir.join(sidecar::SIDECAR_FILE_NAME);
        if matches!(
            sidecar::validate_for_reuse(
                &sidecar_path,
                &bin,
                plugin_name,
                &v,
                platform,
                allow_unverified_override,
            ),
            sidecar::ReuseDecision::Hit,
        ) {
            return Some((v, bin));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    /// Install a fake plugin binary + valid sidecar at the requested
    /// path. Mirrors what `download_plugin` would write after a
    /// successful verified install. Returns the binary path.
    fn install_fake(
        root: &Path,
        plugin: &str,
        version: &str,
        platform: &str,
        binary: &str,
        source: sidecar::VerificationSource,
    ) -> PathBuf {
        let dir = root.join(plugin).join(version).join(platform);
        std::fs::create_dir_all(&dir).unwrap();
        let bin = dir.join(binary);
        let bytes = format!("fake {plugin} {version} {platform} bytes");
        std::fs::write(&bin, bytes.as_bytes()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let hash = hex::encode(Sha256::digest(bytes.as_bytes()));
        let s = sidecar::Sidecar::new(
            plugin,
            version,
            platform,
            "fake-asset.bin",
            "https://example.test/fake-asset.bin",
            &hash,
            &hash,
            source,
        );
        sidecar::write_atomic(&dir.join(sidecar::SIDECAR_FILE_NAME), &s).unwrap();
        bin
    }

    /// Install a binary WITHOUT a sidecar — simulates the legacy
    /// pre-verification layout that should now be treated as untrusted.
    fn install_bare_binary(
        root: &Path,
        plugin: &str,
        version: &str,
        platform: &str,
        binary: &str,
    ) -> PathBuf {
        let dir = root.join(plugin).join(version).join(platform);
        std::fs::create_dir_all(&dir).unwrap();
        let bin = dir.join(binary);
        std::fs::write(&bin, b"untrusted bytes").unwrap();
        bin
    }

    #[test]
    fn find_installed_returns_none_when_plugin_dir_absent() {
        let dir = tempfile::tempdir().unwrap();
        let result = find_installed_for_current_platform_at(
            dir.path(),
            "oxlint",
            "oxlint",
            "darwin-arm64",
            false,
        );
        assert!(result.is_none());
    }

    #[test]
    fn verified_checksum_event_omits_unverified_override_installs() {
        let mut events = Vec::new();
        let mut observer = |event| events.push(event);
        let mut observer: Option<&mut (dyn FnMut(PluginInstallEvent) + Send)> = Some(&mut observer);

        emit_verified_checksum_event(
            &mut observer,
            "oxlint",
            "1.58.0",
            sidecar::VerificationSource::Bundled,
        );
        emit_verified_checksum_event(
            &mut observer,
            "oxlint",
            "1.59.0",
            sidecar::VerificationSource::UnverifiedOverride,
        );

        assert_eq!(
            events,
            vec![PluginInstallEvent::VerifiedChecksum {
                plugin: "oxlint".to_string(),
                version: "1.58.0".to_string(),
                source: sidecar::VerificationSource::Bundled,
            }]
        );
    }

    #[test]
    fn find_installed_returns_none_when_no_versions() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("oxlint")).unwrap();
        let result = find_installed_for_current_platform_at(
            dir.path(),
            "oxlint",
            "oxlint",
            "darwin-arm64",
            false,
        );
        assert!(result.is_none());
    }

    #[test]
    fn find_installed_picks_newest_when_all_have_current_platform() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for v in &["1.57.0", "1.58.0", "1.59.0"] {
            install_fake(
                root,
                "oxlint",
                v,
                "darwin-arm64",
                "oxlint",
                sidecar::VerificationSource::Bundled,
            );
        }

        let (version, _path) =
            find_installed_for_current_platform_at(root, "oxlint", "oxlint", "darwin-arm64", false)
                .unwrap();
        assert_eq!(version, "1.59.0");
    }

    #[test]
    fn find_installed_uses_semver_sort_not_lexicographic() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        // Lexicographic order would pick 1.2.0 over 1.10.0.
        for v in &["1.2.0", "1.10.0"] {
            install_fake(
                root,
                "oxlint",
                v,
                "darwin-arm64",
                "oxlint",
                sidecar::VerificationSource::Bundled,
            );
        }

        let (version, _path) =
            find_installed_for_current_platform_at(root, "oxlint", "oxlint", "darwin-arm64", false)
                .unwrap();
        assert_eq!(
            version, "1.10.0",
            "should pick semver-newest, not lex-newest"
        );
    }

    #[test]
    fn find_installed_skips_versions_missing_current_platform() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        // Newest version only has linux-x64; older versions have darwin-arm64.
        install_fake(
            root,
            "oxlint",
            "1.59.0",
            "linux-x64",
            "oxlint",
            sidecar::VerificationSource::Bundled,
        );
        install_fake(
            root,
            "oxlint",
            "1.58.0",
            "darwin-arm64",
            "oxlint",
            sidecar::VerificationSource::Bundled,
        );
        install_fake(
            root,
            "oxlint",
            "1.57.0",
            "darwin-arm64",
            "oxlint",
            sidecar::VerificationSource::Bundled,
        );

        let (version, path) =
            find_installed_for_current_platform_at(root, "oxlint", "oxlint", "darwin-arm64", false)
                .unwrap();
        assert_eq!(version, "1.58.0");
        assert!(path.ends_with("oxlint/1.58.0/darwin-arm64/oxlint"));
    }

    #[test]
    fn find_installed_returns_none_when_no_version_has_current_platform() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        install_fake(
            root,
            "oxlint",
            "1.59.0",
            "linux-x64",
            "oxlint",
            sidecar::VerificationSource::Bundled,
        );
        install_fake(
            root,
            "oxlint",
            "1.58.0",
            "linux-arm64",
            "oxlint",
            sidecar::VerificationSource::Bundled,
        );

        let result =
            find_installed_for_current_platform_at(root, "oxlint", "oxlint", "darwin-arm64", false);
        assert!(result.is_none());
    }

    // --- Sidecar trust gating ---

    #[test]
    fn find_installed_skips_bare_binary_without_sidecar() {
        // Pre-sidecar layout (or any binary written without going
        // through download_plugin) is not trusted — doctor must not
        // exec it. Without a fallback, the result is None.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        install_bare_binary(root, "oxlint", "1.58.0", "darwin-arm64", "oxlint");

        let result =
            find_installed_for_current_platform_at(root, "oxlint", "oxlint", "darwin-arm64", false);
        assert!(
            result.is_none(),
            "a bare binary with no sidecar must not be considered trusted"
        );
    }

    #[test]
    fn find_installed_falls_back_to_older_when_newest_lacks_sidecar() {
        // Newest version has no sidecar (e.g., a partially-completed
        // install or an older legacy install). Older verified version
        // exists. find_installed must skip the untrusted candidate
        // and fall back to the trusted one.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        install_bare_binary(root, "oxlint", "1.59.0", "darwin-arm64", "oxlint");
        install_fake(
            root,
            "oxlint",
            "1.58.0",
            "darwin-arm64",
            "oxlint",
            sidecar::VerificationSource::Bundled,
        );

        let (version, _path) =
            find_installed_for_current_platform_at(root, "oxlint", "oxlint", "darwin-arm64", false)
                .unwrap();
        assert_eq!(
            version, "1.58.0",
            "must skip the untrusted newer install and pick the trusted older one"
        );
    }

    #[test]
    fn find_installed_skips_tampered_binary() {
        // Sidecar is valid but the binary on disk has been replaced
        // since install. validate_for_reuse catches this.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let bin = install_fake(
            root,
            "oxlint",
            "1.58.0",
            "darwin-arm64",
            "oxlint",
            sidecar::VerificationSource::Bundled,
        );
        // Tamper after the sidecar is written.
        std::fs::write(&bin, b"swapped contents").unwrap();

        let result =
            find_installed_for_current_platform_at(root, "oxlint", "oxlint", "darwin-arm64", false);
        assert!(
            result.is_none(),
            "binary tampered after install must not be considered trusted"
        );
    }

    #[test]
    fn find_installed_skips_unverified_override_without_env() {
        // User installed under LPM_ALLOW_UNVERIFIED_PLUGINS=1 once.
        // Doctor running without the env var must NOT exec it.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        install_fake(
            root,
            "oxlint",
            "1.58.0",
            "darwin-arm64",
            "oxlint",
            sidecar::VerificationSource::UnverifiedOverride,
        );

        let result =
            find_installed_for_current_platform_at(root, "oxlint", "oxlint", "darwin-arm64", false);
        assert!(
            result.is_none(),
            "unverified-override sidecar must not be honored when the env var is unset"
        );
    }

    #[test]
    fn find_installed_honors_unverified_override_when_env_set() {
        // Same setup, but the doctor process did set the env var. The
        // sidecar gate respects the same opt-in semantics here as in
        // ensure_plugin.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        install_fake(
            root,
            "oxlint",
            "1.58.0",
            "darwin-arm64",
            "oxlint",
            sidecar::VerificationSource::UnverifiedOverride,
        );

        let (version, _path) =
            find_installed_for_current_platform_at(root, "oxlint", "oxlint", "darwin-arm64", true)
                .unwrap();
        assert_eq!(version, "1.58.0");
    }

    #[test]
    fn plugin_platform_key_selects_musl_suffix_on_linux_musl_hosts() {
        let linux_x64 = lpm_runtime::platform::Platform {
            os: "linux",
            arch: "x64",
        };
        let linux_arm64 = lpm_runtime::platform::Platform {
            os: "linux",
            arch: "arm64",
        };
        let darwin_arm64 = lpm_runtime::platform::Platform {
            os: "darwin",
            arch: "arm64",
        };
        assert_eq!(
            plugin_platform_key_with_libc(&linux_x64, Some("musl")),
            "linux-x64-musl"
        );
        assert_eq!(
            plugin_platform_key_with_libc(&linux_arm64, Some("musl")),
            "linux-arm64-musl"
        );
        assert_eq!(
            plugin_platform_key_with_libc(&linux_x64, Some("glibc")),
            "linux-x64"
        );
        assert_eq!(
            plugin_platform_key_with_libc(&darwin_arm64, Some("musl")),
            "darwin-arm64"
        );
        for name in ["oxlint", "oxfmt"] {
            let def = registry::get_plugin(name).unwrap();
            for key in ["linux-x64-musl", "linux-arm64-musl"] {
                let asset = registry::resolve_platform_asset(def, key)
                    .unwrap_or_else(|| panic!("{name} missing asset for {key}"));
                assert!(asset.contains("musl"), "{name} {key} -> {asset}");
                assert_eq!(
                    registry::resolve_checksum(def, key).map(str::len),
                    Some(64),
                    "{name} missing checksum for {key}"
                );
            }
        }
    }
}
