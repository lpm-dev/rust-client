//! Runtime version management for LPM.
//!
//! Downloads, installs, and manages Node.js and Bun versions. Integrates with
//! the runner to auto-switch per project based on managed runtime pins.
//!
//! Storage layout:
//! ```text
//! ~/.lpm/runtimes/
//!   node/
//!     22.5.0/
//!       bin/node
//!       bin/npm
//!       bin/npx
//!   bun/
//!     1.3.14/
//!       bin/bun
//!   index-cache.json       <- cached Node.js release index (1h TTL)
//!   bun-index-cache.json   <- cached Bun release index (1h TTL)
//! ```

mod binary_target;
pub mod bun;
pub mod detect;
pub mod download;
pub mod effective;
pub mod effective_runtime;
pub mod node;
mod node_identity;
pub mod platform;
pub mod task_identity;

pub use binary_target::BinaryTarget;

/// Result of ensuring a runtime is available before script execution.
///
/// `Ready` and `Installed` carry the resolved managed-runtime `bin_dir` so the
/// PATH builder doesn't have to re-run `detect_node_version` + `list_installed`
/// on every `lpm run` invocation. See `lpm_runner::bin_path::ManagedRuntimeHint`.
#[derive(Debug, Clone)]
pub enum RuntimeStatus {
    /// A managed runtime version is installed and ready to use.
    Ready {
        runtime: detect::RuntimeKind,
        version: String,
        source: String,
        bin_dir: std::path::PathBuf,
    },
    /// The required version was not installed and has been auto-installed.
    Installed {
        runtime: detect::RuntimeKind,
        version: String,
        source: String,
        bin_dir: std::path::PathBuf,
    },
    /// The required version is not installed and auto-install is disabled.
    NotInstalled {
        runtime: detect::RuntimeKind,
        spec: String,
        source: String,
    },
    /// Managed downloads for this runtime are not published for the host
    /// platform (for example, official Node.js builds on musl / Alpine Linux).
    UnsupportedPlatform {
        runtime: detect::RuntimeKind,
        spec: String,
        source: String,
        reason: String,
    },
    /// The pinned version selector is invalid or matches no upstream release.
    InvalidSpec {
        runtime: detect::RuntimeKind,
        spec: String,
        source: String,
        reason: String,
    },
    /// Auto-download was required (`onFail: "download"`) or a checksum/integrity
    /// check failed.
    Failed {
        runtime: detect::RuntimeKind,
        spec: String,
        source: String,
        reason: String,
        is_security_error: bool,
    },
}

/// A lockfile-pinned managed runtime version and its platform archive checksums.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockedRuntimePin {
    pub version: String,
    pub checksums: std::collections::BTreeMap<String, String>,
}

/// Policy and lockfile-pin options for runtime resolution/download.
#[derive(Debug, Clone)]
pub struct RuntimeEnsureOptions {
    pub allow_auto_download: bool,
    /// Optional lockfile-pinned runtime versions and archive checksums keyed by runtime kind.
    pub locked_runtimes: std::collections::BTreeMap<detect::RuntimeKind, LockedRuntimePin>,
}

impl Default for RuntimeEnsureOptions {
    fn default() -> Self {
        Self {
            allow_auto_download: true,
            locked_runtimes: std::collections::BTreeMap::new(),
        }
    }
}

fn normalize_locked_runtime_version(runtime: detect::RuntimeKind, raw: &str) -> String {
    let trimmed = raw.trim();
    match runtime {
        detect::RuntimeKind::Node => trimmed.strip_prefix('v').unwrap_or(trimmed).to_string(),
        detect::RuntimeKind::Bun => trimmed
            .strip_prefix("bun-v")
            .or_else(|| trimmed.strip_prefix('v'))
            .unwrap_or(trimmed)
            .to_string(),
    }
}

fn matching_locked_pin<'a>(
    runtime: detect::RuntimeKind,
    spec: &str,
    options: &'a RuntimeEnsureOptions,
) -> Option<(String, &'a LockedRuntimePin)> {
    let pin = options.locked_runtimes.get(&runtime)?;
    let normalized = normalize_locked_runtime_version(runtime, &pin.version);
    if normalized.is_empty() {
        return None;
    }
    let single = [normalized.clone()];
    find_matching_installed(runtime, spec, &single).map(|_| (normalized, pin))
}

/// Verify archive checksums and sidecar for an installed managed runtime ONLY
/// when `locked_runtimes` explicitly pins that exact version. Used before
/// probing a candidate inherited runtime with `--version` so a member's own
/// `devEngines` override is never falsely rejected on version mismatch while
/// tampered/missing checksum sidecars still fail closed prior to execution.
pub fn verify_managed_runtime_checksums_if_pinned(
    runtime: detect::RuntimeKind,
    version: &str,
    locked_runtimes: &std::collections::BTreeMap<detect::RuntimeKind, LockedRuntimePin>,
) -> Result<(), lpm_common::LpmError> {
    let Some(pin) = locked_runtimes.get(&runtime) else {
        return Ok(());
    };
    let locked_ver = normalize_locked_runtime_version(runtime, &pin.version);
    let actual_ver = normalize_locked_runtime_version(runtime, version);
    if !locked_ver.is_empty() && locked_ver != actual_ver {
        return Ok(());
    }
    verify_installed_runtime_against_lock(runtime, &actual_ver, Some(pin))
        .map_err(lpm_common::LpmError::Runtime)
}

/// Verify an already-selected managed runtime version against `locked_runtimes`.
/// Used when a workspace member or `lpm dev` service with its own local
/// `lpm.lock` inherits a root's managed runtime hint.
///
/// Mirrors [`matching_locked_pin`] semantics: when the lockfile pins the same
/// version, its archive checksums and sidecar are verified fail-closed; when
/// the lockfile pins a different version that still satisfies `selector_spec`,
/// mismatch fails closed; stale lockfile pins that no longer satisfy
/// `selector_spec` are ignored.
pub fn verify_managed_runtime_against_lock(
    runtime: detect::RuntimeKind,
    version: &str,
    selector_spec: Option<&str>,
    locked_runtimes: &std::collections::BTreeMap<detect::RuntimeKind, LockedRuntimePin>,
) -> Result<(), lpm_common::LpmError> {
    let Some(pin) = locked_runtimes.get(&runtime) else {
        return Ok(());
    };
    let locked_ver = normalize_locked_runtime_version(runtime, &pin.version);
    let actual_ver = normalize_locked_runtime_version(runtime, version);
    if !locked_ver.is_empty() && locked_ver != actual_ver {
        if let Some(spec) = selector_spec
            && find_matching_installed(runtime, spec, std::slice::from_ref(&locked_ver)).is_some()
        {
            return Err(lpm_common::LpmError::Runtime(format!(
                "lpm.lock pins {runtime}@{locked_ver} (matching `{spec}`), but inherited runtime is {runtime}@{actual_ver} — run `lpm use {runtime}@{locked_ver}` or refresh lpm.lock"
            )));
        }
        return Ok(());
    }
    verify_installed_runtime_against_lock(runtime, &actual_ver, Some(pin))
        .map_err(lpm_common::LpmError::Runtime)
}

fn verify_installed_runtime_against_lock(
    runtime: detect::RuntimeKind,
    version: &str,
    locked_pin: Option<&LockedRuntimePin>,
) -> Result<(), String> {
    let Some(pin) = locked_pin else {
        return Ok(());
    };
    if pin.checksums.is_empty() {
        return Ok(());
    }
    let sidecar = download::read_installed_runtime_checksums(runtime, version).ok_or_else(|| {
        format!(
            "lpm.lock pins {runtime}@{version} with checksums, but the installed runtime is missing a valid .lpm-archive.json checksum record — remove it with `lpm use --remove {runtime}@{version}` and rerun to reinstall against the locked checksum"
        )
    })?;
    let expected = download::expected_locked_sha256_for_archive(
        &pin.checksums,
        &sidecar.filename,
        runtime,
        version,
    )
    .map_err(|e| e.to_string())?;
    download::verify_locked_expected_sha256(expected, &sidecar.sha256, &sidecar.filename)
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn match_locked_node_release_against_index<'a>(
    releases: &'a [node::NodeRelease],
    spec: &str,
    locked_candidate: Option<&'a LockedRuntimePin>,
) -> Option<(&'a node::NodeRelease, &'a LockedRuntimePin)> {
    let pin = locked_candidate?;
    let normalized = normalize_locked_runtime_version(detect::RuntimeKind::Node, &pin.version);
    if normalized.is_empty() {
        return None;
    }
    let release = releases
        .iter()
        .find(|r| r.version_bare() == normalized.as_str())?;
    let single = [release.clone()];
    node::resolve_version(&single, spec).map(|_| (release, pin))
}

/// Detect required managed runtime versions and auto-install if needed.
///
/// This should be called from the CLI layer (which is async) before running scripts.
/// Each `Ready` or `Installed` result carries a bin dir for PATH injection.
///
/// Auto-install is enabled by default. Set `LPM_NO_AUTO_INSTALL=true` to disable.
pub fn ensure_runtime<'fut>(
    project_dir: &'fut std::path::Path,
) -> lpm_common::BoxFuture<'fut, detect::DetectionResult<Vec<RuntimeStatus>>> {
    Box::pin(async move {
        let detected = detect::detect_runtime_versions(project_dir)?;
        Ok(ensure_detected_runtimes(detected).await)
    })
}

/// Auto-install already-detected managed runtime requirements if needed.
///
/// Callers can run fallible configuration detection before starting other
/// work, then pass the validated requirements here without rereading files.
/// Synchronously resolve all detected runtime selectors when every required
/// runtime is already installed locally (or auto-install is disabled /
/// unavailable). Returns `None` only when at least one runtime needs an async
/// download so callers can stay off the Tokio runtime on the common warm path.
pub fn try_ensure_detected_runtimes_sync(
    detected: &[detect::DetectedRuntimeVersion],
) -> Option<Vec<RuntimeStatus>> {
    try_ensure_detected_runtimes_sync_with_options(detected, &RuntimeEnsureOptions::default())
}

pub fn try_ensure_detected_runtimes_sync_with_options(
    detected: &[detect::DetectedRuntimeVersion],
    options: &RuntimeEnsureOptions,
) -> Option<Vec<RuntimeStatus>> {
    if detected.is_empty() {
        return Some(Vec::new());
    }

    let mut platform_cache: Option<Option<platform::Platform>> = None;
    let no_auto_install = !options.allow_auto_download
        || std::env::var("LPM_NO_AUTO_INSTALL").is_ok_and(|v| v == "true" || v == "1");
    let mut statuses = Vec::with_capacity(detected.len());

    for runtime_entry in detected {
        if !runtime_entry.is_runtime_selector() {
            continue;
        }
        let runtime = runtime_entry.runtime;
        let source = runtime_entry.source_label();
        let spec = &runtime_entry.spec;
        let on_fail = runtime_entry.on_fail;

        if let Err(e) = validate_version_spec(runtime, spec) {
            tracing::warn!("invalid version spec from {source}: {e}");
            if matches!(on_fail, Some(detect::RuntimeOnFail::Download)) {
                statuses.push(RuntimeStatus::Failed {
                    runtime,
                    spec: spec.to_string(),
                    source,
                    reason: e.to_string(),
                    is_security_error: false,
                });
            } else {
                statuses.push(RuntimeStatus::InvalidSpec {
                    runtime,
                    spec: spec.to_string(),
                    source,
                    reason: e.to_string(),
                });
            }
            continue;
        }

        let clean_spec = clean_lookup_spec(runtime, spec);
        if runtime == detect::RuntimeKind::Node {
            let platform = platform_cache.get_or_insert_with(|| platform::Platform::current().ok());
            if let Some(reason) = platform
                .as_ref()
                .and_then(platform::Platform::node_unavailable_reason)
            {
                tracing::warn!("not using a managed Node.js runtime: {reason}");
                if matches!(on_fail, Some(detect::RuntimeOnFail::Download)) {
                    statuses.push(RuntimeStatus::Failed {
                        runtime,
                        spec: clean_spec,
                        source,
                        reason: reason.to_string(),
                        is_security_error: false,
                    });
                } else {
                    statuses.push(RuntimeStatus::UnsupportedPlatform {
                        runtime,
                        spec: clean_spec,
                        source,
                        reason: reason.to_string(),
                    });
                }
                continue;
            }
        }

        let locked_pin = matching_locked_pin(runtime, spec, options);
        let lookup_spec = locked_pin
            .as_ref()
            .map_or(spec.as_str(), |(ver, _)| ver.as_str());

        if let Ok(installed) = list_installed(runtime)
            && let Some(version) = find_matching_installed(runtime, lookup_spec, &installed)
            && let Ok(bin_dir) = bin_dir(runtime, &version)
            && bin_dir.exists()
        {
            if let Err(reason) = verify_installed_runtime_against_lock(
                runtime,
                &version,
                locked_pin.as_ref().map(|(_, pin)| *pin),
            ) {
                statuses.push(RuntimeStatus::Failed {
                    runtime,
                    spec: clean_spec,
                    source,
                    reason,
                    is_security_error: true,
                });
                continue;
            }
            statuses.push(RuntimeStatus::Ready {
                runtime,
                version,
                source,
                bin_dir,
            });
            continue;
        }

        // `onFail: "warn" | "error"` never auto-downloads; PATH validation
        // enforces the requirement downstream.
        if matches!(
            on_fail,
            Some(detect::RuntimeOnFail::Warn | detect::RuntimeOnFail::Error)
        ) {
            continue;
        }

        if no_auto_install {
            if matches!(on_fail, Some(detect::RuntimeOnFail::Download)) {
                let reason = if !options.allow_auto_download {
                    "runtime-auto-download is disabled in config.toml".to_string()
                } else {
                    "LPM_NO_AUTO_INSTALL is set".to_string()
                };
                statuses.push(RuntimeStatus::Failed {
                    runtime,
                    spec: clean_spec,
                    source,
                    reason,
                    is_security_error: false,
                });
            } else {
                statuses.push(RuntimeStatus::NotInstalled {
                    runtime,
                    spec: clean_spec,
                    source,
                });
            }
            continue;
        }

        // Needs async network installation.
        return None;
    }

    Some(statuses)
}

pub fn ensure_detected_runtimes(
    detected: Vec<detect::DetectedRuntimeVersion>,
) -> lpm_common::BoxFuture<'static, Vec<RuntimeStatus>> {
    Box::pin(async move {
        ensure_detected_runtimes_with_options(detected, &RuntimeEnsureOptions::default()).await
    })
}

pub fn ensure_detected_runtimes_with_options<'fut>(
    detected: Vec<detect::DetectedRuntimeVersion>,
    options: &'fut RuntimeEnsureOptions,
) -> lpm_common::BoxFuture<'fut, Vec<RuntimeStatus>> {
    Box::pin(async move {
        if detected.is_empty() {
            return Vec::new();
        }

        let mut install_context = RuntimeInstallContext::default();
        let mut statuses = Vec::with_capacity(detected.len());
        for runtime in detected {
            if !runtime.is_runtime_selector() {
                continue;
            }
            if let Some(status) = ensure_one_runtime(runtime, &mut install_context, options).await {
                statuses.push(status);
            }
        }
        statuses
    })
}

#[derive(Default)]
struct RuntimeInstallContext {
    http_client: Option<reqwest::Client>,
    http_client_failed: bool,
    platform: Option<platform::Platform>,
    platform_failed: bool,
}

impl RuntimeInstallContext {
    fn http_client(&mut self) -> Option<&reqwest::Client> {
        if self.http_client_failed {
            return None;
        }
        if self.http_client.is_none() {
            match lpm_http::artifact_download_client_builder().build() {
                Ok(client) => self.http_client = Some(client),
                Err(e) => {
                    tracing::warn!("failed to create HTTP client for runtime install: {e}");
                    self.http_client_failed = true;
                    return None;
                }
            }
        }
        self.http_client.as_ref()
    }

    fn platform(&mut self) -> Option<&platform::Platform> {
        if self.platform_failed {
            return None;
        }
        if self.platform.is_none() {
            match platform::Platform::current() {
                Ok(platform) => self.platform = Some(platform),
                Err(e) => {
                    tracing::warn!("unsupported platform for runtime install: {e}");
                    self.platform_failed = true;
                    return None;
                }
            }
        }
        self.platform.as_ref()
    }
}

async fn ensure_one_runtime(
    detected: detect::DetectedRuntimeVersion,
    install_context: &mut RuntimeInstallContext,
    options: &RuntimeEnsureOptions,
) -> Option<RuntimeStatus> {
    let runtime = detected.runtime;
    let source = detected.source_label();
    let spec = &detected.spec;
    let on_fail = detected.on_fail;
    let fail_closed = matches!(on_fail, Some(detect::RuntimeOnFail::Download));

    let not_installed_or_failed = |spec: String, reason: String| {
        if fail_closed {
            RuntimeStatus::Failed {
                runtime,
                spec,
                source: source.clone(),
                reason,
                is_security_error: false,
            }
        } else {
            RuntimeStatus::NotInstalled {
                runtime,
                spec,
                source: source.clone(),
            }
        }
    };

    if let Err(e) = validate_version_spec(runtime, spec) {
        tracing::warn!("invalid version spec from {source}: {e}");
        return Some(if fail_closed {
            RuntimeStatus::Failed {
                runtime,
                spec: spec.to_string(),
                source,
                reason: e.to_string(),
                is_security_error: false,
            }
        } else {
            RuntimeStatus::InvalidSpec {
                runtime,
                spec: spec.to_string(),
                source,
                reason: e.to_string(),
            }
        });
    }

    let clean_spec = clean_lookup_spec(runtime, spec);

    if runtime == detect::RuntimeKind::Node
        && let Some(reason) = install_context
            .platform()
            .and_then(platform::Platform::node_unavailable_reason)
    {
        tracing::warn!("not using a managed Node.js runtime: {reason}");
        return Some(if fail_closed {
            RuntimeStatus::Failed {
                runtime,
                spec: clean_spec,
                source,
                reason: reason.to_string(),
                is_security_error: false,
            }
        } else {
            RuntimeStatus::UnsupportedPlatform {
                runtime,
                spec: clean_spec,
                source,
                reason: reason.to_string(),
            }
        });
    }

    let locked_pin = matching_locked_pin(runtime, spec, options);
    let effective_spec = locked_pin
        .as_ref()
        .map_or(spec.as_str(), |(ver, _)| ver.as_str());

    if let Ok(installed) = list_installed(runtime)
        && let Some(version) = find_matching_installed(runtime, effective_spec, &installed)
        && let Ok(bin_dir) = bin_dir(runtime, &version)
        && bin_dir.exists()
    {
        if let Err(reason) = verify_installed_runtime_against_lock(
            runtime,
            &version,
            locked_pin.as_ref().map(|(_, pin)| *pin),
        ) {
            return Some(RuntimeStatus::Failed {
                runtime,
                spec: clean_spec,
                source,
                reason,
                is_security_error: true,
            });
        }
        return Some(RuntimeStatus::Ready {
            runtime,
            version,
            source,
            bin_dir,
        });
    }

    if matches!(
        on_fail,
        Some(detect::RuntimeOnFail::Warn | detect::RuntimeOnFail::Error)
    ) {
        return None;
    }

    let env_no_auto_install =
        std::env::var("LPM_NO_AUTO_INSTALL").is_ok_and(|v| v == "true" || v == "1");

    if !options.allow_auto_download || env_no_auto_install {
        let reason = if !options.allow_auto_download {
            "runtime-auto-download is disabled in config.toml".to_string()
        } else {
            "LPM_NO_AUTO_INSTALL is set".to_string()
        };
        return Some(not_installed_or_failed(clean_spec, reason));
    }

    let Some(http_client) = install_context.http_client().cloned() else {
        return Some(not_installed_or_failed(
            clean_spec,
            "failed to initialize HTTP client for runtime download".to_string(),
        ));
    };
    let Some(platform) = install_context.platform().cloned() else {
        return Some(not_installed_or_failed(
            clean_spec,
            "unsupported platform for managed runtime download".to_string(),
        ));
    };

    let download_spec = locked_pin
        .as_ref()
        .map(|(ver, _)| ver.clone())
        .unwrap_or(clean_spec);
    let pin_ref = locked_pin.as_ref().map(|(_, pin)| *pin);
    let locked_candidate = options.locked_runtimes.get(&runtime);

    Some(match runtime {
        detect::RuntimeKind::Node => {
            ensure_node_installed(
                &http_client,
                &platform,
                download_spec,
                source,
                fail_closed,
                pin_ref,
                locked_candidate,
            )
            .await
        }
        detect::RuntimeKind::Bun => {
            ensure_bun_installed(
                &http_client,
                &platform,
                download_spec,
                source,
                fail_closed,
                pin_ref,
            )
            .await
        }
    })
}

async fn ensure_node_installed(
    http_client: &reqwest::Client,
    platform: &platform::Platform,
    clean_spec: String,
    source: String,
    fail_closed: bool,
    locked_pin: Option<&LockedRuntimePin>,
    locked_candidate: Option<&LockedRuntimePin>,
) -> RuntimeStatus {
    let runtime = detect::RuntimeKind::Node;
    let err_status = |reason: String| {
        if fail_closed {
            RuntimeStatus::Failed {
                runtime,
                spec: clean_spec.clone(),
                source: source.clone(),
                reason,
                is_security_error: false,
            }
        } else {
            RuntimeStatus::NotInstalled {
                runtime,
                spec: clean_spec.clone(),
                source: source.clone(),
            }
        }
    };
    let releases = match node::fetch_index(http_client).await {
        Ok(releases) => releases,
        Err(e) => {
            tracing::warn!("failed to fetch node.js release index: {e}");
            return err_status(format!("failed to fetch Node.js release index: {e}"));
        }
    };

    // On a cold index cache, channel specs like `lts/*` could not evaluate
    // `locked_candidate` before fetching the release index. Re-check against
    // the freshly fetched index so the locked version and checksums still win.
    let (release, effective_pin) = if let Some(pin) = locked_pin {
        let Some(release) = node::resolve_version(&releases, &clean_spec) else {
            tracing::warn!("no node.js release found matching spec '{clean_spec}'");
            let reason = format!("no Node.js release found matching '{clean_spec}'");
            return if fail_closed {
                err_status(reason)
            } else {
                RuntimeStatus::InvalidSpec {
                    runtime,
                    spec: clean_spec,
                    source,
                    reason,
                }
            };
        };
        (release, Some(pin))
    } else if let Some((release, pin)) =
        match_locked_node_release_against_index(&releases, &clean_spec, locked_candidate)
    {
        (release.clone(), Some(pin))
    } else {
        let Some(release) = node::resolve_version(&releases, &clean_spec) else {
            tracing::warn!("no node.js release found matching spec '{clean_spec}'");
            let reason = format!("no Node.js release found matching '{clean_spec}'");
            return if fail_closed {
                err_status(reason)
            } else {
                RuntimeStatus::InvalidSpec {
                    runtime,
                    spec: clean_spec,
                    source,
                    reason,
                }
            };
        };
        (release, None)
    };

    let archive_name = download::node_archive_filename(&release, platform);
    let expected_sha256 = match effective_pin {
        Some(pin) => match download::expected_locked_sha256_for_archive(
            &pin.checksums,
            &archive_name,
            runtime,
            release.version_bare(),
        ) {
            Ok(expected) => expected,
            Err(e) => {
                return RuntimeStatus::Failed {
                    runtime,
                    spec: clean_spec,
                    source,
                    reason: e.to_string(),
                    is_security_error: true,
                };
            }
        },
        None => None,
    };

    match download::install_node_with_expected_sha256(
        http_client,
        &release,
        platform,
        expected_sha256,
    )
    .await
    {
        Ok(report) => match node::node_bin_dir(&report.version) {
            Ok(bin_dir) if bin_dir.exists() => RuntimeStatus::Installed {
                runtime,
                version: report.version,
                source,
                bin_dir,
            },
            _ => err_status(format!(
                "installed Node.js {} binary directory is missing",
                report.version
            )),
        },
        Err(e) => {
            tracing::warn!(
                "failed to auto-install node {}: {e}",
                release.version_bare()
            );
            let reason = format!("failed to install Node.js {}: {e}", release.version_bare());
            if download::is_locked_checksum_or_sidecar_error(&e) {
                RuntimeStatus::Failed {
                    runtime,
                    spec: clean_spec,
                    source,
                    reason,
                    is_security_error: true,
                }
            } else {
                err_status(reason)
            }
        }
    }
}

async fn ensure_bun_installed(
    http_client: &reqwest::Client,
    platform: &platform::Platform,
    clean_spec: String,
    source: String,
    fail_closed: bool,
    locked_pin: Option<&LockedRuntimePin>,
) -> RuntimeStatus {
    let runtime = detect::RuntimeKind::Bun;
    let err_status = |reason: String| {
        if fail_closed {
            RuntimeStatus::Failed {
                runtime,
                spec: clean_spec.clone(),
                source: source.clone(),
                reason,
                is_security_error: false,
            }
        } else {
            RuntimeStatus::NotInstalled {
                runtime,
                spec: clean_spec.clone(),
                source: source.clone(),
            }
        }
    };
    let release = match bun::cached_or_exact_release_for_spec(&clean_spec, platform) {
        Ok(Some(direct)) => direct,
        Ok(None) => {
            let releases = match bun::fetch_releases(http_client).await {
                Ok(releases) => releases,
                Err(e) => {
                    tracing::warn!("failed to fetch bun release index: {e}");
                    return err_status(format!("failed to fetch Bun release index: {e}"));
                }
            };

            match bun::resolve_version(&releases, &clean_spec) {
                Ok(Some(release)) => release,
                Ok(None) => {
                    tracing::warn!("no Bun release found matching spec '{clean_spec}'");
                    let reason = format!("no Bun release found matching '{clean_spec}'");
                    return if fail_closed {
                        err_status(reason)
                    } else {
                        RuntimeStatus::InvalidSpec {
                            runtime,
                            spec: clean_spec,
                            source,
                            reason,
                        }
                    };
                }
                Err(e) => {
                    tracing::warn!("invalid Bun runtime spec '{clean_spec}': {e}");
                    let reason = format!("invalid Bun runtime spec '{clean_spec}': {e}");
                    return if fail_closed {
                        err_status(reason)
                    } else {
                        RuntimeStatus::InvalidSpec {
                            runtime,
                            spec: clean_spec,
                            source,
                            reason,
                        }
                    };
                }
            }
        }
        Err(e) => {
            tracing::warn!("invalid Bun runtime spec '{clean_spec}': {e}");
            let reason = format!("invalid Bun runtime spec '{clean_spec}': {e}");
            return if fail_closed {
                err_status(reason)
            } else {
                RuntimeStatus::InvalidSpec {
                    runtime,
                    spec: clean_spec,
                    source,
                    reason,
                }
            };
        }
    };

    let asset = match release.asset_for_platform(platform) {
        Some(asset) => asset,
        None => {
            tracing::warn!(
                "no Bun asset found for platform {} in {}",
                platform,
                release.tag_name
            );
            return err_status(format!(
                "no Bun asset found for platform {platform} in {}",
                release.tag_name
            ));
        }
    };

    let expected_sha256 = match locked_pin {
        Some(pin) => match download::expected_locked_sha256_for_archive(
            &pin.checksums,
            &asset.name,
            runtime,
            release.version_bare(),
        ) {
            Ok(expected) => expected,
            Err(e) => {
                return RuntimeStatus::Failed {
                    runtime,
                    spec: clean_spec,
                    source,
                    reason: e.to_string(),
                    is_security_error: true,
                };
            }
        },
        None => None,
    };

    match download::install_bun_with_expected_sha256(http_client, &release, &asset, expected_sha256)
        .await
    {
        Ok(report) => match bun::bun_bin_dir(&report.version) {
            Ok(bin_dir) if bin_dir.exists() => RuntimeStatus::Installed {
                runtime,
                version: report.version,
                source,
                bin_dir,
            },
            _ => err_status(format!(
                "installed Bun {} binary directory is missing",
                report.version
            )),
        },
        Err(e) => {
            tracing::warn!("failed to auto-install bun {}: {e}", release.version_bare());
            let reason = format!("failed to install Bun {}: {e}", release.version_bare());
            if download::is_locked_checksum_or_sidecar_error(&e) {
                RuntimeStatus::Failed {
                    runtime,
                    spec: clean_spec,
                    source,
                    reason,
                    is_security_error: true,
                }
            } else {
                err_status(reason)
            }
        }
    }
}

fn validate_version_spec(
    runtime: detect::RuntimeKind,
    spec: &str,
) -> Result<(), lpm_common::LpmError> {
    match runtime {
        detect::RuntimeKind::Node => node::validate_version_spec(spec),
        detect::RuntimeKind::Bun => bun::validate_version_spec(spec),
    }
}

fn list_installed(runtime: detect::RuntimeKind) -> Result<Vec<String>, lpm_common::LpmError> {
    match runtime {
        detect::RuntimeKind::Node => node::list_installed(),
        detect::RuntimeKind::Bun => bun::list_installed(),
    }
}

/// Select an installed runtime without a network request.
/// Node channel selectors can use cached release metadata, including stale metadata.
pub fn find_matching_installed(
    runtime: detect::RuntimeKind,
    spec: &str,
    installed: &[String],
) -> Option<String> {
    match runtime {
        detect::RuntimeKind::Node => node::find_matching_installed(spec, installed)
            .or_else(|| node::find_matching_cached_channel(spec, installed)),
        detect::RuntimeKind::Bun => bun::find_matching_installed(spec, installed),
    }
}

fn bin_dir(
    runtime: detect::RuntimeKind,
    version: &str,
) -> Result<std::path::PathBuf, lpm_common::LpmError> {
    match runtime {
        detect::RuntimeKind::Node => node::node_bin_dir(version),
        detect::RuntimeKind::Bun => bun::bun_bin_dir(version),
    }
}

fn clean_lookup_spec(runtime: detect::RuntimeKind, spec: &str) -> String {
    match runtime {
        detect::RuntimeKind::Node => spec.trim().to_owned(),
        detect::RuntimeKind::Bun => bun::normalize_spec(spec).to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn package_json_engine_constraint_is_ignored_by_runtime_ensurer() {
        let detected = detect::DetectedRuntimeVersion {
            runtime: detect::RuntimeKind::Node,
            spec: ">=18".to_string(),
            source: detect::VersionSource::PackageJsonEngines,
            on_fail: None,
        };

        let statuses = ensure_detected_runtimes(vec![detected]).await;

        assert!(statuses.is_empty());
    }

    #[test]
    fn matching_locked_pin_selects_only_satisfying_locked_version() {
        let mut locked = std::collections::BTreeMap::new();
        locked.insert(
            detect::RuntimeKind::Node,
            LockedRuntimePin {
                version: "22.14.0".to_string(),
                checksums: std::collections::BTreeMap::from([(
                    "node-v22.14.0-darwin-arm64.tar.gz".to_string(),
                    format!("sha256-{}", "a".repeat(64)),
                )]),
            },
        );
        let options = RuntimeEnsureOptions {
            allow_auto_download: true,
            locked_runtimes: locked,
        };

        let hit = matching_locked_pin(detect::RuntimeKind::Node, "^22.0.0", &options);
        assert_eq!(hit.map(|(v, _)| v), Some("22.14.0".to_string()));

        let miss = matching_locked_pin(detect::RuntimeKind::Node, "^20.0.0", &options);
        assert!(miss.is_none());
    }

    #[test]
    fn expected_locked_sha256_for_archive_fails_closed_on_missing_or_malformed_entry() {
        let valid_hex = "a".repeat(64);
        let checksums = std::collections::BTreeMap::from([
            (
                "node-v22.14.0-darwin-arm64.tar.gz".to_string(),
                format!("sha256-{valid_hex}"),
            ),
            (
                "node-v22.14.0-linux-x64.tar.gz".to_string(),
                "sha256-short".to_string(),
            ),
        ]);

        let expected_entry = format!("sha256-{valid_hex}");
        assert_eq!(
            download::expected_locked_sha256_for_archive(
                &checksums,
                "node-v22.14.0-darwin-arm64.tar.gz",
                detect::RuntimeKind::Node,
                "22.14.0",
            )
            .unwrap(),
            Some(expected_entry.as_str())
        );
        assert!(
            download::expected_locked_sha256_for_archive(
                &checksums,
                "node-v22.14.0-linux-x64.tar.gz",
                detect::RuntimeKind::Node,
                "22.14.0",
            )
            .is_err()
        );
        assert!(
            download::expected_locked_sha256_for_archive(
                &checksums,
                "node-v22.14.0-win-x64.zip",
                detect::RuntimeKind::Node,
                "22.14.0",
            )
            .is_err()
        );
        assert_eq!(
            download::expected_locked_sha256_for_archive(
                &std::collections::BTreeMap::new(),
                "node-v22.14.0-darwin-arm64.tar.gz",
                detect::RuntimeKind::Node,
                "22.14.0",
            )
            .unwrap(),
            None
        );
    }

    #[test]
    fn match_locked_node_release_against_index_matches_lts_codename_on_cold_cache() {
        let releases: Vec<node::NodeRelease> = serde_json::from_value(serde_json::json!([
            { "version": "v22.15.0", "lts": "Jod", "date": "2025-04-01" },
            { "version": "v22.14.0", "lts": "Jod", "date": "2025-02-01" },
            { "version": "v20.18.0", "lts": "Iron", "date": "2024-10-01" }
        ]))
        .unwrap();
        let pin = LockedRuntimePin {
            version: "22.14.0".to_string(),
            checksums: std::collections::BTreeMap::from([(
                "node-v22.14.0-darwin-arm64.tar.gz".to_string(),
                format!("sha256-{}", "a".repeat(64)),
            )]),
        };
        let matched = match_locked_node_release_against_index(&releases, "lts/*", Some(&pin));
        assert_eq!(matched.map(|(r, _)| r.version_bare()), Some("22.14.0"));

        let iron_miss = match_locked_node_release_against_index(&releases, "lts/iron", Some(&pin));
        assert!(iron_miss.is_none());
    }
}
