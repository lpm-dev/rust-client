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
pub mod node;
mod node_identity;
pub mod platform;
pub mod task_identity;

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
    /// Auto-download was required (`onFail: "download"`) but failed or is disallowed.
    Failed {
        runtime: detect::RuntimeKind,
        spec: String,
        source: String,
        reason: String,
    },
}

/// Policy and lockfile-checksum options for runtime resolution/download.
#[derive(Debug, Clone)]
pub struct RuntimeEnsureOptions {
    pub allow_auto_download: bool,
    pub offline: bool,
    /// Optional lockfile-pinned runtime checksums keyed by `(runtime, version)` ->
    /// `archive_filename -> sha256`.
    pub locked_checksums: std::collections::HashMap<
        (detect::RuntimeKind, String),
        std::collections::BTreeMap<String, String>,
    >,
}

impl Default for RuntimeEnsureOptions {
    fn default() -> Self {
        Self {
            allow_auto_download: true,
            offline: false,
            locked_checksums: std::collections::HashMap::new(),
        }
    }
}

/// Detect required managed runtime versions and auto-install if needed.
///
/// This should be called from the CLI layer (which is async) before running scripts.
/// Each `Ready` or `Installed` result carries a bin dir for PATH injection.
///
/// Auto-install is enabled by default. Set `LPM_NO_AUTO_INSTALL=true` to disable.
pub async fn ensure_runtime(
    project_dir: &std::path::Path,
) -> detect::DetectionResult<Vec<RuntimeStatus>> {
    let detected = detect::detect_runtime_versions(project_dir)?;
    Ok(ensure_detected_runtimes(detected).await)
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
        || options.offline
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
                });
            } else {
                statuses.push(RuntimeStatus::NotInstalled {
                    runtime,
                    spec: spec.to_string(),
                    source,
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
        }

        if let Ok(installed) = list_installed(runtime)
            && let Some(version) = find_matching_installed(runtime, spec, &installed)
            && let Ok(bin_dir) = bin_dir(runtime, &version)
            && bin_dir.exists()
        {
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
                let reason = if options.offline {
                    "offline mode prevents downloading managed runtimes".to_string()
                } else if !options.allow_auto_download {
                    "runtime-auto-download is disabled in ~/.lpm/config.toml".to_string()
                } else {
                    "LPM_NO_AUTO_INSTALL is set".to_string()
                };
                statuses.push(RuntimeStatus::Failed {
                    runtime,
                    spec: clean_spec,
                    source,
                    reason,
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

pub async fn ensure_detected_runtimes(
    detected: Vec<detect::DetectedRuntimeVersion>,
) -> Vec<RuntimeStatus> {
    ensure_detected_runtimes_with_options(detected, &RuntimeEnsureOptions::default()).await
}

pub async fn ensure_detected_runtimes_with_options(
    detected: Vec<detect::DetectedRuntimeVersion>,
    options: &RuntimeEnsureOptions,
) -> Vec<RuntimeStatus> {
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
        return Some(not_installed_or_failed(spec.to_string(), e.to_string()));
    }

    let clean_spec = clean_lookup_spec(runtime, spec);

    if runtime == detect::RuntimeKind::Node
        && let Some(reason) = install_context
            .platform()
            .and_then(platform::Platform::node_unavailable_reason)
    {
        tracing::warn!("not using a managed Node.js runtime: {reason}");
        return Some(not_installed_or_failed(clean_spec, reason.to_string()));
    }

    if let Ok(installed) = list_installed(runtime)
        && let Some(version) = find_matching_installed(runtime, spec, &installed)
        && let Ok(bin_dir) = bin_dir(runtime, &version)
        && bin_dir.exists()
    {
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

    if !options.allow_auto_download || options.offline || env_no_auto_install {
        let reason = if options.offline {
            "offline mode prevents downloading managed runtimes".to_string()
        } else if !options.allow_auto_download {
            "runtime-auto-download is disabled in ~/.lpm/config.toml".to_string()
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

    Some(match runtime {
        detect::RuntimeKind::Node => {
            ensure_node_installed(
                &http_client,
                &platform,
                clean_spec,
                source,
                fail_closed,
                options,
            )
            .await
        }
        detect::RuntimeKind::Bun => {
            ensure_bun_installed(
                &http_client,
                &platform,
                clean_spec,
                source,
                fail_closed,
                options,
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
    options: &RuntimeEnsureOptions,
) -> RuntimeStatus {
    let runtime = detect::RuntimeKind::Node;
    let err_status = |reason: String| {
        if fail_closed {
            RuntimeStatus::Failed {
                runtime,
                spec: clean_spec.clone(),
                source: source.clone(),
                reason,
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

    let release = match node::resolve_version(&releases, &clean_spec) {
        Some(release) => release,
        None => {
            tracing::warn!("no node.js release found matching spec '{clean_spec}'");
            return err_status(format!("no Node.js release found matching '{clean_spec}'"));
        }
    };

    let archive_name = download::node_archive_filename(&release, platform);
    let expected_sha256 = options
        .locked_checksums
        .get(&(runtime, release.version_bare().to_string()))
        .and_then(|map| map.get(&archive_name))
        .map(String::as_str);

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
            err_status(format!(
                "failed to install Node.js {}: {e}",
                release.version_bare()
            ))
        }
    }
}

async fn ensure_bun_installed(
    http_client: &reqwest::Client,
    platform: &platform::Platform,
    clean_spec: String,
    source: String,
    fail_closed: bool,
    options: &RuntimeEnsureOptions,
) -> RuntimeStatus {
    let runtime = detect::RuntimeKind::Bun;
    let err_status = |reason: String| {
        if fail_closed {
            RuntimeStatus::Failed {
                runtime,
                spec: clean_spec.clone(),
                source: source.clone(),
                reason,
            }
        } else {
            RuntimeStatus::NotInstalled {
                runtime,
                spec: clean_spec.clone(),
                source: source.clone(),
            }
        }
    };
    let releases = match bun::fetch_releases(http_client).await {
        Ok(releases) => releases,
        Err(e) => {
            tracing::warn!("failed to fetch bun release index: {e}");
            return err_status(format!("failed to fetch Bun release index: {e}"));
        }
    };

    let release = match bun::resolve_version(&releases, &clean_spec) {
        Ok(Some(release)) => release,
        Ok(None) => {
            tracing::warn!("no Bun release found matching spec '{clean_spec}'");
            return err_status(format!("no Bun release found matching '{clean_spec}'"));
        }
        Err(e) => {
            tracing::warn!("invalid Bun runtime spec '{clean_spec}': {e}");
            return err_status(format!("invalid Bun runtime spec '{clean_spec}': {e}"));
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

    let expected_sha256 = options
        .locked_checksums
        .get(&(runtime, release.version_bare().to_string()))
        .and_then(|map| map.get(&asset.name))
        .map(String::as_str);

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
            err_status(format!(
                "failed to install Bun {}: {e}",
                release.version_bare()
            ))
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
}
