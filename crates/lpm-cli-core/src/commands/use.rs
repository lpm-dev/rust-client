use super::use_ui;
use crate::install_ui;
use lpm_common::{LpmError, UsageKind, format_bytes};
use lpm_runtime::detect::RuntimeKind;
use lpm_runtime::download::RuntimeInstallReport;
use std::str::FromStr;

#[derive(Debug, PartialEq, Eq)]
enum UseRequest {
    InstallAndPin(String),
    Pin(String),
    Remove(String),
    List(Option<String>),
}

#[derive(Debug, Clone)]
struct InstalledRuntime {
    runtime: RuntimeKind,
    version: String,
    status: InstallStatus,
}

#[derive(Debug, Clone, Copy)]
enum InstallStatus {
    Installed,
    AlreadyInstalled,
}

impl InstallStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Installed => "installed",
            Self::AlreadyInstalled => "already_installed",
        }
    }
}

struct PinOutcome {
    version: String,
    installed: bool,
    warning: Option<String>,
}

pub async fn run_cli(
    args: &[String],
    list: bool,
    pin: bool,
    remove: bool,
    project_dir: &std::path::Path,
    json_output: bool,
) -> Result<(), LpmError> {
    match parse_cli_request(args, list, pin, remove)? {
        UseRequest::InstallAndPin(spec) => {
            let installed = install_runtime(spec.as_str(), json_output).await?;
            let exact_spec = format!("{}@{}", installed.runtime.as_str(), installed.version);
            let pin = match pin_runtime(exact_spec.as_str(), project_dir, Some(&installed.version))
            {
                Ok(pin) => pin,
                Err(error) if json_output => {
                    println!(
                        "{}",
                        serde_json::json!({
                            "success": false,
                            "status": "installed_not_pinned",
                            "runtime": installed.runtime.as_str(),
                            "version": installed.version,
                            "error_code": error.error_code(),
                            "error": error.to_string(),
                        })
                    );
                    return Err(LpmError::ExitCode(1));
                }
                Err(error) => return Err(error),
            };

            if json_output {
                print_install_and_pin_json(&installed, &pin);
            } else {
                print_pin_human(installed.runtime, &pin.version, pin.warning.as_deref());
            }
            Ok(())
        }
        UseRequest::Pin(spec) => pin_project_runtime(&spec, project_dir, json_output),
        UseRequest::Remove(spec) => remove_runtimes(&spec, project_dir, json_output),
        UseRequest::List(spec) => list_runtimes(spec.as_deref(), json_output),
    }
}

fn parse_cli_request(
    args: &[String],
    list: bool,
    pin: bool,
    remove: bool,
) -> Result<UseRequest, LpmError> {
    if list {
        return match args {
            [] => Ok(UseRequest::List(None)),
            [runtime] => Ok(UseRequest::List(Some(runtime.clone()))),
            _ => Err(LpmError::Usage {
                kind: UsageKind::TooManyValues,
                message: "too many arguments. Usage: lpm use --list [node|bun]".into(),
            }),
        };
    }

    debug_assert!(
        !(pin || remove) || !args.is_empty(),
        "the parser requires a spec after `--pin` and `--remove`"
    );
    if pin {
        return match args {
            [spec] => Ok(UseRequest::Pin(spec.clone())),
            _ => Err(LpmError::Usage {
                kind: UsageKind::TooManyValues,
                message: "too many arguments. Usage: lpm use --pin node@22.5.0 or bun@1.3.14"
                    .into(),
            }),
        };
    }

    if remove {
        return match args {
            [spec] => Ok(UseRequest::Remove(spec.clone())),
            _ => Err(LpmError::Usage {
                kind: UsageKind::TooManyValues,
                message: "too many arguments. Usage: lpm use --remove node@20 or bun@1.3".into(),
            }),
        };
    }

    match args {
        [] => Ok(UseRequest::List(None)),
        [action] if matches!(action.as_str(), "list" | "ls") => Ok(UseRequest::List(None)),
        [action, runtime] if matches!(action.as_str(), "list" | "ls") => {
            Ok(UseRequest::List(Some(runtime.clone())))
        }
        [action] if matches!(action.as_str(), "pin") => Err(LpmError::Usage {
            kind: UsageKind::MissingRequiredArgument,
            message: "missing version. Usage: lpm use pin node@22.5.0".into(),
        }),
        [action, spec] if action == "pin" => Ok(UseRequest::Pin(spec.clone())),
        [action] if matches!(action.as_str(), "remove" | "rm" | "uninstall") => {
            Err(LpmError::Usage {
                kind: UsageKind::MissingRequiredArgument,
                message: "missing version. Usage: lpm use remove node@20".into(),
            })
        }
        [action, spec] if matches!(action.as_str(), "remove" | "rm" | "uninstall") => {
            Ok(UseRequest::Remove(spec.clone()))
        }
        [action] if matches!(action.as_str(), "install" | "i") => Err(LpmError::Usage {
            kind: UsageKind::MissingRequiredArgument,
            message: "missing version spec. Usage: lpm use install node@22".into(),
        }),
        [action, spec] if matches!(action.as_str(), "install" | "i") => {
            Ok(UseRequest::InstallAndPin(spec.clone()))
        }
        [spec] => Ok(UseRequest::InstallAndPin(spec.clone())),
        _ => Err(LpmError::Usage {
            kind: UsageKind::TooManyValues,
            message: "too many arguments. Usage: lpm use [install|pin|remove|list] [node@version|bun@version]".into(),
        }),
    }
}

/// `lpm use remove <spec>`: uninstall every managed runtime matching it.
fn remove_runtimes(
    spec: &str,
    project_dir: &std::path::Path,
    json_output: bool,
) -> Result<(), LpmError> {
    let (runtime, version_spec) = parse_runtime_spec(spec)?;

    validate_runtime_spec(runtime, &version_spec)?;
    if lpm_runtime::node::is_channel_spec(&version_spec) {
        return Err(LpmError::Usage {
            kind: UsageKind::ValueValidation,
            message: "remove requires an explicit version, prefix, or semver range; `lts` and `latest` are not supported; named LTS channels are also excluded"
                .into(),
        });
    }

    let installed = list_installed(runtime)?;
    let removed_versions = matching_installed_versions(runtime, &version_spec, &installed);
    if removed_versions.is_empty() {
        return Err(LpmError::NotFound(format!(
            "{}@{} is not currently installed. Run `lpm use --list {}` to see installed versions",
            runtime.as_str(),
            version_spec,
            runtime.as_str()
        )));
    }

    let pin_warning = read_pinned_runtime_version(project_dir, runtime)?.filter(|pinned| {
        (runtime == RuntimeKind::Node && lpm_runtime::node::is_channel_spec(pinned))
            || find_matching_installed(runtime, pinned, &removed_versions).is_some()
    });

    for version in &removed_versions {
        uninstall_runtime(runtime, version)?;
    }

    if json_output {
        let mut envelope = serde_json::json!({
            "success": true,
            "status": "removed",
            "runtime": runtime.as_str(),
            "versions": removed_versions,
        });
        if let Some(pinned) = pin_warning {
            envelope["warning"] = serde_json::Value::String(format!(
                "lpm.json still pins {}@{}; a later run may reinstall it",
                runtime.as_str(),
                pinned
            ));
        }
        println!("{}", serde_json::to_string_pretty(&envelope).unwrap());
    } else {
        if removed_versions.len() == 1 {
            use_ui::done_line(crate::install_ui::terminal_line!(
                "Removed {} {}",
                runtime.display_name(),
                install_ui::bold(&removed_versions[0])
            ));
        } else {
            use_ui::done_line(crate::install_ui::terminal_line!(
                "Removed {} {} versions",
                install_ui::bold(&removed_versions.len().to_string()),
                runtime.display_name()
            ));
            for version in &removed_versions {
                use_ui::list_item(version);
            }
        }
        if let Some(pinned) = pin_warning {
            use_ui::warn(&format!(
                "lpm.json still pins {}@{}; a later run may reinstall it",
                runtime.as_str(),
                pinned
            ));
        }
    }
    Ok(())
}

/// `lpm use list [node|bun]`.
fn list_runtimes(spec: Option<&str>, json_output: bool) -> Result<(), LpmError> {
    let runtime = parse_runtime_filter(spec.unwrap_or("node"))?;
    let versions = list_installed(runtime)?;

    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(
                &serde_json::json!({"success": true, "runtime": runtime.as_str(), "versions": versions})
            )
            .unwrap()
        );
    } else if versions.is_empty() {
        use_ui::phase(&format!("No {} versions installed", runtime.display_name()));
        use_ui::hint_line(&format!(
            "Run lpm use {}@{} to install one",
            runtime.as_str(),
            default_install_hint(runtime)
        ));
    } else {
        use_ui::phase(&format!(
            "Installed {} versions ({})",
            runtime.display_name(),
            versions.len()
        ));
        for v in &versions {
            use_ui::list_item(v);
        }
    }
    Ok(())
}

/// `lpm use pin <spec>`: write the project pin without downloading.
fn pin_project_runtime(
    spec: &str,
    project_dir: &std::path::Path,
    json_output: bool,
) -> Result<(), LpmError> {
    let (runtime, _) = parse_runtime_spec(spec)?;
    let pin = pin_runtime(spec, project_dir, None)?;

    if json_output {
        let mut pinned = serde_json::Map::new();
        pinned.insert(
            runtime.as_str().to_string(),
            serde_json::Value::String(pin.version.clone()),
        );
        let mut envelope = serde_json::json!({
            "success": true,
            "pinned": pinned,
            "installed": pin.installed,
        });
        if let Some(warning) = pin.warning {
            envelope["warning"] = serde_json::Value::String(warning);
        }
        println!("{envelope}");
    } else {
        print_pin_human(runtime, &pin.version, pin.warning.as_deref());
    }
    Ok(())
}

async fn install_runtime(spec: &str, json_output: bool) -> Result<InstalledRuntime, LpmError> {
    let install_start = std::time::Instant::now();
    let (runtime, version_spec) = parse_runtime_spec(spec)?;
    validate_runtime_spec(runtime, &version_spec)?;

    if let Some(version) = exact_installed_version(runtime, &version_spec) {
        if !json_output {
            print_already_installed(runtime, &version);
        }
        return Ok(InstalledRuntime {
            runtime,
            version,
            status: InstallStatus::AlreadyInstalled,
        });
    }

    let http_client = lpm_http::artifact_download_client_builder()
        .build()
        .map_err(|e| LpmError::Network(format!("failed to create HTTP client: {e}")))?;

    let platform = lpm_runtime::platform::Platform::current()?;

    let installed = match runtime {
        RuntimeKind::Node => {
            let releases = lpm_runtime::node::fetch_index(&http_client).await?;
            let release =
                lpm_runtime::node::resolve_version(&releases, &version_spec).ok_or_else(|| {
                    LpmError::NotFound(format!(
                        "no node.js release found matching '{version_spec}'"
                    ))
                })?;
            let version = release.version_bare().to_string();
            if !json_output {
                use_ui::phase_line(crate::install_ui::terminal_line!(
                    "Resolving node@{} {} {}{}",
                    install_ui::yellow(&version_spec),
                    install_ui::dim("→"),
                    install_ui::yellow(&version),
                    format_node_lts_suffix(&release),
                ));
            }

            if lpm_runtime::node::is_installed(&version) {
                if !json_output {
                    print_already_installed(runtime, &version);
                }
                return Ok(InstalledRuntime {
                    runtime,
                    version,
                    status: InstallStatus::AlreadyInstalled,
                });
            }

            let report = install_runtime_with_spinner(runtime, &version, json_output, || {
                lpm_runtime::download::install_node_with_report(&http_client, &release, &platform)
            })
            .await?;
            if !json_output {
                print_verified_checksum(&report);
            }
            report.version
        }
        RuntimeKind::Bun => {
            let release = if let Some(direct) =
                lpm_runtime::bun::cached_or_exact_release_for_spec(&version_spec, &platform)?
            {
                direct
            } else {
                let releases = lpm_runtime::bun::fetch_releases(&http_client).await?;
                lpm_runtime::bun::resolve_version(&releases, &version_spec)?.ok_or_else(|| {
                    LpmError::NotFound(format!("no Bun release found matching '{version_spec}'"))
                })?
            };
            let version = release.version_bare().to_string();
            if !json_output {
                use_ui::phase_line(crate::install_ui::terminal_line!(
                    "Resolving bun@{} {} {}",
                    install_ui::yellow(&version_spec),
                    install_ui::dim("→"),
                    install_ui::yellow(&version),
                ));
            }

            if lpm_runtime::bun::is_installed(&version) {
                if !json_output {
                    print_already_installed(runtime, &version);
                }
                return Ok(InstalledRuntime {
                    runtime,
                    version,
                    status: InstallStatus::AlreadyInstalled,
                });
            }

            let asset = release.asset_for_platform(&platform).ok_or_else(|| {
                LpmError::Runtime(format!(
                    "no Bun asset found for platform {} in {}",
                    platform, release.tag_name
                ))
            })?;
            let report = install_runtime_with_spinner(runtime, &version, json_output, || {
                lpm_runtime::download::install_bun_with_report(&http_client, &release, &asset)
            })
            .await
            .map_err(|err| match err {
                LpmError::Http { status: 404, .. } => {
                    LpmError::NotFound(format!("no Bun release found matching '{version_spec}'"))
                }
                other => other,
            })?;
            if !json_output {
                print_verified_checksum(&report);
            }
            report.version
        }
    };

    if !json_output {
        use_ui::done(&format!("Extracted {}", runtime.display_name()));
        use_ui::done(&format!("Linked {}", runtime.display_name()));
        let duration = install_ui::format_duration(install_start.elapsed());
        use_ui::done_line(crate::install_ui::terminal_line!(
            "Now using {} {} · {}",
            runtime.display_name(),
            install_ui::yellow(&installed),
            install_ui::green(&duration)
        ));
        let bin_dir = runtime_bin_dir(runtime, &installed)?;
        use_ui::hint_line(&format!("PATH {}", bin_dir.display()));
    }

    Ok(InstalledRuntime {
        runtime,
        version: installed,
        status: InstallStatus::Installed,
    })
}

async fn install_runtime_with_spinner<F, Fut>(
    runtime: RuntimeKind,
    version: &str,
    json_output: bool,
    install: F,
) -> Result<RuntimeInstallReport, LpmError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<RuntimeInstallReport, LpmError>>,
{
    if json_output {
        return install().await;
    }

    let spinner = install_ui::spin_line(crate::install_ui::terminal_line!(
        "Downloading {} {}",
        runtime.display_name(),
        install_ui::yellow(version)
    ));
    match install().await {
        Ok(report) => {
            spinner.done_line(crate::install_ui::terminal_line!(
                "Downloaded {} {} · {}",
                runtime.display_name(),
                install_ui::yellow(&report.version),
                format_download_report(&report),
            ));
            Ok(report)
        }
        Err(err) => {
            spinner.failed_line(crate::install_ui::terminal_line!(
                "Failed to install {} {}",
                runtime.display_name(),
                install_ui::yellow(version)
            ));
            Err(err)
        }
    }
}

fn format_download_report(report: &RuntimeInstallReport) -> install_ui::TerminalLine {
    let Some(downloaded) = report.downloaded_bytes else {
        return install_ui::TerminalLine::new("").dim("cached");
    };
    let bytes = format_bytes(downloaded);
    match report.total_bytes.filter(|total| *total > 0) {
        Some(total) => crate::install_ui::terminal_line!(
            "{} {} {}",
            install_ui::usage_bar(downloaded, total, 12),
            install_ui::dim(&bytes),
            install_ui::dim("100%")
        ),
        None => install_ui::TerminalLine::new("").dim(&bytes),
    }
}

fn print_verified_checksum(report: &RuntimeInstallReport) {
    if let Some(sha256) = &report.sha256 {
        use_ui::done_line(crate::install_ui::terminal_line!(
            "Verified SHA-256 {}",
            install_ui::dim(&format!("sha256:{sha256}"))
        ));
    }
}

fn format_node_lts_suffix(release: &lpm_runtime::node::NodeRelease) -> install_ui::TerminalLine {
    match release.lts.name() {
        Some(name) => {
            let label = format!("lts/{}", name.to_ascii_lowercase());
            crate::install_ui::terminal_line!(" ({})", install_ui::dim(&label))
        }
        None => install_ui::TerminalLine::new(""),
    }
}

fn parse_runtime_spec(spec: &str) -> Result<(RuntimeKind, String), LpmError> {
    if let Some((runtime, version)) = spec.split_once('@') {
        let runtime = parse_runtime_filter(runtime)?;
        if version.is_empty() {
            return Err(LpmError::Usage {
                kind: UsageKind::ValueValidation,
                message: format!(
                    "missing version. Usage: lpm use {}@{}",
                    runtime.as_str(),
                    default_install_hint(runtime)
                ),
            });
        }
        Ok((runtime, version.to_string()))
    } else {
        Ok((RuntimeKind::Node, spec.to_string()))
    }
}

fn parse_runtime_filter(runtime: &str) -> Result<RuntimeKind, LpmError> {
    RuntimeKind::from_str(runtime).map_err(|()| LpmError::Usage {
        kind: UsageKind::InvalidValue,
        message: format!("runtime '{runtime}' not supported. Currently supported: node, bun"),
    })
}

fn default_install_hint(runtime: RuntimeKind) -> &'static str {
    match runtime {
        RuntimeKind::Node => "22",
        RuntimeKind::Bun => "latest",
    }
}

fn validate_runtime_spec(runtime: RuntimeKind, version_spec: &str) -> Result<(), LpmError> {
    match runtime {
        RuntimeKind::Node => lpm_runtime::node::validate_version_spec(version_spec),
        RuntimeKind::Bun => lpm_runtime::bun::validate_version_spec(version_spec),
    }
}

fn print_already_installed(runtime: RuntimeKind, version: &str) {
    use_ui::done_line(crate::install_ui::terminal_line!(
        "{} {} already installed",
        runtime.display_name(),
        install_ui::yellow(version)
    ));
}

fn print_install_and_pin_json(installed: &InstalledRuntime, pin: &PinOutcome) {
    let mut pinned = serde_json::Map::new();
    pinned.insert(
        installed.runtime.as_str().to_string(),
        serde_json::Value::String(pin.version.clone()),
    );
    println!(
        "{}",
        serde_json::json!({
            "success": true,
            "status": installed.status.as_str(),
            "runtime": installed.runtime.as_str(),
            "version": installed.version,
            "pinned": pinned,
        })
    );
}

fn print_pin_human(runtime: RuntimeKind, version: &str, warning: Option<&str>) {
    if let Some(warning) = warning {
        use_ui::warn(warning);
    }
    use_ui::done_line(crate::install_ui::terminal_line!(
        "Pinned {}@{} in lpm.json",
        runtime.as_str(),
        install_ui::yellow(version)
    ));
}

fn pin_runtime(
    spec: &str,
    project_dir: &std::path::Path,
    known_installed_exact: Option<&str>,
) -> Result<PinOutcome, LpmError> {
    let (runtime, version_spec) = parse_runtime_spec(spec)?;
    validate_runtime_spec(runtime, &version_spec)?;
    let is_channel =
        runtime == RuntimeKind::Node && lpm_runtime::node::is_channel_spec(&version_spec);
    let installed_list = list_installed(runtime).unwrap_or_default();
    let matched_installed = known_installed_exact
        .map(str::to_string)
        .or_else(|| lpm_runtime::find_matching_installed(runtime, &version_spec, &installed_list));
    let pinned_version = if is_channel {
        version_spec.clone()
    } else if let Some(exact) = known_installed_exact {
        exact.to_string()
    } else {
        matched_installed
            .clone()
            .unwrap_or_else(|| version_spec.clone())
    };
    let installed = matched_installed.is_some();
    let warning = if installed {
        None
    } else if runtime == RuntimeKind::Node
        && let Some(reason) = lpm_runtime::platform::Platform::current()
            .ok()
            .and_then(|platform| platform.node_unavailable_reason())
    {
        Some(format!(
            "node@{version_spec} cannot be installed as a managed runtime on this platform: {reason}"
        ))
    } else if runtime == RuntimeKind::Node
        && lpm_runtime::node::cached_index_matches_spec(&version_spec) == Some(false)
    {
        Some(format!(
            "node@{version_spec} does not match any Node.js release in the cached release index"
        ))
    } else {
        Some(format!(
            "{}@{} is not currently installed. Run `lpm use {}@{}` to install it",
            runtime.as_str(),
            version_spec,
            runtime.as_str(),
            version_spec
        ))
    };
    let snapshot = write_runtime_pin_with_snapshot(project_dir, runtime, &pinned_version)?;
    let allow_lockfile_sync = !lpm_cli_install::install::install_running_in_ci();
    if let Err(err) = lpm_cli_install::install::sync_locked_runtimes_in_existing_lockfile(
        project_dir,
        allow_lockfile_sync,
    ) && lpm_cli_install::install::is_runtime_checksum_conflict_error(&err)
    {
        if let Some(written) = snapshot.written_bytes.as_deref()
            && let Err(rollback_err) = lpm_common::restore_lpm_json_if_unchanged(
                project_dir,
                written,
                snapshot.previous_bytes.as_deref(),
            )
        {
            return Err(LpmError::Runtime(format!(
                "{err}; additionally failed to roll back lpm.json: {rollback_err}"
            )));
        }
        return Err(err);
    }
    Ok(PinOutcome {
        version: pinned_version,
        installed,
        warning,
    })
}

fn exact_installed_version(runtime: RuntimeKind, version_spec: &str) -> Option<String> {
    let normalized = match runtime {
        RuntimeKind::Node => version_spec.trim(),
        RuntimeKind::Bun => lpm_runtime::bun::normalize_spec(version_spec),
    };
    let exact = normalized.strip_prefix('=').unwrap_or(normalized).trim();
    let parsed = lpm_semver::Version::parse(exact);
    let version = parsed.ok()?.to_string();
    is_installed(runtime, &version).then_some(version)
}

#[cfg(test)]
fn select_pinned_runtime_version(
    runtime: RuntimeKind,
    version_spec: &str,
    installed: &[String],
) -> String {
    if runtime == RuntimeKind::Node && lpm_runtime::node::is_channel_spec(version_spec) {
        return version_spec.to_string();
    }
    find_matching_installed(runtime, version_spec, installed)
        .unwrap_or_else(|| version_spec.to_string())
}

fn matching_installed_versions(
    runtime: RuntimeKind,
    version_spec: &str,
    installed: &[String],
) -> Vec<String> {
    let spec = match runtime {
        RuntimeKind::Node => version_spec.trim(),
        RuntimeKind::Bun => lpm_runtime::bun::normalize_spec(version_spec),
    };
    let Ok(range) = lpm_semver::StrictVersionReq::parse(spec) else {
        return Vec::new();
    };
    installed
        .iter()
        .filter(|raw| lpm_semver::Version::parse(raw).is_ok_and(|version| range.matches(&version)))
        .cloned()
        .collect()
}

fn find_matching_installed(
    runtime: RuntimeKind,
    version_spec: &str,
    installed: &[String],
) -> Option<String> {
    lpm_runtime::find_matching_installed(runtime, version_spec, installed)
}

fn list_installed(runtime: RuntimeKind) -> Result<Vec<String>, LpmError> {
    match runtime {
        RuntimeKind::Node => lpm_runtime::node::list_installed(),
        RuntimeKind::Bun => lpm_runtime::bun::list_installed(),
    }
}

fn is_installed(runtime: RuntimeKind, version: &str) -> bool {
    match runtime {
        RuntimeKind::Node => lpm_runtime::node::is_installed(version),
        RuntimeKind::Bun => lpm_runtime::bun::is_installed(version),
    }
}

fn runtime_bin_dir(runtime: RuntimeKind, version: &str) -> Result<std::path::PathBuf, LpmError> {
    match runtime {
        RuntimeKind::Node => lpm_runtime::node::node_bin_dir(version),
        RuntimeKind::Bun => lpm_runtime::bun::bun_bin_dir(version),
    }
}

fn uninstall_runtime(runtime: RuntimeKind, version: &str) -> Result<(), LpmError> {
    match runtime {
        RuntimeKind::Node => lpm_runtime::node::uninstall(version),
        RuntimeKind::Bun => lpm_runtime::bun::uninstall(version),
    }
}

fn read_pinned_runtime_version(
    project_dir: &std::path::Path,
    runtime: RuntimeKind,
) -> Result<Option<String>, LpmError> {
    let lpm_json_path = project_dir.join("lpm.json");
    let content = match lpm_common::read_text_file_capped(
        &lpm_json_path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) {
        Ok(content) => content,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => return Ok(None),
        Err(error) => return Err(LpmError::Io(std::io::Error::new(error.kind(), error))),
    };
    let config: serde_json::Value = serde_json::from_str(lpm_common::strip_utf8_bom_str(&content))
        .map_err(|e| LpmError::ProjectFile(format!("failed to parse lpm.json: {e}")))?;

    Ok(config["runtime"][runtime.as_str()]
        .as_str()
        .map(str::to_string))
}

#[cfg(test)]
fn write_runtime_pin(
    project_dir: &std::path::Path,
    runtime: RuntimeKind,
    version: &str,
) -> Result<(), LpmError> {
    write_runtime_pin_with_snapshot(project_dir, runtime, version).map(|_| ())
}

fn write_runtime_pin_with_snapshot(
    project_dir: &std::path::Path,
    runtime: RuntimeKind,
    version: &str,
) -> Result<lpm_common::LpmJsonUpdateSnapshot<()>, LpmError> {
    lpm_common::update_lpm_json_with_snapshot(project_dir, |root, _| {
        let runtime_value = root
            .entry("runtime".to_string())
            .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
        let runtime_config = runtime_value
            .as_object_mut()
            .ok_or_else(|| "lpm.json runtime field must be an object".to_string())?;
        let value = serde_json::Value::String(version.to_string());
        if runtime_config.get(runtime.as_str()) == Some(&value) {
            return Ok(lpm_common::LpmJsonMutation::Unchanged(()));
        }
        runtime_config.insert(runtime.as_str().to_string(), value);
        Ok(lpm_common::LpmJsonMutation::Changed(()))
    })
    .map_err(lpm_json_update_error)
}

/// An lpm.json update failure under its own code: an I/O failure is `io`,
/// and a refusal or a file that can't be updated is `project_file`.
fn lpm_json_update_error(error: lpm_common::LpmJsonTransactionError) -> LpmError {
    use lpm_common::LpmJsonTransactionError as Transaction;
    let kind = match &error {
        Transaction::ProjectDirectory { source, .. } | Transaction::Write { source, .. } => {
            Some(source.kind())
        }
        Transaction::Read(read) | Transaction::ReadLocalState(read) => Some(read.kind()),
        _ => None,
    };
    match kind {
        Some(kind) => LpmError::Io(std::io::Error::new(kind, error.to_string())),
        None => LpmError::ProjectFile(error.to_string()),
    }
}

/// Validate a pin version string.
/// Must satisfy the runtime layer's safe version-spec grammar.
#[cfg(test)]
fn is_valid_pin_version(v: &str) -> bool {
    lpm_runtime::node::validate_version_spec(v).is_ok()
}

#[cfg(test)]
fn select_pinned_node_version(version_spec: &str, installed: &[String]) -> String {
    select_pinned_runtime_version(RuntimeKind::Node, version_spec, installed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_pin_versions() {
        assert!(is_valid_pin_version("22.5.0"));
        assert!(is_valid_pin_version("22"));
        assert!(is_valid_pin_version("lts"));
        assert!(is_valid_pin_version("latest"));
        assert!(is_valid_pin_version("22.0.0-rc.1"));
        assert!(!is_valid_pin_version("v20_lts"));
        assert!(is_valid_pin_version("^20"));
        assert!(is_valid_pin_version(">=20.0.0 <22.0.0"));
    }

    #[test]
    fn invalid_pin_versions() {
        assert!(!is_valid_pin_version("../../etc"));
        assert!(!is_valid_pin_version(""));
        assert!(!is_valid_pin_version("22; rm -rf /"));
        assert!(!is_valid_pin_version("path/to/node"));
        assert!(!is_valid_pin_version("22\n23"));
        assert!(!is_valid_pin_version("node@22")); // @ is not allowed
    }

    #[test]
    fn pin_prefers_highest_matching_installed_version() {
        let installed = vec![
            "22.12.0".to_string(),
            "22.8.0".to_string(),
            "20.18.0".to_string(),
        ];

        assert_eq!(select_pinned_node_version("22", &installed), "22.12.0");
        assert_eq!(
            select_pinned_node_version(">=20.0.0 <22.0.0", &installed),
            "20.18.0"
        );
    }

    #[test]
    fn pin_keeps_alias_when_it_cannot_resolve_locally() {
        let installed = vec!["22.12.0".to_string()];

        assert_eq!(select_pinned_node_version("lts", &installed), "lts");
    }

    #[test]
    fn pinned_runtime_reads_lpm_json_that_starts_with_a_byte_order_mark() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("lpm.json"),
            "\u{feff}{\"runtime\": {\"node\": \"22.12.0\"}}",
        )
        .unwrap();

        assert_eq!(
            read_pinned_runtime_version(dir.path(), RuntimeKind::Node).unwrap(),
            Some("22.12.0".to_string())
        );
    }

    #[test]
    fn parse_cli_request_accepts_positional_remove_action() {
        let request = parse_cli_request(
            &["remove".to_string(), "node@20".to_string()],
            false,
            false,
            false,
        )
        .unwrap();

        assert_eq!(request, UseRequest::Remove("node@20".to_string()));
    }

    #[test]
    fn parse_cli_request_preserves_legacy_bare_install_and_pin_flow() {
        let request = parse_cli_request(&["node@22".to_string()], false, false, false).unwrap();

        assert_eq!(request, UseRequest::InstallAndPin("node@22".to_string()));
    }

    #[test]
    fn matching_installed_versions_returns_all_matching_major_versions() {
        let installed = vec![
            "22.12.0".to_string(),
            "20.18.0".to_string(),
            "20.17.0".to_string(),
        ];

        assert_eq!(
            matching_installed_versions(RuntimeKind::Node, "20", &installed),
            vec!["20.18.0".to_string(), "20.17.0".to_string()]
        );
    }

    #[test]
    fn bun_pin_prefers_highest_matching_installed_version() {
        let installed = vec![
            "1.3.14".to_string(),
            "1.3.9".to_string(),
            "1.2.23".to_string(),
        ];

        assert_eq!(
            select_pinned_runtime_version(RuntimeKind::Bun, "bun-v1.3", &installed),
            "1.3.14"
        );
    }

    #[test]
    fn matching_installed_versions_normalizes_bun_tag_prefix() {
        let installed = vec![
            "1.3.14".to_string(),
            "1.3.9".to_string(),
            "1.2.23".to_string(),
        ];

        assert_eq!(
            matching_installed_versions(RuntimeKind::Bun, "bun-v1.3", &installed),
            vec!["1.3.14".to_string(), "1.3.9".to_string()]
        );
    }

    #[test]
    fn atomic_write_produces_correct_content_and_no_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        let lpm_json_path = dir.path().join("lpm.json");

        write_runtime_pin(dir.path(), RuntimeKind::Node, "22.5.0").unwrap();

        let written = std::fs::read_to_string(&lpm_json_path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&written).unwrap();
        assert_eq!(parsed["runtime"]["node"], "22.5.0");
        assert!(
            written.ends_with('\n'),
            "lpm.json must end with a trailing newline"
        );
        let entries: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert!(entries.contains(&std::ffi::OsString::from("lpm.json")));
        assert!(
            entries
                .iter()
                .all(|name| !name.to_string_lossy().contains("tmp"))
        );
    }

    #[test]
    fn atomic_write_preserves_existing_fields() {
        let dir = tempfile::tempdir().unwrap();
        let lpm_json_path = dir.path().join("lpm.json");

        let existing = serde_json::json!({
            "name": "my-project",
            "runtime": { "node": "20.0.0" }
        });
        std::fs::write(
            &lpm_json_path,
            serde_json::to_string_pretty(&existing).unwrap() + "\n",
        )
        .unwrap();

        write_runtime_pin(dir.path(), RuntimeKind::Node, "22.5.0").unwrap();

        let written = std::fs::read_to_string(&lpm_json_path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&written).unwrap();
        assert_eq!(parsed["name"], "my-project");
        assert_eq!(parsed["runtime"]["node"], "22.5.0");
        assert!(written.ends_with('\n'));
    }

    #[test]
    fn write_runtime_pin_rejects_wrong_shaped_config_without_modifying_it() {
        for input in [r#"[]"#, r#""scalar""#, r#"{"runtime":"22"}"#] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("lpm.json");
            std::fs::write(&path, input).unwrap();

            let result = std::panic::catch_unwind(|| {
                write_runtime_pin(dir.path(), RuntimeKind::Node, "22.5.0")
            });

            assert!(
                result.is_ok(),
                "wrong-shaped lpm.json must not panic: {input}"
            );
            let error = result
                .unwrap()
                .expect_err("wrong-shaped lpm.json must be rejected");
            assert!(error.to_string().contains("lpm.json"));
            assert_eq!(std::fs::read_to_string(path).unwrap(), input);
        }
    }

    #[test]
    fn lpm_json_read_failures_keep_their_io_kind() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("lpm.json"), [0xff, 0xfe]).unwrap();
        let denied = || lpm_common::BoundedReadError::Io {
            path: dir.path().join("lpm.json"),
            source: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
        };
        let kind_of = |error: LpmError| match error {
            LpmError::Io(error) => error.kind(),
            other => panic!("expected an I/O error, got {other:?}"),
        };

        assert_eq!(
            kind_of(read_pinned_runtime_version(dir.path(), RuntimeKind::Node).unwrap_err()),
            std::io::ErrorKind::InvalidData
        );
        assert_eq!(
            kind_of(write_runtime_pin(dir.path(), RuntimeKind::Node, "22.5.0").unwrap_err()),
            std::io::ErrorKind::InvalidData
        );
        assert_eq!(
            kind_of(lpm_json_update_error(
                lpm_common::LpmJsonTransactionError::Read(denied())
            )),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            kind_of(lpm_json_update_error(
                lpm_common::LpmJsonTransactionError::ReadLocalState(denied())
            )),
            std::io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn read_pinned_runtime_version_reports_malformed_lpm_json_as_a_project_file_error() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("lpm.json"), "{ malformed").unwrap();

        let error = read_pinned_runtime_version(dir.path(), RuntimeKind::Node).unwrap_err();

        assert_eq!(error.error_code(), "project_file", "{error}");
        assert!(error.to_string().contains("failed to parse lpm.json"));
    }

    #[test]
    fn pin_runtime_version_rolls_back_lpm_json_when_lockfile_checksum_conflicts() {
        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
            ("CI", None),
            ("GITHUB_ACTIONS", None),
            ("GITLAB_CI", None),
            ("BUILDKITE", None),
            ("CIRCLECI", None),
        ]);

        let project = tempfile::tempdir().unwrap();
        std::fs::write(project.path().join("package.json"), r#"{"name":"app"}"#).unwrap();
        let original_lpm_json = "{\n  \"runtime\": {\n    \"node\": \"20.19.0\"\n  }\n}\n";
        std::fs::write(project.path().join("lpm.json"), original_lpm_json).unwrap();

        // Seed installed Node 22.14.0 with sidecar checksum `sha256-aaa...`,
        // while lpm.lock pins 22.14.0 with conflicting checksum `sha256-bbb...`.
        let version = "22.14.0";
        let rt_dir = home.path().join("runtimes/node").join(version);
        #[cfg(unix)]
        let bin = {
            let bin_dir = rt_dir.join("bin");
            std::fs::create_dir_all(&bin_dir).unwrap();
            bin_dir.join("node")
        };
        #[cfg(windows)]
        let bin = {
            std::fs::create_dir_all(&rt_dir).unwrap();
            rt_dir.join("node.exe")
        };
        std::fs::write(&bin, "#!/bin/sh\necho v22.14.0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let archive = format!("node-v{version}-darwin-arm64.tar.gz");
        let sidecar = lpm_runtime::download::InstalledRuntimeChecksums {
            filename: archive.clone(),
            sha256: "a".repeat(64),
            platform_checksums: std::collections::BTreeMap::from([(
                archive.clone(),
                format!("sha256-{}", "a".repeat(64)),
            )]),
        };
        std::fs::write(
            rt_dir.join(".lpm-archive.json"),
            serde_json::to_vec(&sidecar).unwrap(),
        )
        .unwrap();

        let mut lockfile = lpm_lockfile::Lockfile::new();
        lockfile.runtimes.insert(
            "node".to_string(),
            lpm_lockfile::LockfileRuntime {
                version: version.to_string(),
                checksums: std::collections::BTreeMap::from([(
                    archive,
                    format!("sha256-{}", "b".repeat(64)),
                )]),
            },
        );
        lockfile
            .write_to_file(&project.path().join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        let err = match pin_runtime(&format!("node@{version}"), project.path(), Some(version)) {
            Err(err) => err,
            Ok(_) => panic!("expected runtime checksum conflict error"),
        };
        assert!(
            err.to_string().contains("conflicts with lpm.lock"),
            "expected runtime checksum conflict error, got: {err}"
        );
        assert_eq!(
            std::fs::read_to_string(project.path().join("lpm.json")).unwrap(),
            original_lpm_json,
            "lpm.json must be rolled back to its previous pin on runtime checksum conflict"
        );
    }
}
