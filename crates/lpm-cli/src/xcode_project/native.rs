use super::*;
use std::collections::BTreeMap;
use std::process::Command;

const MAX_BUILD_SETTINGS_CONCURRENCY: usize = 2;

#[derive(Clone)]
pub(crate) struct Container {
    path: PathBuf,
    workspace: bool,
}

impl Container {
    pub(crate) fn lockfile(&self) -> PathBuf {
        self.swiftpm_directory().join("Package.resolved")
    }

    /// The SwiftPM configuration Xcode reads for this container, which takes
    /// the place of the package's own.
    pub(crate) fn registries_configuration(&self) -> PathBuf {
        self.swiftpm_directory()
            .join("configuration")
            .join("registries.json")
    }

    fn swiftpm_directory(&self) -> PathBuf {
        if self.workspace {
            self.path.join("xcshareddata/swiftpm")
        } else {
            self.path.join("project.xcworkspace/xcshareddata/swiftpm")
        }
    }

    fn command(&self) -> Command {
        let mut command = Command::new("xcodebuild");
        crate::swift_manifest::sanitize_swift_environment(&mut command);
        command
            .arg(if self.workspace {
                "-workspace"
            } else {
                "-project"
            })
            .arg(&self.path);
        command
    }
}

pub(crate) fn containers(directory: &Path, project: &Path) -> Result<Vec<Container>, LpmError> {
    let canonical = project.canonicalize()?;
    let boundary = directory.canonicalize()?;
    let mut parent = project.parent();
    let mut containers = Vec::new();
    while let Some(directory) = parent {
        for entry in std::fs::read_dir(directory)? {
            let path = entry?.path();
            if path.extension() == Some(std::ffi::OsStr::new("xcworkspace"))
                && workspace_projects(&path)?
                    .iter()
                    .any(|p| p.canonicalize().is_ok_and(|p| p == canonical))
            {
                containers.push(Container {
                    path,
                    workspace: true,
                });
            }
        }
        if directory
            .canonicalize()
            .is_ok_and(|p| p == boundary || !p.starts_with(&boundary))
        {
            break;
        }
        parent = directory.parent();
    }
    let project_container = Container {
        path: project.to_owned(),
        workspace: false,
    };
    containers.push(project_container);
    containers.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(containers)
}

fn output_cancelable(
    command: Command,
    operation: &str,
    cancel: Option<&crate::swift_manifest::ProcessCancellation>,
) -> Result<Vec<u8>, LpmError> {
    let result =
        crate::swift_manifest::run_bounded_swift_output_cancelable(command, operation, cancel)?;
    if !result.status.success() {
        let diagnostic = if result.stderr.is_empty() {
            &result.stdout
        } else {
            &result.stderr
        };
        return Err(LpmError::Swift(format!(
            "{operation} failed: {}",
            crate::swift_manifest::tool_diagnostic(diagnostic)
        )));
    }
    Ok(result.stdout)
}

fn json_cancelable(
    command: Command,
    operation: &str,
    cancel: Option<&crate::swift_manifest::ProcessCancellation>,
) -> Result<serde_json::Value, LpmError> {
    serde_json::from_slice(&output_cancelable(command, operation, cancel)?)
        .map_err(|e| LpmError::Swift(format!("Invalid {operation} JSON: {e}")))
}

pub(crate) fn resolve_cancelable(
    containers: &[Container],
    cancel: Option<&crate::swift_manifest::ProcessCancellation>,
) -> Result<(), LpmError> {
    for container in containers {
        if cancel.is_some_and(crate::swift_manifest::ProcessCancellation::is_cancelled) {
            return Err(LpmError::Swift(
                "Xcode package resolution was cancelled".into(),
            ));
        }
        let primary_scheme = if container.workspace {
            let mut command = container.command();
            command.args(["-list", "-json", "-skipPackageUpdates"]);
            let listing = json_cancelable(command, "Xcode scheme discovery", cancel)?;
            let mut schemes = listing["workspace"]["schemes"]
                .as_array()
                .ok_or_else(|| LpmError::Swift("Xcode workspace did not report schemes".into()))?
                .iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect::<Vec<_>>();
            schemes.sort();
            schemes.dedup();
            if schemes.is_empty() || schemes.len() > 128 {
                return Err(LpmError::Swift(
                    "Xcode workspace must expose between 1 and 128 schemes for package resolution"
                        .into(),
                ));
            }
            // Package resolution is workspace-wide (one shared Package.resolved);
            // prefer a scheme matching the workspace name if present, else the first sorted scheme.
            let workspace_stem = container.path.file_stem().and_then(|s| s.to_str());
            let chosen = workspace_stem
                .and_then(|stem| schemes.iter().find(|scheme| scheme.as_str() == stem))
                .cloned()
                .unwrap_or_else(|| schemes.swap_remove(0));
            Some(chosen)
        } else {
            None
        };
        let mut command = container.command();
        command.args(["-resolvePackageDependencies", "-skipPackageUpdates"]);
        if let Some(scheme) = primary_scheme {
            command.arg("-scheme").arg(scheme);
        }
        output_cancelable(command, "Xcode package resolution", cancel)?;
    }
    Ok(())
}

pub(super) fn deployment_targets_cancelable(
    project: &Path,
    target: &str,
    cancel: Option<&crate::swift_manifest::ProcessCancellation>,
) -> Result<BTreeMap<String, String>, LpmError> {
    let container = Container {
        path: project.to_owned(),
        workspace: false,
    };
    let mut command = container.command();
    command.args(["-list", "-json", "-skipPackageUpdates"]);
    let listing = json_cancelable(command, "Xcode configuration discovery", cancel)?;
    let configurations = listing["project"]["configurations"]
        .as_array()
        .ok_or_else(|| {
            LpmError::Swift("Xcode project did not report build configurations".into())
        })?;
    if configurations.is_empty() || configurations.len() > 128 {
        return Err(LpmError::Swift(
            "Xcode project must expose between 1 and 128 build configurations".into(),
        ));
    }
    let config_names: Vec<&str> = configurations
        .iter()
        .map(|configuration| {
            configuration
                .as_str()
                .ok_or_else(|| LpmError::Swift("Invalid Xcode build configuration".into()))
        })
        .collect::<Result<_, _>>()?;

    let worker_count = config_names.len().min(MAX_BUILD_SETTINGS_CONCURRENCY);
    let next_index = std::sync::atomic::AtomicUsize::new(0);
    let failed = std::sync::atomic::AtomicBool::new(false);
    let slots: Vec<std::sync::Mutex<Option<Result<serde_json::Value, LpmError>>>> = (0
        ..config_names.len())
        .map(|_| std::sync::Mutex::new(None))
        .collect();

    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            let container = &container;
            let config_names = &config_names;
            let next_index = &next_index;
            let failed = &failed;
            let slots = &slots;
            scope.spawn(move || {
                while !failed.load(std::sync::atomic::Ordering::Acquire)
                    && !cancel.is_some_and(crate::swift_manifest::ProcessCancellation::is_cancelled)
                {
                    let idx = next_index.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                    let Some(&name) = config_names.get(idx) else {
                        break;
                    };
                    let mut command = container.command();
                    command.args([
                        "-showBuildSettings",
                        "-json",
                        "-target",
                        target,
                        "-configuration",
                        name,
                        "-skipPackageUpdates",
                    ]);
                    let outcome = json_cancelable(command, "Xcode build settings", cancel);
                    if outcome.is_err() {
                        failed.store(true, std::sync::atomic::Ordering::Release);
                    }
                    *slots[idx]
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(outcome);
                }
            });
        }
    });

    let mut unpacked: Vec<Option<Result<serde_json::Value, LpmError>>> = slots
        .into_iter()
        .map(|slot| {
            slot.into_inner()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
        })
        .collect();
    if let Some(first_err) = unpacked.iter_mut().find_map(|entry| match entry.as_ref() {
        Some(Err(_)) => entry.take().and_then(Result::err),
        _ => None,
    }) {
        return Err(first_err);
    }
    let per_config_settings: Vec<serde_json::Value> = unpacked
        .into_iter()
        .enumerate()
        .map(|(idx, entry)| {
            entry.ok_or_else(|| {
                LpmError::Swift(format!(
                    "Xcode build settings worker stopped before querying {}",
                    config_names[idx]
                ))
            })?
        })
        .collect::<Result<_, _>>()?;

    let mut platforms = BTreeMap::<String, String>::new();
    for (&name, settings) in config_names.iter().zip(per_config_settings) {
        let settings = settings
            .as_array()
            .and_then(|rows| {
                rows.iter()
                    .find(|row| row["target"].as_str() == Some(target))
            })
            .and_then(|row| row["buildSettings"].as_object())
            .ok_or_else(|| {
                LpmError::Swift(format!(
                    "Xcode did not report settings for {target} ({name})"
                ))
            })?;
        for (key, platform) in DEPLOYMENT_PLATFORMS {
            let sdk = match *platform {
                "macOS" => ["macosx", "macosx"],
                "iOS" => ["iphoneos", "iphonesimulator"],
                "tvOS" => ["appletvos", "appletvsimulator"],
                "watchOS" => ["watchos", "watchsimulator"],
                "visionOS" => ["xros", "xrsimulator"],
                _ => continue,
            };
            if settings
                .get("SUPPORTED_PLATFORMS")
                .and_then(|v| v.as_str())
                .is_some_and(|supported| {
                    !supported
                        .split_whitespace()
                        .any(|platform| sdk.contains(&platform))
                })
            {
                continue;
            }
            if let Some(value) = settings
                .get(*key)
                .and_then(|v| v.as_str())
                .filter(|v| !v.is_empty())
            {
                if deployment_version(value).is_none() {
                    return Err(LpmError::Swift(format!(
                        "Unresolved {key} for {target} ({name}): {value}"
                    )));
                }
                let entry = platforms
                    .entry((*platform).to_owned())
                    .or_insert_with(|| value.to_owned());
                if deployment_version(value) < deployment_version(entry) {
                    *entry = value.to_owned();
                }
            }
        }
    }
    Ok(platforms)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_failed_xcodebuild_run_leaves_out_url_credentials_it_printed() {
        let mut command = Command::new("sh");
        command.args([
            "-c",
            "echo 'fetching https://x-access-token:XCODE-SECRET@github.com/org/repo.git?token=QUERY-SECRET failed' >&2; printf 'fetching https://x-access-token:\\033[31mCOLORED-SECRET\\033[0m@github.com/org/colored.git failed\\n' >&2; exit 1",
        ]);

        let error =
            output_cancelable(command, "xcodebuild -resolvePackageDependencies", None).unwrap_err();

        let message = error.to_string();
        assert_eq!(error.error_code(), "swift");
        assert!(message.contains("github.com/org/repo.git"), "{message}");
        assert!(message.contains("github.com/org/colored.git"), "{message}");
        assert!(
            !message.contains("XCODE-SECRET")
                && !message.contains("QUERY-SECRET")
                && !message.contains("COLORED-SECRET"),
            "{message}"
        );
    }
}
