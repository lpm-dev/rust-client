use crate::install_ui;
use lpm_common::LpmError;
use lpm_runner::bin_path::{ManagedRuntimeBin, ManagedRuntimeHint};
use lpm_runtime::effective::{PathBunVersionCache, PathNodeVersionCache};
use std::path::Path;

fn runtime_display_name(runtime: &str) -> &str {
    match runtime {
        "node" => "Node.js",
        "bun" => "Bun",
        other => other,
    }
}

fn load_allow_auto_download() -> Result<bool, LpmError> {
    let cfg = lpm_cli_config::GlobalConfig::load_checked()?;
    if cfg.get_value("runtime-auto-download").is_none() {
        return Ok(true);
    }
    cfg.get_bool("runtime-auto-download").ok_or_else(|| {
        LpmError::Config(
            "invalid value for configuration key `runtime-auto-download` (expected true or false)"
                .into(),
        )
    })
}

fn load_locked_runtimes(
    project_dir: &Path,
) -> Result<
    std::collections::BTreeMap<lpm_runtime::detect::RuntimeKind, lpm_runtime::LockedRuntimePin>,
    LpmError,
> {
    let runtimes = match lpm_lockfile::Lockfile::read_project_runtimes(project_dir) {
        Ok(runtimes) => runtimes,
        Err(lpm_lockfile::LockfileError::NotFound(_)) => {
            return Ok(std::collections::BTreeMap::new());
        }
        Err(error) => {
            return Err(LpmError::Lockfile(format!(
                "failed to read runtime pins from lpm.lock: {error}"
            )));
        }
    };
    let mut out = std::collections::BTreeMap::new();
    for (name, runtime) in runtimes {
        if let Ok(kind) = name.parse::<lpm_runtime::detect::RuntimeKind>() {
            out.insert(
                kind,
                lpm_runtime::LockedRuntimePin {
                    version: runtime.version,
                    checksums: runtime.checksums,
                },
            );
        }
    }
    Ok(out)
}

fn load_runtime_ensure_options(
    project_dir: &Path,
) -> Result<lpm_runtime::RuntimeEnsureOptions, LpmError> {
    Ok(lpm_runtime::RuntimeEnsureOptions {
        allow_auto_download: load_allow_auto_download()?,
        locked_runtimes: load_locked_runtimes(project_dir)?,
    })
}

pub fn load_locked_runtimes_for_project(
    project_dir: &Path,
) -> Result<
    std::collections::BTreeMap<lpm_runtime::detect::RuntimeKind, lpm_runtime::LockedRuntimePin>,
    LpmError,
> {
    load_locked_runtimes(project_dir)
}

fn find_parent_workspace_root(project_dir: &Path) -> Option<std::path::PathBuf> {
    lpm_workspace::find_workspace_root(project_dir)
        .ok()
        .flatten()
        .filter(|root| !lpm_workspace::is_same_directory(root, project_dir))
}

pub fn dev_engine_constraints_require_probe(
    constraints: &[lpm_runtime::detect::DetectedRuntimeVersion],
) -> bool {
    !constraints.is_empty()
        && !constraints
            .last()
            .is_some_and(|entry| entry.on_fail == Some(lpm_runtime::detect::RuntimeOnFail::Ignore))
}

fn dev_engine_constraints_warn_only(
    constraints: &[lpm_runtime::detect::DetectedRuntimeVersion],
) -> bool {
    constraints
        .last()
        .is_some_and(|entry| entry.on_fail == Some(lpm_runtime::detect::RuntimeOnFail::Warn))
}

fn selector_spec_provably_satisfies_constraint(
    runtime: lpm_runtime::detect::RuntimeKind,
    selector_spec: &str,
    constraint_spec: &str,
    locked_pin: Option<&lpm_runtime::LockedRuntimePin>,
) -> bool {
    if let Some(pin) = locked_pin {
        let locked_ver = pin
            .version
            .trim()
            .strip_prefix("bun-v")
            .or_else(|| pin.version.trim().strip_prefix('v'))
            .or_else(|| pin.version.trim().strip_prefix('V'))
            .unwrap_or_else(|| pin.version.trim());
        if !locked_ver.is_empty()
            && matches!(
                runtime_spec_matches_version(runtime, selector_spec, Some(locked_ver)),
                Ok(true)
            )
        {
            return matches!(
                runtime_spec_matches_version(runtime, constraint_spec, Some(locked_ver)),
                Ok(true)
            );
        }
    }

    let trimmed = selector_spec.trim();
    let (range_op, rest) = if let Some(rest) = trimmed.strip_prefix("~>") {
        (Some('~'), rest.trim())
    } else if let Some(rest) = trimmed.strip_prefix('^') {
        (Some('^'), rest.trim())
    } else if let Some(rest) = trimmed.strip_prefix('~') {
        (Some('~'), rest.trim())
    } else if let Some(rest) = trimmed.strip_prefix('=') {
        (None, rest.trim())
    } else {
        (None, trimmed)
    };
    let stripped = rest
        .strip_prefix("bun-v")
        .or_else(|| rest.strip_prefix('v'))
        .or_else(|| rest.strip_prefix('V'))
        .unwrap_or(rest);
    let mut parts = stripped.split('.');
    let Some(major_str) = parts.next() else {
        return false;
    };
    let Ok(major) = major_str.parse::<u64>() else {
        return false;
    };
    let (low, high) = match (range_op, parts.next(), parts.next(), parts.next()) {
        (None, Some(minor_str), Some(patch_str), None)
            if minor_str.parse::<u64>().is_ok() && patch_str.parse::<u64>().is_ok() =>
        {
            return matches!(
                runtime_spec_matches_version(runtime, constraint_spec, Some(stripped)),
                Ok(true)
            );
        }
        (None | Some('^') | Some('~'), None, None, None) => {
            (format!("{major}.0.0"), format!("{major}.9999.9999"))
        }
        (None | Some('~'), Some(minor_str), None, None) => {
            let Ok(minor) = minor_str.parse::<u64>() else {
                return false;
            };
            (
                format!("{major}.{minor}.0"),
                format!("{major}.{minor}.9999"),
            )
        }
        (Some('^'), Some(minor_str), None, None) => {
            let Ok(minor) = minor_str.parse::<u64>() else {
                return false;
            };
            let high = if major == 0 {
                format!("0.{minor}.9999")
            } else {
                format!("{major}.9999.9999")
            };
            (format!("{major}.{minor}.0"), high)
        }
        (Some('^'), Some(minor_str), Some(patch_str), None) => {
            let (Ok(minor), Ok(patch)) = (minor_str.parse::<u64>(), patch_str.parse::<u64>())
            else {
                return false;
            };
            let high = if major == 0 && minor == 0 {
                format!("0.0.{patch}")
            } else if major == 0 {
                format!("0.{minor}.9999")
            } else {
                format!("{major}.9999.9999")
            };
            (format!("{major}.{minor}.{patch}"), high)
        }
        (Some('~'), Some(minor_str), Some(patch_str), None) => {
            let (Ok(minor), Ok(patch)) = (minor_str.parse::<u64>(), patch_str.parse::<u64>())
            else {
                return false;
            };
            (
                format!("{major}.{minor}.{patch}"),
                format!("{major}.{minor}.9999"),
            )
        }
        _ => return false,
    };
    // Endpoint-only checking is only sound for convex single-branch ranges;
    // disjunctions (`||`) can contain interior gaps.
    if constraint_spec.contains("||") {
        return false;
    }
    matches!(
        runtime_spec_matches_version(runtime, constraint_spec, Some(&low)),
        Ok(true)
    ) && matches!(
        runtime_spec_matches_version(runtime, constraint_spec, Some(&high)),
        Ok(true)
    )
}

fn auto_download_enabled_for_filter() -> Result<bool, LpmError> {
    if std::env::var("LPM_NO_AUTO_INSTALL").is_ok_and(|v| v == "true" || v == "1") {
        return Ok(false);
    }
    load_allow_auto_download()
}

#[allow(clippy::too_many_arguments)]
fn filter_redundant_dev_engine_download_selectors(
    project_dir: &Path,
    mut selectors: Vec<lpm_runtime::detect::DetectedRuntimeVersion>,
    constraints: &[lpm_runtime::detect::DetectedRuntimeVersion],
    locked_runtimes: Option<
        &std::collections::BTreeMap<
            lpm_runtime::detect::RuntimeKind,
            lpm_runtime::LockedRuntimePin,
        >,
    >,
    preloaded_root_hint: Option<&ManagedRuntimeHint>,
    path_boundary: Option<&Path>,
    node_versions: &mut PathNodeVersionCache,
    bun_versions: &mut PathBunVersionCache,
) -> Result<Vec<lpm_runtime::detect::DetectedRuntimeVersion>, LpmError> {
    if constraints.is_empty()
        || !selectors.iter().any(|s| {
            matches!(
                s.source,
                lpm_runtime::detect::VersionSource::DevEnginesRuntime
            )
        })
    {
        return Ok(selectors);
    }

    if !dev_engine_constraints_require_probe(constraints) {
        let mut own_non_dev_runtimes: Vec<_> = selectors
            .iter()
            .filter(|s| {
                !matches!(
                    s.source,
                    lpm_runtime::detect::VersionSource::DevEnginesRuntime
                ) && s.is_runtime_selector()
            })
            .map(|s| s.runtime)
            .collect();
        selectors.retain(|s| {
            !matches!(
                s.source,
                lpm_runtime::detect::VersionSource::DevEnginesRuntime
            )
        });
        if preloaded_root_hint.is_none()
            && let Some(ws_root) = find_parent_workspace_root(project_dir)
            && let Ok(root_selectors) = lpm_runtime::detect::detect_runtime_versions(&ws_root)
        {
            for inherited in root_selectors {
                if !matches!(
                    inherited.source,
                    lpm_runtime::detect::VersionSource::DevEnginesRuntime
                ) && inherited.is_runtime_selector()
                    && !own_non_dev_runtimes.contains(&inherited.runtime)
                    && !selectors.iter().any(|own| own.runtime == inherited.runtime)
                {
                    own_non_dev_runtimes.push(inherited.runtime);
                    selectors.push(inherited);
                }
            }
        }
        return Ok(selectors);
    }
    if constraints.len() <= 1 {
        return Ok(selectors);
    }

    // Collect any inherited workspace-root non-devEngines selectors when a
    // pre-resolved `root_hint` was not supplied, so if we drop a member's
    // `devEngines` download selector we restore the inherited root pin onto
    // the member's effective PATH instead of falling back to system runtimes.
    let mut own_non_dev_selectors: Vec<_> = selectors
        .iter()
        .filter(|s| {
            !matches!(
                s.source,
                lpm_runtime::detect::VersionSource::DevEnginesRuntime
            ) && s.is_runtime_selector()
        })
        .cloned()
        .collect();
    let mut inherited_root_non_dev = Vec::new();
    if preloaded_root_hint.is_none()
        && let Some(ws_root) = find_parent_workspace_root(project_dir)
        && let Ok(root_selectors) = lpm_runtime::detect::detect_runtime_versions(&ws_root)
    {
        for inherited in root_selectors {
            if !matches!(
                inherited.source,
                lpm_runtime::detect::VersionSource::DevEnginesRuntime
            ) && inherited.is_runtime_selector()
                && !own_non_dev_selectors
                    .iter()
                    .any(|own| own.runtime == inherited.runtime)
            {
                inherited_root_non_dev.push(inherited);
            }
        }
    }

    // Resolve already-installed non-devEngines runtimes without triggering any
    // downloads (`allow_auto_download: false` ensures one uninstalled sibling
    // never hides another already-installed managed runtime).
    let own_non_dev_runtimes: Vec<_> = own_non_dev_selectors.iter().map(|s| s.runtime).collect();
    if preloaded_root_hint.is_none() {
        own_non_dev_selectors.extend(inherited_root_non_dev.iter().cloned());
    }
    let mut ready_non_dev_runtimes = Vec::new();
    let own_non_dev_hint = if own_non_dev_selectors.is_empty() {
        ManagedRuntimeHint::Absent
    } else {
        let warm_options = lpm_runtime::RuntimeEnsureOptions {
            allow_auto_download: false,
            locked_runtimes: locked_runtimes.cloned().unwrap_or_default(),
        };
        let mut bin_dirs = Vec::new();
        if let Some(statuses) = lpm_runtime::try_ensure_detected_runtimes_sync_with_options(
            &own_non_dev_selectors,
            &warm_options,
        ) {
            for status in statuses {
                match status {
                    lpm_runtime::RuntimeStatus::Ready {
                        runtime,
                        version,
                        bin_dir,
                        ..
                    } => {
                        ready_non_dev_runtimes.push(runtime);
                        bin_dirs.push(ManagedRuntimeBin {
                            runtime,
                            version,
                            bin_dir,
                        });
                    }
                    lpm_runtime::RuntimeStatus::Failed {
                        runtime,
                        spec,
                        source,
                        reason,
                        is_security_error: true,
                    } => {
                        return Err(LpmError::Runtime(format!(
                            "{source} requires {} {spec}: {reason}",
                            runtime_display_name(runtime.as_str()),
                        )));
                    }
                    _ => {}
                }
            }
        }
        if bin_dirs.is_empty() {
            ManagedRuntimeHint::Absent
        } else {
            ManagedRuntimeHint::Resolved(bin_dirs)
        }
    };
    // When auto-downloads are enabled, an uninstalled own or inherited
    // non-devEngines selector (e.g. cold root `.nvmrc = 18` vs member `>=22`,
    // or cold `.nvmrc = 22` vs member `^20`) that does NOT provably satisfy
    // the member's constraint for that runtime must not let system PATH mark
    // that runtime satisfied and then download an incompatible root runtime.
    // When downloads are disabled, a cold selector cannot be downloaded anyway.
    let candidate_uninstalled_incompatible: Vec<_> = own_non_dev_selectors
        .iter()
        .filter(|sel| {
            !ready_non_dev_runtimes.contains(&sel.runtime)
                && constraints.iter().any(|c| c.runtime == sel.runtime)
                && !constraints.iter().any(|c| {
                    c.runtime == sel.runtime
                        && selector_spec_provably_satisfies_constraint(
                            sel.runtime,
                            &sel.spec,
                            &c.spec,
                            locked_runtimes.and_then(|map| map.get(&sel.runtime)),
                        )
                })
        })
        .map(|sel| sel.runtime)
        .collect();
    let uninstalled_incompatible_runtimes =
        if !candidate_uninstalled_incompatible.is_empty() && auto_download_enabled_for_filter()? {
            candidate_uninstalled_incompatible
        } else {
            Vec::new()
        };
    let probe_hint = match preloaded_root_hint {
        Some(root_hint) => {
            own_non_dev_hint.inherit_unselected_from(root_hint, &own_non_dev_runtimes)
        }
        None => own_non_dev_hint,
    };
    let script_path = match path_boundary {
        Some(boundary) => {
            lpm_runner::bin_path::build_path_with_bins_bounded(project_dir, boundary, &probe_hint)
                .ok()
        }
        None => {
            lpm_runner::bin_path::build_path_with_bins_pre_resolved(project_dir, &probe_hint).ok()
        }
    };
    let Some(script_path) = script_path else {
        return Ok(selectors);
    };
    let mut cached_node: Option<Option<String>> = None;
    let mut cached_bun: Option<Option<String>> = None;
    let already_satisfied = constraints.iter().any(|entry| {
        if uninstalled_incompatible_runtimes.contains(&entry.runtime) {
            return false;
        }
        let found = match entry.runtime {
            lpm_runtime::detect::RuntimeKind::Node => cached_node
                .get_or_insert_with(|| {
                    node_versions
                        .resolve(project_dir, std::ffi::OsStr::new(&script_path))
                        .version()
                        .map(str::to_string)
                })
                .as_deref(),
            lpm_runtime::detect::RuntimeKind::Bun => cached_bun
                .get_or_insert_with(|| {
                    bun_versions
                        .resolve(project_dir, std::ffi::OsStr::new(&script_path))
                        .version()
                        .map(str::to_string)
                })
                .as_deref(),
        };
        matches!(
            runtime_spec_matches_version(entry.runtime, &entry.spec, found),
            Ok(true)
        )
    });
    if already_satisfied {
        selectors.retain(|s| {
            !matches!(
                s.source,
                lpm_runtime::detect::VersionSource::DevEnginesRuntime
            )
        });
        for inherited in inherited_root_non_dev {
            if !selectors.iter().any(|own| own.runtime == inherited.runtime) {
                selectors.push(inherited);
            }
        }
    }
    Ok(selectors)
}

/// Ensure required managed runtimes are available before running scripts.
///
/// Detects version requirements from project config, auto-installs if needed,
/// prints the runtime version in use, and returns a pre-resolved PATH hint for
/// downstream script execution.
pub fn ensure_runtime<'fut>(
    project_dir: &'fut Path,
) -> lpm_common::BoxFuture<'fut, Result<ManagedRuntimeHint, LpmError>> {
    Box::pin(async move {
        let detected = lpm_runtime::detect::detect_runtime_versions(project_dir)?;
        ensure_detected_runtimes_for_project(project_dir, detected).await
    })
}

/// Like [`ensure_runtime`], but bounds any `devEngines.runtime` array PATH
/// probing to `boundary` (used by `lpm test` and `lpm bench` so unrelated
/// ancestor `node_modules/.bin` executables are never probed).
pub fn ensure_runtime_bounded<'fut>(
    project_dir: &'fut Path,
    boundary: &'fut Path,
) -> lpm_common::BoxFuture<'fut, Result<ManagedRuntimeHint, LpmError>> {
    Box::pin(async move {
        let detected = lpm_runtime::detect::detect_runtime_versions(project_dir)?;
        if !detected.iter().any(|entry| entry.is_runtime_selector()) {
            return Ok(ManagedRuntimeHint::Absent);
        }
        let locked_runtimes = load_locked_runtimes(project_dir)?;
        let (hint, _) = ensure_detected_runtimes_inner(
            project_dir,
            detected,
            &locked_runtimes,
            None,
            None,
            Some(boundary),
            None,
            None,
        )
        .await?;
        Ok(hint)
    })
}

/// Verify exact-version checksums and sidecars on candidate `hint` bins
/// (excluding `excluded_runtimes`) BEFORE `--version` probing.
fn verify_runtime_hint_checksums_if_pinned(
    excluded_runtimes: &[lpm_runtime::detect::RuntimeKind],
    hint: &ManagedRuntimeHint,
    locked_runtimes: &std::collections::BTreeMap<
        lpm_runtime::detect::RuntimeKind,
        lpm_runtime::LockedRuntimePin,
    >,
) -> Result<(), LpmError> {
    if locked_runtimes.is_empty() {
        return Ok(());
    }
    let ManagedRuntimeHint::Resolved(bins) = hint else {
        return Ok(());
    };
    for bin in bins {
        if excluded_runtimes.contains(&bin.runtime) {
            continue;
        }
        lpm_runtime::verify_managed_runtime_checksums_if_pinned(
            bin.runtime,
            &bin.version,
            locked_runtimes,
        )?;
    }
    Ok(())
}

/// Verify inherited managed runtime bins in `hint` (excluding any runtimes in
/// `excluded_runtimes`) against `locked_runtimes`, resolving selector specs
/// from the caller's `root_dir` (works for both workspaces and standalone
/// `lpm dev` projects, cached in `cached_root_selectors` across members).
pub fn verify_runtime_hint_against_locked(
    root_dir: &Path,
    excluded_runtimes: &[lpm_runtime::detect::RuntimeKind],
    hint: &ManagedRuntimeHint,
    locked_runtimes: &std::collections::BTreeMap<
        lpm_runtime::detect::RuntimeKind,
        lpm_runtime::LockedRuntimePin,
    >,
    cached_root_selectors: &mut Option<Vec<lpm_runtime::detect::DetectedRuntimeVersion>>,
) -> Result<(), LpmError> {
    if locked_runtimes.is_empty() {
        return Ok(());
    }
    let ManagedRuntimeHint::Resolved(bins) = hint else {
        return Ok(());
    };
    let any_candidate = bins.iter().any(|bin| {
        !excluded_runtimes.contains(&bin.runtime) && locked_runtimes.contains_key(&bin.runtime)
    });
    if !any_candidate {
        return Ok(());
    }
    let root_selectors = match cached_root_selectors.as_deref() {
        Some(selectors) => selectors,
        None => {
            let detected = lpm_runtime::detect::detect_runtime_versions(root_dir)?;
            cached_root_selectors.insert(detected).as_slice()
        }
    };
    for bin in bins {
        if excluded_runtimes.contains(&bin.runtime) {
            continue;
        }
        let selector_spec = root_selectors
            .iter()
            .find(|entry| entry.runtime == bin.runtime && entry.is_runtime_selector())
            .map(|entry| entry.spec.as_str());
        lpm_runtime::verify_managed_runtime_against_lock(
            bin.runtime,
            &bin.version,
            selector_spec,
            locked_runtimes,
        )?;
    }
    Ok(())
}

/// Return whether the project (or its enclosing workspace root) declares an
/// explicit Node.js runtime selector (`.nvmrc`, `.node-version`, `.tool-versions`,
/// `volta`, `devEngines.runtime`, etc.) without probing `PATH` binaries.
pub fn has_explicit_node_runtime_selector(project_dir: &Path) -> bool {
    let ws_root = find_parent_workspace_root(project_dir);
    detect_runtime_selectors_with_root(project_dir, ws_root.as_deref()).is_ok_and(|detected| {
        detected.iter().any(|entry| {
            entry.runtime == lpm_runtime::detect::RuntimeKind::Node && entry.is_runtime_selector()
        })
    })
}

/// Ensure only explicit Node.js runtime selectors on an `engines.node` mismatch
/// during install. Under `frozen_lockfile`, refuses unpinned downloads unless
/// `lpm.lock` pins a `[runtimes]` Node entry.
pub fn prepare_node_runtime_for_engine_fallback<'fut>(
    project_dir: &'fut Path,
    frozen_lockfile: bool,
) -> lpm_common::BoxFuture<'fut, Result<ManagedRuntimeHint, LpmError>> {
    Box::pin(async move {
        let ws_root = find_parent_workspace_root(project_dir);
        let constraints =
            detect_dev_engine_runtime_constraints_with_root(project_dir, ws_root.as_deref())?;
        let detected: Vec<_> = detect_runtime_selectors_with_root(project_dir, ws_root.as_deref())?
            .into_iter()
            .filter(|entry| {
                entry.runtime == lpm_runtime::detect::RuntimeKind::Node
                    && entry.is_runtime_selector()
            })
            .collect();
        if detected.is_empty() {
            return Ok(ManagedRuntimeHint::Absent);
        }
        let locked_runtimes = load_locked_runtimes(project_dir)?;
        if frozen_lockfile && !locked_runtimes.contains_key(&lpm_runtime::detect::RuntimeKind::Node)
        {
            return Ok(ManagedRuntimeHint::Absent);
        }
        let mut node_versions = crate::engine_check::path_node_versions();
        let mut bun_versions = PathBunVersionCache::default();
        ensure_detected_runtimes_with_locked(
            project_dir,
            detected,
            &locked_runtimes,
            Some(&constraints),
            Some(&mut node_versions),
            Some(&mut bun_versions),
        )
        .await
    })
}

/// Resolve already-installed managed runtimes for dependency lifecycle rebuilds
/// without initiating outbound downloads or emitting UI noise. Safe under
/// `--offline`, `--frozen-lockfile`, and `--json`, falling back to the host
/// `PATH` when no pinned runtime is installed locally while propagating config,
/// lockfile, and checksum-verification errors.
pub fn resolve_managed_runtimes_for_rebuild(
    project_dir: &Path,
) -> Result<ManagedRuntimeHint, LpmError> {
    let ws_root = find_parent_workspace_root(project_dir);
    let detected = detect_runtime_selectors_with_root(project_dir, ws_root.as_deref())?;
    let selectors: Vec<_> = detected
        .into_iter()
        .filter(|entry| entry.is_runtime_selector())
        .collect();
    if selectors.is_empty() {
        return Ok(ManagedRuntimeHint::Absent);
    }
    let locked_runtimes = load_locked_runtimes(project_dir)?;
    let options = lpm_runtime::RuntimeEnsureOptions {
        allow_auto_download: false,
        locked_runtimes,
    };
    let Some(statuses) =
        lpm_runtime::try_ensure_detected_runtimes_sync_with_options(&selectors, &options)
    else {
        return Ok(ManagedRuntimeHint::Absent);
    };
    finalize_rebuild_runtime_statuses(statuses)
}

fn finalize_rebuild_runtime_statuses(
    statuses: Vec<lpm_runtime::RuntimeStatus>,
) -> Result<ManagedRuntimeHint, LpmError> {
    let mut bins = Vec::new();
    for status in statuses {
        match status {
            lpm_runtime::RuntimeStatus::Installed {
                runtime,
                version,
                bin_dir,
                ..
            }
            | lpm_runtime::RuntimeStatus::Ready {
                runtime,
                version,
                bin_dir,
                ..
            } => bins.push(ManagedRuntimeBin {
                runtime,
                version,
                bin_dir,
            }),
            lpm_runtime::RuntimeStatus::Failed {
                runtime,
                spec,
                source,
                reason,
                is_security_error: true,
            } => {
                return Err(LpmError::Runtime(format!(
                    "{source} requires {} {spec}: {reason}",
                    runtime_display_name(runtime.as_str()),
                )));
            }
            lpm_runtime::RuntimeStatus::NotInstalled { .. }
            | lpm_runtime::RuntimeStatus::UnsupportedPlatform { .. }
            | lpm_runtime::RuntimeStatus::InvalidSpec { .. }
            | lpm_runtime::RuntimeStatus::Failed {
                is_security_error: false,
                ..
            } => {}
        }
    }
    if bins.is_empty() {
        Ok(ManagedRuntimeHint::Absent)
    } else {
        Ok(ManagedRuntimeHint::Resolved(bins))
    }
}

/// Apply managed runtime selectors, then validate the selected runtimes against
/// `package.json > engines.node` and `package.json > devEngines.runtime`.
pub fn prepare_runtime<'fut>(
    project_dir: &'fut Path,
    json_output: bool,
) -> lpm_common::BoxFuture<'fut, Result<ManagedRuntimeHint, LpmError>> {
    Box::pin(async move {
        prepare_runtime_with_override_and_context(
            project_dir,
            json_output,
            false,
            crate::engine_check::PreloadedProjectContext::default(),
        )
        .await
    })
}

/// [`prepare_runtime`] reusing a caller's already-loaded manifest and workspace
/// discovery snapshot.
pub fn prepare_runtime_with_context<'fut>(
    project_dir: &'fut Path,
    json_output: bool,
    context: crate::engine_check::PreloadedProjectContext<'fut>,
) -> lpm_common::BoxFuture<'fut, Result<ManagedRuntimeHint, LpmError>> {
    Box::pin(async move {
        prepare_runtime_with_override_and_context(project_dir, json_output, false, context).await
    })
}

async fn prepare_runtime_with_override(
    project_dir: &Path,
    json_output: bool,
    no_engine_strict: bool,
) -> Result<ManagedRuntimeHint, LpmError> {
    prepare_runtime_with_override_and_context(
        project_dir,
        json_output,
        no_engine_strict,
        crate::engine_check::PreloadedProjectContext::default(),
    )
    .await
}

async fn prepare_runtime_with_override_and_context(
    project_dir: &Path,
    json_output: bool,
    no_engine_strict: bool,
    context: crate::engine_check::PreloadedProjectContext<'_>,
) -> Result<ManagedRuntimeHint, LpmError> {
    let ws_root = parent_workspace_root_from_context(project_dir, &context);
    let constraints = detect_dev_engine_runtime_constraints_with_root_and_context(
        project_dir,
        ws_root.as_deref(),
        &context,
    )?;
    let detected =
        detect_runtime_selectors_with_root_and_context(project_dir, ws_root.as_deref(), &context)?;
    let mut node_versions = crate::engine_check::path_node_versions();
    let mut bun_versions = PathBunVersionCache::default();
    let hint = if detected.iter().any(|entry| entry.is_runtime_selector()) {
        let locked_runtimes = load_locked_runtimes(project_dir)?;
        ensure_detected_runtimes_with_locked(
            project_dir,
            detected,
            &locked_runtimes,
            Some(&constraints),
            Some(&mut node_versions),
            Some(&mut bun_versions),
        )
        .await?
    } else {
        ManagedRuntimeHint::Absent
    };
    validate_runtime_with_constraints_and_caches_with_override_and_context(
        project_dir,
        &hint,
        json_output,
        &mut node_versions,
        &mut bun_versions,
        &constraints,
        no_engine_strict,
        &context,
    )?;
    Ok(hint)
}

/// Synchronous fast path for [`prepare_runtime`] when every required managed
/// runtime is already installed locally (or none is declared). Returns `Ok(None)`
/// only when an async runtime installation is required.
pub fn try_prepare_runtime_sync(
    project_dir: &Path,
    json_output: bool,
) -> Result<Option<ManagedRuntimeHint>, LpmError> {
    try_prepare_runtime_sync_with_context(
        project_dir,
        json_output,
        &crate::engine_check::PreloadedProjectContext::default(),
    )
}

/// [`try_prepare_runtime_sync`] reusing a caller's already-loaded manifest and
/// workspace discovery snapshot.
pub fn try_prepare_runtime_sync_with_context(
    project_dir: &Path,
    json_output: bool,
    context: &crate::engine_check::PreloadedProjectContext<'_>,
) -> Result<Option<ManagedRuntimeHint>, LpmError> {
    let ws_root = parent_workspace_root_from_context(project_dir, context);
    let constraints = detect_dev_engine_runtime_constraints_with_root_and_context(
        project_dir,
        ws_root.as_deref(),
        context,
    )?;
    let raw_detected =
        detect_runtime_selectors_with_root_and_context(project_dir, ws_root.as_deref(), context)?;
    let mut node_versions = crate::engine_check::path_node_versions();
    let mut bun_versions = PathBunVersionCache::default();
    let statuses = if raw_detected.iter().any(|entry| entry.is_runtime_selector()) {
        // Enforce lockfile `[runtimes]` pins and installed checksums on the warm
        // path via the lightweight `[runtimes]` scanner without reading config.toml.
        let locked_runtimes = load_locked_runtimes(project_dir)?;
        let detected = filter_redundant_dev_engine_download_selectors(
            project_dir,
            raw_detected,
            &constraints,
            Some(&locked_runtimes),
            None,
            None,
            &mut node_versions,
            &mut bun_versions,
        )?;
        if detected.iter().any(|entry| entry.is_runtime_selector()) {
            let warm_options = lpm_runtime::RuntimeEnsureOptions {
                allow_auto_download: true,
                locked_runtimes,
            };
            let Some(statuses) = lpm_runtime::try_ensure_detected_runtimes_sync_with_options(
                &detected,
                &warm_options,
            ) else {
                return Ok(None);
            };
            statuses
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };
    let warn_only = dev_engine_constraints_warn_only(&constraints);
    if ws_root.is_some()
        && warn_only
        && statuses.iter().any(|s| {
            matches!(
                s,
                lpm_runtime::RuntimeStatus::Failed {
                    source,
                    is_security_error: false,
                    ..
                } if source.starts_with("package.json > devEngines.runtime")
            )
        })
    {
        return Ok(None);
    }
    let (hint, _) =
        finalize_runtime_statuses_with_warn_fallback_inner(project_dir, statuses, warn_only)?;
    validate_runtime_with_constraints_and_caches_with_override_and_context(
        project_dir,
        &hint,
        json_output,
        &mut node_versions,
        &mut bun_versions,
        &constraints,
        false,
        context,
    )?;
    Ok(Some(hint))
}

/// Synchronous fast path for root lifecycle scripts (`postinstall`, `prepare`,
/// `preinstall`). Returns `Ok(None)` when a managed runtime requires an async
/// download so synchronous callers (e.g. `sync_noop`) can fall back to async.
pub fn try_prepare_root_lifecycle_runtime_sync(
    project_dir: &Path,
    json_output: bool,
    no_engine_strict: bool,
) -> Result<Option<ManagedRuntimeHint>, LpmError> {
    let ws_root = find_parent_workspace_root(project_dir);
    let constraints =
        detect_dev_engine_runtime_constraints_with_root(project_dir, ws_root.as_deref())?;
    let raw_selectors = detect_runtime_selectors_with_root(project_dir, ws_root.as_deref())?;
    if !dev_engine_constraints_require_probe(&constraints) && raw_selectors.is_empty() {
        return Ok(Some(ManagedRuntimeHint::Absent));
    }
    let mut node_versions = crate::engine_check::path_node_versions();
    let mut bun_versions = PathBunVersionCache::default();
    let statuses = if raw_selectors
        .iter()
        .any(|entry| entry.is_runtime_selector())
    {
        let locked_runtimes = load_locked_runtimes(project_dir)?;
        let selectors = filter_redundant_dev_engine_download_selectors(
            project_dir,
            raw_selectors,
            &constraints,
            Some(&locked_runtimes),
            None,
            None,
            &mut node_versions,
            &mut bun_versions,
        )?;
        if selectors.iter().any(|entry| entry.is_runtime_selector()) {
            let warm_options = lpm_runtime::RuntimeEnsureOptions {
                allow_auto_download: true,
                locked_runtimes,
            };
            let Some(statuses) = lpm_runtime::try_ensure_detected_runtimes_sync_with_options(
                &selectors,
                &warm_options,
            ) else {
                return Ok(None);
            };
            statuses
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };
    let warn_only = dev_engine_constraints_warn_only(&constraints);
    if ws_root.is_some()
        && warn_only
        && statuses.iter().any(|s| {
            matches!(
                s,
                lpm_runtime::RuntimeStatus::Failed {
                    source,
                    is_security_error: false,
                    ..
                } if source.starts_with("package.json > devEngines.runtime")
            )
        })
    {
        return Ok(None);
    }
    let (hint, _) =
        finalize_runtime_statuses_with_warn_fallback_inner(project_dir, statuses, warn_only)?;
    if dev_engine_constraints_require_probe(&constraints) {
        validate_runtime_with_constraints_and_caches_with_override(
            project_dir,
            &hint,
            json_output,
            &mut node_versions,
            &mut bun_versions,
            &constraints,
            no_engine_strict,
        )?;
    }
    Ok(Some(hint))
}

/// Enforce managed runtime selectors (including locked `[runtimes]` pins and
/// checksums) and `devEngines.runtime` constraints before running a root
/// lifecycle script (e.g. `postinstall` / `prepare` during `lpm install`).
pub fn prepare_root_lifecycle_runtime_sync(
    project_dir: &Path,
    json_output: bool,
    no_engine_strict: bool,
) -> Result<ManagedRuntimeHint, LpmError> {
    if let Some(hint) =
        try_prepare_root_lifecycle_runtime_sync(project_dir, json_output, no_engine_strict)?
    {
        return Ok(hint);
    }
    // Needs async download or fail-closed check (e.g. runtime-auto-download = false).
    if let Ok(handle) = tokio::runtime::Handle::try_current()
        && handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread
    {
        tokio::task::block_in_place(|| {
            handle.block_on(prepare_runtime_with_override(
                project_dir,
                json_output,
                no_engine_strict,
            ))
        })
    } else {
        let ws_root = find_parent_workspace_root(project_dir);
        let constraints =
            detect_dev_engine_runtime_constraints_with_root(project_dir, ws_root.as_deref())?;
        let raw_detected = detect_runtime_selectors_with_root(project_dir, ws_root.as_deref())?;
        let mut node_versions = crate::engine_check::path_node_versions();
        let mut bun_versions = PathBunVersionCache::default();
        let options = load_runtime_ensure_options(project_dir)?;
        let detected = filter_redundant_dev_engine_download_selectors(
            project_dir,
            raw_detected,
            &constraints,
            Some(&options.locked_runtimes),
            None,
            None,
            &mut node_versions,
            &mut bun_versions,
        )?;
        let mut surviving_runtimes: Vec<_> = detected
            .iter()
            .filter(|entry| entry.is_runtime_selector())
            .map(|entry| entry.runtime)
            .collect();
        let statuses = if !surviving_runtimes.is_empty() {
            lpm_runtime::try_ensure_detected_runtimes_sync_with_options(&detected, &options)
                .ok_or_else(|| {
                    LpmError::Runtime(
                "managed runtime requires downloading outside a multi-threaded async runtime"
                    .into(),
            )
                })?
        } else {
            Vec::new()
        };
        let (mut hint, skipped) = finalize_runtime_statuses_with_warn_fallback_inner(
            project_dir,
            statuses,
            dev_engine_constraints_warn_only(&constraints),
        )?;
        surviving_runtimes.retain(|rt| !skipped.contains(rt));
        if !skipped.is_empty()
            && let Some(root) = ws_root.as_deref()
            && let Ok(root_selectors) = lpm_runtime::detect::detect_runtime_versions(root)
        {
            let fallback_selectors: Vec<_> = root_selectors
                .into_iter()
                .filter(|entry| {
                    !matches!(
                        entry.source,
                        lpm_runtime::detect::VersionSource::DevEnginesRuntime
                    ) && entry.is_runtime_selector()
                        && skipped.contains(&entry.runtime)
                        && !surviving_runtimes.contains(&entry.runtime)
                })
                .collect();
            if !fallback_selectors.is_empty() {
                let inherited_statuses =
                    lpm_runtime::try_ensure_detected_runtimes_sync_with_options(
                        &fallback_selectors,
                        &options,
                    )
                    .ok_or_else(|| {
                        LpmError::Runtime(
                            "managed runtime requires downloading outside a multi-threaded async runtime"
                                .into(),
                        )
                    })?;
                let (inherited_hint, _) = finalize_runtime_statuses_with_warn_fallback_inner(
                    project_dir,
                    inherited_statuses,
                    false,
                )?;
                hint = hint.inherit_unselected_from(&inherited_hint, &surviving_runtimes);
            }
        }
        if dev_engine_constraints_require_probe(&constraints) {
            validate_runtime_with_constraints_and_caches_with_override(
                project_dir,
                &hint,
                json_output,
                &mut node_versions,
                &mut bun_versions,
                &constraints,
                no_engine_strict,
            )?;
        }
        Ok(hint)
    }
}

fn parent_workspace_root_from_context(
    project_dir: &Path,
    context: &crate::engine_check::PreloadedProjectContext<'_>,
) -> Option<std::path::PathBuf> {
    match context.workspace_root {
        Some(Some((root, _))) => {
            (!lpm_workspace::is_same_directory(root, project_dir)).then(|| root.to_path_buf())
        }
        Some(None) => None,
        None => find_parent_workspace_root(project_dir),
    }
}

/// The project's runtime selectors, with the workspace root's selector for
/// each runtime the project doesn't select itself: workspace members inherit
/// root pins. Both are read before anything installs, so a root runtime the
/// member overrides is never downloaded.
fn detect_runtime_selectors_with_root(
    project_dir: &Path,
    ws_root: Option<&Path>,
) -> Result<Vec<lpm_runtime::detect::DetectedRuntimeVersion>, LpmError> {
    detect_runtime_selectors_with_root_and_context(
        project_dir,
        ws_root,
        &crate::engine_check::PreloadedProjectContext::default(),
    )
}

fn detect_runtime_selectors_with_root_and_context(
    project_dir: &Path,
    ws_root: Option<&Path>,
    context: &crate::engine_check::PreloadedProjectContext<'_>,
) -> Result<Vec<lpm_runtime::detect::DetectedRuntimeVersion>, LpmError> {
    let preloaded_pkg_json = match context.package_content {
        Some(Some(raw)) => Some(raw),
        Some(None) => Some("{}"),
        None => None,
    };
    let mut detected = match context.lpm_json_runtime_specs {
        Some((node_spec, bun_spec)) => {
            lpm_runtime::detect::detect_runtime_versions_with_lpm_json_specs_and_package_json(
                project_dir,
                node_spec,
                bun_spec,
                preloaded_pkg_json,
            )?
        }
        None => match preloaded_pkg_json {
            Some(raw) => {
                lpm_runtime::detect::detect_runtime_versions_with_preloaded(project_dir, Some(raw))?
            }
            None => lpm_runtime::detect::detect_runtime_versions(project_dir)?,
        },
    };
    let Some(root) = ws_root else {
        return Ok(detected);
    };
    for inherited in lpm_runtime::detect::detect_runtime_versions(root)? {
        let selected_here = detected.iter().any(|own| own.runtime == inherited.runtime);
        if !selected_here {
            detected.push(inherited);
        }
    }
    Ok(detected)
}

#[cfg(test)]
fn detect_runtime_selectors_with_workspace_root(
    project_dir: &Path,
) -> Result<Vec<lpm_runtime::detect::DetectedRuntimeVersion>, LpmError> {
    let ws_root = find_parent_workspace_root(project_dir);
    detect_runtime_selectors_with_root(project_dir, ws_root.as_deref())
}

fn detect_dev_engine_runtime_constraints_with_root(
    project_dir: &Path,
    ws_root: Option<&Path>,
) -> Result<Vec<lpm_runtime::detect::DetectedRuntimeVersion>, LpmError> {
    detect_dev_engine_runtime_constraints_with_root_and_context(
        project_dir,
        ws_root,
        &crate::engine_check::PreloadedProjectContext::default(),
    )
}

fn detect_dev_engine_runtime_constraints_with_root_and_context(
    project_dir: &Path,
    ws_root: Option<&Path>,
    context: &crate::engine_check::PreloadedProjectContext<'_>,
) -> Result<Vec<lpm_runtime::detect::DetectedRuntimeVersion>, LpmError> {
    let own = match context.package_content {
        Some(None) => Vec::new(),
        Some(Some(raw)) => {
            lpm_runtime::detect::detect_dev_engine_runtime_constraints(project_dir, Some(raw))?
        }
        None => lpm_runtime::detect::detect_dev_engine_runtime_constraints(project_dir, None)?,
    };
    if !own.is_empty() {
        return Ok(own);
    }
    let Some(root) = ws_root else {
        return Ok(Vec::new());
    };
    Ok(lpm_runtime::detect::detect_dev_engine_runtime_constraints(
        root, None,
    )?)
}

fn detect_dev_engine_runtime_constraints_with_workspace_root(
    project_dir: &Path,
) -> Result<Vec<lpm_runtime::detect::DetectedRuntimeVersion>, LpmError> {
    let own = lpm_runtime::detect::detect_dev_engine_runtime_constraints(project_dir, None)?;
    if !own.is_empty() {
        return Ok(own);
    }
    let ws_root = find_parent_workspace_root(project_dir);
    let Some(root) = ws_root.as_deref() else {
        return Ok(Vec::new());
    };
    Ok(lpm_runtime::detect::detect_dev_engine_runtime_constraints(
        root, None,
    )?)
}

fn runtime_spec_matches_version(
    runtime: lpm_runtime::detect::RuntimeKind,
    raw_spec: &str,
    found_version: Option<&str>,
) -> Result<bool, String> {
    let trimmed = raw_spec.trim();
    let normalized = match runtime {
        lpm_runtime::detect::RuntimeKind::Node => trimmed.strip_prefix('v').unwrap_or(trimmed),
        lpm_runtime::detect::RuntimeKind::Bun => trimmed
            .strip_prefix("bun-v")
            .or_else(|| trimmed.strip_prefix('v'))
            .unwrap_or(trimmed),
    };
    if normalized.eq_ignore_ascii_case("latest")
        || normalized == "*"
        || normalized.eq_ignore_ascii_case("x")
    {
        return Ok(found_version.is_some());
    }
    if runtime == lpm_runtime::detect::RuntimeKind::Node
        && normalized.to_ascii_lowercase().starts_with("lts/")
    {
        let Some(found) = found_version else {
            return Ok(false);
        };
        let single = [found.to_string()];
        return Ok(lpm_runtime::find_matching_installed(runtime, normalized, &single).is_some());
    }
    let range = lpm_semver::StrictVersionReq::parse(normalized)
        .map_err(|e| format!("invalid version range '{raw_spec}': {e}"))?;
    Ok(found_version
        .and_then(|v| lpm_semver::Version::parse(v).ok())
        .is_some_and(|v| range.matches(&v)))
}

/// Validate `devEngines.runtime` constraints against the effective script `PATH`.
///
/// Array entries follow npm's `checkDevEngines` alternative (OR) semantics:
/// if ANY entry is satisfied by the effective runtime, validation passes. Only
/// when EVERY entry fails does the last entry's `onFail` policy apply.
pub fn validate_dev_engine_runtime_constraints(
    project_dir: &Path,
    script_path: &std::ffi::OsStr,
    effective_node: Option<&lpm_runtime::effective::PathNodeResolution>,
    bun_versions: &mut PathBunVersionCache,
    json_output: bool,
) -> Result<(), LpmError> {
    let constraints = detect_dev_engine_runtime_constraints_with_workspace_root(project_dir)?;
    if !dev_engine_constraints_require_probe(&constraints) {
        return Ok(());
    }
    enforce_dev_engine_runtime_checks(
        project_dir,
        script_path,
        effective_node,
        bun_versions,
        &constraints,
        json_output,
    )
}

pub fn enforce_dev_engine_runtime_checks(
    project_dir: &Path,
    script_path: &std::ffi::OsStr,
    effective_node: Option<&lpm_runtime::effective::PathNodeResolution>,
    bun_versions: &mut PathBunVersionCache,
    constraints: &[lpm_runtime::detect::DetectedRuntimeVersion],
    json_output: bool,
) -> Result<(), LpmError> {
    if !dev_engine_constraints_require_probe(constraints) {
        return Ok(());
    }
    let mut cached_node: Option<Option<String>> =
        effective_node.map(|res| res.version().map(str::to_string));
    let mut cached_bun: Option<Option<String>> = None;
    let mut failures: Vec<(lpm_runtime::detect::RuntimeOnFail, String)> = Vec::new();

    for entry in constraints {
        let Some(on_fail) = entry.on_fail else {
            continue;
        };
        let found_version: Option<&str> = match entry.runtime {
            lpm_runtime::detect::RuntimeKind::Node => cached_node
                .get_or_insert_with(|| {
                    crate::engine_check::path_node_versions()
                        .resolve(project_dir, script_path)
                        .version()
                        .map(str::to_string)
                })
                .as_deref(),
            lpm_runtime::detect::RuntimeKind::Bun => cached_bun
                .get_or_insert_with(|| {
                    bun_versions
                        .resolve(project_dir, script_path)
                        .version()
                        .map(str::to_string)
                })
                .as_deref(),
        };
        let runtime_name = runtime_display_name(entry.runtime.as_str());
        match runtime_spec_matches_version(entry.runtime, &entry.spec, found_version) {
            Ok(true) => {
                // Any matching alternative satisfies `devEngines.runtime`.
                return Ok(());
            }
            Ok(false) => {
                let message = match found_version {
                    Some(version) => format!(
                        "{} requires {runtime_name} {}, but found {version}",
                        entry.source_label(),
                        entry.spec,
                    ),
                    None => format!(
                        "{} requires {runtime_name} {}, but {runtime_name} was not found on PATH",
                        entry.source_label(),
                        entry.spec,
                    ),
                };
                failures.push((on_fail, message));
            }
            Err(parse_err) => {
                let message = format!("{} ({runtime_name}): {parse_err}", entry.source_label());
                failures.push((on_fail, message));
            }
        }
    }

    let Some((last_policy, last_message)) = failures.last() else {
        return Ok(());
    };
    match last_policy {
        lpm_runtime::detect::RuntimeOnFail::Error
        | lpm_runtime::detect::RuntimeOnFail::Download => {
            Err(LpmError::Runtime(last_message.clone()))
        }
        lpm_runtime::detect::RuntimeOnFail::Warn => {
            if !json_output {
                for (_, msg) in &failures {
                    crate::output::warn(msg);
                }
            }
            Ok(())
        }
        lpm_runtime::detect::RuntimeOnFail::Ignore => Ok(()),
    }
}

/// Validate a project or workspace member while reusing probes for shared Node and Bun executables.
pub fn validate_runtime_with_cache_and_bun(
    project_dir: &Path,
    hint: &ManagedRuntimeHint,
    json_output: bool,
    node_versions: &mut PathNodeVersionCache,
    bun_versions: &mut PathBunVersionCache,
) -> Result<(), LpmError> {
    let constraints = detect_dev_engine_runtime_constraints_with_workspace_root(project_dir)?;
    validate_runtime_with_constraints_and_caches(
        project_dir,
        hint,
        json_output,
        node_versions,
        bun_versions,
        &constraints,
    )
}

fn validate_runtime_with_constraints_and_caches(
    project_dir: &Path,
    hint: &ManagedRuntimeHint,
    json_output: bool,
    node_versions: &mut PathNodeVersionCache,
    bun_versions: &mut PathBunVersionCache,
    constraints: &[lpm_runtime::detect::DetectedRuntimeVersion],
) -> Result<(), LpmError> {
    validate_runtime_with_constraints_and_caches_with_override(
        project_dir,
        hint,
        json_output,
        node_versions,
        bun_versions,
        constraints,
        false,
    )
}

fn validate_runtime_with_constraints_and_caches_with_override(
    project_dir: &Path,
    hint: &ManagedRuntimeHint,
    json_output: bool,
    node_versions: &mut PathNodeVersionCache,
    bun_versions: &mut PathBunVersionCache,
    constraints: &[lpm_runtime::detect::DetectedRuntimeVersion],
    no_engine_strict: bool,
) -> Result<(), LpmError> {
    validate_runtime_with_constraints_and_caches_with_override_and_context(
        project_dir,
        hint,
        json_output,
        node_versions,
        bun_versions,
        constraints,
        no_engine_strict,
        &crate::engine_check::PreloadedProjectContext::default(),
    )
}

#[allow(clippy::too_many_arguments)]
fn validate_runtime_with_constraints_and_caches_with_override_and_context(
    project_dir: &Path,
    hint: &ManagedRuntimeHint,
    json_output: bool,
    node_versions: &mut PathNodeVersionCache,
    bun_versions: &mut PathBunVersionCache,
    constraints: &[lpm_runtime::detect::DetectedRuntimeVersion],
    no_engine_strict: bool,
    context: &crate::engine_check::PreloadedProjectContext<'_>,
) -> Result<(), LpmError> {
    let requirements =
        crate::engine_check::resolve_execution_node_engine_requirements_with_context(
            project_dir,
            no_engine_strict,
            context,
        )?;
    let active_constraints: &[lpm_runtime::detect::DetectedRuntimeVersion] =
        if dev_engine_constraints_require_probe(constraints) {
            constraints
        } else {
            &[]
        };
    if requirements.is_empty() && active_constraints.is_empty() {
        return Ok(());
    }
    let script_path = lpm_runner::bin_path::build_path_with_bins_pre_resolved(project_dir, hint)?;
    let needs_node = !requirements.is_empty()
        || active_constraints
            .iter()
            .any(|entry| entry.runtime == lpm_runtime::detect::RuntimeKind::Node);
    let effective_node =
        needs_node.then(|| node_versions.resolve(project_dir, std::ffi::OsStr::new(&script_path)));
    if let Some(effective_node) = effective_node.as_ref() {
        for requirement in &requirements {
            crate::engine_check::enforce_resolved_node_requirement_for_run(
                requirement.required.clone(),
                requirement.engine_strict,
                requirement.source.clone(),
                effective_node.clone(),
                json_output,
            )?;
        }
    }
    enforce_dev_engine_runtime_checks(
        project_dir,
        std::ffi::OsStr::new(&script_path),
        effective_node.as_ref(),
        bun_versions,
        active_constraints,
        json_output,
    )
}

pub fn validate_runtime_requirements_with_cache_and_root_constraints(
    project_dir: &Path,
    hint: &ManagedRuntimeHint,
    json_output: bool,
    node_versions: &mut PathNodeVersionCache,
    bun_versions: &mut PathBunVersionCache,
    requirements: &[crate::engine_check::NodeEngineRequirement],
    root_constraints: &[lpm_runtime::detect::DetectedRuntimeVersion],
) -> Result<(), LpmError> {
    let own = lpm_runtime::detect::detect_dev_engine_runtime_constraints(project_dir, None)?;
    let constraints: &[lpm_runtime::detect::DetectedRuntimeVersion] = if own.is_empty() {
        root_constraints
    } else {
        &own
    };
    let active_constraints: &[lpm_runtime::detect::DetectedRuntimeVersion] =
        if dev_engine_constraints_require_probe(constraints) {
            constraints
        } else {
            &[]
        };
    if requirements.is_empty() && active_constraints.is_empty() {
        return Ok(());
    }
    let script_path = lpm_runner::bin_path::build_path_with_bins_pre_resolved(project_dir, hint)?;
    let needs_node = !requirements.is_empty()
        || active_constraints
            .iter()
            .any(|entry| entry.runtime == lpm_runtime::detect::RuntimeKind::Node);
    let effective_node =
        needs_node.then(|| node_versions.resolve(project_dir, std::ffi::OsStr::new(&script_path)));
    if let Some(effective_node) = effective_node.as_ref() {
        for requirement in requirements {
            crate::engine_check::enforce_resolved_node_requirement_for_run(
                requirement.required.clone(),
                requirement.engine_strict,
                requirement.source.clone(),
                effective_node.clone(),
                json_output,
            )?;
        }
    }
    enforce_dev_engine_runtime_checks(
        project_dir,
        std::ffi::OsStr::new(&script_path),
        effective_node.as_ref(),
        bun_versions,
        active_constraints,
        json_output,
    )
}

/// Merge workspace-root runtime pins for any runtime not explicitly selected
/// in `project_dir`, matching `lpm run` and `lpm test`.
pub fn inherit_workspace_root_runtimes(
    project_dir: &Path,
    mut detected: Vec<lpm_runtime::detect::DetectedRuntimeVersion>,
) -> Result<Vec<lpm_runtime::detect::DetectedRuntimeVersion>, LpmError> {
    let Some(root) = find_parent_workspace_root(project_dir) else {
        return Ok(detected);
    };
    for inherited in lpm_runtime::detect::detect_runtime_versions(&root)? {
        let selected_here = detected.iter().any(|own| own.runtime == inherited.runtime);
        if !selected_here {
            detected.push(inherited);
        }
    }
    Ok(detected)
}

/// Ensure already-detected managed runtimes for `project_dir`, lazily loading
/// `runtime-auto-download` config and lockfile `[runtimes]` pins when a download
/// is required.
pub fn ensure_detected_runtimes_for_project<'fut>(
    project_dir: &'fut Path,
    detected: Vec<lpm_runtime::detect::DetectedRuntimeVersion>,
) -> lpm_common::BoxFuture<'fut, Result<ManagedRuntimeHint, LpmError>> {
    Box::pin(async move {
        if !detected.iter().any(|entry| entry.is_runtime_selector()) {
            return Ok(ManagedRuntimeHint::Absent);
        }
        let locked_runtimes = load_locked_runtimes(project_dir)?;
        ensure_detected_runtimes_with_locked(
            project_dir,
            detected,
            &locked_runtimes,
            None,
            None,
            None,
        )
        .await
    })
}

pub fn ensure_detected_runtimes_with_locked<'fut>(
    project_dir: &'fut Path,
    detected: Vec<lpm_runtime::detect::DetectedRuntimeVersion>,
    locked_runtimes: &'fut std::collections::BTreeMap<
        lpm_runtime::detect::RuntimeKind,
        lpm_runtime::LockedRuntimePin,
    >,
    preloaded_constraints: Option<&'fut [lpm_runtime::detect::DetectedRuntimeVersion]>,
    node_versions: Option<&'fut mut PathNodeVersionCache>,
    bun_versions: Option<&'fut mut PathBunVersionCache>,
) -> lpm_common::BoxFuture<'fut, Result<ManagedRuntimeHint, LpmError>> {
    Box::pin(async move {
        let (hint, _) = ensure_detected_runtimes_inner(
            project_dir,
            detected,
            locked_runtimes,
            preloaded_constraints,
            None,
            None,
            node_versions,
            bun_versions,
        )
        .await?;
        Ok(hint)
    })
}

/// Ensure a workspace member's (or `lpm dev` service's) managed runtimes while
/// reusing the workspace root's already-resolved [`ManagedRuntimeHint`] and
/// inheriting root runtimes for any runtime whose selector was filtered out.
#[allow(clippy::too_many_arguments)]
pub fn ensure_member_runtimes_with_root<'fut>(
    member_dir: &'fut Path,
    root_dir: &'fut Path,
    detected: Vec<lpm_runtime::detect::DetectedRuntimeVersion>,
    root_hint: &'fut ManagedRuntimeHint,
    locked_runtimes: &'fut std::collections::BTreeMap<
        lpm_runtime::detect::RuntimeKind,
        lpm_runtime::LockedRuntimePin,
    >,
    root_constraints: Option<&'fut [lpm_runtime::detect::DetectedRuntimeVersion]>,
    path_boundary: Option<&'fut Path>,
    cached_root_selectors: &'fut mut Option<Vec<lpm_runtime::detect::DetectedRuntimeVersion>>,
    node_versions: &'fut mut PathNodeVersionCache,
    bun_versions: &'fut mut PathBunVersionCache,
) -> lpm_common::BoxFuture<'fut, Result<ManagedRuntimeHint, LpmError>> {
    Box::pin(async move {
        let owned_constraints;
        let effective_constraints: Option<&[lpm_runtime::detect::DetectedRuntimeVersion]> =
            if detected.iter().any(|entry| {
                matches!(
                    entry.source,
                    lpm_runtime::detect::VersionSource::DevEnginesRuntime
                )
            }) {
                let own =
                    lpm_runtime::detect::detect_dev_engine_runtime_constraints(member_dir, None)?;
                if !own.is_empty() {
                    owned_constraints = own;
                    Some(&owned_constraints)
                } else {
                    root_constraints
                }
            } else {
                None
            };
        // Before `filter_redundant_dev_engine_download_selectors` can put
        // `root_hint` onto a `--version` probe PATH, verify exact-version
        // checksums/sidecars on any candidate inherited bins when the member has
        // its own local `lpm.lock`. Version-mismatch checks are applied AFTER
        // resolution only to runtimes actually inherited from `root_hint` so
        // member `devEngines.runtime` overrides are never falsely rejected.
        let member_has_local_lock = member_dir.join(lpm_lockfile::LOCKFILE_NAME).is_file();
        if member_has_local_lock
            && !locked_runtimes.is_empty()
            && effective_constraints
                .is_some_and(|c| c.len() > 1 && dev_engine_constraints_require_probe(c))
        {
            let own_non_dev_runtimes: Vec<_> = detected
                .iter()
                .filter(|entry| {
                    !matches!(
                        entry.source,
                        lpm_runtime::detect::VersionSource::DevEnginesRuntime
                    ) && entry.is_runtime_selector()
                })
                .map(|entry| entry.runtime)
                .collect();
            verify_runtime_hint_checksums_if_pinned(
                &own_non_dev_runtimes,
                root_hint,
                locked_runtimes,
            )?;
        }
        let (member_hint, surviving_runtimes) = ensure_detected_runtimes_inner(
            member_dir,
            detected,
            locked_runtimes,
            effective_constraints,
            Some(root_hint),
            path_boundary,
            Some(node_versions),
            Some(bun_versions),
        )
        .await?;
        if member_has_local_lock && !locked_runtimes.is_empty() {
            verify_runtime_hint_against_locked(
                root_dir,
                &surviving_runtimes,
                root_hint,
                locked_runtimes,
                cached_root_selectors,
            )?;
        }
        Ok(member_hint.inherit_unselected_from(root_hint, &surviving_runtimes))
    })
}

#[allow(clippy::too_many_arguments)]
async fn ensure_detected_runtimes_inner(
    project_dir: &Path,
    detected: Vec<lpm_runtime::detect::DetectedRuntimeVersion>,
    locked_runtimes: &std::collections::BTreeMap<
        lpm_runtime::detect::RuntimeKind,
        lpm_runtime::LockedRuntimePin,
    >,
    preloaded_constraints: Option<&[lpm_runtime::detect::DetectedRuntimeVersion]>,
    preloaded_root_hint: Option<&ManagedRuntimeHint>,
    path_boundary: Option<&Path>,
    node_versions: Option<&mut PathNodeVersionCache>,
    bun_versions: Option<&mut PathBunVersionCache>,
) -> Result<(ManagedRuntimeHint, Vec<lpm_runtime::detect::RuntimeKind>), LpmError> {
    let mut warn_only = false;
    let detected = if detected.iter().any(|entry| {
        matches!(
            entry.source,
            lpm_runtime::detect::VersionSource::DevEnginesRuntime
        )
    }) {
        let owned_constraints;
        let constraints = match preloaded_constraints {
            Some(c) => c,
            None => {
                owned_constraints =
                    detect_dev_engine_runtime_constraints_with_workspace_root(project_dir)?;
                &owned_constraints
            }
        };
        warn_only = dev_engine_constraints_warn_only(constraints);
        let mut local_node;
        let node_cache = match node_versions {
            Some(cache) => cache,
            None => {
                local_node = crate::engine_check::path_node_versions();
                &mut local_node
            }
        };
        let mut local_bun;
        let bun_cache = match bun_versions {
            Some(cache) => cache,
            None => {
                local_bun = PathBunVersionCache::default();
                &mut local_bun
            }
        };
        filter_redundant_dev_engine_download_selectors(
            project_dir,
            detected,
            constraints,
            Some(locked_runtimes),
            preloaded_root_hint,
            path_boundary,
            node_cache,
            bun_cache,
        )?
    } else {
        detected
    };
    let mut surviving_runtimes: Vec<_> = detected
        .iter()
        .filter(|entry| entry.is_runtime_selector())
        .map(|entry| entry.runtime)
        .collect();
    if surviving_runtimes.is_empty() {
        return Ok((ManagedRuntimeHint::Absent, surviving_runtimes));
    }
    let warm_options = lpm_runtime::RuntimeEnsureOptions {
        allow_auto_download: true,
        locked_runtimes: locked_runtimes.clone(),
    };
    let (mut hint, skipped) = if let Some(statuses) =
        lpm_runtime::try_ensure_detected_runtimes_sync_with_options(&detected, &warm_options)
    {
        finalize_runtime_statuses_with_warn_fallback_inner(project_dir, statuses, warn_only)?
    } else {
        let options = lpm_runtime::RuntimeEnsureOptions {
            allow_auto_download: load_allow_auto_download()?,
            locked_runtimes: warm_options.locked_runtimes.clone(),
        };
        let statuses = lpm_runtime::ensure_detected_runtimes_with_options(detected, &options).await;
        finalize_runtime_statuses_with_warn_fallback_inner(project_dir, statuses, warn_only)?
    };
    surviving_runtimes.retain(|rt| !skipped.contains(rt));
    // On direct member runs where a warn-only `devEngines.runtime` download
    // selector failed and was skipped, still inherit any workspace-root
    // non-devEngines pin for that runtime rather than dropping back to system PATH.
    if preloaded_root_hint.is_none()
        && !skipped.is_empty()
        && let Some(ws_root) = find_parent_workspace_root(project_dir)
        && let Ok(root_selectors) = lpm_runtime::detect::detect_runtime_versions(&ws_root)
    {
        let fallback_selectors: Vec<_> = root_selectors
            .into_iter()
            .filter(|entry| {
                !matches!(
                    entry.source,
                    lpm_runtime::detect::VersionSource::DevEnginesRuntime
                ) && entry.is_runtime_selector()
                    && skipped.contains(&entry.runtime)
                    && !surviving_runtimes.contains(&entry.runtime)
            })
            .collect();
        if !fallback_selectors.is_empty() {
            let inherited_statuses = if let Some(statuses) =
                lpm_runtime::try_ensure_detected_runtimes_sync_with_options(
                    &fallback_selectors,
                    &warm_options,
                ) {
                statuses
            } else {
                let options = lpm_runtime::RuntimeEnsureOptions {
                    allow_auto_download: load_allow_auto_download()?,
                    locked_runtimes: warm_options.locked_runtimes,
                };
                lpm_runtime::ensure_detected_runtimes_with_options(fallback_selectors, &options)
                    .await
            };
            let (inherited_hint, _) = finalize_runtime_statuses_with_warn_fallback_inner(
                project_dir,
                inherited_statuses,
                false,
            )?;
            hint = hint.inherit_unselected_from(&inherited_hint, &surviving_runtimes);
        }
    }
    Ok((hint, surviving_runtimes))
}

fn install_hash_platform_matches_host(
    recorded_platform: &str,
    host_os: &str,
    host_cpu: &str,
) -> bool {
    let slash_prefix = format!("{host_os}/{host_cpu}");
    if recorded_platform == slash_prefix
        || recorded_platform
            .strip_prefix(&slash_prefix)
            .is_some_and(|rest| rest.starts_with('/'))
    {
        return true;
    }
    let dash_prefix = format!("{host_os}-{host_cpu}");
    recorded_platform == dash_prefix
        || recorded_platform
            .strip_prefix(&dash_prefix)
            .is_some_and(|rest| rest.starts_with('-'))
}

fn warn_if_installed_node_platform_differs_from_install_hash(project_dir: &Path, version: &str) {
    let Ok(cached_state) = lpm_common::read_text_file_capped(
        &project_dir.join(".lpm/install-hash"),
        lpm_common::STATE_FILE_SIZE_CAP_BYTES,
    ) else {
        return;
    };
    let Some(recorded_platform) = cached_state
        .lines()
        .find_map(|line| line.strip_prefix("p:"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return;
    };
    let host_os = lpm_common::platform::host_npm_os();
    let host_cpu = lpm_common::platform::host_npm_cpu();
    if !install_hash_platform_matches_host(recorded_platform, host_os, host_cpu) {
        install_ui::warn_line(crate::install_ui::terminal_line!(
            "Auto-installed Node {} targets {}/{}, but node_modules was installed for {}. Run `lpm install` to reinstall platform-specific dependencies.",
            version,
            host_os,
            host_cpu,
            recorded_platform,
        ));
    }
}

fn finalize_runtime_statuses_with_warn_fallback_inner(
    project_dir: &Path,
    statuses: Vec<lpm_runtime::RuntimeStatus>,
    dev_engines_warn_only: bool,
) -> Result<(ManagedRuntimeHint, Vec<lpm_runtime::detect::RuntimeKind>), LpmError> {
    if statuses.is_empty() {
        return Ok((ManagedRuntimeHint::Absent, Vec::new()));
    }

    let mut bin_dirs = Vec::with_capacity(statuses.len());
    let mut skipped_warn_runtimes = Vec::new();
    for status in statuses {
        match status {
            lpm_runtime::RuntimeStatus::Ready {
                runtime,
                version,
                source,
                bin_dir,
            } => {
                install_ui::phase_line(crate::install_ui::terminal_line!(
                    "Using {} {} ({})",
                    runtime_display_name(runtime.as_str()),
                    install_ui::status_ok(&version),
                    install_ui::dim(&format!("from {source}"))
                ));
                bin_dirs.push(ManagedRuntimeBin {
                    runtime,
                    version,
                    bin_dir,
                });
            }
            lpm_runtime::RuntimeStatus::Installed {
                runtime,
                version,
                source,
                bin_dir,
            } => {
                if runtime == lpm_runtime::detect::RuntimeKind::Node {
                    lpm_runtime::effective_runtime::invalidate_effective_runtime_cache();
                    warn_if_installed_node_platform_differs_from_install_hash(
                        project_dir,
                        &version,
                    );
                }
                install_ui::done_line(crate::install_ui::terminal_line!(
                    "Auto-installed {} {} (from {})",
                    runtime_display_name(runtime.as_str()),
                    install_ui::status_ok(&version),
                    source,
                ));
                bin_dirs.push(ManagedRuntimeBin {
                    runtime,
                    version,
                    bin_dir,
                });
            }
            lpm_runtime::RuntimeStatus::NotInstalled {
                runtime,
                spec,
                source,
            } => {
                install_ui::warn_line(crate::install_ui::terminal_line!(
                    "{} requires {} {}, but it's not installed. Using the first {} on script PATH.",
                    source,
                    runtime_display_name(runtime.as_str()),
                    install_ui::yellow(&spec),
                    runtime_display_name(runtime.as_str()),
                ));
                install_ui::detail_line(crate::install_ui::terminal_line!(
                    "    {} {}",
                    install_ui::dim("Run:"),
                    install_ui::yellow(&format!("lpm use {}@{spec}", runtime.as_str())),
                ));
            }
            lpm_runtime::RuntimeStatus::UnsupportedPlatform {
                runtime,
                spec,
                source,
                reason,
            } => {
                install_ui::warn_line(crate::install_ui::terminal_line!(
                    "{} requires {} {}, but managed downloads are unavailable on this platform ({}). Using the first {} on script PATH.",
                    source,
                    runtime_display_name(runtime.as_str()),
                    install_ui::yellow(&spec),
                    reason,
                    runtime_display_name(runtime.as_str()),
                ));
            }
            lpm_runtime::RuntimeStatus::InvalidSpec {
                runtime,
                spec,
                source,
                reason,
            } => {
                install_ui::warn_line(crate::install_ui::terminal_line!(
                    "{} specifies {} {} ({}). Using the first {} on script PATH.",
                    source,
                    runtime_display_name(runtime.as_str()),
                    install_ui::yellow(&spec),
                    reason,
                    runtime_display_name(runtime.as_str()),
                ));
            }
            lpm_runtime::RuntimeStatus::Failed {
                runtime,
                spec,
                source,
                reason,
                is_security_error,
            } => {
                if dev_engines_warn_only
                    && source.starts_with("package.json > devEngines.runtime")
                    && !is_security_error
                {
                    // Final `devEngines.runtime` policy is `warn`, so let
                    // downstream validation emit the warning without aborting,
                    // and allow workspace root inheritance for this runtime.
                    skipped_warn_runtimes.push(runtime);
                    continue;
                }
                return Err(LpmError::Runtime(format!(
                    "{source} requires {} {spec}: {reason}",
                    runtime_display_name(runtime.as_str()),
                )));
            }
        }
    }

    let hint = match bin_dirs.len() {
        0 => ManagedRuntimeHint::Absent,
        _ => ManagedRuntimeHint::Resolved(bin_dirs),
    };
    Ok((hint, skipped_warn_runtimes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workspace_with_root_pins(root_pins: &str, member_pins: Option<&str>) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(dir.path().join("lpm.json"), root_pins).unwrap();
        let member = dir.path().join("packages/web");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(member.join("package.json"), r#"{"name":"web"}"#).unwrap();
        if let Some(pins) = member_pins {
            std::fs::write(member.join("lpm.json"), pins).unwrap();
        }
        dir
    }

    fn selected_specs(project: &Path) -> Vec<(lpm_runtime::detect::RuntimeKind, String)> {
        let mut specs: Vec<_> = detect_runtime_selectors_with_workspace_root(project)
            .unwrap()
            .into_iter()
            .filter(|entry| entry.is_runtime_selector())
            .map(|entry| (entry.runtime, entry.spec))
            .collect();
        specs.sort_by_key(|(runtime, _)| format!("{runtime:?}"));
        specs
    }

    #[test]
    fn a_member_inherits_the_workspace_root_runtime_pins() {
        let dir = workspace_with_root_pins(r#"{"runtime":{"node":"22.12.0"}}"#, None);

        assert_eq!(
            selected_specs(&dir.path().join("packages/web")),
            vec![(
                lpm_runtime::detect::RuntimeKind::Node,
                "22.12.0".to_string()
            )]
        );
    }

    #[test]
    fn a_member_pin_overrides_only_its_own_runtime() {
        let dir = workspace_with_root_pins(
            r#"{"runtime":{"node":"22.12.0","bun":"1.2.0"}}"#,
            Some(r#"{"runtime":{"node":"20.18.0"}}"#),
        );

        assert_eq!(
            selected_specs(&dir.path().join("packages/web")),
            vec![
                (lpm_runtime::detect::RuntimeKind::Bun, "1.2.0".to_string()),
                (
                    lpm_runtime::detect::RuntimeKind::Node,
                    "20.18.0".to_string()
                ),
            ]
        );
    }

    #[test]
    fn standalone_root_selector_enforces_service_local_lock_version_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"standalone-dev","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(dir.path().join(".nvmrc"), "22\n").unwrap();
        let root_hint = ManagedRuntimeHint::Resolved(vec![ManagedRuntimeBin {
            runtime: lpm_runtime::detect::RuntimeKind::Node,
            version: "22.14.0".to_string(),
            bin_dir: dir.path().join("fake-bin"),
        }]);
        let mut service_locked = std::collections::BTreeMap::new();
        service_locked.insert(
            lpm_runtime::detect::RuntimeKind::Node,
            lpm_runtime::LockedRuntimePin {
                version: "22.12.0".to_string(),
                checksums: std::collections::BTreeMap::new(),
            },
        );
        let mut cached_root_selectors = None;
        let err = verify_runtime_hint_against_locked(
            dir.path(),
            &[],
            &root_hint,
            &service_locked,
            &mut cached_root_selectors,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("22.12.0") && err.to_string().contains("22.14.0"),
            "standalone dev root must enforce service-local version mismatch against root .nvmrc, got: {err}"
        );
    }

    #[test]
    fn selector_spec_provably_satisfies_constraint_proves_ranges_and_rejects_non_convex_disjunctions()
     {
        let node = lpm_runtime::detect::RuntimeKind::Node;
        let bun = lpm_runtime::detect::RuntimeKind::Bun;
        assert!(selector_spec_provably_satisfies_constraint(
            node, "^22", ">=20.0.0", None
        ));
        assert!(selector_spec_provably_satisfies_constraint(
            node, "^22.1.0", ">=22.0.0", None
        ));
        assert!(selector_spec_provably_satisfies_constraint(
            node, "~22", ">=20.0.0", None
        ));
        assert!(selector_spec_provably_satisfies_constraint(
            node, "~>22", ">=20.0.0", None
        ));
        assert!(selector_spec_provably_satisfies_constraint(
            node, "~>22.1.0", ">=20.0.0", None
        ));
        assert!(selector_spec_provably_satisfies_constraint(
            node, "=22.1.0", ">=22.0.0", None
        ));
        assert!(selector_spec_provably_satisfies_constraint(
            bun,
            "bun-v1.1.0",
            ">=1.0.0",
            None
        ));
        assert!(!selector_spec_provably_satisfies_constraint(
            node, "^22", "^20.0.0", None
        ));
        assert!(!selector_spec_provably_satisfies_constraint(
            node, "~22", "^20.0.0", None
        ));
        assert!(!selector_spec_provably_satisfies_constraint(
            node, "~>22.1.0", ">=22.2.0", None
        ));
        // Non-convex disjunctions must not be assumed convex from endpoints alone.
        assert!(!selector_spec_provably_satisfies_constraint(
            node,
            "22",
            "<22.1.0 || >=22.16.0",
            None
        ));
        // When a lockfile pins an exact matching version, evaluate that version directly.
        let pin_gap = lpm_runtime::LockedRuntimePin {
            version: "22.14.0".to_string(),
            checksums: std::collections::BTreeMap::new(),
        };
        assert!(!selector_spec_provably_satisfies_constraint(
            node,
            "22",
            "<22.1.0 || >=22.16.0",
            Some(&pin_gap)
        ));
        let pin_ok = lpm_runtime::LockedRuntimePin {
            version: "22.16.0".to_string(),
            checksums: std::collections::BTreeMap::new(),
        };
        assert!(selector_spec_provably_satisfies_constraint(
            node,
            "22",
            "<22.1.0 || >=22.16.0",
            Some(&pin_ok)
        ));
    }

    #[test]
    fn rebuild_runtime_statuses_propagate_security_errors_and_quietly_fall_back_when_uninstalled() {
        let not_installed = finalize_rebuild_runtime_statuses(vec![
            lpm_runtime::RuntimeStatus::NotInstalled {
                runtime: lpm_runtime::detect::RuntimeKind::Node,
                spec: "22.12.0".into(),
                source: ".nvmrc".into(),
            },
            lpm_runtime::RuntimeStatus::Failed {
                runtime: lpm_runtime::detect::RuntimeKind::Bun,
                spec: "1.2.0".into(),
                source: "package.json > devEngines.runtime".into(),
                reason: "runtime-auto-download is disabled in config.toml".into(),
                is_security_error: false,
            },
        ])
        .expect("uninstalled or non-security unavailable runtimes must fall back quietly");
        assert!(matches!(not_installed, ManagedRuntimeHint::Absent));

        let err = finalize_rebuild_runtime_statuses(vec![
            lpm_runtime::RuntimeStatus::Ready {
                runtime: lpm_runtime::detect::RuntimeKind::Bun,
                version: "1.2.0".into(),
                source: "lpm.json".into(),
                bin_dir: std::path::PathBuf::from("/fake/bun/bin"),
            },
            lpm_runtime::RuntimeStatus::Failed {
                runtime: lpm_runtime::detect::RuntimeKind::Node,
                spec: "22.12.0".into(),
                source: ".nvmrc".into(),
                reason: "checksum mismatch against lpm.lock".into(),
                is_security_error: true,
            },
        ])
        .expect_err("lockfile runtime checksum mismatch must abort rebuild");
        assert!(
            err.to_string().contains("checksum mismatch"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn resolve_managed_runtimes_for_rebuild_propagates_selector_and_lockfile_errors_and_skips_uninstalled()
     {
        let missing_rt = tempfile::tempdir().unwrap();
        std::fs::write(
            missing_rt.path().join("package.json"),
            r#"{"name":"app","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(missing_rt.path().join(".nvmrc"), "99.99.99\n").unwrap();
        let hint = resolve_managed_runtimes_for_rebuild(missing_rt.path())
            .expect("uninstalled runtime must fall back without downloading");
        assert!(matches!(hint, ManagedRuntimeHint::Absent));

        let bad_lock = tempfile::tempdir().unwrap();
        std::fs::write(
            bad_lock.path().join("package.json"),
            r#"{"name":"app","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(bad_lock.path().join(".nvmrc"), "22.12.0\n").unwrap();
        std::fs::write(
            bad_lock.path().join("lpm.lock"),
            "[runtimes.node]\nversion = [not valid toml\n",
        )
        .unwrap();
        assert!(
            resolve_managed_runtimes_for_rebuild(bad_lock.path()).is_err(),
            "corrupt lpm.lock must propagate instead of silently falling back to PATH"
        );

        let bad_selector = tempfile::tempdir().unwrap();
        std::fs::write(
            bad_selector.path().join("package.json"),
            r#"{"name":"app","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(bad_selector.path().join("lpm.json"), "{invalid json").unwrap();
        assert!(
            resolve_managed_runtimes_for_rebuild(bad_selector.path()).is_err(),
            "invalid lpm.json runtime config must propagate instead of silently falling back"
        );
    }

    #[test]
    fn inherit_workspace_root_runtimes_inherits_root_node_pin_unless_member_overrides() {
        let ws = tempfile::tempdir().unwrap();
        let member = ws.path().join("apps/web");
        let override_member = ws.path().join("apps/api");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::create_dir_all(&override_member).unwrap();
        std::fs::write(
            ws.path().join("package.json"),
            r#"{"name":"ws","private":true,"workspaces":["apps/*"]}"#,
        )
        .unwrap();
        std::fs::write(ws.path().join("lpm.json"), r#"{"runtime":{"node":"22"}}"#).unwrap();
        std::fs::write(
            member.join("package.json"),
            r#"{"name":"web","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            override_member.join("package.json"),
            r#"{"name":"api","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            override_member.join("lpm.json"),
            r#"{"runtime":{"node":"20"}}"#,
        )
        .unwrap();

        let web_own = lpm_runtime::detect::detect_runtime_versions(&member).unwrap();
        let web_merged = inherit_workspace_root_runtimes(&member, web_own).unwrap();
        let web_node = web_merged
            .iter()
            .find(|entry| entry.runtime == lpm_runtime::detect::RuntimeKind::Node)
            .expect("workspace member without local pin must inherit root Node pin");
        assert_eq!(web_node.spec, "22");

        let api_own = lpm_runtime::detect::detect_runtime_versions(&override_member).unwrap();
        let api_merged = inherit_workspace_root_runtimes(&override_member, api_own).unwrap();
        let api_node = api_merged
            .iter()
            .find(|entry| entry.runtime == lpm_runtime::detect::RuntimeKind::Node)
            .expect("workspace member with local pin must keep its own Node pin");
        assert_eq!(api_node.spec, "20");

        // An unlisted subproject with its own authoritative lockfile that omits
        // `[runtimes]` must not silently inherit the parent workspace's lockfile pin.
        let standalone = ws.path().join("tools/standalone");
        std::fs::create_dir_all(&standalone).unwrap();
        std::fs::write(
            ws.path().join("lpm.lock"),
            "version = 1\n\n[runtimes.node]\nversion = \"22.12.0\"\n",
        )
        .unwrap();
        std::fs::write(
            standalone.join("package.json"),
            r#"{"name":"standalone","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(standalone.join("lpm.lock"), "version = 1\n").unwrap();
        let locked = load_locked_runtimes(&standalone).unwrap();
        assert!(
            locked.is_empty(),
            "authoritative empty member lockfile must not fall back to parent workspace lockfile: {locked:?}"
        );
    }

    #[test]
    fn install_hash_platform_matches_host_distinguishes_rosetta_x64_from_arm64() {
        assert!(install_hash_platform_matches_host(
            "darwin/arm64/none",
            "darwin",
            "arm64"
        ));
        assert!(install_hash_platform_matches_host(
            "linux/x64/glibc",
            "linux",
            "x64"
        ));
        assert!(!install_hash_platform_matches_host(
            "darwin/x64/none",
            "darwin",
            "arm64"
        ));
        assert!(!install_hash_platform_matches_host(
            "linux/arm64/musl",
            "linux",
            "x64"
        ));
    }
}
