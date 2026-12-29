use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use lpm_common::LpmError;
use lpm_lockfile::Lockfile;
use lpm_registry::RegistryClient;
use lpm_resolver::{CanonicalKey, NpmVersion, PreferredVersionMap, PreferredVersionSet};
use serde::Serialize;

use crate::cli::args::{DedupeArgs, DedupeStrategyCli};
use crate::commands::config::GlobalConfig;
use crate::commands::install::{
    DedupeInstallOptions, FrozenLockfileMode, InstallCallerContext, InstallOmitPolicy,
    InstallOutputMode, RecursiveInstallOptions,
};
use crate::output;

#[derive(Debug, Clone, Serialize)]
struct CollapsedPackage {
    name: String,
    from_versions: Vec<String>,
    to_versions: Vec<String>,
}

struct DedupeSummary {
    success: bool,
    strategy: &'static str,
    mode: &'static str,
    changed: bool,
    already_deduplicated: bool,
    packages_before: usize,
    packages_after: usize,
    removed_instances: usize,
    duplicate_packages_before: usize,
    duplicate_packages_after: usize,
    collapsed: Vec<CollapsedPackage>,
    updated_lockfile: bool,
    linked_node_modules: bool,
    duration_ms: u64,
}

impl DedupeSummary {
    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "success": self.success,
            "strategy": self.strategy,
            "mode": self.mode,
            "changed": self.changed,
            "already_deduplicated": self.already_deduplicated,
            "packages_before": self.packages_before,
            "packages_after": self.packages_after,
            "removed_instances": self.removed_instances,
            "duplicate_packages_before": self.duplicate_packages_before,
            "duplicate_packages_after": self.duplicate_packages_after,
            "collapsed_count": self.collapsed.len(),
            "collapsed": self.collapsed,
            "updated_lockfile": self.updated_lockfile,
            "linked_node_modules": self.linked_node_modules,
            "duration_ms": self.duration_ms,
        })
    }
}

fn strategy_str(strategy: DedupeStrategyCli) -> &'static str {
    match strategy {
        DedupeStrategyCli::Locked => "locked",
        DedupeStrategyCli::Highest => "highest",
    }
}

fn mode_str(args: &DedupeArgs) -> &'static str {
    if args.check {
        "check"
    } else if args.dry_run {
        "dry-run"
    } else if args.lockfile_only {
        "lockfile-only"
    } else {
        "apply"
    }
}

fn is_registry_locked_package(pkg: &lpm_lockfile::LockedPackage) -> bool {
    pkg.source
        .as_deref()
        .is_none_or(|raw| raw.starts_with("registry+"))
}

fn lockfile_package_iter(
    lockfile: &Lockfile,
) -> impl Iterator<Item = &lpm_lockfile::LockedPackage> {
    let use_workspace = !lockfile.workspace_packages.is_empty();
    lockfile
        .workspace_packages
        .values()
        .filter(move |_| use_workspace)
        .chain(lockfile.packages.iter().filter(move |_| !use_workspace))
}

fn distinct_package_version_count(lockfile: &Lockfile) -> usize {
    let mut seen: HashSet<(&str, &str, Option<&str>)> = HashSet::new();
    for pkg in lockfile_package_iter(lockfile) {
        seen.insert((
            pkg.name.as_str(),
            pkg.version.as_str(),
            pkg.source.as_deref(),
        ));
    }
    seen.len()
}

fn has_registry_duplicates(lockfile: &Lockfile) -> bool {
    let mut first_version_by_name: HashMap<&str, &str> = HashMap::new();
    for pkg in lockfile_package_iter(lockfile) {
        if !is_registry_locked_package(pkg) {
            continue;
        }
        if let Some(&prev) = first_version_by_name.get(pkg.name.as_str()) {
            if prev != pkg.version.as_str() {
                return true;
            }
        } else {
            first_version_by_name.insert(pkg.name.as_str(), pkg.version.as_str());
        }
    }
    false
}

fn registry_versions_by_name(lockfile: &Lockfile) -> BTreeMap<String, Vec<String>> {
    let mut by_name: BTreeMap<String, BTreeSet<NpmVersion>> = BTreeMap::new();
    let mut raw_fallback: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for pkg in lockfile_package_iter(lockfile) {
        if !is_registry_locked_package(pkg) {
            continue;
        }
        if let Ok(parsed) = NpmVersion::parse(&pkg.version) {
            by_name.entry(pkg.name.clone()).or_default().insert(parsed);
        } else {
            raw_fallback
                .entry(pkg.name.clone())
                .or_default()
                .insert(pkg.version.clone());
        }
    }
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, versions) in by_name {
        let sorted: Vec<String> = versions.into_iter().rev().map(|v| v.to_string()).collect();
        out.insert(name, sorted);
    }
    for (name, versions) in raw_fallback {
        out.entry(name).or_default().extend(versions);
    }
    out
}

fn build_preferred_versions(lockfile: &Lockfile) -> PreferredVersionSet {
    let mut preferred: PreferredVersionMap = PreferredVersionMap::default();
    for pkg in lockfile_package_iter(lockfile) {
        if !is_registry_locked_package(pkg) {
            continue;
        }
        if let Ok(parsed) = NpmVersion::parse(&pkg.version) {
            preferred
                .entry(CanonicalKey::from_dep_name(&pkg.name))
                .or_default()
                .push(parsed);
        }
    }
    for versions in preferred.values_mut() {
        versions.sort_unstable_by(|a, b| b.cmp(a));
        versions.dedup();
    }
    PreferredVersionSet::new(preferred)
}

fn package_has_patches_or_local_file_deps(pkg: &lpm_workspace::PackageJson) -> bool {
    if pkg
        .lpm
        .as_ref()
        .is_some_and(|lpm| !lpm.patched_dependencies.is_empty())
    {
        return true;
    }
    pkg.dependencies
        .values()
        .chain(pkg.dev_dependencies.values())
        .chain(pkg.optional_dependencies.values())
        .any(|spec| spec.starts_with("file:"))
}

fn lockfile_matches_current_manifests(
    project_dir: &Path,
    workspace: Option<&lpm_workspace::Workspace>,
    standalone_pkg: Option<&lpm_workspace::PackageJson>,
    lockfile: &Lockfile,
    global: &GlobalConfig,
) -> bool {
    if lockfile.metadata.lockfile_version != lpm_lockfile::LOCKFILE_VERSION {
        return false;
    }
    let global_auto_install_peers = global.get_bool("auto-install-peers");
    if let Some(ws) = workspace {
        if package_has_patches_or_local_file_deps(&ws.root_package) {
            return false;
        }
        let Ok(mode_base) = crate::resolution_mode_config::WorkspaceResolutionModeBase::load(
            &ws.root,
            Some(&ws.root_package),
            None,
            Some(global),
        ) else {
            return false;
        };
        let mut expected_importers = BTreeSet::new();
        expected_importers.insert(".".to_string());
        let Some(root_locked) = lockfile.importers.get(".") else {
            return false;
        };
        if !crate::commands::install::importer_matches_manifest_preflight(
            ".",
            &ws.root,
            &ws.root_package,
            &ws.root_package,
            Some(ws),
            root_locked,
            lockfile.metadata.scoped_peers || root_locked.scoped_peers,
            global_auto_install_peers,
            mode_base.root_resolution_mode(),
        ) {
            return false;
        }
        for member in &ws.members {
            if package_has_patches_or_local_file_deps(&member.package) {
                return false;
            }
            let importer = member
                .path
                .strip_prefix(&ws.root)
                .ok()
                .map(|rel| rel.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            if importer.is_empty() {
                return false;
            }
            let Some(locked) = lockfile.importers.get(&importer) else {
                return false;
            };
            let Ok(member_mode) = mode_base.resolve_for_member(&member.path, Some(&member.package))
            else {
                return false;
            };
            if !crate::commands::install::importer_matches_manifest_preflight(
                &importer,
                &member.path,
                &member.package,
                &ws.root_package,
                Some(ws),
                locked,
                lockfile.metadata.scoped_peers || locked.scoped_peers,
                global_auto_install_peers,
                member_mode,
            ) {
                return false;
            }
            expected_importers.insert(importer);
        }
        lockfile.importers.len() == expected_importers.len()
    } else {
        let Some(pkg) = standalone_pkg else {
            return false;
        };
        if package_has_patches_or_local_file_deps(pkg) {
            return false;
        }
        let Some(locked) = lockfile.importers.get(".") else {
            return false;
        };
        let Ok(resolution_mode) = crate::resolution_mode_config::resolve_resolution_mode(
            project_dir,
            Some(pkg),
            None,
            None,
            Some(global),
        ) else {
            return false;
        };
        lockfile.importers.len() == 1
            && crate::commands::install::importer_matches_manifest_preflight(
                ".",
                project_dir,
                pkg,
                pkg,
                None,
                locked,
                lockfile.metadata.scoped_peers || locked.scoped_peers,
                global_auto_install_peers,
                resolution_mode,
            )
    }
}

fn has_active_policy_requiring_full_check(
    project_dir: &Path,
    workspace: Option<&lpm_workspace::Workspace>,
    standalone_pkg: Option<&lpm_workspace::PackageJson>,
    global: &GlobalConfig,
) -> bool {
    if std::env::var_os("LPM_BEFORE").is_some_and(|v| !v.is_empty()) {
        return true;
    }
    let check_release_age = |dir: &Path, pkg: Option<&lpm_workspace::PackageJson>| {
        let resolved = crate::release_age_config::ReleaseAgeResolver::resolve_config_with_context(
            global,
            pkg,
            dir,
            None,
            &[],
            true,
        );
        resolved.is_err() || resolved.is_ok_and(|cfg| cfg.minimum_release_age_secs > 0)
    };
    let check_strict_peers = |pkg: Option<&lpm_workspace::PackageJson>| {
        pkg.and_then(|p| p.lpm.as_ref())
            .and_then(|lpm| lpm.strict_peer_dependencies)
            .or_else(|| global.get_bool("strict-peer-dependencies"))
            .unwrap_or(false)
    };

    if let Some(ws) = workspace {
        if check_release_age(&ws.root, Some(&ws.root_package))
            || check_strict_peers(Some(&ws.root_package))
        {
            return true;
        }
        for member in &ws.members {
            if check_release_age(&member.path, Some(&member.package))
                || check_strict_peers(Some(&member.package))
            {
                return true;
            }
        }
    } else if check_release_age(project_dir, standalone_pkg) || check_strict_peers(standalone_pkg) {
        return true;
    }

    let policy_dir = workspace.map_or(project_dir, |ws| ws.root.as_path());
    let Ok(effective_posture) = crate::security_approval::load_effective_authorized_posture()
    else {
        return true;
    };
    let trust = crate::trust_policy_config::resolve_runtime_trust_policy_config_with_effective(
        &effective_posture,
        global,
        policy_dir,
        true,
    );
    if trust.is_err() || trust.is_ok_and(|cfg| cfg.mode.is_no_downgrade()) {
        return true;
    }
    let exotic = crate::exotic_subdeps_config::resolve_runtime_block_exotic_subdeps_with_effective(
        &effective_posture,
        global,
        policy_dir,
        true,
    );
    if exotic.is_err() {
        return true;
    }
    !matches!(
        crate::commands::install::policy_extensions::load_policy_extension_configs(global),
        Ok(configs) if configs.is_empty()
    )
}

#[allow(clippy::too_many_arguments)]
fn summarize_diff(
    old_lockfile: &Lockfile,
    new_lockfile: &Lockfile,
    strategy: DedupeStrategyCli,
    args: &DedupeArgs,
    updated_lockfile: bool,
    linked_node_modules: bool,
    duration_ms: u64,
) -> DedupeSummary {
    let packages_before = distinct_package_version_count(old_lockfile);
    let packages_after = distinct_package_version_count(new_lockfile);

    let old_versions = registry_versions_by_name(old_lockfile);
    let new_versions = registry_versions_by_name(new_lockfile);
    let duplicate_packages_before = old_versions.values().filter(|v| v.len() > 1).count();
    let duplicate_packages_after = new_versions.values().filter(|v| v.len() > 1).count();

    let mut collapsed = Vec::new();
    for (name, from_versions) in &old_versions {
        let to_slice = new_versions.get(name).map_or(&[][..], Vec::as_slice);
        if from_versions.as_slice() != to_slice {
            collapsed.push(CollapsedPackage {
                name: name.clone(),
                from_versions: from_versions.clone(),
                to_versions: to_slice.to_vec(),
            });
        }
    }
    for (name, to_versions) in &new_versions {
        if !old_versions.contains_key(name) {
            collapsed.push(CollapsedPackage {
                name: name.clone(),
                from_versions: Vec::new(),
                to_versions: to_versions.clone(),
            });
        }
    }
    collapsed.sort_by(|a, b| a.name.cmp(&b.name));

    let changed = old_lockfile != new_lockfile;
    let removed_instances = packages_before.saturating_sub(packages_after);
    let check_failed = args.check && changed;

    DedupeSummary {
        success: !check_failed,
        strategy: strategy_str(strategy),
        mode: mode_str(args),
        changed,
        already_deduplicated: !changed,
        packages_before,
        packages_after,
        removed_instances,
        duplicate_packages_before,
        duplicate_packages_after,
        collapsed,
        updated_lockfile,
        linked_node_modules,
        duration_ms,
    }
}

fn print_human_summary(summary: &DedupeSummary) {
    if !summary.changed {
        output::success(&format!(
            "Already deduplicated ({} packages, {} duplicates, {}ms)",
            summary.packages_after, summary.duplicate_packages_after, summary.duration_ms
        ));
        return;
    }

    let action = match summary.mode {
        "check" => "Deduplication needed",
        "dry-run" => "Would deduplicate",
        "lockfile-only" => "Deduplicated lockfile",
        _ => "Deduplicated",
    };
    output::info(&format!(
        "{action} ({} -> {} packages, {} removed, strategy: {})",
        summary.packages_before,
        summary.packages_after,
        summary.removed_instances,
        summary.strategy
    ));
    for item in &summary.collapsed {
        let from = if item.from_versions.is_empty() {
            "(none)".to_string()
        } else {
            item.from_versions.join(", ")
        };
        let to = if item.to_versions.is_empty() {
            "(removed)".to_string()
        } else {
            item.to_versions.join(", ")
        };
        eprintln!(
            "  {} : {} -> {}",
            lpm_common::sanitize_for_terminal(&item.name),
            lpm_common::sanitize_for_terminal(&from),
            lpm_common::sanitize_for_terminal(&to),
        );
    }
    if summary.mode == "check" {
        output::warn("Run `lpm dedupe` to update lpm.lock.");
    }
}

pub(crate) async fn run(
    client: &RegistryClient,
    project_dir: &Path,
    args: DedupeArgs,
    json_output: bool,
) -> Result<(), LpmError> {
    let started = Instant::now();
    let workspace = lpm_workspace::discover_workspace(project_dir)
        .map_err(|error| LpmError::Workspace(format!("workspace discovery failed: {error}")))?
        .map(Arc::new);
    let target_root = workspace
        .as_ref()
        .map_or_else(|| project_dir.to_path_buf(), |ws| ws.root.clone());
    let output_mode = if args.check || args.dry_run {
        InstallOutputMode::CaptureOnly
    } else if args.lockfile_only {
        InstallOutputMode::LockfileOnly
    } else {
        InstallOutputMode::Full
    };

    let execute = async {
        let lockfile_path = target_root.join(lpm_lockfile::LOCKFILE_NAME);
        if !lockfile_path.is_file() {
            return Err(LpmError::Lockfile(format!(
                "no {} found in {}; run `lpm install` first",
                lpm_lockfile::LOCKFILE_NAME,
                target_root.display()
            )));
        }
        let old_lockfile = Lockfile::read_shared(&lockfile_path).map_err(|error| {
            LpmError::Lockfile(format!(
                "failed to read {}: {error}",
                lockfile_path.display()
            ))
        })?;

        let global = GlobalConfig::load();
        let standalone_pkg = if workspace.is_none() {
            lpm_workspace::read_package_json(&target_root.join("package.json")).ok()
        } else {
            None
        };

        if args.strategy == DedupeStrategyCli::Locked
            && !has_registry_duplicates(&old_lockfile)
            && !has_active_policy_requiring_full_check(
                &target_root,
                workspace.as_deref(),
                standalone_pkg.as_ref(),
                &global,
            )
            && lockfile_matches_current_manifests(
                &target_root,
                workspace.as_deref(),
                standalone_pkg.as_ref(),
                &old_lockfile,
                &global,
            )
        {
            let count = distinct_package_version_count(&old_lockfile);
            let summary = DedupeSummary {
                success: true,
                strategy: strategy_str(args.strategy),
                mode: mode_str(&args),
                changed: false,
                already_deduplicated: true,
                packages_before: count,
                packages_after: count,
                removed_instances: 0,
                duplicate_packages_before: 0,
                duplicate_packages_after: 0,
                collapsed: Vec::new(),
                updated_lockfile: false,
                linked_node_modules: false,
                duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            };
            if json_output {
                println!("{}", serde_json::to_string_pretty(&summary.to_json())?);
            } else {
                print_human_summary(&summary);
            }
            return Ok(());
        }

        let preferred_versions = match args.strategy {
            DedupeStrategyCli::Locked => {
                let set = build_preferred_versions(&old_lockfile);
                (!set.is_empty()).then(|| Arc::new(set))
            }
            DedupeStrategyCli::Highest => None,
        };

        let captured_slot = Arc::new(Mutex::new(None));
        let updated_lockfile_flag = Arc::new(AtomicBool::new(false));
        let linked_node_modules_flag = Arc::new(AtomicBool::new(false));
        let dedupe_options = DedupeInstallOptions {
            bypass_lockfile_reuse: true,
            reuse_fresh_lockfile: false,
            pin_unchanged_locked_roots: args.strategy == DedupeStrategyCli::Locked,
            is_update: false,
            preferred_versions,
            output_mode,
            captured_lockfile: Some(Arc::clone(&captured_slot)),
            updated_lockfile: Arc::clone(&updated_lockfile_flag),
            linked_node_modules: Arc::clone(&linked_node_modules_flag),
        };

        let lpm_skills_preference = crate::lpm_skills_config::LpmSkillsPreference::Disabled;
        let no_security_summary = true;
        let auto_build =
            output_mode == InstallOutputMode::Full && global.get_bool("autoBuild").unwrap_or(false);

        let run_result = if let Some(ws) = workspace.as_ref() {
            let options = RecursiveInstallOptions {
                json_output: true,
                emit_summary: false,
                offline: false,
                frozen_lockfile: FrozenLockfileMode::Never,
                force: false,
                allow_new: false,
                strict_integrity: false,
                no_engine_strict: false,
                strict_peer_dependencies_override: None,
                linker_override: None,
                lpm_skills_preference,
                no_security_summary,
                auto_build,
                script_policy_override: None,
                advisor_override: None,
                min_release_age_override: None,
                min_release_age_exclude: Vec::new(),
                resolution_mode_override: None,
                drift_ignore_policy: crate::provenance_fetch::DriftIgnorePolicy::EnforceAll,
                verify_policy: crate::provenance_fetch::resolve_verify_policy_no_cli(),
                omit_policy: InstallOmitPolicy::default(),
                strict_sandbox: false,
                no_sandbox: false,
                verbose: false,
                audit_after_install: false,
                timing: false,
                workspace_concurrency: None,
                firewall_bypass_report: None,
                skip_root_lifecycle: output_mode != InstallOutputMode::Full,
                dedupe_options: Some(dedupe_options),
                before_cutoff_nanos: None,
                respect_focus: output_mode == InstallOutputMode::Full,
            };
            crate::workspace_discovery_cache::scope_discovery(
                &ws.root,
                Some(Arc::clone(ws)),
                crate::commands::install::run_recursive_workspace_install(
                    client,
                    &ws.root,
                    &[],
                    &[],
                    &[],
                    &[],
                    false,
                    options,
                ),
            )
            .await
            .and_then(|completion| {
                completion.into_result(lpm_common::PoolAttributionRetry::ProjectInstall)
            })
        } else {
            let lpm_root = lpm_common::LpmRoot::from_env()?;
            if output_mode == InstallOutputMode::Full {
                crate::commands::root_lifecycle::RootProjectLifecycle::load(&target_root)?
                    .run_before_install(&target_root, json_output)?;
            }
            let install_outcome = crate::commands::install::run_with_options_with_lpm_root(
                client,
                &target_root,
                true,
                false,
                FrozenLockfileMode::Never,
                false,
                false,
                false,
                false,
                None,
                None,
                lpm_skills_preference,
                no_security_summary,
                auto_build,
                None,
                None,
                None,
                None,
                None,
                None,
                &[],
                crate::provenance_fetch::DriftIgnorePolicy::EnforceAll,
                crate::provenance_fetch::resolve_verify_policy_no_cli(),
                InstallOmitPolicy::default(),
                false,
                false,
                false,
                false,
                false,
                &[],
                false,
                false,
                Some(InstallCallerContext::for_dedupe(dedupe_options)),
                lpm_root,
            )
            .await
            .and_then(|completion| {
                completion.into_result(lpm_common::PoolAttributionRetry::ProjectInstall)
            });
            install_outcome?;
            if output_mode == InstallOutputMode::Full {
                crate::commands::root_lifecycle::RootProjectLifecycle::load(&target_root)?
                    .run_after_successful_install(&target_root, json_output)?;
            }
            Ok(())
        };
        run_result?;

        let captured = captured_slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let new_lockfile = match captured {
            Some(lockfile) => lockfile,
            None if output_mode == InstallOutputMode::CaptureOnly => {
                return Err(LpmError::Internal(
                    "dedupe capture mode completed without producing a lockfile snapshot"
                        .to_string(),
                ));
            }
            None => Lockfile::read_shared(&lockfile_path).map_err(|error| {
                LpmError::Lockfile(format!(
                    "failed to read updated {}: {error}",
                    lockfile_path.display()
                ))
            })?,
        };

        let summary = summarize_diff(
            &old_lockfile,
            &new_lockfile,
            args.strategy,
            &args,
            updated_lockfile_flag.load(Ordering::Relaxed),
            linked_node_modules_flag.load(Ordering::Relaxed),
            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        );
        if json_output {
            println!("{}", serde_json::to_string_pretty(&summary.to_json())?);
        } else {
            print_human_summary(&summary);
        }
        if !summary.success {
            return Err(LpmError::ExitCode(1));
        }
        Ok(())
    };

    if output_mode == InstallOutputMode::CaptureOnly {
        crate::commands::install::workspace_lockfile::with_read_only_project_scope(
            &target_root,
            execute,
        )
        .await
    } else {
        crate::commands::install::workspace_lockfile::with_project_install_lock(
            &target_root,
            execute,
        )
        .await
    }
}
