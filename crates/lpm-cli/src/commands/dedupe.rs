use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use lpm_common::LpmError;
use lpm_lockfile::Lockfile;
use lpm_registry::RegistryClient;
use lpm_resolver::{CanonicalKey, NpmVersion, PreferredVersionMap};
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

#[derive(Debug, Clone, Serialize)]
struct DedupeEnvelope {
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
    match pkg.source.as_deref() {
        None => true,
        Some(raw) => matches!(
            lpm_lockfile::Source::parse(raw),
            Ok(lpm_lockfile::Source::Registry { .. })
        ),
    }
}

fn lockfile_package_rows(lockfile: &Lockfile) -> Vec<&lpm_lockfile::LockedPackage> {
    if !lockfile.workspace_packages.is_empty() {
        lockfile.workspace_packages.values().collect()
    } else {
        lockfile.packages.iter().collect()
    }
}

fn registry_versions_by_name(lockfile: &Lockfile) -> BTreeMap<String, Vec<String>> {
    let mut by_name: BTreeMap<String, BTreeSet<NpmVersion>> = BTreeMap::new();
    let mut raw_fallback: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for pkg in lockfile_package_rows(lockfile) {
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

fn build_preferred_versions(
    lockfile: &Lockfile,
    patched_keys: &BTreeSet<(String, String)>,
) -> PreferredVersionMap {
    let mut by_canonical: HashMap<CanonicalKey, BTreeSet<NpmVersion>> = HashMap::new();
    for pkg in lockfile_package_rows(lockfile) {
        if !is_registry_locked_package(pkg) {
            continue;
        }
        if let Ok(parsed) = NpmVersion::parse(&pkg.version) {
            by_canonical
                .entry(CanonicalKey::from_dep_name(&pkg.name))
                .or_default()
                .insert(parsed);
        }
    }

    let mut preferred: PreferredVersionMap = HashMap::with_capacity(by_canonical.len());
    for (canonical, versions) in by_canonical {
        let name = canonical.to_string();
        let mut descending: Vec<NpmVersion> = versions.into_iter().rev().collect();
        // Prioritize exact-pinned patched versions so compatible duplicates
        // collapse onto the patched version instead of dropping it.
        if patched_keys.iter().any(|(pkg_name, _)| pkg_name == &name) {
            let mut patched_first = Vec::with_capacity(descending.len());
            let mut unpatched = Vec::with_capacity(descending.len());
            for version in descending {
                if patched_keys.contains(&(name.clone(), version.to_string())) {
                    patched_first.push(version);
                } else {
                    unpatched.push(version);
                }
            }
            patched_first.extend(unpatched);
            descending = patched_first;
        }
        preferred.insert(canonical, descending);
    }
    preferred
}

fn collect_patched_package_versions(
    project_dir: &Path,
    workspace: Option<&lpm_workspace::Workspace>,
) -> BTreeSet<(String, String)> {
    let mut patched = BTreeSet::new();
    let mut collect_from = |pkg: &lpm_workspace::PackageJson| {
        if let Some(lpm) = &pkg.lpm {
            for key in lpm.patched_dependencies.keys() {
                if let Some((name, version)) = key.rsplit_once('@')
                    && !name.is_empty()
                    && !version.is_empty()
                {
                    patched.insert((name.to_string(), version.to_string()));
                }
            }
        }
    };
    if let Some(ws) = workspace {
        collect_from(&ws.root_package);
        for member in &ws.members {
            collect_from(&member.package);
        }
    } else if let Ok(pkg) = lpm_workspace::read_package_json(&project_dir.join("package.json")) {
        collect_from(&pkg);
    }
    patched
}

fn lockfile_matches_current_manifests(
    project_dir: &Path,
    workspace: Option<&lpm_workspace::Workspace>,
    lockfile: &Lockfile,
    global: &GlobalConfig,
) -> bool {
    if lockfile.metadata.lockfile_version != lpm_lockfile::LOCKFILE_VERSION {
        return false;
    }
    let global_auto_install_peers = global.get_bool("auto-install-peers");
    if let Some(ws) = workspace {
        let mut expected_importers = BTreeSet::new();
        expected_importers.insert(".".to_string());
        let Some(root_locked) = lockfile.importers.get(".") else {
            return false;
        };
        if !crate::commands::install::importer_matches_manifest_preflight(
            ".",
            &ws.root_package,
            &ws.root_package,
            root_locked,
            global_auto_install_peers,
        ) {
            return false;
        }
        for member in &ws.members {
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
            if !crate::commands::install::importer_matches_manifest_preflight(
                &importer,
                &member.package,
                &ws.root_package,
                locked,
                global_auto_install_peers,
            ) {
                return false;
            }
            expected_importers.insert(importer);
        }
        lockfile.importers.len() == expected_importers.len()
    } else {
        let Ok(pkg) = lpm_workspace::read_package_json(&project_dir.join("package.json")) else {
            return false;
        };
        let Some(locked) = lockfile.importers.get(".") else {
            return false;
        };
        lockfile.importers.len() == 1
            && crate::commands::install::importer_matches_manifest_preflight(
                ".",
                &pkg,
                &pkg,
                locked,
                global_auto_install_peers,
            )
    }
}

fn has_active_release_age_or_trust_policy(
    project_dir: &Path,
    workspace: Option<&lpm_workspace::Workspace>,
    global: &GlobalConfig,
) -> bool {
    let pkg = workspace
        .map(|ws| ws.root_package.clone())
        .or_else(|| lpm_workspace::read_package_json(&project_dir.join("package.json")).ok());
    let policy_dir = workspace.map_or(project_dir, |ws| ws.root.as_path());
    let release_age = crate::release_age_config::ReleaseAgeResolver::resolve_config_with_context(
        global,
        pkg.as_ref(),
        policy_dir,
        None,
        &[],
        true,
    );
    if release_age.is_err()
        || release_age.is_ok_and(|resolved| resolved.minimum_release_age_secs > 0)
    {
        return true;
    }
    let trust = crate::trust_policy_config::read_trust_policy(global);
    trust.is_err() || trust.is_ok_and(|mode| mode.is_no_downgrade())
}

fn summarize_diff(
    old_lockfile: &Lockfile,
    new_lockfile: &Lockfile,
    strategy: DedupeStrategyCli,
    args: &DedupeArgs,
    duration_ms: u64,
) -> DedupeEnvelope {
    let old_rows = lockfile_package_rows(old_lockfile);
    let new_rows = lockfile_package_rows(new_lockfile);
    let packages_before = old_rows.len();
    let packages_after = new_rows.len();

    let old_versions = registry_versions_by_name(old_lockfile);
    let new_versions = registry_versions_by_name(new_lockfile);
    let duplicate_packages_before = old_versions.values().filter(|v| v.len() > 1).count();
    let duplicate_packages_after = new_versions.values().filter(|v| v.len() > 1).count();

    let mut collapsed = Vec::new();
    for (name, from_versions) in &old_versions {
        let to_versions = new_versions.get(name).cloned().unwrap_or_default();
        if from_versions != &to_versions {
            collapsed.push(CollapsedPackage {
                name: name.clone(),
                from_versions: from_versions.clone(),
                to_versions,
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
    let updated_lockfile = changed && !args.check && !args.dry_run;
    let linked_node_modules = updated_lockfile && !args.lockfile_only;
    let check_failed = args.check && changed;

    DedupeEnvelope {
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

fn print_human_summary(envelope: &DedupeEnvelope) {
    if !envelope.changed {
        output::success(&format!(
            "Already deduplicated ({} packages, {} duplicates, {}ms)",
            envelope.packages_after, envelope.duplicate_packages_after, envelope.duration_ms
        ));
        return;
    }

    let action = match envelope.mode {
        "check" => "Deduplication needed",
        "dry-run" => "Would deduplicate",
        "lockfile-only" => "Deduplicated lockfile",
        _ => "Deduplicated",
    };
    output::info(&format!(
        "{action} ({} -> {} packages, {} removed, strategy: {})",
        envelope.packages_before,
        envelope.packages_after,
        envelope.removed_instances,
        envelope.strategy
    ));
    for item in &envelope.collapsed {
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
        println!("  {} : {} -> {}", item.name, from, to);
    }
    if envelope.mode == "check" {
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
        .map_err(|error| LpmError::Workspace(format!("workspace discovery failed: {error}")))?;
    let target_root = workspace
        .as_ref()
        .map_or_else(|| project_dir.to_path_buf(), |ws| ws.root.clone());
    let lockfile_path = target_root.join(lpm_lockfile::LOCKFILE_NAME);
    if !lockfile_path.is_file() {
        return Err(LpmError::Lockfile(format!(
            "no {} found in {}; run `lpm install` first",
            lpm_lockfile::LOCKFILE_NAME,
            target_root.display()
        )));
    }
    let old_lockfile_raw = lpm_common::read_text_file_capped(
        &lockfile_path,
        lpm_lockfile::TOML_LOCKFILE_SIZE_CAP_BYTES,
    )
    .map_err(|error| {
        LpmError::Lockfile(format!(
            "failed to read {}: {error}",
            lockfile_path.display()
        ))
    })?;
    let old_lockfile = Lockfile::from_toml(&old_lockfile_raw).map_err(|error| {
        LpmError::Lockfile(format!(
            "failed to parse {}: {error}",
            lockfile_path.display()
        ))
    })?;

    let global = GlobalConfig::load();
    let old_versions = registry_versions_by_name(&old_lockfile);
    let duplicate_packages_before = old_versions.values().filter(|v| v.len() > 1).count();

    if args.strategy == DedupeStrategyCli::Locked
        && duplicate_packages_before == 0
        && !has_active_release_age_or_trust_policy(&target_root, workspace.as_ref(), &global)
        && lockfile_matches_current_manifests(
            &target_root,
            workspace.as_ref(),
            &old_lockfile,
            &global,
        )
    {
        let count = lockfile_package_rows(&old_lockfile).len();
        let envelope = DedupeEnvelope {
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
            println!("{}", serde_json::to_string_pretty(&envelope)?);
        } else {
            print_human_summary(&envelope);
        }
        return Ok(());
    }

    let preferred_versions = match args.strategy {
        DedupeStrategyCli::Locked => {
            let patched_keys = collect_patched_package_versions(&target_root, workspace.as_ref());
            let map = build_preferred_versions(&old_lockfile, &patched_keys);
            (!map.is_empty()).then(|| Arc::new(map))
        }
        DedupeStrategyCli::Highest => None,
    };

    let output_mode = if args.check || args.dry_run {
        InstallOutputMode::CaptureOnly
    } else if args.lockfile_only {
        InstallOutputMode::LockfileOnly
    } else {
        InstallOutputMode::Full
    };

    let captured_slot = Arc::new(Mutex::new(None));
    let dedupe_options = DedupeInstallOptions {
        bypass_lockfile_reuse: true,
        preferred_versions,
        output_mode,
        captured_lockfile: Some(Arc::clone(&captured_slot)),
    };

    let lpm_skills_preference = crate::lpm_skills_config::LpmSkillsPreference::Disabled;
    let no_security_summary = true;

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
            auto_build: false,
            script_policy_override: None,
            advisor_override: None,
            min_release_age_override: None,
            min_release_age_exclude: Vec::new(),
            drift_ignore_policy: crate::provenance_fetch::DriftIgnorePolicy::EnforceAll,
            verify_policy: crate::provenance_fetch::VerifyPolicy::resolve_no_cli(),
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
        };
        crate::commands::install::run_recursive_workspace_install(
            client,
            &ws.root,
            &[],
            &[],
            &[],
            &[],
            false,
            options,
        )
        .await
        .and_then(|completion| {
            completion.into_result(lpm_common::PoolAttributionRetry::ProjectInstall)
        })
    } else {
        let lpm_root = lpm_common::LpmRoot::from_env()?;
        crate::commands::install::run_with_options_with_lpm_root(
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
            false,
            None,
            None,
            None,
            None,
            None,
            None,
            &[],
            crate::provenance_fetch::DriftIgnorePolicy::EnforceAll,
            crate::provenance_fetch::VerifyPolicy::resolve_no_cli(),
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
        })
    };
    run_result?;

    let new_lockfile = captured_slot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
        .or_else(|| {
            lpm_common::read_text_file_capped(
                &lockfile_path,
                lpm_lockfile::TOML_LOCKFILE_SIZE_CAP_BYTES,
            )
            .ok()
            .and_then(|raw| Lockfile::from_toml(&raw).ok())
        })
        .unwrap_or_else(|| old_lockfile.clone());

    let envelope = summarize_diff(
        &old_lockfile,
        &new_lockfile,
        args.strategy,
        &args,
        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    );
    if json_output {
        println!("{}", serde_json::to_string_pretty(&envelope)?);
    } else {
        print_human_summary(&envelope);
    }
    if !envelope.success {
        return Err(LpmError::ExitCode(1));
    }
    Ok(())
}
