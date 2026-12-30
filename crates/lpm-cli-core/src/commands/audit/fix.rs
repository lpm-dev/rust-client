use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use lpm_common::{LpmError, PackageName};
use lpm_registry::{PackageMetadata, RegistryClient, VersionMetadata};
use lpm_resolver::{NpmRange, NpmVersion};
use lpm_semver::Version;

use crate::install_ui;
use crate::npm_public_source::{
    LockfileRootIndex, NpmMetadataSource, locked_package_npm_metadata_source,
};

use super::discovery::{self, SnapshotDiscovery};
use super::lpm_dependencies::{DependencyAdvisory, LpmDependencyAdvisories};
use super::osv::{OsvVulnerability, run_osv_scan};

#[derive(Debug, Clone)]
struct AuditFixDirectDep {
    local_name: String,
    target_name: String,
    current_range: String,
    dependency_key: &'static str,
    is_dev: bool,
    is_optional: bool,
    unsupported_reason: Option<String>,
}

#[derive(Debug, Clone)]
struct AuditFixPlan {
    name: String,
    target_name: String,
    from: String,
    to: String,
    current_range: String,
    new_range: String,
    dependency_key: &'static str,
    is_dev: bool,
    is_optional: bool,
    vulnerability_ids: Vec<String>,
}

#[derive(Debug, Clone)]
struct AuditFixSkipped {
    name: String,
    reason: String,
}

pub async fn run_fix(
    client: &RegistryClient,
    project_dir: &Path,
    json_output: bool,
    dry_run: bool,
    no_ignores: bool,
) -> Result<(), LpmError> {
    run_fix_inner(client, project_dir, json_output, dry_run, no_ignores).await
}

struct WorkspaceMemberFixState {
    dir: PathBuf,
    pkg_json_path: PathBuf,
    original_content: Vec<u8>,
    doc: serde_json::Value,
    planned: Vec<AuditFixPlan>,
}

fn is_workspace_protocol_spec(spec: &str) -> bool {
    let trimmed = spec.trim();
    trimmed.starts_with("workspace:")
        || (trimmed.starts_with("npm:") && trimmed.contains("@workspace:"))
}

fn merge_firewall_bypass_security_json(
    records: &[crate::commands::install::FirewallBypassRecord],
) -> Option<serde_json::Value> {
    let mut mode: Option<serde_json::Value> = None;
    let mut bypassed: Vec<serde_json::Value> = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();
    for record in records {
        let Some(security) = record.security_json() else {
            continue;
        };
        if mode.is_none() {
            mode = security
                .get("firewall")
                .and_then(|fw| fw.get("mode"))
                .cloned();
        }
        for entry in record.bypassed_json() {
            let name = entry
                .get("name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_string();
            let version = entry
                .get("version")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_string();
            if seen.insert((name, version)) {
                bypassed.push(entry);
            }
        }
    }
    if bypassed.is_empty() {
        return None;
    }
    Some(serde_json::json!({
        "firewall": {
            "mode": mode.unwrap_or(serde_json::Value::Null),
            "bypassed": bypassed,
        }
    }))
}

fn locked_package_for_merged_lookup<'a>(
    locked: &'a lpm_lockfile::LockedPackage,
    instance_id_remap: &HashMap<lpm_common::PackageInstanceId, lpm_common::PackageInstanceId>,
) -> std::borrow::Cow<'a, lpm_lockfile::LockedPackage> {
    if let Some(orig_id) = locked.instance_id
        && let Some(&mapped_id) = instance_id_remap.get(&orig_id)
        && mapped_id != orig_id
    {
        let mut cloned = locked.clone();
        cloned.instance_id = Some(mapped_id);
        return std::borrow::Cow::Owned(cloned);
    }
    std::borrow::Cow::Borrowed(locked)
}

#[allow(clippy::too_many_arguments)]
async fn run_workspace_fix_inner(
    client: &RegistryClient,
    project_dir: &Path,
    discovery: discovery::DiscoveryResult,
    snapshot: discovery::LpmLockfileSnapshot,
    started_at: std::time::Instant,
    json_output: bool,
    dry_run: bool,
    no_ignores: bool,
) -> Result<(), LpmError> {
    let retained_lockfile_path = snapshot.path;
    let lockfile_content = snapshot.content.to_vec();
    let root_importer = snapshot.root_importer;
    let excluded_workspace_members = snapshot.excluded_workspace_members;

    let lockfile_owner = discovery
        .lockfile_path
        .as_deref()
        .and_then(Path::parent)
        .unwrap_or(discovery.project_root.as_path());
    let audit_config = if no_ignores {
        lpm_workspace::AuditConfig::default()
    } else {
        super::ignore::load_project_audit_config(project_dir, Some(lockfile_owner), true)?.config
    };
    let now_unix = lpm_common::Timestamp::now().unix_seconds();

    if discovery.packages.is_empty() {
        emit_audit_fix_report_with_security(
            &[],
            &[],
            0,
            dry_run,
            json_output,
            started_at.elapsed(),
            None,
        )?;
        return Ok(());
    }

    let osv_outcome = run_osv_scan(&discovery.packages, true).await;
    if let Some(reason) = osv_outcome.degraded_reason {
        return Err(LpmError::Network(format!(
            "`lpm audit fix` cannot safely choose patched versions because the OSV scan degraded: {reason}"
        )));
    }
    let all_osv_vulns = osv_outcome.vulns;
    let ignore_matcher = super::ignore::IgnoreMatcher::new(&audit_config, now_unix, no_ignores);
    let mut ignored_count = 0usize;
    let mut active_osv_vulns: Vec<&OsvVulnerability> = Vec::with_capacity(all_osv_vulns.len());
    let mut active_vulns_by_instance: HashMap<(String, String), Vec<&OsvVulnerability>> =
        HashMap::new();
    let mut all_vulns_by_instance: HashMap<(String, String), Vec<&OsvVulnerability>> =
        HashMap::new();
    for vuln in &all_osv_vulns {
        all_vulns_by_instance
            .entry((vuln.package.clone(), vuln.version.clone()))
            .or_default()
            .push(vuln);
        if ignore_matcher.is_ignored(&vuln.id, &vuln.aliases, &vuln.package, &vuln.version) {
            ignored_count += 1;
        } else {
            active_osv_vulns.push(vuln);
            active_vulns_by_instance
                .entry((vuln.package.clone(), vuln.version.clone()))
                .or_default()
                .push(vuln);
        }
    }

    let all_lpm_advisories = LpmDependencyAdvisories::new(&discovery.packages, &all_osv_vulns);
    let active_lpm_advisories_owned = (ignored_count > 0)
        .then(|| LpmDependencyAdvisories::from_refs(&discovery.packages, &active_osv_vulns));
    let active_lpm_advisories = active_lpm_advisories_owned
        .as_ref()
        .unwrap_or(&all_lpm_advisories);
    let mut dependency_metadata = DependencyCache::new();

    let mut target_projections: Vec<(
        PathBuf,
        std::sync::Arc<lpm_lockfile::Lockfile>,
        HashMap<lpm_common::PackageInstanceId, lpm_common::PackageInstanceId>,
    )> = Vec::with_capacity(discovery.workspace_members.len() + 1);
    if let Some((root_lf, root_remap)) = root_importer {
        target_projections.push((project_dir.to_path_buf(), root_lf, root_remap));
    }
    for member in discovery.workspace_members {
        target_projections.push((
            member.project_root,
            member.lockfile,
            member.instance_id_remap,
        ));
    }

    let mut member_inputs = Vec::new();
    let mut combined_reads = crate::commands::registry_reads::RegistryReads::NONE;
    for (member_dir, member_lockfile, instance_id_remap) in target_projections {
        let member_pkg_path = member_dir.join("package.json");
        let original_content = match lpm_common::read_file_capped(
            &member_pkg_path,
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        ) {
            Ok(content) => content,
            Err(lpm_common::BoundedReadError::NotFound { .. }) => continue,
            Err(error) => return Err(error.into()),
        };
        let doc: serde_json::Value =
            serde_json::from_slice(lpm_common::strip_utf8_bom_bytes(&original_content))?;
        let root_index = LockfileRootIndex::new(Some(&member_lockfile));
        let reads = audit_fix_registry_reads_with_remap(
            &member_dir,
            &doc,
            &member_lockfile,
            &root_index,
            &instance_id_remap,
            &active_vulns_by_instance,
            active_lpm_advisories,
            client,
        );
        combined_reads.lpm |= reads.lpm;
        combined_reads.npm |= reads.npm;
        member_inputs.push((
            member_dir,
            member_pkg_path,
            original_content,
            doc,
            member_lockfile,
            instance_id_remap,
        ));
    }

    let read_context = if combined_reads.lpm || combined_reads.npm {
        let context = crate::commands::registry_reads::prepare_registry_read_context(
            client,
            project_dir,
            combined_reads,
        )?;
        if !json_output {
            context.announce();
        }
        Some(context)
    } else {
        None
    };
    let client = read_context
        .as_ref()
        .map_or(client, |context| &context.client);

    let mut member_states: Vec<WorkspaceMemberFixState> = Vec::new();
    let mut all_planned = Vec::new();
    let mut all_skipped = Vec::new();

    // Vulnerable packages belonging to stale, symlinked, or undeclared lockfile
    // importers must never be silently dropped or mutated on disk: record them
    // as skipped using only the in-memory lockfile projection so audit fix exits
    // non-zero without dereferencing the excluded path.
    let mut seen_excluded_skips: HashSet<(String, String, String)> = HashSet::new();
    for excluded in &excluded_workspace_members {
        for pkg in &excluded.lockfile.packages {
            let has_osv = active_vulns_by_instance
                .get(&(pkg.name.clone(), pkg.version.clone()))
                .is_some_and(|vulns| !vulns.is_empty());
            let has_lpm_advisory = pkg.name.starts_with("@lpm.dev/") && {
                let merged_locked =
                    locked_package_for_merged_lookup(pkg, &excluded.instance_id_remap);
                !active_lpm_advisories.of(merged_locked.as_ref()).is_empty()
            };
            if (has_osv || has_lpm_advisory)
                && seen_excluded_skips.insert((
                    excluded.importer.clone(),
                    pkg.name.clone(),
                    pkg.version.clone(),
                ))
            {
                all_skipped.push(AuditFixSkipped {
                    name: format!("{} ({})", pkg.name, excluded.importer),
                    reason: format!(
                        "workspace member `{}` is no longer a declared real workspace directory (stale or symlinked) and will not be modified",
                        excluded.importer
                    ),
                });
            }
        }
    }

    for (member_dir, member_pkg_path, original_content, doc, member_lockfile, instance_id_remap) in
        member_inputs
    {
        let root_index = LockfileRootIndex::new(Some(&member_lockfile));
        let mut member_planned = Vec::new();
        for dep in audit_fix_direct_deps_from_value(&doc) {
            if is_workspace_protocol_spec(&dep.current_range) {
                continue;
            }
            let target_name = dep.target_name.as_str();
            let locked_package = match select_installed_direct_locked_package(
                &member_dir,
                &member_lockfile,
                &root_index,
                &dep.local_name,
                target_name,
            ) {
                Ok(package) => package,
                Err(reason) => {
                    all_skipped.push(AuditFixSkipped {
                        name: dep.local_name,
                        reason,
                    });
                    continue;
                }
            };
            let merged_locked =
                locked_package_for_merged_lookup(locked_package, &instance_id_remap);
            let installed_version = &locked_package.version;
            let is_lpm_package = target_name.starts_with("@lpm.dev/");
            let active_lpm_dependency_advisories = if is_lpm_package {
                let advisories = active_lpm_advisories.of(merged_locked.as_ref());
                if advisories.is_empty() {
                    continue;
                }
                advisories
            } else {
                &[]
            };
            let npm_active_vulns = if is_lpm_package {
                None
            } else {
                let Some(vulns) = active_vulns_by_instance
                    .get(&(target_name.to_string(), installed_version.clone()))
                else {
                    continue;
                };
                Some(vulns)
            };
            if let Some(reason) = dep.unsupported_reason.clone() {
                all_skipped.push(AuditFixSkipped {
                    name: dep.local_name,
                    reason,
                });
                continue;
            }
            let npm_source = if is_lpm_package {
                None
            } else {
                match locked_package_npm_metadata_source(locked_package, client) {
                    Some(source) => Some(source),
                    None => {
                        all_skipped.push(AuditFixSkipped {
                            name: dep.local_name,
                            reason: "lockfile source is not public npm or the configured LPM registry; refusing to disclose the name to npm metadata endpoints".into(),
                        });
                        continue;
                    }
                }
            };
            let metadata = match fetch_audit_fix_metadata(client, target_name, npm_source).await {
                Ok(metadata) => metadata,
                Err(err) => {
                    all_skipped.push(AuditFixSkipped {
                        name: dep.local_name,
                        reason: format!("metadata lookup failed: {err}"),
                    });
                    continue;
                }
            };
            if let Some(installed) = metadata.version(installed_version)
                && let Err(error) = super::registry::validate_registry_version(
                    target_name,
                    installed_version,
                    installed,
                )
            {
                all_skipped.push(AuditFixSkipped {
                    name: dep.local_name,
                    reason: error.to_string(),
                });
                continue;
            }
            let (target, vulnerability_ids) = if is_lpm_package {
                if metadata.version(installed_version).is_none() {
                    all_skipped.push(AuditFixSkipped {
                        name: dep.local_name,
                        reason: format!(
                            "registry metadata omitted installed version {target_name}@{installed_version}"
                        ),
                    });
                    continue;
                }
                match choose_lpm_audit_fix_target(
                    client,
                    &member_lockfile,
                    target_name,
                    installed_version,
                    &metadata,
                    all_lpm_advisories.of(merged_locked.as_ref()),
                    &ignore_matcher,
                    &mut dependency_metadata,
                    true,
                )
                .await
                {
                    Ok(target) => (target, advisory_ids(active_lpm_dependency_advisories)),
                    Err(reason) => {
                        all_skipped.push(AuditFixSkipped {
                            name: dep.local_name,
                            reason,
                        });
                        continue;
                    }
                }
            } else {
                let active_vulns = npm_active_vulns.expect("set for npm packages");
                let candidate_vulns = all_vulns_by_instance
                    .get(&(target_name.to_string(), installed_version.clone()))
                    .map_or(active_vulns.as_slice(), Vec::as_slice);
                match choose_verified_audit_fix_target(
                    target_name,
                    installed_version,
                    &metadata,
                    candidate_vulns,
                    &audit_config,
                    now_unix,
                    no_ignores,
                    &ignore_matcher,
                    json_output,
                )
                .await
                {
                    Ok(target) => (
                        target,
                        active_vulns
                            .iter()
                            .map(|vulnerability| vulnerability.id.clone())
                            .collect(),
                    ),
                    Err(reason) => {
                        all_skipped.push(AuditFixSkipped {
                            name: dep.local_name,
                            reason,
                        });
                        continue;
                    }
                }
            };
            let new_range = match audit_fix_range_for_target(&dep.current_range, &target) {
                Ok(range) => range,
                Err(reason) => {
                    all_skipped.push(AuditFixSkipped {
                        name: dep.local_name,
                        reason,
                    });
                    continue;
                }
            };
            let plan = AuditFixPlan {
                name: dep.local_name,
                target_name: target_name.to_string(),
                from: installed_version.clone(),
                to: target.clone(),
                current_range: dep.current_range.clone(),
                new_range,
                dependency_key: dep.dependency_key,
                is_dev: dep.is_dev,
                is_optional: dep.is_optional,
                vulnerability_ids,
            };
            all_planned.push(plan.clone());
            member_planned.push(plan);
        }
        if !member_planned.is_empty() {
            member_states.push(WorkspaceMemberFixState {
                dir: member_dir,
                pkg_json_path: member_pkg_path,
                original_content,
                doc,
                planned: member_planned,
            });
        }
    }

    all_planned.sort_by(|a, b| a.name.cmp(&b.name));
    all_skipped.sort_by(|a, b| a.name.cmp(&b.name));

    if all_planned.is_empty() || dry_run {
        emit_audit_fix_report(
            &all_planned,
            &all_skipped,
            ignored_count,
            dry_run,
            json_output,
            started_at.elapsed(),
            &crate::commands::install::FirewallBypassRecord::default(),
        )?;
        return audit_fix_completion(&all_skipped);
    }

    let changed_dirs: Vec<PathBuf> = member_states.iter().map(|m| m.dir.clone()).collect();
    let install_hash_paths: Vec<PathBuf> = member_states
        .iter()
        .map(|m| m.dir.join(".lpm").join("install-hash"))
        .collect();
    let mut modified_member_count: usize = 0;
    let mut started_install_member_idx: Option<usize> = None;

    let fix_result = crate::commands::install::scope_lockfile_libc_verification(
        client,
        json_output,
        crate::commands::install::workspace_lockfile::scope_workspace_mutation_if_present(
            project_dir,
            &changed_dirs,
            async {
                let lockfile_path =
                    crate::commands::install::workspace_lockfile::active_lockfile_path(project_dir);
                if lockfile_path != retained_lockfile_path {
                    return Err(LpmError::ProjectFile(
                        "the active lpm.lock changed while audit fixes were being planned; no changes were applied"
                            .to_string(),
                    ));
                }
                let lockfile_binary_path = lockfile_path.with_extension("lockb");
                let mut snapshots: Vec<(&Path, &[u8])> = Vec::with_capacity(member_states.len() + 1);
                for member in &member_states {
                    snapshots.push((
                        member.pkg_json_path.as_path(),
                        member.original_content.as_slice(),
                    ));
                }
                snapshots.push((lockfile_path.as_path(), lockfile_content.as_slice()));
                let install_hash_refs: Vec<&Path> =
                    install_hash_paths.iter().map(PathBuf::as_path).collect();
                maybe_test_pause_before_transaction_snapshot();
                let transaction =
                    crate::manifest_tx::ManifestTransaction::snapshot_install_state_if_unchanged(
                        &snapshots,
                        &[lockfile_binary_path.as_path()],
                        &install_hash_refs,
                    )
                    .map_err(|error| {
                        LpmError::ProjectFile(format!(
                            "package.json or lpm.lock changed while audit fix was planning; no changes were applied: {error}"
                        ))
                    })?;

                for member in &mut member_states {
                    apply_audit_fixes_to_manifest(&mut member.doc, &member.planned)?;
                    let updated_content = serde_json::to_string_pretty(&member.doc)?;
                    lpm_common::write_file_atomic(
                        &member.pkg_json_path,
                        format!("{updated_content}\n"),
                    )
                    .map_err(LpmError::Io)?;
                }

                let mut bypass_records = Vec::new();
                let mut completions = Vec::with_capacity(member_states.len());
                for (member_idx, member) in member_states.iter().enumerate() {
                    started_install_member_idx = Some(member_idx);
                    let install =
                        crate::commands::install::run_silent_for_audit_fix(client, &member.dir)
                            .await;
                    if !json_output {
                        install.firewall_bypassed.print();
                    }
                    let completion = match install.result {
                        Ok(completion) => completion,
                        Err(error) => {
                            if !json_output {
                                if let LpmError::NpmFirewallBlocked(blocked) = &error {
                                    for line in
                                        crate::cli::npm_firewall_block_package_lines(blocked)
                                    {
                                        install_ui::detail_line(line);
                                    }
                                }
                                install_ui::warn("install failed — restored original package.json");
                            }
                            return Err(error);
                        }
                    };
                    modified_member_count = member_idx + 1;
                    bypass_records.push(install.firewall_bypassed);
                    verify_audit_fixes(
                        client,
                        &member.dir,
                        &member.planned,
                        &audit_config,
                        now_unix,
                        no_ignores,
                    )
                    .await?;
                    completions.push(completion);
                }

                crate::commands::install::workspace_lockfile::commit_manifest_transaction(
                    transaction,
                );
                Ok((bypass_records, completions))
            },
        ),
    )
    .await;

    let (bypass_records, completions) = match fix_result {
        Ok(ok) => ok,
        Err(error) => {
            // When a member fails with `NpmFirewallBlocked`, that member itself was
            // refused before touching its `node_modules`, but any earlier members
            // (`0..modified_member_count`) already installed updated packages and
            // MUST be restored. For all other errors, restore every member whose
            // install started (`0..=started_idx`).
            let restore_count = if matches!(error, LpmError::NpmFirewallBlocked(_)) {
                modified_member_count
            } else {
                started_install_member_idx
                    .map_or(0, |idx| idx + 1)
                    .max(modified_member_count)
            };
            for (member, hash_path) in member_states
                .iter()
                .zip(&install_hash_paths)
                .take(restore_count)
            {
                let _ = audit_fix_remove_optional_file(hash_path);
                let restore = crate::commands::install::run_silent_frozen_restore_for_audit_fix(
                    client,
                    &member.dir,
                    true,
                )
                .await;
                if let Err(offline_err) = restore.result {
                    let online_restore =
                        crate::commands::install::run_silent_frozen_restore_for_audit_fix(
                            client,
                            &member.dir,
                            false,
                        )
                        .await;
                    if let Err(online_err) = online_restore.result {
                        let detail = format!(
                            "{error}; additionally, restoring node_modules failed (offline: {offline_err}; online: {online_err}) — run `lpm install --frozen-lockfile` to resync node_modules"
                        );
                        return Err(LpmError::Audit(detail));
                    }
                }
            }
            return Err(error);
        }
    };
    for completion in completions {
        completion.into_result(lpm_common::PoolAttributionRetry::ProjectInstall)?;
    }

    let combined_security = merge_firewall_bypass_security_json(&bypass_records);
    emit_audit_fix_report_with_security(
        &all_planned,
        &all_skipped,
        ignored_count,
        dry_run,
        json_output,
        started_at.elapsed(),
        combined_security,
    )?;
    audit_fix_completion(&all_skipped)
}

async fn run_fix_inner(
    client: &RegistryClient,
    project_dir: &Path,
    json_output: bool,
    dry_run: bool,
    no_ignores: bool,
) -> Result<(), LpmError> {
    let started_at = std::time::Instant::now();
    let pkg_json_path = project_dir.join("package.json");
    let original_content = match lpm_common::read_file_capped(
        &pkg_json_path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) {
        Ok(content) => content,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => {
            return Err(LpmError::NotFound("no package.json found".into()));
        }
        Err(error) => return Err(error.into()),
    };
    let mut doc: serde_json::Value =
        serde_json::from_slice(lpm_common::strip_utf8_bom_bytes(&original_content))?;

    let (discovery, snapshot) = match discovery::discover_packages_retaining_lpm_lockfile_for_fix(
        project_dir,
    )? {
        SnapshotDiscovery::Lpm {
            discovery,
            snapshot,
        } => (discovery, snapshot),
        SnapshotDiscovery::Other(discovery) => {
            return Err(LpmError::Audit(format!(
                "`lpm audit fix` currently supports LPM-managed projects only (found {} inventory). \
                     Run the native package manager's audit fix for this project, or migrate to LPM first.",
                discovery.manager,
            )));
        }
    };

    if !discovery.workspace_members.is_empty() || !snapshot.excluded_workspace_members.is_empty() {
        return run_workspace_fix_inner(
            client,
            project_dir,
            discovery,
            snapshot,
            started_at,
            json_output,
            dry_run,
            no_ignores,
        )
        .await;
    }

    let lockfile_owner = discovery
        .lockfile_path
        .as_deref()
        .and_then(Path::parent)
        .unwrap_or(discovery.project_root.as_path());
    let audit_config = if no_ignores {
        lpm_workspace::AuditConfig::default()
    } else {
        super::ignore::load_project_audit_config(project_dir, Some(lockfile_owner), true)?.config
    };
    let now_unix = lpm_common::Timestamp::now().unix_seconds();

    if discovery.packages.is_empty() {
        emit_audit_fix_report(
            &[],
            &[],
            0,
            dry_run,
            json_output,
            started_at.elapsed(),
            &crate::commands::install::FirewallBypassRecord::default(),
        )?;
        return Ok(());
    }

    let osv_outcome = run_osv_scan(&discovery.packages, true).await;
    if let Some(reason) = osv_outcome.degraded_reason {
        return Err(LpmError::Network(format!(
            "`lpm audit fix` cannot safely choose patched versions because the OSV scan degraded: {reason}"
        )));
    }
    let all_osv_vulns = osv_outcome.vulns;
    let ignore_matcher = super::ignore::IgnoreMatcher::new(&audit_config, now_unix, no_ignores);
    let mut ignored_count = 0usize;
    let mut active_osv_vulns: Vec<&OsvVulnerability> = Vec::with_capacity(all_osv_vulns.len());
    let mut active_vulns_by_instance: HashMap<(String, String), Vec<&OsvVulnerability>> =
        HashMap::new();
    let mut all_vulns_by_instance: HashMap<(String, String), Vec<&OsvVulnerability>> =
        HashMap::new();
    for vuln in &all_osv_vulns {
        all_vulns_by_instance
            .entry((vuln.package.clone(), vuln.version.clone()))
            .or_default()
            .push(vuln);
        if ignore_matcher.is_ignored(&vuln.id, &vuln.aliases, &vuln.package, &vuln.version) {
            ignored_count += 1;
        } else {
            active_osv_vulns.push(vuln);
            active_vulns_by_instance
                .entry((vuln.package.clone(), vuln.version.clone()))
                .or_default()
                .push(vuln);
        }
    }
    let lockfile = &snapshot.lockfile;
    let lockfile_content = &snapshot.content;
    let retained_lockfile_path = &snapshot.path;

    let all_lpm_advisories = LpmDependencyAdvisories::new(&discovery.packages, &all_osv_vulns);
    let active_lpm_advisories_owned = (ignored_count > 0)
        .then(|| LpmDependencyAdvisories::from_refs(&discovery.packages, &active_osv_vulns));
    let active_lpm_advisories = active_lpm_advisories_owned
        .as_ref()
        .unwrap_or(&all_lpm_advisories);
    let mut dependency_metadata = DependencyCache::new();
    // A workspace member installs with the workspace's lockfile kept; a
    // single project's is removed first, so its install resolves afresh.
    let keeps_lockfile = discovery.workspace_root.is_some();

    let mut planned = Vec::new();
    let mut skipped = Vec::new();
    let root_index = LockfileRootIndex::new(Some(lockfile));
    let reads = audit_fix_registry_reads(
        project_dir,
        &doc,
        lockfile,
        &root_index,
        &active_vulns_by_instance,
        active_lpm_advisories,
        client,
    );
    let read_context = if reads.lpm || reads.npm {
        let context = crate::commands::registry_reads::prepare_registry_read_context(
            client,
            project_dir,
            reads,
        )?;
        if !json_output {
            context.announce();
        }
        Some(context)
    } else {
        None
    };
    let client = read_context
        .as_ref()
        .map_or(client, |context| &context.client);
    for dep in audit_fix_direct_deps_from_value(&doc) {
        if is_workspace_protocol_spec(&dep.current_range) {
            continue;
        }
        let target_name = dep.target_name.as_str();
        let locked_package = match select_installed_direct_locked_package(
            project_dir,
            lockfile,
            &root_index,
            &dep.local_name,
            target_name,
        ) {
            Ok(package) => package,
            Err(reason) => {
                skipped.push(AuditFixSkipped {
                    name: dep.local_name,
                    reason,
                });
                continue;
            }
        };
        let installed_version = &locked_package.version;
        let is_lpm_package = target_name.starts_with("@lpm.dev/");
        let active_lpm_dependency_advisories = if is_lpm_package {
            let advisories = active_lpm_advisories.of(locked_package);
            if advisories.is_empty() {
                continue;
            }
            advisories
        } else {
            &[]
        };
        let npm_active_vulns = if is_lpm_package {
            None
        } else {
            let Some(vulns) =
                active_vulns_by_instance.get(&(target_name.to_string(), installed_version.clone()))
            else {
                continue;
            };
            Some(vulns)
        };
        // Before any request: a dependency the fixer can't rewrite discloses
        // nothing, a local package's name included.
        if let Some(reason) = dep.unsupported_reason.clone() {
            skipped.push(AuditFixSkipped {
                name: dep.local_name,
                reason,
            });
            continue;
        }

        let npm_source = if is_lpm_package {
            None
        } else {
            match locked_package_npm_metadata_source(locked_package, client) {
                Some(source) => Some(source),
                None => {
                    skipped.push(AuditFixSkipped {
                        name: dep.local_name,
                        reason: "lockfile source is not public npm or the configured LPM registry; refusing to disclose the name to npm metadata endpoints".into(),
                    });
                    continue;
                }
            }
        };

        let metadata = match fetch_audit_fix_metadata(client, target_name, npm_source).await {
            Ok(metadata) => metadata,
            Err(err) => {
                skipped.push(AuditFixSkipped {
                    name: dep.local_name,
                    reason: format!("metadata lookup failed: {err}"),
                });
                continue;
            }
        };
        if let Some(installed) = metadata.version(installed_version)
            && let Err(error) = super::registry::validate_registry_version(
                target_name,
                installed_version,
                installed,
            )
        {
            skipped.push(AuditFixSkipped {
                name: dep.local_name,
                reason: error.to_string(),
            });
            continue;
        }

        let (target, vulnerability_ids) = if is_lpm_package {
            if metadata.version(installed_version).is_none() {
                skipped.push(AuditFixSkipped {
                    name: dep.local_name,
                    reason: format!(
                        "registry metadata omitted installed version {target_name}@{installed_version}"
                    ),
                });
                continue;
            }
            match choose_lpm_audit_fix_target(
                client,
                lockfile,
                target_name,
                installed_version,
                &metadata,
                all_lpm_advisories.of(locked_package),
                &ignore_matcher,
                &mut dependency_metadata,
                keeps_lockfile,
            )
            .await
            {
                Ok(target) => (target, advisory_ids(active_lpm_dependency_advisories)),
                Err(reason) => {
                    skipped.push(AuditFixSkipped {
                        name: dep.local_name,
                        reason,
                    });
                    continue;
                }
            }
        } else {
            let active_vulns = npm_active_vulns.expect("set for npm packages");
            let candidate_vulns = all_vulns_by_instance
                .get(&(target_name.to_string(), installed_version.clone()))
                .map_or(active_vulns.as_slice(), Vec::as_slice);
            match choose_verified_audit_fix_target(
                target_name,
                installed_version,
                &metadata,
                candidate_vulns,
                &audit_config,
                now_unix,
                no_ignores,
                &ignore_matcher,
                json_output,
            )
            .await
            {
                Ok(target) => (
                    target,
                    active_vulns
                        .iter()
                        .map(|vulnerability| vulnerability.id.clone())
                        .collect(),
                ),
                Err(reason) => {
                    skipped.push(AuditFixSkipped {
                        name: dep.local_name,
                        reason,
                    });
                    continue;
                }
            }
        };
        let new_range = match audit_fix_range_for_target(&dep.current_range, &target) {
            Ok(range) => range,
            Err(reason) => {
                skipped.push(AuditFixSkipped {
                    name: dep.local_name,
                    reason,
                });
                continue;
            }
        };
        planned.push(AuditFixPlan {
            name: dep.local_name,
            target_name: target_name.to_string(),
            from: installed_version.clone(),
            to: target.clone(),
            current_range: dep.current_range.clone(),
            new_range,
            dependency_key: dep.dependency_key,
            is_dev: dep.is_dev,
            is_optional: dep.is_optional,
            vulnerability_ids,
        });
    }

    planned.sort_by(|a, b| a.name.cmp(&b.name));
    skipped.sort_by(|a, b| a.name.cmp(&b.name));

    if planned.is_empty() || dry_run {
        emit_audit_fix_report(
            &planned,
            &skipped,
            ignored_count,
            dry_run,
            json_output,
            started_at.elapsed(),
            &crate::commands::install::FirewallBypassRecord::default(),
        )?;
        return audit_fix_completion(&skipped);
    }

    let project_dirs = [project_dir.to_path_buf()];
    let install_hash_path = project_dir.join(".lpm").join("install-hash");
    let mut needs_node_modules_restore = false;
    let fix_result = crate::commands::install::scope_lockfile_libc_verification(
        client,
        json_output,
        crate::commands::install::workspace_lockfile::scope_workspace_mutation_if_present(
            project_dir,
            &project_dirs,
            async {
                let lockfile_path =
                    crate::commands::install::workspace_lockfile::active_lockfile_path(project_dir);
                if lockfile_path != *retained_lockfile_path {
                    return Err(LpmError::ProjectFile(
                        "the active lpm.lock changed while audit fixes were being planned; no changes were applied"
                            .to_string(),
                    ));
                }
                let lockfile_binary_path = lockfile_path.with_extension("lockb");
                maybe_test_pause_before_transaction_snapshot();
                let transaction =
                    crate::manifest_tx::ManifestTransaction::snapshot_install_state_if_unchanged(
                        &[
                            (pkg_json_path.as_path(), original_content.as_slice()),
                            (lockfile_path.as_path(), lockfile_content.as_ref()),
                        ],
                        &[lockfile_binary_path.as_path()],
                        &[install_hash_path.as_path()],
                    )
                    .map_err(|error| {
                        LpmError::ProjectFile(format!(
                            "package.json or lpm.lock changed while audit fix was planning; no changes were applied: {error}"
                        ))
                    })?;

                apply_audit_fixes_to_manifest(&mut doc, &planned)?;
                let updated_content = serde_json::to_string_pretty(&doc)?;
                lpm_common::write_file_atomic(&pkg_json_path, format!("{updated_content}\n"))
                    .map_err(LpmError::Io)?;

                if !crate::commands::install::workspace_lockfile::mutation_active() {
                    audit_fix_remove_optional_file(&lockfile_path)?;
                    audit_fix_remove_optional_file(&lockfile_binary_path)?;
                }

                // Arm before install mutates `node_modules` and leave armed
                // until `scope_workspace_mutation_if_present` finishes so both
                // mid-install failures and workspace commit failures restore
                // `node_modules` from the rolled-back lockfile.
                needs_node_modules_restore = true;
                let install =
                    crate::commands::install::run_silent_for_audit_fix(client, project_dir).await;
                if !json_output {
                    install.firewall_bypassed.print();
                }
                let completion = match install.result {
                    Ok(completion) => completion,
                    Err(error) => {
                        if !json_output {
                            // The quiet install showed nothing of a block; its
                            // error explains the rest.
                            if let LpmError::NpmFirewallBlocked(blocked) = &error {
                                for line in crate::cli::npm_firewall_block_package_lines(blocked)
                                {
                                    install_ui::detail_line(line);
                                }
                            }
                            install_ui::warn("install failed — restored original package.json");
                        }
                        return Err(error);
                    }
                };
                let firewall_bypassed = install.firewall_bypassed;
                verify_audit_fixes(
                    client,
                    project_dir,
                    &planned,
                    &audit_config,
                    now_unix,
                    no_ignores,
                )
                .await?;
                crate::commands::install::workspace_lockfile::commit_manifest_transaction(
                    transaction,
                );
                Ok((firewall_bypassed, completion))
            },
        ),
    )
    .await;

    let (firewall_bypassed, completion) = match fix_result {
        Ok(ok) => ok,
        Err(error) => {
            if needs_node_modules_restore && !matches!(error, LpmError::NpmFirewallBlocked(_)) {
                // Run after `scope_workspace_mutation_if_present` exits so any
                // staged workspace lockfile coordinator has been dropped and
                // frozen restore reads the rolled-back `package.json` + `lpm.lock`.
                let _ = audit_fix_remove_optional_file(&install_hash_path);
                let restore = crate::commands::install::run_silent_frozen_restore_for_audit_fix(
                    client,
                    project_dir,
                    true,
                )
                .await;
                if let Err(offline_err) = restore.result {
                    let online_restore =
                        crate::commands::install::run_silent_frozen_restore_for_audit_fix(
                            client,
                            project_dir,
                            false,
                        )
                        .await;
                    if let Err(online_err) = online_restore.result {
                        let detail = format!(
                            "{error}; additionally, restoring node_modules failed (offline: {offline_err}; online: {online_err}) — run `lpm install --frozen-lockfile` to resync node_modules"
                        );
                        return Err(LpmError::Audit(detail));
                    }
                }
            }
            return Err(error);
        }
    };
    completion.into_result(lpm_common::PoolAttributionRetry::ProjectInstall)?;

    emit_audit_fix_report(
        &planned,
        &skipped,
        ignored_count,
        dry_run,
        json_output,
        started_at.elapsed(),
        &firewall_bypassed,
    )?;
    audit_fix_completion(&skipped)
}

fn maybe_test_pause_before_transaction_snapshot() {
    if !cfg!(debug_assertions) {
        return;
    }
    let Ok(marker) = std::env::var("LPM_TEST_PAUSE_BEFORE_AUDIT_FIX_SNAPSHOT") else {
        return;
    };
    let marker = PathBuf::from(marker);
    std::fs::write(&marker, b"ready").expect("write audit-fix snapshot test marker");
    let resume = marker.with_extension("resume");
    for _ in 0..1_000 {
        if resume.exists() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!(
        "timed out waiting for audit-fix snapshot test resume marker {}",
        resume.display()
    );
}

fn audit_fix_completion(skipped: &[AuditFixSkipped]) -> Result<(), LpmError> {
    if skipped.is_empty() {
        Ok(())
    } else {
        Err(LpmError::ExitCode(1))
    }
}

fn select_installed_direct_locked_package<'a>(
    project_dir: &Path,
    lockfile: &'a lpm_lockfile::Lockfile,
    root_index: &LockfileRootIndex<'a>,
    local_name: &str,
    target_name: &str,
) -> Result<&'a lpm_lockfile::LockedPackage, String> {
    let manifest_path = installed_direct_manifest_path(project_dir, local_name)?;
    let content = lpm_common::read_text_file_capped_nofollow(
        &manifest_path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )
    .map_err(|error| {
        format!(
            "cannot read installed direct dependency {}: {error}",
            manifest_path.display()
        )
    })?;
    let manifest: serde_json::Value =
        serde_json::from_str(lpm_common::strip_utf8_bom_str(&content)).map_err(|error| {
            format!(
                "installed direct dependency {} has invalid package.json: {error}",
                manifest_path.display()
            )
        })?;
    let installed_name = manifest
        .get("name")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            format!(
                "installed direct dependency {} is missing its package name",
                manifest_path.display()
            )
        })?;
    if installed_name != target_name {
        return Err(format!(
            "installed direct dependency '{local_name}' resolves to '{installed_name}', expected '{target_name}'"
        ));
    }
    let installed_version = manifest
        .get("version")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            format!(
                "installed direct dependency {} is missing its version",
                manifest_path.display()
            )
        })?;

    if lockfile
        .root_resolutions
        .get(local_name)
        .is_some_and(|root| root.instance_id.is_some())
    {
        let selected = root_index.root_package(local_name, target_name).ok_or_else(|| {
            format!("installed direct dependency '{local_name}' has no matching exact root in lpm.lock")
        })?;
        if selected.version != installed_version || selected.name != installed_name {
            return Err(format!(
                "installed direct dependency {target_name}@{installed_version} does not match its exact lpm.lock root"
            ));
        }
        return Ok(selected);
    }

    let start = lockfile
        .packages
        .partition_point(|package| package.name.as_str() < target_name);
    let end = start
        + lockfile.packages[start..]
            .partition_point(|package| package.name.as_str() == target_name);
    let mut matches = lockfile.packages[start..end]
        .iter()
        .filter(|package| package.version == installed_version);
    let Some(installed) = matches.next() else {
        return Err(format!(
            "installed direct dependency {target_name}@{installed_version} is not present in lpm.lock"
        ));
    };
    if matches.next().is_some() {
        return Err(format!(
            "installed direct dependency {target_name}@{installed_version} has ambiguous lockfile instances from multiple sources"
        ));
    }
    Ok(installed)
}

fn installed_direct_manifest_path(project_dir: &Path, local_name: &str) -> Result<PathBuf, String> {
    if local_name.contains('\\') {
        return Err(format!(
            "dependency name '{local_name}' is not safe to resolve on disk"
        ));
    }
    let parts: Vec<&str> = local_name.split('/').collect();
    let valid_part = |part: &str| !part.is_empty() && part != "." && part != "..";
    let valid = match parts.as_slice() {
        [name] => valid_part(name) && !name.starts_with('@'),
        [scope, name] => {
            scope.starts_with('@')
                && scope.len() > 1
                && valid_part(scope)
                && valid_part(name)
                && !name.starts_with('@')
        }
        _ => false,
    };
    if !valid {
        return Err(format!(
            "dependency name '{local_name}' is not safe to resolve on disk"
        ));
    }

    let mut path = project_dir.to_path_buf();
    path.push("node_modules");
    for part in parts {
        path.push(part);
    }
    path.push("package.json");
    Ok(path)
}

fn audit_fix_direct_deps_from_value(doc: &serde_json::Value) -> Vec<AuditFixDirectDep> {
    let mut deps = Vec::new();
    let mut seen = HashSet::new();
    for (key, is_dev, is_optional) in [
        ("optionalDependencies", false, true),
        ("dependencies", false, false),
        ("devDependencies", true, false),
    ] {
        if let Some(obj) = doc.get(key).and_then(|value| value.as_object()) {
            deps.reserve(obj.len());
            for (name, range) in obj {
                let Some(range) = range.as_str() else {
                    continue;
                };
                if !seen.insert(name.clone()) {
                    continue;
                }
                let (target_name, unsupported_reason) = match lpm_resolver::Specifier::parse(range)
                {
                    Ok(lpm_resolver::Specifier::SemverRange(_)) => (name.clone(), None),
                    Ok(lpm_resolver::Specifier::NpmAlias { target, .. })
                        if range.starts_with("npm:") =>
                    {
                        (target, None)
                    }
                    Ok(_) | Err(_) => (
                        name.clone(),
                        Some(format!(
                            "dependency specifier '{range}' cannot be updated automatically without changing its source protocol"
                        )),
                    ),
                };
                deps.push(AuditFixDirectDep {
                    local_name: name.clone(),
                    target_name,
                    current_range: range.to_string(),
                    dependency_key: key,
                    is_dev,
                    is_optional,
                    unsupported_reason,
                });
            }
        }
    }
    deps
}

/// The registries the fix plan reads: a direct dependency with an advisory
/// fetches its metadata from its recorded source, and an `@lpm.dev` package
/// with a vulnerable npm dependency reads both registries.
fn audit_fix_registry_reads(
    project_dir: &Path,
    doc: &serde_json::Value,
    lockfile: &lpm_lockfile::Lockfile,
    root_index: &LockfileRootIndex<'_>,
    vulns_by_instance: &HashMap<(String, String), Vec<&OsvVulnerability>>,
    lpm_advisories: &LpmDependencyAdvisories<'_>,
    client: &RegistryClient,
) -> crate::commands::registry_reads::RegistryReads {
    let empty_remap = HashMap::new();
    audit_fix_registry_reads_with_remap(
        project_dir,
        doc,
        lockfile,
        root_index,
        &empty_remap,
        vulns_by_instance,
        lpm_advisories,
        client,
    )
}

#[allow(clippy::too_many_arguments)]
fn audit_fix_registry_reads_with_remap(
    project_dir: &Path,
    doc: &serde_json::Value,
    lockfile: &lpm_lockfile::Lockfile,
    root_index: &LockfileRootIndex<'_>,
    instance_id_remap: &HashMap<lpm_common::PackageInstanceId, lpm_common::PackageInstanceId>,
    vulns_by_instance: &HashMap<(String, String), Vec<&OsvVulnerability>>,
    lpm_advisories: &LpmDependencyAdvisories<'_>,
    client: &RegistryClient,
) -> crate::commands::registry_reads::RegistryReads {
    let mut reads = crate::commands::registry_reads::RegistryReads::NONE;
    for dep in audit_fix_direct_deps_from_value(doc) {
        if dep.unsupported_reason.is_some() || is_workspace_protocol_spec(&dep.current_range) {
            continue;
        }
        let Ok(locked_package) = select_installed_direct_locked_package(
            project_dir,
            lockfile,
            root_index,
            &dep.local_name,
            &dep.target_name,
        ) else {
            continue;
        };
        let merged_locked = locked_package_for_merged_lookup(locked_package, instance_id_remap);
        if dep.target_name.starts_with("@lpm.dev/") {
            if !lpm_advisories.of(merged_locked.as_ref()).is_empty() {
                reads.lpm = true;
                reads.npm = true;
            }
        } else if vulns_by_instance
            .contains_key(&(dep.target_name.clone(), locked_package.version.clone()))
        {
            match locked_package_npm_metadata_source(locked_package, client) {
                Some(NpmMetadataSource::PublicNpm) => reads.npm = true,
                Some(NpmMetadataSource::ConfiguredRegistry) => reads.lpm = true,
                None => {}
            }
        }
    }
    reads
}

async fn fetch_audit_fix_metadata(
    client: &RegistryClient,
    name: &str,
    npm_source: Option<NpmMetadataSource>,
) -> Result<PackageMetadata, LpmError> {
    if name.starts_with("@lpm.dev/") {
        client
            .get_package_metadata(&PackageName::parse(name)?)
            .await
    } else {
        match npm_source {
            Some(NpmMetadataSource::PublicNpm) => client
                .revalidate_npm_metadata_direct_with_timings(name)
                .await
                .map(|revalidated| revalidated.metadata),
            Some(NpmMetadataSource::ConfiguredRegistry) => {
                client.get_npm_package_metadata_proxy_only(name).await
            }
            None => Err(LpmError::Internal(format!(
                "missing npm metadata source for '{name}'"
            ))),
        }
    }
}

const MAX_OSV_CANDIDATE_CHECKS: usize = 32;
const OSV_CANDIDATE_BATCH_SIZE: usize = 8;

fn collect_audit_fix_candidates(
    package: &str,
    installed_version: &str,
    metadata: &PackageMetadata,
    vulns: &[&OsvVulnerability],
    ignore_matcher: &super::ignore::IgnoreMatcher<'_>,
) -> Result<Vec<String>, String> {
    let installed = Version::parse(installed_version)
        .map_err(|error| format!("installed version '{installed_version}' is invalid: {error}"))?;
    let mut candidates: Vec<Version> = metadata
        .versions
        .keys()
        .filter_map(|version| Version::parse(version).ok())
        .filter(|version| !version.is_prerelease())
        .filter(|version| version > &installed)
        .collect();
    candidates.sort();
    candidates.dedup();
    let mut surviving = Vec::new();
    for candidate in candidates {
        let candidate_text = candidate.to_string();
        let mut safe = true;
        for vulnerability in vulns {
            let ignored_at_installed = ignore_matcher.is_ignored(
                &vulnerability.id,
                &vulnerability.aliases,
                package,
                installed_version,
            );
            // An advisory already ignored at the installed version stays
            // ignored if the rule still matches the candidate (checked before
            // `affects_version` so unevaluable OSV ranges on ignored advisories
            // never block fixing an active one). An advisory that was active at
            // the installed version must be fixed by the candidate itself so a
            // candidate-only exception cannot mark an unpatched version fixed.
            if ignored_at_installed
                && ignore_matcher.is_ignored(
                    &vulnerability.id,
                    &vulnerability.aliases,
                    package,
                    &candidate_text,
                )
            {
                continue;
            }
            match vulnerability.affects_version(&candidate_text) {
                Ok(false) => {}
                Ok(true) => {
                    safe = false;
                    break;
                }
                Err(reason) => return Err(reason),
            }
        }
        if safe {
            surviving.push(candidate_text);
        }
    }
    if surviving.is_empty() {
        return Err(format!(
            "registry has no verified non-vulnerable version of '{package}' newer than {installed_version}"
        ));
    }
    Ok(surviving)
}

fn validate_audit_fix_candidate(
    package: &str,
    candidate_text: &str,
    metadata: &PackageMetadata,
) -> Result<(), String> {
    let version = metadata.version(candidate_text).ok_or_else(|| {
        format!("registry metadata omitted canonical candidate {package}@{candidate_text}")
    })?;
    super::registry::validate_registry_version(package, candidate_text, version)
        .map_err(|error| error.to_string())
}

#[cfg(test)]
fn choose_audit_fix_target(
    package: &str,
    installed_version: &str,
    metadata: &PackageMetadata,
    vulns: &[&OsvVulnerability],
    ignore_matcher: &super::ignore::IgnoreMatcher<'_>,
) -> Result<String, String> {
    let candidate =
        collect_audit_fix_candidates(package, installed_version, metadata, vulns, ignore_matcher)?
            .into_iter()
            .next()
            .ok_or_else(|| {
                format!(
                    "registry has no verified non-vulnerable version of '{package}' newer than {installed_version}"
                )
            })?;
    validate_audit_fix_candidate(package, &candidate, metadata)?;
    Ok(candidate)
}

#[allow(clippy::too_many_arguments)]
async fn choose_verified_audit_fix_target(
    package: &str,
    installed_version: &str,
    metadata: &PackageMetadata,
    vulns: &[&OsvVulnerability],
    audit_config: &lpm_workspace::AuditConfig,
    now_unix: i64,
    no_ignores: bool,
    ignore_matcher: &super::ignore::IgnoreMatcher<'_>,
    _json_output: bool,
) -> Result<String, String> {
    let candidates =
        collect_audit_fix_candidates(package, installed_version, metadata, vulns, ignore_matcher)?;
    let mut discovered_vulns: Vec<OsvVulnerability> = Vec::new();
    let mut queried_candidates = 0usize;
    let mut idx = 0usize;

    while idx < candidates.len() {
        let mut batch: Vec<String> = Vec::new();
        let batch_limit = if queried_candidates == 0 {
            1
        } else {
            OSV_CANDIDATE_BATCH_SIZE.min(MAX_OSV_CANDIDATE_CHECKS - queried_candidates)
        };
        while idx < candidates.len() && batch.len() < batch_limit {
            let candidate = &candidates[idx];
            idx += 1;
            if discovered_vulns.iter().any(|vuln| {
                !ignore_matcher.is_ignored(&vuln.id, &vuln.aliases, package, candidate)
                    && matches!(vuln.affects_version(candidate), Ok(true))
            }) {
                continue;
            }
            batch.push(candidate.clone());
        }
        if batch.is_empty() {
            break;
        }
        queried_candidates += batch.len();
        let queries: Vec<(String, String)> = batch
            .iter()
            .map(|candidate| (package.to_string(), candidate.clone()))
            .collect();
        let outcome = super::osv::run_osv_queries(queries, true).await;
        if let Some(reason) = outcome.degraded_reason {
            let first = batch.first().map_or("", String::as_str);
            return Err(format!(
                "could not verify candidate {package}@{first} against OSV: {reason}"
            ));
        }
        let (active, _) = super::ignore::filter_active_osv_vulns(
            outcome.vulns,
            audit_config,
            now_unix,
            no_ignores,
        );
        let affected_versions: HashSet<String> = active
            .iter()
            .filter(|vuln| vuln.package == package)
            .map(|vuln| vuln.version.clone())
            .collect();
        for candidate in &batch {
            if !affected_versions.contains(candidate)
                && !active.iter().any(|vuln| {
                    !ignore_matcher.is_ignored(&vuln.id, &vuln.aliases, package, candidate)
                        && matches!(vuln.affects_version(candidate), Ok(true))
                })
            {
                validate_audit_fix_candidate(package, candidate, metadata)?;
                return Ok(candidate.clone());
            }
        }
        discovered_vulns.extend(active);
        if queried_candidates >= MAX_OSV_CANDIDATE_CHECKS && idx < candidates.len() {
            return Err(format!(
                "checked {queried_candidates} candidate versions of '{package}' newer than {installed_version} against OSV without finding a verified non-vulnerable release"
            ));
        }
    }

    Err(format!(
        "registry has no verified non-vulnerable version of '{package}' newer than {installed_version}"
    ))
}

/// A dependency's npm metadata, with its versions parsed once as the
/// resolver parses them.
struct DependencyVersions {
    metadata: PackageMetadata,
    /// Every version that parses, newest first.
    versions: Vec<NpmVersion>,
    /// The `latest` tag, when it names a published version.
    latest: Option<NpmVersion>,
}

impl DependencyVersions {
    fn new(metadata: PackageMetadata) -> Self {
        let mut versions: Vec<NpmVersion> = metadata
            .versions
            .keys()
            .filter_map(|version| NpmVersion::parse(version).ok())
            .collect();
        versions.sort_unstable_by(|left, right| right.cmp(left));
        let latest = metadata
            .dist_tags
            .get("latest")
            .filter(|latest| metadata.versions.contains_key(latest.as_str()))
            .and_then(|latest| NpmVersion::parse(latest).ok());
        Self {
            metadata,
            versions,
            latest,
        }
    }
}

/// A range as the resolver reads it against one dependency's dist-tags: a
/// dist-tag range allows only its tagged version, and `latest` the stable
/// versions up to the tag.
struct InstallRange {
    range: NpmRange,
    tagged: Option<NpmVersion>,
}

impl InstallRange {
    fn new(dependency: &DependencyVersions, raw: &str) -> Option<Self> {
        let range = NpmRange::parse_registry_spec(raw).ok()?;
        let tagged = match range.dist_tag() {
            Some("latest") => dependency.latest.clone(),
            Some(tag) => dependency
                .metadata
                .dist_tags
                .get(tag)
                .and_then(|version| NpmVersion::parse(version).ok()),
            None => None,
        };
        Some(Self { range, tagged })
    }

    fn allows(&self, version: &NpmVersion) -> bool {
        self.range
            .satisfies_with_dist_tag(version, self.tagged.as_ref())
    }

    fn prefers_latest(&self) -> bool {
        self.range.dist_tag().is_none_or(|tag| tag == "latest")
    }
}

/// The dependencies' metadata read so far, by name and by the source their
/// lockfile entries name.
type DependencyCache = HashMap<(String, NpmMetadataSource), DependencyVersions>;

/// The first release of an LPM package newer than the installed one that
/// leaves every advisory on the installed release's npm dependencies: each
/// range it gives an affected package resolves, as `lpm audit fix`'s install
/// resolves it, outside every advisory, or it no longer depends on that
/// package. Verification then asks OSV about the installed tree again.
#[allow(clippy::too_many_arguments)]
async fn choose_lpm_audit_fix_target(
    client: &RegistryClient,
    lockfile: &lpm_lockfile::Lockfile,
    package: &str,
    installed_version: &str,
    metadata: &PackageMetadata,
    advisories: &[DependencyAdvisory<'_>],
    ignore_matcher: &super::ignore::IgnoreMatcher<'_>,
    cache: &mut DependencyCache,
    keeps_lockfile: bool,
) -> Result<String, String> {
    let installed = Version::parse(installed_version)
        .map_err(|error| format!("installed version '{installed_version}' is invalid: {error}"))?;
    let mut candidates: Vec<Version> = metadata
        .versions
        .keys()
        .filter_map(|version| Version::parse(version).ok())
        .filter(|version| !version.is_prerelease() && version > &installed)
        .collect();
    candidates.sort();

    let mut by_dependency: BTreeMap<&str, Vec<&DependencyAdvisory<'_>>> = BTreeMap::new();
    for advisory in advisories {
        by_dependency
            .entry(advisory.dependency)
            .or_default()
            .push(advisory);
    }

    'candidates: for candidate in candidates {
        let candidate = candidate.to_string();
        let Some(release) = metadata.version(&candidate) else {
            continue;
        };
        super::registry::validate_registry_version(package, &candidate, release)
            .map_err(|error| error.to_string())?;
        for (dependency, dependency_advisories) in &by_dependency {
            let ranges = declared_ranges(release, dependency);
            if ranges.is_empty() {
                continue;
            }
            let installed_versions: BTreeSet<&str> = dependency_advisories
                .iter()
                .map(|advisory| advisory.version)
                .collect();
            let versions = locked_dependency_versions(
                client,
                lockfile,
                dependency,
                &installed_versions,
                cache,
            )
            .await?;
            let kept: Vec<&str> = if keeps_lockfile {
                installed_versions.iter().copied().collect()
            } else {
                Vec::new()
            };
            if !installs_no_affected_version(
                &ranges,
                versions,
                &locked_versions(lockfile, dependency),
                &kept,
                dependency_advisories,
                ignore_matcher,
            )? {
                continue 'candidates;
            }
        }
        return Ok(candidate);
    }
    Err(format!(
        "registry has no verified non-vulnerable version of '{package}' newer than {installed_version}"
    ))
}

/// How a release depends on a package: it installs it, or it takes the
/// version the tree provides as a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Slot {
    Dependency,
    Peer { optional: bool },
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct DeclaredRange {
    range: String,
    slot: Slot,
}

/// Every range `release` gives `dependency`: under its own name and under
/// each npm alias of it, in `dependencies`, `optionalDependencies`, whose
/// entry replaces a `dependencies` entry of the same name as npm's does, and
/// `peerDependencies`. Empty when it no longer depends on it.
fn declared_ranges(release: &VersionMetadata, dependency: &str) -> Vec<DeclaredRange> {
    let names = |key: &str, spec: &str| match lpm_resolver::ranges::parse_npm_alias(spec) {
        Some(alias) => (alias.target == dependency).then_some(alias.range),
        None => (key == dependency).then(|| spec.to_string()),
    };
    let installed = release
        .dependencies
        .iter()
        .filter(|(key, _)| !release.optional_dependencies.contains_key(*key))
        .chain(&release.optional_dependencies)
        .filter_map(|(key, spec)| names(key, spec))
        .map(|range| DeclaredRange {
            range,
            slot: Slot::Dependency,
        });
    let peers = release.peer_dependencies.iter().filter_map(|(key, spec)| {
        names(key, spec).map(|range| DeclaredRange {
            range,
            slot: Slot::Peer {
                optional: release
                    .peer_dependencies_meta
                    .get(key)
                    .is_some_and(|meta| meta.optional),
            },
        })
    });
    let mut ranges: Vec<DeclaredRange> = installed.chain(peers).collect();
    ranges.sort_unstable();
    ranges.dedup();
    ranges
}

/// The version an install picks for `range`, as the resolver picks it: a
/// version the kept lockfile holds that the range allows; the `latest` tag
/// when it satisfies the range; or else the newest version it allows.
fn version_an_install_picks(
    dependency: &DependencyVersions,
    range: &str,
    kept: &[&str],
) -> Option<String> {
    let range = InstallRange::new(dependency, range)?;
    if let Some(locked) = kept
        .iter()
        .filter_map(|version| NpmVersion::parse(version).ok())
        .filter(|version| range.allows(version))
        .max()
    {
        return Some(locked.to_string());
    }
    if range.prefers_latest()
        && let Some(latest) = dependency
            .latest
            .as_ref()
            .filter(|latest| range.allows(latest))
    {
        return Some(latest.to_string());
    }
    dependency
        .versions
        .iter()
        .find(|version| range.allows(version))
        .map(ToString::to_string)
}

/// Whether every version `ranges` can install of a dependency is outside
/// every advisory on it. A peer takes a version the tree already holds when
/// its range allows one, as the resolver binds it, so each of those counts;
/// otherwise the install adds one, except for an optional peer.
fn installs_no_affected_version(
    ranges: &[DeclaredRange],
    dependency: &DependencyVersions,
    in_tree: &BTreeSet<&str>,
    kept: &[&str],
    advisories: &[&DependencyAdvisory<'_>],
    ignore_matcher: &super::ignore::IgnoreMatcher<'_>,
) -> Result<bool, String> {
    for declared in ranges {
        let bound: Vec<String> = match declared.slot {
            Slot::Dependency => Vec::new(),
            Slot::Peer { .. } => match InstallRange::new(dependency, &declared.range) {
                Some(range) => in_tree
                    .iter()
                    .filter(|version| {
                        NpmVersion::parse(version).is_ok_and(|version| range.allows(&version))
                    })
                    .map(|version| (*version).to_string())
                    .collect(),
                None => return Ok(false),
            },
        };
        let installs = if !bound.is_empty() {
            bound
        } else if declared.slot == (Slot::Peer { optional: true }) {
            continue;
        } else {
            match version_an_install_picks(dependency, &declared.range, kept) {
                Some(picked) => vec![picked],
                None => return Ok(false),
            }
        };
        for version in &installs {
            for advisory in advisories {
                let ignored_at_installed = ignore_matcher.is_ignored(
                    &advisory.vulnerability.id,
                    &advisory.vulnerability.aliases,
                    advisory.dependency,
                    advisory.version,
                );
                if ignored_at_installed
                    && ignore_matcher.is_ignored(
                        &advisory.vulnerability.id,
                        &advisory.vulnerability.aliases,
                        advisory.dependency,
                        version,
                    )
                {
                    continue;
                }
                if advisory.vulnerability.affects_version(version)? {
                    return Ok(false);
                }
            }
        }
    }
    Ok(true)
}

/// Every version of `dependency` the lockfile installs, wherever in the tree.
fn locked_versions<'a>(
    lockfile: &'a lpm_lockfile::Lockfile,
    dependency: &str,
) -> BTreeSet<&'a str> {
    let start = lockfile
        .packages
        .partition_point(|locked| locked.name.as_str() < dependency);
    lockfile.packages[start..]
        .iter()
        .take_while(|locked| locked.name == dependency)
        .map(|locked| locked.version.as_str())
        .collect()
}

/// The source every locked instance of `dependency` at `versions` came
/// from. Instances that disagree, or one from a source that is neither
/// public npm nor the configured registry, are refused, so the name is never
/// disclosed elsewhere and no other source's metadata decides.
fn dependency_metadata_source(
    dependency: &str,
    sources: impl IntoIterator<Item = Option<NpmMetadataSource>>,
) -> Result<NpmMetadataSource, String> {
    let mut chosen = None;
    for source in sources {
        let Some(source) = source else {
            return Err(format!(
                "lockfile source of dependency {dependency} is not public npm or the configured LPM registry; refusing to disclose the name to npm metadata endpoints"
            ));
        };
        match chosen {
            None => chosen = Some(source),
            Some(earlier) if earlier == source => {}
            Some(_) => {
                return Err(format!(
                    "dependency {dependency} is installed from more than one registry; refusing to choose one"
                ));
            }
        }
    }
    chosen.ok_or_else(|| format!("lpm.lock has no entry for dependency {dependency}"))
}

/// The npm metadata of an installed dependency, read once per name and
/// source, from the source its lockfile entries name.
async fn locked_dependency_versions<'cache>(
    client: &RegistryClient,
    lockfile: &lpm_lockfile::Lockfile,
    dependency: &str,
    versions: &BTreeSet<&str>,
    cache: &'cache mut DependencyCache,
) -> Result<&'cache DependencyVersions, String> {
    let start = lockfile
        .packages
        .partition_point(|locked| locked.name.as_str() < dependency);
    let source = dependency_metadata_source(
        dependency,
        lockfile.packages[start..]
            .iter()
            .take_while(|locked| locked.name == dependency)
            .filter(|locked| versions.contains(locked.version.as_str()))
            .map(|locked| locked_package_npm_metadata_source(locked, client)),
    )?;
    let key = (dependency.to_string(), source);
    if !cache.contains_key(&key) {
        let metadata = fetch_audit_fix_metadata(client, dependency, Some(source))
            .await
            .map_err(|error| {
                format!("metadata lookup for dependency {dependency} failed: {error}")
            })?;
        cache.insert(key.clone(), DependencyVersions::new(metadata));
    }
    Ok(&cache[&key])
}

fn advisory_ids(advisories: &[DependencyAdvisory<'_>]) -> Vec<String> {
    advisories
        .iter()
        .map(|advisory| advisory.vulnerability.id.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn audit_fix_range_for_target(current_range: &str, target: &str) -> Result<String, String> {
    if current_range.starts_with("catalog:") {
        return Err(format!(
            "dependency specifier '{current_range}' cannot be updated automatically without changing its source protocol"
        ));
    }
    match lpm_resolver::Specifier::parse(current_range) {
        Ok(lpm_resolver::Specifier::SemverRange(_)) => update_semver_range(current_range, target),
        Ok(lpm_resolver::Specifier::NpmAlias {
            target: alias_target,
            range,
        }) if current_range.starts_with("npm:") => Ok(format!(
            "npm:{alias_target}@{}",
            update_semver_range(&range, target)?
        )),
        Ok(_) | Err(_) => Err(format!(
            "dependency specifier '{current_range}' cannot be updated automatically without changing its source protocol"
        )),
    }
}

fn update_semver_range(_current_range: &str, target: &str) -> Result<String, String> {
    Version::parse(target)
        .map_err(|error| format!("candidate version '{target}' is invalid: {error}"))?;
    Ok(target.to_string())
}

fn apply_audit_fixes_to_manifest(
    doc: &mut serde_json::Value,
    fixes: &[AuditFixPlan],
) -> Result<(), LpmError> {
    for fix in fixes {
        let dep_key = fix.dependency_key;
        let deps = doc
            .get_mut(dep_key)
            .and_then(|value| value.as_object_mut())
            .ok_or_else(|| {
                LpmError::ProjectFile(format!(
                    "package.json is missing `{dep_key}` while fixing {}",
                    fix.name
                ))
            })?;
        match deps.get_mut(&fix.name) {
            Some(serde_json::Value::String(current)) => {
                if current != &fix.current_range {
                    return Err(LpmError::ProjectFile(format!(
                        "package.json drifted before audit fix could write {}: expected `{}`, found `{}`",
                        fix.name, fix.current_range, current
                    )));
                }
                *current = fix.new_range.clone();
            }
            _ => {
                return Err(LpmError::ProjectFile(format!(
                    "package.json is missing string dependency entry `{}` in `{dep_key}`",
                    fix.name
                )));
            }
        }
        if fix.is_optional
            && let Some(serde_json::Value::String(duplicate_range)) = doc
                .get_mut("dependencies")
                .and_then(|value| value.as_object_mut())
                .and_then(|dependencies| dependencies.get_mut(&fix.name))
        {
            *duplicate_range =
                audit_fix_range_for_target(duplicate_range, &fix.to).map_err(LpmError::Audit)?;
        }
    }
    Ok(())
}

async fn verify_audit_fixes(
    client: &RegistryClient,
    project_dir: &Path,
    fixes: &[AuditFixPlan],
    audit_config: &lpm_workspace::AuditConfig,
    now_unix: i64,
    no_ignores: bool,
) -> Result<(), LpmError> {
    let lockfile = crate::commands::install::workspace_lockfile::read_project(project_dir)
        .map_err(|error| LpmError::Audit(format!("failed to verify updated lpm.lock: {error}")))?;
    let root_index = LockfileRootIndex::new(Some(&lockfile));

    let mut installed_fixes = Vec::with_capacity(fixes.len());
    for fix in fixes.iter() {
        let installed = select_installed_direct_locked_package(
            project_dir,
            &lockfile,
            &root_index,
            &fix.name,
            &fix.target_name,
        )
        .map_err(|reason| {
            LpmError::Audit(format!(
                "audit fix verification could not identify direct dependency {}: {reason}",
                fix.name
            ))
        })?;
        if installed.version != fix.to {
            return Err(LpmError::Audit(format!(
                "audit fix verification expected {} at planned version {}, found {}",
                fix.name, fix.to, installed.version
            )));
        }
        installed_fixes.push((fix, installed));
    }

    let discovery = discovery::discover_packages(project_dir)?;
    let osv_outcome = run_osv_scan(&discovery.packages, true).await;
    if let Some(reason) = osv_outcome.degraded_reason {
        return Err(LpmError::Network(format!(
            "audit fix verification could not query OSV: {reason}"
        )));
    }
    let (active_osv, _) = super::ignore::filter_active_osv_vulns(
        osv_outcome.vulns,
        audit_config,
        now_unix,
        no_ignores,
    );
    let remaining_osv: HashSet<(&str, &str)> = active_osv
        .iter()
        .map(|vulnerability| {
            (
                vulnerability.package.as_str(),
                vulnerability.version.as_str(),
            )
        })
        .collect();
    let lpm_advisories = LpmDependencyAdvisories::new(&discovery.packages, &active_osv);

    for (fix, installed) in installed_fixes {
        if fix.target_name.starts_with("@lpm.dev/") {
            let name = PackageName::parse(&fix.target_name)?;
            let metadata = client.refetch_package_metadata(&name).await?;
            let version = metadata.version(&fix.to).ok_or_else(|| {
                LpmError::Audit(format!(
                    "audit fix verification metadata omitted {}@{}",
                    fix.target_name, fix.to
                ))
            })?;
            super::registry::validate_registry_version(&fix.target_name, &fix.to, version)?;
            let remaining = lpm_advisories.of(installed);
            if !remaining.is_empty() {
                let found = remaining
                    .iter()
                    .map(|advisory| {
                        format!(
                            "{} in {}@{}",
                            advisory.vulnerability.id, advisory.dependency, advisory.version
                        )
                    })
                    .collect::<Vec<_>>();
                return Err(LpmError::Audit(format!(
                    "audit fix verification found {}@{} still installs a vulnerable dependency: {}",
                    fix.target_name,
                    fix.to,
                    found.join(", ")
                )));
            }
        } else if remaining_osv.contains(&(fix.target_name.as_str(), fix.to.as_str())) {
            return Err(LpmError::Audit(format!(
                "audit fix verification found {}@{} still vulnerable according to OSV",
                fix.target_name, fix.to
            )));
        }
    }
    Ok(())
}

fn emit_audit_fix_report(
    fixes: &[AuditFixPlan],
    skipped: &[AuditFixSkipped],
    ignored_vulnerabilities: usize,
    dry_run: bool,
    json_output: bool,
    elapsed: std::time::Duration,
    firewall_bypassed: &crate::commands::install::FirewallBypassRecord,
) -> Result<(), LpmError> {
    emit_audit_fix_report_with_security(
        fixes,
        skipped,
        ignored_vulnerabilities,
        dry_run,
        json_output,
        elapsed,
        firewall_bypassed.security_json(),
    )
}

fn emit_audit_fix_report_with_security(
    fixes: &[AuditFixPlan],
    skipped: &[AuditFixSkipped],
    ignored_vulnerabilities: usize,
    dry_run: bool,
    json_output: bool,
    elapsed: std::time::Duration,
    security_json: Option<serde_json::Value>,
) -> Result<(), LpmError> {
    if json_output {
        let packages: Vec<_> = fixes
            .iter()
            .map(|fix| {
                serde_json::json!({
                    "name": fix.name,
                    "from": fix.from,
                    "to": fix.to,
                    "current_range": fix.current_range,
                    "new_range": fix.new_range,
                    "is_dev": fix.is_dev,
                    "is_optional": fix.is_optional,
                    "vulnerabilities": fix.vulnerability_ids,
                })
            })
            .collect();
        let skipped_json: Vec<_> = skipped
            .iter()
            .map(|skip| serde_json::json!({"name": skip.name, "reason": skip.reason}))
            .collect();
        let mut report = serde_json::json!({
            "success": skipped.is_empty(),
            "dry_run": dry_run,
            "fixed": if dry_run { 0 } else { fixes.len() },
            "planned": fixes.len(),
            "ignored_osv_vulnerabilities": ignored_vulnerabilities,
            "packages": packages,
            "skipped": skipped_json,
            "elapsed_ms": elapsed.as_millis(),
        });
        if let Some(security) = security_json {
            report["security"] = security;
        }
        crate::commands::install::attach_lockfile_libc_report(&mut report);
        let rendered = serde_json::to_string_pretty(&report).map_err(LpmError::Json)?;
        crate::output::write_stdout_line_ignoring_broken_pipe(
            &mut std::io::stdout().lock(),
            &rendered,
        )
        .map_err(LpmError::Io)?;
        return Ok(());
    }

    if fixes.is_empty() {
        if skipped.is_empty() {
            if ignored_vulnerabilities > 0 {
                install_ui::done_untrusted(&format!(
                    "No unignored OSV vulnerabilities found in direct dependencies ({ignored_vulnerabilities} OSV finding{} across project ignored via `lpm.audit.ignore`)",
                    if ignored_vulnerabilities == 1 {
                        ""
                    } else {
                        "s"
                    }
                ));
            } else {
                install_ui::done("No OSV vulnerabilities found in direct dependencies");
            }
        } else {
            install_ui::warn("No direct dependency fixes could be applied");
            for skip in skipped {
                install_ui::detail_line(crate::install_ui::terminal_line!(
                    "  {} {}",
                    install_ui::bold(&skip.name),
                    install_ui::dim(&skip.reason),
                ));
            }
        }
        return Ok(());
    }

    let verb = if dry_run { "Would fix" } else { "Fixed" };
    install_ui::done_line(crate::install_ui::terminal_line!(
        "{} {} vulnerable direct {} in {}",
        verb,
        fixes.len(),
        install_ui::packages_word(fixes.len()),
        install_ui::format_duration(elapsed),
    ));
    for fix in fixes {
        install_ui::detail_line(crate::install_ui::terminal_line!(
            "  {} {} {} {}  {}",
            install_ui::bold(&fix.name),
            install_ui::dim(&fix.from),
            install_ui::dim("→"),
            install_ui::yellow(&fix.to),
            install_ui::dim(&fix.vulnerability_ids.join(", ")),
        ));
    }
    if !skipped.is_empty() {
        install_ui::warn_untrusted(&format!(
            "{} direct {} could not be evaluated or fixed automatically",
            skipped.len(),
            install_ui::packages_word(skipped.len()),
        ));
    }
    Ok(())
}

fn audit_fix_remove_optional_file(path: &Path) -> Result<(), LpmError> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(LpmError::Io(std::io::Error::new(
            err.kind(),
            format!("failed to remove {}: {err}", path.display()),
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(
        dependencies: &[(&str, &str)],
        optional: &[(&str, &str)],
        peers: &[(&str, &str)],
    ) -> VersionMetadata {
        let specs = |entries: &[(&str, &str)]| {
            entries
                .iter()
                .map(|(name, spec)| (name.to_string(), spec.to_string()))
                .collect()
        };
        VersionMetadata {
            dependencies: specs(dependencies),
            optional_dependencies: specs(optional),
            peer_dependencies: specs(peers),
            ..Default::default()
        }
    }

    fn dependency(latest: &str, versions: &[&str], tags: &[(&str, &str)]) -> DependencyVersions {
        let mut dist_tags = serde_json::Map::new();
        dist_tags.insert("latest".into(), latest.into());
        for (tag, version) in tags {
            dist_tags.insert((*tag).into(), (*version).into());
        }
        let documents: serde_json::Map<String, serde_json::Value> = versions
            .iter()
            .map(|version| {
                (
                    version.to_string(),
                    serde_json::json!({ "name": "dep", "version": version }),
                )
            })
            .collect();
        let metadata: PackageMetadata = serde_json::from_value(serde_json::json!({
            "name": "dep",
            "dist-tags": dist_tags,
            "versions": documents
        }))
        .unwrap();
        DependencyVersions::new(metadata)
    }

    /// Each range `release` gives `dependency`, with how it takes it.
    fn ranges_of(release: &VersionMetadata, dependency: &str) -> Vec<(String, &'static str)> {
        declared_ranges(release, dependency)
            .into_iter()
            .map(|declared| {
                let slot = match declared.slot {
                    Slot::Dependency => "dependency",
                    Slot::Peer { optional: false } => "peer",
                    Slot::Peer { optional: true } => "optional peer",
                };
                (declared.range, slot)
            })
            .collect()
    }

    fn installed(range: &str) -> (String, &'static str) {
        (range.to_string(), "dependency")
    }

    #[test]
    fn declared_ranges_follow_names_aliases_and_peers_and_report_a_dropped_dependency() {
        let direct = release(&[("lodash", "^4.17.21")], &[], &[]);
        assert_eq!(ranges_of(&direct, "lodash"), [installed("^4.17.21")]);

        let aliased = release(&[("lo", "npm:lodash@~4.17.21")], &[], &[]);
        assert_eq!(ranges_of(&aliased, "lodash"), [installed("~4.17.21")]);

        let scoped = release(&[("node", "npm:@types/node@20")], &[], &[]);
        assert_eq!(ranges_of(&scoped, "@types/node"), [installed("20")]);

        let renamed = release(&[("lodash", "npm:lodash-es@4")], &[], &[]);
        assert!(declared_ranges(&renamed, "lodash").is_empty());

        let mut peer = release(&[], &[], &[("react", ">=18"), ("vue", "^3")]);
        peer.peer_dependencies_meta.insert(
            "vue".into(),
            lpm_registry::PeerDependencyMeta { optional: true },
        );
        assert_eq!(ranges_of(&peer, "react"), [(">=18".to_string(), "peer")]);
        assert_eq!(
            ranges_of(&peer, "vue"),
            [("^3".to_string(), "optional peer")]
        );

        assert!(declared_ranges(&release(&[], &[], &[]), "lodash").is_empty());
    }

    #[test]
    fn declared_ranges_list_every_slot_that_installs_the_dependency() {
        let both = release(&[("dep", "1.0.1"), ("bad", "npm:dep@1.0.0")], &[], &[]);
        assert_eq!(
            ranges_of(&both, "dep"),
            [installed("1.0.0"), installed("1.0.1")]
        );
    }

    #[test]
    fn an_optional_entry_replaces_the_dependency_entry_of_the_same_name() {
        let overridden = release(&[("dep", "1.0.1")], &[("dep", "1.0.0")], &[]);
        assert_eq!(ranges_of(&overridden, "dep"), [installed("1.0.0")]);
    }

    #[test]
    fn a_malformed_alias_target_is_no_range_and_no_panic() {
        let malformed = release(&[("x", "npm:é@1"), ("y", "npm:")], &[], &[]);
        assert!(declared_ranges(&malformed, "dep").is_empty());
        assert_eq!(ranges_of(&malformed, "é"), [installed("1")]);
    }

    #[test]
    fn an_install_prefers_latest_then_the_newest_satisfying_version() {
        let dep = dependency("1.2.0", &["1.0.0", "1.1.0", "1.2.0", "2.0.0"], &[]);
        let picks = |range| version_an_install_picks(&dep, range, &[]);
        assert_eq!(picks("^1.0.0").as_deref(), Some("1.2.0"));
        assert_eq!(picks("^2.0.0").as_deref(), Some("2.0.0"));
        assert_eq!(picks("~1.1.0").as_deref(), Some("1.1.0"));
        assert_eq!(picks("").as_deref(), Some("1.2.0"));
        assert_eq!(picks("^3.0.0"), None);
        assert_eq!(picks("git+https://x"), None);
    }

    #[test]
    fn an_install_resolves_a_dist_tag_range() {
        let dep = dependency(
            "1.2.0",
            &["1.2.0", "2.0.0-beta.1"],
            &[("next", "2.0.0-beta.1")],
        );
        assert_eq!(
            version_an_install_picks(&dep, "next", &[]).as_deref(),
            Some("2.0.0-beta.1")
        );
    }

    #[test]
    fn a_latest_range_selects_the_tagged_version_even_when_prerelease() {
        let dep = dependency(
            "2.0.0-beta.1",
            &["1.0.0", "2.0.0-beta.1"],
            &[("next", "2.0.0-beta.1")],
        );
        let picks = |range| version_an_install_picks(&dep, range, &[]);
        assert_eq!(picks("latest").as_deref(), Some("2.0.0-beta.1"));
        assert_eq!(picks("*").as_deref(), Some("1.0.0"));
        assert_eq!(picks("next").as_deref(), Some("2.0.0-beta.1"));
        assert_eq!(
            picks("1.x || >=2.0.0-beta.0").as_deref(),
            Some("2.0.0-beta.1")
        );
    }

    #[test]
    fn a_peer_takes_a_version_the_tree_holds_before_the_install_adds_one() {
        let dep = dependency("1.0.1", &["1.0.0", "1.0.1"], &[]);
        let advisory_on = OsvVulnerability::for_test("dep", "1.0.0", "GHSA-dep").fixed_in("1.0.1");
        let advisory = DependencyAdvisory {
            dependency: "dep",
            version: "1.0.0",
            vulnerability: &advisory_on,
        };
        let empty_cfg = lpm_workspace::AuditConfig::default();
        let no_ignores = super::super::ignore::IgnoreMatcher::new(&empty_cfg, 0, false);
        let check = |ranges: &[DeclaredRange], in_tree: &[&'static str]| {
            installs_no_affected_version(
                ranges,
                &dep,
                &in_tree.iter().copied().collect(),
                &[],
                &[&advisory],
                &no_ignores,
            )
            .unwrap()
        };
        let peer = |range: &str, optional| DeclaredRange {
            range: range.into(),
            slot: Slot::Peer { optional },
        };
        let dependency_on = |range: &str| DeclaredRange {
            range: range.into(),
            slot: Slot::Dependency,
        };

        assert!(check(&[dependency_on("*")], &["1.0.0"]));
        assert!(!check(&[peer("*", false)], &["1.0.0"]));
        assert!(!check(&[peer("*", false)], &["1.0.0", "1.0.1"]));
        assert!(check(&[peer(">=1.0.1", false)], &["1.0.0"]));
        assert!(check(&[peer("*", false)], &[]));
        assert!(!check(&[peer("1.0.0", false)], &[]));
        assert!(check(&[peer("1.0.0", true)], &[]));
        assert!(!check(
            &[dependency_on("1.0.1"), dependency_on("1.0.0")],
            &[]
        ));
    }

    #[test]
    fn an_install_with_its_lockfile_kept_keeps_a_locked_version_the_range_allows() {
        let dep = dependency("1.0.1", &["1.0.0", "1.0.1"], &[]);
        assert_eq!(
            version_an_install_picks(&dep, "^1.0.0", &["1.0.0"]).as_deref(),
            Some("1.0.0")
        );
        assert_eq!(
            version_an_install_picks(&dep, "^1.0.1", &["1.0.0"]).as_deref(),
            Some("1.0.1")
        );
    }

    #[test]
    fn dependency_metadata_comes_from_one_source_every_instance_agrees_on() {
        use NpmMetadataSource::{ConfiguredRegistry, PublicNpm};
        assert_eq!(
            dependency_metadata_source("dep", [Some(PublicNpm), Some(PublicNpm)]),
            Ok(PublicNpm)
        );
        assert!(
            dependency_metadata_source("dep", [Some(PublicNpm), Some(ConfiguredRegistry)])
                .unwrap_err()
                .contains("more than one registry")
        );
        assert!(
            dependency_metadata_source("dep", [Some(PublicNpm), None])
                .unwrap_err()
                .contains("refusing to disclose")
        );
        assert!(
            dependency_metadata_source("dep", [])
                .unwrap_err()
                .contains("no entry")
        );
    }

    #[test]
    fn audit_fix_range_pins_npm_alias_to_planned_target() {
        assert_eq!(
            audit_fix_range_for_target("npm:lodash@^4.17.0", "4.17.21").unwrap(),
            "npm:lodash@4.17.21"
        );
    }

    #[test]
    fn audit_fix_range_refuses_non_registry_source_protocol_rewrites() {
        for specifier in [
            "catalog:",
            "workspace:^",
            "file:../local-package",
            "git+https://github.com/example/package.git",
            "jsr:@scope/package@^1.0.0",
        ] {
            let error = audit_fix_range_for_target(specifier, "4.17.21").unwrap_err();
            assert!(
                error.contains("source protocol"),
                "unexpected error for {specifier}: {error}"
            );
        }
    }

    #[test]
    fn direct_dependency_inventory_applies_optional_precedence() {
        let document = serde_json::json!({
            "dependencies": {"shared": "1.0.0"},
            "optionalDependencies": {"shared": "1.0.1", "optional": "2.0.0"},
            "devDependencies": {"dev": "3.0.0"}
        });
        let dependencies = audit_fix_direct_deps_from_value(&document);
        assert_eq!(dependencies.len(), 3);
        let shared = dependencies
            .iter()
            .find(|dependency| dependency.local_name == "shared")
            .unwrap();
        assert_eq!(shared.current_range, "1.0.1");
        assert_eq!(shared.dependency_key, "optionalDependencies");
        assert!(shared.is_optional);
    }

    #[tokio::test]
    async fn a_dependency_locked_from_public_npm_is_looked_up_there() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let lpm = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(410)
                    .set_body_json(serde_json::json!({ "code": "npm_metadata_proxy_disabled" })),
            )
            .mount(&lpm)
            .await;
        let npm = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/lodash"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "lodash",
                "dist-tags": { "latest": "4.17.21" },
                "versions": {
                    "4.17.21": {
                        "name": "lodash",
                        "version": "4.17.21",
                        "dist": {
                            "tarball": format!("{}/lodash/-/lodash-4.17.21.tgz", npm.uri()),
                            "integrity": "sha512-lodash",
                        },
                    },
                },
            })))
            .mount(&npm)
            .await;
        let client = RegistryClient::new()
            .with_base_url(lpm.uri())
            .with_npm_registry_url(npm.uri())
            .with_cache_dir(None);

        let metadata =
            fetch_audit_fix_metadata(&client, "lodash", Some(NpmMetadataSource::PublicNpm))
                .await
                .unwrap();

        assert!(metadata.versions.contains_key("4.17.21"));
        assert!(lpm.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_invalid_lpm_package_name_is_reported_once_without_a_request() {
        use wiremock::MockServer;

        let lpm = MockServer::start().await;
        let client = RegistryClient::new()
            .with_base_url(lpm.uri())
            .with_cache_dir(None);

        let name = "@lpm.dev/no-owner-separator";

        let error = fetch_audit_fix_metadata(&client, name, None)
            .await
            .unwrap_err();

        assert_eq!(error.error_code(), "invalid_package_name");
        assert_eq!(
            error.to_string(),
            PackageName::parse(name).unwrap_err().to_string(),
            "the parser's error must pass through without a second label"
        );
        assert!(lpm.received_requests().await.unwrap().is_empty());
    }

    #[test]
    fn choose_audit_fix_target_requires_active_advisories_to_be_fixed_and_skips_unevaluable_ignored_advisories()
     {
        let metadata: PackageMetadata = serde_json::from_value(serde_json::json!({
            "name": "vuln-pkg",
            "dist-tags": { "latest": "1.0.2" },
            "versions": {
                "1.0.0": { "name": "vuln-pkg", "version": "1.0.0" },
                "1.0.1": { "name": "vuln-pkg", "version": "1.0.1" },
                "1.0.2": { "name": "vuln-pkg", "version": "1.0.2" }
            }
        }))
        .unwrap();

        // Candidate-only exception on 1.0.1 must NOT turn unpatched 1.0.1 into
        // a valid fix for an advisory that was active at 1.0.0 and fixed in 1.0.2.
        let candidate_only_cfg = lpm_workspace::parse_audit_config(Some(&serde_json::json!({
            "ignore": [{ "id": "GHSA-active-1111", "packages": ["vuln-pkg@1.0.1"] }]
        })))
        .unwrap();
        let candidate_matcher =
            super::super::ignore::IgnoreMatcher::new(&candidate_only_cfg, 0, false);
        let active_adv =
            OsvVulnerability::for_test("vuln-pkg", "1.0.0", "GHSA-active-1111").fixed_in("1.0.2");
        let picked = choose_audit_fix_target(
            "vuln-pkg",
            "1.0.0",
            &metadata,
            &[&active_adv],
            &candidate_matcher,
        )
        .expect("must skip unpatched 1.0.1 and pick 1.0.2");
        assert_eq!(picked, "1.0.2");

        // A globally-ignored advisory with unevaluable OSV affected ranges must
        // not block fixing another active advisory on the same package.
        let global_ignore_cfg = lpm_workspace::parse_audit_config(Some(&serde_json::json!({
            "ignore": ["GHSA-ignored-unevaluable"]
        })))
        .unwrap();
        let global_matcher = super::super::ignore::IgnoreMatcher::new(&global_ignore_cfg, 0, false);
        let unevaluable_ignored =
            OsvVulnerability::for_test("vuln-pkg", "1.0.0", "GHSA-ignored-unevaluable");
        let fixable_active =
            OsvVulnerability::for_test("vuln-pkg", "1.0.0", "GHSA-fixable-2222").fixed_in("1.0.1");
        let picked = choose_audit_fix_target(
            "vuln-pkg",
            "1.0.0",
            &metadata,
            &[&unevaluable_ignored, &fixable_active],
            &global_matcher,
        )
        .expect("globally ignored unevaluable advisory must not block active fix");
        assert_eq!(picked, "1.0.1");
    }

    #[tokio::test]
    async fn choose_verified_audit_fix_target_ignores_invalid_metadata_on_later_unused_batch_candidate()
     {
        use wiremock::matchers::{body_json, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let osv_url = format!("{}/v1/querybatch", server.uri());
        let _env = crate::test_env::ScopedEnv::set([("LPM_OSV_URL", osv_url.into())]);

        // First single-candidate probe (`1.0.1`) is vulnerable so the second
        // batched probe queries `[1.0.2, 1.0.3]` together.
        Mock::given(method("POST"))
            .and(path("/v1/querybatch"))
            .and(body_json(serde_json::json!({
                "queries": [{ "package": { "name": "batch-pkg", "ecosystem": "npm" }, "version": "1.0.1" }]
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "results": [{
                    "vulns": [{
                        "id": "GHSA-batch-101",
                        "summary": "vuln in 1.0.1",
                        "database_specific": { "severity": "HIGH" },
                        "affected": [{
                            "package": { "name": "batch-pkg", "ecosystem": "npm" },
                            "ranges": [{
                                "type": "SEMVER",
                                "events": [{ "introduced": "1.0.1" }, { "fixed": "1.0.2" }]
                            }]
                        }]
                    }]
                }]
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/v1/querybatch"))
            .and(body_json(serde_json::json!({
                "queries": [
                    { "package": { "name": "batch-pkg", "ecosystem": "npm" }, "version": "1.0.2" },
                    { "package": { "name": "batch-pkg", "ecosystem": "npm" }, "version": "1.0.3" }
                ]
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "results": [{ "vulns": [] }, { "vulns": [] }]
            })))
            .mount(&server)
            .await;

        // `1.0.3` has corrupted registry metadata (`version` field mismatches its key),
        // which must NOT abort selecting the earlier clean candidate `1.0.2`.
        let metadata: PackageMetadata = serde_json::from_value(serde_json::json!({
            "name": "batch-pkg",
            "dist-tags": { "latest": "1.0.3" },
            "versions": {
                "1.0.0": { "name": "batch-pkg", "version": "1.0.0" },
                "1.0.1": { "name": "batch-pkg", "version": "1.0.1" },
                "1.0.2": { "name": "batch-pkg", "version": "1.0.2" },
                "1.0.3": { "name": "batch-pkg", "version": "9.9.9" }
            }
        }))
        .unwrap();
        let adv_100 =
            OsvVulnerability::for_test("batch-pkg", "1.0.0", "GHSA-batch-100").fixed_in("1.0.1");
        let empty_cfg = lpm_workspace::AuditConfig::default();
        let matcher = super::super::ignore::IgnoreMatcher::new(&empty_cfg, 0, false);

        let selected = choose_verified_audit_fix_target(
            "batch-pkg",
            "1.0.0",
            &metadata,
            &[&adv_100],
            &empty_cfg,
            0,
            false,
            &matcher,
            true,
        )
        .await
        .expect("invalid metadata on unused later batch candidate 1.0.3 must not block 1.0.2");
        assert_eq!(selected, "1.0.2");

        // When the selected clean candidate itself has invalid metadata, validation must still fail.
        let bad_selected_metadata: PackageMetadata = serde_json::from_value(serde_json::json!({
            "name": "batch-pkg",
            "dist-tags": { "latest": "1.0.3" },
            "versions": {
                "1.0.0": { "name": "batch-pkg", "version": "1.0.0" },
                "1.0.1": { "name": "batch-pkg", "version": "1.0.1" },
                "1.0.2": { "name": "batch-pkg", "version": "9.9.9" },
                "1.0.3": { "name": "batch-pkg", "version": "1.0.3" }
            }
        }))
        .unwrap();
        let err = choose_verified_audit_fix_target(
            "batch-pkg",
            "1.0.0",
            &bad_selected_metadata,
            &[&adv_100],
            &empty_cfg,
            0,
            false,
            &matcher,
            true,
        )
        .await
        .expect_err("invalid metadata on the selected clean candidate must still be rejected");
        assert!(
            err.contains("1.0.2") || err.contains("9.9.9"),
            "unexpected validation error: {err}"
        );
    }

    #[tokio::test]
    async fn audit_fix_restores_node_modules_when_install_fails_mid_flight() {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use wiremock::matchers::{body_json, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let make_tarball = |name: &str, version: &str, body: &str| {
            let mut tar_bytes = Vec::new();
            {
                let mut builder = tar::Builder::new(&mut tar_bytes);
                let pkg_json =
                    format!(r#"{{"name":"{name}","version":"{version}","main":"index.js"}}"#);
                for (entry_path, content) in [
                    ("package/package.json", pkg_json.as_bytes()),
                    ("package/index.js", body.as_bytes()),
                ] {
                    let mut header = tar::Header::new_gnu();
                    header.set_size(content.len() as u64);
                    header.set_mode(0o644);
                    header.set_cksum();
                    builder
                        .append_data(&mut header, entry_path, content)
                        .unwrap();
                }
                builder.finish().unwrap();
            }
            let mut gz = GzEncoder::new(Vec::new(), Compression::default());
            std::io::Write::write_all(&mut gz, &tar_bytes).unwrap();
            gz.finish().unwrap()
        };

        let lpm_home = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        let server = MockServer::start().await;
        let osv_url = format!("{}/v1/querybatch", server.uri());
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", lpm_home.path().as_os_str().to_owned()),
            ("LPM_OSV_URL", osv_url.into()),
        ]);

        let t100 = make_tarball("midfail-pkg", "1.0.0", "module.exports = '1.0.0';\n");
        let sri100 = lpm_store::compute_sri_hash(&t100);
        let t101 = make_tarball("midfail-pkg", "1.0.1", "module.exports = '1.0.1';\n");
        let sri101 = lpm_store::compute_sri_hash(&t101);

        let pkg_metadata = serde_json::json!({
            "name": "midfail-pkg",
            "dist-tags": { "latest": "1.0.1" },
            "versions": {
                "1.0.0": {
                    "name": "midfail-pkg",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": format!("{}/midfail-pkg/-/midfail-pkg-1.0.0.tgz", server.uri()),
                        "integrity": sri100
                    }
                },
                "1.0.1": {
                    "name": "midfail-pkg",
                    "version": "1.0.1",
                    "dist": {
                        "tarball": format!("{}/midfail-pkg/-/midfail-pkg-1.0.1.tgz", server.uri()),
                        "integrity": sri101
                    }
                }
            }
        });
        Mock::given(method("GET"))
            .and(path("/api/registry/midfail-pkg"))
            .respond_with(ResponseTemplate::new(200).set_body_json(pkg_metadata.clone()))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/midfail-pkg"))
            .respond_with(ResponseTemplate::new(200).set_body_json(pkg_metadata))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/midfail-pkg/-/midfail-pkg-1.0.0.tgz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(t100))
            .mount(&server)
            .await;

        // Upgrading to 1.0.1 fails mid-install when fetching its tarball.
        Mock::given(method("GET"))
            .and(path("/midfail-pkg/-/midfail-pkg-1.0.1.tgz"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/v1/querybatch"))
            .and(body_json(serde_json::json!({
                "queries": [{ "package": { "name": "midfail-pkg", "ecosystem": "npm" }, "version": "1.0.0" }]
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "results": [{
                    "vulns": [{
                        "id": "GHSA-midfail-100",
                        "summary": "vuln in 1.0.0",
                        "database_specific": { "severity": "HIGH" },
                        "affected": [{
                            "package": { "name": "midfail-pkg", "ecosystem": "npm" },
                            "ranges": [{
                                "type": "SEMVER",
                                "events": [{ "introduced": "0" }, { "fixed": "1.0.1" }]
                            }]
                        }]
                    }]
                }]
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/v1/querybatch"))
            .and(body_json(serde_json::json!({
                "queries": [{ "package": { "name": "midfail-pkg", "ecosystem": "npm" }, "version": "1.0.1" }]
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "results": [{ "vulns": [] }]
            })))
            .mount(&server)
            .await;

        let pkg_json_path = project.path().join("package.json");
        let original_pkg_json =
            r#"{"name":"midfail-app","version":"1.0.0","dependencies":{"midfail-pkg":"1.0.0"}}"#;
        std::fs::write(&pkg_json_path, original_pkg_json).unwrap();
        std::fs::write(
            project.path().join(".npmrc"),
            format!("registry={}\n", server.uri()),
        )
        .unwrap();

        let client = RegistryClient::new()
            .with_base_url(server.uri())
            .with_npm_registry_url(server.uri())
            .with_cache_dir(None);

        crate::commands::install::run_silent_for_audit_fix(&client, project.path())
            .await
            .result
            .expect("initial install of 1.0.0 must succeed")
            .into_result(lpm_common::PoolAttributionRetry::ProjectInstall)
            .expect("initial install completion must succeed");

        let nm_index = project.path().join("node_modules/midfail-pkg/index.js");
        assert_eq!(
            std::fs::read_to_string(&nm_index).unwrap(),
            "module.exports = '1.0.0';\n"
        );
        // Simulate partial/damaged `node_modules` state during install so we
        // verify frozen restore actually runs on mid-install failure.
        std::fs::remove_file(&nm_index).unwrap();
        assert!(!nm_index.exists());

        let result = run_fix(&client, project.path(), true, false, false).await;
        assert!(
            result.is_err(),
            "audit fix must fail when the replacement install fails"
        );
        assert_eq!(
            std::fs::read_to_string(&pkg_json_path).unwrap(),
            original_pkg_json,
            "package.json must be rolled back on mid-install failure"
        );
        assert_eq!(
            std::fs::read_to_string(&nm_index).unwrap(),
            "module.exports = '1.0.0';\n",
            "node_modules must be restored when audit fix fails during install"
        );
    }

    #[test]
    fn workspace_protocol_specs_are_skipped_and_remapped_ids_translate() {
        assert!(is_workspace_protocol_spec("workspace:*"));
        assert!(is_workspace_protocol_spec("workspace:^"));
        assert!(is_workspace_protocol_spec("npm:@ws/lib@workspace:*"));
        assert!(!is_workspace_protocol_spec("^1.2.3"));
        assert!(!is_workspace_protocol_spec("npm:lodash@^4.17.21"));

        let orig_id = lpm_common::PackageInstanceId::derive("pkg", "1.0.0", "", "node_modules/pkg");
        let mapped_id = lpm_common::PackageInstanceId::derive(
            "pkg",
            "1.0.0",
            "",
            "packages/b/node_modules/pkg",
        );
        let locked = lpm_lockfile::LockedPackage {
            name: "pkg".into(),
            version: "1.0.0".into(),
            instance_id: Some(orig_id),
            ..Default::default()
        };
        let remap = HashMap::from([(orig_id, mapped_id)]);
        let translated = locked_package_for_merged_lookup(&locked, &remap);
        assert_eq!(translated.instance_id, Some(mapped_id));
    }
}
