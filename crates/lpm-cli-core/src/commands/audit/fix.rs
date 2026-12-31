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
struct AuditFixDeclaration {
    dependency_key: &'static str,
    current_range: String,
    is_optional: bool,
    unsupported_reason: Option<String>,
}

#[derive(Debug, Clone)]
struct AuditFixDirectDep {
    local_name: String,
    target_name: String,
    current_range: String,
    is_dev: bool,
    is_optional: bool,
    unsupported_reason: Option<String>,
    declarations: Vec<AuditFixDeclaration>,
}

#[derive(Debug, Clone)]
struct AuditFixSectionUpdate {
    dependency_key: &'static str,
    current_range: String,
    new_range: String,
}

#[derive(Debug, Clone)]
struct AuditFixPlan {
    name: String,
    target_name: String,
    from: String,
    to: String,
    current_range: String,
    new_range: String,
    is_dev: bool,
    is_optional: bool,
    vulnerability_ids: Vec<String>,
    updates: Vec<AuditFixSectionUpdate>,
}

#[derive(Debug, Clone)]
struct AuditFixSkipped {
    name: String,
    reason: String,
}

#[derive(Debug, Clone, serde::Serialize)]
struct AuditFixRemainingVulnerability {
    package: String,
    version: String,
    id: String,
    severity: String,
    direct: bool,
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

    let workspace_members = workspace_member_versions(project_dir);
    let mut direct_instances = HashSet::new();
    for (_, _, _, _, member_lockfile, _) in &member_inputs {
        collect_direct_package_instances(member_lockfile, &mut direct_instances);
    }

    let mut member_states: Vec<WorkspaceMemberFixState> = Vec::new();
    let mut all_planned = Vec::new();
    let mut all_skipped = Vec::new();
    let mut dry_run_importer_plans: Vec<(std::sync::Arc<lpm_lockfile::Lockfile>, HashSet<String>)> =
        Vec::with_capacity(member_inputs.len());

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
        let planned_result = plan_importer(
            client,
            &member_dir,
            &doc,
            &member_lockfile,
            &instance_id_remap,
            &workspace_members,
            &active_vulns_by_instance,
            &all_vulns_by_instance,
            active_lpm_advisories,
            &all_lpm_advisories,
            &audit_config,
            now_unix,
            no_ignores,
            &ignore_matcher,
            &mut dependency_metadata,
            true,
            json_output,
        )
        .await?;
        let planned_local_names: HashSet<String> = planned_result
            .planned
            .iter()
            .map(|fix| fix.name.clone())
            .collect();
        dry_run_importer_plans.push((std::sync::Arc::clone(&member_lockfile), planned_local_names));
        all_planned.extend(planned_result.planned.iter().cloned());
        all_skipped.extend(planned_result.skipped);
        if !planned_result.planned.is_empty() {
            member_states.push(WorkspaceMemberFixState {
                dir: member_dir,
                pkg_json_path: member_pkg_path,
                original_content,
                doc,
                planned: planned_result.planned,
            });
        }
    }

    all_planned.sort_by(|a, b| a.name.cmp(&b.name));
    all_skipped.sort_by(|a, b| a.name.cmp(&b.name));

    if all_planned.is_empty() || dry_run {
        let remaining = if dry_run && !all_planned.is_empty() {
            let importer_refs: Vec<(&lpm_lockfile::Lockfile, &HashSet<String>)> =
                dry_run_importer_plans
                    .iter()
                    .map(|(lf, planned_names)| (lf.as_ref(), planned_names))
                    .collect();
            let excluded_refs: Vec<&lpm_lockfile::Lockfile> = excluded_workspace_members
                .iter()
                .map(|m| m.lockfile.as_ref())
                .collect();
            remaining_for_dry_run_lockfiles(&active_osv_vulns, &importer_refs, &excluded_refs)
        } else {
            build_remaining_vulnerabilities(active_osv_vulns.iter().copied(), &direct_instances)
        };
        emit_audit_fix_report(
            &all_planned,
            &all_skipped,
            &remaining,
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
                    completions.push(completion);
                }

                let remaining = verify_workspace_audit_fixes(
                    client,
                    project_dir,
                    &member_states,
                    &audit_config,
                    now_unix,
                    no_ignores,
                )
                .await?;

                crate::commands::install::workspace_lockfile::commit_manifest_transaction(
                    transaction,
                );
                Ok((bypass_records, completions, remaining))
            },
        ),
    )
    .await;

    let (bypass_records, completions, remaining) = match fix_result {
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
        &remaining,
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

    let workspace_members = workspace_member_versions(project_dir);
    let empty_remap = HashMap::new();
    let planned_result = plan_importer(
        client,
        project_dir,
        &doc,
        lockfile,
        &empty_remap,
        &workspace_members,
        &active_vulns_by_instance,
        &all_vulns_by_instance,
        active_lpm_advisories,
        &all_lpm_advisories,
        &audit_config,
        now_unix,
        no_ignores,
        &ignore_matcher,
        &mut dependency_metadata,
        keeps_lockfile,
        json_output,
    )
    .await?;
    let mut planned = planned_result.planned;
    let mut skipped = planned_result.skipped;

    planned.sort_by(|a, b| a.name.cmp(&b.name));
    skipped.sort_by(|a, b| a.name.cmp(&b.name));

    if planned.is_empty() || dry_run {
        let remaining = if dry_run && !planned.is_empty() {
            let planned_local_names: HashSet<String> =
                planned.iter().map(|fix| fix.name.clone()).collect();
            remaining_for_dry_run_lockfiles(
                &active_osv_vulns,
                &[(lockfile.as_ref(), &planned_local_names)],
                &[],
            )
        } else {
            let mut direct_instances = HashSet::new();
            collect_direct_package_instances(lockfile, &mut direct_instances);
            build_remaining_vulnerabilities(active_osv_vulns.iter().copied(), &direct_instances)
        };
        emit_audit_fix_report(
            &planned,
            &skipped,
            &remaining,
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
                let remaining = verify_audit_fixes(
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
                Ok((firewall_bypassed, completion, remaining))
            },
        ),
    )
    .await;

    let (firewall_bypassed, completion, remaining) = match fix_result {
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
        &remaining,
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

struct ImporterFixPlanResult {
    planned: Vec<AuditFixPlan>,
    skipped: Vec<AuditFixSkipped>,
}

fn workspace_member_versions(project_dir: &Path) -> HashMap<String, String> {
    let Ok(Some(workspace)) = crate::workspace_discovery_cache::discover_workspace(project_dir)
    else {
        return HashMap::new();
    };
    workspace
        .members
        .iter()
        .filter_map(|member| {
            let name = member.package.name.as_deref()?;
            let version = member.package.version.as_deref()?;
            Some((name.to_string(), version.to_string()))
        })
        .collect()
}

fn is_range_linked_workspace_member(
    dep: &AuditFixDirectDep,
    lockfile: &lpm_lockfile::Lockfile,
    workspace_members: &HashMap<String, String>,
) -> bool {
    if lockfile.root_resolutions.contains_key(&dep.local_name) {
        return false;
    }
    let Some(ws_version_str) = workspace_members.get(&dep.target_name) else {
        return false;
    };
    let Ok(ws_version) = NpmVersion::parse(ws_version_str) else {
        return false;
    };
    dep.declarations.iter().all(|decl| {
        if is_workspace_protocol_spec(&decl.current_range) {
            return true;
        }
        decl.unsupported_reason.is_none()
            && !decl.current_range.starts_with("npm:")
            && NpmRange::parse_registry_spec(&decl.current_range)
                .is_ok_and(|range| range.satisfies(&ws_version))
    })
}

fn is_absent_optional_dependency(
    project_dir: &Path,
    dep: &AuditFixDirectDep,
    lockfile: &lpm_lockfile::Lockfile,
    instance_id_remap: &HashMap<lpm_common::PackageInstanceId, lpm_common::PackageInstanceId>,
    active_vulns_by_instance: &HashMap<(String, String), Vec<&OsvVulnerability>>,
    active_lpm_advisories: &LpmDependencyAdvisories<'_>,
) -> bool {
    if !dep.declarations.iter().all(|decl| decl.is_optional) {
        return false;
    }
    let Ok(manifest_path) = installed_direct_manifest_path(project_dir, &dep.local_name) else {
        return false;
    };
    let Some(pkg_dir) = manifest_path.parent() else {
        return false;
    };
    let not_found = matches!(
        std::fs::symlink_metadata(pkg_dir),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound
    );
    if !not_found {
        return false;
    }
    let Some(locked) = find_locked_root_package(lockfile, &dep.local_name) else {
        return true;
    };
    let platform_compatible =
        (locked.os.is_empty() && locked.cpu.is_empty() && locked.libc.is_empty())
            || lpm_resolver::is_platform_compatible_values(
                locked.os.iter().map(String::as_str),
                locked.cpu.iter().map(String::as_str),
                locked.libc.iter().map(String::as_str),
            );
    if !platform_compatible {
        return true;
    }
    let merged_locked = locked_package_for_merged_lookup(locked, instance_id_remap);
    let has_advisory = if locked.name.starts_with("@lpm.dev/") {
        !active_lpm_advisories.of(merged_locked.as_ref()).is_empty()
    } else {
        active_vulns_by_instance.contains_key(&(locked.name.clone(), locked.version.clone()))
    };
    !has_advisory
}

fn find_locked_root_package<'a>(
    lockfile: &'a lpm_lockfile::Lockfile,
    local_name: &str,
) -> Option<&'a lpm_lockfile::LockedPackage> {
    let root = lockfile.root_resolutions.get(local_name)?;
    if let Some(instance_id) = root.instance_id {
        return lockfile
            .packages
            .iter()
            .find(|pkg| pkg.instance_id == Some(instance_id));
    }
    let start = lockfile
        .packages
        .partition_point(|pkg| pkg.name.as_str() < root.package.as_str());
    let end = start
        + lockfile.packages[start..]
            .partition_point(|pkg| pkg.name.as_str() == root.package.as_str());
    lockfile.packages[start..end]
        .iter()
        .find(|pkg| pkg.version == root.version)
}

fn collect_direct_package_instances(
    lockfile: &lpm_lockfile::Lockfile,
    direct_instances: &mut HashSet<(String, String)>,
) {
    for root in lockfile.root_resolutions.values() {
        direct_instances.insert((root.package.clone(), root.version.clone()));
    }
}

fn build_remaining_vulnerabilities<'a>(
    vulns: impl IntoIterator<Item = &'a OsvVulnerability>,
    direct_instances: &HashSet<(String, String)>,
) -> Vec<AuditFixRemainingVulnerability> {
    let mut seen: HashSet<(String, String, String)> = HashSet::new();
    let mut remaining = Vec::new();
    for vuln in vulns {
        let key = (vuln.package.clone(), vuln.version.clone(), vuln.id.clone());
        if !seen.insert(key) {
            continue;
        }
        let direct = direct_instances.contains(&(vuln.package.clone(), vuln.version.clone()));
        remaining.push(AuditFixRemainingVulnerability {
            package: vuln.package.clone(),
            version: vuln.version.clone(),
            id: vuln.id.clone(),
            severity: vuln.severity.clone(),
            direct,
        });
    }
    remaining.sort_by(|a, b| {
        a.package
            .cmp(&b.package)
            .then_with(|| a.version.cmp(&b.version))
            .then_with(|| a.id.cmp(&b.id))
    });
    remaining
}

fn remaining_from_active_vulns(
    vulns: &[OsvVulnerability],
    direct_instances: &HashSet<(String, String)>,
) -> Vec<AuditFixRemainingVulnerability> {
    build_remaining_vulnerabilities(vulns.iter(), direct_instances)
}

fn collect_unplanned_reachable_packages(
    lockfile: &lpm_lockfile::Lockfile,
    planned_local_names: &HashSet<String>,
    still_reachable: &mut HashSet<(String, String)>,
    still_direct: &mut HashSet<(String, String)>,
) {
    let mut by_instance: HashMap<lpm_common::PackageInstanceId, usize> =
        HashMap::with_capacity(lockfile.packages.len());
    for (idx, pkg) in lockfile.packages.iter().enumerate() {
        if let Some(id) = pkg.instance_id {
            by_instance.insert(id, idx);
        }
    }

    let has_exact_graph = !by_instance.is_empty()
        && lockfile
            .root_resolutions
            .values()
            .all(|root| root.instance_id.is_some());

    if !has_exact_graph {
        // Legacy lockfiles without per-instance graph edges cannot prove a
        // transitive copy is unreachable, so retain every non-planned root and
        // every dependency referenced by any package (including planned roots'
        // transitive dependencies).
        let mut by_name: HashMap<&str, Vec<usize>> =
            HashMap::with_capacity(lockfile.packages.len());
        for (idx, pkg) in lockfile.packages.iter().enumerate() {
            by_name.entry(pkg.name.as_str()).or_default().push(idx);
        }
        let mut planned_coords: HashSet<(&str, &str)> = HashSet::new();
        for (local_name, root) in &lockfile.root_resolutions {
            if planned_local_names.contains(local_name) {
                planned_coords.insert((root.package.as_str(), root.version.as_str()));
            } else {
                still_direct.insert((root.package.clone(), root.version.clone()));
                still_reachable.insert((root.package.clone(), root.version.clone()));
            }
        }
        for pkg in &lockfile.packages {
            if !planned_coords.contains(&(pkg.name.as_str(), pkg.version.as_str())) {
                still_reachable.insert((pkg.name.clone(), pkg.version.clone()));
            }
            for dep_entry in &pkg.dependencies {
                let dep_name = dep_entry
                    .rsplit_once('@')
                    .map_or(dep_entry.as_str(), |(name, _)| name);
                if let Some(indices) = by_name.get(dep_name) {
                    for &dep_idx in indices {
                        let dep_pkg = &lockfile.packages[dep_idx];
                        still_reachable.insert((dep_pkg.name.clone(), dep_pkg.version.clone()));
                    }
                }
            }
        }
        return;
    }

    let mut planned_root_ids: HashSet<lpm_common::PackageInstanceId> =
        HashSet::with_capacity(planned_local_names.len());
    let mut planned_root_indices: HashSet<usize> =
        HashSet::with_capacity(planned_local_names.len());
    for (local_name, root) in &lockfile.root_resolutions {
        if planned_local_names.contains(local_name)
            && let Some(id) = root.instance_id
        {
            planned_root_ids.insert(id);
            if let Some(&idx) = by_instance.get(&id) {
                planned_root_indices.insert(idx);
            }
        }
    }

    let needs_legacy_peer_edge_index = lockfile
        .packages
        .iter()
        .any(|pkg| pkg.peer_targets.is_empty() && !pkg.peer_edges.is_empty());
    let peer_coord_index: HashMap<(&str, &str, Option<String>), Vec<usize>> =
        if needs_legacy_peer_edge_index {
            let mut index: HashMap<(&str, &str, Option<String>), Vec<usize>> =
                HashMap::with_capacity(lockfile.packages.len());
            for (idx, pkg) in lockfile.packages.iter().enumerate() {
                index
                    .entry((
                        pkg.name.as_str(),
                        pkg.version.as_str(),
                        locked_package_wrapper_id(pkg),
                    ))
                    .or_default()
                    .push(idx);
            }
            index
        } else {
            HashMap::new()
        };

    let enqueue_peers = |pkg: &lpm_lockfile::LockedPackage,
                         visited: &mut HashSet<usize>,
                         queue: &mut std::collections::VecDeque<usize>| {
        if !pkg.peer_targets.is_empty() {
            for target_id in pkg.peer_targets.values() {
                if planned_root_ids.contains(target_id) {
                    continue;
                }
                if let Some(&next_idx) = by_instance.get(target_id)
                    && visited.insert(next_idx)
                {
                    queue.push_back(next_idx);
                }
            }
        } else if !pkg.peer_edges.is_empty() {
            for edge in &pkg.peer_edges {
                let key = (
                    edge.target_name.as_str(),
                    edge.target_version.as_str(),
                    edge.target_wrapper_id.clone(),
                );
                if let Some(matches) = peer_coord_index.get(&key) {
                    for &next_idx in matches {
                        if lockfile.packages[next_idx]
                            .instance_id
                            .is_some_and(|id| planned_root_ids.contains(&id))
                        {
                            continue;
                        }
                        if visited.insert(next_idx) {
                            queue.push_back(next_idx);
                        }
                    }
                }
            }
        }
    };

    // Pass 1: traverse from all unplanned direct roots. Dependency edges may
    // still reach a package that is also a planned direct root (e.g. an
    // unplanned transitive copy), while peer edges to planned direct roots are
    // skipped because upgrading a peer host rebinds dependents to the new host.
    let mut unplanned_queue = std::collections::VecDeque::new();
    let mut unplanned_visited: HashSet<usize> = HashSet::new();
    for (local_name, root) in &lockfile.root_resolutions {
        if planned_local_names.contains(local_name) {
            continue;
        }
        still_direct.insert((root.package.clone(), root.version.clone()));
        still_reachable.insert((root.package.clone(), root.version.clone()));
        if let Some(id) = root.instance_id
            && let Some(&idx) = by_instance.get(&id)
            && unplanned_visited.insert(idx)
        {
            unplanned_queue.push_back(idx);
        }
    }
    while let Some(idx) = unplanned_queue.pop_front() {
        let pkg = &lockfile.packages[idx];
        still_reachable.insert((pkg.name.clone(), pkg.version.clone()));
        for target_id in pkg.dependency_targets.values() {
            if let Some(&next_idx) = by_instance.get(target_id)
                && unplanned_visited.insert(next_idx)
            {
                unplanned_queue.push_back(next_idx);
            }
        }
        enqueue_peers(pkg, &mut unplanned_visited, &mut unplanned_queue);
    }

    // Pass 2: traverse subgraphs under planned roots using Tarjan SCCs over
    // the non-Pass-1 dependency + non-planned-peer graph. Any non-planned node
    // reachable from a planned root remains visible, and a planned root `r`
    // remains visible if reachable from a planned root in a distinct SCC
    // (`pa -> pc -> pb`), while self-cycles (`A -> B -> A`) stay within `A`'s
    // own SCC and do not resurrect `A`.
    if planned_root_indices.is_empty() {
        return;
    }

    let collect_pass2_neighbors = |u: usize| -> Vec<usize> {
        let pkg = &lockfile.packages[u];
        let mut out = Vec::new();
        for target_id in pkg.dependency_targets.values() {
            if let Some(&next_idx) = by_instance.get(target_id)
                && !unplanned_visited.contains(&next_idx)
            {
                out.push(next_idx);
            }
        }
        if !pkg.peer_targets.is_empty() {
            for target_id in pkg.peer_targets.values() {
                if planned_root_ids.contains(target_id) {
                    continue;
                }
                if let Some(&next_idx) = by_instance.get(target_id)
                    && !unplanned_visited.contains(&next_idx)
                {
                    out.push(next_idx);
                }
            }
        } else if !pkg.peer_edges.is_empty() {
            for edge in &pkg.peer_edges {
                let key = (
                    edge.target_name.as_str(),
                    edge.target_version.as_str(),
                    edge.target_wrapper_id.clone(),
                );
                if let Some(matches) = peer_coord_index.get(&key) {
                    for &next_idx in matches {
                        if lockfile.packages[next_idx]
                            .instance_id
                            .is_some_and(|id| planned_root_ids.contains(&id))
                        {
                            continue;
                        }
                        if !unplanned_visited.contains(&next_idx) {
                            out.push(next_idx);
                        }
                    }
                }
            }
        }
        out
    };

    const UNVISITED: u32 = u32::MAX;
    let node_count = lockfile.packages.len();
    let mut index_of = vec![UNVISITED; node_count];
    let mut lowlink = vec![0u32; node_count];
    let mut on_stack = vec![false; node_count];
    let mut scc_of = vec![UNVISITED; node_count];
    let mut scc_nodes: Vec<Vec<usize>> = Vec::new();
    let mut tarjan_stack: Vec<usize> = Vec::new();
    let mut call_stack: Vec<(usize, Vec<usize>, usize)> = Vec::new();
    let mut next_index: u32 = 0;

    for &start in &planned_root_indices {
        if unplanned_visited.contains(&start) || index_of[start] != UNVISITED {
            continue;
        }
        index_of[start] = next_index;
        lowlink[start] = next_index;
        next_index += 1;
        on_stack[start] = true;
        tarjan_stack.push(start);
        call_stack.push((start, collect_pass2_neighbors(start), 0));

        while let Some((u, neighbors, edge_i)) = call_stack.last_mut() {
            let u = *u;
            if *edge_i < neighbors.len() {
                let v = neighbors[*edge_i];
                *edge_i += 1;
                if index_of[v] == UNVISITED {
                    index_of[v] = next_index;
                    lowlink[v] = next_index;
                    next_index += 1;
                    on_stack[v] = true;
                    tarjan_stack.push(v);
                    call_stack.push((v, collect_pass2_neighbors(v), 0));
                } else if on_stack[v] {
                    lowlink[u] = lowlink[u].min(index_of[v]);
                }
            } else {
                call_stack.pop();
                if lowlink[u] == index_of[u] {
                    let scc_id = scc_nodes.len() as u32;
                    let mut comp = Vec::new();
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack[w] = false;
                        scc_of[w] = scc_id;
                        comp.push(w);
                        if w == u {
                            break;
                        }
                    }
                    scc_nodes.push(comp);
                }
                if let Some((parent, _, _)) = call_stack.last() {
                    lowlink[*parent] = lowlink[*parent].min(lowlink[u]);
                }
            }
        }
    }

    // Tarjan emits SCCs in reverse topological order (every cross-SCC edge goes
    // from a higher SCC index to a lower SCC index). Since Tarjan starts only
    // from planned roots, every discovered SCC is reachable from at least one
    // planned root; a planned root remains reachable only if reached from a
    // distinct planned root (either via an upstream SCC or by sharing an SCC
    // with another planned root).
    let num_sccs = scc_nodes.len();
    let mut from_other_planned = vec![false; num_sccs];
    for c in (0..num_sccs).rev() {
        let planned_in_scc = scc_nodes[c]
            .iter()
            .filter(|idx| planned_root_indices.contains(idx))
            .count();
        if planned_in_scc >= 2 {
            from_other_planned[c] = true;
        }
        for &u in &scc_nodes[c] {
            for v in collect_pass2_neighbors(u) {
                let cv = scc_of[v] as usize;
                if cv != c {
                    from_other_planned[cv] = true;
                }
            }
        }
    }
    for (c, nodes) in scc_nodes.iter().enumerate() {
        for &idx in nodes {
            if !planned_root_indices.contains(&idx) || from_other_planned[c] {
                let pkg = &lockfile.packages[idx];
                still_reachable.insert((pkg.name.clone(), pkg.version.clone()));
            }
        }
    }
}

fn locked_package_wrapper_id(package: &lpm_lockfile::LockedPackage) -> Option<String> {
    match package.source_kind() {
        Some(Ok(lpm_lockfile::Source::Registry { .. })) | None => None,
        Some(Ok(source)) => Some(source.source_id()),
        Some(Err(_)) => None,
    }
}

fn remaining_for_dry_run_lockfiles(
    active_vulns: &[&OsvVulnerability],
    importers: &[(&lpm_lockfile::Lockfile, &HashSet<String>)],
    excluded_lockfiles: &[&lpm_lockfile::Lockfile],
) -> Vec<AuditFixRemainingVulnerability> {
    let mut still_reachable: HashSet<(String, String)> = HashSet::new();
    let mut still_direct: HashSet<(String, String)> = HashSet::new();
    for &(lockfile, planned_local_names) in importers {
        collect_unplanned_reachable_packages(
            lockfile,
            planned_local_names,
            &mut still_reachable,
            &mut still_direct,
        );
    }
    for &excluded in excluded_lockfiles {
        collect_direct_package_instances(excluded, &mut still_direct);
        for pkg in &excluded.packages {
            still_reachable.insert((pkg.name.clone(), pkg.version.clone()));
        }
    }
    build_remaining_vulnerabilities(
        active_vulns
            .iter()
            .copied()
            .filter(|vuln| still_reachable.contains(&(vuln.package.clone(), vuln.version.clone()))),
        &still_direct,
    )
}

#[allow(clippy::too_many_arguments)]
async fn plan_importer(
    client: &RegistryClient,
    importer_dir: &Path,
    doc: &serde_json::Value,
    lockfile: &lpm_lockfile::Lockfile,
    instance_id_remap: &HashMap<lpm_common::PackageInstanceId, lpm_common::PackageInstanceId>,
    workspace_members: &HashMap<String, String>,
    active_vulns_by_instance: &HashMap<(String, String), Vec<&OsvVulnerability>>,
    all_vulns_by_instance: &HashMap<(String, String), Vec<&OsvVulnerability>>,
    active_lpm_advisories: &LpmDependencyAdvisories<'_>,
    all_lpm_advisories: &LpmDependencyAdvisories<'_>,
    audit_config: &lpm_workspace::AuditConfig,
    now_unix: i64,
    no_ignores: bool,
    ignore_matcher: &super::ignore::IgnoreMatcher<'_>,
    dependency_metadata: &mut DependencyCache,
    keeps_lockfile: bool,
    json_output: bool,
) -> Result<ImporterFixPlanResult, LpmError> {
    let package_json = lpm_workspace::package_json_from_value(doc)
        .map_err(|error| LpmError::PackageJson(format!("failed to parse package.json: {error}")))?;
    let constraints = crate::upgrade_constraints::UpgradeConstraints::load(
        importer_dir,
        &package_json,
        json_output,
    )?;

    let root_index = LockfileRootIndex::new(Some(lockfile));
    let mut planned = Vec::new();
    let mut skipped = Vec::new();

    for dep in audit_fix_direct_deps_from_value(doc) {
        if dep
            .declarations
            .iter()
            .all(|decl| is_workspace_protocol_spec(&decl.current_range))
        {
            continue;
        }

        // For specs the fixer cannot rewrite (git, tarball URL, file:, link:,
        // catalog:, jsr:), check advisories using the lockfile's real resolved
        // package identity and skip silently when clean.
        if dep
            .declarations
            .iter()
            .all(|decl| decl.unsupported_reason.is_some())
        {
            let has_advisory =
                if let Some(locked) = find_locked_root_package(lockfile, &dep.local_name) {
                    let merged_locked = locked_package_for_merged_lookup(locked, instance_id_remap);
                    if locked.name.starts_with("@lpm.dev/") {
                        !active_lpm_advisories.of(merged_locked.as_ref()).is_empty()
                    } else {
                        active_vulns_by_instance
                            .contains_key(&(locked.name.clone(), locked.version.clone()))
                    }
                } else {
                    active_vulns_by_instance
                        .keys()
                        .any(|(pkg, _)| pkg == &dep.target_name || pkg == &dep.local_name)
                        || lockfile.packages.iter().any(|pkg| {
                            (pkg.name == dep.target_name || pkg.name == dep.local_name)
                                && pkg.name.starts_with("@lpm.dev/")
                                && !active_lpm_advisories
                                    .of(locked_package_for_merged_lookup(pkg, instance_id_remap)
                                        .as_ref())
                                    .is_empty()
                        })
                };
            if has_advisory {
                skipped.push(AuditFixSkipped {
                    name: dep.local_name,
                    reason: dep.unsupported_reason.unwrap_or_else(|| {
                        "dependency specifier cannot be updated automatically".to_string()
                    }),
                });
            }
            continue;
        }

        if is_range_linked_workspace_member(&dep, lockfile, workspace_members) {
            continue;
        }
        if is_absent_optional_dependency(
            importer_dir,
            &dep,
            lockfile,
            instance_id_remap,
            active_vulns_by_instance,
            active_lpm_advisories,
        ) {
            continue;
        }

        let target_name = dep.target_name.as_str();
        let locked_package = match select_installed_direct_locked_package(
            importer_dir,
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
        let merged_locked = locked_package_for_merged_lookup(locked_package, instance_id_remap);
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
            let Some(vulns) =
                active_vulns_by_instance.get(&(target_name.to_string(), installed_version.clone()))
            else {
                continue;
            };
            Some(vulns)
        };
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
                all_lpm_advisories.of(merged_locked.as_ref()),
                ignore_matcher,
                dependency_metadata,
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
                audit_config,
                now_unix,
                no_ignores,
                ignore_matcher,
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

        if let Ok(natural_target) = NpmVersion::parse(&target)
            && let Some(entry) =
                constraints.blocking_override(&dep.local_name, target_name, &natural_target)
        {
            skipped.push(AuditFixSkipped {
                name: dep.local_name,
                reason: format!(
                    "dependency is constrained by override `{}`",
                    entry.source_display()
                ),
            });
            continue;
        }
        if let Some(invalidation) =
            constraints.patch_invalidation(target_name, installed_version, &target)
        {
            skipped.push(AuditFixSkipped {
                name: dep.local_name,
                reason: format!(
                    "upgrade from {} to {} would invalidate patch `{}` ({})",
                    invalidation.from_version,
                    invalidation.to_version,
                    invalidation.key,
                    invalidation.patch_path,
                ),
            });
            continue;
        }

        let mut updates = Vec::with_capacity(dep.declarations.len());
        let mut range_error = None;
        for decl in &dep.declarations {
            match audit_fix_range_for_target(&decl.current_range, &target) {
                Ok(new_range) => updates.push(AuditFixSectionUpdate {
                    dependency_key: decl.dependency_key,
                    current_range: decl.current_range.clone(),
                    new_range,
                }),
                Err(reason) => {
                    range_error = Some(reason);
                    break;
                }
            }
        }
        if let Some(reason) = range_error {
            skipped.push(AuditFixSkipped {
                name: dep.local_name,
                reason,
            });
            continue;
        }
        let primary_new_range = updates
            .first()
            .map_or_else(|| target.clone(), |u| u.new_range.clone());

        planned.push(AuditFixPlan {
            name: dep.local_name,
            target_name: target_name.to_string(),
            from: installed_version.clone(),
            to: target,
            current_range: dep.current_range,
            new_range: primary_new_range,
            is_dev: dep.is_dev,
            is_optional: dep.is_optional,
            vulnerability_ids,
            updates,
        });
    }

    Ok(ImporterFixPlanResult { planned, skipped })
}

fn audit_fix_direct_deps_from_value(doc: &serde_json::Value) -> Vec<AuditFixDirectDep> {
    let mut deps: Vec<AuditFixDirectDep> = Vec::new();
    let mut index_by_name: HashMap<String, usize> = HashMap::new();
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
                let declaration = AuditFixDeclaration {
                    dependency_key: key,
                    current_range: range.to_string(),
                    is_optional,
                    unsupported_reason: unsupported_reason.clone(),
                };
                if let Some(&idx) = index_by_name.get(name) {
                    let existing = &mut deps[idx];
                    if existing.unsupported_reason.is_none() {
                        if let Some(reason) = unsupported_reason {
                            existing.unsupported_reason = Some(reason);
                        } else if target_name != existing.target_name {
                            existing.unsupported_reason = Some(format!(
                                "dependency '{name}' declares conflicting targets ('{}' and '{target_name}') across manifest sections",
                                existing.target_name
                            ));
                        }
                    }
                    existing.declarations.push(declaration);
                } else {
                    let idx = deps.len();
                    index_by_name.insert(name.clone(), idx);
                    deps.push(AuditFixDirectDep {
                        local_name: name.clone(),
                        target_name,
                        current_range: range.to_string(),
                        is_dev,
                        is_optional,
                        unsupported_reason,
                        declarations: vec![declaration],
                    });
                }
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
        for update in &fix.updates {
            let dep_key = update.dependency_key;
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
                    if current != &update.current_range {
                        return Err(LpmError::ProjectFile(format!(
                            "package.json drifted before audit fix could write {}: expected `{}`, found `{}`",
                            fix.name, update.current_range, current
                        )));
                    }
                    *current = update.new_range.clone();
                }
                _ => {
                    return Err(LpmError::ProjectFile(format!(
                        "package.json is missing string dependency entry `{}` in `{dep_key}`",
                        fix.name
                    )));
                }
            }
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
) -> Result<Vec<AuditFixRemainingVulnerability>, LpmError> {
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

    let packages = discovery::discovered_packages_from_lpm_lockfile(project_dir, &lockfile)?;
    let osv_outcome = run_osv_scan(&packages, true).await;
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
    let lpm_advisories = LpmDependencyAdvisories::new(&packages, &active_osv);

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

    let mut direct_instances = HashSet::new();
    collect_direct_package_instances(&lockfile, &mut direct_instances);
    Ok(remaining_from_active_vulns(&active_osv, &direct_instances))
}

async fn verify_workspace_audit_fixes(
    client: &RegistryClient,
    workspace_root: &Path,
    member_states: &[WorkspaceMemberFixState],
    audit_config: &lpm_workspace::AuditConfig,
    now_unix: i64,
    no_ignores: bool,
) -> Result<Vec<AuditFixRemainingVulnerability>, LpmError> {
    let mut member_lockfiles = Vec::with_capacity(member_states.len());
    for member in member_states {
        let lockfile = crate::commands::install::workspace_lockfile::read_project(&member.dir)
            .map_err(|error| {
                LpmError::Audit(format!("failed to verify updated lpm.lock: {error}"))
            })?;
        let root_index = LockfileRootIndex::new(Some(&lockfile));
        for fix in &member.planned {
            let installed = select_installed_direct_locked_package(
                &member.dir,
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
        }
        member_lockfiles.push((member, lockfile));
    }

    let (discovery, snapshot) =
        match discovery::discover_packages_retaining_lpm_lockfile_for_fix(workspace_root)? {
            SnapshotDiscovery::Lpm {
                discovery,
                snapshot,
            } => (discovery, snapshot),
            SnapshotDiscovery::Other(other) => {
                return Err(LpmError::Audit(format!(
                    "audit fix verification expected an LPM workspace lockfile, found {}",
                    other.manager
                )));
            }
        };

    // Build the post-fix package inventory from the LIVE staged workspace
    // lockfile projections (`read_project`), because `verify_workspace_audit_fixes`
    // runs inside `scope_workspace_mutation_if_present` before `lpm.lock` is
    // committed to disk.
    let mut staged_member_packages: Vec<Vec<discovery::DiscoveredPackage>> =
        Vec::with_capacity(member_lockfiles.len());
    let mut all_packages: Vec<discovery::DiscoveredPackage> = Vec::new();
    let mut direct_instances: HashSet<(String, String)> = HashSet::new();

    for (member, lockfile) in &member_lockfiles {
        collect_direct_package_instances(lockfile, &mut direct_instances);
        let pkgs = discovery::discovered_packages_from_lpm_lockfile(&member.dir, lockfile)?;
        all_packages.extend(pkgs.iter().cloned());
        staged_member_packages.push(pkgs);
    }

    let is_already_staged = |dir: &Path| {
        member_lockfiles
            .iter()
            .any(|(member, _)| lpm_workspace::is_same_directory(&member.dir, dir))
    };
    if snapshot.root_importer.is_some() && !is_already_staged(workspace_root) {
        let live_root_lf = crate::commands::install::workspace_lockfile::read_project(
            workspace_root,
        )
        .map_err(|error| {
            LpmError::Audit(format!("failed to verify workspace root lpm.lock: {error}"))
        })?;
        collect_direct_package_instances(&live_root_lf, &mut direct_instances);
        all_packages.extend(discovery::discovered_packages_from_lpm_lockfile(
            workspace_root,
            &live_root_lf,
        )?);
    }
    for wm in &discovery.workspace_members {
        if is_already_staged(&wm.project_root) {
            continue;
        }
        let live_member_lf = crate::commands::install::workspace_lockfile::read_project(
            &wm.project_root,
        )
        .map_err(|error| {
            LpmError::Audit(format!(
                "failed to verify workspace member {} lpm.lock: {error}",
                wm.project_root.display()
            ))
        })?;
        collect_direct_package_instances(&live_member_lf, &mut direct_instances);
        all_packages.extend(discovery::discovered_packages_from_lpm_lockfile(
            &wm.project_root,
            &live_member_lf,
        )?);
    }
    for excluded in &snapshot.excluded_workspace_members {
        collect_direct_package_instances(&excluded.lockfile, &mut direct_instances);
        all_packages.extend(discovery::discovered_packages_from_lpm_lockfile(
            workspace_root,
            &excluded.lockfile,
        )?);
    }

    let osv_outcome = run_osv_scan(&all_packages, true).await;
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

    for ((member, lockfile), member_packages) in
        member_lockfiles.iter().zip(&staged_member_packages)
    {
        let root_index = LockfileRootIndex::new(Some(lockfile));
        let lpm_advisories = LpmDependencyAdvisories::new(member_packages, &active_osv);
        for fix in &member.planned {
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
                let installed = select_installed_direct_locked_package(
                    &member.dir,
                    lockfile,
                    &root_index,
                    &fix.name,
                    &fix.target_name,
                )
                .map_err(LpmError::Audit)?;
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
    }

    Ok(remaining_from_active_vulns(&active_osv, &direct_instances))
}

#[allow(clippy::too_many_arguments)]
fn emit_audit_fix_report(
    fixes: &[AuditFixPlan],
    skipped: &[AuditFixSkipped],
    remaining: &[AuditFixRemainingVulnerability],
    ignored_vulnerabilities: usize,
    dry_run: bool,
    json_output: bool,
    elapsed: std::time::Duration,
    firewall_bypassed: &crate::commands::install::FirewallBypassRecord,
) -> Result<(), LpmError> {
    emit_audit_fix_report_with_security(
        fixes,
        skipped,
        remaining,
        ignored_vulnerabilities,
        dry_run,
        json_output,
        elapsed,
        firewall_bypassed.security_json(),
    )
}

#[allow(clippy::too_many_arguments)]
fn emit_audit_fix_report_with_security(
    fixes: &[AuditFixPlan],
    skipped: &[AuditFixSkipped],
    remaining: &[AuditFixRemainingVulnerability],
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
            "remaining_vulnerabilities": remaining.len(),
            "remaining": remaining,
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
            let (is_warning, banner) =
                empty_fixes_no_skips_banner(remaining, ignored_vulnerabilities);
            if is_warning {
                install_ui::warn_untrusted(&banner);
            } else {
                install_ui::done_untrusted(&banner);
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
        emit_remaining_vulnerabilities_warning(remaining);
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
    emit_remaining_vulnerabilities_warning(remaining);
    Ok(())
}

fn empty_fixes_no_skips_banner(
    remaining: &[AuditFixRemainingVulnerability],
    ignored_vulnerabilities: usize,
) -> (bool, String) {
    if remaining.iter().any(|vuln| vuln.direct) {
        (
            true,
            "No direct dependency fixes could be applied".to_string(),
        )
    } else if ignored_vulnerabilities > 0 {
        (
            false,
            format!(
                "No unignored OSV vulnerabilities found in direct dependencies ({ignored_vulnerabilities} OSV finding{} across project ignored via `lpm.audit.ignore`)",
                if ignored_vulnerabilities == 1 {
                    ""
                } else {
                    "s"
                }
            ),
        )
    } else {
        (
            false,
            "No OSV vulnerabilities found in direct dependencies".to_string(),
        )
    }
}

fn emit_remaining_vulnerabilities_warning(remaining: &[AuditFixRemainingVulnerability]) {
    if remaining.is_empty() {
        return;
    }
    let transitive_only = remaining.iter().all(|vuln| !vuln.direct);
    let suffix = if transitive_only {
        " (transitive; run `lpm audit` for details)"
    } else {
        " (run `lpm audit` for details)"
    };
    install_ui::warn_untrusted(&format!(
        "{} {} remaining{suffix}",
        remaining.len(),
        if remaining.len() == 1 {
            "vulnerability"
        } else {
            "vulnerabilities"
        },
    ));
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
        assert_eq!(
            shared.declarations[0].dependency_key,
            "optionalDependencies"
        );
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

    #[tokio::test]
    async fn workspace_audit_fix_verification_catches_still_vulnerable_member_fix_and_reports_member_remaining()
     {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use wiremock::matchers::{body_json, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let make_tarball = |name: &str, version: &str, pkg_extra: &str| {
            let mut tar_bytes = Vec::new();
            {
                let mut builder = tar::Builder::new(&mut tar_bytes);
                let pkg_json = format!(
                    r#"{{"name":"{name}","version":"{version}","main":"index.js"{pkg_extra}}}"#
                );
                let body = format!("module.exports = '{name}@{version}';\n");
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
        let ws = tempfile::tempdir().unwrap();
        let server = MockServer::start().await;
        let osv_url = format!("{}/v1/querybatch", server.uri());
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", lpm_home.path().as_os_str().to_owned()),
            ("LPM_OSV_URL", osv_url.into()),
        ]);

        let va100 = make_tarball("ws-vuln-a", "1.0.0", "");
        let va101 = make_tarball("ws-vuln-a", "1.0.1", "");
        let parent100 = make_tarball(
            "ws-parent",
            "1.0.0",
            r#","dependencies":{"ws-trans":"1.0.0"}"#,
        );
        let trans100 = make_tarball("ws-trans", "1.0.0", "");

        let sri_va100 = lpm_store::compute_sri_hash(&va100);
        let sri_va101 = lpm_store::compute_sri_hash(&va101);
        let sri_parent100 = lpm_store::compute_sri_hash(&parent100);
        let sri_trans100 = lpm_store::compute_sri_hash(&trans100);

        for (pkg, ver, bytes) in [
            ("ws-vuln-a", "1.0.0", va100),
            ("ws-vuln-a", "1.0.1", va101),
            ("ws-parent", "1.0.0", parent100),
            ("ws-trans", "1.0.0", trans100),
        ] {
            Mock::given(method("GET"))
                .and(path(format!("/{pkg}/-/{pkg}-{ver}.tgz")))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(bytes))
                .mount(&server)
                .await;
        }

        let va_meta = serde_json::json!({
            "name": "ws-vuln-a",
            "dist-tags": { "latest": "1.0.1" },
            "versions": {
                "1.0.0": {
                    "name": "ws-vuln-a",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": format!("{}/ws-vuln-a/-/ws-vuln-a-1.0.0.tgz", server.uri()),
                        "integrity": sri_va100
                    }
                },
                "1.0.1": {
                    "name": "ws-vuln-a",
                    "version": "1.0.1",
                    "dist": {
                        "tarball": format!("{}/ws-vuln-a/-/ws-vuln-a-1.0.1.tgz", server.uri()),
                        "integrity": sri_va101
                    }
                }
            }
        });
        Mock::given(method("GET"))
            .and(path("/api/registry/ws-vuln-a"))
            .respond_with(ResponseTemplate::new(200).set_body_json(va_meta.clone()))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/ws-vuln-a"))
            .respond_with(ResponseTemplate::new(200).set_body_json(va_meta))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/ws-parent"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "ws-parent",
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": {
                        "name": "ws-parent",
                        "version": "1.0.0",
                        "dependencies": { "ws-trans": "1.0.0" },
                        "dist": {
                            "tarball": format!("{}/ws-parent/-/ws-parent-1.0.0.tgz", server.uri()),
                            "integrity": sri_parent100
                        }
                    }
                }
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/ws-trans"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "ws-trans",
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": {
                        "name": "ws-trans",
                        "version": "1.0.0",
                        "dist": {
                            "tarball": format!("{}/ws-trans/-/ws-trans-1.0.0.tgz", server.uri()),
                            "integrity": sri_trans100
                        }
                    }
                }
            })))
            .mount(&server)
            .await;

        // First OSV scan sees ws-vuln-a@1.0.0 (fixed in 1.0.1) and transitive ws-trans@1.0.0.
        // Candidate check for ws-vuln-a@1.0.1 returns clean once, then post-install verification
        // reports ws-vuln-a@1.0.1 as STILL vulnerable (e.g. newly published advisory / OSV mismatch)
        // so workspace verification MUST catch it and roll back!
        Mock::given(method("POST"))
            .and(path("/v1/querybatch"))
            .and(body_json(serde_json::json!({
                "queries": [{ "package": { "name": "ws-vuln-a", "ecosystem": "npm" }, "version": "1.0.1" }]
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "results": [{ "vulns": [] }]
            })))
            .up_to_n_times(1)
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/v1/querybatch"))
            .respond_with(|req: &wiremock::Request| {
                let body: serde_json::Value = req.body_json().unwrap();
                let queries = body["queries"].as_array().unwrap();
                let results: Vec<serde_json::Value> = queries
                    .iter()
                    .map(|q| {
                        let name = q["package"]["name"].as_str().unwrap();
                        let version = q["version"].as_str().unwrap();
                        match (name, version) {
                            ("ws-vuln-a", "1.0.0") => serde_json::json!({
                                "vulns": [{
                                    "id": "GHSA-ws-a-100",
                                    "summary": "vuln in ws-vuln-a 1.0.0",
                                    "database_specific": { "severity": "HIGH" },
                                    "affected": [{
                                        "package": { "name": "ws-vuln-a", "ecosystem": "npm" },
                                        "ranges": [{
                                            "type": "SEMVER",
                                            "events": [{ "introduced": "0" }, { "fixed": "1.0.1" }]
                                        }]
                                    }]
                                }]
                            }),
                            ("ws-vuln-a", "1.0.1") => serde_json::json!({
                                "vulns": [{
                                    "id": "GHSA-ws-a-101-still-vuln",
                                    "summary": "still vulnerable in 1.0.1",
                                    "database_specific": { "severity": "CRITICAL" },
                                    "affected": [{
                                        "package": { "name": "ws-vuln-a", "ecosystem": "npm" },
                                        "ranges": [{
                                            "type": "SEMVER",
                                            "events": [{ "introduced": "0" }]
                                        }]
                                    }]
                                }]
                            }),
                            ("ws-trans", "1.0.0") => serde_json::json!({
                                "vulns": [{
                                    "id": "GHSA-ws-trans-100",
                                    "summary": "transitive vuln in ws-trans 1.0.0",
                                    "database_specific": { "severity": "MODERATE" },
                                    "affected": [{
                                        "package": { "name": "ws-trans", "ecosystem": "npm" },
                                        "ranges": [{
                                            "type": "SEMVER",
                                            "events": [{ "introduced": "0" }]
                                        }]
                                    }]
                                }]
                            }),
                            _ => serde_json::json!({ "vulns": [] }),
                        }
                    })
                    .collect();
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "results": results }))
            })
            .mount(&server)
            .await;

        std::fs::write(
            ws.path().join("package.json"),
            r#"{"name":"ws-root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        let pkg_a = ws.path().join("packages/a");
        let pkg_b = ws.path().join("packages/b");
        std::fs::create_dir_all(&pkg_a).unwrap();
        std::fs::create_dir_all(&pkg_b).unwrap();
        let orig_a = r#"{"name":"@ws/a","version":"1.0.0","dependencies":{"ws-vuln-a":"1.0.0"}}"#;
        std::fs::write(pkg_a.join("package.json"), orig_a).unwrap();
        std::fs::write(
            pkg_b.join("package.json"),
            r#"{"name":"@ws/b","version":"1.0.0","dependencies":{"ws-parent":"1.0.0"}}"#,
        )
        .unwrap();
        std::fs::write(
            ws.path().join(".npmrc"),
            format!("registry={}\n", server.uri()),
        )
        .unwrap();

        let client = RegistryClient::new()
            .with_base_url(server.uri())
            .with_npm_registry_url(server.uri())
            .with_cache_dir(None);

        // Install both workspace members.
        for dir in [&pkg_a, &pkg_b] {
            crate::commands::install::run_silent_for_audit_fix(&client, dir)
                .await
                .result
                .expect("initial workspace member install must succeed")
                .into_result(lpm_common::PoolAttributionRetry::ProjectInstall)
                .unwrap();
        }

        // Running audit fix from workspace root MUST detect that packages/a's ws-vuln-a@1.0.1
        // is still vulnerable during verification and roll back packages/a/package.json!
        let err = run_fix(&client, ws.path(), true, false, false)
            .await
            .expect_err("workspace verification must fail when a member fix is still vulnerable");
        assert!(
            err.to_string().contains("still vulnerable"),
            "unexpected error: {err}"
        );
        assert_eq!(
            std::fs::read_to_string(pkg_a.join("package.json")).unwrap(),
            orig_a,
            "packages/a/package.json must be rolled back when workspace verification fails"
        );

        // Now verify that when packages/a's fix IS clean, `verify_workspace_audit_fixes`
        // scans all workspace members and reports `packages/b`'s unfixable transitive
        // vulnerability (`ws-trans@1.0.0`) in `remaining` with `direct == false`.
        let clean_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/querybatch"))
            .respond_with(|req: &wiremock::Request| {
                let body: serde_json::Value = req.body_json().unwrap();
                let queries = body["queries"].as_array().unwrap();
                let results: Vec<serde_json::Value> = queries
                    .iter()
                    .map(|q| {
                        let name = q["package"]["name"].as_str().unwrap();
                        let version = q["version"].as_str().unwrap();
                        if (name, version) == ("ws-trans", "1.0.0") {
                            serde_json::json!({
                                "vulns": [{
                                    "id": "GHSA-ws-trans-100",
                                    "summary": "transitive vuln in ws-trans 1.0.0",
                                    "database_specific": { "severity": "MODERATE" },
                                    "affected": [{
                                        "package": { "name": "ws-trans", "ecosystem": "npm" },
                                        "ranges": [{
                                            "type": "SEMVER",
                                            "events": [{ "introduced": "0" }]
                                        }]
                                    }]
                                }]
                            })
                        } else {
                            serde_json::json!({ "vulns": [] })
                        }
                    })
                    .collect();
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "results": results }))
            })
            .mount(&clean_server)
            .await;
        drop(_env);
        let _clean_env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", lpm_home.path().as_os_str().to_owned()),
            (
                "LPM_OSV_URL",
                format!("{}/v1/querybatch", clean_server.uri()).into(),
            ),
        ]);
        let remaining = verify_workspace_audit_fixes(
            &client,
            ws.path(),
            &[],
            &lpm_workspace::AuditConfig::default(),
            0,
            false,
        )
        .await
        .expect("workspace verification with clean member fixes must succeed");
        assert!(
            remaining
                .iter()
                .any(|v| v.package == "ws-trans" && v.version == "1.0.0" && !v.direct),
            "workspace verification must report unfixable transitive member vuln in remaining: {remaining:?}"
        );
    }

    #[tokio::test]
    async fn absent_compatible_vulnerable_optional_dependency_is_not_silently_skipped() {
        let project = tempfile::tempdir().unwrap();
        let doc: serde_json::Value = serde_json::json!({
            "name": "opt-app",
            "version": "1.0.0",
            "optionalDependencies": {
                "opt-vuln": "^1.0.0",
                "opt-other-os": "^1.0.0"
            }
        });
        let id_vuln = lpm_common::PackageInstanceId::derive("opt-vuln", "1.0.0", "", "opt-vuln");
        let id_other_os =
            lpm_common::PackageInstanceId::derive("opt-other-os", "1.0.0", "", "opt-other-os");
        let other_os = if cfg!(target_os = "windows") {
            "darwin"
        } else {
            "win32"
        };
        let mut lf = lpm_lockfile::Lockfile::default();
        lf.packages.push(lpm_lockfile::LockedPackage {
            name: "opt-vuln".into(),
            version: "1.0.0".into(),
            instance_id: Some(id_vuln),
            ..Default::default()
        });
        lf.packages.push(lpm_lockfile::LockedPackage {
            name: "opt-other-os".into(),
            version: "1.0.0".into(),
            instance_id: Some(id_other_os),
            os: vec![other_os.into()],
            ..Default::default()
        });
        lf.root_resolutions.insert(
            "opt-vuln".into(),
            lpm_lockfile::LockedRootResolution {
                package: "opt-vuln".into(),
                version: "1.0.0".into(),
                instance_id: Some(id_vuln),
                source: None,
            },
        );
        lf.root_resolutions.insert(
            "opt-other-os".into(),
            lpm_lockfile::LockedRootResolution {
                package: "opt-other-os".into(),
                version: "1.0.0".into(),
                instance_id: Some(id_other_os),
                source: None,
            },
        );

        let v1 = OsvVulnerability::for_test("opt-vuln", "1.0.0", "GHSA-opt-vuln");
        let v2 = OsvVulnerability::for_test("opt-other-os", "1.0.0", "GHSA-opt-other-os");
        let active_vulns = HashMap::from([
            (("opt-vuln".to_string(), "1.0.0".to_string()), vec![&v1]),
            (("opt-other-os".to_string(), "1.0.0".to_string()), vec![&v2]),
        ]);
        let advisories = LpmDependencyAdvisories::new(&[], &[]);
        let cfg = lpm_workspace::AuditConfig::default();
        let matcher = super::super::ignore::IgnoreMatcher::new(&cfg, 0, false);
        let mut cache = DependencyCache::new();
        let client = RegistryClient::new();

        let result = plan_importer(
            &client,
            project.path(),
            &doc,
            &lf,
            &HashMap::new(),
            &HashMap::new(),
            &active_vulns,
            &active_vulns,
            &advisories,
            &advisories,
            &cfg,
            0,
            false,
            &matcher,
            &mut cache,
            false,
            true,
        )
        .await
        .unwrap();

        assert!(
            result.skipped.iter().any(|s| s.name == "opt-vuln"),
            "absent platform-compatible vulnerable optional dep must be reported as skipped, not silently dropped: {:?}",
            result.skipped
        );
        assert!(
            !result.skipped.iter().any(|s| s.name == "opt-other-os"),
            "absent platform-incompatible optional dep should stay silently skipped: {:?}",
            result.skipped
        );
    }

    #[test]
    fn dry_run_remaining_keeps_transitive_copy_when_direct_copy_is_planned() {
        let id_minimist =
            lpm_common::PackageInstanceId::derive("minimist", "0.0.8", "", "minimist");
        let id_mkdirp = lpm_common::PackageInstanceId::derive("mkdirp", "0.5.1", "", "mkdirp");
        let mut lf = lpm_lockfile::Lockfile::default();
        lf.packages.push(lpm_lockfile::LockedPackage {
            name: "minimist".into(),
            version: "0.0.8".into(),
            instance_id: Some(id_minimist),
            ..Default::default()
        });
        lf.packages.push(lpm_lockfile::LockedPackage {
            name: "mkdirp".into(),
            version: "0.5.1".into(),
            instance_id: Some(id_mkdirp),
            dependency_targets: BTreeMap::from([("minimist".into(), id_minimist)]),
            ..Default::default()
        });
        lf.root_resolutions.insert(
            "minimist".into(),
            lpm_lockfile::LockedRootResolution {
                package: "minimist".into(),
                version: "0.0.8".into(),
                instance_id: Some(id_minimist),
                source: None,
            },
        );
        lf.root_resolutions.insert(
            "mkdirp".into(),
            lpm_lockfile::LockedRootResolution {
                package: "mkdirp".into(),
                version: "0.5.1".into(),
                instance_id: Some(id_mkdirp),
                source: None,
            },
        );

        let vuln = OsvVulnerability::for_test("minimist", "0.0.8", "GHSA-minimist-008");
        let planned_roots = HashSet::from(["minimist".to_string()]);
        let remaining = remaining_for_dry_run_lockfiles(&[&vuln], &[(&lf, &planned_roots)], &[]);
        assert_eq!(
            remaining.len(),
            1,
            "transitive mkdirp -> minimist@0.0.8 must remain in dry-run output: {remaining:?}"
        );
        assert_eq!(remaining[0].package, "minimist");
        assert_eq!(remaining[0].version, "0.0.8");
        assert!(!remaining[0].direct);
    }

    #[test]
    fn direct_remaining_banner_does_not_claim_no_direct_vulnerabilities() {
        let direct_rem = vec![AuditFixRemainingVulnerability {
            package: "foo".into(),
            version: "1.0.0".into(),
            id: "GHSA-direct".into(),
            severity: "HIGH".into(),
            direct: true,
        }];
        let (is_warn, msg) = empty_fixes_no_skips_banner(&direct_rem, 0);
        assert!(is_warn);
        assert!(!msg.contains("No OSV vulnerabilities found in direct dependencies"));

        let trans_rem = vec![AuditFixRemainingVulnerability {
            package: "bar".into(),
            version: "1.0.0".into(),
            id: "GHSA-trans".into(),
            severity: "HIGH".into(),
            direct: false,
        }];
        let (is_warn_t, msg_t) = empty_fixes_no_skips_banner(&trans_rem, 0);
        assert!(!is_warn_t);
        assert!(msg_t.contains("No OSV vulnerabilities found in direct dependencies"));
    }

    #[test]
    fn dry_run_remaining_keeps_vulnerable_transitive_dep_of_planned_root() {
        let id_a = lpm_common::PackageInstanceId::derive("parent-a", "1.0.0", "", "a");
        let id_b = lpm_common::PackageInstanceId::derive("child-b", "1.0.0", "", "b");
        let mut lf = lpm_lockfile::Lockfile::default();
        lf.packages.push(lpm_lockfile::LockedPackage {
            name: "parent-a".into(),
            version: "1.0.0".into(),
            instance_id: Some(id_a),
            dependency_targets: BTreeMap::from([("child-b".into(), id_b)]),
            ..Default::default()
        });
        lf.packages.push(lpm_lockfile::LockedPackage {
            name: "child-b".into(),
            version: "1.0.0".into(),
            instance_id: Some(id_b),
            ..Default::default()
        });
        lf.root_resolutions.insert(
            "parent-a".into(),
            lpm_lockfile::LockedRootResolution {
                package: "parent-a".into(),
                version: "1.0.0".into(),
                instance_id: Some(id_a),
                source: None,
            },
        );

        let vuln_a = OsvVulnerability::for_test("parent-a", "1.0.0", "GHSA-parent-a");
        let vuln_b = OsvVulnerability::for_test("child-b", "1.0.0", "GHSA-child-b");
        let planned_roots = HashSet::from(["parent-a".to_string()]);
        let remaining =
            remaining_for_dry_run_lockfiles(&[&vuln_a, &vuln_b], &[(&lf, &planned_roots)], &[]);
        assert_eq!(
            remaining.len(),
            1,
            "vulnerable transitive child-b@1.0.0 under planned parent-a must stay in remaining: {remaining:?}"
        );
        assert_eq!(remaining[0].package, "child-b");
        assert!(!remaining[0].direct);
    }

    #[test]
    fn dry_run_remaining_does_not_resurrect_planned_direct_peer_host() {
        let id_react = lpm_common::PackageInstanceId::derive("react", "18.2.0", "", "react");
        let id_rd = lpm_common::PackageInstanceId::derive("react-dom", "18.2.0", "", "rd");
        let mut lf = lpm_lockfile::Lockfile::default();
        lf.packages.push(lpm_lockfile::LockedPackage {
            name: "react".into(),
            version: "18.2.0".into(),
            instance_id: Some(id_react),
            ..Default::default()
        });
        lf.packages.push(lpm_lockfile::LockedPackage {
            name: "react-dom".into(),
            version: "18.2.0".into(),
            instance_id: Some(id_rd),
            peer_targets: BTreeMap::from([("react".into(), id_react)]),
            peer_edges: vec![lpm_common::PeerEdge {
                local_name: "react".into(),
                target_name: "react".into(),
                target_version: "18.2.0".into(),
                optional: false,
                target_wrapper_id: None,
            }],
            ..Default::default()
        });
        lf.root_resolutions.insert(
            "react".into(),
            lpm_lockfile::LockedRootResolution {
                package: "react".into(),
                version: "18.2.0".into(),
                instance_id: Some(id_react),
                source: None,
            },
        );
        lf.root_resolutions.insert(
            "react-dom".into(),
            lpm_lockfile::LockedRootResolution {
                package: "react-dom".into(),
                version: "18.2.0".into(),
                instance_id: Some(id_rd),
                source: None,
            },
        );

        let vuln_react = OsvVulnerability::for_test("react", "18.2.0", "GHSA-react-18");
        let planned_roots = HashSet::from(["react".to_string()]);
        let remaining =
            remaining_for_dry_run_lockfiles(&[&vuln_react], &[(&lf, &planned_roots)], &[]);
        assert!(
            remaining.is_empty(),
            "react-dom peer edge must NOT resurrect planned direct peer host react@18.2.0: {remaining:?}"
        );
    }

    #[test]
    fn dry_run_remaining_keeps_scoped_peer_override_under_planned_root() {
        let id_a = lpm_common::PackageInstanceId::derive("host-a", "1.0.0", "", "a");
        let id_rx2 = lpm_common::PackageInstanceId::derive("rx", "2.0.0", "", "rx2");
        let mut lf = lpm_lockfile::Lockfile::default();
        lf.packages.push(lpm_lockfile::LockedPackage {
            name: "host-a".into(),
            version: "1.0.0".into(),
            instance_id: Some(id_a),
            peer_targets: BTreeMap::from([("rx".into(), id_rx2)]),
            ..Default::default()
        });
        lf.packages.push(lpm_lockfile::LockedPackage {
            name: "rx".into(),
            version: "2.0.0".into(),
            instance_id: Some(id_rx2),
            ..Default::default()
        });
        lf.root_resolutions.insert(
            "host-a".into(),
            lpm_lockfile::LockedRootResolution {
                package: "host-a".into(),
                version: "1.0.0".into(),
                instance_id: Some(id_a),
                source: None,
            },
        );

        let vuln_a = OsvVulnerability::for_test("host-a", "1.0.0", "GHSA-host-a");
        let vuln_rx = OsvVulnerability::for_test("rx", "2.0.0", "GHSA-rx-2");
        let planned_roots = HashSet::from(["host-a".to_string()]);
        let remaining =
            remaining_for_dry_run_lockfiles(&[&vuln_a, &vuln_rx], &[(&lf, &planned_roots)], &[]);
        assert_eq!(
            remaining.len(),
            1,
            "vulnerable peer-only instance rx@2.0.0 under planned host-a must remain: {remaining:?}"
        );
        assert_eq!(remaining[0].package, "rx");
        assert!(!remaining[0].direct);
    }

    #[test]
    fn dry_run_remaining_cycle_under_planned_root_does_not_resurrect_planned_root() {
        let id_a = lpm_common::PackageInstanceId::derive("cycle-a", "1.0.0", "", "a");
        let id_b = lpm_common::PackageInstanceId::derive("cycle-b", "1.0.0", "", "b");
        let mut lf = lpm_lockfile::Lockfile::default();
        lf.packages.push(lpm_lockfile::LockedPackage {
            name: "cycle-a".into(),
            version: "1.0.0".into(),
            instance_id: Some(id_a),
            dependency_targets: BTreeMap::from([("cycle-b".into(), id_b)]),
            ..Default::default()
        });
        lf.packages.push(lpm_lockfile::LockedPackage {
            name: "cycle-b".into(),
            version: "1.0.0".into(),
            instance_id: Some(id_b),
            dependency_targets: BTreeMap::from([("cycle-a".into(), id_a)]),
            ..Default::default()
        });
        lf.root_resolutions.insert(
            "cycle-a".into(),
            lpm_lockfile::LockedRootResolution {
                package: "cycle-a".into(),
                version: "1.0.0".into(),
                instance_id: Some(id_a),
                source: None,
            },
        );

        let vuln_a = OsvVulnerability::for_test("cycle-a", "1.0.0", "GHSA-cycle-a");
        let vuln_b = OsvVulnerability::for_test("cycle-b", "1.0.0", "GHSA-cycle-b");
        let planned_roots = HashSet::from(["cycle-a".to_string()]);
        let remaining =
            remaining_for_dry_run_lockfiles(&[&vuln_a, &vuln_b], &[(&lf, &planned_roots)], &[]);
        assert_eq!(
            remaining.len(),
            1,
            "cycle A -> B -> A under planned A must keep B and NOT resurrect A: {remaining:?}"
        );
        assert_eq!(remaining[0].package, "cycle-b");
        assert!(!remaining[0].direct);
    }

    #[test]
    fn dry_run_remaining_keeps_cross_root_planned_transitive_dependency() {
        let id_pa = lpm_common::PackageInstanceId::derive("pa", "1.0.0", "", "pa");
        let id_pc = lpm_common::PackageInstanceId::derive("pc", "1.0.0", "", "pc");
        let id_pb = lpm_common::PackageInstanceId::derive("pb", "1.0.0", "", "pb");
        let mut lf = lpm_lockfile::Lockfile::default();
        lf.packages.push(lpm_lockfile::LockedPackage {
            name: "pa".into(),
            version: "1.0.0".into(),
            instance_id: Some(id_pa),
            dependency_targets: BTreeMap::from([("pc".into(), id_pc)]),
            ..Default::default()
        });
        lf.packages.push(lpm_lockfile::LockedPackage {
            name: "pc".into(),
            version: "1.0.0".into(),
            instance_id: Some(id_pc),
            dependency_targets: BTreeMap::from([("pb".into(), id_pb)]),
            ..Default::default()
        });
        lf.packages.push(lpm_lockfile::LockedPackage {
            name: "pb".into(),
            version: "1.0.0".into(),
            instance_id: Some(id_pb),
            ..Default::default()
        });
        lf.root_resolutions.insert(
            "pa".into(),
            lpm_lockfile::LockedRootResolution {
                package: "pa".into(),
                version: "1.0.0".into(),
                instance_id: Some(id_pa),
                source: None,
            },
        );
        lf.root_resolutions.insert(
            "pb".into(),
            lpm_lockfile::LockedRootResolution {
                package: "pb".into(),
                version: "1.0.0".into(),
                instance_id: Some(id_pb),
                source: None,
            },
        );

        let vuln_pa = OsvVulnerability::for_test("pa", "1.0.0", "GHSA-pa");
        let vuln_pb = OsvVulnerability::for_test("pb", "1.0.0", "GHSA-pb");
        let planned_roots = HashSet::from(["pa".to_string(), "pb".to_string()]);
        let remaining =
            remaining_for_dry_run_lockfiles(&[&vuln_pa, &vuln_pb], &[(&lf, &planned_roots)], &[]);
        assert_eq!(
            remaining.len(),
            1,
            "cross-root transitive dependency pa -> pc -> pb@1.0.0 must keep pb@1.0.0 in remaining: {remaining:?}"
        );
        assert_eq!(remaining[0].package, "pb");
        assert!(!remaining[0].direct);
    }

    #[test]
    fn dry_run_remaining_keeps_planned_roots_in_mutual_dependency_cycle() {
        let id_pa = lpm_common::PackageInstanceId::derive("pa", "1.0.0", "", "pa");
        let id_pc = lpm_common::PackageInstanceId::derive("pc", "1.0.0", "", "pc");
        let id_pb = lpm_common::PackageInstanceId::derive("pb", "1.0.0", "", "pb");
        let mut lf = lpm_lockfile::Lockfile::default();
        lf.packages.push(lpm_lockfile::LockedPackage {
            name: "pa".into(),
            version: "1.0.0".into(),
            instance_id: Some(id_pa),
            dependency_targets: BTreeMap::from([("pc".into(), id_pc)]),
            ..Default::default()
        });
        lf.packages.push(lpm_lockfile::LockedPackage {
            name: "pc".into(),
            version: "1.0.0".into(),
            instance_id: Some(id_pc),
            dependency_targets: BTreeMap::from([("pb".into(), id_pb)]),
            ..Default::default()
        });
        lf.packages.push(lpm_lockfile::LockedPackage {
            name: "pb".into(),
            version: "1.0.0".into(),
            instance_id: Some(id_pb),
            dependency_targets: BTreeMap::from([("pa".into(), id_pa)]),
            ..Default::default()
        });
        lf.root_resolutions.insert(
            "pa".into(),
            lpm_lockfile::LockedRootResolution {
                package: "pa".into(),
                version: "1.0.0".into(),
                instance_id: Some(id_pa),
                source: None,
            },
        );
        lf.root_resolutions.insert(
            "pb".into(),
            lpm_lockfile::LockedRootResolution {
                package: "pb".into(),
                version: "1.0.0".into(),
                instance_id: Some(id_pb),
                source: None,
            },
        );

        let vuln_pa = OsvVulnerability::for_test("pa", "1.0.0", "GHSA-pa");
        let vuln_pb = OsvVulnerability::for_test("pb", "1.0.0", "GHSA-pb");
        let planned_roots = HashSet::from(["pa".to_string(), "pb".to_string()]);
        let remaining =
            remaining_for_dry_run_lockfiles(&[&vuln_pa, &vuln_pb], &[(&lf, &planned_roots)], &[]);
        let mut names: Vec<&str> = remaining.iter().map(|r| r.package.as_str()).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            vec!["pa", "pb"],
            "mutual cycle pa -> pc -> pb -> pa between two distinct planned roots must keep both in remaining: {remaining:?}"
        );
        assert!(remaining.iter().all(|r| !r.direct));
    }
}
