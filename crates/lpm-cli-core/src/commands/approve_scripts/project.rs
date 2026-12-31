use super::prelude::*;
use std::collections::BTreeMap;

#[cfg(test)]
thread_local! {
    static BASELINE_INDEX_BUILD_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(super) fn reset_baseline_index_build_count() {
    BASELINE_INDEX_BUILD_COUNT.set(0);
}

#[cfg(test)]
pub(super) fn baseline_index_build_count() -> usize {
    BASELINE_INDEX_BUILD_COUNT.get()
}

/// Filter the persisted build-state's blocked set against the current
/// `trustedDependencies` and return only the entries that are STILL
/// blocked.
///
/// the persisted
/// `build-state.json` is only refreshed by `lpm install`. Without this
/// filter step, `lpm approve-scripts` would re-render or re-approve
/// packages the user has already approved (until the next install
/// re-captures the state). Without this filter, approving a package and
/// immediately listing the blocked set could still show the approved
/// package as blocked.
///
/// The filter rule mirrors the install-time blocked-set computation in
/// [`build_state::compute_blocked_packages`]:
///
/// - [`TrustMatch::Strict`] / [`TrustMatch::LegacyNameOnly`] → REMOVE
///   from the effective blocked set (the script will run when `lpm rebuild`
///   eventually executes; the user has nothing to review).
/// - [`TrustMatch::BindingDrift`] → KEEP. Drift is the whole reason we
///   re-review. The blocked package's existing `binding_drift` flag is
///   already true in this case (set by the install-time capture), so the
///   downstream rendering doesn't need to know whether the drift came
///   from the persisted state or from a fresh check.
/// - [`TrustMatch::NotTrusted`] → KEEP. The default-deny case.
///
/// the filter now also
/// consults the capability gate. A persisted blocked entry whose
/// strict match succeeds BUT whose current capability request
/// widens beyond the user bound without a matching capability-
/// hash approval is KEPT in the effective blocked set. Without
/// this extension, approve-scripts would drop capability-widening rows
/// the install-time capture correctly included.
pub fn compute_effective_blocked_set<'a>(
    state: &'a BuildState,
    trusted: &TrustedDependencies,
    requested_capabilities: &crate::capability::CapabilitySet,
    user_bound: &crate::capability::UserBound,
) -> Vec<&'a BlockedPackage> {
    state
        .blocked_packages
        .iter()
        .filter(|bp| {
            let trust = trusted.matches_strict(
                &bp.name,
                &bp.version,
                bp.integrity.as_deref(),
                bp.script_hash.as_deref(),
            );
            match trust {
                // Strict / LegacyNameOnly MAY still need review if
                // the capability gate rejects. Drop only when the
                // gate also passes — i.e., no widening requested
                // OR the binding's capability_hash covers it.
                TrustMatch::Strict => {
                    let binding = trusted.binding_for_artifact(
                        &bp.name,
                        &bp.version,
                        bp.integrity.as_deref(),
                        bp.script_hash.as_deref(),
                    );
                    requested_capabilities.requires_review_despite_strict_match(user_bound, binding)
                }
                TrustMatch::LegacyNameOnly => {
                    requested_capabilities.requires_review_despite_strict_match(user_bound, None)
                }
                // BindingDrift / NotTrusted already need review.
                TrustMatch::BindingDrift { .. } | TrustMatch::NotTrusted => true,
            }
        })
        .collect()
}

/// Run the `lpm approve-scripts` command.
///
/// `package`: Some(name) or Some("name@version") to approve a specific
/// package directly. None to enter the interactive walk OR (with `--yes`
/// or `--list`) the corresponding non-interactive variant.
///
/// `yes`: bulk-approve every blocked package. Mutually exclusive with `list`.
///
/// `list`: read-only listing of the blocked set. Mutually exclusive with
/// `yes`. Cannot be combined with `package`.
#[allow(clippy::too_many_arguments)]
pub async fn run(
    registry: &lpm_registry::RegistryClient,
    project_dir: &Path,
    package: Option<&str>,
    query: Option<&crate::commands::query::QuerySelector>,
    yes: bool,
    list: bool,
    dry_run: bool,
    json_output: bool,
) -> Result<(), LpmError> {
    debug_assert!(
        !(list && (yes || package.is_some())),
        "the parser rejects `--list` with `--yes` or a package"
    );
    let pkg_json_path = project_dir.join("package.json");
    if !pkg_json_path.exists() {
        return Err(LpmError::NotFound(
            "lpm approve-scripts requires a package.json in the current directory.".into(),
        ));
    }

    let user_bound = crate::security_approval::authorized_capability_user_bound();

    let (
        state,
        manifest_text,
        manifest,
        trusted,
        capability_set,
        unfiltered_effective,
        workspace_members,
        owners_by_blocked_key,
    ) = if let Ok(importer_set) = lpm_lockfile::ImporterSet::read(
        project_dir,
        lpm_lockfile::ImporterScope::SelectedOrAllAtRoot,
    ) && importer_set.covers_workspace()
    {
        load_workspace_approve_targets(project_dir, &importer_set, &user_bound, query.is_some())?
    } else {
        let mut state = match build_state::read_build_state_for_approval(project_dir)? {
            Some(s) => s,
            None => {
                return Err(LpmError::NotFound(
                    "no build-state.json found — run `lpm install` first to capture the blocked set"
                        .into(),
                ));
            }
        };
        build_state::normalize_blocked_packages(&mut state.blocked_packages);

        let (manifest_text, _) = lpm_common::read_text_regular_file_capped_with_metadata(
            &pkg_json_path,
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        )?;
        let manifest: serde_json::Value =
            serde_json::from_str(lpm_common::strip_utf8_bom_str(&manifest_text))
                .map_err(|e| LpmError::PackageJson(format!("failed to parse package.json: {e}")))?;

        if !manifest.is_object() {
            return Err(LpmError::PackageJson(
                "package.json must contain a JSON object".into(),
            ));
        }
        let trusted = extract_trusted_dependencies(&manifest)?;
        let capability_set = crate::capability::CapabilitySet::from_project(&pkg_json_path)
            .map_err(|e| LpmError::PackageJson(format!("{e}")))?;
        let unfiltered_effective: Vec<BlockedPackage> =
            compute_effective_blocked_set(&state, &trusted, &capability_set, &user_bound)
                .into_iter()
                .cloned()
                .collect();
        (
            state,
            manifest_text,
            manifest,
            trusted,
            capability_set,
            unfiltered_effective,
            Vec::new(),
            HashMap::new(),
        )
    };

    let query_match_set = match query {
        Some(selector) if !unfiltered_effective.is_empty() => {
            let set =
                crate::commands::query::evaluate_project_query(registry, project_dir, selector)
                    .await?;
            set.require_decided()?;
            Some(set)
        }
        _ => None,
    };
    // Hold the shared store lock because the approval flow reads store
    // package dirs to inspect prior installs and diff scripts. A
    // concurrent `lpm cache prune --apply` could remove an entry
    // mid-walk without this gate.
    let lpm_root = lpm_common::LpmRoot::from_env()?;
    let store_version = lpm_store::StoreVersion::from_env();
    let lock_path = lpm_root.store_lock();
    lpm_common::with_shared_lock_async(
        lock_path,
        run_under_store_lock(RunContext {
            registry,
            project_dir,
            pkg_json_path,
            package,
            query_filter: query_match_set.as_ref(),
            yes,
            list,
            dry_run,
            json_output,
            lpm_root,
            store_version,
            state,
            manifest_text,
            manifest,
            trusted,
            capability_set,
            user_bound,
            unfiltered_effective,
            workspace_members,
            owners_by_blocked_key,
        }),
    )
    .await
}

type BlockedOwnershipKey = (String, String, Option<String>, Option<String>);

fn blocked_ownership_key(bp: &BlockedPackage) -> BlockedOwnershipKey {
    (
        bp.name.clone(),
        bp.version.clone(),
        bp.integrity.clone(),
        bp.script_hash.clone(),
    )
}

struct WorkspaceMemberApproveTarget {
    importer: String,
    dir: PathBuf,
    pkg_json_path: PathBuf,
    manifest_text: String,
    manifest: serde_json::Value,
    trusted: TrustedDependencies,
    capability_set: crate::capability::CapabilitySet,
    capability_hash: Option<String>,
    lockfile: Option<std::sync::Arc<lpm_lockfile::Lockfile>>,
    instance_id_remap: HashMap<lpm_common::PackageInstanceId, lpm_common::PackageInstanceId>,
}

#[allow(clippy::type_complexity)]
fn load_workspace_approve_targets(
    project_dir: &Path,
    importer_set: &lpm_lockfile::ImporterSet,
    user_bound: &crate::capability::UserBound,
    needs_query_remap: bool,
) -> Result<
    (
        BuildState,
        String,
        serde_json::Value,
        TrustedDependencies,
        crate::capability::CapabilitySet,
        Vec<BlockedPackage>,
        Vec<WorkspaceMemberApproveTarget>,
        HashMap<BlockedOwnershipKey, Vec<usize>>,
    ),
    LpmError,
> {
    let root_pkg_path = project_dir.join("package.json");
    let (root_manifest_text, _) = lpm_common::read_text_regular_file_capped_with_metadata(
        &root_pkg_path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )?;
    let root_manifest: serde_json::Value =
        serde_json::from_str(lpm_common::strip_utf8_bom_str(&root_manifest_text))
            .map_err(|e| LpmError::PackageJson(format!("failed to parse package.json: {e}")))?;
    if !root_manifest.is_object() {
        return Err(LpmError::PackageJson(
            "package.json must contain a JSON object".into(),
        ));
    }
    let root_trusted = extract_trusted_dependencies(&root_manifest)?;
    let root_cap_set = crate::capability::CapabilitySet::from_project(&root_pkg_path)
        .map_err(|e| LpmError::PackageJson(format!("{e}")))?;

    let mut member_lockfiles_by_importer: HashMap<
        String,
        (
            std::sync::Arc<lpm_lockfile::Lockfile>,
            HashMap<lpm_common::PackageInstanceId, lpm_common::PackageInstanceId>,
        ),
    > = if needs_query_remap {
        importer_set
            .merge()
            .ok()
            .map(|merged| {
                merged
                    .members
                    .into_iter()
                    .map(|m| (m.importer, (m.lockfile, m.instance_id_remap)))
                    .collect()
            })
            .unwrap_or_default()
    } else {
        HashMap::new()
    };

    let mut members: Vec<WorkspaceMemberApproveTarget> = Vec::new();
    let mut all_blocked: Vec<BlockedPackage> = Vec::new();
    let mut effective_blocked: Vec<BlockedPackage> = Vec::new();
    let mut owners_by_key: HashMap<BlockedOwnershipKey, Vec<usize>> = HashMap::new();
    let mut base_state: Option<BuildState> = None;

    for importer_key in importer_set.importers() {
        let member_dir = importer_set.importer_dir(importer_key);
        let Some(mut member_state) = build_state::read_build_state_for_approval(&member_dir)?
        else {
            continue;
        };
        build_state::normalize_blocked_packages(&mut member_state.blocked_packages);

        let member_pkg_path = member_dir.join("package.json");
        let (member_text, _) = lpm_common::read_text_regular_file_capped_with_metadata(
            &member_pkg_path,
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        )?;
        let member_manifest: serde_json::Value =
            serde_json::from_str(lpm_common::strip_utf8_bom_str(&member_text)).map_err(|e| {
                LpmError::PackageJson(format!(
                    "failed to parse {}: {e}",
                    member_pkg_path.display()
                ))
            })?;
        if !member_manifest.is_object() {
            return Err(LpmError::PackageJson(format!(
                "{} must contain a JSON object",
                member_pkg_path.display()
            )));
        }
        let member_trusted = extract_trusted_dependencies(&member_manifest)?;
        let member_cap_set = crate::capability::CapabilitySet::from_project(&member_pkg_path)
            .map_err(|e| LpmError::PackageJson(format!("{e}")))?;
        let member_cap_hash = member_cap_set
            .loosens_beyond(user_bound)
            .then(|| member_cap_set.canonical_hash());

        let member_idx = members.len();
        all_blocked.extend(member_state.blocked_packages.iter().cloned());
        let member_effective = compute_effective_blocked_set(
            &member_state,
            &member_trusted,
            &member_cap_set,
            user_bound,
        );
        for bp in member_effective {
            let key = blocked_ownership_key(bp);
            let owners = owners_by_key.entry(key).or_default();
            if !owners.contains(&member_idx) {
                owners.push(member_idx);
            }
            effective_blocked.push(bp.clone());
        }
        if base_state.is_none() {
            base_state = Some(member_state);
        }
        let (lockfile, instance_id_remap) = if needs_query_remap {
            member_lockfiles_by_importer
                .remove(importer_key)
                .map_or((None, HashMap::new()), |(lf, remap)| (Some(lf), remap))
        } else {
            (
                importer_set
                    .project(importer_key)
                    .ok()
                    .map(std::sync::Arc::new),
                HashMap::new(),
            )
        };
        members.push(WorkspaceMemberApproveTarget {
            importer: importer_key.clone(),
            dir: member_dir,
            pkg_json_path: member_pkg_path,
            manifest_text: member_text,
            manifest: member_manifest,
            trusted: member_trusted,
            capability_set: member_cap_set,
            capability_hash: member_cap_hash,
            lockfile,
            instance_id_remap,
        });
    }

    let Some(mut combined_state) = base_state else {
        return Err(LpmError::NotFound(
            "no build-state.json found — run `lpm install` first to capture the blocked set".into(),
        ));
    };
    build_state::normalize_blocked_packages(&mut all_blocked);
    build_state::normalize_blocked_packages(&mut effective_blocked);
    combined_state.blocked_packages = all_blocked;

    Ok((
        combined_state,
        root_manifest_text,
        root_manifest,
        root_trusted,
        root_cap_set,
        effective_blocked,
        members,
        owners_by_key,
    ))
}

struct RunContext<'a> {
    registry: &'a lpm_registry::RegistryClient,
    project_dir: &'a Path,
    pkg_json_path: std::path::PathBuf,
    package: Option<&'a str>,
    query_filter: Option<&'a crate::commands::query::QueryMatchSet>,
    yes: bool,
    list: bool,
    dry_run: bool,
    json_output: bool,
    lpm_root: lpm_common::LpmRoot,
    store_version: lpm_store::StoreVersion,
    state: BuildState,
    manifest_text: String,
    manifest: serde_json::Value,
    trusted: TrustedDependencies,
    capability_set: crate::capability::CapabilitySet,
    user_bound: crate::capability::UserBound,
    unfiltered_effective: Vec<BlockedPackage>,
    workspace_members: Vec<WorkspaceMemberApproveTarget>,
    owners_by_blocked_key: HashMap<BlockedOwnershipKey, Vec<usize>>,
}

#[allow(clippy::too_many_arguments)]
async fn apply_and_commit_approvals(
    project_dir: &Path,
    pkg_json_path: &Path,
    manifest_text: &str,
    manifest: &mut serde_json::Value,
    trusted: &mut TrustedDependencies,
    capability_hash: Option<&str>,
    workspace_members: &mut [WorkspaceMemberApproveTarget],
    owners_by_blocked_key: &HashMap<BlockedOwnershipKey, Vec<usize>>,
    approved: &[(&BlockedPackage, Option<ProvenanceSnapshot>)],
    dry_run: bool,
    json_output: bool,
    reviewed_by_prompt: bool,
) -> Result<(), LpmError> {
    if workspace_members.is_empty() {
        for (blocked, snap) in approved {
            let meta = approval_metadata_preserving_existing_provenance(
                trusted,
                blocked,
                capability_hash.map(str::to_owned),
                snap.clone(),
            );
            trusted.approve_with_metadata(&blocked.name, &blocked.version, meta);
        }
        if !approved.is_empty() && !dry_run {
            commit_project_trust_write(
                project_dir,
                pkg_json_path,
                manifest_text,
                manifest,
                trusted,
                json_output,
                reviewed_by_prompt,
            )
            .await?;
        }
        return Ok(());
    }

    let mut dirty = vec![false; workspace_members.len()];
    for (blocked, snap) in approved {
        let key = blocked_ownership_key(blocked);
        if let Some(member_indices) = owners_by_blocked_key.get(&key) {
            for &mi in member_indices {
                let member = &mut workspace_members[mi];
                let meta = approval_metadata_preserving_existing_provenance(
                    &member.trusted,
                    blocked,
                    member.capability_hash.clone(),
                    snap.clone(),
                );
                member
                    .trusted
                    .approve_with_metadata(&blocked.name, &blocked.version, meta);
                dirty[mi] = true;
            }
        }
        let display_meta = approval_metadata_preserving_existing_provenance(
            trusted,
            blocked,
            capability_hash.map(str::to_owned),
            snap.clone(),
        );
        trusted.approve_with_metadata(&blocked.name, &blocked.version, display_meta);
    }

    if !dry_run {
        let dirty_indices: Vec<usize> = dirty
            .iter()
            .enumerate()
            .filter_map(|(idx, &is_dirty)| is_dirty.then_some(idx))
            .collect();
        if dirty_indices.is_empty() {
            return Ok(());
        }
        let dirty_dirs: Vec<PathBuf> = dirty_indices
            .iter()
            .map(|&idx| workspace_members[idx].dir.clone())
            .collect();
        crate::commands::install::workspace_lockfile::scope_workspace_mutation_if_present(
            project_dir,
            &dirty_dirs,
            async {
                // Validate every dirty member without persisting any policy state
                // or manifests first so a later member failure leaves no partial
                // persisted approval state behind.
                for &mi in &dirty_indices {
                    let member = &workspace_members[mi];
                    ensure_manifest_unchanged(&member.pkg_json_path, &member.manifest_text)?;
                }
                if !reviewed_by_prompt {
                    for &mi in &dirty_indices {
                        let member = &workspace_members[mi];
                        crate::security_approval::preflight_project_trust_candidate_authorized(
                            &member.dir,
                            &member.trusted,
                            json_output,
                            crate::security_approval::ApprovalSource::CliFlag,
                        )?;
                    }
                    for &mi in &dirty_indices {
                        let member = &workspace_members[mi];
                        ensure_manifest_unchanged(&member.pkg_json_path, &member.manifest_text)?;
                    }
                }
                let mut policy_snapshots: Vec<(
                    usize,
                    crate::security_approval::ProjectPolicyStateSnapshot,
                )> = Vec::with_capacity(dirty_indices.len());
                for &mi in &dirty_indices {
                    let member = &workspace_members[mi];
                    policy_snapshots.push((
                        mi,
                        crate::security_approval::ProjectPolicyStateSnapshot::capture(&member.dir)?,
                    ));
                }
                let mut written: Vec<usize> = Vec::with_capacity(dirty_indices.len());
                for &mi in &dirty_indices {
                    let member = &mut workspace_members[mi];
                    if let Err(err) = write_back(
                        &member.pkg_json_path,
                        &member.manifest_text,
                        &mut member.manifest,
                        &member.trusted,
                    ) {
                        let mut rollback_errors = Vec::new();
                        for rollback_idx in written.into_iter().rev() {
                            let prev = &workspace_members[rollback_idx];
                            if let Err(rb_err) = lpm_common::write_file_atomic(
                                &prev.pkg_json_path,
                                &prev.manifest_text,
                            ) {
                                tracing::warn!(
                                    path = %prev.pkg_json_path.display(),
                                    error = %rb_err,
                                    "failed to roll back member manifest after write error"
                                );
                                rollback_errors.push(format!(
                                    "{}: {rb_err}",
                                    prev.pkg_json_path.display()
                                ));
                            }
                        }
                        if rollback_errors.is_empty() {
                            return Err(err);
                        }
                        return Err(LpmError::ProjectFile(format!(
                            "{err}; rollback also failed for {}",
                            rollback_errors.join(", ")
                        )));
                    }
                    written.push(mi);
                }
                for (authorized_count, &mi) in dirty_indices.iter().enumerate() {
                    let member = &workspace_members[mi];
                    if let Err(err) = authorize_project_trust_write(
                        &member.dir,
                        &member.trusted,
                        json_output,
                        reviewed_by_prompt,
                    ) {
                        let mut rollback_errors = Vec::new();
                        for (snap_mi, snapshot) in policy_snapshots
                            .into_iter()
                            .take(authorized_count + 1)
                            .rev()
                        {
                            if let Err(rb_err) = snapshot.restore() {
                                let dir = &workspace_members[snap_mi].dir;
                                tracing::warn!(
                                    dir = %dir.display(),
                                    error = %rb_err,
                                    "failed to restore persisted policy state after authorization error"
                                );
                                rollback_errors.push(format!(
                                    "policy state for {}: {rb_err}",
                                    dir.display()
                                ));
                            }
                        }
                        for rollback_idx in written.into_iter().rev() {
                            let prev = &workspace_members[rollback_idx];
                            if let Err(rb_err) = lpm_common::write_file_atomic(
                                &prev.pkg_json_path,
                                &prev.manifest_text,
                            ) {
                                tracing::warn!(
                                    path = %prev.pkg_json_path.display(),
                                    error = %rb_err,
                                    "failed to roll back member manifest after authorization error"
                                );
                                rollback_errors.push(format!(
                                    "{}: {rb_err}",
                                    prev.pkg_json_path.display()
                                ));
                            }
                        }
                        if rollback_errors.is_empty() {
                            return Err(err);
                        }
                        return Err(LpmError::ProjectFile(format!(
                            "{err}; rollback also failed for {}",
                            rollback_errors.join(", ")
                        )));
                    }
                }
                Ok(())
            },
        )
        .await?;
    }
    Ok(())
}

fn provenance_status_severity(
    status: &ProvenanceStatus,
    enforce_mode: crate::provenance_fetch::EnforceMode,
    availability: crate::provenance_fetch::AvailabilityMode,
) -> (bool, u8) {
    let is_fatal = availability.require(status, "", "").is_err()
        || (matches!(enforce_mode, crate::provenance_fetch::EnforceMode::Deny)
            && matches!(status, ProvenanceStatus::VerificationRejected { .. }));
    let rank = match status {
        ProvenanceStatus::VerificationRejected { .. } => 5,
        ProvenanceStatus::TransportDegraded => 4,
        ProvenanceStatus::Absent => 3,
        ProvenanceStatus::Unverified(_) => 2,
        ProvenanceStatus::Disabled(_) => 1,
        ProvenanceStatus::Verified(_) => 0,
    };
    (is_fatal, rank)
}

fn merge_provenance_status(
    combined: &mut HashMap<crate::provenance_fetch::ProvenanceArtifactKey, ProvenanceStatus>,
    key: crate::provenance_fetch::ProvenanceArtifactKey,
    incoming: ProvenanceStatus,
    enforce_mode: crate::provenance_fetch::EnforceMode,
    availability: crate::provenance_fetch::AvailabilityMode,
) {
    match combined.entry(key) {
        std::collections::hash_map::Entry::Vacant(slot) => {
            slot.insert(incoming);
        }
        std::collections::hash_map::Entry::Occupied(mut slot) => {
            if provenance_status_severity(&incoming, enforce_mode, availability)
                > provenance_status_severity(slot.get(), enforce_mode, availability)
            {
                slot.insert(incoming);
            }
        }
    }
}

fn resolve_member_local_instance_id(
    reverse_map: &HashMap<lpm_common::PackageInstanceId, lpm_common::PackageInstanceId>,
    forward_remap: &HashMap<lpm_common::PackageInstanceId, lpm_common::PackageInstanceId>,
    merged_id: lpm_common::PackageInstanceId,
) -> Option<lpm_common::PackageInstanceId> {
    if let Some(&orig) = reverse_map.get(&merged_id) {
        Some(orig)
    } else if forward_remap.contains_key(&merged_id) {
        None
    } else {
        Some(merged_id)
    }
}

fn primary_owner_index_for_blocked(
    bp: &BlockedPackage,
    workspace_members: &[WorkspaceMemberApproveTarget],
    owners_by_blocked_key: &HashMap<BlockedOwnershipKey, Vec<usize>>,
) -> Option<usize> {
    let owners = owners_by_blocked_key.get(&blocked_ownership_key(bp))?;
    // Prefer an owner with a strictly older prior-version binding so update/drift
    // warnings are never hidden by an earlier owner with an exact-version binding.
    if let Some(&mi) = owners.iter().find(|&&mi| {
        workspace_members[mi]
            .trusted
            .latest_binding_for_name(&bp.name, &bp.version)
            .is_some()
    }) {
        return Some(mi);
    }
    if let Some(&mi) = owners.iter().find(|&&mi| {
        workspace_members[mi]
            .trusted
            .binding_for_exact_version(&bp.name, &bp.version)
            .is_some()
    }) {
        return Some(mi);
    }
    owners.first().copied()
}

fn trusted_for_blocked_target<'a>(
    bp: &BlockedPackage,
    root_trusted: &'a TrustedDependencies,
    workspace_members: &'a [WorkspaceMemberApproveTarget],
    owners_by_blocked_key: &HashMap<BlockedOwnershipKey, Vec<usize>>,
) -> &'a TrustedDependencies {
    if workspace_members.is_empty() {
        return root_trusted;
    }
    primary_owner_index_for_blocked(bp, workspace_members, owners_by_blocked_key)
        .map_or(root_trusted, |mi| &workspace_members[mi].trusted)
}

#[allow(clippy::too_many_arguments)]
async fn fetch_provenance_for_targets(
    registry: &lpm_registry::RegistryClient,
    project_dir: &Path,
    workspace_members: &[WorkspaceMemberApproveTarget],
    owners_by_blocked_key: &HashMap<BlockedOwnershipKey, Vec<usize>>,
    candidates: &[BlockedPackage],
    availability: crate::provenance_fetch::AvailabilityMode,
    verify_policy: &crate::provenance_fetch::VerifyPolicy,
    json_output: bool,
) -> Result<HashMap<crate::provenance_fetch::ProvenanceArtifactKey, ProvenanceStatus>, LpmError> {
    if workspace_members.is_empty() {
        return ProjectProvenance::prepare(
            registry,
            project_dir,
            candidates,
            availability,
            json_output,
        )?
        .fetch(candidates.iter().map(artifact_key), verify_policy)
        .await;
    }
    let mut by_member: BTreeMap<usize, Vec<BlockedPackage>> = BTreeMap::new();
    for candidate in candidates {
        let key = blocked_ownership_key(candidate);
        if let Some(owners) = owners_by_blocked_key.get(&key) {
            for &owner_idx in owners {
                by_member
                    .entry(owner_idx)
                    .or_default()
                    .push(candidate.clone());
            }
        }
    }
    let mut combined = HashMap::new();
    let mut fetch_cache = HashMap::new();
    for (mi, member_candidates) in by_member {
        let member = &workspace_members[mi];
        let fetched = ProjectProvenance::prepare_with_lockfile(
            registry,
            &member.dir,
            &member_candidates,
            availability,
            json_output,
            member.lockfile.as_deref(),
        )?
        .fetch_with_cache(
            member_candidates.iter().map(artifact_key),
            verify_policy,
            &mut fetch_cache,
        )
        .await?;
        for (key, status) in fetched {
            merge_provenance_status(
                &mut combined,
                key,
                status,
                verify_policy.enforce,
                availability,
            );
        }
    }
    Ok(combined)
}

#[allow(clippy::too_many_arguments)]
async fn review_provenance_for_targets(
    registry: &lpm_registry::RegistryClient,
    project_dir: &Path,
    workspace_members: &[WorkspaceMemberApproveTarget],
    owners_by_blocked_key: &HashMap<BlockedOwnershipKey, Vec<usize>>,
    candidates: &[BlockedPackage],
    availability: crate::provenance_fetch::AvailabilityMode,
    verify_policy: &crate::provenance_fetch::VerifyPolicy,
    json_output: bool,
) -> Result<
    (
        HashMap<crate::provenance_fetch::ProvenanceArtifactKey, ProvenanceStatus>,
        Vec<(crate::provenance_fetch::ProvenanceArtifactKey, String)>,
    ),
    LpmError,
> {
    if workspace_members.is_empty() {
        return ProjectProvenance::prepare(
            registry,
            project_dir,
            candidates,
            availability,
            json_output,
        )?
        .review(candidates.iter().map(artifact_key), verify_policy)
        .await;
    }
    let mut by_member: BTreeMap<usize, Vec<BlockedPackage>> = BTreeMap::new();
    for candidate in candidates {
        let key = blocked_ownership_key(candidate);
        if let Some(owners) = owners_by_blocked_key.get(&key) {
            for &owner_idx in owners {
                by_member
                    .entry(owner_idx)
                    .or_default()
                    .push(candidate.clone());
            }
        }
    }
    let mut combined_statuses = HashMap::new();
    let mut combined_unchecked = Vec::new();
    let mut seen_unchecked = std::collections::HashSet::new();
    let mut fetch_cache = HashMap::new();
    for (mi, member_candidates) in by_member {
        let member = &workspace_members[mi];
        let (statuses, unchecked) = ProjectProvenance::prepare_with_lockfile(
            registry,
            &member.dir,
            &member_candidates,
            availability,
            json_output,
            member.lockfile.as_deref(),
        )?
        .review_with_cache(
            member_candidates.iter().map(artifact_key),
            verify_policy,
            &mut fetch_cache,
        )
        .await?;
        for (key, status) in statuses {
            merge_provenance_status(
                &mut combined_statuses,
                key,
                status,
                verify_policy.enforce,
                availability,
            );
        }
        for (key, reason) in unchecked {
            if seen_unchecked.insert(key.clone()) {
                combined_unchecked.push((key, reason));
            }
        }
    }
    Ok((combined_statuses, combined_unchecked))
}

async fn run_under_store_lock(context: RunContext<'_>) -> Result<(), LpmError> {
    let RunContext {
        registry,
        project_dir,
        pkg_json_path,
        package,
        query_filter,
        yes,
        list,
        dry_run,
        json_output,
        lpm_root,
        store_version,
        state,
        manifest_text,
        mut manifest,
        mut trusted,
        capability_set,
        user_bound,
        unfiltered_effective,
        mut workspace_members,
        owners_by_blocked_key,
    } = context;

    // Only persist the hash when the request actually widens —
    // baseline or tighter-than-bound requests never hit the
    // capability gate at enforcement time, so storing a hash for
    // them would be noise in `package.json` diffs.
    let capability_hash: Option<String> = if capability_set.loosens_beyond(&user_bound) {
        Some(capability_set.canonical_hash())
    } else {
        None
    };

    if !json_output {
        if workspace_members.is_empty() {
            let delta = capability_set.delta_vs_user_bound(&user_bound);
            if !delta.is_empty() {
                output::warn(
                    "This project requests extra capabilities for any packages you approve:",
                );
                eprint!("{}", delta.render_human_readable());
                eprintln!(
                    "  These capabilities are bound to the approval — if `package.json` later \
                     changes them, approvals are invalidated and re-review is required."
                );
                eprintln!();
            }
        } else {
            let owning_member_indices: std::collections::BTreeSet<usize> = unfiltered_effective
                .iter()
                .filter_map(|bp| owners_by_blocked_key.get(&blocked_ownership_key(bp)))
                .flatten()
                .copied()
                .collect();
            for mi in owning_member_indices {
                let member = &workspace_members[mi];
                let delta = member.capability_set.delta_vs_user_bound(&user_bound);
                if !delta.is_empty() {
                    output::warn(&format!(
                        "Workspace member `{}` requests extra capabilities for any packages you approve:",
                        member.importer
                    ));
                    eprint!("{}", delta.render_human_readable());
                    eprintln!(
                        "  These capabilities are bound to the approval — if `package.json` later \
                         changes them, approvals are invalidated and re-review is required."
                    );
                    eprintln!();
                }
            }
        }
    }
    let initial_was_legacy = if workspace_members.is_empty() {
        matches!(&trusted, TrustedDependencies::Legacy(names) if !names.is_empty())
    } else {
        workspace_members
            .iter()
            .any(|m| matches!(&m.trusted, TrustedDependencies::Legacy(names) if !names.is_empty()))
    };

    let baseline_index = std::cell::OnceCell::new();
    let load_baseline_index = || {
        baseline_index.get_or_init(|| {
            #[cfg(test)]
            BASELINE_INDEX_BUILD_COUNT.with(|count| count.set(count.get() + 1));
            crate::commands::audit::inventory::build_project_script_review_index(
                project_dir,
                &lpm_root,
                store_version,
                crate::commands::install::workspace_lockfile::read_project(project_dir)
                    .ok()
                    .as_ref(),
            )
        })
    };
    let member_baseline_indices: Vec<
        std::cell::OnceCell<crate::commands::audit::inventory::ProjectV2BaselineIndex>,
    > = (0..workspace_members.len())
        .map(|_| std::cell::OnceCell::new())
        .collect();
    let load_member_baseline_index = |mi: usize| {
        member_baseline_indices[mi].get_or_init(|| {
            let member = &workspace_members[mi];
            crate::commands::audit::inventory::build_project_script_review_index(
                &member.dir,
                &lpm_root,
                store_version,
                member.lockfile.as_deref(),
            )
        })
    };
    let baseline_index_for_blocked = |bp: &BlockedPackage| {
        if workspace_members.is_empty() {
            load_baseline_index()
        } else if let Some(mi) =
            primary_owner_index_for_blocked(bp, &workspace_members, &owners_by_blocked_key)
        {
            load_member_baseline_index(mi)
        } else {
            load_baseline_index()
        }
    };

    let had_unfiltered_blocked = !unfiltered_effective.is_empty();
    let effective: Vec<BlockedPackage> = if let Some(match_set) = query_filter {
        if workspace_members.is_empty() {
            filter_blocked_packages_by_query(&unfiltered_effective, match_set, |id| {
                load_baseline_index()
                    .instance_package_dir(id)
                    .map(Path::to_path_buf)
            })?
        } else {
            let reverse_remaps: Vec<
                HashMap<lpm_common::PackageInstanceId, lpm_common::PackageInstanceId>,
            > = workspace_members
                .iter()
                .map(|member| {
                    member
                        .instance_id_remap
                        .iter()
                        .map(|(&orig, &mapped)| (mapped, orig))
                        .collect()
                })
                .collect();
            filter_blocked_packages_by_query(&unfiltered_effective, match_set, |merged_id| {
                for (mi, reverse_map) in reverse_remaps.iter().enumerate() {
                    let Some(local_id) = resolve_member_local_instance_id(
                        reverse_map,
                        &workspace_members[mi].instance_id_remap,
                        merged_id,
                    ) else {
                        continue;
                    };
                    if let Some(dir) = load_member_baseline_index(mi).instance_package_dir(local_id)
                    {
                        return Some(dir.to_path_buf());
                    }
                }
                load_baseline_index()
                    .instance_package_dir(merged_id)
                    .map(Path::to_path_buf)
            })?
        }
    } else {
        unfiltered_effective
    };

    // Construct an "effective state" view that the rest of the function
    // operates on. The captured fingerprint is unchanged (it's the
    // identity of the persisted state, not of the effective filter).
    let effective_state = BuildState {
        state_version: state.state_version,
        blocked_set_fingerprint: state.blocked_set_fingerprint.clone(),
        captured_at: state.captured_at.clone(),
        blocked_packages: effective,
        authentication_tag: state.authentication_tag.clone(),
        drift_ignore_override: None,
        pending_trusted_packages: Vec::new(),
    };

    // Resolve the operator's provenance policy before branching. The
    // side-effectful posture check and provenance fetch happen only after a
    // live approval target is known, so read-only and invalid-package paths do
    // not touch security approval storage.
    let (verify_policy, runtime_sigstore_source) = runtime_verify_policy_with_source();
    let runtime_enforce = verify_policy.enforce;
    let availability = runtime_availability_mode()?;

    // ── <pkg> argument: handled BEFORE the empty-effective short-circuit ──
    //
    // When the user explicitly names a package, we want a targeted
    // message: "already approved" if they named something that's been
    // approved, or "not in blocked set" if they named something unknown.
    // The generic "nothing to approve" success path would be confusing
    // because the user is asking about ONE package.
    //
    // this branch must run BEFORE the empty-effective
    // check so the user-friendly errors are reachable.
    if let Some(arg) = package {
        // Track outcomes for the summary
        let mut approved: Vec<&BlockedPackage> = Vec::new();
        let skipped: Vec<&BlockedPackage> = Vec::new();

        let target = match lookup_blocked_by_arg(&effective_state.blocked_packages, arg) {
            BlockedLookup::Match(target) => target,
            BlockedLookup::NotFound => {
                // Was the arg in the persisted (unfiltered) state? If so,
                // it must have been filtered out by current trust →
                // already approved.
                if !matches!(
                    lookup_blocked_by_arg(&state.blocked_packages, arg),
                    BlockedLookup::NotFound
                ) {
                    return Err(LpmError::NotFound(format!(
                        "package '{arg}' isn't in the blocked set: its current binding is already approved. \
                         Run `lpm install` to refresh the blocked set, or pass `--list` to see what's still blocked."
                    )));
                }
                return Err(LpmError::NotFound(format!(
                    "package '{arg}' is not in the blocked set. Run `lpm approve-scripts --list` to see what's blocked."
                )));
            }
            BlockedLookup::Ambiguous { candidates } => {
                let mut keys: Vec<String> = candidates
                    .iter()
                    .map(|blocked| blocked_artifact_selector(blocked))
                    .collect();
                keys.sort();
                keys.dedup();
                return Err(LpmError::Ambiguous(format!(
                    "package '{arg}' is ambiguous in the blocked set — {} rows match. \
                     Re-run with an artifact-qualified candidate to disambiguate. Candidates: {}",
                    candidates.len(),
                    keys.join(", "),
                )));
            }
        };

        // The provenance is read before the prompt so the card can show
        // it, and so an approval the policy refuses isn't asked for.
        if !dry_run {
            crate::security_approval::ensure_runtime_sigstore_posture(
                project_dir,
                json_output,
                runtime_enforce,
                runtime_sigstore_source,
            )?;
        }
        let provenance_by_pkg = if dry_run {
            HashMap::new()
        } else {
            fetch_provenance_for_targets(
                registry,
                project_dir,
                &workspace_members,
                &owners_by_blocked_key,
                std::slice::from_ref(target),
                availability,
                &verify_policy,
                json_output,
            )
            .await?
        };
        let reviewed_by_prompt = !json_output && is_tty();
        if reviewed_by_prompt {
            print_package_card(target, card_provenance(&provenance_by_pkg, target, dry_run));
        }
        // write-path: carry install-time provenance + behavioral-tag captures
        // into the binding so subsequent installs can compare against them
        // (drift rule + version diff).
        //
        // SILENT-DROP fix: `snapshot_for_artifact_binding` returns
        // `Err(LpmError::ProvenanceVerification(_))` when the
        // verifier rejected the bundle, refusing the approval
        // rather than blanking `provenance_at_approval`.
        let snap = snapshot_for_artifact_binding(
            &provenance_by_pkg,
            &target.name,
            &target.version,
            target.integrity.as_deref(),
            runtime_enforce,
            availability,
        )?;
        let confirmed = if reviewed_by_prompt {
            // surface the version diff card
            // alongside the regular card when this is an UPDATE
            // (prior binding under same name exists). No-op for
            // first-time review.
            let owner_trusted = trusted_for_blocked_target(
                target,
                &trusted,
                &workspace_members,
                &owners_by_blocked_key,
            );
            print_version_diff_card_for_blocked(
                target,
                owner_trusted,
                Some(baseline_index_for_blocked(target)),
                &lpm_root,
            );
            let prompt = if owner_trusted
                .latest_binding_for_name(&target.name, &target.version)
                .is_some()
            {
                install_ui::terminal_line!("Accept new {}@{}?", &target.name, &target.version,)
                    .to_string()
            } else {
                install_ui::terminal_line!("Approve {}@{}?", &target.name, &target.version)
                    .to_string()
            };
            cliclack::confirm(prompt)
                .interact()
                .map_err(crate::prompt::prompt_err)?
        } else {
            true
        };

        let provenance_by_pkg = if confirmed {
            approved.push(target);
            apply_and_commit_approvals(
                project_dir,
                &pkg_json_path,
                &manifest_text,
                &mut manifest,
                &mut trusted,
                capability_hash.as_deref(),
                &mut workspace_members,
                &owners_by_blocked_key,
                &[(target, snap)],
                dry_run,
                json_output,
                reviewed_by_prompt,
            )
            .await?;
            provenance_by_pkg
        } else {
            return Err(LpmError::ConfirmationDeclined(format!(
                "{}@{} was not approved. package.json is unchanged.",
                target.name, target.version,
            )));
        };

        print_summary(
            &effective_state,
            &approved,
            &skipped,
            |bp| {
                trusted_for_blocked_target(bp, &trusted, &workspace_members, &owners_by_blocked_key)
            },
            initial_was_legacy,
            false,
            dry_run,
            json_output,
            Some(&provenance_by_pkg),
        );
        return Ok(());
    }

    if effective_state.blocked_packages.is_empty() {
        if json_output {
            // Carry `dry_run` through so agents can uniformly read
            // `envelope.dry_run`
            // regardless of which branch produced the envelope. On
            // an empty set, the flag is semantically a no-op (no
            // mutation would have happened anyway) but the field's
            // presence is a schema-level consistency guarantee.
            let body = serde_json::json!({
                "schema_version": SCHEMA_VERSION,
                "success": true,
                "command": "approve-scripts",
                "dry_run": dry_run,
                "blocked_count": 0,
                "approved_count": 0,
                "skipped_count": 0,
                "blocked": [],
                "warnings": [],
                "errors": [],
            });
            println!("{}", serde_json::to_string_pretty(&body).unwrap());
        } else if let Some(match_set) = query_filter
            && had_unfiltered_blocked
        {
            output::warn(&format!(
                "No blocked packages matched selector `{}`.",
                lpm_common::sanitize_terminal_inline(&match_set.selector)
            ));
        } else {
            output::success(
                "Nothing to approve. All scriptable packages are already trusted (or there are none).",
            );
        }
        return Ok(());
    }

    // ── --list (read-only) ──────────────────────────────────────────

    if list {
        print_listing(
            &effective_state,
            |bp| {
                trusted_for_blocked_target(bp, &trusted, &workspace_members, &owners_by_blocked_key)
            },
            dry_run,
            json_output,
            |bp| Some(baseline_index_for_blocked(bp)),
            &lpm_root,
        );
        return Ok(());
    }

    // Track outcomes for the summary / JSON output
    let mut approved: Vec<&BlockedPackage> = Vec::new();
    let mut skipped: Vec<&BlockedPackage> = Vec::new();

    // ── --yes (bulk approve) ────────────────────────────────────────

    if yes {
        // Bulk approval requires every effective-blocked entry to carry an
        // explicit green tier. The gate runs before `emit_yes_warning_banner` so we
        // don't emit success-shaped human + tracing output and then
        // abort — that sequence would corrupt log aggregators and
        // mislead the user about whether the operation ran.
        //
        // Green is allowed in bulk; amber, red, and unclassified entries
        // require per-package review.
        enforce_tiered_yes_gate(&effective_state.blocked_packages, GateScope::Project)?;

        if !dry_run {
            crate::security_approval::ensure_runtime_sigstore_posture(
                project_dir,
                json_output,
                runtime_enforce,
                runtime_sigstore_source,
            )?;
        }
        let provenance_by_pkg = if dry_run {
            HashMap::new()
        } else {
            fetch_provenance_for_targets(
                registry,
                project_dir,
                &workspace_members,
                &owners_by_blocked_key,
                &effective_state.blocked_packages,
                availability,
                &verify_policy,
                json_output,
            )
            .await?
        };

        emit_yes_warning_banner(effective_state.blocked_packages.len(), json_output);
        let mut to_commit = Vec::with_capacity(effective_state.blocked_packages.len());
        for blocked in &effective_state.blocked_packages {
            let snap = snapshot_for_artifact_binding(
                &provenance_by_pkg,
                &blocked.name,
                &blocked.version,
                blocked.integrity.as_deref(),
                runtime_enforce,
                availability,
            )?;
            to_commit.push((blocked, snap));
            approved.push(blocked);
        }
        apply_and_commit_approvals(
            project_dir,
            &pkg_json_path,
            &manifest_text,
            &mut manifest,
            &mut trusted,
            capability_hash.as_deref(),
            &mut workspace_members,
            &owners_by_blocked_key,
            &to_commit,
            dry_run,
            json_output,
            false,
        )
        .await?;
        print_summary(
            &effective_state,
            &approved,
            &skipped,
            |bp| {
                trusted_for_blocked_target(bp, &trusted, &workspace_members, &owners_by_blocked_key)
            },
            initial_was_legacy,
            yes,
            dry_run,
            json_output,
            Some(&provenance_by_pkg),
        );
        return Ok(());
    }

    // (The `<pkg>` branch is handled at the top of `run` BEFORE the
    // empty-effective short-circuit — see the  comment.)

    // ── Default: interactive walk ───────────────────────────────────

    if json_output || !is_tty() {
        return Err(LpmError::ConfirmationRequired {
            command: "lpm approve-scripts",
            change: "approve every blocked package at once".into(),
            help: super::approve_without_asking_help(false, dry_run),
            agent_command: None,
        });
    }

    // The provenance is read before the walk so each card can show it,
    // and so an approval the policy refuses isn't asked for.
    if !dry_run {
        crate::security_approval::ensure_runtime_sigstore_posture(
            project_dir,
            json_output,
            runtime_enforce,
            runtime_sigstore_source,
        )?;
    }
    let (provenance_by_pkg, unchecked) = if dry_run {
        (HashMap::new(), Vec::new())
    } else {
        review_provenance_for_targets(
            registry,
            project_dir,
            &workspace_members,
            &owners_by_blocked_key,
            &effective_state.blocked_packages,
            availability,
            &verify_policy,
            json_output,
        )
        .await?
    };
    let unchecked: HashMap<_, _> = unchecked.into_iter().collect();

    // Walk one at a time. Quit aborts WITHOUT writing in-progress entries
    // (atomic). The accumulator only gets flushed to disk after the loop.
    // walk the EFFECTIVE blocked set, not the persisted
    // state — already-approved packages are skipped.
    output::info(&format!(
        "{} package(s) blocked. Walking one at a time — Quit aborts without writing.",
        effective_state.blocked_packages.len(),
    ));
    println!();

    let mut quit_early = false;
    for blocked in &effective_state.blocked_packages {
        print_package_card(
            blocked,
            card_provenance(&provenance_by_pkg, blocked, dry_run),
        );
        let refusal = unchecked
            .get(&artifact_key(blocked))
            .map(|reason| LpmError::ProvenanceUnavailable(reason.clone()))
            .or_else(|| {
                approval_refusal(
                    &provenance_by_pkg,
                    &blocked.name,
                    &blocked.version,
                    blocked.integrity.as_deref(),
                    runtime_enforce,
                    availability,
                )
            });
        if let Some(refusal) = refusal {
            output::warn(&format!("Skipped: {refusal}"));
            skipped.push(blocked);
            println!();
            continue;
        }
        // render the version-diff card for
        // updates (no-op when no prior binding exists for the same
        // package name).
        let owner_trusted = trusted_for_blocked_target(
            blocked,
            &trusted,
            &workspace_members,
            &owners_by_blocked_key,
        );
        print_version_diff_card_for_blocked(
            blocked,
            owner_trusted,
            Some(baseline_index_for_blocked(blocked)),
            &lpm_root,
        );

        let is_update = owner_trusted
            .latest_binding_for_name(&blocked.name, &blocked.version)
            .is_some();

        // The View option re-prints the full script and re-prompts. To
        // re-prompt without cloning the (non-Clone) cliclack Select, we
        // build a fresh Select on each iteration.
        let mut decision: Option<bool> = None;
        loop {
            let prompt = install_ui::terminal_line!(
                "What would you like to do with {}@{}?",
                &blocked.name,
                &blocked.version,
            )
            .to_string();
            let choice = if is_update {
                // Default to KeepOld: when the diff card is sitting
                // RIGHT ABOVE this prompt showing what changed, the
                // safe-by-default choice is to decline the change.
                // The user can tab to AcceptNew with one keystroke.
                cliclack::select(prompt)
                    .item(
                        InteractiveChoice::AcceptNew,
                        "Accept new",
                        "approve this candidate version",
                    )
                    .item(
                        InteractiveChoice::KeepOld,
                        "Keep old",
                        "skip; prior approval untouched",
                    )
                    .item(InteractiveChoice::View, "View full script", "")
                    .item(InteractiveChoice::Quit, "Quit", "abort without writing")
                    .initial_value(InteractiveChoice::KeepOld)
                    .interact()
                    .map_err(crate::prompt::prompt_err)?
            } else {
                // First-time review: original labels.
                cliclack::select(prompt)
                    .item(InteractiveChoice::Approve, "Approve", "")
                    .item(InteractiveChoice::Skip, "Skip", "")
                    .item(InteractiveChoice::View, "View full script", "")
                    .item(InteractiveChoice::Quit, "Quit", "abort without writing")
                    .initial_value(InteractiveChoice::Approve)
                    .interact()
                    .map_err(crate::prompt::prompt_err)?
            };
            match choice.decision() {
                Some(d) => {
                    decision = Some(d);
                    break;
                }
                None => match choice {
                    InteractiveChoice::View => {
                        print_full_script(
                            blocked,
                            Some(baseline_index_for_blocked(blocked)),
                            &lpm_root,
                        );
                        // Loop back: rebuild Select and re-prompt
                        continue;
                    }
                    InteractiveChoice::Quit => {
                        quit_early = true;
                        break;
                    }
                    _ => unreachable!("decision() returns None only for View / Quit"),
                },
            }
        }

        if quit_early {
            break;
        }

        match decision {
            Some(true) => approved.push(blocked),
            Some(false) => skipped.push(blocked),
            None => unreachable!("inner loop only exits with a decision or quit_early"),
        }
        println!();
    }

    if quit_early {
        // Aborted: do NOT write any in-progress entries.
        return Err(LpmError::ConfirmationDeclined(if approved.is_empty() {
            "Quit before approving anything. package.json is unchanged.".to_owned()
        } else {
            format!(
                "Quit after {} approval(s). DISCARDED — package.json is unchanged.",
                approved.len()
            )
        }));
    }

    let mut to_commit = Vec::with_capacity(approved.len());
    for blocked in &approved {
        let snap = snapshot_for_artifact_binding(
            &provenance_by_pkg,
            &blocked.name,
            &blocked.version,
            blocked.integrity.as_deref(),
            runtime_enforce,
            availability,
        )?;
        to_commit.push((*blocked, snap));
    }
    apply_and_commit_approvals(
        project_dir,
        &pkg_json_path,
        &manifest_text,
        &mut manifest,
        &mut trusted,
        capability_hash.as_deref(),
        &mut workspace_members,
        &owners_by_blocked_key,
        &to_commit,
        dry_run,
        json_output,
        true,
    )
    .await?;

    print_summary(
        &effective_state,
        &approved,
        &skipped,
        |bp| trusted_for_blocked_target(bp, &trusted, &workspace_members, &owners_by_blocked_key),
        initial_was_legacy,
        false,
        dry_run,
        json_output,
        Some(&provenance_by_pkg),
    );
    Ok(())
}

fn card_provenance<'a>(
    provenance_by_pkg: &'a HashMap<
        crate::provenance_fetch::ProvenanceArtifactKey,
        ProvenanceStatus,
    >,
    blocked: &BlockedPackage,
    dry_run: bool,
) -> CardProvenance<'a> {
    if dry_run {
        CardProvenance::NotRead
    } else {
        CardProvenance::Read(provenance_by_pkg.get(&artifact_key(blocked)))
    }
}

/// The interactive walk's per-package
/// choice space.
///
/// `Approve` and `Skip` are the original actions used when
/// no prior approval exists for a different version of the same
/// package. adds [`AcceptNew`] and [`KeepOld`] — the same two
/// actions wearing labels that name the *update* the user is
/// reviewing, used when [`TrustedDependencies::latest_binding_for_name`]
/// returns a prior binding. Both pairs collapse to the same
/// approve / decline back-end semantics; the only difference is
/// the label clarity. `KeepOld` does **NOT** rewrite the resolver
/// pin or downgrade the package — per signoff B(i), it just means
/// "do not approve this candidate; the prior binding for the older
/// version stays untouched in `package.json`."
///
/// View / Quit are unconditional.
///
/// [`TrustedDependencies::latest_binding_for_name`]: lpm_workspace::TrustedDependencies::latest_binding_for_name
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum InteractiveChoice {
    /// First-time review: write a binding for `name@version`.
    Approve,
    /// First-time review: defer; nothing written.
    Skip,
    /// Update review: same as `Approve` but the label names the
    /// candidate ("accept the new version's binding"). Selected
    /// when a prior binding exists.
    AcceptNew,
    /// Update review: same as `Skip` but the label names the
    /// implicit retention ("keep the prior approval; don't trust
    /// this candidate"). Selected when a prior binding exists.
    KeepOld,
    /// Re-print the full install-phase scripts and re-prompt.
    View,
    /// Abort the walk without writing anything.
    Quit,
}

impl InteractiveChoice {
    /// Decision projection: collapse the four
    /// approve/decline-shaped variants onto the back-end action.
    /// `Some(true)` → write binding; `Some(false)` → decline (no
    /// write); `None` → not a decision (View / Quit).
    pub(super) fn decision(self) -> Option<bool> {
        match self {
            InteractiveChoice::Approve | InteractiveChoice::AcceptNew => Some(true),
            InteractiveChoice::Skip | InteractiveChoice::KeepOld => Some(false),
            InteractiveChoice::View | InteractiveChoice::Quit => None,
        }
    }
}

/// Filter `unfiltered_effective` blocked packages to those matched by
/// `match_set`, verifying on-disk script hashes whenever `(name, version,
/// integrity)` is missing integrity or shared by multiple blocked or installed
/// instances.
pub(super) fn filter_blocked_packages_by_query(
    unfiltered_effective: &[BlockedPackage],
    match_set: &crate::commands::query::QueryMatchSet,
    resolve_instance_dir: impl Fn(lpm_common::PackageInstanceId) -> Option<std::path::PathBuf>,
) -> Result<Vec<BlockedPackage>, LpmError> {
    type BlockedArtifactKey<'a> = (&'a str, &'a str, Option<&'a str>);
    struct VerifiedScriptHashes {
        hashes: std::collections::HashSet<String>,
        unresolved: bool,
    }

    let mut key_counts: std::collections::HashMap<BlockedArtifactKey<'_>, usize> =
        std::collections::HashMap::with_capacity(unfiltered_effective.len());
    for blocked in unfiltered_effective {
        *key_counts
            .entry((
                blocked.name.as_str(),
                blocked.version.as_str(),
                blocked.integrity.as_deref(),
            ))
            .or_insert(0) += 1;
    }

    let mut script_hash_cache: std::collections::HashMap<std::path::PathBuf, Option<String>> =
        std::collections::HashMap::new();
    let mut verified_by_key: std::collections::HashMap<
        BlockedArtifactKey<'_>,
        VerifiedScriptHashes,
    > = std::collections::HashMap::new();

    let mut filtered = Vec::with_capacity(unfiltered_effective.len());
    for blocked in unfiltered_effective {
        if !match_set.matches_blocked_package(blocked) {
            continue;
        }
        let key = (
            blocked.name.as_str(),
            blocked.version.as_str(),
            blocked.integrity.as_deref(),
        );
        let collides_in_blocked = key_counts.get(&key).copied().unwrap_or(0) > 1;
        let ambiguous_in_inventory = match_set.is_artifact_identity_ambiguous(blocked);
        let requires_script_hash_verification =
            collides_in_blocked || ambiguous_in_inventory || blocked.integrity.is_none();

        if requires_script_hash_verification {
            let verified = verified_by_key.entry(key).or_insert_with(|| {
                let matched_entries = match_set.matched_entries_for_blocked(blocked);
                let mut hashes = std::collections::HashSet::new();
                let mut any_unresolved = false;
                for entry in &matched_entries {
                    // Require verified directory provenance: either the exact
                    // virtual-store instance directory or a verified lockfile
                    // `local_source_dir`. Never fall back to synthesized
                    // `node_modules/<name>` paths, which can belong to a
                    // different instance sharing the same coordinate.
                    let pkg_dir = entry
                        .instance_id
                        .and_then(&resolve_instance_dir)
                        .or_else(|| {
                            entry
                                .local_source_dir
                                .as_ref()
                                .filter(|dir| dir.is_dir())
                                .cloned()
                        });
                    if let Some(dir) = pkg_dir {
                        let hash = script_hash_cache
                            .entry(dir)
                            .or_insert_with_key(|path| {
                                lpm_security::script_hash::compute_script_hash(path)
                            })
                            .clone();
                        if let Some(hash) = hash {
                            hashes.insert(hash);
                        } else {
                            any_unresolved = true;
                        }
                    } else {
                        any_unresolved = true;
                    }
                }
                VerifiedScriptHashes {
                    hashes,
                    unresolved: any_unresolved,
                }
            });

            if (collides_in_blocked || ambiguous_in_inventory)
                && (verified.unresolved || blocked.script_hash.is_none())
            {
                return Err(LpmError::Ambiguous(format!(
                    "multiple installed or blocked entries exist for {}@{} with identical integrity; cannot disambiguate via `--query`, approve explicitly instead",
                    blocked.name, blocked.version
                )));
            }
            if !verified.hashes.is_empty()
                && blocked
                    .script_hash
                    .as_deref()
                    .is_none_or(|hash| !verified.hashes.contains(hash))
            {
                continue;
            }
            if blocked.integrity.is_none() && verified.hashes.is_empty() {
                return Err(LpmError::Ambiguous(format!(
                    "blocked package {}@{} has no integrity and its matched artifact script hash could not be verified; approve explicitly instead",
                    blocked.name, blocked.version
                )));
            }
        }
        filtered.push(blocked.clone());
    }
    Ok(filtered)
}

pub async fn run_sync_committed(
    project_dir: &Path,
    expected_manifest_hash: Option<&str>,
    yes: bool,
    dry_run: bool,
    json_output: bool,
) -> Result<(), LpmError> {
    let pkg_json_path = project_dir.join("package.json");
    if !pkg_json_path.exists() {
        return Err(LpmError::NotFound(
            "lpm approve-scripts --sync-committed requires a package.json in the current directory."
                .into(),
        ));
    }

    let is_workspace_root = lpm_workspace::find_workspace_root(project_dir)
        .ok()
        .flatten()
        .is_some_and(|root| lpm_workspace::is_same_directory(&root, project_dir));
    let (summary, target_summaries): (
        crate::security_approval::CommittedApprovalsSummary,
        Vec<(
            PathBuf,
            String,
            crate::security_approval::CommittedApprovalsSummary,
        )>,
    ) = if is_workspace_root {
        let mut member_dirs: Vec<(String, PathBuf)> =
            lpm_workspace::discover_workspace(project_dir)
                .map_err(|err| LpmError::Workspace(err.to_string()))?
                .map(|ws| {
                    ws.members
                        .into_iter()
                        .filter_map(|m| {
                            let rel = m
                                .path
                                .strip_prefix(project_dir)
                                .ok()?
                                .to_string_lossy()
                                .replace('\\', "/");
                            if rel.is_empty() || rel == "." {
                                None
                            } else {
                                Some((rel, m.path))
                            }
                        })
                        .collect()
                })
                .unwrap_or_default();
        member_dirs.sort_by(|a, b| a.0.cmp(&b.0));
        let (ws_summary, per_dir) =
            crate::security_approval::inspect_workspace_committed_approvals(
                project_dir,
                &member_dirs,
            )?;
        let mut targets = Vec::with_capacity(per_dir.len());
        for (dir, dir_summary) in per_dir {
            let (text, _) = lpm_common::read_text_regular_file_capped_with_metadata(
                &dir.join("package.json"),
                lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
            )?;
            targets.push((dir, text, dir_summary));
        }
        (ws_summary, targets)
    } else {
        let (manifest_text, _) = lpm_common::read_text_regular_file_capped_with_metadata(
            &pkg_json_path,
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        )?;
        let single_summary =
            crate::security_approval::inspect_project_committed_approvals(project_dir)?;
        let targets = if single_summary.entries.is_empty() {
            Vec::new()
        } else {
            vec![(
                project_dir.to_path_buf(),
                manifest_text,
                single_summary.clone(),
            )]
        };
        (single_summary, targets)
    };
    if let Some(raw_expected) = expected_manifest_hash {
        let expected = crate::security_approval::normalize_manifest_hash(raw_expected)?;
        if expected != summary.manifest_hash {
            return Err(LpmError::Config(format!(
                "committed approval manifest hash mismatch: expected `{expected}`, computed `{}`",
                summary.manifest_hash
            )));
        }
    }

    if summary.entries.is_empty() {
        if json_output {
            let envelope = serde_json::json!({
                "success": true,
                "schema_version": SCHEMA_VERSION,
                "action": "sync_committed",
                "dry_run": dry_run,
                "synced": false,
                "manifest_hash": summary.manifest_hash,
                "entries": [],
            });
            println!("{}", serde_json::to_string_pretty(&envelope)?);
        } else {
            install_ui::done("No committed script approvals in package.json to sync.");
        }
        return Ok(());
    }

    let lockfile = lpm_lockfile::Lockfile::read_full_for_project(project_dir).map_err(|err| {
        LpmError::NotFound(format!(
            "`lpm approve-scripts --sync-committed` requires a valid `lpm.lock` to verify package SRI integrity: {err}"
        ))
    })?;
    let mut locked_packages = std::collections::HashSet::new();
    let mut locked_integrities = std::collections::HashSet::new();
    for pkg in lockfile
        .packages
        .iter()
        .chain(lockfile.workspace_packages.values())
    {
        locked_packages.insert((pkg.name.clone(), pkg.version.clone()));
        if let Some(integrity) = pkg.integrity.as_ref() {
            locked_integrities.insert((pkg.name.clone(), pkg.version.clone(), integrity.clone()));
        }
    }
    for entry in &summary.entries {
        crate::security_approval::validate_committed_entry_against_locked_packages(
            entry,
            Some(&locked_packages),
            &locked_integrities,
            None,
        )?;
    }

    if dry_run {
        if json_output {
            let envelope = serde_json::json!({
                "success": true,
                "schema_version": SCHEMA_VERSION,
                "action": "sync_committed",
                "dry_run": true,
                "synced": false,
                "manifest_hash": summary.manifest_hash,
                "entries": summary.entries,
            });
            println!("{}", serde_json::to_string_pretty(&envelope)?);
        } else {
            output::info(&format!(
                "Committed hash-pinned script approvals ({} package(s), manifest hash {}):",
                summary.entries.len(),
                summary.manifest_hash
            ));
            for entry in &summary.entries {
                install_ui::detail_untrusted(&format!(
                    "{}@{} (integrity: {}, scriptHash: {})",
                    entry.name, entry.version, entry.integrity, entry.script_hash
                ));
            }
            output::info(
                "Dry run — no local approval state changed. Run `lpm approve-scripts --sync-committed` without `--dry-run` to ratify.",
            );
        }
        return Ok(());
    }

    let reviewed_by_prompt = if yes {
        false
    } else if json_output || !is_tty() {
        return Err(LpmError::Config(
            "`lpm approve-scripts --sync-committed` requires an interactive terminal to review and confirm committed approvals, or pass `--yes` with an explicit security unlock."
                .into(),
        ));
    } else {
        use std::io::Write as _;
        output::info(&format!(
            "Committed hash-pinned script approvals ({} package(s), manifest hash {}):",
            summary.entries.len(),
            summary.manifest_hash
        ));
        for entry in &summary.entries {
            install_ui::detail_untrusted(&format!(
                "{}@{} (integrity: {}, scriptHash: {})",
                entry.name, entry.version, entry.integrity, entry.script_hash
            ));
        }
        let mut stderr = std::io::stderr().lock();
        write!(
            stderr,
            "Ratify all {} committed hash-pinned approval(s) for this machine? [y/N] ",
            summary.entries.len()
        )?;
        stderr.flush()?;
        drop(stderr);
        let mut input = String::new();
        let bytes = std::io::stdin().read_line(&mut input)?;
        if bytes == 0 || !matches!(input.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            output::info("Cancelled — local approval state unchanged.");
            return Ok(());
        }
        true
    };

    let source = if reviewed_by_prompt {
        crate::security_approval::ApprovalSource::ApproveScripts
    } else {
        crate::security_approval::ApprovalSource::CliFlag
    };
    for (target_dir, target_manifest_text, target_summary) in &target_summaries {
        let target_pkg_json = target_dir.join("package.json");
        ensure_manifest_unchanged(&target_pkg_json, target_manifest_text)?;
        crate::security_approval::preflight_strict_committed_project_approvals(
            target_dir,
            target_summary,
            json_output,
            reviewed_by_prompt,
            source,
        )?;
    }
    for (target_dir, target_manifest_text, _) in &target_summaries {
        ensure_manifest_unchanged(&target_dir.join("package.json"), target_manifest_text)?;
    }
    for (target_dir, target_manifest_text, target_summary) in &target_summaries {
        let target_pkg_json = target_dir.join("package.json");
        crate::commands::install::workspace_lockfile::scope_member_project_mutation(
            target_dir,
            async {
                ensure_manifest_unchanged(&target_pkg_json, target_manifest_text)?;
                crate::security_approval::record_strict_committed_project_approvals(
                    target_dir,
                    target_summary,
                    json_output,
                    reviewed_by_prompt,
                    source,
                )
            },
        )
        .await?;
    }

    if json_output {
        let envelope = serde_json::json!({
            "success": true,
            "schema_version": SCHEMA_VERSION,
            "action": "sync_committed",
            "dry_run": false,
            "synced": true,
            "manifest_hash": summary.manifest_hash,
            "entries": summary.entries,
        });
        println!("{}", serde_json::to_string_pretty(&envelope)?);
    } else {
        install_ui::done_untrusted(&format!(
            "Ratified {} committed hash-pinned script approval(s) locally (CI pin: --trust-manifest-hash {}).",
            summary.entries.len(),
            summary.manifest_hash
        ));
    }
    Ok(())
}

#[cfg(test)]
mod workspace_tests {
    use super::*;

    #[test]
    fn load_workspace_approve_targets_preserves_worst_review_tier_across_members() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let member_a = root.join("packages/a");
        let member_b = root.join("packages/b");
        std::fs::create_dir_all(&member_a).unwrap();
        std::fs::create_dir_all(&member_b).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            member_a.join("package.json"),
            r#"{"name":"@ws/a","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            member_b.join("package.json"),
            r#"{"name":"@ws/b","version":"1.0.0"}"#,
        )
        .unwrap();

        let mut union = lpm_lockfile::Lockfile::new();
        let mut lf_a = lpm_lockfile::Lockfile::new();
        lf_a.importers
            .insert(".".into(), lpm_lockfile::ImporterSnapshot::default());
        let mut lf_b = lpm_lockfile::Lockfile::new();
        lf_b.importers
            .insert(".".into(), lpm_lockfile::ImporterSnapshot::default());
        union.absorb_importer("packages/a", lf_a).unwrap();
        union.absorb_importer("packages/b", lf_b).unwrap();
        union.write_all(&root.join("lpm.lock")).unwrap();

        let base_blocked = |tier: Option<lpm_security::triage::StaticTier>| BlockedPackage {
            name: "shared-scripted".into(),
            version: "1.0.0".into(),
            integrity: Some("sha512-shared".into()),
            script_hash: Some("sha256-script".into()),
            phases_present: vec!["postinstall".into()],
            binding_drift: false,
            static_tier: tier,
            reach: None,
            provenance_at_capture: None,
            published_at: None,
            behavioral_tags_hash: None,
            behavioral_tags: None,
        };
        let make_state = |pkgs: Vec<BlockedPackage>| BuildState {
            state_version: 1,
            blocked_set_fingerprint: build_state::compute_blocked_set_fingerprint(&pkgs),
            captured_at: "2026-01-01T00:00:00Z".into(),
            blocked_packages: pkgs,
            authentication_tag: None,
            drift_ignore_override: None,
            pending_trusted_packages: Vec::new(),
        };
        build_state::write_build_state(
            &member_a,
            &make_state(vec![base_blocked(Some(
                lpm_security::triage::StaticTier::Green,
            ))]),
        )
        .unwrap();
        build_state::write_build_state(
            &member_b,
            &make_state(vec![base_blocked(Some(
                lpm_security::triage::StaticTier::Red,
            ))]),
        )
        .unwrap();

        let importer_set =
            lpm_lockfile::ImporterSet::read(root, lpm_lockfile::ImporterScope::SelectedOrAllAtRoot)
                .unwrap();
        let (_, _, _, _, _, effective, members, owners) = load_workspace_approve_targets(
            root,
            &importer_set,
            &crate::capability::UserBound::default(),
            false,
        )
        .unwrap();
        assert_eq!(members.len(), 2);
        assert_eq!(effective.len(), 1);
        assert_eq!(
            effective[0].static_tier,
            Some(lpm_security::triage::StaticTier::Red),
            "merging blocked packages across members must preserve the worst review tier"
        );
        let key = blocked_ownership_key(&effective[0]);
        assert_eq!(owners.get(&key).map(Vec::len), Some(2));
    }

    #[test]
    fn resolve_member_local_instance_id_skips_colliding_remapped_member() {
        let id_x = lpm_common::PackageInstanceId::derive("foo", "1.0.0", "registry", "a");
        let id_y = lpm_common::PackageInstanceId::derive("foo", "1.0.0", "registry", "b");

        // Member remapped its local `id_x` -> `id_y` during merge.
        let forward = HashMap::from([(id_x, id_y)]);
        let reverse = HashMap::from([(id_y, id_x)]);

        // Looking up `id_y` reverses back to this member's local `id_x`.
        assert_eq!(
            resolve_member_local_instance_id(&reverse, &forward, id_y),
            Some(id_x)
        );
        // Looking up `id_x` must return None (belongs to another member, not this one).
        assert_eq!(
            resolve_member_local_instance_id(&reverse, &forward, id_x),
            None
        );
        // Unremapped IDs resolve directly.
        let id_z = lpm_common::PackageInstanceId::derive("bar", "1.0.0", "registry", "c");
        assert_eq!(
            resolve_member_local_instance_id(&reverse, &forward, id_z),
            Some(id_z)
        );
    }

    #[test]
    fn merge_provenance_status_keeps_strictest_status_across_owners() {
        let key = (
            "native-pkg".to_string(),
            "1.0.0".to_string(),
            Some("sha512-abc".to_string()),
        );
        let mut combined = HashMap::new();
        merge_provenance_status(
            &mut combined,
            key.clone(),
            ProvenanceStatus::Verified(lpm_common::ProvenanceSnapshot::default()),
            crate::provenance_fetch::EnforceMode::Deny,
            crate::provenance_fetch::AvailabilityMode::Strict,
        );
        merge_provenance_status(
            &mut combined,
            key.clone(),
            ProvenanceStatus::VerificationRejected {
                reason: "invalid signature".into(),
            },
            crate::provenance_fetch::EnforceMode::Deny,
            crate::provenance_fetch::AvailabilityMode::Strict,
        );
        merge_provenance_status(
            &mut combined,
            key.clone(),
            ProvenanceStatus::Verified(lpm_common::ProvenanceSnapshot::default()),
            crate::provenance_fetch::EnforceMode::Deny,
            crate::provenance_fetch::AvailabilityMode::Strict,
        );
        assert!(matches!(
            combined.get(&key),
            Some(ProvenanceStatus::VerificationRejected { .. })
        ));

        // Under warn-mode + strict availability, a fatal Absent/TransportDegraded
        // outcome from another owner must beat a non-fatal warning-mode VerificationRejected.
        let mut warn_strict = HashMap::new();
        merge_provenance_status(
            &mut warn_strict,
            key.clone(),
            ProvenanceStatus::VerificationRejected {
                reason: "warn-only mismatch".into(),
            },
            crate::provenance_fetch::EnforceMode::Warn,
            crate::provenance_fetch::AvailabilityMode::Strict,
        );
        merge_provenance_status(
            &mut warn_strict,
            key.clone(),
            ProvenanceStatus::Absent,
            crate::provenance_fetch::EnforceMode::Warn,
            crate::provenance_fetch::AvailabilityMode::Strict,
        );
        assert!(matches!(
            warn_strict.get(&key),
            Some(ProvenanceStatus::Absent)
        ));
    }

    #[test]
    fn trusted_for_blocked_target_prefers_owner_with_prior_binding_for_drift_cards() {
        let root_trusted = TrustedDependencies::default();
        let mut member_a_exact = TrustedDependencies::Rich(HashMap::new());
        member_a_exact.approve_with_metadata(
            "native-pkg",
            "2.0.0",
            lpm_workspace::ApprovalMetadata {
                integrity: Some("sha512-same-ver".into()),
                script_hash: Some("sha256-same-ver".into()),
                capability_hash: None,
                provenance_at_approval: None,
                behavioral_tags_hash: None,
                behavioral_tags: None,
            },
        );
        let mut member_b_prior = TrustedDependencies::Rich(HashMap::new());
        member_b_prior.approve_with_metadata(
            "native-pkg",
            "1.0.0",
            lpm_workspace::ApprovalMetadata {
                integrity: Some("sha512-old".into()),
                script_hash: Some("sha256-old".into()),
                capability_hash: None,
                provenance_at_approval: None,
                behavioral_tags_hash: None,
                behavioral_tags: None,
            },
        );
        let make_member =
            |importer: &str, trusted: TrustedDependencies| WorkspaceMemberApproveTarget {
                importer: importer.into(),
                dir: PathBuf::from(importer),
                pkg_json_path: PathBuf::from(importer).join("package.json"),
                manifest_text: "{}".into(),
                manifest: serde_json::json!({}),
                trusted,
                capability_set: crate::capability::CapabilitySet::default(),
                capability_hash: None,
                lockfile: None,
                instance_id_remap: HashMap::new(),
            };
        let members = vec![
            make_member("packages/a", member_a_exact),
            make_member("packages/b", member_b_prior),
        ];
        let bp = BlockedPackage {
            name: "native-pkg".into(),
            version: "2.0.0".into(),
            integrity: Some("sha512-new".into()),
            script_hash: Some("sha256-new".into()),
            phases_present: vec!["postinstall".into()],
            binding_drift: true,
            static_tier: Some(lpm_security::triage::StaticTier::Amber),
            reach: None,
            provenance_at_capture: None,
            published_at: None,
            behavioral_tags_hash: None,
            behavioral_tags: None,
        };
        let mut owners = HashMap::new();
        owners.insert(blocked_ownership_key(&bp), vec![0, 1]);

        assert_eq!(
            primary_owner_index_for_blocked(&bp, &members, &owners),
            Some(1),
            "must prefer owner with strictly older prior-version binding over earlier exact-version owner"
        );
        let selected = trusted_for_blocked_target(&bp, &root_trusted, &members, &owners);
        assert!(
            selected
                .latest_binding_for_name("native-pkg", "2.0.0")
                .is_some(),
            "selected owner trusted bindings must expose prior-version binding for diff cards"
        );
    }
}
