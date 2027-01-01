use std::path::Path;

use lpm_common::LpmError;

use crate::unshared_packages::WorkspaceRecord;

pub fn is_up_to_date(
    project_dir: &Path,
    package_json: &str,
    mode: &crate::install_state::FastLaneMode,
) -> Result<bool, LpmError> {
    lpm_cli_config::project_config::validate_project_toml_dir(project_dir)?;
    let json_output = mode.json;
    let suppression_warnings = crate::security_floor::defer_suppression_warnings();
    let package_json = lpm_common::strip_utf8_bom_str(package_json);
    let Ok(cached_state) = lpm_common::read_text_file_capped(
        &project_dir.join(".lpm/install-hash"),
        lpm_common::STATE_FILE_SIZE_CAP_BYTES,
    ) else {
        return Ok(false);
    };
    let Some(cached_engine) = super::state::parse_cached_dependency_engine_state(&cached_state)
    else {
        return Ok(false);
    };
    let (cached_engine_base_key, cached_engine_abi) =
        super::state::split_member_runtime_abi_from_engine_key(cached_engine.key);
    if cached_engine_base_key != "none"
        && cached_engine_base_key != "0:disabled"
        && crate::engine_check::constrained_freshness_key_version(cached_engine_base_key).is_none()
    {
        return Ok(false);
    }
    let Ok(mut package) = serde_json::from_str::<lpm_workspace::PackageJson>(package_json) else {
        return Ok(false);
    };
    if !package.invalid_dependency_specs.is_empty() {
        return Ok(false);
    }
    if crate::install_recovery::pending(project_dir)
        || project_dir.join("Package.swift").exists()
        || !crate::install_state::patched_dependencies_current_for_map(
            &cached_state,
            project_dir,
            package.lpm.as_ref().map(|lpm| &lpm.patched_dependencies),
        )
        || crate::commands::root_lifecycle::RootProjectLifecycle::from_package(
            project_dir,
            &package,
        )
        .has_scripts()
    {
        return Ok(false);
    }
    let ancestors = scan_ancestors(project_dir)?;
    if ancestors.has_workspace_root {
        return Ok(false);
    }
    let global = lpm_cli_config::GlobalConfig::load_checked()?;
    if crate::install_state::effective_audit_after_install(mode.no_audit_after_install, &global) {
        return Ok(false);
    }
    let script_policy_cfg =
        crate::script_policy_config::ScriptPolicyConfig::from_lpm_config(package.lpm.as_ref())?;
    if crate::install_state::has_actionable_pending_blocked_scripts(
        project_dir,
        Some(&package),
        None,
        &script_policy_cfg,
        false,
        &global,
    ) {
        return Ok(false);
    }
    crate::npm_firewall_config::config_policy_profile(&global)?;
    crate::lpm_insights_config::read_fetch_lpm_security_insights(&global)?;
    let effective_posture = crate::security_approval::load_effective_authorized_posture()?;
    super::socket_firewall::SocketFirewall::authorize_with_effective(
        &effective_posture,
        &global,
        project_dir,
        json_output,
    )?;
    crate::trust_policy_config::authorize_runtime_trust_policy_config_with_effective(
        &effective_posture,
        &global,
        project_dir,
        json_output,
    )?;
    let security_verification_freshness =
        crate::install_state::resolve_security_verification_freshness(
            &effective_posture,
            &global,
            project_dir,
            json_output,
        )?;
    if !crate::install_state::security_verification_freshness_matches(
        crate::install_state::parse_security_verification_line(&cached_state),
        &security_verification_freshness,
    ) {
        return Ok(false);
    }
    let _ = crate::exotic_subdeps_config::resolve_runtime_block_exotic_subdeps_with_effective(
        &effective_posture,
        &global,
        project_dir,
        json_output,
    )?;
    if super::peer::resolve_strict_peer_dependencies(None, &package, &global) {
        return Ok(false);
    }
    let analysis_enabled =
        crate::source_analysis_config::resolve_install_time_source_analysis_with_effective(
            &effective_posture,
            &global,
            project_dir,
            json_output,
        )?;
    if analysis_enabled {
        return Ok(false);
    }
    let (linker, _) = crate::linker_config::resolve_effective_linker_with_source_and_workspace(
        mode.linker,
        &package,
        &global,
        false,
    )
    .map_err(LpmError::Config)?;
    crate::linker_config::validate_linker_strict_hoist_combination(
        linker,
        crate::linker_config::current_strict_hoist_override(),
        Some(&package),
    )
    .map_err(LpmError::Config)?;
    crate::linker_config::validate_linker_virtual_store_combination(
        linker,
        crate::linker_config::current_virtual_store_override(),
        Some(&package),
    )
    .map_err(LpmError::Config)?;
    let _ = crate::linker_config::resolve_effective_virtual_store_for_linker(
        linker,
        crate::linker_config::current_virtual_store_override(),
        Some(&package),
        &global,
        project_dir,
    )
    .map_err(LpmError::Config)?;
    let integrity = lpm_cli_config::resolve_object_integrity_policy(&global)?;
    let package_import_method = crate::linker_config::resolve_effective_package_import_method(
        project_dir,
        &global,
        Some(&effective_posture),
    )?;
    let store_version = lpm_store::StoreVersion::from_env();
    let hash_context = crate::install_state::InstallHashContext {
        dependency_engine_key: cached_engine.key,
        security_analysis_policy: lpm_store::SecurityAnalysisPolicy::Disabled,
    };
    let frozen = match mode.frozen_lockfile {
        super::FrozenLockfileMode::Always => true,
        super::FrozenLockfileMode::Never => false,
        super::FrozenLockfileMode::Auto => super::install_running_in_ci(),
    };
    let auto_install_peers = super::setup::resolve_auto_install_peers(&package, &global);
    let routes =
        lpm_registry::RouteTable::from_env_and_filesystem_with_lpm_registry(project_dir, None)?;
    let lock_path = project_dir.join(lpm_lockfile::LOCKFILE_NAME);
    let parsed_proof = crate::install_state::SyncNoopLockfileProof::parse_from_state(&cached_state);

    let mut upgrade_v2_proof_stamps: Option<(
        crate::install_state::SyncNoopFileStamp,
        crate::install_state::SyncNoopFileStamp,
        bool,
        Option<crate::install_state::SyncNoopFileStamp>,
    )> = None;
    let fast_has_node_engines = if let Some(proof) = parsed_proof.as_ref()
        && proof.lockfile_eligible
        && proof.package_extensions_checked
        && (!frozen
            || (package
                .lpm
                .as_ref()
                .is_none_or(|lpm| lpm.patched_dependencies.is_empty())
                && proof.frozen_ok
                && proof.auto_install_peers == auto_install_peers))
        && proof.routes_fingerprint == routes.routing_fingerprint()
        && !ancestors.has_ancestor_lockfile
        && let Some(mtime_match) =
            crate::install_state::check_cached_state_mtime_match_with_import_method(
                project_dir,
                &lock_path,
                package_json,
                &cached_state,
                linker,
                integrity,
                store_version,
                hash_context,
                Some(package_import_method),
            )
        && mtime_match.lock_size > 0
    {
        // `package_json` is already in memory, so verifying its digest costs microseconds
        // and catches same-size + restored-mtime edits even on platforms without ctime.
        let pkg_digest_matches =
            crate::install_state::sync_noop_content_digest_hex(package_json.as_bytes())
                == proof.pkg_digest;
        let lock_stamp_verified = cfg!(unix)
            && pkg_digest_matches
            && proof.pkg_stamp.is_some()
            && proof.lock_stamp.is_some()
            && proof.pkg_stamp == mtime_match.pkg_stamp
            && proof.lock_stamp == mtime_match.lock_stamp
            && mtime_match.hash_stamp.is_some_and(|hash_stamp| {
                mtime_match
                    .pkg_stamp
                    .is_some_and(|pkg| pkg.is_strictly_older_than(hash_stamp))
                    && mtime_match
                        .lock_stamp
                        .is_some_and(|lock| lock.is_strictly_older_than(hash_stamp))
            });
        if lock_stamp_verified {
            // Regular-file stamps match and predate `.lpm/install-hash`: skip reading and
            // hashing `lpm.lock` because proof-write already verified its digest and scope.
            Some(proof.has_node_engines)
        } else if pkg_digest_matches
            && let Ok((lock_raw, lock_stamp)) =
                crate::install_state::read_regular_file_capped_with_stamp(
                    &lock_path,
                    lpm_common::STATE_FILE_SIZE_CAP_BYTES.max(64 * 1024 * 1024),
                )
            && !raw_lockfile_mentions_lpm_scope(&lock_raw)
            && crate::install_state::sync_noop_content_digest_hex(&lock_raw) == proof.lock_digest
        {
            // Upgrade v2 proofs, refresh stale stamps, or self-heal a same-tick
            // timestamp collision on Unix once both files have verified
            // descriptor-bound stamps matching the exact bytes we validated.
            if cfg!(unix)
                && let Some(lock_stamp) = lock_stamp
                && let Ok((pkg_check, Some(pkg_stamp))) =
                    crate::install_state::read_text_regular_file_capped_with_stamp(
                        &project_dir.join("package.json"),
                        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
                    )
                && lpm_common::strip_utf8_bom_str(&pkg_check) == package_json
            {
                let stamps_changed =
                    proof.pkg_stamp != Some(pkg_stamp) || proof.lock_stamp != Some(lock_stamp);
                let now_ns = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()
                    .map(|dur| dur.as_nanos() as u64);
                let can_self_heal_same_tick = now_ns.is_some_and(|now| {
                    pkg_stamp.is_strictly_older_than_wall_clock(now)
                        && lock_stamp.is_strictly_older_than_wall_clock(now)
                });
                let same_tick_collision = !stamps_changed
                    && can_self_heal_same_tick
                    && mtime_match.hash_stamp.is_some_and(|hash_stamp| {
                        !pkg_stamp.is_strictly_older_than(hash_stamp)
                            || !lock_stamp.is_strictly_older_than(hash_stamp)
                    });
                if stamps_changed || same_tick_collision {
                    upgrade_v2_proof_stamps = Some((
                        pkg_stamp,
                        lock_stamp,
                        same_tick_collision,
                        mtime_match.hash_stamp,
                    ));
                }
            }
            Some(proof.has_node_engines)
        } else {
            None
        }
    } else {
        None
    };

    let Ok(resolution_mode) = crate::resolution_mode_config::resolve_resolution_mode_with_hint(
        project_dir,
        Some(&package),
        crate::resolution_mode_config::WorkspaceRootHint::Known(None),
        mode.resolution_mode,
        Some(&global),
    ) else {
        return Ok(false);
    };
    let full_lockfile = if fast_has_node_engines.is_some() {
        None
    } else {
        if lpm_workspace::merge_standalone_pnpm_workspace_package_extensions(
            project_dir,
            &mut package,
        )
        .is_err()
        {
            return Ok(false);
        }
        let Ok(project_lockfile) = lpm_lockfile::Lockfile::read_for_project(project_dir) else {
            return Ok(false);
        };
        if project_lockfile.workspace_root.is_some()
            || project_lockfile.lockfile.metadata.lockfile_version
                < lpm_lockfile::LOCKFILE_VERSION_WITH_DEPENDENCY_ENGINES
            || requires_install_access(&project_lockfile.lockfile)
            || project_lockfile.lockfile.libc_upgrade_pending()
            || (!frozen
                && super::lockfile::lockfile_needs_scoped_peer_refresh(&project_lockfile.lockfile))
        {
            return Ok(false);
        }
        if !crate::install_state::check_install_state_with_lockfile(
            project_dir,
            package_json,
            &project_lockfile,
            linker,
            integrity,
            store_version,
            hash_context,
        )
        .up_to_date
        {
            return Ok(false);
        }
        if !lockfile_roots_and_routes_match(
            project_dir,
            &package,
            &project_lockfile.lockfile,
            &routes,
            resolution_mode,
        ) {
            return Ok(false);
        }
        if frozen
            && super::validation::frozen_install_accepts_lockfile(
                project_dir,
                &lock_path,
                &package,
                None,
                &project_lockfile.lockfile,
                auto_install_peers,
                resolution_mode,
            )
            .is_err()
        {
            // The full install reports why a frozen install refuses it.
            return Ok(false);
        }
        Some(project_lockfile)
    };

    super::host::install_host()
        .ensure_no_pending_release_transaction_for_install(project_dir, false)?;
    super::validation::validate_project_layout(project_dir)?;
    super::setup::check_project_policy(
        &global,
        project_dir,
        project_dir,
        None,
        &project_dir.join("package.json"),
        &package,
        json_output,
    )?;
    let cli_min_age = match mode.min_release_age.as_deref() {
        Some(raw) => match crate::release_age_config::parse_duration(raw) {
            Ok(secs) => Some(secs),
            // Let clap and the full CLI dispatch render invalid duration errors.
            Err(_) => return Ok(false),
        },
        None => None,
    };
    let cli_excludes = if mode.min_release_age_exclude.is_empty() {
        Vec::new()
    } else {
        match crate::release_age_config::validate_release_age_excludes(
            "--min-release-age-exclude",
            &mode.min_release_age_exclude,
        ) {
            Ok(excludes) => excludes,
            Err(_) => return Ok(false),
        }
    };
    let resolved_age =
        crate::release_age_config::ReleaseAgeResolver::resolve_config_for_locked_versions(
            &global,
            Some(&package),
            project_dir,
            cli_min_age,
            &cli_excludes,
            json_output,
        )?;
    let before_cutoff_nanos = match mode.before.as_deref() {
        Some(raw) => match crate::before_config::resolve_before_cutoff_nanos(Some(raw)) {
            Ok(cutoff) => cutoff,
            Err(_) => return Ok(false),
        },
        None => crate::before_config::read_before_env()?,
    };
    let current_release_age_key = crate::install_state::release_age_freshness_key(
        resolved_age.minimum_release_age_secs,
        resolved_age.checks_locked_versions,
        &resolved_age.minimum_release_age_exclude,
        &resolved_age.allow_unverifiable_registries,
        false,
        resolution_mode,
        before_cutoff_nanos,
    );
    let recorded_release_age_key =
        crate::install_state::parse_release_age_policy_line(&cached_state);
    if (current_release_age_key.is_some()
        || recorded_release_age_key.is_some_and(|key| key.contains("mode:")))
        && recorded_release_age_key != current_release_age_key.as_deref()
    {
        return Ok(false);
    }
    let extensions = super::policy_extensions::load_policy_extension_configs(&global)?;
    let skills_ready = mode.no_skills
        || skills_ready(
            project_dir,
            package_json,
            &global,
            &[project_dir.to_path_buf()],
        );
    if !extensions.is_empty() || !skills_ready {
        return Ok(false);
    }
    let engine_policy =
        crate::engine_check::prepare_dependency_policy_for_standalone_root_with_routes(
            project_dir,
            &package,
            &global,
            &routes,
            mode.no_engine_strict,
            json_output,
            crate::engine_check::NodeVersionReuse::recorded(cached_engine.observed_node()),
        )?;
    if cached_engine_base_key != "none"
        && !cached_engine_base_key.starts_with(engine_policy.freshness_prefix())
    {
        return Ok(false);
    }
    // The saved key only admits a candidate. Node launchers still run before
    // success; a changed version re-enters optional filtering.
    let current_engine_key = match fast_has_node_engines {
        Some(has_node_engines) => engine_policy.freshness_key_from_flags(true, has_node_engines),
        None => engine_policy.freshness_key(
            &full_lockfile
                .as_ref()
                .expect("slow path verified project_lockfile")
                .content,
        ),
    };
    let current_engine_key = if cached_engine_abi.is_some()
        || package.workspaces.is_some()
        || project_dir.join("pnpm-workspace.yaml").exists()
    {
        super::state::fold_member_runtime_abi_into_engine_key(project_dir, current_engine_key)
    } else {
        current_engine_key
    };
    if current_engine_key != cached_engine.key {
        return Ok(false);
    }
    let mut node_fp_refreshed = false;
    if !matches!(cached_engine_base_key, "none" | "0:disabled") {
        let runtime_fingerprint = engine_policy.resolved_node_runtime_fingerprint();
        if runtime_fingerprint != cached_engine.runtime_fingerprint
            && let Ok(Some(_install_lock)) = lpm_common::try_acquire_exclusive_lock(
                lpm_common::project_install_lock(project_dir),
            )
        {
            match crate::install_state::refresh_install_hash_node_runtime_fingerprint(
                project_dir,
                cached_engine.key,
                runtime_fingerprint,
            ) {
                Ok(true) => {
                    node_fp_refreshed = true;
                    lpm_cli_approval::project_state_ignore::keep_state_ignored_at_exit_from(
                        project_dir,
                    );
                    lpm_cli_approval::project_state_ignore::keep_state_ignored_at_exit();
                }
                Ok(false) => {}
                Err(error) => {
                    tracing::debug!(
                        "failed to refresh the cached Node runtime fingerprint: {error}"
                    );
                }
            }
        }
    }
    let cached_header_lines = {
        let mut lines = cached_state.lines();
        lines
            .next()
            .and_then(|hash_line| Some((hash_line, lines.next()?)))
    };
    if let (Some(proof), Some((pkg_stamp, lock_stamp, force_refresh, hash_stamp))) =
        (parsed_proof.as_ref(), upgrade_v2_proof_stamps)
    {
        let upgraded = crate::install_state::SyncNoopLockfileProofInput {
            pkg_digest: proof.pkg_digest.clone(),
            lock_digest: proof.lock_digest.clone(),
            lockfile_eligible: proof.lockfile_eligible,
            has_node_engines: proof.has_node_engines,
            auto_install_peers: proof.auto_install_peers,
            frozen_ok: proof.frozen_ok,
            routes_fingerprint: proof.routes_fingerprint.clone(),
            pkg_stamp: Some(pkg_stamp),
            lock_stamp: Some(lock_stamp),
        };
        let expected_header = cached_header_lines.map(|(hash_line, mtime_line)| {
            (
                hash_line,
                mtime_line,
                if node_fp_refreshed { None } else { hash_stamp },
            )
        });
        if let Ok(true) = crate::install_state::backfill_install_hash_sync_noop_proof_with_refresh(
            project_dir,
            &upgraded,
            force_refresh,
            expected_header,
        ) {
            lpm_cli_approval::project_state_ignore::keep_state_ignored_at_exit_from(project_dir);
            lpm_cli_approval::project_state_ignore::keep_state_ignored_at_exit();
        }
    } else if fast_has_node_engines.is_none()
        && let Some(project_lockfile) = full_lockfile.as_ref()
        && project_lockfile.path == lock_path
        && !ancestors.has_ancestor_lockfile
        && !crate::install_state::has_pnpm_workspace_yaml(project_dir)
        && !crate::install_state::package_json_needs_slow_freshness(package_json)
        && let Ok((pkg_check, pkg_stamp)) =
            crate::install_state::read_text_regular_file_capped_with_stamp(
                &project_dir.join("package.json"),
                lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
            )
        && lpm_common::strip_utf8_bom_str(&pkg_check) == package_json
        && let Ok((lock_raw, lock_stamp)) =
            crate::install_state::read_regular_file_capped_with_stamp(
                &lock_path,
                lpm_common::STATE_FILE_SIZE_CAP_BYTES.max(64 * 1024 * 1024),
            )
        && lock_raw == project_lockfile.content.as_bytes()
    {
        let proof = compute_sync_noop_proof(
            project_dir,
            &lock_path,
            &package,
            package_json,
            &project_lockfile.lockfile,
            &lock_raw,
            &routes,
            auto_install_peers,
            resolution_mode,
            pkg_stamp,
            lock_stamp,
        );
        let expected_header =
            cached_header_lines.map(|(hash_line, mtime_line)| (hash_line, mtime_line, None));
        if let Ok(true) = crate::install_state::backfill_install_hash_sync_noop_proof_with_refresh(
            project_dir,
            &proof,
            false,
            expected_header,
        ) {
            lpm_cli_approval::project_state_ignore::keep_state_ignored_at_exit_from(project_dir);
            lpm_cli_approval::project_state_ignore::keep_state_ignored_at_exit();
        }
    }
    let allow_lockfile_sync = !frozen && !super::install_running_in_ci();
    if allow_lockfile_sync
        && let Err(err) =
            super::lockfile::sync_locked_runtimes_in_existing_lockfile(project_dir, true)
        && super::lockfile::is_runtime_checksum_conflict_error(&err)
    {
        return Err(err);
    }
    crate::install_state::cleanup_stale_self_link_on_up_to_date(project_dir, &package);
    suppression_warnings.flush(json_output);
    Ok(true)
}

struct AncestorScan {
    has_workspace_root: bool,
    has_ancestor_lockfile: bool,
}

/// Single upward walk checking both ancestor `lpm.lock` files and ancestor
/// workspace roots (`pnpm-workspace.yaml` or `package.json` with `workspaces`).
fn scan_ancestors(project_dir: &Path) -> Result<AncestorScan, LpmError> {
    let mut has_ancestor_lockfile = false;
    let mut may_have_workspace_root = false;
    let mut parent = project_dir.parent();
    while let Some(dir) = parent {
        if !has_ancestor_lockfile && dir.join(lpm_lockfile::LOCKFILE_NAME).is_file() {
            has_ancestor_lockfile = true;
        }
        if !may_have_workspace_root {
            if dir.join("pnpm-workspace.yaml").symlink_metadata().is_ok() {
                may_have_workspace_root = true;
            } else {
                let ancestor_pkg = dir.join("package.json");
                match lpm_common::read_text_file_capped(
                    &ancestor_pkg,
                    lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
                ) {
                    Ok(content) => {
                        // Parse with `PackageJson` so type-invalid ancestor manifests
                        // (e.g. `{"name": 7}`) delegate to `find_workspace_root` and
                        // surface the exact same error as the full install path.
                        let parsed = serde_json::from_str::<lpm_workspace::PackageJson>(
                            lpm_common::strip_utf8_bom_str(&content),
                        );
                        if !matches!(parsed, Ok(pkg) if pkg.workspaces.is_none()) {
                            may_have_workspace_root = true;
                        }
                    }
                    Err(lpm_common::BoundedReadError::NotFound { .. }) => {}
                    Err(_) => {
                        may_have_workspace_root = true;
                    }
                }
            }
        }
        if has_ancestor_lockfile && may_have_workspace_root {
            break;
        }
        parent = dir.parent();
    }
    let has_workspace_root = if may_have_workspace_root {
        lpm_workspace::find_workspace_root(project_dir)
            .map_err(|error| LpmError::Workspace(error.to_string()))?
            .is_some()
    } else {
        false
    };
    Ok(AncestorScan {
        has_workspace_root,
        has_ancestor_lockfile,
    })
}

fn raw_lockfile_mentions_lpm_scope(bytes: &[u8]) -> bool {
    const NEEDLE: &[u8] = b"@lpm.dev/";
    bytes.windows(NEEDLE.len()).any(|window| window == NEEDLE)
}

fn lockfile_has_incompatible_required_platform_package(lockfile: &lpm_lockfile::Lockfile) -> bool {
    lockfile
        .packages
        .iter()
        .chain(lockfile.workspace_packages.values())
        .any(|pkg| {
            !pkg.optional
                && !lpm_resolver::is_platform_compatible_values(
                    pkg.os.iter().map(String::as_str),
                    pkg.cpu.iter().map(String::as_str),
                    pkg.libc.iter().map(String::as_str),
                )
        })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn compute_sync_noop_proof(
    project_dir: &Path,
    lock_path: &Path,
    package: &lpm_workspace::PackageJson,
    package_json_stripped: &str,
    lockfile: &lpm_lockfile::Lockfile,
    lock_raw_bytes: &[u8],
    routes: &lpm_registry::RouteTable,
    auto_install_peers: bool,
    resolution_mode: lpm_resolver::ResolutionMode,
    pkg_stamp: Option<crate::install_state::SyncNoopFileStamp>,
    lock_stamp: Option<crate::install_state::SyncNoopFileStamp>,
) -> crate::install_state::SyncNoopLockfileProofInput {
    // An older lockfile whose Linux native rows lack verified `libc`, rows
    // this process asked about without an answer included, must go through a
    // full install, which retries them.
    let version_ok = lockfile.metadata.lockfile_version
        >= lpm_lockfile::LOCKFILE_VERSION_WITH_DEPENDENCY_ENGINES
        && lockfile.libc_verification_complete();
    let standalone_ok =
        lockfile.workspace_packages.is_empty() && lockfile.importers.keys().all(|k| k == ".");
    let lockfile_eligible = version_ok
        && standalone_ok
        && !requires_install_access(lockfile)
        && !raw_lockfile_mentions_lpm_scope(lock_raw_bytes)
        && !lockfile_has_incompatible_required_platform_package(lockfile)
        && !super::lockfile::lockfile_needs_scoped_peer_refresh(lockfile)
        && lockfile_roots_and_routes_match(project_dir, package, lockfile, routes, resolution_mode);
    let frozen_ok = lockfile_eligible
        && package
            .lpm
            .as_ref()
            .is_none_or(|lpm| lpm.patched_dependencies.is_empty())
        && super::validation::frozen_install_accepts_lockfile(
            project_dir,
            lock_path,
            package,
            None,
            lockfile,
            auto_install_peers,
            resolution_mode,
        )
        .is_ok();
    let has_node_engines = lockfile
        .packages
        .iter()
        .any(|pkg| pkg.node_engine.is_some());
    crate::install_state::SyncNoopLockfileProofInput {
        pkg_digest: crate::install_state::sync_noop_content_digest_hex(
            package_json_stripped.as_bytes(),
        ),
        lock_digest: crate::install_state::sync_noop_content_digest_hex(lock_raw_bytes),
        lockfile_eligible,
        has_node_engines,
        auto_install_peers,
        frozen_ok,
        routes_fingerprint: routes.routing_fingerprint(),
        pkg_stamp,
        lock_stamp,
    }
}

fn lockfile_roots_and_routes_match(
    project_dir: &Path,
    package: &lpm_workspace::PackageJson,
    lockfile: &lpm_lockfile::Lockfile,
    routes: &lpm_registry::RouteTable,
    resolution_mode: lpm_resolver::ResolutionMode,
) -> bool {
    let mut manifest_deps = super::manifest::manifest_install_deps(package);
    if super::manifest::normalize_jsr_manifest_deps(&mut manifest_deps).is_err() {
        return false;
    }
    let mut manifest_deps = std::borrow::Cow::Owned(manifest_deps);
    let Some(catalog_resolutions) = super::lockfile::current_catalog_resolutions(
        package,
        None,
        None,
        Some(project_dir),
        &mut manifest_deps,
    ) else {
        return false;
    };
    let locked_ext = lockfile
        .importers
        .get(".")
        .and_then(|importer| importer.package_extensions_fingerprint.as_deref());
    if locked_ext != catalog_resolutions.package_extensions_fingerprint() {
        return false;
    }
    let locked_pnpm_overrides = lockfile
        .importers
        .get(".")
        .map(|importer| &importer.pnpm_overrides);
    if locked_pnpm_overrides.map_or(!catalog_resolutions.pnpm_overrides().is_empty(), |locked| {
        locked != catalog_resolutions.pnpm_overrides()
    }) {
        return false;
    }
    let locked_mode = lockfile
        .importers
        .get(".")
        .and_then(|importer| importer.resolution_mode.as_deref());
    if locked_mode != crate::resolution_mode_config::lockfile_resolution_mode(resolution_mode) {
        return false;
    }
    let optional_root_names: std::collections::HashSet<String> =
        package.optional_dependencies.keys().cloned().collect();
    let locked_packages: Vec<&lpm_lockfile::LockedPackage> = lockfile.packages.iter().collect();
    if !super::lockfile::locked_catalogs_and_roots_match_manifest(
        lockfile,
        &super::lockfile::LockedRows::indexed(&locked_packages),
        super::lockfile::LockedManifest {
            deps: &manifest_deps,
            catalog_resolutions: catalog_resolutions.as_resolutions(),
            optional_root_names: &optional_root_names,
        },
        project_dir,
        false,
    ) {
        return false;
    }
    for locked_package in &lockfile.packages {
        if !matches!(
            locked_package.source_kind(),
            Some(Ok(lpm_lockfile::Source::Registry { .. })) | None
        ) {
            return false;
        }
        let route = routes.route_for_package(&locked_package.name);
        let expected = match &route {
            lpm_registry::UpstreamRoute::Custom { target, .. } => target.base_url.as_ref(),
            _ => lpm_common::NPM_REGISTRY_URL,
        };
        if !super::lockfile::locked_registry_source_matches_url(locked_package, expected) {
            return false;
        }
    }
    true
}

fn requires_install_access(lockfile: &lpm_lockfile::Lockfile) -> bool {
    lockfile
        .packages
        .iter()
        .any(|package| package.name.starts_with("@lpm.dev/"))
}

const WORKSPACE_SYNC_NOOP_FILENAME: &str = "workspace-sync-noop.json";
use lpm_runner::lpm_json::WORKSPACE_SYNC_NOOP_SCHEMA;

#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub(super) struct FileStamp {
    size: u64,
    mtime_sec: i64,
    mtime_nsec: u32,
    ctime_sec: i64,
    ctime_nsec: u32,
}

impl FileStamp {
    fn from_watch_timestamp(ts: lpm_workspace::WorkspaceWatchTimestamp) -> Self {
        Self {
            size: ts.size,
            mtime_sec: ts.mtime_sec,
            mtime_nsec: ts.mtime_nsec,
            ctime_sec: ts.ctime_sec,
            ctime_nsec: ts.ctime_nsec,
        }
    }

    fn from_metadata(meta: &std::fs::Metadata) -> Option<Self> {
        if !meta.is_file() {
            return None;
        }
        let (mtime_sec, mtime_nsec, ctime_sec, ctime_nsec) = metadata_timestamps(meta)?;
        Some(Self {
            size: meta.len(),
            mtime_sec,
            mtime_nsec,
            ctime_sec,
            ctime_nsec,
        })
    }

    fn from_path(path: &Path) -> Option<Self> {
        let meta = std::fs::symlink_metadata(path).ok()?;
        Self::from_metadata(&meta)
    }

    fn from_optional_path(path: &Path) -> Option<Option<Self>> {
        match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.is_file() => Self::from_metadata(&meta).map(Some),
            Ok(_) => None,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(None),
            Err(_) => None,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
struct DirStamp {
    rel_path: String,
    mtime_sec: i64,
    mtime_nsec: u32,
    ctime_sec: i64,
    ctime_nsec: u32,
}

impl DirStamp {
    fn from_watched_dir(dir: lpm_workspace::WorkspaceWatchedDir) -> Self {
        Self {
            rel_path: dir.rel_path.to_string_lossy().into_owned(),
            mtime_sec: dir.stamp.mtime_sec,
            mtime_nsec: dir.stamp.mtime_nsec,
            ctime_sec: dir.stamp.ctime_sec,
            ctime_nsec: dir.stamp.ctime_nsec,
        }
    }

    fn from_path(root: &Path, rel: &Path) -> Option<Self> {
        let full = if rel.as_os_str().is_empty() {
            root.to_path_buf()
        } else {
            root.join(rel)
        };
        let meta = std::fs::symlink_metadata(&full).ok()?;
        if !meta.is_dir() {
            return None;
        }
        let (mtime_sec, mtime_nsec, ctime_sec, ctime_nsec) = metadata_timestamps(&meta)?;
        Some(Self {
            rel_path: rel.to_string_lossy().into_owned(),
            mtime_sec,
            mtime_nsec,
            ctime_sec,
            ctime_nsec,
        })
    }
}

fn metadata_timestamps(meta: &std::fs::Metadata) -> Option<(i64, u32, i64, u32)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some((
            meta.mtime(),
            u32::try_from(meta.mtime_nsec()).ok()?,
            meta.ctime(),
            u32::try_from(meta.ctime_nsec()).ok()?,
        ))
    }
    #[cfg(not(unix))]
    {
        let modified = meta.modified().ok()?;
        let dur = modified.duration_since(std::time::UNIX_EPOCH).ok()?;
        Some((i64::try_from(dur.as_secs()).ok()?, dur.subsec_nanos(), 0, 0))
    }
}

#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
struct NodeModulesDirStamp {
    mtime_sec: i64,
    mtime_nsec: u32,
    #[serde(default)]
    nlink: u64,
}

impl NodeModulesDirStamp {
    fn from_dir(path: &Path) -> Option<Self> {
        let meta = std::fs::symlink_metadata(path).ok()?;
        if !meta.is_dir() || lpm_common::is_symlink_or_junction(&meta) {
            return None;
        }
        let (mtime_sec, mtime_nsec, _, _) = metadata_timestamps(&meta)?;
        #[cfg(unix)]
        let nlink = {
            use std::os::unix::fs::MetadataExt as _;
            meta.nlink()
        };
        #[cfg(not(unix))]
        let nlink = 0u64;
        Some(Self {
            mtime_sec,
            mtime_nsec,
            nlink,
        })
    }

    fn is_strictly_older_than(self, file_stamp: FileStamp) -> bool {
        (self.mtime_sec, self.mtime_nsec) < (file_stamp.mtime_sec, file_stamp.mtime_nsec)
    }

    fn is_at_or_before_wall_clock(self, now_sec: i64, now_nsec: u32) -> bool {
        (self.mtime_sec, self.mtime_nsec) <= (now_sec, now_nsec)
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
struct ManifestFileStamp {
    size: u64,
    mtime_ns: u64,
    digest: String,
}

impl ManifestFileStamp {
    fn from_ownership_stamp(stamp: crate::install_state::OwnershipManifestStamp) -> Self {
        Self {
            size: stamp.size,
            mtime_ns: stamp.mtime_ns,
            digest: stamp.digest,
        }
    }

    fn to_ownership_stamp(&self) -> crate::install_state::OwnershipManifestStamp {
        crate::install_state::OwnershipManifestStamp {
            size: self.size,
            mtime_ns: self.mtime_ns,
            digest: self.digest.clone(),
        }
    }
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
struct RecordedTargetScriptPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    policy: Option<crate::script_policy_config::ScriptPolicy>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    deny_all: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    auto_build: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    trusted_scopes: Vec<String>,
}

impl RecordedTargetScriptPolicy {
    fn from_config(cfg: &crate::script_policy_config::ScriptPolicyConfig) -> Option<Self> {
        if cfg.policy.is_none() && !cfg.deny_all && !cfg.auto_build && cfg.trusted_scopes.is_empty()
        {
            return None;
        }
        Some(Self {
            policy: cfg.policy,
            deny_all: cfg.deny_all,
            auto_build: cfg.auto_build,
            trusted_scopes: cfg.trusted_scopes.clone(),
        })
    }

    fn to_config(&self) -> crate::script_policy_config::ScriptPolicyConfig {
        crate::script_policy_config::ScriptPolicyConfig {
            policy: self.policy,
            deny_all: self.deny_all,
            auto_build: self.auto_build,
            trusted_scopes: self.trusted_scopes.clone(),
            triage_advisor: None,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
struct WatchedSubdirStamp {
    rel_path: String,
    stamp: NodeModulesDirStamp,
}

#[derive(Debug, Clone, Copy)]
struct WatchedSubdirsCheck {
    changed: bool,
    same_tick: bool,
    all_at_or_before_now: bool,
}

fn capture_target_watched_subdirs(
    target_dir: &Path,
    target_nm: &Path,
    pkg_content: Option<&str>,
) -> Vec<WatchedSubdirStamp> {
    let rels = crate::install_state::collect_watched_nm_subdirs(target_dir, target_nm, pkg_content);
    let mut out = Vec::with_capacity(rels.len());
    for rel in rels {
        let mut path = target_nm.to_path_buf();
        for seg in rel.split('/') {
            path.push(seg);
        }
        if let Some(stamp) = NodeModulesDirStamp::from_dir(&path) {
            out.push(WatchedSubdirStamp {
                rel_path: rel,
                stamp,
            });
        }
    }
    out
}

fn capture_target_manifest_stamp(
    target_dir: &Path,
    linker_mode: lpm_linker::LinkerMode,
) -> Option<ManifestFileStamp> {
    crate::install_state::capture_ownership_manifest_stamp(target_dir, linker_mode)
        .map(ManifestFileStamp::from_ownership_stamp)
}

fn check_watched_subdirs(
    target_nm: &Path,
    recorded: &[WatchedSubdirStamp],
    state_stamp: Option<FileStamp>,
    now_wall: Option<(i64, u32)>,
) -> WatchedSubdirsCheck {
    let mut changed = false;
    let mut same_tick = false;
    let mut all_at_or_before_now = now_wall.is_some();
    for entry in recorded {
        if !crate::install_state::is_safe_watched_nm_subdir(&entry.rel_path) {
            return WatchedSubdirsCheck {
                changed: true,
                same_tick: false,
                all_at_or_before_now: false,
            };
        }
        let mut path = target_nm.to_path_buf();
        for seg in entry.rel_path.split('/') {
            path.push(seg);
        }
        let Some(cur) = NodeModulesDirStamp::from_dir(&path) else {
            changed = true;
            continue;
        };
        if cur != entry.stamp {
            changed = true;
        }
        if state_stamp.is_none_or(|ss| !cur.is_strictly_older_than(ss)) {
            same_tick = true;
        }
        if let Some((now_sec, now_nsec)) = now_wall
            && !cur.is_at_or_before_wall_clock(now_sec, now_nsec)
        {
            all_at_or_before_now = false;
        }
    }
    WatchedSubdirsCheck {
        changed,
        same_tick,
        all_at_or_before_now,
    }
}

/// The folder whose change means that packages of a target may be gone.
fn watched_store_stamp(
    node_modules: &Path,
    virtual_store: lpm_linker::VirtualStoreMode,
) -> Option<NodeModulesDirStamp> {
    match virtual_store {
        lpm_linker::VirtualStoreMode::Local => {
            NodeModulesDirStamp::from_dir(&node_modules.join(".lpm"))
        }
        lpm_linker::VirtualStoreMode::Global => {
            crate::install_state::global_links_root(lpm_store::StoreVersion::from_env())
                .and_then(|links| NodeModulesDirStamp::from_dir(&links))
        }
    }
}

/// Whether global-store targets share a hidden fallback at the workspace root.
fn has_shared_global_fallback(workspace_root: &Path) -> bool {
    lpm_linker::v2::workspace_global_fallback_store(workspace_root)
        .join(lpm_linker::v2::PROJECT_HIDDEN_NODE_MODULES)
        .is_dir()
}

fn verify_workspace_shared_store_intact(
    workspace_root: &Path,
    targets: &[WorkspaceSyncNoopTarget],
) -> bool {
    let shared_store_canon = if targets
        .iter()
        .any(|target| target.virtual_store == lpm_linker::VirtualStoreMode::Global)
    {
        crate::install_state::global_links_root(lpm_store::StoreVersion::from_env())
    } else {
        Some(lpm_linker::v2::project_virtual_store_root(workspace_root))
    }
    .and_then(|store| store.canonicalize().ok());
    let mut verified_shared_keys = std::collections::HashSet::new();
    for target in targets {
        if !target.has_node_modules {
            continue;
        }
        let target_dir = if target.rel_path == "." {
            workspace_root.to_path_buf()
        } else {
            workspace_root.join(&target.rel_path)
        };
        let target_nm = target_dir.join("node_modules");
        let cache_arg = shared_store_canon
            .as_deref()
            .map(|canon| (canon, &mut verified_shared_keys));
        if !crate::install_state::node_modules_entries_intact_with_shared_store_cache(
            &target_dir,
            &target_nm,
            None,
            cache_arg,
        ) {
            return false;
        }
    }
    true
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct WorkspaceSyncNoopTarget {
    pub name: String,
    pub rel_path: String,
    pub kind: String,
    pkg_stamp: FileStamp,
    has_node_modules: bool,
    pub no_dependencies: bool,
    /// The target's last linking left a member bin out, so a member may
    /// have built one since.
    #[serde(default)]
    unbuilt_member_bins: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resolution_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lpm_toml_stamp: Option<FileStamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pnpm_yaml_stamp: Option<FileStamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lpm_json_stamp: Option<FileStamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    nvmrc_stamp: Option<FileStamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    node_version_stamp: Option<FileStamp>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    manifest_name_absent: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    local_virtual_store_id: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    linker: String,
    #[serde(default)]
    strict_hoist: bool,
    #[serde(default)]
    virtual_store: lpm_linker::VirtualStoreMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    declared_linker: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    declared_strict_hoist: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    declared_virtual_store: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    react_native_auto_hoisted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    nm_dir_stamp: Option<NodeModulesDirStamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    local_store_dir_stamp: Option<NodeModulesDirStamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    manifest_stamp: Option<ManifestFileStamp>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    watched_subdirs: Vec<WatchedSubdirStamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    script_policy: Option<RecordedTargetScriptPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    package_import_method: Option<String>,
}

impl WorkspaceSyncNoopTarget {
    /// Whether the target is checked on its own when its store changes. The
    /// root's store and the global one are checked once for all targets.
    fn has_own_store(&self) -> bool {
        self.rel_path != "." && self.virtual_store == lpm_linker::VirtualStoreMode::Local
    }
}

/// Layout-aware O(1) store/layout identity reader for a project or workspace
/// member directory. Supports flat `--linker=hoisted` (`node_modules/.lpm-hoisted-id`
/// bound with `.lpm/hoisted-v2.json`), virtual-store (`node_modules/.lpm/.store-id`),
/// and mixed per-member workspaces uniformly.
fn read_project_layout_store_id(dir: &Path) -> Option<String> {
    if lpm_linker::v2::hoisted_v2_manifest_path(dir).is_file()
        || lpm_linker::v2::hoisted_v2_id_path(dir).is_file()
        || lpm_linker::v2::hoisted_v2_nm_id_path(dir).is_file()
    {
        return lpm_linker::v2::read_hoisted_v2_generation_id(dir).map(|id| format!("flat:{id}"));
    }
    if lpm_common::modules_yaml::read_lpm_modules_yaml(&dir.join("node_modules")).is_some()
        && let Some(manifest) = lpm_linker::v2::ProjectOwnershipManifest::read_from(dir)
        && manifest.is_global_virtual_store()
    {
        return manifest
            .resolve_virtual_store_root(dir)
            .filter(|store| {
                lpm_common::modules_yaml::lpm_modules_yaml_names_store(
                    &dir.join("node_modules"),
                    store,
                )
            })
            .and(manifest.virtual_store_rel);
    }
    lpm_linker::v2::read_virtual_store_id(&lpm_linker::v2::project_virtual_store_root(dir))
        .map(|id| format!("vs:{id}"))
}

/// Whether a member links into the global store while the workspace root lacks
/// the `.modules.yaml` that tells Vite where that store is.
fn workspace_root_lacks_modules_yaml(workspace_root: &Path, member_store_id: Option<&str>) -> bool {
    member_store_id
        .is_some_and(|id| lpm_linker::v2::parse_global_virtual_store_rel_tag(id).is_some())
        && lpm_common::modules_yaml::read_lpm_modules_yaml(&workspace_root.join("node_modules"))
            .is_none()
}

fn resolve_target_linker_from_declared(
    cli_linker: Option<lpm_linker::LinkerMode>,
    env_linker: Option<lpm_linker::LinkerMode>,
    declared_linker: Option<&str>,
    workspace_root_linker: Option<&str>,
    global: &lpm_cli_config::GlobalConfig,
    react_native_auto_hoisted: bool,
) -> Option<lpm_linker::LinkerMode> {
    if let Some(mode) = cli_linker {
        return Some(mode);
    }
    if let Some(mode) = env_linker {
        return Some(mode);
    }
    if let Some(raw) = declared_linker {
        return lpm_linker::LinkerMode::parse_str(raw).ok();
    }
    if let Some(raw) = workspace_root_linker {
        return lpm_linker::LinkerMode::parse_str(raw).ok();
    }
    if let Some(value) = global.get_value("linker") {
        let raw = value.as_str()?;
        return lpm_linker::LinkerMode::parse_str(raw).ok();
    }
    if react_native_auto_hoisted {
        return Some(lpm_linker::LinkerMode::Hoisted);
    }
    Some(lpm_linker::LinkerMode::Linked)
}

fn workspace_targets_linker_matches(
    workspace_root: &Path,
    root_package: &lpm_workspace::PackageJson,
    global: &lpm_cli_config::GlobalConfig,
    cli_linker: Option<lpm_linker::LinkerMode>,
    state: &WorkspaceSyncNoopState,
) -> bool {
    let Ok(env_linker) = crate::linker_config::read_linker_env() else {
        return false;
    };
    let Ok(env_virtual_store) = crate::linker_config::read_virtual_store_env() else {
        return false;
    };
    let cli_strict = crate::linker_config::current_strict_hoist_override();
    let cli_virtual_store = crate::linker_config::current_virtual_store_override();
    let effective_linker_override = cli_linker.or(env_linker);
    let has_mixed_targets = state.targets.iter().any(|t| {
        t.linker != state.linker
            || t.strict_hoist != state.strict_hoist
            || t.virtual_store != state.virtual_store
    });
    if !state.linker_override_active
        && effective_linker_override.is_none()
        && cli_strict.is_none()
        && cli_virtual_store.is_none()
        && env_virtual_store.is_none()
        && !has_mixed_targets
    {
        return true;
    }
    let root_declared_linker = root_package.lpm.as_ref().and_then(|l| l.linker.as_deref());
    let root_declared_strict = root_package.lpm.as_ref().and_then(|l| l.strict_hoist);
    let root_declared_virtual_store = root_package
        .lpm
        .as_ref()
        .and_then(|l| l.virtual_store.as_deref());
    for target in &state.targets {
        let is_root = target.rel_path == ".";
        let Some(target_linker) = resolve_target_linker_from_declared(
            cli_linker,
            env_linker,
            target.declared_linker.as_deref(),
            (!is_root).then_some(root_declared_linker).flatten(),
            global,
            target.react_native_auto_hoisted,
        ) else {
            return false;
        };
        if crate::linker_config::validate_linker_strict_hoist_combination_from_declared(
            target_linker,
            cli_strict,
            target.declared_linker.as_deref(),
            target.declared_strict_hoist,
        )
        .is_err()
        {
            return false;
        }
        if crate::linker_config::validate_linker_virtual_store_combination_from_declared(
            target_linker,
            cli_virtual_store,
            target.declared_linker.as_deref(),
            target.declared_virtual_store.as_deref(),
        )
        .is_err()
        {
            return false;
        }
        if target_linker.as_str() != target.linker {
            return false;
        }
        let target_dir = if is_root {
            workspace_root.to_path_buf()
        } else {
            workspace_root.join(&target.rel_path)
        };
        let target_strict = crate::linker_config::resolve_effective_strict_hoist_from_declared(
            target_linker,
            cli_strict,
            target.declared_strict_hoist,
            (!is_root).then_some(root_declared_strict).flatten(),
            global,
            &target_dir,
        );
        if target_strict != target.strict_hoist {
            return false;
        }
        let Ok(target_virtual_store) =
            crate::linker_config::resolve_effective_virtual_store_from_declared(
                target_linker,
                cli_virtual_store,
                target.declared_virtual_store.as_deref(),
                (!is_root).then_some(root_declared_virtual_store).flatten(),
                global,
            )
        else {
            return false;
        };
        if target_virtual_store != target.virtual_store {
            return false;
        }
    }
    true
}

fn workspace_targets_strict_hoist_matches_recorded_linkers(
    workspace_root: &Path,
    root_package: &lpm_workspace::PackageJson,
    global: &lpm_cli_config::GlobalConfig,
    state: &WorkspaceSyncNoopState,
) -> bool {
    let cli_strict = crate::linker_config::current_strict_hoist_override();
    let cli_virtual_store = crate::linker_config::current_virtual_store_override();
    let root_declared_strict = root_package.lpm.as_ref().and_then(|l| l.strict_hoist);
    let root_declared_virtual_store = root_package
        .lpm
        .as_ref()
        .and_then(|l| l.virtual_store.as_deref());
    for target in &state.targets {
        let Ok(target_linker) = lpm_linker::LinkerMode::parse_str(&target.linker) else {
            return false;
        };
        if crate::linker_config::validate_linker_strict_hoist_combination_from_declared(
            target_linker,
            cli_strict,
            target.declared_linker.as_deref(),
            target.declared_strict_hoist,
        )
        .is_err()
        {
            return false;
        }
        if crate::linker_config::validate_linker_virtual_store_combination_from_declared(
            target_linker,
            cli_virtual_store,
            target.declared_linker.as_deref(),
            target.declared_virtual_store.as_deref(),
        )
        .is_err()
        {
            return false;
        }
        let is_root = target.rel_path == ".";
        let target_dir = if is_root {
            workspace_root.to_path_buf()
        } else {
            workspace_root.join(&target.rel_path)
        };
        let target_strict = crate::linker_config::resolve_effective_strict_hoist_from_declared(
            target_linker,
            cli_strict,
            target.declared_strict_hoist,
            (!is_root).then_some(root_declared_strict).flatten(),
            global,
            &target_dir,
        );
        if target_strict != target.strict_hoist {
            return false;
        }
        let Ok(target_virtual_store) =
            crate::linker_config::resolve_effective_virtual_store_from_declared(
                target_linker,
                cli_virtual_store,
                target.declared_virtual_store.as_deref(),
                (!is_root).then_some(root_declared_virtual_store).flatten(),
                global,
            )
        else {
            return false;
        };
        if target_virtual_store != target.virtual_store {
            return false;
        }
    }
    true
}

fn workspace_targets_import_method_matches(
    workspace_root: &Path,
    global: &lpm_cli_config::GlobalConfig,
    effective_posture: Option<&crate::security_approval::EffectiveAuthorizedPosture>,
    root_import_method: lpm_common::PackageImportMethod,
    state: &WorkspaceSyncNoopState,
) -> bool {
    let default_recorded = state
        .package_import_method
        .as_deref()
        .unwrap_or(lpm_common::PackageImportMethod::Auto.as_str());
    for target in &state.targets {
        let recorded = target
            .package_import_method
            .as_deref()
            .unwrap_or(default_recorded);
        if target.rel_path == "." {
            if recorded != root_import_method.as_str() {
                return false;
            }
            continue;
        }
        let target_dir = workspace_root.join(&target.rel_path);
        let may_differ = recorded != root_import_method.as_str()
            || target.lpm_toml_stamp.is_some()
            || target_dir.join("lpm.toml").exists()
            || target_dir.join(".npmrc").exists();
        if !may_differ {
            continue;
        }
        let Ok(current) = crate::linker_config::resolve_effective_package_import_method(
            &target_dir,
            global,
            effective_posture,
        ) else {
            return false;
        };
        if current.as_str() != recorded {
            return false;
        }
    }
    true
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
struct WorkspaceSyncNoopState {
    schema: u32,
    root: std::path::PathBuf,
    lockfile_version: u32,
    bin_shim_format: String,
    graph_key_schema: String,
    install_script_rules: String,
    workspace_link_layout: String,
    /// [`has_shared_global_fallback`] of the workspace.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    has_shared_global_fallback: bool,
    linker: String,
    #[serde(default)]
    strict_hoist: bool,
    #[serde(default)]
    virtual_store: lpm_linker::VirtualStoreMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    virtual_store_id: Option<String>,
    integrity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    package_import_method: Option<String>,
    store_version: String,
    platform: String,
    auto_install_peers: bool,
    dedupe_peer_dependents: bool,
    block_exotic_subdeps: bool,
    frozen_ok: bool,
    routes_fingerprint: String,
    release_age_policy_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    security_verification_key: Option<String>,
    #[serde(default)]
    env_override_recorded: bool,
    #[serde(default)]
    unlock_backed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    global_config_stamp: Option<FileStamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    approved_posture_stamp: Option<FileStamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    managed_policy_stamp: Option<FileStamp>,
    #[serde(default)]
    resolution_mode_override_active: bool,
    #[serde(default)]
    linker_override_active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    linker_override_base: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    global_resolution_mode: Option<String>,
    no_engine_strict: bool,
    has_node_engines: bool,
    dependency_engine_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    member_runtime_abi_fingerprint: Option<String>,
    lockfile_stamp: FileStamp,
    pnpm_workspace_yaml: Option<FileStamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    yarnrc_yml: Option<FileStamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    root_lpm_toml: Option<FileStamp>,
    unshared_packages: WorkspaceRecord,
    glob_parent_dirs: Vec<DirStamp>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    absent_scan_roots: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    skipped_member_symlinks: Vec<lpm_workspace::SkippedMemberSymlink>,
    targets: Vec<WorkspaceSyncNoopTarget>,
}

use crate::install_state::current_platform_key;

pub struct WorkspaceSyncNoopHit {
    pub targets: Vec<WorkspaceSyncNoopTarget>,
    pub skipped_member_symlinks: Vec<lpm_workspace::SkippedMemberSymlink>,
}

#[derive(Clone, Copy)]
pub(super) struct WorkspaceSyncNoopTargetInput<'a> {
    pub(super) name: &'a str,
    pub(super) path: &'a Path,
    pub(super) kind: &'static str,
    pub(super) has_scripts: bool,
    pub(super) has_dev_preinstall: bool,
    pub(super) no_dependencies: bool,
}

fn canonical_root(workspace_root: &Path) -> std::path::PathBuf {
    workspace_root
        .canonicalize()
        .unwrap_or_else(|_| workspace_root.to_path_buf())
}

fn workspace_sync_noop_state_path(workspace_root: &Path) -> std::path::PathBuf {
    workspace_root
        .join(".lpm")
        .join(WORKSPACE_SYNC_NOOP_FILENAME)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedWorkspaceStamps {
    state_stamp: FileStamp,
    lockfile_stamp: Option<FileStamp>,
    target_pkg_stamps: Vec<(String, FileStamp)>,
    glob_parent_dirs: Option<Vec<DirStamp>>,
    absent_scan_roots: Option<Vec<String>>,
}

#[derive(Debug)]
pub enum WorkspaceFastFreshness {
    Fresh,
    Stale,
    /// Manifest or lockfile mtime/size changed while layout and config stayed
    /// intact; caller verifies dependency-only content hashes for the listed
    /// targets to avoid false positives on `scripts`-only edits or `touch lpm.lock`.
    NeedsContentCheck {
        targets: Vec<std::path::PathBuf>,
        verified_stamps: Box<VerifiedWorkspaceStamps>,
        workspace: Option<std::sync::Arc<lpm_workspace::Workspace>>,
    },
    Unavailable,
}

fn skipped_member_symlinks_unchanged(
    workspace_root: &Path,
    skipped: &[lpm_workspace::SkippedMemberSymlink],
) -> bool {
    for entry in skipped {
        if !lpm_runner::lpm_json::is_safe_relative_subpath_str(&entry.path) {
            return false;
        }
        let path = workspace_root.join(&entry.path);
        let Ok(target) = std::fs::read_link(&path) else {
            return false;
        };
        if target.to_string_lossy() != entry.target {
            return false;
        }
    }
    true
}

fn absent_scan_root_is_missing(workspace_root: &Path, rel: &str) -> bool {
    if !lpm_runner::lpm_json::is_safe_relative_subpath_str(rel) {
        return false;
    }
    matches!(
        std::fs::symlink_metadata(workspace_root.join(rel)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound
    )
}

fn discover_and_verify_workspace_watch_dirs(
    workspace_root: &Path,
    targets: &[WorkspaceSyncNoopTarget],
) -> Option<(lpm_workspace::Workspace, Vec<DirStamp>, Vec<String>)> {
    let workspace = lpm_workspace::discover_workspace(workspace_root).ok()??;
    let mut expected: Vec<(String, Option<String>)> = targets
        .iter()
        .filter(|target| target.rel_path != ".")
        .map(|target| {
            let name = (!target.manifest_name_absent && !target.name.is_empty())
                .then(|| target.name.clone());
            (target.rel_path.replace('\\', "/"), name)
        })
        .collect();
    expected.sort_unstable();
    let mut actual: Vec<(String, Option<String>)> = workspace
        .members
        .iter()
        .filter_map(|member| {
            let rel = member
                .path
                .strip_prefix(&workspace.root)
                .or_else(|_| member.path.strip_prefix(workspace_root))
                .ok()?;
            let name = member
                .package
                .name
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            Some((rel.to_string_lossy().replace('\\', "/"), name))
        })
        .collect();
    actual.sort_unstable();
    if expected != actual {
        return None;
    }
    let watch_snapshot = lpm_workspace::workspace_discovery_watch_snapshot(&workspace.root).ok()?;
    let mut workspace_members: Vec<std::path::PathBuf> = workspace
        .members
        .iter()
        .filter_map(|member| {
            member
                .path
                .strip_prefix(&workspace.root)
                .or_else(|_| member.path.strip_prefix(workspace_root))
                .ok()
                .map(Path::to_path_buf)
        })
        .collect();
    workspace_members.sort_unstable();
    if watch_snapshot.member_paths != workspace_members {
        return None;
    }
    let glob_parent_dirs: Vec<DirStamp> = watch_snapshot
        .existing_dirs
        .into_iter()
        .map(DirStamp::from_watched_dir)
        .collect();
    let absent_scan_roots: Vec<String> = watch_snapshot
        .absent_scan_roots
        .into_iter()
        .map(|rel| rel.to_string_lossy().into_owned())
        .collect();
    Some((workspace, glob_parent_dirs, absent_scan_roots))
}

/// Fast stamp-and-config workspace freshness check for `verifyDepsBeforeRun`.
///
/// Reads `.lpm/workspace-sync-noop.json` once, validates recorded config
/// dimensions (`linker`, `integrity`, `auto_install_peers`, `routes_fingerprint`,
/// `install-time-source-analysis`, `store_version`, `platform`), checks member
/// set and watch directories when `glob_parent_dirs` mtime drifted, verifies
/// `node_modules` directory existence (without failing on tool caches like
/// `.vite`/`.cache`), and compares every workspace target's `package.json` stamp.
pub fn check_workspace_fresh_fast(
    workspace_root: &Path,
    root_package: &lpm_workspace::PackageJson,
    global: &lpm_cli_config::GlobalConfig,
) -> WorkspaceFastFreshness {
    check_workspace_fresh_fast_inner(workspace_root, root_package, global, false, None)
}

pub fn check_workspace_fresh_fast_with_lpm_registry(
    workspace_root: &Path,
    root_package: &lpm_workspace::PackageJson,
    global: &lpm_cli_config::GlobalConfig,
    lpm_registry_url: Option<&str>,
) -> WorkspaceFastFreshness {
    check_workspace_fresh_fast_inner(
        workspace_root,
        root_package,
        global,
        false,
        lpm_registry_url,
    )
}

/// Read-only variant of [`check_workspace_fresh_fast`] that never restamps
/// `.lpm/workspace-sync-noop.json` when watched directory mtimes drift.
pub fn check_workspace_fresh_fast_read_only(
    workspace_root: &Path,
    root_package: &lpm_workspace::PackageJson,
    global: &lpm_cli_config::GlobalConfig,
) -> WorkspaceFastFreshness {
    check_workspace_fresh_fast_inner(workspace_root, root_package, global, true, None)
}

/// Read-only variant of [`check_workspace_fresh_fast_with_lpm_registry`] that
/// never restamps `.lpm/workspace-sync-noop.json` when watched directory mtimes
/// drift.
pub fn check_workspace_fresh_fast_read_only_with_lpm_registry(
    workspace_root: &Path,
    root_package: &lpm_workspace::PackageJson,
    global: &lpm_cli_config::GlobalConfig,
    lpm_registry_url: Option<&str>,
) -> WorkspaceFastFreshness {
    check_workspace_fresh_fast_inner(workspace_root, root_package, global, true, lpm_registry_url)
}

fn check_workspace_fresh_fast_inner(
    workspace_root: &Path,
    root_package: &lpm_workspace::PackageJson,
    global: &lpm_cli_config::GlobalConfig,
    read_only: bool,
    lpm_registry_url: Option<&str>,
) -> WorkspaceFastFreshness {
    let verified_at_epoch = lpm_runner::lpm_json::current_workspace_env_contract_cache_epoch();
    let state_path = workspace_sync_noop_state_path(workspace_root);
    let Some(state_stamp) = FileStamp::from_path(&state_path) else {
        return WorkspaceFastFreshness::Unavailable;
    };
    let raw_state =
        match lpm_common::read_file_capped(&state_path, lpm_common::STATE_FILE_SIZE_CAP_BYTES) {
            Ok(bytes) => bytes,
            Err(lpm_common::BoundedReadError::NotFound { .. }) => {
                return WorkspaceFastFreshness::Unavailable;
            }
            Err(_) => return WorkspaceFastFreshness::Stale,
        };
    let Ok(state) = serde_json::from_slice::<WorkspaceSyncNoopState>(&raw_state) else {
        return WorkspaceFastFreshness::Stale;
    };
    if state.root != canonical_root(workspace_root) {
        return WorkspaceFastFreshness::Unavailable;
    }
    let store_version = lpm_store::StoreVersion::from_env();
    let platform = current_platform_key();
    if state.schema != WORKSPACE_SYNC_NOOP_SCHEMA
        || state.lockfile_version != lpm_lockfile::LOCKFILE_VERSION
        || state.bin_shim_format != lpm_linker::BIN_SHIM_FORMAT
        || state.graph_key_schema != lpm_store::v2::GraphKey::SCHEMA_VERSION
        || state.install_script_rules != lpm_security::INSTALL_SCRIPT_RULES
        || state.workspace_link_layout != crate::install_state::WORKSPACE_LINK_LAYOUT
        || state.store_version != store_version.to_string()
        || state.platform != platform
        || state.targets.is_empty()
        || !state
            .unshared_packages
            .is_current(&state.root, root_package)
    {
        return WorkspaceFastFreshness::Stale;
    }

    if matches!(
        crate::source_analysis_config::read_install_time_source_analysis(global),
        Ok(true)
    ) {
        return WorkspaceFastFreshness::Unavailable;
    }
    if crate::install_state::security_verification_env_override_active()
        || state.env_override_recorded
        || state.unlock_backed
    {
        return WorkspaceFastFreshness::Unavailable;
    }
    if (state.security_verification_key.is_none()
        || state.security_verification_key.as_deref()
            == Some(crate::install_state::SECURITY_VERIFICATION_WITHHELD_KEY))
        && crate::install_state::global_config_requires_recorded_security_verification(global)
    {
        return WorkspaceFastFreshness::Stale;
    }
    let Some((cur_global, cur_approved, cur_managed)) = capture_security_policy_file_stamps()
    else {
        return WorkspaceFastFreshness::Stale;
    };
    if state.global_config_stamp != cur_global
        || state.approved_posture_stamp != cur_approved
        || state.managed_policy_stamp != cur_managed
    {
        return WorkspaceFastFreshness::Stale;
    }
    let cli_linker = crate::linker_config::current_linker_override();
    let Ok((linker, _)) = crate::linker_config::resolve_effective_linker_with_source_and_workspace(
        cli_linker,
        root_package,
        global,
        true,
    ) else {
        return WorkspaceFastFreshness::Stale;
    };
    let Ok(integrity) = lpm_cli_config::resolve_object_integrity_policy(global) else {
        return WorkspaceFastFreshness::Stale;
    };
    let Ok(effective_posture) =
        crate::security_approval::load_effective_authorized_posture_readonly()
    else {
        return WorkspaceFastFreshness::Stale;
    };
    let Ok(package_import_method) = crate::linker_config::resolve_effective_package_import_method(
        workspace_root,
        global,
        Some(&effective_posture),
    ) else {
        return WorkspaceFastFreshness::Stale;
    };
    let recorded_import_method = state
        .package_import_method
        .as_deref()
        .unwrap_or(lpm_common::PackageImportMethod::Auto.as_str());
    let auto_install_peers = super::setup::resolve_auto_install_peers(root_package, global);
    let dedupe_peer_dependents = super::setup::resolve_dedupe_peer_dependents(
        workspace_root,
        Some(root_package),
        Some(root_package),
        global,
    );
    let strict_hoist = crate::linker_config::resolve_effective_strict_hoist_for_linker(
        linker,
        crate::linker_config::current_strict_hoist_override(),
        Some(root_package),
        global,
        workspace_root,
    );
    let Ok(virtual_store) = crate::linker_config::resolve_effective_virtual_store_for_linker(
        linker,
        crate::linker_config::current_virtual_store_override(),
        Some(root_package),
        global,
        workspace_root,
    ) else {
        return WorkspaceFastFreshness::Stale;
    };
    let one_run_linker_override_matches = cli_linker.is_none()
        && crate::linker_config::read_linker_env()
            .ok()
            .flatten()
            .is_none()
        && state.linker_override_base.as_deref() == Some(linker.as_str());
    let linker_and_strict_hoist_match = if one_run_linker_override_matches {
        lpm_linker::LinkerMode::parse_str(&state.linker)
            .ok()
            .is_some_and(|recorded_linker| {
                let recorded_root_strict =
                    crate::linker_config::resolve_effective_strict_hoist_for_linker(
                        recorded_linker,
                        crate::linker_config::current_strict_hoist_override(),
                        Some(root_package),
                        global,
                        workspace_root,
                    );
                let Ok(recorded_root_vs) =
                    crate::linker_config::resolve_effective_virtual_store_for_linker(
                        recorded_linker,
                        crate::linker_config::current_virtual_store_override(),
                        Some(root_package),
                        global,
                        workspace_root,
                    )
                else {
                    return false;
                };
                recorded_root_strict == state.strict_hoist
                    && recorded_root_vs == state.virtual_store
                    && workspace_targets_strict_hoist_matches_recorded_linkers(
                        workspace_root,
                        root_package,
                        global,
                        &state,
                    )
            })
    } else {
        linker.as_str() == state.linker
            && strict_hoist == state.strict_hoist
            && virtual_store == state.virtual_store
            && workspace_targets_linker_matches(
                workspace_root,
                root_package,
                global,
                cli_linker,
                &state,
            )
    };
    let current_virtual_store_id = read_project_layout_store_id(workspace_root);
    if !linker_and_strict_hoist_match
        || current_virtual_store_id != state.virtual_store_id
        || integrity.as_str() != state.integrity
        || package_import_method.as_str() != recorded_import_method
        || auto_install_peers != state.auto_install_peers
        || dedupe_peer_dependents != state.dedupe_peer_dependents
        || !workspace_targets_import_method_matches(
            workspace_root,
            global,
            Some(&effective_posture),
            package_import_method,
            &state,
        )
    {
        return WorkspaceFastFreshness::Stale;
    }
    let Ok(routes) = lpm_registry::RouteTable::from_env_and_filesystem_with_lpm_registry(
        workspace_root,
        lpm_registry_url,
    ) else {
        return WorkspaceFastFreshness::Stale;
    };
    if routes.routing_fingerprint() != state.routes_fingerprint {
        return WorkspaceFastFreshness::Stale;
    }
    if state.has_node_engines || state.dependency_engine_key != "none" {
        let Ok(engine_policy) = crate::engine_check::dependency_policy_for_freshness_with_routes(
            workspace_root,
            root_package,
            global,
            &routes,
            false,
            true,
            crate::engine_check::NodeVersionReuse::recorded(None),
        ) else {
            return WorkspaceFastFreshness::Stale;
        };
        if state.dependency_engine_key != "none"
            && !state
                .dependency_engine_key
                .starts_with(engine_policy.freshness_prefix())
        {
            return WorkspaceFastFreshness::Stale;
        }
        if engine_policy.freshness_key_from_flags(true, state.has_node_engines)
            != state.dependency_engine_key
        {
            return WorkspaceFastFreshness::Stale;
        }
    }

    if crate::install_recovery::pending(workspace_root)
        || workspace_root
            .join(lpm_lockfile::OBSOLETE_BINARY_LOCKFILE_NAME)
            .exists()
    {
        return WorkspaceFastFreshness::Stale;
    }

    let Some(current_pnpm_yaml) =
        FileStamp::from_optional_path(&workspace_root.join("pnpm-workspace.yaml"))
    else {
        return WorkspaceFastFreshness::Stale;
    };
    if current_pnpm_yaml != state.pnpm_workspace_yaml {
        return WorkspaceFastFreshness::Stale;
    }
    let Some(current_yarnrc_yml) =
        FileStamp::from_optional_path(&workspace_root.join(".yarnrc.yml"))
    else {
        return WorkspaceFastFreshness::Stale;
    };
    if current_yarnrc_yml != state.yarnrc_yml {
        return WorkspaceFastFreshness::Stale;
    }
    let Some(current_root_lpm_toml) =
        FileStamp::from_optional_path(&workspace_root.join("lpm.toml"))
    else {
        return WorkspaceFastFreshness::Stale;
    };
    if current_root_lpm_toml != state.root_lpm_toml {
        return WorkspaceFastFreshness::Stale;
    }

    let mut dir_stamp_changed = false;
    for dir_stamp in &state.glob_parent_dirs {
        let Some(current) = DirStamp::from_path(workspace_root, Path::new(&dir_stamp.rel_path))
        else {
            return WorkspaceFastFreshness::Stale;
        };
        if current != *dir_stamp {
            dir_stamp_changed = true;
            break;
        }
    }
    if !dir_stamp_changed {
        for absent_rel in &state.absent_scan_roots {
            if !absent_scan_root_is_missing(workspace_root, absent_rel) {
                dir_stamp_changed = true;
                break;
            }
        }
    }
    if !skipped_member_symlinks_unchanged(workspace_root, &state.skipped_member_symlinks) {
        return WorkspaceFastFreshness::Stale;
    }

    let (discovered_workspace, updated_watch_dirs, updated_absent_roots) = if dir_stamp_changed {
        let Some((ws, watch_dirs, absent_roots)) =
            discover_and_verify_workspace_watch_dirs(workspace_root, &state.targets)
        else {
            return WorkspaceFastFreshness::Stale;
        };
        (Some(ws), Some(watch_dirs), Some(absent_roots))
    } else {
        (None, None, None)
    };

    let lock_path = workspace_root.join(lpm_lockfile::LOCKFILE_NAME);
    let Some(lock_stamp) = FileStamp::from_path(&lock_path) else {
        return WorkspaceFastFreshness::Stale;
    };
    let lock_changed = lock_stamp != state.lockfile_stamp;

    type TargetCheckResult = Option<(Vec<(std::path::PathBuf, String, FileStamp)>, bool)>;
    let check_chunk = |chunk: &[WorkspaceSyncNoopTarget]| -> TargetCheckResult {
        let mut changed = Vec::new();
        let mut root_store_changed = false;
        let mut dir_buf = std::path::PathBuf::with_capacity(workspace_root.as_os_str().len() + 64);
        for target in chunk {
            dir_buf.clear();
            dir_buf.push(workspace_root);
            if target.rel_path != "." {
                dir_buf.push(&target.rel_path);
            }

            dir_buf.push(".lpm");
            dir_buf.push(crate::install_recovery::DIRECTORY);
            let pending = !matches!(
                std::fs::symlink_metadata(&dir_buf),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound
            );
            dir_buf.pop();
            dir_buf.pop();
            if pending {
                return None;
            }

            if target.has_node_modules {
                let target_nm = dir_buf.join("node_modules");
                let cur_nm_stamp = NodeModulesDirStamp::from_dir(&target_nm)?;
                let nm_changed = target.nm_dir_stamp != Some(cur_nm_stamp);
                let nm_same_tick = !cur_nm_stamp.is_strictly_older_than(state_stamp);
                if (nm_changed || nm_same_tick)
                    && lpm_linker::v2::detect_foreign_package_manager(&dir_buf).is_some()
                {
                    return None;
                }
                let mut manifest_metadata_drifted = false;
                if let Some(ref rec_manifest) = target.manifest_stamp {
                    let target_linker = lpm_linker::LinkerMode::parse_str(&target.linker)
                        .unwrap_or(lpm_linker::LinkerMode::Linked);
                    match crate::install_state::check_ownership_manifest_stamp(
                        &dir_buf,
                        target_linker,
                        &rec_manifest.to_ownership_stamp(),
                    ) {
                        crate::install_state::ManifestStampCheck::Unchanged => {}
                        crate::install_state::ManifestStampCheck::MetadataOnlyDrift(_) => {
                            manifest_metadata_drifted = true;
                        }
                        crate::install_state::ManifestStampCheck::TamperedOrMissing => {
                            return None;
                        }
                    }
                }
                let (store_changed, store_same_tick) =
                    if let Some(rec_store) = target.local_store_dir_stamp {
                        let cur_store = watched_store_stamp(&target_nm, target.virtual_store);
                        (
                            cur_store != Some(rec_store),
                            cur_store.is_some_and(|cur| !cur.is_strictly_older_than(state_stamp)),
                        )
                    } else {
                        (false, false)
                    };
                let subdirs_check = check_watched_subdirs(
                    &target_nm,
                    &target.watched_subdirs,
                    Some(state_stamp),
                    None,
                );
                if (nm_changed
                    || nm_same_tick
                    || manifest_metadata_drifted
                    || subdirs_check.changed
                    || subdirs_check.same_tick
                    || ((store_changed || store_same_tick) && target.has_own_store()))
                    && !crate::install_state::node_modules_entries_intact_after_cache_write(
                        &dir_buf, &target_nm, None,
                    )
                {
                    return None;
                }
                if (store_changed || store_same_tick) && !target.has_own_store() {
                    root_store_changed = true;
                }
            } else {
                let target_nm = dir_buf.join("node_modules");
                if target_nm.symlink_metadata().is_ok()
                    && lpm_linker::v2::detect_foreign_package_manager(&dir_buf).is_some()
                {
                    return None;
                }
            }

            if target.rel_path != "."
                && target.local_virtual_store_id.is_some()
                && (read_project_layout_store_id(&dir_buf) != target.local_virtual_store_id
                    || workspace_root_lacks_modules_yaml(
                        workspace_root,
                        target.local_virtual_store_id.as_deref(),
                    ))
            {
                return None;
            }

            if target.unbuilt_member_bins && !lpm_linker::v2::workspace_member_bins_ready(&dir_buf)
            {
                return None;
            }

            dir_buf.push("package.json");
            let pkg_stamp = FileStamp::from_path(&dir_buf)?;
            dir_buf.pop();

            dir_buf.push("lpm.json");
            let lpm_json_stamp = FileStamp::from_optional_path(&dir_buf)?;
            dir_buf.pop();
            dir_buf.push(".nvmrc");
            let nvmrc_stamp = FileStamp::from_optional_path(&dir_buf)?;
            dir_buf.pop();
            dir_buf.push(".node-version");
            let node_version_stamp = FileStamp::from_optional_path(&dir_buf)?;
            dir_buf.pop();
            if lpm_json_stamp != target.lpm_json_stamp
                || nvmrc_stamp != target.nvmrc_stamp
                || node_version_stamp != target.node_version_stamp
            {
                return None;
            }

            if target.rel_path != "." {
                dir_buf.push("lpm.toml");
                let lpm_toml_stamp = FileStamp::from_optional_path(&dir_buf)?;
                dir_buf.pop();
                dir_buf.push("pnpm-workspace.yaml");
                let pnpm_yaml_stamp = FileStamp::from_optional_path(&dir_buf)?;
                dir_buf.pop();
                if lpm_toml_stamp != target.lpm_toml_stamp
                    || pnpm_yaml_stamp != target.pnpm_yaml_stamp
                {
                    return None;
                }
            }

            if pkg_stamp != target.pkg_stamp {
                changed.push((dir_buf.clone(), target.rel_path.clone(), pkg_stamp));
            }
        }
        Some((changed, root_store_changed))
    };

    let worker_count = if state.targets.len() >= 64 {
        std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(4)
    } else {
        1
    };
    let chunk_results: Vec<TargetCheckResult> = if worker_count > 1 {
        let chunk_size = state.targets.len().div_ceil(worker_count);
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(worker_count);
            for chunk in state.targets.chunks(chunk_size) {
                handles.push(scope.spawn(move || check_chunk(chunk)));
            }
            let mut collected = Vec::with_capacity(handles.len());
            for handle in handles {
                collected.push(handle.join().unwrap_or(None));
            }
            collected
        })
    } else {
        vec![check_chunk(&state.targets)]
    };

    let mut changed_targets = Vec::new();
    let mut changed_target_stamps = Vec::new();
    let mut root_store_changed = false;
    for result in chunk_results {
        let Some((entries, chunk_root_store_changed)) = result else {
            return WorkspaceFastFreshness::Stale;
        };
        root_store_changed |= chunk_root_store_changed;
        for (dir, rel_path, pkg_stamp) in entries {
            changed_targets.push(dir);
            changed_target_stamps.push((rel_path, pkg_stamp));
        }
    }
    if (state.has_shared_global_fallback && !has_shared_global_fallback(workspace_root))
        || (root_store_changed
            && !verify_workspace_shared_store_intact(workspace_root, &state.targets))
    {
        return WorkspaceFastFreshness::Stale;
    }
    // Uniform workspaces with unchanged `package.json` / `lpm.json` / `.nvmrc`
    // / `.node-version` stamps stay uniform without re-reading every member's
    // manifests. Recompute only when heterogeneity was recorded or a manifest
    // changed (e.g. a `devEngines.runtime` edit), using `state.targets` directly
    // so the fast lane never runs an unscoped workspace discovery walk.
    if state.member_runtime_abi_fingerprint.is_some()
        || !changed_targets.is_empty()
        || super::linking::any_member_abi_override_env_is_set()
    {
        let member_dirs: Vec<std::path::PathBuf> = state
            .targets
            .iter()
            .filter(|t| t.rel_path != ".")
            .map(|t| workspace_root.join(&t.rel_path))
            .collect();
        if super::linking::workspace_heterogeneous_runtime_abi_fingerprint_for_dirs(
            workspace_root,
            &member_dirs,
        ) != state.member_runtime_abi_fingerprint
        {
            return WorkspaceFastFreshness::Stale;
        }
    }

    let Ok(env_resolution_mode) = crate::resolution_mode_config::read_resolution_mode_env() else {
        return WorkspaceFastFreshness::Stale;
    };
    let Ok(global_resolution_mode) =
        crate::resolution_mode_config::read_resolution_mode_from_global(Some(global))
    else {
        return WorkspaceFastFreshness::Stale;
    };
    let global_resolution_mode_str = global_resolution_mode.map(|mode| mode.as_str());
    if state.resolution_mode_override_active
        || env_resolution_mode.is_some()
        || global_resolution_mode_str != state.global_resolution_mode.as_deref()
    {
        let Ok(mode_base) = crate::resolution_mode_config::WorkspaceResolutionModeBase::load(
            workspace_root,
            Some(root_package),
            None,
            Some(global),
        ) else {
            return WorkspaceFastFreshness::Stale;
        };
        for target in &state.targets {
            let dir = if target.rel_path == "." {
                workspace_root.to_path_buf()
            } else {
                workspace_root.join(&target.rel_path)
            };
            let pkg = (target.rel_path == ".").then_some(root_package);
            let Ok(effective) = mode_base.resolve_for_member(&dir, pkg) else {
                return WorkspaceFastFreshness::Stale;
            };
            if crate::resolution_mode_config::lockfile_resolution_mode(effective)
                != target.resolution_mode.as_deref()
            {
                return WorkspaceFastFreshness::Stale;
            }
        }
    }

    if lock_changed {
        let all_targets = state
            .targets
            .iter()
            .map(|target| {
                if target.rel_path == "." {
                    workspace_root.to_path_buf()
                } else {
                    workspace_root.join(&target.rel_path)
                }
            })
            .collect();
        WorkspaceFastFreshness::NeedsContentCheck {
            targets: all_targets,
            verified_stamps: Box::new(VerifiedWorkspaceStamps {
                state_stamp,
                lockfile_stamp: Some(lock_stamp),
                target_pkg_stamps: changed_target_stamps,
                glob_parent_dirs: updated_watch_dirs,
                absent_scan_roots: updated_absent_roots,
            }),
            workspace: discovered_workspace.map(std::sync::Arc::new),
        }
    } else if !changed_targets.is_empty() {
        WorkspaceFastFreshness::NeedsContentCheck {
            targets: changed_targets,
            verified_stamps: Box::new(VerifiedWorkspaceStamps {
                state_stamp,
                lockfile_stamp: None,
                target_pkg_stamps: changed_target_stamps,
                glob_parent_dirs: updated_watch_dirs,
                absent_scan_roots: updated_absent_roots,
            }),
            workspace: discovered_workspace.map(std::sync::Arc::new),
        }
    } else {
        let effective_watch_nonempty = updated_watch_dirs
            .as_ref()
            .map_or(!state.glob_parent_dirs.is_empty(), |dirs| !dirs.is_empty())
            || updated_absent_roots
                .as_ref()
                .map_or(!state.absent_scan_roots.is_empty(), |roots| {
                    !roots.is_empty()
                });
        if effective_watch_nonempty {
            let seed_entries = state
                .targets
                .into_iter()
                .map(
                    |target| lpm_runner::lpm_json::VerifiedWorkspaceMemberEntry {
                        name: (!target.manifest_name_absent && !target.name.is_empty())
                            .then_some(target.name),
                        rel_path: target.rel_path,
                    },
                )
                .collect();
            lpm_runner::lpm_json::seed_verified_workspace_member_index(
                lpm_runner::lpm_json::VerifiedWorkspaceMemberIndex {
                    root: workspace_root.to_path_buf(),
                    entries: seed_entries,
                },
                verified_at_epoch,
            );
        }
        if let Some(glob_parent_dirs) = updated_watch_dirs
            && !read_only
        {
            restamp_workspace_sync_noop(
                workspace_root,
                &VerifiedWorkspaceStamps {
                    state_stamp,
                    lockfile_stamp: None,
                    target_pkg_stamps: Vec::new(),
                    glob_parent_dirs: Some(glob_parent_dirs),
                    absent_scan_roots: updated_absent_roots,
                },
            );
        }
        WorkspaceFastFreshness::Fresh
    }
}

/// Checks whether `.lpm/workspace-sync-noop.json` (when present) records a
/// `security_verification_key` compatible with the current effective security
/// verification posture. Used on workspace fallback paths when fast-freshness
/// returned `Unavailable` (such as when env overrides are active).
pub fn workspace_sync_noop_security_verification_matches(
    workspace_root: &Path,
    global: &lpm_cli_config::GlobalConfig,
) -> bool {
    let security_state =
        crate::install_state::resolve_security_verification_readonly(global, Some(workspace_root));
    workspace_sync_noop_security_verification_matches_with_state(workspace_root, &security_state)
}

pub fn workspace_sync_noop_security_verification_matches_with_state(
    workspace_root: &Path,
    security_state: &crate::install_state::ReadonlySecurityVerificationState,
) -> bool {
    let state_path = workspace_sync_noop_state_path(workspace_root);
    let Ok(raw_state) =
        lpm_common::read_file_capped(&state_path, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
    else {
        return true;
    };
    let Ok(state) = serde_json::from_slice::<WorkspaceSyncNoopState>(&raw_state) else {
        return false;
    };
    security_state.matches_preflight(state.security_verification_key.as_deref())
}

/// Refresh only the verified mtime/ctime stamps in `.lpm/workspace-sync-noop.json`
/// after membership or content-hash verification confirms the workspace is still
/// fresh. Never restamps `pnpm-workspace.yaml` or unverified targets, and skips
/// writing if the state file or any verified input changed concurrently.
pub fn restamp_workspace_sync_noop(workspace_root: &Path, verified: &VerifiedWorkspaceStamps) {
    let _guard = if crate::install::workspace_lockfile::current_task_holds_install_lock_for(
        workspace_root,
    ) {
        None
    } else {
        let lock_path = lpm_common::project_install_lock(workspace_root);
        let Ok(Some(guard)) = lpm_common::try_acquire_exclusive_lock(lock_path) else {
            return;
        };
        Some(guard)
    };
    let state_path = workspace_sync_noop_state_path(workspace_root);
    if FileStamp::from_path(&state_path) != Some(verified.state_stamp) {
        return;
    }
    let Ok(raw_state) =
        lpm_common::read_file_capped(&state_path, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
    else {
        return;
    };
    let Ok(mut state) = serde_json::from_slice::<WorkspaceSyncNoopState>(&raw_state) else {
        return;
    };

    if let Some(expected_lock) = verified.lockfile_stamp {
        if FileStamp::from_path(&workspace_root.join(lpm_lockfile::LOCKFILE_NAME))
            != Some(expected_lock)
        {
            return;
        }
        state.lockfile_stamp = expected_lock;
    }

    if let Some(expected_dirs) = &verified.glob_parent_dirs {
        for dir_stamp in expected_dirs {
            if DirStamp::from_path(workspace_root, Path::new(&dir_stamp.rel_path)).as_ref()
                != Some(dir_stamp)
            {
                return;
            }
        }
        state.glob_parent_dirs = expected_dirs.clone();
    }

    if let Some(expected_absent) = &verified.absent_scan_roots {
        for absent_rel in expected_absent {
            if !absent_scan_root_is_missing(workspace_root, absent_rel) {
                return;
            }
        }
        state.absent_scan_roots = expected_absent.clone();
    }

    for (rel_path, expected_stamp) in &verified.target_pkg_stamps {
        let dir = if rel_path == "." {
            workspace_root.to_path_buf()
        } else {
            workspace_root.join(rel_path)
        };
        let pkg_path = dir.join("package.json");
        if FileStamp::from_path(&pkg_path) != Some(*expected_stamp) {
            return;
        }
        // Restamping updates `pkg_stamp` without re-validating workspace member
        // uniqueness, so refuse to restamp if the manifest's `name` changed.
        let Ok((pkg_content, pkg_meta)) = lpm_common::read_text_regular_file_capped_with_metadata(
            &pkg_path,
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        ) else {
            remove_workspace_sync_noop_state(workspace_root);
            return;
        };
        if FileStamp::from_metadata(&pkg_meta) != Some(*expected_stamp)
            || pkg_content.len() as u64 != expected_stamp.size
            || FileStamp::from_path(&pkg_path) != Some(*expected_stamp)
        {
            return;
        }
        let Ok(parsed_pkg) =
            lpm_workspace::parse_env_contract_package_json(&pkg_content, &pkg_path)
        else {
            remove_workspace_sync_noop_state(workspace_root);
            return;
        };
        let current_name = parsed_pkg.name.as_deref().filter(|s| !s.is_empty());
        if let Some(target) = state.targets.iter_mut().find(|t| t.rel_path == *rel_path) {
            let expected_name = (!target.manifest_name_absent && !target.name.is_empty())
                .then_some(target.name.as_str());
            if current_name != expected_name {
                remove_workspace_sync_noop_state(workspace_root);
                return;
            }
            target.pkg_stamp = *expected_stamp;
        }
    }

    if let Ok(bytes) = serde_json::to_vec(&state) {
        let _ = lpm_common::write_file_atomic_with_options(
            &state_path,
            &bytes,
            lpm_common::AtomicWriteOptions::new().unix_mode(0o600),
        );
    }
}

pub(super) fn lockfile_stamp_for_path(path: &Path) -> Option<FileStamp> {
    FileStamp::from_path(path)
}

/// Update the recorded `lockfile_stamp` in `.lpm/workspace-sync-noop.json`
/// after a metadata-only `[runtimes]` rewrite of the workspace `lpm.lock`
/// (caller must already hold the workspace install lock). Returns the member
/// directories listed in the state file so callers can refresh matching
/// `.lpm/install-hash` files as well.
pub(super) fn refresh_workspace_sync_noop_lockfile_stamp(
    workspace_root: &Path,
    pre_lock_stamp: Option<FileStamp>,
    post_lock_stamp: Option<FileStamp>,
) -> Vec<std::path::PathBuf> {
    let state_path = workspace_sync_noop_state_path(workspace_root);
    let Ok(raw_state) =
        lpm_common::read_file_capped(&state_path, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
    else {
        return Vec::new();
    };
    let Ok(mut state) = serde_json::from_slice::<WorkspaceSyncNoopState>(&raw_state) else {
        remove_workspace_sync_noop_state(workspace_root);
        return Vec::new();
    };
    let target_dirs: Vec<std::path::PathBuf> = state
        .targets
        .iter()
        .map(|target| {
            if target.rel_path == "." {
                workspace_root.to_path_buf()
            } else {
                workspace_root.join(&target.rel_path)
            }
        })
        .collect();
    if let (Some(pre), Some(post)) = (pre_lock_stamp, post_lock_stamp)
        && state.lockfile_stamp == pre
    {
        state.lockfile_stamp = post;
        if let Ok(bytes) = serde_json::to_vec(&state) {
            let _ = lpm_common::write_file_atomic_with_options(
                &state_path,
                &bytes,
                lpm_common::AtomicWriteOptions::new().unix_mode(0o600),
            );
        }
    } else {
        remove_workspace_sync_noop_state(workspace_root);
    }
    target_dirs
}

pub(crate) fn remove_workspace_sync_noop_state(workspace_root: &Path) {
    lpm_common::remove_project_state_file_nofollow(workspace_root, WORKSPACE_SYNC_NOOP_FILENAME);
}

pub(super) fn remove_workspace_sync_noop_state_checked(
    workspace_root: &Path,
) -> Result<(), LpmError> {
    lpm_common::try_remove_project_state_file_nofollow(workspace_root, WORKSPACE_SYNC_NOOP_FILENAME)
        .map_err(LpmError::Io)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct WorkspaceRootConfigStamps {
    package_json: FileStamp,
    pnpm_workspace_yaml: Option<FileStamp>,
    yarnrc_yml: Option<FileStamp>,
    lpm_toml: Option<FileStamp>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum InitialRootConfigCheck {
    Unchecked,
    Unstable,
    Stable(WorkspaceRootConfigStamps),
}

pub(super) fn capture_workspace_root_config_stamps(
    root: &Path,
) -> Option<WorkspaceRootConfigStamps> {
    Some(WorkspaceRootConfigStamps {
        package_json: FileStamp::from_path(&root.join("package.json"))?,
        pnpm_workspace_yaml: FileStamp::from_optional_path(&root.join("pnpm-workspace.yaml"))?,
        yarnrc_yml: FileStamp::from_optional_path(&root.join(".yarnrc.yml"))?,
        lpm_toml: FileStamp::from_optional_path(&root.join("lpm.toml"))?,
    })
}

fn capture_security_policy_file_stamps()
-> Option<(Option<FileStamp>, Option<FileStamp>, Option<FileStamp>)> {
    let global_path = lpm_common::LpmRoot::from_env()
        .ok()?
        .root()
        .join("config.toml");
    let approved_path = crate::security_approval::approved_posture_path().ok()?;
    let managed_path = crate::security_approval::managed_policy_path();
    Some((
        FileStamp::from_optional_path(&global_path)?,
        FileStamp::from_optional_path(&approved_path)?,
        FileStamp::from_optional_path(&managed_path)?,
    ))
}

fn manifest_has_local_file_or_link(pkg_content: &str) -> bool {
    pkg_content.contains("\"file:")
        || pkg_content.contains("\"link:")
        || pkg_content.contains("\"workspace:.")
}

fn member_has_custom_lpm_install_policy(package: &lpm_workspace::PackageJson) -> bool {
    if !package.engines.is_empty() {
        return true;
    }
    let Some(lpm) = package.lpm.as_ref() else {
        return false;
    };
    let has_invalid_script_policy =
        crate::script_policy_config::ScriptPolicyConfig::from_lpm_config(Some(lpm)).is_err();
    lpm.auto_install_peers.is_some()
        || lpm.dedupe_peer_dependents.is_some()
        || lpm.strict_peer_dependencies.is_some()
        || !lpm.patched_dependencies.is_empty()
        || lpm.minimum_release_age.is_some()
        || !lpm.minimum_release_age_exclude.is_empty()
        || has_invalid_script_policy
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PreInstallSecuritySnapshot {
    file_stamps: (Option<FileStamp>, Option<FileStamp>, Option<FileStamp>),
    security_verification_key: String,
    env_override_active: bool,
    unlock_backed: bool,
}

#[derive(Debug, Clone)]
pub(super) enum InitialSecuritySnapshotCheck {
    Unchecked,
    Unstable,
    Captured(PreInstallSecuritySnapshot),
}

pub(super) fn capture_pre_install_security_snapshot(
    workspace_root: &Path,
    options: &super::recursive::RecursiveInstallOptions,
) -> InitialSecuritySnapshotCheck {
    let Some(file_stamps) = capture_security_policy_file_stamps() else {
        return InitialSecuritySnapshotCheck::Unstable;
    };
    let env_override_active = crate::install_state::security_verification_env_override_active();
    let Ok(global) = lpm_cli_config::GlobalConfig::load_checked() else {
        return InitialSecuritySnapshotCheck::Unstable;
    };
    let Ok(effective_posture) =
        crate::security_approval::load_effective_authorized_posture_readonly()
    else {
        return InitialSecuritySnapshotCheck::Unstable;
    };
    let Ok(freshness) =
        crate::install_state::resolve_security_verification_freshness_readonly_with_effective(
            &effective_posture,
            &global,
            Some(workspace_root),
        )
    else {
        return InitialSecuritySnapshotCheck::Unstable;
    };
    let withheld = crate::install_state::security_verification_proof_withheld_for_exceptions(
        &effective_posture,
        &options.verify_policy,
        &options.drift_ignore_policy,
    );
    let unlock_backed = freshness.unlock_backed;
    let security_verification_key = if withheld {
        crate::install_state::security_verification_withheld_key(&freshness.key)
    } else {
        freshness.key
    };
    if capture_security_policy_file_stamps() != Some(file_stamps) {
        return InitialSecuritySnapshotCheck::Unstable;
    }
    InitialSecuritySnapshotCheck::Captured(PreInstallSecuritySnapshot {
        file_stamps,
        security_verification_key,
        env_override_active,
        unlock_backed,
    })
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn write_workspace_sync_noop_state(
    workspace: &lpm_workspace::Workspace,
    target_inputs: &[WorkspaceSyncNoopTargetInput<'_>],
    options: &super::recursive::RecursiveInstallOptions,
    filters_empty: bool,
) {
    write_workspace_sync_noop_state_with_flags(
        workspace,
        target_inputs,
        options,
        filters_empty,
        None,
        None,
        InitialRootConfigCheck::Unchecked,
        InitialSecuritySnapshotCheck::Unchecked,
        None,
    );
}

#[expect(
    clippy::too_many_arguments,
    reason = "sync-noop recording carries explicit discovery stamps and registry context"
)]
pub(super) fn write_workspace_sync_noop_state_with_flags(
    workspace: &lpm_workspace::Workspace,
    target_inputs: &[WorkspaceSyncNoopTargetInput<'_>],
    options: &super::recursive::RecursiveInstallOptions,
    filters_empty: bool,
    precomputed_lockfile_flags: Option<(bool, bool)>,
    initial_engine_strict: Option<crate::engine_strict_config::ResolvedEngineStrict>,
    initial_root_config: InitialRootConfigCheck,
    initial_security_snapshot: InitialSecuritySnapshotCheck,
    lpm_registry_url: Option<&str>,
) {
    let root = &workspace.root;
    let eligible = filters_empty
        && options.omit_policy.is_default()
        && !options.offline
        && !options.auto_build
        && !matches!(
            options.script_policy_override,
            Some(
                crate::script_policy_config::ScriptPolicy::Allow
                    | crate::script_policy_config::ScriptPolicy::Triage
            )
        )
        && options.strict_peer_dependencies_override != Some(true)
        && !target_inputs.is_empty()
        && target_inputs.iter().all(|target| {
            let scripts_eligible = if target.kind == "root" {
                !target.has_dev_preinstall
            } else {
                !target.has_scripts
            };
            scripts_eligible
                && !crate::install_recovery::pending(target.path)
                && !target.path.join("Package.swift").exists()
        })
        && !crate::install_recovery::pending(root)
        && !root.join("Package.swift").exists()
        && !root
            .join(lpm_lockfile::OBSOLETE_BINARY_LOCKFILE_NAME)
            .exists()
        && workspace
            .root_package
            .lpm
            .as_ref()
            .is_none_or(|lpm| lpm.patched_dependencies.is_empty())
        && workspace
            .members
            .iter()
            .all(|member| !member_has_custom_lpm_install_policy(&member.package));

    if !eligible {
        tracing::debug!("workspace sync-noop ineligible; clearing cached state");
        remove_workspace_sync_noop_state(root);
        return;
    }

    let state = (|| -> Result<WorkspaceSyncNoopState, String> {
        if matches!(initial_root_config, InitialRootConfigCheck::Unstable) {
            return Err("workspace root config changed during discovery".into());
        }
        let global = lpm_cli_config::GlobalConfig::load_checked()
            .map_err(|e| format!("global config: {e}"))?;
        crate::npm_firewall_config::config_policy_profile(&global)
            .map_err(|e| format!("firewall config: {e}"))?;
        crate::lpm_insights_config::read_fetch_lpm_security_insights(&global)
            .map_err(|e| format!("insights config: {e}"))?;
        let effective_posture = crate::security_approval::load_effective_authorized_posture()
            .map_err(|e| format!("security posture: {e}"))?;
        super::socket_firewall::SocketFirewall::authorize_with_effective(
            &effective_posture,
            &global,
            root,
            options.json_output,
        )
        .map_err(|e| format!("Socket.dev firewall: {e}"))?;
        crate::trust_policy_config::authorize_runtime_trust_policy_config_with_effective(
            &effective_posture,
            &global,
            root,
            options.json_output,
        )
        .map_err(|e| format!("trust policy: {e}"))?;
        let block_exotic_subdeps =
            crate::exotic_subdeps_config::resolve_runtime_block_exotic_subdeps_with_effective(
                &effective_posture,
                &global,
                root,
                options.json_output,
            )
            .map_err(|e| format!("exotic subdeps: {e}"))?;
        if super::peer::resolve_strict_peer_dependencies(
            options.strict_peer_dependencies_override,
            &workspace.root_package,
            &global,
        ) {
            return Err("strict-peer-dependencies enabled".into());
        }
        if crate::source_analysis_config::resolve_install_time_source_analysis_with_effective(
            &effective_posture,
            &global,
            root,
            options.json_output,
        )
        .map_err(|e| format!("source analysis config: {e}"))?
        {
            return Err("source analysis enabled".into());
        }
        if !super::policy_extensions::load_policy_extension_configs(&global)
            .map_err(|e| format!("policy extensions: {e}"))?
            .is_empty()
        {
            return Err("policy extensions active".into());
        }

        let lock_path = root.join(lpm_lockfile::LOCKFILE_NAME);
        let lockfile_stamp =
            FileStamp::from_path(&lock_path).ok_or_else(|| "missing lockfile stamp".to_string())?;
        let committed_lockfile = lpm_lockfile::Lockfile::read_shared(&lock_path)
            .map_err(|e| format!("read committed lockfile: {e}"))?;
        if !committed_lockfile.libc_verification_complete() {
            return Err("lockfile has Linux native rows without verified libc".into());
        }
        if lockfile_has_incompatible_required_platform_package(&committed_lockfile) {
            return Err("lockfile has incompatible required platform packages".into());
        }
        if super::lockfile::lockfile_needs_scoped_peer_refresh(&committed_lockfile) {
            return Err("lockfile still requires scoped peer refresh".into());
        }
        let (mentions_lpm_scope, has_node_engines) =
            if let Some((mentions, has_engines)) = precomputed_lockfile_flags {
                (mentions, has_engines)
            } else {
                let lock_raw = lpm_common::read_file_capped(
                    &lock_path,
                    lpm_common::STATE_FILE_SIZE_CAP_BYTES.max(64 * 1024 * 1024),
                )
                .map_err(|e| format!("read lockfile: {e}"))?;
                let mentions = raw_lockfile_mentions_lpm_scope(&lock_raw);
                let has_engines = if mentions {
                    false
                } else {
                    let lock_text = std::str::from_utf8(&lock_raw)
                        .map_err(|e| format!("lockfile utf8: {e}"))?;
                    crate::engine_check::lockfile_has_dependency_node_engines(lock_text)
                };
                (mentions, has_engines)
            };
        if mentions_lpm_scope {
            return Err("lockfile references @lpm.dev/".into());
        }
        let has_node_engines = has_node_engines
            || workspace
                .members
                .iter()
                .any(|member| member.package.engines.contains_key("node"));

        let (linker, _) = crate::linker_config::resolve_effective_linker_with_source_and_workspace(
            options.linker_override,
            &workspace.root_package,
            &global,
            true,
        )
        .map_err(|e| format!("linker: {e}"))?;
        let integrity = lpm_cli_config::resolve_object_integrity_policy(&global)
            .map_err(|e| format!("integrity: {e}"))?;
        let package_import_method =
            crate::linker_config::resolve_effective_package_import_method(root, &global, None)
                .map_err(|e| format!("package-import-method: {e}"))?;
        let store_version = lpm_store::StoreVersion::from_env();
        let platform = current_platform_key();
        let auto_install_peers =
            super::setup::resolve_auto_install_peers(&workspace.root_package, &global);
        let dedupe_peer_dependents = super::setup::resolve_dedupe_peer_dependents(
            root,
            Some(&workspace.root_package),
            Some(&workspace.root_package),
            &global,
        );
        let routes = lpm_registry::RouteTable::from_env_and_filesystem_with_lpm_registry(
            root,
            lpm_registry_url,
        )
        .map_err(|e| format!("routes: {e}"))?;
        let resolved_age =
            crate::release_age_config::ReleaseAgeResolver::resolve_config_for_locked_versions(
                &global,
                Some(&workspace.root_package),
                root,
                options.min_release_age_override,
                &options.min_release_age_exclude,
                options.json_output,
            )
            .map_err(|e| format!("release age: {e}"))?;
        let root_lpm_toml = FileStamp::from_optional_path(&root.join("lpm.toml"))
            .ok_or_else(|| "lpm.toml stamp error".to_string())?;
        let resolution_mode_base =
            crate::resolution_mode_config::WorkspaceResolutionModeBase::load(
                root,
                None,
                options.resolution_mode_override,
                Some(&global),
            )
            .map_err(|e| format!("resolution mode: {e}"))?;
        let env_resolution_mode = crate::resolution_mode_config::read_resolution_mode_env()
            .map_err(|e| format!("resolution mode env: {e}"))?;
        let global_resolution_mode =
            crate::resolution_mode_config::read_resolution_mode_from_global(Some(&global))
                .map_err(|e| format!("global resolution mode: {e}"))?
                .map(|mode| mode.as_str().to_string());
        let resolution_mode_override_active =
            options.resolution_mode_override.is_some() || env_resolution_mode.is_some();
        let resolution_mode = resolution_mode_base.root_resolution_mode();
        let before_cutoff_nanos = crate::before_config::resolve_effective_before_cutoff_nanos(
            options.before_cutoff_nanos,
        )
        .map_err(|e| format!("before cutoff: {e}"))?;
        let release_age_policy_key = crate::install_state::release_age_freshness_key(
            resolved_age.minimum_release_age_secs,
            resolved_age.checks_locked_versions,
            &resolved_age.minimum_release_age_exclude,
            &resolved_age.allow_unverifiable_registries,
            false,
            resolution_mode,
            before_cutoff_nanos,
        );
        let env_override_recorded =
            crate::install_state::security_verification_env_override_active();
        let freshness = crate::install_state::resolve_security_verification_freshness(
            &effective_posture,
            &global,
            root,
            options.json_output,
        )
        .map_err(|e| format!("security verification freshness: {e}"))?;
        let withheld = crate::install_state::security_verification_proof_withheld_for_exceptions(
            &effective_posture,
            &options.verify_policy,
            &options.drift_ignore_policy,
        );
        let mut unlock_backed = freshness.unlock_backed;
        let unlocks_cache = crate::trust_policy_config::ReadonlyUnlockCache::new();
        for target in target_inputs {
            if target.path != root {
                let target_freshness =
                    crate::install_state::resolve_security_verification_freshness_readonly_with_effective_and_unlocks(
                        &effective_posture,
                        &global,
                        Some(target.path),
                        &unlocks_cache,
                    )
                    .map_err(|e| format!("member security verification freshness: {e}"))?;
                unlock_backed |= target_freshness.unlock_backed;
            }
        }
        let security_verification_key = Some(if withheld {
            crate::install_state::security_verification_withheld_key(&freshness.key)
        } else {
            freshness.key
        });
        let (global_config_stamp, approved_posture_stamp, managed_policy_stamp) =
            capture_security_policy_file_stamps()
                .ok_or_else(|| "security policy file stamps unavailable".to_string())?;
        match &initial_security_snapshot {
            InitialSecuritySnapshotCheck::Unchecked => {}
            InitialSecuritySnapshotCheck::Unstable => {
                return Err(
                    "security policy snapshot unavailable or unstable at install start".into(),
                );
            }
            InitialSecuritySnapshotCheck::Captured(pre) => {
                if (
                    global_config_stamp,
                    approved_posture_stamp,
                    managed_policy_stamp,
                ) != pre.file_stamps
                    || security_verification_key.as_deref()
                        != Some(pre.security_verification_key.as_str())
                    || env_override_recorded != pre.env_override_active
                    || unlock_backed != pre.unlock_backed
                {
                    return Err("security verification policy changed during install".into());
                }
                for target in target_inputs {
                    let hash_path = target.path.join(".lpm").join("install-hash");
                    if let Ok(recorded) = lpm_common::read_text_file_capped(
                        &hash_path,
                        lpm_common::STATE_FILE_SIZE_CAP_BYTES,
                    ) && let Some(target_key) =
                        crate::install_state::parse_security_verification_line(&recorded)
                        && target_key != pre.security_verification_key
                    {
                        return Err(
                            "target security verification key disagreed with workspace snapshot"
                                .into(),
                        );
                    }
                }
            }
        }
        let engine_policy =
            crate::engine_check::prepare_dependency_policy_for_standalone_root_with_routes(
                root,
                &workspace.root_package,
                &global,
                &routes,
                options.no_engine_strict,
                options.json_output,
                crate::engine_check::NodeVersionReuse::recorded(None),
            )
            .map_err(|e| format!("engine policy: {e}"))?;
        if initial_engine_strict.is_some_and(|initial| {
            let current = engine_policy.resolved_engine_strict();
            (initial.root, initial.dependencies) != (current.root, current.dependencies)
        }) {
            return Err("engine-strict policy changed during install".into());
        }
        let dependency_engine_key = engine_policy.freshness_key_from_flags(true, has_node_engines);

        let state_path = workspace_sync_noop_state_path(root);
        if let Some(parent) = state_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }

        let watch_snapshot = lpm_workspace::workspace_discovery_watch_snapshot(root)
            .map_err(|e| format!("watch_dirs: {e}"))?;
        let root_pkg_stamp =
            FileStamp::from_watch_timestamp(watch_snapshot.root_package_json_stamp);
        let pnpm_workspace_yaml = watch_snapshot
            .pnpm_workspace_yaml_stamp
            .map(FileStamp::from_watch_timestamp);
        let yarnrc_yml = watch_snapshot
            .yarnrc_yml_stamp
            .map(FileStamp::from_watch_timestamp);
        if FileStamp::from_path(&root.join("package.json")) != Some(root_pkg_stamp)
            || FileStamp::from_optional_path(&root.join("pnpm-workspace.yaml"))
                != Some(pnpm_workspace_yaml)
            || FileStamp::from_optional_path(&root.join(".yarnrc.yml")) != Some(yarnrc_yml)
            || FileStamp::from_optional_path(&root.join("lpm.toml")) != Some(root_lpm_toml)
        {
            return Err("workspace root config changed concurrently during install".into());
        }
        if let InitialRootConfigCheck::Stable(expected_root_stamps) = initial_root_config {
            let current_root_stamps = WorkspaceRootConfigStamps {
                package_json: root_pkg_stamp,
                pnpm_workspace_yaml,
                yarnrc_yml,
                lpm_toml: root_lpm_toml,
            };
            if current_root_stamps != expected_root_stamps {
                return Err("workspace root config changed during install".into());
            }
        }
        if watch_snapshot.root_package != workspace.root_package {
            return Err("workspace root manifest changed during install".into());
        }

        let glob_parent_dirs: Vec<DirStamp> = watch_snapshot
            .existing_dirs
            .into_iter()
            .map(DirStamp::from_watched_dir)
            .collect();
        let absent_scan_roots: Vec<String> = watch_snapshot
            .absent_scan_roots
            .into_iter()
            .map(|rel| rel.to_string_lossy().into_owned())
            .collect();
        let mut discovered_member_paths = watch_snapshot.member_paths;
        discovered_member_paths.sort_unstable();
        let mut expected_member_paths: Vec<std::path::PathBuf> =
            Vec::with_capacity(target_inputs.len());
        for input in target_inputs {
            if input.path != root {
                let rel = input
                    .path
                    .strip_prefix(root)
                    .map_err(|e| format!("strip_prefix: {e}"))?
                    .to_path_buf();
                expected_member_paths.push(rel);
            }
        }
        expected_member_paths.sort_unstable();
        if discovered_member_paths != expected_member_paths {
            return Err("workspace members changed during install".into());
        }
        let expected_members_by_path: std::collections::HashMap<
            &Path,
            &lpm_workspace::PackageJson,
        > = workspace
            .members
            .iter()
            .map(|member| (member.path.as_path(), &member.package))
            .collect();

        let mut targets = Vec::with_capacity(target_inputs.len());
        for input in target_inputs {
            let is_root = input.path == root;
            let pkg_path = input.path.join("package.json");
            let pre_pkg_stamp = FileStamp::from_path(&pkg_path)
                .ok_or_else(|| format!("pkg stamp missing for {}", pkg_path.display()))?;
            let (pkg_content, pkg_meta) = lpm_common::read_text_regular_file_capped_with_metadata(
                &pkg_path,
                lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
            )
            .map_err(|e| format!("read pkg {}: {e}", pkg_path.display()))?;
            let pkg_stamp = FileStamp::from_metadata(&pkg_meta)
                .ok_or_else(|| format!("pkg stamp missing for {}", pkg_path.display()))?;
            if pkg_stamp != pre_pkg_stamp
                || pkg_content.len() as u64 != pkg_stamp.size
                || FileStamp::from_path(&pkg_path) != Some(pkg_stamp)
                || (is_root && pkg_stamp != root_pkg_stamp)
            {
                return Err(format!(
                    "manifest changed concurrently while writing sync-noop state for {}",
                    pkg_path.display()
                ));
            }
            if manifest_has_local_file_or_link(&pkg_content) {
                return Err(format!("local file/link dep in {}", pkg_path.display()));
            }
            let parsed_member_pkg;
            let current_pkg: &lpm_workspace::PackageJson = if is_root {
                &watch_snapshot.root_package
            } else {
                parsed_member_pkg = serde_json::from_str::<lpm_workspace::PackageJson>(
                    lpm_common::strip_utf8_bom_str(&pkg_content),
                )
                .map_err(|e| format!("parse pkg {}: {e}", pkg_path.display()))?;
                let expected_pkg = expected_members_by_path
                    .get(input.path)
                    .copied()
                    .ok_or_else(|| {
                        format!("unexpected target {} during install", input.path.display())
                    })?;
                if &parsed_member_pkg != expected_pkg {
                    return Err(format!(
                        "workspace manifest changed during install for {}",
                        input.path.display()
                    ));
                }
                &parsed_member_pkg
            };
            if current_pkg.lpm.is_some() {
                let raw_value = serde_json::from_str::<serde_json::Value>(
                    lpm_common::strip_utf8_bom_str(&pkg_content),
                )
                .map_err(|e| format!("parse pkg {}: {e}", pkg_path.display()))?;
                lpm_cli_config::script_policy_config::ScriptPolicyConfig::from_package_json_value(
                    &raw_value,
                )
                .map_err(|e| format!("invalid script policy in {}: {e}", pkg_path.display()))?;
            }
            let current_name = current_pkg.name.as_deref().filter(|s| !s.is_empty());
            if current_name.is_some_and(|name| name != input.name) {
                return Err(format!(
                    "workspace member name changed during install for {}",
                    input.path.display()
                ));
            }
            // A copied member's files change without any manifest changing,
            // and a member whose publish directory isn't built yet becomes a
            // copy once it is.
            if store_version.uses_virtual_store()
                && !lpm_workspace::WorkspaceInjection::new(
                    &watch_snapshot.root_package,
                    current_pkg,
                )
                .is_none()
            {
                return Err(format!("injected workspace dep in {}", pkg_path.display()));
            }
            let rel_path = if is_root {
                ".".to_string()
            } else {
                input
                    .path
                    .strip_prefix(root)
                    .map_err(|e| format!("strip_prefix: {e}"))?
                    .to_string_lossy()
                    .into_owned()
            };
            let (lpm_toml_stamp, pnpm_yaml_stamp) = if is_root {
                (None, None)
            } else {
                let lpm_toml = FileStamp::from_optional_path(&input.path.join("lpm.toml"))
                    .ok_or_else(|| format!("lpm.toml stamp error in {}", input.path.display()))?;
                let pnpm_yaml =
                    FileStamp::from_optional_path(&input.path.join("pnpm-workspace.yaml"))
                        .ok_or_else(|| {
                            format!(
                                "pnpm-workspace.yaml stamp error in {}",
                                input.path.display()
                            )
                        })?;
                (lpm_toml, pnpm_yaml)
            };
            let lpm_json_stamp = FileStamp::from_optional_path(&input.path.join("lpm.json"))
                .ok_or_else(|| format!("lpm.json stamp error in {}", input.path.display()))?;
            let nvmrc_stamp = FileStamp::from_optional_path(&input.path.join(".nvmrc"))
                .ok_or_else(|| format!(".nvmrc stamp error in {}", input.path.display()))?;
            let node_version_stamp = FileStamp::from_optional_path(
                &input.path.join(".node-version"),
            )
            .ok_or_else(|| format!(".node-version stamp error in {}", input.path.display()))?;
            if !is_root && lpm_toml_stamp.is_some() {
                lpm_cli_config::project_config::validate_project_toml_dir(input.path)
                    .map_err(|e| format!("invalid lpm.toml in {}: {e}", input.path.display()))?;
            }
            let target_mode = resolution_mode_base
                .resolve_for_member(input.path, Some(current_pkg))
                .map_err(|e| format!("target resolution mode {}: {e}", input.path.display()))?;
            if !is_root
                && (FileStamp::from_optional_path(&input.path.join("lpm.toml"))
                    != Some(lpm_toml_stamp)
                    || FileStamp::from_optional_path(&input.path.join("pnpm-workspace.yaml"))
                        != Some(pnpm_yaml_stamp))
            {
                return Err(format!(
                    "member config changed concurrently while writing sync-noop state for {}",
                    input.path.display()
                ));
            }
            let expected_mode =
                crate::resolution_mode_config::lockfile_resolution_mode(target_mode);
            let importer_key = rel_path.replace('\\', "/");
            let committed_mode = committed_lockfile
                .importers
                .get(&importer_key)
                .and_then(|importer| importer.resolution_mode.as_deref());
            if committed_mode != expected_mode {
                return Err(format!(
                    "target resolution mode for {} changed after lockfile commit",
                    input.path.display()
                ));
            }
            let local_virtual_store_id = if is_root {
                None
            } else {
                read_project_layout_store_id(input.path)
            };
            let (target_linker, _) =
                crate::linker_config::resolve_effective_linker_with_source_and_workspace_root(
                    options
                        .linker_override
                        .or_else(crate::linker_config::current_linker_override),
                    current_pkg,
                    (!is_root).then_some(&watch_snapshot.root_package),
                    &global,
                    true,
                )
                .map_err(|e| format!("target linker {}: {e}", input.path.display()))?;
            let declared_linker = current_pkg.lpm.as_ref().and_then(|l| l.linker.clone());
            let declared_strict_hoist = current_pkg.lpm.as_ref().and_then(|l| l.strict_hoist);
            let declared_virtual_store = current_pkg
                .lpm
                .as_ref()
                .and_then(|l| l.virtual_store.clone());
            let root_declared_strict = watch_snapshot
                .root_package
                .lpm
                .as_ref()
                .and_then(|l| l.strict_hoist);
            let root_declared_virtual_store = watch_snapshot
                .root_package
                .lpm
                .as_ref()
                .and_then(|l| l.virtual_store.as_deref());
            let target_strict_hoist =
                crate::linker_config::resolve_effective_strict_hoist_from_declared(
                    target_linker,
                    crate::linker_config::current_strict_hoist_override(),
                    declared_strict_hoist,
                    (!is_root).then_some(root_declared_strict).flatten(),
                    &global,
                    input.path,
                );
            let target_virtual_store =
                crate::linker_config::resolve_effective_virtual_store_from_declared(
                    target_linker,
                    crate::linker_config::current_virtual_store_override(),
                    declared_virtual_store.as_deref(),
                    (!is_root).then_some(root_declared_virtual_store).flatten(),
                    &global,
                )
                .map_err(|e| format!("target virtual-store {}: {e}", input.path.display()))?;
            let target_nm = input.path.join("node_modules");
            let has_node_modules = target_nm.is_dir();
            let nm_dir_stamp = has_node_modules
                .then(|| NodeModulesDirStamp::from_dir(&target_nm))
                .flatten();
            let local_store_dir_stamp = has_node_modules
                .then(|| watched_store_stamp(&target_nm, target_virtual_store))
                .flatten();
            let manifest_stamp = has_node_modules
                .then(|| capture_target_manifest_stamp(input.path, target_linker))
                .flatten();
            let watched_subdirs = if has_node_modules {
                capture_target_watched_subdirs(input.path, &target_nm, Some(&pkg_content))
            } else {
                Vec::new()
            };
            let target_script_policy =
                crate::script_policy_config::ScriptPolicyConfig::from_lpm_config(
                    current_pkg.lpm.as_ref(),
                )
                .map_err(|e| format!("target script policy {}: {e}", input.path.display()))?;
            let script_policy = RecordedTargetScriptPolicy::from_config(&target_script_policy);
            let target_import_method =
                crate::linker_config::resolve_effective_package_import_method(
                    input.path,
                    &global,
                    Some(&effective_posture),
                )
                .map_err(|e| {
                    format!("target package-import-method {}: {e}", input.path.display())
                })?;
            targets.push(WorkspaceSyncNoopTarget {
                name: input.name.to_string(),
                rel_path,
                kind: input.kind.to_string(),
                pkg_stamp,
                has_node_modules,
                no_dependencies: input.no_dependencies,
                unbuilt_member_bins: lpm_linker::v2::workspace_member_bins_recorded(input.path),
                resolution_mode: crate::resolution_mode_config::lockfile_resolution_mode(
                    target_mode,
                )
                .map(str::to_string),
                lpm_toml_stamp,
                pnpm_yaml_stamp,
                lpm_json_stamp,
                nvmrc_stamp,
                node_version_stamp,
                manifest_name_absent: current_pkg.name.as_deref().is_none_or(str::is_empty),
                local_virtual_store_id,
                linker: target_linker.as_str().to_string(),
                strict_hoist: target_strict_hoist,
                virtual_store: target_virtual_store,
                declared_linker,
                declared_strict_hoist,
                declared_virtual_store,
                react_native_auto_hoisted:
                    crate::linker_config::package_auto_hoists_for_react_native(
                        current_pkg,
                        (!is_root).then_some(&watch_snapshot.root_package),
                    ),
                nm_dir_stamp,
                local_store_dir_stamp,
                manifest_stamp,
                watched_subdirs,
                script_policy,
                package_import_method: Some(target_import_method.as_str().to_string()),
            });
        }

        let canonical = canonical_root(root);
        let strict_hoist = crate::linker_config::resolve_effective_strict_hoist_for_linker(
            linker,
            crate::linker_config::current_strict_hoist_override(),
            Some(&watch_snapshot.root_package),
            &global,
            root,
        );
        let virtual_store = crate::linker_config::resolve_effective_virtual_store_for_linker(
            linker,
            crate::linker_config::current_virtual_store_override(),
            Some(&watch_snapshot.root_package),
            &global,
            root,
        )
        .map_err(|e| format!("root virtual-store {}: {e}", root.display()))?;
        let virtual_store_id = read_project_layout_store_id(root);
        let explicit_cli_linker = options
            .linker_override
            .or_else(crate::linker_config::current_linker_override);
        let linker_override_active = explicit_cli_linker.is_some()
            || crate::linker_config::read_linker_env()
                .ok()
                .flatten()
                .is_some()
            || crate::linker_config::current_strict_hoist_override().is_some()
            || crate::linker_config::current_virtual_store_override().is_some()
            || crate::linker_config::read_virtual_store_env()
                .ok()
                .flatten()
                .is_some();
        let linker_override_base = explicit_cli_linker.and_then(|_| {
            let (root_persistent, _) =
                crate::linker_config::resolve_persistent_linker_with_source_and_workspace_root(
                    &watch_snapshot.root_package,
                    None,
                    &global,
                    true,
                )
                .ok()?;
            let root_declared = watch_snapshot
                .root_package
                .lpm
                .as_ref()
                .and_then(|l| l.linker.as_deref());
            let any_target_differs = root_persistent != linker
                || targets.iter().any(|target| {
                    let is_root = target.rel_path == ".";
                    resolve_target_linker_from_declared(
                        None,
                        None,
                        target.declared_linker.as_deref(),
                        (!is_root).then_some(root_declared).flatten(),
                        &global,
                        target.react_native_auto_hoisted,
                    )
                    .is_none_or(|configured| configured.as_str() != target.linker)
                });
            any_target_differs.then(|| root_persistent.as_str().to_string())
        });
        Ok(WorkspaceSyncNoopState {
            schema: WORKSPACE_SYNC_NOOP_SCHEMA,
            unshared_packages: WorkspaceRecord::of(&canonical, workspace),
            has_shared_global_fallback: has_shared_global_fallback(&canonical),
            root: canonical,
            lockfile_version: lpm_lockfile::LOCKFILE_VERSION,
            bin_shim_format: lpm_linker::BIN_SHIM_FORMAT.to_string(),
            graph_key_schema: lpm_store::v2::GraphKey::SCHEMA_VERSION.to_string(),
            install_script_rules: lpm_security::INSTALL_SCRIPT_RULES.to_string(),
            workspace_link_layout: crate::install_state::WORKSPACE_LINK_LAYOUT.to_string(),
            linker: linker.as_str().to_string(),
            strict_hoist,
            virtual_store,
            virtual_store_id,
            integrity: integrity.as_str().to_string(),
            package_import_method: Some(package_import_method.as_str().to_string()),
            store_version: store_version.to_string(),
            platform,
            auto_install_peers,
            dedupe_peer_dependents,
            block_exotic_subdeps,
            frozen_ok: true,
            routes_fingerprint: routes.routing_fingerprint(),
            release_age_policy_key,
            security_verification_key,
            env_override_recorded,
            unlock_backed,
            global_config_stamp,
            approved_posture_stamp,
            managed_policy_stamp,
            resolution_mode_override_active,
            linker_override_active,
            linker_override_base,
            global_resolution_mode,
            no_engine_strict: options.no_engine_strict,
            has_node_engines,
            dependency_engine_key,
            member_runtime_abi_fingerprint:
                super::linking::workspace_heterogeneous_runtime_abi_fingerprint(root),
            lockfile_stamp,
            pnpm_workspace_yaml,
            yarnrc_yml,
            root_lpm_toml,
            glob_parent_dirs,
            absent_scan_roots,
            skipped_member_symlinks: workspace.skipped_member_symlinks.clone(),
            targets,
        })
    })();

    let state = match state {
        Ok(state) => state,
        Err(reason) => {
            tracing::debug!("skipping workspace sync-noop state: {reason}");
            remove_workspace_sync_noop_state(root);
            return;
        }
    };

    if let Ok(bytes) = serde_json::to_vec(&state) {
        let state_path = workspace_sync_noop_state_path(root);
        if let Some(parent) = state_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Err(error) = lpm_common::write_file_atomic_with_options(
            &state_path,
            &bytes,
            lpm_common::AtomicWriteOptions::new().unix_mode(0o600),
        ) {
            tracing::debug!("failed to write workspace sync-noop state: {error}");
        }
    }
}

pub fn try_workspace_up_to_date(
    workspace_root: &Path,
    pkg_content_opt: Option<&str>,
    mode: &crate::install_state::FastLaneMode,
) -> Result<Option<WorkspaceSyncNoopHit>, LpmError> {
    if std::env::var_os("LPM_TIMING_DETAIL").is_some_and(|value| !value.is_empty()) {
        return Ok(None);
    }
    let Some(pkg_content) = pkg_content_opt else {
        return Ok(None);
    };
    let state_path = workspace_sync_noop_state_path(workspace_root);
    let pre_state_stamp = FileStamp::from_path(&state_path);
    let Ok(raw_state) =
        lpm_common::read_file_capped(&state_path, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
    else {
        return Ok(None);
    };
    let Ok(mut state) = serde_json::from_slice::<WorkspaceSyncNoopState>(&raw_state) else {
        return Ok(None);
    };
    let pre_security_stamps = capture_security_policy_file_stamps();
    if state.schema != WORKSPACE_SYNC_NOOP_SCHEMA
        || state.lockfile_version != lpm_lockfile::LOCKFILE_VERSION
        || state.bin_shim_format != lpm_linker::BIN_SHIM_FORMAT
        || state.graph_key_schema != lpm_store::v2::GraphKey::SCHEMA_VERSION
        || state.install_script_rules != lpm_security::INSTALL_SCRIPT_RULES
        || state.workspace_link_layout != crate::install_state::WORKSPACE_LINK_LAYOUT
        || state.targets.is_empty()
    {
        return Ok(None);
    }
    if state.no_engine_strict && !mode.no_engine_strict {
        return Ok(None);
    }

    let lock_path = workspace_root.join(lpm_lockfile::LOCKFILE_NAME);
    if FileStamp::from_path(&lock_path) != Some(state.lockfile_stamp) {
        return Ok(None);
    }
    let Some(current_pnpm_yaml) =
        FileStamp::from_optional_path(&workspace_root.join("pnpm-workspace.yaml"))
    else {
        return Ok(None);
    };
    if current_pnpm_yaml != state.pnpm_workspace_yaml {
        return Ok(None);
    }
    let Some(current_yarnrc_yml) =
        FileStamp::from_optional_path(&workspace_root.join(".yarnrc.yml"))
    else {
        return Ok(None);
    };
    if current_yarnrc_yml != state.yarnrc_yml {
        return Ok(None);
    }
    let Some(current_root_lpm_toml) =
        FileStamp::from_optional_path(&workspace_root.join("lpm.toml"))
    else {
        return Ok(None);
    };
    if current_root_lpm_toml != state.root_lpm_toml {
        return Ok(None);
    }
    if current_root_lpm_toml.is_some() {
        lpm_cli_config::project_config::validate_project_toml_dir(workspace_root)?;
    }
    for dir_stamp in &state.glob_parent_dirs {
        if DirStamp::from_path(workspace_root, Path::new(&dir_stamp.rel_path)).as_ref()
            != Some(dir_stamp)
        {
            return Ok(None);
        }
    }
    for absent_rel in &state.absent_scan_roots {
        if !absent_scan_root_is_missing(workspace_root, absent_rel) {
            return Ok(None);
        }
    }
    if !skipped_member_symlinks_unchanged(workspace_root, &state.skipped_member_symlinks) {
        return Ok(None);
    }

    let package_json = lpm_common::strip_utf8_bom_str(pkg_content);
    let Ok(package) = serde_json::from_str::<lpm_workspace::PackageJson>(package_json) else {
        return Ok(None);
    };
    if !package.invalid_dependency_specs.is_empty() {
        return Ok(None);
    }
    if state.root != canonical_root(workspace_root)
        || !state.unshared_packages.is_current(&state.root, &package)
    {
        return Ok(None);
    }
    let root_lifecycle = crate::commands::root_lifecycle::RootProjectLifecycle::from_package(
        workspace_root,
        &package,
    );
    if crate::install_recovery::pending(workspace_root)
        || workspace_root.join("Package.swift").exists()
        || workspace_root
            .join(lpm_lockfile::OBSOLETE_BINARY_LOCKFILE_NAME)
            .exists()
        || root_lifecycle.has_dev_preinstall()
    {
        return Ok(None);
    }
    struct TargetStampRefresh {
        idx: usize,
        nm_dir_stamp: Option<NodeModulesDirStamp>,
        local_store_dir_stamp: Option<NodeModulesDirStamp>,
        manifest_stamp: Option<ManifestFileStamp>,
        watched_subdirs: Vec<WatchedSubdirStamp>,
    }

    let now_duration = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok();
    let now_wall = now_duration.and_then(|dur| {
        i64::try_from(dur.as_secs())
            .ok()
            .map(|s| (s, dur.subsec_nanos()))
    });
    let now_ns = now_duration.and_then(|dur| u64::try_from(dur.as_nanos()).ok());
    let wall_past_state = match (now_wall, pre_state_stamp) {
        (Some((now_sec, now_nsec)), Some(ss)) => {
            (now_sec, now_nsec) > (ss.mtime_sec, ss.mtime_nsec)
        }
        _ => false,
    };

    let store_version = lpm_store::StoreVersion::from_env();
    let mut root_store_changed = false;
    let mut target_stamps_to_refresh: Vec<TargetStampRefresh> = Vec::new();
    for (idx, target) in state.targets.iter().enumerate() {
        let target_dir = if target.rel_path == "." {
            workspace_root.to_path_buf()
        } else {
            workspace_root.join(&target.rel_path)
        };
        if FileStamp::from_path(&target_dir.join("package.json")) != Some(target.pkg_stamp)
            || crate::install_recovery::pending(&target_dir)
            || target_dir.join("Package.swift").exists()
            || (target.rel_path != "."
                && target.local_virtual_store_id.is_some()
                && (read_project_layout_store_id(&target_dir) != target.local_virtual_store_id
                    || workspace_root_lacks_modules_yaml(
                        workspace_root,
                        target.local_virtual_store_id.as_deref(),
                    )))
            || (target.unbuilt_member_bins
                && !lpm_linker::v2::workspace_member_bins_ready(&target_dir))
        {
            return Ok(None);
        }
        if target.has_node_modules {
            let target_nm = target_dir.join("node_modules");
            let Some(cur_nm_stamp) = NodeModulesDirStamp::from_dir(&target_nm) else {
                return Ok(None);
            };
            if store_version.uses_virtual_store()
                && crate::install_state::owned_package_symlinks_broken(&target_nm)
            {
                return Ok(None);
            }
            let nm_changed = target.nm_dir_stamp != Some(cur_nm_stamp);
            let nm_same_tick = pre_state_stamp
                .is_none_or(|state_stamp| !cur_nm_stamp.is_strictly_older_than(state_stamp));
            if (nm_changed || nm_same_tick)
                && lpm_linker::v2::detect_foreign_package_manager(&target_dir).is_some()
            {
                return Ok(None);
            }
            let mut manifest_metadata_drifted = false;
            let mut refreshed_manifest_stamp: Option<ManifestFileStamp> = None;
            if let Some(ref rec_manifest) = target.manifest_stamp {
                let target_linker = lpm_linker::LinkerMode::parse_str(&target.linker)
                    .unwrap_or(lpm_linker::LinkerMode::Linked);
                match crate::install_state::check_ownership_manifest_stamp(
                    &target_dir,
                    target_linker,
                    &rec_manifest.to_ownership_stamp(),
                ) {
                    crate::install_state::ManifestStampCheck::Unchanged => {}
                    crate::install_state::ManifestStampCheck::MetadataOnlyDrift(refreshed) => {
                        manifest_metadata_drifted = true;
                        refreshed_manifest_stamp =
                            Some(ManifestFileStamp::from_ownership_stamp(refreshed));
                    }
                    crate::install_state::ManifestStampCheck::TamperedOrMissing => {
                        return Ok(None);
                    }
                }
            }
            let (cur_store_stamp, store_changed, store_same_tick) =
                if let Some(rec_store) = target.local_store_dir_stamp {
                    let cur = watched_store_stamp(&target_nm, target.virtual_store);
                    (
                        cur,
                        cur != Some(rec_store),
                        cur.is_some_and(|st| {
                            pre_state_stamp
                                .is_none_or(|state_stamp| !st.is_strictly_older_than(state_stamp))
                        }),
                    )
                } else {
                    (None, false, false)
                };
            let subdirs_check = check_watched_subdirs(
                &target_nm,
                &target.watched_subdirs,
                pre_state_stamp,
                now_wall,
            );
            let manifest_not_future = refreshed_manifest_stamp
                .as_ref()
                .is_none_or(|ms| now_ns.is_some_and(|n| ms.mtime_ns <= n));
            let stamps_not_future = now_wall.is_some_and(|(now_sec, now_nsec)| {
                cur_nm_stamp.is_at_or_before_wall_clock(now_sec, now_nsec)
                    && cur_store_stamp
                        .is_none_or(|st| st.is_at_or_before_wall_clock(now_sec, now_nsec))
                    && subdirs_check.all_at_or_before_now
                    && manifest_not_future
            });
            let needs_target_check = nm_changed
                || nm_same_tick
                || manifest_metadata_drifted
                || subdirs_check.changed
                || subdirs_check.same_tick
                || ((store_changed || store_same_tick) && target.has_own_store());
            let needs_target_refresh = stamps_not_future
                && (nm_changed
                    || manifest_metadata_drifted
                    || (store_changed && target.has_own_store())
                    || subdirs_check.changed
                    || ((nm_same_tick
                        || subdirs_check.same_tick
                        || (store_same_tick && target.has_own_store()))
                        && wall_past_state));
            let pre_check_subdirs = (needs_target_refresh
                || ((store_changed || store_same_tick)
                    && !target.has_own_store()
                    && stamps_not_future))
                .then(|| {
                    capture_target_watched_subdirs(
                        &target_dir,
                        &target_nm,
                        (target.rel_path == ".").then_some(package_json),
                    )
                })
                .filter(|subdirs| {
                    now_wall.is_some_and(|(now_sec, now_nsec)| {
                        subdirs
                            .iter()
                            .all(|s| s.stamp.is_at_or_before_wall_clock(now_sec, now_nsec))
                    })
                });
            if needs_target_check {
                if !crate::install_state::node_modules_entries_intact_after_cache_write(
                    &target_dir,
                    &target_nm,
                    None,
                ) {
                    return Ok(None);
                }
                if needs_target_refresh && let Some(fresh_subdirs) = pre_check_subdirs.clone() {
                    target_stamps_to_refresh.push(TargetStampRefresh {
                        idx,
                        nm_dir_stamp: Some(cur_nm_stamp),
                        local_store_dir_stamp: cur_store_stamp,
                        manifest_stamp: refreshed_manifest_stamp.clone(),
                        watched_subdirs: fresh_subdirs,
                    });
                }
            }
            if (store_changed || store_same_tick) && !target.has_own_store() {
                root_store_changed = true;
                let should_refresh_root =
                    stamps_not_future && (store_changed || (store_same_tick && wall_past_state));
                if should_refresh_root
                    && !target_stamps_to_refresh
                        .iter()
                        .any(|entry| entry.idx == idx)
                    && let Some(fresh_subdirs) = pre_check_subdirs
                {
                    target_stamps_to_refresh.push(TargetStampRefresh {
                        idx,
                        nm_dir_stamp: Some(cur_nm_stamp),
                        local_store_dir_stamp: cur_store_stamp,
                        manifest_stamp: refreshed_manifest_stamp,
                        watched_subdirs: fresh_subdirs,
                    });
                }
            }
        } else {
            let target_nm = target_dir.join("node_modules");
            if target_nm.symlink_metadata().is_ok()
                && lpm_linker::v2::detect_foreign_package_manager(&target_dir).is_some()
            {
                return Ok(None);
            }
        }
        let Some(lpm_json_stamp) = FileStamp::from_optional_path(&target_dir.join("lpm.json"))
        else {
            return Ok(None);
        };
        let Some(nvmrc_stamp) = FileStamp::from_optional_path(&target_dir.join(".nvmrc")) else {
            return Ok(None);
        };
        let Some(node_version_stamp) =
            FileStamp::from_optional_path(&target_dir.join(".node-version"))
        else {
            return Ok(None);
        };
        if lpm_json_stamp != target.lpm_json_stamp
            || nvmrc_stamp != target.nvmrc_stamp
            || node_version_stamp != target.node_version_stamp
        {
            return Ok(None);
        }
        if target.rel_path != "." {
            let Some(lpm_toml_stamp) = FileStamp::from_optional_path(&target_dir.join("lpm.toml"))
            else {
                return Ok(None);
            };
            let Some(pnpm_yaml_stamp) =
                FileStamp::from_optional_path(&target_dir.join("pnpm-workspace.yaml"))
            else {
                return Ok(None);
            };
            if lpm_toml_stamp != target.lpm_toml_stamp || pnpm_yaml_stamp != target.pnpm_yaml_stamp
            {
                return Ok(None);
            }
        }
    }
    if (state.has_shared_global_fallback && !has_shared_global_fallback(workspace_root))
        || (root_store_changed
            && !verify_workspace_shared_store_intact(workspace_root, &state.targets))
    {
        return Ok(None);
    }

    let json_output = mode.json;
    let suppression_warnings = crate::security_floor::defer_suppression_warnings();
    let global = lpm_cli_config::GlobalConfig::load_checked()?;
    if crate::install_state::effective_audit_after_install(mode.no_audit_after_install, &global) {
        return Ok(None);
    }
    let root_script_policy_cfg =
        crate::script_policy_config::ScriptPolicyConfig::from_lpm_config(package.lpm.as_ref())?;
    if state.targets.iter().any(|target| {
        if target.rel_path == "." {
            crate::install_state::has_actionable_pending_blocked_scripts(
                workspace_root,
                Some(&package),
                None,
                &root_script_policy_cfg,
                false,
                &global,
            )
        } else {
            let member_policy_cfg = target
                .script_policy
                .as_ref()
                .map(RecordedTargetScriptPolicy::to_config)
                .unwrap_or_default();
            crate::install_state::has_actionable_pending_blocked_scripts(
                &workspace_root.join(&target.rel_path),
                None,
                None,
                &member_policy_cfg,
                false,
                &global,
            )
        }
    }) {
        return Ok(None);
    }
    crate::npm_firewall_config::config_policy_profile(&global)?;
    crate::lpm_insights_config::read_fetch_lpm_security_insights(&global)?;
    let effective_posture = crate::security_approval::load_effective_authorized_posture()?;
    super::socket_firewall::SocketFirewall::authorize_with_effective(
        &effective_posture,
        &global,
        workspace_root,
        json_output,
    )?;
    crate::trust_policy_config::authorize_runtime_trust_policy_config_with_effective(
        &effective_posture,
        &global,
        workspace_root,
        json_output,
    )?;
    let security_verification_freshness =
        crate::install_state::resolve_security_verification_freshness(
            &effective_posture,
            &global,
            workspace_root,
            json_output,
        )?;
    if !crate::install_state::security_verification_freshness_matches(
        state.security_verification_key.as_deref(),
        &security_verification_freshness,
    ) {
        return Ok(None);
    }
    if state.unlock_backed || security_verification_freshness.unlock_backed {
        let unlocks_cache = crate::trust_policy_config::ReadonlyUnlockCache::new();
        for target in &state.targets {
            if target.rel_path != "." {
                let target_dir = workspace_root.join(&target.rel_path);
                let Ok(target_freshness) =
                    crate::install_state::resolve_security_verification_freshness_readonly_with_effective_and_unlocks(
                        &effective_posture,
                        &global,
                        Some(&target_dir),
                        &unlocks_cache,
                    )
                else {
                    return Ok(None);
                };
                if !crate::install_state::security_verification_freshness_matches(
                    state.security_verification_key.as_deref(),
                    &target_freshness,
                ) {
                    return Ok(None);
                }
            }
        }
    }
    let block_exotic_subdeps =
        crate::exotic_subdeps_config::resolve_runtime_block_exotic_subdeps_with_effective(
            &effective_posture,
            &global,
            workspace_root,
            json_output,
        )?;
    if state.block_exotic_subdeps != block_exotic_subdeps {
        return Ok(None);
    }
    if super::peer::resolve_strict_peer_dependencies(None, &package, &global) {
        return Ok(None);
    }
    if crate::source_analysis_config::resolve_install_time_source_analysis_with_effective(
        &effective_posture,
        &global,
        workspace_root,
        json_output,
    )? {
        return Ok(None);
    }
    let effective_cli_linker = mode
        .linker
        .or_else(crate::linker_config::current_linker_override);
    let (linker, _) = crate::linker_config::resolve_effective_linker_with_source_and_workspace(
        effective_cli_linker,
        &package,
        &global,
        true,
    )
    .map_err(LpmError::Config)?;
    crate::linker_config::validate_linker_strict_hoist_combination(
        linker,
        crate::linker_config::current_strict_hoist_override(),
        Some(&package),
    )
    .map_err(LpmError::Config)?;
    crate::linker_config::validate_linker_virtual_store_combination(
        linker,
        crate::linker_config::current_virtual_store_override(),
        Some(&package),
    )
    .map_err(LpmError::Config)?;
    let virtual_store = crate::linker_config::resolve_effective_virtual_store_for_linker(
        linker,
        crate::linker_config::current_virtual_store_override(),
        Some(&package),
        &global,
        workspace_root,
    )
    .map_err(LpmError::Config)?;
    let integrity = lpm_cli_config::resolve_object_integrity_policy(&global)?;
    let package_import_method = crate::linker_config::resolve_effective_package_import_method(
        workspace_root,
        &global,
        Some(&effective_posture),
    )?;
    let recorded_import_method = state
        .package_import_method
        .as_deref()
        .unwrap_or(lpm_common::PackageImportMethod::Auto.as_str());
    let platform = current_platform_key();
    let auto_install_peers = super::setup::resolve_auto_install_peers(&package, &global);
    let dedupe_peer_dependents = super::setup::resolve_dedupe_peer_dependents(
        workspace_root,
        Some(&package),
        Some(&package),
        &global,
    );
    let strict_hoist = crate::linker_config::resolve_effective_strict_hoist_for_linker(
        linker,
        crate::linker_config::current_strict_hoist_override(),
        Some(&package),
        &global,
        workspace_root,
    );
    let current_virtual_store_id = read_project_layout_store_id(workspace_root);
    if linker.as_str() != state.linker
        || strict_hoist != state.strict_hoist
        || virtual_store != state.virtual_store
        || current_virtual_store_id != state.virtual_store_id
        || integrity.as_str() != state.integrity
        || package_import_method.as_str() != recorded_import_method
        || store_version.to_string() != state.store_version
        || platform != state.platform
        || auto_install_peers != state.auto_install_peers
        || dedupe_peer_dependents != state.dedupe_peer_dependents
        || !workspace_targets_linker_matches(
            workspace_root,
            &package,
            &global,
            effective_cli_linker,
            &state,
        )
        || !workspace_targets_import_method_matches(
            workspace_root,
            &global,
            Some(&effective_posture),
            package_import_method,
            &state,
        )
    {
        return Ok(None);
    }

    let frozen = match mode.frozen_lockfile {
        super::FrozenLockfileMode::Always => true,
        super::FrozenLockfileMode::Never => false,
        super::FrozenLockfileMode::Auto => super::install_running_in_ci(),
    };
    if frozen && !state.frozen_ok {
        return Ok(None);
    }

    let routes =
        lpm_registry::RouteTable::from_env_and_filesystem_with_lpm_registry(workspace_root, None)?;
    if routes.routing_fingerprint() != state.routes_fingerprint {
        return Ok(None);
    }

    super::host::install_host()
        .ensure_no_pending_release_transaction_for_install(workspace_root, false)?;
    super::validation::validate_project_layout(workspace_root)?;
    super::setup::check_project_policy(
        &global,
        workspace_root,
        workspace_root,
        None,
        &workspace_root.join("package.json"),
        &package,
        json_output,
    )?;

    let cli_min_age = match mode.min_release_age.as_deref() {
        Some(raw) => match crate::release_age_config::parse_duration(raw) {
            Ok(secs) => Some(secs),
            Err(_) => return Ok(None),
        },
        None => None,
    };
    let cli_excludes = if mode.min_release_age_exclude.is_empty() {
        Vec::new()
    } else {
        match crate::release_age_config::validate_release_age_excludes(
            "--min-release-age-exclude",
            &mode.min_release_age_exclude,
        ) {
            Ok(excludes) => excludes,
            Err(_) => return Ok(None),
        }
    };
    let resolved_age =
        crate::release_age_config::ReleaseAgeResolver::resolve_config_for_locked_versions(
            &global,
            Some(&package),
            workspace_root,
            cli_min_age,
            &cli_excludes,
            json_output,
        )?;
    let Ok(env_resolution_mode) = crate::resolution_mode_config::read_resolution_mode_env() else {
        return Ok(None);
    };
    let Ok(global_resolution_mode) =
        crate::resolution_mode_config::read_resolution_mode_from_global(Some(&global))
    else {
        return Ok(None);
    };
    let global_resolution_mode_str = global_resolution_mode.map(|mode| mode.as_str());
    let resolution_mode = if state.resolution_mode_override_active
        || mode.resolution_mode.is_some()
        || env_resolution_mode.is_some()
        || global_resolution_mode_str != state.global_resolution_mode.as_deref()
    {
        let Ok(mode_base) = crate::resolution_mode_config::WorkspaceResolutionModeBase::load(
            workspace_root,
            Some(&package),
            mode.resolution_mode,
            Some(&global),
        ) else {
            return Ok(None);
        };
        for target in &state.targets {
            let target_dir = if target.rel_path == "." {
                workspace_root.to_path_buf()
            } else {
                workspace_root.join(&target.rel_path)
            };
            let target_pkg = (target.rel_path == ".").then_some(&package);
            let Ok(effective) = mode_base.resolve_for_member(&target_dir, target_pkg) else {
                return Ok(None);
            };
            if crate::resolution_mode_config::lockfile_resolution_mode(effective)
                != target.resolution_mode.as_deref()
            {
                return Ok(None);
            }
        }
        mode_base.root_resolution_mode()
    } else if state
        .release_age_policy_key
        .as_deref()
        .is_some_and(|key| key.contains("mode:lowest-direct"))
    {
        lpm_resolver::ResolutionMode::LowestDirect
    } else {
        lpm_resolver::ResolutionMode::Highest
    };
    let before_cutoff_nanos = match mode.before.as_deref() {
        Some(raw) => match crate::before_config::resolve_before_cutoff_nanos(Some(raw)) {
            Ok(cutoff) => cutoff,
            Err(_) => return Ok(None),
        },
        None => crate::before_config::read_before_env()?,
    };
    let current_release_age_key = crate::install_state::release_age_freshness_key(
        resolved_age.minimum_release_age_secs,
        resolved_age.checks_locked_versions,
        &resolved_age.minimum_release_age_exclude,
        &resolved_age.allow_unverifiable_registries,
        false,
        resolution_mode,
        before_cutoff_nanos,
    );
    if (current_release_age_key.is_some()
        || state
            .release_age_policy_key
            .as_deref()
            .is_some_and(|key| key.contains("mode:")))
        && current_release_age_key != state.release_age_policy_key
    {
        return Ok(None);
    }

    let extensions = super::policy_extensions::load_policy_extension_configs(&global)?;
    let importers: Vec<std::path::PathBuf> = state
        .targets
        .iter()
        .map(|target| {
            if target.rel_path == "." {
                workspace_root.to_path_buf()
            } else {
                workspace_root.join(&target.rel_path)
            }
        })
        .collect();
    let skills_ready =
        mode.no_skills || skills_ready(workspace_root, package_json, &global, &importers);
    if !extensions.is_empty() || !skills_ready {
        return Ok(None);
    }

    let engine_policy =
        crate::engine_check::prepare_dependency_policy_for_standalone_root_with_routes(
            workspace_root,
            &package,
            &global,
            &routes,
            mode.no_engine_strict,
            json_output,
            crate::engine_check::NodeVersionReuse::recorded(None),
        )?;
    if state.dependency_engine_key != "none"
        && !state
            .dependency_engine_key
            .starts_with(engine_policy.freshness_prefix())
    {
        return Ok(None);
    }
    let current_engine_key = engine_policy.freshness_key_from_flags(true, state.has_node_engines);
    if current_engine_key != state.dependency_engine_key {
        return Ok(None);
    }
    if state.member_runtime_abi_fingerprint.is_some()
        || super::linking::any_member_abi_override_env_is_set()
    {
        let member_dirs: Vec<std::path::PathBuf> = state
            .targets
            .iter()
            .filter(|t| t.rel_path != ".")
            .map(|t| workspace_root.join(&t.rel_path))
            .collect();
        if super::linking::workspace_heterogeneous_runtime_abi_fingerprint_for_dirs(
            workspace_root,
            &member_dirs,
        ) != state.member_runtime_abi_fingerprint
        {
            return Ok(None);
        }
    }

    if root_lifecycle.has_scripts() {
        let Some(runtime_hint) = crate::commands::run::try_prepare_root_lifecycle_runtime_sync(
            workspace_root,
            json_output,
            mode.no_engine_strict,
        )?
        else {
            return Ok(None);
        };
        suppression_warnings.flush(json_output);
        root_lifecycle.run_after_successful_install_with_runtime(
            workspace_root,
            json_output,
            &runtime_hint,
        )?;
    } else {
        suppression_warnings.flush(json_output);
    }
    let should_refresh_security_stamps =
        !crate::install_state::security_verification_env_override_active()
            && !state.env_override_recorded
            && !state.unlock_backed
            && !security_verification_freshness.unlock_backed
            && mode.min_release_age.is_none()
            && mode.min_release_age_exclude.is_empty()
            && pre_security_stamps.is_some_and(|pre_stamps| {
                capture_security_policy_file_stamps() == Some(pre_stamps)
                    && (state.global_config_stamp != pre_stamps.0
                        || state.approved_posture_stamp != pre_stamps.1
                        || state.managed_policy_stamp != pre_stamps.2)
            });
    if (should_refresh_security_stamps || !target_stamps_to_refresh.is_empty())
        && pre_state_stamp.is_some()
    {
        let already_holds_lock =
            crate::install::workspace_lockfile::current_task_holds_install_lock_for(workspace_root);
        let _guard = if already_holds_lock {
            None
        } else {
            match lpm_common::try_acquire_exclusive_lock(lpm_common::project_install_lock(
                workspace_root,
            )) {
                Ok(Some(guard)) => Some(guard),
                _ => {
                    target_stamps_to_refresh.clear();
                    None
                }
            }
        };
        let lock_ok = already_holds_lock || _guard.is_some();
        if lock_ok && FileStamp::from_path(&state_path) == pre_state_stamp {
            if should_refresh_security_stamps && let Some(pre_stamps) = pre_security_stamps {
                state.global_config_stamp = pre_stamps.0;
                state.approved_posture_stamp = pre_stamps.1;
                state.managed_policy_stamp = pre_stamps.2;
            }
            for refresh in target_stamps_to_refresh {
                if let Some(target) = state.targets.get_mut(refresh.idx) {
                    target.nm_dir_stamp = refresh.nm_dir_stamp;
                    target.local_store_dir_stamp = refresh.local_store_dir_stamp;
                    if let Some(manifest_stamp) = refresh.manifest_stamp {
                        target.manifest_stamp = Some(manifest_stamp);
                    }
                    target.watched_subdirs = refresh.watched_subdirs;
                }
            }
            if let Ok(bytes) = serde_json::to_vec(&state) {
                let _ = lpm_common::write_file_atomic_with_options(
                    &state_path,
                    &bytes,
                    lpm_common::AtomicWriteOptions::new().unix_mode(0o600),
                );
            }
        }
    }
    // Auto-clean stale legacy project self-links on workspace up-to-date hits.
    // Probes `node_modules/<name>` with a single `lstat` first so warm hits
    // without self-links pay zero extra manifest reads.
    for target in &state.targets {
        if target.manifest_name_absent || !lpm_common::is_safe_node_modules_entry_name(&target.name)
        {
            continue;
        }
        let target_dir = if target.rel_path == "." {
            workspace_root.to_path_buf()
        } else {
            workspace_root.join(&target.rel_path)
        };
        let candidate = target_dir.join("node_modules").join(&target.name);
        if candidate
            .symlink_metadata()
            .is_ok_and(|meta| lpm_common::is_symlink_or_junction(&meta))
        {
            if target.rel_path == "." {
                crate::install_state::cleanup_stale_self_link_on_up_to_date(&target_dir, &package);
            } else if let Ok(member_pkg) =
                lpm_workspace::read_package_json(&target_dir.join("package.json"))
            {
                crate::install_state::cleanup_stale_self_link_on_up_to_date(
                    &target_dir,
                    &member_pkg,
                );
            }
        }
    }
    let allow_lockfile_sync = !frozen && !super::install_running_in_ci();
    if allow_lockfile_sync
        && let Err(err) =
            super::lockfile::sync_locked_runtimes_in_existing_lockfile(workspace_root, true)
        && super::lockfile::is_runtime_checksum_conflict_error(&err)
    {
        return Err(err);
    }
    Ok(Some(WorkspaceSyncNoopHit {
        targets: state.targets,
        skipped_member_symlinks: state.skipped_member_symlinks,
    }))
}

pub fn emit_workspace_sync_noop_report(
    workspace_root: &Path,
    hit: &WorkspaceSyncNoopHit,
    mode: &crate::install_state::FastLaneMode,
    elapsed_ms: u64,
    root_package_json: Option<&str>,
) {
    super::workspace::emit_skipped_member_symlink_warnings(&hit.skipped_member_symlinks, mode.json);
    if super::is_node_env_production() {
        let root_selected = hit.targets.iter().any(|target| target.rel_path == ".");
        let root_has_dev_deps = root_selected
            && root_package_json.is_some_and(super::manifest_content_has_dev_dependencies);
        let workspace_has_dev_dependencies = root_has_dev_deps
            || hit.targets.iter().any(|target| {
                if target.rel_path == "." && root_package_json.is_some() {
                    return false;
                }
                let manifest_path = if target.rel_path == "." {
                    workspace_root.join("package.json")
                } else {
                    workspace_root.join(&target.rel_path).join("package.json")
                };
                lpm_common::read_text_regular_file_capped_with_metadata(
                    &manifest_path,
                    lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
                )
                .ok()
                .is_some_and(|(content, _)| super::manifest_content_has_dev_dependencies(&content))
            });
        super::maybe_warn_node_env_production_ignored(
            super::InstallOmitPolicy::default(),
            workspace_has_dev_dependencies,
            mode.json,
        );
    }
    if mode.json {
        let timing_requested = crate::json_contract::install_timing_requested(mode.timing);
        let root_override_warnings = {
            let owned_root_json;
            let raw_root_json = match root_package_json {
                Some(content) => Some(content),
                None => {
                    owned_root_json = lpm_common::read_text_regular_file_capped_with_metadata(
                        &workspace_root.join("package.json"),
                        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
                    )
                    .ok()
                    .map(|(content, _)| content);
                    owned_root_json.as_deref()
                }
            };
            match raw_root_json {
                Some(content)
                    if content.contains("\"resolutions\"") || content.contains("\"overrides\"") =>
                {
                    serde_json::from_str::<lpm_workspace::PackageJson>(
                        lpm_common::strip_utf8_bom_str(content),
                    )
                    .ok()
                    .map(|root_pkg| {
                        super::lockfile::collect_unsupported_override_warnings_for_manifest_with_lazy_workspace(
                            &root_pkg,
                            Some(&root_pkg),
                            workspace_root,
                        )
                    })
                    .unwrap_or_default()
                }
                _ => Vec::new(),
            }
        };
        let targets: Vec<serde_json::Value> = hit
            .targets
            .iter()
            .map(|target| {
                let target_path = if target.rel_path == "." {
                    workspace_root.to_path_buf()
                } else {
                    workspace_root.join(&target.rel_path)
                };
                let mut entry = serde_json::json!({
                    "name": target.name,
                    "path": target_path.display().to_string(),
                    "kind": target.kind,
                    "status": "success",
                    "duration_ms": 0,
                    "up_to_date": true,
                });
                if target.no_dependencies {
                    entry["no_dependencies"] = serde_json::json!(true);
                }
                if !root_override_warnings.is_empty() {
                    entry["warnings"] = serde_json::json!(&root_override_warnings);
                }
                entry
            })
            .collect();
        let mut report = serde_json::json!({
            "schema_version": crate::json_contract::INSTALL_JSON_SCHEMA_VERSION,
            "success": true,
            "recursive": true,
            "workspace_root": workspace_root.display().to_string(),
            "duration_ms": elapsed_ms,
            "up_to_date": true,
            "targets": targets,
            "summary": {
                "total": hit.targets.len(),
                "succeeded": hit.targets.len(),
                "failed": 0,
            },
            "counts": {
                "scope": "recursive_command",
                "aggregation": "sum_of_target_observations",
                "work_is_cumulative": true,
                "resolved_package_row_count": 0,
                "authoritative_fetch_candidate_count": 0,
                "store_reuse_observation_count": 0,
                "store_reuse_may_include_same_command_population": true,
                "linker_entry_created_count": 0,
                "linker_entry_reused_count": 0,
                "project_root_symlink_created_count": 0,
                "bin_link_created_count": 0,
            },
        });
        if timing_requested {
            report["timing"] = serde_json::json!({
                "scope": "recursive_command",
                "work_is_cumulative": true,
                "phase_aggregation": "sum_of_target_wall_clock",
                "resolve_ms": 0,
                "fetch_ms": 0,
                "link_ms": 0,
                "total_ms": elapsed_ms,
                "workspace_union": {
                    "scope": "recursive_command",
                    "aggregation": "sum_of_union_groups",
                    "importer_count": 0,
                    "eligible_importer_count": 0,
                    "projected_importer_count": 0,
                    "isolated_importer_count": 0,
                    "expansion_pass_count": 0,
                    "expansion_capped": false,
                    "isolated_importer_reasons": {
                        "root_specifier_count": 0,
                        "release_age_policy_count": 0,
                        "projection_count": 0,
                        "ambient_peer_cap_count": 0,
                        "ambient_peer_stalled_count": 0,
                    },
                },
                "waterfall": {
                    "total_ms": elapsed_ms,
                },
                "wait": {
                    "aggregation": "sum_of_target_wall_clock",
                    "target_materialization_sum_ms": 0,
                    "target_commit_sum_ms": 0,
                },
                "work": {
                    "target_resolve_sum_ms": 0,
                    "target_post_resolve_sum_ms": 0,
                    "target_fetch_sum_ms": 0,
                    "target_link_sum_ms": 0,
                },
            });
        }
        super::report_capture::attach_security_warnings(&mut report);
        if !root_override_warnings.is_empty() {
            if let Some(arr) = report
                .get_mut("warnings")
                .and_then(serde_json::Value::as_array_mut)
            {
                for warning in root_override_warnings {
                    arr.push(serde_json::Value::String(warning));
                }
            } else {
                report["warnings"] = serde_json::json!(root_override_warnings);
            }
        }
        super::report_capture::attach_pending_structured_warnings(&mut report);
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        let _ = crate::security_approval::take_security_warnings();
        crate::output::success(&format!(
            "Installed {} workspace package{} in {elapsed_ms}ms",
            hit.targets.len(),
            if hit.targets.len() == 1 { "" } else { "s" },
        ));
    }
}

#[cfg(test)]
fn lockfile_contains_lpm_package(project_dir: &Path) -> bool {
    lpm_lockfile::Lockfile::read_for_project(project_dir)
        .map_or(true, |project| requires_install_access(&project.lockfile))
}

/// Whether the project's skills need no work, as the full install would
/// find: the full install materializes the skills of the project and of
/// each importer it installs. A workspace answers here only for a lockfile
/// without LPM.dev packages, so its members have no direct LPM.dev
/// dependency to materialize, and their manifests needn't be read. A skill
/// setting this can't read counts as work: the full install then reports
/// it, so the fast lane never decides differently.
fn skills_ready(
    project_dir: &Path,
    package_json: &str,
    global: &lpm_cli_config::GlobalConfig,
    importers: &[std::path::PathBuf],
) -> bool {
    super::host::install_host().skills_ready_for_sync_noop(
        project_dir,
        package_json,
        global,
        importers,
    )
}

#[cfg(test)]
mod tests {
    use super::lockfile_contains_lpm_package;

    fn lockfile_with_packages(names: &[&str]) -> lpm_lockfile::Lockfile {
        let mut lockfile = lpm_lockfile::Lockfile::new();
        lockfile.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION_WITH_STRUCTURED_PEERS;
        for name in names {
            lockfile.add_package(lpm_lockfile::LockedPackage {
                instance_id: None,
                dependency_targets: std::collections::BTreeMap::new(),
                peer_targets: std::collections::BTreeMap::new(),
                name: (*name).to_string(),
                version: "1.0.0".to_string(),
                ..lpm_lockfile::LockedPackage::default()
            });
        }
        lockfile
    }

    #[test]
    fn npm_only_toml_lockfile_allows_synchronous_fast_lane() {
        let directory = tempfile::tempdir().unwrap();
        lockfile_with_packages(&["react", "@types/node"])
            .write_to_file(&directory.path().join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        assert!(!lockfile_contains_lpm_package(directory.path()));
    }

    #[test]
    fn lpm_package_in_toml_lockfile_requires_install_pipeline() {
        let directory = tempfile::tempdir().unwrap();
        lockfile_with_packages(&["react", "@lpm.dev/alice.alpha"])
            .write_to_file(&directory.path().join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        assert!(lockfile_contains_lpm_package(directory.path()));
    }

    #[test]
    fn leftover_binary_lockfile_cannot_hide_lpm_package_from_the_lockfile() {
        let directory = tempfile::tempdir().unwrap();
        lockfile_with_packages(&["react", "@lpm.dev/alice.alpha"])
            .write_to_file(&directory.path().join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();
        std::fs::write(
            directory
                .path()
                .join(lpm_lockfile::OBSOLETE_BINARY_LOCKFILE_NAME),
            b"LPMB lists only react",
        )
        .unwrap();

        assert!(lockfile_contains_lpm_package(directory.path()));
    }

    #[test]
    fn unreadable_lockfile_requires_install_pipeline() {
        let directory = tempfile::tempdir().unwrap();

        assert!(lockfile_contains_lpm_package(directory.path()));
    }

    #[test]
    fn sync_noop_proof_fast_path_validates_content_routes_and_security_invariants() {
        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", home.path().as_os_str().to_owned()),
            ("HOME", home.path().as_os_str().to_owned()),
            (
                "NPM_CONFIG_USERCONFIG",
                home.path().join(".npmrc").into_os_string(),
            ),
            ("LPM_LINKER", std::ffi::OsString::from("linked")),
            ("CI", std::ffi::OsString::from("")),
        ]);
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path();
        let pkg_json = r#"{"name":"app","version":"1.0.0","dependencies":{"react":"^1.0.0"}}"#;
        std::fs::write(project.join("package.json"), pkg_json).unwrap();
        std::fs::create_dir_all(project.join("node_modules")).unwrap();

        let mut lockfile = lockfile_with_packages(&["react"]);
        lockfile.root_resolutions.insert(
            "react".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: None,
                package: "react".to_string(),
                version: "1.0.0".to_string(),
                source: None,
            },
        );
        let lock_path = project.join(lpm_lockfile::LOCKFILE_NAME);
        lockfile.write_to_file(&lock_path).unwrap();
        let lock_raw = std::fs::read(&lock_path).unwrap();
        let lock_content = std::str::from_utf8(&lock_raw).unwrap();
        let package: lpm_workspace::PackageJson = serde_json::from_str(pkg_json).unwrap();
        let routes = lpm_registry::RouteTable::from_env_and_filesystem(project).unwrap();
        let pkg_stamp =
            crate::install_state::SyncNoopFileStamp::from_path(&project.join("package.json"));
        let lock_stamp = crate::install_state::SyncNoopFileStamp::from_path(&lock_path);
        let proof = super::compute_sync_noop_proof(
            project,
            &lock_path,
            &package,
            pkg_json,
            &lockfile,
            &lock_raw,
            &routes,
            true,
            lpm_resolver::ResolutionMode::Highest,
            pkg_stamp,
            lock_stamp,
        );
        assert!(proof.lockfile_eligible);
        assert!(!proof.has_node_engines);

        let platform = lpm_store::v2::PlatformTuple::current();
        let hash = crate::install_state::compute_install_hash_v10(
            pkg_json,
            lock_content,
            &[],
            lpm_linker::LinkerMode::default(),
            lpm_store::v2::ObjectIntegrityPolicy::Source,
            &platform,
            crate::install_state::InstallHashContext {
                dependency_engine_key: "none",
                security_analysis_policy: lpm_store::SecurityAnalysisPolicy::Disabled,
            },
        );
        crate::install_state::write_install_hash_with_known_runtime_state(
            project,
            &hash,
            lpm_linker::LinkerMode::default(),
            lpm_store::v2::ObjectIntegrityPolicy::Source,
            &platform,
            "none",
            crate::install_state::KnownInstallHashRuntimeState {
                lockfile_path: &lock_path,
                node_runtime_fingerprint: None,
                security_analysis_policy: lpm_store::SecurityAnalysisPolicy::Disabled,
                sync_noop_proof: Some(&proof),
                release_age_policy_key: None,
                security_verification_key: None,
                libc_answers_key: None,
            },
        )
        .unwrap();

        let mode = crate::install_state::FastLaneMode {
            json: true,
            timing: false,
            frozen_lockfile: crate::commands::install::FrozenLockfileMode::Never,
            no_skills: true,
            min_release_age: None,
            min_release_age_exclude: Vec::new(),
            resolution_mode: None,
            before: None,
            linker: None,
            no_engine_strict: false,
            no_audit_after_install: false,
        };
        assert!(super::is_up_to_date(project, pkg_json, &mode).unwrap());

        // Same-size edit with restored mtime must invalidate the content-bound proof.
        let pkg_mtime = std::fs::metadata(project.join("package.json"))
            .unwrap()
            .modified()
            .unwrap();
        let edited_pkg = r#"{"name":"app","version":"1.0.0","dependencies":{"react":"^2.0.0"}}"#;
        assert_eq!(edited_pkg.len(), pkg_json.len());
        std::fs::write(project.join("package.json"), edited_pkg).unwrap();
        std::fs::File::options()
            .write(true)
            .open(project.join("package.json"))
            .unwrap()
            .set_modified(pkg_mtime)
            .unwrap();
        assert!(!super::is_up_to_date(project, edited_pkg, &mode).unwrap());
        // Restore original package.json and mtime.
        std::fs::write(project.join("package.json"), pkg_json).unwrap();
        std::fs::File::options()
            .write(true)
            .open(project.join("package.json"))
            .unwrap()
            .set_modified(pkg_mtime)
            .unwrap();
        assert!(super::is_up_to_date(project, pkg_json, &mode).unwrap());

        // Changing `.npmrc` changes the route fingerprint, invalidating the proof.
        std::fs::write(
            project.join(".npmrc"),
            "registry=https://custom.registry.example/\n",
        )
        .unwrap();
        assert!(!super::is_up_to_date(project, pkg_json, &mode).unwrap());

        std::fs::remove_file(project.join(".npmrc")).unwrap();
        assert!(super::is_up_to_date(project, pkg_json, &mode).unwrap());

        // A patched project must never mark frozen_ok in the sync proof.
        let patched_pkg_json = r#"{"name":"app","version":"1.0.0","dependencies":{"react":"^1.0.0"},"lpm":{"patchedDependencies":{"react@1.0.0":{"path":"patches/react@1.0.0.patch","originalIntegrity":"sha512-test"}}}}"#;
        let patched_pkg: lpm_workspace::PackageJson =
            serde_json::from_str(patched_pkg_json).unwrap();
        let patched_proof = super::compute_sync_noop_proof(
            project,
            &lock_path,
            &patched_pkg,
            patched_pkg_json,
            &lockfile,
            &lock_raw,
            &routes,
            true,
            lpm_resolver::ResolutionMode::Highest,
            pkg_stamp,
            lock_stamp,
        );
        assert!(!patched_proof.frozen_ok);

        // Changing lpm.lock invalidates both the proof and fallback check.
        let mut modified_lockfile = lockfile_with_packages(&["react", "left-pad"]);
        modified_lockfile.root_resolutions.insert(
            "react".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: None,
                package: "react".to_string(),
                version: "1.0.0".to_string(),
                source: None,
            },
        );
        modified_lockfile.write_to_file(&lock_path).unwrap();
        assert!(!super::is_up_to_date(project, pkg_json, &mode).unwrap());
    }

    #[test]
    fn sync_noop_v3_stamp_short_circuits_older_lockfile_and_rejects_racily_clean_mutation() {
        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", home.path().as_os_str().to_owned()),
            ("HOME", home.path().as_os_str().to_owned()),
            (
                "NPM_CONFIG_USERCONFIG",
                home.path().join(".npmrc").into_os_string(),
            ),
            ("LPM_LINKER", std::ffi::OsString::from("linked")),
            ("CI", std::ffi::OsString::from("")),
        ]);
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path();
        let pkg_json = r#"{"name":"app","version":"1.0.0","dependencies":{"react":"^1.0.0"}}"#;
        let pkg_path = project.join("package.json");
        std::fs::write(&pkg_path, pkg_json).unwrap();
        std::fs::create_dir_all(project.join("node_modules")).unwrap();

        let mut lockfile = lockfile_with_packages(&["react"]);
        lockfile.root_resolutions.insert(
            "react".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: None,
                package: "react".to_string(),
                version: "1.0.0".to_string(),
                source: None,
            },
        );
        let lock_path = project.join(lpm_lockfile::LOCKFILE_NAME);
        lockfile.write_to_file(&lock_path).unwrap();

        // Backdate package.json and lpm.lock so both strictly predate `.lpm/install-hash`.
        let older = std::time::SystemTime::now() - std::time::Duration::from_secs(10);
        for file_path in [&pkg_path, &lock_path] {
            std::fs::File::options()
                .write(true)
                .open(file_path)
                .unwrap()
                .set_modified(older)
                .unwrap();
        }

        let lock_raw = std::fs::read(&lock_path).unwrap();
        let lock_content = std::str::from_utf8(&lock_raw).unwrap();
        let package: lpm_workspace::PackageJson = serde_json::from_str(pkg_json).unwrap();
        let routes = lpm_registry::RouteTable::from_env_and_filesystem(project).unwrap();
        let pkg_stamp =
            crate::install_state::SyncNoopFileStamp::from_path(&project.join("package.json"));
        let lock_stamp = crate::install_state::SyncNoopFileStamp::from_path(&lock_path);
        let proof = super::compute_sync_noop_proof(
            project,
            &lock_path,
            &package,
            pkg_json,
            &lockfile,
            &lock_raw,
            &routes,
            true,
            lpm_resolver::ResolutionMode::Highest,
            pkg_stamp,
            lock_stamp,
        );
        #[cfg(any(unix, windows))]
        {
            assert!(proof.pkg_stamp.is_some());
            assert!(proof.lock_stamp.is_some());
        }
        #[cfg(not(any(unix, windows)))]
        {
            assert!(proof.pkg_stamp.is_none());
            assert!(proof.lock_stamp.is_none());
        }

        let platform = lpm_store::v2::PlatformTuple::current();
        let hash = crate::install_state::compute_install_hash_v10(
            pkg_json,
            lock_content,
            &[],
            lpm_linker::LinkerMode::default(),
            lpm_store::v2::ObjectIntegrityPolicy::Source,
            &platform,
            crate::install_state::InstallHashContext {
                dependency_engine_key: "none",
                security_analysis_policy: lpm_store::SecurityAnalysisPolicy::Disabled,
            },
        );
        crate::install_state::write_install_hash_with_known_runtime_state(
            project,
            &hash,
            lpm_linker::LinkerMode::default(),
            lpm_store::v2::ObjectIntegrityPolicy::Source,
            &platform,
            "none",
            crate::install_state::KnownInstallHashRuntimeState {
                lockfile_path: &lock_path,
                node_runtime_fingerprint: None,
                security_analysis_policy: lpm_store::SecurityAnalysisPolicy::Disabled,
                sync_noop_proof: Some(&proof),
                release_age_policy_key: None,
                security_verification_key: None,
                libc_answers_key: None,
            },
        )
        .unwrap();

        let mode = crate::install_state::FastLaneMode {
            json: true,
            timing: false,
            frozen_lockfile: crate::commands::install::FrozenLockfileMode::Never,
            no_skills: true,
            min_release_age: None,
            min_release_age_exclude: Vec::new(),
            resolution_mode: None,
            before: None,
            linker: None,
            no_engine_strict: false,
            no_audit_after_install: false,
        };
        assert!(super::is_up_to_date(project, pkg_json, &mode).unwrap());

        // A same-size lockfile edit with restored older mtime must still invalidate
        // (via ctime change on Unix and content digest fallback).
        let mut mutated = lock_raw.clone();
        let idx = mutated
            .windows(b"1.0.0".len())
            .position(|window| window == b"1.0.0")
            .expect("lockfile contains version");
        mutated[idx..idx + 5].copy_from_slice(b"1.0.1");
        assert_eq!(mutated.len(), lock_raw.len());
        std::fs::write(&lock_path, &mutated).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&lock_path)
            .unwrap()
            .set_modified(older)
            .unwrap();
        assert!(!super::is_up_to_date(project, pkg_json, &mode).unwrap());

        // Restoring original bytes at the hash file's mtime (racily-clean) falls back
        // to full content verification and still succeeds.
        let hash_mtime = std::fs::metadata(project.join(".lpm/install-hash"))
            .unwrap()
            .modified()
            .unwrap();
        std::fs::write(&lock_path, &lock_raw).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&lock_path)
            .unwrap()
            .set_modified(hash_mtime)
            .unwrap();
        assert!(super::is_up_to_date(project, pkg_json, &mode).unwrap());
    }

    #[test]
    fn standalone_sync_noop_respects_explicit_linker_override() {
        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", home.path().as_os_str().to_owned()),
            ("HOME", home.path().as_os_str().to_owned()),
            (
                "NPM_CONFIG_USERCONFIG",
                home.path().join(".npmrc").into_os_string(),
            ),
            ("LPM_LINKER", std::ffi::OsString::from("hoisted")),
            ("CI", std::ffi::OsString::from("")),
        ]);
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path();
        let pkg_json = r#"{"name":"app","version":"1.0.0","dependencies":{"react":"^1.0.0"}}"#;
        std::fs::write(project.join("package.json"), pkg_json).unwrap();
        std::fs::create_dir_all(project.join("node_modules")).unwrap();
        let mut lockfile = lockfile_with_packages(&["react"]);
        lockfile.root_resolutions.insert(
            "react".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: None,
                package: "react".to_string(),
                version: "1.0.0".to_string(),
                source: None,
            },
        );
        let lock_path = project.join(lpm_lockfile::LOCKFILE_NAME);
        lockfile.write_to_file(&lock_path).unwrap();
        let lock_raw = std::fs::read(&lock_path).unwrap();
        let lock_content = std::str::from_utf8(&lock_raw).unwrap();
        let package: lpm_workspace::PackageJson = serde_json::from_str(pkg_json).unwrap();
        let routes = lpm_registry::RouteTable::from_env_and_filesystem(project).unwrap();
        let pkg_stamp =
            crate::install_state::SyncNoopFileStamp::from_path(&project.join("package.json"));
        let lock_stamp = crate::install_state::SyncNoopFileStamp::from_path(&lock_path);
        let proof = super::compute_sync_noop_proof(
            project,
            &lock_path,
            &package,
            pkg_json,
            &lockfile,
            &lock_raw,
            &routes,
            true,
            lpm_resolver::ResolutionMode::Highest,
            pkg_stamp,
            lock_stamp,
        );
        let platform = lpm_store::v2::PlatformTuple::current();
        let hash = crate::install_state::compute_install_hash_v10(
            pkg_json,
            lock_content,
            &[],
            lpm_linker::LinkerMode::Hoisted,
            lpm_store::v2::ObjectIntegrityPolicy::Source,
            &platform,
            crate::install_state::InstallHashContext {
                dependency_engine_key: "none",
                security_analysis_policy: lpm_store::SecurityAnalysisPolicy::Disabled,
            },
        );
        crate::install_state::write_install_hash_with_known_runtime_state(
            project,
            &hash,
            lpm_linker::LinkerMode::Hoisted,
            lpm_store::v2::ObjectIntegrityPolicy::Source,
            &platform,
            "none",
            crate::install_state::KnownInstallHashRuntimeState {
                lockfile_path: &lock_path,
                node_runtime_fingerprint: None,
                security_analysis_policy: lpm_store::SecurityAnalysisPolicy::Disabled,
                sync_noop_proof: Some(&proof),
                release_age_policy_key: None,
                security_verification_key: None,
                libc_answers_key: None,
            },
        )
        .unwrap();

        let matching = crate::install_state::FastLaneMode {
            json: true,
            timing: false,
            frozen_lockfile: crate::commands::install::FrozenLockfileMode::Never,
            no_skills: true,
            min_release_age: None,
            min_release_age_exclude: Vec::new(),
            resolution_mode: None,
            before: None,
            linker: Some(lpm_linker::LinkerMode::Hoisted),
            no_engine_strict: false,
            no_audit_after_install: false,
        };
        assert!(super::is_up_to_date(project, pkg_json, &matching).unwrap());

        let mismatched = crate::install_state::FastLaneMode {
            linker: Some(lpm_linker::LinkerMode::Isolated),
            ..matching
        };
        assert!(!super::is_up_to_date(project, pkg_json, &mismatched).unwrap());
    }

    #[test]
    fn workspace_sync_noop_hits_clean_state_and_invalidates_on_mutations() {
        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", home.path().as_os_str().to_owned()),
            ("HOME", home.path().as_os_str().to_owned()),
            (
                "NPM_CONFIG_USERCONFIG",
                home.path().join(".npmrc").into_os_string(),
            ),
            ("LPM_LINKER", std::ffi::OsString::from("isolated")),
            ("CI", std::ffi::OsString::from("")),
            ("GITHUB_ACTIONS", std::ffi::OsString::from("")),
        ]);
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let root_pkg = r#"{"name":"mono","private":true,"workspaces":["packages/*"]}"#;
        let member_dir = root.join("packages/ui");
        let empty_dir = root.join("packages/placeholder");
        std::fs::create_dir_all(&member_dir).unwrap();
        std::fs::create_dir_all(&empty_dir).unwrap();
        std::fs::create_dir_all(root.join("node_modules")).unwrap();
        std::fs::create_dir_all(member_dir.join("node_modules")).unwrap();
        std::fs::write(root.join("package.json"), root_pkg).unwrap();
        std::fs::write(
            root.join("pnpm-workspace.yaml"),
            "packages:\n  - packages/*\n",
        )
        .unwrap();
        std::fs::write(
            member_dir.join("package.json"),
            r#"{"name":"@mono/ui","version":"1.0.0"}"#,
        )
        .unwrap();
        let lockfile = lockfile_with_packages(&["react"]);
        let lock_path = root.join(lpm_lockfile::LOCKFILE_NAME);
        lockfile.write_to_file(&lock_path).unwrap();

        let workspace = lpm_workspace::discover_workspace(root).unwrap().unwrap();
        let options = crate::commands::install::recursive::test_options();
        let target_inputs = [
            super::WorkspaceSyncNoopTargetInput {
                name: "@mono/ui",
                path: &member_dir,
                kind: "member",
                has_scripts: false,
                has_dev_preinstall: false,
                no_dependencies: false,
            },
            super::WorkspaceSyncNoopTargetInput {
                name: "mono",
                path: root,
                kind: "root",
                has_scripts: false,
                has_dev_preinstall: false,
                no_dependencies: false,
            },
        ];
        super::write_workspace_sync_noop_state(&workspace, &target_inputs, &options, true);

        let mode = crate::install_state::FastLaneMode {
            json: true,
            timing: false,
            frozen_lockfile: crate::commands::install::FrozenLockfileMode::Never,
            no_skills: true,
            min_release_age: None,
            min_release_age_exclude: Vec::new(),
            resolution_mode: None,
            before: None,
            linker: None,
            no_engine_strict: true,
            no_audit_after_install: false,
        };
        let hit = super::try_workspace_up_to_date(root, Some(root_pkg), &mode)
            .unwrap()
            .expect("clean workspace should hit sync_noop");
        assert_eq!(hit.targets.len(), 2);

        // Tightening engine-strict from no_engine_strict=true -> false must invalidate.
        let strict_mode = crate::install_state::FastLaneMode {
            no_engine_strict: false,
            ..mode.clone()
        };
        assert!(
            super::try_workspace_up_to_date(root, Some(root_pkg), &strict_mode)
                .unwrap()
                .is_none()
        );

        // Switching --linker must invalidate.
        let hoisted_mode = crate::install_state::FastLaneMode {
            linker: Some(lpm_linker::LinkerMode::Hoisted),
            ..mode.clone()
        };
        assert!(
            super::try_workspace_up_to_date(root, Some(root_pkg), &hoisted_mode)
                .unwrap()
                .is_none()
        );

        // Adding a custom .npmrc route invalidates.
        std::fs::write(
            root.join(".npmrc"),
            "registry=https://custom.registry.example/\n",
        )
        .unwrap();
        assert!(
            super::try_workspace_up_to_date(root, Some(root_pkg), &mode)
                .unwrap()
                .is_none()
        );
        std::fs::remove_file(root.join(".npmrc")).unwrap();
        assert!(
            super::try_workspace_up_to_date(root, Some(root_pkg), &mode)
                .unwrap()
                .is_some()
        );

        // Deleting a member's node_modules invalidates.
        std::fs::remove_dir(member_dir.join("node_modules")).unwrap();
        assert!(
            super::try_workspace_up_to_date(root, Some(root_pkg), &mode)
                .unwrap()
                .is_none()
        );
        std::fs::create_dir_all(member_dir.join("node_modules")).unwrap();

        // Editing a member package.json invalidates.
        super::write_workspace_sync_noop_state(&workspace, &target_inputs, &options, true);
        assert!(
            super::try_workspace_up_to_date(root, Some(root_pkg), &mode)
                .unwrap()
                .is_some()
        );
        std::fs::write(
            member_dir.join("package.json"),
            r#"{"name":"@mono/ui","version":"1.0.1"}"#,
        )
        .unwrap();
        assert!(
            super::try_workspace_up_to_date(root, Some(root_pkg), &mode)
                .unwrap()
                .is_none()
        );
        std::fs::write(
            member_dir.join("package.json"),
            r#"{"name":"@mono/ui","version":"1.0.0"}"#,
        )
        .unwrap();

        // Adding a package.json inside an existing non-member directory invalidates.
        super::write_workspace_sync_noop_state(&workspace, &target_inputs, &options, true);
        assert!(
            super::try_workspace_up_to_date(root, Some(root_pkg), &mode)
                .unwrap()
                .is_some()
        );
        std::fs::write(
            empty_dir.join("package.json"),
            r#"{"name":"@mono/placeholder","version":"1.0.0"}"#,
        )
        .unwrap();
        assert!(
            super::try_workspace_up_to_date(root, Some(root_pkg), &mode)
                .unwrap()
                .is_none()
        );
        std::fs::remove_file(empty_dir.join("package.json")).unwrap();

        // Adding a brand-new directory under packages/ invalidates.
        super::write_workspace_sync_noop_state(&workspace, &target_inputs, &options, true);
        assert!(
            super::try_workspace_up_to_date(root, Some(root_pkg), &mode)
                .unwrap()
                .is_some()
        );
        std::fs::create_dir_all(root.join("packages/brand-new")).unwrap();
        assert!(
            super::try_workspace_up_to_date(root, Some(root_pkg), &mode)
                .unwrap()
                .is_none()
        );

        // Modifying pnpm-workspace.yaml invalidates.
        super::write_workspace_sync_noop_state(&workspace, &target_inputs, &options, true);
        assert!(
            super::try_workspace_up_to_date(root, Some(root_pkg), &mode)
                .unwrap()
                .is_some()
        );
        std::fs::write(
            root.join("pnpm-workspace.yaml"),
            "packages:\n  - packages/*\n  - apps/*\n",
        )
        .unwrap();
        assert!(
            super::try_workspace_up_to_date(root, Some(root_pkg), &mode)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn workspace_sync_noop_hits_and_runs_root_after_install_scripts() {
        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", home.path().as_os_str().to_owned()),
            ("HOME", home.path().as_os_str().to_owned()),
            (
                "NPM_CONFIG_USERCONFIG",
                home.path().join(".npmrc").into_os_string(),
            ),
            ("LPM_LINKER", std::ffi::OsString::from("isolated")),
            ("CI", std::ffi::OsString::from("")),
            ("GITHUB_ACTIONS", std::ffi::OsString::from("")),
        ]);
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let marker = root.join("postinstall-ran.txt");
        let root_pkg = r#"{"name":"mono","private":true,"workspaces":["packages/*"],"scripts":{"postinstall":"node -e \"require('fs').writeFileSync('postinstall-ran.txt', 'ok')\""}}"#;
        let member_dir = root.join("packages/ui");
        std::fs::create_dir_all(member_dir.join("node_modules")).unwrap();
        std::fs::create_dir_all(root.join("node_modules")).unwrap();
        std::fs::write(root.join("package.json"), root_pkg).unwrap();
        std::fs::write(
            member_dir.join("package.json"),
            r#"{"name":"@mono/ui","version":"1.0.0"}"#,
        )
        .unwrap();
        let lockfile = lockfile_with_packages(&["react"]);
        lockfile
            .write_to_file(&root.join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        let workspace = lpm_workspace::discover_workspace(root).unwrap().unwrap();
        let options = crate::commands::install::recursive::test_options();
        let target_inputs = [
            super::WorkspaceSyncNoopTargetInput {
                name: "@mono/ui",
                path: &member_dir,
                kind: "member",
                has_scripts: false,
                has_dev_preinstall: false,
                no_dependencies: false,
            },
            super::WorkspaceSyncNoopTargetInput {
                name: "mono",
                path: root,
                kind: "root",
                has_scripts: true,
                has_dev_preinstall: false,
                no_dependencies: false,
            },
        ];
        super::write_workspace_sync_noop_state(&workspace, &target_inputs, &options, true);

        let mode = crate::install_state::FastLaneMode {
            json: true,
            timing: false,
            frozen_lockfile: crate::commands::install::FrozenLockfileMode::Never,
            no_skills: true,
            min_release_age: None,
            min_release_age_exclude: Vec::new(),
            resolution_mode: None,
            before: None,
            linker: None,
            no_engine_strict: true,
            no_audit_after_install: false,
        };
        let hit = super::try_workspace_up_to_date(root, Some(root_pkg), &mode)
            .unwrap()
            .expect("workspace with root postinstall should hit sync_noop");
        assert_eq!(hit.targets.len(), 2);
        assert_eq!(std::fs::read_to_string(&marker).unwrap(), "ok");

        // devPreinstall on the root still bypasses workspace sync_noop.
        let dev_preinstall_pkg = r#"{"name":"mono","private":true,"workspaces":["packages/*"],"scripts":{"pnpm:devPreinstall":"node -e 0"}}"#;
        std::fs::write(root.join("package.json"), dev_preinstall_pkg).unwrap();
        let workspace_dev = lpm_workspace::discover_workspace(root).unwrap().unwrap();
        let dev_inputs = [
            target_inputs[0],
            super::WorkspaceSyncNoopTargetInput {
                has_dev_preinstall: true,
                ..target_inputs[1]
            },
        ];
        super::write_workspace_sync_noop_state(&workspace_dev, &dev_inputs, &options, true);
        assert!(
            super::try_workspace_up_to_date(root, Some(dev_preinstall_pkg), &mode)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn scan_ancestors_detects_unicode_escaped_workspaces_and_malformed_ancestor_manifest() {
        let escaped_root = tempfile::tempdir().unwrap();
        std::fs::write(
            escaped_root.path().join("package.json"),
            r#"{"name":"mono","\u0077orkspaces":["packages/*"]}"#,
        )
        .unwrap();
        let member = escaped_root.path().join("packages/app");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(member.join("package.json"), r#"{"name":"app"}"#).unwrap();

        let scan = super::scan_ancestors(&member).unwrap();
        assert!(
            scan.has_workspace_root,
            "escaped workspaces key must be recognized as an ancestor workspace root"
        );

        let malformed_root = tempfile::tempdir().unwrap();
        std::fs::write(malformed_root.path().join("package.json"), "{not-json").unwrap();
        let child = malformed_root.path().join("nested/app");
        std::fs::create_dir_all(&child).unwrap();
        std::fs::write(child.join("package.json"), r#"{"name":"app"}"#).unwrap();

        assert!(
            super::scan_ancestors(&child).is_err(),
            "malformed ancestor package.json must surface the workspace discovery error"
        );
    }

    #[cfg(unix)]
    #[test]
    fn sync_noop_replaces_v2_proof_with_v4_and_read_with_stamp_captures_regular_file_stamp() {
        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", home.path().as_os_str().to_owned()),
            ("HOME", home.path().as_os_str().to_owned()),
            (
                "NPM_CONFIG_USERCONFIG",
                home.path().join(".npmrc").into_os_string(),
            ),
            ("LPM_LINKER", std::ffi::OsString::from("hoisted")),
            ("CI", std::ffi::OsString::from("")),
        ]);
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path();
        let pkg_json = r#"{"name":"app","version":"1.0.0","dependencies":{"react":"^1.0.0"}}"#;
        let pkg_path = project.join("package.json");
        std::fs::write(&pkg_path, pkg_json).unwrap();
        std::fs::create_dir_all(project.join("node_modules")).unwrap();

        let mut lockfile = lockfile_with_packages(&["react"]);
        lockfile.root_resolutions.insert(
            "react".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: None,
                package: "react".to_string(),
                version: "1.0.0".to_string(),
                source: None,
            },
        );
        let lock_path = project.join(lpm_lockfile::LOCKFILE_NAME);
        lockfile.write_to_file(&lock_path).unwrap();

        let older = std::time::SystemTime::now() - std::time::Duration::from_secs(10);
        for file_path in [&pkg_path, &lock_path] {
            std::fs::File::options()
                .write(true)
                .open(file_path)
                .unwrap()
                .set_modified(older)
                .unwrap();
        }

        let (lock_raw, lock_stamp) = crate::install_state::read_regular_file_capped_with_stamp(
            &lock_path,
            lpm_common::STATE_FILE_SIZE_CAP_BYTES,
        )
        .unwrap();
        assert!(lock_stamp.is_some());
        let lock_content = std::str::from_utf8(&lock_raw).unwrap();
        let package: lpm_workspace::PackageJson = serde_json::from_str(pkg_json).unwrap();
        let routes = lpm_registry::RouteTable::from_env_and_filesystem(project).unwrap();
        // Seed a v2 proof (no file stamps).
        let v2_proof = super::compute_sync_noop_proof(
            project,
            &lock_path,
            &package,
            pkg_json,
            &lockfile,
            &lock_raw,
            &routes,
            true,
            lpm_resolver::ResolutionMode::Highest,
            None,
            None,
        );
        let platform = lpm_store::v2::PlatformTuple::current();
        let hash = crate::install_state::compute_install_hash_v10(
            pkg_json,
            lock_content,
            &[],
            lpm_linker::LinkerMode::Hoisted,
            lpm_store::v2::ObjectIntegrityPolicy::Source,
            &platform,
            crate::install_state::InstallHashContext {
                dependency_engine_key: "none",
                security_analysis_policy: lpm_store::SecurityAnalysisPolicy::Disabled,
            },
        );
        crate::install_state::write_install_hash_with_known_runtime_state(
            project,
            &hash,
            lpm_linker::LinkerMode::Hoisted,
            lpm_store::v2::ObjectIntegrityPolicy::Source,
            &platform,
            "none",
            crate::install_state::KnownInstallHashRuntimeState {
                lockfile_path: &lock_path,
                node_runtime_fingerprint: None,
                security_analysis_policy: lpm_store::SecurityAnalysisPolicy::Disabled,
                sync_noop_proof: Some(&v2_proof),
                release_age_policy_key: None,
                security_verification_key: None,
                libc_answers_key: None,
            },
        )
        .unwrap();

        let before = std::fs::read_to_string(project.join(".lpm/install-hash")).unwrap();
        assert!(
            before.lines().any(|line| line.starts_with("f:v2:")),
            "seeded state should hold a v2 proof:\n{before}"
        );

        let mode = crate::install_state::FastLaneMode {
            json: true,
            timing: false,
            frozen_lockfile: crate::commands::install::FrozenLockfileMode::Never,
            no_skills: true,
            min_release_age: None,
            min_release_age_exclude: Vec::new(),
            resolution_mode: None,
            before: None,
            linker: None,
            no_engine_strict: false,
            no_audit_after_install: false,
        };
        assert!(super::is_up_to_date(project, pkg_json, &mode).unwrap());

        let after = std::fs::read_to_string(project.join(".lpm/install-hash")).unwrap();
        assert!(
            after.lines().any(|line| line.starts_with("f:v6:")),
            "slow-path verification should replace v2 proof with v6 stamps:\n{after}"
        );
        let upgraded = crate::install_state::SyncNoopLockfileProof::parse_from_state(&after)
            .expect("replaced v6 proof must parse");
        assert!(upgraded.pkg_stamp.is_some());
        assert_eq!(upgraded.lock_stamp, lock_stamp);

        // Force a same-tick collision between `.lpm/install-hash` and `lpm.lock`
        // (while keeping `node_modules` at or before `install-hash` so the mtime
        // fast path enters and reaches the v4 stamp check): the verified digest
        // fallback must rewrite `.lpm/install-hash` so the next call returns to
        // the strict stamp-only path.
        let hash_path = project.join(".lpm/install-hash");
        std::fs::File::open(project.join("node_modules"))
            .unwrap()
            .set_modified(older)
            .unwrap();
        std::fs::File::options()
            .write(true)
            .open(&hash_path)
            .unwrap()
            .set_modified(older)
            .unwrap();
        let colliding_hash_stamp =
            crate::install_state::SyncNoopFileStamp::from_path(&hash_path).unwrap();
        assert!(
            !upgraded
                .lock_stamp
                .unwrap()
                .is_strictly_older_than(colliding_hash_stamp),
            "test fixture must put install-hash on or before lockfile mtime"
        );
        assert!(super::is_up_to_date(project, pkg_json, &mode).unwrap());
        let healed_hash_stamp =
            crate::install_state::SyncNoopFileStamp::from_path(&hash_path).unwrap();
        assert!(
            upgraded
                .lock_stamp
                .unwrap()
                .is_strictly_older_than(healed_hash_stamp),
            "same-tick collision must self-heal install-hash onto a strictly newer stamp"
        );
    }

    #[test]
    fn ill_typed_ancestor_manifest_errors_consistently_on_fast_sync_noop_path() {
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path();
        let project = parent.join("app");
        std::fs::create_dir_all(&project).unwrap();
        // Valid JSON without a `"workspaces"` key, yet ill-typed `lpm` field that
        // `PackageJson` / `find_workspace_root` rejects.
        std::fs::write(
            parent.join("package.json"),
            r#"{"name": "parent", "lpm": 7}"#,
        )
        .unwrap();
        std::fs::write(project.join("package.json"), r#"{"name":"app"}"#).unwrap();

        let err = super::scan_ancestors(&project).err().expect(
            "ill-typed ancestor package.json must surface an error like find_workspace_root",
        );
        let full_err = lpm_workspace::find_workspace_root(&project)
            .expect_err("full discovery must reject ill-typed ancestor package.json");
        assert_eq!(
            err.to_string(),
            lpm_common::LpmError::Workspace(full_err.to_string()).to_string()
        );
    }

    #[test]
    fn slow_sync_noop_rejects_legacy_lockfile_missing_package_extensions_fingerprint() {
        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", home.path().as_os_str().to_owned()),
            ("HOME", home.path().as_os_str().to_owned()),
            (
                "NPM_CONFIG_USERCONFIG",
                home.path().join(".npmrc").into_os_string(),
            ),
            ("LPM_LINKER", std::ffi::OsString::from("hoisted")),
            ("CI", std::ffi::OsString::from("")),
        ]);
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path();
        let pkg_json = r#"{"name":"app","version":"1.0.0","dependencies":{"react":"^1.0.0"},"lpm":{"packageExtensions":{"react":{"dependencies":{"loose-envify":"^1.0.0"}}}}}"#;
        let pkg_path = project.join("package.json");
        std::fs::write(&pkg_path, pkg_json).unwrap();
        std::fs::create_dir_all(project.join("node_modules")).unwrap();

        // Simulate a lockfile produced before packageExtensions existed: root matches
        // `react@^1.0.0`, install-hash matches current bytes, and `package_extensions_fingerprint`
        // is absent.
        let mut lockfile = lockfile_with_packages(&["react"]);
        lockfile.root_resolutions.insert(
            "react".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: None,
                package: "react".to_string(),
                version: "1.0.0".to_string(),
                source: None,
            },
        );
        let lock_path = project.join(lpm_lockfile::LOCKFILE_NAME);
        lockfile.write_to_file(&lock_path).unwrap();

        let lock_content = std::fs::read_to_string(&lock_path).unwrap();
        let platform = lpm_store::v2::PlatformTuple::current();
        let hash = crate::install_state::compute_install_hash_v10(
            pkg_json,
            &lock_content,
            &[],
            lpm_linker::LinkerMode::Hoisted,
            lpm_store::v2::ObjectIntegrityPolicy::Source,
            &platform,
            crate::install_state::InstallHashContext {
                dependency_engine_key: "none",
                security_analysis_policy: lpm_store::SecurityAnalysisPolicy::Disabled,
            },
        );
        crate::install_state::write_install_hash_with_known_runtime_state(
            project,
            &hash,
            lpm_linker::LinkerMode::Hoisted,
            lpm_store::v2::ObjectIntegrityPolicy::Source,
            &platform,
            "none",
            crate::install_state::KnownInstallHashRuntimeState {
                lockfile_path: &lock_path,
                node_runtime_fingerprint: None,
                security_analysis_policy: lpm_store::SecurityAnalysisPolicy::Disabled,
                sync_noop_proof: None,
                release_age_policy_key: None,
                security_verification_key: None,
                libc_answers_key: None,
            },
        )
        .unwrap();

        let mode = crate::install_state::FastLaneMode {
            json: true,
            timing: false,
            frozen_lockfile: crate::commands::install::FrozenLockfileMode::Never,
            no_skills: true,
            min_release_age: None,
            min_release_age_exclude: Vec::new(),
            resolution_mode: None,
            before: None,
            linker: None,
            no_engine_strict: false,
            no_audit_after_install: false,
        };
        assert!(
            !super::is_up_to_date(project, pkg_json, &mode).unwrap(),
            "slow sync-noop must reject a legacy lockfile missing package-extensions-fingerprint"
        );
    }

    #[test]
    fn workspace_sync_noop_invalidates_on_absent_scan_root_creation_and_member_rename() {
        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", home.path().as_os_str().to_owned()),
            ("HOME", home.path().as_os_str().to_owned()),
            (
                "NPM_CONFIG_USERCONFIG",
                home.path().join(".npmrc").into_os_string(),
            ),
            ("LPM_LINKER", std::ffi::OsString::from("isolated")),
            ("CI", std::ffi::OsString::from("")),
            ("GITHUB_ACTIONS", std::ffi::OsString::from("")),
        ]);
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let pkg_a = root.join("packages/a");
        let pkg_b = root.join("packages/b");
        std::fs::create_dir_all(pkg_a.join("node_modules")).unwrap();
        std::fs::create_dir_all(pkg_b.join("node_modules")).unwrap();
        std::fs::create_dir_all(root.join("node_modules")).unwrap();

        let root_pkg_raw =
            r#"{"name":"root","private":true,"workspaces":["packages/*","forks/*"]}"#;
        std::fs::write(root.join("package.json"), root_pkg_raw).unwrap();
        std::fs::write(
            pkg_a.join("package.json"),
            r#"{"name":"@acme/a","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            pkg_b.join("package.json"),
            r#"{"name":"@acme/b","version":"1.0.0"}"#,
        )
        .unwrap();
        let lock = lpm_lockfile::Lockfile::new();
        lock.write_to_file(&root.join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        let workspace = lpm_workspace::discover_workspace(root).unwrap().unwrap();
        let target_inputs = vec![
            super::WorkspaceSyncNoopTargetInput {
                name: "root",
                path: root,
                kind: "root",
                has_scripts: false,
                has_dev_preinstall: false,
                no_dependencies: true,
            },
            super::WorkspaceSyncNoopTargetInput {
                name: "@acme/a",
                path: &pkg_a,
                kind: "member",
                has_scripts: false,
                has_dev_preinstall: false,
                no_dependencies: true,
            },
            super::WorkspaceSyncNoopTargetInput {
                name: "@acme/b",
                path: &pkg_b,
                kind: "member",
                has_scripts: false,
                has_dev_preinstall: false,
                no_dependencies: true,
            },
        ];
        let mut options = crate::commands::install::recursive::test_options();
        options.no_engine_strict = false;
        super::write_workspace_sync_noop_state(&workspace, &target_inputs, &options, true);

        let global = lpm_cli_config::GlobalConfig::load_checked().unwrap();
        assert!(matches!(
            super::check_workspace_fresh_fast(root, &workspace.root_package, &global),
            super::WorkspaceFastFreshness::Fresh
        ));

        // Creating a new member under the previously absent `forks/*` scan root
        // must immediately make workspace freshness report Stale, and attempting
        // to write state with stale pre-hook `target_inputs` must withhold state.
        let fork_dir = root.join("forks/new-dep");
        std::fs::create_dir_all(&fork_dir).unwrap();
        std::fs::write(
            fork_dir.join("package.json"),
            r#"{"name":"@acme/fork","version":"1.0.0"}"#,
        )
        .unwrap();
        assert!(matches!(
            super::check_workspace_fresh_fast(root, &workspace.root_package, &global),
            super::WorkspaceFastFreshness::Stale
        ));
        super::write_workspace_sync_noop_state(&workspace, &target_inputs, &options, true);
        assert!(
            !super::workspace_sync_noop_state_path(root).exists(),
            "writer must withhold state when a new member appeared since workspace discovery"
        );
        std::fs::remove_dir_all(root.join("forks")).unwrap();

        // Re-write clean state, then change a member's `name`: both restamp and
        // initial writer with stale pre-hook `target_inputs` must reject/remove state.
        super::write_workspace_sync_noop_state(&workspace, &target_inputs, &options, true);
        assert!(super::workspace_sync_noop_state_path(root).exists());
        std::fs::write(
            pkg_b.join("package.json"),
            r#"{"name":"@acme/a","version":"1.0.0","extra":"rename"}"#,
        )
        .unwrap();
        let freshness = super::check_workspace_fresh_fast(root, &workspace.root_package, &global);
        let super::WorkspaceFastFreshness::NeedsContentCheck {
            verified_stamps, ..
        } = freshness
        else {
            panic!("expected NeedsContentCheck after manifest edit, got {freshness:?}");
        };
        super::restamp_workspace_sync_noop(root, &verified_stamps);
        assert!(
            !super::workspace_sync_noop_state_path(root).exists(),
            "restamping a manifest whose package name changed must remove workspace-sync-noop.json"
        );
        super::write_workspace_sync_noop_state(&workspace, &target_inputs, &options, true);
        assert!(
            !super::workspace_sync_noop_state_path(root).exists(),
            "writer must withhold state when a member name changed since workspace discovery"
        );
    }

    #[test]
    fn workspace_sync_noop_writer_withholds_state_when_manifest_or_root_config_changed_since_discovery()
     {
        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", home.path().as_os_str().to_owned()),
            ("HOME", home.path().as_os_str().to_owned()),
            (
                "NPM_CONFIG_USERCONFIG",
                home.path().join(".npmrc").into_os_string(),
            ),
            ("LPM_LINKER", std::ffi::OsString::from("isolated")),
            ("CI", std::ffi::OsString::from("")),
            ("GITHUB_ACTIONS", std::ffi::OsString::from("")),
        ]);
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let pkg_a = root.join("packages/a");
        let pkg_b = root.join("packages/b");
        std::fs::create_dir_all(pkg_a.join("node_modules")).unwrap();
        std::fs::create_dir_all(pkg_b.join("node_modules")).unwrap();
        std::fs::create_dir_all(root.join("node_modules")).unwrap();

        let root_pkg_raw = r#"{"name":"root","private":true,"workspaces":["packages/*"],"lpm":{"resolutionMode":"highest"}}"#;
        let pkg_b_raw = r#"{"name":"@acme/b","version":"1.0.0","lpm":{}}"#;
        std::fs::write(root.join("package.json"), root_pkg_raw).unwrap();
        std::fs::write(
            pkg_a.join("package.json"),
            r#"{"name":"@acme/a","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(pkg_b.join("package.json"), pkg_b_raw).unwrap();
        let lock = lpm_lockfile::Lockfile::new();
        lock.write_to_file(&root.join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        let workspace = lpm_workspace::discover_workspace(root).unwrap().unwrap();
        let target_inputs = vec![
            super::WorkspaceSyncNoopTargetInput {
                name: "root",
                path: root,
                kind: "root",
                has_scripts: false,
                has_dev_preinstall: false,
                no_dependencies: true,
            },
            super::WorkspaceSyncNoopTargetInput {
                name: "@acme/a",
                path: &pkg_a,
                kind: "member",
                has_scripts: false,
                has_dev_preinstall: false,
                no_dependencies: true,
            },
            super::WorkspaceSyncNoopTargetInput {
                name: "@acme/b",
                path: &pkg_b,
                kind: "member",
                has_scripts: false,
                has_dev_preinstall: false,
                no_dependencies: true,
            },
        ];
        let options = super::super::recursive::test_options();

        // Member dependency, gypfile, lpm.overrides, and lpm.scriptPolicy edits
        // after discovery must all withhold state.
        for (label, mutated) in [
            (
                "dependencies",
                r#"{"name":"@acme/b","version":"1.0.0","lpm":{},"dependencies":{"left-pad":"^1.3.0"}}"#,
            ),
            (
                "gypfile",
                r#"{"name":"@acme/b","version":"1.0.0","lpm":{},"gypfile":false}"#,
            ),
            (
                "lpm.overrides",
                r#"{"name":"@acme/b","version":"1.0.0","lpm":{"overrides":{"is-odd":"3.0.1"}}}"#,
            ),
            (
                "lpm.scriptPolicy",
                r#"{"name":"@acme/b","version":"1.0.0","lpm":{"scriptPolicy":"bogus"}}"#,
            ),
        ] {
            std::fs::write(pkg_b.join("package.json"), mutated).unwrap();
            super::write_workspace_sync_noop_state(&workspace, &target_inputs, &options, true);
            assert!(
                !super::workspace_sync_noop_state_path(root).exists(),
                "writer must withhold state when member {label} changed since workspace discovery"
            );
        }
        std::fs::write(pkg_b.join("package.json"), pkg_b_raw).unwrap();

        // Malformed member lpm.toml must withhold state even when root
        // resolutionMode short-circuits resolve_for_member.
        std::fs::write(pkg_b.join("lpm.toml"), "not valid = [toml\n").unwrap();
        super::write_workspace_sync_noop_state(&workspace, &target_inputs, &options, true);
        assert!(
            !super::workspace_sync_noop_state_path(root).exists(),
            "writer must withhold state when member lpm.toml is malformed"
        );
        std::fs::remove_file(pkg_b.join("lpm.toml")).unwrap();

        // Root catalogs, root lpm.overrides, and pnpm-workspace.yaml overrides
        // changes after discovery must all withhold state.
        for (label, mutated) in [
            (
                "root catalogs",
                r#"{"name":"root","private":true,"workspaces":["packages/*"],"lpm":{"resolutionMode":"highest"},"catalogs":{"default":{"react":"^19.0.0"}}}"#,
            ),
            (
                "root lpm.overrides",
                r#"{"name":"root","private":true,"workspaces":["packages/*"],"lpm":{"resolutionMode":"highest","overrides":{"is-odd":"3.0.1"}}}"#,
            ),
        ] {
            std::fs::write(root.join("package.json"), mutated).unwrap();
            super::write_workspace_sync_noop_state(&workspace, &target_inputs, &options, true);
            assert!(
                !super::workspace_sync_noop_state_path(root).exists(),
                "writer must withhold state when {label} changed since workspace discovery"
            );
        }
        std::fs::write(root.join("package.json"), root_pkg_raw).unwrap();

        std::fs::write(
            root.join("pnpm-workspace.yaml"),
            "packages:\n  - packages/*\noverrides:\n  is-odd: '3.0.1'\n",
        )
        .unwrap();
        super::write_workspace_sync_noop_state(&workspace, &target_inputs, &options, true);
        assert!(
            !super::workspace_sync_noop_state_path(root).exists(),
            "writer must withhold state when pnpm-workspace.yaml overrides changed since discovery"
        );
        std::fs::remove_file(root.join("pnpm-workspace.yaml")).unwrap();

        // Unstable discovery check and post-discovery root lpm.toml creation
        // (captured right before creating lpm.toml so only lpm.toml differs).
        super::write_workspace_sync_noop_state_with_flags(
            &workspace,
            &target_inputs,
            &options,
            true,
            None,
            None,
            super::InitialRootConfigCheck::Unstable,
            super::InitialSecuritySnapshotCheck::Unchecked,
            None,
        );
        assert!(
            !super::workspace_sync_noop_state_path(root).exists(),
            "writer must withhold state when discovery observed unstable root config stamps"
        );
        let pre_lpm_toml_stamps = super::capture_workspace_root_config_stamps(root).unwrap();
        std::fs::write(root.join("lpm.toml"), "resolution-mode = \"highest\"\n").unwrap();
        super::write_workspace_sync_noop_state_with_flags(
            &workspace,
            &target_inputs,
            &options,
            true,
            None,
            None,
            super::InitialRootConfigCheck::Stable(pre_lpm_toml_stamps),
            super::InitialSecuritySnapshotCheck::Unchecked,
            None,
        );
        assert!(
            !super::workspace_sync_noop_state_path(root).exists(),
            "writer must withhold state when root lpm.toml appeared after workspace discovery"
        );
        std::fs::remove_file(root.join("lpm.toml")).unwrap();
        super::write_workspace_sync_noop_state_with_flags(
            &workspace,
            &target_inputs,
            &options,
            true,
            None,
            None,
            super::InitialRootConfigCheck::Stable(pre_lpm_toml_stamps),
            super::InitialSecuritySnapshotCheck::Unchecked,
            None,
        );
        assert!(
            super::workspace_sync_noop_state_path(root).exists(),
            "writer must record state when root config stamps and manifests match discovery"
        );

        // A non-object `lpm` container (`"lpm": []` replacing `"lpm": {}`) and an
        // invalid `lpm.scriptPolicy` already present at discovery must both be
        // rejected by `ScriptPolicyConfig::from_package_json_value` even when
        // `PackageJson` equality holds.
        std::fs::write(
            pkg_a.join("package.json"),
            r#"{"name":"@acme/a","version":"1.0.0","lpm":{}}"#,
        )
        .unwrap();
        let ws_with_empty_lpm = lpm_workspace::discover_workspace(root).unwrap().unwrap();
        std::fs::write(
            pkg_a.join("package.json"),
            r#"{"name":"@acme/a","version":"1.0.0","lpm":[]}"#,
        )
        .unwrap();
        super::write_workspace_sync_noop_state(&ws_with_empty_lpm, &target_inputs, &options, true);
        assert!(
            !super::workspace_sync_noop_state_path(root).exists(),
            "writer must withhold state when member lpm changes from {{}} to []"
        );

        std::fs::write(
            pkg_a.join("package.json"),
            r#"{"name":"@acme/a","version":"1.0.0","lpm":{"scriptPolicy":"bogus"}}"#,
        )
        .unwrap();
        let ws_with_bad_policy = lpm_workspace::discover_workspace(root).unwrap().unwrap();
        super::write_workspace_sync_noop_state(&ws_with_bad_policy, &target_inputs, &options, true);
        assert!(
            !super::workspace_sync_noop_state_path(root).exists(),
            "writer must withhold state when member lpm.scriptPolicy is invalid even if unchanged since discovery"
        );
    }

    #[test]
    fn read_only_workspace_freshness_check_honors_active_lpm_registry_override() {
        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", home.path().as_os_str().to_owned()),
            ("HOME", home.path().as_os_str().to_owned()),
            ("LPM_KEY_STORAGE", std::ffi::OsString::from("file")),
            (
                "NPM_CONFIG_USERCONFIG",
                home.path().join(".npmrc").into_os_string(),
            ),
            ("LPM_LINKER", std::ffi::OsString::from("isolated")),
            ("LPM_TOKEN", std::ffi::OsString::from("scoped-lpm-token")),
            ("LPM_REGISTRY_URL", std::ffi::OsString::from("")),
            ("LPM_TRUSTED_REGISTRIES", std::ffi::OsString::from("")),
            ("NPM_CONFIG_REGISTRY", std::ffi::OsString::from("")),
            ("CI", std::ffi::OsString::from("")),
            ("GITHUB_ACTIONS", std::ffi::OsString::from("")),
        ]);
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let pkg_a = root.join("packages/a");
        std::fs::create_dir_all(pkg_a.join("node_modules")).unwrap();
        std::fs::create_dir_all(root.join("node_modules")).unwrap();

        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            pkg_a.join("package.json"),
            r#"{"name":"@acme/a","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join(".npmrc"),
            "//custom-lpm.example/api/:_authToken=${LPM_TOKEN}\n",
        )
        .unwrap();
        let lock = lpm_lockfile::Lockfile::new();
        lock.write_to_file(&root.join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        let workspace = lpm_workspace::discover_workspace(root).unwrap().unwrap();
        let target_inputs = vec![
            super::WorkspaceSyncNoopTargetInput {
                name: "root",
                path: root,
                kind: "root",
                has_scripts: false,
                has_dev_preinstall: false,
                no_dependencies: true,
            },
            super::WorkspaceSyncNoopTargetInput {
                name: "@acme/a",
                path: &pkg_a,
                kind: "member",
                has_scripts: false,
                has_dev_preinstall: false,
                no_dependencies: true,
            },
        ];
        let options = crate::commands::install::recursive::test_options();
        let active_registry = "https://custom-lpm.example/api";
        super::write_workspace_sync_noop_state_with_flags(
            &workspace,
            &target_inputs,
            &options,
            true,
            None,
            None,
            super::InitialRootConfigCheck::Unchecked,
            super::InitialSecuritySnapshotCheck::Unchecked,
            Some(active_registry),
        );
        assert!(
            super::workspace_sync_noop_state_path(root).exists(),
            "writer should record workspace sync-noop state when active registry trusts project .npmrc scope"
        );

        let global = lpm_cli_config::GlobalConfig::load_checked().unwrap();
        assert!(matches!(
            super::check_workspace_fresh_fast_read_only_with_lpm_registry(
                root,
                &workspace.root_package,
                &global,
                Some(active_registry),
            ),
            super::WorkspaceFastFreshness::Fresh
        ));
        assert!(matches!(
            super::check_workspace_fresh_fast_read_only(root, &workspace.root_package, &global),
            super::WorkspaceFastFreshness::Stale
        ));
    }

    #[test]
    fn standalone_up_to_date_invalidates_when_signatures_sigstore_or_trust_policy_tightens() {
        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", home.path().as_os_str().to_owned()),
            ("HOME", home.path().as_os_str().to_owned()),
            ("LPM_KEY_STORAGE", std::ffi::OsString::from("file")),
            (
                "NPM_CONFIG_USERCONFIG",
                home.path().join(".npmrc").into_os_string(),
            ),
            ("LPM_LINKER", std::ffi::OsString::from("hoisted")),
            ("NPM_CONFIG_REGISTRY", std::ffi::OsString::from("")),
            ("LPM_PROVENANCE_ENFORCE", std::ffi::OsString::from("")),
            ("LPM_SECURITY_POLICY_PATH", std::ffi::OsString::from("")),
            ("CI", std::ffi::OsString::from("")),
            ("GITHUB_ACTIONS", std::ffi::OsString::from("")),
        ]);
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path();
        std::fs::create_dir_all(project.join("node_modules/react")).unwrap();

        let pkg_json = r#"{"name":"app","version":"1.0.0","dependencies":{"react":"^1.0.0"}}"#;
        std::fs::write(project.join("package.json"), pkg_json).unwrap();
        let mut lockfile = lpm_lockfile::Lockfile::new();
        lockfile.importers.insert(
            ".".into(),
            lpm_lockfile::ImporterSnapshot {
                dependencies: std::collections::BTreeMap::from([("react".into(), "^1.0.0".into())]),
                auto_install_peers: Some(true),
                ..Default::default()
            },
        );
        let react_instance_id = lpm_common::PackageInstanceId::derive(
            "react",
            "1.0.0",
            "registry+https://registry.npmjs.org",
            "root/react",
        );
        lockfile.add_package(lpm_lockfile::LockedPackage {
            instance_id: Some(react_instance_id),
            name: "react".into(),
            version: "1.0.0".into(),
            source: Some("registry+https://registry.npmjs.org".into()),
            integrity: Some(
                "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
                    .into(),
            ),
            ..Default::default()
        });
        lockfile.root_resolutions.insert(
            "react".into(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(react_instance_id),
                package: "react".into(),
                version: "1.0.0".into(),
                source: Some("registry+https://registry.npmjs.org".into()),
            },
        );
        let lock_path = project.join(lpm_lockfile::LOCKFILE_NAME);
        lockfile.write_to_file(&lock_path).unwrap();
        let lock_content = std::fs::read_to_string(&lock_path).unwrap();
        let lock_raw = std::fs::read(&lock_path).unwrap();
        let package: lpm_workspace::PackageJson = serde_json::from_str(pkg_json).unwrap();
        let routes =
            lpm_registry::RouteTable::from_env_and_filesystem_with_lpm_registry(project, None)
                .unwrap();
        let proof = super::compute_sync_noop_proof(
            project,
            &lock_path,
            &package,
            pkg_json,
            &lockfile,
            &lock_raw,
            &routes,
            true,
            lpm_resolver::ResolutionMode::Highest,
            None,
            None,
        );
        let platform = lpm_store::v2::PlatformTuple::current();
        let hash = crate::install_state::compute_install_hash_v10(
            pkg_json,
            &lock_content,
            &[],
            lpm_linker::LinkerMode::Hoisted,
            lpm_store::v2::ObjectIntegrityPolicy::Source,
            &platform,
            crate::install_state::InstallHashContext {
                dependency_engine_key: "none",
                security_analysis_policy: lpm_store::SecurityAnalysisPolicy::Disabled,
            },
        );
        crate::install_state::write_install_hash_with_known_runtime_state(
            project,
            &hash,
            lpm_linker::LinkerMode::Hoisted,
            lpm_store::v2::ObjectIntegrityPolicy::Source,
            &platform,
            "none",
            crate::install_state::KnownInstallHashRuntimeState {
                lockfile_path: &lock_path,
                node_runtime_fingerprint: None,
                security_analysis_policy: lpm_store::SecurityAnalysisPolicy::Disabled,
                sync_noop_proof: Some(&proof),
                release_age_policy_key: None,
                security_verification_key: None,
                libc_answers_key: None,
            },
        )
        .unwrap();

        let install_mode = crate::install_state::FastLaneMode {
            json: true,
            timing: false,
            frozen_lockfile: crate::commands::install::FrozenLockfileMode::Never,
            no_skills: true,
            min_release_age: None,
            min_release_age_exclude: Vec::new(),
            resolution_mode: None,
            before: None,
            linker: None,
            no_engine_strict: false,
            no_audit_after_install: false,
        };
        let ci_mode = crate::install_state::FastLaneMode {
            frozen_lockfile: crate::commands::install::FrozenLockfileMode::Always,
            ..install_mode.clone()
        };

        assert!(super::is_up_to_date(project, pkg_json, &install_mode).unwrap());
        assert!(super::is_up_to_date(project, pkg_json, &ci_mode).unwrap());

        let config_path = home.path().join("config.toml");

        // Turning on `signatures = true` must invalidate both install and ci fast paths
        // (including when the existing install-hash lacks a recorded security verification key).
        std::fs::write(&config_path, "signatures = true\n").unwrap();
        assert!(!super::is_up_to_date(project, pkg_json, &install_mode).unwrap());
        assert!(!super::is_up_to_date(project, pkg_json, &ci_mode).unwrap());

        // Turning on `[sigstore] scope = "all"` must invalidate both install and ci fast paths.
        std::fs::write(&config_path, "[sigstore]\nscope = \"all\"\n").unwrap();
        assert!(!super::is_up_to_date(project, pkg_json, &install_mode).unwrap());
        assert!(!super::is_up_to_date(project, pkg_json, &ci_mode).unwrap());

        // Turning on `[sigstore] availability = "strict"` must invalidate both fast paths.
        std::fs::write(&config_path, "[sigstore]\navailability = \"strict\"\n").unwrap();
        assert!(!super::is_up_to_date(project, pkg_json, &install_mode).unwrap());
        assert!(!super::is_up_to_date(project, pkg_json, &ci_mode).unwrap());

        // Turning on `trust-policy = "no-downgrade"` must invalidate both fast paths.
        std::fs::write(&config_path, "trust-policy = \"no-downgrade\"\n").unwrap();
        assert!(!super::is_up_to_date(project, pkg_json, &install_mode).unwrap());
        assert!(!super::is_up_to_date(project, pkg_json, &ci_mode).unwrap());

        // Recording the matching stricter security posture restores the up-to-date fast path.
        let global = lpm_cli_config::GlobalConfig::load_checked().unwrap();
        let effective = crate::security_approval::load_effective_authorized_posture().unwrap();
        let sec = crate::install_state::resolve_security_verification_freshness(
            &effective, &global, project, true,
        )
        .unwrap();
        crate::install_state::write_install_hash_with_known_runtime_state(
            project,
            &hash,
            lpm_linker::LinkerMode::Hoisted,
            lpm_store::v2::ObjectIntegrityPolicy::Source,
            &platform,
            "none",
            crate::install_state::KnownInstallHashRuntimeState {
                lockfile_path: &lock_path,
                node_runtime_fingerprint: None,
                security_analysis_policy: lpm_store::SecurityAnalysisPolicy::Disabled,
                sync_noop_proof: Some(&proof),
                release_age_policy_key: None,
                security_verification_key: Some(&sec.key),
                libc_answers_key: None,
            },
        )
        .unwrap();
        assert!(super::is_up_to_date(project, pkg_json, &install_mode).unwrap());
        assert!(super::is_up_to_date(project, pkg_json, &ci_mode).unwrap());
    }

    #[test]
    fn workspace_up_to_date_invalidates_when_signatures_sigstore_or_trust_policy_tightens() {
        let home = tempfile::tempdir().unwrap();
        let env_vars = [
            ("LPM_HOME", home.path().as_os_str().to_owned()),
            ("HOME", home.path().as_os_str().to_owned()),
            ("LPM_KEY_STORAGE", std::ffi::OsString::from("file")),
            (
                "NPM_CONFIG_USERCONFIG",
                home.path().join(".npmrc").into_os_string(),
            ),
            ("LPM_LINKER", std::ffi::OsString::from("isolated")),
            ("NPM_CONFIG_REGISTRY", std::ffi::OsString::from("")),
            ("LPM_PROVENANCE_ENFORCE", std::ffi::OsString::from("")),
            ("LPM_SECURITY_POLICY_PATH", std::ffi::OsString::from("")),
            ("CI", std::ffi::OsString::from("")),
            ("GITHUB_ACTIONS", std::ffi::OsString::from("")),
        ];
        let env = crate::test_env::ScopedEnv::set(env_vars.clone());
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let pkg_a = root.join("packages/a");
        std::fs::create_dir_all(pkg_a.join("node_modules")).unwrap();
        std::fs::create_dir_all(root.join("node_modules")).unwrap();

        let root_pkg_json = r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#;
        std::fs::write(root.join("package.json"), root_pkg_json).unwrap();
        std::fs::write(
            pkg_a.join("package.json"),
            r#"{"name":"@acme/a","version":"1.0.0"}"#,
        )
        .unwrap();
        let lock = lpm_lockfile::Lockfile::new();
        lock.write_to_file(&root.join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        let workspace = lpm_workspace::discover_workspace(root).unwrap().unwrap();
        let target_inputs = vec![
            super::WorkspaceSyncNoopTargetInput {
                name: "root",
                path: root,
                kind: "root",
                has_scripts: false,
                has_dev_preinstall: false,
                no_dependencies: true,
            },
            super::WorkspaceSyncNoopTargetInput {
                name: "@acme/a",
                path: &pkg_a,
                kind: "member",
                has_scripts: false,
                has_dev_preinstall: false,
                no_dependencies: true,
            },
        ];
        let mut options = crate::commands::install::recursive::test_options();
        options.no_engine_strict = false;
        super::write_workspace_sync_noop_state(&workspace, &target_inputs, &options, true);
        assert!(super::workspace_sync_noop_state_path(root).exists());

        let install_mode = crate::install_state::FastLaneMode {
            json: true,
            timing: false,
            frozen_lockfile: crate::commands::install::FrozenLockfileMode::Never,
            no_skills: true,
            min_release_age: None,
            min_release_age_exclude: Vec::new(),
            resolution_mode: None,
            before: None,
            linker: None,
            no_engine_strict: false,
            no_audit_after_install: false,
        };
        let ci_mode = crate::install_state::FastLaneMode {
            frozen_lockfile: crate::commands::install::FrozenLockfileMode::Always,
            ..install_mode.clone()
        };

        assert!(
            super::try_workspace_up_to_date(root, Some(root_pkg_json), &install_mode)
                .unwrap()
                .is_some()
        );
        assert!(
            super::try_workspace_up_to_date(root, Some(root_pkg_json), &ci_mode)
                .unwrap()
                .is_some()
        );

        let config_path = home.path().join("config.toml");

        for (label, config_toml) in [
            ("signatures", "signatures = true\n"),
            ("sigstore scope all", "[sigstore]\nscope = \"all\"\n"),
            (
                "sigstore availability strict",
                "[sigstore]\navailability = \"strict\"\n",
            ),
            ("trust-policy", "trust-policy = \"no-downgrade\"\n"),
        ] {
            std::fs::write(&config_path, config_toml).unwrap();
            assert!(
                super::try_workspace_up_to_date(root, Some(root_pkg_json), &install_mode)
                    .unwrap()
                    .is_none(),
                "workspace install fast path must invalidate for {label}"
            );
            assert!(
                super::try_workspace_up_to_date(root, Some(root_pkg_json), &ci_mode)
                    .unwrap()
                    .is_none(),
                "workspace ci fast path must invalidate for {label}"
            );
        }

        // Legacy workspace-sync-noop.json without `security_verification_key` must fail closed
        // whenever a stricter verification policy is enabled.
        let state_path = super::workspace_sync_noop_state_path(root);
        let mut legacy_state: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        legacy_state
            .as_object_mut()
            .unwrap()
            .remove("security_verification_key");
        std::fs::write(&state_path, serde_json::to_vec(&legacy_state).unwrap()).unwrap();
        assert!(
            super::try_workspace_up_to_date(root, Some(root_pkg_json), &ci_mode)
                .unwrap()
                .is_none(),
            "legacy workspace sync-noop state missing security_verification_key must fail closed"
        );

        // Re-record clean state and verify env override invalidation + unrelated config.toml stamp recovery.
        std::fs::remove_file(&config_path).unwrap();
        super::write_workspace_sync_noop_state(&workspace, &target_inputs, &options, true);
        let global_empty = lpm_cli_config::GlobalConfig::empty();
        assert!(matches!(
            super::check_workspace_fresh_fast(root, &workspace.root_package, &global_empty),
            super::WorkspaceFastFreshness::Fresh
        ));
        drop(env);
        {
            let mut sig_vars = env_vars.to_vec();
            sig_vars.push((
                "LPM_VERIFY_REGISTRY_SIGNATURES",
                std::ffi::OsString::from("1"),
            ));
            let _sig_env = crate::test_env::ScopedEnv::set(sig_vars);
            assert!(
                matches!(
                    super::check_workspace_fresh_fast(root, &workspace.root_package, &global_empty),
                    super::WorkspaceFastFreshness::Unavailable
                ),
                "LPM_VERIFY_REGISTRY_SIGNATURES=1 must disable workspace fast-freshness"
            );
        }
        let _env = crate::test_env::ScopedEnv::set(env_vars);

        // Unrelated edit to config.toml makes fast-freshness Stale, then one up-to-date
        // workspace check refreshes the saved file stamps and restores Fresh.
        std::fs::write(&config_path, "# unrelated comment edit\n").unwrap();
        let global_after_comment = lpm_cli_config::GlobalConfig::load_checked().unwrap();
        assert!(
            matches!(
                super::check_workspace_fresh_fast(
                    root,
                    &workspace.root_package,
                    &global_after_comment
                ),
                super::WorkspaceFastFreshness::Stale
            ),
            "edited config.toml must mark fast-freshness Stale until verified"
        );
        assert!(
            super::try_workspace_up_to_date(root, Some(root_pkg_json), &install_mode)
                .unwrap()
                .is_some(),
            "unrelated config.toml edit must still match up-to-date workspace install"
        );
        assert!(
            matches!(
                super::check_workspace_fresh_fast(
                    root,
                    &workspace.root_package,
                    &global_after_comment
                ),
                super::WorkspaceFastFreshness::Fresh
            ),
            "up-to-date workspace install must refresh security file stamps back to Fresh"
        );
    }

    #[test]
    fn workspace_security_env_override_does_not_poison_fast_freshness_stamps() {
        let home = tempfile::tempdir().unwrap();
        let base_env = [
            ("LPM_HOME", home.path().as_os_str().to_owned()),
            ("HOME", home.path().as_os_str().to_owned()),
            ("LPM_KEY_STORAGE", std::ffi::OsString::from("file")),
            (
                "NPM_CONFIG_USERCONFIG",
                home.path().join(".npmrc").into_os_string(),
            ),
            ("LPM_LINKER", std::ffi::OsString::from("isolated")),
            ("NPM_CONFIG_REGISTRY", std::ffi::OsString::from("")),
            ("LPM_PROVENANCE_ENFORCE", std::ffi::OsString::from("")),
            (
                "LPM_VERIFY_REGISTRY_SIGNATURES",
                std::ffi::OsString::from(""),
            ),
            ("LPM_SECURITY_POLICY_PATH", std::ffi::OsString::from("")),
            ("CI", std::ffi::OsString::from("")),
            ("GITHUB_ACTIONS", std::ffi::OsString::from("")),
        ];

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let pkg_a = root.join("packages/a");
        std::fs::create_dir_all(pkg_a.join("node_modules")).unwrap();
        std::fs::create_dir_all(root.join("node_modules")).unwrap();

        let root_pkg_json = r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#;
        std::fs::write(root.join("package.json"), root_pkg_json).unwrap();
        std::fs::write(
            pkg_a.join("package.json"),
            r#"{"name":"@acme/a","version":"1.0.0"}"#,
        )
        .unwrap();
        let lock = lpm_lockfile::Lockfile::new();
        lock.write_to_file(&root.join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        let workspace = lpm_workspace::discover_workspace(root).unwrap().unwrap();
        let target_inputs = vec![
            super::WorkspaceSyncNoopTargetInput {
                name: "root",
                path: root,
                kind: "root",
                has_scripts: false,
                has_dev_preinstall: false,
                no_dependencies: true,
            },
            super::WorkspaceSyncNoopTargetInput {
                name: "@acme/a",
                path: &pkg_a,
                kind: "member",
                has_scripts: false,
                has_dev_preinstall: false,
                no_dependencies: true,
            },
        ];
        let mut options = crate::commands::install::recursive::test_options();
        options.no_engine_strict = false;
        let install_mode = crate::install_state::FastLaneMode {
            json: true,
            timing: false,
            frozen_lockfile: crate::commands::install::FrozenLockfileMode::Never,
            no_skills: true,
            min_release_age: None,
            min_release_age_exclude: Vec::new(),
            resolution_mode: None,
            before: None,
            linker: None,
            no_engine_strict: false,
            no_audit_after_install: false,
        };

        {
            let _env = crate::test_env::ScopedEnv::set(base_env.clone());
            super::write_workspace_sync_noop_state(&workspace, &target_inputs, &options, true);
            assert!(super::workspace_sync_noop_state_path(root).exists());
        }

        let config_path = home.path().join("config.toml");
        std::fs::write(&config_path, "signatures = true\n").unwrap();

        {
            let mut override_env = base_env.to_vec();
            for (k, v) in &mut override_env {
                if *k == "LPM_VERIFY_REGISTRY_SIGNATURES" {
                    *v = std::ffi::OsString::from("0");
                }
            }
            let _env = crate::test_env::ScopedEnv::set(override_env);
            assert!(
                super::try_workspace_up_to_date(root, Some(root_pkg_json), &install_mode)
                    .unwrap()
                    .is_some(),
                "env override disabling signatures matches previously recorded sigs=0 state"
            );
        }

        {
            let _env = crate::test_env::ScopedEnv::set(base_env.clone());
            let global = lpm_cli_config::GlobalConfig::load_checked().unwrap();
            assert!(
                matches!(
                    super::check_workspace_fresh_fast(root, &workspace.root_package, &global),
                    super::WorkspaceFastFreshness::Stale
                ),
                "clearing LPM_VERIFY_REGISTRY_SIGNATURES=0 after up-to-date check must remain Stale"
            );
        }

        {
            let mut override_env = base_env.to_vec();
            for (k, v) in &mut override_env {
                if *k == "LPM_VERIFY_REGISTRY_SIGNATURES" {
                    *v = std::ffi::OsString::from("0");
                }
            }
            let _env = crate::test_env::ScopedEnv::set(override_env);
            super::write_workspace_sync_noop_state(&workspace, &target_inputs, &options, true);
            assert!(
                super::workspace_sync_noop_state_path(root).exists(),
                "write_workspace_sync_noop_state records env_override_recorded for CI fast-lane reuse"
            );
            assert!(
                super::try_workspace_up_to_date(root, Some(root_pkg_json), &install_mode)
                    .unwrap()
                    .is_some(),
                "env-overridden CI run still hits try_workspace_up_to_date while override remains set"
            );
        }

        {
            let _env = crate::test_env::ScopedEnv::set(base_env);
            let global = lpm_cli_config::GlobalConfig::load_checked().unwrap();
            assert!(
                matches!(
                    super::check_workspace_fresh_fast(root, &workspace.root_package, &global),
                    super::WorkspaceFastFreshness::Unavailable
                ),
                "env_override_recorded state must fall back instead of returning Fresh after override clears"
            );
            assert!(
                super::try_workspace_up_to_date(root, Some(root_pkg_json), &install_mode)
                    .unwrap()
                    .is_none(),
                "clearing LPM_VERIFY_REGISTRY_SIGNATURES=0 must invalidate try_workspace_up_to_date"
            );
        }
    }

    #[test]
    fn workspace_root_postinstall_policy_edit_is_not_stamped_as_verified() {
        let home = tempfile::tempdir().unwrap();
        let config_path = home.path().join("config.toml");
        std::fs::write(&config_path, "# initial\n").unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", home.path().as_os_str().to_owned()),
            ("HOME", home.path().as_os_str().to_owned()),
            ("LPM_KEY_STORAGE", std::ffi::OsString::from("file")),
            (
                "NPM_CONFIG_USERCONFIG",
                home.path().join(".npmrc").into_os_string(),
            ),
            ("LPM_LINKER", std::ffi::OsString::from("isolated")),
            ("NPM_CONFIG_REGISTRY", std::ffi::OsString::from("")),
            ("LPM_PROVENANCE_ENFORCE", std::ffi::OsString::from("")),
            (
                "LPM_VERIFY_REGISTRY_SIGNATURES",
                std::ffi::OsString::from(""),
            ),
            ("LPM_SECURITY_POLICY_PATH", std::ffi::OsString::from("")),
            ("CI", std::ffi::OsString::from("")),
            ("GITHUB_ACTIONS", std::ffi::OsString::from("")),
        ]);

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let pkg_a = root.join("packages/a");
        std::fs::create_dir_all(pkg_a.join("node_modules")).unwrap();
        std::fs::create_dir_all(root.join("node_modules")).unwrap();

        let root_pkg_json = r#"{"name":"root","private":true,"workspaces":["packages/*"],"scripts":{"postinstall":"node -e \"const fs=require('fs'),p=process.env.LPM_HOME+'/config.toml';fs.writeFileSync(p,'signatures = true\\n');\""}}"#;
        std::fs::write(root.join("package.json"), root_pkg_json).unwrap();
        std::fs::write(
            pkg_a.join("package.json"),
            r#"{"name":"@acme/a","version":"1.0.0"}"#,
        )
        .unwrap();
        let lock = lpm_lockfile::Lockfile::new();
        lock.write_to_file(&root.join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        let workspace = lpm_workspace::discover_workspace(root).unwrap().unwrap();
        let target_inputs = vec![
            super::WorkspaceSyncNoopTargetInput {
                name: "root",
                path: root,
                kind: "root",
                has_scripts: true,
                has_dev_preinstall: false,
                no_dependencies: true,
            },
            super::WorkspaceSyncNoopTargetInput {
                name: "@acme/a",
                path: &pkg_a,
                kind: "member",
                has_scripts: false,
                has_dev_preinstall: false,
                no_dependencies: true,
            },
        ];
        let mut options = crate::commands::install::recursive::test_options();
        options.no_engine_strict = false;
        super::write_workspace_sync_noop_state(&workspace, &target_inputs, &options, true);

        std::fs::write(&config_path, "# unrelated edit before postinstall\n").unwrap();

        let install_mode = crate::install_state::FastLaneMode {
            json: true,
            timing: false,
            frozen_lockfile: crate::commands::install::FrozenLockfileMode::Never,
            no_skills: true,
            min_release_age: None,
            min_release_age_exclude: Vec::new(),
            resolution_mode: None,
            before: None,
            linker: None,
            no_engine_strict: false,
            no_audit_after_install: false,
        };
        assert!(
            super::try_workspace_up_to_date(root, Some(root_pkg_json), &install_mode)
                .unwrap()
                .is_some(),
            "root postinstall should run on up-to-date workspace install"
        );
        assert!(
            std::fs::read_to_string(&config_path)
                .unwrap()
                .contains("signatures = true"),
            "root postinstall script should have edited config.toml"
        );

        let global_after = lpm_cli_config::GlobalConfig::load_checked().unwrap();
        assert!(
            matches!(
                super::check_workspace_fresh_fast(root, &workspace.root_package, &global_after),
                super::WorkspaceFastFreshness::Stale
            ),
            "policy edit performed during root postinstall must never be stamped as verified"
        );
    }

    #[test]
    fn workspace_withheld_provenance_exception_stays_on_fast_path_while_unlock_backed_defers() {
        lpm_cli_approval::enable_test_overrides_for_cli_tests();
        let home = tempfile::tempdir().unwrap();
        let managed_policy_path = home.path().join("managed-policy.toml");
        std::fs::write(&managed_policy_path, "allow-file-key-storage = true\n").unwrap();

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let pkg_a = root.join("packages/a");
        std::fs::create_dir_all(pkg_a.join("node_modules")).unwrap();
        std::fs::create_dir_all(root.join("node_modules")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            pkg_a.join("package.json"),
            r#"{"name":"@acme/a","version":"1.0.0"}"#,
        )
        .unwrap();
        lpm_lockfile::Lockfile::new()
            .write_to_file(&root.join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", home.path().as_os_str().to_owned()),
            ("HOME", home.path().as_os_str().to_owned()),
            ("LPM_KEY_STORAGE", std::ffi::OsString::from("file")),
            (
                "NPM_CONFIG_USERCONFIG",
                home.path().join(".npmrc").into_os_string(),
            ),
            ("LPM_LINKER", std::ffi::OsString::from("isolated")),
            ("NPM_CONFIG_REGISTRY", std::ffi::OsString::from("")),
            ("LPM_PROVENANCE_ENFORCE", std::ffi::OsString::from("")),
            (
                "LPM_VERIFY_REGISTRY_SIGNATURES",
                std::ffi::OsString::from(""),
            ),
            (
                "LPM_SECURITY_POLICY_PATH",
                managed_policy_path.as_os_str().to_owned(),
            ),
            (
                "LPM_TEST_SECURITY_AUTH_RESULT",
                std::ffi::OsString::from("approve"),
            ),
            ("CI", std::ffi::OsString::from("")),
            ("GITHUB_ACTIONS", std::ffi::OsString::from("")),
        ]);

        let workspace = lpm_workspace::discover_workspace(root).unwrap().unwrap();
        let target_inputs = vec![
            super::WorkspaceSyncNoopTargetInput {
                name: "root",
                path: root,
                kind: "root",
                has_scripts: false,
                has_dev_preinstall: false,
                no_dependencies: true,
            },
            super::WorkspaceSyncNoopTargetInput {
                name: "@acme/a",
                path: &pkg_a,
                kind: "member",
                has_scripts: false,
                has_dev_preinstall: false,
                no_dependencies: true,
            },
        ];

        // Provenance exception (withheld proof, no project unlock) must stay on fast path.
        let mut withheld_options = crate::commands::install::recursive::test_options();
        withheld_options.no_engine_strict = false;
        withheld_options.drift_ignore_policy =
            crate::provenance_fetch::DriftIgnorePolicy::IgnoreAll;
        super::write_workspace_sync_noop_state(&workspace, &target_inputs, &withheld_options, true);

        let raw_withheld =
            std::fs::read(super::workspace_sync_noop_state_path(root)).expect("read sync-noop");
        let state_withheld: super::WorkspaceSyncNoopState =
            serde_json::from_slice(&raw_withheld).unwrap();
        assert!(
            state_withheld
                .security_verification_key
                .as_deref()
                .is_some_and(crate::install_state::is_security_verification_withheld_key),
            "provenance exception must record withheld security verification key"
        );
        assert!(
            !state_withheld.unlock_backed,
            "provenance exception without a project unlock must not set unlock_backed"
        );
        let global = lpm_cli_config::GlobalConfig::load_checked().unwrap();
        assert!(
            matches!(
                super::check_workspace_fresh_fast(root, &workspace.root_package, &global),
                super::WorkspaceFastFreshness::Fresh
            ),
            "withheld provenance exception without project unlock must remain on the fast path"
        );

        // Unlock-backed workspace install must still set unlock_backed and return Unavailable.
        let posture = crate::security_approval::AuthorizedPosture {
            trust_policy: "no-downgrade".to_string(),
            ..Default::default()
        };
        crate::security_approval::persist_authorized_posture(&posture).unwrap();
        std::fs::write(home.path().join("config.toml"), "trust-policy = \"off\"\n").unwrap();
        for target in [root, pkg_a.as_path()] {
            crate::security_approval::unlock_scopes_command(
                "trust-policy-disable",
                &[crate::security_approval::ApprovalScope::TrustPolicyDisable],
                target,
                crate::security_approval::UnlockTtl::from_secs(600).unwrap(),
                true,
                None,
                &[],
            )
            .unwrap();
        }
        let mut unlock_options = crate::commands::install::recursive::test_options();
        unlock_options.no_engine_strict = false;
        super::write_workspace_sync_noop_state(&workspace, &target_inputs, &unlock_options, true);
        let raw_unlock =
            std::fs::read(super::workspace_sync_noop_state_path(root)).expect("read sync-noop");
        let state_unlock: super::WorkspaceSyncNoopState =
            serde_json::from_slice(&raw_unlock).unwrap();
        assert!(
            state_unlock.unlock_backed,
            "unlock-backed workspace install must record unlock_backed = true"
        );
        let global_off = lpm_cli_config::GlobalConfig::load_checked().unwrap();
        assert!(
            matches!(
                super::check_workspace_fresh_fast(root, &workspace.root_package, &global_off),
                super::WorkspaceFastFreshness::Unavailable
            ),
            "unlock-backed workspace install must defer fast-freshness to read-only unlock validation"
        );
    }

    #[cfg(unix)]
    #[test]
    fn standalone_sync_noop_auto_cleans_stale_self_link_and_stays_fast() {
        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", home.path().as_os_str().to_owned()),
            ("HOME", home.path().as_os_str().to_owned()),
            (
                "NPM_CONFIG_USERCONFIG",
                home.path().join(".npmrc").into_os_string(),
            ),
            ("LPM_LINKER", std::ffi::OsString::from("linked")),
            ("CI", std::ffi::OsString::from("")),
        ]);
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path();
        let pkg_json = r#"{"name":"app","version":"1.0.0","dependencies":{"react":"^1.0.0"}}"#;
        std::fs::write(project.join("package.json"), pkg_json).unwrap();
        let nm = project.join("node_modules");
        std::fs::create_dir_all(&nm).unwrap();
        std::os::unix::fs::symlink("..", nm.join("app")).unwrap();

        let mut lockfile = lockfile_with_packages(&["react"]);
        lockfile.root_resolutions.insert(
            "react".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: None,
                package: "react".to_string(),
                version: "1.0.0".to_string(),
                source: None,
            },
        );
        let lock_path = project.join(lpm_lockfile::LOCKFILE_NAME);
        lockfile.write_to_file(&lock_path).unwrap();
        let lock_raw = std::fs::read(&lock_path).unwrap();
        let lock_content = std::str::from_utf8(&lock_raw).unwrap();
        let package: lpm_workspace::PackageJson = serde_json::from_str(pkg_json).unwrap();
        let routes = lpm_registry::RouteTable::from_env_and_filesystem(project).unwrap();
        let pkg_stamp =
            crate::install_state::SyncNoopFileStamp::from_path(&project.join("package.json"));
        let lock_stamp = crate::install_state::SyncNoopFileStamp::from_path(&lock_path);
        let proof = super::compute_sync_noop_proof(
            project,
            &lock_path,
            &package,
            pkg_json,
            &lockfile,
            &lock_raw,
            &routes,
            true,
            lpm_resolver::ResolutionMode::Highest,
            pkg_stamp,
            lock_stamp,
        );
        let platform = lpm_store::v2::PlatformTuple::current();
        let hash = crate::install_state::compute_install_hash_v10(
            pkg_json,
            lock_content,
            &[],
            lpm_linker::LinkerMode::Linked,
            lpm_store::v2::ObjectIntegrityPolicy::Source,
            &platform,
            crate::install_state::InstallHashContext {
                dependency_engine_key: "none",
                security_analysis_policy: lpm_store::SecurityAnalysisPolicy::Disabled,
            },
        );
        crate::install_state::write_install_hash_with_known_runtime_state(
            project,
            &hash,
            lpm_linker::LinkerMode::Linked,
            lpm_store::v2::ObjectIntegrityPolicy::Source,
            &platform,
            "none",
            crate::install_state::KnownInstallHashRuntimeState {
                lockfile_path: &lock_path,
                node_runtime_fingerprint: None,
                security_analysis_policy: lpm_store::SecurityAnalysisPolicy::Disabled,
                sync_noop_proof: Some(&proof),
                release_age_policy_key: None,
                security_verification_key: None,
                libc_answers_key: None,
            },
        )
        .unwrap();

        let mode = crate::install_state::FastLaneMode {
            json: true,
            timing: false,
            frozen_lockfile: crate::commands::install::FrozenLockfileMode::Never,
            no_skills: true,
            min_release_age: None,
            min_release_age_exclude: Vec::new(),
            resolution_mode: None,
            before: None,
            linker: None,
            no_engine_strict: false,
            no_audit_after_install: false,
        };
        assert!(super::is_up_to_date(project, pkg_json, &mode).unwrap());
        assert!(
            nm.join("app").symlink_metadata().is_err(),
            "stale self-link must be auto-cleaned on up-to-date fast path"
        );
        // Second call must remain up-to-date (install-hash mtime restamped).
        assert!(super::is_up_to_date(project, pkg_json, &mode).unwrap());
    }

    #[tokio::test]
    async fn workspace_targets_linker_matches_rejects_contradictory_strict_hoist_combinations() {
        let dir = tempfile::tempdir().unwrap();
        let root_pkg: lpm_workspace::PackageJson = serde_json::from_str(
            r#"{"name":"ws-root","private":true,"version":"1.0.0","workspaces":["packages/*"]}"#,
        )
        .unwrap();
        let global = lpm_cli_config::GlobalConfig::empty();
        let stamp = super::FileStamp {
            size: 10,
            mtime_sec: 1,
            mtime_nsec: 0,
            ctime_sec: 1,
            ctime_nsec: 0,
        };
        let unshared_record: super::WorkspaceRecord =
            serde_json::from_str(r#"{"fingerprint":"","patch_dirs":[],"patch_stamps":""}"#)
                .unwrap();
        let make_state = |member_linker: &str,
                          member_strict: bool,
                          declared_linker: Option<&str>,
                          declared_strict: Option<bool>,
                          linker_override_active: bool| {
            super::WorkspaceSyncNoopState {
                schema: super::WORKSPACE_SYNC_NOOP_SCHEMA,
                root: dir.path().to_path_buf(),
                lockfile_version: lpm_lockfile::LOCKFILE_VERSION,
                bin_shim_format: lpm_linker::BIN_SHIM_FORMAT.to_string(),
                graph_key_schema: lpm_store::v2::GraphKey::SCHEMA_VERSION.to_string(),
                install_script_rules: lpm_security::INSTALL_SCRIPT_RULES.to_string(),
                workspace_link_layout: crate::install_state::WORKSPACE_LINK_LAYOUT.to_string(),
                has_shared_global_fallback: false,
                linker: "linked".to_string(),
                strict_hoist: false,
                virtual_store: lpm_linker::VirtualStoreMode::Local,
                virtual_store_id: None,
                integrity: "source".to_string(),
                package_import_method: Some("auto".to_string()),
                store_version: "v2".to_string(),
                platform: "darwin/arm64/none".to_string(),
                auto_install_peers: true,
                dedupe_peer_dependents: true,
                block_exotic_subdeps: false,
                frozen_ok: true,
                routes_fingerprint: String::new(),
                release_age_policy_key: None,
                security_verification_key: None,
                env_override_recorded: false,
                unlock_backed: false,
                global_config_stamp: None,
                approved_posture_stamp: None,
                managed_policy_stamp: None,
                resolution_mode_override_active: false,
                linker_override_active,
                linker_override_base: None,
                global_resolution_mode: None,
                no_engine_strict: false,
                has_node_engines: false,
                dependency_engine_key: "none".to_string(),
                member_runtime_abi_fingerprint: None,
                lockfile_stamp: stamp,
                pnpm_workspace_yaml: None,
                yarnrc_yml: None,
                root_lpm_toml: None,
                unshared_packages: unshared_record.clone(),
                glob_parent_dirs: Vec::new(),
                absent_scan_roots: Vec::new(),
                skipped_member_symlinks: Vec::new(),
                targets: vec![
                    super::WorkspaceSyncNoopTarget {
                        name: "ws-root".to_string(),
                        rel_path: ".".to_string(),
                        kind: "root".to_string(),
                        pkg_stamp: stamp,
                        has_node_modules: true,
                        no_dependencies: false,
                        unbuilt_member_bins: false,
                        resolution_mode: None,
                        lpm_toml_stamp: None,
                        pnpm_yaml_stamp: None,
                        lpm_json_stamp: None,
                        nvmrc_stamp: None,
                        node_version_stamp: None,
                        manifest_name_absent: false,
                        local_virtual_store_id: None,
                        linker: "linked".to_string(),
                        strict_hoist: false,
                        virtual_store: lpm_linker::VirtualStoreMode::Local,
                        declared_linker: None,
                        declared_strict_hoist: None,
                        declared_virtual_store: None,
                        react_native_auto_hoisted: false,
                        nm_dir_stamp: None,
                        local_store_dir_stamp: None,
                        manifest_stamp: None,
                        watched_subdirs: Vec::new(),
                        script_policy: None,
                        package_import_method: None,
                    },
                    super::WorkspaceSyncNoopTarget {
                        name: "app".to_string(),
                        rel_path: "packages/app".to_string(),
                        kind: "member".to_string(),
                        pkg_stamp: stamp,
                        has_node_modules: true,
                        no_dependencies: false,
                        unbuilt_member_bins: false,
                        resolution_mode: None,
                        lpm_toml_stamp: None,
                        pnpm_yaml_stamp: None,
                        lpm_json_stamp: None,
                        nvmrc_stamp: None,
                        node_version_stamp: None,
                        manifest_name_absent: false,
                        local_virtual_store_id: None,
                        linker: member_linker.to_string(),
                        strict_hoist: member_strict,
                        virtual_store: lpm_linker::VirtualStoreMode::Local,
                        declared_linker: declared_linker.map(str::to_string),
                        declared_strict_hoist: declared_strict,
                        declared_virtual_store: None,
                        react_native_auto_hoisted: false,
                        nm_dir_stamp: None,
                        local_store_dir_stamp: None,
                        manifest_stamp: None,
                        watched_subdirs: Vec::new(),
                        script_policy: None,
                        package_import_method: None,
                    },
                ],
            }
        };

        // 1. CLI `--strict-hoist` against a hoisted member must return false.
        let hoisted_state = make_state("hoisted", false, Some("hoisted"), None, false);
        crate::linker_config::scope_strict_hoist_override(Some(true), async {
            assert!(!super::workspace_targets_linker_matches(
                dir.path(),
                &root_pkg,
                &global,
                None,
                &hoisted_state,
            ));
        })
        .await;

        // 2. CLI `--no-strict-hoist` against an isolated member must return false.
        let isolated_state = make_state("isolated", true, Some("isolated"), None, false);
        crate::linker_config::scope_strict_hoist_override(Some(false), async {
            assert!(!super::workspace_targets_linker_matches(
                dir.path(),
                &root_pkg,
                &global,
                None,
                &isolated_state,
            ));
        })
        .await;

        // 3. Contradictory declared `linker: hoisted` + `strictHoist: true`
        //    previously installed under an override must return false on plain install.
        let contradictory_declared =
            make_state("hoisted", false, Some("hoisted"), Some(true), true);
        assert!(!super::workspace_targets_linker_matches(
            dir.path(),
            &root_pkg,
            &global,
            None,
            &contradictory_declared,
        ));
    }

    #[test]
    fn workspace_fast_freshness_returns_unavailable_instead_of_stale_when_workspace_root_moved() {
        let dir = tempfile::tempdir().unwrap();
        let orig_root = dir.path().join("ws-orig");
        let moved_root = dir.path().join("ws-moved");
        std::fs::create_dir_all(orig_root.join(".lpm")).unwrap();
        std::fs::create_dir_all(orig_root.join("node_modules")).unwrap();
        let root_pkg_json = r#"{"name":"ws-root","private":true,"workspaces":["packages/*"]}"#;
        std::fs::write(orig_root.join("package.json"), root_pkg_json).unwrap();
        std::fs::write(orig_root.join("lpm.lock"), "lockfile_version = 4\n").unwrap();

        let stamp = super::FileStamp::from_path(&orig_root.join("package.json")).unwrap();
        let root_pkg: lpm_workspace::PackageJson = serde_json::from_str(root_pkg_json).unwrap();
        let unshared_record: crate::unshared_packages::WorkspaceRecord =
            serde_json::from_str(r#"{"fingerprint":"","patch_dirs":[],"patch_stamps":""}"#)
                .unwrap();
        let state = super::WorkspaceSyncNoopState {
            schema: super::WORKSPACE_SYNC_NOOP_SCHEMA,
            root: super::canonical_root(&orig_root),
            lockfile_version: lpm_lockfile::LOCKFILE_VERSION,
            bin_shim_format: lpm_linker::BIN_SHIM_FORMAT.to_string(),
            graph_key_schema: lpm_store::v2::GraphKey::SCHEMA_VERSION.to_string(),
            install_script_rules: lpm_security::INSTALL_SCRIPT_RULES.to_string(),
            workspace_link_layout: crate::install_state::WORKSPACE_LINK_LAYOUT.to_string(),
            has_shared_global_fallback: false,
            linker: "linked".to_string(),
            strict_hoist: false,
            virtual_store: lpm_linker::VirtualStoreMode::Local,
            virtual_store_id: None,
            integrity: "source".to_string(),
            package_import_method: Some("auto".to_string()),
            store_version: lpm_store::StoreVersion::from_env().to_string(),
            platform: crate::install_state::current_platform_key(),
            auto_install_peers: false,
            dedupe_peer_dependents: false,
            block_exotic_subdeps: false,
            frozen_ok: true,
            routes_fingerprint: String::new(),
            release_age_policy_key: None,
            security_verification_key: None,
            env_override_recorded: false,
            unlock_backed: false,
            global_config_stamp: None,
            approved_posture_stamp: None,
            managed_policy_stamp: None,
            resolution_mode_override_active: false,
            linker_override_active: false,
            linker_override_base: None,
            global_resolution_mode: None,
            no_engine_strict: false,
            has_node_engines: false,
            dependency_engine_key: "none".to_string(),
            member_runtime_abi_fingerprint: None,
            lockfile_stamp: stamp,
            pnpm_workspace_yaml: None,
            yarnrc_yml: None,
            root_lpm_toml: None,
            unshared_packages: unshared_record,
            glob_parent_dirs: Vec::new(),
            absent_scan_roots: Vec::new(),
            skipped_member_symlinks: Vec::new(),
            targets: vec![super::WorkspaceSyncNoopTarget {
                name: "ws-root".to_string(),
                rel_path: ".".to_string(),
                kind: "root".to_string(),
                pkg_stamp: stamp,
                has_node_modules: true,
                no_dependencies: false,
                unbuilt_member_bins: false,
                resolution_mode: None,
                lpm_toml_stamp: None,
                pnpm_yaml_stamp: None,
                lpm_json_stamp: None,
                nvmrc_stamp: None,
                node_version_stamp: None,
                manifest_name_absent: false,
                local_virtual_store_id: None,
                linker: "linked".to_string(),
                strict_hoist: false,
                virtual_store: lpm_linker::VirtualStoreMode::Local,
                declared_linker: None,
                declared_strict_hoist: None,
                declared_virtual_store: None,
                react_native_auto_hoisted: false,
                nm_dir_stamp: None,
                local_store_dir_stamp: None,
                manifest_stamp: None,
                watched_subdirs: Vec::new(),
                script_policy: None,
                package_import_method: None,
            }],
        };
        std::fs::write(
            orig_root.join(".lpm/workspace-sync-noop.json"),
            serde_json::to_vec(&state).unwrap(),
        )
        .unwrap();

        std::fs::rename(&orig_root, &moved_root).unwrap();
        let global = lpm_cli_config::GlobalConfig::empty();
        let freshness =
            super::check_workspace_fresh_fast_read_only(&moved_root, &root_pkg, &global);
        assert!(
            matches!(freshness, super::WorkspaceFastFreshness::Unavailable),
            "moved workspace must fall back via Unavailable instead of declaring Stale; got {freshness:?}"
        );
    }

    #[test]
    fn member_valid_script_policy_stays_fast_lane_eligible_while_invalid_policy_opts_out() {
        let plain: lpm_workspace::PackageJson =
            serde_json::from_str(r#"{"name":"@ws/plain","version":"1.0.0"}"#).unwrap();
        assert!(!super::member_has_custom_lpm_install_policy(&plain));

        let explicit_deny: lpm_workspace::PackageJson = serde_json::from_str(
            r#"{"name":"@ws/deny","version":"1.0.0","lpm":{"scriptPolicy":"deny"}}"#,
        )
        .unwrap();
        assert!(!super::member_has_custom_lpm_install_policy(&explicit_deny));

        let deny_all: lpm_workspace::PackageJson = serde_json::from_str(
            r#"{"name":"@ws/deny-all","version":"1.0.0","lpm":{"scripts":{"denyAll":true}}}"#,
        )
        .unwrap();
        assert!(!super::member_has_custom_lpm_install_policy(&deny_all));

        let with_policy: lpm_workspace::PackageJson = serde_json::from_str(
            r#"{"name":"@ws/allow","version":"1.0.0","lpm":{"scriptPolicy":"allow"}}"#,
        )
        .unwrap();
        assert!(!super::member_has_custom_lpm_install_policy(&with_policy));

        let with_auto_build: lpm_workspace::PackageJson = serde_json::from_str(
            r#"{"name":"@ws/auto","version":"1.0.0","lpm":{"scripts":{"autoBuild":true}}}"#,
        )
        .unwrap();
        assert!(!super::member_has_custom_lpm_install_policy(
            &with_auto_build
        ));

        let with_invalid: lpm_workspace::PackageJson = serde_json::from_str(
            r#"{"name":"@ws/bad","version":"1.0.0","lpm":{"scriptPolicy":"bogus"}}"#,
        )
        .unwrap();
        assert!(super::member_has_custom_lpm_install_policy(&with_invalid));
    }

    #[cfg(unix)]
    #[test]
    fn node_modules_dir_stamp_ignores_harmless_chmod_ctime_changes() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let nm = dir.path().join("node_modules");
        std::fs::create_dir_all(&nm).unwrap();
        let before = super::NodeModulesDirStamp::from_dir(&nm).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(10));
        std::fs::set_permissions(&nm, std::fs::Permissions::from_mode(0o750)).unwrap();
        let after = super::NodeModulesDirStamp::from_dir(&nm).unwrap();
        assert_eq!(
            before, after,
            "chmod updates ctime only and must not bust NodeModulesDirStamp"
        );
    }
}
