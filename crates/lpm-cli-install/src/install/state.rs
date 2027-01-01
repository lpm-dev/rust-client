use super::*;

pub(super) struct PostInstallSyncNoopProofContext<'a> {
    pub(super) routes: &'a lpm_registry::RouteTable,
    pub(super) auto_install_peers: bool,
    pub(super) resolution_mode: lpm_resolver::ResolutionMode,
    pub(super) parsed_lockfile: Option<(&'a lpm_lockfile::Lockfile, (u64, std::time::SystemTime))>,
}

fn workspace_has_member_node_engines(project_dir: &Path) -> bool {
    crate::workspace_discovery_cache::active_workspace(project_dir).is_some_and(|workspace| {
        workspace
            .members
            .iter()
            .any(|member| member.package.engines.contains_key("node"))
    })
}

pub(super) fn fold_member_runtime_abi_into_engine_key(
    project_dir: &Path,
    base_key: String,
) -> String {
    if let Some(abi) = super::linking::workspace_member_runtime_abi_scope(project_dir) {
        format!("{base_key}|abi:{abi}")
    } else {
        base_key
    }
}

pub(super) fn split_member_runtime_abi_from_engine_key(key: &str) -> (&str, Option<&str>) {
    match key.split_once("|abi:") {
        Some((base, abi)) => (base, Some(abi)),
        None => (key, None),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn write_post_install_hash_with_proof(
    project_dir: &Path,
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: lpm_store::v2::ObjectIntegrityPolicy,
    security_analysis_policy: lpm_store::SecurityAnalysisPolicy,
    dependency_engine_policy: &crate::engine_check::DependencyEnginePolicy,
    release_age_policy_key: Option<&str>,
    security_verification_key: Option<&str>,
    proof_context: Option<PostInstallSyncNoopProofContext<'_>>,
) {
    if super::workspace::withhold_install_record(project_dir) {
        workspace_lockfile::release_active_projection_content();
        return;
    }
    if let Some(projection) = workspace_lockfile::active_workspace_projection_for_hash() {
        let base_dependency_engine_key = dependency_engine_policy.freshness_key_from_flags(
            projection.version_ok,
            projection.version_ok
                && (projection.has_dep_node_engines
                    || workspace_has_member_node_engines(project_dir)),
        );
        let node_runtime_fingerprint = match base_dependency_engine_key.as_str() {
            "none" | "legacy" | "0:disabled" => None,
            _ => dependency_engine_policy.resolved_node_runtime_fingerprint(),
        };
        let dependency_engine_key =
            fold_member_runtime_abi_into_engine_key(project_dir, base_dependency_engine_key);
        if let Err(e) = write_post_install_hash_for_workspace_projection(
            project_dir,
            linker_mode,
            object_integrity_policy,
            security_analysis_policy,
            &dependency_engine_key,
            node_runtime_fingerprint,
            release_age_policy_key,
            security_verification_key,
            projection,
        ) {
            tracing::warn!(
                "failed to write `.lpm/install-hash` after install ({e}) — \
                 the next freshness check will fall through to the slow path"
            );
        }
        workspace_lockfile::release_active_projection_content();
        return;
    }
    let lock = workspace_lockfile::active_lockfile_snapshot(project_dir);
    let base_dependency_engine_key = dependency_engine_policy.freshness_key_with_extra_constraints(
        &lock.content,
        workspace_has_member_node_engines(project_dir),
    );
    let node_runtime_fingerprint = match base_dependency_engine_key.as_str() {
        "none" | "legacy" | "0:disabled" => None,
        _ => dependency_engine_policy.resolved_node_runtime_fingerprint(),
    };
    let dependency_engine_key =
        fold_member_runtime_abi_into_engine_key(project_dir, base_dependency_engine_key);
    if let Err(e) = write_post_install_hash_with_context_and_proof(
        project_dir,
        linker_mode,
        object_integrity_policy,
        security_analysis_policy,
        &dependency_engine_key,
        node_runtime_fingerprint,
        release_age_policy_key,
        security_verification_key,
        &lock,
        proof_context,
    ) {
        tracing::warn!(
            "failed to write `.lpm/install-hash` after install ({e}) — \
             the next freshness check will fall through to the slow path"
        );
    }
    drop(lock);
    workspace_lockfile::release_active_projection_content();
}

#[allow(clippy::too_many_arguments)]
fn write_post_install_hash_for_workspace_projection(
    project_dir: &Path,
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: lpm_store::v2::ObjectIntegrityPolicy,
    security_analysis_policy: lpm_store::SecurityAnalysisPolicy,
    dependency_engine_key: &str,
    node_runtime_fingerprint: Option<&str>,
    release_age_policy_key: Option<&str>,
    security_verification_key: Option<&str>,
    projection: workspace_lockfile::ActiveWorkspaceProjectionHash,
) -> std::io::Result<()> {
    let pkg = crate::install_state::read_text_regular_file_capped_with_stamp(
        &project_dir.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )
    .map(|(pkg, _)| pkg)
    .unwrap_or_default();
    let file_link_input = crate::install_state::collect_installed_file_link_manifest_input(
        project_dir,
        &pkg,
        lpm_store::StoreVersion::from_env(),
        crate::install_state::LockRootPeerHint::Known(projection.uses_root_peer_providers),
    );
    let platform = lpm_store::v2::PlatformTuple::current();
    let mut stream_err: Option<lpm_lockfile::LockfileError> = None;
    let hash = crate::install_state::compute_install_hash_v10_streamed_with_manifests(
        &pkg,
        |hasher| {
            if let Err(err) = (projection.stream_projection)(hasher) {
                stream_err = Some(err);
            }
        },
        |hasher| file_link_input.feed_to_hasher(hasher),
        linker_mode,
        object_integrity_policy,
        &platform,
        crate::install_state::InstallHashContext {
            dependency_engine_key,
            security_analysis_policy,
        },
    );
    if let Some(err) = stream_err {
        return Err(std::io::Error::other(format!(
            "failed to stream projected lockfile for install-hash: {err}"
        )));
    }
    let libc_answers_key = libc_answers_key_for(&projection.path);
    crate::install_state::write_install_hash_with_known_runtime_state_and_mtime_policy(
        project_dir,
        &hash,
        linker_mode,
        object_integrity_policy,
        &platform,
        dependency_engine_key,
        crate::install_state::KnownInstallHashRuntimeState {
            lockfile_path: &projection.path,
            node_runtime_fingerprint,
            security_analysis_policy,
            sync_noop_proof: None,
            release_age_policy_key,
            security_verification_key,
            libc_answers_key: libc_answers_key.as_deref(),
        },
        crate::install_state::InstallHashMtimePolicy::Disable,
    )
}

#[cfg(test)]
pub(super) fn write_post_install_hash_with_context(
    project_dir: &Path,
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: lpm_store::v2::ObjectIntegrityPolicy,
    security_analysis_policy: lpm_store::SecurityAnalysisPolicy,
    dependency_engine_key: &str,
    node_runtime_fingerprint: Option<&str>,
    lock: &workspace_lockfile::ActiveLockfileSnapshot,
) -> std::io::Result<()> {
    write_post_install_hash_with_context_and_proof(
        project_dir,
        linker_mode,
        object_integrity_policy,
        security_analysis_policy,
        dependency_engine_key,
        node_runtime_fingerprint,
        None,
        None,
        lock,
        None,
    )
}

/// The settings the install record of a project holds, which an install
/// that repeats that install, such as a refresh of its copies, uses again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedInstall {
    pub linker_mode: lpm_linker::LinkerMode,
    pub object_integrity_policy: lpm_store::v2::ObjectIntegrityPolicy,
    pub security_analysis_policy: lpm_store::SecurityAnalysisPolicy,
    release_age_policy_key: Option<String>,
    security_verification_key: Option<String>,
    /// The store generation the install used; `None` in a record written
    /// before records held it.
    pub store_version: Option<lpm_store::StoreVersion>,
    /// The options of the command that installed it.
    pub options: super::replay::ReplayedInstallOptions,
}

/// Why a project's install record can't be replayed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnrepeatableInstall {
    /// It has no complete record: an install that left something out, such
    /// as its dev dependencies, writes none.
    NoRecord,
    /// The record names an option this version can't repeat.
    UnknownOptions,
}

impl RecordedInstall {
    /// The text of `project_dir`'s install record, if it has one.
    pub fn read_text(project_dir: &Path) -> Option<String> {
        lpm_common::read_text_file_capped(
            &project_dir.join(".lpm").join("install-hash"),
            lpm_common::STATE_FILE_SIZE_CAP_BYTES,
        )
        .ok()
    }

    /// The settings an install record whose text is `record` holds.
    pub fn parse(record: &str) -> Result<Self, UnrepeatableInstall> {
        let line = |prefix: &str| record.lines().find_map(|line| line.strip_prefix(prefix));
        let complete = || -> Option<Self> {
            let security_analysis_policy = match line("a:")? {
                "enabled" => lpm_store::SecurityAnalysisPolicy::Enabled,
                "disabled" => lpm_store::SecurityAnalysisPolicy::Disabled,
                _ => return None,
            };
            // A complete record has its engine line; a replay records the
            // engine it checks against itself.
            line("e:")?;
            Some(Self {
                linker_mode: lpm_linker::LinkerMode::parse_str(line("l:")?).ok()?,
                object_integrity_policy: lpm_store::v2::ObjectIntegrityPolicy::parse(line("i:")?)?,
                security_analysis_policy,
                release_age_policy_key: crate::install_state::parse_release_age_policy_line(record)
                    .map(str::to_string),
                security_verification_key: crate::install_state::parse_security_verification_line(
                    record,
                )
                .map(str::to_string),
                store_version: line("v:").map(|value| lpm_store::StoreVersion::parse(Some(value))),
                options: super::replay::ReplayedInstallOptions::default(),
            })
        };
        let mut recorded = complete().ok_or(UnrepeatableInstall::NoRecord)?;
        if let Some(options) = line("o:") {
            recorded.options = super::replay::ReplayedInstallOptions::from_record_value(options)
                .ok_or(UnrepeatableInstall::UnknownOptions)?;
        }
        Ok(recorded)
    }

    /// Records `project_dir`'s install as current after a replay of its
    /// lockfile with these settings, which changed only its copies of local
    /// folders: with the settings and the engine checks (`dependency_engine_policy`)
    /// the replay used. A replay applies no release-age policy, so the
    /// record keeps the one the install applied.
    pub fn record_again(
        &self,
        project_dir: &Path,
        dependency_engine_policy: &crate::engine_check::DependencyEnginePolicy,
    ) -> std::io::Result<()> {
        if super::workspace::withhold_install_record(project_dir) {
            return Ok(());
        }
        let lock = workspace_lockfile::active_lockfile_snapshot(project_dir);
        let base_engine_key = dependency_engine_policy.freshness_key(&lock.content);
        let node_runtime_fingerprint = match base_engine_key.as_str() {
            "none" | "legacy" | "0:disabled" => None,
            _ => dependency_engine_policy.resolved_node_runtime_fingerprint(),
        };
        let dependency_engine_key =
            fold_member_runtime_abi_into_engine_key(project_dir, base_engine_key);
        write_post_install_hash_with_context_and_proof(
            project_dir,
            self.linker_mode,
            self.object_integrity_policy,
            self.security_analysis_policy,
            &dependency_engine_key,
            node_runtime_fingerprint,
            self.release_age_policy_key.as_deref(),
            self.security_verification_key.as_deref(),
            &lock,
            None,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn write_post_install_hash_with_context_and_proof(
    project_dir: &Path,
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: lpm_store::v2::ObjectIntegrityPolicy,
    security_analysis_policy: lpm_store::SecurityAnalysisPolicy,
    dependency_engine_key: &str,
    node_runtime_fingerprint: Option<&str>,
    release_age_policy_key: Option<&str>,
    security_verification_key: Option<&str>,
    lock: &workspace_lockfile::ActiveLockfileSnapshot,
    proof_context: Option<PostInstallSyncNoopProofContext<'_>>,
) -> std::io::Result<()> {
    write_post_install_hash_with_context_and_proof_with_hook(
        project_dir,
        linker_mode,
        object_integrity_policy,
        security_analysis_policy,
        dependency_engine_key,
        node_runtime_fingerprint,
        release_age_policy_key,
        security_verification_key,
        lock,
        proof_context,
        || {},
    )
}

#[allow(clippy::too_many_arguments)]
fn write_post_install_hash_with_context_and_proof_with_hook(
    project_dir: &Path,
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: lpm_store::v2::ObjectIntegrityPolicy,
    security_analysis_policy: lpm_store::SecurityAnalysisPolicy,
    dependency_engine_key: &str,
    node_runtime_fingerprint: Option<&str>,
    release_age_policy_key: Option<&str>,
    security_verification_key: Option<&str>,
    lock: &workspace_lockfile::ActiveLockfileSnapshot,
    proof_context: Option<PostInstallSyncNoopProofContext<'_>>,
    after_snapshot_read: impl FnOnce(),
) -> std::io::Result<()> {
    let (pkg, pkg_stamp, pkg_read_ok) =
        match crate::install_state::read_text_regular_file_capped_with_stamp(
            &project_dir.join("package.json"),
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        ) {
            Ok((pkg, stamp)) => (pkg, stamp, true),
            Err(_) => (String::new(), None, false),
        };
    let (lock_disk, lock_matches_on_disk, pre_read_lock_stamp) = if lock.is_workspace_projection {
        (None, false, None)
    } else if let Some(stamp) = lock.disk_stamp {
        (None, true, Some(stamp))
    } else {
        let disk = crate::install_state::read_regular_file_capped_with_stamp(
            &lock.path,
            lpm_common::STATE_FILE_SIZE_CAP_BYTES.max(64 * 1024 * 1024),
        );
        let matches = match &disk {
            Ok((lock_raw, _)) => lock_raw.as_slice() == lock.content.as_bytes(),
            Err(lpm_common::BoundedReadError::NotFound { .. }) => lock.content.is_empty(),
            Err(_) => false,
        };
        (Some(disk), matches, None)
    };
    // Compute the proof from the exact on-disk `package.json` and `lpm.lock`
    // bytes hashed into `.lpm/install-hash` so concurrent edits during install
    // cannot stamp a stale manifest verdict onto the new bytes.
    let sync_noop_proof = proof_context.and_then(|ctx| {
        if !pkg_read_ok
            || !lock_matches_on_disk
            || crate::install_state::package_json_needs_slow_freshness(&pkg)
            || lock.path != project_dir.join(lpm_lockfile::LOCKFILE_NAME)
            || crate::install_state::has_pnpm_workspace_yaml(project_dir)
            || crate::workspace_discovery_cache::find_workspace_root(project_dir)
                .ok()
                .flatten()
                .is_some()
        {
            return None;
        }
        let pkg_stripped = lpm_common::strip_utf8_bom_str(&pkg);
        let fresh_package: lpm_workspace::PackageJson = serde_json::from_str(pkg_stripped).ok()?;
        let (lock_raw, lock_stamp): (&[u8], Option<crate::install_state::SyncNoopFileStamp>) =
            if let Some(stamp) = pre_read_lock_stamp {
                (lock.content.as_bytes(), stamp)
            } else {
                let (raw, stamp) = lock_disk.as_ref()?.as_ref().ok()?;
                (raw.as_slice(), *stamp)
            };
        let shared_lockfile;
        let current_stamp = std::fs::metadata(&lock.path)
            .ok()
            .and_then(|meta| Some((meta.len(), meta.modified().ok()?)));
        let fresh_lockfile = if let Some((parsed, committed_stamp)) = ctx.parsed_lockfile
            && current_stamp == Some(committed_stamp)
        {
            parsed
        } else {
            let lock_raw_str = std::str::from_utf8(lock_raw).ok()?;
            shared_lockfile = lpm_lockfile::Lockfile::from_toml_shared(lock_raw_str).ok()?;
            shared_lockfile.as_ref()
        };
        Some(super::sync_noop::compute_sync_noop_proof(
            project_dir,
            &lock.path,
            &fresh_package,
            pkg_stripped,
            fresh_lockfile,
            lock_raw,
            ctx.routes,
            ctx.auto_install_peers,
            ctx.resolution_mode,
            pkg_stamp,
            lock_stamp,
        ))
    });
    let file_link_input = crate::install_state::collect_installed_file_link_manifest_input(
        project_dir,
        &pkg,
        lpm_store::StoreVersion::from_env(),
        crate::install_state::LockRootPeerHint::FromContent(&lock.content),
    );
    let platform = lpm_store::v2::PlatformTuple::current();
    let hash = crate::install_state::compute_install_hash_v10_streamed_with_manifests(
        &pkg,
        |hasher| {
            use sha2::Digest as _;
            hasher.update(lock.content.as_bytes());
        },
        |hasher| file_link_input.feed_to_hasher(hasher),
        linker_mode,
        object_integrity_policy,
        &platform,
        crate::install_state::InstallHashContext {
            dependency_engine_key,
            security_analysis_policy,
        },
    );
    let mtime_policy = if pkg_read_ok && lock_matches_on_disk {
        let verified_lock_stamp = if let Some(Some(stamp)) = pre_read_lock_stamp {
            Some(Some(stamp))
        } else {
            match lock_disk.as_ref() {
                Some(Ok((_, Some(stamp)))) => Some(Some(*stamp)),
                Some(Err(lpm_common::BoundedReadError::NotFound { .. }))
                    if lock.content.is_empty() =>
                {
                    Some(None)
                }
                _ => None,
            }
        };
        match (pkg_stamp, verified_lock_stamp) {
            (Some(pkg_stamp), Some(lock_stamp)) => {
                crate::install_state::InstallHashMtimePolicy::Verified {
                    pkg_stamp,
                    lock_stamp,
                }
            }
            _ => crate::install_state::InstallHashMtimePolicy::Disable,
        }
    } else {
        crate::install_state::InstallHashMtimePolicy::Disable
    };
    after_snapshot_read();
    let libc_answers_key = libc_answers_key_for(&lock.path);
    crate::install_state::write_install_hash_with_known_runtime_state_and_mtime_policy(
        project_dir,
        &hash,
        linker_mode,
        object_integrity_policy,
        &platform,
        dependency_engine_key,
        crate::install_state::KnownInstallHashRuntimeState {
            lockfile_path: &lock.path,
            node_runtime_fingerprint,
            security_analysis_policy,
            sync_noop_proof: sync_noop_proof.as_ref(),
            release_age_policy_key,
            security_verification_key,
            libc_answers_key: libc_answers_key.as_deref(),
        },
        mtime_policy,
    )
}

/// [`lpm_lockfile::Lockfile::libc_answers_key`] for the lockfile the install
/// reads, without reading past the header of a current one.
fn libc_answers_key_for(lockfile_path: &Path) -> Option<String> {
    if lpm_lockfile::read_lockfile_version_from_header(lockfile_path)
        .is_some_and(|version| version >= lpm_lockfile::LOCKFILE_VERSION_WITH_VERIFIED_LIBC)
    {
        return None;
    }
    workspace_lockfile::read_full_shared(lockfile_path)
        .ok()?
        .libc_answers_key()
}

pub(super) fn refresh_post_install_hash_after_manifest_finalize(
    project_dir: &Path,
) -> Result<(), LpmError> {
    let state_path = project_dir.join(".lpm").join("install-hash");
    let content =
        lpm_common::read_text_file_capped(&state_path, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
            .map_err(|e| {
                LpmError::Io(std::io::Error::new(
                    e.kind(),
                    format!(
                        "failed to read {} after finalizing package.json: {e}",
                        state_path.display(),
                    ),
                ))
            })?;
    let mut lines = content.lines();
    let _stored_hash = lines.next();
    let _stored_mtimes = lines.next();
    let linker_mode = lines
        .next()
        .and_then(|line| line.strip_prefix("l:"))
        .ok_or_else(|| {
            LpmError::Internal(format!(
                "{} is missing its linker mode",
                state_path.display(),
            ))
        })
        .and_then(|value| {
            lpm_linker::LinkerMode::parse_str(value).map_err(|e| {
                LpmError::Internal(format!(
                    "{} contains an invalid linker mode: {e}",
                    state_path.display(),
                ))
            })
        })?;
    let object_integrity_policy = lines
        .next()
        .and_then(|line| line.strip_prefix("i:"))
        .and_then(lpm_store::v2::ObjectIntegrityPolicy::parse)
        .ok_or_else(|| {
            LpmError::Internal(format!(
                "{} contains an invalid object integrity policy",
                state_path.display(),
            ))
        })?;
    let _stored_platform = lines.next();
    let security_analysis_policy = match lines.next().and_then(|line| line.strip_prefix("a:")) {
        Some("enabled") => lpm_store::SecurityAnalysisPolicy::Enabled,
        Some("disabled") => lpm_store::SecurityAnalysisPolicy::Disabled,
        _ => {
            return Err(LpmError::Internal(format!(
                "{} is missing its source-analysis policy",
                state_path.display(),
            )));
        }
    };
    let dependency_engine_key = lines
        .next()
        .and_then(|line| line.strip_prefix("e:"))
        .ok_or_else(|| {
            LpmError::Internal(format!(
                "{} is missing its dependency engine state",
                state_path.display(),
            ))
        })?;
    let node_runtime_fingerprint = lines
        .next()
        .and_then(|line| line.strip_prefix("n:"))
        .filter(|value| *value != "none");
    let release_age_policy_key = crate::install_state::parse_release_age_policy_line(&content);
    let security_verification_key =
        crate::install_state::parse_security_verification_line(&content);

    write_post_install_hash_with_context_and_proof(
        project_dir,
        linker_mode,
        object_integrity_policy,
        security_analysis_policy,
        dependency_engine_key,
        node_runtime_fingerprint,
        release_age_policy_key,
        security_verification_key,
        &workspace_lockfile::active_lockfile_snapshot(project_dir),
        None,
    )
    .map_err(|e| {
        LpmError::Io(std::io::Error::new(
            e.kind(),
            format!(
                "failed to refresh {} after finalizing package.json: {e}",
                state_path.display(),
            ),
        ))
    })
}

pub(super) struct InstallFreshnessInput<'a> {
    pub(super) client: &'a RegistryClient,
    pub(super) lpm_root: &'a lpm_common::LpmRoot,
    pub(super) project_dir: &'a Path,
    pub(super) pkg_json_path: &'a Path,
    pub(super) lockfile_path: &'a Path,
    pub(super) package: &'a lpm_workspace::PackageJson,
    pub(super) auto_install_peers: bool,
    pub(super) resolution_mode: lpm_resolver::ResolutionMode,
    pub(super) manifest_deps: &'a HashMap<String, String>,
    pub(super) root_optional_dependency_names: &'a HashSet<String>,
    pub(super) production_dependency_names: &'a HashSet<String>,
    pub(super) policy_extension_configs: &'a [policy_extensions::PolicyExtensionConfig],
    pub(super) force: bool,
    pub(super) offline: bool,
    /// The lockfile can't be rewritten, so a URL it no longer keeps stays.
    pub(super) frozen_lockfile: bool,
    pub(super) no_skills: bool,
    pub(super) restore_managed_skills: bool,
    pub(super) omit_policy: InstallOmitPolicy,
    pub(super) strict_integrity: bool,
    pub(super) strict_peer_dependencies: bool,
    pub(super) block_exotic_subdeps: bool,
    pub(super) linker_mode: lpm_linker::LinkerMode,
    pub(super) object_integrity_policy: lpm_store::v2::ObjectIntegrityPolicy,
    pub(super) security_analysis_policy: lpm_store::SecurityAnalysisPolicy,
    pub(super) dependency_engine_policy: &'a crate::engine_check::DependencyEnginePolicy,
    pub(super) release_age_policy_key: Option<&'a str>,
    pub(super) security_verification_freshness:
        &'a crate::install_state::SecurityVerificationFreshness,
    pub(super) store_version: lpm_store::StoreVersion,
    pub(super) compatibility_bin_names: &'a [String],
    pub(super) requested_add_count: Option<usize>,
    pub(super) script_policy_override: Option<crate::script_policy_config::ScriptPolicy>,
    pub(super) auto_build: bool,
    pub(super) audit_after_install: bool,
    pub(super) global_config: &'a lpm_cli_config::GlobalConfig,
    pub(super) json_output: bool,
    pub(super) emit_timing: bool,
    pub(super) timing_detail_mode: TimingDetailMode,
    pub(super) force_security_floor: bool,
    pub(super) target_set: Option<&'a [String]>,
    pub(super) emit_install_report: bool,
    pub(super) install_accounting: ManagedInstallAccounting,
    pub(super) start: Instant,
}

pub(super) struct InstallFreshnessResult {
    pub(super) setup_install_state_ms: u128,
    pub(super) cleanup_catalogs_in_pipeline: bool,
    /// The install the up-to-date path finished, when it did.
    pub(super) completed: Option<InstallCompletion>,
    /// Direct dependency versions from the up-to-date fast path so staged
    /// dist-tag / placeholder installs can still finalize without re-resolving.
    pub(super) direct_versions: HashMap<String, lpm_semver::Version>,
}

fn validated_lockfile_deps_for_freshness<'a>(
    project_dir: &Path,
    manifest_deps: &'a HashMap<String, String>,
) -> Option<(Cow<'a, HashMap<String, String>>, bool)> {
    if !manifest_deps
        .values()
        .any(|specifier| specifier.starts_with("workspace:"))
    {
        return Some((Cow::Borrowed(manifest_deps), false));
    }

    let workspace = crate::workspace_discovery_cache::discover_workspace(project_dir)
        .ok()
        .flatten()?;
    let mut lockfile_deps = manifest_deps.clone();
    if let Ok(index) = workspace::workspace_member_index(Some(&workspace)) {
        extract_indexed_workspace_protocol_deps(&mut lockfile_deps, &index).ok()?;
    } else {
        extract_workspace_protocol_deps(&mut lockfile_deps, &workspace).ok()?;
    }
    Some((Cow::Owned(lockfile_deps), true))
}

pub(super) async fn run_install_freshness_phase(
    input: InstallFreshnessInput<'_>,
) -> Result<InstallFreshnessResult, LpmError> {
    let cleanup_catalogs_in_pipeline = input.requested_add_count.is_none();
    if input.force
        || root_versions::active(input.project_dir)
        || input.offline
        || !input.omit_policy.is_default()
        || input.strict_peer_dependencies
        || workspace_resolution::root_provider_snapshot_required()
        || !input.project_dir.join("node_modules").exists()
        || !input.project_dir.join(".lpm/install-hash").exists()
    {
        // This caller only needs freshness; the general checker also computes a hash for dev.
        return Ok(InstallFreshnessResult {
            setup_install_state_ms: 0,
            cleanup_catalogs_in_pipeline,
            completed: None,
            direct_versions: HashMap::new(),
        });
    }
    let script_policy_cfg = crate::script_policy_config::ScriptPolicyConfig::from_lpm_config(
        input.package.lpm.as_ref(),
    )?;
    if crate::install_state::has_actionable_pending_blocked_scripts(
        input.project_dir,
        Some(input.package),
        input.script_policy_override,
        &script_policy_cfg,
        input.auto_build,
        input.global_config,
    ) {
        return Ok(InstallFreshnessResult {
            setup_install_state_ms: 0,
            cleanup_catalogs_in_pipeline,
            completed: None,
            direct_versions: HashMap::new(),
        });
    }
    let cached_state = lpm_common::read_text_file_capped(
        &input.project_dir.join(".lpm/install-hash"),
        lpm_common::STATE_FILE_SIZE_CAP_BYTES,
    )
    .ok();
    let stored_key = cached_state
        .as_deref()
        .and_then(crate::install_state::parse_release_age_policy_line);
    if (input.release_age_policy_key.is_some()
        || stored_key.is_some_and(|key| key.contains("mode:")))
        && stored_key != input.release_age_policy_key
    {
        return Ok(InstallFreshnessResult {
            setup_install_state_ms: 0,
            cleanup_catalogs_in_pipeline,
            completed: None,
            direct_versions: HashMap::new(),
        });
    }
    let stored_security_key = cached_state
        .as_deref()
        .and_then(crate::install_state::parse_security_verification_line);
    if !crate::install_state::security_verification_freshness_matches(
        stored_security_key,
        input.security_verification_freshness,
    ) {
        return Ok(InstallFreshnessResult {
            setup_install_state_ms: 0,
            cleanup_catalogs_in_pipeline,
            completed: None,
            direct_versions: HashMap::new(),
        });
    }
    let pkg_content_for_state = lpm_common::read_text_file_capped(
        input.pkg_json_path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )
    .unwrap_or_default();
    let setup_state_t = Instant::now();
    let DependencyEngineFreshnessDecision {
        key: dependency_engine_key,
        runtime_fingerprint_update,
    } = dependency_engine_freshness_key_for_state(
        input.project_dir,
        input.lockfile_path,
        input.dependency_engine_policy,
    );
    let install_state = crate::install_state::check_install_state_with_recorded_state(
        input.project_dir,
        &pkg_content_for_state,
        cached_state.as_deref(),
        input.linker_mode,
        input.object_integrity_policy,
        &dependency_engine_key,
        input.store_version,
        input.security_analysis_policy,
    );
    // The install record's mtime is the cutoff for changes in node_modules.
    // Only the install holding the project lock may advance it, after the check.
    if install_state.up_to_date
        && let RuntimeFingerprintUpdate::Replace(fingerprint) = runtime_fingerprint_update
        && let Err(error) = crate::install_state::refresh_install_hash_node_runtime_fingerprint(
            input.project_dir,
            &dependency_engine_key,
            fingerprint.as_deref(),
        )
    {
        tracing::debug!(
            "failed to refresh cached Node runtime fingerprint after revalidation: {error}"
        );
    }
    let setup_install_state_ms = setup_state_t.elapsed().as_millis();
    let compatibility_bins_ready = !input.store_version.uses_virtual_store()
        || input.compatibility_bin_names.is_empty()
        || lpm_linker::v2::project_compatibility_bins_ready(
            input.project_dir,
            input.compatibility_bin_names,
        );
    // A tree an older lockfile's Linux native rows were installed from is
    // current only if it was built with the libc answers known now; otherwise
    // a full install reconciles it and upgrades the lockfile.
    let libc_answers_current = !install_state.up_to_date
        || libc_answers_key_for(input.lockfile_path).is_none_or(|expected| {
            lpm_common::read_text_file_capped(
                &input.project_dir.join(".lpm").join("install-hash"),
                lpm_common::STATE_FILE_SIZE_CAP_BYTES,
            )
            .is_ok_and(|state| {
                crate::install_state::parse_libc_answers_line(&state) == Some(expected.as_str())
            })
        });
    let has_patched_dependencies = input
        .package
        .lpm
        .as_ref()
        .is_some_and(|lpm| !lpm.patched_dependencies.is_empty());
    let patches_intact =
        !has_patched_dependencies || crate::patch_state::outputs_match_disk(input.project_dir);
    let fast_path_base_eligible = install_state.up_to_date
        && patches_intact
        && compatibility_bins_ready
        && libc_answers_current;
    let route_table = fast_path_base_eligible
        .then(|| {
            RouteTable::from_env_and_filesystem_with_lpm_registry(
                input.project_dir,
                Some(input.client.base_url()),
            )
            .ok()
        })
        .flatten();
    let fast_path_result: Option<(Vec<InstallPackage>, Vec<String>)> = if fast_path_base_eligible {
        std::thread::scope(|scope| -> Result<_, LpmError> {
            let _runtime_probe = if !matches!(
                dependency_engine_key.as_str(),
                "none" | "legacy" | "0:disabled"
            ) && !input.dependency_engine_policy.node_resolution_is_ready()
            {
                std::thread::Builder::new()
                    .name("lpm-node-probe".to_owned())
                    .spawn_scoped(scope, || {
                        input.dependency_engine_policy.constrained_freshness_key()
                    })
                    .ok()
            } else {
                None
            };
            let gate_stats = GateStats::default();
            let workspace = crate::workspace_discovery_cache::active_workspace(input.project_dir);
            let fast =
                validated_lockfile_deps_for_freshness(input.project_dir, input.manifest_deps)
                    .and_then(|(mut lockfile_deps, workspace_deps_filtered)| {
                        let empty_workspace_target = workspace_deps_filtered
                            && lockfile_deps.is_empty()
                            && workspace_lockfile::exists(input.lockfile_path);
                        if empty_workspace_target && !input.json_output {
                            return Some((Vec::new(), None, Vec::new()));
                        }
                        let active_ws_root = workspace
                            .is_none()
                            .then(workspace_lockfile::active_workspace_root)
                            .flatten();
                        let found_root = active_ws_root.as_deref().and_then(|root| {
                            crate::workspace_discovery_cache::read_workspace_root_package(root).ok()
                        });
                        let needs_workspace_override_discovery = active_ws_root.is_some()
                            && [Some(input.package), found_root.as_ref()]
                                .into_iter()
                                .flatten()
                                .any(|pkg| {
                                    pkg.overrides
                                        .values()
                                        .chain(pkg.resolutions.values())
                                        .chain(pkg.pnpm_overrides_map().values())
                                        .chain(
                                            pkg.lpm
                                                .as_ref()
                                                .into_iter()
                                                .flat_map(|lpm| lpm.overrides.values()),
                                        )
                                        .any(|val| {
                                            let t = val.trim();
                                            t.starts_with("workspace:")
                                                || t.starts_with("catalog:")
                                                || t.starts_with('$')
                                                || (t.starts_with("npm:")
                                                    && t.contains("workspace:"))
                                        })
                                });
                        let discovered_ws = if needs_workspace_override_discovery {
                            active_ws_root.as_deref().and_then(|root| {
                                crate::workspace_discovery_cache::discover_workspace(root)
                                    .ok()
                                    .flatten()
                            })
                        } else {
                            None
                        };
                        let effective_workspace = workspace.as_deref().or(discovered_ws.as_deref());
                        let workspace_root = effective_workspace
                            .map(|workspace| &workspace.root_package)
                            .or(found_root.as_ref());
                        let has_any_overrides = [Some(input.package), workspace_root]
                            .into_iter()
                            .flatten()
                            .any(|pkg| {
                                !pkg.overrides.is_empty()
                                    || !pkg.resolutions.is_empty()
                                    || !pkg.pnpm_overrides_map().is_empty()
                                    || pkg
                                        .lpm
                                        .as_ref()
                                        .is_some_and(|lpm| !lpm.overrides.is_empty())
                            });
                        let (freshness_overrides, freshness_override_warnings) =
                            if has_any_overrides {
                                let mut catalog_buf = Vec::new();
                                match super::lockfile::prepare_override_resolution_state_with_warnings(
                                    super::lockfile::OverrideResolutionInput {
                                        package: input.package,
                                        workspace_root,
                                        workspace: effective_workspace,
                                        project_dir: Some(input.project_dir),
                                        catalog_resolutions: &mut catalog_buf,
                                    },
                                    false,
                                ) {
                                    Ok(state) => (Some(state.override_set), state.unsupported_warnings),
                                    Err(_) => (None, Vec::new()),
                                }
                            } else {
                                (None, Vec::new())
                            };
                        if empty_workspace_target {
                            return Some((Vec::new(), None, freshness_override_warnings));
                        }
                        let route_table = route_table.as_ref()?;
                        let catalog_resolutions = super::lockfile::current_catalog_resolutions(
                            input.package,
                            workspace_root,
                            effective_workspace,
                            Some(input.project_dir),
                            &mut lockfile_deps,
                        )?;
                        try_lockfile_fast_path_with_optional_roots(TryLockfileFastPathInput {
                            lockfile_path: input.lockfile_path,
                            deps: &lockfile_deps,
                            optional_root_names: input.root_optional_dependency_names,
                            catalog_resolutions: catalog_resolutions.as_resolutions(),
                            workspace: workspace.as_deref(),
                            route_table,
                            client: input.client,
                            gate_stats: &gate_stats,
                            accept_unsafe_sources: false,
                            allow_cold_unverified_empty_tarball: true,
                            overrides: freshness_overrides.as_ref(),
                            auto_install_peers: input.auto_install_peers,
                            store_context: Some((input.lpm_root, input.store_version)),
                            linked_member_dirs: &|| std::sync::Arc::new(HashSet::new()),
                        })
                        .and_then(|fast| {
                            let locked = fast.lockfile.importers.get(".").and_then(|importer| {
                                importer
                                    .workspace_root_peer_providers_fingerprint
                                    .as_deref()
                            });
                            let expected = crate::workspace_discovery_cache::
                        root_provider_fingerprint_for_locked_member(input.project_dir, locked);
                            // A lockfile holding a URL it no longer keeps
                            // needs an install to remove it, unless it's
                            // frozen.
                            let keeps_only_recordable_urls = input.frozen_lockfile
                                || gate_stats
                                    .query_string
                                    .load(std::sync::atomic::Ordering::Relaxed)
                                    == 0;
                            let locked_ext =
                                fast.lockfile.importers.get(".").and_then(|importer| {
                                    importer.package_extensions_fingerprint.as_deref()
                                });
                            let locked_pnpm_overrides_match =
                                fast.lockfile.importers.get(".").map_or(
                                    catalog_resolutions.pnpm_overrides().is_empty(),
                                    |importer| {
                                        &importer.pnpm_overrides
                                            == catalog_resolutions.pnpm_overrides()
                                    },
                                );
                            let scoped_peers_current = input.frozen_lockfile
                                || !super::lockfile::lockfile_needs_scoped_peer_refresh_with_install_packages(
                                    &fast.lockfile,
                                    &fast.packages,
                                );
                            if expected.as_deref().map(AsRef::as_ref) == locked
                                && locked_ext
                                    == catalog_resolutions.package_extensions_fingerprint()
                                && locked_pnpm_overrides_match
                                && keeps_only_recordable_urls
                                && scoped_peers_current
                            {
                                Some((fast.packages, Some(fast.lockfile), freshness_override_warnings))
                            } else {
                                None
                            }
                        })
                    });
            if let Some((mut packages, fast_lockfile, freshness_override_warnings)) = fast {
                let ambient_peer_installs: &[String] = fast_lockfile
                    .as_deref()
                    .map_or(&[], |lf| lf.ambient_peer_installs.as_slice());
                filter_omitted_packages(
                    &mut packages,
                    input.omit_policy,
                    OmittedRoots {
                        production: input.production_dependency_names,
                        optional: input.root_optional_dependency_names,
                    },
                    ambient_peer_installs,
                );
                if input.strict_integrity {
                    for package in &packages {
                        if package.integrity.is_none()
                            && install_package_is_registry_source(package)
                        {
                            return Err(LpmError::InstallPolicy(format!(
                                "--strict-integrity: {} has no integrity hash for {}@{}. \
                                 Run `lpm install` without --strict-integrity to repair {}.",
                                lpm_lockfile::LOCKFILE_NAME,
                                package.name,
                                package.version,
                                lpm_lockfile::LOCKFILE_NAME,
                            )));
                        }
                    }
                } else if !input.frozen_lockfile
                    && packages.iter().any(|package| {
                        package.integrity.is_none() && install_package_is_registry_source(package)
                    })
                {
                    // A mutable install must hydrate and repair missing lockfile
                    // integrity hashes rather than short-circuiting as up to date.
                    return Ok(None);
                }
                if input.block_exotic_subdeps
                    && super::lockfile::packages_have_non_direct_exotic_candidate(&packages)?
                {
                    let freshness_ws =
                        crate::workspace_discovery_cache::discover_workspace(input.project_dir)
                            .map_err(|error| LpmError::Workspace(error.to_string()))?;
                    let freshness_members =
                        super::workspace::workspace_member_index(freshness_ws.as_ref())?;
                    super::lockfile::enforce_block_exotic_subdeps_after_prescan(
                        &packages,
                        input.project_dir,
                        freshness_members.members(),
                    )?;
                }
                filter_platform_packages_for_install(&mut packages, ambient_peer_installs)?;
                filter_dependency_engine_packages_for_install(
                    &mut packages,
                    input.dependency_engine_policy,
                    ambient_peer_installs,
                )?;
                let skills_ready = input.no_skills
                    || selected_package_skills(&packages)?
                        .iter()
                        .all(|(name, version)| {
                            super::host::install_host().package_skill_version_is_materialized(
                                input.project_dir,
                                name,
                                version,
                            )
                        });
                Ok(skills_ready.then_some((packages, freshness_override_warnings)))
            } else {
                Ok(None)
            }
        })?
    } else {
        None
    };
    // A frozen install refuses a lockfile that no longer matches the project,
    // and an unchanged install hash doesn't excuse it from saying so.
    let fast_path_result = fast_path_result
        .filter(|_| !input.frozen_lockfile || frozen_install_still_accepts_lockfile(&input));
    let fast_path_packages = fast_path_result.as_ref().map(|(packages, _)| packages);
    let source_analysis_caches_ready = fast_path_packages.is_none_or(|packages| {
        source_analysis_caches_are_current(
            input.lpm_root,
            input.project_dir,
            packages,
            input.store_version,
            input.security_analysis_policy,
        )
    });
    let fast_path_policy_extension_stats = match (
        fast_path_packages,
        input.policy_extension_configs.is_empty(),
        source_analysis_caches_ready,
    ) {
        (Some(_), true, true) => None,
        (Some(packages), false, true) => Some(
            run_policy_extensions(
                input.policy_extension_configs,
                input.project_dir,
                packages,
                input.json_output,
            )
            .await?,
        ),
        _ => None,
    };
    if fast_path_base_eligible
        && let Some((fast_path_packages, freshness_override_warnings)) = fast_path_result
        && source_analysis_caches_ready
        && (input.policy_extension_configs.is_empty() || fast_path_policy_extension_stats.is_some())
    {
        let fast_path_packages = fast_path_packages.as_slice();
        if workspace_lockfile::active() {
            record_matched_workspace_root_patches_for_packages(
                input.project_dir,
                input.package,
                fast_path_packages,
            );
        }
        let request_client = UpToDateRequestClient::new(input.client, route_table.as_ref());
        crate::install_state::cleanup_stale_self_link_on_up_to_date(
            input.project_dir,
            input.package,
        );
        let mut warnings =
            verify_lpm_install_access(&request_client, fast_path_packages, input.json_output)
                .await?;
        if input.json_output {
            warnings.extend(freshness_override_warnings);
        }
        let direct = selected_package_skills(fast_path_packages)?
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        warnings.extend(
            install_project_skills(ProjectSkills {
                client: &request_client,
                project_dir: input.project_dir,
                dependencies: &[],
                direct: &direct,
                package_skills: !input.no_skills,
                managed_skills: input.restore_managed_skills,
                json_output: input.json_output,
            })
            .await,
        );
        let policy_extension_stats = if let Some(stats) = fast_path_policy_extension_stats {
            stats
        } else {
            run_policy_extensions(
                input.policy_extension_configs,
                input.project_dir,
                &[],
                input.json_output,
            )
            .await?
        };
        let catalogs_cleaned = if cleanup_catalogs_in_pipeline {
            cleanup_unused_catalogs_after_install(input.project_dir)?
        } else {
            false
        };
        if catalogs_cleaned {
            write_post_install_hash_with_proof(
                input.project_dir,
                input.linker_mode,
                input.object_integrity_policy,
                input.security_analysis_policy,
                input.dependency_engine_policy,
                input.release_age_policy_key,
                Some(&input.security_verification_freshness.key),
                None,
            );
        }
        let audit_summary_for_envelope: Option<host::InstallAuditSummary> = if input
            .audit_after_install
            && input.emit_install_report
        {
            if maybe_test_audit_after_install_should_fail() {
                tracing::warn!(
                    "audit-after-install failed: test-injected failure \
                         (LPM_TEST_AUDIT_AFTER_INSTALL_FAIL=1)"
                );
                None
            } else {
                match host::install_host()
                    .run_audit_install_summary(input.client, input.project_dir, input.store_version)
                    .await
                {
                    Ok(opt) => opt,
                    Err(e) => {
                        tracing::warn!("audit-after-install failed: {e}");
                        None
                    }
                }
            }
        } else {
            None
        };
        let attribution = report_pool_install_attribution(
            &request_client,
            fast_path_packages,
            input.install_accounting,
            input.json_output && input.emit_install_report,
        )
        .await;
        warnings.extend(attribution.warning);
        let elapsed = input.start.elapsed();
        let total_ms = elapsed.as_millis();
        if crate::install::workspace_materialization::current().is_none()
            && let Ok(canonical) = std::fs::canonicalize(input.project_dir)
        {
            let known_path = input.lpm_root.known_projects();
            let already_registered = lpm_common::known_projects::try_load(&known_path)
                .is_ok_and(|reg| reg.projects.iter().any(|entry| entry.path == canonical));
            if !already_registered {
                let _ = lpm_common::known_projects::register(&known_path, input.project_dir);
            }
        }
        if input.emit_install_report && attribution.completion.is_confirmed() {
            if input.json_output {
                let mut json = serde_json::json!({
                    "schema_version": crate::json_contract::INSTALL_JSON_SCHEMA_VERSION,
                    "success": true,
                    "up_to_date": true,
                    "warnings": warnings,
                    "duration_ms": total_ms as u64,
                    "counts": InstallCountSemantics {
                        resolved_package_row_count: fast_path_packages.len(),
                        ..InstallCountSemantics::default()
                    }.to_json(),
                    "timing": {
                        "resolve_ms": 0u128,
                        "fetch_ms": 0u128,
                        "link_ms": 0u128,
                        "total_ms": total_ms,
                        "waterfall": {
                            "setup_ms": total_ms,
                            "resolve_ms": 0u128,
                            "materialization_wait_ms": 0u128,
                            "commit_wait_ms": 0u128,
                            "post_resolve_work_ms": 0u128,
                            "pre_fetch_ms": 0u128,
                            "fetch_ms": 0u128,
                            "pre_link_ms": 0u128,
                            "link_ms": 0u128,
                            "link_await_ms": 0u128,
                            "link_finalize_ms": 0u128,
                            "tail_ms": 0u128,
                            "total_ms": total_ms,
                        },
                    },
                    "peer_conflicts": [],
                    "peer_issues": peer_issues_json_value(&[], &[]),
                    "security": {
                        "policy_extensions": policy_extension_stats.to_json(),
                    },
                });
                json["timing"]["policy_extensions"] = policy_extension_stats.to_json();
                if input.timing_detail_mode.enabled() {
                    json["timing"]["detail"] = setup_only_timing_detail_json(
                        input.timing_detail_mode,
                        total_ms,
                        setup_install_state_ms,
                        0,
                    );
                }
                attach_target_timing_semantics(&mut json["timing"]);
                if !input.emit_timing
                    && let Some(obj) = json.as_object_mut()
                {
                    obj.remove("timing");
                }
                if let Some(targets) = input.target_set {
                    json["target_set"] = serde_json::Value::Array(
                        targets.iter().map(|s| serde_json::json!(s)).collect(),
                    );
                }
                if let Some(summary) = &audit_summary_for_envelope {
                    json["audit_summary"] = summary.to_json();
                }
                crate::security_floor::attach_security_posture(
                    &mut json,
                    input.force_security_floor,
                );
                report_capture::emit_install_json(&json);
            } else {
                install_ui::done_untrusted(&format!("Up to date · {total_ms}ms"));
                if let Some(summary) = &audit_summary_for_envelope {
                    summary.print(true);
                }
            }
        }
        return Ok(InstallFreshnessResult {
            setup_install_state_ms,
            cleanup_catalogs_in_pipeline,
            completed: Some(attribution.completion),
            direct_versions: collect_direct_versions(fast_path_packages),
        });
    }

    Ok(InstallFreshnessResult {
        setup_install_state_ms,
        cleanup_catalogs_in_pipeline,
        completed: None,
        direct_versions: HashMap::new(),
    })
}

fn matched_root_patch_selectors<'a>(
    effective_patches: &HashMap<String, lpm_workspace::PatchedDependencyEntry>,
    inherited_root_keys: &HashSet<String>,
    is_root: bool,
    packages: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Vec<String> {
    if effective_patches.is_empty() || (!is_root && inherited_root_keys.is_empty()) {
        return Vec::new();
    }
    let parsed: Vec<(String, patch_engine::ParsedPatchKey, bool)> = effective_patches
        .keys()
        .filter_map(|key| {
            let from_root = is_root || inherited_root_keys.contains(key);
            patch_engine::parse_persisted_patch_key(key)
                .ok()
                .map(|parsed_key| (key.clone(), parsed_key, from_root))
        })
        .collect();
    if parsed.is_empty() {
        return Vec::new();
    }
    let patch_index = patch_engine::PatchIndex::build(&parsed);
    let mut matched = Vec::new();
    for (name, version) in packages {
        if !patch_index.contains_name(name) {
            continue;
        }
        if let Ok(Some((selector, _, &from_root))) = patch_index.resolve(name, version)
            && from_root
        {
            matched.push(selector.to_string());
        }
    }
    matched
}

fn record_matched_workspace_root_patches_for_packages(
    project_dir: &Path,
    package: &lpm_workspace::PackageJson,
    packages: &[InstallPackage],
) {
    let active_ws = crate::workspace_discovery_cache::active_workspace(project_dir);
    let fallback_root_dir = active_ws
        .is_none()
        .then(workspace_lockfile::active_workspace_root)
        .flatten();
    let fallback_root_pkg = fallback_root_dir
        .as_deref()
        .and_then(|root| crate::workspace_discovery_cache::read_workspace_root_package(root).ok());
    let ws_root_pkg = active_ws
        .as_deref()
        .map(|ws| &ws.root_package)
        .or(fallback_root_pkg.as_ref());
    let ws_root_dir = active_ws
        .as_deref()
        .map(|ws| ws.root.as_path())
        .or(fallback_root_dir.as_deref());
    let Some(root_lpm) = ws_root_pkg.and_then(|pkg| pkg.lpm.as_ref()) else {
        return;
    };
    if root_lpm.patched_dependencies.is_empty() {
        return;
    }
    let is_root = workspace_lockfile::active_importer_key().as_deref() == Some(".");
    let (effective_patches, inherited_root_keys) =
        validation::effective_patches_for_package(project_dir, package, ws_root_pkg, ws_root_dir);
    for selector in matched_root_patch_selectors(
        &effective_patches,
        &inherited_root_keys,
        is_root,
        packages
            .iter()
            .map(|p| (p.name.as_str(), p.version.as_str())),
    ) {
        workspace_lockfile::record_matched_root_patch(&selector);
    }
}

/// The client the up-to-date path sends its requests with, built when the
/// first request needs it, so an install that sends nothing reads no
/// `.npmrc` TLS file and has no security setting to warn about.
pub(super) struct UpToDateRequestClient<'a> {
    client: &'a RegistryClient,
    route_table: Option<&'a RouteTable>,
    configured: std::sync::OnceLock<RegistryClient>,
}

impl<'a> UpToDateRequestClient<'a> {
    pub(super) fn new(client: &'a RegistryClient, route_table: Option<&'a RouteTable>) -> Self {
        Self {
            client,
            route_table,
            configured: std::sync::OnceLock::new(),
        }
    }
}

impl super::accounting::InstallRequestClient for UpToDateRequestClient<'_> {
    fn request_client(&self) -> Result<&RegistryClient, LpmError> {
        if let Some(configured) = self.configured.get() {
            return Ok(configured);
        }
        let configured = up_to_date_request_client(self.client, self.route_table)?;
        Ok(self.configured.get_or_init(|| configured))
    }
}

/// `client` with the `.npmrc` TLS settings of the project's routes, which a
/// cold install applies before it sends anything too, and the same security
/// warnings. A silent refresh on its session takes the same settings. Each
/// origin's TLS files are read only when a request goes to it. Without
/// routes it is `client` as it is.
fn up_to_date_request_client(
    client: &RegistryClient,
    route_table: Option<&RouteTable>,
) -> Result<RegistryClient, LpmError> {
    let configured = client.clone_with_config();
    let Some(route_table) = route_table else {
        return Ok(configured);
    };
    super::source_resolution::warn_about_npmrc_security_settings(route_table);
    configured
        .with_npmrc_config(route_table.npmrc_config())
        .with_tls_overrides_for(route_table.tls_overrides(), &[])
}

fn frozen_install_still_accepts_lockfile(input: &InstallFreshnessInput<'_>) -> bool {
    let Ok(lockfile) = workspace_lockfile::read_metadata_shared(input.lockfile_path) else {
        return false;
    };
    let workspace = crate::workspace_discovery_cache::discover_workspace(input.project_dir)
        .ok()
        .flatten();
    super::validation::frozen_install_accepts_lockfile(
        input.project_dir,
        input.lockfile_path,
        input.package,
        workspace.as_deref(),
        &lockfile,
        input.auto_install_peers,
        input.resolution_mode,
    )
    .is_ok()
}

pub(super) fn source_analysis_caches_are_current(
    lpm_root: &lpm_common::LpmRoot,
    project_dir: &Path,
    packages: &[InstallPackage],
    store_version: lpm_store::StoreVersion,
    policy: lpm_store::SecurityAnalysisPolicy,
) -> bool {
    if !policy.is_enabled() {
        return true;
    }

    let store_v1 = PackageStore::from_root(lpm_root);
    let store_v2 = store_version
        .uses_virtual_store()
        .then(|| lpm_store::v2::Store::from_lpm_root_for_version(lpm_root, store_version));
    let mut checked: HashMap<PathBuf, String> = HashMap::with_capacity(packages.len());
    let linked_member_dirs = store_v2
        .as_ref()
        .map(|_| super::workspace::linked_member_dirs_for_packages(project_dir, packages))
        .unwrap_or_default();
    for package in packages {
        // A `link:` folder or a linked workspace member has no store object
        // to analyze.
        if (store_v2.is_some() && package.is_link_source())
            || package
                .linked_member_dir(project_dir, &linked_member_dirs)
                .is_some()
        {
            continue;
        }
        let (package_dir, source_integrity) = if let Some(store_v2) = store_v2.as_ref() {
            let sri = match package.source_kind() {
                Ok(lpm_lockfile::Source::Directory { .. })
                | Ok(lpm_lockfile::Source::Link { .. }) => {
                    let Some(source_dir) =
                        package.store_path_source_aware(&store_v1, project_dir, None)
                    else {
                        return false;
                    };
                    Cow::Owned(local_source_sri(
                        &package.name,
                        &package.version,
                        package.wrapper_id_for_source().as_deref(),
                        &source_dir,
                    ))
                }
                _ => {
                    let Some(sri) = package.integrity.as_deref() else {
                        return false;
                    };
                    Cow::Borrowed(sri)
                }
            };
            match store_v2.resolved_object_dir(sri.as_ref()) {
                Ok(path) => (path, sri.into_owned()),
                Err(_) => return false,
            }
        } else {
            match package.source_kind() {
                Ok(lpm_lockfile::Source::Directory { .. })
                | Ok(lpm_lockfile::Source::Link { .. }) => continue,
                _ => match package.store_path_source_aware(&store_v1, project_dir, None) {
                    // A v1 package's `.integrity` is the store's, written
                    // over anything the package shipped.
                    Some(path) => match lpm_store::read_recorded_source_integrity(&path) {
                        Some(sri) => (path, sri),
                        None => return false,
                    },
                    None => return false,
                },
            }
        };
        checked.insert(package_dir, source_integrity);
    }
    all_analysis_caches_readable(checked)
}

/// Verify every store entry has a readable cached analysis of the tarball
/// it came from. The reads are independent per-entry file loads, so large
/// projects fan them out across threads — this runs on the up-to-date fast
/// path where a sequential scan of hundreds of entries dominates the no-op
/// install.
fn all_analysis_caches_readable(package_dirs: HashMap<PathBuf, String>) -> bool {
    const PARALLEL_THRESHOLD: usize = 64;
    const MAX_THREADS: usize = 8;
    let readable = |(dir, source_integrity): &(PathBuf, String)| {
        lpm_security::behavioral::read_cached_analysis(dir, source_integrity).is_some()
    };
    if package_dirs.len() < PARALLEL_THRESHOLD {
        return package_dirs.into_iter().all(|entry| readable(&entry));
    }

    let dirs: Vec<(PathBuf, String)> = package_dirs.into_iter().collect();
    let threads = std::thread::available_parallelism()
        .map_or(4, |value| value.get())
        .clamp(1, MAX_THREADS);
    let chunk_size = dirs.len().div_ceil(threads);
    let missing = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        for chunk in dirs.chunks(chunk_size) {
            let missing = &missing;
            scope.spawn(move || {
                for entry in chunk {
                    if missing.load(std::sync::atomic::Ordering::Relaxed) {
                        return;
                    }
                    if !readable(entry) {
                        missing.store(true, std::sync::atomic::Ordering::Relaxed);
                        return;
                    }
                }
            });
        }
    });
    !missing.load(std::sync::atomic::Ordering::Relaxed)
}

fn dependency_engine_freshness_key_for_state(
    project_dir: &Path,
    lockfile_path: &Path,
    policy: &crate::engine_check::DependencyEnginePolicy,
) -> DependencyEngineFreshnessDecision {
    let unchanged = |key| DependencyEngineFreshnessDecision {
        key,
        runtime_fingerprint_update: RuntimeFingerprintUpdate::Keep,
    };
    let current_abi = super::linking::workspace_member_runtime_abi_scope(project_dir);
    let state_path = project_dir.join(".lpm").join("install-hash");
    if let Ok(state) =
        lpm_common::read_text_file_capped(&state_path, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
        && let Some(cached) = parse_cached_dependency_engine_state(&state)
    {
        let (base_cached_key, cached_abi) = split_member_runtime_abi_from_engine_key(cached.key);
        let mut decision = if matches!(base_cached_key, "none" | "legacy") {
            unchanged(base_cached_key.to_string())
        } else {
            let mut stripped = cached;
            stripped.key = base_cached_key;
            revalidate_dependency_engine_key(stripped, policy)
        };
        if cached_abi != current_abi.as_deref() {
            decision.key = match current_abi.as_deref() {
                Some(abi) => format!("{}|abi:{abi}", decision.key),
                None => decision.key,
            };
        } else if let Some(abi) = cached_abi {
            decision.key = format!("{}|abi:{abi}", decision.key);
        }
        return decision;
    }

    let base = if workspace_lockfile::active() {
        let lockfile = workspace_lockfile::active_lockfile_content(project_dir);
        policy.freshness_key_with_extra_constraints(
            &lockfile,
            workspace_has_member_node_engines(project_dir),
        )
    } else {
        let lockfile = lpm_common::read_text_file_capped(
            lockfile_path,
            lpm_lockfile::TOML_LOCKFILE_SIZE_CAP_BYTES,
        )
        .unwrap_or_default();
        policy.freshness_key_with_extra_constraints(
            &lockfile,
            workspace_has_member_node_engines(project_dir),
        )
    };
    unchanged(match current_abi.as_deref() {
        Some(abi) => format!("{base}|abi:{abi}"),
        None => base,
    })
}

pub fn dev_dependency_engine_key(
    project_dir: &Path,
    state: Option<&str>,
) -> Result<Cow<'static, str>, LpmError> {
    dev_dependency_engine_key_with_workspace_hint(project_dir, state, true)
}

pub fn dev_dependency_engine_key_with_workspace_hint(
    project_dir: &Path,
    state: Option<&str>,
    workspace_detected: bool,
) -> Result<Cow<'static, str>, LpmError> {
    let Some(cached) = state.and_then(parse_cached_dependency_engine_state) else {
        return Ok(Cow::Borrowed("none"));
    };
    let (base_key, cached_abi) = split_member_runtime_abi_from_engine_key(cached.key);
    let current_abi = if !workspace_detected && cached_abi.is_none() {
        None
    } else {
        super::linking::workspace_member_runtime_abi_scope(project_dir)
    };
    let fold = |base: String| -> Cow<'static, str> {
        match current_abi.as_deref() {
            Some(abi) => Cow::Owned(format!("{base}|abi:{abi}")),
            None => Cow::Owned(base),
        }
    };
    match base_key {
        "none" => {
            return Ok(if current_abi.is_none() {
                Cow::Borrowed("none")
            } else {
                fold("none".to_string())
            });
        }
        "legacy" => {
            return Ok(if current_abi.is_none() {
                Cow::Borrowed("legacy")
            } else {
                fold("legacy".to_string())
            });
        }
        _ => {}
    }
    let policy = crate::engine_check::prepare_dependency_policy_reusing(
        project_dir,
        false,
        true,
        crate::engine_check::NodeVersionReuse::recorded(cached.observed_node()),
    )?;
    if !base_key.starts_with(policy.freshness_prefix()) || cached_abi != current_abi.as_deref() {
        return Ok(fold(format!("{}stale", policy.freshness_prefix())));
    }
    // Dev has already resolved Node for the script. Reuse the command's
    // version cache and leave the install record untouched.
    Ok(fold(policy.constrained_freshness_key()))
}

fn revalidate_dependency_engine_key(
    cached: CachedDependencyEngineState<'_>,
    policy: &crate::engine_check::DependencyEnginePolicy,
) -> DependencyEngineFreshnessDecision {
    if !cached.key.starts_with(policy.freshness_prefix()) {
        return DependencyEngineFreshnessDecision {
            key: format!("{}stale", policy.freshness_prefix()),
            runtime_fingerprint_update: RuntimeFingerprintUpdate::Keep,
        };
    }
    if policy.is_engine_checks_disabled() {
        return DependencyEngineFreshnessDecision {
            key: "0:disabled".to_string(),
            runtime_fingerprint_update: if cached.runtime_fingerprint.is_some() {
                RuntimeFingerprintUpdate::Replace(None)
            } else {
                RuntimeFingerprintUpdate::Keep
            },
        };
    }
    let reusable = cached.runtime_fingerprint.is_some()
        && policy.can_reuse_constrained_freshness_key(cached.key);
    let probed_fingerprint = if reusable {
        policy.probe_node_runtime_fingerprint()
    } else {
        None
    };
    decide_dependency_engine_freshness(
        cached.key,
        cached.runtime_fingerprint,
        probed_fingerprint.as_deref(),
        reusable,
        || {
            let key = policy.constrained_freshness_key();
            let runtime_fingerprint = policy
                .resolved_node_runtime_fingerprint()
                .map(str::to_owned);
            ResolvedDependencyEngineFreshness {
                key,
                runtime_fingerprint,
            }
        },
    )
}

pub(super) struct CachedDependencyEngineState<'a> {
    pub(super) key: &'a str,
    pub(super) runtime_fingerprint: Option<&'a str>,
}

impl CachedDependencyEngineState<'_> {
    /// The Node version recorded in a constrained key, paired with the
    /// fingerprint it was observed under.
    pub(super) fn observed_node(&self) -> Option<lpm_runtime::effective::ObservedNodeVersion> {
        let (base_key, _) = split_member_runtime_abi_from_engine_key(self.key);
        let version = crate::engine_check::constrained_freshness_key_version(base_key)?;
        Some(lpm_runtime::effective::ObservedNodeVersion::new(
            self.runtime_fingerprint?,
            version,
        ))
    }
}

/// Node version that the last install recorded for `project_dir`.
pub(super) fn observed_node_from_install_state(
    project_dir: &Path,
) -> Option<lpm_runtime::effective::ObservedNodeVersion> {
    let state = lpm_common::read_text_file_capped(
        &project_dir.join(".lpm").join("install-hash"),
        lpm_common::STATE_FILE_SIZE_CAP_BYTES,
    )
    .ok()?;
    parse_cached_dependency_engine_state(&state)?.observed_node()
}

pub(super) fn parse_cached_dependency_engine_state(
    state: &str,
) -> Option<CachedDependencyEngineState<'_>> {
    let mut key = None;
    let mut runtime_fingerprint = None;
    let mut saw_runtime_fingerprint = false;

    for line in state.lines() {
        if let Some(value) = line.strip_prefix("e:")
            && key.replace(value).is_some()
        {
            return None;
        }
        if let Some(value) = line.strip_prefix("n:") {
            if saw_runtime_fingerprint {
                runtime_fingerprint = None;
                continue;
            }
            saw_runtime_fingerprint = true;
            if crate::install_state::is_node_runtime_fingerprint(value) {
                runtime_fingerprint = Some(value);
            }
        }
    }

    Some(CachedDependencyEngineState {
        key: key?,
        runtime_fingerprint,
    })
}

struct ResolvedDependencyEngineFreshness {
    key: String,
    runtime_fingerprint: Option<String>,
}

#[derive(Debug, Eq, PartialEq)]
enum RuntimeFingerprintUpdate {
    Keep,
    Replace(Option<String>),
}

struct DependencyEngineFreshnessDecision {
    key: String,
    runtime_fingerprint_update: RuntimeFingerprintUpdate,
}

fn decide_dependency_engine_freshness(
    stored_key: &str,
    stored_fingerprint: Option<&str>,
    probed_fingerprint: Option<&str>,
    stored_key_matches_current_policy: bool,
    revalidate: impl FnOnce() -> ResolvedDependencyEngineFreshness,
) -> DependencyEngineFreshnessDecision {
    if stored_key_matches_current_policy
        && stored_fingerprint
            .zip(probed_fingerprint)
            .is_some_and(|(stored, probed)| stored == probed)
    {
        return DependencyEngineFreshnessDecision {
            key: stored_key.to_string(),
            runtime_fingerprint_update: RuntimeFingerprintUpdate::Keep,
        };
    }

    let resolved = revalidate();
    let runtime_fingerprint_update = if resolved.key == stored_key {
        RuntimeFingerprintUpdate::Replace(resolved.runtime_fingerprint)
    } else {
        RuntimeFingerprintUpdate::Keep
    };
    DependencyEngineFreshnessDecision {
        key: resolved.key,
        runtime_fingerprint_update,
    }
}

/// Empty installs still need the same durable on-disk markers the
/// freshness cache keys on: `lpm.lock` and `node_modules/`. Without these, the empty-deps short-circuit would
/// succeed once but never become warm-cache fresh, so every later
/// `lpm install`, `lpm dev`, and sync fast-lane probe would fall back
/// to the slow path despite the manifest already being fully applied.
pub(super) fn materialize_empty_install_artifacts(
    project_dir: &Path,
    current_importer_snapshot: &lpm_lockfile::ImporterSnapshot,
    current_lockfile_patches: &lpm_lockfile::LockfilePatches,
) -> Result<bool, LpmError> {
    let lockfile_path = project_dir.join(lpm_lockfile::LOCKFILE_NAME);
    let prior_runtimes = lpm_lockfile::Lockfile::read_project_runtimes(project_dir).ok();
    let mut lockfile = lpm_lockfile::Lockfile::default();
    super::lockfile::record_locked_runtimes(
        project_dir,
        prior_runtimes.as_ref(),
        &mut lockfile.runtimes,
    )?;
    lockfile
        .importers
        .insert(".".to_string(), current_importer_snapshot.clone());
    lockfile.patches = current_lockfile_patches.clone();
    lockfile.metadata.scoped_peers = lockfile.has_peer_or_local_directory_state();
    let wrote_lockfile = if workspace_lockfile::stage(&lockfile) {
        false
    } else if lpm_lockfile::Lockfile::read_shared(&lockfile_path)
        .ok()
        .as_deref()
        == Some(&lockfile)
    {
        lpm_lockfile::remove_obsolete_binary_lockfile(&lockfile_path).map_err(|e| {
            LpmError::Lockfile(format!("failed to remove obsolete binary lockfile: {e}"))
        })?;
        false
    } else {
        lockfile
            .write_all(&lockfile_path)
            .map_err(|e| LpmError::Lockfile(format!("failed to write empty lockfile: {e}")))?;
        true
    };

    std::fs::create_dir_all(project_dir.join("node_modules")).map_err(LpmError::Io)?;
    Ok(wrote_lockfile)
}

#[cfg(test)]
mod dependency_engine_freshness_tests {
    use super::*;
    use std::cell::Cell;

    const FINGERPRINT_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const FINGERPRINT_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn dev_keeps_unconstrained_and_legacy_keys_without_resolving_node() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), "{").unwrap();
        for (state, expected) in [
            (None, "none"),
            (Some("hash\n"), "none"),
            (Some("hash\ne:none\n"), "none"),
            (Some("hash\ne:legacy\n"), "legacy"),
        ] {
            assert_eq!(
                dev_dependency_engine_key(dir.path(), state).unwrap(),
                expected
            );
        }

        // A recorded `0:disabled` key must NOT be echoed when the active
        // project policy has engine checks enabled (default `w:` or strict `1:`).
        let strict_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            strict_dir.path().join("package.json"),
            r#"{"name":"strict-dev","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(strict_dir.path().join(".npmrc"), "engine-strict=true\n").unwrap();
        let strict_key =
            dev_dependency_engine_key(strict_dir.path(), Some("hash\ne:0:disabled\nn:none\n"))
                .unwrap();
        assert_ne!(strict_key, "0:disabled");
        assert!(strict_key.starts_with("1:"), "got {strict_key}");

        // Under an actually disabled policy, `0:disabled` is preserved without
        // spawning Node and legacy `0:<ver>` migrates to `0:disabled`.
        let disabled_policy = crate::engine_check::prepare_dependency_policy_reusing(
            strict_dir.path(),
            true,
            true,
            crate::engine_check::NodeVersionReuse::default(),
        )
        .unwrap();
        let migrated = revalidate_dependency_engine_key(
            CachedDependencyEngineState {
                key: "0:22.11.0",
                runtime_fingerprint: Some(FINGERPRINT_A),
            },
            &disabled_policy,
        );
        assert_eq!(migrated.key, "0:disabled");
        assert_eq!(
            migrated.runtime_fingerprint_update,
            RuntimeFingerprintUpdate::Replace(None)
        );
        let reused = revalidate_dependency_engine_key(
            CachedDependencyEngineState {
                key: "0:disabled",
                runtime_fingerprint: None,
            },
            &disabled_policy,
        );
        assert_eq!(reused.key, "0:disabled");
        assert_eq!(
            reused.runtime_fingerprint_update,
            RuntimeFingerprintUpdate::Keep
        );
    }

    #[test]
    fn constrained_key_and_fingerprint_record_the_observed_node_version() {
        for (key, version) in [
            ("1:22.11.0", "22.11.0"),
            ("0:20.1.0", "20.1.0"),
            ("1:22.11.0|abi:node-22-arm64", "22.11.0"),
            ("0:20.1.0|abi:node-20-x64", "20.1.0"),
        ] {
            let state = format!("hash\ne:{key}\nn:{FINGERPRINT_A}\n");
            let cached = parse_cached_dependency_engine_state(&state).unwrap();
            assert_eq!(
                cached.observed_node(),
                Some(lpm_runtime::effective::ObservedNodeVersion::new(
                    FINGERPRINT_A,
                    version
                ))
            );
        }
        for state in [
            "hash\ne:none\nn:none\n".to_string(),
            "hash\ne:none|abi:node-22-arm64\nn:none\n".to_string(),
            "hash\ne:legacy\nn:none\n".to_string(),
            format!("hash\ne:1:unknown\nn:{FINGERPRINT_A}\n"),
            "hash\ne:1:22.11.0\nn:none\n".to_string(),
        ] {
            let cached = parse_cached_dependency_engine_state(&state).unwrap();
            assert_eq!(cached.observed_node(), None, "{state}");
        }
    }

    #[test]
    fn dev_dependency_engine_key_preserves_abi_suffix_in_heterogeneous_workspace() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"ws-root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(dir.path().join(".nvmrc"), "22\n").unwrap();
        let member = dir.path().join("packages/app");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(member.join("package.json"), r#"{"name":"app"}"#).unwrap();
        std::fs::write(member.join(".nvmrc"), "24\n").unwrap();
        std::fs::write(dir.path().join("lpm.lock"), "lockfile_version = 4\n").unwrap();

        let expected_abi = super::super::linking::workspace_member_runtime_abi_scope(&member)
            .expect("heterogeneous member must have runtime ABI scope");
        let cached_state = format!("hash\ne:none|abi:{expected_abi}\nn:none\n");
        let computed = dev_dependency_engine_key(&member, Some(&cached_state)).unwrap();
        assert_eq!(computed, format!("none|abi:{expected_abi}"));
    }

    #[test]
    fn matching_runtime_fingerprint_reuses_key_without_revalidation() {
        let revalidation_count = Cell::new(0);

        let decision = decide_dependency_engine_freshness(
            "1:22.0.0",
            Some(FINGERPRINT_A),
            Some(FINGERPRINT_A),
            true,
            || {
                revalidation_count.set(revalidation_count.get() + 1);
                ResolvedDependencyEngineFreshness {
                    key: "1:22.0.0".to_string(),
                    runtime_fingerprint: Some(FINGERPRINT_A.to_string()),
                }
            },
        );

        assert_eq!(decision.key, "1:22.0.0");
        assert_eq!(revalidation_count.get(), 0);
    }

    #[test]
    fn changed_runtime_fingerprint_invokes_revalidation() {
        let revalidation_count = Cell::new(0);

        decide_dependency_engine_freshness(
            "1:22.0.0",
            Some(FINGERPRINT_A),
            Some(FINGERPRINT_B),
            true,
            || {
                revalidation_count.set(revalidation_count.get() + 1);
                ResolvedDependencyEngineFreshness {
                    key: "1:22.0.0".to_string(),
                    runtime_fingerprint: Some(FINGERPRINT_B.to_string()),
                }
            },
        );

        assert_eq!(revalidation_count.get(), 1);
    }

    #[test]
    fn missing_runtime_fingerprint_invokes_revalidation() {
        let revalidation_count = Cell::new(0);

        decide_dependency_engine_freshness("1:22.0.0", None, Some(FINGERPRINT_A), true, || {
            revalidation_count.set(revalidation_count.get() + 1);
            ResolvedDependencyEngineFreshness {
                key: "1:22.0.0".to_string(),
                runtime_fingerprint: Some(FINGERPRINT_A.to_string()),
            }
        });

        assert_eq!(revalidation_count.get(), 1);
    }

    #[test]
    fn same_version_after_runtime_change_refreshes_fingerprint() {
        let decision = decide_dependency_engine_freshness(
            "1:22.0.0",
            Some(FINGERPRINT_A),
            Some(FINGERPRINT_B),
            true,
            || ResolvedDependencyEngineFreshness {
                key: "1:22.0.0".to_string(),
                runtime_fingerprint: Some(FINGERPRINT_B.to_string()),
            },
        );

        assert_eq!(
            decision.runtime_fingerprint_update,
            RuntimeFingerprintUpdate::Replace(Some(FINGERPRINT_B.to_string()))
        );
    }

    #[test]
    fn changed_version_invalidates_without_refreshing_old_state() {
        let decision = decide_dependency_engine_freshness(
            "1:22.0.0",
            Some(FINGERPRINT_A),
            Some(FINGERPRINT_B),
            true,
            || ResolvedDependencyEngineFreshness {
                key: "1:23.0.0".to_string(),
                runtime_fingerprint: Some(FINGERPRINT_B.to_string()),
            },
        );

        assert_eq!(decision.key, "1:23.0.0");
        assert_eq!(
            decision.runtime_fingerprint_update,
            RuntimeFingerprintUpdate::Keep
        );
    }

    #[test]
    fn malformed_runtime_fingerprint_is_not_reusable() {
        let cached =
            parse_cached_dependency_engine_state("hash\ne:1:22.0.0\nn:not-a-valid-fingerprint\n")
                .unwrap();

        assert_eq!(cached.runtime_fingerprint, None);
    }

    #[test]
    fn strictness_change_invokes_revalidation_even_when_fingerprint_matches() {
        let revalidation_count = Cell::new(0);

        decide_dependency_engine_freshness(
            "1:22.0.0",
            Some(FINGERPRINT_A),
            Some(FINGERPRINT_A),
            false,
            || {
                revalidation_count.set(revalidation_count.get() + 1);
                ResolvedDependencyEngineFreshness {
                    key: "0:22.0.0".to_string(),
                    runtime_fingerprint: Some(FINGERPRINT_A.to_string()),
                }
            },
        );

        assert_eq!(revalidation_count.get(), 1);
    }
}

#[cfg(test)]
mod workspace_freshness_tests {
    use super::*;

    #[test]
    fn validated_lockfile_deps_excludes_workspace_protocol_and_retains_registry_deps() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{
  "name": "workspace-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
        )
        .unwrap();
        let member_dir = dir.path().join("packages/member");
        std::fs::create_dir_all(&member_dir).unwrap();
        std::fs::write(
            member_dir.join("package.json"),
            r#"{
  "name": "workspace-member",
  "version": "1.0.0",
  "private": true
}"#,
        )
        .unwrap();
        let manifest_deps = HashMap::from([
            ("workspace-root".to_string(), "workspace:*".to_string()),
            ("registry-package".to_string(), "^1.0.0".to_string()),
        ]);

        let (lockfile_deps, workspace_deps_filtered) =
            validated_lockfile_deps_for_freshness(&member_dir, &manifest_deps).unwrap();

        assert!(workspace_deps_filtered);
        assert_eq!(
            lockfile_deps.as_ref(),
            &HashMap::from([("registry-package".to_string(), "^1.0.0".to_string())])
        );
    }

    #[test]
    fn post_install_hash_omits_sync_noop_proof_when_on_disk_lockfile_differs_from_installed_snapshot()
     {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path();
        let pkg_json =
            r#"{"name":"proof-race","version":"1.0.0","dependencies":{"react":"^1.0.0"}}"#;
        std::fs::write(project.join("package.json"), pkg_json).unwrap();
        std::fs::create_dir_all(project.join("node_modules")).unwrap();

        let make_lock = |version: &str| {
            let mut lock = lpm_lockfile::Lockfile::new();
            let instance_id = lpm_common::PackageInstanceId::derive("react", version, "npm", "");
            lock.add_package(lpm_lockfile::LockedPackage {
                instance_id: Some(instance_id),
                name: "react".to_string(),
                version: version.to_string(),
                ..lpm_lockfile::LockedPackage::default()
            });
            lock.root_resolutions.insert(
                "react".to_string(),
                lpm_lockfile::LockedRootResolution {
                    instance_id: Some(instance_id),
                    package: "react".to_string(),
                    version: version.to_string(),
                    source: None,
                },
            );
            lock.root_resolutions.insert(
                "react".to_string(),
                lpm_lockfile::LockedRootResolution {
                    instance_id: Some(instance_id),
                    package: "react".to_string(),
                    version: version.to_string(),
                    source: None,
                },
            );
            lock
        };
        let installed_lock = make_lock("1.0.0");
        let installed_content = installed_lock.to_toml().unwrap();

        // Substitute a second valid lockfile on disk with a different resolved version
        // while `lock.content` holds the originally installed lockfile snapshot.
        let substituted_lock = make_lock("1.0.1");
        let lock_path = project.join(lpm_lockfile::LOCKFILE_NAME);
        substituted_lock.write_to_file(&lock_path).unwrap();

        let routes = lpm_registry::RouteTable::from_env_and_filesystem(project).unwrap();
        let lock_snapshot = super::workspace_lockfile::ActiveLockfileSnapshot {
            path: lock_path,
            content: Arc::from(installed_content),
            is_workspace_projection: false,
            disk_stamp: None,
        };
        write_post_install_hash_with_context_and_proof(
            project,
            lpm_linker::LinkerMode::Hoisted,
            lpm_store::v2::ObjectIntegrityPolicy::Source,
            lpm_store::SecurityAnalysisPolicy::Disabled,
            "none",
            None,
            None,
            None,
            &lock_snapshot,
            Some(PostInstallSyncNoopProofContext {
                routes: &routes,
                auto_install_peers: true,
                resolution_mode: lpm_resolver::ResolutionMode::Highest,
                parsed_lockfile: None,
            }),
        )
        .unwrap();

        let state = std::fs::read_to_string(project.join(".lpm/install-hash")).unwrap();
        assert!(
            crate::install_state::SyncNoopLockfileProof::parse_from_state(&state).is_none(),
            "post-install hash must not emit a sync-noop proof when on-disk lpm.lock differs from lock.content:\n{state}"
        );
        let freshness =
            crate::install_state::check_install_state_with_linker_integrity_dependency_engine_and_security_analysis(
                project,
                pkg_json,
                lpm_linker::LinkerMode::Hoisted,
                lpm_store::v2::ObjectIntegrityPolicy::Source,
                "none",
                lpm_store::StoreVersion::V2,
                lpm_store::SecurityAnalysisPolicy::Disabled,
            );
        assert!(
            !freshness.up_to_date,
            "post-install hash must not stamp substituted lockfile mtime as up-to-date:\n{state}"
        );
    }

    #[test]
    fn post_install_hash_records_verified_read_mtime_when_lockfile_is_replaced_mid_write() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path();
        let pkg_json = r#"{"name":"app","version":"1.0.0","dependencies":{"react":"^1.0.0"}}"#;
        std::fs::write(project.join("package.json"), pkg_json).unwrap();
        std::fs::create_dir_all(project.join("node_modules")).unwrap();

        let make_lock = |version: &str| {
            let mut lock = lpm_lockfile::Lockfile::new();
            let instance_id = lpm_common::PackageInstanceId::derive("react", version, "npm", "");
            lock.add_package(lpm_lockfile::LockedPackage {
                instance_id: Some(instance_id),
                name: "react".to_string(),
                version: version.to_string(),
                ..lpm_lockfile::LockedPackage::default()
            });
            lock.root_resolutions.insert(
                "react".to_string(),
                lpm_lockfile::LockedRootResolution {
                    instance_id: Some(instance_id),
                    package: "react".to_string(),
                    version: version.to_string(),
                    source: None,
                },
            );
            lock
        };
        let installed_lock = make_lock("1.0.0");
        let installed_content = installed_lock.to_toml().unwrap();
        let lock_path = project.join(lpm_lockfile::LOCKFILE_NAME);
        installed_lock.write_to_file(&lock_path).unwrap();
        let orig_mtime = std::fs::metadata(&lock_path).unwrap().modified().unwrap();
        let replacement_mtime = orig_mtime + std::time::Duration::from_secs(5);
        let replacement_lock = make_lock("2.0.0");
        let replacement_path = lock_path.clone();

        let lock_snapshot = super::workspace_lockfile::ActiveLockfileSnapshot {
            path: lock_path,
            content: Arc::from(installed_content),
            is_workspace_projection: false,
            disk_stamp: None,
        };
        write_post_install_hash_with_context_and_proof_with_hook(
            project,
            lpm_linker::LinkerMode::Hoisted,
            lpm_store::v2::ObjectIntegrityPolicy::Source,
            lpm_store::SecurityAnalysisPolicy::Disabled,
            "none",
            None,
            None,
            None,
            &lock_snapshot,
            None,
            move || {
                replacement_lock.write_to_file(&replacement_path).unwrap();
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(&replacement_path)
                    .unwrap()
                    .set_modified(replacement_mtime)
                    .unwrap();
            },
        )
        .unwrap();

        let freshness =
            crate::install_state::check_install_state_with_linker_integrity_dependency_engine_and_security_analysis(
                project,
                pkg_json,
                lpm_linker::LinkerMode::Hoisted,
                lpm_store::v2::ObjectIntegrityPolicy::Source,
                "none",
                lpm_store::StoreVersion::V2,
                lpm_store::SecurityAnalysisPolicy::Disabled,
            );
        assert!(
            !freshness.up_to_date,
            "post-install hash must never stamp the replacement lockfile's mtime onto the old hash"
        );
    }

    #[test]
    fn post_install_hash_rejects_same_mtime_same_length_lockfile_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path();
        let pkg_json = r#"{"name":"app","version":"1.0.0","dependencies":{"react":"^1.0.0"}}"#;
        std::fs::write(project.join("package.json"), pkg_json).unwrap();
        std::fs::create_dir_all(project.join("node_modules")).unwrap();

        let make_lock = |version: &str| {
            let mut lock = lpm_lockfile::Lockfile::new();
            let instance_id = lpm_common::PackageInstanceId::derive("react", version, "npm", "");
            lock.add_package(lpm_lockfile::LockedPackage {
                instance_id: Some(instance_id),
                name: "react".to_string(),
                version: version.to_string(),
                ..lpm_lockfile::LockedPackage::default()
            });
            lock.root_resolutions.insert(
                "react".to_string(),
                lpm_lockfile::LockedRootResolution {
                    instance_id: Some(instance_id),
                    package: "react".to_string(),
                    version: version.to_string(),
                    source: None,
                },
            );
            lock
        };
        let installed_lock = make_lock("1.0.0");
        let installed_content = installed_lock.to_toml().unwrap();
        let replacement_lock = make_lock("2.0.0");
        let replacement_content = replacement_lock.to_toml().unwrap();
        assert_eq!(
            installed_content.len(),
            replacement_content.len(),
            "test fixture requires equal-length lockfiles"
        );
        let lock_path = project.join(lpm_lockfile::LOCKFILE_NAME);
        installed_lock.write_to_file(&lock_path).unwrap();
        let orig_mtime = std::fs::metadata(&lock_path).unwrap().modified().unwrap();
        let replacement_path = lock_path.clone();

        let lock_snapshot = super::workspace_lockfile::ActiveLockfileSnapshot {
            path: lock_path,
            content: Arc::from(installed_content),
            is_workspace_projection: false,
            disk_stamp: None,
        };
        write_post_install_hash_with_context_and_proof_with_hook(
            project,
            lpm_linker::LinkerMode::Hoisted,
            lpm_store::v2::ObjectIntegrityPolicy::Source,
            lpm_store::SecurityAnalysisPolicy::Disabled,
            "none",
            None,
            None,
            None,
            &lock_snapshot,
            None,
            move || {
                replacement_lock.write_to_file(&replacement_path).unwrap();
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(&replacement_path)
                    .unwrap()
                    .set_modified(orig_mtime)
                    .unwrap();
            },
        )
        .unwrap();

        let freshness =
            crate::install_state::check_install_state_with_linker_integrity_dependency_engine_and_security_analysis(
                project,
                pkg_json,
                lpm_linker::LinkerMode::Hoisted,
                lpm_store::v2::ObjectIntegrityPolicy::Source,
                "none",
                lpm_store::StoreVersion::V2,
                lpm_store::SecurityAnalysisPolicy::Disabled,
            );
        assert!(
            !freshness.up_to_date,
            "ordinary fast freshness check must reject a replacement lockfile even when its mtime and length match"
        );
    }

    #[test]
    fn post_install_hash_emits_verified_fast_path_stamps_for_unchanged_regular_files() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path();
        let pkg_json = r#"{"name":"app","version":"1.0.0"}"#;
        std::fs::write(project.join("package.json"), pkg_json).unwrap();
        std::fs::create_dir_all(project.join("node_modules")).unwrap();

        let lock = lpm_lockfile::Lockfile::new();
        let lock_content = lock.to_toml().unwrap();
        let lock_path = project.join(lpm_lockfile::LOCKFILE_NAME);
        lock.write_to_file(&lock_path).unwrap();

        let lock_snapshot = super::workspace_lockfile::ActiveLockfileSnapshot {
            path: lock_path,
            content: Arc::from(lock_content),
            is_workspace_projection: false,
            disk_stamp: None,
        };
        write_post_install_hash_with_context_and_proof_with_hook(
            project,
            lpm_linker::LinkerMode::Hoisted,
            lpm_store::v2::ObjectIntegrityPolicy::Source,
            lpm_store::SecurityAnalysisPolicy::Disabled,
            "none",
            None,
            None,
            None,
            &lock_snapshot,
            None,
            || {},
        )
        .unwrap();

        let state = std::fs::read_to_string(project.join(".lpm/install-hash")).unwrap();
        assert!(
            !state.contains("m:stale:stale"),
            "unchanged regular manifests must record verified mtimes rather than disabling fast path:\n{state}"
        );
        assert!(
            state.lines().any(|line| line.starts_with("t:")),
            "unchanged regular manifests must persist verified file stamps:\n{state}"
        );
        let freshness =
            crate::install_state::check_install_state_with_linker_integrity_dependency_engine_and_security_analysis(
                project,
                pkg_json,
                lpm_linker::LinkerMode::Hoisted,
                lpm_store::v2::ObjectIntegrityPolicy::Source,
                "none",
                lpm_store::StoreVersion::V2,
                lpm_store::SecurityAnalysisPolicy::Disabled,
            );
        assert!(
            freshness.up_to_date,
            "unchanged regular manifests must hit the fast freshness path:\n{state}"
        );
    }

    #[test]
    fn warm_root_patch_matching_respects_member_exact_override() {
        let mut effective = HashMap::new();
        effective.insert(
            "foo@^1".to_string(),
            lpm_workspace::PatchedDependencyEntry {
                path: "patches/foo-range.patch".to_string(),
                original_integrity: None,
            },
        );
        effective.insert(
            "foo@1.2.3".to_string(),
            lpm_workspace::PatchedDependencyEntry {
                path: "patches/foo-exact.patch".to_string(),
                original_integrity: Some("sha512-local".to_string()),
            },
        );
        let inherited = HashSet::from(["foo@^1".to_string()]);

        let shadowed =
            matched_root_patch_selectors(&effective, &inherited, false, [("foo", "1.2.3")]);
        assert!(
            shadowed.is_empty(),
            "member exact override must prevent root range selector from being marked matched: {shadowed:?}"
        );

        let fallback =
            matched_root_patch_selectors(&effective, &inherited, false, [("foo", "1.5.0")]);
        assert_eq!(
            fallback,
            vec!["foo@^1".to_string()],
            "non-overridden version must still record root range selector as matched"
        );
    }
}
