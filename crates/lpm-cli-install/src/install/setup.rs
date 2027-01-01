use super::*;

pub(super) struct InstallSetupInput<'a> {
    pub(super) project_dir: &'a Path,
    pub(super) policy_project_dir: &'a Path,
    pub(super) firewall_bypass_root: Option<&'a Path>,
    pub(super) json_output: bool,
    pub(super) frozen_lockfile: FrozenLockfileMode,
    pub(super) allow_new: bool,
    pub(super) strict_peer_dependencies_override: Option<bool>,
    pub(super) linker_override: Option<lpm_linker::LinkerMode>,
    pub(super) min_release_age_override: Option<u64>,
    pub(super) min_release_age_exclude: &'a [String],
    pub(super) resolution_mode_override: Option<lpm_resolver::ResolutionMode>,
    pub(super) timing: bool,
    pub(super) extra_declared_deps: &'a [String],
    pub(super) emit_notices: bool,
    pub(super) trusted_dependencies_override: Option<&'a lpm_workspace::TrustedDependencies>,
}

pub(super) struct InstallSetupContext {
    pub(super) timing_detail_mode: TimingDetailMode,
    pub(super) emit_timing: bool,
    pub(super) global_config: lpm_cli_config::GlobalConfig,
    pub(super) object_integrity_policy: lpm_store::v2::ObjectIntegrityPolicy,
    pub(super) verify_registry_signatures: bool,
    pub(super) registry_signature_timings:
        Option<Arc<crate::registry_signatures::RegistrySignatureTimings>>,
    pub(super) provenance_timings: Option<crate::provenance_fetch::ProvenanceTimings>,
    pub(super) npm_firewall_lookup_mode: NpmFirewallLookupMode,
    pub(super) npm_firewall_policy_profile: lpm_registry::client::NpmFirewallPolicyProfile,
    pub(super) npm_firewall_bypass: crate::firewall_bypass::FirewallBypassRules,
    pub(super) npm_firewall_chunk_size: usize,
    pub(super) policy_extension_configs: Vec<policy_extensions::PolicyExtensionConfig>,
    pub(super) force_security_floor: bool,
    pub(super) pkg_json_path: PathBuf,
    pub(super) lockfile_path: PathBuf,
    pub(super) frozen_lockfile_active: bool,
    pub(super) pkg: lpm_workspace::PackageJson,
    pub(super) npm_firewall_mode: crate::npm_firewall_config::NpmFirewallMode,
    pub(super) socket_firewall: super::socket_firewall::SocketFirewall,
    pub(super) effective_min_age_secs: u64,
    pub(super) resolver_min_age_secs: u64,
    pub(super) release_age_policy: crate::release_age_config::ReleaseAgePolicy,
    pub(super) release_age_strict: bool,
    /// See [`crate::release_age_config::ReleaseAgeConfig`].
    pub(super) release_age_checks_locked_versions: bool,
    pub(super) release_age_managed_cooldown_active: bool,
    pub(super) release_age_allow_unverifiable_registries: Vec<String>,
    pub(super) release_age_setting: Option<&'static str>,
    pub(super) effective_posture: crate::security_approval::EffectiveAuthorizedPosture,
    pub(super) resolver_trust_policy: lpm_resolver::TrustPolicyMode,
    pub(super) trust_policy_exclude: Vec<lpm_resolver::TrustPolicyExclusion>,
    pub(super) trust_policy_ignore_after_secs: Option<u64>,
    pub(super) block_exotic_subdeps: bool,
    pub(super) minimum_release_age_exclude: Vec<String>,
    pub(super) resolution_mode: lpm_resolver::ResolutionMode,
    pub(super) auto_install_peers: bool,
    pub(super) strict_peer_dependencies: bool,
    pub(super) pubgrub_opt_out: bool,
    pub(super) configured_linker_mode: lpm_linker::LinkerMode,
    pub(super) package_import_method: lpm_common::PackageImportMethod,
    pub(super) peer_conflict_auto_isolation_allowed: bool,
    pub(super) auto_isolated_peer_conflicts: bool,
    pub(super) linker_mode: lpm_linker::LinkerMode,
    pub(super) virtual_store_mode: lpm_linker::VirtualStoreMode,
    pub(super) store_version: lpm_store::StoreVersion,
    pub(super) manifest_deps: HashMap<String, String>,
    pub(super) root_optional_dependency_names: HashSet<String>,
    pub(super) production_dependency_names: HashSet<String>,
    pub(super) strict_deps_imports: Option<Vec<crate::intelligence::SourceImport>>,
}

pub fn validate_dependency_free_dev_config(project_dir: &Path) -> Result<(), LpmError> {
    let setup = prepare_install_setup_context(InstallSetupInput {
        project_dir,
        policy_project_dir: project_dir,
        firewall_bypass_root: None,
        json_output: false,
        frozen_lockfile: FrozenLockfileMode::Never,
        allow_new: false,
        strict_peer_dependencies_override: None,
        linker_override: None,
        min_release_age_override: None,
        min_release_age_exclude: &[],
        resolution_mode_override: None,
        timing: false,
        extra_declared_deps: &[],
        emit_notices: false,
        trusted_dependencies_override: None,
    })?;
    crate::source_analysis_config::resolve_install_time_source_analysis(
        &setup.global_config,
        project_dir,
        false,
    )?;
    crate::lpm_insights_config::read_fetch_lpm_security_insights(&setup.global_config)?;
    crate::lpm_skills_config::LpmSkillsPreference::Config.resolve(&setup.global_config)?;
    Ok(())
}

/// Fails where the project's `node_modules` can't be made: each package in
/// it is a link into LPM's package store, which a drive without links, such
/// as exFAT, and a network folder can't hold. It fails before anything is
/// resolved or downloaded.
fn refuse_a_project_without_links(project_dir: &Path) -> Result<(), LpmError> {
    let Ok(project) = cap_std::fs::Dir::open_ambient_dir(project_dir, cap_std::ambient_authority())
    else {
        return Ok(());
    };
    match lpm_common::volume::links_not_held(&project) {
        Some(why) => Err(LpmError::ProjectFile(format!(
            "LPM can't install into {}: {why}, and node_modules is made of links into LPM's package store. Move the project to a local NTFS drive",
            lpm_common::symlink::windows_plain_path(project_dir).display()
        ))),
        None => Ok(()),
    }
}

pub(super) fn prepare_install_setup_context(
    input: InstallSetupInput<'_>,
) -> Result<InstallSetupContext, LpmError> {
    refuse_a_project_without_links(input.project_dir)?;
    lpm_registry::timing::reset_metadata_http_versions();
    lpm_registry::timing::reset_metadata_detail();
    crate::build_state::reset_write_timing();
    crate::security_floor::clear_recorded_suppressions();

    let timing_detail_mode = TimingDetailMode::from_env();
    let emit_timing = crate::json_contract::install_timing_requested(input.timing);
    let global_config = lpm_cli_config::GlobalConfig::load_checked()?;
    lpm_cli_config::project_config::validate_project_toml_dir(input.project_dir)?;
    if !lpm_workspace::is_same_directory(input.policy_project_dir, input.project_dir) {
        lpm_cli_config::project_config::validate_project_toml_dir(input.policy_project_dir)?;
    }
    if let Ok(Some(ws)) =
        crate::workspace_discovery_cache::find_project_workspace(input.project_dir)
        && ws.declared
        && !lpm_workspace::is_same_directory(&ws.root, input.project_dir)
        && !lpm_workspace::is_same_directory(&ws.root, input.policy_project_dir)
    {
        lpm_cli_config::project_config::validate_project_toml_dir(&ws.root)?;
    }
    let object_integrity_policy = lpm_cli_config::resolve_object_integrity_policy(&global_config)?;
    let verify_registry_signatures = registry_signature_verification_enabled(&global_config);
    let registry_signature_timings = timing_detail_mode
        .enabled()
        .then(|| Arc::new(crate::registry_signatures::RegistrySignatureTimings::default()));
    let provenance_timings = timing_detail_mode
        .enabled()
        .then(crate::provenance_fetch::ProvenanceTimings::default);
    let npm_firewall_lookup_mode = NpmFirewallLookupMode::from_env();
    let npm_firewall_chunk_size = npm_firewall_chunk_size_from_env();
    let policy_extension_configs = load_policy_extension_configs(&global_config)?;
    let force_security_floor = crate::security_floor::force_security_floor_enabled(&global_config);

    let pkg_json_path = input.project_dir.join("package.json");
    let lockfile_path = input.project_dir.join(lpm_lockfile::LOCKFILE_NAME);
    let frozen_lockfile_active = input.frozen_lockfile.is_active(&lockfile_path);
    if !pkg_json_path.exists() {
        return Err(LpmError::NotFound(
            "no package.json found in current directory or any parent. \
             Run `lpm init` to create one, or `lpm install <pkg>` to auto-create."
                .to_string(),
        ));
    }

    let mut pkg = lpm_workspace::read_package_json(&pkg_json_path)
        .map_err(|e| LpmError::PackageJson(format!("failed to read package.json: {e}")))?;
    pkg.validate_dependency_specs_at(Some(&pkg_json_path))
        .map_err(LpmError::PackageJson)?;
    let discovered_workspace_root =
        crate::workspace_discovery_cache::find_workspace_root(input.project_dir)
            .map_err(|e| LpmError::Workspace(format!("failed to inspect workspace: {e}")))?;
    if input
        .project_dir
        .join("pnpm-workspace.yaml")
        .symlink_metadata()
        .is_ok()
        && discovered_workspace_root.is_none()
    {
        lpm_workspace::merge_standalone_pnpm_workspace_package_extensions(
            input.project_dir,
            &mut pkg,
        )
        .map_err(|e| LpmError::Workspace(format!("failed to read pnpm-workspace.yaml: {e}")))?;
    }
    if discovered_workspace_root.is_none() {
        validate_standalone_workspace_and_catalog_specs(&pkg, input.project_dir)?;
    }

    let (
        crate::npm_firewall_config::RuntimeFirewall {
            mode: npm_firewall_mode,
            policy_profile: npm_firewall_policy_profile,
            bypass: npm_firewall_bypass,
        },
        strict_deps_imports,
    ) = check_project_policy_with_strict_imports(
        &global_config,
        input.project_dir,
        input.policy_project_dir,
        input.firewall_bypass_root,
        &pkg_json_path,
        &pkg,
        input.json_output,
        input.extra_declared_deps,
        input.trusted_dependencies_override,
    )?;
    let socket_firewall = super::socket_firewall::SocketFirewall::resolve(
        &global_config,
        input.policy_project_dir,
        input.json_output,
    )?;

    let resolve_release_age = if frozen_lockfile_active {
        crate::release_age_config::ReleaseAgeResolver::resolve_config_for_locked_versions
    } else {
        crate::release_age_config::ReleaseAgeResolver::resolve_config_with_context
    };
    let release_age_config = resolve_release_age(
        &global_config,
        (input.policy_project_dir == input.project_dir).then_some(&pkg),
        input.policy_project_dir,
        input.min_release_age_override,
        input.min_release_age_exclude,
        input.json_output,
    )?;
    let effective_min_age_secs = release_age_config.minimum_release_age_secs;
    if input.allow_new && effective_min_age_secs > 0 {
        crate::security_approval::approve_project_runtime_override(
            crate::security_approval::ApprovalScope::CooldownBypass,
            input.policy_project_dir,
            input.json_output,
            crate::security_approval::ApprovalSource::CliFlag,
            "This install bypasses the minimum release age for this project.",
            &[],
        )?;
    }
    let resolver_min_age_secs = if input.allow_new {
        0
    } else {
        effective_min_age_secs
    };
    let release_age_policy = release_age_config.minimum_release_age_policy;
    let release_age_strict = release_age_config.release_age_strict;
    let release_age_checks_locked_versions = release_age_config.checks_locked_versions;
    let release_age_managed_cooldown_active = release_age_config.managed_cooldown_active;
    let release_age_allow_unverifiable_registries =
        release_age_config.allow_unverifiable_registries;
    let release_age_setting = release_age_config.package_manager_setting;
    let effective_posture = crate::security_approval::load_effective_authorized_posture()?;
    let trust_policy_config =
        crate::trust_policy_config::resolve_runtime_trust_policy_config_with_effective(
            &effective_posture,
            &global_config,
            input.policy_project_dir,
            input.json_output,
        )?;
    let resolver_trust_policy = trust_policy_config.mode;
    let trust_policy_exclude = trust_policy_config.excludes;
    let trust_policy_ignore_after_secs = trust_policy_config.ignore_after_secs;
    let block_exotic_subdeps =
        crate::exotic_subdeps_config::resolve_runtime_block_exotic_subdeps_with_effective(
            &effective_posture,
            &global_config,
            input.policy_project_dir,
            input.json_output,
        )?;
    let minimum_release_age_exclude = release_age_config.minimum_release_age_exclude;
    let resolution_mode = crate::resolution_mode_config::resolve_resolution_mode(
        input.project_dir,
        Some(&pkg),
        None,
        input.resolution_mode_override,
        Some(&global_config),
    )?;

    let auto_install_peers = resolve_auto_install_peers_in_dir(
        &pkg,
        input.project_dir,
        input.policy_project_dir,
        &global_config,
    );
    let strict_peer_dependencies = resolve_strict_peer_dependencies(
        input.strict_peer_dependencies_override,
        &pkg,
        &global_config,
    );
    let pubgrub_opt_out = std::env::var("LPM_RESOLVER").as_deref() == Ok("pubgrub");
    if pubgrub_opt_out && auto_install_peers {
        output::warn(
            "LPM_RESOLVER=pubgrub does not support eager peer auto-install \
             (lpm.autoInstallPeers = true). Missing peers will surface as \
             warnings only — the install tree will differ from the default \
             greedy-fusion resolver. To silence this warning, either unset \
             LPM_RESOLVER or set `lpm.autoInstallPeers = false` in package.json.",
        );
    }

    let (configured_linker_mode, linker_source) =
        crate::linker_config::resolve_effective_linker_with_source(
            input.linker_override,
            &pkg,
            &global_config,
            input.project_dir,
        )
        .map_err(|e| {
            LpmError::Config(format!(
                "{e} \
             Update the offending surface or override with \
             `--linker=<linked|isolated|hoisted>`."
            ))
        })?;
    crate::linker_config::validate_linker_strict_hoist_combination(
        configured_linker_mode,
        crate::linker_config::current_strict_hoist_override(),
        Some(&pkg),
    )
    .map_err(LpmError::Config)?;
    crate::linker_config::validate_linker_virtual_store_combination(
        configured_linker_mode,
        crate::linker_config::current_virtual_store_override(),
        Some(&pkg),
    )
    .map_err(LpmError::Config)?;
    let virtual_store_mode = crate::linker_config::resolve_effective_virtual_store_for_linker(
        configured_linker_mode,
        crate::linker_config::current_virtual_store_override(),
        Some(&pkg),
        &global_config,
        input.project_dir,
    )
    .map_err(|e| {
        LpmError::Config(format!(
            "{e} Update the offending surface or override with `--virtual-store=<local|global>`."
        ))
    })?;
    let package_import_method = crate::linker_config::resolve_effective_package_import_method(
        input.project_dir,
        &global_config,
        Some(&effective_posture),
    )?;
    let peer_conflict_auto_isolation_allowed = matches!(
        linker_source,
        crate::linker_config::LinkerModeSource::Default
    );
    let store_version = lpm_store::StoreVersion::from_env();
    let auto_isolated_peer_conflicts = peer_conflict_auto_isolation_allowed
        && lockfile_has_auto_isolated_peer_conflicts(&lockfile_path);
    let linker_mode = if auto_isolated_peer_conflicts {
        if store_version == lpm_store::StoreVersion::V1 {
            lpm_linker::LinkerMode::Isolated
        } else {
            lpm_linker::LinkerMode::Linked
        }
    } else {
        configured_linker_mode
    };
    if input.emit_notices {
        crate::linker_config::emit_react_native_linker_notice(
            input.project_dir,
            &pkg,
            linker_mode,
            linker_source,
            input.json_output,
        );
    }
    let mut manifest_deps = manifest_install_deps(&pkg);
    normalize_jsr_manifest_deps(&mut manifest_deps)?;
    let root_optional_dependency_names: HashSet<String> =
        pkg.optional_dependencies.keys().cloned().collect();
    let production_dependency_names: HashSet<String> = pkg
        .dependencies
        .keys()
        .chain(pkg.optional_dependencies.keys())
        .chain(pkg.peer_dependencies.keys().filter(|name| {
            !pkg.dev_dependencies.contains_key(*name)
                && !pkg
                    .peer_dependencies_meta
                    .get(*name)
                    .is_some_and(|meta| meta.optional)
        }))
        .cloned()
        .collect();
    reject_remote_tarball_url_deps_with_policy_extensions(
        &policy_extension_configs,
        &manifest_deps,
    )?;

    Ok(InstallSetupContext {
        timing_detail_mode,
        emit_timing,
        global_config,
        object_integrity_policy,
        verify_registry_signatures,
        registry_signature_timings,
        provenance_timings,
        npm_firewall_lookup_mode,
        npm_firewall_policy_profile,
        npm_firewall_bypass,
        npm_firewall_chunk_size,
        policy_extension_configs,
        force_security_floor,
        pkg_json_path,
        lockfile_path,
        frozen_lockfile_active,
        pkg,
        npm_firewall_mode,
        socket_firewall,
        effective_min_age_secs,
        resolver_min_age_secs,
        release_age_policy,
        release_age_strict,
        release_age_checks_locked_versions,
        release_age_managed_cooldown_active,
        release_age_allow_unverifiable_registries,
        release_age_setting,
        effective_posture,
        resolver_trust_policy,
        trust_policy_exclude,
        trust_policy_ignore_after_secs,
        block_exotic_subdeps,
        minimum_release_age_exclude,
        resolution_mode,
        auto_install_peers,
        strict_peer_dependencies,
        pubgrub_opt_out,
        configured_linker_mode,
        package_import_method,
        peer_conflict_auto_isolation_allowed,
        auto_isolated_peer_conflicts,
        linker_mode,
        virtual_store_mode,
        store_version,
        manifest_deps,
        root_optional_dependency_names,
        production_dependency_names,
        strict_deps_imports,
    })
}

pub(super) fn check_project_policy(
    global_config: &lpm_cli_config::GlobalConfig,
    project_dir: &Path,
    policy_project_dir: &Path,
    firewall_bypass_root: Option<&Path>,
    manifest_path: &Path,
    package: &lpm_workspace::PackageJson,
    json_output: bool,
) -> Result<crate::npm_firewall_config::RuntimeFirewall, LpmError> {
    check_project_policy_with_strict_imports(
        global_config,
        project_dir,
        policy_project_dir,
        firewall_bypass_root,
        manifest_path,
        package,
        json_output,
        &[],
        None,
    )
    .map(|(firewall, _)| firewall)
}

#[allow(clippy::too_many_arguments)]
fn check_project_policy_with_strict_imports(
    global_config: &lpm_cli_config::GlobalConfig,
    project_dir: &Path,
    policy_project_dir: &Path,
    firewall_bypass_root: Option<&Path>,
    manifest_path: &Path,
    package: &lpm_workspace::PackageJson,
    json_output: bool,
    extra_declared_deps: &[String],
    trusted_dependencies_override: Option<&lpm_workspace::TrustedDependencies>,
) -> Result<
    (
        crate::npm_firewall_config::RuntimeFirewall,
        Option<Vec<crate::intelligence::SourceImport>>,
    ),
    LpmError,
> {
    let strict_deps_imports = super::strict_deps::check(project_dir, package, extra_declared_deps)?;
    if let Some(trusted) = trusted_dependencies_override {
        crate::security_approval::verify_project_trust_candidate_authorized(
            policy_project_dir,
            trusted,
            json_output,
            crate::security_approval::ApprovalSource::ProjectConfig,
        )?;
    } else {
        crate::security_approval::ensure_project_policy_authorized(
            policy_project_dir,
            json_output,
            crate::security_approval::ApprovalSource::ProjectConfig,
        )?;
    }
    let firewall = crate::npm_firewall_config::resolve_runtime_firewall(
        global_config,
        policy_project_dir,
        json_output,
        match firewall_bypass_root {
            Some(root) => crate::npm_firewall_config::BypassRuleScope::ProjectAndGlobal(root),
            None if policy_project_dir == project_dir => {
                crate::npm_firewall_config::BypassRuleScope::ProjectAndGlobal(project_dir)
            }
            None => crate::npm_firewall_config::BypassRuleScope::GlobalOnly,
        },
    )?;
    crate::typosquat_guard::guard_manifest_direct_dependencies_in_context(
        project_dir,
        policy_project_dir,
        manifest_path,
        package,
        json_output,
    )?;
    Ok((firewall, strict_deps_imports))
}

/// Whether the install adds missing peers itself: the manifest's
/// `lpm.autoInstallPeers`, else the workspace root's `lpm.autoInstallPeers`
/// (when installing a workspace member), else the global `auto-install-peers`,
/// else yes.
pub(super) fn resolve_auto_install_peers(
    pkg: &lpm_workspace::PackageJson,
    global_config: &lpm_cli_config::GlobalConfig,
) -> bool {
    pkg.lpm
        .as_ref()
        .and_then(|l| l.auto_install_peers)
        .or_else(|| global_config.get_bool("auto-install-peers"))
        .unwrap_or(true)
}

pub(super) fn resolve_auto_install_peers_with_workspace_root(
    pkg: &lpm_workspace::PackageJson,
    workspace_root: Option<&lpm_workspace::PackageJson>,
    global_config: &lpm_cli_config::GlobalConfig,
) -> bool {
    pkg.lpm
        .as_ref()
        .and_then(|l| l.auto_install_peers)
        .or_else(|| {
            workspace_root
                .and_then(|root| root.lpm.as_ref())
                .and_then(|l| l.auto_install_peers)
        })
        .or_else(|| global_config.get_bool("auto-install-peers"))
        .unwrap_or(true)
}

pub(super) fn resolve_auto_install_peers_in_dir(
    pkg: &lpm_workspace::PackageJson,
    project_dir: &Path,
    policy_project_dir: &Path,
    global_config: &lpm_cli_config::GlobalConfig,
) -> bool {
    if let Some(val) = pkg.lpm.as_ref().and_then(|l| l.auto_install_peers) {
        return val;
    }
    let read_manifest_auto_install_peers = |dir: &Path| -> Option<bool> {
        let raw = lpm_common::read_text_file_capped(
            &dir.join("package.json"),
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        )
        .ok()?;
        let root_pkg = serde_json::from_str::<lpm_workspace::PackageJson>(
            lpm_common::strip_utf8_bom_str(&raw),
        )
        .ok()?;
        root_pkg.lpm.as_ref().and_then(|l| l.auto_install_peers)
    };
    match crate::workspace_discovery_cache::active_workspace_linker_context(project_dir) {
        Some((false, None)) => {
            if !lpm_workspace::is_same_directory(project_dir, policy_project_dir)
                && let Some(val) = read_manifest_auto_install_peers(policy_project_dir)
            {
                return val;
            }
            return global_config.get_bool("auto-install-peers").unwrap_or(true);
        }
        Some((_, Some(ws))) => {
            if let Some(val) = ws
                .root_package
                .lpm
                .as_ref()
                .and_then(|l| l.auto_install_peers)
            {
                return val;
            }
            return global_config.get_bool("auto-install-peers").unwrap_or(true);
        }
        Some((true, None)) | None => {}
    }
    if let Some(ws) = crate::workspace_discovery_cache::active_workspace(project_dir) {
        if let Some(val) = ws
            .root_package
            .lpm
            .as_ref()
            .and_then(|l| l.auto_install_peers)
        {
            return val;
        }
        return global_config.get_bool("auto-install-peers").unwrap_or(true);
    }
    if !lpm_workspace::is_same_directory(project_dir, policy_project_dir)
        && let Some(val) = read_manifest_auto_install_peers(policy_project_dir)
    {
        return val;
    }
    if let Ok(Some(ws)) = crate::workspace_discovery_cache::find_project_workspace(project_dir)
        && ws.declared
        && !lpm_workspace::is_same_directory(&ws.root, project_dir)
        && !lpm_workspace::is_same_directory(&ws.root, policy_project_dir)
        && let Some(val) = read_manifest_auto_install_peers(&ws.root)
    {
        return val;
    }
    global_config.get_bool("auto-install-peers").unwrap_or(true)
}

/// Resolve whether `autoInstallPeers` is enabled for `project_dir`, honoring
/// member manifest, workspace root manifest, and global config precedence.
pub fn auto_install_peers_enabled(project_dir: &Path, pkg: &lpm_workspace::PackageJson) -> bool {
    let global_config = lpm_cli_config::GlobalConfig::load();
    resolve_auto_install_peers_in_dir(pkg, project_dir, project_dir, &global_config)
}

/// Whether workspace resolution dedupes peer-dependent instances that differ
/// only by conflict-free optional peers (default `true`, matching pnpm).
///
/// Precedence:
/// 1. `package.json > lpm.dedupePeerDependents` (project, then workspace root)
/// 2. `.npmrc` `dedupe-peer-dependents=true|false`
/// 3. `~/.lpm/config.toml > dedupe-peer-dependents`
/// 4. Default `true`
pub(super) fn resolve_dedupe_peer_dependents(
    project_dir: &Path,
    pkg: Option<&lpm_workspace::PackageJson>,
    workspace_root: Option<&lpm_workspace::PackageJson>,
    global_config: &lpm_cli_config::GlobalConfig,
) -> bool {
    if let Some(val) = pkg
        .and_then(|p| p.lpm.as_ref())
        .and_then(|l| l.dedupe_peer_dependents)
    {
        return val;
    }
    if let Some(val) = workspace_root
        .and_then(|root| root.lpm.as_ref())
        .and_then(|l| l.dedupe_peer_dependents)
    {
        return val;
    }
    // Only walk workspace discovery when the caller did not already supply
    // `workspace_root`, avoiding per-member filesystem walks on hot paths.
    if workspace_root.is_none() {
        if let Some((_, distinct_ws)) =
            crate::workspace_discovery_cache::active_workspace_linker_context(project_dir)
        {
            if let Some(ws) = distinct_ws
                && let Some(val) = ws
                    .root_package
                    .lpm
                    .as_ref()
                    .and_then(|l| l.dedupe_peer_dependents)
            {
                return val;
            }
        } else if let Ok(Some((location, root_pkg))) =
            lpm_workspace::find_workspace_location_with_package(project_dir)
            && location.undeclared_project.is_none()
            && !lpm_workspace::is_same_directory(&location.root, project_dir)
            && let Some(val) = root_pkg.lpm.as_ref().and_then(|l| l.dedupe_peer_dependents)
        {
            return val;
        }
    }
    let home = lpm_common::npm_home_dir();
    if let Some(raw) = lpm_registry::NpmrcConfig::read_setting(
        project_dir,
        home.as_deref(),
        "dedupe-peer-dependents",
    ) {
        if raw.eq_ignore_ascii_case("false") {
            return false;
        }
        if raw.eq_ignore_ascii_case("true") {
            return true;
        }
    }
    if let Some(val) = global_config.get_bool("dedupe-peer-dependents") {
        return val;
    }
    true
}

/// Pre-computed workspace-level `dedupePeerDependents` and `strictHoist`
/// defaults loaded ONCE per workspace batch to avoid per-member config I/O.
pub(super) struct WorkspaceDedupePolicyBatch {
    global_config: lpm_cli_config::GlobalConfig,
    workspace_root_dir: Option<PathBuf>,
    canonical_workspace_root_dir: Option<PathBuf>,
    workspace_root_pkg: Option<lpm_workspace::PackageJson>,
    workspace_default_dedupe: bool,
    workspace_default_strict_hoist: bool,
}

impl WorkspaceDedupePolicyBatch {
    pub(super) fn load(workspace_root_dir: Option<&Path>) -> Self {
        let global_config = lpm_cli_config::GlobalConfig::load();
        let workspace_root_pkg = workspace_root_dir.and_then(|dir| {
            lpm_common::read_text_file_capped(
                &dir.join("package.json"),
                lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
            )
            .ok()
            .and_then(|raw| {
                serde_json::from_str::<lpm_workspace::PackageJson>(lpm_common::strip_utf8_bom_str(
                    &raw,
                ))
                .ok()
            })
        });
        let workspace_default_dedupe = workspace_root_dir.map_or_else(
            || {
                global_config
                    .get_bool("dedupe-peer-dependents")
                    .unwrap_or(true)
            },
            |dir| {
                resolve_dedupe_peer_dependents(
                    dir,
                    workspace_root_pkg.as_ref(),
                    workspace_root_pkg.as_ref(),
                    &global_config,
                )
            },
        );
        let workspace_default_strict_hoist = workspace_root_dir.is_some_and(|dir| {
            crate::linker_config::resolve_effective_strict_hoist(
                crate::linker_config::current_strict_hoist_override(),
                workspace_root_pkg.as_ref(),
                &global_config,
                dir,
            )
        });
        let canonical_workspace_root_dir = workspace_root_dir
            .map(|dir| std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf()));
        Self {
            global_config,
            workspace_root_dir: workspace_root_dir.map(Path::to_path_buf),
            canonical_workspace_root_dir,
            workspace_root_pkg,
            workspace_default_dedupe,
            workspace_default_strict_hoist,
        }
    }

    pub(super) fn from_workspace(
        workspace_root_dir: &Path,
        workspace_root_pkg: &lpm_workspace::PackageJson,
        global_config: lpm_cli_config::GlobalConfig,
    ) -> Self {
        let workspace_default_dedupe = resolve_dedupe_peer_dependents(
            workspace_root_dir,
            Some(workspace_root_pkg),
            Some(workspace_root_pkg),
            &global_config,
        );
        let workspace_default_strict_hoist = crate::linker_config::resolve_effective_strict_hoist(
            crate::linker_config::current_strict_hoist_override(),
            Some(workspace_root_pkg),
            &global_config,
            workspace_root_dir,
        );
        let canonical_workspace_root_dir = Some(
            std::fs::canonicalize(workspace_root_dir)
                .unwrap_or_else(|_| workspace_root_dir.to_path_buf()),
        );
        Self {
            global_config,
            workspace_root_dir: Some(workspace_root_dir.to_path_buf()),
            canonical_workspace_root_dir,
            workspace_root_pkg: Some(workspace_root_pkg.clone()),
            workspace_default_dedupe,
            workspace_default_strict_hoist,
        }
    }

    pub(super) fn workspace_dedupe_enabled(&self) -> bool {
        self.workspace_default_dedupe && !self.workspace_default_strict_hoist
    }

    fn has_nested_npmrc(&self, project_dir: &Path) -> bool {
        let Some(canon_root) = self.canonical_workspace_root_dir.as_deref() else {
            return project_dir.join(".npmrc").is_file();
        };
        let canon_dir =
            std::fs::canonicalize(project_dir).unwrap_or_else(|_| project_dir.to_path_buf());
        if !canon_dir.starts_with(canon_root) {
            return project_dir.join(".npmrc").is_file();
        }
        let mut current = canon_dir.as_path();
        while current != canon_root && current.starts_with(canon_root) {
            if current.join(".npmrc").is_file() {
                return true;
            }
            let Some(parent) = current.parent() else {
                break;
            };
            current = parent;
        }
        false
    }

    pub(super) fn resolve_dedupe_for_member(
        &self,
        project_dir: &Path,
        pkg: &lpm_workspace::PackageJson,
    ) -> bool {
        if let Some(val) = pkg.lpm.as_ref().and_then(|l| l.dedupe_peer_dependents) {
            return val;
        }
        if !self.has_nested_npmrc(project_dir) {
            return self.workspace_default_dedupe;
        }
        resolve_dedupe_peer_dependents(
            project_dir,
            Some(pkg),
            self.workspace_root_pkg.as_ref(),
            &self.global_config,
        )
    }

    pub(super) fn member_dedupe_eligible(&self, project_dir: &Path) -> bool {
        let is_root = self
            .workspace_root_dir
            .as_deref()
            .is_some_and(|root| lpm_workspace::is_same_directory(root, project_dir));
        if is_root {
            return self.workspace_dedupe_enabled();
        }
        let pkg = lpm_common::read_text_file_capped(
            &project_dir.join("package.json"),
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        )
        .ok()
        .and_then(|raw| {
            serde_json::from_str::<lpm_workspace::PackageJson>(lpm_common::strip_utf8_bom_str(&raw))
                .ok()
        });
        let has_member_npmrc = self.has_nested_npmrc(project_dir);
        let strict_hoist = if !has_member_npmrc
            && pkg
                .as_ref()
                .and_then(|p| p.lpm.as_ref())
                .and_then(|l| l.strict_hoist)
                .is_none()
        {
            self.workspace_default_strict_hoist
        } else {
            crate::linker_config::resolve_effective_strict_hoist(
                crate::linker_config::current_strict_hoist_override(),
                pkg.as_ref().or(self.workspace_root_pkg.as_ref()),
                &self.global_config,
                project_dir,
            )
        };
        if strict_hoist {
            return false;
        }
        if let Some(val) = pkg
            .as_ref()
            .and_then(|p| p.lpm.as_ref())
            .and_then(|l| l.dedupe_peer_dependents)
        {
            return val;
        }
        if !has_member_npmrc {
            return self.workspace_default_dedupe;
        }
        resolve_dedupe_peer_dependents(
            project_dir,
            pkg.as_ref(),
            self.workspace_root_pkg.as_ref(),
            &self.global_config,
        )
    }
}

pub(super) fn resolve_dedupe_peer_dependents_for_project(project_dir: &Path) -> bool {
    let cfg = lpm_cli_config::GlobalConfig::load();
    let pkg = lpm_common::read_text_file_capped(
        &project_dir.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )
    .ok()
    .and_then(|raw| {
        serde_json::from_str::<lpm_workspace::PackageJson>(lpm_common::strip_utf8_bom_str(&raw))
            .ok()
    });
    resolve_dedupe_peer_dependents(project_dir, pkg.as_ref(), None, &cfg)
}

fn validate_standalone_workspace_and_catalog_specs(
    pkg: &lpm_workspace::PackageJson,
    project_dir: &Path,
) -> Result<(), LpmError> {
    // Lockfile resolution still resolves `devDependencies` and
    // `optionalDependencies` even under `--omit=dev`/`--omit=optional`, so
    // validate all three sections while continuing to skip `peerDependencies`.
    for (dep_name, spec) in pkg
        .dependencies
        .iter()
        .chain(pkg.dev_dependencies.iter())
        .chain(pkg.optional_dependencies.iter())
    {
        if spec.starts_with("workspace:") {
            return Err(LpmError::Workspace(format!(
                "dependency `{dep_name}` uses the `workspace:` protocol (`{spec}`), but no workspace was found from {}. Add a `workspaces` field to the root package.json (or a `pnpm-workspace.yaml`), or replace the specifier with a registry version.",
                project_dir.display()
            )));
        }
        if spec.starts_with("catalog:") && pkg.catalogs.is_empty() {
            return Err(LpmError::Workspace(format!(
                "dependency `{dep_name}` uses the `catalog:` protocol (`{spec}`), but no workspace catalog was found from {}. Run from a workspace that defines a catalog, or replace the specifier with a version range.",
                project_dir.display()
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup_input(project_dir: &Path) -> InstallSetupInput<'_> {
        InstallSetupInput {
            project_dir,
            policy_project_dir: project_dir,
            firewall_bypass_root: None,
            json_output: false,
            frozen_lockfile: FrozenLockfileMode::default(),
            allow_new: false,
            strict_peer_dependencies_override: None,
            linker_override: None,
            min_release_age_override: None,
            min_release_age_exclude: &[],
            resolution_mode_override: None,
            timing: false,
            extra_declared_deps: &[],
            emit_notices: false,
            trusted_dependencies_override: None,
        }
    }

    #[test]
    fn standalone_validation_allows_local_catalogs_and_peer_workspace_while_rejecting_dev_and_optional_workspace()
     {
        let project = tempfile::tempdir().unwrap();

        let mut with_catalogs = lpm_workspace::PackageJson::default();
        with_catalogs
            .dependencies
            .insert("lodash".into(), "catalog:".into());
        with_catalogs.catalogs.insert(
            "default".into(),
            HashMap::from([("lodash".into(), "^4.17.21".into())]),
        );
        validate_standalone_workspace_and_catalog_specs(&with_catalogs, project.path())
            .expect("standalone package.json catalogs must be allowed");

        let mut missing_catalogs = lpm_workspace::PackageJson::default();
        missing_catalogs
            .dependencies
            .insert("lodash".into(), "catalog:".into());
        let err =
            validate_standalone_workspace_and_catalog_specs(&missing_catalogs, project.path())
                .unwrap_err();
        assert!(matches!(err, LpmError::Workspace(_)), "{err:?}");

        let mut peer_ws = lpm_workspace::PackageJson::default();
        peer_ws
            .peer_dependencies
            .insert("shared".into(), "workspace:*".into());
        validate_standalone_workspace_and_catalog_specs(&peer_ws, project.path())
            .expect("peerDependencies using workspace:* must not fail standalone install");

        let mut dev_ws = lpm_workspace::PackageJson::default();
        dev_ws
            .dev_dependencies
            .insert("local-tool".into(), "workspace:*".into());
        assert!(matches!(
            validate_standalone_workspace_and_catalog_specs(&dev_ws, project.path()),
            Err(LpmError::Workspace(_))
        ));

        let mut opt_cat = lpm_workspace::PackageJson::default();
        opt_cat
            .optional_dependencies
            .insert("opt-lib".into(), "catalog:".into());
        assert!(matches!(
            validate_standalone_workspace_and_catalog_specs(&opt_cat, project.path()),
            Err(LpmError::Workspace(_))
        ));
    }

    #[test]
    fn an_install_on_a_drive_without_links_is_refused_before_anything_else() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(project.path().join("package.json"), "{}").unwrap();
        // A home whose configuration can't be read, so that a setup that
        // went past the check fails at once on it instead.
        let home = tempfile::tempdir().unwrap();
        std::fs::write(home.path().join("config.toml"), "= unreadable").unwrap();
        let _env = crate::test_env::ScopedEnv::set([("LPM_HOME", home.path().into())]);
        let pretending = lpm_common::volume::test_support::pretend_every_volume_is_exfat();
        let refused = prepare_install_setup_context(setup_input(project.path()));
        drop(pretending);

        let Err(error) = refused else {
            panic!("an install on a drive without links was set up");
        };
        assert!(matches!(error, LpmError::ProjectFile(_)), "{error:?}");
        let error = error.to_string();
        assert!(
            error.contains(
                "it is on an exFAT drive, which can't hold links, and node_modules is made of links into LPM's package store"
            ),
            "{error}"
        );
        refuse_a_project_without_links(project.path()).unwrap();
    }

    #[tokio::test]
    async fn cached_negative_workspace_context_does_not_fall_through_to_ancestor_workspace() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("package.json"),
            r#"{"name":"ws-root","workspaces":["apps/*"],"lpm":{"autoInstallPeers":false,"dedupePeerDependents":false}}"#,
        )
        .unwrap();
        let member = root.path().join("apps").join("web");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(
            member.join("package.json"),
            r#"{"name":"web","version":"1.0.0"}"#,
        )
        .unwrap();

        let pkg = lpm_workspace::PackageJson::default();
        let global_config = lpm_cli_config::GlobalConfig::empty();

        // Scoping `member` with `workspace = None` represents a cached negative
        // lookup; neither helper may fall through to walk up to `root`.
        crate::workspace_discovery_cache::scope_discovery(&member, None, async {
            assert!(
                resolve_auto_install_peers_in_dir(&pkg, &member, &member, &global_config),
                "cached negative workspace context must not fall through to parent workspace autoInstallPeers"
            );
            assert!(
                resolve_dedupe_peer_dependents(&member, Some(&pkg), None, &global_config),
                "cached negative workspace context must not fall through to parent workspace dedupePeerDependents"
            );
        })
        .await;
    }

    #[tokio::test]
    async fn resolve_auto_install_peers_honors_policy_project_dir_under_negative_workspace_cache() {
        let dir = tempfile::tempdir().unwrap();
        let project_dir = dir.path().join("project");
        let policy_project_dir = dir.path().join("policy-root");
        std::fs::create_dir_all(&project_dir).unwrap();
        std::fs::create_dir_all(&policy_project_dir).unwrap();
        std::fs::write(
            project_dir.join("package.json"),
            r#"{"name":"app","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            policy_project_dir.join("package.json"),
            r#"{"name":"policy-root","lpm":{"autoInstallPeers":false}}"#,
        )
        .unwrap();

        let pkg = lpm_workspace::PackageJson::default();
        let global_config = lpm_cli_config::GlobalConfig::empty();

        crate::workspace_discovery_cache::scope_discovery(&project_dir, None, async {
            assert!(
                !resolve_auto_install_peers_in_dir(
                    &pkg,
                    &project_dir,
                    &policy_project_dir,
                    &global_config,
                ),
                "policy_project_dir/package.json autoInstallPeers must still take precedence when negative workspace cache is active"
            );
        })
        .await;
    }

    #[tokio::test]
    async fn resolve_auto_install_peers_inherits_workspace_root_for_undeclared_nested_project_in_member()
     {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("package.json"),
            r#"{"name":"ws-root","workspaces":["apps/*"],"lpm":{"autoInstallPeers":false}}"#,
        )
        .unwrap();
        let member = root.path().join("apps").join("web");
        let nested = member.join("nested-tool");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(
            member.join("package.json"),
            r#"{"name":"web","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            nested.join("package.json"),
            r#"{"name":"nested-tool","version":"1.0.0"}"#,
        )
        .unwrap();
        let policy_dir = root.path().join("external-policy");
        std::fs::create_dir_all(&policy_dir).unwrap();
        std::fs::write(
            policy_dir.join("package.json"),
            r#"{"name":"external-policy","lpm":{"autoInstallPeers":true}}"#,
        )
        .unwrap();

        let ws = std::sync::Arc::new(
            lpm_workspace::discover_workspace(root.path())
                .unwrap()
                .expect("workspace must be discovered"),
        );
        let pkg = lpm_workspace::PackageJson::default();
        let global_config = lpm_cli_config::GlobalConfig::empty();

        crate::workspace_discovery_cache::scope_discovery(root.path(), Some(ws), async {
            assert!(
                !resolve_auto_install_peers_in_dir(&pkg, &nested, &nested, &global_config),
                "undeclared nested project inside a workspace member must inherit workspace root autoInstallPeers: false"
            );
            assert!(
                !resolve_auto_install_peers_in_dir(&pkg, &member, &policy_dir, &global_config),
                "workspace root autoInstallPeers must take precedence over policy_project_dir"
            );
        })
        .await;
    }
}
