use super::*;
use lpm_task::graph::WorkspaceGraph;
use std::collections::{HashMap, HashSet, VecDeque};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

const ENV_WORKSPACE_CONCURRENCY: &str = "LPM_WORKSPACE_CONCURRENCY";
const WORKSPACE_INSTALL_DEFAULT_CONCURRENCY: usize = 1;
const WORKSPACE_INSTALL_AUTOMATIC_MAX_CONCURRENCY: usize = 6;
const WORKSPACE_INSTALL_FRESH_MAX_CONCURRENCY: usize = 6;
const WORKSPACE_INSTALL_FRESH_WORK_UNITS_PER_LANE: usize = 256;

#[derive(Clone, Copy)]
struct AutomaticWorkspaceInstallPolicy {
    target_count: usize,
    dependency_count: usize,
    targets_need_materialization: bool,
    lockfile_replay_ready: bool,
    offline: bool,
    force: bool,
    explicit_concurrency: bool,
    root_resolve_ahead_eligible: bool,
}

impl AutomaticWorkspaceInstallPolicy {
    fn parallel_replay(self) -> bool {
        !self.explicit_concurrency && self.lockfile_replay_ready
    }

    fn parallel_fresh(self) -> bool {
        self.fresh_concurrency() > WORKSPACE_INSTALL_DEFAULT_CONCURRENCY
    }

    fn fresh_concurrency(self) -> usize {
        let eligible = self.targets_need_materialization
            && !self.lockfile_replay_ready
            && !self.offline
            && !self.force
            && !self.explicit_concurrency
            && self.root_resolve_ahead_eligible;
        if !eligible {
            return WORKSPACE_INSTALL_DEFAULT_CONCURRENCY;
        }

        self.target_count
            .saturating_add(self.dependency_count)
            .div_ceil(WORKSPACE_INSTALL_FRESH_WORK_UNITS_PER_LANE)
            .clamp(
                WORKSPACE_INSTALL_DEFAULT_CONCURRENCY,
                WORKSPACE_INSTALL_FRESH_MAX_CONCURRENCY,
            )
            .min(self.target_count.max(1))
    }
}

#[derive(Clone)]
pub struct RecursiveInstallOptions {
    pub json_output: bool,
    pub emit_summary: bool,
    pub offline: bool,
    pub frozen_lockfile: FrozenLockfileMode,
    pub force: bool,
    pub allow_new: bool,
    pub strict_integrity: bool,
    pub no_engine_strict: bool,
    pub strict_peer_dependencies_override: Option<bool>,
    pub linker_override: Option<lpm_linker::LinkerMode>,
    pub lpm_skills_preference: crate::lpm_skills_config::LpmSkillsPreference,
    pub no_security_summary: bool,
    pub auto_build: bool,
    pub script_policy_override: Option<crate::script_policy_config::ScriptPolicy>,
    pub advisor_override: Option<String>,
    pub min_release_age_override: Option<u64>,
    pub min_release_age_exclude: Vec<String>,
    pub resolution_mode_override: Option<lpm_resolver::ResolutionMode>,
    pub drift_ignore_policy: crate::provenance_fetch::DriftIgnorePolicy,
    pub verify_policy: crate::provenance_fetch::VerifyPolicy,
    pub omit_policy: InstallOmitPolicy,
    pub strict_sandbox: bool,
    pub no_sandbox: bool,
    pub verbose: bool,
    pub audit_after_install: bool,
    pub timing: bool,
    pub workspace_concurrency: Option<NonZeroUsize>,
    /// Where every member's install hands what LPM Firewall bypass rules let
    /// through, for a command that reports instead of the summary.
    pub firewall_bypass_report: Option<Arc<super::FirewallBypassReport>>,
    /// Skip root and member install lifecycle scripts (`preinstall`,
    /// `postinstall`, `prepare`, `pnpm:devPreinstall`). Used by automatic
    /// `verifyDepsBeforeRun` installs so member hooks do not run silently.
    pub skip_root_lifecycle: bool,
    pub dedupe_options: Option<super::DedupeInstallOptions>,
    pub before_cutoff_nanos: Option<i128>,
    /// When true and no explicit `--filter`/`--filter-prod` is supplied, honor
    /// sticky worktree focus (`.lpm/focus.json` / `LPM_FOCUS`) while preserving
    /// complete workspace `lpm.lock` generation and validation.
    pub respect_focus: bool,
    /// Suppress per-member install phantom dependency warnings (used by `lpm migrate`,
    /// which runs a broader post-migration phantom scan and prints its own report).
    pub suppress_phantom_warning: bool,
}

#[cfg(test)]
pub(super) fn test_options() -> RecursiveInstallOptions {
    RecursiveInstallOptions {
        json_output: true,
        emit_summary: true,
        offline: false,
        frozen_lockfile: crate::commands::install::FrozenLockfileMode::Never,
        force: false,
        allow_new: false,
        strict_integrity: false,
        no_engine_strict: true,
        strict_peer_dependencies_override: None,
        linker_override: None,
        lpm_skills_preference: crate::lpm_skills_config::LpmSkillsPreference::Disabled,
        no_security_summary: true,
        auto_build: false,
        script_policy_override: None,
        advisor_override: None,
        min_release_age_override: None,
        min_release_age_exclude: Vec::new(),
        resolution_mode_override: None,
        drift_ignore_policy: crate::provenance_fetch::DriftIgnorePolicy::EnforceAll,
        verify_policy: crate::provenance_fetch::VerifyPolicy::default(),
        omit_policy: crate::commands::install::InstallOmitPolicy::default(),
        strict_sandbox: false,
        no_sandbox: false,
        verbose: false,
        audit_after_install: false,
        timing: false,
        workspace_concurrency: None,
        firewall_bypass_report: None,
        skip_root_lifecycle: false,
        dedupe_options: None,
        before_cutoff_nanos: None,
        respect_focus: false,
        suppress_phantom_warning: false,
    }
}

struct WorkspaceInstallTarget {
    name: String,
    importer: String,
    path: PathBuf,
    kind: &'static str,
    lifecycle: crate::commands::root_lifecycle::RootProjectLifecycle,
    dependency_count: usize,
    has_registry_resolution_roots: bool,
    resolve_ahead_eligible: bool,
    has_workspace_dependents: bool,
    // Indices of targets that must complete before this one starts:
    // workspace dependency edges, the sequential chain between
    // script-bearing targets, and (for the root) every member.
    schedule_after: Vec<usize>,
    // The first target of this one's cycle (its own index outside a cycle).
    cycle_start: usize,
    // The earlier targets this one links, as inclusive index ranges: each
    // cycle (or single project) it links outside its own cycle whole, and the
    // projects of its own cycle placed before it that it links.
    links: Vec<(usize, usize)>,
}

struct WorkspaceInstallOutcome {
    name: String,
    importer: String,
    path: PathBuf,
    kind: &'static str,
    duration_ms: u64,
    report: Option<serde_json::Value>,
}

struct TargetTaskResult {
    report: Option<serde_json::Value>,
    completion: InstallCompletion,
    // Present when the target ran a `pnpm:devPreinstall` script and
    // reloaded its manifest: later-scheduled targets build on this view.
    refreshed_workspace: Option<Arc<lpm_workspace::Workspace>>,
    // Present when the root joined workspace union resolution ahead of its
    // `schedule_after` members and deferred its after-install scripts until
    // every member finished.
    deferred_after_install: Option<(
        PathBuf,
        crate::commands::root_lifecycle::RootProjectLifecycle,
    )>,
}

#[derive(Clone, Copy, Default)]
struct RecursiveSetupTiming {
    total_ms: u64,
    discovery_ms: u64,
    validation_ms: u64,
    lockfile_coordinator_ms: u64,
    replay_check_ms: u64,
}

/// Install the workspace members `filters` and `filter_prod` select (every
/// project when both are empty), then the members their installs linked
/// from their graphs and this command hasn't installed.
#[allow(clippy::too_many_arguments)]
pub fn run_recursive_workspace_install<'fut>(
    client: &'fut RegistryClient,
    cwd: &'fut Path,
    filters: &'fut [String],
    filter_prod: &'fut [String],
    changed_files_ignore_pattern: &'fut [String],
    test_pattern: &'fut [String],
    fail_if_no_match: bool,
    options: RecursiveInstallOptions,
) -> lpm_common::BoxFuture<'fut, Result<InstallCompletion, LpmError>> {
    Box::pin(async move {
        let effective_target =
            lpm_runtime::effective_runtime::detect_effective_runtime_for_project(cwd).target;
        lpm_common::platform::scope_target_platform(effective_target, async move {
            let total_started = Instant::now();
            if options.respect_focus
                && filters.is_empty()
                && filter_prod.is_empty()
                && options
                    .dedupe_options
                    .as_ref()
                    .is_none_or(|opts| opts.is_update)
                && crate::workspace_focus::has_potential_focus_near(cwd)
                && let Ok(workspace) = discover_recursive_workspace(cwd)
            {
                let graph = WorkspaceGraph::from_workspace(&workspace);
                let focus = crate::workspace_focus::resolve_workspace_focus(&workspace, &graph)?;
                if focus.active {
                    let workspace_frozen = options.frozen_lockfile
                        == super::FrozenLockfileMode::Always
                        || (options.frozen_lockfile == super::FrozenLockfileMode::Auto
                            && super::install_running_in_ci()
                            && workspace.root.join(lpm_lockfile::LOCKFILE_NAME).is_file());
                    let mut pass2_options = options.clone();
                    // Cold, `--force`, or stale-lockfile installs under focus still compute
                    // the exact complete workspace `lpm.lock` via a LockfileOnly pass before
                    // linking only the focused closure, so lockfile bytes stay focus-independent
                    // (including under `--offline` and `--force`).
                    let is_dedupe_bypass = options
                        .dedupe_options
                        .as_ref()
                        .is_some_and(|d| d.bypass_lockfile_reuse);
                    if !workspace_frozen
                        && (options.force
                            || is_dedupe_bypass
                            || !lockfile_already_covers_complete_workspace(&workspace, &options))
                    {
                        let mut lockfile_only_options = options.clone();
                        lockfile_only_options.respect_focus = false;
                        lockfile_only_options.emit_summary = false;
                        lockfile_only_options.skip_root_lifecycle = true;
                        lockfile_only_options.dedupe_options = match options.dedupe_options.as_ref()
                        {
                            Some(existing) => Some(super::DedupeInstallOptions {
                                bypass_lockfile_reuse: existing.bypass_lockfile_reuse,
                                reuse_fresh_lockfile: false,
                                pin_unchanged_locked_roots: existing.pin_unchanged_locked_roots,
                                is_update: existing.is_update,
                                preferred_versions: existing.preferred_versions.clone(),
                                output_mode: super::InstallOutputMode::LockfileOnly,
                                captured_lockfile: existing.captured_lockfile.clone(),
                                updated_lockfile: Arc::clone(&existing.updated_lockfile),
                                linked_node_modules: Arc::new(AtomicBool::new(false)),
                            }),
                            None => Some(super::DedupeInstallOptions {
                                bypass_lockfile_reuse: false,
                                reuse_fresh_lockfile: false,
                                pin_unchanged_locked_roots: false,
                                is_update: false,
                                preferred_versions: None,
                                output_mode: super::InstallOutputMode::LockfileOnly,
                                captured_lockfile: None,
                                updated_lockfile: Arc::new(AtomicBool::new(false)),
                                linked_node_modules: Arc::new(AtomicBool::new(false)),
                            }),
                        };
                        let lockfile_completion = run_selected_workspace_install(
                            client,
                            cwd,
                            TargetSelection::Filtered {
                                filters: &[],
                                filter_prod: &[],
                                changed_files_ignore_pattern: &[],
                                test_pattern: &[],
                            },
                            false,
                            lockfile_only_options,
                            total_started,
                        )
                        .await?;
                        lockfile_completion
                            .into_result(lpm_common::PoolAttributionRetry::ProjectInstall)?;
                        // Pass 1 just wrote the complete lockfile; replay it in Pass 2
                        // without re-resolving from the registry while keeping `force`
                        // intact so `--force` still re-downloads and re-links.
                        if let Some(existing) = options.dedupe_options.as_ref() {
                            pass2_options.dedupe_options = Some(super::DedupeInstallOptions {
                                bypass_lockfile_reuse: false,
                                reuse_fresh_lockfile: true,
                                pin_unchanged_locked_roots: false,
                                is_update: existing.is_update,
                                preferred_versions: None,
                                output_mode: super::InstallOutputMode::Full,
                                captured_lockfile: None,
                                updated_lockfile: Arc::clone(&existing.updated_lockfile),
                                linked_node_modules: Arc::clone(&existing.linked_node_modules),
                            });
                        } else if options.force && !options.offline {
                            pass2_options.dedupe_options = Some(super::DedupeInstallOptions {
                                bypass_lockfile_reuse: false,
                                reuse_fresh_lockfile: true,
                                pin_unchanged_locked_roots: false,
                                is_update: false,
                                preferred_versions: None,
                                output_mode: super::InstallOutputMode::Full,
                                captured_lockfile: None,
                                updated_lockfile: Arc::new(AtomicBool::new(false)),
                                linked_node_modules: Arc::new(AtomicBool::new(false)),
                            });
                        }
                    }

                    return run_selected_workspace_install(
                        client,
                        cwd,
                        TargetSelection::FocusedActive,
                        fail_if_no_match,
                        pass2_options,
                        total_started,
                    )
                    .await;
                }
            }

            run_selected_workspace_install(
                client,
                cwd,
                TargetSelection::Filtered {
                    filters,
                    filter_prod,
                    changed_files_ignore_pattern,
                    test_pattern,
                },
                fail_if_no_match,
                options,
                total_started,
            )
            .await
        })
        .await
    })
}

/// Install exactly the workspace projects at `dirs` (members, or the root),
/// in the order their links need.
pub(super) async fn run_workspace_install_for_projects(
    client: &RegistryClient,
    cwd: &Path,
    dirs: &[PathBuf],
    options: RecursiveInstallOptions,
) -> Result<InstallCompletion, LpmError> {
    run_selected_workspace_install(
        client,
        cwd,
        TargetSelection::Projects(dirs),
        false,
        options,
        Instant::now(),
    )
    .await
}

fn lockfile_already_covers_complete_workspace(
    workspace: &lpm_workspace::Workspace,
    options: &RecursiveInstallOptions,
) -> bool {
    let lock_path = workspace.root.join(lpm_lockfile::LOCKFILE_NAME);
    if !lock_path.is_file() || lpm_lockfile::file_has_git_conflict_markers(&lock_path) {
        return false;
    }
    let Ok(legacy_importers) = workspace
        .members
        .iter()
        .map(|member| {
            workspace_lockfile::importer_key(&workspace.root, &member.path)
                .map(|importer| (importer, member.path.clone()))
        })
        .collect::<Result<Vec<_>, _>>()
    else {
        return false;
    };
    let Ok(coordinator) =
        workspace_lockfile::WorkspaceLockfileCoordinator::new(&workspace.root, &legacy_importers)
    else {
        return false;
    };
    let mut all_manifests: Vec<(String, &lpm_workspace::PackageJson)> =
        Vec::with_capacity(workspace.members.len() + 1);
    all_manifests.push((".".to_string(), &workspace.root_package));
    for (importer, member) in legacy_importers.iter().zip(&workspace.members) {
        all_manifests.push((importer.0.clone(), &member.package));
    }
    let borrowed: Vec<(&str, &lpm_workspace::PackageJson)> = all_manifests
        .iter()
        .map(|(imp, pkg)| (imp.as_str(), *pkg))
        .collect();
    let global_config = lpm_cli_config::GlobalConfig::load_checked().ok();
    let global_auto_install_peers = global_config
        .as_ref()
        .and_then(|config| config.get_bool("auto-install-peers"));
    coordinator
        .validate_frozen_preflight_for_targets(
            workspace,
            &borrowed,
            global_auto_install_peers,
            options.resolution_mode_override,
            global_config.as_ref(),
        )
        .is_ok()
}

/// Which workspace projects a recursive install installs.
#[derive(Clone, Copy)]
enum TargetSelection<'a> {
    /// Every project, or those `filters` select with all their workspace
    /// dependencies and `filter_prod` with their production ones, with the
    /// projects they link.
    Filtered {
        filters: &'a [String],
        filter_prod: &'a [String],
        changed_files_ignore_pattern: &'a [String],
        test_pattern: &'a [String],
    },
    /// Sticky worktree focus: resolved inside the workspace install lock from
    /// the freshly discovered workspace so member indices stay consistent.
    FocusedActive,
    /// Sticky worktree focus with pre-resolved member indices (used internally
    /// by `select_workspace_install_targets` and unit tests).
    Focused { member_indices: &'a HashSet<usize> },
    /// Exactly these projects, by directory.
    Projects(&'a [PathBuf]),
}

#[cfg(test)]
const EVERYTHING: TargetSelection<'static> = TargetSelection::Filtered {
    filters: &[],
    filter_prod: &[],
    changed_files_ignore_pattern: &[],
    test_pattern: &[],
};

impl TargetSelection<'_> {
    fn selects_everything(self) -> bool {
        matches!(
            self,
            Self::Filtered {
                filters: [],
                filter_prod: [],
                ..
            }
        )
    }

    fn is_focused(self) -> bool {
        matches!(self, Self::FocusedActive | Self::Focused { .. })
    }
}

async fn run_selected_workspace_install(
    client: &RegistryClient,
    cwd: &Path,
    selection: TargetSelection<'_>,
    fail_if_no_match: bool,
    options: RecursiveInstallOptions,
    command_started: Instant,
) -> Result<InstallCompletion, LpmError> {
    let member_installs = super::workspace::MemberInstallScope::enter();
    super::lockfile_libc::reset_report();
    let shared_node_versions = Arc::new(crate::engine_check::path_node_versions());
    let shared_managed_policy = crate::security_approval::new_managed_policy_cache();
    let socket_scope = super::socket_firewall::SocketScope::new();
    let firewall_live_verdicts =
        Arc::new(super::firewall::WorkspaceFirewallVerdictCache::default());
    let workspace_root = find_recursive_workspace_root(cwd)?;
    let timing_detail_mode = TimingDetailMode::from_env();
    let _registry_timing_scope = if options.timing {
        Some(lpm_registry::timing::command_scope().await)
    } else {
        None
    };
    let _resolver_profile_scope = if options.timing {
        Some(lpm_resolver::profile::command_scope().await)
    } else {
        None
    };

    crate::install_recovery::with_discard_manifest_conflicts(
        options.force,
        workspace_lockfile::with_project_install_lock(
        &workspace_root,
        crate::security_approval::scope_managed_policy_cache(
            Arc::clone(&shared_managed_policy),
            super::socket_firewall::SocketScope::run(
                Arc::clone(&socket_scope),
            crate::engine_check::scope_shared_node_versions(
                Arc::clone(&shared_node_versions),
                Box::pin(async {
        let discovery_started = Instant::now();
        let pre_discovery_root_stamp = capture_root_manifest_stamp(&workspace_root);
        let pre_discovery_root_config_stamps =
            sync_noop::capture_workspace_root_config_stamps(&workspace_root);
        let initial_security_snapshot =
            sync_noop::capture_pre_install_security_snapshot(&workspace_root, &options);
        let workspace = Arc::new(discover_recursive_workspace(cwd)?);
        if !options.json_output {
            for rel_str in uncovered_nested_workspace_members(&workspace) {
                output::warn(&format!(
                    "workspace member `{rel_str}` declares nested `workspaces` which LPM does not discover automatically; flatten its globs into the root package.json `workspaces` array (or run `lpm migrate`)"
                ));
            }
        }
        let post_discovery_root_stamp = capture_root_manifest_stamp(&workspace.root);
        let post_discovery_root_config_stamps =
            sync_noop::capture_workspace_root_config_stamps(&workspace.root);
        let root_manifest_stamp = stable_discovery_root_manifest_stamp(
            pre_discovery_root_stamp,
            post_discovery_root_stamp,
        );
        let initial_root_config_check = match (
            pre_discovery_root_config_stamps,
            post_discovery_root_config_stamps,
        ) {
            (Some(pre), Some(post)) if pre == post => sync_noop::InitialRootConfigCheck::Stable(pre),
            _ => sync_noop::InitialRootConfigCheck::Unstable,
        };
        if workspace.root != workspace_root {
            return Err(LpmError::Workspace(format!(
                "workspace root changed while waiting for the install transaction ({} -> {}); \
                 retry the command",
                workspace_root.display(),
                workspace.root.display(),
            )));
        }
        // Resolve active worktree focus AFTER acquiring the install lock and
        // discovering the workspace so member indices cannot go stale.
        let resolved_focus = if matches!(selection, TargetSelection::FocusedActive) {
            let graph = WorkspaceGraph::from_workspace(&workspace);
            let focus = crate::workspace_focus::resolve_workspace_focus(&workspace, &graph)?;
            focus.active.then_some(focus)
        } else {
            None
        };
        let active_focus_owned = resolved_focus
            .as_ref()
            .map(crate::workspace_focus::ResolvedWorkspaceFocus::to_envelope);
        let active_focus = active_focus_owned.as_ref();
        let effective_selection = match (&selection, resolved_focus.as_ref()) {
            (TargetSelection::FocusedActive, Some(focus)) => TargetSelection::Focused {
                member_indices: &focus.member_indices,
            },
            (TargetSelection::FocusedActive, None) => TargetSelection::Filtered {
                filters: &[],
                filter_prod: &[],
                changed_files_ignore_pattern: &[],
                test_pattern: &[],
            },
            _ => selection,
        };
        // One cache for the selection, the replay check and every target, so
        // each path is resolved and the member index built once.
        let workspace_freshness_cache =
            Arc::new(crate::workspace_discovery_cache::WorkspaceFreshnessCache::default());
        let mut targets = crate::workspace_discovery_cache::with_discovery(
            Arc::clone(&workspace),
            Arc::clone(&workspace_freshness_cache),
            || select_workspace_install_targets(&workspace, effective_selection, options.omit_policy),
        )?;
        let discovery_ms = duration_ms(discovery_started.elapsed());
        let legacy_importers = workspace
            .members
            .iter()
            .map(|member| {
                workspace_lockfile::importer_key(&workspace.root, &member.path)
                    .map(|importer| (importer, member.path.clone()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if targets.is_empty() {
            if fail_if_no_match {
                return Err(LpmError::Workspace(
                    "no workspace packages matched the filter (--fail-if-no-match)".into(),
                ));
            }
            if options.emit_summary {
                workspace::emit_skipped_member_symlink_warnings(
                    &workspace.skipped_member_symlinks,
                    options.json_output,
                );
                let setup_timing = RecursiveSetupTiming {
                    total_ms: duration_ms(command_started.elapsed()),
                    discovery_ms,
                    ..RecursiveSetupTiming::default()
                };
                emit_workspace_install_report(
                    &workspace.root,
                    &[],
                    &super::host::InstallDependencySkillsReport::default(),
                    None,
                    options.json_output,
                    options.timing,
                    timing_detail_mode,
                    setup_timing,
                    None,
                    active_focus,
                    duration_ms(command_started.elapsed()),
                );
            }
            return Ok(InstallCompletion::confirmed());
        }

        let validation_started = Instant::now();
        validation::validate_project_layout(&workspace.root)?;
        let preflight_packages: HashMap<&Path, &lpm_workspace::PackageJson> =
            std::iter::once((workspace.root.as_path(), &workspace.root_package))
                .chain(
                    workspace
                        .members
                        .iter()
                        .map(|m| (m.path.as_path(), &m.package)),
                )
                .collect();
        let preflight_members = super::workspace::workspace_member_index(Some(&workspace))?;
        // Under sticky focus, validate workspace/catalog protocol constraints across
        // EVERY workspace member so an incompatible `workspace:` range outside focus
        // never passes frozen or normal installs silently.
        let preflight_paths: Vec<&Path> = if selection.is_focused() {
            std::iter::once(workspace.root.as_path())
                .chain(workspace.members.iter().map(|m| m.path.as_path()))
                .collect()
        } else {
            targets.iter().map(|t| t.path.as_path()).collect()
        };
        for target_path in preflight_paths {
            crate::script_policy_config::ScriptPolicyConfig::try_from_package_json(target_path)?;
            if target_path != workspace.root {
                validation::validate_project_layout(target_path)?;
            }
            if let Some(pkg) = preflight_packages.get(target_path).copied() {
                let has_protocol_dep = pkg
                    .dependencies
                    .values()
                    .chain(
                        (!options.omit_policy.dev)
                            .then_some(&pkg.dev_dependencies)
                            .into_iter()
                            .flat_map(HashMap::values),
                    )
                    .chain(
                        (!options.omit_policy.optional)
                            .then_some(&pkg.optional_dependencies)
                            .into_iter()
                            .flat_map(HashMap::values),
                    )
                    .chain(pkg.peer_dependencies.values())
                    .any(|spec| spec.starts_with("workspace:") || spec.starts_with("catalog:"));
                if !has_protocol_dep {
                    continue;
                }
                let self_name = pkg.name.as_deref();
                let keep_for_preflight = |name: &str, range: &str| {
                    range.starts_with("catalog:")
                        || range.starts_with("workspace:")
                        || self_name == Some(name)
                };
                // Apply `optionalDependencies > dependencies > devDependencies`
                // precedence before filtering so a winning non-protocol entry
                // still shadows a lower-precedence protocol entry.
                let mut check_deps: HashMap<String, String> = HashMap::new();
                if !options.omit_policy.optional {
                    for (name, range) in &pkg.optional_dependencies {
                        if keep_for_preflight(name, range) {
                            check_deps.insert(name.clone(), range.clone());
                        }
                    }
                }
                for (name, range) in &pkg.dependencies {
                    if !options.omit_policy.optional
                        && pkg.optional_dependencies.contains_key(name)
                    {
                        continue;
                    }
                    if keep_for_preflight(name, range) {
                        check_deps.insert(name.clone(), range.clone());
                    }
                }
                if !options.omit_policy.dev {
                    for (name, range) in &pkg.dev_dependencies {
                        if pkg.dependencies.contains_key(name)
                            || (!options.omit_policy.optional
                                && pkg.optional_dependencies.contains_key(name))
                        {
                            continue;
                        }
                        if keep_for_preflight(name, range) {
                            check_deps.insert(name.clone(), range.clone());
                        }
                    }
                }
                super::workspace::validate_workspace_self_dependencies(pkg, &mut check_deps)?;
                if check_deps.values().any(|spec| spec.starts_with("catalog:")) {
                    lpm_workspace::resolve_catalog_protocol(
                        &mut check_deps,
                        &workspace.root_package.catalogs,
                    )
                    .map_err(|error| {
                        LpmError::Workspace(format!("catalog resolution failed: {error}"))
                    })?;
                }
                let _ = super::workspace::extract_indexed_workspace_protocol_deps(
                    &mut check_deps,
                    &preflight_members,
                )?;
            }
        }
        let validation_ms = duration_ms(validation_started.elapsed());

        let member_lockfiles: Vec<PathBuf> = legacy_importers
            .iter()
            .map(|(_, path)| path.join(lpm_lockfile::LOCKFILE_NAME))
            .collect();
        let has_any_lockfile = || workspace.root.join(lpm_lockfile::LOCKFILE_NAME).is_file()
            || legacy_importers
                .iter()
                .any(|(_, path)| path.join(lpm_lockfile::LOCKFILE_NAME).is_file());
        // `Auto` keeps the command's first decision for this workspace: a
        // later round, such as the members an install reached through its
        // graph, isn't frozen by the lockfile an earlier round wrote.
        let workspace_frozen = options.frozen_lockfile == super::FrozenLockfileMode::Always
            || (options.frozen_lockfile == super::FrozenLockfileMode::Auto
                && super::install_running_in_ci()
                && workspace_lockfile::decide_auto_frozen(&workspace.root, has_any_lockfile()));
        let enclosing_mutation_coordinator =
            workspace_lockfile::active_mutation_coordinator(&workspace.root);
        let commits_lockfile = enclosing_mutation_coordinator.is_none();
        let dedupe_capture_only = options
            .dedupe_options
            .as_ref()
            .is_some_and(|opts| opts.output_mode == super::InstallOutputMode::CaptureOnly);
        super::lockfile_libc::verify_lockfile_libc_before_install(
            &workspace.root,
            &member_lockfiles,
            client,
            None,
            options.offline,
            options.json_output,
        )
        .await;
        let lockfile_coordinator_started = Instant::now();
        if commits_lockfile {
            super::report_capture::clear_pending_structured_warnings();
        }
        if options.emit_summary {
            workspace::emit_skipped_member_symlink_warnings(
                &workspace.skipped_member_symlinks,
                options.json_output,
            );
        }
        let workspace_lockfile_coordinator = match enclosing_mutation_coordinator {
            Some(coordinator) => coordinator,
            None => Arc::new(
                workspace_lockfile::WorkspaceLockfileCoordinator::new_with_conflict_repair(
                    &workspace.root,
                    &legacy_importers,
                    !workspace_frozen,
                    options.json_output,
                )?,
            ),
        };
        if options.json_output || !options.emit_summary || options.suppress_phantom_warning {
            workspace_lockfile_coordinator.suppress_migration_summary();
        }
        if workspace_frozen {
            // Before any target's hooks, as the install would refuse it.
            if options.force {
                return Err(super::validation::frozen_force_refusal());
            }
            workspace_lockfile_coordinator.mark_frozen();
            if targets.is_empty() {
                if effective_selection.selects_everything() {
                    workspace_lockfile_coordinator.validate_frozen_preflight()?;
                }
            } else {
                let mut packages_by_path = HashMap::with_capacity(workspace.members.len() + 1);
                packages_by_path.insert(workspace.root.as_path(), &workspace.root_package);
                for member in &workspace.members {
                    packages_by_path.insert(member.path.as_path(), &member.package);
                }
                let mut full_manifests_storage: Vec<(String, &lpm_workspace::PackageJson)> =
                    Vec::new();
                let target_manifests: Vec<(&str, &lpm_workspace::PackageJson)> =
                    if selection.is_focused() {
                        // Global lockfile validation ignores focus: frozen installs
                        // under focus still validate every workspace importer.
                        full_manifests_storage.reserve(workspace.members.len() + 1);
                        full_manifests_storage.push((".".to_string(), &workspace.root_package));
                        for (importer, member) in legacy_importers.iter().zip(&workspace.members) {
                            full_manifests_storage.push((importer.0.clone(), &member.package));
                        }
                        full_manifests_storage
                            .iter()
                            .map(|(imp, pkg)| (imp.as_str(), *pkg))
                            .collect()
                    } else {
                        targets
                            .iter()
                            .filter_map(|target| {
                                packages_by_path
                                    .get(target.path.as_path())
                                    .copied()
                                    .map(|package| (target.importer.as_str(), package))
                            })
                            .collect()
                    };
                let global_config = lpm_cli_config::GlobalConfig::load_checked().ok();
                let global_auto_install_peers = global_config
                    .as_ref()
                    .and_then(|config| config.get_bool("auto-install-peers"));
                workspace_lockfile_coordinator.validate_frozen_preflight_for_targets(
                    &workspace,
                    &target_manifests,
                    global_auto_install_peers,
                    options.resolution_mode_override,
                    global_config.as_ref(),
                )?;
            }
        } else if commits_lockfile {
            workspace_lockfile_coordinator.validate_migration_targets(
                targets.iter().map(|target| target.importer.as_str()),
            )?;
            workspace_lockfile_coordinator.validate_conflict_targets(
                targets.iter().map(|target| target.importer.as_str()),
            )?;
            workspace_lockfile_coordinator.emit_pending_conflict_notice();
        }
        let workspace_project_state_coordinator =
            Arc::new(workspace_project_state::WorkspaceProjectStateCoordinator::new(targets.len()));
        if !options.omit_policy.dev && super::is_node_env_production() {
            let member_dev_deps_by_path: HashMap<&Path, bool> = workspace
                .members
                .iter()
                .map(|member| {
                    (
                        member.path.as_path(),
                        !member.package.dev_dependencies.is_empty(),
                    )
                })
                .collect();
            let workspace_has_dev_dependencies = targets.iter().any(|target| {
                if target.kind == "root" {
                    !workspace.root_package.dev_dependencies.is_empty()
                } else {
                    member_dev_deps_by_path
                        .get(target.path.as_path())
                        .copied()
                        .unwrap_or(false)
                }
            });
            super::maybe_warn_node_env_production_ignored(
                options.omit_policy,
                workspace_has_dev_dependencies,
                options.json_output,
            );
        }
        super::maybe_warn_cli_registry_lpm_only(options.json_output);
        let root_target_index = targets.iter().position(|target| target.kind == "root");
        let root_provider_fingerprint = root_target_index
            .and_then(|_| {
                workspace_lockfile_coordinator
                    .with_projection_packages(".", |metadata, packages| {
                        workspace_resolution::root_provider_fingerprint_source_from_projection_parts(
                            &workspace.root,
                            &metadata,
                            packages,
                            options.omit_policy,
                        )
                    })
                    .ok()
                    .flatten()
            })
            .map(Arc::new);
        let lockfile_coordinator_ms = duration_ms(lockfile_coordinator_started.elapsed());

        let replay_check_started = Instant::now();
        let targets_need_materialization = workspace_targets_need_materialization(&targets);
        let dedupe_bypasses_lockfile = options
            .dedupe_options
            .as_ref()
            .is_some_and(|opts| opts.bypass_lockfile_reuse);
        let dedupe_skip_workspace_mutation = options
            .dedupe_options
            .as_ref()
            .is_some_and(|opts| opts.output_mode != super::InstallOutputMode::Full);
        if options.force && !dedupe_skip_workspace_mutation && !workspace_frozen {
            sync_noop::remove_workspace_sync_noop_state_checked(&workspace.root)?;
            for target in &targets {
                lpm_common::try_remove_project_state_file_nofollow(&target.path, "install-hash")
                    .map_err(LpmError::Io)?;
            }
        }
        let lockfile_replay_ready = if dedupe_bypasses_lockfile || dedupe_skip_workspace_mutation {
            false
        } else {
            crate::workspace_discovery_cache::with_discovery(
                Arc::clone(&workspace),
                Arc::clone(&workspace_freshness_cache),
                || {
                    workspace_targets_are_lockfile_replay_ready(
                        client,
                        &workspace,
                        &targets,
                        &options,
                        &workspace_lockfile_coordinator,
                        root_provider_fingerprint.as_deref(),
                    )
                },
            )
        };
        let replay_check_ms = duration_ms(replay_check_started.elapsed());
        let unshared_local_source_roots = scripted_local_source_provider_roots(&targets);
        let explicit_concurrency =
            explicit_workspace_install_concurrency(options.workspace_concurrency).is_some();
        let automatic_policy = AutomaticWorkspaceInstallPolicy {
            target_count: targets.len(),
            dependency_count: targets.iter().fold(0usize, |total, target| {
                total.saturating_add(target.dependency_count)
            }),
            targets_need_materialization,
            lockfile_replay_ready,
            offline: options.offline,
            force: options.force,
            explicit_concurrency,
            root_resolve_ahead_eligible: root_target_index
                .is_some_and(|index| targets[index].resolve_ahead_eligible),
        };
        // Decided from every target's planned scripts before any of them runs
        // a pre-install hook that could rewrite its manifest. Each install
        // pass also checks the whole workspace before it links.
        if !dedupe_skip_workspace_mutation
            && targets.iter().any(|target| target.lifecycle.has_scripts())
        {
            lpm_store::v2::distrust_clone_guards();
        }
        let automatic_parallel_replay = automatic_policy.parallel_replay();
        let automatic_parallel_fresh = automatic_policy.parallel_fresh();
        let automatic_fresh_concurrency = automatic_policy.fresh_concurrency();
        let resolve_ahead = !lockfile_replay_ready
            && !options.offline
            && !options.force
            && !explicit_concurrency
            && !automatic_parallel_fresh
            && targets.len() > 1
            && targets.iter().all(|target| {
                (dedupe_skip_workspace_mutation || !target.lifecycle.has_scripts())
                    && target.resolve_ahead_eligible
            });
        let script_waits = targets_waiting_for_scripts(&workspace, &targets);
        let mut waits_for_scripts: Vec<bool> = if dedupe_skip_workspace_mutation {
            vec![false; targets.len()]
        } else {
            script_waits.iter().map(|wait| wait.waits()).collect()
        };
        // The scripted targets a deferring root links still hold up what
        // waits on the root: a replay starts them first all the same.
        let awaited_scripts = waits_for_scripts.clone();
        // A target's links leave out the projects placed after it in its own
        // cycle, so a scripted one there counts for the root as well.
        let root_deferring_member_bins = (!dedupe_skip_workspace_mutation)
            .then_some(root_target_index)
            .flatten()
            .filter(|&index| {
                root_defers_member_bins(&targets[index], script_waits[index])
                    && (waits_for_scripts[index]
                        || cycle_has_other_scripted_target(&targets, index))
            });
        if let Some(index) = root_deferring_member_bins {
            waits_for_scripts[index] = false;
        }
        let mut workspace_union_participants = if !lockfile_replay_ready
            && !options.offline
            && !options.force
            && (dedupe_bypasses_lockfile
                || (!workspace.root.join(lpm_lockfile::LOCKFILE_NAME).exists()
                    && targets
                        .iter()
                        .all(|target| !target.path.join(lpm_lockfile::LOCKFILE_NAME).exists())))
        {
            targets
                .iter()
                .enumerate()
                .filter_map(|(index, target)| {
                    // The root's hooks wait for every target, unless a
                    // member links it and needs them first.
                    let scripts_allow_union = dedupe_skip_workspace_mutation
                        || if target.kind == "root" && !target.has_workspace_dependents {
                            !target.lifecycle.has_dev_preinstall()
                        } else {
                            !target.lifecycle.has_scripts()
                        };
                    (target.has_registry_resolution_roots
                        && scripts_allow_union
                        && (dedupe_skip_workspace_mutation || !waits_for_scripts[index])
                        && target.resolve_ahead_eligible)
                        .then_some(index)
                })
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        if let Some(root_index) = root_target_index
            && root_requires_serialized_provider_resolution(
                &targets[root_index],
                workspace_union_participants.contains(&root_index),
            )
        {
            tracing::debug!(
                reason = "root-provider-not-union-eligible",
                "workspace union resolution disabled"
            );
            workspace_union_participants.clear();
        }
        let workspace_union_enabled = workspace_union_participants.len() > 1;
        let release_age_reference_unix = workspace_resolution::current_unix_timestamp();
        let root_provider_coordinator = root_target_index
            .filter(|index| {
                !workspace_union_enabled
                    && !resolve_ahead
                    && !lockfile_replay_ready
                    && !options.offline
                    && !targets[*index].lifecycle.has_scripts()
                    && !waits_for_scripts[*index]
                    && targets[*index].resolve_ahead_eligible
            })
            .map(|_| {
                Arc::new(
                    workspace_resolution::WorkspaceRootProviderCoordinator::new_at_unix(
                        release_age_reference_unix,
                    ),
                )
            });
        let concurrency = if options.workspace_concurrency.is_none()
            && explicit_workspace_install_concurrency(None).is_none()
            && automatic_parallel_replay
        {
            automatic_workspace_replay_concurrency(targets.len())
        } else {
            resolve_workspace_install_concurrency(
                options.workspace_concurrency,
                targets.len(),
                automatic_parallel_replay || automatic_parallel_fresh,
                if automatic_parallel_fresh {
                    automatic_fresh_concurrency
                } else {
                    WORKSPACE_INSTALL_AUTOMATIC_MAX_CONCURRENCY
                },
            )
        };
        let resolution_concurrency = automatic_workspace_resolution_concurrency(
            targets.len(),
            std::thread::available_parallelism()
                .map_or(WORKSPACE_INSTALL_DEFAULT_CONCURRENCY, NonZeroUsize::get),
        );
        tracing::debug!(
            concurrency,
            effective_resolution_concurrency = if workspace_union_enabled {
                workspace_union_participants.len()
            } else if resolve_ahead {
                resolution_concurrency
            } else {
                0
            },
            resolve_ahead,
            workspace_union_enabled,
            root_provider_serialized = root_provider_coordinator.is_some(),
            lockfile_replay_ready,
            share_object_validations = targets_need_materialization,
            share_local_source_populations = true,
            unshared_local_source_count = unshared_local_source_roots.len(),
            workspace_resource_pools = true,
            automatic_parallel_replay,
            automatic_parallel_fresh,
            "selected recursive workspace install concurrency"
        );
        let initial_engine_strict = crate::engine_strict_config::resolve_policy(
            options.no_engine_strict,
            Some(&workspace_root),
            &workspace.root_package,
        );
        let materialization_coordinator = Arc::new(
            workspace_materialization::WorkspaceMaterializationCoordinator::new(
                unshared_local_source_roots,
            ),
        );
        // Only allow per-member link finalization to defer additive hidden-fallback
        // writes to the single workspace reconcile when NO scheduled member will run
        // lifecycle hooks (`preinstall`/`install`/`postinstall`/`preprepare`/
        // `prepare`/`postprepare`/`binding.gyp`) before that reconcile runs.
        if options.skip_root_lifecycle
            || !targets.iter().any(|target| target.lifecycle.has_scripts())
        {
            materialization_coordinator.set_allow_defer_hidden_fallback(true);
        }
        if lockfile_replay_ready {
            let scoped_importers: Option<HashSet<String>> = (!effective_selection.selects_everything())
                .then(|| {
                    targets
                        .iter()
                        .map(|target| target.importer.clone())
                        .collect()
                });
            let source_sris = workspace_lockfile_coordinator
                .unique_source_integrities_for_importers(scoped_importers.as_ref());
            if !source_sris.is_empty() {
                materialization_coordinator.publish_union_object_candidates(source_sris);
            }
        }
        let mut resolution_task_indices = vec![None; targets.len()];
        let resolution_coordinator = if workspace_union_enabled {
            for (task_index, target_index) in
                workspace_union_participants.iter().copied().enumerate()
            {
                resolution_task_indices[target_index] = Some(task_index);
            }
            let union_root_index =
                root_target_index.and_then(|root_index| resolution_task_indices[root_index]);
            Some(Arc::new(
                workspace_resolution::WorkspaceResolutionCoordinator::new_union_at_unix(
                    workspace_union_participants.len(),
                    union_root_index,
                    release_age_reference_unix,
                ),
            ))
        } else if resolve_ahead {
            for (index, task_index) in resolution_task_indices.iter_mut().enumerate() {
                *task_index = Some(index);
            }
            Some(Arc::new(match root_target_index {
                Some(root_index) => {
                    workspace_resolution::WorkspaceResolutionCoordinator::new_with_root_at_unix(
                        targets.len(),
                        resolution_concurrency,
                        root_index,
                        release_age_reference_unix,
                    )
                }
                None => workspace_resolution::WorkspaceResolutionCoordinator::new_at_unix(
                    targets.len(),
                    resolution_concurrency,
                    release_age_reference_unix,
                ),
            }))
        } else {
            None
        };
        let workspace_client = (!options.offline && targets.len() > 1)
            .then(|| client.clone_with_metadata_memory_cache());
        let client = workspace_client.as_ref().unwrap_or(client);
        let workspace_root = workspace.root.clone();
        // Defer build-state signing secret preparation on cold/online resolves
        // until resolution succeeds inside each member so a 404/network failure
        // leaves `~/.lpm/build-state-secret.hex` untouched.
        let _workspace_signing_secret = (lockfile_replay_ready && !dedupe_skip_workspace_mutation)
            .then(crate::build_state::SigningSecretPreparation::start);
        materialization_coordinator.set_workspace_root(workspace_root.clone());
        let shared_root_route_table =
            super::source_resolution::load_install_route_table(&workspace_root, client).ok();
        let workspace_client_with_npmrc = shared_root_route_table
            .as_ref()
            .map(|rt| client.clone_with_config().with_npmrc_config(rt.npmrc_config()));
        let client = workspace_client_with_npmrc.as_ref().unwrap_or(client);
        if lockfile_replay_ready
            && targets.len() > 1
            && options.omit_policy.is_default()
            && !crate::linker_config::resolve_effective_strict_hoist_for_project(&workspace_root)
            && let (Some(existing_lockfile), Some(route_table)) = (
                workspace_lockfile_coordinator.existing_lockfile(),
                shared_root_route_table.as_ref(),
            )
            && let Ok(dependency_engine_policy) =
                crate::engine_check::dependency_policy_for_freshness_with_routes(
                    &workspace_root,
                    &workspace.root_package,
                    &lpm_cli_config::GlobalConfig::load(),
                    route_table,
                    options.no_engine_strict,
                    options.json_output,
                    crate::engine_check::NodeVersionReuse::recorded(
                        super::state::observed_node_from_install_state(&workspace_root),
                    ),
                )
        {
            let active_importers: Vec<(&str, &Path)> = targets
                .iter()
                .map(|target| (target.importer.as_str(), target.path.as_path()))
                .collect();
            let gate_stats = super::GateStats::default();
            if let Some(index) = super::optional_peer_unification::WorkspaceOptionalPeerIndex::from_workspace_lockfile(
                &existing_lockfile,
                &active_importers,
                route_table,
                client,
                &gate_stats,
                &dependency_engine_policy,
            ) {
                materialization_coordinator.publish_optional_peer_index(index);
            }
        }
        let lpm_root = lpm_common::LpmRoot::from_env()?;
        let undoable_install = hold_off_cache_prune(&workspace_root, &lpm_root).await?;
        let locked_integrities = &workspace_lockfile_coordinator.locked_integrities;
        let options = Arc::new(options);
        let target_has_scripts: HashMap<PathBuf, bool> = targets
            .iter()
            .map(|target| (target.path.clone(), target.lifecycle.has_scripts()))
            .collect();
        let target_has_dev_preinstall: HashMap<PathBuf, bool> = targets
            .iter()
            .map(|target| (target.path.clone(), target.lifecycle.has_dev_preinstall()))
            .collect();
        let any_script_ran = Arc::new(AtomicBool::new(false));
        let install_records_withheld = Arc::new(AtomicBool::new(false));
        let setup_timing = RecursiveSetupTiming {
            total_ms: duration_ms(command_started.elapsed()),
            discovery_ms,
            validation_ms,
            lockfile_coordinator_ms,
            replay_check_ms,
        };
        let workspace_replay_prefetch = crate::workspace_discovery_cache::with_discovery(
            Arc::clone(&workspace),
            Arc::clone(&workspace_freshness_cache),
            || {
                maybe_spawn_workspace_replay_prefetch(
                    lockfile_replay_ready,
                    effective_selection.is_focused(),
                    &targets,
                    &workspace,
                    &workspace_freshness_cache,
                    &workspace_root,
                    &lpm_root,
                    client,
                    &options,
                    locked_integrities.as_deref(),
                    &workspace_lockfile_coordinator,
                    &materialization_coordinator,
                )
            },
        );
        let has_workspace_replay_prefetch = workspace_replay_prefetch.is_some();
        let pre_install_root_strict_hoist =
            capture_pre_install_workspace_root_strict_hoist(&workspace_root);
        let root_selected = targets.iter().any(|target| target.kind == "root");
        let root_skips_shared_local_store = {
            let global_cfg = lpm_cli_config::GlobalConfig::load();
            let root_linker = crate::linker_config::resolve_effective_linker(
                options
                    .linker_override
                    .or_else(crate::linker_config::current_linker_override),
                &workspace.root_package,
                &global_cfg,
                &workspace_root,
            )
            .ok();
            match root_linker {
                Some(lpm_linker::LinkerMode::Hoisted) => true,
                Some(mode) => {
                    crate::linker_config::resolve_effective_virtual_store_for_linker(
                        mode,
                        crate::linker_config::current_virtual_store_override(),
                        Some(&workspace.root_package),
                        &global_cfg,
                        &workspace_root,
                    )
                    .ok()
                        == Some(lpm_linker::VirtualStoreMode::Global)
                }
                None => false,
            }
        };
        let shared_virtual_store_created =
            if root_selected && !dedupe_skip_workspace_mutation && !root_skips_shared_local_store {
            let root_nm = workspace_root.join("node_modules");
            let root_lpm = root_nm.join(".lpm");
            if let Ok(meta) = root_nm.symlink_metadata()
                && (!meta.is_dir() || lpm_common::is_symlink_or_junction(&meta))
            {
                return Err(LpmError::Store(format!(
                    "project-local virtual store: refusing unsafe workspace node_modules at {} (not a real directory)",
                    root_nm.display()
                )));
            }
            if let Ok(meta) = root_lpm.symlink_metadata()
                && (!meta.is_dir() || lpm_common::is_symlink_or_junction(&meta))
            {
                return Err(LpmError::Store(format!(
                    "project-local virtual store: refusing unsafe workspace virtual store at {} (not a real directory)",
                    root_lpm.display()
                )));
            }
            if root_lpm.symlink_metadata().is_err() {
                let root_had_node_modules = root_nm.symlink_metadata().is_ok();
                std::fs::create_dir_all(&root_lpm).map_err(|e| {
                    LpmError::Store(format!(
                        "project-local virtual store: failed to create {}: {e}",
                        root_lpm.display()
                    ))
                })?;
                let _ = lpm_linker::v2::ensure_virtual_store_id(&root_lpm)?;
                materialization_coordinator.mark_shared_virtual_store_created_fresh(&root_lpm);
                Some(root_had_node_modules)
            } else {
                let _ = lpm_linker::v2::ensure_virtual_store_id(&root_lpm)?;
                None
            }
        } else {
            None
        };
        let _shared_store_publish_epoch = (!dedupe_skip_workspace_mutation).then(|| {
            lpm_linker::enter_shared_store_publish_epoch(
                &lpm_linker::v2::project_store::project_virtual_store_root(&workspace_root),
            )
        });
        let cleanup_created_shared_store = || {
            if let Some(root_had_node_modules) = shared_virtual_store_created {
                if !root_had_node_modules {
                    let _ = std::fs::remove_dir_all(workspace_root.join("node_modules"));
                } else {
                    let _ = std::fs::remove_dir_all(workspace_root.join("node_modules/.lpm"));
                }
            }
        };
        let restore_shared_store_on_rollback = |targets_changed: bool| {
            cleanup_created_shared_store();
            if shared_virtual_store_created.is_none()
                && !dedupe_skip_workspace_mutation
                && targets_changed
            {
                let _ = restore_workspace_hidden_fallback_on_rollback(
                    &workspace_root,
                    &workspace.members,
                    pre_install_root_strict_hoist,
                );
                settle_global_store_of(&workspace_root, &workspace.members);
                let shares_fallback =
                    lpm_linker::v2::workspace_global_fallback_store(&workspace_root).is_dir();
                for dir in workspace
                    .members
                    .iter()
                    .map(|member| &member.path)
                    .filter(|_| !shares_fallback)
                {
                    if let Err(error) =
                        lpm_linker::v2::reconcile_global_hidden_fallback_from_manifest(dir)
                    {
                        tracing::warn!(
                            "failed to restore the hidden fallback of {}: {error}",
                            dir.display()
                        );
                    }
                }
            }
        };
        let scheduler = async {
            let mut precompleted_outcomes: HashMap<usize, WorkspaceInstallOutcome> = HashMap::new();
            if lockfile_replay_ready
                && targets_need_materialization
                && !dedupe_skip_workspace_mutation
                && let Some(consolidated) = try_run_consolidated_workspace_warm_replay(
                    &workspace,
                    &targets,
                    &options,
                    concurrency,
                    client,
                    &lpm_root,
                    locked_integrities.as_deref(),
                    &materialization_coordinator,
                    &workspace_lockfile_coordinator,
                    &workspace_project_state_coordinator,
                    &workspace_freshness_cache,
                    root_provider_fingerprint.as_ref().map(Arc::clone),
                    shared_root_route_table.as_ref(),
                )
                .await?
            {
                if consolidated.deferred_indices.is_empty() {
                    return Ok((
                        Arc::clone(&workspace),
                        consolidated
                            .outcomes
                            .into_iter()
                            .map(|(_, outcome)| outcome)
                            .collect(),
                        None,
                        InstallCompletion::confirmed(),
                    ));
                }
                for (idx, outcome) in consolidated.outcomes {
                    precompleted_outcomes.insert(idx, outcome);
                }
            }
            if has_workspace_replay_prefetch {
                // Let the deduplicated LPT prefetch task enqueue the largest tarballs
                // onto the shared fetch semaphore before member replays flood it.
                tokio::task::yield_now().await;
            }
            let mut active_workspace = Arc::clone(&workspace);
            let target_count = targets.len();
            let replay_package_counts = lockfile_replay_ready.then(|| {
                targets
                    .iter()
                    .map(|target| {
                        workspace_lockfile_coordinator
                            .importer_replay_weight(&target.importer)
                            .unwrap_or_else(|| {
                                workspace_lockfile_coordinator
                                    .importer_package_count(&target.importer)
                                    .unwrap_or(target.dependency_count)
                                    .saturating_mul(64)
                            })
                    })
                    .collect::<Vec<_>>()
            });
            let scheduling_order = workspace_target_scheduling_order(
                &targets,
                &awaited_scripts,
                resolution_coordinator.is_some() || root_provider_coordinator.is_some(),
                replay_package_counts.as_deref(),
            );
            let mut cycles = TargetCycles::new(&targets);
            // A target followed in its cycle by a scripted one installs before
            // that one builds its bins: its shims go in again as each scripted
            // project of its cycle finishes.
            let later_scripted = if dedupe_skip_workspace_mutation {
                vec![false; target_count]
            } else {
                later_scripted_cycle_mates(&targets)
            };
            let scripted: Vec<bool> = targets
                .iter()
                .map(|target| target.lifecycle.has_scripts())
                .collect();
            let target_dirs: Vec<PathBuf> =
                if root_deferring_member_bins.is_some() || later_scripted.contains(&true) {
                    targets.iter().map(|target| target.path.clone()).collect()
                } else {
                    Vec::new()
                };
            let mut cycle_shim_plans: Vec<Option<super::workspace::DeferredMemberBins>> =
                (0..target_count).map(|_| None).collect();
            // The targets finished since the deferring root's install read its
            // members: its first shim pass reads only theirs again.
            let mut finished_since_root_shims: Vec<usize> = Vec::new();
            let mut plans: Vec<Option<WorkspaceInstallTarget>> =
                targets.drain(..).map(Some).collect();
            // `done`: the target's task finished. `finished`: the target is
            // complete for those that wait on it, which for a root deferring
            // its member bin shims comes once they are in place.
            let mut done = vec![false; target_count];
            let mut finished = vec![false; target_count];
            let mut started_at = vec![None::<Instant>; target_count];
            let mut outcomes: Vec<Option<WorkspaceInstallOutcome>> =
                (0..target_count).map(|_| None).collect();
            for (idx, outcome) in precompleted_outcomes {
                plans[idx] = None;
                done[idx] = true;
                finished[idx] = true;
                outcomes[idx] = Some(outcome);
            }
            let mut in_flight =
                workspace_resolution::ImporterTasks::<TargetTaskResult>::new();
            let mut deferred_root_after_install: Option<(
                usize,
                PathBuf,
                crate::commands::root_lifecycle::RootProjectLifecycle,
            )> = None;
            let mut deferred_root_member_bins = None::<super::workspace::DeferredMemberBins>;
            let mut first_error: Option<LpmError> = None;
            // A member whose Pool attribution is unconfirmed finished: the
            // workspace commits it with the rest and reports it after.
            let mut completion = InstallCompletion::confirmed();

            loop {
                if first_error.is_none() {
                    let workspace_union_incomplete = workspace_union_enabled
                        && workspace_union_participants
                            .iter()
                            .any(|index| !done[*index]);
                    for &index in &scheduling_order {
                        if workspace_union_incomplete && resolution_task_indices[index].is_none() {
                            continue;
                        }
                        let root_provider_pending = root_provider_coordinator.is_some()
                            && root_target_index.is_some_and(|root_index| !done[root_index]);
                        let scheduler_limit = if root_provider_pending {
                            1
                        } else if resolution_coordinator.is_some() {
                            target_count
                        } else {
                            concurrency
                        };
                        if in_flight.len() >= scheduler_limit {
                            break;
                        }
                        let ready = plans[index].as_ref().is_some_and(|plan| {
                            if root_provider_pending {
                                return root_target_index == Some(index);
                            }
                            // Only hooks read a deferring root's shims.
                            let runs_hooks =
                                !dedupe_skip_workspace_mutation && runs_hooks_in_task(plan);
                            let complete = |dep: &usize| {
                                if runs_hooks { finished[*dep] } else { done[*dep] }
                            };
                            (resolution_task_indices[index].is_some()
                                || (lockfile_replay_ready
                                    && !plan.lifecycle.has_scripts()
                                    && !waits_for_scripts[index])
                                || plan.schedule_after.iter().all(complete))
                                && (!waits_for_scripts[index] || cycles.links_finished(plan))
                                && (!runs_hooks
                                    || (cycles.links_settled(index)
                                        && cycles.earlier_in_cycle_finished(index)))
                        });
                        if !ready {
                            continue;
                        }
                        let plan = plans[index].take().expect("ready target plan present");
                        let defer_after_install = !dedupe_skip_workspace_mutation
                            && plan.kind == "root"
                            && !plan.has_workspace_dependents
                            && plan.lifecycle.has_scripts()
                            && !plan.schedule_after.iter().all(|dep| finished[*dep]);
                        let mut recursive_target = super::workspace::RecursiveTarget::new(
                            Arc::clone(&install_records_withheld),
                        );
                        if root_deferring_member_bins == Some(index)
                            && (!cycles.links_finished(&plan)
                                || cycles.cycle_has_others_unfinished(index))
                        {
                            let member_bins = super::workspace::DeferredMemberBins::new(&plan.path);
                            recursive_target =
                                recursive_target.deferring_member_bins(member_bins.clone());
                            deferred_root_member_bins = Some(member_bins);
                        } else if later_scripted[index] {
                            let member_bins = super::workspace::DeferredMemberBins::new(&plan.path);
                            recursive_target =
                                recursive_target.deferring_member_bins(member_bins.clone());
                            cycle_shim_plans[index] = Some(member_bins);
                        }
                        started_at[index] = Some(Instant::now());
                        spawn_workspace_target_install(
                            &mut in_flight,
                            index,
                            plan,
                            defer_after_install,
                            client,
                            &lpm_root,
                            Arc::clone(&active_workspace),
                            Arc::clone(&options),
                            locked_integrities.as_ref().map(Arc::clone),
                            Arc::clone(&materialization_coordinator),
                            Arc::clone(&workspace_lockfile_coordinator),
                            Arc::clone(&workspace_project_state_coordinator),
                            resolution_task_indices[index].and_then(|task_index| {
                                resolution_coordinator
                                    .as_ref()
                                    .map(|coordinator| (Arc::clone(coordinator), task_index))
                            }),
                            root_provider_coordinator.as_ref().map(Arc::clone),
                            Arc::clone(&workspace_freshness_cache),
                            root_provider_fingerprint.as_ref().map(Arc::clone),
                            root_manifest_stamp,
                            Arc::clone(&any_script_ran),
                            Arc::clone(&shared_node_versions),
                            Arc::clone(&shared_managed_policy),
                            Arc::clone(&socket_scope),
                            Arc::clone(&firewall_live_verdicts),
                            shared_root_route_table.clone(),
                            recursive_target,
                            &mut outcomes,
                        );
                    }
                }

                let Some(joined) = in_flight.join_next().await else {
                    break;
                };
                // The targets finished in this turn, the joined one and a root
                // whose deferred shims went in.
                let mut joined_finished = None;
                let mut root_settled = None;
                match joined {
                    (index, Ok(result)) => {
                        done[index] = true;
                        if deferred_root_member_bins.is_none()
                            || root_deferring_member_bins != Some(index)
                        {
                            finished[index] = true;
                            cycles.finish(index);
                            joined_finished = Some(index);
                            if root_deferring_member_bins.is_some() {
                                finished_since_root_shims.push(index);
                            }
                        }
                        completion.merge(result.completion);
                        if let Some(refreshed) = result.refreshed_workspace {
                            active_workspace = refreshed;
                        }
                        if let Some((path, lifecycle)) = result.deferred_after_install {
                            deferred_root_after_install = Some((index, path, lifecycle));
                        }
                        let outcome = outcomes[index]
                            .as_mut()
                            .expect("outcome slot initialized at spawn");
                        outcome.duration_ms = started_at[index]
                            .map(|start| duration_ms(start.elapsed()))
                            .unwrap_or_default();
                        outcome.report = result.report;
                        workspace_lockfile_coordinator
                            .release_projection_content(&outcome.importer);
                    }
                    (index, Err(error)) => {
                        match resolution_coordinator
                            .as_deref()
                            .zip(resolution_task_indices[index])
                        {
                            Some((coordinator, task_index)) => {
                                coordinator.keep_failure(&mut first_error, task_index, error);
                            }
                            None => {
                                first_error.get_or_insert(error);
                            }
                        }
                        outcomes[index] = None;
                        if resolution_coordinator.is_some() {
                            in_flight.abort_all();
                        }
                    }
                }
                // The root's deferred shims go in place once what it links
                // has settled; the targets that wait on the root start after.
                if first_error.is_none()
                    && let (Some(root), Some(member_bins)) =
                        (root_deferring_member_bins, &deferred_root_member_bins)
                    && done[root]
                    && !finished[root]
                    && cycles.links_settled(root)
                {
                    let cycle_unfinished = cycles.cycle_has_others_unfinished(root);
                    let linked = member_bins.link(
                        shim_pass(!cycle_unfinished),
                        reread_finished(&target_dirs, &finished_since_root_shims),
                    );
                    finished_since_root_shims.clear();
                    match linked {
                        Ok(()) => {
                            finished[root] = true;
                            cycles.finish(root);
                            root_settled = Some(root);
                            if cycle_unfinished {
                                cycle_shim_plans[root] = Some(member_bins.clone());
                            }
                        }
                        Err(error) => first_error = Some(error),
                    }
                }
                // A project of a cycle finished: the shims of the projects of
                // that cycle that installed before it built its bins go in
                // again, before the targets waiting on the cycle start.
                for index in joined_finished.into_iter().chain(root_settled) {
                    if first_error.is_none()
                        && let Err(error) = relink_cycle_shims(
                            &cycles,
                            &mut cycle_shim_plans,
                            &done,
                            &scripted,
                            &target_dirs,
                            index,
                        )
                    {
                        first_error = Some(error);
                    }
                }
            }

            if first_error.is_none()
                && let (Some(root), Some(member_bins)) =
                    (root_deferring_member_bins, &deferred_root_member_bins)
                && !finished[root]
                && let Err(error) = member_bins.link(
                    lpm_linker::v2::MissingBinTarget::Warn,
                    reread_finished(&target_dirs, &finished_since_root_shims),
                )
            {
                first_error = Some(error);
            }

            match first_error {
                Some(error) => Err(error),
                None => Ok((
                    active_workspace,
                    outcomes.into_iter().flatten().collect::<Vec<_>>(),
                    deferred_root_after_install,
                    completion,
                )),
            }
        };
        let (active_workspace, mut outcomes, deferred_root_after_install, completion) =
            match scheduler.await {
                Ok(result) => result,
                Err(error) => {
                    drop(workspace_replay_prefetch);
                    materialization_coordinator.cancel_and_drain_links().await;
                    let coordinator = Arc::clone(&materialization_coordinator);
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = coordinator.flush_shared_project_store_indexes();
                        coordinator.flush_shared_warm_link_indexes();
                    })
                    .await;
                    let targets_changed_before_rollback =
                        workspace_project_state_coordinator.any_target_changed();
                    let rolled_back = rollback_workspace_project_state(
                        &workspace_project_state_coordinator,
                        error,
                    );
                    restore_shared_store_on_rollback(targets_changed_before_rollback);
                    return Err(rolled_back);
                }
            };
        // The prefetch takes every package in the lockfile. When every
        // member ran, each of them was one a target waited for, so it only
        // has bookkeeping left; after a filtered run it can still be fetching
        // for members nobody selected. Dropping it stops that work, so wait
        // for it only when its stats are reported for a complete run.
        let reports_replay_prefetch = options.emit_summary
            && options.json_output
            && options.timing
            && effective_selection.selects_everything();
        let workspace_replay_prefetch_stats = match workspace_replay_prefetch {
            Some(prefetch) if reports_replay_prefetch => {
                prefetch.drain().await.ok().map(|drain| drain.stats)
            }
            // A `_` arm would leave the prefetch alive, still fetching, until
            // the end of the function.
            Some(prefetch) => {
                drop(prefetch);
                None
            }
            None => None,
        };
        // All workspace members and replay prefetch have finished extracting:
        // release retained decode buffer slabs and hint glibc to trim free
        // arena pages once at the workspace phase boundary.
        lpm_extractor::drain_decode_buffer_pool();
        super::workspace_resolution::trim_allocator_now();
        // Flush every shared project-local `.store-index` and shared v2
        // store's `WarmLinkIndex` once now that all workspace members have
        // finished linking, instead of 13+ concurrent read-merge-write flushes
        // inside `link_v2_finalize`.
        {
            let coordinator = Arc::clone(&materialization_coordinator);
            let flush_result = tokio::task::spawn_blocking(move || {
                let res = coordinator.flush_shared_project_store_indexes();
                coordinator.flush_shared_warm_link_indexes();
                res
            })
            .await
            .map_err(|e| LpmError::Internal(format!("workspace store index flush failed: {e}")))
            .and_then(|res| res);
            if let Err(error) = flush_result {
                let rolled_back = rollback_workspace_project_state(
                    &workspace_project_state_coordinator,
                    error,
                );
                restore_shared_store_on_rollback(true);
                return Err(rolled_back);
            }
        }
        let had_deferred_optional_prunes =
            materialization_coordinator.had_deferred_shared_optional_prunes();
        let targets_changed_state = workspace_project_state_coordinator.any_target_changed();
        let (reconciled_hidden_fallback, shared_workspace_scan) =
            if !dedupe_skip_workspace_mutation {
                let in_memory_fallback = materialization_coordinator.take_shared_fallback_entries();
                // If any workspace or dependency lifecycle script ran during
                // the workspace install, a script may have mutated a package's
                // `package.json` (e.g. adding `optionalDependencies` or
                // generated exports) after the pre-script `no_optional_peers`
                // flag was cached. Fall back to the full disk scan so cached
                // flags cannot outlive mutations.
                let fallback_cache = (!any_script_ran.load(Ordering::Acquire)
                    && !materialization_coordinator.any_dependency_script_ran()
                    && !had_deferred_optional_prunes)
                .then_some(&in_memory_fallback);
                match reconcile_workspace_hidden_fallback_before_commit_with_cache(
                    &workspace_root,
                    &workspace.members,
                    targets_changed_state || had_deferred_optional_prunes,
                    fallback_cache,
                    options.linker_override,
                ) {
                    Ok(result) => result,
                    Err(error) => {
                        let rolled_back = rollback_workspace_project_state(
                            &workspace_project_state_coordinator,
                            error,
                        );
                        restore_shared_store_on_rollback(true);
                        return Err(rolled_back);
                    }
                }
            } else {
                (false, None)
            };

        let required_importers = outcomes
            .iter()
            .map(|outcome| outcome.importer.clone())
            .collect::<Vec<_>>();
        let full_workspace_install = required_importers.len() == workspace.members.len() + 1;
        if full_workspace_install
            && let Some(root_lpm) = workspace.root_package.lpm.as_ref()
            && !root_lpm.patched_dependencies.is_empty()
        {
            let allow_unused = validation::resolve_allow_unused_patches(
                &workspace.root_package,
                Some(&workspace.root_package),
            );
            let mut root_keys: Vec<&String> = root_lpm.patched_dependencies.keys().collect();
            root_keys.sort();
            for key in root_keys {
                if workspace_lockfile_coordinator.has_matched_root_patch(key) {
                    continue;
                }
                if allow_unused {
                    if !options.json_output {
                        output::warn(&format!(
                            "unused patch `{key}` declared in lpm.patchedDependencies did not match any installed package in the workspace (allowed by allowUnusedPatches)"
                        ));
                    }
                } else {
                    let error = LpmError::NotFound(format!(
                        "{key} declared in lpm.patchedDependencies but not present in node_modules — remove the stale registration with `lpm patch-remove {key}`"
                    ));
                    let rolled_back = rollback_workspace_project_state(
                        &workspace_project_state_coordinator,
                        error,
                    );
                    restore_shared_store_on_rollback(true);
                    return Err(rolled_back);
                }
            }
        }
        let commit_mode = if dedupe_capture_only {
            workspace_lockfile::WorkspaceCommitMode::CaptureOnly
        } else if options
            .dedupe_options
            .as_ref()
            .and_then(|opts| opts.captured_lockfile.as_ref())
            .is_some()
        {
            workspace_lockfile::WorkspaceCommitMode::WriteAndCapture
        } else {
            workspace_lockfile::WorkspaceCommitMode::WriteOnly
        };
        let commit_outcome = if !commits_lockfile {
            workspace_lockfile::WorkspaceCommitOutcome {
                committed: false,
                wrote_lockfile: false,
                captured: None,
            }
        } else {
            match workspace_lockfile_coordinator
                .commit_with_capture(&required_importers, commit_mode)
            {
                Ok(result) => result,
                Err(error) => {
                    let rolled_back = rollback_workspace_project_state(
                        &workspace_project_state_coordinator,
                        error,
                    );
                    restore_shared_store_on_rollback(
                        targets_changed_state || reconciled_hidden_fallback,
                    );
                    return Err(rolled_back);
                }
            }
        };
        let lockfile_committed = commit_outcome.committed;
        if let Some(opts) = options.dedupe_options.as_ref() {
            if commit_outcome.wrote_lockfile {
                opts.updated_lockfile
                    .store(true, std::sync::atomic::Ordering::Relaxed);
            }
            if let Some(slot) = opts.captured_lockfile.as_ref()
                && let Some(lockfile) = commit_outcome.captured
            {
                *slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(lockfile);
            }
        }
        workspace_project_state_coordinator.commit();
        if !dedupe_skip_workspace_mutation && had_deferred_optional_prunes {
            // Apply shared-store optional dependency link removals only after
            // validation and lockfile commit succeed (so rollbacks never strip
            // dep links from prior installations) and only when no surviving
            // importer still owns the omitted provider store key.
            let importer_dirs: Vec<PathBuf> = workspace
                .members
                .iter()
                .map(|member| member.path.clone())
                .collect();
            if let Err(error) = materialization_coordinator.apply_deferred_shared_optional_prunes(
                &workspace_root,
                &importer_dirs,
                shared_workspace_scan.as_ref(),
            ) {
                tracing::warn!(
                    "failed to prune deferred optional dependency links in shared workspace store: {error}"
                );
            }
        }
        if !dedupe_skip_workspace_mutation
            && (targets_changed_state || had_deferred_optional_prunes)
        {
            let installed_paths: Vec<&Path> =
                outcomes.iter().map(|o| o.path.as_path()).collect();
            finalize_workspace_virtual_stores_after_commit(
                &workspace_root,
                &workspace.members,
                &installed_paths,
                shared_workspace_scan.as_ref(),
                shared_virtual_store_created.is_some() && !had_deferred_optional_prunes,
                options.linker_override,
            );
        }
        if !dedupe_skip_workspace_mutation {
            settle_global_store_of(&workspace_root, &workspace.members);
        }
        if lockfile_committed && !workspace_frozen && !dedupe_capture_only {
            workspace_lockfile::remove_member_lockfiles(
                &workspace.root,
                workspace_lockfile_coordinator.initial_root_symlink_target(),
                &legacy_importers,
            );
        }
        drop(undoable_install);
        // Run deferred root lifecycle scripts (postinstall/prepare) after lockfile
        // and node_modules commit, matching single-project install so a failing
        // root prepare script never wipes all installed workspace node_modules.
        if !options.skip_root_lifecycle
            && let Some((_index, path, lifecycle)) = deferred_root_after_install
        {
            let hook_start = Instant::now();
            let hook_result = lifecycle
                .with_no_engine_strict(options.no_engine_strict)
                .run_after_successful_install(&path, options.json_output);
            workspace_freshness_cache.invalidate();
            hook_result?;
            if let Some(outcome) = outcomes.iter_mut().find(|o| o.path == path) {
                outcome.duration_ms = outcome
                    .duration_ms
                    .saturating_add(duration_ms(hook_start.elapsed()));
            }
        }
        if dedupe_skip_workspace_mutation {
            if !dedupe_capture_only {
                sync_noop::remove_workspace_sync_noop_state(&workspace_root);
            }
            let _ = tokio::time::timeout(
                std::time::Duration::from_millis(250),
                client.flush_pending_cache_writes(),
            )
            .await;
            return Ok(completion);
        }
        // The members the targets reached through packages in their graphs
        // get their own installs before the run reports, so a failure among
        // them is the run's one outcome.
        if member_installs.is_outermost() {
            super::member_closure::install_graph_linked_members(client, &workspace_root, &options)
                .await?;
        }

        let known_project_paths: Vec<&Path> =
            outcomes.iter().map(|outcome| outcome.path.as_path()).collect();
        crate::prune_registration::register_installed(&lpm_root, &known_project_paths)?;

        let sync_noop_targets: Vec<sync_noop::WorkspaceSyncNoopTargetInput<'_>> = outcomes
            .iter()
            .map(|outcome| sync_noop::WorkspaceSyncNoopTargetInput {
                name: outcome.name.as_str(),
                path: outcome.path.as_path(),
                kind: outcome.kind,
                has_scripts: target_has_scripts
                    .get(outcome.path.as_path())
                    .copied()
                    .unwrap_or(true),
                has_dev_preinstall: target_has_dev_preinstall
                    .get(outcome.path.as_path())
                    .copied()
                    .unwrap_or(true),
                no_dependencies: outcome
                    .report
                    .as_ref()
                    .and_then(|report| report.get("no_dependencies"))
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false),
            })
            .collect();
        // A filtered run that changed nothing leaves the record of the
        // whole workspace's last run as it was.
        let filtered_run_changed_nothing =
            !effective_selection.selects_everything() && !targets_changed_state;
        if install_records_withheld.load(Ordering::Acquire) {
            sync_noop::remove_workspace_sync_noop_state(&workspace_root);
        } else if !filtered_run_changed_nothing {
            sync_noop::write_workspace_sync_noop_state_with_flags(
                &active_workspace,
                &sync_noop_targets,
                &options,
                effective_selection.selects_everything(),
                workspace_lockfile_coordinator.sync_noop_lockfile_flags(),
                Some(initial_engine_strict),
                initial_root_config_check,
                initial_security_snapshot,
                Some(client.base_url()),
            );
        }

        let dependency_skills = if super::dependency_skills_deferred() {
            super::host::InstallDependencySkillsReport::default()
        } else {
            super::host::install_host().reconcile_dependency_skills(
                &workspace_root,
                options.lpm_skills_preference,
                options.omit_policy,
                options.offline,
            )
        };
        let workspace_audit_summary: Option<super::host::InstallAuditSummary> =
            if options.audit_after_install && options.emit_summary && completion.is_confirmed() {
                if super::maybe_test_audit_after_install_should_fail() {
                    tracing::warn!(
                        "audit-after-install failed: test-injected failure \
                         (LPM_TEST_AUDIT_AFTER_INSTALL_FAIL=1)"
                    );
                    None
                } else {
                    match super::host::install_host()
                        .run_audit_install_summary(
                            client,
                            &workspace_root,
                            lpm_store::StoreVersion::from_env(),
                        )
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
        if completion.is_confirmed() {
            if options.emit_summary {
                emit_workspace_install_report(
                    &workspace_root,
                    &outcomes,
                    &dependency_skills,
                    workspace_audit_summary.as_ref(),
                    options.json_output,
                    options.timing,
                    timing_detail_mode,
                    setup_timing,
                    workspace_replay_prefetch_stats,
                    active_focus,
                    duration_ms(command_started.elapsed()),
                );
            } else if !options.json_output {
                dependency_skills.print();
            }
        }
        let _ = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            client.flush_pending_cache_writes(),
        )
        .await;
        Ok(completion)
                }),
            ),
            ),
        ),
    ),
    )
    .await
}

fn rollback_workspace_project_state(
    coordinator: &workspace_project_state::WorkspaceProjectStateCoordinator,
    error: LpmError,
) -> LpmError {
    with_project_state_rollback_errors(error, &coordinator.rollback())
}

fn with_project_state_rollback_errors(error: LpmError, rollback_errors: &[String]) -> LpmError {
    if rollback_errors.is_empty() {
        return error;
    }
    let (error, unreported) = error.with_note(format!(
        "workspace project-state rollback incomplete: {}",
        rollback_errors.join("; ")
    ));
    if let Some(note) = unreported {
        crate::output::warn(&note);
    }
    error
}

fn find_recursive_workspace_root(cwd: &Path) -> Result<PathBuf, LpmError> {
    lpm_workspace::find_workspace_root(cwd)
        .map_err(|error| LpmError::Workspace(format!("workspace discovery failed: {error}")))?
        .ok_or_else(|| {
            LpmError::Workspace(
                "`--recursive` requires a workspace. Run `lpm install` without `--recursive` \
                 for a standalone project."
                    .into(),
            )
        })
}

fn uncovered_nested_workspace_members(workspace: &lpm_workspace::Workspace) -> Vec<String> {
    if !workspace.members.iter().any(|m| {
        m.package
            .workspaces
            .as_ref()
            .is_some_and(|w| !w.patterns().is_empty())
    }) {
        return Vec::new();
    }
    let member_paths: HashSet<PathBuf> = workspace
        .members
        .iter()
        .map(|m| m.path.canonicalize().unwrap_or_else(|_| m.path.clone()))
        .collect();
    let root_globs: HashSet<String> = workspace
        .root_package
        .workspaces
        .as_ref()
        .map(|w| {
            w.patterns()
                .iter()
                .map(|p| {
                    let trimmed = p.trim();
                    if let Some(rest) = trimmed.strip_prefix('!') {
                        format!("!{}", rest.trim_start_matches("./").replace('\\', "/"))
                    } else {
                        trimmed.trim_start_matches("./").replace('\\', "/")
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    let root_matcher = lpm_workspace::WorkspaceMemberMatcher::from_root(&workspace.root)
        .ok()
        .flatten();
    let root_exclusions =
        lpm_workspace::workspace_root_exclusion_globs(&workspace.root, &workspace.root_package);

    let mut uncovered = Vec::new();
    for member in &workspace.members {
        let Some(nested) = member.package.workspaces.as_ref() else {
            continue;
        };
        if nested.patterns().is_empty() {
            continue;
        }
        let rel_str = member
            .path
            .strip_prefix(&workspace.root)
            .unwrap_or(&member.path)
            .to_string_lossy()
            .replace('\\', "/");
        let flattened_safe_patterns: Vec<String> = nested
            .patterns()
            .iter()
            .map(|p| p.trim())
            .filter(|p| {
                let body = p.strip_prefix('!').unwrap_or(p).trim();
                !body.is_empty()
                    && !body.starts_with('/')
                    && !body.starts_with('\\')
                    && !body.split(['/', '\\']).any(|seg| seg == "..")
            })
            .map(|pat| {
                if let Some(negated) = pat.strip_prefix('!') {
                    let clean = negated.trim_start_matches("./").replace('\\', "/");
                    format!("!{rel_str}/{clean}")
                } else {
                    let clean = pat.trim_start_matches("./").replace('\\', "/");
                    format!("{rel_str}/{clean}")
                }
            })
            .collect();
        let mut discovery_globs = flattened_safe_patterns.clone();
        discovery_globs.extend(root_exclusions.iter().cloned());
        let discovered = if flattened_safe_patterns.is_empty() {
            Vec::new()
        } else {
            lpm_workspace::discover_members_for_globs(&workspace.root, &discovery_globs)
                .unwrap_or_default()
        };
        let all_candidates_excluded = discovered.is_empty()
            && !root_exclusions.is_empty()
            && !flattened_safe_patterns.is_empty()
            && lpm_workspace::discover_member_dirs_for_globs(
                &workspace.root,
                &flattened_safe_patterns,
            )
            .is_ok_and(|dirs| !dirs.is_empty());
        let has_uncovered = if !discovered.is_empty() {
            discovered.iter().any(|sub| {
                let canon = sub.path.canonicalize().unwrap_or_else(|_| sub.path.clone());
                !member_paths.contains(&canon)
            })
        } else if all_candidates_excluded {
            false
        } else {
            nested.patterns().iter().any(|pat| {
                let trimmed = pat.trim();
                if trimmed.is_empty() || trimmed.starts_with('!') {
                    return false;
                }
                let clean = trimmed.trim_start_matches("./").replace('\\', "/");
                let flattened = format!("{rel_str}/{clean}");
                if root_globs.contains(&flattened) {
                    return false;
                }
                if let Some(matcher) = root_matcher.as_ref() {
                    let sample = flattened.replace("**", "a/b").replace('*', "pkg");
                    if matcher.matches_relative_dir(&sample) {
                        return false;
                    }
                }
                true
            })
        };
        if has_uncovered {
            uncovered.push(rel_str);
        }
    }
    uncovered
}

fn discover_recursive_workspace(cwd: &Path) -> Result<lpm_workspace::Workspace, LpmError> {
    lpm_workspace::discover_workspace(cwd)
        .map_err(|error| LpmError::Workspace(format!("workspace discovery failed: {error}")))?
        .ok_or_else(|| {
            LpmError::Workspace(
                "`--recursive` requires a workspace. Run `lpm install` without `--recursive` \
                 for a standalone project."
                    .into(),
            )
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<std::time::SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    inode: u64,
    #[cfg(unix)]
    ctime: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
    is_symlink: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RootManifestStamp {
    package_json: Option<FileStamp>,
    pnpm_workspace_yaml: Option<FileStamp>,
    yarnrc_yml: Option<FileStamp>,
}

fn stat_file_stamp(path: &Path, follow_symlinks: bool) -> Option<FileStamp> {
    let metadata = if follow_symlinks {
        std::fs::metadata(path).ok()?
    } else {
        std::fs::symlink_metadata(path).ok()?
    };
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt as _;
    Some(FileStamp {
        len: metadata.len(),
        modified: metadata.modified().ok(),
        #[cfg(unix)]
        dev: metadata.dev(),
        #[cfg(unix)]
        inode: metadata.ino(),
        #[cfg(unix)]
        ctime: metadata.ctime(),
        #[cfg(unix)]
        ctime_nsec: metadata.ctime_nsec(),
        is_symlink: metadata.file_type().is_symlink(),
    })
}

fn capture_root_manifest_stamp(root: &Path) -> RootManifestStamp {
    RootManifestStamp {
        package_json: stat_file_stamp(&root.join("package.json"), true),
        pnpm_workspace_yaml: stat_file_stamp(&root.join("pnpm-workspace.yaml"), true),
        yarnrc_yml: stat_file_stamp(&root.join(".yarnrc.yml"), false),
    }
}

fn stable_discovery_root_manifest_stamp(
    pre_discovery: RootManifestStamp,
    post_discovery: RootManifestStamp,
) -> Option<RootManifestStamp> {
    (pre_discovery == post_discovery).then_some(pre_discovery)
}

fn should_refresh_workspace_target(
    plan_kind: &str,
    has_dev_preinstall: bool,
    any_script_ran: bool,
    root_manifest_stamp: Option<RootManifestStamp>,
    target_path: &Path,
) -> bool {
    has_dev_preinstall
        || (plan_kind == "root"
            && (any_script_ran
                || root_manifest_stamp
                    .is_none_or(|stamp| capture_root_manifest_stamp(target_path) != stamp)))
}

#[allow(clippy::too_many_arguments)]
fn spawn_workspace_target_install(
    in_flight: &mut workspace_resolution::ImporterTasks<TargetTaskResult>,
    index: usize,
    plan: WorkspaceInstallTarget,
    defer_after_install: bool,
    client: &RegistryClient,
    lpm_root: &lpm_common::LpmRoot,
    base_workspace: Arc<lpm_workspace::Workspace>,
    options: Arc<RecursiveInstallOptions>,
    locked_integrities: Option<Arc<super::LockedIntegrities>>,
    materialization_coordinator: Arc<
        workspace_materialization::WorkspaceMaterializationCoordinator,
    >,
    workspace_lockfile_coordinator: Arc<workspace_lockfile::WorkspaceLockfileCoordinator>,
    workspace_project_state_coordinator: Arc<
        workspace_project_state::WorkspaceProjectStateCoordinator,
    >,
    resolution_task: Option<(
        Arc<workspace_resolution::WorkspaceResolutionCoordinator>,
        usize,
    )>,
    root_provider_coordinator: Option<Arc<workspace_resolution::WorkspaceRootProviderCoordinator>>,
    workspace_freshness_cache: Arc<crate::workspace_discovery_cache::WorkspaceFreshnessCache>,
    root_provider_fingerprint: Option<Arc<workspace_resolution::RootProviderFingerprintSource>>,
    root_manifest_stamp: Option<RootManifestStamp>,
    any_script_ran: Arc<AtomicBool>,
    shared_node_versions: Arc<lpm_runtime::effective::PathNodeVersionCache>,
    shared_managed_policy: Arc<crate::security_approval::ManagedPolicyCache>,
    socket_scope: Arc<super::socket_firewall::SocketScope>,
    firewall_live_verdicts: Arc<super::firewall::WorkspaceFirewallVerdictCache>,
    shared_root_route_table: Option<lpm_registry::RouteTable>,
    recursive_target: super::workspace::RecursiveTarget,
    outcomes: &mut [Option<WorkspaceInstallOutcome>],
) {
    outcomes[index] = Some(WorkspaceInstallOutcome {
        name: plan.name.clone(),
        importer: plan.importer.clone(),
        path: plan.path.clone(),
        kind: plan.kind,
        duration_ms: 0,
        report: None,
    });
    let client = client.clone_with_config();
    let lpm_root = lpm_root.clone();
    // Members stage their trust snapshots in the workspace's scope, which
    // writes them only once the workspace commits.
    let trust_snapshot_scope = crate::trust_snapshot::capture_spawned_scope();
    let committed_approval_scope = crate::security_approval::current_committed_approval_scope();
    let target_platform_scope = lpm_common::platform::TargetPlatform::effective();
    let strict_hoist_scope = crate::linker_config::current_strict_hoist_override();
    let virtual_store_scope = crate::linker_config::current_virtual_store_override();
    let linker_override_scope = options
        .linker_override
        .or_else(crate::linker_config::current_linker_override);
    let ci_subcommand_scope = super::is_ci_subcommand();
    let active_install_lock_root = workspace_lockfile::capture_active_install_lock_root();
    let recorded_resolution = resolution_task
        .as_ref()
        .map(|(coordinator, task_index)| (Arc::clone(coordinator), *task_index));
    in_flight.spawn(
        index,
        recorded_resolution,
        assert_send(async move {
            let is_root = plan.kind == "root";
            let importer = Arc::<str>::from(plan.importer.as_str());
            let install = Box::pin(run_workspace_target_install(
                plan,
                defer_after_install,
                client,
                lpm_root,
                base_workspace,
                options,
                locked_integrities,
                workspace_freshness_cache,
                root_provider_fingerprint,
                root_manifest_stamp,
                any_script_ran,
                shared_root_route_table,
            ));
            let install = lpm_common::platform::scope_target_platform(
                target_platform_scope,
                crate::linker_config::scope_linker_override(
                    linker_override_scope,
                    crate::linker_config::scope_strict_hoist_override(
                        strict_hoist_scope,
                        crate::linker_config::scope_virtual_store_override(
                            virtual_store_scope,
                            async move {
                                let install = async move {
                                    if let Some(committed_scope) = committed_approval_scope {
                                        crate::security_approval::scope_committed_approval_options(
                                            committed_scope,
                                            install,
                                        )
                                        .await
                                    } else {
                                        install.await
                                    }
                                };
                                if ci_subcommand_scope {
                                    super::scope_ci_subcommand(install).await
                                } else {
                                    install.await
                                }
                            },
                        ),
                    ),
                ),
            );
            let install = crate::trust_snapshot::with_spawned_scope(
                trust_snapshot_scope,
                crate::engine_check::scope_shared_node_versions(
                    shared_node_versions,
                    crate::security_approval::scope_managed_policy_cache(
                        shared_managed_policy,
                        super::socket_firewall::SocketScope::run(
                            socket_scope,
                            super::lockfile_libc::within_command_report(
                                super::firewall::scope_command_live_verdicts(
                                    firewall_live_verdicts,
                                    install,
                                ),
                            ),
                        ),
                    ),
                ),
            );
            let install = Box::pin(install);
            let install = async {
                match root_provider_coordinator {
                    Some(coordinator) => {
                        workspace_resolution::root_provider_scope(coordinator, is_root, install)
                            .await
                    }
                    None => install.await,
                }
            };
            let install = super::workspace::as_recursive_target(recursive_target, install);
            let install = workspace_materialization::scope(materialization_coordinator, install);
            let install = workspace_lockfile::scope_active_install_lock_root(
                active_install_lock_root,
                workspace_lockfile::scope(workspace_lockfile_coordinator, importer, install),
            );
            let install = workspace_project_state::scope(
                workspace_project_state_coordinator,
                index,
                Box::pin(install),
            );
            match resolution_task {
                Some((coordinator, task_index)) => {
                    workspace_resolution::scope(coordinator, task_index, install).await
                }
                None => install.await,
            }
        }),
    );
}

fn assert_send<F>(future: F) -> F
where
    F: std::future::Future + Send,
{
    future
}

#[allow(clippy::too_many_arguments)]
async fn run_workspace_target_install(
    plan: WorkspaceInstallTarget,
    defer_after_install: bool,
    client: RegistryClient,
    lpm_root: lpm_common::LpmRoot,
    base_workspace: Arc<lpm_workspace::Workspace>,
    options: Arc<RecursiveInstallOptions>,
    locked_integrities: Option<Arc<super::LockedIntegrities>>,
    workspace_freshness_cache: Arc<crate::workspace_discovery_cache::WorkspaceFreshnessCache>,
    root_provider_fingerprint: Option<Arc<workspace_resolution::RootProviderFingerprintSource>>,
    root_manifest_stamp: Option<RootManifestStamp>,
    any_script_ran: Arc<AtomicBool>,
    shared_root_route_table: Option<lpm_registry::RouteTable>,
) -> Result<TargetTaskResult, LpmError> {
    crate::script_policy_config::ScriptPolicyConfig::try_from_package_json(&plan.path)?;
    if !options.skip_root_lifecycle {
        if plan.lifecycle.has_dev_preinstall() {
            workspace_lockfile::validate_active_frozen_preflight()?;
        }
        plan.lifecycle
            .clone()
            .with_no_engine_strict(options.no_engine_strict)
            .run_before_install(&plan.path, options.json_output)?;
        if plan.lifecycle.has_dev_preinstall() {
            any_script_ran.store(true, Ordering::Release);
            workspace_freshness_cache.invalidate();
        }
    }

    // `pnpm:devPreinstall` may edit the target manifest; the root target also
    // refreshes when any prior script ran or root manifest metadata drifted.
    let needs_refresh = should_refresh_workspace_target(
        plan.kind,
        plan.lifecycle.has_dev_preinstall(),
        any_script_ran.load(Ordering::Acquire),
        root_manifest_stamp,
        &plan.path,
    );
    let scoped_workspace = if needs_refresh {
        let mut refreshed = (*base_workspace).clone();
        crate::workspace_discovery_cache::refresh_target(&mut refreshed, &plan.path).map_err(
            |error| {
                LpmError::Workspace(format!(
                    "failed to refresh workspace package {}: {error}",
                    plan.path.display()
                ))
            },
        )?;
        Arc::new(refreshed)
    } else {
        base_workspace
    };

    let capture = options
        .json_output
        .then(|| report_capture::new_summary_capture(TARGET_REPORT_FIELDS));
    let route_table = if !member_has_nested_npmrc(&plan.path, &scoped_workspace.root)
        && let Some(root_table) = shared_root_route_table
    {
        Some(root_table)
    } else if locked_integrities
        .as_deref()
        .is_some_and(super::LockedIntegrities::is_migrated)
        || options.firewall_bypass_report.is_some()
    {
        Some(super::source_resolution::load_install_route_table(
            &plan.path, &client,
        )?)
    } else {
        None
    };
    let caller_context = Some(super::InstallCallerContext {
        route_table,
        policy_project_dir: None,
        expected_root: None,
        integrity_source: super::IntegritySource::Workspace(locked_integrities),
        firewall_bypass_root: None,
        firewall_bypass_report: options.firewall_bypass_report.clone(),
        manifest_finalizer: None,
        skip_root_lifecycle: options.skip_root_lifecycle
            || options
                .dedupe_options
                .as_ref()
                .is_some_and(|opts| opts.output_mode != super::InstallOutputMode::Full),
        dedupe_options: options.dedupe_options.clone(),
        resolution_mode_override: options.resolution_mode_override,
        before_cutoff_nanos: options.before_cutoff_nanos,
        extra_declared_deps: Vec::new(),
        suppress_phantom_warning: options.suppress_phantom_warning,
        trusted_dependencies_override: None,
        allow_unused_patch_selectors: HashSet::new(),
        dedupe_identical_overlapping_range_patches: false,
    });
    let install = super::boxed_future(|| {
        assert_send(super::defer_dependency_skills(
            run_with_options_with_lpm_root(
                &client,
                &plan.path,
                options.json_output,
                options.offline,
                options.frozen_lockfile,
                options.force,
                options.allow_new,
                options.strict_integrity,
                options.no_engine_strict,
                options.strict_peer_dependencies_override,
                options.linker_override,
                options.lpm_skills_preference,
                options.no_security_summary,
                options.auto_build,
                None,
                None,
                None,
                options.script_policy_override,
                options.advisor_override.clone(),
                options.min_release_age_override,
                &options.min_release_age_exclude,
                options.drift_ignore_policy.clone(),
                options.verify_policy.clone(),
                options.omit_policy,
                options.strict_sandbox,
                options.no_sandbox,
                options.verbose,
                false,
                options.timing,
                &[],
                options.json_output,
                false,
                caller_context,
                lpm_root,
            ),
        ))
    });
    let completion = match &capture {
        Some(capture) => {
            let completion = crate::workspace_discovery_cache::scope(
                Arc::clone(&scoped_workspace),
                root_provider_fingerprint.as_ref().map(Arc::clone),
                Arc::clone(&workspace_freshness_cache),
                report_capture::scope(Arc::clone(capture), install),
            )
            .await;
            if completion.is_err() {
                report_capture::print_unreported_warnings(capture);
            }
            completion?
        }
        None => {
            crate::workspace_discovery_cache::scope(
                Arc::clone(&scoped_workspace),
                root_provider_fingerprint,
                Arc::clone(&workspace_freshness_cache),
                install,
            )
            .await?
        }
    };

    let refreshed_workspace = (!options.skip_root_lifecycle && plan.lifecycle.has_dev_preinstall())
        .then_some(scoped_workspace);
    let deferred_after_install = if options.skip_root_lifecycle {
        None
    } else if defer_after_install {
        Some((plan.path, plan.lifecycle))
    } else {
        if plan.lifecycle.has_scripts() {
            workspace_lockfile::validate_active_frozen_preflight()?;
        }
        plan.lifecycle
            .clone()
            .with_no_engine_strict(options.no_engine_strict)
            .run_after_successful_install(&plan.path, options.json_output)?;
        if plan.lifecycle.has_scripts() {
            any_script_ran.store(true, Ordering::Release);
            workspace_freshness_cache.invalidate();
        }
        None
    };

    Ok(TargetTaskResult {
        report: capture.as_ref().and_then(report_capture::take),
        completion,
        refreshed_workspace,
        deferred_after_install,
    })
}

/// Workspace-wide configuration, security posture, routing, engine policy, and
/// store handles computed once for consolidated workspace warm replay.
struct SharedWorkspaceSetup {
    object_integrity_policy: lpm_store::v2::ObjectIntegrityPolicy,
    security_analysis_policy: lpm_store::SecurityAnalysisPolicy,
    store_version: lpm_store::StoreVersion,
    linker_mode: lpm_linker::LinkerMode,
    virtual_store_mode: lpm_linker::VirtualStoreMode,
    package_import_method: lpm_common::PackageImportMethod,
    strict_hoist: bool,
    auto_install_peers: bool,
    force_security_floor: bool,
    release_age_policy_key: Option<String>,
    recorded_security_verification_key: String,
    route_table: RouteTable,
    dependency_engine_policy: Arc<crate::engine_check::DependencyEnginePolicy>,
    root_engine_warnings: Vec<String>,
    store: lpm_store::PackageStore,
    store_v2: Arc<lpm_store::v2::Store>,
    target_security_json: serde_json::Value,
    no_deps_security_json: serde_json::Value,
}

fn target_has_custom_policy_for_consolidated_replay(
    project_dir: &Path,
    package: &lpm_workspace::PackageJson,
    is_root: bool,
) -> bool {
    if !package.unsupported_override_values.is_empty()
        || !package.manifest_compat_issues().is_empty()
        || package.pnpm_package_extensions_value().is_some()
        || package.dependencies_meta.values().any(|meta| meta.injected)
        || package.publish_config.directory.is_some()
        || project_dir.join("Package.swift").exists()
        || crate::install_recovery::pending(project_dir)
    {
        return true;
    }
    if is_root {
        if package.inject_workspace_packages() || cleanup_unused_catalogs_enabled(package) {
            return true;
        }
    } else if project_dir.join("lpm.toml").exists()
        || project_dir.join("pnpm-workspace.yaml").exists()
        || project_dir.join(lpm_lockfile::LOCKFILE_NAME).exists()
    {
        return true;
    }
    let Some(lpm) = package.lpm.as_ref() else {
        return false;
    };
    if !lpm.patched_dependencies.is_empty()
        || !lpm.unshared_packages.is_empty()
        || !lpm.trusted_dependencies.is_empty()
        || lpm.package_extensions.is_some()
        || lpm.workspace_yaml_package_extensions.is_some()
        || !lpm.peer_dependency_rules.ignore_missing.is_empty()
        || !lpm.peer_dependency_rules.allowed_versions.is_empty()
        || !lpm.peer_dependency_rules.allow_any.is_empty()
        || lpm.strict_deps.as_deref() == Some("strict")
        || lpm
            .scripts
            .as_ref()
            .is_some_and(|value| value.as_object().is_none_or(|object| !object.is_empty()))
        || crate::script_policy_config::ScriptPolicyConfig::from_lpm_config(Some(lpm))
            .map_or(true, |cfg| {
                cfg != crate::script_policy_config::ScriptPolicyConfig::default()
            })
    {
        return true;
    }
    if !is_root
        && (lpm.auto_install_peers.is_some()
            || lpm.dedupe_peer_dependents.is_some()
            || lpm.strict_peer_dependencies.is_some()
            || lpm.minimum_release_age.is_some()
            || !lpm.minimum_release_age_exclude.is_empty()
            || lpm.resolution_mode.is_some())
    {
        return true;
    }
    false
}

fn consolidated_warm_replay_basic_gate(
    workspace: &lpm_workspace::Workspace,
    targets: &[WorkspaceInstallTarget],
    options: &RecursiveInstallOptions,
    locked_integrities: Option<&super::LockedIntegrities>,
    lockfile_replay_ready: bool,
) -> bool {
    if !lockfile_replay_ready
        || options.force
        || options.offline
        || options.allow_new
        || options.strict_integrity
        || !options.omit_policy.is_default()
        || !matches!(
            options.verify_policy.enforce,
            crate::provenance_fetch::EnforceMode::Deny
        )
        || !matches!(
            options.verify_policy.skip,
            crate::provenance_fetch::SkipPolicy::None
        )
        || !matches!(
            options.drift_ignore_policy,
            crate::provenance_fetch::DriftIgnorePolicy::EnforceAll
        )
        || targets.len() <= 1
        || targets.iter().any(|target| target.lifecycle.has_scripts())
        || matches!(
            options.script_policy_override,
            Some(
                crate::script_policy_config::ScriptPolicy::Allow
                    | crate::script_policy_config::ScriptPolicy::Triage
            )
        )
        || options.advisor_override.is_some()
        || options.firewall_bypass_report.is_some()
        || locked_integrities.is_some_and(super::LockedIntegrities::is_migrated)
        || std::env::var("LPM_SERIAL_LINK").as_deref() == Ok("1")
        || workspace
            .root
            .join(lpm_lockfile::OBSOLETE_BINARY_LOCKFILE_NAME)
            .exists()
    {
        return false;
    }
    // Always check workspace root policies even when `--filter` omits the root
    // from `targets`, since root-level overrides, packageExtensions, catalog
    // cleanup, and trustedDependencies apply workspace-wide.
    if target_has_custom_policy_for_consolidated_replay(
        &workspace.root,
        &workspace.root_package,
        true,
    ) {
        return false;
    }
    let mut packages_by_path = HashMap::with_capacity(workspace.members.len() + 1);
    packages_by_path.insert(workspace.root.as_path(), &workspace.root_package);
    for member in &workspace.members {
        packages_by_path.insert(member.path.as_path(), &member.package);
    }
    let node_env_prod = super::is_node_env_production();
    targets.iter().all(|target| {
        let is_root = target.kind == "root";
        if !is_root && member_has_nested_npmrc(&target.path, &workspace.root) {
            return false;
        }
        let Some(pkg) = packages_by_path.get(target.path.as_path()).copied() else {
            return false;
        };
        if node_env_prod && !pkg.dev_dependencies.is_empty() {
            return false;
        }
        !target_has_custom_policy_for_consolidated_replay(&target.path, pkg, is_root)
    })
}

struct PreparedSharedWorkspaceSetup {
    setup: SharedWorkspaceSetup,
    selected_indices: Vec<usize>,
    deferred_indices: Vec<usize>,
}

fn try_prepare_shared_workspace_setup(
    workspace: &lpm_workspace::Workspace,
    targets: &[WorkspaceInstallTarget],
    options: &RecursiveInstallOptions,
    client: &RegistryClient,
    lpm_root: &lpm_common::LpmRoot,
    materialization_coordinator: &workspace_materialization::WorkspaceMaterializationCoordinator,
    shared_root_route_table: Option<&RouteTable>,
) -> Result<Option<PreparedSharedWorkspaceSetup>, LpmError> {
    // First, evaluate side-effect-free bailouts before any unlock or approval
    // checks so non-eligible installs fall back without triggering prompts or
    // audit records.
    if targets.is_empty() {
        return Ok(None);
    }
    let store_version = lpm_store::StoreVersion::from_env();
    if !store_version.uses_virtual_store() {
        return Ok(None);
    }
    let global_config = lpm_cli_config::GlobalConfig::load_checked()?;
    lpm_cli_config::project_config::validate_project_toml_dir(&workspace.root)?;
    if global_config
        .table()
        .get("script-read-allow")
        .is_some_and(|value| value.as_array().is_none_or(|entries| !entries.is_empty()))
    {
        return Ok(None);
    }
    let object_integrity_policy = lpm_cli_config::resolve_object_integrity_policy(&global_config)?;
    if registry_signature_verification_enabled(&global_config) {
        return Ok(None);
    }
    if global_config.get_sigstore_verify().is_some()
        || global_config.get_sigstore_scope().is_some()
        || global_config.get_sigstore_availability().is_some()
        || std::env::var_os("LPM_PROVENANCE_ENFORCE").is_some()
    {
        return Ok(None);
    }
    let policy_extension_configs = load_policy_extension_configs(&global_config)?;
    if !policy_extension_configs.is_empty() {
        return Ok(None);
    }
    let no_skills = !options.lpm_skills_preference.resolve(&global_config)?;
    if !no_skills {
        return Ok(None);
    }
    if resolve_strict_peer_dependencies(
        options.strict_peer_dependencies_override,
        &workspace.root_package,
        &global_config,
    ) {
        return Ok(None);
    }
    let before_cutoff_nanos =
        crate::before_config::resolve_effective_before_cutoff_nanos(options.before_cutoff_nanos)?;
    if before_cutoff_nanos.is_some() {
        return Ok(None);
    }

    let effective_linker_override = options
        .linker_override
        .or_else(crate::linker_config::current_linker_override);
    let cli_strict_hoist_override = crate::linker_config::current_strict_hoist_override();
    let (linker_mode, _) = crate::linker_config::resolve_effective_linker_with_source(
        effective_linker_override,
        &workspace.root_package,
        &global_config,
        &workspace.root,
    )
    .map_err(LpmError::Config)?;
    if linker_mode == lpm_linker::LinkerMode::Hoisted {
        return Ok(None);
    }
    crate::linker_config::validate_linker_strict_hoist_combination(
        linker_mode,
        cli_strict_hoist_override,
        Some(&workspace.root_package),
    )
    .map_err(LpmError::Config)?;
    let cli_virtual_store_override = crate::linker_config::current_virtual_store_override();
    crate::linker_config::validate_linker_virtual_store_combination(
        linker_mode,
        cli_virtual_store_override,
        Some(&workspace.root_package),
    )
    .map_err(LpmError::Config)?;
    let virtual_store_mode = crate::linker_config::resolve_effective_virtual_store_for_linker(
        linker_mode,
        cli_virtual_store_override,
        Some(&workspace.root_package),
        &global_config,
        &workspace.root,
    )
    .map_err(LpmError::Config)?;
    let strict_hoist = crate::linker_config::resolve_effective_strict_hoist_for_linker(
        linker_mode,
        cli_strict_hoist_override,
        Some(&workspace.root_package),
        &global_config,
        &workspace.root,
    );

    let mut packages_by_path = HashMap::with_capacity(workspace.members.len() + 1);
    packages_by_path.insert(workspace.root.as_path(), &workspace.root_package);
    for member in &workspace.members {
        packages_by_path.insert(member.path.as_path(), &member.package);
    }
    let mut selected_indices: Vec<usize> = Vec::with_capacity(targets.len());
    let mut deferred_hoisted_indices: Vec<usize> = Vec::new();
    for (idx, target) in targets.iter().enumerate() {
        // If a dependency-bearing target already has a current `node_modules`
        // directory, defer to the per-target freshness path so up-to-date
        // targets fast-exit cleanly with `"up_to_date": true`.
        if target.dependency_count > 0
            && target.path.join("node_modules").is_dir()
            && lpm_common::read_text_file_capped(
                &target.path.join(".lpm").join("install-hash"),
                lpm_common::STATE_FILE_SIZE_CAP_BYTES,
            )
            .is_ok_and(|cached| {
                crate::install_state::virtual_store_current_for_project_with_config(
                    &cached,
                    &target.path,
                    &global_config,
                )
            })
        {
            return Ok(None);
        }
        let Some(pkg) = packages_by_path.get(target.path.as_path()).copied() else {
            return Ok(None);
        };
        let target_linker = crate::linker_config::resolve_effective_linker(
            effective_linker_override,
            pkg,
            &global_config,
            &target.path,
        )
        .map_err(LpmError::Config)?;
        if target_linker == lpm_linker::LinkerMode::Hoisted {
            deferred_hoisted_indices.push(idx);
            continue;
        }
        if target_linker != linker_mode {
            return Ok(None);
        }
        let target_strict_hoist = crate::linker_config::resolve_effective_strict_hoist_for_linker(
            target_linker,
            cli_strict_hoist_override,
            Some(pkg),
            &global_config,
            &target.path,
        );
        if target_strict_hoist != strict_hoist {
            return Ok(None);
        }
        crate::linker_config::validate_linker_virtual_store_combination(
            target_linker,
            cli_virtual_store_override,
            Some(pkg),
        )
        .map_err(LpmError::Config)?;
        let target_virtual_store =
            crate::linker_config::resolve_effective_virtual_store_for_linker(
                target_linker,
                cli_virtual_store_override,
                Some(pkg),
                &global_config,
                &target.path,
            )
            .map_err(LpmError::Config)?;
        if target_virtual_store != virtual_store_mode {
            return Ok(None);
        }
        if needs_virtual_store_migration(&target.path)
            || lpm_linker::LayoutPaths::for_project(&target.path).needs_layout_migration()
        {
            return Ok(None);
        }
        selected_indices.push(idx);
    }
    if selected_indices.len() < 2 {
        return Ok(None);
    }

    let resolution_mode = crate::resolution_mode_config::resolve_resolution_mode(
        &workspace.root,
        Some(&workspace.root_package),
        None,
        options.resolution_mode_override,
        Some(&global_config),
    )?;
    let route_table = match shared_root_route_table {
        Some(table) => table.clone(),
        None => super::source_resolution::load_install_route_table(&workspace.root, client)?,
    };
    if crate::engine_check::has_unhonored_workspace_yaml_patches(
        &workspace.root,
        &workspace.root_package,
    ) {
        return Ok(None);
    }
    let Ok(dependency_engine_policy) =
        crate::engine_check::dependency_policy_for_freshness_with_routes(
            &workspace.root,
            &workspace.root_package,
            &global_config,
            &route_table,
            options.no_engine_strict,
            options.json_output,
            crate::engine_check::NodeVersionReuse::recorded(
                super::state::observed_node_from_install_state(&workspace.root),
            ),
        )
    else {
        return Ok(None);
    };
    let Ok(root_engine_warnings) =
        dependency_engine_policy.check_package_engines(&workspace.root_package)
    else {
        return Ok(None);
    };
    for &idx in &selected_indices {
        let target = &targets[idx];
        if target.path == workspace.root {
            continue;
        }
        let Some(pkg) = packages_by_path.get(target.path.as_path()).copied() else {
            return Ok(None);
        };
        if !pkg.engines.is_empty() {
            match dependency_engine_policy.check_package_engines(pkg) {
                Ok(warnings) if warnings.is_empty() => {}
                Ok(_) | Err(_) => return Ok(None),
            }
        }
    }

    // Next, authorize ONLY the selected `targets` reusing a single loaded
    // posture and global config, propagating security/approval errors directly
    // instead of swallowing declines into a duplicate per-target fallback.
    let effective_posture = crate::security_approval::load_effective_authorized_posture()?;
    let firewall_mode_request = crate::npm_firewall_config::runtime_request_mode(&global_config)?;
    let firewall_policy_request =
        crate::npm_firewall_config::runtime_policy_request(&global_config, &effective_posture)?;
    let root_firewall_mode = firewall_mode_request
        .map_or_else(|| effective_posture.posture.firewall_mode(), |r| r.mode());
    if root_firewall_mode.is_enabled() {
        return Ok(None);
    }
    let frozen_lockfile_active = match options.frozen_lockfile {
        FrozenLockfileMode::Always => true,
        FrozenLockfileMode::Never => false,
        FrozenLockfileMode::Auto => super::install_running_in_ci(),
    };
    let security_analysis_policy = lpm_store::SecurityAnalysisPolicy::Disabled;

    let mut shared_trust_policy: Option<crate::trust_policy_config::ResolvedTrustPolicyConfig> =
        None;
    let mut shared_release_age: Option<crate::release_age_config::ReleaseAgeConfig> = None;

    for &idx in &selected_indices {
        let target = &targets[idx];
        let Some(pkg) = packages_by_path.get(target.path.as_path()).copied() else {
            return Ok(None);
        };
        let _ = crate::exotic_subdeps_config::resolve_runtime_block_exotic_subdeps_with_effective(
            &effective_posture,
            &global_config,
            &target.path,
            options.json_output,
        )?;
        crate::typosquat_guard::authorize_typosquat_guard_runtime_with_effective(
            &effective_posture,
            &global_config,
            &target.path,
            options.json_output,
        )?;
        if crate::source_analysis_config::resolve_install_time_source_analysis_with_effective(
            &effective_posture,
            &global_config,
            &target.path,
            options.json_output,
        )? {
            return Ok(None);
        }
        let target_script_policy_cfg =
            crate::script_policy_config::ScriptPolicyConfig::from_lpm_config(pkg.lpm.as_ref())?;
        if crate::script_policy_config::resolve_script_policy_with_security(
            &target.path,
            options.script_policy_override,
            &target_script_policy_cfg,
            options.json_output,
        )? != crate::script_policy_config::ScriptPolicy::Deny
        {
            return Ok(None);
        }
        crate::security_approval::ensure_runtime_npm_firewall_config_authorized_with_effective(
            &effective_posture,
            &target.path,
            options.json_output,
            firewall_mode_request,
            firewall_policy_request.as_ref(),
        )?;
        if super::socket_firewall::SocketFirewall::authorize_with_effective(
            &effective_posture,
            &global_config,
            &target.path,
            options.json_output,
        )? {
            return Ok(None);
        }
        let target_trust_policy =
            crate::trust_policy_config::resolve_runtime_trust_policy_config_with_effective(
                &effective_posture,
                &global_config,
                &target.path,
                options.json_output,
            )?;
        if target_trust_policy.mode.is_no_downgrade() {
            return Ok(None);
        }
        match &shared_trust_policy {
            Some(first)
                if target_trust_policy.mode != first.mode
                    || target_trust_policy.ignore_after_secs != first.ignore_after_secs
                    || target_trust_policy.excludes != first.excludes =>
            {
                return Ok(None);
            }
            None => shared_trust_policy = Some(target_trust_policy),
            _ => {}
        }
        let target_release_age = if frozen_lockfile_active {
            crate::release_age_config::ReleaseAgeResolver::resolve_config_for_locked_versions_with_effective(
                &effective_posture,
                &global_config,
                Some(pkg),
                &target.path,
                options.min_release_age_override,
                &options.min_release_age_exclude,
                options.json_output,
            )?
        } else {
            crate::release_age_config::ReleaseAgeResolver::resolve_config_with_context_with_effective(
                &effective_posture,
                &global_config,
                Some(pkg),
                &target.path,
                options.min_release_age_override,
                &options.min_release_age_exclude,
                options.json_output,
            )?
        };
        if target_release_age.checks_locked_versions
            && target_release_age.minimum_release_age_secs > 0
        {
            return Ok(None);
        }
        match &shared_release_age {
            Some(first)
                if target_release_age.minimum_release_age_secs
                    != first.minimum_release_age_secs
                    || target_release_age.checks_locked_versions
                        != first.checks_locked_versions
                    || target_release_age.minimum_release_age_exclude
                        != first.minimum_release_age_exclude
                    || target_release_age.allow_unverifiable_registries
                        != first.allow_unverifiable_registries =>
            {
                return Ok(None);
            }
            None => shared_release_age = Some(target_release_age),
            _ => {}
        }
    }
    let Some(trust_policy_config) = shared_trust_policy else {
        return Ok(None);
    };
    let Some(release_age_config) = shared_release_age else {
        return Ok(None);
    };

    let auto_install_peers = resolve_auto_install_peers(&workspace.root_package, &global_config);
    let force_security_floor = crate::security_floor::force_security_floor_enabled(&global_config);
    let release_age_policy_key = crate::install_state::release_age_freshness_key(
        release_age_config.minimum_release_age_secs,
        release_age_config.checks_locked_versions,
        &release_age_config.minimum_release_age_exclude,
        &release_age_config.allow_unverifiable_registries,
        options.allow_new,
        resolution_mode,
        before_cutoff_nanos,
    );
    let security_verification_freshness =
        crate::install_state::build_security_verification_freshness(
            &effective_posture,
            &global_config,
            false,
            trust_policy_config.mode,
            trust_policy_config.ignore_after_secs,
            &trust_policy_config.excludes,
            false,
        )?;
    let recorded_security_verification_key =
        if crate::install_state::security_verification_proof_withheld_for_exceptions(
            &effective_posture,
            &options.verify_policy,
            &options.drift_ignore_policy,
        ) {
            crate::install_state::security_verification_withheld_key(
                &security_verification_freshness.key,
            )
        } else {
            security_verification_freshness.key
        };
    let package_import_method = crate::linker_config::resolve_effective_package_import_method(
        &workspace.root,
        &global_config,
        Some(&effective_posture),
    )?;
    for target in targets {
        let recorded_import_method =
            crate::linker_config::recorded_install_hash_package_import_method(&target.path);
        if crate::linker_config::package_import_method_tightened(
            recorded_import_method,
            package_import_method,
        ) {
            return Ok(None);
        }
    }
    let store = lpm_store::PackageStore::from_root_with_security_analysis_policy(
        lpm_root,
        security_analysis_policy,
    );
    let store_v2 = materialization_coordinator.shared_v2_store_with_import_method(
        lpm_root,
        store_version,
        object_integrity_policy,
        security_analysis_policy,
        package_import_method,
    );
    let firewall_stats = NpmFirewallPreflightStats {
        mode: root_firewall_mode,
        lookup_mode: NpmFirewallLookupMode::from_env(),
        ..NpmFirewallPreflightStats::default()
    };
    let socket_verdicts = super::socket_firewall::SocketVerdicts::skipped(
        &super::socket_firewall::SocketFirewall::Off,
    );
    let policy_extension_stats = PolicyExtensionStats::default();
    let target_security_json = serde_json::json!({
        "firewall": firewall_stats.to_security_json(),
        "socket_firewall": socket_verdicts.to_json(),
        "policy_extensions": policy_extension_stats.to_json(),
    });
    let no_deps_security_json = serde_json::json!({
        "policy_extensions": policy_extension_stats.to_json(),
    });
    Ok(Some(PreparedSharedWorkspaceSetup {
        setup: SharedWorkspaceSetup {
            object_integrity_policy,
            security_analysis_policy,
            store_version,
            linker_mode,
            virtual_store_mode,
            package_import_method,
            strict_hoist,
            auto_install_peers,
            force_security_floor,
            release_age_policy_key,
            recorded_security_verification_key,
            route_table,
            dependency_engine_policy: Arc::new(dependency_engine_policy),
            root_engine_warnings,
            store,
            store_v2,
            target_security_json,
            no_deps_security_json,
        },
        selected_indices,
        deferred_indices: deferred_hoisted_indices,
    }))
}

struct ConsolidatedWarmReplayResult {
    outcomes: Vec<(usize, WorkspaceInstallOutcome)>,
    deferred_indices: Vec<usize>,
}

struct PrecomputedConsolidatedInstallHash {
    hash: String,
    dependency_engine_key: String,
    node_runtime_fingerprint: Option<String>,
    lockfile_path: PathBuf,
    libc_answers_key: Option<String>,
}

struct PreparedConsolidatedTarget {
    index: usize,
    name: String,
    importer: String,
    path: PathBuf,
    kind: &'static str,
    package_name: Option<String>,
    no_dependencies: bool,
    override_set: OverrideSet,
    packages: Vec<InstallPackage>,
    unified_optional_peer_ids: HashSet<lpm_common::PackageInstanceId>,
    workspace_member_deps: Vec<WorkspaceMemberLink>,
    own_workspace_peers: workspace::OwnWorkspacePeers,
    authoritative_peer_context: bool,
    dep_engine_warnings: Vec<String>,
}

struct PlannedConsolidatedTarget {
    prepared: PreparedConsolidatedTarget,
    plan: Arc<lpm_linker::v2::LinkPlanV2>,
    target_keys: Vec<(
        lpm_common::PackageInstanceId,
        PathBuf,
        Arc<lpm_store::v2::GraphKey>,
    )>,
    precomputed_install_hash: Option<PrecomputedConsolidatedInstallHash>,
}

/// Consolidated workspace warm replay: computes workspace setup once, validates
/// the union of objects once, materializes every unique virtual-store
/// `GraphKey` in a single parallel pass, and wires per-target symlinks,
/// ownership manifests, `om:` stamps, and `.lpm/install-hash` files in
/// parallel.
///
/// Returns `Ok(None)` before mutating any project directory whenever any
/// target or package requires the full per-target install pipeline (cold
/// cache, scripts, custom policy, non-uniform linker, etc.).
#[allow(clippy::too_many_arguments)]
async fn try_run_consolidated_workspace_warm_replay(
    workspace: &Arc<lpm_workspace::Workspace>,
    targets: &[WorkspaceInstallTarget],
    options: &Arc<RecursiveInstallOptions>,
    concurrency: usize,
    client: &RegistryClient,
    lpm_root: &lpm_common::LpmRoot,
    locked_integrities: Option<&super::LockedIntegrities>,
    materialization_coordinator: &Arc<
        workspace_materialization::WorkspaceMaterializationCoordinator,
    >,
    workspace_lockfile_coordinator: &Arc<workspace_lockfile::WorkspaceLockfileCoordinator>,
    workspace_project_state_coordinator: &Arc<
        workspace_project_state::WorkspaceProjectStateCoordinator,
    >,
    workspace_freshness_cache: &Arc<crate::workspace_discovery_cache::WorkspaceFreshnessCache>,
    root_provider_fingerprint: Option<Arc<workspace_resolution::RootProviderFingerprintSource>>,
    shared_root_route_table: Option<&RouteTable>,
) -> Result<Option<ConsolidatedWarmReplayResult>, LpmError> {
    if !consolidated_warm_replay_basic_gate(workspace, targets, options, locked_integrities, true) {
        return Ok(None);
    }
    let Some(existing_lockfile) = workspace_lockfile_coordinator.existing_lockfile() else {
        return Ok(None);
    };
    if existing_lockfile.upgradable_version() > existing_lockfile.metadata.lockfile_version
        || existing_lockfile.libc_upgrade_pending()
        || !existing_lockfile.provenance.is_empty()
        || existing_lockfile
            .importers
            .values()
            .any(|importer| !importer.provenance.is_empty())
        || !targets
            .iter()
            .all(|target| existing_lockfile.importers.contains_key(&target.importer))
    {
        return Ok(None);
    }
    let existing_lockfile_version = existing_lockfile.metadata.lockfile_version;
    let existing_libc_answers_key = (existing_lockfile_version
        < lpm_lockfile::LOCKFILE_VERSION_WITH_VERIFIED_LIBC)
        .then(|| existing_lockfile.libc_answers_key())
        .flatten();
    drop(existing_lockfile);

    let Some(PreparedSharedWorkspaceSetup {
        setup,
        selected_indices,
        deferred_indices,
    }) = crate::workspace_discovery_cache::with_discovery(
        Arc::clone(workspace),
        Arc::clone(workspace_freshness_cache),
        || {
            try_prepare_shared_workspace_setup(
                workspace,
                targets,
                options,
                client,
                lpm_root,
                materialization_coordinator,
                shared_root_route_table,
            )
        },
    )?
    else {
        return Ok(None);
    };
    let setup = Arc::new(setup);

    // Step 1 (read-only): extract replay packages for every selected target from
    // the already-loaded workspace manifests and lockfile projections, then
    // validate the union of all object SRIs against `store_v2` once.
    let mut packages_by_path = HashMap::with_capacity(workspace.members.len() + 1);
    packages_by_path.insert(workspace.root.as_path(), &workspace.root_package);
    for member in &workspace.members {
        packages_by_path.insert(member.path.as_path(), &member.package);
    }

    let gate_stats = GateStats::default();
    let workspace_member_names: HashSet<String> = workspace
        .members
        .iter()
        .filter_map(|member| member.package.name.clone())
        .collect();
    let optional_peer_index = (!setup.strict_hoist)
        .then(|| materialization_coordinator.optional_peer_index())
        .flatten();

    let mut prepared_targets = Vec::with_capacity(selected_indices.len());
    let mut union_sris: HashSet<String> = HashSet::new();

    for &index in &selected_indices {
        let target = &targets[index];
        let Some(pkg) = packages_by_path.get(target.path.as_path()).copied() else {
            return Ok(None);
        };
        let mut override_catalog_resolutions = Vec::new();
        let Ok(override_state) = super::prepare_override_resolution_state_with_warnings(
            super::OverrideResolutionInput {
                package: pkg,
                workspace_root: Some(&workspace.root_package),
                workspace: Some(workspace.as_ref()),
                project_dir: Some(&target.path),
                catalog_resolutions: &mut override_catalog_resolutions,
            },
            false,
        ) else {
            return Ok(None);
        };
        let override_set = override_state.override_set;
        let mut deps = manifest_install_deps(pkg);
        if normalize_jsr_manifest_deps(&mut deps).is_err()
            || validate_workspace_self_dependencies(pkg, &mut deps).is_err()
        {
            return Ok(None);
        }
        let mut ws_ctx = crate::workspace_discovery_cache::with_discovery(
            Arc::clone(workspace),
            Arc::clone(workspace_freshness_cache),
            || {
                prepare_workspace_install_context(
                    &target.path,
                    pkg,
                    &mut deps,
                    true,
                    options.omit_policy,
                    options.json_output,
                )
            },
        )?;
        if !ws_ctx.member_copy_folders.is_empty()
            || !ws_ctx.own_workspace_peers.warnings.is_empty()
            || !collect_own_required_registry_peers(
                pkg,
                &deps,
                &ws_ctx.own_workspace_peers,
                Some(workspace.as_ref()),
            )
            .is_empty()
        {
            return Ok(None);
        }
        if deps.values().any(|spec| {
            let s = spec.trim();
            lpm_resolver::specifier::local_file_specifier_path(s).is_some()
                || s.starts_with("link:")
                || s.starts_with("git+")
                || s.starts_with("github:")
                || s.starts_with("http://")
                || s.starts_with("https://")
        }) {
            return Ok(None);
        }

        let mut target_dep_engine_warnings: Vec<crate::engine_check::DependencyEngineWarning> =
            Vec::new();
        for member_links in [
            &mut ws_ctx.own_workspace_peers.links,
            &mut ws_ctx.workspace_member_deps,
        ] {
            if member_links.is_empty() {
                continue;
            }
            let mut kept_members = Vec::with_capacity(member_links.len());
            for member in member_links.drain(..) {
                let member_node_engine =
                    if let Some(member_pkg) = packages_by_path.get(member.resolution_dir()) {
                        member_pkg.engines.get("node").cloned()
                    } else {
                        match super::source_resolution::read_pkg_json_node_engine(
                            member.resolution_dir(),
                            &format!("workspace member at {}", member.resolution_dir().display()),
                        ) {
                            Ok(required) => required,
                            Err(_) => return Ok(None),
                        }
                    };
                let Some(required) = member_node_engine else {
                    kept_members.push(member);
                    continue;
                };
                match setup.dependency_engine_policy.decide_dependency(
                    &member.name,
                    &member.version,
                    &required,
                    member.optional,
                ) {
                    Ok(crate::engine_check::DependencyEngineDecision::Keep) => {
                        kept_members.push(member);
                    }
                    Ok(crate::engine_check::DependencyEngineDecision::KeepWithWarning(warning)) => {
                        target_dep_engine_warnings.push(
                            crate::engine_check::DependencyEngineWarning::Mismatch(warning),
                        );
                        kept_members.push(member);
                    }
                    Ok(crate::engine_check::DependencyEngineDecision::Skip(warning)) => {
                        target_dep_engine_warnings.push(
                            crate::engine_check::DependencyEngineWarning::Skipped(warning),
                        );
                    }
                    Err(_) => return Ok(None),
                }
            }
            *member_links = kept_members;
        }

        let no_dependencies = deps.is_empty()
            && ws_ctx.workspace_member_deps.is_empty()
            && ws_ctx.own_workspace_peers.links.is_empty();

        let (mut packages, authoritative_peer_context) = if deps.is_empty() {
            (Vec::new(), true)
        } else {
            let root_optional_names: HashSet<String> =
                pkg.optional_dependencies.keys().cloned().collect();
            let lockfile_path = target.path.join(lpm_lockfile::LOCKFILE_NAME);
            let importer = Arc::<str>::from(target.importer.as_str());
            let fast = workspace_lockfile::scope(
                Arc::clone(workspace_lockfile_coordinator),
                importer,
                async {
                    try_lockfile_fast_path_with_optional_roots(TryLockfileFastPathInput {
                        lockfile_path: &lockfile_path,
                        deps: &deps,
                        optional_root_names: &root_optional_names,
                        catalog_resolutions: lockfile::CatalogResolutions::new(
                            &ws_ctx.catalog_resolutions,
                            ws_ctx.catalog_resolutions.len(),
                        ),
                        workspace: Some(workspace.as_ref()),
                        route_table: &setup.route_table,
                        client,
                        gate_stats: &gate_stats,
                        accept_unsafe_sources: false,
                        allow_cold_unverified_empty_tarball: true,
                        overrides: Some(&override_set),
                        auto_install_peers: setup.auto_install_peers,
                        store_context: Some((lpm_root, setup.store_version)),
                        linked_member_dirs: &|| Arc::new(HashSet::new()),
                    })
                },
            )
            .await;
            let Some(fast) = fast else {
                return Ok(None);
            };
            if fast.obsolete_binary_lockfile
                || !fast.linked_member_copies.is_empty()
                || !fast.unverified_empty_deps_remote_tarballs.is_empty()
            {
                return Ok(None);
            }
            let authoritative = fast.lockfile.metadata.lockfile_version
                >= MIN_LOCKFILE_VERSION_WITH_AUTHORITATIVE_PEER_STATE;
            if !authoritative {
                return Ok(None);
            }
            let mut pkgs = fast.packages;
            if filter_platform_packages_for_install_with_force(
                &mut pkgs,
                &[],
                false,
                options.json_output,
            )
            .is_err()
            {
                return Ok(None);
            }
            if pkgs.iter().any(|p| p.node_engine.is_some()) {
                let policy = Arc::clone(&setup.dependency_engine_policy);
                let ambient = fast.lockfile.ambient_peer_installs.clone();
                let engine_res = if !policy.node_resolution_is_ready()
                    && tokio::runtime::Handle::try_current().is_ok_and(|h| {
                        h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread
                    }) {
                    tokio::task::block_in_place(|| {
                        super::lockfile::filter_dependency_engine_packages_collecting(
                            &mut pkgs,
                            policy.as_ref(),
                            &ambient,
                        )
                    })
                } else {
                    super::lockfile::filter_dependency_engine_packages_collecting(
                        &mut pkgs,
                        policy.as_ref(),
                        &ambient,
                    )
                };
                match engine_res {
                    Ok((_, dep_warnings)) => target_dep_engine_warnings.extend(dep_warnings),
                    Err(_) => return Ok(None),
                }
            }
            // Bail to the full path if any package is non-registry, is an LPM
            // package (needs quality/attribution), or lacks a canonical sha512
            // store integrity.
            if pkgs.iter().any(|p| {
                p.is_lpm
                    || !matches!(p.source_kind(), Ok(lpm_lockfile::Source::Registry { .. }))
                    || p.instance_id.is_none()
                    || !p
                        .integrity
                        .as_deref()
                        .is_some_and(super::linking::names_stored_object)
            }) {
                return Ok(None);
            }
            (pkgs, authoritative)
        };

        let mut unified_optional_peer_ids = HashSet::new();
        if !packages.is_empty()
            && let Some(index) = optional_peer_index.as_deref()
            && lpm_linker::v2::resolve_virtual_store_root(&target.path).1
        {
            let applied = index.apply_to_importer_without_lockfile_snapshot(
                &target.path,
                &mut packages,
                &workspace_member_names,
            );
            unified_optional_peer_ids = applied.injected_provider_ids;
        }

        for pkg_row in &packages {
            if let Some(sri) = pkg_row.integrity.as_deref() {
                union_sris.insert(sri.to_string());
            }
        }

        let dep_engine_warnings = if target_dep_engine_warnings.is_empty() {
            Vec::new()
        } else {
            setup
                .dependency_engine_policy
                .format_collected_dependency_warnings(&target_dep_engine_warnings)
        };

        prepared_targets.push(PreparedConsolidatedTarget {
            index,
            name: target.name.clone(),
            importer: target.importer.clone(),
            path: target.path.clone(),
            kind: target.kind,
            package_name: pkg.name.clone(),
            no_dependencies,
            override_set,
            packages,
            unified_optional_peer_ids,
            workspace_member_deps: ws_ctx.workspace_member_deps,
            own_workspace_peers: ws_ctx.own_workspace_peers,
            authoritative_peer_context,
            dep_engine_warnings,
        });
    }

    // Hold the shared store lock across union validation, union virtual-store
    // materialization, and per-target wiring.
    let store_lock_path = lpm_root.store_lock();
    let workspace_for_run = Arc::clone(workspace);
    let freshness_for_run = Arc::clone(workspace_freshness_cache);
    let mat_coord = Arc::clone(materialization_coordinator);
    let lock_coord = Arc::clone(workspace_lockfile_coordinator);
    let state_coord = Arc::clone(workspace_project_state_coordinator);
    let options_for_run = Arc::clone(options);

    lpm_common::with_shared_lock_async_readonly_fallback(store_lock_path, async move {
        let sri_refs: Vec<&str> = union_sris.iter().map(String::as_str).collect();
        let validation = mat_coord
            .validate_objects(&sri_refs, Arc::clone(&setup.store_v2))
            .await?;

        // Every unique object across the workspace must be a warm scriptless
        // cache hit; otherwise bail before any disk mutation so the normal
        // scheduler fetches missing tarballs or handles lifecycle scripts
        // (blocked-script notices, build-state approvals, auto-build, etc.).
        for sri in &union_sris {
            let Some(reusable) = validation.reusable(sri) else {
                return Ok(None);
            };
            if !reusable.no_lifecycle_scripts {
                return Ok(None);
            }
        }
        for prepared in &prepared_targets {
            for pkg in &prepared.packages {
                let is_local = matches!(
                    pkg.source_kind(),
                    Ok(lpm_lockfile::Source::Directory { .. })
                        | Ok(lpm_lockfile::Source::Link { .. })
                );
                if is_local {
                    continue;
                }
                let Some(sri) = pkg.integrity.as_deref() else {
                    return Ok(None);
                };
                let Some(reusable) = validation.reusable(sri) else {
                    return Ok(None);
                };
                if !reusable.matches_requested_identity(&pkg.name, &pkg.version) {
                    return Ok(None);
                }
            }
        }

        // Step 2: enter rollback transactions for every selected target and
        // build all LinkPlanV2s + deduplicated union GraphKey worklist.
        if !options_for_run.json_output {
            setup
                .dependency_engine_policy
                .emit_root_warnings_once(&setup.root_engine_warnings);
        }
        for prepared in &prepared_targets {
            state_coord
                .enter_target(prepared.index, &prepared.path)
                .map_err(|error| {
                    LpmError::Io(std::io::Error::other(format!(
                        "failed to begin workspace project-state transaction for {}: {error}",
                        prepared.path.display()
                    )))
                })?;
        }

        let target_platform = lpm_common::platform::TargetPlatform::effective();
        let mut planned_targets = Vec::with_capacity(prepared_targets.len());
        let mut union_work_items: Vec<workspace_materialization::UnionWarmLinkWorkItem> =
            Vec::new();
        let mut seen_union_keys: HashSet<(PathBuf, Arc<lpm_store::v2::GraphKey>)> = HashSet::new();

        for prepared in prepared_targets {
            let source_index = Arc::new(source_dependency_index(&prepared.packages));
            let original_link_target_len = prepared
                .packages
                .len()
                .saturating_sub(prepared.unified_optional_peer_ids.len());
            let mut link_targets: Vec<Arc<LinkTarget>> = prepared
                .packages
                .iter()
                .map(|p| -> Result<Arc<LinkTarget>, LpmError> {
                    Ok(Arc::new(LinkTarget {
                        name: p.name.clone(),
                        version: p.version.clone(),
                        store_path: PathBuf::new(),
                        dependencies: link_dependencies_for_package(p, &source_index)?,
                        aliases: p.aliases.clone(),
                        is_direct: p.is_direct,
                        root_link_names: p.root_link_names.clone(),
                        wrapper_id: p.wrapper_id_for_source(),
                        materialization: lpm_linker::Materialization::CasBacked,
                        peers: p.peers.clone(),
                        patch_fingerprint: None,
                    }))
                })
                .collect::<Result<_, _>>()?;
            super::linking::apply_pnpm_public_hoist_patterns_to_link_targets(
                &workspace_for_run.root,
                &mut link_targets[..original_link_target_len],
                prepared.package_name.as_deref(),
            );
            let mut v2_targets =
                super::linking::build_v2_targets(&prepared.path, &prepared.packages, &link_targets)?;
            for v2t in &mut v2_targets {
                if let Some(reusable) = validation.reusable(&v2t.source_sri) {
                    v2t.verified_object_integrity = Some(reusable.object_integrity.clone());
                    v2t.warm_object_hints = Some(lpm_linker::v2::WarmObjectHints {
                        readonly_files: reusable.readonly_files,
                        clean_package_root: reusable.clean_package_root,
                        no_optional_peers: reusable.no_optional_peers,
                        no_lifecycle_scripts: reusable.no_lifecycle_scripts,
                        source_dir: Some(reusable.path.clone()),
                        published_record_identity: reusable.published_record_identity,
                        expected_file_count: reusable.expected_file_count,
                        expected_total_bytes: reusable.expected_total_bytes,
                    });
                }
            }
            let unpacked_by_instance: HashMap<lpm_common::PackageInstanceId, u64> = prepared
                .packages
                .iter()
                .filter_map(|p| {
                    Some((
                        p.instance_id?,
                        p.unpacked_size.map_or(0, std::num::NonZeroU64::get),
                    ))
                })
                .collect();

            let plan_dir = prepared.path.clone();
            let store_v2_for_plan = Arc::clone(&setup.store_v2);
            let mat_coord_for_plan = Arc::clone(&mat_coord);
            let linker_mode = setup.linker_mode;
            let virtual_store_mode = setup.virtual_store_mode;
            let package_import_method = setup.package_import_method;
            let strict_hoist = setup.strict_hoist;
            let authoritative_peer_context = prepared.authoritative_peer_context;
            let workspace_fallback_root = crate::linker_config::workspace_global_fallback_root(
                &plan_dir,
                linker_mode,
                virtual_store_mode,
                strict_hoist,
            );
            let plan = lpm_common::platform::with_sync_target_platform(target_platform, || {
                let mut base_plan = if authoritative_peer_context {
                    lpm_linker::v2::link_v2_prepare_with_authoritative_peer_context_and_compatibility_bin_names_and_graph_key_cache(
                        &plan_dir,
                        v2_targets,
                        &store_v2_for_plan,
                        linker_mode,
                        &[],
                        mat_coord_for_plan.graph_key_cache(),
                    )?
                } else {
                    lpm_linker::v2::link_v2_prepare_with_compatibility_bin_names_and_graph_key_cache(
                        &plan_dir,
                        v2_targets,
                        &store_v2_for_plan,
                        linker_mode,
                        &[],
                        mat_coord_for_plan.graph_key_cache(),
                    )?
                };
                if virtual_store_mode == lpm_linker::VirtualStoreMode::Global {
                    crate::prune_registration::register_before_linking(&plan_dir)?;
                    base_plan = base_plan
                        .with_virtual_store_mode(virtual_store_mode, &store_v2_for_plan)
                        .with_workspace_fallback(workspace_fallback_root);
                }
                let trust_local_store = crate::linker_config::should_trust_existing_local_store(
                    &plan_dir,
                    &base_plan.virtual_store_root,
                    base_plan.is_shared_workspace_store,
                );
                let (single_flight_shared, shared_created_fresh, shared_store_index) =
                    if base_plan.is_shared_workspace_store {
                        (
                            true,
                            mat_coord_for_plan.is_shared_virtual_store_created_fresh(
                                &base_plan.virtual_store_root,
                            ),
                            Some(
                                mat_coord_for_plan
                                    .shared_store_index_for(&base_plan.virtual_store_root),
                            ),
                        )
                    } else {
                        (false, false, None)
                    };
                let mut configured = base_plan
                    .with_package_import_method(package_import_method)
                    .with_strict_hoist(strict_hoist)
                    .with_trust_existing_local_store(trust_local_store)
                    .with_deferred_store_pruning(true)
                    .with_defer_script_detach(true)
                    .with_defer_hidden_fallback(mat_coord_for_plan.allow_defer_hidden_fallback())
                    .with_shared_store_direct_stage(single_flight_shared, shared_created_fresh);
                if let Some(shared_index) = shared_store_index {
                    configured = configured.with_shared_store_index(shared_index);
                }
                Ok::<_, LpmError>(Arc::new(configured))
            })?;

            let mut target_keys = Vec::with_capacity(plan.augmented_targets.len());
            for v2t in &plan.augmented_targets {
                let graph_key = plan.graph_key_for(v2t)?;
                let union_key = (plan.virtual_store_root.clone(), Arc::clone(&graph_key));
                if seen_union_keys.insert(union_key) {
                    union_work_items.push(workspace_materialization::UnionWarmLinkWorkItem {
                        unpacked_size: unpacked_by_instance
                            .get(&v2t.instance_id)
                            .copied()
                            .unwrap_or(0),
                        plan: Arc::clone(&plan),
                        target: Arc::clone(v2t),
                        graph_key: Arc::clone(&graph_key),
                    });
                }
                target_keys.push((v2t.instance_id, plan.virtual_store_root.clone(), graph_key));
            }
            planned_targets.push(PlannedConsolidatedTarget {
                prepared,
                plan,
                target_keys,
                precomputed_install_hash: None,
            });
        }

        // When consolidated replay covers every workspace target, precompute
        // per-target install hashes now and drop the parsed `existing` lockfile
        // before `link_await` to release its heap footprint during linking.
        if deferred_indices.is_empty() {
            let ws_has_member_node_engines = workspace_for_run
                .members
                .iter()
                .any(|member| member.package.engines.contains_key("node"));
            let platform = lpm_store::v2::PlatformTuple::current();
            let mut all_precomputed = true;
            for planned in &mut planned_targets {
                let importer_arc = Arc::<str>::from(planned.prepared.importer.as_str());
                let path_for_hash = planned.prepared.path.clone();
                let root_provider_fp = root_provider_fingerprint.clone();
                let precomputed = crate::workspace_discovery_cache::scope(
                    Arc::clone(&workspace_for_run),
                    root_provider_fp,
                    Arc::clone(&freshness_for_run),
                    workspace_lockfile::scope(Arc::clone(&lock_coord), importer_arc, async {
                        let projection =
                            workspace_lockfile::active_workspace_projection_for_hash()?;
                        let base_engine_key =
                            setup.dependency_engine_policy.freshness_key_from_flags(
                                projection.version_ok,
                                projection.version_ok
                                    && (projection.has_dep_node_engines
                                        || ws_has_member_node_engines),
                            );
                        let node_runtime_fingerprint = match base_engine_key.as_str() {
                            "none" | "legacy" | "0:disabled" => None,
                            _ => setup
                                .dependency_engine_policy
                                .resolved_node_runtime_fingerprint()
                                .map(str::to_owned),
                        };
                        let dependency_engine_key =
                            super::state::fold_member_runtime_abi_into_engine_key(
                                &path_for_hash,
                                base_engine_key,
                            );
                        let pkg = crate::install_state::read_text_regular_file_capped_with_stamp(
                            &path_for_hash.join("package.json"),
                            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
                        )
                        .map(|(pkg, _)| pkg)
                        .unwrap_or_default();
                        let file_link_input =
                            crate::install_state::collect_installed_file_link_manifest_input(
                                &path_for_hash,
                                &pkg,
                                lpm_store::StoreVersion::from_env(),
                                crate::install_state::LockRootPeerHint::Known(
                                    projection.uses_root_peer_providers,
                                ),
                            );
                        let mut stream_err = false;
                        let hash =
                            crate::install_state::compute_install_hash_v10_streamed_with_manifests(
                                &pkg,
                                |hasher| {
                                    if (projection.stream_projection)(hasher).is_err() {
                                        stream_err = true;
                                    }
                                },
                                |hasher| file_link_input.feed_to_hasher(hasher),
                                setup.linker_mode,
                                setup.object_integrity_policy,
                                &platform,
                                crate::install_state::InstallHashContext {
                                    dependency_engine_key: &dependency_engine_key,
                                    security_analysis_policy: setup.security_analysis_policy,
                                },
                            );
                        if stream_err {
                            return None;
                        }
                        Some(PrecomputedConsolidatedInstallHash {
                            hash,
                            dependency_engine_key,
                            node_runtime_fingerprint,
                            lockfile_path: projection.path,
                            libc_answers_key: existing_libc_answers_key.clone(),
                        })
                    }),
                )
                .await;
                if precomputed.is_some() {
                    planned.precomputed_install_hash = precomputed;
                } else {
                    all_precomputed = false;
                }
            }
            let capture_lockfile = options_for_run.dedupe_options.as_ref().is_some_and(|opts| {
                opts.output_mode == InstallOutputMode::CaptureOnly
                    || opts.captured_lockfile.is_some()
            });
            if all_precomputed && lock_coord.drop_existing_for_warm_replay(capture_lockfile) {
                workspace_resolution::trim_allocator_now();
            }
        }

        // Single union virtual-store materialization pass over deduplicated GraphKeys.
        let union_materialized = Arc::new(
            mat_coord
                .materialize_union_warm_links(union_work_items, Arc::clone(&setup.store_v2))
                .await?,
        );

        // Step 3: per-target wiring bounded by workspace concurrency,
        // preserving exact write order:
        // ownership manifest -> `.lpm/install-hash`
        // (workspace-sync-noop.json is written once after all targets complete).
        // Each freshly populated union GraphKey is attributed to the first
        // target that references it so top-level `linked` matches the
        // deduplicated per-target count.
        let mut first_union_key_owner: HashMap<(PathBuf, Arc<lpm_store::v2::GraphKey>), usize> =
            HashMap::with_capacity(union_materialized.len());
        for planned in &planned_targets {
            for (_, vstore_root, graph_key) in &planned.target_keys {
                first_union_key_owner
                    .entry((vstore_root.clone(), Arc::clone(graph_key)))
                    .or_insert(planned.prepared.index);
            }
        }
        let first_union_key_owner = Arc::new(first_union_key_owner);

        let finalize_sem = mat_coord.link_finalize_semaphore();
        let trust_snapshot_scope = crate::trust_snapshot::capture_spawned_scope();
        let strict_hoist_scope = crate::linker_config::current_strict_hoist_override();
        let virtual_store_scope = crate::linker_config::current_virtual_store_override();
        let linker_override_scope = options_for_run
            .linker_override
            .or_else(crate::linker_config::current_linker_override);
        let recorded_install_options = super::replay::ReplayedInstallOptions {
            no_engine_strict: options_for_run.no_engine_strict,
            strict_peer_dependencies: options_for_run.strict_peer_dependencies_override,
            script_policy: options_for_run.script_policy_override,
            no_sandbox: options_for_run.no_sandbox,
            strict_sandbox: options_for_run.strict_sandbox,
        };
        let target_count = planned_targets.len();
        let wire_concurrency = concurrency.max(1);
        let mut pending_targets = planned_targets.into_iter();
        let mut wire_tasks: tokio::task::JoinSet<
            Result<(usize, usize, WorkspaceInstallOutcome), LpmError>,
        > = tokio::task::JoinSet::new();
        let mut outcomes: Vec<Option<(usize, WorkspaceInstallOutcome)>> =
            (0..target_count).map(|_| None).collect();
        let mut first_error: Option<LpmError> = None;

        let spawn_wire = |wire_tasks: &mut tokio::task::JoinSet<
            Result<(usize, usize, WorkspaceInstallOutcome), LpmError>,
        >,
                          slot: usize,
                          planned: PlannedConsolidatedTarget| {
            let setup = Arc::clone(&setup);
            let union_materialized = Arc::clone(&union_materialized);
            let first_union_key_owner = Arc::clone(&first_union_key_owner);
            let finalize_sem = Arc::clone(&finalize_sem);
            let lock_coord = Arc::clone(&lock_coord);
            let workspace_for_target = Arc::clone(&workspace_for_run);
            let freshness_for_target = Arc::clone(&freshness_for_run);
            let root_provider_fp = root_provider_fingerprint.clone();
            let trust_scope = trust_snapshot_scope.clone();
            let options_for_target = Arc::clone(&options_for_run);
            let recorded_options = recorded_install_options.clone();
            wire_tasks.spawn(lpm_common::platform::scope_target_platform(
                target_platform,
                crate::linker_config::scope_linker_override(
                    linker_override_scope,
                    crate::linker_config::scope_strict_hoist_override(
                        strict_hoist_scope,
                        crate::linker_config::scope_virtual_store_override(virtual_store_scope, super::replay::with_install_options(recorded_options, async move {
                            let target_started = Instant::now();
                            let PreparedConsolidatedTarget {
                                index,
                                name,
                                importer,
                                path,
                                kind,
                                package_name,
                                no_dependencies,
                                override_set,
                                packages,
                                unified_optional_peer_ids,
                                workspace_member_deps,
                                own_workspace_peers,
                                dep_engine_warnings,
                                ..
                            } = planned.prepared;
                            let plan = planned.plan;
                            let target_keys = planned.target_keys;
                            let precomputed_install_hash = planned.precomputed_install_hash;

                            let _permit = finalize_sem.acquire_owned().await.map_err(|_| {
                                LpmError::Internal("workspace finalize semaphore closed".into())
                            })?;

                            let path_for_wire = path.clone();
                            let package_name_for_wire = package_name.clone();
                            let setup_for_wire = Arc::clone(&setup);
                            let ws_for_wire = Arc::clone(&workspace_for_target);
                            let freshness_for_wire = Arc::clone(&freshness_for_target);
                            let json_output = options_for_target.json_output;
                            let emit_timing = crate::json_contract::install_timing_requested(
                                options_for_target.timing,
                            );
                            let packages_count = packages.len();

                            let (
                                finalize_result,
                                linked_count,
                                skipped_count,
                                blocked_capture,
                            ) = tokio::task::spawn_blocking(move || {
                                lpm_common::platform::with_sync_target_platform(
                                    target_platform,
                                    || {
                                        let mut target_materialized =
                                            Vec::with_capacity(target_keys.len());
                                        let mut linked_count = 0usize;
                                        let mut skipped_count = 0usize;
                                        for (instance_id, vstore_root, graph_key) in &target_keys {
                                            let key =
                                                (vstore_root.clone(), Arc::clone(graph_key));
                                            let entry = union_materialized
                                                .get(&key)
                                                .ok_or_else(|| {
                                                    LpmError::Internal(format!(
                                                        "missing union materialized entry for {}",
                                                        graph_key.dir_name()
                                                    ))
                                                })?;
                                            let mut mat = entry.materialized.clone();
                                            mat.instance_id = Some(*instance_id);
                                            let owns_fresh = entry.freshly_populated
                                                && first_union_key_owner.get(&key) == Some(&index);
                                            if owns_fresh {
                                                linked_count += 1;
                                            } else {
                                                skipped_count += 1;
                                            }
                                            target_materialized.push(mat);
                                        }

                                        // 1. Write relative root symlinks, `.bin` shims, and `.manifest.json`.
                                        let finalize_result =
                                            lpm_linker::v2::link_v2_finalize_with_flush(
                                                &path_for_wire,
                                                &plan,
                                                setup_for_wire.store_v2.as_ref(),
                                                package_name_for_wire.as_deref(),
                                                false,
                                            )?;
                                        if !unified_optional_peer_ids.is_empty() {
                                            target_materialized.retain(|mat| {
                                                mat.instance_id.is_none_or(|id| {
                                                    !unified_optional_peer_ids.contains(&id)
                                                })
                                            });
                                        }

                                        // 2. Link workspace member dependencies & member bin shims.
                                        let ws_links = link_workspace_members(
                                            &path_for_wire,
                                            &workspace_member_deps,
                                            &own_workspace_peers,
                                        )?;
                                        ws_links.report(
                                            package_name_for_wire.as_deref(),
                                            &path_for_wire,
                                            json_output,
                                        );

                                        // 2b. Persist or clear `.lpm/overrides-state.json`.
                                        let prior_overrides =
                                            crate::overrides_state::read_state(&path_for_wire);
                                        if !override_set.is_empty() {
                                            let prior_applied = prior_overrides
                                                .as_ref()
                                                .map(|s| s.applied.clone())
                                                .unwrap_or_default();
                                            let state = crate::overrides_state::OverridesState::capture_preserving_applied(
                                                &override_set,
                                                prior_applied,
                                            );
                                            if let Err(error) = crate::overrides_state::write_state(
                                                &path_for_wire,
                                                &state,
                                            ) {
                                                tracing::warn!(
                                                    "failed to write overrides-state.json: {error}"
                                                );
                                            }
                                        } else if prior_overrides.is_some()
                                            && let Err(error) = crate::overrides_state::delete_state(
                                                &path_for_wire,
                                            )
                                        {
                                            tracing::warn!(
                                                "failed to delete stale overrides-state.json: {error}"
                                            );
                                        }

                                        // 3. Persist per-target build-state.json using verified
                                        //    scriptless store fast path (unsynced atomic write).
                                        let blocked_capture =
                                            crate::workspace_discovery_cache::with_discovery(
                                                Arc::clone(&ws_for_wire),
                                                Arc::clone(&freshness_for_wire),
                                                || {
                                                    if no_dependencies {
                                                        crate::build_state::write_empty_build_state(
                                                            &path_for_wire,
                                                        )?;
                                                        Ok(None)
                                                    } else {
                                                        let capture_packages =
                                                            resolve_blocked_capture_packages(
                                                                &path_for_wire,
                                                                &setup_for_wire.store,
                                                                &packages,
                                                                &target_materialized,
                                                                true,
                                                            )?;
                                                        let policy =
                                                            security_policy_with_workspace_denials(
                                                                &path_for_wire,
                                                            );
                                                        let registry_packages =
                                                            super::lifecycle::registry_packages(
                                                                &packages,
                                                            );
                                                        let capture =
                                                            crate::build_state::capture_blocked_set_after_install_with_options(
                                                                &path_for_wire,
                                                                &capture_packages,
                                                                &policy,
                                                                &crate::build_state::BlockedSetMetadata::default(),
                                                                &crate::capability::CapabilitySet::default(),
                                                                &crate::capability::UserBound::default(),
                                                                crate::build_state::BlockedSetCaptureOptions {
                                                                    advisor_approvals: None,
                                                                    execution_exclusions: None,
                                                                    registry_packages: Some(&registry_packages),
                                                                    scriptless_pkg_dirs: None,
                                                                    scriptless_store: Some(setup_for_wire.store_v2.as_ref()),
                                                                    record_unbuilt_trusted: true,
                                                                },
                                                            )?;
                                                        Ok::<_, LpmError>(Some(capture))
                                                    }
                                                },
                                            )?;

                                        Ok::<_, LpmError>((
                                            finalize_result,
                                            linked_count,
                                            skipped_count,
                                            blocked_capture,
                                        ))
                                    },
                                )
                            })
                            .await
                            .map_err(|error| {
                                LpmError::Internal(format!(
                                    "workspace target wiring panicked: {error}"
                                ))
                            })??;

                            // 4. Stage trust snapshot for every target (unsynced atomic write).
                            crate::trust_snapshot::with_spawned_scope(trust_scope, async {
                                let snap = crate::trust_snapshot::TrustSnapshot::capture_current(
                                    &lpm_workspace::TrustedDependencies::Legacy(Vec::new()),
                                );
                                if let Err(error) =
                                    crate::trust_snapshot::stage_install_snapshot(&path, snap)
                                {
                                    tracing::warn!("failed to write trust-snapshot.json: {error}");
                                }
                            })
                            .await;

                            // 5. Write per-member `.lpm/install-hash` (with `om:`, arch/libc,
                            //    hoist, and `o:` lines from the active task-local scopes).
                            let importer_arc = Arc::<str>::from(importer.as_str());
                            let path_for_hash = path.clone();
                            let setup_for_hash = Arc::clone(&setup);
                            crate::workspace_discovery_cache::scope(
                                Arc::clone(&workspace_for_target),
                                root_provider_fp,
                                Arc::clone(&freshness_for_target),
                                workspace_lockfile::scope(
                                    Arc::clone(&lock_coord),
                                    importer_arc,
                                    async move {
                                        if let Some(precomputed) = precomputed_install_hash {
                                            let platform = lpm_store::v2::PlatformTuple::current();
                                            if let Err(error) = crate::install_state::write_install_hash_with_known_runtime_state_and_mtime_policy(
                                                &path_for_hash,
                                                &precomputed.hash,
                                                setup_for_hash.linker_mode,
                                                setup_for_hash.object_integrity_policy,
                                                &platform,
                                                &precomputed.dependency_engine_key,
                                                crate::install_state::KnownInstallHashRuntimeState {
                                                    lockfile_path: &precomputed.lockfile_path,
                                                    node_runtime_fingerprint: precomputed
                                                        .node_runtime_fingerprint
                                                        .as_deref(),
                                                    security_analysis_policy: setup_for_hash
                                                        .security_analysis_policy,
                                                    sync_noop_proof: None,
                                                    release_age_policy_key: setup_for_hash
                                                        .release_age_policy_key
                                                        .as_deref(),
                                                    security_verification_key: Some(
                                                        setup_for_hash
                                                            .recorded_security_verification_key
                                                            .as_str(),
                                                    ),
                                                    libc_answers_key: precomputed
                                                        .libc_answers_key
                                                        .as_deref(),
                                                },
                                                crate::install_state::InstallHashMtimePolicy::Disable,
                                            ) {
                                                tracing::warn!(
                                                    "failed to write `.lpm/install-hash` after install ({error}) — \
                                                     the next freshness check will fall through to the slow path"
                                                );
                                            }
                                        } else {
                                            super::state::write_post_install_hash_with_proof(
                                                &path_for_hash,
                                                setup_for_hash.linker_mode,
                                                setup_for_hash.object_integrity_policy,
                                                setup_for_hash.security_analysis_policy,
                                                setup_for_hash.dependency_engine_policy.as_ref(),
                                                setup_for_hash.release_age_policy_key.as_deref(),
                                                Some(
                                                    setup_for_hash
                                                        .recorded_security_verification_key
                                                        .as_str(),
                                                ),
                                                None,
                                            );
                                        }
                                        crate::install_state::remove_omit_install_state(
                                            &path_for_hash,
                                        );
                                    },
                                ),
                            )
                            .await;

                            lock_coord.release_projection_content(&importer);

                            if !options_for_target.json_output {
                                for warning in &dep_engine_warnings {
                                    crate::output::warn(warning);
                                }
                            }

                            let duration = duration_ms(target_started.elapsed());
                            let report = options_for_target.json_output.then(|| {
                                let mut json = if no_dependencies {
                                    serde_json::json!({
                                        "schema_version": crate::json_contract::INSTALL_JSON_SCHEMA_VERSION,
                                        "success": true,
                                        "no_dependencies": true,
                                        "duration_ms": duration,
                                        "counts": InstallCountSemantics::default().to_json(),
                                        "security": setup.no_deps_security_json.clone(),
                                        "warnings": [],
                                    })
                                } else {
                                    serde_json::json!({
                                        "schema_version": crate::json_contract::INSTALL_JSON_SCHEMA_VERSION,
                                        "success": true,
                                        "count": packages_count,
                                        "downloaded": 0usize,
                                        "cached": packages_count,
                                        "linked": linked_count,
                                        "symlinked": finalize_result.symlinked,
                                        "counts": InstallCountSemantics {
                                            resolved_package_row_count: packages_count,
                                            authoritative_fetch_candidate_count: 0,
                                            store_reuse_observation_count: packages_count,
                                            linker_entry_created_count: linked_count,
                                            linker_entry_reused_count: skipped_count,
                                            project_root_symlink_created_count: finalize_result.symlinked,
                                            bin_link_created_count: finalize_result.bin_count,
                                        }
                                        .to_json(),
                                        "used_lockfile": true,
                                        "duration_ms": duration,
                                        "blocked_count": blocked_capture
                                            .as_ref()
                                            .map_or(0, |c| c.state.blocked_packages.len()),
                                        "security": setup.target_security_json.clone(),
                                        "warnings": [],
                                    })
                                };
                                if !setup.root_engine_warnings.is_empty()
                                    || !dep_engine_warnings.is_empty()
                                {
                                    let details: Vec<serde_json::Value> = setup
                                        .root_engine_warnings
                                        .iter()
                                        .chain(dep_engine_warnings.iter())
                                        .map(|message| {
                                            serde_json::json!({
                                                "code": "engine_mismatch",
                                                "message": message,
                                            })
                                        })
                                        .collect();
                                    crate::install::report_capture::attach_warning_details(
                                        &mut json,
                                        details,
                                        true,
                                        true,
                                    );
                                }
                                if emit_timing {
                                    json["timing"] = serde_json::json!({
                                        "resolve_ms": 0u64,
                                        "fetch_ms": 0u64,
                                        "link_ms": duration,
                                        "total_ms": duration,
                                    });
                                }
                                crate::security_floor::attach_security_posture(
                                    &mut json,
                                    setup.force_security_floor,
                                );
                                json
                            });

                            Ok::<_, LpmError>((
                                slot,
                                index,
                                WorkspaceInstallOutcome {
                                    name,
                                    importer,
                                    path,
                                    kind,
                                    duration_ms: duration,
                                    report,
                                },
                            ))
                        })),
                    ),
                ),
            ));
        };

        let mut next_slot = 0usize;
        while wire_tasks.len() < wire_concurrency {
            let Some(planned) = pending_targets.next() else {
                break;
            };
            spawn_wire(&mut wire_tasks, next_slot, planned);
            next_slot += 1;
        }

        while let Some(res) = wire_tasks.join_next().await {
            match res {
                Ok(Ok((slot, index, outcome))) => {
                    outcomes[slot] = Some((index, outcome));
                    if first_error.is_none()
                        && let Some(planned) = pending_targets.next()
                    {
                        spawn_wire(&mut wire_tasks, next_slot, planned);
                        next_slot += 1;
                    }
                }
                Ok(Err(error)) => {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
                Err(error) => {
                    if first_error.is_none() {
                        first_error = Some(LpmError::Internal(format!(
                            "workspace target wiring task panicked: {error}"
                        )));
                    }
                }
            }
        }

        if let Some(error) = first_error {
            return Err(error);
        }
        tracing::debug!(
            target: "lpm_workspace_replay",
            targets = target_count,
            deferred = deferred_indices.len(),
            "consolidated_workspace_warm_replay_used"
        );
        Ok(Some(ConsolidatedWarmReplayResult {
            outcomes: outcomes.into_iter().flatten().collect(),
            deferred_indices,
        }))
    })
    .await
}

#[allow(clippy::too_many_arguments)]
fn maybe_spawn_workspace_replay_prefetch(
    lockfile_replay_ready: bool,
    is_focused: bool,
    targets: &[WorkspaceInstallTarget],
    workspace: &Arc<lpm_workspace::Workspace>,
    workspace_freshness_cache: &Arc<crate::workspace_discovery_cache::WorkspaceFreshnessCache>,
    workspace_root: &Path,
    lpm_root: &lpm_common::LpmRoot,
    client: &RegistryClient,
    options: &RecursiveInstallOptions,
    locked_integrities: Option<&super::LockedIntegrities>,
    workspace_lockfile_coordinator: &Arc<workspace_lockfile::WorkspaceLockfileCoordinator>,
    materialization_coordinator: &Arc<
        workspace_materialization::WorkspaceMaterializationCoordinator,
    >,
) -> Option<super::fetch_overlap::FetchOverlapJoin> {
    if !lockfile_replay_ready
        || targets.len() <= 1
        || options.offline
        || !options.omit_policy.is_default()
        || !super::fetch_overlap::lockfile_fetch_overlap_enabled(options.force)
        || locked_integrities.is_some_and(super::LockedIntegrities::is_migrated)
        || targets
            .iter()
            .any(|target| target.path != workspace_root && target.path.join(".npmrc").exists())
    {
        return None;
    }

    let store_version = lpm_store::StoreVersion::from_env();
    if !store_version.uses_virtual_store() {
        return None;
    }
    let store_paths = if matches!(store_version, lpm_store::StoreVersion::V3) {
        lpm_store::v2::StoreV2Paths::from_lpm_root_v3(lpm_root)
    } else {
        lpm_store::v2::StoreV2Paths::from_lpm_root(lpm_root)
    };
    if workspace_lockfile_coordinator.probe_top_replay_candidates_present_in_store_v2(&store_paths)
    {
        return None;
    }

    let setup = super::setup::prepare_install_setup_context(super::setup::InstallSetupInput {
        project_dir: workspace_root,
        policy_project_dir: workspace_root,
        firewall_bypass_root: Some(workspace_root),
        json_output: options.json_output,
        frozen_lockfile: options.frozen_lockfile,
        allow_new: options.allow_new,
        strict_peer_dependencies_override: options.strict_peer_dependencies_override,
        linker_override: options.linker_override,
        min_release_age_override: options.min_release_age_override,
        min_release_age_exclude: &options.min_release_age_exclude,
        resolution_mode_override: options.resolution_mode_override,
        timing: options.timing,
        extra_declared_deps: &[],
        emit_notices: false,
        trusted_dependencies_override: None,
    })
    .ok()?;
    if !setup.store_version.uses_virtual_store()
        || setup.npm_firewall_mode.disables_tarball_prefetch()
        || super::policy_extensions::policy_extensions_disable_tarball_prefetch(
            &setup.policy_extension_configs,
        )
        || setup.socket_firewall.is_on()
    {
        return None;
    }
    super::workspace::distrust_clone_guards_if_links_may_be_edited(
        [workspace_root, workspace_root],
        Some(workspace.as_ref()),
        options.no_sandbox,
        &setup.global_config,
    );
    let security_analysis_policy =
        if crate::source_analysis_config::resolve_install_time_source_analysis(
            &setup.global_config,
            workspace_root,
            options.json_output,
        )
        .ok()?
        {
            lpm_store::SecurityAnalysisPolicy::Enabled
        } else {
            lpm_store::SecurityAnalysisPolicy::Disabled
        };
    let dependency_engine_policy = crate::engine_check::prepare_dependency_policy_in_context(
        workspace_root,
        workspace_root,
        options.no_engine_strict,
        options.json_output,
        crate::engine_check::NodeVersionReuse::recorded(
            super::state::observed_node_from_install_state(workspace_root),
        ),
    )
    .ok()?;
    let route_table = super::load_install_route_table(workspace_root, client).ok()?;
    let store = lpm_store::PackageStore::from_root_with_security_analysis_policy(
        lpm_root,
        security_analysis_policy,
    );
    let store_v2 = materialization_coordinator.shared_v2_store_with_import_method(
        lpm_root,
        setup.store_version,
        setup.object_integrity_policy,
        security_analysis_policy,
        setup.package_import_method,
    );
    let gate_stats = Arc::new(super::GateStats::default());
    let Ok(effective_before) =
        crate::before_config::resolve_effective_before_cutoff_nanos(options.before_cutoff_nanos)
    else {
        return None;
    };
    let scoped_importer_names: Vec<&str> = targets
        .iter()
        .map(|target| target.importer.as_str())
        .collect();
    let prefetch_packages = workspace_lockfile_coordinator.unique_replay_packages_for_prefetch(
        client,
        &route_table,
        &gate_stats,
        &dependency_engine_policy,
        is_focused.then_some(scoped_importer_names.as_slice()),
    );
    let has_unhydrated_registry_integrity = prefetch_packages.iter().any(|package| {
        package.integrity.is_none() && super::manifest::install_package_is_registry_source(package)
    });
    if prefetch_packages.is_empty()
        || has_unhydrated_registry_integrity
        || super::lockfile::locked_packages_violate_before_cutoff(
            &prefetch_packages,
            effective_before,
        )
    {
        return None;
    }
    // Probe the top largest packages before spawning: if they already exist in
    // the virtual store, this is a warm replay and prefetch would only add stat work.
    let probe_count = prefetch_packages.len().min(3);
    let all_probed_present = prefetch_packages[..probe_count].iter().all(|package| {
        package.integrity.as_deref().is_some_and(|integrity| {
            let checked = store_v2.checked_pin(&package.name, &package.version, integrity);
            store_v2.has_object_or_adopted_for_package(
                checked.as_deref().unwrap_or(integrity),
                &package.name,
                &package.version,
            )
        })
    });
    if all_probed_present {
        return None;
    }
    let streaming_fetch = std::env::var("LPM_STREAM_FETCH").map_or(true, |v| v != "0");
    let fused_specs = if !options.force
        && std::env::var("LPM_SERIAL_LINK").as_deref() != Ok("1")
        && lpm_linker::v2::LinkPlanV2::supports_fused_cold_extract()
        && store_v2.fused_cold_extract_supported()
    {
        // Order importers heaviest-first so large members' primary GraphKeys
        // win first-adoption and pre-warm `graph_key_cache`, and compute the
        // specs on a blocking worker so prefetch spawns without stalling
        // workspace discovery.
        let mut importer_targets: Vec<(String, PathBuf, usize)> = targets
            .iter()
            .map(|target| {
                let weight = workspace_lockfile_coordinator
                    .importer_replay_weight(&target.importer)
                    .unwrap_or(target.dependency_count);
                (target.importer.clone(), target.path.clone(), weight)
            })
            .collect();
        importer_targets.sort_unstable_by_key(|a| std::cmp::Reverse(a.2));
        let ordered_importers: Vec<(String, PathBuf)> = importer_targets
            .into_iter()
            .map(|(imp, path, _)| (imp, path))
            .collect();
        let coord = Arc::clone(workspace_lockfile_coordinator);
        let client_for_specs = client.clone_with_config();
        let route_table_for_specs = route_table.clone();
        let store_for_specs = store.clone();
        let gate_stats_for_specs = Arc::clone(&gate_stats);
        let engine_policy_for_specs = dependency_engine_policy;
        let store_v2_for_specs = Arc::clone(&store_v2);
        let linker_mode = setup.linker_mode;
        let materialization_for_specs = Arc::clone(materialization_coordinator);
        let workspace_for_specs = Arc::clone(workspace);
        let freshness_for_specs = Arc::clone(workspace_freshness_cache);
        let target_platform_for_specs = lpm_common::platform::TargetPlatform::effective();
        Some(tokio::task::spawn_blocking(move || {
            lpm_common::platform::with_sync_target_platform(target_platform_for_specs, || {
                crate::workspace_discovery_cache::with_discovery(
                    workspace_for_specs,
                    freshness_for_specs,
                    || {
                        coord.fused_link_specs_for_prefetch(
                            &client_for_specs,
                            &route_table_for_specs,
                            &store_for_specs,
                            &gate_stats_for_specs,
                            &engine_policy_for_specs,
                            &store_v2_for_specs,
                            linker_mode,
                            materialization_for_specs.graph_key_cache(),
                            &ordered_importers,
                        )
                    },
                )
            })
        }))
    } else {
        None
    };
    Some(
        super::fetch_overlap::spawn_fetch_overlap_for_packages_with_fused_specs(
            prefetch_packages,
            Arc::new(client.clone_with_config()),
            route_table,
            store,
            Some(store_v2),
            materialization_coordinator.fetch_semaphore(),
            materialization_coordinator.fetch_coordinator(),
            workspace_root.to_path_buf(),
            gate_stats,
            materialization_coordinator.fetch_extract_limiter(true),
            lpm_registry::ManagedInstallAccounting,
            streaming_fetch,
            super::ArtifactSelection::LockfileReplay,
            Some(materialization_coordinator.v2_streaming_lane()),
            None,
            fused_specs,
        ),
    )
}

fn resolve_workspace_install_concurrency(
    cli_override: Option<NonZeroUsize>,
    target_count: usize,
    automatic_parallel: bool,
    automatic_max_concurrency: usize,
) -> usize {
    let configured = explicit_workspace_install_concurrency(cli_override);
    let limit = configured.unwrap_or_else(|| {
        let available_parallelism = std::thread::available_parallelism()
            .map_or(WORKSPACE_INSTALL_DEFAULT_CONCURRENCY, NonZeroUsize::get);
        automatic_workspace_install_concurrency(
            target_count,
            automatic_parallel,
            available_parallelism,
            automatic_max_concurrency,
        )
    });
    limit.min(target_count.max(1))
}

pub fn explicit_workspace_install_concurrency(cli_override: Option<NonZeroUsize>) -> Option<usize> {
    cli_override.map(NonZeroUsize::get).or_else(|| {
        std::env::var(ENV_WORKSPACE_CONCURRENCY)
            .ok()
            .and_then(|value| value.trim().parse::<usize>().ok())
            .filter(|value| *value > 0)
    })
}

/// Automatic lockfile-replay lane count, bounded by host CPU and memory.
///
/// Targets are already scheduled in LPT order (`importer_replay_weight`
/// descending). Scaling by host CPUs and memory tier (`< 1 GiB` => `2..=4`,
/// `< 4 GiB` => `2..=8`, `>= 4 GiB` => `(cpus * 4).clamp(4, 16)`, unknown
/// memory => `cpus.clamp(2, 6)`) lets Wave 2 members dispatch their link jobs
/// immediately instead of stalling behind Wave 1's largest packages while
/// keeping memory pressure bounded on small containers.
fn automatic_workspace_replay_concurrency(target_count: usize) -> usize {
    const ONE_GIB: u64 = 1024 * 1024 * 1024;
    const FOUR_GIB: u64 = 4 * ONE_GIB;
    let cpus = std::thread::available_parallelism().map_or(4, usize::from);
    // On macOS, APFS metadata locks and the >=128 KiB mmap allocator regress
    // when 12+ workspace members run concurrently on 3-4 CPUs; bound macOS
    // replay lanes to `cpus.clamp(2, 4)` while keeping Linux/Windows 4x scaling.
    #[cfg(target_os = "macos")]
    let max_lanes = {
        let _ = (ONE_GIB, FOUR_GIB);
        cpus.clamp(2, 4)
    };
    #[cfg(not(target_os = "macos"))]
    let max_lanes = match lpm_common::resources::effective_memory_limit_bytes() {
        Some(bytes) if bytes < ONE_GIB => cpus.clamp(2, 4),
        Some(bytes) if bytes < FOUR_GIB => cpus.clamp(2, 8),
        Some(_) => (cpus.saturating_mul(4)).clamp(4, 16),
        None => cpus.clamp(2, 6),
    };
    max_lanes.min(target_count.max(1))
}

fn automatic_workspace_install_concurrency(
    target_count: usize,
    automatic_parallel: bool,
    available_parallelism: usize,
    automatic_max_concurrency: usize,
) -> usize {
    if !automatic_parallel {
        return WORKSPACE_INSTALL_DEFAULT_CONCURRENCY;
    }
    available_parallelism
        .clamp(1, automatic_max_concurrency.max(1))
        .min(target_count.max(1))
}

fn automatic_workspace_resolution_concurrency(
    target_count: usize,
    available_parallelism: usize,
) -> usize {
    available_parallelism
        .clamp(1, WORKSPACE_INSTALL_AUTOMATIC_MAX_CONCURRENCY)
        .min(target_count.max(1))
}

fn workspace_target_scheduling_order(
    targets: &[WorkspaceInstallTarget],
    waits_for_scripts: &[bool],
    resolve_ahead: bool,
    replay_package_counts: Option<&[usize]>,
) -> Vec<usize> {
    let mut order: Vec<usize> = (0..targets.len()).collect();
    if let Some(counts) = replay_package_counts {
        // Under lockfile replay, launch the scripted targets others wait for
        // first, then the largest graphs (LPT), so heavy downloads and link
        // materializations start at t=0 rather than tailing leaf libs.
        let mut cover = vec![0isize; targets.len() + 1];
        for (index, target) in targets.iter().enumerate() {
            if waits_for_scripts[index] {
                for &(start, end) in &target.links {
                    cover[start] += 1;
                    cover[end + 1] -= 1;
                }
            }
        }
        let mut awaited = vec![false; targets.len()];
        let mut covering = 0isize;
        for (index, target) in targets.iter().enumerate() {
            covering += cover[index];
            awaited[index] = covering > 0 && target.lifecycle.has_scripts();
        }
        // The scripted targets an awaited one waits for start first too.
        for index in (0..targets.len()).rev() {
            if awaited[index] {
                for &earlier in &targets[index].schedule_after {
                    awaited[earlier] |= targets[earlier].lifecycle.has_scripts();
                }
            }
        }
        order.sort_by_key(|&index| {
            let has_scripts = targets[index].lifecycle.has_scripts();
            let weight = counts.get(index).copied().unwrap_or(0);
            (
                !awaited[index],
                has_scripts,
                std::cmp::Reverse(weight),
                index,
            )
        });
        return order;
    }
    if resolve_ahead
        && let Some(root_position) = targets.iter().position(|target| target.kind == "root")
    {
        let root_index = order.remove(root_position);
        order.insert(0, root_index);
    }
    order
}

fn dependency_specifier_allows_resolution_ahead(raw: &str) -> bool {
    matches!(
        lpm_resolver::Specifier::parse(raw),
        Ok(lpm_resolver::Specifier::SemverRange(_)
            | lpm_resolver::Specifier::NpmAlias { .. }
            | lpm_resolver::Specifier::Workspace(_))
    )
}

fn package_allows_resolution_ahead(
    package: &lpm_workspace::PackageJson,
    catalogs: &HashMap<String, HashMap<String, String>>,
) -> bool {
    [
        &package.dependencies,
        &package.dev_dependencies,
        &package.optional_dependencies,
        &package.peer_dependencies,
    ]
    .into_iter()
    .all(|dependencies| {
        let mut resolved = dependencies.clone();
        lpm_workspace::resolve_catalog_protocol(&mut resolved, catalogs).is_ok()
            && resolved
                .values()
                .all(|specifier| dependency_specifier_allows_resolution_ahead(specifier))
    })
}

fn capture_pre_install_workspace_root_strict_hoist(workspace_root: &Path) -> bool {
    if let Some(manifest) = lpm_linker::v2::ProjectOwnershipManifest::read_from(workspace_root) {
        return manifest.strict_hoist;
    }
    lpm_linker::v2::project_hidden_node_modules_dir(workspace_root)
        .symlink_metadata()
        .is_err()
}

/// Keep `lpm cache prune` out while an install of a workspace that links into
/// the global store may still be undone. `None` when there is nothing there to
/// go back to.
async fn hold_off_cache_prune(
    workspace_root: &Path,
    lpm_root: &lpm_common::LpmRoot,
) -> Result<Option<lpm_common::SingleFileSharedLockHandle>, LpmError> {
    if lpm_common::modules_yaml::read_lpm_modules_yaml(&workspace_root.join("node_modules"))
        .is_none()
    {
        return Ok(None);
    }
    let lock = lpm_root.undoable_installs_lock();
    let held = tokio::task::spawn_blocking(move || {
        if let Some(parent) = lock.parent() {
            std::fs::create_dir_all(parent)?;
        }
        lpm_common::acquire_single_file_shared_lock(lock)
    })
    .await
    .map_err(|error| LpmError::Internal(format!("lock task failed: {error}")))?;
    match held {
        Ok(held) => Ok(Some(held)),
        // Nothing prunes a store that can't be written to.
        Err(LpmError::Io(error)) if error.kind() == std::io::ErrorKind::ReadOnlyFilesystem => {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

fn settle_global_store_of(workspace_root: &Path, members: &[lpm_workspace::WorkspaceMember]) {
    // Every global-store importer has the file, and leaves one at the root.
    let links_globally = |dir: &Path| {
        lpm_common::modules_yaml::read_lpm_modules_yaml(&dir.join("node_modules")).is_some()
    };
    if !links_globally(workspace_root)
        && !lpm_linker::v2::workspace_global_fallback_store(workspace_root).exists()
        && !members.iter().any(|member| links_globally(&member.path))
    {
        return;
    }
    let member_dirs: Vec<PathBuf> = members.iter().map(|member| member.path.clone()).collect();
    if let Err(error) = lpm_linker::v2::settle_workspace_global_store(workspace_root, &member_dirs)
    {
        tracing::warn!("failed to update what the workspace root holds for members: {error}");
    }
}

#[inline(never)]
fn reconcile_workspace_hidden_fallback_with_strict_hoist(
    workspace_root: &Path,
    members: &[lpm_workspace::WorkspaceMember],
    targets_changed_state: bool,
    root_strict_hoist: bool,
    in_memory_entries: Option<&HashMap<String, lpm_linker::v2::SharedFallbackEntryMeta>>,
) -> Result<(bool, Option<lpm_linker::v2::SharedWorkspaceScan>), LpmError> {
    let root_is_global = lpm_linker::v2::ProjectOwnershipManifest::read_from(workspace_root)
        .is_some_and(|manifest| manifest.is_global_virtual_store());
    if lpm_linker::v2::hoisted_v2_manifest_path(workspace_root).is_file()
        || !lpm_linker::v2::project_virtual_store_root(workspace_root).is_dir()
        || (root_is_global
            && !lpm_linker::v2::workspace_members_reference_shared_store(
                workspace_root,
                &lpm_linker::v2::project_virtual_store_root(workspace_root),
            ))
    {
        return Ok((false, None));
    }
    let should_reconcile = targets_changed_state
        || (root_strict_hoist
            && lpm_linker::v2::project_hidden_node_modules_dir(workspace_root).exists());
    if !should_reconcile {
        return Ok((false, None));
    }
    let all_member_dirs: Vec<PathBuf> = members.iter().map(|m| m.path.clone()).collect();
    let scan = lpm_linker::v2::reconcile_shared_workspace_hidden_fallback_with_cache(
        workspace_root,
        &all_member_dirs,
        root_strict_hoist,
        in_memory_entries,
    )?;
    Ok((true, scan))
}

#[inline(never)]
fn reconcile_workspace_hidden_fallback_before_commit_with_cache(
    workspace_root: &Path,
    members: &[lpm_workspace::WorkspaceMember],
    targets_changed_state: bool,
    in_memory_entries: Option<&HashMap<String, lpm_linker::v2::SharedFallbackEntryMeta>>,
    linker_override: Option<lpm_linker::LinkerMode>,
) -> Result<(bool, Option<lpm_linker::v2::SharedWorkspaceScan>), LpmError> {
    let global_cfg = lpm_cli_config::GlobalConfig::load();
    let root_pkg = lpm_workspace::read_package_json(&workspace_root.join("package.json")).ok();
    let effective_linker_override =
        linker_override.or_else(crate::linker_config::current_linker_override);
    let root_linker = root_pkg
        .as_ref()
        .and_then(|pkg| {
            crate::linker_config::resolve_effective_linker(
                effective_linker_override,
                pkg,
                &global_cfg,
                workspace_root,
            )
            .ok()
        })
        .unwrap_or(lpm_linker::LinkerMode::Linked);
    let root_strict_hoist = crate::linker_config::resolve_effective_strict_hoist_for_linker(
        root_linker,
        crate::linker_config::current_strict_hoist_override(),
        root_pkg.as_ref(),
        &global_cfg,
        workspace_root,
    );
    reconcile_workspace_hidden_fallback_with_strict_hoist(
        workspace_root,
        members,
        targets_changed_state,
        root_strict_hoist,
        in_memory_entries,
    )
}

#[cfg(all(test, unix))]
#[inline(never)]
fn reconcile_workspace_hidden_fallback_before_commit(
    workspace_root: &Path,
    members: &[lpm_workspace::WorkspaceMember],
    targets_changed_state: bool,
) -> Result<bool, LpmError> {
    Ok(
        reconcile_workspace_hidden_fallback_before_commit_with_cache(
            workspace_root,
            members,
            targets_changed_state,
            None,
            None,
        )?
        .0,
    )
}

#[inline(never)]
fn restore_workspace_hidden_fallback_on_rollback(
    workspace_root: &Path,
    members: &[lpm_workspace::WorkspaceMember],
    pre_install_root_strict_hoist: bool,
) -> Result<bool, LpmError> {
    Ok(reconcile_workspace_hidden_fallback_with_strict_hoist(
        workspace_root,
        members,
        true,
        pre_install_root_strict_hoist,
        None,
    )?
    .0)
}

#[inline(never)]
fn finalize_workspace_virtual_stores_after_commit(
    workspace_root: &Path,
    members: &[lpm_workspace::WorkspaceMember],
    installed_paths: &[&Path],
    shared_scan: Option<&lpm_linker::v2::SharedWorkspaceScan>,
    shared_store_created_fresh: bool,
    linker_override: Option<lpm_linker::LinkerMode>,
) {
    let root_global_manifest = lpm_linker::v2::ProjectOwnershipManifest::read_from(workspace_root)
        .filter(lpm_linker::v2::ProjectOwnershipManifest::is_global_virtual_store);
    let root_uses_flat_hoisted = lpm_linker::v2::hoisted_v2_manifest_path(workspace_root).is_file()
        || root_global_manifest.is_some()
        || !lpm_linker::v2::project_virtual_store_root(workspace_root).is_dir();
    if let Some(global_manifest) = root_global_manifest.as_ref() {
        let root_lpm = lpm_linker::v2::project_virtual_store_root(workspace_root);
        if root_lpm.symlink_metadata().is_ok()
            && !lpm_linker::v2::workspace_members_reference_shared_store(workspace_root, &root_lpm)
            && let Some(global_store_root) =
                global_manifest.resolve_virtual_store_root(workspace_root)
            && let Err(error) = lpm_linker::v2::prune_orphaned_local_store_entries(
                workspace_root,
                &global_store_root,
            )
        {
            tracing::warn!(
                "failed to clean up unreferenced root local virtual store entries after global store migration: {error}"
            );
        }
    } else if !shared_store_created_fresh && !root_uses_flat_hoisted {
        let prune_result = if let Some(scan) = shared_scan {
            lpm_linker::v2::prune_shared_workspace_virtual_store_with_scan(workspace_root, scan)
        } else {
            let all_member_dirs: Vec<PathBuf> = members.iter().map(|m| m.path.clone()).collect();
            lpm_linker::v2::prune_shared_workspace_virtual_store(workspace_root, &all_member_dirs)
        };
        if let Err(error) = prune_result {
            tracing::warn!(
                "failed to prune stale entries in shared workspace virtual store: {error}"
            );
        }
    } else if lpm_linker::v2::hoisted_v2_manifest_path(workspace_root).is_file() {
        let root_lpm = lpm_linker::v2::project_virtual_store_root(workspace_root);
        if root_lpm.symlink_metadata().is_ok()
            && !lpm_linker::v2::workspace_members_reference_shared_store(workspace_root, &root_lpm)
            && let Err(error) = lpm_linker::v2::remove_root_virtual_store(workspace_root, &root_lpm)
        {
            tracing::warn!(
                "failed to clean up unreferenced root virtual store after flat hoisted migration: {error}"
            );
        }
    }
    let global_cfg = lpm_cli_config::GlobalConfig::load();
    let cli_strict_override = crate::linker_config::current_strict_hoist_override();
    let effective_linker_override =
        linker_override.or_else(crate::linker_config::current_linker_override);
    let shared_store_root = lpm_linker::v2::project_virtual_store_root(workspace_root);
    for member in members {
        if member.path == workspace_root || !installed_paths.contains(&member.path.as_path()) {
            continue;
        }
        let local_store = lpm_linker::v2::project_virtual_store_root(&member.path);
        let Ok(local_meta) = local_store.symlink_metadata() else {
            continue;
        };
        // Clean up any deferred `<member>/node_modules/.lpm` for flat-hoisted
        // members BEFORE the `shared_store_created_fresh` fast-skip so a member
        // switching to hoisted while root `.lpm` was freshly created never
        // retains a stale virtual store.
        if lpm_linker::v2::hoisted_v2_manifest_path(&member.path).is_file() {
            if let Err(error) = lpm_common::symlink::remove_path_entry(&local_store) {
                tracing::warn!(
                    "failed to clean up deferred member virtual store for {}: {error}",
                    member.path.display()
                );
            }
            continue;
        }
        // On a fresh shared-store install, each member's `<member>/node_modules/.lpm`
        // only contains its newly written `.manifest.json`; skip per-member config
        // reloads, `find_workspace_location`, and `.store-index.lock` orphan pruning
        // when `local_store` is a real directory with no other entries inside.
        if shared_store_created_fresh
            && local_meta.file_type().is_dir()
            && !lpm_common::is_symlink_or_junction(&local_meta)
            && local_store_has_only_manifest(&local_store)
        {
            continue;
        }
        let member_linker = crate::linker_config::resolve_effective_linker(
            effective_linker_override,
            &member.package,
            &global_cfg,
            &member.path,
        )
        .unwrap_or(lpm_linker::LinkerMode::Linked);
        if member_linker == lpm_linker::LinkerMode::Hoisted {
            if let Err(error) = lpm_common::symlink::remove_path_entry(&local_store) {
                tracing::warn!(
                    "failed to clean up deferred member virtual store for {}: {error}",
                    member.path.display()
                );
            }
            continue;
        }
        let member_strict_hoist = crate::linker_config::resolve_effective_strict_hoist_for_linker(
            member_linker,
            cli_strict_override,
            Some(&member.package),
            &global_cfg,
            &member.path,
        );
        let (_, is_shared) = lpm_linker::v2::resolve_installed_virtual_store_root(&member.path);
        if !is_shared {
            if let Err(error) =
                lpm_linker::v2::finalize_deferred_isolated_store(&member.path, member_strict_hoist)
            {
                tracing::warn!(
                    "failed to finalize isolated virtual store for {}: {error}",
                    member.path.display()
                );
            }
        } else if let Err(error) =
            lpm_linker::v2::prune_orphaned_local_store_entries(&member.path, &shared_store_root)
        {
            tracing::warn!(
                "failed to clean up migrated local store entries for {}: {error}",
                member.path.display()
            );
        }
    }
}

fn local_store_has_only_manifest(local_store: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(local_store) else {
        return false;
    };
    for entry in entries {
        let Ok(entry) = entry else {
            return false;
        };
        if entry.file_name() != ".manifest.json" {
            return false;
        }
    }
    true
}

fn workspace_targets_need_materialization(targets: &[WorkspaceInstallTarget]) -> bool {
    let global_cfg = lpm_cli_config::GlobalConfig::load();
    targets.iter().any(|target| {
        if !target.path.join("node_modules").is_dir() {
            return true;
        }
        let Ok(cached) = lpm_common::read_text_file_capped(
            &target.path.join(".lpm").join("install-hash"),
            lpm_common::STATE_FILE_SIZE_CAP_BYTES,
        ) else {
            return true;
        };
        !crate::install_state::virtual_store_current_for_project_with_config(
            &cached,
            &target.path,
            &global_cfg,
        )
    })
}

/// For each target, whether it links a target with lifecycle scripts (any
/// target of a cycle it links counts), or copies one (an injected
/// workspace dependency, at any depth): it waits for those scripts, since
/// they may build what it links or copies (a member's generated bin, its
/// publish directory), even when it has no scripts itself. What a linked
/// target links in turn is that target's to wait for.
/// Why a target waits for the scripted targets of its install to finish
/// before it starts.
#[derive(Clone, Copy, Debug, Default)]
struct ScriptWait {
    /// It links a scripted target, or a cycle holding one.
    links_scripted: bool,
    /// It copies a scripted member, or will once the member's publish
    /// directory is built: the copy holds what the member's scripts build.
    copies_scripted: bool,
}

impl ScriptWait {
    fn waits(self) -> bool {
        self.links_scripted || self.copies_scripted
    }
}

fn targets_waiting_for_scripts(
    workspace: &Arc<lpm_workspace::Workspace>,
    targets: &[WorkspaceInstallTarget],
) -> Vec<ScriptWait> {
    // Scripted targets before each index, so a linked range is checked at once.
    let mut scripted_before = Vec::with_capacity(targets.len() + 1);
    scripted_before.push(0usize);
    for target in targets {
        let last = scripted_before[scripted_before.len() - 1];
        scripted_before.push(last + usize::from(target.lifecycle.has_scripts()));
    }
    let scripted: Vec<PathBuf> = targets
        .iter()
        .filter(|target| target.lifecycle.has_scripts())
        .map(|target| crate::workspace_discovery_cache::canonicalize_or_original(&target.path))
        .collect();
    let copies_scripted = if scripted.is_empty() {
        vec![false; targets.len()]
    } else {
        targets_copying_any(workspace, targets, &scripted)
    };
    targets
        .iter()
        .zip(copies_scripted)
        .map(|(target, copies_scripted)| ScriptWait {
            links_scripted: target
                .links
                .iter()
                .any(|&(start, end)| scripted_before[end + 1] > scripted_before[start]),
            copies_scripted,
        })
        .collect()
}

/// Per target, whether a scripted target comes after it in its cycle.
fn later_scripted_cycle_mates(targets: &[WorkspaceInstallTarget]) -> Vec<bool> {
    let mut later = vec![false; targets.len()];
    let mut scripted_after = false;
    for index in (0..targets.len()).rev() {
        if index + 1 == targets.len()
            || targets[index + 1].cycle_start != targets[index].cycle_start
        {
            scripted_after = false;
        }
        later[index] = scripted_after;
        scripted_after |= targets[index].lifecycle.has_scripts();
    }
    later
}

/// How a pass over member bin shims treats a bin not built yet: reported
/// once nothing that could still build it is left.
#[inline]
fn shim_pass(nothing_left_to_build: bool) -> lpm_linker::v2::MissingBinTarget {
    if nothing_left_to_build {
        lpm_linker::v2::MissingBinTarget::Warn
    } else {
        lpm_linker::v2::MissingBinTarget::Skip
    }
}

/// Picks the member folders inside the folders of the `finished` targets.
fn reread_finished<'a>(
    target_dirs: &'a [PathBuf],
    finished: &'a [usize],
) -> impl Fn(&Path) -> bool + 'a {
    move |folder| {
        finished
            .iter()
            .any(|&index| folder.starts_with(&target_dirs[index]))
    }
}

/// After `finished` finished, the shims of the installed projects of its
/// cycle that keep theirs for later go in again, reading its members anew:
/// a scripted project may have built bins, and once the whole cycle has
/// finished a bin still missing is reported and the plans let go.
fn relink_cycle_shims(
    cycles: &TargetCycles,
    plans: &mut [Option<super::workspace::DeferredMemberBins>],
    done: &[bool],
    scripted: &[bool],
    target_dirs: &[PathBuf],
    finished: usize,
) -> Result<(), LpmError> {
    let cycle_done = cycles.cycle_finished(finished);
    if !scripted[finished] && !cycle_done {
        return Ok(());
    }
    let missing = shim_pass(cycle_done);
    let finished_dir = target_dirs.get(finished);
    for target in cycles.cycle_targets(finished) {
        if !done[target] {
            continue;
        }
        let Some(plan) = &plans[target] else {
            continue;
        };
        plan.link(missing, |folder| {
            finished_dir.is_some_and(|dir| folder.starts_with(dir))
        })?;
        if cycle_done {
            plans[target] = None;
        }
    }
    Ok(())
}

/// Whether the cycle of `targets[index]` holds a scripted target besides it.
fn cycle_has_other_scripted_target(targets: &[WorkspaceInstallTarget], index: usize) -> bool {
    let cycle_start = targets[index].cycle_start;
    targets[cycle_start..]
        .iter()
        .enumerate()
        .take_while(|(_, target)| target.cycle_start == cycle_start)
        .any(|(offset, target)| cycle_start + offset != index && target.lifecycle.has_scripts())
}

/// The workspace's cycles (a project outside one is its own), for knowing
/// when everything a target links has installed, at any depth: a target
/// that doesn't wait for scripts may finish before what it links does, so
/// one that runs hooks waits for the cycles its own cycle links to be
/// settled, each finished with all it links.
struct TargetCycles {
    cycle_of: Vec<usize>,
    dependents: Vec<Vec<usize>>,
    unfinished_targets: Vec<usize>,
    unsettled_links: Vec<usize>,
    finished: Vec<bool>,
    /// Per cycle, the first target not finished with all before it: what
    /// finishes out of order (a replay's shortcut) is counted once the
    /// targets before it have.
    finished_through: Vec<usize>,
    cycle_start: Vec<usize>,
    cycle_end: Vec<usize>,
}

impl TargetCycles {
    fn new(targets: &[WorkspaceInstallTarget]) -> Self {
        let mut cycle_of = Vec::with_capacity(targets.len());
        let mut unfinished_targets: Vec<usize> = Vec::new();
        for (index, target) in targets.iter().enumerate() {
            if target.cycle_start == index || unfinished_targets.is_empty() {
                unfinished_targets.push(0);
            }
            cycle_of.push(unfinished_targets.len() - 1);
            if let Some(count) = unfinished_targets.last_mut() {
                *count += 1;
            }
        }
        let cycle_count = unfinished_targets.len();
        let mut finished_through = vec![0; cycle_count];
        let mut cycle_end = vec![0; cycle_count];
        for (index, &cycle) in cycle_of.iter().enumerate() {
            if index == 0 || cycle_of[index - 1] != cycle {
                finished_through[cycle] = index;
            }
            cycle_end[cycle] = index;
        }
        let cycle_start = finished_through.clone();
        let mut linked_cycles: Vec<Vec<usize>> = vec![Vec::new(); cycle_count];
        for (index, target) in targets.iter().enumerate() {
            linked_cycles[cycle_of[index]].extend(
                target
                    .links
                    .iter()
                    .filter(|(start, _)| *start < target.cycle_start)
                    .map(|&(start, _)| cycle_of[start]),
            );
        }
        let mut dependents = vec![Vec::new(); cycle_count];
        let mut unsettled_links = vec![0; cycle_count];
        for (cycle, linked) in linked_cycles.iter_mut().enumerate() {
            linked.sort_unstable();
            linked.dedup();
            unsettled_links[cycle] = linked.len();
            for &linked_cycle in linked.iter() {
                dependents[linked_cycle].push(cycle);
            }
        }
        Self {
            finished: vec![false; cycle_of.len()],
            cycle_of,
            dependents,
            unfinished_targets,
            unsettled_links,
            finished_through,
            cycle_start,
            cycle_end,
        }
    }

    /// Whether every target of `target`'s cycle has finished.
    #[inline]
    fn cycle_finished(&self, target: usize) -> bool {
        self.unfinished_targets[self.cycle_of[target]] == 0
    }

    /// Whether every target of `target`'s cycle placed before it has
    /// finished.
    #[inline]
    fn earlier_in_cycle_finished(&self, target: usize) -> bool {
        self.finished_through[self.cycle_of[target]] >= target
    }

    /// The targets of `target`'s cycle.
    #[inline]
    fn cycle_targets(&self, target: usize) -> std::ops::RangeInclusive<usize> {
        let cycle = self.cycle_of[target];
        self.cycle_start[cycle]..=self.cycle_end[cycle]
    }

    /// Whether `target`'s cycle holds an unfinished target besides it.
    #[inline]
    fn cycle_has_others_unfinished(&self, target: usize) -> bool {
        self.unfinished_targets[self.cycle_of[target]] > usize::from(!self.finished[target])
    }

    /// Whether everything `target` links has finished: every cycle it links
    /// outside its own whole, and the projects of its own cycle it links.
    fn links_finished(&self, target: &WorkspaceInstallTarget) -> bool {
        target.links.iter().all(|&(start, _)| {
            if start < target.cycle_start {
                self.cycle_finished(start)
            } else {
                self.finished[start]
            }
        })
    }

    /// Whether every cycle `target`'s cycle links has settled.
    #[inline]
    fn links_settled(&self, target: usize) -> bool {
        self.unsettled_links[self.cycle_of[target]] == 0
    }

    /// Note `target` finished, settling what that settles.
    fn finish(&mut self, target: usize) {
        let cycle = self.cycle_of[target];
        self.finished[target] = true;
        while self.finished_through[cycle] <= self.cycle_end[cycle]
            && self.finished[self.finished_through[cycle]]
        {
            self.finished_through[cycle] += 1;
        }
        self.unfinished_targets[cycle] -= 1;
        let mut settled = Vec::new();
        if self.unfinished_targets[cycle] == 0 && self.unsettled_links[cycle] == 0 {
            settled.push(cycle);
        }
        while let Some(cycle) = settled.pop() {
            for &dependent in &self.dependents[cycle] {
                self.unsettled_links[dependent] -= 1;
                if self.unsettled_links[dependent] == 0 && self.unfinished_targets[dependent] == 0 {
                    settled.push(dependent);
                }
            }
        }
    }
}

/// Whether `target`'s hooks run in its own task, rather than after every
/// target (a root-last root that starts early).
#[inline]
fn runs_hooks_in_task(target: &WorkspaceInstallTarget) -> bool {
    target.lifecycle.has_scripts() && !(target.kind == "root" && !target.has_workspace_dependents)
}

/// Which `targets` copy a member whose folder is one of `folders`
/// (canonical), or will once its publish directory is built: judged from
/// the manifests `workspace` loaded, in its discovery scope, so no target
/// reads the workspace from disk again.
fn targets_copying_any(
    workspace: &Arc<lpm_workspace::Workspace>,
    targets: &[WorkspaceInstallTarget],
    folders: &[PathBuf],
) -> Vec<bool> {
    let none = || vec![false; targets.len()];
    let injects_anything = workspace.root_package.inject_workspace_packages()
        || std::iter::once(&workspace.root_package)
            .chain(workspace.members.iter().map(|member| &member.package))
            .any(|package| package.dependencies_meta.values().any(|meta| meta.injected));
    if !injects_anything || !lpm_store::StoreVersion::from_env().uses_virtual_store() {
        return none();
    }
    crate::workspace_discovery_cache::with_discovery(Arc::clone(workspace), Arc::default(), || {
        let Ok(members) = workspace::workspace_member_index(Some(workspace)) else {
            return none();
        };
        let canonicalize = crate::workspace_discovery_cache::canonicalize_or_original;
        let manifests: HashMap<PathBuf, &lpm_workspace::PackageJson> =
            std::iter::once((canonicalize(&workspace.root), &workspace.root_package))
                .chain(
                    workspace
                        .members
                        .iter()
                        .map(|member| (canonicalize(&member.path), &member.package)),
                )
                .collect();
        targets
            .iter()
            .map(|target| {
                manifests
                    .get(&canonicalize(&target.path))
                    .is_some_and(|manifest| {
                        let copies = workspace::members_meant_to_be_copied(
                            &target.path,
                            manifest,
                            workspace,
                            &members,
                        );
                        folders.iter().any(|folder| copies.contains(folder))
                    })
            })
            .collect()
    })
}

/// A scripted root covers every folder under it: its hooks may rewrite any
/// of them.
fn scripted_local_source_provider_roots(targets: &[WorkspaceInstallTarget]) -> Vec<PathBuf> {
    let mut roots = Vec::with_capacity(targets.len());
    for target in targets {
        if !target.has_workspace_dependents || !target.lifecycle.has_scripts() {
            continue;
        }
        roots.push(
            target
                .path
                .canonicalize()
                .unwrap_or_else(|_| target.path.clone()),
        );
    }
    roots
}

/// Whether the root, linking a scripted target, installs without waiting
/// for that target's scripts and puts the member bin shims they build in
/// place once they have run: it then resolves with the members whose peers
/// it provides. The targets that wait on the root start once those shims
/// are in place, and its own hooks run after them, when they run last or it
/// has none. A root that copies a scripted member never defers: its copy
/// holds what the member's scripts build.
fn root_defers_member_bins(root: &WorkspaceInstallTarget, wait: ScriptWait) -> bool {
    (!root.has_workspace_dependents || !root.lifecycle.has_scripts()) && !wait.copies_scripted
}

fn root_requires_serialized_provider_resolution(
    root: &WorkspaceInstallTarget,
    participates_in_union: bool,
) -> bool {
    root.dependency_count > 0
        && !participates_in_union
        && !root.lifecycle.has_scripts()
        && root.resolve_ahead_eligible
}

fn package_install_dependency_count(package: &lpm_workspace::PackageJson) -> usize {
    package
        .dependencies
        .len()
        .saturating_add(package.dev_dependencies.len())
        .saturating_add(package.optional_dependencies.len())
        .saturating_add(package.peer_dependencies.len())
}

fn package_has_registry_resolution_roots(
    package: &lpm_workspace::PackageJson,
    workspace: &lpm_workspace::Workspace,
    members: &workspace::WorkspaceMemberIndex,
) -> bool {
    let mut dependencies = manifest_install_deps(package);
    normalize_jsr_manifest_deps(&mut dependencies).is_ok()
        && lpm_workspace::resolve_catalog_protocol(
            &mut dependencies,
            &workspace.root_package.catalogs,
        )
        .is_ok()
        && workspace::extract_indexed_workspace_protocol_deps(&mut dependencies, members).is_ok()
        && !dependencies.is_empty()
}

fn workspace_targets_are_lockfile_replay_ready(
    client: &RegistryClient,
    workspace: &Arc<lpm_workspace::Workspace>,
    targets: &[WorkspaceInstallTarget],
    options: &RecursiveInstallOptions,
    lockfile_coordinator: &workspace_lockfile::WorkspaceLockfileCoordinator,
    root_provider_fingerprint: Option<&workspace_resolution::RootProviderFingerprintSource>,
) -> bool {
    if options.force
        || options.offline
        || targets
            .iter()
            .any(|target| target.lifecycle.has_dev_preinstall())
    {
        return false;
    }

    let Ok(global_config) = lpm_cli_config::GlobalConfig::load_checked() else {
        return false;
    };
    let global_auto_install_peers = global_config.get_bool("auto-install-peers");

    if lockfile_coordinator
        .preload_existing_projection_metadata(
            &targets
                .iter()
                .map(|target| target.importer.as_str())
                .collect::<Vec<_>>(),
        )
        .is_err()
    {
        return false;
    }

    let mut packages_by_path = HashMap::with_capacity(workspace.members.len() + 1);
    packages_by_path.insert(workspace.root.as_path(), &workspace.root_package);
    for member in &workspace.members {
        packages_by_path.insert(member.path.as_path(), &member.package);
    }

    let Ok(root_route_table) = RouteTable::from_env_and_filesystem_with_lpm_registry(
        &workspace.root,
        Some(client.base_url()),
    ) else {
        return false;
    };
    let Ok(members) = workspace::workspace_member_index(Some(workspace)) else {
        return false;
    };
    let Ok(resolution_mode_base) = crate::resolution_mode_config::WorkspaceResolutionModeBase::load(
        &workspace.root,
        Some(&workspace.root_package),
        options.resolution_mode_override,
        Some(&global_config),
    ) else {
        return false;
    };
    let dedupe_policy_batch = super::setup::WorkspaceDedupePolicyBatch::from_workspace(
        &workspace.root,
        &workspace.root_package,
        global_config,
    );
    let context = ReplayReadinessContext {
        client,
        workspace,
        members: &members,
        global_auto_install_peers,
        resolution_mode_base: &resolution_mode_base,
        dedupe_policy_batch: &dedupe_policy_batch,
        root_provider_fingerprint,
        root_route_table: &root_route_table,
    };
    targets.iter().all(|target| {
        let Some(package) = packages_by_path.get(target.path.as_path()).copied() else {
            return false;
        };
        lockfile_coordinator
            .with_projection_packages(&target.importer, |lockfile, packages| {
                target_lockfile_is_replay_ready(context, &target.path, package, &lockfile, packages)
            })
            .unwrap_or(false)
    })
}

/// Replay-readiness inputs shared by every target of one recursive install.
#[derive(Clone, Copy)]
struct ReplayReadinessContext<'a> {
    client: &'a RegistryClient,
    workspace: &'a lpm_workspace::Workspace,
    members: &'a workspace::WorkspaceMemberIndex,
    /// The global `auto-install-peers` setting, which a target's lockfile
    /// records.
    global_auto_install_peers: Option<bool>,
    resolution_mode_base: &'a crate::resolution_mode_config::WorkspaceResolutionModeBase,
    dedupe_policy_batch: &'a super::setup::WorkspaceDedupePolicyBatch,
    root_provider_fingerprint: Option<&'a workspace_resolution::RootProviderFingerprintSource>,
    root_route_table: &'a RouteTable,
}

fn member_has_nested_npmrc(project_dir: &Path, workspace_root: &Path) -> bool {
    let mut current = project_dir;
    while current != workspace_root && current.starts_with(workspace_root) {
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

fn target_lockfile_is_replay_ready(
    context: ReplayReadinessContext<'_>,
    project_dir: &Path,
    package: &lpm_workspace::PackageJson,
    lockfile: &lpm_lockfile::Lockfile,
    packages: &[&lpm_lockfile::LockedPackage],
) -> bool {
    let ReplayReadinessContext {
        client,
        workspace,
        members,
        global_auto_install_peers,
        resolution_mode_base,
        dedupe_policy_batch,
        root_provider_fingerprint,
        root_route_table,
    } = context;
    if package
        .lpm
        .as_ref()
        .is_some_and(|lpm| !lpm.patched_dependencies.is_empty())
        || workspace
            .root_package
            .lpm
            .as_ref()
            .is_some_and(|lpm| !lpm.patched_dependencies.is_empty())
    {
        return false;
    }

    let auto_install_peers = package
        .lpm
        .as_ref()
        .and_then(|lpm| lpm.auto_install_peers)
        .or_else(|| {
            workspace
                .root_package
                .lpm
                .as_ref()
                .and_then(|lpm| lpm.auto_install_peers)
        })
        .or(global_auto_install_peers)
        .unwrap_or(true);
    if lockfile_needs_peer_state_repair(lockfile, auto_install_peers)
        || lockfile_needs_dependency_engine_repair(lockfile)
        || super::lockfile::lockfile_needs_scoped_peer_refresh_with_rows(
            lockfile,
            packages.iter().copied(),
        )
    {
        return false;
    }

    let mut deps = manifest_install_deps(package);
    if normalize_jsr_manifest_deps(&mut deps).is_err()
        || deps.values().any(|specifier| {
            lpm_resolver::specifier::local_file_specifier_path(specifier).is_some()
                || specifier.starts_with("link:")
                || lpm_workspace::workspace_relative_path(specifier).is_some()
        })
        || workspace::extract_indexed_workspace_protocol_deps(&mut deps, members).is_err()
    {
        return false;
    }
    let catalogs = &workspace.root_package.catalogs;
    let Ok(mut catalog_resolutions) = lpm_workspace::resolve_catalog_protocol(&mut deps, catalogs)
    else {
        return false;
    };
    let Ok(overrides) = prepare_override_resolution_state_with_warnings(
        OverrideResolutionInput {
            package,
            workspace_root: Some(&workspace.root_package),
            workspace: Some(workspace),
            project_dir: Some(project_dir),
            catalog_resolutions: &mut catalog_resolutions,
        },
        false,
    ) else {
        return false;
    };
    let allow_unused_patches =
        validation::resolve_allow_unused_patches(package, Some(&workspace.root_package));
    let Ok(resolution_mode) = resolution_mode_base.resolve_for_member(project_dir, Some(package))
    else {
        return false;
    };
    let mut current_importer = validation::importer_snapshot_for_current_manifest(
        package,
        &overrides.lpm_overrides,
        overrides.overrides.as_ref(),
        overrides.resolutions.as_ref(),
        overrides.pnpm_overrides.as_ref(),
        overrides.override_catalogs,
        None,
        allow_unused_patches,
        overrides.package_extensions.fingerprint(),
        crate::resolution_mode_config::lockfile_resolution_mode(resolution_mode),
        auto_install_peers,
    );
    let dedupe_peers = dedupe_policy_batch.resolve_dedupe_for_member(project_dir, package);
    current_importer.dedupe_peer_dependents = (!dedupe_peers).then_some(false);
    let locked_root_provider_fp = lockfile.importers.get(".").and_then(|importer| {
        importer
            .workspace_root_peer_providers_fingerprint
            .as_deref()
    });
    if project_dir != workspace.root
        && let Some(locked_fp) = locked_root_provider_fp
    {
        current_importer.workspace_root_peer_providers_fingerprint = root_provider_fingerprint
            .map(|source| source.fingerprint_matching(Some(locked_fp)))
            .map(|fp| fp.to_string());
    }
    if lockfile.importers.get(".") != Some(&current_importer) {
        return false;
    }
    let dependency_catalog_resolution_count = overrides.dependency_catalog_resolution_count;

    let local_route_table;
    let route_table = if member_has_nested_npmrc(project_dir, &workspace.root) {
        let Ok(table) = RouteTable::from_env_and_filesystem_with_lpm_registry(
            project_dir,
            Some(client.base_url()),
        ) else {
            return false;
        };
        local_route_table = table;
        &local_route_table
    } else {
        root_route_table
    };
    super::lockfile::lockfile_satisfies_fast_path_with_packages(
        lockfile,
        packages,
        super::lockfile::LockfileReplayInput {
            lockfile_dir: project_dir,
            deps: &deps,
            catalog_resolutions: super::lockfile::CatalogResolutions::new(
                &catalog_resolutions,
                dependency_catalog_resolution_count,
            ),
            workspace: Some(workspace),
            registry_source: RegistrySourceContext::new(route_table, client),
            policy: super::lockfile::LockfileReplayPolicy {
                accept_unsafe_sources: false,
                emit_warnings: false,
            },
        },
    )
}

/// The workspace targets `selection` picks, in the order their links need:
/// a project that links another installs after it, and the projects of a
/// cycle install one at a time in path order. A filtered selection adds the
/// projects the selected ones' installs link (see
/// [`super::member_closure::WorkspaceLinkGraph`]), the root among them when
/// one links it; a project selected only through `filter_prod` follows its
/// production links. In a run of everything the root installs last, after
/// Mark every workspace project (root `0`, or member `i + 1`) selected by
/// `--filter` / `--filter-prod` and its link-graph dependency closure via a
/// single multi-source BFS over [`super::member_closure::WorkspaceLinkGraph`].
#[allow(clippy::too_many_arguments)]
fn mark_filtered_workspace_projects(
    workspace: &Arc<lpm_workspace::Workspace>,
    links: &mut super::member_closure::WorkspaceLinkGraph<'_>,
    filters: &[String],
    filter_prod: &[String],
    changed_files_ignore_pattern: &[String],
    test_pattern: &[String],
    omit_policy: InstallOmitPolicy,
    selected: &mut [bool],
) -> Result<(), LpmError> {
    use super::member_closure::WorkspaceLinkGraph;

    let graph = WorkspaceGraph::from_workspace(workspace);
    let select = |all: &[String], prod: &[String]| {
        crate::workspace_select::select_workspace_target_set(
            &graph,
            &workspace.root,
            all,
            prod,
            changed_files_ignore_pattern,
            test_pattern,
            false,
            "main",
        )
    };
    let with_all_edges = if filters.is_empty() {
        HashSet::new()
    } else {
        select(filters, &[])?
    };
    let with_prod_edges = if filter_prod.is_empty() {
        HashSet::new()
    } else {
        select(&[], filter_prod)?
    };
    // Member `i` of the workspace graph is project `i + 1`. A project
    // reached only through `filter_prod` follows its production links.
    let mut queue: VecDeque<(usize, bool)> = VecDeque::new();
    let mut visited: HashSet<(usize, bool)> = HashSet::new();
    for &member in &with_all_edges {
        if visited.insert((member + 1, false)) {
            queue.push_back((member + 1, false));
        }
    }
    for &member in &with_prod_edges {
        if !visited.contains(&(member + 1, false)) && visited.insert((member + 1, true)) {
            queue.push_back((member + 1, true));
        }
    }
    let mut production_links = None;
    while let Some((id, production)) = queue.pop_front() {
        selected[id] = true;
        let next = if production {
            let graph = match &mut production_links {
                Some(graph) => graph,
                None => production_links.insert(WorkspaceLinkGraph::new(
                    workspace,
                    InstallOmitPolicy {
                        dev: true,
                        ..omit_policy
                    },
                )?),
            };
            graph.links(id).to_vec()
        } else {
            links.links(id).to_vec()
        };
        for linked in next {
            if !visited.contains(&(linked, false)) && visited.insert((linked, production)) {
                queue.push_back((linked, production));
            }
        }
    }
    Ok(())
}

/// Return a project selection mask (`[0]` = workspace root, `[i + 1]` =
/// `workspace.members[i]`) for filtered workspace installs, matching
/// [`select_workspace_install_targets`].
pub fn select_filtered_workspace_project_mask(
    workspace: &Arc<lpm_workspace::Workspace>,
    filters: &[String],
    filter_prod: &[String],
    changed_files_ignore_pattern: &[String],
    test_pattern: &[String],
    omit_policy: InstallOmitPolicy,
) -> Result<Vec<bool>, LpmError> {
    use super::member_closure::WorkspaceLinkGraph;

    let mut links = WorkspaceLinkGraph::new(workspace, omit_policy)?;
    let mut selected = vec![false; links.len()];
    mark_filtered_workspace_projects(
        workspace,
        &mut links,
        filters,
        filter_prod,
        changed_files_ignore_pattern,
        test_pattern,
        omit_policy,
        &mut selected,
    )?;
    Ok(selected)
}

/// every member, unless a member links it: then it installs before that
/// member.
fn select_workspace_install_targets(
    workspace: &Arc<lpm_workspace::Workspace>,
    selection: TargetSelection<'_>,
    omit_policy: InstallOmitPolicy,
) -> Result<Vec<WorkspaceInstallTarget>, LpmError> {
    use super::member_closure::{ROOT, WorkspaceLinkGraph};

    let everything = selection.selects_everything();
    let mut links = WorkspaceLinkGraph::new(workspace, omit_policy)?;
    let project_count = links.len();
    let mut selected = vec![false; project_count];
    match selection {
        TargetSelection::Filtered {
            filters: [],
            filter_prod: [],
            ..
        } => selected.fill(true),
        TargetSelection::Filtered {
            filters,
            filter_prod,
            changed_files_ignore_pattern,
            test_pattern,
        } => {
            mark_filtered_workspace_projects(
                workspace,
                &mut links,
                filters,
                filter_prod,
                changed_files_ignore_pattern,
                test_pattern,
                omit_policy,
                &mut selected,
            )?;
        }
        TargetSelection::FocusedActive => {
            selected.fill(true);
        }
        TargetSelection::Focused { member_indices } => {
            // Root `.` is always in focus alongside the exact resolved focused
            // member closure (which already includes root's workspace deps and
            // transitive member dependencies).
            selected[ROOT] = true;
            for &member in member_indices {
                if member + 1 < project_count {
                    selected[member + 1] = true;
                }
            }
            // Also include any link-graph edges reachable from the selected
            // projects (e.g. `file:`/`link:` local workspace protocols).
            let mut queue: VecDeque<usize> =
                (0..project_count).filter(|&id| selected[id]).collect();
            let mut visited: HashSet<usize> = queue.iter().copied().collect();
            while let Some(id) = queue.pop_front() {
                selected[id] = true;
                for &linked in links.links(id) {
                    if visited.insert(linked) {
                        queue.push_back(linked);
                    }
                }
            }
        }
        TargetSelection::Projects(dirs) => {
            let canonicalize = crate::workspace_discovery_cache::canonicalize_or_original;
            for dir in dirs {
                if let Some(id) = links.project_of(&canonicalize(dir)) {
                    selected[id] = true;
                }
            }
        }
    }

    let mut edges: Vec<Vec<usize>> = vec![Vec::new(); project_count];
    let mut root_linked = false;
    for id in (0..project_count).filter(|&id| selected[id]) {
        edges[id] = links
            .links(id)
            .iter()
            .copied()
            .filter(|&linked| selected[linked])
            .collect();
        root_linked |= id != ROOT && edges[id].contains(&ROOT);
    }
    let mut dependents = vec![false; project_count];
    for linked in edges.iter().flatten() {
        dependents[*linked] = true;
    }
    let root_last = (everything
        || matches!(
            selection,
            TargetSelection::Focused { .. } | TargetSelection::FocusedActive
        ))
        && !root_linked;
    let root_links = if root_last {
        std::mem::take(&mut edges[ROOT])
    } else {
        Vec::new()
    };
    let ordered_members: Vec<usize> = (1..project_count)
        .chain((!root_last).then_some(ROOT))
        .filter(|&id| selected[id])
        .collect();
    let components = ordered_components(&ordered_members, &edges, |id| links.path(id));
    if components.iter().any(|component| component.len() > 1) {
        tracing::warn!(
            "workspace links are cyclic; installing each cycle's projects in path order"
        );
    }

    let package_of = |id: usize| match id.checked_sub(1) {
        None => &workspace.root_package,
        Some(member) => &workspace.members[member].package,
    };
    let mut targets = Vec::with_capacity(ordered_members.len() + usize::from(root_last));
    // The targets of the component each placed project belongs to: a
    // project linking a cycle waits for all of it, and links all of it.
    let mut component_range_by_id = vec![None::<(usize, usize)>; project_count];
    let mut target_index_by_id = vec![None::<usize>; project_count];
    for component in &components {
        let component_start = targets.len();
        for &id in component {
            let path = links.path(id).to_path_buf();
            let package = package_of(id);
            // A project waits for what it links (a cycle outside its own by
            // its last project), and for the project before it in the cycle.
            let mut linked_targets: Vec<(usize, usize)> = edges[id]
                .iter()
                .filter_map(|&linked| {
                    component_range_by_id[linked]
                        .or_else(|| target_index_by_id[linked].map(|index| (index, index)))
                })
                .collect();
            linked_targets.sort_unstable();
            linked_targets.dedup();
            let mut schedule_after: Vec<usize> = linked_targets
                .iter()
                .map(|&(_, end)| end)
                .chain((targets.len() > component_start).then(|| targets.len() - 1))
                .collect();
            schedule_after.sort_unstable();
            schedule_after.dedup();
            target_index_by_id[id] = Some(targets.len());
            targets.push(WorkspaceInstallTarget {
                name: match id.checked_sub(1) {
                    None => package
                        .name
                        .clone()
                        .unwrap_or_else(|| "(workspace root)".into()),
                    Some(member) => package
                        .name
                        .clone()
                        .unwrap_or_else(|| format!("unnamed-{member}")),
                },
                importer: workspace_lockfile::importer_key(&workspace.root, &path)?,
                kind: if id == ROOT { "root" } else { "member" },
                lifecycle: crate::commands::root_lifecycle::RootProjectLifecycle::from_package(
                    &path, package,
                ),
                dependency_count: package_install_dependency_count(package),
                has_registry_resolution_roots: package_has_registry_resolution_roots(
                    package,
                    workspace,
                    links.members(),
                ),
                resolve_ahead_eligible: package_allows_resolution_ahead(
                    package,
                    &workspace.root_package.catalogs,
                ),
                has_workspace_dependents: dependents[id],
                schedule_after,
                cycle_start: component_start,
                links: linked_targets,
                path,
            });
        }
        let component_end = targets.len() - 1;
        for &id in component {
            component_range_by_id[id] = Some((component_start, component_end));
        }
    }

    // Script-bearing targets stay sequential relative to each other so
    // their lifecycle scripts observe the same deterministic order the
    // one-at-a-time orchestration guaranteed.
    let mut last_script_target = None::<usize>;
    for (index, target) in targets.iter_mut().enumerate() {
        if !target.lifecycle.has_scripts() {
            continue;
        }
        if let Some(previous) = last_script_target
            && !target.schedule_after.contains(&previous)
        {
            target.schedule_after.push(previous);
        }
        last_script_target = Some(index);
    }

    if root_last {
        let schedule_after = (0..targets.len()).collect();
        let cycle_start = targets.len();
        let mut root_link_ranges: Vec<(usize, usize)> = root_links
            .iter()
            .filter_map(|&linked| component_range_by_id[linked])
            .collect();
        root_link_ranges.sort_unstable();
        root_link_ranges.dedup();
        targets.push(WorkspaceInstallTarget {
            name: workspace
                .root_package
                .name
                .clone()
                .unwrap_or_else(|| "(workspace root)".into()),
            importer: ".".to_string(),
            path: workspace.root.clone(),
            kind: "root",
            lifecycle: crate::commands::root_lifecycle::RootProjectLifecycle::from_package(
                &workspace.root,
                &workspace.root_package,
            ),
            dependency_count: package_install_dependency_count(&workspace.root_package),
            has_registry_resolution_roots: package_has_registry_resolution_roots(
                &workspace.root_package,
                workspace,
                links.members(),
            ),
            resolve_ahead_eligible: package_allows_resolution_ahead(
                &workspace.root_package,
                &workspace.root_package.catalogs,
            ),
            has_workspace_dependents: false,
            schedule_after,
            cycle_start,
            links: root_link_ranges,
        });
    }

    Ok(targets)
}

/// The strongly connected components of `nodes` under `edges` (indexed by
/// node; a node's edges are the nodes it links, all among `nodes`), each
/// after the components it links, ties kept in `nodes` order. A cycle's
/// nodes are in `path` order.
fn ordered_components<'p>(
    nodes: &[usize],
    edges: &[Vec<usize>],
    path: impl Fn(usize) -> &'p Path,
) -> Vec<Vec<usize>> {
    let components = strongly_connected_components(nodes, edges);
    let mut component_of = vec![usize::MAX; edges.len()];
    for (index, component) in components.iter().enumerate() {
        for &node in component {
            component_of[node] = index;
        }
    }
    let mut position = vec![usize::MAX; edges.len()];
    for (index, &node) in nodes.iter().enumerate() {
        position[node] = index;
    }
    let first_position: Vec<usize> = components
        .iter()
        .map(|component| {
            component
                .iter()
                .map(|&node| position[node])
                .min()
                .expect("components are never empty")
        })
        .collect();
    let mut remaining = vec![0usize; components.len()];
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); components.len()];
    for (index, component) in components.iter().enumerate() {
        let mut linked: Vec<usize> = component
            .iter()
            .flat_map(|&node| edges[node].iter().map(|&other| component_of[other]))
            .filter(|&other| other != index)
            .collect();
        linked.sort_unstable();
        linked.dedup();
        remaining[index] = linked.len();
        for other in linked {
            dependents[other].push(index);
        }
    }
    let mut ready: std::collections::BTreeSet<(usize, usize)> = (0..components.len())
        .filter(|&index| remaining[index] == 0)
        .map(|index| (first_position[index], index))
        .collect();
    let mut slots: Vec<Option<Vec<usize>>> = components.into_iter().map(Some).collect();
    let mut ordered = Vec::with_capacity(slots.len());
    while let Some((_, index)) = ready.pop_first() {
        let mut component = slots[index].take().expect("each component is ordered once");
        if component.len() > 1 {
            component.sort_by(|left, right| path(*left).cmp(path(*right)));
        }
        ordered.push(component);
        for &dependent in &dependents[index] {
            remaining[dependent] -= 1;
            if remaining[dependent] == 0 {
                ready.insert((first_position[dependent], dependent));
            }
        }
    }
    ordered
}

/// Tarjan's strongly connected components of `nodes` under `edges` (both
/// indexed by node), without recursion.
fn strongly_connected_components(nodes: &[usize], edges: &[Vec<usize>]) -> Vec<Vec<usize>> {
    const UNVISITED: usize = usize::MAX;
    let mut index_of = vec![UNVISITED; edges.len()];
    let mut low = vec![0usize; edges.len()];
    let mut on_stack = vec![false; edges.len()];
    let mut stack: Vec<usize> = Vec::with_capacity(nodes.len());
    let mut components = Vec::new();
    let mut next_index = 0usize;
    // Each frame is a node and how many of its edges it has followed.
    let mut frames: Vec<(usize, usize)> = Vec::new();
    for &start in nodes {
        if index_of[start] != UNVISITED {
            continue;
        }
        let mut descend = Some(start);
        loop {
            if let Some(node) = descend.take() {
                index_of[node] = next_index;
                low[node] = next_index;
                next_index += 1;
                stack.push(node);
                on_stack[node] = true;
                frames.push((node, 0));
            }
            let Some(frame) = frames.last_mut() else {
                break;
            };
            let node = frame.0;
            if let Some(&next) = edges[node].get(frame.1) {
                frame.1 += 1;
                if index_of[next] == UNVISITED {
                    descend = Some(next);
                } else if on_stack[next] {
                    low[node] = low[node].min(index_of[next]);
                }
                continue;
            }
            frames.pop();
            if let Some(&(parent, _)) = frames.last() {
                low[parent] = low[parent].min(low[node]);
            }
            if low[node] == index_of[node] {
                let mut component = Vec::new();
                loop {
                    let member = stack.pop().expect("the node is on the stack");
                    on_stack[member] = false;
                    component.push(member);
                    if member == node {
                        break;
                    }
                }
                components.push(component);
            }
        }
    }
    components
}

const TARGET_REPORT_FIELDS: &[&str] = &[
    "up_to_date",
    "no_dependencies",
    "count",
    "downloaded",
    "cached",
    "linked",
    "symlinked",
    "counts",
    "used_lockfile",
    "timing",
    "security",
    "audit_summary",
    "warnings",
    "warning_details",
];

#[allow(clippy::too_many_arguments)]
fn emit_workspace_install_report(
    workspace_root: &Path,
    outcomes: &[WorkspaceInstallOutcome],
    dependency_skills: &super::host::InstallDependencySkillsReport,
    audit_summary: Option<&super::host::InstallAuditSummary>,
    json_output: bool,
    emit_timing: bool,
    timing_detail_mode: TimingDetailMode,
    setup_timing: RecursiveSetupTiming,
    workspace_replay_prefetch: Option<super::timing::FetchOverlapStats>,
    active_focus: Option<&crate::workspace_focus::WorkspaceFocusEnvelope>,
    duration_ms: u64,
) {
    if json_output {
        let targets: Vec<serde_json::Value> = outcomes
            .iter()
            .map(|outcome| {
                let mut target = serde_json::json!({
                    "name": outcome.name,
                    "path": outcome.path.display().to_string(),
                    "kind": outcome.kind,
                    "status": "success",
                    "duration_ms": outcome.duration_ms,
                });
                if let Some(report) = &outcome.report {
                    for field in TARGET_REPORT_FIELDS {
                        if let Some(value) = report.get(field) {
                            if matches!(*field, "warnings" | "warning_details")
                                && value.as_array().is_some_and(Vec::is_empty)
                            {
                                continue;
                            }
                            target[*field] = if *field == "timing" {
                                recursive_target_timing(value)
                            } else {
                                value.clone()
                            };
                        }
                    }
                }
                target
            })
            .collect();
        let mut report = serde_json::json!({
            "schema_version": crate::json_contract::INSTALL_JSON_SCHEMA_VERSION,
            "success": true,
            "recursive": true,
            "workspace_root": workspace_root.display().to_string(),
            "duration_ms": duration_ms,
            "targets": targets,
            "summary": {
                "total": outcomes.len(),
                "succeeded": outcomes.len(),
                "failed": 0,
            },
        });
        if let Some(focus) = active_focus {
            report["focus"] = serde_json::to_value(focus).unwrap_or(serde_json::Value::Null);
        }
        if let Some(summary) = audit_summary {
            report["audit_summary"] = summary.to_json();
        }
        dependency_skills.attach_to_json(&mut report);
        super::lockfile_libc::attach_to_report(&mut report);
        lpm_cli_ui::oidc_warnings::attach_spent_by_the_firewall_warning(&mut report);
        super::report_capture::attach_security_warnings(&mut report);
        super::report_capture::attach_pending_structured_warnings(&mut report);
        attach_aggregate_telemetry(
            &mut report,
            duration_ms,
            emit_timing,
            timing_detail_mode,
            setup_timing,
        );
        if emit_timing && let Some(stats) = workspace_replay_prefetch {
            report["timing"]["workspace_replay_prefetch"] = workspace_replay_prefetch_json(stats);
        }
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        if let Some(focus) = active_focus {
            output::success(&format!(
                "Installed {} workspace package{} in {duration_ms}ms (focused on {} of {} members)",
                outcomes.len(),
                if outcomes.len() == 1 { "" } else { "s" },
                focus.member_count,
                focus.workspace_member_count,
            ));
        } else {
            output::success(&format!(
                "Installed {} workspace package{} in {duration_ms}ms",
                outcomes.len(),
                if outcomes.len() == 1 { "" } else { "s" },
            ));
        }
        if let Some(summary) = audit_summary {
            summary.print(true);
        }
        super::framework_hints::warn_if_workspace_next_cannot_read_global_store(
            workspace_root,
            outcomes.iter().map(|outcome| outcome.path.as_path()),
        );
        dependency_skills.print();
    }
}

/// The workspace replay prefetch's fetches, which no target reports: it
/// downloads and extracts the workspace's largest shared packages before
/// the targets reach them.
fn workspace_replay_prefetch_json(stats: super::timing::FetchOverlapStats) -> serde_json::Value {
    let mut json = stats.to_json();
    json["scope"] = serde_json::json!("recursive_command");
    json["kind"] = serde_json::json!("workspace_replay_prefetch");
    json
}

fn recursive_target_timing(source: &serde_json::Value) -> serde_json::Value {
    let mut timing = source.clone();
    attach_target_timing_semantics(&mut timing);
    timing["process_global_metrics"] = serde_json::json!({
        "scope": "recursive_command",
        "reported_at": "timing.process",
    });

    if let Some(resolve) = timing
        .get_mut("resolve")
        .and_then(serde_json::Value::as_object_mut)
    {
        for field in [
            "followup_rpc_ms",
            "followup_rpc_count",
            "walker_rpc_count",
            "escape_hatch_rpc_count",
            "parse_ndjson_ms",
            "metadata_http_versions",
        ] {
            resolve.remove(field);
        }
    }

    if let Some(detail) = timing
        .get_mut("detail")
        .and_then(serde_json::Value::as_object_mut)
    {
        detail.remove("metadata");
        if let Some(resolve) = detail
            .get_mut("resolve")
            .and_then(serde_json::Value::as_object_mut)
        {
            resolve.remove("metadata");
            resolve.remove("metadata_fetch");
            resolve.remove("policy");
            if let Some(scheduler) = resolve
                .get_mut("scheduler")
                .and_then(serde_json::Value::as_object_mut)
            {
                for field in [
                    "followup_rpc_ms",
                    "followup_rpc_count",
                    "walker_rpc_count",
                    "escape_hatch_rpc_count",
                ] {
                    scheduler.remove(field);
                }
            }
            if let Some(cpu) = resolve
                .get_mut("cpu")
                .and_then(serde_json::Value::as_object_mut)
            {
                cpu.remove("parse_ndjson_ms");
                cpu.remove("pubgrub_core_estimate_ms");
            }
        }
    }

    timing
}

fn recursive_process_timing(timing_detail_mode: TimingDetailMode) -> serde_json::Value {
    let registry = lpm_registry::timing::snapshot();
    let http_versions = lpm_registry::timing::snapshot_metadata_http_versions();
    let policy = lpm_resolver::profile::policy_summary();
    let mut process = serde_json::json!({
        "scope": "recursive_command",
        "registry": {
            "metadata_rpc_sum_ms": registry.metadata_rpc.as_millis(),
            "metadata_rpc_count": registry.metadata_rpc_count,
            "parse_ndjson_sum_ms": registry.parse_ndjson.as_millis(),
            "walker_rpc_count": registry.walker_rpc_count,
            "escape_hatch_rpc_count": registry.escape_hatch_rpc_count,
            "metadata_http_versions": {
                "http_09": http_versions.http_09,
                "http_10": http_versions.http_10,
                "http_11": http_versions.http_11,
                "http_2": http_versions.http_2,
                "http_3": http_versions.http_3,
                "unknown": http_versions.unknown,
            },
        },
        "resolver_policy": {
            "release_age": {
                "sum_ms": policy.release_age.elapsed.as_millis(),
                "checked_count": policy.release_age.checked_count,
                "rejected_count": policy.release_age.rejected_count,
                "missing_count": policy.release_age.missing_count,
            },
            "trust": {
                "sum_ms": policy.trust_policy.elapsed.as_millis(),
                "checked_count": policy.trust_policy.checked_count,
                "rejected_count": policy.trust_policy.rejected_count,
            },
        },
    });
    if timing_detail_mode.enabled() {
        let metadata = metadata_detail_snapshots();
        process["metadata"] = metadata_detail_json_from_snapshots(&metadata, timing_detail_mode);
    }
    if timing_detail_mode.trace() {
        let metadata_fetch = lpm_registry::timing::snapshot_metadata_fetch_detail();
        process["metadata_fetch"] =
            metadata_fetch_detail_json_from_snapshot(&metadata_fetch, timing_detail_mode);
    }
    process
}

/// Roll per-target counters and phase timings up to the envelope root.
/// Target phase values are work sums and can exceed command wall time.
fn attach_aggregate_telemetry(
    report: &mut serde_json::Value,
    wall_ms: u64,
    emit_timing: bool,
    timing_detail_mode: TimingDetailMode,
    setup_timing: RecursiveSetupTiming,
) {
    let Some(targets) = report.get("targets").and_then(serde_json::Value::as_array) else {
        return;
    };

    let sum = |field: &str| -> Option<u64> {
        let mut total = 0u64;
        let mut present = false;
        for target in targets {
            if let Some(value) = target.get(field).and_then(serde_json::Value::as_u64) {
                total = total.saturating_add(value);
                present = true;
            }
        }
        present.then_some(total)
    };
    let sum_count = |field: &str| -> u64 {
        targets
            .iter()
            .filter_map(|target| {
                target
                    .get("counts")
                    .and_then(|counts| counts.get(field))
                    .and_then(serde_json::Value::as_u64)
            })
            .fold(0u64, u64::saturating_add)
    };
    let counters: Vec<(&str, Option<u64>)> = vec![
        ("count", sum("count")),
        ("downloaded", sum("downloaded")),
        ("cached", sum("cached")),
        ("linked", sum("linked")),
    ];

    let all_up_to_date = !targets.is_empty()
        && targets.iter().all(|target| {
            target
                .get("up_to_date")
                .and_then(serde_json::Value::as_bool)
                == Some(true)
        });

    let timing_sum = |field: &str| -> u64 {
        targets
            .iter()
            .filter_map(|target| {
                target
                    .get("timing")
                    .and_then(|timing| timing.get(field))
                    .and_then(serde_json::Value::as_u64)
            })
            .fold(0u64, u64::saturating_add)
    };
    let workspace_union_sum = |field: &str| -> u64 {
        targets
            .iter()
            .filter_map(|target| {
                target
                    .get("timing")
                    .and_then(|timing| timing.get("resolve"))
                    .and_then(|resolve| resolve.get("workspace_union"))
                    .and_then(|union| union.get(field))
                    .and_then(serde_json::Value::as_u64)
            })
            .fold(0u64, u64::saturating_add)
    };
    let workspace_union_reason_sum = |field: &str| -> u64 {
        targets
            .iter()
            .filter_map(|target| {
                target
                    .get("timing")
                    .and_then(|timing| timing.get("resolve"))
                    .and_then(|resolve| resolve.get("workspace_union"))
                    .and_then(|union| union.get("isolated_importer_reasons"))
                    .and_then(|reasons| reasons.get(field))
                    .and_then(serde_json::Value::as_u64)
            })
            .fold(0u64, u64::saturating_add)
    };
    let workspace_union_expansion_capped = targets.iter().any(|target| {
        target
            .get("timing")
            .and_then(|timing| timing.get("resolve"))
            .and_then(|resolve| resolve.get("workspace_union"))
            .and_then(|union| union.get("expansion_capped"))
            .and_then(serde_json::Value::as_bool)
            == Some(true)
    });
    let waterfall_sum = |field: &str| -> u64 {
        targets
            .iter()
            .filter_map(|target| {
                target
                    .get("timing")
                    .and_then(|timing| timing.get("waterfall"))
                    .and_then(|waterfall| waterfall.get(field))
                    .and_then(serde_json::Value::as_u64)
            })
            .fold(0u64, u64::saturating_add)
    };
    let resolver_substage_sum = |field: &str| -> f64 {
        targets
            .iter()
            .filter_map(|target| {
                target
                    .get("timing")
                    .and_then(|timing| timing.get("detail"))
                    .and_then(|detail| detail.get("resolve"))
                    .and_then(|resolve| resolve.get("substages"))
                    .and_then(|substages| substages.get(field))
                    .and_then(serde_json::Value::as_f64)
            })
            .sum()
    };
    let resolve_ms = timing_sum("resolve_ms");
    let fetch_ms = timing_sum("fetch_ms");
    let link_ms = timing_sum("link_ms");
    let materialization_wait_ms = waterfall_sum("materialization_wait_ms");
    let commit_wait_ms = waterfall_sum("commit_wait_ms");
    let post_resolve_work_ms = waterfall_sum("post_resolve_work_ms");
    let resolver_substage_sums = timing_detail_mode.trace().then(|| {
        serde_json::json!({
            "scope": "recursive_command",
            "aggregation": "sum_of_resolver_pass_work",
            "work_is_cumulative": true,
            "tree_policy_ms": resolver_substage_sum("tree_policy_ms"),
            "policy_hydration_ms": resolver_substage_sum("policy_hydration_ms"),
            "manifest_wait_ms": resolver_substage_sum("manifest_wait_ms"),
            "edge_expansion_ms": resolver_substage_sum("edge_expansion_ms"),
            "graph_finalization_ms": resolver_substage_sum("graph_finalization_ms"),
        })
    });
    let workspace_union_timing = serde_json::json!({
        "scope": "recursive_command",
        "aggregation": "sum_of_union_groups",
        "importer_count": workspace_union_sum("importer_count"),
        "eligible_importer_count": workspace_union_sum("eligible_importer_count"),
        "projected_importer_count": workspace_union_sum("projected_importer_count"),
        "isolated_importer_count": workspace_union_sum("isolated_importer_count"),
        "expansion_pass_count": workspace_union_sum("expansion_pass_count"),
        "expansion_capped": workspace_union_expansion_capped,
        "isolated_importer_reasons": {
            "root_specifier_count": workspace_union_reason_sum("root_specifier_count"),
            "release_age_policy_count": workspace_union_reason_sum("release_age_policy_count"),
            "projection_count": workspace_union_reason_sum("projection_count"),
            "ambient_peer_cap_count": workspace_union_reason_sum("ambient_peer_cap_count"),
            "ambient_peer_stalled_count": workspace_union_reason_sum("ambient_peer_stalled_count"),
        },
    });
    let aggregate_counts = serde_json::json!({
        "scope": "recursive_command",
        "aggregation": "sum_of_target_observations",
        "work_is_cumulative": true,
        "resolved_package_row_count": sum_count("resolved_package_row_count"),
        "authoritative_fetch_candidate_count":
            sum_count("authoritative_fetch_candidate_count"),
        "store_reuse_observation_count": sum_count("store_reuse_observation_count"),
        "store_reuse_may_include_same_command_population": true,
        "linker_entry_created_count": sum_count("linker_entry_created_count"),
        "linker_entry_reused_count": sum_count("linker_entry_reused_count"),
        "project_root_symlink_created_count":
            sum_count("project_root_symlink_created_count"),
        "bin_link_created_count": sum_count("bin_link_created_count"),
    });

    for (field, value) in counters {
        if let Some(value) = value {
            report[field] = serde_json::json!(value);
        }
    }
    if all_up_to_date {
        report["up_to_date"] = serde_json::json!(true);
    }
    report["counts"] = aggregate_counts;
    if emit_timing {
        report["timing"] = serde_json::json!({
            "scope": "recursive_command",
            "work_is_cumulative": true,
            "phase_aggregation": "sum_of_target_wall_clock",
            "resolve_ms": resolve_ms,
            "fetch_ms": fetch_ms,
            "link_ms": link_ms,
            "total_ms": wall_ms,
            "setup": {
                "total_ms": setup_timing.total_ms,
                "discovery_ms": setup_timing.discovery_ms,
                "validation_ms": setup_timing.validation_ms,
                "lockfile_coordinator_ms": setup_timing.lockfile_coordinator_ms,
                "replay_check_ms": setup_timing.replay_check_ms,
            },
            "workspace_union": workspace_union_timing,
            "waterfall": {
                "total_ms": wall_ms,
            },
            "wait": {
                "aggregation": "sum_of_target_wall_clock",
                "target_materialization_sum_ms": materialization_wait_ms,
                "target_commit_sum_ms": commit_wait_ms,
            },
            "work": {
                "target_resolve_sum_ms": resolve_ms,
                "target_post_resolve_sum_ms": post_resolve_work_ms,
                "target_fetch_sum_ms": fetch_ms,
                "target_link_sum_ms": link_ms,
            },
            "process": recursive_process_timing(timing_detail_mode),
        });
        if let Some(resolver_substage_sums) = resolver_substage_sums {
            report["timing"]["work"]["resolver_substage_sums"] = resolver_substage_sums;
        }
    }
}

fn duration_ms(duration: std::time::Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_incomplete_project_state_rollback_joins_the_install_error_and_keeps_its_code() {
        let error = with_project_state_rollback_errors(
            LpmError::Lockfile("lpm.lock is out of date".into()),
            &[
                "failed to restore packages/a/package.json: denied".into(),
                "failed to remove rollback directory packages/b/.lpm/x: busy".into(),
            ],
        );

        assert_eq!(error.error_code(), "lockfile");
        assert_eq!(
            error.to_string(),
            "lockfile error: lpm.lock is out of date; workspace project-state rollback \
             incomplete: failed to restore packages/a/package.json: denied; failed to remove \
             rollback directory packages/b/.lpm/x: busy"
        );
    }

    #[test]
    fn a_complete_project_state_rollback_leaves_the_install_error_unchanged() {
        let error = with_project_state_rollback_errors(LpmError::ExitCode(130), &[]);

        assert!(matches!(error, LpmError::ExitCode(130)));
    }

    #[test]
    fn recursive_workspace_install_defaults_to_sequential_execution() {
        let _env = crate::test_env::ScopedEnv::update([(
            ENV_WORKSPACE_CONCURRENCY,
            None::<std::ffi::OsString>,
        )]);

        assert_eq!(
            resolve_workspace_install_concurrency(
                None,
                4,
                false,
                WORKSPACE_INSTALL_AUTOMATIC_MAX_CONCURRENCY,
            ),
            1,
        );
    }

    #[test]
    fn recursive_workspace_install_parallelizes_proven_lockfile_replays() {
        let _env = crate::test_env::ScopedEnv::update([(
            ENV_WORKSPACE_CONCURRENCY,
            None::<std::ffi::OsString>,
        )]);

        assert_eq!(
            automatic_workspace_install_concurrency(
                8,
                true,
                8,
                WORKSPACE_INSTALL_AUTOMATIC_MAX_CONCURRENCY,
            ),
            6,
        );
    }

    #[test]
    fn recursive_workspace_install_parallelizes_replay_when_targets_are_materialized() {
        let policy = AutomaticWorkspaceInstallPolicy {
            targets_need_materialization: false,
            lockfile_replay_ready: true,
            ..large_fresh_workspace_policy()
        };

        assert!(policy.parallel_replay());
    }

    #[test]
    fn recursive_workspace_install_parallelizes_large_safe_fresh_workspaces() {
        let policy = large_fresh_workspace_policy();

        assert!(policy.parallel_fresh());
        assert_eq!(
            automatic_workspace_install_concurrency(
                78,
                true,
                8,
                WORKSPACE_INSTALL_FRESH_MAX_CONCURRENCY,
            ),
            6,
        );
    }

    #[test]
    fn recursive_workspace_install_keeps_small_fresh_workspaces_sequential() {
        let policy = AutomaticWorkspaceInstallPolicy {
            target_count: 4,
            dependency_count: 0,
            ..large_fresh_workspace_policy()
        };

        assert!(!policy.parallel_fresh());
        assert_eq!(
            automatic_workspace_install_concurrency(
                4,
                false,
                8,
                WORKSPACE_INSTALL_FRESH_MAX_CONCURRENCY,
            ),
            1,
        );
    }

    #[test]
    fn recursive_workspace_install_parallelizes_smaller_dependency_heavy_workspaces() {
        let policy = AutomaticWorkspaceInstallPolicy {
            target_count: 30,
            dependency_count: 500,
            ..large_fresh_workspace_policy()
        };

        assert!(policy.parallel_fresh());
        assert_eq!(policy.fresh_concurrency(), 3);
    }

    #[test]
    fn recursive_workspace_install_keeps_large_dependency_free_workspaces_sequential() {
        let policy = AutomaticWorkspaceInstallPolicy {
            target_count: 240,
            dependency_count: 0,
            ..large_fresh_workspace_policy()
        };

        assert!(!policy.parallel_fresh());
        assert_eq!(policy.fresh_concurrency(), 1);
    }

    #[test]
    fn recursive_workspace_install_keeps_uncoordinated_fresh_workspaces_sequential() {
        let policy = AutomaticWorkspaceInstallPolicy {
            root_resolve_ahead_eligible: false,
            ..large_fresh_workspace_policy()
        };

        assert!(!policy.parallel_fresh());
    }

    /// A workspace at `root` with members named and depending as `members`
    /// say (`workspace:*` links), each scripted when its flag is set.
    fn workspace_of(root: &Path, members: &[(&str, &[&str], bool)]) -> lpm_workspace::Workspace {
        let members = members
            .iter()
            .map(|(name, links, scripted)| {
                let path = root.join("packages").join(name);
                std::fs::create_dir_all(&path).unwrap();
                let mut package = lpm_workspace::PackageJson {
                    name: Some((*name).to_string()),
                    version: Some("1.0.0".to_string()),
                    ..lpm_workspace::PackageJson::default()
                };
                for linked in *links {
                    package
                        .dependencies
                        .insert((*linked).to_string(), "workspace:*".to_string());
                }
                if *scripted {
                    package
                        .scripts
                        .insert("postinstall".to_string(), "node -e 0".to_string());
                }
                lpm_workspace::WorkspaceMember { path, package }
            })
            .collect();
        lpm_workspace::Workspace {
            root: root.to_path_buf(),
            root_package: lpm_workspace::PackageJson::default(),
            members,
            skipped_member_symlinks: Vec::new(),
        }
    }

    fn target_position(targets: &[WorkspaceInstallTarget], name: &str) -> usize {
        targets
            .iter()
            .position(|target| target.name == name)
            .unwrap()
    }

    #[test]
    fn a_project_linking_a_cycle_waits_for_all_of_it_and_each_cycle_project_for_what_it_links() {
        let directory = tempfile::tempdir().unwrap();
        // app -> cycle-a <-> cycle-b -> dep-d
        let workspace = workspace_of(
            directory.path(),
            &[
                ("app", &["cycle-a"], false),
                ("cycle-a", &["cycle-b"], false),
                ("cycle-b", &["cycle-a", "dep-d"], false),
                ("dep-d", &[], false),
            ],
        );

        let workspace = Arc::new(workspace);

        let targets =
            select_workspace_install_targets(&workspace, EVERYTHING, InstallOmitPolicy::default())
                .unwrap();

        let [app, cycle_a, cycle_b, dep_d] =
            ["app", "cycle-a", "cycle-b", "dep-d"].map(|name| target_position(&targets, name));
        assert!(dep_d < cycle_a && cycle_a < cycle_b && cycle_b < app);
        assert!(targets[cycle_a].schedule_after.is_empty());
        assert_eq!(targets[cycle_b].schedule_after, vec![dep_d, cycle_a]);
        assert_eq!(targets[app].schedule_after, vec![cycle_b]);
        assert_eq!(targets[app].links, vec![(cycle_a, cycle_b)]);
    }

    #[test]
    fn a_target_waits_only_for_the_scripted_targets_it_links() {
        let directory = tempfile::tempdir().unwrap();
        // app -> mid -> tool (scripted); other links nothing.
        let workspace = workspace_of(
            directory.path(),
            &[
                ("app", &["mid"], false),
                ("mid", &["tool"], false),
                ("other", &[], false),
                ("tool", &[], true),
            ],
        );
        let workspace = Arc::new(workspace);
        let targets =
            select_workspace_install_targets(&workspace, EVERYTHING, InstallOmitPolicy::default())
                .unwrap();

        let waits = targets_waiting_for_scripts(&workspace, &targets);

        for (name, waiting) in [
            ("app", false),
            ("mid", true),
            ("other", false),
            ("tool", false),
        ] {
            assert_eq!(
                waits[target_position(&targets, name)].waits(),
                waiting,
                "{name}"
            );
        }
    }

    #[test]
    fn only_the_projects_of_a_cycle_that_link_a_scripted_target_wait_for_it() {
        let directory = tempfile::tempdir().unwrap();
        // app -> cycle-a <-> cycle-b -> tool (scripted)
        let workspace = workspace_of(
            directory.path(),
            &[
                ("app", &["cycle-a"], false),
                ("cycle-a", &["cycle-b"], false),
                ("cycle-b", &["cycle-a", "tool"], false),
                ("tool", &[], true),
            ],
        );
        let workspace = Arc::new(workspace);
        let targets =
            select_workspace_install_targets(&workspace, EVERYTHING, InstallOmitPolicy::default())
                .unwrap();

        let waits = targets_waiting_for_scripts(&workspace, &targets);

        for (name, waiting) in [
            ("app", false),
            ("cycle-a", false),
            ("cycle-b", true),
            ("tool", false),
        ] {
            assert_eq!(
                waits[target_position(&targets, name)].waits(),
                waiting,
                "{name}"
            );
        }
        let [cycle_b, tool] = ["cycle-b", "tool"].map(|name| target_position(&targets, name));
        assert!(targets[cycle_b].schedule_after.contains(&tool));
    }

    #[test]
    fn a_target_waits_for_a_scripted_project_anywhere_in_a_cycle_it_links() {
        let directory = tempfile::tempdir().unwrap();
        // app -> cycle-a (scripted) <-> cycle-b
        let workspace = workspace_of(
            directory.path(),
            &[
                ("app", &["cycle-a"], false),
                ("cycle-a", &["cycle-b"], true),
                ("cycle-b", &["cycle-a"], false),
            ],
        );
        let workspace = Arc::new(workspace);
        let targets =
            select_workspace_install_targets(&workspace, EVERYTHING, InstallOmitPolicy::default())
                .unwrap();

        let app = target_position(&targets, "app");
        let [cycle_a, cycle_b] = ["cycle-a", "cycle-b"].map(|name| target_position(&targets, name));
        assert_eq!(
            cycle_a + 1,
            cycle_b,
            "the scripted project starts the cycle"
        );
        assert_eq!(targets[app].links, vec![(cycle_a, cycle_b)]);
        assert!(targets_waiting_for_scripts(&workspace, &targets)[app].waits());
    }

    #[test]
    fn hooks_wait_until_everything_their_project_links_has_installed_at_any_depth() {
        let directory = tempfile::tempdir().unwrap();
        // consumer (scripted) -> bridge -> mid -> tool (scripted)
        let workspace = workspace_of(
            directory.path(),
            &[
                ("bridge", &["mid"], false),
                ("consumer", &["bridge"], true),
                ("mid", &["tool"], false),
                ("tool", &[], true),
            ],
        );
        let targets = select_workspace_install_targets(
            &Arc::new(workspace),
            EVERYTHING,
            InstallOmitPolicy::default(),
        )
        .unwrap();
        let [bridge, consumer, mid, tool] =
            ["bridge", "consumer", "mid", "tool"].map(|name| target_position(&targets, name));
        let mut cycles = TargetCycles::new(&targets);

        cycles.finish(tool);
        cycles.finish(bridge);
        assert!(
            !cycles.links_settled(consumer),
            "bridge finished before the mid it links"
        );
        cycles.finish(mid);
        assert!(cycles.links_settled(consumer));
    }

    #[test]
    fn a_cycle_project_waits_for_the_earlier_scripted_project_of_its_cycle_it_links() {
        let directory = tempfile::tempdir().unwrap();
        // cycle-a (scripted) -> cycle-b -> cycle-c -> cycle-a
        let workspace = workspace_of(
            directory.path(),
            &[
                ("cycle-a", &["cycle-b"], true),
                ("cycle-b", &["cycle-c"], false),
                ("cycle-c", &["cycle-a"], false),
            ],
        );
        let workspace = Arc::new(workspace);
        let targets =
            select_workspace_install_targets(&workspace, EVERYTHING, InstallOmitPolicy::default())
                .unwrap();
        let [a, b, c] =
            ["cycle-a", "cycle-b", "cycle-c"].map(|name| target_position(&targets, name));

        let waits = targets_waiting_for_scripts(&workspace, &targets);

        assert!(!waits[b].waits() && waits[c].waits());
        assert!(targets[c].schedule_after.contains(&a));
    }

    #[test]
    fn what_finishes_out_of_order_counts_once_the_targets_before_it_have() {
        let directory = tempfile::tempdir().unwrap();
        // app -> cycle-a <-> cycle-b <-> cycle-c
        let workspace = workspace_of(
            directory.path(),
            &[
                ("app", &["cycle-a"], false),
                ("cycle-a", &["cycle-b"], false),
                ("cycle-b", &["cycle-c"], false),
                ("cycle-c", &["cycle-a"], false),
            ],
        );
        let targets = select_workspace_install_targets(
            &Arc::new(workspace),
            EVERYTHING,
            InstallOmitPolicy::default(),
        )
        .unwrap();
        let [app, a, b, c] =
            ["app", "cycle-a", "cycle-b", "cycle-c"].map(|name| target_position(&targets, name));
        let mut cycles = TargetCycles::new(&targets);

        cycles.finish(b);
        assert!(
            !cycles.earlier_in_cycle_finished(c),
            "cycle-a is still running"
        );
        assert!(!cycles.links_finished(&targets[app]));
        cycles.finish(a);
        assert!(cycles.earlier_in_cycle_finished(c));
        assert!(
            !cycles.links_finished(&targets[app]),
            "cycle-c is still running"
        );
        cycles.finish(c);
        assert!(cycles.links_finished(&targets[app]));
    }

    #[test]
    fn a_large_cycle_records_each_projects_own_links() {
        let directory = tempfile::tempdir().unwrap();
        let names: Vec<String> = (0..400).map(|n| format!("m{n:03}")).collect();
        let links: Vec<[&str; 1]> = (0..400).map(|n| [names[(n + 1) % 400].as_str()]).collect();
        let members: Vec<(&str, &[&str], bool)> = (0..400)
            .map(|n| (names[n].as_str(), &links[n][..], false))
            .collect();
        let workspace = workspace_of(directory.path(), &members);
        let targets = select_workspace_install_targets(
            &Arc::new(workspace),
            EVERYTHING,
            InstallOmitPolicy::default(),
        )
        .unwrap();

        let recorded: usize = targets.iter().map(|target| target.links.len()).sum();
        assert!(recorded <= 400, "{recorded} links recorded for 400 edges");
    }

    #[test]
    fn a_replay_starts_the_scripted_targets_an_awaited_one_waits_for_first() {
        let directory = tempfile::tempdir().unwrap();
        let workspace = workspace_of(
            directory.path(),
            &[
                ("app", &["tool-b"], false),
                ("big", &[], false),
                ("tool-a", &[], true),
                ("tool-b", &[], true),
            ],
        );
        let workspace = Arc::new(workspace);
        let targets =
            select_workspace_install_targets(&workspace, EVERYTHING, InstallOmitPolicy::default())
                .unwrap();
        let [app, big, tool_a, tool_b] =
            ["app", "big", "tool-a", "tool-b"].map(|name| target_position(&targets, name));
        assert!(targets[tool_b].schedule_after.contains(&tool_a));
        let mut counts = vec![0; targets.len()];
        counts[app] = 40;
        counts[big] = 900;

        let order = workspace_target_scheduling_order(
            &targets,
            &targets_waiting_for_scripts(&workspace, &targets)
                .iter()
                .map(|wait| wait.waits())
                .collect::<Vec<_>>(),
            false,
            Some(&counts),
        );

        assert_eq!(&order[..2], &[tool_a, tool_b]);
    }

    #[test]
    fn a_replay_launches_a_scripted_target_others_wait_for_first() {
        let directory = tempfile::tempdir().unwrap();
        let workspace = workspace_of(
            directory.path(),
            &[
                ("app", &["tool"], false),
                ("big", &[], false),
                ("tool", &[], true),
            ],
        );
        let workspace = Arc::new(workspace);
        let targets =
            select_workspace_install_targets(&workspace, EVERYTHING, InstallOmitPolicy::default())
                .unwrap();
        let [app, big, tool] = ["app", "big", "tool"].map(|name| target_position(&targets, name));
        let root = targets
            .iter()
            .position(|target| target.kind == "root")
            .unwrap();
        let mut counts = vec![0; targets.len()];
        counts[app] = 40;
        counts[big] = 900;
        counts[tool] = 3;

        assert_eq!(
            workspace_target_scheduling_order(
                &targets,
                &targets_waiting_for_scripts(&workspace, &targets)
                    .iter()
                    .map(|wait| wait.waits())
                    .collect::<Vec<_>>(),
                false,
                Some(&counts)
            ),
            vec![tool, big, app, root],
        );
    }

    #[test]
    fn a_root_linking_a_scripted_member_defers_its_bins_unless_it_has_hooks_members_wait_for() {
        for (case, scripted_root, member_links_root, defers) in [
            ("a root-last root without hooks", false, false, true),
            ("a root-last root with hooks", true, false, true),
            ("a linked root without hooks", false, true, true),
            ("a linked root with hooks", true, true, false),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let app_links: &[&str] = if member_links_root { &["root"] } else { &[] };
            let mut workspace = workspace_of(
                directory.path(),
                &[("app", app_links, false), ("tool", &[], true)],
            );
            workspace.root_package.name = Some("root".to_string());
            workspace.root_package.version = Some("1.0.0".to_string());
            workspace
                .root_package
                .dev_dependencies
                .insert("tool".to_string(), "workspace:*".to_string());
            if scripted_root {
                workspace
                    .root_package
                    .scripts
                    .insert("postinstall".to_string(), "node -e 0".to_string());
            }
            let workspace = Arc::new(workspace);
            let targets = select_workspace_install_targets(
                &workspace,
                EVERYTHING,
                InstallOmitPolicy::default(),
            )
            .unwrap();
            let root = targets
                .iter()
                .position(|target| target.kind == "root")
                .unwrap();

            let wait = targets_waiting_for_scripts(&workspace, &targets)[root];
            assert!(wait.waits(), "{case}");
            assert_eq!(
                root_defers_member_bins(&targets[root], wait),
                defers,
                "{case}"
            );
        }
    }

    /// Writes the manifests of `workspace` (made by [`workspace_of`]) where
    /// they belong, `root_extra` added to the root's.
    fn write_manifests(workspace: &lpm_workspace::Workspace, root_extra: &str) {
        std::fs::write(
            workspace.root.join("package.json"),
            format!(r#"{{ "name": "root", "version": "1.0.0", "workspaces": ["packages/*"]{root_extra} }}"#),
        )
        .unwrap();
        for member in &workspace.members {
            let dependencies: Vec<String> = member
                .package
                .dependencies
                .keys()
                .map(|name| format!(r#""{name}": "workspace:*""#))
                .collect();
            let scripts = if member.package.scripts.is_empty() {
                ""
            } else {
                r#", "scripts": { "postinstall": "node -e 0" }"#
            };
            std::fs::write(
                member.path.join("package.json"),
                format!(
                    r#"{{ "name": "{}", "version": "1.0.0", "dependencies": {{ {} }}{scripts} }}"#,
                    member.package.name.as_deref().unwrap(),
                    dependencies.join(", ")
                ),
            )
            .unwrap();
        }
    }

    #[test]
    fn a_root_copying_only_unscripted_members_still_defers_its_bins() {
        let _store = crate::test_env::ScopedEnv::set([("LPM_STORE_VERSION", "v2".into())]);
        let directory = tempfile::tempdir().unwrap();
        let mut workspace = workspace_of(
            directory.path(),
            &[("tool", &[], true), ("util", &[], false)],
        );
        workspace.root_package.name = Some("root".to_string());
        workspace.root_package.version = Some("1.0.0".to_string());
        for (field, name) in [("devDependencies", "tool"), ("dependencies", "util")] {
            let deps = if field == "dependencies" {
                &mut workspace.root_package.dependencies
            } else {
                &mut workspace.root_package.dev_dependencies
            };
            deps.insert(name.to_string(), "workspace:*".to_string());
        }
        workspace.root_package.dependencies_meta.insert(
            "util".to_string(),
            lpm_workspace::DependencyMeta { injected: true },
        );
        write_manifests(
            &workspace,
            r#", "dependencies": { "util": "workspace:*" }, "devDependencies": { "tool": "workspace:*" }, "dependenciesMeta": { "util": { "injected": true } }"#,
        );
        let workspace = Arc::new(workspace);
        let targets =
            select_workspace_install_targets(&workspace, EVERYTHING, InstallOmitPolicy::default())
                .unwrap();
        let root = targets
            .iter()
            .position(|target| target.kind == "root")
            .unwrap();

        let wait = targets_waiting_for_scripts(&workspace, &targets)[root];
        assert!(wait.waits());
        assert!(
            root_defers_member_bins(&targets[root], wait),
            "the root's copy of util holds nothing tool's scripts build"
        );
    }

    #[tokio::test]
    async fn recursive_install_never_reopens_a_plain_lockfile_for_migration_checks() {
        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", home.path().as_os_str().to_owned()),
            ("HOME", home.path().as_os_str().to_owned()),
            (
                "NPM_CONFIG_USERCONFIG",
                home.path().join(".npmrc").into_os_string(),
            ),
        ]);
        let dir = tempfile::tempdir().unwrap();
        let workspace = workspace_of(dir.path(), &[("a", &[], false), ("b", &["a"], false)]);
        write_manifests(&workspace, "");
        let client = RegistryClient::new();
        let options = RecursiveInstallOptions {
            force: true,
            emit_summary: false,
            json_output: false,
            ..test_options()
        };
        run_selected_workspace_install(
            &client,
            dir.path(),
            EVERYTHING,
            false,
            options.clone(),
            Instant::now(),
        )
        .await
        .unwrap()
        .into_result(lpm_common::PoolAttributionRetry::ProjectInstall)
        .unwrap();
        assert!(dir.path().join("lpm.lock").is_file());
        let before = locked_integrity::DETECTIONS.get();
        run_selected_workspace_install(
            &client,
            dir.path(),
            EVERYTHING,
            false,
            options,
            Instant::now(),
        )
        .await
        .unwrap()
        .into_result(lpm_common::PoolAttributionRetry::ProjectInstall)
        .unwrap();
        assert_eq!(locked_integrity::DETECTIONS.get() - before, 0);
    }

    #[test]
    fn deciding_which_targets_wait_for_scripts_uses_the_workspace_already_discovered() {
        let _store = crate::test_env::ScopedEnv::set([("LPM_STORE_VERSION", "v2".into())]);
        let directory = tempfile::tempdir().unwrap();
        let names: Vec<String> = (0..12).map(|index| format!("member-{index:02}")).collect();
        let mut members: Vec<(&str, &[&str], bool)> = names
            .iter()
            .map(|name| (name.as_str(), &[][..], false))
            .collect();
        members.push(("tool", &[], true));
        let workspace = workspace_of(directory.path(), &members);
        write_manifests(&workspace, "");
        let workspace = Arc::new(workspace);
        let targets =
            select_workspace_install_targets(&workspace, EVERYTHING, InstallOmitPolicy::default())
                .unwrap();

        let before = crate::workspace_discovery_cache::unscoped_discoveries();
        let _ = targets_waiting_for_scripts(&workspace, &targets);
        assert_eq!(
            crate::workspace_discovery_cache::unscoped_discoveries() - before,
            0,
            "no target's decision discovers the workspace from disk again"
        );
    }

    fn component_order(nodes: &[usize], edges: &[Vec<usize>]) -> Vec<Vec<usize>> {
        let paths: Vec<PathBuf> = (0..edges.len())
            .map(|node| PathBuf::from(format!("/ws/{}", char::from(b'z' - node as u8))))
            .collect();
        ordered_components(nodes, edges, |node| paths[node].as_path())
    }

    #[test]
    fn an_unrelated_cycle_keeps_the_order_of_the_links_outside_it() {
        // 1 links 2; 3 and 4 link each other.
        let edges = vec![vec![], vec![2], vec![], vec![4], vec![3]];
        assert_eq!(
            component_order(&[1, 2, 3, 4], &edges),
            vec![vec![2], vec![1], vec![4, 3]],
        );
    }

    #[test]
    fn a_cycle_installs_after_what_it_links_and_before_what_links_it() {
        // 1 links the cycle {2, 3}, which links 4.
        let edges = vec![vec![], vec![2], vec![3], vec![2, 4], vec![]];
        assert_eq!(
            component_order(&[1, 2, 3, 4], &edges),
            vec![vec![4], vec![3, 2], vec![1]],
        );
    }

    #[test]
    fn unlinked_projects_keep_their_given_order() {
        let edges = vec![vec![], vec![], vec![], vec![]];
        assert_eq!(
            component_order(&[3, 1, 2], &edges),
            vec![vec![3], vec![1], vec![2]],
        );
    }

    #[test]
    fn recursive_workspace_install_keeps_non_union_scripted_leaf_parallel() {
        let directory = tempfile::tempdir().unwrap();
        let workspace = workspace_with_scripted_member(directory.path(), false);
        let workspace = Arc::new(workspace);
        let targets =
            select_workspace_install_targets(&workspace, EVERYTHING, InstallOmitPolicy::default())
                .unwrap();
        let policy = large_fresh_workspace_policy();

        assert_eq!(
            (
                scripted_local_source_provider_roots(&targets).is_empty(),
                policy.parallel_fresh(),
            ),
            (true, true),
        );
    }

    #[test]
    fn recursive_workspace_scripted_provider_disables_sharing_for_its_source_root() {
        let directory = tempfile::tempdir().unwrap();
        let workspace = workspace_with_scripted_member(directory.path(), true);
        let workspace = Arc::new(workspace);
        let targets =
            select_workspace_install_targets(&workspace, EVERYTHING, InstallOmitPolicy::default())
                .unwrap();

        assert_eq!(
            scripted_local_source_provider_roots(&targets),
            vec![
                directory
                    .path()
                    .join("packages/provider")
                    .canonicalize()
                    .unwrap()
            ],
        );
    }

    #[test]
    fn recursive_workspace_install_allows_parallel_members_before_scripted_root() {
        let package = replay_ready_package();
        let mut scripted_root_package = package.clone();
        scripted_root_package
            .scripts
            .insert("prepare".to_string(), "node prepare.js".to_string());
        let member = workspace_target("member", "member", &package);
        let root = workspace_target("root", "root", &scripted_root_package);
        let targets = [member, root];
        let policy = large_fresh_workspace_policy();
        // Nothing in it injects a member.
        let workspace = Arc::new(lpm_workspace::Workspace {
            root: PathBuf::from("/ws"),
            root_package: lpm_workspace::PackageJson::default(),
            members: Vec::new(),
            skipped_member_symlinks: Vec::new(),
        });

        assert!(policy.parallel_fresh());
        assert_eq!(
            workspace_target_scheduling_order(
                &targets,
                &targets_waiting_for_scripts(&workspace, &targets)
                    .iter()
                    .map(|wait| wait.waits())
                    .collect::<Vec<_>>(),
                false,
                None
            ),
            vec![0, 1]
        );
    }

    #[test]
    fn recursive_workspace_scripted_root_does_not_disable_union_resolution_for_eligible_members() {
        let mut root_package = replay_ready_package();
        root_package
            .scripts
            .insert("prepare".to_string(), "node prepare.js".to_string());
        let root = workspace_target("root", "root", &root_package);

        assert!(!root_requires_serialized_provider_resolution(&root, false));
    }

    #[test]
    fn recursive_workspace_scriptless_nonparticipant_root_keeps_serialized_provider_resolution() {
        let root = workspace_target("root", "root", &replay_ready_package());

        assert!(root_requires_serialized_provider_resolution(&root, false));
        assert!(!root_requires_serialized_provider_resolution(&root, true));
    }

    #[test]
    fn recursive_workspace_install_keeps_offline_and_forced_fresh_workspaces_sequential() {
        let offline = AutomaticWorkspaceInstallPolicy {
            offline: true,
            ..large_fresh_workspace_policy()
        };
        let forced = AutomaticWorkspaceInstallPolicy {
            force: true,
            ..large_fresh_workspace_policy()
        };

        assert!(!offline.parallel_fresh());
        assert!(!forced.parallel_fresh());
    }

    #[test]
    fn recursive_workspace_install_bounds_fresh_resolution_parallelism() {
        assert_eq!(automatic_workspace_resolution_concurrency(8, 8), 6);
        assert_eq!(automatic_workspace_resolution_concurrency(2, 8), 2);
        assert_eq!(automatic_workspace_resolution_concurrency(8, 1), 1);
    }

    #[test]
    fn recursive_workspace_install_starts_root_resolution_first_without_reordering_commits() {
        let package = replay_ready_package();
        let member_a = workspace_target("member-a", "member", &package);
        let member_b = workspace_target("member-b", "member", &package);
        let root = workspace_target("root", "root", &package);

        assert_eq!(
            workspace_target_scheduling_order(&[member_a, member_b, root], &[false; 3], true, None),
            vec![2, 0, 1],
        );
    }

    #[test]
    fn recursive_workspace_replay_schedules_largest_scriptless_targets_first() {
        let package = replay_ready_package();
        let mut scripted_package = replay_ready_package();
        scripted_package
            .scripts
            .insert("postinstall".to_string(), "node postinstall.js".to_string());
        let tiny_lib = workspace_target("tiny", "member", &package);
        let medium_lib = workspace_target("medium", "member", &package);
        let scripted_app = workspace_target("scripted", "member", &scripted_package);
        let huge_app = workspace_target("huge", "member", &package);
        let targets = [tiny_lib, medium_lib, scripted_app, huge_app];

        assert_eq!(
            workspace_target_scheduling_order(
                &targets,
                &[false; 4],
                false,
                Some(&[25, 350, 900, 1012])
            ),
            vec![3, 1, 0, 2],
        );
    }

    #[test]
    fn recursive_workspace_resolution_accepts_registry_alias_and_workspace_specifiers() {
        for specifier in [
            "^1.2.3",
            "latest",
            "npm:lodash@^4.17.0",
            "jsr:@std/path@^1.0.0",
            "workspace:*",
        ] {
            assert!(
                dependency_specifier_allows_resolution_ahead(specifier),
                "{specifier} should be eligible for resolve-ahead"
            );
        }
    }

    #[test]
    fn recursive_workspace_resolution_rejects_source_and_malformed_specifiers() {
        for specifier in [
            "file:../local-package",
            "link:../local-package",
            "git+https://github.com/example/package.git",
            "github:example/package",
            "https://example.com/package.tgz",
            "unsupported:package",
        ] {
            assert!(
                !dependency_specifier_allows_resolution_ahead(specifier),
                "{specifier} must stay on the dependency-ordered path"
            );
        }
    }

    #[test]
    fn recursive_workspace_resolution_rejects_catalog_entry_resolving_to_local_source() {
        let mut package = lpm_workspace::PackageJson::default();
        package
            .dependencies
            .insert("local-package".to_string(), "catalog:".to_string());
        package.catalogs.insert(
            "default".to_string(),
            HashMap::from([(
                "local-package".to_string(),
                "file:../local-package".to_string(),
            )]),
        );

        assert!(!package_allows_resolution_ahead(
            &package,
            &package.catalogs,
        ));
    }

    #[test]
    fn recursive_workspace_install_caps_automatic_parallelism_by_target_count() {
        assert_eq!(
            automatic_workspace_install_concurrency(
                2,
                true,
                8,
                WORKSPACE_INSTALL_FRESH_MAX_CONCURRENCY,
            ),
            2,
        );
    }

    #[test]
    fn recursive_workspace_install_keeps_automatic_parallelism_within_available_cpus() {
        assert_eq!(
            automatic_workspace_install_concurrency(
                8,
                true,
                2,
                WORKSPACE_INSTALL_FRESH_MAX_CONCURRENCY,
            ),
            2,
        );
    }

    #[test]
    fn recursive_workspace_install_cli_concurrency_overrides_automatic_policy() {
        let _env = crate::test_env::ScopedEnv::update([(
            ENV_WORKSPACE_CONCURRENCY,
            Some(std::ffi::OsString::from("2")),
        )]);

        assert_eq!(
            resolve_workspace_install_concurrency(
                NonZeroUsize::new(3),
                8,
                false,
                WORKSPACE_INSTALL_FRESH_MAX_CONCURRENCY,
            ),
            3,
        );
    }

    #[test]
    fn recursive_workspace_install_env_concurrency_overrides_automatic_policy() {
        let _env = crate::test_env::ScopedEnv::update([(
            ENV_WORKSPACE_CONCURRENCY,
            Some(std::ffi::OsString::from("3")),
        )]);

        assert_eq!(
            resolve_workspace_install_concurrency(
                None,
                8,
                false,
                WORKSPACE_INSTALL_FRESH_MAX_CONCURRENCY,
            ),
            3,
        );
    }

    #[test]
    fn recursive_workspace_install_rejects_missing_lockfile_for_automatic_parallelism() {
        let directory = tempfile::tempdir().expect("create workspace temp directory");
        let coordinator =
            workspace_lockfile::WorkspaceLockfileCoordinator::new(directory.path(), &[])
                .expect("initialize workspace lockfile coordinator");

        assert!(coordinator.projection(".").is_err());
    }

    #[test]
    fn recursive_workspace_install_rejects_malformed_lockfile_for_automatic_parallelism() {
        let directory = tempfile::tempdir().expect("create workspace temp directory");
        std::fs::write(
            directory.path().join(lpm_lockfile::LOCKFILE_NAME),
            "not a lockfile\n",
        )
        .expect("write malformed lockfile");

        assert!(
            workspace_lockfile::WorkspaceLockfileCoordinator::new(directory.path(), &[]).is_err()
        );
    }

    #[test]
    fn recursive_workspace_install_rejects_stale_importer_for_automatic_parallelism() {
        let lpm_home = tempfile::tempdir().expect("create isolated LPM_HOME");
        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(lpm_home.path().as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", Some(std::ffi::OsString::from("file"))),
            ("LPM_SECURITY_POLICY_PATH", None),
            ("LPM_VERIFY_REGISTRY_SIGNATURES", None),
            ("LPM_PROVENANCE_ENFORCE", None),
        ]);
        let directory = tempfile::tempdir().expect("create workspace temp directory");
        let package = replay_ready_package();
        let workspace = replay_ready_workspace(directory.path(), package.clone());
        write_replay_ready_lockfile(
            directory.path(),
            &package,
            "^4.16.0",
            lpm_common::NPM_REGISTRY_URL,
        );
        let lockfile = read_replay_ready_lockfile(directory.path());
        let packages = lockfile.packages.iter().collect::<Vec<_>>();

        let root_route_table = RouteTable::from_env_and_filesystem(directory.path()).unwrap();
        let resolution_mode_base =
            crate::resolution_mode_config::WorkspaceResolutionModeBase::load(
                directory.path(),
                Some(&package),
                None,
                None,
            )
            .unwrap();
        let dedupe_policy_batch =
            super::setup::WorkspaceDedupePolicyBatch::load(Some(directory.path()));
        assert!(!target_lockfile_is_replay_ready(
            ReplayReadinessContext {
                client: &RegistryClient::new(),
                workspace: &workspace,
                members: &workspace::WorkspaceMemberIndex::new(
                    workspace::all_workspace_members(Some(&workspace)).unwrap(),
                ),
                global_auto_install_peers: None,
                resolution_mode_base: &resolution_mode_base,
                dedupe_policy_batch: &dedupe_policy_batch,
                root_provider_fingerprint: None,
                root_route_table: &root_route_table,
            },
            directory.path(),
            &package,
            &lockfile,
            &packages,
        ));
    }

    #[test]
    fn recursive_workspace_install_accepts_current_lockfile_for_automatic_parallelism() {
        let lpm_home = tempfile::tempdir().expect("create isolated LPM_HOME");
        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(lpm_home.path().as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", Some(std::ffi::OsString::from("file"))),
            ("LPM_SECURITY_POLICY_PATH", None),
            ("LPM_VERIFY_REGISTRY_SIGNATURES", None),
            ("LPM_PROVENANCE_ENFORCE", None),
        ]);
        let directory = tempfile::tempdir().expect("create workspace temp directory");
        let package = replay_ready_package();
        let workspace = replay_ready_workspace(directory.path(), package.clone());
        write_replay_ready_lockfile(
            directory.path(),
            &package,
            "^4.17.0",
            lpm_common::NPM_REGISTRY_URL,
        );
        let lockfile = read_replay_ready_lockfile(directory.path());
        let packages = lockfile.packages.iter().collect::<Vec<_>>();
        let root_route_table = RouteTable::from_env_and_filesystem(directory.path()).unwrap();
        let resolution_mode_base =
            crate::resolution_mode_config::WorkspaceResolutionModeBase::load(
                directory.path(),
                Some(&package),
                None,
                None,
            )
            .unwrap();
        let dedupe_policy_batch =
            super::setup::WorkspaceDedupePolicyBatch::load(Some(directory.path()));

        assert!(target_lockfile_is_replay_ready(
            ReplayReadinessContext {
                client: &RegistryClient::new(),
                workspace: &workspace,
                members: &workspace::WorkspaceMemberIndex::new(
                    workspace::all_workspace_members(Some(&workspace)).unwrap(),
                ),
                global_auto_install_peers: None,
                resolution_mode_base: &resolution_mode_base,
                dedupe_policy_batch: &dedupe_policy_batch,
                root_provider_fingerprint: None,
                root_route_table: &root_route_table,
            },
            directory.path(),
            &package,
            &lockfile,
            &packages,
        ));
    }

    #[test]
    fn recursive_workspace_replay_readiness_matches_sources_against_the_command_registry() {
        let lpm_home = tempfile::tempdir().expect("create isolated LPM_HOME");
        let directory = tempfile::tempdir().expect("create workspace temp directory");
        let empty_npmrc = directory.path().join("empty.npmrc");
        std::fs::write(&empty_npmrc, "").expect("write empty npmrc");
        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(lpm_home.path().as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", Some(std::ffi::OsString::from("file"))),
            ("LPM_SECURITY_POLICY_PATH", None),
            ("LPM_VERIFY_REGISTRY_SIGNATURES", None),
            ("LPM_PROVENANCE_ENFORCE", None),
            (
                "NPM_CONFIG_USERCONFIG",
                Some(empty_npmrc.clone().into_os_string()),
            ),
            (
                "NPM_CONFIG_GLOBALCONFIG",
                Some(empty_npmrc.into_os_string()),
            ),
            ("LPM_NPM_ROUTE", None),
        ]);
        let package = replay_ready_package();
        let workspace = replay_ready_workspace(directory.path(), package.clone());
        let mirror = "https://npm-mirror.example";
        write_replay_ready_lockfile(directory.path(), &package, "^4.17.0", mirror);
        let lockfile = read_replay_ready_lockfile(directory.path());
        let packages = lockfile.packages.iter().collect::<Vec<_>>();
        let root_route_table = RouteTable::from_env_and_filesystem(directory.path()).unwrap();
        let resolution_mode_base =
            crate::resolution_mode_config::WorkspaceResolutionModeBase::load(
                directory.path(),
                Some(&package),
                None,
                None,
            )
            .unwrap();
        let dedupe_policy_batch =
            super::setup::WorkspaceDedupePolicyBatch::load(Some(directory.path()));
        let replay_ready = |client: &RegistryClient| {
            target_lockfile_is_replay_ready(
                ReplayReadinessContext {
                    client,
                    workspace: &workspace,
                    members: &workspace::WorkspaceMemberIndex::new(
                        workspace::all_workspace_members(Some(&workspace)).unwrap(),
                    ),
                    global_auto_install_peers: None,
                    resolution_mode_base: &resolution_mode_base,
                    dedupe_policy_batch: &dedupe_policy_batch,
                    root_provider_fingerprint: None,
                    root_route_table: &root_route_table,
                },
                directory.path(),
                &package,
                &lockfile,
                &packages,
            )
        };

        assert!(replay_ready(
            &RegistryClient::new().with_npm_registry_url(mirror.to_string())
        ));
        assert!(!replay_ready(&RegistryClient::new()));
    }

    #[test]
    fn recursive_workspace_preflight_uses_the_preloaded_lockfile_after_file_removal() {
        let lpm_home = tempfile::tempdir().expect("create isolated LPM_HOME");
        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(lpm_home.path().as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", Some(std::ffi::OsString::from("file"))),
            ("LPM_SECURITY_POLICY_PATH", None),
            ("LPM_VERIFY_REGISTRY_SIGNATURES", None),
            ("LPM_PROVENANCE_ENFORCE", None),
        ]);
        let directory = tempfile::tempdir().expect("create workspace temp directory");
        let package = replay_ready_package();
        let workspace = replay_ready_workspace(directory.path(), package.clone());
        write_replay_ready_lockfile(
            directory.path(),
            &package,
            "^4.17.0",
            lpm_common::NPM_REGISTRY_URL,
        );
        let coordinator =
            workspace_lockfile::WorkspaceLockfileCoordinator::new(directory.path(), &[])
                .expect("preload workspace lockfile");
        std::fs::remove_file(directory.path().join(lpm_lockfile::LOCKFILE_NAME))
            .expect("remove lockfile after preload");
        let preloaded = coordinator
            .projection(".")
            .expect("project preloaded root importer");
        let packages = preloaded.packages.iter().collect::<Vec<_>>();
        let root_route_table = RouteTable::from_env_and_filesystem(directory.path()).unwrap();
        let resolution_mode_base =
            crate::resolution_mode_config::WorkspaceResolutionModeBase::load(
                directory.path(),
                Some(&package),
                None,
                None,
            )
            .unwrap();
        let dedupe_policy_batch =
            super::setup::WorkspaceDedupePolicyBatch::load(Some(directory.path()));

        assert!(target_lockfile_is_replay_ready(
            ReplayReadinessContext {
                client: &RegistryClient::new(),
                workspace: &workspace,
                members: &workspace::WorkspaceMemberIndex::new(
                    workspace::all_workspace_members(Some(&workspace)).unwrap(),
                ),
                global_auto_install_peers: None,
                resolution_mode_base: &resolution_mode_base,
                dedupe_policy_batch: &dedupe_policy_batch,
                root_provider_fingerprint: None,
                root_route_table: &root_route_table,
            },
            directory.path(),
            &package,
            &preloaded,
            &packages,
        ));
    }

    #[test]
    fn recursive_workspace_install_skips_lockfile_preflight_when_targets_are_materialized() {
        let directory = tempfile::tempdir().expect("create workspace temp directory");
        std::fs::create_dir_all(directory.path().join("node_modules"))
            .expect("create materialized node_modules");
        std::fs::create_dir_all(directory.path().join(".lpm")).expect("create .lpm dir");
        std::fs::write(directory.path().join(".lpm/install-hash"), "vs:.:none\n")
            .expect("write recorded virtual store state");
        let package = replay_ready_package();
        let targets = vec![replay_ready_target(directory.path(), &package)];

        assert!(!workspace_targets_need_materialization(&targets));
    }

    #[test]
    fn recursive_workspace_install_checks_lockfiles_when_a_target_needs_materialization() {
        let directory = tempfile::tempdir().expect("create workspace temp directory");
        let package = replay_ready_package();
        let targets = vec![replay_ready_target(directory.path(), &package)];

        assert!(workspace_targets_need_materialization(&targets));
    }

    fn large_fresh_workspace_policy() -> AutomaticWorkspaceInstallPolicy {
        AutomaticWorkspaceInstallPolicy {
            target_count: 78,
            dependency_count: 2_022,
            targets_need_materialization: true,
            lockfile_replay_ready: false,
            offline: false,
            force: false,
            explicit_concurrency: false,
            root_resolve_ahead_eligible: true,
        }
    }

    fn replay_ready_target(
        path: &Path,
        package: &lpm_workspace::PackageJson,
    ) -> WorkspaceInstallTarget {
        WorkspaceInstallTarget {
            name: "replay-ready".to_string(),
            importer: ".".to_string(),
            path: path.to_path_buf(),
            kind: "root",
            lifecycle: crate::commands::root_lifecycle::RootProjectLifecycle::from_package(
                path, package,
            ),
            dependency_count: package_install_dependency_count(package),
            has_registry_resolution_roots: package_install_dependency_count(package) > 0,
            resolve_ahead_eligible: package_allows_resolution_ahead(package, &package.catalogs),
            has_workspace_dependents: false,
            schedule_after: Vec::new(),
            cycle_start: 0,
            links: Vec::new(),
        }
    }

    fn workspace_target(
        path: &str,
        kind: &'static str,
        package: &lpm_workspace::PackageJson,
    ) -> WorkspaceInstallTarget {
        WorkspaceInstallTarget {
            name: path.to_string(),
            importer: if kind == "root" { "." } else { path }.to_string(),
            path: PathBuf::from(path),
            kind,
            lifecycle: crate::commands::root_lifecycle::RootProjectLifecycle::from_package(
                Path::new(path),
                package,
            ),
            dependency_count: package_install_dependency_count(package),
            has_registry_resolution_roots: package_install_dependency_count(package) > 0,
            resolve_ahead_eligible: package_allows_resolution_ahead(package, &package.catalogs),
            has_workspace_dependents: false,
            schedule_after: Vec::new(),
            cycle_start: 0,
            links: Vec::new(),
        }
    }

    fn replay_ready_package() -> lpm_workspace::PackageJson {
        let mut package = lpm_workspace::PackageJson {
            name: Some("replay-ready".to_string()),
            version: Some("1.0.0".to_string()),
            ..lpm_workspace::PackageJson::default()
        };
        package
            .dependencies
            .insert("lodash".to_string(), "^4.17.0".to_string());
        package
    }

    fn replay_ready_workspace(
        root: &Path,
        package: lpm_workspace::PackageJson,
    ) -> lpm_workspace::Workspace {
        lpm_workspace::Workspace {
            root: root.to_path_buf(),
            root_package: package,
            members: Vec::new(),
            skipped_member_symlinks: Vec::new(),
        }
    }

    fn workspace_with_scripted_member(
        root: &Path,
        provider_has_consumer: bool,
    ) -> lpm_workspace::Workspace {
        let provider_path = root.join("packages/provider");
        let consumer_path = root.join("packages/consumer");
        std::fs::create_dir_all(&provider_path).unwrap();
        std::fs::create_dir_all(&consumer_path).unwrap();

        let mut provider = lpm_workspace::PackageJson {
            name: Some("provider".to_string()),
            version: Some("1.0.0".to_string()),
            ..lpm_workspace::PackageJson::default()
        };
        provider
            .scripts
            .insert("postinstall".to_string(), "node -e 0".to_string());
        let mut consumer = lpm_workspace::PackageJson {
            name: Some("consumer".to_string()),
            version: Some("1.0.0".to_string()),
            ..lpm_workspace::PackageJson::default()
        };
        if provider_has_consumer {
            consumer
                .dependencies
                .insert("provider".to_string(), "workspace:*".to_string());
        }

        lpm_workspace::Workspace {
            root: root.to_path_buf(),
            root_package: lpm_workspace::PackageJson::default(),
            members: vec![
                lpm_workspace::WorkspaceMember {
                    path: provider_path,
                    package: provider,
                },
                lpm_workspace::WorkspaceMember {
                    path: consumer_path,
                    package: consumer,
                },
            ],
            skipped_member_symlinks: Vec::new(),
        }
    }

    fn write_replay_ready_lockfile(
        project_dir: &Path,
        package: &lpm_workspace::PackageJson,
        importer_spec: &str,
        registry_url: &str,
    ) {
        let mut lockfile = lpm_lockfile::Lockfile::new();
        let source = format!("registry+{registry_url}");
        let source = source.as_str();
        let instance_id =
            lpm_common::PackageInstanceId::derive("lodash", "4.17.21", source, "root/lodash");
        let mut importer = validation::importer_snapshot_for_current_manifest(
            package,
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
            None,
            false,
            None,
            None,
            true,
        );
        importer
            .dependencies
            .insert("lodash".to_string(), importer_spec.to_string());
        lockfile.importers.insert(".".to_string(), importer);
        lockfile.add_package(lpm_lockfile::LockedPackage {
            instance_id: Some(instance_id),
            dependency_targets: std::collections::BTreeMap::new(),
            peer_targets: std::collections::BTreeMap::new(),
            name: "lodash".to_string(),
            version: "4.17.21".to_string(),
            source: Some(source.to_string()),
            integrity: None,
            unpacked_size: None,
            manifest_fingerprint: None,
            registry_signatures: Vec::new(),
            registry_published_at: None,
            os: Vec::new(),
            cpu: Vec::new(),
            libc: Vec::new(),
            node_engine: None,
            optional: false,
            dependencies: Vec::new(),
            alias_dependencies: Vec::new(),
            optional_dependencies: Vec::new(),
            peers: Vec::new(),
            peer_edges: Vec::new(),
            tarball: None,
        });
        lockfile.root_resolutions.insert(
            "lodash".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(instance_id),
                package: "lodash".to_string(),
                version: "4.17.21".to_string(),
                source: Some(source.to_string()),
            },
        );
        lockfile
            .write_to_file(&project_dir.join(lpm_lockfile::LOCKFILE_NAME))
            .expect("write replay-ready lockfile");
    }

    fn read_replay_ready_lockfile(project_dir: &Path) -> lpm_lockfile::Lockfile {
        lpm_lockfile::Lockfile::read_fast(&project_dir.join(lpm_lockfile::LOCKFILE_NAME))
            .expect("read replay-ready lockfile")
    }

    #[test]
    fn root_target_refreshes_when_manifest_changes_during_or_after_discovery() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","version":"1.0.0"}"#,
        )
        .unwrap();

        let pre = capture_root_manifest_stamp(root);
        let post_same = capture_root_manifest_stamp(root);
        let stable_stamp = stable_discovery_root_manifest_stamp(pre, post_same);
        assert!(stable_stamp.is_some());
        assert!(
            !should_refresh_workspace_target("root", false, false, stable_stamp, root),
            "unchanged root manifest without scripts should reuse the discovered workspace"
        );

        // Concurrent edit during discovery invalidates the stamp and forces refresh.
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","version":"1.0.1","dependencies":{"lodash":"^4.17.0"}}"#,
        )
        .unwrap();
        let post_changed = capture_root_manifest_stamp(root);
        assert_eq!(
            stable_discovery_root_manifest_stamp(pre, post_changed),
            None
        );
        assert!(
            should_refresh_workspace_target("root", false, false, None, root),
            "unstable pre/post discovery stamp must force root workspace refresh"
        );

        // Edit after discovery mismatches the captured stable stamp and forces refresh.
        assert!(
            should_refresh_workspace_target("root", false, false, stable_stamp, root),
            "post-discovery manifest change must force root workspace refresh"
        );

        // Non-root member skips root-stamp refresh unless it has devPreinstall.
        assert!(!should_refresh_workspace_target(
            "member", false, false, None, root
        ));
        assert!(should_refresh_workspace_target(
            "member",
            true,
            false,
            stable_stamp,
            root
        ));
    }

    #[test]
    fn recursive_timing_report_includes_pre_scheduler_setup_breakdown() {
        let mut report = serde_json::json!({ "targets": [] });
        let setup_timing = RecursiveSetupTiming {
            total_ms: 145,
            discovery_ms: 40,
            validation_ms: 25,
            lockfile_coordinator_ms: 50,
            replay_check_ms: 30,
        };
        attach_aggregate_telemetry(&mut report, 210, true, TimingDetailMode::Off, setup_timing);
        assert_eq!(report["timing"]["total_ms"], 210);
        assert_eq!(report["timing"]["setup"]["total_ms"], 145);
        assert_eq!(report["timing"]["setup"]["discovery_ms"], 40);
        assert_eq!(report["timing"]["setup"]["validation_ms"], 25);
        assert_eq!(report["timing"]["setup"]["lockfile_coordinator_ms"], 50);
        assert_eq!(report["timing"]["setup"]["replay_check_ms"], 30);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shared_workspace_rollback_uses_pre_install_strict_hoist_instead_of_failing_cli_override()
     {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let shared_root = ws.join("node_modules/.lpm");
        let hidden_nm = lpm_linker::v2::project_hidden_node_modules_dir(&ws);
        let dep_key = lpm_store::v2::GraphKey::linked("dep", "1.0.0", &[0x11; 32], &[0x11; 32]);
        let dep_dir = shared_root.join(dep_key.dir_name());
        std::fs::create_dir_all(dep_dir.join("node_modules/dep")).unwrap();
        std::fs::write(
            ws.join("package.json"),
            br#"{"name":"ws","private":true,"workspaces":[]}"#,
        )
        .unwrap();

        let platform = Arc::new(lpm_store::v2::LinkMetaPlatform {
            os: "linux".to_string(),
            cpu: "x64".to_string(),
            libc: Some("glibc".to_string()),
        });
        lpm_store::v2::LinkMeta::new(
            &dep_key,
            "sha512-dep",
            "objects/dep".to_string(),
            Vec::new(),
            platform,
        )
        .write_to(&dep_dir)
        .unwrap();

        let write_root_manifest = |strict_hoist: bool| {
            lpm_linker::v2::ProjectOwnershipManifest {
                schema_version: 1,
                layout: "project-local-v2".to_string(),
                linker_mode: "isolated".to_string(),
                strict_hoist,
                virtual_store_rel: Some(".".to_string()),
                root_entries: std::collections::BTreeSet::new(),
                store_keys: std::collections::BTreeSet::from([dep_key.dir_name().to_string()]),
                bin_shims: Some(Vec::new()),
                packages_owner: None,
            }
            .write_atomic(&ws)
            .unwrap();
            assert!(lpm_linker::v2::ProjectOwnershipManifest::read_from(&ws).is_some());
        };

        // Case 1: Pre-install `strict_hoist = false` with hidden fallback present.
        // A failing `--strict-hoist` run removes `hidden_nm` before commit; rollback
        // must restore `hidden_nm` instead of obeying the failing CLI override.
        write_root_manifest(false);
        std::fs::create_dir_all(&hidden_nm).unwrap();
        let expected_target = PathBuf::from(format!("../{}/node_modules/dep", dep_key.dir_name()));
        std::os::unix::fs::symlink(&expected_target, hidden_nm.join("dep")).unwrap();

        let pre_install_strict = capture_pre_install_workspace_root_strict_hoist(&ws);
        assert!(!pre_install_strict);

        crate::linker_config::scope_strict_hoist_override(Some(true), async {
            assert!(
                reconcile_workspace_hidden_fallback_before_commit(&ws, &[], false).unwrap(),
                "failing --strict-hoist run removes pre-existing hidden fallback"
            );
            assert!(hidden_nm.symlink_metadata().is_err());

            restore_workspace_hidden_fallback_on_rollback(&ws, &[], pre_install_strict).unwrap();
            assert_eq!(
                std::fs::read_link(hidden_nm.join("dep")).unwrap(),
                expected_target,
                "rollback must rebuild hidden fallback from pre-install strict_hoist=false"
            );
        })
        .await;

        // Case 2: Pre-install `strict_hoist = true` with no hidden fallback.
        // A failing `--no-strict-hoist` run populates `hidden_nm`; rollback must
        // remove it instead of obeying the failing CLI override.
        std::fs::remove_dir_all(&hidden_nm).unwrap();
        write_root_manifest(true);
        let pre_install_strict = capture_pre_install_workspace_root_strict_hoist(&ws);
        assert!(pre_install_strict);

        crate::linker_config::scope_strict_hoist_override(Some(false), async {
            assert!(reconcile_workspace_hidden_fallback_before_commit(&ws, &[], true).unwrap());
            assert!(hidden_nm.join("dep").symlink_metadata().is_ok());

            restore_workspace_hidden_fallback_on_rollback(&ws, &[], pre_install_strict).unwrap();
            assert!(
                hidden_nm.symlink_metadata().is_err(),
                "rollback must remove hidden fallback populated by failing --no-strict-hoist run"
            );
        })
        .await;
    }

    #[test]
    fn finalize_workspace_virtual_stores_cleans_hoisted_member_lpm_when_shared_store_created_fresh()
    {
        let tmp = tempfile::tempdir().unwrap();
        let ws_root = tmp.path().join("ws");
        let member_dir = ws_root.join("packages/app");
        std::fs::create_dir_all(ws_root.join("node_modules/.lpm")).unwrap();
        std::fs::create_dir_all(member_dir.join("node_modules/.lpm")).unwrap();
        // Seed a manifest-only stale `<member>/node_modules/.lpm/.manifest.json`
        // alongside `.lpm/hoisted-v2.json` on the member (matching a member that
        // switched to flat hoisted while root's shared store was freshly created).
        std::fs::write(
            member_dir.join("node_modules/.lpm/.manifest.json"),
            br#"{"schema_version":1,"layout":"project-local-v2","linker_mode":"linked","strict_hoist":false,"root_entries":[],"store_keys":[]}"#,
        )
        .unwrap();
        lpm_linker::v2::HoistedV2Manifest {
            schema_version: lpm_linker::v2::flat_hoist::HOISTED_V2_SCHEMA_VERSION,
            generation_id: "gen-1".to_string(),
            entries: Vec::new(),
            bin_shims: Some(Vec::new()),
        }
        .write_atomic(&member_dir)
        .unwrap();

        let member_pkg: lpm_workspace::PackageJson =
            serde_json::from_str(r#"{"name":"app","version":"1.0.0","lpm":{"linker":"hoisted"}}"#)
                .unwrap();
        let members = vec![lpm_workspace::WorkspaceMember {
            path: member_dir.clone(),
            package: member_pkg,
        }];
        let installed_paths = vec![member_dir.as_path()];

        finalize_workspace_virtual_stores_after_commit(
            &ws_root,
            &members,
            &installed_paths,
            None,
            true,
            None,
        );

        assert!(
            !member_dir.join("node_modules/.lpm").exists(),
            "hoisted member's deferred node_modules/.lpm must be cleaned even when shared_store_created_fresh is true"
        );
    }

    #[test]
    fn consolidated_warm_replay_gate_accepts_uniform_scriptless_workspace_and_rejects_exceptions() {
        let tmp = tempfile::tempdir().unwrap();
        let workspace = Arc::new(workspace_of(
            tmp.path(),
            &[("app", &["lib"], false), ("lib", &[], false)],
        ));
        let targets =
            select_workspace_install_targets(&workspace, EVERYTHING, InstallOmitPolicy::default())
                .unwrap();
        let options = test_options();

        assert!(
            consolidated_warm_replay_basic_gate(&workspace, &targets, &options, None, true),
            "uniform scriptless lockfile-replay-ready workspace must qualify"
        );
        assert!(
            !consolidated_warm_replay_basic_gate(&workspace, &targets, &options, None, false),
            "non-replay-ready workspace must fall back"
        );

        let mut force_opts = options.clone();
        force_opts.force = true;
        assert!(!consolidated_warm_replay_basic_gate(
            &workspace,
            &targets,
            &force_opts,
            None,
            true
        ));

        let mut offline_opts = options.clone();
        offline_opts.offline = true;
        assert!(!consolidated_warm_replay_basic_gate(
            &workspace,
            &targets,
            &offline_opts,
            None,
            true
        ));

        let mut allow_new_opts = options.clone();
        allow_new_opts.allow_new = true;
        assert!(
            !consolidated_warm_replay_basic_gate(&workspace, &targets, &allow_new_opts, None, true),
            "--allow-new must bail out of consolidated warm replay"
        );

        let mut omit_opts = options.clone();
        omit_opts.omit_policy = InstallOmitPolicy {
            dev: true,
            optional: false,
        };
        assert!(!consolidated_warm_replay_basic_gate(
            &workspace, &targets, &omit_opts, None, true
        ));

        // Nested member .npmrc disqualifies consolidated replay.
        let nested_npmrc = tmp.path().join("packages/app/.npmrc");
        std::fs::write(&nested_npmrc, "registry=https://custom.example\n").unwrap();
        assert!(!consolidated_warm_replay_basic_gate(
            &workspace, &targets, &options, None, true
        ));
        std::fs::remove_file(&nested_npmrc).unwrap();

        // Scripted member disqualifies consolidated replay.
        let scripted_dir = tempfile::tempdir().unwrap();
        let scripted_ws = Arc::new(workspace_of(
            scripted_dir.path(),
            &[("app", &["lib"], true), ("lib", &[], false)],
        ));
        let scripted_targets = select_workspace_install_targets(
            &scripted_ws,
            EVERYTHING,
            InstallOmitPolicy::default(),
        )
        .unwrap();
        assert!(!consolidated_warm_replay_basic_gate(
            &scripted_ws,
            &scripted_targets,
            &options,
            None,
            true
        ));
        // Non-default verify_policy, drift_ignore_policy, and strict_integrity disqualify replay.
        let mut strict_integrity_opts = options.clone();
        strict_integrity_opts.strict_integrity = true;
        assert!(!consolidated_warm_replay_basic_gate(
            &workspace,
            &targets,
            &strict_integrity_opts,
            None,
            true
        ));

        let mut verify_opts = options.clone();
        verify_opts.verify_policy.enforce = crate::provenance_fetch::EnforceMode::Warn;
        assert!(!consolidated_warm_replay_basic_gate(
            &workspace,
            &targets,
            &verify_opts,
            None,
            true
        ));

        let mut drift_opts = options.clone();
        drift_opts.drift_ignore_policy = crate::provenance_fetch::DriftIgnorePolicy::IgnoreAll;
        assert!(!consolidated_warm_replay_basic_gate(
            &workspace,
            &targets,
            &drift_opts,
            None,
            true
        ));

        // packageExtensions and peerDependencyRules disqualify consolidated replay.
        let mut ext_pkg = workspace.members[0].package.clone();
        ext_pkg.lpm = Some(lpm_workspace::LpmConfig {
            package_extensions: Some(
                serde_json::json!({ "foo@1": { "dependencies": { "bar": "^1.0.0" } } }),
            ),
            ..Default::default()
        });
        assert!(target_has_custom_policy_for_consolidated_replay(
            &workspace.members[0].path,
            &ext_pkg,
            false
        ));

        let mut peer_rules_pkg = workspace.members[0].package.clone();
        peer_rules_pkg.lpm = Some(lpm_workspace::LpmConfig {
            peer_dependency_rules: lpm_workspace::PeerDependencyRules {
                ignore_missing: vec!["react".to_string()],
                ..Default::default()
            },
            ..Default::default()
        });
        assert!(target_has_custom_policy_for_consolidated_replay(
            &workspace.members[0].path,
            &peer_rules_pkg,
            false
        ));

        // pnpm.packageExtensions and root cleanupUnusedCatalogs disqualify replay,
        // even when `--filter` omits the root from `targets`.
        let member_only_targets: Vec<WorkspaceInstallTarget> = targets
            .into_iter()
            .filter(|target| target.kind != "root")
            .collect();
        assert_eq!(member_only_targets.len(), 2);
        assert!(consolidated_warm_replay_basic_gate(
            &workspace,
            &member_only_targets,
            &options,
            None,
            true
        ));

        let mut root_overrides_ws = (*workspace).clone();
        root_overrides_ws
            .root_package
            .overrides
            .insert("left-pad".to_string(), "1.3.0".to_string());
        assert!(
            consolidated_warm_replay_basic_gate(
                &root_overrides_ws,
                &member_only_targets,
                &options,
                None,
                true
            ),
            "consolidated warm replay must allow workspaces declaring supported overrides"
        );

        let mut root_unsupported_overrides_ws = (*workspace).clone();
        root_unsupported_overrides_ws
            .root_package
            .unsupported_override_values
            .push("overrides.nested".to_string());
        assert!(
            !consolidated_warm_replay_basic_gate(
                &root_unsupported_overrides_ws,
                &member_only_targets,
                &options,
                None,
                true
            ),
            "filtered replay omitting root must still bail when root declares unsupported override shapes"
        );

        let mut root_pnpm_ext_ws = (*workspace).clone();
        root_pnpm_ext_ws.root_package.pnpm = Some(
            serde_json::from_value(serde_json::json!({
                "packageExtensions": {
                    "foo@1": { "dependencies": { "bar": "^1.0.0" } }
                }
            }))
            .unwrap(),
        );
        assert!(
            !consolidated_warm_replay_basic_gate(
                &root_pnpm_ext_ws,
                &member_only_targets,
                &options,
                None,
                true
            ),
            "filtered replay omitting root must still bail when root declares pnpm.packageExtensions"
        );

        let mut root_catalog_cleanup_ws = (*workspace).clone();
        root_catalog_cleanup_ws.root_package.lpm = Some(lpm_workspace::LpmConfig {
            cleanup_unused_catalogs: Some(true),
            ..Default::default()
        });
        assert!(
            !consolidated_warm_replay_basic_gate(
                &root_catalog_cleanup_ws,
                &member_only_targets,
                &options,
                None,
                true
            ),
            "filtered replay omitting root must still bail when root enables cleanupUnusedCatalogs"
        );

        // Capability-widening `lpm.scripts` fields (passEnv, readProject, etc.)
        // must disqualify consolidated replay so project policy authorization runs.
        let mut pass_env_pkg = workspace.members[0].package.clone();
        pass_env_pkg.lpm = Some(lpm_workspace::LpmConfig {
            scripts: Some(serde_json::json!({ "passEnv": ["CUSTOM_TOKEN"] })),
            ..Default::default()
        });
        assert!(
            target_has_custom_policy_for_consolidated_replay(
                &workspace.members[0].path,
                &pass_env_pkg,
                false
            ),
            "member declaring lpm.scripts.passEnv must bail out of consolidated replay"
        );

        let mut read_project_pkg = workspace.members[0].package.clone();
        read_project_pkg.lpm = Some(lpm_workspace::LpmConfig {
            scripts: Some(serde_json::json!({ "readProject": "full" })),
            ..Default::default()
        });
        assert!(
            target_has_custom_policy_for_consolidated_replay(
                &workspace.members[0].path,
                &read_project_pkg,
                false
            ),
            "member declaring lpm.scripts.readProject must bail out of consolidated replay"
        );

        let mut empty_scripts_pkg = workspace.members[0].package.clone();
        empty_scripts_pkg.lpm = Some(lpm_workspace::LpmConfig {
            scripts: Some(serde_json::json!({})),
            ..Default::default()
        });
        assert!(
            !target_has_custom_policy_for_consolidated_replay(
                &workspace.members[0].path,
                &empty_scripts_pkg,
                false
            ),
            "empty lpm.scripts object should remain eligible for consolidated replay"
        );
    }

    #[test]
    fn unauthorized_block_exotic_subdeps_false_bails_out_of_consolidated_warm_replay() {
        let home = tempfile::tempdir().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", Some("file".into())),
            ("LPM_PROVENANCE_ENFORCE", None),
        ]);

        let ws = Arc::new(workspace_of(
            tmp.path(),
            &[("app", &[], false), ("lib", &[], false)],
        ));
        std::fs::write(
            ws.root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        for member in &ws.members {
            std::fs::create_dir_all(&member.path).unwrap();
            std::fs::write(
                member.path.join("package.json"),
                format!(
                    r#"{{"name":"{}","version":"1.0.0"}}"#,
                    member.package.name.as_deref().unwrap_or("member")
                ),
            )
            .unwrap();
        }
        let targets =
            select_workspace_install_targets(&ws, EVERYTHING, InstallOmitPolicy::default())
                .unwrap();
        let mut options = test_options();
        options.json_output = true;
        options.lpm_skills_preference = crate::lpm_skills_config::LpmSkillsPreference::Disabled;

        let client = RegistryClient::new();
        let lpm_root = lpm_common::LpmRoot::from_env().unwrap();
        let materialization =
            workspace_materialization::WorkspaceMaterializationCoordinator::default();

        assert!(
            try_prepare_shared_workspace_setup(
                &ws,
                &targets,
                &options,
                &client,
                &lpm_root,
                &materialization,
                None,
            )
            .unwrap()
            .is_some(),
            "default config should prepare consolidated warm replay"
        );

        std::fs::write(
            home.path().join("config.toml"),
            "block-exotic-subdeps = false\n",
        )
        .unwrap();
        assert!(
            try_prepare_shared_workspace_setup(
                &ws,
                &targets,
                &options,
                &client,
                &lpm_root,
                &materialization,
                None,
            )
            .is_err(),
            "unauthorized block-exotic-subdeps = false must propagate authorization error directly"
        );
    }

    #[test]
    fn unapproved_typosquat_guard_off_and_script_read_allow_bail_out_of_consolidated_warm_replay() {
        let home = tempfile::tempdir().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", Some("file".into())),
            ("LPM_PROVENANCE_ENFORCE", None),
            ("LPM_TYPOSQUAT_GUARD", None),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                Some("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".into()),
            ),
        ]);

        let ws = Arc::new(workspace_of(
            tmp.path(),
            &[("app", &[], false), ("lib", &[], false)],
        ));
        std::fs::write(
            ws.root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        for member in &ws.members {
            std::fs::create_dir_all(&member.path).unwrap();
            std::fs::write(
                member.path.join("package.json"),
                format!(
                    r#"{{"name":"{}","version":"1.0.0"}}"#,
                    member.package.name.as_deref().unwrap_or("member")
                ),
            )
            .unwrap();
        }
        let targets =
            select_workspace_install_targets(&ws, EVERYTHING, InstallOmitPolicy::default())
                .unwrap();
        let mut options = test_options();
        options.json_output = true;
        options.lpm_skills_preference = crate::lpm_skills_config::LpmSkillsPreference::Disabled;

        let client = RegistryClient::new();
        let lpm_root = lpm_common::LpmRoot::from_env().unwrap();
        let materialization =
            workspace_materialization::WorkspaceMaterializationCoordinator::default();

        assert!(
            try_prepare_shared_workspace_setup(
                &ws,
                &targets,
                &options,
                &client,
                &lpm_root,
                &materialization,
                None,
            )
            .unwrap()
            .is_some(),
            "default config should prepare consolidated warm replay"
        );

        let posture = crate::security_approval::AuthorizedPosture {
            typosquat_guard: "on".to_string(),
            ..Default::default()
        };
        crate::security_approval::persist_authorized_posture(&posture).unwrap();
        std::fs::write(
            home.path().join("config.toml"),
            "typosquat-guard = \"off\"\n",
        )
        .unwrap();
        assert!(
            try_prepare_shared_workspace_setup(
                &ws,
                &targets,
                &options,
                &client,
                &lpm_root,
                &materialization,
                None,
            )
            .is_err(),
            "unapproved typosquat-guard = \"off\" must propagate authorization error directly"
        );

        crate::security_approval::persist_authorized_posture(
            &crate::security_approval::AuthorizedPosture::default(),
        )
        .unwrap();
        std::fs::write(
            home.path().join("config.toml"),
            "script-read-allow = [\"/tmp\"]\n",
        )
        .unwrap();
        assert!(
            try_prepare_shared_workspace_setup(
                &ws,
                &targets,
                &options,
                &client,
                &lpm_root,
                &materialization,
                None,
            )
            .unwrap()
            .is_none(),
            "global script-read-allow must cleanly bail out with Ok(None)"
        );
    }

    #[test]
    fn root_only_project_unlock_does_not_authorize_member_for_consolidated_warm_replay() {
        let cases: &[(&str, &str, crate::security_approval::ApprovalScope, &str)] = &[
            (
                "block-exotic-subdeps",
                "block-exotic-subdeps = false\n",
                crate::security_approval::ApprovalScope::ExoticSubdepsDisable,
                "exotic-subdeps-disable",
            ),
            (
                "typosquat-guard",
                "typosquat-guard = \"off\"\n",
                crate::security_approval::ApprovalScope::TyposquatDisable,
                "typosquat-disable",
            ),
            (
                "trust-policy",
                "trust-policy = \"off\"\n",
                crate::security_approval::ApprovalScope::TrustPolicyDisable,
                "trust-policy-disable",
            ),
            (
                "npm-firewall",
                "[firewall]\nmode = \"off\"\n",
                crate::security_approval::ApprovalScope::FirewallDisable,
                "firewall-disable",
            ),
            (
                "socket-firewall",
                "[socket]\nfirewall = false\n",
                crate::security_approval::ApprovalScope::SocketFirewallDisable,
                "socket-firewall-disable",
            ),
        ];

        for &(label, config_toml, scope, command_name) in cases {
            let home = tempfile::tempdir().unwrap();
            let tmp = tempfile::tempdir().unwrap();
            let ws = Arc::new(workspace_of(
                tmp.path(),
                &[("app", &[], false), ("lib", &[], false)],
            ));
            std::fs::write(
                ws.root.join("package.json"),
                r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
            )
            .unwrap();
            for member in &ws.members {
                std::fs::create_dir_all(&member.path).unwrap();
                std::fs::write(
                    member.path.join("package.json"),
                    format!(
                        r#"{{"name":"{}","version":"1.0.0"}}"#,
                        member.package.name.as_deref().unwrap_or("member")
                    ),
                )
                .unwrap();
            }
            let targets =
                select_workspace_install_targets(&ws, EVERYTHING, InstallOmitPolicy::default())
                    .unwrap();
            let mut options = test_options();
            options.json_output = true;
            options.lpm_skills_preference = crate::lpm_skills_config::LpmSkillsPreference::Disabled;

            let _env = crate::test_env::ScopedEnv::update([
                ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
                ("LPM_KEY_STORAGE", Some("file".into())),
                ("LPM_PROVENANCE_ENFORCE", None),
                ("LPM_TYPOSQUAT_GUARD", None),
                (
                    "LPM_TEST_SECURITY_SECRET_HEX",
                    Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into()),
                ),
                ("LPM_TEST_SECURITY_AUTH_RESULT", Some("approve".into())),
            ]);

            let mut posture = crate::security_approval::AuthorizedPosture::default();
            match label {
                "typosquat-guard" => posture.typosquat_guard = "on".to_string(),
                "trust-policy" => posture.trust_policy = "no-downgrade".to_string(),
                "npm-firewall" => posture.firewall_mode = "enforce".to_string(),
                "socket-firewall" => posture.socket_firewall = true,
                _ => {}
            }
            crate::security_approval::persist_authorized_posture(&posture).unwrap();
            std::fs::write(home.path().join("config.toml"), config_toml).unwrap();

            // Grant the unlock ONLY to the workspace root, leaving members unauthorized.
            crate::security_approval::unlock_scopes_command(
                command_name,
                &[scope],
                &ws.root,
                crate::security_approval::UnlockTtl::from_secs(600).unwrap(),
                true,
                None,
                &[],
            )
            .unwrap();
            drop(_env);

            let _eval_env = crate::test_env::ScopedEnv::update([
                ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
                ("LPM_KEY_STORAGE", Some("file".into())),
                ("LPM_PROVENANCE_ENFORCE", None),
                ("LPM_TYPOSQUAT_GUARD", None),
                (
                    "LPM_TEST_SECURITY_SECRET_HEX",
                    Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into()),
                ),
                ("LPM_TEST_SECURITY_AUTH_RESULT", None),
            ]);

            let client = RegistryClient::new();
            let lpm_root = lpm_common::LpmRoot::from_env().unwrap();
            let materialization =
                workspace_materialization::WorkspaceMaterializationCoordinator::default();

            assert!(
                try_prepare_shared_workspace_setup(
                    &ws,
                    &targets,
                    &options,
                    &client,
                    &lpm_root,
                    &materialization,
                    None,
                )
                .is_err(),
                "root-only project unlock for {label} must propagate authorization error for unauthorized members"
            );
            drop(_eval_env);

            // Once all workspace members also hold the project unlock, the
            // consolidated warm replay setup succeeds.
            let _member_env = crate::test_env::ScopedEnv::update([
                ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
                ("LPM_KEY_STORAGE", Some("file".into())),
                ("LPM_PROVENANCE_ENFORCE", None),
                ("LPM_TYPOSQUAT_GUARD", None),
                (
                    "LPM_TEST_SECURITY_SECRET_HEX",
                    Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into()),
                ),
                ("LPM_TEST_SECURITY_AUTH_RESULT", Some("approve".into())),
            ]);
            for member in &ws.members {
                crate::security_approval::unlock_scopes_command(
                    command_name,
                    &[scope],
                    &member.path,
                    crate::security_approval::UnlockTtl::from_secs(600).unwrap(),
                    true,
                    None,
                    &[],
                )
                .unwrap();
            }
            drop(_member_env);

            let _eval_all_env = crate::test_env::ScopedEnv::update([
                ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
                ("LPM_KEY_STORAGE", Some("file".into())),
                ("LPM_PROVENANCE_ENFORCE", None),
                ("LPM_TYPOSQUAT_GUARD", None),
                (
                    "LPM_TEST_SECURITY_SECRET_HEX",
                    Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into()),
                ),
                ("LPM_TEST_SECURITY_AUTH_RESULT", None),
            ]);
            assert!(
                try_prepare_shared_workspace_setup(
                    &ws,
                    &targets,
                    &options,
                    &client,
                    &lpm_root,
                    &materialization,
                    None,
                )
                .unwrap()
                .is_some(),
                "consolidated warm replay should proceed once root and every member hold the {label} unlock"
            );
        }
    }

    #[test]
    fn non_frozen_unapproved_release_age_exclude_and_filtered_target_unlock_scoping() {
        let home = tempfile::tempdir().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let ws = Arc::new(workspace_of(
            tmp.path(),
            &[("app", &[], false), ("lib", &[], false)],
        ));
        std::fs::write(
            ws.root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        for member in &ws.members {
            std::fs::create_dir_all(&member.path).unwrap();
            std::fs::write(
                member.path.join("package.json"),
                format!(
                    r#"{{"name":"{}","version":"1.0.0"}}"#,
                    member.package.name.as_deref().unwrap_or("member")
                ),
            )
            .unwrap();
        }
        let all_targets =
            select_workspace_install_targets(&ws, EVERYTHING, InstallOmitPolicy::default())
                .unwrap();
        let member_only_targets: Vec<WorkspaceInstallTarget> =
            select_workspace_install_targets(&ws, EVERYTHING, InstallOmitPolicy::default())
                .unwrap()
                .into_iter()
                .filter(|target| target.kind != "root")
                .collect();
        let mut options = test_options();
        options.json_output = true;
        options.frozen_lockfile = FrozenLockfileMode::Never;
        options.lpm_skills_preference = crate::lpm_skills_config::LpmSkillsPreference::Disabled;

        let client = RegistryClient::new();
        let materialization =
            workspace_materialization::WorkspaceMaterializationCoordinator::default();

        // 1. Non-frozen install must enforce unapproved `minimum-release-age-exclude`
        // (matching `Versions::ToPick` in `setup.rs`), propagating the auth error directly.
        {
            let _env = crate::test_env::ScopedEnv::update([
                ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
                ("LPM_KEY_STORAGE", Some("file".into())),
                ("LPM_PROVENANCE_ENFORCE", None),
                (
                    "LPM_TEST_SECURITY_SECRET_HEX",
                    Some("dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".into()),
                ),
                ("LPM_TEST_SECURITY_AUTH_RESULT", None),
            ]);
            let posture = crate::security_approval::AuthorizedPosture {
                minimum_release_age_secs: 3600,
                ..Default::default()
            };
            crate::security_approval::persist_authorized_posture(&posture).unwrap();
            std::fs::write(
                home.path().join("config.toml"),
                "minimum-release-age-secs = 3600\nminimum-release-age-exclude = [\"left-pad\"]\n",
            )
            .unwrap();
            let lpm_root = lpm_common::LpmRoot::from_env().unwrap();
            assert!(
                try_prepare_shared_workspace_setup(
                    &ws,
                    &all_targets,
                    &options,
                    &client,
                    &lpm_root,
                    &materialization,
                    None,
                )
                .is_err(),
                "non-frozen consolidated warm replay must reject unapproved minimum-release-age-exclude"
            );
        }

        // 2. Filtered install omitting root must authorize ONLY the selected
        // member targets and must NOT require an unlock on the excluded root.
        {
            let _approve_env = crate::test_env::ScopedEnv::update([
                ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
                ("LPM_KEY_STORAGE", Some("file".into())),
                ("LPM_PROVENANCE_ENFORCE", None),
                (
                    "LPM_TEST_SECURITY_SECRET_HEX",
                    Some("dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".into()),
                ),
                ("LPM_TEST_SECURITY_AUTH_RESULT", Some("approve".into())),
            ]);
            crate::security_approval::persist_authorized_posture(
                &crate::security_approval::AuthorizedPosture::default(),
            )
            .unwrap();
            std::fs::write(
                home.path().join("config.toml"),
                "block-exotic-subdeps = false\n",
            )
            .unwrap();
            for member in &ws.members {
                crate::security_approval::unlock_scopes_command(
                    "exotic-subdeps-disable",
                    &[crate::security_approval::ApprovalScope::ExoticSubdepsDisable],
                    &member.path,
                    crate::security_approval::UnlockTtl::from_secs(600).unwrap(),
                    true,
                    None,
                    &[],
                )
                .unwrap();
            }
            drop(_approve_env);

            let _eval_env = crate::test_env::ScopedEnv::update([
                ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
                ("LPM_KEY_STORAGE", Some("file".into())),
                ("LPM_PROVENANCE_ENFORCE", None),
                (
                    "LPM_TEST_SECURITY_SECRET_HEX",
                    Some("dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".into()),
                ),
                ("LPM_TEST_SECURITY_AUTH_RESULT", None),
            ]);
            let lpm_root = lpm_common::LpmRoot::from_env().unwrap();
            assert!(
                try_prepare_shared_workspace_setup(
                    &ws,
                    &member_only_targets,
                    &options,
                    &client,
                    &lpm_root,
                    &materialization,
                    None,
                )
                .unwrap()
                .is_some(),
                "filtered consolidated warm replay omitting root must NOT require an unlock on the excluded root"
            );
        }
    }

    #[tokio::test]
    async fn scriptless_workspace_member_writes_empty_build_state_and_trust_snapshot() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = Arc::new(workspace_of(
            tmp.path(),
            &[("app", &[], false), ("lib", &[], false)],
        ));
        let root_dir = ws.root.clone();
        let app_dir = ws.members[0].path.clone();
        let lib_dir = ws.members[1].path.clone();

        let freshness =
            Arc::new(crate::workspace_discovery_cache::WorkspaceFreshnessCache::default());
        crate::workspace_discovery_cache::scope(Arc::clone(&ws), None, freshness, async {
            crate::build_state::write_empty_build_state(&root_dir).unwrap();
            crate::build_state::write_empty_build_state(&app_dir).unwrap();
            crate::build_state::write_empty_build_state(&lib_dir).unwrap();
        })
        .await;

        for dir in [&root_dir, &app_dir, &lib_dir] {
            let state: serde_json::Value = serde_json::from_str(
                &std::fs::read_to_string(dir.join(".lpm/build-state.json")).unwrap(),
            )
            .unwrap();
            assert_eq!(
                state["state_version"].as_u64(),
                Some(crate::build_state::BUILD_STATE_VERSION as u64),
                "every workspace project must persist an authenticated v2 build-state.json"
            );
        }
    }

    #[test]
    fn nested_workspace_warning_is_suppressed_when_covered_by_recursive_root_glob() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let suite = root.join("packages/suite");
        let leaf = suite.join("sub/leaf");
        std::fs::create_dir_all(&leaf).unwrap();
        std::fs::write(
            suite.join("package.json"),
            r#"{"name":"suite","workspaces":["sub/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            leaf.join("package.json"),
            r#"{"name":"leaf","version":"1.0.0"}"#,
        )
        .unwrap();

        // Root `packages/**` already discovers `packages/suite/sub/leaf` -> no warning.
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/**"]}"#,
        )
        .unwrap();
        let covered_ws = lpm_workspace::discover_workspace(root).unwrap().unwrap();
        assert!(
            uncovered_nested_workspace_members(&covered_ws).is_empty(),
            "recursive root glob packages/** must suppress nested workspace warning"
        );

        // Narrow root `packages/*` does NOT discover `packages/suite/sub/leaf` -> warns.
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        let uncovered_ws = lpm_workspace::discover_workspace(root).unwrap().unwrap();
        assert_eq!(
            uncovered_nested_workspace_members(&uncovered_ws),
            vec!["packages/suite".to_string()]
        );
    }

    #[test]
    fn uncovered_nested_workspace_members_honors_root_exclusions_without_false_warning() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let suite = root.join("packages/suite");
        let kept = suite.join("sub/kept");
        let ignored = suite.join("sub/ignored");
        std::fs::create_dir_all(&kept).unwrap();
        std::fs::create_dir_all(&ignored).unwrap();
        std::fs::write(
            suite.join("package.json"),
            r#"{"name":"suite","workspaces":["sub/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            kept.join("package.json"),
            r#"{"name":"kept","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*","packages/suite/sub/*","!packages/suite/sub/ignored"]}"#,
        )
        .unwrap();
        // Valid manifest inside a root-excluded directory must not trigger a false warning.
        std::fs::write(
            ignored.join("package.json"),
            r#"{"name":"ignored","version":"1.0.0"}"#,
        )
        .unwrap();
        let ws = lpm_workspace::discover_workspace(root).unwrap().unwrap();
        assert!(
            uncovered_nested_workspace_members(&ws).is_empty(),
            "flattened nested workspace with root exclusion must not emit a permanent warning"
        );

        // Malformed manifest inside a root-excluded directory must also be skipped before parsing.
        std::fs::write(ignored.join("package.json"), "{ invalid json").unwrap();
        let ws_malformed = lpm_workspace::discover_workspace(root).unwrap().unwrap();
        assert!(
            uncovered_nested_workspace_members(&ws_malformed).is_empty(),
            "malformed manifest inside root-excluded directory must not trigger a warning"
        );
    }

    #[tokio::test]
    async fn consolidated_warm_replay_skips_incompatible_optional_workspace_peers_and_publish_config_directory_members()
     {
        let home = tempfile::tempdir().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();

        std::fs::write(
            root.join("package.json"),
            r#"{
  "name": "consolidated-member-engine-ws",
  "private": true,
  "workspaces": ["packages/*", "apps/*"]
}"#,
        )
        .unwrap();
        std::fs::create_dir_all(root.join("packages/peer-future")).unwrap();
        std::fs::write(
            root.join("packages/peer-future/package.json"),
            r#"{
  "name": "peer-future",
  "version": "1.0.0",
  "engines": { "node": ">=99.0.0" }
}"#,
        )
        .unwrap();
        std::fs::create_dir_all(root.join("packages/pub-future/dist")).unwrap();
        std::fs::write(
            root.join("packages/pub-future/package.json"),
            r#"{
  "name": "pub-future",
  "version": "1.0.0",
  "publishConfig": { "directory": "dist" }
}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/pub-future/dist/package.json"),
            r#"{
  "name": "pub-future",
  "version": "1.0.0",
  "engines": { "node": ">=99.0.0" }
}"#,
        )
        .unwrap();
        for (dir, name) in [("apps/a", "app-a"), ("apps/b", "app-b")] {
            let member_dir = root.join(dir);
            std::fs::create_dir_all(&member_dir).unwrap();
            std::fs::write(
                member_dir.join("package.json"),
                format!(
                    r#"{{
  "name": "{name}",
  "version": "1.0.0",
  "peerDependencies": {{ "peer-future": "workspace:*" }},
  "peerDependenciesMeta": {{ "peer-future": {{ "optional": true }} }},
  "optionalDependencies": {{ "pub-future": "workspace:*" }}
}}"#
                ),
            )
            .unwrap();
        }

        // Write a current-version workspace lockfile covering apps/a and apps/b.
        let mut lockfile = lpm_lockfile::Lockfile::new();
        lockfile.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
        lockfile
            .importers
            .insert(".".to_string(), lpm_lockfile::ImporterSnapshot::default());
        lockfile.importers.insert(
            "apps/a".to_string(),
            lpm_lockfile::ImporterSnapshot::default(),
        );
        lockfile.importers.insert(
            "apps/b".to_string(),
            lpm_lockfile::ImporterSnapshot::default(),
        );
        lockfile
            .write_to_file(&root.join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        let ws = Arc::new(lpm_workspace::discover_workspace(root).unwrap().unwrap());
        let target_dirs = vec![root.join("apps/a"), root.join("apps/b")];
        let targets = select_workspace_install_targets(
            &ws,
            TargetSelection::Projects(&target_dirs),
            InstallOmitPolicy::default(),
        )
        .unwrap();
        assert_eq!(targets.len(), 2);

        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", Some("file".into())),
            ("LPM_PROVENANCE_ENFORCE", None),
            ("LPM_SERIAL_LINK", None),
        ]);
        let lpm_root = lpm_common::LpmRoot::from_env().unwrap();

        let mut options = test_options();
        options.json_output = true;
        options.no_engine_strict = false;
        options.frozen_lockfile = FrozenLockfileMode::Never;
        options.lpm_skills_preference = crate::lpm_skills_config::LpmSkillsPreference::Disabled;
        let options = Arc::new(options);

        let client = RegistryClient::new().with_cache_dir(None);
        let materialization =
            Arc::new(workspace_materialization::WorkspaceMaterializationCoordinator::default());
        let lockfile_coordinator =
            Arc::new(workspace_lockfile::WorkspaceLockfileCoordinator::new(&ws.root, &[]).unwrap());
        let project_state_coordinator =
            Arc::new(workspace_project_state::WorkspaceProjectStateCoordinator::new(targets.len()));
        let freshness_cache =
            Arc::new(crate::workspace_discovery_cache::WorkspaceFreshnessCache::default());

        let result = try_run_consolidated_workspace_warm_replay(
            &ws,
            &targets,
            &options,
            2,
            &client,
            &lpm_root,
            None,
            &materialization,
            &lockfile_coordinator,
            &project_state_coordinator,
            &freshness_cache,
            None,
            None,
        )
        .await
        .expect("consolidated replay must not error")
        .expect("consolidated workspace warm replay must run for TargetSelection::Projects(&[apps/a, apps/b])");

        assert!(result.deferred_indices.is_empty());
        assert_eq!(result.outcomes.len(), 2);
        for (app_dir, name) in [("apps/a", "app-a"), ("apps/b", "app-b")] {
            assert!(
                !root.join(app_dir).join("node_modules/peer-future").exists(),
                "{app_dir} must skip incompatible optional workspace peer `peer-future`"
            );
            assert!(
                !root.join(app_dir).join("node_modules/pub-future").exists(),
                "{app_dir} must skip incompatible publishConfig.directory member `pub-future`"
            );
            let (_, outcome) = result
                .outcomes
                .iter()
                .find(|(_, o)| o.name == name)
                .expect("outcome present");
            let report = outcome.report.as_ref().expect("json report captured");
            let engine_warnings: Vec<&str> = report["warning_details"]
                .as_array()
                .expect("warning_details array")
                .iter()
                .filter(|w| w["code"] == "engine_mismatch")
                .filter_map(|w| w["message"].as_str())
                .collect();
            assert!(
                engine_warnings
                    .iter()
                    .any(|m| m.contains("peer-future@1.0.0") && m.contains("skipping")),
                "{name} consolidated replay must emit skip warning for optional workspace peer `peer-future`, got: {engine_warnings:?}"
            );
            assert!(
                engine_warnings
                    .iter()
                    .any(|m| m.contains("pub-future@1.0.0") && m.contains("skipping")),
                "{name} consolidated replay must emit skip warning for publishConfig.directory member `pub-future`, got: {engine_warnings:?}"
            );
        }
    }
}
