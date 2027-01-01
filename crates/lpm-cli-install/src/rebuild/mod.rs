//! `lpm rebuild` — Selective lifecycle script execution.
//!
//! of the two-phase install model:
//! - `lpm install` downloads, extracts, and links packages — NO scripts execute.
//! - `lpm rebuild` selectively runs lifecycle scripts based on trust policy.
//!
//! Trust policy is defined in package.json `"lpm"` config:
//! ```json
//! {
//!   "lpm": {
//!     "trustedDependencies": ["esbuild", "sharp"],
//!     "scripts": {
//!       "trustedScopes": ["@myorg/*"],
//!       "denyAll": false,
//!       "autoBuild": false
//!     }
//!   }
//! }
//! ```
//!
//! Build state is tracked via `.lpm-built` marker files in the store.
//! Already-built packages are skipped (idempotent). Use `--force` to re-run them.
//!
//! ## Security (S3)
//! - 5-minute default timeout per script (--timeout to override)
//! - Credential env vars stripped (LPM_TOKEN, NPM_TOKEN, GITHUB_TOKEN, etc.)
//! - Scripts run in package's store directory, not project root
//! - On Unix: child spawned in its own process group; timeout kills the
//!   entire group (not just the direct child), preventing orphaned subprocesses
//! - On Windows: `Child::kill()` terminates the process tree via `TerminateProcess`

pub(crate) mod build_cache;
mod bundled_node_gyp;
mod hints;
mod lifecycle_tools;
pub use lpm_sandbox::{output_wait, process_tree};
mod package_dir;
pub mod sandbox_env;
#[cfg(any(windows, test))]
mod sandbox_node;
mod script_execution;
mod scripts;
mod trust;

#[cfg(test)]
mod tests;

/// `bin/node-gyp.js` of the npm installed beside the `node` a script finds
/// first on `path`, when that `node` belongs to no package.
pub fn npm_node_gyp_beside_node_on(path: &std::ffi::OsStr) -> Option<PathBuf> {
    bundled_node_gyp::BundledNodeGyp::beside_node_on(path).map(|bundled| bundled.script)
}

/// A Node installation under `prefix` whose npm ships `node-gyp`, and the
/// directory to put on `PATH` for it.
#[cfg(test)]
pub fn node_with_npm_for_test(prefix: &Path) -> PathBuf {
    bundled_node_gyp::tests::node_with_npm(prefix, "11.2.0", "")
}

use self::build_cache::{
    BuildCacheInvocation, BuildCacheScratch, BuildMarkerState, RuntimeAbiContext,
    build_key_for_package, collect_native_outputs, compute_runtime_abi_context,
    compute_runtime_abi_context_for_project, has_any_native_output, is_cacheable_native_build,
    marker_matches_current_build, marker_requires_key_validation, read_build_marker,
    read_v2_graph_key_digest, remove_build_marker_durably, write_build_marker_v2,
};
#[cfg(test)]
pub use self::hints::scriptable_package_rows;
pub use self::hints::{all_scripted_packages_trusted_in_context, show_install_build_hint};
pub use self::lifecycle_tools::{RegistryPackages, script_reach};
#[cfg(test)]
use self::package_dir::prepare_live_package_dir;
use self::package_dir::prepare_live_package_dir_for_root;
#[cfg(test)]
use self::sandbox_env::build_sanitized_env;
pub use self::script_execution::NPM_CONFIG_NODE_GYP;
use self::script_execution::PreparedPackageScripts;
pub use self::script_execution::{
    PublishReads, build_lifecycle_path as publish_lifecycle_path, execute_publish_lifecycle_script,
    xcrun_cache_variable,
};
#[cfg(test)]
use self::scripts::toposort_packages;
use self::scripts::{
    BUILD_MARKER, BuildCacheMetrics, BuiltPackageSummary, FailureOutput, PackageFailure,
    RebuildWarning, ScriptablePackage, SkippedPackage, collect_skipped_packages,
    count_untrusted_unbuilt, package_build_layers, print_approvals_a_dry_run_left,
    read_lifecycle_scripts, rebuild_dry_run_envelope, rebuild_package_label,
    rebuild_summary_envelope, run_reaches_the_sandbox, scripts_word, select_named_package_mask,
    select_named_packages, sort_and_dedup_skipped, warn_stale_trusted_deps,
    widen_to_build_by_policy,
};
pub use self::scripts::{OptionalBuildFailure, RebuildPackageIdentity, RebuildRunReport};
pub use self::trust::TrustReason;
#[cfg(test)]
use self::trust::evaluate_trust;
use self::trust::evaluate_trust_with_hash;

use crate::install_ui;
use crate::script_policy_config::ScriptPolicy;
use lpm_common::LpmError;
use lpm_common::color::Painted;
use lpm_sandbox::SandboxMode;
use lpm_security::EXECUTED_INSTALL_PHASES;
use lpm_store::{PackageBaselineLayout, V2BaselineIndex};
use rayon::prelude::*;
use std::path::{Path, PathBuf};
use std::time::Duration;

const DEFAULT_SCRIPT_TIMEOUT_SECS: u64 = 300;
const MAX_CONCURRENT_LIFECYCLE_BUILDS: usize = 4;

/// Compute a compact `"node-abi-<modules>-<arch>"` tag for the effective Node
/// runtime of `project_dir` (reusing the persistent `native-runtimes/v1` probe
/// cache). Used to isolate scriptable/native packages in workspaces whose
/// members pin heterogeneous Node.js versions.
pub(crate) fn compute_runtime_abi_tag_for_project(project_dir: &Path) -> Option<String> {
    let ctx = compute_runtime_abi_context_for_project(project_dir)?;
    Some(format!("node-abi-{}-{}", ctx.node_abi, ctx.arch))
}

/// Shared lazy RuntimeAbiContext probe cache for a single project directory so
/// callers checking multiple packages (such as `build_state` capture) probe the
/// effective Node ABI at most once.
pub(crate) struct ProjectRuntimeAbiCache {
    project_dir: PathBuf,
    abi: std::sync::OnceLock<Option<RuntimeAbiContext>>,
}

impl ProjectRuntimeAbiCache {
    pub(crate) fn new(project_dir: &Path) -> Self {
        Self {
            project_dir: project_dir.to_path_buf(),
            abi: std::sync::OnceLock::new(),
        }
    }

    fn get(&self) -> Option<&RuntimeAbiContext> {
        self.abi
            .get_or_init(|| compute_runtime_abi_context_for_project(&self.project_dir))
            .as_ref()
    }
}

/// Returns `true` only when `.lpm-built` carries a script-hash marker
/// (`sha256-...`) or v2 marker matching `script_hash` (and, for native
/// packages, the active Node ABI/arch and compiled `.node` outputs). Native
/// build cache keys (64-char hex) depend on runtime/toolchain inputs validated
/// by the rebuild pipeline, so native-build packages stay pending rather than
/// being suppressed by a stale marker.
pub(crate) fn package_has_valid_build_marker(
    pkg_dir: &Path,
    name: &str,
    scripts: &std::collections::HashMap<String, String>,
    script_hash: &str,
    runtime_abi: &ProjectRuntimeAbiCache,
) -> bool {
    let Ok(state) = read_build_marker(&pkg_dir.join(BUILD_MARKER)) else {
        return false;
    };
    match &state {
        BuildMarkerState::Absent => false,
        BuildMarkerState::Present { key, v2: Some(_) } => {
            if key.as_deref().is_some_and(|k| !k.starts_with("sha256-")) {
                return false;
            }
            marker_matches_current_build(&state, pkg_dir, name, scripts, Some(script_hash), || {
                runtime_abi.get()
            })
        }
        BuildMarkerState::Present {
            key: Some(key),
            v2: None,
        } => key.starts_with("sha256-") && key == script_hash && !has_any_native_output(pkg_dir),
        BuildMarkerState::Present {
            key: None,
            v2: None,
        } => false,
    }
}

#[derive(Default)]
struct PackageExecutionResult {
    successes: usize,
    failures: Vec<PackageFailure>,
    optional_failures: Vec<OptionalBuildFailure>,
    warnings: Vec<RebuildWarning>,
    completed_scripts: usize,
    built_packages: Vec<RebuildPackageIdentity>,
    built_store_paths: Vec<PathBuf>,
    already_built_packages: Vec<SkippedPackage>,
    build_cache: BuildCacheMetrics,
    /// The linked folders the package's scripts ran without, each with why.
    withheld_links: Vec<(PathBuf, lifecycle_tools::WithheldReason)>,
}

fn elapsed_millis(duration: Duration) -> u64 {
    duration.as_millis().min(u128::from(u64::MAX)) as u64
}

fn name_matches_specific_request(name: &str, requests: &[String]) -> bool {
    requests.iter().any(|request| {
        name == request
            || name
                .strip_suffix(request.as_str())
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

fn rebuild_store_version(
    package_path: &Path,
    project_dir: &Path,
    v3_root: &Path,
    v2_root: &Path,
    graph_key_digest: Option<&str>,
) -> Result<lpm_store::StoreVersion, LpmError> {
    if package_path.starts_with(v3_root) {
        return Ok(lpm_store::StoreVersion::V3);
    }
    if package_path.starts_with(v2_root) {
        return Ok(lpm_store::StoreVersion::V2);
    }
    let (project_links, _) = lpm_linker::v2::resolve_installed_virtual_store_root(project_dir);
    let in_project_links = package_path.starts_with(&project_links)
        || project_links
            .canonicalize()
            .ok()
            .zip(package_path.canonicalize().ok())
            .is_some_and(|(links, pkg)| pkg.starts_with(links));
    if in_project_links {
        return Ok(match lpm_store::StoreVersion::from_env() {
            lpm_store::StoreVersion::V3 => lpm_store::StoreVersion::V3,
            _ => lpm_store::StoreVersion::V2,
        });
    }
    if graph_key_digest.is_some() {
        return Err(LpmError::Store(
            "package has a virtual-store graph identity but its install path is outside the v2 and v3 stores"
                .to_string(),
        ));
    }
    Ok(lpm_store::StoreVersion::V2)
}

/// Pre-evaluated `--query` match set passed from `lpm-cli` into `rebuild::run`.
///
/// Callers supplying a matcher must evaluate `--query` under the project
/// install lock after preserving `denyAll` and verifying `require_decided()`,
/// because `rebuild::run` only intersects matched locked packages.
pub trait RebuildQueryMatcher: Send + Sync {
    fn selector(&self) -> &str;
    fn is_empty(&self) -> bool;
    fn matches_locked_package(&self, lp: &lpm_lockfile::LockedPackage) -> bool;
    fn matches_locked_package_with_instance_id(
        &self,
        lp: &lpm_lockfile::LockedPackage,
        instance_id: Option<lpm_common::PackageInstanceId>,
    ) -> bool {
        let _ = instance_id;
        self.matches_locked_package(lp)
    }
    fn matches_locked_package_for_importer(
        &self,
        lp: &lpm_lockfile::LockedPackage,
        instance_id: Option<lpm_common::PackageInstanceId>,
        importer: &str,
    ) -> bool {
        let _ = importer;
        self.matches_locked_package_with_instance_id(lp, instance_id)
    }
}

struct MemberQueryMatcher<'a> {
    inner: &'a dyn RebuildQueryMatcher,
    member: &'a lpm_lockfile::MergedMemberProjection,
}

impl RebuildQueryMatcher for MemberQueryMatcher<'_> {
    fn selector(&self) -> &str {
        self.inner.selector()
    }

    fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    fn matches_locked_package(&self, lp: &lpm_lockfile::LockedPackage) -> bool {
        self.inner.matches_locked_package_for_importer(
            lp,
            self.member.remapped_optional_instance_id(lp.instance_id),
            &self.member.importer,
        )
    }

    fn matches_locked_package_with_instance_id(
        &self,
        lp: &lpm_lockfile::LockedPackage,
        instance_id: Option<lpm_common::PackageInstanceId>,
    ) -> bool {
        self.inner.matches_locked_package_for_importer(
            lp,
            self.member.remapped_optional_instance_id(instance_id),
            &self.member.importer,
        )
    }
}

struct PreflightedExecution {
    sandbox_options: lpm_sandbox::SandboxOptions,
    resolved_sandbox_mode: crate::sandbox_config::ResolvedSandboxMode,
    managed_runtime_hint: lpm_runner::bin_path::ManagedRuntimeHint,
}

struct PlannedMemberRebuild {
    member_dir: PathBuf,
    lockfile: std::sync::Arc<lpm_lockfile::Lockfile>,
    project_config: crate::script_policy_config::ScriptPolicyConfig,
    effective_policy: ScriptPolicy,
    policy: lpm_security::SecurityPolicy,
    requested_capabilities: crate::capability::CapabilitySet,
    baseline_index: V2BaselineIndex,
    registry_packages: lifecycle_tools::RegistryPackages,
    project_tool_publishers: Vec<PathBuf>,
    workspace_folders: lifecycle_tools::WorkspaceFolders,
    scriptable_packages: Vec<ScriptablePackage>,
    scriptable_query_matched: Vec<bool>,
    named_selected_indices: Vec<usize>,
    to_build_indices: Vec<usize>,
    preflighted_execution: Option<PreflightedExecution>,
}

#[derive(Default)]
struct WorkspacePathSummary {
    is_built: bool,
    any_trusted_or_allowed: bool,
    matched_query: bool,
    claimed_for_build: bool,
}

#[derive(Default)]
struct MemberExecutionSummary {
    successes: usize,
    failures: Vec<PackageFailure>,
    optional_failures: Vec<OptionalBuildFailure>,
    warnings: Vec<RebuildWarning>,
    completed_scripts: usize,
    built_packages: Vec<RebuildPackageIdentity>,
    built_store_paths: Vec<PathBuf>,
    already_built_packages: Vec<SkippedPackage>,
    build_cache_metrics: BuildCacheMetrics,
    withheld_links: Vec<(PathBuf, &'static str)>,
}

#[allow(clippy::too_many_arguments)]
pub fn run<'fut>(
    project_dir: &'fut Path,
    specific_packages: &'fut [String],
    all: bool,
    query_filter: Option<&'fut dyn RebuildQueryMatcher>,
    dry_run: bool,
    force: bool,
    timeout_secs: Option<u64>,
    json_output: bool,
    deny_all: bool,
    // Sandbox flag trio. `no_sandbox` flips execution to
    // [`SandboxMode::Disabled`] AND skips env scrubbing — the legacy
    // `--unsafe-full-env` partner was removed in the beta-cleanup pass. `strict_sandbox` opts INTO outbound network
    // denial via the [`crate::sandbox_config::resolve_sandbox_mode_from_chain`]
    // precedence resolver. `sandbox_log` flips to
    // [`SandboxMode::LogOnly`] — strictly diagnostic, never a
    // soft-enforcement substitute by contract. `no_sandbox`
    // and `strict_sandbox` are mutually exclusive at the clap layer
    // (`conflicts_with_all`) so they never both arrive `true`.
    no_sandbox: bool,
    strict_sandbox: bool,
    sandbox_log: bool,
    // already-resolved effective script policy.
    // The caller (main.rs for `lpm rebuild`, install.rs for autoBuild)
    // runs the full precedence chain before calling and hands the
    // final value here. uses this only to pick the blocked-
    // packages messaging (triage → `lpm approve-scripts`, deny/allow
    // → unchanged); adds tier-based auto-trust for greens
    // under [`ScriptPolicy::Triage`].
    effective_policy: ScriptPolicy,
    cli_policy_override: Option<ScriptPolicy>,
    // In-memory advisor-approved
    // `(name, version)` set from this install's
    // [`crate::triage_advisor_session::AdvisorSession`]. Standalone
    // `lpm rebuild` invocations pass `None` — the trust manifest is
    // the only authority. The install path's autoBuild call passes
    // `Some(session.approvals())` so amber packages the advisor
    // approved this run can execute their scripts without a
    // persistent `trustedDependencies` entry.
    advisor_approvals: Option<
        &'fut std::collections::HashSet<crate::triage_advisor_session::AdvisorApprovalKey>,
    >,
) -> lpm_common::BoxFuture<'fut, Result<(), LpmError>> {
    Box::pin(async move {
        crate::commands::install::workspace_lockfile::scope_member_project_mutation(
            project_dir,
            async move {
                run_with_report_and_query(
                    project_dir,
                    specific_packages,
                    all,
                    query_filter,
                    dry_run,
                    force,
                    timeout_secs,
                    json_output,
                    deny_all,
                    no_sandbox,
                    strict_sandbox,
                    sandbox_log,
                    effective_policy,
                    cli_policy_override,
                    advisor_approvals,
                    true,
                    None,
                    ProvenanceCheck::Lockfile,
                    true,
                    false,
                    true,
                )
                .await
            },
        )
        .await
        .map(|_| ())
    })
}

#[allow(clippy::too_many_arguments)]
pub fn run_with_report<'fut>(
    project_dir: &'fut Path,
    specific_packages: &'fut [String],
    all: bool,
    dry_run: bool,
    force: bool,
    timeout_secs: Option<u64>,
    json_output: bool,
    deny_all: bool,
    no_sandbox: bool,
    strict_sandbox: bool,
    sandbox_log: bool,
    effective_policy: ScriptPolicy,
    advisor_approvals: Option<
        &'fut std::collections::HashSet<crate::triage_advisor_session::AdvisorApprovalKey>,
    >,
    emit_summary: bool,
    policy_project_dir: Option<&'fut Path>,
    provenance_check: ProvenanceCheck,
) -> lpm_common::BoxFuture<'fut, Result<RebuildRunReport, LpmError>> {
    Box::pin(async move {
        run_with_report_and_query(
            project_dir,
            specific_packages,
            all,
            None,
            dry_run,
            force,
            timeout_secs,
            json_output,
            deny_all,
            no_sandbox,
            strict_sandbox,
            sandbox_log,
            effective_policy,
            None,
            advisor_approvals,
            emit_summary,
            policy_project_dir,
            provenance_check,
            false,
            specific_packages.is_empty(),
            false,
        )
        .await
    })
}

tokio::task_local! {
    static SCOPED_REBUILD_LPM_ROOT: lpm_common::LpmRoot;
    static SCOPED_REBUILD_TRUSTED_DEPS: Option<lpm_workspace::TrustedDependencies>;
}

pub(crate) async fn scope_rebuild_lpm_root<F: std::future::Future>(
    lpm_root: lpm_common::LpmRoot,
    future: F,
) -> F::Output {
    SCOPED_REBUILD_LPM_ROOT.scope(lpm_root, future).await
}

pub(crate) async fn scope_rebuild_trusted_dependencies_override<F: std::future::Future>(
    trusted_dependencies: Option<lpm_workspace::TrustedDependencies>,
    future: F,
) -> F::Output {
    SCOPED_REBUILD_TRUSTED_DEPS
        .scope(trusted_dependencies, future)
        .await
}

pub(super) fn active_rebuild_lpm_root() -> Result<lpm_common::LpmRoot, LpmError> {
    match SCOPED_REBUILD_LPM_ROOT.try_with(Clone::clone) {
        Ok(root) => Ok(root),
        Err(_) => lpm_common::LpmRoot::from_env(),
    }
}

fn active_rebuild_trusted_dependencies_override() -> Option<lpm_workspace::TrustedDependencies> {
    SCOPED_REBUILD_TRUSTED_DEPS
        .try_with(Clone::clone)
        .ok()
        .flatten()
}

#[allow(clippy::too_many_arguments)]
async fn run_with_report_and_query(
    project_dir: &Path,
    specific_packages: &[String],
    all: bool,
    query_filter: Option<&dyn RebuildQueryMatcher>,
    dry_run: bool,
    force: bool,
    timeout_secs: Option<u64>,
    json_output: bool,
    deny_all: bool,
    no_sandbox: bool,
    strict_sandbox: bool,
    sandbox_log: bool,
    effective_policy: ScriptPolicy,
    cli_policy_override: Option<ScriptPolicy>,
    advisor_approvals: Option<
        &std::collections::HashSet<crate::triage_advisor_session::AdvisorApprovalKey>,
    >,
    emit_summary: bool,
    policy_project_dir: Option<&Path>,
    provenance_check: ProvenanceCheck,
    expand_workspace_at_root: bool,
    allow_optional_build_failures: bool,
    reconcile_bins_after_build: bool,
) -> Result<RebuildRunReport, LpmError> {
    // hold the shared store lock across rebuild —
    // it traverses store package dirs to read package.json, compute
    // script hashes, and (for already-built check) inspect the
    // `.lpm-built` markers. A concurrent `lpm cache prune --apply` could
    // remove an entry mid-traversal without this gate.
    let lock_path = active_rebuild_lpm_root()?.store_lock();
    let effective_policy_dir = policy_project_dir.unwrap_or(project_dir);
    if expand_workspace_at_root
        && lpm_workspace::is_same_directory(effective_policy_dir, project_dir)
        && let Ok(importer_set) = lpm_lockfile::ImporterSet::read(
            project_dir,
            lpm_lockfile::ImporterScope::SelectedOrAllAtRoot,
        )
        && importer_set.covers_workspace()
    {
        return lpm_common::with_shared_lock_async(
            lock_path,
            run_workspace_under_store_lock(
                project_dir,
                importer_set,
                specific_packages,
                all,
                query_filter,
                dry_run,
                force,
                timeout_secs,
                json_output,
                deny_all,
                no_sandbox,
                strict_sandbox,
                sandbox_log,
                cli_policy_override,
                advisor_approvals,
                emit_summary,
                provenance_check,
                allow_optional_build_failures,
                reconcile_bins_after_build,
            ),
        )
        .await;
    }
    lpm_common::with_shared_lock_async(
        lock_path,
        run_under_store_lock(
            project_dir,
            specific_packages,
            all,
            query_filter,
            dry_run,
            force,
            timeout_secs,
            json_output,
            deny_all,
            no_sandbox,
            strict_sandbox,
            sandbox_log,
            effective_policy,
            advisor_approvals,
            emit_summary,
            effective_policy_dir,
            provenance_check,
            allow_optional_build_failures,
            reconcile_bins_after_build,
        ),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_workspace_under_store_lock(
    project_dir: &Path,
    importer_set: lpm_lockfile::ImporterSet,
    specific_packages: &[String],
    all: bool,
    query_filter: Option<&dyn RebuildQueryMatcher>,
    dry_run: bool,
    force: bool,
    timeout_secs: Option<u64>,
    json_output: bool,
    deny_all: bool,
    no_sandbox: bool,
    strict_sandbox: bool,
    sandbox_log: bool,
    cli_policy_override: Option<ScriptPolicy>,
    advisor_approvals: Option<
        &std::collections::HashSet<crate::triage_advisor_session::AdvisorApprovalKey>,
    >,
    emit_summary: bool,
    provenance_check: ProvenanceCheck,
    allow_optional_build_failures: bool,
    reconcile_bins_after_build: bool,
) -> Result<RebuildRunReport, LpmError> {
    let global_config = lpm_cli_config::GlobalConfig::load_checked()?;
    let cancelled = crate::install_recovery::cancellation_flag();
    crate::security_floor::clear_recorded_suppressions();
    debug_assert!(
        !(no_sandbox && strict_sandbox),
        "`no_sandbox` and `strict_sandbox` are mutually exclusive; never both true"
    );

    let force_security_floor = global_config
        .get_bool("force-security-floor")
        .unwrap_or(false);
    let root_config =
        crate::script_policy_config::ScriptPolicyConfig::try_from_package_json(project_dir)?;
    if deny_all || root_config.deny_all {
        if json_output {
            let mut report = if dry_run {
                rebuild_dry_run_envelope(&[], &[], &[], &[], force_security_floor)
            } else {
                rebuild_summary_envelope(
                    0,
                    &[],
                    &[],
                    &[],
                    &[],
                    force_security_floor,
                    &BuildCacheMetrics::default(),
                )
            };
            report["denied_all"] = serde_json::json!(true);
            if emit_summary {
                println!("{}", serde_json::to_string_pretty(&report)?);
            }
        } else {
            install_ui::warn(
                "Script execution denied. All scripts are blocked by --deny-all or lpm.scripts.denyAll config.",
            );
        }
        return Ok(RebuildRunReport::default());
    }

    let lpm_root = active_rebuild_lpm_root()?;
    let user_bound = crate::security_approval::authorized_capability_user_bound();
    let strict_provenance = provenance_check == ProvenanceCheck::Lockfile
        && crate::provenance_fetch::AvailabilityMode::from_config(
            global_config.get_sigstore_availability().as_deref(),
        )?
        .is_strict();
    let provenance_scope = if strict_provenance {
        Some(crate::provenance_fetch::VerificationScope::from_config(
            global_config.get_sigstore_scope().as_deref(),
        )?)
    } else {
        None
    };

    // Only merge the workspace lockfile when `--query` needs remapped instance IDs.
    let member_inputs: Vec<(
        String,
        PathBuf,
        std::sync::Arc<lpm_lockfile::Lockfile>,
        Option<lpm_lockfile::MergedMemberProjection>,
    )> = if query_filter.is_some() {
        let merged = importer_set.merge().map_err(|e| {
            LpmError::NotFound(format!(
                "No usable lpm.lock found. Run `lpm install` first: {e}"
            ))
        })?;
        merged
            .members
            .into_iter()
            .map(|member| {
                let member_dir = importer_set.importer_dir(&member.importer);
                let importer = member.importer.clone();
                let lockfile = std::sync::Arc::clone(&member.lockfile);
                (importer, member_dir, lockfile, Some(member))
            })
            .collect()
    } else {
        let mut inputs = Vec::with_capacity(importer_set.importers().len());
        for importer in importer_set.importers() {
            let lockfile = importer_set.project(importer).map_err(|e| {
                LpmError::NotFound(format!(
                    "No usable lpm.lock found. Run `lpm install` first: {e}"
                ))
            })?;
            inputs.push((
                importer.to_string(),
                importer_set.importer_dir(importer),
                std::sync::Arc::new(lockfile),
                None,
            ));
        }
        inputs
    };

    let rebuild_start = std::time::Instant::now();
    let mut planned_members = Vec::new();
    let mut suspended_store_paths = std::collections::HashSet::new();

    // Phase 1: Plan and validate every workspace member before running any script.
    for (importer, member_dir, member_lockfile, merged_member) in member_inputs {
        if member_lockfile.packages.is_empty() && importer != "." {
            continue;
        }
        let project_config =
            crate::script_policy_config::ScriptPolicyConfig::try_from_package_json(&member_dir)?;
        if deny_all || project_config.deny_all {
            continue;
        }
        let member_effective_policy =
            crate::script_policy_config::resolve_script_policy_with_security(
                &member_dir,
                cli_policy_override,
                &project_config,
                json_output,
            )?;
        let policy = crate::commands::install::security_policy_with_workspace_denials(&member_dir);
        crate::security_approval::ensure_project_policy_authorized(
            &member_dir,
            json_output,
            crate::security_approval::ApprovalSource::ProjectConfig,
        )?;
        let requested_capabilities =
            crate::capability::CapabilitySet::from_project(&member_dir.join("package.json"))
                .map_err(|e| LpmError::PackageJson(format!("{e}")))?;

        let member_matcher = query_filter.and_then(|inner| {
            merged_member
                .as_ref()
                .map(|member| MemberQueryMatcher { inner, member })
        });
        let member_query_ref: Option<&dyn RebuildQueryMatcher> = member_matcher
            .as_ref()
            .map(|m| m as &dyn RebuildQueryMatcher);

        if let Some(match_set) = member_query_ref
            && match_set.is_empty()
            && (json_output || policy.trusted_dependencies.is_empty())
        {
            continue;
        }

        let baseline_index = V2BaselineIndex::for_project(&member_dir, &lpm_root);
        let instance_baselines = crate::build_state::build_all_instance_baselines(
            &member_dir,
            &baseline_index,
            &member_lockfile,
        );
        let registry_packages = lifecycle_tools::RegistryPackages::of(&member_lockfile);
        let project_tool_publishers =
            lifecycle_tools::project_tool_publishers(&member_lockfile, |instance_id| {
                Some(
                    instance_baselines
                        .get(&instance_id)?
                        .first()?
                        .package_dir
                        .clone(),
                )
            });
        let workspace_folders =
            lifecycle_tools::WorkspaceFolders::of_project(&member_dir, lpm_root.root());

        let filter_for_named_request = !specific_packages.is_empty() || member_query_ref.is_some();
        let trusted_dep_names: std::collections::HashSet<String> =
            if filter_for_named_request && !json_output {
                policy
                    .trusted_dependencies
                    .iter()
                    .map(|(name, _)| name)
                    .collect()
            } else {
                std::collections::HashSet::new()
            };

        let mut scriptable_packages = Vec::new();
        let mut scriptable_query_matched = Vec::new();
        let member_runtime_abi: std::cell::OnceCell<Option<RuntimeAbiContext>> =
            std::cell::OnceCell::new();

        for lp in &member_lockfile.packages {
            let matches_query = member_query_ref.is_none_or(|set| set.matches_locked_package(lp));
            if filter_for_named_request {
                let matches_request = if member_query_ref.is_some() {
                    matches_query
                } else {
                    name_matches_specific_request(&lp.name, specific_packages)
                };
                if !matches_request && !trusted_dep_names.contains(&lp.name) {
                    continue;
                }
            }
            let baselines: Vec<lpm_store::InstalledPackageBaseline> = match lp.instance_id {
                Some(instance_id) => instance_baselines
                    .get(&instance_id)
                    .map(|list| list.iter().map(|b| b.as_ref().clone()).collect())
                    .unwrap_or_default(),
                None => lpm_store::find_installed_package_baseline_by_identity_indexed(
                    &baseline_index,
                    &lpm_root,
                    &lp.name,
                    &lp.version,
                    lp.integrity.as_deref(),
                )
                .into_iter()
                .collect(),
            };
            if baselines.is_empty() {
                continue;
            }
            for baseline in baselines {
                let graph_key_digest = if baseline.layout == PackageBaselineLayout::V2 {
                    baseline_index
                        .graph_digest_for_package_dir(&baseline.package_dir)
                        .map(str::to_owned)
                        .or_else(|| read_v2_graph_key_digest(&baseline.package_dir))
                } else {
                    None
                };
                let pkg_dir = baseline.package_dir;
                let pristine_path = baseline.pristine_dir;
                let pkg_json_path = pkg_dir.join("package.json");

                let scripts = match read_lifecycle_scripts(&pkg_json_path)? {
                    Some(s) => s,
                    None => continue,
                };

                let script_hash = lpm_security::script_hash::compute_script_hash(&pkg_dir);
                let marker_path = pkg_dir.join(BUILD_MARKER);
                let marker_state = read_build_marker(&marker_path)?;
                let (is_built, build_marker_key) = match &marker_state {
                    BuildMarkerState::Absent => (false, None),
                    BuildMarkerState::Present { key, .. } => {
                        let current = marker_matches_current_build(
                            &marker_state,
                            &pkg_dir,
                            &lp.name,
                            &scripts,
                            script_hash.as_deref(),
                            || {
                                member_runtime_abi
                                    .get_or_init(|| {
                                        compute_runtime_abi_context_for_project(&member_dir)
                                    })
                                    .as_ref()
                            },
                        );
                        (current, key.clone())
                    }
                };

                let trust_reason = evaluate_trust_with_hash(
                    Some(&registry_packages),
                    &pkg_dir,
                    script_hash.as_deref(),
                    &lp.name,
                    &lp.version,
                    lp.integrity.as_deref(),
                    &scripts,
                    &policy,
                    &member_dir,
                    member_effective_policy,
                    force_security_floor,
                    &requested_capabilities,
                    &user_bound,
                    advisor_approvals,
                );
                let is_trusted = trust_reason.is_trusted();

                if trust_reason == TrustReason::BindingDrift && !json_output {
                    install_ui::warn_untrusted(&format!(
                        "{}: stored approval drifted (script changed since approval). \
                             Re-run `lpm approve-scripts {}` to re-review.",
                        lp.name, lp.name,
                    ));
                }
                if trust_reason == TrustReason::LegacyName && !json_output {
                    install_ui::warn_untrusted(&format!(
                        "{}: legacy bare-name trustedDependencies entry — run \
                             `lpm approve-scripts {}` to upgrade to a strict (script-hash-bound) approval",
                        lp.name, lp.name,
                    ));
                }
                if trust_reason == TrustReason::SuspendedByForceFloor {
                    suspended_store_paths.insert(pkg_dir.clone());
                }

                let wrapper_id = lp
                    .source
                    .as_deref()
                    .and_then(|s| lpm_lockfile::Source::parse(s).ok())
                    .and_then(|src| match src {
                        lpm_lockfile::Source::Registry { .. } => None,
                        other => Some(other.source_id()),
                    });

                scriptable_packages.push(ScriptablePackage {
                    instance_id: lp.instance_id,
                    name: lp.name.clone(),
                    version: lp.version.clone(),
                    integrity: lp.integrity.clone(),
                    wrapper_id,
                    store_path: pkg_dir,
                    pristine_path,
                    source_integrity: baseline.integrity,
                    graph_key_digest,
                    scripts,
                    is_built,
                    build_marker_key,
                    is_trusted,
                    trust_reason,
                    is_exclusively_optional: lp.optional,
                });
                scriptable_query_matched.push(matches_query);
            }
        }

        if !json_output {
            warn_stale_trusted_deps(&policy, &scriptable_packages);
        }

        planned_members.push(PlannedMemberRebuild {
            member_dir,
            lockfile: member_lockfile,
            project_config,
            effective_policy: member_effective_policy,
            policy,
            requested_capabilities,
            baseline_index,
            registry_packages,
            project_tool_publishers,
            workspace_folders,
            scriptable_packages,
            scriptable_query_matched,
            named_selected_indices: Vec::new(),
            to_build_indices: Vec::new(),
            preflighted_execution: None,
        });
    }

    if force_security_floor && !json_output && !suspended_store_paths.is_empty() {
        install_ui::warn_untrusted(&format!(
            "{} approval(s) suspended by \
             `force-security-floor = true` in ~/.lpm/config.toml. \
             Run `lpm security unlock floor-edit --global`, then `lpm config unset force-security-floor` to reactivate.",
            suspended_store_paths.len(),
        ));
    }

    if !specific_packages.is_empty() {
        let mut all_names = Vec::new();
        let mut flat_coords = Vec::new();
        for (member_idx, member) in planned_members.iter().enumerate() {
            for (pkg_idx, pkg) in member.scriptable_packages.iter().enumerate() {
                all_names.push(pkg.name.as_str());
                flat_coords.push((member_idx, pkg_idx));
            }
        }
        let selected_mask = select_named_package_mask(&all_names, specific_packages)?;
        for ((member_idx, pkg_idx), is_selected) in flat_coords.into_iter().zip(selected_mask) {
            if is_selected {
                planned_members[member_idx]
                    .named_selected_indices
                    .push(pkg_idx);
            }
        }
    }

    let raw_selected_per_member: Vec<Vec<usize>> = planned_members
        .iter()
        .map(|member| {
            if query_filter.is_some() {
                member
                    .scriptable_query_matched
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, &matched)| matched.then_some(idx))
                    .collect()
            } else if !specific_packages.is_empty() {
                member.named_selected_indices.clone()
            } else if all || member.effective_policy == ScriptPolicy::Allow {
                member
                    .scriptable_packages
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, pkg)| {
                        (pkg.trust_reason != TrustReason::BuildDenied).then_some(idx)
                    })
                    .collect()
            } else {
                member
                    .scriptable_packages
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, pkg)| pkg.is_trusted.then_some(idx))
                    .collect()
            }
        })
        .collect();

    // Two-pass store_path ownership resolution eliminates member-order dependence:
    // pass 1 lets members that already trust/allow a physical store path claim it
    // (including already-built paths so untrusted siblings do not trigger spurious
    // approval errors), and pass 2 assigns any remaining unclaimed paths.
    let mut claimed_owner_by_path: std::collections::HashMap<PathBuf, (usize, usize)> =
        std::collections::HashMap::new();
    for (member_idx, (member, raw_indices)) in planned_members
        .iter()
        .zip(&raw_selected_per_member)
        .enumerate()
    {
        for &idx in raw_indices {
            let pkg = &member.scriptable_packages[idx];
            let trusted_or_allowed = pkg.is_trusted
                || (member.effective_policy == ScriptPolicy::Allow
                    && pkg.trust_reason != TrustReason::BuildDenied);
            if trusted_or_allowed {
                claimed_owner_by_path
                    .entry(pkg.store_path.clone())
                    .or_insert((member_idx, idx));
            }
        }
    }
    for (member_idx, (member, raw_indices)) in planned_members
        .iter()
        .zip(&raw_selected_per_member)
        .enumerate()
    {
        for &idx in raw_indices {
            let pkg = &member.scriptable_packages[idx];
            claimed_owner_by_path
                .entry(pkg.store_path.clone())
                .or_insert((member_idx, idx));
        }
    }

    let mut dry_run_approvals = Vec::new();
    let mut combined_report = RebuildRunReport::default();

    for (member_idx, member) in planned_members.iter_mut().enumerate() {
        let selected_indices: Vec<usize> = raw_selected_per_member[member_idx]
            .iter()
            .copied()
            .filter(|&idx| {
                claimed_owner_by_path.get(&member.scriptable_packages[idx].store_path)
                    == Some(&(member_idx, idx))
            })
            .collect();
        let selected_for_policy: Vec<&ScriptablePackage> = selected_indices
            .iter()
            .map(|&idx| &member.scriptable_packages[idx])
            .collect();

        if (all || !specific_packages.is_empty() || query_filter.is_some())
            && member.effective_policy != ScriptPolicy::Allow
            && selected_for_policy.iter().any(|pkg| !pkg.is_trusted)
        {
            let mut requested_packages = selected_for_policy
                .iter()
                .filter(|pkg| !pkg.is_trusted)
                .map(|pkg| pkg.name.clone())
                .collect::<Vec<_>>();
            requested_packages.sort_unstable();
            requested_packages.dedup();
            let authorized_policy =
                crate::script_policy_config::resolve_script_policy_with_security_for_packages(
                    &member.member_dir,
                    Some(ScriptPolicy::Allow),
                    &member.project_config,
                    json_output,
                    &requested_packages,
                )?;
            if authorized_policy != ScriptPolicy::Allow {
                return Err(LpmError::SecurityFloor(
                    "the security floor blocks explicit execution of untrusted scripts".to_string(),
                ));
            }
        }

        combined_report
            .covered_packages
            .extend(selected_for_policy.iter().map(|pkg| {
                (
                    pkg.name.clone(),
                    pkg.version.clone(),
                    pkg.integrity.clone(),
                    pkg.instance_id,
                )
            }));

        let effective_force = force || !specific_packages.is_empty();
        let run_reaches_sandbox = run_reaches_the_sandbox(&selected_for_policy, effective_force);

        let mut to_build_indices = Vec::new();
        for &idx in &selected_indices {
            let pkg = &member.scriptable_packages[idx];
            let needs_build = effective_force
                || !pkg.is_built
                || (!dry_run && marker_requires_key_validation(pkg));
            if needs_build {
                to_build_indices.push(idx);
            }
        }

        if let Some(scope) = provenance_scope {
            let to_build_refs: Vec<&ScriptablePackage> = to_build_indices
                .iter()
                .map(|&idx| &member.scriptable_packages[idx])
                .collect();
            trust::require_lockfile_provenance(
                &to_build_refs,
                &member.lockfile,
                &member.policy.trusted_dependencies,
                scope,
            )?;
        }

        if dry_run {
            if run_reaches_sandbox {
                for approval in crate::sandbox_config::sandbox_approvals_a_run_needs(
                    &member.member_dir,
                    no_sandbox,
                    strict_sandbox,
                    json_output,
                    &global_config,
                )? {
                    if !dry_run_approvals.contains(&approval) {
                        dry_run_approvals.push(approval);
                    }
                }
            }
        } else if !to_build_indices.is_empty() {
            // Preflight sandbox policy and managed runtimes for every executing
            // member before Phase 2 runs any member's lifecycle scripts.
            let (sandbox_options, resolved_sandbox_mode) =
                crate::sandbox_config::resolve_sandbox_mode_from_chain_with_global(
                    &member.member_dir,
                    no_sandbox,
                    strict_sandbox,
                    json_output,
                    &global_config,
                )?;
            let managed_runtime_hint =
                crate::run_runtime::resolve_managed_runtimes_for_rebuild(&member.member_dir)?;
            member.preflighted_execution = Some(PreflightedExecution {
                sandbox_options,
                resolved_sandbox_mode,
                managed_runtime_hint,
            });
        }

        member.to_build_indices = to_build_indices;
    }

    // A shared physical package is exclusively optional only if EVERY member
    // referencing it reaches it exclusively through optionalDependencies.
    let mut required_store_paths: std::collections::HashSet<PathBuf> =
        std::collections::HashSet::new();
    for member in &planned_members {
        for pkg in &member.scriptable_packages {
            if !pkg.is_exclusively_optional {
                required_store_paths.insert(pkg.store_path.clone());
            }
        }
    }
    if !required_store_paths.is_empty() {
        for member in &mut planned_members {
            for pkg in &mut member.scriptable_packages {
                if required_store_paths.contains(&pkg.store_path) {
                    pkg.is_exclusively_optional = false;
                }
            }
        }
    }

    let mut path_summaries: std::collections::HashMap<PathBuf, WorkspacePathSummary> =
        std::collections::HashMap::new();
    for member in &planned_members {
        for (idx, pkg) in member.scriptable_packages.iter().enumerate() {
            let summary = path_summaries.entry(pkg.store_path.clone()).or_default();
            summary.is_built |= pkg.is_built;
            summary.any_trusted_or_allowed |= pkg.is_trusted
                || (member.effective_policy == ScriptPolicy::Allow
                    && pkg.trust_reason != TrustReason::BuildDenied);
            summary.matched_query |= member.scriptable_query_matched[idx];
        }
        for &idx in &member.to_build_indices {
            if let Some(summary) =
                path_summaries.get_mut(&member.scriptable_packages[idx].store_path)
            {
                summary.claimed_for_build = true;
            }
        }
    }

    let any_scriptable = !path_summaries.is_empty();
    let total_scriptable = path_summaries.len();
    let already_built = path_summaries.values().filter(|s| s.is_built).count();
    let untrusted_unbuilt = path_summaries
        .values()
        .filter(|s| (force || !s.is_built) && !s.any_trusted_or_allowed && !s.claimed_for_build)
        .count();
    let matched_total = path_summaries.values().filter(|s| s.matched_query).count();
    let matched_built = path_summaries
        .values()
        .filter(|s| s.matched_query && s.is_built)
        .count();

    let all_to_build: Vec<&ScriptablePackage> = planned_members
        .iter()
        .flat_map(|member| {
            member
                .to_build_indices
                .iter()
                .map(|&idx| &member.scriptable_packages[idx])
        })
        .collect();

    let workspace_targeted_paths: Option<std::collections::HashSet<&Path>> =
        if !specific_packages.is_empty() || query_filter.is_some() {
            let mut set = std::collections::HashSet::new();
            for (member, raw_indices) in planned_members.iter().zip(&raw_selected_per_member) {
                for &idx in raw_indices {
                    set.insert(member.scriptable_packages[idx].store_path.as_path());
                }
            }
            Some(set)
        } else {
            None
        };
    let mut workspace_skipped = collect_skipped_packages(
        planned_members.iter().flat_map(|member| {
            member
                .scriptable_packages
                .iter()
                .map(move |pkg| (pkg, member.effective_policy))
        }),
        &all_to_build,
        workspace_targeted_paths.as_ref(),
        force,
        all,
        specific_packages.is_empty(),
    );

    if dry_run {
        if json_output {
            let json = rebuild_dry_run_envelope(
                &all_to_build,
                &workspace_skipped,
                &[],
                &dry_run_approvals,
                force_security_floor,
            );
            if emit_summary {
                println!("{}", serde_json::to_string_pretty(&json).unwrap());
            }
        } else if all_to_build.is_empty() {
            if !any_scriptable {
                if let Some(match_set) = query_filter {
                    install_ui::done_untrusted(&format!(
                        "No packages with lifecycle scripts matched selector `{}`.",
                        lpm_common::sanitize_terminal_inline(match_set.selector())
                    ));
                } else {
                    install_ui::done("No packages have lifecycle scripts · nothing to build");
                }
            } else if let Some(match_set) = query_filter {
                if matched_total == 0 {
                    install_ui::done_untrusted(&format!(
                        "No packages with lifecycle scripts matched selector `{}`.",
                        lpm_common::sanitize_terminal_inline(match_set.selector())
                    ));
                } else {
                    install_ui::done_untrusted(&format!(
                        "All {matched_built}/{matched_total} matched packages with scripts are already built."
                    ));
                    if !force {
                        eprintln!("  Use {} to rebuild.", "--force".dimmed());
                    }
                }
            } else if untrusted_unbuilt > 0 && !all && specific_packages.is_empty() {
                install_ui::warn_untrusted(&format!(
                    "{untrusted_unbuilt} package(s) are not in trustedDependencies and will be skipped."
                ));
                eprintln!(
                    "  Run {} to review and approve blocked packages.",
                    "lpm approve-scripts".bold(),
                );
            } else {
                install_ui::done_untrusted(&format!(
                    "All {already_built}/{total_scriptable} packages with scripts are already built."
                ));
                if !force {
                    eprintln!("  Use {} to rebuild.", "--force".dimmed());
                }
            }
            print_approvals_a_dry_run_left(&dry_run_approvals);
        } else {
            install_ui::phase_untrusted(&format!(
                "Dry run: {} package(s) would be built:",
                all_to_build.len()
            ));
            for pkg in &all_to_build {
                let trust = if pkg.is_trusted {
                    match pkg.trust_reason {
                        TrustReason::GreenTierUnderTriage => {
                            install_ui::green("trusted ✓ (green-tier auto-approval)")
                        }
                        _ => install_ui::green("trusted ✓"),
                    }
                } else {
                    install_ui::yellow("not trusted")
                };
                println!(
                    "\n{}",
                    crate::install_ui::terminal_line!(
                        "  {} {} ({})",
                        install_ui::bold(&pkg.name),
                        install_ui::dim(&format!("({})", pkg.version)),
                        trust,
                    )
                );
                for (phase, cmd) in &pkg.scripts {
                    println!(
                        "{}",
                        crate::install_ui::terminal_line!(
                            "    {}: {}",
                            phase,
                            install_ui::dim(cmd)
                        )
                    );
                }
            }
            print_approvals_a_dry_run_left(&dry_run_approvals);
        }
        return Ok(combined_report);
    }

    if all_to_build.is_empty() {
        if json_output {
            let json = rebuild_summary_envelope(
                0,
                &[],
                &[],
                &workspace_skipped,
                &[],
                force_security_floor,
                &BuildCacheMetrics::default(),
            );
            if emit_summary {
                println!("{}", serde_json::to_string_pretty(&json).unwrap());
            }
        } else if !any_scriptable {
            if let Some(match_set) = query_filter {
                install_ui::done_untrusted(&format!(
                    "No packages with lifecycle scripts matched selector `{}`.",
                    lpm_common::sanitize_terminal_inline(match_set.selector())
                ));
            } else {
                install_ui::done("No packages have lifecycle scripts · nothing to build");
            }
        } else if let Some(match_set) = query_filter {
            if matched_total == 0 {
                install_ui::done_untrusted(&format!(
                    "No packages with lifecycle scripts matched selector `{}`.",
                    lpm_common::sanitize_terminal_inline(match_set.selector())
                ));
            } else {
                install_ui::done_untrusted(&format!(
                    "All {matched_built}/{matched_total} matched packages with scripts are already built."
                ));
                if !force {
                    eprintln!("  Use {} to rebuild.", "--force".dimmed());
                }
            }
        } else if untrusted_unbuilt > 0 && !all && specific_packages.is_empty() {
            install_ui::warn_untrusted(&format!(
                "{untrusted_unbuilt} package(s) are not in trustedDependencies and will be skipped."
            ));
            eprintln!(
                "  Run {} to review and approve blocked packages.",
                "lpm approve-scripts".bold(),
            );
        } else {
            install_ui::done_untrusted(&format!(
                "All {already_built}/{total_scriptable} packages with scripts are already built."
            ));
            if !force {
                eprintln!("  Use {} to rebuild.", "--force".dimmed());
            }
        }
        return Ok(combined_report);
    }

    if !json_output {
        if untrusted_unbuilt > 0 && !all && specific_packages.is_empty() {
            install_ui::warn_untrusted(&format!(
                "{untrusted_unbuilt} package(s) are not in trustedDependencies and will be skipped."
            ));
            eprintln!(
                "  Run {} to review and approve blocked packages.",
                "lpm approve-scripts".bold(),
            );
        }
        install_ui::phase("Rebuilding lifecycle scripts for trusted packages");
        let green_auto_count = all_to_build
            .iter()
            .filter(|p| p.trust_reason == TrustReason::GreenTierUnderTriage)
            .count();
        if green_auto_count > 0 {
            install_ui::phase_untrusted(&format!(
                "  {green_auto_count} of these were auto-approved by green-tier classification \
                 (script-policy = \"triage\"). Run `lpm rebuild --dry-run` to see why."
            ));
        }
    }

    // Phase 2: Execute each owning member's planned builds under its own isolated context.
    let timeout = Duration::from_secs(timeout_secs.unwrap_or(DEFAULT_SCRIPT_TIMEOUT_SECS));
    let mut successes = 0usize;
    let mut completed_scripts = 0usize;
    let mut failures = Vec::new();
    let mut warnings = Vec::new();
    let mut build_cache_metrics = BuildCacheMetrics::default();
    let mut withheld_links = Vec::new();
    let mut rebuilt_store_paths: std::collections::HashSet<PathBuf> =
        std::collections::HashSet::new();
    let mut rebuilt_instance_ids: std::collections::HashSet<lpm_common::PackageInstanceId> =
        std::collections::HashSet::new();
    let mut emitted_env_filter_warning = false;

    for member in &mut planned_members {
        if member.to_build_indices.is_empty() {
            continue;
        }
        let preflighted = member.preflighted_execution.take();
        let to_build_refs: Vec<&ScriptablePackage> = member
            .to_build_indices
            .iter()
            .map(|&idx| &member.scriptable_packages[idx])
            .collect();
        let to_build_layers = package_build_layers(to_build_refs, &member.lockfile);
        let summary = execute_rebuild_packages(
            &lpm_root,
            &member.member_dir,
            &member.member_dir,
            &member.lockfile,
            &member.baseline_index,
            &member.registry_packages,
            &member.project_tool_publishers,
            &member.workspace_folders,
            &member.requested_capabilities,
            &to_build_layers,
            timeout,
            force || !specific_packages.is_empty(),
            json_output,
            no_sandbox,
            strict_sandbox,
            sandbox_log,
            provenance_check,
            allow_optional_build_failures,
            emitted_env_filter_warning,
            &cancelled,
            preflighted,
        )?;
        successes += summary.successes;
        completed_scripts += summary.completed_scripts;
        failures.extend(summary.failures);
        for warning in summary.warnings {
            if warning.code == "lifecycle_env_filtered" {
                emitted_env_filter_warning = true;
            }
            if !warnings.contains(&warning) {
                warnings.push(warning);
            }
        }
        workspace_skipped.extend(summary.already_built_packages);
        build_cache_metrics.merge(summary.build_cache_metrics);
        withheld_links.extend(summary.withheld_links);
        for path in summary.built_store_paths {
            rebuilt_store_paths.insert(path.canonicalize().unwrap_or(path));
        }
        for identity in &summary.built_packages {
            if let Some(id) = identity.3 {
                rebuilt_instance_ids.insert(id);
            }
        }
        combined_report
            .built_packages
            .extend(summary.built_packages);
        combined_report
            .optional_failures
            .extend(summary.optional_failures);
    }
    sort_and_dedup_skipped(&mut workspace_skipped);

    if reconcile_bins_after_build
        && !dry_run
        && (!rebuilt_store_paths.is_empty() || !rebuilt_instance_ids.is_empty())
    {
        for member in &planned_members {
            let member_uses_rebuilt = member.scriptable_packages.iter().any(|pkg| {
                pkg.instance_id
                    .is_some_and(|id| rebuilt_instance_ids.contains(&id))
                    || rebuilt_store_paths.contains(
                        &pkg.store_path
                            .canonicalize()
                            .unwrap_or_else(|_| pkg.store_path.clone()),
                    )
            }) || member.lockfile.root_resolutions.values().any(|res| {
                res.instance_id
                    .is_some_and(|id| rebuilt_instance_ids.contains(&id))
            });
            if member_uses_rebuilt {
                reconcile_bins_for_rebuilt_packages(
                    &member.member_dir,
                    &member.lockfile,
                    &rebuilt_instance_ids,
                    &rebuilt_store_paths,
                )?;
            }
        }
    }

    let built_summaries: Vec<BuiltPackageSummary> = combined_report
        .built_packages
        .iter()
        .map(BuiltPackageSummary::from_identity)
        .collect();
    if json_output {
        withheld_links.sort_unstable();
        withheld_links.dedup();
        let mut json = rebuild_summary_envelope(
            successes,
            &failures,
            &built_summaries,
            &workspace_skipped,
            &warnings,
            force_security_floor,
            &build_cache_metrics,
        );
        if !withheld_links.is_empty() {
            json["withheld_links"] = withheld_links
                .iter()
                .map(|(folder, reason)| {
                    serde_json::json!({ "folder": folder.display().to_string(), "reason": reason })
                })
                .collect();
        }
        if emit_summary {
            println!("{}", serde_json::to_string_pretty(&json).unwrap());
        }
    } else if failures.is_empty() {
        eprintln!();
        install_ui::done_untrusted(&format!(
            "Completed {completed_scripts} {}",
            scripts_word(completed_scripts),
        ));
        if untrusted_unbuilt > 0 && !all && specific_packages.is_empty() {
            let package_word = install_ui::packages_word(untrusted_unbuilt);
            install_ui::detail_line(crate::install_ui::terminal_line!(
                "  {} {} blocked {}",
                install_ui::dim("skipped:"),
                install_ui::section(&untrusted_unbuilt.to_string()),
                package_word,
            ));
            install_ui::detail_line(crate::install_ui::terminal_line!(
                "  {} {}",
                install_ui::dim("hint:"),
                "run lpm approve-scripts",
            ));
        }
        eprintln!();
        install_ui::done_line(crate::install_ui::terminal_line!(
            "Done · rebuild finished in {}",
            install_ui::green(&install_ui::format_duration(rebuild_start.elapsed())),
        ));
    } else {
        eprintln!();
        install_ui::warn_untrusted(&format!("{successes} succeeded, {} failed", failures.len()));
    }

    if !failures.is_empty() && json_output && emit_summary {
        Err(LpmError::ExitCode(1))
    } else if !failures.is_empty() {
        Err(LpmError::DependencyBuild(format!(
            "{} package(s) failed to build",
            failures.len()
        )))
    } else {
        Ok(combined_report)
    }
}

/// Where a rebuild's provenance requirement was already met.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProvenanceCheck {
    /// A standalone rebuild meets strict provenance availability the way
    /// an install replaying its lockfile does: from the lockfile's
    /// evidence.
    Lockfile,
    /// An install's own build: the install checked each package's
    /// provenance while fetching it, honouring its own flags.
    CheckedByInstall,
}

#[allow(clippy::too_many_arguments)]
async fn run_under_store_lock(
    project_dir: &Path,
    specific_packages: &[String],
    all: bool,
    query_filter: Option<&dyn RebuildQueryMatcher>,
    dry_run: bool,
    force: bool,
    timeout_secs: Option<u64>,
    json_output: bool,
    deny_all: bool,
    no_sandbox: bool,
    strict_sandbox: bool,
    sandbox_log: bool,
    effective_policy: ScriptPolicy,
    // see `run` for the contract.
    advisor_approvals: Option<
        &std::collections::HashSet<crate::triage_advisor_session::AdvisorApprovalKey>,
    >,
    emit_summary: bool,
    policy_project_dir: &Path,
    provenance_check: ProvenanceCheck,
    allow_optional_build_failures: bool,
    reconcile_bins_after_build: bool,
) -> Result<RebuildRunReport, LpmError> {
    let global_config = lpm_cli_config::GlobalConfig::load_checked()?;
    let cancelled = crate::install_recovery::cancellation_flag();
    crate::security_floor::clear_recorded_suppressions();
    // Defense-in-depth on the sandbox flag pair. The CLI boundary
    // (clap `conflicts_with_all` on `--no-sandbox` ⊥ `--strict-sandbox`
    // / `--paranoid`) is the primary guard, but `rebuild::run` is also
    // reachable from internal callers (autoBuild during `lpm install`).
    // Asserting here catches a future caller that wires both true —
    // a combination users can never reach via the parser. Debug-only
    // so release builds stay hot-path clean.
    debug_assert!(
        !(no_sandbox && strict_sandbox),
        "`no_sandbox` and `strict_sandbox` are mutually exclusive; never both true"
    );

    // Check deny-all: --deny-all flag or lpm.scripts.denyAll config.
    //: consolidated into the ScriptPolicyConfig loader so
    // the package.json read is a single pass across all four keys
    // (scriptPolicy, autoBuild, denyAll, trustedScopes).
    let project_config =
        crate::script_policy_config::ScriptPolicyConfig::try_from_package_json(policy_project_dir)?;
    if deny_all || project_config.deny_all {
        if json_output {
            let force_floor = global_config
                .get_bool("force-security-floor")
                .unwrap_or(false);
            let mut report = if dry_run {
                rebuild_dry_run_envelope(&[], &[], &[], &[], force_floor)
            } else {
                rebuild_summary_envelope(
                    0,
                    &[],
                    &[],
                    &[],
                    &[],
                    force_floor,
                    &BuildCacheMetrics::default(),
                )
            };
            report["denied_all"] = serde_json::json!(true);
            if emit_summary {
                println!("{}", serde_json::to_string_pretty(&report)?);
            }
        } else {
            install_ui::warn(
                "Script execution denied. All scripts are blocked by --deny-all or lpm.scripts.denyAll config.",
            );
        }
        return Ok(RebuildRunReport::default());
    }

    // `find_installed_package_baseline`
    // (via [`package_baseline_dir`]) prefers the v2/v3 virtual stores and falls
    // back to v1, so the post-install pipeline
    // doesn't blindly call the v1-only `PackageStore::package_dir`.
    // Without this, every virtual-store scripted package silently skipped
    // at the `pkg_json_path.exists()` check below — i.e., lifecycle
    // scripts never executed for virtual-store installs.
    let lpm_root = active_rebuild_lpm_root()?;
    let trusted_dependencies_override = active_rebuild_trusted_dependencies_override();
    let mut policy =
        crate::commands::install::security_policy_with_workspace_denials(policy_project_dir);
    if let Some(ref trusted) = trusted_dependencies_override {
        policy.trusted_dependencies = trusted.clone();
    }

    // Load lockfile to get installed packages with their scripts
    let owned_lockfile = crate::commands::install::workspace_lockfile::read_project(project_dir)
        .map_err(|e| {
            LpmError::NotFound(format!(
                "No usable lpm.lock found. Run `lpm install` first: {e}"
            ))
        })?;
    let lockfile = &owned_lockfile;

    // Read the force-security-floor
    // kill-switch once per invocation and thread it through every
    // [`evaluate_trust`] call below. When set, approvals in
    // `package.json > lpm > trustedDependencies` are suspended (the
    // match becomes [`TrustReason::SuspendedByForceFloor`]); the
    // summary below emits a single warning if any approvals were
    // suspended so the user can discover the flag is active.
    let force_security_floor = global_config
        .get_bool("force-security-floor")
        .unwrap_or(false);

    if let Some(ref trusted) = trusted_dependencies_override {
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

    // Parse the project's capability
    // request and read the user's configured bounds. Both values
    // flow into every `evaluate_trust` call below; baseline
    // defaults short-circuit cleanly so projects that don't
    // declare `lpm.scripts.{passEnv, readProject, sandboxLimits}`
    // see zero behavior change.
    let requested_capabilities =
        crate::capability::CapabilitySet::from_project(&policy_project_dir.join("package.json"))
            .map_err(|e| LpmError::PackageJson(format!("{e}")))?;
    let user_bound = crate::security_approval::authorized_capability_user_bound();

    // Short-circuit before building virtual-store baselines when `--query`
    // matched zero packages and no stale-trustedDependencies check is needed.
    if let Some(match_set) = query_filter
        && match_set.is_empty()
        && (json_output || policy.trusted_dependencies.is_empty())
    {
        if json_output {
            let result = if dry_run {
                rebuild_dry_run_envelope(&[], &[], &[], &[], force_security_floor)
            } else {
                rebuild_summary_envelope(
                    0,
                    &[],
                    &[],
                    &[],
                    &[],
                    force_security_floor,
                    &BuildCacheMetrics::default(),
                )
            };
            if emit_summary {
                println!("{}", serde_json::to_string_pretty(&result).unwrap());
            }
        } else {
            install_ui::done_untrusted(&format!(
                "No packages with lifecycle scripts matched selector `{}`.",
                lpm_common::sanitize_terminal_inline(match_set.selector())
            ));
        }
        return Ok(RebuildRunReport::default());
    }

    // Build the virtual-store link-entry index once before the per-package loop,
    // scoped to this project's tree. A global scan is ambiguous when
    // same-coordinate packages coexist; the project-scoped walk avoids
    // returning a sibling project's patched copy of the same package.
    let baseline_index = V2BaselineIndex::for_project(project_dir, &lpm_root);
    let instance_baselines =
        crate::build_state::build_all_instance_baselines(project_dir, &baseline_index, lockfile);

    let registry_packages = lifecycle_tools::RegistryPackages::of(lockfile);
    let project_tool_publishers =
        lifecycle_tools::project_tool_publishers(lockfile, |instance_id| {
            Some(
                instance_baselines
                    .get(&instance_id)?
                    .first()?
                    .package_dir
                    .clone(),
            )
        });
    let workspace_folders =
        lifecycle_tools::WorkspaceFolders::of_project(project_dir, lpm_root.root());

    // Collect packages that have lifecycle scripts.
    // When specific package names are requested, inspect only matching packages
    // (plus trustedDependencies names needed for stale-entry warnings in text
    // mode) and defer scanning unrelated packages unless the all-already-built
    // text summary actually needs global totals.
    let filter_for_named_request = !specific_packages.is_empty() || query_filter.is_some();
    let trusted_dep_names: std::collections::HashSet<String> =
        if filter_for_named_request && !json_output {
            policy
                .trusted_dependencies
                .iter()
                .map(|(name, _)| name)
                .collect()
        } else {
            std::collections::HashSet::new()
        };
    let mut skipped_during_named_filter: Vec<&lpm_lockfile::LockedPackage> = Vec::new();
    let mut scriptable_packages: Vec<ScriptablePackage> = Vec::new();
    let mut scriptable_query_matched: Vec<bool> = Vec::new();
    let project_runtime_abi: std::cell::OnceCell<Option<RuntimeAbiContext>> =
        std::cell::OnceCell::new();

    for lp in &lockfile.packages {
        let matches_query = query_filter.is_none_or(|set| set.matches_locked_package(lp));
        if filter_for_named_request {
            let matches_request = if query_filter.is_some() {
                matches_query
            } else {
                name_matches_specific_request(&lp.name, specific_packages)
            };
            if !matches_request && !trusted_dep_names.contains(&lp.name) {
                if query_filter.is_none() {
                    skipped_during_named_filter.push(lp);
                }
                continue;
            }
        }
        // Virtual-store / flat-hoisted lookup routed through the invocation-local
        // index. Under flat `--linker=hoisted`, a single instance may be
        // materialized into multiple nested directories; emit one
        // `ScriptablePackage` per physical copy so every copy runs its lifecycle
        // scripts and receives its build marker.
        let baselines: Vec<lpm_store::InstalledPackageBaseline> = match lp.instance_id {
            Some(instance_id) => instance_baselines
                .get(&instance_id)
                .map(|list| list.iter().map(|b| b.as_ref().clone()).collect())
                .unwrap_or_default(),
            None => lpm_store::find_installed_package_baseline_by_identity_indexed(
                &baseline_index,
                &lpm_root,
                &lp.name,
                &lp.version,
                lp.integrity.as_deref(),
            )
            .into_iter()
            .collect(),
        };
        if baselines.is_empty() {
            continue;
        }
        for baseline in baselines {
            let graph_key_digest = if baseline.layout == PackageBaselineLayout::V2 {
                baseline_index
                    .graph_digest_for_package_dir(&baseline.package_dir)
                    .map(str::to_owned)
                    .or_else(|| read_v2_graph_key_digest(&baseline.package_dir))
            } else {
                None
            };
            let pkg_dir = baseline.package_dir;
            let pristine_path = baseline.pristine_dir;
            let pkg_json_path = pkg_dir.join("package.json");

            let scripts = match read_lifecycle_scripts(&pkg_json_path)? {
                Some(s) => s,
                _ => continue,
            };

            let script_hash = lpm_security::script_hash::compute_script_hash(&pkg_dir);
            let marker_path = pkg_dir.join(BUILD_MARKER);
            let marker_state = read_build_marker(&marker_path)?;
            let (is_built, build_marker_key) = match &marker_state {
                BuildMarkerState::Absent => (false, None),
                BuildMarkerState::Present { key, .. } => {
                    let current = marker_matches_current_build(
                        &marker_state,
                        &pkg_dir,
                        &lp.name,
                        &scripts,
                        script_hash.as_deref(),
                        || {
                            project_runtime_abi
                                .get_or_init(|| {
                                    compute_runtime_abi_context_for_project(project_dir)
                                })
                                .as_ref()
                        },
                    );
                    (current, key.clone())
                }
            };

            // trust decision
            // now flows through the shared [`evaluate_trust`] helper so
            // `rebuild::run` and `all_scripted_packages_trusted` cannot
            // disagree. The helper composes the strict gate (same fn
            // `lpm install` uses to populate `build-state.json`) with the
            // `is_scope_trusted` scope glob AND the green-tier auto-
            // trust path (*active only under
            // [`ScriptPolicy::Triage`]).
            let trust_reason = evaluate_trust_with_hash(
                Some(&registry_packages),
                &pkg_dir,
                script_hash.as_deref(),
                &lp.name,
                &lp.version,
                lp.integrity.as_deref(),
                &scripts,
                &policy,
                policy_project_dir,
                effective_policy,
                force_security_floor,
                &requested_capabilities,
                &user_bound,
                advisor_approvals,
            );
            let is_trusted = trust_reason.is_trusted();

            // Surface drift to the user — even though the script is skipped,
            // they need to know WHY so they can re-review with `lpm approve-scripts`.
            if trust_reason == TrustReason::BindingDrift && !json_output {
                install_ui::warn_untrusted(&format!(
                    "{}: stored approval drifted (script changed since approval). \
                         Re-run `lpm approve-scripts {}` to re-review.",
                    lp.name, lp.name,
                ));
            }
            // Surface legacy bare-name entries with a soft deprecation warning,
            // so users migrate to the strict binding form. Only emit when the
            // strict gate was the deciding factor (the helper returns
            // `LegacyName` only when `TrustMatch::LegacyNameOnly` won AND
            // scope did not).
            if trust_reason == TrustReason::LegacyName && !json_output {
                install_ui::warn_untrusted(&format!(
                    "{}: legacy bare-name trustedDependencies entry — run \
                         `lpm approve-scripts {}` to upgrade to a strict (script-hash-bound) approval",
                    lp.name, lp.name,
                ));
            }

            // Derive `wrapper_id` from `lp.source` so the per-package
            // wrapper lookup matches the linker's segment shape. For
            // Registry sources (the common case) `wrapper_id` is `None`
            // and the segment is `<safe>@<version>`; for everything else
            // we pass through `Source::source_id()`. A malformed or
            // missing `source` collapses to `None` (matches pre-
            // behavior — old paths silently fell back to the store anyway).
            let wrapper_id = lp
                .source
                .as_deref()
                .and_then(|s| lpm_lockfile::Source::parse(s).ok())
                .and_then(|src| match src {
                    lpm_lockfile::Source::Registry { .. } => None,
                    other => Some(other.source_id()),
                });

            scriptable_packages.push(ScriptablePackage {
                instance_id: lp.instance_id,
                name: lp.name.clone(),
                version: lp.version.clone(),
                integrity: lp.integrity.clone(),
                wrapper_id,
                store_path: pkg_dir,
                pristine_path,
                source_integrity: baseline.integrity,
                graph_key_digest,
                scripts,
                is_built,
                build_marker_key,
                is_trusted,
                trust_reason,
                is_exclusively_optional: lp.optional,
            });
            scriptable_query_matched.push(matches_query);
        }
    }

    // If the kill-switch suspended any
    // approvals, emit a single summary line so users don't get
    // one warning per affected package (potentially dozens). The
    // individual BindingDrift / LegacyName warnings above stay
    // per-package because they're package-specific remediation
    // ("re-approve THIS package"); suspension is a machine-wide
    // state with a single user-level remediation, so one line
    // is the right shape.
    if force_security_floor && !json_output {
        let suspended_count = scriptable_packages
            .iter()
            .filter(|p| p.trust_reason == TrustReason::SuspendedByForceFloor)
            .count();
        if suspended_count > 0 {
            install_ui::warn_untrusted(&format!(
                "{suspended_count} approval(s) suspended by \
                 `force-security-floor = true` in ~/.lpm/config.toml. \
                 Run `lpm security unlock floor-edit --global`, then `lpm config unset force-security-floor` to reactivate."
            ));
        }
    }

    if scriptable_packages.is_empty() && specific_packages.is_empty() {
        if json_output {
            let result = if dry_run {
                rebuild_dry_run_envelope(&[], &[], &[], &[], force_security_floor)
            } else {
                rebuild_summary_envelope(
                    0,
                    &[],
                    &[],
                    &[],
                    &[],
                    force_security_floor,
                    &BuildCacheMetrics::default(),
                )
            };
            if emit_summary {
                println!("{}", serde_json::to_string_pretty(&result).unwrap());
            }
        } else if let Some(match_set) = query_filter {
            install_ui::done_untrusted(&format!(
                "No packages with lifecycle scripts matched selector `{}`.",
                lpm_common::sanitize_terminal_inline(match_set.selector())
            ));
            warn_stale_trusted_deps(&policy, &scriptable_packages);
        } else {
            install_ui::done("No packages have lifecycle scripts · nothing to build");
            warn_stale_trusted_deps(&policy, &scriptable_packages);
        }
        return Ok(RebuildRunReport::default());
    }

    // Warn about stale trustedDependencies entries
    if !json_output {
        warn_stale_trusted_deps(&policy, &scriptable_packages);
    }

    // Determine which packages to build
    let selected_for_policy: Vec<&ScriptablePackage> = if query_filter.is_some() {
        scriptable_packages
            .iter()
            .zip(&scriptable_query_matched)
            .filter_map(|(package, &matched)| matched.then_some(package))
            .collect()
    } else if !specific_packages.is_empty() {
        select_named_packages(&scriptable_packages, specific_packages)?
    } else {
        widen_to_build_by_policy(&scriptable_packages, all, effective_policy)
    };
    let standalone_targeted_paths: Option<std::collections::HashSet<&Path>> =
        if query_filter.is_some() || !specific_packages.is_empty() {
            Some(
                selected_for_policy
                    .iter()
                    .map(|pkg| pkg.store_path.as_path())
                    .collect(),
            )
        } else {
            None
        };
    if (all || !specific_packages.is_empty() || query_filter.is_some())
        && effective_policy != ScriptPolicy::Allow
        && selected_for_policy
            .iter()
            .any(|package| !package.is_trusted)
    {
        let mut requested_packages = selected_for_policy
            .iter()
            .filter(|package| !package.is_trusted)
            .map(|package| package.name.clone())
            .collect::<Vec<_>>();
        requested_packages.sort_unstable();
        requested_packages.dedup();
        let authorized_policy =
            crate::script_policy_config::resolve_script_policy_with_security_for_packages(
                policy_project_dir,
                Some(ScriptPolicy::Allow),
                &project_config,
                json_output,
                &requested_packages,
            )?;
        if authorized_policy != ScriptPolicy::Allow {
            return Err(LpmError::SecurityFloor(
                "the security floor blocks explicit execution of untrusted scripts".to_string(),
            ));
        }
    }
    let covered_packages = selected_for_policy
        .iter()
        .map(|pkg| {
            (
                pkg.name.clone(),
                pkg.version.clone(),
                pkg.integrity.clone(),
                pkg.instance_id,
            )
        })
        .collect::<Vec<_>>();

    let effective_force = force || !specific_packages.is_empty();
    let run_reaches_sandbox = run_reaches_the_sandbox(&selected_for_policy, effective_force);

    // Filter out already-built (unless --force or explicitly named packages)
    let to_build: Vec<&ScriptablePackage> = if effective_force {
        selected_for_policy
    } else {
        selected_for_policy
            .into_iter()
            .filter(|p| !p.is_built || (!dry_run && marker_requires_key_validation(p)))
            .collect()
    };

    if provenance_check == ProvenanceCheck::Lockfile
        && crate::provenance_fetch::AvailabilityMode::from_config(
            global_config.get_sigstore_availability().as_deref(),
        )?
        .is_strict()
    {
        trust::require_lockfile_provenance(
            &to_build,
            lockfile,
            &policy.trusted_dependencies,
            crate::provenance_fetch::VerificationScope::from_config(
                global_config.get_sigstore_scope().as_deref(),
            )?,
        )?;
    }

    let to_build_layers = package_build_layers(to_build, lockfile);
    let to_build = to_build_layers
        .iter()
        .flatten()
        .copied()
        .collect::<Vec<_>>();

    // The sandbox is chosen only once scripts are about to run, so a
    // preview says what that choice will need.
    let dry_run_approvals = if dry_run && run_reaches_sandbox {
        crate::sandbox_config::sandbox_approvals_a_run_needs(
            policy_project_dir,
            no_sandbox,
            strict_sandbox,
            json_output,
            &global_config,
        )?
    } else {
        Vec::new()
    };

    let mut skipped_packages = collect_skipped_packages(
        scriptable_packages
            .iter()
            .map(|pkg| (pkg, effective_policy)),
        &to_build,
        standalone_targeted_paths.as_ref(),
        force,
        all,
        specific_packages.is_empty(),
    );

    if to_build.is_empty() {
        if json_output {
            let result = if dry_run {
                rebuild_dry_run_envelope(
                    &to_build,
                    &skipped_packages,
                    &[],
                    &dry_run_approvals,
                    force_security_floor,
                )
            } else {
                rebuild_summary_envelope(
                    0,
                    &[],
                    &[],
                    &skipped_packages,
                    &[],
                    force_security_floor,
                    &BuildCacheMetrics::default(),
                )
            };
            if emit_summary {
                println!("{}", serde_json::to_string_pretty(&result).unwrap());
            }
        } else if let Some(match_set) = query_filter {
            if covered_packages.is_empty() {
                install_ui::done_untrusted(&format!(
                    "No packages with lifecycle scripts matched selector `{}`.",
                    lpm_common::sanitize_terminal_inline(match_set.selector())
                ));
            } else {
                let matched_total = covered_packages.len();
                let matched_built = scriptable_packages
                    .iter()
                    .zip(&scriptable_query_matched)
                    .filter(|(p, matched)| **matched && p.is_built)
                    .count();
                install_ui::done_untrusted(&format!(
                    "All {matched_built}/{matched_total} matched packages with scripts are already built."
                ));
                if !force {
                    eprintln!("  Use {} to rebuild.", "--force".dimmed());
                }
            }
            print_approvals_a_dry_run_left(&dry_run_approvals);
        } else {
            let mut total = scriptable_packages.len();
            let mut built = scriptable_packages.iter().filter(|p| p.is_built).count();
            for lp in &skipped_during_named_filter {
                let baseline = match lp.instance_id {
                    Some(instance_id) => instance_baselines
                        .get(&instance_id)
                        .and_then(|list| list.first())
                        .map(|baseline| baseline.as_ref().clone()),
                    None => lpm_store::find_installed_package_baseline_by_identity_indexed(
                        &baseline_index,
                        &lpm_root,
                        &lp.name,
                        &lp.version,
                        lp.integrity.as_deref(),
                    ),
                };
                let Some(baseline) = baseline else {
                    continue;
                };
                let pkg_dir = baseline.package_dir;
                let Some(scripts) = read_lifecycle_scripts(&pkg_dir.join("package.json"))? else {
                    continue;
                };
                total += 1;
                let script_hash = lpm_security::script_hash::compute_script_hash(&pkg_dir);
                let marker_state = read_build_marker(&pkg_dir.join(BUILD_MARKER))?;
                if marker_matches_current_build(
                    &marker_state,
                    &pkg_dir,
                    &lp.name,
                    &scripts,
                    script_hash.as_deref(),
                    || {
                        project_runtime_abi
                            .get_or_init(|| compute_runtime_abi_context_for_project(project_dir))
                            .as_ref()
                    },
                ) {
                    built += 1;
                }
            }
            // fix: distinguish "all built" from
            // "none trusted". The all-built success message was
            // firing under deny/triage when every scripted package
            // was untrusted, producing "All 0/N packages are
            // already built" — a misleading line that blamed
            // staleness for a trust-gate outcome, AND buried the
            // actionable pointer toward `lpm approve-scripts` /
            // `trustedDependencies`. The skipped-count warning
            // block further down was unreachable in this branch
            // because `return Ok(())` fired first. Now the
            // skipped-count warning is rendered inline here too,
            // gated on the same `!all && specific_packages.is_empty()`
            // guard it has below, so the deny and triage UX is
            // consistent whether the set is empty-because-built or
            // empty-because-untrusted. Surfaced by the
            // subprocess fixture.
            // close-out mirrors the `!= Allow`
            // guard on the non-empty-to_build warning site below —
            // "will be skipped" is false under allow because the
            // widening rule folds all scripted packages in. Under
            // the current widening, reaching this branch under
            // allow implies `to_build` is empty because all
            // scriptable packages are already built (force=false
            // filter empties the set); in that case
            // `count_untrusted_unbuilt(…, false)` is zero, so the
            // guard is defensive. Keeping it aligned with the other
            // site prevents a future change to the widening from
            // silently re-opening the spurious-warning path.
            let untrusted_unbuilt_count_local =
                count_untrusted_unbuilt(&scriptable_packages, force);
            if untrusted_unbuilt_count_local > 0
                && !all
                && specific_packages.is_empty()
                && effective_policy != ScriptPolicy::Allow
            {
                install_ui::warn_untrusted(&format!(
                    "{untrusted_unbuilt_count_local} package(s) are not in trustedDependencies and will be skipped."
                ));
                eprintln!(
                    "  Run {} to review and approve blocked packages.",
                    "lpm approve-scripts".bold(),
                );
            } else {
                install_ui::done_untrusted(&format!(
                    "All {built}/{total} packages with scripts are already built."
                ));
                if !force {
                    eprintln!("  Use {} to rebuild.", "--force".dimmed());
                }
            }
            print_approvals_a_dry_run_left(&dry_run_approvals);
        }
        return Ok(RebuildRunReport {
            covered_packages,
            built_packages: Vec::new(),
            optional_failures: Vec::new(),
        });
    }

    let timeout = Duration::from_secs(timeout_secs.unwrap_or(DEFAULT_SCRIPT_TIMEOUT_SECS));

    // Dry run — show what would be executed
    if dry_run {
        if json_output {
            let json = rebuild_dry_run_envelope(
                &to_build,
                &skipped_packages,
                &[],
                &dry_run_approvals,
                force_security_floor,
            );
            if emit_summary {
                println!("{}", serde_json::to_string_pretty(&json).unwrap());
            }
        } else {
            install_ui::phase_untrusted(&format!(
                "Dry run: {} package(s) would be built:",
                to_build.len()
            ));
            for pkg in &to_build {
                // when a package is trusted via
                // the green-tier auto-trust path (no manifest binding,
                // no scope match — only the Layer 1 static-gate
                // classifier + triage policy) surface that to the
                // user. Without this suffix a triage user who sees
                // `trusted ✓` next to a package they never added to
                // `trustedDependencies` has no visible explanation;
                // the suffix also makes it obvious which packages
                // move into the manual-review lane if the user flips
                // back to `deny`.
                let trust = if pkg.is_trusted {
                    match pkg.trust_reason {
                        TrustReason::GreenTierUnderTriage => {
                            install_ui::green("trusted ✓ (green-tier auto-approval)")
                        }
                        _ => install_ui::green("trusted ✓"),
                    }
                } else {
                    install_ui::yellow("not trusted")
                };
                println!(
                    "\n{}",
                    crate::install_ui::terminal_line!(
                        "  {} {} ({})",
                        install_ui::bold(&pkg.name),
                        install_ui::dim(&format!("({})", pkg.version)),
                        trust,
                    )
                );
                for (phase, cmd) in &pkg.scripts {
                    println!(
                        "{}",
                        crate::install_ui::terminal_line!(
                            "    {}: {}",
                            phase,
                            install_ui::dim(cmd)
                        )
                    );
                }
            }
            print_approvals_a_dry_run_left(&dry_run_approvals);
        }
        return Ok(RebuildRunReport {
            covered_packages,
            built_packages: Vec::new(),
            optional_failures: Vec::new(),
        });
    }

    // Warn if scripted packages are being skipped for lack of trust.
    //
    // under `script-policy = "triage"` the canonical
    // next step for an untrusted blocked package is `lpm approve-scripts`
    // (which renders the tier, lets the user review diffs, and writes
    // strict bindings into `trustedDependencies`). Pointing triage users
    // at the raw manifest edit is misleading — that bypasses the tiered
    // gate entirely. Under `deny` and `allow` the existing pointer stays:
    // deny expects hand-authored trust entries, and `allow` never reaches
    // this branch in practice (every package is trusted).
    //
    // The count is taken from `scriptable_packages` via the
    // [`count_untrusted_unbuilt`] helper, NOT from `to_build`. In the
    // default `lpm rebuild` path (no `--all`, no named args) `to_build`
    // is already filtered to trusted-only at the selection step
    // above, so a `to_build.iter().filter(|p| !p.is_trusted)` count
    // is structurally always zero and the warning never reaches the
    // user — a previous unreachable-code bug that also silently buried the
    // "Add to trustedDependencies" hint. Counting from the
    // pre-trust-filter set restores the intended UX and is what the
    // messaging swap actually needs to be observable. The
    // `!all && specific_packages.is_empty()` guard stays because
    // those two branches already run untrusted scripts directly (the
    // user has either opted in with `--all` or named packages
    // explicitly), so the skipped-packages framing is wrong there.
    //
    // the whole block is now gated on
    // `!json_output`, and the continuation pointer uses `eprintln!`
    // (stderr) instead of `println!` (stdout). The previous code
    // used `println!` for the "Add them to trustedDependencies"
    // pointer and lacked a `!json_output` guard — a latent bug
    // because the block was unreachable-code (the counter
    // issue). With the counter now reaching users, the stdout /
    // JSON-mode bleed is real: `--json` consumers parse stdout and
    // any human-readable continuation text on stdout breaks
    // `JSON.parse`. Surfaced by the subprocess integration
    // fixture which routes stdout through `serde_json::from_str`.
    // The adjacent slim warning already emits on stderr via
    // cliclack; routing the continuation there too keeps the
    // two-line UX visually grouped on the same stream.
    // close-out the "will be skipped" warning is
    // *about* untrusted packages that fell out of the default-branch
    // filter. Under `ScriptPolicy::Allow` the filter doesn't exclude
    // them anymore (the widening happens in
    // [`widen_to_build_by_policy`]), so calling them "skipped" is a
    // lie and the accompanying pointer toward
    // `trustedDependencies` / `lpm rebuild --all` is misdirection —
    // the allow user explicitly opted OUT of that lane. Suppress
    // under Allow. Deny and Triage keep the existing behavior:
    // untrusted scripted packages genuinely don't run, and the
    // pointer tells the user how to approve.
    let untrusted_unbuilt_count = count_untrusted_unbuilt(&scriptable_packages, force);
    if !json_output
        && untrusted_unbuilt_count > 0
        && !all
        && specific_packages.is_empty()
        && effective_policy != ScriptPolicy::Allow
    {
        install_ui::warn_untrusted(&format!(
            "{untrusted_unbuilt_count} package(s) are not in trustedDependencies and will be skipped."
        ));
        eprintln!(
            "  Run {} to review and approve blocked packages.",
            "lpm approve-scripts".bold(),
        );
    }

    if !json_output {
        install_ui::phase("Rebuilding lifecycle scripts for trusted packages");
        // summary line for green-tier auto-
        // approvals. Under `script-policy = "triage"`, the shared
        // [`evaluate_trust`] helper promotes packages whose lifecycle
        // scripts match the Layer 1 static-gate allowlist (the green-tier path) even
        // without a `trustedDependencies` entry. Most installs won't
        // have any; skip the line when the count is zero so quiet
        // builds stay quiet. The line is descriptive-only — it does
        // NOT change what runs or in which order.
        let green_auto_count = to_build
            .iter()
            .filter(|p| p.trust_reason == TrustReason::GreenTierUnderTriage)
            .count();
        if green_auto_count > 0 {
            install_ui::phase_untrusted(&format!(
                "  {green_auto_count} of these were auto-approved by green-tier classification \
                 (script-policy = \"triage\"). Run `lpm rebuild --dry-run` to see why."
            ));
        }
    }

    let rebuild_start = std::time::Instant::now();

    let MemberExecutionSummary {
        successes,
        failures,
        optional_failures,
        warnings,
        completed_scripts,
        built_packages,
        built_store_paths,
        already_built_packages,
        build_cache_metrics,
        mut withheld_links,
    } = execute_rebuild_packages(
        &lpm_root,
        project_dir,
        policy_project_dir,
        lockfile,
        &baseline_index,
        &registry_packages,
        &project_tool_publishers,
        &workspace_folders,
        &requested_capabilities,
        &to_build_layers,
        timeout,
        effective_force,
        json_output,
        no_sandbox,
        strict_sandbox,
        sandbox_log,
        provenance_check,
        allow_optional_build_failures,
        false,
        &cancelled,
        None,
    )?;
    if !already_built_packages.is_empty() {
        skipped_packages.extend(already_built_packages);
        sort_and_dedup_skipped(&mut skipped_packages);
    }

    if reconcile_bins_after_build && !dry_run && !built_packages.is_empty() {
        let rebuilt_instance_ids: std::collections::HashSet<lpm_common::PackageInstanceId> =
            built_packages.iter().filter_map(|id| id.3).collect();
        let rebuilt_store_paths: std::collections::HashSet<PathBuf> = built_store_paths
            .into_iter()
            .map(|path| path.canonicalize().unwrap_or(path))
            .collect();
        reconcile_bins_for_rebuilt_packages(
            project_dir,
            lockfile,
            &rebuilt_instance_ids,
            &rebuilt_store_paths,
        )?;
    }

    let built_summaries: Vec<BuiltPackageSummary> = built_packages
        .iter()
        .map(BuiltPackageSummary::from_identity)
        .collect();
    // Summary
    if json_output {
        withheld_links.sort_unstable();
        withheld_links.dedup();
        let mut json = rebuild_summary_envelope(
            successes,
            &failures,
            &built_summaries,
            &skipped_packages,
            &warnings,
            force_security_floor,
            &build_cache_metrics,
        );
        if !withheld_links.is_empty() {
            json["withheld_links"] = withheld_links
                .iter()
                .map(|(folder, reason)| {
                    serde_json::json!({ "folder": folder.display().to_string(), "reason": reason })
                })
                .collect();
        }
        if emit_summary {
            println!("{}", serde_json::to_string_pretty(&json).unwrap());
        }
    } else if failures.is_empty() {
        eprintln!();
        install_ui::done_untrusted(&format!(
            "Completed {completed_scripts} {}",
            scripts_word(completed_scripts),
        ));
        if untrusted_unbuilt_count > 0
            && !all
            && specific_packages.is_empty()
            && effective_policy != ScriptPolicy::Allow
        {
            let package_word = install_ui::packages_word(untrusted_unbuilt_count);
            install_ui::detail_line(crate::install_ui::terminal_line!(
                "  {} {} blocked {}",
                install_ui::dim("skipped:"),
                install_ui::section(&untrusted_unbuilt_count.to_string()),
                package_word,
            ));
            let hint = "run lpm approve-scripts";
            install_ui::detail_line(crate::install_ui::terminal_line!(
                "  {} {}",
                install_ui::dim("hint:"),
                hint,
            ));
        }
        eprintln!();
        install_ui::done_line(crate::install_ui::terminal_line!(
            "Done · rebuild finished in {}",
            install_ui::green(&install_ui::format_duration(rebuild_start.elapsed())),
        ));
    } else {
        eprintln!();
        install_ui::warn_untrusted(&format!("{successes} succeeded, {} failed", failures.len()));
    }

    if !failures.is_empty() && json_output && emit_summary {
        Err(LpmError::ExitCode(1))
    } else if !failures.is_empty() {
        Err(LpmError::DependencyBuild(format!(
            "{} package(s) failed to build",
            failures.len()
        )))
    } else {
        Ok(RebuildRunReport {
            covered_packages,
            built_packages,
            optional_failures,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_rebuild_packages(
    lpm_root: &lpm_common::LpmRoot,
    project_dir: &Path,
    policy_project_dir: &Path,
    lockfile: &lpm_lockfile::Lockfile,
    baseline_index: &V2BaselineIndex,
    registry_packages: &lifecycle_tools::RegistryPackages,
    project_tool_publishers: &[PathBuf],
    workspace_folders: &lifecycle_tools::WorkspaceFolders,
    requested_capabilities: &crate::capability::CapabilitySet,
    to_build_layers: &[Vec<&ScriptablePackage>],
    timeout: Duration,
    force: bool,
    json_output: bool,
    no_sandbox: bool,
    strict_sandbox: bool,
    sandbox_log: bool,
    #[cfg_attr(not(target_os = "macos"), allow(unused_variables))]
    provenance_check: ProvenanceCheck,
    allow_optional_build_failures: bool,
    suppress_human_env_filter_warning: bool,
    cancelled: &std::sync::atomic::AtomicBool,
    preflighted: Option<PreflightedExecution>,
) -> Result<MemberExecutionSummary, LpmError> {
    let total_to_build: usize = to_build_layers.iter().map(Vec::len).sum();
    // The links of a copied project lead to the packages of the original, which
    // a build here would change.
    if total_to_build > 0 && !crate::unshared_packages::owns_linked_packages(project_dir) {
        return Err(LpmError::Script(format!(
            "{} links to packages that belong to another project. Run `lpm install` there first",
            project_dir.display()
        )));
    }
    // A build is recorded under the policy the next install checks it with.
    let object_integrity_policy =
        lpm_cli_config::resolve_object_integrity_policy(&lpm_cli_config::GlobalConfig::load())?;
    let mut successes = 0usize;
    let mut failures = Vec::new();
    let mut optional_failures = Vec::new();
    let mut warnings = Vec::new();
    let mut completed_scripts = 0usize;
    let mut build_cache_metrics = BuildCacheMetrics::default();
    let mut built_packages = Vec::with_capacity(total_to_build);
    let mut built_store_paths = Vec::with_capacity(total_to_build);
    let mut already_built_packages = Vec::new();
    let mut withheld_links = Vec::new();
    let package_label_width = to_build_layers
        .iter()
        .flatten()
        .map(|pkg| rebuild_package_label(pkg).len())
        .max()
        .unwrap_or(0);
    let failed = FailureOutput {
        json: json_output,
        label_width: package_label_width,
    };

    let (sandbox_options, resolved_sandbox_mode, managed_runtime_hint) =
        if let Some(pre) = preflighted {
            (
                pre.sandbox_options,
                pre.resolved_sandbox_mode,
                pre.managed_runtime_hint,
            )
        } else {
            let (sandbox_options, resolved_sandbox_mode) =
                crate::sandbox_config::resolve_sandbox_mode_from_chain(
                    policy_project_dir,
                    no_sandbox,
                    strict_sandbox,
                    json_output,
                )?;
            let managed_runtime_hint =
                crate::run_runtime::resolve_managed_runtimes_for_rebuild(project_dir)?;
            (sandbox_options, resolved_sandbox_mode, managed_runtime_hint)
        };
    let read_project_full = matches!(
        requested_capabilities.read_project,
        crate::capability::ReadProjectMode::Full
    );
    let (sandbox_mode, scrub_env) = crate::sandbox_config::decide_runtime_sandbox_mode(
        no_sandbox,
        sandbox_log,
        resolved_sandbox_mode,
    );

    let managed_runtime_bins = managed_runtime_bin_dirs(&managed_runtime_hint);
    let mut managed_runtime_read_roots = managed_runtime_sandbox_read_roots(&managed_runtime_bins);

    let (mut sanitized_env, filtered_env_names) = if scrub_env {
        sandbox_env::build_env_with_approved_names_report(&requested_capabilities.pass_env)
            .map_err(LpmError::PackageJson)?
    } else {
        tracing::warn!(
            target: "lpm_cli::sandbox",
            "sandbox disabled — credential env vars will NOT be stripped and scripts run \
             WITHOUT filesystem / network containment."
        );
        let in_ci = std::env::var("CI").is_ok_and(|v| !v.is_empty())
            || std::env::var("GITHUB_ACTIONS").is_ok_and(|v| !v.is_empty());
        if in_ci {
            tracing::warn!(
                target: "lpm_cli::sandbox",
                "CI environment detected with sandbox disabled — review whether \
                 `--no-sandbox` / `[sandbox] mode = \"none\"` is intentional. \
                 Recommended: leave the default (strict via `LPM_STRICT_SANDBOX=1`) \
                 and gate any opt-out behind a CI-specific job that explicitly sets it."
            );
        }
        if !json_output {
            install_ui::warn(
                "sandbox disabled: credential env vars will NOT be stripped and scripts run \
                 WITHOUT filesystem / network containment.",
            );
            if in_ci {
                install_ui::warn(
                    "CI environment detected with sandbox disabled — confirm this is intentional. \
                     The default (containment ON) is the safer posture for CI.",
                );
            }
        }
        let full_env = std::env::vars_os()
            .filter(|(k, _)| {
                !k.eq_ignore_ascii_case(lpm_runner::script::LPM_INTERNAL_NESTED_PM_TRANSLATED_ENV)
                    && !k.eq_ignore_ascii_case(lpm_common::child_env::LPM_PM_SWITCHED_ENV)
                    && !k.eq_ignore_ascii_case(lpm_common::child_env::LPM_SESSION_LOG_FILE_ENV)
            })
            .collect::<sandbox_env::ChildEnvironment>();
        (full_env, Vec::new())
    };
    if !filtered_env_names.is_empty() {
        let joined = filtered_env_names.join(", ");
        let remediation = "Approve specific variables under `lpm.scripts.passEnv` in package.json and run `lpm security unlock capability-widen --project .`.".to_string();
        if !json_output && !suppress_human_env_filter_warning {
            install_ui::warn_untrusted(&format!(
                "Withheld environment variable(s) from lifecycle scripts: {joined}. {remediation}"
            ));
        }
        warnings.push(RebuildWarning {
            package: None,
            version: None,
            phase: None,
            code: "lifecycle_env_filtered",
            message: format!("Withheld environment variable(s) from lifecycle scripts: {joined}"),
            posture: None,
            confidence: "verified_policy",
            names: filtered_env_names,
            remediation: Some(remediation),
        });
    }
    prepend_managed_runtime_bins_to_env(&mut sanitized_env, &managed_runtime_bins);
    let unix_socket_connect_allow = sandbox_env::unix_socket_connect_allow(
        requested_capabilities
            .pass_env
            .iter()
            .filter_map(|name| sanitized_env.get(std::ffi::OsStr::new(name)))
            .map(std::ffi::OsString::as_os_str),
        sandbox_mode,
        &sandbox_options,
    );

    if !matches!(sandbox_mode, SandboxMode::Enforce) {
        lpm_store::v2::distrust_clone_guards();
        for package_dir in baseline_index.package_dirs() {
            lpm_store::drop_v2_link_guard(package_dir, lpm_root);
        }
    }
    let store_root = lpm_root.store_root();
    let home_dir = dirs::home_dir().ok_or_else(|| {
        LpmError::Sandbox(
            "cannot determine $HOME — sandbox needs it for the writable-cache allow list"
                .to_string(),
        )
    })?;

    let extra_write_dirs: Vec<PathBuf> = requested_capabilities
        .write_dirs
        .iter()
        .map(PathBuf::from)
        .collect();
    let extra_secret_read_allow: Vec<PathBuf> = requested_capabilities
        .read_allow
        .iter()
        .map(PathBuf::from)
        .collect();
    let tmpdir = std::env::temp_dir();
    let host_tools = script_execution::host_path(
        script_execution::inherited_path(script_execution::find_env_case_insensitive(
            &sanitized_env,
            "PATH",
        )),
        project_dir,
    );
    let volta_home_env = std::env::var_os("VOLTA_HOME").map(PathBuf::from);
    let selected_runtime = resolve_selected_lifecycle_runtime(
        &host_tools,
        &managed_runtime_bins,
        &home_dir,
        project_dir,
        volta_home_env.as_deref(),
    )?;
    managed_runtime_read_roots.extend(selected_runtime.read_roots);
    managed_runtime_read_roots.sort();
    managed_runtime_read_roots.dedup();
    if let Some(volta_home) = selected_runtime.volta_home
        && !sanitized_env
            .keys()
            .any(|k| k.eq_ignore_ascii_case("VOLTA_HOME"))
    {
        sanitized_env.insert("VOLTA_HOME".into(), volta_home.into_os_string());
    }

    if !matches!(sandbox_mode, SandboxMode::Disabled) {
        let prepare_spec = lpm_sandbox::SandboxSpec {
            package_dir: project_dir.to_path_buf(),
            project_dir: project_dir.to_path_buf(),
            package_name: "__lpm-prepare".to_string(),
            package_version: "0.0.0".to_string(),
            store_root: store_root.clone(),
            home_dir: home_dir.clone(),
            tmpdir: tmpdir.clone(),
            read_project_full: false,
            secret_read_allow: Vec::new(),
            dependency_read_dirs: Vec::new(),
            dependency_links: Vec::new(),
            dependency_package_roots: Vec::new(),
            workspace_read_dirs: Vec::new(),
            source_read_dirs: Vec::new(),
            unix_socket_connect_allow: Vec::new(),
            extra_write_dirs: extra_write_dirs.clone(),
        };
        lpm_sandbox::prepare_writable_dirs(&prepare_spec)
            .map_err(|e| LpmError::Sandbox(e.to_string()))?;
    }

    let mut effective_sandbox_posture = lpm_sandbox::SandboxPosture::Disabled;

    if !matches!(sandbox_mode, SandboxMode::Disabled) {
        let probe_spec = lpm_sandbox::SandboxSpec {
            package_dir: project_dir.to_path_buf(),
            project_dir: project_dir.to_path_buf(),
            package_name: "__lpm-sandbox-probe".to_string(),
            package_version: "0.0.0".to_string(),
            store_root: store_root.clone(),
            home_dir: home_dir.clone(),
            tmpdir: tmpdir.clone(),
            read_project_full: false,
            secret_read_allow: Vec::new(),
            dependency_read_dirs: Vec::new(),
            dependency_links: Vec::new(),
            dependency_package_roots: Vec::new(),
            workspace_read_dirs: Vec::new(),
            source_read_dirs: Vec::new(),
            unix_socket_connect_allow: Vec::new(),
            extra_write_dirs: Vec::new(),
        };
        let probe_sandbox = lpm_sandbox::new_for_platform_with_options(
            probe_spec,
            sandbox_mode,
            sandbox_options.clone(),
        )
        .map_err(|e| LpmError::Sandbox(e.to_string()))?;
        effective_sandbox_posture = probe_sandbox.posture();
        if let Some(line) = probe_sandbox.posture().degraded_warning_line() {
            tracing::warn!(target: "lpm_cli::sandbox", "{line}");
            if !json_output {
                install_ui::warn_untrusted(&line);
                install_ui::warn(
                    "strict sandbox requested but kernel-level network containment is NOT \
                     enforced under this posture. Lifecycle scripts can reach the network. \
                     Either upgrade to kernel >= 6.7 (landlock V4) or unset \
                     `[sandbox] allow-degraded = true` to fail-closed instead of falling back.",
                );
            }
        }
        drop(probe_sandbox);
    }

    #[cfg(windows)]
    let stuck_node = matches!(sandbox_mode, SandboxMode::Enforce)
        .then(|| sandbox_node::StuckNode::on_host(&sanitized_env, project_dir))
        .flatten();
    #[cfg(windows)]
    if let Some(node) = stuck_node
        && let Some(warning) = node.warning_once(timeout)
    {
        if json_output {
            tracing::warn!(target: "lpm_cli::sandbox", "{warning}");
        } else {
            crate::output::warn(&warning);
        }
    }

    let cache_preparation_start = std::time::Instant::now();
    let runtime_abi_context = compute_runtime_abi_context(&sanitized_env, project_dir);
    let build_cache_invocation = BuildCacheInvocation::prepare(
        lockfile,
        &sanitized_env,
        project_dir,
        sandbox_mode,
        &effective_sandbox_posture,
        &sandbox_options,
        &extra_write_dirs,
        &extra_secret_read_allow,
        requested_capabilities,
    );
    build_cache_metrics.preparation_ms = elapsed_millis(cache_preparation_start.elapsed());
    let active_node_version: Option<String> = build_cache_invocation
        .as_ref()
        .map(|inv| inv.runtime_version().to_string())
        .or_else(|| {
            sandbox_options
                .deny_outbound_network
                .then(|| {
                    probe_active_node_version(
                        selected_runtime.invocation_path.as_deref(),
                        &sanitized_env,
                    )
                })
                .flatten()
        });

    if !json_output
        && let Some(line) =
            crate::sandbox_config::strict_banner_for_runtime(sandbox_mode, resolved_sandbox_mode)
    {
        install_ui::warn_untrusted(line);
    }
    if sandbox_log {
        tracing::warn!(
            target: "lpm_cli::sandbox",
            "--sandbox-log: diagnostic mode only — rule triggers are LOGGED but NOT enforced. Do not treat a clean run as a safety signal."
        );
        if !json_output {
            install_ui::warn_line(sandbox_log_warning());
        }
    }

    let virtual_store_root = lpm_root.store_root();
    let v3_store_root = virtual_store_root.join("v3");
    let v2_store_root = virtual_store_root.join("v2");

    let lockfile_patch_entries: Vec<(
        String,
        crate::patch_engine::ParsedPatchKey,
        &lpm_lockfile::LockfilePatch,
    )> = lockfile
        .patches
        .iter()
        .filter_map(|(selector, patch)| {
            crate::patch_engine::parse_persisted_patch_key(selector)
                .ok()
                .map(|parsed| (selector.clone(), parsed, patch))
        })
        .collect();
    let lockfile_patch_index = crate::patch_engine::PatchIndex::build(&lockfile_patch_entries);
    let flat_hoisted_tool_index = lifecycle_tools::FlatHoistedToolIndex::for_project(project_dir);

    let lifecycle_pool = rayon::ThreadPoolBuilder::new()
        .num_threads(MAX_CONCURRENT_LIFECYCLE_BUILDS)
        .thread_name(|index| format!("lpm-rebuild-{index}"))
        .build()
        .map_err(|error| {
            LpmError::Io(std::io::Error::other(format!(
                "failed to start rebuild workers: {error}"
            )))
        })?;

    let mut previous_layer_dirs: Vec<PathBuf> = Vec::new();
    let mut failed_optional_ids: std::collections::HashSet<lpm_common::PackageInstanceId> =
        std::collections::HashSet::new();
    let mut failed_optional_coords: std::collections::HashSet<(String, String)> =
        std::collections::HashSet::new();
    for layer in to_build_layers {
        if let Some(invocation) = &build_cache_invocation
            && !previous_layer_dirs.is_empty()
        {
            invocation.invalidate_directories(previous_layer_dirs.drain(..));
        }
        let active_layer_directories = layer
            .iter()
            .filter_map(|package| package.store_path.canonicalize().ok())
            .collect::<std::collections::HashSet<_>>();
        let execute_layer = || {
            lifecycle_pool.install(|| {
                layer
                    .par_iter()
                    .map(|pkg| {
                        let pkg = *pkg;
                        let mut result = PackageExecutionResult::default();
                        if cancelled.load(std::sync::atomic::Ordering::Acquire) {
                            result.failures.push(PackageFailure::interrupted(pkg));
                            return result;
                        }
                        if pkg.is_exclusively_optional
                            && let Some(failed_dep) = optional_pkg_has_failed_required_dep(
                                pkg,
                                lockfile,
                                &failed_optional_ids,
                                &failed_optional_coords,
                            )
                        {
                            result.optional_failures.push(OptionalBuildFailure {
                                name: pkg.name.clone(),
                                version: pkg.version.clone(),
                                instance_id: pkg.instance_id,
                                script: "dependencies".to_string(),
                                reason: format!(
                                    "required dependency {failed_dep} failed to build"
                                ),
                            });
                            return result;
                        }
                        let mut script_failure = None;

                        let package_store_version = match rebuild_store_version(
                            &pkg.store_path,
                            project_dir,
                            &v3_store_root,
                            &v2_store_root,
                            pkg.graph_key_digest.as_deref(),
                        ) {
                            Ok(version) => version,
                            Err(error) => {
                                result.failures.push(failed.package(pkg, &error));
                                return result;
                            }
                        };
                        let virtual_store =
                            lpm_store::v2::Store::from_lpm_root_for_version_with_object_integrity_policy(
                                lpm_root,
                                package_store_version,
                                object_integrity_policy,
                            );
                        let _build_entry_lock =
                            if let Some(graph_key_digest) = pkg.graph_key_digest.as_deref() {
                                match virtual_store.acquire_build_entry_lock(graph_key_digest) {
                                    Ok(lock) => Some(lock),
                                    Err(error) => {
                                        result.failures.push(failed.package(
                                            pkg,
                                            &format_args!(
                                                "failed to lock package build state: {error}"
                                            ),
                                        ));
                                        return result;
                                    }
                                }
                            } else {
                                None
                            };

                        let live_pkg_dir = match prepare_live_package_dir_for_root(
                            project_dir,
                            &pkg.name,
                            &pkg.version,
                            pkg.wrapper_id.as_deref(),
                            &pkg.store_path,
                            &store_root,
                            Some(baseline_index),
                            Some(lpm_root),
                        ) {
                            Ok(d) => d,
                            Err(e) => {
                                result.failures.push(failed.package(pkg, &e));
                                return result;
                            }
                        };

                        let build_cache_scratch =
                            pkg.graph_key_digest.as_deref().and_then(|digest| {
                                match BuildCacheScratch::create(&live_pkg_dir, digest) {
                                    Ok(scratch) => Some(scratch),
                                    Err(error) => {
                                        tracing::debug!(
                                            "stable lifecycle scratch unavailable: {error}"
                                        );
                                        None
                                    }
                                }
                            });
                        let package_tmpdir = if build_cache_scratch.is_none() {
                            match tempfile::Builder::new()
                                .prefix("lpm-rebuild-")
                                .tempdir_in(&tmpdir)
                            {
                                Ok(directory) => Some(directory),
                                Err(error) => {
                                    result.failures.push(failed.package(pkg, &error));
                                    return result;
                                }
                            }
                        } else {
                            None
                        };
                        let scratch_path =
                            match (build_cache_scratch.as_ref(), package_tmpdir.as_ref()) {
                                (Some(scratch), _) => scratch.path(),
                                (_, Some(scratch)) => scratch.path(),
                                _ => {
                                    result.failures.push(failed.package(
                                        pkg,
                                        &"no scratch directory for its build",
                                    ));
                                    return result;
                                }
                            };
                        let script_tmpdir = scratch_path.join("tmp");
                        let (project_links_root, _) =
                            lpm_linker::v2::resolve_installed_virtual_store_root(project_dir);
                        let is_project_local_entry = live_pkg_dir
                            .canonicalize()
                            .ok()
                            .zip(project_links_root.canonicalize().ok())
                            .is_some_and(|(live, root)| live.starts_with(root));
                        let is_global_entry = live_pkg_dir
                            .canonicalize()
                            .ok()
                            .zip(virtual_store.paths().links_root().canonicalize().ok())
                            .is_some_and(|(live, root)| live.starts_with(root));
                        // A folder may have changed since this copy of it was made.
                        let built_from = live_pkg_dir
                            .ancestors()
                            .nth(pkg.name.split('/').count() + 1)
                            .and_then(lpm_store::v2::Store::link_entry_content);
                        // Without a record of the files a build leaves, an
                        // install that compares whole trees takes them for
                        // damage and puts the published ones back.
                        let record_global_build = || {
                            let link_dir = live_pkg_dir
                                .ancestors()
                                .nth(pkg.name.split('/').count() + 1);
                            if is_global_entry
                                && let Some(link_dir) = link_dir
                                && let Err(error) = virtual_store.record_built_link_snapshot(
                                    link_dir,
                                    &live_pkg_dir,
                                    &pkg.source_integrity,
                                    built_from.as_deref(),
                                )
                            {
                                tracing::warn!(
                                    "failed to record the build of {}@{}: {error}",
                                    pkg.name,
                                    pkg.version
                                );
                            }
                        };
                        let tools = match std::fs::create_dir(&script_tmpdir)
                            .map_err(|e| e.to_string())
                            .and_then(|()| {
                                let scope = if pkg.trust_reason == TrustReason::GreenTierUnderTriage
                                {
                                    lifecycle_tools::ToolScope::GreenTools {
                                        registry_packages,
                                        project_publishers: project_tool_publishers,
                                        scripts: &pkg.scripts,
                                    }
                                } else {
                                    lifecycle_tools::ToolScope::Dependencies
                                };
                                let active_links_root = if is_project_local_entry {
                                    project_links_root.clone()
                                } else {
                                    virtual_store.paths().links_root()
                                };
                                lifecycle_tools::LifecycleTools::prepare_with_lockfile(
                                    &live_pkg_dir,
                                    pkg.graph_key_digest.as_deref(),
                                    &active_links_root,
                                    scratch_path,
                                    scope,
                                    Some(&host_tools),
                                    workspace_folders,
                                    flat_hoisted_tool_index.as_ref(),
                                    Some(lockfile),
                                )
                            }) {
                            Ok(tools) => tools,
                            Err(error) => {
                                result.failures.push(failed.package(pkg, &error));
                                return result;
                            }
                        };
                        let key_start = std::time::Instant::now();
                        let mut build_key = build_cache_invocation
                            .as_ref()
                            .filter(|_| build_cache_scratch.is_some())
                            .filter(|_| {
                                !tools
                                    .read_dirs
                                    .iter()
                                    .any(|directory| active_layer_directories.contains(directory))
                            })
                            .and_then(|invocation| {
                                build_key_for_package(
                                    invocation,
                                    pkg,
                                    project_dir,
                                    &tools,
                                    &script_tmpdir,
                                )
                            });
                        result.build_cache.key_ms += elapsed_millis(key_start.elapsed());
                        if build_key.is_some() {
                            result.build_cache.eligible += 1;
                        } else if is_cacheable_native_build(pkg) {
                            result.build_cache.bypassed += 1;
                        }
                        let _build_key_lock = if let Some(key) = build_key.as_ref() {
                            match acquire_build_key_lock_for_root(
                                Some(lpm_root.root()),
                                virtual_store.paths(),
                                key.as_str(),
                            ) {
                                Ok(lock) => Some(lock),
                                Err(error) => {
                                    tracing::warn!(
                                        "build cache bypassed for {}@{} because the per-key lock failed: {error}",
                                        pkg.name,
                                        pkg.version
                                    );
                                    result.build_cache.bypassed += 1;
                                    build_key = None;
                                    None
                                }
                            }
                        } else {
                            None
                        };

                        let lifecycle_hash = if build_key.is_none() {
                            match lpm_security::script_hash::compute_script_hash(&pkg.store_path) {
                                Some(hash) => Some(hash),
                                None => {
                                    result.failures.push(failed.package(
                                        pkg,
                                        &"cannot fingerprint installed lifecycle scripts",
                                    ));
                                    return result;
                                }
                            }
                        } else {
                            None
                        };
                        let marker_path = pkg.store_path.join(BUILD_MARKER);
                        let current_marker = match read_build_marker(&marker_path) {
                            Ok(marker) => marker,
                            Err(error) => {
                                result.failures.push(failed.package(pkg, &error));
                                return result;
                            }
                        };
                        if force {
                            if matches!(current_marker, BuildMarkerState::Present { .. })
                                && let Err(error) = remove_build_marker_durably(&marker_path)
                            {
                                result.failures.push(failed.package(
                                    pkg,
                                    &format_args!("failed to clear build marker: {error}"),
                                ));
                                return result;
                            }
                        } else if let BuildMarkerState::Present {
                            key: current_marker_key,
                            ..
                        } = &current_marker
                        {
                            let strict_hit = matches!(
                                (current_marker_key.as_deref(), build_key.as_ref()),
                                (Some(marker_key), Some(key)) if marker_key == key.as_str()
                            ) && marker_matches_current_build(
                                &current_marker,
                                &pkg.store_path,
                                &pkg.name,
                                &pkg.scripts,
                                lifecycle_hash.as_deref(),
                                || runtime_abi_context.as_ref(),
                            );
                            if strict_hit {
                                result.build_cache.local_state_hits += 1;
                                result
                                    .already_built_packages
                                    .push(SkippedPackage::already_built(pkg));
                                return result;
                            }
                            let non_strict_has_script_hash = match &current_marker {
                                BuildMarkerState::Present { v2: Some(meta), .. } => {
                                    meta.script_hash.is_some()
                                        && meta.script_hash.as_deref() == lifecycle_hash.as_deref()
                                }
                                BuildMarkerState::Present {
                                    key: Some(marker_key),
                                    v2: None,
                                } => {
                                    marker_key.starts_with("sha256-")
                                        && Some(marker_key.as_str()) == lifecycle_hash.as_deref()
                                }
                                _ => false,
                            };
                            if build_key.is_none()
                                && non_strict_has_script_hash
                                && marker_matches_current_build(
                                    &current_marker,
                                    &pkg.store_path,
                                    &pkg.name,
                                    &pkg.scripts,
                                    lifecycle_hash.as_deref(),
                                    || runtime_abi_context.as_ref(),
                                )
                            {
                                result
                                    .already_built_packages
                                    .push(SkippedPackage::already_built(pkg));
                                return result;
                            }
                            if let Err(error) = remove_build_marker_durably(&marker_path) {
                                result.failures.push(failed.package(
                                    pkg,
                                    &format_args!("failed to clear stale build marker: {error}"),
                                ));
                                return result;
                            }
                        }
                        if !force && let Some(key) = build_key.as_ref() {
                            let lookup_start = std::time::Instant::now();
                            match virtual_store.reusable_build_artifact(key) {
                                Ok(Some(artifact)) => {
                                    result.build_cache.lookup_ms +=
                                        elapsed_millis(lookup_start.elapsed());
                                    let restore_start = std::time::Instant::now();
                                    match virtual_store
                                        .restore_build_artifact(&artifact, &pkg.store_path)
                                    {
                                        Ok(()) => {
                                            result.build_cache.restore_ms +=
                                                elapsed_millis(restore_start.elapsed());
                                            result.build_cache.hits += 1;
                                            result.build_cache.scripts_avoided += pkg.scripts.len();
                                            result.build_cache.restored_bytes +=
                                                artifact.manifest.unpacked_bytes;
                                            result.build_cache.lifecycle_ms_avoided +=
                                                artifact.manifest.lifecycle_duration_ms;
                                            let native_outputs =
                                                collect_native_outputs(&pkg.store_path);
                                            if let Err(error) = write_build_marker_v2(
                                                &marker_path,
                                                Some(key.as_str()),
                                                lifecycle_hash.as_deref(),
                                                runtime_abi_context.as_ref(),
                                                &native_outputs,
                                            ) {
                                                result.failures.push(failed.package(
                                                    pkg,
                                                    &format_args!(
                                                        "failed to persist restored build marker: {error}"
                                                    ),
                                                ));
                                                return result;
                                            }
                                            record_global_build();
                                            if !json_output {
                                                let label = format!(
                                                    "{:<package_label_width$}",
                                                    rebuild_package_label(pkg)
                                                );
                                                install_ui::detail_line(
                                                    crate::install_ui::terminal_line!(
                                                        "  {} {}  {}",
                                                        install_ui::green("✓"),
                                                        label,
                                                        install_ui::dim("build cache hit"),
                                                    ),
                                                );
                                            }
                                            result.successes += 1;
                                            result.built_packages.push((
                                                pkg.name.clone(),
                                                pkg.version.clone(),
                                                pkg.integrity.clone(),
                                                pkg.instance_id,
                                            ));
                                            result.built_store_paths.push(pkg.store_path.clone());
                                            return result;
                                        }
                                        Err(error) => {
                                            result.build_cache.restore_ms +=
                                                elapsed_millis(restore_start.elapsed());
                                            result.build_cache.misses += 1;
                                            tracing::warn!(
                                                "failed to restore build cache entry for {}@{}: {error}",
                                                pkg.name,
                                                pkg.version
                                            );
                                        }
                                    }
                                }
                                Ok(None) => {
                                    result.build_cache.lookup_ms +=
                                        elapsed_millis(lookup_start.elapsed());
                                    result.build_cache.misses += 1;
                                }
                                Err(error) => {
                                    result.build_cache.lookup_ms +=
                                        elapsed_millis(lookup_start.elapsed());
                                    result.build_cache.misses += 1;
                                    tracing::warn!(
                                        "failed to inspect build cache entry for {}@{}: {error}",
                                        pkg.name,
                                        pkg.version
                                    );
                                }
                            }
                        }

                        if build_key.is_some() {
                            let rematerialize_start = std::time::Instant::now();
                            if let Err(error) = virtual_store
                                .restore_pristine_package(&pkg.pristine_path, &pkg.store_path)
                            {
                                result.build_cache.rematerialize_ms +=
                                    elapsed_millis(rematerialize_start.elapsed());
                                result.failures.push(failed.package(
                                    pkg,
                                    &format_args!("failed to restore pristine source: {error}"),
                                ));
                                return result;
                            }
                            result.build_cache.rematerialize_ms +=
                                elapsed_millis(rematerialize_start.elapsed());
                        } else if (is_project_local_entry || baseline_index.is_flat_hoisted())
                            && let Some(integrity) =
                                pkg.integrity.as_deref().filter(|s| !s.is_empty())
                            && pkg.pristine_path != live_pkg_dir
                            && pkg.pristine_path.is_dir()
                        {
                            let link_entry_dir = if pkg.name.contains('/') {
                                live_pkg_dir
                                    .parent()
                                    .and_then(Path::parent)
                                    .and_then(Path::parent)
                            } else {
                                live_pkg_dir.parent().and_then(Path::parent)
                            };
                            let matching_patches =
                                lockfile_patch_index.all_matching(&pkg.name, &pkg.version);
                            if !matching_patches.is_empty() {
                                let snapshot_matches = link_entry_dir.is_some_and(|dir| {
                                    virtual_store.has_patched_link_snapshot(dir)
                                        && virtual_store.verify_patched_link_snapshot(
                                            dir,
                                            &live_pkg_dir,
                                            integrity,
                                        )
                                });
                                if !snapshot_matches
                                    && let Err(reason) = restore_pristine_and_reapply_lockfile_patches(
                                        project_dir,
                                        &live_pkg_dir,
                                        &pkg.pristine_path,
                                        pkg.instance_id,
                                        &pkg.name,
                                        &pkg.version,
                                        integrity,
                                        &matching_patches,
                                    )
                                {
                                    result
                                        .failures
                                        .push(failed.package(pkg, &format_args!("{reason}")));
                                    return result;
                                }
                            } else if !virtual_store
                                .verify_project_link_tree_matches_object(&live_pkg_dir, integrity)
                                && let Err(error) =
                                    lpm_linker::v2::restore_pristine_project_package_dir(
                                        project_dir,
                                        &live_pkg_dir,
                                        &pkg.pristine_path,
                                    )
                            {
                                result.failures.push(failed.package(
                                    pkg,
                                    &format_args!(
                                        "failed to restore pristine package files before running lifecycle script: {error}"
                                    ),
                                ));
                                return result;
                            }
                        }

                        let mut package_sandbox_options = sandbox_options.clone();
                        package_sandbox_options.build_cache_isolation = build_key.is_some();

                        if json_output {
                            result.withheld_links.clone_from(&tools.withheld_links);
                        } else {
                            for (folder, reason) in &tools.withheld_links {
                                workspace_folders.report_withheld(folder, reason);
                            }
                        }

                        if pkg.graph_key_digest.is_some()
                            && let Err(error) =
                                lpm_store::forget_v2_link_snapshot(&live_pkg_dir, lpm_root)
                        {
                            result.failures.push(failed.package(
                                pkg,
                                &format_args!("failed to prepare package build state: {error}"),
                            ));
                            return result;
                        }
                        let lifecycle_start = std::time::Instant::now();
                        let mut prepared_scripts: Option<PreparedPackageScripts> = None;
                        let mut optional_script_failed = false;

                        if matches!(sandbox_mode, SandboxMode::Enforce) && !read_project_full {
                            let withheld_configs = withheld_puppeteer_configs(
                                &pkg.name,
                                project_dir,
                                &extra_secret_read_allow,
                            );
                            if !withheld_configs.is_empty() {
                                let joined = withheld_configs.join(", ");
                                let remediation = format!(
                                    "Add `\"sandboxReadAllow\": [{}]` under `lpm.scripts` in package.json (plus `sandboxWriteDirs` if `cacheDirectory` writes inside the project) and run `lpm security unlock capability-widen --project .`, or approve `PUPPETEER_SKIP_DOWNLOAD` via `lpm.scripts.passEnv`.",
                                    withheld_configs
                                        .iter()
                                        .map(|c| format!("\"{c}\""))
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                );
                                let message = format!(
                                    "{}@{}: project configuration ({joined}) is withheld by the narrow project-read sandbox, so settings like `skipDownload` or `cacheDirectory` will not be read by the install script",
                                    pkg.name, pkg.version
                                );
                                if !json_output {
                                    install_ui::warn_untrusted(&format!(
                                        "{message}. {remediation}"
                                    ));
                                }
                                result.warnings.push(RebuildWarning {
                                    package: Some(pkg.name.clone()),
                                    version: Some(pkg.version.clone()),
                                    phase: None,
                                    code: "withheld_project_config",
                                    message,
                                    posture: Some(sandbox_posture_label(
                                        sandbox_mode,
                                        &effective_sandbox_posture,
                                        &package_sandbox_options,
                                    )),
                                    confidence: "verified_policy",
                                    names: withheld_configs,
                                    remediation: Some(remediation),
                                });
                            }
                        }

                        for phase in EXECUTED_INSTALL_PHASES {
                            let cmd = match pkg.scripts.get(*phase) {
                                Some(c) => c,
                                None => continue,
                            };

                            let phase_result = if cancelled
                                .load(std::sync::atomic::Ordering::Acquire)
                            {
                                Err(script_execution::PhaseFailure::interrupted())
                            } else {
                                let runner = match prepared_scripts.as_ref() {
                                    Some(runner) => Ok(runner),
                                    None => PreparedPackageScripts::new(
                                        &tools,
                                        &pkg.name,
                                        &pkg.version,
                                        &live_pkg_dir,
                                        project_dir,
                                        &sanitized_env,
                                        &unix_socket_connect_allow,
                                        sandbox_mode,
                                        read_project_full,
                                        &package_sandbox_options,
                                        &extra_write_dirs,
                                        &extra_secret_read_allow,
                                        &managed_runtime_read_roots,
                                        active_node_version.as_deref(),
                                        &store_root,
                                        Some(lpm_root),
                                        &home_dir,
                                        &script_tmpdir,
                                        policy_project_dir,
                                    )
                                    .map(|runner| &*prepared_scripts.insert(runner)),
                                };
                                runner
                                    .map_err(script_execution::PhaseFailure::from)
                                    .and_then(|runner| {
                                        runner.execute_phase(
                                            cmd,
                                            phase,
                                            &timeout,
                                            cancelled,
                                            json_output,
                                        )
                                    })
                            };

                            match phase_result {
                                Ok(observation) => {
                                    if !json_output {
                                        let label = format!(
                                            "{:<package_label_width$}",
                                            rebuild_package_label(pkg)
                                        );
                                        install_ui::detail_line(crate::install_ui::terminal_line!(
                                            "  {} {}  {}",
                                            install_ui::green("✓"),
                                            label,
                                            install_ui::dim(phase),
                                        ));
                                    }
                                    let post_warnings = collect_post_success_warnings(
                                        pkg,
                                        phase,
                                        project_dir,
                                        sandbox_mode,
                                        &effective_sandbox_posture,
                                        &package_sandbox_options,
                                        read_project_full,
                                        &extra_secret_read_allow,
                                        &extra_write_dirs,
                                        &observation,
                                    );
                                    for warning in post_warnings {
                                        if !json_output {
                                            if let Some(remediation) = &warning.remediation {
                                                install_ui::warn_untrusted(&format!(
                                                    "{}. {remediation}",
                                                    warning.message
                                                ));
                                            } else {
                                                install_ui::warn_untrusted(&warning.message);
                                            }
                                        }
                                        result.warnings.push(warning);
                                    }
                                    result.completed_scripts += 1;
                                }
                                Err(e) => {
                                    let mut hints = Vec::new();
                                    #[cfg(windows)]
                                    if process_tree::is_of_a_script_out_of_time(e.reason())
                                        && let Some(node) = stuck_node
                                    {
                                        hints.push(node.timeout_hint());
                                    }
                                    let searched = if tools.project_bins {
                                        script_execution::find_env_case_insensitive(
                                            &sanitized_env,
                                            "PATH",
                                        )
                                    } else {
                                        Some(host_tools.as_os_str())
                                    };
                                    if tools.lacks_node_gyp(&pkg.scripts, project_dir, searched) {
                                        hints.push(lifecycle_tools::NODE_GYP_MISSING.to_string());
                                    }
                                    #[cfg(target_os = "macos")]
                                    if let Some(hint) = script_execution::apple_build_tools_hint(
                                        e.exit_code(),
                                        sanitized_env
                                            .get(std::ffi::OsStr::new("DEVELOPER_DIR"))
                                            .map(std::ffi::OsString::as_os_str),
                                        Some(&scripts::BuildRetry::after(
                                            provenance_check,
                                            &pkg.name,
                                        )),
                                        &script_execution::MacDeveloperDirs,
                                    ) {
                                        hints.push(hint);
                                    }
                                    let (diag_hints, diag_warnings) =
                                        collect_failure_hints_and_warnings(
                                            pkg,
                                            phase,
                                            project_dir,
                                            sandbox_mode,
                                            &effective_sandbox_posture,
                                            &package_sandbox_options,
                                            read_project_full,
                                            &extra_secret_read_allow,
                                            e.observation(),
                                        );
                                    hints.extend(diag_hints);
                                    result.warnings.extend(diag_warnings);

                                    if allow_optional_build_failures
                                        && pkg.is_exclusively_optional
                                        && e.is_child_exit()
                                    {
                                        let reason = e.reason().to_string();
                                        let message = format!(
                                            "Optional dependency {}@{} failed during `{phase}` ({reason}) and will be skipped",
                                            pkg.name, pkg.version
                                        );
                                        if !json_output {
                                            install_ui::warn_untrusted(&message);
                                        }
                                        result.warnings.push(RebuildWarning {
                                            package: Some(pkg.name.clone()),
                                            version: Some(pkg.version.clone()),
                                            phase: Some((*phase).to_string()),
                                            code: "optional_dependency_build_failed",
                                            message,
                                            posture: Some(sandbox_posture_label(
                                                sandbox_mode,
                                                &effective_sandbox_posture,
                                                &package_sandbox_options,
                                            )),
                                            confidence: "verified_policy",
                                            names: Vec::new(),
                                            remediation: None,
                                        });
                                        result.optional_failures.push(OptionalBuildFailure {
                                            name: pkg.name.clone(),
                                            version: pkg.version.clone(),
                                            instance_id: pkg.instance_id,
                                            script: (*phase).to_string(),
                                            reason,
                                        });
                                        optional_script_failed = true;
                                        break;
                                    }
                                    script_failure =
                                        Some(failed.script(pkg, phase, e.reason(), hints));
                                    break;
                                }
                            }
                        }

                        if (optional_script_failed || script_failure.is_some())
                            && is_global_entry
                            && pkg.pristine_path != live_pkg_dir
                            && pkg.pristine_path.is_dir()
                            && let Err(error) = restore_pristine_and_reapply_lockfile_patches(
                                project_dir,
                                &live_pkg_dir,
                                &pkg.pristine_path,
                                pkg.instance_id,
                                &pkg.name,
                                &pkg.version,
                                pkg.integrity.as_deref().unwrap_or_default(),
                                &lockfile_patch_index.all_matching(&pkg.name, &pkg.version),
                            )
                        {
                            // The script may have left the files half written,
                            // and no later install compares them.
                            result.failures.push(failed.package(
                                pkg,
                                &format_args!(
                                    "failed to undo the failed build in the global store: {error}"
                                ),
                            ));
                            return result;
                        }

                        if optional_script_failed {
                            return result;
                        }

                        if script_failure.is_none()
                            && cancelled.load(std::sync::atomic::Ordering::Acquire)
                        {
                            script_failure = Some(PackageFailure::interrupted(pkg));
                        }
                        let Some(script_failure) = script_failure else {
                            if let Some(key) = build_key.as_ref() {
                                let publish_start = std::time::Instant::now();
                                if let Err(error) = virtual_store.publish_build_artifact(
                                    key,
                                    &pkg.source_integrity,
                                    &pkg.store_path,
                                    elapsed_millis(lifecycle_start.elapsed()),
                                    force,
                                ) {
                                    tracing::warn!(
                                        "failed to publish build cache entry for {}@{}: {error}",
                                        pkg.name,
                                        pkg.version
                                    );
                                }
                                result.build_cache.publish_ms +=
                                    elapsed_millis(publish_start.elapsed());
                            }
                            let native_outputs = collect_native_outputs(&pkg.store_path);
                            if let Err(error) = write_build_marker_v2(
                                &marker_path,
                                build_key.as_ref().map(|key| key.as_str()),
                                lifecycle_hash.as_deref(),
                                runtime_abi_context.as_ref(),
                                &native_outputs,
                            ) {
                                result.failures.push(failed.package(
                                    pkg,
                                    &format_args!("failed to persist build marker: {error}"),
                                ));
                                return result;
                            }
                            record_global_build();
                            result.successes += 1;
                            result.built_packages.push((
                                pkg.name.clone(),
                                pkg.version.clone(),
                                pkg.integrity.clone(),
                                pkg.instance_id,
                            ));
                            result.built_store_paths.push(pkg.store_path.clone());
                            return result;
                        };
                        result.failures.push(script_failure);
                        result
                    })
                    .collect::<Vec<_>>()
            })
        };
        let layer_results = if tokio::runtime::Handle::current().runtime_flavor()
            == tokio::runtime::RuntimeFlavor::MultiThread
        {
            tokio::task::block_in_place(execute_layer)
        } else {
            execute_layer()
        };
        for result in layer_results {
            successes += result.successes;
            failures.extend(result.failures);
            for opt_fail in &result.optional_failures {
                if let Some(id) = opt_fail.instance_id {
                    failed_optional_ids.insert(id);
                }
                failed_optional_coords.insert((opt_fail.name.clone(), opt_fail.version.clone()));
            }
            optional_failures.extend(result.optional_failures);
            warnings.extend(result.warnings);
            completed_scripts += result.completed_scripts;
            built_packages.extend(result.built_packages);
            built_store_paths.extend(result.built_store_paths);
            already_built_packages.extend(result.already_built_packages);
            build_cache_metrics.merge(result.build_cache);
            withheld_links.extend(result.withheld_links);
        }
        if allow_optional_build_failures
            && (!failed_optional_ids.is_empty() || !failed_optional_coords.is_empty())
        {
            expand_failed_optional_closure_in_lockfile(
                lockfile,
                |lp| {
                    if let Some(id) = lp.instance_id
                        && let Some(baselines) = baseline_index.lookup_all_by_instance(id)
                        && let Some(first) = baselines.first()
                    {
                        return Some(first.package_dir.clone());
                    }
                    let integrity = lp.integrity.as_deref().filter(|s| !s.is_empty());
                    if let Some(b) = lpm_store::find_installed_package_baseline_by_identity_indexed(
                        baseline_index,
                        lpm_root,
                        &lp.name,
                        &lp.version,
                        integrity,
                    ) {
                        return Some(b.package_dir);
                    }
                    scripts::package_baseline_dir_indexed(
                        baseline_index,
                        lpm_root,
                        &lp.name,
                        &lp.version,
                    )
                },
                &mut failed_optional_ids,
                &mut failed_optional_coords,
            );
        }
        previous_layer_dirs.extend(layer.iter().map(|package| package.store_path.clone()));
        previous_layer_dirs.extend(active_layer_directories);
    }

    if cancelled.load(std::sync::atomic::Ordering::Acquire) {
        return Err(LpmError::Io(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "Lifecycle scripts interrupted. Retry the install or rebuild.",
        )));
    }

    Ok(MemberExecutionSummary {
        successes,
        failures,
        optional_failures,
        warnings,
        completed_scripts,
        built_packages,
        built_store_paths,
        already_built_packages,
        build_cache_metrics,
        withheld_links,
    })
}

fn acquire_build_key_lock_for_root(
    lpm_root: Option<&Path>,
    paths: &lpm_store::v2::StoreV2Paths,
    key: &str,
) -> Result<lpm_common::ExclusiveLockHandle, LpmError> {
    if let Some(root) = lpm_root {
        lpm_common::ensure_owner_only_store_dir(root, paths.build_locks_root())?;
    }
    lpm_common::acquire_exclusive_lock(paths.build_lock_path_for_key(key))
}

#[allow(clippy::too_many_arguments)]
fn restore_pristine_and_reapply_lockfile_patches(
    project_dir: &Path,
    live_pkg_dir: &Path,
    pristine_path: &Path,
    instance_id: Option<lpm_common::PackageInstanceId>,
    pkg_name: &str,
    pkg_version: &str,
    integrity: &str,
    matching_patches: &[(
        &str,
        &crate::patch_engine::ParsedPatchKey,
        &&lpm_lockfile::LockfilePatch,
    )],
) -> Result<(), String> {
    // Validate baseline integrity, load every patch artifact, and verify its
    // checksum BEFORE replacing `live_pkg_dir` with pristine files so a bad or
    // missing patch never wipes prior build outputs.
    let mut validated_patches = Vec::with_capacity(matching_patches.len());
    for &(selector, _parsed, lockfile_patch) in matching_patches {
        let expected_orig = lockfile_patch.original_integrity.as_deref().or_else(|| {
            lockfile_patch
                .applied
                .get(pkg_version)
                .map(|a| a.original_integrity.as_str())
        });
        if let Some(expected) = expected_orig
            && expected != integrity
        {
            return Err(format!(
                "patch baseline drift for {selector}: expected {expected}, found {integrity}"
            ));
        }
        let artifact = crate::patch_fs::load_patch_artifact(project_dir, &lockfile_patch.path)
            .map_err(|error| {
                format!("failed to load patch {selector} before running lifecycle script: {error}")
            })?;
        if artifact.sha256 != lockfile_patch.sha256 {
            return Err(format!(
                "patch file {} for {selector} changed since lockfile was written; run `lpm install` first",
                lockfile_patch.path
            ));
        }
        validated_patches.push((selector, artifact));
    }

    lpm_linker::v2::restore_pristine_project_package_dir(project_dir, live_pkg_dir, pristine_path)
        .map_err(|error| {
            format!("failed to restore pristine package files before re-applying patch: {error}")
        })?;

    let mat = lpm_linker::MaterializedPackage {
        instance_id,
        name: pkg_name.to_string(),
        version: pkg_version.to_string(),
        analysis_source: None,
        destination: live_pkg_dir.to_path_buf(),
    };
    let baseline = lpm_store::InstalledPackageBaseline {
        pristine_dir: pristine_path.to_path_buf(),
        package_dir: live_pkg_dir.to_path_buf(),
        integrity: integrity.to_string(),
        layout: lpm_store::PackageBaselineLayout::V2,
    };
    for (selector, artifact) in validated_patches {
        let patch_file = project_dir.join(&artifact.relative_path);
        let locations = [&mat];
        crate::patch_engine::apply_patch_bytes_from_baseline(
            &locations,
            &patch_file,
            &artifact.bytes,
            &baseline,
            pkg_name,
            pkg_version,
        )
        .map_err(|error| {
            format!("failed to re-apply patch {selector} before running lifecycle script: {error}")
        })?;
    }
    Ok(())
}

fn managed_runtime_bin_dirs(hint: &lpm_runner::bin_path::ManagedRuntimeHint) -> Vec<PathBuf> {
    match hint {
        lpm_runner::bin_path::ManagedRuntimeHint::Resolved(bins) => {
            bins.iter().map(|bin| bin.bin_dir.clone()).collect()
        }
        _ => Vec::new(),
    }
}

fn managed_runtime_sandbox_read_roots(bin_dirs: &[PathBuf]) -> Vec<PathBuf> {
    bin_dirs
        .iter()
        .map(|bin_dir| {
            if bin_dir.file_name() == Some(std::ffi::OsStr::new("bin")) {
                bin_dir.parent().unwrap_or(bin_dir).to_path_buf()
            } else {
                bin_dir.clone()
            }
        })
        .collect()
}

#[derive(Debug, Default)]
struct SelectedLifecycleRuntime {
    invocation_path: Option<PathBuf>,
    #[cfg_attr(any(not(test), windows), allow(dead_code))]
    selected_node: Option<PathBuf>,
    read_roots: Vec<PathBuf>,
    volta_home: Option<PathBuf>,
}

fn parse_locked_dep_entry(entry: &str) -> Option<(&str, &str)> {
    let at = entry.rfind('@')?;
    if at == 0 || at + 1 >= entry.len() {
        return None;
    }
    Some((&entry[..at], &entry[at + 1..]))
}

fn locked_pkg_has_candidate_failed_dep(
    lp: &lpm_lockfile::LockedPackage,
    failed_optional_ids: &std::collections::HashSet<lpm_common::PackageInstanceId>,
    failed_optional_coords: &std::collections::HashSet<(String, String)>,
) -> bool {
    if lp
        .dependency_targets
        .values()
        .any(|dep_id| failed_optional_ids.contains(dep_id))
    {
        return true;
    }
    lp.dependencies.iter().any(|dep_entry| {
        let Some((local, dep_version)) = parse_locked_dep_entry(dep_entry) else {
            return false;
        };
        if lp.dependency_targets.contains_key(local) {
            return false;
        }
        let target_name = lp
            .alias_dependencies
            .iter()
            .find(|[alias, _]| alias == local)
            .map_or(local, |[_, target]| target.as_str());
        failed_optional_coords
            .iter()
            .any(|(name, version)| name == target_name && version == dep_version)
    })
}

fn locked_pkg_optional_slots(
    lp: &lpm_lockfile::LockedPackage,
    lockfile_version: u32,
    pkg_dir: Option<&Path>,
) -> Option<std::collections::HashSet<String>> {
    if lockfile_version >= lpm_lockfile::LOCKFILE_VERSION_WITH_OPTIONAL_DEPENDENCY_EDGES
        || (lockfile_version >= lpm_lockfile::LOCKFILE_VERSION_FLAGGING_OPTIONAL_DEPENDENCY_EDGES
            && !lp.optional_dependencies.is_empty())
    {
        return Some(lp.optional_dependencies.iter().cloned().collect());
    }
    pkg_dir.and_then(crate::commands::install::read_optional_dep_slots_from_pkg_dir)
}

fn locked_pkg_failed_required_dep(
    lp: &lpm_lockfile::LockedPackage,
    lockfile_version: u32,
    pkg_dir: Option<&Path>,
    failed_optional_ids: &std::collections::HashSet<lpm_common::PackageInstanceId>,
    failed_optional_coords: &std::collections::HashSet<(String, String)>,
) -> Option<String> {
    if failed_optional_ids.is_empty() && failed_optional_coords.is_empty() {
        return None;
    }
    let opt_slots = locked_pkg_optional_slots(lp, lockfile_version, pkg_dir)?;
    for (local, dep_id) in &lp.dependency_targets {
        if opt_slots.contains(local.as_str()) {
            continue;
        }
        if failed_optional_ids.contains(dep_id) {
            return Some(local.clone());
        }
    }
    for dep_entry in &lp.dependencies {
        let Some((local, dep_version)) = parse_locked_dep_entry(dep_entry) else {
            continue;
        };
        if lp.dependency_targets.contains_key(local) || opt_slots.contains(local) {
            continue;
        }
        let target_name = lp
            .alias_dependencies
            .iter()
            .find(|[alias, _]| alias == local)
            .map_or(local, |[_, target]| target.as_str());
        if failed_optional_coords
            .iter()
            .any(|(name, version)| name == target_name && version == dep_version)
        {
            return Some(format!("{target_name}@{dep_version}"));
        }
    }
    None
}

fn expand_failed_optional_closure_in_lockfile(
    lockfile: &lpm_lockfile::Lockfile,
    resolve_pkg_dir: impl Fn(&lpm_lockfile::LockedPackage) -> Option<PathBuf>,
    failed_optional_ids: &mut std::collections::HashSet<lpm_common::PackageInstanceId>,
    failed_optional_coords: &mut std::collections::HashSet<(String, String)>,
) {
    if failed_optional_ids.is_empty() && failed_optional_coords.is_empty() {
        return;
    }
    let lockfile_version = lockfile.metadata.lockfile_version;
    loop {
        let mut added = false;
        for lp in &lockfile.packages {
            if !lp.optional {
                continue;
            }
            let already_failed = lp
                .instance_id
                .is_some_and(|id| failed_optional_ids.contains(&id))
                || (lp.instance_id.is_none()
                    && failed_optional_coords
                        .iter()
                        .any(|(name, version)| name == &lp.name && version == &lp.version));
            if already_failed
                || !locked_pkg_has_candidate_failed_dep(
                    lp,
                    failed_optional_ids,
                    failed_optional_coords,
                )
            {
                continue;
            }
            let pkg_dir = if lockfile_version
                < lpm_lockfile::LOCKFILE_VERSION_WITH_OPTIONAL_DEPENDENCY_EDGES
                && lp.optional_dependencies.is_empty()
            {
                resolve_pkg_dir(lp)
            } else {
                None
            };
            if locked_pkg_failed_required_dep(
                lp,
                lockfile_version,
                pkg_dir.as_deref(),
                failed_optional_ids,
                failed_optional_coords,
            )
            .is_some()
            {
                if let Some(id) = lp.instance_id {
                    failed_optional_ids.insert(id);
                }
                failed_optional_coords.insert((lp.name.clone(), lp.version.clone()));
                added = true;
            }
        }
        if !added {
            break;
        }
    }
}

fn optional_pkg_has_failed_required_dep(
    pkg: &ScriptablePackage,
    lockfile: &lpm_lockfile::Lockfile,
    failed_optional_ids: &std::collections::HashSet<lpm_common::PackageInstanceId>,
    failed_optional_coords: &std::collections::HashSet<(String, String)>,
) -> Option<String> {
    if failed_optional_ids.is_empty() && failed_optional_coords.is_empty() {
        return None;
    }
    let lp = if let Some(id) = pkg.instance_id {
        lockfile.packages.iter().find(|p| p.instance_id == Some(id))
    } else {
        lockfile
            .packages
            .iter()
            .find(|p| p.name == pkg.name && p.version == pkg.version)
    }?;
    locked_pkg_failed_required_dep(
        lp,
        lockfile.metadata.lockfile_version,
        Some(&pkg.store_path),
        failed_optional_ids,
        failed_optional_coords,
    )
}

fn node_candidate_filenames() -> &'static [&'static str] {
    if cfg!(windows) {
        &["node.exe", "node.cmd", "node.bat"]
    } else {
        &["node"]
    }
}

fn path_is_executable_file(path: &Path) -> Result<bool, std::io::Error> {
    let meta = match std::fs::metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };
    if !meta.is_file() {
        return Ok(false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        Ok(meta.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        Ok(true)
    }
}

fn probe_active_node_version(
    invocation_path: Option<&Path>,
    sanitized_env: &sandbox_env::ChildEnvironment,
) -> Option<String> {
    let node = invocation_path?;
    build_cache::probe_node_version_bounded(node, sanitized_env)
}

/// Resolves the active `node` executable for lifecycle scripts so the sandbox
/// grants narrow read-only access to custom Node installations (such as fnm,
/// asdf, mise, custom prefixes, or Volta) without ever widening to `$HOME`,
/// `~/.local`, `~/.config`, `~/Library`, `/` or anything inside `project_dir`.
/// Follows standard PATH search semantics (skipping directories, dangling
/// symlinks, symlink loops, unreadable entries, and non-executable files),
/// while failing loudly if an explicitly configured managed runtime binary
/// exists yet cannot execute.
fn resolve_selected_lifecycle_runtime(
    host_path: &std::ffi::OsStr,
    managed_runtime_bins: &[PathBuf],
    home_dir: &Path,
    project_dir: &Path,
    volta_home_env: Option<&Path>,
) -> Result<SelectedLifecycleRuntime, LpmError> {
    for dir in managed_runtime_bins {
        for name in node_candidate_filenames() {
            let candidate = dir.join(name);
            if candidate.symlink_metadata().is_err() {
                continue;
            }
            let executable = path_is_executable_file(&candidate).map_err(|error| {
                LpmError::Runtime(format!(
                    "selected Node runtime at {} is unavailable ({error}); refusing to fall back to a different Node on PATH",
                    candidate.display()
                ))
            })?;
            if !executable {
                return Err(LpmError::Runtime(format!(
                    "selected Node runtime at {} is not executable; refusing to fall back to a different Node on PATH",
                    candidate.display()
                )));
            }
            return build_selected_runtime_grants(
                &candidate,
                home_dir,
                project_dir,
                volta_home_env,
            );
        }
    }

    for dir in std::env::split_paths(host_path) {
        if !dir.is_absolute() {
            continue;
        }
        for name in node_candidate_filenames() {
            let candidate = dir.join(name);
            if candidate.symlink_metadata().is_err() {
                continue;
            }
            let Ok(true) = path_is_executable_file(&candidate) else {
                continue;
            };
            if let Ok(resolved) =
                build_selected_runtime_grants(&candidate, home_dir, project_dir, volta_home_env)
            {
                return Ok(resolved);
            }
        }
    }
    Ok(SelectedLifecycleRuntime::default())
}

fn build_selected_runtime_grants(
    candidate: &Path,
    home_dir: &Path,
    project_dir: &Path,
    volta_home_env: Option<&Path>,
) -> Result<SelectedLifecycleRuntime, LpmError> {
    let canonical = candidate.canonicalize().map_err(|error| {
        LpmError::Runtime(format!(
            "failed to resolve selected Node runtime {}: {error}",
            candidate.display()
        ))
    })?;
    let mut out = SelectedLifecycleRuntime {
        invocation_path: Some(candidate.to_path_buf()),
        selected_node: Some(canonical.clone()),
        read_roots: Vec::new(),
        volta_home: None,
    };

    // Detect Volta before calling `safe_runtime_read_root` so `~/.volta`
    // itself is never granted as a broad read root — only its four narrow
    // runtime subdirectories (plus `hooks.json` if present as a regular file)
    // are added.
    if let Some(volta_home) =
        detect_volta_home_for_shim(candidate, &canonical, home_dir, project_dir, volta_home_env)
    {
        for rel in [
            ["bin"].as_slice(),
            ["tools", "user"].as_slice(),
            ["tools", "image"].as_slice(),
            ["tools", "inventory"].as_slice(),
        ] {
            let mut sub = volta_home.clone();
            for part in rel {
                sub.push(part);
            }
            out.read_roots.push(sub);
        }
        let hooks_file = volta_home.join("hooks.json");
        if hooks_file
            .symlink_metadata()
            .is_ok_and(|m| m.is_file() && !lpm_common::is_symlink_or_junction(&m))
        {
            out.read_roots.push(hooks_file);
        }
        let canon_volta = volta_home
            .canonicalize()
            .unwrap_or_else(|_| volta_home.clone());
        if !canonical.starts_with(&canon_volta)
            && !canonical.starts_with(&volta_home)
            && let Some(root) = safe_runtime_read_root(&canonical, home_dir, project_dir)
        {
            out.read_roots.push(root);
        }
        out.volta_home = Some(volta_home);
    } else {
        for path in [candidate, canonical.as_path()] {
            if let Some(root) = safe_runtime_read_root(path, home_dir, project_dir) {
                out.read_roots.push(root);
            }
        }
    }

    out.read_roots.sort();
    out.read_roots.dedup();
    Ok(out)
}

fn is_builtin_system_read_path(path: &Path) -> bool {
    const SYSTEM_PREFIXES: &[&str] = &[
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/System",
        "/opt/homebrew/bin",
        "/opt/homebrew/Cellar",
        "/opt/homebrew/opt",
    ];
    SYSTEM_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(Path::new(prefix)))
}

fn is_forbidden_broad_runtime_root(candidate: &Path, home_dir: &Path, project_dir: &Path) -> bool {
    if candidate.parent().is_none() {
        return true;
    }
    let canon_home = home_dir
        .canonicalize()
        .unwrap_or_else(|_| home_dir.to_path_buf());
    let canon_project = project_dir
        .canonicalize()
        .unwrap_or_else(|_| project_dir.to_path_buf());
    let canon_cand = candidate
        .canonicalize()
        .unwrap_or_else(|_| candidate.to_path_buf());
    if canon_cand == canon_home
        || canon_home.starts_with(&canon_cand)
        || canon_cand == canon_project
        || canon_project.starts_with(&canon_cand)
        || canon_cand.starts_with(&canon_project)
    {
        return true;
    }
    for broad_home_child in [
        ".local",
        ".config",
        ".cache",
        ".volta",
        "Library",
        "Desktop",
        "Documents",
        "Downloads",
    ] {
        if canon_cand == canon_home.join(broad_home_child) {
            return true;
        }
    }
    matches!(
        canon_cand.to_str(),
        Some(
            "/" | "/tmp"
                | "/private/tmp"
                | "/var"
                | "/private/var"
                | "/opt"
                | "/opt/homebrew"
                | "/usr"
                | "/usr/local"
                | "/Users"
                | "/home"
                | "/root"
        )
    )
}

fn is_forbidden_prefix_climb(prefix: &Path, home_dir: &Path, project_dir: &Path) -> bool {
    if is_forbidden_broad_runtime_root(prefix, home_dir, project_dir) {
        return true;
    }
    let canon_home = home_dir
        .canonicalize()
        .unwrap_or_else(|_| home_dir.to_path_buf());
    let canon_prefix = prefix
        .canonicalize()
        .unwrap_or_else(|_| prefix.to_path_buf());
    // Never climb `*/bin` into any directory directly under `$HOME`.
    canon_prefix.parent() == Some(canon_home.as_path())
}

fn looks_like_dedicated_node_prefix(prefix: &Path) -> bool {
    prefix.join("lib").join("node_modules").is_dir() || prefix.join("include").join("node").is_dir()
}

fn safe_runtime_read_root(exe_path: &Path, home_dir: &Path, project_dir: &Path) -> Option<PathBuf> {
    let exe_dir = exe_path.parent()?;
    if is_builtin_system_read_path(exe_dir) {
        return None;
    }
    let canon_project = project_dir
        .canonicalize()
        .unwrap_or_else(|_| project_dir.to_path_buf());
    let canon_exe_dir = exe_dir
        .canonicalize()
        .unwrap_or_else(|_| exe_dir.to_path_buf());
    if canon_exe_dir == canon_project || canon_exe_dir.starts_with(&canon_project) {
        return None;
    }
    if exe_dir.file_name() == Some(std::ffi::OsStr::new("bin"))
        && let Some(prefix) = exe_dir.parent()
        && !is_forbidden_prefix_climb(prefix, home_dir, project_dir)
        && looks_like_dedicated_node_prefix(prefix)
    {
        return Some(prefix.to_path_buf());
    }
    if !is_forbidden_broad_runtime_root(exe_dir, home_dir, project_dir) {
        return Some(exe_dir.to_path_buf());
    }
    Some(exe_path.to_path_buf())
}

fn looks_like_volta_home_dir(dir: &Path) -> bool {
    dir.file_name() == Some(std::ffi::OsStr::new(".volta"))
        || dir.join("tools").join("image").is_dir()
        || dir.join("tools").join("inventory").is_dir()
        || dir.join("tools").join("user").is_dir()
}

fn is_valid_volta_home(vh: &Path, home_dir: &Path, project_dir: &Path) -> bool {
    if vh.parent().is_none() {
        return false;
    }
    let canon_home = home_dir
        .canonicalize()
        .unwrap_or_else(|_| home_dir.to_path_buf());
    let canon_project = project_dir
        .canonicalize()
        .unwrap_or_else(|_| project_dir.to_path_buf());
    let canon_vh = vh.canonicalize().unwrap_or_else(|_| vh.to_path_buf());
    // Standard `$HOME/.volta` is explicitly allowed (only its narrow subdirs
    // + `hooks.json` are ever granted, never `$HOME/.volta` wholesale).
    if canon_vh == canon_home.join(".volta") {
        return true;
    }
    if canon_vh == canon_home
        || canon_home.starts_with(&canon_vh)
        || canon_vh == canon_project
        || canon_project.starts_with(&canon_vh)
        || canon_vh.starts_with(&canon_project)
    {
        return false;
    }
    !is_forbidden_broad_runtime_root(vh, home_dir, project_dir)
}

fn detect_volta_home_for_shim(
    candidate: &Path,
    canonical: &Path,
    home_dir: &Path,
    project_dir: &Path,
    volta_home_env: Option<&Path>,
) -> Option<PathBuf> {
    let exe_dir = candidate.parent()?;
    let is_volta = canonical
        .file_stem()
        .and_then(|stem| stem.to_str())
        .is_some_and(|stem| stem.eq_ignore_ascii_case("volta-shim"))
        || exe_dir.join("volta-shim").is_file()
        || exe_dir.join("volta-shim.exe").is_file();
    if !is_volta {
        return None;
    }
    if let Some(vh) = volta_home_env.filter(|p| p.is_absolute()) {
        let canon_vh = vh.canonicalize().unwrap_or_else(|_| vh.to_path_buf());
        let canon_exe_dir = exe_dir
            .canonicalize()
            .unwrap_or_else(|_| exe_dir.to_path_buf());
        if (canon_exe_dir == canon_vh.join("bin") || looks_like_volta_home_dir(vh))
            && is_valid_volta_home(vh, home_dir, project_dir)
        {
            return Some(vh.to_path_buf());
        }
    }
    if exe_dir.file_name() == Some(std::ffi::OsStr::new("bin"))
        && let Some(parent) = exe_dir.parent()
        && looks_like_volta_home_dir(parent)
        && is_valid_volta_home(parent, home_dir, project_dir)
    {
        return Some(parent.to_path_buf());
    }
    None
}

fn sandbox_posture_label(
    sandbox_mode: SandboxMode,
    effective_posture: &lpm_sandbox::SandboxPosture,
    sandbox_options: &lpm_sandbox::SandboxOptions,
) -> &'static str {
    match sandbox_mode {
        SandboxMode::Disabled => "disabled",
        SandboxMode::LogOnly => "log_only",
        SandboxMode::Enforce => {
            if matches!(
                effective_posture,
                lpm_sandbox::SandboxPosture::Degraded { .. }
            ) {
                "degraded"
            } else if sandbox_options.deny_outbound_network {
                "strict"
            } else {
                "default"
            }
        }
    }
}

const PUPPETEER_CONFIG_FILENAMES: &[&str] = &[
    ".puppeteerrc.cjs",
    ".puppeteerrc.js",
    ".puppeteerrc.json",
    ".puppeteerrc.yaml",
    ".puppeteerrc.yml",
    ".puppeteerrc",
    "puppeteer.config.cjs",
    "puppeteer.config.js",
    "puppeteer.config.mjs",
];

fn withheld_puppeteer_configs(
    pkg_name: &str,
    project_dir: &Path,
    extra_secret_read_allow: &[PathBuf],
) -> Vec<String> {
    if !matches!(pkg_name, "puppeteer" | "puppeteer-core") {
        return Vec::new();
    }
    let allowed: std::collections::HashSet<PathBuf> = extra_secret_read_allow
        .iter()
        .map(|p| p.canonicalize().unwrap_or_else(|_| p.clone()))
        .collect();
    let mut withheld = Vec::new();
    for name in PUPPETEER_CONFIG_FILENAMES {
        let candidate = project_dir.join(name);
        if candidate.is_file() {
            let canon = candidate
                .canonicalize()
                .unwrap_or_else(|_| candidate.clone());
            if !allowed.contains(&canon) && !allowed.contains(&candidate) {
                withheld.push((*name).to_string());
            }
        }
    }
    withheld
}

fn project_git_dir(project_dir: &Path) -> Option<PathBuf> {
    project_dir
        .ancestors()
        .map(|dir| dir.join(".git"))
        .find(|git_path| git_path.symlink_metadata().is_ok())
}

fn path_covered_by_grants(target: &Path, project_dir: &Path, grants: &[PathBuf]) -> bool {
    let canon_target = target
        .canonicalize()
        .unwrap_or_else(|_| target.to_path_buf());
    grants.iter().any(|grant| {
        let resolved = if grant.is_absolute() {
            grant.clone()
        } else {
            project_dir.join(grant)
        };
        let canon_grant = resolved.canonicalize().unwrap_or(resolved);
        canon_target == canon_grant || canon_target.starts_with(&canon_grant)
    })
}

#[allow(clippy::too_many_arguments)]
fn collect_post_success_warnings(
    pkg: &ScriptablePackage,
    phase: &str,
    project_dir: &Path,
    sandbox_mode: SandboxMode,
    effective_posture: &lpm_sandbox::SandboxPosture,
    sandbox_options: &lpm_sandbox::SandboxOptions,
    read_project_full: bool,
    extra_secret_read_allow: &[PathBuf],
    extra_write_dirs: &[PathBuf],
    observation: &script_execution::PhaseObservation,
) -> Vec<RebuildWarning> {
    if !matches!(sandbox_mode, SandboxMode::Enforce) {
        return Vec::new();
    }
    let posture = sandbox_posture_label(sandbox_mode, effective_posture, sandbox_options);
    let mut out = Vec::new();

    if pkg.name == "@prisma/client" {
        let schema_path = [
            project_dir.join("prisma/schema.prisma"),
            project_dir.join("schema.prisma"),
        ]
        .into_iter()
        .find(|p| p.is_file());
        let schema_withheld = !read_project_full
            && schema_path
                .as_ref()
                .is_some_and(|p| !path_covered_by_grants(p, project_dir, extra_secret_read_allow));
        if observation.saw_prisma_schema_denied
            || observation.saw_eacces_or_eperm
            || schema_withheld
        {
            let confidence =
                if observation.saw_prisma_schema_denied || observation.saw_eacces_or_eperm {
                    "observed_output"
                } else {
                    "known_limitation"
                };
            out.push(RebuildWarning {
                package: Some(pkg.name.clone()),
                version: Some(pkg.version.clone()),
                phase: Some(phase.to_string()),
                code: "prisma_client_generation_restricted",
                message: format!(
                    "{}@{}: Prisma client generation could not read the project schema or write into sibling packages inside the sandbox",
                    pkg.name, pkg.version
                ),
                posture: Some(posture),
                confidence,
                names: Vec::new(),
                remediation: Some(
                    "Run `lpm exec prisma generate` after installing (or add it to your project's own `postinstall` script)."
                        .to_string(),
                ),
            });
        }
    }

    if matches!(pkg.name.as_str(), "lefthook" | "simple-git-hooks" | "husky") {
        let git_withheld = project_git_dir(project_dir).is_some_and(|git_dir| {
            !path_covered_by_grants(&git_dir, project_dir, extra_write_dirs)
                && !path_covered_by_grants(&git_dir.join("hooks"), project_dir, extra_write_dirs)
        });
        if observation.saw_git_hook_unavailable || git_withheld {
            let confidence = if observation.saw_git_hook_unavailable {
                "observed_output"
            } else {
                "known_limitation"
            };
            let remediation = match pkg.name.as_str() {
                "lefthook" => {
                    "Run `lpm exec lefthook install` (or add it to your project's own `prepare` script)."
                }
                "simple-git-hooks" => {
                    "Run `lpm exec simple-git-hooks` (or add it to your project's own `prepare` script)."
                }
                _ => {
                    "Run `lpm exec husky install` (or upgrade to husky v9 and invoke it from your project's own `prepare` script)."
                }
            };
            out.push(RebuildWarning {
                package: Some(pkg.name.clone()),
                version: Some(pkg.version.clone()),
                phase: Some(phase.to_string()),
                code: "git_hooks_not_installed",
                message: format!(
                    "{}@{}: repository git hooks were not installed because the sandbox blocks dependency scripts from accessing `.git`",
                    pkg.name, pkg.version
                ),
                posture: Some(posture),
                confidence,
                names: Vec::new(),
                remediation: Some(remediation.to_string()),
            });
        }
    }

    if matches!(
        pkg.name.as_str(),
        "mongodb-memory-server" | "mongodb-memory-server-core"
    ) {
        let strict_network_enforced = sandbox_options.deny_outbound_network
            && matches!(effective_posture, lpm_sandbox::SandboxPosture::Strict);
        let cache_write_blocked = observation.saw_node_modules_cache_denied;
        if strict_network_enforced && observation.saw_network_error && !cache_write_blocked {
            out.push(RebuildWarning {
                package: Some(pkg.name.clone()),
                version: Some(pkg.version.clone()),
                phase: Some(phase.to_string()),
                code: "dependency_binary_download_failed",
                message: format!(
                    "{}@{}: MongoDB binary was not prepared during `{phase}` because strict sandbox mode denied outbound network access",
                    pkg.name, pkg.version
                ),
                posture: Some(posture),
                confidence: "observed_output",
                names: Vec::new(),
                remediation: Some(format!(
                    "Run `lpm rebuild {}` without `--strict-sandbox`, or pre-cache the MongoDB binary and pass `MONGOMS_DOWNLOAD_DIR` via `lpm.scripts.passEnv`.",
                    pkg.name
                )),
            });
        } else if cache_write_blocked
            || observation.saw_mongodb_binary_failed
            || (observation.saw_eacces_or_eperm && !observation.saw_network_error)
        {
            out.push(RebuildWarning {
                package: Some(pkg.name.clone()),
                version: Some(pkg.version.clone()),
                phase: Some(phase.to_string()),
                code: "dependency_binary_download_failed",
                message: format!(
                    "{}@{}: MongoDB binary was not prepared during `{phase}` because the sandbox restricts writes to `node_modules/.cache`",
                    pkg.name, pkg.version
                ),
                posture: Some(posture),
                confidence: "observed_output",
                names: Vec::new(),
                remediation: Some(
                    "Configure a writable cache directory outside `node_modules/.cache` (for example `MONGOMS_DOWNLOAD_DIR` via `lpm.scripts.passEnv`) or allow the binary to download on first test run."
                        .to_string(),
                ),
            });
        }
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn collect_failure_hints_and_warnings(
    pkg: &ScriptablePackage,
    phase: &str,
    project_dir: &Path,
    sandbox_mode: SandboxMode,
    effective_posture: &lpm_sandbox::SandboxPosture,
    sandbox_options: &lpm_sandbox::SandboxOptions,
    read_project_full: bool,
    extra_secret_read_allow: &[PathBuf],
    observation: &script_execution::PhaseObservation,
) -> (Vec<String>, Vec<RebuildWarning>) {
    let mut hints = Vec::new();
    let mut warnings = Vec::new();
    if !matches!(sandbox_mode, SandboxMode::Enforce) {
        return (hints, warnings);
    }
    let posture = sandbox_posture_label(sandbox_mode, effective_posture, sandbox_options);
    let mut added_specific_fs_hint = false;

    if pkg.name == "@prisma/client" {
        let schema_path = [
            project_dir.join("prisma/schema.prisma"),
            project_dir.join("schema.prisma"),
        ]
        .into_iter()
        .find(|p| p.is_file());
        let schema_withheld = !read_project_full
            && schema_path
                .as_ref()
                .is_some_and(|p| !path_covered_by_grants(p, project_dir, extra_secret_read_allow));
        if observation.saw_prisma_schema_denied
            || observation.saw_eacces_or_eperm
            || schema_withheld
        {
            hints.push(
                "The sandbox withholds project Prisma schemas and isolates sibling packages. Run `lpm exec prisma generate` after installing (or add it to your project's own `postinstall` script)."
                    .to_string(),
            );
            added_specific_fs_hint = true;
        }
    }

    if observation.saw_bun_unsupported_pm || (pkg.name == "bun" && observation.saw_eacces_or_eperm)
    {
        let msg = "The sandbox confines dependency install scripts to writing only their own package directory, which prevents `bun`'s postinstall from moving binaries across sibling packages. Use `lpm use bun` for a managed Bun runtime.".to_string();
        hints.push(msg.clone());
        warnings.push(RebuildWarning {
            package: Some(pkg.name.clone()),
            version: Some(pkg.version.clone()),
            phase: Some(phase.to_string()),
            code: "sandbox_write_restricted",
            message: msg,
            posture: Some(posture),
            confidence: "observed_output",
            names: Vec::new(),
            remediation: Some("Use `lpm use bun` to manage Bun runtimes.".to_string()),
        });
        added_specific_fs_hint = true;
    }

    if observation.saw_node_modules_bin_denied
        || (pkg.name == "supabase" && observation.saw_eacces_or_eperm)
    {
        let msg = "The sandbox blocks dependency scripts from writing directly into `node_modules/.bin`; LPM manages command links after valid executables are created inside the package directory.".to_string();
        hints.push(msg.clone());
        warnings.push(RebuildWarning {
            package: Some(pkg.name.clone()),
            version: Some(pkg.version.clone()),
            phase: Some(phase.to_string()),
            code: "sandbox_write_restricted",
            message: msg,
            posture: Some(posture),
            confidence: "observed_output",
            names: Vec::new(),
            remediation: Some(
                "Upgrade to a package version that does not write directly into `node_modules/.bin`."
                    .to_string(),
            ),
        });
        added_specific_fs_hint = true;
    }

    if observation.saw_home_state_denied
        || observation.saw_opencode_install_failed
        || (pkg.name == "opencode-ai" && observation.saw_eacces_or_eperm)
    {
        let msg = "The sandbox restricts lifecycle scripts from writing to home-directory state such as `~/.local` or `~/.config`.".to_string();
        hints.push(msg.clone());
        warnings.push(RebuildWarning {
            package: Some(pkg.name.clone()),
            version: Some(pkg.version.clone()),
            phase: Some(phase.to_string()),
            code: "sandbox_write_restricted",
            message: msg,
            posture: Some(posture),
            confidence: "observed_output",
            names: Vec::new(),
            remediation: None,
        });
        added_specific_fs_hint = true;
    }

    if observation.saw_node_modules_cache_denied
        || matches!(
            pkg.name.as_str(),
            "mongodb-memory-server" | "mongodb-memory-server-core"
        ) && observation.saw_mongodb_binary_failed
    {
        hints.push(
            "The sandbox does not grant write access to `node_modules/.cache`. Configure a package-local or user cache directory instead."
                .to_string(),
        );
        added_specific_fs_hint = true;
    }

    if !added_specific_fs_hint && observation.saw_eacces_or_eperm {
        hints.push(
            "The sandbox restricted filesystem access (writes are limited to the package's own directory and narrow caches; project reads are narrow by default). Inspect accesses with `--sandbox-log` or grant narrow paths via `lpm.scripts.sandboxReadAllow` / `sandboxWriteDirs` if required."
                .to_string(),
        );
    }

    let strict_network_enforced = sandbox_options.deny_outbound_network
        && matches!(effective_posture, lpm_sandbox::SandboxPosture::Strict);
    if strict_network_enforced {
        if observation.saw_node_gyp_headers_error
            || (is_cacheable_native_build(pkg) && observation.saw_network_error)
        {
            hints.push(
                "Strict sandbox mode denies outbound network access, so `node-gyp` cannot download Node headers. Pre-populate cached headers (for example by running `lpm rebuild` once with default sandbox or `npx node-gyp install`) and retry."
                    .to_string(),
            );
        }
        if observation.saw_network_error {
            hints.push(format!(
                "Strict sandbox mode denied outbound network access for this lifecycle script. If {} legitimately downloads binaries at install time, run `lpm rebuild {}` without `--strict-sandbox` or pre-cache its assets offline.",
                pkg.name, pkg.name
            ));
        }
    }

    (hints, warnings)
}

fn prepend_managed_runtime_bins_to_env(
    env: &mut sandbox_env::ChildEnvironment,
    managed_runtime_bins: &[PathBuf],
) {
    if managed_runtime_bins.is_empty() {
        return;
    }
    let mut entries = managed_runtime_bins.to_vec();
    let existing =
        script_execution::inherited_path(script_execution::find_env_case_insensitive(env, "PATH"));
    entries.extend(std::env::split_paths(existing));
    if let Ok(joined) = std::env::join_paths(entries) {
        let path_key = env
            .keys()
            .find(|k| k.eq_ignore_ascii_case("PATH"))
            .cloned()
            .unwrap_or_else(|| std::ffi::OsString::from("PATH"));
        env.insert(path_key, joined);
    }
}

/// Refreshes ONLY the `node_modules/.bin/` shims belonging to packages rebuilt
/// (or cache-restored) during a standalone `lpm rebuild`, without re-planning
/// or pruning `node_modules/.lpm/`, `workspace:*`, `file:`/`link:`, patched,
/// unshared, or unrelated bin entries.
fn reconcile_bins_for_rebuilt_packages(
    project_dir: &Path,
    lockfile: &lpm_lockfile::Lockfile,
    rebuilt_instance_ids: &std::collections::HashSet<lpm_common::PackageInstanceId>,
    rebuilt_store_paths: &std::collections::HashSet<PathBuf>,
) -> Result<usize, LpmError> {
    let project_node_modules = project_dir.join("node_modules");
    if project_node_modules.symlink_metadata().is_err() {
        return Ok(0);
    }
    lpm_linker::validate_project_node_modules(project_dir)?;

    let pkg = lpm_workspace::read_package_json(&project_dir.join("package.json"))
        .map_err(|e| LpmError::PackageJson(e.to_string()))?;

    let mut direct_names: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for name in pkg
        .dependencies
        .keys()
        .chain(pkg.dev_dependencies.keys())
        .chain(pkg.optional_dependencies.keys())
    {
        if lpm_linker::is_safe_node_modules_entry_name(name) {
            direct_names.insert(name.clone());
        }
    }

    let mut matching_roots: Vec<(String, PathBuf)> = Vec::new();
    for root_name in &direct_names {
        let entry_path = project_node_modules.join(root_name);
        let Ok(canon_pkg_dir) = entry_path.canonicalize() else {
            continue;
        };
        if !canon_pkg_dir.is_dir() {
            continue;
        }
        let matches_id = lockfile
            .root_resolutions
            .get(root_name)
            .and_then(|res| res.instance_id)
            .is_some_and(|id| rebuilt_instance_ids.contains(&id));
        let matches_path = rebuilt_store_paths.contains(&canon_pkg_dir);
        if matches_id || matches_path {
            matching_roots.push((root_name.clone(), canon_pkg_dir));
        }
    }

    let mut linked_count = 0usize;
    if !matching_roots.is_empty() {
        let (_store_root, is_shared_workspace_store) =
            lpm_linker::v2::resolve_installed_virtual_store_root(project_dir);
        linked_count += lpm_linker::v2::reconcile_rebuilt_package_bins(
            project_dir,
            &matching_roots,
            is_shared_workspace_store,
        )?;
    }

    if lpm_linker::v2::workspace_member_bins_recorded(project_dir) {
        let _ = lpm_linker::v2::relink_workspace_member_bins_from_record(
            project_dir,
            lpm_linker::v2::MissingBinTarget::Warn,
        );
    }

    Ok(linked_count)
}

/// The warning a `--sandbox-log` run starts with.
fn sandbox_log_warning() -> install_ui::TerminalLine {
    install_ui::TerminalLine::new(
        "--sandbox-log: diagnostic mode only. Rule triggers are logged but NOT enforced — \
         do not treat a clean run as a safety signal. To see the reported accesses, start `",
    )
    .text(lpm_sandbox::MACOS_SANDBOX_REPORT_STREAM)
    .text(
        "` in another terminal, from an administrator account, before the run; each line \
         reads `Sandbox: <process>(<pid>)`. Recent macOS versions don't keep them for `log show`.",
    )
}
