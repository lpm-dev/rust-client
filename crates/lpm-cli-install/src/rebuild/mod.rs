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

mod build_cache;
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
    BuildCacheInvocation, BuildCacheScratch, BuildMarkerState, build_key_for_package,
    is_cacheable_native_build, marker_matches_scripts, marker_requires_key_validation,
    read_build_marker, read_v2_graph_key_digest, remove_build_marker_durably, write_build_marker,
};
#[cfg(test)]
pub use self::hints::scriptable_package_rows;
pub use self::hints::{all_scripted_packages_trusted_in_context, show_install_build_hint};
pub use self::lifecycle_tools::{RegistryPackages, script_reach};
use self::package_dir::prepare_live_package_dir;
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
    BUILD_MARKER, BuildCacheMetrics, FailureOutput, PackageFailure, ScriptablePackage,
    count_untrusted_unbuilt, package_build_layers, print_approvals_a_dry_run_left,
    read_lifecycle_scripts, rebuild_dry_run_envelope, rebuild_package_label,
    rebuild_summary_envelope, run_reaches_the_sandbox, scripts_word, select_named_packages,
    warn_stale_trusted_deps, widen_to_build_by_policy,
};
pub use self::scripts::{RebuildPackageIdentity, RebuildRunReport};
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

/// Returns `true` only when `.lpm-built` carries a script-hash marker
/// (`sha256-...`) matching `script_hash`. Native build cache keys (64-char hex)
/// depend on runtime/toolchain inputs validated by the rebuild pipeline, so
/// native-build packages stay pending rather than being suppressed by a stale
/// marker.
pub(crate) fn package_has_valid_build_marker(pkg_dir: &Path, script_hash: &str) -> bool {
    matches!(
        read_build_marker(&pkg_dir.join(BUILD_MARKER)),
        Ok(BuildMarkerState::Present { key: Some(key) })
            if key.starts_with("sha256-") && key == script_hash
    )
}

#[derive(Default)]
struct PackageExecutionResult {
    successes: usize,
    failures: Vec<PackageFailure>,
    completed_scripts: usize,
    built_packages: Vec<RebuildPackageIdentity>,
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
                    advisor_approvals,
                    true,
                    None,
                    ProvenanceCheck::Lockfile,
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
            advisor_approvals,
            emit_summary,
            policy_project_dir,
            provenance_check,
        )
        .await
    })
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
    advisor_approvals: Option<
        &std::collections::HashSet<crate::triage_advisor_session::AdvisorApprovalKey>,
    >,
    emit_summary: bool,
    policy_project_dir: Option<&Path>,
    provenance_check: ProvenanceCheck,
) -> Result<RebuildRunReport, LpmError> {
    // hold the shared store lock across rebuild —
    // it traverses store package dirs to read package.json, compute
    // script hashes, and (for already-built check) inspect the
    // `.lpm-built` markers. A concurrent `lpm cache prune --apply` could
    // remove an entry mid-traversal without this gate.
    let lock_path = lpm_common::LpmRoot::from_env()?.store_lock();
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
            policy_project_dir.unwrap_or(project_dir),
            provenance_check,
        ),
    )
    .await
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
                rebuild_dry_run_envelope(&[], &[], force_floor)
            } else {
                rebuild_summary_envelope(0, &[], force_floor, &BuildCacheMetrics::default())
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
    let lpm_root = lpm_common::LpmRoot::from_env()?;
    let policy =
        crate::commands::install::security_policy_with_workspace_denials(policy_project_dir);

    // Load lockfile to get installed packages with their scripts
    let lockfile = crate::commands::install::workspace_lockfile::read_project(project_dir)
        .map_err(|e| {
            LpmError::NotFound(format!(
                "No usable lpm.lock found. Run `lpm install` first: {e}"
            ))
        })?;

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

    crate::security_approval::ensure_project_policy_authorized(
        policy_project_dir,
        json_output,
        crate::security_approval::ApprovalSource::ProjectConfig,
    )?;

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
                rebuild_dry_run_envelope(&[], &[], force_security_floor)
            } else {
                rebuild_summary_envelope(
                    0,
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
        crate::build_state::build_all_instance_baselines(project_dir, &baseline_index, &lockfile);

    let registry_packages = lifecycle_tools::RegistryPackages::of(&lockfile);
    let project_tool_publishers =
        lifecycle_tools::project_tool_publishers(&lockfile, |instance_id| {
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
            let (is_built, build_marker_key) = match read_build_marker(&marker_path)? {
                BuildMarkerState::Absent => (false, None),
                BuildMarkerState::Present { key } => {
                    let current = marker_matches_scripts(
                        key.as_deref(),
                        &lp.name,
                        &scripts,
                        script_hash.as_deref(),
                    );
                    (current, key)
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
                rebuild_dry_run_envelope(&[], &[], force_security_floor)
            } else {
                rebuild_summary_envelope(
                    0,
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

    let run_reaches_sandbox = run_reaches_the_sandbox(&selected_for_policy, force);

    // Filter out already-built (unless --force)
    let to_build: Vec<&ScriptablePackage> = if force {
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
            &lockfile,
            &policy.trusted_dependencies,
            crate::provenance_fetch::VerificationScope::from_config(
                global_config.get_sigstore_scope().as_deref(),
            )?,
        )?;
    }

    let to_build_layers = package_build_layers(to_build, &lockfile);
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

    if to_build.is_empty() {
        if json_output {
            let result = if dry_run {
                rebuild_dry_run_envelope(&to_build, &dry_run_approvals, force_security_floor)
            } else {
                rebuild_summary_envelope(
                    0,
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
                if matches!(
                    read_build_marker(&pkg_dir.join(BUILD_MARKER))?,
                    BuildMarkerState::Present { key }
                        if marker_matches_scripts(
                            key.as_deref(),
                            &lp.name,
                            &scripts,
                            script_hash.as_deref(),
                        )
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
        });
    }

    let timeout = Duration::from_secs(timeout_secs.unwrap_or(DEFAULT_SCRIPT_TIMEOUT_SECS));

    // Dry run — show what would be executed
    if dry_run {
        if json_output {
            let json =
                rebuild_dry_run_envelope(&to_build, &dry_run_approvals, force_security_floor);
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

    // Execute scripts
    let mut successes = 0usize;
    let mut failures = Vec::new();
    let mut completed_scripts = 0usize;
    let mut build_cache_metrics = BuildCacheMetrics::default();
    let mut built_packages = Vec::with_capacity(to_build.len());
    let mut withheld_links = Vec::new();
    let package_label_width = to_build
        .iter()
        .map(|pkg| rebuild_package_label(pkg).len())
        .max()
        .unwrap_or(0);
    let failed = FailureOutput {
        json: json_output,
        label_width: package_label_width,
    };

    // Sandbox backend setup
    // : resolve the full sandbox-mode precedence chain
    // ONCE up front so the env-scrub strategy AND the `SandboxMode`
    // selection both consult the same resolved state.
    //
    // The previous version of this function computed `SandboxMode`
    // from the `no_sandbox` CLI flag alone and discarded the
    // resolved mode from the chain — so persistent
    // `[sandbox] mode = "none"` (set via `lpm config sandbox --set none`
    // or directly in `lpm.toml` / `~/.lpm/config.toml`) silently
    // fell back to the enforced default.
    // caught that gap; the test
    // `sandbox_config::tests::decide_runtime_no_flags_config_none_yields_disabled_no_scrub`
    // pins the corrected contract.
    //
    // Note `--no-sandbox` is still passed through the resolver as a
    // CLI flag — that ensures the precedence ordering inside
    // `resolve_sandbox_mode_from_chain` and `decide_runtime_sandbox_mode`
    // is single-sourced and matches `lpm doctor`'s view.
    let (sandbox_options, resolved_sandbox_mode) =
        crate::sandbox_config::resolve_sandbox_mode_from_chain(
            policy_project_dir,
            no_sandbox,
            strict_sandbox,
            json_output,
        )?;
    let read_project_full = matches!(
        requested_capabilities.read_project,
        crate::capability::ReadProjectMode::Full
    );
    let (sandbox_mode, scrub_env) = crate::sandbox_config::decide_runtime_sandbox_mode(
        no_sandbox,
        sandbox_log,
        resolved_sandbox_mode,
    );

    // `--no-sandbox` is the single collapsed
    // escape — it drops both containment AND env scrubbing in one
    // flag (per of the DX redline). The persistent `[sandbox]
    // mode = "none"` shape has the same runtime semantics, just
    // sourced from config / the wizard instead of a CLI flag.
    // `scrub_env=false` covers BOTH paths so the contract is
    // symmetric.
    let managed_runtime_hint =
        crate::run_runtime::resolve_managed_runtimes_for_rebuild(project_dir)?;
    let managed_runtime_bins = managed_runtime_bin_dirs(&managed_runtime_hint);
    let managed_runtime_read_roots = managed_runtime_sandbox_read_roots(&managed_runtime_bins);

    let mut sanitized_env = if scrub_env {
        sandbox_env::build_env_with_approved_names(&requested_capabilities.pass_env)
            .map_err(LpmError::PackageJson)?
    } else {
        // L29: when sandbox is disabled, also emit via tracing::warn
        // so the security signal survives `--json` mode. Surfaces a
        // CI-aware hint when `CI=true` or `GITHUB_ACTIONS=true` is
        // set — CI pipelines that ended up at no-sandbox are almost
        // always a misconfiguration; the hint nudges operators to
        // gate sandbox loosening behind an explicit policy knob
        // rather than discovering it post-incident.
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
        std::env::vars_os()
            .filter(|(k, _)| {
                !k.eq_ignore_ascii_case(lpm_runner::script::LPM_INTERNAL_NESTED_PM_TRANSLATED_ENV)
                    && !k.eq_ignore_ascii_case(lpm_common::child_env::LPM_PM_SWITCHED_ENV)
                    && !k.eq_ignore_ascii_case(lpm_common::child_env::LPM_SESSION_LOG_FILE_ENV)
            })
            .collect::<sandbox_env::ChildEnvironment>()
    };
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

    let lpm_root = lpm_common::paths::LpmRoot::from_env()?;
    // Scripts that run without write containment can edit any package the
    // project links below its root, so none keeps a guard a later install
    // could take without walking it.
    if !matches!(sandbox_mode, SandboxMode::Enforce) {
        lpm_store::v2::distrust_clone_guards();
        for package_dir in baseline_index.package_dirs() {
            lpm_store::drop_v2_link_guard(package_dir, &lpm_root);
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

    if !matches!(sandbox_mode, SandboxMode::Disabled) {
        // Scripts can write inside approved directories, but cannot create them
        // without write access to their parent.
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

    // `sandbox_options` already carries `allow-degraded` and
    // `deny_outbound_network` from the resolver call above. Reusing
    // it here preserves the resolved mode for both the pre-probe and
    // per-package sandbox construction.

    // Pre-probe the sandbox factory with a
    // synthetic spec so unsupported-platform and mode-not-supported
    // errors surface BEFORE any banner or package loop starts.
    // Without this, a Linux user passing `--sandbox-log` would first
    // see the "rule triggers logged but NOT enforced" banner and
    // then get ModeNotSupportedOnPlatform, which is contradictory UX.
    //
    // additionally uses the pre-probe to read the
    // backend's effective [`SandboxPosture`] — if `allow-degraded`
    // activated the V1 fallback, this is where we emit the
    // structured per-install stderr warning (exactly once,
    // regardless of how many scripted packages are about to build).
    //
    // Disabled is skipped: NoopSandbox is available on every
    // platform, so the probe would always succeed and we'd just
    // burn an allocation.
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
        // per-install warning: emitted once when the
        // probe's effective posture is `Degraded`. The structured
        // line names kernel + active ABI + missing dimension so log
        // scrapers can detect the gap mechanically. Human mode
        // formats via the slim warning path; JSON mode emits the same line
        // via `tracing::warn` so consumers running with `RUST_LOG=warn`
        // see the degraded posture without parsing stderr — the JSON
        // envelope on stdout stays well-formed. Previously suppressed
        // entirely under `--json`, which hid the degradation from
        // CI gates that consume only the JSON envelope.
        if let Some(line) = probe_sandbox.posture().degraded_warning_line() {
            // M65: always emit via tracing::warn (CI / RUST_LOG=warn
            // pipelines pick it up regardless of output mode) AND via
            // a slim warning for the human path. Previously, JSON mode
            // emitted via tracing only and human mode emitted via
            // output only — splitting the visibility unnecessarily.
            // Now both paths fire in both modes; the degraded posture
            // is a security signal a strict-mode user must not miss.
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
    let build_cache_invocation = BuildCacheInvocation::prepare(
        &lockfile,
        &sanitized_env,
        project_dir,
        sandbox_mode,
        &effective_sandbox_posture,
        &sandbox_options,
        &extra_write_dirs,
        &extra_secret_read_allow,
        &requested_capabilities,
    );
    build_cache_metrics.preparation_ms = elapsed_millis(cache_preparation_start.elapsed());

    // Banners fire AFTER the probe succeeds. On Linux + LogOnly the
    // probe above bailed with ModeNotSupportedOnPlatform, so this
    // banner's "logged but NOT enforced" promise never reaches a
    // user whose platform can't actually honor it.
    //
    // rework note: the `--no-sandbox` banner is emitted
    // up at the `sanitized_env` selector — see the `if no_sandbox`
    // branch in env construction — so users see "credentials NOT
    // stripped + no containment" as one combined warning rather
    // than two split announcements.
    //
    // Low + Medium: the strict banner gate
    // must consult BOTH the resolved tier and the final SandboxMode.
    //
    // previously the banner only fired for `--strict-sandbox`
    // / `--paranoid` on the CLI. Config-set / env-set strict was
    // silent, contradicting DX-doc walkthroughs / /.
    //
    // once the banner fired for all resolved-Strict
    // sources, it ALSO fired when `--sandbox-log` was passed with
    // strict (clap allows that pair, and env/config strict + CLI
    // `--sandbox-log` can't be clap-rejected at all). But
    // `decide_runtime_sandbox_mode` collapses to LogOnly in that
    // case, so the user saw "outbound network will be denied"
    // immediately followed by "logged but NOT enforced" —
    // contradictory UX.
    //
    // `strict_banner_for_runtime` gates on both axes: only emits
    // when the final mode is Enforce AND the resolved tier is
    // Strict. LogOnly / Disabled paths fall through silently —
    // the existing `--sandbox-log` banner just below + the
    // `no-sandbox` banner up at the env-scrub site cover those
    // cases truthfully.
    if !json_output
        && let Some(line) =
            crate::sandbox_config::strict_banner_for_runtime(sandbox_mode, resolved_sandbox_mode)
    {
        install_ui::warn_untrusted(line);
    }
    if sandbox_log {
        // The `--sandbox-log` banner is a SECURITY signal — the user
        // has opted into permissive-with-report which leaves the
        // install effectively unsandboxed on macOS. JSON-mode callers
        // (CI / agents) need to know they're NOT getting enforcement,
        // so emit via `tracing::warn` (lands on stderr regardless of
        // mode) AND via a slim warning for the human path. Matches
        // the M11/L11 posture for the same class of "loud signal
        // must survive --json" warnings.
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
    for layer in &to_build_layers {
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
            lpm_store::v2::Store::from_lpm_root_for_version(&lpm_root, package_store_version);
        let _build_entry_lock = if let Some(graph_key_digest) = pkg.graph_key_digest.as_deref() {
            match virtual_store.acquire_build_entry_lock(graph_key_digest) {
                Ok(lock) => Some(lock),
                Err(error) => {
                    result.failures.push(failed.package(
                        pkg,
                        &format_args!("failed to lock package build state: {error}"),
                    ));
                    return result;
                }
            }
        } else {
            None
        };

        // fix: lifecycle scripts must run from the LIVE
        // per-package directory (where the symlinked sibling
        // node_modules/ exists), not the global content-addressable
        // store path. Previously, scripts ran from `~/.lpm/store/v1/...`
        // which has no `node_modules/` upstream, so a postinstall
        // doing `require.resolve('@scope/sibling-pkg')` failed —
        // most visibly with `esbuild`'s install.js trying to find
        // its platform-specific binary subpackage.
        //
        // Current v2/v3 link entries use independent writable inodes.
        // Detach any hardlinks left by a legacy or externally-created
        // layout before running untrusted script writes; this is a
        // Linux defense-in-depth pass and a no-op on other platforms.
        let live_pkg_dir = match prepare_live_package_dir(
            project_dir,
            &pkg.name,
            &pkg.version,
            pkg.wrapper_id.as_deref(),
            &pkg.store_path,
            &store_root,
            Some(&baseline_index),
        ) {
            Ok(d) => d,
            Err(e) => {
                result.failures.push(failed.package(pkg, &e));
                return result;
            }
        };

        let build_cache_scratch = pkg.graph_key_digest.as_deref()
            .and_then(|digest| match BuildCacheScratch::create(&live_pkg_dir, digest) {
                Ok(scratch) => Some(scratch),
                Err(error) => { tracing::debug!("stable lifecycle scratch unavailable: {error}"); None }
            });
        let package_tmpdir = if build_cache_scratch.is_none() {
            match tempfile::Builder::new().prefix("lpm-rebuild-").tempdir_in(&tmpdir) {
                Ok(directory) => Some(directory),
                Err(error) => { result.failures.push(failed.package(pkg, &error)); return result; }
            }
        } else { None };
        let scratch_path = match (build_cache_scratch.as_ref(), package_tmpdir.as_ref()) {
            (Some(scratch), _) => scratch.path(),
            (_, Some(scratch)) => scratch.path(),
            _ => { result.failures.push(failed.package(pkg, &"no scratch directory for its build")); return result; }
        };
        let script_tmpdir = scratch_path.join("tmp");
        let (project_links_root, _) =
            lpm_linker::v2::resolve_installed_virtual_store_root(project_dir);
        let is_project_local_entry = live_pkg_dir
            .canonicalize()
            .ok()
            .zip(project_links_root.canonicalize().ok())
            .is_some_and(|(live, root)| live.starts_with(root));
        let tools = match std::fs::create_dir(&script_tmpdir).map_err(|e| e.to_string()).and_then(|()| {
            let scope = if pkg.trust_reason == TrustReason::GreenTierUnderTriage {
                lifecycle_tools::ToolScope::GreenTools { registry_packages: &registry_packages, project_publishers: &project_tool_publishers, scripts: &pkg.scripts }
            } else {
                lifecycle_tools::ToolScope::Dependencies
            };
            let active_links_root = if is_project_local_entry {
                project_links_root.clone()
            } else {
                virtual_store.paths().links_root()
            };
            lifecycle_tools::LifecycleTools::prepare(&live_pkg_dir, pkg.graph_key_digest.as_deref(), &active_links_root, scratch_path, scope, Some(&host_tools), &workspace_folders, flat_hoisted_tool_index.as_ref())
        }) {
            Ok(tools) => tools,
            Err(error) => { result.failures.push(failed.package(pkg, &error)); return result; }
        };
        let key_start = std::time::Instant::now();
        let mut build_key = build_cache_invocation
            .as_ref()
            .filter(|_| build_cache_scratch.is_some())
            .filter(|_| !tools.read_dirs.iter().any(|directory| active_layer_directories.contains(directory)))
            .and_then(|invocation| build_key_for_package(invocation, pkg, project_dir, &tools, &script_tmpdir));
        result.build_cache.key_ms += elapsed_millis(key_start.elapsed());
        if build_key.is_some() {
            result.build_cache.eligible += 1;
        } else if is_cacheable_native_build(pkg) {
            result.build_cache.bypassed += 1;
        }
        let _build_key_lock = if let Some(key) = build_key.as_ref() {
            let lpm_root = lpm_common::LpmRoot::from_env()
                .ok()
                .map(|root| root.root().to_path_buf());
            match acquire_build_key_lock_for_root(
                lpm_root.as_deref(),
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

        // Capture the input before scripts can change their own files.
        let lifecycle_hash = if build_key.is_none() {
            match lpm_security::script_hash::compute_script_hash(&pkg.store_path) {
                Some(hash) => Some(hash),
                None => {
                    result.failures.push(
                        failed.package(pkg, &"cannot fingerprint installed lifecycle scripts"),
                    );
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
                result.failures.push(
                    failed.package(pkg, &format_args!("failed to clear build marker: {error}")),
                );
                return result;
            }
        } else if let BuildMarkerState::Present {
            key: current_marker_key,
        } = current_marker
        {
            match (current_marker_key.as_deref(), build_key.as_ref()) {
                (Some(marker_key), Some(key)) if marker_key == key.as_str() => {
                    result.build_cache.local_state_hits += 1;
                    return result;
                }
                (Some(marker_key), None) if Some(marker_key) == lifecycle_hash.as_deref() => return result,
                _ => {
                    if let Err(error) = remove_build_marker_durably(&marker_path) {
                        result.failures.push(failed.package(
                            pkg,
                            &format_args!("failed to clear stale build marker: {error}"),
                        ));
                        return result;
                    }
                }
            }
        }
        if !force && let Some(key) = build_key.as_ref() {
            let lookup_start = std::time::Instant::now();
            match virtual_store.reusable_build_artifact(key) {
                Ok(Some(artifact)) => {
                    result.build_cache.lookup_ms += elapsed_millis(lookup_start.elapsed());
                    let restore_start = std::time::Instant::now();
                    match virtual_store.restore_build_artifact(&artifact, &pkg.store_path) {
                        Ok(()) => {
                            result.build_cache.restore_ms +=
                                elapsed_millis(restore_start.elapsed());
                            result.build_cache.hits += 1;
                            result.build_cache.scripts_avoided += pkg.scripts.len();
                            result.build_cache.restored_bytes += artifact.manifest.unpacked_bytes;
                            result.build_cache.lifecycle_ms_avoided +=
                                artifact.manifest.lifecycle_duration_ms;
                            if let Err(error) = write_build_marker(&marker_path, Some(key.as_str()))
                            {
                                result.failures.push(failed.package(
                                    pkg,
                                    &format_args!(
                                        "failed to persist restored build marker: {error}"
                                    ),
                                ));
                                return result;
                            }
                            if !json_output {
                                let label =
                                    format!("{:<package_label_width$}", rebuild_package_label(pkg));
                                install_ui::detail_line(crate::install_ui::terminal_line!(
                                    "  {} {}  {}",
                                    install_ui::green("✓"),
                                    label,
                                    install_ui::dim("build cache hit"),
                                ));
                            }
                            result.successes += 1;
                            result.built_packages.push((
                                pkg.name.clone(),
                                pkg.version.clone(),
                                pkg.integrity.clone(),
                                pkg.instance_id,
                            ));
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
                    result.build_cache.lookup_ms += elapsed_millis(lookup_start.elapsed());
                    result.build_cache.misses += 1;
                }
                Err(error) => {
                    result.build_cache.lookup_ms += elapsed_millis(lookup_start.elapsed());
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
            if let Err(error) =
                virtual_store.restore_pristine_package(&pkg.pristine_path, &pkg.store_path)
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
            && let Some(integrity) = pkg.integrity.as_deref().filter(|s| !s.is_empty())
            && pkg.pristine_path != live_pkg_dir
            && pkg.pristine_path.is_dir()
        {
            // Non-cached lifecycle scripts running from a project-local virtual
            // store must execute SRI-verified (or lockfile-patch-verified) bytes
            // rather than files modified inside `<project>/node_modules/.lpm/`.
            let link_entry_dir = if pkg.name.contains('/') {
                live_pkg_dir
                    .parent()
                    .and_then(Path::parent)
                    .and_then(Path::parent)
            } else {
                live_pkg_dir.parent().and_then(Path::parent)
            };
            let matching_patches = lockfile_patch_index.all_matching(&pkg.name, &pkg.version);
            if !matching_patches.is_empty() {
                let snapshot_matches = link_entry_dir.is_some_and(|dir| {
                    virtual_store.has_patched_link_snapshot(dir)
                        && virtual_store.verify_patched_link_snapshot(dir, &live_pkg_dir, integrity)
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
                && let Err(error) = lpm_linker::v2::restore_pristine_project_package_dir(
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

        // The scripts run now: say which linked folders they can't read.
        if json_output {
            result.withheld_links.clone_from(&tools.withheld_links);
        } else {
            for (folder, reason) in &tools.withheld_links {
                workspace_folders.report_withheld(folder, reason);
            }
        }

        // The scripts write into the package in place, under the build-entry
        // lock taken above: a failure partway can leave the package root as
        // it was, so the next install must compare the package's content
        // rather than trust its snapshot.
        if pkg.graph_key_digest.is_some()
            && let Err(error) = lpm_store::forget_v2_link_snapshot(&live_pkg_dir, &lpm_root)
        {
            result.failures.push(failed.package(
                pkg,
                &format_args!("failed to prepare package build state: {error}"),
            ));
            return result;
        }
        let lifecycle_start = std::time::Instant::now();
        let mut prepared_scripts: Option<PreparedPackageScripts> = None;
        for phase in EXECUTED_INSTALL_PHASES {
            let cmd = match pkg.scripts.get(*phase) {
                Some(c) => c,
                None => continue,
            };

            let phase_result = if cancelled.load(std::sync::atomic::Ordering::Acquire) {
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
                        &store_root,
                        &home_dir,
                        &script_tmpdir,
                        policy_project_dir,
                    )
                    .map(|runner| &*prepared_scripts.insert(runner)),
                };
                runner.map_err(script_execution::PhaseFailure::from).and_then(|runner| {
                    runner.execute_phase(cmd, phase, &timeout, &cancelled, json_output)
                })
            };

            match phase_result {
                Ok(()) => {
                    if !json_output {
                        let label = format!("{:<package_label_width$}", rebuild_package_label(pkg));
                        install_ui::detail_line(crate::install_ui::terminal_line!(
                            "  {} {}  {}",
                            install_ui::green("✓"),
                            label,
                            install_ui::dim(phase),
                        ));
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
                        script_execution::find_env_case_insensitive(&sanitized_env, "PATH")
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
                        Some(&scripts::BuildRetry::after(provenance_check, &pkg.name)),
                        &script_execution::MacDeveloperDirs,
                    ) {
                        hints.push(hint);
                    }
                    script_failure = Some(failed.script(pkg, phase, e.reason(), hints));
                    break; // Don't run subsequent phases if one fails
                }
            }
        }

        if script_failure.is_none() && cancelled.load(std::sync::atomic::Ordering::Acquire) {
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
                result.build_cache.publish_ms += elapsed_millis(publish_start.elapsed());
            }
            if let Err(error) =
                write_build_marker(&marker_path, build_key.as_ref().map(|key| key.as_str()).or(lifecycle_hash.as_deref()))
            {
                result.failures.push(
                    failed.package(pkg, &format_args!("failed to persist build marker: {error}")),
                );
                return result;
            }
            result.successes += 1;
            result.built_packages.push((
                pkg.name.clone(),
                pkg.version.clone(),
                pkg.integrity.clone(),
                pkg.instance_id,
            ));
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
            completed_scripts += result.completed_scripts;
            built_packages.extend(result.built_packages);
            build_cache_metrics.merge(result.build_cache);
            withheld_links.extend(result.withheld_links);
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

    // Summary
    if json_output {
        withheld_links.sort_unstable();
        withheld_links.dedup();
        let mut json = rebuild_summary_envelope(
            successes,
            &failures,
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
        })
    }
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
