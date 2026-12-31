use super::build_cache::{
    RuntimeAbiContext, compute_runtime_abi_context_for_project, marker_matches_current_build,
    read_build_marker,
};
use super::scripts::{BUILD_MARKER, package_baseline_dir_indexed, read_lifecycle_scripts};
use super::trust::{evaluate_trust_with_hash, name_matches_trusted_scope, parse_trusted_scopes};
use crate::install_ui;
use crate::script_policy_config::ScriptPolicy;
use lpm_common::color::Painted;
use lpm_security::script_hash::compute_script_hash;
use lpm_security::{SecurityPolicy, TrustMatch};
use lpm_store::V2BaselineIndex;
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptableHintRow {
    pub name: String,
    pub version: String,
    pub scripts: HashMap<String, String>,
    pub is_built: bool,
    pub is_trusted: bool,
}

/// Pure computation of the install-hint rows.
///
/// trust decision switched from
/// [`SecurityPolicy::can_run_scripts`] (lenient, name-only) to
/// [`SecurityPolicy::can_run_scripts_strict`], matching the exact
/// semantic `rebuild::run` uses. Closes the pre-existing drift where a
/// drifted rich binding could be shown as `trusted ✓` in the install
/// hint even though `lpm rebuild` would then skip it. OR-composition
/// with [`is_scope_trusted`] preserved from the prior implementation.
///
/// The `integrity` in the `packages` tuple is what the lockfile /
/// resolver recorded at install time. `None` is accepted (some
/// packages lack an SRI hash or the caller couldn't resolve one); the
/// strict gate still works, just with a weaker binding.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub fn scriptable_package_rows(
    lpm_root: &lpm_common::LpmRoot,
    packages: &[(String, String, Option<String>)], // (name, version, integrity)
    policy: &SecurityPolicy,
    project_dir: &Path,
    requested_capabilities: &crate::capability::CapabilitySet,
    user_bound: &crate::capability::UserBound,
) -> Vec<ScriptableHintRow> {
    scriptable_package_rows_with_index(
        lpm_root,
        packages,
        policy,
        project_dir,
        requested_capabilities,
        user_bound,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn scriptable_package_rows_with_index(
    lpm_root: &lpm_common::LpmRoot,
    packages: &[(String, String, Option<String>)], // (name, version, integrity)
    policy: &SecurityPolicy,
    project_dir: &Path,
    requested_capabilities: &crate::capability::CapabilitySet,
    user_bound: &crate::capability::UserBound,
    baseline_index: Option<&V2BaselineIndex>,
) -> Vec<ScriptableHintRow> {
    let trusted_scopes = parse_trusted_scopes(project_dir);

    let owned_index;
    let baseline_index = match baseline_index {
        Some(index) => index,
        None => {
            owned_index = V2BaselineIndex::for_project(project_dir, lpm_root);
            &owned_index
        }
    };

    let walk_start = std::time::Instant::now();
    let runtime_abi: std::sync::OnceLock<Option<RuntimeAbiContext>> = std::sync::OnceLock::new();

    let per_pkg = |(name, version, integrity): &(String, String, Option<String>)|
     -> Option<ScriptableHintRow> {
        if policy.is_build_denied(name, version) {
            return None;
        }
        let pkg_dir = package_baseline_dir_indexed(baseline_index, lpm_root, name, version)?;
        let pkg_json_path = pkg_dir.join("package.json");

        let scripts = match read_lifecycle_scripts(&pkg_json_path) {
            Ok(Some(s)) => s,
            Ok(None) => return None,
            Err(error) => {
                tracing::debug!(
                    path = %pkg_json_path.display(),
                    "skipping malformed installed manifest while building a non-authoritative hint: {error}"
                );
                return None;
            }
        };

        let script_hash = compute_script_hash(&pkg_dir);
        let is_built = read_build_marker(&pkg_dir.join(BUILD_MARKER)).is_ok_and(|state| {
            marker_matches_current_build(
                &state,
                &pkg_dir,
                name,
                &scripts,
                script_hash.as_deref(),
                || {
                    runtime_abi
                        .get_or_init(|| compute_runtime_abi_context_for_project(project_dir))
                        .as_ref()
                },
            )
        });

        // Strict/tiered gate — same four-way match as `rebuild::run` at
        // the main rebuild loop. `Strict` + `LegacyNameOnly` are trusted;
        // `BindingDrift` + `NotTrusted` are not. A legacy bare-name
        // entry counts as trusted here because `rebuild::run` will
        // still run the script (with a deprecation warning), so the
        // hint must not mislead the user about what the subsequent
        // `lpm rebuild` will do.
        let trust = policy.can_run_scripts_strict(
            name,
            version,
            integrity.as_deref(),
            script_hash.as_deref(),
        );
        let strict_trust = matches!(trust, TrustMatch::Strict | TrustMatch::LegacyNameOnly);
        let scope_trust = name_matches_trusted_scope(name, &trusted_scopes);
        let base_trusted = strict_trust || scope_trust;

        // If the script-
        // hash / scope layer would trust the package but the
        // capability gate rejects it, `lpm rebuild` will NOT run
        // the script. The hint must reflect that accurately.
        // BindingDrift / NotTrusted don't need this adjustment —
        // they're already untrusted.
        let capability_blocks_trust = if base_trusted {
            let binding = if strict_trust {
                policy.get_binding_for_artifact(
                    name,
                    version,
                    integrity.as_deref(),
                    script_hash.as_deref(),
                )
            } else {
                None // scope-trust has no binding to bind a hash to
            };
            requested_capabilities.requires_review_despite_strict_match(user_bound, binding)
        } else {
            false
        };
        let is_trusted = base_trusted && !capability_blocks_trust;

        Some(ScriptableHintRow {
            name: name.clone(),
            version: version.clone(),
            scripts,
            is_built,
            is_trusted,
        })
    };

    const SERIAL_HINT_SCAN_THRESHOLD: usize = 128;
    let rows: Vec<ScriptableHintRow> = if packages.len() <= SERIAL_HINT_SCAN_THRESHOLD {
        packages.iter().filter_map(per_pkg).collect()
    } else {
        let workers = lpm_common::resources::effective_cpu_count()
            .clamp(2, 4)
            .min(packages.len());
        let chunk_size = packages.len().div_ceil(workers);
        std::thread::scope(|scope| {
            let mut chunks = packages.chunks(chunk_size);
            let local_chunk = chunks.next().unwrap_or(&[]);
            let handles: Vec<_> = chunks
                .map(|chunk| {
                    let per_pkg = &per_pkg;
                    scope.spawn(move || {
                        chunk
                            .iter()
                            .filter_map(per_pkg)
                            .collect::<Vec<ScriptableHintRow>>()
                    })
                })
                .collect();
            let mut combined: Vec<ScriptableHintRow> =
                local_chunk.iter().filter_map(&per_pkg).collect();
            for handle in handles {
                match handle.join() {
                    Ok(mut part) => combined.append(&mut part),
                    Err(payload) => std::panic::resume_unwind(payload),
                }
            }
            combined
        })
    };

    tracing::debug!(
        "perf.scriptable_package_rows pkgs={} ms={}",
        packages.len(),
        walk_start.elapsed().as_millis()
    );

    rows
}

/// Show the install-time build hint (called from install.rs).
///
/// Lists packages with unexecuted scripts and their trust status.
/// Thin I/O wrapper over `scriptable_package_rows`; all trust
/// decisions live in the pure helper.
#[allow(clippy::too_many_arguments)]
pub fn show_install_build_hint(
    lpm_root: &lpm_common::LpmRoot,
    packages: &[(String, String, Option<String>)], // (name, version, integrity)
    policy: &SecurityPolicy,
    project_dir: &Path,
    requested_capabilities: &crate::capability::CapabilitySet,
    user_bound: &crate::capability::UserBound,
    baseline_index: Option<&V2BaselineIndex>,
) {
    let rows = scriptable_package_rows_with_index(
        lpm_root,
        packages,
        policy,
        project_dir,
        requested_capabilities,
        user_bound,
        baseline_index,
    );
    let unbuilt: Vec<&ScriptableHintRow> = rows.iter().filter(|r| !r.is_built).collect();

    if unbuilt.is_empty() {
        return;
    }

    println!();
    install_ui::phase_line(crate::install_ui::terminal_line!(
        "{} package(s) have install scripts:",
        unbuilt.len()
    ));

    let mut table = install_ui::Table::new();
    for row in &unbuilt {
        let trust_label = if row.is_trusted {
            install_ui::green("trusted ✓")
        } else {
            install_ui::yellow("not trusted")
        };

        let script_names: Vec<&str> = row.scripts.keys().map(|s| s.as_str()).collect();
        table.row([
            install_ui::bold(&format!("{}@{}", row.name, row.version)),
            install_ui::dim(&script_names.join(", ")),
            trust_label,
        ]);
    }
    table.print_stdout();

    let trusted_unbuilt = unbuilt.iter().filter(|r| r.is_trusted).count();
    println!();
    if trusted_unbuilt > 0 {
        println!(
            "  Run {} to execute scripts for trusted packages.",
            "lpm rebuild".bold()
        );
    }
    if trusted_unbuilt < unbuilt.len() {
        println!(
            "  Run {} to build specific packages.",
            "lpm rebuild <package-name>".bold()
        );
    }
}

/// Check if ALL packages with unexecuted lifecycle scripts are trusted.
///
/// Used by install.rs to decide whether to auto-build without explicit
/// opt-in.
///
/// same strict/tiered gate as
/// `scriptable_package_rows` and `rebuild::run`. A drifted rich
/// binding now correctly fails this predicate (previously `true` with
/// the name-only gate, which would trigger auto-build for a package
/// `rebuild::run` would then skip — confusing UX at best, silent trust
/// bypass at worst).
///
/// takes the already-resolved
/// [`ScriptPolicy`] so the predicate and `rebuild::run` agree on which
/// packages count as trusted.
///
/// migrated onto the shared
/// `evaluate_trust` helper so the install-time auto-build predicate
/// and `rebuild::run`'s per-package trust decision are single-sourced.
/// Under [`ScriptPolicy::Triage`], this means a package whose
/// lifecycle scripts worst-wins classify as [`lpm_security::triage::StaticTier::Green`]
/// counts as trusted for auto-build-trigger purposes even without a
/// `trustedDependencies` entry — the auto-execution contract.
/// Under `Deny` / `Allow`, behavior is unchanged from the previous implementation:
/// only strict gate + scope glob matches count.
///
/// An empty installed-packages list or a set of only already-built
/// scripted packages returns `false` (the caller uses this to decide
/// whether to skip the auto-build step entirely), matching the
/// previous semantics.
#[allow(clippy::too_many_arguments)]
pub fn all_scripted_packages_trusted_in_context(
    // see
    // `scriptable_package_rows` for why this is `&LpmRoot` not
    // `&PackageStore`. Without the v2-aware lookup, the predicate
    // returned `false` for every v2 install with unbuilt-but-trusted
    // scripts (silent skip of v2 packages), suppressing the
    // auto-build path entirely.
    lpm_root: &lpm_common::LpmRoot,
    packages: &[(String, String, Option<String>)], // (name, version, integrity)
    policy: &SecurityPolicy,
    project_dir: &Path,
    policy_project_dir: &Path,
    effective_policy: ScriptPolicy,
    // Threaded through to
    // [`evaluate_trust`]. When `true`, every approval is suspended —
    // so if even one package has scripts, this function returns
    // `false`, correctly declining the auto-build path under the
    // kill-switch.
    force_security_floor: bool,
    // Threaded through to
    // [`evaluate_trust`]'s capability gate. Auto-build declines
    // cleanly when the project's `lpm.scripts.*` widens beyond
    // the user bound and no matching approval exists.
    requested_capabilities: &crate::capability::CapabilitySet,
    user_bound: &crate::capability::UserBound,
    // Threaded through to [`evaluate_trust`]
    // so an install's autoBuild predicate sees the same ephemeral
    // advisor approvals the script-execution path will see. Without
    // this, a `Some(approvals)` install would still report "not all
    // scripts trusted" and decline autoBuild entirely — defeating
    // the whole point of advisor-enhanced triage.
    advisor_approvals: Option<
        &std::collections::HashSet<crate::triage_advisor_session::AdvisorApprovalKey>,
    >,
    // The caller's index of this project's installed tree, when it has one.
    baseline_index: Option<&V2BaselineIndex>,
    // The install's registry packages, by which the green tier tells a
    // tool's publisher from a dependency that only declares its name.
    registry_packages: Option<&super::RegistryPackages>,
) -> bool {
    // Index the virtual-store link entries once before the per-package loop,
    // scoped to this project's tree. Same rationale as `scriptable_package_rows`
    // — install-time auto-build predicate checks every lockfile entry,
    // and the global walk could otherwise return a sibling project's
    // link entry under same-coordinate same-coord coexistence.
    let built_index;
    let baseline_index = match baseline_index {
        Some(index) => index,
        None => {
            built_index = V2BaselineIndex::for_project(project_dir, lpm_root);
            &built_index
        }
    };

    let mut has_any_unbuilt = false;
    let runtime_abi: std::cell::OnceCell<Option<RuntimeAbiContext>> = std::cell::OnceCell::new();

    for (name, version, integrity) in packages {
        // v2-aware lookup, routed through the invocation-local index. Same
        // silent-skip semantics as the main loop; see
        // [`package_baseline_dir`] doc.
        let pkg_dir = match package_baseline_dir_indexed(baseline_index, lpm_root, name, version) {
            Some(p) => p,
            None => continue,
        };
        let script_data = match crate::commands::install::workspace_materialization::cached_script_hash_with_phase_bodies(&pkg_dir) {
            Ok(Some(data)) => data,
            Ok(None) => continue,
            Err(error) => {
                tracing::warn!(
                    path = %pkg_dir.join("package.json").display(),
                    "cannot prove all lifecycle packages are trusted because an installed manifest is invalid: {error}"
                );
                return false;
            }
        };
        let scripts: std::collections::HashMap<String, String> =
            script_data.phase_bodies.into_iter().collect();
        let script_hash = Some(script_data.hash);
        if read_build_marker(&pkg_dir.join(BUILD_MARKER)).is_ok_and(|state| {
            marker_matches_current_build(
                &state,
                &pkg_dir,
                name,
                &scripts,
                script_hash.as_deref(),
                || {
                    runtime_abi
                        .get_or_init(|| compute_runtime_abi_context_for_project(project_dir))
                        .as_ref()
                },
            )
        }) {
            continue;
        }

        // Unbuilt with scripts — first fresh trust-check.
        has_any_unbuilt = true;

        let reason = evaluate_trust_with_hash(
            registry_packages,
            &pkg_dir,
            script_hash.as_deref(),
            name,
            version,
            integrity.as_deref(),
            &scripts,
            policy,
            policy_project_dir,
            effective_policy,
            force_security_floor,
            requested_capabilities,
            user_bound,
            advisor_approvals,
        );
        if !reason.is_trusted() {
            return false; // at least one untrusted package
        }
    }

    has_any_unbuilt // true only if there are unbuilt scripts AND all are trusted
}
