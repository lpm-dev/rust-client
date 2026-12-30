/// Writes a human-mode audit diagnostic line to stderr without panicking on a
/// closed stderr stream so fail-policy exit checks always run.
macro_rules! audit_eprintln {
    () => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr().lock());
    }};
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr().lock(), $($arg)*);
    }};
}

pub mod cache;
pub mod discovery;
pub mod inventory;

mod behavior;
mod fix;
mod ignore;
mod install_summary;
mod lpm_dependencies;
mod osv;
mod policy;
mod registry;
mod report;
mod scan;
mod secrets;
mod signatures;
mod types;
pub(crate) use types::AuditCounts;

#[cfg(test)]
mod tests;

use std::collections::HashSet;
use std::path::Path;

use lpm_common::LpmError;
use lpm_common::color::Painted;
use lpm_registry::RegistryClient;

use crate::install_ui;

pub use ignore::AuditIgnoreOptions;
pub(crate) use policy::FailPolicy;
use report::{
    print_behavioral_results, print_discovery_summary, print_ignore_results, print_json_report,
    print_lpm_results, print_osv_results, print_osv_status, print_summary,
};

pub use fix::run_fix;
pub use install_summary::{print_install_summary, run_install_summary, summarize_registry_install};
pub(crate) use lpm_dependencies::lpm_packages_with_vulnerable_dependencies;
pub(crate) use osv::query_vulnerable_versions;
pub(crate) use policy::AuditLevel;
pub use secrets::run_secrets;
pub use signatures::run_signatures;

/// Popular npm package names that could be confused with LPM package names.
/// This is a curated list of the most-downloaded npm packages. A package
/// `@lpm.dev/owner.react` shares the bare name `react` with the npm registry,
/// which creates a dependency confusion risk if a developer accidentally
/// installs from the wrong registry.
const POPULAR_NPM_PACKAGES: &[&str] = &[
    "react",
    "react-dom",
    "lodash",
    "chalk",
    "express",
    "axios",
    "commander",
    "moment",
    "debug",
    "uuid",
    "semver",
    "glob",
    "minimatch",
    "yargs",
    "inquirer",
    "webpack",
    "typescript",
    "eslint",
    "prettier",
    "babel-core",
    "jest",
    "mocha",
    "chai",
    "sinon",
    "underscore",
    "bluebird",
    "async",
    "request",
    "mkdirp",
    "rimraf",
    "fs-extra",
    "cross-env",
    "dotenv",
    "body-parser",
    "cors",
    "cookie-parser",
    "jsonwebtoken",
    "bcrypt",
    "mongoose",
    "sequelize",
    "pg",
    "mysql2",
    "redis",
    "socket.io",
    "nodemailer",
    "sharp",
    "esbuild",
    "rollup",
    "vite",
    "next",
    "vue",
    "angular",
    "svelte",
    "ember",
    "backbone",
    "jquery",
    "d3",
    "three",
    "pixi",
    "rxjs",
    "ramda",
    "immutable",
    "styled-components",
    "emotion",
    "tailwindcss",
    "postcss",
    "graphql",
    "apollo",
    "prisma",
    "drizzle-orm",
    "zod",
    "yup",
    "formik",
    "react-hook-form",
    "react-query",
    "swr",
    "zustand",
    "redux",
    "mobx",
    "recoil",
    "jotai",
    "immer",
];

/// Warning about a potential dependency confusion between an LPM package
/// and an npm package with the same bare name.
pub struct ConfusionWarning {
    pub lpm_package: String,
    pub npm_name: String,
}

/// Check if LPM-scoped packages have name collisions with popular npm packages.
///
/// A package `@lpm.dev/owner.react` shares the bare name `react` with npmjs.org.
/// This is a supply-chain risk: an attacker could publish a malicious package
/// on one registry that gets confused with the legitimate package on the other.
pub fn check_dependency_confusion(lpm_packages: &[(String, String)]) -> Vec<ConfusionWarning> {
    let popular: HashSet<&str> = POPULAR_NPM_PACKAGES.iter().copied().collect();
    let mut warnings = Vec::new();

    for (pkg, _version) in lpm_packages {
        if let Some(scope_body) = pkg.strip_prefix("@lpm.dev/")
            && let Some(dot_pos) = scope_body.find('.')
        {
            let bare_name = &scope_body[dot_pos + 1..];
            if popular.contains(bare_name) {
                warnings.push(ConfusionWarning {
                    lpm_package: pkg.clone(),
                    npm_name: bare_name.to_string(),
                });
            }
        }
    }

    warnings
}

#[derive(Debug, clap::Subcommand)]
pub enum AuditCmd {
    /// Update vulnerable direct dependencies to patched versions.
    Fix {
        /// Show the fixes that would be applied without changing files.
        #[arg(long)]
        dry_run: bool,
        /// Ignore `lpm.audit.ignore` advisory exceptions for this run.
        #[arg(long)]
        no_ignores: bool,
    },
    /// Verify npm registry package signatures for installed packages.
    Signatures,
}

pub async fn run(
    client: &RegistryClient,
    project_dir: &Path,
    json_output: bool,
    level: Option<AuditLevel>,
    fail_on: Option<FailPolicy>,
    query: Option<&crate::commands::query::QuerySelector>,
    ignore_options: AuditIgnoreOptions,
) -> Result<(), LpmError> {
    let store_version = lpm_store::StoreVersion::from_env();
    let fail_policy = fail_on.unwrap_or(FailPolicy::All);

    // Validate `lpm.audit` before running network / behavioral scans so
    // malformed schemas fail fast (skipped under `--no-ignores` so it works as
    // an emergency bypass).
    let pre_owner = (!ignore_options.no_ignores)
        .then(|| discovery::locate_audit_owner_root(project_dir))
        .flatten();
    let preloaded_audit_config = if ignore_options.no_ignores {
        Some(ignore::LoadedAuditConfig::default())
    } else {
        match pre_owner.as_ref() {
            Some(owner) => Some(ignore::load_project_audit_config(
                project_dir,
                Some(owner.lockfile_dir.as_path()),
                owner.allow_member_config,
            )?),
            None if project_dir.join("package.json").is_file() => {
                Some(ignore::load_project_audit_config(project_dir, None, true)?)
            }
            None => None,
        }
    };

    let (query_match_set, preloaded_audit) = match query {
        Some(selector) => {
            let evaluation = crate::commands::query::evaluate_project_query_with_inventory(
                client,
                project_dir,
                selector,
                crate::commands::query::QueryEvalOptions {
                    keep_omitted_rows: true,
                    populate_lpm_dependencies: true,
                    include_workspace_members: true,
                },
            )
            .await?;
            evaluation.match_set.require_decided()?;
            // Reuse the discovered inventory (and any already-loaded behavioral
            // analyses) unless `:workspace-root` appended extra workspace rows
            // outside the current project's audit scope.
            let preloaded = (!selector.uses_workspace_root()
                || evaluation.match_set.matched.is_empty())
            .then_some(scan::PreloadedAuditInput {
                inventory: evaluation.inventory,
                matched_indices: evaluation.matched_indices,
                analysis_loaded: evaluation.analysis_loaded,
            });
            (Some(evaluation.match_set), preloaded)
        }
        None => (None, None),
    };

    let skip_behavioral = matches!(fail_policy, FailPolicy::Vuln);
    let require_behavioral_coverage = !matches!(fail_policy, FailPolicy::Vuln);

    let scan::AuditScan {
        discovery,
        lpm_packages,
        results,
        behavioral: behavioral_results,
        osv_vulnerabilities: raw_osv_vulns,
        osv_degraded_reason,
        checked_lpm,
    } = scan::run_scan_with_preloaded(
        scan::RegistryAccess::Project(client),
        project_dir,
        store_version,
        json_output,
        level,
        query_match_set.as_ref(),
        preloaded_audit,
        skip_behavioral,
    )
    .await?;

    let lockfile_owner = discovery
        .lockfile_path
        .as_deref()
        .and_then(Path::parent)
        .unwrap_or(discovery.project_root.as_path());
    let allow_member_config = discovery.manager == discovery::ManagerKind::Lpm;
    let loaded_audit_config = if ignore_options.no_ignores {
        ignore::LoadedAuditConfig::default()
    } else {
        match (pre_owner.as_ref(), preloaded_audit_config) {
            (Some(owner), Some(cfg))
                if owner.allow_member_config == allow_member_config
                    && lpm_workspace::is_same_directory(&owner.lockfile_dir, lockfile_owner) =>
            {
                cfg
            }
            _ => ignore::load_project_audit_config(
                project_dir,
                Some(lockfile_owner),
                allow_member_config,
            )?,
        }
    };
    let now_unix = lpm_common::Timestamp::now().unix_seconds();
    let has_uncovered_workspace_members = if discovery.manager == discovery::ManagerKind::Lpm
        && !loaded_audit_config.workspace_member_roots.is_empty()
    {
        let merged_paths: std::collections::HashSet<&Path> = discovery
            .workspace_members
            .iter()
            .map(|merged| merged.project_root.as_path())
            .collect();
        let mut merged_identities: Option<
            std::collections::HashSet<lpm_workspace::DirectoryIdentity>,
        > = None;
        loaded_audit_config
            .workspace_member_roots
            .iter()
            .any(|member_root| {
                if merged_paths.contains(member_root.as_path()) {
                    return false;
                }
                let identities = merged_identities.get_or_insert_with(|| {
                    discovery
                        .workspace_members
                        .iter()
                        .filter_map(|merged| {
                            lpm_workspace::directory_identity(&merged.project_root)
                        })
                        .collect()
                });
                !lpm_workspace::directory_identity(member_root)
                    .is_some_and(|identity| identities.contains(&identity))
            })
    } else {
        false
    };
    let track_unused = osv_degraded_reason.is_none()
        && query_match_set.is_none()
        && !has_uncovered_workspace_members;
    let unused_ignore_skip_warning = unused_ignore_skip_warning(
        osv_degraded_reason.is_some(),
        query_match_set.is_some(),
        has_uncovered_workspace_members,
    );
    let mut ignore_eval = ignore::evaluate_audit_ignores(
        raw_osv_vulns,
        &loaded_audit_config.config,
        now_unix,
        ignore_options.no_ignores,
        track_unused,
    );
    let osv_vulns = ignore::filter_osv_by_level(std::mem::take(&mut ignore_eval.active), level);
    ignore_eval.ignored =
        ignore::filter_ignored_by_level(std::mem::take(&mut ignore_eval.ignored), level);
    let apply_ambient_expired_fail = matches!(fail_policy, FailPolicy::Vuln | FailPolicy::All);
    ignore_eval.policy_failures = ignore::compute_ignore_policy_failures(
        &ignore_eval,
        ignore_options,
        apply_ambient_expired_fail,
    );

    let verdict =
        evaluate_audit_policy_verdict(&results, &osv_vulns, &ignore_eval, fail_policy, fail_on);

    if discovery.packages.is_empty() {
        if json_output {
            print_json_report(
                &[],
                &[],
                None,
                &discovery,
                0,
                &behavioral_results,
                &ignore_eval,
                require_behavioral_coverage,
                &verdict,
            )?;
        } else {
            if let Some(match_set) = query_match_set.as_ref() {
                install_ui::warn_untrusted(&format!(
                    "No packages matched selector `{}`.",
                    lpm_common::sanitize_terminal_inline(&match_set.selector)
                ));
            } else {
                install_ui::warn("No packages found to audit");
            }
            print_ignore_results(&ignore_eval);
            if ignore_options.strict_ignores
                && !ignore_eval.unused_ignores_checked
                && !ignore_eval.ignores_disabled
                && let Some(warning) = unused_ignore_skip_warning
            {
                install_ui::warn(warning);
            }
            if !ignore_eval.policy_failures.is_empty() {
                install_ui::warn_untrusted(&format!(
                    "Audit ignore policy failed · {}",
                    ignore_eval.format_policy_failures()
                ));
            }
        }
        if !ignore_eval.policy_failures.is_empty() {
            return Err(LpmError::ExitCode(1));
        }
        return Ok(());
    }

    // ── Report ──────────────────────────────────────────────────
    if json_output {
        print_json_report(
            &results,
            &osv_vulns,
            osv_degraded_reason.as_deref(),
            &discovery,
            checked_lpm,
            &behavioral_results,
            &ignore_eval,
            require_behavioral_coverage,
            &verdict,
        )?;
    } else {
        // Human-readable output — three-tier separation
        print_discovery_summary(&discovery);
        print_osv_status(osv_degraded_reason.as_deref());
        behavioral_results.coverage.print_gaps();

        // Section 1: LPM quality scores
        print_lpm_results(&results, &lpm_packages);

        // Section 2: Vulnerabilities (OSV)
        print_osv_results(&osv_vulns);
        print_ignore_results(&ignore_eval);
        if ignore_options.strict_ignores
            && !ignore_eval.unused_ignores_checked
            && !ignore_eval.ignores_disabled
            && let Some(warning) = unused_ignore_skip_warning
        {
            install_ui::warn(warning);
        }

        // Section 3: Suspicious behaviors (from behavioral analysis)
        print_behavioral_results(&results, &lpm_packages);

        // Dependency confusion check (LPM packages only)
        if !lpm_packages.is_empty() {
            let confusion_warnings = check_dependency_confusion(&lpm_packages);
            if !confusion_warnings.is_empty() {
                audit_eprintln!();
                audit_eprintln!("  {}", install_ui::section("Dependency confusion warnings"));
                for w in &confusion_warnings {
                    audit_eprintln!(
                        "  {} {} shares name with npm package {}",
                        "!".yellow(),
                        install_ui::yellow(&w.lpm_package),
                        install_ui::cyan(&w.npm_name),
                    );
                }
            }
        }

        // Section 4: Summary
        print_summary(
            &results,
            &osv_vulns,
            &behavioral_results,
            &discovery,
            checked_lpm,
            osv_degraded_reason.is_some(),
            &ignore_eval,
            &verdict,
        );
    }

    if osv_degraded_reason.is_some()
        || (require_behavioral_coverage && !behavioral_results.coverage.complete)
    {
        return Err(LpmError::ExitCode(1));
    }

    if verdict.should_fail {
        return Err(LpmError::ExitCode(1));
    }

    Ok(())
}

#[derive(Debug, Default)]
pub(in crate::commands::audit) struct AuditPolicyVerdict {
    pub(in crate::commands::audit) should_fail: bool,
    pub(in crate::commands::audit) behavior_failed: bool,
    pub(in crate::commands::audit) fail_on_flag: Option<&'static str>,
    pub(in crate::commands::audit) high_capability_packages: usize,
    pub(in crate::commands::audit) policy_failures: Vec<&'static str>,
}

fn evaluate_audit_policy_verdict(
    results: &[types::AuditResult],
    osv_vulns: &[osv::OsvVulnerability],
    ignore_eval: &ignore::AuditIgnoreEvaluation,
    fail_policy: FailPolicy,
    explicit_fail_on: Option<FailPolicy>,
) -> AuditPolicyVerdict {
    let has_vulns = !osv_vulns.is_empty();
    let has_critical_behavior = results
        .iter()
        .any(|r| r.issues.iter().any(|i| i.severity == "critical"));
    let has_high_behavior = results
        .iter()
        .any(|r| r.issues.iter().any(|i| i.severity == "high"));
    let high_capability_packages = results
        .iter()
        .filter(|r| {
            r.issues
                .iter()
                .any(|i| i.is_capability() && i.severity == "high")
        })
        .count();

    let vuln_failed = has_vulns && matches!(fail_policy, FailPolicy::Vuln | FailPolicy::All);
    let behavior_failed = match fail_policy {
        FailPolicy::Behavior => has_critical_behavior || has_high_behavior,
        FailPolicy::All => {
            if explicit_fail_on.is_some() {
                has_critical_behavior || has_high_behavior
            } else {
                has_critical_behavior
            }
        }
        FailPolicy::Vuln | FailPolicy::Secrets => false,
    };

    let fail_on_flag = match explicit_fail_on {
        Some(FailPolicy::Behavior) => Some("--fail-on behavior"),
        Some(FailPolicy::All) => Some("--fail-on all"),
        Some(FailPolicy::Vuln) => Some("--fail-on vuln"),
        Some(FailPolicy::Secrets) => Some("--fail-on secrets"),
        None => None,
    };

    let mut policy_failures = Vec::new();
    if vuln_failed {
        policy_failures.push("vulnerabilities");
    }
    if behavior_failed {
        policy_failures.push("behavior");
    }
    policy_failures.extend(ignore_eval.policy_failures.iter().copied());

    AuditPolicyVerdict {
        should_fail: !policy_failures.is_empty(),
        behavior_failed,
        fail_on_flag,
        high_capability_packages,
        policy_failures,
    }
}

fn unused_ignore_skip_warning(
    osv_degraded: bool,
    has_query: bool,
    has_uncovered_workspace_members: bool,
) -> Option<&'static str> {
    match (osv_degraded, has_query, has_uncovered_workspace_members) {
        (false, false, false) => None,
        (true, false, false) => Some(
            "Unused audit ignore tracking was skipped because OSV vulnerability lookup was degraded.",
        ),
        (false, true, false) => {
            Some("Unused audit ignore tracking was skipped for this scoped audit (--query).")
        }
        (false, false, true) => Some(
            "Unused audit ignore tracking was skipped because some workspace members were not covered by this audit.",
        ),
        (true, true, false) => Some(
            "Unused audit ignore tracking was skipped (OSV lookup degraded; scoped --query audit).",
        ),
        (true, false, true) => Some(
            "Unused audit ignore tracking was skipped (OSV lookup degraded; some workspace members were not covered).",
        ),
        (false, true, true) => Some(
            "Unused audit ignore tracking was skipped (scoped --query audit; some workspace members were not covered).",
        ),
        (true, true, true) => Some(
            "Unused audit ignore tracking was skipped (OSV lookup degraded; scoped --query audit; some workspace members were not covered).",
        ),
    }
}
