pub mod cache;
pub mod discovery;
pub mod inventory;

mod behavior;
mod fix;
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

#[cfg(test)]
mod tests;

use std::collections::HashSet;
use std::path::Path;

use lpm_common::LpmError;
use lpm_common::color::Painted;
use lpm_registry::RegistryClient;

use crate::install_ui;

pub(crate) use policy::FailPolicy;
use report::{
    print_behavioral_results, print_discovery_summary, print_json_report, print_lpm_results,
    print_osv_results, print_osv_status, print_summary,
};

pub use fix::run_fix;
pub use install_summary::{print_install_summary, run_install_summary, summarize_registry_install};
pub(crate) use lpm_dependencies::lpm_packages_with_vulnerable_dependencies;
pub(crate) use osv::query_vulnerable_versions;
pub(crate) use policy::AuditLevel;
pub use secrets::run_secrets;
pub use signatures::run_signatures;
pub use types::AuditCounts;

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
) -> Result<(), LpmError> {
    let store_version = lpm_store::StoreVersion::from_env();
    let fail_policy = fail_on.unwrap_or(FailPolicy::All);

    let (query_match_set, preloaded_audit) = match query {
        Some(selector) => {
            let evaluation = crate::commands::query::evaluate_project_query_with_inventory(
                client,
                project_dir,
                selector,
                crate::commands::query::QueryEvalOptions {
                    keep_omitted_rows: true,
                    populate_lpm_dependencies: true,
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

    let scan::AuditScan {
        discovery,
        lpm_packages,
        results,
        behavioral: behavioral_results,
        osv_vulnerabilities: osv_vulns,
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
    )
    .await?;

    if discovery.packages.is_empty() {
        if json_output {
            print_json_report(&[], &[], None, &discovery, 0, &behavioral_results);
        } else if let Some(match_set) = query_match_set.as_ref() {
            install_ui::warn_untrusted(&format!(
                "No packages matched selector `{}`.",
                lpm_common::sanitize_terminal_inline(&match_set.selector)
            ));
        } else {
            install_ui::warn("No packages found to audit");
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
        );
    } else {
        // Human-readable output — three-tier separation
        print_discovery_summary(&discovery);
        print_osv_status(osv_degraded_reason.as_deref());
        behavioral_results.coverage.print_gaps();

        // Section 1: LPM quality scores
        print_lpm_results(&results, &lpm_packages);

        // Section 2: Vulnerabilities (OSV)
        print_osv_results(&osv_vulns);

        // Section 3: Suspicious behaviors (from behavioral analysis)
        print_behavioral_results(&results, &lpm_packages);

        // Dependency confusion check (LPM packages only)
        if !lpm_packages.is_empty() {
            let confusion_warnings = check_dependency_confusion(&lpm_packages);
            if !confusion_warnings.is_empty() {
                eprintln!();
                eprintln!("  {}", install_ui::section("Dependency confusion warnings"));
                for w in &confusion_warnings {
                    eprintln!(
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
        );
    }

    if osv_degraded_reason.is_some() || !behavioral_results.coverage.complete {
        return Err(LpmError::ExitCode(1));
    }

    // ── Exit code: non-zero based on --fail-on policy ──
    let has_vulns = !osv_vulns.is_empty();
    // Critical behaviors: obfuscation, protestware (always a failure signal)
    let has_critical_behavior = results
        .iter()
        .any(|r| r.issues.iter().any(|i| i.severity == "critical"));
    // High behaviors: eval, child_process, shell, dynamic_require
    // Only triggers failure when --fail-on behavior or --fail-on all is explicit
    let has_high_behavior = results
        .iter()
        .any(|r| r.issues.iter().any(|i| i.severity == "high"));

    let should_fail = match fail_policy {
        FailPolicy::Vuln => has_vulns,
        FailPolicy::Behavior => has_critical_behavior || has_high_behavior,
        FailPolicy::Secrets => false,
        // Default (All): critical behaviors + vulns. High behaviors only
        // trigger failure when --fail-on is explicitly specified, to avoid
        // breaking existing CI pipelines that tolerate eval() usage.
        FailPolicy::All => {
            if fail_on.is_some() {
                // Explicit --fail-on all: include high behaviors
                has_vulns || has_critical_behavior || has_high_behavior
            } else {
                // Implicit default: backward-compatible (critical + vulns only)
                has_vulns || has_critical_behavior
            }
        }
    };

    if should_fail {
        return Err(LpmError::ExitCode(1));
    }

    Ok(())
}
