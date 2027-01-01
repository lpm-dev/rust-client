use crate::doctor_catalog::{self, Severity};
use crate::install_ui;
use lpm_common::LpmError;
use lpm_common::color::Painted;
use lpm_registry::RegistryClient;
use lpm_store::PackageStore;
use std::borrow::Cow;
use std::path::Path;
use std::time::Duration;

mod check;
mod config_file;
mod cron;
mod fix;
mod global;
mod install_fix;
mod local_sources;
mod lockfile;
mod manifest;
mod policy;
mod project_state;
mod runtime;
mod sandbox;
mod sandbox_setup;
pub use sandbox_setup::run as sandbox_setup;
mod script_policy;
mod sigstore;
mod storage;
#[cfg(test)]
mod test_support;
pub(in crate::commands) mod tooling;
mod tunnel;
mod workspace;

use self::check::{Check, FixTarget, format_doctor_issue_summary_colored};
use self::config_file::load_lpm_json;
use self::global::check_global_installs;
use self::local_sources::check_local_source_paths;
use self::lockfile::{DiagnosticLockfile, check_deps_in_sync, check_lockfile_state};
use self::manifest::check_manifest_compat;
use self::policy::check_policy_extensions;
use self::runtime::{TrustedRuntimeEnv, probe_system_version_if_unmanaged};
use self::script_policy::check_script_policy_surface_with_global;
use self::sigstore::check_sigstore_verify_posture;
use self::storage::{auth_storage_check, lpm_home_default_state_check, vault_storage_check};
use self::tooling::{
    check_plugins, check_typescript_setup, discover_installed_plugins, run_fmt_check,
    run_lint_check,
};
use self::tunnel::check_tunnel_domain_from_config;
use self::workspace::check_workspace;

const DIAGNOSTIC_NETWORK_DEADLINE: Duration = Duration::from_secs(5);

enum AuthProbe {
    Missing,
    Valid(&'static str),
    Invalid {
        source: &'static str,
        recovery: &'static str,
    },
    Unverified(String),
}

#[derive(serde::Serialize)]
struct DoctorCheckJson<'a> {
    code: &'static str,
    check: &'static str,
    passed: bool,
    severity: &'static str,
    detail: &'a str,
}

#[derive(serde::Serialize)]
struct DoctorOutputJson<'a> {
    success: bool,
    mode: &'static str,
    no_failures: bool,
    clean: bool,
    has_warnings: bool,
    checks: Vec<DoctorCheckJson<'a>>,
    passed: usize,
    failed: usize,
    warnings: usize,
    fixes_applied: &'a [String],
    fixes_failed: &'a [self::fix::FixFailure],
    /// What LPM Firewall bypass rules let through in a fix's install, in the
    /// `security.firewall` shape other commands report.
    #[serde(skip_serializing_if = "Option::is_none")]
    security: Option<serde_json::Value>,
}

/// The `doctor list --code` parser. `--code` is an exact match, so a code
/// that isn't in the catalog is almost always a typo, and automation gating
/// on it must not pass silently.
pub(crate) fn parse_catalog_code(code: &str) -> Result<String, String> {
    if doctor_catalog::CLI_CATALOG
        .iter()
        .chain(doctor_catalog::MANIFEST_COMPAT_ENTRIES)
        .any(|entry| entry.code == code)
    {
        Ok(code.to_owned())
    } else {
        Err(format!(
            "no catalog entry matches code `{code}` — run `lpm doctor list` to see the full inventory"
        ))
    }
}

/// Render the canonical catalog inventory.
///
/// `lpm doctor list` is the documentation surface — it enumerates
/// every check `lpm doctor` can emit (CLI-side and workspace-owned
/// manifest-compat) along with description, when-fires, remediation,
/// possible severities, and auto-fix metadata. Stable shape: every
/// row carries a non-empty `code` field that downstream automation
/// can match on.
///
/// Filters:
/// - `code` selects a single entry by exact code match; the parser has
///   already rejected a code that isn't in the catalog.
/// - `category` is a case-insensitive substring filter against the
///   catalog category label. Empty result is benign (substring
///   semantics) and exits zero with a stderr note.
///
/// `--json` returns the structured array; without it, the listing
/// is grouped by category and rendered for terminals.
pub fn list(
    json_output: bool,
    code_filter: Option<&str>,
    category_filter: Option<&str>,
) -> Result<(), LpmError> {
    debug_assert!(
        code_filter.is_none_or(|code| parse_catalog_code(code).is_ok()),
        "the parser rejects a code that isn't in the catalog"
    );
    let mut rows = doctor_catalog::all_entries();

    if let Some(code) = code_filter {
        rows.retain(|r| r.code == code);
    }
    if let Some(cat) = category_filter {
        let needle = cat.to_lowercase();
        rows.retain(|r| r.category.as_str().to_lowercase().contains(needle.as_str()));
    }

    if json_output {
        // Field-name parity with `lpm doctor --json`: the runtime
        // emission surface uses `check` for the human-readable label,
        // so the inventory surface uses the same key. Match on `code`
        // in automation; `check` is human-only.
        let entries: Vec<_> = rows
            .iter()
            .map(|r| {
                serde_json::json!({
                    "code": r.code,
                    "check": r.name,
                    "category": r.category.as_str(),
                    "tier": r.tier.as_str(),
                    "description": r.description,
                    "when_fires": r.when_fires,
                    "remediation": r.remediation,
                    "possible_severities": r.possible_severities,
                    "auto_fix": r.auto_fix,
                })
            })
            .collect();
        let output = serde_json::to_string_pretty(&serde_json::json!({
            "success": true,
            "count": entries.len(),
            "entries": entries,
        }))?;
        println!("{output}");
        return Ok(());
    }

    if rows.is_empty() {
        eprintln!("No catalog entries matched the given filter.");
        return Ok(());
    }

    println!();
    println!(
        "  {} {} catalog entries",
        rows.len().to_string().bold(),
        "doctor".dimmed()
    );
    println!();

    let mut current_category: Option<doctor_catalog::Category> = None;
    for row in &rows {
        if Some(row.category) != current_category {
            current_category = Some(row.category);
            println!("  {}", row.category.as_str().bold().underline());
            println!();
        }
        let severities = row.possible_severities.join(", ");
        println!(
            "    {}  {}  {}",
            row.code.bold(),
            format!("[{severities}]").dimmed(),
            format!("(tier: {})", row.tier).dimmed(),
        );
        println!("      {}: {}", "name".dimmed(), row.name);
        println!("      {}", row.description);
        println!("      {} {}", "when:".dimmed(), row.when_fires);
        println!("      {} {}", "fix:".dimmed(), row.remediation);
        if let Some(auto) = row.auto_fix {
            println!("      {} {}", "auto-fix:".dimmed(), auto);
        }
        println!();
    }

    Ok(())
}

/// Health check pipeline.
///
/// Two execution tiers (orthogonal to category — see
/// [`crate::doctor_catalog::Tier`]):
///
/// - **Fast (default `lpm doctor`):** local-only "why is this project
///   broken right now?" pass. Zero network calls. Zero subprocess
///   spawns except bounded `node --version` and `bun --version` probes.
///   Covers global store accessibility, `package.json`, linker mode,
///   `node_modules` layout, lockfile health, deps sync, local
///   `file:` / `link:` source paths, `lpm.json` validity, Node
///   runtime readiness, and workspace cycle detection.
///
/// - **Full sweep (`lpm doctor --all`):** every catalog row. Adds
///   registry probe + `whoami`, tunnel ownership lookup, lint / fmt
///   subprocesses, TypeScript reachability, plugin update fetch,
///   global-install hygiene (manifest, PATH, shims, install roots),
///   sandbox probe, full manifest-compat sweep, and project-hygiene
///   rows (tracked `.lpm/` state, v2-store orphan stats).
///
/// `--fix` operates on whichever set actually emitted — fast-mode
/// `--fix` cannot repair rows it didn't check.
pub async fn run(
    client: &RegistryClient,
    registry_url: &str,
    project_dir: &Path,
    json_output: bool,
    all: bool,
    fix: bool,
    yes: bool,
) -> Result<(), LpmError> {
    let mut fix_report = None;
    loop {
        let (workspace, workspace_discovery_error) =
            match lpm_workspace::discover_workspace(project_dir) {
                Ok(workspace) => (workspace.map(std::sync::Arc::new), None),
                Err(error) => (None, Some(error.to_string())),
            };
        let apply_fixes = fix && fix_report.is_none();
        let outcome = crate::workspace_discovery_cache::scope_discovery(
            project_dir,
            workspace,
            run_inner(
                client,
                registry_url,
                project_dir,
                json_output,
                all,
                apply_fixes,
                yes,
                fix_report.take(),
                workspace_discovery_error.as_deref(),
            ),
        )
        .await?;
        match outcome {
            DiagnosticPass::Complete => return Ok(()),
            DiagnosticPass::Recheck(report) => fix_report = Some(report),
        }
    }
}

enum DiagnosticPass {
    Complete,
    Recheck(self::fix::FixReport),
}

#[allow(clippy::too_many_arguments)]
async fn run_inner(
    client: &RegistryClient,
    registry_url: &str,
    project_dir: &Path,
    json_output: bool,
    all: bool,
    fix: bool,
    yes: bool,
    fix_report: Option<self::fix::FixReport>,
    workspace_discovery_error: Option<&str>,
) -> Result<DiagnosticPass, LpmError> {
    let mut checks: Vec<Check> = Vec::new();
    let loaded_global_config = crate::commands::config::GlobalConfig::load_checked();
    let global_config_error = loaded_global_config.as_ref().err().map(ToString::to_string);
    let global_config =
        loaded_global_config.unwrap_or_else(|_| crate::commands::config::GlobalConfig::empty());
    let mut sweep_progress = if all && !json_output {
        Some(install_ui::spin("Running doctor --all checks"))
    } else {
        None
    };

    // Shared between the registry/auth probe (Extended) and the
    // tunnel block (Extended). Stays `false` on the fast path since
    // both consumers are gated behind `if all`.
    let mut auth_verified = false;

    let registry_health_task = all.then(|| {
        let diagnostic_client = client.clone_with_config();
        tokio::spawn(async move {
            tokio::time::timeout(
                DIAGNOSTIC_NETWORK_DEADLINE,
                diagnostic_client.diagnostic_health_check_once(),
            )
            .await
        })
    });
    let auth_task = all.then(|| {
        let diagnostic_client = client.clone_with_config();
        let auth_source = diagnostic_client.auth_source_label();
        tokio::spawn(async move { probe_auth(&diagnostic_client, auth_source).await })
    });
    let lockfile_task = {
        let project = project_dir.to_path_buf();
        tokio::task::spawn_blocking(move || DiagnosticLockfile::load(&project))
    };
    let installed_plugins = all.then(|| {
        let (plugins, plugin_checks) = discover_installed_plugins(project_dir);
        checks.extend(plugin_checks);
        std::sync::Arc::new(plugins)
    });
    let lint_task = installed_plugins.as_ref().map(|plugins| {
        let project = project_dir.to_path_buf();
        let plugins = std::sync::Arc::clone(plugins);
        lpm_common::own_thread::run_on_own_thread(
            "lpm-doctor-lint",
            Some(lpm_common::own_thread::RUNTIME_THREAD_STACK_BYTES),
            move || run_lint_check(&project, &plugins),
        )
    });
    let fmt_task = installed_plugins.as_ref().map(|plugins| {
        let project = project_dir.to_path_buf();
        let plugins = std::sync::Arc::clone(plugins);
        lpm_common::own_thread::run_on_own_thread(
            "lpm-doctor-fmt",
            Some(lpm_common::own_thread::RUNTIME_THREAD_STACK_BYTES),
            move || run_fmt_check(&project, &plugins),
        )
    });
    let plugin_task = installed_plugins.as_ref().map(|plugins| {
        let plugins = std::sync::Arc::clone(plugins);
        tokio::spawn(async move { check_plugins(&plugins).await })
    });
    let global_task = all.then(|| tokio::task::spawn_blocking(check_global_installs));
    // The scan parses every link sidecar in the store, so it runs while the
    // network probes and the checks below do.
    let store_orphan_task = all.then(|| tokio::task::spawn_blocking(check_store_orphans));

    // === Infrastructure: registry + auth (Extended) ===
    //
    // Both probes touch the network. Skipped on the fast path —
    // default `lpm doctor` is local-only.
    if let Some(check) = auth_storage_check(client.diagnostic_auth_storage_status(registry_url)) {
        checks.push(check);
    }

    checks.push(vault_storage_check(lpm_vault::storage_backend()));
    checks.extend(lpm_home_default_state_check());
    checks.extend(check_policy_extensions(
        &global_config,
        global_config_error.as_deref(),
    ));

    // 3. Global store accessible?
    let store_result = check_store_accessibility();
    if let Ok(store_detail) = &store_result {
        checks.push(Check::pass(
            &doctor_catalog::GLOBAL_STORE_ACCESSIBLE,
            store_detail,
        ));
    } else {
        checks.push(Check::fail(
            &doctor_catalog::GLOBAL_STORE_INACCESSIBLE,
            store_result
                .as_ref()
                .expect_err("inaccessible store must carry an error"),
        ));
    }

    // === Project State ===

    // 4. package.json exists?
    let pkg_json_path = project_dir.join("package.json");
    let workspace = crate::workspace_discovery_cache::active_workspace(project_dir);
    let cached_package_manifest = workspace.as_ref().and_then(|workspace| {
        if workspace.root == project_dir {
            Some(&workspace.root_package)
        } else {
            workspace
                .members
                .iter()
                .find(|member| member.path == project_dir)
                .map(|member| &member.package)
        }
    });
    let package_manifest = match cached_package_manifest.map_or_else(
        || {
            lpm_workspace::read_package_json(&pkg_json_path).map(|mut pkg| {
                if workspace.is_none() {
                    let _ = lpm_workspace::merge_standalone_pnpm_workspace_package_extensions(
                        project_dir,
                        &mut pkg,
                    );
                }
                Cow::Owned(pkg)
            })
        },
        |package| Ok(Cow::Borrowed(package)),
    ) {
        Ok(package) => {
            checks.push(Check::pass(&doctor_catalog::PACKAGE_JSON_PRESENT, "found"));
            Some(package)
        }
        Err(lpm_workspace::WorkspaceError::NotFound(_)) => {
            checks.push(Check::fail(
                &doctor_catalog::PACKAGE_JSON_MISSING,
                "not found — run: lpm init in the project root",
            ));
            None
        }
        Err(error) => {
            checks.push(Check::fail(
                &doctor_catalog::PACKAGE_JSON_INVALID,
                &error.to_string(),
            ));
            None
        }
    };
    let package_manifest_valid = package_manifest.is_some();
    let named_queries_task = if all
        && let Some(pkg) = package_manifest.as_deref()
        && let Some(lpm_cfg) = pkg.lpm.as_ref()
        && let Some(raw_queries) = lpm_cfg.queries.as_ref()
        && raw_queries.as_object().is_none_or(|map| !map.is_empty())
    {
        let diagnostic_client = client.clone_with_config();
        let project = project_dir.to_path_buf();
        let raw_queries = raw_queries.clone();
        let captured_ws = crate::workspace_discovery_cache::capture_scope();
        Some(tokio::spawn(
            crate::workspace_discovery_cache::scope_captured(captured_ws, async move {
                check_named_queries(&diagnostic_client, &project, &raw_queries).await
            }),
        ))
    } else {
        None
    };

    if let Some(pkg_parsed) = package_manifest.as_ref() {
        match crate::linker_config::resolve_effective_linker_with_source(
            None,
            pkg_parsed,
            &global_config,
            project_dir,
        ) {
            Ok((mode, source)) => {
                let mode = mode.as_str();
                checks.push(Check::pass(
                    &doctor_catalog::LINKER_MODE_RESOLVED,
                    &format!("{mode} (source: {})", source.as_str()),
                ));
            }
            Err(error) => checks.push(Check::fail(&doctor_catalog::LINKER_CONFIG_INVALID, &error)),
        }
    }

    // 5. node_modules intact?
    //
    // + hoisted-symmetry: predicate is layout-aware via
    // `LayoutPaths::install_appears_healthy()`. The variant in the
    // message tells the user which linker mode produced their tree
    // (isolated under `<project>/.lpm/wrappers/`, hoisted under
    // `<project>/.lpm/hoisted/metadata.json`), and the `Mixed` case
    // points the user at the convergence remediation.
    //
    // Migration-aware: when `needs_layout_migration()` is true, EITHER
    // the legacy isolated wrapper root (`node_modules/.lpm/`) or the
    // legacy hoisted metadata sidecar (`node_modules/.lpm-metadata.json`)
    // is populated and the corresponding new location is empty —
    // the user owes a `lpm install` to converge. The union predicate
    // covers both legacy layouts; we surface this as a warn so it
    // doesn't read as healthy.
    let layout = lpm_linker::LayoutPaths::for_project(project_dir);
    // Pass both virtual-store link roots so the health probe can
    // recognize a virtual-store install (no `.lpm/wrappers/` and no
    // `.lpm/hoisted/metadata.json`, but project-side `node_modules/`
    // symlinks pointing into the active global store). On a system
    // where `LpmRoot::from_env` fails (extremely rare; no $HOME and
    // no $LPM_HOME), the check degrades to legacy v1-only detection.
    let virtual_links_roots = lpm_common::LpmRoot::from_env()
        .ok()
        .map_or_else(Vec::new, |root| {
            vec![
                lpm_store::v2::StoreV2Paths::from_lpm_root(&root).links_root(),
                lpm_store::v2::StoreV2Paths::from_lpm_root_v3(&root).links_root(),
            ]
        });
    let virtual_links_root_refs = virtual_links_roots
        .iter()
        .map(std::path::PathBuf::as_path)
        .collect::<Vec<_>>();
    let node_modules = project_dir.join("node_modules");
    let node_modules_is_symlink = node_modules
        .symlink_metadata()
        .is_ok_and(|metadata| lpm_common::is_symlink_or_junction(&metadata));
    if node_modules_is_symlink {
        checks.push(Check::fail(
            &doctor_catalog::NODE_MODULES_SYMLINKED,
            "is a symlink or directory junction — run: lpm doctor --fix, then run: lpm install",
        ));
    } else if let Some(foreign_detail) =
        detect_foreign_node_modules(project_dir, workspace.as_deref())
    {
        checks.push(Check::warn(
            &doctor_catalog::NODE_MODULES_NO_STORE,
            &foreign_detail,
        ));
    } else if layout.needs_layout_migration() {
        checks.push(Check::warn(&doctor_catalog::NODE_MODULES_LEGACY_LAYOUT, "legacy wrapper layout detected — run: lpm install (one-time migration to .lpm/wrappers/)",));
    } else {
        match layout.install_appears_healthy_with_virtual_roots(&virtual_links_root_refs) {
            lpm_linker::InstallHealth::Healthy {
                layout: lpm_linker::LinkerLayout::Isolated,
            } => {
                if let Some(check) = check_node_modules_materialized(
                    project_dir,
                    workspace.as_deref(),
                    package_manifest.as_deref(),
                ) {
                    checks.push(check);
                } else {
                    checks.push(Check::pass(
                        &doctor_catalog::NODE_MODULES_ISOLATED_HEALTHY,
                        "exists with .lpm/wrappers store",
                    ));
                }
            }
            lpm_linker::InstallHealth::Healthy {
                layout: lpm_linker::LinkerLayout::Hoisted,
            } => {
                if let Some(check) = check_node_modules_materialized(
                    project_dir,
                    workspace.as_deref(),
                    package_manifest.as_deref(),
                ) {
                    checks.push(check);
                } else {
                    checks.push(Check::pass(
                        &doctor_catalog::NODE_MODULES_HOISTED_HEALTHY,
                        "exists with hoisted layout",
                    ));
                }
            }
            lpm_linker::InstallHealth::Healthy {
                layout: lpm_linker::LinkerLayout::Virtual,
            } => {
                if !lpm_linker::v2::project_manifest_path(project_dir).is_file() {
                    checks.push(Check::warn(
                        &doctor_catalog::NODE_MODULES_LEGACY_LAYOUT,
                        "legacy global virtual store symlinks detected — run: lpm install (one-time migration to project-local node_modules/.lpm/)",
                    ));
                } else if let Some(check) = check_node_modules_materialized(
                    project_dir,
                    workspace.as_deref(),
                    package_manifest.as_deref(),
                ) {
                    checks.push(check);
                } else {
                    checks.push(Check::pass(
                        &doctor_catalog::NODE_MODULES_VIRTUAL_HEALTHY,
                        "uses project-local virtual store",
                    ));
                }
            }
            lpm_linker::InstallHealth::Healthy {
                layout: lpm_linker::LinkerLayout::Mixed,
            } => {
                checks.push(Check::warn(
                    &doctor_catalog::NODE_MODULES_MIXED_LAYOUT,
                    "both isolated + hoisted state present — re-run: lpm install",
                ));
            }
            lpm_linker::InstallHealth::NodeModulesPresentButNoStore => {
                let empty_project_with_lockfile = workspace.is_none()
                    && package_manifest
                        .as_deref()
                        .is_some_and(crate::verify_deps::package_has_no_dependencies);
                if empty_project_with_lockfile {
                    checks.push(Check::pass(
                        &doctor_catalog::NODE_MODULES_VIRTUAL_HEALTHY,
                        "empty (project has no dependencies)",
                    ));
                } else {
                    checks.push(Check::warn(
                        &doctor_catalog::NODE_MODULES_NO_STORE,
                        "exists but no .lpm store — run: lpm install",
                    ));
                }
            }
            lpm_linker::InstallHealth::NoNodeModules => {
                checks.push(Check::fail(
                    &doctor_catalog::NODE_MODULES_MISSING,
                    "not found — run: lpm install",
                ));
            }
        }
    }

    // === Virtual-store orphan stats (Extended) ===
    // Record the output slot now and join after the network/runtime probes so
    // the sidecar scan overlaps with the rest of `doctor --all`.
    let mut store_orphan_slot = checks.len();

    // 6. Lockfile? (Fast — load-bearing for install)
    let diagnostic_lockfile = lockfile_task
        .await
        .unwrap_or_else(|_| DiagnosticLockfile::load(project_dir));
    checks.extend(check_lockfile_state(&diagnostic_lockfile));

    // 6a. Validate `lpm.toml` schema when present (fast single-file check).
    if project_dir.join("lpm.toml").exists()
        && let Err(error) = lpm_cli_config::project_config::validate_project_toml_dir(project_dir)
    {
        checks.push(Check::fail(
            &doctor_catalog::LPM_TOML_INVALID,
            &format!("invalid lpm.toml: {error}"),
        ));
    }

    // 6b. Root `.gitignore` coverage for `.lpm/` (Fast) and tracked `.lpm/` state (Extended).
    checks.extend(project_state::check_root_gitignore_covers_lpm(project_dir));
    if all {
        checks.extend(project_state::check_project_state_tracked(project_dir));
        checks.extend(project_state::check_deploy_output_dependencies_committable(
            project_dir,
        ));
    }

    // 6c. Dependencies in sync? (lockfile vs package.json)
    if let Some(package_manifest) = package_manifest.as_ref()
        && let Some(sync_check) = check_deps_in_sync(package_manifest, &diagnostic_lockfile)
    {
        checks.push(sync_check);
    }

    if let Some(ws) = workspace.as_ref()
        && lpm_workspace::is_same_directory(&ws.root, project_dir)
        && !ws.skipped_member_symlinks.is_empty()
    {
        let details: Vec<String> = ws
            .skipped_member_symlinks
            .iter()
            .map(|entry| format!("{} -> {}", entry.path, entry.target))
            .collect();
        checks.push(Check::warn(
            &doctor_catalog::WORKSPACE_MEMBER_SYMLINK_SKIPPED,
            &format!(
                "skipped symlinked workspace member(s): {} — move to a real directory or use a `link:` dependency",
                details.join(", ")
            ),
        ));
    }

    // 6c-audit. `lpm.audit` ignore rules (project + inherited workspace root).
    // Evaluated after `lockfile_task` completes so we reuse the parsed
    // `DiagnosticLockfile` (and avoid blocking the Tokio runtime thread).
    if package_manifest_valid {
        let local_raw = package_manifest
            .as_deref()
            .and_then(|pkg| pkg.lpm.as_ref())
            .and_then(|lpm| lpm.audit.as_ref());
        let workspace_root_raw = workspace
            .as_ref()
            .filter(|ws| !lpm_workspace::is_same_directory(&ws.root, project_dir))
            .and_then(|ws| ws.root_package.lpm.as_ref())
            .and_then(|lpm| lpm.audit.as_ref());
        let is_workspace_root = workspace
            .as_ref()
            .is_some_and(|ws| lpm_workspace::is_same_directory(&ws.root, project_dir));

        let local_parsed = local_raw.map(|raw| lpm_workspace::parse_audit_config(Some(raw)));
        let root_parsed =
            workspace_root_raw.map(|raw| lpm_workspace::parse_audit_config(Some(raw)));

        let mut parse_failed = false;
        if let Some(Err(error)) = &local_parsed {
            parse_failed = true;
            checks.push(Check::fail(
                &doctor_catalog::AUDIT_IGNORE_CONFIG_INVALID,
                error,
            ));
        }
        if let Some(Err(error)) = &root_parsed {
            parse_failed = true;
            checks.push(Check::fail(
                &doctor_catalog::AUDIT_IGNORE_CONFIG_INVALID,
                &format!("workspace root: {error}"),
            ));
        }

        if !parse_failed {
            let local_cfg = match local_parsed {
                Some(Ok(cfg)) => Some(cfg),
                _ => None,
            };
            let root_cfg = match root_parsed {
                Some(Ok(cfg)) => Some(cfg),
                _ => None,
            };
            let combined_cfg = match (root_cfg, local_cfg) {
                (Some(root), Some(local)) => {
                    match lpm_workspace::merge_audit_configs(root, local) {
                        Ok(merged) => Some(merged),
                        Err(error) => {
                            checks.push(Check::fail(
                                &doctor_catalog::AUDIT_IGNORE_CONFIG_INVALID,
                                &error,
                            ));
                            None
                        }
                    }
                }
                (Some(mut root), None) => {
                    for rule in &mut root.ignore {
                        rule.origin = lpm_workspace::AuditIgnoreOrigin::WorkspaceRoot;
                    }
                    Some(root)
                }
                (None, Some(local)) => Some(local),
                (None, None) => None,
            };

            if let Some(audit_cfg) = combined_cfg {
                let now_unix = lpm_common::Timestamp::now().unix_seconds();
                let expired: Vec<&str> = audit_cfg
                    .ignore
                    .iter()
                    .filter(|rule| rule.is_expired_at(now_unix))
                    .map(|rule| rule.id.as_str())
                    .collect();
                if !expired.is_empty() {
                    checks.push(Check::warn(
                        &doctor_catalog::AUDIT_IGNORE_EXPIRED,
                        &format!(
                            "{} expired audit ignore rule(s): {}",
                            expired.len(),
                            expired.join(", ")
                        ),
                    ));
                }
                let missing_meta: Vec<&str> = audit_cfg
                    .ignore
                    .iter()
                    .filter(|rule| rule.missing_metadata())
                    .map(|rule| rule.id.as_str())
                    .collect();
                if !missing_meta.is_empty() {
                    checks.push(Check::warn(
                        &doctor_catalog::AUDIT_IGNORE_MISSING_METADATA,
                        &format!(
                            "{} audit ignore rule(s) missing `reason` or `expires`: {}",
                            missing_meta.len(),
                            missing_meta.join(", ")
                        ),
                    ));
                }

                let scoped_selectors: Vec<(
                    &str,
                    &lpm_workspace::AuditIgnorePackageSelector,
                    lpm_workspace::AuditIgnoreOrigin,
                )> = audit_cfg
                    .ignore
                    .iter()
                    .flat_map(|rule| {
                        rule.packages
                            .iter()
                            .map(move |sel| (rule.id.as_str(), sel, rule.origin))
                    })
                    .collect();

                if !scoped_selectors.is_empty()
                    && let DiagnosticLockfile::Loaded(project_lockfile) = &diagnostic_lockfile
                {
                    let needs_workspace_union = is_workspace_root
                        || scoped_selectors.iter().any(|(_, _, origin)| {
                            *origin == lpm_workspace::AuditIgnoreOrigin::WorkspaceRoot
                        });
                    let full_workspace_lockfile = if needs_workspace_union && workspace.is_some() {
                        let root_dir = workspace
                            .as_ref()
                            .map_or_else(|| project_dir.to_path_buf(), |ws| ws.root.clone());
                        tokio::task::spawn_blocking(move || {
                            lpm_lockfile::Lockfile::read_full_for_project(&root_dir).ok()
                        })
                        .await
                        .ok()
                        .flatten()
                    } else {
                        None
                    };

                    let needs_local_index = !is_workspace_root || full_workspace_lockfile.is_none();
                    let local_names: std::collections::HashSet<&str> = if needs_local_index {
                        project_lockfile
                            .lockfile
                            .packages
                            .iter()
                            .map(|pkg| pkg.name.as_str())
                            .collect()
                    } else {
                        std::collections::HashSet::new()
                    };
                    let local_exact: std::collections::HashSet<(&str, &str)> = if needs_local_index
                    {
                        project_lockfile
                            .lockfile
                            .packages
                            .iter()
                            .map(|pkg| (pkg.name.as_str(), pkg.version.as_str()))
                            .collect()
                    } else {
                        std::collections::HashSet::new()
                    };

                    let union_names: Option<std::collections::HashSet<&str>> =
                        full_workspace_lockfile.as_ref().map(|lf| {
                            lf.packages
                                .iter()
                                .chain(lf.workspace_packages.values())
                                .map(|pkg| pkg.name.as_str())
                                .collect()
                        });
                    let union_exact: Option<std::collections::HashSet<(&str, &str)>> =
                        full_workspace_lockfile.as_ref().map(|lf| {
                            lf.packages
                                .iter()
                                .chain(lf.workspace_packages.values())
                                .map(|pkg| (pkg.name.as_str(), pkg.version.as_str()))
                                .collect()
                        });

                    let unmatched: Vec<String> = scoped_selectors
                        .into_iter()
                        .filter(|(_, sel, origin)| {
                            let use_union = is_workspace_root
                                || *origin == lpm_workspace::AuditIgnoreOrigin::WorkspaceRoot;
                            let (names, exact) = if use_union
                                && let (Some(u_names), Some(u_exact)) =
                                    (union_names.as_ref(), union_exact.as_ref())
                            {
                                (u_names, u_exact)
                            } else {
                                (&local_names, &local_exact)
                            };
                            match sel {
                                lpm_workspace::AuditIgnorePackageSelector::Name(name) => {
                                    !names.contains(name.as_str())
                                }
                                lpm_workspace::AuditIgnorePackageSelector::Exact {
                                    name,
                                    version,
                                } => !exact.contains(&(name.as_str(), version.as_str())),
                            }
                        })
                        .map(|(id, sel, _)| format!("{id} ({})", sel.raw()))
                        .collect();
                    if !unmatched.is_empty() {
                        checks.push(Check::warn(
                            &doctor_catalog::AUDIT_IGNORE_PACKAGE_UNMATCHED,
                            &format!(
                                "{} scoped audit ignore package selector(s) not present in lpm.lock: {}",
                                unmatched.len(),
                                unmatched.join(", ")
                            ),
                        ));
                    }
                }
            }
        }
    }

    // 6d. file:/link: source health.
    // Reports broken paths, missing package.json, exotic file types
    // — anything that would cause a runtime install error users
    // could pre-detect.
    if package_manifest_valid {
        checks.extend(check_local_source_paths(
            project_dir,
            package_manifest
                .as_deref()
                .expect("valid package manifest was checked above"),
        ));
    }

    // === lpm.json Validation ===

    // 7. Validate lpm.json (if exists)
    let mut diagnostic_lpm_json = load_lpm_json(project_dir);
    if let Some(lpm_json_check) = diagnostic_lpm_json.check.take() {
        checks.push(lpm_json_check);
    }

    // === Manifest compatibility (Extended) ===
    //
    // Surfaces every issue from
    // [`lpm_workspace::PackageJson::manifest_compat_issues`] as its own
    // `Check::warn` entry with the issue's stable code. This is the
    // structured surface automation pipelines pull instead of the
    // stderr warnings emitted by `engine_check::enforce` — the same
    // detector backs both, so the two views can never disagree.
    //
    // Behind `--all`: the pnpm-drift / engines-ignored rows describe
    // semantic gaps with adjacent package managers, not breakage of
    // the current install — outside the default fast-mode scope.
    //
    // Requires a parsed `package.json`; we already guarded above that
    // it exists. Re-uses the workspace discovery so member-dir
    // invocations gate against the workspace root manifest, matching
    // the engine-check semantics (root manifest is the gate).
    if all && package_manifest_valid {
        let (root_dir, root_package) = workspace.as_ref().map_or_else(
            || {
                (
                    project_dir,
                    package_manifest
                        .as_deref()
                        .expect("valid package manifest was checked above"),
                )
            },
            |workspace| (workspace.root.as_path(), &workspace.root_package),
        );
        checks.extend(check_manifest_compat(root_dir, root_package));
    }

    // === Runtime ===

    // 8. Node.js version
    let detected = match lpm_runtime::detect::detect_node_version_with_lpm_json_spec(
        project_dir,
        diagnostic_lpm_json.node_spec(),
    ) {
        Ok(detected) => detected,
        Err(error) => {
            checks.push(Check::fail(
                &doctor_catalog::NODE_CONFIG_INVALID,
                &error.to_string(),
            ));
            None
        }
    };
    let managed_versions = lpm_runtime::node::list_installed().unwrap_or_default();
    let matched_managed_node = detected.as_ref().and_then(|detected| {
        lpm_runtime::node::find_matching_installed(&detected.spec, &managed_versions)
    });
    let mut trusted_runtime_env: Option<Option<TrustedRuntimeEnv>> = None;
    let system_node_version =
        probe_system_version_if_unmanaged(matched_managed_node.as_deref(), || {
            trusted_runtime_env
                .get_or_insert_with(|| TrustedRuntimeEnv::new(project_dir))
                .as_ref()?
                .probe_node(project_dir)
        });
    let effective_node_version = matched_managed_node
        .as_deref()
        .or(system_node_version.as_deref());
    let effective_source = if matched_managed_node.is_some() {
        "managed runtime"
    } else {
        "system PATH"
    };
    let effective_version = effective_node_version.map(|version| format!("v{version}"));

    if package_manifest_valid
        && let Some(requirement) =
            crate::engine_check::resolve_root_node_engine_requirement_from_package(
                workspace
                    .as_ref()
                    .map_or(project_dir, |workspace| workspace.root.as_path()),
                workspace
                    .as_ref()
                    .map_or_else(
                        || package_manifest.as_deref(),
                        |workspace| Some(&workspace.root_package),
                    )
                    .expect("valid package manifest was checked above"),
                &global_config,
            )
        && let Some(actual) = effective_node_version
    {
        let source = effective_source;
        match crate::engine_check::version_satisfies(&requirement.required, actual) {
            Ok(true) => checks.push(Check::pass(
                &doctor_catalog::NODE_ENGINE_COMPATIBLE,
                &format!(
                    "v{actual} from {source} satisfies package.json > engines.node {}",
                    requirement.required
                ),
            )),
            Ok(false) => {
                let detail = format!(
                    "v{actual} from {source} does not satisfy package.json > engines.node {}",
                    requirement.required
                );
                if requirement.engine_strict {
                    checks.push(Check::fail(&doctor_catalog::NODE_ENGINE_MISMATCH, &detail));
                } else {
                    checks.push(Check::warn(
                        &doctor_catalog::NODE_ENGINE_MISMATCH,
                        &format!("{detail} (engine-strict disabled, ignoring)"),
                    ));
                }
            }
            Err(error) => {
                let detail = format!(
                    "could not validate package.json > engines.node {} against v{actual} from {source}: {error}",
                    requirement.required
                );
                if requirement.engine_strict {
                    checks.push(Check::fail(&doctor_catalog::NODE_ENGINE_MISMATCH, &detail));
                } else {
                    checks.push(Check::warn(
                        &doctor_catalog::NODE_ENGINE_MISMATCH,
                        &format!("{detail} (engine-strict disabled, ignoring)"),
                    ));
                }
            }
        }
    }

    if let Some(ref det) = detected {
        let spec = &det.spec;
        let matched_managed = matched_managed_node;
        let node_unavailable = lpm_runtime::platform::Platform::current()
            .ok()
            .and_then(|platform| platform.node_unavailable_reason());
        let spec_validation_err = lpm_runtime::node::validate_version_spec(spec).err();

        if let Some(ver) = matched_managed {
            checks.push(Check::pass(
                &doctor_catalog::NODE_MANAGED_MATCH,
                &format!("v{ver} (managed, from {})", det.source_label()),
            ));
        } else if let Some(err) = spec_validation_err {
            if let Some(sys) = &effective_version {
                checks.push(Check::warn(
                    &doctor_catalog::NODE_PINNED_UNMET,
                    &format!(
                        "{sys} (system PATH) — pinned {spec} from {} is not a valid Node.js selector ({err}); update it to a valid version or channel such as `22` or `lts/*`",
                        det.source_label()
                    ),
                ));
            } else {
                checks.push(Check::fail(
                    &doctor_catalog::NODE_MISSING_PINNED,
                    &format!(
                        "not found — pinned {spec} from {} is not a valid Node.js selector ({err}); update it to a valid version or channel such as `22` or `lts/*`",
                        det.source_label()
                    ),
                ));
            }
        } else if let Some(reason) = node_unavailable {
            if let Some(sys) = &effective_version {
                checks.push(Check::warn(
                    &doctor_catalog::NODE_PINNED_UNMET,
                    &format!(
                        "{sys} (system PATH) — pinned {spec} from {} cannot be managed on this platform ({reason})",
                        det.source_label()
                    ),
                ));
            } else {
                checks.push(Check::fail(
                    &doctor_catalog::NODE_MISSING_PINNED,
                    &format!(
                        "not found — pinned {spec} from {} cannot be managed on this platform ({reason})",
                        det.source_label()
                    ),
                ));
            }
        } else if let Some(sys) = &effective_version {
            checks.push(Check::warn_with_fix_target(
                &doctor_catalog::NODE_PINNED_UNMET,
                &format!(
                    "{sys} (system PATH) — pinned {spec} from {} not installed. Run: lpm use node@{spec}",
                    det.source_label()
                ),
                FixTarget::NodeSpec(spec.to_string()),
            ));
        } else {
            checks.push(Check::fail_with_fix_target(
                &doctor_catalog::NODE_MISSING_PINNED,
                &format!(
                    "not found — pinned {spec} from {}. Run: lpm use node@{spec}",
                    det.source_label()
                ),
                FixTarget::NodeSpec(spec.to_string()),
            ));
        }
    } else {
        if let Some(v) = effective_version {
            checks.push(Check::pass(
                &doctor_catalog::NODE_SYSTEM_UNPINNED,
                &format!("{v} (system PATH, no version pinned)"),
            ));
        } else {
            checks.push(Check::fail_with_fix_target(
                &doctor_catalog::NODE_MISSING_UNPINNED,
                "not found — run: lpm use node@22",
                FixTarget::NodeSpec("22".into()),
            ));
        }
    }

    if let Some(det) =
        lpm_runtime::detect::detect_bun_version_with_lpm_json_spec(diagnostic_lpm_json.bun_spec())
    {
        let managed_versions = lpm_runtime::bun::list_installed().unwrap_or_default();
        let spec = &det.spec;
        let matched_managed = lpm_runtime::bun::find_matching_installed(spec, &managed_versions);
        let system_bun = probe_system_version_if_unmanaged(matched_managed.as_deref(), || {
            trusted_runtime_env
                .get_or_insert_with(|| TrustedRuntimeEnv::new(project_dir))
                .as_ref()?
                .probe_bun(project_dir)
        });

        if let Some(ver) = matched_managed {
            checks.push(Check::pass(
                &doctor_catalog::BUN_MANAGED_MATCH,
                &format!("{ver} (managed, from {})", det.source),
            ));
        } else if let Some(sys) = &system_bun {
            checks.push(Check::warn_with_fix_target(
                &doctor_catalog::BUN_PINNED_UNMET,
                &format!(
                    "{sys} (system) — pinned {spec} from {} not installed. Run: lpm use bun@{spec}",
                    det.source
                ),
                FixTarget::BunSpec(spec.clone()),
            ));
        } else {
            checks.push(Check::fail_with_fix_target(
                &doctor_catalog::BUN_MISSING_PINNED,
                &format!(
                    "not found — pinned {spec} from {}. Run: lpm use bun@{spec}",
                    det.source
                ),
                FixTarget::BunSpec(spec.clone()),
            ));
        }
    }

    let mut auth_check = None;
    if let Some(task) = auth_task {
        auth_check = Some(match task.await {
            Ok(AuthProbe::Valid(source)) => {
                auth_verified = true;
                Check::pass(
                    &doctor_catalog::AUTH_VALID,
                    &format!("valid token from {source}"),
                )
            }
            Ok(AuthProbe::Invalid { source, recovery }) => Check::fail(
                &doctor_catalog::AUTH_INVALID,
                &format!("token from {source} was rejected — {recovery}"),
            ),
            Ok(AuthProbe::Missing) => {
                Check::fail(&doctor_catalog::AUTH_MISSING, "no token — run: lpm login")
            }
            Ok(AuthProbe::Unverified(error)) => {
                Check::warn(&doctor_catalog::AUTH_UNVERIFIED, &error)
            }
            Err(error) => Check::warn(
                &doctor_catalog::AUTH_UNVERIFIED,
                &format!("authentication diagnostic worker failed: {error}"),
            ),
        });
    }

    // === Tunnel + Code Quality + TypeScript + Plugins ===
    if all {
        let typescript_checks = package_manifest.as_ref().map_or_else(Vec::new, |package| {
            check_typescript_setup(project_dir, package, workspace.as_deref())
        });

        let tunnel_future = check_tunnel_domain_from_config(
            diagnostic_lpm_json.config.as_ref(),
            client,
            auth_verified,
        );
        let (registry_health_result, tunnel_checks, plugin_result, lint_result, fmt_result) = tokio::join!(
            registry_health_task.expect("registry health task exists in all mode"),
            tunnel_future,
            plugin_task.expect("plugin task exists in all mode"),
            lint_task.expect("lint task exists in all mode"),
            fmt_task.expect("format task exists in all mode"),
        );

        let display_registry_url = install_ui::safe_url_origin(registry_url);
        let registry_check = match registry_health_result {
            Ok(Ok(Ok(probe))) if probe.ok => {
                Check::pass(&doctor_catalog::REGISTRY_REACHABLE, &display_registry_url)
            }
            Ok(Ok(Ok(probe))) => Check::fail(
                &doctor_catalog::REGISTRY_UNREACHABLE,
                &format!(
                    "{display_registry_url} — responded with HTTP {} on /api/registry/health",
                    probe.status
                ),
            ),
            Ok(_) => Check::fail(
                &doctor_catalog::REGISTRY_UNREACHABLE,
                &format!(
                    "{display_registry_url} — unreachable. Check your network or try again later"
                ),
            ),
            Err(error) => Check::fail(
                &doctor_catalog::REGISTRY_UNREACHABLE,
                &format!("{display_registry_url} — diagnostic worker failed: {error}"),
            ),
        };
        let mut infrastructure_checks = Vec::with_capacity(2);
        infrastructure_checks.push(registry_check);
        if let Some(auth_check) = auth_check {
            infrastructure_checks.push(auth_check);
        }
        let infrastructure_checks_len = infrastructure_checks.len();
        checks.splice(0..0, infrastructure_checks);
        store_orphan_slot += infrastructure_checks_len;

        checks.extend(tunnel_checks);
        match lint_result {
            Ok(Some(check)) => checks.push(check),
            Ok(None) => {}
            Err(error) => checks.push(Check::warn(
                &doctor_catalog::LINT_PROBE_FAILED,
                &format!("lint diagnostic worker failed: {error}"),
            )),
        }
        match fmt_result {
            Ok(Some(check)) => checks.push(check),
            Ok(None) => {}
            Err(error) => checks.push(Check::warn(
                &doctor_catalog::FMT_PROBE_FAILED,
                &format!("format diagnostic worker failed: {error}"),
            )),
        }
        checks.extend(typescript_checks);
        match plugin_result {
            Ok(plugin_checks) => checks.extend(plugin_checks),
            Err(error) => checks.push(Check::warn(
                &doctor_catalog::PLUGIN_UPDATE_CHECK_FAILED,
                &format!("plugin diagnostic worker failed: {error}"),
            )),
        }
    }

    // === Workspace ===

    // 13. Workspace health
    if package_manifest_valid
        && let Some(ws_check) = check_workspace(project_dir, workspace_discovery_error)
    {
        checks.push(ws_check);
    }

    // === Global installs (Extended) ===
    //
    // Four checks, all gated on the existence of `~/.lpm/global/`:
    //
    //   14. Manifest validity — reads + structurally validates it
    //   15. PATH presence — `~/.lpm/bin/` on $PATH
    //   16. Orphaned bin shims — files in bin_dir without a manifest owner
    //   17. Install-root consistency — every manifest entry's install root
    //                                  exists AND carries a ready marker
    //
    // Behind `--all`: these describe global-install hygiene, not
    // project breakage, and the per-platform PATH probe is host
    // state rather than current-directory state.
    if all {
        match global_task.expect("global task exists in all mode").await {
            Ok(global_checks) => checks.extend(global_checks),
            Err(error) => checks.push(Check::warn(
                &doctor_catalog::GLOBAL_MANIFEST_CORRUPT,
                &format!("global diagnostic worker failed: {error}"),
            )),
        }
    }

    // Sigstore provenance posture (Fast) — surfaces the resolved
    // `EnforceMode` (env > [sigstore].verify > default) so an
    // operator who flipped the knob once and forgot doesn't fly
    // blind. Fast-tier: one config-file read, no network.
    checks.push(check_sigstore_verify_posture(&global_config));
    if let Some(check) = self::sigstore::check_sigstore_authorization(project_dir, &global_config) {
        checks.push(check);
    }
    if let Ok(effective) = crate::security_approval::load_effective_authorized_posture()
        && let Some(policy) = effective.managed_policy
    {
        for warning in policy.warnings {
            checks.push(Check::warn(
                &doctor_catalog::MANAGED_POLICY_UNKNOWN_KEY,
                &warning.message,
            ));
        }
    }

    // === — Script policy + sandbox (Extended) ===
    //
    //   18. Sandbox availability — probe the per-platform backend.
    //   19. Script-policy scope boundary — project installs only in 46.0;
    //                                      globals ship with     //
    // Behind `--all`: sandbox + policy diagnostics report on host
    // capabilities (kernel version, helper availability) rather than
    // current-project breakage.
    if all {
        checks.extend(self::cron::check_cron_health());
        for check in
            check_script_policy_surface_with_global(&global_config, package_manifest.as_deref())
        {
            checks.push(check);
        }
        if let Some(task) = named_queries_task {
            let check = task.await.unwrap_or_else(|error| {
                Check::fail(
                    &doctor_catalog::NAMED_QUERY_CHECKS_FAILED,
                    &format!("named query task panicked: {error}"),
                )
            });
            checks.push(check);
        }
    }

    if let Some(store_orphans) = store_orphan_task {
        match store_orphans.await {
            Ok(Some(check)) => checks.insert(store_orphan_slot, check),
            Ok(None) => {}
            Err(error) => checks.insert(
                store_orphan_slot,
                Check::warn(
                    &doctor_catalog::STORE_ORPHAN_ANALYSIS_UNAVAILABLE,
                    &format!("store scan failed: {error}"),
                ),
            ),
        }
    }

    if let Some(progress) = sweep_progress.take() {
        progress.settle();
    }

    if fix && self::fix::confirm_before_apply(&checks, all, json_output, yes)? {
        let report = self::fix::apply(&checks, client, project_dir, json_output).await;
        return Ok(DiagnosticPass::Recheck(report));
    }
    let fix_report = fix_report.unwrap_or_default();
    let fix_failed = !fix_report.failed.is_empty();

    // Tier-leak tripwire: in fast mode, every emitted check MUST
    // carry `Tier::Fast` — block-level gates above are the source of
    // truth, and this catches a future refactor that emits an
    // Extended-tagged row from a Fast block by mistake.
    #[cfg(debug_assertions)]
    if !all {
        for c in &checks {
            debug_assert!(
                matches!(c.entry.tier, doctor_catalog::Tier::Fast),
                "fast-mode emission leak: code `{}` (tier {:?}) escaped \
                 from an Extended-tier block. Add the block's `if all` \
                 gate or move the code to `Tier::Fast` in the catalog.",
                c.code(),
                c.entry.tier,
            );
        }
    }

    // === Output (after fixes so JSON includes fixes_applied) ===

    let mode_str = if all { "all" } else { "fast" };

    if json_output {
        let mut results = Vec::with_capacity(checks.len());
        let mut passed_count = 0usize;
        let mut warning_count = 0usize;
        for check in &checks {
            passed_count += usize::from(check.passed);
            warning_count += usize::from(matches!(check.severity, Severity::Warn));
            results.push(DoctorCheckJson {
                code: check.code(),
                check: check.name(),
                passed: check.passed,
                severity: check.severity.as_str(),
                detail: &check.detail,
            });
        }
        let failed_count = checks.len() - passed_count;
        let no_failures = failed_count == 0;
        let has_warnings = warning_count != 0;
        let clean = no_failures && !has_warnings;
        let payload = DoctorOutputJson {
            success: true,
            mode: mode_str,
            no_failures,
            clean,
            has_warnings,
            checks: results,
            passed: passed_count,
            failed: failed_count,
            warnings: warning_count,
            fixes_applied: &fix_report.applied,
            fixes_failed: &fix_report.failed,
            security: fix_report.firewall_bypassed.security_json(),
        };
        let estimated_detail_bytes = checks
            .iter()
            .map(|check| check.detail.len())
            .fold(0usize, usize::saturating_add);
        let mut output = Vec::with_capacity(
            estimated_detail_bytes.saturating_add(checks.len().saturating_mul(160)),
        );
        serde_json::to_writer_pretty(&mut output, &payload)?;
        output.push(b'\n');
        crate::output::write_stdout_ignoring_broken_pipe(&mut std::io::stdout().lock(), &output)
            .map_err(LpmError::Io)?;
    } else {
        let failed = checks.iter().filter(|c| !c.passed).count();
        let warned = checks
            .iter()
            .filter(|c| matches!(c.severity, Severity::Warn))
            .count();
        let total = checks.len();

        // Fast-mode renderer shaping: ALWAYS suppress pass rows
        // except `LINKER_MODE_RESOLVED`, whether or not the run is
        // clean. On a broken project the user wants the fail / warn
        // rows visible on top, not buried beneath a wall of healthy
        // passes; on a clean project the short summary plus the
        // linker-mode breadcrumb is all the context that matters.
        // Linker mode survives the squelch because it explains
        // "why is my install hoisted vs isolated?" — frequently the
        // first thing users want to confirm. Position is preserved
        // (emission order), so the linker-mode row sits near the top
        // of the output as context BEFORE the broken rows below it.
        // `--all` keeps today's "render every row in emission order"
        // behavior — the full sweep already groups related rows
        // (Infrastructure → Project → Runtime → Tunnel → ...).
        let visible_checks: Vec<_> = checks
            .iter()
            .filter(|check| {
                all || !matches!(check.severity, Severity::Pass)
                    || check.code() == doctor_catalog::LINKER_MODE_RESOLVED.code
                    || check.code() == doctor_catalog::POLICY_EXTENSIONS_CONFIGURED.code
            })
            .collect();
        let name_width = visible_checks
            .iter()
            .map(|check| check.name().len())
            .max()
            .unwrap_or(0);

        use std::fmt::Write as _;
        let mut rendered = String::new();
        rendered.push('\n');
        for check in visible_checks {
            let icon = match check.severity {
                Severity::Pass => "✓".green().to_string(),
                Severity::Fail => "✗".red().to_string(),
                Severity::Warn => "!".yellow().to_string(),
            };
            let _ = writeln!(
                rendered,
                "  {icon} {:<name_width$} {}",
                check.name(),
                install_ui::dim(&check.detail)
            );
        }
        rendered.push('\n');

        if fix_failed {
            let repair_count = fix_report.failed.len();
            let repair_word = if repair_count == 1 {
                "repair"
            } else {
                "repairs"
            };
            let _ = writeln!(
                rendered,
                "  {} doctor found {}; {} failed {}",
                "✗".red(),
                format_doctor_issue_summary_colored(failed, warned),
                install_ui::red(&repair_count.to_string()),
                repair_word,
            );
        } else if failed == 0 && warned == 0 {
            let _ = writeln!(
                rendered,
                "  {} All {} checks passed",
                "✓".green(),
                install_ui::green(&total.to_string())
            );
            if !all {
                let _ = writeln!(
                    rendered,
                    "\n  Run {} for registry, auth, tunnel, tooling, plugin, global,\n  \
                     sandbox, and full manifest-compat diagnostics.",
                    "lpm doctor --all".bold()
                );
            }
        } else if failed == 0 {
            let _ = writeln!(
                rendered,
                "  {} doctor found {}",
                "!".yellow(),
                format_doctor_issue_summary_colored(0, warned)
            );
        } else {
            let _ = writeln!(
                rendered,
                "  {} doctor found {}",
                "✗".red(),
                format_doctor_issue_summary_colored(failed, warned)
            );
        }
        rendered.push('\n');

        crate::output::write_stdout_ignoring_broken_pipe(
            &mut std::io::stdout().lock(),
            rendered.as_bytes(),
        )
        .map_err(LpmError::Io)?;
    }

    // Exit code 1 when any check has hard failures (not warnings)
    let has_failures = checks.iter().any(|c| !c.passed) || fix_failed;
    if has_failures {
        return Err(LpmError::ExitCode(1));
    }

    Ok(DiagnosticPass::Complete)
}

fn check_store_accessibility() -> Result<String, String> {
    let store = PackageStore::default_location().map_err(|error| error.to_string())?;
    let root = store.root();
    match root.symlink_metadata() {
        Ok(metadata) if lpm_common::is_symlink_or_junction(&metadata) => Err(format!(
            "{} is a symlink or directory junction",
            root.display()
        )),
        Ok(metadata) if !metadata.is_dir() => Err(format!("{} is not a directory", root.display())),
        Ok(_) => std::fs::read_dir(root)
            .map(|_| root.display().to_string())
            .map_err(|error| format!("cannot read {}: {error}", root.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let parent = root
                .parent()
                .ok_or_else(|| format!("{} has no parent directory", root.display()))?;
            std::fs::read_dir(parent)
                .map(|_| format!("{} (not created yet; parent is accessible)", root.display()))
                .map_err(|parent_error| {
                    format!("cannot access {}: {parent_error}", parent.display())
                })
        }
        Err(error) => Err(format!("cannot inspect {}: {error}", root.display())),
    }
}

/// Counts store entries no registered project reaches. Cross-project hygiene
/// rather than breakage, so only `--all` runs it. Walks the v2 and v3
/// `.lpm-link-meta.json` sidecars and the registered-projects set.
fn check_store_orphans() -> Option<Check> {
    let lpm_root = lpm_common::LpmRoot::from_env().ok()?;
    let mut orphan_links = 0usize;
    let mut orphan_objects = 0usize;
    let mut analysis_unavailable = None;
    let stores = [
        lpm_store::v2::Store::from_lpm_root_for_version(&lpm_root, lpm_store::StoreVersion::V2),
        lpm_store::v2::Store::from_lpm_root_for_version(&lpm_root, lpm_store::StoreVersion::V3),
    ];
    match crate::commands::cache_prune::compute_prune_stats_for_stores(&lpm_root, &stores) {
        Ok(stats_by_store) => {
            for stats in stats_by_store {
                match stats.analysis {
                    crate::commands::cache_prune::PruneAnalysis::Available => {
                        orphan_links += stats.link_entries_orphaned;
                        orphan_objects += stats.object_entries_orphaned;
                    }
                    crate::commands::cache_prune::PruneAnalysis::RegistryMissing => {
                        analysis_unavailable.get_or_insert_with(|| {
                            "known-projects registry is missing; reachability is unknown"
                                .to_string()
                        });
                    }
                    crate::commands::cache_prune::PruneAnalysis::RegistryCorrupt(reason) => {
                        analysis_unavailable.get_or_insert_with(|| {
                            format!("known-projects registry is corrupt: {reason}")
                        });
                    }
                }
            }
        }
        Err(error) => {
            analysis_unavailable.get_or_insert_with(|| format!("store scan failed: {error}"));
        }
    }
    Some(if let Some(reason) = analysis_unavailable {
        Check::warn(&doctor_catalog::STORE_ORPHAN_ANALYSIS_UNAVAILABLE, &reason)
    } else if orphan_links == 0 && orphan_objects == 0 {
        Check::pass(&doctor_catalog::V2_STORE_ORPHANS, "no orphans")
    } else {
        Check::warn(
            &doctor_catalog::V2_STORE_ORPHANS,
            &format!(
                "{orphan_links} link orphan{} + {orphan_objects} object orphan{}; \
                 run: lpm cache prune --apply",
                if orphan_links == 1 { "" } else { "s" },
                if orphan_objects == 1 { "" } else { "s" },
            ),
        )
    })
}

async fn probe_auth(
    client: &RegistryClient,
    source: Result<Option<&'static str>, LpmError>,
) -> AuthProbe {
    let source = match source {
        Ok(Some(source)) => source,
        Ok(None) => return AuthProbe::Missing,
        Err(error) => return AuthProbe::Unverified(error.to_string()),
    };
    match client
        .profile_username_within(DIAGNOSTIC_NETWORK_DEADLINE)
        .await
    {
        Ok(_) => AuthProbe::Valid(source),
        Err(LpmError::EnvTokenRejected) => AuthProbe::Invalid {
            source,
            recovery: "replace LPM_TOKEN with a valid token, or unset LPM_TOKEN to use your saved login",
        },
        Err(error) if error.is_forbidden() || matches!(error, LpmError::AuthRequired) => {
            AuthProbe::Invalid {
                source,
                recovery: "run: lpm login",
            }
        }
        Err(error) => AuthProbe::Unverified(format!(
            "token from {source} could not be verified: {error}"
        )),
    }
}

fn render_autofix_failed(action: &str, error: &LpmError) {
    install_ui::failed_untrusted(&format!(
        "{} failed: {}",
        lpm_common::sanitize_terminal_inline(action),
        lpm_common::sanitize_terminal_inline(&error.to_string())
    ));
    // A quiet install showed nothing of a firewall block, and doctor keeps
    // going, so the block's versions and the command that allows them are
    // shown with the failure.
    match error {
        LpmError::NpmFirewallBlocked(blocked) => {
            for line in crate::cli::npm_firewall_block_failure_lines(blocked) {
                install_ui::detail_line(line);
            }
        }
        LpmError::SocketFirewallBlocked(blocked) => {
            for line in crate::cli::socket_firewall_block_lines(blocked) {
                install_ui::detail_line(line);
            }
        }
        _ => {}
    }
}

fn replace_project_node_modules_link(project_dir: &Path) -> Result<(), LpmError> {
    let node_modules = project_dir.join("node_modules");
    lpm_common::remove_symlink_or_junction_entry(&node_modules).map_err(|error| {
        LpmError::Io(std::io::Error::new(
            error.kind(),
            format!(
                "failed to remove the project node_modules link at {}: {error}",
                node_modules.display()
            ),
        ))
    })?;
    lpm_linker::ensure_project_node_modules(project_dir)
}

fn is_safe_direct_dep_name(name: &str) -> bool {
    let mut parts = name.split('/');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(pkg), None, None) => {
            !pkg.is_empty()
                && pkg != "."
                && pkg != ".."
                && !pkg.contains('\\')
                && !pkg.contains(':')
        }
        (Some(scope), Some(pkg), None) => {
            scope.starts_with('@')
                && scope.len() > 1
                && !pkg.is_empty()
                && pkg != "."
                && pkg != ".."
                && !scope.contains('\\')
                && !scope.contains(':')
                && !pkg.contains('\\')
                && !pkg.contains(':')
        }
        _ => false,
    }
}

fn recorded_omit_dev(project_dir: &Path) -> bool {
    let path = lpm_cli_install::install_state::omit_install_state_path(project_dir);
    let Ok(bytes) = lpm_common::read_file_capped(&path, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
    else {
        return false;
    };
    serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()
        .and_then(|v| v.get("omit_dev").and_then(serde_json::Value::as_bool))
        .unwrap_or(false)
}

fn detect_foreign_node_modules(
    project_dir: &Path,
    workspace: Option<&lpm_workspace::Workspace>,
) -> Option<String> {
    if let Some(marker) = lpm_linker::v2::detect_foreign_package_manager(project_dir) {
        return Some(format!(
            "contains foreign package manager marker ({marker}) — run: lpm install"
        ));
    }
    if let Some(ws) = workspace
        && lpm_workspace::is_same_directory(&ws.root, project_dir)
    {
        for member in &ws.members {
            if let Some(marker) = lpm_linker::v2::detect_foreign_package_manager(&member.path) {
                let rel = member
                    .path
                    .strip_prefix(&ws.root)
                    .unwrap_or(member.path.as_path());
                let safe_rel =
                    lpm_common::sanitize_terminal_inline(&rel.display().to_string()).into_owned();
                return Some(format!(
                    "workspace member {safe_rel} contains foreign package manager marker ({marker}) — run: lpm install"
                ));
            }
        }
    }
    None
}

fn check_ownership_entries_materialized(target_dir: &Path, label: Option<&str>) -> Option<Check> {
    let nm = target_dir.join("node_modules");
    let scope = label.map_or_else(String::new, |l| {
        format!(" in {}", lpm_common::sanitize_terminal_inline(l))
    });
    let hoisted_path = lpm_linker::v2::hoisted_v2_manifest_path(target_dir);
    if hoisted_path.symlink_metadata().is_ok() {
        let Some(hoisted) = lpm_linker::v2::HoistedV2Manifest::read_from(target_dir) else {
            return Some(Check::warn(
                &doctor_catalog::NODE_MODULES_INCOMPLETE,
                &format!(
                    "ownership manifest (.lpm/hoisted-v2.json) is corrupted or unreadable{scope} — run: lpm install"
                ),
            ));
        };
        let mut missing = Vec::new();
        for entry in &hoisted.entries {
            let mut path = nm.clone();
            for seg in entry.rel_path.split('/') {
                path.push(seg);
            }
            let ok = std::fs::symlink_metadata(&path).is_ok_and(|lmeta| {
                if entry.kind == "linked" {
                    lpm_common::is_symlink_or_junction(&lmeta) && path.exists()
                } else {
                    lmeta.is_dir() && !lpm_common::is_symlink_or_junction(&lmeta)
                }
            });
            if !ok {
                missing.push(entry.rel_path.as_str());
            }
        }
        if !missing.is_empty() {
            missing.sort_unstable();
            missing.dedup();
            return Some(format_incomplete_entries_check(&missing, "package", label));
        }
        return None;
    }
    let project_manifest_path = lpm_linker::v2::project_manifest_path(target_dir);
    if project_manifest_path.symlink_metadata().is_err() {
        return None;
    }
    let Some(manifest) = lpm_linker::v2::ProjectOwnershipManifest::read_from(target_dir) else {
        return Some(Check::warn(
            &doctor_catalog::NODE_MODULES_INCOMPLETE,
            &format!(
                "ownership manifest (node_modules/.lpm/.manifest.json) is corrupted or unreadable{scope} — run: lpm install"
            ),
        ));
    };
    let Some(store_root) = manifest.resolve_virtual_store_root(target_dir) else {
        return Some(Check::warn(
            &doctor_catalog::NODE_MODULES_INCOMPLETE,
            &format!("virtual store root could not be resolved{scope} — run: lpm install"),
        ));
    };
    let mut missing = Vec::new();
    for entry in &manifest.root_entries {
        let entry_path = nm.join(entry);
        let ok = std::fs::symlink_metadata(&entry_path)
            .is_ok_and(|lmeta| lpm_common::is_symlink_or_junction(&lmeta))
            && std::fs::metadata(&entry_path).is_ok_and(|meta| meta.is_dir());
        if !ok {
            missing.push(entry.as_str());
        }
    }
    if !missing.is_empty() {
        missing.sort_unstable();
        missing.dedup();
        return Some(format_incomplete_entries_check(
            &missing,
            "direct dependency",
            label,
        ));
    }
    for key in &manifest.store_keys {
        let ok = store_root
            .join(key)
            .symlink_metadata()
            .is_ok_and(|m| m.is_dir() && !lpm_common::is_symlink_or_junction(&m));
        if !ok {
            missing.push(key.as_str());
        }
    }
    if !missing.is_empty() {
        missing.sort_unstable();
        missing.dedup();
        return Some(format_incomplete_entries_check(
            &missing,
            "virtual store package",
            label,
        ));
    }
    None
}

fn format_incomplete_entries_check(missing: &[&str], kind: &str, label: Option<&str>) -> Check {
    let total = missing.len();
    let preview: Vec<String> = missing
        .iter()
        .take(5)
        .map(|name| lpm_common::sanitize_terminal_inline(name).into_owned())
        .collect();
    let suffix = if total > 5 {
        format!(" (+{} more)", total - 5)
    } else {
        String::new()
    };
    let noun = if total == 1 {
        kind.to_string()
    } else if let Some(stem) = kind.strip_suffix('y') {
        format!("{stem}ies")
    } else {
        format!("{kind}s")
    };
    let scope = label.map_or_else(String::new, |l| {
        format!(" in {}", lpm_common::sanitize_terminal_inline(l))
    });
    Check::warn(
        &doctor_catalog::NODE_MODULES_INCOMPLETE,
        &format!(
            "missing {total} {noun}{scope}: {}{suffix} — run: lpm install",
            preview.join(", ")
        ),
    )
}

fn check_node_modules_materialized(
    project_dir: &Path,
    workspace: Option<&lpm_workspace::Workspace>,
    package_manifest: Option<&lpm_workspace::PackageJson>,
) -> Option<Check> {
    let workspace_root = workspace.map(|ws| ws.root.as_path());
    if let Some(check) =
        check_direct_deps_materialized(project_dir, workspace_root, package_manifest, None)
    {
        return Some(check);
    }
    if let Some(check) = check_ownership_entries_materialized(project_dir, None) {
        return Some(check);
    }
    if let Some(ws) = workspace
        && lpm_workspace::is_same_directory(&ws.root, project_dir)
    {
        let active_focus_indices = if crate::workspace_focus::has_potential_focus_near(&ws.root) {
            let graph = lpm_task::graph::WorkspaceGraph::from_workspace(ws);
            crate::workspace_focus::resolve_workspace_focus_for_gate(ws, &graph)
                .ok()
                .filter(|focus| focus.active)
                .map(|focus| focus.member_indices)
        } else {
            None
        };
        let has_full_workspace_sync_noop = ws
            .root
            .join(".lpm")
            .join("workspace-sync-noop.json")
            .is_file();
        let is_explicitly_focused = active_focus_indices.is_some();
        for (idx, member) in ws.members.iter().enumerate() {
            if let Some(ref focused) = active_focus_indices
                && !focused.contains(&idx)
            {
                continue;
            }
            let rel = member
                .path
                .strip_prefix(&ws.root)
                .unwrap_or(member.path.as_path())
                .display()
                .to_string();
            if let Some(check) = check_ownership_entries_materialized(&member.path, Some(&rel)) {
                return Some(check);
            }
            let member_expected_installed = is_explicitly_focused
                || has_full_workspace_sync_noop
                || member.path.join("node_modules").symlink_metadata().is_ok()
                || member
                    .path
                    .join(".lpm")
                    .join("install-hash")
                    .symlink_metadata()
                    .is_ok()
                || crate::install_state::omit_install_state_path(&member.path)
                    .symlink_metadata()
                    .is_ok();
            if member_expected_installed
                && let Some(check) = check_direct_deps_materialized(
                    &member.path,
                    Some(&ws.root),
                    Some(&member.package),
                    Some(&rel),
                )
            {
                return Some(check);
            }
        }
    }
    None
}

fn check_direct_deps_materialized(
    project_dir: &Path,
    workspace_root: Option<&Path>,
    package_manifest: Option<&lpm_workspace::PackageJson>,
    label: Option<&str>,
) -> Option<Check> {
    let pkg = package_manifest?;
    let omit_dev = recorded_omit_dev(project_dir);
    let local_nm = project_dir.join("node_modules");
    let root_nm = workspace_root
        .filter(|root| !lpm_workspace::is_same_directory(root, project_dir))
        .map(|root| root.join("node_modules"));

    let mut missing = Vec::new();
    let deps_iter = pkg.dependencies.keys().chain(
        if omit_dev {
            None
        } else {
            Some(pkg.dev_dependencies.keys())
        }
        .into_iter()
        .flatten(),
    );

    for name in deps_iter {
        if !is_safe_direct_dep_name(name) || pkg.optional_dependencies.contains_key(name) {
            continue;
        }
        let present = local_nm.join(name).is_dir()
            || root_nm.as_ref().is_some_and(|nm| nm.join(name).is_dir());
        if !present {
            missing.push(name.as_str());
        }
    }

    if missing.is_empty() {
        return None;
    }
    missing.sort_unstable();
    missing.dedup();
    let total = missing.len();
    let preview: Vec<String> = missing
        .iter()
        .take(5)
        .map(|name| lpm_common::sanitize_terminal_inline(name).into_owned())
        .collect();
    let suffix = if total > 5 {
        format!(" (+{} more)", total - 5)
    } else {
        String::new()
    };
    let noun = if total == 1 {
        "dependency"
    } else {
        "dependencies"
    };
    let scope = label.map_or_else(String::new, |l| {
        format!(" in {}", lpm_common::sanitize_terminal_inline(l))
    });
    Some(Check::warn(
        &doctor_catalog::NODE_MODULES_INCOMPLETE,
        &format!(
            "missing {total} direct {noun}{scope}: {}{suffix} — run: lpm install",
            preview.join(", ")
        ),
    ))
}

async fn check_named_queries(
    client: &RegistryClient,
    project_dir: &Path,
    raw_queries: &serde_json::Value,
) -> Check {
    match crate::commands::query::evaluate_named_checks(
        client,
        project_dir,
        Some(raw_queries),
        None,
        false,
        None,
        true,
        true,
    )
    .await
    {
        Ok(outcome) => {
            if outcome.results.is_empty() {
                return Check::pass(
                    &doctor_catalog::NAMED_QUERY_CHECKS_PASS,
                    &format!(
                        "0 standalone checks ({} diff check(s) require `lpm query --check --against <ref>`)",
                        outcome.skipped_diff
                    ),
                );
            }
            let failed: Vec<String> = outcome
                .results
                .iter()
                .filter(|r| !r.passed)
                .map(|r| {
                    let safe_name = lpm_common::sanitize_terminal_inline(&r.name);
                    if r.undecided > 0 {
                        format!(
                            "{safe_name} (matched {}, {} undecided, expected {})",
                            r.count, r.undecided, r.expect
                        )
                    } else {
                        format!("{safe_name} (matched {}, expected {})", r.count, r.expect)
                    }
                })
                .collect();
            if failed.is_empty() {
                let suffix = if outcome.skipped_diff > 0 {
                    format!(
                        " ({} diff check(s) require --against)",
                        outcome.skipped_diff
                    )
                } else {
                    String::new()
                };
                Check::pass(
                    &doctor_catalog::NAMED_QUERY_CHECKS_PASS,
                    &format!("{} check(s) passed{suffix}", outcome.results.len()),
                )
            } else {
                Check::fail(
                    &doctor_catalog::NAMED_QUERY_CHECKS_FAILED,
                    &format!(
                        "{} of {} check(s) failed: {} — run `lpm query --check`",
                        failed.len(),
                        outcome.results.len(),
                        failed.join(", ")
                    ),
                )
            }
        }
        Err(error) => Check::fail(
            &doctor_catalog::NAMED_QUERY_CHECKS_FAILED,
            &format!(
                "named query evaluation failed: {}",
                lpm_common::sanitize_terminal_inline(&error.to_string())
            ),
        ),
    }
}

#[cfg(test)]
mod direct_deps_tests {
    use super::*;

    #[test]
    fn doctor_warns_node_modules_incomplete_when_direct_dependency_is_missing() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("node_modules/present-pkg")).unwrap();
        let pkg: lpm_workspace::PackageJson = serde_json::from_value(serde_json::json!({
            "name": "demo",
            "version": "1.0.0",
            "dependencies": {
                "present-pkg": "^1.0.0",
                "missing-pkg": "^2.0.0"
            },
            "devDependencies": {
                "missing-dev": "^1.0.0"
            }
        }))
        .unwrap();

        let warn = check_direct_deps_materialized(dir.path(), None, Some(&pkg), None)
            .expect("missing direct dependencies must trigger NODE_MODULES_INCOMPLETE");
        assert_eq!(warn.code(), doctor_catalog::NODE_MODULES_INCOMPLETE.code);
        assert!(warn.detail.contains("missing-pkg"));
        assert!(warn.detail.contains("missing-dev"));

        std::fs::create_dir_all(dir.path().join("node_modules/missing-pkg")).unwrap();
        std::fs::create_dir_all(dir.path().join("node_modules/missing-dev")).unwrap();
        assert!(
            check_direct_deps_materialized(dir.path(), None, Some(&pkg), None).is_none(),
            "once all direct dependencies are present, check must pass"
        );
    }

    #[cfg(unix)]
    #[test]
    fn doctor_ownership_checks_catch_foreign_marker_missing_store_key_and_missing_hoisted_entry() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let nm = root.join("node_modules");
        let express_pkg = nm.join(".lpm/express@4.21.2+aaa/node_modules/express");
        let qs_pkg = nm.join(".lpm/qs@6.13.0+bbb/node_modules/qs");
        std::fs::create_dir_all(&express_pkg).unwrap();
        std::fs::create_dir_all(&qs_pkg).unwrap();
        std::os::unix::fs::symlink(
            ".lpm/express@4.21.2+aaa/node_modules/express",
            nm.join("express"),
        )
        .unwrap();
        lpm_linker::v2::ProjectOwnershipManifest {
            schema_version: 1,
            layout: "project-local-v2".into(),
            linker_mode: "linked".into(),
            strict_hoist: false,
            virtual_store_rel: Some(".".into()),
            root_entries: ["express".to_string()].into_iter().collect(),
            store_keys: [
                "express@4.21.2+aaa".to_string(),
                "qs@6.13.0+bbb".to_string(),
            ]
            .into_iter()
            .collect(),
            bin_shims: Some(Vec::new()),
            packages_owner: None,
        }
        .write_atomic(root)
        .unwrap();

        assert!(check_ownership_entries_materialized(root, None).is_none());

        // Deleting a virtual-store package triggers NODE_MODULES_INCOMPLETE.
        std::fs::remove_dir_all(nm.join(".lpm/qs@6.13.0+bbb")).unwrap();
        let warn = check_ownership_entries_materialized(root, None)
            .expect("missing virtual store entry must trigger NODE_MODULES_INCOMPLETE");
        assert_eq!(warn.code(), doctor_catalog::NODE_MODULES_INCOMPLETE.code);
        assert!(warn.detail.contains("qs@6.13.0+bbb"), "{}", warn.detail);

        // Foreign package manager marker is detected before layout health passes.
        std::fs::write(nm.join(".package-lock.json"), "{}").unwrap();
        let foreign = detect_foreign_node_modules(root, None)
            .expect("foreign marker must be detected by doctor");
        assert!(foreign.contains(".package-lock.json"), "{foreign}");

        // Flat hoisted manifest missing an entry triggers NODE_MODULES_INCOMPLETE.
        let hoisted_dir = tempfile::tempdir().unwrap();
        let hroot = hoisted_dir.path();
        std::fs::create_dir_all(hroot.join("node_modules/ms")).unwrap();
        lpm_linker::v2::HoistedV2Manifest {
            schema_version: lpm_linker::v2::flat_hoist::HOISTED_V2_SCHEMA_VERSION,
            generation_id: "gen-1".into(),
            entries: vec![lpm_linker::v2::HoistedV2Entry {
                rel_path: "ms".into(),
                name: "ms".into(),
                version: "2.1.3".into(),
                source_sri: "sha512-test".into(),
                fingerprint: "fp-1".into(),
                kind: "cas".into(),
                link_target: None,
                detached: false,
                patch_fingerprint: None,
                instance_id: None,
            }],
            bin_shims: Some(Vec::new()),
        }
        .write_atomic(hroot)
        .unwrap();
        assert!(check_ownership_entries_materialized(hroot, None).is_none());
        std::fs::remove_dir_all(hroot.join("node_modules/ms")).unwrap();
        let hwarn = check_ownership_entries_materialized(hroot, None)
            .expect("missing flat hoisted entry must trigger NODE_MODULES_INCOMPLETE");
        assert_eq!(hwarn.code(), doctor_catalog::NODE_MODULES_INCOMPLETE.code);
        assert!(hwarn.detail.contains("ms"), "{}", hwarn.detail);

        // Truncating/corrupting ownership manifests must also trigger NODE_MODULES_INCOMPLETE.
        std::fs::write(lpm_linker::v2::hoisted_v2_manifest_path(hroot), "{corrupt").unwrap();
        let corrupt_hoisted = check_ownership_entries_materialized(hroot, Some("packages/h"))
            .expect("corrupted hoisted manifest must trigger NODE_MODULES_INCOMPLETE");
        assert_eq!(
            corrupt_hoisted.code(),
            doctor_catalog::NODE_MODULES_INCOMPLETE.code
        );
        assert!(
            corrupt_hoisted.detail.contains("hoisted-v2.json")
                && corrupt_hoisted.detail.contains("packages/h"),
            "{}",
            corrupt_hoisted.detail
        );

        std::fs::write(lpm_linker::v2::project_manifest_path(root), "").unwrap();
        let corrupt_virtual = check_ownership_entries_materialized(root, None)
            .expect("truncated virtual-store manifest must trigger NODE_MODULES_INCOMPLETE");
        assert_eq!(
            corrupt_virtual.code(),
            doctor_catalog::NODE_MODULES_INCOMPLETE.code
        );
        assert!(
            corrupt_virtual.detail.contains(".manifest.json"),
            "{}",
            corrupt_virtual.detail
        );
    }
}
