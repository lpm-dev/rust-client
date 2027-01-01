use miette::Result;

mod runtime;
use runtime::run_async_main;
pub(crate) use runtime::{
    finish_session_refreshes_at_exit, keep_state_ignored_at_exit, keep_state_ignored_at_exit_from,
};

use crate::{
    auth, auth_storage_notice, color_policy, commands, engine_check, install_state,
    lpm_skills_config, output, privilege, provenance_fetch, save_spec, script_policy_config,
    security_approval, tool_pin_validation, update_check,
};

type LockedPackagesSet = std::sync::Arc<std::collections::HashSet<(String, String)>>;
type LockedIntegritiesSet = std::sync::Arc<std::collections::HashSet<(String, String, String)>>;

fn redact_registry_url_for_notice(raw: &str) -> String {
    let sanitized = commands::npm_auth::sanitized_registry_url(raw);
    lpm_common::sanitize_terminal_inline(sanitized.trim_end_matches('/')).into_owned()
}

fn is_windows_drive_path(spec: &str) -> bool {
    let bytes = spec.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
}

fn npm_target_name_from_alias_rest(rest: &str) -> Option<String> {
    let trimmed = rest.trim();
    if trimmed.is_empty() || trimmed.starts_with("@lpm.dev/") {
        return None;
    }
    if let Some(after_at) = trimmed.strip_prefix('@') {
        let pkg = match after_at.find('@') {
            Some(idx) => &trimmed[..idx + 1],
            None => trimmed,
        };
        let (scope, name) = pkg.split_once('/')?;
        if scope.len() <= 1 || name.is_empty() || name.contains('/') {
            return None;
        }
        Some(pkg.to_string())
    } else {
        let pkg = trimmed.split_once('@').map_or(trimmed, |(name, _)| name);
        if pkg.is_empty() || pkg.contains('/') || pkg.contains(':') {
            return None;
        }
        Some(pkg.to_string())
    }
}

fn npm_package_name_from_cli_spec(spec: &str) -> Option<String> {
    let trimmed = spec.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("@lpm.dev/")
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || is_windows_drive_path(trimmed)
        || trimmed.starts_with("git@")
        || trimmed.contains("://")
    {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix("npm:") {
        return npm_target_name_from_alias_rest(rest);
    }
    if let Some((_, rest)) = trimmed.split_once("@npm:") {
        return npm_target_name_from_alias_rest(rest);
    }
    if let Some((prefix, _)) = trimmed.split_once(':')
        && matches!(
            prefix,
            "file"
                | "link"
                | "workspace"
                | "catalog"
                | "jsr"
                | "git+https"
                | "git+http"
                | "git+ssh"
                | "git"
                | "github"
                | "http"
                | "https"
        )
    {
        return None;
    }
    if let Some(after_at) = trimmed.strip_prefix('@') {
        let pkg = match after_at.find('@') {
            Some(idx) => &trimmed[..idx + 1],
            None => trimmed,
        };
        let (scope, name) = pkg.split_once('/')?;
        if scope.len() <= 1 || name.is_empty() || name.contains('/') {
            return None;
        }
        return Some(pkg.to_string());
    }
    let pkg = trimmed.split_once('@').map_or(trimmed, |(name, _)| name);
    let lower = trimmed.to_ascii_lowercase();
    if pkg.is_empty()
        || pkg.contains('/')
        || pkg.contains(':')
        || lower.ends_with(".tgz")
        || lower.ends_with(".tar.gz")
    {
        return None;
    }
    Some(pkg.to_string())
}

fn npm_package_name_from_manifest_dep(name: &str, spec: &str) -> Option<String> {
    let trimmed = spec.trim();
    if let Some(rest) = trimmed.strip_prefix("npm:") {
        return npm_target_name_from_alias_rest(rest);
    }
    if name.starts_with("@lpm.dev/") || trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || is_windows_drive_path(trimmed)
        || trimmed.starts_with("git@")
        || trimmed.contains("://")
        || matches!(
            trimmed.split_once(':').map(|(prefix, _)| prefix),
            Some(
                "file"
                    | "link"
                    | "workspace"
                    | "jsr"
                    | "git+https"
                    | "git+http"
                    | "git+ssh"
                    | "git"
                    | "github"
                    | "http"
                    | "https"
            )
        )
        || (!trimmed.starts_with('@') && trimmed.contains('/'))
    {
        return None;
    }
    Some(name.to_string())
}

fn collect_npm_packages_from_package_json(
    pkg: &lpm_workspace::PackageJson,
    out: &mut std::collections::BTreeSet<String>,
) {
    for (name, spec) in pkg
        .dependencies
        .iter()
        .chain(pkg.dev_dependencies.iter())
        .chain(pkg.optional_dependencies.iter())
        .chain(pkg.peer_dependencies.iter())
    {
        if let Some(target) = npm_package_name_from_manifest_dep(name, spec) {
            out.insert(target);
        }
    }
}

#[derive(Default)]
struct ManifestNoticeScope<'a> {
    filters: &'a [String],
    filter_prod: &'a [String],
    changed_files_ignore_pattern: &'a [String],
    test_pattern: &'a [String],
    omit_policy: commands::install::InstallOmitPolicy,
    no_recursive: bool,
    recursive: bool,
}

fn collect_manifest_npm_packages(
    cwd: &std::path::Path,
    scope: &ManifestNoticeScope<'_>,
) -> Vec<String> {
    let mut found = std::collections::BTreeSet::new();
    if !scope.filters.is_empty() || !scope.filter_prod.is_empty() {
        let Ok(Some(ws)) = lpm_workspace::discover_workspace(cwd) else {
            return Vec::new();
        };
        let ws = std::sync::Arc::new(ws);
        let Ok(selected) = commands::install::select_filtered_workspace_project_mask(
            &ws,
            scope.filters,
            scope.filter_prod,
            scope.changed_files_ignore_pattern,
            scope.test_pattern,
            scope.omit_policy,
        ) else {
            return Vec::new();
        };
        if selected.first().copied().unwrap_or(false) {
            collect_npm_packages_from_package_json(&ws.root_package, &mut found);
        }
        for (idx, member) in ws.members.iter().enumerate() {
            if selected.get(idx + 1).copied().unwrap_or(false) {
                collect_npm_packages_from_package_json(&member.package, &mut found);
            }
        }
        return found.into_iter().collect();
    }
    if !scope.no_recursive
        && let Ok(Some(ws)) = lpm_workspace::discover_workspace(cwd)
        && (scope.recursive || lpm_workspace::is_same_directory(&ws.root, cwd))
    {
        collect_npm_packages_from_package_json(&ws.root_package, &mut found);
        for member in &ws.members {
            collect_npm_packages_from_package_json(&member.package, &mut found);
        }
        return found.into_iter().collect();
    }
    let root = lpm_workspace::find_project_root(cwd).unwrap_or_else(|| cwd.to_path_buf());
    if let Ok(pkg) = lpm_workspace::read_package_json(&root.join("package.json")) {
        collect_npm_packages_from_package_json(&pkg, &mut found);
    }
    found.into_iter().collect()
}

fn build_cli_registry_lpm_only_notice_at(
    cwd: &std::path::Path,
    command: &Commands,
    registry_from_cli: bool,
    session_registry_url: &str,
    npm_transport_url: Option<&str>,
    client: &lpm_registry::RegistryClient,
) -> Option<commands::install::CliRegistryLpmOnlyNotice> {
    if !registry_from_cli {
        return None;
    }
    let npm_config_registry_set = std::env::var_os("NPM_CONFIG_REGISTRY")
        .or_else(|| std::env::var_os("npm_config_registry"))
        .is_some_and(|v| !v.is_empty());
    if npm_config_registry_set {
        return None;
    }
    let npm_packages: Vec<String> = match command {
        Commands::Install(args) => {
            if args.packages.is_empty() {
                collect_manifest_npm_packages(
                    cwd,
                    &ManifestNoticeScope {
                        filters: &args.filter,
                        filter_prod: &args.filter_prod,
                        changed_files_ignore_pattern: &args.changed_files_ignore_pattern,
                        test_pattern: &args.test_pattern,
                        omit_policy: commands::install::InstallOmitPolicy {
                            dev: args.prod || args.omit.contains(&super::args::InstallOmitCli::Dev),
                            optional: args.omit.contains(&super::args::InstallOmitCli::Optional),
                        },
                        no_recursive: args.no_recursive,
                        recursive: args.recursive,
                    },
                )
            } else {
                args.packages
                    .iter()
                    .filter_map(|spec| npm_package_name_from_cli_spec(spec))
                    .collect()
            }
        }
        Commands::Ci(_) => collect_manifest_npm_packages(cwd, &ManifestNoticeScope::default()),
        Commands::Dlx(args) => npm_package_name_from_cli_spec(&args.package)
            .into_iter()
            .collect(),
        Commands::Add(args) => {
            if args.packages.is_empty() {
                collect_manifest_npm_packages(cwd, &ManifestNoticeScope::default())
            } else {
                args.packages
                    .iter()
                    .filter_map(|spec| npm_package_name_from_cli_spec(spec))
                    .collect()
            }
        }
        _ => Vec::new(),
    };
    if npm_packages.is_empty() {
        return None;
    }
    let normalized_cli = session_registry_url.trim_end_matches('/');
    if npm_transport_url.is_some_and(|url| url.trim_end_matches('/') == normalized_cli) {
        return None;
    }
    let home = lpm_common::npm_home_dir();
    let route_root =
        lpm_workspace::find_package_root(cwd, home.as_deref()).unwrap_or_else(|| cwd.to_path_buf());
    let route_table = lpm_registry::RouteTable::from_env_and_filesystem_with_lpm_registry(
        &route_root,
        Some(session_registry_url),
    )
    .ok();
    let default_npm_registry = client.npm_registry_url().to_string();
    let mut differing_registries: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::new();
    for pkg in &npm_packages {
        let routed = route_table
            .as_ref()
            .and_then(|table| match table.route_for_package(pkg) {
                lpm_registry::UpstreamRoute::Custom { target, .. } => {
                    Some(target.base_url.to_string())
                }
                _ => None,
            })
            .unwrap_or_else(|| default_npm_registry.clone());
        if routed.trim_end_matches('/') == normalized_cli {
            continue;
        }
        differing_registries.insert(redact_registry_url_for_notice(&routed));
    }
    if differing_registries.is_empty() {
        return None;
    }
    let registry = redact_registry_url_for_notice(session_registry_url);
    let npm_registry = differing_registries
        .into_iter()
        .collect::<Vec<_>>()
        .join(", ");
    let message = format!(
        "--registry {registry} configures the LPM.dev registry only; npm packages use {npm_registry} (set NPM_CONFIG_REGISTRY or .npmrc to override the npm registry)"
    );
    Some(commands::install::CliRegistryLpmOnlyNotice {
        registry,
        npm_registry,
        message,
    })
}

fn build_cli_registry_lpm_only_notice(
    command: &Commands,
    registry_from_cli: bool,
    session_registry_url: &str,
    npm_transport_url: Option<&str>,
    client: &lpm_registry::RegistryClient,
) -> Option<commands::install::CliRegistryLpmOnlyNotice> {
    let cwd = std::env::current_dir().ok()?;
    build_cli_registry_lpm_only_notice_at(
        &cwd,
        command,
        registry_from_cli,
        session_registry_url,
        npm_transport_url,
        client,
    )
}

fn collect_lockfile_integrities(
    lockfile: &lpm_lockfile::Lockfile,
) -> (LockedPackagesSet, LockedIntegritiesSet) {
    let capacity = lockfile.packages.len() + lockfile.workspace_packages.len();
    let mut locked_packages = std::collections::HashSet::with_capacity(capacity);
    let mut locked_integrities = std::collections::HashSet::with_capacity(capacity);
    for pkg in lockfile
        .packages
        .iter()
        .chain(lockfile.workspace_packages.values())
    {
        locked_packages.insert((pkg.name.clone(), pkg.version.clone()));
        if let Some(integrity) = pkg.integrity.as_ref() {
            locked_integrities.insert((pkg.name.clone(), pkg.version.clone(), integrity.clone()));
        }
    }
    (
        std::sync::Arc::new(locked_packages),
        std::sync::Arc::new(locked_integrities),
    )
}

fn build_committed_approval_scope(
    project_dir: &std::path::Path,
    trust_committed_approvals: bool,
    trust_manifest_hash: Option<&str>,
) -> Result<Option<security_approval::CommittedApprovalScope>, lpm_common::LpmError> {
    let explicit_cli_opt_in = trust_committed_approvals || trust_manifest_hash.is_some();
    let managed = security_approval::managed_policy_trusts_committed_approvals()?;
    if managed == Some(false) && explicit_cli_opt_in {
        return Err(lpm_common::LpmError::Config(
            "managed security policy forbids `--trust-committed-approvals` (`trust-committed-approvals = false`)"
                .to_string(),
        ));
    }
    let managed_policy_allowed = managed == Some(true);
    if !explicit_cli_opt_in && !managed_policy_allowed {
        return Ok(None);
    }

    let expected_manifest_hash = trust_manifest_hash
        .map(security_approval::normalize_manifest_hash)
        .transpose()?;

    let lockfile = match lpm_lockfile::Lockfile::read_full_for_project(project_dir) {
        Ok(lockfile) => lockfile,
        Err(_) if !explicit_cli_opt_in && managed_policy_allowed => return Ok(None),
        Err(err) => {
            return Err(lpm_common::LpmError::NotFound(format!(
                "`--trust-committed-approvals` requires a valid `lpm.lock` to verify package SRI integrity: {err}"
            )));
        }
    };
    let (locked_packages, locked_integrities) = collect_lockfile_integrities(&lockfile);

    Ok(Some(security_approval::CommittedApprovalScope {
        explicit_cli_opt_in,
        expected_manifest_hash,
        managed_policy_allowed,
        locked_integrities,
        locked_packages: Some(locked_packages),
        prevalidated_workspace_dirs: None,
    }))
}

fn discover_workspace_member_dirs(
    workspace_root: &std::path::Path,
) -> Result<Vec<(String, std::path::PathBuf)>, lpm_common::LpmError> {
    let Some(ws) = lpm_workspace::discover_workspace(workspace_root)
        .map_err(|err| lpm_common::LpmError::Workspace(err.to_string()))?
    else {
        return Ok(Vec::new());
    };
    let mut members: Vec<(String, std::path::PathBuf)> = ws
        .members
        .into_iter()
        .filter_map(|member| {
            let rel = member
                .path
                .strip_prefix(workspace_root)
                .ok()?
                .to_string_lossy()
                .replace('\\', "/");
            if rel.is_empty() || rel == "." {
                return None;
            }
            Some((rel, member.path))
        })
        .collect();
    members.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(members)
}

use super::args::{
    Cli, Commands, DoctorAction, InitPackageTargetCli, LinkerCli, OutdatedRegistryScope,
    ReleaseCommands, ReleaseSelectionArgs, SetupAction, StageCommands, VirtualStoreCli,
    build as build_args, lifecycle as lifecycle_args, network as network_args,
    registry as registry_args, release as release_args, security as security_args,
};
use super::format::{
    argv_has_global_registry_flag, argv_has_setup_ci_registry_flag, exit_with_lpm_error,
    parse_cli_or_exit,
};
use super::helpers::{
    TopLevelHelpKind, TunnelAuthMode, adds_no_secrets_to_the_lpm_home,
    argv_fast_internal_nested_pm, argv_fast_internal_sessions_menu,
    argv_fast_internal_ts_transform, argv_requests_top_level_help, argv_requests_top_level_version,
    build_install_global_overrides_with_excludes, classify_tunnel_action,
    cli_script_policy_override, command_allows_background_update,
    command_enforces_package_manager_check, command_may_exchange_for_reads,
    command_needs_global_state, command_will_write_lockfile,
    ensure_install_project_state_not_in_lpm_home, install_omit_policy_from_cli,
    maybe_emit_network_fs_warning, npmrc_project_dir, package_root_for, parse_cli_min_release_age,
    print_version_output, project_relative_path, project_root_for, project_root_for_state,
    remove_created_manifest, resolve_install_project_dir, resolve_tunnel_bearer,
    should_suppress_update_banner, spawn_background_update_check, top_level_help_uses_ansi,
    tunnel_action_auth_mode, uninstall_project_root_for, validate_cli_min_release_age_excludes,
    write_top_level_help,
};

struct CliEnvHost;

fn announce_stripped_inherited_env_once(json_output: bool) {
    if json_output {
        return;
    }
    static ANNOUNCED: std::sync::Once = std::sync::Once::new();
    ANNOUNCED.call_once(|| {
        let stripped = lpm_common::child_env::stripped_inherited_env_names_for_policy(
            lpm_runner::shell::active_child_env_policy(),
        );
        if stripped.is_empty() {
            return;
        }
        let formatted: Vec<String> = stripped
            .iter()
            .map(|name| lpm_common::sanitize_terminal_inline(name).into_owned())
            .collect();
        crate::install_ui::detail_line(crate::install_ui::terminal_line!(
            "{} stripped inherited env var{}: {}",
            crate::install_ui::dim("note:"),
            if formatted.len() == 1 { "" } else { "s" },
            formatted.join(", ")
        ));
    });
}

impl commands::env::EnvHost for CliEnvHost {
    fn json_error_value(&self, error: &lpm_common::LpmError) -> serde_json::Value {
        crate::cli::json_error_value(error)
    }

    fn print_json_clap_error(&self, error: &clap::Error, help_hint: Option<&str>) {
        crate::cli::print_json_clap_error(error, help_hint);
    }

    fn render_slim_clap_error(&self, error: &clap::Error, help_hint: Option<&str>) {
        crate::cli::render_slim_clap_error(error, help_hint);
    }

    fn complete_lpm_browser_approval<'a>(
        &'a self,
        client: &'a lpm_registry::RegistryClient,
        auth_url: &'a str,
        done_url: &'a str,
        registry_url: &'a str,
        action: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<String, lpm_common::LpmError>> + 'a>,
    > {
        Box::pin(commands::web_auth::complete_lpm_browser_approval(
            client,
            auth_url,
            done_url,
            registry_url,
            action,
        ))
    }

    fn resolve_vault_exchange_jwt<'a>(
        &'a self,
        exchange_url: &'a reqwest::Url,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<String, lpm_common::LpmError>> + 'a>,
    > {
        Box::pin(crate::oidc::resolve_vault_exchange_jwt(exchange_url))
    }
}

pub(crate) fn run() -> Result<()> {
    #[cfg(windows)]
    if let Ok(exe) = std::env::current_exe()
        && let Some(manager) = commands::run::nested_pm::launcher_manager(&exe)
    {
        commands::run::nested_pm::exit_with_shim(manager, std::env::args_os().skip(1).collect());
    }
    // Root-store changes go through LPM's own elevated helper, so the UAC
    // prompt names LPM's publisher rather than certutil's.
    #[cfg(windows)]
    lpm_cert::trust::set_windows_elevated_root_store(
        commands::cert::change_windows_root_store_through_helper,
    );

    if let Some(help_req) = argv_requests_top_level_help(std::env::args_os())
        && !top_level_help_uses_ansi()
    {
        write_top_level_help(&help_req);
        if help_req.kind == TopLevelHelpKind::Bare {
            std::process::exit(2);
        }
        return Ok(());
    }

    // Color policy must initialize BEFORE any styled output, including
    // the `--version` fast path (which prints an `update_check` notice)
    // and the bare-`lpm install` fast lane below (which prints a header
    // and a success line). Both run pre-clap, so we pre-scan argv for
    // `--color=<v>` to honor the flag without waiting for `Cli::parse`.
    // `clap` will validate the value later under its `value_enum`
    // contract; an unknown value here just falls back to env + TTY
    // detection until clap surfaces the typo.
    color_policy::init_fast(color_policy::peek_color_choice_from_argv(
        std::env::args_os(),
    ));

    if let Some(version_req) = argv_requests_top_level_version(std::env::args_os()) {
        print_version_output(version_req.json);
        return Ok(());
    }

    // Before any part of LPM handles Ctrl+C itself: once one is done with
    // it, Ctrl+C must end the process again.
    lpm_common::termination::install();

    lpm_runner::node_gyp::offer_to_scripts();
    lpm_runner::passive_session::register_task_cache_policy_resolver(
        commands::remote_cache::session_task_cache_policy_from_snapshot,
    );

    if let Some(persistent) = argv_fast_internal_ts_transform(std::env::args_os()) {
        if let Err(error) = privilege::ensure_user_invocation_allowed()
            .and_then(|()| crate::release_plan::fault_injection::ensure_fault_injection_supported())
        {
            exit_with_lpm_error(&error, false);
        }
        let result = if persistent {
            lpm_runner::ts_transform::run_persistent_stdio()
        } else {
            lpm_runner::ts_transform::run_stdio()
        };
        if let Err(error) = result {
            let error = error.to_string();
            eprintln!("{}", lpm_common::sanitize_terminal_multiline(&error));
            std::process::exit(1);
        }
        std::process::exit(0);
    }

    if argv_fast_internal_sessions_menu(std::env::args_os()) {
        if let Err(error) = privilege::ensure_user_invocation_allowed() {
            exit_with_lpm_error(&error, false);
        }
        std::process::exit(commands::sessions::run_menu_process());
    }

    if let Some((home, now)) =
        commands::cron::tick::argv_fast_internal_cron_tick(std::env::args_os())
    {
        if let Err(error) = privilege::ensure_user_invocation_allowed() {
            exit_with_lpm_error(&error, false);
        }
        std::process::exit(commands::cron::tick::run_tick_sync(&home, now));
    }

    if let Some((manager, args)) = argv_fast_internal_nested_pm(std::env::args_os()) {
        if let Err(error) = privilege::ensure_user_invocation_allowed()
            .and_then(|()| crate::release_plan::fault_injection::ensure_fault_injection_supported())
        {
            exit_with_lpm_error(&error, false);
        }
        commands::run::nested_pm::exit_with_shim(&manager, args);
    }

    // ── sync fast lane ──────────────────────────────────
    // If this is a bare `lpm install` (or `lpm i` / `lpm ci`) with no
    // disqualifying flags and the project is already up to date, exit
    // immediately without starting tokio, clap, tracing, or auth.
    //
    // package.json is read at most ONCE on the fast lane —
    // shared between the workspace-root check and the install-state
    // check. The install-state check also tries an mtime short-circuit
    // first, which skips both the lpm.lock read and the SHA-256 pass
    // when the manifest/lockfile mtimes are unchanged.
    if let Some(fast_lane) = install_state::argv_qualifies_for_fast_lane() {
        commands::skills::reviews::use_registry_from_environment();
        let timeline_enabled =
            std::env::var_os("LPM_INSTALL_TIMELINE_DIR").is_some_and(|value| !value.is_empty());
        let provenance_env_set =
            std::env::var_os("LPM_PROVENANCE_ENFORCE").is_some_and(|value| !value.is_empty());
        if !timeline_enabled && !provenance_env_set {
            if let Err(error) = privilege::ensure_user_invocation_allowed() {
                exit_with_lpm_error(&error, fast_lane.json);
            }
            if let Ok(root) = lpm_common::LpmRoot::from_env()
                && let Err(exposed) = lpm_common::project_state::guard_lpm_home(root.root())
            {
                let message = format!(
                    "{exposed}, so git could commit the login state, env secrets and packages saved there; {}",
                    exposed.remedy()
                );
                exit_with_lpm_error(&lpm_common::LpmError::LpmHome(message), fast_lane.json);
            }

            let Ok(cwd) = std::env::current_dir() else {
                return run_async_main();
            };
            // Start timing BEFORE any disk work, matching install.rs which
            // captures `start` at function entry before `check_install_state`.
            let start = std::time::Instant::now();

            let pkg_content_opt = lpm_common::read_text_regular_file_capped_with_metadata(
                &cwd.join("package.json"),
                lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
            )
            .ok()
            .map(|(content, _)| content);
            let workspace_root_install = pkg_content_opt
                .as_deref()
                .is_some_and(install_state::is_workspace_root_content)
                || install_state::has_pnpm_workspace_yaml(&cwd);

            match crate::package_manager_policy::enforce_on_install_fast_lane(
                &cwd,
                pkg_content_opt.as_deref(),
                false,
                fast_lane.json,
            ) {
                Ok(Some(switch_req)) => handle_package_manager_switch(&switch_req),
                Ok(None) => {}
                Err(error) => exit_with_lpm_error(&error, fast_lane.json),
            }
            if let Err(error) = ensure_install_project_state_not_in_lpm_home(&cwd) {
                exit_with_lpm_error(&error, fast_lane.json);
            }

            let is_ci_subcommand = std::env::args_os()
                .skip(1)
                .find(|arg| !arg.to_string_lossy().starts_with('-'))
                .is_some_and(|arg| arg == "ci");
            let focus_bypasses_fast_lane =
                !is_ci_subcommand && crate::workspace_focus::has_potential_focus_near(&cwd);

            if workspace_root_install && !focus_bypasses_fast_lane {
                let effective_target =
                    lpm_runtime::effective_runtime::detect_effective_runtime_for_project(&cwd)
                        .target;
                match lpm_common::platform::with_sync_target_platform(effective_target, || {
                    commands::install::sync_noop::try_workspace_up_to_date(
                        &cwd,
                        pkg_content_opt.as_deref(),
                        &fast_lane,
                    )
                }) {
                    Ok(Some(hit)) => {
                        if !cwd.join(".lpm").join(".gitignore").exists() {
                            keep_state_ignored_at_exit_from(&cwd);
                            keep_state_ignored_at_exit();
                        }
                        let root_for_targets =
                            std::fs::canonicalize(&cwd).unwrap_or_else(|_| cwd.clone());
                        let workspace_paths: Vec<std::path::PathBuf> = hit
                            .targets
                            .iter()
                            .map(|target| {
                                if target.rel_path == "." {
                                    root_for_targets.clone()
                                } else {
                                    root_for_targets.join(&target.rel_path)
                                }
                            })
                            .collect();
                        register_known_projects_if_missing(&workspace_paths);
                        let elapsed_ms =
                            u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                        commands::install::sync_noop::emit_workspace_sync_noop_report(
                            &cwd,
                            &hit,
                            &fast_lane,
                            elapsed_ms,
                            pkg_content_opt.as_deref(),
                        );
                        std::process::exit(0);
                    }
                    Ok(None) => {}
                    Err(error) => {
                        keep_state_ignored_at_exit_from(&cwd);
                        exit_with_lpm_error(&error, fast_lane.json);
                    }
                }
            } else if !workspace_root_install
                && !focus_bypasses_fast_lane
                && let Some(pkg_content) = pkg_content_opt.as_deref()
            {
                let effective_target =
                    lpm_runtime::effective_runtime::detect_effective_runtime_for_project(&cwd)
                        .target;
                match lpm_common::platform::with_sync_target_platform(effective_target, || {
                    commands::install::sync_noop::is_up_to_date(&cwd, pkg_content, &fast_lane)
                }) {
                    Ok(true) => {
                        if !cwd.join(".lpm").join(".gitignore").exists() {
                            keep_state_ignored_at_exit_from(&cwd);
                            keep_state_ignored_at_exit();
                        }
                        register_known_project_if_missing(&cwd);
                        let elapsed_ms = start.elapsed().as_millis();
                        let node_env_prod_warn = commands::install::is_node_env_production()
                            && commands::install::manifest_content_has_dev_dependencies(
                                pkg_content,
                            );
                        if node_env_prod_warn {
                            commands::install::maybe_warn_node_env_production_ignored(
                                commands::install::InstallOmitPolicy::default(),
                                true,
                                fast_lane.json,
                            );
                        }
                        if fast_lane.json {
                            let schema_version = crate::json_contract::INSTALL_JSON_SCHEMA_VERSION;
                            let timing_requested =
                                crate::json_contract::install_timing_requested(fast_lane.timing);
                            let override_warnings = if pkg_content.contains("\"resolutions\"")
                                || pkg_content.contains("\"overrides\"")
                            {
                                serde_json::from_str::<lpm_workspace::PackageJson>(
                                    lpm_common::strip_utf8_bom_str(pkg_content),
                                )
                                .ok()
                                .map(|pkg| {
                                    commands::install::collect_unsupported_override_warnings_for_manifest_with_lazy_workspace(
                                        &pkg,
                                        None,
                                        &cwd,
                                    )
                                })
                                .unwrap_or_default()
                            } else {
                                Vec::new()
                            };
                            if node_env_prod_warn {
                                let mut report = serde_json::json!({
                                    "schema_version": schema_version,
                                    "success": true,
                                    "up_to_date": true,
                                    "duration_ms": elapsed_ms,
                                });
                                if timing_requested {
                                    report["timing"] = serde_json::json!({
                                        "resolve_ms": 0,
                                        "fetch_ms": 0,
                                        "link_ms": 0,
                                        "total_ms": elapsed_ms,
                                    });
                                }
                                commands::install::report_capture::attach_security_warnings(
                                    &mut report,
                                );
                                if !override_warnings.is_empty() {
                                    if let Some(arr) = report
                                        .get_mut("warnings")
                                        .and_then(serde_json::Value::as_array_mut)
                                    {
                                        for warning in override_warnings {
                                            arr.push(serde_json::Value::String(warning));
                                        }
                                    } else {
                                        report["warnings"] = serde_json::json!(override_warnings);
                                    }
                                }
                                commands::install::report_capture::attach_pending_structured_warnings(
                                    &mut report,
                                );
                                println!("{}", serde_json::to_string_pretty(&report).unwrap());
                            } else {
                                let security_warnings =
                                    crate::security_approval::take_security_warnings();
                                if !security_warnings.is_empty() || !override_warnings.is_empty() {
                                    let mut warnings: Vec<String> = security_warnings
                                        .into_iter()
                                        .map(|warning| warning.message)
                                        .collect();
                                    warnings.extend(override_warnings);
                                    let mut report = serde_json::json!({
                                        "schema_version": schema_version,
                                        "success": true,
                                        "up_to_date": true,
                                        "duration_ms": elapsed_ms,
                                        "warnings": warnings,
                                    });
                                    if timing_requested {
                                        report["timing"] = serde_json::json!({
                                            "resolve_ms": 0,
                                            "fetch_ms": 0,
                                            "link_ms": 0,
                                            "total_ms": elapsed_ms,
                                        });
                                    }
                                    println!("{}", serde_json::to_string_pretty(&report).unwrap());
                                } else if timing_requested {
                                    // Hand-formatted to match `serde_json::to_string_pretty`
                                    // output for the `install.rs` up-to-date object —
                                    // avoids constructing a `serde_json::Value` on the
                                    // hot path.
                                    println!(
                                        "{{\n  \"schema_version\": {schema_version},\n  \
                                             \"success\": true,\n  \"up_to_date\": true,\n  \
                                             \"duration_ms\": {elapsed_ms},\n  \"timing\": {{\n    \
                                             \"resolve_ms\": 0,\n    \"fetch_ms\": 0,\n    \
                                             \"link_ms\": 0,\n    \"total_ms\": {elapsed_ms}\n  \
                                             }}\n}}"
                                    );
                                } else {
                                    println!(
                                        "{{\n  \"schema_version\": {schema_version},\n  \
                                             \"success\": true,\n  \"up_to_date\": true,\n  \
                                             \"duration_ms\": {elapsed_ms}\n}}"
                                    );
                                }
                            }
                        } else {
                            let _ = crate::security_approval::take_security_warnings();
                            output::success(&format!("up to date ({elapsed_ms}ms)"));
                        }
                        std::process::exit(0);
                    }
                    Ok(false) => {}
                    Err(error) => {
                        keep_state_ignored_at_exit_from(&cwd);
                        exit_with_lpm_error(&error, fast_lane.json);
                    }
                }
            }
        }
    }

    run_async_main()
}

#[derive(Default)]
pub(super) struct SyncPreflight {
    pub(super) socket_scope:
        Option<std::sync::Arc<commands::install::socket_firewall::SocketScope>>,
    pub(super) dedupe: Option<Box<commands::dedupe::SyncDedupePreflight>>,
}

pub(super) enum SyncDispatch {
    Handled(Result<()>),
    ContinueAsync(
        Box<Cli>,
        Option<update_check::PendingUpdateCheck>,
        SyncPreflight,
    ),
}

fn command_requests_offline(command: &Commands) -> bool {
    match command {
        Commands::Install(args) => args.offline,
        Commands::Ci(args) => args.offline,
        Commands::Outdated(args) => args.offline,
        _ => false,
    }
}

fn handle_package_manager_switch(
    request: &crate::package_manager_switch::PackageManagerSwitchRequest,
) -> ! {
    let exe_path = match crate::package_manager_switch::authorize_and_try_sync_cache_hit(request) {
        Ok(Some(exe_path)) => exe_path,
        Ok(None) => {
            // Build and drop the temporary Tokio runtime BEFORE spawning/exec'ing
            // the switched binary so neither the runtime nor the version lock is
            // ever held across the child process lifetime.
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    exit_with_lpm_error(&lpm_common::LpmError::Io(err), request.json_output);
                }
            };
            let staged =
                runtime.block_on(crate::package_manager_switch::download_and_stage(request));
            drop(runtime);
            match staged {
                Ok(exe_path) => exe_path,
                Err(error) => exit_with_lpm_error(&error, request.json_output),
            }
        }
        Err(error) => exit_with_lpm_error(&error, request.json_output),
    };

    if let Err(error) =
        crate::package_manager_switch::exec_switched_binary(&exe_path, &request.target_version)
    {
        exit_with_lpm_error(&error, request.json_output);
    }
    std::process::exit(0);
}

fn init_tracing_once(command: &Commands, verbose: bool) {
    static TRACING_INIT: std::sync::Once = std::sync::Once::new();
    TRACING_INIT.call_once(|| {
        // Set up tracing based on verbosity. Tracing is pinned to stderr so
        // stdout stays reserved for command output and `--json` remains a
        // single parseable document.
        use tracing_subscriber::util::SubscriberInitExt as _;

        let rust_log = std::env::var(tracing_subscriber::EnvFilter::DEFAULT_ENV).ok();
        let timeline = super::install_timeline::start(command);
        if !verbose && rust_log.is_none() && timeline.is_none() && !cfg!(feature = "tracy") {
            let _ = default_warn_log_subscriber().try_init();
            return;
        }
        let filter = if verbose {
            "lpm=debug,reqwest=debug"
        } else {
            "lpm=warn"
        };
        let env_filter = env_filter_from_rust_log(rust_log.as_deref(), filter);
        let _ = log_subscriber(env_filter, timeline).try_init();
    });
}

/// Builds an `EnvFilter` from `RUST_LOG` without printing
/// `tracing-subscriber`'s multi-line static-max-level stderr warning in
/// release builds capped by `tracing/release_max_level_debug`, while leaving
/// child process `RUST_LOG` intact.
fn env_filter_from_rust_log(
    rust_log: Option<&str>,
    default_filter: &str,
) -> tracing_subscriber::EnvFilter {
    use std::str::FromStr as _;

    let parsed = rust_log.and_then(|raw| {
        let mut filter = tracing_subscriber::EnvFilter::default();
        let mut has_trace = false;
        for part in raw.split(',').filter(|part| !part.is_empty()) {
            // `tracing-subscriber` 0.3.23 iterates `from.trim().char_indices()`
            // but slices untrimmed `from[start..i]`, which panics on a UTF-8
            // boundary when leading whitespace precedes non-ASCII text and a
            // directive delimiter.
            if part.len() != part.trim_start().len()
                && !part.is_ascii()
                && part.contains(['=', '['])
            {
                return None;
            }
            let directive = tracing_subscriber::filter::Directive::from_str(part).ok()?;
            let formatted = directive.to_string();
            if formatted == "trace" || formatted.ends_with("=trace") {
                has_trace = true;
            }
            filter = filter.add_directive(directive);
        }
        // Only bypass `EnvFilter::try_new` when a TRACE directive would emit
        // the static-level warning; non-TRACE inputs keep `make_tables` parity
        // for field-only directives like `[{id}]=debug`.
        if !has_trace {
            return tracing_subscriber::EnvFilter::try_new(raw).ok();
        }
        Some(filter)
    });
    parsed.unwrap_or_else(|| default_filter.into())
}

fn strip_first_double_dash_separator_if_unconsumed(
    args: &[String],
    raw_argv: &[std::ffi::OsString],
) -> Vec<String> {
    let raw_double_dashes = raw_argv.iter().filter(|a| *a == "--").count();
    let parsed_double_dashes = args.iter().filter(|a| a.as_str() == "--").count();
    // If clap already consumed an earlier `--` separator (raw count > parsed count),
    // any remaining `--` in `args` was intentionally passed through for the initializer.
    if raw_double_dashes > parsed_double_dashes {
        return args.to_vec();
    }
    let mut out = Vec::with_capacity(args.len());
    let mut stripped = false;
    for arg in args {
        if !stripped && arg == "--" {
            stripped = true;
            continue;
        }
        out.push(arg.clone());
    }
    out
}

fn register_known_project_if_missing(project_dir: &std::path::Path) {
    register_known_projects_if_missing(&[project_dir.to_path_buf()]);
}

fn register_known_projects_if_missing(project_dirs: &[std::path::PathBuf]) {
    if project_dirs.is_empty() {
        return;
    }
    let Ok(lpm_root) = lpm_common::LpmRoot::from_env() else {
        return;
    };
    register_known_projects_if_missing_at(&lpm_root.known_projects(), project_dirs);
}

fn register_known_projects_if_missing_at(
    known_projects_path: &std::path::Path,
    project_dirs: &[std::path::PathBuf],
) {
    let mut missing_owned = Vec::new();
    let mut seen_missing = std::collections::HashSet::new();
    match lpm_common::known_projects::try_load(known_projects_path) {
        Ok(registry) => {
            let registered: std::collections::HashSet<&std::path::Path> = registry
                .projects
                .iter()
                .map(|entry| entry.path.as_path())
                .collect();
            for dir in project_dirs {
                // Canonical paths already present in the registry skip per-target
                // `canonicalize` syscalls on the hot sync-noop path.
                if registered.contains(dir.as_path()) {
                    continue;
                }
                let Ok(canonical) = std::fs::canonicalize(dir) else {
                    continue;
                };
                if !registered.contains(canonical.as_path())
                    && seen_missing.insert(canonical.clone())
                {
                    missing_owned.push(canonical);
                }
            }
        }
        Err(lpm_common::known_projects::LoadError::NotFound) => {
            for dir in project_dirs {
                let Ok(canonical) = std::fs::canonicalize(dir) else {
                    continue;
                };
                if seen_missing.insert(canonical.clone()) {
                    missing_owned.push(canonical);
                }
            }
        }
        Err(_) => return,
    }
    if !missing_owned.is_empty() {
        let missing: Vec<&std::path::Path> = missing_owned
            .iter()
            .map(std::path::PathBuf::as_path)
            .collect();
        let _ = lpm_common::known_projects::register_many(known_projects_path, &missing);
    }
}

fn check_lpm_home_guard(command: &Commands, json: bool) {
    // Before anything writes to the LPM home, it is kept out of git, or the
    // command doesn't run.
    if let Ok(root) = lpm_common::LpmRoot::from_env()
        && let Err(exposed) = lpm_common::project_state::guard_lpm_home(root.root())
    {
        let message = format!(
            "{exposed}, so git could commit the login state, env secrets and packages saved there; {}",
            exposed.remedy()
        );
        if adds_no_secrets_to_the_lpm_home(command) {
            output::warn(&message);
        } else {
            exit_with_lpm_error(&lpm_common::LpmError::LpmHome(message), json);
        }
    }
}

fn needs_update_check(json: bool, suppress_banner: bool, allow_background_update: bool) -> bool {
    (!json && !suppress_banner) || allow_background_update
}

fn resolve_async_update_check(
    command: &Commands,
    json: bool,
    suppress_banner: bool,
    allow_background_update: bool,
    pending: Option<update_check::PendingUpdateCheck>,
) -> Option<update_check::PendingUpdateCheck> {
    let should_check = !matches!(
        command,
        Commands::InternalUpdateCheck
            | Commands::InternalSessionTunnel(_)
            | Commands::InternalProfileSnapshot(_)
    ) && needs_update_check(json, suppress_banner, allow_background_update);
    if should_check {
        Some(pending.unwrap_or_else(update_check::PendingUpdateCheck::start))
    } else {
        debug_assert!(
            pending.is_none(),
            "sync dispatch must not start an update check that async dispatch discards"
        );
        None
    }
}

fn finish_update_check(
    pending: Option<update_check::PendingUpdateCheck>,
    json: bool,
    suppress_banner: bool,
    allow_background_update: bool,
) {
    if !needs_update_check(json, suppress_banner, allow_background_update) {
        return;
    }
    let snapshot = pending.map_or_else(
        update_check::UpdateCheckSnapshot::load,
        update_check::PendingUpdateCheck::finish,
    );
    if !json
        && !suppress_banner
        && let Some(notice) = snapshot.cached_notice()
    {
        use std::io::Write as _;
        let _ = write!(std::io::stderr().lock(), "{notice}");
    }
    if allow_background_update && snapshot.should_spawn_background_check() {
        spawn_background_update_check();
    }
}

/// Handle purely synchronous commands directly on the main thread so they do
/// not spawn the `lpm-async-main` thread or initialize a Tokio runtime.
pub(super) fn try_run_sync_command(cli: Cli) -> SyncDispatch {
    color_policy::init(Some(cli.color));

    if cli.version_flag {
        if let Some(expected) = cli.self_update_probe_executable.as_deref() {
            if let Err(error) = super::helpers::print_self_update_probe_version(expected) {
                exit_with_lpm_error(&error, cli.json);
            }
            return SyncDispatch::Handled(Ok(()));
        }
        print_version_output(cli.json);
        return SyncDispatch::Handled(Ok(()));
    }

    let Some(command) = cli.command.as_ref() else {
        use clap::CommandFactory;
        let mut cmd = Cli::command();
        let _ = cmd.print_help();
        std::process::exit(2);
    };

    if let Err(error) = privilege::ensure_command_allowed(command)
        .and_then(|()| crate::release_plan::fault_injection::ensure_fault_injection_supported())
    {
        exit_with_lpm_error(&error, cli.json);
    }

    if let Commands::Completions(args) = command {
        if let Err(error) = commands::completions::run(args.shell) {
            exit_with_lpm_error(&error, cli.json);
        }
        return SyncDispatch::Handled(Ok(()));
    }

    let privileged_helper_result = match command {
        Commands::InternalHostsFile(args) => Some(commands::hosts::run_internal_hosts_file(
            &args.action,
            args.block_id.as_deref(),
            &args.hosts,
            args.expected_blocks,
        )),
        Commands::InternalSecurityPolicy(args) => {
            Some(crate::security_approval::run_internal_managed_protection(
                args.action,
                args.run.as_deref(),
            ))
        }
        Commands::InternalCertStore(args) => Some(commands::cert::run_internal_cert_store(
            args.action,
            args.certificate.as_deref(),
            args.sha256.as_deref(),
            args.sha1.as_deref(),
        )),
        _ => None,
    };
    if let Some(result) = privileged_helper_result {
        match result {
            Ok(()) => return SyncDispatch::Handled(Ok(())),
            Err(error) => exit_with_lpm_error(&error, cli.json),
        }
    }

    if let Commands::InternalVerifyRelease(args) = command {
        let release = crate::release_lookup::GithubRelease {
            published_at: args.published_at,
            target_commitish: args.release_commit.clone(),
        };
        if let Err(error) = commands::self_update::verify_release::run(
            &args.version,
            &args.manifest,
            &args.bundle,
            &release,
            cli.json,
        ) {
            exit_with_lpm_error(&error, cli.json);
        }
        return SyncDispatch::Handled(Ok(()));
    }

    if let Commands::InternalPackageSignals(args) = command {
        if let Err(error) =
            commands::package_signals::run(args.ecosystem.into(), args.swift_manifest.as_deref())
        {
            exit_with_lpm_error(&error, true);
        }
        return SyncDispatch::Handled(Ok(()));
    }

    if let Commands::InternalNestedPm(args) = command {
        commands::run::nested_pm::exit_with_shim(&args.manager, args.args.clone());
    }

    if let Commands::InternalSessionsMenu = command {
        std::process::exit(commands::sessions::run_menu_process());
    }

    if let Commands::InternalCronTick(args) = command {
        if let Err(error) = commands::cron::run_internal_tick(args.clone()) {
            exit_with_lpm_error(&error, cli.json);
        }
        return SyncDispatch::Handled(Ok(()));
    }

    if let Commands::InternalCronRun(args) = command {
        if let Err(error) = commands::cron::run_internal_run(args.as_ref().clone()) {
            exit_with_lpm_error(&error, cli.json);
        }
        return SyncDispatch::Handled(Ok(()));
    }

    if let Commands::InternalProxyService(args) = command {
        if let Err(error) = commands::proxy::run_internal_proxy_service(
            &args.home,
            &args.project,
            &args.stdout,
            &args.stderr,
            &args.args,
        ) {
            exit_with_lpm_error(&error, cli.json);
        }
        return SyncDispatch::Handled(Ok(()));
    }

    if let Commands::InternalTsTransform(args) = command {
        let result = if args.persistent {
            lpm_runner::ts_transform::run_persistent_stdio()
        } else {
            lpm_runner::ts_transform::run_stdio()
        };
        if let Err(error) = result {
            let error = error.to_string();
            eprintln!("{}", lpm_common::sanitize_terminal_multiline(&error));
            std::process::exit(1);
        }
        std::process::exit(0);
    }

    if command_enforces_package_manager_check(command)
        && let Ok(cwd) = std::env::current_dir()
    {
        match crate::package_manager_policy::enforce_for_invocation_dir(
            &cwd,
            command_requests_offline(command),
            cli.json,
            command_will_write_lockfile(command),
        ) {
            Ok(Some(switch_req)) => handle_package_manager_switch(&switch_req),
            Ok(None) => {}
            Err(error) => exit_with_lpm_error(&error, cli.json),
        }
    }

    let sync_eligible = match command {
        Commands::Schema(_)
        | Commands::Workspace(_)
        | Commands::Exec(_)
        | Commands::External(_)
        | Commands::Sessions(_)
        | Commands::Cron(_)
        | Commands::Why(_) => true,
        Commands::Graph(args) => args.query.is_none(),
        Commands::Outdated(args) => !args.sources,
        Commands::Dedupe(args) => {
            args.strategy == super::args::DedupeStrategyCli::Locked && (args.check || args.dry_run)
        }
        Commands::Audit(args) => args.action.is_none() && !args.fix && args.secrets,
        Commands::Dlx(args) => !args.refresh && !cli.registry_from_cli,
        Commands::Env(args) => {
            commands::env::is_help_request(&args.extra)
                || !commands::env::is_account_action(&args.extra)
        }
        Commands::RunFile(args) => !args.watch,
        Commands::Run(args) => {
            !args.watch
                && !args.all
                && args.filter.is_empty()
                && args.filter_prod.is_empty()
                && !args.affected
                && args.workspace_concurrency.is_none()
        }
        Commands::Lint(args) => {
            !args.all && !args.affected && args.filter.is_empty() && args.filter_prod.is_empty()
        }
        Commands::Fmt(args) => {
            !args.all && !args.affected && args.filter.is_empty() && args.filter_prod.is_empty()
        }
        Commands::Check(args) => {
            !args.all
                && !args.affected
                && !args.grouped
                && args.filter.is_empty()
                && args.filter_prod.is_empty()
        }
        Commands::Bundle(args) => {
            !args.all && !args.affected && args.filter.is_empty() && args.filter_prod.is_empty()
        }
        Commands::Pack(args) => {
            !args.all && !args.affected && args.filter.is_empty() && args.filter_prod.is_empty()
        }
        Commands::Test(args) => {
            !args.all
                && !args.affected
                && args.filter.is_empty()
                && args.filter_prod.is_empty()
                && args.workspace_concurrency.is_none()
        }
        Commands::Bench(args) => {
            !args.all
                && !args.affected
                && args.filter.is_empty()
                && args.filter_prod.is_empty()
                && args.workspace_concurrency.is_none()
        }
        _ => false,
    };
    if !sync_eligible {
        return SyncDispatch::ContinueAsync(Box::new(cli), None, SyncPreflight::default());
    }

    init_tracing_once(command, cli.verbose);
    check_lpm_home_guard(command, cli.json);
    if let Err(error) = provenance_fetch::EnforceMode::validate_from_env() {
        exit_with_lpm_error(&error, cli.json);
    }

    let allow_background_update = command_allows_background_update(command);
    let suppress_banner = should_suppress_update_banner(false);
    let pending_update_check =
        needs_update_check(cli.json, suppress_banner, allow_background_update)
            .then(update_check::PendingUpdateCheck::start);
    let mut sync_preflight = SyncPreflight::default();
    let sync_result: Option<std::result::Result<(), lpm_common::LpmError>> = match command {
        Commands::Schema(args) => Some(commands::schema::run(args.kind, args.out.as_deref())),
        Commands::Workspace(args) => {
            let cwd = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(error) => {
                    exit_with_lpm_error(&lpm_common::LpmError::Io(error), cli.json);
                }
            };
            match &args.command {
                build_args::WorkspaceSubcommand::Context => {
                    Some(commands::workspace_cmd::run_context(&cwd, cli.json))
                }
                build_args::WorkspaceSubcommand::Focus {
                    filters,
                    clear,
                    prune,
                } => Some(commands::workspace_cmd::run_focus(
                    &cwd, filters, *clear, *prune, cli.json,
                )),
                build_args::WorkspaceSubcommand::Impact { path } => {
                    Some(commands::workspace_impact::run_impact(&cwd, path, cli.json))
                }
                build_args::WorkspaceSubcommand::Check { against } => Some(
                    commands::workspace_check::run_check(&cwd, against.as_deref(), cli.json),
                ),
            }
        }
        Commands::Sessions(args) => {
            let request = match &args.action {
                None => commands::sessions::Request::Default,
                Some(network_args::SessionsAction::List { worktree }) => {
                    commands::sessions::Request::List {
                        worktree: *worktree,
                    }
                }
                Some(network_args::SessionsAction::Wait {
                    worktree,
                    all,
                    service,
                    session,
                    timeout,
                }) => commands::sessions::Request::Wait(commands::sessions::WaitOptions {
                    worktree: *worktree,
                    all: *all,
                    service: service.as_deref(),
                    session: session.as_deref(),
                    timeout_secs: *timeout,
                }),
                Some(network_args::SessionsAction::Open { id }) => {
                    commands::sessions::Request::Open(id)
                }
                Some(network_args::SessionsAction::Start) => commands::sessions::Request::Start,
                Some(network_args::SessionsAction::Autostart {
                    action,
                    start,
                    if_unset,
                }) => {
                    let mapped = match action {
                        network_args::SessionsAutostartAction::Status => {
                            commands::sessions::AutostartAction::Status
                        }
                        network_args::SessionsAutostartAction::On => {
                            commands::sessions::AutostartAction::On
                        }
                        network_args::SessionsAutostartAction::Off => {
                            commands::sessions::AutostartAction::Off
                        }
                    };
                    commands::sessions::Request::Autostart {
                        action: mapped,
                        start: *start,
                        if_unset: *if_unset,
                    }
                }
                Some(network_args::SessionsAction::Quit) => commands::sessions::Request::Quit,
            };
            Some(commands::sessions::run(request, cli.json))
        }
        Commands::Graph(args) if args.query.is_none() => {
            let cwd = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(error) => {
                    exit_with_lpm_error(&lpm_common::LpmError::Io(error), cli.json);
                }
            };
            let why_path_limit = lifecycle_args::WhyPathLimitArgs {
                limit: args.limit,
                all_paths: args.all_paths,
            }
            .limit();
            Some(commands::graph::run_local_sync(
                &cwd,
                args.package.as_deref(),
                args.why.as_deref(),
                why_path_limit,
                args.format,
                args.depth.map(std::num::NonZeroUsize::get),
                args.filter.as_deref(),
                args.prod,
                args.dev,
                cli.json,
                args.no_open,
            ))
        }
        Commands::Why(args) => {
            let cwd = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(error) => {
                    exit_with_lpm_error(&lpm_common::LpmError::Io(error), cli.json);
                }
            };
            Some(commands::graph::run_local_sync(
                &cwd,
                None,
                Some(args.package.as_str()),
                args.paths.limit(),
                commands::graph::GraphFormat::Tree,
                args.depth.map(std::num::NonZeroUsize::get),
                None,
                false,
                false,
                cli.json,
                false,
            ))
        }
        Commands::Cron(args) => Some(commands::cron::run((**args).clone(), cli.json)),
        Commands::Env(args) => {
            let json = cli.json;
            let cron_gate = if std::env::var_os("LPM_CRON").is_some_and(|v| v == "1")
                && let Ok(cwd_path) = std::env::current_dir()
                && let Ok(project_dir) = project_root_for_state(&cwd_path, json)
            {
                check_cron_env_subcommand_approval(&project_dir, &args.extra).err()
            } else {
                None
            };
            if let Some(err) = cron_gate {
                Some(Err(err))
            } else {
                commands::env::try_run_local_sync(
                    || {
                        let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
                        project_root_for_state(&cwd, json)
                    },
                    &args.extra,
                    json,
                    &CliEnvHost,
                )
            }
        }
        Commands::Run(args) => {
            lpm_runner::shell::set_strict_scrub_env(args.scrub_env);
            lpm_runner::dotenv::set_allow_missing_env(args.allow_missing_env);
            if !args.scripts.is_empty() {
                announce_stripped_inherited_env_once(cli.json);
            }
            let invocation_dir = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(error) => {
                    exit_with_lpm_error(&lpm_common::LpmError::Io(error), cli.json);
                }
            };
            let home = dirs::home_dir();
            let cwd = lpm_workspace::find_project_config_root(&invocation_dir, home.as_deref())
                .unwrap_or_else(|| invocation_dir.clone());
            let active_registry = cli.registry.as_deref().map(|url| url.trim_end_matches('/'));
            match commands::run::try_run_multi_sync(
                &cwd,
                &args.scripts,
                &args.args,
                args.env.as_deref(),
                args.parallel,
                args.continue_on_error,
                args.stream,
                args.no_cache,
                args.no_verify_deps,
                cli.json,
                active_registry,
                || {
                    lpm_runner::script::set_skip_env_validation(args.no_env_check);
                    lpm_runner::script::set_skip_verify_deps(args.no_verify_deps);
                    if cwd != invocation_dir && !cli.json {
                        crate::install_ui::phase_untrusted(&format!(
                            "Using the project at {} (nearest package.json or lpm.json).",
                            cwd.display(),
                        ));
                    }
                    Ok(())
                },
            ) {
                Ok(Some(())) => Some(Ok(())),
                Ok(None) => None,
                Err(error) => Some(Err(error)),
            }
        }
        Commands::Exec(args) => {
            lpm_runner::shell::set_strict_scrub_env(args.scrub_env);
            lpm_runner::dotenv::set_allow_missing_env(args.allow_missing_env);
            announce_stripped_inherited_env_once(cli.json);
            let cwd = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(error) => {
                    exit_with_lpm_error(&lpm_common::LpmError::Io(error), cli.json);
                }
            };
            let active_registry = cli.registry.as_deref().map(|url| url.trim_end_matches('/'));
            match commands::run::try_exec_sync(
                &cwd,
                &args.command,
                &args.args,
                args.env.as_deref(),
                args.no_env_check,
                args.no_verify_deps,
                cli.json,
                active_registry,
            ) {
                Ok(Some(())) => Some(Ok(())),
                Ok(None) => None,
                Err(error) => Some(Err(error)),
            }
        }
        Commands::RunFile(args) if !args.watch => {
            lpm_runner::shell::set_strict_scrub_env(args.scrub_env);
            lpm_runner::dotenv::set_allow_missing_env(args.allow_missing_env);
            announce_stripped_inherited_env_once(cli.json);
            let cwd = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(error) => {
                    exit_with_lpm_error(&lpm_common::LpmError::Io(error), cli.json);
                }
            };
            let active_registry = cli.registry.as_deref().map(|url| url.trim_end_matches('/'));
            match commands::run::try_run_file_sync(
                &cwd,
                &args.file,
                &args.args,
                args.env.as_deref(),
                args.no_env_check,
                args.no_verify_deps,
                args.plain_node,
                cli.json,
                active_registry,
            ) {
                Ok(Some(())) => Some(Ok(())),
                Ok(None) => None,
                Err(error) => Some(Err(error)),
            }
        }
        Commands::External(args) => {
            lpm_runner::shell::set_strict_scrub_env(false);
            announce_stripped_inherited_env_once(cli.json);
            let cwd = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(error) => {
                    exit_with_lpm_error(&lpm_common::LpmError::Io(error), cli.json);
                }
            };
            let active_registry = cli.registry.as_deref().map(|url| url.trim_end_matches('/'));
            match commands::run::try_run_external_shortcut_sync(
                &cwd,
                args,
                cli.json,
                active_registry,
            ) {
                Ok(Some(())) => Some(Ok(())),
                Ok(None) => None,
                Err(error) => Some(Err(error)),
            }
        }
        Commands::Lint(args) => {
            let cwd = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(error) => {
                    exit_with_lpm_error(&lpm_common::LpmError::Io(error), cli.json);
                }
            };
            tool_pin_validation::warn_unsupported_tool_pins_once(&cwd);
            match commands::tools::try_lint_sync(&cwd, &args.args, cli.json) {
                Ok(Some(())) => Some(Ok(())),
                Ok(None) => None,
                Err(error) => Some(Err(error)),
            }
        }
        Commands::Fmt(args) => {
            let cwd = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(error) => {
                    exit_with_lpm_error(&lpm_common::LpmError::Io(error), cli.json);
                }
            };
            tool_pin_validation::warn_unsupported_tool_pins_once(&cwd);
            match commands::tools::try_fmt_sync(
                &cwd,
                &args.args,
                args.check,
                args.use_oxfmt_defaults,
                cli.json,
            ) {
                Ok(Some(())) => Some(Ok(())),
                Ok(None) => None,
                Err(error) => Some(Err(error)),
            }
        }
        Commands::Check(args) => {
            let cwd = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(error) => {
                    exit_with_lpm_error(&lpm_common::LpmError::Io(error), cli.json);
                }
            };
            tool_pin_validation::warn_unsupported_tool_pins_once(&cwd);
            let mut forwarded = args.args.clone();
            if args.incremental
                && !forwarded
                    .iter()
                    .any(|a| matches!(a.as_str(), "-i" | "--incremental"))
            {
                forwarded.push("--incremental".to_string());
            }
            match commands::check::try_check_sync(&cwd, &forwarded, args.engine, cli.json) {
                Ok(Some(())) => Some(Ok(())),
                Ok(None) => None,
                Err(error) => Some(Err(error)),
            }
        }
        Commands::Bundle(args) => {
            let cwd = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(error) => {
                    exit_with_lpm_error(&lpm_common::LpmError::Io(error), cli.json);
                }
            };
            tool_pin_validation::warn_unsupported_tool_pins_once(&cwd);
            let options = commands::bundle::BundleOptions {
                entry: args.entry.clone(),
                out_dir: args.out_dir.clone(),
                config: args.config.clone(),
                format: args.format,
                platform: args.platform,
                minify: args.minify,
                sourcemap: args.sourcemap,
                args: args.args.clone(),
            };
            match commands::bundle::try_bundle_sync(&cwd, &options, cli.json) {
                Ok(Some(())) => Some(Ok(())),
                Ok(None) => None,
                Err(error) => Some(Err(error)),
            }
        }
        Commands::Pack(args) => {
            let cwd = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(error) => {
                    exit_with_lpm_error(&lpm_common::LpmError::Io(error), cli.json);
                }
            };
            let options = commands::pack::PackOptions {
                entry: args.entry.clone(),
                out_dir: args.out_dir.clone(),
                config: args.config.clone(),
                tsconfig: args.tsconfig.clone(),
                target: args.target.clone(),
                format: args.format,
                platform: args.platform,
                dts: args.dts,
                minify: args.minify,
                sourcemap: args.sourcemap,
                args: args.args.clone(),
            };
            Some(commands::pack::pack_sync(&cwd, &options, cli.json))
        }
        Commands::Test(args) => {
            lpm_runner::shell::set_strict_scrub_env(args.scrub_env);
            announce_stripped_inherited_env_once(cli.json);
            let cwd = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(error) => {
                    exit_with_lpm_error(&lpm_common::LpmError::Io(error), cli.json);
                }
            };
            let active_registry = cli.registry.as_deref().map(|url| url.trim_end_matches('/'));
            match commands::tools::try_single_test_or_bench_sync(
                &cwd,
                "test",
                &args.args,
                args.no_verify_deps,
                cli.json,
                active_registry,
            ) {
                Ok(Some(())) => Some(Ok(())),
                Ok(None) => None,
                Err(error) => Some(Err(error)),
            }
        }
        Commands::Bench(args) => {
            lpm_runner::shell::set_strict_scrub_env(args.scrub_env);
            announce_stripped_inherited_env_once(cli.json);
            let cwd = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(error) => {
                    exit_with_lpm_error(&lpm_common::LpmError::Io(error), cli.json);
                }
            };
            let active_registry = cli.registry.as_deref().map(|url| url.trim_end_matches('/'));
            match commands::tools::try_single_test_or_bench_sync(
                &cwd,
                "bench",
                &args.args,
                args.no_verify_deps,
                cli.json,
                active_registry,
            ) {
                Ok(Some(())) => Some(Ok(())),
                Ok(None) => None,
                Err(error) => Some(Err(error)),
            }
        }
        Commands::Outdated(args) if !args.sources => {
            let raw_cwd = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(error) => {
                    exit_with_lpm_error(&lpm_common::LpmError::Io(error), cli.json);
                }
            };
            let home = dirs::home_dir();
            let cwd = lpm_workspace::find_package_root(&raw_cwd, home.as_deref())
                .unwrap_or_else(|| raw_cwd.clone());
            // Fall back to async when running from a subdirectory so the
            // ancestor-manifest notice is never emitted twice on sync miss.
            if cwd != raw_cwd && !cli.json {
                None
            } else {
                let active_registry = cli.registry.as_deref().map(|url| url.trim_end_matches('/'));
                match commands::outdated::try_run_local_sync(
                    &cwd,
                    active_registry,
                    cli.json,
                    matches!(args.registry_only, OutdatedRegistryScope::All),
                    args.prefer_offline,
                    args.no_prefer_offline,
                    args.offline,
                ) {
                    Ok(Some(())) => Some(Ok(())),
                    Ok(None) => None,
                    Err(error) => Some(Err(error)),
                }
            }
        }
        Commands::Dedupe(args)
            if args.strategy == super::args::DedupeStrategyCli::Locked
                && (args.check || args.dry_run) =>
        {
            let raw_cwd = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(error) => {
                    exit_with_lpm_error(&lpm_common::LpmError::Io(error), cli.json);
                }
            };
            let home = dirs::home_dir();
            let cwd = lpm_workspace::find_package_root(&raw_cwd, home.as_deref())
                .unwrap_or_else(|| raw_cwd.clone());
            if cwd != raw_cwd && !cli.json {
                None
            } else {
                match commands::dedupe::try_run_check_sync(&cwd, args, cli.json) {
                    Ok(commands::dedupe::SyncDedupeCheckOutcome::Completed) => Some(Ok(())),
                    Ok(commands::dedupe::SyncDedupeCheckOutcome::Fallback(preflight)) => {
                        sync_preflight.dedupe = preflight;
                        None
                    }
                    Err(error) => Some(Err(error)),
                }
            }
        }
        Commands::Audit(args) if args.action.is_none() && !args.fix && args.secrets => {
            let raw_cwd = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(error) => {
                    exit_with_lpm_error(&lpm_common::LpmError::Io(error), cli.json);
                }
            };
            let cwd = package_root_for(&raw_cwd, cli.json);
            Some(commands::audit::run_secrets(&cwd, cli.json, args.fail_on))
        }
        Commands::Dlx(args) if !args.refresh && !cli.registry_from_cli => {
            let cwd = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(error) => {
                    exit_with_lpm_error(&lpm_common::LpmError::Io(error), cli.json);
                }
            };
            let home = lpm_common::npm_home_dir();
            let config_dir = lpm_workspace::find_package_root(&cwd, home.as_deref())
                .unwrap_or_else(|| cwd.clone());
            if let Err(error) = crate::prefer_offline_config::resolve_prefer_offline(
                &config_dir,
                args.prefer_offline,
                args.no_prefer_offline,
                false,
                None,
            ) {
                exit_with_lpm_error(&error, cli.json);
            }
            let registry_url = cli
                .registry
                .as_deref()
                .map_or(lpm_common::DEFAULT_REGISTRY_URL, |url| {
                    url.trim_end_matches('/')
                });
            let min_release_age_override = match args.min_release_age.as_deref() {
                Some(s) => match parse_cli_min_release_age(s) {
                    Ok(v) => Some(v),
                    Err(error) => exit_with_lpm_error(&error, cli.json),
                },
                None => None,
            };
            let min_release_age_exclude =
                match validate_cli_min_release_age_excludes(&args.min_release_age_exclude) {
                    Ok(v) => v,
                    Err(error) => exit_with_lpm_error(&error, cli.json),
                };
            let socket_scope = commands::install::socket_firewall::SocketScope::new();
            match commands::run::try_dlx_cached_sync(
                &cwd,
                &args.package,
                registry_url,
                cli.insecure,
                cli.token.clone(),
                commands::run::DlxOptions {
                    extra_args: &args.args,
                    refresh: args.refresh,
                    allow_new: args.allow_new,
                    strict_integrity: false,
                    min_release_age_override,
                    min_release_age_exclude: &min_release_age_exclude,
                    reserve_stdout: cli.json,
                },
                std::sync::Arc::clone(&socket_scope),
            ) {
                Ok(Some(())) => Some(Ok(())),
                Ok(None) => {
                    sync_preflight.socket_scope = Some(socket_scope);
                    None
                }
                Err(error) => Some(Err(error)),
            }
        }
        _ => None,
    };

    let Some(result) = sync_result else {
        return SyncDispatch::ContinueAsync(Box::new(cli), pending_update_check, sync_preflight);
    };

    finish_update_check(
        pending_update_check,
        cli.json,
        suppress_banner,
        allow_background_update,
    );
    if let Err(error) = &result {
        exit_with_lpm_error(error, cli.json);
    }
    SyncDispatch::Handled(Ok(()))
}

async fn async_main(
    cli: Cli,
    pending_update_check: Option<update_check::PendingUpdateCheck>,
    sync_preflight: SyncPreflight,
) -> Result<()> {
    let SyncPreflight {
        socket_scope: prewarmed_socket_scope,
        dedupe: dedupe_preflight,
    } = sync_preflight;
    let Some(command) = cli.command else {
        unreachable!("no-subcommand help exits before async dispatch");
    };

    let _timeline_export = super::install_timeline::ExportGuard;
    init_tracing_once(&command, cli.verbose);
    check_lpm_home_guard(&command, cli.json);

    // Startup gate for `LPM_PROVENANCE_ENFORCE`: an unknown value
    // (typo, stale spelling from an older release) must hard-fail
    // here rather than silently downgrading to the default `Deny`.
    // Otherwise an operator who set `LPM_PROVENANCE_ENFORCE=warm`
    // thinking it means `warn` would get the fail-closed posture
    // they did NOT ask for, with no signal that their intent
    // didn't take effect.
    // Paths such as `/api/cli/exchange` are appended to it, and stored logins
    // are keyed without the trailing slash.
    let registry_url = cli
        .registry
        .as_deref()
        .map_or(lpm_common::DEFAULT_REGISTRY_URL, |url| {
            url.trim_end_matches('/')
        });

    let setup_ci_target = match preflight_setup_ci(
        &command,
        argv_has_setup_ci_registry_flag(std::env::args_os()),
    ) {
        Ok(target) => target,
        Err(error) => exit_with_lpm_error(&error, cli.json),
    };

    if let Err(error) = provenance_fetch::EnforceMode::validate_from_env() {
        if matches!(command, Commands::InternalSessionTunnel(_)) {
            commands::tunnel::emit_internal_tunnel_error(&error);
            exit_with_lpm_error(&lpm_common::LpmError::ExitCode(1), false);
        }
        exit_with_lpm_error(&error, cli.json);
    }

    // lazy auth. Build the SessionManager from purely local
    // state — no network calls. Refresh is deferred to the first
    // auth-required operation, handled inside `RegistryClient` request
    // methods (Step 4). The eager `try_silent_refresh` + 24h `whoami`
    // block that lived here pre-existing is gone.
    //
    let explicit_flag_token = cli.token.clone();
    let session_registry_url: std::borrow::Cow<'_, str> = match &command {
        Commands::Setup(args) => match &args.action {
            SetupAction::Ci {
                registry: Some(registry),
                ..
            } => commands::npmrc::setup_registry_service_base(registry).map_or(
                std::borrow::Cow::Borrowed(registry.as_str()),
                std::borrow::Cow::Owned,
            ),
            _ => registry_url.into(),
        },
        _ => registry_url.into(),
    };
    let session_manager =
        lpm_auth::SessionManager::new(session_registry_url.to_string(), explicit_flag_token);
    let session_manager = auth_storage_notice::attach(session_manager, cli.json);
    let session = std::sync::Arc::new(session_manager);

    commands::skills::reviews::use_registry(&session_registry_url);
    let mut client = lpm_registry::RegistryClient::new()
        .with_base_url(session_registry_url.to_string())
        .with_insecure(cli.insecure);
    #[cfg(debug_assertions)]
    let npm_transport_url = std::env::var("LPM_INTERNAL_TEST_NPM_REGISTRY_URL")
        .ok()
        .filter(|url| !url.is_empty());
    #[cfg(not(debug_assertions))]
    let npm_transport_url: Option<String> = None;

    #[cfg(debug_assertions)]
    if let Some(npm_transport_url) = npm_transport_url.as_deref() {
        client = client.with_npm_transport_url(npm_transport_url);
    }
    let cli_registry_lpm_only_notice = build_cli_registry_lpm_only_notice(
        &command,
        cli.registry_from_cli,
        session_registry_url.as_ref(),
        npm_transport_url.as_deref(),
        &client,
    );
    let install_scoped_registry_notice = if matches!(command, Commands::Dlx(_) | Commands::Add(_)) {
        if !cli.json
            && let Some(notice) = cli_registry_lpm_only_notice.as_ref()
        {
            output::warn(&notice.message);
        }
        None
    } else {
        cli_registry_lpm_only_notice
    };
    client = client.with_session(session.clone());
    if command_may_exchange_for_reads(&command) && crate::oidc::registry_read_exchange_available() {
        client = client.with_ci_read_exchange(
            crate::oidc::package_read_exchange(),
            crate::oidc::refused_reads(),
        );
    }

    // Step 3 transition bridge: until Step 4 wires posture-aware
    // dispatch through SessionManager, also seed the legacy
    // `with_token` path so existing request methods keep their bearer.
    // SessionManager is the source of truth — this branch goes away
    // once Step 4 lands.
    if let Some(bearer) = session.current_bearer_for_bridge() {
        client = client.with_token(bearer);
    }

    // run global recovery before any command that reads
    // or writes ~/.lpm/global/ state. Skipped for read-only commands
    // (`--help`, `--version`, plain project install) so path
    // construction stays side-effect-free for the common case. Idempotent
    // when no recovery is needed (empty WAL → fast no-op).
    let global_state_root = match command_needs_global_state(&command)
        .then(lpm_common::LpmRoot::from_env)
        .transpose()
    {
        Ok(root) => root,
        Err(error) => exit_with_lpm_error(&error, cli.json),
    };
    let _global_state_directories = match global_state_root
        .as_ref()
        .map(lpm_common::GlobalStateDirectories::open_or_create)
        .transpose()
    {
        Ok(dirs) => dirs,
        Err(error) => exit_with_lpm_error(&error, cli.json),
    };
    if let Some(root) = global_state_root.as_ref() {
        // one-time warning when $LPM_HOME sits on
        // NFS/SMB/CIFS — advisory locks on those filesystems are
        // famously unreliable and the install transaction's atomicity
        // guarantees degrade. Suppressed by a marker file after the
        // first emission so users in CI/enterprise environments are
        // not nagged on every invocation.
        maybe_emit_network_fs_warning(root);

        if let Err(error) = commands::global::recover_local_links(root) {
            exit_with_lpm_error(&error, cli.json);
        }
        match lpm_global::recover(root) {
            Ok(report) => {
                if !report.skipped_due_to_lock {
                    for tx in &report.reconciled {
                        match &tx.outcome {
                            lpm_global::ReconciliationOutcome::RolledForward => {
                                tracing::info!(
                                    "global recovery: rolled forward {} (tx {})",
                                    tx.package,
                                    tx.tx_id
                                );
                            }
                            lpm_global::ReconciliationOutcome::RolledBack { reason } => {
                                tracing::info!(
                                    "global recovery: rolled back {} (tx {}, reason: {})",
                                    tx.package,
                                    tx.tx_id,
                                    reason
                                );
                            }
                            lpm_global::ReconciliationOutcome::AlreadyCommitted => {
                                // Manifest was already committed but the
                                // WAL was missing the COMMIT record. We just
                                // emitted that marker, so nothing
                                // user-visible changed.
                                tracing::debug!(
                                    "global recovery: emitted missing COMMIT for already-committed {} (tx {})",
                                    tx.package,
                                    tx.tx_id
                                );
                            }
                            lpm_global::ReconciliationOutcome::NothingToDo => {
                                tracing::debug!(
                                    "global recovery: orphan tx {} cleaned up",
                                    tx.tx_id
                                );
                            }
                            lpm_global::ReconciliationOutcome::InFlight { reason } => {
                                tracing::debug!(
                                    "global recovery: skipped live tx for '{}' (tx {}, reason: {})",
                                    tx.package,
                                    tx.tx_id,
                                    reason
                                );
                            }
                            lpm_global::ReconciliationOutcome::Deferred { reason } => {
                                // Surface deferred transactions to the user;
                                // they're typically transient (Windows AV
                                // holding a file), but pending cleanup should
                                // not be silent. Also emit a structured
                                // warning on stderr so `--json` keeps a
                                // single stdout document while automation can
                                // still detect dirty global state.
                                tracing::warn!(
                                    target: "lpm_cli::global_recovery",
                                    package = %tx.package,
                                    tx_id = %tx.tx_id,
                                    reason = %reason,
                                    "global recovery deferred — re-run lpm so the next sweep can retry the cleanup",
                                );
                                output::warn(&format!(
                                    "global recovery deferred tx for '{}': {}",
                                    lpm_common::sanitize_for_terminal(&tx.package),
                                    lpm_common::sanitize_for_terminal(reason)
                                ));
                            }
                        }
                    }
                }
            }
            Err(e) => {
                // Recovery failure (most often: WAL written by newer
                // lpm) must NOT silently let the command proceed
                // against potentially stale state. Surface and abort.
                //
                // L44: in `--json` mode, route through the same
                // `{"success": false, "error", "error_code"}` envelope
                // that wraps dispatch errors below — otherwise the
                // recovery path emits a human diagnostic on stderr and
                // the JSON consumer sees an empty stdout
                // alongside a non-zero exit, breaking the
                // `--json contract` exactly when the user most needs to
                // parse the failure (corrupt / newer WAL, etc.).
                exit_with_lpm_error(&e, cli.json);
            }
        }
    }

    // Capture whether the user invoked `lpm self-update` directly so the
    // post-command "update available" banner (read from disk, printed
    // unconditionally below) can be suppressed when the just-run command
    // tells the user to "run lpm self-update" — they did, and the cooldown
    // already explained why it didn't proceed. Suppressing here keeps the
    // suppression scoped to this invocation only; the next command still
    // sees the banner.
    let is_self_update_command = matches!(command, Commands::SelfUpdate(_));
    let is_internal_session_tunnel = matches!(
        command,
        Commands::InternalSessionTunnel(_) | Commands::InternalProfileSnapshot(_)
    );
    let allow_background_update = command_allows_background_update(&command);
    let suppress_banner =
        should_suppress_update_banner(is_self_update_command) || is_internal_session_tunnel;
    let update_check = resolve_async_update_check(
        &command,
        cli.json,
        suppress_banner,
        allow_background_update,
        pending_update_check,
    );

    // Wrap the entire dispatch in an async block so every
    // `?` inside a match arm body propagates to THIS block's
    // `Result<(), LpmError>` — and from there into `result`, where the
    // top-level `--json` envelope handler renders it.
    //
    // Do NOT remove this wrap without auditing every arm body for `?`
    // operators and explicit `return Err(...)` paths — both rely on
    // returning to *this* block, not to `async_main`'s outer result.
    // The redundant per-arm wraps from the v2 sweep (Install, Login,
    // Dlx, Use, Tunnel) were flattened alongside finding A — there is
    // no remaining defense-in-depth.
    let result: Result<(), lpm_common::LpmError> =
        commands::install::scope_cli_registry_notice(install_scoped_registry_notice, async {
    match command {
        Commands::Info(args) => {
            let registry_args::InfoArgs {
                package,
                package_version,
                cwd,
            } = args;
            let cwd = resolve_command_cwd(cwd)?;
            commands::info::run(
                &client,
                &cwd,
                &package,
                package_version.as_deref(),
                cli.json,
                cli.verbose,
            )
            .await
        }
        Commands::Search(args) => {
            let registry_args::SearchArgs { query, limit, cwd } = args;
            let cwd = resolve_command_cwd(cwd)?;
            commands::search::run(&client, &cwd, &query, limit, cli.json).await
        }
        Commands::Quality(args) => {
            let client = commands::registry_reads::registry_client_for_current_directory(&client, cli.json)?;
            commands::quality::run(&client, &args.package, cli.json).await
        }
        Commands::Whoami => {
            let client = commands::registry_reads::registry_client_for_current_directory(&client, cli.json)?;
            commands::whoami::run(&client, cli.json).await
        }
        Commands::VerifyNpm => {
            let client = commands::registry_reads::registry_client_for_current_directory(&client, cli.json)?;
            commands::verify_npm::run(&client, cli.json).await
        }
        Commands::Health => {
            let client = commands::registry_reads::registry_client_for_current_directory(&client, cli.json)?;
            commands::health::run(&client, registry_url, cli.json).await
        }
        Commands::Download(args) => {
            let registry_args::DownloadArgs {
                package,
                package_version,
                output,
                allow_unverified,
            } = args;
            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            commands::download::run(
                &client,
                &cwd,
                &package,
                package_version.as_deref(),
                output.as_deref(),
                allow_unverified,
                cli.json,
            )
            .await
        }
        Commands::Fetch(args) => {
            let lifecycle_args::FetchArgs {
                platform,
            } = args;
            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            commands::fetch::run(&client, &cwd, platform, cli.json).await
        }
        Commands::Tidy(args) => {
            let lifecycle_args::TidyArgs {
                fix,
            } = args;
            let cwd = package_root_for(
                &std::env::current_dir().map_err(lpm_common::LpmError::Io)?,
                cli.json,
            );
            commands::tidy::run(&client, &cwd, fix, cli.json).await
        }
        Commands::Resolve(args) => {
            let lifecycle_args::ResolveArgs {
                packages,
                prefer_offline,
                no_prefer_offline,
                resolution_mode,
                before,
            } = args;
            let before_cutoff_nanos =
                crate::before_config::resolve_before_cutoff_nanos(before.as_deref())?;
            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            let home = lpm_common::npm_home_dir();
            let config_dir = lpm_workspace::find_package_root(&cwd, home.as_deref())
                .unwrap_or_else(|| cwd.clone());
            let eff_prefer_offline = crate::prefer_offline_config::resolve_prefer_offline(
                &config_dir,
                prefer_offline,
                no_prefer_offline,
                false,
                None,
            )?;
            let eff_resolution_mode = crate::resolution_mode_config::resolve_resolution_mode(
                &config_dir,
                None,
                None,
                resolution_mode,
                None,
            )?;
            let prefer_offline_client = eff_prefer_offline
                .then(|| client.clone_with_config().with_prefer_offline(true));
            let client = prefer_offline_client.as_ref().unwrap_or(&client);
            commands::resolve::run(
                client,
                &cwd,
                &packages,
                eff_resolution_mode,
                before_cutoff_nanos,
                cli.json,
            )
            .await
        }
        Commands::Install(args) => Box::pin(async {
            let lifecycle_args::InstallArgs {
                packages,
                recursive,
                no_recursive,
                workspace_concurrency,
                save_dev,
                omit,
                prod,
                offline,
                prefer_offline,
                no_prefer_offline,
                frozen_lockfile,
                no_frozen_lockfile,
                force,
                update,
                allow_new,
                strict_integrity,
                strict_peer_dependencies,
                no_strict_peer_dependencies,
                strict_hoist,
                no_strict_hoist,
                min_release_age,
                min_release_age_exclude,
                resolution_mode,
                before,
                ignore_provenance_drift,
                ignore_provenance_drift_all,
                unverified_provenance,
                unverified_provenance_all,
                linker,
                virtual_store,
                skills,
                no_skills,
                no_security_summary,
                timing,
                auto_build,
                no_engine_strict,
                audit_after_install,
                no_audit_after_install,
                filter,
                filter_prod,
                changed_files_ignore_pattern,
                test_pattern,
                workspace_root,
                fail_if_no_match,
                yes,
                exact,
                tilde,
                save_prefix,
                catalog,
                global,
                replace_bin,
                alias,
                policy,
                yolo,
                triage_alias,
                advisor,
                strict_sandbox,
                paranoid,
                no_sandbox,
            } = *args;
            let cli_strict_peer_dependencies =
                match (strict_peer_dependencies, no_strict_peer_dependencies) {
                    (true, false) => Some(true),
                    (false, true) => Some(false),
                    _ => None,
                };
            let cli_strict_hoist = match (strict_hoist, no_strict_hoist) {
                (true, false) => Some(true),
                (false, true) => Some(false),
                _ => None,
            };
            let cli_virtual_store = virtual_store.map(VirtualStoreCli::into_virtual_store_mode);
            if let Some(cli_linker) = linker.map(LinkerCli::into_linker_mode) {
                lpm_cli_install::linker_config::validate_linker_strict_hoist_combination(
                    cli_linker,
                    cli_strict_hoist,
                    None,
                )
                .map_err(|message| lpm_common::LpmError::Usage {
                    kind: lpm_common::UsageKind::ArgumentConflict,
                    message,
                })?;
                lpm_cli_install::linker_config::validate_linker_virtual_store_combination(
                    cli_linker,
                    cli_virtual_store,
                    None,
                )
                .map_err(|message| lpm_common::LpmError::Usage {
                    kind: lpm_common::UsageKind::ArgumentConflict,
                    message,
                })?;
            }
            let omit_policy = install_omit_policy_from_cli(&omit, prod);
            if save_dev && omit_policy.dev {
                return Err(lpm_common::LpmError::Usage {
                    kind: lpm_common::UsageKind::ArgumentConflict,
                    message: "`-D` / `--save-dev` cannot be combined with `--prod`, \
                              `--production`, or `--omit dev`; a dev-only add would be \
                              omitted from node_modules before it can be finalized."
                        .into(),
                });
            }
            let before_cutoff_nanos =
                crate::before_config::resolve_before_cutoff_nanos(before.as_deref())?;

            // Route `lpm install --global` / `-g` to the persistent
            // IsolatedInstall pipeline. Supports fresh install, upgrade,
            // and collision resolution. The pipeline takes care of the
            // three-phase tx (Intent + slow install +
            // commit) and the recovery hook above already handled
            // any prior crashed install for this command's package.
            if global {
                debug_assert!(
                    !packages.is_empty(),
                    "the parser requires a package spec with `--global`"
                );
                let [package] = packages.as_slice() else {
                    return Err(lpm_common::LpmError::Usage {
                        kind: lpm_common::UsageKind::TooManyValues,
                        message: format!(
                            "`lpm install --global` accepts a single package per invocation \
                             (got {}). Run it once per package, or use \
                             `lpm global update` for multi-package upgrades.",
                            packages.len()
                        ),
                    });
                };
                // The parser checked each `--alias` value on its own; this
                // checks them against each other and `--replace-bin`. No
                // lookup against marker commands: that happens at commit
                // time with authoritative data.
                let resolution = commands::install_global::CollisionResolution::parse_from_flags(
                    &replace_bin,
                    &alias,
                )
                .map_err(|message| lpm_common::LpmError::Usage {
                    kind: lpm_common::UsageKind::ArgumentConflict,
                    message,
                })?;
                let _ = no_security_summary;

                let mut overrides = build_install_global_overrides_with_excludes(
                    allow_new,
                    auto_build,
                    policy.as_deref(),
                    yolo,
                    triage_alias,
                    min_release_age.as_deref(),
                    min_release_age_exclude.clone(),
                    ignore_provenance_drift,
                    ignore_provenance_drift_all,
                    unverified_provenance,
                    unverified_provenance_all,
                )?;
                overrides.strict_peer_dependencies_override = cli_strict_peer_dependencies;
                overrides.no_engine_strict = no_engine_strict;
                overrides.strict_integrity = strict_integrity;
                overrides.linker_override = linker.map(LinkerCli::into_linker_mode);
                overrides.save_flags = save_spec::SaveFlags {
                    exact,
                    tilde,
                    save_prefix,
                };
                overrides.advisor_override = advisor;
                overrides.strict_sandbox = strict_sandbox || paranoid;
                overrides.no_sandbox = no_sandbox;
                overrides.no_skills = no_skills;
                overrides.before_cutoff_nanos = before_cutoff_nanos;

                let eff_prefer_offline = !force
                    && crate::prefer_offline_config::resolve_prefer_offline_global(
                        prefer_offline,
                        no_prefer_offline,
                        offline,
                        None,
                    )?;
                let prefer_offline_client = eff_prefer_offline
                    .then(|| client.clone_with_config().with_prefer_offline(true));
                let client = prefer_offline_client.as_ref().unwrap_or(&client);
                return lpm_cli_install::linker_config::scope_strict_hoist_override(
                    cli_strict_hoist,
                    lpm_cli_install::linker_config::scope_virtual_store_override(
                        cli_virtual_store,
                        crate::trust_snapshot::scope_install(commands::install_global::run(
                            client,
                            package,
                            resolution,
                            cli.json,
                            overrides,
                        )),
                    ),
                )
                .await;
            }

            let packages = save_spec::validate_cli_install_package_specs(&packages)?;

            // Token expiry warnings.
            if !cli.json {
                for warning in auth::check_token_expiry_warnings() {
                    output::warn(&lpm_common::sanitize_terminal_inline(&warning));
                }
            }
            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            // Resolve the project root before any downstream work
            // touches `package.json`. Matches the directory-discovery
            // contract of npm / pnpm / yarn / bun: if the cwd has no
            // manifest, walk up to the nearest ancestor that does and
            // treat THAT directory as the project root for this
            // invocation. When nothing is found anywhere and the user
            // is adding packages (`lpm i <pkg>` rather than bare
            // `lpm install`), create a minimal manifest in cwd so the
            // add path doesn't crash on the missing file. Bare install
            // intentionally keeps the missing-manifest error — it has
            // nothing to install against.
            let frozen_lockfile_mode = if frozen_lockfile {
                commands::install::FrozenLockfileMode::Always
            } else if no_frozen_lockfile || update {
                commands::install::FrozenLockfileMode::Never
            } else {
                commands::install::FrozenLockfileMode::Auto
            };
            debug_assert!(
                packages.is_empty() || !frozen_lockfile,
                "the parser rejects `--frozen-lockfile` with package specs"
            );
            // In CI, `Auto` refuses package specs for an install it freezes,
            // before anything is written or authorized.
            let refuses_frozen_specs = !packages.is_empty()
                && frozen_lockfile_mode == commands::install::FrozenLockfileMode::Auto
                && commands::install::install_running_in_ci();
            let may_include_swift = packages.iter().any(|p| p.starts_with("@lpm.dev/"));
            let (cwd, created_manifest) = resolve_install_project_dir(
                &cwd,
                !packages.is_empty(),
                may_include_swift,
                cli.json,
                |dir| {
                    if refuses_frozen_specs {
                        commands::install::refuse_package_specs_when_frozen(dir)?;
                    }
                    Ok(())
                },
            )?;
            // A manifest this command created changes the answer only when it
            // makes the pnpm-workspace.yaml beside it a workspace.
            if refuses_frozen_specs
                && (!created_manifest || cwd.join("pnpm-workspace.yaml").is_file())
                && let Err(error) = commands::install::refuse_package_specs_when_frozen(&cwd)
            {
                // Refused specs leave behind no manifest that this command
                // created for them.
                if created_manifest {
                    remove_created_manifest(&cwd);
                }
                return Err(error);
            }
            if created_manifest && !cli.json {
                crate::install_ui::phase_untrusted(&format!(
                    "No package.json found in {}. Created a new one.",
                    cwd.display(),
                ));
            }
            let cfg = commands::config::GlobalConfig::load_checked()?;
            let eff_prefer_offline = !force
                && !update
                && crate::prefer_offline_config::resolve_prefer_offline(
                    &cwd,
                    prefer_offline,
                    no_prefer_offline,
                    offline,
                    Some(&cfg),
                )?;
            let install_client_override = if update {
                Some(
                    client
                        .clone_with_config()
                        .with_force_revalidate_metadata(true),
                )
            } else if eff_prefer_offline {
                Some(client.clone_with_config().with_prefer_offline(true))
            } else {
                None
            };
            let client = install_client_override.as_ref().unwrap_or(&client);
            let eff_allow_new = allow_new || cfg.get_bool("allowNew").unwrap_or(false);
            let lpm_skills_preference =
                lpm_skills_config::LpmSkillsPreference::from_cli(skills, no_skills);

            // Resolve the audit-after-install precedence chain ONCE
            // before threading the resolved boolean into every install
            // entry point. Order (highest first):
            //   1. `--audit-after-install` / `--no-audit-after-install`
            //      (clap already enforced mutual exclusion)
            //   2. `LPM_AUDIT_AFTER_INSTALL` env
            //      (`1`/`true`/`yes`/`on` → on, `0`/`false`/`no`/`off`
            //      → off, anything else falls through)
            //   3. `~/.lpm/config.toml > audit-after-install`
            //   4. Default off.
            let eff_audit_after_install: bool = if audit_after_install {
                true
            } else if no_audit_after_install {
                false
            } else if let Ok(env_val) = std::env::var("LPM_AUDIT_AFTER_INSTALL") {
                crate::commands::config::parse_env_bool(&env_val)
                    .unwrap_or_else(|| cfg.get_bool("audit-after-install").unwrap_or(false))
            } else {
                cfg.get_bool("audit-after-install").unwrap_or(false)
            };

            //: parse `--min-release-age=<dur>` once, at the
            // clap layer, so invalid input surfaces before any install
            // work starts. `None` means the flag was absent and the
            // resolver walks the full precedence chain inside
            // `run_with_options`.
            let min_release_age_override: Option<u64> = match min_release_age.as_deref() {
                Some(s) => Some(parse_cli_min_release_age(s)?),
                None => None,
            };
            let min_release_age_exclude =
                validate_cli_min_release_age_excludes(&min_release_age_exclude)?;

            // canonicalize
            // `--ignore-provenance-drift <pkg>` + `--ignore-provenance-drift-all`
            // into a single policy enum. Per Q2 of the kickoff,
            // `-all` supersedes the per-package list — no clap
            // mutex, just collapse internally.
            let drift_ignore_policy = provenance_fetch::DriftIgnorePolicy::from_cli(
                ignore_provenance_drift,
                ignore_provenance_drift_all,
            );

            // Canonicalize the per-package crypto opt-out flags +
            // env / config-resolved `EnforceMode` into a single
            // `VerifyPolicy`. The two axes (enforce, skip) compose
            // orthogonally — see `SkipPolicy` doc. Resolution walks
            // the full precedence chain:
            //   env LPM_PROVENANCE_ENFORCE
            //     → config [sigstore].verify in ~/.lpm/config.toml
            //       → default Deny.
            let (verify_policy, verify_source) = provenance_fetch::VerifyPolicy::resolve_from_chain(
                unverified_provenance,
                unverified_provenance_all,
                std::env::var("LPM_PROVENANCE_ENFORCE").ok().as_deref(),
                || cfg.get_sigstore_verify(),
            );
            // Loud-when-degraded: emit one heads-up per install run
            // when the resolved mode is not `Deny`. The hint names
            // the source (env / config / default) and the re-enable
            // command so an operator who flipped the knob once and
            // forgot doesn't fly blind. Tracing always fires so
            // structured-log consumers (JSON-mode pipelines, log
            // forwarders) capture the posture-degrade independent of
            // stderr; stderr `output::warn` is suppressed under
            // `--json` because the per-package envelope is the
            // canonical signal there.
            if !matches!(verify_policy.enforce, provenance_fetch::EnforceMode::Deny) {
                let mode_label = match verify_policy.enforce {
                    provenance_fetch::EnforceMode::Warn => "warn",
                    provenance_fetch::EnforceMode::Off => "off",
                    provenance_fetch::EnforceMode::Deny => unreachable!("guarded above"),
                };
                tracing::warn!(
                    target = "lpm::provenance",
                    enforce_mode = mode_label,
                    source = ?verify_source,
                    "sigstore verification posture is degraded for this install run",
                );
                if !cli.json {
                    output::warn(&format!(
                        "Sigstore provenance verification posture: {} (source: {}). \
                         Provenance attestations will {} be cryptographically verified \
                         for this install. To re-enable fail-closed: {}.",
                        mode_label,
                        match verify_source {
                            provenance_fetch::EnforceModeSource::Env =>
                                "LPM_PROVENANCE_ENFORCE env",
                            provenance_fetch::EnforceModeSource::Config =>
                                "[sigstore] verify in ~/.lpm/config.toml",
                            provenance_fetch::EnforceModeSource::Default => "default",
                        },
                        if matches!(verify_policy.enforce, provenance_fetch::EnforceMode::Off) {
                            "NOT"
                        } else {
                            "be checked but rejections will only log, not block —"
                        },
                        verify_source.re_enable_hint(),
                    ));
                }
            }

            // Resolve the effective script-policy through the precedence
            // chain (CLI > package.json > global > default). Clap
            // enforces mutual exclusion between the three flags, so
            // `collapse_policy_flags` only needs to validate the
            // `--policy` string payload.
            //
            // Loading the config here (rather than inside
            // `resolve_script_policy`) rejects malformed lifecycle controls.
            let script_policy_cfg =
                script_policy_config::ScriptPolicyConfig::try_from_package_json(&cwd)?;
            // preserve the collapsed CLI override
            // separately so we can forward it to install entry points
            // that re-resolve against a workspace member's config.
            // `effective_script_policy` below is the CWD-level view
            // used for logging; each install target resolves its own.
            let cli_script_policy_override =
                cli_script_policy_override(policy.as_deref(), yolo, triage_alias)?;
            let effective_script_policy =
                script_policy_config::resolve_script_policy_with_security(
                    &cwd,
                    cli_script_policy_override,
                    &script_policy_cfg,
                    cli.json,
                )?;
            tracing::debug!(
                "lpm install: effective script-policy = {}",
                effective_script_policy.as_str()
            );


            // clap already enforces mutual exclusion between `--exact`,
            // `--tilde`, and `--save-prefix`, so at most one of these is set.
            let save_flags = save_spec::SaveFlags {
                exact,
                tilde,
                save_prefix,
            };

            let add_options = commands::install::AddInstallOptions {
                strict_integrity,
                linker_override: linker.map(LinkerCli::into_linker_mode),
                no_security_summary: no_security_summary
                    || cfg.get_bool("noSecuritySummary").unwrap_or(false),
                auto_build: auto_build || cfg.get_bool("autoBuild").unwrap_or(false),
                resolution_mode_override: resolution_mode,
                before_cutoff_nanos,
            };

            let installed = lpm_cli_install::linker_config::scope_linker_override(
                add_options.linker_override,
                lpm_cli_install::linker_config::scope_strict_hoist_override(
                    cli_strict_hoist,
                    lpm_cli_install::linker_config::scope_virtual_store_override(
                        cli_virtual_store,
                        async {
                    if packages.is_empty() {
                if !cwd.join("package.json").exists() {
                    return Err(lpm_common::LpmError::NotFound(format!(
                        "no package.json found in {} or above. Change to your project folder or run `lpm init`.",
                        cwd.display()
                    )));
                }
                let manifest_declares_workspaces = match lpm_workspace::read_package_json(
                    &cwd.join("package.json"),
                )
                .map_err(|error| {
                    lpm_common::LpmError::PackageJson(format!(
                        "failed to read package.json while detecting workspace install mode: {error}"
                    ))
                })?
                .workspaces
                {
                    Some(lpm_workspace::WorkspacesConfig::Globs(globs)) => !globs.is_empty(),
                    Some(lpm_workspace::WorkspacesConfig::Object { packages }) => {
                        !packages.is_empty()
                    }
                    None => false,
                };
                let pnpm_workspace_active = install_state::pnpm_workspace_declares_packages(&cwd)
                    && match lpm_workspace::find_workspace_root(&cwd) {
                        Ok(Some(root)) => {
                            lpm_workspace::is_same_directory(&root, &cwd)
                                || lpm_workspace::workspace_declares_member(&root, &cwd)
                                    .unwrap_or(false)
                        }
                        Ok(None) => false,
                        Err(_) => true,
                    };
                let recursive_install = recursive
                    || (!no_recursive && (manifest_declares_workspaces || pnpm_workspace_active));

                debug_assert!(
                    catalog.is_none(),
                    "the parser requires package specs with `--catalog`"
                );
                let selects_members = !filter.is_empty()
                    || !filter_prod.is_empty()
                    || !changed_files_ignore_pattern.is_empty()
                    || !test_pattern.is_empty()
                    || fail_if_no_match;
                if workspace_root || (no_recursive && selects_members) {
                    Err(lpm_common::LpmError::Usage {
                        kind: lpm_common::UsageKind::MissingRequiredArgument,
                        message: "`--filter`, `--filter-prod`, `--changed-files-ignore-pattern`, \
                                  `--test-pattern`, and `--fail-if-no-match` require `--recursive` \
                                  when refreshing from package.json. `-w` only applies when adding \
                                  packages."
                            .into(),
                    })
                } else if !recursive_install && selects_members {
                    // Whether a refresh is recursive depends on the project:
                    // only one that declares workspaces refreshes them all.
                    Err(lpm_common::LpmError::Workspace(
                        "`--filter`, `--filter-prod`, `--changed-files-ignore-pattern`, \
                         `--test-pattern`, and `--fail-if-no-match` require `--recursive` \
                         when refreshing from a package.json that declares no workspaces."
                            .into(),
                    ))
                } else {
                    let eff_no_sec =
                        no_security_summary || cfg.get_bool("noSecuritySummary").unwrap_or(false);
                    let eff_timing = timing;
                    let eff_auto_build = auto_build || cfg.get_bool("autoBuild").unwrap_or(false);
                    // Top-level dispatch passes ONLY the CLI flag through;
                    // `~/.lpm/config.toml > linker`, `LPM_LINKER`, and
                    // `package.json > lpm > linker` are resolved inside the
                    // install pipeline so every internal caller (add /
                    // upgrade / dev / migrate / deploy / dlx / -g / global
                    // update / doctor) gets the same precedence chain
                    // without each call site re-implementing it.
                    let cli_linker = linker.map(LinkerCli::into_linker_mode);

                    if recursive_install {
                        Box::pin(commands::install::run_recursive_workspace_install(
                            client,
                            &cwd,
                            &filter,
                            &filter_prod,
                            &changed_files_ignore_pattern,
                            &test_pattern,
                            fail_if_no_match,
                            commands::install::RecursiveInstallOptions {
                                json_output: cli.json,
                                emit_summary: true,
                                offline,
                                frozen_lockfile: frozen_lockfile_mode,
                                force,
                                allow_new: eff_allow_new,
                                strict_integrity,
                                no_engine_strict,
                                strict_peer_dependencies_override:
                                    cli_strict_peer_dependencies,
                                linker_override: cli_linker,
                                lpm_skills_preference,
                                no_security_summary: eff_no_sec,
                                auto_build: eff_auto_build,
                                script_policy_override: cli_script_policy_override,
                                advisor_override: advisor.clone(),
                                min_release_age_override,
                                min_release_age_exclude,
                                resolution_mode_override: resolution_mode,
                                drift_ignore_policy,
                                verify_policy,
                                omit_policy,
                                strict_sandbox: strict_sandbox || paranoid,
                                no_sandbox,
                                verbose: cli.verbose,
                                audit_after_install: eff_audit_after_install,
                                timing: eff_timing,
                                workspace_concurrency,
                                firewall_bypass_report: None,
                                skip_root_lifecycle: false,
                                dedupe_options: update
                                    .then(commands::install::DedupeInstallOptions::for_update),
                                before_cutoff_nanos,
                                respect_focus: filter.is_empty() && filter_prod.is_empty(),
                                suppress_phantom_warning: false,
                            },
                        ))
                        .await
                        .and_then(|completion| {
                    completion.into_result(lpm_common::PoolAttributionRetry::ProjectInstall)
                })
                    } else {
                        // A non-recursive `lpm install` inside an unfocused workspace
                        // member must respect worktree focus rather than writing a
                        // partial lockfile or materializing excluded members.
                        crate::workspace_focus::check_project_dir_within_focus(&cwd)?;
                        // A frozen install that can't keep lpm.lock fails
                        // before pnpm:devPreinstall, as a recursive one does.
                        let root_lifecycle =
                            commands::root_lifecycle::RootProjectLifecycle::load(&cwd)?
                                .with_no_engine_strict(no_engine_strict);
                        commands::install::validate_frozen_member_install(
                            &cwd,
                            commands::install::FrozenPreflight {
                                frozen_lockfile: frozen_lockfile_mode,
                                omit_policy,
                                force,
                                dev_preinstall_follows: root_lifecycle.has_dev_preinstall(),
                                resolution_mode_override: resolution_mode,
                            },
                        )
                        .await?;
                        root_lifecycle.run_before_install(&cwd, cli.json)?;
                        if root_lifecycle.has_dev_preinstall() {
                            // It may have changed the manifest: check again.
                            commands::install::forget_frozen_member_preflight(&cwd);
                        }

                        commands::install::with_deferred_report(async {
                        let completion = if update {
                            let lpm_root = lpm_common::LpmRoot::from_env()?;
                            commands::install::run_with_options_with_lpm_root(
                                client,
                                &cwd,
                                cli.json,
                                offline,
                                frozen_lockfile_mode,
                                force,
                                eff_allow_new,
                                strict_integrity,
                                no_engine_strict,
                                cli_strict_peer_dependencies,
                                cli_linker,
                                lpm_skills_preference,
                                eff_no_sec,
                                eff_auto_build,
                                None,
                                None,
                                None,
                                cli_script_policy_override,
                                advisor.clone(),
                                min_release_age_override,
                                &min_release_age_exclude,
                                drift_ignore_policy,
                                verify_policy,
                                omit_policy,
                                strict_sandbox || paranoid,
                                no_sandbox,
                                cli.verbose,
                                eff_audit_after_install,
                                eff_timing,
                                &[],
                                true,
                                false,
                                Some(commands::install::InstallCallerContext {
                                    route_table: None,
                                    policy_project_dir: None,
                                    expected_root: None,
                                    integrity_source: commands::install::IntegritySource::Detect,
                                    firewall_bypass_root: None,
                                    firewall_bypass_report: None,
                                    manifest_finalizer: None,
                                    skip_root_lifecycle: false,
                                    dedupe_options: Some(
                                        commands::install::DedupeInstallOptions::for_update(),
                                    ),
                                    resolution_mode_override: resolution_mode,
                                    before_cutoff_nanos,
                                    extra_declared_deps: Vec::new(),
                                    suppress_phantom_warning: false,
                                    trusted_dependencies_override: None,
                                    allow_unused_patch_selectors: std::collections::HashSet::new(),
                                    dedupe_identical_overlapping_range_patches: false,
                                }),
                                lpm_root,
                            )
                            .await?
                        } else {
                            commands::install::run_with_options(
                                client,
                                &cwd,
                                cli.json,
                                offline,
                                frozen_lockfile_mode,
                                force,
                                eff_allow_new,
                                strict_integrity,
                                no_engine_strict,
                                cli_strict_peer_dependencies,
                                cli_linker,
                                lpm_skills_preference,
                                eff_no_sec,
                                eff_auto_build,
                                None,
                                None,
                                None,
                                cli_script_policy_override,
                                advisor.clone(),
                                min_release_age_override,
                                &min_release_age_exclude,
                                drift_ignore_policy,
                                verify_policy,
                                omit_policy,
                                strict_sandbox || paranoid,
                                no_sandbox,
                                cli.verbose,
                                eff_audit_after_install,
                                eff_timing,
                                &[],
                                resolution_mode,
                                before_cutoff_nanos,
                            )
                            .await?
                        };

                        commands::root_lifecycle::RootProjectLifecycle::load(&cwd)?
                            .with_no_engine_strict(no_engine_strict)
                            .run_after_successful_install(&cwd, cli.json)?;
                        Ok(completion)
                        }).await
                    }
                }
            } else {
                if filter.is_empty() && filter_prod.is_empty() && !workspace_root {
                    crate::workspace_focus::check_project_dir_within_focus(&cwd)?;
                }
                commands::install::run_install_filtered_add(
                    client,
                    &cwd,
                    &packages,
                    save_dev,
                    &filter,
                    &filter_prod,
                    &changed_files_ignore_pattern,
                    &test_pattern,
                    workspace_root,
                    fail_if_no_match,
                    yes,
                    cli.json,
                    eff_allow_new,
                    force,
                    save_flags,
                    catalog.as_deref(),
                    cli_script_policy_override,
                    advisor.clone(),
                    min_release_age_override,
                    &min_release_age_exclude,
                    drift_ignore_policy,
                    verify_policy,
                    cli_strict_peer_dependencies,
                    no_engine_strict,
                    omit_policy,
                    strict_sandbox || paranoid,
                    no_sandbox,
                    cli.verbose,
                    eff_audit_after_install,
                    timing,
                    lpm_skills_preference,
                    add_options,
                )
                .await
                }
            })))
            .await;
            if installed.is_err() && created_manifest {
                remove_created_manifest(&cwd);
            }
            installed?;
            // Refreshes listed scripts run inside the install left to it.
            commands::run::refresh_left_by_installs(client, &cwd, cli.json).await
        }).await,
        Commands::Uninstall(args) => Box::pin(async {
            let lifecycle_args::UninstallArgs {
                packages,
                filter,
                filter_prod,
                changed_files_ignore_pattern,
                test_pattern,
                workspace_root,
                fail_if_no_match,
                yes,
                no_frozen_lockfile,
                global,
            } = *args;
            // `lpm uninstall -g <pkg>` routes to the
            // global uninstall pipeline. Project flags are mutually
            // exclusive with -g — no `--filter` / `-w` /
            // `--fail-if-no-match` for global ops since there's no
            // workspace dimension. Equivalent to
            // `lpm global remove <pkg>` (both paths share one impl).
            if global {
                debug_assert!(
                    !packages.is_empty(),
                    "the parser requires a package spec with `--global`"
                );
                if let [package] = packages.as_slice() {
                    commands::uninstall_global::run(package, cli.json).await
                } else {
                    Err(lpm_common::LpmError::Usage {
                        kind: lpm_common::UsageKind::TooManyValues,
                        message: format!(
                            "`lpm uninstall --global` accepts a single package per invocation \
                             (got {}). Run it once per package.",
                            packages.len()
                        ),
                    })
                }
            } else {
                let raw_cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
                let may_include_swift = packages.iter().any(|p| p.starts_with("@lpm.dev/"));
                let cwd = if may_include_swift {
                    uninstall_project_root_for(&raw_cwd, cli.json)
                } else {
                    package_root_for(&raw_cwd, cli.json)
                };
                if !no_frozen_lockfile && commands::install::install_running_in_ci()
                    && commands::install::package_changes_frozen(&cwd)? {
                    return Err(lpm_common::LpmError::Lockfile(
                        "CI freezes the lockfile. Run `lpm uninstall` locally and commit the changes, or pass --no-frozen-lockfile to allow removal in CI.".into()
                    ));
                }
                if filter.is_empty() && filter_prod.is_empty() && !workspace_root {
                    crate::workspace_focus::check_project_dir_within_focus(&cwd)?;
                }
                commands::uninstall::run(
                    &client,
                    &cwd,
                    &packages,
                    &filter,
                    &filter_prod,
                    &changed_files_ignore_pattern,
                    &test_pattern,
                    workspace_root,
                    fail_if_no_match,
                    yes,
                    cli.json,
                )
                .await
            }
        }).await,
        Commands::Add(args) => Box::pin(async {
            let lifecycle_args::AddArgs {
                packages,
                path,
                yes,
                force,
                update,
                ours,
                theirs,
                dry_run,
                no_install_deps,
                skills,
                no_skills,
                shadcn,
                from,
                allow_registry_env,
                alias,
                target,
                no_engine_strict,
            } = *args;
            // Token expiry warnings.
            if !cli.json {
                for warning in auth::check_token_expiry_warnings() {
                    output::warn(&lpm_common::sanitize_terminal_inline(&warning));
                }
            }
            let invocation_dir = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            let cwd = package_root_for(&invocation_dir, cli.json);
            let path = path
                .map(|path| project_relative_path(&invocation_dir, &cwd, std::path::Path::new(&path)));
            let skills = lpm_skills_config::LpmSkillsPreference::from_cli(skills, no_skills);
            let source_origin = if shadcn {
                commands::add::AddSourceOrigin::Shadcn
            } else {
                from
            };
            let update_options = commands::add::AddUpdateOptions {
                enabled: update,
                strategy: if ours {
                    commands::add::MergeStrategy::Ours
                } else if theirs {
                    commands::add::MergeStrategy::Theirs
                } else {
                    commands::add::MergeStrategy::Markers
                },
            };
            commands::add::run(
                &client,
                &cwd,
                &packages,
                path.as_deref(),
                yes,
                cli.json,
                force,
                dry_run,
                no_install_deps,
                skills,
                no_engine_strict,
                source_origin,
                &allow_registry_env,
                alias.as_deref(),
                target.as_deref(),
                update_options,
            )
            .await
        }).await,
        Commands::Publish(args) => Box::pin(async {
            let registry_args::PublishArgs {
                dry_run,
                check,
                wait,
                wait_timeout,
                otp,
                yes,
                ignore_scripts,
                provenance,
                min_score,
                allow_secrets,
                allow_ts_exports,
                npm,
                lpm,
                github,
                gitlab,
                publish_registry,
                access,
                no_provenance,
                provenance_file,
            } = *args;
            if !cli.json
                && cli.token.is_some()
                && (npm || github || gitlab || publish_registry.is_some())
            {
                output::warn(
                    "global --token only authenticates with the LPM registry and is ignored for npm/custom publish targets; use `lpm login --login-registry <url> --token <token>` or NPM_TOKEN instead",
                );
            }
            // Token expiry warnings.
            if !cli.json {
                for warning in auth::check_token_expiry_warnings() {
                    output::warn(&lpm_common::sanitize_terminal_inline(&warning));
                }
            }
            let invocation_dir = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            let cwd = package_root_for(&invocation_dir, cli.json);
            let provenance_file = provenance_file.map(|path| {
                project_relative_path(&invocation_dir, &cwd, &path)
            });

            // `--check` validates locally and sends nothing.
            let configured_client;
            let client = if check {
                &client
            } else {
                configured_client = commands::registry_reads::registry_client_for_directory(
                    &client,
                    &cwd,
                    commands::registry_reads::RegistryReads::NONE,
                    cli.json,
                )?;
                &configured_client
            };
            // OIDC auto-exchange happens inside publish::run after package.json
            // is parsed — the origin requires `package` for `scope=publish`.
            commands::publish::run(
                client,
                &cwd,
                dry_run,
                check,
                wait,
                wait_timeout,
                otp.as_deref(),
                yes,
                ignore_scripts,
                cli.json,
                min_score,
                allow_secrets,
                allow_ts_exports,
                npm,
                lpm,
                github,
                gitlab,
                publish_registry.as_deref(),
                access.as_deref(),
                provenance,
                no_provenance,
                provenance_file.as_deref(),
            )
            .await
        }).await,
        Commands::Version(args) => {
            let registry_args::VersionArgs {
                bump,
                abort,
                dry_run,
                no_git_tag_version,
                tag_prefix,
                message,
            } = args;
            let cwd = package_root_for(
                &std::env::current_dir().map_err(lpm_common::LpmError::Io)?,
                cli.json,
            );
            if abort {
                return commands::version::abort(&cwd, cli.json);
            }
            let bump = bump.ok_or_else(|| {
                lpm_common::LpmError::Config(
                    "missing version bump argument (or pass --abort to clear a pending transaction)"
                        .into(),
                )
            })?;
            let message = commands::version::default_message(message);
            commands::version::run(
                &cwd,
                &bump,
                dry_run,
                cli.json,
                !no_git_tag_version,
                &tag_prefix,
                &message,
            )
        }
        Commands::Release(args) => Box::pin(async {
            let release_args::ReleaseArgs { command } = *args;
            let invocation_dir = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            let cwd = package_root_for(&invocation_dir, cli.json);
            match command {
                ReleaseCommands::Plan { selection, bump } => {
                    let selection = release_selection(selection);
                    commands::release::plan(&cwd, &selection, bump.as_ref(), cli.json)
                }
                ReleaseCommands::Apply {
                    selection,
                    bump,
                    dry_run,
                } => {
                    let selection = release_selection(selection);
                    commands::release::apply(&cwd, &selection, bump.as_ref(), dry_run, cli.json)
                }
                ReleaseCommands::Publish {
                    selection,
                    dry_run,
                    yes,
                    ignore_scripts,
                    otp,
                    min_score,
                    allow_secrets,
                    allow_ts_exports,
                    npm,
                    lpm,
                    github,
                    gitlab,
                    publish_registry,
                    provenance,
                    no_provenance,
                    provenance_file,
                } => {
                    if !cli.json {
                        if cli.token.is_some()
                            && (npm || github || gitlab || publish_registry.is_some())
                        {
                            output::warn(
                                "global --token only authenticates with the LPM registry and is ignored for npm/custom publish targets; use `lpm login --login-registry <url> --token <token>` or NPM_TOKEN instead",
                            );
                        }
                        for warning in auth::check_token_expiry_warnings() {
                            output::warn(&lpm_common::sanitize_terminal_inline(&warning));
                        }
                    }
                    let provenance_file = provenance_file
                        .map(|path| project_relative_path(&invocation_dir, &cwd, &path));
                    let selection = release_selection(selection);
                    let options = commands::release::ReleasePublishOptions {
                        dry_run,
                        yes,
                        ignore_scripts,
                        otp,
                        min_score,
                        allow_secrets,
                        allow_ts_exports,
                        npm,
                        lpm,
                        github,
                        gitlab,
                        publish_registry,
                        provenance,
                        no_provenance,
                        provenance_file,
                    };
                    let client = commands::registry_reads::registry_client_for_directory(
                        &client,
                        &cwd,
                        commands::registry_reads::RegistryReads::NONE,
                        cli.json,
                    )?;
                    commands::release::publish(&client, &cwd, &selection, &options, cli.json).await
                }
            }
        }).await,
        Commands::Stage(args) => Box::pin(async {
            let registry_args::StageArgs { command } = *args;
            if argv_has_global_registry_flag(std::env::args_os()) {
                return Err(lpm_common::LpmError::Usage {
                    kind: lpm_common::UsageKind::ArgumentConflict,
                    message: "`lpm stage` uses npm registries; use --npm-registry instead of global --registry.".into(),
                });
            }
            if !cli.json {
                if cli.token.is_some() {
                    output::warn(
                        "global --token only authenticates with the LPM registry and is ignored for `lpm stage`; use `lpm login --login-registry <url> --token <token>` or NPM_TOKEN instead",
                    );
                }
                for warning in auth::check_token_expiry_warnings() {
                    output::warn(&lpm_common::sanitize_terminal_inline(&warning));
                }
            }
            let invocation_dir = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            let cwd = package_root_for(&invocation_dir, cli.json);
            let tls = commands::registry_reads::registry_client_for_directory(
                &client,
                &cwd,
                commands::registry_reads::RegistryReads::NONE,
                cli.json,
            )?;
            match command {
                StageCommands::Publish {
                    tag,
                    access,
                    dry_run,
                    provenance,
                    no_provenance,
                    provenance_file,
                    min_score,
                    allow_secrets,
                    allow_ts_exports,
                    yes,
                    ignore_scripts,
                    npm_registry,
                } => {
                    let provenance_file = provenance_file.map(|path| {
                        project_relative_path(&invocation_dir, &cwd, &path)
                    });
                    commands::stage::publish_current_project(
                        &tls,
                        &cwd,
                        commands::stage::StagePublishOptions {
                            tag: tag.as_deref(),
                            access: access.as_deref(),
                            dry_run,
                            provenance,
                            no_provenance,
                            provenance_file: provenance_file.as_deref(),
                            min_score,
                            allow_secrets,
                            allow_ts_exports,
                            yes,
                            ignore_scripts,
                            npm_registry: npm_registry.as_deref(),
                            json_output: cli.json,
                        },
                    )
                    .await
                }
                StageCommands::List {
                    package,
                    npm_registry,
                } => {
                    commands::stage::list(
                        &tls,
                        &cwd,
                        package.as_deref(),
                        npm_registry.as_deref(),
                        cli.json,
                    )
                    .await
                }
                StageCommands::View {
                    stage_id,
                    npm_registry,
                } => {
                    commands::stage::view(
                        &tls,
                        &cwd,
                        &stage_id,
                        npm_registry.as_deref(),
                        cli.json,
                    )
                    .await
                }
                StageCommands::Approve {
                    stage_id,
                    otp,
                    npm_registry,
                } => {
                    commands::stage::approve(
                        &tls,
                        &cwd,
                        &stage_id,
                        otp.as_deref(),
                        npm_registry.as_deref(),
                        cli.json,
                        false,
                    )
                    .await
                }
                StageCommands::Reject {
                    stage_id,
                    otp,
                    npm_registry,
                } => {
                    commands::stage::reject(
                        &tls,
                        &cwd,
                        &stage_id,
                        otp.as_deref(),
                        npm_registry.as_deref(),
                        cli.json,
                        false,
                    )
                    .await
                }
                StageCommands::Download {
                    stage_id,
                    npm_registry,
                } => {
                    commands::stage::download(
                        &tls,
                        &cwd,
                        &stage_id,
                        npm_registry.as_deref(),
                        cli.json,
                    )
                    .await
                }
            }
        }).await,
        Commands::Login(args) => {
            let registry_args::LoginArgs {
                npm,
                github,
                gitlab,
                login_registry,
                socket,
                vercel,
                save_env_token,
            } = args;
            let token = cli.token.clone();
            if socket {
                commands::third_party_login::run_socket(token, cli.json).await
            } else if vercel {
                commands::third_party_login::run_vercel(token, cli.json).await
            } else if npm {
                commands::third_party_login::run_npm(&client, token, cli.json).await
            } else if github {
                commands::third_party_login::run_github(token, save_env_token, cli.json)
            } else if gitlab {
                commands::third_party_login::run_gitlab(token, save_env_token, cli.json)
            } else if let Some(url) = &login_registry {
                commands::third_party_login::run_custom(url, token, cli.json)
            } else {
                // Standard LPM login (browser flow)
                let registry = cli
                    .registry
                    .as_deref()
                    .unwrap_or(lpm_common::DEFAULT_REGISTRY_URL);
                let client = commands::registry_reads::registry_client_for_current_directory(&client, cli.json)?;
                commands::login::run(&client, registry, cli.json).await
            }
        }
        Commands::Logout(args) => {
            let registry_args::LogoutArgs {
                revoke,
                npm,
                github,
                gitlab,
                socket,
                vercel,
                all,
                logout_registry,
            } = args;
            let has_specific =
                npm || github || gitlab || socket || vercel || logout_registry.is_some();
            if revoke && has_specific && !all {
                return Err(lpm_common::LpmError::Usage {
                    kind: lpm_common::UsageKind::ArgumentConflict,
                    message: "--revoke can only be used for the LPM.dev session; use `lpm logout --revoke` or `lpm logout --all --revoke`"
                        .into(),
                });
            }

            let registry = cli
                .registry
                .as_deref()
                .unwrap_or(lpm_common::DEFAULT_REGISTRY_URL);
            let targets = commands::logout::LogoutTargets {
                clear_lpm: all || !has_specific,
                npm: all || npm,
                github: all || github,
                gitlab: all || gitlab,
                socket: all || socket,
                vercel: all || vercel,
                custom_registry: (!all).then_some(logout_registry.as_deref()).flatten(),
                all_custom_registries: all,
            };
            commands::logout::run(&client, &session, registry, revoke, cli.json, targets).await
        }
        Commands::Setup(args) => match args.action {
            SetupAction::Ci {
                target: _,
                env,
                registry: setup_registry,
                oidc,
            } => {
                let target = setup_ci_target.expect("setup CI command must pass preflight");
                let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
                match target {
                    commands::setup::CiSetupTarget::Npmrc => {
                        let effective_registry = setup_registry.as_deref().unwrap_or(registry_url);
                        let npmrc_dir = npmrc_project_dir(&cwd, cli.json);
                        let client = commands::registry_reads::registry_client_for_directory(
                            &client,
                            &cwd,
                            commands::registry_reads::RegistryReads::LPM,
                            cli.json,
                        )?;
                        commands::setup::run(
                            &client,
                            &session,
                            effective_registry,
                            &npmrc_dir,
                            cli.json,
                            oidc,
                        )
                        .await
                    }
                    commands::setup::CiSetupTarget::Workflow(platform) => {
                        commands::setup::run_ci_platform(
                            platform,
                            &project_root_for(&cwd, cli.json),
                            env.as_deref(),
                            cli.json,
                        )
                    }
                }
            }
            SetupAction::Local { days } => {
                let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
                let npmrc_dir = npmrc_project_dir(&cwd, cli.json);
                let client = commands::registry_reads::registry_client_for_directory(
                    &client,
                    &cwd,
                    commands::registry_reads::RegistryReads::LPM,
                    cli.json,
                )?;
                commands::npmrc::run(&client, &npmrc_dir, registry_url, days, cli.json).await
            }
        },
        Commands::TokenRotate(args) => {
            let client = commands::registry_reads::registry_client_for_current_directory(&client, cli.json)?;
            commands::token::run_rotate(&client, registry_url, args.otp, cli.json).await
        }
        Commands::Unpublish(args) => {
            let client = commands::registry_reads::registry_client_for_current_directory(&client, cli.json)?;
            commands::unpublish::run(
                &client,
                registry_url,
                &args.target,
                args.otp,
                args.yes,
                cli.json,
            )
            .await
        }
        Commands::Deprecate(args) => {
            let client = commands::registry_reads::registry_client_for_current_directory(&client, cli.json)?;
            commands::deprecate::run_deprecate(
                &client,
                registry_url,
                &args.target,
                &args.message,
                args.otp,
                cli.json,
            )
            .await
        }
        Commands::Undeprecate(args) => {
            let client = commands::registry_reads::registry_client_for_current_directory(&client, cli.json)?;
            commands::deprecate::run_undeprecate(
                &client,
                registry_url,
                &args.target,
                args.otp,
                cli.json,
            )
            .await
        }
        Commands::Outdated(args) => Box::pin(async {
            let lifecycle_args::OutdatedArgs {
                registry_only,
                sources,
                allow_registry_env,
                prefer_offline,
                no_prefer_offline,
                offline,
            } = args;
            let raw_cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            if sources {
                let home_canonical = dirs::home_dir().and_then(|h| h.canonicalize().ok());
                let raw_home = dirs::home_dir();
                let mut found_sources_root = None;
                for dir in raw_cwd.ancestors() {
                    if raw_home.as_deref() == Some(dir)
                        || home_canonical.as_deref().is_some_and(|hc| {
                            dir.canonicalize().ok().as_deref() == Some(hc)
                        })
                    {
                        break;
                    }
                    if dir.join("lpm-sources.json").is_file() {
                        found_sources_root = Some(dir.to_path_buf());
                        break;
                    }
                    if dir.join("package.json").is_file() {
                        break;
                    }
                }
                let cwd = found_sources_root
                    .unwrap_or_else(|| package_root_for(&raw_cwd, cli.json));
                let eff_prefer_offline = crate::prefer_offline_config::resolve_prefer_offline(
                    &cwd,
                    prefer_offline,
                    no_prefer_offline,
                    offline,
                    None,
                )?;
                let prefer_offline_client = eff_prefer_offline
                    .then(|| client.clone_with_config().with_prefer_offline(true));
                let effective_client = prefer_offline_client.as_ref().unwrap_or(&client);
                commands::outdated::run_sources(
                    effective_client,
                    &cwd,
                    &allow_registry_env,
                    cli.json,
                )
                .await
            } else {
                let cwd = package_root_for(&raw_cwd, cli.json);
                let eff_prefer_offline = crate::prefer_offline_config::resolve_prefer_offline(
                    &cwd,
                    prefer_offline,
                    no_prefer_offline,
                    offline,
                    None,
                )?;
                let prefer_offline_client = eff_prefer_offline
                    .then(|| client.clone_with_config().with_prefer_offline(true));
                let effective_client = prefer_offline_client.as_ref().unwrap_or(&client);
                commands::outdated::run(
                    effective_client,
                    &cwd,
                    cli.json,
                    matches!(registry_only, OutdatedRegistryScope::All),
                    offline,
                )
                .await
            }
        }).await,
        Commands::Upgrade(args) => Box::pin(async {
            let lifecycle_args::UpgradeArgs {
                packages,
                major,
                dry_run,
                interactive,
                yes,
                prefer_offline,
                no_prefer_offline,
                before,
            } = args;
            let before_cutoff_nanos =
                crate::before_config::resolve_before_cutoff_nanos(before.as_deref())?;
            let cwd = package_root_for(
                &std::env::current_dir().map_err(lpm_common::LpmError::Io)?,
                cli.json,
            );
            crate::workspace_focus::check_project_dir_within_focus(&cwd)?;
            let eff_prefer_offline = crate::prefer_offline_config::resolve_prefer_offline(
                &cwd,
                prefer_offline,
                no_prefer_offline,
                false,
                None,
            )?;
            let prefer_offline_client = eff_prefer_offline
                .then(|| client.clone_with_config().with_prefer_offline(true));
            let client = prefer_offline_client.as_ref().unwrap_or(&client);
            commands::upgrade::run(
                client,
                &cwd,
                &packages,
                major,
                dry_run,
                interactive,
                yes,
                before_cutoff_nanos,
                cli.json,
            )
            .await
        }).await,
        Commands::Init(args) => {
            let lifecycle_args::InitArgs {
                yes,
                lpm,
                npm,
                name,
                owner,
                no_agents,
                from_shadcn,
                force,
            } = args;
            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            let target = if lpm {
                Some(InitPackageTargetCli::Lpm)
            } else if npm {
                Some(InitPackageTargetCli::Npm)
            } else {
                None
            };
            commands::init::run(
                &client,
                &cwd,
                commands::init::InitOptions {
                    yes,
                    target,
                    name: name.as_deref(),
                    default_name: None,
                    owner: owner.as_deref(),
                    write_agents: !no_agents,
                    json_output: cli.json,
                    from_shadcn: from_shadcn.as_deref(),
                    force,
                },
            )
            .await
        }
        Commands::Config(args) => {
            let security_args::ConfigArgs {
                action,
                key,
                value,
                set,
                custom,
            } = args;
            commands::config::run(
                action.as_deref(),
                key.as_deref(),
                value.as_deref(),
                set.as_deref(),
                custom,
                cli.json,
            )
            .await
        }
        Commands::Policy(args) => {
            let security_args::PolicyArgs {
                action,
            } = args;
            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            commands::policy::run(action, &cwd, cli.json).await
        }
        Commands::Firewall(args) => {
            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            commands::firewall::run(&args.action, &client, &cwd, cli.json).await
        }
        Commands::Security(args) => {
            let status_dir = match &args.action {
                commands::security::SecurityCmd::Status {
                    project: None,
                    global: false,
                } => Some(package_root_for(&std::env::current_dir()?, cli.json)),
                _ => None,
            };
            commands::security::run(&args.action, status_dir, cli.json).await
        }
        Commands::Cache(args) => {
            let lifecycle_args::CacheArgs { action } = args;
            let session = client.session().cloned();
            let json_output = cli.json;
            let mut on_status = || {
                let cwd = std::env::current_dir()?;
                let home = dirs::home_dir();
                let project_dir =
                    lpm_workspace::find_project_config_root(&cwd, home.as_deref()).unwrap_or(cwd);
                let status =
                    commands::remote_cache::status_for_project(&project_dir, session.clone())?;
                if json_output {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&commands::remote_cache::cache_status_json(
                            &status
                        ))
                        .unwrap()
                    );
                } else {
                    commands::remote_cache::print_cache_status_human(&status);
                }
                Ok(())
            };
            commands::cache::run(
                action,
                json_output,
                &mut on_status,
                lpm_sessions::profile::clear_cached_profile,
            )
            .await
        }
        Commands::Store(args) => {
            let lifecycle_args::StoreArgs { action } = args;
            commands::store::run(action, cli.json).await
        }
        Commands::Catalog(args) => {
            let lifecycle_args::CatalogArgs {
                action,
            } = args;
            let cwd = package_root_for(
                &std::env::current_dir().map_err(lpm_common::LpmError::Io)?,
                cli.json,
            );
            commands::catalog::run(&cwd, action, cli.json)
        }
        Commands::Dedupe(args) => {
            let cwd = package_root_for(
                &std::env::current_dir().map_err(lpm_common::LpmError::Io)?,
                cli.json,
            );
            crate::workspace_focus::check_project_dir_within_focus(&cwd)?;
            let eff_prefer_offline = crate::prefer_offline_config::resolve_prefer_offline(
                &cwd,
                args.prefer_offline,
                args.no_prefer_offline,
                false,
                None,
            )?;
            let prefer_offline_client = eff_prefer_offline
                .then(|| client.clone_with_config().with_prefer_offline(true));
            let client = prefer_offline_client.as_ref().unwrap_or(&client);
            commands::dedupe::run_with_preflight(
                client,
                &cwd,
                args,
                cli.json,
                dedupe_preflight,
            )
            .await
        }
        Commands::Global(args) => commands::global::run(&client, args.action, cli.json).await,
        Commands::Trust(args) => {
            let security_args::TrustArgs {
                action,
            } = args;
            let cwd = package_root_for(
                &std::env::current_dir().map_err(lpm_common::LpmError::Io)?,
                cli.json,
            );
            commands::trust::run(&action, &cwd, cli.json).await
        }
        Commands::Pool => {
            let client = commands::registry_reads::registry_client_for_current_directory(&client, cli.json)?;
            commands::pool::run(&client, cli.json).await
        }
        Commands::Skills(args) => {
            let invocation_dir = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            let cwd = package_root_for(&invocation_dir, cli.json);
            commands::skills::run(&client, args.action, &cwd, &invocation_dir, cli.json).await
        }
        Commands::Remove(args) => {
            let lifecycle_args::RemoveArgs {
                package,
            } = args;
            let cwd = package_root_for(
                &std::env::current_dir().map_err(lpm_common::LpmError::Io)?,
                cli.json,
            );
            commands::remove::run(&cwd, &package, cli.json).await
        }
        Commands::Audit(args) => Box::pin(async {
            let security_args::AuditArgs {
                action,
                level,
                fail_on,
                secrets,
                fix,
                dry_run,
                query,
                no_ignores,
                strict_ignores,
                fail_on_ignored,
            } = args;
            let cwd = package_root_for(
                &std::env::current_dir().map_err(lpm_common::LpmError::Io)?,
                cli.json,
            );
            if let Some(commands::audit::AuditCmd::Fix {
                dry_run,
                no_ignores: fix_no_ignores,
            }) = action.as_ref()
            {
                if fix {
                    return Err(lpm_common::LpmError::Usage {
                        kind: lpm_common::UsageKind::ArgumentConflict,
                        message: "use either `lpm audit fix` or `lpm audit --fix`, not both".into(),
                    });
                }
                if secrets {
                    return Err(lpm_common::LpmError::Usage {
                        kind: lpm_common::UsageKind::ArgumentConflict,
                        message: "`lpm audit fix` cannot be combined with `--secrets`".into(),
                    });
                }
                if query.is_some() {
                    return Err(lpm_common::LpmError::Usage {
                        kind: lpm_common::UsageKind::ArgumentConflict,
                        message: "`lpm audit fix` cannot be combined with `--query`".into(),
                    });
                }
                commands::audit::run_fix(&client, &cwd, cli.json, *dry_run, *fix_no_ignores).await
            } else if let Some(commands::audit::AuditCmd::Signatures) = action.as_ref() {
                if fix {
                    return Err(lpm_common::LpmError::Usage {
                        kind: lpm_common::UsageKind::ArgumentConflict,
                        message: "`lpm audit signatures` cannot be combined with `--fix`".into(),
                    });
                }
                if secrets {
                    return Err(lpm_common::LpmError::Usage {
                        kind: lpm_common::UsageKind::ArgumentConflict,
                        message: "`lpm audit signatures` cannot be combined with `--secrets`".into(),
                    });
                }
                if query.is_some() {
                    return Err(lpm_common::LpmError::Usage {
                        kind: lpm_common::UsageKind::ArgumentConflict,
                        message: "`lpm audit signatures` cannot be combined with `--query`".into(),
                    });
                }
                commands::audit::run_signatures(&client, &cwd, cli.json).await
            } else if fix {
                commands::audit::run_fix(&client, &cwd, cli.json, dry_run, no_ignores).await
            } else if secrets {
                commands::audit::run_secrets(&cwd, cli.json, fail_on)
            } else {
                commands::audit::run(
                    &client,
                    &cwd,
                    cli.json,
                    level,
                    fail_on,
                    query.as_ref(),
                    commands::audit::AuditIgnoreOptions {
                        no_ignores,
                        strict_ignores,
                        fail_on_ignored,
                    },
                )
                .await
            }
        }).await,
        Commands::Query(args) => {
            let security_args::QueryArgs {
                selector,
                count,
                check,
                query_verbose,
                assert_none,
                expect,
                format,
                from_lockfile,
                explain,
                against,
            } = args;
            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            if let Some(check_name) = check {
                let project_dir = package_root_for(&cwd, cli.json);
                let filter_name = (!check_name.is_empty()).then_some(check_name.as_str());
                return commands::query::run_checks(
                    &client,
                    &project_dir,
                    filter_name,
                    cli.json,
                    from_lockfile,
                    against.as_deref(),
                )
                .await;
            }
            let expectation = expect.or_else(|| {
                assert_none.then_some(lpm_security::query::ExpectConstraint::Eq(0))
            });
            commands::query::run(
                &client,
                &cwd,
                selector,
                count,
                cli.json,
                query_verbose || cli.verbose,
                expectation,
                format,
                from_lockfile,
                explain,
                against.as_deref(),
            )
            .await
        }
        Commands::Licenses(args) => {
            let security_args::LicensesArgs {
                fail_on,
                deny,
                query,
            } = args;
            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            commands::licenses::run(&client, &cwd, &fail_on, &deny, query.as_ref(), cli.json).await
        }
        Commands::Rebuild(args) => Box::pin(async {
            let lifecycle_args::RebuildArgs {
                packages,
                all,
                query,
                dry_run,
                force,
                timeout,
                deny_all,
                policy,
                yolo,
                triage_alias,
                no_sandbox,
                strict_sandbox,
                paranoid,
                sandbox_log,
                no_engine_strict,
                trust_committed_approvals,
                trust_manifest_hash,
            } = *args;
            let cwd = package_root_for(
                &std::env::current_dir().map_err(lpm_common::LpmError::Io)?,
                cli.json,
            );
            let mut committed_scope = build_committed_approval_scope(
                &cwd,
                trust_committed_approvals,
                trust_manifest_hash.as_deref(),
            )?;
            if let Some(scope) = committed_scope.as_mut()
                && scope.explicit_cli_opt_in
            {
                let is_workspace_root = match lpm_workspace::find_workspace_root(&cwd) {
                    Ok(Some(root)) => lpm_workspace::is_same_directory(&root, &cwd),
                    Ok(None) => false,
                    Err(error) => {
                        return Err(lpm_common::LpmError::Workspace(format!(
                            "failed to inspect workspace layout before running `lpm rebuild`: {error}"
                        )));
                    }
                };
                if is_workspace_root {
                    let member_dirs = discover_workspace_member_dirs(&cwd)?;
                    security_approval::validate_workspace_committed_approvals_for_scope(
                        &cwd,
                        &member_dirs,
                        scope,
                    )?;
                } else {
                    security_approval::validate_committed_approvals_for_scope(&cwd, scope)?;
                }
            }
            // engines.* enforcement: rebuild executes lifecycle scripts
            // under the project's engine constraints, so the gate runs
            // before any script is selected. Skip in --dry-run since no
            // scripts execute.
            if !dry_run {
                engine_check::enforce(&cwd, no_engine_strict, cli.json)?;
            }
            //: resolve the effective script-policy through
            // the precedence chain. Clap already enforced mutual-
            // exclusion between `--policy`, `--yolo`, `--triage`, so
            // at most one of the three is set per invocation.
            // `lpm rebuild` itself does not branch on the resolved value
            // yet, but loading the config here still surfaces typos in
            // `package.json > lpm > scriptPolicy` instead of silently
            // falling through. Warning emission is deferred until after
            // resolve so the user sees the policy that actually took
            // effect.
            let script_policy_cfg =
                script_policy_config::ScriptPolicyConfig::try_from_package_json(&cwd)?;
            let cli_override = cli_script_policy_override(policy.as_deref(), yolo, triage_alias)?;
            let effective = script_policy_config::resolve_script_policy_with_security(
                &cwd,
                cli_override,
                &script_policy_cfg,
                cli.json,
            )?;
            tracing::debug!(
                "lpm rebuild: effective script-policy = {}",
                effective.as_str()
            );

            let rebuild_future = commands::install::workspace_lockfile::scope_member_project_mutation(&cwd, async {
                    let (effective_deny_all, query_match_set) = match query.as_ref() {
                        Some(selector) => {
                            let project_config =
                                script_policy_config::ScriptPolicyConfig::try_from_package_json(
                                    &cwd,
                                )?;
                            if deny_all || project_config.deny_all {
                                // Preserve denial so a subsequent config read cannot
                                // clear `denyAll` and run an unfiltered rebuild.
                                (true, None)
                            } else {
                                let set = commands::query::evaluate_project_query(
                                    &client, &cwd, selector,
                                )
                                .await?;
                                set.require_decided()?;
                                (false, Some(set))
                            }
                        }
                        None => (deny_all, None),
                    };

                    commands::rebuild::run(
                        &cwd,
                        &packages,
                        all,
                        query_match_set
                            .as_ref()
                            .map(|set| set as &dyn commands::rebuild::RebuildQueryMatcher),
                        dry_run,
                        force,
                        timeout,
                        cli.json,
                        effective_deny_all,
                        no_sandbox,
                        // `--paranoid` is a clap alias for
                        // `--strict-sandbox`. Either form sets the strict flag
                        // before flowing into `resolve_sandbox_mode_from_chain`.
                        strict_sandbox || paranoid,
                        sandbox_log,
                        // pass the resolved effective
                        // policy through. Previously `effective` was computed
                        // only for the typo-warning + debug log above and
                        // never reached `rebuild::run`; closes that gap
                        // so can consult it for green-tier promotion
                        // without another signature change.
                        effective,
                        cli_override,
                        // standalone `lpm rebuild` has no
                        // install-time advisor context — only the trust
                        // manifest authorises execution here. The ephemeral
                        // advisor approvals live exclusively on the install
                        // path.
                        None,
                    )
                    .await
                },
            );
            if let Some(scope) = committed_scope {
                security_approval::scope_committed_approval_options(scope, rebuild_future).await
            } else {
                rebuild_future.await
            }
        }).await,
        Commands::Doctor(args) => match args.action {
            Some(DoctorAction::SandboxSetup { project, metadata_dirs, tool_dirs, user_sid, apply, remove }) => {
                commands::doctor::sandbox_setup(project.as_deref(), &metadata_dirs, &tool_dirs, user_sid.as_deref(), apply, remove, args.yes, cli.json)
            }
            Some(DoctorAction::List { code, category }) => {
                commands::doctor::list(cli.json, code.as_deref(), category.as_deref())
            }
            None => {
                let cwd = project_root_for(
                    &std::env::current_dir().map_err(lpm_common::LpmError::Io)?,
                    cli.json,
                );
                commands::doctor::run(
                    &client,
                    registry_url,
                    &cwd,
                    cli.json,
                    args.all,
                    args.fix || args.yes,
                    args.yes,
                )
                .await
            }
        },
        Commands::SwiftRegistry(args) => {
            let registry_args::SwiftRegistryArgs {
                force,
            } = args;
            commands::swift_registry::run(&session, registry_url, cli.json, force).await
        },
        Commands::Mcp(args) => {
            commands::mcp::run(
                &client,
                args.action,
                cli.json,
                cli.token.as_deref(),
                cli.registry_from_cli,
            )
            .await
        },
        Commands::Use(args) => {
            let lifecycle_args::UseArgs {
                args,
                list,
                pin,
                remove,
            } = args;
            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            let project_dir = project_root_for(&cwd, cli.json);
            commands::r#use::run_cli(&args, list, pin, remove, &project_dir, cli.json).await
        },
        Commands::Env(args) => {
            let network_args::EnvArgs {
                extra,
            } = args;
            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            let project_dir = if commands::env::is_account_action(&extra) {
                check_cron_env_subcommand_approval(&cwd, &extra)?;
                cwd
            } else {
                let dir = project_root_for_state(&cwd, cli.json)?;
                check_cron_env_subcommand_approval(&dir, &extra)?;
                dir
            };
            commands::env::run(&client, &project_dir, &extra, cli.json, &CliEnvHost).await
        },
        Commands::Run(args) => Box::pin(async {
            let network_args::RunArgs {
                scripts,
                env,
                parallel,
                continue_on_error,
                workspace_concurrency,
                stream,
                all,
                filter,
                filter_prod,
                fail_if_no_match,
                affected,
                base,
                changed_files_ignore_pattern,
                test_pattern,
                no_cache,
                no_env_check,
                allow_missing_env,
                no_verify_deps,
                scrub_env,
                watch,
                args,
            } = *args;
            lpm_runner::shell::set_strict_scrub_env(scrub_env);
            lpm_runner::dotenv::set_allow_missing_env(allow_missing_env);
            if !scripts.is_empty() {
                announce_stripped_inherited_env_once(cli.json);
            }
            lpm_runner::script::set_skip_env_validation(no_env_check);
            lpm_runner::script::set_skip_verify_deps(no_verify_deps);
            let invocation_dir = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            let workspace_mode = all || !filter.is_empty() || !filter_prod.is_empty() || affected;
            // Scripts run in their package's directory, as npm runs them; a
            // workspace run discovers the workspace from where it was started.
            let cwd = if workspace_mode {
                invocation_dir
            } else {
                project_root_for(&invocation_dir, cli.json)
            };
            if !workspace_mode {
                crate::workspace_focus::check_project_dir_within_focus(&cwd)?;
                commands::run::ensure_folder_linked_for_run(&cwd, env.as_deref(), None, cli.json)?;
            } else {
                lpm_runner::dotenv::set_cron_cli_explicit_env(env.as_deref());
                if std::env::var_os("LPM_CRON").is_some_and(|v| v == "1") {
                    let ws_root = lpm_runner::dotenv::find_workspace_root_for_dir(&cwd)
                        .unwrap_or_else(|| cwd.clone());
                    let ws_config =
                        lpm_runner::lpm_json::read_lpm_json_with_workspace_env_contract(&ws_root)
                            .ok()
                            .flatten();
                    lpm_runner::dotenv::check_cron_env_approval_for_run(
                        &ws_root,
                        env.as_deref(),
                        ws_config.as_ref(),
                    )?;
                }
            }
            debug_assert!(
                workspace_concurrency.is_none() || workspace_mode,
                "the parser requires a workspace selector with `--workspace-concurrency`"
            );
            if watch {
                debug_assert!(
                    !workspace_mode,
                    "the parser rejects workspace selectors with `--watch`"
                );
                if cli.json {
                    return Err(lpm_common::LpmError::Usage {
                        kind: lpm_common::UsageKind::ArgumentConflict,
                        message: "--watch cannot be combined with --json; run without --watch for one JSON result".into(),
                    });
                }
                if scripts.len() != 1 {
                    return Err(lpm_common::LpmError::Usage {
                        kind: lpm_common::UsageKind::WrongNumberOfValues,
                        message: "--watch supports exactly one script".into(),
                    });
                }
            }
            if !scripts.is_empty() {
                if workspace_mode {
                    preflight_focus_before_verify_deps(
                        &cwd,
                        true,
                        &filter,
                        &filter_prod,
                        &changed_files_ignore_pattern,
                        &test_pattern,
                        affected,
                        &base,
                    )?;
                }
                crate::verify_deps::verify_deps_async(
                    &client,
                    crate::verify_deps_config::VerifyDepsCommand::Run,
                    &cwd,
                    workspace_mode,
                    no_verify_deps,
                    cli.json,
                )
                .await?;
            }
            if watch {
                let bin_hint = commands::run::prepare_runtime(&cwd, cli.json).await?;
                commands::run::run_watch(&cwd, &scripts[0], &args, env.as_deref(), bin_hint, parallel, continue_on_error, stream, std::sync::Arc::new(client.clone_with_config()))
            } else if workspace_mode {
                // Workspace mode: run scripts across packages with task graph
                commands::run::run_workspace(
                    &cwd,
                    &scripts,
                    &args,
                    env.as_deref(),
                    &filter,
                    &filter_prod,
                    affected,
                    &base,
                    &changed_files_ignore_pattern,
                    &test_pattern,
                    fail_if_no_match,
                    no_cache,
                    parallel,
                    continue_on_error,
                    workspace_concurrency,
                    stream,
                    cli.json,
                    client.session().cloned(),
                    &client,
                )
                .await
            } else {
                // Single package mode: supports multi-script + parallel
                commands::run::run_multi(
                    &cwd,
                    &scripts,
                    &args,
                    env.as_deref(),
                    parallel,
                    continue_on_error,
                    stream,
                    no_cache,
                    cli.json,
                    client.session().cloned(),
                    &client,
                )
                .await
            }
        }).await,
        Commands::Exec(args) => {
            let network_args::ExecArgs {
                env,
                no_env_check,
                allow_missing_env,
                no_verify_deps,
                scrub_env,
                command,
                args,
            } = args;
            lpm_runner::shell::set_strict_scrub_env(scrub_env);
            lpm_runner::dotenv::set_allow_missing_env(allow_missing_env);
            announce_stripped_inherited_env_once(cli.json);
            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            crate::workspace_focus::check_project_dir_within_focus(&cwd)?;
            commands::run::ensure_folder_linked_for_run(&cwd, env.as_deref(), None, cli.json)?;
            crate::verify_deps::verify_deps_async(
                &client,
                crate::verify_deps_config::VerifyDepsCommand::Exec,
                &cwd,
                false,
                no_verify_deps,
                cli.json,
            )
            .await?;
            commands::run::exec(&cwd, &command, &args, env.as_deref(), no_env_check).await
        }
        Commands::RunFile(args) => {
            let network_args::RunFileArgs {
                env,
                file,
                no_env_check,
                allow_missing_env,
                no_verify_deps,
                scrub_env,
                plain_node,
                watch,
                args,
            } = args;
            lpm_runner::shell::set_strict_scrub_env(scrub_env);
            lpm_runner::dotenv::set_allow_missing_env(allow_missing_env);
            announce_stripped_inherited_env_once(cli.json);
            lpm_runner::script::set_skip_env_validation(no_env_check);
            lpm_runner::script::set_skip_verify_deps(no_verify_deps);
            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            commands::run::check_file_target_within_focus(&cwd, &file)?;
            commands::run::ensure_folder_linked_for_run(&cwd, env.as_deref(), None, cli.json)?;
            crate::verify_deps::verify_deps_async(
                &client,
                crate::verify_deps_config::VerifyDepsCommand::Run,
                &cwd,
                false,
                no_verify_deps,
                cli.json,
            )
            .await?;
            if watch {
                commands::run::run_file_watch(
                    &cwd,
                    &file,
                    &args,
                    env.as_deref(),
                    no_env_check,
                    plain_node,
                )
                .await
            } else {
                commands::run::run_file(
                    &cwd,
                    &file,
                    &args,
                    env.as_deref(),
                    no_env_check,
                    plain_node,
                )
                .await
            }
        }
        Commands::Dlx(args) => Box::pin(async {
            let network_args::DlxArgs {
                package,
                refresh,
                prefer_offline,
                no_prefer_offline,
                allow_new,
                min_release_age,
                min_release_age_exclude,
                args,
            } = args;
            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            let home = lpm_common::npm_home_dir();
            let config_dir = lpm_workspace::find_package_root(&cwd, home.as_deref())
                .unwrap_or_else(|| cwd.clone());
            let eff_prefer_offline = !refresh
                && crate::prefer_offline_config::resolve_prefer_offline(
                    &config_dir,
                    prefer_offline,
                    no_prefer_offline,
                    false,
                    None,
                )?;
            let prefer_offline_client = eff_prefer_offline
                .then(|| client.clone_with_config().with_prefer_offline(true));
            let client = prefer_offline_client.as_ref().unwrap_or(&client);
            let min_release_age_override = match min_release_age.as_deref() {
                Some(s) => Some(parse_cli_min_release_age(s)?),
                None => None,
            };
            let min_release_age_exclude =
                validate_cli_min_release_age_excludes(&min_release_age_exclude)?;
            commands::run::dlx_with_socket_scope(
                client,
                &cwd,
                &package,
                commands::run::DlxOptions {
                    extra_args: &args,
                    refresh,
                    allow_new,
                    strict_integrity: false,
                    min_release_age_override,
                    min_release_age_exclude: &min_release_age_exclude,
                    reserve_stdout: cli.json,
                },
                prewarmed_socket_scope.unwrap_or_default(),
            )
            .await
        }).await,
        Commands::Create(args) => {
            let network_args::CreateArgs {
                package,
                refresh,
                prefer_offline,
                no_prefer_offline,
                allow_new,
                min_release_age,
                min_release_age_exclude,
                args,
            } = args;
            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            let home = lpm_common::npm_home_dir();
            let config_dir = lpm_workspace::find_package_root(&cwd, home.as_deref())
                .unwrap_or_else(|| cwd.clone());
            let eff_prefer_offline = !refresh
                && crate::prefer_offline_config::resolve_prefer_offline(
                    &config_dir,
                    prefer_offline,
                    no_prefer_offline,
                    false,
                    None,
                )?;
            let prefer_offline_client = eff_prefer_offline
                .then(|| client.clone_with_config().with_prefer_offline(true));
            let client = prefer_offline_client.as_ref().unwrap_or(&client);
            let min_release_age_override = match min_release_age.as_deref() {
                Some(s) => Some(parse_cli_min_release_age(s)?),
                None => None,
            };
            let min_release_age_exclude =
                validate_cli_min_release_age_excludes(&min_release_age_exclude)?;
            let raw_argv: Vec<std::ffi::OsString> = std::env::args_os().collect();
            let extra_args = strip_first_double_dash_separator_if_unconsumed(&args, &raw_argv);
            commands::run::dlx(
                client,
                &cwd,
                &package,
                commands::run::DlxOptions {
                    extra_args: &extra_args,
                    refresh,
                    allow_new,
                    strict_integrity: false,
                    min_release_age_override,
                    min_release_age_exclude: &min_release_age_exclude,
                    reserve_stdout: cli.json,
                },
            )
            .await
        }
        Commands::Filter(args) => {
            let lifecycle_args::FilterArgs {
                exprs,
                filter_prod,
                changed_files_ignore_pattern,
                test_pattern,
                explain,
                fail_if_no_match,
            } = args;
            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            commands::filter::run(
                &cwd,
                &exprs,
                &filter_prod,
                &changed_files_ignore_pattern,
                &test_pattern,
                explain,
                fail_if_no_match,
                cli.json,
            )
            .await
        }
        Commands::Deploy(args) => {
            let lifecycle_args::DeployArgs {
                output,
                filter,
                filter_prod,
                changed_files_ignore_pattern,
                test_pattern,
                force,
                prod: _,
                dev,
                no_optional,
                dry_run,
                allow_secrets,
                trust_committed_approvals,
                trust_manifest_hash,
            } = *args;
            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            let committed_scope = build_committed_approval_scope(
                &cwd,
                trust_committed_approvals,
                trust_manifest_hash.as_deref(),
            )?;
            let output_path = std::path::PathBuf::from(&output);
            commands::deploy::run_with_committed_approvals(
                &client,
                &cwd,
                &output_path,
                &filter,
                &filter_prod,
                &changed_files_ignore_pattern,
                &test_pattern,
                force,
                dev,
                no_optional,
                dry_run,
                allow_secrets,
                cli.json,
                committed_scope,
            )
            .await
        }
        Commands::ApproveScripts(args) => Box::pin(async {
            let security_args::ApproveScriptsArgs {
                package,
                yes,
                list,
                global,
                group,
                dry_run,
                query,
                sync_committed,
                trust_manifest_hash,
            } = *args;
            if sync_committed {
                let cwd = package_root_for(
                    &std::env::current_dir().map_err(lpm_common::LpmError::Io)?,
                    cli.json,
                );
                commands::approve_scripts::run_sync_committed(
                    &cwd,
                    trust_manifest_hash.as_deref(),
                    yes,
                    dry_run,
                    cli.json,
                )
                .await
            } else if global {
                // global-scoped approve-scripts reads the
                // aggregate across every `lpm install -g` install root
                // and writes approvals to
                // `~/.lpm/global/trusted-dependencies.json`. `--group`
                // groups list + interactive review by top-level global,
                // while persisted trust still remains per dependency row.
                commands::approve_scripts::run_global(
                    &client,
                    package.as_deref(),
                    yes,
                    list,
                    group,
                    dry_run,
                    cli.json,
                )
                .await
            } else {
                let cwd = package_root_for(
                    &std::env::current_dir().map_err(lpm_common::LpmError::Io)?,
                    cli.json,
                );
                commands::approve_scripts::run(
                    &client,
                    &cwd,
                    package.as_deref(),
                    query.as_ref(),
                    yes,
                    list,
                    dry_run,
                    cli.json,
                )
                .await
            }
        }).await,
        Commands::Patch(args) => {
            let lifecycle_args::PatchArgs { key, range } = args;
            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            commands::patch::run_patch(&cwd, &key, range.as_deref(), cli.json).await
        }
        Commands::PatchCommit(args) => {
            let lifecycle_args::PatchCommitArgs {
                staging_dir,
            } = args;
            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            let staging = std::path::PathBuf::from(staging_dir);
            commands::patch::run_patch_commit(&cwd, &staging, cli.json).await
        }
        Commands::PatchRemove(args) => {
            let lifecycle_args::PatchRemoveArgs {
                selectors,
                dry_run,
                keep_file,
            } = args;
            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            commands::patch::run_patch_remove(&cwd, &selectors, dry_run, keep_file, cli.json).await
        }
        Commands::Sbom(args) => {
            let security_args::SbomArgs {
                format,
                output,
                registry_metadata,
                query,
            } = args;
            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            commands::sbom::run(
                &client,
                &cwd,
                format,
                output.as_deref(),
                registry_metadata,
                query.as_ref(),
            )
            .await
        }
        Commands::Plugin(args) => {
            let build_args::PluginArgs { action } = args;
            commands::plugin::run(action, cli.json).await
        }
        Commands::Lint(args) => {
            let build_args::LintArgs {
                all,
                filter,
                filter_prod,
                affected,
                base,
                changed_files_ignore_pattern,
                test_pattern,
                fail_if_no_match,
                args,
            } = *args;
            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            tool_pin_validation::warn_unsupported_tool_pins_once(&cwd);
            if all || affected || !filter.is_empty() || !filter_prod.is_empty() {
                let affected_ref = if affected { Some(base.as_str()) } else { None };
                commands::tools::tool_workspace(
                    &cwd,
                    "lint",
                    &args,
                    false,
                    None,
                    &filter,
                    &filter_prod,
                    &changed_files_ignore_pattern,
                    &test_pattern,
                    affected_ref,
                    fail_if_no_match,
                    commands::tools::WorkspaceConcurrency::HostDefault,
                    cli.json,
                )
                .await
            } else {
                commands::tools::lint(&cwd, &args, cli.json).await
            }
        }
        Commands::Fmt(args) => {
            let build_args::FmtArgs {
                check,
                use_oxfmt_defaults,
                all,
                filter,
                filter_prod,
                affected,
                base,
                changed_files_ignore_pattern,
                test_pattern,
                fail_if_no_match,
                args,
            } = *args;
            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            tool_pin_validation::warn_unsupported_tool_pins_once(&cwd);
            if all || affected || !filter.is_empty() || !filter_prod.is_empty() {
                let affected_ref = if affected { Some(base.as_str()) } else { None };
                commands::tools::tool_workspace_with_fmt_defaults(
                    &cwd,
                    "fmt",
                    &args,
                    check,
                    use_oxfmt_defaults,
                    None,
                    &filter,
                    &filter_prod,
                    &changed_files_ignore_pattern,
                    &test_pattern,
                    affected_ref,
                    fail_if_no_match,
                    commands::tools::WorkspaceConcurrency::HostDefault,
                    cli.json,
                )
                .await
            } else {
                commands::tools::fmt(&cwd, &args, check, use_oxfmt_defaults, cli.json).await
            }
        }
        Commands::Check(args) => {
            let build_args::CheckArgs {
                all,
                filter,
                filter_prod,
                affected,
                base,
                changed_files_ignore_pattern,
                test_pattern,
                fail_if_no_match,
                engine,
                grouped,
                incremental,
                mut args,
            } = *args;
            if incremental
                && !args
                    .iter()
                    .any(|a| matches!(a.as_str(), "-i" | "--incremental"))
            {
                args.push("--incremental".to_string());
            }
            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            tool_pin_validation::warn_unsupported_tool_pins_once(&cwd);
            if all || affected || !filter.is_empty() || !filter_prod.is_empty() {
                let affected_ref = if affected { Some(base.as_str()) } else { None };
                commands::check::workspace(
                    &cwd,
                    &args,
                    engine,
                    grouped,
                    &filter,
                    &filter_prod,
                    &changed_files_ignore_pattern,
                    &test_pattern,
                    affected_ref,
                    fail_if_no_match,
                    cli.json,
                )
                .await
            } else {
                if grouped && !cli.json {
                    crate::install_ui::warn_untrusted(
                        "`--grouped` requires a workspace selector (`--all`, `--filter`, `--filter-prod`, or `--affected`); running single-project check",
                    );
                }
                commands::tools::check(&cwd, &args, engine, cli.json).await
            }
        }
        Commands::Bundle(args) => {
            let build_args::BundleArgs {
                all,
                filter,
                filter_prod,
                affected,
                base,
                changed_files_ignore_pattern,
                test_pattern,
                fail_if_no_match,
                entry,
                out_dir,
                config,
                format,
                platform,
                minify,
                sourcemap,
                args,
            } = *args;
            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            tool_pin_validation::warn_unsupported_tool_pins_once(&cwd);
            let options = commands::bundle::BundleOptions {
                entry,
                out_dir,
                config,
                format,
                platform,
                minify,
                sourcemap,
                args,
            };
            commands::bundle::dispatch(
                &cwd,
                &options,
                all,
                &filter,
                &filter_prod,
                &changed_files_ignore_pattern,
                &test_pattern,
                affected,
                &base,
                fail_if_no_match,
                cli.json,
            )
            .await
        }
        Commands::Pack(args) => {
            let build_args::PackArgs {
                all,
                filter,
                filter_prod,
                affected,
                base,
                changed_files_ignore_pattern,
                test_pattern,
                fail_if_no_match,
                entry,
                out_dir,
                config,
                tsconfig,
                target,
                format,
                platform,
                dts,
                minify,
                sourcemap,
                args,
            } = *args;
            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            let options = commands::pack::PackOptions {
                entry,
                out_dir,
                config,
                tsconfig,
                target,
                format,
                platform,
                dts,
                minify,
                sourcemap,
                args,
            };
            commands::pack::dispatch(
                &cwd,
                &options,
                all,
                &filter,
                &filter_prod,
                &changed_files_ignore_pattern,
                &test_pattern,
                affected,
                &base,
                fail_if_no_match,
                cli.json,
            )
            .await
        }
        Commands::Test(args) => {
            let build_args::TestArgs {
                all,
                filter,
                filter_prod,
                affected,
                base,
                changed_files_ignore_pattern,
                test_pattern,
                fail_if_no_match,
                no_verify_deps,
                scrub_env,
                workspace_concurrency,
                args,
            } = *args;
            lpm_runner::shell::set_strict_scrub_env(scrub_env);
            announce_stripped_inherited_env_once(cli.json);
            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            let workspace_mode = all || !filter.is_empty() || !filter_prod.is_empty() || affected;
            preflight_focus_before_verify_deps(
                &cwd,
                workspace_mode,
                &filter,
                &filter_prod,
                &changed_files_ignore_pattern,
                &test_pattern,
                affected,
                &base,
            )?;
            crate::verify_deps::verify_deps_async(
                &client,
                crate::verify_deps_config::VerifyDepsCommand::Test,
                &cwd,
                workspace_mode,
                no_verify_deps,
                cli.json,
            )
            .await?;
            let project_dir = lpm_workspace::find_project_root(&cwd).unwrap_or(cwd);
            tool_pin_validation::warn_unsupported_tool_pins_once(&project_dir);
            commands::tools::dispatch_test_or_bench(
                &project_dir,
                "test",
                &args,
                all,
                &filter,
                &filter_prod,
                &changed_files_ignore_pattern,
                &test_pattern,
                affected,
                &base,
                fail_if_no_match,
                workspace_concurrency,
                cli.json,
            )
            .await
        }
        Commands::Bench(args) => {
            let build_args::BenchArgs {
                all,
                filter,
                filter_prod,
                affected,
                base,
                changed_files_ignore_pattern,
                test_pattern,
                fail_if_no_match,
                no_verify_deps,
                scrub_env,
                workspace_concurrency,
                args,
            } = *args;
            lpm_runner::shell::set_strict_scrub_env(scrub_env);
            announce_stripped_inherited_env_once(cli.json);
            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            let workspace_mode = all || !filter.is_empty() || !filter_prod.is_empty() || affected;
            preflight_focus_before_verify_deps(
                &cwd,
                workspace_mode,
                &filter,
                &filter_prod,
                &changed_files_ignore_pattern,
                &test_pattern,
                affected,
                &base,
            )?;
            crate::verify_deps::verify_deps_async(
                &client,
                crate::verify_deps_config::VerifyDepsCommand::Bench,
                &cwd,
                workspace_mode,
                no_verify_deps,
                cli.json,
            )
            .await?;
            let project_dir = lpm_workspace::find_project_root(&cwd).unwrap_or(cwd);
            tool_pin_validation::warn_unsupported_tool_pins_once(&project_dir);
            commands::tools::dispatch_test_or_bench(
                &project_dir,
                "bench",
                &args,
                all,
                &filter,
                &filter_prod,
                &changed_files_ignore_pattern,
                &test_pattern,
                affected,
                &base,
                fail_if_no_match,
                workspace_concurrency,
                cli.json,
            )
            .await
        }
        Commands::Ci(args) => Box::pin(async {
            let build_args::CiArgs {
                omit,
                prod,
                offline,
                prefer_offline,
                no_prefer_offline,
                allow_new,
                strict_integrity,
                strict_peer_dependencies,
                no_strict_peer_dependencies,
                strict_hoist,
                no_strict_hoist,
                min_release_age,
                min_release_age_exclude,
                resolution_mode,
                before,
                ignore_provenance_drift,
                ignore_provenance_drift_all,
                unverified_provenance,
                unverified_provenance_all,
                linker,
                virtual_store,
                skills,
                no_skills,
                no_security_summary,
                auto_build,
                no_engine_strict,
                audit_after_install,
                no_audit_after_install,
                policy,
                yolo,
                triage_alias,
                advisor,
                strict_sandbox,
                paranoid,
                no_sandbox,
                trust_committed_approvals,
                trust_manifest_hash,
            } = *args;
            let before_cutoff_nanos =
                crate::before_config::resolve_before_cutoff_nanos(before.as_deref())?;
            let cli_strict_peer_dependencies =
                match (strict_peer_dependencies, no_strict_peer_dependencies) {
                    (true, false) => Some(true),
                    (false, true) => Some(false),
                    _ => None,
                };
            let cli_strict_hoist = match (strict_hoist, no_strict_hoist) {
                (true, false) => Some(true),
                (false, true) => Some(false),
                _ => None,
            };
            let cli_virtual_store = virtual_store.map(VirtualStoreCli::into_virtual_store_mode);
            if let Some(cli_linker) = linker.map(LinkerCli::into_linker_mode) {
                lpm_cli_install::linker_config::validate_linker_strict_hoist_combination(
                    cli_linker,
                    cli_strict_hoist,
                    None,
                )
                .map_err(|message| lpm_common::LpmError::Usage {
                    kind: lpm_common::UsageKind::ArgumentConflict,
                    message,
                })?;
                lpm_cli_install::linker_config::validate_linker_virtual_store_combination(
                    cli_linker,
                    cli_virtual_store,
                    None,
                )
                .map_err(|message| lpm_common::LpmError::Usage {
                    kind: lpm_common::UsageKind::ArgumentConflict,
                    message,
                })?;
            }
            let omit_policy = install_omit_policy_from_cli(&omit, prod);

            if !cli.json {
                for warning in auth::check_token_expiry_warnings() {
                    output::warn(&lpm_common::sanitize_terminal_inline(&warning));
                }
            }

            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            let (cwd, _) = resolve_install_project_dir(&cwd, false, false, cli.json, |_| Ok(()))?;
            let mut committed_scope = build_committed_approval_scope(
                &cwd,
                trust_committed_approvals,
                trust_manifest_hash.as_deref(),
            )?;
            let cfg = commands::config::GlobalConfig::load_checked()?;
            let eff_prefer_offline = crate::prefer_offline_config::resolve_prefer_offline(
                &cwd,
                prefer_offline,
                no_prefer_offline,
                offline,
                Some(&cfg),
            )?;
            let prefer_offline_client = eff_prefer_offline
                .then(|| client.clone_with_config().with_prefer_offline(true));
            let client = prefer_offline_client.as_ref().unwrap_or(&client);
            let eff_allow_new = allow_new || cfg.get_bool("allowNew").unwrap_or(false);
            let lpm_skills_preference =
                lpm_skills_config::LpmSkillsPreference::from_cli(skills, no_skills);
            let eff_no_sec =
                no_security_summary || cfg.get_bool("noSecuritySummary").unwrap_or(false);
            let eff_auto_build = auto_build || cfg.get_bool("autoBuild").unwrap_or(false);
            let eff_audit_after_install: bool = if audit_after_install {
                true
            } else if no_audit_after_install {
                false
            } else if let Ok(env_val) = std::env::var("LPM_AUDIT_AFTER_INSTALL") {
                match env_val.trim().to_lowercase().as_str() {
                    "1" | "true" | "yes" | "on" => true,
                    "0" | "false" | "no" | "off" => false,
                    _ => cfg.get_bool("audit-after-install").unwrap_or(false),
                }
            } else {
                cfg.get_bool("audit-after-install").unwrap_or(false)
            };

            let min_release_age_override: Option<u64> = match min_release_age.as_deref() {
                Some(s) => Some(parse_cli_min_release_age(s)?),
                None => None,
            };
            let min_release_age_exclude =
                validate_cli_min_release_age_excludes(&min_release_age_exclude)?;
            let drift_ignore_policy = provenance_fetch::DriftIgnorePolicy::from_cli(
                ignore_provenance_drift,
                ignore_provenance_drift_all,
            );
            let (verify_policy, verify_source) = provenance_fetch::VerifyPolicy::resolve_from_chain(
                unverified_provenance,
                unverified_provenance_all,
                std::env::var("LPM_PROVENANCE_ENFORCE").ok().as_deref(),
                || cfg.get_sigstore_verify(),
            );
            if !matches!(verify_policy.enforce, provenance_fetch::EnforceMode::Deny) {
                let mode_label = match verify_policy.enforce {
                    provenance_fetch::EnforceMode::Warn => "warn",
                    provenance_fetch::EnforceMode::Off => "off",
                    provenance_fetch::EnforceMode::Deny => unreachable!("guarded above"),
                };
                tracing::warn!(
                    target = "lpm::provenance",
                    enforce_mode = mode_label,
                    source = ?verify_source,
                    "sigstore verification posture is degraded for this install run",
                );
                if !cli.json {
                    output::warn(&format!(
                        "Sigstore provenance verification posture: {} (source: {}). \
                         Provenance attestations will {} be cryptographically verified \
                         for this install. To re-enable fail-closed: {}.",
                        mode_label,
                        match verify_source {
                            provenance_fetch::EnforceModeSource::Env =>
                                "LPM_PROVENANCE_ENFORCE env",
                            provenance_fetch::EnforceModeSource::Config =>
                                "[sigstore] verify in ~/.lpm/config.toml",
                            provenance_fetch::EnforceModeSource::Default => "default",
                        },
                        if matches!(verify_policy.enforce, provenance_fetch::EnforceMode::Off) {
                            "NOT"
                        } else {
                            "be checked but rejections will only log, not block —"
                        },
                        verify_source.re_enable_hint(),
                    ));
                }
            }

            let script_policy_cfg =
                script_policy_config::ScriptPolicyConfig::try_from_package_json(&cwd)?;
            let cli_script_policy_override =
                cli_script_policy_override(policy.as_deref(), yolo, triage_alias)?;
            let effective_script_policy =
                script_policy_config::resolve_script_policy_with_security(
                    &cwd,
                    cli_script_policy_override,
                    &script_policy_cfg,
                    cli.json,
                )?;
            tracing::debug!(
                "lpm ci: effective script-policy = {}",
                effective_script_policy.as_str()
            );


            let cli_linker = linker.map(LinkerCli::into_linker_mode);
            let recursive_install = match lpm_workspace::find_workspace_root(&cwd) {
                Ok(Some(root)) => lpm_workspace::is_same_directory(&root, &cwd),
                Ok(None) => false,
                Err(error) => {
                    return Err(lpm_common::LpmError::Workspace(format!(
                        "failed to inspect workspace layout before running `lpm ci`: {error}"
                    )));
                }
            };

            if let Some(scope) = committed_scope.as_mut()
                && scope.explicit_cli_opt_in
            {
                if recursive_install {
                    let member_dirs = discover_workspace_member_dirs(&cwd)?;
                    security_approval::validate_workspace_committed_approvals_for_scope(
                        &cwd,
                        &member_dirs,
                        scope,
                    )?;
                } else {
                    security_approval::validate_committed_approvals_for_scope(&cwd, scope)?;
                }
            }

            let ci_install_future = commands::install::scope_ci_subcommand(
                lpm_cli_install::linker_config::scope_linker_override(
                    cli_linker,
                    lpm_cli_install::linker_config::scope_strict_hoist_override(
                        cli_strict_hoist,
                        lpm_cli_install::linker_config::scope_virtual_store_override(
                            cli_virtual_store,
                            async {
                if recursive_install {
                    Box::pin(commands::install::run_recursive_workspace_install(
                        client,
                        &cwd,
                        &[],
                        &[],
                        &[],
                        &[],
                        false,
                        commands::install::RecursiveInstallOptions {
                            json_output: cli.json,
                            emit_summary: true,
                            offline,
                            frozen_lockfile: commands::install::FrozenLockfileMode::Always,
                            force: false,
                            allow_new: eff_allow_new,
                            strict_integrity,
                            no_engine_strict,
                            strict_peer_dependencies_override: cli_strict_peer_dependencies,
                            linker_override: cli_linker,
                            lpm_skills_preference,
                            no_security_summary: eff_no_sec,
                            auto_build: eff_auto_build,
                            script_policy_override: cli_script_policy_override,
                            advisor_override: advisor.clone(),
                            min_release_age_override,
                            min_release_age_exclude,
                            resolution_mode_override: resolution_mode,
                            drift_ignore_policy,
                            verify_policy,
                            omit_policy,
                            strict_sandbox: strict_sandbox || paranoid,
                            no_sandbox,
                            verbose: cli.verbose,
                            audit_after_install: eff_audit_after_install,
                            timing: false,
                            workspace_concurrency: None,
                            firewall_bypass_report: None,
                            skip_root_lifecycle: false,
                            dedupe_options: None,
                            before_cutoff_nanos,
                            respect_focus: false,
                            suppress_phantom_warning: false,
                        },
                    ))
                    .await
                    .and_then(|completion| {
                        completion.into_result(lpm_common::PoolAttributionRetry::ProjectInstall)
                    })
                } else {
                    // `lpm ci` never updates lpm.lock: a member it can't keep
                    // fails before pnpm:devPreinstall, as the root's run does.
                    let root_lifecycle =
                        commands::root_lifecycle::RootProjectLifecycle::load(&cwd)?
                            .with_no_engine_strict(no_engine_strict);
                    commands::install::validate_frozen_member_install(
                        &cwd,
                        commands::install::FrozenPreflight {
                            frozen_lockfile: commands::install::FrozenLockfileMode::Always,
                            omit_policy,
                            force: false,
                            dev_preinstall_follows: root_lifecycle.has_dev_preinstall(),
                            resolution_mode_override: resolution_mode,
                        },
                    )
                    .await?;
                    root_lifecycle.run_before_install(&cwd, cli.json)?;
                    if root_lifecycle.has_dev_preinstall() {
                        // It may have changed the manifest: check again.
                        commands::install::forget_frozen_member_preflight(&cwd);
                    }

                    commands::install::with_deferred_report(async {
                        let completion = commands::install::run_with_options(
                            client,
                            &cwd,
                            cli.json,
                            offline,
                            commands::install::FrozenLockfileMode::Always,
                            false,
                            eff_allow_new,
                            strict_integrity,
                            no_engine_strict,
                            cli_strict_peer_dependencies,
                            cli_linker,
                            lpm_skills_preference,
                            eff_no_sec,
                            eff_auto_build,
                            None,
                            None,
                            None,
                            cli_script_policy_override,
                            advisor.clone(),
                            min_release_age_override,
                            &min_release_age_exclude,
                            drift_ignore_policy,
                            verify_policy,
                            omit_policy,
                            strict_sandbox || paranoid,
                            no_sandbox,
                            cli.verbose,
                            eff_audit_after_install,
                            false,
                            &[],
                            resolution_mode,
                            before_cutoff_nanos,
                        )
                        .await?;

                        commands::root_lifecycle::RootProjectLifecycle::load(&cwd)?
                            .with_no_engine_strict(no_engine_strict)
                            .run_after_successful_install(&cwd, cli.json)?;
                        Ok(completion)
                    })
                    .await
                }
            },
            ))));
            let installed = if let Some(scope) = committed_scope {
                security_approval::scope_committed_approval_options(scope, ci_install_future).await
            } else {
                ci_install_future.await
            };
            installed?;
            // Refreshes listed scripts run inside the install left to it.
            commands::run::refresh_left_by_installs(client, &cwd, cli.json).await
        }).await,
        Commands::Dev(args) => Box::pin(async {
            let build_args::DevArgs {
                https,
                tunnel,
                network,
                port,
                host,
                domain,
                env,
                no_open,
                no_install,
                no_verify_deps,
                no_tunnel,
                no_https,
                no_env_check,
                allow_missing_env,
                scrub_env,
                tunnel_auth,
                quiet,
                dashboard,
                no_dashboard,
                no_inspect,
                inspect_port,
                yes,
                allow_ca_bootstrap,
                args,
            } = *args;
            lpm_runner::shell::set_strict_scrub_env(scrub_env);
            lpm_runner::dotenv::set_allow_missing_env(allow_missing_env);
            if !quiet {
                announce_stripped_inherited_env_once(cli.json);
            }
            lpm_runner::script::set_skip_env_validation(no_env_check);
            let cwd = project_root_for_state(
                &std::env::current_dir().map_err(lpm_common::LpmError::Io)?,
                cli.json,
            )?;
            crate::workspace_focus::check_project_dir_within_focus(&cwd)?;
            commands::env::links::ensure_folder_linked(&cwd, cli.json)?;
            let lpm_config = lpm_runner::lpm_json::read_lpm_json_for_task(&cwd)?;
            if lpm_config.is_none() && !cwd.join("package.json").exists() {
                return Err(lpm_common::LpmError::NotFound(format!(
                    "no package.json found in {} or above. Change to your project folder or run `lpm init`.",
                    cwd.display()
                )));
            }
            let runtime_spec = |runtime| {
                lpm_config
                    .as_ref()
                    .and_then(|config| config.runtime.get(runtime))
                    .map(String::as_str)
            };
            let detected_runtimes =
                lpm_runtime::detect::detect_runtime_versions_with_lpm_json_specs(
                    &cwd,
                    runtime_spec("node"),
                    runtime_spec("bun"),
                )?;

            // Auto-detect tunnel from lpm.json if not explicitly set.
            // Track the source for the startup banner.
            let domain_from_cli = domain.is_some();
            let tunnel_explicit = (tunnel || domain_from_cli) && !no_tunnel;
            let tunnel_domain = domain.clone().or_else(|| {
                lpm_config
                    .as_ref()
                    .and_then(|c| c.tunnel.as_ref())
                    .and_then(|t| t.domain.clone())
            });
            let tunnel_source = if domain_from_cli {
                Some("--domain")
            } else if tunnel_domain.is_some() {
                Some("lpm.json")
            } else if tunnel {
                Some("--tunnel")
            } else {
                None
            };
            let tunnel = (tunnel || tunnel_domain.is_some()) && !no_tunnel;
            // Auto-detect HTTPS from lpm.json if not explicitly set via --https flag
            let https_explicit = https && !no_https;
            let https_from_config = lpm_config.as_ref().and_then(|c| c.https).unwrap_or(false);
            let https = (https || https_from_config) && !no_https;

            // Real relays require a refresh-backed session; loopback relay
            // overrides may use ordinary tokens for local relay development
            // and release-binary smoke tests.
            let tunnel_relay_url = if tunnel {
                Some(lpm_tunnel::resolve_relay_url())
            } else {
                None
            };
            let resolved_token = if let Some(relay_url) = tunnel_relay_url.as_deref() {
                resolve_tunnel_bearer(
                    client.session().map(|s| s.as_ref()),
                    TunnelAuthMode::Relay,
                    Some(relay_url),
                )
                .await?
            } else {
                None
            };

            commands::dev::run(
                &client,
                &cwd,
                detected_runtimes,
                https,
                tunnel,
                network,
                port,
                host.as_deref(),
                resolved_token.as_deref(),
                tunnel_relay_url.as_deref(),
                tunnel_domain.as_deref(),
                tunnel_source,
                &args,
                env.as_deref(),
                no_open,
                commands::dev::DevDepsCheckFlags {
                    no_install,
                    no_verify_deps,
                    no_https,
                    no_env_check,
                    scrub_env,
                    tunnel_explicit,
                    https_explicit,
                    json_output: cli.json,
                },
                quiet,
                dashboard && !no_dashboard,
                lpm_config,
                tunnel_auth,
                no_inspect,
                inspect_port,
                yes,
                allow_ca_bootstrap,
            )
            .await
        }).await,
        Commands::Cert(args) => {
            let security_args::CertArgs {
                action,
                host,
                project,
                keep_old_trusted,
                fail_on_missing,
                dry_run,
                no_name_constraints,
                name_constraints,
            } = args;
            let invocation_dir = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            let cwd = match action.as_str() {
                "generate" => project_root_for_state(&invocation_dir, cli.json)?,
                "status" => project_root_for(&invocation_dir, cli.json),
                _ => invocation_dir,
            };
            commands::cert::run(
                &action,
                &cwd,
                &host,
                cli.json,
                commands::cert::ExtraArgs {
                    extra_projects: project,
                    keep_old_trusted_days: keep_old_trusted,
                    fail_on_missing,
                    dry_run,
                    name_constraints: if no_name_constraints {
                        Some(false)
                    } else {
                        name_constraints.then_some(true)
                    },
                },
            )
            .await
        }
        Commands::Graph(args) => {
            let lifecycle_args::GraphArgs {
                package,
                format,
                why,
                limit,
                all_paths,
                depth,
                filter,
                query,
                prod,
                dev,
                no_open,
            } = args;
            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            let why_path_limit = lifecycle_args::WhyPathLimitArgs { limit, all_paths }.limit();
            commands::graph::run(
                &client,
                &cwd,
                package.as_deref(),
                why.as_deref(),
                why_path_limit,
                format,
                depth.map(std::num::NonZeroUsize::get),
                filter.as_deref(),
                query.as_ref(),
                prod,
                dev,
                cli.json,
                no_open,
            )
            .await
        }
        Commands::Why(args) => {
            let lifecycle_args::WhyArgs {
                package,
                depth,
                paths,
            } = args;
            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            commands::graph::run(
                &client,
                &cwd,
                None,
                Some(package.as_str()),
                paths.limit(),
                commands::graph::GraphFormat::Tree,
                depth.map(std::num::NonZeroUsize::get),
                None,
                None,
                false,
                false,
                cli.json,
                false,
            )
            .await
        }
        Commands::Ports(args) => {
            let network_args::PortsArgs {
                action,
                target,
                all,
                yes,
                pid,
            } = args;
            let invocation_dir = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            let cwd = if (action == "list" && !all) || action == "reset" {
                project_root_for(&invocation_dir, cli.json)
            } else {
                invocation_dir
            };
            commands::ports::run(&action, target.as_deref(), &cwd, cli.json, all, yes, pid).await
        }
        Commands::Hosts(args) => commands::hosts::run(&args.action, cli.json, args.yes),
        Commands::Proxy(args) => {
            let network_args::ProxyArgs {
                action,
                detach,
                privileged_ports,
                replace,
                http_port,
                http_redirect_port,
                tls_port,
                public_tls_port,
                forwarder_config,
            } = args;
            let invocation_dir = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            let project_dir = if matches!(action.as_str(), "start" | "install") {
                project_root_for(&invocation_dir, cli.json)
            } else {
                invocation_dir
            };
            commands::proxy::run(commands::proxy::ProxyRunOptions {
                action: &action,
                project_dir: &project_dir,
                json_output: cli.json,
                detach,
                privileged_ports,
                replace,
                http_port,
                http_redirect_port,
                tls_port,
                public_tls_port,
                forwarder_config: forwarder_config.as_deref(),
            })
            .await
        }
        Commands::InternalHostsFile(_)
        | Commands::InternalSecurityPolicy(_)
        | Commands::InternalCertStore(_) => {
            unreachable!("privileged helpers return before normal command startup")
        }
        Commands::Tunnel(args) => Box::pin(async {
            args.validate_mode()?;
            let network_args::TunnelArgs {
                action,
                domain,
                org,
                tunnel_auth,
                auto_ack,
                session,
                no_inspect,
                inspect_port,
                ui,
                last,
                detail,
                filter,
                status,
                clear,
                replay_port,
                mut args,
            } = *args;
            if ui {
                args.push("--ui".to_string());
            }
            if let Some(last) = last {
                if last == "latest" {
                    args.push("--last".to_string());
                } else {
                    args.push(format!("--last={last}"));
                }
            }
            if let Some(detail) = detail {
                args.push(format!("--detail={detail}"));
            }
            if let Some(filter) = filter {
                args.push(format!("--filter={filter}"));
            }
            if let Some(status) = status {
                args.push(format!("--status={status}"));
            }
            if clear {
                args.push("--clear".to_string());
            }
            if let Some(replay_port) = replay_port {
                args.push(format!("--port={replay_port}"));
            }
            // Determine if action is a port number or a named action, rejecting
            // out-of-range numeric ports before any authentication check.
            let (effective_action, effective_port) = classify_tunnel_action(&action)?;
            let invocation_dir = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            let cwd = if matches!(
                effective_action,
                "claim" | "unclaim" | "release" | "list" | "ls" | "domains"
            ) {
                invocation_dir
            } else {
                project_root_for_state(&invocation_dir, cli.json)?
            };
            let auth_mode = tunnel_action_auth_mode(effective_action);
            let tunnel_relay_url =
                (auth_mode == TunnelAuthMode::Relay).then(lpm_tunnel::resolve_relay_url);
            let resolved_token = resolve_tunnel_bearer(
                client.session().map(|s| s.as_ref()),
                auth_mode,
                tunnel_relay_url.as_deref(),
            )
            .await?;
            commands::tunnel::run(
                &client,
                effective_action,
                resolved_token.as_deref(),
                effective_port,
                domain.as_deref(),
                org.as_deref(),
                cli.json,
                &cwd,
                &args,
                tunnel_auth,
                no_inspect,
                inspect_port,
                auto_ack,
                session.as_deref(),
                tunnel_relay_url.as_deref(),
            )
            .await
        }).await,
        Commands::Migrate(args) => {
            let lifecycle_args::MigrateArgs {
                skip_verify,
                no_npmrc,
                no_ci,
                ci,
                no_install,
                dry_run,
                allow_registry_change,
                force,
                rollback,
                update,
                yes: _yes,
            } = args;
            // `-y` is reserved (non-interactive flag) and intentionally
            // does NOT imply `--force`. The migrate flow has no
            // interactive prompts today; if the user wants to clobber
            // an existing lpm.lock they must pass `--force` explicitly.
            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            commands::migrate::run(
                &client,
                &cwd,
                skip_verify,
                no_npmrc,
                no_ci,
                ci,
                no_install,
                dry_run,
                allow_registry_change,
                force,
                rollback,
                update,
                cli.json,
            )
            .await
        }
        Commands::Vault(args) => commands::vault::run(&args.action, cli.json).await,
        Commands::SelfUpdate(args) => {
            let exe_before_update = lpm_common::LpmRoot::from_env()
                .ok()
                .and_then(|root| commands::cron::platform::resolve_stable_exe(root.root()).ok());
            match commands::self_update::run(cli.json, args.refresh, args.channel).await {
                Ok(run_outcome) => {
                    commands::cron::repair_dispatcher_after_self_update(
                        exe_before_update.as_deref(),
                    );
                    if run_outcome.applied {
                        let _ = std::io::Write::flush(&mut std::io::stdout());
                        commands::sessions::refresh_after_self_update(
                            run_outcome.installed_executable.as_deref(),
                            exe_before_update.as_deref(),
                            cli.json,
                        );
                    }
                    Ok(())
                }
                Err(error) => Err(error),
            }
        }
        Commands::Completions(_) => unreachable!("completions returned before startup"),
        Commands::Schema(args) => commands::schema::run(args.kind, args.out.as_deref()),
        Commands::Sessions(_) => unreachable!("sessions returned before async dispatch"),
        Commands::Cron(_) => unreachable!("cron returned before async dispatch"),
        Commands::InternalUpdateCheck => {
            // hidden subcommand — unconditionally refresh the
            // update cache. The parent already checked is_stale() before
            // spawning this. Runs in a detached child process.
            //
            // Exit immediately after the refresh attempt — must NOT fall
            // through to the common tail path which calls is_stale() +
            // spawn_background_update_check(). Without this early exit,
            // a failed refresh (lastCheck not updated) would recursively
            // spawn another internal-update-check child on every failure.
            update_check::refresh_cache_now().await;
            std::process::exit(0);
        }
        Commands::InternalSessionTunnel(args) => {
            let relay_url = lpm_tunnel::resolve_relay_url();
            let code = commands::tunnel::run_internal_session_tunnel(
                &client,
                &relay_url,
                &args.session_id,
                args.generation,
                args.public,
            )
            .await;
            if code == 0 {
                Ok(())
            } else {
                Err(lpm_common::LpmError::ExitCode(code))
            }
        }
        Commands::Verify(args) => {
            lpm_runner::shell::set_strict_scrub_env(false);
            announce_stripped_inherited_env_once(cli.json);
            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            let bare_verify = args.affected.is_none()
                && args.base.is_none()
                && args.filter.is_empty()
                && !args.fail_if_no_match
                && !args.no_cache
                && !cli.json;
            if bare_verify && commands::run::script_or_task_exists(&cwd, "verify")? {
                commands::run::run_external_shortcut(
                    &cwd,
                    &["verify".to_string()],
                    cli.json,
                    client.session().cloned(),
                    &client,
                )
                .await
            } else {
                commands::verify::run(
                    &cwd,
                    commands::verify::VerifyOptions {
                        affected: args.affected.clone(),
                        base: args.base.clone(),
                        filters: args.filter.clone(),
                        fail_if_no_match: args.fail_if_no_match,
                        no_cache: args.no_cache,
                        json: cli.json,
                        registry_url: Some(client.base_url().to_string()),
                    },
                )
                .await
            }
        }
        Commands::Workspace(_) => {
            unreachable!("handled in sync fast path before async dispatch")
        }
        Commands::InternalProfileSnapshot(args) => {
            commands::profile_snapshot::run(
                &client,
                args.verify.as_deref(),
                args.skip_store,
                args.prune_store,
            )
            .await
        }
        Commands::InternalTsTransform(_)
        | Commands::InternalNestedPm(_)
        | Commands::InternalSessionsMenu
        | Commands::InternalCronTick(_)
        | Commands::InternalCronRun(_)
        | Commands::InternalProxyService(_)
        | Commands::InternalVerifyRelease(_)
        | Commands::InternalPackageSignals(_) => {
            unreachable!("handled before async command dispatch")
        }
        Commands::External(args) => {
            lpm_runner::shell::set_strict_scrub_env(false);
            announce_stripped_inherited_env_once(cli.json);
            let cwd = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
            commands::run::run_external_shortcut(
                &cwd,
                &args,
                cli.json,
                client.session().cloned(),
                &client,
            )
            .await
        }
    }
    })
    .await;
    if let Some(reason) = client.ci_read_failure()
        && !crate::oidc::read_exchange_failure_was_shown(&reason)
        && result
            .as_ref()
            .err()
            .is_none_or(|error| !error.to_string().contains(&reason))
    {
        crate::oidc::report_read_exchange_failure(&reason, cli.json);
    }
    commands::remote_cache::finish_background_work(cli.json).await;
    // A command may exit before its last cache writes start, and the next one
    // then asks the registry again. Tests that count those requests can't have that.
    #[cfg(debug_assertions)]
    if std::env::var_os("LPM_INTERNAL_TEST_FINISH_CACHE_WRITES").is_some() {
        client.flush_pending_cache_writes().await;
    }

    super::install_timeline::finish(if result.is_ok() { "success" } else { "error" });

    // Update check: show notice from previous check (instant, no network).
    //
    // Suppress the banner whenever the just-run command was
    // `lpm self-update`, regardless of outcome. On failure the banner
    // would loop the user back into the same command that just errored;
    // on success the running PID is still the old binary while the
    // on-disk cache now reflects the just-upgraded `latest`, so the
    // banner predicate (`cache.latest > current`) fires and produces
    // the contradictory `Updated to 0.38.0` + `Update available:
    // 0.37.0 → 0.38.0` pair. The suppression is per-invocation; the
    // on-disk cache is untouched, so the next unrelated command still
    // surfaces the banner.
    finish_update_check(
        update_check,
        cli.json,
        suppress_banner,
        allow_background_update,
    );

    if let Err(e) = &result {
        exit_with_lpm_error(e, cli.json);
    }

    Ok(())
}

fn preflight_setup_ci(
    command: &Commands,
    registry_flag_requested: bool,
) -> std::result::Result<Option<commands::setup::CiSetupTarget>, lpm_common::LpmError> {
    let Commands::Setup(args) = command else {
        return Ok(None);
    };
    let SetupAction::Ci {
        target,
        env,
        registry: _,
        oidc,
    } = &args.action
    else {
        return Ok(None);
    };

    let raw_target = target.as_deref().ok_or_else(|| {
        lpm_common::LpmError::Internal(
            "the parser let `lpm setup ci` through without a target".into(),
        )
    })?;
    let target = commands::setup::CiSetupTarget::parse(raw_target)?;
    commands::setup::validate_ci_flags(target, env.is_some(), registry_flag_requested, *oidc)?;

    Ok(Some(target))
}

fn release_selection(args: ReleaseSelectionArgs) -> commands::release::ReleaseSelection {
    commands::release::ReleaseSelection {
        all: args.all,
        affected: args.affected,
        base: args.base,
        filter: args.filter,
        filter_prod: args.filter_prod,
        changed_files_ignore_pattern: args.changed_files_ignore_pattern,
        test_pattern: args.test_pattern,
        fail_if_no_match: args.fail_if_no_match,
    }
}

/// Lightweight default `lpm=warn` subscriber used when `--verbose`, `RUST_LOG`,
/// `LPM_INSTALL_TIMELINE_DIR`, and `--features tracy` are all inactive, avoiding
/// `EnvFilter`'s regex parser initialization while preserving every `lpm=warn`
/// diagnostic on stderr.
fn default_warn_log_subscriber() -> Box<dyn tracing::Subscriber + Send + Sync + 'static> {
    use tracing_subscriber::layer::{Layer as _, SubscriberExt as _};

    let stderr_ansi = lpm_cli_ui::color_policy::stderr_color_enabled();
    Box::new(
        tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .with_ansi(stderr_ansi)
                .with_writer(crate::live_region::TracingEvent::default)
                .with_target(false)
                .fmt_fields(crate::terminal_output::SanitizedTracingFields::default())
                .without_time()
                .with_filter(LpmDefaultWarnFilter),
        ),
    )
}

struct LpmDefaultWarnFilter;

impl LpmDefaultWarnFilter {
    fn matches(meta: &tracing::Metadata<'_>) -> bool {
        *meta.level() <= tracing::Level::WARN
            && meta.target().starts_with("lpm")
            && !LpmEventsFilter::is_excluded(meta)
    }
}

impl<S> tracing_subscriber::layer::Filter<S> for LpmDefaultWarnFilter
where
    S: tracing::Subscriber + for<'span> tracing_subscriber::registry::LookupSpan<'span>,
{
    fn enabled(
        &self,
        meta: &tracing::Metadata<'_>,
        _cx: &tracing_subscriber::layer::Context<'_, S>,
    ) -> bool {
        Self::matches(meta)
    }

    fn callsite_enabled(
        &self,
        meta: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        if Self::matches(meta) {
            tracing::subscriber::Interest::always()
        } else {
            tracing::subscriber::Interest::never()
        }
    }

    fn max_level_hint(&self) -> Option<tracing_subscriber::filter::LevelFilter> {
        Some(tracing_subscriber::filter::LevelFilter::WARN)
    }

    fn event_enabled(
        &self,
        event: &tracing::Event<'_>,
        _cx: &tracing_subscriber::layer::Context<'_, S>,
    ) -> bool {
        Self::matches(event.metadata())
    }
}

/// The subscriber that logs lpm's own events: on stderr and, with
/// `--features tracy`, in the Tracy GUI; and the install timeline's events,
/// when it records them, in `timeline`.
///
/// The timeline layer is omitted entirely when disabled rather than layered as
/// `Option::None`, because `Option<L>::register_callsite` returns
/// `Interest::always()` for `None` and overrides per-layer `Interest::never()`.
fn log_subscriber(
    filter: tracing_subscriber::EnvFilter,
    timeline: Option<super::install_timeline::TimelineLayer>,
) -> Box<dyn tracing::Subscriber + Send + Sync + 'static> {
    use tracing_subscriber::layer::{Layer as _, SubscriberExt as _};

    #[cfg(feature = "tracy")]
    let registry = tracing_subscriber::registry().with(lpm_events(
        tracing_tracy::TracyLayer::default(),
        filter.clone(),
    ));
    #[cfg(not(feature = "tracy"))]
    let registry = tracing_subscriber::registry();
    let stderr_ansi = lpm_cli_ui::color_policy::stderr_color_enabled();
    let base = registry.with(lpm_events(
        tracing_subscriber::fmt::layer()
            .with_ansi(stderr_ansi)
            .with_writer(crate::live_region::TracingEvent::default)
            .with_target(false)
            .fmt_fields(crate::terminal_output::SanitizedTracingFields::default())
            .without_time(),
        filter,
    ));
    match timeline {
        Some(layer) => Box::new(base.with(layer.with_filter(
            tracing_subscriber::filter::filter_fn(|metadata| {
                metadata.target() == super::install_timeline::TARGET
            }),
        ))),
        None => Box::new(base),
    }
}

/// Single composite filter combining `EnvFilter` with target exclusions so
/// `tracing-subscriber` never stacks two per-layer `Filtered` wrappers.
/// Stacking two per-layer filters on one layer leaves `enabled!` probes
/// returning `true` for excluded targets and corrupts thread-local filter
/// state for the following event.
struct LpmEventsFilter {
    inner: tracing_subscriber::EnvFilter,
}

impl LpmEventsFilter {
    fn is_excluded(metadata: &tracing::Metadata<'_>) -> bool {
        metadata.target() == super::install_timeline::TARGET || is_mcp_peer_detail(metadata)
    }
}

impl<S> tracing_subscriber::layer::Filter<S> for LpmEventsFilter
where
    S: tracing::Subscriber + for<'span> tracing_subscriber::registry::LookupSpan<'span>,
{
    fn enabled(
        &self,
        meta: &tracing::Metadata<'_>,
        cx: &tracing_subscriber::layer::Context<'_, S>,
    ) -> bool {
        !Self::is_excluded(meta)
            && <tracing_subscriber::EnvFilter as tracing_subscriber::layer::Filter<S>>::enabled(
                &self.inner,
                meta,
                cx,
            )
    }

    fn callsite_enabled(
        &self,
        meta: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        if Self::is_excluded(meta) {
            tracing::subscriber::Interest::never()
        } else {
            <tracing_subscriber::EnvFilter as tracing_subscriber::layer::Filter<S>>::callsite_enabled(
                &self.inner,
                meta,
            )
        }
    }

    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        <tracing_subscriber::EnvFilter as tracing_subscriber::layer::Filter<S>>::max_level_hint(
            &self.inner,
        )
    }

    fn event_enabled(
        &self,
        event: &tracing::Event<'_>,
        cx: &tracing_subscriber::layer::Context<'_, S>,
    ) -> bool {
        !Self::is_excluded(event.metadata())
            && <tracing_subscriber::EnvFilter as tracing_subscriber::layer::Filter<S>>::event_enabled(
                &self.inner,
                event,
                cx,
            )
    }

    fn on_new_span(
        &self,
        attrs: &tracing::span::Attributes<'_>,
        id: &tracing::span::Id,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        <tracing_subscriber::EnvFilter as tracing_subscriber::layer::Filter<S>>::on_new_span(
            &self.inner,
            attrs,
            id,
            ctx,
        );
    }

    fn on_record(
        &self,
        id: &tracing::span::Id,
        values: &tracing::span::Record<'_>,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        <tracing_subscriber::EnvFilter as tracing_subscriber::layer::Filter<S>>::on_record(
            &self.inner,
            id,
            values,
            ctx,
        );
    }

    fn on_enter(&self, id: &tracing::span::Id, ctx: tracing_subscriber::layer::Context<'_, S>) {
        <tracing_subscriber::EnvFilter as tracing_subscriber::layer::Filter<S>>::on_enter(
            &self.inner,
            id,
            ctx,
        );
    }

    fn on_exit(&self, id: &tracing::span::Id, ctx: tracing_subscriber::layer::Context<'_, S>) {
        <tracing_subscriber::EnvFilter as tracing_subscriber::layer::Filter<S>>::on_exit(
            &self.inner,
            id,
            ctx,
        );
    }

    fn on_close(&self, id: tracing::span::Id, ctx: tracing_subscriber::layer::Context<'_, S>) {
        <tracing_subscriber::EnvFilter as tracing_subscriber::layer::Filter<S>>::on_close(
            &self.inner,
            id,
            ctx,
        );
    }
}

/// `layer` with lpm's own events at the level `filter` allows, never the
/// install timeline's. The composite filter preserves `filter`'s level hint so
/// callers can skip work for a level nothing logs at.
fn lpm_events<S>(
    layer: impl tracing_subscriber::Layer<S>,
    filter: tracing_subscriber::EnvFilter,
) -> impl tracing_subscriber::Layer<S>
where
    S: tracing::Subscriber + for<'span> tracing_subscriber::registry::LookupSpan<'span>,
{
    layer.with_filter(LpmEventsFilter { inner: filter })
}

/// Whether an event or span comes from the MCP SDK at a level it uses to
/// log what the peer sent: client requests and handshake values at debug
/// and info, refusals built from them at warn. An editor keeps
/// `lpm mcp serve`'s stderr in its logs, and those values can carry
/// credentials, so only the SDK's errors, about its own transport, are
/// shown whatever `RUST_LOG` asks for.
fn is_mcp_peer_detail(metadata: &tracing::Metadata<'_>) -> bool {
    let target = metadata.target();
    (target == "rmcp" || target.starts_with("rmcp::")) && *metadata.level() > tracing::Level::ERROR
}

#[allow(clippy::too_many_arguments)]
fn preflight_focus_before_verify_deps(
    cwd: &std::path::Path,
    workspace_mode: bool,
    filters: &[String],
    filter_prod: &[String],
    changed_files_ignore_pattern: &[String],
    test_pattern: &[String],
    affected: bool,
    base_ref: &str,
) -> Result<(), lpm_common::LpmError> {
    if !crate::workspace_focus::has_potential_focus_near(cwd) {
        return Ok(());
    }
    if !workspace_mode {
        crate::workspace_focus::check_project_dir_within_focus(cwd)?;
        return Ok(());
    }
    let Some(workspace) = lpm_workspace::discover_workspace(cwd)
        .map_err(|err| lpm_common::LpmError::Workspace(err.to_string()))?
    else {
        return Ok(());
    };
    let graph = lpm_task::graph::WorkspaceGraph::from_workspace(&workspace);
    let focus = crate::workspace_focus::resolve_workspace_focus_for_gate(&workspace, &graph)?;
    if !focus.active {
        return Ok(());
    }
    let target_set = crate::workspace_select::select_workspace_target_set(
        &graph,
        &workspace.root,
        filters,
        filter_prod,
        changed_files_ignore_pattern,
        test_pattern,
        affected,
        base_ref,
    )?;
    let seeds =
        affected.then(|| crate::workspace_focus::minimal_affected_seeds(&graph, &target_set));
    crate::workspace_focus::check_targets_within_focus(
        &workspace,
        &graph,
        &focus,
        &target_set,
        seeds.as_ref(),
        filters.is_empty() && filter_prod.is_empty() && !affected,
    )?;
    Ok(())
}

fn resolve_command_cwd(
    explicit_cwd: Option<std::path::PathBuf>,
) -> Result<std::path::PathBuf, lpm_common::LpmError> {
    let current = std::env::current_dir().map_err(lpm_common::LpmError::Io)?;
    let Some(dir) = explicit_cwd else {
        return Ok(current);
    };
    let resolved = if dir.is_absolute() {
        dir
    } else {
        current.join(dir)
    };
    match std::fs::metadata(&resolved) {
        Ok(metadata) if metadata.is_dir() => {
            std::fs::canonicalize(&resolved).map_err(lpm_common::LpmError::Io)
        }
        Ok(_) => Err(lpm_common::LpmError::ProjectFile(format!(
            "--cwd path is not a directory: {}",
            resolved.display()
        ))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Err(lpm_common::LpmError::NotFound(format!(
                "--cwd directory does not exist: {}",
                resolved.display()
            )))
        }
        Err(error) => Err(lpm_common::LpmError::Io(error)),
    }
}

/// Enforce the metadata-only cron Vault environment approval gate on `lpm env`
/// subcommands before `lpm-cli-env` touches folder links or key storage.
fn check_cron_env_subcommand_approval(
    project_dir: &std::path::Path,
    extra: &[String],
) -> Result<(), lpm_common::LpmError> {
    if !std::env::var_os("LPM_CRON").is_some_and(|v| v == "1") {
        return Ok(());
    }

    let mut subcommand: Option<&str> = None;
    let mut explicit_env: Option<&str> = None;
    let mut script_target: Option<&str> = None;
    let mut accesses_all_envs = false;
    let mut has_cloud = false;
    let mut has_undo = false;
    let mut has_platform_target = false;
    let mut after_double_dash = false;
    let mut positionals: Vec<&str> = Vec::new();

    let mut iter = extra.iter();
    while let Some(arg) = iter.next() {
        if !after_double_dash {
            if arg == "--" {
                after_double_dash = true;
                continue;
            }
            if arg == "--help" || arg == "-h" {
                return Ok(());
            }
            if arg == "--env" || arg == "-e" {
                if let Some(val) = iter.next() {
                    explicit_env = Some(val.as_str());
                }
                continue;
            }
            if let Some(val) = arg
                .strip_prefix("--env=")
                .or_else(|| arg.strip_prefix("-e="))
            {
                explicit_env = Some(val);
                continue;
            }
            if arg == "--script" {
                if let Some(val) = iter.next() {
                    script_target = Some(val.as_str());
                }
                continue;
            }
            if let Some(val) = arg.strip_prefix("--script=") {
                script_target = Some(val);
                continue;
            }
            if arg == "--all" || arg == "--all-envs" {
                accesses_all_envs = true;
                continue;
            }
            if arg == "--cloud" {
                has_cloud = true;
                continue;
            }
            if arg == "--undo" {
                has_undo = true;
                let _ = iter.next();
                continue;
            }
            if arg.starts_with("--undo=") {
                has_undo = true;
                continue;
            }
            if matches!(arg.as_str(), "--to" | "--from" | "--platform") {
                has_platform_target = true;
                let _ = iter.next();
                continue;
            }
            if arg.starts_with("--to=")
                || arg.starts_with("--from=")
                || arg.starts_with("--platform=")
            {
                has_platform_target = true;
                continue;
            }
            if arg.starts_with('-') {
                // Skip known value-taking `lpm env` flags so their values are not
                // misinterpreted as subcommands or positional environment names.
                if matches!(
                    arg.as_str(),
                    "--file"
                        | "-f"
                        | "--format"
                        | "--service"
                        | "--stage"
                        | "--before"
                        | "--key"
                        | "--vault-id"
                        | "--from-file"
                        | "--out-dir"
                        | "--adapter"
                        | "--source"
                        | "--limit"
                ) {
                    let _ = iter.next();
                }
                continue;
            }
        }
        if subcommand.is_none() {
            subcommand = Some(arg.as_str());
        } else {
            positionals.push(arg.as_str());
        }
    }

    // Scope implicit-profile reuse strictly to single-profile read commands
    // (`print`, and `inspect` without `--script`) when `--env` is absent so
    // multi-env commands (`diff`, `copy`, `check`, `push`, `pull`, `inspect --script`)
    // never overwrite their target environment with the preloaded cron profile.
    if matches!(subcommand, Some("print" | "inspect"))
        && script_target.is_none()
        && explicit_env.is_none()
    {
        lpm_runner::dotenv::set_cron_cli_explicit_env(None);
    }

    // Non-Vault-value allowlist: subcommands that never read or mutate Vault secrets.
    if matches!(
        subcommand,
        Some(
            "help"
                | "schema"
                | "example"
                | "generate"
                | "links"
                | "unpair"
                | "pair"
                | "list-remote"
                | "ls-remote"
                | "rotate-sharing-key"
        )
    ) {
        return Ok(());
    }

    // Destructive cloud Vault deletion can target any remote Vault by
    // `--vault-id` even from a directory without `lpm.json`; always fail closed
    // under cron before the local-Vault early return.
    if matches!(subcommand, Some("delete" | "rm" | "unset")) && has_cloud {
        return lpm_runner::dotenv::check_cron_vault_env_access_with_literals(
            project_dir,
            &[],
            &[],
            true,
            true,
            None,
        );
    }

    let config_result =
        lpm_runner::lpm_json::read_lpm_json_with_workspace_env_contract(project_dir);
    let config_err = config_result.is_err();
    let config = config_result.ok().flatten();

    // Non-vault projects need no Vault approval check.
    let has_vault = config.as_ref().and_then(|c| c.vault.as_deref()).is_some()
        || lpm_runner::dotenv::project_has_linked_vault_metadata(project_dir);
    if !has_vault {
        return Ok(());
    }
    if config_err {
        return lpm_runner::dotenv::check_cron_vault_env_access_with_literals(
            project_dir,
            &[],
            &[],
            true,
            false,
            None,
        );
    }

    let mut owned_envs: Vec<String> = Vec::new();
    let mut literal_envs: Vec<&'static str> = Vec::new();
    match subcommand {
        // Single-implicit-profile reuse: when `--env` is absent, allow if the
        // cron job has an approved profile for this project (reusing it without
        // checking literal `"default"`); when `--env` is given, validate strictly.
        Some("print") => {
            if let Some(e) = explicit_env {
                owned_envs.push(e.to_owned());
            } else if !accesses_all_envs {
                if lpm_runner::dotenv::cron_preloaded_env_for_project(project_dir).is_some() {
                    return Ok(());
                }
                literal_envs.push(lpm_env::DEFAULT_ENVIRONMENT);
            }
        }
        Some("inspect") if script_target.is_none() => {
            if let Some(e) = explicit_env {
                owned_envs.push(e.to_owned());
            } else if !accesses_all_envs {
                if lpm_runner::dotenv::cron_preloaded_env_for_project(project_dir).is_some() {
                    return Ok(());
                }
                literal_envs.push(lpm_env::DEFAULT_ENVIRONMENT);
            }
        }
        // Single literal-`"default"` commands (plus bare `lpm env`): when
        // `--env` is explicit, validate with alias resolution; when omitted,
        // those commands open the literal `"default"` storage key directly
        // without resolving `env.default` aliases.
        None | Some("get" | "list" | "export" | "set" | "validate" | "import") => {
            if let Some(e) = explicit_env {
                owned_envs.push(e.to_owned());
            } else {
                literal_envs.push(lpm_env::DEFAULT_ENVIRONMENT);
            }
        }
        Some("delete" | "rm" | "unset") if !has_cloud => {
            if let Some(e) = explicit_env {
                owned_envs.push(e.to_owned());
            } else {
                literal_envs.push(lpm_env::DEFAULT_ENVIRONMENT);
            }
        }
        // Positional multi-env commands: validate EVERY positional env arg
        // (including after `--` and 1-arg `diff production`).
        Some("copy" | "cp") => {
            if let Some(e) = explicit_env {
                owned_envs.push(e.to_owned());
            }
            if positionals.is_empty() {
                literal_envs.push(lpm_env::DEFAULT_ENVIRONMENT);
            } else {
                for &pos in &positionals {
                    owned_envs.push(pos.to_owned());
                }
            }
        }
        Some("diff") => {
            if let Some(e) = explicit_env {
                owned_envs.push(e.to_owned());
            }
            for &pos in &positionals {
                owned_envs.push(pos.to_owned());
            }
            if owned_envs.is_empty() {
                literal_envs.push(lpm_env::DEFAULT_ENVIRONMENT);
            }
        }
        // Conditionally single-env commands: require explicit `--env` (and safe
        // scoping flags), otherwise fail closed.
        Some("rollback") if !has_undo && explicit_env.is_some() => {
            if let Some(e) = explicit_env {
                owned_envs.push(e.to_owned());
            }
        }
        Some("push" | "pull") if has_platform_target && explicit_env.is_some() => {
            if let Some(e) = explicit_env {
                owned_envs.push(e.to_owned());
            }
        }
        Some("check") if explicit_env.is_some() => {
            if let Some(e) = explicit_env {
                owned_envs.push(e.to_owned());
            }
        }
        Some("inspect") if explicit_env.is_some() => {
            if let Some(e) = explicit_env {
                owned_envs.push(e.to_owned());
            }
        }
        // All-environment / dynamic-environment commands and any unrecognized
        // subcommand fail closed.
        Some(_) => {
            accesses_all_envs = true;
        }
    }

    let refs: Vec<&str> = owned_envs.iter().map(String::as_str).collect();
    lpm_runner::dotenv::check_cron_vault_env_access_with_literals(
        project_dir,
        &refs,
        &literal_envs,
        accesses_all_envs,
        false,
        config.as_ref(),
    )
}

#[cfg(test)]
mod log_layer_tests {
    use std::sync::{Arc, Mutex};
    use tracing::Subscriber as _;
    use tracing::level_filters::LevelFilter;
    use tracing_subscriber::layer::SubscriberExt as _;

    #[derive(Clone, Default)]
    struct CaptureLayer {
        targets: Arc<Mutex<Vec<String>>>,
    }

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for CaptureLayer {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            self.targets
                .lock()
                .unwrap()
                .push(event.metadata().target().to_owned());
        }
    }

    #[test]
    fn the_subscriber_s_level_hint_is_the_log_filter_s() {
        for (filter, level) in [
            ("lpm=warn", LevelFilter::WARN),
            ("lpm=debug,reqwest=debug", LevelFilter::DEBUG),
        ] {
            let subscriber =
                super::log_subscriber(tracing_subscriber::EnvFilter::new(filter), None);
            assert_eq!(subscriber.max_level_hint(), Some(level), "{filter}");
        }
        assert_eq!(
            super::default_warn_log_subscriber().max_level_hint(),
            Some(LevelFilter::WARN)
        );
        use tracing_subscriber::Layer as _;

        let capture = CaptureLayer::default();
        let default_sub = tracing_subscriber::registry()
            .with(capture.clone().with_filter(super::LpmDefaultWarnFilter));
        tracing::subscriber::with_default(default_sub, || {
            tracing::warn!(target: "lpm_runner::dotenv", "dotenv warning");
            tracing::error!(target: "lpm_runtime", "runtime error");
            tracing::info!(target: "lpm_runner::dotenv", "dotenv info");
            tracing::warn!(target: "reqwest", "third-party warning");
            tracing::warn!(
                target: super::super::install_timeline::TARGET,
                "timeline warning"
            );
        });
        assert_eq!(
            *capture.targets.lock().unwrap(),
            vec!["lpm_runner::dotenv".to_string(), "lpm_runtime".to_string()]
        );
    }

    #[test]
    fn verbose_log_filter_disables_install_timeline_without_dropping_subsequent_warnings() {
        use tracing::callsite::Callsite as _;

        // Check callsite interest directly on the production `log_subscriber`
        // (with timeline capture disabled) so both the optional timeline layer
        // wiring and `LpmEventsFilter` are exercised without interference from
        // parallel tests in the same process.
        let prod_subscriber = super::log_subscriber(
            tracing_subscriber::EnvFilter::new("lpm=debug,reqwest=debug"),
            None,
        );
        static __CALLSITE: tracing::callsite::DefaultCallsite = tracing::callsite2! {
            name: "test_timeline_debug_probe",
            kind: tracing::metadata::Kind::HINT,
            target: super::super::install_timeline::TARGET,
            level: tracing::Level::DEBUG,
            fields:
        };
        assert!(
            prod_subscriber
                .register_callsite(__CALLSITE.metadata())
                .is_never(),
            "production log_subscriber(..., None) must register Interest::never() for lpm_install_timeline under lpm=debug"
        );
        assert_eq!(prod_subscriber.max_level_hint(), Some(LevelFilter::DEBUG));

        let capture = CaptureLayer::default();
        let subscriber = tracing_subscriber::registry().with(super::lpm_events(
            capture.clone(),
            tracing_subscriber::EnvFilter::new("lpm=debug,reqwest=debug"),
        ));
        assert!(
            subscriber
                .register_callsite(__CALLSITE.metadata())
                .is_never(),
            "lpm_events must register Interest::never() for lpm_install_timeline under lpm=debug"
        );

        tracing::subscriber::with_default(subscriber, || {
            tracing::debug!(
                target: super::super::install_timeline::TARGET,
                "must be filtered out"
            );
            tracing::warn!(target: "lpm::test_after_timeline_probe", "must not be dropped");
        });

        let targets = capture.targets.lock().unwrap();
        assert_eq!(
            targets.as_slice(),
            &["lpm::test_after_timeline_probe"],
            "subsequent warning must be delivered and timeline event must stay suppressed"
        );
    }

    #[test]
    fn rust_log_env_filter_matches_upstream_parsing_without_panicking_or_mangling_matchers() {
        for raw in [
            "trace",
            "TRACE",
            "5",
            "my_app",
            "my_app=",
            "my_app=5",
            "my_app=trace",
            "my_app=TRACE,lpm=info",
            "info,my_app",
            "[req]",
            "my_app[req]",
            "my_app[req{id=1}]=trace,other=warn",
            "my_app[req{ratio=1.0}]=trace",
            "[s{ratio=1.0}]=trace",
            "lpm=debug, hyper",
            "info, my_app",
            "lpm=debug, info",
            "lpm=info,\tmy_app",
            "info, trace",
            " trace,lpm=debug",
            "info, é",
            " é",
            "info ",
            "lpm=debug,info ",
            "lpm=trace, [req]",
            "[{id}]=debug",
            "app[{id}]=debug",
            "warn,[{id}]=debug",
            "lpm=debug",
            "",
        ] {
            let expected = tracing_subscriber::EnvFilter::try_new(raw)
                .unwrap_or_else(|err| panic!("upstream EnvFilter rejected {raw:?}: {err}"));
            let actual = super::env_filter_from_rust_log(Some(raw), "lpm=warn");
            assert_eq!(
                actual.to_string(),
                expected.to_string(),
                "filter representation must match upstream for {raw:?}"
            );
            assert_eq!(
                actual.max_level_hint(),
                expected.max_level_hint(),
                "max_level_hint must match upstream for {raw:?}"
            );
        }

        // Malformed directives and leading-whitespace non-ASCII delimiters must
        // fall back cleanly to the default filter without panicking.
        for malformed in [
            "my_app= trace",
            "my_app=trace ",
            "my_app= ",
            "info, my_app=trace",
            "xxx=invalid, β=info",
            "info, β=info",
            " β=info",
        ] {
            let fallback = super::env_filter_from_rust_log(Some(malformed), "lpm=warn");
            assert_eq!(
                fallback.to_string(),
                "lpm=warn",
                "malformed {malformed:?} must fall back to default filter"
            );
        }

        // Verify whole-number float field matchers keep their F64 type.
        let float_capture = CaptureLayer::default();
        let float_subscriber = tracing_subscriber::registry().with(super::lpm_events(
            float_capture.clone(),
            super::env_filter_from_rust_log(Some("[s{ratio=1.0}]=trace"), "lpm=warn"),
        ));
        tracing::subscriber::with_default(float_subscriber, || {
            let _f64_span = tracing::debug_span!("s", ratio = 1.0_f64).entered();
            tracing::debug!(target: "lpm::float_match", "matches f64");
        });
        assert_eq!(
            float_capture.targets.lock().unwrap().as_slice(),
            &["lpm::float_match"],
            "whole-number float matcher must still match f64 span fields"
        );

        let fallback_filter = super::env_filter_from_rust_log(None, "lpm=warn");
        assert_eq!(fallback_filter.max_level_hint(), Some(LevelFilter::WARN));
    }
}

#[cfg(test)]
mod update_check_dispatch_tests {
    use clap::Parser as _;
    use std::ffi::OsString;

    fn isolated_update_env(
        home: &std::path::Path,
        disable_update_check: bool,
    ) -> crate::test_env::ScopedEnv {
        let home_os = home.as_os_str().to_owned();
        crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(home_os.clone())),
            ("LPM_TEST_SELF_UPDATE_ACCOUNT_HOME", Some(home_os)),
            (
                "LPM_NO_UPDATE_CHECK",
                disable_update_check.then(|| OsString::from("1")),
            ),
            ("CI", None),
            ("GITHUB_ACTIONS", None),
            ("LPM_PROVENANCE_ENFORCE", None),
        ])
    }

    #[test]
    fn non_sync_command_continues_async_without_starting_update_check() {
        if !crate::test_env::alone_in_a_process(
            "cli::dispatch::update_check_dispatch_tests::non_sync_command_continues_async_without_starting_update_check",
        ) {
            return;
        }
        let home = tempfile::tempdir().unwrap();
        let _env = isolated_update_env(home.path(), false);

        let cli = crate::Cli::try_parse_from(["lpm", "env", "pair"]).unwrap();
        match super::try_run_sync_command(cli) {
            super::SyncDispatch::ContinueAsync(_, pending, _) => assert!(pending.is_none()),
            super::SyncDispatch::Handled(_) => panic!("env pair must continue async"),
        }
    }

    #[test]
    fn sync_fallback_forwards_in_flight_update_check_and_async_reuses_it() {
        if !crate::test_env::alone_in_a_process(
            "cli::dispatch::update_check_dispatch_tests::sync_fallback_forwards_in_flight_update_check_and_async_reuses_it",
        ) {
            return;
        }
        let home = tempfile::tempdir().unwrap();
        let _env = isolated_update_env(home.path(), false);
        let starts_before = crate::update_check::PendingUpdateCheck::start_count();

        let cli = crate::Cli::try_parse_from(["lpm", "env", "pull"]).unwrap();
        match super::try_run_sync_command(cli) {
            super::SyncDispatch::ContinueAsync(cli, pending, _) => {
                let pending = pending.expect("sync-eligible fallback must forward update check");
                assert!(pending.has_inflight_lookup());
                assert_eq!(
                    crate::update_check::PendingUpdateCheck::start_count(),
                    starts_before + 1
                );

                let command = cli.command.as_ref().unwrap();
                let reused = super::resolve_async_update_check(
                    command,
                    cli.json,
                    false,
                    super::command_allows_background_update(command),
                    Some(pending),
                )
                .expect("async stage must keep the forwarded update check");
                assert_eq!(
                    crate::update_check::PendingUpdateCheck::start_count(),
                    starts_before + 1,
                    "async stage must reuse the forwarded update check without calling start() again"
                );
                assert!(reused.has_inflight_lookup());
                // Join before `_env` restores process environment variables.
                let _ = reused.finish();
            }
            super::SyncDispatch::Handled(_) => panic!("env pull must fall back to async"),
        }
    }

    #[test]
    fn disabled_update_check_skips_spawning_lookup_thread_on_sync_fallback() {
        if !crate::test_env::alone_in_a_process(
            "cli::dispatch::update_check_dispatch_tests::disabled_update_check_skips_spawning_lookup_thread_on_sync_fallback",
        ) {
            return;
        }
        let home = tempfile::tempdir().unwrap();
        let _env = isolated_update_env(home.path(), true);

        let cli = crate::Cli::try_parse_from(["lpm", "env", "pull"]).unwrap();
        match super::try_run_sync_command(cli) {
            super::SyncDispatch::ContinueAsync(_, pending, _) => {
                let pending = pending.expect("fallback still returns PendingUpdateCheck wrapper");
                assert!(!pending.has_inflight_lookup());
                let _ = pending.finish();
            }
            super::SyncDispatch::Handled(_) => panic!("env pull must fall back to async"),
        }
    }

    #[test]
    fn graph_with_query_selector_continues_async() {
        if !crate::test_env::alone_in_a_process(
            "cli::dispatch::update_check_dispatch_tests::graph_with_query_selector_continues_async",
        ) {
            return;
        }
        let home = tempfile::tempdir().unwrap();
        let _env = isolated_update_env(home.path(), true);

        let cli = crate::Cli::try_parse_from(["lpm", "graph", "--query", ":root"]).unwrap();
        match super::try_run_sync_command(cli) {
            super::SyncDispatch::ContinueAsync(_, pending, _) => assert!(pending.is_none()),
            super::SyncDispatch::Handled(_) => {
                panic!("graph --query must continue to the async path")
            }
        }
    }

    #[test]
    fn local_graph_and_why_dispatch_synchronously() {
        if !crate::test_env::alone_in_a_process(
            "cli::dispatch::update_check_dispatch_tests::local_graph_and_why_dispatch_synchronously",
        ) {
            return;
        }
        let home = tempfile::tempdir().unwrap();
        let _env = isolated_update_env(home.path(), true);
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"sync-graph-test","version":"1.0.0","dependencies":{"alpha":"^1.0.0"}}"#,
        )
        .unwrap();
        let mut lockfile = lpm_lockfile::Lockfile::new();
        let alpha_id = lpm_common::PackageInstanceId::derive(
            "alpha",
            "1.0.0",
            "registry+https://registry.npmjs.org",
            "alpha",
        );
        lockfile.packages.push(lpm_lockfile::LockedPackage {
            instance_id: Some(alpha_id),
            name: "alpha".to_string(),
            version: "1.0.0".to_string(),
            source: Some("registry+https://registry.npmjs.org".to_string()),
            integrity: None,
            ..Default::default()
        });
        lockfile.root_resolutions.insert(
            "alpha".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(alpha_id),
                package: "alpha".to_string(),
                version: "1.0.0".to_string(),
                source: Some("registry+https://registry.npmjs.org".to_string()),
            },
        );
        lockfile
            .write_to_file(&project.path().join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        let prev_cwd = std::env::current_dir().unwrap();
        std::env::set_current_dir(project.path()).unwrap();
        let graph_cli = crate::Cli::try_parse_from(["lpm", "graph", "--format", "stats"]).unwrap();
        let graph_dispatch = super::try_run_sync_command(graph_cli);
        let why_cli = crate::Cli::try_parse_from(["lpm", "why", "alpha"]).unwrap();
        let why_dispatch = super::try_run_sync_command(why_cli);
        std::env::set_current_dir(prev_cwd).unwrap();

        assert!(matches!(
            graph_dispatch,
            super::SyncDispatch::Handled(Ok(()))
        ));
        assert!(matches!(why_dispatch, super::SyncDispatch::Handled(Ok(()))));
    }

    #[test]
    fn needs_update_check_requires_visible_banner_or_background_update() {
        assert!(!super::needs_update_check(true, false, false));
        assert!(super::needs_update_check(true, false, true));
        assert!(super::needs_update_check(false, false, false));
        assert!(!super::needs_update_check(false, true, false));
    }

    #[test]
    fn strip_first_double_dash_separator_preserves_second_when_clap_consumed_first() {
        let raw_unconsumed: Vec<std::ffi::OsString> = [
            "lpm",
            "create",
            "vite",
            "my-app",
            "--",
            "--template",
            "react",
            "--",
            "--extra",
        ]
        .into_iter()
        .map(std::ffi::OsString::from)
        .collect();
        let parsed_unconsumed: Vec<String> =
            ["my-app", "--", "--template", "react", "--", "--extra"]
                .into_iter()
                .map(str::to_owned)
                .collect();
        assert_eq!(
            super::strip_first_double_dash_separator_if_unconsumed(
                &parsed_unconsumed,
                &raw_unconsumed,
            ),
            ["my-app", "--template", "react", "--", "--extra"]
        );

        let raw_consumed: Vec<std::ffi::OsString> =
            ["lpm", "create", "vite", "--", "my-app", "--", "--example"]
                .into_iter()
                .map(std::ffi::OsString::from)
                .collect();
        let parsed_consumed: Vec<String> = ["my-app", "--", "--example"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            super::strip_first_double_dash_separator_if_unconsumed(&parsed_consumed, &raw_consumed,),
            ["my-app", "--", "--example"]
        );
    }

    #[test]
    fn register_known_projects_if_missing_only_writes_unseen_canonical_paths() {
        let temp = tempfile::tempdir().unwrap();
        let registry_path = temp.path().join("known-projects.json");
        let root = temp.path().join("ws");
        let pkg_a = root.join("packages/a");
        let pkg_b = root.join("packages/b");
        std::fs::create_dir_all(&pkg_a).unwrap();
        std::fs::create_dir_all(&pkg_b).unwrap();

        let canon_root = std::fs::canonicalize(&root).unwrap();
        let canon_a = std::fs::canonicalize(&pkg_a).unwrap();
        let canon_b = std::fs::canonicalize(&pkg_b).unwrap();

        super::register_known_projects_if_missing_at(
            &registry_path,
            &[canon_root.clone(), canon_a.clone(), canon_a.clone()],
        );
        let first = lpm_common::known_projects::try_load(&registry_path).unwrap();
        let first_paths: Vec<_> = first.projects.iter().map(|e| e.path.clone()).collect();
        assert_eq!(first_paths.len(), 2);
        assert!(first_paths.contains(&canon_root));
        assert!(first_paths.contains(&canon_a));

        // Re-running with already-registered canonical paths must be a no-op.
        let before_bytes = std::fs::read(&registry_path).unwrap();
        super::register_known_projects_if_missing_at(
            &registry_path,
            &[canon_root.clone(), canon_a.clone()],
        );
        assert_eq!(std::fs::read(&registry_path).unwrap(), before_bytes);

        // Adding one new target registers only the missing entry while keeping existing ones.
        super::register_known_projects_if_missing_at(
            &registry_path,
            &[canon_root.clone(), canon_a.clone(), pkg_b],
        );
        let second = lpm_common::known_projects::try_load(&registry_path).unwrap();
        let second_paths: Vec<_> = second.projects.iter().map(|e| e.path.clone()).collect();
        assert_eq!(second_paths.len(), 3);
        assert!(second_paths.contains(&canon_root));
        assert!(second_paths.contains(&canon_a));
        assert!(second_paths.contains(&canon_b));
    }

    #[test]
    fn cli_registry_notice_redacts_secrets_filters_non_npm_specs_and_reports_scoped_routes() {
        let _env = crate::test_env::ScopedEnv::update([
            ("NPM_CONFIG_REGISTRY", None),
            ("npm_config_registry", None),
        ]);

        let redacted = super::redact_registry_url_for_notice(
            "https://user:pass@reg.example.com/api?token=SECRET#FRAG",
        );
        assert_eq!(redacted, "https://reg.example.com/api");
        for secret in ["user", "pass", "SECRET", "FRAG"] {
            assert!(!redacted.contains(secret), "leaked {secret} in {redacted}");
        }
        let malformed =
            super::redact_registry_url_for_notice("https://user:pass@[bad-host?token=SECRET#FRAG");
        for secret in ["user", "pass", "SECRET", "FRAG"] {
            assert!(
                !malformed.contains(secret),
                "leaked {secret} in {malformed}"
            );
        }

        for non_npm in [
            "./loc",
            "../x",
            "/abs/pkg",
            r"C:\pkg",
            "owner/repo",
            "owner/repo#main",
            "git@github.com:org/repo.git",
            "git+https://github.com/org/repo.git",
            "https://example.com/pkg.tgz",
            "npm:@lpm.dev/owner.pkg@1.0.0",
            "my-alias@npm:@lpm.dev/owner.pkg@1.0.0",
            "@lpm.dev/owner.pkg@1.0.0",
            "jsr:@std/path",
            "file:./local",
            "workspace:*",
            "loc.tgz",
            "archive.tar.gz",
            "PKG.TGZ",
        ] {
            assert!(
                super::npm_package_name_from_cli_spec(non_npm).is_none(),
                "{non_npm} must not be classified as an npm registry spec"
            );
        }
        assert_eq!(
            super::npm_package_name_from_cli_spec("ms@2.1.3").as_deref(),
            Some("ms")
        );
        assert_eq!(
            super::npm_package_name_from_cli_spec("@corp/pkg@^1.0.0").as_deref(),
            Some("@corp/pkg")
        );
        assert_eq!(
            super::npm_package_name_from_cli_spec("compat@npm:react@18").as_deref(),
            Some("react")
        );

        let temp = tempfile::tempdir().unwrap();
        let client = lpm_registry::RegistryClient::new();

        // Bare install in an empty package.json emits no notice.
        std::fs::write(
            temp.path().join("package.json"),
            r#"{"name":"empty-app","version":"1.0.0"}"#,
        )
        .unwrap();
        let bare_install = super::super::format::parse_cli_from_args([
            "lpm",
            "--registry",
            "https://lpm.dev",
            "install",
        ])
        .unwrap();
        assert!(
            super::build_cli_registry_lpm_only_notice_at(
                temp.path(),
                bare_install.command.as_ref().unwrap(),
                true,
                "https://lpm.dev",
                None,
                &client,
            )
            .is_none(),
            "empty package.json must not emit cli_registry_lpm_only notice"
        );

        // Bare install with a scoped package uses the scoped .npmrc route URL.
        std::fs::write(
            temp.path().join("package.json"),
            r#"{"name":"scoped-app","version":"1.0.0","dependencies":{"@corp/pkg":"^1.0.0"}}"#,
        )
        .unwrap();
        std::fs::write(
            temp.path().join(".npmrc"),
            "@corp:registry=https://npm.corp.example/\n",
        )
        .unwrap();
        let notice = super::build_cli_registry_lpm_only_notice_at(
            temp.path(),
            bare_install.command.as_ref().unwrap(),
            true,
            "https://lpm.dev?token=SECRET#FRAG",
            None,
            &client,
        )
        .expect("scoped npm dependency should emit notice");
        assert_eq!(notice.registry, "https://lpm.dev");
        assert_eq!(notice.npm_registry, "https://npm.corp.example");
        assert!(
            notice.message.contains("https://npm.corp.example")
                && !notice.message.contains("SECRET")
                && !notice.message.contains("FRAG"),
            "unexpected notice: {}",
            notice.message
        );

        // Mixed routes (`@corp/pkg` + `ms`) must check every package route:
        // (a) `--registry https://npm.corp.example` still warns for `ms` using registry.npmjs.org;
        // (b) `--registry https://lpm.dev` reports both differing registries.
        std::fs::write(
            temp.path().join("package.json"),
            r#"{"name":"mixed-app","version":"1.0.0","dependencies":{"@corp/pkg":"^1.0.0","ms":"^2.1.0"}}"#,
        )
        .unwrap();
        let corp_cli_notice = super::build_cli_registry_lpm_only_notice_at(
            temp.path(),
            bare_install.command.as_ref().unwrap(),
            true,
            "https://npm.corp.example",
            None,
            &client,
        )
        .expect("mixed routes must still warn when unscoped package routes to registry.npmjs.org");
        assert_eq!(corp_cli_notice.npm_registry, "https://registry.npmjs.org");
        assert!(
            corp_cli_notice
                .message
                .contains("https://registry.npmjs.org")
        );

        let lpm_cli_notice = super::build_cli_registry_lpm_only_notice_at(
            temp.path(),
            bare_install.command.as_ref().unwrap(),
            true,
            "https://lpm.dev",
            None,
            &client,
        )
        .expect("mixed routes with --registry https://lpm.dev must warn");
        assert_eq!(
            lpm_cli_notice.npm_registry,
            "https://npm.corp.example, https://registry.npmjs.org"
        );
        assert!(
            lpm_cli_notice.message.contains("https://npm.corp.example")
                && lpm_cli_notice
                    .message
                    .contains("https://registry.npmjs.org")
        );
    }

    #[test]
    fn cli_registry_notice_respects_workspace_filter_targets() {
        let _env = crate::test_env::ScopedEnv::update([
            ("NPM_CONFIG_REGISTRY", None),
            ("npm_config_registry", None),
        ]);
        let client = lpm_registry::RegistryClient::new();

        let ws = tempfile::tempdir().unwrap();
        std::fs::write(
            ws.path().join("package.json"),
            r#"{"name":"ws-root","private":true,"workspaces":["packages/*"],"devDependencies":{"ms":"^2.1.0"}}"#,
        )
        .unwrap();
        std::fs::write(
            ws.path().join(".npmrc"),
            "@corp:registry=https://npm.corp.example/\n",
        )
        .unwrap();
        std::fs::create_dir_all(ws.path().join("packages/a")).unwrap();
        std::fs::write(
            ws.path().join("packages/a/package.json"),
            r#"{"name":"a","version":"1.0.0","dependencies":{"@corp/pkg":"^1.0.0"}}"#,
        )
        .unwrap();
        std::fs::create_dir_all(ws.path().join("packages/b")).unwrap();
        std::fs::write(
            ws.path().join("packages/b/package.json"),
            r#"{"name":"b","version":"1.0.0","dependencies":{"ms":"^2.1.0"}}"#,
        )
        .unwrap();

        let filter_a = super::super::format::parse_cli_from_args([
            "lpm",
            "install",
            "--filter",
            "a",
            "--registry",
            "https://npm.corp.example",
        ])
        .unwrap();
        assert!(
            super::build_cli_registry_lpm_only_notice_at(
                ws.path(),
                filter_a.command.as_ref().unwrap(),
                true,
                "https://npm.corp.example",
                None,
                &client,
            )
            .is_none(),
            "--filter a selects only member `a` whose `@corp/pkg` routes to --registry"
        );

        let filter_prod_a = super::super::format::parse_cli_from_args([
            "lpm",
            "install",
            "--filter-prod",
            "a",
            "--registry",
            "https://npm.corp.example",
        ])
        .unwrap();
        assert!(
            super::build_cli_registry_lpm_only_notice_at(
                ws.path(),
                filter_prod_a.command.as_ref().unwrap(),
                true,
                "https://npm.corp.example",
                None,
                &client,
            )
            .is_none(),
            "--filter-prod a selects only member `a` whose `@corp/pkg` routes to --registry"
        );

        let unfiltered = super::super::format::parse_cli_from_args([
            "lpm",
            "install",
            "--registry",
            "https://npm.corp.example",
        ])
        .unwrap();
        let unfiltered_notice = super::build_cli_registry_lpm_only_notice_at(
            ws.path(),
            unfiltered.command.as_ref().unwrap(),
            true,
            "https://npm.corp.example",
            None,
            &client,
        )
        .expect("unfiltered workspace install includes public npm deps from root and member b");
        assert_eq!(unfiltered_notice.npm_registry, "https://registry.npmjs.org");

        let filter_b = super::super::format::parse_cli_from_args([
            "lpm",
            "install",
            "--filter",
            "b",
            "--registry",
            "https://npm.corp.example",
        ])
        .unwrap();
        let filter_b_notice = super::build_cli_registry_lpm_only_notice_at(
            ws.path(),
            filter_b.command.as_ref().unwrap(),
            true,
            "https://npm.corp.example",
            None,
            &client,
        )
        .expect("--filter b selects member b whose `ms` uses public npm");
        assert_eq!(filter_b_notice.npm_registry, "https://registry.npmjs.org");

        // Link-graph edges (`file:../helper` alias, `workspace:*` to root, and
        // dev-only edges under `--filter` vs `--filter-prod`) must match install closure.
        let link_ws = tempfile::tempdir().unwrap();
        std::fs::write(
            link_ws.path().join("package.json"),
            r#"{"name":"ws-root","private":true,"workspaces":["packages/*"],"dependencies":{"leaf":"^1.0.0"}}"#,
        )
        .unwrap();
        std::fs::write(
            link_ws.path().join(".npmrc"),
            "@corp:registry=https://npm.corp.example/\n",
        )
        .unwrap();
        std::fs::create_dir_all(link_ws.path().join("packages/helper")).unwrap();
        std::fs::write(
            link_ws.path().join("packages/helper/package.json"),
            r#"{"name":"helper","version":"1.0.0","dependencies":{"leaf":"^1.0.0"}}"#,
        )
        .unwrap();
        std::fs::create_dir_all(link_ws.path().join("packages/b")).unwrap();
        std::fs::write(
            link_ws.path().join("packages/b/package.json"),
            r#"{"name":"b","version":"1.0.0","dependencies":{"ms":"^2.1.0"}}"#,
        )
        .unwrap();
        std::fs::create_dir_all(link_ws.path().join("packages/a")).unwrap();
        // Case 1: aliased `file:../helper` dependency pulls in `helper`'s public npm dep `leaf`.
        std::fs::write(
            link_ws.path().join("packages/a/package.json"),
            r#"{"name":"a","version":"1.0.0","dependencies":{"@corp/pkg":"^1.0.0","assist":"file:../helper"}}"#,
        )
        .unwrap();
        let file_alias_notice = super::build_cli_registry_lpm_only_notice_at(
            link_ws.path(),
            filter_a.command.as_ref().unwrap(),
            true,
            "https://npm.corp.example",
            None,
            &client,
        )
        .expect("--filter a must follow aliased file:../helper link to public npm dep `leaf`");
        assert_eq!(file_alias_notice.npm_registry, "https://registry.npmjs.org");

        // Case 2: `ws-root` workspace:* dependency pulls in root's public npm dep `leaf`.
        std::fs::write(
            link_ws.path().join("packages/a/package.json"),
            r#"{"name":"a","version":"1.0.0","dependencies":{"@corp/pkg":"^1.0.0","ws-root":"workspace:*"}}"#,
        )
        .unwrap();
        let root_link_notice = super::build_cli_registry_lpm_only_notice_at(
            link_ws.path(),
            filter_a.command.as_ref().unwrap(),
            true,
            "https://npm.corp.example",
            None,
            &client,
        )
        .expect("--filter a must follow workspace:* link to root's public npm dep `leaf`");
        assert_eq!(root_link_notice.npm_registry, "https://registry.npmjs.org");

        // Case 3: dev-only edge from `a` to `b` warns under `--filter a` but NOT `--filter-prod a`.
        std::fs::write(
            link_ws.path().join("packages/a/package.json"),
            r#"{"name":"a","version":"1.0.0","dependencies":{"@corp/pkg":"^1.0.0"},"devDependencies":{"bee":"link:../b"}}"#,
        )
        .unwrap();
        assert!(
            super::build_cli_registry_lpm_only_notice_at(
                link_ws.path(),
                filter_prod_a.command.as_ref().unwrap(),
                true,
                "https://npm.corp.example",
                None,
                &client,
            )
            .is_none(),
            "--filter-prod a must not follow dev-only link:../b edge to public npm"
        );
        let dev_link_notice = super::build_cli_registry_lpm_only_notice_at(
            link_ws.path(),
            filter_a.command.as_ref().unwrap(),
            true,
            "https://npm.corp.example",
            None,
            &client,
        )
        .expect("--filter a must follow dev-only link:../b edge to public npm");
        assert_eq!(dev_link_notice.npm_registry, "https://registry.npmjs.org");
    }
}
