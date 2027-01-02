use crate::install_ui;
use lpm_common::{LpmError, LpmRoot};
use std::path::Path;

#[derive(Clone, Debug)]
struct DlxResolvedIdentity {
    package_name: String,
    version: String,
    integrity: Option<String>,
    registry_source: Option<String>,
    source: DlxIdentitySource,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DlxIdentitySource {
    Project,
    Cache,
    Install,
}

impl DlxIdentitySource {
    fn label(self) -> &'static str {
        match self {
            Self::Project => "project lockfile",
            Self::Cache => "dlx cache lockfile",
            Self::Install => "dlx install lockfile",
        }
    }
}

#[derive(Clone, Debug)]
struct DlxTarget {
    package_name: String,
    requested_spec: String,
    install_spec: String,
    cache_key: String,
    expected_identity: Option<DlxResolvedIdentity>,
}

fn package_version_spec(name: &str, version: &str) -> String {
    format!("{name}@{version}")
}

fn identity_from_locked_package(
    package: &lpm_lockfile::LockedPackage,
    source: DlxIdentitySource,
) -> DlxResolvedIdentity {
    DlxResolvedIdentity {
        package_name: package.name.clone(),
        version: package.version.clone(),
        integrity: package.integrity.clone(),
        registry_source: package.source.clone(),
        source,
    }
}

fn cache_key_for_identity(identity: &DlxResolvedIdentity) -> String {
    let mut key = package_version_spec(&identity.package_name, &identity.version);
    if let Some(source) = &identity.registry_source {
        key.push_str("#source=");
        key.push_str(source);
    }
    if let Some(integrity) = identity.integrity.as_deref() {
        key.push('#');
        key.push_str(integrity);
    }
    key
}

fn lockfile_package_for_dlx<'a>(
    lockfile: &'a lpm_lockfile::Lockfile,
    package_name: &str,
    requested_spec: &str,
) -> Option<&'a lpm_lockfile::LockedPackage> {
    let range = lpm_resolver::NpmRange::parse_registry_spec(requested_spec).ok()?;
    let lookup = if range.dist_tag().is_some() {
        "*"
    } else {
        requested_spec
    };
    let candidate = crate::commands::install::select_locked_root_package(
        lockfile,
        package_name,
        package_name,
        lookup,
    )?;
    let version = lpm_resolver::NpmVersion::parse(&candidate.version).ok()?;
    (range.dist_tag().is_some() || range.satisfies(&version)).then_some(candidate)
}

fn resolve_dlx_target(project_dir: &Path, package_spec: &str) -> Result<DlxTarget, LpmError> {
    let home = lpm_common::npm_home_dir();
    resolve_dlx_target_with_home(project_dir, home.as_deref(), package_spec)
}

fn resolve_dlx_target_with_home(
    project_dir: &Path,
    home: Option<&Path>,
    package_spec: &str,
) -> Result<DlxTarget, LpmError> {
    let (package_name, requested_spec) = lpm_runner::dlx::parse_package_spec(package_spec);
    let mut target = DlxTarget {
        package_name,
        requested_spec,
        install_spec: package_spec.to_string(),
        cache_key: package_spec.to_string(),
        expected_identity: None,
    };

    if lpm_resolver::NpmRange::parse_registry_spec(&target.requested_spec)
        .is_ok_and(|range| range.dist_tag().is_some())
    {
        return Ok(target);
    }

    let Some(package_root) = lpm_workspace::find_package_root(project_dir, home) else {
        return Ok(target);
    };

    let lockfile = match lpm_lockfile::Lockfile::read_for_project(&package_root) {
        Ok(project) => project.lockfile,
        Err(lpm_lockfile::LockfileError::NotFound(_)) => return Ok(target),
        Err(error) => {
            return Err(LpmError::Lockfile(format!(
                "failed to read lpm.lock for dlx resolution: {error}"
            )));
        }
    };
    let Some(locked) =
        lockfile_package_for_dlx(&lockfile, &target.package_name, &target.requested_spec)
    else {
        return Ok(target);
    };

    let identity = identity_from_locked_package(locked, DlxIdentitySource::Project);
    target.install_spec = package_version_spec(&identity.package_name, &identity.version);
    target.cache_key = cache_key_for_identity(&identity);
    target.expected_identity = Some(identity);
    Ok(target)
}

fn dlx_manifest_text(install_spec: &str) -> Result<String, LpmError> {
    let (name, version) = lpm_runner::dlx::parse_package_spec(install_spec);
    serde_json::to_string(&serde_json::json!({"private": true, "dependencies": {name: version}}))
        .map_err(|e| LpmError::Internal(format!("failed to render dlx package.json: {e}")))
}

fn read_dlx_identity_and_lockfile(
    root: &Path,
    package_name: &str,
    requested_spec: &str,
    source: DlxIdentitySource,
) -> Option<(DlxResolvedIdentity, lpm_lockfile::Lockfile)> {
    let lockfile =
        lpm_lockfile::Lockfile::read_fast(&root.join(lpm_lockfile::LOCKFILE_NAME)).ok()?;
    let package = lockfile_package_for_dlx(&lockfile, package_name, requested_spec)?;
    Some((identity_from_locked_package(package, source), lockfile))
}

fn read_dlx_identity(
    root: &Path,
    package_name: &str,
    requested_spec: &str,
    source: DlxIdentitySource,
) -> Option<DlxResolvedIdentity> {
    read_dlx_identity_and_lockfile(root, package_name, requested_spec, source)
        .map(|(identity, _)| identity)
}

fn identity_matches_expected(actual: &DlxResolvedIdentity, expected: &DlxResolvedIdentity) -> bool {
    actual.package_name == expected.package_name
        && actual.version == expected.version
        && actual.registry_source == expected.registry_source
        && expected
            .integrity
            .as_ref()
            .is_none_or(|integrity| actual.integrity.as_ref() == Some(integrity))
}

fn cache_identity_matches_target(identity: &DlxResolvedIdentity, target: &DlxTarget) -> bool {
    target
        .expected_identity
        .as_ref()
        .is_none_or(|expected| identity_matches_expected(identity, expected))
}

fn installed_dlx_identity(
    target: &DlxTarget,
    root: &Path,
) -> Result<DlxResolvedIdentity, LpmError> {
    let mut actual = read_dlx_identity(
        root,
        &target.package_name,
        &target.requested_spec,
        DlxIdentitySource::Install,
    )
    .ok_or_else(|| LpmError::Exec("dlx installation has no matching exact root identity".into()))?;
    if let Some(expected) = &target.expected_identity {
        if !identity_matches_expected(&actual, expected) {
            return Err(LpmError::Exec(format!(
                "dlx installation of '{}' differs from the project lockfile version, source, or integrity",
                target.package_name
            )));
        }
        actual.source = DlxIdentitySource::Project;
    }
    Ok(actual)
}

fn print_dlx_identity(identity: &DlxResolvedIdentity) {
    let package = package_version_spec(&identity.package_name, &identity.version);
    let integrity = identity.integrity.as_deref().unwrap_or("unavailable");
    install_ui::done_line(crate::install_ui::terminal_line!(
        "Resolved {} · {} {} · {} {}",
        install_ui::yellow(&package),
        install_ui::dim("integrity"),
        install_ui::cyan(integrity),
        install_ui::dim("source"),
        install_ui::cyan(identity.source.label()),
    ));
}

/// Run a package binary without installing it into the project.
///
/// Uses LPM's own install pipeline (self-hosted, no npm dependency).
/// Caches installations for 24 hours from install time. Use `--refresh` to force reinstall.
pub struct DlxOptions<'a> {
    pub extra_args: &'a [String],
    pub refresh: bool,
    pub allow_new: bool,
    pub strict_integrity: bool,
    pub min_release_age_override: Option<u64>,
    pub min_release_age_exclude: &'a [String],
    pub reserve_stdout: bool,
}

fn is_revalidatable_dlx_target(package_name: &str, requested_spec: &str) -> bool {
    if package_name.is_empty() || package_name.chars().any(char::is_whitespace) {
        return false;
    }
    if lpm_common::package_name::is_lpm_package(package_name) {
        if lpm_common::PackageName::parse(package_name).is_err() {
            return false;
        }
    } else if let Some(rest) = package_name.strip_prefix('@') {
        let Some((scope, pkg)) = rest.split_once('/') else {
            return false;
        };
        if scope.is_empty() || pkg.is_empty() || scope.contains('@') || pkg.contains(['@', '/']) {
            return false;
        }
    } else if package_name.contains(['@', '/']) {
        return false;
    }
    lpm_resolver::NpmRange::parse_registry_spec(requested_spec).is_ok()
}

fn dlx_target_needs_full_packument(
    project_dir: &Path,
    package_name: &str,
    options: &DlxOptions<'_>,
) -> bool {
    let canonical = lpm_resolver::CanonicalKey::from_dep_name(package_name);
    let release_age_needed =
        crate::release_age_selection::resolver_policy_for_project_with_excludes_and_before(
            project_dir,
            options.min_release_age_override,
            options.min_release_age_exclude,
            options.allow_new,
            None,
            options.reserve_stdout,
        )
        .ok()
        .is_some_and(|policy| policy.release_times_needed_for_package(&canonical));
    if release_age_needed {
        return true;
    }
    crate::security_approval::load_effective_authorized_posture()
        .ok()
        .and_then(|effective| {
            let config = lpm_cli_config::GlobalConfig::load();
            crate::trust_policy_config::resolve_trust_policy_config_readonly_with_effective(
                &effective,
                &config,
                Some(project_dir),
            )
            .ok()
        })
        .is_some_and(|cfg| cfg.mode.is_no_downgrade())
}

async fn install_dlx_target(
    client: &lpm_registry::RegistryClient,
    project_dir: &Path,
    target: &DlxTarget,
    install: &lpm_runner::isolate::IsolatedInstall,
    options: &DlxOptions<'_>,
    caller_routes: &lpm_registry::RouteTable,
) -> Result<(), LpmError> {
    install.prepare()?;

    std::fs::write(
        install.root().join("package.json"),
        dlx_manifest_text(&target.install_spec)?,
    )
    .map_err(|e| LpmError::Exec(format!("failed to write dlx package.json: {e}")))?;

    install_ui::phase_line(crate::install_ui::terminal_line!(
        "Installing {}",
        install_ui::yellow(&target.install_spec)
    ));

    // Revalidate only the requested target package conditionally instead of
    // deleting disk cache entries or forcing transitive revalidation. Validate
    // the spec before touching the network so malformed specs return the
    // resolver's invalid-range error, and create the command-scoped cache
    // client first so HTTP cache-control directives (e.g. `no-store`) stay intact.
    let install_client = if (options.refresh || !client.prefer_offline())
        && is_revalidatable_dlx_target(&target.package_name, &target.requested_spec)
    {
        let is_lpm = lpm_common::package_name::is_lpm_package(&target.package_name);
        let route = if is_lpm {
            lpm_registry::UpstreamRoute::LpmWorker
        } else {
            caller_routes.route_for_package(&target.package_name)
        };
        let scoped = client.clone_with_metadata_memory_cache();
        if is_lpm {
            let pkg_name = lpm_common::PackageName::parse(&target.package_name)?;
            scoped
                .revalidate_package_metadata_with_timings(&pkg_name)
                .await?;
        } else if dlx_target_needs_full_packument(project_dir, &target.package_name, options) {
            scoped
                .revalidate_npm_metadata_routed_full_for_resolver(&target.package_name, route)
                .await?;
        } else {
            scoped
                .revalidate_npm_metadata_routed(&target.package_name, route)
                .await?;
        }
        Some(scoped)
    } else {
        None
    };
    let effective_client = install_client.as_ref().unwrap_or(client);

    // With stdout reserved for the tool, the install is quiet, and what
    // bypass rules let through is reported here, on stderr.
    let firewall_bypass_report = options
        .reserve_stdout
        .then(|| std::sync::Arc::new(crate::commands::install::FirewallBypassReport::default()));
    let install_fut = crate::commands::install::run_with_options_with_lpm_root(
        effective_client,
        install.root(),
        options.reserve_stdout, // json_output
        false,                  // offline
        crate::commands::install::FrozenLockfileMode::Never,
        false,                    // force
        options.allow_new,        // allow_new
        options.strict_integrity, // strict_integrity
        false,                    // cli_no_engine_strict
        None,                     // strict_peer_dependencies_override
        None,                     // linker_override
        crate::lpm_skills_config::LpmSkillsPreference::Disabled,
        true,                                                    // no_security_summary
        false,                                                   // auto_build
        None,                                                    // target_set
        None,                                                    // direct_versions_out
        None,                                                    // requested_add_count
        None,                                                    // script_policy_override
        None,                                                    // advisor_override
        options.min_release_age_override,                        // min_release_age_override
        options.min_release_age_exclude,                         // min_release_age_exclude
        crate::provenance_fetch::DriftIgnorePolicy::default(),   // drift_ignore_policy
        crate::provenance_fetch::resolve_verify_policy_no_cli(), // verify_policy
        crate::commands::install::InstallOmitPolicy::default(),  // omit_policy
        false,                                                   // strict_sandbox
        false,                                                   // no_sandbox
        false,                                                   // verbose
        false,                                                   // audit_after_install
        false,                                                   // timing
        &[],                                                     // compatibility_bin_names
        !options.reserve_stdout,                                 // emit_install_report
        options.reserve_stdout,
        Some(crate::commands::install::InstallCallerContext {
            route_table: Some(caller_routes.clone()),
            policy_project_dir: Some(project_dir),
            expected_root: target.expected_identity.as_ref().map(|identity| {
                crate::commands::install::ExpectedInstallRoot {
                    name: identity.package_name.clone(),
                    version: identity.version.clone(),
                    source: identity.registry_source.clone(),
                    integrity: identity.integrity.clone(),
                }
            }),
            integrity_source: crate::commands::install::IntegritySource::Detect,
            firewall_bypass_root: None,
            firewall_bypass_report: firewall_bypass_report.clone(),
            manifest_finalizer: None,
            skip_root_lifecycle: false,
            dedupe_options: None,
            resolution_mode_override: Some(lpm_resolver::ResolutionMode::Highest),
            before_cutoff_nanos: None,
            extra_declared_deps: Vec::new(),
            suppress_phantom_warning: false,
            trusted_dependencies_override: None,
            allow_unused_patch_selectors: std::collections::HashSet::new(),
            dedupe_identical_overlapping_range_patches: false,
        }),
        lpm_common::LpmRoot::from_env()?,
    );
    // Each refresh installs into a new folder, which would leave the previous
    // one's own packages behind in the global store.
    let installed = lpm_cli_install::linker_config::scope_virtual_store_override(
        Some(lpm_linker::VirtualStoreMode::Local),
        install_fut,
    )
    .await;
    // A failed install can have let a version through before it failed.
    if let Some(report) = firewall_bypass_report {
        report.take().print();
    }
    // The cache entry is ready only once the attribution is confirmed too:
    // a rerun reuses a ready entry without installing, so it could never
    // send the report again.
    installed?.into_result(lpm_common::PoolAttributionRetry::SameCommand)
}

fn dlx_platform_key(target: lpm_common::platform::TargetPlatform) -> String {
    match target.libc {
        Some(libc) => format!("{}-{}-{libc}", target.os, target.cpu),
        None => format!("{}-{}", target.os, target.cpu),
    }
}

/// The cache entry's key: the target, the active Node target platform, and the
/// receipt of the caller policy its install ran under, when that policy allows reuse.
fn dlx_entry_key(cache_key: &str, platform_key: &str, receipt: Option<&str>) -> String {
    match receipt {
        Some(receipt) => format!("{cache_key}\0platform={platform_key}\0{receipt}"),
        None => format!("{cache_key}\0platform={platform_key}"),
    }
}

/// Report authenticated blocked lifecycle scripts for a staged or cached dlx
/// install on stderr without touching stdout or the executed tool's exit code.
fn emit_dlx_blocked_scripts_notice(install_root: &Path, package_spec: &str) {
    let Ok(Some(state)) = crate::build_state::read_build_state_for_approval(install_root) else {
        return;
    };
    if state.blocked_packages.is_empty() {
        return;
    }
    let count = state.blocked_packages.len();
    let preview: Vec<String> = state
        .blocked_packages
        .iter()
        .take(5)
        .map(|b| {
            format!(
                "{}@{}",
                lpm_common::sanitize_terminal_inline(&b.name),
                lpm_common::sanitize_terminal_inline(&b.version)
            )
        })
        .collect();
    let suffix = if count > preview.len() {
        format!(", +{} more", count - preview.len())
    } else {
        String::new()
    };
    let spec_safe = lpm_common::sanitize_terminal_inline(package_spec);
    install_ui::warn_untrusted(&format!(
        "dlx blocked lifecycle scripts for {count} package{} in `{spec_safe}` ({}{suffix}); \
         tools requiring install-time native builds can be installed in a project, approved with `lpm approve-scripts`, rebuilt, and run with `lpm exec`",
        if count == 1 { "" } else { "s" },
        preview.join(", "),
    ));
}

fn cached_dlx_identity(
    install: &lpm_runner::isolate::IsolatedInstall,
    target: &DlxTarget,
    receipt: Option<&str>,
    prepared_generation: Option<&str>,
) -> Option<DlxResolvedIdentity> {
    cached_dlx_identity_with_lockfile(install, target, receipt, prepared_generation)
        .map(|(identity, _)| identity)
}

fn cached_dlx_identity_with_lockfile(
    install: &lpm_runner::isolate::IsolatedInstall,
    target: &DlxTarget,
    receipt: Option<&str>,
    prepared_generation: Option<&str>,
) -> Option<(DlxResolvedIdentity, lpm_lockfile::Lockfile)> {
    if !install.is_ready() {
        return None;
    }
    let prepared_here = prepared_generation.is_some_and(|expected| {
        std::fs::read_to_string(install.root().join(".generation"))
            .is_ok_and(|stored| stored == expected)
    });
    let receipt_matches = receipt.is_some_and(|expected| {
        std::fs::read_to_string(install.root().join(".caller-policy"))
            .is_ok_and(|stored| stored == expected)
    });
    if !prepared_here && !receipt_matches {
        return None;
    }
    let (mut identity, lockfile) = read_dlx_identity_and_lockfile(
        install.root(),
        &target.package_name,
        &target.requested_spec,
        if prepared_here {
            DlxIdentitySource::Install
        } else {
            DlxIdentitySource::Cache
        },
    )?;
    if !cache_identity_matches_target(&identity, target) {
        return None;
    }
    if target.expected_identity.is_some() {
        identity.source = DlxIdentitySource::Project;
    }
    Some((identity, lockfile))
}

fn check_dlx_execution_engines(
    command: &std::process::Command,
    cwd: &Path,
    policy_dir: &Path,
    install_dir: &Path,
    identity: &DlxResolvedIdentity,
    json_output: bool,
) -> Result<(), LpmError> {
    let lockfile =
        lpm_lockfile::Lockfile::read_fast(&install_dir.join(lpm_lockfile::LOCKFILE_NAME))
            .map_err(|error| LpmError::Exec(format!("invalid dlx lockfile: {error}")))?;
    check_dlx_execution_engines_with_lockfile(
        command,
        cwd,
        policy_dir,
        install_dir,
        &lockfile,
        identity,
        json_output,
    )
}

fn check_dlx_execution_engines_with_lockfile(
    command: &std::process::Command,
    cwd: &Path,
    policy_dir: &Path,
    install_dir: &Path,
    lockfile: &lpm_lockfile::Lockfile,
    identity: &DlxResolvedIdentity,
    json_output: bool,
) -> Result<(), LpmError> {
    if !lockfile
        .packages
        .iter()
        .any(|package| package.node_engine.is_some())
    {
        return Ok(());
    }
    let installed =
        crate::commands::manifest_metadata::installed_lockfile_paths(install_dir, lockfile)?;
    let policy =
        crate::engine_check::dependency_policy_for_command(cwd, policy_dir, command, json_output)?;
    for package in &lockfile.packages {
        let key = crate::commands::manifest_metadata::package_metadata_key(package);
        let Some(path) = installed.get(&key) else {
            if package.optional {
                continue;
            }
            return Err(LpmError::Exec(format!(
                "dlx dependency '{}@{}' is missing; retry with --refresh",
                package.name, package.version
            )));
        };
        let manifest =
            lpm_workspace::read_package_json(&path.join("package.json")).map_err(|error| {
                LpmError::Exec(format!("invalid installed dlx dependency: {error}"))
            })?;
        if manifest.name.as_deref() != Some(package.name.as_str())
            || manifest.version.as_deref() != Some(package.version.as_str())
        {
            return Err(LpmError::Exec(format!(
                "dlx dependency '{}' differs from its lockfile; retry with --refresh",
                package.name
            )));
        }
        if let Some(required) = &package.node_engine {
            let is_direct =
                package.name == identity.package_name && package.version == identity.version;
            policy.enforce_dlx_package(
                &package.name,
                &package.version,
                required,
                is_direct,
                package.optional,
            )?;
        }
    }
    Ok(())
}

/// The package `lpm create <initializer>` runs, following npm's
/// initializer naming: `foo` → `create-foo`, `@scope` → `@scope/create`,
/// `@scope/foo` → `@scope/create-foo`, keeping any `@version` suffix.
/// The error is the message to show for a name that isn't an initializer.
pub fn initializer_package(initializer: &str) -> Result<String, String> {
    let invalid = || {
        format!(
            "`{}` is not an initializer name; try `lpm create vite`",
            lpm_common::sanitize_terminal_inline(initializer)
        )
    };
    if initializer.is_empty() || initializer.starts_with('-') || initializer.contains(['\\', ' ']) {
        return Err(invalid());
    }
    let (scope, rest) = match initializer.strip_prefix('@') {
        Some(scoped) => {
            let end = scoped.find(['/', '@']).unwrap_or(scoped.len());
            (Some(&scoped[..end]), &scoped[end..])
        }
        None => (None, initializer),
    };
    if scope.is_some_and(str::is_empty) {
        return Err(invalid());
    }
    let (name, version) = match rest.strip_prefix('/') {
        Some(named) => {
            let end = named.find('@').unwrap_or(named.len());
            (Some(&named[..end]), &named[end..])
        }
        None if scope.is_some() => (None, rest),
        None => {
            let end = rest.find('@').unwrap_or(rest.len());
            (Some(&rest[..end]), &rest[end..])
        }
    };
    if name.is_some_and(str::is_empty) || (!version.is_empty() && version.len() == 1) {
        return Err(invalid());
    }
    Ok(match (scope, name) {
        (Some(scope), Some(name)) => format!("@{scope}/create-{name}{version}"),
        (Some(scope), None) => format!("@{scope}/create{version}"),
        (None, Some(name)) => format!("create-{name}{version}"),
        (None, None) => return Err(invalid()),
    })
}

/// Synchronous fast path for warm cached `lpm dlx` invocations (`!refresh`).
/// Acquires the cache locks synchronously without starting a Tokio runtime or
/// thread pool, reads the cached `lpm.lock` once, and returns `Ok(None)` on
/// any cache miss so the caller falls back to the async install path.
#[allow(clippy::too_many_arguments)]
pub fn try_dlx_cached_sync(
    project_dir: &Path,
    package_spec: &str,
    registry_url: &str,
    insecure: bool,
    explicit_token: Option<String>,
    options: DlxOptions<'_>,
    socket_scope: std::sync::Arc<crate::commands::install::socket_firewall::SocketScope>,
) -> Result<Option<()>, LpmError> {
    if options.refresh {
        return Ok(None);
    }
    let root = LpmRoot::from_env()?;
    let session_manager = lpm_auth::SessionManager::new(registry_url.to_string(), explicit_token);
    let session = std::sync::Arc::new(session_manager);
    let mut client = lpm_registry::RegistryClient::new()
        .with_base_url(registry_url.to_string())
        .with_insecure(insecure)
        .with_session(session.clone());
    if let Some(bearer) = session.current_bearer_for_bridge() {
        client = client.with_token(bearer);
    }
    #[cfg(debug_assertions)]
    if let Some(npm_transport_url) = std::env::var("LPM_INTERNAL_TEST_NPM_REGISTRY_URL")
        .ok()
        .filter(|url| !url.is_empty())
    {
        client = client.with_npm_transport_url(npm_transport_url);
    }

    crate::commands::install::socket_firewall::SocketScope::run_sync(&socket_scope, || {
        lpm_common::with_shared_lock(root.store_lock(), || {
            let home = lpm_common::npm_home_dir();
            let caller_root = lpm_workspace::find_package_root(project_dir, home.as_deref())
                .unwrap_or_else(|| project_dir.to_path_buf());
            let target = resolve_dlx_target(&caller_root, package_spec)?;
            // Probe for a warm cache hit using a read-only receipt BEFORE calling
            // `dlx_policy::authorize` so a cache miss falls back to async without
            // ever prompting for interactive approval twice.
            let Some(peeked) =
                super::dlx_policy::peek_reusable_receipt(&client, &caller_root, &options)?
            else {
                return Ok(None);
            };
            let peeked_receipt = peeked.receipt.clone();
            let effective_runtime =
                lpm_runtime::effective_runtime::detect_effective_runtime_for_project(&caller_root);
            let platform_key = dlx_platform_key(effective_runtime.target);
            let entry_key = dlx_entry_key(&target.cache_key, &platform_key, Some(&peeked_receipt));
            let cache_dir = lpm_runner::dlx::dlx_cache_dir(&entry_key)?;
            let dlx_lock_path = root.cache_root().join(".dlx.lock");
            let entry_lock_path = lpm_common::with_shared_lock(dlx_lock_path.clone(), || {
                let install = lpm_runner::isolate::IsolatedInstall::ephemeral(
                    &target.install_spec,
                    cache_dir.clone(),
                    std::time::Duration::from_secs(lpm_runner::dlx::CACHE_TTL_SECS),
                );
                if !install.root().exists() {
                    return Ok(None);
                }
                let cache_parent = install
                    .root()
                    .parent()
                    .ok_or_else(|| LpmError::Internal("dlx cache has no parent".into()))?;
                let lock_path = cache_parent.join(".entry-locks").join(format!(
                    "{}.lock",
                    lpm_runner::dlx::deterministic_hash(&entry_key)
                ));
                lpm_common::with_shared_lock(lock_path.clone(), || {
                    let hit = cached_dlx_identity_with_lockfile(
                        &install,
                        &target,
                        Some(&peeked_receipt),
                        None,
                    )
                    .is_some();
                    Ok(hit.then_some(lock_path))
                })
            })?;
            let Some(lock_path) = entry_lock_path else {
                return Ok(None);
            };

            let caller_policy =
                super::dlx_policy::authorize_from_peek(&client, &caller_root, &options, peeked)?;
            let Some(receipt) = caller_policy.receipt.as_deref() else {
                return Ok(None);
            };
            if receipt != peeked_receipt {
                return Ok(None);
            }

            lpm_common::with_shared_lock(dlx_lock_path, || {
                let install = lpm_runner::isolate::IsolatedInstall::ephemeral(
                    &target.install_spec,
                    cache_dir,
                    std::time::Duration::from_secs(lpm_runner::dlx::CACHE_TTL_SECS),
                );
                if !install.root().exists() {
                    return Ok(None);
                }
                lpm_common::with_shared_lock(lock_path, || {
                    caller_policy.recheck(&client, &caller_root)?;
                    let Some((identity, lockfile)) =
                        cached_dlx_identity_with_lockfile(&install, &target, Some(receipt), None)
                    else {
                        return Ok(None);
                    };
                    install_ui::phase_line(crate::install_ui::terminal_line!(
                        "Resolving {}",
                        install_ui::yellow(package_spec)
                    ));
                    let mut command = lpm_runner::dlx::build_dlx_command(
                        project_dir,
                        install.root(),
                        &target.install_spec,
                        options.extra_args,
                    )?;
                    check_dlx_execution_engines_with_lockfile(
                        &command,
                        project_dir,
                        &caller_root,
                        install.root(),
                        &lockfile,
                        &identity,
                        options.reserve_stdout,
                    )?;
                    install_ui::phase_line(crate::install_ui::terminal_line!(
                        "Reusing dlx cache entry ({})",
                        install_ui::status_ok("fresh")
                    ));
                    print_dlx_identity(&identity);
                    emit_dlx_blocked_scripts_notice(install.root(), package_spec);
                    install_ui::warn_untrusted(&format!(
                        "running `{package_spec}` inherits cwd privileges; credential env vars are stripped"
                    ));
                    let tool = super::nested_pm::ToolRun::attach_in_project(
                        &mut command,
                        Some(project_dir),
                    );
                    let result =
                        lpm_runner::dlx::exec_built_dlx_command(command, &target.install_spec);
                    tool.report(package_spec, project_dir);
                    result?;
                    Ok(Some(()))
                })
            })
        })
    })
}

pub async fn dlx(
    client: &lpm_registry::RegistryClient,
    project_dir: &Path,
    package_spec: &str,
    options: DlxOptions<'_>,
) -> Result<(), LpmError> {
    dlx_with_socket_scope(
        client,
        project_dir,
        package_spec,
        options,
        crate::commands::install::socket_firewall::SocketScope::new(),
    )
    .await
}

pub async fn dlx_with_socket_scope(
    client: &lpm_registry::RegistryClient,
    project_dir: &Path,
    package_spec: &str,
    options: DlxOptions<'_>,
    socket_scope: std::sync::Arc<crate::commands::install::socket_firewall::SocketScope>,
) -> Result<(), LpmError> {
    let root = LpmRoot::from_env()?;
    crate::commands::install::socket_firewall::SocketScope::run(
        socket_scope,
        lpm_common::with_shared_lock_async(
            root.store_lock(),
            dlx_under_store_lock(client, project_dir, package_spec, options, &root),
        ),
    )
    .await
}

async fn dlx_under_store_lock(
    client: &lpm_registry::RegistryClient,
    project_dir: &Path,
    package_spec: &str,
    options: DlxOptions<'_>,
    root: &LpmRoot,
) -> Result<(), LpmError> {
    let home = lpm_common::npm_home_dir();
    let caller_root = lpm_workspace::find_package_root(project_dir, home.as_deref())
        .unwrap_or_else(|| project_dir.to_path_buf());
    let target = resolve_dlx_target(&caller_root, package_spec)?;
    let caller_policy = super::dlx_policy::authorize(client, &caller_root, &options)?;
    let receipt = caller_policy.receipt.as_deref();
    let effective_runtime =
        lpm_runtime::effective_runtime::detect_effective_runtime_for_project(&caller_root);
    let target_platform = effective_runtime.target;
    let platform_key = dlx_platform_key(target_platform);
    // Partition cache entries by active Node platform and caller policy so
    // switching Node architectures (e.g. arm64 <-> x64 Rosetta) never reuses
    // incompatible native dependencies.
    let entry_key = dlx_entry_key(&target.cache_key, &platform_key, receipt);
    // The cache's migration and sweep run only while no dlx run holds it, so
    // before this one takes its hold.
    let cache_dir = lpm_runner::dlx::dlx_cache_dir(&entry_key)?;
    lpm_common::with_shared_lock_async(root.cache_root().join(".dlx.lock"), async {
        let install = lpm_runner::isolate::IsolatedInstall::ephemeral(
            &target.install_spec, cache_dir, std::time::Duration::from_secs(lpm_runner::dlx::CACHE_TTL_SECS),
        );
        let cache_parent = install.root().parent().ok_or_else(|| LpmError::Internal("dlx cache has no parent".into()))?;
        lpm_runner::dlx::create_cache_dir(cache_parent)?;
        let lock_path = cache_parent.join(".entry-locks").join(format!("{}.lock", lpm_runner::dlx::deterministic_hash(&entry_key)));
        let mut force_refresh = options.refresh;
        let mut prepared_generation = None;
        install_ui::phase_line(crate::install_ui::terminal_line!("Resolving {}", install_ui::yellow(package_spec)));
        loop {
            if !force_refresh {
                let executed = lpm_common::with_shared_lock_async(lock_path.clone(), async {
                    caller_policy.recheck(client, &caller_root)?;
                    let Some((identity, lockfile)) = cached_dlx_identity_with_lockfile(&install, &target, receipt, prepared_generation.as_deref()) else { return Ok(false) };
                    let mut command = lpm_runner::dlx::build_dlx_command(project_dir, install.root(), &target.install_spec, options.extra_args)?;
                    check_dlx_execution_engines_with_lockfile(&command, project_dir, &caller_root, install.root(), &lockfile, &identity, options.reserve_stdout)?;
                    if prepared_generation.is_none() {
                        install_ui::phase_line(crate::install_ui::terminal_line!("Reusing dlx cache entry ({})", install_ui::status_ok("fresh")));
                    }
                    print_dlx_identity(&identity);
                    emit_dlx_blocked_scripts_notice(install.root(), package_spec);
                    install_ui::warn_untrusted(&format!("running `{package_spec}` inherits cwd privileges; credential env vars are stripped"));
                    let tool = super::nested_pm::ToolRun::attach_in_project(&mut command, Some(project_dir));
                    let result = lpm_runner::dlx::exec_built_dlx_command(command, &target.install_spec);
                    tool.report(package_spec, project_dir);
                    result?;
                    Ok(true)
                }).await?;
                if executed { return Ok(()); }
            }
            let prepared = lpm_common::with_exclusive_lock_async(lock_path.clone(), async {
                caller_policy.recheck(client, &caller_root)?;
                if !force_refresh && cached_dlx_identity(&install, &target, receipt, None).is_some() { return Ok(PreparedDlx::Published(None)); }
                if install.root().exists() {
                    install_ui::phase_line(crate::install_ui::terminal_line!("Refreshing dlx cache entry for {}", install_ui::yellow(package_spec)));
                }
                let stage = tempfile::Builder::new().prefix(".staging-").tempdir_in(cache_parent)?;
                let staged_install = lpm_runner::isolate::IsolatedInstall::ephemeral(
                    &target.install_spec, stage.path(), std::time::Duration::from_secs(lpm_runner::dlx::CACHE_TTL_SECS),
                );
                lpm_common::platform::scope_target_platform(
                    target_platform,
                    install_dlx_target(client, &caller_root, &target, &staged_install, &options, &caller_policy.routes),
                )
                .await?;
                let fully_checked = !crate::commands::install::socket_firewall::SocketScope::take_left_unchecked();
                let identity = installed_dlx_identity(&target, stage.path())?;
                let command = lpm_runner::dlx::build_dlx_command(project_dir, stage.path(), &target.install_spec, options.extra_args)?;
                check_dlx_execution_engines(&command, project_dir, &caller_root, stage.path(), &identity, options.reserve_stdout)?;
                // An install Socket.dev couldn't fully check runs once from its
                // own staging and is never published, so it is checked again
                // next time and no other run reuses or replaces it.
                if !fully_checked {
                    return Ok(PreparedDlx::Unchecked(Box::new(UncheckedDlx { stage, identity, command })));
                }
                if let Some(receipt) = receipt { std::fs::write(stage.path().join(".caller-policy"), receipt)?; }
                let generation = hex::encode(rand::random::<[u8; 16]>());
                std::fs::write(stage.path().join(".generation"), &generation)?;
                lpm_runner::dlx::touch_cache(stage.path());
                let previous = install.root().with_extension("previous");
                replace_runtime_entry(install.root(), &previous, stage.path())?;
                lpm_common::known_projects::register(&root.known_projects(), install.root())?;
                Ok(PreparedDlx::Published(Some(generation)))
            }).await?;
            match prepared {
                PreparedDlx::Published(generation) => prepared_generation = generation,
                PreparedDlx::Unchecked(unchecked) => {
                    let UncheckedDlx { stage, identity, mut command } = *unchecked;
                    print_dlx_identity(&identity);
                    emit_dlx_blocked_scripts_notice(stage.path(), package_spec);
                    install_ui::warn_untrusted(&format!("running `{package_spec}` inherits cwd privileges; credential env vars are stripped"));
                    let tool = super::nested_pm::ToolRun::attach_in_project(&mut command, Some(project_dir));
                    let result = lpm_runner::dlx::exec_built_dlx_command(command, &target.install_spec);
                    tool.report(package_spec, project_dir);
                    // Left for the cache sweep rather than removed now, so a
                    // process the tool left running, such as a daemon, keeps
                    // its files; nothing reuses an unpublished staging.
                    let _ = stage.keep();
                    return result;
                }
            }
            force_refresh = false;
        }
    }).await
}

/// What preparing a dlx installation came to.
enum PreparedDlx {
    /// The shared entry is ready: the generation this run published, or
    /// `None` when another run already had.
    Published(Option<String>),
    /// An installation Socket.dev couldn't fully check, to run once from its
    /// own staging directory, which the cache sweep removes later.
    Unchecked(Box<UncheckedDlx>),
}

struct UncheckedDlx {
    stage: tempfile::TempDir,
    identity: DlxResolvedIdentity,
    command: std::process::Command,
}

fn remove_cache_entry(path: &Path) -> Result<(), LpmError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
            std::fs::remove_dir_all(path).map_err(LpmError::Io)
        }
        Ok(_) => std::fs::remove_file(path).map_err(LpmError::Io),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(LpmError::Io(error)),
    }
}

fn cache_entry_exists(path: &Path) -> Result<bool, LpmError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(LpmError::Io(error)),
    }
}

#[cfg(any(windows, test))]
fn normalize_windows_prefix_str(path: &Path) -> Option<String> {
    let raw = path.to_str()?;
    let normalized = raw.replace('/', "\\");
    let stripped = if let Some(rest) = normalized
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| normalized.strip_prefix(r"\??\UNC\"))
    {
        format!(r"\\{rest}")
    } else if let Some(rest) = normalized
        .strip_prefix(r"\\?\")
        .or_else(|| normalized.strip_prefix(r"\??\"))
    {
        rest.to_string()
    } else {
        normalized
    };
    Some(stripped.trim_end_matches('\\').to_string())
}

#[cfg(any(windows, test))]
fn rewrite_moved_windows_target(
    raw_target: &Path,
    staged_prefixes: &[String],
    active_root: &str,
) -> Option<std::path::PathBuf> {
    let target = normalize_windows_prefix_str(raw_target)?;
    let target_lower = target.to_lowercase();
    for prefix in staged_prefixes {
        if prefix.is_empty() {
            continue;
        }
        let prefix_lower = prefix.to_lowercase();
        if target_lower == prefix_lower {
            return Some(std::path::PathBuf::from(active_root));
        }
        if target_lower.len() > prefix_lower.len()
            && target_lower.starts_with(&prefix_lower)
            && target_lower.as_bytes()[prefix_lower.len()] == b'\\'
        {
            let suffix = target
                .get(prefix.len() + 1..)
                .filter(|_| {
                    target
                        .get(..prefix.len())
                        .is_some_and(|head| head.to_lowercase() == prefix_lower)
                        && target.as_bytes().get(prefix.len()) == Some(&b'\\')
                })
                .unwrap_or(&target_lower[prefix_lower.len() + 1..]);
            return Some(std::path::PathBuf::from(format!("{active_root}\\{suffix}")));
        }
    }
    None
}

// On Windows, project-local virtual store links inside `staged/node_modules`
// are absolute symlinks or NTFS junctions. Retarget any link pointing inside
// `staged` to `active` before renaming so the promoted entry stays valid.
#[cfg(windows)]
fn retarget_staged_windows_links(staged: &Path, active: &Path) -> Result<(), LpmError> {
    let node_modules = staged.join("node_modules");
    match std::fs::symlink_metadata(&node_modules) {
        Ok(meta) if meta.is_dir() && !lpm_common::is_symlink_or_junction(&meta) => {}
        Ok(_) => return Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(LpmError::Io(error)),
    }

    let mut staged_prefixes = Vec::new();
    for candidate in [
        Some(staged.to_path_buf()),
        std::path::absolute(staged).ok(),
        std::fs::canonicalize(staged).ok(),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(norm) = normalize_windows_prefix_str(&candidate)
            && !staged_prefixes
                .iter()
                .any(|existing: &String| existing.eq_ignore_ascii_case(&norm))
        {
            staged_prefixes.push(norm);
        }
    }

    let active_candidate = active
        .parent()
        .and_then(|parent| std::fs::canonicalize(parent).ok())
        .and_then(|parent| active.file_name().map(|name| parent.join(name)))
        .or_else(|| std::path::absolute(active).ok())
        .unwrap_or_else(|| active.to_path_buf());
    let Some(active_root) = normalize_windows_prefix_str(&active_candidate) else {
        return Ok(());
    };

    let mut stack = vec![node_modules];
    while let Some(dir) = stack.pop() {
        let dir_ext = lpm_common::as_extended_path(&dir);
        for entry in std::fs::read_dir(&dir_ext).map_err(LpmError::Io)? {
            let entry = entry.map_err(LpmError::Io)?;
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path).map_err(LpmError::Io)?;
            if lpm_common::is_symlink_or_junction(&meta) {
                let raw_target = std::fs::read_link(&path).map_err(LpmError::Io)?;
                if let Some(new_target) =
                    rewrite_moved_windows_target(&raw_target, &staged_prefixes, &active_root)
                {
                    let is_dir_target = match std::fs::metadata(&path) {
                        Ok(target_meta) => target_meta.is_dir(),
                        Err(_) => true,
                    };
                    lpm_common::remove_path_entry(&path).map_err(LpmError::Io)?;
                    if is_dir_target {
                        lpm_common::create_dir_symlink_or_junction(&new_target, &path)
                            .map_err(LpmError::Io)?;
                    } else {
                        std::os::windows::fs::symlink_file(&new_target, &path)
                            .map_err(LpmError::Io)?;
                    }
                }
            } else if meta.is_dir() {
                stack.push(path);
            }
        }
    }
    Ok(())
}

fn replace_runtime_entry(active: &Path, previous: &Path, staged: &Path) -> Result<(), LpmError> {
    #[cfg(windows)]
    retarget_staged_windows_links(staged, active)?;
    remove_cache_entry(previous)?;
    let had_active = cache_entry_exists(active)?;
    if had_active {
        std::fs::rename(active, previous).map_err(LpmError::Io)?;
    }
    if let Err(error) = std::fs::rename(staged, active) {
        if had_active {
            let _ = std::fs::rename(previous, active);
        }
        return Err(LpmError::Io(error));
    }
    if let Err(error) = remove_cache_entry(previous) {
        tracing::warn!(
            target: "lpm_cli::dlx",
            "The dlx entry was replaced but its previous installation could not be removed: {error}"
        );
    }
    Ok(())
}

#[cfg(test)]
mod entry_tests {
    use super::*;

    #[test]
    fn replace_runtime_entry_keeps_the_active_entry_when_promotion_fails() {
        let temp = tempfile::tempdir().unwrap();
        let active = temp.path().join("entry");
        let previous = temp.path().join("entry.previous");
        std::fs::create_dir_all(&active).unwrap();
        std::fs::write(active.join("package.json"), "{}").unwrap();

        replace_runtime_entry(&active, &previous, &temp.path().join("missing-staged")).unwrap_err();

        assert_eq!(
            std::fs::read_to_string(active.join("package.json")).unwrap(),
            "{}"
        );
        assert!(!previous.exists());
    }

    #[test]
    fn rewrite_moved_windows_target_handles_verbatim_short_and_boundary_paths() {
        let staged_prefixes = vec![
            normalize_windows_prefix_str(Path::new(r"C:\Users\RUNNER~1\Temp\dlx\.staging-abc"))
                .unwrap(),
            normalize_windows_prefix_str(Path::new(
                r"\\?\C:\Users\runneradmin\Temp\dlx\.staging-abc",
            ))
            .unwrap(),
        ];
        let active_root = r"C:\Users\runneradmin\Temp\dlx\fba0728e880cf7d5";

        assert_eq!(
            rewrite_moved_windows_target(
                Path::new(
                    r"\??\C:\Users\RUNNER~1\Temp\dlx\.staging-abc\node_modules\.lpm\k\node_modules\pkg"
                ),
                &staged_prefixes,
                active_root,
            ),
            Some(std::path::PathBuf::from(
                r"C:\Users\runneradmin\Temp\dlx\fba0728e880cf7d5\node_modules\.lpm\k\node_modules\pkg"
            ))
        );
        assert_eq!(
            rewrite_moved_windows_target(
                Path::new(
                    r"\\?\c:\users\runneradmin\temp\dlx\.staging-abc\node_modules\.lpm\k\node_modules\Pkg"
                ),
                &staged_prefixes,
                active_root,
            ),
            Some(std::path::PathBuf::from(
                r"C:\Users\runneradmin\Temp\dlx\fba0728e880cf7d5\node_modules\.lpm\k\node_modules\Pkg"
            ))
        );
        assert_eq!(
            rewrite_moved_windows_target(
                Path::new(r"C:\Users\RUNNER~1\Temp\dlx\.staging-abcdef\node_modules\pkg"),
                &staged_prefixes,
                active_root,
            ),
            None
        );
        assert_eq!(
            rewrite_moved_windows_target(
                Path::new(r".lpm\k\node_modules\pkg"),
                &staged_prefixes,
                active_root,
            ),
            None
        );
    }

    #[cfg(windows)]
    #[test]
    fn replace_runtime_entry_retargets_windows_project_store_links_after_promotion() {
        let temp = tempfile::tempdir().unwrap();
        let staged = temp.path().join(".staging-test");
        let active = temp.path().join("entry-hash");
        let previous = temp.path().join("entry-hash.previous");

        let store_pkg = staged
            .join("node_modules")
            .join(".lpm")
            .join("pkg-key")
            .join("node_modules")
            .join("tool");
        std::fs::create_dir_all(&store_pkg).unwrap();
        std::fs::write(store_pkg.join("package.json"), r#"{"name":"tool"}"#).unwrap();

        let root_link = staged.join("node_modules").join("tool");
        lpm_common::create_dir_symlink_or_junction(&store_pkg, &root_link).unwrap();

        replace_runtime_entry(&active, &previous, &staged).unwrap();

        assert!(!staged.exists());
        let promoted_pkg_json = active
            .join("node_modules")
            .join("tool")
            .join("package.json");
        assert_eq!(
            std::fs::read_to_string(&promoted_pkg_json).unwrap(),
            r#"{"name":"tool"}"#
        );
    }
}

#[cfg(test)]
mod initializer_tests {
    use super::initializer_package;

    #[test]
    fn initializer_names_follow_npm_create_naming() {
        for (initializer, package) in [
            ("vite", "create-vite"),
            ("vite@6", "create-vite@6"),
            ("vite@latest", "create-vite@latest"),
            ("@scope", "@scope/create"),
            ("@scope@2.0.0", "@scope/create@2.0.0"),
            ("@scope/app", "@scope/create-app"),
            ("@scope/app@next", "@scope/create-app@next"),
        ] {
            assert_eq!(
                initializer_package(initializer).unwrap(),
                package,
                "{initializer}"
            );
        }
        for invalid in ["", "-y", "@", "@/app", "vite@", "a b"] {
            assert!(initializer_package(invalid).is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn lockfile_package_for_dlx_accepts_prerelease_selected_by_dist_tag() {
        let source = "registry+https://registry.npmjs.org";
        let instance_id = lpm_common::PackageInstanceId::derive(
            "demo-cli",
            "2.0.0-beta.1",
            source,
            "root/demo-cli",
        );
        let mut lockfile = lpm_lockfile::Lockfile::new();
        lockfile.add_package(lpm_lockfile::LockedPackage {
            instance_id: Some(instance_id),
            name: "demo-cli".to_string(),
            version: "2.0.0-beta.1".to_string(),
            source: Some(source.to_string()),
            ..Default::default()
        });
        lockfile.root_resolutions.insert(
            "demo-cli".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(instance_id),
                package: "demo-cli".to_string(),
                version: "2.0.0-beta.1".to_string(),
                source: Some(source.to_string()),
            },
        );

        for tag in ["next", "latest"] {
            let pkg = super::lockfile_package_for_dlx(&lockfile, "demo-cli", tag)
                .unwrap_or_else(|| panic!("dist-tag `{tag}` must match locked prerelease root"));
            assert_eq!(pkg.version, "2.0.0-beta.1");
        }
    }

    #[test]
    fn resolve_dlx_target_does_not_read_home_lockfile_from_manifest_free_child() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let child = home.join("scratch");
        std::fs::create_dir_all(&child).unwrap();
        std::fs::write(
            home.join("package.json"),
            r#"{"name":"home-stray","version":"1.0.0","dependencies":{"demo-cli":"^1.0.0"}}"#,
        )
        .unwrap();
        let source = "registry+https://registry.npmjs.org";
        let instance_id =
            lpm_common::PackageInstanceId::derive("demo-cli", "1.0.0", source, "root/demo-cli");
        let mut lockfile = lpm_lockfile::Lockfile::new();
        lockfile.add_package(lpm_lockfile::LockedPackage {
            instance_id: Some(instance_id),
            name: "demo-cli".to_string(),
            version: "1.0.0".to_string(),
            source: Some(source.to_string()),
            ..Default::default()
        });
        lockfile.root_resolutions.insert(
            "demo-cli".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(instance_id),
                package: "demo-cli".to_string(),
                version: "1.0.0".to_string(),
                source: Some(source.to_string()),
            },
        );
        lockfile
            .write_all(&home.join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        let resolved =
            super::resolve_dlx_target_with_home(&child, Some(home), "demo-cli@^1.0.0").unwrap();
        assert!(
            resolved.expected_identity.is_none(),
            "stray ~/package.json + ~/lpm.lock must not hijack manifest-free child dlx"
        );
        assert_eq!(resolved.install_spec, "demo-cli@^1.0.0");
    }

    #[test]
    fn dlx_entry_key_partitions_by_active_node_platform_and_libc() {
        let arm64 = super::dlx_platform_key(lpm_common::platform::TargetPlatform::new(
            "darwin", "arm64", None,
        ));
        let x64 = super::dlx_platform_key(lpm_common::platform::TargetPlatform::new(
            "darwin", "x64", None,
        ));
        let linux_gnu = super::dlx_platform_key(lpm_common::platform::TargetPlatform::new(
            "linux",
            "x64",
            Some("glibc"),
        ));
        let linux_musl = super::dlx_platform_key(lpm_common::platform::TargetPlatform::new(
            "linux",
            "x64",
            Some("musl"),
        ));

        let k_arm64 = super::dlx_entry_key("esbuild@0.25.9", &arm64, Some("receipt-1"));
        let k_x64 = super::dlx_entry_key("esbuild@0.25.9", &x64, Some("receipt-1"));
        let k_gnu = super::dlx_entry_key("esbuild@0.25.9", &linux_gnu, None);
        let k_musl = super::dlx_entry_key("esbuild@0.25.9", &linux_musl, None);

        assert_ne!(k_arm64, k_x64);
        assert_ne!(k_gnu, k_musl);
        assert_eq!(arm64, "darwin-arm64");
        assert_eq!(x64, "darwin-x64");
        assert_eq!(linux_musl, "linux-x64-musl");
    }

    #[test]
    fn revalidatable_dlx_target_rejects_malformed_names_and_ranges() {
        assert!(super::is_revalidatable_dlx_target("cowsay", "*"));
        assert!(super::is_revalidatable_dlx_target("cowsay", "latest"));
        assert!(super::is_revalidatable_dlx_target("@scope/pkg", "^1.0.0"));
        assert!(!super::is_revalidatable_dlx_target("@", "@"));
        assert!(!super::is_revalidatable_dlx_target("@@", ""));
        assert!(!super::is_revalidatable_dlx_target("cowsay", "not a range"));
    }
}
