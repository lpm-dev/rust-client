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

fn read_dlx_identity(
    root: &Path,
    package_name: &str,
    requested_spec: &str,
    source: DlxIdentitySource,
) -> Option<DlxResolvedIdentity> {
    let lockfile =
        lpm_lockfile::Lockfile::read_fast(&root.join(lpm_lockfile::LOCKFILE_NAME)).ok()?;
    let package = lockfile_package_for_dlx(&lockfile, package_name, requested_spec)?;
    Some(identity_from_locked_package(package, source))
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

    let expected_version = target
        .expected_identity
        .as_ref()
        .map(|expected| expected.version.as_str())
        .or_else(|| {
            target
                .install_spec
                .strip_prefix(&target.package_name)
                .and_then(|rest| rest.strip_prefix('@'))
                .filter(|ver| lpm_semver::Version::parse(ver).is_ok())
        });
    if options.refresh || !client.prefer_offline() {
        client.invalidate_routed_metadata_cache(
            &lpm_registry::UpstreamRoute::NpmDirect,
            &target.package_name,
            expected_version,
        );
        if let route @ lpm_registry::UpstreamRoute::Custom { .. } =
            caller_routes.route_for_package(&target.package_name)
        {
            client.invalidate_routed_metadata_cache(&route, &target.package_name, expected_version);
        }
    } else {
        client.invalidate_routed_metadata_cache_if_stale_beyond_prefer_offline(
            &lpm_registry::UpstreamRoute::NpmDirect,
            &target.package_name,
            expected_version,
        );
        if let route @ lpm_registry::UpstreamRoute::Custom { .. } =
            caller_routes.route_for_package(&target.package_name)
        {
            client.invalidate_routed_metadata_cache_if_stale_beyond_prefer_offline(
                &route,
                &target.package_name,
                expected_version,
            );
        }
    }

    // With stdout reserved for the tool, the install is quiet, and what
    // bypass rules let through is reported here, on stderr.
    let firewall_bypass_report = options
        .reserve_stdout
        .then(|| std::sync::Arc::new(crate::commands::install::FirewallBypassReport::default()));
    let installed = crate::commands::install::run_with_options_with_lpm_root(
        client,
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
        }),
        lpm_common::LpmRoot::from_env()?,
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

/// The cache entry's key: the target, and the receipt of the caller policy
/// its install ran under, when that policy allows reuse.
fn dlx_entry_key<'a>(cache_key: &'a str, receipt: Option<&str>) -> std::borrow::Cow<'a, str> {
    match receipt {
        Some(receipt) => std::borrow::Cow::Owned(format!("{cache_key}\0{receipt}")),
        None => std::borrow::Cow::Borrowed(cache_key),
    }
}

fn cached_dlx_identity(
    install: &lpm_runner::isolate::IsolatedInstall,
    target: &DlxTarget,
    receipt: Option<&str>,
    prepared_generation: Option<&str>,
) -> Option<DlxResolvedIdentity> {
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
    let mut identity = read_dlx_identity(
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
    Some(identity)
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
    if !lockfile
        .packages
        .iter()
        .any(|package| package.node_engine.is_some())
    {
        return Ok(());
    }
    let installed =
        crate::commands::manifest_metadata::installed_lockfile_paths(install_dir, &lockfile)?;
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

pub async fn dlx(
    client: &lpm_registry::RegistryClient,
    project_dir: &Path,
    package_spec: &str,
    options: DlxOptions<'_>,
) -> Result<(), LpmError> {
    let root = LpmRoot::from_env()?;
    crate::commands::install::socket_firewall::SocketScope::run(
        crate::commands::install::socket_firewall::SocketScope::new(),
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
    // Each caller policy has its own entry, so running a tool in another
    // project doesn't replace the entry this one reuses.
    let entry_key = dlx_entry_key(&target.cache_key, receipt);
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
                    let Some(identity) = cached_dlx_identity(&install, &target, receipt, prepared_generation.as_deref()) else { return Ok(false) };
                    let mut command = lpm_runner::dlx::build_dlx_command(project_dir, install.root(), &target.install_spec, options.extra_args)?;
                    check_dlx_execution_engines(&command, project_dir, &caller_root, install.root(), &identity, options.reserve_stdout)?;
                    if prepared_generation.is_none() {
                        install_ui::phase_line(crate::install_ui::terminal_line!("Reusing dlx cache entry ({})", install_ui::status_ok("fresh")));
                    }
                    print_dlx_identity(&identity);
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
                install_dlx_target(client, &caller_root, &target, &staged_install, &options, &caller_policy.routes).await?;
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
}
