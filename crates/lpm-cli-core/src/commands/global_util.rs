use crate::provenance_fetch::{DriftIgnorePolicy, VerifyPolicy};
use crate::save_spec::UserSaveIntent;
use crate::script_policy_config::ScriptPolicy;
use lpm_common::{LpmError, LpmRoot};
use lpm_registry::{RegistryClient, RouteTable, UpstreamRoute};
use std::path::Path;

pub(super) fn metadata_route(routes: &RouteTable, name: &str) -> UpstreamRoute {
    if lpm_common::package_name::is_lpm_package(name) {
        UpstreamRoute::LpmWorker
    } else {
        match routes.route_for_package(name) {
            route @ UpstreamRoute::Custom { .. } => route,
            _ => UpstreamRoute::NpmDirect,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) enum SyntheticProjectJsonFormat {
    Compact,
    Pretty,
}

pub(super) struct InnerGlobalInstallOptions<'a> {
    pub(super) state_root: &'a LpmRoot,
    pub(super) install_root: &'a Path,
    pub(super) package_name: &'a str,
    pub(super) package_version: &'a str,
    pub(super) synthetic_project_scope: &'a str,
    pub(super) authorized_global_trust: Option<lpm_workspace::TrustedDependencies>,
    pub(super) json_format: SyntheticProjectJsonFormat,
    pub(super) suppress_nested_output: bool,
    pub(super) allow_new: bool,
    pub(super) strict_peer_dependencies_override: Option<bool>,
    pub(super) no_engine_strict: bool,
    pub(super) auto_build: bool,
    pub(super) strict_integrity: bool,
    pub(super) linker_override: Option<lpm_linker::LinkerMode>,
    pub(super) advisor_override: Option<String>,
    pub(super) strict_sandbox: bool,
    pub(super) no_sandbox: bool,
    pub(super) script_policy_override: Option<ScriptPolicy>,
    pub(super) min_release_age_override: Option<u64>,
    pub(super) min_release_age_exclude: &'a [String],
    pub(super) before_cutoff_nanos: Option<i128>,
    pub(super) drift_ignore_policy: DriftIgnorePolicy,
    pub(super) verify_policy: VerifyPolicy,
}

/// Installs a global package into its own root, with what LPM Firewall bypass
/// rules let through, which the global command reports itself.
pub(super) async fn run_inner_global_install(
    registry: &RegistryClient,
    options: InnerGlobalInstallOptions<'_>,
) -> crate::commands::install::InstallOutcome<()> {
    let firewall_bypass_report =
        std::sync::Arc::new(crate::commands::install::FirewallBypassReport::default());
    let result = install_into_global_root(registry, options, &firewall_bypass_report).await;
    crate::commands::install::InstallOutcome {
        result,
        firewall_bypassed: firewall_bypass_report.take(),
    }
}

pub(super) fn global_trust_to_workspace(
    trust: lpm_global::GlobalTrustedDependencies,
) -> lpm_workspace::TrustedDependencies {
    let mut entries = std::collections::HashMap::with_capacity(trust.trusted.len());
    for (key, binding) in trust.trusted {
        entries.insert(
            key,
            lpm_workspace::TrustedDependencyBinding {
                integrity: binding.integrity,
                script_hash: binding.script_hash,
                provenance_at_approval: binding.provenance_at_approval,
                ..Default::default()
            },
        );
    }
    lpm_workspace::TrustedDependencies::Rich(entries)
}

/// Read `~/.lpm/global/trusted-dependencies.json` once, authorize that exact
/// snapshot against signed global trust state, and convert it for scoped use.
pub(super) fn load_and_authorize_scoped_global_trust(
    root: &LpmRoot,
    json_output: bool,
) -> Result<lpm_workspace::TrustedDependencies, LpmError> {
    let trust = lpm_global::trusted_deps::read_for(root)?;
    crate::security_approval::ensure_global_trust_candidate_authorized_from_trust(
        root,
        &trust,
        json_output,
        crate::security_approval::ApprovalSource::GlobalConfig,
    )?;
    Ok(global_trust_to_workspace(trust))
}

#[cfg(test)]
pub(super) fn load_scoped_global_trust(
    root: &LpmRoot,
) -> Result<lpm_workspace::TrustedDependencies, LpmError> {
    Ok(global_trust_to_workspace(
        lpm_global::trusted_deps::read_for(root)?,
    ))
}

async fn install_into_global_root(
    registry: &RegistryClient,
    options: InnerGlobalInstallOptions<'_>,
    firewall_bypass_report: &std::sync::Arc<crate::commands::install::FirewallBypassReport>,
) -> Result<(), LpmError> {
    let install_leaf = options.install_root.file_name().ok_or_else(|| {
        LpmError::Global(format!(
            "global install root has no final path component: {}",
            options.install_root.display()
        ))
    })?;
    let installs = lpm_common::GlobalInstallsDirectory::open_or_create(options.state_root)?;
    let install_directory = installs.open_or_create_install(install_leaf)?;
    let pkg_json_value = synthesize_pkg_json(
        options.synthetic_project_scope,
        options.package_name,
        options.package_version,
    );
    let pkg_json_body = match options.json_format {
        SyntheticProjectJsonFormat::Compact => serde_json::to_string(&pkg_json_value),
        SyntheticProjectJsonFormat::Pretty => serde_json::to_string_pretty(&pkg_json_value),
    }
    .map_err(|e| LpmError::Internal(format!("serializing synthetic package.json: {e}")))?;
    install_directory
        .as_dir()
        .write("package.json", pkg_json_body.as_bytes())?;

    let scoped_global_trust = options.authorized_global_trust;

    let _stdout_gag = crate::output::suppress_stdout(options.suppress_nested_output)
        .map_err(|reason| LpmError::Io(std::io::Error::other(reason)))?;

    let run_install = crate::commands::install::run_with_options_with_lpm_root(
        registry,
        options.install_root,
        options.suppress_nested_output,
        false,
        crate::commands::install::FrozenLockfileMode::Never,
        false,
        options.allow_new,
        options.strict_integrity,
        options.no_engine_strict,
        options.strict_peer_dependencies_override,
        options.linker_override,
        crate::lpm_skills_config::LpmSkillsPreference::Disabled,
        true,
        options.auto_build,
        None,
        None,
        None,
        options.script_policy_override,
        options.advisor_override,
        options.min_release_age_override,
        options.min_release_age_exclude,
        options.drift_ignore_policy,
        options.verify_policy,
        crate::commands::install::InstallOmitPolicy::default(),
        options.strict_sandbox,
        options.no_sandbox,
        false,
        false,
        false,
        &[],
        true,
        false,
        Some(
            crate::commands::install::InstallCallerContext::reporting_firewall_bypasses(
                std::sync::Arc::clone(firewall_bypass_report),
            )
            .with_before_cutoff_nanos(options.before_cutoff_nanos),
        ),
        lpm_common::LpmRoot::from_env()?,
    );
    let outcome = match scoped_global_trust {
        Some(trust) => {
            lpm_cli_install::global_trust_scope::scope_global_trust(
                options.install_root,
                trust,
                run_install,
            )
            .await?
        }
        None => run_install.await?,
    };
    // A rerun never installs a committed global package again, so it could
    // not confirm the attribution later: an unconfirmed one fails the
    // install, which the next global command rolls back.
    outcome.into_result(lpm_common::PoolAttributionRetry::SameCommand)
}

/// The global command picking a version, which decides what a missing
/// exact version means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum GlobalCommand {
    /// The user typed the version, so it may never have existed.
    Install,
    /// The manifest saved the version, so the registry once served it.
    Update,
}

impl GlobalCommand {
    fn label(self) -> &'static str {
        match self {
            Self::Install => "global install",
            Self::Update => "global update",
        }
    }
}

#[cfg(test)]
pub(super) fn pick_version(
    metadata: &lpm_registry::PackageMetadata,
    intent: &UserSaveIntent,
    command: GlobalCommand,
) -> Result<String, LpmError> {
    pick_version_with_policy(
        metadata,
        intent,
        command,
        &lpm_resolver::ResolverPolicy::default(),
    )
}

pub(super) fn pick_version_with_policy(
    metadata: &lpm_registry::PackageMetadata,
    intent: &UserSaveIntent,
    command: GlobalCommand,
    policy: &lpm_resolver::ResolverPolicy,
) -> Result<String, LpmError> {
    if let UserSaveIntent::Exact(version) = intent
        && !metadata.versions.contains_key(version)
    {
        return Err(match command {
            GlobalCommand::Install => LpmError::NotFound(format!(
                "version '{version}' not found for '{name}'. Run `lpm info {name}` to see its published versions.",
                name = metadata.name
            )),
            GlobalCommand::Update => LpmError::Registry(format!(
                "registry no longer serves version '{version}' for '{}' - the version may have been yanked or deleted upstream",
                metadata.name
            )),
        });
    }

    if let UserSaveIntent::Bare = intent {
        return crate::release_age_selection::latest_allowed_version_or_policy_error(
            metadata, policy,
        );
    }

    let token = match intent {
        UserSaveIntent::Exact(s) => s.clone(),
        UserSaveIntent::Range(s) => s.clone(),
        UserSaveIntent::DistTag(t) => t.clone(),
        UserSaveIntent::Wildcard => "*".to_string(),
        UserSaveIntent::Bare => unreachable!(),
        UserSaveIntent::Workspace(_) => {
            return Err(LpmError::Global(format!(
                "{} does not support workspace: protocol",
                command.label()
            )));
        }
        UserSaveIntent::Source(_) => {
            return Err(LpmError::Global(format!(
                "{} does not support non-registry source specifiers",
                command.label()
            )));
        }
    };

    crate::release_age_selection::resolve_version_spec_with_policy(metadata, &token, policy)
}

pub(super) fn discover_bin_commands(
    install_root: &Path,
    package_name: &str,
) -> Result<Vec<String>, LpmError> {
    let pkg_json_path = lpm_common::as_extended_path(
        &install_root
            .join("node_modules")
            .join(package_name)
            .join("package.json"),
    );
    let bytes =
        lpm_common::read_file_capped(&pkg_json_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
            .map_err(|e| {
                LpmError::Global(format!(
                    "could not read installed package.json at {}: {e}",
                    pkg_json_path.display()
                ))
            })?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| {
        LpmError::Global(format!(
            "installed package.json is not valid JSON at {}: {e}",
            pkg_json_path.display()
        ))
    })?;

    let Some(bin_field) = value.get("bin") else {
        return Ok(Vec::new());
    };
    let mut commands = Vec::new();
    match bin_field {
        serde_json::Value::String(_) => {
            commands.push(short_name(package_name).to_string());
        }
        serde_json::Value::Object(map) => {
            commands.extend(map.keys().cloned());
        }
        _ => {}
    }
    Ok(commands)
}

#[derive(Debug, Clone)]
pub(super) enum GlobalBinClassification {
    NoDeclaredBins,
    InvalidDeclaredBins {
        invalid: Vec<(String, String)>,
    },
    PendingScriptReview {
        pending_commands: Vec<String>,
        blocked_packages: Vec<crate::build_state::BlockedPackage>,
    },
    NoMaterializedBins {
        declared: Vec<String>,
    },
    Ready {
        commands: Vec<String>,
        pending_commands: Vec<String>,
        blocked_packages: Vec<crate::build_state::BlockedPackage>,
    },
}

pub(super) fn unapproved_blocked_packages_for_install(
    root: &LpmRoot,
    install_root: &Path,
) -> Vec<crate::build_state::BlockedPackage> {
    let Ok(Some(state)) = crate::build_state::read_build_state_for_approval(install_root) else {
        return Vec::new();
    };
    if state.blocked_packages.is_empty() {
        return Vec::new();
    }
    let trust = lpm_global::trusted_deps::read_for(root).unwrap_or_default();
    state
        .blocked_packages
        .into_iter()
        .filter(|b| {
            !matches!(
                trust.matches_strict(
                    &b.name,
                    &b.version,
                    b.integrity.as_deref(),
                    b.script_hash.as_deref(),
                ),
                lpm_global::GlobalTrustMatch::Strict
            )
        })
        .collect()
}

pub(super) fn classify_global_bin_commands(
    root: &LpmRoot,
    install_root: &Path,
    package_name: &str,
) -> Result<GlobalBinClassification, LpmError> {
    let declared = discover_bin_commands(install_root, package_name)?;
    if declared.is_empty() {
        return Ok(GlobalBinClassification::NoDeclaredBins);
    }
    let bin_dir = install_root.join("node_modules").join(".bin");
    let mut valid_declared = Vec::with_capacity(declared.len());
    let mut invalid = Vec::new();
    let mut materialized = Vec::with_capacity(declared.len());
    let mut pending_commands = Vec::new();

    for command in declared {
        if let Err(reason) = lpm_linker::validate_bin_name(&command, package_name) {
            tracing::warn!("global install: skipping invalid bin \"{command}\": {reason}");
            invalid.push((command, reason.to_string()));
            continue;
        }
        valid_declared.push(command.clone());
        let bin_path = lpm_global::project_command_path(&bin_dir, &command);
        if is_materialized_bin_command(&bin_path)? {
            materialized.push(command);
        } else {
            tracing::warn!(
                "global install: bin \"{command}\" was not materialized at {}",
                bin_path.display()
            );
            pending_commands.push(command);
        }
    }

    if valid_declared.is_empty() {
        return Ok(GlobalBinClassification::InvalidDeclaredBins { invalid });
    }

    let blocked_packages = unapproved_blocked_packages_for_install(root, install_root);
    if !materialized.is_empty() {
        return Ok(GlobalBinClassification::Ready {
            commands: materialized,
            pending_commands,
            blocked_packages,
        });
    }

    if !blocked_packages.is_empty() {
        return Ok(GlobalBinClassification::PendingScriptReview {
            pending_commands,
            blocked_packages,
        });
    }

    Ok(GlobalBinClassification::NoMaterializedBins {
        declared: valid_declared,
    })
}

pub(super) fn discover_materialized_bin_commands(
    install_root: &Path,
    package_name: &str,
) -> Result<Vec<String>, LpmError> {
    let declared = discover_bin_commands(install_root, package_name)?;
    let bin_dir = install_root.join("node_modules").join(".bin");
    let mut commands = Vec::with_capacity(declared.len());
    for command in declared {
        if let Err(reason) = lpm_linker::validate_bin_name(&command, package_name) {
            tracing::warn!("global install: skipping invalid bin \"{command}\": {reason}");
            continue;
        }
        let bin_path = lpm_global::project_command_path(&bin_dir, &command);
        if !is_materialized_bin_command(&bin_path)? {
            tracing::warn!(
                "global install: skipping bin \"{command}\" because {} was not materialized",
                bin_path.display()
            );
            continue;
        }
        commands.push(command);
    }
    Ok(commands)
}

pub(super) fn mk_tx_id() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("{nanos}-{}", std::process::id())
}

pub(super) fn short_name(package_name: &str) -> &str {
    if let Some(rest) = package_name.strip_prefix('@')
        && let Some(slash) = rest.find('/')
    {
        return &rest[slash + 1..];
    }
    package_name
}

fn sanitize_inner_name(name: &str) -> String {
    name.replace(['@', '/', '.'], "-")
}

pub(super) fn synthesize_pkg_json(
    synthetic_project_scope: &str,
    pkg_name: &str,
    pkg_version: &str,
) -> serde_json::Value {
    let mut obj = serde_json::Map::new();
    obj.insert("private".into(), serde_json::Value::Bool(true));
    obj.insert(
        "name".into(),
        serde_json::Value::String(format!(
            "{}/{}",
            synthetic_project_scope,
            sanitize_inner_name(pkg_name)
        )),
    );
    let mut deps = serde_json::Map::new();
    deps.insert(
        pkg_name.to_string(),
        serde_json::Value::String(pkg_version.to_string()),
    );
    obj.insert("dependencies".into(), serde_json::Value::Object(deps));

    // Host-global script approvals are injected via `global_trust_scope`
    // rather than copied into the synthetic `package.json`, keeping global
    // trust separate from project trust authorization.
    serde_json::Value::Object(obj)
}

fn is_materialized_bin_command(bin_path: &Path) -> Result<bool, LpmError> {
    let meta = match std::fs::symlink_metadata(bin_path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(LpmError::Io(e)),
    };
    if meta.is_symlink() && !bin_path.exists() {
        return Ok(false);
    }
    let target_meta = std::fs::metadata(bin_path).map_err(LpmError::Io)?;
    if !target_meta.is_file() {
        return Ok(false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Ok(target_meta.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn package_metadata(
        name: &str,
        dist_tags: HashMap<String, String>,
        versions: HashMap<String, lpm_registry::VersionMetadata>,
    ) -> lpm_registry::PackageMetadata {
        lpm_registry::PackageMetadata {
            name: name.into(),
            description: None,
            license: None,
            homepage: None,
            dist_tags,
            versions,
            time: Default::default(),
            modified: None,
            downloads: None,
            distribution_mode: None,
            package_type: None,
            latest_version: None,
            latest_hint: Default::default(),
            ecosystem: None,
        }
    }

    fn tmp_pkg_json(root: &Path, package_name: &str, bin: serde_json::Value) {
        let pkg_dir = root.join("node_modules").join(package_name);
        std::fs::create_dir_all(&pkg_dir).unwrap();
        let body = serde_json::json!({
            "name": package_name,
            "version": "1.0.0",
            "bin": bin,
        });
        std::fs::write(
            pkg_dir.join("package.json"),
            serde_json::to_vec(&body).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn a_typed_version_that_never_existed_is_not_found_but_a_saved_one_is_gone() {
        let mut versions = HashMap::new();
        versions.insert(
            "1.0.0".to_string(),
            lpm_registry::VersionMetadata::default(),
        );
        let metadata = package_metadata("x", HashMap::new(), versions);
        let missing = UserSaveIntent::Exact("9.9.9".into());

        let typed = pick_version(&metadata, &missing, GlobalCommand::Install).unwrap_err();
        assert_eq!(typed.error_code(), "not_found");
        assert!(typed.to_string().contains("Run `lpm info x`"));

        let saved = pick_version(&metadata, &missing, GlobalCommand::Update).unwrap_err();
        assert_eq!(saved.error_code(), "registry");
        assert!(saved.to_string().contains("no longer serves"));
    }

    #[test]
    fn pick_version_returns_exact_verbatim() {
        let mut versions = HashMap::new();
        versions.insert(
            "1.0.0".to_string(),
            lpm_registry::VersionMetadata::default(),
        );
        let metadata = package_metadata("x", HashMap::new(), versions);

        let version = pick_version(
            &metadata,
            &UserSaveIntent::Exact("1.0.0".into()),
            GlobalCommand::Install,
        )
        .unwrap();

        assert_eq!(version, "1.0.0");
    }

    #[test]
    fn pick_version_dist_tag_resolves() {
        let mut dist_tags = HashMap::new();
        dist_tags.insert("latest".to_string(), "9.24.0".to_string());
        let mut versions = HashMap::new();
        versions.insert(
            "9.24.0".to_string(),
            lpm_registry::VersionMetadata::default(),
        );
        let metadata = package_metadata("x", dist_tags, versions);

        let version = pick_version(
            &metadata,
            &UserSaveIntent::DistTag("latest".into()),
            GlobalCommand::Install,
        )
        .unwrap();

        assert_eq!(version, "9.24.0");
    }

    #[test]
    fn pick_version_range_picks_max_satisfying() {
        let mut versions = HashMap::new();
        for v in ["9.10.0", "9.24.0", "10.0.0"] {
            versions.insert(v.to_string(), lpm_registry::VersionMetadata::default());
        }
        let metadata = package_metadata("x", HashMap::new(), versions);

        let version = pick_version(
            &metadata,
            &UserSaveIntent::Range("^9".into()),
            GlobalCommand::Install,
        )
        .unwrap();

        assert_eq!(version, "9.24.0");
    }

    #[test]
    fn pick_version_bare_reports_release_age_block_when_all_versions_are_too_new() {
        let mut versions = HashMap::new();
        versions.insert(
            "1.0.0".to_string(),
            lpm_registry::VersionMetadata::default(),
        );
        let mut metadata = package_metadata("x", HashMap::new(), versions);
        metadata
            .time
            .insert("1.0.0".to_string(), "2999-01-01T00:00:00.000Z".to_string());
        let policy = lpm_resolver::ResolverPolicy::new(259_200, lpm_resolver::TrustPolicyMode::Off);

        let err = pick_version_with_policy(
            &metadata,
            &UserSaveIntent::Bare,
            GlobalCommand::Install,
            &policy,
        )
        .unwrap_err();
        let message = err.to_string();

        assert!(
            message.contains("published too recently for minimumReleaseAge")
                && message.contains("minimumReleaseAge=259200s"),
            "bare global selection must surface release-age policy errors; got {message}"
        );
    }

    #[test]
    fn pick_version_workspace_intent_mentions_calling_command() {
        let metadata = package_metadata("x", HashMap::new(), HashMap::new());

        let err = pick_version(
            &metadata,
            &UserSaveIntent::Workspace("workspace:*".into()),
            GlobalCommand::Update,
        )
        .unwrap_err();

        assert!(format!("{err}").contains("global update does not support workspace: protocol"));
    }

    #[test]
    fn discover_bin_string_form_uses_short_name() {
        let tmp = tempfile::tempdir().unwrap();
        tmp_pkg_json(tmp.path(), "eslint", serde_json::json!("./bin/eslint.js"));

        let cmds = discover_bin_commands(tmp.path(), "eslint").unwrap();

        assert_eq!(cmds, vec!["eslint"]);
    }

    #[test]
    fn discover_bin_string_form_strips_scope() {
        let tmp = tempfile::tempdir().unwrap();
        tmp_pkg_json(
            tmp.path(),
            "@lpm.dev/owner.tool",
            serde_json::json!("./bin/run.js"),
        );

        let cmds = discover_bin_commands(tmp.path(), "@lpm.dev/owner.tool").unwrap();

        assert_eq!(cmds, vec!["owner.tool"]);
    }

    #[test]
    fn discover_bin_object_form_returns_keys() {
        let tmp = tempfile::tempdir().unwrap();
        tmp_pkg_json(
            tmp.path(),
            "typescript",
            serde_json::json!({"tsc": "./bin/tsc", "tsserver": "./bin/tsserver"}),
        );

        let mut cmds = discover_bin_commands(tmp.path(), "typescript").unwrap();
        cmds.sort();

        assert_eq!(cmds, vec!["tsc", "tsserver"]);
    }

    #[test]
    fn discover_materialized_bin_commands_uses_actual_bin_artifacts() {
        let tmp = tempfile::tempdir().unwrap();
        tmp_pkg_json(
            tmp.path(),
            "tool",
            serde_json::json!({
                "good": "./bin/good.js",
                "../escape": "./bin/escape.js",
                "missing": "./bin/missing.js",
                "directory": "./bin/directory.js",
            }),
        );
        let bin_dir = tmp.path().join("node_modules").join(".bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        #[cfg(windows)]
        let good = bin_dir.join("good.cmd");
        #[cfg(not(windows))]
        let good = bin_dir.join("good");
        std::fs::write(&good, b"#!/bin/sh\necho ok\n").unwrap();
        #[cfg(windows)]
        std::fs::create_dir(bin_dir.join("directory.cmd")).unwrap();
        #[cfg(not(windows))]
        std::fs::create_dir(bin_dir.join("directory")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let commands = discover_materialized_bin_commands(tmp.path(), "tool").unwrap();

        assert_eq!(commands, vec!["good"]);
    }

    #[test]
    fn discover_bin_returns_empty_when_no_bin_field() {
        let tmp = tempfile::tempdir().unwrap();
        let pkg_dir = tmp.path().join("node_modules").join("just-a-lib");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::write(
            pkg_dir.join("package.json"),
            r#"{"name":"just-a-lib","version":"1.0.0"}"#,
        )
        .unwrap();

        let cmds = discover_bin_commands(tmp.path(), "just-a-lib").unwrap();

        assert!(cmds.is_empty());
    }

    #[test]
    fn discover_bin_errors_when_package_json_missing() {
        let tmp = tempfile::tempdir().unwrap();

        let err = discover_bin_commands(tmp.path(), "ghost").unwrap_err();

        assert!(format!("{err}").contains("could not read installed package.json"));
    }

    #[test]
    fn short_name_strips_scope() {
        assert_eq!(short_name("@lpm.dev/owner.tool"), "owner.tool");
        assert_eq!(short_name("@scope/name"), "name");
        assert_eq!(short_name("eslint"), "eslint");
    }

    #[test]
    fn mk_tx_id_includes_pid_and_is_unique_within_process() {
        let a = mk_tx_id();
        std::thread::sleep(std::time::Duration::from_millis(2));
        let b = mk_tx_id();
        assert_ne!(a, b);
        let pid = std::process::id().to_string();
        assert!(a.ends_with(&pid));
    }

    #[test]
    fn sanitize_inner_name_strips_at_slash_dot() {
        assert_eq!(
            sanitize_inner_name("@lpm.dev/owner.tool"),
            "-lpm-dev-owner-tool"
        );
        assert_eq!(sanitize_inner_name("eslint"), "eslint");
    }

    #[test]
    fn synthesize_pkg_json_never_copies_host_global_trust_into_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());
        let mut trust = lpm_global::GlobalTrustedDependencies::default();
        trust.insert_strict(
            "esbuild",
            "0.25.1",
            Some("sha512-x".into()),
            Some("sha256-y".into()),
        );
        lpm_global::trusted_deps::write_for(&root, &trust).unwrap();

        let value = synthesize_pkg_json("@lpm-global", "eslint", "9.24.0");
        assert!(
            value.get("lpm").is_none(),
            "synthetic package.json must not embed host-global trustedDependencies"
        );
        assert_eq!(
            value.get("name").and_then(|v| v.as_str()),
            Some("@lpm-global/eslint")
        );
        assert_eq!(
            value
                .get("dependencies")
                .and_then(|d| d.get("eslint"))
                .and_then(|v| v.as_str()),
            Some("9.24.0")
        );

        let scoped = load_scoped_global_trust(&root).unwrap();
        let lpm_workspace::TrustedDependencies::Rich(entries) = scoped else {
            panic!("expected Rich trusted dependencies");
        };
        let entry = entries
            .get("esbuild@0.25.1")
            .expect("scoped trust preserves host-global binding");
        assert_eq!(entry.integrity.as_deref(), Some("sha512-x"));
        assert_eq!(entry.script_hash.as_deref(), Some("sha256-y"));
    }

    #[test]
    fn synthesize_pkg_json_preserves_scoped_dependency_key() {
        let value = synthesize_pkg_json("@lpm-global", "@lpm.dev/owner.tool", "1.0.0");

        assert_eq!(
            value.get("name").and_then(|v| v.as_str()),
            Some("@lpm-global/-lpm-dev-owner-tool")
        );
        assert_eq!(
            value
                .get("dependencies")
                .and_then(|d| d.get("@lpm.dev/owner.tool"))
                .and_then(|v| v.as_str()),
            Some("1.0.0")
        );
    }

    #[test]
    fn synthesize_pkg_json_update_scope_omits_trusted_deps() {
        let value = synthesize_pkg_json("@lpm-global-upgrade", "eslint", "9.24.0");

        assert_eq!(
            value.get("name").and_then(|v| v.as_str()),
            Some("@lpm-global-upgrade/eslint")
        );
        assert!(value.get("lpm").is_none());
    }

    #[test]
    fn synthesize_pkg_json_compact_and_pretty_formats_round_trip() {
        let value = synthesize_pkg_json("@lpm-global-upgrade", "eslint", "9.24.0");

        let compact = serde_json::to_string(&value).unwrap();
        let pretty = serde_json::to_string_pretty(&value).unwrap();

        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&compact).unwrap(),
            value
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&pretty).unwrap(),
            value
        );
    }
}
