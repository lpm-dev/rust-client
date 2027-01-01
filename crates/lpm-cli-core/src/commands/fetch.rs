use crate::commands::install::{
    MaterializationCommand, MaterializationPolicyOptions, MaterializationPolicyPackage,
    NpmFirewallMaterializationPackage, SocketMaterialization,
    begin_prepared_npm_firewall_materialization_preflight, enforce_materialization_policies,
    prepare_npm_firewall_materialization_preflight, registry_materialization_route_is_public_npm,
    registry_source_for_route,
};
use crate::install_ui;
use futures::StreamExt;
use lpm_common::{LpmError, LpmRoot};
use lpm_lockfile::{LockedPackage, Source};
use lpm_registry::{RegistryClient, RouteTable};
use lpm_store::PackageStore;
use serde::Serialize;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

/// The OS, CPU and libc `lpm fetch` selects packages for.
#[derive(Debug, Clone, Serialize)]
pub struct FetchPlatform {
    os: String,
    cpu: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    libc: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum FetchSource {
    Registry {
        registry_url: String,
        /// The URL the lockfile keeps, or `None` when it keeps none this
        /// command may use: the URL is then read from registry metadata.
        tarball_url: Option<String>,
    },
    RemoteTarball {
        url: String,
    },
    GitHub {
        url: String,
    },
}

impl FetchSource {
    #[cfg(test)]
    fn url(&self) -> Option<&str> {
        match self {
            Self::Registry { tarball_url, .. } => tarball_url.as_deref(),
            Self::RemoteTarball { url } | Self::GitHub { url } => Some(url),
        }
    }

    fn label(&self) -> &'static str {
        match self {
            Self::Registry { .. } => "registry",
            Self::RemoteTarball { .. } => "remote_tarball",
            Self::GitHub { .. } => "git",
        }
    }
}

#[derive(Debug, Clone)]
struct FetchTarget {
    name: String,
    version: String,
    integrity: String,
    source: FetchSource,
    registry_signatures: Vec<lpm_registry::RegistrySignature>,
    published_at: Option<String>,
    is_direct: bool,
}

#[derive(Debug, Eq)]
struct FetchArtifactKey {
    integrity: String,
    source: FetchSource,
    /// Registry targets must be verified per `(name, version)` coordinate so
    /// two distinct registry packages sharing an integrity hash are never
    /// coalesced into one verification and stamped together.
    registry_coordinate: Option<(String, String)>,
}

impl PartialEq for FetchArtifactKey {
    fn eq(&self, other: &Self) -> bool {
        self.integrity == other.integrity
            && self.source == other.source
            && self.registry_coordinate == other.registry_coordinate
    }
}

impl Hash for FetchArtifactKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.integrity.hash(state);
        self.source.hash(state);
        self.registry_coordinate.hash(state);
    }
}

#[derive(Debug)]
struct FetchWork {
    integrity: String,
    source: FetchSource,
    targets: Vec<FetchTarget>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
enum FetchPackageStatus {
    Fetched,
    Cached,
    Skipped,
}

#[derive(Debug, Clone, Serialize)]
struct FetchPackageResult {
    name: String,
    version: String,
    source: String,
    status: FetchPackageStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
struct FetchCounts {
    total: usize,
    fetched: usize,
    cached: usize,
    skipped: usize,
}

#[derive(Debug, Serialize)]
struct FetchJsonSummary {
    success: bool,
    lockfile: &'static str,
    platform: FetchPlatform,
    counts: FetchCounts,
    packages: Vec<FetchPackageResult>,
    elapsed_ms: u128,
    #[serde(skip_serializing_if = "Option::is_none")]
    firewall: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    socket_firewall: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    warning_details: Vec<serde_json::Value>,
}

pub async fn run(
    client: &RegistryClient,
    project_dir: &Path,
    platform: Option<FetchPlatform>,
    json_output: bool,
) -> Result<(), LpmError> {
    let started = Instant::now();
    let target_platform =
        platform.unwrap_or_else(|| FetchPlatform::current_for_project(project_dir));
    let lockfile = lpm_lockfile::Lockfile::read_full_for_project(project_dir).map_err(|e| {
        LpmError::NotFound(format!(
            "no usable lpm.lock found. Run `lpm install` before `lpm fetch`: {e}"
        ))
    })?;
    let route_table = RouteTable::from_env_and_filesystem_with_lpm_registry(
        project_dir,
        Some(client.base_url()),
    )?;
    emit_route_warnings(&route_table, json_output);
    // A lockfile an older release wrote may have lost the libc restriction of
    // Linux native rows. Ask while online, so the offline install that usually
    // follows can apply the saved answers; rows the target's OS or CPU rules
    // out can't install there, whatever their libc. Fetch still chooses from
    // the rows as written: that install may run without the answers (another
    // machine, only the store carried over, settings that keep answers from
    // being saved) and then needs every build they can select.
    crate::commands::install::verify_read_lockfile_libc(
        lockfile.libc_verification_candidates_where(|package| {
            package_matches_platform(package, &target_platform)
        }),
        project_dir,
        client,
        &route_table,
        json_output,
    )
    .await;

    let all_packages: Vec<&LockedPackage> = lockfile
        .packages
        .iter()
        .chain(lockfile.workspace_packages.values())
        .collect();
    let reachable_for_platform =
        platform_reachable_indices(&lockfile, &all_packages, &target_platform);
    let all_root_resolutions = lockfile.root_resolutions.values().chain(
        lockfile
            .importers
            .values()
            .flat_map(|importer| importer.root_resolutions.values()),
    );
    let mut direct_root_ids: std::collections::HashSet<lpm_common::PackageInstanceId> =
        std::collections::HashSet::new();
    let mut direct_root_pairs: std::collections::HashSet<(&str, &str)> =
        std::collections::HashSet::new();
    let mut has_any_root_resolution = false;
    for root in all_root_resolutions {
        has_any_root_resolution = true;
        if let Some(id) = root.instance_id {
            direct_root_ids.insert(id);
        }
        direct_root_pairs.insert((root.package.as_str(), root.version.as_str()));
    }
    let mut targets = Vec::with_capacity(all_packages.len());
    let mut results = Vec::new();
    for (idx, package) in all_packages.iter().enumerate() {
        let is_direct = package
            .instance_id
            .is_some_and(|id| direct_root_ids.contains(&id))
            || direct_root_pairs.contains(&(package.name.as_str(), package.version.as_str()))
            || !has_any_root_resolution;
        let plan = if !reachable_for_platform[idx] {
            FetchPlan::Skip("platform".to_string())
        } else {
            classify_compatible_package(package, is_direct)?
        };
        match plan {
            FetchPlan::Fetch(target) => targets.push(target),
            FetchPlan::Skip(reason) => results.push(FetchPackageResult {
                name: package.name.clone(),
                version: package.version.clone(),
                source: source_label(package),
                status: FetchPackageStatus::Skipped,
                reason: Some(reason),
            }),
        }
    }

    let lpm_root = LpmRoot::from_env()?;
    let store = PackageStore::from_root(&lpm_root);
    let store_v2 = v2_store_for_fetch(&lpm_root)?;

    let firewall_packages = npm_firewall_packages_for_fetch_targets(&targets, client, &route_table);
    let firewall_preflight = prepare_npm_firewall_materialization_preflight(
        project_dir,
        &firewall_packages,
        json_output,
    )?;
    if firewall_preflight.enforces() {
        refuse_unrecognized_npm_tarball_urls(&targets)?;
    }
    let mut socket_firewall =
        SocketMaterialization::prepare(project_dir, &firewall_packages, json_output)?;
    socket_firewall.add_tarball_urls(
        targets
            .iter()
            .filter_map(|target| Some((target.name.as_str(), npm_tarball_url(target)?))),
    )?;

    if !json_output {
        let fetch_message = install_ui::TerminalLine::new("Fetching ")
            .yellow(&targets.len().to_string())
            .text(" package(s) from lpm.lock");
        install_ui::phase_line(install_ui::with_firewall_badge(
            fetch_message,
            install_ui::ActiveFirewalls {
                lpm: firewall_preflight.is_active(),
                socket: socket_firewall.is_active(),
            },
        ));
        install_ui::detail_line(crate::install_ui::terminal_line!(
            "    {} {}",
            install_ui::dim(&format!("{:<12}", "platform:")),
            render_platform(&target_platform)
        ));
    }

    let (firewall_verdict, socket_verdicts) = tokio::join!(
        begin_prepared_npm_firewall_materialization_preflight(
            client,
            firewall_preflight,
            json_output,
        ),
        socket_firewall.verdicts(),
    );
    let firewall_verdict = firewall_verdict?;
    let socket_firewall_json = socket_verdicts.report(json_output)?;

    let eager_package_names: Vec<String> = targets
        .iter()
        .filter_map(|target| match &target.source {
            FetchSource::Registry { .. } => Some(target.name.clone()),
            FetchSource::RemoteTarball { .. } | FetchSource::GitHub { .. } => None,
        })
        .collect();
    let eager_origins = route_table.effective_registry_origins(
        &eager_package_names,
        client.base_url(),
        client.npm_registry_url(),
    );
    let client = Arc::new(
        client
            .clone_with_config()
            .with_tls_overrides_for(route_table.tls_overrides(), &eager_origins)?,
    );

    let policy_packages: Vec<MaterializationPolicyPackage> = targets
        .iter()
        .map(|target| {
            let (source, resolved_url) = match &target.source {
                FetchSource::Registry { tarball_url, .. } => (
                    registry_source_for_route(&route_table, &client, &target.name),
                    tarball_url.clone(),
                ),
                FetchSource::RemoteTarball { url } => (format!("tarball+{url}"), Some(url.clone())),
                FetchSource::GitHub { url } => (format!("git+{url}"), Some(url.clone())),
            };
            MaterializationPolicyPackage {
                name: target.name.clone(),
                version: target.version.clone(),
                source,
                resolved_url,
                integrity: Some(target.integrity.clone()),
                registry_signatures: target.registry_signatures.clone(),
                attestations: None,
                published_at: target.published_at.clone(),
                expected_modified: None,
                is_lpm: lpm_common::package_name::is_lpm_package(&target.name),
                is_direct: target.is_direct,
            }
        })
        .collect();
    let policy_report = enforce_materialization_policies(
        Arc::clone(&client),
        &route_table,
        project_dir,
        &policy_packages,
        MaterializationPolicyOptions {
            command: MaterializationCommand::Fetch,
            json_output,
            enforce_release_age: true,
        },
    )
    .await?;

    let work = coalesce_fetch_targets(targets);
    let concurrency = max_concurrent_downloads();
    let route_table = Arc::new(route_table);
    let store = Arc::new(store);
    let fetch_outcomes: Vec<Result<Vec<FetchPackageResult>, LpmError>> =
        futures::stream::iter(work)
            .map(|work| {
                fetch_artifact(
                    Arc::clone(&client),
                    Arc::clone(&route_table),
                    Arc::clone(&store),
                    store_v2.clone(),
                    work,
                )
            })
            .buffer_unordered(concurrency)
            .collect()
            .await;
    if let Some(store_v2) = store_v2.as_ref()
        && store_v2.has_pending_object_meta_index_updates()
    {
        let store_v2 = Arc::clone(store_v2);
        let _ = tokio::task::spawn_blocking(move || store_v2.flush_object_meta_index()).await;
    }
    let fetched: Vec<Vec<FetchPackageResult>> =
        fetch_outcomes.into_iter().collect::<Result<Vec<_>, _>>()?;
    results.extend(fetched.into_iter().flatten());
    let firewall_json = firewall_verdict.settle(json_output).await?;

    results.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.version.cmp(&b.version))
            .then_with(|| a.source.cmp(&b.source))
    });
    let counts = count_results(&results);

    if json_output {
        let summary = FetchJsonSummary {
            success: true,
            lockfile: lpm_lockfile::LOCKFILE_NAME,
            platform: target_platform,
            counts,
            packages: results,
            elapsed_ms: started.elapsed().as_millis(),
            firewall: firewall_json,
            socket_firewall: socket_firewall_json,
            warnings: policy_report.warnings,
            warning_details: policy_report.warning_details,
        };
        let mut report = serde_json::to_value(&summary).expect("the fetch summary serializes");
        crate::commands::install::attach_lockfile_libc_report(&mut report);
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        if counts.skipped > 0 {
            install_ui::skipped_untrusted(&format!(
                "Skipped {} local/platform package(s)",
                counts.skipped
            ));
        }
        let elapsed = install_ui::format_duration(started.elapsed());
        install_ui::done_line(crate::install_ui::terminal_line!(
            "Done · fetched {}, cached {}, skipped {} in {}",
            install_ui::green(&counts.fetched.to_string()),
            install_ui::green(&counts.cached.to_string()),
            install_ui::green(&counts.skipped.to_string()),
            install_ui::green(&elapsed)
        ));
    }

    Ok(())
}

fn v2_store_for_fetch(lpm_root: &LpmRoot) -> Result<Option<Arc<lpm_store::v2::Store>>, LpmError> {
    let store_version = lpm_store::StoreVersion::from_env();
    if !store_version.uses_virtual_store() {
        return Ok(None);
    }
    let global_config = crate::commands::config::GlobalConfig::load_checked()?;
    Ok(Some(configured_v2_store_for_fetch(
        lpm_root,
        &global_config,
        store_version,
    )?))
}

fn configured_v2_store_for_fetch(
    lpm_root: &LpmRoot,
    global_config: &crate::commands::config::GlobalConfig,
    store_version: lpm_store::StoreVersion,
) -> Result<Arc<lpm_store::v2::Store>, LpmError> {
    let object_integrity_policy =
        crate::commands::config::resolve_object_integrity_policy(global_config)?;
    let user_method = global_config.get_package_import_method()?;
    let env_method = lpm_cli_config::read_package_import_method_env()?;
    let home = lpm_common::npm_home_dir();
    let npmrc_layers = lpm_registry::NpmrcConfig::read_setting_layers(
        Path::new("."),
        home.as_deref(),
        lpm_common::PACKAGE_IMPORT_METHOD_KEY,
    );
    let npm_config_env = npmrc_layers
        .env
        .as_deref()
        .map(|raw| {
            lpm_cli_config::parse_npmrc_package_import_method(
                raw,
                "NPM_CONFIG_PACKAGE_IMPORT_METHOD",
            )
        })
        .transpose()?;
    let user_npmrc = npmrc_layers
        .user
        .as_deref()
        .map(|raw| lpm_cli_config::parse_npmrc_package_import_method(raw, "~/.npmrc"))
        .transpose()?;
    let posture = crate::security_approval::load_effective_authorized_posture_readonly()?;
    if let Some(method) = env_method {
        crate::security_approval::enforce_managed_package_import_method(
            &posture,
            method,
            lpm_common::ENV_PACKAGE_IMPORT_METHOD,
        )?;
    }
    if let Some(method) = npm_config_env {
        crate::security_approval::enforce_managed_package_import_method(
            &posture,
            method,
            "NPM_CONFIG_PACKAGE_IMPORT_METHOD",
        )?;
    }
    if let Some(method) = user_method {
        crate::security_approval::enforce_managed_package_import_method(
            &posture,
            method,
            "~/.lpm/config.toml",
        )?;
    }
    if let Some(method) = user_npmrc {
        crate::security_approval::enforce_managed_package_import_method(
            &posture, method, "~/.npmrc",
        )?;
    }
    let package_import_method = lpm_cli_config::resolve_package_import_method_layers(
        lpm_cli_config::PackageImportMethodInputs {
            managed: posture.managed_floors.package_import_method,
            user: user_method,
            user_npmrc,
            project_toml: None,
            npmrc: None,
            npm_config_env,
            env: env_method,
            force_security_floor: global_config
                .get_bool("force-security-floor")
                .unwrap_or(false),
        },
    )
    .method;
    Ok(Arc::new(
        lpm_store::v2::Store::from_lpm_root_for_version_with_object_integrity_policy(
            lpm_root,
            store_version,
            object_integrity_policy,
        )
        .with_package_import_method(package_import_method),
    ))
}

fn coalesce_fetch_targets(targets: Vec<FetchTarget>) -> Vec<FetchWork> {
    let mut artifacts: HashMap<FetchArtifactKey, Vec<FetchTarget>> =
        HashMap::with_capacity(targets.len());
    for target in targets {
        let registry_coordinate = matches!(target.source, FetchSource::Registry { .. })
            .then(|| (target.name.clone(), target.version.clone()));
        let key = FetchArtifactKey {
            integrity: target.integrity.clone(),
            source: target.source.clone(),
            registry_coordinate,
        };
        artifacts.entry(key).or_default().push(target);
    }
    artifacts
        .into_iter()
        .map(|(key, targets)| FetchWork {
            integrity: key.integrity,
            source: key.source,
            targets,
        })
        .collect()
}

async fn fetch_artifact(
    client: Arc<RegistryClient>,
    route_table: Arc<RouteTable>,
    store: Arc<PackageStore>,
    store_v2: Option<Arc<lpm_store::v2::Store>>,
    work: FetchWork,
) -> Result<Vec<FetchPackageResult>, LpmError> {
    let FetchWork {
        integrity,
        source,
        targets,
    } = work;
    let cached = if let Some(store_v2_arc) = store_v2.as_ref() {
        let store_v2_bg = Arc::clone(store_v2_arc);
        let integrity_bg = integrity.clone();
        let reusable = tokio::task::spawn_blocking(move || {
            store_v2_bg.reusable_object(&integrity_bg).ok().flatten()
        })
        .await
        .unwrap_or(None);
        targets
            .iter()
            .map(|target| {
                reusable.as_ref().is_some_and(|obj| {
                    obj.matches_requested_identity(&target.name, &target.version)
                })
            })
            .collect()
    } else {
        cached_targets(
            &targets,
            !matches!(source, FetchSource::Registry { .. }),
            |target| is_cached(target, &store, None),
        )
    };
    if cached.iter().all(|cached| *cached) {
        return Ok(targets
            .iter()
            .map(|target| result_for(target, FetchPackageStatus::Cached))
            .collect());
    }

    let first_target = targets
        .first()
        .ok_or_else(|| LpmError::Internal("fetch artifact has no target packages".to_string()))?;
    let routing_name = first_target.name.as_str();
    let downloaded = match &source {
        FetchSource::GitHub { url } => {
            crate::commands::install::download_github_archive_to_file(url, Some(&integrity)).await?
        }
        FetchSource::Registry { tarball_url, .. } => {
            let gated_tarball_url = tarball_url.as_deref().filter(|url| {
                if !lpm_lockfile::is_recordable_tarball_hint(url) {
                    return false;
                }
                match route_table.route_for_package(routing_name) {
                    lpm_registry::UpstreamRoute::Custom { .. } => {
                        route_table.fetches_package_from(routing_name, url)
                            && matches!(
                                lpm_registry::evaluate_cached_url(url, &client),
                                lpm_registry::GateDecision::Accepted
                                    | lpm_registry::GateDecision::RejectedOrigin
                            )
                    }
                    lpm_registry::UpstreamRoute::LpmWorker
                    | lpm_registry::UpstreamRoute::NpmDirect => {
                        lpm_registry::evaluate_cached_url(url, &client)
                            == lpm_registry::GateDecision::Accepted
                    }
                }
            });
            let resolved = crate::commands::install::resolve_tarball_url(
                &client,
                &route_table,
                routing_name,
                &first_target.version,
                routing_name.starts_with("@lpm.dev/"),
                gated_tarball_url,
                false,
            )
            .await?;
            client
                .download_tarball_routed_with_integrity(
                    &route_table,
                    routing_name,
                    &resolved.url,
                    &integrity,
                )
                .await?
        }
        FetchSource::RemoteTarball { url } => {
            client
                .download_tarball_to_file_with_auth_and_integrity(url, None, &integrity)
                .await?
        }
    };

    let targets = tokio::task::spawn_blocking(move || -> Result<Vec<FetchTarget>, LpmError> {
        if let Some(store_v2) = store_v2 {
            let store_for_extract = targets.first().map_or_else(
                || (*store_v2).clone(),
                |first| store_v2.with_verified_coordinate(&first.name, &first.version),
            );
            let (extracted, _) = store_for_extract.extract_object_from_file_returning_object(
                downloaded.file.path(),
                &downloaded.sri,
            )?;
            let mut bound = std::collections::HashSet::with_capacity(targets.len());
            for target in &targets {
                if bound.insert((&target.name, &target.version))
                    && !extracted.has_verified_for(&target.name, &target.version)
                {
                    store_v2.record_verified_for(&downloaded.sri, &target.name, &target.version);
                }
            }
        } else {
            match source {
                FetchSource::Registry { .. } => {
                    let mut stored = std::collections::HashSet::with_capacity(targets.len());
                    for target in &targets {
                        if !stored.insert((&target.name, &target.version)) {
                            continue;
                        }
                        store.store_package_from_file_timed(
                            &target.name,
                            &target.version,
                            downloaded.file.path(),
                            &downloaded.sha512_sri,
                            Some(&downloaded.sri),
                        )?;
                    }
                }
                FetchSource::RemoteTarball { .. } | FetchSource::GitHub { .. } => {
                    store.store_tarball_at_cas_path_from_file(
                        &downloaded.sri,
                        downloaded.file.path(),
                    )?;
                }
            }
        }
        Ok(targets)
    })
    .await
    .map_err(|e| LpmError::Internal(format!("fetch store worker failed to join: {e}")))??;

    Ok(targets
        .iter()
        .zip(cached)
        .map(|(target, cached)| {
            result_for(
                target,
                if cached {
                    FetchPackageStatus::Cached
                } else {
                    FetchPackageStatus::Fetched
                },
            )
        })
        .collect())
}

fn emit_route_warnings(route_table: &RouteTable, json_output: bool) {
    if !json_output {
        for warning in route_table.npmrc_warnings() {
            crate::output::warn(&lpm_common::sanitize_terminal_inline(warning));
        }
    }
    if let Some(tagged) = route_table.tls_overrides().strict_ssl.as_ref()
        && !tagged.value
        && crate::commands::registry_reads::first_npmrc_security_warning(
            &crate::commands::registry_reads::strict_ssl_warning_key(&tagged.source, tagged.line),
        )
    {
        crate::output::warn(&format!(
            "strict-ssl=false in {}:{} — TLS certificate verification is DISABLED for this fetch across ALL registries. This is a security risk.",
            lpm_common::sanitize_terminal_inline(&tagged.source),
            tagged.line
        ));
    }
    for warning in route_table.npmrc_security_warnings() {
        if crate::commands::registry_reads::first_npmrc_security_warning(warning) {
            crate::output::warn(&lpm_common::sanitize_terminal_inline(warning));
        }
    }
}

enum IndexBucket {
    One(usize),
    Many(Vec<usize>),
}

impl IndexBucket {
    fn push(&mut self, idx: usize) {
        match self {
            Self::One(first) => {
                let first = *first;
                *self = Self::Many(vec![first, idx]);
            }
            Self::Many(indices) => indices.push(idx),
        }
    }

    fn for_each(&self, mut f: impl FnMut(usize)) {
        match self {
            Self::One(idx) => f(*idx),
            Self::Many(indices) => {
                for &idx in indices {
                    f(idx);
                }
            }
        }
    }
}

fn insert_bucket<K: Eq + Hash>(map: &mut HashMap<K, IndexBucket>, key: K, idx: usize) {
    match map.entry(key) {
        std::collections::hash_map::Entry::Vacant(entry) => {
            entry.insert(IndexBucket::One(idx));
        }
        std::collections::hash_map::Entry::Occupied(mut entry) => {
            entry.get_mut().push(idx);
        }
    }
}

fn locked_package_wrapper_id(package: &LockedPackage) -> Option<String> {
    match package.source_kind()? {
        Ok(
            source @ (Source::Tarball { .. }
            | Source::Directory { .. }
            | Source::Link { .. }
            | Source::Git { .. }),
        ) => Some(source.source_id()),
        _ => None,
    }
}

fn alias_target_name<'a>(package: &'a LockedPackage, local: &'a str) -> &'a str {
    package
        .alias_dependencies
        .iter()
        .find_map(|[alias_local, target]| (alias_local == local).then_some(target.as_str()))
        .unwrap_or(local)
}

fn for_each_child_index(
    package: &LockedPackage,
    by_instance: &HashMap<lpm_common::PackageInstanceId, usize>,
    by_name_version: &HashMap<(&str, &str), IndexBucket>,
    by_source_wrapper: &HashMap<String, IndexBucket>,
    mut visit: impl FnMut(usize),
) {
    for dep_spec in &package.dependencies {
        let Some((local, version)) = dep_spec.rsplit_once('@') else {
            continue;
        };
        if let Some(target_id) = package.dependency_targets.get(local) {
            if let Some(&child_idx) = by_instance.get(target_id) {
                visit(child_idx);
            }
            continue;
        }
        if let Some(bucket) = by_source_wrapper.get(version) {
            bucket.for_each(&mut visit);
            continue;
        }
        let target_name = alias_target_name(package, local);
        if let Some(bucket) = by_name_version.get(&(target_name, version)) {
            bucket.for_each(&mut visit);
        }
    }
    for peer in &package.peer_edges {
        if let Some(target_id) = package.peer_targets.get(&peer.local_name) {
            if let Some(&child_idx) = by_instance.get(target_id) {
                visit(child_idx);
            }
            continue;
        }
        if let Some(wrapper_id) = peer.target_wrapper_id.as_deref()
            && let Some(bucket) = by_source_wrapper.get(wrapper_id)
        {
            bucket.for_each(&mut visit);
            continue;
        }
        if let Some(bucket) =
            by_name_version.get(&(peer.target_name.as_str(), peer.target_version.as_str()))
        {
            bucket.for_each(&mut visit);
        }
    }
    if package.peer_edges.is_empty() {
        for peer_spec in &package.peers {
            let Some((name, version)) = peer_spec.rsplit_once('@') else {
                continue;
            };
            if let Some(bucket) = by_source_wrapper.get(version) {
                bucket.for_each(&mut visit);
                continue;
            }
            if let Some(bucket) = by_name_version.get(&(name, version)) {
                bucket.for_each(&mut visit);
            }
        }
    }
}

fn mark_reachable_subgraph(
    packages: &[&LockedPackage],
    subset_indices: &[usize],
    compatible: &[bool],
    root_resolutions: &std::collections::BTreeMap<String, lpm_lockfile::LockedRootResolution>,
    ambient_peer_installs: &[String],
    reachable: &mut [bool],
) {
    if subset_indices.is_empty() {
        return;
    }

    let mut by_instance = HashMap::with_capacity(subset_indices.len());
    let mut by_name_version: HashMap<(&str, &str), IndexBucket> =
        HashMap::with_capacity(subset_indices.len());
    let mut by_source_wrapper: HashMap<String, IndexBucket> = HashMap::new();
    for &idx in subset_indices {
        let package = packages[idx];
        if let Some(instance_id) = package.instance_id {
            by_instance.insert(instance_id, idx);
        }
        insert_bucket(
            &mut by_name_version,
            (package.name.as_str(), package.version.as_str()),
            idx,
        );
        if let Some(wrapper_id) = locked_package_wrapper_id(package) {
            insert_bucket(&mut by_source_wrapper, wrapper_id, idx);
        }
    }

    let mut visited = vec![false; packages.len()];
    let mut queue = std::collections::VecDeque::with_capacity(subset_indices.len());
    let mut enqueue = |idx: usize| {
        if compatible[idx] && !visited[idx] {
            visited[idx] = true;
            reachable[idx] = true;
            queue.push_back(idx);
        }
    };

    let ambient_names: std::collections::HashSet<&str> =
        ambient_peer_installs.iter().map(String::as_str).collect();
    if !root_resolutions.is_empty() {
        for (local_name, root) in root_resolutions {
            if ambient_names.contains(local_name.as_str()) {
                continue;
            }
            if let Some(instance_id) = root.instance_id
                && let Some(&idx) = by_instance.get(&instance_id)
            {
                enqueue(idx);
                continue;
            }
            if let Some(bucket) =
                by_name_version.get(&(root.package.as_str(), root.version.as_str()))
            {
                bucket.for_each(|idx| {
                    if root.source.is_none() || packages[idx].source == root.source {
                        enqueue(idx);
                    }
                });
            }
        }
    } else {
        let mut has_parent = vec![false; packages.len()];
        for &idx in subset_indices {
            for_each_child_index(
                packages[idx],
                &by_instance,
                &by_name_version,
                &by_source_wrapper,
                |child_idx| {
                    has_parent[child_idx] = true;
                },
            );
        }
        for &idx in subset_indices {
            if !has_parent[idx] || !packages[idx].optional {
                enqueue(idx);
            }
        }
    }

    while let Some(idx) = queue.pop_front() {
        for_each_child_index(
            packages[idx],
            &by_instance,
            &by_name_version,
            &by_source_wrapper,
            |child_idx| {
                if compatible[child_idx] && !visited[child_idx] {
                    visited[child_idx] = true;
                    reachable[child_idx] = true;
                    queue.push_back(child_idx);
                }
            },
        );
    }
}

fn platform_reachable_indices(
    lockfile: &lpm_lockfile::Lockfile,
    packages: &[&LockedPackage],
    platform: &FetchPlatform,
) -> Vec<bool> {
    let compatible: Vec<bool> = packages
        .iter()
        .map(|package| package_matches_platform(package, platform))
        .collect();
    if compatible.iter().all(|ok| *ok) {
        return compatible;
    }

    let mut reachable = vec![false; packages.len()];
    let root_count = lockfile.packages.len();
    if root_count > 0 {
        let root_indices: Vec<usize> = (0..root_count).collect();
        mark_reachable_subgraph(
            packages,
            &root_indices,
            &compatible,
            &lockfile.root_resolutions,
            &lockfile.ambient_peer_installs,
            &mut reachable,
        );
    }

    if !lockfile.workspace_packages.is_empty() {
        let workspace_id_to_idx: HashMap<&str, usize> = lockfile
            .workspace_packages
            .keys()
            .enumerate()
            .map(|(offset, id)| (id.as_str(), root_count + offset))
            .collect();
        let mut any_importer_projected = false;
        let mut subset_indices = Vec::new();
        for importer in lockfile.importers.values() {
            if importer.locked_packages.is_empty() {
                continue;
            }
            any_importer_projected = true;
            subset_indices.clear();
            subset_indices.extend(
                importer
                    .locked_packages
                    .iter()
                    .filter_map(|id| workspace_id_to_idx.get(id.as_str()).copied()),
            );
            mark_reachable_subgraph(
                packages,
                &subset_indices,
                &compatible,
                &importer.root_resolutions,
                &importer.ambient_peer_installs,
                &mut reachable,
            );
        }
        if !any_importer_projected {
            let workspace_indices: Vec<usize> = (root_count..packages.len()).collect();
            let mut combined_roots = std::collections::BTreeMap::new();
            let mut combined_ambient = Vec::new();
            for importer in lockfile.importers.values() {
                combined_roots.extend(
                    importer
                        .root_resolutions
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone())),
                );
                combined_ambient.extend(importer.ambient_peer_installs.iter().cloned());
            }
            mark_reachable_subgraph(
                packages,
                &workspace_indices,
                &compatible,
                &combined_roots,
                &combined_ambient,
                &mut reachable,
            );
        }
    }

    reachable
}

#[cfg(test)]
fn classify_package(
    package: &LockedPackage,
    platform: &FetchPlatform,
) -> Result<FetchPlan, LpmError> {
    if !package_matches_platform(package, platform) {
        return Ok(FetchPlan::Skip("platform".to_string()));
    }
    classify_compatible_package(package, true)
}

fn classify_compatible_package(
    package: &LockedPackage,
    is_direct: bool,
) -> Result<FetchPlan, LpmError> {
    let source = match package.source_kind() {
        Some(Ok(source)) => source,
        Some(Err(err)) => {
            return Err(LpmError::Lockfile(format!(
                "lpm.lock package {}@{} has invalid source: {err}",
                package.name, package.version
            )));
        }
        None => Source::Registry {
            url: "legacy".to_string(),
        },
    };

    match source {
        Source::Registry { url: registry_url } => {
            let integrity = required_integrity(package)?;
            let tarball_url = package
                .tarball
                .clone()
                .filter(|url| lpm_lockfile::is_recordable_tarball_hint(url));
            Ok(FetchPlan::Fetch(FetchTarget {
                name: package.name.clone(),
                version: package.version.clone(),
                integrity,
                source: FetchSource::Registry {
                    registry_url,
                    tarball_url,
                },
                registry_signatures: package
                    .registry_signatures
                    .iter()
                    .map(|sig| lpm_registry::RegistrySignature {
                        keyid: sig.keyid.clone(),
                        sig: sig.sig.clone(),
                    })
                    .collect(),
                published_at: package.registry_published_at.clone(),
                is_direct,
            }))
        }
        Source::Tarball { url } if is_remote_tarball_url(&url) => {
            let integrity = required_integrity(package)?;
            Ok(FetchPlan::Fetch(FetchTarget {
                name: package.name.clone(),
                version: package.version.clone(),
                integrity,
                source: FetchSource::RemoteTarball { url },
                registry_signatures: Vec::new(),
                published_at: package.registry_published_at.clone(),
                is_direct,
            }))
        }
        Source::Tarball { .. } => Ok(FetchPlan::Skip("local_tarball".to_string())),
        Source::Directory { .. } | Source::Link { .. } => {
            Ok(FetchPlan::Skip("local_source".to_string()))
        }
        Source::Git { url } => {
            let integrity = required_integrity(package)?;
            let archive_url = crate::commands::install::github_archive_url(&url)?;
            Ok(FetchPlan::Fetch(FetchTarget {
                name: package.name.clone(),
                version: package.version.clone(),
                integrity,
                source: FetchSource::GitHub { url: archive_url },
                registry_signatures: Vec::new(),
                published_at: package.registry_published_at.clone(),
                is_direct,
            }))
        }
    }
}

#[derive(Debug)]
enum FetchPlan {
    Fetch(FetchTarget),
    Skip(String),
}

fn required_integrity(package: &LockedPackage) -> Result<String, LpmError> {
    package.integrity.clone().ok_or_else(|| {
        LpmError::Lockfile(format!(
            "lpm.lock package {}@{} is missing integrity; run `lpm install` to refresh the lockfile before `lpm fetch`",
            package.name, package.version
        ))
    })
}

fn is_cached(
    target: &FetchTarget,
    store: &PackageStore,
    store_v2: Option<&lpm_store::v2::Store>,
) -> bool {
    if let Some(store_v2) = store_v2 {
        return store_v2
            .reusable_object(&target.integrity)
            .is_ok_and(|obj| {
                obj.is_some_and(|reusable| {
                    reusable.matches_requested_identity(&target.name, &target.version)
                })
            });
    }

    match &target.source {
        FetchSource::Registry { .. } => {
            store.has_package_matching_integrity(&target.name, &target.version, &target.integrity)
        }
        FetchSource::RemoteTarball { .. } | FetchSource::GitHub { .. } => {
            store.has_tarball(&target.integrity)
        }
    }
}

fn cached_targets(
    targets: &[FetchTarget],
    shared_artifact: bool,
    mut check: impl FnMut(&FetchTarget) -> bool,
) -> Vec<bool> {
    if shared_artifact {
        let cached = targets.first().is_some_and(&mut check);
        return vec![cached; targets.len()];
    }
    let mut coordinates = HashMap::with_capacity(targets.len());
    targets
        .iter()
        .map(|target| {
            *coordinates
                .entry((&target.name, &target.version))
                .or_insert_with(|| check(target))
        })
        .collect()
}

fn npm_firewall_packages_for_fetch_targets(
    targets: &[FetchTarget],
    client: &RegistryClient,
    route_table: &RouteTable,
) -> Vec<NpmFirewallMaterializationPackage> {
    let mut packages = Vec::with_capacity(targets.len());
    for target in targets {
        let release = match &target.source {
            FetchSource::RemoteTarball { url } => {
                crate::npm_public_source::public_npm_tarball(url).into_release()
            }
            // A registry row downloads its own name and version, from the
            // registry its name routes to now, whatever registry the lockfile
            // recorded: a kept URL is used only when that registry serves it.
            FetchSource::Registry { .. }
                if registry_materialization_route_is_public_npm(
                    route_table,
                    client,
                    &target.name,
                ) =>
            {
                Some((target.name.clone(), target.version.clone()))
            }
            FetchSource::Registry { .. } | FetchSource::GitHub { .. } => None,
        };
        if let Some((name, version)) = release
            && !lpm_common::package_name::is_lpm_package(&name)
        {
            packages.push(NpmFirewallMaterializationPackage::new(
                name,
                version,
                Some(&target.integrity),
                None,
            ));
        }
    }
    packages
}

/// The tarball URL a firewall reads `target`'s npm version from: a remote
/// tarball's.
fn npm_tarball_url(target: &FetchTarget) -> Option<&str> {
    match &target.source {
        FetchSource::RemoteTarball { url } => Some(url),
        FetchSource::Registry { .. } | FetchSource::GitHub { .. } => None,
    }
}

/// Refuses a public npm tarball URL among `targets` that names no package
/// version, which no firewall could check.
fn refuse_unrecognized_npm_tarball_urls(targets: &[FetchTarget]) -> Result<(), LpmError> {
    for target in targets {
        if let Some(url) = npm_tarball_url(target) {
            crate::npm_public_source::tarball_url_release(&target.name, url)?;
        }
    }
    Ok(())
}

fn result_for(target: &FetchTarget, status: FetchPackageStatus) -> FetchPackageResult {
    FetchPackageResult {
        name: target.name.clone(),
        version: target.version.clone(),
        source: target.source.label().to_string(),
        status,
        reason: None,
    }
}

fn count_results(results: &[FetchPackageResult]) -> FetchCounts {
    let mut counts = FetchCounts {
        total: results.len(),
        ..FetchCounts::default()
    };
    for result in results {
        match result.status {
            FetchPackageStatus::Fetched => counts.fetched += 1,
            FetchPackageStatus::Cached => counts.cached += 1,
            FetchPackageStatus::Skipped => counts.skipped += 1,
        }
    }
    counts
}

fn source_label(package: &LockedPackage) -> String {
    match package.source_kind() {
        Some(Ok(Source::Registry { .. })) | None => "registry".to_string(),
        Some(Ok(Source::Tarball { url })) if is_remote_tarball_url(&url) => {
            "remote_tarball".to_string()
        }
        Some(Ok(Source::Tarball { .. })) => "local_tarball".to_string(),
        Some(Ok(Source::Directory { .. })) | Some(Ok(Source::Link { .. })) => {
            "local_source".to_string()
        }
        Some(Ok(Source::Git { .. })) => "git".to_string(),
        Some(Err(_)) => "invalid".to_string(),
    }
}

fn is_remote_tarball_url(url: &str) -> bool {
    url.starts_with("https://") || url.starts_with("http://")
}

fn max_concurrent_downloads() -> usize {
    let default_downloads = lpm_common::resources::default_max_concurrent_downloads(
        lpm_common::resources::effective_memory_limit_bytes(),
    );
    let Some(raw) = std::env::var("LPM_CONCURRENT_DOWNLOADS").ok() else {
        return default_downloads;
    };

    match raw.parse::<usize>() {
        Ok(value) if value > 0 && value <= 256 => value,
        _ => {
            crate::output::warn(&format!(
                "LPM_CONCURRENT_DOWNLOADS={raw:?} is not a valid integer in 1..=256 \
                 - falling back to default ({default_downloads})"
            ));
            default_downloads
        }
    }
}

fn package_matches_platform(package: &LockedPackage, platform: &FetchPlatform) -> bool {
    lpm_resolver::is_platform_compatible_with_target(
        package.os.iter().map(String::as_str),
        package.cpu.iter().map(String::as_str),
        package.libc.iter().map(String::as_str),
        &platform.os,
        &platform.cpu,
        platform.libc.as_deref(),
    )
}

fn render_platform(platform: &FetchPlatform) -> String {
    match platform.libc.as_deref() {
        Some(libc) => format!("{}/{}/{}", platform.os, platform.cpu, libc),
        None => format!("{}/{}", platform.os, platform.cpu),
    }
}

impl FetchPlatform {
    #[cfg(test)]
    fn current() -> Self {
        let target = lpm_common::platform::TargetPlatform::effective();
        Self {
            os: target.os.to_string(),
            cpu: target.cpu.to_string(),
            libc: target.libc.map(str::to_string),
        }
    }

    fn current_for_project(project_dir: &Path) -> Self {
        let target =
            lpm_runtime::effective_runtime::detect_effective_runtime_for_project(project_dir)
                .target;
        Self {
            os: target.os.to_string(),
            cpu: target.cpu.to_string(),
            libc: target.libc.map(str::to_string),
        }
    }

    /// Parse `--platform`; the error is the message to show.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let parts = raw.split('/').collect::<Vec<_>>();
        if !(parts.len() == 2 || parts.len() == 3)
            || parts.iter().any(|part| part.trim().is_empty())
        {
            return Err(format!(
                "invalid --platform {raw:?}; expected os/arch or os/arch/libc, for example linux/x64/glibc"
            ));
        }

        let os = normalize_os(parts[0]);
        if !VALID_PLATFORM_OS.contains(&os.as_str()) {
            return Err(format!(
                "unknown os {:?} in --platform {raw:?}; expected one of: {}",
                parts[0].trim(),
                VALID_PLATFORM_OS.join(", ")
            ));
        }
        let cpu = normalize_cpu(parts[1]);
        if !VALID_PLATFORM_CPU.contains(&cpu.as_str()) {
            return Err(format!(
                "unknown arch {:?} in --platform {raw:?}; expected one of: {}",
                parts[1].trim(),
                VALID_PLATFORM_CPU.join(", ")
            ));
        }
        let libc = if parts.len() == 3 {
            let value = parts[2].trim().to_ascii_lowercase();
            if value == "gnu" {
                return Err(format!(
                    "unknown libc \"gnu\" in --platform {raw:?}; did you mean \"glibc\"? (expected glibc or musl)"
                ));
            }
            if !VALID_PLATFORM_LIBC.contains(&value.as_str()) {
                return Err(format!(
                    "unknown libc {:?} in --platform {raw:?}; expected glibc or musl",
                    parts[2].trim()
                ));
            }
            Some(value)
        } else {
            None
        };

        Ok(Self { os, cpu, libc })
    }
}

const VALID_PLATFORM_OS: &[&str] = &[
    "aix", "android", "cygwin", "darwin", "freebsd", "haiku", "linux", "netbsd", "openbsd",
    "sunos", "win32",
];

const VALID_PLATFORM_CPU: &[&str] = &[
    "arm", "arm64", "ia32", "loong64", "mips", "mipsel", "ppc", "ppc64", "riscv64", "s390",
    "s390x", "x64",
];

const VALID_PLATFORM_LIBC: &[&str] = &["glibc", "musl"];

fn normalize_os(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "macos" | "mac" | "osx" => "darwin".to_string(),
        "windows" | "win" => "win32".to_string(),
        other => other.to_string(),
    }
}

fn normalize_cpu(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "amd64" | "x86_64" => "x64".to_string(),
        "aarch64" => "arm64".to_string(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_artifact_cache_validation_runs_once_for_all_contexts() {
        let FetchPlan::Fetch(target) =
            classify_package(&locked_package(), &FetchPlatform::current()).unwrap()
        else {
            panic!("remote package");
        };
        let targets = vec![target; 100];
        let mut calls = 0;
        let cached = cached_targets(&targets, true, |_| {
            calls += 1;
            true
        });
        assert_eq!(calls, 1);
        assert_eq!(cached, vec![true; 100]);
    }

    #[test]
    fn v1_registry_cache_validation_runs_once_per_coordinate() {
        let FetchPlan::Fetch(target) =
            classify_package(&locked_package(), &FetchPlatform::current()).unwrap()
        else {
            panic!("remote package");
        };
        let mut targets = vec![target; 100];
        for target in &mut targets[50..] {
            target.version = "2.0.0".into();
        }
        let mut calls = 0;
        let cached = cached_targets(&targets, false, |target| {
            calls += 1;
            target.version == "1.0.0"
        });
        assert_eq!(calls, 2);
        assert!(cached[..50].iter().all(|cached| *cached));
        assert!(cached[50..].iter().all(|cached| !*cached));
    }

    fn locked_package() -> LockedPackage {
        LockedPackage {
            instance_id: None,
            dependency_targets: std::collections::BTreeMap::new(),
            peer_targets: std::collections::BTreeMap::new(),
            name: "pkg".to_string(),
            version: "1.0.0".to_string(),
            source: Some("registry+https://registry.npmjs.org".to_string()),
            integrity: Some("sha512-test".to_string()),
            unpacked_size: None,
            manifest_fingerprint: None,
            registry_signatures: Vec::new(),
            registry_published_at: None,
            os: Vec::new(),
            cpu: Vec::new(),
            libc: Vec::new(),
            node_engine: None,
            optional: false,
            dependencies: Vec::new(),
            alias_dependencies: Vec::new(),
            optional_dependencies: Vec::new(),
            peers: Vec::new(),
            peer_edges: Vec::new(),
            tarball: Some("https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz".to_string()),
        }
    }

    #[test]
    fn platform_parser_normalizes_common_aliases() {
        let platform = FetchPlatform::parse("macos/aarch64").unwrap();
        assert_eq!(platform.os, "darwin");
        assert_eq!(platform.cpu, "arm64");
        assert_eq!(platform.libc, None);

        let linux = FetchPlatform::parse("linux/amd64/musl").unwrap();
        assert_eq!(linux.os, "linux");
        assert_eq!(linux.cpu, "x64");
        assert_eq!(linux.libc.as_deref(), Some("musl"));
    }

    #[test]
    fn platform_matching_uses_npm_include_and_exclude_semantics() {
        let mut package = locked_package();
        package.os = vec!["linux".to_string()];
        package.cpu = vec!["!ia32".to_string()];
        package.libc = vec!["musl".to_string()];

        assert!(package_matches_platform(
            &package,
            &FetchPlatform::parse("linux/x64/musl").unwrap()
        ));
        assert!(!package_matches_platform(
            &package,
            &FetchPlatform::parse("darwin/x64").unwrap()
        ));
        assert!(!package_matches_platform(
            &package,
            &FetchPlatform::parse("linux/x64/glibc").unwrap()
        ));
        assert!(!package_matches_platform(
            &package,
            &FetchPlatform::parse("linux/ia32/musl").unwrap()
        ));
    }

    #[test]
    fn registry_package_requires_integrity_and_looks_up_a_url_the_lockfile_doesnt_keep() {
        let platform = FetchPlatform::parse("linux/x64/glibc").unwrap();
        let mut package = locked_package();
        package.integrity = None;
        let err = classify_package(&package, &platform).unwrap_err();
        assert!(err.to_string().contains("missing integrity"));

        for tarball in [
            None,
            Some("https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz?sig=value".to_string()),
        ] {
            let mut package = locked_package();
            package.tarball = tarball;
            let FetchPlan::Fetch(target) = classify_package(&package, &platform).unwrap() else {
                panic!("a registry package must be fetched");
            };
            assert_eq!(target.source.url(), None);
        }
    }

    fn fetch_target(name: &str, source: FetchSource) -> FetchTarget {
        FetchTarget {
            name: name.to_string(),
            version: "1.0.0".to_string(),
            integrity: "sha512-test".to_string(),
            source,
            registry_signatures: Vec::new(),
            is_direct: true,
            published_at: None,
        }
    }

    #[test]
    fn the_firewalls_check_a_tarball_urls_own_version_and_a_registry_rows_name_and_version() {
        let targets = vec![
            fetch_target(
                "nice",
                FetchSource::RemoteTarball {
                    url: "https://registry.npmjs.org/evil/-/evil-2.0.0.tgz".to_string(),
                },
            ),
            fetch_target(
                "@scope/pkg",
                FetchSource::Registry {
                    registry_url: "legacy".to_string(),
                    tarball_url: Some("https://example.com/@scope/pkg/-/pkg-1.0.0.tgz".to_string()),
                },
            ),
            fetch_target(
                "elsewhere",
                FetchSource::RemoteTarball {
                    url: "https://example.com/elsewhere-1.0.0.tgz".to_string(),
                },
            ),
        ];
        let client = RegistryClient::new();
        let routes = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);

        assert_eq!(
            npm_firewall_packages_for_fetch_targets(&targets, &client, &routes),
            [
                NpmFirewallMaterializationPackage::new("evil", "2.0.0", Some("sha512-test"), None),
                NpmFirewallMaterializationPackage::new(
                    "@scope/pkg",
                    "1.0.0",
                    Some("sha512-test"),
                    None
                ),
            ]
        );
    }

    #[test]
    fn a_public_npm_tarball_url_that_names_no_version_is_refused() {
        let unrecognized = [fetch_target(
            "evil",
            FetchSource::RemoteTarball {
                url: "https://registry.npmjs.org/evil/-/evil-latest.tgz".to_string(),
            },
        )];
        let elsewhere = [fetch_target(
            "other",
            FetchSource::RemoteTarball {
                url: "https://example.com/other-latest.tgz".to_string(),
            },
        )];

        assert!(matches!(
            refuse_unrecognized_npm_tarball_urls(&unrecognized),
            Err(LpmError::InstallPolicy(_))
        ));
        assert!(refuse_unrecognized_npm_tarball_urls(&elsewhere).is_ok());
    }

    #[test]
    fn fetch_targets_include_canonical_public_npm_tarballs_in_firewall_preflight() {
        let targets = vec![FetchTarget {
            name: "ms".to_string(),
            version: "2.1.3".to_string(),
            integrity: "sha512-test".to_string(),
            source: FetchSource::RemoteTarball {
                url: "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz".to_string(),
            },
            registry_signatures: Vec::new(),
            is_direct: true,
            published_at: None,
        }];
        let client = RegistryClient::new();
        let routes = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);

        let packages = npm_firewall_packages_for_fetch_targets(&targets, &client, &routes);

        assert_eq!(packages.len(), 1);
    }

    #[test]
    fn a_registry_row_goes_to_the_firewall_by_the_registry_it_downloads_from_now() {
        let private_row = fetch_target(
            "corp-utils",
            FetchSource::Registry {
                registry_url: "https://npm.corp.example".to_string(),
                tarball_url: None,
            },
        );
        let npm_row = fetch_target(
            "left-pad",
            FetchSource::Registry {
                registry_url: "https://registry.npmjs.org".to_string(),
                tarball_url: Some(
                    "https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz".to_string(),
                ),
            },
        );
        let targets = [private_row, npm_row];
        let client = RegistryClient::new();
        let direct = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
        let private = RouteTable::new(
            lpm_registry::RouteMode::Direct,
            lpm_registry::NpmrcConfig::parse(
                "registry=https://npm.corp.example/\n",
                "test",
                &|_| None,
            ),
        )
        .unwrap();

        assert_eq!(
            npm_firewall_packages_for_fetch_targets(&targets, &client, &direct).len(),
            2
        );
        assert!(npm_firewall_packages_for_fetch_targets(&targets, &client, &private).is_empty());
    }

    #[test]
    fn a_row_without_a_source_or_a_url_goes_to_the_firewall_only_when_npm_serves_it() {
        let targets = vec![FetchTarget {
            name: "corp-utils".to_string(),
            version: "1.0.0".to_string(),
            integrity: "sha512-test".to_string(),
            source: FetchSource::Registry {
                registry_url: "legacy".to_string(),
                tarball_url: None,
            },
            registry_signatures: Vec::new(),
            is_direct: true,
            published_at: None,
        }];
        let client = RegistryClient::new();
        let custom = RouteTable::new(
            lpm_registry::RouteMode::Direct,
            lpm_registry::NpmrcConfig::parse(
                "registry=https://registry.example.test/\n",
                "test",
                &|_| None,
            ),
        )
        .unwrap();
        let direct = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);

        assert!(npm_firewall_packages_for_fetch_targets(&targets, &client, &custom).is_empty());
        assert_eq!(
            npm_firewall_packages_for_fetch_targets(&targets, &client, &direct).len(),
            1
        );
    }

    #[test]
    fn v2_store_for_fetch_uses_persisted_integrity_policy() {
        let _env =
            crate::test_env::ScopedEnv::update([(lpm_store::v2::ENV_V2_OBJECT_INTEGRITY, None)]);
        let root_dir = tempfile::tempdir().unwrap();
        let lpm_root = LpmRoot::from_dir(root_dir.path());
        let mut table = toml::map::Map::new();
        table.insert(
            "integrity".to_string(),
            toml::Value::String("tree".to_string()),
        );
        let global_config = crate::commands::config::GlobalConfig::from_table(table);

        let store =
            configured_v2_store_for_fetch(&lpm_root, &global_config, lpm_store::StoreVersion::V2)
                .unwrap();

        assert_eq!(
            store.object_integrity_policy(),
            lpm_store::v2::ObjectIntegrityPolicy::Tree
        );
    }

    #[test]
    fn classify_package_keeps_canonical_public_npm_tarball_as_remote_target() {
        let mut package = locked_package();
        package.name = "ms".to_string();
        package.version = "2.1.3".to_string();
        package.source = Some("tarball+https://registry.npmjs.org/ms/-/ms-2.1.3.tgz".to_string());
        package.tarball = None;

        let FetchPlan::Fetch(target) =
            classify_package(&package, &FetchPlatform::parse("linux/x64/glibc").unwrap()).unwrap()
        else {
            panic!("canonical public npm tarball must be fetched");
        };

        assert_eq!(
            target.source.url(),
            Some("https://registry.npmjs.org/ms/-/ms-2.1.3.tgz")
        );
    }

    #[test]
    fn platform_reachable_indices_isolates_workspace_importers_and_excludes_ambient_peers() {
        let mut lockfile = lpm_lockfile::Lockfile::new_with_resolver("greedy-fusion");
        let shared_root_id = lpm_common::PackageInstanceId::derive(
            "wrapper",
            "1.0.0",
            "registry+https://registry.npmjs.org",
            "root/wrapper",
        );
        let child_a_id = lpm_common::PackageInstanceId::derive(
            "child-a",
            "1.0.0",
            "registry+https://registry.npmjs.org",
            "root/wrapper/child-a",
        );
        let child_b_id = lpm_common::PackageInstanceId::derive(
            "child-b",
            "1.0.0",
            "registry+https://registry.npmjs.org",
            "root/wrapper/child-b",
        );
        let foreign_id = lpm_common::PackageInstanceId::derive(
            "foreign-opt",
            "1.0.0",
            "registry+https://registry.npmjs.org",
            "root/foreign-opt",
        );
        let orphan_peer_id = lpm_common::PackageInstanceId::derive(
            "orphan-peer",
            "1.0.0",
            "registry+https://registry.npmjs.org",
            "root/orphan-peer",
        );

        let mut wrapper_a = locked_package();
        wrapper_a.name = "wrapper".to_string();
        wrapper_a.instance_id = Some(shared_root_id);
        wrapper_a.dependencies = vec!["child-a@1.0.0".to_string()];
        wrapper_a
            .dependency_targets
            .insert("child-a".to_string(), child_a_id);

        let mut wrapper_b = locked_package();
        wrapper_b.name = "wrapper".to_string();
        wrapper_b.instance_id = Some(shared_root_id);
        wrapper_b.dependencies = vec!["child-b@1.0.0".to_string()];
        wrapper_b
            .dependency_targets
            .insert("child-b".to_string(), child_b_id);

        let mut child_a = locked_package();
        child_a.name = "child-a".to_string();
        child_a.instance_id = Some(child_a_id);

        let mut child_b = locked_package();
        child_b.name = "child-b".to_string();
        child_b.instance_id = Some(child_b_id);

        let mut foreign = locked_package();
        foreign.name = "foreign-opt".to_string();
        foreign.instance_id = Some(foreign_id);
        foreign.os = vec!["win32".to_string()];
        foreign.optional = true;
        foreign.peer_edges.push(lpm_common::PeerEdge::registry(
            "orphan-peer",
            "orphan-peer",
            "1.0.0",
        ));
        foreign
            .peer_targets
            .insert("orphan-peer".to_string(), orphan_peer_id);

        let mut orphan_peer = locked_package();
        orphan_peer.name = "orphan-peer".to_string();
        orphan_peer.instance_id = Some(orphan_peer_id);

        lockfile
            .workspace_packages
            .insert("wp-wrapper-a".to_string(), wrapper_a);
        lockfile
            .workspace_packages
            .insert("wp-child-a".to_string(), child_a);
        lockfile
            .workspace_packages
            .insert("wp-wrapper-b".to_string(), wrapper_b);
        lockfile
            .workspace_packages
            .insert("wp-child-b".to_string(), child_b);
        lockfile
            .workspace_packages
            .insert("wp-foreign".to_string(), foreign);
        lockfile
            .workspace_packages
            .insert("wp-orphan-peer".to_string(), orphan_peer);

        let mut imp_a = lpm_lockfile::ImporterSnapshot {
            locked_packages: vec![
                "wp-wrapper-a".to_string(),
                "wp-child-a".to_string(),
                "wp-foreign".to_string(),
                "wp-orphan-peer".to_string(),
            ],
            ambient_peer_installs: vec!["orphan-peer".to_string()],
            ..Default::default()
        };
        imp_a.root_resolutions.insert(
            "wrapper".to_string(),
            lpm_lockfile::LockedRootResolution {
                package: "wrapper".to_string(),
                version: "1.0.0".to_string(),
                source: Some("registry+https://registry.npmjs.org".to_string()),
                instance_id: Some(shared_root_id),
            },
        );
        imp_a.root_resolutions.insert(
            "foreign-opt".to_string(),
            lpm_lockfile::LockedRootResolution {
                package: "foreign-opt".to_string(),
                version: "1.0.0".to_string(),
                source: Some("registry+https://registry.npmjs.org".to_string()),
                instance_id: Some(foreign_id),
            },
        );
        imp_a.root_resolutions.insert(
            "orphan-peer".to_string(),
            lpm_lockfile::LockedRootResolution {
                package: "orphan-peer".to_string(),
                version: "1.0.0".to_string(),
                source: Some("registry+https://registry.npmjs.org".to_string()),
                instance_id: Some(orphan_peer_id),
            },
        );

        let mut imp_b = lpm_lockfile::ImporterSnapshot {
            locked_packages: vec!["wp-wrapper-b".to_string(), "wp-child-b".to_string()],
            ..Default::default()
        };
        imp_b.root_resolutions.insert(
            "wrapper".to_string(),
            lpm_lockfile::LockedRootResolution {
                package: "wrapper".to_string(),
                version: "1.0.0".to_string(),
                source: Some("registry+https://registry.npmjs.org".to_string()),
                instance_id: Some(shared_root_id),
            },
        );

        lockfile.importers.insert("packages/a".to_string(), imp_a);
        lockfile.importers.insert("packages/b".to_string(), imp_b);

        let all_packages: Vec<&LockedPackage> = lockfile.workspace_packages.values().collect();
        let reachable = platform_reachable_indices(
            &lockfile,
            &all_packages,
            &FetchPlatform::parse("linux/x64/glibc").unwrap(),
        );
        let kept_names: std::collections::BTreeSet<&str> = all_packages
            .iter()
            .zip(reachable)
            .filter_map(|(pkg, keep)| keep.then_some(pkg.name.as_str()))
            .collect();
        assert_eq!(
            kept_names,
            std::collections::BTreeSet::from(["child-a", "child-b", "wrapper"])
        );
    }

    #[test]
    fn configured_v2_store_for_fetch_fails_closed_on_unreadable_managed_policy() {
        let dir = tempfile::tempdir().unwrap();
        let lpm_home = dir.path().join("lpm-home");
        std::fs::create_dir_all(&lpm_home).unwrap();
        let broken_policy = dir.path().join("broken-policy.toml");
        std::fs::write(&broken_policy, "not valid toml = [[[\n").unwrap();

        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(lpm_home.as_os_str().to_os_string())),
            (
                "LPM_SECURITY_POLICY_PATH",
                Some(broken_policy.as_os_str().to_os_string()),
            ),
            (lpm_common::ENV_PACKAGE_IMPORT_METHOD, None),
            ("NPM_CONFIG_PACKAGE_IMPORT_METHOD", None),
        ]);

        let root = LpmRoot::from_dir(lpm_home);
        let cfg = crate::commands::config::GlobalConfig::empty();
        let err = configured_v2_store_for_fetch(&root, &cfg, lpm_store::StoreVersion::V2)
            .expect_err("broken managed policy must fail closed on lpm fetch");
        assert!(
            matches!(err, LpmError::Config(_)),
            "expected Config error for broken managed policy, got: {err:?}"
        );
        assert_eq!(err.error_code(), "config");
        assert!(
            err.to_string().contains("managed security policy"),
            "expected managed security policy diagnostic, got: {err}"
        );
    }
}
