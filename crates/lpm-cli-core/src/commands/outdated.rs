mod json;

use crate::install_ui;
use crate::npm_public_source::{
    LockfileRootIndex, NpmMetadataSource, lockfile_npm_metadata_source,
    read_optional_project_lockfile,
};
use futures::StreamExt;
use lpm_common::{LpmError, PackageName};
use lpm_registry::{PackageMetadata, RegistryClient};
use lpm_resolver::specifier::Specifier;
use lpm_semver::Version;
use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::sync::Arc;

const OUTDATED_JSON_SCHEMA_VERSION: u32 = 2;
const OUTDATED_METADATA_CONCURRENCY: usize = 16;
const MAX_LOOKUP_FAILURE_DETAIL_BYTES: usize = 2 * 1024;

struct ManifestDependencyEntry {
    name: String,
    range: String,
    section: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum MetadataRoute {
    Lpm,
    PublicNpm,
    ConfiguredRegistry,
}

struct DependencyEntry {
    name: String,
    lookup_name: String,
    version_range: String,
    manifest_range: String,
    section: &'static str,
    route: MetadataRoute,
}

struct MetadataJob {
    lookup_name: String,
    route: MetadataRoute,
    dependency_indices: Vec<usize>,
}

struct OutdatedResult {
    name: String,
    current: String,
    wanted: String,
    wanted_range: String,
    latest: String,
    section: &'static str,
    outdated: bool,
}

pub(super) struct OutdatedSourceResult {
    pub(super) name: String,
    pub(super) kind: &'static str,
    pub(super) current: String,
    pub(super) latest: String,
    pub(super) current_digest: Option<String>,
    pub(super) latest_digest: Option<String>,
    pub(super) outdated: bool,
    pub(super) transitive: bool,
}

struct LookupFailure {
    name: String,
    section: &'static str,
    reason: Arc<str>,
    error_code: &'static str,
}

type LookupOutcome = Result<OutdatedResult, LookupFailure>;

/// Check tracked source packages and shadcn items in `lpm-sources.json` for upstream updates.
pub async fn run_sources(
    client: &RegistryClient,
    project_dir: &Path,
    json_output: bool,
) -> Result<(), LpmError> {
    let (state, _) = crate::added_sources_state::load_state_with_snapshot(project_dir)?;
    let packages = state.packages;
    if packages.is_empty() {
        if json_output {
            let stdout = std::io::stdout();
            let mut stdout = stdout.lock();
            json::write_sources(&mut stdout, &[], &[])
                .map_err(|e| crate::output::json_output_error(e, "failed to format JSON"))?;
            use std::io::Write as _;
            stdout.write_all(b"\n").map_err(LpmError::Io)?;
        } else {
            install_ui::warn("No tracked source packages in lpm-sources.json");
        }
        return Ok(());
    }

    let route_table = lpm_registry::RouteTable::from_env_and_filesystem(project_dir)?;
    let release_age_policy = crate::release_age_selection::resolver_policy_for_project(
        project_dir,
        None,
        false,
        json_output,
    )?;
    let (components_json, components_warnings) =
        crate::commands::add::slots::load_components_json_for_paths(project_dir);
    if !json_output && let Some(warning) = &components_warnings {
        install_ui::warn_untrusted(warning);
    }
    let has_shadcn = packages
        .values()
        .any(|r| r.source.as_ref().is_some_and(|s| s.kind == "shadcn"));
    let shadcn_http = if has_shadcn {
        Some(crate::commands::add::shadcn::fetch::ShadcnHttpClient::new()?)
    } else {
        None
    };
    let mut env_trust = if has_shadcn {
        let allowed_lpm_origins =
            crate::commands::add::shadcn::configured_lpm_origins(client.base_url());
        Some(crate::commands::add::shadcn::RegistryEnvTrust::load(
            project_dir,
            &[],
            allowed_lpm_origins,
            true,
            json_output,
            false,
            true,
        )?)
    } else {
        None
    };

    enum SourceNativeRoute {
        Lpm,
        Npm(lpm_registry::UpstreamRoute),
    }

    struct NativeSourceCheck {
        name: String,
        current_ver: Option<String>,
        transitive: bool,
        route: SourceNativeRoute,
    }

    struct ShadcnSourceCheck {
        name: String,
        origin: crate::added_sources_state::AddedSourceOrigin,
        transitive: bool,
        plan: Result<crate::commands::add::shadcn::resolver::TrackedShadcnFetchPlan, LpmError>,
        secrets: Vec<String>,
    }

    let mut native_checks: Vec<NativeSourceCheck> = Vec::new();
    let mut shadcn_entries: Vec<ShadcnSourceCheck> = Vec::new();
    let mut results: Vec<OutdatedSourceResult> = Vec::new();
    let mut failures: Vec<LookupFailure> = Vec::new();
    let mut shadcn_public_directory = None;

    for (name, record) in &packages {
        // Skip partially-removed tombstone records whose version was cleared during `lpm remove`.
        if record.version.is_none() {
            continue;
        }
        if let Some(origin) = record.source.as_ref().filter(|s| s.kind == "shadcn") {
            let plan = if let (Some(http), Some(trust)) = (shadcn_http.as_ref(), env_trust.as_mut())
            {
                crate::commands::add::shadcn::resolver::plan_tracked_shadcn_fetch(
                    http,
                    &mut shadcn_public_directory,
                    name,
                    &origin.url,
                    components_json.as_ref(),
                    trust,
                )
                .await
            } else {
                Err(LpmError::Internal(
                    "shadcn env trust not initialized".to_string(),
                ))
            };
            let secrets = env_trust
                .as_ref()
                .map(|t| t.resolved_secrets_for_scrubbing())
                .unwrap_or_default();
            shadcn_entries.push(ShadcnSourceCheck {
                name: name.clone(),
                origin: origin.clone(),
                transitive: record.transitive,
                plan,
                secrets,
            });
        } else {
            if record.files.is_empty() {
                continue;
            }
            if let Err(error) = validate_registry_lookup_name(name, name) {
                failures.push(LookupFailure {
                    name: name.clone(),
                    section: "sources",
                    reason: truncate_lookup_failure_detail(&error.to_string()).into(),
                    error_code: error.error_code(),
                });
                continue;
            }
            let route = if name.to_ascii_lowercase().starts_with("@lpm.dev/") {
                SourceNativeRoute::Lpm
            } else {
                SourceNativeRoute::Npm(route_table.route_for_package(name))
            };
            native_checks.push(NativeSourceCheck {
                name: name.clone(),
                current_ver: record.version.clone(),
                transitive: record.transitive,
                route,
            });
        }
    }

    let read_context = if native_checks.is_empty() {
        None
    } else {
        let reads = crate::commands::registry_reads::RegistryReads {
            lpm: native_checks.iter().any(|c| {
                matches!(
                    c.route,
                    SourceNativeRoute::Lpm
                        | SourceNativeRoute::Npm(lpm_registry::UpstreamRoute::LpmWorker)
                )
            }),
            npm: native_checks.iter().any(|c| {
                matches!(
                    c.route,
                    SourceNativeRoute::Npm(
                        lpm_registry::UpstreamRoute::NpmDirect
                            | lpm_registry::UpstreamRoute::Custom { .. }
                    )
                )
            }),
        };
        let context = crate::commands::registry_reads::prepare_registry_read_context(
            client,
            project_dir,
            reads,
        )?;
        if !json_output {
            context.announce();
        }
        Some(context)
    };
    let effective_client = read_context.as_ref().map_or(client, |c| &c.client);
    let planning_client = effective_client
        .clone_with_config()
        .without_metadata_memory_cache();

    {
        let client_ref = &planning_client;
        let policy_ref = &release_age_policy;
        let fetches = futures::stream::iter(native_checks.into_iter().map(
            |NativeSourceCheck {
                 name,
                 current_ver,
                 transitive,
                 route,
             }| async move {
                let res = async {
                    let metadata = match route {
                        SourceNativeRoute::Lpm => {
                            let mut meta =
                                fetch_metadata(client_ref, MetadataRoute::Lpm, &name).await?;
                            crate::release_age_selection::hydrate_release_times_for_specs_if_needed(
                                client_ref,
                                &mut meta,
                                policy_ref,
                                crate::release_age_selection::ReleaseTimeMetadataSource::WorkerOnly,
                                &["latest"],
                                false,
                            )
                            .await?;
                            meta
                        }
                        SourceNativeRoute::Npm(upstream_route) => {
                            let rt_src = match &upstream_route {
                                lpm_registry::UpstreamRoute::NpmDirect => {
                                    crate::release_age_selection::ReleaseTimeMetadataSource::NpmDirect
                                }
                                lpm_registry::UpstreamRoute::LpmWorker => {
                                    crate::release_age_selection::ReleaseTimeMetadataSource::WorkerOnly
                                }
                                lpm_registry::UpstreamRoute::Custom { .. } => {
                                    crate::release_age_selection::ReleaseTimeMetadataSource::Routed(
                                        &upstream_route,
                                    )
                                }
                            };
                            let mut meta = client_ref
                                .revalidate_npm_metadata_routed(&name, upstream_route.clone())
                                .await?;
                            crate::release_age_selection::hydrate_release_times_for_specs_if_needed(
                                client_ref,
                                &mut meta,
                                policy_ref,
                                rt_src,
                                &["latest"],
                                false,
                            )
                            .await?;
                            meta
                        }
                    };
                    let allowed = crate::release_age_selection::AllowedVersionLookup::for_specs(
                        &metadata, policy_ref, false,
                    )?;
                    let current = current_ver.unwrap_or_else(|| "unknown".to_string());
                    let latest = allowed.latest;
                    let outdated = match (Version::parse(&current), Version::parse(&latest)) {
                        (Ok(c), Ok(l)) => c < l,
                        _ => current != latest,
                    };
                    Ok::<_, LpmError>(OutdatedSourceResult {
                        name: name.clone(),
                        kind: "package",
                        current,
                        latest,
                        current_digest: None,
                        latest_digest: None,
                        outdated,
                        transitive,
                    })
                }
                .await;
                (name, res)
            },
        ))
        .buffer_unordered(OUTDATED_METADATA_CONCURRENCY);
        futures::pin_mut!(fetches);
        while let Some((name, outcome)) = fetches.next().await {
            match outcome {
                Ok(row) => results.push(row),
                Err(error) => failures.push(LookupFailure {
                    name,
                    section: "sources",
                    reason: truncate_lookup_failure_detail(&error.to_string()).into(),
                    error_code: error.error_code(),
                }),
            }
        }
    }

    if let Some(http) = shadcn_http.as_ref() {
        let fetches = futures::stream::iter(shadcn_entries.into_iter().map(
            |ShadcnSourceCheck {
                 name,
                 origin,
                 transitive,
                 plan,
                 secrets,
             }| async move {
                let res = async {
                    let plan = plan.map_err(|err| {
                        crate::commands::add::shadcn::trust::scrub_lpm_error(err, &secrets)
                    })?;
                    let (_, fetched_digest, _, _, _) =
                        crate::commands::add::shadcn::fetch::fetch_registry_item(
                            http,
                            &plan.url,
                            &plan.display_url,
                            &plan.headers,
                            plan.loopback_origin.as_ref(),
                            plan.allow_any_loopback_http,
                            &secrets,
                        )
                        .await
                        .map_err(|err| {
                            crate::commands::add::shadcn::trust::scrub_lpm_error(err, &secrets)
                        })?;
                    let outdated = fetched_digest != origin.item_digest;
                    Ok::<_, LpmError>(OutdatedSourceResult {
                        name: name.clone(),
                        kind: "shadcn",
                        current: short_digest_display(&origin.item_digest),
                        latest: short_digest_display(&fetched_digest),
                        current_digest: Some(origin.item_digest),
                        latest_digest: Some(fetched_digest),
                        outdated,
                        transitive,
                    })
                }
                .await;
                (name, secrets, res)
            },
        ))
        .buffer_unordered(OUTDATED_METADATA_CONCURRENCY);
        futures::pin_mut!(fetches);
        while let Some((name, secrets, outcome)) = fetches.next().await {
            match outcome {
                Ok(row) => results.push(row),
                Err(error) => {
                    let scrubbed = crate::commands::add::shadcn::trust::scrub_secrets(
                        &error.to_string(),
                        &secrets,
                    );
                    failures.push(LookupFailure {
                        name,
                        section: "sources",
                        reason: truncate_lookup_failure_detail(&scrubbed).into(),
                        error_code: error.error_code(),
                    });
                }
            }
        }
    }

    results.sort_by(|a, b| a.name.cmp(&b.name));
    failures.sort_by(|a, b| a.name.cmp(&b.name));

    if json_output {
        let stdout = std::io::stdout();
        let mut stdout = stdout.lock();
        json::write_sources(&mut stdout, &results, &failures)
            .map_err(|e| crate::output::json_output_error(e, "failed to format JSON"))?;
        use std::io::Write as _;
        stdout.write_all(b"\n").map_err(LpmError::Io)?;
        if !failures.is_empty() {
            return Err(LpmError::ExitCode(1));
        }
        return Ok(());
    }

    let outdated_rows: Vec<&OutdatedSourceResult> =
        results.iter().filter(|row| row.outdated).collect();
    if outdated_rows.is_empty() && failures.is_empty() {
        install_ui::done_untrusted("All tracked source packages are up to date");
        return Ok(());
    }

    if !outdated_rows.is_empty() {
        let mut table = install_ui::Table::new().indent(0);
        table.header(&["Source", "Kind", "Current", "Latest"]);
        for row in &outdated_rows {
            table.row([
                install_ui::field(&row.name),
                install_ui::dim(row.kind),
                install_ui::dim(&row.current),
                install_ui::status_ok(&row.latest),
            ]);
        }
        table.print_stdout();
        println!();
        install_ui::done_untrusted(&format!(
            "Found {} outdated {}",
            outdated_rows.len(),
            install_ui::packages_word(outdated_rows.len()),
        ));
    }

    if !failures.is_empty() {
        for failure in &failures {
            install_ui::warn_untrusted(&format!(
                "Could not check '{}': {}",
                lpm_common::sanitize_terminal_inline(&failure.name),
                lpm_common::sanitize_terminal_inline(&failure.reason)
            ));
        }
        return Err(LpmError::ExitCode(1));
    }
    Ok(())
}

fn short_digest_display(digest: &str) -> String {
    let hex = digest.strip_prefix("sha256-").unwrap_or(digest);
    let prefix: String = hex.chars().take(12).collect();
    if hex.chars().count() > 12 {
        format!("sha256-{prefix}")
    } else {
        digest.to_string()
    }
}

/// Check for newer versions of installed dependencies.
pub async fn run(
    client: &RegistryClient,
    project_dir: &Path,
    json_output: bool,
    include_npm: bool,
) -> Result<(), LpmError> {
    let pkg_json_path = project_dir.join("package.json");
    if !pkg_json_path.exists() {
        return Err(LpmError::NotFound("no package.json found".into()));
    }

    let pkg = lpm_workspace::read_package_json(&pkg_json_path)
        .map_err(|e| LpmError::PackageJson(format!("failed to read package.json: {e}")))?;
    let mut dep_entries = effective_manifest_dependencies(&pkg);

    if dep_entries.is_empty() {
        if json_output {
            let json = serde_json::json!({
                "schema_version": OUTDATED_JSON_SCHEMA_VERSION,
                "success": true,
                "packages": [],
                "count": 0,
                "outdated_count": 0,
            });
            println!("{}", serde_json::to_string_pretty(&json)?);
        } else {
            install_ui::warn("No dependencies to check");
        }
        return Ok(());
    }

    let lockfile = read_optional_project_lockfile(project_dir)?;
    let roots = LockfileRootIndex::new(lockfile.as_ref());
    let release_age_policy = crate::release_age_selection::resolver_policy_for_project(
        project_dir,
        None,
        false,
        json_output,
    )?;

    dep_entries.sort_by(|left, right| {
        left.name
            .cmp(&right.name)
            .then_with(|| left.section.cmp(right.section))
    });
    let mut resolved_ranges = resolve_catalog_ranges(project_dir, &pkg, &dep_entries)?;

    let mut dependencies = Vec::with_capacity(dep_entries.len());
    let mut skipped_private: BTreeSet<String> = BTreeSet::new();
    let mut skipped_non_registry: BTreeSet<String> = BTreeSet::new();
    for dependency in dep_entries {
        let resolved_range = resolved_ranges.remove(&dependency.name).ok_or_else(|| {
            LpmError::Internal(format!(
                "outdated planner error: no resolved manifest range for {}",
                dependency.name
            ))
        })?;
        if resolved_range.trim_start().starts_with("jsr:") {
            skipped_non_registry.insert(dependency.name);
            continue;
        }
        let parsed_specifier = Specifier::parse(&resolved_range).map_err(|error| {
            LpmError::PackageJson(format!(
                "dependency `{}` uses invalid package specifier `{}`: {}",
                dependency.name,
                lpm_resolver::spec_without_url_secrets(&dependency.range),
                error.reason(),
            ))
        })?;
        let (lookup_name, version_range) = match parsed_specifier {
            Specifier::SemverRange(range) => (
                dependency.name.clone(),
                if resolved_range.trim() == "latest" {
                    "latest".to_string()
                } else {
                    range
                },
            ),
            Specifier::NpmAlias { target, range } => (target, range),
            Specifier::Workspace(_)
            | Specifier::Tarball { .. }
            | Specifier::File { .. }
            | Specifier::Link { .. }
            | Specifier::Git { .. } => {
                skipped_non_registry.insert(dependency.name);
                continue;
            }
        };
        let route = if lookup_name.starts_with("@lpm.dev/") {
            PackageName::parse(&lookup_name).map_err(|error| {
                LpmError::InvalidPackageName(format!(
                    "invalid LPM dependency name `{}` (registry name `{lookup_name}`): {error}",
                    dependency.name
                ))
            })?;
            MetadataRoute::Lpm
        } else if include_npm {
            validate_registry_lookup_name(&dependency.name, &lookup_name)?;
            match lockfile_npm_metadata_source(&roots, &dependency.name, &lookup_name, client) {
                Some(NpmMetadataSource::PublicNpm) => MetadataRoute::PublicNpm,
                Some(NpmMetadataSource::ConfiguredRegistry) => MetadataRoute::ConfiguredRegistry,
                None => {
                    skipped_private.insert(dependency.name);
                    continue;
                }
            }
        } else {
            continue;
        };
        dependencies.push(DependencyEntry {
            name: dependency.name,
            lookup_name,
            version_range,
            manifest_range: dependency.range,
            section: dependency.section,
            route,
        });
    }

    let mut job_indices: HashMap<(MetadataRoute, &str), usize> =
        HashMap::with_capacity(dependencies.len());
    let mut jobs: Vec<MetadataJob> = Vec::with_capacity(dependencies.len());
    for (dependency_index, dependency) in dependencies.iter().enumerate() {
        let key = (dependency.route, dependency.lookup_name.as_str());
        if let Some(job_index) = job_indices.get(&key).copied() {
            jobs[job_index].dependency_indices.push(dependency_index);
        } else {
            let job_index = jobs.len();
            job_indices.insert(key, job_index);
            jobs.push(MetadataJob {
                lookup_name: dependency.lookup_name.clone(),
                route: dependency.route,
                dependency_indices: vec![dependency_index],
            });
        }
    }

    let read_context = if jobs.is_empty() {
        None
    } else {
        let reads = crate::commands::registry_reads::RegistryReads {
            lpm: jobs.iter().any(|job| job.route != MetadataRoute::PublicNpm),
            npm: jobs.iter().any(|job| job.route == MetadataRoute::PublicNpm),
        };
        let context = crate::commands::registry_reads::prepare_registry_read_context(
            client,
            project_dir,
            reads,
        )?;
        if !json_output {
            context.announce();
        }
        Some(context)
    };
    let client = read_context
        .as_ref()
        .map_or(client, |context| &context.client);
    // Outdated only renders compact version rows and never installs afterward;
    // disabling the command-wide memory cache drops each packument as soon as
    // its rows are computed.
    let planning_client = client.clone_with_config().without_metadata_memory_cache();

    let mut outcomes: Vec<Option<LookupOutcome>> = std::iter::repeat_with(|| None)
        .take(dependencies.len())
        .collect();
    {
        let planning_client_ref = &planning_client;
        let release_age_policy_ref = &release_age_policy;
        let dependencies_ref = &dependencies;
        let fetches = futures::stream::iter(jobs.into_iter().map(|job| async move {
            let result = async {
                let mut metadata =
                    fetch_metadata(planning_client_ref, job.route, &job.lookup_name).await?;
                let specs: Vec<&str> = job
                    .dependency_indices
                    .iter()
                    .map(|index| dependencies_ref[*index].version_range.as_str())
                    .collect();
                let need_version_list = specs.iter().any(|spec| {
                    !metadata.dist_tags.contains_key(*spec)
                        && !metadata.versions.contains_key(*spec)
                });
                let release_time_source = match job.route {
                    MetadataRoute::PublicNpm => {
                        crate::release_age_selection::ReleaseTimeMetadataSource::NpmDirect
                    }
                    MetadataRoute::Lpm | MetadataRoute::ConfiguredRegistry => {
                        crate::release_age_selection::ReleaseTimeMetadataSource::WorkerOnly
                    }
                };
                crate::release_age_selection::hydrate_release_times_for_specs_if_needed(
                    planning_client_ref,
                    &mut metadata,
                    release_age_policy_ref,
                    release_time_source,
                    &specs,
                    need_version_list,
                )
                .await?;
                let allowed_versions =
                    crate::release_age_selection::AllowedVersionLookup::for_specs(
                        &metadata,
                        release_age_policy_ref,
                        need_version_list,
                    )?;
                Ok::<_, LpmError>((metadata, allowed_versions))
            }
            .await;
            (job, result)
        }))
        .buffer_unordered(OUTDATED_METADATA_CONCURRENCY);
        futures::pin_mut!(fetches);

        while let Some((job, metadata_result)) = fetches.next().await {
            let (metadata, allowed_versions) = match metadata_result {
                Ok(result) => result,
                Err(error) => {
                    let reason: Arc<str> =
                        truncate_lookup_failure_detail(&error.to_string()).into();
                    let error_code = error.error_code();
                    for dependency_index in job.dependency_indices {
                        let dependency = &dependencies[dependency_index];
                        outcomes[dependency_index] = Some(Err(LookupFailure {
                            name: dependency.name.clone(),
                            section: dependency.section,
                            reason: Arc::clone(&reason),
                            error_code,
                        }));
                    }
                    continue;
                }
            };

            for dependency_index in job.dependency_indices {
                let dependency = &dependencies[dependency_index];
                outcomes[dependency_index] = Some(
                    plan_outdated_result(
                        dependency,
                        &metadata,
                        &allowed_versions,
                        &roots,
                        &release_age_policy,
                    )
                    .map_err(|error| LookupFailure {
                        name: dependency.name.clone(),
                        section: dependency.section,
                        reason: truncate_lookup_failure_detail(&error.to_string()).into(),
                        error_code: error.error_code(),
                    }),
                );
            }
        }
    }

    let mut results = Vec::with_capacity(dependencies.len());
    let mut lookup_failures = Vec::new();
    for (dependency_index, outcome) in outcomes.into_iter().enumerate() {
        let outcome = outcome.ok_or_else(|| {
            LpmError::Internal(format!(
                "outdated planner error: no lookup outcome for {}",
                dependencies[dependency_index].name
            ))
        })?;
        match outcome {
            Ok(result) => results.push(result),
            Err(failure) => lookup_failures.push(failure),
        }
    }
    drop(job_indices);
    drop(roots);
    drop(lockfile);
    drop(dependencies);
    drop(release_age_policy);

    if json_output {
        use std::io::Write;
        let mut writer = std::io::BufWriter::new(std::io::stdout().lock());
        let write_result = json::write(
            &mut writer,
            &results,
            &lookup_failures,
            &skipped_private,
            &skipped_non_registry,
        )
        .map_err(|error| {
            crate::output::stdout_json_error(error, "failed to serialize outdated JSON")
        })
        .and_then(|()| {
            writer
                .write_all(b"\n")
                .and_then(|()| writer.flush())
                .map_err(crate::output::stdout_io_error)
        });
        match write_result {
            Ok(()) => {}
            Err(LpmError::StdoutBrokenPipe) => {
                if !lookup_failures.is_empty() {
                    return Err(LpmError::ExitCode(1));
                }
                return Err(LpmError::StdoutBrokenPipe);
            }
            Err(error) => return Err(error),
        }
        if !lookup_failures.is_empty() {
            return Err(LpmError::ExitCode(1));
        }
    } else {
        let outdated: Vec<_> = results.iter().filter(|result| result.outdated).collect();
        if outdated.is_empty() && lookup_failures.is_empty() {
            if let Some(message) = up_to_date_message(
                results.len(),
                skipped_private.len() + skipped_non_registry.len(),
                include_npm,
            ) {
                install_ui::done_untrusted(&message);
            }
        } else if !outdated.is_empty() {
            let mut table = install_ui::Table::new().indent(0);
            table.header(&["Section", "Package", "Current", "Wanted", "Latest"]);
            for result in &outdated {
                table.row([
                    install_ui::dim(result.section),
                    install_ui::field(&result.name),
                    install_ui::dim(&result.current),
                    install_ui::status_ok(&result.wanted),
                    style_latest_version(&result.latest, &result.wanted),
                ]);
            }
            table
                .try_print_stdout_ignoring_broken_pipe()
                .map_err(LpmError::Io)?;
            crate::output::write_stdout_ignoring_broken_pipe(&mut std::io::stdout().lock(), b"\n")
                .map_err(LpmError::Io)?;
            install_ui::done_untrusted(&format!(
                "Found {} outdated {}",
                outdated.len(),
                install_ui::packages_word(outdated.len()),
            ));
        }
        crate::npm_public_source::warn_skipped_private(&skipped_private);
        if !skipped_non_registry.is_empty() {
            install_ui::warn_untrusted(&format!(
                "skipped {} local, workspace, Git, tarball, or JSR {}",
                skipped_non_registry.len(),
                install_ui::packages_word(skipped_non_registry.len()),
            ));
            install_ui::detail_names(&skipped_non_registry);
        }
        if !lookup_failures.is_empty() {
            install_ui::warn_untrusted(&format!(
                "could not check {} package(s) due to registry lookup failures",
                lookup_failures.len(),
            ));
            for failure in &lookup_failures {
                install_ui::detail_line(crate::install_ui::terminal_line!(
                    "  {} {}: {}",
                    install_ui::dim(failure.section),
                    lpm_common::sanitize_terminal_inline(&failure.name),
                    lpm_common::sanitize_terminal_inline(&failure.reason),
                ));
            }
            return Err(LpmError::ExitCode(1));
        }
    }

    Ok(())
}

fn effective_manifest_dependencies(
    package: &lpm_workspace::PackageJson,
) -> Vec<ManifestDependencyEntry> {
    let capacity = package.dependencies.len()
        + package.dev_dependencies.len()
        + package.optional_dependencies.len();
    let mut entries = HashMap::with_capacity(capacity);
    entries.extend(package.dependencies.iter().map(|(name, range)| {
        (
            name.clone(),
            ManifestDependencyEntry {
                name: name.clone(),
                range: range.clone(),
                section: "dependencies",
            },
        )
    }));
    for (name, range) in &package.dev_dependencies {
        entries
            .entry(name.clone())
            .or_insert_with(|| ManifestDependencyEntry {
                name: name.clone(),
                range: range.clone(),
                section: "devDependencies",
            });
    }
    entries.extend(package.optional_dependencies.iter().map(|(name, range)| {
        (
            name.clone(),
            ManifestDependencyEntry {
                name: name.clone(),
                range: range.clone(),
                section: "optionalDependencies",
            },
        )
    }));
    entries.into_values().collect()
}

fn resolve_catalog_ranges(
    project_dir: &Path,
    package: &lpm_workspace::PackageJson,
    dependencies: &[ManifestDependencyEntry],
) -> Result<HashMap<String, String>, LpmError> {
    let mut ranges = dependencies
        .iter()
        .map(|dependency| (dependency.name.clone(), dependency.range.clone()))
        .collect::<HashMap<_, _>>();
    if !dependencies
        .iter()
        .any(|dependency| dependency.range.starts_with("catalog:"))
    {
        return Ok(ranges);
    }

    let workspace = crate::workspace_discovery_cache::discover_workspace(project_dir)
        .map_err(|error| LpmError::Workspace(format!("failed to discover catalogs: {error}")))?;
    let catalogs = workspace.as_deref().map_or(&package.catalogs, |workspace| {
        &workspace.root_package.catalogs
    });
    lpm_workspace::resolve_catalog_protocol(&mut ranges, catalogs)
        .map_err(|error| LpmError::Workspace(error.to_string()))?;
    Ok(ranges)
}

fn validate_registry_lookup_name(local_name: &str, lookup_name: &str) -> Result<(), LpmError> {
    lpm_lockfile::Lockfile::validate_package_name_and_version(lookup_name, "0.0.0").map_err(
        |error| {
            LpmError::InvalidPackageName(format!(
                "invalid npm dependency name `{lookup_name}` for `{local_name}`: {error}"
            ))
        },
    )
}

fn truncate_lookup_failure_detail(detail: &str) -> String {
    if detail.len() <= MAX_LOOKUP_FAILURE_DETAIL_BYTES {
        return detail.to_string();
    }
    let mut end = MAX_LOOKUP_FAILURE_DETAIL_BYTES;
    while !detail.is_char_boundary(end) {
        end -= 1;
    }
    let mut truncated = String::with_capacity(end + 32);
    truncated.push_str(&detail[..end]);
    truncated.push_str("… [remote detail truncated]");
    truncated
}

async fn fetch_metadata(
    client: &RegistryClient,
    route: MetadataRoute,
    name: &str,
) -> Result<PackageMetadata, LpmError> {
    match route {
        MetadataRoute::Lpm => {
            let package = PackageName::parse(name).map_err(|error| {
                LpmError::InvalidPackageName(format!(
                    "invalid LPM dependency name `{name}`: {error}"
                ))
            })?;
            client
                .revalidate_package_metadata_with_timings(&package)
                .await
                .map(|result| result.metadata)
        }
        MetadataRoute::PublicNpm => client
            .revalidate_npm_metadata_direct_with_timings(name)
            .await
            .map(|result| result.metadata),
        MetadataRoute::ConfiguredRegistry => {
            client
                .revalidate_npm_package_metadata_proxy_only(name)
                .await
        }
    }
}

fn plan_outdated_result(
    dependency: &DependencyEntry,
    metadata: &PackageMetadata,
    allowed_versions: &crate::release_age_selection::AllowedVersionLookup,
    roots: &LockfileRootIndex<'_>,
    release_age_policy: &lpm_resolver::ResolverPolicy,
) -> Result<OutdatedResult, LpmError> {
    let installed = roots
        .root_package(&dependency.name, &dependency.lookup_name)
        .ok_or_else(|| {
            LpmError::NotFound(format!(
                "no installed root resolution for '{}' targeting '{}'; run `lpm install`, then re-run `lpm outdated`",
                dependency.name, dependency.lookup_name
            ))
        })?;
    let current = Version::parse(&installed.version).map_err(|error| {
        LpmError::Lockfile(format!(
            "installed root '{}' has invalid version '{}': {error}",
            dependency.name, installed.version
        ))
    })?;
    let latest = allowed_versions.latest.clone();
    let latest_version = Version::parse(&latest).map_err(|error| {
        LpmError::Registry(format!(
            "registry selected invalid latest version '{}@{latest}': {error}",
            metadata.name
        ))
    })?;
    let wanted = match allowed_versions.resolve_spec(
        metadata,
        &dependency.version_range,
        release_age_policy,
    ) {
        Ok(wanted) => wanted,
        Err(_)
            if Version::parse(&dependency.version_range).is_err()
                && latest_version < current
                && lpm_semver::VersionReq::parse(&dependency.version_range)
                    .is_ok_and(|requirement| requirement.matches(&current)) =>
        {
            installed.version.clone()
        }
        Err(error) => return Err(error),
    };
    let wanted_version = Version::parse(&wanted).map_err(|error| {
        LpmError::Registry(format!(
            "registry selected invalid wanted version '{}@{wanted}': {error}",
            metadata.name
        ))
    })?;
    let outdated = latest_version > current || wanted_version > current;

    Ok(OutdatedResult {
        name: dependency.name.clone(),
        current: installed.version.clone(),
        wanted,
        wanted_range: dependency.manifest_range.clone(),
        latest,
        section: dependency.section,
        outdated,
    })
}

/// The success line when nothing checked is outdated. It counts the entries
/// checked, and says nothing when every entry was skipped, so a run that
/// checked nothing never reads as all clear.
fn up_to_date_message(checked: usize, skipped: usize, include_npm: bool) -> Option<String> {
    let kind = if include_npm { "package.json" } else { "LPM" };
    match checked {
        0 if skipped > 0 => None,
        0 => Some(format!("No {kind} dependency entries to check")),
        1 => Some(format!(
            "The 1 checked {kind} dependency entry is up to date"
        )),
        checked => Some(format!(
            "All {checked} checked {kind} dependency entries are up to date"
        )),
    }
}

fn style_latest_version(latest: &str, wanted: &str) -> install_ui::TerminalFragment {
    let latest_major = lpm_semver::Version::parse(latest).ok().map(|v| v.major());
    let wanted_major = lpm_semver::Version::parse(wanted).ok().map(|v| v.major());
    if matches!((wanted_major, latest_major), (Some(wanted), Some(latest)) if latest > wanted) {
        install_ui::red(latest)
    } else {
        install_ui::yellow(latest)
    }
}

#[cfg(test)]
mod tests {
    use super::{LookupFailure, json, up_to_date_message};
    use std::collections::BTreeSet;

    fn failure(name: &str, error_code: &'static str) -> LookupFailure {
        LookupFailure {
            name: name.to_string(),
            section: "dependencies",
            reason: format!("{name} failed").into(),
            error_code,
        }
    }

    fn json_with(failures: &[LookupFailure]) -> serde_json::Value {
        let mut bytes = Vec::new();
        json::write(
            &mut bytes,
            &[],
            failures,
            &BTreeSet::new(),
            &BTreeSet::new(),
        )
        .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[test]
    fn json_failures_report_the_code_they_share_instead_of_registry() {
        let json = json_with(&[failure("a", "not_found"), failure("b", "not_found")]);

        assert_eq!(json["error_code"], "not_found");
        assert_eq!(json["unresolved"][0]["error_code"], "not_found");
        assert_eq!(json["unresolved"][1]["error_code"], "not_found");
    }

    #[test]
    fn json_failures_of_different_kinds_report_registry_and_each_their_own_code() {
        let json = json_with(&[failure("a", "network"), failure("b", "resolution_failed")]);

        assert_eq!(json["error_code"], "registry");
        assert_eq!(json["unresolved"][0]["error_code"], "network");
        assert_eq!(json["unresolved"][1]["error_code"], "resolution_failed");
    }

    #[test]
    fn the_up_to_date_message_counts_the_entries_checked() {
        assert_eq!(
            up_to_date_message(2, 96, true).as_deref(),
            Some("All 2 checked package.json dependency entries are up to date")
        );
        assert_eq!(
            up_to_date_message(1, 0, false).as_deref(),
            Some("The 1 checked LPM dependency entry is up to date")
        );
    }

    #[test]
    fn a_run_that_skipped_every_entry_claims_nothing_is_up_to_date() {
        assert_eq!(up_to_date_message(0, 40, true), None);
    }

    #[test]
    fn a_project_without_dependencies_says_there_was_nothing_to_check() {
        assert_eq!(
            up_to_date_message(0, 0, true).as_deref(),
            Some("No package.json dependency entries to check")
        );
    }
}
