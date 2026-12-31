use std::path::Path;

use futures::StreamExt;
use lpm_common::LpmError;
use lpm_registry::RegistryClient;

use super::behavior::{
    BehavioralSummary, package_result_key, run_behavioral_analysis_with_options,
};
use super::discovery::{self, DiscoveryResult, ScanMode};
use super::inventory::{BehavioralAnalyses, PackageInventory, ProjectV2BaselineIndex};
use super::osv::{OsvVulnerability, collect_osv_queries, run_osv_queries};
use super::policy::{AuditLevel, min_severity_level, severity_level};
use super::registry::{registry_audit_result, validate_registry_version};
use super::types::AuditResult;

/// How many packages a metadata batch left out are read again at once.
const OMITTED_PACKAGE_READS: usize = 8;

pub(super) struct AuditScan {
    pub(super) discovery: DiscoveryResult,
    pub(super) lpm_packages: Vec<(String, String)>,
    pub(super) results: Vec<AuditResult>,
    pub(super) behavioral: BehavioralSummary,
    pub(super) osv_vulnerabilities: Vec<OsvVulnerability>,
    pub(super) osv_degraded_reason: Option<String>,
    pub(super) checked_lpm: usize,
}

/// The registry client an audit scan reads `@lpm.dev` metadata with.
pub(super) enum RegistryAccess<'a> {
    /// A client that already carries the project's `.npmrc` TLS settings,
    /// such as the one an install used.
    Configured(&'a RegistryClient),
    /// A base client. The scan applies the project's `.npmrc` TLS settings
    /// only when it reads the registry, so an audit of packages that are
    /// all on npm doesn't depend on `.npmrc` files.
    Project(&'a RegistryClient),
}

impl RegistryAccess<'_> {
    fn client_for(
        &self,
        project_dir: &Path,
        json_output: bool,
    ) -> Result<RegistryClient, LpmError> {
        match *self {
            Self::Configured(client) => Ok(client.clone_with_config()),
            Self::Project(client) => {
                let context = crate::commands::registry_reads::prepare_registry_read_context(
                    client,
                    project_dir,
                    crate::commands::registry_reads::RegistryReads::LPM,
                )?;
                if !json_output {
                    context.announce();
                }
                Ok(context.client)
            }
        }
    }
}

pub(super) struct PreloadedAuditInput {
    pub(super) inventory: PackageInventory,
    pub(super) matched_indices: Vec<usize>,
    pub(super) analysis_loaded: bool,
}

pub(super) async fn run_scan(
    registry: RegistryAccess<'_>,
    project_dir: &Path,
    store_version: lpm_store::StoreVersion,
    json_output: bool,
    level: Option<AuditLevel>,
    query_filter: Option<&crate::commands::query::QueryMatchSet>,
) -> Result<AuditScan, LpmError> {
    run_scan_with_preloaded(
        registry,
        project_dir,
        store_version,
        json_output,
        level,
        query_filter,
        None,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_scan_with_preloaded(
    registry: RegistryAccess<'_>,
    project_dir: &Path,
    store_version: lpm_store::StoreVersion,
    json_output: bool,
    level: Option<AuditLevel>,
    query_filter: Option<&crate::commands::query::QueryMatchSet>,
    preloaded: Option<PreloadedAuditInput>,
    skip_behavioral: bool,
) -> Result<AuditScan, LpmError> {
    let (discovery, baseline_lockfile, prebuilt_index, preloaded_analyses): (
        DiscoveryResult,
        Option<std::sync::Arc<lpm_lockfile::Lockfile>>,
        Option<ProjectV2BaselineIndex>,
        Option<BehavioralAnalyses>,
    ) = if let Some(PreloadedAuditInput {
        mut inventory,
        matched_indices,
        analysis_loaded,
    }) = preloaded
    {
        // Capture the full pre-filter lockfile and already-built baseline index
        // before pruning so virtual-store instance traversal never loses parent rows.
        let full_lockfile = inventory.discovery.retained_lpm_lockfile_arc();
        let baseline_index = inventory.baseline_index.take();
        if query_filter.is_some() {
            let mut remove = vec![true; inventory.discovery.packages.len()];
            for idx in matched_indices {
                if let Some(slot) = remove.get_mut(idx) {
                    *slot = false;
                }
            }
            inventory.remove_marked(&remove);
        }
        let analyses = analysis_loaded.then_some(BehavioralAnalyses {
            analyses: inventory.analyses,
            source_paths: inventory.source_paths,
            not_installed: inventory.not_installed,
        });
        (inventory.discovery, full_lockfile, baseline_index, analyses)
    } else {
        let mut discovery = discovery::discover_packages_for_audit(project_dir)?;
        let full_lockfile = discovery.retained_lpm_lockfile_arc();
        if let Some(match_set) = query_filter {
            let lockfile_rows = full_lockfile.as_deref().map(|lf| lf.packages.as_slice());
            let remove: Vec<bool> = discovery
                .packages
                .iter()
                .enumerate()
                .map(|(idx, package)| {
                    let source = lockfile_rows
                        .and_then(|rows| rows.get(idx))
                        .and_then(|row| row.source.as_deref());
                    !match_set.matches_discovered_package_with_source(package, source)
                })
                .collect();
            discovery.remove_packages(&remove);
        }
        (discovery, full_lockfile, None, None)
    };

    if discovery.packages.is_empty() {
        return Ok(AuditScan {
            discovery,
            lpm_packages: Vec::new(),
            results: Vec::new(),
            behavioral: BehavioralSummary::empty(),
            osv_vulnerabilities: Vec::new(),
            osv_degraded_reason: None,
            checked_lpm: 0,
        });
    }

    let lpm_packages: Vec<(String, String)> = discovery
        .packages
        .iter()
        .filter(|package| package.name.starts_with("@lpm.dev/"))
        .map(|package| (package.name.clone(), package.version.clone()))
        .collect();
    let needs_store_lock = !skip_behavioral
        && preloaded_analyses.is_none()
        && discovery
            .packages
            .iter()
            .any(|package| matches!(package.scan_mode, ScanMode::RegistryAndStore));
    let store_lock = if needs_store_lock {
        Some(lpm_common::LpmRoot::from_env()?.store_lock())
    } else {
        None
    };

    let registry_task = if lpm_packages.is_empty() {
        None
    } else {
        let names: Vec<String> = lpm_packages.iter().map(|(name, _)| name.clone()).collect();
        let client = registry.client_for(project_dir, json_output)?;
        Some(tokio::spawn(async move {
            let mut metadata = client.batch_metadata(&names).await?;
            // A package the batch left out is read again on its own, past any
            // copy cached before the registry stopped showing it, so its
            // refusal says why, as the batch can't.
            let omitted: Vec<String> = names
                .into_iter()
                .filter(|name| !metadata.contains_key(name))
                .collect();
            let client = &client;
            let mut reads = futures::stream::iter(omitted)
                .map(|name| async move {
                    let package = lpm_common::PackageName::parse(&name)?;
                    let read = client
                        .refetch_package_metadata(&package)
                        .await
                        .map_err(|error| error.with_registry_subject(name.as_str()))?;
                    Ok::<_, LpmError>((name, read))
                })
                .buffer_unordered(OMITTED_PACKAGE_READS);
            while let Some(read) = reads.next().await {
                let (name, read) = read?;
                metadata.insert(name, read);
            }
            Ok::<_, LpmError>(metadata)
        }))
    };
    let osv_task = tokio::spawn(run_osv_queries(
        collect_osv_queries(&discovery.packages),
        json_output,
    ));

    let behavioral_fut = async {
        if skip_behavioral {
            return Ok::<_, LpmError>((
                discovery,
                lpm_packages,
                Vec::new(),
                BehavioralSummary::skipped(),
            ));
        }
        let run_blocking = move |preloaded_analyses| async move {
            tokio::task::spawn_blocking(move || {
                let mut behavioral_results = Vec::with_capacity(discovery.packages.len());
                let summary = run_behavioral_analysis_with_options(
                    &discovery,
                    &mut behavioral_results,
                    &lpm_packages,
                    json_output,
                    level,
                    store_version,
                    preloaded_analyses,
                    baseline_lockfile.as_deref(),
                    prebuilt_index.as_ref(),
                );
                (discovery, lpm_packages, behavioral_results, summary)
            })
            .await
            .map_err(|error| LpmError::Internal(format!("audit behavioral task failed: {error}")))
        };
        if let Some(lock_path) = store_lock {
            lpm_common::with_shared_lock_async_readonly_fallback(lock_path, run_blocking(None))
                .await
        } else {
            run_blocking(preloaded_analyses).await
        }
    };

    let registry_result = async {
        match registry_task {
            Some(task) => task
                .await
                .map_err(|error| {
                    LpmError::Internal(format!("audit registry task failed: {error}"))
                })?
                .map(Some),
            None => Ok(None),
        }
    };
    let (metadata_map, osv_outcome, behavioral_outcome) =
        tokio::join!(registry_result, osv_task, behavioral_fut);
    let metadata_map = metadata_map?;
    let osv_outcome = osv_outcome
        .map_err(|error| LpmError::Internal(format!("audit OSV task failed: {error}")))?;
    let (discovery, lpm_packages, behavioral_results, behavioral) = behavioral_outcome?;

    let mut results = Vec::with_capacity(lpm_packages.len() + behavioral_results.len());
    let mut checked_lpm = 0usize;
    if let Some(metadata_map) = metadata_map {
        for package in discovery
            .packages
            .iter()
            .filter(|package| package.name.starts_with("@lpm.dev/"))
        {
            let metadata = metadata_map.get(&package.name).ok_or_else(|| {
                LpmError::Registry(format!(
                    "LPM registry returned no metadata for installed package {}@{}",
                    package.name, package.version,
                ))
            })?;
            let version_metadata = metadata.version(&package.version).ok_or_else(|| {
                LpmError::Registry(format!(
                    "LPM registry metadata omitted installed version {}@{}",
                    package.name, package.version,
                ))
            })?;
            validate_registry_version(&package.name, &package.version, version_metadata)?;
            checked_lpm += 1;

            let mut result =
                registry_audit_result(&package.name, &package.version, version_metadata);
            result.identity = package_result_key(discovery.manager, package);
            result.instance_id = package.instance_id;
            result.path = Some(package.path.clone());
            results.push(result);
        }
    }
    merge_behavioral_results(&mut results, behavioral_results);
    if let Some(level) = level {
        let minimum = min_severity_level(level);
        for result in &mut results {
            result
                .issues
                .retain(|issue| severity_level(&issue.severity) >= minimum);
        }
    }

    Ok(AuditScan {
        discovery,
        lpm_packages,
        results,
        behavioral,
        osv_vulnerabilities: osv_outcome.vulns,
        osv_degraded_reason: osv_outcome.degraded_reason,
        checked_lpm,
    })
}

fn merge_behavioral_results(results: &mut Vec<AuditResult>, behavioral: Vec<AuditResult>) {
    let mut result_indexes = std::collections::HashMap::with_capacity(results.len());
    for (index, result) in results.iter().enumerate() {
        result_indexes.insert(result.identity.clone(), index);
    }

    for mut local_result in behavioral {
        let Some(index) = result_indexes.get(&local_result.identity).copied() else {
            result_indexes.insert(local_result.identity.clone(), results.len());
            results.push(local_result);
            continue;
        };
        let result = &mut results[index];
        if local_result.path.is_some() {
            result.path = local_result.path.take();
        }
        super::types::merge_issues(&mut result.issues, local_result.issues);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::audit::types::AuditIssue;

    fn result(identity: &str, path: &str, quality_score: Option<u32>, issue: &str) -> AuditResult {
        AuditResult {
            identity: identity.to_string(),
            name: "package".to_string(),
            version: "1.0.0".to_string(),
            instance_id: None,
            path: Some(path.to_string()),
            quality_score,
            issues: vec![AuditIssue {
                severity: "high".to_string(),
                message: issue.to_string(),
                category: "behavior".to_string(),
                source: "test".to_string(),
                ..AuditIssue::default()
            }],
        }
    }

    #[test]
    fn concurrent_scan_merge_preserves_registry_data_and_deduplicates_behavior() {
        let mut results = vec![result("same", "registry", Some(90), "duplicate")];
        let mut local = result("same", "local", None, "duplicate");
        local.issues.push(AuditIssue {
            severity: "critical".to_string(),
            message: "local-only".to_string(),
            category: "behavior".to_string(),
            source: "local".to_string(),
            ..AuditIssue::default()
        });

        merge_behavioral_results(&mut results, vec![local]);

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].quality_score, Some(90));
        assert_eq!(results[0].path.as_deref(), Some("local"));
        assert_eq!(results[0].issues.len(), 2);
    }

    #[test]
    fn registry_behavior_duplicates_retain_local_source_evidence() {
        let mut results = vec![result("same", "registry", Some(90), "eval()")];
        let mut local = result("same", "local", None, "eval()");
        results[0].issues[0].source = "registry".to_string();
        local.issues[0].source = "local".to_string();
        let analysis = lpm_security::behavioral::analyze_bytes("lib/index.js", b"eval(input)");
        local.issues[0].evidence = analysis.evidence;
        assert!(!local.issues[0].evidence.is_empty());
        merge_behavioral_results(&mut results, vec![local]);
        assert_eq!(results[0].issues.len(), 1);
        assert_eq!(results[0].issues[0].evidence[0].path, "lib/index.js");
        assert_eq!(results[0].issues[0].source, "combined");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn behavioral_scan_reuses_held_async_store_lock_without_deadlocking_exclusive_waiter() {
        use axum::{Router, routing::post};

        let app = Router::new().route(
            "/v1/querybatch",
            post(|| async { axum::Json(serde_json::json!({ "results": [{}] })) }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let home = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"audit-lock-project","version":"1.0.0","dependencies":{"demo-pkg":"1.0.0"}}"#,
        )
        .unwrap();
        let source = "registry+https://registry.npmjs.org";
        let instance_id =
            lpm_common::PackageInstanceId::derive("demo-pkg", "1.0.0", source, "root/demo-pkg");
        let mut lockfile = lpm_lockfile::Lockfile::new();
        lockfile.add_package(lpm_lockfile::LockedPackage {
            instance_id: Some(instance_id),
            name: "demo-pkg".to_string(),
            version: "1.0.0".to_string(),
            source: Some(source.to_string()),
            ..Default::default()
        });
        lockfile.root_resolutions.insert(
            "demo-pkg".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(instance_id),
                package: "demo-pkg".to_string(),
                version: "1.0.0".to_string(),
                source: Some(source.to_string()),
            },
        );
        lockfile
            .write_all(&project.path().join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
            ("HOME", Some(home.path().as_os_str().to_os_string())),
            ("USERPROFILE", Some(home.path().as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", Some(std::ffi::OsString::from("file"))),
            ("LPM_FORCE_FILE_AUTH", Some(std::ffi::OsString::from("1"))),
            ("LPM_FORCE_FILE_VAULT", Some(std::ffi::OsString::from("1"))),
            (
                "LPM_DISABLE_HOST_CLI_AUTH",
                Some(std::ffi::OsString::from("1")),
            ),
            (
                "LPM_OSV_URL",
                Some(std::ffi::OsString::from(format!(
                    "http://{addr}/v1/querybatch"
                ))),
            ),
        ]);

        let store_lock = lpm_common::LpmRoot::from_env().unwrap().store_lock();
        let client = RegistryClient::new();
        let exclusive_started = std::sync::Arc::new(std::sync::Barrier::new(2));
        let exclusive_acquired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));

        let waiter = lpm_common::with_shared_lock_async_readonly_fallback(
            store_lock.clone(),
            async {
                let waiter_lock = store_lock.clone();
                let barrier = std::sync::Arc::clone(&exclusive_started);
                let acquired = std::sync::Arc::clone(&exclusive_acquired);
                let waiter = std::thread::spawn(move || {
                    barrier.wait();
                    let _ = lpm_common::with_exclusive_lock(waiter_lock, || {
                        acquired.store(true, std::sync::atomic::Ordering::SeqCst);
                        Ok(())
                    });
                });
                exclusive_started.wait();
                // Give the OS thread a moment to queue on the exclusive flock.
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                assert!(
                    !exclusive_acquired.load(std::sync::atomic::Ordering::SeqCst),
                    "exclusive waiter must stay blocked while outer shared lock is held"
                );

                let scan = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    run_scan_with_preloaded(
                        RegistryAccess::Project(&client),
                        project.path(),
                        lpm_store::StoreVersion::V2,
                        true,
                        None,
                        None,
                        None,
                        false,
                    ),
                )
                .await
                .expect("run_scan_with_preloaded must reuse the held shared store lock without deadlocking behind a queued exclusive waiter")
                .unwrap();
                assert_eq!(scan.discovery.packages.len(), 1);
                assert_eq!(
                    scan.discovery.packages[0].scan_mode,
                    ScanMode::RegistryAndStore
                );
                assert_eq!(scan.osv_degraded_reason, None);
                Ok::<_, LpmError>(waiter)
            },
        )
        .await
        .unwrap();

        waiter.join().unwrap();
        assert!(exclusive_acquired.load(std::sync::atomic::Ordering::SeqCst));
        server.abort();
    }
}
