use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

use futures::StreamExt;
use lpm_common::LpmError;
use lpm_registry::{AttestationRef, RegistryClient, RegistrySignature, RouteTable};

use super::manifest::enforce_registry_signature_policy;
use super::package::InstallPackage;
use super::policy_extensions::{load_policy_extension_configs, run_policy_extensions};
use super::timing::registry_signature_verification_enabled;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaterializationCommand {
    Add,
    Fetch,
    Download,
}

#[derive(Clone, Debug)]
pub struct MaterializationPolicyPackage {
    pub name: String,
    pub version: String,
    pub source: String,
    pub resolved_url: Option<String>,
    pub integrity: Option<String>,
    pub registry_signatures: Vec<RegistrySignature>,
    pub attestations: Option<AttestationRef>,
    pub published_at: Option<String>,
    pub expected_modified: Option<String>,
    pub is_lpm: bool,
    pub is_direct: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct MaterializationPolicyOptions {
    pub command: MaterializationCommand,
    pub json_output: bool,
    pub enforce_release_age: bool,
}

#[derive(Default, Debug)]
pub struct MaterializationPolicyReport {
    pub warnings: Vec<String>,
    pub warning_details: Vec<serde_json::Value>,
}

pub fn registry_source_for_route(
    route_table: &RouteTable,
    client: &RegistryClient,
    route_name: &str,
) -> String {
    let url = lpm_registry::registry_source_url_for(route_name, route_table, client);
    format!("registry+{}", url.trim_end_matches('/'))
}

fn synthetic_install_package(pkg: &MaterializationPolicyPackage) -> InstallPackage {
    InstallPackage {
        instance_id: None,
        dependency_targets: HashMap::new(),
        peer_targets: HashMap::new(),
        name: pkg.name.clone(),
        version: pkg.version.clone(),
        source: pkg.source.clone(),
        dependencies: Vec::new(),
        aliases: HashMap::new(),
        root_link_names: None,
        is_direct: pkg.is_direct,
        is_lpm: pkg.is_lpm,
        optional_dependencies: None,
        peers: Vec::new(),
        integrity: pkg.integrity.clone(),
        unpacked_size: None,
        registry_signatures: pkg.registry_signatures.clone(),
        registry_published_at: pkg.published_at.clone(),
        registry_publish_time_old_by_modified: false,
        packument_modified: None,
        platform: None,
        node_engine: None,
        optional: false,
        tarball_url: pkg.resolved_url.clone(),
        metadata_checked_for_tarball: false,
        manifest_fingerprint: None,
    }
}

pub fn enforce_materialization_policies<'a>(
    client: Arc<RegistryClient>,
    route_table: &'a RouteTable,
    project_dir: &'a Path,
    packages: &'a [MaterializationPolicyPackage],
    options: MaterializationPolicyOptions,
) -> lpm_common::LocalBoxFuture<'a, Result<MaterializationPolicyReport, LpmError>> {
    Box::pin(enforce_materialization_policies_impl(
        client,
        route_table,
        project_dir,
        packages,
        options,
    ))
}

async fn enforce_materialization_policies_impl(
    client: Arc<RegistryClient>,
    route_table: &RouteTable,
    project_dir: &Path,
    packages: &[MaterializationPolicyPackage],
    options: MaterializationPolicyOptions,
) -> Result<MaterializationPolicyReport, LpmError> {
    let mut report = MaterializationPolicyReport::default();
    if packages.is_empty() {
        return Ok(report);
    }

    let global_config = lpm_cli_config::GlobalConfig::load_checked()?;
    let effective_posture = crate::security_approval::load_effective_authorized_posture()?;
    if let Some(policy) = effective_posture.managed_policy.as_ref() {
        crate::security_approval::emit_managed_policy_warnings_once(policy, options.json_output);
    }

    let mut synthetic_packages: Vec<InstallPackage> =
        packages.iter().map(synthetic_install_package).collect();

    let policy_extension_configs = load_policy_extension_configs(&global_config)?;
    if !policy_extension_configs.is_empty() {
        for pkg in packages {
            if let Some(url) = pkg.source.strip_prefix("tarball+")
                && (url.starts_with("http://") || url.starts_with("https://"))
            {
                let origin = lpm_common::safe_url_origin(url);
                return Err(LpmError::InstallPolicy(format!(
                    "policy extensions do not support remote tarball URL dependency `{}` ({origin}) because package identity requires downloading the tarball before policy evaluation",
                    pkg.name
                )));
            }
        }
        run_policy_extensions(
            &policy_extension_configs,
            project_dir,
            &synthetic_packages,
            options.json_output,
        )
        .await?;
    }

    if registry_signature_verification_enabled(&global_config) {
        enforce_registry_signature_policy(
            Arc::clone(&client),
            route_table,
            &mut synthetic_packages,
            options.json_output,
            true,
            None,
        )
        .await?;
    }

    let trust_cfg = crate::trust_policy_config::resolve_runtime_trust_policy_config_with_effective(
        &effective_posture,
        &global_config,
        project_dir,
        options.json_output,
    )?;
    let trust_policy = lpm_resolver::ResolverPolicy::new(0, trust_cfg.mode)
        .with_trust_policy_excludes(trust_cfg.excludes)
        .with_trust_policy_ignore_after_secs(trust_cfg.ignore_after_secs, None);

    let (sigstore_warnings, sigstore_details) = enforce_sigstore_on_materialization_packages(
        &client,
        route_table,
        &global_config,
        project_dir,
        packages,
        &trust_policy,
        options.json_output,
    )
    .await?;
    report.warnings.extend(sigstore_warnings);
    report.warning_details.extend(sigstore_details);

    if trust_cfg.mode.is_no_downgrade() {
        let candidates: Vec<crate::trust_policy_config::TrustPolicyCandidate> = packages
            .iter()
            .map(|p| crate::trust_policy_config::TrustPolicyCandidate {
                name: p.name.clone(),
                version: p.version.clone(),
                source: p.source.clone(),
                published_at: p.published_at.clone(),
                is_lpm: p.is_lpm,
            })
            .collect();
        crate::trust_policy_config::enforce_trust_policy_on_candidates(
            Arc::clone(&client),
            route_table,
            &candidates,
            &trust_policy,
            false,
        )
        .await?;
    }

    if options.enforce_release_age {
        let (age_warnings, age_details) = enforce_release_age_on_materialization_packages(
            &client,
            route_table,
            &global_config,
            project_dir,
            packages,
            options,
        )
        .await?;
        report.warnings.extend(age_warnings);
        report.warning_details.extend(age_details);
    }

    Ok(report)
}

async fn enforce_sigstore_on_materialization_packages(
    client: &RegistryClient,
    route_table: &RouteTable,
    global_config: &lpm_cli_config::GlobalConfig,
    project_dir: &Path,
    packages: &[MaterializationPolicyPackage],
    trust_policy: &lpm_resolver::ResolverPolicy,
    json_output: bool,
) -> Result<(Vec<String>, Vec<serde_json::Value>), LpmError> {
    let verify_policy = crate::provenance_fetch::VerifyPolicy::resolve_no_cli_with(|| {
        global_config.get_sigstore_verify()
    });
    let (_resolved_mode, runtime_source) = lpm_common::EnforceMode::resolve_from_chain(
        std::env::var("LPM_PROVENANCE_ENFORCE").ok().as_deref(),
        || global_config.get_sigstore_verify(),
    );
    crate::security_approval::ensure_runtime_sigstore_posture(
        project_dir,
        json_output,
        verify_policy.enforce,
        runtime_source,
    )?;

    if matches!(verify_policy.enforce, lpm_common::EnforceMode::Off) {
        return Ok((Vec::new(), Vec::new()));
    }

    let verification_scope = crate::provenance_fetch::VerificationScope::from_config(
        global_config.get_sigstore_scope().as_deref(),
    )?;
    let availability_mode = crate::provenance_fetch::AvailabilityMode::from_config(
        global_config.get_sigstore_availability().as_deref(),
    )?;
    let trusted = &super::linking::cached_security_policy(project_dir).trusted_dependencies;
    let trust_no_downgrade = trust_policy.trust_policy().is_no_downgrade();

    let mut jobs: Vec<(usize, &MaterializationPolicyPackage, String)> = Vec::new();
    let mut seen: HashSet<(String, String, String, Option<String>)> = HashSet::new();
    for (idx, pkg) in packages.iter().enumerate() {
        if !pkg.source.starts_with("registry+") {
            continue;
        }
        let pkg_trust_no_downgrade = if trust_no_downgrade {
            let canonical = lpm_resolver::CanonicalKey::from_dep_name(&pkg.name);
            if let Ok(ver) = lpm_resolver::NpmVersion::parse(&pkg.version) {
                trust_policy.trust_policy_applies_to_published_version(
                    &canonical,
                    &ver,
                    pkg.published_at.as_deref(),
                )
            } else {
                trust_policy.trust_policy_applies_to_package(&canonical)
                    && !trust_policy
                        .trust_policy_ignore_after_exempts_timestamp(pkg.published_at.as_deref())
            }
        } else {
            false
        };
        let provenance_reference = trusted.provenance_reference_for_candidate(
            &pkg.name,
            &pkg.version,
            pkg.integrity.as_deref(),
            None,
        );
        let eligible = verification_scope.verifies_all()
            || pkg_trust_no_downgrade
            || provenance_reference.is_some()
            || (availability_mode.is_strict()
                && trusted
                    .binding_for_artifact(&pkg.name, &pkg.version, pkg.integrity.as_deref(), None)
                    .is_some());
        if !eligible {
            continue;
        }
        let registry_url = lpm_registry::registry_source_url_for(&pkg.name, route_table, client);
        let dedup_key = (
            registry_url.clone(),
            pkg.name.clone(),
            pkg.version.clone(),
            pkg.integrity.clone(),
        );
        if seen.insert(dedup_key) {
            jobs.push((idx, pkg, registry_url));
        }
    }

    if jobs.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }

    let http = crate::provenance_bundle::ProvenanceHttpClient::build().map_err(|error| {
        LpmError::Network(format!("failed to build provenance HTTP client: {error}"))
    })?;
    let cache_root = lpm_common::LpmRoot::from_env()?.cache_metadata_attestations();
    let fresh_client = client
        .prefer_offline()
        .then(|| client.clone_with_config().with_prefer_offline(false));
    let metadata_client = fresh_client.as_ref().unwrap_or(client);
    const PROVENANCE_CONCURRENCY: usize = 16;

    enum JobOutcome {
        Ok,
        Absent,
        TransportDegraded,
        VerificationFailed(String),
        Error(LpmError),
    }

    let mut outcomes: Vec<(usize, &MaterializationPolicyPackage, JobOutcome)> =
        futures::stream::iter(jobs)
            .map(
                |(idx, pkg, registry_url): (usize, &MaterializationPolicyPackage, String)| {
                    let http_ref = &http;
                    let cache_root_ref = &cache_root;
                    async move {
                        let attestation_ref = match pkg.attestations.clone() {
                            Some(att) => Some(att),
                            None if pkg.is_lpm => match lpm_common::PackageName::parse(&pkg.name) {
                                Ok(pkg_name) => metadata_client
                                    .get_package_metadata(&pkg_name)
                                    .await
                                    .ok()
                                    .and_then(|meta| {
                                        meta.versions
                                            .get(&pkg.version)
                                            .and_then(|v| v.dist.as_ref())
                                            .and_then(|d| d.attestations.clone())
                                    }),
                                Err(_) => None,
                            },
                            None => {
                                let route = route_table.route_for_package(&pkg.name);
                                metadata_client
                                    .get_npm_metadata_routed(&pkg.name, route)
                                    .await
                                    .ok()
                                    .and_then(|meta| {
                                        meta.versions
                                            .get(&pkg.version)
                                            .and_then(|v| v.dist.as_ref())
                                            .and_then(|d| d.attestations.clone())
                                    })
                            }
                        };
                        let req = crate::provenance_fetch::ProvenanceFetchRequest::new(
                            &registry_url,
                            &pkg.name,
                            &pkg.version,
                            pkg.integrity.as_deref(),
                            attestation_ref.as_ref(),
                        );
                        let outcome = match crate::provenance_fetch::fetch_provenance_evidence(
                            http_ref,
                            cache_root_ref,
                            req,
                            None,
                        )
                        .await
                        {
                            Ok(crate::provenance_fetch::ProvenanceFetch::Verified(_)) => {
                                JobOutcome::Ok
                            }
                            Ok(crate::provenance_fetch::ProvenanceFetch::Absent) => {
                                JobOutcome::Absent
                            }
                            Ok(crate::provenance_fetch::ProvenanceFetch::TransportDegraded) => {
                                JobOutcome::TransportDegraded
                            }
                            Err(LpmError::ProvenanceVerification(reason)) => {
                                JobOutcome::VerificationFailed(reason)
                            }
                            Err(other) => JobOutcome::Error(other),
                        };
                        (idx, pkg, outcome)
                    }
                },
            )
            .buffer_unordered(PROVENANCE_CONCURRENCY)
            .collect()
            .await;

    outcomes.sort_by_key(|(idx, _, _)| *idx);

    let mut warnings = Vec::new();
    let mut warning_details = Vec::new();
    for (_, pkg, outcome) in outcomes {
        match outcome {
            JobOutcome::Ok => {}
            JobOutcome::Absent => {
                availability_mode.require(
                    &lpm_common::ProvenanceStatus::Absent,
                    &pkg.name,
                    &pkg.version,
                )?;
            }
            JobOutcome::TransportDegraded => {
                availability_mode.require(
                    &lpm_common::ProvenanceStatus::TransportDegraded,
                    &pkg.name,
                    &pkg.version,
                )?;
            }
            JobOutcome::VerificationFailed(reason) => match verify_policy.enforce {
                lpm_common::EnforceMode::Deny => {
                    return Err(LpmError::ProvenanceVerification(reason));
                }
                lpm_common::EnforceMode::Warn => {
                    let message = format!(
                        "{}@{}: Sigstore provenance verification failed ({reason})",
                        pkg.name, pkg.version,
                    );
                    if !json_output {
                        crate::output::warn(&format!(
                            "{}@{}: Sigstore provenance verification failed ({})",
                            lpm_common::sanitize_terminal_inline(&pkg.name),
                            lpm_common::sanitize_terminal_inline(&pkg.version),
                            lpm_common::sanitize_terminal_inline(&reason),
                        ));
                    }
                    warnings.push(message.clone());
                    warning_details.push(serde_json::json!({
                        "code": "sigstore_provenance_warning",
                        "package": pkg.name,
                        "version": pkg.version,
                        "reason": reason,
                        "message": message,
                    }));
                }
                lpm_common::EnforceMode::Off => {}
            },
            JobOutcome::Error(err) => return Err(err),
        }
    }

    Ok((warnings, warning_details))
}

async fn enforce_release_age_on_materialization_packages(
    client: &RegistryClient,
    route_table: &RouteTable,
    global_config: &lpm_cli_config::GlobalConfig,
    project_dir: &Path,
    packages: &[MaterializationPolicyPackage],
    options: MaterializationPolicyOptions,
) -> Result<(Vec<String>, Vec<serde_json::Value>), LpmError> {
    let age_cfg = if options.command == MaterializationCommand::Fetch {
        crate::release_age_config::ReleaseAgeResolver::resolve_config_for_locked_versions(
            global_config,
            None,
            project_dir,
            None,
            &[],
            options.json_output,
        )?
    } else {
        crate::release_age_config::ReleaseAgeResolver::resolve_config_with_context(
            global_config,
            None,
            project_dir,
            None,
            &[],
            options.json_output,
        )?
    };
    if age_cfg.minimum_release_age_secs == 0 || !age_cfg.release_age_strict {
        return Ok((Vec::new(), Vec::new()));
    }
    if options.command == MaterializationCommand::Fetch && !age_cfg.checks_locked_versions {
        return Ok((Vec::new(), Vec::new()));
    }
    let excludes = crate::release_age_config::parse_release_age_exclusions(
        "resolved minimum-release-age exclusions",
        &age_cfg.minimum_release_age_exclude,
    )?;
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    let resolver_policy = lpm_resolver::ResolverPolicy::new(
        age_cfg.minimum_release_age_secs,
        lpm_resolver::TrustPolicyMode::Off,
    );

    let mut applicable: Vec<&MaterializationPolicyPackage> = Vec::new();
    let mut names_needing_times: BTreeMap<String, Option<String>> = BTreeMap::new();
    for pkg in packages {
        if pkg.is_lpm || !pkg.source.starts_with("registry+") {
            continue;
        }
        if !age_cfg.minimum_release_age_policy.is_strict() && !pkg.is_direct {
            continue;
        }
        let canonical = lpm_resolver::CanonicalKey::from_dep_name(&pkg.name);
        let parsed_version = lpm_resolver::NpmVersion::parse(&pkg.version).ok();
        if excludes
            .iter()
            .any(|exclude| exclude.matches(&canonical, parsed_version.as_ref()))
        {
            continue;
        }
        if pkg
            .published_at
            .as_deref()
            .and_then(lpm_resolver::parse_npm_time_unix)
            .is_none()
        {
            names_needing_times
                .entry(pkg.name.clone())
                .or_insert_with(|| pkg.expected_modified.clone());
        }
        applicable.push(pkg);
    }

    let hydrated_times = crate::release_age_config::hydrate_missing_publish_times(
        client,
        route_table,
        &names_needing_times,
    )
    .await?;

    let mut too_new: Vec<(String, String, u64, u64)> = Vec::new();
    let mut unverifiable_by_host: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for pkg in applicable {
        let evidence = if let Some(stored) = pkg.published_at.as_deref()
            && lpm_resolver::parse_npm_time_unix(stored).is_some()
        {
            lpm_resolver::PublishTimeEvidence::Timestamp(stored.to_owned())
        } else if let Some(rt) = hydrated_times.get(&pkg.name) {
            resolver_policy.publish_time_evidence_from_release_times(
                rt,
                &pkg.version,
                pkg.expected_modified.as_deref(),
            )
        } else {
            lpm_resolver::PublishTimeEvidence::MissingTimestamp
        };

        let pub_unix = match evidence {
            lpm_resolver::PublishTimeEvidence::Timestamp(ts) => {
                match lpm_resolver::parse_npm_time_unix(&ts) {
                    Some(unix) => unix,
                    None => continue,
                }
            }
            lpm_resolver::PublishTimeEvidence::OldEnoughByModified => continue,
            lpm_resolver::PublishTimeEvidence::MissingTimestamp => {
                let registry_url =
                    lpm_registry::registry_source_url_for(&pkg.name, route_table, client);
                if let crate::release_age_config::UnverifiableReleaseAgeAction::Warn {
                    registry_host,
                } = crate::release_age_config::evaluate_unverifiable_release_age(
                    &pkg.name,
                    &pkg.version,
                    &registry_url,
                    age_cfg.minimum_release_age_policy,
                    age_cfg.managed_cooldown_active,
                    &age_cfg.allow_unverifiable_registries,
                    false,
                )? {
                    unverifiable_by_host
                        .entry(registry_host)
                        .or_default()
                        .insert(format!("{}@{}", pkg.name, pkg.version));
                }
                continue;
            }
        };

        let age_secs = u64::try_from(now_unix.saturating_sub(pub_unix)).unwrap_or(0);
        if age_secs < age_cfg.minimum_release_age_secs {
            let remaining = age_cfg.minimum_release_age_secs.saturating_sub(age_secs);
            let hours = remaining / 3600;
            let minutes = (remaining % 3600) / 60;
            too_new.push((pkg.name.clone(), pkg.version.clone(), hours, minutes));
        }
    }

    if !too_new.is_empty() {
        if !options.json_output {
            crate::output::warn(&format!(
                "{} package(s) blocked by {} ({}s):",
                too_new.len(),
                age_cfg
                    .package_manager_setting
                    .unwrap_or("minimumReleaseAge"),
                age_cfg.minimum_release_age_secs,
            ));
            for (name, version, hours, minutes) in &too_new {
                eprintln!(
                    "    {}@{} — {}h {}m remaining",
                    lpm_common::sanitize_terminal_inline(name),
                    lpm_common::sanitize_terminal_inline(version),
                    hours,
                    minutes,
                );
            }
        }
        return Err(LpmError::InstallPolicy(format!(
            "{} package(s) published too recently (minimumReleaseAge={}s). Wait until the cooldown expires or configure an approved `minimum-release-age-exclude` entry.",
            too_new.len(),
            age_cfg.minimum_release_age_secs,
        )));
    }

    Ok(
        crate::release_age_config::emit_unverifiable_release_age_warnings(
            &unverifiable_by_host,
            options.json_output,
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const AXIOS_1_14_0_INTEGRITY: &str = "sha512-3Y8yrqLSwjuzpXuZ0oIYZ/XGgLwUIBU3uLvbcpb0pidD9ctpShJd43KSlEEkVQg6DS0G9NKyzOvBfUtDKEyHvQ==";
    const AXIOS_1_14_0_BUNDLE: &[u8] = include_bytes!(
        "../../../lpm-sigstore/tests/fixtures/sigstore_bundles/20-real-npm-axios-1.14.0.json"
    );

    #[tokio::test]
    async fn materialization_sigstore_verifies_valid_attested_package_under_strict_availability_across_add_fetch_and_download()
     {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let temp = tempfile::tempdir().expect("tempdir");
        let lpm_home = temp.path().join(".lpm");
        let project_dir = temp.path().join("project");
        std::fs::create_dir_all(&lpm_home).unwrap();
        std::fs::create_dir_all(&project_dir).unwrap();
        std::fs::write(
            project_dir.join("package.json"),
            r#"{"name":"sigstore-mat-test","version":"1.0.0"}"#,
        )
        .unwrap();

        let _env = crate::test_env::ScopedEnv::set([
            ("HOME", temp.path().as_os_str().to_owned()),
            ("LPM_HOME", lpm_home.as_os_str().to_owned()),
        ]);

        let server = MockServer::start().await;
        let att_path = "/-/npm/v1/attestations/axios@1.14.0";
        let att_url = format!("{}{att_path}", server.uri());
        Mock::given(method("GET"))
            .and(path(att_path))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(AXIOS_1_14_0_BUNDLE))
            .mount(&server)
            .await;

        let metadata = serde_json::json!({
            "name": "axios",
            "dist-tags": { "latest": "1.14.0" },
            "versions": {
                "1.14.0": {
                    "name": "axios",
                    "version": "1.14.0",
                    "dist": {
                        "tarball": format!("{}/axios/-/axios-1.14.0.tgz", server.uri()),
                        "integrity": AXIOS_1_14_0_INTEGRITY,
                        "attestations": {
                            "url": att_url,
                            "provenance": { "predicateType": "https://slsa.dev/provenance/v1" }
                        }
                    }
                }
            }
        });
        Mock::given(method("GET"))
            .and(path("/axios"))
            .respond_with(ResponseTemplate::new(200).set_body_json(metadata))
            .mount(&server)
            .await;

        let global_config = lpm_cli_config::GlobalConfig::from_value(
            toml::from_str(
                "[sigstore]\nverify = \"deny\"\nscope = \"all\"\navailability = \"strict\"\n",
            )
            .expect("parse strict sigstore toml"),
        )
        .expect("parse strict sigstore config");
        let client = RegistryClient::new()
            .with_base_url(server.uri())
            .with_npm_registry_url(server.uri());
        let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
        let source = format!("registry+{}", server.uri());

        let direct_pkg = MaterializationPolicyPackage {
            name: "axios".to_string(),
            version: "1.14.0".to_string(),
            source: source.clone(),
            is_lpm: false,
            is_direct: true,
            integrity: Some(AXIOS_1_14_0_INTEGRITY.to_string()),
            resolved_url: Some(format!("{}/axios/-/axios-1.14.0.tgz", server.uri())),
            registry_signatures: Vec::new(),
            attestations: Some(AttestationRef {
                url: Some(att_url),
                provenance: None,
            }),
            published_at: Some("2025-01-01T00:00:00.000Z".to_string()),
            expected_modified: None,
        };
        let fetch_pkg_without_inline_attestation = MaterializationPolicyPackage {
            attestations: None,
            ..direct_pkg.clone()
        };
        let default_trust_policy = lpm_resolver::ResolverPolicy::default();

        for (command, pkg) in [
            (MaterializationCommand::Add, &direct_pkg),
            (MaterializationCommand::Download, &direct_pkg),
            (
                MaterializationCommand::Fetch,
                &fetch_pkg_without_inline_attestation,
            ),
        ] {
            let (warnings, warning_details) = enforce_sigstore_on_materialization_packages(
                &client,
                &route_table,
                &global_config,
                &project_dir,
                std::slice::from_ref(pkg),
                &default_trust_policy,
                true,
            )
            .await
            .unwrap_or_else(|err| {
                panic!("valid attested axios@1.14.0 must pass for {command:?}: {err}")
            });
            assert!(warnings.is_empty());
            assert!(warning_details.is_empty());
        }

        let off_config = lpm_cli_config::GlobalConfig::from_value(
            toml::from_str(
                "[sigstore]\nverify = \"off\"\nscope = \"all\"\navailability = \"strict\"\n",
            )
            .expect("parse off sigstore toml"),
        )
        .expect("parse off sigstore config");
        let missing_att_pkg = MaterializationPolicyPackage {
            name: "unattested-pkg".to_string(),
            version: "1.0.0".to_string(),
            source,
            is_lpm: false,
            is_direct: true,
            integrity: Some("sha512-abc".to_string()),
            resolved_url: None,
            registry_signatures: Vec::new(),
            attestations: None,
            published_at: Some("2025-01-01T00:00:00.000Z".to_string()),
            expected_modified: None,
        };
        let unapproved = enforce_sigstore_on_materialization_packages(
            &client,
            &route_table,
            &off_config,
            &project_dir,
            std::slice::from_ref(&missing_att_pkg),
            &default_trust_policy,
            true,
        )
        .await
        .expect_err("unapproved verify=off must require security approval");
        assert_eq!(
            unapproved.error_code(),
            "security_approval_required",
            "expected security_approval_required for unapproved verify=off, got: {unapproved}"
        );

        let strict_approved_only = lpm_cli_config::GlobalConfig::from_value(
            toml::from_str(
                "[sigstore]\nverify = \"deny\"\nscope = \"approved\"\navailability = \"strict\"\n",
            )
            .expect("parse strict approved config"),
        )
        .expect("parse strict approved GlobalConfig");
        let no_downgrade_trust =
            lpm_resolver::ResolverPolicy::new(0, lpm_resolver::TrustPolicyMode::NoDowngrade);
        let trust_eligible_err = enforce_sigstore_on_materialization_packages(
            &client,
            &route_table,
            &strict_approved_only,
            &project_dir,
            std::slice::from_ref(&missing_att_pkg),
            &no_downgrade_trust,
            true,
        )
        .await
        .expect_err("trust-policy no-downgrade + availability=strict must require attestation under scope=approved");
        assert_eq!(
            trust_eligible_err.error_code(),
            "provenance_unavailable",
            "unexpected error for trust-policy eligible missing attestation: {trust_eligible_err}"
        );

        let now_2026 = lpm_resolver::parse_npm_time_unix("2026-01-15T00:00:00.000Z").unwrap();
        let ignore_after_trust =
            lpm_resolver::ResolverPolicy::new(0, lpm_resolver::TrustPolicyMode::NoDowngrade)
                .with_trust_policy_ignore_after_secs(Some(30 * 86_400), Some(now_2026));
        let (exempt_warnings, exempt_details) = enforce_sigstore_on_materialization_packages(
            &client,
            &route_table,
            &strict_approved_only,
            &project_dir,
            std::slice::from_ref(&missing_att_pkg),
            &ignore_after_trust,
            true,
        )
        .await
        .expect("package older than trust-policy-ignore-after must be exempt from provenance_unavailable under scope=approved");
        assert!(exempt_warnings.is_empty());
        assert!(exempt_details.is_empty());
    }
}
