use futures::StreamExt;
use lpm_cli_config::GlobalConfig;
use lpm_common::{LpmError, ResolutionErrorContext, ResolutionFailureKind};
use lpm_resolver::{
    CanonicalKey, NpmVersion, ResolverPolicy, TrustPolicyExclusion, TrustPolicyMode,
};
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

pub use lpm_cli_config::trust_policy_config::{
    DEFAULT_TRUST_POLICY, TRUST_POLICY_EXCLUDE_KEY, TRUST_POLICY_IGNORE_AFTER_KEY,
    TRUST_POLICY_KEY, TrustPolicyRequestSource, format_trust_policy_ignore_after,
    parse_trust_policy_ignore_after, read_trust_policy_excludes_strings,
    read_trust_policy_ignore_after_secs, trust_policy_ignore_after_loosens,
    trust_policy_ignore_after_request, trust_policy_request,
};

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ResolvedTrustPolicyConfig {
    pub mode: TrustPolicyMode,
    pub excludes: Vec<TrustPolicyExclusion>,
    pub ignore_after_secs: Option<u64>,
    pub used_unlock: bool,
}

#[derive(Clone, Debug)]
pub struct TrustPolicyCandidate {
    pub name: String,
    pub version: String,
    pub source: String,
    pub published_at: Option<String>,
    pub is_lpm: bool,
}

impl TrustPolicyCandidate {
    pub fn registry(
        name: impl Into<String>,
        version: impl Into<String>,
        source: impl Into<String>,
        published_at: Option<String>,
    ) -> Self {
        let name = name.into();
        let is_lpm = lpm_common::package_name::is_lpm_package(&name);
        Self {
            name,
            version: version.into(),
            source: source.into(),
            published_at,
            is_lpm,
        }
    }
}

pub fn trust_policy_blocked_error(name: &str, version: &str, reason: &str) -> LpmError {
    LpmError::Resolution(Box::new(ResolutionErrorContext {
        package: name.to_string(),
        requested: version.to_string(),
        dependency: name.to_string(),
        required_by: None,
        kind: ResolutionFailureKind::PolicyBlocked,
        reason: format!("{version} blocked by trust-policy no-downgrade: {reason}"),
        available_versions: None,
        newest_version: None,
        derivation: None,
    }))
}

pub fn check_single_metadata_trust_policy(
    metadata: &lpm_registry::PackageMetadata,
    version: &str,
    policy: &ResolverPolicy,
) -> Result<(), LpmError> {
    if let Some(reason) =
        lpm_resolver::check_package_metadata_trust_downgrade(metadata, version, policy)
    {
        return Err(trust_policy_blocked_error(&metadata.name, version, &reason));
    }
    Ok(())
}

fn candidate_subject_to_trust_policy(
    candidate: &TrustPolicyCandidate,
    policy: &ResolverPolicy,
) -> bool {
    if !policy.trust_policy().is_no_downgrade()
        || candidate.is_lpm
        || !candidate.source.starts_with("registry+")
    {
        return false;
    }
    if !policy.has_trust_policy_excludes() {
        return true;
    }
    let canonical = CanonicalKey::from_dep_name(&candidate.name);
    if let Ok(version) = NpmVersion::parse(&candidate.version) {
        return !policy.trust_policy_version_excluded(&canonical, &version);
    }
    policy.trust_policy_applies_to_package(&canonical)
}

/// Enforces `trust-policy = "no-downgrade"` against full registry packuments
/// for pre-resolved registry packages (such as `lpm.lock` installs, `lpm ci`,
/// and `lpm fetch`).
pub fn enforce_trust_policy_on_candidates<'a>(
    client: Arc<lpm_registry::RegistryClient>,
    route_table: &'a lpm_registry::RouteTable,
    candidates: &'a [TrustPolicyCandidate],
    policy: &'a ResolverPolicy,
    offline: bool,
) -> lpm_common::BoxFuture<'a, Result<(), LpmError>> {
    Box::pin(async move {
        if !policy.trust_policy().is_no_downgrade() || candidates.is_empty() {
            return Ok(());
        }

        let mut by_package: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut seen_pairs: HashSet<(String, String)> = HashSet::new();
        for candidate in candidates {
            if !candidate_subject_to_trust_policy(candidate, policy) {
                continue;
            }
            if seen_pairs.insert((candidate.name.clone(), candidate.version.clone())) {
                by_package
                    .entry(candidate.name.clone())
                    .or_default()
                    .push(candidate.version.clone());
            }
        }
        if by_package.is_empty() {
            return Ok(());
        }

        const TRUST_POLICY_FETCH_CONCURRENCY: usize = 16;
        let route_table = route_table.clone();
        let policy_owned = policy.clone();

        if offline {
            let results: Vec<(String, Result<bool, LpmError>)> = futures::stream::iter(by_package)
                .map(|(name, versions)| {
                    let client = Arc::clone(&client);
                    let route = route_table.route_for_package(&name);
                    let policy = policy_owned.clone();
                    async move {
                        let Some(metadata) =
                            client.cached_full_package_metadata(&name, &route).await
                        else {
                            return (name, Ok(false));
                        };
                        if let Some((version, reason)) =
                            lpm_resolver::check_package_metadata_versions_trust_downgrade(
                                &metadata, &versions, &policy,
                            )
                        {
                            return (
                                name,
                                Err(trust_policy_blocked_error(&metadata.name, version, &reason)),
                            );
                        }
                        (name, Ok(true))
                    }
                })
                .buffer_unordered(TRUST_POLICY_FETCH_CONCURRENCY)
                .collect()
                .await;

            let mut uncached: Vec<String> = Vec::new();
            for (name, outcome) in results {
                if !outcome? {
                    uncached.push(name);
                }
            }
            if !uncached.is_empty() {
                uncached.sort();
                let sample = uncached.into_iter().take(5).collect::<Vec<_>>().join(", ");
                return Err(LpmError::InstallPolicy(format!(
                    "trust-policy no-downgrade cannot verify locked package(s) offline without cached registry metadata ({sample}); run online or configure an approved exclusion"
                )));
            }
            return Ok(());
        }

        let results: Vec<Result<(), LpmError>> = futures::stream::iter(by_package)
            .map(|(name, versions)| {
                let client = Arc::clone(&client);
                let route = route_table.route_for_package(&name);
                let policy = policy_owned.clone();
                async move {
                    let metadata = client.get_npm_metadata_routed_full(&name, route).await?;
                    if let Some((version, reason)) =
                        lpm_resolver::check_package_metadata_versions_trust_downgrade(
                            &metadata, &versions, &policy,
                        )
                    {
                        return Err(trust_policy_blocked_error(&metadata.name, version, &reason));
                    }
                    Ok(())
                }
            })
            .buffer_unordered(TRUST_POLICY_FETCH_CONCURRENCY)
            .collect()
            .await;

        for result in results {
            result?;
        }
        Ok(())
    })
}

pub fn read_trust_policy_excludes(
    config: &GlobalConfig,
) -> Result<(Vec<String>, Vec<TrustPolicyExclusion>), LpmError> {
    let strings = read_trust_policy_excludes_strings(config)?;
    let parsed = strings
        .iter()
        .map(|raw| {
            raw.parse::<TrustPolicyExclusion>().map_err(|reason| {
                LpmError::Config(format!(
                    "invalid `{TRUST_POLICY_EXCLUDE_KEY}` selector '{raw}': {reason}"
                ))
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok((strings, parsed))
}

pub type ReadonlyUnlockCache =
    std::cell::OnceCell<Result<crate::security_approval::ReadonlyUnlockSnapshot, String>>;

fn cached_unlock_covers(
    unlocks_cache: &ReadonlyUnlockCache,
    scope: crate::security_approval::ApprovalScope,
    project_dir: Option<&std::path::Path>,
    min_release_age_secs: Option<u64>,
    packages: &[String],
) -> Result<bool, LpmError> {
    let loaded = unlocks_cache.get_or_init(|| {
        crate::security_approval::load_active_unlocks_readonly().map_err(|err| err.to_string())
    });
    match loaded {
        Ok(snapshot) => Ok(snapshot.has_active_project_unlock(
            scope,
            project_dir,
            min_release_age_secs,
            packages,
        )),
        Err(message) => Err(LpmError::SecurityApprovalStore(message.clone())),
    }
}

pub fn resolve_trust_policy_config_readonly_with_effective(
    effective: &crate::security_approval::EffectiveAuthorizedPosture,
    config: &GlobalConfig,
    project_dir: Option<&std::path::Path>,
) -> Result<ResolvedTrustPolicyConfig, LpmError> {
    let unlocks_cache = ReadonlyUnlockCache::new();
    resolve_trust_policy_config_readonly_with_effective_and_unlocks(
        effective,
        config,
        project_dir,
        &unlocks_cache,
    )
}

pub fn resolve_trust_policy_config_readonly_with_effective_and_unlocks(
    effective: &crate::security_approval::EffectiveAuthorizedPosture,
    config: &GlobalConfig,
    project_dir: Option<&std::path::Path>,
    unlocks_cache: &ReadonlyUnlockCache,
) -> Result<ResolvedTrustPolicyConfig, LpmError> {
    let mut used_unlock = false;
    let request = trust_policy_request(config)?;
    let approved_mode = effective.posture.trust_policy();
    let mode = match request.source {
        TrustPolicyRequestSource::Default => approved_mode,
        TrustPolicyRequestSource::Config if !request.mode.loosens(approved_mode) => request.mode,
        TrustPolicyRequestSource::Config => {
            if let Some(err) = crate::security_approval::managed_policy_blocks_scope(
                effective,
                crate::security_approval::ApprovalScope::TrustPolicyDisable,
            ) {
                return Err(err);
            }
            if cached_unlock_covers(
                unlocks_cache,
                crate::security_approval::ApprovalScope::TrustPolicyDisable,
                project_dir,
                None,
                &[],
            )? {
                used_unlock = true;
                request.mode
            } else {
                return Err(LpmError::Config(
                    "trust-policy weakening requires approval".into(),
                ));
            }
        }
    };
    if !mode.is_no_downgrade() {
        return Ok(ResolvedTrustPolicyConfig {
            mode,
            excludes: Vec::new(),
            ignore_after_secs: None,
            used_unlock,
        });
    }
    let ignore_after_req = trust_policy_ignore_after_request(config)?;
    let approved_ignore = effective.posture.trust_policy_ignore_after_secs();
    let requested_ignore = ignore_after_req.secs.filter(|&v| v > 0);
    let ignore_after_secs = match ignore_after_req.source {
        TrustPolicyRequestSource::Default => approved_ignore,
        TrustPolicyRequestSource::Config
            if !trust_policy_ignore_after_loosens(requested_ignore, approved_ignore) =>
        {
            requested_ignore
        }
        TrustPolicyRequestSource::Config => {
            if effective.sources.trust_policy_ignore_after_secs
                == crate::security_approval::PostureSourceKind::ManagedPolicy
            {
                return Err(LpmError::Config(
                    "trust-policy-ignore-after weakening is blocked by managed policy".into(),
                ));
            }
            if let Some(err) = crate::security_approval::managed_policy_blocks_scope(
                effective,
                crate::security_approval::ApprovalScope::TrustPolicyDisable,
            ) {
                return Err(err);
            }
            if cached_unlock_covers(
                unlocks_cache,
                crate::security_approval::ApprovalScope::TrustPolicyDisable,
                project_dir,
                None,
                &[],
            )? {
                used_unlock = true;
                requested_ignore
            } else {
                return Err(LpmError::Config(
                    "trust-policy-ignore-after weakening requires approval".into(),
                ));
            }
        }
    };
    let (configured_excludes, excludes) = read_trust_policy_excludes(config)?;
    if !configured_excludes.is_empty() {
        let approved_set: std::collections::HashSet<&str> = effective
            .posture
            .trust_policy_exclude
            .iter()
            .map(String::as_str)
            .collect();
        let unapproved: Vec<String> = configured_excludes
            .iter()
            .filter(|selector| !approved_set.contains(selector.as_str()))
            .cloned()
            .collect();
        if !unapproved.is_empty() {
            if let Some(err) = crate::security_approval::managed_policy_blocks_scope(
                effective,
                crate::security_approval::ApprovalScope::TrustPolicyDisable,
            ) {
                return Err(err);
            }
            if !cached_unlock_covers(
                unlocks_cache,
                crate::security_approval::ApprovalScope::TrustPolicyDisable,
                project_dir,
                None,
                &unapproved,
            )? {
                return Err(LpmError::Config(
                    "unapproved trust-policy-exclude requires approval".into(),
                ));
            }
            used_unlock = true;
        }
    }
    Ok(ResolvedTrustPolicyConfig {
        mode,
        excludes,
        ignore_after_secs,
        used_unlock,
    })
}

pub fn resolve_runtime_trust_policy_config_with_effective(
    effective: &crate::security_approval::EffectiveAuthorizedPosture,
    config: &GlobalConfig,
    project_dir: &std::path::Path,
    json_output: bool,
) -> Result<ResolvedTrustPolicyConfig, LpmError> {
    let mut used_unlock = false;
    let request = trust_policy_request(config)?;
    let approved_mode = effective.posture.trust_policy();
    let mode = crate::security_approval::resolve_runtime_trust_policy_with_effective(
        effective,
        project_dir,
        json_output,
        request,
    )?;
    if request.source == TrustPolicyRequestSource::Config && request.mode.loosens(approved_mode) {
        used_unlock = true;
    }
    if !mode.is_no_downgrade() {
        return Ok(ResolvedTrustPolicyConfig {
            mode,
            excludes: Vec::new(),
            ignore_after_secs: None,
            used_unlock,
        });
    }
    let ignore_after_req = trust_policy_ignore_after_request(config)?;
    let approved_ignore = effective.posture.trust_policy_ignore_after_secs();
    let ignore_after_secs =
        crate::security_approval::resolve_runtime_trust_policy_ignore_after_with_effective(
            effective,
            project_dir,
            json_output,
            ignore_after_req,
        )?;
    if ignore_after_req.source == TrustPolicyRequestSource::Config
        && trust_policy_ignore_after_loosens(
            ignore_after_req.secs.filter(|&v| v > 0),
            approved_ignore,
        )
    {
        used_unlock = true;
    }
    let (configured_excludes, excludes) = read_trust_policy_excludes(config)?;
    crate::security_approval::ensure_runtime_trust_policy_excludes_authorized_with_effective(
        effective,
        project_dir,
        json_output,
        &configured_excludes,
    )?;
    if !configured_excludes.is_empty() {
        let approved_set: std::collections::HashSet<&str> = effective
            .posture
            .trust_policy_exclude
            .iter()
            .map(String::as_str)
            .collect();
        if configured_excludes
            .iter()
            .any(|selector| !approved_set.contains(selector.as_str()))
        {
            used_unlock = true;
        }
    }
    Ok(ResolvedTrustPolicyConfig {
        mode,
        excludes,
        ignore_after_secs,
        used_unlock,
    })
}

pub fn authorize_runtime_trust_policy_config_with_effective(
    effective: &crate::security_approval::EffectiveAuthorizedPosture,
    config: &GlobalConfig,
    project_dir: &std::path::Path,
    json_output: bool,
) -> Result<(), LpmError> {
    let request = trust_policy_request(config)?;
    let mode = crate::security_approval::resolve_runtime_trust_policy_with_effective(
        effective,
        project_dir,
        json_output,
        request,
    )?;
    if !mode.is_no_downgrade() {
        return Ok(());
    }
    let ignore_after_req = trust_policy_ignore_after_request(config)?;
    crate::security_approval::resolve_runtime_trust_policy_ignore_after_with_effective(
        effective,
        project_dir,
        json_output,
        ignore_after_req,
    )?;
    let configured_excludes = read_trust_policy_excludes_strings(config)?;
    crate::security_approval::ensure_runtime_trust_policy_excludes_authorized_with_effective(
        effective,
        project_dir,
        json_output,
        &configured_excludes,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(contents: &str) -> GlobalConfig {
        let value: toml::Value = toml::from_str(contents).unwrap();
        GlobalConfig::from_table(value.as_table().unwrap().clone())
    }

    #[test]
    fn trust_policy_defaults_to_off_when_absent() {
        let request = trust_policy_request(&GlobalConfig::empty()).unwrap();
        assert_eq!(request.mode, TrustPolicyMode::Off);
        assert_eq!(request.source, TrustPolicyRequestSource::Default);
    }

    #[test]
    fn trust_policy_reads_explicit_config_mode() {
        let request = trust_policy_request(&config("trust-policy = \"no-downgrade\"")).unwrap();
        assert_eq!(request.mode, TrustPolicyMode::NoDowngrade);
        assert_eq!(request.source, TrustPolicyRequestSource::Config);
    }

    #[test]
    fn trust_policy_rejects_invalid_config_value() {
        let error = trust_policy_request(&config("trust-policy = \"strict\"")).unwrap_err();
        assert!(error.to_string().contains("off or no-downgrade"));
    }

    #[test]
    fn ignore_after_parser_handles_units_off_and_rejects_bad_inputs() {
        assert_eq!(parse_trust_policy_ignore_after("off").unwrap(), None);
        assert_eq!(parse_trust_policy_ignore_after("none").unwrap(), None);
        assert_eq!(parse_trust_policy_ignore_after("0").unwrap(), None);
        assert_eq!(parse_trust_policy_ignore_after("30m").unwrap(), Some(1_800));
        assert_eq!(parse_trust_policy_ignore_after("2h").unwrap(), Some(7_200));
        assert_eq!(
            parse_trust_policy_ignore_after("30d").unwrap(),
            Some(30 * 86_400)
        );
        assert_eq!(
            parse_trust_policy_ignore_after("2w").unwrap(),
            Some(14 * 86_400)
        );
        assert_eq!(
            parse_trust_policy_ignore_after("1y").unwrap(),
            Some(365 * 86_400)
        );
        assert_eq!(parse_trust_policy_ignore_after("120").unwrap(), Some(120));
        assert_eq!(parse_trust_policy_ignore_after("90s").unwrap(), Some(90));
        assert_eq!(parse_trust_policy_ignore_after("0s").unwrap(), None);
        assert!(parse_trust_policy_ignore_after("").is_err());
        assert!(parse_trust_policy_ignore_after(" 30d").is_err());
        assert!(parse_trust_policy_ignore_after("-1d").is_err());
        assert!(parse_trust_policy_ignore_after("30x").is_err());
        assert!(parse_trust_policy_ignore_after("9223372036854775808").is_err());
        assert!(parse_trust_policy_ignore_after("999999999999y").is_err());
    }

    #[test]
    fn ignore_after_format_round_trips_through_parser() {
        for value in [
            None,
            Some(90),
            Some(1_800),
            Some(7_200),
            Some(86_400),
            Some(14 * 86_400),
            Some(365 * 86_400),
        ] {
            let formatted = format_trust_policy_ignore_after(value);
            assert_eq!(
                parse_trust_policy_ignore_after(&formatted).unwrap(),
                value,
                "formatted value {formatted:?} must round-trip"
            );
        }
    }

    #[test]
    fn ignore_after_monotonicity_treats_none_as_strictest_and_shorter_as_looser() {
        assert!(trust_policy_ignore_after_loosens(Some(86_400), None));
        assert!(trust_policy_ignore_after_loosens(
            Some(30 * 86_400),
            Some(180 * 86_400)
        ));
        assert!(!trust_policy_ignore_after_loosens(None, None));
        assert!(!trust_policy_ignore_after_loosens(None, Some(86_400)));
        assert!(!trust_policy_ignore_after_loosens(
            Some(180 * 86_400),
            Some(30 * 86_400)
        ));
        assert!(!trust_policy_ignore_after_loosens(
            Some(86_400),
            Some(86_400)
        ));
    }

    #[test]
    fn read_trust_policy_excludes_rejects_ranges_and_normalizes_valid_selectors() {
        let valid = read_trust_policy_excludes_strings(&config(
            "trust-policy-exclude = [\"@org/*\", \"lodash@4.17.21\", \"lodash@4.17.21\"]",
        ))
        .unwrap();
        assert_eq!(valid, vec!["@org/*", "lodash@4.17.21"]);

        assert!(
            read_trust_policy_excludes_strings(&config("trust-policy-exclude = \"lodash\""))
                .is_err()
        );
        assert!(
            read_trust_policy_excludes_strings(&config(
                "trust-policy-exclude = [\"lodash@^4.17.0\"]"
            ))
            .is_err()
        );
    }

    #[tokio::test]
    async fn enforce_trust_policy_blocks_downgraded_locked_package_and_honors_exclusions() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", Some(std::ffi::OsString::from("file"))),
            ("LPM_NO_CACHE", None),
        ]);
        let server = MockServer::start().await;
        let registry_url = server.uri();
        let packument = serde_json::json!({
            "name": "downgraded-pkg",
            "dist-tags": { "latest": "1.1.0" },
            "time": {
                "1.0.0": "2026-01-01T00:00:00.000Z",
                "1.1.0": "2026-01-10T00:00:00.000Z"
            },
            "versions": {
                "1.0.0": {
                    "name": "downgraded-pkg",
                    "version": "1.0.0",
                    "_npmUser": {
                        "name": "GitHub Actions",
                        "trustedPublisher": { "id": "github", "oidcConfigId": "oidc:1" }
                    },
                    "dist": {
                        "tarball": format!("{registry_url}/downgraded-pkg/-/downgraded-pkg-1.0.0.tgz"),
                        "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
                    }
                },
                "1.1.0": {
                    "name": "downgraded-pkg",
                    "version": "1.1.0",
                    "_npmUser": { "name": "stolen-token" },
                    "dist": {
                        "tarball": format!("{registry_url}/downgraded-pkg/-/downgraded-pkg-1.1.0.tgz"),
                        "integrity": "sha512-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=="
                    }
                }
            }
        });
        Mock::given(method("GET"))
            .and(path("/downgraded-pkg"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&packument))
            .mount(&server)
            .await;

        let npmrc = lpm_registry::NpmrcConfig::parse(
            &format!("registry={registry_url}/\n"),
            "test-npmrc",
            &|_| None,
        );
        let route_table =
            lpm_registry::RouteTable::new(lpm_registry::RouteMode::Direct, npmrc).unwrap();
        let cache_dir = tempfile::tempdir().unwrap();
        let client = Arc::new(
            lpm_registry::RegistryClient::new()
                .with_cache_dir(Some(cache_dir.path().to_path_buf()))
                .with_base_url(&registry_url)
                .with_npm_registry_url(&registry_url),
        );

        let candidate = TrustPolicyCandidate::registry(
            "downgraded-pkg",
            "1.1.0",
            format!("registry+{registry_url}"),
            Some("2026-01-10T00:00:00.000Z".to_string()),
        );
        let policy = ResolverPolicy::new(0, TrustPolicyMode::NoDowngrade);
        let err = enforce_trust_policy_on_candidates(
            Arc::clone(&client),
            &route_table,
            std::slice::from_ref(&candidate),
            &policy,
            false,
        )
        .await
        .expect_err("downgraded locked version must be blocked");
        assert!(
            err.to_string()
                .contains("1.1.0 blocked by trust-policy no-downgrade"),
            "unexpected error: {err}"
        );

        // Excluded package version must pass.
        let excluded_policy = ResolverPolicy::new(0, TrustPolicyMode::NoDowngrade)
            .with_trust_policy_excludes(["downgraded-pkg@1.1.0".parse().unwrap()]);
        enforce_trust_policy_on_candidates(
            Arc::clone(&client),
            &route_table,
            std::slice::from_ref(&candidate),
            &excluded_policy,
            false,
        )
        .await
        .expect("excluded version must be allowed");

        // Non-downgraded version (1.0.0 with TrustedPublisher) must pass.
        let trusted_candidate = TrustPolicyCandidate::registry(
            "downgraded-pkg",
            "1.0.0",
            format!("registry+{registry_url}"),
            Some("2026-01-01T00:00:00.000Z".to_string()),
        );
        enforce_trust_policy_on_candidates(
            Arc::clone(&client),
            &route_table,
            std::slice::from_ref(&trusted_candidate),
            &policy,
            false,
        )
        .await
        .expect("trusted publisher version must pass");

        // Forged backdated lockfile timestamp must NOT exempt a downgraded version under ignore-after.
        let forged_backdated = TrustPolicyCandidate::registry(
            "downgraded-pkg",
            "1.1.0",
            format!("registry+{registry_url}"),
            Some("2020-01-01T00:00:00.000Z".to_string()),
        );
        let now_2026_01_15 = lpm_resolver::parse_npm_time_unix("2026-01-15T00:00:00.000Z").unwrap();
        let ignore_after_policy = ResolverPolicy::new(0, TrustPolicyMode::NoDowngrade)
            .with_trust_policy_ignore_after_secs(Some(30 * 86_400), Some(now_2026_01_15));
        let backdated_err = enforce_trust_policy_on_candidates(
            Arc::clone(&client),
            &route_table,
            &[forged_backdated],
            &ignore_after_policy,
            false,
        )
        .await
        .expect_err("forged backdated lockfile timestamp must be evaluated against packument time");
        assert!(
            backdated_err
                .to_string()
                .contains("1.1.0 blocked by trust-policy no-downgrade"),
            "unexpected error: {backdated_err}"
        );

        // Missing/pulled version in packument must fail closed.
        let missing_candidate = TrustPolicyCandidate::registry(
            "downgraded-pkg",
            "9.9.9",
            format!("registry+{registry_url}"),
            None,
        );
        let missing_err = enforce_trust_policy_on_candidates(
            Arc::clone(&client),
            &route_table,
            &[missing_candidate],
            &policy,
            false,
        )
        .await
        .expect_err("missing/pulled version must fail closed");
        assert!(
            missing_err
                .to_string()
                .contains("missing from registry metadata"),
            "unexpected error: {missing_err}"
        );

        // Offline check against cached packument succeeds for trusted version and blocks downgrade.
        let cache_dir = tempfile::tempdir().unwrap();
        let cached_client = Arc::new(
            lpm_registry::RegistryClient::new()
                .with_base_url(&registry_url)
                .with_npm_registry_url(&registry_url)
                .with_cache_dir(Some(cache_dir.path().to_path_buf())),
        );
        // Prime full packument cache online once.
        enforce_trust_policy_on_candidates(
            Arc::clone(&cached_client),
            &route_table,
            std::slice::from_ref(&trusted_candidate),
            &policy,
            false,
        )
        .await
        .expect("online priming must pass");
        cached_client.flush_pending_cache_writes().await;
        // Offline verification reuses the cached packument cleanly.
        enforce_trust_policy_on_candidates(
            Arc::clone(&cached_client),
            &route_table,
            std::slice::from_ref(&trusted_candidate),
            &policy,
            true,
        )
        .await
        .expect("offline check with cached packument must pass for trusted version");
        let offline_downgrade = enforce_trust_policy_on_candidates(
            cached_client,
            &route_table,
            std::slice::from_ref(&candidate),
            &policy,
            true,
        )
        .await
        .expect_err("offline check with cached packument must still block downgrade");
        assert!(
            offline_downgrade
                .to_string()
                .contains("1.1.0 blocked by trust-policy no-downgrade"),
            "unexpected error: {offline_downgrade}"
        );
    }
}
