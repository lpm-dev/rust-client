use super::dlx::DlxOptions;
use crate::commands::config::GlobalConfig;
use crate::security_approval::{self, ApprovalScope, ApprovalSource};
use lpm_common::{CONFIG_FILE_SIZE_CAP_BYTES, LpmError};
use lpm_registry::{RegistryClient, RouteTable};
use sha2::{Digest, Sha256};

pub(super) struct CallerPolicy {
    pub(super) routes: RouteTable,
    pub(super) receipt: Option<String>,
    snapshot: String,
}

impl CallerPolicy {
    pub(super) fn recheck(
        &self,
        client: &RegistryClient,
        project_dir: &std::path::Path,
    ) -> Result<(), LpmError> {
        if caller_snapshot(client, project_dir)? != self.snapshot {
            return Err(LpmError::Exec(
                "dlx caller policy or authorization changed while waiting; retry the command"
                    .into(),
            ));
        }
        Ok(())
    }
}

fn caller_snapshot(
    client: &RegistryClient,
    project_dir: &std::path::Path,
) -> Result<String, LpmError> {
    let mut routes = RouteTable::from_env_and_filesystem_with_lpm_registry(
        project_dir,
        Some(client.base_url()),
    )?;
    if let Some(overrides) = client.metadata_route_overrides() {
        routes = routes.with_package_route_overrides(overrides);
    }
    let global = GlobalConfig::load_checked()?;
    let effective_posture = security_approval::load_effective_authorized_posture()?;
    caller_snapshot_with_inputs(project_dir, &global, &routes, &effective_posture)
}

fn caller_snapshot_with_inputs(
    project_dir: &std::path::Path,
    global: &GlobalConfig,
    routes: &RouteTable,
    effective_posture: &security_approval::EffectiveAuthorizedPosture,
) -> Result<String, LpmError> {
    let mut posture = serde_json::to_value(effective_posture)?;
    if let Some(object) = posture
        .get_mut("posture")
        .and_then(serde_json::Value::as_object_mut)
    {
        object.remove("updated_at");
    }
    let inputs = serde_json::json!({
        "manifest": optional_config(&project_dir.join("package.json"))?,
        "toml": optional_config(&project_dir.join("lpm.toml"))?,
        "global": global.table(),
        "posture": posture,
        "status": security_approval::load_security_status(Some(project_dir), false)?,
        "routing": format!("{:?}", routes.workspace_resolution_key()),
    });
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(&inputs)?)))
}

/// The `LPM_*` and `npm_config_*` variables a reusable receipt depends on.
///
/// Entries that are valid UTF-8 are returned as text, as receipts always
/// recorded them. Any other entry is returned separately as hex-encoded
/// name and value bytes, so distinct values never share a receipt.
fn receipt_environment(
    variables: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) -> (
    std::collections::BTreeMap<String, String>,
    std::collections::BTreeMap<String, String>,
) {
    let mut text = std::collections::BTreeMap::new();
    let mut bytes = std::collections::BTreeMap::new();
    for (name, value) in variables {
        let raw_name = name.as_encoded_bytes();
        let selected = raw_name.starts_with(b"LPM_")
            || raw_name
                .get(..b"npm_config_".len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"npm_config_"));
        if !selected {
            continue;
        }
        match (name.into_string(), value.into_string()) {
            (Ok(name), Ok(value)) => {
                text.insert(name, value);
            }
            (name, value) => {
                let name = name.map_or_else(|name| name, std::ffi::OsString::from);
                let value = value.map_or_else(|value| value, std::ffi::OsString::from);
                bytes.insert(
                    hex::encode(name.as_encoded_bytes()),
                    hex::encode(value.as_encoded_bytes()),
                );
            }
        }
    }
    (text, bytes)
}

fn optional_config(path: &std::path::Path) -> Result<Option<String>, LpmError> {
    match lpm_common::read_text_file_capped(path, CONFIG_FILE_SIZE_CAP_BYTES) {
        Ok(text) => Ok(Some(text)),
        Err(lpm_common::BoundedReadError::NotFound { .. }) => Ok(None),
        Err(error) => Err(LpmError::Exec(format!(
            "failed to read dlx caller configuration: {error}"
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_reusable_receipt(
    client: &RegistryClient,
    project_dir: &std::path::Path,
    options: &DlxOptions<'_>,
    global: &GlobalConfig,
    routes: &RouteTable,
    scripts: &crate::script_policy_config::ScriptPolicyConfig,
    effective_posture: &security_approval::EffectiveAuthorizedPosture,
    release: &crate::release_age_config::ReleaseAgeConfig,
    socket_firewall: &crate::commands::install::socket_firewall::SocketFirewall,
) -> Result<Option<String>, LpmError> {
    let capabilities =
        crate::capability::CapabilitySet::from_project(&project_dir.join("package.json"))
            .map_err(|error| LpmError::PackageJson(error.to_string()))?;
    let mut posture = serde_json::to_value(effective_posture)?;
    if let Some(object) = posture
        .get_mut("posture")
        .and_then(serde_json::Value::as_object_mut)
    {
        object.remove("updated_at");
    }
    let status = security_approval::load_security_status(Some(project_dir), false)?;
    let (environment, environment_bytes) = receipt_environment(std::env::vars_os());
    // External policy programs and custom TLS inputs require a fresh installation.
    // A receipt is never an authorization: every invocation checks the live grants above.
    let reusable = global.get_value("policy").is_none()
        && !routes.has_non_additive_tls_overrides()
        && scripts
            .triage_advisor
            .as_deref()
            .is_none_or(|value| value == "none")
        && global
            .get_str("triage-advisor")
            .is_none_or(|value| value == "none");
    let worker_principal = client.routed_cache_identity(
        "@lpm.dev/__dlx_cache_context",
        &lpm_registry::UpstreamRoute::LpmWorker,
    );
    let root_pkg = crate::workspace_discovery_cache::find_workspace_root_package(project_dir)
        .ok()
        .flatten()
        .map(|(_, pkg)| pkg)
        .or_else(|| {
            let home = lpm_common::npm_home_dir();
            lpm_workspace::find_package_root(project_dir, home.as_deref())
                .and_then(|root| lpm_workspace::read_package_json(&root.join("package.json")).ok())
        })
        .unwrap_or_default();
    let engine_strict = crate::engine_strict_config::resolve_policy_with_global_and_routes(
        false, &root_pkg, global, routes,
    );
    routes
        .workspace_resolution_key()
        .filter(|_| reusable && worker_principal.is_some())
        .map(|routing| {
            let mut inputs = serde_json::json!({
                "schema": 1,
                "cli": env!("CARGO_PKG_VERSION"),
                "project": project_dir,
                "manifest": optional_config(&project_dir.join("package.json"))?,
                "toml": optional_config(&project_dir.join("lpm.toml"))?,
                "global": global.table(),
                "posture": posture,
                "status": status,
                "capabilities": capabilities.canonical_hash(),
                "environment": environment,
                "routing": format!("{routing:?}"),
                "worker_principal": worker_principal,
                "registry": client.base_url(),
                "npm_registry": client.npm_registry_url(),
                "allow_new": options.allow_new,
                "strict_integrity": options.strict_integrity,
                "release_age": release.minimum_release_age_secs,
                "release_policy": release.minimum_release_age_policy.as_str(),
                "exclusions": release.minimum_release_age_exclude,
                "socket_firewall": socket_firewall.receipt_identity(),
                "engine_strict_root": engine_strict.root,
                "engine_strict_dependencies": engine_strict.dependencies,
            });
            if !environment_bytes.is_empty() {
                inputs["environment_bytes"] = serde_json::json!(environment_bytes);
            }
            Ok::<_, LpmError>(hex::encode(Sha256::digest(serde_json::to_vec(&inputs)?)))
        })
        .transpose()
}

pub(super) struct PeekedDlxPolicy {
    pub(super) receipt: String,
    global: GlobalConfig,
    routes: RouteTable,
    scripts: crate::script_policy_config::ScriptPolicyConfig,
    socket_firewall: crate::commands::install::socket_firewall::SocketFirewall,
}

/// Computes the reusable cache receipt without triggering any interactive
/// approval or Touch ID prompts. Returns `Ok(None)` whenever an override or
/// policy check could require user authorization so callers fall back to the
/// full async path and prompt at most once.
pub(super) fn peek_reusable_receipt(
    client: &RegistryClient,
    project_dir: &std::path::Path,
    options: &DlxOptions<'_>,
) -> Result<Option<PeekedDlxPolicy>, LpmError> {
    if options.allow_new
        || options.min_release_age_override.is_some()
        || !options.min_release_age_exclude.is_empty()
    {
        return Ok(None);
    }
    let global = GlobalConfig::load_checked()?;
    let mut routes = RouteTable::from_env_and_filesystem_with_lpm_registry(
        project_dir,
        Some(client.base_url()),
    )?;
    if let Some(overrides) = client.metadata_route_overrides() {
        routes = routes.with_package_route_overrides(overrides);
    }
    let scripts =
        crate::script_policy_config::ScriptPolicyConfig::try_from_package_json(project_dir)?;
    let effective_posture = security_approval::load_effective_authorized_posture()?;
    let Some(release) =
        crate::release_age_config::ReleaseAgeResolver::peek_config_without_approval(
            &effective_posture,
            &global,
            project_dir,
        )?
    else {
        return Ok(None);
    };
    let Some(socket_firewall) =
        crate::commands::install::socket_firewall::SocketFirewall::peek_without_approval(
            &effective_posture,
            &global,
        )?
    else {
        return Ok(None);
    };
    let Some(receipt) = build_reusable_receipt(
        client,
        project_dir,
        options,
        &global,
        &routes,
        &scripts,
        &effective_posture,
        &release,
        &socket_firewall,
    )?
    else {
        return Ok(None);
    };
    Ok(Some(PeekedDlxPolicy {
        receipt,
        global,
        routes,
        scripts,
        socket_firewall,
    }))
}

pub(super) fn authorize(
    client: &RegistryClient,
    project_dir: &std::path::Path,
    options: &DlxOptions<'_>,
) -> Result<CallerPolicy, LpmError> {
    authorize_inner(client, project_dir, options, None)
}

pub(super) fn authorize_from_peek(
    client: &RegistryClient,
    project_dir: &std::path::Path,
    options: &DlxOptions<'_>,
    peeked: PeekedDlxPolicy,
) -> Result<CallerPolicy, LpmError> {
    authorize_inner(client, project_dir, options, Some(peeked))
}

fn authorize_inner(
    client: &RegistryClient,
    project_dir: &std::path::Path,
    options: &DlxOptions<'_>,
    peeked: Option<PeekedDlxPolicy>,
) -> Result<CallerPolicy, LpmError> {
    let (global, routes, scripts, peeked_socket_firewall) = match peeked {
        Some(peeked) => (
            peeked.global,
            peeked.routes,
            peeked.scripts,
            Some(peeked.socket_firewall),
        ),
        None => {
            let global = GlobalConfig::load_checked()?;
            let mut routes = RouteTable::from_env_and_filesystem_with_lpm_registry(
                project_dir,
                Some(client.base_url()),
            )?;
            if let Some(overrides) = client.metadata_route_overrides() {
                routes = routes.with_package_route_overrides(overrides);
            }
            let scripts = crate::script_policy_config::ScriptPolicyConfig::try_from_package_json(
                project_dir,
            )?;
            (global, routes, scripts, None)
        }
    };
    security_approval::ensure_project_policy_authorized(
        project_dir,
        options.reserve_stdout,
        ApprovalSource::ProjectConfig,
    )?;
    let release = crate::release_age_config::ReleaseAgeResolver::resolve_config_with_context(
        &global,
        None,
        project_dir,
        options.min_release_age_override,
        options.min_release_age_exclude,
        options.reserve_stdout,
    )?;
    if options.allow_new && release.minimum_release_age_secs > 0 {
        security_approval::approve_project_runtime_override(
            ApprovalScope::CooldownBypass,
            project_dir,
            options.reserve_stdout,
            ApprovalSource::CliFlag,
            "This invocation bypasses the minimum release age for this project.",
            &[],
        )?;
    }
    crate::script_policy_config::resolve_script_policy_with_security(
        project_dir,
        None,
        &scripts,
        options.reserve_stdout,
    )?;
    crate::npm_firewall_config::resolve_runtime_firewall(
        &global,
        project_dir,
        options.reserve_stdout,
        crate::npm_firewall_config::BypassRuleScope::GlobalOnly,
    )?;
    crate::source_analysis_config::resolve_install_time_source_analysis(
        &global,
        project_dir,
        options.reserve_stdout,
    )?;
    let effective_posture = security_approval::load_effective_authorized_posture()?;
    crate::trust_policy_config::authorize_runtime_trust_policy_config_with_effective(
        &effective_posture,
        &global,
        project_dir,
        options.reserve_stdout,
    )?;
    crate::exotic_subdeps_config::resolve_runtime_block_exotic_subdeps_with_effective(
        &effective_posture,
        &global,
        project_dir,
        options.reserve_stdout,
    )?;
    let socket_firewall =
        if !crate::commands::install::socket_firewall::SocketFirewall::authorize_with_effective(
            &effective_posture,
            &global,
            project_dir,
            options.reserve_stdout,
        )? {
            crate::commands::install::socket_firewall::SocketFirewall::Off
        } else if let Some(peeked_fw) = peeked_socket_firewall
            .filter(crate::commands::install::socket_firewall::SocketFirewall::is_on)
        {
            peeked_fw
        } else {
            crate::commands::install::socket_firewall::SocketFirewall::resolve_when_authorized()
        };
    crate::sandbox_config::resolve_sandbox_mode_from_chain(
        project_dir,
        false,
        false,
        options.reserve_stdout,
    )?;
    let (verify, source) = crate::provenance_fetch::EnforceMode::resolve_from_chain(
        std::env::var("LPM_PROVENANCE_ENFORCE").ok().as_deref(),
        || global.get_sigstore_verify(),
    );
    security_approval::ensure_runtime_sigstore_posture(
        project_dir,
        options.reserve_stdout,
        verify,
        source,
    )?;
    let receipt = build_reusable_receipt(
        client,
        project_dir,
        options,
        &global,
        &routes,
        &scripts,
        &effective_posture,
        &release,
        &socket_firewall,
    )?;
    let snapshot = caller_snapshot_with_inputs(project_dir, &global, &routes, &effective_posture)?;
    Ok(CallerPolicy {
        routes,
        receipt,
        snapshot,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_environment_selects_the_same_names_as_before() {
        let (text, bytes) = receipt_environment([
            ("LPM_REGISTRY".into(), "https://lpm.dev".into()),
            ("NPM_CONFIG_CACHE".into(), "/cache".into()),
            ("npm_config_registry".into(), "https://registry".into()),
            ("PATH".into(), "/usr/bin".into()),
            ("lpm_lowercase".into(), "ignored".into()),
        ]);

        assert_eq!(
            text.keys().map(String::as_str).collect::<Vec<_>>(),
            ["LPM_REGISTRY", "NPM_CONFIG_CACHE", "npm_config_registry"]
        );
        assert!(bytes.is_empty(), "UTF-8 environments keep their receipt");
    }

    #[cfg(unix)]
    #[test]
    fn receipt_environment_keeps_values_that_are_not_valid_utf8_distinct() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let receipt = |value: &[u8]| {
            receipt_environment([("LPM_VALUE".into(), OsStr::from_bytes(value).to_os_string())])
        };
        let (ff_text, ff_bytes) = receipt(b"\xff");
        let (fe_text, fe_bytes) = receipt(b"\xfe");

        assert!(ff_text.is_empty() && fe_text.is_empty());
        assert_eq!(
            ff_bytes.get(&hex::encode("LPM_VALUE")).map(String::as_str),
            Some("ff")
        );
        assert_ne!(ff_bytes, fe_bytes);
    }

    #[test]
    fn peek_reusable_receipt_matches_authorize_on_default_project_and_bails_on_allow_new() {
        let home = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"dlx-peek-test","version":"1.0.0"}"#,
        )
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
        ]);

        let client = RegistryClient::new();
        let default_opts = DlxOptions {
            extra_args: &[],
            refresh: false,
            allow_new: false,
            strict_integrity: false,
            min_release_age_override: None,
            min_release_age_exclude: &[],
            reserve_stdout: false,
        };
        let peeked = peek_reusable_receipt(&client, project.path(), &default_opts).unwrap();
        let authorized = authorize(&client, project.path(), &default_opts).unwrap();
        let peeked_receipt = peeked.as_ref().map(|p| p.receipt.clone());
        assert_eq!(
            peeked_receipt, authorized.receipt,
            "read-only peek receipt must match authorize receipt on a default project"
        );
        assert!(peeked.is_some());

        let allow_new_opts = DlxOptions {
            allow_new: true,
            ..default_opts
        };
        assert!(
            peek_reusable_receipt(&client, project.path(), &allow_new_opts)
                .unwrap()
                .is_none(),
            "allow_new must bail out of read-only sync peek so authorization prompts at most once"
        );
    }

    #[tokio::test]
    async fn dlx_peek_and_authorize_reuse_socket_scope_without_re_resolving_credential() {
        use crate::commands::install::socket_firewall::SocketScope;

        let home = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"dlx-socket-reuse","version":"1.0.0"}"#,
        )
        .unwrap();
        let scoped_env = |token: &str| {
            crate::test_env::ScopedEnv::update([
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
                ("LPM_SOCKET_FIREWALL", Some(std::ffi::OsString::from("1"))),
                (
                    "SOCKET_CLI_API_TOKEN",
                    Some(std::ffi::OsString::from(token)),
                ),
                ("LPM_SOCKET_API_URL", Some(std::ffi::OsString::from(""))),
            ])
        };

        let client = RegistryClient::new();
        let opts = DlxOptions {
            extra_args: &[],
            refresh: false,
            allow_new: false,
            strict_integrity: false,
            min_release_age_override: None,
            min_release_age_exclude: &[],
            reserve_stdout: false,
        };
        let scope = SocketScope::new();

        let peeked = {
            let _env = scoped_env("socket-token-initial");
            SocketScope::run_sync(&scope, || {
                peek_reusable_receipt(&client, project.path(), &opts)
            })
            .unwrap()
            .expect("default project with socket firewall on must produce a reusable peek")
        };
        let expected_receipt = peeked.receipt.clone();

        // Change the environment token after peek. If authorize_from_peek or an
        // async fallback under the same SocketScope re-read the credential, the
        // Socket.dev endpoint fingerprint and receipt would diverge.
        let _mutated = scoped_env("socket-token-changed");

        let hit_authorized = SocketScope::run_sync(&scope, || {
            authorize_from_peek(&client, project.path(), &opts, peeked)
        })
        .unwrap();
        assert_eq!(
            hit_authorized.receipt.as_deref(),
            Some(expected_receipt.as_str()),
            "authorize_from_peek must reuse the peeked Socket.dev endpoint without re-reading credentials"
        );

        let fallback_authorized = SocketScope::run(std::sync::Arc::clone(&scope), async {
            authorize(&client, project.path(), &opts)
        })
        .await
        .unwrap();
        assert_eq!(
            fallback_authorized.receipt.as_deref(),
            Some(expected_receipt.as_str()),
            "async fallback under the same SocketScope must reuse the cached Socket.dev endpoint"
        );
    }

    #[test]
    fn dlx_peek_bails_silently_on_malformed_npmrc_min_release_age() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct WarnCounter(Arc<AtomicUsize>);
        impl tracing::Subscriber for WarnCounter {
            fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
                *metadata.level() <= tracing::Level::WARN
            }
            fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                tracing::span::Id::from_u64(1)
            }
            fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
            fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {
            }
            fn event(&self, event: &tracing::Event<'_>) {
                if *event.metadata().level() == tracing::Level::WARN {
                    self.0.fetch_add(1, Ordering::SeqCst);
                }
            }
            fn enter(&self, _span: &tracing::span::Id) {}
            fn exit(&self, _span: &tracing::span::Id) {}
        }

        let home = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"dlx-malformed-age","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(project.path().join(".npmrc"), "min-release-age=7d\n").unwrap();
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
        ]);

        let client = RegistryClient::new();
        let opts = DlxOptions {
            extra_args: &[],
            refresh: false,
            allow_new: false,
            strict_integrity: false,
            min_release_age_override: None,
            min_release_age_exclude: &[],
            reserve_stdout: false,
        };
        let warns = Arc::new(AtomicUsize::new(0));
        tracing::subscriber::with_default(WarnCounter(Arc::clone(&warns)), || {
            assert!(
                peek_reusable_receipt(&client, project.path(), &opts)
                    .unwrap()
                    .is_none(),
                "malformed min-release-age=7d must bail out of sync peek"
            );
        });
        assert_eq!(
            warns.load(Ordering::SeqCst),
            0,
            "sync peek must not emit an unstyled tracing warning before full dlx authorization"
        );
    }
}
