use super::super::global_util::pick_version_with_policy;
use crate::save_spec::{
    SaveConfig, SaveFlags, decide_saved_dependency_spec, parse_global_save_intent,
};
use lpm_common::LpmError;
use lpm_global::PackageSource;
use lpm_registry::RegistryClient;
use lpm_semver::Version;
use std::path::Path;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub(super) struct ResolvedSpec {
    pub(super) name: String,
    pub(super) version: Version,
    pub(super) integrity: String,
    pub(super) source: PackageSource,
    pub(super) saved_spec: String,
}

pub(super) async fn pre_resolve(
    registry: &RegistryClient,
    spec: &str,
    policy: &lpm_resolver::ResolverPolicy,
    save_flags: SaveFlags,
    routing_root: &Path,
) -> Result<ResolvedSpec, LpmError> {
    let (name, intent) = parse_global_save_intent(spec)?;
    let route_table = lpm_registry::RouteTable::from_env_and_filesystem_with_lpm_registry(
        routing_root,
        Some(registry.base_url()),
    )?;
    let route = route_table.route_for_package(&name);
    let reads = if lpm_common::package_name::is_lpm_package(&name) {
        crate::commands::registry_reads::RegistryReads::LPM
    } else {
        crate::commands::registry_reads::RegistryReads {
            lpm: matches!(route, lpm_registry::UpstreamRoute::LpmWorker),
            npm: matches!(route, lpm_registry::UpstreamRoute::NpmDirect),
        }
    };
    let context = crate::commands::registry_reads::configure_registry_read_context(
        registry,
        route_table,
        reads,
    )?;
    let registry = &context.client;
    // Dispatch by name shape: `@lpm.dev/owner.tool` goes through the
    // first-party registry path (PackageName parser); everything else
    // (`eslint`, `@types/node`, `@scope/foo`) is fetched via the npm
    // upstream proxy. This matches what the project install pipeline
    // does — global install just lifts the same dispatch.
    let is_lpm = lpm_common::package_name::is_lpm_package(&name);
    let mut metadata = if is_lpm {
        let pkg_name = lpm_common::PackageName::parse(&name)?;
        registry.get_package_metadata(&pkg_name).await?
    } else {
        let mut meta = registry
            .get_npm_metadata_routed(&name, route.clone())
            .await?;
        if policy.has_time_cutoff() {
            crate::release_age_selection::hydrate_release_times_if_needed(
                registry,
                &mut meta,
                policy,
                crate::release_age_selection::ReleaseTimeMetadataSource::Routed(&route),
            )
            .await?;
        }
        meta
    };

    // Pick a concrete version that satisfies `intent`. Under `--prefer-offline`,
    // if a bounded stale cache document lacks the requested version or tag,
    // revalidate once against the registry before reporting an error.
    let version_str = match pick_version_with_policy(
        &metadata,
        &intent,
        crate::commands::global_util::GlobalCommand::Install,
        policy,
    ) {
        Ok(version) => version,
        Err(_) if registry.prefer_offline() => {
            metadata = if is_lpm {
                let pkg_name = lpm_common::PackageName::parse(&name)?;
                registry
                    .revalidate_package_metadata_with_timings(&pkg_name)
                    .await?
                    .metadata
            } else {
                let mut meta = registry
                    .revalidate_npm_metadata_routed(&name, route.clone())
                    .await?;
                if policy.has_time_cutoff() {
                    crate::release_age_selection::hydrate_release_times_if_needed(
                        registry,
                        &mut meta,
                        policy,
                        crate::release_age_selection::ReleaseTimeMetadataSource::Routed(&route),
                    )
                    .await?;
                }
                meta
            };
            pick_version_with_policy(
                &metadata,
                &intent,
                crate::commands::global_util::GlobalCommand::Install,
                policy,
            )?
        }
        Err(error) => return Err(error),
    };
    // A request the registry refused with 401 is retried once the transport
    // refreshes the session, so the credential that authorized `metadata` is
    // the one current after the fetch, not the one before it.
    let principal = registry.capture_command_cache_principal(&route);
    let version = Version::parse(&version_str).map_err(|e| {
        LpmError::Registry(format!(
            "registry returned unparseable version '{version_str}' for '{name}': {e}"
        ))
    })?;
    let version_meta = metadata.versions.get(&version_str).ok_or_else(|| {
        LpmError::Internal(format!(
            "version '{version_str}' missing from metadata for '{name}'"
        ))
    })?;
    let integrity = version_meta
        .dist
        .as_ref()
        .and_then(|d| d.integrity.clone())
        .ok_or_else(|| {
            LpmError::Registry(format!(
                "version '{version_str}' of '{name}' has no integrity hash in registry metadata"
            ))
        })?;

    // Source is implied by name scope. `@lpm.dev/...` packages live on
    // the LPM registry; everything else is proxied through upstream npm.
    let source = if lpm_common::package_name::is_lpm_package(&name) {
        PackageSource::LpmDev
    } else {
        PackageSource::UpstreamNpm
    };

    // Global installs honor the same save-spec precedence as project installs.
    let decision =
        decide_saved_dependency_spec(&intent, &version, save_flags, SaveConfig::default());
    if !registry.seed_metadata_for_command_for_principal(
        &name,
        &route,
        principal.as_deref(),
        Arc::new(metadata),
    ) {
        return Err(LpmError::Internal(format!(
            "failed to retain validated global-install metadata for '{name}'"
        )));
    }

    Ok(ResolvedSpec {
        name,
        version,
        integrity,
        source,
        saved_spec: decision.spec_to_write,
    })
}
