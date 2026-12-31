use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use lpm_common::LpmError;
use lpm_resolver::{NpmVersion, OverrideEntry, OverrideSet, OverrideSource};
use lpm_workspace::{PackageJson, PatchedDependencyEntry, Workspace};

use crate::upgrade_engine::{self, PatchInvalidation};

/// Manifest-level constraints that prevent or bound dependency version changes
/// during `lpm upgrade` and `lpm audit fix`.
pub(crate) struct UpgradeConstraints {
    pub(crate) discovered_workspace: Option<Arc<Workspace>>,
    pub(crate) patched_dependencies: HashMap<String, PatchedDependencyEntry>,
    pub(crate) overrides: OverrideSet,
    pub(crate) root_ref_overrides: HashMap<(OverrideSource, String), String>,
}

impl UpgradeConstraints {
    pub(crate) fn load(
        project_dir: &Path,
        package_json: &PackageJson,
        json_output: bool,
    ) -> Result<Self, LpmError> {
        let discovered_workspace =
            crate::workspace_discovery_cache::discover_workspace(project_dir)
                .ok()
                .flatten();
        let is_root_manifest = discovered_workspace
            .as_ref()
            .is_none_or(|ws| lpm_workspace::is_same_directory(&ws.root, project_dir));
        let is_declared_member = !is_root_manifest
            && discovered_workspace.as_ref().is_some_and(|ws| {
                ws.members
                    .iter()
                    .any(|member| lpm_workspace::is_same_directory(&member.path, project_dir))
            });
        let workspace_root_pkg = discovered_workspace.as_ref().map(|ws| &ws.root_package);
        let root_manifest = if is_root_manifest {
            package_json
        } else {
            workspace_root_pkg.unwrap_or(package_json)
        };

        let mut patched_dependencies = if is_declared_member {
            workspace_root_pkg
                .and_then(|root| root.lpm.as_ref())
                .map(|lpm| lpm.patched_dependencies.clone())
                .unwrap_or_default()
        } else {
            HashMap::new()
        };
        if let Some(own_patches) = package_json
            .lpm
            .as_ref()
            .map(|config| &config.patched_dependencies)
        {
            patched_dependencies.extend(own_patches.iter().map(|(k, v)| (k.clone(), v.clone())));
        }

        let empty_overrides = HashMap::new();
        let override_catalogs =
            workspace_root_pkg.map_or(&package_json.catalogs, |ws| &ws.catalogs);
        let merge_override_source = |pkg_map: &HashMap<String, String>,
                                     root_map: Option<&HashMap<String, String>>|
         -> HashMap<String, String> {
            let mut merged = root_map.cloned().unwrap_or_default();
            merged.extend(pkg_map.iter().map(|(k, v)| (k.clone(), v.clone())));
            merged
        };
        let raw_lpm_overrides = merge_override_source(
            package_json
                .lpm
                .as_ref()
                .map_or(&empty_overrides, |config| &config.overrides),
            workspace_root_pkg
                .and_then(|root| root.lpm.as_ref())
                .map(|lpm| &lpm.overrides),
        );
        let raw_npm_overrides = merge_override_source(
            &package_json.overrides,
            workspace_root_pkg.map(|root| &root.overrides),
        );
        let raw_resolutions = merge_override_source(
            &package_json.resolutions,
            workspace_root_pkg.map(|root| &root.resolutions),
        );
        let pkg_pnpm_overrides = package_json.pnpm_overrides_map();
        let root_pnpm_overrides = workspace_root_pkg.map(PackageJson::pnpm_overrides_map);
        let raw_pnpm_overrides = merge_override_source(pkg_pnpm_overrides, root_pnpm_overrides);

        let mut root_ref_overrides: HashMap<(OverrideSource, String), String> = HashMap::new();
        if is_root_manifest {
            for (source, map) in [
                (OverrideSource::LpmOverrides, &raw_lpm_overrides),
                (OverrideSource::Overrides, &raw_npm_overrides),
                (OverrideSource::Resolutions, &raw_resolutions),
                (OverrideSource::PnpmOverrides, &raw_pnpm_overrides),
            ] {
                for (raw_key, raw_target) in map {
                    if let Some(ref_name) = raw_target.trim().strip_prefix('$')
                        && !ref_name.is_empty()
                        && !ref_name.starts_with('$')
                    {
                        root_ref_overrides.insert((source, raw_key.clone()), ref_name.to_string());
                    }
                }
            }
        }

        let expanded_lpm_overrides = crate::commands::install::expand_override_map_references(
            &raw_lpm_overrides,
            root_manifest,
            override_catalogs,
            discovered_workspace.as_deref(),
        )?;
        let expanded_overrides = crate::commands::install::expand_override_map_references(
            &raw_npm_overrides,
            root_manifest,
            override_catalogs,
            discovered_workspace.as_deref(),
        )?;
        let expanded_resolutions = crate::commands::install::expand_resolution_map_references(
            &raw_resolutions,
            root_manifest,
            override_catalogs,
            discovered_workspace.as_deref(),
        )?;
        let expanded_pnpm_overrides = crate::commands::install::expand_override_map_references(
            &raw_pnpm_overrides,
            root_manifest,
            override_catalogs,
            discovered_workspace.as_deref(),
        )?;
        let filtered_resolutions =
            crate::commands::install::filter_unsupported_yarn_resolutions_for_context(
                expanded_resolutions.as_ref(),
                !json_output,
                discovered_workspace.is_some(),
            );
        let effective_resolutions = filtered_resolutions
            .as_ref()
            .unwrap_or(expanded_resolutions.as_ref());
        let filtered_pnpm_overrides =
            crate::commands::install::filter_unsupported_pnpm_overrides_for_context(
                expanded_pnpm_overrides.as_ref(),
                !json_output,
                discovered_workspace.is_some(),
            );
        let effective_pnpm_overrides = filtered_pnpm_overrides
            .as_ref()
            .unwrap_or(expanded_pnpm_overrides.as_ref());
        let overrides = OverrideSet::parse_with_pnpm_overrides(
            expanded_lpm_overrides.as_ref(),
            expanded_overrides.as_ref(),
            effective_resolutions,
            effective_pnpm_overrides,
        )
        .map_err(|error| {
            LpmError::PackageJson(format!("failed to parse package overrides: {error}"))
        })?;

        Ok(Self {
            discovered_workspace,
            patched_dependencies,
            overrides,
            root_ref_overrides,
        })
    }

    pub(crate) fn blocking_override(
        &self,
        local_name: &str,
        target_name: &str,
        target_version: &NpmVersion,
    ) -> Option<&OverrideEntry> {
        let entry = self
            .overrides
            .find_match(target_name, target_version, None)?;
        if self
            .root_ref_overrides
            .get(&(entry.source, entry.raw_key.clone()))
            .is_some_and(|ref_name| ref_name == local_name)
        {
            return None;
        }
        Some(entry)
    }

    pub(crate) fn patch_invalidation(
        &self,
        target_name: &str,
        from_version: &str,
        to_version: &str,
    ) -> Option<PatchInvalidation> {
        upgrade_engine::detect_patch_invalidation(
            &self.patched_dependencies,
            target_name,
            from_version,
            to_version,
        )
    }
}
