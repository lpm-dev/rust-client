use std::collections::BTreeMap;

use lpm_workspace::{
    PackageExtensionSpec, PackageJson, parse_package_extensions,
    resolve_package_extensions_catalogs,
};

#[derive(Debug, Default)]
pub(crate) struct PnpmPackageExtensionsPlan {
    pub(crate) to_apply: BTreeMap<String, PackageExtensionSpec>,
    pub(crate) errors: Vec<String>,
}

impl PnpmPackageExtensionsPlan {
    pub(crate) fn has_entries(&self) -> bool {
        !self.to_apply.is_empty()
    }

    pub(crate) fn has_blocking_errors(&self) -> bool {
        !self.errors.is_empty()
    }
}

/// Build a translation plan from top-level `packageExtensions` and
/// `package.json > pnpm.packageExtensions` into `package.json > lpm.packageExtensions`.
pub(crate) fn build_plan(
    pkg: &PackageJson,
    effective_root: Option<&PackageJson>,
) -> PnpmPackageExtensionsPlan {
    let mut plan = PnpmPackageExtensionsPlan::default();
    let top_level_ext = pkg.top_level_package_extensions_value();
    let pnpm_ext = pkg.pnpm_package_extensions_value();
    if top_level_ext.is_none() && pnpm_ext.is_none() {
        return plan;
    }

    let mut combined = lpm_workspace::PackageExtensionsConfig::default();
    if let Some(raw) = top_level_ext {
        match parse_package_extensions(Some(raw)) {
            Ok(parsed) => {
                combined = lpm_workspace::merge_package_extensions(&combined, &parsed);
            }
            Err(err) => {
                plan.errors
                    .push(format!("invalid `packageExtensions` configuration: {err}"));
                return plan;
            }
        }
    }
    if let Some(raw) = pnpm_ext {
        match parse_package_extensions(Some(raw)) {
            Ok(parsed) => {
                combined = lpm_workspace::merge_package_extensions(&combined, &parsed);
            }
            Err(err) => {
                plan.errors.push(format!(
                    "invalid `pnpm.packageExtensions` configuration: {err}"
                ));
                return plan;
            }
        }
    }
    let pnpm_parsed = combined;
    if pnpm_parsed.entries.is_empty() {
        return plan;
    }

    let catalogs = effective_root
        .filter(|root| !root.catalogs.is_empty())
        .map_or(&pkg.catalogs, |root| &root.catalogs);
    let resolved_for_validation = match resolve_package_extensions_catalogs(&pnpm_parsed, catalogs)
    {
        Ok((resolved, _)) => resolved,
        Err(err) => {
            plan.errors.push(format!(
                "failed to resolve catalog reference in `pnpm.packageExtensions`: {err}"
            ));
            return plan;
        }
    };
    if let Err(err) = super::install::compile_package_extensions(&resolved_for_validation) {
        plan.errors
            .push(format!("unsupported `pnpm.packageExtensions` rule: {err}"));
        return plan;
    }

    let existing_yaml = match effective_root
        .and_then(|root| root.lpm.as_ref())
        .and_then(|lpm| lpm.workspace_yaml_package_extensions.as_ref())
    {
        Some(raw) => match parse_package_extensions(Some(raw)) {
            Ok(parsed) => parsed,
            Err(err) => {
                plan.errors.push(format!(
                    "existing `pnpm-workspace.yaml > packageExtensions` configuration is invalid and cannot be merged: {err}"
                ));
                return plan;
            }
        },
        None => Default::default(),
    };

    let existing_lpm = match pkg
        .lpm
        .as_ref()
        .and_then(|lpm| lpm.package_extensions.as_ref())
    {
        Some(raw) => match parse_package_extensions(Some(raw)) {
            Ok(parsed) => parsed,
            Err(err) => {
                plan.errors.push(format!(
                    "existing `lpm.packageExtensions` configuration is invalid and cannot be merged: {err}"
                ));
                return plan;
            }
        },
        None => Default::default(),
    };

    for (selector, pnpm_spec) in pnpm_parsed.entries {
        if let Some(lpm_spec) = existing_lpm.entries.get(&selector) {
            if !lpm_spec.same_rules(&pnpm_spec) {
                plan.errors.push(format!(
                    "conflict for `packageExtensions` selector `{selector}`: `pnpm.packageExtensions` and `lpm.packageExtensions` declare different specs; reconcile them before migrating"
                ));
            }
            continue;
        }
        if let Some(yaml_spec) = existing_yaml.entries.get(&selector)
            && !yaml_spec.same_rules(&pnpm_spec)
        {
            plan.errors.push(format!(
                "conflict for `packageExtensions` selector `{selector}`: `pnpm.packageExtensions` and `pnpm-workspace.yaml > packageExtensions` declare different specs; reconcile them before migrating"
            ));
            continue;
        }
        plan.to_apply.insert(selector, pnpm_spec);
    }

    plan
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpm_workspace::package_json_from_value;
    use serde_json::json;

    #[test]
    fn build_plan_translates_uncovered_package_extensions_and_skips_identical_entries() {
        let pkg = package_json_from_value(&json!({
            "name": "app",
            "version": "1.0.0",
            "pnpm": {
                "packageExtensions": {
                    "already-mirrored": {
                        "dependencies": { "bar": "^1.0.0" }
                    },
                    "needs-dep@^2.0.0": {
                        "dependencies": { "baz": "^3.0.0" },
                        "peerDependenciesMeta": {
                            "react": { "optional": true }
                        }
                    }
                }
            },
            "lpm": {
                "packageExtensions": {
                    "already-mirrored": {
                        "dependencies": { "bar": "^1.0.0" }
                    }
                }
            }
        }))
        .unwrap();

        let plan = build_plan(&pkg, None);
        assert!(!plan.has_blocking_errors());
        assert_eq!(plan.to_apply.len(), 1);
        assert!(plan.to_apply.contains_key("needs-dep@^2.0.0"));
    }

    #[test]
    fn build_plan_blocks_on_conflict_and_exotic_subdeps() {
        let conflict_pkg = package_json_from_value(&json!({
            "name": "app",
            "version": "1.0.0",
            "pnpm": {
                "packageExtensions": {
                    "foo": { "dependencies": { "bar": "^1.0.0" } }
                }
            },
            "lpm": {
                "packageExtensions": {
                    "foo": { "dependencies": { "bar": "^2.0.0" } }
                }
            }
        }))
        .unwrap();
        assert!(build_plan(&conflict_pkg, None).has_blocking_errors());

        let exotic_pkg = package_json_from_value(&json!({
            "name": "app",
            "version": "1.0.0",
            "pnpm": {
                "packageExtensions": {
                    "foo": { "dependencies": { "evil": "git+https://github.com/org/repo.git" } }
                }
            }
        }))
        .unwrap();
        assert!(build_plan(&exotic_pkg, None).has_blocking_errors());
    }

    #[test]
    fn build_plan_resolves_yaml_catalogs_and_flags_yaml_extension_conflicts() {
        let pkg = package_json_from_value(&json!({
            "name": "app",
            "version": "1.0.0",
            "pnpm": {
                "packageExtensions": {
                    "foo": { "dependencies": { "bar": "catalog:" } }
                }
            }
        }))
        .unwrap();
        let mut root = package_json_from_value(&json!({
            "name": "root",
            "version": "1.0.0",
            "catalogs": {
                "default": { "bar": "^1.0.0" }
            }
        }))
        .unwrap();
        let ok_plan = build_plan(&pkg, Some(&root));
        assert!(!ok_plan.has_blocking_errors(), "{:?}", ok_plan.errors);
        assert_eq!(
            ok_plan.to_apply["foo"]
                .dependencies
                .get("bar")
                .map(String::as_str),
            Some("catalog:")
        );

        root.lpm
            .get_or_insert_with(Default::default)
            .workspace_yaml_package_extensions = Some(json!({
            "foo": { "dependencies": { "bar": "^2.0.0" } }
        }));
        let conflict_plan = build_plan(&pkg, Some(&root));
        assert!(conflict_plan.has_blocking_errors());
    }

    #[test]
    fn build_plan_translates_top_level_package_extensions_idempotently() {
        let pkg = package_json_from_value(&json!({
            "name": "bun-or-npm12-app",
            "version": "1.0.0",
            "packageExtensions": {
                "foo@*": {
                    "dependencies": { "bar": "^1.0.0" }
                }
            }
        }))
        .unwrap();
        let plan = build_plan(&pkg, None);
        assert!(!plan.has_blocking_errors(), "{:?}", plan.errors);
        assert!(plan.to_apply.contains_key("foo@*"));

        // Re-running migration once lpm.packageExtensions matches must be a clean no-op.
        let pkg_already_migrated = package_json_from_value(&json!({
            "name": "bun-or-npm12-app",
            "version": "1.0.0",
            "packageExtensions": {
                "foo@*": {
                    "dependencies": { "bar": "^1.0.0" }
                }
            },
            "lpm": {
                "packageExtensions": {
                    "foo@*": {
                        "dependencies": { "bar": "^1.0.0" }
                    }
                }
            }
        }))
        .unwrap();
        let second_plan = build_plan(&pkg_already_migrated, None);
        assert!(
            !second_plan.has_blocking_errors(),
            "{:?}",
            second_plan.errors
        );
        assert!(!second_plan.has_entries());
    }
}
