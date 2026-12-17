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

/// Build a translation plan from `package.json > pnpm.packageExtensions` into
/// `package.json > lpm.packageExtensions`.
pub(crate) fn build_plan(pkg: &PackageJson) -> PnpmPackageExtensionsPlan {
    let mut plan = PnpmPackageExtensionsPlan::default();
    let Some(pnpm_ext) = pkg.pnpm.as_ref().map(|p| &p.package_extensions) else {
        return plan;
    };
    if pnpm_ext.is_null() {
        return plan;
    }

    let pnpm_parsed = match parse_package_extensions(Some(pnpm_ext)) {
        Ok(parsed) => parsed,
        Err(err) => {
            plan.errors.push(format!(
                "invalid `pnpm.packageExtensions` configuration: {err}"
            ));
            return plan;
        }
    };
    if pnpm_parsed.entries.is_empty() {
        return plan;
    }

    let resolved_for_validation =
        match resolve_package_extensions_catalogs(&pnpm_parsed, &pkg.catalogs) {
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
        match existing_lpm.entries.get(&selector) {
            Some(lpm_spec) if lpm_spec == &pnpm_spec => {}
            Some(_) => {
                plan.errors.push(format!(
                    "conflict for `packageExtensions` selector `{selector}`: `pnpm.packageExtensions` and `lpm.packageExtensions` declare different specs; reconcile them before migrating"
                ));
            }
            None => {
                plan.to_apply.insert(selector, pnpm_spec);
            }
        }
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

        let plan = build_plan(&pkg);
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
        assert!(build_plan(&conflict_pkg).has_blocking_errors());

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
        assert!(build_plan(&exotic_pkg).has_blocking_errors());
    }
}
