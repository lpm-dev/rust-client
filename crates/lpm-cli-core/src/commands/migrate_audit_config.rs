use std::collections::HashSet;

use lpm_workspace::{
    PackageJson, extract_pnpm_audit_config_ids, is_valid_advisory_id, parse_audit_config,
};

#[derive(Debug, Default)]
pub(crate) struct PnpmAuditConfigPlan {
    pub(crate) ids_to_apply: Vec<String>,
    pub(crate) errors: Vec<String>,
}

impl PnpmAuditConfigPlan {
    pub(crate) fn has_entries(&self) -> bool {
        !self.ids_to_apply.is_empty()
    }

    pub(crate) fn has_blocking_errors(&self) -> bool {
        !self.errors.is_empty()
    }
}

/// Build a translation plan from `package.json > pnpm.auditConfig` and
/// `pnpm-workspace.yaml > auditConfig` into `lpm.audit.ignore`.
pub(crate) fn build_plan(pkg: &PackageJson) -> PnpmAuditConfigPlan {
    let mut plan = PnpmAuditConfigPlan::default();
    let Some(pnpm_audit) = pkg.effective_pnpm_audit_config_value() else {
        return plan;
    };
    let extracted = extract_pnpm_audit_config_ids(&pnpm_audit);
    if extracted.is_empty() {
        return plan;
    }
    for invalid in &extracted.invalid_shapes {
        plan.errors.push(format!(
            "unsupported `pnpm.auditConfig` shape `{invalid}`; expected string arrays for `ignoreGhsas` / `ignoreCves`"
        ));
    }

    let now_unix = lpm_common::Timestamp::now().unix_seconds();
    let mut active_global_lpm_ids: HashSet<String> = HashSet::new();
    let mut restricted_or_expired_lpm_ids: HashSet<String> = HashSet::new();
    if let Some(raw) = pkg.lpm.as_ref().and_then(|lpm| lpm.audit.as_ref()) {
        match parse_audit_config(Some(raw)) {
            Ok(cfg) => {
                for rule in cfg.ignore {
                    let key = rule.id.to_ascii_uppercase();
                    if rule.is_unscoped_and_active_at(now_unix) {
                        active_global_lpm_ids.insert(key);
                    } else {
                        restricted_or_expired_lpm_ids.insert(key);
                    }
                }
            }
            Err(err) => {
                plan.errors.push(format!(
                    "existing `lpm.audit` configuration is invalid and cannot be merged: {err}"
                ));
                return plan;
            }
        }
    }

    let mut seen = active_global_lpm_ids;
    for raw_id in extracted.all_ids() {
        if !is_valid_advisory_id(raw_id) {
            plan.errors.push(format!(
                "invalid advisory ID `{raw_id}` in `pnpm.auditConfig`"
            ));
            continue;
        }
        let upper = raw_id.to_ascii_uppercase();
        if !seen.contains(&upper) && restricted_or_expired_lpm_ids.contains(&upper) {
            plan.errors.push(format!(
                "cannot translate global `pnpm.auditConfig` ignore `{raw_id}`: `lpm.audit.ignore` already declares a package-scoped or expired rule for `{raw_id}`; reconcile the conflict before migrating"
            ));
            continue;
        }
        if seen.insert(upper) {
            plan.ids_to_apply.push(raw_id.to_owned());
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
    fn build_plan_translates_uncovered_ghsas_and_cves_and_dedups_case_insensitively() {
        let pkg = package_json_from_value(&json!({
            "name": "app",
            "version": "1.0.0",
            "pnpm": {
                "auditConfig": {
                    "ignoreGhsas": ["GHSA-1111-2222-3333", "GHSA-aaaa-bbbb-cccc"],
                    "ignoreCves": ["CVE-2026-9999", "cve-2026-9999"]
                }
            },
            "lpm": {
                "audit": {
                    "ignore": ["ghsa-1111-2222-3333"]
                }
            }
        }))
        .unwrap();
        let plan = build_plan(&pkg);
        assert!(!plan.has_blocking_errors());
        assert_eq!(
            plan.ids_to_apply,
            vec!["GHSA-aaaa-bbbb-cccc", "CVE-2026-9999"]
        );
    }

    #[test]
    fn build_plan_blocks_on_invalid_advisory_id_or_shape() {
        let pkg = package_json_from_value(&json!({
            "name": "app",
            "version": "1.0.0",
            "pnpm": {
                "auditConfig": {
                    "ignoreGhsas": ["not valid id"]
                }
            }
        }))
        .unwrap();
        let plan = build_plan(&pkg);
        assert!(plan.has_blocking_errors());
    }

    #[test]
    fn build_plan_blocks_when_existing_lpm_rule_is_scoped_or_expired() {
        let pkg = package_json_from_value(&json!({
            "name": "app",
            "version": "1.0.0",
            "pnpm": {
                "auditConfig": {
                    "ignoreGhsas": ["GHSA-1111-2222-3333", "GHSA-4444-5555-6666"]
                }
            },
            "lpm": {
                "audit": {
                    "ignore": [
                        {
                            "id": "GHSA-1111-2222-3333",
                            "packages": ["minimatch@3.1.2"]
                        },
                        {
                            "id": "GHSA-4444-5555-6666",
                            "expires": "2020-01-01"
                        }
                    ]
                }
            }
        }))
        .unwrap();
        let plan = build_plan(&pkg);
        assert!(plan.has_blocking_errors());
        assert_eq!(plan.errors.len(), 2);
        assert!(plan.ids_to_apply.is_empty());
    }

    #[test]
    fn build_plan_reads_pnpm_workspace_yaml_audit_config() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), r#"{"name":"app"}"#).unwrap();
        std::fs::write(
            dir.path().join("pnpm-workspace.yaml"),
            "auditConfig:\n  ignoreGhsas:\n    - GHSA-1111-2222-3333\n  ignoreCves:\n    - CVE-2026-1234\n",
        )
        .unwrap();
        let mut pkg = lpm_workspace::read_package_json(&dir.path().join("package.json")).unwrap();
        lpm_workspace::merge_standalone_pnpm_workspace_package_extensions(dir.path(), &mut pkg)
            .unwrap();
        let plan = build_plan(&pkg);
        assert!(!plan.has_blocking_errors(), "{:?}", plan.errors);
        assert_eq!(
            plan.ids_to_apply,
            vec!["GHSA-1111-2222-3333", "CVE-2026-1234"]
        );
    }
}
