use std::path::Path;

use lpm_workspace::PackageJson;

/// Translation plan for pnpm's `nodeLinker` / `node-linker` setting into
/// `package.json > lpm.linker`.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct PnpmLinkerPlan {
    /// Canonical `lpm.linker` value to write (`"hoisted"` or `"isolated"`),
    /// or `None` when nothing should be written.
    pub(crate) linker_to_apply: Option<&'static str>,
    /// Source file that supplied the setting (for diagnostics).
    pub(crate) source_label: Option<&'static str>,
    /// Non-blocking warnings (e.g. unsupported `"pnp"` or non-clobbering conflict
    /// with an existing `lpm.linker` value).
    pub(crate) warnings: Vec<String>,
}

impl PnpmLinkerPlan {
    pub(crate) fn has_entries(&self) -> bool {
        self.linker_to_apply.is_some()
    }
}

/// Inspect `pnpm-workspace.yaml` (`nodeLinker` / `node-linker` and `hoist`)
/// and project `.npmrc` (`node-linker` and `hoist`), with `pnpm-workspace.yaml`
/// taking precedence.
///
/// Maps:
/// - `"hoisted"` -> `"hoisted"`
/// - `"isolated"` -> `"isolated"` when `hoist=false`, otherwise `"linked"`
///   (matching pnpm's default hidden-hoist behavior)
/// - `"pnp"` -> warning (Plug'n'Play is unsupported)
///
/// Never clobbers an existing `package.json > lpm.linker`.
pub(crate) fn build_plan(pkg: &PackageJson, cwd: &Path) -> PnpmLinkerPlan {
    let mut plan = PnpmLinkerPlan::default();

    let yaml_value = read_pnpm_workspace_node_linker(cwd);
    let npmrc_value = read_project_npmrc_node_linker(cwd);

    let (raw_value, source_label) = match (yaml_value, npmrc_value) {
        (Some(val), _) => (val, "pnpm-workspace.yaml"),
        (None, Some(val)) => (val, ".npmrc"),
        (None, None) => return plan,
    };

    let normalized = raw_value.trim().to_ascii_lowercase();
    let mapped = match normalized.as_str() {
        "hoisted" => "hoisted",
        "isolated" => {
            // pnpm's `nodeLinker: isolated` defaults to `hoist=true` (hidden
            // `node_modules/.pnpm/node_modules/` fallback), which maps to LPM's
            // `linked` mode. Only when pnpm explicitly sets `hoist=false` does
            // it map to strict `isolated`.
            let pnpm_hoist = read_pnpm_workspace_hoist(cwd)
                .or_else(|| read_project_npmrc_hoist(cwd))
                .unwrap_or(true);
            if pnpm_hoist { "linked" } else { "isolated" }
        }
        "pnp" => {
            plan.warnings.push(format!(
                "pnpm `nodeLinker: pnp` in {source_label} is not supported by LPM (Plug'n'Play is not implemented); keeping default `linked` linker."
            ));
            return plan;
        }
        other => {
            plan.warnings.push(format!(
                "unrecognized pnpm `nodeLinker` value {other:?} in {source_label}; skipping `lpm.linker` translation."
            ));
            return plan;
        }
    };

    if let Some(existing) = pkg.lpm.as_ref().and_then(|lpm| lpm.linker.as_deref()) {
        if existing.eq_ignore_ascii_case(mapped)
            || (mapped == "hoisted" && existing.eq_ignore_ascii_case("flat"))
        {
            return plan;
        }
        plan.warnings.push(format!(
            "`package.json > lpm.linker` is already set to {existing:?}; keeping it instead of overwriting with {mapped:?} from {source_label}."
        ));
        return plan;
    }

    plan.linker_to_apply = Some(mapped);
    plan.source_label = Some(source_label);
    plan
}

fn read_pnpm_workspace_node_linker(cwd: &Path) -> Option<String> {
    let path = cwd.join("pnpm-workspace.yaml");
    let raw =
        lpm_common::read_text_file_capped(&path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES).ok()?;
    let doc: serde_yaml::Value = serde_yaml::from_str(lpm_common::strip_utf8_bom_str(&raw)).ok()?;
    let map = doc.as_mapping()?;
    for key in ["nodeLinker", "node-linker"] {
        if let Some(val) = map.get(serde_yaml::Value::String(key.to_string()))
            && let Some(s) = val.as_str()
            && !s.trim().is_empty()
        {
            return Some(s.trim().to_string());
        }
    }
    None
}

fn read_pnpm_workspace_hoist(cwd: &Path) -> Option<bool> {
    let path = cwd.join("pnpm-workspace.yaml");
    let raw =
        lpm_common::read_text_file_capped(&path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES).ok()?;
    let doc: serde_yaml::Value = serde_yaml::from_str(lpm_common::strip_utf8_bom_str(&raw)).ok()?;
    let map = doc.as_mapping()?;
    let val = map.get(serde_yaml::Value::String("hoist".to_string()))?;
    if let Some(b) = val.as_bool() {
        return Some(b);
    }
    val.as_str()
        .and_then(|s| match s.trim().to_ascii_lowercase().as_str() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        })
}

fn read_project_npmrc_node_linker(cwd: &Path) -> Option<String> {
    let path = cwd.join(".npmrc");
    let raw =
        lpm_common::read_text_file_capped(&path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES).ok()?;
    let mut found: Option<String> = None;
    for line in lpm_common::strip_utf8_bom_str(&raw).lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let Some((key, val)) = trimmed.split_once('=') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case("node-linker") {
            let unquoted = val
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .trim()
                .to_string();
            if !unquoted.is_empty() {
                found = Some(unquoted);
            }
        }
    }
    found
}

fn read_project_npmrc_hoist(cwd: &Path) -> Option<bool> {
    let path = cwd.join(".npmrc");
    let raw =
        lpm_common::read_text_file_capped(&path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES).ok()?;
    let mut found: Option<bool> = None;
    for line in lpm_common::strip_utf8_bom_str(&raw).lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let Some((key, val)) = trimmed.split_once('=') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case("hoist") {
            let unquoted = val.trim().trim_matches('"').trim_matches('\'').trim();
            match unquoted.to_ascii_lowercase().as_str() {
                "true" => found = Some(true),
                "false" => found = Some(false),
                _ => {}
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpm_workspace::package_json_from_value;
    use serde_json::json;

    #[test]
    fn pnpm_workspace_yaml_node_linker_hoisted_maps_to_hoisted() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("pnpm-workspace.yaml"),
            "packages:\n  - 'packages/*'\nnodeLinker: hoisted\n",
        )
        .unwrap();
        let pkg = package_json_from_value(&json!({"name": "app", "version": "1.0.0"})).unwrap();
        let plan = build_plan(&pkg, tmp.path());
        assert_eq!(plan.linker_to_apply, Some("hoisted"));
        assert_eq!(plan.source_label, Some("pnpm-workspace.yaml"));
        assert!(plan.warnings.is_empty());
    }

    #[test]
    fn pnpm_workspace_yaml_kebab_case_wins_over_npmrc() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("pnpm-workspace.yaml"),
            "node-linker: hoisted\n",
        )
        .unwrap();
        std::fs::write(tmp.path().join(".npmrc"), "node-linker=isolated\n").unwrap();
        let pkg = package_json_from_value(&json!({"name": "app", "version": "1.0.0"})).unwrap();
        let plan = build_plan(&pkg, tmp.path());
        assert_eq!(plan.linker_to_apply, Some("hoisted"));
        assert_eq!(plan.source_label, Some("pnpm-workspace.yaml"));
    }

    #[test]
    fn npmrc_node_linker_isolated_defaults_to_linked_and_honors_hoist_false() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join(".npmrc"),
            "# comment\nnode-linker = isolated\n",
        )
        .unwrap();
        let pkg = package_json_from_value(&json!({"name": "app", "version": "1.0.0"})).unwrap();
        let plan = build_plan(&pkg, tmp.path());
        assert_eq!(plan.linker_to_apply, Some("linked"));
        assert_eq!(plan.source_label, Some(".npmrc"));

        // Explicit `hoist=false` maps pnpm `isolated` to LPM strict `isolated`.
        std::fs::write(
            tmp.path().join(".npmrc"),
            "node-linker = isolated\nhoist = false\n",
        )
        .unwrap();
        let strict_plan = build_plan(&pkg, tmp.path());
        assert_eq!(strict_plan.linker_to_apply, Some("isolated"));
        assert_eq!(strict_plan.source_label, Some(".npmrc"));

        // `pnpm-workspace.yaml` `hoist: true` overrides `.npmrc` `hoist=false`.
        std::fs::write(
            tmp.path().join("pnpm-workspace.yaml"),
            "nodeLinker: isolated\nhoist: true\n",
        )
        .unwrap();
        let yaml_plan = build_plan(&pkg, tmp.path());
        assert_eq!(yaml_plan.linker_to_apply, Some("linked"));
        assert_eq!(yaml_plan.source_label, Some("pnpm-workspace.yaml"));
    }

    #[test]
    fn pnp_emits_warning_and_leaves_linker_unset() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("pnpm-workspace.yaml"), "nodeLinker: pnp\n").unwrap();
        let pkg = package_json_from_value(&json!({"name": "app", "version": "1.0.0"})).unwrap();
        let plan = build_plan(&pkg, tmp.path());
        assert_eq!(plan.linker_to_apply, None);
        assert_eq!(plan.warnings.len(), 1);
        assert!(plan.warnings[0].contains("pnp"));
    }

    #[test]
    fn existing_lpm_linker_is_idempotent_and_non_clobbering() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("pnpm-workspace.yaml"),
            "nodeLinker: hoisted\n",
        )
        .unwrap();

        let same_pkg = package_json_from_value(&json!({
            "name": "app",
            "version": "1.0.0",
            "lpm": { "linker": "hoisted" }
        }))
        .unwrap();
        let same_plan = build_plan(&same_pkg, tmp.path());
        assert_eq!(same_plan.linker_to_apply, None);
        assert!(same_plan.warnings.is_empty());

        let diff_pkg = package_json_from_value(&json!({
            "name": "app",
            "version": "1.0.0",
            "lpm": { "linker": "isolated" }
        }))
        .unwrap();
        let diff_plan = build_plan(&diff_pkg, tmp.path());
        assert_eq!(diff_plan.linker_to_apply, None);
        assert_eq!(diff_plan.warnings.len(), 1);
        assert!(diff_plan.warnings[0].contains("already set"));
    }
}
