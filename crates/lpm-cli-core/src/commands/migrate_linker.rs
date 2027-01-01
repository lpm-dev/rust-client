use std::path::Path;

use lpm_cli_config::GlobalConfig;
use lpm_migrate::SourceKind;
use lpm_workspace::PackageJson;

/// Translation plan for source package manager linker settings into
/// `package.json > lpm.linker`.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct PnpmLinkerPlan {
    /// Canonical `lpm.linker` value to write (`"hoisted"`, `"isolated"`, or `"linked"`),
    /// or `None` when nothing should be written.
    pub(crate) linker_to_apply: Option<&'static str>,
    /// Source file or package manager that supplied the setting (for diagnostics).
    pub(crate) source_label: Option<&'static str>,
    /// True when `"hoisted"` was inferred to preserve a flat source layout (npm,
    /// Yarn classic / `node-modules`, or flat Bun) rather than translated from an
    /// explicit pnpm `nodeLinker` setting.
    pub(crate) is_flat_source_default: bool,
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

/// Build the migration linker plan for any supported source package manager.
///
/// - pnpm delegates to [`build_plan`] (`pnpm-workspace.yaml` / `.npmrc` `nodeLinker`).
/// - Standalone npm preserves the flat layout with `"hoisted"` unless `.npmrc`
///   configures a non-flat `install-strategy` (`nested` or `linked`).
/// - Standalone Yarn classic (v1, without PnP) and Yarn Berry with explicit
///   `nodeLinker: node-modules` in `.yarnrc.yml` preserve the flat layout with
///   `"hoisted"`.
/// - Standalone Bun preserves `"hoisted"` when `bunfig.toml` sets
///   `linker = "hoisted"`, or when unset without isolated layout evidence
///   (`node_modules/.bun`). Standalone Bun projects use hoisted layout even
///   when `bun.lock` records `configVersion: 1` (only workspaces default to
///   isolated under `configVersion: 1`).
/// - Workspaces keep the default `linked` linker unless pnpm explicitly
///   configured `nodeLinker`, because LPM's `hoisted` mode duplicates
///   per-member `node_modules` instead of hoisting to a shared root.
///
/// Flat-source defaults never clobber an explicit `package.json > lpm.linker`,
/// `lpm.strictHoist: true`, `.npmrc` `hoist=false`, `LPM_LINKER`, or
/// `~/.lpm/config.toml > linker` / `strict-hoist = true`.
pub(crate) fn build_plan_for_source(
    pkg: &PackageJson,
    cwd: &Path,
    source_kind: SourceKind,
    source_version: u32,
    is_workspace: bool,
    global_cfg: Option<&GlobalConfig>,
) -> PnpmLinkerPlan {
    if source_kind == SourceKind::Pnpm {
        return build_plan(pkg, cwd);
    }

    let mut plan = PnpmLinkerPlan::default();
    if is_workspace || pkg.workspaces.is_some() {
        return plan;
    }
    let effective_strict_hoist = global_cfg.is_some_and(|cfg| {
        crate::linker_config::resolve_effective_strict_hoist(None, Some(pkg), cfg, cwd)
    });
    if pkg.lpm.as_ref().is_some_and(|lpm| lpm.linker.is_some())
        || effective_strict_hoist
        || std::env::var("LPM_LINKER").is_ok_and(|v| !v.trim().is_empty())
        || global_cfg.is_none_or(|cfg| cfg.get_value("linker").is_some())
    {
        return plan;
    }

    let flat_source_label: Option<&'static str> = match source_kind {
        SourceKind::Npm => {
            let home = lpm_common::npm_home_dir();
            let strategy =
                lpm_registry::NpmrcConfig::read_setting(cwd, home.as_deref(), "install-strategy")
                    .map(|s| s.to_ascii_lowercase());
            match strategy.as_deref() {
                Some("nested" | "linked") => None,
                _ => Some("npm"),
            }
        }
        SourceKind::Yarn => {
            if cwd.join(".pnp.cjs").exists() || cwd.join(".pnp.js").exists() {
                None
            } else if source_version <= 1 {
                (!read_package_json_install_config_pnp(cwd)).then_some("Yarn")
            } else {
                let yarn_linker = read_yarnrc_node_linker(cwd).map(|s| s.to_ascii_lowercase());
                match yarn_linker.as_deref() {
                    Some("node-modules") => Some("Yarn"),
                    _ => None,
                }
            }
        }
        SourceKind::Bun => bun_is_flat_layout(cwd).then_some("Bun"),
        SourceKind::Pnpm => None,
    };

    if let Some(label) = flat_source_label {
        plan.linker_to_apply = Some("hoisted");
        plan.source_label = Some(label);
        plan.is_flat_source_default = true;
    }
    plan
}

fn read_package_json_install_config_pnp(cwd: &Path) -> bool {
    let path = cwd.join("package.json");
    let Ok(raw) = lpm_common::read_text_file_capped(&path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
    else {
        return false;
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(lpm_common::strip_utf8_bom_str(&raw))
    else {
        return false;
    };
    value
        .get("installConfig")
        .and_then(|cfg| cfg.get("pnp"))
        .and_then(serde_json::Value::as_bool)
        == Some(true)
}

fn read_yarnrc_node_linker(cwd: &Path) -> Option<String> {
    let path = cwd.join(".yarnrc.yml");
    let raw =
        lpm_common::read_text_file_capped(&path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES).ok()?;
    let doc: serde_yaml::Value = serde_yaml::from_str(lpm_common::strip_utf8_bom_str(&raw)).ok()?;
    let map = doc.as_mapping()?;
    map.get(serde_yaml::Value::String("nodeLinker".to_string()))
        .and_then(serde_yaml::Value::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn read_bunfig_install_linker(path: &Path) -> Option<String> {
    let raw =
        lpm_common::read_text_file_capped(path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES).ok()?;
    let root: toml::Table = lpm_common::strip_utf8_bom_str(&raw).parse().ok()?;
    root.get("install")
        .and_then(toml::Value::as_table)
        .and_then(|t| t.get("linker"))
        .and_then(toml::Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
}

fn bun_is_flat_layout(cwd: &Path) -> bool {
    let global_bunfig = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(dirs::home_dir)
        .map(|dir| dir.join(".bunfig.toml"));
    bun_is_flat_layout_with_global_bunfig(cwd, global_bunfig.as_deref())
}

fn bun_is_flat_layout_with_global_bunfig(cwd: &Path, global_bunfig: Option<&Path>) -> bool {
    let configured = read_bunfig_install_linker(&cwd.join("bunfig.toml"))
        .or_else(|| global_bunfig.and_then(read_bunfig_install_linker));
    if let Some(linker) = configured.as_deref() {
        return linker == "hoisted";
    }
    if cwd.join("node_modules").join(".bun").is_dir() {
        return false;
    }
    true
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

    fn isolate_migrate_linker_env() -> (tempfile::TempDir, crate::test_env::ScopedEnv) {
        let home_dir = tempfile::tempdir().unwrap();
        let global_npmrc = home_dir.path().join("global-npmrc-absent");
        let env = crate::test_env::ScopedEnv::update([
            ("HOME", Some(home_dir.path().as_os_str().to_os_string())),
            (
                "USERPROFILE",
                Some(home_dir.path().as_os_str().to_os_string()),
            ),
            ("LPM_LINKER", None),
            ("NPM_CONFIG_HOIST", None),
            ("npm_config_hoist", None),
            ("NPM_CONFIG_INSTALL_STRATEGY", None),
            ("npm_config_install_strategy", None),
            ("NPM_CONFIG_USERCONFIG", None),
            ("npm_config_userconfig", None),
            (
                "NPM_CONFIG_GLOBALCONFIG",
                Some(global_npmrc.as_os_str().to_os_string()),
            ),
            (
                "npm_config_globalconfig",
                Some(global_npmrc.as_os_str().to_os_string()),
            ),
        ]);
        (home_dir, env)
    }

    #[test]
    fn npm_migration_sets_hoisted_unless_non_flat_strategy_or_explicit_config() {
        let tmp = tempfile::tempdir().unwrap();
        let (_home, _env) = isolate_migrate_linker_env();
        std::fs::write(
            tmp.path().join("package.json"),
            r#"{"name":"app","version":"1.0.0"}"#,
        )
        .unwrap();
        let pkg = package_json_from_value(&json!({"name": "app", "version": "1.0.0"})).unwrap();
        let global = GlobalConfig::empty();

        let plan =
            build_plan_for_source(&pkg, tmp.path(), SourceKind::Npm, 3, false, Some(&global));
        assert_eq!(plan.linker_to_apply, Some("hoisted"));
        assert_eq!(plan.source_label, Some("npm"));
        assert!(plan.is_flat_source_default);

        // Workspaces keep the default `linked` linker rather than duplicating per-member trees.
        let ws_plan =
            build_plan_for_source(&pkg, tmp.path(), SourceKind::Npm, 3, true, Some(&global));
        assert_eq!(ws_plan.linker_to_apply, None);

        // Corrupt/unreadable global config skips the flat default instead of clobbering it.
        let unreadable_cfg_plan =
            build_plan_for_source(&pkg, tmp.path(), SourceKind::Npm, 3, false, None);
        assert_eq!(unreadable_cfg_plan.linker_to_apply, None);

        std::fs::write(
            tmp.path().join(".npmrc"),
            "install-strategy=nested # inline comment\n",
        )
        .unwrap();
        let nested_plan =
            build_plan_for_source(&pkg, tmp.path(), SourceKind::Npm, 3, false, Some(&global));
        assert_eq!(nested_plan.linker_to_apply, None);

        std::fs::remove_file(tmp.path().join(".npmrc")).unwrap();
        let existing_pkg = package_json_from_value(&json!({
            "name": "app",
            "version": "1.0.0",
            "lpm": { "linker": "linked" }
        }))
        .unwrap();
        let existing_plan = build_plan_for_source(
            &existing_pkg,
            tmp.path(),
            SourceKind::Npm,
            3,
            false,
            Some(&global),
        );
        assert_eq!(existing_plan.linker_to_apply, None);

        let strict_hoist_pkg = package_json_from_value(&json!({
            "name": "app",
            "version": "1.0.0",
            "lpm": { "strictHoist": true }
        }))
        .unwrap();
        let strict_plan = build_plan_for_source(
            &strict_hoist_pkg,
            tmp.path(),
            SourceKind::Npm,
            3,
            false,
            Some(&global),
        );
        assert_eq!(strict_plan.linker_to_apply, None);
    }

    #[test]
    fn yarn_classic_and_berry_node_modules_set_hoisted_while_berry_default_stays_linked() {
        let tmp = tempfile::tempdir().unwrap();
        let (_home, _env) = isolate_migrate_linker_env();
        let pkg = package_json_from_value(&json!({"name": "app", "version": "1.0.0"})).unwrap();
        let global = GlobalConfig::empty();

        let v1_plan =
            build_plan_for_source(&pkg, tmp.path(), SourceKind::Yarn, 1, false, Some(&global));
        assert_eq!(v1_plan.linker_to_apply, Some("hoisted"));
        assert!(v1_plan.is_flat_source_default);

        // Yarn v1 with `installConfig.pnp: true` in package.json is not a flat layout.
        std::fs::write(
            tmp.path().join("package.json"),
            r#"{"name":"app","version":"1.0.0","installConfig":{"pnp":true}}"#,
        )
        .unwrap();
        let v1_install_cfg_pnp =
            build_plan_for_source(&pkg, tmp.path(), SourceKind::Yarn, 1, false, Some(&global));
        assert_eq!(v1_install_cfg_pnp.linker_to_apply, None);
        std::fs::remove_file(tmp.path().join("package.json")).unwrap();

        let berry_default =
            build_plan_for_source(&pkg, tmp.path(), SourceKind::Yarn, 8, false, Some(&global));
        assert_eq!(berry_default.linker_to_apply, None);

        std::fs::write(tmp.path().join(".yarnrc.yml"), "nodeLinker: node-modules\n").unwrap();
        let berry_nm =
            build_plan_for_source(&pkg, tmp.path(), SourceKind::Yarn, 8, false, Some(&global));
        assert_eq!(berry_nm.linker_to_apply, Some("hoisted"));

        std::fs::write(tmp.path().join(".yarnrc.yml"), "nodeLinker: pnpm\n").unwrap();
        let berry_pnpm =
            build_plan_for_source(&pkg, tmp.path(), SourceKind::Yarn, 8, false, Some(&global));
        assert_eq!(berry_pnpm.linker_to_apply, None);

        std::fs::write(tmp.path().join(".pnp.cjs"), "/* pnp */\n").unwrap();
        let classic_pnp =
            build_plan_for_source(&pkg, tmp.path(), SourceKind::Yarn, 1, false, Some(&global));
        assert_eq!(classic_pnp.linker_to_apply, None);
    }

    #[test]
    fn bun_migration_distinguishes_flat_standalone_and_isolated_layouts() {
        let tmp = tempfile::tempdir().unwrap();
        let (_home, _env) = isolate_migrate_linker_env();
        let workspace = package_json_from_value(
            &json!({"name": "mono", "version": "1.0.0", "workspaces": ["packages/*"]}),
        )
        .unwrap();
        let global = GlobalConfig::empty();

        // Isolated from host ~/.bunfig.toml by passing None.
        assert!(bun_is_flat_layout_with_global_bunfig(tmp.path(), None));

        std::fs::write(
            tmp.path().join("bunfig.toml"),
            "[install]\nlinker = \"isolated\"\n",
        )
        .unwrap();
        assert!(!bun_is_flat_layout_with_global_bunfig(tmp.path(), None));
        std::fs::remove_file(tmp.path().join("bunfig.toml")).unwrap();

        // Standalone Bun with `node_modules/.bun` is isolated, not flat.
        std::fs::create_dir_all(tmp.path().join("node_modules/.bun")).unwrap();
        assert!(!bun_is_flat_layout_with_global_bunfig(tmp.path(), None));
        std::fs::remove_dir_all(tmp.path().join("node_modules")).unwrap();

        // Standalone Bun uses hoisted layout even with `configVersion: 1`
        // (only workspaces default to isolated under `configVersion: 1`).
        std::fs::write(
            tmp.path().join("bun.lock"),
            "{\n  \"configVersion\": 1,\n}\n",
        )
        .unwrap();
        assert!(bun_is_flat_layout_with_global_bunfig(tmp.path(), None));

        // Global bunfig configures isolated layout when present.
        let global_bunfig = tmp.path().join("global.bunfig.toml");
        std::fs::write(&global_bunfig, "[install]\nlinker = \"isolated\"\n").unwrap();
        assert!(!bun_is_flat_layout_with_global_bunfig(
            tmp.path(),
            Some(&global_bunfig)
        ));

        // `.npmrc` `hoist=false # comment` prevents flat-source `hoisted` default.
        let standalone =
            package_json_from_value(&json!({"name": "app", "version": "1.0.0"})).unwrap();
        std::fs::write(
            tmp.path().join("package.json"),
            r#"{"name":"app","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(tmp.path().join(".npmrc"), "hoist=false # inline comment\n").unwrap();
        let npm_strict = build_plan_for_source(
            &standalone,
            tmp.path(),
            SourceKind::Npm,
            3,
            false,
            Some(&global),
        );
        assert_eq!(npm_strict.linker_to_apply, None);
        std::fs::remove_file(tmp.path().join(".npmrc")).unwrap();

        // String `"true"` written by `lpm config set strict-hoist true` suppresses flat default,
        // unless the project explicitly opts out with `lpm.strictHoist: false`.
        let mut strict_global = GlobalConfig::empty();
        strict_global.table_mut().insert(
            "strict-hoist".to_string(),
            toml::Value::String("true".to_string()),
        );
        let suppressed = build_plan_for_source(
            &standalone,
            tmp.path(),
            SourceKind::Npm,
            3,
            false,
            Some(&strict_global),
        );
        assert_eq!(suppressed.linker_to_apply, None);

        let opt_out = package_json_from_value(&json!({
            "name": "app",
            "version": "1.0.0",
            "lpm": { "strictHoist": false }
        }))
        .unwrap();
        let allowed = build_plan_for_source(
            &opt_out,
            tmp.path(),
            SourceKind::Npm,
            3,
            false,
            Some(&strict_global),
        );
        assert_eq!(allowed.linker_to_apply, Some("hoisted"));

        // Bun workspaces always keep default `linked`.
        let ws_plan = build_plan_for_source(
            &workspace,
            tmp.path(),
            SourceKind::Bun,
            1,
            true,
            Some(&global),
        );
        assert_eq!(ws_plan.linker_to_apply, None);
    }
}
