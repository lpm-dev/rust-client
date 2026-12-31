//! Shared pnpm-compatible `publishConfig` manifest projection and fail-closed
//! executable TypeScript entrypoint validation for `lpm publish` and `lpm deploy`.

use lpm_common::LpmError;

/// Manifest fields that `publishConfig` overrides at publish / deploy time,
/// matching pnpm's exportable manifest projection contract (excluding `name`,
/// which is validated and rewritten through target identity resolution).
const PROJECTED_PUBLISH_CONFIG_FIELDS: &[&str] = &[
    "main",
    "module",
    "esnext",
    "es2015",
    "types",
    "typings",
    "exports",
    "bin",
    "browser",
    "files",
    "engines",
    "cpu",
    "os",
    "libc",
    "typesVersions",
    "umd:main",
    "unpkg",
    "jsdelivr",
    "type",
    "imports",
];

/// Non-Node framework conditions where executable TypeScript targets are
/// downgraded to warnings rather than hard refusals.
const NON_NODE_WARNING_CONDITIONS: &[&str] = &["source", "astro", "bun", "deno", "development"];

pub(crate) fn allow_ts_exports_from_manifest(pkg: &serde_json::Value) -> Result<bool, LpmError> {
    let Some(lpm) = pkg.get("lpm").and_then(serde_json::Value::as_object) else {
        return Ok(false);
    };
    let Some(value) = lpm.get("allowTsExports") else {
        return Ok(false);
    };
    if value.is_null() {
        return Ok(false);
    }
    value.as_bool().ok_or_else(|| {
        LpmError::PackageJson("package.json `lpm.allowTsExports` must be a boolean".to_string())
    })
}

const NODE_SELECTABLE_CONDITIONS: &[&str] = &[
    "node",
    "node-addons",
    "import",
    "require",
    "default",
    "module-sync",
];

fn context_error(context: &str, msg: String) -> LpmError {
    if context == "deploy" {
        LpmError::Deploy(msg)
    } else {
        LpmError::Publish(msg)
    }
}

/// Project supported override fields from `pkg["publishConfig"]` onto the
/// top-level manifest object and strip the projected override keys from
/// `publishConfig`.
///
/// Fails closed if `publishConfig.files` is present and not an array of
/// strings so a malformed override never silently drops an existing allowlist.
/// Returns `Ok(true)` if `pkg` was modified.
pub(crate) fn apply_publish_config_projection(
    pkg: &mut serde_json::Value,
    context: &str,
) -> Result<bool, LpmError> {
    let Some(root) = pkg.as_object_mut() else {
        return Ok(false);
    };
    if let Some(files_val) = root
        .get("publishConfig")
        .and_then(serde_json::Value::as_object)
        .and_then(|pc| pc.get("files"))
        && !files_val.is_null()
        && !files_val
            .as_array()
            .is_some_and(|arr| arr.iter().all(serde_json::Value::is_string))
    {
        return Err(context_error(
            context,
            "invalid `publishConfig.files`: expected an array of strings or null".to_string(),
        ));
    }

    let overrides: Vec<(String, serde_json::Value)> = {
        let Some(publish_cfg) = root
            .get_mut("publishConfig")
            .and_then(serde_json::Value::as_object_mut)
        else {
            return Ok(false);
        };
        let mut extracted = Vec::new();
        for &field in PROJECTED_PUBLISH_CONFIG_FIELDS {
            if let Some(val) = publish_cfg.remove(field) {
                extracted.push((field.to_string(), val));
            }
        }
        extracted
    };

    if overrides.is_empty() {
        return Ok(false);
    }

    for (key, val) in overrides {
        if val.is_null() {
            root.remove(&key);
        } else {
            root.insert(key, val);
        }
    }

    if root
        .get("publishConfig")
        .and_then(serde_json::Value::as_object)
        .is_some_and(serde_json::Map::is_empty)
    {
        root.remove("publishConfig");
    }

    Ok(true)
}

/// Returns `true` if `path` refers to an executable TypeScript source file
/// (`.ts`, `.tsx`, `.mts`, `.cts`), including percent-encoded forms such as
/// `./src/index%2Ets`, while explicitly allowing TypeScript declaration files
/// (`.d.ts`, `.d.mts`, `.d.cts`).
pub(crate) fn is_executable_ts_entrypoint(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let path_only = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
    let decoded = urlencoding::decode(path_only).unwrap_or(std::borrow::Cow::Borrowed(path_only));
    let lower = decoded.to_ascii_lowercase();
    if lower.ends_with(".d.ts") || lower.ends_with(".d.mts") || lower.ends_with(".d.cts") {
        return false;
    }
    lower.ends_with(".ts")
        || lower.ends_with(".tsx")
        || lower.ends_with(".mts")
        || lower.ends_with(".cts")
}

fn ts_opt_in_hint(context: &str) -> &'static str {
    if context == "deploy" {
        r#"or opt in with `"lpm": { "allowTsExports": true }` in package.json."#
    } else {
        r#"or opt in with `--allow-ts-exports` or `"lpm": { "allowTsExports": true }` in package.json."#
    }
}

#[cfg(test)]
pub(crate) fn validate_no_executable_ts_exports(
    pkg: &serde_json::Value,
    package_label: &str,
    context: &str,
) -> Result<Vec<String>, LpmError> {
    let allow_ts_exports = allow_ts_exports_from_manifest(pkg)?;
    let Some(root) = pkg.as_object() else {
        return Ok(Vec::new());
    };
    let mut violations: Vec<(String, String)> = Vec::new();
    let mut warning_entries: Vec<(String, String)> = Vec::new();
    if let Some(exports) = root.get("exports") {
        collect_conditional_ts_violations(
            exports,
            "exports",
            true,
            false,
            &mut violations,
            &mut warning_entries,
        );
    }
    if let Some(imports) = root.get("imports") {
        collect_conditional_ts_violations(
            imports,
            "imports",
            true,
            true,
            &mut violations,
            &mut warning_entries,
        );
    }
    let mut warnings = Vec::new();
    if !warning_entries.is_empty() {
        let formatted: Vec<String> = warning_entries
            .iter()
            .map(|(field, target)| format!("{field} = {target:?}"))
            .collect();
        warnings.push(format!(
            "package `{package_label}` has TypeScript target(s) in package-internal `imports` or non-Node conditions: {}",
            formatted.join(", ")
        ));
    }
    if violations.is_empty() {
        return Ok(warnings);
    }
    let formatted: Vec<String> = violations
        .iter()
        .map(|(field, target)| format!("{field} = {target:?}"))
        .collect();
    if allow_ts_exports {
        warnings.push(format!(
            "allowing executable TypeScript entrypoint(s) for `{package_label}`: {}",
            formatted.join(", ")
        ));
        return Ok(warnings);
    }
    let msg = format!(
        "refusing to {context} `{package_label}` with raw executable TypeScript entrypoint(s): {}. \
         Build compiled JavaScript outputs and set `publishConfig` (`exports`/`main`/`bin`) to point at the built `.js`/`.mjs`/`.cjs` files \
         (`.d.ts`/`.d.mts`/`.d.cts` type declarations are allowed), {}",
        formatted.join(", "),
        ts_opt_in_hint(context),
    );
    Err(context_error(context, msg))
}

#[cfg(test)]
pub(crate) fn validate_no_executable_ts_entrypoints(
    pkg: &serde_json::Value,
    package_label: &str,
    context: &str,
) -> Result<Vec<String>, LpmError> {
    validate_executable_ts_entrypoints_in_dir(pkg, None, package_label, context, false)
}

#[cfg(test)]
pub(crate) fn validate_executable_ts_entrypoints_with_options(
    pkg: &serde_json::Value,
    package_label: &str,
    context: &str,
    cli_allow_ts_exports: bool,
) -> Result<Vec<String>, LpmError> {
    validate_executable_ts_entrypoints_in_dir(
        pkg,
        None,
        package_label,
        context,
        cli_allow_ts_exports,
    )
}

pub(crate) fn validate_executable_ts_entrypoints_in_dir(
    pkg: &serde_json::Value,
    source_dir: Option<&std::path::Path>,
    package_label: &str,
    context: &str,
    cli_allow_ts_exports: bool,
) -> Result<Vec<String>, LpmError> {
    let allow_ts_exports = cli_allow_ts_exports || allow_ts_exports_from_manifest(pkg)?;
    let Some(root) = pkg.as_object() else {
        return Ok(Vec::new());
    };
    let mut bin_violations: Vec<(String, String)> = Vec::new();
    let mut violations: Vec<(String, String)> = Vec::new();
    let mut warning_entries: Vec<(String, String)> = Vec::new();

    for field in [
        "main", "module", "esnext", "es2015", "umd:main", "unpkg", "jsdelivr",
    ] {
        if let Some(val) = root.get(field).and_then(serde_json::Value::as_str)
            && is_executable_ts_entrypoint(val)
        {
            violations.push((field.to_string(), val.to_string()));
        }
    }

    if let Some(bin) = root.get("bin") {
        match bin {
            serde_json::Value::String(s) if is_executable_ts_entrypoint(s) => {
                bin_violations.push(("bin".to_string(), s.clone()));
            }
            serde_json::Value::Object(map) => {
                for (bin_name, val) in map {
                    if let Some(s) = val.as_str()
                        && is_executable_ts_entrypoint(s)
                    {
                        bin_violations.push((format!("bin.{bin_name}"), s.to_string()));
                    }
                }
            }
            _ => {}
        }
    } else if let Some(dir) = source_dir
        && let Some(dir_bin) = root
            .get("directories")
            .and_then(|d| d.get("bin"))
            .and_then(serde_json::Value::as_str)
    {
        for (cmd, target) in lpm_workspace::directories_bin_entries(dir, dir_bin) {
            if is_executable_ts_entrypoint(&target) {
                bin_violations.push((format!("directories.bin.{cmd}"), target));
            }
        }
    }

    if let Some(browser) = root.get("browser") {
        match browser {
            serde_json::Value::String(s) if is_executable_ts_entrypoint(s) => {
                violations.push(("browser".to_string(), s.clone()));
            }
            serde_json::Value::Object(map) => {
                for (target, val) in map {
                    if let Some(s) = val.as_str()
                        && is_executable_ts_entrypoint(s)
                    {
                        violations.push((format!("browser[{target:?}]"), s.to_string()));
                    }
                }
            }
            _ => {}
        }
    }

    if let Some(exports) = root.get("exports") {
        collect_conditional_ts_violations(
            exports,
            "exports",
            true,
            false,
            &mut violations,
            &mut warning_entries,
        );
    }

    if let Some(imports) = root.get("imports") {
        collect_conditional_ts_violations(
            imports,
            "imports",
            true,
            true,
            &mut violations,
            &mut warning_entries,
        );
    }

    let bin_bypass_note = if context == "deploy" {
        "executable TypeScript `bin` / `directories.bin` targets are not bypassed by `lpm.allowTsExports`."
    } else {
        "executable TypeScript `bin` / `directories.bin` targets are not bypassed by `--allow-ts-exports`."
    };

    if !bin_violations.is_empty() && (allow_ts_exports || violations.is_empty()) {
        let formatted: Vec<String> = bin_violations
            .iter()
            .map(|(field, target)| format!("{field} = {target:?}"))
            .collect();
        let msg = format!(
            "refusing to {context} `{package_label}` with raw executable TypeScript binary entrypoint(s): {}. \
             Build compiled JavaScript binaries and update `bin` / `directories.bin` (or `publishConfig.bin`); \
             {bin_bypass_note}",
            formatted.join(", ")
        );
        return Err(context_error(context, msg));
    }

    let mut warnings = Vec::new();
    if !warning_entries.is_empty() {
        let formatted: Vec<String> = warning_entries
            .iter()
            .map(|(field, target)| format!("{field} = {target:?}"))
            .collect();
        warnings.push(format!(
            "package `{package_label}` has TypeScript target(s) in package-internal `imports` or non-Node conditions: {}",
            formatted.join(", ")
        ));
    }

    if violations.is_empty() && bin_violations.is_empty() {
        return Ok(warnings);
    }

    if allow_ts_exports {
        let formatted: Vec<String> = violations
            .iter()
            .map(|(field, target)| format!("{field} = {target:?}"))
            .collect();
        warnings.push(format!(
            "allowing executable TypeScript entrypoint(s) for `{package_label}`: {}",
            formatted.join(", ")
        ));
        return Ok(warnings);
    }

    let formatted: Vec<String> = violations
        .iter()
        .chain(bin_violations.iter())
        .map(|(field, target)| format!("{field} = {target:?}"))
        .collect();
    let msg = if bin_violations.is_empty() {
        format!(
            "refusing to {context} `{package_label}` with raw executable TypeScript entrypoint(s): {}. \
             Build compiled JavaScript outputs and set `publishConfig` (`exports`/`main`/`bin`) to point at the built `.js`/`.mjs`/`.cjs` files \
             (`.d.ts`/`.d.mts`/`.d.cts` type declarations are allowed), {}",
            formatted.join(", "),
            ts_opt_in_hint(context),
        )
    } else {
        format!(
            "refusing to {context} `{package_label}` with raw executable TypeScript entrypoint(s): {}. \
             Build compiled JavaScript outputs and set `publishConfig` (`exports`/`main`/`bin`) to point at the built `.js`/`.mjs`/`.cjs` files \
             (`.d.ts`/`.d.mts`/`.d.cts` type declarations are allowed); {bin_bypass_note}",
            formatted.join(", "),
        )
    };
    Err(context_error(context, msg))
}

fn collect_conditional_ts_violations(
    value: &serde_json::Value,
    path: &str,
    allow_subpath_keys: bool,
    warn_only: bool,
    out_errors: &mut Vec<(String, String)>,
    out_warnings: &mut Vec<(String, String)>,
) {
    match value {
        serde_json::Value::String(s) => {
            if is_executable_ts_entrypoint(s) {
                if warn_only {
                    out_warnings.push((path.to_string(), s.clone()));
                } else {
                    out_errors.push((path.to_string(), s.clone()));
                }
            }
        }
        serde_json::Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                collect_conditional_ts_violations(
                    item,
                    &format!("{path}[{idx}]"),
                    false,
                    warn_only,
                    out_errors,
                    out_warnings,
                );
            }
        }
        serde_json::Value::Object(map) => {
            for (key, child) in map {
                let is_subpath =
                    allow_subpath_keys && (key.starts_with('.') || key.starts_with('#'));
                let is_node_condition = NODE_SELECTABLE_CONDITIONS.contains(&key.as_str());
                let is_non_node_warning = NON_NODE_WARNING_CONDITIONS.contains(&key.as_str());
                if !is_subpath && !is_node_condition && !is_non_node_warning {
                    continue;
                }
                let child_warn = warn_only || is_non_node_warning;
                let child_path = format!("{path}[{key:?}]");
                collect_conditional_ts_violations(
                    child,
                    &child_path,
                    false,
                    child_warn,
                    out_errors,
                    out_warnings,
                );
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publish_config_projection_overrides_entrypoints_and_preserves_registry_keys() {
        let mut pkg = serde_json::json!({
            "name": "@acme/ui",
            "version": "1.0.0",
            "main": "./src/index.ts",
            "exports": {
                ".": "./src/index.ts"
            },
            "publishConfig": {
                "access": "public",
                "main": "./dist/index.js",
                "types": "./dist/index.d.ts",
                "exports": {
                    ".": {
                        "types": "./dist/index.d.ts",
                        "source": "./src/index.ts",
                        "bun": "./src/index.ts",
                        "import": "./dist/index.mjs",
                        "require": "./dist/index.cjs"
                    }
                },
                "files": ["dist"]
            }
        });

        assert!(apply_publish_config_projection(&mut pkg, "publish").unwrap());
        assert_eq!(pkg["main"], "./dist/index.js");
        assert_eq!(pkg["types"], "./dist/index.d.ts");
        assert_eq!(pkg["exports"]["."]["import"], "./dist/index.mjs");
        assert_eq!(pkg["files"], serde_json::json!(["dist"]));
        assert_eq!(
            pkg["publishConfig"],
            serde_json::json!({"access": "public"})
        );
        validate_no_executable_ts_entrypoints(&pkg, "@acme/ui", "publish").unwrap();
    }

    #[test]
    fn publish_config_projection_rejects_non_array_files_and_accepts_null_files() {
        let mut pkg = serde_json::json!({
            "name": "@acme/bad-files",
            "files": ["dist"],
            "publishConfig": { "files": "dist" }
        });
        let err = apply_publish_config_projection(&mut pkg, "deploy").unwrap_err();
        assert!(err.to_string().contains("publishConfig.files"), "{err}");

        let mut null_files = serde_json::json!({
            "name": "@acme/null-files",
            "files": ["dist"],
            "publishConfig": { "files": null }
        });
        assert!(apply_publish_config_projection(&mut null_files, "publish").unwrap());
        assert!(null_files.get("files").is_none());
        assert!(is_executable_ts_entrypoint("./src/index%2Ets"));
    }

    #[test]
    fn executable_ts_gate_rejects_raw_ts_including_browser_and_imports_while_allowing_custom_conditions()
     {
        let raw_ts = serde_json::json!({
            "name": "@acme/bad",
            "main": "./src/index.ts",
            "browser": "./src/browser.ts",
            "imports": { "#internal": "./src/internal.ts" },
            "exports": {
                ".": {
                    "types": "./dist/index.d.ts",
                    "source": "./src/allowed-source.ts",
                    "bun": "./src/allowed-bun.ts",
                    "import": "./src/entry.mts"
                }
            },
            "bin": { "cli": "./src/cli.cts" }
        });
        let err =
            validate_no_executable_ts_entrypoints(&raw_ts, "@acme/bad", "publish").unwrap_err();
        let text = err.to_string();
        assert!(text.contains("main = \"./src/index.ts\""), "{text}");
        assert!(text.contains("browser = \"./src/browser.ts\""), "{text}");
        assert!(
            !text.contains("imports[\"#internal\"]"),
            "package-internal imports should warn instead of failing: {text}"
        );
        assert!(
            text.contains("exports[\".\"][\"import\"] = \"./src/entry.mts\""),
            "{text}"
        );
        assert!(text.contains("bin.cli = \"./src/cli.cts\""), "{text}");
        assert!(!text.contains("allowed-source.ts"), "{text}");
        assert!(!text.contains("allowed-bun.ts"), "{text}");

        let declarations_only = serde_json::json!({
            "name": "@acme/ok",
            "main": "./dist/index.js",
            "types": "./dist/index.d.ts",
            "exports": {
                ".": {
                    "types": "./dist/index.d.mts",
                    "source": "./src/index.ts",
                    "import": "./dist/index.mjs",
                    "require": "./dist/index.cjs"
                }
            }
        });
        let warnings =
            validate_no_executable_ts_entrypoints(&declarations_only, "@acme/ok", "deploy")
                .unwrap();
        assert!(
            warnings.iter().any(|w| w.contains("./src/index.ts")),
            "non-Node source condition .ts should produce a warning: {warnings:?}"
        );
    }

    #[test]
    fn publish_config_files_null_removes_top_level_files() {
        let mut pkg = serde_json::json!({
            "name": "@acme/null-files",
            "files": ["dist"],
            "publishConfig": { "files": null }
        });
        assert!(apply_publish_config_projection(&mut pkg, "publish").unwrap());
        assert!(pkg.get("files").is_none(), "expected files removed: {pkg}");
    }

    #[test]
    fn executable_ts_imports_are_downgraded_and_refusal_names_opt_in_controls() {
        let internal_imports = serde_json::json!({
            "name": "@acme/msw-like",
            "main": "./dist/index.js",
            "imports": { "#internal": "./src/internal.ts" }
        });
        assert!(
            validate_no_executable_ts_entrypoints(&internal_imports, "@acme/msw-like", "publish")
                .is_ok(),
            "package-internal imports pointing to .ts must downgrade to a warning instead of failing"
        );

        let raw_export = serde_json::json!({
            "name": "@acme/astro-like",
            "exports": { "./components": "./components/index.ts" }
        });
        let err = validate_no_executable_ts_entrypoints(&raw_export, "@acme/astro-like", "publish")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("--allow-ts-exports"),
            "refusal must name --allow-ts-exports: {err}"
        );
        assert!(
            err.contains("allowTsExports"),
            "refusal must name lpm.allowTsExports: {err}"
        );

        let warnings = validate_executable_ts_entrypoints_with_options(
            &raw_export,
            "@acme/astro-like",
            "publish",
            true,
        )
        .expect("CLI --allow-ts-exports must allow executable TS exports");
        assert!(
            warnings.iter().any(|w| w.contains("./components/index.ts")),
            "allowed TS exports should emit a warning: {warnings:?}"
        );

        let opt_in_pkg = serde_json::json!({
            "name": "@acme/astro-optin",
            "exports": { "./components": "./components/index.ts" },
            "lpm": { "allowTsExports": true }
        });
        validate_no_executable_ts_entrypoints(&opt_in_pkg, "@acme/astro-optin", "publish")
            .expect("lpm.allowTsExports: true must allow executable TS exports");

        let invalid_opt_in = serde_json::json!({
            "name": "@acme/bad-optin",
            "lpm": { "allowTsExports": "yes" }
        });
        let bad_err =
            validate_no_executable_ts_entrypoints(&invalid_opt_in, "@acme/bad-optin", "publish")
                .unwrap_err();
        assert!(matches!(bad_err, LpmError::PackageJson(_)), "{bad_err}");

        let deploy_err =
            validate_no_executable_ts_exports(&raw_export, "@acme/astro-like", "deploy")
                .unwrap_err()
                .to_string();
        assert!(
            !deploy_err.contains("--allow-ts-exports"),
            "deploy refusal must not suggest --allow-ts-exports: {deploy_err}"
        );
        assert!(
            deploy_err.contains("allowTsExports"),
            "deploy refusal must suggest lpm.allowTsExports: {deploy_err}"
        );

        let ts_bin = serde_json::json!({
            "name": "@acme/ts-bin",
            "bin": { "cli": "./bin/cli.ts" },
            "lpm": { "allowTsExports": true }
        });
        let bin_err = validate_executable_ts_entrypoints_with_options(
            &ts_bin,
            "@acme/ts-bin",
            "publish",
            true,
        )
        .unwrap_err()
        .to_string();
        assert!(
            bin_err.contains("not bypassed by `--allow-ts-exports`"),
            "TS bin must remain strictly refused: {bin_err}"
        );

        let deploy_bin_err = validate_executable_ts_entrypoints_with_options(
            &ts_bin,
            "@acme/ts-bin",
            "deploy",
            false,
        )
        .unwrap_err()
        .to_string();
        assert!(
            !deploy_bin_err.contains("--allow-ts-exports")
                && deploy_bin_err.contains("not bypassed by `lpm.allowTsExports`"),
            "deploy TS bin refusal must never mention --allow-ts-exports: {deploy_bin_err}"
        );

        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("bin")).unwrap();
        std::fs::write(dir.path().join("bin/tool.ts"), "console.log('hi');\n").unwrap();
        let dir_bin_pkg = serde_json::json!({
            "name": "@acme/dir-ts-bin",
            "directories": { "bin": "bin" },
            "lpm": { "allowTsExports": true }
        });
        let dir_bin_err = validate_executable_ts_entrypoints_in_dir(
            &dir_bin_pkg,
            Some(dir.path()),
            "@acme/dir-ts-bin",
            "publish",
            true,
        )
        .unwrap_err()
        .to_string();
        assert!(
            dir_bin_err.contains("directories.bin.tool.ts"),
            "directories.bin TS target must be refused: {dir_bin_err}"
        );
    }
}
