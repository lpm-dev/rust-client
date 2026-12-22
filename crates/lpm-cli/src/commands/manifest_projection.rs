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

/// Node.js runtime export/import condition keys that Node can select when
/// importing a package. Non-Node custom conditions (`source`, `bun`, `deno`,
/// `types`, `development`, etc.) are ignored by Node and may point to `.ts`.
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
/// Fails closed if `publishConfig.files` is non-null and not an array of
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
        && !files_val
            .as_array()
            .is_some_and(|arr| arr.iter().all(serde_json::Value::is_string))
    {
        return Err(context_error(
            context,
            "invalid `publishConfig.files`: expected an array of strings".to_string(),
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

/// Fail closed when a package's projected `"exports"` map points any
/// Node-selectable condition at a raw executable TypeScript file. Used for
/// root deploy targets (which live outside `node_modules` and may run via
/// `tsx` or Node type-stripping, while library `"exports"` still must ship
/// built JS).
pub(crate) fn validate_no_executable_ts_exports(
    pkg: &serde_json::Value,
    package_label: &str,
    context: &str,
) -> Result<(), LpmError> {
    let Some(root) = pkg.as_object() else {
        return Ok(());
    };
    let mut violations: Vec<(String, String)> = Vec::new();
    if let Some(exports) = root.get("exports") {
        collect_conditional_ts_violations(exports, "exports", true, &mut violations);
    }
    if violations.is_empty() {
        return Ok(());
    }
    let formatted: Vec<String> = violations
        .iter()
        .map(|(field, target)| format!("{field} = {target:?}"))
        .collect();
    let msg = format!(
        "refusing to {context} `{package_label}` with raw executable TypeScript entrypoint(s): {}. \
         Build compiled JavaScript outputs and set `publishConfig` (`exports`/`main`/`bin`) to point at the built `.js`/`.mjs`/`.cjs` files (`.d.ts`/`.d.mts`/`.d.cts` type declarations are allowed).",
        formatted.join(", ")
    );
    Err(context_error(context, msg))
}

/// Fail-closed gate refusing to ship raw executable `.ts`/`.tsx`/`.mts`/`.cts`
/// entrypoints in Node-selectable runtime fields (`main`, `module`, `bin`,
/// `browser`, `imports`, `umd:main`, `unpkg`, `jsdelivr`, and Node-selectable
/// `exports` conditions), while allowing `.d.ts`/`.d.mts`/`.d.cts` type
/// declarations and non-Node custom conditions (`source`, `bun`, `deno`, `types`).
pub(crate) fn validate_no_executable_ts_entrypoints(
    pkg: &serde_json::Value,
    package_label: &str,
    context: &str,
) -> Result<(), LpmError> {
    let Some(root) = pkg.as_object() else {
        return Ok(());
    };
    let mut violations: Vec<(String, String)> = Vec::new();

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
                violations.push(("bin".to_string(), s.clone()));
            }
            serde_json::Value::Object(map) => {
                for (bin_name, val) in map {
                    if let Some(s) = val.as_str()
                        && is_executable_ts_entrypoint(s)
                    {
                        violations.push((format!("bin.{bin_name}"), s.to_string()));
                    }
                }
            }
            _ => {}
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
        collect_conditional_ts_violations(exports, "exports", true, &mut violations);
    }

    if let Some(imports) = root.get("imports") {
        collect_conditional_ts_violations(imports, "imports", true, &mut violations);
    }

    if violations.is_empty() {
        return Ok(());
    }

    let formatted: Vec<String> = violations
        .iter()
        .map(|(field, target)| format!("{field} = {target:?}"))
        .collect();
    let msg = format!(
        "refusing to {context} `{package_label}` with raw executable TypeScript entrypoint(s): {}. \
         Build compiled JavaScript outputs and set `publishConfig` (`exports`/`main`/`bin`) to point at the built `.js`/`.mjs`/`.cjs` files (`.d.ts`/`.d.mts`/`.d.cts` type declarations are allowed).",
        formatted.join(", ")
    );
    Err(context_error(context, msg))
}

fn collect_conditional_ts_violations(
    value: &serde_json::Value,
    path: &str,
    allow_subpath_keys: bool,
    out: &mut Vec<(String, String)>,
) {
    match value {
        serde_json::Value::String(s) => {
            if is_executable_ts_entrypoint(s) {
                out.push((path.to_string(), s.clone()));
            }
        }
        serde_json::Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                collect_conditional_ts_violations(item, &format!("{path}[{idx}]"), false, out);
            }
        }
        serde_json::Value::Object(map) => {
            for (key, child) in map {
                let is_subpath =
                    allow_subpath_keys && (key.starts_with('.') || key.starts_with('#'));
                let is_node_condition = NODE_SELECTABLE_CONDITIONS.contains(&key.as_str());
                if !is_subpath && !is_node_condition {
                    continue;
                }
                let child_path = format!("{path}[{key:?}]");
                collect_conditional_ts_violations(child, &child_path, false, out);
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
    fn publish_config_projection_rejects_non_array_and_null_files() {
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
        let null_err = apply_publish_config_projection(&mut null_files, "publish").unwrap_err();
        assert!(
            null_err.to_string().contains("publishConfig.files"),
            "{null_err}"
        );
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
            text.contains("imports[\"#internal\"] = \"./src/internal.ts\""),
            "{text}"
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
        validate_no_executable_ts_entrypoints(&declarations_only, "@acme/ok", "deploy").unwrap();
    }
}
