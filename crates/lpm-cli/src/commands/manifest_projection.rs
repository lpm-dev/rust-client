//! Shared pnpm-compatible `publishConfig` manifest projection and fail-closed
//! executable TypeScript entrypoint validation for `lpm publish` and `lpm deploy`.

use lpm_common::LpmError;

/// Manifest fields that `publishConfig` overrides at publish / deploy time,
/// matching pnpm's `publishConfig` projection contract.
const PROJECTED_PUBLISH_CONFIG_FIELDS: &[&str] = &[
    "main",
    "module",
    "types",
    "typings",
    "exports",
    "bin",
    "browser",
    "files",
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

/// Project supported override fields from `pkg["publishConfig"]` onto the
/// top-level manifest object and strip the projected override keys from
/// `publishConfig`.
///
/// Returns `true` if `pkg` was modified.
pub(crate) fn apply_publish_config_projection(pkg: &mut serde_json::Value) -> bool {
    let Some(root) = pkg.as_object_mut() else {
        return false;
    };
    let overrides: Vec<(String, serde_json::Value)> = {
        let Some(publish_cfg) = root
            .get_mut("publishConfig")
            .and_then(serde_json::Value::as_object_mut)
        else {
            return false;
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
        return false;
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

    true
}

/// Returns `true` if `path` refers to an executable TypeScript source file
/// (`.ts`, `.tsx`, `.mts`, `.cts`), while explicitly allowing TypeScript
/// declaration files (`.d.ts`, `.d.mts`, `.d.cts`).
pub(crate) fn is_executable_ts_entrypoint(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let path_only = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
    let lower = path_only.to_ascii_lowercase();
    if lower.ends_with(".d.ts") || lower.ends_with(".d.mts") || lower.ends_with(".d.cts") {
        return false;
    }
    lower.ends_with(".ts")
        || lower.ends_with(".tsx")
        || lower.ends_with(".mts")
        || lower.ends_with(".cts")
}

/// Fail-closed gate refusing to ship raw executable `.ts`/`.tsx`/`.mts`/`.cts`
/// entrypoints in `main`, `module`, `bin`, or runtime `exports` (while allowing
/// `.d.ts`/`.d.mts`/`.d.cts` type declarations and `"types"` export conditions).
pub(crate) fn validate_no_executable_ts_entrypoints(
    pkg: &serde_json::Value,
    package_label: &str,
    context: &str,
) -> Result<(), LpmError> {
    let Some(root) = pkg.as_object() else {
        return Ok(());
    };
    let mut violations: Vec<(String, String)> = Vec::new();

    for field in ["main", "module"] {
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

    if let Some(exports) = root.get("exports") {
        collect_exports_ts_violations(exports, "exports", &mut violations);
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
    if context == "deploy" {
        Err(LpmError::Deploy(msg))
    } else {
        Err(LpmError::Publish(msg))
    }
}

fn collect_exports_ts_violations(
    value: &serde_json::Value,
    path: &str,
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
                collect_exports_ts_violations(item, &format!("{path}[{idx}]"), out);
            }
        }
        serde_json::Value::Object(map) => {
            for (key, child) in map {
                // Type declaration condition branches are explicitly allowed to carry `.d.ts` / `.ts` type entries.
                if key == "types" {
                    continue;
                }
                let child_path = format!("{path}[{key:?}]");
                collect_exports_ts_violations(child, &child_path, out);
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
                        "import": "./dist/index.mjs",
                        "require": "./dist/index.cjs"
                    }
                },
                "files": ["dist"]
            }
        });

        assert!(apply_publish_config_projection(&mut pkg));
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
    fn executable_ts_gate_rejects_raw_ts_and_allows_declaration_files() {
        let raw_ts = serde_json::json!({
            "name": "@acme/bad",
            "main": "./src/index.ts",
            "exports": {
                ".": {
                    "types": "./dist/index.d.ts",
                    "import": "./src/entry.mts"
                }
            },
            "bin": { "cli": "./src/cli.cts" }
        });
        let err =
            validate_no_executable_ts_entrypoints(&raw_ts, "@acme/bad", "publish").unwrap_err();
        let text = err.to_string();
        assert!(text.contains("main = \"./src/index.ts\""), "{text}");
        assert!(
            text.contains("exports[\".\"][\"import\"] = \"./src/entry.mts\""),
            "{text}"
        );
        assert!(text.contains("bin.cli = \"./src/cli.cts\""), "{text}");

        let valid_dts = serde_json::json!({
            "name": "@acme/good",
            "main": "./dist/index.js",
            "types": "./dist/index.d.ts",
            "exports": {
                ".": {
                    "types": "./dist/index.d.mts",
                    "import": "./dist/index.mjs"
                },
                "./types-only": "./dist/types.d.ts",
                "./cjs-types": "./dist/types.d.cts"
            }
        });
        validate_no_executable_ts_entrypoints(&valid_dts, "@acme/good", "publish").unwrap();
    }
}
