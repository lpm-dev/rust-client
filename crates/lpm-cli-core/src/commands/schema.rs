//! `lpm schema <kind>` — emit a JSON Schema for an LPM config file.
//!
//! Two schemas ship today:
//!
//! - `lpm.json` — auto-derived from the [`lpm_runner::lpm_json::LpmJsonConfig`]
//!   typed struct via `schemars`. Lives in source as derive output;
//!   regenerated every build.
//! - `lpm.config.json` — hand-authored at
//!   [`lpm_source_config::schema_text`] (`crates/lpm-cli/schemas/lpm.config.schema.json`).
//!   The consumer surface in [`crate::commands::add`] is dynamic
//!   (packages declare their own `configSchema`), so the schema is
//!   maintained alongside the consumer code with a corpus validation
//!   test guarding against drift.
//!
//! Both schemas are served canonically at
//! `https://cli.lpm.dev/schemas/<name>.json` for editor auto-discovery.
//! `https://lpm.dev/schemas/<name>.json` remains a compatibility alias.
//! The drift-guard test in `tests/schema_drift.rs` validates the emitted
//! JSON Schemas on every run and diffs them against checked-in public copies
//! when `LPM_SCHEMAS_PUBLIC_DIR=<path>` is set.
//!
//! Output format:
//! - `--out <path>` writes pretty-printed JSON to the file.
//! - Otherwise pretty-prints to stdout.

use lpm_common::LpmError;
use serde_json::Value;

/// Hand-authored `lpm.config.json` schema, baked into the binary at
/// compile time. Source of truth; the copy under
/// each public schema host is regenerated from this via
/// `lpm schema lpm.config.json --out <path>` and the drift-guard test.
pub fn lpm_config_schema() -> &'static str {
    lpm_source_config::schema_text()
}

/// The config files `lpm schema` has a schema for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
#[expect(
    clippy::enum_variant_names,
    reason = "variants mirror the lpm.* config filenames"
)]
pub enum SchemaKind {
    #[value(name = "lpm.json")]
    LpmJson,
    #[value(name = "lpm.config.json")]
    LpmConfigJson,
    #[value(name = "lpm.toml")]
    LpmToml,
}

/// Run the `lpm schema <kind>` subcommand.
pub fn run(kind: SchemaKind, out: Option<&str>) -> Result<(), LpmError> {
    match out {
        Some(path) => {
            let schema_text = render(kind)?;
            std::fs::write(path, &schema_text).map_err(|e| {
                LpmError::Io(std::io::Error::new(
                    e.kind(),
                    format!("could not write {path}: {e}"),
                ))
            })?;
        }
        None => {
            let schema_value = render_value(kind)?;
            let answer = crate::output::format_json_answer(&schema_value)?;
            println!("{answer}");
        }
    }
    Ok(())
}

/// Render the requested schema as a pretty-printed JSON string.
///
/// Public so the drift-guard test (and any future external consumer)
/// can produce the canonical bytes without going through the CLI.
pub fn render(kind: SchemaKind) -> Result<String, LpmError> {
    let value = render_value(kind)?;
    render_pretty(&value)
}

fn render_value(kind: SchemaKind) -> Result<Value, LpmError> {
    Ok(match kind {
        SchemaKind::LpmJson => lpm_runner::lpm_json::generate_schema(),
        SchemaKind::LpmConfigJson => {
            serde_json::from_str::<Value>(lpm_config_schema()).map_err(|e| {
                LpmError::Internal(format!("baked-in lpm.config.json schema is invalid: {e}"))
            })?
        }
        SchemaKind::LpmToml => lpm_cli_config::project_config::generate_schema(),
    })
}

fn render_pretty(value: &Value) -> Result<String, LpmError> {
    Ok(serde_json::to_string_pretty(value)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baked_in_lpm_config_schema_parses_as_json() {
        let parsed: serde_json::Value =
            serde_json::from_str(lpm_config_schema()).expect("baked-in schema must parse");
        assert_eq!(
            parsed.get("$id").and_then(|v| v.as_str()),
            Some("https://cli.lpm.dev/schemas/lpm.config.json"),
            "$id must be the canonical URL so editors can auto-discover"
        );
    }

    #[test]
    fn render_lpm_json_returns_json_with_id() {
        let text = render(SchemaKind::LpmJson).expect("lpm.json schema renders");
        let parsed: serde_json::Value =
            serde_json::from_str(&text).expect("rendered output is JSON");
        assert_eq!(
            parsed.get("$id").and_then(|v| v.as_str()),
            Some("https://cli.lpm.dev/schemas/lpm.json"),
        );
    }

    #[test]
    fn render_lpm_config_json_returns_json_with_id() {
        let text = render(SchemaKind::LpmConfigJson).expect("lpm.config.json schema renders");
        let parsed: serde_json::Value =
            serde_json::from_str(&text).expect("rendered output is JSON");
        assert_eq!(
            parsed.get("$id").and_then(|v| v.as_str()),
            Some("https://cli.lpm.dev/schemas/lpm.config.json"),
        );
    }

    #[test]
    fn render_lpm_toml_returns_json_with_id() {
        let text = render(SchemaKind::LpmToml).expect("lpm.toml schema renders");
        let parsed: serde_json::Value =
            serde_json::from_str(&text).expect("rendered output is JSON");
        assert_eq!(
            parsed.get("$id").and_then(|v| v.as_str()),
            Some("https://cli.lpm.dev/schemas/lpm.toml.json"),
        );
    }

    #[test]
    fn render_writes_pretty_printed_json() {
        let text = render(SchemaKind::LpmJson).unwrap();
        // Pretty-printed JSON should have at least one indented line.
        assert!(text.contains("\n  "), "schema must be pretty-printed");
    }
}
