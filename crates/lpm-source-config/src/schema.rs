//! The JSON Schema an lpm.config.json follows, which `lpm add`, `lpm
//! publish` and the quality checks hold a document to before they read it
//! into [`crate::SourceConfig`].

use jsonschema::Validator;
use serde_json::Value;
use std::sync::OnceLock;

/// The schema, as `lpm schema lpm.config.json` prints it.
pub fn schema_text() -> &'static str {
    static TEXT: OnceLock<String> = OnceLock::new();
    TEXT.get_or_init(|| {
        use std::io::Read as _;
        const GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/lpm.config.schema.json.gz"));
        let mut out = String::new();
        flate2::read::GzDecoder::new(GZ)
            .read_to_string(&mut out)
            .expect("embedded lpm.config.schema.json.gz must decompress cleanly");
        out
    })
}

/// Why a document isn't a valid lpm.config.json.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemaError {
    /// The document breaks the schema; the text says where.
    Invalid(String),
    /// The embedded schema doesn't compile, which no document can fix.
    Internal(String),
}

impl std::fmt::Display for SchemaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(reason) | Self::Internal(reason) => f.write_str(reason),
        }
    }
}

fn validator() -> Result<&'static Validator, SchemaError> {
    static VALIDATOR: OnceLock<Result<Validator, String>> = OnceLock::new();
    VALIDATOR
        .get_or_init(|| {
            let schema = serde_json::from_str::<Value>(schema_text())
                .map_err(|error| format!("embedded lpm.config.json schema is invalid: {error}"))?;
            compile(&schema)
                .map_err(|error| format!("embedded lpm.config.json schema is invalid: {error}"))
        })
        .as_ref()
        .map_err(|error| SchemaError::Internal(error.clone()))
}

/// A validator for `schema` that runs its patterns on the `regex` crate, which
/// matches in linear time: lpm.config.json comes with the packages and repos
/// people install, and jsonschema's default engine backtracks.
fn compile(schema: &Value) -> Result<Validator, jsonschema::ValidationError<'static>> {
    jsonschema::options()
        .with_pattern_options(jsonschema::PatternOptions::regex())
        .build(schema)
}

/// Holds `document` to the schema.
pub fn validate(document: &Value) -> Result<(), SchemaError> {
    validator()?
        .validate(document)
        .map_err(|error| SchemaError::Invalid(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn schema_patterns_run_on_the_linear_time_regex_engine() {
        // Lookaround needs a backtracking engine, so only the regex crate refuses it.
        let lookahead = json!({"type": "string", "pattern": "^(?=a)a+$"});
        assert!(compile(&lookahead).is_err());
        let properties = json!({"patternProperties": {"(?<=x)y": {}}});
        assert!(compile(&properties).is_err());
        let plain = json!({"type": "string", "pattern": "^(a+)+$"});
        let nested_quantifiers = compile(&plain).expect("plain patterns compile");
        let long = format!("{}b", "a".repeat(100_000));
        assert!(!nested_quantifiers.is_valid(&json!(long)));
        validator().expect("the embedded schema compiles");
    }

    #[test]
    fn select_fields_require_nonempty_options() {
        for field in [
            json!({"type": "select"}),
            json!({"type": "select", "options": []}),
        ] {
            assert!(validate(&json!({"configSchema": {"theme": field}})).is_err());
        }
    }

    #[test]
    fn package_and_source_types_are_valid_and_type_may_be_omitted() {
        for document in [
            json!({}),
            json!({"type": "package"}),
            json!({"type": "source"}),
        ] {
            validate(&document).unwrap();
        }
    }

    #[test]
    fn unsupported_package_types_are_rejected() {
        for package_type in [
            "mcp-server",
            "vscode-extension",
            "cursor-rules",
            "github-action",
            "xcframework",
            "arbitrary",
        ] {
            let error = validate(&json!({"type": package_type}))
                .unwrap_err()
                .to_string();
            assert!(
                error.contains(package_type)
                    && error.contains("\"package\"")
                    && error.contains("\"source\""),
                "{error}"
            );
        }
    }

    #[test]
    fn unknown_fields_remain_rejected() {
        let error = validate(&json!({"type": "package", "futureField": true}))
            .unwrap_err()
            .to_string();
        assert!(error.contains("futureField"), "{error}");
    }
}
