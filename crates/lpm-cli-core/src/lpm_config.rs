use lpm_common::LpmError;
use std::path::Path;

pub(crate) fn parse_and_validate(
    path: &Path,
    content: &str,
) -> Result<serde_json::Value, LpmError> {
    let value = serde_json::from_str::<serde_json::Value>(content).map_err(|error| {
        LpmError::Config(format!("failed to parse {}: {error}", path.display()))
    })?;
    lpm_source_config::validate(&value).map_err(|error| match error {
        lpm_source_config::SchemaError::Invalid(reason) => LpmError::Config(format!(
            "{} is not a valid lpm.config.json: {reason}",
            path.display()
        )),
        lpm_source_config::SchemaError::Internal(reason) => LpmError::Internal(reason),
    })?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_invalid_document_names_its_file() {
        let error = parse_and_validate(
            Path::new("pkg/lpm.config.json"),
            r#"{"type":"package","futureField":true}"#,
        )
        .unwrap_err()
        .to_string();

        assert!(
            error.contains("pkg/lpm.config.json is not a valid lpm.config.json"),
            "{error}"
        );
        assert!(error.contains("futureField"), "{error}");
    }
}
