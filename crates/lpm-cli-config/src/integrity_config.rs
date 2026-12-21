use lpm_common::{ENV_V2_OBJECT_INTEGRITY, LpmError, ObjectIntegrityPolicy};

use crate::global_config::GlobalConfig;

pub const INTEGRITY_KEY: &str = "integrity";
pub const INTEGRITY_VALUES: [&str; 2] = ["source", "tree"];

pub fn parse_integrity_policy_selection(input: &str) -> Result<ObjectIntegrityPolicy, LpmError> {
    ObjectIntegrityPolicy::parse(input).ok_or_else(|| {
        LpmError::Config(format!(
            "invalid integrity mode '{input}'; must be one of: {}",
            INTEGRITY_VALUES.join(" | ")
        ))
    })
}

pub fn resolve_object_integrity_policy(
    global: &GlobalConfig,
) -> Result<ObjectIntegrityPolicy, LpmError> {
    if let Ok(value) = std::env::var(ENV_V2_OBJECT_INTEGRITY) {
        return Ok(ObjectIntegrityPolicy::from_env_value(Some(value.as_str())));
    }
    Ok(global
        .get_integrity_policy()?
        .unwrap_or(ObjectIntegrityPolicy::Source))
}
