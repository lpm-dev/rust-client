//! Which loaded environment variables keep a task's outputs out of the remote cache.

use super::*;

#[cfg(test)]
pub(super) fn upload_block_reason(
    policy: &lpm_runner::lpm_json::RemoteCacheEnvConfig,
    env_vars: &HashMap<String, String>,
    inherited_env: &HashMap<std::ffi::OsString, std::ffi::OsString>,
    stdout: &str,
    stderr: &str,
) -> Option<String> {
    upload_block_reason_with_secrets(
        policy,
        env_vars,
        inherited_env,
        &std::collections::HashSet::new(),
        stdout,
        stderr,
    )
}

pub(super) fn upload_block_reason_with_secrets(
    policy: &lpm_runner::lpm_json::RemoteCacheEnvConfig,
    env_vars: &HashMap<String, String>,
    inherited_env: &HashMap<std::ffi::OsString, std::ffi::OsString>,
    declared_secrets: &std::collections::HashSet<String>,
    stdout: &str,
    stderr: &str,
) -> Option<String> {
    // Inherited names and values are compared as raw bytes: they need not be
    // valid UTF-8, and a lossy copy could hide a value that appears in output.
    let entries = env_vars
        .iter()
        .map(|(name, value)| (name.as_bytes(), value.as_bytes()))
        .chain(
            inherited_env
                .iter()
                .map(|(name, value)| (name.as_encoded_bytes(), value.as_encoded_bytes())),
        );
    for (name, value) in entries {
        let is_declared_secret = !declared_secrets.is_empty()
            && std::str::from_utf8(name).is_ok_and(|utf8| {
                #[cfg(windows)]
                {
                    declared_secrets
                        .iter()
                        .any(|secret| secret.eq_ignore_ascii_case(utf8))
                }
                #[cfg(not(windows))]
                {
                    declared_secrets.contains(utf8)
                }
            });
        let blocked_by_name = env_name_blocks_upload(policy, name);
        let blocked_by_declaration =
            is_declared_secret && declared_secret_blocks_upload(policy, name);
        if !blocked_by_name && !blocked_by_declaration {
            continue;
        }
        let name = String::from_utf8_lossy(name);

        if value.len() >= 8 && (output_contains(stdout, value) || output_contains(stderr, value)) {
            return Some(format!(
                "remote cache upload skipped because task output contains the value of {name}"
            ));
        }

        if blocked_by_declaration && !blocked_by_name {
            return Some(format!(
                "remote cache upload skipped because loaded env var {name} is a declared or stored secret"
            ));
        }

        return Some(format!(
            "remote cache upload skipped because loaded env var {name} looks secret-like"
        ));
    }
    None
}

/// Task output is text, so it cannot contain a value that is not valid UTF-8.
pub(super) fn output_contains(output: &str, value: &[u8]) -> bool {
    std::str::from_utf8(value).is_ok_and(|value| output.contains(value))
}

fn declared_secret_blocks_upload(
    policy: &lpm_runner::lpm_json::RemoteCacheEnvConfig,
    name: &[u8],
) -> bool {
    if let Some(root) = policy.root_policy.as_deref()
        && declared_secret_blocks_upload(root, name)
    {
        return true;
    }
    !policy.allow_secrets
        && !policy
            .include
            .iter()
            .any(|pattern| pattern_matches(name, pattern))
}

pub(super) fn env_name_blocks_upload(
    policy: &lpm_runner::lpm_json::RemoteCacheEnvConfig,
    name: &[u8],
) -> bool {
    if let Some(root) = policy.root_policy.as_deref()
        && env_name_blocks_upload(root, name)
    {
        return true;
    }
    if policy
        .exclude
        .iter()
        .any(|pattern| pattern_matches(name, pattern))
    {
        return true;
    }
    if policy
        .include
        .iter()
        .any(|pattern| pattern_matches(name, pattern))
    {
        return false;
    }
    !policy.allow_secrets
        && default_secret_pattern(name)
        && !names_a_location(name)
        && !is_non_secret_lpm_toggle(name)
}

fn is_non_secret_lpm_toggle(name: &[u8]) -> bool {
    let upper = name.to_ascii_uppercase();
    upper.starts_with(b"LPM_DISABLE_") || upper.starts_with(b"LPM_FORCE_")
}

/// A name such as `POSTGRES_PASSWORD_FILE`, `TOKEN_CACHE_DIR`, or
/// `SSH_AUTH_SOCK` holds where a secret or agent socket is kept, not the
/// secret itself.
pub(super) fn names_a_location(name: &[u8]) -> bool {
    let upper = name.to_ascii_uppercase();
    [b"_FILE".as_slice(), b"_PATH", b"_DIR", b"_SOCK"]
        .iter()
        .any(|suffix| upper.ends_with(suffix))
}

pub(super) fn default_secret_pattern(name: &[u8]) -> bool {
    let upper = name.to_ascii_uppercase();
    let contains = |part: &[u8]| upper.windows(part.len()).any(|window| window == part);
    upper == b"DATABASE_URL"
        || upper == b"PASS"
        || upper == b"AUTH"
        || contains(b"TOKEN")
        || contains(b"SECRET")
        || contains(b"PASSWORD")
        || contains(b"PASSWD")
        || contains(b"PRIVATE_KEY")
        || contains(b"API_KEY")
        || contains(b"_PASS_")
        || contains(b"_AUTH_")
        || upper.ends_with(b"_KEY")
        || upper.ends_with(b"_PASS")
        || upper.ends_with(b"_AUTH")
}

/// Case-insensitive `*` glob over the bytes of an environment name.
pub(super) fn pattern_matches(name: &[u8], pattern: &str) -> bool {
    let name = name.to_ascii_uppercase();
    let pattern = pattern.as_bytes().to_ascii_uppercase();
    if pattern == b"*" {
        return true;
    }
    if !pattern.contains(&b'*') {
        return name == pattern;
    }

    let starts_with_star = pattern.starts_with(b"*");
    let ends_with_star = pattern.ends_with(b"*");
    let parts: Vec<&[u8]> = pattern
        .split(|&byte| byte == b'*')
        .filter(|part| !part.is_empty())
        .collect();
    if parts.is_empty() {
        return true;
    }

    let mut cursor = 0usize;
    for (idx, part) in parts.iter().enumerate() {
        let haystack = &name[cursor..];
        let Some(offset) = haystack
            .windows(part.len())
            .position(|window| window == *part)
        else {
            return false;
        };
        if idx == 0 && !starts_with_star && offset != 0 {
            return false;
        }
        cursor += offset + part.len();
    }

    ends_with_star || cursor == name.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upload_is_blocked_for_secret_like_env_names() {
        let mut env = HashMap::new();
        env.insert("DATABASE_URL".into(), "postgres://example".into());

        let reason = upload_block_reason(
            &lpm_runner::lpm_json::RemoteCacheEnvConfig::default(),
            &env,
            &HashMap::new(),
            "",
            "",
        )
        .expect("secret-like env must block upload");

        assert!(reason.contains("DATABASE_URL"));
    }

    #[test]
    fn a_variable_that_names_where_a_secret_is_kept_does_not_block_uploads() {
        let policy = lpm_runner::lpm_json::RemoteCacheEnvConfig::default();
        for name in [
            "CMUX_CUA_AUTH_TOKEN_FILE",
            "POSTGRES_PASSWORD_FILE",
            "SECRETS_DIR",
            "API_KEY_PATH",
        ] {
            let mut inherited = HashMap::new();
            inherited.insert(name.into(), "/run/secrets/value".into());
            assert_eq!(
                upload_block_reason(&policy, &HashMap::new(), &inherited, "", ""),
                None,
                "{name} holds a location, not a secret"
            );
        }
        let mut inherited = HashMap::new();
        inherited.insert("AUTH_TOKEN_FILENAME_PREFIX".into(), "x".into());
        assert!(
            upload_block_reason(&policy, &HashMap::new(), &inherited, "", "").is_some(),
            "only a name that ends in a location word is exempt"
        );
    }

    #[test]
    fn an_exclude_pattern_still_blocks_a_location_variable() {
        let policy = lpm_runner::lpm_json::RemoteCacheEnvConfig {
            exclude: vec!["*_TOKEN_FILE".into()],
            ..Default::default()
        };
        let mut inherited = HashMap::new();
        inherited.insert("CMUX_CUA_AUTH_TOKEN_FILE".into(), "/tmp/token".into());
        assert!(upload_block_reason(&policy, &HashMap::new(), &inherited, "", "").is_some());
    }

    #[test]
    fn upload_is_blocked_when_secret_value_reaches_logs() {
        let mut env = HashMap::new();
        env.insert("LPM_TOKEN".into(), "super-secret-token".into());

        let reason = upload_block_reason(
            &lpm_runner::lpm_json::RemoteCacheEnvConfig::default(),
            &env,
            &HashMap::new(),
            "token=super-secret-token",
            "",
        )
        .expect("secret value in logs must block upload");

        assert!(reason.contains("task output"));
    }

    #[test]
    fn include_pattern_allows_named_secret_env() {
        let mut env = HashMap::new();
        env.insert("PUBLIC_API_KEY".into(), "public-key".into());
        let policy = lpm_runner::lpm_json::RemoteCacheEnvConfig {
            include: vec!["PUBLIC_*".into()],
            ..Default::default()
        };

        assert!(upload_block_reason(&policy, &env, &HashMap::new(), "", "").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn inherited_env_that_is_not_utf8_is_checked_byte_for_byte() {
        use std::ffi::{OsStr, OsString};
        use std::os::unix::ffi::OsStrExt;

        let policy = lpm_runner::lpm_json::RemoteCacheEnvConfig::default();
        let secret_name = HashMap::from([(
            OsStr::from_bytes(b"DEPLOY_\xff_TOKEN").to_os_string(),
            OsString::from("value"),
        )]);
        assert!(
            upload_block_reason(&policy, &HashMap::new(), &secret_name, "", "").is_some(),
            "a secret-like name must block upload even when it is not UTF-8"
        );

        let leaked = HashMap::from([(
            OsString::from("SERVICE_PASSWORD"),
            OsString::from("hunter2-hunter2"),
        )]);
        let reason = upload_block_reason(
            &policy,
            &HashMap::new(),
            &leaked,
            "connected with hunter2-hunter2",
            "",
        )
        .expect("a secret value in the output must block upload");
        assert!(
            reason.contains("contains the value of SERVICE_PASSWORD"),
            "{reason}"
        );
    }

    #[test]
    fn inherited_secret_like_env_blocks_remote_upload() {
        let inherited = HashMap::from([("CI_DEPLOY_PASSWORD".into(), "secret-value".into())]);

        let reason = upload_block_reason(
            &lpm_runner::lpm_json::RemoteCacheEnvConfig::default(),
            &HashMap::new(),
            &inherited,
            "",
            "",
        )
        .expect("secret-like inherited env must block upload");

        assert!(reason.contains("CI_DEPLOY_PASSWORD"));
    }

    #[test]
    fn exclude_pattern_overrides_include_pattern() {
        let policy = lpm_runner::lpm_json::RemoteCacheEnvConfig {
            include: vec!["PUBLIC_*".into()],
            exclude: vec!["*_KEY".into()],
            ..Default::default()
        };

        assert!(env_name_blocks_upload(&policy, b"PUBLIC_API_KEY"));
    }

    #[test]
    fn upload_is_blocked_for_pass_and_auth_secret_names_without_false_positives() {
        let policy = lpm_runner::lpm_json::RemoteCacheEnvConfig::default();
        for secret in [
            "DB_PASS",
            "SENTRY_AUTH",
            "BASIC_AUTH_HEADER",
            "SMTP_PASS_V2",
        ] {
            let env = HashMap::from([(secret.to_string(), "super-secret-value".to_string())]);
            assert!(
                upload_block_reason(&policy, &env, &HashMap::new(), "", "").is_some(),
                "{secret} must block remote cache upload"
            );
        }
        for benign in [
            "BYPASS",
            "COMPASS",
            "AUTHOR",
            "DB_PASS_FILE",
            "SSH_AUTH_SOCK",
            "LPM_DISABLE_HOST_CLI_AUTH",
            "LPM_FORCE_FILE_AUTH",
        ] {
            let env = HashMap::from([(benign.to_string(), "harmless-value".to_string())]);
            assert_eq!(
                upload_block_reason(&policy, &env, &HashMap::new(), "", ""),
                None,
                "{benign} must not be falsely treated as a secret"
            );
        }
    }

    #[test]
    fn upload_is_blocked_for_declared_or_stored_secret_with_ordinary_name() {
        let policy = lpm_runner::lpm_json::RemoteCacheEnvConfig::default();
        let env = HashMap::from([(
            "STRIPE_LIVE".to_string(),
            "MARKERsecret-0123456789".to_string(),
        )]);
        let declared = std::collections::HashSet::from(["STRIPE_LIVE".to_string()]);

        let reason = upload_block_reason_with_secrets(
            &policy,
            &env,
            &HashMap::new(),
            &declared,
            "connecting with MARKERsecret-0123456789",
            "",
        )
        .expect("declared secret in stdout must block remote upload");
        assert!(reason.contains("upload skipped"), "{reason}");
        assert!(reason.contains("STRIPE_LIVE"), "{reason}");

        let quiet_reason =
            upload_block_reason_with_secrets(&policy, &env, &HashMap::new(), &declared, "", "")
                .expect("declared or stored secret must block remote upload even if not printed");
        assert!(quiet_reason.contains("upload skipped"), "{quiet_reason}");
        assert!(quiet_reason.contains("STRIPE_LIVE"), "{quiet_reason}");
    }

    #[test]
    fn member_env_include_cannot_unblock_secret_blocked_by_workspace_root_policy() {
        let root_policy = lpm_runner::lpm_json::RemoteCacheEnvConfig {
            include: vec!["PUBLIC_*".into()],
            exclude: vec![],
            allow_secrets: false,
            root_policy: None,
        };
        let member_policy = lpm_runner::lpm_json::RemoteCacheEnvConfig {
            include: vec!["*".into()],
            exclude: vec![],
            allow_secrets: false,
            root_policy: Some(Box::new(root_policy)),
        };

        let secret_like = HashMap::from([("STRIPE_SECRET_KEY".to_string(), "sk_live_123".into())]);
        assert!(
            upload_block_reason_with_secrets(
                &member_policy,
                &secret_like,
                &HashMap::new(),
                &std::collections::HashSet::new(),
                "",
                "",
            )
            .is_some(),
            "member env.include must not unblock a secret-like var blocked by workspace root policy"
        );

        let declared_env = HashMap::from([("CUSTOM_BILLING".to_string(), "super-secret".into())]);
        let declared = std::collections::HashSet::from(["CUSTOM_BILLING".to_string()]);
        assert!(
            upload_block_reason_with_secrets(
                &member_policy,
                &declared_env,
                &HashMap::new(),
                &declared,
                "",
                "",
            )
            .is_some(),
            "member env.include must not unblock a declared secret blocked by workspace root policy"
        );

        let public_env = HashMap::from([("PUBLIC_API_KEY".to_string(), "pk_123".into())]);
        assert_eq!(
            upload_block_reason_with_secrets(
                &member_policy,
                &public_env,
                &HashMap::new(),
                &std::collections::HashSet::new(),
                "",
                "",
            ),
            None,
            "var allowed by both workspace root and member policy must still upload"
        );
    }
}
