use lpm_common::LpmError;

const KNOWN_SCALAR_KEYS: &[&str] = &[
    "save-prefix",
    "save-exact",
    "script-policy",
    "triage-advisor",
    "minimum-release-age-secs",
    "release-age-policy",
    "signatures",
    "trust-policy",
    "trust-policy-ignore-after-secs",
    "block-exotic-subdeps",
    "typosquat-guard",
    "integrity",
    "install-time-source-analysis",
    "fetch-lpm-security-insights",
    "engine-strict",
    "runtime-auto-download",
    "pm-on-fail",
    "strict-peer-dependencies",
    "auto-install-peers",
    "dedupe-peer-dependents",
    "audit-after-install",
    "prefer-offline",
    "verify-deps-before-run",
    "resolution-mode",
    "linker",
    "virtual-store",
    "package-import-method",
    "strict-hoist",
    "key-storage",
    "workspace-concurrency",
    "force-security-floor",
    "allowNew",
    "autoBuild",
    "noSecuritySummary",
    "noSkills",
];

const ALL_SUGGESTABLE_KEYS: &[&str] = &[
    "save-prefix",
    "save-exact",
    "script-policy",
    "triage-advisor",
    "sandbox",
    "sigstore",
    "firewall",
    "minimum-release-age-secs",
    "minimum-release-age-exclude",
    "minimum-release-age-allow-unverifiable-registries",
    "release-age-policy",
    "signatures",
    "trust-policy",
    "trust-policy-ignore-after-secs",
    "trust-policy-exclude",
    "block-exotic-subdeps",
    "typosquat-guard",
    "integrity",
    "install-time-source-analysis",
    "fetch-lpm-security-insights",
    "skills.lpm-dev-packages",
    "skills.other-packages",
    "skills.security-provider",
    "socket.firewall",
    "engine-strict",
    "runtime-auto-download",
    "pm-on-fail",
    "strict-peer-dependencies",
    "auto-install-peers",
    "dedupe-peer-dependents",
    "audit-after-install",
    "prefer-offline",
    "verify-deps-before-run",
    "resolution-mode",
    "linker",
    "virtual-store",
    "package-import-method",
    "strict-hoist",
    "key-storage",
    "workspace-concurrency",
    "force-security-floor",
];

const DEDICATED_ERROR_KEYS: &[&str] = &[
    "script-read-allow",
    "max-sandbox-write-roots",
    "engine-strict-dependencies",
];

const ACTION_ALIAS_SUGGESTIONS: &[(&str, &str)] = &[
    ("minimum-release-age", "minimum-release-age-secs"),
    ("release-age", "minimum-release-age-secs"),
    ("source-analysis", "install-time-source-analysis"),
    ("lpm-skills", "skills.lpm-dev-packages"),
    ("npm-skills", "skills.other-packages"),
    ("lpm-insights", "fetch-lpm-security-insights"),
];

pub(super) fn validate_known_scalar_key(key: &str, allow_custom: bool) -> Result<(), LpmError> {
    if DEDICATED_ERROR_KEYS.contains(&key) {
        return Ok(());
    }
    if allow_custom || KNOWN_SCALAR_KEYS.contains(&key) {
        return Ok(());
    }
    if let Some(rest) = key.strip_prefix("custom.")
        && !rest.is_empty()
        && !rest.contains('.')
    {
        return Ok(());
    }
    if let Some((_, canonical)) = ACTION_ALIAS_SUGGESTIONS
        .iter()
        .find(|&&(alias, _)| alias.eq_ignore_ascii_case(key))
    {
        return Err(LpmError::Config(format!(
            "unknown LPM config key `{key}`. Did you mean `{canonical}`? Pass `--custom` to save an arbitrary custom key."
        )));
    }
    if key == "registry" || (key.starts_with('@') && key.ends_with(":registry")) {
        return Err(LpmError::Config(format!(
            "unknown LPM config key `{key}`. Configure npm registries in `.npmrc` or via `NPM_CONFIG_REGISTRY` (or `LPM_REGISTRY`). Pass `--custom` to save an arbitrary custom key."
        )));
    }
    if matches!(
        key,
        "cafile"
            | "strict-ssl"
            | "proxy"
            | "https-proxy"
            | "http-proxy"
            | "noproxy"
            | "no-proxy"
            | "always-auth"
            | "userconfig"
            | "globalconfig"
    ) {
        return Err(LpmError::Config(format!(
            "unknown LPM config key `{key}`. Configure this setting in `.npmrc` instead. Pass `--custom` to save an arbitrary custom key."
        )));
    }
    if let Some(suggestion) = closest_known_key(key) {
        return Err(LpmError::Config(format!(
            "unknown LPM config key `{key}`. Did you mean `{suggestion}`? Pass `--custom` to save an arbitrary custom key."
        )));
    }
    Err(LpmError::Config(format!(
        "unknown LPM config key `{key}`. Run `lpm config list` to see known settings, or pass `--custom` to save an arbitrary custom key."
    )))
}

fn closest_known_key(input: &str) -> Option<&'static str> {
    let normalized = input.replace('_', "-").to_ascii_lowercase();
    if let Some(&exact) = ALL_SUGGESTABLE_KEYS
        .iter()
        .find(|&&candidate| candidate.eq_ignore_ascii_case(&normalized))
    {
        return Some(exact);
    }
    let mut best: Option<(&'static str, usize)> = None;
    for &candidate in ALL_SUGGESTABLE_KEYS {
        let distance = edit_distance(&normalized, candidate);
        let max_distance = if normalized.len() <= 5 { 2 } else { 3 };
        if distance <= max_distance && best.is_none_or(|(_, best_dist)| distance < best_dist) {
            best = Some((candidate, distance));
        }
    }
    best.map(|(candidate, _)| candidate)
}

fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut curr = vec![0; b.len() + 1];
    for (i, &ca) in a.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b.len()]
}

pub(super) fn validate_scalar(key: &str, value: &str) -> Result<(), LpmError> {
    let valid = match key {
        "" => false,
        "script-read-allow" | "max-sandbox-write-roots" => {
            return Err(LpmError::Config(format!(
                "`{key}` requires a TOML array; edit ~/.lpm/config.toml instead"
            )));
        }
        "engine-strict-dependencies" => {
            return Err(LpmError::Config(
                "`engine-strict-dependencies` is derived from `engine-strict`; set `engine-strict` instead"
                    .to_string(),
            ));
        }
        "save-prefix" => crate::save_spec::SavePrefix::parse_value(value).is_ok(),
        "save-exact" => {
            crate::save_config::coerce_bool(&toml::Value::String(value.to_string())).is_some()
        }
        "prefer-offline" => {
            crate::prefer_offline_config::parse_prefer_offline_bool(value).is_some()
        }
        "verify-deps-before-run" => {
            crate::verify_deps_config::VerifyDepsMode::parse_str(value).is_some()
        }
        "pm-on-fail" => crate::package_manager_policy::PmOnFailMode::parse_str(value).is_some(),
        "resolution-mode" => lpm_resolver::ResolutionMode::parse_str(value).is_ok(),
        "engine-strict"
        | "strict-peer-dependencies"
        | "strict-hoist"
        | "auto-install-peers"
        | "dedupe-peer-dependents"
        | "audit-after-install"
        | "force-security-floor"
        | "runtime-auto-download"
        | "allowNew"
        | "autoBuild"
        | "noSecuritySummary"
        | "noSkills" => super::parse_user_bool(value).is_some(),
        "workspace-concurrency" => {
            crate::workspace_concurrency_config::parse_workspace_concurrency(value).is_ok()
        }
        "linker" => matches!(value, "linked" | "isolated" | "hoisted" | "flat"),
        "virtual-store" => matches!(value, "local" | "global"),
        "key-storage" => lpm_common::key_storage::KeyStorageMode::parse(value).is_ok(),
        "triage-advisor" => super::TRIAGE_ADVISOR_VALUES.contains(&value),
        _ => true,
    };
    if valid {
        Ok(())
    } else {
        let allowed = allowed_values_hint(key);
        match allowed {
            Some(values) => Err(LpmError::Config(format!(
                "invalid value `{value}` for configuration key `{key}` (allowed values: {values})"
            ))),
            None => Err(LpmError::Config(format!(
                "invalid value `{value}` for configuration key `{key}`"
            ))),
        }
    }
}

fn allowed_values_hint(key: &str) -> Option<&'static str> {
    match key {
        "linker" => Some("linked, isolated, hoisted, flat"),
        "virtual-store" => Some("local, global"),
        "save-prefix" => Some("^, ~, \"\""),
        "resolution-mode" => Some("highest, lowest-direct"),
        "pm-on-fail" => Some("warn, error, ignore, download"),
        "key-storage" => Some("keyring, file"),
        "verify-deps-before-run" => Some("off, warn, error, prompt, install"),
        "triage-advisor" => Some("none, claude-cli, codex, ollama"),
        "workspace-concurrency" => Some("a positive integer (e.g. 4)"),
        "save-exact"
        | "prefer-offline"
        | "engine-strict"
        | "strict-peer-dependencies"
        | "strict-hoist"
        | "auto-install-peers"
        | "dedupe-peer-dependents"
        | "audit-after-install"
        | "force-security-floor"
        | "runtime-auto-download"
        | "allowNew"
        | "autoBuild"
        | "noSecuritySummary"
        | "noSkills" => Some("true, false"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::validate_scalar;

    #[test]
    fn invalid_config_value_lists_allowed_choices_matching_actual_validators() {
        for (key, bad, expected_choices) in [
            (
                "linker",
                "hoist",
                &["linked", "isolated", "hoisted", "flat"][..],
            ),
            ("virtual-store", "shared", &["local", "global"][..]),
            ("save-prefix", "bad", &["^", "~", ""][..]),
            (
                "resolution-mode",
                "newest",
                &["highest", "lowest-direct"][..],
            ),
            (
                "pm-on-fail",
                "fail",
                &["warn", "error", "ignore", "download"][..],
            ),
            ("key-storage", "disk", &["keyring", "file"][..]),
            (
                "verify-deps-before-run",
                "auto",
                &["off", "warn", "error", "prompt", "install"][..],
            ),
            (
                "triage-advisor",
                "cloud",
                &["none", "claude-cli", "codex", "ollama"][..],
            ),
            ("prefer-offline", "yes-please", &["true", "false"][..]),
        ] {
            let err = validate_scalar(key, bad).unwrap_err();
            let msg = err.to_string();
            assert!(msg.contains("allowed values:"), "{key}: {msg}");
            for choice in expected_choices {
                assert!(
                    validate_scalar(key, choice).is_ok(),
                    "advertised value {choice:?} for {key} must pass validate_scalar"
                );
                let display = if choice.is_empty() { "\"\"" } else { choice };
                assert!(
                    msg.contains(display),
                    "{key} error hint should advertise {display}: {msg}"
                );
            }
        }
    }
}
