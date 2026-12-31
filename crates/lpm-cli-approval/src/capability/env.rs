const RUNTIME_ENV: &[&str] = &[
    "NODE_OPTIONS",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONHOME",
    "GIT_SSH_COMMAND",
    "BASH_ENV",
    "ENV",
    "PERL5OPT",
    "PERL5LIB",
    "RUBYOPT",
    "RUBYLIB",
    "RUSTC_BOOTSTRAP",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_COUNT",
    "NPM_CONFIG_GLOBALCONFIG",
    "NPM_CONFIG_USERCONFIG",
    "NPM_CONFIG_IGNORE_SCRIPTS",
    "PNPM_CONFIG_IGNORE_SCRIPTS",
    "YARN_ENABLE_SCRIPTS",
    "INIT_CWD",
    "TMPDIR",
    "TMP",
    "TEMP",
    "XCRUN_DB",
    "LPM_PERSONAL_OVERRIDES_MARKER",
    "LPM_INTERNAL_NESTED_PM_TRANSLATED",
    "LPM_INTERNAL_INJECTED_NODE_PATH",
    "LPM_PM_SWITCHED",
    "LPM_PM_ON_FAIL",
    "LPM_SESSION_LOG_FILE",
];

pub fn reserved_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    upper.starts_with("LD_")
        || upper.starts_with("DYLD_")
        || upper.starts_with("GIT_CONFIG_")
        || RUNTIME_ENV.contains(&upper.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_manager_switch_and_policy_vars_are_reserved_from_sandbox_pass_env() {
        assert!(reserved_env_name("LPM_PM_ON_FAIL"));
        assert!(reserved_env_name("lpm_pm_on_fail"));
        assert!(reserved_env_name("LPM_PM_SWITCHED"));
        assert!(reserved_env_name("lpm_pm_switched"));
        assert!(reserved_env_name("LPM_INTERNAL_NESTED_PM_TRANSLATED"));
        assert!(reserved_env_name("LPM_INTERNAL_INJECTED_NODE_PATH"));
        assert!(reserved_env_name("lpm_internal_injected_node_path"));
        assert!(reserved_env_name("LPM_SESSION_LOG_FILE"));
        assert!(reserved_env_name("lpm_session_log_file"));
    }
}
