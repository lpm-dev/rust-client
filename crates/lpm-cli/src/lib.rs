//! Package-level feature anchor for the `lpm-cli` Cargo package.

#[cfg(test)]
lpm_cli_test_support::before_unit_tests!(
    lpm_cli_test_support::test_env::isolate_from_user_lpm_home
);
