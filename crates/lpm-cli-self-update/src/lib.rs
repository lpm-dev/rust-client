pub mod build_version;
pub mod release_channel;
pub mod release_lookup;
pub mod self_update;
mod sigstore_verify;
pub mod update_check;

#[cfg(test)]
lpm_cli_test_support::before_unit_tests!(
    lpm_cli_test_support::test_env::isolate_from_user_lpm_home
);
