use lpm_common::LpmError;

use crate::cli::Commands;

pub(crate) use lpm_cli_approval::privilege::{
    ensure_user_invocation_allowed, require_effective_root,
};
#[cfg(windows)]
pub(crate) use lpm_cli_approval::privilege::{is_elevated, is_elevated_over_a_limited_token};

pub(crate) fn ensure_command_allowed(command: &Commands) -> Result<(), LpmError> {
    lpm_cli_approval::privilege::ensure_command_allowed_if_helper(is_privileged_helper(command))
}

fn is_privileged_helper(command: &Commands) -> bool {
    matches!(
        command,
        Commands::InternalHostsFile(_)
            | Commands::InternalSecurityPolicy(_)
            | Commands::InternalCertStore(_)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::Cli;
    use clap::Parser;

    #[test]
    fn internal_hosts_file_is_a_privileged_helper() {
        let command = Cli::try_parse_from(["lpm", "internal-hosts-file", "clean"])
            .unwrap()
            .command
            .unwrap();

        assert!(is_privileged_helper(&command));
    }

    #[test]
    fn internal_cert_store_is_a_privileged_helper() {
        for argv in [
            &[
                "lpm",
                "internal-cert-store",
                "add",
                "--certificate",
                "MAMCAQA=",
                "--sha256",
                "AB",
            ][..],
            &["lpm", "internal-cert-store", "remove", "--sha1", "AB"][..],
        ] {
            let command = Cli::try_parse_from(argv).unwrap().command.unwrap();
            assert!(is_privileged_helper(&command), "{argv:?}");
        }
        assert!(
            Cli::try_parse_from(["lpm", "internal-cert-store", "add", "--sha256", "AB"]).is_err()
        );
        assert!(Cli::try_parse_from(["lpm", "internal-cert-store", "remove"]).is_err());
    }

    #[test]
    fn internal_security_policy_is_a_privileged_helper() {
        let command = Cli::try_parse_from(["lpm", "internal-security-policy", "enable-enforce"])
            .unwrap()
            .command
            .unwrap();

        assert!(is_privileged_helper(&command));
    }
}
