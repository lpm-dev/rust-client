use super::parsers::parse_advisor_slug;
use super::*;
use clap::Parser;
use std::num::NonZeroUsize;

use crate::commands;

fn subcommand_long_help(name: &str) -> String {
    use clap::CommandFactory;

    let mut command = Cli::command();
    let mut buffer = Vec::new();
    command
        .find_subcommand_mut(name)
        .expect("subcommand registered")
        .write_long_help(&mut buffer)
        .expect("write subcommand help");
    String::from_utf8(buffer)
        .expect("subcommand help must be UTF-8")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// One argument's help, as `--help` prints it, with whitespace collapsed.
fn subcommand_argument_help(subcommand: &str, argument: &str) -> String {
    use clap::CommandFactory;

    // Derived subcommands add their arguments when the command is built.
    let mut command = Cli::command();
    command.build();
    let argument = command
        .find_subcommand(subcommand)
        .expect("subcommand registered")
        .get_arguments()
        .find(|candidate| candidate.get_id() == argument)
        .expect("argument registered");
    argument
        .get_long_help()
        .or_else(|| argument.get_help())
        .map(ToString::to_string)
        .unwrap_or_default()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// The words of a help text, such as `release-age-policy`, without punctuation.
fn help_words(help: &str) -> std::collections::BTreeSet<&str> {
    help.split(|character: char| !(character.is_ascii_alphanumeric() || character == '-'))
        .filter(|word| !word.is_empty())
        .collect()
}

#[test]
fn config_action_help_names_every_action_the_dispatcher_accepts() {
    let help = subcommand_argument_help("config", "action");
    let words = help_words(&help);
    for action in commands::config::ACTIONS {
        assert!(
            words.contains(action),
            "`lpm config --help` leaves out the `{action}` action: {help}"
        );
    }
}

#[test]
fn config_set_help_names_every_setting_that_takes_set() {
    let help = subcommand_argument_help("config", "set");
    let words = help_words(&help);
    for action in commands::config::SET_ACTIONS {
        assert!(
            words.contains(action),
            "`lpm config --help` leaves out `{action}` from --set: {help}"
        );
    }
}

#[test]
fn socket_login_help_leaves_turning_checks_on_to_lpm_config_socket() {
    let help = subcommand_argument_help("login", "socket");
    assert!(help.contains("`lpm config socket`"), "{help}");
    assert!(help.contains("firewall"), "{help}");
    assert!(!help.contains("before they link"), "{help}");
}

#[test]
fn socket_and_vercel_logout_help_say_what_logout_removes_and_revokes() {
    let socket = subcommand_argument_help("logout", "socket");
    assert!(socket.contains("token"), "{socket}");
    assert!(!socket.contains("stop"), "{socket}");
    let vercel = subcommand_argument_help("logout", "vercel");
    assert!(vercel.contains("stored Vercel login"), "{vercel}");
    assert!(
        vercel.contains("trying to revoke a browser login"),
        "logout tries to revoke a stored browser login at Vercel, then removes it either way: {vercel}"
    );
}

#[test]
fn sandbox_log_help_names_the_command_that_shows_its_reports() {
    let help = subcommand_long_help("rebuild");
    assert!(
        help.contains(lpm_sandbox::MACOS_SANDBOX_REPORT_STREAM),
        "{help}"
    );
    assert!(
        !help.contains("log show --last"),
        "macOS may not keep the reports for `log show`: {help}"
    );
    assert!(
        help.contains("administrator account"),
        "macOS lets only administrators stream the log: {help}"
    );
}

// Version flag parser contract.
//
// Pins the user-visible contract:
// - `-v`, `-V`, `--version` all set `cli.version` (no missing-
//   subcommand error).
// - `--verbose` long form survives.
// - `-v` is NO LONGER the short for `--verbose` — it was reclaimed
//   for `--version` to match npm/pnpm/yarn convention.

/// User-facing help for `lpm self-update --help` must NOT promise
/// "probes GitHub directly" any more — that wording was tied to
/// the old single-source design and would mislead users into
/// thinking they need a `GITHUB_TOKEN` for the common case. Lock
/// the new wording so a future doc edit doesn't silently regress.
#[test]
fn self_update_help_text_does_not_promise_github_probe() {
    use clap::CommandFactory;
    let mut cmd = Cli::command();
    let mut buf = Vec::new();
    cmd.find_subcommand_mut("self-update")
        .expect("self-update subcommand registered")
        .write_long_help(&mut buf)
        .unwrap();
    let help = String::from_utf8(buf).unwrap();
    assert!(
        !help.contains("probe GitHub directly"),
        "stale wording still in help: {help}"
    );
    // Affirmative anchor: help must mention the npm-first probe so
    // users know the GITHUB_TOKEN hint in error messages is rare,
    // not the default path.
    assert!(
        help.contains("npm registry"),
        "help should mention npm registry as the primary probe: {help}"
    );
}

#[test]
fn logout_help_describes_every_remote_resource_revoked() {
    use clap::CommandFactory;

    let mut cmd = Cli::command();
    let mut buf = Vec::new();
    cmd.find_subcommand_mut("logout")
        .expect("logout subcommand registered")
        .write_long_help(&mut buf)
        .expect("write logout help");
    let help = String::from_utf8(buf).expect("logout help must be UTF-8");

    assert!(
        help.contains(
            "Also revoke browser pairings and the current refresh-backed LPM.dev CLI session"
        ),
        "logout help must describe the complete remote effect: {help}"
    );
}

#[test]
fn capital_v_sets_version_flag_with_no_subcommand() {
    let cli = Cli::try_parse_from(["lpm", "-V"]).unwrap();
    assert!(cli.version_flag, "-V must set version flag");
    assert!(cli.command.is_none(), "no subcommand expected");
}

#[test]
fn self_update_executable_probe_parses_with_the_version_flag() {
    let cli = Cli::try_parse_from([
        "lpm",
        "-V",
        "--self-update-probe-executable",
        "/opt/lpm/bin/lpm-rs",
    ])
    .unwrap();
    assert!(cli.version_flag);
    assert_eq!(
        cli.self_update_probe_executable.as_deref(),
        Some(std::path::Path::new("/opt/lpm/bin/lpm-rs"))
    );
}

#[test]
fn lowercase_v_sets_version_flag_with_no_subcommand() {
    let cli = Cli::try_parse_from(["lpm", "-v"]).unwrap();
    assert!(cli.version_flag, "-v must set version flag");
    assert!(cli.command.is_none(), "no subcommand expected");
}

#[test]
fn verbose_long_form_survives() {
    let cli = Cli::try_parse_from(["lpm", "--verbose", "whoami"]).unwrap();
    assert!(cli.verbose, "--verbose must still parse");
    assert!(
        !cli.version_flag,
        "--verbose must not trigger version output"
    );
    assert!(matches!(cli.command, Some(Commands::Whoami)));
}

#[test]
fn verify_npm_and_verify_parse_as_distinct_subcommands() {
    let cli = Cli::try_parse_from(["lpm", "verify-npm", "--json"]).unwrap();
    assert!(cli.json);
    assert!(matches!(cli.command, Some(Commands::VerifyNpm)));

    let verify = Cli::try_parse_from(["lpm", "verify"]).unwrap();
    assert!(matches!(verify.command, Some(Commands::Verify(_))));

    let verify_affected = Cli::try_parse_from(["lpm", "verify", "--affected", "--json"]).unwrap();
    assert!(verify_affected.json);
    assert!(matches!(
        verify_affected.command,
        Some(Commands::Verify(ref args)) if args.affected.is_some()
    ));
}

#[test]
fn sessions_parses_its_actions_and_the_global_json_flag() {
    let bare = Cli::try_parse_from(["lpm", "sessions", "--json"]).unwrap();
    assert!(bare.json);
    assert!(matches!(
        bare.command,
        Some(Commands::Sessions(network::SessionsArgs { action: None }))
    ));

    let open = Cli::try_parse_from(["lpm", "sessions", "open", "a1b2c3d4"]).unwrap();
    let Some(Commands::Sessions(network::SessionsArgs {
        action: Some(network::SessionsAction::Open { id }),
    })) = open.command
    else {
        panic!("`lpm sessions open <id>` should select the open action");
    };
    assert_eq!(id, "a1b2c3d4");

    for (action, expected) in [("list", "list"), ("quit", "quit")] {
        let cli = Cli::try_parse_from(["lpm", "sessions", action]).unwrap();
        let parsed = match cli.command {
            Some(Commands::Sessions(network::SessionsArgs {
                action: Some(network::SessionsAction::List { worktree: false }),
            })) => "list",
            Some(Commands::Sessions(network::SessionsArgs {
                action: Some(network::SessionsAction::Quit),
            })) => "quit",
            _ => "other",
        };
        assert_eq!(parsed, expected);
    }

    let list_wt = Cli::try_parse_from(["lpm", "sessions", "list", "--worktree"]).unwrap();
    assert!(matches!(
        list_wt.command,
        Some(Commands::Sessions(network::SessionsArgs {
            action: Some(network::SessionsAction::List { worktree: true }),
        }))
    ));

    let wait = Cli::try_parse_from([
        "lpm",
        "sessions",
        "wait",
        "--worktree",
        "--service",
        "api",
        "--session",
        "a1b2c3d4",
        "--timeout",
        "12",
        "--json",
    ])
    .unwrap();
    assert!(wait.json);
    let Some(Commands::Sessions(network::SessionsArgs {
        action:
            Some(network::SessionsAction::Wait {
                worktree,
                all,
                service,
                session,
                timeout,
            }),
    })) = wait.command
    else {
        panic!("`lpm sessions wait` should select the wait action");
    };
    assert!(worktree);
    assert!(!all);
    assert_eq!(service.as_deref(), Some("api"));
    assert_eq!(session.as_deref(), Some("a1b2c3d4"));
    assert_eq!(timeout, 12);

    let start = Cli::try_parse_from(["lpm", "sessions", "start", "--json"]).unwrap();
    assert!(start.json);
    assert!(matches!(
        start.command,
        Some(Commands::Sessions(network::SessionsArgs {
            action: Some(network::SessionsAction::Start),
        }))
    ));

    let autostart_default = Cli::try_parse_from(["lpm", "sessions", "autostart"]).unwrap();
    assert!(matches!(
        autostart_default.command,
        Some(Commands::Sessions(network::SessionsArgs {
            action: Some(network::SessionsAction::Autostart {
                action: network::SessionsAutostartAction::Status,
                start: false,
                if_unset: false,
            }),
        }))
    ));

    let autostart_on = Cli::try_parse_from([
        "lpm",
        "sessions",
        "autostart",
        "on",
        "--if-unset",
        "--start",
        "--json",
    ])
    .unwrap();
    assert!(autostart_on.json);
    assert!(matches!(
        autostart_on.command,
        Some(Commands::Sessions(network::SessionsArgs {
            action: Some(network::SessionsAction::Autostart {
                action: network::SessionsAutostartAction::On,
                start: true,
                if_unset: true,
            }),
        }))
    ));

    let autostart_off = Cli::try_parse_from(["lpm", "sessions", "autostart", "off"]).unwrap();
    assert!(matches!(
        autostart_off.command,
        Some(Commands::Sessions(network::SessionsArgs {
            action: Some(network::SessionsAction::Autostart {
                action: network::SessionsAutostartAction::Off,
                start: false,
                if_unset: false,
            }),
        }))
    ));
}

#[test]
fn recursive_install_flag_parses_short_or_long_forms() {
    for raw in [["lpm", "install", "-r"], ["lpm", "install", "--recursive"]] {
        let cli = Cli::try_parse_from(raw).expect("recursive install flag should parse");
        let Some(Commands::Install(args)) = cli.command else {
            panic!("recursive flag should select install for {raw:?}");
        };
        assert!(args.recursive, "recursive flag should be set for {raw:?}");
    }
}

#[test]
fn setup_ci_keeps_its_registry_short_flag() {
    let cli = Cli::try_parse_from([
        "lpm",
        "setup",
        "ci",
        "npmrc",
        "-r",
        "https://registry.example",
    ])
    .expect("setup ci registry short flag should remain available");
    assert!(matches!(cli.command, Some(Commands::Setup(_))));
}

#[test]
fn setup_ci_env_distinguishes_default_from_explicit_production() {
    let default = Cli::try_parse_from(["lpm", "setup", "ci", "github-actions"])
        .expect("setup ci default env must parse");
    let explicit = Cli::try_parse_from([
        "lpm",
        "setup",
        "ci",
        "github-actions",
        "--env",
        "production",
    ])
    .expect("setup ci explicit env must parse");

    let Some(Commands::Setup(registry::SetupArgs {
        action: registry::SetupAction::Ci { env: default, .. },
    })) = default.command
    else {
        panic!("expected default setup ci command");
    };
    let Some(Commands::Setup(registry::SetupArgs {
        action: registry::SetupAction::Ci { env: explicit, .. },
    })) = explicit.command
    else {
        panic!("expected explicit setup ci command");
    };

    assert_eq!(default, None);
    assert_eq!(explicit.as_deref(), Some("production"));
}

#[test]
fn setup_ci_target_aliases_parse_to_their_setup_target() {
    use commands::setup::{CiSetupTarget, CiWorkflowTarget};
    for (typed, expected) in [
        ("npmrc", CiSetupTarget::Npmrc),
        (
            "github",
            CiSetupTarget::Workflow(CiWorkflowTarget::GithubActions),
        ),
        (
            "gha",
            CiSetupTarget::Workflow(CiWorkflowTarget::GithubActions),
        ),
        (
            "gitlab-ci",
            CiSetupTarget::Workflow(CiWorkflowTarget::Gitlab),
        ),
        ("vercel", CiSetupTarget::Workflow(CiWorkflowTarget::Vercel)),
    ] {
        let cli = Cli::try_parse_from(["lpm", "setup", "ci", typed])
            .unwrap_or_else(|error| panic!("`setup ci {typed}` must parse: {error}"));
        let Some(Commands::Setup(registry::SetupArgs {
            action: registry::SetupAction::Ci { target, .. },
        })) = cli.command
        else {
            panic!("expected setup ci command");
        };
        assert_eq!(
            CiSetupTarget::parse(target.as_deref().unwrap()).unwrap(),
            expected
        );
    }
}

#[test]
fn setup_ci_rejects_an_unknown_target_bad_env_name_and_bad_registry_while_parsing() {
    for (argv, kind) in [
        (
            &["lpm", "setup", "ci", "circleci"][..],
            clap::error::ErrorKind::InvalidValue,
        ),
        (
            &["lpm", "setup", "ci", "gitlab", "--env", "../prod"],
            clap::error::ErrorKind::ValueValidation,
        ),
        (
            &[
                "lpm",
                "setup",
                "ci",
                "npmrc",
                "-r",
                "http://registry.example",
            ],
            clap::error::ErrorKind::ValueValidation,
        ),
    ] {
        let error = Cli::try_parse_from(argv)
            .err()
            .unwrap_or_else(|| panic!("`{}` must not parse", argv.join(" ")));
        assert_eq!(error.kind(), kind, "{}", argv.join(" "));
    }
}

/// One registry URL with a secret in it per branch of `SetupRegistry::parse`
/// that rejects it, with the reason that branch gives.
const SECRET_REGISTRY_URL_REJECTIONS: [(&str, &str); 6] = [
    (
        "https://lpm-test-user:lpm-test-secret@example.invalid/?token=lpm-test-token",
        "must not contain credentials",
    ),
    (
        "https://example.invalid/?token=lpm-test-token",
        "must not contain a query or fragment",
    ),
    (
        "http://lpm-test-user:lpm-test-secret@example.invalid/",
        "must use https:// unless its host is loopback",
    ),
    (
        "ftp://lpm-test-user:lpm-test-secret@example.invalid/",
        "must use https://, or http:// for a loopback host",
    ),
    (
        "https://lpm-test-user:lpm-test-secret@example.invalid:notaport/",
        "invalid registry URL: invalid port number",
    ),
    (
        " https://lpm-test-user:lpm-test-secret@example.invalid/?token=lpm-test-token",
        "contains whitespace or control characters",
    ),
];

#[test]
fn setup_ci_registry_rejection_leaves_out_the_rejected_url_on_every_branch() {
    for (url, reason) in SECRET_REGISTRY_URL_REJECTIONS {
        for argv in [
            ["lpm", "setup", "ci", "npmrc", "-r", url],
            ["lpm", "setup", "ci", "npmrc", "--registry", url],
        ] {
            let error = Cli::try_parse_from(argv)
                .err()
                .unwrap_or_else(|| panic!("`{}` must not parse", argv.join(" ")));

            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::ValueValidation,
                "{url:?}"
            );
            assert!(
                error.get(clap::error::ContextKind::InvalidValue).is_none(),
                "the rejected URL {url:?} must not be kept as the error's value"
            );
            assert!(matches!(
                error.get(clap::error::ContextKind::InvalidArg),
                Some(clap::error::ContextValue::String(argument)) if argument.starts_with("--registry")
            ));
            let rendered = error.render().to_string();
            assert!(rendered.contains(reason), "{url:?}: {rendered}");
            for secret in ["lpm-test-user", "lpm-test-secret", "lpm-test-token"] {
                assert!(!rendered.contains(secret), "{url:?}: {rendered}");
            }
        }
    }
}

#[test]
fn no_argument_shows_its_environment_variable_value_in_help() {
    use clap::CommandFactory;

    fn hidden_env_values(command: &clap::Command, path: &mut Vec<String>) {
        path.push(command.get_name().to_owned());
        for arg in command.get_arguments() {
            if arg.get_env().is_some() {
                assert!(
                    arg.is_hide_env_values_set(),
                    "`{}` shows the value of its environment variable in help for --{}",
                    path.join(" "),
                    arg.get_id()
                );
            }
        }
        for subcommand in command.get_subcommands() {
            hidden_env_values(subcommand, path);
        }
        path.pop();
    }

    let command = Cli::command();
    assert!(
        command
            .get_arguments()
            .any(|arg| arg.get_env().is_some_and(|env| env == "LPM_REGISTRY_URL")),
        "the walk must see the environment-backed --registry"
    );
    hidden_env_values(&command, &mut Vec::new());
}

#[test]
fn hosts_and_internal_hosts_file_reject_bad_values_while_parsing() {
    for (argv, kind) in [
        (
            &["lpm", "hosts", "purge"][..],
            clap::error::ErrorKind::InvalidValue,
        ),
        (
            &["lpm", "internal-hosts-file", "rewrite"],
            clap::error::ErrorKind::InvalidValue,
        ),
        (
            &[
                "lpm",
                "internal-hosts-file",
                "upsert",
                "--block-id",
                "a b",
                "--host",
                "app.test",
            ],
            clap::error::ErrorKind::ValueValidation,
        ),
        (
            &[
                "lpm",
                "internal-hosts-file",
                "upsert",
                "--block-id",
                "block",
                "--host",
                "bad/host.test",
            ],
            clap::error::ErrorKind::ValueValidation,
        ),
    ] {
        let error = Cli::try_parse_from(argv)
            .err()
            .unwrap_or_else(|| panic!("`{}` must not parse", argv.join(" ")));
        assert_eq!(error.kind(), kind, "{}", argv.join(" "));
    }
}

#[test]
fn use_pin_and_remove_require_a_spec() {
    for flag in ["--pin", "--remove"] {
        let error = Cli::try_parse_from(["lpm", "use", flag])
            .err()
            .unwrap_or_else(|| panic!("`lpm use {flag}` must not parse"));
        assert_eq!(
            error.kind(),
            clap::error::ErrorKind::MissingRequiredArgument
        );
        assert!(Cli::try_parse_from(["lpm", "use", flag, "node@22"]).is_ok());
    }
}

#[test]
fn login_rejects_multiple_registry_targets() {
    let error = match Cli::try_parse_from(["lpm", "login", "--github", "--gitlab"]) {
        Ok(_) => panic!("login must reject ambiguous registry targets"),
        Err(error) => error,
    };

    assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
}

#[test]
fn login_save_env_token_conflicts_with_explicit_token() {
    let error = match Cli::try_parse_from([
        "lpm",
        "login",
        "--github",
        "--save-env-token",
        "--token",
        "github-token",
    ]) {
        Ok(_) => panic!("environment import and an explicit token must be mutually exclusive"),
        Err(error) => error,
    };

    assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
}

#[test]
fn login_save_env_token_requires_github_or_gitlab_target() {
    for args in [
        vec!["lpm", "login", "--save-env-token"],
        vec!["lpm", "login", "--npm", "--save-env-token"],
        vec![
            "lpm",
            "login",
            "--login-registry",
            "https://packages.example.invalid",
            "--save-env-token",
        ],
    ] {
        let error = match Cli::try_parse_from(args) {
            Ok(_) => panic!("environment import must require a GitHub or GitLab target"),
            Err(error) => error,
        };

        assert!(
            matches!(
                error.kind(),
                clap::error::ErrorKind::MissingRequiredArgument
                    | clap::error::ErrorKind::ArgumentConflict
            ),
            "unexpected clap error: {error}"
        );
    }
}

#[test]
fn audit_level_rejects_unknown_severity() {
    let error = match Cli::try_parse_from(["lpm", "audit", "--level", "severe"]) {
        Ok(_) => panic!("unknown audit severity must fail during argument parsing"),
        Err(error) => error,
    };
    assert_eq!(error.kind(), clap::error::ErrorKind::InvalidValue);
}

#[test]
fn audit_level_accepts_critical_severity() {
    let cli = Cli::try_parse_from(["lpm", "audit", "--level", "critical"])
        .expect("documented critical audit severity should parse");
    let Some(Commands::Audit(security::AuditArgs { level, .. })) = cli.command else {
        panic!("expected Audit command");
    };
    assert_eq!(level, Some(commands::audit::AuditLevel::Critical));
}

#[test]
fn audit_level_accepts_documented_severity_aliases() {
    let low = Cli::try_parse_from(["lpm", "audit", "--level", "low"])
        .expect("documented low audit severity alias should parse");
    let medium = Cli::try_parse_from(["lpm", "audit", "--level", "medium"])
        .expect("documented medium audit severity alias should parse");

    let Some(Commands::Audit(security::AuditArgs {
        level: low_level, ..
    })) = low.command
    else {
        panic!("expected Audit command for low alias");
    };
    let Some(Commands::Audit(security::AuditArgs {
        level: medium_level,
        ..
    })) = medium.command
    else {
        panic!("expected Audit command for medium alias");
    };
    assert_eq!(low_level, Some(commands::audit::AuditLevel::Info));
    assert_eq!(medium_level, Some(commands::audit::AuditLevel::Moderate));
}

#[test]
fn audit_fail_on_accepts_every_policy_spelling_in_any_case() {
    use commands::audit::FailPolicy;

    for (value, expected) in [
        ("vuln", FailPolicy::Vuln),
        ("vulnerability", FailPolicy::Vuln),
        ("vulnerabilities", FailPolicy::Vuln),
        ("VULN", FailPolicy::Vuln),
        ("behavior", FailPolicy::Behavior),
        ("behavioral", FailPolicy::Behavior),
        ("Behaviour", FailPolicy::Behavior),
        ("secret", FailPolicy::Secrets),
        ("secrets", FailPolicy::Secrets),
        ("all", FailPolicy::All),
    ] {
        let cli = Cli::try_parse_from(["lpm", "audit", "--fail-on", value])
            .unwrap_or_else(|error| panic!("--fail-on {value} must parse: {error}"));
        let Some(Commands::Audit(security::AuditArgs { fail_on, .. })) = cli.command else {
            panic!("expected Audit command for --fail-on {value}");
        };
        assert_eq!(fail_on, Some(expected), "--fail-on {value}");
    }
}

#[test]
fn audit_fail_on_rejects_an_unknown_policy_while_parsing() {
    for value in ["invalid", ""] {
        let error = match Cli::try_parse_from(["lpm", "audit", "--fail-on", value]) {
            Ok(_) => panic!("--fail-on {value:?} must be rejected"),
            Err(error) => error,
        };
        assert_eq!(
            error.kind(),
            clap::error::ErrorKind::InvalidValue,
            "{value:?}"
        );
    }
}

#[test]
fn audit_rejects_options_that_do_not_apply_to_the_selected_mode() {
    for argv in [
        vec!["lpm", "audit", "--level", "high", "--secrets"],
        vec!["lpm", "audit", "--level", "high", "--fix"],
        vec!["lpm", "audit", "--fail-on", "all", "--fix"],
        vec!["lpm", "audit", "--level", "high", "fix"],
        vec!["lpm", "audit", "--fail-on", "all", "signatures"],
        vec!["lpm", "audit", "--secrets", "signatures"],
        vec!["lpm", "audit", "--fix", "signatures"],
    ] {
        let error = match Cli::try_parse_from(&argv) {
            Ok(cli) => crate::cli::format::post_parse_error(&cli)
                .expect("an audit option that the selected mode ignores must be rejected"),
            Err(error) => error,
        };
        assert_eq!(
            error.kind(),
            clap::error::ErrorKind::ArgumentConflict,
            "unexpected parser result for {argv:?}: {error}"
        );
    }
}

#[test]
fn audit_subcommands_accept_global_options_in_their_global_positions() {
    let cli = Cli::try_parse_from(["lpm", "audit", "--json", "fix", "--dry-run"])
        .expect("global JSON output must remain valid before an audit subcommand");

    assert!(cli.json);
    assert!(crate::cli::format::post_parse_error(&cli).is_none());
    assert!(matches!(
        cli.command,
        Some(Commands::Audit(security::AuditArgs {
            action: Some(commands::audit::AuditCmd::Fix { dry_run: true, .. }),
            ..
        }))
    ));
}

#[test]
fn config_without_action_parses_to_guided_editor() {
    let cli = Cli::try_parse_from(["lpm", "config"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Config(security::ConfigArgs {
            action,
            key,
            value,
            set,
            custom,
        }) => {
            assert!(action.is_none());
            assert!(key.is_none());
            assert!(value.is_none());
            assert!(set.is_none());
            assert!(!custom);
        }
        _ => panic!("expected Config command"),
    }
}

#[test]
fn security_protect_enable_defaults_to_enforced_firewall() {
    let cli = Cli::try_parse_from(["lpm", "security", "protect", "enable"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Security(security::SecurityArgs {
            action:
                commands::security::SecurityCmd::Protect {
                    action:
                        commands::security::ProtectCmd::Enable {
                            firewall: commands::security::ProtectFirewallMode::Enforce,
                        },
                },
        }) => {}
        _ => panic!("expected security protect enable command"),
    }
}

#[test]
fn security_protect_enable_accepts_monitor_firewall() {
    let cli = Cli::try_parse_from([
        "lpm",
        "security",
        "protect",
        "enable",
        "--firewall",
        "monitor",
    ])
    .unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Security(security::SecurityArgs {
            action:
                commands::security::SecurityCmd::Protect {
                    action:
                        commands::security::ProtectCmd::Enable {
                            firewall: commands::security::ProtectFirewallMode::Monitor,
                        },
                },
        }) => {}
        _ => panic!("expected security protect enable --firewall monitor command"),
    }
}

#[test]
fn lowercase_v_after_subcommand_is_version_not_verbose() {
    // `-v` is reserved for `--version`, matching npm/pnpm/yarn.
    // Verbose output remains long-form only.
    let cli = Cli::try_parse_from(["lpm", "whoami", "-v"]).unwrap();
    assert!(
        cli.version_flag,
        "-v after subcommand must set version flag"
    );
    assert!(
        !cli.verbose,
        "-v must NOT set verbose (long --verbose only)"
    );
}

#[test]
fn info_subcommand_long_version_parses_as_package_version() {
    let cli = Cli::try_parse_from(["lpm", "info", "react", "--version", "1.0.0"]).unwrap();
    match cli.command {
        Some(Commands::Info(registry::InfoArgs {
            package,
            package_version,
            cwd: None,
        })) => {
            assert_eq!(package, "react");
            assert_eq!(package_version.as_deref(), Some("1.0.0"));
        }
        _ => panic!("expected info command"),
    }
}

#[test]
fn info_help_requires_the_full_lpm_package_name() {
    let help = subcommand_long_help("info");

    assert!(
        help.contains("Use the full @lpm.dev/owner.package name for LPM packages. Bare and other scoped names use npm or .npmrc routing"),
        "info help must distinguish LPM names from npm and .npmrc routing: {help}",
    );
}

#[test]
fn download_subcommand_long_version_parses_as_package_version() {
    let cli = Cli::try_parse_from(["lpm", "download", "react", "--version", "1.0.0"]).unwrap();
    match cli.command {
        Some(Commands::Download(registry::DownloadArgs {
            package,
            package_version,
            output,
            allow_unverified,
        })) => {
            assert_eq!(package, "react");
            assert_eq!(package_version.as_deref(), Some("1.0.0"));
            assert!(output.is_none());
            assert!(
                !allow_unverified,
                "allow_unverified must default to false — refuse-by-default audit posture",
            );
        }
        _ => panic!("expected download command"),
    }
}

#[test]
fn download_help_requires_the_full_lpm_package_name() {
    let help = subcommand_long_help("download");

    assert!(
        help.contains("Use the full @lpm.dev/owner.package name for LPM packages. Bare and other scoped names use npm or .npmrc routing"),
        "download help must distinguish LPM names from npm and .npmrc routing: {help}",
    );
}

/// `--allow-unverified` is opt-in and must be plumbed through the
/// parser so a user who explicitly accepts the risk of an
/// integrity-less tarball can do so without the parser swallowing
/// the flag.
#[test]
fn download_subcommand_parses_allow_unverified_flag() {
    let cli = Cli::try_parse_from(["lpm", "download", "react", "--allow-unverified"]).unwrap();
    match cli.command {
        Some(Commands::Download(registry::DownloadArgs {
            allow_unverified, ..
        })) => assert!(allow_unverified, "flag must surface as true"),
        _ => panic!("expected download command"),
    }
}

#[test]
fn publish_provenance_file_flag_parses_for_npm_target() {
    let cli = Cli::try_parse_from([
        "lpm",
        "publish",
        "--npm",
        "--provenance-file",
        "bundle.json",
    ])
    .unwrap();
    match cli.command {
        Some(Commands::Publish(args)) => {
            let registry::PublishArgs {
                npm,
                provenance,
                no_provenance,
                provenance_file,
                ..
            } = *args;
            assert!(npm);
            assert!(!provenance);
            assert!(!no_provenance);
            assert_eq!(
                provenance_file.as_deref(),
                Some(std::path::Path::new("bundle.json"))
            );
        }
        _ => panic!("expected publish command"),
    }
}

#[test]
fn publish_provenance_modes_are_mutually_exclusive() {
    assert!(
        Cli::try_parse_from([
            "lpm",
            "publish",
            "--provenance",
            "--provenance-file",
            "b.json"
        ])
        .is_err()
    );
    assert!(Cli::try_parse_from(["lpm", "publish", "--provenance", "--no-provenance"]).is_err());
    assert!(
        Cli::try_parse_from([
            "lpm",
            "publish",
            "--no-provenance",
            "--provenance-file",
            "b.json"
        ])
        .is_err()
    );
}

#[test]
fn publish_wait_flag_parses_with_bounded_timeout() {
    let cli = Cli::try_parse_from(["lpm", "publish", "--wait", "--wait-timeout", "900"]).unwrap();

    match cli.command {
        Some(Commands::Publish(args)) => {
            let registry::PublishArgs {
                wait, wait_timeout, ..
            } = *args;
            assert!(wait);
            assert_eq!(wait_timeout, Some(900));
        }
        _ => panic!("expected publish command"),
    }
}

#[test]
fn publish_wait_timeout_requires_wait_flag() {
    assert!(Cli::try_parse_from(["lpm", "publish", "--wait-timeout", "60"]).is_err());
}

#[test]
fn publish_wait_rejects_non_upload_modes() {
    assert!(Cli::try_parse_from(["lpm", "publish", "--wait", "--dry-run"]).is_err());
    assert!(Cli::try_parse_from(["lpm", "publish", "--wait", "--check"]).is_err());
}

#[test]
fn publish_wait_timeout_enforces_supported_range() {
    assert!(Cli::try_parse_from(["lpm", "publish", "--wait", "--wait-timeout", "9"]).is_err());
    assert!(Cli::try_parse_from(["lpm", "publish", "--wait", "--wait-timeout", "3601"]).is_err());
}

#[test]
fn publish_otp_flag_parses_for_non_interactive_lpm_publish() {
    let cli = Cli::try_parse_from(["lpm", "publish", "--lpm", "--otp", "123456"]).unwrap();

    match cli.command {
        Some(Commands::Publish(args)) => {
            let registry::PublishArgs { otp, .. } = *args;
            assert_eq!(otp.as_deref(), Some("123456"));
        }
        _ => panic!("expected publish command"),
    }
}

#[test]
fn release_publish_otp_flag_parses_for_non_interactive_lpm_publish() {
    let cli = Cli::try_parse_from([
        "lpm", "release", "publish", "--all", "--lpm", "--otp", "123456",
    ])
    .unwrap();

    match cli.command {
        Some(Commands::Release(args)) => match *args {
            super::release::ReleaseArgs {
                command: super::release::ReleaseCommands::Publish { otp, .. },
            } => {
                assert_eq!(otp.as_deref(), Some("123456"));
            }
            _ => panic!("expected release publish command"),
        },
        _ => panic!("expected release publish command"),
    }
}

#[test]
fn release_publish_min_score_rejects_values_above_one_hundred() {
    let error =
        match Cli::try_parse_from(["lpm", "release", "publish", "--all", "--min-score", "101"]) {
            Ok(_) => panic!("release publish must enforce the documented score range"),
            Err(error) => error,
        };

    assert!(error.to_string().contains("100"));
}

#[test]
fn release_publish_ignore_scripts_flag_parses() {
    let cli = Cli::try_parse_from(["lpm", "release", "publish", "--all", "--ignore-scripts"])
        .expect("release publish must expose the lifecycle escape hatch");

    match cli.command {
        Some(Commands::Release(args)) => match *args {
            super::release::ReleaseArgs {
                command: super::release::ReleaseCommands::Publish { ignore_scripts, .. },
            } => assert!(ignore_scripts),
            _ => panic!("expected release publish command"),
        },
        _ => panic!("expected release publish command"),
    }
}

#[test]
fn publish_access_flag_accepts_public_and_restricted_and_rejects_other_values() {
    for expected in ["public", "restricted"] {
        let cli = Cli::try_parse_from(["lpm", "publish", "--npm", "--access", expected])
            .expect("publish --access should accept public and restricted");
        match cli.command {
            Some(Commands::Publish(args)) => assert_eq!(args.access.as_deref(), Some(expected)),
            _ => panic!("expected publish command"),
        }
    }
    assert!(Cli::try_parse_from(["lpm", "publish", "--npm", "--access", "private"]).is_err());
}

#[test]
fn stage_publish_provenance_file_flag_parses() {
    let cli = Cli::try_parse_from([
        "lpm",
        "stage",
        "publish",
        "--provenance-file",
        "bundle.json",
    ])
    .unwrap();
    match cli.command {
        Some(Commands::Stage(args)) => {
            let registry::StageArgs {
                command:
                    StageCommands::Publish {
                        provenance,
                        no_provenance,
                        provenance_file,
                        ..
                    },
            } = *args
            else {
                panic!("expected stage publish command");
            };
            assert!(!provenance);
            assert!(!no_provenance);
            assert_eq!(
                provenance_file.as_deref(),
                Some(std::path::Path::new("bundle.json"))
            );
        }
        _ => panic!("expected stage publish command"),
    }
}

#[test]
fn stage_publish_provenance_modes_are_mutually_exclusive() {
    assert!(
        Cli::try_parse_from([
            "lpm",
            "stage",
            "publish",
            "--provenance",
            "--provenance-file",
            "b.json"
        ])
        .is_err()
    );
    assert!(
        Cli::try_parse_from(["lpm", "stage", "publish", "--provenance", "--no-provenance"])
            .is_err()
    );
    assert!(
        Cli::try_parse_from([
            "lpm",
            "stage",
            "publish",
            "--no-provenance",
            "--provenance-file",
            "b.json"
        ])
        .is_err()
    );
}

// ─── command_needs_global_state predicate ─────

// -- CLI parser must handle `lpm run build` without `--` --

#[test]
fn run_single_script_parses() {
    let cli = Cli::try_parse_from(["lpm", "run", "build"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Run(boxed) => {
            let network::RunArgs { scripts, args, .. } = *boxed;

            assert_eq!(scripts, vec!["build"]);
            assert!(args.is_empty(), "args should be empty without --");
        }
        _ => panic!("expected Run command"),
    }
}

#[test]
fn run_multiple_scripts_parses() {
    let cli = Cli::try_parse_from(["lpm", "run", "build", "test", "lint"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Run(boxed) => {
            let network::RunArgs { scripts, args, .. } = *boxed;

            assert_eq!(scripts, vec!["build", "test", "lint"]);
            assert!(args.is_empty());
        }
        _ => panic!("expected Run command"),
    }
}

#[test]
fn run_script_with_extra_args_after_separator() {
    let cli = Cli::try_parse_from(["lpm", "run", "build", "--", "--verbose", "--force"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Run(boxed) => {
            let network::RunArgs { scripts, args, .. } = *boxed;

            assert_eq!(scripts, vec!["build"]);
            assert_eq!(args, vec!["--verbose", "--force"]);
        }
        _ => panic!("expected Run command"),
    }
}

#[test]
fn run_script_with_flags_parses() {
    let cli = Cli::try_parse_from(["lpm", "run", "build", "--all", "--no-cache"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Run(boxed) => {
            let network::RunArgs {
                scripts,
                all,
                no_cache,
                args,
                ..
            } = *boxed;

            assert_eq!(scripts, vec!["build"]);
            assert!(all);
            assert!(no_cache);
            assert!(args.is_empty());
        }
        _ => panic!("expected Run command"),
    }
}

#[test]
fn run_script_with_flags_and_extra_args() {
    let cli =
        Cli::try_parse_from(["lpm", "run", "test", "--parallel", "--", "--coverage"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Run(boxed) => {
            let network::RunArgs {
                scripts,
                parallel,
                args,
                ..
            } = *boxed;

            assert_eq!(scripts, vec!["test"]);
            assert!(parallel);
            assert_eq!(args, vec!["--coverage"]);
        }
        _ => panic!("expected Run command"),
    }
}

#[test]
fn run_watch_flag_parses() {
    let cli = Cli::try_parse_from(["lpm", "run", "dev", "--watch"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Run(boxed) => {
            let network::RunArgs { scripts, watch, .. } = *boxed;

            assert_eq!(scripts, vec!["dev"]);
            assert!(watch);
        }
        _ => panic!("expected Run command"),
    }
}

#[test]
fn exec_env_flag_selects_env_mode_for_local_binary() {
    let cli = Cli::try_parse_from(["lpm", "exec", "--env", "staging", "eslint"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Exec(network::ExecArgs { env, command, .. }) => {
            assert_eq!(env.as_deref(), Some("staging"));
            assert_eq!(command, "eslint");
        }
        _ => panic!("expected Exec command"),
    }
}

#[test]
fn exec_hyphenated_args_are_forwarded_to_local_binary() {
    let cli = Cli::try_parse_from(["lpm", "exec", "eslint", "--fix", "src/index.ts"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Exec(network::ExecArgs { command, args, .. }) => {
            assert_eq!(command, "eslint");
            assert_eq!(args, vec!["--fix", "src/index.ts"]);
        }
        _ => panic!("expected Exec command"),
    }
}

#[test]
fn exec_extra_args_after_separator_are_forwarded_to_local_binary() {
    let cli =
        Cli::try_parse_from(["lpm", "exec", "eslint", "--", "--fix", "src/index.ts"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Exec(network::ExecArgs { command, args, .. }) => {
            assert_eq!(command, "eslint");
            assert_eq!(args, vec!["--fix", "src/index.ts"]);
        }
        _ => panic!("expected Exec command"),
    }
}

#[test]
fn run_file_env_flag_selects_env_mode() {
    let cli =
        Cli::try_parse_from(["lpm", "__run-file", "--env", "staging", "scripts/seed.ts"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::RunFile(network::RunFileArgs { env, file, .. }) => {
            assert_eq!(env.as_deref(), Some("staging"));
            assert_eq!(file, "scripts/seed.ts");
        }
        _ => panic!("expected RunFile command"),
    }
}

#[test]
fn run_file_watch_flag_parses_after_file() {
    let cli = Cli::try_parse_from(["lpm", "__run-file", "scripts/seed.ts", "--watch"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::RunFile(network::RunFileArgs {
            file, watch, args, ..
        }) => {
            assert_eq!(file, "scripts/seed.ts");
            assert!(watch);
            assert!(args.is_empty());
        }
        _ => panic!("expected RunFile command"),
    }
}

#[test]
fn run_file_plain_node_flag_disables_augmentation() {
    let cli =
        Cli::try_parse_from(["lpm", "__run-file", "--plain-node", "scripts/seed.ts"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::RunFile(network::RunFileArgs { plain_node, .. }) => {
            assert!(plain_node);
        }
        _ => panic!("expected RunFile command"),
    }
}

#[test]
fn run_file_extra_args_after_separator_are_forwarded() {
    let cli = Cli::try_parse_from([
        "lpm",
        "__run-file",
        "scripts/seed.ts",
        "--",
        "--flag",
        "value",
    ])
    .unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::RunFile(network::RunFileArgs { args, .. }) => {
            assert_eq!(args, vec!["--flag", "value"]);
        }
        _ => panic!("expected RunFile command"),
    }
}

// ── --filter as Vec<String> + --fail-if-no-match ──

#[test]
fn run_filter_flag_collects_into_vec() {
    let cli = Cli::try_parse_from([
        "lpm", "run", "build", "--filter", "foo", "--filter", "@ui/*",
    ])
    .unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Run(boxed) => {
            let network::RunArgs { filter, .. } = *boxed;

            assert_eq!(filter, vec!["foo".to_string(), "@ui/*".to_string()]);
        }
        _ => panic!("expected Run command"),
    }
}

#[test]
fn run_filter_prod_flag_collects_into_vec() {
    let cli = Cli::try_parse_from([
        "lpm",
        "run",
        "build",
        "--filter-prod",
        "...app",
        "--filter-prod",
        "core...",
    ])
    .unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Run(boxed) => {
            let network::RunArgs { filter_prod, .. } = *boxed;

            assert_eq!(
                filter_prod,
                vec!["...app".to_string(), "core...".to_string()]
            );
        }
        _ => panic!("expected Run command"),
    }
}

#[test]
fn run_changed_files_ignore_pattern_flag_collects_into_vec() {
    let cli = Cli::try_parse_from([
        "lpm",
        "run",
        "build",
        "--filter",
        "[main]",
        "--changed-files-ignore-pattern",
        "**/README.md",
        "--changed-files-ignore-pattern",
        "docs/**",
    ])
    .unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Run(boxed) => {
            let network::RunArgs {
                changed_files_ignore_pattern,
                ..
            } = *boxed;

            assert_eq!(
                changed_files_ignore_pattern,
                vec!["**/README.md".to_string(), "docs/**".to_string()]
            );
        }
        _ => panic!("expected Run command"),
    }
}

#[test]
fn run_test_pattern_flag_collects_into_vec() {
    let cli = Cli::try_parse_from([
        "lpm",
        "run",
        "build",
        "--affected",
        "--test-pattern",
        "**/*.test.js",
        "--test-pattern",
        "**/*.spec.js",
    ])
    .unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Run(boxed) => {
            let network::RunArgs { test_pattern, .. } = *boxed;

            assert_eq!(
                test_pattern,
                vec!["**/*.test.js".to_string(), "**/*.spec.js".to_string()]
            );
        }
        _ => panic!("expected Run command"),
    }
}

#[test]
fn run_fail_if_no_match_flag_parses() {
    let cli = Cli::try_parse_from([
        "lpm",
        "run",
        "build",
        "--filter",
        "foo",
        "--fail-if-no-match",
    ])
    .unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Run(boxed) => {
            let network::RunArgs {
                filter,
                fail_if_no_match,
                ..
            } = *boxed;

            assert_eq!(filter, vec!["foo".to_string()]);
            assert!(fail_if_no_match);
        }
        _ => panic!("expected Run command"),
    }
}

#[test]
fn run_no_bail_flag_parses() {
    let cli = Cli::try_parse_from(["lpm", "run", "build", "--no-bail"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Run(boxed) => {
            let network::RunArgs {
                continue_on_error, ..
            } = *boxed;

            assert!(continue_on_error);
        }
        _ => panic!("expected Run command"),
    }
}

#[test]
fn run_continue_on_error_flag_is_not_accepted() {
    let result = Cli::try_parse_from(["lpm", "run", "build", "--continue-on-error"]);
    assert!(
        result.is_err(),
        "--continue-on-error must not remain as a legacy alias for --no-bail"
    );
}

#[test]
fn run_workspace_concurrency_flag_parses() {
    let cli = Cli::try_parse_from([
        "lpm",
        "run",
        "build",
        "--filter",
        "@test/*",
        "--workspace-concurrency",
        "2",
    ])
    .unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Run(boxed) => {
            let network::RunArgs {
                workspace_concurrency,
                ..
            } = *boxed;

            assert_eq!(workspace_concurrency.map(NonZeroUsize::get), Some(2));
        }
        _ => panic!("expected Run command"),
    }
}

#[test]
fn run_workspace_concurrency_rejects_zero() {
    let result = Cli::try_parse_from([
        "lpm",
        "run",
        "build",
        "--filter",
        "@test/*",
        "--workspace-concurrency",
        "0",
    ]);
    assert!(result.is_err(), "--workspace-concurrency must reject zero");
}

#[test]
fn test_workspace_concurrency_flag_parses() {
    let cli = Cli::try_parse_from([
        "lpm",
        "test",
        "--filter",
        "@test/*",
        "--workspace-concurrency",
        "3",
    ])
    .unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Test(boxed) => {
            let build::TestArgs {
                workspace_concurrency,
                ..
            } = *boxed;

            assert_eq!(workspace_concurrency.map(NonZeroUsize::get), Some(3));
        }
        _ => panic!("expected Test command"),
    }
}

#[test]
fn bench_workspace_concurrency_flag_parses() {
    let cli = Cli::try_parse_from([
        "lpm",
        "bench",
        "--filter",
        "@test/*",
        "--workspace-concurrency",
        "4",
    ])
    .unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Bench(boxed) => {
            let build::BenchArgs {
                workspace_concurrency,
                ..
            } = *boxed;

            assert_eq!(workspace_concurrency.map(NonZeroUsize::get), Some(4));
        }
        _ => panic!("expected Bench command"),
    }
}

#[test]
fn bench_scrub_env_flag_parses_and_defaults_to_false() {
    let default_cli = Cli::try_parse_from(["lpm", "bench"]).unwrap();
    match default_cli.command.expect("bench parse missing subcommand") {
        Commands::Bench(boxed) => assert!(!boxed.scrub_env),
        _ => panic!("expected Bench command"),
    }

    let strict_cli = Cli::try_parse_from(["lpm", "bench", "--scrub-env"]).unwrap();
    match strict_cli.command.expect("bench parse missing subcommand") {
        Commands::Bench(boxed) => assert!(boxed.scrub_env),
        _ => panic!("expected Bench command"),
    }
}

#[test]
fn test_and_bench_workspace_concurrency_require_a_workspace_selection() {
    for command in ["test", "bench"] {
        let error = Cli::try_parse_from(["lpm", command, "--workspace-concurrency", "2"])
            .err()
            .unwrap_or_else(|| {
                panic!("`lpm {command}` must reject a bare --workspace-concurrency")
            });
        assert_eq!(
            error.kind(),
            clap::error::ErrorKind::MissingRequiredArgument
        );
        for selection in [&["--all"][..], &["--affected"], &["--filter-prod", "web"]] {
            let mut argv = vec!["lpm", command];
            argv.extend_from_slice(selection);
            argv.extend(["--workspace-concurrency", "2"]);
            assert!(
                Cli::try_parse_from(&argv).is_ok(),
                "`{}` must parse",
                argv.join(" ")
            );
        }
    }
}

#[test]
fn run_all_and_filter_conflict() {
    let result = Cli::try_parse_from(["lpm", "run", "build", "--all", "--filter", "web"]);
    assert!(result.is_err(), "--all and --filter must conflict");
}

#[test]
fn run_all_and_affected_conflict() {
    let result = Cli::try_parse_from(["lpm", "run", "build", "--all", "--affected"]);
    assert!(result.is_err(), "--all and --affected must conflict");
}

#[test]
fn release_plan_all_and_filter_conflict() {
    let result = Cli::try_parse_from([
        "lpm", "release", "plan", "--all", "--filter", "core", "--bump", "patch",
    ]);
    assert!(result.is_err(), "--all and --filter must conflict");
}

#[test]
fn release_plan_all_and_filter_prod_conflict() {
    let result = Cli::try_parse_from([
        "lpm",
        "release",
        "plan",
        "--all",
        "--filter-prod",
        "core",
        "--bump",
        "patch",
    ]);
    assert!(result.is_err(), "--all and --filter-prod must conflict");
}

#[test]
fn release_plan_all_and_affected_conflict() {
    let result = Cli::try_parse_from([
        "lpm",
        "release",
        "plan",
        "--all",
        "--affected",
        "--bump",
        "patch",
    ]);
    assert!(result.is_err(), "--all and --affected must conflict");
}

#[test]
fn release_apply_and_publish_without_a_selection_parse_so_recovery_runs_first() {
    for args in [
        &["lpm", "release", "apply", "--bump", "patch"][..],
        &["lpm", "release", "publish"],
    ] {
        assert!(
            Cli::try_parse_from(args).is_ok(),
            "{args:?} must reach the command, which recovers a pending journal before it checks the selection"
        );
    }
}

// ── lpm filter subcommand ────────────────────────

#[test]
fn filter_command_parses_positional_exprs() {
    let cli = Cli::try_parse_from(["lpm", "filter", "@ui/*", "core"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Filter(lifecycle::FilterArgs {
            exprs,
            filter_prod,
            explain,
            fail_if_no_match,
            ..
        }) => {
            assert_eq!(exprs, vec!["@ui/*".to_string(), "core".to_string()]);
            assert!(filter_prod.is_empty());
            assert!(!explain, "default mode is terse, not explain");
            assert!(!fail_if_no_match);
        }
        _ => panic!("expected Filter command"),
    }
}

#[test]
fn filter_command_explain_flag_parses() {
    // `--explain` must be a real flag, not only documented and then
    // rejected at runtime.
    let cli = Cli::try_parse_from(["lpm", "filter", "--explain", "foo"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Filter(lifecycle::FilterArgs { exprs, explain, .. }) => {
            assert_eq!(exprs, vec!["foo".to_string()]);
            assert!(explain, "--explain must enable explain mode");
        }
        _ => panic!("expected Filter command"),
    }
}

#[test]
fn filter_command_explain_and_fail_if_no_match_compose() {
    let cli =
        Cli::try_parse_from(["lpm", "filter", "core", "--explain", "--fail-if-no-match"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Filter(lifecycle::FilterArgs {
            exprs,
            filter_prod: _,
            explain,
            fail_if_no_match,
            ..
        }) => {
            assert_eq!(exprs, vec!["core".to_string()]);
            assert!(explain);
            assert!(fail_if_no_match);
        }
        _ => panic!("expected Filter command"),
    }
}

#[test]
fn filter_command_allows_filter_prod_without_positional_exprs() {
    let cli = Cli::try_parse_from(["lpm", "filter", "--filter-prod", "...app"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Filter(lifecycle::FilterArgs {
            exprs, filter_prod, ..
        }) => {
            assert!(exprs.is_empty());
            assert_eq!(filter_prod, vec!["...app".to_string()]);
        }
        _ => panic!("expected Filter command"),
    }
}

#[test]
fn filter_command_changed_files_ignore_pattern_flag_collects_into_vec() {
    let cli = Cli::try_parse_from([
        "lpm",
        "filter",
        "[main]",
        "--changed-files-ignore-pattern",
        "**/README.md",
    ])
    .unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Filter(lifecycle::FilterArgs {
            changed_files_ignore_pattern,
            ..
        }) => {
            assert_eq!(
                changed_files_ignore_pattern,
                vec!["**/README.md".to_string()]
            );
        }
        _ => panic!("expected Filter command"),
    }
}

#[test]
fn filter_command_test_pattern_flag_collects_into_vec() {
    let cli = Cli::try_parse_from([
        "lpm",
        "filter",
        "...[main]",
        "--test-pattern",
        "**/*.test.js",
    ])
    .unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Filter(lifecycle::FilterArgs { test_pattern, .. }) => {
            assert_eq!(test_pattern, vec!["**/*.test.js".to_string()]);
        }
        _ => panic!("expected Filter command"),
    }
}

// ── install --filter / -w / --fail-if-no-match ──

#[test]
fn install_filter_flag_collects_into_vec() {
    let cli = Cli::try_parse_from([
        "lpm", "install", "react", "--filter", "web", "--filter", "@ui/*",
    ])
    .unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Install(boxed) => {
            let lifecycle::InstallArgs {
                packages,
                filter,
                workspace_root,
                fail_if_no_match,
                ..
            } = *boxed;

            assert_eq!(packages, vec!["react".to_string()]);
            assert_eq!(filter, vec!["web".to_string(), "@ui/*".to_string()]);
            assert!(!workspace_root);
            assert!(!fail_if_no_match);
        }
        _ => panic!("expected Install command"),
    }
}

#[test]
fn install_workspace_root_short_flag_parses() {
    let cli = Cli::try_parse_from(["lpm", "install", "typescript", "-w"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Install(boxed) => {
            let lifecycle::InstallArgs {
                packages,
                workspace_root,
                filter,
                ..
            } = *boxed;

            assert_eq!(packages, vec!["typescript".to_string()]);
            assert!(workspace_root, "-w must enable workspace_root");
            assert!(filter.is_empty());
        }
        _ => panic!("expected Install command"),
    }
}

#[test]
fn install_workspace_root_long_flag_parses() {
    let cli = Cli::try_parse_from(["lpm", "install", "typescript", "--workspace-root"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Install(boxed) => {
            let lifecycle::InstallArgs { workspace_root, .. } = *boxed;

            assert!(workspace_root, "--workspace-root must enable the flag");
        }
        _ => panic!("expected Install command"),
    }
}

#[test]
fn workspace_root_flag_conflicts_with_every_workspace_filter() {
    for command in ["install", "uninstall"] {
        for filter in [
            "--filter",
            "--filter-prod",
            "--changed-files-ignore-pattern",
            "--test-pattern",
        ] {
            let error = match Cli::try_parse_from(["lpm", command, "zod", "-w", filter, "web"]) {
                Ok(_) => panic!("`lpm {command} -w {filter}` must be rejected"),
                Err(error) => error,
            };

            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::ArgumentConflict,
                "lpm {command} -w {filter}"
            );
        }
    }
}

#[test]
fn install_timing_flag_parses() {
    let cli = Cli::try_parse_from(["lpm", "install", "--json", "--timing"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Install(boxed) => {
            let lifecycle::InstallArgs { timing, .. } = *boxed;

            assert!(timing, "--timing must enable install timing diagnostics");
        }
        _ => panic!("expected Install command"),
    }
}

#[test]
fn install_fail_if_no_match_flag_parses() {
    let cli = Cli::try_parse_from([
        "lpm",
        "install",
        "react",
        "--filter",
        "web",
        "--fail-if-no-match",
    ])
    .unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Install(boxed) => {
            let lifecycle::InstallArgs {
                fail_if_no_match, ..
            } = *boxed;

            assert!(fail_if_no_match);
        }
        _ => panic!("expected Install command"),
    }
}

#[test]
fn install_yes_flag_parses() {
    let cli = Cli::try_parse_from(["lpm", "install", "react", "-y"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Install(boxed) => {
            let lifecycle::InstallArgs { packages, yes, .. } = *boxed;

            assert_eq!(packages, vec!["react".to_string()]);
            assert!(yes, "-y must set the install confirmation bypass flag");
        }
        _ => panic!("expected Install command"),
    }
}

#[test]
fn install_catalog_flag_parses_without_consuming_package() {
    let cli = Cli::try_parse_from(["lpm", "install", "--catalog", "react"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Install(boxed) => {
            let lifecycle::InstallArgs {
                packages, catalog, ..
            } = *boxed;

            assert_eq!(packages, vec!["react".to_string()]);
            assert_eq!(catalog.as_deref(), Some("default"));
        }
        _ => panic!("expected Install command"),
    }
}

#[test]
fn install_named_catalog_flag_parses_with_equals() {
    let cli = Cli::try_parse_from(["lpm", "install", "--catalog=testing", "react"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Install(boxed) => {
            let lifecycle::InstallArgs {
                packages, catalog, ..
            } = *boxed;

            assert_eq!(packages, vec!["react".to_string()]);
            assert_eq!(catalog.as_deref(), Some("testing"));
        }
        _ => panic!("expected Install command"),
    }
}

#[test]
fn install_catalog_flag_conflicts_with_direct_save_policy_flags() {
    assert!(Cli::try_parse_from(["lpm", "install", "--catalog", "--exact", "react"]).is_err());
    assert!(Cli::try_parse_from(["lpm", "install", "--catalog", "--tilde", "react"]).is_err());
    assert!(
        Cli::try_parse_from(["lpm", "install", "--catalog", "--save-prefix", "~", "react"])
            .is_err()
    );
}

#[test]
fn install_save_dev_with_filter_composes() {
    let cli =
        Cli::try_parse_from(["lpm", "install", "-D", "vitest", "--filter", "./apps/*"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Install(boxed) => {
            let lifecycle::InstallArgs {
                packages,
                save_dev,
                filter,
                ..
            } = *boxed;

            assert_eq!(packages, vec!["vitest".to_string()]);
            assert!(save_dev);
            assert_eq!(filter, vec!["./apps/*".to_string()]);
        }
        _ => panic!("expected Install command"),
    }
}

#[test]
fn install_bare_with_no_packages_and_no_filters_parses() {
    // Sanity: `lpm install` with no flags must still parse so this
    // does not break the bare-refresh path.
    let cli = Cli::try_parse_from(["lpm", "install"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Install(boxed) => {
            let lifecycle::InstallArgs {
                packages,
                filter,
                workspace_root,
                fail_if_no_match,
                ..
            } = *boxed;

            assert!(packages.is_empty());
            assert!(filter.is_empty());
            assert!(!workspace_root);
            assert!(!fail_if_no_match);
        }
        _ => panic!("expected Install command"),
    }
}

#[test]
fn install_strict_peer_dependencies_flags_parse_and_conflict() {
    let cli = Cli::try_parse_from(["lpm", "install", "--strict-peer-dependencies"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Install(boxed) => {
            let lifecycle::InstallArgs {
                strict_peer_dependencies,
                no_strict_peer_dependencies,
                ..
            } = *boxed;

            assert!(strict_peer_dependencies);
            assert!(!no_strict_peer_dependencies);
        }
        _ => panic!("expected Install command"),
    }

    let cli = Cli::try_parse_from(["lpm", "install", "--no-strict-peer-dependencies"])
        .expect("`lpm install --no-strict-peer-dependencies` should parse");
    match cli.command.expect("test parse missing subcommand") {
        Commands::Install(boxed) => {
            let lifecycle::InstallArgs {
                strict_peer_dependencies,
                no_strict_peer_dependencies,
                ..
            } = *boxed;

            assert!(!strict_peer_dependencies);
            assert!(no_strict_peer_dependencies);
        }
        _ => panic!("expected Install command"),
    }

    let cli = Cli::try_parse_from([
        "lpm",
        "install",
        "-g",
        "eslint",
        "--strict-peer-dependencies",
    ])
    .expect("`lpm install -g --strict-peer-dependencies` should parse");
    match cli.command.expect("test parse missing subcommand") {
        Commands::Install(boxed) => {
            let lifecycle::InstallArgs {
                global,
                strict_peer_dependencies,
                no_strict_peer_dependencies,
                ..
            } = *boxed;

            assert!(global);
            assert!(strict_peer_dependencies);
            assert!(!no_strict_peer_dependencies);
        }
        _ => panic!("expected Install command"),
    }

    assert!(
        Cli::try_parse_from([
            "lpm",
            "install",
            "--strict-peer-dependencies",
            "--no-strict-peer-dependencies",
        ])
        .is_err()
    );
}

// ── `--advisor` clap validator ────
//
// Locks the parser contract for the CLI flag wired in this slice:
// every known provider slug + the explicit `"none"` opt-out are
// accepted; anything else fails before the install pipeline can
// touch state. The session-level precedence test lives next to
// the resolver (`triage_advisor_session::tests`); this pair pins
// the CLI surface itself.
#[test]
fn parse_advisor_slug_accepts_known_providers_and_none() {
    for s in ["none", "claude-cli", "codex", "ollama"] {
        assert_eq!(
            parse_advisor_slug(s).as_deref(),
            Ok(s),
            "must accept known slug {s:?}",
        );
    }
}

#[test]
fn parse_advisor_slug_rejects_unknown_with_actionable_message() {
    let err = parse_advisor_slug("anthropic-api").unwrap_err();
    assert!(
        err.contains("anthropic-api"),
        "error message must echo the offending input; got: {err}",
    );
    assert!(
        err.contains("none") && err.contains("claude-cli"),
        "error message must list the accepted set; got: {err}",
    );
}

#[test]
fn parse_advisor_slug_rejects_empty_string() {
    // `Option<String>` from clap distinguishes "flag absent"
    // (`None`) from "flag with empty value" (`Some("")`). The
    // empty form is a typo, not an opt-out — reject it so the
    // user sees the actionable error rather than getting silent
    // fall-through to package.json.
    assert!(parse_advisor_slug("").is_err());
}

// ── uninstall --filter / -w / --fail-if-no-match ──

#[test]
fn uninstall_filter_flag_collects_into_vec() {
    let cli = Cli::try_parse_from([
        "lpm",
        "uninstall",
        "lodash",
        "--filter",
        "web",
        "--filter",
        "@ui/*",
    ])
    .unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Uninstall(boxed) => {
            let lifecycle::UninstallArgs {
                packages,
                filter,
                workspace_root,
                fail_if_no_match,
                ..
            } = *boxed;

            assert_eq!(packages, vec!["lodash".to_string()]);
            assert_eq!(filter, vec!["web".to_string(), "@ui/*".to_string()]);
            assert!(!workspace_root);
            assert!(!fail_if_no_match);
        }
        _ => panic!("expected Uninstall command"),
    }
}

#[test]
fn uninstall_workspace_root_short_flag_parses() {
    let cli = Cli::try_parse_from(["lpm", "uninstall", "shared", "-w"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Uninstall(boxed) => {
            let lifecycle::UninstallArgs { workspace_root, .. } = *boxed;

            assert!(workspace_root);
        }
        _ => panic!("expected Uninstall command"),
    }
}

#[test]
fn uninstall_workspace_root_long_flag_parses() {
    let cli = Cli::try_parse_from(["lpm", "uninstall", "shared", "--workspace-root"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Uninstall(boxed) => {
            let lifecycle::UninstallArgs { workspace_root, .. } = *boxed;

            assert!(workspace_root);
        }
        _ => panic!("expected Uninstall command"),
    }
}

#[test]
fn uninstall_fail_if_no_match_flag_parses() {
    let cli = Cli::try_parse_from([
        "lpm",
        "uninstall",
        "foo",
        "--filter",
        "web",
        "--fail-if-no-match",
    ])
    .unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Uninstall(boxed) => {
            let lifecycle::UninstallArgs {
                fail_if_no_match, ..
            } = *boxed;

            assert!(fail_if_no_match);
        }
        _ => panic!("expected Uninstall command"),
    }
}

#[test]
fn uninstall_yes_flag_parses() {
    let cli = Cli::try_parse_from(["lpm", "uninstall", "lodash", "-y"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Uninstall(boxed) => {
            let lifecycle::UninstallArgs { packages, yes, .. } = *boxed;

            assert_eq!(packages, vec!["lodash".to_string()]);
            assert!(yes, "-y must set the uninstall confirmation bypass flag");
        }
        _ => panic!("expected Uninstall command"),
    }
}

#[test]
fn uninstall_visible_alias_un_still_works() {
    // The pre-existing visible alias `un` must continue to parse with
    // the new flags.
    let cli = Cli::try_parse_from(["lpm", "un", "foo", "-w"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Uninstall(boxed) => {
            let lifecycle::UninstallArgs {
                packages,
                workspace_root,
                ..
            } = *boxed;

            assert_eq!(packages, vec!["foo".to_string()]);
            assert!(workspace_root);
        }
        _ => panic!("expected Uninstall command via `un` alias"),
    }
}

// ── lpm deploy ────────────────────────────────────

#[test]
fn deploy_command_parses_required_output_and_filter() {
    let cli = Cli::try_parse_from(["lpm", "deploy", "/prod/api", "--filter", "api"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Deploy(boxed) => {
            let lifecycle::DeployArgs {
                output,
                filter,
                force,
                dry_run,
                ..
            } = *boxed;

            assert_eq!(output, "/prod/api");
            assert_eq!(filter, vec!["api".to_string()]);
            assert!(!force);
            assert!(!dry_run);
        }
        _ => panic!("expected Deploy command"),
    }
}

#[test]
fn deploy_command_filter_can_be_glob_or_path() {
    // The filter expression supports the full grammar.
    let cli =
        Cli::try_parse_from(["lpm", "deploy", "/prod/web", "--filter", "@scope/web"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Deploy(boxed) => {
            let lifecycle::DeployArgs { filter, .. } = *boxed;

            assert_eq!(filter, vec!["@scope/web".to_string()]);
        }
        _ => panic!("expected Deploy command"),
    }
}

#[test]
fn deploy_command_force_flag_parses() {
    let cli =
        Cli::try_parse_from(["lpm", "deploy", "/prod/api", "--filter", "api", "--force"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Deploy(boxed) => {
            let lifecycle::DeployArgs { force, .. } = *boxed;
            assert!(force)
        }
        _ => panic!("expected Deploy command"),
    }
}

#[test]
fn deploy_command_dry_run_flag_parses() {
    let cli = Cli::try_parse_from(["lpm", "deploy", "/prod/api", "--filter", "api", "--dry-run"])
        .unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Deploy(boxed) => {
            let lifecycle::DeployArgs { dry_run, .. } = *boxed;
            assert!(dry_run)
        }
        _ => panic!("expected Deploy command"),
    }
}

#[test]
fn deploy_command_dependency_mode_flags_parse() {
    let cli =
        Cli::try_parse_from(["lpm", "deploy", "/prod/api", "--filter", "api", "--prod"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Deploy(boxed) => {
            let lifecycle::DeployArgs { prod, dev, .. } = *boxed;

            assert!(prod);
            assert!(!dev);
        }
        _ => panic!("expected Deploy command"),
    }

    let cli =
        Cli::try_parse_from(["lpm", "deploy", "/prod/api", "--filter", "api", "--dev"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Deploy(boxed) => {
            let lifecycle::DeployArgs { prod, dev, .. } = *boxed;

            assert!(!prod);
            assert!(dev);
        }
        _ => panic!("expected Deploy command"),
    }
}

#[test]
fn deploy_command_prod_and_dev_conflict() {
    let result = Cli::try_parse_from([
        "lpm",
        "deploy",
        "/prod/api",
        "--filter",
        "api",
        "--prod",
        "--dev",
    ]);
    assert!(
        result.is_err(),
        "deploy --prod and --dev must be mutually exclusive"
    );
}

#[test]
fn deploy_command_no_optional_flag_parses() {
    let cli = Cli::try_parse_from([
        "lpm",
        "deploy",
        "/prod/api",
        "--filter",
        "api",
        "--no-optional",
    ])
    .unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Deploy(boxed) => {
            let lifecycle::DeployArgs { no_optional, .. } = *boxed;
            assert!(no_optional)
        }
        _ => panic!("expected Deploy command"),
    }
}

#[test]
fn deploy_command_without_filter_or_filter_prod_is_a_missing_argument() {
    let error = match Cli::try_parse_from(["lpm", "deploy", "/prod/api"]) {
        Ok(_) => panic!("deploy without --filter or --filter-prod must not parse"),
        Err(error) => error,
    };
    assert_eq!(
        error.kind(),
        clap::error::ErrorKind::MissingRequiredArgument
    );
}

#[test]
fn deploy_command_accepts_filter_and_filter_prod_together() {
    let cli = Cli::try_parse_from([
        "lpm",
        "deploy",
        "/prod/api",
        "--filter",
        "api",
        "--filter-prod",
        "...api",
    ])
    .unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Deploy(boxed) => {
            let lifecycle::DeployArgs {
                filter,
                filter_prod,
                ..
            } = *boxed;

            assert_eq!(filter, vec!["api".to_string()]);
            assert_eq!(filter_prod, vec!["...api".to_string()]);
        }
        _ => panic!("expected Deploy command"),
    }
}

#[test]
fn deploy_command_filter_prod_flag_parses() {
    let cli =
        Cli::try_parse_from(["lpm", "deploy", "/prod/api", "--filter-prod", "...api"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Deploy(boxed) => {
            let lifecycle::DeployArgs { filter_prod, .. } = *boxed;

            assert_eq!(filter_prod, vec!["...api".to_string()]);
        }
        _ => panic!("expected Deploy command"),
    }
}

#[test]
fn deploy_command_requires_output_argument() {
    let result = Cli::try_parse_from(["lpm", "deploy", "--filter", "api"]);
    assert!(
        result.is_err(),
        "deploy without an output dir must be a parse error"
    );
}

#[test]
fn deploy_command_filter_can_be_passed_multiple_times() {
    // Even though deploy will hard-error at runtime if more than one
    // member matches, the CLI parser must accept multiple --filter
    // flags. The single-member assertion happens in `resolve_deploy_target`, not at parse time.
    let cli = Cli::try_parse_from([
        "lpm",
        "deploy",
        "/prod/api",
        "--filter",
        "api",
        "--filter",
        "@scope/api",
    ])
    .unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Deploy(boxed) => {
            let lifecycle::DeployArgs { filter, .. } = *boxed;

            assert_eq!(filter.len(), 2);
        }
        _ => panic!("expected Deploy command"),
    }
}

// ── ApproveScripts command flag parsing ──

#[test]
fn approve_scripts_no_args_parses_to_interactive_default() {
    let cli = Cli::try_parse_from(["lpm", "approve-scripts"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::ApproveScripts(args) => {
            let security::ApproveScriptsArgs {
                package,
                yes,
                list,
                global,
                group,
                dry_run,
                query,
                sync_committed,
                trust_manifest_hash,
            } = *args;
            assert!(package.is_none());
            assert!(!yes);
            assert!(!list);
            assert!(!global);
            assert!(!group);
            assert!(!dry_run);
            assert!(query.is_none());
            assert!(!sync_committed);
            assert!(trust_manifest_hash.is_none());
        }
        _ => panic!("expected ApproveScripts command"),
    }
}

#[test]
fn approve_scripts_with_pkg_argument_parses() {
    let cli = Cli::try_parse_from(["lpm", "approve-scripts", "esbuild"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::ApproveScripts(args) => {
            assert_eq!(args.package, Some("esbuild".to_string()));
        }
        _ => panic!("expected ApproveScripts command"),
    }
}

#[test]
fn approve_scripts_with_versioned_pkg_argument_parses() {
    let cli = Cli::try_parse_from(["lpm", "approve-scripts", "esbuild@0.25.1"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::ApproveScripts(args) => {
            assert_eq!(args.package, Some("esbuild@0.25.1".to_string()));
        }
        _ => panic!("expected ApproveScripts command"),
    }
}

#[test]
fn approve_scripts_yes_flag_parses() {
    let cli = Cli::try_parse_from(["lpm", "approve-scripts", "--yes"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::ApproveScripts(args) => {
            assert!(args.yes);
        }
        _ => panic!("expected ApproveScripts command"),
    }
}

#[test]
fn approve_scripts_list_flag_parses() {
    let cli = Cli::try_parse_from(["lpm", "approve-scripts", "--list"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::ApproveScripts(args) => {
            assert!(args.list);
        }
        _ => panic!("expected ApproveScripts command"),
    }
}

#[test]
fn approve_scripts_yes_and_list_together_is_a_parse_error() {
    let result = Cli::try_parse_from(["lpm", "approve-scripts", "--yes", "--list"]);
    assert!(
        result.is_err(),
        "--yes and --list together must be a parse error"
    );
}

#[test]
fn approve_scripts_list_with_a_package_is_an_argument_conflict() {
    let error = Cli::try_parse_from(["lpm", "approve-scripts", "--list", "esbuild"])
        .err()
        .expect("--list takes no package");
    assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
}

#[test]
fn approve_scripts_group_is_global_only_and_never_with_yes_or_a_package() {
    for argv in [
        &["lpm", "approve-scripts", "--group"][..],
        &["lpm", "approve-scripts", "--global", "--group", "--yes"],
        &["lpm", "approve-scripts", "--global", "--group", "esbuild"],
    ] {
        assert!(Cli::try_parse_from(argv).is_err(), "{argv:?}");
    }
    assert!(
        Cli::try_parse_from(["lpm", "approve-scripts", "--global", "--group", "--list"]).is_ok()
    );
}

#[test]
fn approve_scripts_json_with_list_parses() {
    // --json is a top-level Cli flag, not on the subcommand. Verify
    // it composes with `--list` cleanly.
    let cli = Cli::try_parse_from(["lpm", "--json", "approve-scripts", "--list"]).unwrap();
    assert!(cli.json);
    match cli.command.expect("test parse missing subcommand") {
        Commands::ApproveScripts(args) => assert!(args.list),
        _ => panic!("expected ApproveScripts command"),
    }
}

#[test]
fn approve_scripts_global_group_list_parses() {
    let cli =
        Cli::try_parse_from(["lpm", "approve-scripts", "--global", "--group", "--list"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::ApproveScripts(args) => {
            assert!(args.global);
            assert!(args.group);
            assert!(args.list);
        }
        _ => panic!("expected ApproveScripts command"),
    }
}

#[test]
fn rebuild_force_flag_parses() {
    // `--force` re-runs lifecycle scripts even for already-built
    // packages; assert it propagates as the `force` field on Rebuild.
    let cli = Cli::try_parse_from(["lpm", "rebuild", "--force", "esbuild"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Rebuild(args) => {
            assert!(args.force, "--force should set force=true");
            assert_eq!(args.packages, vec!["esbuild".to_string()]);
        }
        _ => panic!("expected Rebuild command"),
    }
}

#[test]
fn rebuild_legacy_long_flag_is_rejected() {
    // `--rebuild` is not a flag; the rebuild command's force-rerun
    // switch is `--force`. Old invocations must fail at parse time
    // so users see an explicit error rather than a silent no-op.
    let result = Cli::try_parse_from(["lpm", "rebuild", "--rebuild"]);
    assert!(
        result.is_err(),
        "--rebuild should be rejected; the correct flag is --force"
    );
}

#[test]
fn rebuild_no_sandbox_is_single_flag() {
    // `--no-sandbox` collapsed the
    // legacy `--unsafe-full-env` partner — single flag drops
    // BOTH containment AND env scrubbing. No deprecation alias per
    // beta-cleanup policy.
    let cli = Cli::try_parse_from(["lpm", "rebuild", "--no-sandbox"])
        .expect("`--no-sandbox` should parse standalone");
    match cli.command.expect("test parse missing subcommand") {
        Commands::Rebuild(args) => {
            assert!(args.no_sandbox, "--no-sandbox should set no_sandbox=true");
        }
        _ => panic!("expected Rebuild command"),
    }

    // `--unsafe-full-env` is fully removed — clap rejects it.
    let result = Cli::try_parse_from(["lpm", "rebuild", "--unsafe-full-env"]);
    assert!(
        result.is_err(),
        "`--unsafe-full-env` must be removed entirely"
    );
}

#[test]
fn rebuild_strict_sandbox_and_no_sandbox_are_mutually_exclusive() {
    // opting INTO containment (`--strict-sandbox`
    // / `--paranoid`) and opting OUT entirely (`--no-sandbox`)
    // cannot coexist on the same command.
    let result = Cli::try_parse_from(["lpm", "rebuild", "--strict-sandbox", "--no-sandbox"]);
    assert!(
        result.is_err(),
        "`--strict-sandbox` + `--no-sandbox` must conflict at parse"
    );

    let result = Cli::try_parse_from(["lpm", "rebuild", "--paranoid", "--no-sandbox"]);
    assert!(
        result.is_err(),
        "`--paranoid` + `--no-sandbox` must conflict at parse"
    );

    let result = Cli::try_parse_from(["lpm", "rebuild", "--strict-sandbox", "--paranoid"]);
    assert!(
        result.is_err(),
        "`--strict-sandbox` + `--paranoid` (same intent) must conflict at parse"
    );
}

#[test]
fn rebuild_strict_sandbox_alias_paranoid_parses() {
    let cli = Cli::try_parse_from(["lpm", "rebuild", "--strict-sandbox"])
        .expect("--strict-sandbox should parse");
    match cli.command.expect("test parse missing subcommand") {
        Commands::Rebuild(args) => {
            assert!(args.strict_sandbox);
            assert!(!args.paranoid);
        }
        _ => panic!("expected Rebuild command"),
    }

    let cli = Cli::try_parse_from(["lpm", "rebuild", "--paranoid"])
        .expect("--paranoid (alias) should parse");
    match cli.command.expect("test parse missing subcommand") {
        Commands::Rebuild(args) => {
            assert!(!args.strict_sandbox);
            assert!(args.paranoid);
        }
        _ => panic!("expected Rebuild command"),
    }
}

#[test]
fn install_sandbox_mode_flags_parse() {
    // install gains the same trio. Strict and
    // paranoid are aliases; both conflict with --no-sandbox.
    let cli = Cli::try_parse_from(["lpm", "install", "--strict-sandbox"])
        .expect("`lpm install --strict-sandbox` should parse");
    match cli.command.expect("test parse missing subcommand") {
        Commands::Install(boxed) => {
            let lifecycle::InstallArgs {
                strict_sandbox,
                paranoid,
                no_sandbox,
                ..
            } = *boxed;

            assert!(strict_sandbox);
            assert!(!paranoid);
            assert!(!no_sandbox);
        }
        _ => panic!("expected Install command"),
    }

    let cli = Cli::try_parse_from(["lpm", "install", "--paranoid"])
        .expect("`lpm install --paranoid` should parse");
    match cli.command.expect("test parse missing subcommand") {
        Commands::Install(boxed) => {
            let lifecycle::InstallArgs {
                strict_sandbox,
                paranoid,
                ..
            } = *boxed;

            assert!(!strict_sandbox);
            assert!(paranoid);
        }
        _ => panic!("expected Install command"),
    }

    let cli = Cli::try_parse_from(["lpm", "install", "--no-sandbox"])
        .expect("`lpm install --no-sandbox` should parse standalone");
    match cli.command.expect("test parse missing subcommand") {
        Commands::Install(boxed) => {
            let lifecycle::InstallArgs { no_sandbox, .. } = *boxed;

            assert!(no_sandbox);
        }
        _ => panic!("expected Install command"),
    }

    // Conflicts at parse.
    assert!(Cli::try_parse_from(["lpm", "install", "--strict-sandbox", "--no-sandbox"]).is_err());
    assert!(Cli::try_parse_from(["lpm", "install", "--paranoid", "--no-sandbox"]).is_err());
    assert!(Cli::try_parse_from(["lpm", "install", "--strict-sandbox", "--paranoid"]).is_err());
}

#[test]
fn install_unverified_provenance_flag_parses_repeatable_and_blanket() {
    // Per-package `--unverified-provenance <name>` is
    // repeatable; `--unverified-provenance-all` is a blanket
    // flag. Both must parse and reach the `Install` variant
    // fields.
    let cli = Cli::try_parse_from([
        "lpm",
        "install",
        "--unverified-provenance",
        "axios",
        "--unverified-provenance",
        "lodash",
    ])
    .expect("repeatable --unverified-provenance should parse");
    match cli.command.expect("test parse missing subcommand") {
        Commands::Install(boxed) => {
            let lifecycle::InstallArgs {
                unverified_provenance,
                unverified_provenance_all,
                ..
            } = *boxed;

            assert_eq!(
                unverified_provenance,
                vec!["axios".to_string(), "lodash".to_string()],
            );
            assert!(
                !unverified_provenance_all,
                "blanket flag MUST remain false when only the per-package flag was passed",
            );
        }
        _ => panic!("expected Install command"),
    }

    let cli = Cli::try_parse_from(["lpm", "install", "--unverified-provenance-all"])
        .expect("--unverified-provenance-all should parse standalone");
    match cli.command.expect("test parse missing subcommand") {
        Commands::Install(boxed) => {
            let lifecycle::InstallArgs {
                unverified_provenance,
                unverified_provenance_all,
                ..
            } = *boxed;

            assert!(unverified_provenance.is_empty());
            assert!(unverified_provenance_all);
        }
        _ => panic!("expected Install command"),
    }

    // Composition: per-package list AND blanket flag in the same
    // invocation. NOT a parse error (no clap mutex) — the
    // canonicalization in `VerifyPolicy::from_cli` collapses to
    // `SkipPolicy::All`. This mirrors the existing
    // `--ignore-provenance-drift` shape.
    let cli = Cli::try_parse_from([
        "lpm",
        "install",
        "--unverified-provenance",
        "axios",
        "--unverified-provenance-all",
    ])
    .expect("composing per-package + blanket flag must NOT be a clap error");
    match cli.command.expect("test parse missing subcommand") {
        Commands::Install(boxed) => {
            let lifecycle::InstallArgs {
                unverified_provenance,
                unverified_provenance_all,
                ..
            } = *boxed;

            assert_eq!(unverified_provenance, vec!["axios".to_string()]);
            assert!(unverified_provenance_all);
        }
        _ => panic!("expected Install command"),
    }
}

#[test]
fn graph_no_open_flag_parses() {
    // --no-open suppresses the auto-open browser side effect on
    // `--format html` for headless / CI use.
    let cli = Cli::try_parse_from(["lpm", "graph", "--format", "html", "--no-open"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Graph(lifecycle::GraphArgs {
            no_open, format, ..
        }) => {
            assert!(no_open, "--no-open should set no_open=true");
            assert_eq!(format, commands::graph::GraphFormat::Html);
        }
        _ => panic!("expected Graph command"),
    }
}

#[test]
fn graph_ls_alias_parses_as_graph_command() {
    let cli = Cli::try_parse_from(["lpm", "ls", "--depth", "2"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Graph(lifecycle::GraphArgs { depth, .. }) => {
            assert_eq!(depth.map(NonZeroUsize::get), Some(2));
        }
        _ => panic!("expected Graph command"),
    }
}

#[test]
fn graph_depth_rejects_zero() {
    let result = Cli::try_parse_from(["lpm", "graph", "--depth", "0"]);

    assert!(result.is_err(), "graph depth is 1-based");
}

#[test]
fn why_top_level_command_parses_package_name() {
    let cli = Cli::try_parse_from(["lpm", "--json", "why", "zod"]).unwrap();
    assert!(cli.json);
    match cli.command.expect("test parse missing subcommand") {
        Commands::Why(lifecycle::WhyArgs {
            package,
            depth,
            paths,
        }) => {
            assert_eq!(package, "zod");
            assert_eq!(depth, None);
            assert_eq!(paths.limit(), Some(1_000));
        }
        _ => panic!("expected Why command"),
    }
}

#[test]
fn why_commands_parse_their_path_limit_and_depth() {
    let cli = Cli::try_parse_from(["lpm", "why", "zod", "--depth", "3", "--limit", "5"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Why(lifecycle::WhyArgs { depth, paths, .. }) => {
            assert_eq!(depth.map(NonZeroUsize::get), Some(3));
            assert_eq!(paths.limit(), Some(5));
        }
        _ => panic!("expected Why command"),
    }
    let cli = Cli::try_parse_from(["lpm", "graph", "--why", "zod", "--all-paths"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Graph(lifecycle::GraphArgs {
            limit, all_paths, ..
        }) => {
            assert_eq!(
                lifecycle::WhyPathLimitArgs { limit, all_paths }.limit(),
                None
            );
        }
        _ => panic!("expected Graph command"),
    }
}

#[test]
fn why_path_limits_are_refused_where_they_mean_nothing() {
    for args in [
        &["lpm", "graph", "--limit", "5"][..],
        &["lpm", "graph", "--all-paths"],
        &["lpm", "why", "zod", "--limit", "5", "--all-paths"],
        &["lpm", "why", "zod", "--limit", "0"],
    ] {
        assert!(Cli::try_parse_from(args).is_err(), "{args:?}");
    }
}

#[test]
fn upgrade_package_arguments_parse_before_flags() {
    let cli = Cli::try_parse_from(["lpm", "upgrade", "zod", "react", "--dry-run", "-y"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Upgrade(lifecycle::UpgradeArgs {
            packages,
            dry_run,
            yes,
            ..
        }) => {
            assert_eq!(packages, vec!["zod".to_string(), "react".to_string()]);
            assert!(dry_run);
            assert!(yes);
        }
        _ => panic!("expected Upgrade command"),
    }
}

#[test]
fn upgrade_interactive_flag_conflicts_with_yes_and_major() {
    for other in ["-y", "--major"] {
        let error = match Cli::try_parse_from(["lpm", "upgrade", "-i", other]) {
            Ok(_) => panic!("`lpm upgrade -i {other}` must be rejected"),
            Err(error) => error,
        };

        assert_eq!(
            error.kind(),
            clap::error::ErrorKind::ArgumentConflict,
            "lpm upgrade -i {other}"
        );
    }
}

#[test]
fn add_rejects_removed_pm_flag() {
    let error = match Cli::try_parse_from(["lpm", "add", "@lpm.dev/acme.button", "--pm", "npm"]) {
        Ok(_) => panic!("`--pm` must be rejected"),
        Err(error) => error,
    };
    assert_eq!(error.kind(), clap::error::ErrorKind::UnknownArgument);
}

#[test]
fn add_accepts_shadcn_from_and_allow_registry_env_flags() {
    let cli = Cli::try_parse_from([
        "lpm",
        "add",
        "--shadcn",
        "--allow-registry-env",
        "ui.acme.com:ACME_TOKEN",
        "button",
        "dialog",
    ])
    .unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Add(args) => {
            assert!(args.shadcn);
            assert_eq!(args.from, crate::commands::add::AddSourceOrigin::Auto);
            assert_eq!(args.allow_registry_env, vec!["ui.acme.com:ACME_TOKEN"]);
            assert_eq!(args.packages, vec!["button", "dialog"]);
        }
        _ => panic!("expected Add command"),
    }

    let conflict = Cli::try_parse_from(["lpm", "add", "--shadcn", "--from", "npm", "button"]);
    assert!(conflict.is_err());
}

#[test]
fn add_accepts_multiple_package_targets_in_order() {
    let cli = Cli::try_parse_from([
        "lpm",
        "add",
        "@lpm.dev/acme.button",
        "@lpm.dev/acme.card",
        "react",
    ])
    .unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Add(args) => {
            assert_eq!(
                args.packages,
                vec![
                    "@lpm.dev/acme.button".to_string(),
                    "@lpm.dev/acme.card".to_string(),
                    "react".to_string(),
                ]
            );
        }
        _ => panic!("expected Add command"),
    }
}

#[test]
fn licenses_policy_flags_parse() {
    let cli = Cli::try_parse_from([
        "lpm",
        "licenses",
        "--fail-on",
        "copyleft,missing",
        "--deny",
        "GPL-3.0",
    ])
    .unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Licenses(security::LicensesArgs {
            fail_on,
            deny,
            query,
        }) => {
            assert!(query.is_none());
            assert_eq!(
                fail_on,
                vec![
                    commands::licenses::LicenseFailOn::Copyleft,
                    commands::licenses::LicenseFailOn::Missing,
                ]
            );
            assert_eq!(deny, vec!["GPL-3.0".to_string()]);
        }
        _ => panic!("expected Licenses command"),
    }
}

#[test]
fn completions_subcommand_parses_for_every_supported_shell() {
    // `lpm completions <shell>` emits a clap-generated completion
    // script. Every shell `clap_complete::Shell` accepts must parse
    // into the `Completions` variant.
    for shell in ["bash", "zsh", "fish", "powershell", "elvish"] {
        let cli = Cli::try_parse_from(["lpm", "completions", shell])
            .unwrap_or_else(|e| panic!("`lpm completions {shell}` failed to parse: {e}"));
        match cli.command.expect("test parse missing subcommand") {
            Commands::Completions(build::CompletionsArgs { .. }) => {}
            _ => panic!("expected Completions command for shell '{shell}'"),
        }
    }
}

// ── Dev command flag parsing ──

#[test]
fn dev_dashboard_flag_parses() {
    let cli = Cli::try_parse_from(["lpm", "dev", "--dashboard"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Dev(boxed) => {
            let build::DevArgs { dashboard, .. } = *boxed;

            assert!(dashboard);
        }
        _ => panic!("expected Dev command"),
    }
}

#[test]
fn dev_quiet_flag_parses() {
    let cli = Cli::try_parse_from(["lpm", "dev", "-q"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Dev(boxed) => {
            let build::DevArgs { quiet, .. } = *boxed;

            assert!(quiet);
        }
        _ => panic!("expected Dev command"),
    }
}

#[test]
fn dev_quiet_long_flag_parses() {
    let cli = Cli::try_parse_from(["lpm", "dev", "--quiet"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Dev(boxed) => {
            let build::DevArgs { quiet, .. } = *boxed;

            assert!(quiet);
        }
        _ => panic!("expected Dev command"),
    }
}

#[test]
fn dev_dashboard_and_tunnel_flags_parse() {
    let cli = Cli::try_parse_from(["lpm", "dev", "--dashboard", "--tunnel"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Dev(boxed) => {
            let build::DevArgs {
                dashboard, tunnel, ..
            } = *boxed;

            assert!(dashboard);
            assert!(tunnel);
        }
        _ => panic!("expected Dev command"),
    }
}

#[test]
fn dev_defaults_dashboard_false() {
    let cli = Cli::try_parse_from(["lpm", "dev"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Dev(boxed) => {
            let build::DevArgs {
                dashboard, quiet, ..
            } = *boxed;

            assert!(!dashboard);
            assert!(!quiet);
        }
        _ => panic!("expected Dev command"),
    }
}

#[test]
fn dev_no_dashboard_flag_parses() {
    let cli = Cli::try_parse_from(["lpm", "dev", "--no-dashboard"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Dev(boxed) => {
            let build::DevArgs {
                dashboard,
                no_dashboard,
                ..
            } = *boxed;

            assert!(!dashboard);
            assert!(no_dashboard);
        }
        _ => panic!("expected Dev command"),
    }
}

#[test]
fn dev_dashboard_and_no_dashboard_conflict() {
    // --dashboard and --no-dashboard should conflict
    let result = Cli::try_parse_from(["lpm", "dev", "--dashboard", "--no-dashboard"]);
    assert!(
        result.is_err(),
        "--dashboard and --no-dashboard should conflict"
    );
}

#[test]
fn dev_no_https_flag_parses() {
    let cli = Cli::try_parse_from(["lpm", "dev", "--https", "--no-https"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Dev(boxed) => {
            let build::DevArgs {
                https, no_https, ..
            } = *boxed;

            assert!(https);
            assert!(no_https);
            // Effective value: https && !no_https = false
        }
        _ => panic!("expected Dev command"),
    }
}

#[test]
fn dev_no_tunnel_flag_parses() {
    let cli = Cli::try_parse_from(["lpm", "dev", "--tunnel", "--no-tunnel"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Dev(boxed) => {
            let build::DevArgs {
                tunnel, no_tunnel, ..
            } = *boxed;

            assert!(tunnel);
            assert!(no_tunnel);
        }
        _ => panic!("expected Dev command"),
    }
}

#[test]
fn dev_tunnel_auth_flag_parses() {
    let cli = Cli::try_parse_from(["lpm", "dev", "--tunnel", "--tunnel-auth"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Dev(boxed) => {
            let build::DevArgs {
                tunnel,
                tunnel_auth,
                ..
            } = *boxed;

            assert!(tunnel);
            assert!(tunnel_auth);
        }
        _ => panic!("expected Dev command"),
    }
}

#[test]
fn dev_tunnel_auth_defaults_false() {
    let cli = Cli::try_parse_from(["lpm", "dev"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Dev(boxed) => {
            let build::DevArgs { tunnel_auth, .. } = *boxed;

            assert!(!tunnel_auth);
        }
        _ => panic!("expected Dev command"),
    }
}

#[test]
fn dev_options_after_service_name_parse_as_dev_flags_and_global_json() {
    let cli = Cli::try_parse_from([
        "lpm",
        "dev",
        "web",
        "--no-open",
        "--port",
        "42822",
        "--json",
    ])
    .unwrap();
    assert!(
        cli.json,
        "--json after a service name must still enable JSON output"
    );
    match cli.command.expect("test parse missing subcommand") {
        Commands::Dev(boxed) => {
            let build::DevArgs {
                no_open,
                port,
                args,
                ..
            } = *boxed;
            assert!(no_open, "--no-open after a service name must be parsed");
            assert_eq!(port, Some(42822));
            assert_eq!(args, vec!["web"]);
        }
        _ => panic!("expected Dev command"),
    }
}

#[test]
fn tunnel_tunnel_auth_flag_parses() {
    let cli = Cli::try_parse_from(["lpm", "tunnel", "start", "--tunnel-auth"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Tunnel(boxed) => {
            let network::TunnelArgs { tunnel_auth, .. } = *boxed;

            assert!(tunnel_auth);
        }
        _ => panic!("expected Tunnel command"),
    }
}

#[test]
fn tunnel_without_a_port_requests_active_dev_endpoint_discovery() {
    let cli = Cli::try_parse_from(["lpm", "tunnel"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Tunnel(boxed) => {
            let network::TunnelArgs { action, .. } = *boxed;

            assert_eq!(action, "start");
        }
        _ => panic!("expected Tunnel command"),
    }
}

#[test]
fn dev_and_inspector_explicit_ports_reject_zero() {
    assert!(Cli::try_parse_from(["lpm", "dev", "--port", "0"]).is_err());
    assert!(Cli::try_parse_from(["lpm", "dev", "--inspect-port", "0"]).is_err());
    assert!(Cli::try_parse_from(["lpm", "tunnel", "--inspect-port", "0"]).is_err());
}

#[test]
fn tunnel_inspect_port_default_is_none() {
    // No `--inspect-port` → `None` → call site auto-picks via bind(0).
    // Distinguishing "user didn't pass" from "user passed 4400" is the
    // contract this test protects.
    let cli = Cli::try_parse_from(["lpm", "tunnel", "3000"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Tunnel(boxed) => {
            let network::TunnelArgs { inspect_port, .. } = *boxed;

            assert_eq!(inspect_port, None);
        }
        _ => panic!("expected Tunnel command"),
    }
}

#[test]
fn tunnel_inspect_port_explicit_is_some() {
    let cli = Cli::try_parse_from(["lpm", "tunnel", "3000", "--inspect-port", "4500"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Tunnel(boxed) => {
            let network::TunnelArgs { inspect_port, .. } = *boxed;

            assert_eq!(inspect_port, Some(4500));
        }
        _ => panic!("expected Tunnel command"),
    }
}

#[test]
fn tunnel_local_action_flags_parse_without_a_double_dash_separator() {
    let cli = Cli::try_parse_from([
        "lpm", "tunnel", "inspect", "--last", "10", "--filter", "stripe", "--status", "4xx",
    ])
    .unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Tunnel(boxed) => {
            let network::TunnelArgs {
                domain,
                args,
                last,
                filter,
                status,
                ..
            } = *boxed;

            assert!(domain.is_none());
            assert!(args.is_empty());
            assert_eq!(last.as_deref(), Some("10"));
            assert_eq!(filter.as_deref(), Some("stripe"));
            assert_eq!(status.as_deref(), Some("4xx"));
        }
        _ => panic!("expected Tunnel command"),
    }
}

#[test]
fn tunnel_replay_last_parses_without_a_value() {
    let cli = Cli::try_parse_from(["lpm", "tunnel", "replay", "--last", "--port", "4000"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Tunnel(boxed) => {
            let network::TunnelArgs {
                last, replay_port, ..
            } = *boxed;

            assert_eq!(last.as_deref(), Some("latest"));
            assert_eq!(replay_port, Some(4000));
        }
        _ => panic!("expected Tunnel command"),
    }
}

#[test]
fn tunnel_unknown_direct_flag_is_rejected_by_clap() {
    assert!(Cli::try_parse_from(["lpm", "tunnel", "inspect", "--not-a-real-flag"]).is_err());
}

#[test]
fn dev_inspect_port_default_is_none() {
    let cli = Cli::try_parse_from(["lpm", "dev"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Dev(boxed) => {
            let build::DevArgs {
                inspect_port,
                no_inspect,
                ..
            } = *boxed;

            assert_eq!(inspect_port, None);
            assert!(!no_inspect);
        }
        _ => panic!("expected Dev command"),
    }
}

#[test]
fn dev_inspect_flags_parse() {
    let cli = Cli::try_parse_from([
        "lpm",
        "dev",
        "--tunnel",
        "--inspect-port",
        "4500",
        "--no-inspect",
    ])
    .unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Dev(boxed) => {
            let build::DevArgs {
                inspect_port,
                no_inspect,
                ..
            } = *boxed;

            assert_eq!(inspect_port, Some(4500));
            assert!(no_inspect);
        }
        _ => panic!("expected Dev command"),
    }
}

#[test]
fn run_affected_with_base_parses() {
    let cli =
        Cli::try_parse_from(["lpm", "run", "build", "--affected", "--base", "develop"]).unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Run(boxed) => {
            let network::RunArgs {
                scripts,
                affected,
                base,
                ..
            } = *boxed;

            assert_eq!(scripts, vec!["build"]);
            assert!(affected);
            assert_eq!(base, "develop");
        }
        _ => panic!("expected Run command"),
    }
}

#[test]
fn env_global_json_before_command_sets_global_json_flag() {
    let cli = Cli::try_parse_from(["lpm", "--json", "env", "oidc", "list"]).unwrap();

    assert!(
        cli.json,
        "expected global --json to be parsed before env command"
    );

    match cli.command.expect("test parse missing subcommand") {
        Commands::Env(network::EnvArgs { extra }) => {
            assert_eq!(extra, vec!["oidc", "list"]);
        }
        _ => panic!("expected Env command"),
    }
}

#[test]
fn env_trailing_json_is_captured_as_raw_extra_arg() {
    let cli = Cli::try_parse_from(["lpm", "env", "oidc", "list", "--json"]).unwrap();

    assert!(
        !cli.json,
        "trailing --json after env should not be parsed as the global flag"
    );

    match cli.command.expect("test parse missing subcommand") {
        Commands::Env(network::EnvArgs { extra }) => {
            assert_eq!(extra, vec!["oidc", "list", "--json"]);
        }
        _ => panic!("expected Env command"),
    }
}

// ── install -g collision-resolution flags ───────────

#[test]
fn install_global_replace_bin_flag_collects_to_vec() {
    let cli = Cli::try_parse_from([
        "lpm",
        "install",
        "-g",
        "foo",
        "--replace-bin",
        "serve",
        "--replace-bin",
        "lint",
    ])
    .unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Install(boxed) => {
            let lifecycle::InstallArgs {
                global,
                replace_bin,
                alias,
                ..
            } = *boxed;

            assert!(global);
            assert_eq!(replace_bin, vec!["serve".to_string(), "lint".to_string()]);
            assert!(alias.is_empty());
        }
        _ => panic!("expected Install command"),
    }
}

#[test]
fn install_global_alias_flag_accepts_comma_and_repeated_forms() {
    let cli = Cli::try_parse_from([
        "lpm",
        "install",
        "-g",
        "foo",
        "--alias",
        "serve=foo-serve,lint=foo-lint",
        "--alias",
        "test=foo-test",
    ])
    .unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Install(boxed) => {
            let lifecycle::InstallArgs {
                global,
                alias,
                replace_bin,
                ..
            } = *boxed;

            assert!(global);
            assert!(replace_bin.is_empty());
            assert_eq!(
                alias,
                vec![
                    "serve=foo-serve,lint=foo-lint".to_string(),
                    "test=foo-test".to_string()
                ]
            );
        }
        _ => panic!("expected Install command"),
    }
}

#[test]
fn install_global_collision_flags_coexist_with_g_short_flag() {
    let cli = Cli::try_parse_from([
        "lpm",
        "install",
        "-g",
        "foo",
        "--replace-bin",
        "serve",
        "--alias",
        "lint=foo-lint",
    ])
    .unwrap();
    match cli.command.expect("test parse missing subcommand") {
        Commands::Install(boxed) => {
            let lifecycle::InstallArgs {
                global,
                replace_bin,
                alias,
                ..
            } = *boxed;

            assert!(global);
            assert_eq!(replace_bin, vec!["serve".to_string()]);
            assert_eq!(alias, vec!["lint=foo-lint".to_string()]);
        }
        _ => panic!("expected Install command"),
    }
}

#[test]
fn commands_enum_stays_compact_via_boxed_large_variants() {
    let size = std::mem::size_of::<Commands>();
    assert!(
        size <= 160,
        "Commands enum grew to {size} bytes; box newly large subcommand arg structs"
    );
}

#[test]
fn deferred_subcommands_materialize_for_help_and_build() {
    use clap::CommandFactory;

    let help = subcommand_long_help("install");
    assert!(
        help.contains("--frozen-lockfile"),
        "deferred install subcommand must materialize flags for help: {help}"
    );

    let mut root = Cli::command();
    root.build();
    let install = root
        .find_subcommand("install")
        .expect("install subcommand must exist after build");
    assert!(
        install
            .get_arguments()
            .any(|arg| arg.get_long() == Some("frozen-lockfile")),
        "Command::build() must materialize deferred subcommand arguments for completions"
    );
    Cli::command().debug_assert();
}

fn parse_error_kind(argv: &[&str]) -> clap::error::ErrorKind {
    Cli::try_parse_from(argv)
        .err()
        .unwrap_or_else(|| panic!("`{}` must not parse", argv.join(" ")))
        .kind()
}

#[test]
fn install_global_rejects_every_project_scoped_or_unsupported_flag_while_parsing() {
    for flag in [
        &["-r"][..],
        &["-D"],
        &["--omit", "dev"],
        &["--prod"],
        &["--production"],
        &["--offline"],
        &["--frozen-lockfile"],
        &["--no-frozen-lockfile"],
        &["--force"],
        &["--skills"],
        &["--timing"],
        &["--audit-after-install"],
        &["--no-audit-after-install"],
        &["--workspace-concurrency", "2"],
        &["--filter", "web"],
        &["--filter-prod", "web"],
        &["--changed-files-ignore-pattern", "*.md"],
        &["--test-pattern", "*.test.ts"],
        &["-w"],
        &["--fail-if-no-match"],
        &["-y"],
        &["--catalog"],
    ] {
        let mut argv = vec!["lpm", "install", "-g", "eslint"];
        argv.extend_from_slice(flag);
        assert_eq!(
            parse_error_kind(&argv),
            clap::error::ErrorKind::ArgumentConflict,
            "{}",
            argv.join(" ")
        );
    }
}

#[test]
fn install_global_keeps_accepting_the_flags_it_forwards() {
    for flag in [
        &["--allow-new"][..],
        &["--min-release-age", "3d"],
        &["--ignore-provenance-drift", "eslint"],
        &["--unverified-provenance-all"],
        &["--policy", "triage"],
        &["--strict-integrity"],
        &["--exact"],
        &["--replace-bin", "eslint"],
        &["--alias", "eslint=lint"],
    ] {
        let mut argv = vec!["lpm", "install", "-g", "eslint"];
        argv.extend_from_slice(flag);
        Cli::try_parse_from(&argv)
            .unwrap_or_else(|error| panic!("`{}` must parse: {error}", argv.join(" ")));
    }
}

#[test]
fn uninstall_and_resolve_require_a_package_while_parsing() {
    for argv in [&["lpm", "uninstall"][..], &["lpm", "resolve"]] {
        assert_eq!(
            parse_error_kind(argv),
            clap::error::ErrorKind::MissingRequiredArgument,
            "{}",
            argv.join(" ")
        );
    }
}

#[test]
fn install_and_uninstall_global_require_a_package_spec_while_parsing() {
    for argv in [&["lpm", "install", "-g"][..], &["lpm", "uninstall", "-g"]] {
        assert_eq!(
            parse_error_kind(argv),
            clap::error::ErrorKind::MissingRequiredArgument,
            "{}",
            argv.join(" ")
        );
    }
}

#[test]
fn uninstall_global_rejects_every_project_scoped_flag_while_parsing() {
    for flag in [
        &["--filter", "web"][..],
        &["--filter-prod", "web"],
        &["--changed-files-ignore-pattern", "*.md"],
        &["--test-pattern", "*.test.ts"],
        &["-w"],
        &["--fail-if-no-match"],
        &["-y"],
    ] {
        let mut argv = vec!["lpm", "uninstall", "-g", "eslint"];
        argv.extend_from_slice(flag);
        assert_eq!(
            parse_error_kind(&argv),
            clap::error::ErrorKind::ArgumentConflict,
            "{}",
            argv.join(" ")
        );
    }
}

#[test]
fn project_install_rejects_flags_that_need_global_or_no_package_specs_while_parsing() {
    for (argv, kind) in [
        (
            &["lpm", "install", "--replace-bin", "serve"][..],
            clap::error::ErrorKind::MissingRequiredArgument,
        ),
        (
            &["lpm", "install", "--alias", "serve=foo-serve"],
            clap::error::ErrorKind::MissingRequiredArgument,
        ),
        (
            &["lpm", "install", "--offline", "react"],
            clap::error::ErrorKind::ArgumentConflict,
        ),
        (
            &["lpm", "install", "--frozen-lockfile", "react"],
            clap::error::ErrorKind::ArgumentConflict,
        ),
        (
            &["lpm", "install", "-r", "react"],
            clap::error::ErrorKind::ArgumentConflict,
        ),
        (
            &["lpm", "install", "--catalog"],
            clap::error::ErrorKind::MissingRequiredArgument,
        ),
        (
            &["lpm", "install", "-D", "--prod", "react"],
            clap::error::ErrorKind::ArgumentConflict,
        ),
        (
            &["lpm", "install", "-D", "--production", "react"],
            clap::error::ErrorKind::ArgumentConflict,
        ),
    ] {
        assert_eq!(parse_error_kind(argv), kind, "{}", argv.join(" "));
    }
}

#[test]
fn install_global_alias_values_are_checked_one_by_one_while_parsing() {
    for alias in ["serve", "serve=", "=foo", "serve=serve", "serve=a,serve=b"] {
        let argv = ["lpm", "install", "-g", "foo", "--alias", alias];
        assert_eq!(
            parse_error_kind(&argv),
            clap::error::ErrorKind::ValueValidation,
            "{}",
            argv.join(" ")
        );
    }
}

#[test]
fn an_unknown_script_policy_is_rejected_while_parsing() {
    for argv in [
        &["lpm", "install", "--policy", "sometimes"][..],
        &["lpm", "install", "-g", "eslint", "--policy", "sometimes"],
        &["lpm", "rebuild", "--policy", "sometimes"],
        &["lpm", "ci", "--policy", "sometimes"],
    ] {
        assert_eq!(
            parse_error_kind(argv),
            clap::error::ErrorKind::ValueValidation,
            "{}",
            argv.join(" ")
        );
    }
}

#[test]
fn run_workspace_concurrency_requires_a_workspace_selector_while_parsing() {
    assert_eq!(
        parse_error_kind(&["lpm", "run", "build", "--workspace-concurrency", "2"]),
        clap::error::ErrorKind::MissingRequiredArgument
    );
    for selector in [
        &["--all"][..],
        &["--filter", "web"],
        &["--filter-prod", "web"],
        &["--affected"],
    ] {
        let mut argv = vec!["lpm", "run", "build", "--workspace-concurrency", "2"];
        argv.extend_from_slice(selector);
        Cli::try_parse_from(&argv)
            .unwrap_or_else(|error| panic!("`{}` must parse: {error}", argv.join(" ")));
    }
}

#[test]
fn run_watch_rejects_workspace_selectors_while_parsing() {
    for selector in [
        &["--all"][..],
        &["--filter", "web"],
        &["--filter-prod", "web"],
        &["--affected"],
    ] {
        let mut argv = vec!["lpm", "run", "dev", "--watch"];
        argv.extend_from_slice(selector);
        assert_eq!(
            parse_error_kind(&argv),
            clap::error::ErrorKind::ArgumentConflict,
            "{}",
            argv.join(" ")
        );
    }
}

#[test]
fn exec_rejects_an_empty_or_path_like_binary_while_parsing() {
    for binary in ["", "  ", "scripts/seed.ts", "./tool", "..\\tool"] {
        let argv = ["lpm", "exec", binary];
        assert_eq!(
            parse_error_kind(&argv),
            clap::error::ErrorKind::ValueValidation,
            "{binary:?}"
        );
    }
}

#[test]
fn create_resolves_the_initializer_package_while_parsing() {
    let cli = Cli::try_parse_from(["lpm", "create", "@scope/app@next"]).unwrap();
    let Some(Commands::Create(network::CreateArgs { package, .. })) = cli.command else {
        panic!("expected create command");
    };
    assert_eq!(package, "@scope/create-app@next");

    for invalid in ["@", "@/app", "vite@", "a b"] {
        assert_eq!(
            parse_error_kind(&["lpm", "create", invalid]),
            clap::error::ErrorKind::ValueValidation,
            "{invalid:?}"
        );
    }
}

#[test]
fn setup_ci_requires_a_target_while_parsing() {
    assert_eq!(
        parse_error_kind(&["lpm", "setup", "ci"]),
        clap::error::ErrorKind::MissingRequiredArgument
    );
}

#[test]
fn only_publishing_signing_in_and_explicit_exchanges_skip_the_ci_read_exchange() {
    for (argv, may_exchange) in [
        (&["lpm", "install"][..], true),
        (&["lpm", "ci"][..], true),
        (&["lpm", "add", "@lpm.dev/acme.pkg"][..], true),
        (&["lpm", "deploy", "--filter", "app", "out"][..], true),
        (&["lpm", "migrate"][..], true),
        (&["lpm", "dlx", "@lpm.dev/acme.tool"][..], true),
        (&["lpm", "create", "@lpm.dev/acme.template"][..], true),
        (&["lpm", "audit"][..], true),
        (&["lpm", "info", "@lpm.dev/acme.pkg"][..], true),
        (&["lpm", "dev"][..], true),
        (&["lpm", "doctor", "--fix"][..], true),
        (&["lpm", "install", "-g", "@lpm.dev/acme.tool"][..], true),
        (
            &["lpm", "deprecate", "@lpm.dev/acme.pkg@1.0.0", "old"][..],
            false,
        ),
        (
            &["lpm", "undeprecate", "@lpm.dev/acme.pkg@1.0.0"][..],
            false,
        ),
        (&["lpm", "release", "plan"][..], false),
        (&["lpm", "token-rotate"][..], false),
        (&["lpm", "publish"][..], false),
        (&["lpm", "unpublish", "@lpm.dev/acme.pkg@1.0.0"][..], false),
        (&["lpm", "version", "patch"][..], false),
        (&["lpm", "env", "pull", "--oidc"][..], false),
        (&["lpm", "setup", "ci", "npmrc", "--oidc"][..], false),
        (&["lpm", "login"][..], false),
        (&["lpm", "logout"][..], false),
    ] {
        let cli = Cli::try_parse_from(argv)
            .unwrap_or_else(|error| panic!("{argv:?} must parse: {error}"));
        let command = cli.command.expect("a command");
        assert_eq!(
            crate::cli::helpers::command_may_exchange_for_reads(&command),
            may_exchange,
            "{argv:?}"
        );
    }
}

#[test]
fn query_check_flag_parses_all_or_single_named_check_and_rejects_conflicting_flags() {
    let all = Cli::try_parse_from(["lpm", "query", "--check"]).unwrap();
    match all.command.unwrap() {
        Commands::Query(security::QueryArgs {
            selector,
            count,
            check,
            from_lockfile,
            against,
            ..
        }) => {
            assert!(selector.is_none());
            assert!(!count);
            assert_eq!(check.as_deref(), Some(""));
            assert!(!from_lockfile);
            assert!(against.is_none());
        }
        _ => panic!("expected Query command"),
    }

    let one = Cli::try_parse_from([
        "lpm",
        "query",
        "--check",
        "no-eval-in-prod",
        "--from-lockfile",
        "--against",
        "main",
    ])
    .unwrap();
    match one.command.unwrap() {
        Commands::Query(security::QueryArgs {
            check,
            from_lockfile,
            against,
            ..
        }) => {
            assert_eq!(check.as_deref(), Some("no-eval-in-prod"));
            assert!(from_lockfile);
            assert_eq!(against.as_deref(), Some("main"));
        }
        _ => panic!("expected Query command"),
    }

    for conflicting in [
        &["lpm", "query", "--check", "--count"][..],
        &["lpm", "query", "--check", "--expect", "0"][..],
        &["lpm", "query", "--check", "--explain"][..],
        &["lpm", "query", "--check", "--format", "count"][..],
    ] {
        assert!(
            Cli::try_parse_from(conflicting).is_err(),
            "{conflicting:?} must be rejected"
        );
    }
}

#[test]
fn cross_command_query_flag_parses_and_enforces_conflicts() {
    for valid in [
        &["lpm", "graph", "--query", ":prod"][..],
        &[
            "lpm",
            "licenses",
            "--query",
            ":prod",
            "--fail-on",
            "copyleft",
        ][..],
        &["lpm", "sbom", "--query", ":prod"][..],
        &["lpm", "audit", "--query", ":prod"][..],
        &[
            "lpm",
            "rebuild",
            "--query",
            ":scripts:not(:built)",
            "--dry-run",
        ][..],
        &["lpm", "approve-scripts", "--query", ":prod", "--list"][..],
        &[
            "lpm",
            "approve-scripts",
            "--query",
            ":prod",
            "--yes",
            "--dry-run",
        ][..],
    ] {
        assert!(
            Cli::try_parse_from(valid).is_ok(),
            "{valid:?} must parse cleanly"
        );
    }

    for invalid in [
        &["lpm", "audit", "--query", ":prod", "--secrets"][..],
        &["lpm", "audit", "--query", ":prod", "--fix"][..],
        &["lpm", "rebuild", "--query", ":prod", "--all"][..],
        &["lpm", "rebuild", "--query", ":prod", "lodash"][..],
        &["lpm", "approve-scripts", "--query", ":prod", "lodash"][..],
        &["lpm", "approve-scripts", "--query", ":prod", "--global"][..],
    ] {
        assert!(
            Cli::try_parse_from(invalid).is_err(),
            "{invalid:?} must be rejected"
        );
    }
}

#[test]
fn prefer_offline_flags_parse_and_conflict_with_offline_refresh_and_negation() {
    for valid in [
        &["lpm", "install", "--prefer-offline"][..],
        &["lpm", "install", "--no-prefer-offline"][..],
        &["lpm", "ci", "--prefer-offline"][..],
        &["lpm", "ci", "--no-prefer-offline"][..],
        &["lpm", "upgrade", "--prefer-offline"][..],
        &["lpm", "upgrade", "--no-prefer-offline"][..],
        &["lpm", "resolve", "lodash@^4.0.0", "--prefer-offline"][..],
        &["lpm", "resolve", "lodash@^4.0.0", "--no-prefer-offline"][..],
        &["lpm", "dlx", "--prefer-offline", "cowsay"][..],
        &["lpm", "dlx", "--no-prefer-offline", "cowsay"][..],
        &["lpm", "create", "--prefer-offline", "vite"][..],
        &["lpm", "create", "--no-prefer-offline", "vite"][..],
    ] {
        assert!(
            Cli::try_parse_from(valid).is_ok(),
            "{valid:?} must parse cleanly"
        );
    }

    for invalid in [
        &["lpm", "install", "--prefer-offline", "--offline"][..],
        &["lpm", "install", "--prefer-offline", "--no-prefer-offline"][..],
        &["lpm", "ci", "--prefer-offline", "--offline"][..],
        &["lpm", "ci", "--prefer-offline", "--no-prefer-offline"][..],
        &["lpm", "upgrade", "--prefer-offline", "--no-prefer-offline"][..],
        &[
            "lpm",
            "resolve",
            "lodash@^4.0.0",
            "--prefer-offline",
            "--no-prefer-offline",
        ][..],
        &["lpm", "dlx", "--prefer-offline", "--refresh", "cowsay"][..],
        &[
            "lpm",
            "dlx",
            "--prefer-offline",
            "--no-prefer-offline",
            "cowsay",
        ][..],
        &["lpm", "create", "--prefer-offline", "--refresh", "vite"][..],
        &[
            "lpm",
            "create",
            "--prefer-offline",
            "--no-prefer-offline",
            "vite",
        ][..],
    ] {
        assert!(
            Cli::try_parse_from(invalid).is_err(),
            "{invalid:?} must be rejected"
        );
    }
}

#[test]
fn before_flag_parses_on_install_ci_upgrade_and_resolve() {
    let parsed = Cli::try_parse_from(["lpm", "install", "--before", "2026-01-01"]).unwrap();
    let Some(Commands::Install(args)) = parsed.command else {
        panic!("expected install");
    };
    assert_eq!(args.before.as_deref(), Some("2026-01-01"));

    let parsed = Cli::try_parse_from(["lpm", "ci", "--before=2026-01-01T12:00:00Z"]).unwrap();
    let Some(Commands::Ci(args)) = parsed.command else {
        panic!("expected ci");
    };
    assert_eq!(args.before.as_deref(), Some("2026-01-01T12:00:00Z"));

    let parsed = Cli::try_parse_from(["lpm", "upgrade", "--before", "2026-01-01"]).unwrap();
    let Some(Commands::Upgrade(args)) = parsed.command else {
        panic!("expected upgrade");
    };
    assert_eq!(args.before.as_deref(), Some("2026-01-01"));

    let parsed =
        Cli::try_parse_from(["lpm", "resolve", "lodash@^4.0.0", "--before", "2026-01-01"]).unwrap();
    let Some(Commands::Resolve(args)) = parsed.command else {
        panic!("expected resolve");
    };
    assert_eq!(args.before.as_deref(), Some("2026-01-01"));
}

#[test]
fn self_update_channel_argument_parses() {
    for (argument, expected) in [
        ("stable", crate::release_channel::ReleaseChannel::Stable),
        ("nightly", crate::release_channel::ReleaseChannel::Nightly),
    ] {
        let cli = Cli::try_parse_from(["lpm", "self-update", "--channel", argument]).unwrap();
        let Some(Commands::SelfUpdate(args)) = cli.command else {
            panic!("expected self-update command")
        };
        assert_eq!(args.channel, Some(expected));
    }
}

#[test]
fn internal_update_check_hidden_subcommand_parses() {
    let cli = Cli::try_parse_from(["lpm", "internal-update-check"]);
    assert!(
        cli.is_ok(),
        "internal-update-check must parse: {:?}",
        cli.err()
    );
    assert!(
        matches!(cli.unwrap().command, Some(Commands::InternalUpdateCheck)),
        "expected InternalUpdateCheck variant"
    );
}

#[test]
fn internal_update_check_hidden_subcommand_not_in_help() {
    use clap::CommandFactory;
    let mut buf = Vec::new();
    Cli::command().write_help(&mut buf).unwrap();
    let help = String::from_utf8(buf).unwrap();
    assert!(
        !help.contains("internal-update-check"),
        "hidden subcommand must not appear in --help output"
    );
}

#[test]
fn install_force_flag_is_accepted_alone_and_with_offline_and_allow_new() {
    let alone = Cli::try_parse_from(["lpm", "install", "--force"]);
    assert!(
        alone.is_ok(),
        "lpm install --force should parse: {:?}",
        alone.err()
    );

    let combined = Cli::try_parse_from(["lpm", "install", "--force", "--offline", "--allow-new"]);
    assert!(
        combined.is_ok(),
        "lpm install --force --offline --allow-new should parse: {:?}",
        combined.err()
    );
}

#[cfg(windows)]
#[test]
fn internal_cert_store_args_round_trip_through_cli_parsing() {
    use lpm_cert::trust::WindowsRootStoreChange;
    use lpm_cli_infra::cert::{CertStoreRequest, cert_store_request, internal_cert_store_args};

    let dir = tempfile::tempdir().unwrap();
    let staged = dir.path().join("O'Brien & Co").join(".lpm-verified ca 1");
    std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
    let (ca, _) = lpm_cert::ca::generate_ca_with_options(Default::default()).unwrap();
    std::fs::write(&staged, &ca).unwrap();
    let der = {
        use base64::Engine as _;
        let body: String = ca
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        base64::engine::general_purpose::STANDARD
            .decode(body)
            .unwrap()
    };

    for (change, expected) in [
        (
            WindowsRootStoreChange::Add {
                path: staged,
                sha256: "AB".repeat(32),
            },
            CertStoreRequest::Add {
                der,
                sha256: "AB".repeat(32),
            },
        ),
        (
            WindowsRootStoreChange::Remove {
                sha1: "cd".repeat(20),
            },
            CertStoreRequest::Remove {
                sha1: "cd".repeat(20),
            },
        ),
    ] {
        let args = internal_cert_store_args(&change).unwrap();
        let argv = std::iter::once("lpm".to_string()).chain(args);
        let cli = Cli::try_parse_from(argv).unwrap();
        let Some(Commands::InternalCertStore(parsed_args)) = cli.command else {
            panic!("expected InternalCertStore command");
        };
        let parsed = cert_store_request(
            parsed_args.action,
            parsed_args.certificate.as_deref(),
            parsed_args.sha256.as_deref(),
            parsed_args.sha1.as_deref(),
        )
        .unwrap();
        assert_eq!(parsed, expected);
    }
}

#[test]
fn outdated_accepts_repeatable_allow_registry_env_only_with_sources() {
    assert!(
        Cli::try_parse_from([
            "lpm",
            "outdated",
            "--allow-registry-env",
            "ui.acme.com:ACME_TOKEN",
        ])
        .is_err(),
        "--allow-registry-env on outdated must require --sources"
    );

    let cli = Cli::try_parse_from([
        "lpm",
        "outdated",
        "--sources",
        "--allow-registry-env",
        "ui.acme.com:ACME_TOKEN",
        "--allow-registry-env",
        "ui.beta.com:BETA_TOKEN",
    ])
    .expect("outdated --sources --allow-registry-env must parse");
    assert!(matches!(cli.command, Some(Commands::Outdated(_))));
}

#[test]
fn info_and_search_accept_cwd_flag() {
    let info_cli = Cli::try_parse_from(["lpm", "info", "react", "--cwd", "/tmp/project"])
        .expect("info --cwd must parse");
    assert!(matches!(info_cli.command, Some(Commands::Info(_))));

    let search_cli = Cli::try_parse_from(["lpm", "search", "react", "--cwd", "/tmp/project"])
        .expect("search --cwd must parse");
    assert!(matches!(search_cli.command, Some(Commands::Search(_))));
}
