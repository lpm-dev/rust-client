use lpm_cli_approval::elevation::ElevationError;
use lpm_cli_ui::install_ui;
use lpm_common::color::Painted;
use lpm_common::{LpmError, UsageKind};
use std::io::IsTerminal;
use std::path::Path;

/// The parser limits `action` to `clean`.
pub fn run(action: &str, json_output: bool, yes: bool) -> Result<(), LpmError> {
    match action {
        "clean" => run_clean(json_output, yes),
        _ => Err(LpmError::Internal(format!(
            "unknown hosts action '{action}'. Available: clean"
        ))),
    }
}

/// What the privileged hosts-file helper was asked to do.
#[derive(Debug, PartialEq, Eq)]
enum InternalHostsAction<'a> {
    Upsert {
        block_id: &'a str,
        hosts: &'a [String],
    },
    Remove {
        block_id: &'a str,
    },
    Clean {
        expected_blocks: usize,
    },
}

/// The parser has already checked each block id and host, and limited
/// `action` to `upsert`, `remove` and `clean`.
fn internal_hosts_action<'a>(
    action: &str,
    block_id: Option<&'a str>,
    hosts: &'a [String],
    expected_blocks: Option<usize>,
) -> Result<InternalHostsAction<'a>, LpmError> {
    match (action, expected_blocks) {
        ("clean", Some(expected_blocks)) => Ok(InternalHostsAction::Clean { expected_blocks }),
        ("clean", None) => Err(LpmError::Usage {
            kind: UsageKind::MissingRequiredArgument,
            message: "internal hosts-file clean requires --expected-blocks".into(),
        }),
        (_, Some(_)) => Err(LpmError::Usage {
            kind: UsageKind::ArgumentConflict,
            message: "--expected-blocks is only valid for internal hosts-file clean".into(),
        }),
        ("upsert", None) => {
            let block_id = required_block_id(block_id)?;
            if hosts.is_empty() {
                return Err(LpmError::Usage {
                    kind: UsageKind::MissingRequiredArgument,
                    message: "internal hosts-file helper requires at least one --host".into(),
                });
            }
            debug_assert!(
                hosts.iter().all(|host| parse_host(host).is_ok()),
                "the parser checks each host before the helper writes it"
            );
            Ok(InternalHostsAction::Upsert { block_id, hosts })
        }
        ("remove", None) => Ok(InternalHostsAction::Remove {
            block_id: required_block_id(block_id)?,
        }),
        (other, None) => Err(LpmError::Internal(format!(
            "unknown internal hosts-file action '{other}'"
        ))),
    }
}

pub fn run_internal_hosts_file(
    action: &str,
    block_id: Option<&str>,
    hosts: &[String],
    expected_blocks: Option<usize>,
) -> Result<(), LpmError> {
    let action = internal_hosts_action(action, block_id, hosts, expected_blocks)?;
    lpm_cli_approval::privilege::require_effective_root("hosts-file")?;
    let path = lpm_runner::local_domains::system_hosts_file_path();
    match action {
        InternalHostsAction::Upsert { block_id, hosts } => {
            let plan = lpm_runner::local_domains::HostsFilePlan {
                path,
                backup_path: std::path::PathBuf::new(),
                block_id: block_id.to_string(),
                hosts: hosts.to_vec(),
            };
            lpm_runner::local_domains::apply_hosts_file_plan_without_backup(&plan)
                .map_err(LpmError::Hosts)?;
        }
        InternalHostsAction::Remove { block_id } => {
            lpm_runner::local_domains::remove_hosts_file_block_without_backup(&path, block_id)
                .map_err(LpmError::Hosts)?;
        }
        InternalHostsAction::Clean { expected_blocks } => {
            lpm_runner::local_domains::clean_hosts_file_without_backup(&path, expected_blocks)
                .map_err(|error| LpmError::Hosts(error.to_string()))?;
        }
    }
    Ok(())
}

/// Applies `plan`, through the privileged helper when the hosts file needs
/// it. Its error says whether the person declined the elevation prompt; the
/// caller adds its context with [`ElevationError::into_error`].
pub fn apply_hosts_file_plan_with_permission(
    plan: &lpm_runner::local_domains::HostsFilePlan,
) -> Result<lpm_runner::local_domains::ManagedHostsFile, ElevationError> {
    match lpm_runner::local_domains::apply_hosts_file_plan(plan) {
        Ok(lease) => Ok(lease),
        Err(_) if should_try_privileged_hosts_helper(&plan.path) => {
            lpm_runner::local_domains::ensure_hosts_file_backup(&plan.path, &plan.backup_path)
                .map_err(ElevationError::Failed)?;
            run_privileged_hosts_helper("upsert", Some(&plan.block_id), &plan.hosts, None)?;
            Ok(lpm_runner::local_domains::ManagedHostsFile::from_plan(
                plan, true,
            ))
        }
        Err(err) => Err(ElevationError::Failed(err)),
    }
}

/// Releases `hosts_file`, through the privileged helper when the hosts file
/// needs it, with errors as [`apply_hosts_file_plan_with_permission`] gives.
pub fn release_hosts_file_with_permission(
    hosts_file: lpm_runner::local_domains::ManagedHostsFile,
) -> Result<(), ElevationError> {
    let elevated_release = hosts_file.clone();
    match hosts_file.release() {
        Ok(_) => Ok(()),
        Err(_) if should_try_privileged_hosts_helper(elevated_release.path()) => {
            run_privileged_hosts_helper("remove", Some(elevated_release.block_id()), &[], None)
        }
        Err(err) => Err(ElevationError::Failed(err)),
    }
}

fn run_clean(json_output: bool, yes: bool) -> Result<(), LpmError> {
    let plan = lpm_runner::local_domains::plan_hosts_file_clean().map_err(|err| {
        LpmError::Hosts(format!("local hosts file cleanup planning failed: {err}"))
    })?;
    if plan.block_count == 0 {
        if json_output {
            print_clean_json(&plan.path, &plan.backup_path, 0, false);
        } else {
            install_ui::done("hosts file has no LPM-managed entries");
        }
        return Ok(());
    }

    confirm_hosts_file_clean(&plan, yes, json_output)?;
    let outcome = apply_hosts_file_clean_plan_with_permission(&plan)
        .map_err(|error| hosts_clean_error(&plan.path, error))?;

    if json_output {
        print_clean_json(
            &outcome.path,
            &outcome.backup_path,
            outcome.removed_blocks,
            outcome.changed,
        );
    } else if outcome.changed {
        install_ui::done_untrusted(&format!(
            "removed {} LPM-managed hosts file {}",
            outcome.removed_blocks,
            if outcome.removed_blocks == 1 {
                "block"
            } else {
                "blocks"
            }
        ));
    } else {
        install_ui::done("hosts file has no LPM-managed entries");
    }
    Ok(())
}

/// The error a hosts-file cleanup ends with: a declined elevation prompt
/// as itself, any other failure with what to do next.
fn hosts_clean_error(path: &Path, error: ElevationError) -> LpmError {
    error.into_error(|reason| {
        LpmError::Hosts(format!(
            "local hosts file cleanup failed for {}: {reason}. Review the current block count and file access, then run `lpm hosts clean` again.",
            path.display()
        ))
    })
}

fn apply_hosts_file_clean_plan_with_permission(
    plan: &lpm_runner::local_domains::HostsFileCleanPlan,
) -> Result<lpm_runner::local_domains::HostsFileCleanOutcome, ElevationError> {
    apply_hosts_file_clean_plan_with(
        plan,
        should_try_privileged_hosts_helper(&plan.path),
        |count| run_privileged_hosts_helper("clean", None, &[], Some(count)),
    )
}

fn apply_hosts_file_clean_plan_with(
    plan: &lpm_runner::local_domains::HostsFileCleanPlan,
    may_elevate: bool,
    helper: impl FnOnce(usize) -> Result<(), ElevationError>,
) -> Result<lpm_runner::local_domains::HostsFileCleanOutcome, ElevationError> {
    match lpm_runner::local_domains::apply_hosts_file_clean_plan(plan) {
        Ok(outcome) => Ok(outcome),
        Err(error @ lpm_runner::local_domains::HostsFileCleanError::CountChanged { .. }) => {
            Err(ElevationError::Failed(error.to_string()))
        }
        Err(_) if may_elevate => {
            lpm_runner::local_domains::ensure_hosts_file_backup(&plan.path, &plan.backup_path)
                .map_err(ElevationError::Failed)?;
            helper(plan.block_count)?;
            Ok(lpm_runner::local_domains::HostsFileCleanOutcome {
                path: plan.path.clone(),
                backup_path: plan.backup_path.clone(),
                removed_blocks: plan.block_count,
                changed: plan.block_count > 0,
            })
        }
        Err(err) => Err(ElevationError::Failed(err.to_string())),
    }
}

fn should_try_privileged_hosts_helper(path: &Path) -> bool {
    #[cfg(unix)]
    {
        std::env::var_os("LPM_HOSTS_FILE").is_none()
            && path == lpm_runner::local_domains::system_hosts_file_path()
            && std::io::stdin().is_terminal()
    }
    #[cfg(windows)]
    {
        std::env::var_os("LPM_HOSTS_FILE").is_none()
            && path == lpm_runner::local_domains::system_hosts_file_path()
            && std::io::stdin().is_terminal()
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        false
    }
}

fn run_privileged_hosts_helper(
    action: &str,
    block_id: Option<&str>,
    hosts: &[String],
    expected_blocks: Option<usize>,
) -> Result<(), ElevationError> {
    let args = internal_hosts_file_args(action, block_id, hosts, expected_blocks);
    lpm_cli_approval::elevation::run_current_exe_helper(
        &args,
        "Password for LPM hosts-file update: ",
        "hosts-file",
    )
}

fn internal_hosts_file_args(
    action: &str,
    block_id: Option<&str>,
    hosts: &[String],
    expected_blocks: Option<usize>,
) -> Vec<String> {
    let mut args = Vec::with_capacity(2 + usize::from(block_id.is_some()) * 2 + hosts.len() * 2);
    args.push("internal-hosts-file".to_string());
    args.push(action.to_string());
    if let Some(count) = expected_blocks {
        args.push("--expected-blocks".into());
        args.push(count.to_string());
    }
    if let Some(block_id) = block_id {
        args.push("--block-id".to_string());
        args.push(block_id.to_string());
    }
    for host in hosts {
        args.push("--host".to_string());
        args.push(host.clone());
    }
    args
}

fn required_block_id(block_id: Option<&str>) -> Result<&str, LpmError> {
    debug_assert!(
        block_id.is_none_or(|block_id| parse_block_id(block_id).is_ok()),
        "the parser checks the block id before the helper writes it"
    );
    block_id.ok_or_else(|| LpmError::Usage {
        kind: UsageKind::MissingRequiredArgument,
        message: "internal hosts-file helper requires --block-id".into(),
    })
}

/// The `internal-hosts-file --block-id` parser.
pub fn parse_block_id(block_id: &str) -> Result<String, String> {
    if block_id.is_empty()
        || !block_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err("internal hosts-file helper received an invalid block id".into());
    }
    Ok(block_id.to_owned())
}

/// The `internal-hosts-file --host` parser.
pub fn parse_host(host: &str) -> Result<String, String> {
    let normalized = host.to_ascii_lowercase();
    if host.is_empty()
        || host
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace() || ch == '#')
        || !normalized.contains('.')
        || normalized.contains('*')
        || normalized.starts_with('.')
        || normalized.ends_with('.')
        || normalized.starts_with('-')
        || normalized.ends_with('-')
        || normalized.contains("..")
        || !normalized
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
    {
        return Err("internal hosts-file helper received an invalid host".into());
    }
    Ok(host.to_owned())
}

fn confirm_hosts_file_clean(
    plan: &lpm_runner::local_domains::HostsFileCleanPlan,
    yes: bool,
    json_output: bool,
) -> Result<(), LpmError> {
    if yes {
        return Ok(());
    }
    if json_output || !std::io::stdin().is_terminal() {
        return Err(LpmError::ConfirmationRequired {
            command: "lpm hosts clean",
            change: format!(
                "remove {} LPM-managed hosts file {} from {}",
                plan.block_count,
                if plan.block_count == 1 {
                    "block"
                } else {
                    "blocks"
                },
                plan.path.display()
            ),
            help: "Run it in an interactive terminal to be asked first, or run it again with `--yes`. It asks only in an interactive terminal, and never with `--json`.",
            agent_command: None,
        });
    }

    println!();
    println!(
        "  {}",
        "LPM will remove its managed entries from your hosts file.".bold()
    );
    println!();
    print_field("Hosts file:", plan.path.display().to_string());
    print_field("Backup:", plan.backup_path.display().to_string());
    print_field("Blocks:", plan.block_count.to_string());
    println!();
    let answer = cliclack::confirm("Clean LPM hosts entries now?")
        .initial_value(false)
        .interact()
        .map_err(lpm_cli_ui::prompt::prompt_err)?;
    if !answer {
        return Err(LpmError::ConfirmationDeclined(
            "hosts file cleanup declined; no entries were removed.".into(),
        ));
    }
    Ok(())
}

fn print_field<T: install_ui::TerminalValue>(label: &'static str, value: T) {
    println!(
        "{}",
        lpm_cli_ui::install_ui::terminal_line!(
            "    {} {}",
            install_ui::dim(&format!("{label:<12}")),
            value
        )
    );
}

fn print_clean_json(
    path: &std::path::Path,
    backup_path: &std::path::Path,
    removed_blocks: usize,
    changed: bool,
) {
    println!(
        "{}",
        serde_json::json!({
            "success": true,
            "cleaned": changed,
            "removedBlocks": removed_blocks,
            "hostsFile": path,
            "backupPath": backup_path,
        })
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_hosts_file_helper_rejects_block_id_with_line_syntax() {
        let err = parse_block_id("project-a\n127.0.0.1 bad").unwrap_err();

        assert!(err.contains("invalid block id"), "got {err}");
    }

    #[test]
    fn internal_hosts_file_helper_rejects_host_with_whitespace() {
        let err = parse_host("bad host.test").unwrap_err();

        assert!(err.contains("invalid host"), "got {err}");
    }

    #[test]
    fn internal_hosts_file_helper_rejects_host_with_path_separator() {
        let err = parse_host("bad/host.test").unwrap_err();

        assert!(err.contains("invalid host"), "got {err}");
    }

    #[test]
    fn internal_hosts_file_helper_reports_missing_arguments_as_usage_errors() {
        for (action, block_id, hosts) in [
            ("upsert", None, &["app.test".to_string()][..]),
            ("upsert", Some("block"), &[][..]),
            ("remove", None, &[][..]),
        ] {
            let error = internal_hosts_action(action, block_id, hosts, None).unwrap_err();
            assert!(
                matches!(
                    error,
                    LpmError::Usage {
                        kind: UsageKind::MissingRequiredArgument,
                        ..
                    }
                ),
                "{action}: {error:?}"
            );
        }
    }

    #[test]
    fn privileged_hosts_helper_args_preserve_reexec_contract() {
        let args = internal_hosts_file_args(
            "upsert",
            Some("project.local"),
            &["app.localhost".to_string(), "api.localhost".to_string()],
            None,
        );

        assert_eq!(
            args,
            vec![
                "internal-hosts-file",
                "upsert",
                "--block-id",
                "project.local",
                "--host",
                "app.localhost",
                "--host",
                "api.localhost",
            ]
        );
    }
    #[test]
    fn cleanup_count_changes_do_not_request_elevation_or_create_a_backup() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosts");
        std::fs::write(&path, "127.0.0.1 localhost\n").unwrap();
        let plan = lpm_runner::local_domains::HostsFileCleanPlan {
            path,
            backup_path: dir.path().join("hosts.bak"),
            block_count: 1,
        };
        let error = apply_hosts_file_clean_plan_with(&plan, true, |_| {
            panic!("must not elevate a changed count")
        })
        .unwrap_err();
        assert!(error.to_string().contains("count changed"), "{error}");
        assert!(!plan.backup_path.exists());
    }

    #[test]
    fn a_declined_elevation_prompt_ends_hosts_cleanup_as_a_declined_confirmation() {
        let dir = tempfile::tempdir().unwrap();
        let plan = lpm_runner::local_domains::HostsFileCleanPlan {
            path: dir.path().join("missing").join("hosts"),
            backup_path: dir.path().join("hosts.bak"),
            block_count: 1,
        };
        let declined = "Windows elevation was cancelled for the privileged hosts-file helper";

        let error = apply_hosts_file_clean_plan_with(&plan, true, |count| {
            assert_eq!(count, 1);
            Err(ElevationError::Declined(declined.into()))
        })
        .unwrap_err();
        let error = hosts_clean_error(&plan.path, error);

        assert_eq!(error.error_code(), "confirmation_declined");
        assert_eq!(error.to_string(), declined);

        let failed = hosts_clean_error(
            &plan.path,
            ElevationError::Failed("privileged hosts-file helper exited with code 1".into()),
        );
        assert_eq!(failed.error_code(), "hosts");
        assert!(
            failed.to_string().contains("run `lpm hosts clean` again"),
            "{failed}"
        );
    }

    #[test]
    fn privileged_cleanup_requires_and_transports_the_approved_count() {
        assert!(matches!(
            internal_hosts_action("clean", None, &[], None),
            Err(LpmError::Usage {
                kind: UsageKind::MissingRequiredArgument,
                ..
            })
        ));
        for action in ["remove", "upsert"] {
            assert!(matches!(
                internal_hosts_action(action, Some("block"), &[], Some(2)),
                Err(LpmError::Usage {
                    kind: UsageKind::ArgumentConflict,
                    ..
                })
            ));
        }
        assert_eq!(
            internal_hosts_action("clean", None, &[], Some(2)).unwrap(),
            InternalHostsAction::Clean { expected_blocks: 2 }
        );
        assert_eq!(
            internal_hosts_file_args("clean", None, &[], Some(2)),
            ["internal-hosts-file", "clean", "--expected-blocks", "2"]
        );
    }
}
