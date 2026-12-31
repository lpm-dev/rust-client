use clap::CommandFactory;
#[cfg(test)]
use clap::Parser;
use miette::Diagnostic as _;

use crate::install_ui;

use super::args::{Cli, Commands};
use super::helpers::{
    args_for_cli_parse, argv_requests_json, argv_runs_json_only_helper, clap_help_hint_from_argv,
};

pub(super) fn parse_cli_from_args<I, T>(args: I) -> Result<Cli, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    use clap::FromArgMatches as _;
    let matches = Cli::command().try_get_matches_from(args)?;
    let registry_from_cli =
        matches.value_source("registry") == Some(clap::parser::ValueSource::CommandLine);
    let mut cli = Cli::from_arg_matches(&matches)?;
    cli.registry_from_cli = registry_from_cli;
    if let Some(Commands::Run(run_args)) = &mut cli.command {
        run_args.promote_leading_dash_script();
    }
    Ok(cli)
}

pub(super) fn parse_cli_or_exit() -> Cli {
    let args = args_for_cli_parse(std::env::args_os());
    let json_output = argv_requests_json(&args) || argv_runs_json_only_helper(&args);
    let help_hint = || clap_help_hint_from_argv(&args);
    match parse_cli_from_args(&args) {
        Ok(mut cli) => {
            if let Some(Commands::Env(args)) = &mut cli.command {
                let mut options = true;
                args.extra.retain(|arg| {
                    if arg == "--" {
                        options = false;
                    }
                    if options && arg == "--json" {
                        cli.json = true;
                        false
                    } else {
                        true
                    }
                });
            }
            if let Some(error) = post_parse_error(&cli) {
                exit_with_clap_error(error, json_output, help_hint);
            }
            cli
        }
        Err(error) => exit_with_clap_error(error, json_output, help_hint),
    }
}

pub(super) fn argv_has_global_registry_flag<I>(args: I) -> bool
where
    I: IntoIterator,
    I::Item: Into<std::ffi::OsString>,
{
    args.into_iter().skip(1).any(|arg| {
        let arg = arg.into();
        arg == "--registry"
            || arg
                .to_str()
                .is_some_and(|value| value.starts_with("--registry="))
    })
}

pub(super) fn argv_has_setup_ci_registry_flag<I>(args: I) -> bool
where
    I: IntoIterator,
    I::Item: Into<std::ffi::OsString>,
{
    args.into_iter().skip(1).any(|arg| {
        let arg = arg.into();
        arg == "--registry"
            || arg
                .to_str()
                .is_some_and(|value| value.starts_with("--registry=") || value.starts_with("-r"))
    })
}

pub(super) fn post_parse_error(cli: &Cli) -> Option<clap::Error> {
    if cli.command.is_none() && cli.json && !cli.version_flag {
        return Some(Cli::command().error(
            clap::error::ErrorKind::MissingSubcommand,
            "a command is required",
        ));
    }

    if let Some(Commands::Login(args)) = &cli.command
        && args.save_env_token
        && cli.token.is_some()
    {
        let mut command = Cli::command();
        command.build();
        let login = command
            .find_subcommand_mut("login")
            .expect("login command must exist");
        return Some(login.error(
            clap::error::ErrorKind::ArgumentConflict,
            "the argument '--save-env-token' cannot be used with '--token <TOKEN>'",
        ));
    }

    if let Some(Commands::Login(args)) = &cli.command
        && cli.token.is_some()
        && !args.npm
        && !args.github
        && !args.gitlab
        && !args.socket
        && !args.vercel
        && args.login_registry.is_none()
    {
        return Some(Cli::command().error(
            clap::error::ErrorKind::MissingRequiredArgument,
            "--token requires --npm, --github, --gitlab, --socket, --vercel, or --login-registry; use plain `lpm login` for browser authentication",
        ));
    }

    if let Some(Commands::Audit(args)) = &cli.command
        && args.action.is_some()
        && (args.level.is_some()
            || args.fail_on.is_some()
            || args.secrets
            || args.fix
            || args.dry_run
            || args.no_ignores
            || args.strict_ignores
            || args.fail_on_ignored)
    {
        let mut command = Cli::command();
        let audit = command
            .find_subcommand_mut("audit")
            .expect("audit command must exist");
        return Some(audit.error(
            clap::error::ErrorKind::ArgumentConflict,
            "audit mode options cannot be combined with an audit subcommand",
        ));
    }

    if let Some(Commands::Query(args)) = &cli.command
        && cli.json
        && args.format == crate::commands::query::QueryFormat::Mermaid
    {
        let mut command = Cli::command();
        let query = command
            .find_subcommand_mut("query")
            .expect("query command must exist");
        return Some(query.error(
            clap::error::ErrorKind::ArgumentConflict,
            "--json cannot be combined with --format mermaid",
        ));
    }

    if let Some(Commands::Graph(args)) = &cli.command
        && !matches!(args.format.as_str(), "tree" | "json")
        && (cli.json || args.why.is_some())
    {
        let mut command = Cli::command();
        let graph = command
            .find_subcommand_mut("graph")
            .expect("graph command must exist");
        return Some(graph.error(
            clap::error::ErrorKind::ArgumentConflict,
            "--json and --why support only --format tree or --format json",
        ));
    }

    None
}

#[derive(Debug, Eq, PartialEq)]
enum SlimErrorLine {
    Failed(install_ui::TerminalLine),
    Detail(install_ui::TerminalLine),
    /// A command the user stopped on purpose, shown without failure styling.
    Cancelled(install_ui::TerminalLine),
}

fn exit_with_clap_error(
    error: clap::Error,
    json_output: bool,
    help_hint: impl FnOnce() -> Option<String>,
) -> ! {
    match error.kind() {
        clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion => {
            error.exit();
        }
        _ => {
            let exit_code = error.exit_code();
            let help_hint = help_hint();
            if json_output {
                print_json_clap_error(&error, help_hint.as_deref());
            } else {
                render_slim_clap_error(&error, help_hint.as_deref());
            }
            std::process::exit(exit_code);
        }
    }
}

fn is_broken_pipe_os_error(payload: &str) -> bool {
    payload.contains("Broken pipe")
        || payload.contains("os error 32")
        || payload.contains("os error 109")
        || payload.contains("os error 232")
}

pub fn is_stdout_broken_pipe_message(payload: &str) -> bool {
    payload.starts_with("failed printing to stdout:") && is_broken_pipe_os_error(payload)
}

pub fn is_stderr_broken_pipe_message(payload: &str) -> bool {
    payload.starts_with("failed printing to stderr:") && is_broken_pipe_os_error(payload)
}

fn panic_payload_text(payload: &(dyn std::any::Any + Send)) -> Option<&str> {
    if let Some(s) = payload.downcast_ref::<&str>() {
        Some(*s)
    } else if let Some(s) = payload.downcast_ref::<String>() {
        Some(s.as_str())
    } else {
        None
    }
}

pub fn is_stdout_broken_pipe_payload(payload: &(dyn std::any::Any + Send)) -> bool {
    panic_payload_text(payload).is_some_and(is_stdout_broken_pipe_message)
}

pub fn is_stderr_broken_pipe_payload(payload: &(dyn std::any::Any + Send)) -> bool {
    panic_payload_text(payload).is_some_and(is_stderr_broken_pipe_message)
}

pub fn is_stdout_broken_pipe_panic(info: &std::panic::PanicHookInfo<'_>) -> bool {
    is_stdout_broken_pipe_payload(info.payload())
}

pub fn is_stderr_broken_pipe_panic(info: &std::panic::PanicHookInfo<'_>) -> bool {
    is_stderr_broken_pipe_payload(info.payload())
}

/// Process exit code when a panic occurred writing to a closed stderr pipe:
/// 141 (`128 + SIGPIPE`) on Unix, 1 on Windows — never 0 and never 101.
pub const fn stderr_broken_pipe_exit_code() -> i32 {
    #[cfg(unix)]
    {
        141
    }
    #[cfg(not(unix))]
    {
        1
    }
}

pub(crate) fn cleanup_after_broken_pipe() {
    super::install_timeline::finish("incomplete");
    super::dispatch::keep_state_ignored_at_exit();
    super::dispatch::finish_session_refreshes_at_exit();
    lpm_runner::broker_session::close_all_active_sessions(true);
}

pub(super) fn exit_with_lpm_error(error: &lpm_common::LpmError, json_output: bool) -> ! {
    if matches!(error, lpm_common::LpmError::StdoutBrokenPipe) {
        cleanup_after_broken_pipe();
        std::process::exit(0);
    }
    let classified = classified(error);
    let error = classified.as_ref().unwrap_or(error);
    // The process exits without dropping an install still running in another
    // task, so what it let through is reported here, before the error.
    let firewall_bypassed =
        crate::commands::install::settle_firewall_bypasses_before_exit(json_output, error);
    // The process exits here, before the warning at the end of the command,
    // so a firewall check that spent the job's publish token says so now.
    crate::oidc::warn_spent_by_the_firewall_if_unreported();
    // Normal command failures freeze the timeline as `"error"` before calling
    // here; only startup failures before command execution still leave it open,
    // matching `ExportGuard::drop`'s `"incomplete"` outcome.
    super::install_timeline::finish("incomplete");
    super::dispatch::keep_state_ignored_at_exit();
    let usage_hint = matches!(error, lpm_common::LpmError::Usage { .. })
        .then(|| usage_hint(&args_for_cli_parse(std::env::args_os())));
    if json_output && !matches!(error, lpm_common::LpmError::ExitCode(_)) {
        print_json_error(error, &firewall_bypassed, usage_hint.as_deref());
    } else if !json_output && !matches!(error, lpm_common::LpmError::ExitCode(_)) {
        render_slim_error(error, usage_hint.as_deref());
    }
    super::dispatch::finish_session_refreshes_at_exit();
    lpm_runner::broker_session::close_all_active_sessions(true);

    std::process::exit(exit_status(error))
}

/// The process status `error` ends the command with: a child's own status
/// when it ran one, the parser's status for an argument mistake, else 1.
fn exit_status(error: &lpm_common::LpmError) -> i32 {
    match error {
        lpm_common::LpmError::StdoutBrokenPipe => 0,
        lpm_common::LpmError::ExitCode(code)
        | lpm_common::LpmError::Interrupted {
            exit_code: code, ..
        }
        | lpm_common::LpmError::ScriptPhase { code, .. }
        | lpm_common::LpmError::ScriptWithOutput { code, .. } => *code,
        lpm_common::LpmError::Usage { .. } => USAGE_EXIT_STATUS,
        _ => 1,
    }
}

/// The status clap exits with for an argument error, which runtime usage
/// errors share so a script can't tell which stage caught the mistake.
const USAGE_EXIT_STATUS: i32 = 2;

/// The `hint` a usage error carries, as the parser's own usage errors do:
/// the subcommand's help when the arguments name one.
fn usage_hint(args: &[std::ffi::OsString]) -> String {
    clap_help_hint_from_argv(args).unwrap_or_else(|| "Run `lpm --help` for usage.".to_owned())
}

pub(crate) fn print_json_clap_error(error: &clap::Error, help_hint: Option<&str>) {
    use std::io::Write as _;
    let rendered = serde_json::to_string_pretty(&clap_error_json(error, help_hint)).unwrap();
    let _ = writeln!(std::io::stdout().lock(), "{rendered}");
}

/// The JSON envelope for a parser error. Every field comes from the
/// helpers below, which leave out the userinfo and query of any URL the
/// arguments held: a mistyped flag or value is echoed back, and it may be
/// a registry URL with a password or token in it.
fn clap_error_json(error: &clap::Error, help_hint: Option<&str>) -> serde_json::Value {
    let mut object = serde_json::Map::with_capacity(9);
    object.insert(
        "schema_version".to_owned(),
        serde_json::json!(crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION),
    );
    object.insert("success".to_owned(), serde_json::json!(false));
    object.insert("error_code".to_owned(), serde_json::json!("usage"));
    object.insert(
        "kind".to_owned(),
        serde_json::json!(clap_error_kind_code(error.kind())),
    );
    object.insert(
        "error".to_owned(),
        serde_json::json!(clap_error_reason(error)),
    );

    if let Some(argument) = clap_context_first(error, clap::error::ContextKind::InvalidArg) {
        object.insert("argument".to_owned(), serde_json::json!(argument));
    }
    if let Some(command) = clap_context_first(error, clap::error::ContextKind::InvalidSubcommand) {
        object.insert("command".to_owned(), serde_json::json!(command));
    }
    if let Some(value) = clap_context_first(error, clap::error::ContextKind::InvalidValue) {
        object.insert("value".to_owned(), serde_json::json!(value));
    }

    let valid_values = clap_context_values(error, clap::error::ContextKind::ValidValue);
    if !valid_values.is_empty() {
        object.insert("valid_values".to_owned(), serde_json::json!(valid_values));
    }

    if let Some(usage) = clap_usage(error) {
        object.insert("usage".to_owned(), serde_json::json!(usage));
    }
    object.insert(
        "hint".to_owned(),
        serde_json::json!(clap_help_hint(error, help_hint)),
    );

    let mut value = serde_json::Value::Object(object);
    lpm_common::secret_mask::mask_json_value(&mut value);
    value
}

/// The error an env error's message names, when it's an env project's
/// refusal or an access that couldn't be reported: the vault reports both
/// as text, and they keep their own code and headline whichever command
/// passed one on.
fn classified(error: &lpm_common::LpmError) -> Option<lpm_common::LpmError> {
    let lpm_common::LpmError::Env(message) = error else {
        return None;
    };
    Some(lpm_runner::dotenv::vault_error(lpm_common::LpmError::Env)(
        message.clone(),
    ))
    .filter(|classified| !matches!(classified, lpm_common::LpmError::Env(_)))
}

fn print_json_error(
    error: &lpm_common::LpmError,
    firewall_bypassed: &crate::commands::install::FirewallBypassRecord,
    usage_hint: Option<&str>,
) {
    use std::io::Write as _;
    let json = json_error_envelope(error, firewall_bypassed, usage_hint);
    let rendered = serde_json::to_string_pretty(&json).unwrap();
    let _ = writeln!(std::io::stdout().lock(), "{rendered}");
}

/// The JSON a failed command prints: the shared envelope, plus what the
/// exit path knows that the error alone doesn't.
fn json_error_envelope(
    error: &lpm_common::LpmError,
    firewall_bypassed: &crate::commands::install::FirewallBypassRecord,
    usage_hint: Option<&str>,
) -> serde_json::Value {
    let mut json = json_error_value(error);
    // A command can fail after an install let a blocked version through, as
    // when `lpm migrate` verification fails, and the version stays installed.
    if let Some(security) = firewall_bypassed.security_json() {
        json["security"] = security;
    }
    // A command can fail after recovering libc restrictions an older lockfile
    // lost, as when the firewall blocks `lpm fetch`.
    crate::commands::install::attach_lockfile_libc_report(&mut json);
    if let Some(hint) = usage_hint {
        json["hint"] = serde_json::json!(hint);
    }
    lpm_common::secret_mask::mask_json_values_only(&mut json);
    json
}

/// The shared JSON error envelope for `error`, as the CLI prints it.
pub(crate) fn json_error_value(error: &lpm_common::LpmError) -> serde_json::Value {
    let mut json = match error {
        lpm_common::LpmError::ScriptPhase {
            phase,
            code,
            package,
            ..
        } => {
            let mut obj = serde_json::json!({
                "schema_version": crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION,
                "success": false,
                "error": error.to_string(),
                "error_code": error.error_code(),
                "phase": phase,
                "exit_code": code,
            });
            if let Some(pkg) = package {
                obj["package"] = serde_json::json!(pkg);
            }
            obj
        }
        lpm_common::LpmError::Resolution(context) => {
            let mut detail = serde_json::Map::with_capacity(12);
            detail.insert("code".to_owned(), serde_json::json!("RESOLUTION_FAILED"));
            detail.insert("message".to_owned(), serde_json::json!(context.to_string()));
            detail.insert(
                "package".to_owned(),
                serde_json::json!(context.package.as_str()),
            );
            detail.insert(
                "requested".to_owned(),
                serde_json::json!(context.requested.as_str()),
            );
            detail.insert(
                "dependency".to_owned(),
                serde_json::json!(context.dependency.as_str()),
            );
            detail.insert("kind".to_owned(), serde_json::json!(context.kind.as_str()));
            detail.insert(
                "reason".to_owned(),
                serde_json::json!(context.reason.as_str()),
            );
            if let Some(required_by) = &context.required_by {
                detail.insert("required_by".to_owned(), serde_json::json!(required_by));
            }
            if let Some(available_versions) = context.available_versions {
                detail.insert(
                    "available_versions".to_owned(),
                    serde_json::json!(available_versions),
                );
            }
            if let Some(newest_version) = &context.newest_version {
                detail.insert(
                    "newest_version".to_owned(),
                    serde_json::json!(newest_version),
                );
            }
            if let Some(derivation) = &context.derivation {
                detail.insert("derivation".to_owned(), serde_json::json!(derivation));
            }
            serde_json::json!({
                "schema_version": crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION,
                "success": false,
                "error_code": error.error_code(),
                "error": serde_json::Value::Object(detail),
            })
        }
        lpm_common::LpmError::TunnelDomain { reason, message } => serde_json::json!({
            "schema_version": crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION,
            "success": false,
            "error_code": error.error_code(),
            "error": {
                "code": "TUNNEL_DOMAIN",
                "reason": reason,
                "message": message,
            }
        }),
        lpm_common::LpmError::TunnelAccess {
            code,
            message,
            help,
        } => serde_json::json!({
            "schema_version": crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION,
            "success": false,
            "error_code": error.error_code(),
            "error": {
                "code": "TUNNEL_ACCESS",
                "relay_code": code,
                "message": message,
                "help": help,
            }
        }),
        lpm_common::LpmError::ArtifactUnavailable(context) => serde_json::json!({
            "schema_version": crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION,
            "success": false,
            "error_code": error.error_code(),
            "error": {
                "code": error.error_code().to_ascii_uppercase(),
                "message": context.to_string(),
                "package": context.package,
                "version": context.version,
                "source": context.source,
                "kind": context.kind,
                "lockfiles_preserved": context.lockfiles_preserved,
                "suggested_command": context.suggested_command,
            }
        }),
        lpm_common::LpmError::UnsupportedAuthSource {
            command,
            auth_source,
        } => serde_json::json!({
            "schema_version": crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION,
            "success": false,
            "error_code": error.error_code(),
            "error": {
                "code": "UNSUPPORTED_AUTH_SOURCE",
                "message": error.to_string(),
                "command": command,
                "source": auth_source,
            }
        }),
        lpm_common::LpmError::CredentialImportUnavailable { command, expected } => {
            serde_json::json!({
                "schema_version": crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION,
                "success": false,
                "error_code": error.error_code(),
                "error": {
                    "code": "CREDENTIAL_IMPORT_UNAVAILABLE",
                    "message": error.to_string(),
                    "command": command,
                    "expected": expected,
                }
            })
        }
        lpm_common::LpmError::CredentialImportRejected {
            command,
            auth_source,
        } => serde_json::json!({
            "schema_version": crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION,
            "success": false,
            "error_code": error.error_code(),
            "error": {
                "code": "CREDENTIAL_IMPORT_REJECTED",
                "message": error.to_string(),
                "command": command,
                "source": auth_source,
            }
        }),
        lpm_common::LpmError::BrowserApprovalRequired { action, .. } => serde_json::json!({
            "schema_version": crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION,
            "success": false,
            "error_code": error.error_code(),
            "error": {
                "code": "BROWSER_APPROVAL_REQUIRED",
                "message": error.to_string(),
                "action": action,
                "help": error.help().map(|help| help.to_string()),
            }
        }),
        lpm_common::LpmError::BrowserApprovalUnavailable { action, help } => serde_json::json!({
            "schema_version": crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION,
            "success": false,
            "error_code": error.error_code(),
            "error": {
                "code": "BROWSER_APPROVAL_REQUIRED",
                "message": error.to_string(),
                "action": action,
                "help": help,
            }
        }),
        lpm_common::LpmError::OtpRequired { command, help } => serde_json::json!({
            "schema_version": crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION,
            "success": false,
            "error_code": error.error_code(),
            "error": {
                "code": error.error_code().to_ascii_uppercase(),
                "message": error.to_string(),
                "command": command,
                "help": help,
            }
        }),
        lpm_common::LpmError::OtpInvalid { command } => serde_json::json!({
            "schema_version": crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION,
            "success": false,
            "error_code": error.error_code(),
            "error": {
                "code": error.error_code().to_ascii_uppercase(),
                "message": error.to_string(),
                "command": command,
            }
        }),
        lpm_common::LpmError::ConfirmationRequired { command, help, .. } => serde_json::json!({
            "schema_version": crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION,
            "success": false,
            "error_code": error.error_code(),
            "error": {
                "code": error.error_code().to_ascii_uppercase(),
                "message": error.to_string(),
                "command": command,
                "help": help,
            }
        }),
        lpm_common::LpmError::TyposquatSuspected(context) => serde_json::json!({
            "schema_version": crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION,
            "success": false,
            "error_code": "typosquat_suspected",
            "error": {
                "code": "TYPOSQUAT_SUSPECTED",
                "message": context.to_string(),
                "findings": context.findings,
                "config_path": context.config_path,
                "allow_example": context.allow_example,
                "suggested_command": context.suggested_command,
            }
        }),
        lpm_common::LpmError::SecurityApprovalRequired(approval) => serde_json::json!({
            "schema_version": crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION,
            "success": false,
            "error_code": "security_approval_required",
            "error": {
                "code": "SECURITY_APPROVAL_REQUIRED",
                "message": approval.message,
                "requested_scopes": approval.requested_scopes,
                "project_root": approval.project_root,
                "suggested_command": approval.suggested_command,
            }
        }),
        lpm_common::LpmError::ManagedPolicyDenied(denied) => {
            let mut error_obj = serde_json::Map::new();
            error_obj.insert(
                "code".to_string(),
                serde_json::json!("MANAGED_POLICY_DENIED"),
            );
            error_obj.insert("message".to_string(), serde_json::json!(denied.message));
            error_obj.insert(
                "policy_path".to_string(),
                serde_json::json!(denied.policy_path),
            );
            error_obj.insert("control".to_string(), serde_json::json!(denied.control));
            error_obj.insert("enforced".to_string(), serde_json::json!(denied.enforced));
            error_obj.insert("requested".to_string(), serde_json::json!(denied.requested));
            if let Some(source) = &denied.source {
                error_obj.insert("source".to_string(), serde_json::json!(source));
            }
            if !denied.findings.is_empty() {
                error_obj.insert("findings".to_string(), serde_json::json!(denied.findings));
            }
            if let Some(suggested_command) = &denied.suggested_command {
                error_obj.insert(
                    "suggested_command".to_string(),
                    serde_json::json!(suggested_command),
                );
            }
            serde_json::json!({
                "schema_version": crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION,
                "success": false,
                "error_code": "managed_policy_denied",
                "error": serde_json::Value::Object(error_obj),
            })
        }
        lpm_common::LpmError::ReleaseAgeUnverifiable(ctx) => serde_json::json!({
            "schema_version": crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION,
            "success": false,
            "error_code": "release_age_unverifiable",
            "error": {
                "code": "RELEASE_AGE_UNVERIFIABLE",
                "message": error.to_string(),
                "package": ctx.package,
                "version": ctx.version,
                "registry_url": ctx.registry_url,
                "registry_host": ctx.registry_host,
                "reason": ctx.reason,
                "allowed_opt_out": ctx.allowed_opt_out,
                "managed": ctx.managed,
            }
        }),
        lpm_common::LpmError::NpmFirewallBlocked(blocked) => serde_json::json!({
            "schema_version": crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION,
            "success": false,
            "error_code": "npm_firewall_blocked",
            "error": {
                "code": "NPM_FIREWALL_BLOCKED",
                "message": blocked.to_string(),
                "source": blocked.source.as_str(),
                "blocked_count": blocked.blocked_count(),
                "unattributed_count": blocked.unattributed_count,
                "unchecked_reason": blocked.unchecked_reason,
                "packages": blocked
                    .packages
                    .iter()
                    .map(npm_firewall_blocked_package_json)
                    .collect::<Vec<_>>(),
                "bypassed": blocked
                    .bypassed
                    .iter()
                    .map(|bypassed| serde_json::json!({
                        "name": bypassed.name,
                        "version": bypassed.version,
                        "rule": bypassed.rule,
                    }))
                    .collect::<Vec<_>>(),
                "bypass_command": blocked.bypass_command,
                "bypass_unavailable_reason": blocked.bypass_unavailable_reason,
            }
        }),
        lpm_common::LpmError::SocketFirewallBlocked(blocked) => serde_json::json!({
            "schema_version": crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION,
            "success": false,
            "error_code": "socket_firewall_blocked",
            "error": {
                "code": "SOCKET_FIREWALL_BLOCKED",
                "message": blocked.to_string(),
                "blocked_count": blocked.packages.len(),
                "packages": blocked
                    .packages
                    .iter()
                    .map(|package| serde_json::json!({
                        "name": package.name,
                        "version": package.version,
                        "alerts": package.alerts,
                        "report_url": package.report_url(),
                    }))
                    .collect::<Vec<_>>(),
            }
        }),
        lpm_common::LpmError::PoolAttributionUnconfirmed { reason, retry } => serde_json::json!({
            "schema_version": crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION,
            "success": false,
            "installed": true,
            "pool_attribution_confirmed": false,
            "error_code": "pool_attribution_unconfirmed",
            "error": {
                "code": "POOL_ATTRIBUTION_UNCONFIRMED",
                "message": error.to_string(),
                "reason": reason,
                "retry_safe": true,
                "suggested_action": retry.suggested_action(),
            }
        }),
        lpm_common::LpmError::SudoNotSupported => serde_json::json!({
            "schema_version": crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION,
            "success": false,
            "error_code": "sudo_not_supported",
            "error": {
                "code": "SUDO_NOT_SUPPORTED",
                "message": error.to_string(),
                "suggested_action": "Run LPM without sudo. LPM elevates only the specific OS operation that requires administrator access.",
                "root_session_guidance": "To manage root's own LPM state, use a root session with SUDO_USER unset.",
            }
        }),
        lpm_common::LpmError::RegistryHttp(answer) => {
            let mut json = serde_json::json!({
                "schema_version": crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION,
                "success": false,
                "error": format!("{error}"),
                "error_code": error.error_code(),
                "http_status": answer.status,
                "registry": answer.registry,
                "registry_kind": answer.registry_kind.as_str(),
                "registry_message": answer.message_from_registry,
            });
            for (key, value) in [
                ("server_code", answer.code.as_deref()),
                ("request_id", answer.request_id.as_deref()),
                ("notice", answer.notice.as_deref()),
                ("package", answer.subject.as_deref()),
                ("note", answer.note.as_deref()),
            ] {
                if let Some(value) = value {
                    json[key] = serde_json::json!(value);
                }
            }
            if let Some(wait) = answer.retry_after_secs {
                json["retry_after_secs"] = serde_json::json!(wait);
            }
            json
        }
        lpm_common::LpmError::RateLimited { retry_after_secs } => serde_json::json!({
            "schema_version": crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION,
            "success": false,
            "error": format!("{error}"),
            "error_code": error.error_code(),
            "http_status": 429,
            "retry_after_secs": retry_after_secs,
        }),
        lpm_common::LpmError::Usage { kind, message } => serde_json::json!({
            "schema_version": crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION,
            "success": false,
            "error_code": error.error_code(),
            "kind": kind.as_str(),
            "error": message,
        }),
        lpm_common::LpmError::EnvHidden(context) => {
            let mut json = serde_json::json!({
                "schema_version": crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION,
                "success": false,
                "error": context.message,
                "error_code": context.code,
            });
            if let Some(key) = &context.key {
                json["key"] = serde_json::json!(key);
            }
            if let Some(stage) = &context.stage {
                json["stage"] = serde_json::json!(stage);
            }
            if let Some(target) = &context.target {
                json["target"] = serde_json::json!(target);
            }
            json
        }
        lpm_common::LpmError::EnvBroker(context) => {
            let mut json = serde_json::json!({
                "schema_version": crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION,
                "success": false,
                "error": context.message,
                "error_code": context.code,
            });
            if let Some(key) = &context.key {
                json["key"] = serde_json::json!(key);
            }
            if let Some(stage) = &context.stage {
                json["stage"] = serde_json::json!(stage);
            }
            if let Some(target) = &context.target {
                json["target"] = serde_json::json!(target);
            }
            if let Some(retry_after_secs) = context.retry_after_secs {
                json["retry_after_secs"] = serde_json::json!(retry_after_secs);
            }
            json
        }
        lpm_common::LpmError::EnvWriteValidation(context) => {
            let mut json = serde_json::json!({
                "schema_version": crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION,
                "success": false,
                "error": context.message,
                "error_code": context.code,
                "env": context.environment,
                "personal_override": context.personal_override,
            });
            if !context.problems.is_empty() {
                json["problems"] = serde_json::json!(context.problems);
            }
            json
        }
        lpm_common::LpmError::EnvNotFound(context) => {
            let mut json = serde_json::json!({
                "schema_version": crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION,
                "success": false,
                "error": context.message,
                "error_code": error.error_code(),
                "requested": context.requested,
                "available": context.available,
                "did_you_mean": context.did_you_mean,
            });
            if let Some(missing_file) = &context.missing_file {
                json["missing_file"] = serde_json::json!(missing_file);
            }
            if let Some(config_key) = &context.config_key {
                json["config_key"] = serde_json::json!(config_key);
            }
            json
        }
        lpm_common::LpmError::FmtPrettierConfigConflict(context) => serde_json::json!({
            "schema_version": crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION,
            "success": false,
            "error": context.message,
            "error_code": error.error_code(),
            "prettier_config": context.prettier_config,
            "suggested_actions": [
                "Create .oxfmtrc.json with your formatting rules",
                "Pass --use-oxfmt-defaults to format with Oxfmt defaults",
            ],
        }),
        lpm_common::LpmError::UnknownConfigKey(info) => {
            let mut json = serde_json::json!({
                "schema_version": crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION,
                "success": false,
                "error": format!("{error}"),
                "error_code": error.error_code(),
                "path": info.path,
                "key": info.key,
            });
            if let Some(suggestion) = &info.did_you_mean {
                json["did_you_mean"] = serde_json::json!(suggestion);
            }
            json
        }
        lpm_common::LpmError::InvalidCacheEnv(info) => serde_json::json!({
            "schema_version": crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION,
            "success": false,
            "error": format!("{error}"),
            "error_code": error.error_code(),
            "path": info.path,
            "pattern": info.pattern,
        }),
        lpm_common::LpmError::AffectedBaseNotFound { base_ref, .. } => serde_json::json!({
            "schema_version": crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION,
            "success": false,
            "error": format!("{error}"),
            "error_code": error.error_code(),
            "base_ref": base_ref,
        }),
        _ => serde_json::json!({
            "schema_version": crate::json_contract::ERROR_ENVELOPE_SCHEMA_VERSION,
            "success": false,
            "error": format!("{error}"),
            "error_code": error.error_code(),
        }),
    };
    if let Some(next_steps) = next_steps_for_error(error) {
        json["next_steps"] = next_steps;
    }
    if let Some(remediation) = remediation_for_error(error) {
        json["remediation"] = remediation;
    }
    let warnings = crate::security_approval::take_security_warnings();
    if !warnings.is_empty() {
        json["warnings"] = serde_json::json!(warnings);
    }
    json
}

fn npm_firewall_blocked_package_json(
    package: &lpm_common::NpmFirewallBlockedPackage,
) -> serde_json::Value {
    let mut json = serde_json::json!({
        "name": package.name,
        "version": package.version,
        "verdict": package.verdict,
        "reason": package.reason,
        "decision_id": package.decision_id,
        "match_source": package.match_source,
        "block_class": package.block_class,
        "bypassable": package.bypassable,
    });
    if let Some(group) = &package.policy_group {
        json["policy"] = serde_json::json!({ "group": group });
    }
    if package.summary.is_some() || package.report_url.is_some() {
        json["display"] = serde_json::json!({
            "summary": package.summary,
            "report_url": package.report_url,
        });
    }
    json
}

fn remediation_for_error(error: &lpm_common::LpmError) -> Option<serde_json::Value> {
    fn entry(actor: &str, summary: &str, command: Option<&str>) -> serde_json::Value {
        let mut obj = serde_json::json!({
            "actor": actor,
            "summary": summary,
        });
        if let Some(cmd) = command {
            obj["command"] = serde_json::json!(cmd);
        }
        obj
    }

    match error {
        lpm_common::LpmError::AuthRequired => Some(entry(
            "human",
            "Sign in with LPM credentials before retrying.",
            Some("lpm login"),
        )),
        lpm_common::LpmError::CredentialRequired(message) if message.contains("`lpm login`") => {
            Some(entry(
                "human",
                "Sign in with LPM credentials before retrying.",
                Some("lpm login"),
            ))
        }
        lpm_common::LpmError::SessionExpired => Some(entry(
            "human",
            "Re-authenticate your expired LPM session before retrying.",
            Some("lpm login"),
        )),
        lpm_common::LpmError::BrowserApprovalRequired { .. } => Some(entry(
            "human",
            "Complete the interactive browser approval flow.",
            None,
        )),
        lpm_common::LpmError::BrowserApprovalUnavailable { help, .. } => {
            Some(entry("human", help, None))
        }
        lpm_common::LpmError::OtpRequired { .. } => Some(entry(
            "human",
            "Provide a one-time password (OTP) to authorize this operation.",
            None,
        )),
        lpm_common::LpmError::ConfirmationRequired { agent_command, .. } => {
            match agent_command.as_deref() {
                Some(suggested) => Some(entry(
                    "agent",
                    "Pass `--yes` to confirm this operation non-interactively.",
                    Some(suggested),
                )),
                None => Some(entry(
                    "human",
                    "Confirm this operation interactively or pass an explicit approval flag.",
                    None,
                )),
            }
        }
        lpm_common::LpmError::SecurityApprovalRequired(approval) => Some(entry(
            "human",
            "Human security approval is required to weaken this posture.",
            approval.suggested_command.as_deref(),
        )),
        lpm_common::LpmError::ManagedPolicyDenied(denied) => Some(entry(
            "human",
            "This setting is controlled by a managed security policy and cannot be overridden locally. Contact your administrator to update the managed policy.",
            denied.suggested_command.as_deref(),
        )),
        lpm_common::LpmError::ReleaseAgeUnverifiable(ctx) => {
            Some(entry("human", &ctx.allowed_opt_out, None))
        }
        lpm_common::LpmError::NpmFirewallBlocked(blocked) => Some(entry(
            "human",
            "Review the firewall block report and explicitly approve a bypass if intended.",
            blocked.bypass_command.as_deref(),
        )),
        lpm_common::LpmError::ArtifactUnavailable(context) => match context.kind {
            lpm_common::ArtifactUnavailableKind::Pinned => Some(entry(
                "agent",
                "Update the locked package pin in a mutable development environment.",
                context.suggested_command.as_deref(),
            )),
            lpm_common::ArtifactUnavailableKind::Selected => Some(entry(
                "agent",
                "Verify the requested package version exists on the configured registry and retry.",
                context.suggested_command.as_deref(),
            )),
        },
        lpm_common::LpmError::TyposquatSuspected(context) => Some(entry(
            "human",
            "Verify the intended package name before installing or allowlisting it.",
            context.suggested_command.as_deref(),
        )),
        lpm_common::LpmError::EnvTokenRejected => Some(entry(
            "human",
            "Replace or unset the invalid LPM_TOKEN environment variable.",
            None,
        )),
        lpm_common::LpmError::SessionsWaitTimeout(message) => {
            if message.contains("running session") || message.contains("remained not ready") {
                Some(entry(
                    "agent",
                    "Inspect running sessions and available service names before retrying.",
                    Some("lpm sessions list"),
                ))
            } else if message.contains("worktree `") {
                Some(entry(
                    "agent",
                    "Start a dev server in this directory, pass --all to match sessions from other projects, or increase --timeout before retrying.",
                    Some("lpm dev"),
                ))
            } else {
                Some(entry(
                    "agent",
                    "Start a dev server or increase --timeout before retrying.",
                    Some("lpm dev"),
                ))
            }
        }
        lpm_common::LpmError::StandaloneSelfUpdate {
            recovery,
            reinstall_command,
            ..
        } => Some(entry("human", recovery, Some(reinstall_command.as_str()))),
        lpm_common::LpmError::Lockfile(message)
            if !message.contains("--force")
                && !message.contains("failed to repair git merge conflicts")
                && !message.contains("cannot automatically repair")
                && (message.contains("Frozen lockfile mismatch")
                    || message.contains("in frozen mode")
                    || message.contains("--frozen-lockfile")
                    || message.contains("out of sync")
                    || message.contains("out of date")
                    || message.contains("conflict markers")
                    || message.contains("fixed-point")) =>
        {
            Some(entry(
                "agent",
                "Regenerate the lockfile to match the current manifests.",
                Some("lpm install"),
            ))
        }
        _ => None,
    }
}

fn next_steps_for_error(error: &lpm_common::LpmError) -> Option<serde_json::Value> {
    match error {
        lpm_common::LpmError::EnvTokenRejected => Some(serde_json::json!([{
            "description": "Replace LPM_TOKEN with a valid token, or unset LPM_TOKEN to use your saved login. Your saved credentials have not been changed."
        }])),
        lpm_common::LpmError::AuthRequired => Some(crate::json_contract::command_next_steps(
            "Authenticate with LPM",
            "lpm login",
        )),
        lpm_common::LpmError::CiReadExchangeFailed(_) => Some(serde_json::json!([{
            "description": "Fix what the reason names, or set LPM_TOKEN to a token that can read these packages."
        }])),
        lpm_common::LpmError::SessionExpired => Some(crate::json_contract::command_next_steps(
            "Re-authenticate with LPM",
            "lpm login",
        )),
        lpm_common::LpmError::RegistryHttp(answer) => answer
            .hint()
            .map(|hint| serde_json::json!([{ "description": hint }])),
        lpm_common::LpmError::ArtifactUnavailable(context) => {
            context.suggested_command.as_deref().map(|command| {
                crate::json_contract::command_next_steps(
                    "Update the pin in a mutable development environment",
                    command,
                )
            })
        }
        lpm_common::LpmError::TyposquatSuspected(context) => {
            context.suggested_command.as_deref().map(|command| {
                crate::json_contract::command_next_steps("Install the suggested package", command)
            })
        }
        lpm_common::LpmError::NpmFirewallBlocked(blocked) => {
            blocked.bypass_command.as_deref().map(|command| {
                crate::json_contract::command_next_steps(
                    "Review each report, then allow the blocked versions past LPM Firewall; a person approves it with Touch ID, Windows Hello or a password",
                    command,
                )
            })
        }
        lpm_common::LpmError::SecurityApprovalRequired(approval) => {
            approval.suggested_command.as_deref().map(|command| {
                crate::json_contract::command_next_steps(
                    "Approve the requested security change",
                    command,
                )
            })
        }
        lpm_common::LpmError::ManagedPolicyDenied(denied) => {
            denied.suggested_command.as_deref().map(|command| {
                crate::json_contract::command_next_steps("Install the suggested package", command)
            })
        }
        lpm_common::LpmError::StandaloneSelfUpdate {
            recovery,
            reinstall_command,
            ..
        } => Some(crate::json_contract::command_next_steps(
            recovery,
            reinstall_command,
        )),
        _ => None,
    }
}

pub(crate) fn render_slim_clap_error(error: &clap::Error, help_hint: Option<&str>) {
    for line in slim_clap_error_lines(error, help_hint) {
        match line {
            SlimErrorLine::Failed(message) => install_ui::failed_line(message),
            SlimErrorLine::Detail(message) => install_ui::detail_line(message),
            SlimErrorLine::Cancelled(message) => install_ui::skipped_line(message),
        }
    }
}

/// Prints `error` as a failed command would, for a command that reports
/// it and goes on.
pub(crate) fn render_lpm_error(error: &lpm_common::LpmError) {
    render_slim_error(error, None);
}

fn render_slim_error(error: &lpm_common::LpmError, usage_hint: Option<&str>) {
    for line in terminal_error_lines(error, usage_hint) {
        match line {
            SlimErrorLine::Failed(message) => install_ui::failed_line(message),
            SlimErrorLine::Detail(message) => install_ui::detail_line(message),
            SlimErrorLine::Cancelled(message) => install_ui::skipped_line(message),
        }
    }
}

/// The rows a failed command prints in a terminal, ending with the usage
/// hint when it has one.
fn terminal_error_lines(
    error: &lpm_common::LpmError,
    usage_hint: Option<&str>,
) -> Vec<SlimErrorLine> {
    let mut lines = slim_error_lines(error);
    if let Some(hint) = usage_hint {
        push_detail(&mut lines, "hint", install_ui::dim(hint));
    }
    lines
}

fn slim_clap_error_lines(error: &clap::Error, help_hint: Option<&str>) -> Vec<SlimErrorLine> {
    let mut lines = vec![SlimErrorLine::Failed(install_ui::TerminalLine::new(
        "Invalid command line",
    ))];
    push_multiline_detail(&mut lines, "reason", &clap_error_reason(error));
    push_clap_context_detail(
        &mut lines,
        "argument",
        error,
        clap::error::ContextKind::InvalidArg,
        ClapDetailStyle::Command,
    );
    push_clap_context_detail(
        &mut lines,
        "command",
        error,
        clap::error::ContextKind::InvalidSubcommand,
        ClapDetailStyle::Command,
    );
    push_clap_context_detail(
        &mut lines,
        "value",
        error,
        clap::error::ContextKind::InvalidValue,
        ClapDetailStyle::Value,
    );
    push_clap_context_detail(
        &mut lines,
        "values",
        error,
        clap::error::ContextKind::ValidValue,
        ClapDetailStyle::Value,
    );
    push_clap_context_detail(
        &mut lines,
        "conflicts",
        error,
        clap::error::ContextKind::PriorArg,
        ClapDetailStyle::Command,
    );
    push_clap_context_detail(
        &mut lines,
        "suggestion",
        error,
        clap::error::ContextKind::SuggestedCommand,
        ClapDetailStyle::Command,
    );
    push_clap_context_detail(
        &mut lines,
        "suggestion",
        error,
        clap::error::ContextKind::SuggestedSubcommand,
        ClapDetailStyle::Command,
    );
    push_clap_context_detail(
        &mut lines,
        "suggestion",
        error,
        clap::error::ContextKind::SuggestedArg,
        ClapDetailStyle::Command,
    );
    push_clap_context_detail(
        &mut lines,
        "suggestion",
        error,
        clap::error::ContextKind::SuggestedValue,
        ClapDetailStyle::Value,
    );

    if let Some(usage) = clap_usage(error) {
        push_detail(&mut lines, "usage", install_ui::yellow(&usage));
    }

    push_detail(
        &mut lines,
        "hint",
        install_ui::dim(&clap_help_hint(error, help_hint)),
    );
    lines
}

fn slim_error_lines(error: &lpm_common::LpmError) -> Vec<SlimErrorLine> {
    match error {
        lpm_common::LpmError::InvalidPackageName(reason) => {
            diagnostic_lines("Invalid package name", Some(reason), error)
        }
        lpm_common::LpmError::InvalidIntegrity(reason) => {
            diagnostic_lines("Invalid integrity hash", Some(reason), error)
        }
        lpm_common::LpmError::IntegrityMismatch {
            subject,
            expected,
            actual,
        } => {
            let mut lines = vec![SlimErrorLine::Failed(install_ui::TerminalLine::new(
                "Integrity mismatch",
            ))];
            if let Some(subject) = subject {
                push_untrusted_detail(&mut lines, "package", subject);
            }
            push_detail(&mut lines, "expected", install_ui::cyan(expected));
            push_detail(&mut lines, "actual", install_ui::cyan(actual));
            push_diagnostic_help(&mut lines, error);
            lines
        }
        lpm_common::LpmError::InvalidVersion(reason) => {
            diagnostic_lines("Invalid version", Some(reason), error)
        }
        lpm_common::LpmError::InvalidVersionRange(reason) => {
            diagnostic_lines("Invalid version range", Some(reason), error)
        }
        lpm_common::LpmError::Registry(reason) => {
            diagnostic_lines("Registry error", Some(reason), error)
        }
        lpm_common::LpmError::PackageInstallDenied {
            package,
            version,
            reason,
        } => {
            let mut lines = diagnostic_lines("Package installation denied", Some(reason), error);
            push_untrusted_detail(&mut lines, "package", &format!("{package}@{version}"));
            lines
        }
        lpm_common::LpmError::PublicationUnavailable(reason) => {
            diagnostic_lines("Publication unavailable", Some(reason), error)
        }
        lpm_common::LpmError::PoolAttributionUnconfirmed { reason, retry } => {
            let mut lines = vec![SlimErrorLine::Failed(install_ui::TerminalLine::new(
                "Installed, but Pool attribution is unconfirmed",
            ))];
            push_untrusted_detail(&mut lines, "reason", reason);
            push_detail(&mut lines, "retry", install_ui::yellow(retry.instruction()));
            lines
        }
        lpm_common::LpmError::Resolution(context) => resolution_error_lines(context, error),
        lpm_common::LpmError::TyposquatSuspected(context) => {
            let headline = if context.cancelled {
                "Install cancelled"
            } else {
                "Suspicious package name"
            };
            let mut lines = vec![SlimErrorLine::Failed(install_ui::TerminalLine::new(
                headline,
            ))];
            for finding in &context.findings {
                push_detail(&mut lines, "package", install_ui::yellow(&finding.package));
                push_detail_line(
                    &mut lines,
                    "resembles",
                    install_ui::terminal_line!(
                        "{} {}",
                        install_ui::yellow(&finding.similar_to),
                        install_ui::dim(&format!("({})", finding.technique)),
                    ),
                );
            }
            if let Some(command) = &context.suggested_command {
                push_detail(&mut lines, "try", install_ui::yellow(command));
            }
            lines
        }
        lpm_common::LpmError::PeerDependency(reason) => {
            diagnostic_lines("Peer dependency check failed", Some(reason), error)
        }
        lpm_common::LpmError::Network(reason) => {
            diagnostic_lines("Network error", Some(reason), error)
        }
        lpm_common::LpmError::Http { status, message } => {
            let status = if *status >= 400 {
                install_ui::red(&status.to_string())
            } else {
                install_ui::yellow(&status.to_string())
            };
            let mut lines = vec![SlimErrorLine::Failed(install_ui::terminal_line!(
                "HTTP {}", status
            ))];
            push_untrusted_detail(&mut lines, "message", message);
            lines
        }
        lpm_common::LpmError::RegistryHttp(answer) => registry_http_lines(answer),
        lpm_common::LpmError::AuthRequired => {
            diagnostic_lines("Authentication required", None, error)
        }
        lpm_common::LpmError::CredentialRequired(reason) => {
            diagnostic_lines("Authentication required", Some(reason), error)
        }
        lpm_common::LpmError::CiReadExchangeFailed(reason) => diagnostic_lines(
            "Authentication required",
            Some(&format!(
                "this CI job's OIDC token couldn't be exchanged for a read token: {reason}"
            )),
            error,
        ),
        lpm_common::LpmError::EnvTokenRejected => {
            diagnostic_lines("LPM_TOKEN was rejected", None, error)
        }
        lpm_common::LpmError::CredentialStorage(reason) => {
            diagnostic_lines("Credential storage error", Some(reason), error)
        }
        lpm_common::LpmError::CredentialStorageLocked(reason) => {
            diagnostic_lines("Credential storage is locked", Some(reason), error)
        }
        lpm_common::LpmError::SudoNotSupported => {
            diagnostic_lines("Sudo is not supported", None, error)
        }
        lpm_common::LpmError::SessionExpired => {
            diagnostic_lines("Session expired or revoked", None, error)
        }
        lpm_common::LpmError::UnsupportedAuthSource {
            command,
            auth_source,
        } => {
            let mut lines = vec![SlimErrorLine::Failed(install_ui::TerminalLine::new(
                "Unsupported authentication source",
            ))];
            push_detail(&mut lines, "command", install_ui::yellow(command));
            push_detail(&mut lines, "source", install_ui::yellow(auth_source));
            push_diagnostic_help(&mut lines, error);
            lines
        }
        lpm_common::LpmError::CredentialImportUnavailable { command, expected } => {
            let mut lines = vec![SlimErrorLine::Failed(install_ui::TerminalLine::new(
                "Environment credential is not available",
            ))];
            push_detail(&mut lines, "command", install_ui::yellow(command));
            push_detail(&mut lines, "expected", install_ui::yellow(expected));
            push_diagnostic_help(&mut lines, error);
            lines
        }
        lpm_common::LpmError::CredentialImportRejected {
            command,
            auth_source,
        } => {
            let mut lines = vec![SlimErrorLine::Failed(install_ui::TerminalLine::new(
                "Credential cannot be saved",
            ))];
            push_detail(&mut lines, "command", install_ui::yellow(command));
            push_detail(&mut lines, "source", install_ui::yellow(auth_source));
            push_diagnostic_help(&mut lines, error);
            lines
        }
        lpm_common::LpmError::OtpRequired { command, .. } => {
            let mut lines = vec![SlimErrorLine::Failed(install_ui::TerminalLine::new(
                "One-time password required",
            ))];
            push_detail(&mut lines, "command", install_ui::yellow(command));
            push_diagnostic_help(&mut lines, error);
            lines
        }
        lpm_common::LpmError::BrowserApprovalRequired { action, .. }
        | lpm_common::LpmError::BrowserApprovalUnavailable { action, .. } => {
            let mut lines = vec![SlimErrorLine::Failed(install_ui::TerminalLine::new(
                "Approval required in the browser",
            ))];
            push_detail(&mut lines, "action", install_ui::yellow(action));
            push_diagnostic_help(&mut lines, error);
            lines
        }
        lpm_common::LpmError::OtpInvalid { command } => {
            let mut lines = vec![SlimErrorLine::Failed(install_ui::TerminalLine::new(
                "Invalid or expired one-time password",
            ))];
            push_detail(&mut lines, "command", install_ui::yellow(command));
            push_diagnostic_help(&mut lines, error);
            lines
        }
        lpm_common::LpmError::ConfirmationRequired {
            command, change, ..
        } => {
            let mut lines = vec![SlimErrorLine::Failed(install_ui::TerminalLine::new(
                "Confirmation required",
            ))];
            push_detail(&mut lines, "command", install_ui::yellow(command));
            push_detail(&mut lines, "change", install_ui::field(change));
            push_diagnostic_help(&mut lines, error);
            lines
        }
        lpm_common::LpmError::Forbidden(reason) => {
            diagnostic_lines("Forbidden", Some(reason), error)
        }
        lpm_common::LpmError::NpmFirewallBlocked(blocked) => npm_firewall_blocked_lines(blocked),
        lpm_common::LpmError::SocketFirewallBlocked(blocked) => {
            socket_firewall_blocked_lines(blocked)
        }
        lpm_common::LpmError::NpmFirewallEntitlementRequired {
            message,
            reason,
            entitlement_source,
        } => entitlement_error_lines(
            "NPM firewall access denied",
            message,
            reason.as_deref(),
            entitlement_source.as_deref(),
            "Use a Pro/org token for npm firewall checks, or set [firewall].mode = \"off\".",
        ),
        lpm_common::LpmError::UpstreamProxyEntitlementRequired {
            message,
            reason,
            entitlement_source,
        } => entitlement_error_lines(
            "Upstream npm proxy access denied",
            message,
            reason.as_deref(),
            entitlement_source.as_deref(),
            "Use a Pro/org token, or route standalone npm packages directly to npm.",
        ),
        lpm_common::LpmError::NotFound(reason) => {
            diagnostic_lines("Not found", Some(reason), error)
        }
        lpm_common::LpmError::ArtifactUnavailable(context) => {
            let headline = match context.kind {
                lpm_common::ArtifactUnavailableKind::Pinned => "Pinned artifact unavailable",
                lpm_common::ArtifactUnavailableKind::Selected => "Selected artifact unavailable",
            };
            let mut lines = vec![SlimErrorLine::Failed(install_ui::TerminalLine::new(
                headline,
            ))];
            push_detail(
                &mut lines,
                "package",
                install_ui::yellow(&context.package_request()),
            );
            push_detail(&mut lines, "source", install_ui::cyan(&context.source));
            push_detail(
                &mut lines,
                "lockfiles",
                install_ui::status_ok(if context.lockfiles_preserved {
                    "preserved"
                } else {
                    "not written"
                }),
            );
            if let Some(command) = &context.suggested_command {
                push_detail(&mut lines, "command", install_ui::yellow(command));
                lines.push(SlimErrorLine::Detail(install_ui::terminal_line!(
                    "  {} {}",
                    install_ui::dim("CI"),
                    install_ui::dim(
                        "update in a mutable development environment and commit the lockfiles",
                    ),
                )));
            } else if context.kind == lpm_common::ArtifactUnavailableKind::Pinned {
                push_detail(
                    &mut lines,
                    "recovery",
                    install_ui::dim(
                        "restore the artifact, or update its owning direct dependency or override",
                    ),
                );
            }
            lines
        }
        lpm_common::LpmError::RateLimited { retry_after_secs } => {
            let mut lines = vec![SlimErrorLine::Failed(install_ui::TerminalLine::new(
                "Rate limited",
            ))];
            push_detail(
                &mut lines,
                "retry after",
                install_ui::status_ok(&format!("{retry_after_secs}s")),
            );
            push_diagnostic_help(&mut lines, error);
            lines
        }
        lpm_common::LpmError::Script(reason) => {
            diagnostic_lines("Script error", Some(reason), error)
        }
        lpm_common::LpmError::DependencyBuild(reason) => {
            diagnostic_lines("Dependency build error", Some(reason), error)
        }
        lpm_common::LpmError::Cert(reason) => {
            diagnostic_lines("Certificate error", Some(reason), error)
        }
        lpm_common::LpmError::LpmHome(reason) => {
            diagnostic_lines("LPM home error", Some(reason), error)
        }
        lpm_common::LpmError::Sandbox(reason) => {
            diagnostic_lines("Sandbox error", Some(reason), error)
        }
        lpm_common::LpmError::Tunnel(reason) => {
            diagnostic_lines("Tunnel error", Some(reason), error)
        }
        lpm_common::LpmError::Proxy(reason) => diagnostic_lines("Proxy error", Some(reason), error),
        lpm_common::LpmError::TunnelAccess { code, message, .. } => diagnostic_lines(
            "Tunnel unavailable",
            Some(&format!("{message} ({code})")),
            error,
        ),
        lpm_common::LpmError::TunnelDomain { message, .. } => {
            diagnostic_lines("Tunnel domain refused", Some(message), error)
        }
        lpm_common::LpmError::Store(reason) => diagnostic_lines("Store error", Some(reason), error),
        lpm_common::LpmError::StoreObjectIdentityUnverified(reason) => {
            diagnostic_lines("Store object identity unverified", Some(reason), error)
        }
        lpm_common::LpmError::ProjectFile(reason) => {
            diagnostic_lines("Project file error", Some(reason), error)
        }
        lpm_common::LpmError::ProjectLayout(reason) => {
            diagnostic_lines("Project layout error", Some(reason), error)
        }
        lpm_common::LpmError::ScriptPhase {
            phase,
            code,
            package,
            stdout,
            stderr,
        } => {
            let header = match package.as_deref() {
                Some(pkg) => install_ui::terminal_line!(
                    "Script phase {} ({}) exited with code {}",
                    install_ui::yellow(phase),
                    install_ui::dim(pkg.as_str()),
                    install_ui::red(&code.to_string()),
                ),
                None => install_ui::terminal_line!(
                    "Script phase {} exited with code {}",
                    install_ui::yellow(phase),
                    install_ui::red(&code.to_string()),
                ),
            };
            let mut lines = vec![SlimErrorLine::Failed(header)];
            push_captured_output(&mut lines, "stdout", stdout);
            push_captured_output(&mut lines, "stderr", stderr);
            lines
        }
        lpm_common::LpmError::ScriptWithOutput {
            code,
            stdout,
            stderr,
        } => {
            let mut lines = vec![SlimErrorLine::Failed(install_ui::terminal_line!(
                "Script exited with code {}",
                install_ui::red(&code.to_string()),
            ))];
            push_captured_output(&mut lines, "stdout", stdout);
            push_captured_output(&mut lines, "stderr", stderr);
            lines
        }
        lpm_common::LpmError::ExitCode(code) => {
            vec![SlimErrorLine::Failed(install_ui::terminal_line!(
                "Process exited with code {}",
                install_ui::red(&code.to_string()),
            ))]
        }
        lpm_common::LpmError::Interrupted { message, .. } => {
            vec![SlimErrorLine::Failed(install_ui::terminal_line!(
                "{}",
                message.as_str()
            ))]
        }
        lpm_common::LpmError::StdoutBrokenPipe => Vec::new(),
        lpm_common::LpmError::Io(reason) => {
            diagnostic_lines("I/O error", Some(&reason.to_string()), error)
        }
        lpm_common::LpmError::Json(reason) => {
            diagnostic_lines("JSON error", Some(&reason.to_string()), error)
        }
        lpm_common::LpmError::Task(reason) => diagnostic_lines("Task error", Some(reason), error),
        lpm_common::LpmError::Plugin(reason) => {
            diagnostic_lines("Plugin error", Some(reason), error)
        }
        lpm_common::LpmError::Engine(reason) => {
            diagnostic_lines("Engine error", Some(reason), error)
        }
        lpm_common::LpmError::Workspace(reason) => {
            diagnostic_lines("Workspace error", Some(reason), error)
        }
        lpm_common::LpmError::InjectedCopyRefresh(reason) => {
            diagnostic_lines("Injected copy refresh failed", Some(reason), error)
        }
        lpm_common::LpmError::Global(reason) => {
            diagnostic_lines("Global package error", Some(reason), error)
        }
        lpm_common::LpmError::Patch(reason) => diagnostic_lines("Patch error", Some(reason), error),
        lpm_common::LpmError::Dev(reason) => diagnostic_lines("lpm dev error", Some(reason), error),
        lpm_common::LpmError::Release(reason) => {
            diagnostic_lines("Release error", Some(reason), error)
        }
        lpm_common::LpmError::Migrate(reason) => {
            diagnostic_lines("Migration error", Some(reason), error)
        }
        lpm_common::LpmError::Deploy(reason) => {
            diagnostic_lines("Deploy error", Some(reason), error)
        }
        lpm_common::LpmError::Runtime(reason) => {
            diagnostic_lines("Runtime error", Some(reason), error)
        }
        lpm_common::LpmError::Audit(reason) => diagnostic_lines("Audit error", Some(reason), error),
        lpm_common::LpmError::Exec(reason) => diagnostic_lines("Exec error", Some(reason), error),
        lpm_common::LpmError::Lockfile(reason) => {
            diagnostic_lines("Lockfile error", Some(reason), error)
        }
        lpm_common::LpmError::PackageJson(reason) => {
            diagnostic_lines("package.json error", Some(reason), error)
        }
        lpm_common::LpmError::Config(reason) => {
            diagnostic_lines("Config error", Some(reason), error)
        }
        lpm_common::LpmError::Hosts(reason) => {
            diagnostic_lines("Hosts file error", Some(reason), error)
        }
        lpm_common::LpmError::Ports(reason) => diagnostic_lines("Ports error", Some(reason), error),
        lpm_common::LpmError::Sessions(reason) => {
            diagnostic_lines("Sessions error", Some(reason), error)
        }
        lpm_common::LpmError::SessionsWaitTimeout(reason) => {
            diagnostic_lines("Session wait timed out", Some(reason), error)
        }
        lpm_common::LpmError::Query(reason) => diagnostic_lines("Query error", Some(reason), error),
        lpm_common::LpmError::Ambiguous(reason) => {
            diagnostic_lines("Ambiguous name", Some(reason), error)
        }
        lpm_common::LpmError::ReviewRequired(reason) => {
            diagnostic_lines("Review required", Some(reason), error)
        }
        lpm_common::LpmError::Internal(reason) => {
            diagnostic_lines("Internal error", Some(reason), error)
        }
        lpm_common::LpmError::Archive(reason) => {
            diagnostic_lines("Archive error", Some(reason), error)
        }
        lpm_common::LpmError::DependencySource(reason) => {
            diagnostic_lines("Dependency source error", Some(reason), error)
        }
        lpm_common::LpmError::SourcePackage(reason) => {
            diagnostic_lines("Source package error", Some(reason), error)
        }
        lpm_common::LpmError::InstallPolicy(reason) => {
            diagnostic_lines("Install policy error", Some(reason), error)
        }
        lpm_common::LpmError::Skills(reason) => {
            diagnostic_lines("Skills error", Some(reason), error)
        }
        lpm_common::LpmError::Swift(reason) => diagnostic_lines("Swift error", Some(reason), error),
        lpm_common::LpmError::Mcp(reason) => diagnostic_lines("MCP error", Some(reason), error),
        lpm_common::LpmError::Publish(reason) => {
            diagnostic_lines("Publish error", Some(reason), error)
        }
        lpm_common::LpmError::VersionExists(reason) => {
            diagnostic_lines("Version already published", Some(reason), error)
        }
        lpm_common::LpmError::ProvenanceSigning(reason) => {
            diagnostic_lines("Provenance signing error", Some(reason), error)
        }
        lpm_common::LpmError::Oidc(reason) => diagnostic_lines("OIDC error", Some(reason), error),
        lpm_common::LpmError::NativeApproval(reason) => {
            diagnostic_lines("Native approval error", Some(reason), error)
        }
        lpm_common::LpmError::BrowserAuth(reason) => {
            diagnostic_lines("Browser authentication failed", Some(reason), error)
        }
        lpm_common::LpmError::Tidy(reason) => diagnostic_lines("Tidy error", Some(reason), error),
        lpm_common::LpmError::Usage { message, .. } => {
            diagnostic_lines("Invalid command line", Some(message), error)
        }
        lpm_common::LpmError::ConfirmationDeclined(message) => vec![SlimErrorLine::Cancelled(
            install_ui::TerminalLine::new("").field(message),
        )],
        lpm_common::LpmError::CatalogEntryInvalidRecursiveDefinition {
            dependency,
            catalog,
            specifier,
        } => {
            let mut lines = vec![SlimErrorLine::Failed(install_ui::TerminalLine::new(
                "Invalid recursive catalog entry",
            ))];
            push_detail(&mut lines, "dependency", install_ui::yellow(dependency));
            push_detail(&mut lines, "catalog", install_ui::cyan(catalog));
            push_detail(&mut lines, "specifier", install_ui::cyan(specifier));
            push_diagnostic_help(&mut lines, error);
            lines
        }
        lpm_common::LpmError::Env(reason) => diagnostic_lines("Env error", Some(reason), error),
        lpm_common::LpmError::EnvValidation(reason) => {
            diagnostic_lines("Environment validation failed", Some(reason), error)
        }
        lpm_common::LpmError::History { message, .. } => {
            diagnostic_lines("Local history error", Some(message), error)
        }
        lpm_common::LpmError::EnvHidden(context) => {
            let heading = match context.code {
                lpm_common::ENV_HIDDEN_DESTINATION_NOT_APPROVED => "Destination not approved",
                lpm_common::ENV_HIDDEN_REQUIRED_KEY_HIDDEN => "Required key hidden by LPM Vault",
                lpm_common::ENV_HIDDEN_WEAKEN_REFUSED => "Blocked by LPM Vault",
                _ => "Hidden by LPM Vault",
            };
            diagnostic_lines(heading, Some(&context.message), error)
        }
        lpm_common::LpmError::EnvBroker(context) => {
            let heading = match context.code {
                lpm_common::ENV_BROKER_MAC_LOCKED => "Your Mac is locked",
                lpm_common::ENV_BROKER_HELPER_OFF => "LPM Vault helper is off",
                lpm_common::ENV_BROKER_HELPER_IMPOSTOR => "LPM Vault helper verification failed",
                lpm_common::ENV_BROKER_SANDBOX_DETECTED => "Blocked by process sandbox",
                lpm_common::ENV_BROKER_SESSION_REFUSED => "Desktop session required",
                lpm_common::ENV_BROKER_APPROVAL_DECLINED
                | lpm_common::ENV_BROKER_APPROVAL_CANCELLED => "Env access approval required",
                _ => "LPM Vault helper error",
            };
            diagnostic_lines(heading, Some(&context.message), error)
        }
        lpm_common::LpmError::EnvWriteValidation(context) => {
            let heading = match context.code {
                lpm_common::ENV_SOURCE_CHANGED => "Schema changed before saving",
                lpm_common::ENV_PAYLOAD_CHANGED => "Vault changed before saving",
                _ => "Environment validation failed",
            };
            diagnostic_lines(heading, Some(&context.message), error)
        }
        lpm_common::LpmError::EnvNotFound(context) => {
            let heading = if context.missing_file.is_some() {
                "Configured environment file not found"
            } else {
                "Environment not found"
            };
            let mut lines = vec![SlimErrorLine::Failed(install_ui::TerminalLine::new(
                heading,
            ))];
            push_untrusted_detail(&mut lines, "reason", &context.message);
            push_untrusted_detail(&mut lines, "requested", &context.requested);
            if let Some(missing_file) = &context.missing_file {
                push_untrusted_detail(&mut lines, "file", missing_file);
            }
            if let Some(config_key) = &context.config_key {
                push_untrusted_detail(&mut lines, "config", config_key);
            }
            if !context.available.is_empty() {
                push_untrusted_detail(&mut lines, "available", &context.available.join(", "));
            }
            if let Some(suggestion) = &context.did_you_mean {
                push_untrusted_detail(&mut lines, "did you mean", suggestion);
            }
            if context.allow_missing_env_hint {
                push_detail(
                    &mut lines,
                    "hint",
                    install_ui::dim(
                        "Pass --allow-missing-env to proceed without a matching environment, or declare it in lpm.json.",
                    ),
                );
            } else if context.missing_file.is_some() {
                push_detail(
                    &mut lines,
                    "hint",
                    install_ui::dim(
                        "Create the configured file or update lpm.json (omit `file` under `environments.<name>` for CI-only environments).",
                    ),
                );
            }
            lines
        }
        lpm_common::LpmError::FmtPrettierConfigConflict(context) => {
            let mut lines = vec![SlimErrorLine::Failed(install_ui::TerminalLine::new(
                "Prettier configuration conflict",
            ))];
            push_untrusted_detail(&mut lines, "config", &context.prettier_config);
            push_untrusted_detail(&mut lines, "reason", &context.message);
            push_detail(
                &mut lines,
                "hint",
                install_ui::dim(
                    "Create .oxfmtrc.json with your formatting rules, or pass --use-oxfmt-defaults to format with Oxfmt defaults.",
                ),
            );
            lines
        }
        lpm_common::LpmError::EnvProjectRefused(reason) => {
            diagnostic_lines("This env project needs attention", Some(reason), error)
        }
        lpm_common::LpmError::PersonalOverridesUnreported(reason) => diagnostic_lines(
            "Couldn't report to the lpm that started this one",
            Some(reason),
            error,
        ),
        lpm_common::LpmError::EnvGeneration { reason, .. } => {
            diagnostic_lines("Environment generation failed", Some(reason), error)
        }
        lpm_common::LpmError::EngineMismatch(mismatch)
        | lpm_common::LpmError::RunEngineMismatch(mismatch) => {
            let lpm_common::EngineMismatchErrorContext {
                engine,
                required,
                actual,
                from,
            } = mismatch.as_ref();
            let mut lines = vec![SlimErrorLine::Failed(install_ui::TerminalLine::new(
                "Engine version mismatch",
            ))];
            push_detail(&mut lines, "engine", install_ui::yellow(engine));
            push_detail(&mut lines, "required", install_ui::cyan(required));
            push_detail(&mut lines, "actual", install_ui::cyan(actual));
            push_detail(&mut lines, "from", install_ui::dim(from));
            push_diagnostic_help(&mut lines, error);
            lines
        }
        lpm_common::LpmError::SelfUpdatePaused(reason) => {
            diagnostic_lines("Update check paused", Some(reason), error)
        }
        lpm_common::LpmError::SelfUpdateRateLimited(reason) => {
            diagnostic_lines("Update check rate-limited", Some(reason), error)
        }
        lpm_common::LpmError::ProvenanceVerification(reason) => {
            diagnostic_lines("Provenance verification failed", Some(reason), error)
        }
        lpm_common::LpmError::ProvenanceUnavailable(reason) => {
            diagnostic_lines("Provenance unavailable", Some(reason), error)
        }
        lpm_common::LpmError::SelfUpdate(reason)
        | lpm_common::LpmError::StandaloneSelfUpdate { reason, .. } => {
            diagnostic_lines("Self-update refused", Some(reason), error)
        }
        lpm_common::LpmError::SecurityFloor(reason) => {
            diagnostic_lines("Security floor refused", Some(reason), error)
        }
        lpm_common::LpmError::ManagedPolicyDenied(denied) => {
            let lpm_common::ManagedPolicyDeniedContext {
                message,
                policy_path,
                control,
                enforced,
                requested,
                source,
                findings,
                suggested_command,
            } = denied.as_ref();
            let mut lines = vec![SlimErrorLine::Failed(install_ui::TerminalLine::new(
                "Managed security policy denied",
            ))];
            push_multiline_detail(&mut lines, "reason", message);
            push_detail(&mut lines, "policy", install_ui::cyan(policy_path));
            push_detail(&mut lines, "control", install_ui::cyan(control));
            push_detail(&mut lines, "enforced", install_ui::cyan(enforced));
            push_detail(&mut lines, "requested", install_ui::yellow(requested));
            if let Some(source) = source {
                push_detail(&mut lines, "source", install_ui::dim(source));
            }
            for finding in findings {
                push_untrusted_detail(
                    &mut lines,
                    "finding",
                    &format!("{} looks like {}", finding.package, finding.similar_to),
                );
            }
            if let Some(suggested_command) = suggested_command {
                push_detail(&mut lines, "command", install_ui::yellow(suggested_command));
            }
            push_diagnostic_help(&mut lines, error);
            lines
        }
        lpm_common::LpmError::ReleaseAgeUnverifiable(ctx) => {
            let mut lines = vec![SlimErrorLine::Failed(install_ui::TerminalLine::new(
                "Release age unverifiable",
            ))];
            push_untrusted_detail(
                &mut lines,
                "package",
                &format!("{}@{}", ctx.package, ctx.version),
            );
            push_detail(&mut lines, "registry", install_ui::cyan(&ctx.registry_url));
            push_multiline_detail(&mut lines, "reason", &ctx.reason);
            push_multiline_detail(&mut lines, "opt-out", &ctx.allowed_opt_out);
            push_diagnostic_help(&mut lines, error);
            lines
        }
        lpm_common::LpmError::SecurityApprovalStore(reason) => {
            diagnostic_lines("Security approval store refused", Some(reason), error)
        }
        lpm_common::LpmError::SecurityApprovalRequired(approval) => {
            let lpm_common::SecurityApprovalRequiredErrorContext {
                message,
                requested_scopes,
                project_root,
                suggested_command,
            } = approval.as_ref();
            let mut lines = vec![SlimErrorLine::Failed(install_ui::TerminalLine::new(
                "Security approval required",
            ))];
            push_multiline_detail(&mut lines, "reason", message);
            if !requested_scopes.is_empty() {
                push_detail(
                    &mut lines,
                    "scopes",
                    install_ui::cyan(&requested_scopes.join(", ")),
                );
            }
            if let Some(project_root) = project_root {
                push_detail(&mut lines, "project", install_ui::cyan(project_root));
            }
            if let Some(suggested_command) = suggested_command {
                push_detail(&mut lines, "command", install_ui::yellow(suggested_command));
            }
            push_diagnostic_help(&mut lines, error);
            lines
        }
        lpm_common::LpmError::FocusExcludesTarget(reason) => {
            diagnostic_lines("Worktree focus excludes target", Some(reason), error)
        }
        lpm_common::LpmError::AffectedBaseNotFound { base_ref, detail } => {
            let reason = format!("git base ref '{base_ref}' not found: {detail}");
            diagnostic_lines("Affected base ref not found", Some(&reason), error)
        }
        lpm_common::LpmError::Cron { message, .. } => {
            let mut lines = vec![SlimErrorLine::Failed(install_ui::TerminalLine::new(
                "Cron command failed",
            ))];
            push_multiline_detail(&mut lines, "reason", message);
            push_diagnostic_help(&mut lines, error);
            lines
        }
        lpm_common::LpmError::UnknownConfigKey(info) => {
            let mut lines = vec![SlimErrorLine::Failed(install_ui::TerminalLine::new(
                "Unknown key in lpm.json",
            ))];
            push_detail(&mut lines, "path", install_ui::yellow(&info.path));
            if let Some(suggestion) = &info.did_you_mean {
                push_detail(
                    &mut lines,
                    "hint",
                    install_ui::cyan(&format!("did you mean '{suggestion}'?")),
                );
            }
            push_diagnostic_help(&mut lines, error);
            lines
        }
        lpm_common::LpmError::InvalidCacheEnv(info) => {
            let mut lines = vec![SlimErrorLine::Failed(install_ui::TerminalLine::new(
                "Invalid cacheEnv entry in lpm.json",
            ))];
            push_detail(&mut lines, "path", install_ui::yellow(&info.path));
            push_detail(&mut lines, "pattern", install_ui::cyan(&info.pattern));
            push_diagnostic_help(&mut lines, error);
            lines
        }
    }
}

fn resolution_error_lines(
    context: &lpm_common::ResolutionErrorContext,
    error: &lpm_common::LpmError,
) -> Vec<SlimErrorLine> {
    let mut lines = vec![SlimErrorLine::Failed(install_ui::TerminalLine::new(
        "Could not resolve dependencies",
    ))];
    push_detail(
        &mut lines,
        "package",
        install_ui::yellow(&context.package_request()),
    );
    if context.dependency != context.package {
        push_detail(
            &mut lines,
            "dependency",
            install_ui::cyan(&context.dependency),
        );
    }
    if let Some(required_by) = &context.required_by {
        push_detail(&mut lines, "required by", install_ui::yellow(required_by));
    }
    push_untrusted_detail(&mut lines, "reason", &context.reason);
    if let Some(available) = resolution_available_detail(context) {
        push_detail_line(&mut lines, "available", available);
    }
    if let Some(derivation) = &context.derivation {
        push_dimmed_multiline_detail(&mut lines, "because", derivation);
    }
    push_diagnostic_help(&mut lines, error);
    lines
}

fn resolution_available_detail(
    context: &lpm_common::ResolutionErrorContext,
) -> Option<install_ui::TerminalLine> {
    let count = context.available_versions?;
    let noun = if count == 1 { "version" } else { "versions" };
    let count = install_ui::status_ok(&count.to_string());
    match context.newest_version.as_deref() {
        Some(newest) => Some(install_ui::terminal_line!(
            "{} {}, newest {}",
            count,
            noun,
            install_ui::yellow(newest),
        )),
        None => Some(install_ui::terminal_line!("{} {}", count, noun)),
    }
}

/// A registry's refusal: which registry, its status, what it said, and the
/// advice that fits that registry. The registry's words were sanitized to
/// one bounded row when they were read; they still go through `field`.
fn registry_http_lines(answer: &lpm_common::RegistryHttpError) -> Vec<SlimErrorLine> {
    let mut lines = vec![SlimErrorLine::Failed(install_ui::terminal_line!(
        "{} answered {}",
        install_ui::field(answer.registry_host()),
        install_ui::red(&answer.status_line()),
    ))];
    if let Some(subject) = &answer.subject {
        push_detail(&mut lines, "package", install_ui::yellow(subject));
    }
    push_untrusted_detail(&mut lines, "reason", &answer.message);
    if let Some(note) = &answer.note {
        push_untrusted_detail(&mut lines, "note", note);
    }
    if let Some(code) = &answer.code {
        push_detail(&mut lines, "code", install_ui::field(code));
    }
    if let Some(notice) = &answer.notice {
        push_untrusted_detail(&mut lines, "notice", notice);
    }
    if let Some(wait) = answer
        .retry_after_secs
        .filter(|_| matches!(answer.status, 429 | 503))
    {
        push_detail(
            &mut lines,
            "retry after",
            install_ui::status_ok(&format!("{wait}s")),
        );
    }
    if let Some(request_id) = &answer.request_id {
        push_detail(&mut lines, "request id", install_ui::field(request_id));
    }
    if let Some(hint) = answer.hint() {
        push_dimmed_multiline_detail(&mut lines, "hint", &hint);
    }
    lines
}

fn npm_firewall_blocked_lines(
    blocked: &lpm_common::NpmFirewallBlockedErrorContext,
) -> Vec<SlimErrorLine> {
    match (blocked.source, blocked.packages.as_slice()) {
        (lpm_common::NpmFirewallBlockSource::Registry, [package]) => {
            npm_firewall_registry_refusal_lines(package)
        }
        _ => {
            let mut lines = vec![SlimErrorLine::Failed(install_ui::TerminalLine::new(
                "Blocked by LPM Firewall",
            ))];
            push_untrusted_detail(&mut lines, "reason", &blocked.to_string());
            push_block_explanation(&mut lines, blocked);
            lines
        }
    }
}

/// What a block error explains under its reason: unnamed blocks, versions a
/// rule let through, why a rule can't lift a block, and the command that
/// lets the rest through.
fn push_block_explanation(
    lines: &mut Vec<SlimErrorLine>,
    blocked: &lpm_common::NpmFirewallBlockedErrorContext,
) {
    push_unreported_block_lines(lines, blocked);
    push_bypassed_lines(lines, blocked);
    push_block_class_lines(lines, blocked);
    if let Some(reason) = &blocked.bypass_unavailable_reason {
        push_untrusted_detail(lines, "note", reason);
    }
    if let Some(command) = &blocked.bypass_command {
        push_detail(lines, "allow", install_ui::yellow(command));
    }
}

fn push_bypassed_lines(
    lines: &mut Vec<SlimErrorLine>,
    blocked: &lpm_common::NpmFirewallBlockedErrorContext,
) {
    crate::commands::install::note_firewall_bypasses_listed(&blocked.bypassed);
    for bypassed in &blocked.bypassed {
        push_untrusted_detail(
            lines,
            "allowed",
            &format!(
                "{}@{} by your bypass rule {}",
                bypassed.name, bypassed.version, bypassed.rule
            ),
        );
    }
}

fn push_unreported_block_lines(
    lines: &mut Vec<SlimErrorLine>,
    blocked: &lpm_common::NpmFirewallBlockedErrorContext,
) {
    if blocked.unattributed_count > 0 {
        push_detail(
            lines,
            "unnamed",
            install_ui::yellow(&format!(
                "{} of them blocked without a package name in the verdict response",
                blocked.unattributed_count
            )),
        );
    }
    if let Some(reason) = &blocked.unchecked_reason {
        push_untrusted_detail(
            lines,
            "unchecked",
            &format!("some packages weren't checked: {reason}"),
        );
    }
}

fn push_block_class_lines(
    lines: &mut Vec<SlimErrorLine>,
    blocked: &lpm_common::NpmFirewallBlockedErrorContext,
) {
    for package in &blocked.packages {
        match package.block_class.as_deref() {
            Some("malware") => push_untrusted_detail(
                lines,
                "malware",
                &format!(
                    "{} is flagged as malware; read its report first (`lpm firewall bypass add --help` explains `--allow-malware`)",
                    package.coordinate()
                ),
            ),
            Some("server_review") => push_untrusted_detail(
                lines,
                "held",
                &format!(
                    "{} is held for LPM review, which a local rule can't lift",
                    package.coordinate()
                ),
            ),
            _ => {}
        }
    }
}

/// The rows a command prints under its own line for a firewall block that
/// stopped a nested install: each blocked version with its report, unless
/// the install already listed them, then the unnamed and unchecked blocks and
/// why a malware or review block takes no plain rule.
pub(crate) fn npm_firewall_block_detail_lines(
    blocked: &lpm_common::NpmFirewallBlockedErrorContext,
    include_packages: bool,
) -> Vec<install_ui::TerminalLine> {
    let mut lines = Vec::with_capacity(blocked.packages.len() * 2 + 2);
    if include_packages {
        push_blocked_package_lines(&mut lines, blocked);
        push_bypassed_lines(&mut lines, blocked);
    }
    push_unreported_block_lines(&mut lines, blocked);
    push_block_class_lines(&mut lines, blocked);
    terminal_lines(lines)
}

/// Each blocked version with its report, for a command whose install ran
/// without showing them before the block error explains the rest.
pub(crate) fn npm_firewall_block_package_lines(
    blocked: &lpm_common::NpmFirewallBlockedErrorContext,
) -> Vec<install_ui::TerminalLine> {
    let mut lines = Vec::with_capacity(blocked.packages.len() * 2);
    push_blocked_package_lines(&mut lines, blocked);
    terminal_lines(lines)
}

/// The blocked versions and everything the block error would explain, for a
/// command that keeps going after its quiet install was blocked, as
/// `lpm doctor --fix` does.
pub(crate) fn npm_firewall_block_failure_lines(
    blocked: &lpm_common::NpmFirewallBlockedErrorContext,
) -> Vec<install_ui::TerminalLine> {
    let mut lines = Vec::with_capacity(blocked.packages.len() * 2 + blocked.bypassed.len() + 2);
    push_blocked_package_lines(&mut lines, blocked);
    push_block_explanation(&mut lines, blocked);
    terminal_lines(lines)
}

fn push_blocked_package_lines(
    lines: &mut Vec<SlimErrorLine>,
    blocked: &lpm_common::NpmFirewallBlockedErrorContext,
) {
    for package in &blocked.packages {
        push_untrusted_detail(
            lines,
            "blocked",
            &format!(
                "{} - {}",
                package.coordinate(),
                package.summary.as_deref().unwrap_or(&package.verdict)
            ),
        );
        if let Some(report_url) = &package.report_url {
            push_detail(lines, "report", install_ui::hyperlink(report_url));
        }
    }
}

fn socket_firewall_blocked_lines(
    blocked: &lpm_common::SocketFirewallBlockedErrorContext,
) -> Vec<SlimErrorLine> {
    let mut lines = Vec::with_capacity(blocked.packages.len() * 2 + 3);
    lines.push(SlimErrorLine::Failed(install_ui::TerminalLine::new(
        "Blocked by Socket.dev Firewall",
    )));
    push_untrusted_detail(&mut lines, "reason", &blocked.to_string());
    push_socket_blocked_package_lines(&mut lines, blocked);
    push_detail(
        &mut lines,
        "note",
        install_ui::dim(
            "your Socket.dev security policy decides what it blocks; change it on socket.dev, or turn the firewall off with `lpm config socket`",
        ),
    );
    lines
}

fn push_socket_blocked_package_lines(
    lines: &mut Vec<SlimErrorLine>,
    blocked: &lpm_common::SocketFirewallBlockedErrorContext,
) {
    for package in &blocked.packages {
        push_untrusted_detail(
            lines,
            "blocked",
            &format!("{} - {}", package.coordinate(), package.alerts.join(", ")),
        );
        push_detail(
            lines,
            "report",
            install_ui::hyperlink(&package.report_url()),
        );
    }
}

/// Each version the Socket.dev firewall blocked with its alerts and page,
/// for a command that reports a failed install and keeps going.
pub(crate) fn socket_firewall_block_lines(
    blocked: &lpm_common::SocketFirewallBlockedErrorContext,
) -> Vec<install_ui::TerminalLine> {
    let mut lines = Vec::with_capacity(blocked.packages.len() * 2);
    push_socket_blocked_package_lines(&mut lines, blocked);
    terminal_lines(lines)
}

fn terminal_lines(lines: Vec<SlimErrorLine>) -> Vec<install_ui::TerminalLine> {
    lines
        .into_iter()
        .map(|line| match line {
            SlimErrorLine::Failed(line)
            | SlimErrorLine::Detail(line)
            | SlimErrorLine::Cancelled(line) => line,
        })
        .collect()
}

fn npm_firewall_registry_refusal_lines(
    package: &lpm_common::NpmFirewallBlockedPackage,
) -> Vec<SlimErrorLine> {
    let mut lines = vec![
        SlimErrorLine::Failed(install_ui::terminal_line!(
            "Firewall blocked {}",
            install_ui::yellow(&package.coordinate()),
        )),
        SlimErrorLine::Detail(install_ui::terminal_line!(
            "  {} {}",
            install_ui::dim("verdict"),
            install_ui::yellow(&package.verdict),
        )),
        SlimErrorLine::Detail(install_ui::terminal_line!(
            "  {} {}",
            install_ui::dim("reason"),
            package.reason.as_str(),
        )),
    ];
    if let Some(decision_id) = &package.decision_id {
        lines.push(SlimErrorLine::Detail(install_ui::terminal_line!(
            "  {} {}",
            install_ui::dim("decision"),
            install_ui::cyan(decision_id),
        )));
    }
    if let Some(match_source) = &package.match_source {
        lines.push(SlimErrorLine::Detail(install_ui::terminal_line!(
            "  {} {}",
            install_ui::dim("match"),
            install_ui::cyan(match_source),
        )));
    }
    if let Some(report_url) = &package.report_url {
        lines.push(SlimErrorLine::Detail(install_ui::terminal_line!(
            "  {} {}",
            install_ui::dim("report"),
            install_ui::hyperlink(report_url),
        )));
    }
    lines.push(SlimErrorLine::Detail(install_ui::terminal_line!(
        "  {} {}",
        install_ui::dim("hint"),
        install_ui::dim("The package was not downloaded."),
    )));
    lines
}

fn diagnostic_lines(
    headline: &'static str,
    reason: Option<&str>,
    error: &lpm_common::LpmError,
) -> Vec<SlimErrorLine> {
    let mut lines = vec![SlimErrorLine::Failed(install_ui::TerminalLine::new(
        headline,
    ))];
    if let Some(reason) = reason {
        push_multiline_detail(&mut lines, "reason", reason);
    }
    push_diagnostic_help(&mut lines, error);
    lines
}

fn entitlement_error_lines(
    title: &'static str,
    message: &str,
    reason: Option<&str>,
    entitlement_source: Option<&str>,
    hint: &'static str,
) -> Vec<SlimErrorLine> {
    let mut lines = vec![
        SlimErrorLine::Failed(install_ui::TerminalLine::new(title)),
        SlimErrorLine::Detail(install_ui::terminal_line!(
            "  {} {}",
            install_ui::dim("reason"),
            message,
        )),
    ];
    if let Some(reason) = reason {
        lines.push(SlimErrorLine::Detail(install_ui::terminal_line!(
            "  {} {}",
            install_ui::dim("policy"),
            install_ui::cyan(reason),
        )));
    }
    if let Some(entitlement_source) = entitlement_source {
        lines.push(SlimErrorLine::Detail(install_ui::terminal_line!(
            "  {} {}",
            install_ui::dim("entitlement"),
            install_ui::cyan(entitlement_source),
        )));
    }
    lines.push(SlimErrorLine::Detail(install_ui::terminal_line!(
        "  {} {}",
        install_ui::dim("hint"),
        install_ui::dim(hint),
    )));
    lines
}

fn push_detail(
    lines: &mut Vec<SlimErrorLine>,
    label: &'static str,
    value: install_ui::TerminalFragment,
) {
    lines.push(SlimErrorLine::Detail(install_ui::terminal_line!(
        "  {} {}",
        install_ui::dim(label),
        value,
    )));
}

fn push_detail_line(
    lines: &mut Vec<SlimErrorLine>,
    label: &'static str,
    value: install_ui::TerminalLine,
) {
    lines.push(SlimErrorLine::Detail(install_ui::terminal_line!(
        "  {} {}",
        install_ui::dim(label),
        value,
    )));
}

fn push_untrusted_detail(lines: &mut Vec<SlimErrorLine>, label: &'static str, value: &str) {
    push_detail(lines, label, install_ui::field(value));
}

fn push_multiline_detail(lines: &mut Vec<SlimErrorLine>, label: &'static str, value: &str) {
    let masked = lpm_common::secret_mask::mask_active_str(value);
    let mut non_empty = masked.lines().filter(|line| !line.trim().is_empty());
    if let Some(first) = non_empty.next() {
        push_untrusted_detail(lines, label, first);
    }
    for line in non_empty {
        lines.push(SlimErrorLine::Detail(install_ui::terminal_line!(
            "    {}", line,
        )));
    }
}

fn push_diagnostic_help(lines: &mut Vec<SlimErrorLine>, error: &lpm_common::LpmError) {
    if let Some(help) = error.help() {
        push_dimmed_multiline_detail(lines, "hint", &help.to_string());
    }
}

fn push_captured_output(lines: &mut Vec<SlimErrorLine>, label: &'static str, output: &str) {
    if output.trim().is_empty() {
        return;
    }
    let masked = lpm_common::secret_mask::mask_active_str(output);
    push_dimmed_multiline_detail(lines, label, masked.trim_end());
}

fn push_dimmed_multiline_detail(lines: &mut Vec<SlimErrorLine>, label: &'static str, value: &str) {
    let mut non_empty = value.lines().filter(|line| !line.trim().is_empty());
    if let Some(first) = non_empty.next() {
        push_detail(lines, label, install_ui::dim(first));
    }
    for line in non_empty {
        lines.push(SlimErrorLine::Detail(install_ui::terminal_line!(
            "    {}",
            install_ui::dim(line),
        )));
    }
}

#[derive(Clone, Copy)]
enum ClapDetailStyle {
    Command,
    Value,
}

fn push_clap_context_detail(
    lines: &mut Vec<SlimErrorLine>,
    label: &'static str,
    error: &clap::Error,
    kind: clap::error::ContextKind,
    style: ClapDetailStyle,
) {
    let values = clap_context_values(error, kind);
    if values.is_empty() {
        return;
    }

    let joined = values.join(", ");
    let styled = match style {
        ClapDetailStyle::Command => install_ui::yellow(&joined),
        ClapDetailStyle::Value => install_ui::cyan(&joined),
    };
    push_detail(lines, label, styled);
}

fn clap_context_first(error: &clap::Error, kind: clap::error::ContextKind) -> Option<String> {
    clap_context_values(error, kind).into_iter().next()
}

fn strip_usage_wrappers(token: &str) -> &str {
    let trimmed = token.trim();
    let trimmed = trimmed.strip_suffix("...").unwrap_or(trimmed);
    trimmed.trim_matches(|c| matches!(c, '[' | ']' | '\'' | '"' | '`'))
}

fn is_suppressed_security_suggestion(flag: &str) -> bool {
    let trimmed = strip_usage_wrappers(flag);
    let name = trimmed.split_once('=').map_or(trimmed, |(f, _)| f);
    matches!(
        name,
        "--no-sandbox"
            | "--yolo"
            | "--insecure"
            | "--allow-new"
            | "--ignore-provenance-drift"
            | "--ignore-provenance-drift-all"
            | "--unverified-provenance"
            | "--unverified-provenance-all"
            | "--allow-secrets"
            | "--allow-ts-exports"
            | "--trust-committed-approvals"
            | "--trust-manifest-hash"
            | "--no-verify-deps"
            | "--no-env-check"
            | "--no-engine-strict"
            | "--no-audit-after-install"
            | "--no-security-summary"
            | "--no-frozen-lockfile"
            | "--no-provenance"
            | "--allow-unverified"
            | "--allow-registry-change"
            | "--allow-ca-bootstrap"
            | "--skip-verify"
            | "--no-name-constraints"
            | "--force"
            | "-f"
    )
}

fn suppressed_flag_takes_value(flag: &str) -> bool {
    let trimmed = strip_usage_wrappers(flag);
    if trimmed.contains('=') {
        return false;
    }
    matches!(
        trimmed,
        "--ignore-provenance-drift" | "--unverified-provenance" | "--trust-manifest-hash"
    )
}

fn curated_npm_flag_hint(invalid_arg: &str, command_path: &[&str]) -> Option<&'static str> {
    let flag = invalid_arg
        .trim()
        .split_once('=')
        .map_or(invalid_arg.trim(), |(f, _)| f);
    if command_path.is_empty() {
        return match flag {
            "--filter" | "-F" => Some(
                "Place `--filter <pattern>` after the subcommand (for example, `lpm run build --filter web`).",
            ),
            "-r" | "--recursive" => Some(
                "Use `--all` after the subcommand to run across all workspace packages (for example, `lpm run build --all`).",
            ),
            _ => None,
        };
    }
    if command_path.first().copied() == Some("add") {
        return match flag {
            "-D" | "--dev" | "--save-dev" => Some(
                "`lpm add` copies source files into your project. To install a dev dependency, run `lpm install -D <pkg>`.",
            ),
            "-w" | "-W" | "--workspace-root" => Some(
                "`lpm add` copies source files into your project. To install a workspace root dependency, run `lpm install -w <pkg>`.",
            ),
            "-E" | "--save-exact" | "--save" | "--no-save" | "-O" | "--save-optional"
            | "--save-peer" => Some(
                "`lpm add` copies source files into your project. To install package dependencies, run `lpm install <pkg>` (see `lpm install --help`).",
            ),
            _ => None,
        };
    }
    if command_path.first().copied() == Some("run") {
        return match flag {
            "-r" | "--recursive" => Some(
                "Use `--all` to run a script across all workspace packages (`lpm run <script> --all`).",
            ),
            "-F" => Some(
                "Use `--filter <pattern>` after `lpm run` (for example, `lpm run build --filter web`).",
            ),
            "--if-present" => Some(
                "Workspace runs (`lpm run --all <script>`) automatically skip members without the script; run `lpm run` to list available scripts.",
            ),
            "--silent" | "-s" => Some("Omit `--silent`, or pass `--json` for structured output."),
            _ => None,
        };
    }
    if command_path.first().copied() == Some("dlx") {
        return match flag {
            "-y" | "--yes" => Some("`lpm dlx` runs without a download prompt; omit `-y`."),
            "-p" | "--package" => Some(
                "Pass the package name directly as the first argument (`lpm dlx <pkg> [args...]`).",
            ),
            _ => None,
        };
    }
    let is_install_like = matches!(
        command_path.first().copied(),
        Some("install" | "i" | "ci" | "upgrade" | "update")
    );
    if !is_install_like {
        return None;
    }
    match flag {
        "--save-exact" | "-E" => Some(
            "Use `--exact` to save an exact version in package.json (or set `save-exact = true` in lpm.toml).",
        ),
        "-W" | "--ignore-workspace-root-check" => {
            Some("Use `-w` (`--workspace-root`) to install a dependency at the workspace root.")
        }
        "--no-optional" => Some("Use `--omit=optional` to skip optional dependencies."),
        "--latest" => Some("Use `--major` with `lpm upgrade` to upgrade across major versions."),
        "--immutable" => {
            Some("Use `--frozen-lockfile` (or `lpm ci`) for immutable lockfile installs.")
        }
        "--silent" | "-s" => Some("Omit `--silent`, or pass `--json` for structured output."),
        "--save" => Some("LPM saves packages to `dependencies` by default; omit `--save`."),
        "--no-save" => Some(
            "Use `lpm dlx <pkg>` to run a package without modifying package.json, or run `lpm install --help`.",
        ),
        "--ignore-scripts" => Some(
            "LPM denies dependency lifecycle scripts by default; omit `--ignore-scripts` or pass `--policy=deny`.",
        ),
        "--ignore-engines" => Some(
            "Check the package's `engines.node` requirement or run `lpm install --help` for options.",
        ),
        "--legacy-peer-deps" => Some(
            "LPM resolves peer dependencies automatically; omit `--legacy-peer-deps` or run `lpm install --help`.",
        ),
        _ => None,
    }
}

fn strip_suppressed_flags_from_usage(usage: &str) -> String {
    let tokens: Vec<&str> = usage.split_whitespace().collect();
    let mut kept = Vec::with_capacity(tokens.len());
    let mut idx = 0;
    while idx < tokens.len() {
        let token = tokens[idx];
        if is_suppressed_security_suggestion(token) {
            let token_without_repeat = token.strip_suffix("...").unwrap_or(token);
            let next_without_repeat = tokens
                .get(idx + 1)
                .map(|next| next.strip_suffix("...").unwrap_or(next));
            let bracketed_pair = token.starts_with('[')
                && !token_without_repeat.ends_with(']')
                && next_without_repeat.is_some_and(|next| next.ends_with(']'));
            let value_placeholder = suppressed_flag_takes_value(token)
                && next_without_repeat.is_some_and(|next| {
                    let placeholder = next.trim_end_matches(']');
                    placeholder.starts_with('<') && placeholder.ends_with('>')
                });
            if bracketed_pair || value_placeholder {
                idx += 2;
            } else {
                idx += 1;
            }
            continue;
        }
        kept.push(token);
        idx += 1;
    }
    kept.join(" ")
}

fn is_plausible_flag_suggestion(invalid_arg: &str, suggestion: &str) -> bool {
    let invalid = strip_usage_wrappers(invalid_arg)
        .split_once('=')
        .map_or(strip_usage_wrappers(invalid_arg), |(f, _)| f)
        .trim_start_matches('-');
    let candidate = strip_usage_wrappers(suggestion)
        .split_once('=')
        .map_or(strip_usage_wrappers(suggestion), |(f, _)| f)
        .trim_start_matches('-');
    if invalid.is_empty() || candidate.is_empty() {
        return false;
    }
    let a = invalid.to_ascii_lowercase();
    let b = candidate.to_ascii_lowercase();
    let max_distance = (a.chars().count().max(b.chars().count()) / 3).clamp(1, 2);
    lpm_common::damerau_levenshtein(&a, &b) <= max_distance
}

fn clap_context_values(error: &clap::Error, kind: clap::error::ContextKind) -> Vec<String> {
    let Some(value) = error.get(kind) else {
        return Vec::new();
    };

    let mut values = match value {
        clap::error::ContextValue::None => Vec::new(),
        clap::error::ContextValue::Bool(value) => vec![value.to_string()],
        clap::error::ContextValue::String(value) => one_non_empty(value),
        clap::error::ContextValue::Strings(values) => values
            .iter()
            .filter_map(|value| non_empty_plain(value))
            .collect(),
        clap::error::ContextValue::StyledStr(value) => one_non_empty(&value.to_string()),
        clap::error::ContextValue::StyledStrs(values) => values
            .iter()
            .filter_map(|value| non_empty_plain(&value.to_string()))
            .collect(),
        clap::error::ContextValue::Number(value) => vec![value.to_string()],
        _ => one_non_empty(&value.to_string()),
    };
    if kind == clap::error::ContextKind::SuggestedArg {
        let invalid_arg = clap_context_first(error, clap::error::ContextKind::InvalidArg);
        values.retain(|suggestion| {
            !is_suppressed_security_suggestion(suggestion)
                && invalid_arg
                    .as_deref()
                    .is_none_or(|invalid| is_plausible_flag_suggestion(invalid, suggestion))
        });
    }
    values
}

fn one_non_empty(value: &str) -> Vec<String> {
    non_empty_plain(value).into_iter().collect()
}

fn non_empty_plain(value: &str) -> Option<String> {
    let plain = console::strip_ansi_codes(value);
    let plain = lpm_http::redact_urls_in_text(plain.trim()).into_owned();
    (!plain.is_empty()).then_some(plain)
}

fn clap_usage(error: &clap::Error) -> Option<String> {
    clap_context_first(error, clap::error::ContextKind::Usage).map(|usage| {
        let usage = usage
            .strip_prefix("Usage:")
            .unwrap_or(&usage)
            .trim()
            .to_owned();
        strip_suppressed_flags_from_usage(&normalize_clap_program_name(&usage))
    })
}

fn normalize_clap_program_name(usage: &str) -> String {
    if let Some(rest) = usage.strip_prefix("lpm-rs ") {
        format!("lpm {rest}")
    } else if usage == "lpm-rs" {
        "lpm".to_owned()
    } else {
        usage.to_owned()
    }
}

fn clap_error_reason(error: &clap::Error) -> String {
    let rendered = error.render().to_string();
    let rendered = console::strip_ansi_codes(&rendered);
    let rendered = lpm_http::redact_urls_in_lines(&rendered);
    for line in rendered.lines() {
        let trimmed = line.trim();
        if let Some(reason) = trimmed.strip_prefix("error: ") {
            return reason.to_owned();
        }
    }

    if error.kind() == clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand {
        let subcommands = extract_help_subcommands(&rendered);
        if !subcommands.is_empty() {
            return format!(
                "missing subcommand; expected one of: {}",
                subcommands.join(", ")
            );
        }
        return clap_error_kind_fallback(error.kind()).to_owned();
    }

    for line in rendered.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("Usage:")
            || trimmed.starts_with("For more information, try")
        {
            continue;
        }
        return trimmed.to_owned();
    }

    clap_error_kind_fallback(error.kind()).to_owned()
}

fn extract_help_subcommands(rendered: &str) -> Vec<&str> {
    let mut in_commands = false;
    let mut names = Vec::new();
    for line in rendered.lines() {
        let trimmed = line.trim();
        if trimmed == "Commands:" {
            in_commands = true;
            continue;
        }
        if !in_commands {
            continue;
        }
        if trimmed.is_empty() {
            if !names.is_empty() {
                break;
            }
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            break;
        }
        if let Some(first) = trimmed.split_whitespace().next()
            && first != "help"
            && !first.starts_with('-')
        {
            names.push(first.trim_end_matches(','));
        }
    }
    names
}

fn clap_error_kind_fallback(kind: clap::error::ErrorKind) -> &'static str {
    match kind {
        clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => {
            "required command line input was missing"
        }
        clap::error::ErrorKind::Io => "command line parser I/O failed",
        clap::error::ErrorKind::Format => "command line parser formatting failed",
        _ => kind.as_str().unwrap_or("invalid command line"),
    }
}

fn clap_error_kind_code(kind: clap::error::ErrorKind) -> &'static str {
    match kind {
        clap::error::ErrorKind::InvalidValue => "invalid_value",
        clap::error::ErrorKind::UnknownArgument => "unknown_argument",
        clap::error::ErrorKind::InvalidSubcommand => "invalid_subcommand",
        clap::error::ErrorKind::NoEquals => "missing_equals",
        clap::error::ErrorKind::ValueValidation => "value_validation",
        clap::error::ErrorKind::TooManyValues => "too_many_values",
        clap::error::ErrorKind::TooFewValues => "too_few_values",
        clap::error::ErrorKind::WrongNumberOfValues => "wrong_number_of_values",
        clap::error::ErrorKind::ArgumentConflict => "argument_conflict",
        clap::error::ErrorKind::MissingRequiredArgument => "missing_required_argument",
        clap::error::ErrorKind::MissingSubcommand => "missing_subcommand",
        clap::error::ErrorKind::InvalidUtf8 => "invalid_utf8",
        clap::error::ErrorKind::DisplayHelp => "display_help",
        clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => {
            "display_help_on_missing_argument_or_subcommand"
        }
        clap::error::ErrorKind::DisplayVersion => "display_version",
        clap::error::ErrorKind::Io => "io",
        clap::error::ErrorKind::Format => "format",
        _ => "unknown",
    }
}

fn clap_help_hint(error: &clap::Error, fallback: Option<&str>) -> String {
    let fallback_hint = || {
        lpm_http::redact_urls_in_text(fallback.unwrap_or("Run `lpm --help` for usage."))
            .into_owned()
    };
    let usage = clap_usage(error);
    let mut command_path: Vec<&str> = Vec::new();
    if let Some(usage) = usage.as_deref() {
        let mut parts = usage.split_whitespace();
        let _program = parts.next();
        for part in parts {
            if part.starts_with('-') || part.starts_with('[') || part.starts_with('<') {
                break;
            }
            command_path.push(part);
        }
    }

    if let Some(invalid_arg) = clap_context_first(error, clap::error::ContextKind::InvalidArg) {
        if let Some(curated) = curated_npm_flag_hint(&invalid_arg, &command_path) {
            return curated.to_owned();
        }
        if command_path.first().copied() == Some("run")
            && error.kind() == clap::error::ErrorKind::UnknownArgument
            && invalid_arg.starts_with('-')
        {
            return format!(
                "To forward `{invalid_arg}` to a script, place it after a single script name (`lpm run <script> {invalid_arg}`) or after `--` (`lpm run <scripts...> -- {invalid_arg}`). Run `lpm run --help` for LPM flags."
            );
        }
    }

    if command_path.is_empty() {
        fallback_hint()
    } else {
        format!(
            "Run `lpm {} --help` for command usage.",
            command_path.join(" ")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn global_token_conflicts_with_login_environment_import() {
        let cli = Cli::try_parse_from([
            "lpm",
            "--token",
            "github-token",
            "login",
            "--github",
            "--save-env-token",
        ])
        .expect("clap parses a global token before post-parse validation");

        let error = post_parse_error(&cli)
            .expect("global --token and --save-env-token must be rejected together");
        assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn setup_ci_registry_flag_scan_detects_every_explicit_form() {
        for args in [
            vec!["lpm", "--registry", "https://registry.example"],
            vec!["lpm", "--registry=https://registry.example"],
            vec![
                "lpm",
                "setup",
                "ci",
                "npmrc",
                "-r",
                "https://registry.example",
            ],
            vec!["lpm", "setup", "ci", "npmrc", "-rhttps://registry.example"],
        ] {
            assert!(argv_has_setup_ci_registry_flag(args));
        }
    }

    #[test]
    fn setup_ci_registry_flag_scan_ignores_argv_without_registry_flags() {
        assert!(!argv_has_setup_ci_registry_flag([
            "lpm",
            "setup",
            "ci",
            "github-actions"
        ]));
    }

    fn plain_slim_line(line: &SlimErrorLine) -> String {
        let raw = match line {
            SlimErrorLine::Failed(message)
            | SlimErrorLine::Detail(message)
            | SlimErrorLine::Cancelled(message) => message,
        };
        console::strip_ansi_codes(raw).into_owned()
    }

    const CREDENTIAL_URL: &str =
        "https://lpm-test-user:lpm-test-secret@example.invalid/?token=lpm-test-token";

    /// The terminal rows and the JSON envelope `error` renders, after
    /// asserting that neither repeats a part of [`CREDENTIAL_URL`] that
    /// holds a secret.
    fn clap_error_without_secrets(
        error: &clap::Error,
        help_hint: Option<&str>,
    ) -> (String, serde_json::Value) {
        let terminal = slim_clap_error_lines(error, help_hint)
            .iter()
            .map(plain_slim_line)
            .collect::<Vec<_>>()
            .join("\n");
        let json = clap_error_json(error, help_hint);
        for secret in ["lpm-test-user", "lpm-test-secret", "lpm-test-token"] {
            assert!(!terminal.contains(secret), "{secret} in:\n{terminal}");
            assert!(!json.to_string().contains(secret), "{secret} in: {json:#}");
        }
        (terminal, json)
    }

    #[test]
    fn a_mistyped_url_flag_is_reported_without_the_url_credentials() {
        let typo = format!("--{CREDENTIAL_URL}");
        let Err(error) = Cli::try_parse_from(["lpm", "setup", "ci", "--registry", &typo]) else {
            panic!("a URL typed as a flag must not parse");
        };
        assert!(
            error.render().to_string().contains("lpm-test-secret"),
            "the parser's own error repeats the URL, so the redaction is under test"
        );

        let (terminal, json) = clap_error_without_secrets(&error, None);

        assert_eq!(json["kind"], "unknown_argument", "{json:#}");
        assert_eq!(json["argument"], "--https://example.invalid/", "{json:#}");
        assert_eq!(
            json["error"], "unexpected argument '--https://example.invalid/' found",
            "{json:#}"
        );
        assert!(
            terminal.contains("--https://example.invalid/"),
            "{terminal}"
        );
    }

    #[test]
    fn a_url_given_to_a_flag_with_fixed_values_is_reported_without_its_credentials() {
        let Err(error) = Cli::try_parse_from(["lpm", "--color", CREDENTIAL_URL, "install"]) else {
            panic!("a URL is not a color mode");
        };

        let (terminal, json) = clap_error_without_secrets(&error, None);

        assert_eq!(json["kind"], "invalid_value", "{json:#}");
        assert_eq!(json["value"], "https://example.invalid/", "{json:#}");
        assert!(json["valid_values"].is_array(), "{json:#}");
        assert!(terminal.contains("https://example.invalid/"), "{terminal}");
    }

    #[test]
    fn a_url_ending_a_parse_error_line_keeps_its_closing_quote_and_not_the_next_line() {
        let Err(error) = Cli::try_parse_from(["lpm", "store", CREDENTIAL_URL]) else {
            panic!("a URL is not a store action");
        };
        assert!(
            error.render().to_string().contains("'\n"),
            "the URL ends its line in the parser's own error, so the line end is under test"
        );

        let (terminal, json) = clap_error_without_secrets(&error, None);

        assert_eq!(
            json["error"], "unrecognized subcommand 'https://example.invalid/'",
            "{json:#}"
        );
        assert!(
            terminal.contains("unrecognized subcommand 'https://example.invalid/'"),
            "{terminal}"
        );
    }

    #[test]
    fn a_help_hint_built_from_a_url_argument_is_reported_without_its_credentials() {
        let error = clap::Error::raw(
            clap::error::ErrorKind::InvalidSubcommand,
            format!("unrecognized subcommand '{CREDENTIAL_URL}'"),
        );
        let hint = format!("Run `lpm {CREDENTIAL_URL} --help` for command usage.");

        let (_, json) = clap_error_without_secrets(&error, Some(&hint));

        assert_eq!(
            json["hint"], "Run `lpm https://example.invalid/ --help` for command usage.",
            "{json:#}"
        );
    }

    #[test]
    fn slim_error_lines_render_firewall_block_as_contract_rows() {
        let error = lpm_common::LpmError::NpmFirewallBlocked(Box::new(
            lpm_common::NpmFirewallBlockedErrorContext::registry(
                lpm_common::NpmFirewallBlockedPackage {
                    name: "is-number".into(),
                    version: Some("7.0.0".into()),
                    verdict: "malicious".into(),
                    reason: "product_default policy maps malicious to block".into(),
                    decision_id: Some("decision-1".into()),
                    match_source: Some("package".into()),
                    policy_group: None,
                    summary: None,
                    report_url: None,
                    block_class: None,
                    bypassable: false,
                },
            ),
        ));

        let lines = slim_error_lines(&error);
        let plain: Vec<_> = lines.iter().map(plain_slim_line).collect();

        assert_eq!(plain[0], "Firewall blocked is-number@7.0.0");
        assert_eq!(plain[1], "  verdict malicious");
        assert_eq!(
            plain[2],
            "  reason product_default policy maps malicious to block"
        );
        assert_eq!(plain[3], "  decision decision-1");
        assert_eq!(plain[4], "  match package");
        assert_eq!(plain[5], "  hint The package was not downloaded.");
    }

    fn preflight_block(unattributed_count: u64) -> lpm_common::LpmError {
        lpm_common::LpmError::NpmFirewallBlocked(Box::new(
            lpm_common::NpmFirewallBlockedErrorContext {
                source: lpm_common::NpmFirewallBlockSource::Preflight,
                packages: vec![lpm_common::NpmFirewallBlockedPackage {
                    name: "foldrun".into(),
                    version: Some("32.8.2".into()),
                    verdict: "malicious".into(),
                    reason: "client policy maps lpm_ai_agent_control_surface to block".into(),
                    decision_id: Some("req:1".into()),
                    match_source: Some("package".into()),
                    policy_group: Some("lpm_ai_agent_control_surface".into()),
                    summary: Some("`foldrun talk` can send a credential to a gateway.".into()),
                    report_url: Some("https://firewall.lpm.dev/npm/foldrun/v/32.8.2".into()),
                    block_class: Some("policy".into()),
                    bypassable: true,
                }],
                unattributed_count,
                unchecked_reason: None,
                bypassed: Vec::new(),
                bypass_command: Some("lpm firewall bypass add \"foldrun@32.8.2\"".into()),
                bypass_unavailable_reason: None,
            },
        ))
    }

    #[test]
    fn block_detail_lines_list_versions_only_where_the_install_did_not() {
        let lpm_common::LpmError::NpmFirewallBlocked(blocked) = preflight_block(1) else {
            unreachable!("preflight_block builds a firewall block");
        };
        let plain = |include_packages| {
            npm_firewall_block_detail_lines(&blocked, include_packages)
                .iter()
                .map(|line| console::strip_ansi_codes(line).into_owned())
                .collect::<Vec<_>>()
        };

        assert_eq!(
            plain(true)[0],
            "  blocked foldrun@32.8.2 - `foldrun talk` can send a credential to a gateway."
        );
        assert_eq!(
            plain(false),
            ["  unnamed 1 of them blocked without a package name in the verdict response"]
        );
    }

    #[test]
    fn slim_error_lines_title_a_preflight_block_as_blocked_by_lpm_firewall() {
        let lines = slim_error_lines(&preflight_block(0));
        let plain: Vec<_> = lines.iter().map(plain_slim_line).collect();

        assert_eq!(
            plain,
            [
                "Blocked by LPM Firewall",
                "  reason 1 package blocked by LPM Firewall",
                "  allow lpm firewall bypass add \"foldrun@32.8.2\"",
            ]
        );
    }

    #[test]
    fn slim_error_lines_count_preflight_blocks_without_a_package_name() {
        let lines = slim_error_lines(&preflight_block(2));
        let plain: Vec<_> = lines.iter().map(plain_slim_line).collect();

        assert_eq!(plain[1], "  reason 3 packages blocked by LPM Firewall");
        assert_eq!(
            plain[2],
            "  unnamed 2 of them blocked without a package name in the verdict response"
        );
    }

    #[test]
    fn json_error_envelope_lists_every_package_the_firewall_blocked() {
        let json = json_error_value(&preflight_block(1));

        assert_eq!(json["success"], false);
        assert_eq!(json["error_code"], "npm_firewall_blocked");
        assert_eq!(json["error"]["code"], "NPM_FIREWALL_BLOCKED");
        assert_eq!(json["error"]["source"], "preflight");
        assert_eq!(json["error"]["blocked_count"], 2);
        assert_eq!(json["error"]["unattributed_count"], 1);
        assert_eq!(
            json["error"]["message"],
            "2 packages blocked by LPM Firewall"
        );
        let package = &json["error"]["packages"][0];
        assert_eq!(package["name"], "foldrun");
        assert_eq!(package["version"], "32.8.2");
        assert_eq!(package["policy"]["group"], "lpm_ai_agent_control_surface");
        assert_eq!(
            package["display"]["report_url"],
            "https://firewall.lpm.dev/npm/foldrun/v/32.8.2"
        );
    }

    #[test]
    fn slim_error_lines_render_entitlement_denial_as_contract_rows() {
        let error = lpm_common::LpmError::UpstreamProxyEntitlementRequired {
            message: "A Pro account or active org membership is required.".into(),
            reason: Some("personal_plan_not_eligible".into()),
            entitlement_source: None,
        };

        let lines = slim_error_lines(&error);
        let plain: Vec<_> = lines.iter().map(plain_slim_line).collect();

        assert_eq!(plain[0], "Upstream npm proxy access denied");
        assert_eq!(
            plain[1],
            "  reason A Pro account or active org membership is required."
        );
        assert_eq!(plain[2], "  policy personal_plan_not_eligible");
        assert_eq!(
            plain[3],
            "  hint Use a Pro/org token, or route standalone npm packages directly to npm."
        );
    }

    #[test]
    fn slim_error_lines_render_firewall_entitlement_denial_as_contract_rows() {
        let error = lpm_common::LpmError::NpmFirewallEntitlementRequired {
            message: "A Pro account or active org membership is required.".into(),
            reason: Some("personal_plan_not_eligible".into()),
            entitlement_source: Some("personal".into()),
        };

        let lines = slim_error_lines(&error);
        let plain: Vec<_> = lines.iter().map(plain_slim_line).collect();

        assert_eq!(plain[0], "NPM firewall access denied");
        assert_eq!(
            plain[1],
            "  reason A Pro account or active org membership is required."
        );
        assert_eq!(plain[2], "  policy personal_plan_not_eligible");
        assert_eq!(plain[3], "  entitlement personal");
        assert_eq!(
            plain[4],
            "  hint Use a Pro/org token for npm firewall checks, or set [firewall].mode = \"off\"."
        );
    }

    #[test]
    fn slim_error_lines_render_script_errors_without_miette_frame() {
        let error = lpm_common::LpmError::Script(
            "--workspace-concurrency requires --all, --filter, --filter-prod, or --affected".into(),
        );

        let lines = slim_error_lines(&error);
        let plain: Vec<_> = lines.iter().map(plain_slim_line).collect();

        assert_eq!(plain[0], "Script error");
        assert_eq!(
            plain[1],
            "  reason --workspace-concurrency requires --all, --filter, --filter-prod, or --affected"
        );
        assert!(
            plain.iter().all(|line| !line.contains("Error:")),
            "slim error rows must not include miette framing: {plain:?}"
        );
    }

    #[test]
    fn dependency_build_error_uses_its_own_headline_code_and_help() {
        let error = lpm_common::LpmError::DependencyBuild("1 package(s) failed to build".into());

        let plain: Vec<_> = slim_error_lines(&error)
            .iter()
            .map(plain_slim_line)
            .collect();
        assert_eq!(plain[0], "Dependency build error");
        assert_eq!(plain[1], "  reason 1 package(s) failed to build");
        assert!(
            plain
                .iter()
                .all(|line| !line.contains("package.json scripts")),
            "dependency build error must not point to project scripts: {plain:?}"
        );
        assert_eq!(error.error_code(), "dependency_build");
    }

    #[test]
    fn slim_error_lines_render_env_errors_without_script_guidance() {
        let error = lpm_common::LpmError::Env("env keys must match [A-Za-z_][A-Za-z0-9_]*".into());

        let plain: Vec<_> = slim_error_lines(&error)
            .iter()
            .map(plain_slim_line)
            .collect();

        assert_eq!(
            plain,
            [
                "Env error",
                "  reason env keys must match [A-Za-z_][A-Za-z0-9_]*"
            ]
        );
    }

    #[test]
    fn slim_error_lines_render_project_layout_without_store_repair_guidance() {
        let error = lpm_common::LpmError::ProjectLayout(
            "project node_modules must be a real directory, but /repo/node_modules is a symlink"
                .into(),
        );

        let lines = slim_error_lines(&error);
        let plain: Vec<_> = lines.iter().map(plain_slim_line).collect();

        assert_eq!(plain[0], "Project layout error");
        assert_eq!(
            plain[1],
            "  reason project node_modules must be a real directory, but /repo/node_modules is a symlink"
        );
        assert!(
            plain[2].contains("lpm doctor --fix"),
            "project layout hint must explain the local repair: {plain:?}"
        );
        assert!(
            plain
                .iter()
                .all(|line| !line.contains("store clean") && !line.contains("cache prune")),
            "project layout output must not recommend global store repair: {plain:?}"
        );
    }

    #[test]
    fn an_env_error_that_is_a_refusal_or_an_unreported_access_keeps_its_own_code() {
        let unlinked = lpm_vault::UnlinkedFolder {
            vault_id: "fixture-vault".to_owned(),
            folder: std::path::PathBuf::from("/fixture/folder"),
            project_name: None,
            linked_folders: Vec::new(),
        };
        let refusal = classified(&lpm_common::LpmError::Env(unlinked.refusal()))
            .expect("a refusal is classified");
        assert_eq!(
            json_error_value(&refusal)["error_code"],
            "env_project_refused"
        );

        let unreported = classified(&lpm_common::LpmError::Env(
            "LPM_PERSONAL_OVERRIDES_MARKER names /fixture/marker, where an entry can't be added"
                .to_owned(),
        ))
        .expect("an unreported access is classified");
        assert_eq!(
            json_error_value(&unreported)["error_code"],
            "personal_overrides_unreported"
        );

        assert!(classified(&lpm_common::LpmError::Env("disk full".to_owned())).is_none());
        assert!(classified(&lpm_common::LpmError::EnvValidation(unlinked.refusal())).is_none());
    }

    #[test]
    fn project_layout_json_error_uses_a_dedicated_code() {
        let error = lpm_common::LpmError::ProjectLayout("project node_modules is a symlink".into());

        let envelope = json_error_value(&error);

        assert_eq!(envelope["success"], serde_json::json!(false));
        assert_eq!(envelope["error_code"], serde_json::json!("project_layout"));
        assert_eq!(
            envelope["error"],
            serde_json::json!("project layout error: project node_modules is a symlink")
        );
    }

    #[test]
    fn each_area_failure_renders_its_own_title_and_code_without_a_fixed_hint() {
        use lpm_common::LpmError;
        for (error, title, code, envelope) in [
            (
                LpmError::Global("x".into()),
                "Global package error",
                "global",
                "global package error: x",
            ),
            (
                LpmError::Patch("x".into()),
                "Patch error",
                "patch",
                "patch error: x",
            ),
            (
                LpmError::Dev("x".into()),
                "lpm dev error",
                "dev",
                "lpm dev error: x",
            ),
            (
                LpmError::Release("x".into()),
                "Release error",
                "release",
                "release error: x",
            ),
            (
                LpmError::Migrate("x".into()),
                "Migration error",
                "migrate",
                "migration error: x",
            ),
            (
                LpmError::Deploy("x".into()),
                "Deploy error",
                "deploy",
                "deploy error: x",
            ),
            (
                LpmError::Runtime("x".into()),
                "Runtime error",
                "runtime",
                "runtime error: x",
            ),
            (
                LpmError::Audit("x".into()),
                "Audit error",
                "audit",
                "audit error: x",
            ),
            (
                LpmError::Exec("x".into()),
                "Exec error",
                "exec",
                "exec error: x",
            ),
            (
                LpmError::Lockfile("x".into()),
                "Lockfile error",
                "lockfile",
                "lockfile error: x",
            ),
            (
                LpmError::PackageJson("x".into()),
                "package.json error",
                "package_json",
                "package.json error: x",
            ),
            (
                LpmError::Config("x".into()),
                "Config error",
                "config",
                "config error: x",
            ),
            (
                LpmError::Hosts("x".into()),
                "Hosts file error",
                "hosts",
                "hosts file error: x",
            ),
            (
                LpmError::Ports("x".into()),
                "Ports error",
                "ports",
                "ports error: x",
            ),
            (
                LpmError::Sessions("x".into()),
                "Sessions error",
                "sessions",
                "sessions error: x",
            ),
            (
                LpmError::Query("x".into()),
                "Query error",
                "query",
                "query error: x",
            ),
            (
                LpmError::Ambiguous("x".into()),
                "Ambiguous name",
                "ambiguous",
                "ambiguous name: x",
            ),
            (
                LpmError::ReviewRequired("x".into()),
                "Review required",
                "review_required",
                "review required: x",
            ),
            (
                LpmError::Archive("x".into()),
                "Archive error",
                "archive",
                "archive error: x",
            ),
            (
                LpmError::DependencySource("x".into()),
                "Dependency source error",
                "dependency_source",
                "dependency source error: x",
            ),
            (
                LpmError::SourcePackage("x".into()),
                "Source package error",
                "source_package",
                "source package error: x",
            ),
            (
                LpmError::InstallPolicy("x".into()),
                "Install policy error",
                "install_policy",
                "install policy error: x",
            ),
            (
                LpmError::Skills("x".into()),
                "Skills error",
                "skills",
                "skills error: x",
            ),
            (
                LpmError::Swift("x".into()),
                "Swift error",
                "swift",
                "Swift error: x",
            ),
            (
                LpmError::Mcp("x".into()),
                "MCP error",
                "mcp",
                "MCP error: x",
            ),
            (
                LpmError::Publish("x".into()),
                "Publish error",
                "publish",
                "publish error: x",
            ),
            (
                LpmError::VersionExists("x".into()),
                "Version already published",
                "version_exists",
                "x",
            ),
            (
                LpmError::ProvenanceSigning("x".into()),
                "Provenance signing error",
                "provenance_signing",
                "provenance signing error: x",
            ),
            (
                LpmError::Oidc("x".into()),
                "OIDC error",
                "oidc",
                "OIDC error: x",
            ),
            (
                LpmError::NativeApproval("x".into()),
                "Native approval error",
                "native_approval",
                "native approval error: x",
            ),
            (
                LpmError::BrowserAuth("x".into()),
                "Browser authentication failed",
                "browser_auth",
                "browser authentication failed: x",
            ),
            (
                LpmError::Tidy("x".into()),
                "Tidy error",
                "tidy",
                "tidy error: x",
            ),
            (
                LpmError::CredentialRequired("x".into()),
                "Authentication required",
                "auth_required",
                "authentication required: x",
            ),
        ] {
            let plain: Vec<_> = slim_error_lines(&error)
                .iter()
                .map(plain_slim_line)
                .collect();
            assert_eq!(plain, [title, "  reason x"], "{code}");
            let json = json_error_value(&error);
            assert_eq!(json["error_code"], code);
            assert_eq!(json["error"], envelope);
            assert_eq!(exit_status(&error), 1, "{code}");
        }
    }

    #[test]
    fn an_integrity_mismatch_shows_the_package_its_caller_named() {
        let error = lpm_common::LpmError::IntegrityMismatch {
            subject: None,
            expected: "sha512-a".into(),
            actual: "sha512-b".into(),
        }
        .with_integrity_subject("lodash@4.17.21");

        let plain: Vec<_> = slim_error_lines(&error)
            .iter()
            .map(plain_slim_line)
            .collect();
        assert_eq!(plain[0], "Integrity mismatch");
        assert!(
            plain
                .iter()
                .any(|line| line.contains("package") && line.contains("lodash@4.17.21")),
            "{plain:?}"
        );
        let json = json_error_value(&error);
        assert_eq!(json["error_code"], "integrity_mismatch");
        assert_eq!(
            json["error"],
            "integrity mismatch for lodash@4.17.21: expected sha512-a, got sha512-b"
        );
    }

    #[test]
    fn a_missing_credential_for_another_target_suggests_no_lpm_login() {
        let error = lpm_common::LpmError::CredentialRequired("set GITHUB_TOKEN".into());

        let json = json_error_value(&error);
        assert_eq!(json["error_code"], "auth_required");
        assert!(json.get("next_steps").is_none(), "{json}");
    }

    #[test]
    fn a_browser_approval_the_registry_offered_carries_its_help_in_json() {
        let error = lpm_common::LpmError::BrowserApprovalRequired {
            action: "publish".into(),
            auth_url: "https://lpm.dev/cli/approve/x".into(),
            done_url: "https://lpm.dev/api/auth/cli-approvals/x/y".into(),
            accepts_code: true,
            has_passkey: true,
        };

        let json = json_error_value(&error);
        assert_eq!(json["error_code"], "browser_approval_required");
        let help = json["error"]["help"].as_str().unwrap();
        assert!(help.contains("without `--json`"), "{help}");
        assert!(!json.to_string().contains("cli-approvals"), "{json}");
    }

    #[test]
    fn a_browser_approval_this_run_cannot_wait_for_renders_its_own_help() {
        let error = lpm_common::LpmError::BrowserApprovalUnavailable {
            action: "stage publish".into(),
            help: "Run the command again in a terminal without `--yes`.",
        };

        let plain: Vec<_> = slim_error_lines(&error)
            .iter()
            .map(plain_slim_line)
            .collect();
        assert_eq!(plain[0], "Approval required in the browser");
        assert!(
            plain
                .iter()
                .any(|line| line.contains("in a terminal without `--yes`")),
            "{plain:?}"
        );
        let json = json_error_value(&error);
        assert_eq!(json["error_code"], "browser_approval_required");
        assert_eq!(json["error"]["code"], "BROWSER_APPROVAL_REQUIRED");
        assert_eq!(json["error"]["action"], "stage publish");
        assert_eq!(
            json["error"]["help"],
            "Run the command again in a terminal without `--yes`."
        );
    }

    #[test]
    fn a_one_time_password_request_carries_its_own_help_in_json() {
        let error = lpm_common::LpmError::OtpRequired {
            command: "lpm stage publish",
            help: "Pass `--otp <CODE>` to `lpm stage publish`.",
        };

        let json = json_error_value(&error);
        assert_eq!(json["error_code"], "otp_required");
        assert_eq!(json["error"]["command"], "lpm stage publish");
        assert_eq!(
            json["error"]["help"],
            "Pass `--otp <CODE>` to `lpm stage publish`."
        );
        let plain: Vec<_> = slim_error_lines(&error)
            .iter()
            .map(plain_slim_line)
            .collect();
        assert!(
            plain
                .iter()
                .any(|line| line.contains("Pass `--otp <CODE>` to `lpm stage publish`.")),
            "{plain:?}"
        );
    }

    #[test]
    fn a_usage_error_found_after_parsing_reads_and_exits_like_a_parser_usage_error() {
        let error = lpm_common::LpmError::Usage {
            kind: lpm_common::UsageKind::ArgumentConflict,
            message: "`--watch` cannot be combined with `--json`".into(),
        };

        let json = json_error_value(&error);
        assert_eq!(json["error_code"], "usage");
        assert_eq!(json["kind"], "argument_conflict");
        assert_eq!(json["error"], "`--watch` cannot be combined with `--json`");
        assert_eq!(exit_status(&error), 2);
        let plain: Vec<_> = slim_error_lines(&error)
            .iter()
            .map(plain_slim_line)
            .collect();
        assert_eq!(
            plain,
            [
                "Invalid command line",
                "  reason `--watch` cannot be combined with `--json`"
            ]
        );

        let args: Vec<std::ffi::OsString> = ["lpm", "--json", "fmt", "--watch"]
            .into_iter()
            .map(Into::into)
            .collect();
        let hint = usage_hint(&args);
        assert_eq!(hint, "Run `lpm fmt --help` for command usage.");
        let envelope = json_error_envelope(
            &error,
            &crate::commands::install::FirewallBypassRecord::default(),
            Some(&hint),
        );
        assert_eq!(envelope["hint"], "Run `lpm fmt --help` for command usage.");
        let rows: Vec<_> = terminal_error_lines(&error, Some(&hint))
            .iter()
            .map(plain_slim_line)
            .collect();
        assert_eq!(
            rows.last().unwrap(),
            "  hint Run `lpm fmt --help` for command usage."
        );
    }

    #[test]
    fn each_runtime_usage_kind_is_named_as_the_parser_names_it() {
        use clap::error::ErrorKind;
        use lpm_common::UsageKind;
        for (kind, parser_kind) in [
            (UsageKind::ArgumentConflict, ErrorKind::ArgumentConflict),
            (UsageKind::InvalidValue, ErrorKind::InvalidValue),
            (UsageKind::ValueValidation, ErrorKind::ValueValidation),
            (
                UsageKind::MissingRequiredArgument,
                ErrorKind::MissingRequiredArgument,
            ),
            (UsageKind::TooManyValues, ErrorKind::TooManyValues),
            (UsageKind::TooFewValues, ErrorKind::TooFewValues),
            (
                UsageKind::WrongNumberOfValues,
                ErrorKind::WrongNumberOfValues,
            ),
            (UsageKind::UnknownArgument, ErrorKind::UnknownArgument),
            (UsageKind::InvalidSubcommand, ErrorKind::InvalidSubcommand),
            (UsageKind::MissingSubcommand, ErrorKind::MissingSubcommand),
        ] {
            assert_eq!(kind.as_str(), clap_error_kind_code(parser_kind));
        }
    }

    #[test]
    fn a_declined_confirmation_is_a_cancelled_line_and_still_exits_one() {
        let error = lpm_common::LpmError::ConfirmationDeclined("Unpublish cancelled".into());

        let lines = slim_error_lines(&error);
        assert!(matches!(lines.as_slice(), [SlimErrorLine::Cancelled(_)]));
        assert_eq!(plain_slim_line(&lines[0]), "Unpublish cancelled");
        assert_eq!(exit_status(&error), 1);
        assert_eq!(
            json_error_value(&error)["error_code"],
            "confirmation_declined"
        );
    }

    #[test]
    fn an_internal_error_asks_for_a_bug_report_in_the_terminal() {
        let error = lpm_common::LpmError::Internal("dev state lock is poisoned".into());

        let plain: Vec<_> = slim_error_lines(&error)
            .iter()
            .map(plain_slim_line)
            .collect();
        assert_eq!(plain[0], "Internal error");
        assert_eq!(plain[1], "  reason dev state lock is poisoned");
        assert!(plain[2].contains("https://github.com/lpm-dev/rust-client/issues"));
        assert_eq!(json_error_value(&error)["error_code"], "internal");
    }

    #[test]
    fn a_missing_script_reads_as_not_found_without_a_registry_search_hint() {
        let error = lpm_common::LpmError::NotFound(
            "no script named 'tset' in package.json. Run `lpm run` to list scripts.".into(),
        );

        let plain: Vec<_> = slim_error_lines(&error)
            .iter()
            .map(plain_slim_line)
            .collect();
        assert_eq!(
            plain,
            [
                "Not found",
                "  reason no script named 'tset' in package.json. Run `lpm run` to list scripts."
            ]
        );
    }

    #[test]
    fn a_child_status_and_the_usage_status_pass_through_while_other_errors_exit_one() {
        use lpm_common::LpmError;
        assert_eq!(exit_status(&LpmError::ExitCode(130)), 130);
        assert_eq!(
            exit_status(&LpmError::Interrupted {
                message: "Install interrupted".into(),
                exit_code: 143,
            }),
            143
        );
        assert_eq!(
            exit_status(&LpmError::ScriptPhase {
                phase: "postinstall".into(),
                code: 3,
                package: None,
                stdout: String::new(),
                stderr: String::new(),
            }),
            3
        );
        assert_eq!(exit_status(&LpmError::Script("x".into())), 1);
        assert_eq!(exit_status(&LpmError::NotFound("x".into())), 1);
    }

    #[test]
    fn interrupted_error_renders_clean_line_without_io_prefix_and_valid_json_envelope() {
        let error = lpm_common::LpmError::Interrupted {
            message: "Install interrupted".into(),
            exit_code: 130,
        };
        let plain: Vec<_> = slim_error_lines(&error)
            .iter()
            .map(plain_slim_line)
            .collect();
        assert_eq!(plain, ["Install interrupted"]);

        let envelope = json_error_value(&error);
        assert_eq!(envelope["success"], false);
        assert_eq!(envelope["error_code"], "interrupted");
        assert_eq!(envelope["error"], "Install interrupted");
    }

    #[test]
    fn locked_credential_storage_error_names_the_lock_without_suggesting_sign_in() {
        let error = lpm_common::LpmError::CredentialStorageLocked(
            "failed to read stored access credential: this Mac's session is locked".into(),
        );

        let envelope = json_error_value(&error);
        let lines = slim_error_lines(&error);
        let plain: Vec<_> = lines.iter().map(plain_slim_line).collect();

        assert_eq!(
            envelope["error_code"],
            serde_json::json!("credential_storage_locked")
        );
        assert_eq!(
            envelope["error"],
            serde_json::json!(
                "credential storage is locked: failed to read stored access credential: this Mac's session is locked"
            )
        );
        assert_eq!(plain[0], "Credential storage is locked");
        assert!(
            envelope.get("next_steps").is_none(),
            "a locked session must not tell users to log in again"
        );
    }

    #[test]
    fn credential_storage_error_keeps_its_local_failure_category() {
        let error = lpm_common::LpmError::CredentialStorage(
            "failed to read stored access credential".into(),
        );

        let envelope = json_error_value(&error);
        let lines = slim_error_lines(&error);
        let plain: Vec<_> = lines.iter().map(plain_slim_line).collect();

        assert_eq!(
            envelope["error_code"],
            serde_json::json!("credential_storage")
        );
        assert_eq!(plain[0], "Credential storage error");
        assert!(
            envelope.get("next_steps").is_none(),
            "local storage failures must not tell users to log in again"
        );
    }

    #[test]
    fn pool_attribution_failure_json_is_truthful_about_installed_state() {
        let error = lpm_common::LpmError::PoolAttributionUnconfirmed {
            reason: "HTTP 503: temporary outage".into(),
            retry: lpm_common::PoolAttributionRetry::ProjectInstall,
        };

        let envelope = json_error_value(&error);

        assert_eq!(envelope["success"], serde_json::json!(false));
        assert_eq!(envelope["installed"], serde_json::json!(true));
        assert_eq!(
            envelope["pool_attribution_confirmed"],
            serde_json::json!(false)
        );
        assert_eq!(
            envelope["error_code"],
            serde_json::json!("pool_attribution_unconfirmed")
        );
        assert_eq!(envelope["error"]["retry_safe"], serde_json::json!(true));
        insta::assert_json_snapshot!(envelope, @r###"
        {
          "schema_version": 1,
          "success": false,
          "installed": true,
          "pool_attribution_confirmed": false,
          "error_code": "pool_attribution_unconfirmed",
          "error": {
            "code": "POOL_ATTRIBUTION_UNCONFIRMED",
            "message": "packages were installed, but Pool attribution could not be confirmed: HTTP 503: temporary outage",
            "reason": "HTTP 503: temporary outage",
            "retry_safe": true,
            "suggested_action": "Run `lpm install` again."
          }
        }
        "###);
        let uncommitted = lpm_common::LpmError::PoolAttributionUnconfirmed {
            reason: "HTTP 503: temporary outage".into(),
            retry: lpm_common::PoolAttributionRetry::SameCommand,
        };
        assert_eq!(
            json_error_value(&uncommitted)["error"]["suggested_action"],
            serde_json::json!("Run the same command again.")
        );
    }

    #[test]
    fn pool_attribution_failure_human_output_reports_partial_success() {
        for (retry, shown) in [
            (
                lpm_common::PoolAttributionRetry::ProjectInstall,
                "  retry run `lpm install` again",
            ),
            (
                lpm_common::PoolAttributionRetry::SameCommand,
                "  retry run the same command again",
            ),
        ] {
            let error = lpm_common::LpmError::PoolAttributionUnconfirmed {
                reason: "HTTP 503: temporary outage".into(),
                retry,
            };

            let lines = slim_error_lines(&error);
            let plain: Vec<_> = lines.iter().map(plain_slim_line).collect();

            assert_eq!(
                plain,
                vec![
                    "Installed, but Pool attribution is unconfirmed",
                    "  reason HTTP 503: temporary outage",
                    shown,
                ]
            );
        }
    }

    fn lpm_refusal_with_note() -> lpm_common::LpmError {
        let answer = lpm_common::RegistryHttpError {
            status: 503,
            registry: "https://lpm.dev".into(),
            registry_kind: lpm_common::RegistryKind::Lpm,
            code: None,
            message: "replacement is paused".into(),
            message_from_registry: true,
            body_kind: lpm_common::RegistryBodyKind::Json,
            request_id: None,
            retry_after_secs: None,
            notice: None,
            subject: None,
            note: None,
        };
        lpm_common::LpmError::RegistryHttp(Box::new(answer))
            .with_note("rerun `lpm setup local` to finish")
            .0
    }

    #[test]
    fn an_lpm_note_on_a_registry_refusal_is_shown_apart_from_the_registry_message() {
        let error = lpm_refusal_with_note();

        let envelope = json_error_value(&error);
        assert_eq!(
            envelope["error"],
            "lpm.dev answered 503 Service Unavailable: replacement is paused; rerun `lpm setup local` to finish"
        );
        assert_eq!(envelope["registry_message"], serde_json::json!(true));
        assert_eq!(envelope["note"], "rerun `lpm setup local` to finish");

        let plain: Vec<_> = slim_error_lines(&error)
            .iter()
            .map(plain_slim_line)
            .collect();
        assert!(
            plain.contains(&"  reason replacement is paused".to_owned()),
            "{plain:?}"
        );
        assert!(
            plain.contains(&"  note rerun `lpm setup local` to finish".to_owned()),
            "{plain:?}"
        );
    }

    #[test]
    fn slim_error_lines_render_security_approval_context_rows() {
        let error = lpm_common::LpmError::SecurityApprovalRequired(Box::new(
            lpm_common::SecurityApprovalRequiredErrorContext {
                message: "strict sandbox weakening needs approval".into(),
                requested_scopes: vec!["sandbox.strict".into(), "network.host".into()],
                project_root: Some("/repo/app".into()),
                suggested_command: Some("lpm security unlock sandbox.strict".into()),
            },
        ));

        let lines = slim_error_lines(&error);
        let plain: Vec<_> = lines.iter().map(plain_slim_line).collect();

        assert_eq!(plain[0], "Security approval required");
        assert_eq!(plain[1], "  reason strict sandbox weakening needs approval");
        assert_eq!(plain[2], "  scopes sandbox.strict, network.host");
        assert_eq!(plain[3], "  project /repo/app");
        assert_eq!(plain[4], "  command lpm security unlock sandbox.strict");
    }

    #[test]
    fn slim_error_lines_render_typosquat_cancel_as_compact_contract_rows() {
        let error =
            lpm_common::LpmError::TyposquatSuspected(Box::new(lpm_common::TyposquatErrorContext {
                findings: vec![lpm_common::TyposquatErrorFinding {
                    package: "axois".into(),
                    similar_to: "axios".into(),
                    technique: "edit_distance".into(),
                    source: "cli".into(),
                }],
                config_path: "/repo/app/lpm.toml".into(),
                allow_example: concat!(
                    "[[policy.typosquat.allow]]\n",
                    "package = \"axois\"\n",
                    "similar-to = \"axios\"\n",
                    "reason = \"Intentional package\""
                )
                .into(),
                suggested_command: Some("lpm install axios".into()),
                cancelled: true,
            }));

        let lines = slim_error_lines(&error);
        let plain: Vec<_> = lines.iter().map(plain_slim_line).collect();

        assert_eq!(
            plain,
            vec![
                "Install cancelled",
                "  package axois",
                "  resembles axios (edit_distance)",
                "  try lpm install axios",
            ]
        );
    }

    #[test]
    fn slim_error_lines_render_pinned_artifact_without_command_as_recovery_guidance() {
        let error = lpm_common::LpmError::ArtifactUnavailable(Box::new(
            lpm_common::ArtifactUnavailableErrorContext {
                package: "transitive-package".into(),
                version: "1.0.0".into(),
                source: "registry+https://registry.npmjs.org".into(),
                kind: lpm_common::ArtifactUnavailableKind::Pinned,
                lockfiles_preserved: true,
                suggested_command: None,
            },
        ));

        let lines = slim_error_lines(&error);
        let plain: Vec<_> = lines.iter().map(plain_slim_line).collect();

        assert_eq!(
            plain,
            vec![
                "Pinned artifact unavailable",
                "  package transitive-package@1.0.0",
                "  source registry+https://registry.npmjs.org",
                "  lockfiles preserved",
                "  recovery restore the artifact, or update its owning direct dependency or override",
            ]
        );
    }

    #[test]
    fn error_printer_masks_active_secrets_in_json_and_human_output() {
        let secret = "error-printer-secret-665544";
        let patterns = lpm_common::secret_mask::PatternSet::build(&[
            lpm_common::secret_mask::SecretInput::value("ERR_SECRET", secret),
        ]);
        let _guard = lpm_common::secret_mask::register_active_patterns(patterns);

        let err = lpm_common::LpmError::ScriptPhase {
            phase: "prebuild".into(),
            code: 1,
            package: None,
            stdout: format!("out={secret}\n"),
            stderr: format!("err={secret}\n"),
        };
        let lines = slim_error_lines(&err);
        let joined: String = lines
            .iter()
            .map(plain_slim_line)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!joined.contains(secret), "{joined}");
        assert!(joined.contains("[hidden:ERR_SECRET]"), "{joined}");

        let task_err = lpm_common::LpmError::Task(format!("failed using {secret}"));
        let bypass = crate::commands::install::FirewallBypassRecord::default();
        let json = json_error_envelope(&task_err, &bypass, None);
        let rendered = serde_json::to_string(&json).unwrap();
        assert!(!rendered.contains(secret), "{rendered}");
        assert!(rendered.contains("[hidden:ERR_SECRET]"), "{rendered}");

        // EnvValidation messages quoting invalid hidden values must be masked
        // in both human lines and JSON envelopes.
        let env_err = lpm_common::LpmError::EnvValidation(format!(
            "DB_URL: invalid format, expected url, got \"{secret}\""
        ));
        let env_human: String = slim_error_lines(&env_err)
            .iter()
            .map(plain_slim_line)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!env_human.contains(secret), "{env_human}");
        assert!(env_human.contains("[hidden:ERR_SECRET]"), "{env_human}");
        let env_json = json_error_envelope(&env_err, &bypass, None);
        let env_json_str = serde_json::to_string(&env_json).unwrap();
        assert!(!env_json_str.contains(secret), "{env_json_str}");
        assert!(
            env_json_str.contains("[hidden:ERR_SECRET]"),
            "{env_json_str}"
        );
        // LPM-authored JSON contract keys must never be renamed by a short secret.
        let key_patterns = lpm_common::secret_mask::PatternSet::build(&[
            lpm_common::secret_mask::SecretInput::value("SHORT_ERR", "error"),
        ]);
        let _key_guard = lpm_common::secret_mask::register_active_patterns(key_patterns);
        let contract_json = json_error_envelope(&env_err, &bypass, None);
        assert!(
            contract_json.get("error").is_some(),
            "contract key 'error' must not be renamed: {contract_json}"
        );
    }

    #[test]
    fn json_error_envelope_attaches_actor_tagged_remediation_for_actionable_errors() {
        let auth_env = json_error_value(&lpm_common::LpmError::AuthRequired);
        assert_eq!(auth_env["remediation"]["actor"], "human");
        assert_eq!(auth_env["remediation"]["command"], "lpm login");

        let lockfile_env = json_error_value(&lpm_common::LpmError::Lockfile(
            "lpm.lock is out of sync with package.json under --frozen-lockfile".into(),
        ));
        insta::assert_json_snapshot!(lockfile_env, @r###"
        {
          "schema_version": 1,
          "success": false,
          "error": "lockfile error: lpm.lock is out of sync with package.json under --frozen-lockfile",
          "error_code": "lockfile",
          "remediation": {
            "actor": "agent",
            "summary": "Regenerate the lockfile to match the current manifests.",
            "command": "lpm install"
          }
        }
        "###);
    }

    #[test]
    fn unknown_npm_flags_suppress_security_weakening_suggestions_and_offer_curated_hints() {
        use clap::Parser;

        let err = super::super::args::Cli::try_parse_from(["lpm", "install", "--no-save", "ms"])
            .err()
            .expect("--no-save should fail clap parsing");
        let lines = slim_clap_error_lines(&err, None)
            .iter()
            .map(plain_slim_line)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !lines.contains("--no-sandbox"),
            "security-weakening flag --no-sandbox must never be suggested:\n{lines}"
        );
        // Stripping a boolean suppressed flag from usage must preserve the positional `<COMMAND>`.
        assert_eq!(
            strip_suppressed_flags_from_usage("lpm exec --no-verify-deps <COMMAND>"),
            "lpm exec <COMMAND>"
        );
        assert_eq!(
            strip_suppressed_flags_from_usage(
                "lpm install [--ignore-provenance-drift <PKG>] [PACKAGES]..."
            ),
            "lpm install [PACKAGES]..."
        );
        assert_eq!(
            strip_suppressed_flags_from_usage(
                "lpm install [--ignore-provenance-drift <PKG>]... [--unverified-provenance <PKG>]... [PACKAGES]..."
            ),
            "lpm install [PACKAGES]..."
        );
        assert_eq!(
            strip_suppressed_flags_from_usage(
                "lpm ci --trust-manifest-hash <SHA256> [--frozen-lockfile]"
            ),
            "lpm ci [--frozen-lockfile]"
        );
        assert_eq!(
            strip_suppressed_flags_from_usage(
                "lpm install [--trust-manifest-hash <SHA256>] [--force]... [PACKAGES]..."
            ),
            "lpm install [PACKAGES]..."
        );
        // Curated install-flag hints must not fire on unrelated subcommands like `lpm run`.
        assert!(curated_npm_flag_hint("--save-exact", &["run"]).is_none());
        assert!(curated_npm_flag_hint("--save-exact", &["install"]).is_some());
        assert!(
            lines.contains("lpm dlx"),
            "curated hint for --no-save should appear:\n{lines}"
        );

        let json = clap_error_json(&err, None);
        let json_str = serde_json::to_string(&json).unwrap();
        assert!(
            !json_str.contains("--no-sandbox"),
            "JSON error must also suppress --no-sandbox: {json_str}"
        );
        assert!(
            json["hint"]
                .as_str()
                .unwrap_or_default()
                .contains("lpm dlx"),
            "JSON error must include curated hint: {json_str}"
        );

        let exact_err =
            super::super::args::Cli::try_parse_from(["lpm", "install", "--save-exact", "ms"])
                .err()
                .expect("--save-exact should fail clap parsing");
        let exact_json = clap_error_json(&exact_err, None);
        assert!(
            exact_json["hint"]
                .as_str()
                .unwrap_or_default()
                .contains("--exact"),
            "JSON error for --save-exact must suggest --exact: {exact_json}"
        );
    }

    #[test]
    fn exit_status_returns_zero_only_for_stdout_broken_pipe_not_generic_io_broken_pipe() {
        assert_eq!(exit_status(&lpm_common::LpmError::StdoutBrokenPipe), 0);
        let socket_broken_pipe =
            lpm_common::LpmError::Io(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
        assert_eq!(exit_status(&socket_broken_pipe), 1);
    }

    #[test]
    fn stdio_broken_pipe_classifiers_distinguish_stdout_and_stderr() {
        assert!(is_stdout_broken_pipe_message(
            "failed printing to stdout: Broken pipe (os error 32)"
        ));
        assert!(!is_stdout_broken_pipe_message(
            "failed printing to stderr: Broken pipe (os error 32)"
        ));
        assert!(is_stderr_broken_pipe_message(
            "failed printing to stderr: Broken pipe (os error 32)"
        ));
        assert!(!is_stderr_broken_pipe_message(
            "failed printing to stdout: Broken pipe (os error 32)"
        ));
        assert!(is_stdout_broken_pipe_message(
            "failed printing to stdout: The pipe has been ended. (os error 109)"
        ));
        assert!(is_stderr_broken_pipe_message(
            "failed printing to stderr: The pipe has been ended. (os error 109)"
        ));
        assert!(is_stdout_broken_pipe_message(
            "failed printing to stdout: The pipe is being closed. (os error 232)"
        ));
        assert!(is_stderr_broken_pipe_message(
            "failed printing to stderr: The pipe is being closed. (os error 232)"
        ));
        assert!(!is_stdout_broken_pipe_message(
            "failed writing to child stdin: Broken pipe (os error 32)"
        ));
        assert!(!is_stderr_broken_pipe_message(
            "failed writing to child stdin: Broken pipe (os error 32)"
        ));
        assert_ne!(stderr_broken_pipe_exit_code(), 0);
        assert_ne!(stderr_broken_pipe_exit_code(), 101);
    }

    #[test]
    fn sessions_wait_timeout_for_running_session_suggests_sessions_list_not_lpm_dev() {
        let running_err = lpm_common::LpmError::SessionsWaitTimeout(
            "timed out after 1s waiting for service `wbe`: service was not found (running session `abcdef01` has services: web)".into(),
        );
        let rem = remediation_for_error(&running_err).expect("should have remediation");
        assert_ne!(
            rem["command"].as_str(),
            Some("lpm dev"),
            "must not advise starting lpm dev when a session is already running: {rem}"
        );
        assert_eq!(rem["command"].as_str(), Some("lpm sessions list"));

        let empty_err = lpm_common::LpmError::SessionsWaitTimeout(
            "timed out after 1s waiting for any running dev session: no matching session was found"
                .into(),
        );
        let empty_rem = remediation_for_error(&empty_err).expect("should have remediation");
        assert_eq!(empty_rem["command"].as_str(), Some("lpm dev"));
    }

    #[test]
    fn credential_required_remediation_matches_lpm_login_without_hijacking_third_party_login() {
        let tunnel_err = lpm_common::LpmError::CredentialRequired(
            "tunnel requires a refresh-backed `lpm login` session. Run `lpm login` first.".into(),
        );
        let tunnel_rem = remediation_for_error(&tunnel_err).expect("tunnel auth needs remediation");
        assert_eq!(tunnel_rem["command"].as_str(), Some("lpm login"));

        for third_party in [
            "npm registry needs credentials; run `lpm login --npm`",
            "custom registry needs credentials; run `lpm login --login-registry https://example.com`",
        ] {
            let err = lpm_common::LpmError::CredentialRequired(third_party.into());
            assert!(
                remediation_for_error(&err).is_none(),
                "third-party login guidance must not be hijacked to plain `lpm login`: {third_party}"
            );
        }
    }

    #[test]
    fn parse_cli_from_args_distinguishes_cli_registry_from_env_and_passthrough_args() {
        let _env = crate::test_env::ScopedEnv::update([("LPM_REGISTRY_URL", None)]);

        let run_passthrough =
            parse_cli_from_args(["lpm", "run", "script", "--", "--registry", "foo"])
                .expect("run script passthrough should parse");
        assert!(
            !run_passthrough.registry_from_cli,
            "passthrough args after `lpm run <script> --` must not set registry_from_cli"
        );

        let external_script = parse_cli_from_args(["lpm", "my-script", "--registry", "foo"])
            .expect("external script shortcut should parse");
        assert!(
            !external_script.registry_from_cli,
            "external script args must not set registry_from_cli"
        );

        let dlx_passthrough =
            parse_cli_from_args(["lpm", "dlx", "cowsay", "--", "--registry", "foo"])
                .expect("dlx passthrough args should parse");
        assert!(
            !dlx_passthrough.registry_from_cli,
            "passthrough args after `lpm dlx <pkg> --` must not set registry_from_cli"
        );

        let exec_passthrough =
            parse_cli_from_args(["lpm", "exec", "tool", "--", "--registry", "foo"])
                .expect("exec passthrough args should parse");
        assert!(
            !exec_passthrough.registry_from_cli,
            "passthrough args after `lpm exec <cmd> --` must not set registry_from_cli"
        );

        let before_subcmd = parse_cli_from_args([
            "lpm",
            "--registry",
            "https://lpm.dev",
            "install",
            "ms@2.1.3",
        ])
        .expect("global --registry before subcommand should parse");
        assert!(before_subcmd.registry_from_cli);
        assert_eq!(before_subcmd.registry.as_deref(), Some("https://lpm.dev"));

        let after_subcmd = parse_cli_from_args([
            "lpm",
            "install",
            "ms@2.1.3",
            "--registry",
            "http://localhost:9",
        ])
        .expect("global --registry after subcommand should parse");
        assert!(after_subcmd.registry_from_cli);
        assert_eq!(after_subcmd.registry.as_deref(), Some("http://localhost:9"));

        drop(_env);
        let _env_set = crate::test_env::ScopedEnv::update([(
            "LPM_REGISTRY_URL",
            Some(std::ffi::OsString::from("https://lpm.dev")),
        )]);
        let from_env = parse_cli_from_args(["lpm", "install", "ms@2.1.3"])
            .expect("env-backed LPM_REGISTRY_URL should parse");
        assert!(
            !from_env.registry_from_cli,
            "LPM_REGISTRY_URL env var must not be treated as an explicit CLI --registry flag"
        );
        assert_eq!(from_env.registry.as_deref(), Some("https://lpm.dev"));
    }

    #[test]
    fn sessions_wait_timeout_remediation_only_suggests_all_for_worktree_scope() {
        let scoped = lpm_common::LpmError::SessionsWaitTimeout(
            "timed out after 0s waiting for worktree `/tmp/project`: no matching session was found"
                .into(),
        );
        let scoped_rem = remediation_for_error(&scoped).expect("scoped remediation");
        assert!(
            scoped_rem["summary"]
                .as_str()
                .is_some_and(|s| s.contains("--all")),
            "checkout-scoped timeout should suggest --all: {scoped_rem:#}"
        );

        for unscoped_msg in [
            "timed out after 0s waiting for session `abc123`: no matching session was found",
            "timed out after 0s waiting for any running dev session: no matching session was found",
            "timed out after 0s waiting for service `web`: no matching session was found",
        ] {
            let err = lpm_common::LpmError::SessionsWaitTimeout(unscoped_msg.into());
            let rem = remediation_for_error(&err).expect("unscoped remediation");
            assert!(
                !rem["summary"].as_str().is_some_and(|s| s.contains("--all")),
                "unscoped timeout `{unscoped_msg}` must not suggest --all: {rem:#}"
            );
        }
    }

    #[test]
    fn missing_subcommand_reason_lists_available_subcommands_instead_of_description() {
        for group in ["setup", "store", "plugin"] {
            let err = super::super::args::Cli::try_parse_from(["lpm", group])
                .err()
                .expect("subcommandless group should fail");
            let reason = clap_error_reason(&err);
            assert!(
                reason.contains("missing subcommand") && reason.contains("expected one of:"),
                "group `{group}` reason must list available subcommands, got: {reason}"
            );
        }
    }

    #[test]
    fn curated_npm_pnpm_yarn_flag_hints_cover_common_flags() {
        assert!(
            curated_npm_flag_hint("--filter", &[])
                .unwrap()
                .contains("--filter")
        );
        assert!(
            curated_npm_flag_hint("-r", &["run"])
                .unwrap()
                .contains("--all")
        );
        assert!(
            curated_npm_flag_hint("-W", &["install"])
                .unwrap()
                .contains("-w")
        );
        assert!(
            curated_npm_flag_hint("--no-optional", &["install"])
                .unwrap()
                .contains("--omit=optional")
        );
        assert!(
            curated_npm_flag_hint("--latest", &["upgrade"])
                .unwrap()
                .contains("--major")
        );
        assert!(
            curated_npm_flag_hint("-y", &["dlx"])
                .unwrap()
                .contains("omit `-y`")
        );
    }

    #[test]
    fn script_phase_json_envelope_includes_workspace_member_package() {
        let err = lpm_common::LpmError::ScriptPhase {
            phase: "postinstall".into(),
            code: 11,
            package: Some(Box::new(lpm_common::error::ScriptPackageName::new("bravo"))),
            stdout: String::new(),
            stderr: String::new(),
        };
        let json = json_error_value(&err);
        assert_eq!(json["error_code"], "script");
        assert_eq!(json["phase"], "postinstall");
        assert_eq!(json["exit_code"], 11);
        assert_eq!(json["package"], "bravo");
    }

    #[test]
    fn confirmation_required_defaults_to_human_unless_safe_agent_command_is_explicit() {
        let explicit_agent = lpm_common::LpmError::ConfirmationRequired {
            change: "create package.json".into(),
            command: "lpm init",
            help: "Pass `--yes` to accept defaults non-interactively.",
            agent_command: Some("lpm init --yes".into()),
        };
        let rem = remediation_for_error(&explicit_agent).expect("remediation");
        assert_eq!(rem["actor"], "agent");
        assert_eq!(rem["command"], "lpm init --yes");

        for destructive in [
            (
                "lpm approve-scripts",
                "approve every blocked package",
                "Run again with `--yes`.",
            ),
            (
                "lpm unpublish",
                "unpublish pkg@1.0.0",
                "Run again with `--yes`.",
            ),
            (
                "lpm env push",
                "push 2 values to Vercel",
                "Run again with `--yes`.",
            ),
            ("lpm env pair", "pair device", "Run again with `--yes`."),
            (
                "lpm ports kill",
                "kill process on port 3000",
                "Run again with `--yes`.",
            ),
            (
                "lpm trust",
                "prune stale trust entries",
                "Run interactively in a terminal.",
            ),
        ] {
            let err = lpm_common::LpmError::ConfirmationRequired {
                command: destructive.0,
                change: destructive.1.into(),
                help: destructive.2,
                agent_command: None,
            };
            let human_rem = remediation_for_error(&err).expect("remediation");
            assert_eq!(
                human_rem["actor"], "human",
                "{} must remain human-gated even when help mentions --yes",
                destructive.0
            );
            assert!(
                human_rem.get("command").is_none(),
                "{} must not suggest an automated --yes command: {human_rem}",
                destructive.0
            );
        }
    }

    #[test]
    fn artifact_unavailable_selected_remediation_does_not_claim_locked_pin() {
        let err = lpm_common::LpmError::ArtifactUnavailable(Box::new(
            lpm_common::ArtifactUnavailableErrorContext {
                package: "missing-pkg".into(),
                version: "1.0.0".into(),
                source: "https://registry.example".into(),
                kind: lpm_common::ArtifactUnavailableKind::Selected,
                lockfiles_preserved: false,
                suggested_command: None,
            },
        ));
        let rem = remediation_for_error(&err).expect("remediation");
        assert!(
            !rem["summary"]
                .as_str()
                .unwrap()
                .contains("locked package pin"),
            "{rem}"
        );
        assert!(
            !err.to_string()
                .contains("the existing lpm.lock was preserved"),
            "{err}"
        );
    }

    #[test]
    fn run_promotes_leading_dash_script_name_after_double_dash() {
        let cli = parse_cli_from_args(["lpm", "run", "--", "-dash", "--flag", "1"])
            .expect("leading-dash script after -- should parse");
        let Some(Commands::Run(run_args)) = cli.command else {
            panic!("expected Run command");
        };
        assert_eq!(run_args.scripts, vec!["-dash"]);
        assert_eq!(run_args.args, vec!["--flag", "1"]);

        let cli_with_flag = parse_cli_from_args(["lpm", "run", "--no-cache", "--", "-dash"])
            .expect("leading-dash script with --no-cache should parse");
        let Some(Commands::Run(run_args)) = cli_with_flag.command else {
            panic!("expected Run command");
        };
        assert!(run_args.no_cache);
        assert_eq!(run_args.scripts, vec!["-dash"]);
        assert!(run_args.args.is_empty());
    }
}
