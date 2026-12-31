//! Shell completion scripts for the public CLI surface.

use clap::{Command, CommandFactory};
use clap_complete::Shell;
use lpm_common::LpmError;
use std::io::{self, Write};

pub fn run(shell: Shell) -> Result<(), LpmError> {
    match write_script(shell, &mut io::stdout().lock()) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn write_script(shell: Shell, output: &mut impl Write) -> io::Result<()> {
    let mut source = crate::Cli::command();
    source.build();
    let mut command = public_command(&source);
    // Some shell generators panic on write errors, even through try_generate.
    let mut script = Vec::new();
    clap_complete::generate(shell, &mut command, "lpm", &mut script);
    if shell == Shell::Fish {
        append_fish_deep_subcommand_completions(&command, &mut script)?;
    }
    output.write_all(&script)?;
    output.flush()
}

fn public_command(source: &Command) -> Command {
    public_command_at(source, &[])
}

fn attach_args_to_leaves(
    mut cmd: Command,
    leaf_args: &[clap::Arg],
    leaf_groups: &[clap::ArgGroup],
) -> Command {
    let has_subcommands = cmd.get_subcommands().next().is_some();
    if has_subcommands {
        let children: Vec<Command> = cmd
            .get_subcommands()
            .cloned()
            .map(|child| attach_args_to_leaves(child, leaf_args, leaf_groups))
            .collect();
        let mut rebuilt = Command::new(cmd.get_name().to_owned())
            .disable_help_flag(true)
            .disable_version_flag(true)
            .disable_help_subcommand(true)
            .visible_aliases(cmd.get_visible_aliases().map(str::to_owned))
            .subcommands(children);
        if let Some(about) = cmd.get_about() {
            rebuilt = rebuilt.about(about.clone());
        }
        rebuilt
    } else {
        if !leaf_args.is_empty() {
            cmd = cmd.args(leaf_args.iter().cloned());
        }
        if !leaf_groups.is_empty() {
            cmd = cmd.groups(leaf_groups.iter().cloned());
        }
        cmd
    }
}

fn public_command_at(source: &Command, ancestors: &[&str]) -> Command {
    let static_children = if ancestors == ["lpm"] {
        static_completion_subcommands(source.get_name())
    } else {
        None
    };
    let dropped_positional_id = static_children.as_ref().map(|(dropped_id, _)| *dropped_id);

    let visible_ids: std::collections::HashSet<_> = source
        .get_arguments()
        .filter(|arg| {
            !arg.is_hide_set()
                && dropped_positional_id.is_none_or(|drop_id| arg.get_id() != drop_id)
        })
        .map(|arg| arg.get_id())
        .collect();
    let groups: Vec<_> = source
        .get_groups()
        .map(|group| {
            group.clone().arg(clap::builder::Resettable::Reset).args(
                group
                    .get_args()
                    .filter(|id| visible_ids.contains(id))
                    .cloned(),
            )
        })
        .collect();
    let mut next_pos_index = 1usize;
    let visible_args: Vec<_> = source
        .get_arguments()
        .filter(|arg| {
            !arg.is_hide_set()
                && dropped_positional_id.is_none_or(|drop_id| arg.get_id() != drop_id)
        })
        .map(|arg| {
            let mut cloned = arg.clone();
            if dropped_positional_id.is_some() && cloned.is_positional() {
                cloned = cloned.index(next_pos_index);
                next_pos_index += 1;
            }
            cloned
        })
        .collect();

    let mut next_ancestors = Vec::with_capacity(ancestors.len() + 1);
    next_ancestors.extend_from_slice(ancestors);
    next_ancestors.push(source.get_name());
    let mut visible_subcommands: Vec<_> = source
        .get_subcommands()
        .filter(|child| !child.is_hide_set() && child.get_name() != "help")
        .map(|child| public_command_at(child, &next_ancestors))
        .collect();
    if let Some((dropped_id, extra_subcommands)) = static_children {
        // Propagate parent non-global flags and remaining positionals onto
        // every synthetic leaf subcommand so `lpm <cmd> <action> --<TAB>`
        // completes all valid flags. For `env`, also preserve `extra` on leaf
        // subcommands so file/value completion still works.
        let mut leaf_args: Vec<clap::Arg> = visible_args
            .iter()
            .filter(|arg| !arg.is_global_set())
            .cloned()
            .collect();
        if source.get_name() == "env"
            && let Some(extra_arg) = source
                .get_arguments()
                .find(|arg| !arg.is_hide_set() && arg.get_id() == dropped_id)
        {
            leaf_args.push(extra_arg.clone().index(1));
        }
        let leaf_arg_ids: std::collections::HashSet<_> =
            leaf_args.iter().map(|arg| arg.get_id().clone()).collect();
        let leaf_groups: Vec<clap::ArgGroup> = groups
            .iter()
            .map(|group| {
                group.clone().arg(clap::builder::Resettable::Reset).args(
                    group
                        .get_args()
                        .filter(|id| leaf_arg_ids.contains(*id))
                        .cloned(),
                )
            })
            .filter(|group| group.get_args().next().is_some())
            .collect();
        visible_subcommands.extend(
            extra_subcommands
                .into_iter()
                .map(|sub| attach_args_to_leaves(sub, &leaf_args, &leaf_groups)),
        );
    }
    let mut command = Command::new(source.get_name().to_owned())
        .disable_help_flag(true)
        .disable_version_flag(true)
        // Regenerate `help` from the already-materialized visible subcommands
        // so deferred nested subcommands (e.g. `lpm help skills dashboard`)
        // stay complete while hidden subcommands stay excluded.
        .disable_help_subcommand(
            source.is_disable_help_subcommand_set() || visible_subcommands.is_empty(),
        )
        .allow_external_subcommands(source.is_allow_external_subcommands_set())
        .allow_missing_positional(source.is_allow_missing_positional_set())
        .args(visible_args)
        .groups(groups)
        .visible_aliases(source.get_visible_aliases().map(str::to_owned))
        .subcommands(visible_subcommands);
    if let Some(about) = source.get_about() {
        command = command.about(about.clone());
    }
    if let Some(about) = source.get_long_about() {
        command = command.long_about(about.clone());
    }
    if let Some(flag) = source.get_short_flag() {
        command = command.short_flag(flag);
    }
    if let Some(flag) = source.get_long_flag() {
        command = command.long_flag(flag.to_owned());
    }
    command
}

fn leaf(name: &'static str, about: &'static str) -> Command {
    Command::new(name)
        .about(about)
        .disable_help_flag(true)
        .disable_version_flag(true)
        .disable_help_subcommand(true)
}

/// Completion-only subcommand trees for top-level commands that dispatch their
/// actions via raw string arguments rather than derived clap subcommands.
///
/// Kept strictly inside completion generation so normal CLI startup and
/// argument parsing stay untouched.
fn static_completion_subcommands(name: &str) -> Option<(&'static str, Vec<Command>)> {
    match name {
        "env" => Some((
            "extra",
            vec![
                leaf("set", "Store values in this project's env"),
                leaf("get", "Read a value from this project's env"),
                leaf(
                    "inspect",
                    "Explain where a key's effective value comes from",
                ),
                leaf("list", "List keys in this project's env").visible_alias("ls"),
                leaf("delete", "Delete keys or a cloud env vault"),
                leaf("import", "Import values from a .env file"),
                leaf("export", "Export values to a .env file"),
                leaf("print", "Print resolved environment variables"),
                leaf("example", "Generate a .env.example template"),
                leaf("check", "Validate environment values against the schema"),
                leaf("validate", "Check stored key names against .env.example"),
                leaf("schema", "Check declarations and imports"),
                leaf("generate", "Generate typed server and client env modules"),
                leaf("init", "Initialize project env configuration"),
                leaf("copy", "Copy values between environments").visible_alias("cp"),
                leaf("diff", "Compare environments"),
                leaf("push", "Push encrypted values to cloud or a platform"),
                leaf("pull", "Pull values from cloud or a platform"),
                leaf("share", "Share encrypted env access"),
                leaf("pair", "Pair this CLI with a browser session"),
                leaf("unpair", "Revoke browser pairings"),
                leaf("rotate-key", "Rotate the project env encryption key"),
                leaf("rotate-sharing-key", "Rotate your account sharing key"),
                leaf("list-remote", "List remote env vaults").visible_alias("ls-remote"),
                leaf("connect", "Connect a deployment platform integration"),
                leaf("status", "Show platform integration status"),
                leaf("log", "Show remote env activity log"),
                leaf("repair", "Repair damaged local env companion state"),
                leaf("link", "Link this folder to its env project"),
                leaf("unlink", "Unlink a folder from its env project"),
                leaf("links", "Show linked folders for this env project"),
                leaf("rollback", "Roll back local env history changes"),
                leaf("history", "Show local env value history").subcommands([
                    leaf("show", "Show one history entry"),
                    leaf("status", "Show local history status"),
                    leaf("on", "Enable local history"),
                    leaf("off", "Disable and delete local history"),
                    leaf("forget", "Remove one value from local history"),
                ]),
                leaf("override", "Manage machine-local personal overrides").subcommands([
                    leaf("set", "Set a personal override"),
                    leaf("unset", "Leave out a key on this computer"),
                    leaf("remove", "Remove a personal override"),
                    leaf("list", "List personal overrides"),
                    leaf("clear", "Remove all personal overrides"),
                ]),
                leaf("oidc", "Manage CI OIDC env policies").subcommands([
                    leaf("allow", "Allow a CI OIDC policy"),
                    leaf("list", "List CI OIDC policies"),
                    leaf("pull", "Pull values using an OIDC token"),
                ]),
            ],
        )),
        "config" => {
            let mut subcommands = Vec::new();
            for &action in crate::commands::config::ACTIONS {
                match action {
                    "unset" | "ls" => continue,
                    "delete" => {
                        subcommands
                            .push(leaf("delete", "Delete a config value").visible_alias("unset"));
                    }
                    "list" => {
                        subcommands.push(leaf("list", "List config values").visible_alias("ls"));
                    }
                    other => {
                        subcommands.push(leaf(other, "Manage LPM configuration"));
                    }
                }
            }
            Some(("action", subcommands))
        }
        "ports" => Some((
            "action",
            vec![
                leaf("list", "List ports for the current project"),
                leaf("all", "Show all listening TCP ports"),
                leaf("inspect", "Inspect the process owning a port"),
                leaf("kill", "Terminate the process owning a port or PID"),
                leaf("reset", "Clear saved port overrides for this project"),
            ],
        )),
        "tunnel" => Some((
            "action",
            vec![
                leaf("start", "Start a tunnel to a local port"),
                leaf("claim", "Claim a tunnel domain"),
                leaf("unclaim", "Release a tunnel domain").visible_alias("release"),
                leaf("list", "List claimed tunnel domains").visible_alias("ls"),
                leaf("domains", "List available base tunnel domains"),
                leaf("inspect", "Inspect captured webhooks"),
                leaf("replay", "Replay a captured webhook"),
                leaf("log", "Browse webhook event log").visible_alias("logs"),
            ],
        )),
        "cert" => Some((
            "action",
            vec![
                leaf("status", "Show local CA and leaf certificate status"),
                leaf("trust", "Install and trust the local CA"),
                leaf("uninstall", "Remove the local CA from the trust store"),
                leaf("generate", "Generate local HTTPS certificates"),
                leaf(
                    "rotate",
                    "Rotate the local CA and reissue leaf certificates",
                ),
                leaf("reconcile", "Reconcile CA trust and leaf certificates"),
            ],
        )),
        "proxy" => Some((
            "action",
            vec![
                leaf("status", "Show local-domain proxy daemon status"),
                leaf("list", "List active local-domain proxy routes"),
                leaf("start", "Start the local-domain proxy daemon"),
                leaf("stop", "Stop the local-domain proxy daemon"),
                leaf("install", "Install the proxy background service"),
                leaf("uninstall", "Uninstall the proxy background service"),
            ],
        )),
        _ => None,
    }
}

fn escape_fish_single_quoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' | '\r' => out.push(' '),
            other => out.push(other),
        }
    }
    out
}

fn escape_fish_double_quoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '$' => out.push_str("\\$"),
            '\n' | '\r' => out.push(' '),
            other => out.push(other),
        }
    }
    out
}

fn fish_subcommand_tokens(cmd: &Command) -> String {
    let mut tokens = vec![escape_fish_double_quoted(cmd.get_name())];
    tokens.extend(cmd.get_visible_aliases().map(escape_fish_double_quoted));
    tokens.join(" ")
}

fn extract_fish_condition(line: &str) -> Option<&str> {
    let (_, after_n) = line.split_once(" -n ")?;
    let quote = after_n.as_bytes().first().copied()?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let rest = &after_n[1..];
    let mut escaped = false;
    for (idx, ch) in rest.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch as u32 == u32::from(quote) {
            return Some(&rest[..idx]);
        }
    }
    None
}

fn fish_condition_requires_subcommand(condition: &str, name: &str) -> bool {
    condition.split(';').any(|clause| {
        let trimmed = clause.trim();
        let trimmed = trimmed
            .strip_prefix("and ")
            .map_or(trimmed, str::trim_start);
        if trimmed.starts_with("not ") {
            return false;
        }
        let tokens = trimmed
            .strip_prefix("__fish_seen_subcommand_from ")
            .or_else(|| trimmed.strip_prefix("__fish_lpm_using_subcommand "));
        tokens.is_some_and(|list| list.split_whitespace().any(|tok| tok == name))
    })
}

fn fish_line_offers_argument(line: &str, needles: &[&str; 2]) -> bool {
    for needle in needles {
        let mut search = line;
        while let Some(pos) = search.find(needle) {
            let after = &search[pos + needle.len()..];
            if after.is_empty() || after.starts_with(' ') {
                return true;
            }
            search = &search[pos + needle.len()..];
        }
    }
    false
}

fn fish_script_already_completes_subcommand(
    existing_script: &str,
    chain: &[&Command],
    child_name: &str,
) -> bool {
    let escaped_child = escape_fish_double_quoted(child_name);
    let double_quoted = format!(" -a \"{escaped_child}\"");
    let single_quoted = format!(" -a '{child_name}'");
    let needles = [double_quoted.as_str(), single_quoted.as_str()];
    existing_script.lines().any(|line| {
        if !line.starts_with("complete -c lpm ") || !fish_line_offers_argument(line, &needles) {
            return false;
        }
        let Some(condition) = extract_fish_condition(line) else {
            return false;
        };
        chain
            .iter()
            .all(|ancestor| fish_condition_requires_subcommand(condition, ancestor.get_name()))
    })
}

/// `clap_complete`'s Fish generator can omit completion clauses for subcommands
/// at depth >= 3 (such as `lpm firewall bypass add|list|remove|clear` and
/// `lpm security protect enable`). Emit explicit `__fish_seen_subcommand_from`
/// clauses for every visible subcommand tree at depth >= 3 without duplicating
/// entries already emitted by `clap_complete`.
fn append_fish_deep_subcommand_completions(root: &Command, script: &mut Vec<u8>) -> io::Result<()> {
    let existing = String::from_utf8_lossy(script).into_owned();
    let mut chain = Vec::new();
    let mut clauses = String::new();
    collect_fish_deep_subcommands(root, &existing, &mut chain, &mut clauses);
    if !clauses.is_empty() {
        if !script.ends_with(b"\n") {
            script.push(b'\n');
        }
        script.write_all(clauses.as_bytes())?;
    }
    Ok(())
}

fn collect_fish_deep_subcommands<'a>(
    cmd: &'a Command,
    existing_script: &str,
    chain: &mut Vec<&'a Command>,
    out: &mut String,
) {
    use std::fmt::Write as _;

    let children: Vec<&Command> = cmd
        .get_subcommands()
        .filter(|child| !child.is_hide_set() && child.get_name() != "help")
        .collect();

    if chain.len() >= 2 && !children.is_empty() {
        let parent_cond = chain
            .iter()
            .map(|ancestor| {
                format!(
                    "__fish_seen_subcommand_from {}",
                    fish_subcommand_tokens(ancestor)
                )
            })
            .collect::<Vec<_>>()
            .join("; and ");
        let mut sibling_tokens = Vec::new();
        for child in &children {
            sibling_tokens.push(escape_fish_double_quoted(child.get_name()));
            sibling_tokens.extend(child.get_visible_aliases().map(escape_fish_double_quoted));
        }
        let siblings = sibling_tokens.join(" ");

        for child in &children {
            let desc = child
                .get_about()
                .map(|about| escape_fish_single_quoted(&about.to_string()));
            for name in std::iter::once(child.get_name()).chain(child.get_visible_aliases()) {
                if fish_script_already_completes_subcommand(existing_script, chain, name) {
                    continue;
                }
                let escaped_name = escape_fish_double_quoted(name);
                let _ = write!(
                    out,
                    "complete -c lpm -n \"{parent_cond}; and not __fish_seen_subcommand_from {siblings}\" -f -a \"{escaped_name}\""
                );
                if let Some(ref desc) = desc {
                    let _ = write!(out, " -d '{desc}'");
                }
                out.push('\n');
            }

            let grandchildren: Vec<String> = child
                .get_subcommands()
                .filter(|grand| !grand.is_hide_set() && grand.get_name() != "help")
                .flat_map(|grand| {
                    std::iter::once(grand.get_name())
                        .chain(grand.get_visible_aliases())
                        .map(escape_fish_double_quoted)
                })
                .collect();
            let mut child_cond = format!(
                "{parent_cond}; and __fish_seen_subcommand_from {}",
                fish_subcommand_tokens(child)
            );
            if !grandchildren.is_empty() {
                let _ = write!(
                    child_cond,
                    "; and not __fish_seen_subcommand_from {}",
                    grandchildren.join(" ")
                );
            }
            for arg in child.get_arguments() {
                if arg.is_hide_set() || arg.is_positional() {
                    continue;
                }
                let long = arg.get_long();
                let short = arg.get_short();
                if long.is_none() && short.is_none() {
                    continue;
                }
                let _ = write!(out, "complete -c lpm -n \"{child_cond}\"");
                if let Some(short) = short {
                    let _ = write!(out, " -s {short}");
                }
                if let Some(long) = long {
                    let _ = write!(out, " -l {long}");
                }
                if arg.get_action().takes_values() {
                    if let Some(values) = arg.get_value_parser().possible_values() {
                        let vals: Vec<String> = values
                            .filter(|v| !v.is_hide_set())
                            .map(|v| escape_fish_double_quoted(v.get_name()))
                            .collect();
                        if !vals.is_empty() {
                            let _ = write!(out, " -r -f -a \"{}\"", vals.join(" "));
                        } else {
                            out.push_str(" -r");
                        }
                    } else {
                        out.push_str(" -r");
                    }
                }
                if let Some(help) = arg.get_help() {
                    let escaped = escape_fish_single_quoted(&help.to_string());
                    let _ = write!(out, " -d '{escaped}'");
                }
                out.push('\n');
            }
        }
    }

    for child in children {
        chain.push(child);
        collect_fish_deep_subcommands(child, existing_script, chain, out);
        chain.pop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FailedOutput {
        fail_flush: bool,
    }
    impl Write for FailedOutput {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.fail_flush {
                Ok(bytes.len())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "test writer",
                ))
            }
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "test flush",
            ))
        }
    }

    #[test]
    fn completion_output_propagates_write_and_flush_errors_without_panicking() {
        for shell in [
            Shell::Bash,
            Shell::Zsh,
            Shell::Fish,
            Shell::PowerShell,
            Shell::Elvish,
        ] {
            for fail_flush in [false, true] {
                let error = write_script(shell, &mut FailedOutput { fail_flush }).unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            }
        }
    }

    #[test]
    fn public_schema_retains_aliases_value_parsers_and_visible_conflicts() {
        let mut original = Command::new("example")
            .arg(clap::Arg::new("secret").long("secret").hide(true))
            .arg(
                clap::Arg::new("json")
                    .long("json")
                    .action(clap::ArgAction::SetTrue)
                    .conflicts_with("text"),
            )
            .arg(
                clap::Arg::new("text")
                    .long("text")
                    .action(clap::ArgAction::SetTrue),
            )
            .subcommand(
                Command::new("visible").visible_alias("alias").arg(
                    clap::Arg::new("mode")
                        .long("mode")
                        .value_parser(["fast", "full"]),
                ),
            )
            .subcommand(Command::new("internal").hide(true));
        original.build();
        let mut public = public_command(&original);
        public.build();
        assert!(public.find_subcommand("alias").is_some());
        assert!(public.find_subcommand("internal").is_none());
        assert!(!public.get_arguments().any(|arg| arg.get_id() == "secret"));
        let json = public
            .get_arguments()
            .find(|arg| arg.get_id() == "json")
            .unwrap();
        assert_eq!(public.get_arg_conflicts_with(json)[0].get_id(), "text");
        let child = public.find_subcommand("visible").unwrap();
        let mode = child
            .get_arguments()
            .find(|arg| arg.get_id() == "mode")
            .unwrap();
        assert_eq!(
            mode.get_value_parser()
                .possible_values()
                .unwrap()
                .map(|v| v.get_name().to_owned())
                .collect::<Vec<_>>(),
            ["fast", "full"]
        );
    }

    #[test]
    fn completions_include_deferred_nested_subcommands_under_help_and_hide_internals() {
        let mut source = crate::Cli::command();
        source.build();
        let mut public = public_command(&source);
        public.build();

        assert!(public.find_subcommand("internal-nested-pm").is_none());
        let help = public
            .find_subcommand("help")
            .expect("public schema should retain top-level help subcommand");
        assert!(help.find_subcommand("internal-nested-pm").is_none());
        let help_skills = help
            .find_subcommand("skills")
            .expect("help subcommand should list skills");
        assert!(
            help_skills.find_subcommand("dashboard").is_some(),
            "help subcommand should retain nested deferred subcommands like `lpm help skills dashboard`"
        );
    }

    #[test]
    fn completion_tree_includes_static_subcommands_for_string_dispatched_commands() {
        let mut source = crate::Cli::command();
        source.build();
        let mut public = public_command(&source);
        public.build();

        // Normal CLI command must remain unmodified (zero runtime parsing impact).
        assert!(
            source
                .find_subcommand("env")
                .unwrap()
                .get_subcommands()
                .next()
                .is_none()
        );
        assert!(
            source
                .find_subcommand("ports")
                .unwrap()
                .get_subcommands()
                .next()
                .is_none()
        );

        for (top, expected_children) in [
            (
                "env",
                &[
                    "set", "get", "list", "push", "pull", "oidc", "override", "history",
                ][..],
            ),
            (
                "config",
                &[
                    "get", "set", "delete", "list", "scripts", "sandbox", "firewall",
                ][..],
            ),
            ("ports", &["list", "all", "inspect", "kill", "reset"][..]),
            (
                "tunnel",
                &[
                    "start", "claim", "unclaim", "list", "domains", "inspect", "replay", "log",
                ][..],
            ),
            (
                "cert",
                &[
                    "status",
                    "trust",
                    "uninstall",
                    "generate",
                    "rotate",
                    "reconcile",
                ][..],
            ),
            (
                "proxy",
                &["status", "list", "start", "stop", "install", "uninstall"][..],
            ),
        ] {
            let cmd = public
                .find_subcommand(top)
                .unwrap_or_else(|| panic!("missing top-level command `{top}`"));
            for child in expected_children {
                assert!(
                    cmd.find_subcommand(child).is_some(),
                    "completions for `lpm {top}` missing subcommand `{child}`"
                );
            }
        }
    }

    #[test]
    fn fish_completions_emit_explicit_clauses_for_depth_three_subcommands() {
        let mut output = Vec::new();
        write_script(Shell::Fish, &mut output).expect("generate fish completions");
        let script = String::from_utf8(output).expect("UTF-8 fish script");

        for sub in ["add", "list", "remove", "clear"] {
            let matches: Vec<&str> = script
                .lines()
                .filter(|line| {
                    line.starts_with("complete -c lpm ")
                        && line.contains("firewall")
                        && line.contains("__fish_seen_subcommand_from bypass")
                        && (line.contains(&format!("-a \"{sub}\""))
                            || line.contains(&format!("-a '{sub}'")))
                })
                .collect();
            assert_eq!(
                matches.len(),
                1,
                "fish completions should emit `lpm firewall bypass {sub}` exactly once without duplication, got: {matches:?}"
            );
        }
        let protect_enable_matches: Vec<&str> = script
            .lines()
            .filter(|line| {
                line.starts_with("complete -c lpm ")
                    && line.contains("security")
                    && line.contains("__fish_seen_subcommand_from protect")
                    && (line.contains("-a \"enable\"") || line.contains("-a 'enable'"))
            })
            .collect();
        assert_eq!(
            protect_enable_matches.len(),
            1,
            "fish completions should emit `lpm security protect enable` exactly once without duplication, got: {protect_enable_matches:?}"
        );
        assert!(
            script.contains(
                "complete -c lpm -n \"__fish_seen_subcommand_from security; and __fish_seen_subcommand_from protect; and __fish_seen_subcommand_from enable\" -l firewall -r -f -a \"monitor enforce\""
            ),
            "fish completions missing `lpm security protect enable --firewall` value clause"
        );
        // Boolean flags on depth >= 3 commands must never emit `-a "true false"`.
        let allow_malware_line = script
            .lines()
            .find(|line| line.contains("-l allow-malware"))
            .expect("fish completions should emit `--allow-malware` for `firewall bypass add`");
        assert!(
            !allow_malware_line.contains("true false") && !allow_malware_line.contains(" -r "),
            "boolean flag must not require values or emit true/false: {allow_malware_line}"
        );
    }

    #[test]
    fn fish_deep_helper_handles_aliases_escaping_and_depth_four_grandchild_guards() {
        let mut root = Command::new("lpm").subcommand(
            Command::new("top").visible_alias("t").subcommand(
                Command::new("mid").visible_alias("m").subcommand(
                    Command::new("leaf")
                        .arg(
                            clap::Arg::new("flag")
                                .long("flag")
                                .action(clap::ArgAction::SetTrue)
                                .help("Toggle $mode"),
                        )
                        .arg(
                            clap::Arg::new("mode")
                                .long("mode")
                                .value_parser(["a\"b", "$c"]),
                        )
                        .subcommand(Command::new("deep").visible_alias("d")),
                ),
            ),
        );
        root.build();
        let mut script = Vec::new();
        append_fish_deep_subcommand_completions(&root, &mut script).unwrap();
        let text = String::from_utf8(script).unwrap();

        assert!(
            text.contains(
                "__fish_seen_subcommand_from top t; and __fish_seen_subcommand_from mid m"
            ),
            "ancestor visible aliases must appear in fish condition:\n{text}"
        );
        assert!(
            text.contains(
                "__fish_seen_subcommand_from leaf; and not __fish_seen_subcommand_from deep d\" -l flag -d 'Toggle $mode'"
            ),
            "depth-3 flag must guard against depth-4 grandchildren and omit `-r`/`true false`:\n{text}"
        );
        assert!(
            text.contains("-l mode -r -f -a \"a\\\"b \\$c\""),
            "value parser choices must escape Fish double-quote metacharacters:\n{text}"
        );
    }

    #[test]
    fn fish_dedup_checks_exact_subcommand_token_boundaries_and_ignores_negated_clauses() {
        let env = Command::new("env");
        let bypass = Command::new("bypass");
        let chain = [&env, &bypass];

        // Prefix match (`env-sync`) must NOT falsely count as `env`.
        let prefix_only = "complete -c lpm -n \"__fish_lpm_using_subcommand env-sync; and __fish_seen_subcommand_from bypass\" -f -a \"add\"";
        assert!(!fish_script_already_completes_subcommand(
            prefix_only,
            &chain,
            "add"
        ));

        // Negated clause (`not __fish_seen_subcommand_from bypass`) must NOT count as seen.
        let negated = "complete -c lpm -n \"__fish_lpm_using_subcommand env; and not __fish_seen_subcommand_from bypass\" -f -a \"add\"";
        assert!(!fish_script_already_completes_subcommand(
            negated, &chain, "add"
        ));

        // Exact positive clauses and exact argument match MUST be detected.
        let exact = "complete -c lpm -n \"__fish_lpm_using_subcommand env; and __fish_seen_subcommand_from bypass; and not __fish_seen_subcommand_from add list\" -f -a \"add\" -d 'Add'";
        assert!(fish_script_already_completes_subcommand(
            exact, &chain, "add"
        ));
    }

    #[test]
    fn synthetic_leaf_subcommands_inherit_parent_flags_and_env_extra_args() {
        let mut source = crate::Cli::command();
        source.build();
        let mut public = public_command(&source);
        public.build();

        for (top, sub, expected_flag) in [
            ("proxy", "start", "detach"),
            ("cert", "rotate", "keep-old-trusted"),
            ("ports", "kill", "pid"),
            ("tunnel", "start", "tunnel-auth"),
            ("config", "set", "custom"),
        ] {
            let leaf = public
                .find_subcommand(top)
                .and_then(|cmd| cmd.find_subcommand(sub))
                .unwrap_or_else(|| panic!("missing `lpm {top} {sub}`"));
            assert!(
                leaf.get_arguments()
                    .any(|arg| arg.get_long() == Some(expected_flag)),
                "`lpm {top} {sub}` must inherit parent flag `--{expected_flag}`"
            );
        }

        let env_import = public
            .find_subcommand("env")
            .and_then(|cmd| cmd.find_subcommand("import"))
            .expect("`lpm env import`");
        assert!(
            env_import
                .get_arguments()
                .any(|arg| arg.is_positional() && arg.get_id() == "extra"),
            "`lpm env import` must preserve trailing `extra` positional for file completion"
        );
    }
}
