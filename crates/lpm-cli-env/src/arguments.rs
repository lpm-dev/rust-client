use clap::{Args, CommandFactory, Parser, Subcommand};
use lpm_common::LpmError;

#[derive(Args)]
pub(super) struct Environment {
    /// The environment, by name or by an alias lpm.json gives it; default
    /// when left out.
    #[arg(long, value_parser = clap::builder::NonEmptyStringValueParser::new())]
    pub env: Option<String>,
}

#[derive(Args)]
pub(super) struct Scope {
    /// Validate the selected command stage.
    #[arg(long, value_parser = stage_name)]
    pub stage: Option<lpm_env::EnvStage>,
    /// Validate a named service within the selected environment and stage.
    #[arg(long, value_parser = service_name)]
    pub service: Option<String>,
}

fn stage_name(value: &str) -> Result<lpm_env::EnvStage, String> {
    lpm_env::EnvStage::parse(value)
        .ok_or_else(|| "stage must be development, build, runtime, ci, or test".into())
}
fn service_name(value: &str) -> Result<String, String> {
    lpm_env::resolver::validate_env_name(value)?;
    Ok(value.into())
}

#[derive(Parser)]
#[command(name = "lpm env")]
struct LocalCommand {
    #[command(subcommand)]
    action: LocalAction,
}

/// Where `set` and `override set` take values from.
#[derive(Args)]
#[command(group(
    clap::ArgGroup::new("values")
        .required(true)
        .multiple(true)
        .args(["entries", "from_files"])
))]
pub(super) struct Values {
    /// A key to ask for, hidden, in a terminal, or KEY=VALUE.
    #[arg(num_args = 1.., value_name = "KEY")]
    pub entries: Vec<String>,
    /// Read the value of the one KEY given without = from standard input.
    #[arg(long)]
    pub stdin: bool,
    /// Read a key's value from a file or a pipe, at most 100 KiB. Can be
    /// repeated.
    #[arg(long = "from-file", value_name = "KEY=PATH")]
    pub from_files: Vec<String>,
}

/// The paragraphs both `set` commands end with.
macro_rules! value_entry_help {
    () => {
        "

A KEY=VALUE argument is saved in your shell history and is visible to other
processes on this computer while lpm runs. Use it only for values that aren't
secret.

From the prompt, standard input or a file, a value that is one line loses the
line break at its end. A value of several lines, such as a PEM key, is kept
exactly, except that each line break pasted into the prompt is a line feed."
    };
}

const SET_AFTER_HELP: &str = concat!(
    "\
Examples:
  lpm env set API_KEY                          Ask for the value, hidden
  op read op://dev/api/key | lpm env set API_KEY --stdin
  lpm env set --from-file TLS_KEY=./tls.key
  lpm env set --from-file A=<(op read op://dev/a) --from-file B=<(op read op://dev/b)
  lpm env set PORT=3000                        A value that isn't secret",
    value_entry_help!()
);

/// Which releases can't use a project with personal overrides: LPM Vault's
/// only on a Mac, which alone has it.
#[cfg(target_os = "macos")]
macro_rules! refusing_releases_help {
    () => {
        "LPM CLI 0.82.0 to 0.89.0 and LPM Vault 1.1.0 to 1.3.0
can't use a project with overrides until they're updated, and an LPM CLI older
than 0.82.0 runs it with team values."
    };
}
#[cfg(not(target_os = "macos"))]
macro_rules! refusing_releases_help {
    () => {
        "LPM CLI 0.82.0 to 0.89.0 can't use
a project with overrides until it's updated, and an LPM CLI older than 0.82.0
runs it with team values."
    };
}

const OVERRIDE_SET_AFTER_HELP: &str = concat!(
    "\
Examples:
  lpm env override set DATABASE_URL --env=development    Ask for the value, hidden
  echo \"$LOCAL_URL\" | lpm env override set API_URL --stdin
  lpm env override set --from-file TLS_KEY=./dev.key
  lpm env override set LOG_LEVEL=debug                   A value that isn't secret

A personal override is this computer's own value for a key. LPM applies it when
it runs, prints or checks the project here. It never syncs, and LPM leaves it
out when it pushes values or sends them to CI or a platform. Once the project
has one, its tasks, and the tasks that depend on them, don't use the remote task
cache on this computer. ",
    refusing_releases_help!(),
    value_entry_help!()
);

#[derive(Subcommand)]
pub(super) enum OverrideAction {
    /// Give keys this computer's own value, on top of the team's.
    #[command(after_help = OVERRIDE_SET_AFTER_HELP)]
    Set {
        #[command(flatten)]
        environment: Environment,
        #[command(flatten)]
        values: Values,
    },
    /// Leave out the project's value for keys when LPM runs the project on
    /// this computer.
    Unset {
        #[command(flatten)]
        environment: Environment,
        /// The keys to leave out, such as `DEBUG`.
        #[arg(required = true, num_args = 1.., value_name = "KEY")]
        keys: Vec<String>,
    },
    /// Remove this computer's override of keys, so they get the project's
    /// value, if it has one.
    Remove {
        #[command(flatten)]
        environment: Environment,
        /// The keys whose override to remove.
        #[arg(required = true, num_args = 1.., value_name = "KEY")]
        keys: Vec<String>,
    },
    /// List this computer's overrides: names only, values with --reveal.
    List {
        /// Only this environment, by name or by an alias lpm.json gives it;
        /// every environment when left out.
        #[arg(long, value_parser = clap::builder::NonEmptyStringValueParser::new())]
        env: Option<String>,
        /// Show values.
        #[arg(long)]
        reveal: bool,
    },
    /// Remove every override of one environment, or of all of them.
    #[command(group(clap::ArgGroup::new("scope").required(true).args(["env", "all"])))]
    Clear {
        /// The environment whose overrides to remove, by name or by an alias
        /// lpm.json gives it.
        #[arg(long, value_parser = clap::builder::NonEmptyStringValueParser::new())]
        env: Option<String>,
        /// Every environment's overrides.
        #[arg(long, conflicts_with = "env")]
        all: bool,
        /// Remove them without asking first, as a script or `--json` must.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
pub(super) enum LocalAction {
    /// Store values in this project's env.
    #[command(after_help = SET_AFTER_HELP)]
    Set {
        #[command(flatten)]
        environment: Environment,
        #[command(flatten)]
        values: Values,
    },
    Get {
        #[command(flatten)]
        environment: Environment,
        key: String,
        #[arg(long)]
        reveal: bool,
    },
    /// Explain which value a command will use for a key and where it comes from.
    Inspect {
        #[command(flatten)]
        environment: Environment,
        #[command(flatten)]
        scope: Scope,
        /// Inspect in the context of a named lpm.json task or package.json script.
        #[arg(long, value_parser = clap::builder::NonEmptyStringValueParser::new())]
        script: Option<String>,
        /// Open this key in LPM Vault (navigation only).
        #[arg(long)]
        open: bool,
        key: String,
    },
    List {
        #[command(flatten)]
        environment: Environment,
        #[arg(long)]
        reveal: bool,
    },
    Delete {
        #[command(flatten)]
        environment: Environment,
        /// Delete this project's synced cloud env vault (local values stay untouched).
        #[arg(long, conflicts_with_all = ["env", "keys"])]
        cloud: bool,
        /// Skip confirmation prompt when deleting a cloud env vault.
        #[arg(long, short = 'y', requires = "cloud")]
        yes: bool,
        /// Cloud vault ID to delete (defaults to this project's configured vault ID).
        #[arg(long = "vault-id", value_name = "ID", requires = "cloud")]
        vault_id: Option<String>,
        #[arg(required_unless_present = "cloud", num_args = 1..)]
        keys: Vec<String>,
    },
    /// Store the values a .env file holds.
    Import {
        #[command(flatten)]
        environment: Environment,
        /// The .env file or pipe, or - to read it from standard input
        /// (./- names a file called -).
        #[arg(value_name = "FILE")]
        file: String,
        /// Replace values the env already has.
        #[arg(long)]
        overwrite: bool,
    },
    Export {
        #[command(flatten)]
        environment: Environment,
        file: String,
        #[arg(long)]
        ci: bool,
        /// Proceed even when `--env` matches no declared environment, `.env.<name>` file, or stored environment.
        #[arg(long = "allow-missing-env")]
        allow_missing_env: bool,
    },
    Print {
        #[command(flatten)]
        environment: Environment,
        #[command(flatten)]
        scope: Scope,
        #[arg(long, value_parser = print_format)]
        format: Option<lpm_env::PrintFormat>,
        #[arg(long)]
        schema_only: bool,
        /// Print only declared browser-visible variables.
        #[arg(long)]
        client_only: bool,
        #[arg(long, conflicts_with_all = ["format", "schema_only", "client_only", "stage", "service"])]
        ci: bool,
        /// Proceed even when `--env` matches no declared environment, `.env.<name>` file, or stored environment.
        #[arg(long = "allow-missing-env")]
        allow_missing_env: bool,
    },
    Example {
        #[command(flatten)]
        environment: Environment,
    },
    Check {
        #[command(flatten)]
        environment: Environment,
        #[command(flatten)]
        scope: Scope,
    },
    /// Check stored key names against .env.example.
    Validate {
        #[arg(long)]
        strict: bool,
    },
    /// Check declarations and imports without reading environment values.
    Schema,
    /// Generate separate typed server and client environment modules.
    Generate {
        #[command(flatten)]
        environment: Environment,
        #[command(flatten)]
        scope: Scope,
        /// Where the modules go, relative to the directory the command runs in
        /// and inside the project. Defaults to `env.generated` at the project
        /// root.
        #[arg(long, value_name = "DIR")]
        out_dir: Option<std::path::PathBuf>,
        #[arg(long, default_value = "default", value_parser = adapter)]
        adapter: lpm_env_codegen::Adapter,
        /// Check every generated byte without changing files or acquiring locks.
        #[arg(long)]
        check: bool,
    },
    Init {
        #[arg(long)]
        force: bool,
    },
    /// This computer's own values for keys, on top of the team's.
    Override {
        #[command(subcommand)]
        action: OverrideAction,
    },
    /// Show what's damaged in this project's newer data, such as its personal
    /// overrides, and repair it.
    Repair {
        /// Repair without asking first.
        #[arg(long)]
        yes: bool,
    },
    /// Plant a companion storage state for this project, for trying LPM and
    /// LPM Vault against the same data by hand. Debug builds only.
    #[cfg(debug_assertions)]
    #[command(name = "debug-companion", hide = true)]
    DebugCompanion {
        /// overrides, overrides-v1, missing-record, invalid-marker,
        /// unlisted-records, newer-version, approved-values, read-only,
        /// interrupted-deletion, stuck-restore, contradictory-record,
        /// weak-values, orphans or clear.
        state: String,
        #[command(flatten)]
        environment: Environment,
        /// A personal override to plant, for the overrides states.
        #[arg(long = "set", value_name = "NAME=VALUE")]
        set: Vec<String>,
        /// A name the overrides states unset.
        #[arg(long = "unset", value_name = "NAME")]
        unset: Vec<String>,
    },
    #[cfg_attr(
        target_os = "macos",
        doc = "Show how this project's values changed on this Mac, from local history."
    )]
    #[cfg_attr(
        not(target_os = "macos"),
        doc = "Show how this project's values changed on this computer, from local history."
    )]
    /// lpm.dev's activity log is `lpm env log`.
    #[command(args_conflicts_with_subcommands = true)]
    History {
        #[command(subcommand)]
        action: Option<HistoryAction>,
        /// Only changes to this key.
        key: Option<String>,
        #[command(flatten)]
        environment: Environment,
        /// Only changes from one source: app, cli, import, restore, pull,
        /// rollback or outside.
        #[arg(long, value_parser = source_group)]
        source: Option<lpm_vault::history::SourceGroup>,
        /// Show at most this many changes, newest first.
        #[arg(long, value_name = "N")]
        limit: Option<usize>,
        /// Show values. Without it, values are hidden.
        #[arg(long)]
        reveal: bool,
    },
    /// Roll back changes recorded in local history. Nothing is pushed.
    #[command(group(clap::ArgGroup::new("target").required(true).multiple(false)))]
    Rollback {
        /// Roll an environment back to its state right after this entry.
        #[arg(long, value_name = "ENTRY", group = "target")]
        to: Option<String>,
        /// Roll an environment back to its state right before this entry,
        /// or with one --key, that key to its value before it.
        #[arg(long, value_name = "ENTRY", group = "target")]
        before: Option<String>,
        /// Undo the keys this entry changed, in every environment it
        /// touched unless --env picks one.
        #[arg(long, value_name = "ENTRY", group = "target")]
        undo: Option<String>,
        #[command(flatten)]
        environment: Environment,
        /// Only these keys.
        #[arg(long = "key", value_name = "KEY")]
        keys: Vec<String>,
        /// Roll back without asking first.
        #[arg(long)]
        yes: bool,
    },
    Ls,
    Log,
    Unpair,
    /// Let this folder use the env project its lpm.json names, on this
    /// machine.
    Link {
        /// Link without asking first.
        #[arg(long)]
        yes: bool,
    },
    /// Stop a folder from using this env project on this machine.
    Unlink {
        /// The folder to unlink; this one when omitted.
        folder: Option<std::path::PathBuf>,
    },
    /// Show the folders linked to this env project on this machine.
    Links,
    Diff {
        #[arg(num_args = 0..=2)]
        environments: Vec<String>,
        /// Proceed even when a requested environment matches no declared environment, `.env.<name>` file, or stored environment.
        #[arg(long = "allow-missing-env")]
        allow_missing_env: bool,
    },
    #[command(alias = "cp")]
    Copy {
        source: String,
        target: String,
        #[arg(long)]
        overwrite: bool,
    },
}

#[derive(Subcommand)]
pub(super) enum HistoryAction {
    /// Show one entry.
    Show {
        /// The entry's ID: the 8-digit short ID, any unique prefix of at least
        /// 6 hex digits, or all 32.
        entry: String,
        /// Show values. Without it, values are hidden.
        #[arg(long)]
        reveal: bool,
    },
    /// Show whether local history is on and how much it keeps.
    Status,
    /// Turn local history on. It starts empty at the next change.
    On,
    #[cfg_attr(
        target_os = "macos",
        doc = "Turn local history off and delete it on this Mac."
    )]
    #[cfg_attr(
        not(target_os = "macos"),
        doc = "Turn local history off and delete it on this computer."
    )]
    Off {
        /// Turn it off without asking first.
        #[arg(long)]
        yes: bool,
    },
    /// Remove one value from local history: by default KEY's value after
    /// ENTRY, from KEY in every environment.
    Forget {
        entry: String,
        key: String,
        #[command(flatten)]
        environment: Environment,
        /// The value before ENTRY instead of after it.
        #[arg(long)]
        before: bool,
        /// Only the chosen environment.
        #[arg(long)]
        only_env: bool,
        /// Every other key that holds the same value too.
        #[arg(long)]
        all_keys: bool,
        /// Remove it without asking first.
        #[arg(long)]
        yes: bool,
    },
}

impl LocalAction {
    /// Whether the action reads or writes the values of the env project
    /// the folder names, which needs the folder to be linked to it. Actions
    /// that read lpm.json once into a snapshot (`init`, `ls`, `log`, `diff`)
    /// check the snapshot's env project themselves.
    pub(super) fn uses_project_values(&self) -> bool {
        match self {
            Self::Set { .. }
            | Self::Get { .. }
            | Self::Inspect { .. }
            | Self::List { .. }
            | Self::Delete { .. }
            | Self::Import { .. }
            | Self::Export { .. }
            | Self::Print { .. }
            | Self::Check { .. }
            | Self::Validate { .. }
            | Self::Repair { .. }
            | Self::Override { .. }
            | Self::History { .. }
            | Self::Rollback { .. }
            | Self::Copy { .. } => true,
            #[cfg(debug_assertions)]
            Self::DebugCompanion { .. } => true,
            Self::Example { .. }
            | Self::Init { .. }
            | Self::Ls
            | Self::Log
            | Self::Diff { .. }
            | Self::Schema
            | Self::Generate { .. }
            | Self::Unpair
            | Self::Link { .. }
            | Self::Unlink { .. }
            | Self::Links => false,
        }
    }
}

fn source_group(value: &str) -> Result<lpm_vault::history::SourceGroup, String> {
    lpm_vault::history::SourceGroup::from_name(value).ok_or_else(|| {
        "source must be app, cli, import, restore, pull, rollback, or outside".into()
    })
}

const LOCAL_SYNC_SUBCOMMANDS: &[&str] = &[
    "set", "get", "inspect", "list", "delete", "import", "export", "print", "example", "check",
    "validate", "schema", "generate", "init", "repair", "override", "ls", "copy", "cp", "history",
    "rollback", "link", "unlink", "links",
];

const LOCAL_ASYNC_SUBCOMMANDS: &[&str] = &["log", "unpair", "diff"];

pub(super) fn is_local_sync_subcommand(args: &[&str]) -> bool {
    let Some(first) = args.first().copied() else {
        return false;
    };
    if first == "delete"
        && args
            .iter()
            .take_while(|&&arg| arg != "--")
            .any(|&arg| arg == "--cloud")
    {
        return false;
    }
    (cfg!(debug_assertions) && first == "debug-companion")
        || LOCAL_SYNC_SUBCOMMANDS.contains(&first)
}

const REMOTE_VALUE_FLAGS: &[&str] = &[
    "--org",
    "--to",
    "--from",
    "--env",
    "--accept-recipient-keys",
    "--token",
    "--label",
    "--linked-env",
    "--project",
    "--project-id",
    "--team",
    "--team-id",
    "--target",
    "--url",
    "--application",
    "--app",
    "--repository",
    "--repository-id",
    "--repo",
    "--workflow",
    "--branch",
    "--events",
    "--provider",
    "--vercel-env",
    "--environment",
    "--service",
    "--vault-id",
];

fn has_standalone_help_flag(args: &[&str]) -> bool {
    let mut skip_next = false;
    for &arg in args {
        if arg == "--" {
            break;
        }
        if skip_next {
            skip_next = false;
            continue;
        }
        if matches!(arg, "-h" | "--help") {
            return true;
        }
        if REMOTE_VALUE_FLAGS.contains(&arg) {
            skip_next = true;
        }
    }
    false
}

fn print_remote_subcommand_help(subcommand: &str, rest: &[&str]) -> bool {
    if subcommand == "oidc" && rest.first().copied() == Some("allow") {
        crate::oidc::print_oidc_allow_help();
        return true;
    }
    if let Some(help) = remote_subcommand_help(subcommand, rest) {
        print!("{help}");
        return true;
    }
    false
}

fn remote_subcommand_help(subcommand: &str, rest: &[&str]) -> Option<&'static str> {
    match subcommand {
        "push" => Some(
            "Push local vault environments to LPM Cloud or a connected platform.\n\n\
             Usage:\n  \
               lpm env push [--force] [--yes]\n  \
               lpm env push --to <platform> [--org <org-slug>] [--env <environment>] [--clean] [--yes]\n\n\
             Options:\n  \
               --force              Overwrite remote cloud state or recreate a missing bound vault\n  \
               --to <platform>      Push to a connected platform (vercel, coolify, fly, github-actions, railway)\n  \
               --org <org-slug>     Target organization scope for platform push\n  \
               --env <environment>  Environment to push to the platform\n  \
               --clean              Remove platform variables not present in LPM\n  \
               -y, --yes            Skip overwrite confirmation prompts\n  \
               -h, --help           Print help\n",
        ),
        "pull" => Some(
            "Pull vault environments from LPM Cloud, an organization, a platform, or CI OIDC.\n\n\
             Usage:\n  \
               lpm env pull [--yes]\n  \
               lpm env pull --org <org-slug> [--yes]\n  \
               lpm env pull --from <platform> [--org <org-slug>] [--env <environment>] [--yes]\n  \
               lpm env pull --oidc [OPTIONS]\n\n\
             Options:\n  \
               --org <org-slug>     Pull from an organization vault\n  \
               --from <platform>    Pull from a connected platform (vercel, coolify, fly, github-actions, railway)\n  \
               --env <environment>  Environment to pull\n  \
               --oidc               Authenticate via CI OIDC token exchange\n  \
               -y, --yes            Skip overwrite confirmation prompts\n  \
               -h, --help           Print help\n",
        ),
        "share" => Some(
            "Share this project's vault with an organization.\n\n\
             Usage:\n  \
               lpm env share --org <org-slug> [--accept-recipient-keys <fingerprint>] [--force]\n\n\
             Options:\n  \
               --org <org-slug>                      Organization to share the vault with\n  \
               --accept-recipient-keys <fingerprint> Approve an updated recipient key set\n  \
               --force                               Recreate a missing previously bound organization vault\n  \
               -h, --help                            Print help\n",
        ),
        "pair" => Some(
            "Pair a browser session with this CLI for encrypted vault access.\n\n\
             Usage:\n  \
               lpm env pair <CODE> [--yes]\n\n\
             Arguments:\n  \
               <CODE>      6-character pairing code shown in the dashboard\n\n\
             Options:\n  \
               -y, --yes   Skip interactive confirmation prompt\n  \
               -h, --help  Print help\n",
        ),
        "list-remote" | "ls-remote" => Some(
            "List remote cloud vaults accessible to your account or an organization.\n\n\
             Usage:\n  \
               lpm env list-remote [--org <org-slug>]\n\n\
             Options:\n  \
               --org <org-slug>  List vaults shared with the specified organization\n  \
               -h, --help        Print help\n",
        ),
        "rotate-key" => Some(
            "Rotate the project's encryption key for personal or organization cloud sync.\n\n\
             Usage:\n  \
               lpm env rotate-key [--org <org-slug> [--accept-recipient-keys <fingerprint>]]\n\n\
             Options:\n  \
               --org <org-slug>                      Rotate the shared organization project key\n  \
               --accept-recipient-keys <fingerprint> Approve an updated recipient key set (requires --org)\n  \
               -h, --help                            Print help\n",
        ),
        "rotate-sharing-key" => Some(
            "Rotate your account's X25519 sharing keypair (interactive terminal required).\n\n\
             Usage:\n  \
               lpm env rotate-sharing-key\n\n\
             Options:\n  \
               -h, --help  Print help\n",
        ),
        "connect" => Some(
            "Connect this project's vault to an external deployment platform.\n\n\
             Usage:\n  \
               lpm env connect <platform> [OPTIONS]\n\n\
             Platforms:\n  \
               vercel, coolify, fly, github-actions, railway\n\n\
             Common Options:\n  \
               --org <org-slug>     Connect under an organization scope\n  \
               --token <token>      Platform API token\n  \
               --label <label>      Display label for this connection\n  \
               --linked-env <env>   LPM environment linked to this platform target\n  \
               -h, --help           Print help\n",
        ),
        "status" => Some(
            "Show connected platform sync status for this project.\n\n\
             Usage:\n  \
               lpm env status [--org <org-slug>]\n\n\
             Options:\n  \
               --org <org-slug>  Inspect organization platform connections\n  \
               -h, --help        Print help\n",
        ),
        "oidc" => match rest.first().copied() {
            Some("list") => Some(
                "List configured OIDC CI pull policies for this project.\n\n\
                 Usage:\n  \
                   lpm env oidc list [--org=<org-slug>]\n\n\
                 Options:\n  \
                   --org=<org-slug>  List policies for an organization project\n  \
                   -h, --help        Print help\n",
            ),
            Some("disable") => Some(
                "Disable OIDC server decryption and revoke CI pull credentials.\n\n\
                 Usage:\n  \
                   lpm env oidc disable [--org=<org-slug>]\n\n\
                 Options:\n  \
                   --org=<org-slug>  Disable OIDC policy for an organization project\n  \
                   -h, --help        Print help\n",
            ),
            _ => Some(crate::oidc::OIDC_HELP_TEXT),
        },
        _ => None,
    }
}

pub(super) fn is_help_request(args: &[&str]) -> bool {
    if args.first().copied() == Some("help") {
        return true;
    }
    if !args
        .iter()
        .take_while(|&&arg| arg != "--")
        .any(|&arg| matches!(arg, "-h" | "--help"))
    {
        return false;
    }
    if let Some((&first, rest)) = args.split_first()
        && has_standalone_help_flag(rest)
        && ((first == "oidc" && rest.first().copied() == Some("allow"))
            || remote_subcommand_help(first, rest).is_some())
    {
        return true;
    }
    matches!(
        LocalCommand::try_parse_from(std::iter::once("lpm env").chain(args.iter().copied())),
        Err(error) if error.kind() == clap::error::ErrorKind::DisplayHelp
    )
}

pub(super) fn try_display_help(args: &[&str]) -> Result<bool, LpmError> {
    if let Some((&"help", rest)) = args.split_first() {
        if rest.is_empty() || rest == ["help"] {
            let mut command = LocalCommand::command();
            let _ = command.print_help();
            println!(
                "\nCloud, platform, and OIDC subcommands:\n  \
                   push, pull, share, pair, list-remote, rotate-key, rotate-sharing-key,\n  \
                   connect, status, oidc (allow, list, disable)\n\n\
                 Run `lpm env <subcommand> --help` or `lpm env help <subcommand>` for details."
            );
            return Ok(true);
        }
        if rest[0] == "help" {
            return Err(LpmError::Usage {
                kind: lpm_common::UsageKind::TooManyValues,
                message: format!(
                    "unexpected argument `{}` for `lpm env help`; run `lpm env --help` to see available subcommands",
                    rest[1]
                ),
            });
        }
        if print_remote_subcommand_help(rest[0], &rest[1..]) {
            return Ok(true);
        }
        let mut synthetic = Vec::with_capacity(rest.len() + 2);
        synthetic.push("lpm env");
        synthetic.extend_from_slice(rest);
        synthetic.push("--help");
        match LocalCommand::try_parse_from(synthetic) {
            Err(error) if error.kind() == clap::error::ErrorKind::DisplayHelp => {
                let _ = error.print();
                return Ok(true);
            }
            Err(error) if error.kind() == clap::error::ErrorKind::InvalidSubcommand => {
                let unknown = error
                    .get(clap::error::ContextKind::InvalidSubcommand)
                    .map_or_else(|| rest[0].to_string(), ToString::to_string);
                return Err(LpmError::Usage {
                    kind: lpm_common::UsageKind::InvalidSubcommand,
                    message: format!(
                        "unknown `lpm env` subcommand `{unknown}`; run `lpm env --help` to see available subcommands"
                    ),
                });
            }
            Err(error) => {
                let kind = match error.kind() {
                    clap::error::ErrorKind::InvalidSubcommand => {
                        lpm_common::UsageKind::InvalidSubcommand
                    }
                    clap::error::ErrorKind::UnknownArgument => {
                        lpm_common::UsageKind::UnknownArgument
                    }
                    clap::error::ErrorKind::TooManyValues => lpm_common::UsageKind::TooManyValues,
                    clap::error::ErrorKind::ArgumentConflict => {
                        lpm_common::UsageKind::ArgumentConflict
                    }
                    _ => lpm_common::UsageKind::InvalidValue,
                };
                let rendered = error.to_string();
                let message = rendered
                    .lines()
                    .next()
                    .unwrap_or("invalid `lpm env help` arguments")
                    .trim_start_matches("error: ")
                    .to_owned();
                return Err(LpmError::Usage { kind, message });
            }
            Ok(_) => {
                return Err(LpmError::Usage {
                    kind: lpm_common::UsageKind::UnknownArgument,
                    message: "invalid `lpm env help` arguments; run `lpm env --help` to see available subcommands".to_owned(),
                });
            }
        }
    }

    if !args
        .iter()
        .take_while(|&&arg| arg != "--")
        .any(|&arg| matches!(arg, "-h" | "--help"))
    {
        return Ok(false);
    }

    if let Some((&first, rest)) = args.split_first()
        && has_standalone_help_flag(rest)
        && print_remote_subcommand_help(first, rest)
    {
        return Ok(true);
    }

    match LocalCommand::try_parse_from(std::iter::once("lpm env").chain(args.iter().copied())) {
        Err(error) if error.kind() == clap::error::ErrorKind::DisplayHelp => {
            let _ = error.print();
            Ok(true)
        }
        _ => Ok(false),
    }
}

pub(super) fn parse(
    args: &[&str],
    json_output: bool,
    host: &dyn crate::EnvHost,
) -> Result<Option<LocalAction>, LpmError> {
    let is_local_action = is_local_sync_subcommand(args)
        || (args.first().copied() == Some("delete")
            && args
                .iter()
                .take_while(|&&arg| arg != "--")
                .any(|&arg| arg == "--cloud"))
        || args
            .first()
            .copied()
            .is_some_and(|first| LOCAL_ASYNC_SUBCOMMANDS.contains(&first));
    if !is_local_action {
        return Ok(None);
    }
    LocalCommand::try_parse_from(std::iter::once("lpm env").chain(args.iter().copied()))
        .map(|command| Some(command.action))
        .map_err(|error| {
            if !error.use_stderr() {
                let _ = error.print();
                return LpmError::ExitCode(0);
            }
            // The help a missing subcommand shows holds nothing typed.
            if !json_output
                && error.kind() == clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
            {
                let _ = error.print();
                return LpmError::ExitCode(2);
            }
            let action = if args[0] == "cp" { "copy" } else { args[0] };
            let hint = format!("Run `lpm env {action} --help` for usage.");
            // Both renderers redact URL credentials, which clap's own
            // rendering would repeat from a mistyped argument.
            if json_output {
                host.print_json_clap_error(&error, Some(&hint));
            } else {
                host.render_slim_clap_error(&error, Some(&hint));
            }
            LpmError::ExitCode(2)
        })
}

fn adapter(value: &str) -> Result<lpm_env_codegen::Adapter, String> {
    lpm_env_codegen::Adapter::parse(value)
        .ok_or_else(|| "adapter must be default, node, nextjs, or vite".into())
}

fn print_format(value: &str) -> Result<lpm_env::PrintFormat, String> {
    lpm_env::PrintFormat::parse(value).ok_or_else(|| {
        format!(
            "unknown format: '{value}'. Available: {}",
            lpm_env::PrintFormat::all_names()
        )
    })
}

#[cfg(test)]
mod tests {
    use super::CommandFactory;

    #[test]
    fn override_set_help_names_lpm_vault_on_a_mac_alone() {
        assert_eq!(
            super::OVERRIDE_SET_AFTER_HELP.contains("LPM Vault"),
            cfg!(target_os = "macos")
        );
        assert!(super::OVERRIDE_SET_AFTER_HELP.contains("LPM CLI 0.82.0 to 0.89.0"));
    }

    #[test]
    fn override_set_help_names_the_releases_the_first_override_s_notice_names() {
        let help = super::OVERRIDE_SET_AFTER_HELP
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let notice = super::super::personal_overrides::refusing_releases(cfg!(target_os = "macos"))
            .to_string();
        let releases = notice.split(" can't use").next().unwrap_or_default();
        assert!(help.contains(releases), "{help}\n{releases}");
    }

    /// The long help of the subcommand at `path`, its whitespace collapsed.
    fn long_help(path: &[&str]) -> String {
        let mut command = super::LocalCommand::command();
        let mut subcommand = &mut command;
        for name in path {
            subcommand = subcommand
                .find_subcommand_mut(name)
                .expect("subcommand registered");
        }
        let mut buffer = Vec::new();
        subcommand
            .write_long_help(&mut buffer)
            .expect("write the help");
        String::from_utf8(buffer)
            .expect("UTF-8 help")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }

    #[test]
    fn both_set_commands_say_what_happens_to_a_value_s_line_breaks() {
        for path in [&["set"][..], &["override", "set"]] {
            let help = long_help(path);
            assert!(
                help.contains(
                    "From the prompt, standard input or a file, a value that is one line loses the line break at its end."
                ),
                "{path:?}: {help}"
            );
            assert!(
                help.contains("A KEY=VALUE argument is saved in your shell history"),
                "{path:?}: {help}"
            );
        }
    }

    #[cfg(debug_assertions)]
    #[test]
    fn debug_companion_help_names_every_state() {
        let command = super::LocalCommand::command();
        let help = command
            .find_subcommand("debug-companion")
            .and_then(|debug| {
                debug
                    .get_arguments()
                    .find(|argument| argument.get_id() == "state")
            })
            .and_then(|state| state.get_help())
            .expect("the state argument's help")
            .to_string();
        for name in lpm_vault::DebugCompanionState::NAMES {
            assert!(help.contains(name), "{name} is missing from: {help}");
        }
    }

    #[test]
    fn delete_cloud_flags_route_async_and_reject_key_or_env_conflicts() {
        assert!(!super::is_local_sync_subcommand(&[
            "delete", "--cloud", "--yes"
        ]));
        assert!(super::is_local_sync_subcommand(&["delete", "API_KEY"]));
        assert!(super::is_local_sync_subcommand(&[
            "delete", "--", "--cloud"
        ]));

        use clap::Parser as _;
        let parsed = super::LocalCommand::try_parse_from([
            "lpm env",
            "delete",
            "--cloud",
            "--yes",
            "--vault-id",
            "vault-123",
        ])
        .expect("cloud delete args must parse");
        assert!(matches!(
            parsed.action,
            super::LocalAction::Delete {
                cloud: true,
                yes: true,
                ref vault_id,
                ref keys,
                ..
            } if vault_id.as_deref() == Some("vault-123") && keys.is_empty()
        ));

        assert!(
            super::LocalCommand::try_parse_from(["lpm env", "delete", "--cloud", "API_KEY"])
                .is_err(),
            "cloud delete must reject local key names"
        );
        assert!(
            super::LocalCommand::try_parse_from([
                "lpm env",
                "delete",
                "--cloud",
                "--env",
                "production"
            ])
            .is_err(),
            "cloud delete must reject --env"
        );
    }

    #[test]
    fn oidc_help_matches_org_flag_syntax_and_unknown_help_reports_name() {
        for sub in ["list", "disable"] {
            let help = super::remote_subcommand_help("oidc", &[sub])
                .expect("oidc subcommand help must exist");
            assert!(
                help.contains("--org=<org-slug>"),
                "oidc {sub} help must document --org=<org-slug>:\n{help}"
            );
        }
        let err = super::try_display_help(&["help", "nonexistent", "--extra", "arg"])
            .expect_err("unknown env help subcommand must fail");
        assert_eq!(err.error_code(), "usage");
        let msg = err.to_string();
        assert!(
            msg.contains("`nonexistent`"),
            "error must name only the unknown subcommand token: {msg}"
        );
        assert!(
            !msg.contains("--extra"),
            "error must not include trailing arguments in the subcommand name: {msg}"
        );

        assert!(
            super::try_display_help(&["help", "help"]).expect("`lpm env help help` must succeed")
        );

        let bad_flag_err = super::try_display_help(&["help", "set", "--bogus"])
            .expect_err("valid subcommand with bogus flag must fail");
        assert_eq!(bad_flag_err.error_code(), "usage");
        assert!(
            !bad_flag_err
                .to_string()
                .contains("unknown `lpm env` subcommand"),
            "known subcommand with bogus flag must not claim subcommand is unknown: {bad_flag_err}"
        );

        let help_extra_err = super::try_display_help(&["help", "help", "foo"])
            .expect_err("extra arg after `help help` must fail");
        assert_eq!(help_extra_err.error_code(), "usage");
        assert!(
            !help_extra_err
                .to_string()
                .contains("unknown `lpm env` subcommand"),
            "`help help foo` must not claim `help` is unknown: {help_extra_err}"
        );
    }
}
