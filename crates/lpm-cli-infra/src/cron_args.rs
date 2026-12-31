use clap::{Args, Subcommand, ValueEnum};
use std::path::PathBuf;

/// Manage persistent, project-aware scheduled cron jobs.
#[derive(Args, Debug, Clone)]
pub struct CronArgs {
    #[command(subcommand)]
    pub action: Option<CronAction>,
}

#[derive(Subcommand, Debug, Clone)]
pub enum CronAction {
    /// Register a new scheduled cron job.
    Add(CronAddArgs),

    /// List all scheduled cron jobs on this machine (current project grouped first).
    #[command(visible_alias = "ls")]
    List(CronListArgs),

    /// Show full details, upcoming runs, and recent execution history for a job.
    Show(CronShowArgs),

    /// Update an existing scheduled cron job.
    Update(CronUpdateArgs),

    /// Pause (disable) a scheduled cron job without removing it.
    #[command(visible_alias = "disable")]
    Pause(CronSelectorArgs),

    /// Resume (enable) a paused cron job.
    #[command(visible_alias = "enable")]
    Resume(CronSelectorArgs),

    /// Remove one or more scheduled cron jobs.
    #[command(visible_aliases = ["rm", "delete"])]
    Remove(CronRemoveArgs),

    /// Run a scheduled cron job immediately using the exact unattended cron runner.
    Run(CronRunArgs),

    /// View captured output logs for a cron job.
    Logs(CronLogsArgs),

    /// Explain a cron schedule and preview upcoming fire times (accepts an expression or job name).
    Next(CronNextArgs),

    /// Re-render and repair the OS scheduler dispatcher entry from the local registry.
    Repair(CronRepairArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
#[value(rename_all = "kebab-case")]
pub enum CronOverlapCli {
    Skip,
    Replace,
}

impl From<CronOverlapCli> for lpm_cron::OverlapPolicy {
    fn from(value: CronOverlapCli) -> Self {
        match value {
            CronOverlapCli::Skip => Self::Skip,
            CronOverlapCli::Replace => Self::Replace,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
#[value(rename_all = "kebab-case")]
pub enum CronCatchUpCli {
    Once,
    None,
}

impl From<CronCatchUpCli> for lpm_cron::CatchUpPolicy {
    fn from(value: CronCatchUpCli) -> Self {
        match value {
            CronCatchUpCli::Once => Self::Once,
            CronCatchUpCli::None => Self::None,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
#[value(rename_all = "kebab-case")]
pub enum CronLogPolicyCli {
    Redacted,
    MetadataOnly,
    Full,
}

impl From<CronLogPolicyCli> for lpm_cron::LogPolicy {
    fn from(value: CronLogPolicyCli) -> Self {
        match value {
            CronLogPolicyCli::Redacted => Self::Redacted,
            CronLogPolicyCli::MetadataOnly => Self::MetadataOnly,
            CronLogPolicyCli::Full => Self::Full,
        }
    }
}

#[derive(Args, Debug, Clone)]
pub struct CronAddArgs {
    /// Unique job name within its scope (`[a-z0-9][a-z0-9_-]{0,47}`).
    /// Omit in an interactive terminal to open the guided picker.
    pub name: Option<String>,

    /// 5-field cron expression or alias (`@hourly`, `@daily`, `@weekly`, `@monthly`, `@yearly`).
    pub schedule: Option<String>,

    /// Run a `package.json` script from the project.
    #[arg(long)]
    pub script: Option<String>,

    /// Run an `lpm.json` task (uncached by default; pass `--cached` to reuse cache).
    #[arg(long)]
    pub task: Option<String>,

    /// Allow task cache hits when `--task` is used.
    #[arg(long, requires = "task")]
    pub cached: bool,

    /// Run a JS/TS file with the project's pinned runtime.
    #[arg(long)]
    pub file: Option<PathBuf>,

    /// Run a built-in `lpm` subcommand (e.g. `--lpm "cache prune"`).
    #[arg(long)]
    pub lpm: Option<String>,

    /// Register as a machine-global job (runs in the home directory).
    #[arg(long)]
    pub global: bool,

    /// Override the project/working directory for this job.
    #[arg(long)]
    pub cwd: Option<PathBuf>,

    /// Target a specific workspace member via `--filter`.
    #[arg(long)]
    pub filter: Option<String>,

    /// Environment profile (`lpm env` / `.env.<mode>`) resolved at execution time.
    #[arg(long)]
    pub env: Option<String>,

    /// IANA timezone (e.g. `UTC`, `Europe/Istanbul`, `America/New_York`). Defaults to local time.
    #[arg(long)]
    pub tz: Option<String>,

    /// Per-run execution timeout (e.g. `30s`, `15m`, `1h`). Defaults to `1h`.
    #[arg(long)]
    pub timeout: Option<String>,

    /// Overlap behavior if a previous run is still active.
    #[arg(long, value_enum, default_value = "skip")]
    pub overlap: CronOverlapCli,

    /// Catch-up behavior after sleep or power-off.
    #[arg(long = "catch-up", value_enum, default_value = "once")]
    pub catch_up: CronCatchUpCli,

    /// Random bounded delay before starting each scheduled run (e.g. `30s`).
    #[arg(long)]
    pub jitter: Option<String>,

    /// Output log capture policy.
    #[arg(long = "log-policy", value_enum, default_value = "redacted")]
    pub log_policy: CronLogPolicyCli,

    /// Create the job in paused state.
    #[arg(long)]
    pub paused: bool,

    /// Validate and preview without writing to the registry or OS scheduler.
    #[arg(long)]
    pub dry_run: bool,

    /// Direct command argv (`-- <program> [args...]`) or extra arguments forwarded to `--script`/`--file`.
    #[arg(last = true)]
    pub command_args: Vec<String>,
}

#[derive(Args, Debug, Clone)]
pub struct CronListArgs {
    /// Only list jobs belonging to the current project.
    #[arg(long, conflicts_with = "global")]
    pub project: bool,

    /// Only list global jobs.
    #[arg(long, conflicts_with = "project")]
    pub global: bool,
}

#[derive(Args, Debug, Clone)]
pub struct CronSelectorArgs {
    /// Job name or opaque job ID.
    pub name: String,

    /// Disambiguate by selecting a specific project directory.
    #[arg(long, conflicts_with = "global")]
    pub project: Option<PathBuf>,

    /// Disambiguate by targeting a global job.
    #[arg(long, conflicts_with = "project")]
    pub global: bool,
}

#[derive(Args, Debug, Clone)]
pub struct CronShowArgs {
    /// Job name or opaque job ID.
    pub name: String,

    /// Disambiguate by selecting a specific project directory.
    #[arg(long, conflicts_with = "global")]
    pub project: Option<PathBuf>,

    /// Disambiguate by targeting a global job.
    #[arg(long, conflicts_with = "project")]
    pub global: bool,

    /// Number of recent runs to include.
    #[arg(long, default_value_t = 10)]
    pub runs: usize,
}

#[derive(Args, Debug, Clone)]
pub struct CronUpdateArgs {
    /// Job name or opaque job ID.
    pub name: String,

    /// Disambiguate by selecting a specific project directory.
    #[arg(long, conflicts_with = "global")]
    pub project: Option<PathBuf>,

    /// Disambiguate by targeting a global job.
    #[arg(long, conflicts_with = "project")]
    pub global: bool,

    /// New 5-field cron expression or alias.
    #[arg(long)]
    pub schedule: Option<String>,

    /// Set a new IANA timezone.
    #[arg(long, conflicts_with = "clear_tz")]
    pub tz: Option<String>,

    /// Reset timezone back to system local time.
    #[arg(long = "clear-tz", conflicts_with = "tz")]
    pub clear_tz: bool,

    /// Set or change the environment profile resolved at execution time.
    #[arg(long, conflicts_with = "clear_env")]
    pub env: Option<String>,

    /// Clear the configured environment profile.
    #[arg(long = "clear-env", conflicts_with = "env")]
    pub clear_env: bool,

    /// Update the project working directory (e.g. after moving a project).
    #[arg(long)]
    pub cwd: Option<PathBuf>,

    /// Update per-run timeout (e.g. `15m`, `1h`).
    #[arg(long)]
    pub timeout: Option<String>,

    /// Update overlap policy.
    #[arg(long, value_enum)]
    pub overlap: Option<CronOverlapCli>,

    /// Update catch-up policy.
    #[arg(long = "catch-up", value_enum)]
    pub catch_up: Option<CronCatchUpCli>,

    /// Update random jitter duration (e.g. `30s`, `0s`).
    #[arg(long)]
    pub jitter: Option<String>,

    /// Update output log capture policy.
    #[arg(long = "log-policy", value_enum)]
    pub log_policy: Option<CronLogPolicyCli>,

    /// Preview updates without writing to disk or OS scheduler.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Args, Debug, Clone)]
pub struct CronRemoveArgs {
    /// Job names or opaque job IDs to remove.
    #[arg(required = true)]
    pub names: Vec<String>,

    /// Disambiguate by selecting a specific project directory.
    #[arg(long, conflicts_with = "global")]
    pub project: Option<PathBuf>,

    /// Disambiguate by targeting global jobs.
    #[arg(long, conflicts_with = "project")]
    pub global: bool,

    /// Skip confirmation prompt when removing multiple jobs.
    #[arg(long, short = 'y')]
    pub yes: bool,
}

#[derive(Args, Debug, Clone)]
pub struct CronRunArgs {
    /// Job name or opaque job ID.
    pub name: String,

    /// Disambiguate by selecting a specific project directory.
    #[arg(long, conflicts_with = "global")]
    pub project: Option<PathBuf>,

    /// Disambiguate by targeting a global job.
    #[arg(long, conflicts_with = "project")]
    pub global: bool,

    /// Stream child stdout/stderr directly to the terminal while also capturing logs.
    #[arg(long, short = 'f')]
    pub follow: bool,
}

#[derive(Args, Debug, Clone)]
pub struct CronLogsArgs {
    /// Job name or opaque job ID.
    pub name: String,

    /// Disambiguate by selecting a specific project directory.
    #[arg(long, conflicts_with = "global")]
    pub project: Option<PathBuf>,

    /// Disambiguate by targeting a global job.
    #[arg(long, conflicts_with = "project")]
    pub global: bool,

    /// Show logs for a specific run ID instead of the latest run.
    #[arg(long)]
    pub run: Option<String>,

    /// Number of trailing lines to show (0 for full log).
    #[arg(long, short = 'n', default_value_t = 100)]
    pub lines: usize,

    /// Follow the latest log file as new output arrives.
    #[arg(long, short = 'f')]
    pub follow: bool,
}

#[derive(Args, Debug, Clone)]
pub struct CronNextArgs {
    /// Cron expression (e.g. `"30 2 * * MON"`) or existing job name.
    pub target: String,

    /// Number of upcoming fire times to display.
    #[arg(long, short = 'n', default_value_t = 5)]
    pub count: usize,

    /// Evaluate in this IANA timezone instead of local time (or the job's timezone).
    #[arg(long)]
    pub tz: Option<String>,
}

#[derive(Args, Debug, Clone)]
pub struct CronRepairArgs {
    /// Preview repair actions without modifying OS scheduler registrations.
    #[arg(long)]
    pub dry_run: bool,
}

/// Hidden entry point invoked by the OS scheduler (`launchd`, `systemd`, `crontab`, Task Scheduler).
#[derive(Args, Debug, Clone)]
pub struct InternalCronTickArgs {
    #[arg(long)]
    pub home: PathBuf,

    /// Optional injected UTC epoch seconds for deterministic testing.
    #[arg(long)]
    pub now: Option<i64>,
}

/// Hidden detached worker spawned by `internal-cron-tick` for each due job,
/// or internal script/dispatcher helper spawned by the cron runner.
#[derive(Args, Debug, Clone)]
pub struct InternalCronRunArgs {
    #[arg(long, required_unless_present = "exec_script")]
    pub home: Option<PathBuf>,

    #[arg(long, required_unless_present_any = ["exec_script", "resync_dispatcher"])]
    pub id: Option<String>,

    #[arg(long, required_unless_present_any = ["exec_script", "resync_dispatcher"])]
    pub slot: Option<i64>,

    #[arg(long, default_value = "schedule")]
    pub trigger: String,

    /// Internal mode: execute a `package.json` script (with pre/post hooks,
    /// `npm_*` variables, and `LPM_SCRIPT_CHILD`) bounded by `--boundary`.
    #[arg(long, hide = true)]
    pub exec_script: Option<String>,

    /// Working directory for `--exec-script`.
    #[arg(long, hide = true)]
    pub project_dir: Option<PathBuf>,

    /// Workspace boundary directory for `--exec-script` binary lookup.
    #[arg(long, hide = true)]
    pub boundary: Option<PathBuf>,

    /// Optional workspace member filter for `--exec-script`.
    #[arg(long, hide = true)]
    pub filter: Option<String>,

    /// Optional approved environment profile for `--exec-script`.
    #[arg(long, hide = true)]
    pub env: Option<String>,

    /// Internal mode: refresh the OS dispatcher without enabling a disabled agent.
    #[arg(long, hide = true)]
    pub resync_dispatcher: bool,

    /// Trailing arguments forwarded to `--exec-script`.
    #[arg(last = true, hide = true)]
    pub script_args: Vec<String>,
}
