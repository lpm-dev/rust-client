use super::parsers::parse_workspace_concurrency;
use clap::{Args, Subcommand};

#[derive(Args)]
pub(crate) struct EnvArgs {
    /// Subcommand and its arguments (e.g., `set API_KEY`,
    /// `pull --org acme`, `oidc allow --provider=github …`).
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub(crate) extra: Vec<String>,
}

#[derive(Args)]
#[command(
    group(
        clap::ArgGroup::new("run_target")
            .args(["scripts", "args"])
            .multiple(true)
    ),
    group(
        clap::ArgGroup::new("workspace_selection")
            .args(["all", "filter", "filter_prod", "affected"])
            .multiple(true)
            .requires("run_target")
    )
)]
pub(crate) struct RunArgs {
    /// Script name(s) to run. Multiple scripts separated by spaces. Without
    /// one, lists the names `lpm run` accepts.
    #[arg(num_args = 0..)]
    pub(crate) scripts: Vec<String>,

    /// Load a specific .env file by mode (e.g., --env=staging loads .env.staging).
    #[arg(long, requires = "run_target")]
    pub(crate) env: Option<String>,

    /// Run scripts in parallel (respects task dependencies from lpm.json).
    #[arg(long, short = 'p', requires = "run_target")]
    pub(crate) parallel: bool,

    /// Do not bail after a task or selected workspace package fails.
    #[arg(long = "no-bail", requires = "run_target")]
    pub(crate) continue_on_error: bool,

    /// Limit concurrently running workspace packages.
    #[arg(
        long = "workspace-concurrency",
        value_name = "N",
        value_parser = parse_workspace_concurrency,
        requires = "workspace_selection"
    )]
    pub(crate) workspace_concurrency: Option<std::num::NonZeroUsize>,

    /// Stream output with task prefixes instead of buffering.
    #[arg(long, requires = "run_target")]
    pub(crate) stream: bool,

    /// Run in all workspace packages (topological order). Mutually
    /// exclusive with filters and `--affected`.
    #[arg(long, conflicts_with_all = ["filter", "filter_prod", "affected"])]
    pub(crate) all: bool,

    /// Filter workspace packages with the grammar. Can be passed
    /// multiple times: `--filter foo --filter bar` unions the two sets.
    ///
    /// Grammar: exact name (`foo`), glob (`@scope/*`, `foo-*`),
    /// path glob (`./apps/*`), path exact (`{./apps/web}`),
    /// git ref (`[origin/main]`), forward closure (`foo...`, `foo^...`),
    /// reverse closure (`...foo`, `...^foo`), exclusion (`!foo`).
    ///
    /// Bare names match package names exactly; use `--filter '*/core'`
    /// to match a scoped package by suffix.
    #[arg(long, value_parser = super::parsers::parse_workspace_filter)]
    pub(crate) filter: Vec<String>,

    /// Filter workspace packages with production dependency closures.
    /// Same grammar as `--filter`, but `...` and `^...` do not walk
    /// `devDependencies` edges.
    #[arg(long = "filter-prod", value_parser = super::parsers::parse_workspace_filter)]
    pub(crate) filter_prod: Vec<String>,

    /// Exit with a non-zero status if no workspace package matches the
    /// filter set. Recommended in CI to catch typo'd filters early.
    #[arg(long, requires = "run_target")]
    pub(crate) fail_if_no_match: bool,

    /// Run only in packages affected by git changes (vs base branch).
    #[arg(long)]
    pub(crate) affected: bool,

    /// Git base ref for --affected (default: main).
    #[arg(long, default_value = "main", requires = "run_target")]
    pub(crate) base: String,

    /// Ignore changed files matching this git-diff glob when evaluating
    /// `--affected` or `[git-ref]` filters. Can be passed multiple times.
    #[arg(long = "changed-files-ignore-pattern", requires = "run_target")]
    pub(crate) changed_files_ignore_pattern: Vec<String>,

    /// Treat changed files matching this git-diff glob as tests, so
    /// `--affected` and reverse git-ref closures do not fan out to
    /// dependents from them.
    #[arg(long = "test-pattern", requires = "run_target")]
    pub(crate) test_pattern: Vec<String>,

    /// Disable task caching (force re-execution).
    #[arg(long, requires = "run_target")]
    pub(crate) no_cache: bool,

    /// Skip environment value checks and schema defaults. Declarations must remain valid.
    #[arg(long, requires = "run_target")]
    pub(crate) no_env_check: bool,

    /// Proceed even when `--env` matches no declared environment, `.env.<name>` file, or stored environment.
    #[arg(long = "allow-missing-env", requires = "run_target")]
    pub(crate) allow_missing_env: bool,

    /// Skip checking whether installed dependencies are up to date before running.
    #[arg(long, requires = "run_target")]
    pub(crate) no_verify_deps: bool,

    /// Strictly scrub inherited app secrets (*_KEY, *_SECRET, *_TOKEN) and runtime hooks (NODE_OPTIONS).
    #[arg(long, requires = "run_target")]
    pub(crate) scrub_env: bool,

    /// Re-run on file changes.
    #[arg(long, conflicts_with = "workspace_selection", requires = "run_target")]
    pub(crate) watch: bool,

    /// Extra arguments passed to scripts (after --).
    #[arg(last = true, allow_hyphen_values = true)]
    pub(crate) args: Vec<String>,
}

impl RunArgs {
    /// When `lpm run -- -dash ...` is invoked with no script before `--`,
    /// promote the first token after `--` as the script name so leading-dash
    /// scripts in `package.json` can be invoked unambiguously.
    pub(crate) fn promote_leading_dash_script(&mut self) {
        if self.scripts.is_empty() && !self.args.is_empty() {
            self.scripts.push(self.args.remove(0));
        }
    }
}

#[derive(Args)]
pub(crate) struct ExecArgs {
    /// Environment mode to load (e.g., staging loads .env.staging).
    #[arg(long)]
    pub(crate) env: Option<String>,

    /// Skip environment value checks and schema defaults. Declarations must remain valid.
    #[arg(long)]
    pub(crate) no_env_check: bool,

    /// Proceed even when `--env` matches no declared environment, `.env.<name>` file, or stored environment.
    #[arg(long = "allow-missing-env")]
    pub(crate) allow_missing_env: bool,

    /// Skip checking whether installed dependencies are up to date before executing.
    #[arg(long)]
    pub(crate) no_verify_deps: bool,

    /// Strictly scrub inherited app secrets (*_KEY, *_SECRET, *_TOKEN) and runtime hooks (NODE_OPTIONS).
    #[arg(long)]
    pub(crate) scrub_env: bool,

    /// Project-local binary to execute.
    #[arg(value_parser = super::parsers::parse_local_bin_name)]
    pub(crate) command: String,

    /// Extra arguments passed to the binary.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub(crate) args: Vec<String>,
}

#[derive(Args)]
pub(crate) struct RunFileArgs {
    /// Environment mode to load (e.g., staging loads .env.staging).
    #[arg(long)]
    pub(crate) env: Option<String>,

    /// File to execute (e.g., src/seed.ts, scripts/migrate.js).
    pub(crate) file: String,

    /// Skip environment value checks and schema defaults. Declarations must remain valid.
    #[arg(long)]
    pub(crate) no_env_check: bool,

    /// Proceed even when `--env` matches no declared environment, `.env.<name>` file, or stored environment.
    #[arg(long = "allow-missing-env")]
    pub(crate) allow_missing_env: bool,

    /// Skip checking whether installed dependencies are up to date before executing.
    #[arg(long)]
    pub(crate) no_verify_deps: bool,

    /// Strictly scrub inherited app secrets (*_KEY, *_SECRET, *_TOKEN) and runtime hooks (NODE_OPTIONS).
    #[arg(long)]
    pub(crate) scrub_env: bool,

    /// Disable LPM's TypeScript runtime preload and child Node propagation.
    #[arg(long = "plain-node", alias = "no-augment")]
    pub(crate) plain_node: bool,

    /// Re-run on file changes.
    #[arg(long)]
    pub(crate) watch: bool,

    /// Extra arguments passed to the file. Use -- to separate from lpm flags.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub(crate) args: Vec<String>,
}

#[derive(Args)]
pub(crate) struct CreateArgs {
    /// Initializer to run: `vite` runs `create-vite`, `@scope` runs
    /// `@scope/create`, and `@scope/app` runs `@scope/create-app`. A
    /// version or tag stays on the package (`vite@6` runs `create-vite@6`).
    #[arg(value_name = "INITIALIZER", value_parser = super::parsers::parse_initializer)]
    pub(crate) package: String,
    /// Force reinstall (ignore cache).
    #[arg(long, conflicts_with = "prefer_offline")]
    pub(crate) refresh: bool,
    /// Prefer cached registry metadata (up to 24h stale) before revalidating over the network.
    #[arg(long, conflicts_with_all = ["refresh", "no_prefer_offline"])]
    pub(crate) prefer_offline: bool,
    /// Disable `--prefer-offline` for this invocation even if configured via env or config files.
    #[arg(long, conflicts_with = "prefer_offline")]
    pub(crate) no_prefer_offline: bool,
    /// Allow recently published packages for this run.
    #[arg(long)]
    pub(crate) allow_new: bool,
    /// Override the minimumReleaseAge cooldown for this run only.
    #[arg(long, value_name = "DUR")]
    pub(crate) min_release_age: Option<String>,
    /// Exempt a package name, exact version, or @scope/* from minimumReleaseAge.
    #[arg(long, value_name = "SELECTOR")]
    pub(crate) min_release_age_exclude: Vec<String>,
    /// Arguments passed to the initializer.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub(crate) args: Vec<String>,
}

#[derive(Args)]
pub(crate) struct DlxArgs {
    /// Package to run (e.g., cowsay, create-next-app@latest).
    pub(crate) package: String,
    /// Force reinstall (ignore cache).
    #[arg(long, conflicts_with = "prefer_offline")]
    pub(crate) refresh: bool,
    /// Prefer cached registry metadata (up to 24h stale) before revalidating over the network.
    #[arg(long, conflicts_with_all = ["refresh", "no_prefer_offline"])]
    pub(crate) prefer_offline: bool,
    /// Disable `--prefer-offline` for this invocation even if configured via env or config files.
    #[arg(long, conflicts_with = "prefer_offline")]
    pub(crate) no_prefer_offline: bool,
    /// Allow recently published packages for this dlx run.
    #[arg(long)]
    pub(crate) allow_new: bool,
    /// Override the minimumReleaseAge cooldown for this dlx run only.
    #[arg(long, value_name = "DUR")]
    pub(crate) min_release_age: Option<String>,
    /// Exempt a package name, exact version, or @scope/* from minimumReleaseAge.
    #[arg(long, value_name = "SELECTOR")]
    pub(crate) min_release_age_exclude: Vec<String>,
    /// Extra arguments passed to the binary.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub(crate) args: Vec<String>,
}

#[derive(Args)]
pub(crate) struct PortsArgs {
    /// Action: list (default), all, inspect, kill, reset, or a port number to inspect.
    #[arg(default_value = "list")]
    pub(crate) action: String,
    /// Port, range, or other action target.
    pub(crate) target: Option<String>,
    /// Show all listening TCP ports, not just the current project.
    #[arg(long, conflicts_with_all = ["target", "pid"])]
    pub(crate) all: bool,
    /// Confirm destructive range kills without prompting.
    #[arg(long, short = 'y')]
    pub(crate) yes: bool,
    /// Kill this PID explicitly. Bare numeric kill targets are ports.
    #[arg(long, conflicts_with = "target")]
    pub(crate) pid: Option<u32>,
}

#[derive(Args)]
pub(crate) struct SessionsArgs {
    #[command(subcommand)]
    pub(crate) action: Option<SessionsAction>,
}

#[derive(Subcommand)]
pub(crate) enum SessionsAction {
    /// Print the running sessions. Never opens the menu.
    List {
        /// Only show sessions belonging to the current checkout or git worktree.
        #[arg(long)]
        worktree: bool,
    },
    /// Wait until a matching `lpm dev` session is ready and listening.
    Wait {
        /// Only match sessions belonging to the current checkout or git worktree (default when `--all` and `--session` are not set).
        #[arg(long, conflicts_with = "all")]
        worktree: bool,
        /// Match sessions across all projects and checkouts instead of only the current checkout.
        #[arg(long, conflicts_with = "worktree")]
        all: bool,
        /// Wait until a specific service name is ready.
        #[arg(long)]
        service: Option<String>,
        /// Wait for a specific session ID, or at least its first 4 characters.
        #[arg(long)]
        session: Option<String>,
        /// Maximum seconds to wait before timing out (0..=86400).
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(0..=86_400))]
        timeout: u64,
    },
    /// Check a session again and open its local preview in the browser.
    Open {
        /// The session's ID, or at least its first 4 characters.
        id: String,
    },
    /// Start the macOS menu bar item in the background without opening its popover.
    Start,
    /// Manage starting the macOS menu bar item automatically at login.
    Autostart {
        /// Action: status, on, or off.
        #[arg(value_enum, default_value_t = SessionsAutostartAction::Status)]
        action: SessionsAutostartAction,
        /// Also start the menu bar item quietly when enabling autostart.
        #[arg(long)]
        start: bool,
        /// Respect a previous explicit opt-out (do not re-enable after `autostart off`).
        #[arg(long)]
        if_unset: bool,
    },
    /// Close the Sessions menu. Dev servers keep running.
    Quit,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SessionsAutostartAction {
    /// Show whether Start at login is enabled.
    Status,
    /// Enable Start at login for the macOS menu bar item.
    On,
    /// Disable Start at login for the macOS menu bar item.
    Off,
}

#[derive(Args)]
pub(crate) struct HostsArgs {
    /// Action: clean.
    #[arg(default_value = "clean", value_parser = ["clean"])]
    pub(crate) action: String,
    /// Confirm hosts-file cleanup without prompting.
    #[arg(long, short = 'y')]
    pub(crate) yes: bool,
}

#[derive(Args)]
pub(crate) struct ProxyArgs {
    /// Action: status, list, start, stop, install, uninstall.
    #[arg(default_value = "status")]
    pub(crate) action: String,
    /// Start the daemon in the background. Only valid with `start`.
    #[arg(long)]
    pub(crate) detach: bool,
    /// Install/remove the Unix low-port forwarder for 80/443 alongside the user service.
    #[arg(long = "privileged-ports")]
    pub(crate) privileged_ports: bool,
    /// Replace an existing privileged low-port forwarder owned by another UID.
    #[arg(long = "replace")]
    pub(crate) replace: bool,
    /// Also bind a plain HTTP listener on 127.0.0.1:<PORT>. Valid with `start` and `install`.
    #[arg(long = "http-port")]
    pub(crate) http_port: Option<u16>,
    /// Also bind a plain HTTP redirect listener on 127.0.0.1:<PORT>. Valid with `start` and `install`; requires `--tls-port`.
    #[arg(long = "http-redirect-port")]
    pub(crate) http_redirect_port: Option<u16>,
    /// Also bind a HTTPS listener on 127.0.0.1:<PORT>. Valid with `start` and `install`.
    #[arg(long = "tls-port")]
    pub(crate) tls_port: Option<u16>,
    /// External HTTPS port advertised by an installed forwarder.
    #[arg(long = "public-tls-port", hide = true)]
    pub(crate) public_tls_port: Option<u16>,
    /// Root-forwarder runtime config path. Internal service entrypoint.
    #[arg(long = "forwarder-config", hide = true)]
    pub(crate) forwarder_config: Option<std::path::PathBuf>,
}

#[derive(Args)]
pub(crate) struct TunnelArgs {
    /// Action or port number. Actions: claim, unclaim, list, domains, inspect, replay, log.
    /// If a number, starts a tunnel on that port.
    #[arg(default_value = "start")]
    pub(crate) action: String,

    /// Full tunnel domain (e.g., acme-api.lpm.llc) for claim/unclaim/start.
    pub(crate) domain: Option<String>,

    /// Organization slug (for org tunnel domains).
    #[arg(long)]
    pub(crate) org: Option<String>,

    /// Require auth token to access the tunnel URL.
    #[arg(long)]
    pub(crate) tunnel_auth: bool,

    /// Save webhooks for replay when local forwarding fails.
    /// Returns 200 only after durable capture; storage failure or overload returns 503.
    #[arg(long)]
    pub(crate) auto_ack: bool,

    /// Name for this tunnel session (visible in inspector session list).
    #[arg(long)]
    pub(crate) session: Option<String>,

    /// Disable the inspector UI (default: inspector starts automatically).
    #[arg(long)]
    pub(crate) no_inspect: bool,

    /// Port for the inspector UI (default: auto-pick a free ephemeral port).
    ///
    /// When omitted, the inspector binds `127.0.0.1:0` and the OS picks an
    /// unused port — race-free against `lpm dev`'s service ports or any
    /// other local server. Pass an explicit value to bind that exact port
    /// strictly (fails with a clear diagnostic if the port is in use).
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
    pub(crate) inspect_port: Option<u16>,

    /// Open the standalone browser inspector. Valid with `inspect`.
    #[arg(long)]
    pub(crate) ui: bool,

    /// Number of recent captures to show, or select the latest capture for replay.
    #[arg(
        long,
        short = 'n',
        num_args = 0..=1,
        default_missing_value = "latest"
    )]
    pub(crate) last: Option<String>,

    /// Show one capture by its 1-based list index. Valid with `inspect`.
    #[arg(long, short = 'd')]
    pub(crate) detail: Option<usize>,

    /// Filter captures by provider. Valid with `inspect` and `log`.
    #[arg(long)]
    pub(crate) filter: Option<String>,

    /// Filter captures by HTTP status or class. Valid with `inspect` and `log`.
    #[arg(long)]
    pub(crate) status: Option<String>,

    /// Clear capture history. Valid with `log`.
    #[arg(long)]
    pub(crate) clear: bool,

    /// Replay to this local port. Valid with `replay`.
    #[arg(long = "port", short = 'p', value_parser = clap::value_parser!(u16).range(1..))]
    pub(crate) replay_port: Option<u16>,

    /// Legacy local-action arguments accepted only after `--`.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub(crate) args: Vec<String>,
}

impl TunnelArgs {
    pub(crate) fn validate_mode(&self) -> Result<(), lpm_common::LpmError> {
        let start = self.action == "start" || self.action.parse::<u16>().is_ok();
        let claims = matches!(
            self.action.as_str(),
            "claim" | "unclaim" | "release" | "list" | "ls"
        );
        for (present, allowed, flag) in [
            (self.org.is_some(), claims, "--org"),
            (self.tunnel_auth, start, "--tunnel-auth"),
            (self.auto_ack, start, "--auto-ack"),
            (self.session.is_some(), start, "--session"),
            (self.no_inspect, start, "--no-inspect"),
            (
                self.inspect_port.is_some(),
                start || self.action == "inspect",
                "--inspect-port",
            ),
        ] {
            if present && !allowed {
                return Err(lpm_common::LpmError::Tunnel(format!(
                    "option `{flag}` is not valid with `lpm tunnel {}`",
                    lpm_common::sanitize_terminal_inline(&self.action)
                )));
            }
        }
        if self.no_inspect && self.inspect_port.is_some() {
            return Err(lpm_common::LpmError::Tunnel(
                "cannot combine `--no-inspect` and `--inspect-port`".into(),
            ));
        }
        if self.domain.is_some() && matches!(self.action.as_str(), "list" | "ls" | "domains") {
            return Err(lpm_common::LpmError::Tunnel(
                "a domain argument is not valid with domain listing actions".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Args)]
pub(crate) struct InternalHostsFileArgs {
    /// Action: upsert, remove, or clean.
    #[arg(value_parser = ["upsert", "remove", "clean"])]
    pub(crate) action: String,
    /// Managed block id for upsert/remove.
    #[arg(long = "block-id", value_parser = crate::commands::hosts::parse_block_id)]
    pub(crate) block_id: Option<String>,
    /// Hostname to place in the managed block. Repeat for multiple hosts.
    #[arg(long = "host", value_parser = crate::commands::hosts::parse_host)]
    pub(crate) hosts: Vec<String>,
    /// Approved number of managed blocks for clean.
    #[arg(long)]
    pub(crate) expected_blocks: Option<usize>,
}

#[derive(Args)]
pub(crate) struct InternalProxyServiceArgs {
    /// LPM home the proxy runs with.
    #[arg(long)]
    pub(crate) home: std::path::PathBuf,
    /// Project directory the proxy runs in.
    #[arg(long)]
    pub(crate) project: std::path::PathBuf,
    /// Log the proxy's standard output is appended to.
    #[arg(long)]
    pub(crate) stdout: std::path::PathBuf,
    /// Log the proxy's standard error, and why it didn't start, is
    /// appended to.
    #[arg(long)]
    pub(crate) stderr: std::path::PathBuf,
    /// The lpm command that runs the proxy, after `--`.
    #[arg(last = true)]
    pub(crate) args: Vec<std::ffi::OsString>,
}

#[derive(Args)]
pub(crate) struct InternalSessionTunnelArgs {
    /// Exact dev session ID (`DevSessionId`, 32 lowercase hex chars) to share.
    #[arg(long)]
    pub(crate) session_id: String,
    /// Expected launch generation for the target session.
    #[arg(long)]
    pub(crate) generation: u64,
    /// Open without per-session tunnel authentication (default is Protected).
    #[arg(long)]
    pub(crate) public: bool,
}

#[derive(Args)]
pub(crate) struct InternalProfileSnapshotArgs {
    /// Verify one specific connection identifier and return JSON without walking the local store.
    #[arg(long)]
    pub(crate) verify: Option<String>,
    /// Skip local store sizing and prune preview.
    #[arg(long)]
    pub(crate) skip_store: bool,
    /// Apply local store cleanup and emit a compact bounded JSON summary.
    #[arg(long)]
    pub(crate) prune_store: bool,
}
