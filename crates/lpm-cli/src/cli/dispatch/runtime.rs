use miette::Result;

use super::{
    Commands, SyncDispatch, async_main, install_state, parse_cli_or_exit, try_run_sync_command,
};

/// The directory the command started in, until its project's and the LPM
/// home's state is kept ignored as it ends.
static STARTED_IN: std::sync::Mutex<Option<std::path::PathBuf>> = std::sync::Mutex::new(None);

/// Has the command keep its state ignored as it ends, on whichever path it
/// exits.
pub(crate) fn keep_state_ignored_at_exit_from(started_in: &std::path::Path) {
    if let Ok(mut slot) = STARTED_IN.lock() {
        *slot = Some(started_in.to_path_buf());
    }
}

/// A helper that writes nothing of a project's or the LPM home's, so the
/// exit hook isn't set up to write for it on any path, an early error
/// included: one that reads stdin and writes stdout and nothing else, and
/// the elevated helpers, which would otherwise write, as the administrator
/// who approved them, in whatever directory they were started from (from
/// review); and the proxy's sign-in task, which starts in the system
/// directory and has the proxy it starts run in the project.
fn writes_nothing(command: Option<&Commands>) -> bool {
    matches!(
        command,
        Some(
            Commands::InternalPackageSignals(_)
                | Commands::InternalHostsFile(_)
                | Commands::InternalSecurityPolicy(_)
                | Commands::InternalCertStore(_)
                | Commands::InternalProxyService(_)
        )
    )
}

/// Keeps the project's `.lpm` and the LPM home out of git as the command
/// ends, once.
pub(crate) fn keep_state_ignored_at_exit() {
    let Some(cwd) = STARTED_IN.lock().ok().and_then(|mut slot| slot.take()) else {
        return;
    };
    let user_home = dirs::home_dir();
    let project_dir =
        lpm_workspace::find_project_config_root(&cwd, user_home.as_deref()).unwrap_or(cwd);
    let active = lpm_common::LpmRoot::from_env().ok();
    keep_project_state_ignored(&project_dir, active.as_ref(), user_home.as_deref());
}

/// Waits, as the command exits, for login refreshes that are talking to
/// their server: the refresh token each sent is spent once the server
/// answers, so exiting first would log the user out. Called while the async
/// runtime still runs the refreshes, from a thread that isn't one of its
/// workers.
pub(crate) fn finish_session_refreshes_at_exit() {
    let logins = [
        (
            &lpm_auth::SESSION_REFRESHES,
            "the LPM.dev login refresh didn't finish; if a later command asks you to log in, run `lpm login`",
        ),
        (
            &lpm_auth::VERCEL_LOGIN_REFRESHES,
            "the Vercel login refresh didn't finish; if the remote cache asks you to log in again, run `lpm login --vercel`",
        ),
    ];
    let trackers = logins.map(|(tracker, _)| tracker);
    let outcomes =
        lpm_auth::finish_refreshes_before_exit(&trackers, lpm_auth::REFRESH_EXIT_WAIT, || {
            write_exit_notice(
                &mut std::io::stderr().lock(),
                &crate::install_ui::phase_row(&crate::install_ui::TerminalLine::new(
                    "waiting for the login refresh to finish, so you stay logged in",
                )),
            );
        });
    for ((_, warning), outcome) in logins.iter().zip(outcomes) {
        if matches!(
            outcome,
            lpm_auth::RefreshesAtExit::NotStored | lpm_auth::RefreshesAtExit::StillRunning
        ) {
            write_exit_notice(
                &mut std::io::stderr().lock(),
                &crate::install_ui::warn_row(&crate::install_ui::TerminalLine::new(warning)),
            );
        }
    }
}

/// Writes `row` as best it can: a closed or broken standard error must not
/// stop the wait for a refresh, which would log the user out.
fn write_exit_notice(stderr: &mut impl std::io::Write, row: &str) {
    let _ = writeln!(stderr, "{row}").and_then(|()| stderr.flush());
}

pub(super) fn run_async_main() -> Result<()> {
    crate::open_file_limit::raise();
    let cli = parse_cli_or_exit();
    let project_dir = std::env::current_dir().ok();
    if let Some(cwd) = project_dir.as_deref()
        && !writes_nothing(cli.command.as_ref())
    {
        keep_state_ignored_at_exit_from(cwd);
    }

    let (cli, pending_update_check) = match try_run_sync_command(cli) {
        SyncDispatch::Handled(result) => {
            keep_state_ignored_at_exit();
            return result;
        }
        SyncDispatch::ContinueAsync(cli, pending_update_check) => (*cli, pending_update_check),
    };

    const ASYNC_STACK_BYTES: usize = lpm_common::own_thread::RUNTIME_THREAD_STACK_BYTES;

    let cpus = lpm_common::resources::effective_cpu_count();
    let workers = runtime_worker_threads(
        cli.command.as_ref(),
        std::env::var_os("TOKIO_WORKER_THREADS").is_some(),
        cpus,
        project_dir.as_deref(),
    );
    let max_blocking_threads = runtime_max_blocking_threads(
        std::env::var("LPM_MAX_BLOCKING_THREADS").ok().as_deref(),
        explicit_install_targets(cli.command.as_ref()),
        || {
            lpm_common::resources::default_max_blocking_threads(
                cpus,
                lpm_common::resources::effective_memory_limit_bytes(),
            )
        },
    );
    lpm_common::resources::record_max_blocking_threads(max_blocking_threads);
    std::thread::Builder::new()
        .name("lpm-async-main".into())
        .stack_size(ASYNC_STACK_BYTES)
        .spawn(move || {
            let mut runtime_builder = tokio::runtime::Builder::new_multi_thread();
            runtime_builder.enable_all();
            runtime_builder.thread_stack_size(ASYNC_STACK_BYTES);
            if let Some(workers) = workers {
                runtime_builder.worker_threads(workers);
            }
            runtime_builder.max_blocking_threads(max_blocking_threads);
            let runtime = runtime_builder
                .build()
                .expect("failed to create tokio runtime");
            let result = runtime.block_on(async_main(cli, pending_update_check));
            crate::oidc::warn_spent_by_the_firewall_if_unreported();
            finish_session_refreshes_at_exit();
            keep_state_ignored_at_exit();
            shut_down(runtime);
            result
        })
        .expect("failed to spawn async main thread")
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

/// Drops the runtime, which waits for its blocking-pool tasks, then waits
/// the same way for work moved off that pool onto threads of its own, such as
/// a cancelled tool's child process still being stopped.
fn shut_down(runtime: tokio::runtime::Runtime) {
    drop(runtime);
    lpm_common::own_thread::wait_for_running_work();
}

const MAX_BLOCKING_THREADS_LIMIT: usize = 4096;

/// The cap on tokio's blocking pool. Bursts of blocking work, such as
/// metadata cache reads and large parses during resolution, otherwise grow the
/// pool toward tokio's default of 512 threads, each keeping its stack and
/// kernel pages until it has idled for ten seconds.
///
/// `LPM_MAX_BLOCKING_THREADS` wins when it holds an integer from 1 to 4096.
/// Otherwise the CPU- and memory-based default grows by one thread for each
/// workspace target an explicit concurrency lets a workspace install run at
/// once, for the commands that run one: a target holds a pool thread for as
/// long as its lifecycle scripts run.
fn runtime_max_blocking_threads(
    env_override: Option<&str>,
    explicit_install_targets: usize,
    default: impl FnOnce() -> usize,
) -> usize {
    let valid_override = env_override.and_then(|raw| {
        raw.trim()
            .parse::<usize>()
            .ok()
            .filter(|threads| (1..=MAX_BLOCKING_THREADS_LIMIT).contains(threads))
    });
    if let Some(threads) = valid_override {
        return threads;
    }
    let threads = default()
        .saturating_add(explicit_install_targets)
        .min(MAX_BLOCKING_THREADS_LIMIT);
    if let Some(raw) = env_override {
        let raw = lpm_common::sanitize_terminal_inline(raw);
        crate::output::warn(&format!(
            "LPM_MAX_BLOCKING_THREADS={raw:?} is not a valid integer in \
             1..={MAX_BLOCKING_THREADS_LIMIT} — falling back to default ({threads})"
        ));
    }
    threads
}

/// Workspace targets `--workspace-concurrency` or `LPM_WORKSPACE_CONCURRENCY`
/// lets an install run at once, for a command that can install workspace
/// projects: a project install and the commands that end in one, which can
/// install the members a project links. Any other command, a global install,
/// a preview or a run without an install among them, installs no workspace
/// and reserves no threads for one. Keep this list in step with the callers
/// of the install pipeline (`run_with_options*` and the recursive install).
fn explicit_install_targets(command: Option<&Commands>) -> usize {
    let installs_workspaces = match command {
        Some(Commands::Install(args)) => !args.global,
        Some(Commands::Ci(_)) => true,
        Some(Commands::Dev(args)) => !args.no_install,
        Some(Commands::Deploy(args)) => !args.dry_run,
        Some(Commands::Migrate(args)) => !args.no_install && !args.dry_run && !args.rollback,
        Some(Commands::Upgrade(args)) => !args.dry_run,
        // npm, pnpm, Yarn or Bun install the dependencies themselves.
        Some(Commands::Add(args)) => {
            !args.dry_run
                && !args.no_install_deps
                && matches!(
                    args.pm,
                    crate::commands::add::PackageManagerChoice::Lpm
                        | crate::commands::add::PackageManagerChoice::Auto
                )
        }
        Some(Commands::Tidy(args)) => args.fix,
        Some(Commands::Audit(args)) => match &args.action {
            Some(crate::commands::audit::AuditCmd::Fix { dry_run, .. }) => !dry_run,
            Some(_) => false,
            None => args.fix && !args.dry_run,
        },
        Some(Commands::Doctor(args)) => args.action.is_none() && (args.fix || args.yes),
        _ => false,
    };
    if !installs_workspaces {
        return 0;
    }
    let from_environment =
        crate::commands::install::explicit_workspace_install_concurrency(None).unwrap_or(0);
    match command {
        // A recursive install schedules targets by the flag, and the members a
        // member install links by the environment, so cover both.
        Some(Commands::Install(args)) => args
            .workspace_concurrency
            .map_or(0, std::num::NonZeroUsize::get)
            .max(from_environment),
        _ => from_environment,
    }
}

/// Keeps the project's `.lpm` and the LPM home, `active`, out of git after
/// any command, whichever path wrote state there. A project `.lpm` that is
/// an LPM home, as [`lpm_workspace::lpm_home_at_project_state`] finds for
/// the user whose home directory is `user_home`, is left to that home: a
/// command run from the home directory under another `LPM_HOME` must not
/// change the real one.
fn keep_project_state_ignored(
    project_dir: &std::path::Path,
    active: Option<&lpm_common::LpmRoot>,
    user_home: Option<&std::path::Path>,
) {
    if lpm_workspace::lpm_home_at_project_state(project_dir, active, user_home).is_none() {
        lpm_common::keep_existing_project_state_ignored(project_dir);
    }
    if let Some(root) = active {
        lpm_common::keep_existing_lpm_home_ignored(root.root());
    }
}

const WORKSPACE_INSTALL_MAX_WORKERS: usize = 8;
const WORKSPACE_FROZEN_INSTALL_MAX_WORKERS: usize = 6;

enum WorkerPoolClass {
    /// Commands whose async work stays bounded and benefits from avoiding a
    /// CPU-count Tokio thread pool at startup.
    TwoWorkers,
    /// Install-like commands that run on two workers for a single-package
    /// project and cap workspace pools to avoid multi-core contention and
    /// stack/arena bloat (blocking linkers still scale on Tokio's blocking pool).
    SingleProjectOrBounded {
        workspace_max_workers: Option<usize>,
    },
    /// Commands that run workspace-wide fan-out, watchers, servers, or heavy
    /// multi-stream install/resolve pipelines.
    FullPool,
}

fn classify_worker_pool(command: Option<&Commands>) -> WorkerPoolClass {
    match command {
        Some(Commands::Install(args)) => {
            if !args.global
                && args.packages.is_empty()
                && !args.recursive
                && args.workspace_concurrency.is_none()
                && args.filter.is_empty()
                && args.filter_prod.is_empty()
                && !args.workspace_root
                && !args.fail_if_no_match
                && args.changed_files_ignore_pattern.is_empty()
                && args.test_pattern.is_empty()
            {
                let workspace_max_workers = if args.frozen_lockfile {
                    Some(WORKSPACE_FROZEN_INSTALL_MAX_WORKERS)
                } else {
                    Some(WORKSPACE_INSTALL_MAX_WORKERS)
                };
                WorkerPoolClass::SingleProjectOrBounded {
                    workspace_max_workers,
                }
            } else {
                WorkerPoolClass::FullPool
            }
        }
        Some(Commands::Ci(_)) => WorkerPoolClass::SingleProjectOrBounded {
            workspace_max_workers: Some(WORKSPACE_FROZEN_INSTALL_MAX_WORKERS),
        },
        Some(Commands::Migrate(args)) => {
            if args.no_install || args.dry_run {
                WorkerPoolClass::TwoWorkers
            } else {
                WorkerPoolClass::SingleProjectOrBounded {
                    workspace_max_workers: None,
                }
            }
        }
        Some(
            Commands::Upgrade(_)
            | Commands::Tidy(_)
            | Commands::Uninstall(_)
            | Commands::ApproveScripts(_)
            | Commands::PatchCommit(_),
        ) => WorkerPoolClass::SingleProjectOrBounded {
            workspace_max_workers: None,
        },
        Some(
            Commands::Add(_)
            | Commands::Fetch(_)
            | Commands::Resolve(_)
            | Commands::Deploy(_)
            | Commands::Rebuild(_)
            | Commands::Dev(_)
            | Commands::Tunnel(_)
            | Commands::Release(_)
            | Commands::Dlx(_)
            | Commands::Create(_)
            | Commands::Publish(_)
            | Commands::Proxy(_)
            | Commands::Skills(_),
        ) => WorkerPoolClass::FullPool,
        Some(Commands::Mcp(args)) => {
            if matches!(args.action, crate::commands::mcp::McpAction::Serve) {
                WorkerPoolClass::FullPool
            } else {
                WorkerPoolClass::TwoWorkers
            }
        }
        Some(Commands::Global(args)) => {
            if matches!(
                args.action,
                crate::commands::global::GlobalCmd::Update { .. }
            ) {
                WorkerPoolClass::FullPool
            } else {
                WorkerPoolClass::TwoWorkers
            }
        }
        Some(Commands::Run(args)) => {
            if args.scripts.len() > 1
                || args.parallel
                || args.workspace_concurrency.is_some()
                || args.all
                || !args.filter.is_empty()
                || !args.filter_prod.is_empty()
                || args.affected
                || args.watch
            {
                WorkerPoolClass::FullPool
            } else {
                WorkerPoolClass::TwoWorkers
            }
        }
        Some(Commands::RunFile(args)) => {
            if args.watch {
                WorkerPoolClass::FullPool
            } else {
                WorkerPoolClass::TwoWorkers
            }
        }
        Some(Commands::Lint(args)) => {
            workspace_tool_pool_class(args.all, args.affected, &args.filter, &args.filter_prod)
        }
        Some(Commands::Fmt(args)) => {
            workspace_tool_pool_class(args.all, args.affected, &args.filter, &args.filter_prod)
        }
        Some(Commands::Check(args)) => {
            workspace_tool_pool_class(args.all, args.affected, &args.filter, &args.filter_prod)
        }
        Some(Commands::Bundle(args)) => {
            workspace_tool_pool_class(args.all, args.affected, &args.filter, &args.filter_prod)
        }
        Some(Commands::Pack(args)) => {
            workspace_tool_pool_class(args.all, args.affected, &args.filter, &args.filter_prod)
        }
        Some(Commands::Test(args)) => {
            workspace_tool_pool_class(args.all, args.affected, &args.filter, &args.filter_prod)
        }
        Some(Commands::Bench(args)) => {
            workspace_tool_pool_class(args.all, args.affected, &args.filter, &args.filter_prod)
        }
        _ => WorkerPoolClass::TwoWorkers,
    }
}

fn workspace_tool_pool_class(
    all: bool,
    affected: bool,
    filter: &[String],
    filter_prod: &[String],
) -> WorkerPoolClass {
    if all || affected || !filter.is_empty() || !filter_prod.is_empty() {
        WorkerPoolClass::FullPool
    } else {
        WorkerPoolClass::TwoWorkers
    }
}

fn runtime_worker_threads(
    command: Option<&Commands>,
    explicit_worker_count: bool,
    available_parallelism: usize,
    project_dir: Option<&std::path::Path>,
) -> Option<usize> {
    if explicit_worker_count {
        return None;
    }
    let workspace_max_workers = match classify_worker_pool(command) {
        WorkerPoolClass::TwoWorkers => return Some(available_parallelism.clamp(1, 2)),
        WorkerPoolClass::FullPool => return None,
        WorkerPoolClass::SingleProjectOrBounded {
            workspace_max_workers,
        } => workspace_max_workers,
    };
    let project_dir = project_dir?;
    let (content, _) = lpm_common::read_text_regular_file_capped_with_metadata(
        &project_dir.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )
    .ok()?;
    if project_dir.join("Package.swift").exists() {
        return None;
    }
    if lpm_workspace::find_workspace_root(project_dir)
        .ok()?
        .is_some()
    {
        return workspace_max_workers.map(|cap| available_parallelism.clamp(1, cap));
    }
    if !install_state::is_non_workspace_package_json_object(&content)
        || install_state::has_pnpm_workspace_yaml(project_dir)
    {
        return None;
    }
    Some(available_parallelism.clamp(1, 2))
}

#[cfg(test)]
mod tests {
    use super::super::Cli;
    use super::{
        keep_project_state_ignored, runtime_worker_threads, write_exit_notice, writes_nothing,
    };
    use clap::Parser;

    #[test]
    fn an_exit_notice_that_cannot_be_written_is_skipped() {
        struct BrokenPipe;
        impl std::io::Write for BrokenPipe {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
        }
        write_exit_notice(&mut BrokenPipe, "a notice no one reads");

        let mut written = Vec::new();
        write_exit_notice(&mut written, "a notice");
        assert_eq!(written, b"a notice\n");
    }

    /// A user home directory with its default `.lpm`, and the home that
    /// `LPM_HOME` names elsewhere.
    fn user_home_and_other_lpm_home(
        tmp: &std::path::Path,
    ) -> (std::path::PathBuf, lpm_common::LpmRoot) {
        let user_home = tmp.join("home");
        std::fs::create_dir_all(user_home.join(".lpm")).unwrap();
        let other = tmp.join("other-lpm-home");
        std::fs::create_dir_all(&other).unwrap();
        (user_home, lpm_common::LpmRoot::from_dir(other))
    }

    #[test]
    fn the_exit_hook_leaves_the_default_lpm_home_alone_under_another_lpm_home() {
        let tmp = tempfile::tempdir().unwrap();
        let (user_home, other) = user_home_and_other_lpm_home(tmp.path());

        keep_project_state_ignored(&user_home, Some(&other), Some(&user_home));

        assert!(!user_home.join(".lpm/.gitignore").exists());
    }

    #[test]
    fn the_exit_hook_keeps_a_home_directory_project_s_state_ignored_under_another_lpm_home() {
        let tmp = tempfile::tempdir().unwrap();
        let (user_home, other) = user_home_and_other_lpm_home(tmp.path());
        std::fs::write(user_home.join("package.json"), "{}").unwrap();

        keep_project_state_ignored(&user_home, Some(&other), Some(&user_home));

        let ignore = std::fs::read_to_string(user_home.join(".lpm/.gitignore")).unwrap();
        assert!(ignore.lines().any(|line| line == "*"), "{ignore}");
    }

    /// The elevated helpers keep what the exit hook would write, a
    /// project's `.lpm` and its `.gitignore`, as they found it.
    #[test]
    fn the_elevated_helpers_leave_project_state_alone_as_they_end() {
        for argv in [
            &["lpm", "internal-package-signals"][..],
            &["lpm", "internal-hosts-file", "clean"][..],
            &["lpm", "internal-security-policy", "enable-enforce"][..],
            &["lpm", "internal-cert-store", "remove", "--sha1", "AB"][..],
            &[
                "lpm",
                "internal-proxy-service",
                "--home",
                "h",
                "--project",
                "p",
                "--stdout",
                "o",
                "--stderr",
                "e",
                "--",
                "proxy",
                "start",
            ][..],
        ] {
            let cli = Cli::try_parse_from(argv).unwrap();
            assert!(writes_nothing(cli.command.as_ref()), "{argv:?}");
        }
        let cli = Cli::try_parse_from(["lpm", "install"]).unwrap();
        assert!(!writes_nothing(cli.command.as_ref()));
    }

    #[test]
    fn install_runtime_limits_default_workers_to_available_cpus_or_two() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(project.path().join("package.json"), "{}").unwrap();
        for args in [vec!["lpm", "install"], vec!["lpm", "i"], vec!["lpm", "ci"]] {
            let cli = Cli::try_parse_from(args).unwrap();
            for available in [1, 2, 18] {
                assert_eq!(
                    runtime_worker_threads(
                        cli.command.as_ref(),
                        false,
                        available,
                        Some(project.path())
                    ),
                    Some(available.min(2)),
                );
            }
        }
    }

    #[test]
    fn install_runtime_reads_a_package_json_with_a_byte_order_mark() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(project.path().join("package.json"), "\u{FEFF}{}").unwrap();
        let cli = Cli::try_parse_from(["lpm", "install"]).unwrap();
        assert_eq!(
            runtime_worker_threads(cli.command.as_ref(), false, 18, Some(project.path())),
            Some(2),
        );
    }

    #[test]
    fn install_runtime_leaves_explicit_worker_counts_to_tokio() {
        let cli = Cli::try_parse_from(["lpm", "install"]).unwrap();
        assert_eq!(
            runtime_worker_threads(cli.command.as_ref(), true, 18, None),
            None,
        );
    }

    #[test]
    fn single_script_and_local_state_commands_run_on_two_workers() {
        for args in [
            vec!["lpm", "run", "test"],
            vec!["lpm", "run", "test", "--", "--watch"],
            vec!["lpm", "__run-file", "scripts/seed.ts"],
            vec!["lpm", "exec", "tsc"],
            vec!["lpm", "why", "react"],
            vec!["lpm", "graph"],
            vec!["lpm", "audit"],
            vec!["lpm", "outdated"],
            vec!["lpm", "info", "react"],
            vec!["lpm", "doctor"],
            vec!["lpm", "pack"],
            vec!["lpm", "migrate", "--no-install"],
            vec!["lpm", "env", "ls"],
            vec!["lpm", "serve"],
            vec!["lpm", "config"],
            vec!["lpm", "self-update"],
            vec!["lpm", "whoami"],
            vec!["lpm", "lint"],
            vec!["lpm", "test"],
            vec!["lpm", "mcp", "status"],
            vec!["lpm", "global", "list"],
        ] {
            let cli = Cli::try_parse_from(&args).unwrap();
            for available in [1, 2, 18] {
                assert_eq!(
                    runtime_worker_threads(cli.command.as_ref(), false, available, None),
                    Some(available.min(2)),
                    "{args:?}",
                );
            }
            assert_eq!(
                runtime_worker_threads(cli.command.as_ref(), true, 18, None),
                None,
                "{args:?} with TOKIO_WORKER_THREADS",
            );
        }
    }

    #[test]
    fn non_install_commands_retain_tokio_worker_defaults() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(project.path().join("package.json"), "{}").unwrap();
        for args in [
            vec!["lpm", "install", "react"],
            vec!["lpm", "install", "--global", "react"],
            vec!["lpm", "install", "--recursive"],
            vec!["lpm", "install", "--workspace-concurrency", "4"],
            vec!["lpm", "install", "--filter", "app"],
            vec!["lpm", "install", "--filter-prod", "app"],
            vec!["lpm", "install", "--workspace-root"],
            vec!["lpm", "add", "react"],
            vec!["lpm", "dev"],
            vec!["lpm", "run", "build", "test"],
            vec!["lpm", "run", "test", "--parallel"],
            vec!["lpm", "run", "test", "--all"],
            vec!["lpm", "run", "test", "--filter", "app"],
            vec!["lpm", "run", "test", "--affected"],
            vec!["lpm", "run", "test", "--watch"],
            vec!["lpm", "__run-file", "scripts/seed.ts", "--watch"],
            vec!["lpm", "lint", "--all"],
            vec!["lpm", "test", "--filter", "app"],
            vec!["lpm", "pack", "--affected"],
            vec!["lpm", "tunnel", "3000"],
            vec!["lpm", "dlx", "cowsay"],
            vec!["lpm", "create", "vite"],
            vec!["lpm", "publish"],
            vec!["lpm", "proxy", "status"],
            vec!["lpm", "mcp", "serve"],
            vec!["lpm", "global", "update"],
            vec!["lpm", "skills", "list"],
        ] {
            let cli = Cli::try_parse_from(&args).unwrap();
            assert_eq!(
                runtime_worker_threads(cli.command.as_ref(), false, 18, Some(project.path())),
                None,
                "{args:?}",
            );
        }
    }

    #[test]
    fn workspace_installs_bound_runtime_workers_and_other_workspace_commands_keep_defaults() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("package.json"),
            r#"{"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        let member = project.path().join("packages/app");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(member.join("package.json"), r#"{"name":"app"}"#).unwrap();
        for (args, expected_at_18, expected_at_4) in [
            (vec!["lpm", "install"], Some(8), Some(4)),
            (
                vec!["lpm", "install", "--frozen-lockfile"],
                Some(6),
                Some(4),
            ),
            (vec!["lpm", "ci"], Some(6), Some(4)),
            (vec!["lpm", "migrate"], None, None),
            (vec!["lpm", "upgrade"], None, None),
            (vec!["lpm", "tidy"], None, None),
            (vec!["lpm", "uninstall", "react"], None, None),
            (vec!["lpm", "approve-scripts"], None, None),
            (vec!["lpm", "patch-commit", "staging"], None, None),
        ] {
            let cli = Cli::try_parse_from(&args).unwrap();
            for path in [project.path(), member.as_path()] {
                assert_eq!(
                    runtime_worker_threads(cli.command.as_ref(), false, 18, Some(path)),
                    expected_at_18,
                    "{args:?} at {} (18 cpus)",
                    path.display()
                );
                assert_eq!(
                    runtime_worker_threads(cli.command.as_ref(), false, 4, Some(path)),
                    expected_at_4,
                    "{args:?} at {} (4 cpus)",
                    path.display()
                );
            }
        }
    }

    #[test]
    fn uncertain_project_context_keeps_runtime_defaults() {
        let cli = Cli::try_parse_from(["lpm", "install"]).unwrap();
        let project = tempfile::tempdir().unwrap();
        assert_eq!(
            runtime_worker_threads(cli.command.as_ref(), false, 18, None),
            None
        );
        assert_eq!(
            runtime_worker_threads(cli.command.as_ref(), false, 18, Some(project.path())),
            None
        );
        for manifest in [
            "invalid JSON",
            "[]",
            r#"{"workspaces":[]}"#,
            r#"{"\u0077orkspaces":[]}"#,
        ] {
            std::fs::write(project.path().join("package.json"), manifest).unwrap();
            assert_eq!(
                runtime_worker_threads(cli.command.as_ref(), false, 18, Some(project.path())),
                None,
                "manifest: {manifest}"
            );
        }
        assert!(crate::install_state::is_non_workspace_package_json_object(
            "\u{FEFF}{\"name\":\"app\",\"scripts\":{\"build\":\"echo workspaces\"}}"
        ));
        assert!(!crate::install_state::is_non_workspace_package_json_object(
            r#"{"\u0077orkspaces":["packages/*"]}"#
        ));
        assert!(!crate::install_state::is_non_workspace_package_json_object(
            r#"{"name":"app""#
        ));
    }

    #[test]
    fn ancestor_pnpm_workspace_marker_keeps_runtime_defaults() {
        let cli = Cli::try_parse_from(["lpm", "install", "--no-recursive"]).unwrap();
        let project = tempfile::tempdir().unwrap();
        let member = project.path().join("app");
        std::fs::create_dir(&member).unwrap();
        std::fs::write(member.join("package.json"), "{}").unwrap();
        std::fs::write(project.path().join("pnpm-workspace.yaml"), "packages: []\n").unwrap();
        assert_eq!(
            runtime_worker_threads(cli.command.as_ref(), false, 18, Some(&member)),
            None
        );
    }

    #[test]
    fn mixed_swift_project_keeps_runtime_defaults() {
        let cli = Cli::try_parse_from(["lpm", "install"]).unwrap();
        let project = tempfile::tempdir().unwrap();
        std::fs::write(project.path().join("package.json"), "{}").unwrap();
        std::fs::write(project.path().join("Package.swift"), "").unwrap();
        assert_eq!(
            runtime_worker_threads(cli.command.as_ref(), false, 18, Some(project.path())),
            None
        );
    }

    #[test]
    fn shutting_down_waits_for_own_thread_work_whose_future_was_dropped() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let finished = Arc::new(AtomicBool::new(false));
        runtime.block_on({
            let finished = Arc::clone(&finished);
            async move {
                let (started_tx, started_rx) = tokio::sync::oneshot::channel();
                drop(lpm_common::own_thread::run_on_own_thread(
                    "shutdown-test",
                    None,
                    move || {
                        let _ = started_tx.send(());
                        std::thread::sleep(std::time::Duration::from_millis(200));
                        finished.store(true, Ordering::SeqCst);
                    },
                ));
                started_rx.await.unwrap();
            }
        });

        super::shut_down(runtime);

        assert!(
            finished.load(Ordering::SeqCst),
            "the process would exit while a cancelled command was still being stopped"
        );
    }

    #[test]
    fn blocking_thread_cap_takes_a_trimmed_override_from_one_to_4096() {
        let unused_default = || -> usize { panic!("probed the machine despite a valid override") };
        assert_eq!(
            super::runtime_max_blocking_threads(Some("24"), 0, unused_default),
            24
        );
        assert_eq!(
            super::runtime_max_blocking_threads(Some(" 8\n"), 0, unused_default),
            8
        );
        assert_eq!(
            super::runtime_max_blocking_threads(Some("1"), 6, unused_default),
            1
        );
        assert_eq!(
            super::runtime_max_blocking_threads(Some("4096"), 0, unused_default),
            4096
        );
    }

    #[test]
    fn blocking_thread_cap_falls_back_to_the_default_plus_explicit_install_targets() {
        assert_eq!(super::runtime_max_blocking_threads(None, 0, || 16), 16);
        assert_eq!(super::runtime_max_blocking_threads(None, 20, || 16), 36);
        let overflowing = usize::MAX.to_string();
        for invalid in ["0", "-1", "", "not-a-number", "4097", overflowing.as_str()] {
            assert_eq!(
                super::runtime_max_blocking_threads(Some(invalid), 4, || 12),
                16,
                "{invalid:?}"
            );
        }
        assert_eq!(
            super::runtime_max_blocking_threads(None, usize::MAX, || 32),
            super::MAX_BLOCKING_THREADS_LIMIT
        );
    }

    #[test]
    fn an_explicit_workspace_concurrency_adds_its_install_targets() {
        let _env = crate::test_env::ScopedEnv::update([("LPM_WORKSPACE_CONCURRENCY", None)]);
        let cli = Cli::try_parse_from([
            "lpm",
            "install",
            "--recursive",
            "--workspace-concurrency",
            "20",
        ])
        .unwrap();
        assert_eq!(super::explicit_install_targets(cli.command.as_ref()), 20);
    }

    fn install_targets_for(argv: &[&str]) -> usize {
        let cli = Cli::try_parse_from(argv).unwrap_or_else(|error| panic!("{argv:?}: {error}"));
        super::explicit_install_targets(cli.command.as_ref())
    }

    #[test]
    fn environment_workspace_concurrency_adds_threads_for_commands_that_install_workspaces() {
        let _env = crate::test_env::ScopedEnv::set([(
            "LPM_WORKSPACE_CONCURRENCY",
            std::ffi::OsString::from("20"),
        )]);
        for argv in [
            &["lpm", "install"][..],
            &["lpm", "install", "react"],
            &["lpm", "ci"],
            &["lpm", "migrate"],
            &["lpm", "upgrade"],
            &["lpm", "tidy", "--fix"],
            &["lpm", "add", "some-package"],
            &["lpm", "add", "some-package", "--pm", "auto"],
            &["lpm", "audit", "--fix"],
            &["lpm", "doctor", "--fix"],
            &["lpm", "doctor", "--yes"],
            &["lpm", "audit", "fix"],
            &["lpm", "dev"],
            &["lpm", "deploy", "out", "--filter", "web"],
        ] {
            assert_eq!(install_targets_for(argv), 20, "{argv:?}");
        }
    }

    #[test]
    fn a_member_install_reserves_threads_for_the_larger_of_the_flag_and_the_environment() {
        let _env = crate::test_env::ScopedEnv::set([(
            "LPM_WORKSPACE_CONCURRENCY",
            std::ffi::OsString::from("20"),
        )]);
        assert_eq!(
            install_targets_for(&["lpm", "install", "--workspace-concurrency", "4"]),
            20,
            "the members a member install links are scheduled by the environment"
        );
        assert_eq!(
            install_targets_for(&["lpm", "install", "--workspace-concurrency", "32"]),
            32
        );
    }

    #[test]
    fn environment_workspace_concurrency_adds_no_threads_for_commands_that_install_no_workspace() {
        let _env = crate::test_env::ScopedEnv::set([(
            "LPM_WORKSPACE_CONCURRENCY",
            std::ffi::OsString::from("20"),
        )]);
        for argv in [
            &["lpm", "install", "--global", "some-package"][..],
            &["lpm", "migrate", "--no-install"],
            &["lpm", "migrate", "--dry-run"],
            &["lpm", "migrate", "--rollback"],
            &["lpm", "add", "some-package", "--pm", "npm"],
            &["lpm", "add", "some-package", "--pm", "pnpm"],
            &["lpm", "add", "some-package", "--pm", "yarn"],
            &["lpm", "add", "some-package", "--pm", "bun"],
            &["lpm", "upgrade", "--dry-run"],
            &["lpm", "tidy"],
            &["lpm", "add", "some-package", "--dry-run"],
            &["lpm", "add", "some-package", "--no-install-deps"],
            &["lpm", "audit"],
            &["lpm", "audit", "--fix", "--dry-run"],
            &["lpm", "audit", "fix", "--dry-run"],
            &["lpm", "audit", "signatures"],
            &["lpm", "doctor"],
            &["lpm", "doctor", "--fix", "list"],
            &["lpm", "dev", "--no-install"],
            &["lpm", "deploy", "out", "--filter", "web", "--dry-run"],
            &["lpm", "run", "build"],
            &["lpm", "test"],
            &["lpm", "info", "react"],
            &["lpm", "publish"],
            &["lpm", "login"],
        ] {
            assert_eq!(install_targets_for(argv), 0, "{argv:?}");
        }
    }
}
