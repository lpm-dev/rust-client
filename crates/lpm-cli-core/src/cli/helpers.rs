use crate::{commands, output, update_check};
use lpm_common::is_lpx_program;

use super::args::{Commands, InstallOmitCli};

pub(super) fn maybe_emit_network_fs_warning(root: &lpm_common::LpmRoot) {
    let marker = root.network_fs_notice_marker();
    if marker.exists() {
        return;
    }
    let kind = lpm_common::is_local_fs(root.root());
    if !matches!(kind, lpm_common::FsKind::Network) {
        return;
    }
    output::warn(&format!(
        "{} appears to be on a network filesystem.\n  \
         Global install concurrency guarantees require local storage — set\n  \
         LPM_HOME=/local/path to override, or expect occasional install\n  \
         serialization failures under heavy concurrent use.\n  \
         (This warning is shown once; delete {} to see it again.)",
        root.root().display(),
        marker.display(),
    ));
    if let Some(parent) = marker.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::File::create(&marker);
}

/// Print the CLI version in JSON (`{"success":true,"version":"..."}`) or plain
/// text with any cached update notice.
pub(super) fn print_version_output(json: bool) {
    if json {
        let payload = serde_json::json!({
            "success": true,
            "version": crate::build_version::version(),
        });
        println!("{}", serde_json::to_string_pretty(&payload).unwrap());
    } else {
        print_version_with_notice();
    }
}

/// Print `lpm <version>` followed (when applicable) by the cached
/// "update available" notice. Replaces clap's auto `--version` handler.
///
/// The notice is read from the same on-disk cache that the once-a-day
/// background refresh writes via the hidden `internal-update-check`
/// subcommand — no network call here. When the cache is missing,
/// stale-but-empty, or shows the user is already on the latest, only
/// the version line is printed (zero noise).
pub(super) fn print_version_with_notice() {
    println!("lpm {}", crate::build_version::version());
    if let Some(notice) = update_check::read_cached_notice() {
        // `read_cached_notice` already wraps the message with leading +
        // trailing newlines and colour, so we can print it as-is.
        print!("{notice}");
    }
}

pub(super) fn print_self_update_probe_version(
    expected_executable: &std::path::Path,
) -> Result<(), lpm_common::LpmError> {
    let current = std::env::current_exe().map_err(|error| {
        lpm_common::LpmError::SelfUpdate(format!(
            "could not resolve the running executable during self-update preflight: {error}"
        ))
    })?;
    let current = canonicalize_self_update_probe_executable(current)?;
    let expected = std::fs::canonicalize(expected_executable).map_err(|error| {
        lpm_common::LpmError::SelfUpdate(format!(
            "could not resolve the expected self-update executable {}: {error}",
            expected_executable.display()
        ))
    })?;
    if current != expected {
        return Err(lpm_common::LpmError::SelfUpdate(format!(
            "the public LPM launcher resolves to {}, but self-update was started by {}",
            current.display(),
            expected.display()
        )));
    }
    println!("lpm {}", crate::build_version::version());
    println!("self-update-executable-ok");
    Ok(())
}

fn canonicalize_self_update_probe_executable(
    current: std::path::PathBuf,
) -> Result<std::path::PathBuf, lpm_common::LpmError> {
    std::fs::canonicalize(&current).map_err(|error| {
        lpm_common::LpmError::SelfUpdate(format!(
            "could not resolve the running executable during self-update preflight: {error}"
        ))
    })
}

fn is_valid_color_choice_str(value: &str) -> bool {
    matches!(value, "auto" | "always" | "never")
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct TopLevelVersionRequest {
    pub(super) json: bool,
}

pub(super) fn argv_requests_top_level_version<I, S>(args: I) -> Option<TopLevelVersionRequest>
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    let mut args = args.into_iter();
    let _program = args.next();

    let mut saw_version = false;
    let mut saw_json = false;
    let mut saw_verbose = false;
    let mut saw_insecure = false;
    let mut saw_registry = false;
    let mut saw_token = false;
    let mut saw_color = false;
    while let Some(arg) = args.next() {
        let value = arg.as_ref().to_str()?;
        match value {
            "--version" | "-V" | "-v" => {
                if saw_version {
                    return None;
                }
                saw_version = true;
            }
            "--json" => {
                if saw_json {
                    return None;
                }
                saw_json = true;
            }
            "--verbose" => {
                if saw_verbose {
                    return None;
                }
                saw_verbose = true;
            }
            "--insecure" => {
                if saw_insecure {
                    return None;
                }
                saw_insecure = true;
            }
            "--registry" => {
                if saw_registry {
                    return None;
                }
                let next = args.next()?;
                let next_str = next.as_ref().to_str()?;
                if next_str.is_empty() || next_str.starts_with('-') {
                    return None;
                }
                saw_registry = true;
            }
            "--token" => {
                if saw_token {
                    return None;
                }
                let next = args.next()?;
                let next_str = next.as_ref().to_str()?;
                if next_str.is_empty() || next_str.starts_with('-') {
                    return None;
                }
                saw_token = true;
            }
            _ if value.starts_with("--registry=") => {
                let raw = &value["--registry=".len()..];
                if saw_registry || raw.is_empty() {
                    return None;
                }
                saw_registry = true;
            }
            _ if value.starts_with("--token=") => {
                let raw = &value["--token=".len()..];
                if saw_token || raw.is_empty() {
                    return None;
                }
                saw_token = true;
            }
            "--color" => {
                if saw_color {
                    return None;
                }
                let choice = args.next()?;
                if !choice
                    .as_ref()
                    .to_str()
                    .is_some_and(is_valid_color_choice_str)
                {
                    return None;
                }
                saw_color = true;
            }
            _ if value.starts_with("--color=") => {
                if saw_color || !is_valid_color_choice_str(&value["--color=".len()..]) {
                    return None;
                }
                saw_color = true;
            }
            _ => return None,
        }
    }

    saw_version.then_some(TopLevelVersionRequest { json: saw_json })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum TopLevelHelpKind {
    Bare,
    Short,
    Long,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct TopLevelHelpRequest {
    pub(super) kind: TopLevelHelpKind,
    pub(super) bin_name: String,
}

const TOP_LEVEL_SHORT_HEADER: &str = "LPM — the package manager for modern software\n\nUsage: ";
const TOP_LEVEL_LONG_HEADER: &str =
    "Rust-based LPM client. Fast, correct, registry-aware.\n\nUsage: ";
const TOP_LEVEL_COMMANDS_SECTION: &str = concat!(
    " [OPTIONS] [COMMAND]\n\n",
    "Commands:\n",
    "  info             Show package information\n",
    "  search           Search for packages\n",
    "  quality          Show quality report for a package\n",
    "  whoami           Show who you're logged in as\n",
    "  health           Check registry health\n",
    "  download         Download and extract a package tarball\n",
    "  fetch            Download packages from lpm.lock into the store without installing\n",
    "  tidy             Report unused dependencies and undeclared imports\n",
    "  resolve          Resolve dependency tree for packages\n",
    "  install          Install dependencies from package.json, or add specific packages. [alias: i]\n",
    "  uninstall        Remove packages from dependencies and node_modules [aliases: un, unlink]\n",
    "  add              Add source files from a package into your project (shadcn-style)\n",
    "  publish          Publish a package to the LPM registry [alias: p]\n",
    "  unpublish        Unpublish a version from the LPM registry\n",
    "  deprecate        Deprecate a package, or one of its versions, on the LPM registry\n",
    "  undeprecate      Remove the deprecation of a package, or of one of its versions\n",
    "  version          Bump package.json version, optionally committing and tagging it\n",
    "  release          Plan, apply, or publish a workspace release\n",
    "  stage            Stage packages for npm publishing\n",
    "  verify-npm       Prove you own your npm account, to use your npm username on LPM.dev and show the npm account on your profile\n",
    "  login            Log in to a package registry [alias: l]\n",
    "  logout           Log out from a package registry [alias: lo]\n",
    "  setup            Configure project `.npmrc` for CI or local development\n",
    "  token-rotate     Rotate your auth token\n",
    "  outdated         Check for newer versions of direct dependencies\n",
    "  upgrade          Upgrade outdated LPM dependencies to latest versions\n",
    "  init             Initialize a new package\n",
    "  config           Manage CLI configuration\n",
    "  policy           Inspect and test install-time policy extensions\n",
    "  security         Manage temporary approvals for guarded security weakeners\n",
    "  firewall         Manage LPM Firewall exceptions for specific package versions\n",
    "  cache            Manage ephemeral caches under ~/.lpm/cache/ (metadata, tasks, dlx, mcp) and prune the global package store under ~/.lpm/store/\n",
    "  store            Manage the global content-addressable package store\n",
    "  catalog          Inspect workspace catalog usage and resolved catalog provenance\n",
    "  dedupe           Collapse compatible duplicate package versions in `lpm.lock`\n",
    "  global           Manage globally-installed CLI packages under ~/.lpm/global/\n",
    "  trust            Inspect and manage project package trust and release-age exclusions\n",
    "  pool             Show pool revenue stats\n",
    "  skills           Manage Agent Skills\n",
    "  remove           Remove a source-delivered package (reverse of `add`) [alias: rm]\n",
    "  audit            Audit installed packages for security/quality issues\n",
    "  query            Query installed packages using CSS-like selectors\n",
    "  licenses         Inventory installed dependency licenses and enforce policy gates\n",
    "  rebuild          Execute dependency lifecycle scripts for installed packages (phase 2 of install)\n",
    "  doctor           Health check: verify project state, runtime, store, and (with `--all`) auth, registry, tunnel, tooling, plugins, globals, sandbox, and full manifest-compat\n",
    "  swift-registry   Configure Swift Package Manager to use LPM as a package registry (SE-0292)\n",
    "  mcp              Manage MCP servers (setup, remove, status)\n",
    "  use              Install, pin, and manage Node.js versions (e.g., lpm use node@22)\n",
    "  env              Manage project environment variables and secrets\n",
    "  run              Run script(s) from package.json\n",
    "  exec             Run a project-local binary from node_modules/.bin\n",
    "  dlx              Run a package binary without installing it into the project\n",
    "  create           Run a package initializer, like `npm create`: `lpm create vite` runs `create-vite` through `lpm dlx`\n",
    "  deploy           Materialize a workspace member into a self-contained deploy directory\n",
    "  approve-scripts  Review and approve packages whose lifecycle scripts were blocked by LPM's default-deny security posture\n",
    "  patch            Generate a local patch for an installed package, `patch-package` style\n",
    "  patch-commit     Finalize a patch staging directory created by `lpm patch`\n",
    "  patch-remove     Remove one or more registered local patches\n",
    "  sbom             Generate a Software Bill of Materials from lpm.lock\n",
    "  filter           Preview the workspace package set that a `--filter` expression would select. Read-only — never executes scripts or modifies state\n",
    "  plugin           Manage tool plugins (list, outdated, update, remove)\n",
    "  lint             Lint source files (powered by Oxlint, lazy-downloaded on first use)\n",
    "  fmt              Format source files (powered by Oxfmt, lazy-downloaded on first use)\n",
    "  check            Type-check the project (runs tsc --noEmit by default)\n",
    "  bundle           Bundle the project with Rolldown through an LPM-owned command surface\n",
    "  pack             Build package-oriented library output through a stable LPM command surface\n",
    "  test             Run tests (auto-detects vitest/jest/mocha)\n",
    "  bench            Run benchmarks (auto-detects vitest bench)\n",
    "  ci               Frozen install for CI\n",
    "  dev              Start the dev server with optional HTTPS, tunnel, and network features\n",
    "  cert             Manage local HTTPS certificates (status, trust, uninstall, generate, rotate, reconcile)\n",
    "  why              Explain why a package is in your dependency tree\n",
    "  graph            Visualize the dependency graph (tree, DOT, Mermaid, JSON, stats, HTML) [alias: ls]\n",
    "  ports            Manage dev service ports and inspect listening processes\n",
    "  sessions         Show running `lpm dev` sessions in the macOS menu bar or the terminal\n",
    "  cron             Manage persistent, project-aware scheduled cron jobs\n",
    "  hosts            Manage LPM hosts-file entries\n",
    "  proxy            Manage the local-domain proxy daemon\n",
    "  tunnel           Expose a local port to the internet via LPM tunnel\n",
    "  migrate          Migrate from npm/yarn/pnpm/bun to LPM\n",
    "  self-update      Update LPM to the latest version\n",
    "  completions      Generate a shell completion script\n",
    "  schema           Emit the JSON Schema for an LPM config file\n",
    "  verify           Run install freshness, typecheck, lint, and test verification in one command\n",
    "  workspace        Workspace inspection and coordination commands (e.g. `lpm workspace context`)\n",
    "  help             Print this message or the help of the given subcommand(s)\n",
);
const TOP_LEVEL_SHORT_OPTIONS: &str = concat!(
    "\nOptions:\n",
    "  -V                         Print version and exit (also supports `--version`) [alias: -v]\n",
    "      --token <TOKEN>        Use a specific auth token instead of the stored one\n",
    "      --registry <REGISTRY>  Override the LPM.dev registry URL (use NPM_CONFIG_REGISTRY or .npmrc for npm packages) [env: LPM_REGISTRY_URL]\n",
    "      --json                 Output as JSON (for CI/scripting)\n",
    "      --verbose              Show verbose output (debug logging)\n",
    "      --insecure             Allow insecure HTTP connections to non-localhost registries\n",
    "      --color <COLOR>        Color output mode. `auto` (default) honors `FORCE_COLOR`, `NO_COLOR`, then falls back to stdout TTY detection [default: auto] [possible values: always, auto, never]\n",
    "  -h, --help                 Print help (see more with '--help')\n",
);
const TOP_LEVEL_LONG_OPTIONS: &str = concat!(
    "\nOptions:\n",
    "  -V\n",
    "          Print version and exit (also supports `--version`)\n",
    "          \n",
    "          [alias: -v]\n\n",
    "      --token <TOKEN>\n",
    "          Use a specific auth token instead of the stored one\n\n",
    "      --registry <REGISTRY>\n",
    "          Override the LPM.dev registry URL (use NPM_CONFIG_REGISTRY or .npmrc for npm packages)\n",
    "          \n",
    "          [env: LPM_REGISTRY_URL]\n\n",
    "      --json\n",
    "          Output as JSON (for CI/scripting)\n\n",
    "      --verbose\n",
    "          Show verbose output (debug logging)\n\n",
    "      --insecure\n",
    "          Allow insecure HTTP connections to non-localhost registries\n\n",
    "      --color <COLOR>\n",
    "          Color output mode. `auto` (default) honors `FORCE_COLOR`, `NO_COLOR`, then falls back to stdout TTY detection\n\n",
    "          Possible values:\n",
    "          - always: Always emit ANSI, even when stdout isn't a TTY\n",
    "          - auto:   Respect `FORCE_COLOR` / `NO_COLOR`, then fall back to stdout TTY detection. Default\n",
    "          - never:  Never emit ANSI\n",
    "          \n",
    "          [default: auto]\n\n",
    "  -h, --help\n",
    "          Print help (see a summary with '-h')\n",
);

pub(super) fn argv_requests_top_level_help<I, S>(args: I) -> Option<TopLevelHelpRequest>
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    let mut args = args.into_iter();
    let program = args.next();
    if is_lpx_program(program.as_ref().map(AsRef::as_ref)) {
        return None;
    }
    let Some(first) = args.next() else {
        return Some(TopLevelHelpRequest {
            kind: TopLevelHelpKind::Bare,
            bin_name: "lpm".to_owned(),
        });
    };
    if args.next().is_some() {
        return None;
    }
    let kind = match first.as_ref().to_str()? {
        "-h" => TopLevelHelpKind::Short,
        "--help" => TopLevelHelpKind::Long,
        _ => return None,
    };
    let program = program?;
    let bin_name = std::path::Path::new(program.as_ref())
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| {
            !name.is_empty() && !name.chars().any(|ch| ch.is_control() || ch.is_whitespace())
        })?;
    Some(TopLevelHelpRequest {
        kind,
        bin_name: bin_name.to_owned(),
    })
}

pub(super) fn render_top_level_help(kind: TopLevelHelpKind, bin_name: &str) -> String {
    let (header, options) = match kind {
        TopLevelHelpKind::Bare | TopLevelHelpKind::Short => {
            (TOP_LEVEL_SHORT_HEADER, TOP_LEVEL_SHORT_OPTIONS)
        }
        TopLevelHelpKind::Long => (TOP_LEVEL_LONG_HEADER, TOP_LEVEL_LONG_OPTIONS),
    };
    let mut rendered = String::with_capacity(
        header.len() + bin_name.len() + TOP_LEVEL_COMMANDS_SECTION.len() + options.len(),
    );
    rendered.push_str(header);
    rendered.push_str(bin_name);
    rendered.push_str(TOP_LEVEL_COMMANDS_SECTION);
    rendered.push_str(options);
    rendered
}

// Mirrors `anstream::AutoStream::choice` + `anstyle_query` precedence so
// `lpm --help` matches Clap's `lpm help` output in every terminal/env combo.
fn top_level_help_uses_ansi_for(
    no_color: Option<&std::ffi::OsStr>,
    clicolor_force: Option<&std::ffi::OsStr>,
    clicolor: Option<&std::ffi::OsStr>,
    term: Option<&std::ffi::OsStr>,
    ci: Option<&std::ffi::OsStr>,
    stdout_is_tty: bool,
) -> bool {
    if no_color.is_some_and(|v| !v.is_empty()) {
        return false;
    }
    if clicolor_force.is_some_and(|v| !v.is_empty()) {
        return true;
    }
    let clicolor = clicolor.map(|v| v != "0");
    if clicolor == Some(false) {
        return false;
    }
    let clicolor_enabled = clicolor.unwrap_or(false);
    #[cfg(not(windows))]
    let term_supports_color = term.is_some_and(|v| v != "dumb");
    #[cfg(windows)]
    let term_supports_color = !term.is_some_and(|v| v == "dumb");
    let is_ci = ci.is_some();
    stdout_is_tty && (term_supports_color || clicolor_enabled || is_ci)
}

/// Whether Clap would emit ANSI escape codes for top-level `--help` / `-h`
/// output on stdout. The plain-text pre-clap fast path only runs when styling
/// is disabled so interactive terminals keep Clap's styled help output.
pub(super) fn top_level_help_uses_ansi() -> bool {
    use std::io::IsTerminal as _;

    let no_color = std::env::var_os("NO_COLOR");
    let clicolor_force = std::env::var_os("CLICOLOR_FORCE");
    let clicolor = std::env::var_os("CLICOLOR");
    let term = std::env::var_os("TERM");
    let ci = std::env::var_os("CI");
    top_level_help_uses_ansi_for(
        no_color.as_deref(),
        clicolor_force.as_deref(),
        clicolor.as_deref(),
        term.as_deref(),
        ci.as_deref(),
        std::io::stdout().is_terminal(),
    )
}

pub(super) fn write_top_level_help(request: &TopLevelHelpRequest) {
    use std::io::Write as _;

    let rendered = render_top_level_help(request.kind, &request.bin_name);
    let mut stdout = std::io::stdout().lock();
    if let Err(error) = stdout
        .write_all(rendered.as_bytes())
        .and_then(|()| stdout.flush())
    {
        if error.kind() == std::io::ErrorKind::BrokenPipe || request.kind == TopLevelHelpKind::Bare
        {
            return;
        }
        let _ = writeln!(
            std::io::stderr().lock(),
            "failed printing to stdout: {error}"
        );
        std::process::exit(1);
    }
}

/// Match bare `lpm internal-ts-transform [--persistent]` before clap or Tokio
/// initializes. Returns `Some(persistent)` on a match.
pub(super) fn argv_fast_internal_ts_transform<I, S>(args: I) -> Option<bool>
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    let mut args = args.into_iter();
    let program = args.next();
    if is_lpx_program(program.as_ref().map(AsRef::as_ref)) {
        return None;
    }
    let command = args.next()?;
    if command.as_ref() != std::ffi::OsStr::new("internal-ts-transform") {
        return None;
    }
    match args.next() {
        None => Some(false),
        Some(flag)
            if flag.as_ref() == std::ffi::OsStr::new("--persistent") && args.next().is_none() =>
        {
            Some(true)
        }
        Some(_) => None,
    }
}

/// Match exactly `lpm internal-sessions-menu`, which runs the macOS menu on
/// the main thread before clap, tracing or Tokio initializes.
pub(super) fn argv_fast_internal_sessions_menu<I, S>(args: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    let mut args = args.into_iter();
    let program = args.next();
    if is_lpx_program(program.as_ref().map(AsRef::as_ref)) {
        return false;
    }
    args.next()
        .is_some_and(|command| command.as_ref() == std::ffi::OsStr::new("internal-sessions-menu"))
        && args.next().is_none()
}

/// Match bare `lpm internal-nested-pm <manager> [-- <args...>]` before clap or
/// Tokio initializes.
pub(super) fn argv_fast_internal_nested_pm<I, S>(
    args: I,
) -> Option<(String, Vec<std::ffi::OsString>)>
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    let mut args = args.into_iter();
    let program = args.next();
    if is_lpx_program(program.as_ref().map(AsRef::as_ref)) {
        return None;
    }
    let command = args.next()?;
    if command.as_ref() != std::ffi::OsStr::new("internal-nested-pm") {
        return None;
    }
    let manager_os = args.next()?;
    let manager = manager_os.as_ref().to_str()?;
    if manager.is_empty() || manager.starts_with('-') {
        return None;
    }
    match args.next() {
        None => Some((manager.to_owned(), Vec::new())),
        Some(sep) if sep.as_ref() == std::ffi::OsStr::new("--") => {
            let forwarded = args.map(|arg| arg.as_ref().to_os_string()).collect();
            Some((manager.to_owned(), forwarded))
        }
        Some(_) => None,
    }
}

pub(super) fn args_for_cli_parse<I>(args: I) -> Vec<std::ffi::OsString>
where
    I: IntoIterator<Item = std::ffi::OsString>,
{
    let mut args: Vec<std::ffi::OsString> = args.into_iter().collect();
    if is_lpx_program(args.first().map(AsRef::as_ref)) {
        args.insert(1, std::ffi::OsString::from("dlx"));
        return args;
    }
    move_leading_recursive_flag_after_install(&mut args);
    hoist_bundle_flags_before_positionals(&mut args);
    hoist_check_flags_before_positionals(&mut args);
    insert_run_file_command_for_naked_source(&mut args);
    insert_passthrough_separator_for_child_commands(&mut args);
    args
}

fn bundle_flag_width(arg: &std::ffi::OsStr) -> Option<usize> {
    match arg.to_str()? {
        "--all" | "--affected" | "--fail-if-no-match" | "--json" => Some(1),
        "--entry"
        | "--out-dir"
        | "--filter"
        | "--filter-prod"
        | "--base"
        | "--changed-files-ignore-pattern"
        | "--test-pattern" => Some(2),
        value
            if value.starts_with("--entry=")
                || value.starts_with("--out-dir=")
                || value.starts_with("--filter=")
                || value.starts_with("--filter-prod=")
                || value.starts_with("--base=")
                || value.starts_with("--changed-files-ignore-pattern=")
                || value.starts_with("--test-pattern=") =>
        {
            Some(1)
        }
        _ => None,
    }
}

/// Move LPM-specific `lpm bundle` flags placed after positional entry arguments
/// (and before `--`) ahead of those positionals so `BundleArgs`'s
/// `trailing_var_arg` does not forward LPM-only flags like `--out-dir` to
/// rolldown, while leaving rolldown flags (`--sourcemap`, `--format`, `-v`,
/// etc.) and incomplete trailing value flags untouched.
fn hoist_bundle_flags_before_positionals(args: &mut Vec<std::ffi::OsString>) {
    let mut index = 1;
    while index < args.len() {
        let arg = args[index].as_os_str();
        if arg == std::ffi::OsStr::new("--") {
            return;
        }
        if let Some(skip) = top_level_global_flag_width(arg) {
            index += skip;
            continue;
        }
        if arg != std::ffi::OsStr::new("bundle") {
            return;
        }
        let sub_start = index + 1;
        let mut cursor = sub_start;
        let mut hoisted = Vec::new();
        let mut rest = Vec::new();
        while cursor < args.len() {
            let token = args[cursor].as_os_str();
            if token == std::ffi::OsStr::new("--") {
                rest.extend_from_slice(&args[cursor..]);
                break;
            }
            if let Some(width) = bundle_flag_width(token)
                && cursor + width <= args.len()
                && (width == 1 || args[cursor + 1].as_os_str() != std::ffi::OsStr::new("--"))
            {
                let end = cursor + width;
                hoisted.extend_from_slice(&args[cursor..end]);
                cursor = end;
            } else {
                rest.push(args[cursor].clone());
                cursor += 1;
            }
        }
        args.truncate(sub_start);
        args.extend(hoisted);
        args.extend(rest);
        return;
    }
}

fn check_flag_width(arg: &std::ffi::OsStr) -> Option<usize> {
    match arg.to_str()? {
        "--all" | "--affected" | "--fail-if-no-match" | "--grouped" | "--json" | "-i"
        | "--incremental" => Some(1),
        "--filter"
        | "--filter-prod"
        | "--base"
        | "--changed-files-ignore-pattern"
        | "--test-pattern"
        | "--engine" => Some(2),
        value
            if value.starts_with("--filter=")
                || value.starts_with("--filter-prod=")
                || value.starts_with("--base=")
                || value.starts_with("--changed-files-ignore-pattern=")
                || value.starts_with("--test-pattern=")
                || value.starts_with("--engine=") =>
        {
            Some(1)
        }
        _ => None,
    }
}

fn hoist_check_flags_before_positionals(args: &mut Vec<std::ffi::OsString>) {
    let mut index = 1;
    while index < args.len() {
        let arg = args[index].as_os_str();
        if arg == std::ffi::OsStr::new("--") {
            return;
        }
        if let Some(skip) = top_level_global_flag_width(arg) {
            index += skip;
            continue;
        }
        if arg != std::ffi::OsStr::new("check") {
            return;
        }
        let sub_start = index + 1;
        let mut cursor = sub_start;
        let mut hoisted = Vec::new();
        let mut rest = Vec::new();
        while cursor < args.len() {
            let token = args[cursor].as_os_str();
            if token == std::ffi::OsStr::new("--") {
                rest.extend_from_slice(&args[cursor..]);
                break;
            }
            if let Some(width) = check_flag_width(token)
                && cursor + width <= args.len()
                && (width == 1 || args[cursor + 1].as_os_str() != std::ffi::OsStr::new("--"))
            {
                let end = cursor + width;
                hoisted.extend_from_slice(&args[cursor..end]);
                cursor = end;
            } else {
                rest.push(args[cursor].clone());
                cursor += 1;
            }
        }
        args.truncate(sub_start);
        args.extend(hoisted);
        args.extend(rest);
        return;
    }
}

fn move_leading_recursive_flag_after_install(args: &mut Vec<std::ffi::OsString>) {
    let mut index = 1;
    let mut recursive_indices = Vec::new();

    while index < args.len() {
        let arg = args[index].as_os_str();
        if arg == std::ffi::OsStr::new("--") {
            return;
        }
        if matches!(arg.to_str(), Some("-r" | "--recursive")) {
            recursive_indices.push(index);
            index += 1;
            continue;
        }
        if let Some(skip) = top_level_global_flag_width(arg) {
            index += skip;
            continue;
        }
        if !matches!(arg.to_str(), Some("install" | "i")) {
            return;
        }

        for recursive_index in recursive_indices.into_iter().rev() {
            let flag = args.remove(recursive_index);
            index -= 1;
            args.insert(index + 1, flag);
        }
        return;
    }
}

fn insert_run_file_command_for_naked_source(args: &mut Vec<std::ffi::OsString>) {
    let mut index = 1;
    let mut insert_at = None;

    while index < args.len() {
        let arg = args[index].as_os_str();
        if arg == std::ffi::OsStr::new("--") {
            return;
        }

        if let Some(skip) = top_level_global_flag_width(arg) {
            index += skip;
            continue;
        }

        if let Some(skip) = run_file_flag_width(arg) {
            insert_at.get_or_insert(index);
            index += skip;
            continue;
        }

        if is_naked_source_target(arg) {
            args.insert(
                insert_at.unwrap_or(index),
                std::ffi::OsString::from("__run-file"),
            );
        }
        return;
    }
}

fn top_level_global_flag_width(arg: &std::ffi::OsStr) -> Option<usize> {
    match arg.to_str()? {
        "--json" | "--verbose" | "--insecure" | "-V" | "-v" => Some(1),
        "--registry" | "--token" | "--color" => Some(2),
        value
            if value.starts_with("--registry=")
                || value.starts_with("--token=")
                || value.starts_with("--color=") =>
        {
            Some(1)
        }
        _ => None,
    }
}

fn run_file_flag_width(arg: &std::ffi::OsStr) -> Option<usize> {
    match arg.to_str()? {
        "--watch"
        | "--no-env-check"
        | "--allow-missing-env"
        | "--no-verify-deps"
        | "--plain-node"
        | "--no-augment"
        | "--scrub-env" => Some(1),
        "--env" => Some(2),
        value if value.starts_with("--env=") => Some(1),
        _ => None,
    }
}

fn exec_flag_width(arg: &std::ffi::OsStr) -> Option<usize> {
    match arg.to_str()? {
        "--no-env-check" | "--allow-missing-env" | "--no-verify-deps" | "--scrub-env" => Some(1),
        "--env" => Some(2),
        value if value.starts_with("--env=") => Some(1),
        _ => None,
    }
}

fn run_flag_width(arg: &std::ffi::OsStr) -> Option<usize> {
    match arg.to_str()? {
        "--parallel"
        | "-p"
        | "--no-bail"
        | "--stream"
        | "--all"
        | "--fail-if-no-match"
        | "--affected"
        | "--no-cache"
        | "--no-env-check"
        | "--allow-missing-env"
        | "--no-verify-deps"
        | "--scrub-env"
        | "--watch"
        | "--json"
        | "--verbose"
        | "--insecure" => Some(1),
        "--env"
        | "--workspace-concurrency"
        | "--filter"
        | "--filter-prod"
        | "--base"
        | "--changed-files-ignore-pattern"
        | "--test-pattern"
        | "--registry"
        | "--token"
        | "--color" => Some(2),
        value
            if value.starts_with("--env=")
                || value.starts_with("--workspace-concurrency=")
                || value.starts_with("--filter=")
                || value.starts_with("--filter-prod=")
                || value.starts_with("--base=")
                || value.starts_with("--changed-files-ignore-pattern=")
                || value.starts_with("--test-pattern=")
                || value.starts_with("--registry=")
                || value.starts_with("--token=")
                || value.starts_with("--color=") =>
        {
            Some(1)
        }
        _ => None,
    }
}

fn test_or_bench_flag_width(arg: &std::ffi::OsStr) -> Option<usize> {
    match arg.to_str()? {
        "--all" | "--affected" | "--fail-if-no-match" | "--no-verify-deps" | "--scrub-env"
        | "--json" | "--insecure" => Some(1),
        "--filter"
        | "--filter-prod"
        | "--base"
        | "--changed-files-ignore-pattern"
        | "--test-pattern"
        | "--workspace-concurrency"
        | "--registry"
        | "--token"
        | "--color" => Some(2),
        value
            if value.starts_with("--filter=")
                || value.starts_with("--filter-prod=")
                || value.starts_with("--base=")
                || value.starts_with("--changed-files-ignore-pattern=")
                || value.starts_with("--test-pattern=")
                || value.starts_with("--workspace-concurrency=")
                || value.starts_with("--registry=")
                || value.starts_with("--token=")
                || value.starts_with("--color=") =>
        {
            Some(1)
        }
        _ => None,
    }
}

/// Prevent global LPM flags like `-v`, `-V`, `--version`, `--json`, and `--verbose`
/// from intercepting arguments intended for the child binary or runner invoked by
/// `lpm exec`, `lpm <file>`, `lpm test`, and `lpm bench`.
fn insert_passthrough_separator_for_child_commands(args: &mut Vec<std::ffi::OsString>) {
    let mut index = 1;
    while index < args.len() {
        let arg = args[index].as_os_str();
        if arg == std::ffi::OsStr::new("--") {
            return;
        }
        if let Some(skip) = top_level_global_flag_width(arg) {
            index += skip;
            continue;
        }
        let Some(subcommand) = arg.to_str() else {
            return;
        };
        let mut cursor = index + 1;
        match subcommand {
            "run" => {
                let mut script_count = 0usize;
                while cursor < args.len() {
                    let token = args[cursor].as_os_str();
                    if token == std::ffi::OsStr::new("--")
                        || matches!(token.to_str(), Some("-h" | "--help"))
                    {
                        return;
                    }
                    let known_width =
                        run_flag_width(token).or_else(|| top_level_global_flag_width(token));
                    if let Some(skip) = known_width {
                        if skip == 2
                            && (cursor + 1 >= args.len()
                                || args[cursor + 1].as_os_str() == std::ffi::OsStr::new("--"))
                        {
                            return;
                        }
                        cursor += skip;
                        continue;
                    }
                    if token.to_str().is_some_and(|s| s.starts_with('-')) {
                        if script_count == 1 {
                            args.insert(cursor, std::ffi::OsString::from("--"));
                        }
                        return;
                    }
                    script_count += 1;
                    cursor += 1;
                }
                return;
            }
            "exec" => {
                while cursor < args.len() {
                    let token = args[cursor].as_os_str();
                    if token == std::ffi::OsStr::new("--")
                        || matches!(token.to_str(), Some("-h" | "--help"))
                    {
                        return;
                    }
                    if let Some(skip) =
                        exec_flag_width(token).or_else(|| top_level_global_flag_width(token))
                    {
                        cursor += skip;
                        continue;
                    }
                    // If an unrecognized flag appears before the command name
                    // (e.g. `lpm exec --unknown --json`), let clap report the
                    // error without hiding trailing `--json`.
                    if token.to_str().is_some_and(|s| s.starts_with('-')) {
                        return;
                    }
                    let mut sep_pos = cursor + 1;
                    while sep_pos < args.len() {
                        let trailing = args[sep_pos].as_os_str();
                        if trailing == std::ffi::OsStr::new("--") {
                            return;
                        }
                        if let Some(skip) = exec_flag_width(trailing) {
                            sep_pos += skip;
                            continue;
                        }
                        args.insert(sep_pos, std::ffi::OsString::from("--"));
                        return;
                    }
                    return;
                }
                return;
            }
            "__run-file" => {
                while cursor < args.len() {
                    let token = args[cursor].as_os_str();
                    if token == std::ffi::OsStr::new("--")
                        || matches!(token.to_str(), Some("-h" | "--help"))
                    {
                        return;
                    }
                    if let Some(skip) =
                        run_file_flag_width(token).or_else(|| top_level_global_flag_width(token))
                    {
                        cursor += skip;
                        continue;
                    }
                    let mut sep_pos = cursor + 1;
                    while sep_pos < args.len() {
                        let trailing = args[sep_pos].as_os_str();
                        if trailing == std::ffi::OsStr::new("--") {
                            return;
                        }
                        if let Some(skip) = run_file_flag_width(trailing) {
                            sep_pos += skip;
                            continue;
                        }
                        args.insert(sep_pos, std::ffi::OsString::from("--"));
                        return;
                    }
                    return;
                }
                return;
            }
            "test" | "bench" => {
                while cursor < args.len() {
                    let token = args[cursor].as_os_str();
                    if token == std::ffi::OsStr::new("--")
                        || matches!(token.to_str(), Some("-h" | "--help"))
                    {
                        return;
                    }
                    if let Some(skip) = test_or_bench_flag_width(token) {
                        cursor += skip;
                        continue;
                    }
                    args.insert(cursor, std::ffi::OsString::from("--"));
                    return;
                }
                return;
            }
            _ => return,
        }
    }
}

fn is_naked_source_target(arg: &std::ffi::OsStr) -> bool {
    let path = std::path::Path::new(arg);
    has_supported_source_extension(path) || is_path_like(arg)
}

fn has_supported_source_extension(path: &std::path::Path) -> bool {
    matches!(
        path.extension().and_then(|extension| extension.to_str()),
        Some("js" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts")
    )
}

fn is_path_like(arg: &std::ffi::OsStr) -> bool {
    let Some(value) = arg.to_str() else {
        return false;
    };
    value.starts_with("./")
        || value.starts_with("../")
        || value.starts_with('/')
        || value.contains('/')
        || value.contains('\\')
}

pub(super) fn argv_requests_json(args: &[std::ffi::OsString]) -> bool {
    args.iter()
        .skip(1)
        .take_while(|arg| arg.as_os_str() != std::ffi::OsStr::new("--"))
        .any(|arg| arg.as_os_str() == std::ffi::OsStr::new("--json"))
}

/// The `--help` an argument error points to: the deepest nested subcommand
/// matched in `args`, when the arguments name one of LPM's own.
pub(super) fn clap_help_hint_from_argv(args: &[std::ffi::OsString]) -> Option<String> {
    use clap::CommandFactory as _;
    let mut cli = super::args::Cli::command();
    cli.build();
    let path = subcommand_path_from_argv(args, &cli);
    if path.is_empty() {
        None
    } else {
        Some(format!(
            "Run `lpm {} --help` for command usage.",
            path.join(" ")
        ))
    }
}

pub(super) fn subcommand_path_from_argv<'a>(
    args: &'a [std::ffi::OsString],
    root: &clap::Command,
) -> Vec<&'a str> {
    let mut current = root;
    let mut path: Vec<&'a str> = Vec::new();
    let mut skip_next = false;
    let mut may_be_a_value = false;

    for arg in args
        .iter()
        .skip(1)
        .take_while(|arg| arg.as_os_str() != std::ffi::OsStr::new("--"))
    {
        let Some(value) = arg.to_str() else {
            may_be_a_value = false;
            continue;
        };

        if skip_next {
            skip_next = false;
            continue;
        }

        match value {
            "--json" | "--recursive" | "-r" | "--verbose" | "--insecure" | "-V" | "-v" => {
                may_be_a_value = false;
            }
            "--registry" | "--token" | "--color" => {
                skip_next = true;
                may_be_a_value = false;
            }
            _ if value.starts_with('-') => may_be_a_value = !value.contains('='),
            token => {
                if let Some(sub) = current.get_subcommands().find(|sub| {
                    sub.get_name() == token || sub.get_all_aliases().any(|a| a == token)
                }) {
                    path.push(token);
                    current = sub;
                    may_be_a_value = false;
                } else if std::mem::take(&mut may_be_a_value) {
                    // Skip probable value of a preceding option.
                } else {
                    break;
                }
            }
        }
    }
    path
}

/// The subcommand an argument list names: its first argument that isn't a
/// global option or an option's value, when `is_subcommand` accepts it. An
/// argument after an option LPM doesn't know may be that option's value,
/// which can be a credential, so it's passed over unless it is a subcommand;
/// no other argument is returned.
pub(super) fn subcommand_from_argv(
    args: &[std::ffi::OsString],
    is_subcommand: impl Fn(&str) -> bool,
) -> Option<&str> {
    let mut skip_next = false;
    let mut may_be_a_value = false;
    for arg in args
        .iter()
        .skip(1)
        .take_while(|arg| arg.as_os_str() != std::ffi::OsStr::new("--"))
    {
        let Some(value) = arg.to_str() else {
            may_be_a_value = false;
            continue;
        };

        if skip_next {
            skip_next = false;
            continue;
        }

        match value {
            "--json" | "--recursive" | "-r" | "--verbose" | "--insecure" | "-V" | "-v" => {
                may_be_a_value = false;
            }
            "--registry" | "--token" | "--color" => {
                skip_next = true;
                may_be_a_value = false;
            }
            _ if value.starts_with('-') => may_be_a_value = !value.contains('='),
            command if is_subcommand(command) => return Some(command),
            _ if std::mem::take(&mut may_be_a_value) => {}
            _ => return None,
        }
    }
    None
}

/// Whether an argument list runs a helper whose only output is JSON, so a
/// usage error is reported as the JSON usage envelope without `--json`.
pub(super) fn argv_runs_json_only_helper(args: &[std::ffi::OsString]) -> bool {
    const HELPER: &str = "internal-package-signals";
    subcommand_from_argv(args, |name| name == HELPER) == Some(HELPER)
}

/// Whether `cmd` only takes login state or certificate trust away from the
/// LPM home, or reports on it, so that it still runs where git could commit
/// the home and what the home already holds can be cleaned up.
pub(super) fn adds_no_secrets_to_the_lpm_home(cmd: &Commands) -> bool {
    match cmd {
        Commands::Logout(_) | Commands::Sessions(_) | Commands::InternalCronTick(_) => true,
        Commands::Cron(args) => matches!(
            args.action,
            None | Some(
                crate::cli::args::cron::CronAction::List(_)
                    | crate::cli::args::cron::CronAction::Show(_)
                    | crate::cli::args::cron::CronAction::Next(_)
                    | crate::cli::args::cron::CronAction::Remove(_)
                    | crate::cli::args::cron::CronAction::Pause(_)
                    | crate::cli::args::cron::CronAction::Resume(_)
                    | crate::cli::args::cron::CronAction::Repair(_)
            )
        ),
        Commands::Cert(args) => matches!(args.action.as_str(), "status" | "uninstall"),
        _ => false,
    }
}

/// Whether `cmd` may exchange the CI job's OIDC identity for a read token:
/// every command but the ones that publish, change what a version says, or
/// exchange or sign in on purpose. A 404 while publishing a package that
/// doesn't exist yet mustn't cost an exchange, and `lpm env pull --oidc`
/// and `lpm setup ci npmrc --oidc` run their own.
pub(super) fn command_may_exchange_for_reads(cmd: &Commands) -> bool {
    !matches!(
        cmd,
        Commands::Publish(_)
            | Commands::Unpublish(_)
            | Commands::Deprecate(_)
            | Commands::Undeprecate(_)
            | Commands::Version(_)
            | Commands::Release(_)
            | Commands::Stage(_)
            | Commands::Env(_)
            | Commands::Setup(_)
            | Commands::Login(_)
            | Commands::Logout(_)
            | Commands::TokenRotate(_)
    )
}

pub(super) fn command_needs_global_state(cmd: &Commands) -> bool {
    match cmd {
        // `install -g` (the actual install pipeline is wired; the
        // dispatcher errors loudly for multi-package invocations, but recovery still runs so
        // a prior crashed install gets reconciled before the user
        // retries).
        Commands::Install(args) if args.global => true,
        // `uninstall -g`: same reasoning as `install -g` —
        // recovery must run first so an orphaned `[pending.<pkg>]` from
        // a crashed install gets cleaned up before uninstall sees it
        // and bails with the in-flight-install error message.
        Commands::Uninstall(args) if args.global => true,
        Commands::Global(args) => !matches!(
            args.action,
            commands::global::GlobalCmd::Update { dry_run: true, .. }
        ),
        // `store verify` needs the manifest settled so the walker sees
        // the right per-package state. `cache prune` covers the
        // reachability-aware union (which is itself listed below).
        Commands::Store(args)
            if matches!(&args.action, commands::store::StoreCmd::Verify { .. }) =>
        {
            true
        }
        // Applying prune retries global-install cleanup, so recovery must finish first.
        Commands::Cache(args)
            if matches!(
                &args.action,
                commands::cache::CacheCmd::Prune { apply: true, .. }
            ) =>
        {
            true
        }
        Commands::InternalProfileSnapshot(args) if args.prune_store => true,
        // Any `cache clean` invocation, regardless of subcategory.
        // Bare `cache clean` cleans metadata + tasks + dlx + mcp, so the dlx
        // dir is always in scope; the per-subcategory form trivially is
        // too.
        Commands::Cache(args) => {
            matches!(&args.action, commands::cache::CacheCmd::Clean { .. })
        }
        // Doctor is diagnostic unless the user explicitly selects one of its
        // catalogued fixes. Pre-dispatch recovery would mutate global state
        // before Doctor can report it and before fix consent is collected.
        Commands::Doctor(_) => false,
        // `approve-scripts --global` reads the global
        // manifest + aggregates per-install build-state files, both
        // of which need recovery to settle first.
        Commands::ApproveScripts(args) if args.global => true,
        _ => false,
    }
}

pub(super) fn install_omit_policy_from_cli(
    omit: &[InstallOmitCli],
    prod: bool,
) -> commands::install::InstallOmitPolicy {
    let mut policy = commands::install::InstallOmitPolicy {
        dev: prod,
        optional: false,
    };
    for kind in omit {
        match kind {
            InstallOmitCli::Dev => policy.dev = true,
            InstallOmitCli::Optional => policy.optional = true,
        }
    }
    policy
}

/// assemble the per-invocation security overrides forwarded
/// from `lpm install -g` into the global install pipeline.
///
/// Centralizes three steps that previously lived inline in the
/// dispatcher arm:
///   1. Collapse the three mutually-exclusive policy aliases
///      (`--policy=<v>` / `--yolo` / `--triage`) into a single
///      `Option<ScriptPolicy>` via [`crate::script_policy_config::collapse_policy_flags`].
///   2. Resolve the effective policy through [`crate::script_policy_config::resolve_script_policy`]
///      with `ScriptPolicyConfig::default()` so the user-config tier
///      (`~/.lpm/config.toml`) and `force-security-floor` semantics
///      still fire — only the project-config tier (which doesn't apply
///      to `-g`, since the synthetic package.json never carries
///      `lpm.scriptPolicy`) is collapsed.
///   3. Parse `--min-release-age=<DUR>` and canonicalize the drift
///      flags via [`crate::provenance_fetch::DriftIgnorePolicy::from_cli`].
///
/// Extracted to make the wiring unit-testable: a regression that drops
/// any of the five overrides on the way to `install_global::run` is
/// caught by the tests in this module.
#[allow(clippy::too_many_arguments)]
#[cfg(test)]
pub(super) fn build_install_global_overrides(
    allow_new: bool,
    auto_build: bool,
    policy: Option<&str>,
    yolo: bool,
    triage_alias: bool,
    min_release_age: Option<&str>,
    ignore_provenance_drift: Vec<String>,
    ignore_provenance_drift_all: bool,
    unverified_provenance: Vec<String>,
    unverified_provenance_all: bool,
) -> Result<commands::install_global::InstallGlobalOverrides, lpm_common::LpmError> {
    build_install_global_overrides_with_excludes(
        allow_new,
        auto_build,
        policy,
        yolo,
        triage_alias,
        min_release_age,
        Vec::new(),
        ignore_provenance_drift,
        ignore_provenance_drift_all,
        unverified_provenance,
        unverified_provenance_all,
    )
}

/// The lifecycle-script policy `--policy`, `--yolo` or `--triage` asks for.
/// The parser has already rejected an unknown `--policy` value.
pub(super) fn cli_script_policy_override(
    policy: Option<&str>,
    yolo: bool,
    triage_alias: bool,
) -> Result<Option<crate::script_policy_config::ScriptPolicy>, lpm_common::LpmError> {
    crate::script_policy_config::collapse_policy_flags(policy, yolo, triage_alias)
        .map_err(lpm_common::LpmError::Internal)
}

pub(super) fn parse_cli_min_release_age(raw: &str) -> Result<u64, lpm_common::LpmError> {
    crate::release_age_config::parse_duration(raw).map_err(|error| match error {
        lpm_common::LpmError::Config(message) => lpm_common::LpmError::Usage {
            kind: lpm_common::UsageKind::InvalidValue,
            message,
        },
        other => other,
    })
}

pub(super) fn validate_cli_min_release_age_excludes(
    excludes: &[String],
) -> Result<Vec<String>, lpm_common::LpmError> {
    crate::release_age_config::validate_release_age_excludes("--min-release-age-exclude", excludes)
        .map_err(|error| match error {
            lpm_common::LpmError::Config(message) => lpm_common::LpmError::Usage {
                kind: lpm_common::UsageKind::InvalidValue,
                message,
            },
            other => other,
        })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_install_global_overrides_with_excludes(
    allow_new: bool,
    auto_build: bool,
    policy: Option<&str>,
    yolo: bool,
    triage_alias: bool,
    min_release_age: Option<&str>,
    min_release_age_exclude: Vec<String>,
    ignore_provenance_drift: Vec<String>,
    ignore_provenance_drift_all: bool,
    unverified_provenance: Vec<String>,
    unverified_provenance_all: bool,
) -> Result<commands::install_global::InstallGlobalOverrides, lpm_common::LpmError> {
    let cli_policy_override = cli_script_policy_override(policy, yolo, triage_alias)?;
    let global_policy_cfg = crate::script_policy_config::ScriptPolicyConfig::default();
    let resolved_policy =
        crate::script_policy_config::resolve_script_policy(cli_policy_override, &global_policy_cfg);
    let min_release_age_override = match min_release_age {
        Some(s) => Some(parse_cli_min_release_age(s)?),
        None => None,
    };
    let min_release_age_exclude = validate_cli_min_release_age_excludes(&min_release_age_exclude)?;
    let drift_ignore_policy = crate::provenance_fetch::DriftIgnorePolicy::from_cli(
        ignore_provenance_drift,
        ignore_provenance_drift_all,
    );
    let verify_policy = crate::provenance_fetch::VerifyPolicy::from_cli(
        unverified_provenance,
        unverified_provenance_all,
    );
    Ok(commands::install_global::InstallGlobalOverrides {
        allow_new,
        strict_peer_dependencies_override: None,
        no_engine_strict: false,
        min_release_age_override,
        min_release_age_exclude,
        before_cutoff_nanos: None,
        drift_ignore_policy,
        verify_policy,
        // Forward the resolved policy as `Some(p)` so the inner
        // pipeline's resolver doesn't double-resolve against its own
        // (project-shape) chain.
        script_policy_override: Some(resolved_policy),
        auto_build,
        strict_integrity: false,
        linker_override: None,
        save_flags: crate::save_spec::SaveFlags::default(),
        advisor_override: None,
        strict_sandbox: false,
        no_sandbox: false,
        no_skills: false,
    })
}

/// The project a project-scoped command run in `cwd` acts on: the nearest
/// directory at or above it holding a `package.json` or an `lpm.json`,
/// stopping before the home directory; `cwd` itself when there is none. Says
/// which directory it chose when it isn't `cwd`. User-typed relative paths
/// still resolve against `cwd`, the process's directory.
pub(super) fn project_root_for(cwd: &std::path::Path, json_output: bool) -> std::path::PathBuf {
    let home = dirs::home_dir();
    let root = lpm_workspace::find_project_config_root(cwd, home.as_deref())
        .unwrap_or_else(|| cwd.to_path_buf());
    if root != cwd && !json_output {
        crate::install_ui::phase_untrusted(&format!(
            "Using the project at {} (nearest package.json or lpm.json).",
            root.display(),
        ));
    }
    root
}

pub(super) use crate::project_fs::project_relative_path;

/// The package a package-management command run in `cwd` acts on: the
/// nearest directory at or above it with a `package.json`, stopping before
/// the home directory; `cwd` when there is none, so the command reports the
/// missing manifest itself.
pub(super) fn package_root_for(cwd: &std::path::Path, json_output: bool) -> std::path::PathBuf {
    package_root_below(cwd, dirs::home_dir().as_deref(), json_output)
}

/// Nearest JS or Swift project root for `lpm uninstall` when Swift packages may
/// be targeted, stopping before `home`.
pub(super) fn uninstall_project_root_for(
    cwd: &std::path::Path,
    json_output: bool,
) -> std::path::PathBuf {
    uninstall_project_root_below(cwd, dirs::home_dir().as_deref(), json_output)
}

fn uninstall_project_root_below(
    cwd: &std::path::Path,
    home: Option<&std::path::Path>,
    json_output: bool,
) -> std::path::PathBuf {
    let Some((root, kind)) =
        crate::swift_manifest::project::find_nearest_project_root_below(cwd, home, false, true)
    else {
        return cwd.to_path_buf();
    };
    if root != cwd && !json_output {
        if kind == crate::swift_manifest::project::NearestProjectKind::Swift {
            crate::install_ui::phase_untrusted(&format!(
                "Using Swift project at {} (nearest ancestor manifest).",
                root.display(),
            ));
        } else {
            crate::install_ui::phase_untrusted(&format!(
                "No package.json in {}; using {} (nearest ancestor manifest).",
                cwd.display(),
                root.display(),
            ));
        }
    }
    root
}

fn package_root_below(
    cwd: &std::path::Path,
    home: Option<&std::path::Path>,
    json_output: bool,
) -> std::path::PathBuf {
    let root = lpm_workspace::find_package_root(cwd, home).unwrap_or_else(|| cwd.to_path_buf());
    if root != cwd && !json_output {
        crate::install_ui::phase_untrusted(&format!(
            "No package.json in {}; using {} (nearest ancestor manifest).",
            cwd.display(),
            root.display(),
        ));
    }
    root
}

pub(super) fn ensure_install_project_state_not_in_lpm_home(
    root: &std::path::Path,
) -> Result<(), lpm_common::LpmError> {
    use lpm_workspace::LpmHomeAtProjectState;

    let active = lpm_common::LpmRoot::from_env().ok();
    let user_home = dirs::home_dir();
    let collision =
        lpm_workspace::lpm_home_at_project_state(root, active.as_ref(), user_home.as_deref());
    if matches!(collision, Some(LpmHomeAtProjectState::Active))
        && lpm_workspace::is_project_config_root(root)
    {
        let explicit_lpm_home = std::env::var_os("LPM_HOME").is_some_and(|v| !v.is_empty());
        // Allow container layouts like `HOME=/app` where `LPM_HOME` is unset
        // so repeated installs in the same container work cleanly.
        if !explicit_lpm_home {
            return Ok(());
        }
    }
    ensure_project_state_not_in_lpm_home(root)
}

pub(super) fn ensure_project_state_not_in_lpm_home(
    root: &std::path::Path,
) -> Result<(), lpm_common::LpmError> {
    use lpm_workspace::LpmHomeAtProjectState;

    let active = lpm_common::LpmRoot::from_env().ok();
    let user_home = dirs::home_dir();
    let message =
        match lpm_workspace::lpm_home_at_project_state(root, active.as_ref(), user_home.as_deref())
        {
            None => return Ok(()),
            Some(LpmHomeAtProjectState::Active) if lpm_workspace::is_project_config_root(root) => {
                format!(
                    "{} is LPM's own home, so the project can't keep its state there; set \
                 LPM_HOME to a directory outside the project",
                    lpm_common::project_state_dir(root).display()
                )
            }
            Some(LpmHomeAtProjectState::Active) => format!(
                "{} is not inside a project: its .lpm is LPM's own home. Run the command in a \
             directory with a package.json or an lpm.json",
                root.display()
            ),
            Some(LpmHomeAtProjectState::Default) => format!(
                "{} is not inside a project: its .lpm is your default LPM home. Run the command in \
             a directory with a package.json or an lpm.json",
                root.display()
            ),
        };
    Err(lpm_common::LpmError::ProjectFile(message))
}

/// [`project_root_for`] for a command that writes project state, which it
/// refuses where the project's `.lpm` would be an LPM home, as
/// [`lpm_workspace::lpm_home_at_project_state`] finds: in the home directory
/// with no project there, or in a project whose `.lpm` is the active home.
pub(super) fn project_root_for_state(
    cwd: &std::path::Path,
    json_output: bool,
) -> Result<std::path::PathBuf, lpm_common::LpmError> {
    let root = project_root_for(cwd, json_output);
    ensure_project_state_not_in_lpm_home(&root)?;
    Ok(root)
}

/// The directory whose `.npmrc` installs read for `cwd`, the workspace root
/// or else the nearest `package.json` directory, for commands that write a
/// project `.npmrc`; `cwd` without a `package.json` around it, where npm
/// itself reads one.
pub(super) fn npmrc_project_dir(cwd: &std::path::Path, json_output: bool) -> std::path::PathBuf {
    let home = lpm_common::npm_home_dir();
    let dir = lpm_registry::npmrc::project_npmrc_dir(cwd, home.as_deref())
        .unwrap_or_else(|| cwd.to_path_buf());
    if dir != cwd && !json_output {
        crate::install_ui::phase_untrusted(&format!(
            "Writing the .npmrc that installs read, at {}.",
            dir.display(),
        ));
    }
    dir
}

/// The manifest `lpm install <pkg>` creates in a folder without one.
const MINIMAL_PACKAGE_JSON: &str = "{\n  \"dependencies\": {}\n}\n";

/// Removes the manifest [`resolve_install_project_dir`] created in `dir`,
/// unless something changed it since, as another writer could have.
pub(super) fn remove_created_manifest(dir: &std::path::Path) {
    let path = dir.join("package.json");
    if std::fs::read_to_string(&path).is_ok_and(|text| text == MINIMAL_PACKAGE_JSON) {
        let _ = std::fs::remove_file(path);
    }
}

/// Resolve the directory that the install dispatcher should treat as
/// the project root for this invocation. Three outcomes:
///
/// 1. `cwd/package.json` exists → return `cwd`.
/// 2. An ancestor `package.json` exists → return that ancestor's
///    directory. Mirrors npm / pnpm / yarn / bun: running `lpm install`
///    or `lpm i <pkg>` from a project subdirectory walks up to the
///    manifest instead of failing.
/// 3. No manifest anywhere → if `adding_packages` (the `lpm i <pkg>`
///    surface), create a minimal `{ "dependencies": {} }` manifest in
///    `cwd` and return `cwd`. Otherwise return `cwd` unchanged and let
///    the bare-install path emit its existing "no package.json found"
///    error downstream.
///
/// `before_creating_manifest` runs with `cwd` before a missing manifest is
/// created there, and its error leaves `cwd` as it was. The flag says
/// whether this call created the manifest; the caller says so once it
/// keeps it.
pub(super) fn resolve_install_project_dir(
    cwd: &std::path::Path,
    adding_packages: bool,
    allow_swift_discovery: bool,
    json_output: bool,
    before_creating_manifest: impl FnOnce(&std::path::Path) -> Result<(), lpm_common::LpmError>,
) -> Result<(std::path::PathBuf, bool), lpm_common::LpmError> {
    if let Some((root, kind)) = crate::swift_manifest::project::find_nearest_project_root_below(
        cwd,
        None,
        true,
        allow_swift_discovery,
    ) {
        ensure_install_project_state_not_in_lpm_home(&root)?;
        if root != cwd && !json_output {
            if kind == crate::swift_manifest::project::NearestProjectKind::Swift {
                crate::install_ui::phase_untrusted(&format!(
                    "Using Swift project at {} (nearest ancestor manifest).",
                    root.display(),
                ));
            } else {
                crate::install_ui::phase_untrusted(&format!(
                    "No package.json in {}; using {} (nearest ancestor manifest).",
                    cwd.display(),
                    root.display(),
                ));
            }
        }
        return Ok((root, false));
    }
    ensure_install_project_state_not_in_lpm_home(cwd)?;
    if !adding_packages {
        return Ok((cwd.to_path_buf(), false));
    }
    before_creating_manifest(cwd)?;
    // Defer creating package.json until ecosystem routing confirms JS packages
    // are being installed, except when pnpm-workspace.yaml marks a JS workspace.
    if !cwd.join("pnpm-workspace.yaml").is_file() {
        return Ok((cwd.to_path_buf(), false));
    }
    let pkg_json_path = cwd.join("package.json");
    let created = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&pkg_json_path)
    {
        Ok(mut f) => {
            use std::io::Write;
            f.write_all(MINIMAL_PACKAGE_JSON.as_bytes())
                .map_err(lpm_common::LpmError::Io)?;
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
        Err(e) => return Err(lpm_common::LpmError::Io(e)),
    };
    Ok((cwd.to_path_buf(), created))
}

/// Whether the trailing "update available" banner should be suppressed
/// for this invocation.
///
/// The banner is suppressed for every `lpm self-update` invocation,
/// regardless of outcome:
///
/// - Failure (cooldown, rate limit, transport error): the user already
///   saw the failure message; "run lpm self-update" sends them back
///   into the same loop they're trying to escape.
/// - Success: the running process is still the old version (the new
///   binary lives on disk but doesn't replace this PID), and the
///   on-disk cache now has the just-upgraded version stamped. The
///   banner predicate (`cache.latest > current`) therefore fires —
///   so the user would see `Updated to 0.38.0` immediately followed
///   by `Update available: 0.37.0 → 0.38.0 — run lpm self-update`.
///   That contradicts itself.
///
/// Suppression is per-invocation; the on-disk cache is unchanged, so
/// any other command still surfaces the banner on the next run.
pub(super) fn should_suppress_update_banner(is_self_update_command: bool) -> bool {
    is_self_update_command
}

pub(super) fn command_allows_background_update(command: &Commands) -> bool {
    match command {
        Commands::Install(args) => !args.offline,
        Commands::Ci(args) => !args.offline,
        Commands::Outdated(args) => !args.offline,
        Commands::Run(_)
        | Commands::RunFile(_)
        | Commands::Exec(_)
        | Commands::Why(_)
        | Commands::Graph(_)
        | Commands::Doctor(_)
        | Commands::Sessions(_)
        | Commands::InternalSessionTunnel(_)
        | Commands::InternalProfileSnapshot(_)
        | Commands::Cron(_)
        | Commands::InternalCronTick(_)
        | Commands::InternalCronRun(_) => false,
        _ => true,
    }
}

/// Whether `command` will write `lpm.lock` when allowed to proceed, so foreign
/// `packageManager` warnings can advise `lpm migrate --force` instead of `lpm migrate`.
///
/// Exhaustive without a wildcard arm so new subcommands declare lockfile writes explicitly.
pub(super) fn command_will_write_lockfile(command: &Commands) -> bool {
    match command {
        Commands::Install(args) => !args.global && !args.frozen_lockfile,
        Commands::Add(args) => !args.dry_run,
        Commands::Uninstall(args) => !args.global,
        Commands::Upgrade(args) => !args.dry_run,
        Commands::Dedupe(args) => !args.check && !args.dry_run,
        Commands::Tidy(args) => args.fix,
        Commands::Audit(args) => {
            (args.fix && !args.dry_run)
                || matches!(
                    args.action,
                    Some(commands::audit::AuditCmd::Fix { dry_run: false, .. })
                )
        }
        Commands::Remove(_)
        | Commands::ApproveScripts(_)
        | Commands::Ci(_)
        | Commands::Fetch(_)
        | Commands::Resolve(_)
        | Commands::Outdated(_)
        | Commands::Query(_)
        | Commands::Graph(_)
        | Commands::Why(_)
        | Commands::Sbom(_)
        | Commands::Licenses(_)
        | Commands::Trust(_)
        | Commands::Rebuild(_)
        | Commands::Patch(_)
        | Commands::PatchCommit(_)
        | Commands::PatchRemove(_)
        | Commands::Catalog(_)
        | Commands::Deploy(_)
        | Commands::Version(_)
        | Commands::Release(_)
        | Commands::Publish(_)
        | Commands::Run(_)
        | Commands::Exec(_)
        | Commands::RunFile(_)
        | Commands::Dev(_)
        | Commands::Test(_)
        | Commands::Verify(_)
        | Commands::Bench(_)
        | Commands::External(_)
        | Commands::Info(_)
        | Commands::Search(_)
        | Commands::Quality(_)
        | Commands::Whoami
        | Commands::Health
        | Commands::Download(_)
        | Commands::Unpublish(_)
        | Commands::Deprecate(_)
        | Commands::Undeprecate(_)
        | Commands::Stage(_)
        | Commands::VerifyNpm
        | Commands::Login(_)
        | Commands::Logout(_)
        | Commands::Setup(_)
        | Commands::TokenRotate(_)
        | Commands::Init(_)
        | Commands::Config(_)
        | Commands::Policy(_)
        | Commands::Security(_)
        | Commands::Firewall(_)
        | Commands::Cache(_)
        | Commands::Store(_)
        | Commands::Global(_)
        | Commands::Pool
        | Commands::Skills(_)
        | Commands::Doctor(_)
        | Commands::SwiftRegistry(_)
        | Commands::Mcp(_)
        | Commands::Use(_)
        | Commands::Env(_)
        | Commands::Dlx(_)
        | Commands::Create(_)
        | Commands::Filter(_)
        | Commands::Workspace(_)
        | Commands::Plugin(_)
        | Commands::Lint(_)
        | Commands::Fmt(_)
        | Commands::Check(_)
        | Commands::Bundle(_)
        | Commands::Pack(_)
        | Commands::Cert(_)
        | Commands::Ports(_)
        | Commands::Sessions(_)
        | Commands::Cron(_)
        | Commands::Hosts(_)
        | Commands::Proxy(_)
        | Commands::Tunnel(_)
        | Commands::Migrate(_)
        | Commands::Vault(_)
        | Commands::SelfUpdate(_)
        | Commands::InternalUpdateCheck
        | Commands::InternalHostsFile(_)
        | Commands::InternalProxyService(_)
        | Commands::InternalSecurityPolicy(_)
        | Commands::InternalCertStore(_)
        | Commands::InternalTsTransform(_)
        | Commands::InternalNestedPm(_)
        | Commands::InternalPackageSignals(_)
        | Commands::InternalSessionsMenu
        | Commands::InternalSessionTunnel(_)
        | Commands::InternalProfileSnapshot(_)
        | Commands::InternalCronTick(_)
        | Commands::InternalCronRun(_)
        | Commands::InternalVerifyRelease(_)
        | Commands::Completions(_)
        | Commands::Schema(_) => false,
    }
}

/// Explicit allow-list of project-scoped package-manager and script commands
/// subject to `packageManager` and `devEngines.packageManager` diagnostics.
///
/// Exhaustive without a wildcard arm so new subcommands must declare explicitly
/// whether they operate on a project's package manager.
pub(super) fn command_enforces_package_manager_check(command: &Commands) -> bool {
    match command {
        Commands::Install(args) => !args.global,
        Commands::Uninstall(args) => !args.global,
        Commands::ApproveScripts(args) => !args.global,
        Commands::Ci(_)
        | Commands::Upgrade(_)
        | Commands::Dedupe(_)
        | Commands::Add(_)
        | Commands::Remove(_)
        | Commands::Fetch(_)
        | Commands::Resolve(_)
        | Commands::Outdated(_)
        | Commands::Audit(_)
        | Commands::Tidy(_)
        | Commands::Query(_)
        | Commands::Graph(_)
        | Commands::Why(_)
        | Commands::Sbom(_)
        | Commands::Licenses(_)
        | Commands::Trust(_)
        | Commands::Rebuild(_)
        | Commands::Patch(_)
        | Commands::PatchCommit(_)
        | Commands::PatchRemove(_)
        | Commands::Catalog(_)
        | Commands::Deploy(_)
        | Commands::Version(_)
        | Commands::Release(_)
        | Commands::Publish(_)
        | Commands::Run(_)
        | Commands::Exec(_)
        | Commands::RunFile(_)
        | Commands::Dev(_)
        | Commands::Test(_)
        | Commands::Verify(_)
        | Commands::Bench(_)
        | Commands::External(_) => true,
        Commands::Info(_)
        | Commands::Search(_)
        | Commands::Quality(_)
        | Commands::Whoami
        | Commands::Health
        | Commands::Download(_)
        | Commands::Unpublish(_)
        | Commands::Deprecate(_)
        | Commands::Undeprecate(_)
        | Commands::Stage(_)
        | Commands::VerifyNpm
        | Commands::Login(_)
        | Commands::Logout(_)
        | Commands::Setup(_)
        | Commands::TokenRotate(_)
        | Commands::Init(_)
        | Commands::Config(_)
        | Commands::Policy(_)
        | Commands::Security(_)
        | Commands::Firewall(_)
        | Commands::Cache(_)
        | Commands::Store(_)
        | Commands::Global(_)
        | Commands::Pool
        | Commands::Skills(_)
        | Commands::Doctor(_)
        | Commands::SwiftRegistry(_)
        | Commands::Mcp(_)
        | Commands::Use(_)
        | Commands::Env(_)
        | Commands::Dlx(_)
        | Commands::Create(_)
        | Commands::Filter(_)
        | Commands::Workspace(_)
        | Commands::Plugin(_)
        | Commands::Lint(_)
        | Commands::Fmt(_)
        | Commands::Check(_)
        | Commands::Bundle(_)
        | Commands::Pack(_)
        | Commands::Cert(_)
        | Commands::Ports(_)
        | Commands::Sessions(_)
        | Commands::Cron(_)
        | Commands::Hosts(_)
        | Commands::Proxy(_)
        | Commands::Tunnel(_)
        | Commands::Migrate(_)
        | Commands::Vault(_)
        | Commands::SelfUpdate(_)
        | Commands::InternalUpdateCheck
        | Commands::InternalHostsFile(_)
        | Commands::InternalProxyService(_)
        | Commands::InternalSecurityPolicy(_)
        | Commands::InternalCertStore(_)
        | Commands::InternalTsTransform(_)
        | Commands::InternalNestedPm(_)
        | Commands::InternalPackageSignals(_)
        | Commands::InternalSessionsMenu
        | Commands::InternalSessionTunnel(_)
        | Commands::InternalProfileSnapshot(_)
        | Commands::InternalCronTick(_)
        | Commands::InternalCronRun(_)
        | Commands::InternalVerifyRelease(_)
        | Commands::Completions(_)
        | Commands::Schema(_) => false,
    }
}

/// spawn a detached child process to refresh the update cache.
///
/// The child re-execs the current binary with `internal-update-check`.
/// The parent never waits — the child is fully detached (setsid on Unix)
/// so it survives the parent's exit and terminal signals don't propagate.
///
/// Silent on all failure paths: if `current_exe()` fails, if spawn fails,
/// etc. — the update check simply doesn't happen this time. The 24h
/// staleness gate limits spawns to at most ~1/day.
pub(super) fn spawn_background_update_check() {
    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(_) => return,
    };

    let mut cmd = std::process::Command::new(exe);
    cmd.arg("internal-update-check");
    cmd.stdout(std::process::Stdio::null());
    cmd.stderr(std::process::Stdio::null());
    cmd.stdin(std::process::Stdio::null());

    // Detach from parent process group on Unix so terminal signals
    // (SIGINT, SIGHUP) don't propagate to the child.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: setsid() is async-signal-safe and has no preconditions
        // beyond being called in a child process (guaranteed by pre_exec).
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
    }

    let _ = cmd.spawn(); // fire-and-forget
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TunnelAuthMode {
    /// Local-only, public (`domains`), or unknown actions require no auth check before dispatch.
    None,
    /// Registry domain management (`claim`, `unclaim`, `release`, `list`, `ls`) always requires a stored login session.
    StoredSession,
    /// Relay connection (`start`) requires a stored session unless a loopback relay override is active.
    Relay,
}

pub(super) fn classify_tunnel_action(
    action: &str,
) -> Result<(&str, Option<u16>), lpm_common::LpmError> {
    let digits = action.strip_prefix('+').unwrap_or(action);
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        let port = action
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| {
                lpm_common::LpmError::Tunnel("port must be between 1 and 65535".to_string())
            })?;
        Ok(("start", Some(port)))
    } else {
        Ok((action, None))
    }
}

pub(super) fn tunnel_action_auth_mode(action: &str) -> TunnelAuthMode {
    match action {
        "start" | "" => TunnelAuthMode::Relay,
        "claim" | "unclaim" | "release" | "list" | "ls" => TunnelAuthMode::StoredSession,
        _ => TunnelAuthMode::None,
    }
}

pub(super) async fn resolve_tunnel_bearer(
    session: Option<&lpm_auth::SessionManager>,
    auth_mode: TunnelAuthMode,
    relay_url: Option<&str>,
) -> Result<Option<String>, lpm_common::LpmError> {
    if auth_mode == TunnelAuthMode::None {
        return Ok(None);
    }
    let Some(session) = session else {
        return Ok(None);
    };

    let auth_requirement = if auth_mode == TunnelAuthMode::Relay
        && relay_url.is_some_and(lpm_tunnel::client::relay_url_is_loopback)
    {
        lpm_auth::AuthRequirement::TokenRequired
    } else {
        lpm_auth::AuthRequirement::SessionRequired
    };

    session
        .bearer_string_for(auth_requirement)
        .await
        .map(Some)
        .map_err(|error| match error {
            lpm_common::LpmError::AuthRequired | lpm_common::LpmError::SessionExpired => {
                if auth_requirement == lpm_auth::AuthRequirement::TokenRequired {
                    lpm_common::LpmError::CredentialRequired(
                        "tunnel requires authentication. Run `lpm login` first.".into(),
                    )
                } else {
                    lpm_common::LpmError::CredentialRequired(
                        "tunnel requires a refresh-backed `lpm login` session. Run `lpm login` first.\n  \
                         `--token` / `LPM_TOKEN` / CI tokens are not accepted."
                            .into(),
                    )
                }
            }
            other => other,
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::args::{Cli, Commands};
    use crate::provenance_fetch::DriftIgnorePolicy;
    use crate::script_policy_config::ScriptPolicy;
    use clap::Parser;

    #[test]
    fn a_created_manifest_is_removed_only_while_it_is_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("package.json");
        std::fs::write(&path, MINIMAL_PACKAGE_JSON).unwrap();
        remove_created_manifest(dir.path());
        assert!(!path.exists());

        // Another writer's manifest stays.
        std::fs::write(&path, r#"{ "name": "theirs" }"#).unwrap();
        remove_created_manifest(dir.path());
        assert!(path.exists());
    }

    fn parse(args: &[&str]) -> Commands {
        Cli::try_parse_from(args)
            .unwrap()
            .command
            .expect("test parse missing subcommand")
    }

    fn argv(args: &[&str]) -> Vec<std::ffi::OsString> {
        args.iter().map(std::ffi::OsString::from).collect()
    }

    #[test]
    fn only_the_exact_menu_invocation_takes_the_sessions_menu_fast_path() {
        assert!(argv_fast_internal_sessions_menu(argv(&[
            "lpm",
            "internal-sessions-menu"
        ])));
        for args in [
            &["lpm", "sessions"][..],
            &["lpm", "internal-sessions-menu", "--extra"],
            &["lpx", "internal-sessions-menu"],
            &["lpm", "run", "internal-sessions-menu"],
            &["lpm"],
        ] {
            assert!(!argv_fast_internal_sessions_menu(argv(args)), "{args:?}");
        }
    }

    #[test]
    fn the_sessions_menu_entry_point_parses_and_stays_out_of_help() {
        assert!(matches!(
            parse(&["lpm", "internal-sessions-menu"]),
            Commands::InternalSessionsMenu
        ));
        use clap::CommandFactory as _;
        let help = Cli::command().render_long_help().to_string();
        assert!(!help.contains("internal-sessions-menu"), "{help}");
        assert!(help.contains("sessions"), "{help}");
    }

    #[test]
    fn the_signals_helper_reports_usage_errors_as_json_wherever_its_name_is() {
        for args in [
            &["lpm", "internal-package-signals", "--ecosystem", "go"][..],
            &["lpm", "--color", "never", "internal-package-signals"],
            &["lpm", "--verbose", "internal-package-signals", "--bogus"],
        ] {
            assert!(argv_runs_json_only_helper(&argv(args)), "{args:?}");
        }
        for args in [
            &["lpm", "run", "internal-package-signals"][..],
            &["lpm", "--registry", "internal-package-signals", "install"],
            &["lpm", "audit", "--", "internal-package-signals"],
        ] {
            assert!(!argv_runs_json_only_helper(&argv(args)), "{args:?}");
        }
    }

    #[test]
    fn the_help_hint_names_only_a_real_subcommand_and_never_an_options_value() {
        for (args, hint) in [
            (
                &["lpm", "--otp", "123456", "publish"][..],
                Some("Run `lpm publish --help` for command usage."),
            ),
            (
                &[
                    "lpm",
                    "--login-registry",
                    "deploy:s3cret@registry.example.test/npm",
                ],
                None,
            ),
            (&["lpm", "--otp=123456", "654321"], None),
            (&["lpm", "my-script", "install"], None),
            (
                &["lpm", "--color", "never", "install", "--linker", "symlink"],
                Some("Run `lpm install --help` for command usage."),
            ),
        ] {
            assert_eq!(
                clap_help_hint_from_argv(&argv(args)).as_deref(),
                hint,
                "{args:?}"
            );
        }
    }

    /// Banner suppression: every `lpm self-update` invocation
    /// suppresses the trailing banner; everything else lets it through.
    ///
    /// Failure case: re-emitting "run lpm self-update" right after the
    /// command itself failed loops the user.
    ///
    /// Success case: the running PID is still the old binary while the
    /// on-disk cache has been stamped with the just-upgraded `latest`,
    /// so the banner predicate fires and produces the contradictory
    /// `Updated to X` + `Update available: <old> → X` pair.
    ///
    /// Other commands must NOT suppress: a transient failure on
    /// `lpm install` would otherwise swallow the user's "you're behind
    /// on releases" signal.
    #[test]
    fn should_suppress_update_banner_only_on_self_update() {
        assert!(
            should_suppress_update_banner(true),
            "self-update → suppress (covers both failure-loop and success-contradiction)"
        );
        assert!(
            !should_suppress_update_banner(false),
            "any other command → show banner"
        );
    }

    #[test]
    fn doctor_never_starts_background_update_requests() {
        for args in [
            vec!["lpm", "doctor"],
            vec!["lpm", "doctor", "list"],
            vec!["lpm", "doctor", "sandbox-setup"],
            vec!["lpm", "doctor", "--all"],
        ] {
            let cli = Cli::try_parse_from(&args).unwrap();
            assert!(
                !command_allows_background_update(cli.command.as_ref().unwrap()),
                "{args:?}"
            );
        }
    }

    #[test]
    fn offline_commands_never_allow_background_update_requests() {
        for args in [
            vec!["lpm", "install", "--offline"],
            vec!["lpm", "i", "--offline"],
            vec!["lpm", "install", "--offline", "--json"],
            vec!["lpm", "ci", "--offline"],
            vec!["lpm", "outdated", "--offline"],
            vec!["lpm", "outdated", "--offline", "--json"],
        ] {
            let cli = Cli::try_parse_from(&args).unwrap();
            assert!(
                !command_allows_background_update(cli.command.as_ref().unwrap()),
                "{args:?}"
            );
        }
        for args in [
            vec!["lpm", "install"],
            vec!["lpm", "ci"],
            vec!["lpm", "outdated"],
            vec!["lpm", "store", "path"],
        ] {
            let cli = Cli::try_parse_from(&args).unwrap();
            assert!(
                command_allows_background_update(cli.command.as_ref().unwrap()),
                "{args:?}"
            );
        }
    }

    #[test]
    fn top_level_version_flags_are_handled_before_clap() {
        for (fast, expected_json) in [
            (&["lpm", "--version"][..], false),
            (&["lpm", "-V"][..], false),
            (&["lpm", "-v"][..], false),
            (&["lpm", "--color=never", "-V"][..], false),
            (&["lpm", "-v", "--color", "always"][..], false),
            (&["lpm", "--color", "auto", "--version"][..], false),
            (&["lpm", "--version", "--json"][..], true),
            (&["lpm", "--json", "--version"][..], true),
            (&["lpm", "--verbose", "--version"][..], false),
            (&["lpm", "--insecure", "--version"][..], false),
            (
                &["lpm", "--registry", "https://registry.example", "--version"][..],
                false,
            ),
            (&["lpm", "-V", "--json"][..], true),
            (&["lpx", "--version"][..], false),
            (&["lpx", "-V"][..], false),
            (&["lpx", "-v"][..], false),
        ] {
            assert_eq!(
                argv_requests_top_level_version(fast.iter().copied()),
                Some(TopLevelVersionRequest {
                    json: expected_json
                }),
                "expected fast version path for {fast:?}"
            );
        }
        for slow in [
            &["lpm", "info", "react"][..],
            &["lpm", "info", "react", "--version", "1.0.0"][..],
            &["lpm", "-V", "--self-update-probe-executable", "/bin/lpm"][..],
            &["lpm", "-V", "--color=invalid"][..],
            &["lpm", "-V", "-v"][..],
            &["lpm", "--version", "--json", "--json"][..],
            &["lpm", "--version", "--verbose", "--verbose"][..],
            &["lpm", "--version", "--registry="][..],
            &["lpm", "--version", "--token="][..],
            &["lpm", "--registry", "--verbose", "--version"][..],
            &["lpm", "--token", "--json", "--version"][..],
            &["lpx", "cowsay", "--version"][..],
        ] {
            assert_eq!(
                argv_requests_top_level_version(slow.iter().copied()),
                None,
                "expected clap path for {slow:?}"
            );
        }
    }

    #[test]
    fn internal_ts_transform_and_nested_pm_fast_lanes_match_strict_invocations() {
        assert_eq!(
            argv_fast_internal_ts_transform(["lpm", "internal-ts-transform"]),
            Some(false)
        );
        assert_eq!(
            argv_fast_internal_ts_transform(["lpm", "internal-ts-transform", "--persistent"]),
            Some(true)
        );
        assert_eq!(
            argv_fast_internal_ts_transform(["lpm", "internal-ts-transform", "--help"]),
            None
        );
        assert_eq!(
            argv_fast_internal_ts_transform(["lpx", "internal-ts-transform"]),
            None
        );

        assert_eq!(
            argv_fast_internal_nested_pm(["lpm", "internal-nested-pm", "npm"]),
            Some(("npm".to_owned(), Vec::new()))
        );
        assert_eq!(
            argv_fast_internal_nested_pm([
                "lpm",
                "internal-nested-pm",
                "pnpm",
                "--",
                "install",
                "--frozen-lockfile",
            ]),
            Some((
                "pnpm".to_owned(),
                vec![
                    std::ffi::OsString::from("install"),
                    std::ffi::OsString::from("--frozen-lockfile"),
                ],
            ))
        );
        assert_eq!(
            argv_fast_internal_nested_pm(["lpm", "internal-nested-pm", "--help"]),
            None
        );
        assert_eq!(
            argv_fast_internal_nested_pm(["lpm", "internal-nested-pm", "npm", "install"]),
            None
        );
        assert_eq!(
            argv_fast_internal_nested_pm(["lpx", "internal-nested-pm", "npm"]),
            None
        );
    }

    #[test]
    fn args_for_cli_parse_maps_lpx_executable_to_dlx_command() {
        let args = args_for_cli_parse(
            ["lpx", "cowsay", "--version"]
                .into_iter()
                .map(std::ffi::OsString::from),
        );
        let cli = Cli::try_parse_from(args).unwrap();
        let Some(Commands::Dlx(args)) = cli.command else {
            panic!("lpx executable alias must parse as the dlx command");
        };

        assert_eq!(args.package, "cowsay");
        assert_eq!(args.args, vec!["--version"]);
    }

    #[test]
    fn args_for_cli_parse_moves_leading_recursive_flag_to_install() {
        for raw in [
            &["lpm", "-r", "install"][..],
            &["lpm", "--recursive", "i"][..],
            &["lpm", "--json", "-r", "install"][..],
        ] {
            let args = args_for_cli_parse(raw.iter().map(std::ffi::OsString::from));
            let cli = Cli::try_parse_from(args).expect("leading recursive flag should parse");
            let Some(Commands::Install(args)) = cli.command else {
                panic!("leading recursive flag should select install for {raw:?}");
            };
            assert!(args.recursive, "recursive flag should be set for {raw:?}");
        }
    }

    #[test]
    fn args_for_cli_parse_maps_naked_source_file_to_hidden_run_file_command() {
        let args = args_for_cli_parse(
            ["lpm", "scripts/seed.ts", "--", "--flag"]
                .into_iter()
                .map(std::ffi::OsString::from),
        );
        let cli = Cli::try_parse_from(args).unwrap();
        let Some(Commands::RunFile(args)) = cli.command else {
            panic!("naked source file must parse as hidden run-file command");
        };

        assert_eq!(args.file, "scripts/seed.ts");
        assert_eq!(args.args, vec!["--flag"]);
    }

    #[test]
    fn args_for_cli_parse_maps_leading_run_file_flags_to_hidden_run_file_command() {
        let args = args_for_cli_parse(
            ["lpm", "--watch", "--env", "staging", "scripts/seed.ts"]
                .into_iter()
                .map(std::ffi::OsString::from),
        );
        let cli = Cli::try_parse_from(args).unwrap();
        let Some(Commands::RunFile(args)) = cli.command else {
            panic!("leading source-file flags must parse as hidden run-file command");
        };

        assert_eq!(args.file, "scripts/seed.ts");
        assert_eq!(args.env.as_deref(), Some("staging"));
        assert!(args.watch);
    }

    #[test]
    fn args_for_cli_parse_maps_trailing_run_file_flags_to_hidden_run_file_command() {
        let args = args_for_cli_parse(
            ["lpm", "scripts/seed.ts", "--env", "staging", "--plain-node"]
                .into_iter()
                .map(std::ffi::OsString::from),
        );
        let cli = Cli::try_parse_from(args).unwrap();
        let Some(Commands::RunFile(args)) = cli.command else {
            panic!("trailing source-file flags must parse as hidden run-file command");
        };

        assert_eq!(args.file, "scripts/seed.ts");
        assert_eq!(args.env.as_deref(), Some("staging"));
        assert!(args.plain_node);
    }

    #[test]
    fn args_for_cli_parse_leaves_script_shortcuts_as_external_commands() {
        let args = args_for_cli_parse(
            ["lpm", "storybook"]
                .into_iter()
                .map(std::ffi::OsString::from),
        );
        let cli = Cli::try_parse_from(args).unwrap();
        let Some(Commands::External(args)) = cli.command else {
            panic!("bare script shortcut must stay an external command");
        };

        assert_eq!(args, vec!["storybook"]);
    }

    #[test]
    fn args_for_cli_parse_does_not_rewrite_explicit_run_command() {
        let args = args_for_cli_parse(
            ["lpm", "run", "scripts/seed.ts"]
                .into_iter()
                .map(std::ffi::OsString::from),
        );
        let cli = Cli::try_parse_from(args).unwrap();
        let Some(Commands::Run(args)) = cli.command else {
            panic!("explicit run command must stay a script invocation");
        };

        assert_eq!(args.scripts, vec!["scripts/seed.ts"]);
    }

    #[test]
    fn args_for_cli_parse_leaves_lpm_invocations_unchanged() {
        let args = args_for_cli_parse(
            ["lpm", "dlx", "cowsay"]
                .into_iter()
                .map(std::ffi::OsString::from),
        );
        assert_eq!(
            args,
            vec![
                std::ffi::OsString::from("lpm"),
                std::ffi::OsString::from("dlx"),
                std::ffi::OsString::from("cowsay"),
            ],
        );
    }

    #[test]
    fn print_version_with_notice_does_not_panic() {
        // Smoke test: the version printer works even when no cache
        // file exists (the notice helper returns None silently).
        // We can't easily assert on stdout from a unit test without
        // a writer abstraction, but the smoke test catches obvious
        // breakage.
        print_version_with_notice();
    }

    #[test]
    fn self_update_probe_rejects_an_executable_that_cannot_be_canonicalized() {
        let missing = tempfile::tempdir().unwrap().path().join("missing-lpm");

        assert!(canonicalize_self_update_probe_executable(missing).is_err());
    }

    #[test]
    fn predicate_true_for_install_global() {
        let cmd = parse(&["lpm", "install", "-g", "eslint"]);
        assert!(command_needs_global_state(&cmd));
    }

    #[test]
    fn predicate_false_for_install_without_global() {
        let cmd = parse(&["lpm", "install", "eslint"]);
        assert!(!command_needs_global_state(&cmd));
    }

    #[test]
    fn predicate_true_for_uninstall_global() {
        let cmd = parse(&["lpm", "uninstall", "-g", "eslint"]);
        assert!(command_needs_global_state(&cmd));
    }

    #[test]
    fn predicate_false_for_uninstall_without_global() {
        let cmd = parse(&["lpm", "uninstall", "eslint"]);
        assert!(!command_needs_global_state(&cmd));
    }

    #[test]
    fn predicate_true_for_every_global_subcommand() {
        for args in [
            &["lpm", "global", "list"][..],
            &["lpm", "global", "bin"][..],
            &["lpm", "global", "path", "eslint"][..],
        ] {
            assert!(
                command_needs_global_state(&parse(args)),
                "expected true for {args:?}"
            );
        }
    }

    #[test]
    fn predicate_true_for_store_verify_and_cache_prune() {
        // `store verify` reads per-package state from the manifest;
        // Applying prune retries deferred global-install cleanup.
        // Both commands need the manifest settled before they run.
        assert!(command_needs_global_state(&parse(&[
            "lpm", "store", "verify"
        ])));
        assert!(!command_needs_global_state(&parse(&[
            "lpm", "cache", "prune"
        ])));
        assert!(command_needs_global_state(&parse(&[
            "lpm", "cache", "prune", "--apply"
        ])));
        assert!(!command_needs_global_state(&parse(&[
            "lpm",
            "internal-profile-snapshot"
        ])));
        assert!(command_needs_global_state(&parse(&[
            "lpm",
            "internal-profile-snapshot",
            "--prune-store"
        ])));
    }

    #[test]
    fn predicate_false_for_store_clean_and_path() {
        // Destructive `store clean` doesn't read the global manifest;
        // `store path` is read-only print. Neither needs recovery.
        assert!(!command_needs_global_state(&parse(&[
            "lpm", "store", "clean"
        ])));
        assert!(!command_needs_global_state(&parse(&[
            "lpm", "store", "path"
        ])));
    }

    #[test]
    fn predicate_true_for_every_cache_clean_form() {
        // Any `cache clean` invocation can touch the shared dlx dir
        // because the bare form cleans all four subcategories, so all
        // forms gate on recovery.
        assert!(command_needs_global_state(&parse(&[
            "lpm", "cache", "clean"
        ])));
        assert!(command_needs_global_state(&parse(&[
            "lpm", "cache", "clean", "dlx"
        ])));
        assert!(command_needs_global_state(&parse(&[
            "lpm", "cache", "clean", "metadata"
        ])));
        assert!(command_needs_global_state(&parse(&[
            "lpm", "cache", "clean", "tasks"
        ])));
        // Read-only `cache path` does not.
        assert!(!command_needs_global_state(&parse(&[
            "lpm", "cache", "path"
        ])));
    }

    #[test]
    fn predicate_false_for_doctor() {
        assert!(!command_needs_global_state(&parse(&["lpm", "doctor"])));
        assert!(!command_needs_global_state(&parse(&[
            "lpm", "doctor", "--all"
        ])));
        assert!(!command_needs_global_state(&parse(&[
            "lpm", "doctor", "list"
        ])));
    }

    #[test]
    fn predicate_false_for_help_and_pure_project_commands() {
        // Plain `lpm install` / `lpm run build` / `lpm version` should
        // never trigger recovery — common-case startup must stay zero
        // overhead.
        assert!(!command_needs_global_state(&parse(&["lpm", "install"])));
        assert!(!command_needs_global_state(&parse(&[
            "lpm", "run", "build"
        ])));
    }

    #[test]
    fn install_prod_and_omit_flags_parse() {
        let cli = Cli::try_parse_from(["lpm", "install", "--prod"]).unwrap();
        match cli.command.expect("test parse missing subcommand") {
            Commands::Install(args) => {
                assert!(args.omit.is_empty());
                assert!(args.prod);
                let policy = install_omit_policy_from_cli(&args.omit, args.prod);
                assert!(policy.dev);
                assert!(!policy.optional);
            }
            _ => panic!("expected Install command"),
        }

        let cli = Cli::try_parse_from(["lpm", "install", "--omit=dev,optional", "--omit", "dev"])
            .unwrap();
        match cli.command.expect("test parse missing subcommand") {
            Commands::Install(args) => {
                assert!(!args.prod);
                let policy = install_omit_policy_from_cli(&args.omit, args.prod);
                assert!(policy.dev);
                assert!(policy.optional);
            }
            _ => panic!("expected Install command"),
        }

        let cli = Cli::try_parse_from(["lpm", "install", "--production"]).unwrap();
        match cli.command.expect("test parse missing subcommand") {
            Commands::Install(args) => {
                assert!(args.prod);
            }
            _ => panic!("expected Install command"),
        }
    }

    #[test]
    fn build_install_global_overrides_threads_allow_new_and_auto_build_bools() {
        let o = build_install_global_overrides(
            true,
            true,
            None,
            false,
            false,
            None,
            vec![],
            false,
            vec![],
            false,
        )
        .unwrap();
        assert!(
            o.allow_new,
            "allow_new must reach the bundle so the cooldown gate is bypassed"
        );
        assert!(
            o.auto_build,
            "auto_build must reach the bundle so triage greens auto-execute"
        );

        let o = build_install_global_overrides(
            false,
            false,
            None,
            false,
            false,
            None,
            vec![],
            false,
            vec![],
            false,
        )
        .unwrap();
        assert!(!o.allow_new);
        assert!(!o.auto_build);
    }

    #[test]
    fn build_install_global_overrides_parses_min_release_age_duration() {
        let o = build_install_global_overrides(
            false,
            false,
            None,
            false,
            false,
            Some("72h"),
            vec![],
            false,
            vec![],
            false,
        )
        .unwrap();
        assert_eq!(
            o.min_release_age_override,
            Some(72 * 3600),
            "72h must parse to 259_200 seconds and reach the bundle"
        );

        let o = build_install_global_overrides(
            false,
            false,
            None,
            false,
            false,
            Some("0"),
            vec![],
            false,
            vec![],
            false,
        )
        .unwrap();
        assert_eq!(
            o.min_release_age_override,
            Some(0),
            "explicit zero must reach the bundle (disables cooldown for this invocation)"
        );

        // No override → None reaches the bundle (fallback to chain default).
        let o = build_install_global_overrides(
            false,
            false,
            None,
            false,
            false,
            None,
            vec![],
            false,
            vec![],
            false,
        )
        .unwrap();
        assert!(o.min_release_age_override.is_none());
    }

    #[test]
    fn build_install_global_overrides_rejects_garbage_min_release_age() {
        let err = build_install_global_overrides(
            false,
            false,
            None,
            false,
            false,
            Some("garbage"),
            vec![],
            false,
            vec![],
            false,
        )
        .unwrap_err();
        // Don't pin the exact wording (owned by release_age_config),
        // but the parser MUST surface an error rather than silently
        // dropping the override.
        assert!(
            err.to_string().contains("garbage"),
            "garbage min-release-age must surface a parser error: {err}"
        );
    }

    #[test]
    fn build_install_global_overrides_parses_min_release_age_exclude() {
        let o = build_install_global_overrides_with_excludes(
            false,
            false,
            None,
            false,
            false,
            None,
            vec!["react".to_string(), "@scope/pkg".to_string()],
            vec![],
            false,
            vec![],
            false,
        )
        .unwrap();
        assert_eq!(
            o.min_release_age_exclude,
            vec!["react".to_string(), "@scope/pkg".to_string()]
        );

        let o = build_install_global_overrides_with_excludes(
            false,
            false,
            None,
            false,
            false,
            None,
            vec!["@scope/*".to_string()],
            vec![],
            false,
            vec![],
            false,
        )
        .unwrap();
        assert_eq!(o.min_release_age_exclude, vec!["@scope/*".to_string()]);
    }

    #[test]
    fn build_install_global_overrides_canonicalizes_drift_ignore_policy() {
        // Per-package list → IgnoreNames.
        let o = build_install_global_overrides(
            false,
            false,
            None,
            false,
            false,
            None,
            vec!["axios".to_string(), "lodash".to_string()],
            false,
            vec![],
            false,
        )
        .unwrap();
        match o.drift_ignore_policy {
            DriftIgnorePolicy::IgnoreNames(set) => {
                assert!(set.contains("axios") && set.contains("lodash"));
            }
            other => panic!("expected IgnoreNames, got {other:?}"),
        }

        // -all wins over per-package list.
        let o = build_install_global_overrides(
            false,
            false,
            None,
            false,
            false,
            None,
            vec!["axios".to_string()],
            true,
            vec![],
            false,
        )
        .unwrap();
        assert!(matches!(
            o.drift_ignore_policy,
            DriftIgnorePolicy::IgnoreAll
        ));

        // Empty + false → EnforceAll.
        let o = build_install_global_overrides(
            false,
            false,
            None,
            false,
            false,
            None,
            vec![],
            false,
            vec![],
            false,
        )
        .unwrap();
        assert!(matches!(
            o.drift_ignore_policy,
            DriftIgnorePolicy::EnforceAll
        ));
    }

    #[test]
    fn build_install_global_overrides_resolves_script_policy_aliases() {
        // --policy=allow → resolved Allow.
        let o = build_install_global_overrides(
            false,
            false,
            Some("allow"),
            false,
            false,
            None,
            vec![],
            false,
            vec![],
            false,
        )
        .unwrap();
        assert_eq!(o.script_policy_override, Some(ScriptPolicy::Allow));

        // --yolo → Allow.
        let o = build_install_global_overrides(
            false,
            false,
            None,
            true,
            false,
            None,
            vec![],
            false,
            vec![],
            false,
        )
        .unwrap();
        assert_eq!(o.script_policy_override, Some(ScriptPolicy::Allow));

        // --triage → Triage.
        let o = build_install_global_overrides(
            false,
            false,
            None,
            false,
            true,
            None,
            vec![],
            false,
            vec![],
            false,
        )
        .unwrap();
        assert_eq!(o.script_policy_override, Some(ScriptPolicy::Triage));

        // --policy=deny → Deny (explicit; not ambient default).
        let o = build_install_global_overrides(
            false,
            false,
            Some("deny"),
            false,
            false,
            None,
            vec![],
            false,
            vec![],
            false,
        )
        .unwrap();
        assert_eq!(o.script_policy_override, Some(ScriptPolicy::Deny));

        // No flag → resolves to the default (Deny) via the resolver.
        // Use a scoped HOME so the developer's ~/.lpm/config.toml
        // doesn't leak into the test (the resolver consults the
        // user-config tier).
        let _env = crate::test_env::ScopedEnv::set([(
            "HOME",
            std::ffi::OsString::from(std::env::temp_dir().to_str().unwrap()),
        )]);
        let o = build_install_global_overrides(
            false,
            false,
            None,
            false,
            false,
            None,
            vec![],
            false,
            vec![],
            false,
        )
        .unwrap();
        // The resolver returns the default — Some(Deny). We forward
        // it as `Some` so the inner pipeline's resolver doesn't
        // double-resolve.
        assert!(o.script_policy_override.is_some());
    }

    #[test]
    fn build_install_global_overrides_rejects_unknown_policy_value() {
        let err = build_install_global_overrides(
            false,
            false,
            Some("yolo"), // Not a canonical --policy value (the alias is `--yolo`, not `--policy=yolo`).
            false,
            false,
            None,
            vec![],
            false,
            vec![],
            false,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("yolo"),
            "unknown policy value must surface a parser error: {err}"
        );
    }

    #[test]
    fn build_install_global_overrides_canonicalizes_verify_policy() {
        use crate::provenance_fetch::SkipPolicy;

        // Per-package list → `SkipPolicy::Names`.
        let o = build_install_global_overrides(
            false,
            false,
            None,
            false,
            false,
            None,
            vec![],
            false,
            vec!["axios".to_string(), "lodash".to_string()],
            false,
        )
        .unwrap();
        match o.verify_policy.skip {
            SkipPolicy::Names(set) => {
                assert!(set.contains("axios") && set.contains("lodash"));
            }
            other => panic!("expected SkipPolicy::Names, got {other:?}"),
        }

        // Blanket flag wins over per-package list (mirrors
        // DriftIgnorePolicy semantics).
        let o = build_install_global_overrides(
            false,
            false,
            None,
            false,
            false,
            None,
            vec![],
            false,
            vec!["axios".to_string()],
            true,
        )
        .unwrap();
        assert!(matches!(o.verify_policy.skip, SkipPolicy::All));

        // Empty + false → `SkipPolicy::None`.
        let o = build_install_global_overrides(
            false,
            false,
            None,
            false,
            false,
            None,
            vec![],
            false,
            vec![],
            false,
        )
        .unwrap();
        assert!(matches!(o.verify_policy.skip, SkipPolicy::None));
    }

    #[test]
    fn tunnel_actions_classify_auth_modes() {
        for action in ["inspect", "replay", "log", "logs", "domains", "bogus"] {
            assert_eq!(
                tunnel_action_auth_mode(action),
                TunnelAuthMode::None,
                "expected {action} to require no pre-dispatch session"
            );
        }
        for action in ["claim", "unclaim", "release", "list", "ls"] {
            assert_eq!(
                tunnel_action_auth_mode(action),
                TunnelAuthMode::StoredSession,
                "expected {action} to require a stored login session"
            );
        }
        for action in ["start", ""] {
            assert_eq!(
                tunnel_action_auth_mode(action),
                TunnelAuthMode::Relay,
                "expected {action:?} to use relay auth mode"
            );
        }

        assert_eq!(classify_tunnel_action("80").unwrap(), ("start", Some(80)));
        assert_eq!(classify_tunnel_action("+80").unwrap(), ("start", Some(80)));
        assert_eq!(
            classify_tunnel_action("domains").unwrap(),
            ("domains", None)
        );
        assert_eq!(classify_tunnel_action("+").unwrap(), ("+", None));
        for bad in ["0", "+0", "70000", "+70000"] {
            assert!(
                classify_tunnel_action(bad).is_err(),
                "out-of-range port {bad} must fail before auth"
            );
        }
    }

    #[tokio::test]
    async fn tunnel_bearer_accepts_env_token_for_loopback_relay() {
        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("HOME", home.path().as_os_str().to_owned()),
            ("LPM_HOME", home.path().join(".lpm").into_os_string()),
            ("LPM_TOKEN", "loopback-smoke-token".into()),
            ("LPM_FORCE_FILE_AUTH", "1".into()),
        ]);
        let session = lpm_auth::SessionManager::new("http://127.0.0.1:4873", None);

        let bearer = resolve_tunnel_bearer(
            Some(&session),
            TunnelAuthMode::Relay,
            Some("ws://127.0.0.1:54321/connect?port=3000"),
        )
        .await
        .expect("loopback relay should accept an env token");

        assert_eq!(bearer.as_deref(), Some("loopback-smoke-token"));
    }

    #[tokio::test]
    async fn loopback_relay_does_not_relax_domain_management_login() {
        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("HOME", home.path().as_os_str().to_owned()),
            ("LPM_HOME", home.path().join(".lpm").into_os_string()),
            ("LPM_TOKEN", "loopback-smoke-token".into()),
            ("LPM_FORCE_FILE_AUTH", "1".into()),
        ]);
        let session = lpm_auth::SessionManager::new("http://127.0.0.1:4873", None);

        let err = resolve_tunnel_bearer(
            Some(&session),
            TunnelAuthMode::StoredSession,
            Some("ws://127.0.0.1:54321/connect?port=3000"),
        )
        .await
        .expect_err("domain management must still require a stored login session");

        assert_eq!(err.error_code(), "auth_required");
        assert!(
            err.to_string()
                .contains("requires a refresh-backed `lpm login` session"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn tunnel_bearer_rejects_env_token_for_non_loopback_relay() {
        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("HOME", home.path().as_os_str().to_owned()),
            ("LPM_HOME", home.path().join(".lpm").into_os_string()),
            ("LPM_TOKEN", "production-token".into()),
            ("LPM_FORCE_FILE_AUTH", "1".into()),
        ]);
        let session = lpm_auth::SessionManager::new("https://registry.lpm.dev", None);

        let err = resolve_tunnel_bearer(
            Some(&session),
            TunnelAuthMode::Relay,
            Some("wss://relay.lpm.fyi/connect"),
        )
        .await
        .expect_err("production relay should still require a stored session");

        assert!(
            err.to_string()
                .contains("requires a refresh-backed `lpm login` session"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn signed_out_tunnel_bearer_returns_auth_required_without_network_hint() {
        use miette::Diagnostic as _;

        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("HOME", home.path().as_os_str().to_owned()),
            ("LPM_HOME", home.path().join(".lpm").into_os_string()),
            ("LPM_FORCE_FILE_AUTH", "1".into()),
        ]);
        let session = lpm_auth::SessionManager::new("https://registry.lpm.dev", None);

        let err = resolve_tunnel_bearer(
            Some(&session),
            TunnelAuthMode::Relay,
            Some("wss://relay.lpm.fyi/connect"),
        )
        .await
        .expect_err("signed-out tunnel must fail");

        assert_eq!(
            err.error_code(),
            "auth_required",
            "signed-out tunnel must report auth_required, not generic tunnel: {err}"
        );
        let help = err.help().map(|h| h.to_string()).unwrap_or_default();
        assert!(
            !help.contains("Check your network connection"),
            "signed-out tunnel must not blame the network: {help}"
        );
    }

    #[test]
    fn a_package_command_finds_no_manifest_above_the_home_directory() {
        let parent = tempfile::tempdir().unwrap();
        std::fs::write(
            parent.path().join("package.json"),
            r#"{"name":"parent","version":"1.0.0"}"#,
        )
        .unwrap();
        // The home directory inside a project, as a container with a root
        // `package.json` and `HOME=/root` lays one out.
        let home = parent.path().join("home");
        let work = home.join("work");
        let package = home.join("package/src");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::create_dir_all(&package).unwrap();
        std::fs::write(
            home.join("package/package.json"),
            r#"{"name":"package","version":"1.0.0"}"#,
        )
        .unwrap();

        assert_eq!(package_root_below(&work, Some(&home), true), work);
        assert_eq!(
            package_root_below(&package, Some(&home), true),
            home.join("package")
        );
    }

    #[test]
    fn internal_session_tunnel_parses_flags_and_stays_hidden_from_help() {
        use clap::{CommandFactory, Parser};

        let parsed = super::super::args::Cli::try_parse_from([
            "lpm",
            "internal-session-tunnel",
            "--session-id",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--generation",
            "7",
            "--public",
        ])
        .expect("internal-session-tunnel should parse valid flags");

        match parsed.command {
            Some(Commands::InternalSessionTunnel(args)) => {
                assert_eq!(args.session_id, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
                assert_eq!(args.generation, 7);
                assert!(args.public);
            }
            _ => panic!("expected InternalSessionTunnel command"),
        }

        let help = super::super::args::Cli::command()
            .render_long_help()
            .to_string();
        assert!(
            !help.contains("internal-session-tunnel"),
            "hidden internal subcommand must not appear in top-level --help"
        );
    }

    #[test]
    fn child_command_args_preserve_flags_without_global_interception() {
        use clap::Parser;

        let parse = |raw: &[&str]| {
            let argv = args_for_cli_parse(raw.iter().map(std::ffi::OsString::from));
            super::super::args::Cli::try_parse_from(argv).expect("args should parse")
        };

        let exec_cli = parse(&["lpm", "exec", "tsc", "-v", "--json"]);
        assert!(!exec_cli.version_flag);
        assert!(!exec_cli.json);
        match exec_cli.command {
            Some(Commands::Exec(args)) => {
                assert_eq!(args.command, "tsc");
                assert_eq!(args.args, vec!["-v", "--json"]);
            }
            _ => panic!("expected Exec command"),
        }

        let exec_trailing_lpm =
            parse(&["lpm", "exec", "scoped-tool", "--env=release", "--scrub-env"]);
        match exec_trailing_lpm.command {
            Some(Commands::Exec(args)) => {
                assert_eq!(args.command, "scoped-tool");
                assert_eq!(args.env.as_deref(), Some("release"));
                assert!(args.scrub_env);
                assert!(args.args.is_empty());
            }
            _ => panic!("expected Exec command"),
        }

        let file_help = parse(&["lpm", "script.ts", "--help"]);
        match file_help.command {
            Some(Commands::RunFile(args)) => {
                assert_eq!(args.file, "script.ts");
                assert_eq!(args.args, vec!["--help"]);
            }
            _ => panic!("expected RunFile command"),
        }

        let file_cli = parse(&["lpm", "script.ts", "-v", "--json"]);
        assert!(!file_cli.version_flag);
        assert!(!file_cli.json);
        match file_cli.command {
            Some(Commands::RunFile(args)) => {
                assert_eq!(args.file, "script.ts");
                assert_eq!(args.args, vec!["-v", "--json"]);
            }
            _ => panic!("expected RunFile command"),
        }

        let test_cli = parse(&["lpm", "test", "--filter", "app", "-v", "--verbose"]);
        assert!(!test_cli.version_flag);
        match test_cli.command {
            Some(Commands::Test(args)) => {
                assert_eq!(args.filter, vec!["app"]);
                assert_eq!(args.args, vec!["-v", "--verbose"]);
            }
            _ => panic!("expected Test command"),
        }

        let test_json_cli = parse(&["lpm", "test", "--json"]);
        assert!(test_json_cli.json);
        match test_json_cli.command {
            Some(Commands::Test(args)) => assert!(args.args.is_empty()),
            _ => panic!("expected Test command"),
        }
    }

    #[test]
    fn bundle_hoists_lpm_flags_without_breaking_rolldown_flags_or_missing_values() {
        use clap::Parser;

        let parse = |raw: &[&str]| {
            let argv = args_for_cli_parse(raw.iter().map(std::ffi::OsString::from));
            super::super::args::Cli::try_parse_from(argv).expect("args should parse")
        };

        let out_dir_cli = parse(&[
            "lpm",
            "bundle",
            "src/a.js",
            "--out-dir",
            "out",
            "--",
            "--out-dir",
            "passthrough",
        ]);
        match out_dir_cli.command {
            Some(Commands::Bundle(args)) => {
                assert_eq!(args.out_dir.as_deref(), Some("out"));
                assert_eq!(
                    args.args,
                    vec!["src/a.js", "--", "--out-dir", "passthrough"]
                );
            }
            _ => panic!("expected Bundle command"),
        }

        let rolldown_passthrough = parse(&[
            "lpm",
            "bundle",
            "src/a.js",
            "--sourcemap",
            "inline",
            "--format",
            "umd",
            "-v",
        ]);
        assert!(!rolldown_passthrough.version_flag);
        match rolldown_passthrough.command {
            Some(Commands::Bundle(args)) => {
                assert!(!args.sourcemap);
                assert_eq!(
                    args.args,
                    vec!["src/a.js", "--sourcemap", "inline", "--format", "umd", "-v"]
                );
            }
            _ => panic!("expected Bundle command"),
        }

        let missing_val = parse(&["lpm", "bundle", "src/a.js", "--out-dir"]);
        match missing_val.command {
            Some(Commands::Bundle(args)) => {
                assert!(
                    args.out_dir.is_none(),
                    "trailing --out-dir without a value must not swallow src/a.js"
                );
                assert_eq!(args.args, vec!["src/a.js", "--out-dir"]);
            }
            _ => panic!("expected Bundle command"),
        }

        let boundary = parse(&["lpm", "bundle", "src/a.js", "--out-dir", "--", "--json"]);
        assert!(
            !boundary.json,
            "--out-dir before -- must not swallow -- and hoist --json past --"
        );
        match boundary.command {
            Some(Commands::Bundle(args)) => {
                assert!(args.out_dir.is_none());
                assert_eq!(args.args, vec!["src/a.js", "--out-dir", "--", "--json"]);
            }
            _ => panic!("expected Bundle command"),
        }

        let leading_dash_after_sep = parse(&["lpm", "bundle", "--", "-entry.ts"]);
        match leading_dash_after_sep.command {
            Some(Commands::Bundle(args)) => {
                assert_eq!(args.args, vec!["-entry.ts"]);
            }
            _ => panic!("expected Bundle command"),
        }

        let trailing_after_sep = parse(&["lpm", "bundle", "--", "-entry.ts", "--json"]);
        assert!(
            !trailing_after_sep.json,
            "`--json` after `--` must stay forwarded rather than turning on LPM JSON mode"
        );
        match trailing_after_sep.command {
            Some(Commands::Bundle(args)) => {
                assert_eq!(args.args, vec!["-entry.ts", "--json"]);
            }
            _ => panic!("expected Bundle command"),
        }

        let short_flag_attached_paths = [
            &["lpm", "bundle", "--", "-c./rolldown.config.mjs"][..],
            &["lpm", "bundle", "--", "-o./dist/out.js"][..],
        ];
        for raw in short_flag_attached_paths {
            let parsed = parse(raw);
            match parsed.command {
                Some(Commands::Bundle(args)) => {
                    assert_eq!(args.args, vec![raw[3]]);
                }
                _ => panic!("expected Bundle command for {raw:?}"),
            }
        }

        for raw in [
            &["lpm", "check", "--", "-p./tsconfig.json"][..],
            &["lpm", "check", "--", "-c.oxlintrc.json"][..],
        ] {
            let parsed = parse(raw);
            match parsed.command {
                Some(Commands::Check(args)) => {
                    assert_eq!(args.args, vec![raw[3]]);
                }
                _ => panic!("expected Check command for {raw:?}"),
            }
        }

        for raw in [
            &["lpm", "bundle", "--entry", "-entry.ts"][..],
            &["lpm", "bundle", "--entry=-entry.ts"][..],
        ] {
            let parsed = parse(raw);
            match parsed.command {
                Some(Commands::Bundle(args)) => {
                    assert_eq!(args.entry.as_deref(), Some("-entry.ts"));
                }
                _ => panic!("expected Bundle command for {raw:?}"),
            }
        }

        for raw in [
            &["lpm", "bundle", "--entry", "--json"][..],
            &["lpm", "bundle", "--entry", "--minify"][..],
        ] {
            let argv = args_for_cli_parse(raw.iter().map(std::ffi::OsString::from));
            let err = match super::super::args::Cli::try_parse_from(argv) {
                Ok(_) => panic!("option-like `--*` value for --entry must be rejected: {raw:?}"),
                Err(err) => err,
            };
            assert_eq!(err.exit_code(), 2, "{raw:?}: {err}");
        }

        let passthrough_flags =
            parse(&["lpm", "bundle", "src/index.ts", "--", "--external", "react"]);
        match passthrough_flags.command {
            Some(Commands::Bundle(args)) => {
                assert_eq!(args.args, vec!["src/index.ts", "--", "--external", "react"]);
            }
            _ => panic!("expected Bundle command"),
        }
    }

    #[test]
    fn run_forwards_unknown_flags_after_single_script_while_keeping_known_lpm_flags() {
        use clap::Parser;

        let parse = |raw: &[&str]| {
            let argv = args_for_cli_parse(raw.iter().map(std::ffi::OsString::from));
            super::super::args::Cli::try_parse_from(argv).expect("args should parse")
        };

        let qwik = parse(&["lpm", "run", "build.types", "--pretty"]);
        match qwik.command {
            Some(Commands::Run(args)) => {
                assert_eq!(args.scripts, vec!["build.types"]);
                assert_eq!(args.args, vec!["--pretty"]);
            }
            _ => panic!("expected Run command"),
        }

        let mixed = parse(&[
            "lpm",
            "run",
            "build",
            "--env",
            "production",
            "--no-cache",
            "--pretty",
            "--env",
            "script-env",
        ]);
        match mixed.command {
            Some(Commands::Run(args)) => {
                assert_eq!(args.scripts, vec!["build"]);
                assert_eq!(args.env.as_deref(), Some("production"));
                assert!(args.no_cache);
                assert_eq!(args.args, vec!["--pretty", "--env", "script-env"]);
            }
            _ => panic!("expected Run command"),
        }
    }

    #[test]
    fn run_keeps_unknown_flags_before_script_as_usage_errors() {
        use clap::Parser;

        let argv = args_for_cli_parse(
            ["lpm", "run", "--pretty", "build"]
                .into_iter()
                .map(std::ffi::OsString::from),
        );
        let err = super::super::args::Cli::try_parse_from(argv)
            .err()
            .expect("unknown flag before script must remain a usage error");
        assert_eq!(err.exit_code(), 2);
    }

    #[test]
    fn run_multiple_scripts_still_require_double_dash_for_extra_flags() {
        use clap::Parser;

        let argv = args_for_cli_parse(
            ["lpm", "run", "lint", "test", "--pretty"]
                .into_iter()
                .map(std::ffi::OsString::from),
        );
        assert!(
            super::super::args::Cli::try_parse_from(argv).is_err(),
            "multiple script names must still require explicit -- before script flags"
        );
    }

    #[test]
    fn bench_keeps_scrub_env_as_lpm_flag_instead_of_forwarding_to_runner() {
        use clap::Parser;

        let argv = args_for_cli_parse(
            ["lpm", "bench", "--scrub-env", "--all"]
                .into_iter()
                .map(std::ffi::OsString::from),
        );
        let cli = super::super::args::Cli::try_parse_from(argv).expect("bench args should parse");
        match cli.command {
            Some(Commands::Bench(args)) => {
                assert!(args.scrub_env, "--scrub-env must be parsed by lpm bench");
                assert!(args.all, "--all after --scrub-env must stay an lpm flag");
                assert!(args.args.is_empty(), "flags must not leak to bench runner");
            }
            _ => panic!("expected Bench command"),
        }
    }

    #[test]
    fn run_recognizes_global_version_flags_before_first_unknown_flag() {
        use clap::Parser;

        let parse = |raw: &[&str]| {
            let argv = args_for_cli_parse(raw.iter().map(std::ffi::OsString::from));
            super::super::args::Cli::try_parse_from(argv).expect("args should parse")
        };

        for raw in [
            &["lpm", "run", "-v", "build"][..],
            &["lpm", "run", "-V", "build"][..],
            &["lpm", "run", "build", "-v"][..],
            &["lpm", "run", "build", "-V"][..],
        ] {
            let parsed = parse(raw);
            assert!(parsed.version_flag, "{raw:?} must set global version_flag");
            match parsed.command {
                Some(Commands::Run(args)) => {
                    assert_eq!(args.scripts, vec!["build"]);
                    assert!(args.args.is_empty());
                }
                _ => panic!("expected Run command for {raw:?}"),
            }
        }

        let after_unknown = parse(&["lpm", "run", "build", "--pretty", "-v", "-V"]);
        assert!(!after_unknown.version_flag);
        match after_unknown.command {
            Some(Commands::Run(args)) => {
                assert_eq!(args.scripts, vec!["build"]);
                assert_eq!(args.args, vec!["--pretty", "-v", "-V"]);
            }
            _ => panic!("expected Run command"),
        }

        let after_sep = parse(&["lpm", "run", "build", "--", "-v", "-V"]);
        assert!(!after_sep.version_flag);
        match after_sep.command {
            Some(Commands::Run(args)) => {
                assert_eq!(args.scripts, vec!["build"]);
                assert_eq!(args.args, vec!["-v", "-V"]);
            }
            _ => panic!("expected Run command"),
        }
    }

    #[test]
    fn check_hoists_lpm_flags_and_supports_incremental_with_all_or_passthrough() {
        use clap::Parser;

        let parse = |raw: &[&str]| {
            let argv = args_for_cli_parse(raw.iter().map(std::ffi::OsString::from));
            super::super::args::Cli::try_parse_from(argv).expect("args should parse")
        };

        let parsed_all = parse(&["lpm", "check", "-i", "--all"]);
        match parsed_all.command {
            Some(Commands::Check(args)) => {
                assert!(args.incremental);
                assert!(args.all);
                assert!(args.args.is_empty());
            }
            _ => panic!("expected Check command"),
        }

        let parsed_passthrough = parse(&["lpm", "check", "-i", "--", "-p", "tsconfig.app.json"]);
        match parsed_passthrough.command {
            Some(Commands::Check(args)) => {
                assert!(args.incremental);
                assert!(!args.all);
                assert_eq!(args.args, vec!["-p", "tsconfig.app.json"]);
            }
            _ => panic!("expected Check command"),
        }

        let parsed_trailing_all = parse(&["lpm", "check", "src/index.ts", "--all", "-i"]);
        match parsed_trailing_all.command {
            Some(Commands::Check(args)) => {
                assert!(args.incremental);
                assert!(args.all);
                assert_eq!(args.args, vec!["src/index.ts"]);
            }
            _ => panic!("expected Check command"),
        }
    }

    #[test]
    fn nested_subcommand_help_hint_points_to_deepest_subcommand() {
        let args: Vec<std::ffi::OsString> = [
            "lpm",
            "security",
            "protect",
            "enable",
            "--firewall",
            "invalid",
        ]
        .into_iter()
        .map(std::ffi::OsString::from)
        .collect();
        assert_eq!(
            clap_help_hint_from_argv(&args).as_deref(),
            Some("Run `lpm security protect enable --help` for command usage.")
        );

        let bypass_args: Vec<std::ffi::OsString> =
            ["lpm", "firewall", "bypass", "add", "--ttl", "bad"]
                .into_iter()
                .map(std::ffi::OsString::from)
                .collect();
        assert_eq!(
            clap_help_hint_from_argv(&bypass_args).as_deref(),
            Some("Run `lpm firewall bypass add --help` for command usage.")
        );
    }

    #[test]
    fn fast_top_level_help_matches_clap_rendered_help_byte_for_byte() {
        use clap::CommandFactory as _;

        let clap_short = super::super::args::Cli::command().render_help().to_string();
        let clap_long = super::super::args::Cli::command()
            .render_long_help()
            .to_string();

        assert_eq!(
            render_top_level_help(TopLevelHelpKind::Bare, "lpm"),
            clap_short
        );
        assert_eq!(
            render_top_level_help(TopLevelHelpKind::Short, "lpm"),
            clap_short
        );
        assert_eq!(
            render_top_level_help(TopLevelHelpKind::Long, "lpm"),
            clap_long
        );

        let custom_short = super::super::args::Cli::command()
            .try_get_matches_from(["/usr/local/bin/lpm-rs", "-h"])
            .unwrap_err()
            .to_string();
        let custom_long = super::super::args::Cli::command()
            .try_get_matches_from(["/usr/local/bin/lpm-rs", "--help"])
            .unwrap_err()
            .to_string();
        assert_eq!(
            render_top_level_help(TopLevelHelpKind::Short, "lpm-rs"),
            custom_short
        );
        assert_eq!(
            render_top_level_help(TopLevelHelpKind::Long, "lpm-rs"),
            custom_long
        );
    }

    #[test]
    fn argv_requests_top_level_help_matches_only_bare_and_top_level_help_flags() {
        assert_eq!(
            argv_requests_top_level_help(["lpm"]),
            Some(TopLevelHelpRequest {
                kind: TopLevelHelpKind::Bare,
                bin_name: "lpm".to_owned(),
            })
        );
        assert_eq!(
            argv_requests_top_level_help(["/tmp/lpm-rs", "-h"]),
            Some(TopLevelHelpRequest {
                kind: TopLevelHelpKind::Short,
                bin_name: "lpm-rs".to_owned(),
            })
        );
        assert_eq!(
            argv_requests_top_level_help(["/tmp/lpm-rs", "--help"]),
            Some(TopLevelHelpRequest {
                kind: TopLevelHelpKind::Long,
                bin_name: "lpm-rs".to_owned(),
            })
        );
        assert_eq!(argv_requests_top_level_help(["lpx"]), None);
        assert_eq!(argv_requests_top_level_help(["lpx", "--help"]), None);
        assert_eq!(
            argv_requests_top_level_help(["lpm", "install", "--help"]),
            None
        );
        assert_eq!(
            argv_requests_top_level_help(["lpm", "--json", "--help"]),
            None
        );
        assert_eq!(argv_requests_top_level_help(["lpm", "--json"]), None);
    }

    #[test]
    fn top_level_help_fast_path_matches_anstyle_query_ansi_precedence() {
        use std::ffi::OsStr;

        // Interactive terminal with capable TERM enables ANSI; piped stdout disables it.
        assert!(top_level_help_uses_ansi_for(
            None,
            None,
            None,
            Some(OsStr::new("xterm-256color")),
            None,
            true
        ));
        assert!(!top_level_help_uses_ansi_for(
            None,
            None,
            None,
            Some(OsStr::new("xterm-256color")),
            None,
            false
        ));

        // NO_COLOR overrides CLICOLOR_FORCE (even non-empty).
        assert!(!top_level_help_uses_ansi_for(
            Some(OsStr::new("1")),
            Some(OsStr::new("1")),
            None,
            Some(OsStr::new("xterm-256color")),
            None,
            true
        ));
        assert!(!top_level_help_uses_ansi_for(
            Some(OsStr::new("1")),
            Some(OsStr::new("0")),
            None,
            None,
            None,
            false
        ));

        // anstyle-query treats any non-empty CLICOLOR_FORCE (including "0") as true,
        // overriding CLICOLOR=0, TERM=dumb, and piped stdout; empty string is false.
        assert!(top_level_help_uses_ansi_for(
            None,
            Some(OsStr::new("1")),
            Some(OsStr::new("0")),
            Some(OsStr::new("dumb")),
            None,
            false
        ));
        assert!(top_level_help_uses_ansi_for(
            None,
            Some(OsStr::new("0")),
            None,
            None,
            None,
            false
        ));
        assert!(top_level_help_uses_ansi_for(
            None,
            Some(OsStr::new("0")),
            Some(OsStr::new("0")),
            Some(OsStr::new("dumb")),
            None,
            false
        ));
        assert!(!top_level_help_uses_ansi_for(
            None,
            Some(OsStr::new("")),
            None,
            None,
            None,
            false
        ));

        // CLICOLOR=0 disables ANSI even on a TTY with CI=1 and xterm.
        assert!(!top_level_help_uses_ansi_for(
            None,
            None,
            Some(OsStr::new("0")),
            Some(OsStr::new("xterm-256color")),
            Some(OsStr::new("1")),
            true
        ));

        // TERM=dumb disables ANSI alone, but anstream enables ANSI on a TTY when
        // CI is set or CLICOLOR is non-zero (still disabled when piped).
        assert!(!top_level_help_uses_ansi_for(
            None,
            None,
            None,
            Some(OsStr::new("dumb")),
            None,
            true
        ));
        assert!(top_level_help_uses_ansi_for(
            None,
            None,
            None,
            Some(OsStr::new("dumb")),
            Some(OsStr::new("1")),
            true
        ));
        assert!(!top_level_help_uses_ansi_for(
            None,
            None,
            None,
            Some(OsStr::new("dumb")),
            Some(OsStr::new("1")),
            false
        ));
        assert!(top_level_help_uses_ansi_for(
            None,
            None,
            Some(OsStr::new("1")),
            Some(OsStr::new("dumb")),
            None,
            true
        ));
        assert!(!top_level_help_uses_ansi_for(
            None,
            None,
            Some(OsStr::new("1")),
            Some(OsStr::new("dumb")),
            None,
            false
        ));

        // On Unix, unset TERM does not support color unless CI or CLICOLOR=1 is set.
        #[cfg(not(windows))]
        {
            assert!(!top_level_help_uses_ansi_for(
                None, None, None, None, None, true
            ));
            assert!(top_level_help_uses_ansi_for(
                None,
                None,
                None,
                None,
                Some(OsStr::new("1")),
                true
            ));
            assert!(top_level_help_uses_ansi_for(
                None,
                None,
                Some(OsStr::new("1")),
                None,
                None,
                true
            ));
        }
    }
}
