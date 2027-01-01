//! Package.json script execution with PATH injection, .env loading, and pre/post hooks.
//!
//! The main entry point is `run_script()`, which:
//! 1. Reads scripts from package.json (via lpm-workspace)
//! 2. Loads `.env` files (with optional mode from `--env` flag or `lpm.json` mapping)
//! 3. Checks for and runs pre-hooks
//! 4. Injects `node_modules/.bin` into PATH + `.env` vars into environment
//! 5. Runs the script via shell
//! 6. Checks for and runs post-hooks

pub(crate) mod environment;
use environment::print_env_context;
pub(crate) use environment::resolve_and_load_env_with_schema_validation;
pub use environment::{
    ProjectMaskingFailClosedKind, ProjectMaskingState, ScriptChildEnv,
    ScriptEnvPrevalidationTarget, load_project_mask_patterns, load_script_child_env_with_config,
    load_script_child_env_with_config_opts, load_script_env, load_script_env_with_config,
    resolve_script_env_for_prevalidation,
};

use crate::bin_path;
use crate::bin_path::ManagedRuntimeHint;
use crate::dotenv;
use crate::hooks;
use crate::lpm_json;
use crate::npm_context::NpmScriptContext;
use crate::shell::{self, ShellCommand};
use lpm_common::LpmError;
use lpm_workspace::read_package_json;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Global flag to skip env schema validation (set by `--no-env-check`).
static SKIP_ENV_VALIDATION: AtomicBool = AtomicBool::new(false);
static SKIP_VERIFY_DEPS: AtomicBool = AtomicBool::new(false);

pub(crate) const LPM_SCRIPT_CHILD_ENV: &str = "LPM_SCRIPT_CHILD";
pub const LPM_VERIFY_ACTIVE_ENV: &str = "LPM_VERIFY_ACTIVE";
pub const LPM_DEPS_VERIFIED_ENV: &str = "LPM_DEPS_VERIFIED";
pub const LPM_PM_POLICY_WARNED_ENV: &str = "LPM_PM_POLICY_WARNED";
pub const LPM_INTERNAL_NESTED_PM_TRANSLATED_ENV: &str = "LPM_INTERNAL_NESTED_PM_TRANSLATED";
pub const PNPM_VERIFY_DEPS_BEFORE_RUN_ENV: &str = "pnpm_config_verify_deps_before_run";

static VERIFY_ACTIVE_ROOT: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
static VERIFIED_DEPS_MARKER: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
static PM_WARNED_MARKER: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

pub fn set_verify_active_root(root: Option<String>) {
    if let Ok(mut guard) = VERIFY_ACTIVE_ROOT.lock() {
        *guard = root;
    }
}

pub(crate) fn is_verify_active() -> bool {
    VERIFY_ACTIVE_ROOT
        .lock()
        .ok()
        .is_some_and(|guard| guard.is_some())
        || std::env::var_os(LPM_VERIFY_ACTIVE_ENV).is_some_and(|value| !value.is_empty())
}

pub fn verify_active_matches_root(root_dir: &Path) -> bool {
    let Some(raw) = std::env::var_os(LPM_VERIFY_ACTIVE_ENV) else {
        return false;
    };
    let value = raw.to_string_lossy();
    if value.is_empty() {
        return false;
    }
    if value == "1" {
        return true;
    }
    let current = root_dir
        .canonicalize()
        .unwrap_or_else(|_| root_dir.to_path_buf());
    let active = PathBuf::from(value.as_ref());
    let active = active.canonicalize().unwrap_or(active);
    active == current
}

pub fn set_pm_warned_marker(marker: String) {
    if let Ok(mut guard) = PM_WARNED_MARKER.lock() {
        *guard = Some(marker);
    }
}

pub fn clear_pm_warned_marker() {
    if let Ok(mut guard) = PM_WARNED_MARKER.lock() {
        *guard = None;
    }
}

pub fn pm_warned_marker() -> Option<String> {
    PM_WARNED_MARKER.lock().ok().and_then(|guard| guard.clone())
}

pub fn set_verified_deps_marker(marker: String) {
    if let Ok(mut guard) = VERIFIED_DEPS_MARKER.lock() {
        *guard = Some(marker);
    }
}

pub fn clear_verified_deps_marker() {
    if let Ok(mut guard) = VERIFIED_DEPS_MARKER.lock() {
        *guard = None;
    }
}

pub fn verified_deps_marker() -> Option<String> {
    VERIFIED_DEPS_MARKER
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
}

/// Set the global flag to skip env schema validation.
///
/// Called by the CLI layer when `--no-env-check` is passed.
pub fn set_skip_env_validation(skip: bool) {
    SKIP_ENV_VALIDATION.store(skip, Ordering::Relaxed);
}

pub(crate) fn should_skip_env_validation() -> bool {
    SKIP_ENV_VALIDATION.load(Ordering::Relaxed)
}

/// Set the global flag recording `--no-verify-deps` for passive session capture.
pub fn set_skip_verify_deps(skip: bool) {
    SKIP_VERIFY_DEPS.store(skip, Ordering::Relaxed);
}

pub(crate) fn should_skip_verify_deps() -> bool {
    SKIP_VERIFY_DEPS.load(Ordering::Relaxed)
}

pub fn is_hidden_script_name(name: &str) -> bool {
    name.starts_with('.')
}

pub fn hidden_script_direct_invocation_allowed() -> bool {
    std::env::var_os(LPM_SCRIPT_CHILD_ENV).is_some()
}

fn process_env_has_key(name: &str) -> bool {
    std::env::var_os(name).is_some()
}

fn disable_pnpm_verify_deps_if_unset_with_outer(
    env_vars: &mut dotenv::ChildEnv,
    outer_env_has_key: bool,
) {
    if dotenv::env_map_get(env_vars.vars(), PNPM_VERIFY_DEPS_BEFORE_RUN_ENV).is_some()
        || outer_env_has_key
    {
        return;
    }
    env_vars.insert_runtime(
        PNPM_VERIFY_DEPS_BEFORE_RUN_ENV.to_string(),
        "false".to_string(),
    );
}

/// Prevent pnpm 11+'s default `verifyDepsBeforeRun` check from overwriting
/// LPM's `node_modules` when a package script invokes `pnpm`, while still
/// honoring any explicit user override in the project env or outer shell.
pub(crate) fn disable_pnpm_verify_deps_if_unset(env_vars: &mut dotenv::ChildEnv) {
    disable_pnpm_verify_deps_if_unset_with_outer(
        env_vars,
        process_env_has_key(PNPM_VERIFY_DEPS_BEFORE_RUN_ENV),
    );
}

fn mark_verified_deps_env(env_vars: &mut dotenv::ChildEnv) {
    if let Some(marker) = verified_deps_marker() {
        env_vars.insert_runtime(LPM_DEPS_VERIFIED_ENV.to_string(), marker);
    }
    if let Some(marker) = pm_warned_marker() {
        env_vars.insert_runtime(LPM_PM_POLICY_WARNED_ENV.to_string(), marker);
    }
    disable_pnpm_verify_deps_if_unset(env_vars);
}

fn mark_script_child_env(env_vars: &mut dotenv::ChildEnv) {
    env_vars.insert_runtime(LPM_SCRIPT_CHILD_ENV.to_string(), "1".to_string());
    if let Ok(guard) = VERIFY_ACTIVE_ROOT.lock()
        && let Some(root) = guard.as_ref()
    {
        env_vars.insert_runtime(LPM_VERIFY_ACTIVE_ENV.to_string(), root.clone());
    }
    if let Some(active_run_ids) = crate::override_marker::current_child_active_run_ids() {
        env_vars.insert_runtime(
            crate::override_marker::ACTIVE_TASK_RUN_IDS_ENV.to_string(),
            active_run_ids,
        );
    }
    mark_verified_deps_env(env_vars);
}

/// Resolve hidden-fallback `NODE_PATH` once per script run (bounded to
/// `boundary` or the owning workspace/project root) and scope it on the
/// current thread so `pre<script>`, `<script>`, and `post<script>` reuse it
/// losslessly (preserving non-UTF-8 `OsString` entries) without re-walking the
/// filesystem or leaking outer LPM-injected hidden fallback entries.
fn scope_hidden_node_path_for_child_env(
    project_dir: &Path,
    boundary: Option<&Path>,
    env_vars: &dotenv::ChildEnv,
) -> shell::ScopedResolvedNodePath {
    let preserve_inherited = !lpm_common::child_env::inherited_env_is_stripped_with_policy(
        "NODE_PATH",
        shell::active_child_env_policy(),
    );
    let remove_envs = env_vars.removed_env_keys();
    let resolved = bin_path::resolve_child_node_path_for_command(
        project_dir,
        boundary,
        &remove_envs,
        preserve_inherited,
    );
    shell::scope_resolved_node_path(resolved)
}

/// Append `arg` to `command` in single quotes, so `sh -c` takes it as data.
fn push_posix_quoted_arg(command: &mut String, arg: &str) {
    command.push('\'');
    for character in arg.chars() {
        if character == '\'' {
            command.push_str("'\\''");
        } else {
            command.push(character);
        }
    }
    command.push('\'');
}

/// What gets the arguments appended to a script run through cmd.exe: the
/// command that starts the script's last command, such as `jest` in
/// `tsc && jest` — not the script's first word.
#[cfg(any(test, windows))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WindowsArgumentReceiver {
    /// A program, which gets the arguments as cmd.exe read them once.
    Program,
    /// A batch file, such as a `node_modules\.bin` shim, whose `%*` has
    /// cmd.exe read them a second time.
    BatchFile,
    /// A command named by a variable or after a redirection, in a group, or
    /// one reached through a pipe or after an `if` or `for` that follows
    /// one, which have cmd.exe read the arguments again a number of times
    /// that depends on what runs, so no escaping is right for all of them.
    Unknown,
    /// No command: the script ends in an operator, a redirection or an
    /// escape, so the arguments would make a command of their own or name a
    /// redirection's file; or its last command is an `if` or a `for`, where
    /// they could be the command, the condition or the `else` branch, or a
    /// nested cmd.exe, `call` or `start`, which read them again as part of
    /// a command line of their own, or closes a block with `)`, after which
    /// they could be an `else` branch; or a variable it uses holds something
    /// that could make any of those so once cmd.exe expands it; or one of
    /// those is so where a pipe's cmd.exe reads the line again.
    Nothing,
}

#[cfg(any(test, windows))]
fn windows_shell_quote_arg(
    arg: &str,
    receiver: WindowsArgumentReceiver,
) -> Result<String, LpmError> {
    if arg
        .bytes()
        .any(|byte| matches!(byte, b'\0' | b'\r' | b'\n'))
    {
        return Err(LpmError::Script(
            "runtime arguments containing line breaks cannot be passed safely through cmd.exe"
                .to_string(),
        ));
    }
    if receiver == WindowsArgumentReceiver::Nothing {
        return Err(LpmError::Script(format!(
            "cannot pass {arg:?} to this script: it ends in an operator, a redirection or an \
             escape; its last command is an `if`, a `for`, a nested cmd.exe, `call`, `start` or \
             a variable that could be one, or closes a block with `)`; a variable it uses holds \
             a quote, an operator, a \
             redirection or a parenthesis; or a pipe's cmd.exe would find one of those reading \
             it again. On Windows its arguments could then make a command of their own or name \
             a file"
        )));
    }
    // Words cmd.exe gives no meaning to arrive intact however often it
    // reads them, so they need no quoting whatever receives them.
    if !arg.is_empty()
        && arg.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'-' | b'_' | b'.' | b'/' | b':' | b'\\' | b'@' | b'+' | b'='
                )
        })
    {
        return Ok(arg.to_string());
    }
    if receiver == WindowsArgumentReceiver::Unknown {
        return Err(LpmError::Script(format!(
            "cannot pass {arg:?} to this script safely: on Windows, arguments go to the script's \
             last command, and here cmd.exe would read them again on the way (through a pipe, \
             an `if` or `for` after one, parentheses, a variable, a redirection or a `/` right \
             after the command's name). Only arguments made of letters, digits and -_./:\\@+= \
             can be passed to it."
        )));
    }

    let mut quoted = String::with_capacity(arg.len().saturating_mul(2).saturating_add(2));
    quoted.push('"');
    let mut backslashes = 0usize;
    for character in arg.chars() {
        if character == '\\' {
            backslashes += 1;
            continue;
        }
        if character == '"' {
            for _ in 0..backslashes.saturating_mul(2).saturating_add(1) {
                quoted.push('\\');
            }
            quoted.push('"');
        } else {
            for _ in 0..backslashes {
                quoted.push('\\');
            }
            quoted.push(character);
        }
        backslashes = 0;
    }
    for _ in 0..backslashes.saturating_mul(2) {
        quoted.push('\\');
    }
    quoted.push('"');

    let escaped = windows_escape_cmd_metacharacters(&quoted);
    if receiver == WindowsArgumentReceiver::BatchFile {
        Ok(windows_escape_cmd_metacharacters(&escaped))
    } else {
        Ok(escaped)
    }
}

#[cfg(any(test, windows))]
fn windows_escape_cmd_metacharacters(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len().saturating_mul(2));
    for character in value.chars() {
        if matches!(
            character,
            '(' | ')'
                | '['
                | ']'
                | '%'
                | '!'
                | '^'
                | '"'
                | '`'
                | '<'
                | '>'
                | '&'
                | '|'
                | ';'
                | ','
                | ' '
                | '*'
                | '?'
        ) {
            escaped.push('^');
        }
        escaped.push(character);
    }
    escaped
}

/// The `PATHEXT` cmd.exe uses when none is set.
#[cfg(windows)]
const WINDOWS_DEFAULT_PATHEXT: &str = ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC";

/// Makes cmd.exe leave the current directory out of its search for a
/// command named without a path.
#[cfg(windows)]
const NO_CURRENT_DIRECTORY_SEARCH_ENV: &str = "NoDefaultCurrentDirectoryInExePath";

/// The receiver as the script's cmd.exe finds it: with `envs`, the
/// project's environment, over the one LPM inherited, as the script gets
/// them, since a project's `.env` can set `PATHEXT` or
/// `NoDefaultCurrentDirectoryInExePath` too.
#[cfg(windows)]
fn windows_argument_receiver(
    script_cmd: &str,
    project_dir: &Path,
    path: &str,
    envs: &HashMap<String, String>,
) -> WindowsArgumentReceiver {
    let project_value = |name: &str| {
        let name = lpm_env::EnvName::new(name);
        envs.iter()
            .find(|(key, _)| lpm_env::EnvName::new(key) == name)
            .map(|(_, value)| value.clone())
    };
    // cmd.exe expands `%NAME%` before it reads the commands on the line.
    let variable = |name: &str| {
        if name.is_empty() || name.contains('\0') {
            None
        } else if name.contains('=') {
            // Only cmd.exe's hidden variables have one, at the start.
            windows_dynamic_variable(name, script_cmd, project_dir)
        } else if windows_same_variable_name(name, "PATH") {
            Some(path.to_owned())
        } else {
            project_value(name)
                .or_else(|| {
                    std::env::var_os(name).map(|value| value.to_string_lossy().into_owned())
                })
                .or_else(|| windows_dynamic_variable(name, script_cmd, project_dir))
        }
    };
    if windows_expansion_may_change_commands(script_cmd, &variable) {
        return WindowsArgumentReceiver::Nothing;
    }
    let search_current_directory = project_value(NO_CURRENT_DIRECTORY_SEARCH_ENV).is_none()
        && std::env::var_os(NO_CURRENT_DIRECTORY_SEARCH_ENV).is_none();
    let pathext = project_value("PATHEXT")
        .or_else(|| std::env::var("PATHEXT").ok())
        .filter(|pathext| !pathext.trim().is_empty());
    let receiver = |script: &str| {
        windows_argument_receiver_in(
            script,
            project_dir,
            path,
            search_current_directory,
            pathext.as_deref().unwrap_or(WINDOWS_DEFAULT_PATHEXT),
        )
    };
    // What runs is found in the script as written and as cmd.exe expands
    // it, where `"%ComSpec%"` is cmd.exe itself; the stricter answer holds.
    match (
        receiver(script_cmd),
        receiver(&windows_expand_variables(script_cmd, &variable)),
    ) {
        (WindowsArgumentReceiver::Nothing, _) | (_, WindowsArgumentReceiver::Nothing) => {
            WindowsArgumentReceiver::Nothing
        }
        (WindowsArgumentReceiver::Unknown, _) | (_, WindowsArgumentReceiver::Unknown) => {
            WindowsArgumentReceiver::Unknown
        }
        (_, expanded) => expanded,
    }
}

/// Whether Windows takes `a` and `b` as one variable's name, upper-casing
/// them a UTF-16 unit at a time with its own table, so `ß` is not `SS` and
/// `ᾳ` is `ᾼ`, where Rust's upper-casing differs on hundreds of characters.
#[cfg(windows)]
fn windows_same_variable_name(a: &str, b: &str) -> bool {
    lpm_env::EnvName::new(a) == lpm_env::EnvName::new(b)
}

/// Stands, in [`windows_expand_variables`]'s output, for part of a set
/// variable (`%NAME:~1%`) or one with something replaced (`%NAME:a=b%`),
/// which aren't worked out, so could be anything made of the value and the
/// reference. A noncharacter, which Unicode keeps for a program's own use.
#[cfg(any(test, windows))]
const WINDOWS_UNWORKED_EXPANSION: char = '\u{FDD0}';

/// `script_cmd` as cmd.exe expands it on a command line: each `%NAME%` that
/// `value` gives a value replaced by it, and each `%NAME:~1%` or
/// `%NAME:a=b%` of a set variable, or reference with a `:` that names one
/// with it, as `%=C:%` does, by [`WINDOWS_UNWORKED_EXPANSION`]. An unset name keeps its
/// `%`, and cmd.exe reads on from the `%` that closed it, which may open the
/// next.
#[cfg(any(test, windows))]
fn windows_expand_variables(script_cmd: &str, value: &dyn Fn(&str) -> Option<String>) -> String {
    let mut expanded = String::with_capacity(script_cmd.len());
    let mut rest = script_cmd;
    while let Some(start) = rest.find('%') {
        expanded.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('%') else {
            rest = &rest[start..];
            break;
        };
        let reference = &after[..end];
        let whole = value(reference);
        let unworked = reference
            .split_once(':')
            .is_some_and(|(name, _)| whole.is_some() || value(name).is_some());
        match whole {
            _ if unworked => {
                expanded.push(WINDOWS_UNWORKED_EXPANSION);
                rest = &after[end + 1..];
            }
            Some(value) => {
                expanded.push_str(&value);
                rest = &after[end + 1..];
            }
            None => {
                expanded.push('%');
                expanded.push_str(reference);
                rest = &after[end..];
            }
        }
    }
    expanded.push_str(rest);
    expanded
}

/// What cmd.exe expands `%name%` to for a variable it provides itself when
/// the environment sets none: the current directory for `CD`; for
/// `CMDCMDLINE`, its own command line, which holds the script and its
/// arguments in quotes; for its hidden ones, such as `=C:`, the current
/// directory of drive C:, something taken as able to hold anything, a quote
/// included; and digits, a date, a time or its own directory for the rest.
#[cfg(windows)]
fn windows_dynamic_variable(name: &str, script_cmd: &str, project_dir: &Path) -> Option<String> {
    let is = |dynamic: &str| windows_same_variable_name(name, dynamic);
    if name.starts_with('=') {
        Some("\"".to_owned())
    } else if is("CD") || is("__CD__") {
        Some(project_dir.display().to_string())
    } else if is("CMDCMDLINE") {
        Some(format!("\"{script_cmd}\""))
    } else if [
        "CMDEXTVERSION",
        "DATE",
        "ERRORLEVEL",
        "HIGHESTNUMANODENUMBER",
        "RANDOM",
        "TIME",
        "__APPDIR__",
    ]
    .into_iter()
    .any(is)
    {
        Some(String::new())
    } else {
        None
    }
}

/// Whether expanding `%NAME%`, which cmd.exe does before it reads the
/// commands on the line, could change where [`windows_script_tail`] finds
/// them: a variable holds a quote or a line break, or, where it isn't
/// quoted, an operator, a redirection, a parenthesis or an escape, such as
/// `CHAIN=&&` in `node -e 0 %CHAIN%`, which would make the arguments a
/// command. `value` gives a variable's value as the script's cmd.exe sees
/// it, or `None` where it has none, which leaves `%NAME%` as written. Each
/// two neighbouring `%`s are taken as a variable, so whichever way cmd.exe
/// pairs them is covered.
#[cfg(any(test, windows))]
fn windows_expansion_may_change_commands(
    script_cmd: &str,
    value: &dyn Fn(&str) -> Option<String>,
) -> bool {
    // Each `%`, and whether it is in quotes as [`windows_script_tail`] reads
    // them, which is how cmd.exe reads them after the expansion as long as
    // no value checked holds a quote.
    let mut percents = Vec::new();
    let mut quoted = false;
    let mut characters = script_cmd.char_indices();
    while let Some((index, character)) = characters.next() {
        match character {
            '"' => quoted = !quoted,
            '%' => percents.push((index, quoted)),
            // A `^` doesn't keep a `%` from expanding: the expansion comes first.
            '^' if !quoted => {
                if let Some((next, '%')) = characters.next() {
                    percents.push((next, quoted));
                }
            }
            _ => {}
        }
    }
    let changes = |text: &str, quoted: bool| {
        text.chars().any(|character| {
            matches!(character, '"' | '\r' | '\n') || (!quoted && "&|<>()^".contains(character))
        })
    };
    percents.windows(2).any(|pair| {
        let ((start, quoted), (end, _)) = (pair[0], pair[1]);
        let reference = &script_cmd[start + 1..end];
        // What the expansion gives is made of a value and the reference,
        // which goes from the line, so what it holds counts too, unless it
        // is all in quotes.
        let changes_with = |value: String| changes(&value, quoted) || changes(reference, quoted);
        if value(reference).is_some_and(changes_with) {
            return true;
        }
        // `%NAME:~1,3%` takes part of NAME's value, and `%NAME:old=new%`
        // replaces in it. Any other modifier isn't worked out, and could
        // have cmd.exe read past the next `%`. A `:` that ends the
        // reference may be part of a name instead, as in `%=C:%`, which is
        // checked above.
        reference.split_once(':').is_some_and(|(name, modifier)| {
            value(name)
                .is_some_and(|value| !windows_worked_out_modifier(modifier) || changes_with(value))
        })
    })
}

/// Whether cmd.exe expands `%NAME:modifier%` to something made of NAME's
/// value and the modifier alone: a substring, `~start` or `~start,length`,
/// or a replacement, `old=new`.
#[cfg(any(test, windows))]
fn windows_worked_out_modifier(modifier: &str) -> bool {
    let number = |text: &str| {
        let digits = text.strip_prefix('-').unwrap_or(text);
        !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
    };
    match modifier.strip_prefix('~') {
        Some(range) => match range.split_once(',') {
            Some((start, length)) => number(start) && number(length),
            None => number(range),
        },
        None => modifier.contains('='),
    }
}

/// [`windows_argument_receiver`], given whether cmd.exe looks for commands
/// in the current directory and the `PATHEXT` it tries.
#[cfg(windows)]
fn windows_argument_receiver_in(
    script_cmd: &str,
    project_dir: &Path,
    path: &str,
    search_current_directory: bool,
    pathext: &str,
) -> WindowsArgumentReceiver {
    let command_name = match windows_script_tail(script_cmd) {
        WindowsScriptTail::Command(command_name) => command_name,
        WindowsScriptTail::Unknown => return WindowsArgumentReceiver::Unknown,
        WindowsScriptTail::Nothing => return WindowsArgumentReceiver::Nothing,
    };
    let command_path = Path::new(command_name);
    let receiver_for = |extension: &str| {
        if extension.eq_ignore_ascii_case("bat") || extension.eq_ignore_ascii_case("cmd") {
            WindowsArgumentReceiver::BatchFile
        } else {
            WindowsArgumentReceiver::Program
        }
    };

    // Scripts run in the project directory. cmd.exe looks there for a name
    // with a directory in it, and first for a bare name unless
    // NoDefaultCurrentDirectoryInExePath is set, then along PATH. In each
    // directory it tries a name with an extension as it is, then the name
    // with each PATHEXT extension added, so `tool.exe` can be `tool.exe.cmd`.
    let bare_name = command_path.components().count() == 1;
    let mut search_dirs = Vec::new();
    if !bare_name || search_current_directory {
        search_dirs.push(project_dir.to_path_buf());
    }
    if bare_name {
        search_dirs.extend(std::env::split_paths(path));
    }
    let own_extension = command_path
        .extension()
        .map(|extension| extension.to_string_lossy().into_owned());
    let extensions = pathext
        .split(';')
        .map(str::trim)
        .filter(|extension| extension.len() > 1 && extension.starts_with('.'))
        .collect::<Vec<_>>();
    for directory in search_dirs {
        let candidate = directory.join(command_path);
        if let Some(own_extension) = &own_extension
            && candidate.is_file()
        {
            return receiver_for(own_extension);
        }
        for extension in &extensions {
            let mut with_extension = candidate.clone().into_os_string();
            with_extension.push(extension);
            if Path::new(&with_extension).is_file() {
                return receiver_for(&extension[1..]);
            }
        }
    }
    WindowsArgumentReceiver::Program
}

/// Whether cmd.exe takes `character` as space between words, as the C
/// runtime's `iswspace` does. That differs from Rust's whitespace at U+180E
/// (MONGOLIAN VOWEL SEPARATOR) alone, among all of the BMP.
#[cfg(any(test, windows))]
fn windows_is_space(character: char) -> bool {
    character.is_whitespace() || character == '\u{180E}'
}

/// The cmd.exe built-in among those that run another command, `call`,
/// `start`, `if` and `for`, that `word`, a first word as
/// [`windows_first_word`] gives it, names. As measured: `call` and `start`
/// also when one of `.+[]\:(/` follows (`start.`, `call:label`); `if` and
/// `for` also when `(` does, and no other (`if/i` is a program named `if`).
#[cfg(any(test, windows))]
fn windows_command_builtin(word: &str) -> Option<&'static str> {
    let word = word.to_ascii_lowercase();
    let names = |keyword: &str, endings: &str| {
        word.strip_prefix(keyword).is_some_and(|rest| {
            rest.chars()
                .next()
                .is_none_or(|next| endings.contains(next))
        })
    };
    if names("call", ".+[]\\:(/") {
        Some("call")
    } else if names("start", ".+[]\\:(/") {
        Some("start")
    } else if names("if", "(") {
        Some("if")
    } else if names("for", "(") {
        Some("for")
    } else {
        None
    }
}

/// The first word of a command as cmd.exe reads it to decide what runs:
/// after any leading delimiters, `@`, `(` and redirections, which can come
/// before the command (`2>nul call …`; cmd.exe refuses a line with one
/// before `if` or `for`, read here as one anyway), up to the next
/// delimiter outside quotes, with each `^` outside quotes taken out and the
/// character after it kept (`i^f` is `if`), and the quotes kept. `None`
/// where a redirection's file name runs into an unclosed quote, so what
/// follows can't be told.
#[cfg(any(test, windows))]
fn windows_first_word(command: &str) -> Option<String> {
    let mut word = String::new();
    let mut quoted = false;
    let mut characters = windows_after_redirections(command)?.chars();
    while let Some(character) = characters.next() {
        match character {
            '"' => {
                quoted = !quoted;
                word.push(character);
            }
            _ if quoted => word.push(character),
            '^' => word.extend(characters.next()),
            _ if windows_is_space(character) || ",;=".contains(character) => break,
            _ => word.push(character),
        }
    }
    Some(word)
}

/// `command` from where its first word starts: after leading delimiters,
/// `@`, `(`, and redirections such as `2>nul`, `>> "out file"` or `2>&1`.
#[cfg(any(test, windows))]
fn windows_after_redirections(command: &str) -> Option<&str> {
    let mut rest = command;
    loop {
        rest = rest.trim_start_matches(|character: char| {
            windows_is_space(character) || "@,;=(".contains(character)
        });
        let operator = rest
            .strip_prefix(|character: char| character.is_ascii_digit())
            .filter(|after| after.starts_with(['<', '>']))
            .unwrap_or(rest);
        let Some(after) = operator.strip_prefix(['<', '>']) else {
            return Some(rest);
        };
        let after = after.strip_prefix('>').unwrap_or(after);
        rest = match after.strip_prefix('&') {
            // `2>&1` names a handle, not a file.
            Some(handle) => handle.trim_start_matches(|character: char| character.is_ascii_digit()),
            None => windows_after_word(after.trim_start_matches(windows_is_space))?,
        };
    }
}

/// `text` after its first word, a redirection's file name, which ends at a
/// delimiter or another operator outside quotes and not escaped with `^`.
/// `None` where a quote in it never closes.
#[cfg(any(test, windows))]
fn windows_after_word(text: &str) -> Option<&str> {
    let mut quoted = false;
    let mut characters = text.char_indices();
    while let Some((index, character)) = characters.next() {
        match character {
            '"' => quoted = !quoted,
            _ if quoted => {}
            '^' => {
                characters.next();
            }
            _ if windows_is_space(character) || ",;=<>|&".contains(character) => {
                return Some(&text[index..]);
            }
            _ => {}
        }
    }
    (!quoted).then_some("")
}

/// Whether a command whose first word is `word` is, or may be once a
/// variable in it expands, an `if` or a `for`. A quoted word is neither.
#[cfg(any(test, windows))]
fn windows_may_be_conditional(word: &str) -> bool {
    (word.contains('%') && !word.starts_with('"'))
        || matches!(windows_command_builtin(word), Some("if" | "for"))
}

/// Where cmd.exe takes the arguments appended to a script.
#[cfg(any(test, windows))]
#[derive(Debug, PartialEq, Eq)]
enum WindowsScriptTail<'a> {
    /// The command that starts the script's last command, which gets them
    /// after a single reading.
    Command(&'a str),
    /// Some command, through something that has cmd.exe read them again
    /// (see [`WindowsArgumentReceiver::Unknown`]).
    Unknown,
    /// No command (see [`WindowsArgumentReceiver::Nothing`]).
    Nothing,
}

#[cfg(any(test, windows))]
fn windows_script_tail(script_cmd: &str) -> WindowsScriptTail<'_> {
    // The last command starts after the last `&`, `&&`, `|` or `||` outside
    // quotes, not escaped with `^` and not part of a redirection like `2>&1`.
    let mut start = 0;
    let mut piped = false;
    // An `if` or `for` after a pipe takes the rest of the line as its body,
    // `&` and all, into the pipe's cmd.exe.
    let mut piped_body = false;
    // Where the pipe's own cmd.exe starts reading the rest of the line.
    let mut piped_from = None;
    let mut grouped = false;
    // Blocks a `(` may have opened and no `)` closed yet. Only a `(` where a
    // command starts opens one, but every `(` is counted.
    let mut open_blocks = 0usize;
    // Whether the last command closes a block with `)`.
    let mut closes = false;
    let mut quoted = false;
    let mut redirects_last = false;
    let mut previous = '\0';
    let mut characters = script_cmd.char_indices().peekable();
    while let Some((index, character)) = characters.next() {
        match character {
            // cmd.exe would stop reading before the arguments.
            '\r' | '\n' => return WindowsScriptTail::Nothing,
            '"' => quoted = !quoted,
            _ if quoted => {}
            '^' => {
                // A trailing `^` would escape the space before the arguments.
                if characters.next().is_none() {
                    return WindowsScriptTail::Nothing;
                }
                previous = '\0';
                redirects_last = false;
                continue;
            }
            '(' => {
                grouped = true;
                open_blocks += 1;
            }
            ')' => {
                grouped = true;
                // With no block open, cmd.exe reads a `)` as it reads a letter.
                if open_blocks > 0 {
                    open_blocks -= 1;
                    closes = true;
                }
            }
            '&' if matches!(previous, '<' | '>') => {}
            '&' | '|' => {
                let doubled = characters.next_if(|&(_, next)| next == character).is_some();
                piped = character == '|' && !doubled;
                grouped = false;
                closes = false;
                start = index + if doubled { 2 } else { 1 };
                if !piped_body {
                    piped_from = piped.then_some(start);
                }
                if piped
                    && windows_first_word(&script_cmd[start..])
                        .is_none_or(|word| windows_may_be_conditional(&word))
                {
                    piped_body = true;
                }
            }
            _ => {}
        }
        if !windows_is_space(character) {
            redirects_last = !quoted
                && (matches!(character, '<' | '>')
                    || (character == '&' && matches!(previous, '<' | '>')));
        }
        previous = character;
    }
    if quoted {
        return WindowsScriptTail::Unknown;
    }
    let command = script_cmd[start..].trim_start_matches(|character: char| {
        windows_is_space(character) || "@,;=".contains(character)
    });
    // After a trailing operator the arguments would be a command; after a
    // trailing `>` or `<`, the redirection's file.
    if command.is_empty() || redirects_last {
        return WindowsScriptTail::Nothing;
    }
    // Whether arguments after `if <condition>` or `for … do`, with or
    // without a command or an `else`, end up a command, a condition or an
    // argument depends on what precedes them. Part of a variable could name
    // any command, cmd.exe included.
    let Some(first_word) = windows_first_word(command) else {
        return WindowsScriptTail::Nothing;
    };
    if windows_may_be_conditional(&first_word) || first_word.contains(WINDOWS_UNWORKED_EXPANSION) {
        return WindowsScriptTail::Nothing;
    }
    // cmd.exe, `call` and `start` read what follows them again as a command
    // line of their own, where the arguments could be anything; none go to
    // them. Asked before anything else that ends the reading here.
    if windows_command_builtin(&first_word).is_some() || windows_reads_a_command_line(&first_word) {
        return WindowsScriptTail::Nothing;
    }
    // After a `)` cmd.exe takes no word but `else`, which would make what
    // follows the `else` of an `if` whose block the `)` closes, as in
    // `if exist dist (rimraf dist && tsc)`, though an operator inside the
    // block seems to start the last command.
    if closes {
        return WindowsScriptTail::Nothing;
    }
    // A pipe runs its commands in another cmd.exe, which reads them again.
    if let Some(from) = piped_from.filter(|_| piped || piped_body) {
        return windows_read_again(&script_cmd[from..]);
    }
    if grouped {
        return WindowsScriptTail::Unknown;
    }

    let (name, quoted_name) = match command.strip_prefix('"') {
        Some(rest) => {
            let Some((name, after)) = rest.split_once('"') else {
                return WindowsScriptTail::Unknown;
            };
            if !after.is_empty() && !after.starts_with(windows_is_space) {
                return WindowsScriptTail::Unknown;
            }
            (name, true)
        }
        None => (
            command.split(windows_is_space).next().unwrap_or_default(),
            false,
        ),
    };
    if windows_reads_a_command_line(name) {
        return WindowsScriptTail::Nothing;
    }
    // cmd.exe ends an unquoted name at a `/`, as in `capture/flag`, so the
    // command is not the one this name reads as.
    if !quoted_name && name.contains('/') {
        return WindowsScriptTail::Unknown;
    }
    // A name with these in it is a variable, a redirection, an escape or
    // more than one word to cmd.exe.
    if name.is_empty() || name.contains(|character: char| "%!^<>\",;=".contains(character)) {
        return WindowsScriptTail::Unknown;
    }
    // Split as Windows does, on either slash, whatever platform this runs on.
    let file_name = name.rsplit(['\\', '/']).next().unwrap_or_default();
    if file_name.is_empty()
        || ["if", "for"]
            .iter()
            .any(|keyword| file_name.eq_ignore_ascii_case(keyword))
    {
        return WindowsScriptTail::Unknown;
    }
    WindowsScriptTail::Command(name)
}

/// Whether a command whose first word or name is `word` is, or may be,
/// cmd.exe, `call` or `start`, which read what follows them again as a
/// command line of their own: by its file name, or that of what precedes a
/// `/` or `(` in it, where cmd.exe ends a name (`cmd/c`), quotes left out.
#[cfg(any(test, windows))]
fn windows_reads_a_command_line(word: &str) -> bool {
    let word = word.replace('"', "");
    let reads = |name: &str| {
        let file_name = name.rsplit(['\\', '/']).next().unwrap_or_default();
        ["cmd", "cmd.exe", "call", "start"]
            .iter()
            .any(|shell| file_name.eq_ignore_ascii_case(shell))
    };
    reads(&word) || word.split(['/', '(']).next().is_some_and(reads)
}

/// [`WindowsScriptTail::Unknown`], or `Nothing` where the pipe's cmd.exe,
/// reading `text`, the rest of the line from the pipe, again, could leave
/// the arguments with no command: the first reading took one level of `^`
/// out, so `^&` is an operator to the second, and the second expands
/// variables again, so a value holding `%OTHER%` expands there.
#[cfg(any(test, windows))]
fn windows_read_again(text: &str) -> WindowsScriptTail<'static> {
    if text.matches('%').count() > 1
        || text.matches('!').count() > 1
        || windows_script_tail(&windows_without_escapes(text)) == WindowsScriptTail::Nothing
    {
        WindowsScriptTail::Nothing
    } else {
        WindowsScriptTail::Unknown
    }
}

/// `text` with one level of `^` taken out outside quotes, as cmd.exe's
/// first reading leaves it for another.
#[cfg(any(test, windows))]
fn windows_without_escapes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut quoted = false;
    let mut characters = text.chars();
    while let Some(character) = characters.next() {
        match character {
            '^' if !quoted => out.extend(characters.next()),
            '"' => {
                quoted = !quoted;
                out.push(character);
            }
            _ => out.push(character),
        }
    }
    out
}

/// Build the shell command for a script invocation by quoting every runtime
/// argument for the platform shell. The script body is owned by
/// `package.json` (developer-authored) and legitimately contains shell
/// metacharacters (pipes, redirects, `$VAR`), so it is concatenated
/// verbatim. Extra args, however, come from the CLI tail (already
/// split into argv by the user's shell) and must not re-introduce
/// metacharacter semantics — otherwise `lpm run x -- "; rm -rf ~"`
/// detonates inside `sh -c`. `envs` is what the script's environment adds
/// to LPM's, which on Windows decides how cmd.exe finds the receiver.
pub fn assemble_shell_command(
    script_cmd: &str,
    extra_args: &[String],
    project_dir: &Path,
    path: &str,
    envs: &HashMap<String, String>,
) -> Result<String, LpmError> {
    if extra_args.is_empty() {
        return Ok(script_cmd.to_string());
    }
    // Finding the receiver looks for files along PATH, so once per command. A
    // shell the user chose in place of cmd.exe reads arguments as `sh` does.
    #[cfg(windows)]
    let receiver = crate::shell::script_shell(project_dir)?
        .is_none()
        .then(|| windows_argument_receiver(script_cmd, project_dir, path, envs));
    #[cfg(not(windows))]
    let _ = (project_dir, path, envs);
    let mut full_command = String::with_capacity(
        script_cmd.len() + extra_args.iter().map(|arg| arg.len() + 3).sum::<usize>(),
    );
    full_command.push_str(script_cmd);
    for arg in extra_args {
        full_command.push(' ');
        #[cfg(windows)]
        if let Some(receiver) = receiver {
            full_command.push_str(&windows_shell_quote_arg(arg, receiver)?);
            continue;
        }
        push_posix_quoted_arg(&mut full_command, arg);
    }
    Ok(full_command)
}

/// Run a package.json script by name, with PATH injection, .env loading, and hooks.
///
/// # Arguments
/// * `project_dir` — project root (where package.json lives)
/// * `script_name` — the script key (e.g., "build", "dev", "test")
/// * `extra_args` — additional arguments appended to the script command
/// * `env_mode` — optional env mode from `--env` flag (e.g., "staging")
/// * `bin_hint` — pre-resolved managed-runtime bin from `lpm_runtime::ensure_runtime`,
///   or `Unknown` to fall back to silent detect.
pub fn run_script(
    project_dir: &Path,
    script_name: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    bin_hint: &ManagedRuntimeHint,
) -> Result<(), LpmError> {
    run_script_with_envs(
        project_dir,
        script_name,
        extra_args,
        env_mode,
        &[],
        bin_hint,
    )
}

/// Run a package.json script with additional environment variables.
///
/// Like `run_script`, but accepts extra env vars to inject into the child process
/// without mutating global process state (safe alternative to `std::env::set_var`).
pub fn run_script_with_envs(
    project_dir: &Path,
    script_name: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    extra_envs: &[(String, String)],
    bin_hint: &ManagedRuntimeHint,
) -> Result<(), LpmError> {
    let config = lpm_json::read_lpm_json_with_workspace_env_contract_typed(project_dir)
        .map_err(lpm_json::LpmJsonContractError::into_lpm_error)?;
    run_script_with_envs_and_config(
        project_dir,
        script_name,
        extra_args,
        env_mode,
        extra_envs,
        bin_hint,
        config.as_ref(),
    )
}

pub fn run_script_with_envs_and_config(
    project_dir: &Path,
    script_name: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    extra_envs: &[(String, String)],
    bin_hint: &ManagedRuntimeHint,
    config: Option<&lpm_json::LpmJsonConfig>,
) -> Result<(), LpmError> {
    run_script_with_envs_config_and_package(
        project_dir,
        script_name,
        extra_args,
        env_mode,
        extra_envs,
        bin_hint,
        config,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_script_with_envs_config_and_package(
    project_dir: &Path,
    script_name: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    extra_envs: &[(String, String)],
    bin_hint: &ManagedRuntimeHint,
    config: Option<&lpm_json::LpmJsonConfig>,
    package: Option<&lpm_workspace::PackageJson>,
) -> Result<(), LpmError> {
    let validate_schema = !should_skip_env_validation();
    let validator = config
        .filter(|_| validate_schema)
        .and_then(|config| config.env_schema.as_ref())
        .map(lpm_env::EnvValidator::new);
    let ResolvedScript {
        command: script_cmd,
        scripts,
        context,
    } = resolve_script_command_with_config_and_package(
        project_dir,
        script_name,
        config,
        package,
        ScriptPreference::PackageScript,
    )?;

    // Build PATH with .bin dirs prepended
    let path = bin_path::build_path_with_bins_pre_resolved(project_dir, bin_hint)?;

    // Load .env files + merge extra env vars (from HTTPS/tunnel/network setup)
    let mut loaded = resolve_and_load_env_with_schema_validation(
        project_dir,
        script_name,
        env_mode,
        config,
        false,
        dotenv::OverridePolicy::Apply,
    )?;
    let _mask_guard = loaded.activate_masking();
    let loaded_env_name = loaded.env_name.clone();
    let eval_context = lpm_env::EvalContext {
        environment: loaded_env_name.as_deref().unwrap_or("default"),
        stage: lpm_env::EnvStage::for_script(script_name),
        service: None,
    };
    print_env_context(&loaded);
    let mut env_vars = loaded.take_child_env()?;
    for (key, value) in extra_envs {
        env_vars.insert_runtime(key.clone(), value.clone());
    }
    mark_script_child_env(&mut env_vars);
    let _node_path_guard = scope_hidden_node_path_for_child_env(project_dir, None, &env_vars);
    env_vars.apply_npm_context_with_path(&context, script_name, &script_cmd, Some(&path));
    dotenv::prevalidate_non_brokered_env(
        &env_vars,
        validator.as_ref(),
        eval_context,
        &path,
        validate_schema,
    )?;
    let run_label = format!("lpm run {script_name}");
    let broker_guard = loaded.open_broker_session(
        project_dir,
        config,
        Some(&run_label),
        Some(&script_cmd),
        env_vars.vars(),
    )?;
    let (pre_command, post_command) = if hooks::has_any_hook(&scripts, script_name) {
        let hook_policy = hooks::HookPolicy::resolve_with_package(project_dir, package);
        (
            hook_policy.find_pre_hook(&scripts, script_name),
            hook_policy.find_post_hook(&scripts, script_name),
        )
    } else {
        (None, None)
    };
    if pre_command.is_some() {
        dotenv::validate_child_env_with_trusted(
            &mut env_vars,
            validator.as_ref(),
            eval_context,
            &path,
            validate_schema,
            broker_guard.trusted_env(),
        )?;
    }

    // Run pre-hook if it exists
    if let Some(pre_cmd) = pre_command {
        let pre_name = hooks::pre_hook_name(script_name);
        env_vars.apply_npm_context_with_path(&context, &pre_name, pre_cmd, Some(&path));
        dotenv::validate_child_env_with_trusted(
            &mut env_vars,
            validator.as_ref(),
            eval_context,
            &path,
            validate_schema,
            broker_guard.trusted_env(),
        )?;
        tracing::debug!("running pre-hook: {pre_name}");

        let status = shell::spawn_shell(&ShellCommand {
            command: pre_cmd,
            cwd: project_dir,
            path: &path,
            envs: &env_vars.vars_for(project_dir, project_dir, pre_cmd),
            remove_envs: &env_vars.removed_env_keys(),
        })?;

        if !status.success() {
            return Err(script_phase_error(
                &pre_name,
                &status,
                String::new(),
                String::new(),
            ));
        }
    }

    env_vars.apply_npm_context_with_path(&context, script_name, &script_cmd, Some(&path));
    dotenv::validate_child_env_with_trusted(
        &mut env_vars,
        validator.as_ref(),
        eval_context,
        &path,
        validate_schema,
        broker_guard.trusted_env(),
    )?;
    let full_cmd =
        assemble_shell_command(&script_cmd, extra_args, project_dir, &path, env_vars.vars())?;

    // Run the main script
    let passive_session = crate::passive_session::passive_config_if_eligible(
        project_dir,
        script_name,
        loaded_env_name.as_deref().or(env_mode),
        env_mode,
        !extra_args.is_empty(),
        || env_vars.override_count() > 0 || env_vars.overrides_identity().is_some(),
        config,
    );
    let status = shell::spawn_shell_observed_with_extra_args(
        &ShellCommand {
            command: &full_cmd,
            cwd: project_dir,
            path: &path,
            envs: &env_vars.vars_for(project_dir, project_dir, &full_cmd),
            remove_envs: &env_vars.removed_env_keys(),
        },
        &script_cmd,
        extra_args,
        passive_session,
    )?;

    if !status.success() {
        return Err(LpmError::ExitCode(shell::exit_code(&status)));
    }

    // Run post-hook if it exists
    if let Some(post_cmd) = post_command {
        let post_name = hooks::post_hook_name(script_name);
        env_vars.apply_npm_context_with_path(&context, &post_name, post_cmd, Some(&path));
        dotenv::validate_child_env_with_trusted(
            &mut env_vars,
            validator.as_ref(),
            eval_context,
            &path,
            validate_schema,
            broker_guard.trusted_env(),
        )?;
        tracing::debug!("running post-hook: {post_name}");

        let status = shell::spawn_shell(&ShellCommand {
            command: post_cmd,
            cwd: project_dir,
            path: &path,
            envs: &env_vars.vars_for(project_dir, project_dir, post_cmd),
            remove_envs: &env_vars.removed_env_keys(),
        })?;

        if !status.success() {
            return Err(script_phase_error(
                &post_name,
                &status,
                String::new(),
                String::new(),
            ));
        }
    }

    Ok(())
}

pub struct DevScriptEndpointOptions {
    pub requested_port: Option<u16>,
    /// Low-precedence fallback `PORT` exported only when neither CLI flags,
    /// `.env`/vault layers, nor the inherited shell environment set `PORT`.
    pub default_port: Option<u16>,
    /// Low-precedence fallback environment variables exported only when neither
    /// `.env`/vault layers, `extra_envs`, nor the inherited shell environment set them.
    pub default_envs: Vec<(String, String)>,
    pub discovery: shell::EndpointDiscovery,
    pub stop_requested: Arc<AtomicBool>,
    pub on_endpoint: shell::EndpointResultCallback,
    pub on_shutdown_started: Option<crate::ShutdownStartedCallback>,
    pub on_environment_loaded: Option<DevEnvironmentLoadedCallback>,
}

/// What a dev launch learned while loading its environment, without values
/// or names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DevEnvironmentSummary {
    /// The environment loaded, such as `development`.
    pub environment: Option<String>,
    /// Whether the project has personal overrides on this computer, which
    /// keep its task output off a remote cache.
    pub personal_overrides: bool,
}

/// Receives the summary once the launch has loaded its environment.
pub type DevEnvironmentLoadedCallback = Box<dyn FnOnce(DevEnvironmentSummary) + Send>;

pub fn run_dev_script_with_envs(
    project_dir: &Path,
    extra_args: &[String],
    env_mode: Option<&str>,
    extra_envs: &[(String, String)],
    bin_hint: &ManagedRuntimeHint,
    endpoint_options: DevScriptEndpointOptions,
) -> Result<(), LpmError> {
    let config = lpm_json::read_lpm_json_with_workspace_env_contract_typed(project_dir)
        .map_err(lpm_json::LpmJsonContractError::into_lpm_error)?;
    run_dev_script_with_envs_and_config(
        project_dir,
        extra_args,
        env_mode,
        extra_envs,
        bin_hint,
        config.as_ref(),
        endpoint_options,
    )
}

pub fn run_dev_script_with_envs_and_config(
    project_dir: &Path,
    extra_args: &[String],
    env_mode: Option<&str>,
    extra_envs: &[(String, String)],
    bin_hint: &ManagedRuntimeHint,
    config: Option<&lpm_json::LpmJsonConfig>,
    endpoint_options: DevScriptEndpointOptions,
) -> Result<(), LpmError> {
    #[cfg(any(unix, windows))]
    let _stop_signals = shell::register_stop_signals(&endpoint_options.stop_requested)?;
    let ResolvedScript {
        command: script_cmd,
        scripts,
        context,
    } = resolve_script_command_with_config(
        project_dir,
        "dev",
        config,
        ScriptPreference::TaskCommand,
    )?;
    let path = bin_path::build_path_with_bins_pre_resolved(project_dir, bin_hint)?;
    let mut loaded = resolve_and_load_env_with_schema_validation(
        project_dir,
        "dev",
        env_mode,
        config,
        false,
        dotenv::OverridePolicy::Apply,
    )?;
    let _mask_guard = loaded.activate_masking();
    print_env_context(&loaded);
    let validate_schema = !should_skip_env_validation();
    let validator = config
        .filter(|_| validate_schema)
        .and_then(|config| config.env_schema.as_ref())
        .map(lpm_env::EnvValidator::new);
    let loaded_env_name = loaded.env_name.clone();
    let eval_context = lpm_env::EvalContext {
        environment: loaded_env_name.as_deref().unwrap_or("default"),
        stage: lpm_env::EnvStage::Development,
        service: None,
    };
    let mut env_vars = loaded.take_child_env()?;
    if let Some(on_environment_loaded) = endpoint_options.on_environment_loaded {
        on_environment_loaded(DevEnvironmentSummary {
            environment: loaded.env_name.clone(),
            personal_overrides: env_vars.override_count() > 0
                || env_vars.overrides_identity().is_some(),
        });
    }
    for (key, value) in extra_envs {
        env_vars.insert_runtime(key.clone(), value.clone());
    }
    for (key, value) in &endpoint_options.default_envs {
        let already_set = env_vars_contains_key(env_vars.vars(), key, cfg!(windows))
            || std::env::var_os(key).is_some_and(|v| !v.is_empty());
        if !already_set {
            env_vars.insert_runtime(key.clone(), value.clone());
        }
    }
    if let Some(default_port) = endpoint_options.default_port
        && should_apply_dev_default_port(
            env_vars.vars(),
            std::env::var_os("PORT").is_some_and(|v| !v.is_empty()),
            validator.as_ref(),
            eval_context,
            cfg!(windows),
        )
    {
        env_vars.insert_runtime("PORT".to_string(), default_port.to_string());
    }
    mark_script_child_env(&mut env_vars);
    let _node_path_guard = scope_hidden_node_path_for_child_env(project_dir, None, &env_vars);
    env_vars.apply_npm_context_with_path(&context, "dev", &script_cmd, Some(&path));
    dotenv::prevalidate_non_brokered_env(
        &env_vars,
        validator.as_ref(),
        eval_context,
        &path,
        validate_schema,
    )?;
    let broker_guard = loaded.open_broker_session(
        project_dir,
        config,
        Some("lpm dev"),
        Some(&script_cmd),
        env_vars.vars(),
    )?;
    let (pre_command, post_command) = if hooks::has_any_hook(&scripts, "dev") {
        let hook_policy = hooks::HookPolicy::resolve(project_dir);
        (
            hook_policy.find_pre_hook(&scripts, "dev"),
            hook_policy.find_post_hook(&scripts, "dev"),
        )
    } else {
        (None, None)
    };
    if pre_command.is_some() {
        dotenv::validate_child_env_with_trusted(
            &mut env_vars,
            validator.as_ref(),
            eval_context,
            &path,
            validate_schema,
            broker_guard.trusted_env(),
        )?;
    }

    // A stop that came while lpm loaded the environment ends the session
    // before it starts what it would at once have to end.
    let stopped = || endpoint_options.stop_requested.load(Ordering::Acquire);
    if let Some(pre_cmd) = pre_command {
        env_vars.apply_npm_context_with_path(&context, "predev", pre_cmd, Some(&path));
        dotenv::validate_child_env_with_trusted(
            &mut env_vars,
            validator.as_ref(),
            eval_context,
            &path,
            validate_schema,
            broker_guard.trusted_env(),
        )?;
        if stopped() {
            return Ok(());
        }
        let status = shell::spawn_shell_cancellable(
            &ShellCommand {
                command: pre_cmd,
                cwd: project_dir,
                path: &path,
                envs: &env_vars.vars_for(project_dir, project_dir, pre_cmd),
                remove_envs: &env_vars.removed_env_keys(),
            },
            &endpoint_options.stop_requested,
        )?;
        if stopped() {
            return Ok(());
        }
        if !status.success() {
            return Err(script_phase_error(
                "predev",
                &status,
                String::new(),
                String::new(),
            ));
        }
    }

    env_vars.apply_npm_context_with_path(&context, "dev", &script_cmd, Some(&path));
    dotenv::validate_child_env_with_trusted(
        &mut env_vars,
        validator.as_ref(),
        eval_context,
        &path,
        validate_schema,
        broker_guard.trusted_env(),
    )?;
    let full_cmd =
        assemble_shell_command(&script_cmd, extra_args, project_dir, &path, env_vars.vars())?;
    if stopped() {
        return Ok(());
    }
    let status = shell::spawn_shell_with_endpoint(
        &ShellCommand {
            command: &full_cmd,
            cwd: project_dir,
            path: &path,
            envs: &env_vars.vars_for(project_dir, project_dir, &full_cmd),
            remove_envs: &env_vars.removed_env_keys(),
        },
        endpoint_options.requested_port,
        endpoint_options.discovery,
        Arc::clone(&endpoint_options.stop_requested),
        endpoint_options.on_endpoint,
        endpoint_options.on_shutdown_started,
    )?;
    if endpoint_options
        .stop_requested
        .load(std::sync::atomic::Ordering::Acquire)
    {
        return Ok(());
    }
    if !status.success() {
        return Err(LpmError::ExitCode(shell::exit_code(&status)));
    }

    if let Some(post_cmd) = post_command {
        env_vars.apply_npm_context_with_path(&context, "postdev", post_cmd, Some(&path));
        dotenv::validate_child_env_with_trusted(
            &mut env_vars,
            validator.as_ref(),
            eval_context,
            &path,
            validate_schema,
            broker_guard.trusted_env(),
        )?;
        let status = shell::spawn_shell_cancellable(
            &ShellCommand {
                command: post_cmd,
                cwd: project_dir,
                path: &path,
                envs: &env_vars.vars_for(project_dir, project_dir, post_cmd),
                remove_envs: &env_vars.removed_env_keys(),
            },
            &endpoint_options.stop_requested,
        )?;
        if endpoint_options.stop_requested.load(Ordering::Acquire) {
            return Ok(());
        }
        if !status.success() {
            return Err(script_phase_error(
                "postdev",
                &status,
                String::new(),
                String::new(),
            ));
        }
    }
    Ok(())
}

fn env_vars_contains_key(
    vars: &HashMap<String, String>,
    key: &str,
    case_insensitive: bool,
) -> bool {
    vars.contains_key(key)
        || (case_insensitive
            && vars
                .keys()
                .any(|existing| existing.eq_ignore_ascii_case(key)))
}

fn schema_provides_default_port(
    validator: Option<&lpm_env::EnvValidator<'_>>,
    context: lpm_env::EvalContext<'_>,
    case_insensitive: bool,
) -> bool {
    let Some(validator) = validator else {
        return false;
    };
    if validator.has_value_after_defaults("PORT", None, context) {
        return true;
    }
    case_insensitive
        && validator.schema().vars.keys().any(|key| {
            key.eq_ignore_ascii_case("PORT")
                && validator.has_value_after_defaults(key, None, context)
        })
}

fn should_apply_dev_default_port(
    vars: &HashMap<String, String>,
    inherited_port_present: bool,
    validator: Option<&lpm_env::EnvValidator<'_>>,
    context: lpm_env::EvalContext<'_>,
    case_insensitive: bool,
) -> bool {
    !env_vars_contains_key(vars, "PORT", case_insensitive)
        && !inherited_port_present
        && !schema_provides_default_port(validator, context, case_insensitive)
}

fn script_phase_error(
    phase: &str,
    status: &std::process::ExitStatus,
    stdout: String,
    stderr: String,
) -> LpmError {
    let stdout = lpm_common::secret_mask::mask_active_string(stdout);
    let stderr = lpm_common::secret_mask::mask_active_string(stderr);
    LpmError::ScriptPhase {
        phase: phase.to_string(),
        code: shell::exit_code(status),
        package: None,
        stdout,
        stderr,
    }
}

/// Result of a captured script execution.
pub struct ScriptOutput {
    /// Captured stdout (also displayed to terminal in real-time).
    pub stdout: String,
    /// Captured stderr (also displayed to terminal in real-time).
    pub stderr: String,
    /// True when live stdout capture stopped early (such as on `BrokenPipe`
    /// or an orphaned post-exit pipe), leaving `stdout` incomplete and
    /// unsuitable for task-cache storage.
    pub stdout_truncated: bool,
    /// True when stderr capture stopped early (such as an orphaned post-exit
    /// pipe), leaving `stderr` incomplete and unsuitable for task-cache storage.
    pub stderr_truncated: bool,
}

impl ScriptOutput {
    /// True when either stdout or stderr capture is incomplete and must not be
    /// stored in the task cache.
    pub const fn output_truncated(&self) -> bool {
        self.stdout_truncated || self.stderr_truncated
    }
}

/// Run a script with tee-captured stdout/stderr.
///
/// Like `run_script`, but captures output for caching while still streaming
/// to the terminal. The capture includes pre/post hooks.
pub fn run_script_captured(
    project_dir: &Path,
    script_name: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    bin_hint: &ManagedRuntimeHint,
) -> Result<ScriptOutput, LpmError> {
    run_script_captured_with_reserved_stdout(
        project_dir,
        script_name,
        extra_args,
        env_mode,
        bin_hint,
        false,
    )
}

/// Run package scripts and their hooks with live output on stderr when stdout is reserved.
pub fn run_script_captured_with_reserved_stdout(
    project_dir: &Path,
    script_name: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    bin_hint: &ManagedRuntimeHint,
    reserve_stdout: bool,
) -> Result<ScriptOutput, LpmError> {
    run_script_with_output(
        project_dir,
        script_name,
        extra_args,
        env_mode,
        bin_hint,
        true,
        |command, passive| {
            shell::spawn_shell_tee_with_reserved_stdout(command, reserve_stdout, passive)
        },
    )
    .map_err(without_echoed_output)
}

fn without_echoed_output(error: LpmError) -> LpmError {
    match error {
        LpmError::ScriptPhase {
            phase,
            code,
            package,
            ..
        } => LpmError::ScriptPhase {
            phase,
            code,
            package,
            stdout: String::new(),
            stderr: String::new(),
        },
        LpmError::ScriptWithOutput { code, .. } => LpmError::ExitCode(code),
        error => error,
    }
}

/// Run a script with fully captured output (no terminal echo).
///
/// Used by buffered parallel mode. Output is captured but NOT displayed
/// to the terminal — the caller prints it after the task completes.
pub fn run_script_buffered(
    project_dir: &Path,
    script_name: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    bin_hint: &ManagedRuntimeHint,
) -> Result<ScriptOutput, LpmError> {
    run_script_with_output(
        project_dir,
        script_name,
        extra_args,
        env_mode,
        bin_hint,
        true,
        shell::spawn_shell_capture_observed,
    )
}

fn run_script_with_output(
    project_dir: &Path,
    script_name: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    bin_hint: &ManagedRuntimeHint,
    observe_passive: bool,
    mut spawn: impl FnMut(
        &ShellCommand<'_>,
        Option<crate::passive_session::PassiveSessionConfig>,
    ) -> Result<shell::CapturedOutput, LpmError>,
) -> Result<ScriptOutput, LpmError> {
    let path = bin_path::build_path_with_bins_pre_resolved(project_dir, bin_hint)?;
    run_script_with_output_at_path(
        project_dir,
        script_name,
        extra_args,
        env_mode,
        &path,
        observe_passive,
        &mut spawn,
    )
}

/// Run a package script and its hooks within a workspace PATH boundary.
/// A shared signal scope prevents later hooks from starting after cancellation.
pub fn run_package_script_bounded(
    project_dir: &Path,
    boundary: &Path,
    script_name: &str,
    extra_args: &[String],
    bin_hint: &ManagedRuntimeHint,
    signals: &crate::execution::ExecutionSignals,
    capture: bool,
) -> Result<ScriptOutput, LpmError> {
    run_package_script_bounded_with_env(
        project_dir,
        boundary,
        script_name,
        extra_args,
        bin_hint,
        signals,
        capture,
        &[],
    )
}

/// Like [`run_package_script_bounded`], injecting `extra_env` into the spawned
/// script process (and its pre/post hooks).
#[expect(
    clippy::too_many_arguments,
    reason = "mirrors run_package_script_bounded with explicit child environment overrides"
)]
pub fn run_package_script_bounded_with_env(
    project_dir: &Path,
    boundary: &Path,
    script_name: &str,
    extra_args: &[String],
    bin_hint: &ManagedRuntimeHint,
    signals: &crate::execution::ExecutionSignals,
    capture: bool,
    extra_env: &[(&str, &std::ffi::OsStr)],
) -> Result<ScriptOutput, LpmError> {
    run_package_script_bounded_with_env_and_stdin(
        project_dir,
        boundary,
        script_name,
        extra_args,
        bin_hint,
        signals,
        capture,
        false,
        extra_env,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_package_script_bounded_with_env_and_stdin(
    project_dir: &Path,
    boundary: &Path,
    script_name: &str,
    extra_args: &[String],
    bin_hint: &ManagedRuntimeHint,
    signals: &crate::execution::ExecutionSignals,
    capture: bool,
    null_stdin: bool,
    extra_env: &[(&str, &std::ffi::OsStr)],
) -> Result<ScriptOutput, LpmError> {
    let mut capture_session = lpm_common::process_output::CaptureSession::default();
    let path = bin_path::build_path_with_bins_bounded(project_dir, boundary, bin_hint)?;
    run_script_with_output_at_path_bounded(
        project_dir,
        Some(boundary),
        script_name,
        extra_args,
        None,
        &path,
        false,
        |spec, _| {
            let mut prepared = shell::prepare_shell_command(spec)?;
            if capture || null_stdin {
                prepared.command.stdin(std::process::Stdio::null());
            }
            for (key, value) in extra_env {
                prepared.command.env(key, value);
            }
            if capture {
                signals.capture_in_session(&mut prepared.command, &mut capture_session)
            } else {
                let status = signals.run_with_arg0_and_stdin(
                    &mut prepared.command,
                    prepared.arg0.as_deref(),
                    null_stdin,
                )?;
                Ok(shell::CapturedOutput {
                    status,
                    stdout: String::new(),
                    stderr: String::new(),
                    stdout_truncated: false,
                    stderr_truncated: false,
                })
            }
        },
    )
}

fn run_script_with_output_at_path(
    project_dir: &Path,
    script_name: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    path: &str,
    observe_passive: bool,
    spawn: impl FnMut(
        &ShellCommand<'_>,
        Option<crate::passive_session::PassiveSessionConfig>,
    ) -> Result<shell::CapturedOutput, LpmError>,
) -> Result<ScriptOutput, LpmError> {
    run_script_with_output_at_path_bounded(
        project_dir,
        None,
        script_name,
        extra_args,
        env_mode,
        path,
        observe_passive,
        spawn,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper forwards bounded directory along with script execution inputs"
)]
fn run_script_with_output_at_path_bounded(
    project_dir: &Path,
    boundary: Option<&Path>,
    script_name: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    path: &str,
    observe_passive: bool,
    spawn: impl FnMut(
        &ShellCommand<'_>,
        Option<crate::passive_session::PassiveSessionConfig>,
    ) -> Result<shell::CapturedOutput, LpmError>,
) -> Result<ScriptOutput, LpmError> {
    let config = lpm_json::read_lpm_json_with_workspace_env_contract_typed(project_dir)
        .map_err(lpm_json::LpmJsonContractError::into_lpm_error)?;
    run_script_with_output_at_path_and_config_bounded(
        project_dir,
        boundary,
        script_name,
        extra_args,
        env_mode,
        path,
        config.as_ref(),
        observe_passive,
        spawn,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper carries script arguments, resolved config, and passive observation flag"
)]
fn run_script_with_output_at_path_and_config(
    project_dir: &Path,
    script_name: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    path: &str,
    config: Option<&lpm_json::LpmJsonConfig>,
    observe_passive: bool,
    spawn: impl FnMut(
        &ShellCommand<'_>,
        Option<crate::passive_session::PassiveSessionConfig>,
    ) -> Result<shell::CapturedOutput, LpmError>,
) -> Result<ScriptOutput, LpmError> {
    run_script_with_output_at_path_and_config_bounded(
        project_dir,
        None,
        script_name,
        extra_args,
        env_mode,
        path,
        config,
        observe_passive,
        spawn,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper carries script arguments, optional boundary, resolved config, and passive observation flag"
)]
fn run_script_with_output_at_path_and_config_bounded(
    project_dir: &Path,
    boundary: Option<&Path>,
    script_name: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    path: &str,
    config: Option<&lpm_json::LpmJsonConfig>,
    observe_passive: bool,
    mut spawn: impl FnMut(
        &ShellCommand<'_>,
        Option<crate::passive_session::PassiveSessionConfig>,
    ) -> Result<shell::CapturedOutput, LpmError>,
) -> Result<ScriptOutput, LpmError> {
    let validate_schema = !should_skip_env_validation();
    let validator = config
        .filter(|_| validate_schema)
        .and_then(|config| config.env_schema.as_ref())
        .map(lpm_env::EnvValidator::new);
    let ResolvedScript {
        command,
        scripts,
        context,
    } = resolve_script_command_with_config(
        project_dir,
        script_name,
        config,
        ScriptPreference::PackageScript,
    )?;
    let mut loaded = resolve_and_load_env_with_schema_validation(
        project_dir,
        script_name,
        env_mode,
        config,
        false,
        dotenv::OverridePolicy::Apply,
    )?;
    let _mask_guard = loaded.activate_masking();
    let loaded_env_name = loaded.env_name.clone();
    let eval_context = lpm_env::EvalContext {
        environment: loaded_env_name.as_deref().unwrap_or("default"),
        stage: lpm_env::EnvStage::for_script(script_name),
        service: None,
    };
    let mut environment = loaded.take_child_env()?;
    dotenv::announce_personal_overrides(
        &environment,
        loaded.env_name.as_deref().unwrap_or("default"),
    );
    mark_script_child_env(&mut environment);
    let _node_path_guard =
        scope_hidden_node_path_for_child_env(project_dir, boundary, &environment);
    environment.apply_npm_context_with_path(&context, script_name, &command, Some(path));
    dotenv::prevalidate_non_brokered_env(
        &environment,
        validator.as_ref(),
        eval_context,
        path,
        validate_schema,
    )?;
    let run_label = format!("lpm run {script_name}");
    let broker_guard = loaded.open_broker_session(
        project_dir,
        config,
        Some(&run_label),
        Some(&command),
        environment.vars(),
    )?;
    let (pre_command, post_command) = if hooks::has_any_hook(&scripts, script_name) {
        let hook_policy = hooks::HookPolicy::resolve(project_dir);
        (
            hook_policy.find_pre_hook(&scripts, script_name),
            hook_policy.find_post_hook(&scripts, script_name),
        )
    } else {
        (None, None)
    };
    if pre_command.is_some() {
        environment.apply_npm_context_with_path(&context, script_name, &command, Some(path));
        dotenv::validate_child_env_with_trusted(
            &mut environment,
            validator.as_ref(),
            eval_context,
            path,
            validate_schema,
            broker_guard.trusted_env(),
        )?;
    }
    let pre_name = hooks::pre_hook_name(script_name);
    let post_name = hooks::post_hook_name(script_name);
    let phases = [
        (pre_name.as_str(), pre_command),
        (script_name, Some(command.as_str())),
        (post_name.as_str(), post_command),
    ];
    let mut output = ScriptOutput {
        stdout: String::new(),
        stderr: String::new(),
        stdout_truncated: false,
        stderr_truncated: false,
    };
    for (phase, declared_command) in phases {
        let Some(declared_command) = declared_command else {
            continue;
        };
        environment.apply_npm_context_with_path(&context, phase, declared_command, Some(path));
        dotenv::validate_child_env_with_trusted(
            &mut environment,
            validator.as_ref(),
            eval_context,
            path,
            validate_schema,
            broker_guard.trusted_env(),
        )?;
        let full_command;
        let command = if phase == script_name {
            full_command = assemble_shell_command(
                declared_command,
                extra_args,
                project_dir,
                path,
                environment.vars(),
            )?;
            full_command.as_str()
        } else {
            declared_command
        };
        let passive_session = if observe_passive && phase == script_name {
            crate::passive_session::passive_config_if_eligible(
                project_dir,
                script_name,
                loaded_env_name.as_deref().or(env_mode),
                env_mode,
                !extra_args.is_empty(),
                || environment.override_count() > 0 || environment.overrides_identity().is_some(),
                config,
            )
        } else {
            None
        };
        let captured = match spawn(
            &ShellCommand {
                command,
                cwd: project_dir,
                path,
                envs: &environment.vars_for(project_dir, project_dir, command),
                remove_envs: &environment.removed_env_keys(),
            },
            passive_session,
        ) {
            Ok(captured) => captured,
            Err(LpmError::ExitCode(code)) => {
                return Err(LpmError::ScriptPhase {
                    phase: phase.to_string(),
                    code,
                    package: None,
                    stdout: output.stdout,
                    stderr: output.stderr,
                });
            }
            Err(error) => return Err(error),
        };
        output.stdout_truncated |= captured.stdout_truncated;
        output.stderr_truncated |= captured.stderr_truncated;
        shell::append_capped_output(&mut output.stdout, &captured.stdout);
        shell::append_capped_output(&mut output.stderr, &captured.stderr);
        if !captured.status.success() {
            return Err(script_phase_error(
                phase,
                &captured.status,
                output.stdout,
                output.stderr,
            ));
        }
    }
    Ok(output)
}

/// Run an explicit command with fully captured output (no terminal echo).
pub fn run_command_buffered(
    project_dir: &Path,
    command: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    bin_hint: &ManagedRuntimeHint,
) -> Result<ScriptOutput, LpmError> {
    run_command_buffered_named(
        project_dir,
        "",
        command,
        extra_args,
        env_mode,
        &[],
        bin_hint,
    )
}

pub fn run_task_command_buffered(
    project_dir: &Path,
    task_name: &str,
    command: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    bin_hint: &ManagedRuntimeHint,
) -> Result<ScriptOutput, LpmError> {
    run_command_buffered_named(
        project_dir,
        task_name,
        command,
        extra_args,
        env_mode,
        &[],
        bin_hint,
    )
}

/// Run an explicit command with fully captured output and additional env vars.
pub fn run_command_buffered_with_envs(
    project_dir: &Path,
    command: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    extra_envs: &[(String, String)],
    bin_hint: &ManagedRuntimeHint,
) -> Result<ScriptOutput, LpmError> {
    run_command_buffered_named(
        project_dir,
        "",
        command,
        extra_args,
        env_mode,
        extra_envs,
        bin_hint,
    )
}

fn run_command_buffered_named(
    project_dir: &Path,
    task_name: &str,
    command: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    extra_envs: &[(String, String)],
    bin_hint: &ManagedRuntimeHint,
) -> Result<ScriptOutput, LpmError> {
    let config = lpm_json::read_lpm_json_with_workspace_env_contract_typed(project_dir)
        .map_err(lpm_json::LpmJsonContractError::into_lpm_error)?;
    run_command_buffered_named_with_config(
        project_dir,
        task_name,
        command,
        extra_args,
        env_mode,
        extra_envs,
        bin_hint,
        config.as_ref(),
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "runner inputs include a caller-owned configuration snapshot"
)]
fn run_command_buffered_named_with_config(
    project_dir: &Path,
    task_name: &str,
    command: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    extra_envs: &[(String, String)],
    bin_hint: &ManagedRuntimeHint,
    config: Option<&lpm_json::LpmJsonConfig>,
) -> Result<ScriptOutput, LpmError> {
    let path = bin_path::build_path_with_bins_pre_resolved(project_dir, bin_hint)?;
    let validate_schema = !should_skip_env_validation();
    let validator = config
        .filter(|_| validate_schema)
        .and_then(|config| config.env_schema.as_ref())
        .map(lpm_env::EnvValidator::new);
    let mut loaded = resolve_and_load_env_with_schema_validation(
        project_dir,
        task_name,
        env_mode,
        config,
        false,
        dotenv::OverridePolicy::Apply,
    )?;
    let _mask_guard = loaded.activate_masking();
    let loaded_env_name = loaded.env_name.clone();
    let eval_context = lpm_env::EvalContext {
        environment: loaded_env_name.as_deref().unwrap_or("default"),
        stage: lpm_env::EnvStage::for_script(task_name),
        service: None,
    };
    let mut env_vars = loaded.take_child_env()?;
    dotenv::announce_personal_overrides(&env_vars, loaded_env_name.as_deref().unwrap_or("default"));
    for (key, value) in extra_envs {
        env_vars.insert_runtime(key.clone(), value.clone());
    }
    if !task_name.is_empty() {
        env_vars.apply_npm_context_with_path(
            &NpmScriptContext::load(project_dir, &std::env::current_dir()?)?,
            task_name,
            command,
            Some(&path),
        );
    }
    mark_script_child_env(&mut env_vars);
    let _node_path_guard = scope_hidden_node_path_for_child_env(project_dir, None, &env_vars);
    dotenv::prevalidate_non_brokered_env(
        &env_vars,
        validator.as_ref(),
        eval_context,
        &path,
        validate_schema,
    )?;
    let task_label = if task_name.is_empty() {
        "lpm task".to_owned()
    } else {
        format!("lpm task {task_name}")
    };
    let broker_guard = loaded.open_broker_session(
        project_dir,
        config,
        Some(&task_label),
        Some(command),
        env_vars.vars(),
    )?;
    dotenv::validate_child_env_with_trusted(
        &mut env_vars,
        validator.as_ref(),
        eval_context,
        &path,
        validate_schema,
        broker_guard.trusted_env(),
    )?;

    let full_cmd =
        assemble_shell_command(command, extra_args, project_dir, &path, env_vars.vars())?;

    let passive_session = crate::passive_session::passive_config_if_eligible(
        project_dir,
        task_name,
        loaded_env_name.as_deref().or(env_mode),
        env_mode,
        !extra_args.is_empty(),
        || env_vars.override_count() > 0 || env_vars.overrides_identity().is_some(),
        config,
    );
    let captured = shell::spawn_shell_capture_observed(
        &ShellCommand {
            command: &full_cmd,
            cwd: project_dir,
            path: &path,
            envs: &env_vars.vars_for(project_dir, project_dir, &full_cmd),
            remove_envs: &env_vars.removed_env_keys(),
        },
        passive_session,
    )?;

    if !captured.status.success() {
        return Err(LpmError::ScriptWithOutput {
            code: shell::exit_code(&captured.status),
            stdout: lpm_common::secret_mask::mask_active_string(captured.stdout),
            stderr: lpm_common::secret_mask::mask_active_string(captured.stderr),
        });
    }

    Ok(ScriptOutput {
        stdout: captured.stdout,
        stderr: captured.stderr,
        stdout_truncated: captured.stdout_truncated,
        stderr_truncated: captured.stderr_truncated,
    })
}

/// Run a script with prefixed live output (for streaming parallel mode).
pub fn run_script_prefixed(
    project_dir: &Path,
    script_name: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    prefix: &str,
    color: &str,
    bin_hint: &ManagedRuntimeHint,
) -> Result<ScriptOutput, LpmError> {
    run_script_with_output(
        project_dir,
        script_name,
        extra_args,
        env_mode,
        bin_hint,
        true,
        |command, passive| shell::spawn_shell_prefixed(command, prefix, color, passive),
    )
}

/// Run an explicit command with prefixed live output.
pub fn run_command_prefixed(
    project_dir: &Path,
    command: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    prefix: &str,
    color: &str,
    bin_hint: &ManagedRuntimeHint,
) -> Result<ScriptOutput, LpmError> {
    run_command_prefixed_named(
        project_dir,
        "",
        command,
        extra_args,
        env_mode,
        prefix,
        color,
        bin_hint,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "the runner boundary keeps the task, shell, environment, output, and runtime inputs explicit"
)]
pub fn run_task_command_prefixed(
    project_dir: &Path,
    task_name: &str,
    command: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    prefix: &str,
    color: &str,
    bin_hint: &ManagedRuntimeHint,
) -> Result<ScriptOutput, LpmError> {
    run_command_prefixed_named(
        project_dir,
        task_name,
        command,
        extra_args,
        env_mode,
        prefix,
        color,
        bin_hint,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "the runner boundary keeps the task, shell, environment, output, and runtime inputs explicit"
)]
fn run_command_prefixed_named(
    project_dir: &Path,
    task_name: &str,
    command: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    prefix: &str,
    color: &str,
    bin_hint: &ManagedRuntimeHint,
) -> Result<ScriptOutput, LpmError> {
    let config = lpm_json::read_lpm_json_with_workspace_env_contract_typed(project_dir)
        .map_err(lpm_json::LpmJsonContractError::into_lpm_error)?;
    run_command_prefixed_named_with_config(
        project_dir,
        task_name,
        command,
        extra_args,
        env_mode,
        prefix,
        color,
        bin_hint,
        config.as_ref(),
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "runner inputs include a caller-owned configuration snapshot"
)]
fn run_command_prefixed_named_with_config(
    project_dir: &Path,
    task_name: &str,
    command: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    prefix: &str,
    color: &str,
    bin_hint: &ManagedRuntimeHint,
    config: Option<&lpm_json::LpmJsonConfig>,
) -> Result<ScriptOutput, LpmError> {
    let path = bin_path::build_path_with_bins_pre_resolved(project_dir, bin_hint)?;
    let validate_schema = !should_skip_env_validation();
    let validator = config
        .filter(|_| validate_schema)
        .and_then(|config| config.env_schema.as_ref())
        .map(lpm_env::EnvValidator::new);
    let mut loaded = resolve_and_load_env_with_schema_validation(
        project_dir,
        task_name,
        env_mode,
        config,
        false,
        dotenv::OverridePolicy::Apply,
    )?;
    let _mask_guard = loaded.activate_masking();
    let loaded_env_name = loaded.env_name.clone();
    let eval_context = lpm_env::EvalContext {
        environment: loaded_env_name.as_deref().unwrap_or("default"),
        stage: lpm_env::EnvStage::for_script(task_name),
        service: None,
    };
    let mut env_vars = loaded.take_child_env()?;
    dotenv::announce_personal_overrides(&env_vars, loaded_env_name.as_deref().unwrap_or("default"));
    if !task_name.is_empty() {
        env_vars.apply_npm_context_with_path(
            &NpmScriptContext::load(project_dir, &std::env::current_dir()?)?,
            task_name,
            command,
            Some(&path),
        );
    }
    mark_script_child_env(&mut env_vars);
    let _node_path_guard = scope_hidden_node_path_for_child_env(project_dir, None, &env_vars);
    dotenv::prevalidate_non_brokered_env(
        &env_vars,
        validator.as_ref(),
        eval_context,
        &path,
        validate_schema,
    )?;
    let task_label = if task_name.is_empty() {
        "lpm task".to_owned()
    } else {
        format!("lpm task {task_name}")
    };
    let broker_guard = loaded.open_broker_session(
        project_dir,
        config,
        Some(&task_label),
        Some(command),
        env_vars.vars(),
    )?;
    dotenv::validate_child_env_with_trusted(
        &mut env_vars,
        validator.as_ref(),
        eval_context,
        &path,
        validate_schema,
        broker_guard.trusted_env(),
    )?;

    let full_cmd =
        assemble_shell_command(command, extra_args, project_dir, &path, env_vars.vars())?;

    let passive_session = crate::passive_session::passive_config_if_eligible(
        project_dir,
        task_name,
        loaded_env_name.as_deref().or(env_mode),
        env_mode,
        !extra_args.is_empty(),
        || env_vars.override_count() > 0 || env_vars.overrides_identity().is_some(),
        config,
    );
    let captured = shell::spawn_shell_prefixed(
        &ShellCommand {
            command: &full_cmd,
            cwd: project_dir,
            path: &path,
            envs: &env_vars.vars_for(project_dir, project_dir, &full_cmd),
            remove_envs: &env_vars.removed_env_keys(),
        },
        prefix,
        color,
        passive_session,
    )?;

    if !captured.status.success() {
        return Err(LpmError::ScriptWithOutput {
            code: shell::exit_code(&captured.status),
            stdout: lpm_common::secret_mask::mask_active_string(captured.stdout),
            stderr: lpm_common::secret_mask::mask_active_string(captured.stderr),
        });
    }

    Ok(ScriptOutput {
        stdout: captured.stdout,
        stderr: captured.stderr,
        stdout_truncated: captured.stdout_truncated,
        stderr_truncated: captured.stderr_truncated,
    })
}

/// Run an explicit command string (from lpm.json task config).
///
/// Unlike `run_script`, this does NOT look up package.json scripts —
/// it executes the given command directly with the same PATH, .env, and
/// vault environment as a normal script run. Pre/post hooks are not applied
/// since command tasks are not package.json scripts.
pub fn run_command(
    project_dir: &Path,
    command: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    bin_hint: &ManagedRuntimeHint,
) -> Result<(), LpmError> {
    run_command_named_with_envs(
        project_dir,
        "",
        command,
        extra_args,
        env_mode,
        &[],
        bin_hint,
    )
}

pub fn run_task_command(
    project_dir: &Path,
    task_name: &str,
    command: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    bin_hint: &ManagedRuntimeHint,
) -> Result<(), LpmError> {
    run_command_named_with_envs(
        project_dir,
        task_name,
        command,
        extra_args,
        env_mode,
        &[],
        bin_hint,
    )
}

/// Run an explicit command string with additional environment variables.
pub fn run_command_with_envs(
    project_dir: &Path,
    command: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    extra_envs: &[(String, String)],
    bin_hint: &ManagedRuntimeHint,
) -> Result<(), LpmError> {
    run_command_named_with_envs(
        project_dir,
        "",
        command,
        extra_args,
        env_mode,
        extra_envs,
        bin_hint,
    )
}

fn run_command_named_with_envs(
    project_dir: &Path,
    task_name: &str,
    command: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    extra_envs: &[(String, String)],
    bin_hint: &ManagedRuntimeHint,
) -> Result<(), LpmError> {
    let config = lpm_json::read_lpm_json_with_workspace_env_contract_typed(project_dir)
        .map_err(lpm_json::LpmJsonContractError::into_lpm_error)?;
    run_command_named_with_envs_and_config(
        project_dir,
        task_name,
        command,
        extra_args,
        env_mode,
        extra_envs,
        bin_hint,
        config.as_ref(),
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "runner inputs include a caller-owned configuration snapshot"
)]
fn run_command_named_with_envs_and_config(
    project_dir: &Path,
    task_name: &str,
    command: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    extra_envs: &[(String, String)],
    bin_hint: &ManagedRuntimeHint,
    config: Option<&lpm_json::LpmJsonConfig>,
) -> Result<(), LpmError> {
    let path = bin_path::build_path_with_bins_pre_resolved(project_dir, bin_hint)?;
    let validate_schema = !should_skip_env_validation();
    let validator = config
        .filter(|_| validate_schema)
        .and_then(|config| config.env_schema.as_ref())
        .map(lpm_env::EnvValidator::new);
    let mut loaded = resolve_and_load_env_with_schema_validation(
        project_dir,
        task_name,
        env_mode,
        config,
        false,
        dotenv::OverridePolicy::Apply,
    )?;
    let _mask_guard = loaded.activate_masking();
    let loaded_env_name = loaded.env_name.clone();
    let eval_context = lpm_env::EvalContext {
        environment: loaded_env_name.as_deref().unwrap_or("default"),
        stage: lpm_env::EnvStage::for_script(task_name),
        service: None,
    };
    let mut env_vars = loaded.take_child_env()?;
    dotenv::announce_personal_overrides(&env_vars, loaded_env_name.as_deref().unwrap_or("default"));
    for (key, value) in extra_envs {
        env_vars.insert_runtime(key.clone(), value.clone());
    }
    if !task_name.is_empty() {
        env_vars.apply_npm_context_with_path(
            &NpmScriptContext::load(project_dir, &std::env::current_dir()?)?,
            task_name,
            command,
            Some(&path),
        );
    }
    mark_script_child_env(&mut env_vars);
    let _node_path_guard = scope_hidden_node_path_for_child_env(project_dir, None, &env_vars);
    dotenv::prevalidate_non_brokered_env(
        &env_vars,
        validator.as_ref(),
        eval_context,
        &path,
        validate_schema,
    )?;
    let task_label = if task_name.is_empty() {
        "lpm task".to_owned()
    } else {
        format!("lpm task {task_name}")
    };
    let broker_guard = loaded.open_broker_session(
        project_dir,
        config,
        Some(&task_label),
        Some(command),
        env_vars.vars(),
    )?;
    dotenv::validate_child_env_with_trusted(
        &mut env_vars,
        validator.as_ref(),
        eval_context,
        &path,
        validate_schema,
        broker_guard.trusted_env(),
    )?;

    let full_cmd =
        assemble_shell_command(command, extra_args, project_dir, &path, env_vars.vars())?;

    let passive_session = crate::passive_session::passive_config_if_eligible(
        project_dir,
        task_name,
        loaded_env_name.as_deref().or(env_mode),
        env_mode,
        !extra_args.is_empty(),
        || env_vars.override_count() > 0 || env_vars.overrides_identity().is_some(),
        config,
    );
    let status = shell::spawn_shell_observed_with_extra_args(
        &ShellCommand {
            command: &full_cmd,
            cwd: project_dir,
            path: &path,
            envs: &env_vars.vars_for(project_dir, project_dir, &full_cmd),
            remove_envs: &env_vars.removed_env_keys(),
        },
        command,
        extra_args,
        passive_session,
    )?;

    if !status.success() {
        return Err(LpmError::ExitCode(shell::exit_code(&status)));
    }

    Ok(())
}

/// A configured project-local binary `Command` paired with the RAII masking
/// and Level-3 broker session guards that must outlive the spawned process.
pub struct BuiltLocalBinCommand {
    pub command: Command,
    _mask_guard: lpm_common::secret_mask::ActiveMaskGuard,
    _extra_mask_guard: Option<lpm_common::secret_mask::ActiveMaskGuard>,
    _broker_guard: crate::broker_session::BrokerRuntimeGuard,
}

impl std::fmt::Debug for BuiltLocalBinCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BuiltLocalBinCommand")
            .field("program", &self.command.get_program())
            .field(
                "has_broker_session",
                &self._broker_guard.session().is_some(),
            )
            .finish()
    }
}

impl std::ops::Deref for BuiltLocalBinCommand {
    type Target = Command;

    fn deref(&self) -> &Self::Target {
        &self.command
    }
}

impl std::ops::DerefMut for BuiltLocalBinCommand {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.command
    }
}

/// Build a direct process command for a project-local binary.
///
/// Resolves `command_name` only from `node_modules/.bin` directories discovered
/// from `project_dir` upward. The caller gets npm/pnpm-style local-bin PATH
/// precedence without a fallback to arbitrary system PATH executables.
pub fn build_local_bin_command(
    project_dir: &Path,
    command_name: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    no_env_check: bool,
    bin_hint: &ManagedRuntimeHint,
) -> Result<BuiltLocalBinCommand, LpmError> {
    require_local_bin_name(command_name)?;
    let bin_dirs = bin_path::find_bin_dirs(project_dir);
    let bin_path = resolve_local_bin_path_from_dirs(command_name, &bin_dirs)?;
    let path = bin_path::build_path_from_bin_dirs(project_dir, &bin_dirs, bin_hint)?;
    build_configured_local_bin_command(
        project_dir,
        None,
        bin_path,
        extra_args,
        env_mode,
        no_env_check,
        path,
        lpm_env::EnvStage::Runtime,
        None,
    )
}

/// Build a direct process command for a project-local binary without allowing
/// binary or PATH discovery above `boundary`.
pub fn build_local_bin_command_bounded(
    project_dir: &Path,
    boundary: &Path,
    command_name: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    no_env_check: bool,
    bin_hint: &ManagedRuntimeHint,
) -> Result<BuiltLocalBinCommand, LpmError> {
    build_local_bin_command_bounded_with_stage(
        project_dir,
        boundary,
        command_name,
        extra_args,
        env_mode,
        no_env_check,
        bin_hint,
        lpm_env::EnvStage::Runtime,
    )
}

/// Build a bounded local binary command with the caller's execution stage.
#[expect(clippy::too_many_arguments)]
pub fn build_local_bin_command_bounded_with_stage(
    project_dir: &Path,
    boundary: &Path,
    command_name: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    no_env_check: bool,
    bin_hint: &ManagedRuntimeHint,
    stage: lpm_env::EnvStage,
) -> Result<BuiltLocalBinCommand, LpmError> {
    build_local_bin_command_bounded_for_script(
        project_dir,
        boundary,
        command_name,
        extra_args,
        env_mode,
        no_env_check,
        bin_hint,
        stage,
        None,
    )
}

/// Build a bounded runtime runner (such as `bun` or `node`) resolved on the
/// project's bounded `PATH` with full `lpm.json` environment selection.
#[expect(clippy::too_many_arguments)]
pub fn build_runtime_bin_command_bounded_for_script(
    project_dir: &Path,
    boundary: &Path,
    command_name: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    no_env_check: bool,
    bin_hint: &ManagedRuntimeHint,
    stage: lpm_env::EnvStage,
    script_name: Option<&str>,
) -> Result<BuiltLocalBinCommand, LpmError> {
    require_local_bin_name(command_name)?;
    let path =
        bin_path::build_path_with_bins_bounded_without_node_gyp(project_dir, boundary, bin_hint)?;
    let bin_path =
        resolve_runtime_bin_on_path(command_name, project_dir, &path).ok_or_else(|| {
            LpmError::NotFound(format!(
                "runtime binary '{command_name}' was not found on PATH"
            ))
        })?;
    build_configured_local_bin_command(
        project_dir,
        Some(boundary),
        bin_path,
        extra_args,
        env_mode,
        no_env_check,
        path,
        stage,
        script_name,
    )
}

#[cfg(not(windows))]
fn resolve_runtime_bin_on_path(command_name: &str, cwd: &Path, path: &str) -> Option<PathBuf> {
    for segment in std::env::split_paths(path) {
        let dir = if segment.as_os_str().is_empty() {
            cwd.to_path_buf()
        } else if segment.is_relative() {
            cwd.join(&segment)
        } else {
            segment
        };
        let candidate = dir.join(command_name);
        if is_executable_file(&candidate) {
            return std::path::absolute(&candidate).ok();
        }
    }
    None
}

#[cfg(windows)]
fn resolve_runtime_bin_on_path(command_name: &str, cwd: &Path, path: &str) -> Option<PathBuf> {
    const DEFAULT_PATHEXT: &str = ".COM;.EXE;.BAT;.CMD";
    let pathext_raw = std::env::var("PATHEXT")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_PATHEXT.into());
    let pathext: Vec<String> = pathext_raw
        .split(';')
        .map(str::trim)
        .filter(|ext| ext.len() > 1 && ext.starts_with('.'))
        .map(str::to_owned)
        .collect();
    let has_ext = Path::new(command_name).extension().is_some();

    for segment in std::env::split_paths(path) {
        if segment.as_os_str().is_empty() {
            continue;
        }
        let dir = if segment.is_relative() {
            cwd.join(&segment)
        } else {
            segment
        };
        if has_ext {
            let candidate = dir.join(command_name);
            if candidate.is_file() {
                return std::path::absolute(&candidate).ok();
            }
        }
        for ext in &pathext {
            let candidate = dir.join(format!("{command_name}{ext}"));
            if candidate.is_file() {
                return std::path::absolute(&candidate).ok();
            }
        }
    }
    None
}

/// Build a bounded local runner with the environment selected by its script name.
#[expect(clippy::too_many_arguments)]
pub fn build_local_bin_command_bounded_for_script(
    project_dir: &Path,
    boundary: &Path,
    command_name: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    no_env_check: bool,
    bin_hint: &ManagedRuntimeHint,
    stage: lpm_env::EnvStage,
    script_name: Option<&str>,
) -> Result<BuiltLocalBinCommand, LpmError> {
    let bin_dirs = bin_path::find_bin_dirs_bounded(project_dir, boundary)?;
    let bin_path = resolve_local_bin_path_from_dirs(command_name, &bin_dirs)?;
    let path = bin_path::build_path_from_bin_dirs(project_dir, &bin_dirs, bin_hint)?;
    build_configured_local_bin_command(
        project_dir,
        Some(boundary),
        bin_path,
        extra_args,
        env_mode,
        no_env_check,
        path,
        stage,
        script_name,
    )
}

#[expect(clippy::too_many_arguments)]
fn build_configured_local_bin_command(
    project_dir: &Path,
    boundary: Option<&Path>,
    bin_path: PathBuf,
    extra_args: &[String],
    env_mode: Option<&str>,
    no_env_check: bool,
    path: String,
    stage: lpm_env::EnvStage,
    script_name: Option<&str>,
) -> Result<BuiltLocalBinCommand, LpmError> {
    let config = lpm_json::read_lpm_json_with_workspace_env_contract_typed(project_dir)
        .map_err(lpm_json::LpmJsonContractError::into_lpm_error)?;
    let environment::ResolvedScriptEnv {
        resolved,
        vault_env,
        inherited_outer,
        requested_label,
        ..
    } = environment::resolve_env_for_script_in_project(
        Some(project_dir),
        script_name,
        env_mode,
        config.as_ref(),
    )?;
    let load_mode = dotenv::resolved_load_mode(&resolved);
    let mut layers = dotenv::load_project_env_layers_with_vault_env_and_metadata(
        project_dir,
        load_mode,
        resolved.file_path.as_deref(),
        requested_label.as_deref(),
        config.as_ref(),
        dotenv::OverridePolicy::Apply,
        vault_env,
        inherited_outer.then_some(true),
    )?;
    let mut classification = layers.classify_hidden_values(
        load_mode.unwrap_or(lpm_env::DEFAULT_ENVIRONMENT),
        config
            .as_ref()
            .and_then(|config| config.env_schema.as_ref()),
    );
    if !layers.protection().is_protected() && environment::cron_log_policy_is_full() {
        classification.pattern_set = None;
    }
    let mask_guard = classification.pattern_set.map_or_else(
        lpm_common::secret_mask::ActiveMaskGuard::inactive,
        lpm_common::secret_mask::activate_for_session,
    );
    let extra_mask_context = environment::known_secret_masking_active().then(|| {
        (
            layers.protection().is_protected(),
            layers.vault_values().clone(),
            layers.overrides().set.clone(),
            environment::schema_secret_partition(
                config.as_ref().and_then(|c| c.env_schema.as_ref()),
            ),
        )
    });
    let mut env_vars = layers.take_child_env()?;
    let extra_mask_guard = extra_mask_context.and_then(
        |(is_protected, vault_values, overrides, (declared_secrets, declared_non_secrets))| {
            environment::activate_known_secret_masking_if_needed(
                &vault_values,
                &overrides,
                &env_vars,
                is_protected,
                &classification.hidden_keys,
                &declared_secrets,
                &declared_non_secrets,
            )
        },
    );
    mark_verified_deps_env(&mut env_vars);
    let validator = config
        .as_ref()
        .filter(|_| !no_env_check)
        .and_then(|config| config.env_schema.as_ref())
        .map(lpm_env::EnvValidator::new);
    let eval_context = lpm_env::EvalContext {
        environment: &resolved.canonical,
        stage,
        service: None,
    };
    dotenv::prevalidate_non_brokered_env(
        &env_vars,
        validator.as_ref(),
        eval_context,
        &path,
        !no_env_check,
    )?;
    let bin_label = bin_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("local-bin");
    let command_label = match script_name {
        Some(name) => format!("lpm {name}"),
        None => format!("lpm exec {bin_label}"),
    };
    let banner_hint = if extra_args.is_empty() {
        bin_label.to_owned()
    } else {
        format!("{bin_label} {}", extra_args.join(" "))
    };
    let local_domains = config
        .as_ref()
        .map(crate::local_domains::configured_hostnames)
        .unwrap_or_default();
    let workspace_ts_trusted = crate::exec::workspace_ts_runtime_trusted_env(project_dir);
    let broker_guard = crate::broker_session::BrokerRuntimeGuard::open_for_layers(
        project_dir,
        &resolved.canonical,
        layers.values_environment(),
        config.as_ref().and_then(|c| c.vault.as_deref()),
        layers.brokered(),
        layers.broker_binding_ids(),
        Some(&command_label),
        Some(&banner_hint),
        &local_domains,
        &workspace_ts_trusted,
        env_vars.vars(),
        crate::broker_session::BrokerPolicy::Open,
    )?;
    dotenv::announce_personal_overrides(&env_vars, &resolved.canonical);
    dotenv::validate_child_env_with_trusted(
        &mut env_vars,
        validator.as_ref(),
        eval_context,
        &path,
        !no_env_check,
        broker_guard.trusted_env(),
    )?;
    let stripped_vault_keys = env_vars.removed_env_keys().into_owned();
    let mut command_line = bin_label.to_owned();
    for argument in extra_args {
        command_line.push(' ');
        push_posix_quoted_arg(&mut command_line, argument);
    }
    let env_vars = env_vars
        .vars_for(project_dir, project_dir, &command_line)
        .into_owned();

    let mut command = Command::new(&bin_path);
    shell::strip_inherited_env_hooks(&mut command);
    command.env_remove(dotenv::LPM_INJECTED_ENV_MANIFEST);
    shell::strip_command_env_keys(&mut command, &stripped_vault_keys);
    command
        .args(extra_args)
        .current_dir(project_dir)
        .env("PATH", &path);
    if !env_vars.is_empty() {
        command.envs(&env_vars);
    }
    let preserve_inherited_node_path =
        !lpm_common::child_env::inherited_env_is_stripped_with_policy(
            "NODE_PATH",
            shell::active_child_env_policy(),
        );
    let resolved_node_path = bin_path::resolve_child_node_path_for_command(
        project_dir,
        boundary,
        &stripped_vault_keys,
        preserve_inherited_node_path,
    );
    resolved_node_path.apply_to_command(&mut command);

    Ok(BuiltLocalBinCommand {
        command,
        _mask_guard: mask_guard,
        _extra_mask_guard: extra_mask_guard,
        _broker_guard: broker_guard,
    })
}

/// Execute a project-local binary directly, with LPM env and PATH handling.
pub fn run_local_bin(
    project_dir: &Path,
    command_name: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    no_env_check: bool,
    bin_hint: &ManagedRuntimeHint,
) -> Result<(), LpmError> {
    let command = build_local_bin_command(
        project_dir,
        command_name,
        extra_args,
        env_mode,
        no_env_check,
        bin_hint,
    )?;
    run_built_local_bin_command(command)
}

/// Run a command from [`build_local_bin_command`], forwarding signals and
/// the child's exit code while keeping its RAII broker/masking guards alive.
pub fn run_built_local_bin_command(mut command: BuiltLocalBinCommand) -> Result<(), LpmError> {
    let signals = crate::execution::ExecutionSignals::new()?;
    let status = signals.run(&mut command)?;

    if !status.success() {
        return Err(LpmError::ExitCode(shell::exit_code(&status)));
    }

    Ok(())
}

/// Return whether `command_name` resolves to a project-local binary.
///
/// The lookup is intentionally the same `node_modules/.bin`-only resolution
/// used by [`run_local_bin`]; it never consults the inherited system PATH.
pub fn local_bin_exists(project_dir: &Path, command_name: &str) -> bool {
    resolve_local_bin_path(project_dir, command_name).is_ok()
}

/// Check that `command_name` names a project-local binary rather than a
/// file path, as `lpm exec` requires; the error is the message to show.
pub fn validate_local_bin_name(command_name: &str) -> Result<(), String> {
    if command_name.trim().is_empty() {
        return Err("`lpm exec` requires a project-local binary name".to_owned());
    }
    if is_path_like_command(command_name) {
        return Err(format!(
            "`lpm exec` runs project-local binaries, not file paths. Use `lpm {command_name}` to run a JS/TS source file directly."
        ));
    }
    Ok(())
}

fn require_local_bin_name(command_name: &str) -> Result<(), LpmError> {
    validate_local_bin_name(command_name).map_err(|message| LpmError::Usage {
        kind: lpm_common::UsageKind::InvalidValue,
        message,
    })
}

fn resolve_local_bin_path(project_dir: &Path, command_name: &str) -> Result<PathBuf, LpmError> {
    require_local_bin_name(command_name)?;

    let bin_dirs = bin_path::find_bin_dirs(project_dir);
    resolve_local_bin_path_from_dirs(command_name, &bin_dirs)
}

/// Build a bounded project-local tool command (e.g. local Node `oxlint`)
/// with bounded `node_modules/.bin` + managed runtime `PATH` and `NODE_PATH`
/// handling, without loading `.env`, Vault secrets, broker sessions, or
/// runtime `env_schema` validation.
pub fn build_local_tool_command_bounded(
    project_dir: &Path,
    boundary: &Path,
    command_name: &str,
    extra_args: &[String],
    bin_hint: &ManagedRuntimeHint,
) -> Result<Command, LpmError> {
    let bin_dirs = bin_path::find_bin_dirs_bounded(project_dir, boundary)?;
    let bin_path = resolve_local_bin_path_from_dirs(command_name, &bin_dirs)?;
    let path = bin_path::build_path_from_bin_dirs(project_dir, &bin_dirs, bin_hint)?;
    let mut command = Command::new(&bin_path);
    shell::strip_inherited_env_hooks(&mut command);
    command.env_remove(dotenv::LPM_INJECTED_ENV_MANIFEST);
    command
        .args(extra_args)
        .current_dir(project_dir)
        .env("PATH", &path);
    let preserve_inherited_node_path =
        !lpm_common::child_env::inherited_env_is_stripped_with_policy(
            "NODE_PATH",
            shell::active_child_env_policy(),
        );
    let resolved_node_path = bin_path::resolve_child_node_path_for_command(
        project_dir,
        Some(boundary),
        &[],
        preserve_inherited_node_path,
    );
    resolved_node_path.apply_to_command(&mut command);
    Ok(command)
}

/// Resolve a project-local executable without searching above the project or workspace boundary.
pub fn resolve_local_bin_path_bounded(
    project_dir: &Path,
    boundary: &Path,
    command_name: &str,
) -> Result<PathBuf, LpmError> {
    let bin_dirs = bin_path::find_bin_dirs_bounded(project_dir, boundary)?;
    resolve_local_bin_path_from_dirs(command_name, &bin_dirs)
}

fn resolve_local_bin_path_from_dirs(
    command_name: &str,
    bin_dirs: &[PathBuf],
) -> Result<PathBuf, LpmError> {
    require_local_bin_name(command_name)?;

    let candidate_names = local_bin_candidate_names(command_name);
    for bin_dir in bin_dirs {
        for candidate_name in &candidate_names {
            let candidate = bin_dir.join(candidate_name);
            if is_executable_file(&candidate) {
                return Ok(candidate);
            }
        }
    }

    let searched = if bin_dirs.is_empty() {
        "no node_modules/.bin directories were found".to_string()
    } else {
        format!(
            "searched {}",
            bin_dirs
                .iter()
                .map(|dir| dir.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    Err(LpmError::NotFound(format!(
        "project-local binary '{command_name}' was not found ({searched}). Run `lpm install` to link dependencies, or use `lpm dlx <pkg>` to run a package without adding it to the project."
    )))
}

fn is_path_like_command(command_name: &str) -> bool {
    command_name.contains('/')
        || command_name.contains('\\')
        || Path::new(command_name).is_absolute()
}

fn local_bin_candidate_names(command_name: &str) -> Vec<String> {
    local_bin_candidate_names_for_platform(command_name, cfg!(windows))
}

fn local_bin_candidate_names_for_platform(command_name: &str, windows: bool) -> Vec<String> {
    if !windows || Path::new(command_name).extension().is_some() {
        return vec![command_name.to_string()];
    }
    ["cmd", "exe", "bat", ""]
        .iter()
        .map(|ext| {
            if ext.is_empty() {
                command_name.to_string()
            } else {
                format!("{command_name}.{ext}")
            }
        })
        .collect()
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;

    std::fs::metadata(path)
        .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

/// Run an explicit command with tee-captured output (for caching).
pub fn run_command_captured(
    project_dir: &Path,
    command: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    bin_hint: &ManagedRuntimeHint,
) -> Result<ScriptOutput, LpmError> {
    run_command_captured_named(
        project_dir,
        "",
        command,
        extra_args,
        env_mode,
        bin_hint,
        false,
    )
}

pub fn run_task_command_captured(
    project_dir: &Path,
    task_name: &str,
    command: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    bin_hint: &ManagedRuntimeHint,
) -> Result<ScriptOutput, LpmError> {
    run_command_captured_named(
        project_dir,
        task_name,
        command,
        extra_args,
        env_mode,
        bin_hint,
        false,
    )
}

pub fn run_task_command_captured_with_reserved_stdout(
    project_dir: &Path,
    task_name: &str,
    command: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    bin_hint: &ManagedRuntimeHint,
    reserve_stdout: bool,
) -> Result<ScriptOutput, LpmError> {
    run_command_captured_named(
        project_dir,
        task_name,
        command,
        extra_args,
        env_mode,
        bin_hint,
        reserve_stdout,
    )
}

fn run_command_captured_named(
    project_dir: &Path,
    task_name: &str,
    command: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    bin_hint: &ManagedRuntimeHint,
    reserve_stdout: bool,
) -> Result<ScriptOutput, LpmError> {
    let config = lpm_json::read_lpm_json_with_workspace_env_contract_typed(project_dir)
        .map_err(lpm_json::LpmJsonContractError::into_lpm_error)?;
    run_command_captured_named_with_config(
        project_dir,
        task_name,
        command,
        extra_args,
        env_mode,
        bin_hint,
        reserve_stdout,
        config.as_ref(),
        false,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "runner inputs include a caller-owned configuration snapshot"
)]
fn run_command_captured_named_with_config(
    project_dir: &Path,
    task_name: &str,
    command: &str,
    extra_args: &[String],
    env_mode: Option<&str>,
    bin_hint: &ManagedRuntimeHint,
    reserve_stdout: bool,
    config: Option<&lpm_json::LpmJsonConfig>,
    retain_error_output: bool,
) -> Result<ScriptOutput, LpmError> {
    let path = bin_path::build_path_with_bins_pre_resolved(project_dir, bin_hint)?;
    let validate_schema = !should_skip_env_validation();
    let validator = config
        .filter(|_| validate_schema)
        .and_then(|config| config.env_schema.as_ref())
        .map(lpm_env::EnvValidator::new);
    let mut loaded = resolve_and_load_env_with_schema_validation(
        project_dir,
        task_name,
        env_mode,
        config,
        false,
        dotenv::OverridePolicy::Apply,
    )?;
    let _mask_guard = loaded.activate_masking();
    let loaded_env_name = loaded.env_name.clone();
    let eval_context = lpm_env::EvalContext {
        environment: loaded_env_name.as_deref().unwrap_or("default"),
        stage: lpm_env::EnvStage::for_script(task_name),
        service: None,
    };
    let mut env_vars = loaded.take_child_env()?;
    dotenv::announce_personal_overrides(&env_vars, loaded_env_name.as_deref().unwrap_or("default"));
    if !task_name.is_empty() {
        env_vars.apply_npm_context_with_path(
            &NpmScriptContext::load(project_dir, &std::env::current_dir()?)?,
            task_name,
            command,
            Some(&path),
        );
    }
    mark_script_child_env(&mut env_vars);
    let _node_path_guard = scope_hidden_node_path_for_child_env(project_dir, None, &env_vars);
    dotenv::prevalidate_non_brokered_env(
        &env_vars,
        validator.as_ref(),
        eval_context,
        &path,
        validate_schema,
    )?;
    let task_label = if task_name.is_empty() {
        "lpm task".to_owned()
    } else {
        format!("lpm task {task_name}")
    };
    let broker_guard = loaded.open_broker_session(
        project_dir,
        config,
        Some(&task_label),
        Some(command),
        env_vars.vars(),
    )?;
    dotenv::validate_child_env_with_trusted(
        &mut env_vars,
        validator.as_ref(),
        eval_context,
        &path,
        validate_schema,
        broker_guard.trusted_env(),
    )?;

    let full_cmd =
        assemble_shell_command(command, extra_args, project_dir, &path, env_vars.vars())?;

    let passive_session = crate::passive_session::passive_config_if_eligible(
        project_dir,
        task_name,
        loaded_env_name.as_deref().or(env_mode),
        env_mode,
        !extra_args.is_empty(),
        || env_vars.override_count() > 0 || env_vars.overrides_identity().is_some(),
        config,
    );
    let captured = shell::spawn_shell_tee_with_reserved_stdout(
        &ShellCommand {
            command: &full_cmd,
            cwd: project_dir,
            path: &path,
            envs: &env_vars.vars_for(project_dir, project_dir, &full_cmd),
            remove_envs: &env_vars.removed_env_keys(),
        },
        reserve_stdout,
        passive_session,
    )?;

    if !captured.status.success() {
        let code = shell::exit_code(&captured.status);
        if retain_error_output {
            return Err(LpmError::ScriptWithOutput {
                code,
                stdout: captured.stdout,
                stderr: captured.stderr,
            });
        }
        return Err(LpmError::ExitCode(code));
    }

    Ok(ScriptOutput {
        stdout: captured.stdout,
        stderr: captured.stderr,
        stdout_truncated: captured.stdout_truncated,
        stderr_truncated: captured.stderr_truncated,
    })
}

/// Resolve a development command, preferring an explicit lpm.json task command.
pub fn script_command(project_dir: &Path, script_name: &str) -> Result<String, LpmError> {
    let config = lpm_json::read_lpm_json_for_task(project_dir)?;
    script_command_with_config(project_dir, script_name, config.as_ref())
}

pub fn script_command_with_config(
    project_dir: &Path,
    script_name: &str,
    config: Option<&lpm_json::LpmJsonConfig>,
) -> Result<String, LpmError> {
    resolve_script_command_with_config(
        project_dir,
        script_name,
        config,
        ScriptPreference::TaskCommand,
    )
    .map(|resolved| resolved.command)
}

/// Resolve a script command from package.json or lpm.json tasks.
///
/// Lookup order:
/// 1. `package.json` scripts (standard npm convention)
/// 2. `lpm.json` tasks with a `command` field (pure lpm.json projects)
///
/// Returns `(script_command, all_scripts_map)` for hook resolution.
struct ResolvedScript {
    command: String,
    scripts: HashMap<String, String>,
    context: NpmScriptContext,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScriptPreference {
    PackageScript,
    TaskCommand,
}

fn resolve_script_command_with_config(
    project_dir: &Path,
    script_name: &str,
    lpm_config: Option<&lpm_json::LpmJsonConfig>,
    preference: ScriptPreference,
) -> Result<ResolvedScript, LpmError> {
    resolve_script_command_with_config_and_package(
        project_dir,
        script_name,
        lpm_config,
        None,
        preference,
    )
}

fn resolve_script_command_with_config_and_package(
    project_dir: &Path,
    script_name: &str,
    lpm_config: Option<&lpm_json::LpmJsonConfig>,
    preloaded_package: Option<&lpm_workspace::PackageJson>,
    preference: ScriptPreference,
) -> Result<ResolvedScript, LpmError> {
    let owned_package;
    let package: Option<&lpm_workspace::PackageJson> = match preloaded_package {
        Some(pkg) => Some(pkg),
        None => {
            let pkg_json_path = project_dir.join("package.json");
            owned_package = match read_package_json(&pkg_json_path) {
                Ok(package) => Some(package),
                Err(lpm_workspace::WorkspaceError::NotFound(_)) => None,
                Err(error) => {
                    return Err(LpmError::PackageJson(format!(
                        "failed to read package.json: {error}"
                    )));
                }
            };
            owned_package.as_ref()
        }
    };

    let context = NpmScriptContext::from_package(package, project_dir, &std::env::current_dir()?);

    let task_command = lpm_config
        .and_then(|config| config.tasks.get(script_name))
        .and_then(|task| task.command.as_ref());

    if (preference == ScriptPreference::PackageScript || task_command.is_none())
        && let Some(pkg) = package
        && let Some(command) = pkg.scripts.get(script_name)
    {
        return Ok(ResolvedScript {
            command: command.clone(),
            scripts: pkg.scripts.clone(),
            context,
        });
    }

    if let Some(command) = task_command {
        return Ok(ResolvedScript {
            command: command.clone(),
            scripts: HashMap::new(),
            context,
        });
    }

    // Neither package.json nor lpm.json had the script
    let task_names = lpm_config.into_iter().flat_map(|config| {
        config
            .tasks
            .iter()
            .filter(|(_, task)| task.command.is_some())
            .map(|(name, _)| name.as_str())
    });
    match package {
        Some(pkg) => Err(script_not_found_error(
            script_name,
            pkg.scripts.keys().map(String::as_str).chain(task_names),
        )),
        None => {
            let mut task_names = task_names.peekable();
            if task_names.peek().is_none() {
                Err(LpmError::NotFound(format!(
                    "no '{script_name}' command configured; add scripts.{script_name} to package.json or tasks.{script_name}.command to lpm.json"
                )))
            } else {
                Err(script_not_found_error(script_name, task_names))
            }
        }
    }
}

/// Validate that an env mode string is safe to use in path construction.
///
/// Rejects modes containing path separators, parent-directory traversal,
/// null bytes, or empty strings — preventing path injection via lpm.json.
///
/// Validation is now performed inside `dotenv::load_project_env`. This function
/// is retained for backward compatibility with existing tests.
#[cfg(test)]
fn validate_env_mode(mode: &str) -> bool {
    !mode.is_empty()
        && !mode.contains('/')
        && !mode.contains('\\')
        && !mode.contains("..")
        && !mode.contains('\0')
}

/// Where the definition `lpm run <name>` runs comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptSource {
    PackageJson,
    LpmJson,
}

impl ScriptSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PackageJson => "package.json",
            Self::LpmJson => "lpm.json",
        }
    }
}

/// A name `lpm run <name>` accepts and what it runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedScript {
    pub name: String,
    /// The command it runs; `None` for an lpm.json task that only runs its
    /// `dependsOn`.
    pub command: Option<String>,
    pub source: ScriptSource,
}

/// The names `lpm run <name>` accepts, sorted: package.json scripts, and
/// lpm.json tasks with a command or a `dependsOn`, without hidden names. A
/// task's command runs instead of a package.json script of the same name,
/// as `lpm run` runs it; a task with only a `dependsOn` doesn't replace one.
pub fn list_scripts(project_dir: &Path) -> Result<Vec<ListedScript>, LpmError> {
    let pkg_json_path = project_dir.join("package.json");
    let package_scripts = match read_package_json(&pkg_json_path) {
        Ok(pkg) => pkg.scripts,
        Err(lpm_workspace::WorkspaceError::NotFound(_)) => HashMap::new(),
        Err(error) => {
            return Err(LpmError::PackageJson(format!(
                "failed to read package.json: {error}"
            )));
        }
    };
    let config = lpm_json::read_lpm_json_for_task(project_dir)?;
    let tasks = config.as_ref().map(|config| &config.tasks);

    let mut listed: HashMap<String, ListedScript> =
        HashMap::with_capacity(package_scripts.len() + tasks.map_or(0, HashMap::len));
    for (name, command) in package_scripts {
        if !is_hidden_script_name(&name) {
            listed.insert(
                name.clone(),
                ListedScript {
                    name,
                    command: Some(command),
                    source: ScriptSource::PackageJson,
                },
            );
        }
    }
    for (name, task) in tasks.into_iter().flatten() {
        if is_hidden_script_name(name) {
            continue;
        }
        if let Some(command) = &task.command {
            listed.insert(
                name.clone(),
                ListedScript {
                    name: name.clone(),
                    command: Some(command.clone()),
                    source: ScriptSource::LpmJson,
                },
            );
        } else if !task.depends_on.is_empty() {
            listed.entry(name.clone()).or_insert_with(|| ListedScript {
                name: name.clone(),
                command: None,
                source: ScriptSource::LpmJson,
            });
        }
    }

    if listed.is_empty() {
        return Err(LpmError::NotFound(
            "no scripts found in package.json or lpm.json".into(),
        ));
    }

    let mut scripts: Vec<ListedScript> = listed.into_values().collect();
    scripts.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    Ok(scripts)
}

/// Build a descriptive "script not found" error with the scripts and
/// lpm.json task commands that could run instead.
fn script_not_found_error<'a>(
    script_name: &str,
    runnable: impl Iterator<Item = &'a str>,
) -> LpmError {
    let mut defined_any = false;
    let mut available: Vec<&str> = runnable
        .inspect(|_| defined_any = true)
        .filter(|name| !is_hidden_script_name(name))
        .collect();
    if !defined_any {
        return LpmError::NotFound(format!(
            "script '{script_name}' not found — no scripts defined in package.json or lpm.json"
        ));
    }
    if available.is_empty() {
        return LpmError::NotFound(format!(
            "script '{script_name}' not found — no visible scripts defined in package.json or lpm.json"
        ));
    }
    available.sort_unstable();
    available.dedup();

    LpmError::NotFound(format!(
        "script '{script_name}' not found. Available: {}. Run `lpm run` to list scripts.",
        available.join(", ")
    ))
}

/// Execute a package script using the configuration and manifest snapshot retained by the caller.
pub fn run_script_with_config_and_package(
    project_dir: &Path,
    name: &str,
    args: &[String],
    mode: Option<&str>,
    hint: &ManagedRuntimeHint,
    config: Option<&lpm_json::LpmJsonConfig>,
    package: Option<&lpm_workspace::PackageJson>,
) -> Result<(), LpmError> {
    run_script_with_envs_config_and_package(
        project_dir,
        name,
        args,
        mode,
        &[],
        hint,
        config,
        package,
    )
}

/// Execute a package script using the configuration snapshot retained by the caller.
pub fn run_script_with_config(
    project_dir: &Path,
    name: &str,
    args: &[String],
    mode: Option<&str>,
    hint: &ManagedRuntimeHint,
    config: Option<&lpm_json::LpmJsonConfig>,
) -> Result<(), LpmError> {
    run_script_with_envs_and_config(project_dir, name, args, mode, &[], hint, config)
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper carries script arguments, output policy, and passive observation flag"
)]
fn run_script_output_with_config(
    project_dir: &Path,
    name: &str,
    args: &[String],
    mode: Option<&str>,
    hint: &ManagedRuntimeHint,
    config: Option<&lpm_json::LpmJsonConfig>,
    observe_passive: bool,
    spawn: impl FnMut(
        &ShellCommand<'_>,
        Option<crate::passive_session::PassiveSessionConfig>,
    ) -> Result<shell::CapturedOutput, LpmError>,
) -> Result<ScriptOutput, LpmError> {
    let path = bin_path::build_path_with_bins_pre_resolved(project_dir, hint)?;
    run_script_with_output_at_path_and_config(
        project_dir,
        name,
        args,
        mode,
        &path,
        config,
        observe_passive,
        spawn,
    )
}

pub fn run_script_captured_with_config(
    project_dir: &Path,
    name: &str,
    args: &[String],
    mode: Option<&str>,
    hint: &ManagedRuntimeHint,
    reserve_stdout: bool,
    config: Option<&lpm_json::LpmJsonConfig>,
) -> Result<ScriptOutput, LpmError> {
    run_script_captured_with_config_retaining_error(
        project_dir,
        name,
        args,
        mode,
        hint,
        reserve_stdout,
        config,
    )
    .map_err(without_echoed_output)
}

/// Like [`run_script_captured_with_config`], streaming live output via the tee
/// path (preserving stdin and real-time output), but retaining captured output
/// on failure errors so JSON reporters can build `failure_tail` without
/// re-printing to the terminal.
pub fn run_script_captured_with_config_retaining_error(
    project_dir: &Path,
    name: &str,
    args: &[String],
    mode: Option<&str>,
    hint: &ManagedRuntimeHint,
    reserve_stdout: bool,
    config: Option<&lpm_json::LpmJsonConfig>,
) -> Result<ScriptOutput, LpmError> {
    run_script_output_with_config(
        project_dir,
        name,
        args,
        mode,
        hint,
        config,
        true,
        |command, passive| {
            shell::spawn_shell_tee_with_reserved_stdout(command, reserve_stdout, passive)
        },
    )
}
pub fn run_script_buffered_with_config(
    project_dir: &Path,
    name: &str,
    args: &[String],
    mode: Option<&str>,
    hint: &ManagedRuntimeHint,
    config: Option<&lpm_json::LpmJsonConfig>,
) -> Result<ScriptOutput, LpmError> {
    run_script_output_with_config(
        project_dir,
        name,
        args,
        mode,
        hint,
        config,
        true,
        shell::spawn_shell_capture_observed,
    )
}
#[expect(
    clippy::too_many_arguments,
    reason = "streaming execution accepts output labels and a configuration snapshot"
)]
pub fn run_script_prefixed_with_config(
    project_dir: &Path,
    name: &str,
    args: &[String],
    mode: Option<&str>,
    prefix: &str,
    color: &str,
    hint: &ManagedRuntimeHint,
    config: Option<&lpm_json::LpmJsonConfig>,
) -> Result<ScriptOutput, LpmError> {
    run_script_output_with_config(
        project_dir,
        name,
        args,
        mode,
        hint,
        config,
        true,
        |command, passive| shell::spawn_shell_prefixed(command, prefix, color, passive),
    )
}
pub fn run_task_command_with_config(
    project_dir: &Path,
    name: &str,
    command: &str,
    args: &[String],
    mode: Option<&str>,
    hint: &ManagedRuntimeHint,
    config: Option<&lpm_json::LpmJsonConfig>,
) -> Result<(), LpmError> {
    run_command_named_with_envs_and_config(
        project_dir,
        name,
        command,
        args,
        mode,
        &[],
        hint,
        config,
    )
}
pub fn run_task_command_buffered_with_config(
    project_dir: &Path,
    name: &str,
    command: &str,
    args: &[String],
    mode: Option<&str>,
    hint: &ManagedRuntimeHint,
    config: Option<&lpm_json::LpmJsonConfig>,
) -> Result<ScriptOutput, LpmError> {
    run_command_buffered_named_with_config(
        project_dir,
        name,
        command,
        args,
        mode,
        &[],
        hint,
        config,
    )
}
#[expect(
    clippy::too_many_arguments,
    reason = "captured execution accepts output policy and a configuration snapshot"
)]
pub fn run_task_command_captured_with_config(
    project_dir: &Path,
    name: &str,
    command: &str,
    args: &[String],
    mode: Option<&str>,
    hint: &ManagedRuntimeHint,
    reserve_stdout: bool,
    config: Option<&lpm_json::LpmJsonConfig>,
) -> Result<ScriptOutput, LpmError> {
    run_command_captured_named_with_config(
        project_dir,
        name,
        command,
        args,
        mode,
        hint,
        reserve_stdout,
        config,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_task_command_captured_with_config_retaining_error(
    project_dir: &Path,
    name: &str,
    command: &str,
    args: &[String],
    mode: Option<&str>,
    hint: &ManagedRuntimeHint,
    reserve_stdout: bool,
    config: Option<&lpm_json::LpmJsonConfig>,
) -> Result<ScriptOutput, LpmError> {
    run_command_captured_named_with_config(
        project_dir,
        name,
        command,
        args,
        mode,
        hint,
        reserve_stdout,
        config,
        true,
    )
}
#[expect(
    clippy::too_many_arguments,
    reason = "streaming execution accepts output labels and a configuration snapshot"
)]
pub fn run_task_command_prefixed_with_config(
    project_dir: &Path,
    name: &str,
    command: &str,
    args: &[String],
    mode: Option<&str>,
    prefix: &str,
    color: &str,
    hint: &ManagedRuntimeHint,
    config: Option<&lpm_json::LpmJsonConfig>,
) -> Result<ScriptOutput, LpmError> {
    run_command_prefixed_named_with_config(
        project_dir,
        name,
        command,
        args,
        mode,
        prefix,
        color,
        hint,
        config,
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn windows_local_bin_candidates_prefer_cmd_shims_over_posix_scripts() {
        assert_eq!(
            super::local_bin_candidate_names_for_platform("tsdown", true)[0],
            "tsdown.cmd"
        );
    }

    use super::*;
    use crate::bin_path::ManagedRuntimeHint::Unknown;
    use crate::test_support::{script_creating_file, script_expecting_env};
    use std::fs;

    fn write_package_scripts(project_dir: &Path, scripts: &[(&str, &str)]) {
        let scripts: serde_json::Map<String, serde_json::Value> = scripts
            .iter()
            .map(|(name, command)| ((*name).to_string(), (*command).into()))
            .collect();
        fs::write(
            project_dir.join("package.json"),
            serde_json::to_vec(&serde_json::json!({ "scripts": scripts })).unwrap(),
        )
        .unwrap();
    }

    #[cfg(unix)]
    fn make_executable(path: &Path) {
        use std::os::unix::fs::PermissionsExt;

        let mut permissions = fs::metadata(path).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(path, permissions).unwrap();
    }

    #[cfg(not(unix))]
    fn make_executable(_path: &Path) {}

    fn write_local_bin(project_dir: &Path, name: &str) -> PathBuf {
        let bin_dir = project_dir.join("node_modules").join(".bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let bin_path = if cfg!(windows) {
            bin_dir.join(format!("{name}.cmd"))
        } else {
            bin_dir.join(name)
        };
        let script = if cfg!(windows) {
            "@echo off\r\necho local-bin %*\r\n"
        } else {
            "#!/bin/sh\necho local-bin \"$@\"\n"
        };
        fs::write(&bin_path, script).unwrap();
        make_executable(&bin_path);
        bin_path
    }

    fn dev_endpoint_options(
        stop_requested: bool,
        endpoint_reported: &Arc<AtomicBool>,
    ) -> DevScriptEndpointOptions {
        let endpoint_reported = Arc::clone(endpoint_reported);
        DevScriptEndpointOptions {
            requested_port: None,
            default_port: None,
            default_envs: Vec::new(),
            discovery: shell::EndpointDiscovery::required(false),
            stop_requested: Arc::new(AtomicBool::new(stop_requested)),
            on_endpoint: Box::new(move |_| endpoint_reported.store(true, Ordering::Release)),
            on_shutdown_started: None,
            on_environment_loaded: None,
        }
    }

    /// A stop that came while lpm loaded the environment ends the session
    /// before the dev server starts, rather than starting it only to end it.
    #[test]
    fn a_dev_session_stopped_before_its_server_starts_never_starts_it() {
        let dir = tempfile::tempdir().unwrap();
        write_package_scripts(dir.path(), &[("dev", &script_creating_file("started"))]);
        let endpoint_reported = Arc::new(AtomicBool::new(false));

        run_dev_script_with_envs_and_config(
            dir.path(),
            &[],
            None,
            &[],
            &Unknown,
            None,
            dev_endpoint_options(true, &endpoint_reported),
        )
        .unwrap();

        assert!(
            !endpoint_reported.load(Ordering::Acquire),
            "the dev server was started after the stop"
        );
        assert!(!dir.path().join("started").exists());
    }

    #[test]
    fn a_dev_session_runs_its_server_when_nothing_stopped_it() {
        let dir = tempfile::tempdir().unwrap();
        write_package_scripts(dir.path(), &[("dev", &script_creating_file("started"))]);
        let endpoint_reported = Arc::new(AtomicBool::new(false));

        run_dev_script_with_envs_and_config(
            dir.path(),
            &[],
            None,
            &[],
            &Unknown,
            None,
            dev_endpoint_options(false, &endpoint_reported),
        )
        .unwrap();

        assert!(endpoint_reported.load(Ordering::Acquire));
        assert!(dir.path().join("started").exists());
    }

    #[test]
    fn run_simple_script() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"scripts": {"hello": "echo hello-from-script"}}"#,
        )
        .unwrap();

        let result = run_script(dir.path(), "hello", &[], None, &Unknown);
        assert!(result.is_ok());
    }

    #[test]
    fn run_script_with_extra_args() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"scripts": {"greet": "echo"}}"#,
        )
        .unwrap();

        let result = run_script(dir.path(), "greet", &["world".into()], None, &Unknown);
        assert!(result.is_ok());
    }

    #[test]
    fn run_nonexistent_script_errors() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"scripts": {"build": "echo build"}}"#,
        )
        .unwrap();

        let result = run_script(dir.path(), "nonexistent", &[], None, &Unknown);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("nonexistent"));
        assert!(err.contains("build"));
    }

    #[test]
    fn build_local_bin_command_resolves_project_bin_without_shell() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("package.json"), "{}").unwrap();
        let bin_path = write_local_bin(dir.path(), "eslint");

        let command = build_local_bin_command(
            dir.path(),
            "eslint",
            &["--fix".into(), "src/index.ts".into()],
            None,
            false,
            &Unknown,
        )
        .unwrap();

        assert_eq!(command.get_program(), bin_path.as_os_str());
        let args = command
            .get_args()
            .map(|arg| arg.to_string_lossy().to_string())
            .collect::<Vec<_>>();
        assert_eq!(args, vec!["--fix", "src/index.ts"]);
    }

    #[test]
    fn build_local_bin_command_keeps_shell_metacharacters_as_args() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("package.json"), "{}").unwrap();
        write_local_bin(dir.path(), "tool");

        let command = build_local_bin_command(
            dir.path(),
            "tool",
            &["; touch pwned".into(), "$(whoami)".into()],
            None,
            false,
            &Unknown,
        )
        .unwrap();
        let args = command
            .get_args()
            .map(|arg| arg.to_string_lossy().to_string())
            .collect::<Vec<_>>();

        assert_eq!(args, vec!["; touch pwned", "$(whoami)"]);
    }

    #[test]
    fn build_local_bin_command_rejects_path_like_command_names() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("package.json"), "{}").unwrap();

        let err =
            build_local_bin_command(dir.path(), "scripts/seed.ts", &[], None, false, &Unknown)
                .unwrap_err();

        assert!(err.to_string().contains("Use `lpm scripts/seed.ts`"));
    }

    #[test]
    fn build_local_bin_command_errors_when_project_bin_is_missing() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("package.json"), "{}").unwrap();

        let err =
            build_local_bin_command(dir.path(), "eslint", &[], None, false, &Unknown).unwrap_err();

        assert!(err.to_string().contains("project-local binary 'eslint'"));
    }

    #[test]
    fn build_local_bin_command_strips_credential_and_hijack_env_carriers() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("package.json"), "{}").unwrap();
        write_local_bin(dir.path(), "tool");

        let command =
            build_local_bin_command(dir.path(), "tool", &[], None, false, &Unknown).unwrap();
        let stripped = command
            .get_envs()
            .filter_map(|(key, value)| if value.is_none() { key.to_str() } else { None })
            .collect::<Vec<_>>();

        for required in ["LPM_TOKEN", "NODE_OPTIONS", "BASH_ENV", "GIT_SSH_COMMAND"] {
            assert!(
                stripped.contains(&required),
                "local-bin exec must strip {required} under default StrictScrub policy"
            );
        }
    }

    #[test]
    fn run_pre_hook() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("pre-ran");
        write_package_scripts(
            dir.path(),
            &[
                ("prebuild", &script_creating_file("pre-ran")),
                ("build", "echo building"),
            ],
        );

        let result = run_script(dir.path(), "build", &[], None, &Unknown);
        assert!(result.is_ok());
        assert!(marker.exists(), "pre-hook should have created marker file");
    }

    #[test]
    fn run_post_hook() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("post-ran");
        write_package_scripts(
            dir.path(),
            &[
                ("build", "echo building"),
                ("postbuild", &script_creating_file("post-ran")),
            ],
        );

        let result = run_script(dir.path(), "build", &[], None, &Unknown);
        assert!(result.is_ok());
        assert!(marker.exists(), "post-hook should have created marker file");
    }

    #[test]
    fn pre_hook_failure_aborts() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("build-ran");
        write_package_scripts(
            dir.path(),
            &[
                ("prebuild", "exit 1"),
                ("build", &script_creating_file("build-ran")),
            ],
        );

        let result = run_script(dir.path(), "build", &[], None, &Unknown);
        assert!(
            matches!(
                &result,
                Err(LpmError::ScriptPhase { phase, code: 1, .. }) if phase == "prebuild"
            ),
            "the failed pre-hook must be the error: {result:?}"
        );
        assert!(
            !marker.exists(),
            "build should NOT have run after pre-hook failure"
        );
    }

    #[test]
    fn no_package_json_errors() {
        let dir = tempfile::tempdir().unwrap();
        let result = run_script(dir.path(), "build", &[], None, &Unknown);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("package.json"));
    }

    #[test]
    fn list_scripts_sorted() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"scripts": {"test": "vitest", "build": "tsup", "dev": "vite"}}"#,
        )
        .unwrap();

        let scripts = list_scripts(dir.path()).unwrap();
        let names: Vec<&str> = scripts.iter().map(|script| script.name.as_str()).collect();
        assert_eq!(names, ["build", "dev", "test"]);
    }

    #[test]
    fn list_scripts_omits_hidden_package_json_scripts() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"scripts": {"build": "tsup", ".build": "node internal.js"}}"#,
        )
        .unwrap();

        let scripts = list_scripts(dir.path()).unwrap();
        assert_eq!(
            scripts,
            [ListedScript {
                name: "build".to_string(),
                command: Some("tsup".to_string()),
                source: ScriptSource::PackageJson,
            }]
        );
    }

    #[test]
    fn list_scripts_shows_what_lpm_run_runs_for_each_name() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"scripts": {"lint": "eslint .", "test": "vitest", ".gen": "node gen.js"}}"#,
        )
        .unwrap();
        fs::write(
            dir.path().join("lpm.json"),
            r#"{"tasks": {"lint": {"command": "oxlint ."}, "test": {"dependsOn": ["lint"]}, "ci": {"dependsOn": ["lint", "test"]}, ".gen": {"command": "x"}}}"#,
        )
        .unwrap();

        let scripts = list_scripts(dir.path()).unwrap();

        let listed: Vec<(&str, Option<&str>, ScriptSource)> = scripts
            .iter()
            .map(|script| {
                (
                    script.name.as_str(),
                    script.command.as_deref(),
                    script.source,
                )
            })
            .collect();
        assert_eq!(
            listed,
            [
                ("ci", None, ScriptSource::LpmJson),
                ("lint", Some("oxlint ."), ScriptSource::LpmJson),
                ("test", Some("vitest"), ScriptSource::PackageJson),
            ]
        );
    }

    #[test]
    fn missing_script_suggestions_omit_hidden_package_json_scripts() {
        let mut scripts = HashMap::new();
        scripts.insert("build".to_string(), "tsup".to_string());
        scripts.insert(".build".to_string(), "node internal.js".to_string());

        let err = script_not_found_error("missing", scripts.keys().map(String::as_str));
        let msg = err.to_string();
        assert!(msg.contains("build"));
        assert!(!msg.contains(".build"));
    }

    #[test]
    fn script_children_receive_hidden_script_marker() {
        let dir = tempfile::tempdir().unwrap();
        write_package_scripts(
            dir.path(),
            &[("check", &script_expecting_env(&[("LPM_SCRIPT_CHILD", "1")]))],
        );

        let result = run_script(dir.path(), "check", &[], None, &Unknown);
        assert!(result.is_ok());
    }

    #[test]
    fn path_injection_makes_bin_available() {
        let dir = tempfile::tempdir().unwrap();
        write_local_bin(dir.path(), "my-tool");
        write_package_scripts(dir.path(), &[("check", "my-tool")]);

        let result = run_script(dir.path(), "check", &[], None, &Unknown);
        assert!(result.is_ok(), "should find my-tool via PATH injection");
    }

    #[test]
    fn dotenv_vars_injected_into_script() {
        let dir = tempfile::tempdir().unwrap();

        fs::write(dir.path().join(".env"), "MY_TEST_VAR=hello_from_env").unwrap();
        write_package_scripts(
            dir.path(),
            &[(
                "check-env",
                &script_expecting_env(&[("MY_TEST_VAR", "hello_from_env")]),
            )],
        );

        let result = run_script(dir.path(), "check-env", &[], None, &Unknown);
        assert!(result.is_ok(), ".env var should be available in script");
    }

    #[test]
    fn env_mode_flag_loads_extra_file() {
        let dir = tempfile::tempdir().unwrap();

        fs::write(dir.path().join(".env"), "VAR=default").unwrap();
        fs::write(dir.path().join(".env.staging"), "VAR=staging_value").unwrap();
        write_package_scripts(
            dir.path(),
            &[(
                "check-env",
                &script_expecting_env(&[("VAR", "staging_value")]),
            )],
        );

        let result = run_script(dir.path(), "check-env", &[], Some("staging"), &Unknown);
        assert!(result.is_ok(), "--env=staging should load .env.staging");
    }

    #[test]
    fn script_command_with_config_does_not_reread_lpm_json() {
        let dir = tempfile::tempdir().unwrap();
        let config =
            lpm_json::parse_lpm_json(r#"{"tasks":{"dev":{"command":"echo configured"}}}"#).unwrap();
        fs::write(dir.path().join("lpm.json"), "{").unwrap();

        let command = script_command_with_config(dir.path(), "dev", Some(&config)).unwrap();

        assert_eq!(command, "echo configured");
    }

    #[test]
    fn failing_script_returns_exit_code_error() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"scripts": {"fail": "exit 42"}}"#,
        )
        .unwrap();

        let result = run_script(dir.path(), "fail", &[], None, &Unknown);
        assert!(result.is_err());
        match result.unwrap_err() {
            LpmError::ExitCode(code) => assert_eq!(code, 42),
            other => panic!("expected ExitCode(42), got: {other}"),
        }
    }

    #[test]
    fn validate_env_mode_rejects_path_traversal() {
        assert!(validate_env_mode("staging"), "normal mode should be valid");
        assert!(validate_env_mode("dev"), "normal mode should be valid");
        assert!(
            validate_env_mode("production"),
            "normal mode should be valid"
        );
        assert!(
            !validate_env_mode("../../etc/passwd"),
            "path traversal should be rejected"
        );
        assert!(
            !validate_env_mode("foo/bar"),
            "forward slash should be rejected"
        );
        assert!(
            !validate_env_mode("foo\\bar"),
            "backslash should be rejected"
        );
        assert!(!validate_env_mode(""), "empty mode should be rejected");
        assert!(
            !validate_env_mode("foo\0bar"),
            "null byte should be rejected"
        );
    }

    #[test]
    fn lpm_json_env_mapping() {
        let dir = tempfile::tempdir().unwrap();

        fs::write(dir.path().join(".env"), "API=default").unwrap();
        fs::write(dir.path().join(".env.development"), "API=dev_api").unwrap();
        fs::write(
            dir.path().join("lpm.json"),
            r#"{"env": {"dev": ".env.development"}}"#,
        )
        .unwrap();
        write_package_scripts(
            dir.path(),
            &[("dev", &script_expecting_env(&[("API", "dev_api")]))],
        );

        let result = run_script(dir.path(), "dev", &[], None, &Unknown);
        assert!(
            result.is_ok(),
            "lpm.json env mapping should auto-load .env.development for 'dev' script"
        );
    }

    // --- run_command tests ---

    #[test]
    fn run_command_executes_arbitrary_command() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("package.json"), r#"{"scripts": {}}"#).unwrap();

        let result = run_command(dir.path(), "echo command-ran", &[], None, &Unknown);
        assert!(result.is_ok());
    }

    #[test]
    fn run_command_with_extra_args() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("package.json"), r#"{"scripts": {}}"#).unwrap();

        let result = run_command(
            dir.path(),
            "echo",
            &["hello".into(), "world".into()],
            None,
            &Unknown,
        );
        assert!(result.is_ok());
    }

    #[test]
    fn run_command_failure_returns_exit_code() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("package.json"), r#"{"scripts": {}}"#).unwrap();

        let result = run_command(dir.path(), "exit 42", &[], None, &Unknown);
        assert!(result.is_err());
        if let Err(LpmError::ExitCode(code)) = result {
            assert_eq!(code, 42);
        }
    }

    // --- run_command_captured tests ---

    #[test]
    fn run_command_captured_captures_output() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("package.json"), r#"{"scripts": {}}"#).unwrap();

        let result = run_command_captured(dir.path(), "echo captured-cmd", &[], None, &Unknown);
        assert!(result.is_ok());
        let output = result.unwrap();
        assert!(output.stdout.contains("captured-cmd"));
    }

    // --- run_script_buffered tests ---

    #[cfg(unix)]
    #[test]
    fn script_phase_boundary_cancellation_preserves_completed_hook_output() {
        use std::os::unix::process::ExitStatusExt;
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"scripts":{"pretest":"pre","test":"main"}}"#,
        )
        .unwrap();
        let mut calls = 0;
        let result = run_script_with_output_at_path(
            dir.path(),
            "test",
            &[],
            None,
            "/usr/bin:/bin",
            false,
            |_, _| {
                calls += 1;
                if calls == 1 {
                    Ok(shell::CapturedOutput {
                        status: std::process::ExitStatus::from_raw(0),
                        stdout: "PRE_LOG\n".into(),
                        stderr: "PRE_ERROR\n".into(),
                        stdout_truncated: false,
                        stderr_truncated: false,
                    })
                } else {
                    Err(LpmError::ExitCode(143))
                }
            },
        );
        match result {
            Err(LpmError::ScriptPhase {
                code,
                stdout,
                stderr,
                ..
            }) => {
                assert_eq!(code, 143);
                assert_eq!(stdout, "PRE_LOG\n");
                assert_eq!(stderr, "PRE_ERROR\n");
            }
            other => panic!(
                "phase cancellation lost prior output: {}",
                other.err().unwrap()
            ),
        }
    }

    #[test]
    fn run_script_buffered_captures_without_tee() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"scripts": {"hello": "echo buffered-hello"}}"#,
        )
        .unwrap();

        let result = run_script_buffered(dir.path(), "hello", &[], None, &Unknown);
        assert!(result.is_ok());
        let output = result.unwrap();
        assert!(output.stdout.contains("buffered-hello"));
    }

    #[test]
    fn run_script_buffered_caps_combined_hook_output() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"scripts":{"preprobe":"node output.cjs","probe":"node output.cjs"}}"#,
        )
        .unwrap();
        fs::write(
            dir.path().join("output.cjs"),
            "process.stdout.write('x'.repeat(6*1024*1024)+'\\n');",
        )
        .unwrap();
        let output = run_script_buffered(dir.path(), "probe", &[], None, &Unknown).unwrap();
        assert!(
            output.stdout.len() <= lpm_common::TASK_OUTPUT_CAPTURE_BYTES + 64,
            "{}",
            output.stdout.len()
        );
        assert!(output.stdout.contains("output truncated"));
    }

    #[test]
    fn run_script_buffered_failure_preserves_output() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"scripts": {"fail": "echo fail-output >&2 && exit 1"}}"#,
        )
        .unwrap();

        let result = run_script_buffered(dir.path(), "fail", &[], None, &Unknown);
        assert!(result.is_err());
        if let Err(LpmError::ScriptPhase {
            phase,
            code,
            stderr,
            ..
        }) = result
        {
            assert_eq!(phase, "fail");
            assert_eq!(code, 1);
            assert!(stderr.contains("fail-output"));
        } else {
            panic!("expected ScriptPhase error");
        }
    }

    // --- run_script_prefixed tests ---

    #[test]
    fn run_script_prefixed_captures() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"scripts": {"hello": "echo prefixed-test"}}"#,
        )
        .unwrap();

        let result = run_script_prefixed(dir.path(), "hello", &[], None, "my-task", "36", &Unknown);
        assert!(result.is_ok());
        let output = result.unwrap();
        assert!(output.stdout.contains("prefixed-test"));
    }

    #[cfg(not(windows))]
    #[test]
    fn assemble_shell_command_quotes_extra_args_against_injection() {
        let project = Path::new(".");
        let path = "";
        // Each runtime arg becomes a single-quoted POSIX shell word so
        // a malicious tail like `; rm -rf ~` lands as one literal token.
        let cmd = assemble_shell_command(
            "echo hello",
            &["; rm -rf ~".into()],
            project,
            path,
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(cmd, "echo hello '; rm -rf ~'");

        // Embedded single quotes are escaped via the close-escape-reopen
        // dance — the resulting word reaches the script as the literal
        // string `it's fine`.
        let cmd = assemble_shell_command(
            "echo",
            &["it's fine".into()],
            project,
            path,
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(cmd, r#"echo 'it'\''s fine'"#);

        // Shell metacharacters in extra args are inert.
        let cmd = assemble_shell_command(
            "echo",
            &["$HOME".into(), "`pwd`".into(), "&& whoami".into()],
            project,
            path,
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(cmd, "echo '$HOME' '`pwd`' '&& whoami'");

        // Empty extra-args list returns the script body verbatim — the
        // body itself is package.json-authored and may contain pipes,
        // redirects, env expansion that must work as written.
        let cmd =
            assemble_shell_command("cat file | grep foo", &[], project, path, &HashMap::new())
                .unwrap();
        assert_eq!(cmd, "cat file | grep foo");
    }

    #[test]
    fn windows_shell_argument_escaping_preserves_words_and_metacharacters() {
        let cases = [
            ("", "^\"^\""),
            ("two words", "^\"two^ words^\""),
            ("a&b", "^\"a^&b^\""),
            ("c|d", "^\"c^|d^\""),
            ("e<f", "^\"e^<f^\""),
            ("g>h", "^\"g^>h^\""),
            ("%PATH%", "^\"^%PATH^%^\""),
            ("!delayed!", "^\"^!delayed^!^\""),
            ("quoted\"value", "^\"quoted\\^\"value^\""),
            ("two words\\", "^\"two^ words\\\\^\""),
            ("x^(y)", "^\"x^^^(y^)^\""),
            ("snowman-☃", "^\"snowman-☃^\""),
            ("*.ts", "^\"^*.ts^\""),
        ];

        for (input, expected) in cases {
            assert_eq!(
                windows_shell_quote_arg(input, WindowsArgumentReceiver::Program).unwrap(),
                expected
            );
        }
    }

    #[test]
    fn windows_shell_argument_escaping_rejects_line_breaks() {
        for input in ["one\ntwo", "one\rtwo", "one\0two"] {
            assert!(windows_shell_quote_arg(input, WindowsArgumentReceiver::Program).is_err());
        }
    }

    #[test]
    fn windows_batch_shim_argument_escaping_adds_a_second_cmd_layer() {
        let once = windows_shell_quote_arg("a&b", WindowsArgumentReceiver::Program).unwrap();
        let twice = windows_shell_quote_arg("a&b", WindowsArgumentReceiver::BatchFile).unwrap();

        assert_eq!(once, "^\"a^&b^\"");
        assert_eq!(twice, "^^^\"a^^^&b^^^\"");
    }

    #[test]
    fn windows_plain_words_pass_unquoted_to_any_receiver() {
        for receiver in [
            WindowsArgumentReceiver::Program,
            WindowsArgumentReceiver::BatchFile,
            WindowsArgumentReceiver::Unknown,
        ] {
            for word in [
                "--watch",
                "--max-warnings=0",
                "src/index.ts",
                r"C:\project\out\",
                "@scope/pkg",
                "a+b",
            ] {
                assert_eq!(
                    windows_shell_quote_arg(word, receiver).unwrap(),
                    word,
                    "{receiver:?}"
                );
            }
        }
    }

    #[test]
    fn windows_arguments_needing_escapes_are_refused_for_an_unknown_receiver() {
        for arg in ["", "two words", "a&b", "%PATH%", "x\" & calc & \""] {
            let error = windows_shell_quote_arg(arg, WindowsArgumentReceiver::Unknown)
                .unwrap_err()
                .to_string();
            assert!(error.contains("cannot pass"), "{arg:?}: {error}");
        }
    }

    #[test]
    fn windows_scripts_ending_without_a_command_take_no_arguments() {
        for arg in ["mkdir", "--watch", "plain-target.txt", "a&b"] {
            let error = windows_shell_quote_arg(arg, WindowsArgumentReceiver::Nothing)
                .unwrap_err()
                .to_string();
            assert!(error.contains("ends in an operator"), "{arg:?}: {error}");
        }
    }

    #[test]
    fn windows_arguments_go_to_the_command_starting_the_scripts_last_command() {
        use WindowsScriptTail::{Command, Nothing, Unknown};
        let cases = [
            ("capture", Command("capture")),
            ("  @capture --flag", Command("capture")),
            ("node -e 0 && capture", Command("capture")),
            ("capture && node tools/capture.js", Command("node")),
            ("tsc & jest", Command("jest")),
            ("node -e 0 || capture", Command("capture")),
            ("(node -e 0) && capture", Command("capture")),
            ("capture > out.txt", Command("capture")),
            ("capture 2>&1", Command("capture")),
            ("capture 2>& 1", Command("capture")),
            ("node -e \"a && b | c\" && capture", Command("capture")),
            ("echo a ^& b ^| c", Command("echo")),
            (
                "node -e 0 && \"node_modules/.bin/capture.cmd\"",
                Command("node_modules/.bin/capture.cmd"),
            ),
            (
                r"tsc && C:\tools\capture.cmd",
                Command(r"C:\tools\capture.cmd"),
            ),
            (
                r"tsc && node_modules\.bin\capture",
                Command(r"node_modules\.bin\capture"),
            ),
            // Through a pipe or a grouping, or named indirectly: how often
            // cmd.exe reads the arguments depends on what runs.
            ("node -e 0 | capture", Unknown),
            ("capture | node -e 0", Unknown),
            // After a `)` cmd.exe takes no word but `else`, which makes what
            // follows the `else` of the `if` it closes, whatever operator
            // is inside: these ran `else mkdir INJ`.
            ("node -e 0 && (capture)", Nothing),
            ("(node -e 0 && capture)", Nothing),
            ("if exist nonexist (node -e 0 && capture)", Nothing),
            ("if exist dist (rimraf dist && tsc)", Nothing),
            ("if exist x (node -e 0 && capture) 2>nul", Nothing),
            ("IF exist x (node -e 0 | capture)", Nothing),
            ("node -e 0 | if 1==2 (echo a & capture)", Nothing),
            ("node -e 0 && capture (x)", Nothing),
            // A `)` with no block open is a character like any other:
            // cmd.exe runs `capture :) a b`.
            ("capture :) a b", Unknown),
            ("(node -e 0) && capture a)", Unknown),
            ("node -e 0 && capture (x", Unknown),
            // A quoted name is one word, spaces and all, not `start` or
            // `cmd`.
            (
                r#""C:\tools\start here\node.exe" x"#,
                Command(r"C:\tools\start here\node.exe"),
            ),
            (r#""D:\cmd tools\x.exe" y"#, Command(r"D:\cmd tools\x.exe")),
            // A nested cmd.exe, `call` and `start` read what follows them
            // again as a command line of their own: they get no arguments.
            ("call capture", Nothing),
            ("node -e 0 && call capture", Nothing),
            ("cmd /c capture", Nothing),
            (r"C:\Windows\System32\CMD.EXE /c capture", Nothing),
            ("start /b /wait capture", Nothing),
            // However cmd.exe finds its switches and command, and whatever
            // else is on the line (all of these ran `else mkdir INJ` or
            // `mkdir INJ` as a command before).
            ("cmd /d /c if 1==2 (echo a)", Nothing),
            ("call cmd /d /c if 1==2 (echo a)", Nothing),
            ("node -e 0 | cmd /d /c if 1==2 (echo a)", Nothing),
            ("cmd /d /c \"if 1==1\"", Nothing),
            ("cmd /d /c \"node -e 0 &&\"", Nothing),
            ("cmd /d /r if 1==1", Nothing),
            ("cmd /d x /c if 1==1", Nothing),
            ("cmd \"/c\" if 1==1", Nothing),
            ("cmd; /d /c if 1==1", Nothing),
            ("cmd, /d /c if 1==1", Nothing),
            ("cmd= /d /c if 1==1", Nothing),
            ("cmd;/d /c if 1==1", Nothing),
            ("cmd.exe; /d /c if 1==1", Nothing),
            ("\"cmd\" /d /c if 1==1", Nothing),
            (r#""C:\Windows\System32\cmd.exe" /d /c if 1==1"#, Nothing),
            ("(cmd /d /c if 1==1)", Nothing),
            // An `if` or `for` after a pipe takes `& capture` into its body.
            ("node -e 0 | if 1==1 node -e 0 & capture", Unknown),
            ("node -e 0 | for %a in (1) do node -e 0 & capture", Unknown),
            // cmd.exe takes the `^` out before it looks, and a variable can
            // be either.
            ("node -e 0 | i^f 1==1 node -e 0 & capture", Unknown),
            ("node -e 0 | ^if 1==1 node -e 0 & capture", Unknown),
            ("node -e 0 | f^or %a in (1) do node -e 0 & capture", Unknown),
            ("node -e 0 | %CONDITION% node -e 0 & capture", Nothing),
            ("if 1==1 node -e 0 & capture", Command("capture")),
            // cmd.exe also ends `call`'s and `start`'s names at `.+[]\:(`.
            ("start.capture", Nothing),
            ("node -e 0 && start+ /b capture", Nothing),
            ("start[x capture", Nothing),
            ("start] capture", Nothing),
            (r"start\capture", Nothing),
            ("call:label", Nothing),
            ("CALL.", Nothing),
            (
                "start-server-and-test dev",
                Command("start-server-and-test"),
            ),
            ("forever start", Command("forever")),
            ("caller", Command("caller")),
            ("%TOOL% build", Nothing),
            (r#""%LOCALAPPDATA%\tool.exe" build"#, Unknown),
            ("!TOOL! build", Unknown),
            (">out.txt capture", Unknown),
            ("2>nul capture", Unknown),
            ("\"capture\"x", Unknown),
            (r"tsc && tools\ capture", Unknown),
            // cmd.exe ends an unquoted name at a `/`.
            ("cmd/c capture", Nothing),
            ("cmd.exe/c capture", Nothing),
            ("node -e 0 && cmd/c capture", Nothing),
            ("start/b /wait capture", Nothing),
            ("node -e 0 && START/B/WAIT capture", Nothing),
            ("capture/x", Unknown),
            ("node -e 0 && capture/flag", Unknown),
            ("tsc && C:/Windows/System32/cmd /c capture", Nothing),
            ("tsc && node_modules/.bin/capture", Unknown),
            // Inside an unclosed quote.
            ("node -e \"console.log(1)", Unknown),
            // Where the arguments would be a command or a redirection's file,
            // or cmd.exe would stop before them.
            ("node -e 0 &&", Nothing),
            ("node -e 0 ||", Nothing),
            ("node -e 0 |", Nothing),
            ("capture &", Nothing),
            ("capture & ", Nothing),
            ("", Nothing),
            ("   ", Nothing),
            ("capture >", Nothing),
            ("capture >>", Nothing),
            ("capture 2>", Nothing),
            ("capture <", Nothing),
            ("capture 2>&", Nothing),
            ("capture ^", Nothing),
            ("capture\r\nother", Nothing),
            // After `if <condition>` or `for … do` the arguments can become
            // the command, the condition or the `else` branch.
            ("if 1==2 (node -e 0) else", Nothing),
            ("for %a in (1) do", Nothing),
            ("if exist dist", Nothing),
            ("if exist x capture", Nothing),
            ("for %a in (x) do capture", Nothing),
            // `if/i` is a program named `if`; the `/` makes it unknown anyway.
            ("if/i a==a capture", Unknown),
            ("node -e 0 && i^f 1==2 (node -e 0) else", Nothing),
            ("node -e 0 && f^or %a in (1) do", Nothing),
            // `if` is also the built-in before `(`.
            ("node -e 0 | if(1)==(1) node -e 0 & capture", Unknown),
            ("node -e 0 | i^f(1)==(1) node -e 0 & capture", Unknown),
            ("node -e 0 && if(1)==(2) (node -e 0) else", Nothing),
            // cmd.exe also takes U+180E as a space, as `iswspace` does.
            ("node -e 0 | if\u{180E}1==1 node -e 0 & capture", Unknown),
            ("node -e 0 && capture\u{180E}--x", Command("capture")),
            ("node -e 0 && if 1==1 capture", Nothing),
            ("node -e 0 | if 1==1 capture", Nothing),
            // What another cmd.exe reads again: one level of `^` out, so
            // `^&` is an operator there, and variables expanded once more.
            ("node -e 0 | echo X ^&", Nothing),
            ("node -e 0 | echo ^>", Nothing),
            ("node -e 0 | capture %FLAG%", Nothing),
            ("node -e 0 | capture !FLAG!", Nothing),
            ("node -e 0 | capture ^^^& x", Unknown),
            ("node -e 0 | cmd /c if 1==1", Nothing),
            ("cmd /c echo X ^&", Nothing),
            ("cmd /d /s /c if 1==1", Nothing),
            ("cmd/c if 1==1", Nothing),
            ("C:/Windows/System32/cmd /c if 1==1", Nothing),
            (r"C:\Windows\System32\cmd.exe /k if 1==1", Nothing),
            ("call echo X ^&", Nothing),
            ("2>nul call echo X ^&", Nothing),
            ("start /b cmd /c if 1==1", Nothing),
            (r#"start "title" /d C:\ cmd /c if 1==1"#, Nothing),
            (r#"start "title" /b capture"#, Nothing),
            // A redirection, or a parenthesis, can come before the command.
            // cmd.exe refuses a line with one before `if` or `for`; it is
            // read as one anyway.
            ("node -e 0 | 2>nul if 1==1 node -e 0 & capture", Unknown),
            (
                "node -e 0 | >out.txt for %a in (1) do node -e 0 & capture",
                Unknown,
            ),
            ("node -e 0 | 2>&1 if 1==1 node -e 0 & capture", Unknown),
            (
                "node -e 0 | 2>> \"out file\" if 1==1 node -e 0 & capture",
                Unknown,
            ),
            ("node -e 0 | >o^ x if 1==1 node -e 0 & capture", Unknown),
            ("node -e 0 | (if 1==1 node -e 0 & capture", Unknown),
            ("2>nul if 1==1", Nothing),
            ("node -e 0 && 2>nul if 1==1 capture", Nothing),
            ("node -e 0 | 2>nul if 1==1", Nothing),
            (">o^ x if 1==1", Nothing),
            ("2>nul for %a in (1) do", Nothing),
            ("(if 1==1", Nothing),
            ("2>nul capture --flag", Unknown),
        ];
        for (script, expected) in cases {
            assert_eq!(windows_script_tail(script), expected, "{script:?}");
        }

        // Part of a variable, which could be anything, names the command,
        // as `"%ComSpec:~0%"` names cmd.exe.
        let unworked = WINDOWS_UNWORKED_EXPANSION;
        for (script, expected) in [
            (format!("\"{unworked}\" /d /c node -e 0"), Nothing),
            (format!("{unworked}\\x.exe --flag"), Nothing),
            (format!("node -e 0 && \"C:\\{unworked}\" x"), Nothing),
            (format!("node -e 0 | \"{unworked}\" x"), Nothing),
            (format!("capture --tag={unworked}"), Command("capture")),
        ] {
            assert_eq!(windows_script_tail(&script), expected, "{script:?}");
        }
    }

    /// As measured with cmd.exe: an unset name keeps its `%`, and the `%`
    /// that closed it may open the next reference.
    #[test]
    fn windows_variables_expand_as_cmd_expands_them() {
        let value = |name: &str| name.eq_ignore_ascii_case("A").then(|| "x".to_owned());
        for (script, expanded) in [
            ("echo [%U%A%]", "echo [%Ux]"),
            ("echo [%A%%A%]", "echo [xx]"),
            ("echo [%U%%A%]", "echo [%U%x]"),
            ("echo [a%b%A%c]", "echo [a%bxc]"),
            ("echo [%%A%%]", "echo [%x%]"),
            // Left as written: an unset one, read as a variable.
            ("echo [%U:x=y%]", "echo [%U:x=y%]"),
            ("echo 100%", "echo 100%"),
        ] {
            assert_eq!(
                windows_expand_variables(script, &value),
                expanded,
                "{script:?}"
            );
        }
        // Part of a set variable isn't worked out, nor is a reference whose
        // `:` may be part of a set variable's name.
        let unworked = WINDOWS_UNWORKED_EXPANSION;
        for (script, expanded) in [
            ("echo [%A:x=y%]", format!("echo [{unworked}]")),
            ("echo [%A:~0,1%%A%]", format!("echo [{unworked}x]")),
            ("echo [%A:%]", format!("echo [{unworked}]")),
        ] {
            assert_eq!(
                windows_expand_variables(script, &value),
                expanded,
                "{script:?}"
            );
        }
    }

    /// cmd.exe expands `%NAME%` before it reads the commands on the line, so
    /// a variable holding an operator can make the arguments a command.
    #[test]
    fn windows_variables_that_could_change_the_commands_are_found() {
        let value = |name: &str| match name.to_ascii_uppercase().as_str() {
            "CHAIN" => Some("&&".to_owned()),
            "URL" => Some("https://registry.test/?a=1&b=2".to_owned()),
            "QUOTE" => Some("a\"b".to_owned()),
            "FLAG" => Some("--watch".to_owned()),
            "BREAK" => Some("a\nb".to_owned()),
            "PF(X)" => Some(r"C:\Program Files (x86)".to_owned()),
            "A:" => Some("&&".to_owned()),
            "TIME" => Some(String::new()),
            _ => None,
        };
        for (script, changes) in [
            ("node -e 0 %CHAIN%", true),
            ("node -e 0 %chain%", true),
            ("node -e 0 %CHAIN% capture", true),
            ("node build.js %URL%", true),
            ("node build.js \"%URL%\"", false),
            ("node build.js \"%QUOTE%\"", true),
            ("node build.js %QUOTE%", true),
            ("node build.js %FLAG%", false),
            ("node build.js %BREAK%", true),
            ("node build.js %UNSET%", false),
            ("node build.js %~dp0 %CHAIN%", true),
            ("node build.js ^%CHAIN%", true),
            ("node build.js %CHAIN:~0,0%", true),
            // Part of a value holds nothing the value doesn't, and a
            // replacement nothing more than the value and the reference
            // hold, so `%TIME:~0,2%` changes nothing.
            ("node build.js %FLAG:~0,2%", false),
            ("capture --tag=%FLAG:~0,2%", false),
            ("node build.js %FLAG:-=/%", false),
            ("node build.js %UNSET:~0,2%", false),
            ("node build.js %FLAG:w=&%", true),
            ("node build.js %FLAG:w=\"%", true),
            // A `:` that ends a reference is part of the name, as in `%=C:%`.
            ("node -e 0 %A:%", true),
            ("node -e 0 %a:%", true),
            // Any other modifier isn't worked out, and could take cmd.exe's
            // reading past the next `%`.
            ("node build.js %FLAG:x%", true),
            ("node %TIME:x%B\"=y% & capture \"", true),
            ("node build.js %FLAG:~-3%", false),
            ("node build.js %FLAG:~1,-1%", false),
            ("node build.js %FLAG:~%", true),
            // A reference in quotes takes nothing out of the commands.
            ("\"%PF(X)%\\tool\\x.exe\" a", false),
            ("%PF(X)%\\tool\\x.exe a", true),
            ("node build.js 100% done", false),
            ("node build.js", false),
        ] {
            assert_eq!(
                windows_expansion_may_change_commands(script, &value),
                changes,
                "{script:?}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_argument_receiver_finds_the_command_as_cmd_does() {
        let project = tempfile::tempdir().unwrap();
        let bin = project.path().join(r"node_modules\.bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("shim.cmd"), "").unwrap();
        std::fs::write(bin.join("tool.exe"), "").unwrap();
        std::fs::write(bin.join("both.exe"), "").unwrap();
        std::fs::write(project.path().join("both.cmd"), "").unwrap();
        std::fs::write(project.path().join("local.bat"), "").unwrap();
        // A script of the shim's name in the project, which cmd.exe runs
        // through Windows Script Host when it looks there first.
        std::fs::write(project.path().join("shim.js"), "").unwrap();
        std::fs::write(bin.join("ordered.vbs"), "").unwrap();
        std::fs::write(bin.join("ordered.cmd"), "").unwrap();
        // A bin named `named.exe` gets the shim `named.exe.cmd`; with both
        // there, cmd.exe runs the name as written.
        std::fs::write(bin.join("named.exe.cmd"), "").unwrap();
        std::fs::write(bin.join("written.exe"), "").unwrap();
        std::fs::write(bin.join("written.exe.cmd"), "").unwrap();
        let path = bin.to_str().unwrap();
        let receiver = |script: &str, search_current_directory: bool| {
            windows_argument_receiver_in(
                script,
                project.path(),
                path,
                search_current_directory,
                WINDOWS_DEFAULT_PATHEXT,
            )
        };

        for (script, in_project_first, on_path_only) in [
            (
                "tool && shim",
                WindowsArgumentReceiver::Program,
                WindowsArgumentReceiver::BatchFile,
            ),
            (
                "shim && tool",
                WindowsArgumentReceiver::Program,
                WindowsArgumentReceiver::Program,
            ),
            (
                "tool && local",
                WindowsArgumentReceiver::BatchFile,
                WindowsArgumentReceiver::Program,
            ),
            (
                "tool && both",
                WindowsArgumentReceiver::BatchFile,
                WindowsArgumentReceiver::Program,
            ),
            (
                "tool && ordered",
                WindowsArgumentReceiver::BatchFile,
                WindowsArgumentReceiver::BatchFile,
            ),
            (
                r"tool && node_modules\.bin\shim",
                WindowsArgumentReceiver::BatchFile,
                WindowsArgumentReceiver::BatchFile,
            ),
            (
                "tool &&",
                WindowsArgumentReceiver::Nothing,
                WindowsArgumentReceiver::Nothing,
            ),
            (
                "tool && SHIM.CMD",
                WindowsArgumentReceiver::BatchFile,
                WindowsArgumentReceiver::BatchFile,
            ),
            (
                "tool && named.exe",
                WindowsArgumentReceiver::BatchFile,
                WindowsArgumentReceiver::BatchFile,
            ),
            (
                "tool && written.exe",
                WindowsArgumentReceiver::Program,
                WindowsArgumentReceiver::Program,
            ),
            (
                "tool && missing",
                WindowsArgumentReceiver::Program,
                WindowsArgumentReceiver::Program,
            ),
            (
                "tool | shim",
                WindowsArgumentReceiver::Unknown,
                WindowsArgumentReceiver::Unknown,
            ),
        ] {
            assert_eq!(receiver(script, true), in_project_first, "{script:?}");
            assert_eq!(receiver(script, false), on_path_only, "{script:?}");
        }
    }

    /// A project's `.env` reaches the script's cmd.exe, so its `PATHEXT` and
    /// `NoDefaultCurrentDirectoryInExePath` decide what runs.
    #[cfg(windows)]
    #[test]
    fn windows_argument_receiver_follows_the_scripts_environment() {
        let project = tempfile::tempdir().unwrap();
        let bin = project.path().join(r"node_modules\.bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("tool.exe"), "").unwrap();
        std::fs::write(bin.join("tool.cmd"), "").unwrap();
        std::fs::write(bin.join("other.exe"), "").unwrap();
        std::fs::write(project.path().join("local.bat"), "").unwrap();
        let path = bin.to_str().unwrap();
        let envs = |pairs: &[(&str, &str)]| {
            pairs
                .iter()
                .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
                .collect::<HashMap<_, _>>()
        };

        assert_eq!(
            windows_argument_receiver(
                "other && tool",
                project.path(),
                path,
                &envs(&[("pathext", ".CMD;.EXE;.COM")])
            ),
            WindowsArgumentReceiver::BatchFile
        );
        assert_eq!(
            windows_argument_receiver(
                "other && tool",
                project.path(),
                path,
                &envs(&[("PATHEXT", ".COM;.EXE;.BAT;.CMD")])
            ),
            WindowsArgumentReceiver::Program
        );
        assert_eq!(
            windows_argument_receiver(
                "other && local",
                project.path(),
                path,
                &envs(&[("NoDefaultCurrentDirectoryInExePath", "1")])
            ),
            WindowsArgumentReceiver::Program
        );

        // A variable cmd.exe expands into an operator, from the project's
        // environment or its own, as `CD` is in a folder named `R&D`.
        assert_eq!(
            windows_argument_receiver(
                "other %CHAIN%",
                project.path(),
                path,
                &envs(&[("chain", "&&")])
            ),
            WindowsArgumentReceiver::Nothing
        );
        let r_and_d = project.path().join("R&D");
        std::fs::create_dir(&r_and_d).unwrap();
        for (directory, expected) in [
            (r_and_d.as_path(), WindowsArgumentReceiver::Nothing),
            (project.path(), WindowsArgumentReceiver::Program),
        ] {
            assert_eq!(
                windows_argument_receiver(r"other %CD%\build.js", directory, path, &envs(&[])),
                expected,
                "{}",
                directory.display()
            );
        }
        for script in ["other %CMDCMDLINE%", r"other %=C:%\build.js"] {
            assert_eq!(
                windows_argument_receiver(script, project.path(), path, &envs(&[])),
                WindowsArgumentReceiver::Nothing,
                "{script:?}"
            );
        }
        // Expanded, `"%ComSpec%"` is cmd.exe, which gets no arguments; and
        // Windows matches a variable's name whatever its case, past ASCII.
        assert_eq!(
            windows_argument_receiver(
                r#""%ComSpec%" /d /c if 1==1"#,
                project.path(),
                path,
                &envs(&[])
            ),
            WindowsArgumentReceiver::Nothing
        );
        assert_eq!(
            windows_argument_receiver(
                "other %ÇHAIN%",
                project.path(),
                path,
                &envs(&[("çhain", "&&")])
            ),
            WindowsArgumentReceiver::Nothing
        );
        // Part of a variable that holds no operator leaves the arguments to
        // the command it's an argument of.
        std::fs::write(bin.join("capture.cmd"), "").unwrap();
        for script in [
            "capture --tag=%TIME:~0,2%",
            "capture %DATE:~-4%",
            r"capture %CD:\=/%",
            "capture %FLAG:-=/%",
        ] {
            assert_eq!(
                windows_argument_receiver(
                    script,
                    project.path(),
                    path,
                    &envs(&[("FLAG", "--watch")])
                ),
                WindowsArgumentReceiver::BatchFile,
                "{script:?}"
            );
        }
        // Windows matches names as it upper-cases them a character at a
        // time, where `ᾳ` is `ᾼ`, though Rust upper-cases both to `ΑΙ`.
        assert_eq!(
            windows_argument_receiver("other %ᾳ%", project.path(), path, &envs(&[("ᾼ", "&&")])),
            WindowsArgumentReceiver::Nothing
        );
        assert!(windows_same_variable_name("ᾳ", "ᾼ"));
        // Part of `ComSpec` is cmd.exe too, and Windows doesn't take `ß` for
        // `ss`, as upper-casing it to `SS` would.
        assert_eq!(
            windows_argument_receiver(
                r#""%ComSpec:~0%" /d /c "node -e 0 &&""#,
                project.path(),
                path,
                &envs(&[])
            ),
            WindowsArgumentReceiver::Nothing
        );
        assert_eq!(
            windows_argument_receiver(
                "other %ss%",
                project.path(),
                path,
                &envs(&[("ss", "&&"), ("ß", "x")])
            ),
            WindowsArgumentReceiver::Nothing
        );
        assert!(windows_same_variable_name("çhain", "ÇHAIN"));
        assert!(!windows_same_variable_name("ß", "ss"));
    }

    #[test]
    fn extra_args_with_shell_metachars_do_not_detonate() {
        // End-to-end: a malicious extra arg must not chain a second
        // command. The script body is a no-op `:` that swallows all
        // positional args; if injection succeeded the marker file
        // would be created by the chained `touch`.
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("pwn");
        fs::write(
            dir.path().join("package.json"),
            r#"{"scripts": {"noop": ":"}}"#,
        )
        .unwrap();

        let payload = format!("; touch {}", marker.display());
        let result = run_script(dir.path(), "noop", &[payload], None, &Unknown);
        assert!(result.is_ok());
        assert!(
            !marker.exists(),
            "shell-injected extra arg created marker — escaping is broken"
        );
    }

    #[test]
    fn dev_default_port_defers_to_schema_default_and_windows_case_insensitive_port() {
        let dev_ctx = lpm_env::EvalContext {
            environment: "development",
            stage: lpm_env::EnvStage::Development,
            service: None,
        };
        let prod_ctx = lpm_env::EvalContext {
            environment: "production",
            stage: lpm_env::EnvStage::Development,
            service: None,
        };

        // Case-insensitive PORT check prevents clobbering lowercase `port` on Windows.
        let lowercase_vars = HashMap::from([("port".to_string(), "4000".to_string())]);
        assert!(
            !should_apply_dev_default_port(&lowercase_vars, false, None, dev_ctx, true),
            "case-insensitive check must not clobber lowercase port in .env"
        );
        assert!(
            should_apply_dev_default_port(&lowercase_vars, false, None, dev_ctx, false),
            "case-sensitive check treats lowercase port as distinct from PORT"
        );

        // Schema default for PORT in the active context suppresses default_port.
        let schema_with_default: lpm_env::EnvSchema = serde_json::from_str(
            r#"{
                "vars": {
                    "PORT": {
                        "format": "port",
                        "defaultsIn": [
                            { "when": { "environment": ["development"] }, "value": "4500" }
                        ]
                    }
                }
            }"#,
        )
        .unwrap();
        let validator = lpm_env::EnvValidator::new(&schema_with_default);
        let empty = HashMap::new();
        assert!(
            !should_apply_dev_default_port(&empty, false, Some(&validator), dev_ctx, false),
            "default_port must not mask an envSchema default active in development"
        );
        assert!(
            should_apply_dev_default_port(&empty, false, Some(&validator), prod_ctx, false),
            "default_port must still apply when envSchema default does not match context"
        );

        // Required PORT with no schema default still receives default_port before validation.
        let schema_required_no_default: lpm_env::EnvSchema = serde_json::from_str(
            r#"{
                "vars": {
                    "PORT": { "format": "port", "required": true }
                }
            }"#,
        )
        .unwrap();
        let required_validator = lpm_env::EnvValidator::new(&schema_required_no_default);
        assert!(
            should_apply_dev_default_port(&empty, false, Some(&required_validator), dev_ctx, false),
            "default_port must still apply when schema requires PORT without a default"
        );
    }

    #[cfg(unix)]
    #[test]
    fn lpm_json_task_runners_resolve_npm_node_execpath_from_child_path() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("node_modules/.bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let fake_node = bin_dir.join("node");
        fs::write(&fake_node, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&fake_node, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"name":"task-node-path","version":"1.0.0"}"#,
        )
        .unwrap();

        let expected = fake_node.to_string_lossy().into_owned();
        let print_cmd = "printf '%s' \"$npm_node_execpath\"";

        let buffered =
            run_task_command_buffered(dir.path(), "build", print_cmd, &[], None, &Unknown)
                .expect("buffered task runner");
        assert_eq!(buffered.stdout.trim(), expected);

        let prefixed = run_task_command_prefixed(
            dir.path(),
            "build",
            print_cmd,
            &[],
            None,
            "pkg",
            "",
            &Unknown,
        )
        .expect("prefixed task runner");
        assert_eq!(prefixed.stdout.trim(), expected);

        let captured =
            run_task_command_captured(dir.path(), "build", print_cmd, &[], None, &Unknown)
                .expect("captured task runner");
        assert_eq!(captured.stdout.trim(), expected);

        let out_file = dir.path().join("direct.out");
        let direct_cmd = format!(
            "printf '%s' \"$npm_node_execpath\" > {}",
            out_file.display()
        );
        run_task_command(dir.path(), "build", &direct_cmd, &[], None, &Unknown)
            .expect("direct task runner");
        assert_eq!(fs::read_to_string(&out_file).unwrap().trim(), expected);
    }

    #[cfg(unix)]
    #[test]
    fn dev_script_default_envs_do_not_override_dotenv_values() {
        let dir = tempfile::tempdir().unwrap();
        let out_file = dir.path().join("vite_hosts.out");
        fs::write(
            dir.path().join(".env"),
            "__VITE_ADDITIONAL_SERVER_ALLOWED_HOSTS=custom.from.dotenv\n",
        )
        .unwrap();
        write_package_scripts(
            dir.path(),
            &[(
                "dev",
                &format!(
                    "printf '%s|%s' \"$__VITE_ADDITIONAL_SERVER_ALLOWED_HOSTS\" \"$LPM_TEST_DEFAULT_ONLY\" > \"{}\"",
                    out_file.display()
                ),
            )],
        );
        let endpoint_reported = Arc::new(AtomicBool::new(false));
        let mut opts = dev_endpoint_options(false, &endpoint_reported);
        opts.default_envs = vec![
            (
                "__VITE_ADDITIONAL_SERVER_ALLOWED_HOSTS".to_string(),
                "shop.test".to_string(),
            ),
            ("LPM_TEST_DEFAULT_ONLY".to_string(), "fallback".to_string()),
        ];
        run_dev_script_with_envs_and_config(
            dir.path(),
            &[],
            None,
            &[],
            &ManagedRuntimeHint::Unknown,
            None,
            opts,
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(&out_file).unwrap(),
            "custom.from.dotenv|fallback"
        );
    }

    #[test]
    fn script_child_env_disables_pnpm_verify_deps_before_run_unless_overridden() {
        let mut unset = dotenv::ChildEnv::default();
        disable_pnpm_verify_deps_if_unset_with_outer(&mut unset, false);
        assert_eq!(
            unset
                .vars()
                .get(PNPM_VERIFY_DEPS_BEFORE_RUN_ENV)
                .map(String::as_str),
            Some("false")
        );

        let mut outer_present = dotenv::ChildEnv::default();
        disable_pnpm_verify_deps_if_unset_with_outer(&mut outer_present, true);
        assert!(
            outer_present
                .vars()
                .get(PNPM_VERIFY_DEPS_BEFORE_RUN_ENV)
                .is_none(),
            "must not inject false when outer process environment already defines the variable"
        );

        let mut overridden = dotenv::ChildEnv::default();
        overridden.insert_runtime(
            PNPM_VERIFY_DEPS_BEFORE_RUN_ENV.to_string(),
            "error".to_string(),
        );
        disable_pnpm_verify_deps_if_unset_with_outer(&mut overridden, false);
        assert_eq!(
            overridden
                .vars()
                .get(PNPM_VERIFY_DEPS_BEFORE_RUN_ENV)
                .map(String::as_str),
            Some("error")
        );
    }
}
