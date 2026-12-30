//! Bin shim emission for `~/.lpm/bin/`.
//!
//! Both `lpm install -g` and the recovery roll-forward path produce shims
//! through this module. `lpm uninstall -g` removes them through it too.
//! Single source of truth for what a shim looks like
//! on each platform, and how it's swapped atomically when a collision
//! resolution / upgrade rewrites it.
//!
//! ## Per-platform layout
//!
//! - **Unix**: one relative-path-tolerant absolute symlink at
//!   `<bin_dir>/<command_name>` pointing at the bin entry inside the
//!   install root. `chmod +x` is implicit on the target file inside
//!   the install root (the linker already enforces it during install).
//!
//! - **Windows**: a *triple* of artifacts at
//!   `<bin_dir>/<command_name>{.cmd, .ps1, ""}`. All three are written
//!   so the same `<command_name>` resolves correctly under cmd.exe,
//!   PowerShell, and Git Bash / Cygwin / MSYS2 / WSL. The "three-
//!   artifact invariant" is a product choice documented in the plan
//!   A partial triple is treated as
//!   uncommitted, and recovery re-emits the missing files.
//!
//! ## Atomicity
//!
//! Every artifact is written via tempfile-then-rename so a concurrent
//! reader (a shell about to fork into the binary) sees either the old
//! content or the new content, never a partial. On Windows, transient
//! `ERROR_SHARING_VIOLATION` / `ERROR_ACCESS_DENIED` from antivirus or
//! Explorer preview gets retry-with-backoff (50/150/450/1350/4050ms);
//! on the final attempt failure becomes an error so the caller can
//! abort the transaction cleanly rather than leave a half-swapped triple.
//!
//! ## Security
//!
//! Command names go through [`validate_command_name`] before any
//! filesystem call to defend against `..`, path separators, shell
//! metachars in shim names, and absurd lengths. On Windows the target
//! path additionally goes through [`validate_windows_target_path`] to
//! reject characters that have meaning inside `.cmd` files.

use lpm_common::{LpmError, validate_portable_command_name};
use std::io;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ShimError {
    #[error("io: {0}")]
    Io(#[from] io::Error),
    #[error("invalid command name '{name}': {reason}")]
    InvalidCommandName { name: String, reason: &'static str },
    #[error("invalid Windows target path '{path}': {reason}")]
    InvalidWindowsTargetPath { path: String, reason: &'static str },
    #[error("could not swap shim at {path:?} after {attempts} attempts: {source}")]
    SwapTimeout {
        path: PathBuf,
        attempts: u32,
        source: io::Error,
    },
    #[error("invalid shim artifact at {path:?}: {reason}")]
    InvalidArtifact { path: PathBuf, reason: String },
}

impl From<ShimError> for LpmError {
    fn from(e: ShimError) -> Self {
        LpmError::Io(io::Error::other(e.to_string()))
    }
}

/// One shim to be (re)emitted into a bin directory.
#[derive(Debug, Clone)]
pub struct Shim {
    /// The name to expose on PATH. Goes through [`validate_command_name`]
    /// before any filesystem call.
    pub command_name: String,
    /// Absolute path of the file the shim should invoke. Must live
    /// inside the install root the shim is associated with — but this
    /// invariant is enforced by the install pipeline, not by the
    /// shim writer (which only does platform-correct file emission).
    pub target: PathBuf,
}

/// Inventory of files actually written by [`emit_shim`]. The install
/// pipeline records this so it can verify the three-artifact invariant
/// on Windows and so uninstall can reverse the same set of writes
/// without guessing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmittedShim {
    pub command_name: String,
    pub artifacts: Vec<PathBuf>,
}

// Retry-with-backoff steps for Windows shim swaps. AV scanners and
// Explorer preview can briefly hold a handle on a `.cmd` / `.ps1`
// right when we're trying to overwrite it; the schedule matches the
// Unused on Unix where rename is atomic and not
// subject to transient sharing violations.
#[cfg(windows)]
const MAX_BACKOFF_RETRIES: u32 = 5;
#[cfg(windows)]
const BACKOFF_STEPS_MS: [u64; MAX_BACKOFF_RETRIES as usize] = [50, 150, 450, 1350, 4050];

// ─── Validation ───────────────────────────────────────────────────────

/// Reject command names that would produce unsafe filesystem paths or
/// crash the shell at exec time. Conservative on purpose — package
/// authors rarely need exotic characters in their bin names.
pub fn validate_command_name(name: &str) -> Result<(), ShimError> {
    validate_portable_command_name(name).map_err(|error| ShimError::InvalidCommandName {
        name: name.to_string(),
        reason: error.reason(),
    })
}

/// Windows-specific defense: the target path is interpolated literally
/// into a `.cmd` file. cmd.exe gives meaning to `&`, `|`, `<`, `>`,
/// `^`, `%`, `"`, and the line-ending bytes — any of those in the
/// target would either break the script or open a real injection
/// channel (think `&calc.exe&`). The Unix shim never interpolates the
/// path into a shell-evaluated context (it's an exec(2) argv), so this
/// check is Windows-only.
pub fn validate_windows_target_path(path: &str) -> Result<(), ShimError> {
    const DANGEROUS: &[char] = &['"', '&', '|', '<', '>', '^', '%', '\n', '\r'];
    for ch in DANGEROUS {
        if path.contains(*ch) {
            return Err(ShimError::InvalidWindowsTargetPath {
                path: path.to_string(),
                reason: match *ch {
                    '"' => "contains double-quote",
                    '&' => "contains ampersand",
                    '|' => "contains pipe",
                    '<' => "contains '<'",
                    '>' => "contains '>'",
                    '^' => "contains caret",
                    '%' => "contains percent",
                    '\n' | '\r' => "contains newline",
                    _ => unreachable!(),
                },
            });
        }
    }
    Ok(())
}

// ─── Emission ─────────────────────────────────────────────────────────

/// Emit `shim` into `bin_dir`, replacing any existing artifact at the
/// same name. Returns the inventory of files actually written.
///
/// `bin_dir` is created if missing. The shim's `command_name` and (on
/// Windows) `target` are validated before any filesystem work.
pub fn emit_shim(bin_dir: &Path, shim: &Shim) -> Result<EmittedShim, ShimError> {
    validate_command_name(&shim.command_name)?;
    std::fs::create_dir_all(bin_dir)?;

    #[cfg(unix)]
    {
        let link_path = bin_dir.join(&shim.command_name);
        atomic_replace_symlink_unix(&link_path, &shim.target)?;
        Ok(EmittedShim {
            command_name: shim.command_name.clone(),
            artifacts: vec![link_path],
        })
    }

    #[cfg(windows)]
    {
        let items = windows_shim_contents(bin_dir, shim)?;
        let artifacts =
            emit_multi_artifact_shim_with(bin_dir, items, atomic_replace_file_windows, |path| {
                remove_file_with_retry_windows(&lpm_common::as_extended_path(path))
            })?;
        Ok(EmittedShim {
            command_name: shim.command_name.clone(),
            artifacts,
        })
    }
}

/// Emit a multi-artifact shim set (used for Windows' `.cmd`/`.ps1`/bash triple)
/// with pre-flight directory checks and self-cleanup on partial failure.
///
/// Before writing any artifact, verifies none of the destination paths is a
/// directory and records which destinations pre-existed (snapshotting bounded
/// pre-existing bytes). If a later write fails, newly created files are removed
/// and overwritten pre-existing files are best-effort restored before returning
/// the error.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn emit_multi_artifact_shim_with<W, R>(
    bin_dir: &Path,
    items: [(String, String); 3],
    mut write_artifact: W,
    mut remove_artifact: R,
) -> Result<Vec<PathBuf>, ShimError>
where
    W: FnMut(&Path, &[u8]) -> Result<(), ShimError>,
    R: FnMut(&Path) -> Result<(), ShimError>,
{
    let mut planned: Vec<(PathBuf, String, Option<Vec<u8>>)> = Vec::with_capacity(items.len());
    for (name, contents) in items {
        let path = bin_dir.join(name);
        let extended = lpm_common::as_extended_path(&path);
        let prior_bytes = match std::fs::symlink_metadata(&extended) {
            Ok(meta) => {
                if meta.file_type().is_dir() {
                    return Err(ShimError::InvalidArtifact {
                        path,
                        reason: "destination path is a directory".to_string(),
                    });
                }
                if !meta.file_type().is_file() {
                    return Err(ShimError::InvalidArtifact {
                        path,
                        reason: "destination path is not a regular file".to_string(),
                    });
                }
                let bytes = lpm_common::read_file_capped_nofollow(
                    &extended,
                    WINDOWS_SHIM_CONTENT_CAP_BYTES,
                )
                .map_err(|err| ShimError::InvalidArtifact {
                    path: path.clone(),
                    reason: format!(
                        "existing destination cannot be snapshotted for rollback: {err}"
                    ),
                })?;
                Some(bytes)
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(err) => return Err(ShimError::Io(err)),
        };
        planned.push((path, contents, prior_bytes));
    }

    let mut written: Vec<(PathBuf, Option<Vec<u8>>)> = Vec::with_capacity(planned.len());
    let mut artifacts: Vec<PathBuf> = Vec::with_capacity(planned.len());
    for (path, contents, prior_bytes) in planned {
        if let Err(err) = write_artifact(&path, contents.as_bytes()) {
            let mut rollback_errors = Vec::new();
            for (written_path, old_bytes) in written.into_iter().rev() {
                let res = match old_bytes {
                    Some(bytes) => write_artifact(&written_path, &bytes),
                    None => remove_artifact(&written_path),
                };
                if let Err(rb_err) = res {
                    rollback_errors.push(format!("{}: {rb_err}", written_path.display()));
                }
            }
            if !rollback_errors.is_empty() {
                return Err(ShimError::InvalidArtifact {
                    path,
                    reason: format!(
                        "{err}; partial shim rollback also failed: {}",
                        rollback_errors.join("; ")
                    ),
                });
            }
            return Err(err);
        }
        artifacts.push(path.clone());
        written.push((path, prior_bytes));
    }

    Ok(artifacts)
}

/// Remove every artifact for `command_name` from `bin_dir`. Idempotent:
/// missing files are not an error. Returns the inventory of files that
/// were actually removed (useful for tests and tracing).
///
/// On Windows each artifact's removal is retried-with-backoff on
/// transient `ERROR_SHARING_VIOLATION` / `ERROR_ACCESS_DENIED` (AV
/// scanners, Explorer preview), mirroring [`emit_shim`]'s atomic
/// swap. Without retry, uninstall would commit even when a shim
/// briefly couldn't be unlinked, leaving a stale command on PATH
/// after the manifest row is gone.
pub fn remove_shim(bin_dir: &Path, command_name: &str) -> Result<Vec<PathBuf>, ShimError> {
    validate_command_name(command_name)?;
    let mut removed = Vec::new();

    #[cfg(unix)]
    {
        let link_path = bin_dir.join(command_name);
        // symlink_metadata so a dangling symlink still gets cleaned up.
        if std::fs::symlink_metadata(&link_path).is_ok() {
            std::fs::remove_file(&link_path)?;
            removed.push(link_path);
        }
    }

    #[cfg(windows)]
    {
        use lpm_common::as_extended_path;
        for suffix in [".cmd", ".ps1", ""] {
            let path = as_extended_path(&bin_dir.join(format!("{command_name}{suffix}")));
            if std::fs::symlink_metadata(&path).is_ok() {
                remove_file_with_retry_windows(&path)?;
                removed.push(path);
            }
        }
    }

    Ok(removed)
}

#[cfg(windows)]
fn remove_file_with_retry_windows(path: &Path) -> Result<(), ShimError> {
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION};
    let mut last_err = None;
    let mut attempts = 0u32;
    for sleep_ms in BACKOFF_STEPS_MS {
        match std::fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(e) => {
                attempts += 1;
                let raw = e.raw_os_error().map(|c| c as u32);
                let is_transient = matches!(
                    raw,
                    Some(ERROR_SHARING_VIOLATION) | Some(ERROR_ACCESS_DENIED)
                );
                last_err = Some(e);
                if !is_transient {
                    let e = last_err.take().unwrap();
                    return Err(ShimError::Io(e));
                }
                std::thread::sleep(std::time::Duration::from_millis(sleep_ms));
            }
        }
    }
    Err(ShimError::SwapTimeout {
        path: path.to_path_buf(),
        attempts,
        source: last_err.unwrap_or_else(|| io::Error::other("no source error captured")),
    })
}

/// Return the set of artifact paths that **would** be emitted for
/// `command_name` in `bin_dir`. Used by recovery to verify the
/// three-artifact invariant on Windows without having to re-emit
/// everything to discover what's missing.
pub fn expected_artifacts(bin_dir: &Path, command_name: &str) -> Vec<PathBuf> {
    #[cfg(unix)]
    {
        vec![bin_dir.join(command_name)]
    }
    #[cfg(windows)]
    {
        vec![
            bin_dir.join(format!("{command_name}.cmd")),
            bin_dir.join(format!("{command_name}.ps1")),
            bin_dir.join(command_name),
        ]
    }
}

/// True when every file in [`expected_artifacts`] for `command_name`
/// exists under `bin_dir`. False on the first missing file. Used by
/// recovery's three-artifact-invariant check.
pub fn artifacts_complete(bin_dir: &Path, command_name: &str) -> bool {
    expected_artifacts(bin_dir, command_name)
        .iter()
        .all(|p| p.exists())
}

const WINDOWS_SHIM_CONTENT_CAP_BYTES: u64 = 64 * 1024;

/// The form a Windows shim triple is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsShimForm {
    /// As shims are written now.
    Current,
    /// As releases before relative shims wrote it, naming its target whole,
    /// which a non-ASCII or `&` LPM home breaks.
    EarlierRelease,
}

/// Verify the complete Windows shim triple against the canonical templates,
/// and say which form it is in.
///
/// The check is compiled on every platform so the script formats can be
/// regression-tested without a Windows host. Each artifact must be a bounded,
/// regular, non-reparse file whose bytes exactly match the expected target,
/// as shims are written now or as releases before relative shims wrote them.
pub fn verify_windows_shim_triple(
    bin_dir: &Path,
    command_name: &str,
    target: &Path,
) -> Result<WindowsShimForm, ShimError> {
    let shim = Shim {
        command_name: command_name.to_string(),
        target: target.to_path_buf(),
    };
    let current = windows_shim_contents(bin_dir, &shim)?;
    let legacy = legacy_windows_shim_contents(&shim).ok();

    let mut form = WindowsShimForm::Current;
    for (index, (name, expected_content)) in current.into_iter().enumerate() {
        let path = bin_dir.join(&name);
        let actual =
            lpm_common::read_text_file_capped_nofollow(&path, WINDOWS_SHIM_CONTENT_CAP_BYTES)
                .map_err(|error| ShimError::InvalidArtifact {
                    path: path.clone(),
                    reason: error.to_string(),
                })?;
        if actual == expected_content {
            continue;
        }
        if legacy.as_ref().map(|legacy| &legacy[index].1) == Some(&actual) {
            form = WindowsShimForm::EarlierRelease;
            continue;
        }
        return Err(ShimError::InvalidArtifact {
            path,
            reason: "content does not match the expected target".to_string(),
        });
    }

    Ok(form)
}

/// Expected Windows command files in `bin_dir`, including their
/// shell-specific suffixes. They name the target relative to their own
/// directory where it shares their volume: an absolute path in them is read
/// in the console's code page by cmd.exe and in the ANSI one by Windows
/// PowerShell 5.1, so a non-ASCII user folder broke every global command.
pub fn windows_shim_contents(
    bin_dir: &Path,
    shim: &Shim,
) -> Result<[(String, String); 3], ShimError> {
    use lpm_common::symlink::{relative_path_on_one_volume, windows_plain_path};
    validate_windows_command_names(&shim.command_name)?;
    // A canonical `\\?\C:\…` target, as a local link's is, shares a volume
    // with the plain `C:\…` bin directory; and Node can't run it spelled so.
    let target_path = windows_plain_path(&shim.target);
    let target = target_path.to_string_lossy();
    let path = match relative_path_on_one_volume(&windows_plain_path(bin_dir), &target_path) {
        Some(relative) => ShimPath::Relative(relative.to_string_lossy().into_owned()),
        None => ShimPath::Absolute(target.clone().into_owned()),
    };
    validate_windows_target_path(path.text())?;
    Ok([
        (
            format!("{}.cmd", shim.command_name),
            cmd_template(&target, &path),
        ),
        (
            format!("{}.ps1", shim.command_name),
            ps1_template(&target, &path),
        ),
        (shim.command_name.clone(), bash_template(&target, &path)),
    ])
}

/// The Windows command files releases before relative shims wrote, with
/// `shim`'s target spelled out whole: what an existing shim may still hold.
pub fn legacy_windows_shim_contents(shim: &Shim) -> Result<[(String, String); 3], ShimError> {
    validate_windows_command_names(&shim.command_name)?;
    let target = shim.target.to_string_lossy();
    validate_windows_target_path(&target)?;
    Ok([
        (
            format!("{}.cmd", shim.command_name),
            legacy_cmd_template(&target),
        ),
        (
            format!("{}.ps1", shim.command_name),
            legacy_ps1_template(&target),
        ),
        (shim.command_name.clone(), legacy_bash_template(&target)),
    ])
}

fn validate_windows_command_names(command_name: &str) -> Result<(), ShimError> {
    validate_command_name(command_name)?;
    validate_command_name(&format!("{command_name}.cmd"))?;
    validate_command_name(&format!("{command_name}.ps1"))
}

/// How a Windows shim names its target.
enum ShimPath {
    /// The way from the shim's directory, with `\` separators.
    Relative(String),
    /// The whole path, for a target on another volume.
    Absolute(String),
}

impl ShimPath {
    fn text(&self) -> &str {
        match self {
            Self::Relative(text) | Self::Absolute(text) => text,
        }
    }

    /// The path as a `.cmd` file that starts with
    /// [`lpm_common::symlink::WINDOWS_CMD_SHIM_PREAMBLE`] spells it.
    fn cmd(&self) -> String {
        match self {
            Self::Relative(relative) => format!("%dp0%{relative}"),
            Self::Absolute(absolute) => absolute.clone(),
        }
    }
}

// ─── Unix internals ───────────────────────────────────────────────────

#[cfg(unix)]
fn atomic_replace_symlink_unix(link_path: &Path, target: &Path) -> Result<(), ShimError> {
    lpm_common::replace_symlink_atomic(link_path, target).map_err(ShimError::Io)
}

// ─── Windows internals ────────────────────────────────────────────────

fn project_command_shim(target: &str) -> Option<String> {
    let normalized = target.replace('\\', "/");
    let (parent, _) = normalized.rsplit_once('/')?;
    parent
        .ends_with("/node_modules/.bin")
        .then(|| format!("{target}.cmd"))
}

fn cmd_template(target: &str, path: &ShimPath) -> String {
    let preamble = lpm_common::symlink::WINDOWS_CMD_SHIM_PREAMBLE;
    let script = path.cmd();
    if project_command_shim(target).is_some() {
        return format!("{preamble}@\"{script}.cmd\" %*\r\n");
    }
    // Prefer a co-located node.exe, fall back to PATH, as project shims do.
    format!(
        "{preamble}{}",
        lpm_common::symlink::windows_node_cmd_shim_body(&script, None)
    )
}

fn ps1_template(target: &str, path: &ShimPath) -> String {
    let literal = |text: &str| format!("'{}'", text.replace('\'', "''"));
    if project_command_shim(target).is_some() {
        let command = match path {
            ShimPath::Relative(relative) => format!(
                "(Join-Path $PSScriptRoot {})",
                literal(&format!("{relative}.cmd"))
            ),
            ShimPath::Absolute(absolute) => literal(&format!("{absolute}.cmd")),
        };
        return format!("#!/usr/bin/env pwsh\n& {command} @args\nexit $LASTEXITCODE\n");
    }
    let literal_target = match path {
        ShimPath::Relative(relative) => format!("(Join-Path $basedir {})", literal(relative)),
        ShimPath::Absolute(absolute) => literal(absolute),
    };
    format!(
        "#!/usr/bin/env pwsh\n\
         $basedir = Split-Path $MyInvocation.MyCommand.Definition -Parent\n\
         $exe = Join-Path $basedir 'node.exe'\n\
         if (Test-Path $exe) {{ & $exe {literal_target} $args }}\n\
         else {{ & node {literal_target} $args }}\n"
    )
}

fn bash_template(target: &str, path: &ShimPath) -> String {
    if project_command_shim(target).is_some() {
        return legacy_bash_template(target);
    }
    let quoted = |text: &str| format!("'{}'", text.replace('\'', "'\"'\"'"));
    let literal_target = match path {
        ShimPath::Relative(relative) => {
            format!("\"$basedir\"/{}", quoted(&relative.replace('\\', "/")))
        }
        ShimPath::Absolute(absolute) => quoted(absolute),
    };
    format!(
        "#!/bin/sh\n\
         basedir=$(dirname \"$(echo \"$0\" | sed -e 's,\\\\,/,g')\")\n\
         case `uname` in\n\
             *CYGWIN*|*MINGW*|*MSYS*) basedir=`cygpath -w \"$basedir\"` ;;\n\
         esac\n\
         if [ -x \"$basedir/node\" ]; then\n\
             exec \"$basedir/node\"  {literal_target} \"$@\"\n\
         else\n\
             exec node  {literal_target} \"$@\"\n\
         fi\n"
    )
}

fn legacy_cmd_template(target: &str) -> String {
    if let Some(command) = project_command_shim(target) {
        return format!("@\"{command}\" %*\n");
    }
    // Mirrors lpm-linker's existing .cmd template at lib.rs:1080-1085 so
    // global shims behave the same as project node_modules/.bin shims:
    // prefer a co-located node.exe, fall back to PATH.
    format!(
        "@IF EXIST \"%~dp0\\node.exe\" (\n  \"%~dp0\\node.exe\" \"{target}\" %*\n) ELSE (\n  node \"{target}\" %*\n)",
    )
}

fn legacy_ps1_template(target: &str) -> String {
    if let Some(command) = project_command_shim(target) {
        let quoted = command.replace('\'', "''");
        return format!("#!/usr/bin/env pwsh\n& '{quoted}' @args\nexit $LASTEXITCODE\n");
    }
    let literal_target = if target.contains(['$', '`']) {
        format!("'{}'", target.replace('\'', "''"))
    } else {
        format!("\"{target}\"")
    };
    // PowerShell mirror of the .cmd template. `$env:PATH` covers the
    // PATH-fallback branch since PowerShell's `&` operator resolves
    // through PATH the same way cmd.exe does.
    format!(
        "#!/usr/bin/env pwsh\n\
         $basedir = Split-Path $MyInvocation.MyCommand.Definition -Parent\n\
         $exe = Join-Path $basedir 'node.exe'\n\
         if (Test-Path $exe) {{ & $exe {literal_target} $args }}\n\
         else {{ & node {literal_target} $args }}\n"
    )
}

fn legacy_bash_template(target: &str) -> String {
    if project_command_shim(target).is_some() {
        return "#!/bin/sh\nexec powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File \"$0.ps1\" \"$@\"\n".into();
    }
    let literal_target = if target.contains(['$', '`']) {
        format!("'{}'", target.replace('\'', "'\"'\"'"))
    } else {
        format!("\"{target}\"")
    };
    // Mirrors npm's no-extension bash shim. Path-fallback model matches
    // the .cmd/.ps1 templates so all three artifacts behave the same.
    format!(
        "#!/bin/sh\n\
         basedir=$(dirname \"$(echo \"$0\" | sed -e 's,\\\\,/,g')\")\n\
         case `uname` in\n\
             *CYGWIN*|*MINGW*|*MSYS*) basedir=`cygpath -w \"$basedir\"` ;;\n\
         esac\n\
         if [ -x \"$basedir/node\" ]; then\n\
             exec \"$basedir/node\"  {literal_target} \"$@\"\n\
         else\n\
             exec node  {literal_target} \"$@\"\n\
         fi\n"
    )
}

#[cfg(windows)]
fn atomic_replace_file_windows(path: &Path, contents: &[u8]) -> Result<(), ShimError> {
    use lpm_common::as_extended_path;
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION};

    // Route every Windows fs op through the
    // extended-length helper so a deeply-nested `~/.lpm/global/installs/`
    // hierarchy doesn't truncate at the legacy 260-char ceiling.
    let path_ext = as_extended_path(path);
    lpm_common::write_file_atomic_with_options(
        &path_ext,
        contents,
        lpm_common::AtomicWriteOptions::new().sync_file(),
    )
    .map_err(|source| {
        let raw = source.raw_os_error().map(|code| code as u32);
        if matches!(
            raw,
            Some(ERROR_SHARING_VIOLATION) | Some(ERROR_ACCESS_DENIED)
        ) {
            ShimError::SwapTimeout {
                path: path.to_path_buf(),
                attempts: MAX_BACKOFF_RETRIES + 1,
                source,
            }
        } else {
            ShimError::Io(source)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[cfg(unix)]
    #[test]
    fn windows_bash_shim_passes_shell_syntax_as_a_literal_path() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = TempDir::new().unwrap();
        let target = dir
            .path()
            .join("$(touch injected)-`touch injected2`-'tool.js");
        let shim = dir.path().join("tool");
        let text = target.to_string_lossy().into_owned();
        std::fs::write(
            &shim,
            bash_template(&text, &ShimPath::Absolute(text.clone())),
        )
        .unwrap();
        let node = dir.path().join("node");
        std::fs::write(&node, "#!/bin/sh\nprintf '%s\\n' \"$1\"\n").unwrap();
        std::fs::set_permissions(&node, std::fs::Permissions::from_mode(0o755)).unwrap();
        let result = std::process::Command::new("sh")
            .arg(&shim)
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert!(result.status.success());
        assert_eq!(
            String::from_utf8(result.stdout).unwrap().trim_end(),
            target.to_string_lossy()
        );
        assert!(!dir.path().join("injected").exists());
        assert!(!dir.path().join("injected2").exists());
    }

    #[test]
    fn windows_powershell_shim_quotes_expansion_characters_literally() {
        let target = "C:/$(Start-Process calc)/`variable/'tool.js";
        let text = ps1_template(target, &ShimPath::Absolute(target.into()));
        assert!(text.contains("& node 'C:/$(Start-Process calc)/`variable/''tool.js' $args"));
    }

    #[test]
    fn windows_shim_rejects_a_command_whose_suffix_exceeds_the_filename_limit() {
        let shim = Shim {
            command_name: "x".repeat(253),
            target: PathBuf::from("C:/tool.js"),
        };
        assert!(windows_shim_contents(Path::new("C:/bin"), &shim).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn bash_shim_forwards_to_the_materialized_project_command() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let project_bin = dir.path().join("project with spaces/node_modules/.bin");
        std::fs::create_dir_all(&project_bin).unwrap();
        let target = project_bin.join("tool.cmd");
        std::fs::write(&target, "#!/bin/sh\nprintf '%s\\n' \"$1\"\nexit 7\n").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        let wrapper = dir.path().join("global-tool");
        std::fs::write(&wrapper, {
            let text = project_bin.join("tool").to_string_lossy().into_owned();
            bash_template(&text, &ShimPath::Absolute(text.clone()))
        })
        .unwrap();
        let powershell = dir.path().join("powershell.exe");
        std::fs::write(
            &powershell,
            "#!/bin/sh\nwhile [ \"$1\" != -File ]; do shift; done\nshift\nexec sh \"$@\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&powershell, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(
            dir.path().join("global-tool.ps1"),
            format!("#!/bin/sh\nexec '{}' \"$@\"\n", target.display()),
        )
        .unwrap();
        let test_path = std::env::join_paths(
            std::iter::once(dir.path().to_path_buf())
                .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
        )
        .unwrap();
        let output = std::process::Command::new("sh")
            .env("PATH", test_path)
            .arg(wrapper)
            .arg("hello space")
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(7),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            "hello space"
        );
    }
    /// A shim ends its batch file before Node starts, so Ctrl+C asks
    /// nothing; Node still gets the arguments, and cmd.exe ends with its
    /// exit code.
    #[cfg(windows)]
    #[test]
    fn windows_node_shims_end_their_batch_file_and_keep_nodes_exit_code() {
        use std::os::windows::process::CommandExt;
        if std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
            .all(|directory| !directory.join("node.exe").is_file())
        {
            eprintln!("skipped: no node.exe on PATH");
            return;
        }
        let dir = TempDir::new().unwrap();
        let root_text = dir.path().to_str().unwrap();
        let root = Path::new(root_text.strip_prefix(r"\\?\").unwrap_or(root_text)).join("Çağrı");
        let package = root.join("pkg");
        std::fs::create_dir_all(&package).unwrap();
        let script = package.join("tool.js");
        std::fs::write(
            &script,
            "process.stdout.write([...process.argv.slice(2), process.env._prog ?? 'none', \
             process.env.dp0 ?? 'none'].join('|')); process.exit(3);\n",
        )
        .unwrap();
        let global_bin = root.join("global bin");
        emit_shim(
            &global_bin,
            &Shim {
                command_name: "tool".into(),
                target: script,
            },
        )
        .unwrap();
        let shim = std::fs::read_to_string(global_bin.join("tool.cmd")).unwrap();
        assert!(shim.contains("GOTO #_undefined_#"), "{shim}");

        let output = std::process::Command::new("cmd.exe")
            .args(["/d", "/s", "/c"])
            .raw_arg(format!(
                "\"\"{}\" \"hello space\" two\"",
                global_bin.join("tool.cmd").display()
            ))
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(3),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        // The shim's own variables are gone by the time Node runs: its batch
        // file, and its SETLOCAL, ended first.
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            "hello space|two|none|none"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_global_shims_forward_arguments_and_exit_code_to_project_shims() {
        use std::os::windows::process::CommandExt;
        let dir = TempDir::new().unwrap();
        let root_text = dir.path().to_str().unwrap();
        // A user folder like `C:\Users\Çağrı`: cmd.exe and Windows
        // PowerShell 5.1 read a path spelled out in a shim in the console's
        // or the ANSI code page, so the shims must not spell it out.
        let root = Path::new(root_text.strip_prefix(r"\\?\").unwrap_or(root_text)).join("Çağrı");
        let project_bin = root.join("project with spaces/node_modules/.bin");
        std::fs::create_dir_all(&project_bin).unwrap();
        std::fs::write(project_bin.join("tool.cmd"), "@echo %~1\r\n@exit /b 7\r\n").unwrap();
        let global_bin = root.join("global !x! bin");
        emit_shim(
            &global_bin,
            &Shim {
                command_name: "tool".into(),
                target: project_bin.join("tool"),
            },
        )
        .unwrap();
        let output = std::process::Command::new("cmd.exe")
            .args(["/d", "/s", "/c"])
            .raw_arg(format!(
                "\"\"{}\" \"hello space\"\"",
                global_bin.join("tool.cmd").display()
            ))
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(7),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            "hello space"
        );
        // Found on PATH by a quoted name, from another directory, where
        // `%~dp0` in a batch file's main body names the current directory;
        // and with delayed expansion on, which would read `!x!` out of the
        // shim's own path.
        let path = std::env::join_paths(
            std::iter::once(global_bin.clone())
                .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
        )
        .unwrap();
        let output = std::process::Command::new("cmd.exe")
            .args(["/d", "/v:on", "/s", "/c"])
            .raw_arg("\"\"tool\" \"hello space\"\"")
            .env("PATH", path)
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(7), "{output:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            "hello space"
        );
        let output = std::process::Command::new("powershell.exe")
            .args([
                "-NoLogo",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
            ])
            .arg(global_bin.join("tool.ps1"))
            .arg("hello space")
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(7),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            "hello space"
        );
        let system_root = PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        let git_bash = std::env::split_paths(&std::env::var_os("PATH").unwrap())
            .filter(|directory| !directory.starts_with(&system_root))
            .map(|directory| directory.join("bash.exe"))
            .find(|binary| binary.is_file())
            .expect("Git Bash is required for the native shim regression");
        let output = std::process::Command::new(git_bash)
            .arg(global_bin.join("tool").to_string_lossy().replace('\\', "/"))
            .arg("hello space")
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(7),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            "hello space"
        );
    }

    fn shim(name: &str, target: &str) -> Shim {
        Shim {
            command_name: name.to_string(),
            target: PathBuf::from(target),
        }
    }

    fn write_windows_triple(bin_dir: &Path, name: &str, target: &str) {
        std::fs::create_dir_all(bin_dir).unwrap();
        std::fs::write(
            bin_dir.join(format!("{name}.cmd")),
            legacy_cmd_template(target),
        )
        .unwrap();
        std::fs::write(
            bin_dir.join(format!("{name}.ps1")),
            legacy_ps1_template(target),
        )
        .unwrap();
        std::fs::write(bin_dir.join(name), legacy_bash_template(target)).unwrap();
    }

    /// A link resolves its paths to `\\?\` ones, which Node can't run from,
    /// a share's (`\\?\UNC\…`) too.
    #[cfg(windows)]
    #[test]
    fn windows_shims_name_paths_without_a_verbatim_prefix() {
        let preamble = lpm_common::symlink::WINDOWS_CMD_SHIM_PREAMBLE;
        for (bin, target) in [
            (
                r"C:\Users\dev\.lpm\bin",
                r"\\?\C:\Users\dev\.lpm\global\installs\tsc\node_modules\.bin\tsc",
            ),
            (
                r"\\server\share\dev\.lpm\bin",
                r"\\?\UNC\server\share\dev\.lpm\global\installs\tsc\node_modules\.bin\tsc",
            ),
        ] {
            let [cmd, ..] = windows_shim_contents(
                Path::new(bin),
                &Shim {
                    command_name: "tsc".into(),
                    target: PathBuf::from(target),
                },
            )
            .unwrap();
            assert_eq!(
                cmd.1,
                format!(
                    "{preamble}@\"%dp0%..\\global\\installs\\tsc\\node_modules\\.bin\\tsc.cmd\" %*\r\n"
                ),
                "{target}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_shims_name_their_target_relative_to_themselves() {
        let bin = Path::new(r"C:\Users\Çağrı\.lpm\bin");
        let target = Path::new(r"C:\Users\Çağrı\.lpm\global\installs\tsc\node_modules\.bin\tsc");
        let [cmd, ps1, bash] = windows_shim_contents(
            bin,
            &Shim {
                command_name: "tsc".into(),
                target: target.to_path_buf(),
            },
        )
        .unwrap();
        let preamble = lpm_common::symlink::WINDOWS_CMD_SHIM_PREAMBLE;
        assert_eq!(
            cmd.1,
            format!(
                "{preamble}@\"%dp0%..\\global\\installs\\tsc\\node_modules\\.bin\\tsc.cmd\" %*\r\n"
            )
        );
        assert_eq!(
            ps1.1,
            "#!/usr/bin/env pwsh\n& (Join-Path $PSScriptRoot '..\\global\\installs\\tsc\\node_modules\\.bin\\tsc.cmd') @args\nexit $LASTEXITCODE\n"
        );
        for (name, text) in [cmd, ps1, bash] {
            assert!(text.is_ascii(), "{name}: {text}");
        }
        // A home typed in another case than its folders on disk, or a share
        // named in another case, still shares them with the target.
        for (bin, target) in [
            (r"c:\users\çağrı\.lpm\bin", target),
            (
                r"\\fileserver\Home\.lpm\bin",
                Path::new(r"\\FILESERVER\home\.lpm\global\installs\tsc\node_modules\.bin\tsc"),
            ),
        ] {
            let [cmd, ..] = windows_shim_contents(
                Path::new(bin),
                &Shim {
                    command_name: "tsc".into(),
                    target: target.to_path_buf(),
                },
            )
            .unwrap();
            assert_eq!(
                cmd.1,
                format!(
                    "{preamble}@\"%dp0%..\\global\\installs\\tsc\\node_modules\\.bin\\tsc.cmd\" %*\r\n"
                ),
                "{bin}"
            );
        }
        // Another volume can't be reached relatively.
        let [cmd, ..] = windows_shim_contents(
            bin,
            &Shim {
                command_name: "tsc".into(),
                target: PathBuf::from(r"D:\tools\node_modules\.bin\tsc"),
            },
        )
        .unwrap();
        assert_eq!(
            cmd.1,
            format!("{preamble}@\"D:\\tools\\node_modules\\.bin\\tsc.cmd\" %*\r\n")
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_shim_verifier_accepts_the_current_triple_and_rejects_a_mix_of_targets() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join(r"global\pkg\node_modules\.bin\tool");
        let shim = Shim {
            command_name: "tool".into(),
            target: target.clone(),
        };
        for (name, text) in windows_shim_contents(dir.path(), &shim).unwrap() {
            std::fs::write(dir.path().join(name), text).unwrap();
        }
        assert!(verify_windows_shim_triple(dir.path(), "tool", &target).is_ok());
        let other = dir.path().join(r"global\other\node_modules\.bin\tool");
        assert!(verify_windows_shim_triple(dir.path(), "tool", &other).is_err());
    }

    #[test]
    fn windows_shim_verifier_accepts_the_canonical_triple() {
        let dir = tempfile::tempdir().unwrap();
        let target = Path::new(r"C:\lpm\global\pkg\node_modules\.bin\tool");
        write_windows_triple(dir.path(), "tool", &target.to_string_lossy());

        assert!(verify_windows_shim_triple(dir.path(), "tool", target).is_ok());
    }

    #[test]
    fn windows_shim_verifier_rejects_an_altered_artifact() {
        let dir = tempfile::tempdir().unwrap();
        let target = Path::new(r"C:\lpm\global\pkg\node_modules\.bin\tool");
        write_windows_triple(dir.path(), "tool", &target.to_string_lossy());
        std::fs::write(dir.path().join("tool.cmd"), "@echo hijacked\n").unwrap();

        let error = verify_windows_shim_triple(dir.path(), "tool", target).unwrap_err();
        assert!(error.to_string().contains("content does not match"));
    }

    #[test]
    fn windows_shim_verifier_rejects_a_wrong_target() {
        let dir = tempfile::tempdir().unwrap();
        let stale = r"C:\lpm\global\old\node_modules\.bin\tool";
        let expected = Path::new(r"C:\lpm\global\new\node_modules\.bin\tool");
        write_windows_triple(dir.path(), "tool", stale);

        let error = verify_windows_shim_triple(dir.path(), "tool", expected).unwrap_err();
        assert!(error.to_string().contains("content does not match"));
    }

    #[test]
    fn windows_shim_verifier_rejects_a_missing_triple_member() {
        let dir = tempfile::tempdir().unwrap();
        let target = Path::new(r"C:\lpm\global\pkg\node_modules\.bin\tool");
        write_windows_triple(dir.path(), "tool", &target.to_string_lossy());
        std::fs::remove_file(dir.path().join("tool.ps1")).unwrap();

        let error = verify_windows_shim_triple(dir.path(), "tool", target).unwrap_err();
        assert!(error.to_string().contains("was not found"));
    }

    #[test]
    fn windows_shim_verifier_rejects_a_directory_artifact() {
        let dir = tempfile::tempdir().unwrap();
        let target = Path::new(r"C:\lpm\global\pkg\node_modules\.bin\tool");
        write_windows_triple(dir.path(), "tool", &target.to_string_lossy());
        std::fs::remove_file(dir.path().join("tool.cmd")).unwrap();
        std::fs::create_dir(dir.path().join("tool.cmd")).unwrap();

        let error = verify_windows_shim_triple(dir.path(), "tool", target).unwrap_err();
        assert!(
            matches!(
                &error,
                ShimError::InvalidArtifact { path, .. }
                    if path == &dir.path().join("tool.cmd")
            ),
            "unexpected error: {error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn windows_shim_verifier_does_not_follow_a_linked_artifact() {
        let dir = tempfile::tempdir().unwrap();
        let target = Path::new(r"C:\lpm\global\pkg\node_modules\.bin\tool");
        write_windows_triple(dir.path(), "tool", &target.to_string_lossy());
        let external = dir.path().join("external.cmd");
        std::fs::write(&external, legacy_cmd_template(&target.to_string_lossy())).unwrap();
        std::fs::remove_file(dir.path().join("tool.cmd")).unwrap();
        std::os::unix::fs::symlink(&external, dir.path().join("tool.cmd")).unwrap();

        assert!(verify_windows_shim_triple(dir.path(), "tool", target).is_err());
    }

    // ─── Validation tests ───────────────────────────────────────────

    #[test]
    fn validate_command_name_rejects_empty() {
        assert!(validate_command_name("").is_err());
    }

    #[test]
    fn validate_command_name_rejects_path_separators() {
        for bad in ["foo/bar", "foo\\bar", "../etc/passwd"] {
            assert!(
                validate_command_name(bad).is_err(),
                "expected error for {bad:?}"
            );
        }
    }

    #[test]
    fn validate_command_name_rejects_dotdot() {
        assert!(validate_command_name("..").is_err());
        assert!(validate_command_name("foo..bar").is_err());
    }

    #[test]
    fn validate_command_name_rejects_null_byte() {
        assert!(validate_command_name("foo\0bar").is_err());
    }

    #[test]
    fn validate_command_name_rejects_windows_invalid_names() {
        for name in ["CON", "nul.js", "foo:bar", "foo.", "foo "] {
            assert!(
                validate_command_name(name).is_err(),
                "expected {name:?} to be rejected"
            );
        }
    }

    #[test]
    fn validate_command_name_accepts_leading_dash() {
        // Leading dashes are uncommon but valid bin names.
        assert!(validate_command_name("-rf").is_ok());
        assert!(validate_command_name("--help").is_ok());
    }

    #[test]
    fn validate_command_name_rejects_long_names() {
        let long = "a".repeat(256);
        assert!(validate_command_name(&long).is_err());
    }

    #[test]
    fn validate_command_name_accepts_normal_names() {
        for ok in [
            "eslint",
            "tsc",
            "create-next-app",
            "neo",
            "_internal",
            "x86_64",
        ] {
            assert!(validate_command_name(ok).is_ok(), "expected ok for {ok:?}");
        }
    }

    #[test]
    fn validate_windows_target_path_rejects_metachars() {
        let bad_paths: [&str; 5] = [
            r#"C:\path"with"quotes"#,
            r"C:\path&injection",
            r"C:\path|pipe",
            "C:\\path\nwith\nlf",
            "C:\\path\rwith\rcr",
        ];
        for bad in bad_paths {
            assert!(
                validate_windows_target_path(bad).is_err(),
                "expected error for {bad:?}"
            );
        }
    }

    #[test]
    fn validate_windows_target_path_accepts_normal_paths() {
        for ok in [
            r"C:\Users\me\AppData\Local\.lpm\global\installs\eslint@9\node_modules\eslint\bin\eslint.js",
            r"D:\src\node_modules\.bin\foo",
        ] {
            assert!(
                validate_windows_target_path(ok).is_ok(),
                "expected ok for {ok:?}"
            );
        }
    }

    // ─── Emission / removal — Unix ──────────────────────────────────

    #[test]
    #[cfg(unix)]
    fn emit_creates_symlink_at_command_name_pointing_at_target() {
        let tmp = TempDir::new().unwrap();
        let bin = tmp.path().join("bin");
        let target = tmp.path().join("install/eslint/bin/eslint.js");
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(&target, "// fake bin").unwrap();

        let emitted = emit_shim(
            &bin,
            &Shim {
                command_name: "eslint".into(),
                target: target.clone(),
            },
        )
        .unwrap();

        let link = bin.join("eslint");
        assert_eq!(emitted.artifacts, vec![link.clone()]);
        let resolved = std::fs::read_link(&link).unwrap();
        assert_eq!(resolved, target);
    }

    #[test]
    #[cfg(unix)]
    fn emit_replaces_existing_symlink_atomically() {
        let tmp = TempDir::new().unwrap();
        let bin = tmp.path().join("bin");
        let old_target = tmp.path().join("old/eslint.js");
        let new_target = tmp.path().join("new/eslint.js");
        std::fs::create_dir_all(old_target.parent().unwrap()).unwrap();
        std::fs::create_dir_all(new_target.parent().unwrap()).unwrap();
        std::fs::write(&old_target, "old").unwrap();
        std::fs::write(&new_target, "new").unwrap();

        emit_shim(
            &bin,
            &Shim {
                command_name: "eslint".into(),
                target: old_target,
            },
        )
        .unwrap();
        emit_shim(
            &bin,
            &Shim {
                command_name: "eslint".into(),
                target: new_target.clone(),
            },
        )
        .unwrap();

        let link = bin.join("eslint");
        let resolved = std::fs::read_link(&link).unwrap();
        assert_eq!(resolved, new_target, "symlink must point at new target");
    }

    #[test]
    #[cfg(unix)]
    fn emit_creates_bin_dir_if_missing() {
        let tmp = TempDir::new().unwrap();
        let bin = tmp.path().join("nested/bin");
        let target = tmp.path().join("eslint.js");
        std::fs::write(&target, "").unwrap();

        emit_shim(&bin, &shim("eslint", target.to_str().unwrap())).unwrap();
        assert!(bin.is_dir());
    }

    #[test]
    #[cfg(unix)]
    fn emit_leaves_no_tempfile_on_success() {
        let tmp = TempDir::new().unwrap();
        let bin = tmp.path().join("bin");
        let target = tmp.path().join("eslint.js");
        std::fs::write(&target, "").unwrap();

        emit_shim(&bin, &shim("eslint", target.to_str().unwrap())).unwrap();

        let leaks: Vec<_> = std::fs::read_dir(&bin)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.starts_with(".eslint.") && n.ends_with(".tmp")
            })
            .collect();
        assert!(leaks.is_empty(), "tempfile leaked: {leaks:?}");
    }

    #[test]
    #[cfg(unix)]
    fn remove_shim_cleans_up_symlink() {
        let tmp = TempDir::new().unwrap();
        let bin = tmp.path().join("bin");
        let target = tmp.path().join("eslint.js");
        std::fs::write(&target, "").unwrap();
        emit_shim(&bin, &shim("eslint", target.to_str().unwrap())).unwrap();

        let removed = remove_shim(&bin, "eslint").unwrap();
        assert_eq!(removed, vec![bin.join("eslint")]);
        assert!(!bin.join("eslint").exists());
    }

    #[test]
    #[cfg(unix)]
    fn remove_shim_is_idempotent() {
        let tmp = TempDir::new().unwrap();
        let bin = tmp.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        // No shim exists; removal is a no-op success.
        let removed = remove_shim(&bin, "missing").unwrap();
        assert!(removed.is_empty());
    }

    #[test]
    #[cfg(unix)]
    fn remove_shim_handles_dangling_symlink() {
        let tmp = TempDir::new().unwrap();
        let bin = tmp.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::os::unix::fs::symlink("/does/not/exist", bin.join("ghost")).unwrap();
        let removed = remove_shim(&bin, "ghost").unwrap();
        assert_eq!(removed, vec![bin.join("ghost")]);
    }

    // ─── Emission / removal — Windows ───────────────────────────────

    #[test]
    #[cfg(windows)]
    fn emit_creates_three_artifact_triple() {
        let tmp = TempDir::new().unwrap();
        let bin = tmp.path().join("bin");
        let target = tmp.path().join("eslint.js");
        std::fs::write(&target, "").unwrap();

        let emitted = emit_shim(&bin, &shim("eslint", target.to_str().unwrap())).unwrap();
        assert_eq!(emitted.artifacts.len(), 3);
        assert!(bin.join("eslint.cmd").exists());
        assert!(bin.join("eslint.ps1").exists());
        assert!(bin.join("eslint").exists());
    }

    #[test]
    #[cfg(windows)]
    fn emit_cmd_template_has_path_fallback() {
        let tmp = TempDir::new().unwrap();
        let bin = tmp.path().join("bin");
        let target = tmp.path().join("eslint.js");
        std::fs::write(&target, "").unwrap();
        emit_shim(&bin, &shim("eslint", target.to_str().unwrap())).unwrap();

        // The node.exe beside the shim, else the first node.exe on PATH,
        // else `node` as cmd.exe finds it.
        let cmd = std::fs::read_to_string(bin.join("eslint.cmd")).unwrap();
        assert!(cmd.contains("@IF EXIST \"%dp0%node.exe\" SET \"_prog=%dp0%node.exe\""));
        assert!(cmd.contains("SET \"_prog=%%~$PATH:I\""));
        assert!(cmd.contains("@SET \"_prog=node\""));
        assert!(cmd.contains("\"%_prog%\""));
    }

    #[test]
    #[cfg(windows)]
    fn emit_rejects_target_path_with_cmd_metachars() {
        let tmp = TempDir::new().unwrap();
        let bin = tmp.path().join("bin");
        let bad_target = "C:\\path&injection\\eslint.js";
        let err = emit_shim(&bin, &shim("eslint", bad_target)).unwrap_err();
        assert!(matches!(err, ShimError::InvalidWindowsTargetPath { .. }));
    }

    #[test]
    #[cfg(windows)]
    fn remove_shim_cleans_up_all_three_artifacts() {
        let tmp = TempDir::new().unwrap();
        let bin = tmp.path().join("bin");
        let target = tmp.path().join("eslint.js");
        std::fs::write(&target, "").unwrap();
        emit_shim(&bin, &shim("eslint", target.to_str().unwrap())).unwrap();

        let removed = remove_shim(&bin, "eslint").unwrap();
        assert_eq!(removed.len(), 3);
        assert!(!bin.join("eslint.cmd").exists());
        assert!(!bin.join("eslint.ps1").exists());
        assert!(!bin.join("eslint").exists());
    }

    // ─── Inventory / completeness ───────────────────────────────────

    #[test]
    fn expected_artifacts_returns_one_path_on_unix_three_on_windows() {
        let bin = Path::new("/tmp/bin");
        let paths = expected_artifacts(bin, "eslint");
        #[cfg(unix)]
        assert_eq!(paths.len(), 1);
        #[cfg(windows)]
        assert_eq!(paths.len(), 3);
    }

    #[test]
    #[cfg(unix)]
    fn artifacts_complete_true_after_emit_false_after_remove() {
        let tmp = TempDir::new().unwrap();
        let bin = tmp.path().join("bin");
        let target = tmp.path().join("eslint.js");
        std::fs::write(&target, "").unwrap();
        emit_shim(&bin, &shim("eslint", target.to_str().unwrap())).unwrap();
        assert!(artifacts_complete(&bin, "eslint"));
        remove_shim(&bin, "eslint").unwrap();
        assert!(!artifacts_complete(&bin, "eslint"));
    }

    #[test]
    #[cfg(windows)]
    fn artifacts_complete_false_when_partial_triple_present() {
        // The three-artifact invariant: a partial triple counts as
        // not-committed. Recovery uses this predicate to detect
        // crashes mid-emission.
        let tmp = TempDir::new().unwrap();
        let bin = tmp.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("eslint.cmd"), "x").unwrap();
        std::fs::write(bin.join("eslint.ps1"), "y").unwrap();
        // bash shim deliberately missing
        assert!(!artifacts_complete(&bin, "eslint"));
    }

    #[test]
    fn invalid_command_name_returns_error_before_any_filesystem_call() {
        let tmp = TempDir::new().unwrap();
        let bin = tmp.path().join("bin");
        let err = emit_shim(&bin, &shim("../escape", "/tmp/x")).unwrap_err();
        assert!(matches!(err, ShimError::InvalidCommandName { .. }));
        // bin dir must NOT have been created.
        assert!(!bin.exists());
    }

    #[test]
    fn multi_artifact_shim_rejects_preexisting_directory_before_writing_any_file() {
        let tmp = TempDir::new().unwrap();
        let bin = tmp.path().join("bin");
        std::fs::create_dir_all(bin.join("tool.ps1")).unwrap();
        let sentinel = bin.join("tool.ps1").join("keep.txt");
        std::fs::write(&sentinel, b"keep").unwrap();

        let items = [
            ("tool.cmd".to_string(), "cmd".to_string()),
            ("tool.ps1".to_string(), "ps1".to_string()),
            ("tool".to_string(), "sh".to_string()),
        ];
        let mut writes = 0usize;
        let err = emit_multi_artifact_shim_with(
            &bin,
            items,
            |p, bytes| {
                writes += 1;
                std::fs::write(p, bytes).map_err(ShimError::Io)
            },
            |p| std::fs::remove_file(p).map_err(ShimError::Io),
        )
        .unwrap_err();

        assert!(matches!(err, ShimError::InvalidArtifact { .. }));
        assert_eq!(
            writes, 0,
            "no artifact should be written when any target is a directory"
        );
        assert!(!bin.join("tool.cmd").exists());
        assert!(sentinel.is_file());
    }

    #[test]
    fn multi_artifact_shim_cleans_new_files_and_restores_preexisting_on_partial_failure() {
        let tmp = TempDir::new().unwrap();
        let bin = tmp.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        // `tool.cmd` pre-existed; `tool.ps1` is newly created; `tool` fails on write.
        std::fs::write(bin.join("tool.cmd"), b"ORIGINAL_CMD").unwrap();

        let items = [
            ("tool.cmd".to_string(), "NEW_CMD".to_string()),
            ("tool.ps1".to_string(), "NEW_PS1".to_string()),
            ("tool".to_string(), "NEW_SH".to_string()),
        ];
        let mut call = 0usize;
        let err = emit_multi_artifact_shim_with(
            &bin,
            items,
            |p, bytes| {
                call += 1;
                if call == 3 {
                    return Err(ShimError::Io(io::Error::other(
                        "simulated 3rd artifact failure",
                    )));
                }
                std::fs::write(p, bytes).map_err(ShimError::Io)
            },
            |p| std::fs::remove_file(p).map_err(ShimError::Io),
        )
        .unwrap_err();

        assert!(err.to_string().contains("simulated 3rd artifact failure"));
        assert_eq!(
            std::fs::read(bin.join("tool.cmd")).unwrap(),
            b"ORIGINAL_CMD",
            "pre-existing artifact must be restored on partial failure"
        );
        assert!(
            !bin.join("tool.ps1").exists(),
            "newly created 2nd artifact must be cleaned up on partial failure"
        );
        assert!(!bin.join("tool").exists());
    }
}
