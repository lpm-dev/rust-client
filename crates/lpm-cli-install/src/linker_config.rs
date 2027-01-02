//! Linker mode resolution for the install pipeline.
//!
//! Surfaces — in precedence order — that can override the default:
//!
//! 1. `--linker <linked|isolated|hoisted>` (alias `flat` -> `hoisted`) CLI flag
//!    (clamped at clap parse time via `LinkerCli` and supplied by the caller as
//!    `Option<LinkerMode>`).
//! 2. `LPM_LINKER` env var — process-scoped override, useful for hermetic
//!    CI runs and scripts.
//! 3. `package.json > lpm > linker` — project-scoped value (read inside
//!    the install pipeline because it lives next to the manifest read).
//! 4. `~/.lpm/config.toml > linker` — machine-global default when neither
//!    the invocation nor the repository specifies a linker mode.
//! 5. **Workspace-aware default**: workspaces resolve to `Linked` (virtual
//!    store with hidden transitive fallback).
//! 6. Default [`LinkerMode::default`] = `Linked`.
//!
//! Unknown values from any non-CLI surface return an error pointing at the
//! offending surface so the install pipeline can surface them as
//! `LpmError::Config` BEFORE any work begins. The CLI flag never reaches
//! this module as a free string — clap rejects bad values at parse time.

use std::path::Path;

use lpm_cli_config::GlobalConfig;
use lpm_linker::{LinkerMode, VirtualStoreMode};
use lpm_workspace::PackageJson;

/// Where the resolved [`VirtualStoreMode`] came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VirtualStoreModeSource {
    /// Set by `--virtual-store` on the CLI.
    CliFlag,
    /// Set by the `LPM_VIRTUAL_STORE` env var.
    EnvVar,
    /// Set by `package.json > lpm > virtualStore`.
    PackageJson,
    /// Inherited from the owning workspace root's `package.json > lpm > virtualStore`.
    WorkspacePackageJson,
    /// Set by `~/.lpm/config.toml > virtual-store`.
    GlobalConfig,
    /// Ignored because the effective linker mode is `hoisted` (no virtual store).
    HoistedIgnored,
    /// No explicit override — fell through to [`VirtualStoreMode::default`] (`Local`).
    Default,
}

impl VirtualStoreModeSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CliFlag => "--virtual-store flag",
            Self::EnvVar => "LPM_VIRTUAL_STORE env",
            Self::PackageJson => "package.json > lpm > virtualStore",
            Self::WorkspacePackageJson => "workspace package.json > lpm > virtualStore",
            Self::GlobalConfig => "~/.lpm/config.toml",
            Self::HoistedIgnored => "linker=hoisted",
            Self::Default => "default",
        }
    }
}

/// Where the resolved [`LinkerMode`] came from.
///
/// Surfaced by [`resolve_effective_linker_with_source`] for diagnostics
/// (`lpm doctor`) so users can answer "why is my linker mode X?" without
/// re-deriving the precedence chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkerModeSource {
    /// Set by `--linker` on the CLI.
    CliFlag,
    /// Set by the `LPM_LINKER` env var.
    EnvVar,
    /// Set by `package.json > lpm > linker`.
    PackageJson,
    /// Inherited from the owning workspace root's `package.json > lpm > linker`.
    WorkspacePackageJson,
    /// Set by `~/.lpm/config.toml > linker`.
    GlobalConfig,
    /// No explicit override; auto-resolved to `Hoisted` because the importer
    /// directly depends on `react-native` or `expo`, whose Jest presets do not
    /// recognize `.lpm/` virtual-store paths.
    ReactNativeAutoDetected,
    /// No explicit override; auto-resolved to `Linked` because
    /// [`lpm_workspace::discover_workspace`] found a workspace root
    /// (npm/yarn `workspaces` field or `pnpm-workspace.yaml`) at the
    /// project dir or any ancestor.
    WorkspaceAutoDetected,
    /// No explicit override and not a workspace project — fell through
    /// to [`LinkerMode::default`] (`Linked`).
    Default,
}

impl LinkerModeSource {
    /// Short human-readable label for diagnostics output. Intentionally
    /// terse so it fits inside a `lpm doctor` `detail:` field; keep
    /// stable so users can grep for it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CliFlag => "--linker flag",
            Self::EnvVar => "LPM_LINKER env",
            Self::PackageJson => "package.json > lpm > linker",
            Self::WorkspacePackageJson => "workspace package.json > lpm > linker",
            Self::GlobalConfig => "~/.lpm/config.toml",
            Self::ReactNativeAutoDetected => "react-native/expo auto-detected",
            Self::WorkspaceAutoDetected => "workspace auto-detected",
            Self::Default => "default",
        }
    }
}

/// Jest `transformIgnorePatterns` line required when using a `.lpm/` virtual
/// store (`linked` or `isolated`) with `@react-native/jest-preset`.
pub const REACT_NATIVE_JEST_TRANSFORM_IGNORE_PATTERNS: &str = r#"transformIgnorePatterns: ["node_modules/(?!(\\.lpm/([^/]+/)?node_modules/)?((jest-)?react-native|@react-native(-community)?)/)"]"#;

/// Jest `transformIgnorePatterns` line required when using a `.lpm/` virtual
/// store (`linked` or `isolated`) with `jest-expo`, preserving Expo's default
/// untransformed package allowlist alongside `.lpm/`.
pub const EXPO_JEST_TRANSFORM_IGNORE_PATTERNS: &str = r#"transformIgnorePatterns: ["node_modules/(?!(\\.lpm/([^/]+/)?node_modules/)?((jest-)?react-native|@react-native(-community)?|expo(nent)?|@expo(nent)?/.*|@expo-google-fonts/.*|react-navigation|@react-navigation/.*|@sentry/react-native|native-base|react-native-svg))"]"#;

/// Return the framework-appropriate Jest `transformIgnorePatterns` guidance line.
pub fn jest_transform_ignore_patterns_for_framework(framework: &str) -> &'static str {
    if framework == "expo" {
        EXPO_JEST_TRANSFORM_IGNORE_PATTERNS
    } else {
        REACT_NATIVE_JEST_TRANSFORM_IGNORE_PATTERNS
    }
}

/// Returns `"expo"` or `"react-native"` when `pkg` directly depends on either
/// package in `dependencies`, `devDependencies`, or `optionalDependencies`.
/// Checks `"expo"` first because Expo projects typically depend on both.
pub fn package_depends_on_react_native_or_expo(pkg: &PackageJson) -> Option<&'static str> {
    ["expo", "react-native"].into_iter().find(|&name| {
        pkg.dependencies.contains_key(name)
            || pkg.dev_dependencies.contains_key(name)
            || pkg.optional_dependencies.contains_key(name)
    })
}

fn is_shell_env_assignment(token: &str) -> bool {
    let Some((name, _)) = token.split_once('=') else {
        return false;
    };
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn token_basename(token: &str) -> &str {
    token.rsplit(['/', '\\']).next().unwrap_or(token)
}

fn is_jest_executable_token(token: &str, allow_jest_js: bool) -> bool {
    let base = token_basename(token);
    matches!(base, "jest" | "jest.cmd" | "jest.exe")
        || (allow_jest_js && base == "jest.js")
        || base
            .strip_prefix("jest@")
            .is_some_and(|rest| !rest.is_empty())
}

fn is_node_executable_token(token: &str) -> bool {
    matches!(token_basename(token), "node" | "node.exe")
}

fn node_option_takes_separate_value(opt: &str) -> bool {
    matches!(
        opt,
        "-r" | "--require"
            | "--import"
            | "-C"
            | "--conditions"
            | "--loader"
            | "--experimental-loader"
            | "--env-file"
            | "--env-file-if-exists"
            | "--input-type"
            | "--max-old-space-size"
            | "--redirect-warnings"
            | "--diagnostic-dir"
            | "--heapsnapshot-signal"
            | "--title"
    )
}

fn split_shell_command_segments(script: &str) -> Vec<Vec<String>> {
    let mut segments: Vec<Vec<String>> = Vec::new();
    let mut current_segment: Vec<String> = Vec::new();
    let mut current_token = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = script.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current_token.push(ch);
            }
            continue;
        }
        if in_double {
            if ch == '\\' {
                if matches!(chars.peek(), Some('"' | '\\' | '$' | '`' | '\n')) {
                    current_token.push(chars.next().unwrap());
                } else {
                    current_token.push('\\');
                }
            } else if ch == '"' {
                in_double = false;
            } else {
                current_token.push(ch);
            }
            continue;
        }
        match ch {
            '\\' => {
                if let Some(&next) = chars.peek()
                    && (next.is_whitespace()
                        || matches!(next, '\'' | '"' | ';' | '&' | '|' | '(' | ')' | '`' | '\\'))
                {
                    current_token.push(chars.next().unwrap());
                } else {
                    current_token.push('\\');
                }
            }
            '\'' => in_single = true,
            '"' => in_double = true,
            '$' if chars.peek() == Some(&'(') => {
                current_token.push('$');
                current_token.push(chars.next().unwrap());
                let mut sub_depth = 1usize;
                let mut sub_single = false;
                let mut sub_double = false;
                while let Some(sub_ch) = chars.next() {
                    current_token.push(sub_ch);
                    if sub_single {
                        if sub_ch == '\'' {
                            sub_single = false;
                        }
                    } else if sub_double {
                        if sub_ch == '\\' {
                            if let Some(esc) = chars.next() {
                                current_token.push(esc);
                            }
                        } else if sub_ch == '"' {
                            sub_double = false;
                        }
                    } else {
                        match sub_ch {
                            '\\' => {
                                if let Some(esc) = chars.next() {
                                    current_token.push(esc);
                                }
                            }
                            '\'' => sub_single = true,
                            '"' => sub_double = true,
                            '(' => sub_depth += 1,
                            ')' => {
                                sub_depth -= 1;
                                if sub_depth == 0 {
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            '`' => {
                current_token.push('`');
                while let Some(sub_ch) = chars.next() {
                    current_token.push(sub_ch);
                    if sub_ch == '\\' {
                        if let Some(esc) = chars.next() {
                            current_token.push(esc);
                        }
                    } else if sub_ch == '`' {
                        break;
                    }
                }
            }
            ';' | '&' | '|' | '(' | ')' | '\n' => {
                if !current_token.is_empty() {
                    current_segment.push(std::mem::take(&mut current_token));
                }
                if !current_segment.is_empty() {
                    segments.push(std::mem::take(&mut current_segment));
                }
            }
            c if c.is_whitespace() => {
                if !current_token.is_empty() {
                    current_segment.push(std::mem::take(&mut current_token));
                }
            }
            _ => current_token.push(ch),
        }
    }
    if !current_token.is_empty() {
        current_segment.push(current_token);
    }
    if !current_segment.is_empty() {
        segments.push(current_segment);
    }
    segments
}

fn command_substitution_inner(token: &str) -> Option<&str> {
    token
        .strip_prefix("$(")
        .and_then(|s| s.strip_suffix(')'))
        .or_else(|| token.strip_prefix('`').and_then(|s| s.strip_suffix('`')))
}

fn command_substitution_invokes_jest(token: &str, depth: usize) -> bool {
    let Some(cmd) = command_substitution_inner(token) else {
        return false;
    };
    if script_invokes_jest_depth(cmd, depth + 1) {
        return true;
    }
    // `node ... $(yarn bin jest)` passes the path printed by `yarn bin jest`
    // directly as Node's entry script.
    split_shell_command_segments(cmd).into_iter().any(|tokens| {
        let mut i = 0usize;
        while i < tokens.len() && is_shell_env_assignment(&tokens[i]) {
            i += 1;
        }
        let Some(first) = tokens.get(i) else {
            return false;
        };
        if token_basename(first) != "yarn" {
            return false;
        }
        let j = skip_wrapper_flags(&tokens, i + 1, &["--cwd"]);
        tokens.get(j).map(String::as_str) == Some("bin")
            && tokens
                .get(j + 1)
                .is_some_and(|next| is_jest_executable_token(next, false))
    })
}

fn skip_wrapper_flags(tokens: &[String], mut i: usize, value_flags: &[&str]) -> usize {
    while i < tokens.len() {
        let tok = tokens[i].as_str();
        if tok == "--" {
            i += 1;
            break;
        }
        if value_flags.contains(&tok) {
            i += 2;
        } else if tok.starts_with('-') {
            i += 1;
        } else {
            break;
        }
    }
    i
}

fn segment_invokes_jest_depth(tokens: &[String], depth: usize) -> bool {
    if depth > 4 {
        return false;
    }
    // Command substitutions anywhere in a segment execute their inner command,
    // so e.g. `echo \`jest --listTests\`` executes Jest, whereas `yarn bin jest`
    // only prints a path unless placed in executable or Node entry position.
    if tokens.iter().any(|tok| {
        command_substitution_inner(tok).is_some_and(|cmd| script_invokes_jest_depth(cmd, depth + 1))
    }) {
        return true;
    }
    let mut i = 0usize;
    loop {
        while i < tokens.len() && is_shell_env_assignment(&tokens[i]) {
            i += 1;
        }
        let Some(cmd) = tokens.get(i) else {
            return false;
        };
        let base = token_basename(cmd);
        match base {
            "env" => {
                i += 1;
                while i < tokens.len() {
                    let tok = tokens[i].as_str();
                    if tok == "--" {
                        i += 1;
                        break;
                    }
                    if matches!(
                        tok,
                        "-u" | "--unset" | "-C" | "--chdir" | "-S" | "--split-string"
                    ) {
                        i += 2;
                    } else if tok.starts_with('-') || is_shell_env_assignment(tok) {
                        i += 1;
                    } else {
                        break;
                    }
                }
            }
            "cross-env" | "cross-env-shell" => {
                let is_shell_variant = base == "cross-env-shell";
                i += 1;
                while i < tokens.len() {
                    if tokens[i] == "--" {
                        i += 1;
                        break;
                    }
                    if tokens[i].starts_with('-') || is_shell_env_assignment(&tokens[i]) {
                        i += 1;
                    } else {
                        break;
                    }
                }
                if is_shell_variant
                    && let Some(arg) = tokens.get(i)
                    && arg.chars().any(|c| {
                        c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')' | '`')
                    })
                {
                    return script_invokes_jest_depth(arg, depth + 1);
                }
            }
            "dotenv" => {
                i = skip_wrapper_flags(
                    tokens,
                    i + 1,
                    &["-e", "--env", "-f", "--file", "-v", "--variable"],
                );
            }
            "env-cmd" => {
                i = skip_wrapper_flags(
                    tokens,
                    i + 1,
                    &["-f", "--file", "-e", "--environments", "-r", "--rc-file"],
                );
            }
            "nyc" => {
                i = skip_wrapper_flags(
                    tokens,
                    i + 1,
                    &[
                        "-r",
                        "--reporter",
                        "--report-dir",
                        "--temp-dir",
                        "--temp-directory",
                        "-n",
                        "--include",
                        "-x",
                        "--exclude",
                        "--extension",
                        "--cwd",
                        "--nycrc-path",
                        "-i",
                        "--require",
                        "--branches",
                        "--lines",
                        "--functions",
                        "--statements",
                        "--watermarks",
                    ],
                );
            }
            "c8" => {
                i = skip_wrapper_flags(
                    tokens,
                    i + 1,
                    &[
                        "-r",
                        "--reporter",
                        "-o",
                        "--reports-dir",
                        "--temp-directory",
                        "-n",
                        "--include",
                        "-x",
                        "--exclude",
                        "--src",
                        "--resolve",
                        "--wrapper-length",
                        "--branches",
                        "--lines",
                        "--functions",
                        "--statements",
                        "-c",
                        "--config",
                    ],
                );
            }
            "time" => {
                i = skip_wrapper_flags(tokens, i + 1, &["-f", "--format", "-o", "--output"]);
            }
            "concurrently" => {
                let value_flags = [
                    "-n",
                    "--names",
                    "-c",
                    "--prefix-colors",
                    "-p",
                    "--prefix",
                    "-t",
                    "--timestamp-format",
                    "-m",
                    "--max-processes",
                    "--name-separator",
                    "--prefix-length",
                    "-s",
                    "--success",
                    "--restart-tries",
                    "--restart-after",
                    "--default-input-target",
                    "--cwd",
                    "--hide",
                ];
                let mut j = i + 1;
                let mut after_double_dash = false;
                while j < tokens.len() {
                    let tok = tokens[j].as_str();
                    if !after_double_dash {
                        if tok == "--" {
                            after_double_dash = true;
                            j += 1;
                            continue;
                        }
                        if value_flags.contains(&tok) {
                            j += 2;
                            continue;
                        }
                        if tok.starts_with('-') {
                            j += 1;
                            continue;
                        }
                    }
                    if script_invokes_jest_depth(tok, depth + 1) {
                        return true;
                    }
                    j += 1;
                }
                return false;
            }
            "exec" | "command" => {
                i = skip_wrapper_flags(tokens, i + 1, &[]);
            }
            "npx" | "pnpx" | "bunx" | "lpx" => {
                i = skip_wrapper_flags(
                    tokens,
                    i + 1,
                    &["-p", "--package", "-w", "--workspace", "--prefix", "-C"],
                );
            }
            "lpm" | "npm" | "pnpm" | "yarn" | "bun" => {
                // Keep value-taking flags per package manager so boolean flags
                // like pnpm's `-r`, `-w`, `-c` or lpm's `-r` never swallow the
                // subcommand or executable that follows them.
                let value_flags: &[&str] = match base {
                    "pnpm" => &["-F", "--filter", "--filter-prod", "-C", "--dir"],
                    "npm" => &["-w", "--workspace", "--prefix", "-C"],
                    "yarn" => &["--cwd"],
                    "bun" => &[
                        "-F",
                        "--filter",
                        "--cwd",
                        "--env-file",
                        "-c",
                        "--config",
                        "-r",
                        "--preload",
                    ],
                    "lpm" => &[
                        "-F",
                        "--filter",
                        "--filter-prod",
                        "--env",
                        "--workspace-concurrency",
                        "--base",
                        "--token",
                        "--registry",
                        "-C",
                        "--cwd",
                    ],
                    _ => &[],
                };
                let j = skip_wrapper_flags(tokens, i + 1, value_flags);
                match tokens.get(j).map(String::as_str) {
                    Some("exec" | "dlx" | "x") => {
                        i = skip_wrapper_flags(tokens, j + 1, value_flags);
                    }
                    Some("run") => {
                        let k = skip_wrapper_flags(tokens, j + 1, value_flags);
                        return tokens
                            .get(k)
                            .is_some_and(|next| is_jest_executable_token(next, false));
                    }
                    Some("workspace") if base == "yarn" => {
                        let k = skip_wrapper_flags(tokens, j + 2, value_flags);
                        match tokens.get(k).map(String::as_str) {
                            Some("exec") => {
                                i = skip_wrapper_flags(tokens, k + 1, value_flags);
                            }
                            Some("run") => {
                                let m = skip_wrapper_flags(tokens, k + 1, value_flags);
                                return tokens
                                    .get(m)
                                    .is_some_and(|next| is_jest_executable_token(next, false));
                            }
                            Some("node") => {
                                i = k;
                                break;
                            }
                            Some(next) if is_jest_executable_token(next, false) => {
                                return true;
                            }
                            _ => return false,
                        }
                    }
                    Some("node") if base == "yarn" => {
                        i = j;
                        break;
                    }
                    Some(next)
                        if matches!(base, "pnpm" | "yarn" | "bun")
                            && is_jest_executable_token(next, false) =>
                    {
                        return true;
                    }
                    _ => return false,
                }
            }
            _ => break,
        }
    }

    let Some(cmd) = tokens.get(i) else {
        return false;
    };
    if is_jest_executable_token(cmd, true) || command_substitution_invokes_jest(cmd, depth) {
        return true;
    }
    if is_node_executable_token(cmd) {
        let mut j = i + 1;
        while let Some(tok) = tokens.get(j).map(String::as_str) {
            if tok == "--" {
                return tokens.get(j + 1).is_some_and(|script| {
                    is_jest_executable_token(script, true)
                        || command_substitution_invokes_jest(script, depth)
                });
            }
            if matches!(tok, "-e" | "--eval" | "-p" | "--print") {
                return false;
            }
            if node_option_takes_separate_value(tok) {
                j += 2;
                continue;
            }
            if tok.starts_with('-') {
                j += 1;
                continue;
            }
            return is_jest_executable_token(tok, true)
                || command_substitution_invokes_jest(tok, depth);
        }
    }
    false
}

fn script_invokes_jest_depth(script: &str, depth: usize) -> bool {
    if depth > 4 {
        return false;
    }
    split_shell_command_segments(script)
        .iter()
        .any(|segment| segment_invokes_jest_depth(segment, depth))
}

fn script_invokes_jest(script: &str) -> bool {
    script_invokes_jest_depth(script, 0)
}

/// Returns `true` when `pkg` declares a top-level `"jest"` config key, depends
/// on Jest or a React Native / Expo Jest preset, or invokes `jest` from one of
/// its scripts.
pub fn package_uses_jest(pkg: &PackageJson) -> bool {
    pkg.has_jest_config
        || ["jest", "jest-expo", "@react-native/jest-preset"]
            .into_iter()
            .any(|name| {
                pkg.dependencies.contains_key(name)
                    || pkg.dev_dependencies.contains_key(name)
                    || pkg.optional_dependencies.contains_key(name)
            })
        || pkg
            .scripts
            .values()
            .any(|script| script_invokes_jest(script))
}

/// Returns `true` when `pkg` (optionally within `workspace_root_pkg`)
/// qualifies for React Native / Expo Jest auto-hoisting.
pub fn package_auto_hoists_for_react_native(
    pkg: &PackageJson,
    workspace_root_pkg: Option<&PackageJson>,
) -> bool {
    package_depends_on_react_native_or_expo(pkg).is_some()
        && (package_uses_jest(pkg) || workspace_root_pkg.is_some_and(package_uses_jest))
}

fn workspace_root_uses_jest(project_dir: &Path) -> bool {
    if let Some((_, distinct_workspace)) =
        crate::workspace_discovery_cache::active_workspace_linker_context(project_dir)
    {
        return distinct_workspace
            .as_ref()
            .is_some_and(|ws| package_uses_jest(&ws.root_package));
    }
    match lpm_workspace::find_workspace_location_with_package(project_dir) {
        Ok(Some((location, root_pkg))) => {
            location.undeclared_project.is_none()
                && !lpm_workspace::is_same_directory(&location.root, project_dir)
                && package_uses_jest(&root_pkg)
        }
        Ok(None) | Err(_) => false,
    }
}

fn project_already_installed_hoisted(project_dir: &Path) -> bool {
    if !project_dir.join("node_modules").is_dir() {
        return false;
    }
    if lpm_linker::v2::hoisted_v2_manifest_path(project_dir).is_file() {
        return true;
    }
    lpm_common::read_text_file_capped(
        &project_dir.join(".lpm/install-hash"),
        lpm_common::STATE_FILE_SIZE_CAP_BYTES,
    )
    .is_ok_and(|content| content.lines().any(|line| line == "l:hoisted"))
}

/// Emit the install-time notice or structured JSON warning for React Native
/// and Expo projects:
/// - When auto-defaulted to `hoisted` on a fresh or non-hoisted install,
///   announce the choice and emit a structured warning in `--json` mode.
/// - When explicitly configured with `linked` or `isolated`, surface the exact
///   `transformIgnorePatterns` guidance line for Jest.
pub fn emit_react_native_linker_notice(
    project_dir: &Path,
    pkg: &PackageJson,
    linker_mode: LinkerMode,
    linker_source: LinkerModeSource,
    json_output: bool,
) {
    if linker_source == LinkerModeSource::ReactNativeAutoDetected {
        if project_already_installed_hoisted(project_dir) {
            return;
        }
        let framework = package_depends_on_react_native_or_expo(pkg).unwrap_or("react-native");
        let message = format!(
            "Using hoisted linker mode because this project depends on {framework} \
             (React Native and Expo Jest presets do not recognize .lpm/ paths). \
             Set `lpm.linker` in package.json or pass `--linker` to override."
        );
        if json_output {
            crate::install::report_capture::push_structured_warning(serde_json::json!({
                "code": "react_native_hoisted_default",
                "framework": framework,
                "linker": "hoisted",
                "message": message,
            }));
        } else {
            crate::output::info_line(crate::install_ui::terminal_line!("{}", message));
        }
        return;
    }

    if linker_mode != LinkerMode::Hoisted
        && let Some(framework) = package_depends_on_react_native_or_expo(pkg)
        && (package_uses_jest(pkg) || workspace_root_uses_jest(project_dir))
    {
        let pattern = jest_transform_ignore_patterns_for_framework(framework);
        let message = format!(
            "This {framework} project uses `{}` linker mode. React Native and Expo Jest \
             presets do not recognize `.lpm/` paths by default; add to jest.config.js:\n  {}",
            linker_mode.as_str(),
            pattern,
        );
        if json_output {
            crate::install::report_capture::push_structured_warning(serde_json::json!({
                "code": "react_native_jest_transform_ignore_patterns",
                "framework": framework,
                "linker": linker_mode.as_str(),
                "transform_ignore_patterns": pattern,
                "message": message,
            }));
        } else {
            crate::output::warn(&format!(
                "This {framework} project uses `{}` linker mode. React Native and Expo Jest \
                 presets do not recognize `.lpm/` paths by default; add to jest.config.js:",
                linker_mode.as_str(),
            ));
            crate::output::info_line(crate::install_ui::terminal_line!("  {}", pattern));
        }
    }
}

/// Resolve the FULL linker chain to a single concrete `LinkerMode`.
/// Precedence: `cli_override` > `LPM_LINKER` > `package.json > lpm > linker` >
/// `~/.lpm/config.toml > linker` > Jest-scoped React Native auto-detection >
/// workspace detection > default `Linked`.
///
/// This is the single source of truth used by both the install pipeline's
/// validation seam (where errors must surface loudly) AND the freshness
/// path (where the resolved mode is folded into the install-hash so a
/// post-install env or config change invalidates the "up to date" cache).
///
/// `project_dir` powers workspace detection and workspace-root `lpm.linker`
/// inheritance. Both workspace and single-package projects default to `Linked`
/// unless an explicit setting (or Jest-scoped React Native auto-hoist) applies.
///
/// Errors carry the offending surface in their message so callers can
/// produce useful diagnostics without re-deriving the source.
pub fn resolve_effective_linker(
    cli_override: Option<LinkerMode>,
    pkg: &PackageJson,
    cfg: &GlobalConfig,
    project_dir: &Path,
) -> Result<LinkerMode, String> {
    resolve_effective_linker_with_source(cli_override, pkg, cfg, project_dir).map(|(mode, _)| mode)
}

/// Same as [`resolve_effective_linker`] but also returns the
/// [`LinkerModeSource`] that won the precedence chain.
///
/// Used by `lpm doctor` to surface "why is my linker mode X?" without
/// re-deriving the chain. The install pipeline calls
/// [`resolve_effective_linker`] and discards the source — keeps the
/// hot path's signature lean.
pub fn resolve_effective_linker_with_source(
    cli_override: Option<LinkerMode>,
    pkg: &PackageJson,
    cfg: &GlobalConfig,
    project_dir: &Path,
) -> Result<(LinkerMode, LinkerModeSource), String> {
    if let Some(mode) = cli_override {
        return Ok((mode, LinkerModeSource::CliFlag));
    }
    if let Ok(s) = std::env::var("LPM_LINKER")
        && !s.is_empty()
    {
        let mode =
            LinkerMode::parse_str(&s).map_err(|e| format!("invalid LPM_LINKER value: {e}"))?;
        return Ok((mode, LinkerModeSource::EnvVar));
    }
    if let Some(s) = pkg.lpm.as_ref().and_then(|l| l.linker.as_deref()) {
        let mode = LinkerMode::parse_str(s)
            .map_err(|e| format!("invalid `lpm.linker` in package.json: {e}"))?;
        return Ok((mode, LinkerModeSource::PackageJson));
    }

    if let Some((workspace_detected, distinct_workspace)) =
        crate::workspace_discovery_cache::active_workspace_linker_context(project_dir)
    {
        return resolve_effective_linker_with_source_and_workspace_root(
            None,
            pkg,
            distinct_workspace.as_ref().map(|ws| &ws.root_package),
            cfg,
            workspace_detected,
        );
    }

    let (workspace_detected, root_pkg) =
        match lpm_workspace::find_workspace_location_with_package(project_dir) {
            Ok(Some((location, root_pkg))) => {
                let distinct_owned_root = location.undeclared_project.is_none()
                    && !lpm_workspace::is_same_directory(&location.root, project_dir);
                (true, distinct_owned_root.then_some(root_pkg))
            }
            Ok(None) | Err(_) => (false, None),
        };
    resolve_effective_linker_with_source_and_workspace_root(
        None,
        pkg,
        root_pkg.as_ref(),
        cfg,
        workspace_detected,
    )
}

pub fn resolve_effective_linker_with_source_and_workspace(
    cli_override: Option<LinkerMode>,
    pkg: &PackageJson,
    cfg: &GlobalConfig,
    workspace_detected: bool,
) -> Result<(LinkerMode, LinkerModeSource), String> {
    resolve_effective_linker_with_source_and_workspace_root(
        cli_override,
        pkg,
        None,
        cfg,
        workspace_detected,
    )
}

pub fn resolve_effective_linker_with_source_and_workspace_root(
    cli_override: Option<LinkerMode>,
    pkg: &PackageJson,
    workspace_root_pkg: Option<&PackageJson>,
    cfg: &GlobalConfig,
    workspace_detected: bool,
) -> Result<(LinkerMode, LinkerModeSource), String> {
    if let Some(mode) = cli_override {
        return Ok((mode, LinkerModeSource::CliFlag));
    }
    if let Ok(s) = std::env::var("LPM_LINKER")
        && !s.is_empty()
    {
        let mode =
            LinkerMode::parse_str(&s).map_err(|e| format!("invalid LPM_LINKER value: {e}"))?;
        return Ok((mode, LinkerModeSource::EnvVar));
    }
    resolve_persistent_linker_with_source_and_workspace_root(
        pkg,
        workspace_root_pkg,
        cfg,
        workspace_detected,
    )
}

/// Resolve the persistent configured linker mode ignoring CLI `--linker` and
/// `LPM_LINKER` environment overrides. Used when recording the base linker for
/// one-run `--linker` freshness tracking.
pub fn resolve_persistent_linker_with_source_and_workspace_root(
    pkg: &PackageJson,
    workspace_root_pkg: Option<&PackageJson>,
    cfg: &GlobalConfig,
    workspace_detected: bool,
) -> Result<(LinkerMode, LinkerModeSource), String> {
    if let Some(s) = pkg.lpm.as_ref().and_then(|l| l.linker.as_deref()) {
        let mode = LinkerMode::parse_str(s)
            .map_err(|e| format!("invalid `lpm.linker` in package.json: {e}"))?;
        return Ok((mode, LinkerModeSource::PackageJson));
    }
    if let Some(s) = workspace_root_pkg
        .and_then(|root| root.lpm.as_ref())
        .and_then(|l| l.linker.as_deref())
    {
        let mode = LinkerMode::parse_str(s)
            .map_err(|e| format!("invalid `lpm.linker` in workspace root package.json: {e}"))?;
        return Ok((mode, LinkerModeSource::WorkspacePackageJson));
    }
    if let Some(value) = cfg.get_value("linker") {
        let s = value.as_str().ok_or_else(|| {
            format!(
                "invalid `linker` in ~/.lpm/config.toml: expected string (\"linked\", \"isolated\", or \"hoisted\"), got {}",
                value.type_str()
            )
        })?;
        let mode = LinkerMode::parse_str(s)
            .map_err(|e| format!("invalid `linker` in ~/.lpm/config.toml: {e}"))?;
        return Ok((mode, LinkerModeSource::GlobalConfig));
    }
    if package_auto_hoists_for_react_native(pkg, workspace_root_pkg) {
        return Ok((
            LinkerMode::Hoisted,
            LinkerModeSource::ReactNativeAutoDetected,
        ));
    }
    if workspace_detected {
        return Ok((LinkerMode::Linked, LinkerModeSource::WorkspaceAutoDetected));
    }
    Ok((LinkerMode::default(), LinkerModeSource::Default))
}

pub fn resolve_persistent_linker_from_bytes(
    pkg_content: &str,
    cfg: &GlobalConfig,
    project_dir: &Path,
) -> Result<LinkerMode, String> {
    let pkg: PackageJson = match serde_json::from_str(lpm_common::strip_utf8_bom_str(pkg_content)) {
        Ok(p) => p,
        Err(_) => return Ok(LinkerMode::default()),
    };
    if let Some(s) = pkg.lpm.as_ref().and_then(|l| l.linker.as_deref()) {
        return LinkerMode::parse_str(s)
            .map_err(|e| format!("invalid `lpm.linker` in package.json: {e}"));
    }
    if let Some((workspace_detected, distinct_workspace)) =
        crate::workspace_discovery_cache::active_workspace_linker_context(project_dir)
    {
        return resolve_persistent_linker_with_source_and_workspace_root(
            &pkg,
            distinct_workspace.as_ref().map(|ws| &ws.root_package),
            cfg,
            workspace_detected,
        )
        .map(|(mode, _)| mode);
    }
    let (workspace_detected, root_pkg) =
        match lpm_workspace::find_workspace_location_with_package(project_dir) {
            Ok(Some((location, root_pkg))) => {
                let distinct_owned_root = location.undeclared_project.is_none()
                    && !lpm_workspace::is_same_directory(&location.root, project_dir);
                (true, distinct_owned_root.then_some(root_pkg))
            }
            Ok(None) | Err(_) => (false, None),
        };
    resolve_persistent_linker_with_source_and_workspace_root(
        &pkg,
        root_pkg.as_ref(),
        cfg,
        workspace_detected,
    )
    .map(|(mode, _)| mode)
}

/// Same as [`resolve_effective_linker`] but driven from raw `pkg_content`
/// bytes instead of a parsed [`PackageJson`]. Used by the freshness
/// surface ([`crate::install_state::check_install_state`]) which already
/// has the manifest as bytes and needs to avoid a second typed parse on
/// the hot path.
///
/// **Two-stage parse invariant.** The silent `Isolated` fallback below
/// is safe because of an upstream contract: `lpm install` only ever
/// writes the install-hash via `write_post_install_hash` AFTER
/// `read_package_json` has already succeeded with the typed
/// `PackageJson` parse (install fails fast otherwise). So whenever the
/// mtime fast path finds a matching install hash on disk, the manifest at
/// that mtime DID typed-parse at install time. The fast path can
/// trust mtime as a content proxy without re-running the typed parse.
/// The slow path's own typed-parse guard at
/// `check_install_state_with_linker` is the safety net for the
/// remaining cases (no hash file yet, or mtime-mismatch fall-through).
/// Pinned by `syntactically_invalid_json_returns_not_up_to_date` and
/// `semantically_invalid_manifest_returns_not_up_to_date` in
/// `install_state::tests` — both write a v1-shape hash file (which
/// the mtime fast path can't read), and assert the slow-path guard
/// catches the parse failure.
pub fn resolve_effective_linker_from_bytes(
    cli_override: Option<LinkerMode>,
    pkg_content: &str,
    cfg: &GlobalConfig,
    project_dir: &Path,
) -> Result<LinkerMode, String> {
    let pkg: PackageJson = match serde_json::from_str(lpm_common::strip_utf8_bom_str(pkg_content)) {
        Ok(p) => p,
        Err(_) => return Ok(LinkerMode::default()),
    };
    resolve_effective_linker(cli_override, &pkg, cfg, project_dir)
}

tokio::task_local! {
    static SCOPED_STRICT_HOIST_OVERRIDE: Option<bool>;
    static SCOPED_LINKER_OVERRIDE: Option<LinkerMode>;
    static SCOPED_VIRTUAL_STORE_OVERRIDE: Option<VirtualStoreMode>;
}

/// Scope a CLI `--strict-hoist` / `--no-strict-hoist` override for an async install.
pub async fn scope_strict_hoist_override<F: std::future::Future>(
    override_val: Option<bool>,
    fut: F,
) -> F::Output {
    SCOPED_STRICT_HOIST_OVERRIDE.scope(override_val, fut).await
}

/// Current CLI `--strict-hoist` / `--no-strict-hoist` override in this scope, if any.
pub fn current_strict_hoist_override() -> Option<bool> {
    SCOPED_STRICT_HOIST_OVERRIDE
        .try_with(|val| *val)
        .ok()
        .flatten()
}

/// Scope a CLI `--linker <linked|isolated|hoisted>` override for an async install.
pub async fn scope_linker_override<F: std::future::Future>(
    override_val: Option<LinkerMode>,
    fut: F,
) -> F::Output {
    SCOPED_LINKER_OVERRIDE.scope(override_val, fut).await
}

/// Scope a CLI `--linker <linked|isolated|hoisted>` override for synchronous code.
#[cfg(test)]
pub fn sync_scope_linker_override<R>(override_val: Option<LinkerMode>, f: impl FnOnce() -> R) -> R {
    SCOPED_LINKER_OVERRIDE.sync_scope(override_val, f)
}

/// Scope a CLI `--virtual-store <local|global>` override for an async install.
pub async fn scope_virtual_store_override<F: std::future::Future>(
    override_val: Option<VirtualStoreMode>,
    fut: F,
) -> F::Output {
    SCOPED_VIRTUAL_STORE_OVERRIDE.scope(override_val, fut).await
}

/// Scope a CLI `--virtual-store <local|global>` override for synchronous code.
#[cfg(test)]
pub fn sync_scope_virtual_store_override<R>(
    override_val: Option<VirtualStoreMode>,
    f: impl FnOnce() -> R,
) -> R {
    SCOPED_VIRTUAL_STORE_OVERRIDE.sync_scope(override_val, f)
}

/// Current CLI `--virtual-store` override in this scope, if any.
pub fn current_virtual_store_override() -> Option<VirtualStoreMode> {
    SCOPED_VIRTUAL_STORE_OVERRIDE
        .try_with(|val| *val)
        .ok()
        .flatten()
}

/// Read and validate the `LPM_VIRTUAL_STORE` environment override if set and non-empty.
pub fn read_virtual_store_env() -> Result<Option<VirtualStoreMode>, String> {
    if let Ok(s) = std::env::var("LPM_VIRTUAL_STORE") {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return VirtualStoreMode::parse_str(trimmed)
                .map(Some)
                .map_err(|e| format!("invalid LPM_VIRTUAL_STORE value: {e}"));
        }
    }
    Ok(None)
}

/// Read and validate the `LPM_LINKER` environment override if set and non-empty.
pub fn read_linker_env() -> Result<Option<LinkerMode>, String> {
    if let Ok(s) = std::env::var("LPM_LINKER") {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return LinkerMode::parse_str(trimmed)
                .map(Some)
                .map_err(|e| format!("invalid LPM_LINKER value: {e}"));
        }
    }
    Ok(None)
}

/// Current CLI `--linker` override in this scope, if any.
pub fn current_linker_override() -> Option<LinkerMode> {
    SCOPED_LINKER_OVERRIDE.try_with(|val| *val).ok().flatten()
}

/// Fail closed on contradictory explicit linker + strict-hoist combinations.
pub fn validate_linker_strict_hoist_combination(
    linker_mode: LinkerMode,
    cli_strict_hoist: Option<bool>,
    pkg: Option<&PackageJson>,
) -> Result<(), String> {
    let declared_linker = pkg
        .and_then(|p| p.lpm.as_ref())
        .and_then(|l| l.linker.as_deref());
    let declared_strict_hoist = pkg
        .and_then(|p| p.lpm.as_ref())
        .and_then(|l| l.strict_hoist);
    validate_linker_strict_hoist_combination_from_declared(
        linker_mode,
        cli_strict_hoist,
        declared_linker,
        declared_strict_hoist,
    )
}

/// Fail closed on contradictory explicit linker + strict-hoist combinations
/// using already-known declared manifest settings (zero `package.json` reads).
pub fn validate_linker_strict_hoist_combination_from_declared(
    linker_mode: LinkerMode,
    cli_strict_hoist: Option<bool>,
    declared_linker: Option<&str>,
    declared_strict_hoist: Option<bool>,
) -> Result<(), String> {
    match (linker_mode, cli_strict_hoist) {
        (LinkerMode::Isolated, Some(false)) => {
            return Err(
                "contradictory options: `--linker=isolated` cannot be combined with \
                 `--no-strict-hoist`. Isolated mode always disables hidden fallback \
                 (`strict-hoist = true`); use `--linker=linked` to allow hidden fallback."
                    .to_string(),
            );
        }
        (LinkerMode::Hoisted, Some(true)) => {
            return Err(
                "contradictory options: `--linker=hoisted` cannot be combined with \
                 `--strict-hoist`. Hoisted mode materializes a flat `node_modules` tree \
                 without a virtual-store hidden fallback; use `--linker=isolated` for \
                 strict isolation."
                    .to_string(),
            );
        }
        _ => {}
    }
    if cli_strict_hoist.is_none()
        && let (Some(raw_linker), Some(strict_hoist)) = (declared_linker, declared_strict_hoist)
        && let Ok(pkg_linker) = LinkerMode::parse_str(raw_linker)
        && pkg_linker == linker_mode
    {
        if pkg_linker == LinkerMode::Isolated && !strict_hoist {
            return Err(
                "contradictory `package.json > lpm` config: `lpm.linker = \"isolated\"` \
                 cannot be combined with `lpm.strictHoist = false`. Remove `strictHoist` \
                 or set `lpm.linker = \"linked\"`."
                    .to_string(),
            );
        }
        if pkg_linker == LinkerMode::Hoisted && strict_hoist {
            return Err(
                "contradictory `package.json > lpm` config: `lpm.linker = \"hoisted\"` \
                 cannot be combined with `lpm.strictHoist = true`. Remove `strictHoist` \
                 or set `lpm.linker = \"isolated\"`."
                    .to_string(),
            );
        }
    }
    Ok(())
}

/// Fail closed on contradictory explicit linker + virtual-store combinations:
/// - Explicit CLI `--virtual-store=global` combined with `linker=hoisted`
///   (either via `--linker=hoisted` or a project's effective `hoisted` linker).
/// - Explicit `package.json > lpm` setting both `lpm.linker = "hoisted"` (or `"flat"`)
///   and `lpm.virtualStore = "global"`.
///
/// Machine-global `~/.lpm/config.toml > virtual-store = "global"`, `LPM_VIRTUAL_STORE=global`,
/// and workspace-inherited `lpm.virtualStore = "global"` are intentionally ignored (no-op)
/// when a project uses `hoisted` (including React Native/Expo auto-detected projects).
pub fn validate_linker_virtual_store_combination(
    linker_mode: LinkerMode,
    cli_virtual_store: Option<VirtualStoreMode>,
    declared: DeclaredLayout<'_>,
) -> Result<(), String> {
    if linker_mode != LinkerMode::Hoisted {
        return Ok(());
    }
    if cli_virtual_store == Some(VirtualStoreMode::Global) {
        return Err(
            "contradictory options: `--linker=hoisted` cannot be combined with \
             `--virtual-store=global`. Hoisted mode materializes a flat `node_modules` tree \
             without a virtual store; use `--linker=linked` or `--linker=isolated` with \
             `--virtual-store=global`."
                .to_string(),
        );
    }
    if cli_virtual_store.is_none()
        && declared
            .linker
            .and_then(|raw| LinkerMode::parse_str(raw).ok())
            == Some(LinkerMode::Hoisted)
        && declared
            .virtual_store
            .and_then(|raw| VirtualStoreMode::parse_str(raw).ok())
            == Some(VirtualStoreMode::Global)
    {
        return Err(
            "contradictory `package.json > lpm` config: `lpm.linker = \"hoisted\"` \
             cannot be combined with `lpm.virtualStore = \"global\"`. Remove `virtualStore` \
             or set `lpm.linker` to `\"linked\"` or `\"isolated\"`."
                .to_string(),
        );
    }
    Ok(())
}

/// Resolve the effective [`VirtualStoreMode`] and its [`VirtualStoreModeSource`]
/// for a concrete [`LinkerMode`].
///
/// Precedence:
/// 1. CLI `--virtual-store <local|global>`
/// 2. `LPM_VIRTUAL_STORE` env var
/// 3. `package.json > lpm > virtualStore`
/// 4. Owning workspace root `package.json > lpm > virtualStore`
/// 5. `~/.lpm/config.toml > virtual-store`
/// 6. Default [`VirtualStoreMode::Local`]
///
/// When `linker_mode == LinkerMode::Hoisted`, resolves to
/// `(VirtualStoreMode::Local, VirtualStoreModeSource::HoistedIgnored)` after
/// validating any configured values.
pub fn resolve_effective_virtual_store_with_source_and_workspace_root(
    linker_mode: LinkerMode,
    cli_override: Option<VirtualStoreMode>,
    declared_virtual_store: Option<&str>,
    workspace_root_virtual_store: Option<&str>,
    cfg: &GlobalConfig,
) -> Result<(VirtualStoreMode, VirtualStoreModeSource), String> {
    if linker_mode == LinkerMode::Hoisted {
        // Still validate explicit non-CLI surfaces so typos fail loudly.
        if cli_override.is_none() {
            let _ = read_virtual_store_env()?;
            if let Some(raw) = declared_virtual_store {
                let _ = VirtualStoreMode::parse_str(raw)
                    .map_err(|e| format!("invalid `lpm.virtualStore` in package.json: {e}"))?;
            }
            if let Some(raw) = workspace_root_virtual_store {
                let _ = VirtualStoreMode::parse_str(raw).map_err(|e| {
                    format!("invalid `lpm.virtualStore` in workspace root package.json: {e}")
                })?;
            }
        }
        return Ok((
            VirtualStoreMode::Local,
            VirtualStoreModeSource::HoistedIgnored,
        ));
    }
    if let Some(mode) = cli_override {
        return Ok((mode, VirtualStoreModeSource::CliFlag));
    }
    if let Some(mode) = read_virtual_store_env()? {
        return Ok((mode, VirtualStoreModeSource::EnvVar));
    }
    if let Some(raw) = declared_virtual_store {
        let mode = VirtualStoreMode::parse_str(raw)
            .map_err(|e| format!("invalid `lpm.virtualStore` in package.json: {e}"))?;
        return Ok((mode, VirtualStoreModeSource::PackageJson));
    }
    if let Some(raw) = workspace_root_virtual_store {
        let mode = VirtualStoreMode::parse_str(raw).map_err(|e| {
            format!("invalid `lpm.virtualStore` in workspace root package.json: {e}")
        })?;
        return Ok((mode, VirtualStoreModeSource::WorkspacePackageJson));
    }
    if let Some(value) = cfg.get_value("virtual-store") {
        let s = value.as_str().ok_or_else(|| {
            format!(
                "invalid `virtual-store` in ~/.lpm/config.toml: expected string (\"local\" or \"global\"), got {}",
                value.type_str()
            )
        })?;
        let mode = VirtualStoreMode::parse_str(s)
            .map_err(|e| format!("invalid `virtual-store` in ~/.lpm/config.toml: {e}"))?;
        return Ok((mode, VirtualStoreModeSource::GlobalConfig));
    }
    Ok((VirtualStoreMode::Local, VirtualStoreModeSource::Default))
}

/// The layout settings a manifest declares under `lpm`.
#[derive(Debug, Clone, Copy, Default)]
pub struct DeclaredLayout<'a> {
    pub linker: Option<&'a str>,
    pub strict_hoist: Option<bool>,
    pub virtual_store: Option<&'a str>,
}

impl<'a> DeclaredLayout<'a> {
    pub fn of(pkg: Option<&'a PackageJson>) -> Self {
        pkg.and_then(|pkg| pkg.lpm.as_ref())
            .map_or_else(Self::default, |lpm| Self {
                linker: lpm.linker.as_deref(),
                strict_hoist: lpm.strict_hoist,
                virtual_store: lpm.virtual_store.as_deref(),
            })
    }

    /// What an importer of the workspace whose root manifest is `root` inherits.
    pub fn inherited(root: &'a PackageJson, is_root: bool) -> Self {
        Self::of((!is_root).then_some(root))
    }

    /// Fails when these settings and the command line contradict each other
    /// under `linker`.
    pub fn validate(self, linker: LinkerMode) -> Result<(), String> {
        validate_linker_strict_hoist_combination_from_declared(
            linker,
            current_strict_hoist_override(),
            self.linker,
            self.strict_hoist,
        )?;
        validate_linker_virtual_store_combination(linker, current_virtual_store_override(), self)
    }
}

/// How a project's `node_modules` is laid out, once its linker is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProjectLayout {
    pub linker: LinkerMode,
    pub strict_hoist: bool,
    pub virtual_store: VirtualStoreMode,
}

impl ProjectLayout {
    /// The layout `linker` gives the project at `project_dir`, whose manifest is
    /// `pkg`. Fails for a virtual store that doesn't exist. Settings that
    /// contradict each other pass, as the command line that made sense of them
    /// may be over: an install asks [`DeclaredLayout::validate`].
    pub fn resolve(
        linker: LinkerMode,
        pkg: Option<&PackageJson>,
        cfg: &GlobalConfig,
        project_dir: &Path,
    ) -> Result<Self, String> {
        let declared = DeclaredLayout::of(pkg);
        let inherits_strict_hoist = linker == LinkerMode::Linked
            && declared.strict_hoist.is_none()
            && current_strict_hoist_override().is_none();
        let inherits_virtual_store =
            declared.virtual_store.is_none() && current_virtual_store_override().is_none();
        let root = (inherits_strict_hoist || inherits_virtual_store)
            .then(|| OwningRoot::of(project_dir))
            .flatten();
        let nested = root
            .as_ref()
            .filter(|root| {
                let outer = DeclaredLayout::of(Some(root.package()));
                (inherits_strict_hoist && outer.strict_hoist.is_none())
                    || (inherits_virtual_store && outer.virtual_store.is_none())
            })
            .and_then(|root| root.nested(project_dir));
        let outer = DeclaredLayout::of(root.as_ref().map(OwningRoot::package));
        let inner = DeclaredLayout::of(nested.as_ref().map(OwningRoot::package));
        let inherited = DeclaredLayout {
            linker: None,
            strict_hoist: outer.strict_hoist.or(inner.strict_hoist),
            virtual_store: outer.virtual_store.or(inner.virtual_store),
        };
        Self::from_declared(linker, declared, inherited, cfg, project_dir)
    }

    /// As [`Self::resolve`], for a project that is no workspace's member: a
    /// workspace root, or one that stands alone.
    pub fn of_root(
        linker: LinkerMode,
        pkg: Option<&PackageJson>,
        cfg: &GlobalConfig,
        project_dir: &Path,
    ) -> Result<Self, String> {
        let declared = DeclaredLayout::of(pkg);
        Self::from_declared(
            linker,
            declared,
            DeclaredLayout::default(),
            cfg,
            project_dir,
        )
    }

    /// As [`Self::resolve`], from the text of the project's manifest.
    pub fn for_manifest(
        linker: LinkerMode,
        manifest: &str,
        cfg: &GlobalConfig,
        project_dir: &Path,
    ) -> Result<Self, String> {
        let pkg: Option<PackageJson> =
            serde_json::from_str(lpm_common::strip_utf8_bom_str(manifest)).ok();
        Self::resolve(linker, pkg.as_ref(), cfg, project_dir)
    }

    /// As [`Self::resolve`], reading the project's manifest and the user's
    /// config.
    pub fn for_project(linker: LinkerMode, project_dir: &Path) -> Result<Self, String> {
        let manifest = lpm_common::read_text_file_capped(
            &project_dir.join("package.json"),
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        )
        .unwrap_or_default();
        Self::for_manifest(linker, &manifest, &GlobalConfig::load(), project_dir)
    }

    /// As [`Self::resolve`], from settings that are known already. `inherited`
    /// is what the root of the project's workspace declares.
    pub fn from_declared(
        linker: LinkerMode,
        declared: DeclaredLayout<'_>,
        inherited: DeclaredLayout<'_>,
        cfg: &GlobalConfig,
        project_dir: &Path,
    ) -> Result<Self, String> {
        let (virtual_store, _) = resolve_effective_virtual_store_with_source_and_workspace_root(
            linker,
            current_virtual_store_override(),
            declared.virtual_store,
            inherited.virtual_store,
            cfg,
        )?;
        Ok(Self {
            linker,
            strict_hoist: resolve_effective_strict_hoist_from_declared(
                linker,
                current_strict_hoist_override(),
                declared.strict_hoist,
                inherited.strict_hoist,
                cfg,
                project_dir,
            ),
            virtual_store,
        })
    }

    /// Whether packages can find what they don't declare.
    pub fn has_hidden_fallback(&self) -> bool {
        self.linker == LinkerMode::Linked && !self.strict_hoist
    }

    pub fn is_global(&self) -> bool {
        self.virtual_store == VirtualStoreMode::Global
    }
}

/// The root, and its manifest, of a workspace nested in the one at `outer_root`
/// that has the project as a member too.
pub fn nested_workspace_root(
    outer_root: &Path,
    project_dir: &Path,
) -> Option<(std::path::PathBuf, PackageJson)> {
    // The lookup starts at the project, so it costs more than to see that no
    // folder on the way can be a root.
    let may_be_nested = project_dir
        .ancestors()
        .skip(1)
        .take_while(|dir| *dir != outer_root && dir.starts_with(outer_root))
        .any(|dir| dir.join("package.json").is_file() || dir.join("pnpm-workspace.yaml").is_file());
    if !may_be_nested {
        return None;
    }
    let (location, package) = lpm_workspace::find_workspace_location_with_package(project_dir)
        .ok()
        .flatten()?;
    (location.undeclared_project.is_none()
        && !lpm_workspace::is_same_directory(&location.root, project_dir)
        && !lpm_workspace::is_same_directory(&location.root, outer_root))
    .then_some((location.root, package))
}

/// The root of the workspace that declares a project as a member.
enum OwningRoot {
    Active(std::sync::Arc<lpm_workspace::Workspace>),
    Found(std::path::PathBuf, Box<PackageJson>),
}

impl OwningRoot {
    fn of(project_dir: &Path) -> Option<Self> {
        if let Some((_, workspace)) =
            crate::workspace_discovery_cache::active_workspace_linker_context(project_dir)
        {
            return workspace.map(Self::Active);
        }
        Self::find(project_dir)
    }

    fn find(project_dir: &Path) -> Option<Self> {
        let (location, package) = lpm_workspace::find_workspace_location_with_package(project_dir)
            .ok()
            .flatten()?;
        (location.undeclared_project.is_none()
            && !lpm_workspace::is_same_directory(&location.root, project_dir))
        .then(|| Self::Found(location.root, Box::new(package)))
    }

    /// The root of a workspace nested in this one that has the project as a member
    /// too.
    fn nested(&self, project_dir: &Path) -> Option<Self> {
        if !matches!(self, Self::Active(_)) {
            return None;
        }
        nested_workspace_root(self.dir(), project_dir)
            .map(|(root, package)| Self::Found(root, Box::new(package)))
    }

    fn dir(&self) -> &Path {
        match self {
            Self::Active(workspace) => &workspace.root,
            Self::Found(dir, _) => dir,
        }
    }

    fn package(&self) -> &PackageJson {
        match self {
            Self::Active(workspace) => &workspace.root_package,
            Self::Found(_, package) => package,
        }
    }
}

/// Resolve effective `strict_hoist` for a concrete [`LinkerMode`] from
/// already-known declared manifest settings (zero `package.json` disk reads).
pub fn resolve_effective_strict_hoist_from_declared(
    linker_mode: LinkerMode,
    cli_override: Option<bool>,
    declared_strict_hoist: Option<bool>,
    workspace_root_strict_hoist: Option<bool>,
    cfg: &GlobalConfig,
    project_dir: &Path,
) -> bool {
    match linker_mode {
        LinkerMode::Isolated => true,
        LinkerMode::Hoisted => false,
        LinkerMode::Linked => {
            if let Some(val) = cli_override {
                return val;
            }
            if let Some(val) = declared_strict_hoist {
                return val;
            }
            if let Some(val) = workspace_root_strict_hoist {
                return val;
            }
            let home = lpm_common::npm_home_dir();
            if let Some(raw_hoist) =
                lpm_registry::NpmrcConfig::read_setting(project_dir, home.as_deref(), "hoist")
            {
                if raw_hoist.eq_ignore_ascii_case("false") {
                    return true;
                }
                if raw_hoist.eq_ignore_ascii_case("true") {
                    return false;
                }
            }
            if let Some(val) = cfg.get_bool("strict-hoist") {
                return val;
            }
            false
        }
    }
}

/// Resolve effective `strict_hoist` for a concrete [`LinkerMode`]:
/// - `Isolated`: always `true` (enforces zero `.lpm/node_modules/` hidden fallback).
/// - `Hoisted`: always `false` (flat `node_modules` has no virtual store).
/// - `Linked`: delegates to [`resolve_effective_strict_hoist`].
pub fn resolve_effective_strict_hoist_for_linker(
    linker_mode: LinkerMode,
    cli_override: Option<bool>,
    pkg: Option<&PackageJson>,
    cfg: &GlobalConfig,
    project_dir: &Path,
) -> bool {
    match linker_mode {
        LinkerMode::Isolated => true,
        LinkerMode::Hoisted => false,
        LinkerMode::Linked => resolve_effective_strict_hoist(cli_override, pkg, cfg, project_dir),
    }
}

/// Resolve effective `strict_hoist` from raw `package.json` bytes for a
/// concrete [`LinkerMode`].
pub fn resolve_effective_strict_hoist_for_linker_from_bytes(
    linker_mode: LinkerMode,
    cli_override: Option<bool>,
    pkg_content: &str,
    cfg: &GlobalConfig,
    project_dir: &Path,
) -> bool {
    match linker_mode {
        LinkerMode::Isolated => true,
        LinkerMode::Hoisted => false,
        LinkerMode::Linked => {
            resolve_effective_strict_hoist_from_bytes(cli_override, pkg_content, cfg, project_dir)
        }
    }
}

/// Resolve whether the hidden private fallback `node_modules/.lpm/node_modules/`
/// is disabled (`true` = strict isolation, no fallback; `false` = default fallback).
///
/// Precedence:
/// 1. CLI `--strict-hoist` / `--no-strict-hoist`
/// 2. `package.json > lpm > strictHoist` (project, then owning workspace root)
/// 3. `.npmrc` `hoist=false|true` (project / user / global / `NPM_CONFIG_HOIST`)
/// 4. `~/.lpm/config.toml > strict-hoist`
/// 5. Default `false` (hidden private fallback enabled)
pub fn resolve_effective_strict_hoist(
    cli_override: Option<bool>,
    pkg: Option<&PackageJson>,
    cfg: &GlobalConfig,
    project_dir: &Path,
) -> bool {
    let declared = DeclaredLayout::of(pkg).strict_hoist;
    let strict_hoist_of = |root: &OwningRoot| DeclaredLayout::of(Some(root.package())).strict_hoist;
    let inherited = (cli_override.is_none() && declared.is_none())
        .then(|| OwningRoot::of(project_dir))
        .flatten()
        .and_then(|root| {
            strict_hoist_of(&root)
                .or_else(|| root.nested(project_dir).as_ref().and_then(strict_hoist_of))
        });
    resolve_effective_strict_hoist_from_declared(
        LinkerMode::Linked,
        cli_override,
        declared,
        inherited,
        cfg,
        project_dir,
    )
}

/// Resolve `strict_hoist` from raw `package.json` text bytes.
pub fn resolve_effective_strict_hoist_from_bytes(
    cli_override: Option<bool>,
    pkg_content: &str,
    cfg: &GlobalConfig,
    project_dir: &Path,
) -> bool {
    let pkg: Option<PackageJson> =
        serde_json::from_str(lpm_common::strip_utf8_bom_str(pkg_content)).ok();
    resolve_effective_strict_hoist(cli_override, pkg.as_ref(), cfg, project_dir)
}

/// Resolve `strict_hoist` for `project_dir` using the active CLI scope,
/// `project_dir/package.json`, `.npmrc`, and global config.
pub fn resolve_effective_strict_hoist_for_project(project_dir: &Path) -> bool {
    let cli_override = current_strict_hoist_override();
    if let Some(val) = cli_override {
        return val;
    }
    let pkg_content = lpm_common::read_text_file_capped(
        &project_dir.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )
    .unwrap_or_default();
    let cfg = GlobalConfig::load();
    resolve_effective_strict_hoist_from_bytes(None, &pkg_content, &cfg, project_dir)
}

/// Where a global-mode importer of a workspace shares its hidden fallback with
/// the others, as importers do in local mode: a tool one member declares is then
/// found from another. `None` for an importer with a fallback of its own, or
/// with none.
pub fn workspace_global_fallback_root(
    project_dir: &Path,
    layout: ProjectLayout,
) -> Option<std::path::PathBuf> {
    if !layout.is_global() || !layout.has_hidden_fallback() {
        return None;
    }
    let root = if let Some((_, Some(workspace))) =
        crate::workspace_discovery_cache::active_workspace_linker_context(project_dir)
    {
        workspace.root.clone()
    } else {
        lpm_workspace::find_workspace_location(project_dir)
            .ok()
            .flatten()
            .filter(|location| location.undeclared_project.is_none())?
            .root
    };
    global_fallback_of_workspace(&root, layout)
}

/// [`workspace_global_fallback_root`] for an importer of the workspace at `root`.
pub fn global_fallback_of_workspace(
    root: &Path,
    layout: ProjectLayout,
) -> Option<std::path::PathBuf> {
    (layout.is_global()
        && layout.linker == LinkerMode::Linked
        && !layout.strict_hoist
        && lpm_linker::v2::detect_foreign_package_manager(root).is_none())
    .then(|| lpm_linker::v2::workspace_global_fallback_store(root))
}

/// Whether `project_dir` is a workspace member whose effective `strict_hoist`
/// differs from its owning workspace root's effective `strict_hoist`.
/// Such members must use their own isolated `<member>/node_modules/.lpm/`
/// instead of sharing `<workspace_root>/node_modules/.lpm/`.
pub fn member_strict_hoist_differs_from_workspace_root(
    project_dir: &Path,
    member_strict_hoist: bool,
    cfg: &GlobalConfig,
) -> bool {
    let Some(root) = OwningRoot::of(project_dir) else {
        return false;
    };
    let root_linker =
        resolve_effective_linker(current_linker_override(), root.package(), cfg, root.dir())
            .unwrap_or(LinkerMode::Linked);
    // Only a root with a local virtual store has one to share; members of any
    // other must isolate into their own `<member>/node_modules/.lpm`.
    if root_linker == LinkerMode::Hoisted {
        return true;
    }
    match ProjectLayout::of_root(root_linker, Some(root.package()), cfg, root.dir()) {
        Ok(layout) => layout.is_global() || layout.strict_hoist != member_strict_hoist,
        // The root's own install says what is wrong with its virtual store.
        Err(_) => {
            resolve_effective_strict_hoist_from_declared(
                root_linker,
                current_strict_hoist_override(),
                DeclaredLayout::of(Some(root.package())).strict_hoist,
                None,
                cfg,
                root.dir(),
            ) != member_strict_hoist
        }
    }
}

/// Whether an existing project-local virtual store can be trusted for warm reuse
/// without comparing every file against the global CAS object.
///
/// Trust requires a live `.store-id` matching a previously recorded `vs:` line
/// in `.lpm/install-hash` (either in `project_dir`, or in the owning workspace
/// root when `is_shared_workspace_store` is true so adding a new workspace
/// member does not wipe already-built shared packages).
pub fn should_trust_existing_local_store(
    project_dir: &Path,
    virtual_store_root: &Path,
    is_shared_workspace_store: bool,
) -> bool {
    let Some(current_id) = lpm_linker::v2::read_virtual_store_id(virtual_store_root) else {
        return false;
    };
    let install_hash_matches_store_id = |dir: &Path| -> bool {
        let Ok(content) = lpm_common::read_text_file_capped(
            &dir.join(".lpm").join("install-hash"),
            lpm_common::STATE_FILE_SIZE_CAP_BYTES,
        ) else {
            return false;
        };
        content
            .lines()
            .find_map(|line| line.strip_prefix("vs:"))
            .and_then(|recorded| recorded.rsplit_once(':'))
            .is_some_and(|(_, recorded_id)| recorded_id == current_id)
    };
    if install_hash_matches_store_id(project_dir) {
        return true;
    }
    if is_shared_workspace_store
        && let Some(ws_root) = virtual_store_root.parent().and_then(Path::parent)
        && ws_root != project_dir
        && install_hash_matches_store_id(ws_root)
    {
        return true;
    }
    false
}

/// Resolve the effective [`lpm_common::PackageImportMethod`] under the
/// monotonic managed-policy + user-is-floor precedence hierarchy
/// (`~/.lpm/config.toml` -> `lpm.toml` -> `.npmrc` -> `LPM_PACKAGE_IMPORT_METHOD`).
///
/// Fails loudly with `LpmError::Config` on unknown values and fails closed with
/// `LpmError::ManagedPolicyDenied` when any explicit layer attempts to weaken
/// below an active managed security policy floor.
pub fn resolve_effective_package_import_method(
    project_dir: &Path,
    cfg: &GlobalConfig,
    effective_posture: Option<&crate::security_approval::EffectiveAuthorizedPosture>,
) -> Result<lpm_common::PackageImportMethod, lpm_common::LpmError> {
    let user = cfg.get_package_import_method()?;
    let env = lpm_cli_config::read_package_import_method_env()?;
    let project_toml = match lpm_cli_config::project_config::load_project_config_dir(project_dir)?
        .and_then(|project_cfg| project_cfg.package_import_method.map(|m| m.to_method()))
    {
        Some(method) => Some(method),
        None => {
            let ws_root = if let Some((_, Some(ws))) =
                crate::workspace_discovery_cache::active_workspace_linker_context(project_dir)
            {
                Some(ws.root.clone())
            } else if let Ok(Some(loc)) = lpm_workspace::find_workspace_location(project_dir)
                && loc.undeclared_project.is_none()
                && !lpm_workspace::is_same_directory(&loc.root, project_dir)
            {
                Some(loc.root)
            } else {
                None
            };
            match ws_root {
                Some(root) => lpm_cli_config::project_config::load_project_config_dir(&root)?
                    .and_then(|ws_cfg| ws_cfg.package_import_method.map(|m| m.to_method())),
                None => None,
            }
        }
    };
    let home = lpm_common::npm_home_dir();
    let npmrc_layers = lpm_registry::NpmrcConfig::read_setting_layers(
        project_dir,
        home.as_deref(),
        lpm_common::PACKAGE_IMPORT_METHOD_KEY,
    );
    let npm_config_env = npmrc_layers
        .env
        .as_deref()
        .map(|raw| {
            lpm_cli_config::parse_npmrc_package_import_method(
                raw,
                "NPM_CONFIG_PACKAGE_IMPORT_METHOD",
            )
        })
        .transpose()?;
    let project_npmrc = npmrc_layers
        .project
        .as_deref()
        .map(|raw| lpm_cli_config::parse_npmrc_package_import_method(raw, ".npmrc"))
        .transpose()?;
    let user_npmrc = npmrc_layers
        .user
        .as_deref()
        .map(|raw| lpm_cli_config::parse_npmrc_package_import_method(raw, "~/.npmrc"))
        .transpose()?;

    let owned_posture;
    let posture = match effective_posture {
        Some(posture) => posture,
        None => {
            owned_posture = crate::security_approval::load_effective_authorized_posture_readonly()?;
            &owned_posture
        }
    };
    if let Some(method) = env {
        crate::security_approval::enforce_managed_package_import_method(
            posture,
            method,
            lpm_common::ENV_PACKAGE_IMPORT_METHOD,
        )?;
    }
    if let Some(method) = npm_config_env {
        crate::security_approval::enforce_managed_package_import_method(
            posture,
            method,
            "NPM_CONFIG_PACKAGE_IMPORT_METHOD",
        )?;
    }
    if let Some(method) = project_toml {
        crate::security_approval::enforce_managed_package_import_method(
            posture, method, "lpm.toml",
        )?;
    }
    if let Some(method) = project_npmrc {
        crate::security_approval::enforce_managed_package_import_method(posture, method, ".npmrc")?;
    }
    if let Some(method) = user {
        crate::security_approval::enforce_managed_package_import_method(
            posture,
            method,
            "~/.lpm/config.toml",
        )?;
    }
    if let Some(method) = user_npmrc {
        crate::security_approval::enforce_managed_package_import_method(
            posture, method, "~/.npmrc",
        )?;
    }

    let resolved = lpm_cli_config::resolve_package_import_method_layers(
        lpm_cli_config::PackageImportMethodInputs {
            managed: posture.managed_floors.package_import_method,
            user,
            user_npmrc,
            project_toml,
            npmrc: project_npmrc,
            npm_config_env,
            env,
            force_security_floor: cfg.get_bool("force-security-floor").unwrap_or(false),
        },
    );
    Ok(resolved.method)
}

/// Returns `true` when moving from `recorded` (defaulting to `Auto` for legacy
/// installs) to `current` tightens on-disk materialization guarantees enough
/// to require detaching hardlinks or restaging independent copies.
pub fn package_import_method_tightened(
    recorded: Option<lpm_common::PackageImportMethod>,
    current: lpm_common::PackageImportMethod,
) -> bool {
    lpm_common::PackageImportMethod::tightens_materialization(
        recorded.unwrap_or(lpm_common::PackageImportMethod::Auto),
        current,
    )
}

/// Read the previously recorded `im:<method>` tag from `<project_dir>/.lpm/install-hash`.
pub fn recorded_install_hash_package_import_method(
    project_dir: &Path,
) -> Option<lpm_common::PackageImportMethod> {
    let content = lpm_common::read_text_file_capped(
        &project_dir.join(".lpm").join("install-hash"),
        lpm_common::STATE_FILE_SIZE_CAP_BYTES,
    )
    .ok()?;
    content
        .lines()
        .find_map(|line| line.strip_prefix("im:"))
        .and_then(lpm_common::PackageImportMethod::parse)
}

/// Configure `virtual_store_mode`, `strict_hoist`, mixed-workspace virtual
/// store isolation, local-store reuse trust, and recursive deferred pruning
/// on a prepared [`lpm_linker::v2::LinkPlanV2`].
pub fn configure_link_plan_for_project(
    project_dir: &Path,
    layout: ProjectLayout,
    mut plan: lpm_linker::v2::LinkPlanV2,
    store: &lpm_store::v2::Store,
    allow_trust_existing_local_store: bool,
) -> Result<lpm_linker::v2::LinkPlanV2, lpm_common::LpmError> {
    let cfg = GlobalConfig::load_checked()?;
    let package_import_method = resolve_effective_package_import_method(project_dir, &cfg, None)?;
    if layout.is_global() {
        crate::prune_registration::register_before_linking(project_dir)?;
        plan = plan
            .with_virtual_store_mode(VirtualStoreMode::Global, store)
            .with_workspace_fallback(workspace_global_fallback_root(project_dir, layout));
    }
    if layout.linker == LinkerMode::Hoisted {
        let pkg_content = lpm_common::read_text_file_capped(
            &project_dir.join("package.json"),
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        )
        .unwrap_or_default();
        let reserved_slots =
            collect_reserved_workspace_root_slots(project_dir, &pkg_content, &plan);
        if !reserved_slots.is_empty() {
            plan = plan.with_reserved_root_slots(reserved_slots);
        }
        plan = plan.with_isolated_virtual_store()?;
    } else if plan.is_shared_workspace_store
        && member_strict_hoist_differs_from_workspace_root(project_dir, layout.strict_hoist, &cfg)
    {
        plan = plan.with_isolated_virtual_store()?;
    }
    if plan.is_shared_workspace_store
        && let Some(coordinator) = crate::commands::install::workspace_materialization::current()
    {
        let shared_index = coordinator.shared_store_index_for(&plan.virtual_store_root);
        plan = plan.with_shared_store_index(shared_index);
    }
    let recorded_import_method = recorded_install_hash_package_import_method(project_dir);
    let import_method_tightened =
        package_import_method_tightened(recorded_import_method, package_import_method);
    // Keep `trust_existing_local_store` enabled on tightened (non-`--force`)
    // reinstalls so isolated virtual-store entries reuse and upgrade files in
    // place (preserving `.lpm-built` and build artifacts without directory
    // swaps), while flat-hoisted installs still force relink via
    // `plan.import_method_tightened`.
    let trust_existing_local_store = allow_trust_existing_local_store
        && if layout.linker == LinkerMode::Hoisted {
            should_trust_existing_flat_hoisted_store(project_dir)
        } else {
            should_trust_existing_local_store(
                project_dir,
                &plan.virtual_store_root,
                plan.is_shared_workspace_store,
            )
        };
    Ok(plan
        .with_strict_hoist(layout.strict_hoist)
        .with_package_import_method(package_import_method)
        .with_import_method_tightened(import_method_tightened)
        .with_trust_existing_local_store(trust_existing_local_store)
        .with_deferred_store_pruning(crate::commands::install::in_recursive_install()))
}

pub fn should_trust_existing_flat_hoisted_store(project_dir: &Path) -> bool {
    let Some(current_id) = lpm_linker::v2::read_hoisted_v2_generation_id(project_dir) else {
        return false;
    };
    let Ok(content) = lpm_common::read_text_file_capped(
        &project_dir.join(".lpm").join("install-hash"),
        lpm_common::STATE_FILE_SIZE_CAP_BYTES,
    ) else {
        return false;
    };
    content
        .lines()
        .find_map(|line| line.strip_prefix("vs:flat:"))
        .is_some_and(|recorded_id| recorded_id == current_id)
}

/// Reconcile a shared workspace virtual store when a standalone (non-recursive)
/// install runs inside an importer that shares `<workspace_root>/node_modules/.lpm/`.
pub fn reconcile_shared_workspace_store_if_standalone(
    project_dir: &Path,
    is_shared_workspace_store: bool,
) -> Result<(), lpm_common::LpmError> {
    if !is_shared_workspace_store
        || crate::commands::install::in_recursive_install()
        || crate::commands::install::workspace_materialization::current().is_some()
    {
        return Ok(());
    }
    let Ok(Some(workspace)) = lpm_workspace::discover_workspace(project_dir) else {
        return Ok(());
    };
    if lpm_linker::v2::hoisted_v2_manifest_path(&workspace.root).is_file()
        || !lpm_linker::v2::project_virtual_store_root(&workspace.root).is_dir()
    {
        return Ok(());
    }
    let importer_dirs: Vec<std::path::PathBuf> = workspace
        .members
        .iter()
        .map(|member| member.path.clone())
        .collect();
    let cfg = GlobalConfig::load();
    let root_linker = resolve_effective_linker(
        current_linker_override(),
        &workspace.root_package,
        &cfg,
        &workspace.root,
    )
    .unwrap_or(LinkerMode::Linked);
    let root_strict_hoist = resolve_effective_strict_hoist_for_linker(
        root_linker,
        current_strict_hoist_override(),
        Some(&workspace.root_package),
        &cfg,
        &workspace.root,
    );
    lpm_linker::v2::reconcile_shared_workspace_virtual_store(
        &workspace.root,
        &importer_dirs,
        root_strict_hoist,
    )
}

/// Collect top-level `node_modules/<slot>` names that belong to direct
/// workspace member links (not present in `plan.augmented_targets` root links)
/// so flat hoisting nests conflicting transitive packages instead of placing
/// them at root where `link_workspace_members` would overwrite them.
fn collect_reserved_workspace_root_slots(
    project_dir: &Path,
    pkg_content: &str,
    plan: &lpm_linker::v2::LinkPlanV2,
) -> std::collections::HashSet<String> {
    let mut reserved = std::collections::HashSet::new();
    let Ok(val) =
        serde_json::from_str::<serde_json::Value>(lpm_common::strip_utf8_bom_str(pkg_content))
    else {
        return reserved;
    };
    let mut claimed_root_slots: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    for v2t in &plan.augmented_targets {
        if let Some(names) = v2t.target.root_link_names.as_ref() {
            for name in names {
                claimed_root_slots.insert(name.clone());
            }
        } else if v2t.target.is_direct {
            claimed_root_slots.insert(v2t.target.name.clone());
        }
    }
    let workspace_member_names: Option<std::collections::HashSet<String>> =
        lpm_workspace::discover_workspace(project_dir)
            .ok()
            .flatten()
            .map(|ws| {
                ws.members
                    .iter()
                    .filter_map(|m| m.package.name.clone())
                    .collect()
            });
    for field in ["dependencies", "devDependencies", "optionalDependencies"] {
        let Some(deps) = val.get(field).and_then(|v| v.as_object()) else {
            continue;
        };
        for (dep_name, spec_val) in deps {
            if claimed_root_slots.contains(dep_name)
                || !lpm_common::is_safe_node_modules_entry_name(dep_name)
            {
                continue;
            }
            let spec = spec_val.as_str().unwrap_or("");
            let is_ws_link = spec.starts_with("workspace:")
                || workspace_member_names
                    .as_ref()
                    .is_some_and(|names| names.contains(dep_name));
            if is_ws_link {
                reserved.insert(dep_name.clone());
            }
        }
    }
    reserved
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_env::ScopedEnv;

    fn empty_cfg() -> GlobalConfig {
        GlobalConfig::empty()
    }

    /// Helper for env-var precedence tests: build an empty single-package
    /// project so the env-var surface is the one being exercised, not
    /// workspace detection or `package.json > lpm > linker`.
    fn empty_single_package() -> (tempfile::TempDir, std::path::PathBuf, PackageJson) {
        let pkg_content = r#"{"name":"x","version":"1.0.0"}"#;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), pkg_content).unwrap();
        let path = dir.path().to_path_buf();
        let pkg = parse_pkg(pkg_content);
        (dir, path, pkg)
    }

    #[test]
    fn env_var_unset_falls_through_to_default() {
        let _env = ScopedEnv::update([("LPM_LINKER", None)]);
        let (_dir, project, pkg) = empty_single_package();
        let (mode, source) =
            resolve_effective_linker_with_source(None, &pkg, &empty_cfg(), &project).unwrap();
        assert_eq!(mode, LinkerMode::Linked);
        assert_eq!(source, LinkerModeSource::Default);
    }

    #[test]
    fn env_var_set_wins_with_envvar_source() {
        let _env = ScopedEnv::set([("LPM_LINKER", "hoisted".into())]);
        let (_dir, project, pkg) = empty_single_package();
        let (mode, source) =
            resolve_effective_linker_with_source(None, &pkg, &empty_cfg(), &project).unwrap();
        assert_eq!(mode, LinkerMode::Hoisted);
        assert_eq!(source, LinkerModeSource::EnvVar);
    }

    #[test]
    fn env_var_invalid_value_errors_loudly_and_names_var() {
        let _env = ScopedEnv::set([("LPM_LINKER", "symlink".into())]);
        let (_dir, project, pkg) = empty_single_package();
        let err =
            resolve_effective_linker_with_source(None, &pkg, &empty_cfg(), &project).unwrap_err();
        assert!(err.contains("LPM_LINKER"), "error must name the var: {err}");
        assert!(err.contains("unknown linker mode"));
        assert!(err.contains("\"isolated\"") && err.contains("\"hoisted\""));
    }

    #[test]
    fn empty_env_var_falls_through_past_envvar_surface() {
        let _env = ScopedEnv::set([("LPM_LINKER", "".into())]);
        let (_dir, project, pkg) = empty_single_package();
        let (mode, source) =
            resolve_effective_linker_with_source(None, &pkg, &empty_cfg(), &project).unwrap();
        assert_eq!(mode, LinkerMode::Linked);
        assert_eq!(
            source,
            LinkerModeSource::Default,
            "empty `LPM_LINKER=` must NOT count as the EnvVar surface",
        );
    }

    /// Helper for the workspace-detection tests below: build a temp
    /// project dir and write the given `package.json` content into it.
    /// Returns the dir handle (to keep the temp alive) plus its path.
    fn temp_project(pkg_json: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), pkg_json).unwrap();
        let path = dir.path().to_path_buf();
        (dir, path)
    }

    fn parse_pkg(content: &str) -> PackageJson {
        serde_json::from_str(content).expect("test fixture must be valid JSON")
    }

    #[test]
    fn single_package_project_defaults_to_linked() {
        let _env = ScopedEnv::update([("LPM_LINKER", None)]);
        let pkg_content = r#"{"name":"single","version":"1.0.0"}"#;
        let (_dir, project) = temp_project(pkg_content);
        let pkg = parse_pkg(pkg_content);
        assert_eq!(
            resolve_effective_linker(None, &pkg, &empty_cfg(), &project).unwrap(),
            LinkerMode::Linked,
            "no workspaces glob anywhere → fall back to default Linked",
        );
    }

    #[test]
    fn npm_yarn_workspaces_field_auto_defaults_to_linked() {
        let _env = ScopedEnv::update([("LPM_LINKER", None)]);
        let pkg_content = r#"{
            "name":"monorepo-root",
            "version":"1.0.0",
            "workspaces":["packages/*"]
        }"#;
        let (_dir, project) = temp_project(pkg_content);
        let member = project.join("packages").join("a");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(
            member.join("package.json"),
            r#"{"name":"@scope/a","version":"0.1.0"}"#,
        )
        .unwrap();
        let pkg = parse_pkg(pkg_content);
        let (mode, source) =
            resolve_effective_linker_with_source(None, &pkg, &empty_cfg(), &project).unwrap();
        assert_eq!(mode, LinkerMode::Linked);
        assert_eq!(source, LinkerModeSource::WorkspaceAutoDetected);
    }

    #[test]
    fn pnpm_workspace_yaml_auto_defaults_to_linked() {
        let _env = ScopedEnv::update([("LPM_LINKER", None)]);
        let pkg_content = r#"{"name":"pnpm-monorepo","version":"1.0.0"}"#;
        let (_dir, project) = temp_project(pkg_content);
        std::fs::write(
            project.join("pnpm-workspace.yaml"),
            "packages:\n  - 'packages/*'\n",
        )
        .unwrap();
        let member = project.join("packages").join("a");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(
            member.join("package.json"),
            r#"{"name":"@scope/a","version":"0.1.0"}"#,
        )
        .unwrap();
        let pkg = parse_pkg(pkg_content);
        let (mode, source) =
            resolve_effective_linker_with_source(None, &pkg, &empty_cfg(), &project).unwrap();
        assert_eq!(mode, LinkerMode::Linked);
        assert_eq!(source, LinkerModeSource::WorkspaceAutoDetected);
    }

    #[test]
    fn workspace_member_dir_resolves_via_walk_up() {
        let _env = ScopedEnv::update([("LPM_LINKER", None)]);
        let root_pkg = r#"{
            "name":"monorepo-root",
            "version":"1.0.0",
            "workspaces":["packages/*"]
        }"#;
        let (_dir, project) = temp_project(root_pkg);
        let member = project.join("packages").join("a");
        std::fs::create_dir_all(&member).unwrap();
        let member_pkg = r#"{"name":"@scope/a","version":"0.1.0"}"#;
        std::fs::write(member.join("package.json"), member_pkg).unwrap();
        let pkg = parse_pkg(member_pkg);
        let (mode, source) =
            resolve_effective_linker_with_source(None, &pkg, &empty_cfg(), &member).unwrap();
        assert_eq!(mode, LinkerMode::Linked);
        assert_eq!(source, LinkerModeSource::WorkspaceAutoDetected);
    }

    #[test]
    fn isolated_enforces_strict_hoist_and_contradictory_flags_fail_closed() {
        let (_dir, project, pkg) = empty_single_package();
        assert!(resolve_effective_strict_hoist_for_linker(
            LinkerMode::Isolated,
            None,
            Some(&pkg),
            &empty_cfg(),
            &project,
        ));
        assert!(!resolve_effective_strict_hoist_for_linker(
            LinkerMode::Hoisted,
            None,
            Some(&pkg),
            &empty_cfg(),
            &project,
        ));
        assert!(
            validate_linker_strict_hoist_combination(LinkerMode::Isolated, Some(false), None)
                .is_err(),
            "--linker=isolated --no-strict-hoist must fail closed"
        );
        assert!(
            validate_linker_strict_hoist_combination(LinkerMode::Hoisted, Some(true), None)
                .is_err(),
            "--linker=hoisted --strict-hoist must fail closed"
        );
        assert!(
            validate_linker_strict_hoist_combination(LinkerMode::Linked, Some(true), None).is_ok()
        );
        assert!(
            validate_linker_strict_hoist_combination(LinkerMode::Linked, Some(false), None).is_ok()
        );
        let bad_iso_pkg =
            parse_pkg(r#"{"name":"a","lpm":{"linker":"isolated","strictHoist":false}}"#);
        assert!(
            validate_linker_strict_hoist_combination(
                LinkerMode::Isolated,
                None,
                Some(&bad_iso_pkg)
            )
            .is_err()
        );
        let bad_hoist_pkg =
            parse_pkg(r#"{"name":"a","lpm":{"linker":"hoisted","strictHoist":true}}"#);
        assert!(
            validate_linker_strict_hoist_combination(
                LinkerMode::Hoisted,
                None,
                Some(&bad_hoist_pkg)
            )
            .is_err()
        );
    }

    #[test]
    fn cli_override_beats_workspace_detection() {
        let _env = ScopedEnv::update([("LPM_LINKER", None)]);
        let pkg_content = r#"{
            "name":"monorepo-root",
            "version":"1.0.0",
            "workspaces":["packages/*"]
        }"#;
        let (_dir, project) = temp_project(pkg_content);
        let pkg = parse_pkg(pkg_content);
        assert_eq!(
            resolve_effective_linker(Some(LinkerMode::Hoisted), &pkg, &empty_cfg(), &project)
                .unwrap(),
            LinkerMode::Hoisted,
            "explicit `--linker hoisted` wins over workspace auto-detection",
        );
    }

    #[test]
    fn env_var_beats_workspace_detection() {
        let _env = ScopedEnv::set([("LPM_LINKER", "hoisted".into())]);
        let pkg_content = r#"{
            "name":"monorepo-root",
            "version":"1.0.0",
            "workspaces":["packages/*"]
        }"#;
        let (_dir, project) = temp_project(pkg_content);
        let pkg = parse_pkg(pkg_content);
        assert_eq!(
            resolve_effective_linker(None, &pkg, &empty_cfg(), &project).unwrap(),
            LinkerMode::Hoisted,
            "`LPM_LINKER=hoisted` wins over workspace auto-detection",
        );
    }

    #[test]
    fn package_json_lpm_linker_beats_workspace_detection() {
        let _env = ScopedEnv::update([("LPM_LINKER", None)]);
        let pkg_content = r#"{
            "name":"monorepo-root",
            "version":"1.0.0",
            "workspaces":["packages/*"],
            "lpm":{"linker":"hoisted"}
        }"#;
        let (_dir, project) = temp_project(pkg_content);
        let pkg = parse_pkg(pkg_content);
        assert_eq!(
            resolve_effective_linker(None, &pkg, &empty_cfg(), &project).unwrap(),
            LinkerMode::Hoisted,
            "`package.json > lpm > linker` wins over workspace auto-detection",
        );
    }

    #[test]
    fn a_package_json_with_a_byte_order_mark_keeps_its_linker() {
        let _env = ScopedEnv::update([("LPM_LINKER", None)]);
        let pkg_content = "\u{FEFF}{\"name\":\"marked\",\"lpm\":{\"linker\":\"isolated\"}}";
        let (_dir, project) = temp_project(pkg_content);
        assert_eq!(
            resolve_effective_linker_from_bytes(None, pkg_content, &empty_cfg(), &project).unwrap(),
            LinkerMode::Isolated,
        );
    }

    fn cfg_with_linker(mode: &str) -> GlobalConfig {
        let value: toml::Value = toml::from_str(&format!("linker = \"{mode}\"\n")).unwrap();
        GlobalConfig::from_value(value).unwrap()
    }

    #[test]
    fn env_var_beats_package_json_and_global_config() {
        let _env = ScopedEnv::set([("LPM_LINKER", "hoisted".into())]);
        let pkg_content = r#"{"name":"app","version":"1.0.0","lpm":{"linker":"isolated"}}"#;
        let (_dir, project) = temp_project(pkg_content);
        let pkg = parse_pkg(pkg_content);
        let global = cfg_with_linker("isolated");

        let (mode, source) =
            resolve_effective_linker_with_source(None, &pkg, &global, &project).unwrap();
        assert_eq!(mode, LinkerMode::Hoisted);
        assert_eq!(source, LinkerModeSource::EnvVar);
    }

    #[test]
    fn package_json_linker_beats_global_config() {
        let _env = ScopedEnv::update([("LPM_LINKER", None)]);
        let pkg_content = r#"{"name":"app","version":"1.0.0","lpm":{"linker":"hoisted"}}"#;
        let (_dir, project) = temp_project(pkg_content);
        let pkg = parse_pkg(pkg_content);
        let global = cfg_with_linker("isolated");

        let (mode, source) =
            resolve_effective_linker_with_source(None, &pkg, &global, &project).unwrap();
        assert_eq!(mode, LinkerMode::Hoisted);
        assert_eq!(source, LinkerModeSource::PackageJson);
    }

    #[test]
    fn global_config_linker_beats_workspace_auto_detection() {
        let _env = ScopedEnv::update([("LPM_LINKER", None)]);
        let pkg_content = r#"{"name":"mono","version":"1.0.0","workspaces":["packages/*"]}"#;
        let (_dir, project) = temp_project(pkg_content);
        let pkg = parse_pkg(pkg_content);
        let global = cfg_with_linker("hoisted");

        let (mode, source) =
            resolve_effective_linker_with_source(None, &pkg, &global, &project).unwrap();
        assert_eq!(mode, LinkerMode::Hoisted);
        assert_eq!(source, LinkerModeSource::GlobalConfig);
    }

    #[test]
    fn workspace_member_inherits_root_package_json_linker_over_global_config() {
        let _env = ScopedEnv::update([("LPM_LINKER", None)]);
        let root_pkg = r#"{
            "name":"mono",
            "version":"1.0.0",
            "workspaces":["packages/*"],
            "lpm":{"linker":"hoisted"}
        }"#;
        let (_dir, project) = temp_project(root_pkg);
        let member = project.join("packages").join("app");
        std::fs::create_dir_all(&member).unwrap();
        let member_pkg_str = r#"{"name":"@mono/app","version":"1.0.0"}"#;
        std::fs::write(member.join("package.json"), member_pkg_str).unwrap();
        let member_pkg = parse_pkg(member_pkg_str);
        let global = cfg_with_linker("isolated");

        let (mode, source) =
            resolve_effective_linker_with_source(None, &member_pkg, &global, &member).unwrap();
        assert_eq!(mode, LinkerMode::Hoisted);
        assert_eq!(source, LinkerModeSource::WorkspacePackageJson);
    }

    #[test]
    fn non_string_global_linker_errors_when_global_tier_is_reached() {
        let _env = ScopedEnv::update([("LPM_LINKER", None)]);
        let (_dir, project, pkg) = empty_single_package();
        let value: toml::Value = toml::from_str("linker = 123\n").unwrap();
        let global = GlobalConfig::from_value(value).unwrap();

        let err = resolve_effective_linker_with_source(None, &pkg, &global, &project).unwrap_err();
        assert!(err.contains("expected string"), "{err}");
    }

    #[test]
    fn package_import_method_precedence_honors_user_floor_npmrc_alias_and_rejects_invalid() {
        let (_dir, project, _pkg) = empty_single_package();
        let empty_cfg = GlobalConfig::empty();

        {
            let _env = ScopedEnv::update([
                (lpm_common::ENV_PACKAGE_IMPORT_METHOD, None),
                ("NPM_CONFIG_PACKAGE_IMPORT_METHOD", None),
            ]);

            // `.npmrc` `clone-or-copy` maps to `Clone` when user config is unset.
            std::fs::write(
                project.join(".npmrc"),
                "package-import-method=clone-or-copy\n",
            )
            .unwrap();
            assert_eq!(
                resolve_effective_package_import_method(&project, &empty_cfg, None).unwrap(),
                lpm_common::PackageImportMethod::Clone
            );

            // User floor (`copy`) cannot be weakened by `lpm.toml` (`hardlink`) or `.npmrc`.
            std::fs::write(
                project.join("lpm.toml"),
                "package-import-method = \"hardlink\"\n",
            )
            .unwrap();
            let copy_cfg = GlobalConfig::from_value(
                toml::from_str("package-import-method = \"copy\"\n").unwrap(),
            )
            .unwrap();
            assert_eq!(
                resolve_effective_package_import_method(&project, &copy_cfg, None).unwrap(),
                lpm_common::PackageImportMethod::Copy
            );
        }

        // Invalid `LPM_PACKAGE_IMPORT_METHOD` fails loudly.
        {
            let _bad = ScopedEnv::update([
                (
                    lpm_common::ENV_PACKAGE_IMPORT_METHOD,
                    Some("invalid-method".into()),
                ),
                ("NPM_CONFIG_PACKAGE_IMPORT_METHOD", None),
            ]);
            assert!(resolve_effective_package_import_method(&project, &empty_cfg, None).is_err());
        }

        // Valid `LPM_PACKAGE_IMPORT_METHOD=copy` tightens over repo config.
        {
            let _copy_env = ScopedEnv::update([
                (lpm_common::ENV_PACKAGE_IMPORT_METHOD, Some("copy".into())),
                ("NPM_CONFIG_PACKAGE_IMPORT_METHOD", None),
            ]);
            assert_eq!(
                resolve_effective_package_import_method(&project, &empty_cfg, None).unwrap(),
                lpm_common::PackageImportMethod::Copy
            );
        }
    }

    #[test]
    fn npmrc_user_floor_and_npm_config_env_cannot_be_weakened_by_repo_config() {
        let (_dir, project, _pkg) = empty_single_package();
        let fake_home = tempfile::tempdir().unwrap();
        let user_npmrc = fake_home.path().join(".npmrc");
        std::fs::write(&user_npmrc, "package-import-method=copy\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&user_npmrc, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        std::fs::write(project.join(".npmrc"), "package-import-method=hardlink\n").unwrap();
        std::fs::write(
            project.join("lpm.toml"),
            "package-import-method = \"hardlink\"\n",
        )
        .unwrap();
        let empty_cfg = GlobalConfig::empty();

        // User `~/.npmrc` (`copy`) acts as a user floor that repo `.npmrc` and
        // `lpm.toml` (`hardlink`) cannot weaken.
        {
            let _env = ScopedEnv::update([
                (
                    "NPM_CONFIG_USERCONFIG",
                    Some(user_npmrc.as_os_str().to_os_string()),
                ),
                (lpm_common::ENV_PACKAGE_IMPORT_METHOD, None),
                ("NPM_CONFIG_PACKAGE_IMPORT_METHOD", None),
                ("npm_config_package_import_method", None),
            ]);
            assert_eq!(
                resolve_effective_package_import_method(&project, &empty_cfg, None).unwrap(),
                lpm_common::PackageImportMethod::Copy
            );
        }

        // `NPM_CONFIG_PACKAGE_IMPORT_METHOD=copy` cannot be weakened by repo
        // `.npmrc` or `lpm.toml` (`hardlink`).
        {
            let _env = ScopedEnv::update([
                ("NPM_CONFIG_USERCONFIG", None),
                (lpm_common::ENV_PACKAGE_IMPORT_METHOD, None),
                ("NPM_CONFIG_PACKAGE_IMPORT_METHOD", Some("copy".into())),
                ("npm_config_package_import_method", None),
            ]);
            assert_eq!(
                resolve_effective_package_import_method(&project, &empty_cfg, None).unwrap(),
                lpm_common::PackageImportMethod::Copy
            );
        }

        // Materialization tightening semantics: Hardlink -> Auto does not tighten,
        // while Hardlink/Auto -> Clone/Copy and Clone -> Copy do tighten.
        assert!(!package_import_method_tightened(
            Some(lpm_common::PackageImportMethod::Hardlink),
            lpm_common::PackageImportMethod::Auto,
        ));
        assert!(package_import_method_tightened(
            Some(lpm_common::PackageImportMethod::Auto),
            lpm_common::PackageImportMethod::Clone,
        ));
        assert!(package_import_method_tightened(
            Some(lpm_common::PackageImportMethod::Clone),
            lpm_common::PackageImportMethod::Copy,
        ));
    }

    #[test]
    fn configure_link_plan_tightening_preserves_build_artifacts_and_upgrades_in_place() {
        let tmp = tempfile::tempdir().unwrap();
        let lpm_home = tmp.path().join("home");
        std::fs::create_dir_all(&lpm_home).unwrap();
        let missing_policy = tmp.path().join("missing-policy.toml");
        let project = tmp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(
            project.join("package.json"),
            r#"{"name":"tighten-in-place","version":"1.0.0","dependencies":{"pkg":"1.0.0"}}"#,
        )
        .unwrap();

        let _env = ScopedEnv::update([
            ("LPM_HOME", Some(lpm_home.as_os_str().to_os_string())),
            (
                "LPM_SECURITY_POLICY_PATH",
                Some(missing_policy.as_os_str().to_os_string()),
            ),
            ("NPM_CONFIG_USERCONFIG", None),
            (lpm_common::ENV_PACKAGE_IMPORT_METHOD, None),
            ("NPM_CONFIG_PACKAGE_IMPORT_METHOD", None),
            ("npm_config_package_import_method", None),
        ]);

        // Build a minimal valid package tarball and extract it into the v2 store.
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            for (rel, body) in [
                (
                    "package/package.json",
                    br#"{"name":"pkg","version":"1.0.0"}"#.as_slice(),
                ),
                ("package/index.js", b"module.exports = 'v1';\n".as_slice()),
            ] {
                let mut header = tar::Header::new_gnu();
                header.set_size(body.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder.append_data(&mut header, rel, body).unwrap();
            }
            builder.finish().unwrap();
        }
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut gz, &tar_buf).unwrap();
        let tarball = gz.finish().unwrap();

        let store_auto = lpm_store::v2::Store::at(tmp.path().join("store"))
            .with_package_import_method(lpm_common::PackageImportMethod::Auto);
        let (obj_dir, pkg_sri, _) = store_auto
            .extract_object_from_bytes(&tarball, None)
            .unwrap();
        let make_target = || lpm_linker::v2::V2Target {
            instance_id: lpm_common::PackageInstanceId::derive(
                "pkg",
                "1.0.0",
                "registry",
                "pkg@1.0.0",
            ),
            target: std::sync::Arc::new(lpm_linker::LinkTarget {
                name: "pkg".to_string(),
                version: "1.0.0".to_string(),
                store_path: obj_dir.clone(),
                dependencies: Vec::new(),
                aliases: std::collections::HashMap::new(),
                is_direct: true,
                root_link_names: None,
                wrapper_id: None,
                materialization: lpm_linker::Materialization::CasBacked,
                peers: Vec::new(),
                patch_fingerprint: None,
            }),
            dependency_targets: std::collections::HashMap::new(),
            peer_targets: std::collections::HashMap::new(),
            source_sri: pkg_sri.clone(),
            runtime_abi: None,
            script_scope: None,
            project_scope: None,
            project_scope_writes_beside_only: false,
            verified_object_integrity: None,
            fresh_object: None,
            warm_object_hints: None,
        };

        // 1. Initial `Auto` install via production `configure_link_plan_for_project`.
        let raw_auto = lpm_linker::v2::link_v2_prepare(
            &project,
            vec![make_target()],
            &store_auto,
            LinkerMode::Linked,
        )
        .unwrap();
        let layout = ProjectLayout::for_project(raw_auto.linker_mode, &project).unwrap();
        let plan_auto =
            configure_link_plan_for_project(&project, layout, raw_auto, &store_auto, true).unwrap();
        assert_eq!(
            plan_auto.package_import_method,
            lpm_common::PackageImportMethod::Auto
        );
        let vstore_root = plan_auto.virtual_store_root.clone();
        let graph_key = plan_auto.graph_key_for(&make_target()).unwrap();
        lpm_linker::v2::link_packages_v2_with_plan(&project, plan_auto, &store_auto, None).unwrap();

        let final_dir = vstore_root.join(graph_key.dir_name());
        let pkg_dir = final_dir.join("node_modules/pkg");
        std::fs::write(pkg_dir.join(".lpm-built"), b"built\n").unwrap();
        std::fs::create_dir_all(pkg_dir.join("dist")).unwrap();
        std::fs::write(
            pkg_dir.join("dist/artifact.js"),
            b"export const built = 1;\n",
        )
        .unwrap();

        // Record the virtual-store generation id and `im:auto` in `.lpm/install-hash`
        // matching what a completed install writes so reuse trust is active.
        let gen_id = lpm_linker::v2::read_virtual_store_id(&vstore_root)
            .expect("virtual store generation id must exist after link");
        std::fs::create_dir_all(project.join(".lpm")).unwrap();
        std::fs::write(
            project.join(".lpm/install-hash"),
            format!("v8\nvs:v2:{gen_id}\nim:auto\n"),
        )
        .unwrap();

        #[cfg(unix)]
        let (final_dir_ino_before, store_index_ino) = {
            use std::os::unix::fs::MetadataExt as _;
            (
                std::fs::symlink_metadata(&final_dir).unwrap().ino(),
                std::fs::symlink_metadata(obj_dir.join("index.js"))
                    .unwrap()
                    .ino(),
            )
        };

        // 2. Tighten to `Copy` in `lpm.toml` and relink via production
        // `configure_link_plan_for_project`: must keep `trust_existing_local_store = true`
        // and upgrade files in place without swapping `final_dir` or wiping `.lpm-built`.
        std::fs::write(
            project.join("lpm.toml"),
            "package-import-method = \"copy\"\n",
        )
        .unwrap();
        let store_copy = lpm_store::v2::Store::at(tmp.path().join("store"))
            .with_package_import_method(lpm_common::PackageImportMethod::Copy);
        let raw_copy = lpm_linker::v2::link_v2_prepare(
            &project,
            vec![make_target()],
            &store_copy,
            LinkerMode::Linked,
        )
        .unwrap();
        let layout = ProjectLayout::for_project(raw_copy.linker_mode, &project).unwrap();
        let plan_copy =
            configure_link_plan_for_project(&project, layout, raw_copy, &store_copy, true).unwrap();
        assert_eq!(
            plan_copy.package_import_method,
            lpm_common::PackageImportMethod::Copy
        );
        assert!(plan_copy.import_method_tightened);
        assert!(
            plan_copy.trust_existing_local_store,
            "tightened non-force reinstall must preserve trust_existing_local_store for in-place upgrade"
        );
        lpm_linker::v2::link_packages_v2_with_plan(&project, plan_copy, &store_copy, None).unwrap();

        assert_eq!(
            std::fs::read_to_string(pkg_dir.join(".lpm-built")).unwrap(),
            "built\n",
            "in-place tightening must preserve .lpm-built"
        );
        assert_eq!(
            std::fs::read_to_string(pkg_dir.join("dist/artifact.js")).unwrap(),
            "export const built = 1;\n",
            "in-place tightening must preserve generated build outputs"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
            assert_eq!(
                std::fs::symlink_metadata(&final_dir).unwrap().ino(),
                final_dir_ino_before,
                "tightened Copy reinstall must upgrade in place without directory-swapping final_dir"
            );
            let live_meta = std::fs::symlink_metadata(pkg_dir.join("index.js")).unwrap();
            assert_eq!(live_meta.nlink(), 1);
            assert_ne!(live_meta.ino(), store_index_ino);
            assert_ne!(live_meta.permissions().mode() & 0o200, 0);
        }
    }

    #[test]
    fn react_native_and_expo_projects_auto_hoist_only_when_using_jest() {
        let _env = ScopedEnv::update([("LPM_LINKER", None)]);
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("app");
        std::fs::create_dir_all(&project).unwrap();

        for dep in ["react-native", "expo"] {
            // Without Jest, React Native and Expo projects stay in linked mode.
            let mut no_jest_pkg = PackageJson::default();
            no_jest_pkg
                .dependencies
                .insert(dep.to_string(), "1.0.0".to_string());
            no_jest_pkg
                .scripts
                .insert("test".to_string(), "vitest run".to_string());
            let (mode, source) = resolve_effective_linker_with_source_and_workspace(
                None,
                &no_jest_pkg,
                &empty_cfg(),
                false,
            )
            .unwrap();
            assert_eq!(mode, LinkerMode::Linked);
            assert_eq!(source, LinkerModeSource::Default);

            let (ws_mode, ws_source) = resolve_effective_linker_with_source_and_workspace(
                None,
                &no_jest_pkg,
                &empty_cfg(),
                true,
            )
            .unwrap();
            assert_eq!(ws_mode, LinkerMode::Linked);
            assert_eq!(ws_source, LinkerModeSource::WorkspaceAutoDetected);

            // Substring matches and non-executed `jest.js` arguments (e.g. linting
            // a helper file named `jest.js` or passing `--env jest`) do not trigger
            // Jest detection.
            for script in [
                "digest && majestic",
                "eslint scripts/jest.js",
                "prettier --check \"config/jest.js\"",
                "node scripts/lint.js scripts/jest.js",
                "eslint --env jest",
                "yarn bin jest",
                "eslint $(yarn bin jest)",
                "eslint `yarn bin jest`",
                "bun --filter jest lint",
                "concurrently -n jest,lint \"eslint scripts/jest.js\" \"tsc --noEmit\"",
                "cross-env-shell NODE_ENV=test \"eslint scripts/jest.js\"",
            ] {
                let mut non_jest_script_pkg = no_jest_pkg.clone();
                non_jest_script_pkg
                    .scripts
                    .insert("lint".to_string(), script.to_string());
                assert!(
                    !package_uses_jest(&non_jest_script_pkg),
                    "script `{script}` must not trigger jest detection"
                );
                let (non_jest_mode, non_jest_source) =
                    resolve_effective_linker_with_source_and_workspace(
                        None,
                        &non_jest_script_pkg,
                        &empty_cfg(),
                        true,
                    )
                    .unwrap();
                assert_eq!(
                    non_jest_mode,
                    LinkerMode::Linked,
                    "script `{script}` must not auto-hoist an Expo/RN project"
                );
                assert_eq!(non_jest_source, LinkerModeSource::WorkspaceAutoDetected);
            }

            // Direct Jest or preset dependencies auto-switch to hoisted mode.
            for jest_dep in ["jest", "jest-expo", "@react-native/jest-preset"] {
                let mut jest_pkg = PackageJson::default();
                jest_pkg
                    .dependencies
                    .insert(dep.to_string(), "1.0.0".to_string());
                jest_pkg
                    .dev_dependencies
                    .insert(jest_dep.to_string(), "29.0.0".to_string());
                let (mode, source) = resolve_effective_linker_with_source_and_workspace(
                    None,
                    &jest_pkg,
                    &empty_cfg(),
                    false,
                )
                .unwrap();
                assert_eq!(mode, LinkerMode::Hoisted);
                assert_eq!(source, LinkerModeSource::ReactNativeAutoDetected);

                let (ws_mode, ws_source) = resolve_effective_linker_with_source_and_workspace(
                    None,
                    &jest_pkg,
                    &empty_cfg(),
                    true,
                )
                .unwrap();
                assert_eq!(ws_mode, LinkerMode::Hoisted);
                assert_eq!(ws_source, LinkerModeSource::ReactNativeAutoDetected);
            }

            // A script invoking `jest`, `jest.js`, Windows paths, or wrapper/runner
            // forms also triggers hoisted auto-detection.
            for script in [
                "NODE_ENV=test jest --watchAll=false",
                "NODE_OPTIONS='--experimental-vm-modules' jest --ci",
                "./node_modules/.bin/jest --watchAll=false",
                "./node_modules/jest/bin/jest.js --ci",
                "node ./node_modules/jest/bin/jest.js --ci",
                "node --experimental-vm-modules ./node_modules/jest/bin/jest.js --ci",
                r".\node_modules\.bin\jest.cmd --ci",
                r"node_modules\.bin\jest",
                r#"node ".\node_modules\jest\bin\jest.js" --ci"#,
                "npx jest --watchAll=false",
                "npx jest@29 --watchAll=false",
                "npx -w app jest --ci",
                "lpx jest --ci",
                "lpm exec jest -- --ci",
                "lpm -r exec jest --ci",
                "lpm exec --env staging jest",
                "lpm run --filter-prod app jest",
                "npm exec -w app jest --ci",
                "pnpm --filter app exec jest",
                "pnpm -r jest --ci",
                "pnpm -w jest",
                "pnpm -r exec cross-env NODE_ENV=test jest --ci",
                "pnpm -r exec node ./node_modules/jest/bin/jest.js",
                "pnpm -w exec node node_modules/jest/bin/jest.js --ci",
                "pnpm --parallel -r exec npx jest",
                "pnpm -c exec node node_modules/jest/bin/jest.js",
                "bun jest",
                "bun --bun jest",
                "bun --filter app jest",
                "yarn run jest",
                "yarn workspace app jest",
                "yarn node --experimental-vm-modules $(yarn bin jest)",
                "yarn node --experimental-vm-modules \"$(yarn bin jest)\"",
                "yarn node --experimental-vm-modules `yarn bin jest`",
                "$(yarn bin jest) --ci",
                "$(echo \"(\") && jest",
                "echo `jest --listTests`",
                "echo $(jest --listTests)",
                r#"echo $(printf \"hello\") && jest"#,
                "env -u FOO jest --ci",
                "dotenv -e .env -- jest --ci",
                "env-cmd -f .env jest --ci",
                "cross-env-shell NODE_ENV=test \"jest --ci\"",
                "cross-env-shell NODE_ENV=test jest --ci",
                "nyc jest",
                "c8 jest",
                "time jest",
                "concurrently \"jest --watch\" \"tsc --watch\"",
            ] {
                let mut script_jest_pkg = PackageJson::default();
                script_jest_pkg
                    .dependencies
                    .insert(dep.to_string(), "1.0.0".to_string());
                script_jest_pkg
                    .scripts
                    .insert("test".to_string(), script.to_string());
                let (mode, source) = resolve_effective_linker_with_source_and_workspace(
                    None,
                    &script_jest_pkg,
                    &empty_cfg(),
                    true,
                )
                .unwrap();
                assert_eq!(
                    mode,
                    LinkerMode::Hoisted,
                    "script `{script}` must detect jest"
                );
                assert_eq!(source, LinkerModeSource::ReactNativeAutoDetected);
            }

            // A top-level `"jest"` configuration object in package.json also triggers hoisted auto-detection.
            let jest_config_pkg: PackageJson = serde_json::from_str(&format!(
                r#"{{"dependencies":{{"{dep}":"1.0.0"}},"jest":{{"preset":"jest-expo"}}}}"#
            ))
            .unwrap();
            assert!(package_uses_jest(&jest_config_pkg));
            assert!(package_auto_hoists_for_react_native(&jest_config_pkg, None));
            let (cfg_mode, cfg_source) = resolve_effective_linker_with_source_and_workspace(
                None,
                &jest_config_pkg,
                &empty_cfg(),
                true,
            )
            .unwrap();
            assert_eq!(cfg_mode, LinkerMode::Hoisted);
            assert_eq!(cfg_source, LinkerModeSource::ReactNativeAutoDetected);

            // Workspace-root Jest dependency applies to RN/Expo members.
            let mut ws_root_with_jest = PackageJson::default();
            ws_root_with_jest
                .dev_dependencies
                .insert("jest".to_string(), "29.0.0".to_string());
            let (inherited_mode, inherited_source) =
                resolve_effective_linker_with_source_and_workspace_root(
                    None,
                    &no_jest_pkg,
                    Some(&ws_root_with_jest),
                    &empty_cfg(),
                    true,
                )
                .unwrap();
            assert_eq!(inherited_mode, LinkerMode::Hoisted);
            assert_eq!(inherited_source, LinkerModeSource::ReactNativeAutoDetected);

            // Explicit CLI or package.json configuration overrides the default.
            let mut jest_pkg = PackageJson::default();
            jest_pkg
                .dependencies
                .insert(dep.to_string(), "1.0.0".to_string());
            jest_pkg
                .dev_dependencies
                .insert("jest".to_string(), "29.0.0".to_string());
            let (cli_mode, cli_source) = resolve_effective_linker_with_source_and_workspace(
                Some(LinkerMode::Linked),
                &jest_pkg,
                &empty_cfg(),
                false,
            )
            .unwrap();
            assert_eq!(cli_mode, LinkerMode::Linked);
            assert_eq!(cli_source, LinkerModeSource::CliFlag);

            let explicit_pkg: PackageJson = serde_json::from_str(&format!(
                r#"{{"dependencies":{{"{dep}":"1.0.0"}},"devDependencies":{{"jest":"29.0.0"}},"lpm":{{"linker":"isolated"}}}}"#
            ))
            .unwrap();
            let (pkg_mode, pkg_source) = resolve_effective_linker_with_source_and_workspace(
                None,
                &explicit_pkg,
                &empty_cfg(),
                false,
            )
            .unwrap();
            assert_eq!(pkg_mode, LinkerMode::Isolated);
            assert_eq!(pkg_source, LinkerModeSource::PackageJson);
        }

        // When both expo and react-native are present, expo takes precedence
        // and selects the Expo Jest transformIgnorePatterns allowlist.
        let mut expo_rn_pkg = PackageJson::default();
        expo_rn_pkg
            .dependencies
            .insert("react-native".to_string(), "0.79.0".to_string());
        expo_rn_pkg
            .dependencies
            .insert("expo".to_string(), "53.0.0".to_string());
        assert_eq!(
            package_depends_on_react_native_or_expo(&expo_rn_pkg),
            Some("expo")
        );
        assert_eq!(
            jest_transform_ignore_patterns_for_framework("expo"),
            EXPO_JEST_TRANSFORM_IGNORE_PATTERNS
        );
        assert_eq!(
            jest_transform_ignore_patterns_for_framework("react-native"),
            REACT_NATIVE_JEST_TRANSFORM_IGNORE_PATTERNS
        );
    }

    #[test]
    fn virtual_store_precedence_cli_beats_manifest_workspace_and_global_config() {
        let value: toml::Value = toml::from_str("virtual-store = \"global\"\n").unwrap();
        let global = GlobalConfig::from_value(value).unwrap();

        // Global config applies when no higher surface is set.
        let (mode, src) = resolve_effective_virtual_store_with_source_and_workspace_root(
            LinkerMode::Linked,
            None,
            None,
            None,
            &global,
        )
        .unwrap();
        assert_eq!(mode, VirtualStoreMode::Global);
        assert_eq!(src, VirtualStoreModeSource::GlobalConfig);

        // Workspace root manifest beats global config.
        let (mode, src) = resolve_effective_virtual_store_with_source_and_workspace_root(
            LinkerMode::Linked,
            None,
            None,
            Some("local"),
            &global,
        )
        .unwrap();
        assert_eq!(mode, VirtualStoreMode::Local);
        assert_eq!(src, VirtualStoreModeSource::WorkspacePackageJson);

        // Project package.json beats workspace root manifest.
        let (mode, src) = resolve_effective_virtual_store_with_source_and_workspace_root(
            LinkerMode::Isolated,
            None,
            Some("global"),
            Some("local"),
            &global,
        )
        .unwrap();
        assert_eq!(mode, VirtualStoreMode::Global);
        assert_eq!(src, VirtualStoreModeSource::PackageJson);

        // CLI flag beats package.json.
        let (mode, src) = resolve_effective_virtual_store_with_source_and_workspace_root(
            LinkerMode::Isolated,
            Some(VirtualStoreMode::Local),
            Some("global"),
            Some("global"),
            &global,
        )
        .unwrap();
        assert_eq!(mode, VirtualStoreMode::Local);
        assert_eq!(src, VirtualStoreModeSource::CliFlag);

        // Hoisted mode gracefully ignores global config and workspace root setting.
        let (mode, src) = resolve_effective_virtual_store_with_source_and_workspace_root(
            LinkerMode::Hoisted,
            None,
            None,
            Some("global"),
            &global,
        )
        .unwrap();
        assert_eq!(mode, VirtualStoreMode::Local);
        assert_eq!(src, VirtualStoreModeSource::HoistedIgnored);

        // Invalid value in package.json fails loudly.
        let err = resolve_effective_virtual_store_with_source_and_workspace_root(
            LinkerMode::Linked,
            None,
            Some("shared"),
            None,
            &empty_cfg(),
        )
        .unwrap_err();
        assert!(err.contains("lpm.virtualStore"), "{err}");
    }

    #[test]
    fn virtual_store_combination_fails_closed_for_explicit_hoisted_and_global_only() {
        // Explicit CLI --linker=hoisted + --virtual-store=global fails closed.
        let err = validate_linker_virtual_store_combination(
            LinkerMode::Hoisted,
            Some(VirtualStoreMode::Global),
            DeclaredLayout::default(),
        )
        .unwrap_err();
        assert!(err.contains("--virtual-store=global"), "{err}");

        // Explicit --virtual-store=local with hoisted is allowed.
        assert!(
            validate_linker_virtual_store_combination(
                LinkerMode::Hoisted,
                Some(VirtualStoreMode::Local),
                DeclaredLayout::default(),
            )
            .is_ok()
        );

        // Same package.json declaring both hoisted and global fails closed.
        let bad_pkg: PackageJson = serde_json::from_str(
            r#"{"name":"app","lpm":{"linker":"hoisted","virtualStore":"global"}}"#,
        )
        .unwrap();
        let err = validate_linker_virtual_store_combination(
            LinkerMode::Hoisted,
            None,
            DeclaredLayout::of(Some(&bad_pkg)),
        )
        .unwrap_err();
        assert!(err.contains("lpm.virtualStore"), "{err}");

        // Hoisted project without manifest virtualStore passes even when global config sets global.
        let hoisted_pkg: PackageJson =
            serde_json::from_str(r#"{"name":"app","lpm":{"linker":"hoisted"}}"#).unwrap();
        assert!(
            validate_linker_virtual_store_combination(
                LinkerMode::Hoisted,
                None,
                DeclaredLayout::of(Some(&hoisted_pkg)),
            )
            .is_ok()
        );
    }

    #[test]
    fn layout_takes_what_a_project_does_not_declare_from_its_workspace_root() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let member = root.join("packages/app");
        std::fs::create_dir_all(&member).unwrap();
        let layout = |linker, root_lpm: &str, member_lpm: &str| {
            std::fs::write(
                root.join("package.json"),
                format!(r#"{{"name":"ws","workspaces":["packages/*"],"lpm":{root_lpm}}}"#),
            )
            .unwrap();
            std::fs::write(
                member.join("package.json"),
                format!(r#"{{"name":"app","lpm":{member_lpm}}}"#),
            )
            .unwrap();
            ProjectLayout::for_project(linker, &member)
                .map(|layout| (layout.strict_hoist, layout.is_global()))
        };
        use LinkerMode::{Hoisted, Isolated, Linked};
        let global_strict = r#"{"strictHoist":true,"virtualStore":"global"}"#;
        for (linker, root_lpm, member_lpm, expected) in [
            (Linked, "{}", "{}", (false, false)),
            (Linked, global_strict, "{}", (true, true)),
            (
                Linked,
                global_strict,
                r#"{"strictHoist":false}"#,
                (false, true),
            ),
            (
                Linked,
                global_strict,
                r#"{"virtualStore":"local"}"#,
                (true, false),
            ),
            (Isolated, r#"{"virtualStore":"global"}"#, "{}", (true, true)),
            (Hoisted, global_strict, "{}", (false, false)),
            // Only an install refuses these.
            (
                Isolated,
                "{}",
                r#"{"linker":"isolated","strictHoist":false}"#,
                (true, false),
            ),
            (
                Hoisted,
                "{}",
                r#"{"linker":"hoisted","virtualStore":"global"}"#,
                (false, false),
            ),
        ] {
            assert_eq!(
                layout(linker, root_lpm, member_lpm),
                Ok(expected),
                "{linker:?} {root_lpm} {member_lpm}"
            );
        }
        for linker in [Linked, Hoisted] {
            assert!(layout(linker, r#"{"virtualStore":"globl"}"#, "{}").is_err());
        }
        assert!(
            layout(
                Linked,
                r#"{"virtualStore":"globl"}"#,
                r#"{"virtualStore":"local"}"#
            )
            .is_ok()
        );
    }

    #[test]
    fn settings_that_contradict_each_other_are_invalid_under_their_linker_only() {
        let strict = DeclaredLayout {
            linker: Some("isolated"),
            strict_hoist: Some(false),
            virtual_store: None,
        };
        let global = DeclaredLayout {
            linker: Some("hoisted"),
            strict_hoist: None,
            virtual_store: Some("global"),
        };
        assert!(strict.validate(LinkerMode::Isolated).is_err());
        assert!(strict.validate(LinkerMode::Linked).is_ok());
        assert!(global.validate(LinkerMode::Hoisted).is_err());
        assert!(global.validate(LinkerMode::Linked).is_ok());
    }
}
