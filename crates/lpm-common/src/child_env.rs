//! Inherited environment that LPM removes before spawning a child process.

use std::ffi::OsStr;
use std::process::Command;

/// Controls which inherited environment variables LPM removes before spawning
/// a child process.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ChildEnvPolicy {
    /// Default for user-authored project commands (`lpm run`, `lpm exec`,
    /// `lpm test`, `lpm dev`): pass application variables and caller
    /// `NODE_OPTIONS` through, stripping only LPM/npm/cloud/CI-OIDC publish
    /// tokens, dynamic-loader preload hooks, and internal LPM markers.
    #[default]
    ProjectCommand,
    /// Strict scrub (`--scrub-env`, `lpm dlx`, dependency lifecycle scripts,
    /// and internal tool probes): strip all credential-shaped suffixes
    /// (`*_SECRET`, `*_KEY`, `*_TOKEN`, etc.) and every runtime hook.
    StrictScrub,
}

/// Inherited-env names that MUST be stripped from any `lpm run` /
/// `lpm exec` child before spawn.
///
/// The script runner spawns a platform shell without clearing the inherited
/// process environment, so credentials and runtime-injection hooks must be
/// removed explicitly before project env values are added.
///
/// We can't `env_clear` outright — legitimate scripts depend on
/// `HOME`, `USER`, `LANG`, `PATH`, etc. Instead each entry is removed
/// explicitly.
///
/// Credential carriers and runtime hooks are listed by name;
/// suffix-shaped patterns (`*_SECRET`, `*_TOKEN`, etc.) get
/// stripped programmatically under [`ChildEnvPolicy::StrictScrub`] via
/// `STRIPPED_INHERITED_ENV_SUFFIXES`.
const STRIPPED_INHERITED_CREDENTIALS: &[&str] = &[
    "LPM_TOKEN",
    "LPM_REGISTRY_TOKEN",
    "LPM_OIDC_TOKEN",
    "LPM_OIDC_READ_TOKEN",
    "LPM_GITLAB_OIDC_TOKEN",
    "LPM_REMOTE_CACHE_TOKEN",
    "LPM_REMOTE_CACHE_SIGNATURE_KEY",
    "LPM_KEY_PASSPHRASE",
    "NPM_TOKEN",
    "NPM_AUTH_TOKEN",
    "NPM_PASSWORD",
    "NPM_ID_TOKEN",
    "NODE_AUTH_TOKEN",
    "YARN_NPM_AUTH_TOKEN",
    "SIGSTORE_ID_TOKEN",
    "JSR_TOKEN",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITLAB_TOKEN",
    "CI_JOB_TOKEN",
    "CI_JOB_JWT_V2",
    "CI_REGISTRY_PASSWORD",
    "CI_DEPLOY_PASSWORD",
    "BITBUCKET_TOKEN",
    "BITBUCKET_STEP_OIDC_TOKEN",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AZURE_CLIENT_SECRET",
    "GOOGLE_OAUTH_ACCESS_TOKEN",
    "SOCKET_CLI_API_TOKEN",
    "SOCKET_SECURITY_API_TOKEN",
    "ACTIONS_RUNTIME_TOKEN",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
    // Useless without the request token stripped beside it, and named like a
    // secret, so a task that saw it would keep its outputs from the remote
    // cache in every OIDC job.
    "ACTIONS_ID_TOKEN_REQUEST_URL",
    "TURBO_TOKEN",
    "VERCEL_TOKEN",
    "VERCEL_ARTIFACTS_TOKEN",
    "VERCEL_OIDC_TOKEN",
    // Names the file holding a Vercel OIDC token, which LPM exchanges as
    // VERCEL_OIDC_TOKEN.
    "VERCEL_OIDC_TOKEN_FILE",
];

const PROJECT_COMMAND_LOADER_HOOKS: &[&str] = &["LD_PRELOAD", "LD_AUDIT", "DYLD_INSERT_LIBRARIES"];

pub const LPM_PM_SWITCHED_ENV: &str = "LPM_PM_SWITCHED";

pub const LPM_SESSION_LOG_FILE_ENV: &str = "LPM_SESSION_LOG_FILE";

/// Internal marker recording the exact hidden fallback `NODE_PATH` entries
/// injected by an outer LPM invocation so nested LPM processes strip them
/// before applying their own policy while preserving user `NODE_PATH` entries.
pub const LPM_INTERNAL_INJECTED_NODE_PATH_ENV: &str = "LPM_INTERNAL_INJECTED_NODE_PATH";

/// File name of the preload that lets global-store packages `import` packages
/// they don't declare. Nested LPM processes drop an inherited one and decide
/// again for their own project.
pub const LPM_ESM_FALLBACK_FILENAME: &str = "lpm-esm-fallback.cjs";

const STRIPPED_INHERITED_INTERNAL_MARKERS: &[&str] = &[
    "LPM_INTERNAL_NESTED_PM_TRANSLATED",
    LPM_PM_SWITCHED_ENV,
    LPM_SESSION_LOG_FILE_ENV,
];

const STRIPPED_INHERITED_ENV_SUFFIXES: &[&str] = &[
    "_SECRET",
    "_PASSWORD",
    "_KEY",
    "_PRIVATE_KEY",
    "_KEY_ID",
    "_TOKEN",
];

const STRIPPED_INHERITED_ENV_PREFIXES: &[&str] = &["LPM_TS_RUNTIME_"];

fn is_internal_stripped_key(upper: &[u8]) -> bool {
    STRIPPED_INHERITED_INTERNAL_MARKERS
        .iter()
        .any(|pattern| upper == pattern.as_bytes())
        || STRIPPED_INHERITED_ENV_PREFIXES
            .iter()
            .any(|prefix| upper.starts_with(prefix.as_bytes()))
}

/// Whether LPM removes the inherited variable `name` under [`ChildEnvPolicy::StrictScrub`].
pub fn inherited_env_is_stripped(name: &str) -> bool {
    inherited_env_key_is_stripped(OsStr::new(name))
}

/// Whether LPM removes the inherited variable `name` under `policy`.
pub fn inherited_env_is_stripped_with_policy(name: &str, policy: ChildEnvPolicy) -> bool {
    inherited_env_key_is_stripped_with_policy(OsStr::new(name), policy)
}

/// [`inherited_env_is_stripped`] for a key that may not be valid UTF-8. The
/// match runs on the key's bytes, so such a key is still stripped when it
/// ends in a credential suffix.
pub fn inherited_env_key_is_stripped(name: &OsStr) -> bool {
    inherited_env_key_is_stripped_with_policy(name, ChildEnvPolicy::StrictScrub)
}

/// [`inherited_env_is_stripped_with_policy`] for a key that may not be valid UTF-8.
pub fn inherited_env_key_is_stripped_with_policy(name: &OsStr, policy: ChildEnvPolicy) -> bool {
    let upper = name.as_encoded_bytes().to_ascii_uppercase();
    if is_internal_stripped_key(&upper) {
        return true;
    }
    match policy {
        ChildEnvPolicy::ProjectCommand => STRIPPED_INHERITED_CREDENTIALS
            .iter()
            .chain(PROJECT_COMMAND_LOADER_HOOKS)
            .any(|pattern| upper == pattern.as_bytes()),
        ChildEnvPolicy::StrictScrub => {
            STRIPPED_INHERITED_CREDENTIALS
                .iter()
                .chain(lpm_env::INHERITED_RUNTIME_HOOKS)
                .any(|pattern| upper == pattern.as_bytes())
                || STRIPPED_INHERITED_ENV_SUFFIXES
                    .iter()
                    .any(|suffix| upper.ends_with(suffix.as_bytes()))
        }
    }
}

/// Sorted, deduplicated names of inherited environment variables currently set
/// in this process that `policy` strips, excluding internal LPM markers.
/// Values are never returned.
pub fn stripped_inherited_env_names_for_policy(policy: ChildEnvPolicy) -> Vec<String> {
    let mut names = Vec::new();
    for (key, _value) in std::env::vars_os() {
        let upper = key.as_encoded_bytes().to_ascii_uppercase();
        if is_internal_stripped_key(&upper) {
            continue;
        }
        if inherited_env_key_is_stripped_with_policy(&key, policy) {
            names.push(key.to_string_lossy().into_owned());
        }
    }
    names.sort_unstable();
    names.dedup();
    names
}

/// Strip the inherited credentials of [`strip_inherited_env_hooks`] from
/// `cmd`, and none of its runtime hooks: for a tool from the user's own
/// environment, which may need a library path to start, run on a project.
pub fn strip_inherited_credentials(cmd: &mut Command) {
    for &name in STRIPPED_INHERITED_CREDENTIALS
        .iter()
        .chain(STRIPPED_INHERITED_INTERNAL_MARKERS)
    {
        cmd.env_remove(name);
    }
    for (key, _value) in std::env::vars_os() {
        let upper = key.as_encoded_bytes().to_ascii_uppercase();
        if STRIPPED_INHERITED_CREDENTIALS
            .iter()
            .chain(STRIPPED_INHERITED_INTERNAL_MARKERS)
            .any(|name| upper == name.as_bytes())
            || STRIPPED_INHERITED_ENV_SUFFIXES
                .iter()
                .any(|suffix| upper.ends_with(suffix.as_bytes()))
        {
            cmd.env_remove(&key);
        }
    }
}

/// Result of selectively removing LPM's own TypeScript runtime preload tokens
/// from an inherited `NODE_OPTIONS` value while preserving user-specified flags.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SanitizedNodeOptions {
    /// No LPM TS runtime loader token was present; preserve `NODE_OPTIONS` as-is.
    Unchanged,
    /// Only LPM's TS runtime loader tokens were present; remove `NODE_OPTIONS`.
    Remove,
    /// LPM's loader tokens were stripped and the remaining user flags are kept.
    Replace(String),
}

fn node_options_file_name(spec: &str) -> &str {
    let trimmed = spec.trim_matches(['"', '\'']);
    trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed)
}

fn token_is_lpm_esm_fallback_require_eq(unquoted: &str) -> bool {
    unquoted.strip_prefix("--require=").is_some_and(|spec| {
        node_options_file_name(spec).eq_ignore_ascii_case(LPM_ESM_FALLBACK_FILENAME)
    })
}

fn is_lpm_ts_runtime_loader_path(spec: &str) -> bool {
    let file_name = node_options_file_name(spec);
    file_name.eq_ignore_ascii_case("lpm-ts-runtime-loader.cjs")
        || file_name.eq_ignore_ascii_case("lpm_ts_runtime_loader.cjs")
}

/// One whitespace-delimited token parsed from `NODE_OPTIONS`, preserving both
/// its original raw slice (including quotes) and its unquoted value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeOptionsToken<'a> {
    pub raw: &'a str,
    pub unquoted: String,
}

/// Tokenize a `NODE_OPTIONS` string according to Node's double-quoted token
/// syntax so callers can inspect or remove specific flags while keeping all
/// remaining user tokens (including quoted multi-space paths) verbatim.
pub fn tokenize_node_options(input: &str) -> Vec<NodeOptionsToken<'_>> {
    let mut tokens = Vec::new();
    let mut chars = input.char_indices().peekable();
    while let Some(&(idx, ch)) = chars.peek() {
        if ch.is_ascii_whitespace() {
            chars.next();
            continue;
        }
        let start = idx;
        let mut end = idx;
        let mut in_quote = false;
        let mut unquoted = String::new();
        while let Some(&(i, c)) = chars.peek() {
            if !in_quote && c.is_ascii_whitespace() {
                break;
            }
            chars.next();
            end = i + c.len_utf8();
            if in_quote {
                if c == '\\' {
                    if let Some(&(next_i, next_c)) = chars.peek() {
                        chars.next();
                        end = next_i + next_c.len_utf8();
                        unquoted.push(next_c);
                    } else {
                        unquoted.push(c);
                    }
                } else if c == '"' {
                    in_quote = false;
                } else {
                    unquoted.push(c);
                }
            } else if c == '"' {
                in_quote = true;
            } else {
                unquoted.push(c);
            }
        }
        tokens.push(NodeOptionsToken {
            raw: &input[start..end],
            unquoted,
        });
    }
    tokens
}

fn token_is_lpm_loader_require_eq(unquoted: &str) -> bool {
    if let Some(spec) = unquoted
        .strip_prefix("--require=")
        .or_else(|| unquoted.strip_prefix("-r="))
    {
        return is_lpm_ts_runtime_loader_path(spec);
    }
    false
}

/// Remove only LPM's own `--require=<...lpm-esm-fallback.cjs>` and
/// `--require=<...lpm-ts-runtime-loader.cjs>` (and the latter's immediately preceding companion `--disable-warning=ExperimentalWarning`, if
/// present) from an inherited `NODE_OPTIONS` value so nested child spawns do
/// not fail without LPM's stripped `LPM_TS_RUNTIME_*` vars while keeping all
/// user-specified `NODE_OPTIONS` flags intact.
pub fn sanitize_inherited_node_options(raw: &OsStr) -> SanitizedNodeOptions {
    let Some(text) = raw.to_str() else {
        let lossy = raw.to_string_lossy().to_ascii_lowercase();
        if lossy.contains("lpm-ts-runtime-loader.cjs")
            || lossy.contains("lpm_ts_runtime_loader.cjs")
            || lossy.contains(LPM_ESM_FALLBACK_FILENAME)
        {
            return SanitizedNodeOptions::Remove;
        }
        return SanitizedNodeOptions::Unchanged;
    };
    let tokens = tokenize_node_options(text);
    if tokens.is_empty() {
        return SanitizedNodeOptions::Unchanged;
    }

    let mut remove = vec![false; tokens.len()];
    let mut removed_any = false;
    let mut i = 0;
    while i < tokens.len() {
        if token_is_lpm_esm_fallback_require_eq(&tokens[i].unquoted) {
            removed_any = true;
            remove[i] = true;
            i += 1;
            continue;
        }
        let loader_span_end = if token_is_lpm_loader_require_eq(&tokens[i].unquoted) {
            Some(i + 1)
        } else if matches!(tokens[i].unquoted.as_str(), "--require" | "-r")
            && i + 1 < tokens.len()
            && is_lpm_ts_runtime_loader_path(&tokens[i + 1].unquoted)
        {
            Some(i + 2)
        } else {
            None
        };

        if let Some(span_end) = loader_span_end {
            removed_any = true;
            for flag in &mut remove[i..span_end] {
                *flag = true;
            }
            if i >= 1
                && !remove[i - 1]
                && tokens[i - 1].unquoted == "--disable-warning=ExperimentalWarning"
            {
                remove[i - 1] = true;
            } else if i >= 2
                && !remove[i - 2]
                && !remove[i - 1]
                && tokens[i - 2].unquoted == "--disable-warning"
                && tokens[i - 1].unquoted == "ExperimentalWarning"
            {
                remove[i - 2] = true;
                remove[i - 1] = true;
            }
            i = span_end;
        } else {
            i += 1;
        }
    }

    if !removed_any {
        return SanitizedNodeOptions::Unchanged;
    }

    let kept: Vec<&str> = tokens
        .iter()
        .zip(remove.iter())
        .filter_map(|(token, &is_removed)| (!is_removed).then_some(token.raw))
        .collect();
    if kept.is_empty() {
        SanitizedNodeOptions::Remove
    } else {
        SanitizedNodeOptions::Replace(kept.join(" "))
    }
}

/// Strip inherited env vars from `cmd` according to `policy` before spawn.
pub fn strip_inherited_env_with_policy(cmd: &mut Command, policy: ChildEnvPolicy) {
    let exact_hooks = match policy {
        ChildEnvPolicy::ProjectCommand => PROJECT_COMMAND_LOADER_HOOKS,
        ChildEnvPolicy::StrictScrub => lpm_env::INHERITED_RUNTIME_HOOKS,
    };
    for &pattern in STRIPPED_INHERITED_CREDENTIALS
        .iter()
        .chain(STRIPPED_INHERITED_INTERNAL_MARKERS)
        .chain(exact_hooks)
    {
        cmd.env_remove(pattern);
    }
    for (key, value) in std::env::vars_os() {
        if inherited_env_key_is_stripped_with_policy(&key, policy) {
            cmd.env_remove(&key);
        } else if policy == ChildEnvPolicy::ProjectCommand
            && key.as_encoded_bytes().eq_ignore_ascii_case(b"NODE_OPTIONS")
        {
            match sanitize_inherited_node_options(&value) {
                SanitizedNodeOptions::Unchanged => {}
                SanitizedNodeOptions::Remove => {
                    cmd.env_remove(&key);
                }
                SanitizedNodeOptions::Replace(cleaned) => {
                    cmd.env(&key, cleaned);
                }
            }
        }
    }
}

/// Strip credential + runtime-hijack inherited env vars from `cmd`
/// before spawn (strict mode). Must run before any `command.envs(...)` that adds
/// project-resolved `.env` values, so a project that legitimately
/// overrides one of these names via its `.env` file (rare) still
/// takes effect.
///
/// Whitelisted: explicit project `envs` map values flowing through
/// `ShellCommand.envs`, since those are project-controlled and
/// already gated by the project's `.env` policy.
pub fn strip_inherited_env_hooks(cmd: &mut Command) {
    strip_inherited_env_with_policy(cmd, ChildEnvPolicy::StrictScrub);
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    const CHILD: &str = "LPM_TEST_CHILD_ENV_NON_UTF8";

    /// Re-runs `test` in a child process whose environment holds a non-UTF-8
    /// key and a non-UTF-8 value. Returns true in the parent.
    fn rerun_in_non_utf8_environment(test: &str) -> bool {
        if std::env::var_os(CHILD).is_some() {
            return false;
        }
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--nocapture"])
            .env(CHILD, "1")
            .env(OsStr::from_bytes(b"LPM_TEST_\xff_TOKEN"), "secret")
            .env("LPM_TEST_PLAIN", OsStr::from_bytes(b"value-\xff"))
            .output()
            .unwrap();
        assert!(
            output.status.success()
                && String::from_utf8_lossy(&output.stdout).contains("1 passed;"),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        true
    }

    #[test]
    fn scrub_handles_non_utf8_environment_entries() {
        if rerun_in_non_utf8_environment(
            "child_env::tests::scrub_handles_non_utf8_environment_entries",
        ) {
            return;
        }
        let mut command = Command::new("/usr/bin/env");
        strip_inherited_env_hooks(&mut command);

        let listed = command.output().unwrap().stdout;
        let lines: Vec<&[u8]> = listed.split(|&byte| byte == b'\n').collect();

        assert!(
            !lines
                .iter()
                .any(|line| line.starts_with(b"LPM_TEST_\xff_TOKEN="))
        );
        assert!(lines.contains(&b"LPM_TEST_PLAIN=value-\xff".as_slice()));
    }

    #[test]
    fn project_command_preserves_node_options_with_ts_trace_and_strips_only_lpm_loader_tokens() {
        const SUB_CHILD: &str = "LPM_TEST_SELECTIVE_NODE_OPTIONS_CHILD";
        let mode = std::env::var(SUB_CHILD).ok();
        match mode.as_deref() {
            None => {
                for (case, node_opts, expected) in [
                    (
                        "trace_only",
                        "--max-old-space-size=1234",
                        "NODE_OPTIONS=--max-old-space-size=1234",
                    ),
                    (
                        "mixed_loader",
                        r#"--max-old-space-size=1234 --disable-warning=ExperimentalWarning --require="/cache/exec-ts-runtime/v4/lpm-ts-runtime-loader.cjs" --trace-warnings"#,
                        "NODE_OPTIONS=--max-old-space-size=1234 --trace-warnings",
                    ),
                    (
                        "loader_only",
                        r#"--disable-warning=ExperimentalWarning --require="/cache/exec-ts-runtime/v4/lpm-ts-runtime-loader.cjs""#,
                        "",
                    ),
                ] {
                    let output = Command::new(std::env::current_exe().unwrap())
                        .args([
                            "--exact",
                            "child_env::tests::project_command_preserves_node_options_with_ts_trace_and_strips_only_lpm_loader_tokens",
                            "--nocapture",
                        ])
                        .env(SUB_CHILD, case)
                        .env("LPM_TS_RUNTIME_TRACE", "1")
                        .env("NODE_OPTIONS", node_opts)
                        .output()
                        .unwrap();
                    assert!(
                        output.status.success()
                            && String::from_utf8_lossy(&output.stdout).contains("1 passed;"),
                        "case={case} expected={expected}\nstdout: {}\nstderr: {}",
                        String::from_utf8_lossy(&output.stdout),
                        String::from_utf8_lossy(&output.stderr)
                    );
                }
            }
            Some(case) => {
                let mut command = Command::new("/usr/bin/env");
                strip_inherited_env_with_policy(&mut command, ChildEnvPolicy::ProjectCommand);
                let listed =
                    String::from_utf8_lossy(&command.output().unwrap().stdout).into_owned();
                let node_opt_line = listed
                    .lines()
                    .find(|line| line.starts_with("NODE_OPTIONS="))
                    .unwrap_or("");
                assert!(
                    !listed
                        .lines()
                        .any(|line| line.starts_with("LPM_TS_RUNTIME_")),
                    "LPM_TS_RUNTIME_* must still be stripped from inherited env"
                );
                match case {
                    "trace_only" => {
                        assert_eq!(node_opt_line, "NODE_OPTIONS=--max-old-space-size=1234")
                    }
                    "mixed_loader" => assert_eq!(
                        node_opt_line,
                        "NODE_OPTIONS=--max-old-space-size=1234 --trace-warnings"
                    ),
                    "loader_only" => assert_eq!(node_opt_line, ""),
                    other => panic!("unexpected case {other}"),
                }
            }
        }
    }

    #[test]
    fn the_oidc_request_url_goes_with_its_token() {
        assert!(inherited_env_is_stripped("ACTIONS_ID_TOKEN_REQUEST_TOKEN"));
        assert!(inherited_env_is_stripped("ACTIONS_ID_TOKEN_REQUEST_URL"));
    }

    #[test]
    fn every_oidc_token_a_job_hands_lpm_is_stripped() {
        for name in [
            "LPM_OIDC_TOKEN",
            "LPM_OIDC_READ_TOKEN",
            "LPM_GITLAB_OIDC_TOKEN",
        ] {
            assert!(inherited_env_is_stripped(name), "{name}");
        }
    }

    #[test]
    fn a_vercel_oidc_token_and_the_file_holding_it_are_stripped() {
        assert!(inherited_env_is_stripped("VERCEL_OIDC_TOKEN"));
        assert!(inherited_env_is_stripped("VERCEL_OIDC_TOKEN_FILE"));
    }

    #[test]
    fn stripped_names_match_without_regard_to_case() {
        assert!(inherited_env_is_stripped("npm_token"));
        assert!(inherited_env_is_stripped("My_Service_Secret"));
        assert!(inherited_env_is_stripped(
            "LPM_INTERNAL_NESTED_PM_TRANSLATED"
        ));
        assert!(inherited_env_is_stripped(
            "lpm_internal_nested_pm_translated"
        ));
        assert!(inherited_env_is_stripped("LPM_PM_SWITCHED"));
        assert!(inherited_env_is_stripped("lpm_pm_switched"));
        assert!(!inherited_env_is_stripped("PATH"));
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn inherited_secret_suffix_filter_matches_windows_process_names() {
        for alias in ["app_secret", "APP_ſECRET"] {
            let mut command = Command::new("unused");
            command.env("APP_SECRET", "first").env(alias, "last");
            if command.get_envs().count() == 1 {
                assert!(
                    inherited_env_is_stripped(alias),
                    "Windows secret alias survived"
                );
            }
        }
    }
}

#[cfg(test)]
mod policy_tests {
    use super::*;

    #[test]
    fn every_stripped_runtime_hook_is_one_project_env_cant_set() {
        for hook in lpm_env::INHERITED_RUNTIME_HOOKS {
            assert!(lpm_env::is_denied_env_var(hook), "{hook}");
            assert!(inherited_env_is_stripped(hook), "{hook}");
        }
    }

    #[test]
    fn project_command_policy_passes_app_vars_and_node_options_while_stripping_publish_tokens_and_loaders()
     {
        for passed in [
            "VITE_MAPS_KEY",
            "NEXT_PUBLIC_API_KEY",
            "API_TOKEN",
            "APP_SECRET",
            "NODE_OPTIONS",
            "BASH_ENV",
            "GIT_SSH_COMMAND",
            "PATH",
        ] {
            assert!(
                !inherited_env_is_stripped_with_policy(passed, ChildEnvPolicy::ProjectCommand),
                "ProjectCommand must pass {passed}"
            );
        }

        for stripped in [
            "LPM_TOKEN",
            "NPM_TOKEN",
            "NPM_AUTH_TOKEN",
            "NPM_PASSWORD",
            "NPM_ID_TOKEN",
            "YARN_NPM_AUTH_TOKEN",
            "SIGSTORE_ID_TOKEN",
            "JSR_TOKEN",
            "NODE_AUTH_TOKEN",
            "GITHUB_TOKEN",
            "GH_TOKEN",
            "CI_JOB_TOKEN",
            "CI_JOB_JWT_V2",
            "CI_REGISTRY_PASSWORD",
            "CI_DEPLOY_PASSWORD",
            "BITBUCKET_STEP_OIDC_TOKEN",
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
            "AZURE_CLIENT_SECRET",
            "GOOGLE_OAUTH_ACCESS_TOKEN",
            "SOCKET_CLI_API_TOKEN",
            "SOCKET_SECURITY_API_TOKEN",
            "ACTIONS_RUNTIME_TOKEN",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
            "TURBO_TOKEN",
            "VERCEL_TOKEN",
            "VERCEL_ARTIFACTS_TOKEN",
            "VERCEL_OIDC_TOKEN",
            "LD_PRELOAD",
            "LD_AUDIT",
            "DYLD_INSERT_LIBRARIES",
            "LPM_PM_SWITCHED",
            "LPM_TS_RUNTIME_TRANSFORMER",
        ] {
            assert!(
                inherited_env_is_stripped_with_policy(stripped, ChildEnvPolicy::ProjectCommand),
                "ProjectCommand must strip {stripped}"
            );
            assert!(
                inherited_env_is_stripped_with_policy(stripped, ChildEnvPolicy::StrictScrub),
                "StrictScrub must strip {stripped}"
            );
        }

        for strict_only in [
            "VITE_MAPS_KEY",
            "API_TOKEN",
            "APP_SECRET",
            "NODE_OPTIONS",
            "BASH_ENV",
            "GIT_SSH_COMMAND",
        ] {
            assert!(
                inherited_env_is_stripped_with_policy(strict_only, ChildEnvPolicy::StrictScrub),
                "StrictScrub must strip {strict_only}"
            );
        }
    }

    #[test]
    fn inherited_esm_fallback_is_dropped_without_touching_the_users_options() {
        let hook = r#"--require="/Users/me/.lpm/cache/esm-fallback/v1/lpm-esm-fallback.cjs""#;
        assert_eq!(
            sanitize_inherited_node_options(OsStr::new(hook)),
            SanitizedNodeOptions::Remove
        );
        assert_eq!(
            sanitize_inherited_node_options(OsStr::new(&format!(
                "--disable-warning=ExperimentalWarning {hook} --trace-warnings"
            ))),
            SanitizedNodeOptions::Replace(
                "--disable-warning=ExperimentalWarning --trace-warnings".to_string()
            )
        );
    }

    #[test]
    fn sanitize_inherited_node_options_strips_only_lpm_ts_loader_and_companion_flag() {
        assert_eq!(
            sanitize_inherited_node_options(OsStr::new("--max-old-space-size=1234")),
            SanitizedNodeOptions::Unchanged
        );
        assert_eq!(
            sanitize_inherited_node_options(OsStr::new(
                "--disable-warning=ExperimentalWarning --max-old-space-size=1234"
            )),
            SanitizedNodeOptions::Unchanged
        );
        assert_eq!(
            sanitize_inherited_node_options(OsStr::new(
                r#"--disable-warning=ExperimentalWarning --require="/Users/me/.lpm/cache/exec-ts-runtime/v4/lpm-ts-runtime-loader.cjs""#
            )),
            SanitizedNodeOptions::Remove
        );
        assert_eq!(
            sanitize_inherited_node_options(OsStr::new(
                r#"--max-old-space-size=1234 --disable-warning=ExperimentalWarning --require="/Users/me/path with spaces/lpm-ts-runtime-loader.cjs" --trace-warnings"#
            )),
            SanitizedNodeOptions::Replace("--max-old-space-size=1234 --trace-warnings".to_string())
        );
        assert_eq!(
            sanitize_inherited_node_options(OsStr::new(
                r#"--max-old-space-size=1234 --require="C:\\Users\\me\\.lpm\\cache\\lpm_ts_runtime_loader.cjs""#
            )),
            SanitizedNodeOptions::Replace("--max-old-space-size=1234".to_string())
        );
        assert_eq!(
            sanitize_inherited_node_options(OsStr::new(
                r#"--disable-warning=ExperimentalWarning --max-old-space-size=1234 --require="/cache/lpm-ts-runtime-loader.cjs""#
            )),
            SanitizedNodeOptions::Replace(
                "--disable-warning=ExperimentalWarning --max-old-space-size=1234".to_string()
            )
        );
    }

    #[test]
    fn session_log_file_env_is_stripped_under_both_child_env_policies() {
        assert!(inherited_env_is_stripped_with_policy(
            LPM_SESSION_LOG_FILE_ENV,
            ChildEnvPolicy::ProjectCommand
        ));
        assert!(inherited_env_is_stripped_with_policy(
            LPM_SESSION_LOG_FILE_ENV,
            ChildEnvPolicy::StrictScrub
        ));
    }
}
