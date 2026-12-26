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

const STRIPPED_INHERITED_INTERNAL_MARKERS: &[&str] =
    &["LPM_INTERNAL_NESTED_PM_TRANSLATED", LPM_PM_SWITCHED_ENV];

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

/// Whether the current process inherited any `LPM_TS_RUNTIME_*` variables from
/// an outer LPM TypeScript runtime invocation. When true, nested child spawns
/// must also strip `NODE_OPTIONS` so the outer `--require=<ts-loader>` does not
/// start without its stripped `LPM_TS_RUNTIME_TRANSFORMER`.
pub fn has_lpm_ts_runtime_env() -> bool {
    std::env::vars_os().any(|(key, _)| {
        let upper = key.as_encoded_bytes().to_ascii_uppercase();
        STRIPPED_INHERITED_ENV_PREFIXES
            .iter()
            .any(|prefix| upper.starts_with(prefix.as_bytes()))
    })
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
    let mut saw_ts_runtime_env = false;
    for (key, _value) in std::env::vars_os() {
        let upper = key.as_encoded_bytes().to_ascii_uppercase();
        if STRIPPED_INHERITED_ENV_PREFIXES
            .iter()
            .any(|prefix| upper.starts_with(prefix.as_bytes()))
        {
            saw_ts_runtime_env = true;
        }
        if inherited_env_key_is_stripped_with_policy(&key, policy) {
            cmd.env_remove(&key);
        }
    }
    if saw_ts_runtime_env {
        cmd.env_remove("NODE_OPTIONS");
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
}
